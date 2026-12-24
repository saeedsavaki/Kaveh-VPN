package app.kaveh.vpn.core

/*
 * WARP (Cloudflare) registration + node generation for Kaveh.
 *
 * Behavioural specification derived from the LxBox app
 * (commit 4217d478decc76df5551b7fc1236ee0848f0f0c8,
 * 2026-12-22),
 * which is licensed under the GNU General Public License
 * v3.0. This is an independent Kotlin implementation written
 * from that specification; endpoint hosts, header values and
 * request bodies are facts of the Cloudflare client API.
 * Distributed under GPL-3.0, same as the rest of Kaveh.
 *
 * Scope of this file (registration plane only):
 *  - account models (WireGuard + MASQUE) and their JSON cache
 *    serialization (snake_case, LxBox-compatible field names);
 *  - Cloudflare device registration client: staged
 *    DNS -> TCP -> TLS -> HTTP transport, 5 s per stage, host
 *    fallback, "any HTTP response is final" rule, and a second
 *    round with TLS record splitting (loopback relay, cut in
 *    the middle of the SNI) for hosts where TCP connected but
 *    TLS failed;
 *  - WARP+ license binding (best effort, never fails the
 *    registration);
 *  - MASQUE enrolment: throwaway X25519 POST, then ECDSA
 *    P-256 key swap via PATCH (SPKI out, PEM server key
 *    normalized, ":0" endpoint suffix stripped);
 *  - endpoint pool (assets/warp_endpoints.json) parsing with
 *    loc.<cc> regional overlay, random IP-in-CIDR, Auto
 *    candidate sets (10 + 10, deduplicated) and Monte-Carlo
 *    scan candidates;
 *  - ServerConfig node builders for WG/AWG and MASQUE.
 *
 * NOT here: the MASQUE data plane. In LxBox it lives in
 * the sing-box-lx core; in Kaveh it is the Xray core's
 * native masque outbound (core/masque/MasqueXray.kt).
 * CPS i1 masquerade generation is core/wg/WarpMasquerade.kt;
 * AWG nodes built here carry the generated I1.
 */

import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.math.BigInteger
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Base64
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import app.kaveh.vpn.core.masque.MasqueConfig
import kotlin.random.Random

/** Cloudflare client API constants. Kept in one place:
 *  Cloudflare bumps the path version periodically; re-check
 *  against the official client before a release. */
object WarpApi {
    const val VERSION_PATH = "v0a2158"
    const val CF_CLIENT_VERSION = "a-7.21-0721"
    const val USER_AGENT = "okhttp/3.12.1"

    /** Registration hosts in priority order. The devices host
     *  first: field reports had it reachable directly where
     *  the classic host timed out on TCP. */
    val DEFAULT_HOSTS = listOf(
        "https://api.devices.cloudflare.com",
        "https://api.cloudflareclient.com",
    )

    /** Timeout per stage (DNS, TCP, TLS, HTTP), not per flow.
     *  A healthy /reg answer takes 0.5-4 s. */
    const val STAGE_TIMEOUT_MS = 5_000

    const val DEFAULT_WG_ENDPOINT = "engage.cloudflareclient.com:2408"
    const val DEFAULT_MASQUE_SERVER = "162.159.198.1"
    const val DEFAULT_MASQUE_PORT = 443
    const val WARP_MTU = 1280
    const val DEFAULT_KEEPALIVE = 25

    /** Probe target for Auto/scan testing: literal IP, no DNS. */
    const val PROBE_URL = "https://1.1.1.1/cdn-cgi/trace"
    const val AUTO_PROBE_TIMEOUT_MS = 8_000
    const val SCAN_PROBE_TIMEOUT_MS = 3_000
}

// ---------------------------------------------------------------------
// Small JSON helpers on top of MiniJson (Config.kt). Values are
// Map/List/String/JsonNumber/Boolean/null.
// ---------------------------------------------------------------------

private fun Any?.asObj(): Map<String, Any?>? =
    @Suppress("UNCHECKED_CAST") (this as? Map<String, Any?>)

private fun Any?.asList(): List<Any?>? =
    @Suppress("UNCHECKED_CAST") (this as? List<Any?>)

private fun Any?.asStr(): String? = this as? String

private fun Any?.asBool(): Boolean? = this as? Boolean

private fun Any?.asInt(): Int? = when (this) {
    is MiniJson.JsonNumber -> raw.toDoubleOrNull()?.toInt()
    is Number -> toInt()
    is String -> trim().toIntOrNull()
    else -> null
}

private fun b64(bytes: ByteArray): String =
    Base64.getEncoder().encodeToString(bytes)

private fun unb64(text: String): ByteArray? = try {
    Base64.getDecoder().decode(text.trim())
} catch (e: Exception) {
    null
}

private val TOS_FORMAT: DateTimeFormatter =
    DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'")
        .withZone(ZoneOffset.UTC)

internal fun warpTos(now: Instant): String = TOS_FORMAT.format(now)

// ---------------------------------------------------------------------
// Amnezia obfuscation preset for WARP-WG
// ---------------------------------------------------------------------

/**
 * The only Amnezia parameter set Cloudflare accepts on a WARP
 * account: s1=s2=0 and h1..h4=1..4 keep init/response packets
 * bit-identical to plain WireGuard; junk packets (jc/jmin/
 * jmax) and the masquerade triple ip/id/ib do the hiding.
 * [ip] is the decoy protocol (quic|dns|stun|sip), [id] the
 * decoy domain, [ib] the browser profile (quic only).
 */
data class WarpAwgParams(
    val jc: Int = 4,
    val jmin: Int = 40,
    val jmax: Int = 70,
    val s1: Int = 0,
    val s2: Int = 0,
    val h1: Int = 1,
    val h2: Int = 2,
    val h3: Int = 3,
    val h4: Int = 4,
    val ip: String = "quic",
    val id: String = "www.google.com",
    val ib: String = "chrome",
) {
    fun toJson(): Map<String, Any?> = linkedMapOf(
        "jc" to jc, "jmin" to jmin, "jmax" to jmax,
        "s1" to s1, "s2" to s2,
        "h1" to h1, "h2" to h2, "h3" to h3, "h4" to h4,
        "ip" to ip, "id" to id, "ib" to ib,
    )

    /** params["amnezia"] preset string WITHOUT I1. Node
     *  building goes through WarpMasquerade, which appends
     *  the generated I1 decoy packet. */
    fun toAmneziaParam(): String =
        "Jc = $jc; Jmin = $jmin; Jmax = $jmax; " +
            "S1 = $s1; S2 = $s2; H1 = $h1; H2 = $h2; " +
            "H3 = $h3; H4 = $h4"

    companion object {
        fun fromJson(m: Map<String, Any?>?): WarpAwgParams? {
            if (m == null) return null
            val d = WarpAwgParams()
            return WarpAwgParams(
                jc = m["jc"].asInt() ?: d.jc,
                jmin = m["jmin"].asInt() ?: d.jmin,
                jmax = m["jmax"].asInt() ?: d.jmax,
                s1 = m["s1"].asInt() ?: d.s1,
                s2 = m["s2"].asInt() ?: d.s2,
                h1 = m["h1"].asInt() ?: d.h1,
                h2 = m["h2"].asInt() ?: d.h2,
                h3 = m["h3"].asInt() ?: d.h3,
                h4 = m["h4"].asInt() ?: d.h4,
                ip = m["ip"].asStr()?.ifBlank { d.ip } ?: d.ip,
                id = m["id"].asStr()?.ifBlank { d.id } ?: d.id,
                ib = m["ib"].asStr()?.ifBlank { d.ib } ?: d.ib,
            )
        }
    }
}

// ---------------------------------------------------------------------
// Account models + cache serialization
// ---------------------------------------------------------------------

/** Registered WARP WireGuard account. [clientId] is the
 *  base64 3-byte reserved value; it MUST ride on every
 *  WARP WireGuard/AWG node: Cloudflare routes by those
 *  header bytes, and without them the handshake may
 *  complete but no data passes (A17 vc262: every WARP
 *  server silent; LxBox PROTOCOLS.md says the same).
 *  The old "DPI fingerprints WARP by it" default-off
 *  traded a working tunnel for hiding that never got
 *  a chance to matter. */
data class WarpAccount(
    val privKey: String,
    val peerPub: String,
    val clientV4: String,
    val clientV6: String = "",
    val clientId: String = "",
    val accountId: String = "",
    val deviceId: String = "",
    val token: String = "",
    val endpoint: String = WarpApi.DEFAULT_WG_ENDPOINT,
    val createdAt: String = "",
    val license: String? = null,
    val warpPlus: Boolean = false,
    val awg: WarpAwgParams? = null,
    /** PATCH warp_enabled=true succeeded at registration.
     *  A registered-but-not-enabled device gets no
     *  handshake from any endpoint (A17: every WARP
     *  server silent). Old caches read as false and
     *  must be enabled (WarpClient.enableWarp) or
     *  re-registered before use. */
    val warpEnabled: Boolean = false,
) {
    val isValid: Boolean
        get() = privKey.isNotBlank() && peerPub.isNotBlank() &&
            clientV4.isNotBlank()

    /** Reserved bytes from client_id, or null. */
    fun reserved(): List<Int>? = parseReserved(clientId)

    fun toJson(): String = MiniJson.stringify(linkedMapOf<String, Any?>(
        "priv_key" to privKey,
        "peer_pub" to peerPub,
        "client_v4" to clientV4,
        "client_v6" to clientV6,
        "client_id" to clientId,
        "account_id" to accountId,
        "device_id" to deviceId,
        "token" to token,
        "endpoint" to endpoint,
        "created_at" to createdAt,
        "license" to license,
        "warp_plus" to warpPlus,
        "awg" to awg?.toJson(),
        "warp_enabled" to warpEnabled,
    ))

    /** Log-safe copy: secrets masked. */
    fun redacted(): WarpAccount = copy(
        privKey = maskSecret(privKey),
        token = maskSecret(token),
        license = license?.let { maskSecret(it) },
    )

    companion object {
        /** Null on garbage / missing keys: means "no cache". */
        fun fromJson(text: String?): WarpAccount? {
            val m = text?.let { MiniJson.parseObject(it) } ?: return null
            val acc = WarpAccount(
                privKey = m["priv_key"].asStr() ?: "",
                peerPub = m["peer_pub"].asStr() ?: "",
                clientV4 = m["client_v4"].asStr() ?: "",
                clientV6 = m["client_v6"].asStr() ?: "",
                clientId = m["client_id"].asStr() ?: "",
                accountId = m["account_id"].asStr() ?: "",
                deviceId = m["device_id"].asStr() ?: "",
                token = m["token"].asStr() ?: "",
                endpoint = m["endpoint"].asStr()
                    ?.ifBlank { WarpApi.DEFAULT_WG_ENDPOINT }
                    ?: WarpApi.DEFAULT_WG_ENDPOINT,
                createdAt = m["created_at"].asStr() ?: "",
                license = m["license"].asStr(),
                warpPlus = m["warp_plus"].asBool() ?: false,
                awg = WarpAwgParams.fromJson(m["awg"].asObj()),
                warpEnabled = m["warp_enabled"].asBool()
                    ?: false,
            )
            return if (acc.isValid) acc else null
        }
    }
}

/** Registered WARP MASQUE account. Keys are base64 DER:
 *  private = SEC1 ECPrivateKey, server public = PKIX/SPKI
 *  (the trust anchor the data plane pins). vhttp is a node
 *  property and is deliberately not cached here. */
data class MasqueAccount(
    val privKeyDer: String,
    val serverPubDer: String,
    val clientV4: String,
    val clientV6: String = "",
    val server: String = WarpApi.DEFAULT_MASQUE_SERVER,
    val port: Int = WarpApi.DEFAULT_MASQUE_PORT,
    val deviceId: String = "",
    val token: String = "",
    val createdAt: String = "",
    val sni: String = "",
    val idleTimeout: String = "",
    val keepAlive: String = "",
    /** See WarpAccount.warpEnabled. */
    val warpEnabled: Boolean = false,
) {
    val isValid: Boolean
        get() = privKeyDer.isNotBlank() &&
            serverPubDer.isNotBlank() && clientV4.isNotBlank()

    fun toJson(): String = MiniJson.stringify(linkedMapOf<String, Any?>(
        "priv_key_der" to privKeyDer,
        "server_pub_der" to serverPubDer,
        "client_v4" to clientV4,
        "client_v6" to clientV6,
        "server" to server,
        "port" to port,
        "device_id" to deviceId,
        "token" to token,
        "created_at" to createdAt,
        "sni" to sni,
        "idle_timeout" to idleTimeout,
        "keep_alive" to keepAlive,
        "warp_enabled" to warpEnabled,
    ))

    fun redacted(): MasqueAccount = copy(
        privKeyDer = maskSecret(privKeyDer),
        token = maskSecret(token),
    )

    companion object {
        fun fromJson(text: String?): MasqueAccount? {
            val m = text?.let { MiniJson.parseObject(it) } ?: return null
            // Legacy "network" key (old vhttp name) is read
            // and ignored on purpose.
            val acc = MasqueAccount(
                privKeyDer = m["priv_key_der"].asStr() ?: "",
                serverPubDer = m["server_pub_der"].asStr() ?: "",
                clientV4 = m["client_v4"].asStr() ?: "",
                clientV6 = m["client_v6"].asStr() ?: "",
                server = m["server"].asStr()
                    ?.ifBlank { WarpApi.DEFAULT_MASQUE_SERVER }
                    ?: WarpApi.DEFAULT_MASQUE_SERVER,
                port = m["port"].asInt()
                    ?.takeIf { it in 1..65535 }
                    ?: WarpApi.DEFAULT_MASQUE_PORT,
                deviceId = m["device_id"].asStr() ?: "",
                token = m["token"].asStr() ?: "",
                createdAt = m["created_at"].asStr() ?: "",
                sni = m["sni"].asStr() ?: "",
                idleTimeout = m["idle_timeout"].asStr() ?: "",
                keepAlive = m["keep_alive"].asStr() ?: "",
                warpEnabled = m["warp_enabled"].asBool()
                    ?: false,
            )
            return if (acc.isValid) acc else null
        }
    }
}

internal fun maskSecret(s: String): String =
    if (s.length <= 4) "***" else s.take(2) + "***" + s.takeLast(2)

/** Reserved bytes: either "b0,b1,b2" decimal or base64 of
 *  exactly 3 bytes (the client_id form). Null otherwise. */
fun parseReserved(raw: String?): List<Int>? {
    val text = raw?.trim().orEmpty()
    if (text.isEmpty()) return null
    if (',' in text) {
        val parts = text.split(',').map { it.trim().toIntOrNull() }
        if (parts.size == 3 && parts.all { it != null && it in 0..255 }) {
            return parts.filterNotNull()
        }
        return null
    }
    val bytes = unb64(text) ?: return null
    if (bytes.size != 3) return null
    return bytes.map { it.toInt() and 0xff }
}

/** "172.16.0.2" -> "172.16.0.2/32", v6 -> "/128". Already
 *  suffixed values pass through. */
fun ensureCidr(addr: String): String {
    val a = addr.trim()
    if (a.isEmpty() || '/' in a) return a
    return if (':' in a) "$a/128" else "$a/32"
}

/** Strip PEM armour/whitespace from a server public key,
 *  leaving plain base64(DER). Non-PEM input is returned
 *  whitespace-free as-is. */
fun normalizePemKey(raw: String): String = raw
    .replace(Regex("-----BEGIN [^-]+-----"), "")
    .replace(Regex("-----END [^-]+-----"), "")
    .replace(Regex("\\s+"), "")

/** MASQUE enrolment answers endpoint.v4 like
 *  "162.159.198.1:0"; the real port is in endpoint.ports[0].
 *  Returns (host, portFromSuffix or null). */
fun splitEndpointSuffix(endpoint: String): Pair<String, Int?> {
    val e = endpoint.trim()
    if (e.startsWith("[")) {
        val close = e.indexOf(']')
        if (close > 0) {
            val host = e.substring(1, close)
            val rest = e.substring(close + 1)
            val port = if (rest.startsWith(":"))
                rest.drop(1).toIntOrNull() else null
            return host to port?.takeIf { it in 1..65535 }
        }
        return e to null
    }
    val idx = e.lastIndexOf(':')
    if (idx > 0 && e.count { it == ':' } == 1) {
        val port = e.substring(idx + 1).toIntOrNull()
        if (port != null) {
            return e.substring(0, idx) to
                port.takeIf { it in 1..65535 }
        }
    }
    return e to null
}

/** host:port validation for user-typed endpoints: hostname
 *  or IPv4, or bracketed IPv6; port 1..65535. */
fun isValidEndpoint(endpoint: String): Boolean {
    val e = endpoint.trim()
    if (e.isEmpty() || e.any { it.isWhitespace() }) return false
    val (host, port) = splitEndpointSuffix(e)
    if (port == null || host.isEmpty()) return false
    if (':' in host) return parseIpv6(host) != null
    return host.all { it.isLetterOrDigit() || it == '.' || it == '-' } &&
        !host.startsWith(".") && !host.endsWith(".") &&
        ".." !in host
}

// ---------------------------------------------------------------------
// IP / CIDR helpers
// ---------------------------------------------------------------------

internal fun parseIpv4(text: String): BigInteger? {
    val parts = text.trim().split('.')
    if (parts.size != 4) return null
    var v = BigInteger.ZERO
    for (p in parts) {
        if (p.isEmpty() || p.length > 3 ||
            p.any { !it.isDigit() }) return null
        val n = p.toInt()
        if (n > 255) return null
        v = v.shiftLeft(8).or(BigInteger.valueOf(n.toLong()))
    }
    return v
}

internal fun formatIpv4(v: BigInteger): String =
    (3 downTo 0).joinToString(".") {
        v.shiftRight(it * 8).and(BigInteger.valueOf(0xff)).toString()
    }

internal fun parseIpv6(text: String): BigInteger? {
    val t = text.trim().removeSurrounding("[", "]")
    if (t.isEmpty()) return null
    // Embedded IPv4 tail, e.g. ::ffff:1.2.3.4
    var body = t
    var v4Tail: BigInteger? = null
    if ('.' in t) {
        val idx = t.lastIndexOf(':')
        if (idx < 0) return null
        v4Tail = parseIpv4(t.substring(idx + 1)) ?: return null
        body = t.substring(0, idx + 1) + "0:0"
    }
    val halves = body.split("::")
    if (halves.size > 2) return null
    fun groups(s: String): List<Int>? {
        if (s.isEmpty()) return emptyList()
        val out = mutableListOf<Int>()
        for (g in s.split(':')) {
            if (g.isEmpty() || g.length > 4) return null
            out += g.toIntOrNull(16) ?: return null
        }
        return out
    }
    val left = groups(halves[0]) ?: return null
    val right = if (halves.size == 2) groups(halves[1]) ?: return null
        else emptyList()
    val all = if (halves.size == 2) {
        val missing = 8 - left.size - right.size
        if (missing < 1) return null
        left + List(missing) { 0 } + right
    } else {
        if (left.size != 8) return null
        left
    }
    var v = BigInteger.ZERO
    for (g in all) v = v.shiftLeft(16).or(BigInteger.valueOf(g.toLong()))
    if (v4Tail != null) {
        v = v.and(BigInteger.ONE.shiftLeft(128)
            .subtract(BigInteger.ONE)
            .xor(BigInteger.valueOf(0xffffffffL))).or(v4Tail)
    }
    return v
}

internal fun formatIpv6(v: BigInteger): String {
    val bytes = ByteArray(16)
    var rest = v
    for (i in 15 downTo 0) {
        bytes[i] = rest.and(BigInteger.valueOf(0xff)).toByte()
        rest = rest.shiftRight(8)
    }
    // Numeric formatting only; getByAddress with a literal
    // 16-byte array never does a DNS lookup.
    return InetAddress.getByAddress(bytes).hostAddress
}

/**
 * Uniform random address inside a CIDR: randomness over all
 * host bits, not just the last octet. Throws
 * IllegalArgumentException on a malformed CIDR; callers
 * decide whether that is fatal.
 */
fun randomIpInCidr(cidr: String, random: Random = Random.Default): String {
    val parts = cidr.trim().split('/')
    require(parts.size == 2) { "bad CIDR: $cidr" }
    val isV6 = ':' in parts[0]
    val base = (if (isV6) parseIpv6(parts[0]) else parseIpv4(parts[0]))
        ?: throw IllegalArgumentException("bad CIDR: $cidr")
    val bits = if (isV6) 128 else 32
    val prefix = parts[1].toIntOrNull()
        ?.takeIf { it in 0..bits }
        ?: throw IllegalArgumentException("bad CIDR: $cidr")
    val hostBits = bits - prefix
    val network = base.shiftRight(hostBits).shiftLeft(hostBits)
    // /30 and larger (hostBits >= 2): network and
    // broadcast/all-ones addresses are not usable
    // endpoints — drawing one handed the client a dead
    // WARP endpoint. Draw from [1, 2^hostBits - 2] by
    // rejection (acceptance >= 1/2, worst case /30).
    // /31, /32 (and v6 equivalents) keep every address:
    // point-to-point / host routes have no broadcast.
    fun drawHost(): BigInteger {
        val byteCount = (hostBits + 7) / 8
        val buf = ByteArray(byteCount)
        random.nextBytes(buf)
        var h = BigInteger(1, buf)
        val excess = byteCount * 8 - hostBits
        if (excess > 0) h = h.shiftRight(excess)
        return h
    }
    val host = when {
        hostBits == 0 -> BigInteger.ZERO
        hostBits >= 2 -> {
            val maxHost = BigInteger.ONE
                .shiftLeft(hostBits).subtract(BigInteger.ONE)
            var h = drawHost()
            while (h.signum() == 0 || h == maxHost)
                h = drawHost()
            h
        }
        else -> drawHost()
    }
    val addr = network.or(host)
    return if (isV6) formatIpv6(addr) else formatIpv4(addr)
}

internal fun ipInCidr(ip: String, cidr: String): Boolean {
    val parts = cidr.trim().split('/')
    if (parts.size != 2) return false
    val isV6 = ':' in parts[0]
    if (isV6 != (':' in ip)) return false
    val base = (if (isV6) parseIpv6(parts[0]) else parseIpv4(parts[0]))
        ?: return false
    val addr = (if (isV6) parseIpv6(ip) else parseIpv4(ip)) ?: return false
    val bits = if (isV6) 128 else 32
    val prefix = parts[1].toIntOrNull()?.takeIf { it in 0..bits }
        ?: return false
    val hostBits = bits - prefix
    return base.shiftRight(hostBits) == addr.shiftRight(hostBits)
}

// ---------------------------------------------------------------------
// Endpoint pool (assets/warp_endpoints.json)
// ---------------------------------------------------------------------

data class WarpQuickStartWg(val endpoint: String, val domain: String)
data class WarpQuickStartMasque(
    val host: String, val port: Int, val sni: String)

data class WarpEndpointPool(
    val apiHosts: List<String> = WarpApi.DEFAULT_HOSTS,
    val wgV4Cidr: List<String> = emptyList(),
    val wgV6Cidr: List<String> = emptyList(),
    val wgRecommendedEndpoint: String = WarpApi.DEFAULT_WG_ENDPOINT,
    val wgQuickStart: WarpQuickStartWg? = null,
    val wgEndpointsPreset: List<String> = emptyList(),
    val wgPorts: List<Int> = listOf(2408, 500, 1701, 4500),
    val wgPortsExtra: List<Int> = emptyList(),
    val wgKeepalive: Int = WarpApi.DEFAULT_KEEPALIVE,
    val wgSniPool: List<String> = emptyList(),
    val masqueHostsPreset: List<String> = emptyList(),
    val masqueRecommendedHost: String = WarpApi.DEFAULT_MASQUE_SERVER,
    val masqueQuickStart: WarpQuickStartMasque? = null,
    val masqueH3HostsExtra: List<String> = emptyList(),
    val masqueH3Ports: List<Int> =
        listOf(8095, 1701, 4500, 4443, 8443, 500, 443),
    val masqueH2V4Cidr: List<String> = emptyList(),
    val masqueH2Exclude: List<String> = emptyList(),
    val masqueH2Ports: List<Int> =
        listOf(8095, 1701, 4500, 4443, 8443, 500, 443),
    val masqueRecommendedSni: String = "chatgpt.com",
    val masqueSniPool: List<String> = emptyList(),
) {
    /** Hosts where h3 answers: shared preset + h3-only. */
    val masqueH3Hosts: List<String>
        get() = (masqueHostsPreset + masqueH3HostsExtra).distinct()

    val hasWgScanSource: Boolean
        get() = wgV4Cidr.isNotEmpty() && wgPorts.isNotEmpty()
    val hasMasqueH3Source: Boolean get() = masqueH3Hosts.isNotEmpty()
    val hasMasqueH2Source: Boolean get() = masqueH2V4Cidr.isNotEmpty()

    companion object {
        /** Hardcoded fallbacks: registration keeps working
         *  with no/invalid pool; scan and dice hide. */
        val FALLBACK = WarpEndpointPool(
            wgQuickStart = WarpQuickStartWg(
                "162.159.192.1:2408", "www.microsoft.com"),
            masqueHostsPreset = listOf("162.159.198.2", "162.159.199.1"),
            masqueQuickStart = WarpQuickStartMasque(
                "162.159.198.2", 443, "chatgpt.com"),
            masqueH3HostsExtra = listOf("162.159.199.2", "162.159.198.1"),
            masqueH2V4Cidr =
                listOf("162.159.198.0/24", "162.159.199.0/24"),
            masqueH2Exclude = listOf("162.159.198.1"),
            wgSniPool = listOf("www.google.com", "www.microsoft.com"),
            masqueSniPool = listOf(
                "chatgpt.com", "www.cloudflare.com",
                "www.google.com", "www.microsoft.com"),
        )

        /**
         * Parse pool JSON, applying the loc.<region> overlay
         * when [region] is given (recursive object merge,
         * lists/scalars replace wholesale, "alias" followed
         * one hop; unknown region = root). Null on garbage.
         */
        fun parse(json: String?, region: String? = null):
                WarpEndpointPool? {
            val root = json?.let { MiniJson.parseObject(it) }
                ?: return null
            val merged = applyOverlay(root, region)
            val api = merged["api"].asObj()
            val wg = merged["wireguard"].asObj() ?: emptyMap()
            val mq = merged["masque"].asObj() ?: emptyMap()
            val h3 = mq["h3"].asObj() ?: emptyMap()
            val h2 = mq["h2"].asObj() ?: emptyMap()
            fun strs(m: Map<String, Any?>, k: String): List<String> =
                m[k].asList()?.mapNotNull { it.asStr() }
                    ?.filter { it.isNotBlank() } ?: emptyList()
            fun ints(m: Map<String, Any?>, k: String): List<Int> =
                m[k].asList()?.mapNotNull { it.asInt() }
                    ?.filter { it in 1..65535 } ?: emptyList()
            val qsWg = wg["quick_start"].asObj()
            val qsMq = mq["quick_start"].asObj()
            val pool = WarpEndpointPool(
                apiHosts = api?.let { strs(it, "hosts") }
                    ?.ifEmpty { WarpApi.DEFAULT_HOSTS }
                    ?: WarpApi.DEFAULT_HOSTS,
                wgV4Cidr = strs(wg, "v4_cidr"),
                wgV6Cidr = strs(wg, "v6_cidr"),
                wgRecommendedEndpoint =
                    wg["recommended_endpoint"].asStr()
                        ?.ifBlank { WarpApi.DEFAULT_WG_ENDPOINT }
                        ?: WarpApi.DEFAULT_WG_ENDPOINT,
                wgQuickStart = qsWg?.let {
                    val ep = it["endpoint"].asStr()
                    val dom = it["domain"].asStr()
                    if (!ep.isNullOrBlank() && !dom.isNullOrBlank())
                        WarpQuickStartWg(ep, dom) else null
                },
                wgEndpointsPreset = strs(wg, "endpoints_preset"),
                wgPorts = ints(wg, "ports")
                    .ifEmpty { FALLBACK.wgPorts },
                wgPortsExtra = ints(wg, "ports_extra"),
                wgKeepalive = wg["keepalive"].asInt()
                    ?.takeIf { it >= 0 } ?: WarpApi.DEFAULT_KEEPALIVE,
                wgSniPool = strs(wg, "sni_pool"),
                masqueHostsPreset = strs(mq, "hosts_preset"),
                masqueRecommendedHost =
                    mq["recommended_host"].asStr()
                        ?.ifBlank { WarpApi.DEFAULT_MASQUE_SERVER }
                        ?: WarpApi.DEFAULT_MASQUE_SERVER,
                masqueQuickStart = qsMq?.let {
                    val host = it["host"].asStr()
                    val sni = it["sni"].asStr()
                    val port = it["port"].asInt() ?: 443
                    if (!host.isNullOrBlank() && !sni.isNullOrBlank())
                        WarpQuickStartMasque(host, port, sni) else null
                },
                masqueH3HostsExtra = strs(h3, "hosts_extra"),
                masqueH3Ports = ints(h3, "ports")
                    .ifEmpty { FALLBACK.masqueH3Ports },
                masqueH2V4Cidr = strs(h2, "v4_cidr"),
                masqueH2Exclude = strs(h2, "exclude"),
                masqueH2Ports = ints(h2, "ports")
                    .ifEmpty { FALLBACK.masqueH2Ports },
                masqueRecommendedSni =
                    mq["recommended_sni"].asStr()
                        ?.ifBlank { "www.cloudflare.com" }
                        ?: "www.cloudflare.com",
                masqueSniPool = strs(mq, "sni_pool"),
            )
            return pool
        }

        private fun applyOverlay(
            root: Map<String, Any?>, region: String?,
        ): Map<String, Any?> {
            if (region.isNullOrBlank()) return root
            val loc = root["loc"].asObj() ?: return root
            var overlay = loc[region.lowercase()].asObj() ?: return root
            val alias = overlay["alias"].asStr()
            if (!alias.isNullOrBlank()) {
                overlay = loc[alias.lowercase()].asObj() ?: return root
            }
            @Suppress("UNCHECKED_CAST")
            fun merge(base: Any?, over: Any?): Any? =
                if (base is Map<*, *> && over is Map<*, *>) {
                    val out = LinkedHashMap<String, Any?>()
                    for ((k, v) in base as Map<String, Any?>) out[k] = v
                    for ((k, v) in over as Map<String, Any?>) {
                        out[k] = if (k in out) merge(out[k], v) else v
                    }
                    out
                } else over
            @Suppress("UNCHECKED_CAST")
            return merge(root, overlay) as Map<String, Any?>
        }
    }
}

// ---------------------------------------------------------------------
// Random endpoint picking
// ---------------------------------------------------------------------

/** WG port: main set, with probability 0.3 the empirical
 *  extra set (when present). */
fun randomWgPort(pool: WarpEndpointPool, random: Random): Int {
    val useExtra = pool.wgPortsExtra.isNotEmpty() &&
        random.nextDouble() < 0.3
    val src = if (useExtra) pool.wgPortsExtra else pool.wgPorts
    return src[random.nextInt(src.size)]
}

/**
 * Random WG endpoint "host:port" from the pool. A v6 block
 * is chosen with 50% probability, and only when the device
 * has global IPv6 on a non-tunnel interface ([allowV6];
 * detection failure must pass false). Null when the pool
 * has no usable CIDR.
 */
fun randomWgEndpoint(
    pool: WarpEndpointPool, allowV6: Boolean, random: Random,
): String? {
    val useV6 = allowV6 && pool.wgV6Cidr.isNotEmpty() &&
        (pool.wgV4Cidr.isEmpty() || random.nextBoolean())
    val cidrs = if (useV6) pool.wgV6Cidr else pool.wgV4Cidr
    if (cidrs.isEmpty()) return null
    val ip = try {
        randomIpInCidr(cidrs[random.nextInt(cidrs.size)], random)
    } catch (e: IllegalArgumentException) {
        return null
    }
    val port = randomWgPort(pool, random)
    return if (':' in ip) "[$ip]:$port" else "$ip:$port"
}

/**
 * Random MASQUE host for a transport. h3 lives only on the
 * known hosts (shared + h3-only); h2/auto draw from the
 * whole h2 block minus the h3-only excludes (max 16 tries)
 * so the auto fallback always has somewhere to land. For
 * "auto" the host comes from the shared preset when known.
 */
fun randomMasqueHost(
    pool: WarpEndpointPool, vhttp: String, random: Random,
): String? = when (vhttp.lowercase()) {
    "h3" -> pool.masqueH3Hosts.takeIf { it.isNotEmpty() }
        ?.let { it[random.nextInt(it.size)] }
    "auto" -> pool.masqueHostsPreset.takeIf { it.isNotEmpty() }
        ?.let { it[random.nextInt(it.size)] }
        ?: randomMasqueHost(pool, "h2", random)
    else -> { // h2
        if (pool.masqueH2V4Cidr.isEmpty()) {
            pool.masqueHostsPreset.takeIf { it.isNotEmpty() }
                ?.let { it[random.nextInt(it.size)] }
        } else {
            var host: String? = null
            repeat(16) {
                if (host == null) {
                    val cidr = pool.masqueH2V4Cidr[
                        random.nextInt(pool.masqueH2V4Cidr.size)]
                    val ip = try {
                        randomIpInCidr(cidr, random)
                    } catch (e: IllegalArgumentException) {
                        null
                    }
                    if (ip != null && ip !in pool.masqueH2Exclude) {
                        host = ip
                    }
                }
            }
            host
        }
    }
}

fun randomMasquePort(
    pool: WarpEndpointPool, vhttp: String, random: Random,
): Int {
    val src = if (vhttp.equals("h3", true)) pool.masqueH3Ports
        else pool.masqueH2Ports
    return src[random.nextInt(src.size)]
}

fun randomFromPool(pool: List<String>, random: Random): String? =
    pool.takeIf { it.isNotEmpty() }?.let { it[random.nextInt(it.size)] }

/**
 * WG endpoint resolution priority: (1) user-selected value
 * always wins; (2) obfuscation on + nothing selected ->
 * random pool endpoint; (3) registration/cached endpoint;
 * (4) hardcoded default. [userSelected] must be null while
 * the field is untouched/auto-filled, even if it shows the
 * default text.
 */
fun resolveWgEndpoint(
    userSelected: String?,
    obfuscate: Boolean,
    accountEndpoint: String?,
    pool: WarpEndpointPool?,
    allowV6: Boolean,
    random: Random,
): String {
    userSelected?.trim()?.takeIf { it.isNotEmpty() }?.let { return it }
    if (obfuscate && pool != null) {
        randomWgEndpoint(pool, allowV6, random)?.let { return it }
    }
    accountEndpoint?.trim()?.takeIf { it.isNotEmpty() }?.let { return it }
    return WarpApi.DEFAULT_WG_ENDPOINT
}

// ---------------------------------------------------------------------
// Candidates: Auto sets and Monte-Carlo scan
// ---------------------------------------------------------------------

enum class ScanProtocol { AWG, MASQUE_H3, MASQUE_H2 }

/**
 * One endpoint candidate. Identity for Auto dedupe is
 * host+port+domain. AWG candidates always carry the
 * masquerade preset (jc/jmin/jmax 4/40/70); MASQUE
 * candidates become vhttp=auto nodes in Auto and fixed
 * h3/h2 nodes in scan.
 */
data class ScanCandidate(
    val protocol: ScanProtocol,
    val host: String,
    val port: Int,
    val domain: String,
    val masqueradeIp: String = "quic",
    val masqueradeIb: String = "chrome",
    val jc: Int = 4,
    val jmin: Int = 40,
    val jmax: Int = 70,
) {
    val identity: String get() = "$host:$port|$domain"
    val endpoint: String
        get() = if (':' in host) "[$host]:$port" else "$host:$port"

    /** Scan node tag. */
    val scanTag: String
        get() = when (protocol) {
            ScanProtocol.AWG -> "🔥⛈️ WARP AWG ($masqueradeIp $domain)"
            ScanProtocol.MASQUE_H3 -> "🔥🎭 WARP MASQUE (h3: $domain)"
            ScanProtocol.MASQUE_H2 -> "🔥🎭 WARP MASQUE (h2: $domain)"
        }
}

private fun randomAwgCandidate(
    pool: WarpEndpointPool, allowV6: Boolean, random: Random,
    masqueradeIp: String = "quic",
): ScanCandidate? {
    val ep = randomWgEndpoint(pool, allowV6, random) ?: return null
    val (host, port) = splitEndpointSuffix(ep)
    val domain = randomFromPool(pool.wgSniPool, random)
        ?: "www.google.com"
    return ScanCandidate(
        ScanProtocol.AWG, host, port ?: 2408, domain,
        masqueradeIp = masqueradeIp)
}

private fun randomMasqueCandidate(
    pool: WarpEndpointPool, proto: ScanProtocol, random: Random,
): ScanCandidate? {
    val vhttp = if (proto == ScanProtocol.MASQUE_H3) "h3" else "h2"
    val host = randomMasqueHost(pool, vhttp, random) ?: return null
    val port = randomMasquePort(pool, vhttp, random)
    val domain = randomFromPool(pool.masqueSniPool, random)
        ?: pool.masqueRecommendedSni
    return ScanCandidate(proto, host, port, domain)
}

/** Auto (vhttp=auto) MASQUE candidate: shared-preset host
 *  where BOTH h3 and h2 answer, port from the intersection
 *  of the two legs' port lists (443 when they do not
 *  overlap). See autoCandidates for why a leg-specific
 *  host defeats the auto fallback. */
private fun randomMasqueAutoCandidate(
    pool: WarpEndpointPool, random: Random,
): ScanCandidate? {
    val host = randomMasqueHost(pool, "auto", random)
        ?: return null
    val common = pool.masqueH3Ports
        .filter { it in pool.masqueH2Ports }
    val port = if (common.isEmpty()) 443
        else common[random.nextInt(common.size)]
    val domain = randomFromPool(pool.masqueSniPool, random)
        ?: pool.masqueRecommendedSni
    return ScanCandidate(
        ScanProtocol.MASQUE_H3, host, port, domain)
}

/**
 * Auto candidate set for one transport: candidate 1 is the
 * pool quick-start default (hardcoded when the pool is
 * missing), the rest are random and deduplicated by
 * host+port+domain, at most count*50 attempts. A small pool
 * yields fewer candidates; no pool yields only candidate 1.
 * [masque] selects the MASQUE set instead of AWG.
 */
fun autoCandidates(
    pool: WarpEndpointPool?,
    masque: Boolean,
    count: Int = 10,
    allowV6: Boolean = false,
    random: Random = Random.Default,
): List<ScanCandidate> {
    val p = pool ?: WarpEndpointPool.FALLBACK
    val first: ScanCandidate = if (masque) {
        val qs = p.masqueQuickStart
            ?: WarpEndpointPool.FALLBACK.masqueQuickStart!!
        // Source network h3 (host is shared, node is auto).
        ScanCandidate(ScanProtocol.MASQUE_H3, qs.host, qs.port, qs.sni)
    } else {
        val qs = p.wgQuickStart
            ?: WarpEndpointPool.FALLBACK.wgQuickStart!!
        val (host, port) = splitEndpointSuffix(qs.endpoint)
        ScanCandidate(ScanProtocol.AWG, host, port ?: 2408, qs.domain)
    }
    if (pool == null || count <= 1) return listOf(first)
    val out = mutableListOf(first)
    val seen = mutableSetOf(first.identity)
    var attempts = 0
    while (out.size < count && attempts < count * 50) {
        attempts++
        val cand = if (masque) {
            // Auto nodes are vhttp=auto: h3 first, h2
            // fallback ON THE SAME HOST. Drawing the host
            // from a random leg's source broke that: an
            // h3-only host (162.159.198.1) has no h2 to
            // fall back to when QUIC is blocked, and an
            // h2-only random host burned the 3s h3 probe
            // budget before h2 even started. Auto hosts
            // must come from the shared preset where both
            // legs answer (randomMasqueHost "auto"), on a
            // port both legs listen on.
            randomMasqueAutoCandidate(p, random)
        } else {
            randomAwgCandidate(p, allowV6, random)
        } ?: continue
        if (seen.add(cand.identity)) out += cand
    }
    return out
}

/**
 * Monte-Carlo scan candidates: protocol drawn uniformly
 * among the available ones, no dedupe, no probing. AWG is
 * always obfuscated; its decoy protocol is drawn from
 * [quic, quic, quic, dns, stun]. Count is clamped by the
 * caller (UI: 1..200, default 20).
 */
fun scanCandidates(
    pool: WarpEndpointPool,
    count: Int,
    hasWgAccount: Boolean,
    hasMasqueAccount: Boolean,
    allowV6: Boolean = false,
    random: Random = Random.Default,
): List<ScanCandidate> {
    val available = mutableListOf<ScanProtocol>()
    if (hasWgAccount && pool.hasWgScanSource) available += ScanProtocol.AWG
    if (hasMasqueAccount && pool.hasMasqueH3Source) {
        available += ScanProtocol.MASQUE_H3
    }
    if (hasMasqueAccount && pool.hasMasqueH2Source) {
        available += ScanProtocol.MASQUE_H2
    }
    if (available.isEmpty() || count <= 0) return emptyList()
    val decoys = listOf("quic", "quic", "quic", "dns", "stun")
    val out = mutableListOf<ScanCandidate>()
    var guard = 0
    while (out.size < count && guard < count * 50) {
        guard++
        val proto = available[random.nextInt(available.size)]
        val cand = when (proto) {
            ScanProtocol.AWG -> randomAwgCandidate(
                pool, allowV6, random,
                masqueradeIp = decoys[random.nextInt(decoys.size)])
            else -> randomMasqueCandidate(pool, proto, random)
        } ?: continue
        out += cand
    }
    return out
}

// ---------------------------------------------------------------------
// Node builders
// ---------------------------------------------------------------------

private fun warpNodeId(prefix: String, host: String, port: Int,
                       extra: String = ""): String {
    val digest = MessageDigest.getInstance("SHA-256")
        .digest("$host:$port|$extra".toByteArray(Charsets.UTF_8))
    val hex = digest.joinToString("") { "%02x".format(it) }.take(12)
    return "$prefix-$hex"
}

/**
 * WARP WireGuard node. Reserved bytes (client_id) are
 * written BY DEFAULT: without them Cloudflare completes
 * the handshake but passes no data, which read on the
 * A17 as "no WARP server answers" (vc262). Only an
 * explicit [includeReserved]=false omits them (tests /
 * deliberate experiments). With [awg] the node is
 * AMNEZIAWG and carries the preset plus ip/id/ib for the
 * engine's i1 generation. MTU 1280, keepalive written
 * only when > 0. raw stays empty so the private key
 * never rides in exports/logs.
 */
fun warpWgNode(
    account: WarpAccount,
    endpoint: String,
    awg: WarpAwgParams? = null,
    keepalive: Int = WarpApi.DEFAULT_KEEPALIVE,
    includeReserved: Boolean = true,
    name: String? = null,
    group: String = "WARP",
): ServerConfig {
    val (host, port) = splitEndpointSuffix(endpoint)
    if (awg != null) {
        // Real I1 decoy from ip/id/ib (WarpMasquerade), not
        // just the preset string: the engine only sends an
        // explicit I1, so a node without it would silently
        // lose the masquerade.
        val node = app.kaveh.vpn.core.wg.WarpMasquerade
            .buildAwgWarpNode(
                privateKey = account.privKey,
                peerPublicKey = account.peerPub,
                addressV4 = account.clientV4,
                addressV6 = account.clientV6
                    .takeIf { it.isNotBlank() },
                endpointHost = host,
                endpointPort = port ?: 2408,
                masquerade =
                    app.kaveh.vpn.core.wg.WarpMasqueradeParams(
                        ip = app.kaveh.vpn.core.wg
                            .MasqueradeProtocol.parse(awg.ip),
                        id = awg.id,
                        ib = app.kaveh.vpn.core.wg
                            .BrowserProfile.parse(awg.ib),
                        jc = awg.jc, jmin = awg.jmin,
                        jmax = awg.jmax),
                reservedClientId = account.clientId,
                includeReserved = includeReserved,
                keepaliveSec = keepalive,
                warpPlus = account.warpPlus,
                id = warpNodeId("warp-awg", host,
                    port ?: 2408, awg.id),
                name = name, group = group)
        // ip/id/ib aliases next to masqueradeIp/Id/Ib, plus
        // the tunnel DNS the plain node carries.
        val extra = linkedMapOf<String, String>(
            "dns" to "1.1.1.1", "ip" to awg.ip,
            "id" to awg.id.ifBlank { "www.google.com" })
        if (awg.ip == "quic") extra["ib"] = awg.ib
        return node.copy(params = node.params + extra)
    }
    val params = linkedMapOf<String, String>(
        "privateKey" to account.privKey,
        "publicKey" to account.peerPub,
        "address" to listOf(account.clientV4, account.clientV6)
            .filter { it.isNotBlank() }
            .joinToString(",") { ensureCidr(it) },
        "allowedIPs" to "0.0.0.0/0,::/0",
        "dns" to "1.1.1.1",
        "mtu" to WarpApi.WARP_MTU.toString(),
    )
    if (keepalive > 0) {
        params["persistentKeepalive"] = keepalive.toString()
    }
    if (includeReserved) {
        // Missing/invalid client_id = a node that
        // handshakes and blackholes. Fail here, in
        // Persian, instead of building a dead server.
        val reserved = account.reserved()
            ?: throw IllegalArgumentException(
                "client_id حساب WARP نیست یا خرابه؛ " +
                    "بدون اون ترافیک WARP رد نمی‌شه. " +
                    "حساب WARP رو دوباره ثبت کن.")
        params["reserved"] = reserved.joinToString(",")
    }
    val tag = name ?: if (account.warpPlus) "🔥☁️ WARP+"
        else "🔥☁️ WARP"
    return ServerConfig(
        id = warpNodeId("warp-wg", host, port ?: 2408),
        name = tag,
        protocol = Protocol.WIREGUARD,
        host = host,
        port = port ?: 2408,
        group = group,
        raw = "",
        params = params,
        isWarpGenerated = true,
    )
}

/**
 * WARP MASQUE node with the full parameter set the data
 * plane needs. [host]/[port] override the registered server
 * for this node only (never written back to the account
 * cache). Empty [sni] omits the key so the engine default
 * applies. [idleTimeout]/[keepAlive] are Go-duration
 * strings ("5m", "30s"); empty omits the key.
 *
 * Old builds without Protocol.MASQUE render the stored
 * node as UNKNOWN, never crash (Store.kt).
 */
fun warpMasqueNode(
    account: MasqueAccount,
    host: String? = null,
    port: Int? = null,
    sni: String? = null,
    vhttp: String = "auto",
    idleTimeout: String = "",
    keepAlive: String = "",
    name: String? = null,
    group: String = "WARP",
    protocol: Protocol = Protocol.MASQUE,
): ServerConfig {
    val nodeHost = host?.trim()?.takeIf { it.isNotEmpty() }
        ?: account.server
    val nodePort = port?.takeIf { it in 1..65535 } ?: account.port
    val nodeSni = (sni ?: account.sni).trim()
    val params = linkedMapOf<String, String>(
        "warpTransport" to "masque",
        "privateKey" to account.privKeyDer,
        "publicKey" to account.serverPubDer,
        "address" to listOf(account.clientV4, account.clientV6)
            .filter { it.isNotBlank() }
            .joinToString(",") { ensureCidr(it) },
        "allowedIPs" to "0.0.0.0/0,::/0",
        "dns" to "1.1.1.1",
        "mtu" to WarpApi.WARP_MTU.toString(),
        "profile" to "cloudflare",
        "vhttp" to vhttp.lowercase().ifBlank { "auto" },
    )
    if (nodeSni.isNotEmpty()) params["sni"] = nodeSni
    val idle = idleTimeout.ifBlank { account.idleTimeout }.trim()
    if (idle.isNotEmpty()) params["idle_timeout"] = idle
    val keep = keepAlive.ifBlank { account.keepAlive }.trim()
    if (keep.isNotEmpty()) params["keep_alive"] = keep
    return ServerConfig(
        id = warpNodeId("warp-masque", nodeHost, nodePort, nodeSni),
        name = name ?: "🔥🎭 WARP (MASQUE)",
        protocol = protocol,
        host = nodeHost,
        port = nodePort,
        group = group,
        raw = "",
        params = params,
        isWarpGenerated = true,
    )
}

/** Node for a scan/Auto candidate; null when the matching
 *  account is missing. Auto MASQUE nodes are vhttp=auto;
 *  scan MASQUE nodes pin the drawn transport. */
fun warpNodeForCandidate(
    candidate: ScanCandidate,
    wgAccount: WarpAccount?,
    masqueAccount: MasqueAccount?,
    keepalive: Int = WarpApi.DEFAULT_KEEPALIVE,
    auto: Boolean = false,
    group: String = if (auto) "WARP" else "WARP GENERATOR",
    masqueProtocol: Protocol = Protocol.MASQUE,
): ServerConfig? = when (candidate.protocol) {
    ScanProtocol.AWG -> wgAccount?.let { acc ->
        warpWgNode(
            acc, candidate.endpoint,
            awg = WarpAwgParams(
                jc = candidate.jc, jmin = candidate.jmin,
                jmax = candidate.jmax,
                ip = candidate.masqueradeIp,
                id = candidate.domain,
                ib = candidate.masqueradeIb),
            keepalive = keepalive,
            name = if (auto) null else candidate.scanTag,
            group = group)
    }
    ScanProtocol.MASQUE_H3, ScanProtocol.MASQUE_H2 ->
        masqueAccount?.let { acc ->
            warpMasqueNode(
                acc, host = candidate.host, port = candidate.port,
                sni = candidate.domain,
                vhttp = if (auto) "auto"
                    else if (candidate.protocol ==
                        ScanProtocol.MASQUE_H3) "h3" else "h2",
                name = if (auto) null else candidate.scanTag,
                group = group, protocol = masqueProtocol)
        }
}

// ---------------------------------------------------------------------
// TLS record splitting (second registration round)
// ---------------------------------------------------------------------

/**
 * Field observation: on some networks TCP to the API host
 * connects, then silence after the ClientHello; splitting
 * the ClientHello into two TLS records gets through (TCP
 * segment splitting does not). The cut goes through the
 * middle of the SNI hostname; both records go out in one
 * write. Everything after the first record passes through
 * untouched. SNI/certificate validation still uses the real
 * hostname — the relay sits below the TLS stack.
 */
object TlsRecordSplit {

    /**
     * Split point inside a TLS record body (handshake
     * payload): middle of the SNI hostname when found,
     * else after the first byte. Always in [1, len).
     * Returns -1 when the body is too short to split.
     */
    fun splitPoint(body: ByteArray): Int {
        if (body.size < 2) return -1
        val sni = sniRange(body)
        val cut = if (sni != null && sni.last - sni.first >= 2) {
            (sni.first + sni.last + 1) / 2
        } else 1
        return cut.coerceIn(1, body.size - 1)
    }

    /** Byte range of the SNI hostname inside a ClientHello
     *  handshake body, or null. Manual parse: type(1) +
     *  length(3) + version/random(34) + session id +
     *  cipher suites + compression + extensions;
     *  extension type 0 = server_name. */
    fun sniRange(body: ByteArray): IntRange? {
        fun u8(i: Int): Int? =
            if (i in body.indices) body[i].toInt() and 0xff else null
        fun u16(i: Int): Int? {
            val a = u8(i) ?: return null
            val b = u8(i + 1) ?: return null
            return (a shl 8) or b
        }
        if (body.size < 4 || body[0].toInt() != 0x01) return null
        var p = 4 + 34 // handshake header + version + random
        val sessionLen = u8(p) ?: return null
        p += 1 + sessionLen
        val cipherLen = u16(p) ?: return null
        p += 2 + cipherLen
        val compressionLen = u8(p) ?: return null
        p += 1 + compressionLen
        val extTotal = u16(p) ?: return null
        p += 2
        val extEnd = minOf(body.size, p + extTotal)
        while (p + 4 <= extEnd) {
            val type = u16(p) ?: return null
            val len = u16(p + 2) ?: return null
            val dataStart = p + 4
            if (dataStart + len > body.size) return null
            if (type == 0) {
                // server_name_list(2) + name_type(1) + len(2)
                var q = dataStart
                val listLen = u16(q) ?: return null
                q += 2
                if (q + listLen > dataStart + len) return null
                if (u8(q) != 0) return null // host_name only
                q += 1
                val nameLen = u16(q) ?: return null
                q += 2
                if (nameLen <= 0 || q + nameLen > body.size) return null
                return q until (q + nameLen)
            }
            p = dataStart + len
        }
        return null
    }

    /**
     * Split one complete TLS record (5-byte header + body)
     * into two records of the same type/version, or null
     * when it is not a splittable handshake record.
     */
    fun splitRecord(record: ByteArray): Pair<ByteArray, ByteArray>? {
        if (record.size < 5 + 2) return null
        if (record[0].toInt() and 0xff != 0x16) return null
        val len = ((record[3].toInt() and 0xff) shl 8) or
            (record[4].toInt() and 0xff)
        if (len < 2 || record.size < 5 + len) return null
        val body = record.copyOfRange(5, 5 + len)
        val cut = splitPoint(body)
        if (cut < 0) return null
        fun rec(part: ByteArray): ByteArray {
            val out = ByteArray(5 + part.size)
            out[0] = record[0]; out[1] = record[1]; out[2] = record[2]
            out[3] = (part.size shr 8).toByte()
            out[4] = part.size.toByte()
            part.copyInto(out, 5)
            return out
        }
        return rec(body.copyOfRange(0, cut)) to
            rec(body.copyOfRange(cut, body.size))
    }

    /**
     * Start a loopback relay in front of [upstream]: the
     * first TLS record from the local client is split (both
     * halves in one write), the rest is pumped raw both
     * ways. Returns the loopback port to connect the TLS
     * stack to. Threads are daemons; closing either side
     * tears the relay down.
     */
    fun startRelay(upstream: Socket,
                   acceptTimeoutMs: Int = 5_000): Int {
        val server = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val port = server.localPort
        val acceptThread = Thread {
            try {
                // Bounded accept: the caller connects
                // immediately, so a relay still waiting
                // after the timeout is a leak (caller
                // failed before connecting) and an open
                // loopback port into the upstream socket
                // that any local app could claim first.
                // On timeout both sockets are closed.
                // (The first-connect race inside the window
                // is inherent to a loopback relay; the
                // short window is the mitigation.)
                server.soTimeout = acceptTimeoutMs
                server.accept().use { local ->
                    server.close()
                    pumpSplit(local, upstream)
                }
            } catch (e: Exception) {
                try { upstream.close() } catch (_: Exception) {}
            } finally {
                try { server.close() } catch (_: Exception) {}
                try { upstream.close() } catch (_: Exception) {}
            }
        }
        acceptThread.isDaemon = true
        try {
            acceptThread.start()
        } catch (e: Exception) {
            // Never leak the listening socket / upstream
            // when the relay cannot even start.
            try { server.close() } catch (_: Exception) {}
            try { upstream.close() } catch (_: Exception) {}
            throw e
        }
        return port
    }

    /**
     * Read the first TLS record from [input] and write it to
     * [output] split in two (one write), or verbatim when
     * not splittable. False on EOF before a full record.
     * Stream-based so it is unit-testable without sockets.
     */
    internal fun writeSplitFirstRecord(
        input: InputStream, output: java.io.OutputStream,
    ): Boolean {
        val header = ByteArray(5)
        var got = 0
        while (got < 5) {
            val n = input.read(header, got, 5 - got)
            if (n < 0) return false
            got += n
        }
        val len = ((header[3].toInt() and 0xff) shl 8) or
            (header[4].toInt() and 0xff)
        val body = ByteArray(len)
        got = 0
        while (got < len) {
            val n = input.read(body, got, len - got)
            if (n < 0) return false
            got += n
        }
        val record = header + body
        val split = splitRecord(record)
        if (split != null) {
            // One write: this is a record split, not a
            // TCP segment split.
            output.write(split.first + split.second)
        } else {
            output.write(record)
        }
        output.flush()
        return true
    }

    private fun pumpSplit(local: Socket, upstream: Socket) {
        val back = Thread {
            try {
                val input = upstream.getInputStream()
                val output = local.getOutputStream()
                val buf = ByteArray(16 * 1024)
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    output.write(buf, 0, n)
                    output.flush()
                }
            } catch (_: Exception) {
            } finally {
                try { local.close() } catch (_: Exception) {}
            }
        }
        back.isDaemon = true
        back.start()
        try {
            val input = BufferedInputStream(local.getInputStream())
            val output = upstream.getOutputStream()
            if (!writeSplitFirstRecord(input, output)) return
            val buf = ByteArray(16 * 1024)
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                output.write(buf, 0, n)
                output.flush()
            }
        } catch (_: Exception) {
        } finally {
            try { upstream.close() } catch (_: Exception) {}
            try { local.close() } catch (_: Exception) {}
        }
    }
}

// ---------------------------------------------------------------------
// Registration transport (staged, injectable for tests)
// ---------------------------------------------------------------------

enum class WarpStage { DNS, TCP, TLS, HTTP, RESPONSE }

data class WarpStageResult(
    val stage: WarpStage,
    val millis: Long,
    val error: String? = null,
)

/** One registration attempt against one host, for UI/logs.
 *  User-facing text is only "host — stage: error"; the
 *  bypass method is never named. */
data class WarpRegAttempt(
    val host: String,
    val split: Boolean,
    val stages: List<WarpStageResult>,
    val resolvedIp: String? = null,
    val httpStatus: Int? = null,
) {
    val failedStage: WarpStageResult?
        get() = stages.lastOrNull { it.error != null }

    fun userMessage(): String {
        val f = failedStage
        return if (f != null) "$host — ${f.stage}: ${f.error}"
            else "$host — HTTP ${httpStatus ?: "?"}"
    }
}

sealed interface WarpTransportResult {
    val attempt: WarpRegAttempt

    /** Any HTTP response at all. Final: no next host. */
    data class Http(
        val status: Int,
        val body: String,
        override val attempt: WarpRegAttempt,
    ) : WarpTransportResult

    /** Network/timeout failure. [tcpConnected] + TLS stage
     *  makes the host eligible for the split round. */
    data class NetError(
        val stage: WarpStage,
        val error: String,
        val tcpConnected: Boolean,
        override val attempt: WarpRegAttempt,
    ) : WarpTransportResult
}

interface WarpTransport {
    /**
     * One HTTP request to [host] (https://...) + [path].
     * Never throws for network problems; returns NetError
     * with the stage that failed. [split] runs the TLS
     * record-split relay.
     */
    fun request(
        host: String,
        method: String,
        path: String,
        headers: Map<String, String>,
        body: String,
        split: Boolean,
    ): WarpTransportResult
}

/**
 * Real staged transport: own DNS (IPv4 preferred), own TCP,
 * TLS with SNI + hostname verification on that socket
 * (through the split relay when asked), then a minimal
 * HTTP/1.1 exchange. 5 s budget per stage.
 */
class SocketWarpTransport(
    private val stageTimeoutMs: Int = WarpApi.STAGE_TIMEOUT_MS,
) : WarpTransport {

    override fun request(
        host: String, method: String, path: String,
        headers: Map<String, String>, body: String, split: Boolean,
    ): WarpTransportResult {
        // Request-line/header injection guard: method,
        // path and header values are interpolated into
        // the HTTP head verbatim below, so a CR/LF in any
        // of them (e.g. a token the API returned) would
        // smuggle extra headers/requests. Reject loudly,
        // without echoing the offending value.
        require(method in setOf("GET", "POST", "PATCH",
            "PUT", "DELETE")) { "WARP: bad HTTP method" }
        require(path.startsWith("/") &&
            path.none { it.code <= 0x20 || it.code == 0x7f }) {
            "WARP: bad request path" }
        for ((k, v) in headers) {
            require(k.isNotEmpty() && k.all {
                it.isLetterOrDigit() || it == '-' }) {
                "WARP: bad header name" }
            require(v.none { it.code < 0x20 || it.code == 0x7f }) {
                "WARP: bad header value" }
        }
        val stages = mutableListOf<WarpStageResult>()
        val hostname = host.removePrefix("https://")
            .removePrefix("http://").substringBefore('/')
            .substringBefore(':')
        var resolvedIp: String? = null
        var tcpConnected = false

        fun fail(stage: WarpStage, error: String): WarpTransportResult {
            return WarpTransportResult.NetError(
                stage, error, tcpConnected,
                WarpRegAttempt(host, split, stages.toList(), resolvedIp))
        }
        fun timed(stage: WarpStage, block: () -> Unit): String? {
            val t0 = System.nanoTime()
            return try {
                block()
                stages += WarpStageResult(
                    stage, (System.nanoTime() - t0) / 1_000_000)
                null
            } catch (e: Exception) {
                val msg = e.message?.takeIf { it.isNotBlank() }
                    ?: e.javaClass.simpleName
                stages += WarpStageResult(
                    stage, (System.nanoTime() - t0) / 1_000_000, msg)
                msg
            }
        }

        // DNS (own resolver call, IPv4 preferred, hard timeout
        // via a daemon thread: getAllByName has no timeout).
        var addresses: Array<InetAddress> = emptyArray()
        timed(WarpStage.DNS) {
            var result: Array<InetAddress>? = null
            var failure: Exception? = null
            val t = Thread {
                try {
                    result = InetAddress.getAllByName(hostname)
                } catch (e: Exception) {
                    failure = e
                }
            }
            t.isDaemon = true
            t.start()
            t.join(stageTimeoutMs.toLong())
            if (t.isAlive) throw java.net.SocketTimeoutException(
                "DNS timeout")
            failure?.let { throw it }
            addresses = result ?: emptyArray()
            if (addresses.isEmpty()) {
                throw java.net.UnknownHostException(hostname)
            }
        }?.let { return fail(WarpStage.DNS, it) }
        val address = addresses.firstOrNull {
            it is java.net.Inet4Address } ?: addresses[0]
        resolvedIp = address.hostAddress

        // TCP
        val raw = Socket()
        timed(WarpStage.TCP) {
            raw.connect(
                InetSocketAddress(address, 443), stageTimeoutMs)
            raw.tcpNoDelay = true
        }?.let {
            try { raw.close() } catch (_: Exception) {}
            return fail(WarpStage.TCP, it)
        }
        tcpConnected = true

        // TLS (optionally through the split relay). SNI and
        // hostname verification always use the real hostname.
        var tls: SSLSocket? = null
        timed(WarpStage.TLS) {
            val base: Socket = if (split) {
                val relayPort = TlsRecordSplit.startRelay(raw)
                Socket().apply {
                    connect(
                        InetSocketAddress("127.0.0.1", relayPort),
                        stageTimeoutMs)
                    tcpNoDelay = true
                }
            } else raw
            val factory = SSLSocketFactory.getDefault()
                as SSLSocketFactory
            val ssl = factory.createSocket(base, hostname, 443, true)
                as SSLSocket
            ssl.soTimeout = stageTimeoutMs
            ssl.sslParameters = SSLParameters().apply {
                serverNames = listOf(SNIHostName(hostname))
                endpointIdentificationAlgorithm = "HTTPS"
            }
            // Absolute TLS stage deadline: soTimeout alone
            // is per-read, so a peer trickling handshake
            // bytes just inside each window could hold the
            // stage open indefinitely. The watchdog closes
            // the raw socket at the deadline, which fails
            // the handshake; a completed handshake disarms
            // it before the socket is used for HTTP.
            val tlsDone =
                java.util.concurrent.atomic.AtomicBoolean(false)
            val watchdog = Thread {
                try {
                    Thread.sleep(stageTimeoutMs.toLong())
                } catch (e: InterruptedException) {
                    return@Thread
                }
                if (!tlsDone.get()) {
                    try { raw.close() } catch (_: Exception) {}
                }
            }
            watchdog.isDaemon = true
            watchdog.start()
            try {
                ssl.startHandshake()
            } finally {
                tlsDone.set(true)
                watchdog.interrupt()
            }
            tls = ssl
        }?.let {
            try { raw.close() } catch (_: Exception) {}
            return fail(WarpStage.TLS, it)
        }

        // HTTP/1.1
        val socket = tls!!
        var status = -1
        var responseBody = ""
        timed(WarpStage.HTTP) {
            // Absolute stage deadline, not a per-read
            // timeout: a peer trickling one byte just
            // inside each soTimeout window used to hold
            // the stage (and the registration flow) open
            // indefinitely.
            val httpDeadlineMs = System.currentTimeMillis() +
                stageTimeoutMs
            socket.soTimeout = stageTimeoutMs
            val bodyBytes = body.toByteArray(Charsets.UTF_8)
            val head = buildString {
                append("$method $path HTTP/1.1\r\n")
                append("Host: $hostname\r\n")
                for ((k, v) in headers) append("$k: $v\r\n")
                append("Content-Length: ${bodyBytes.size}\r\n")
                append("Connection: close\r\n\r\n")
            }
            val out = socket.getOutputStream()
            out.write(head.toByteArray(Charsets.UTF_8))
            out.write(bodyBytes)
            out.flush()
            val input = BufferedInputStream(socket.getInputStream())
            val (code, respHeaders) =
                readResponseHead(input, httpDeadlineMs, socket)
            status = code
            responseBody = readResponseBodyCapped(
                input, respHeaders,
                deadlineMs = httpDeadlineMs,
                armTimeout = { ms -> socket.soTimeout = ms })
        }?.let {
            try { socket.close() } catch (_: Exception) {}
            return fail(WarpStage.HTTP, it)
        }
        try { socket.close() } catch (_: Exception) {}
        return WarpTransportResult.Http(
            status, responseBody,
            WarpRegAttempt(
                host, split, stages.toList(), resolvedIp, status))
    }

    private fun readResponseHead(
        input: BufferedInputStream,
        deadlineMs: Long,
        socket: Socket,
    ): Pair<Int, Map<String, String>> {
        val buf = ByteArrayOutputStream()
        var matched = 0
        val end = byteArrayOf(13, 10, 13, 10)
        while (buf.size() < 64 * 1024) {
            checkStageDeadline(deadlineMs) { ms ->
                socket.soTimeout = ms }
            val b = input.read()
            if (b < 0) break
            buf.write(b)
            matched = if (b.toByte() == end[matched]) matched + 1
                else if (b.toByte() == end[0]) 1 else 0
            if (matched == 4) break
        }
        if (matched != 4)
            throw java.io.IOException("bad HTTP response head")
        val text = buf.toString(Charsets.UTF_8.name())
        val lines = text.split("\r\n")
        val status = lines.firstOrNull()
            ?.split(' ')?.getOrNull(1)?.toIntOrNull()
            ?: throw java.io.IOException("bad HTTP response")
        val headers = mutableMapOf<String, String>()
        for (line in lines.drop(1)) {
            val idx = line.indexOf(':')
            if (idx > 0) {
                headers[line.substring(0, idx).trim().lowercase()] =
                    line.substring(idx + 1).trim()
            }
        }
        return status to headers
    }

    companion object {
        internal const val MAX_RESPONSE_BYTES = 1024 * 1024

        /** Throw SocketTimeoutException past the absolute
         *  stage deadline; otherwise arm the socket read
         *  timeout to what is actually left. */
        internal fun checkStageDeadline(
            deadlineMs: Long,
            nowMs: Long = System.currentTimeMillis(),
            armTimeout: (Int) -> Unit = {},
        ) {
            val left = deadlineMs - nowMs
            if (left <= 0) throw java.net.SocketTimeoutException(
                "WARP HTTP stage deadline exceeded")
            armTimeout(left.coerceAtMost(Int.MAX_VALUE.toLong())
                .toInt().coerceAtLeast(1))
        }

        /**
         * Read a response body with the byte cap enforced
         * INSIDE the chunk loop and an absolute deadline.
         * The old chunked reader checked the cap only in
         * the outer loop, then wrote a whole chunk — one
         * 100MB chunk header blew straight past the 1MB
         * cap into memory. Oversize is now an error, not
         * a silently truncated body.
         */
        internal fun readResponseBodyCapped(
            input: InputStream,
            headers: Map<String, String>,
            cap: Int = MAX_RESPONSE_BYTES,
            deadlineMs: Long = Long.MAX_VALUE,
            nowMs: () -> Long = { System.currentTimeMillis() },
            armTimeout: (Int) -> Unit = {},
        ): String {
            val out = ByteArrayOutputStream()
            fun deadline() = checkStageDeadline(
                deadlineMs, nowMs(), armTimeout)
            if (headers["transfer-encoding"]
                    ?.contains("chunked") == true) {
                while (true) {
                    deadline()
                    val sizeLine = readLineCapped(
                        input, deadlineMs, nowMs, armTimeout)
                        ?: throw java.io.IOException(
                            "truncated chunked body")
                    val size = sizeLine.trim()
                        .substringBefore(';').toIntOrNull(16)
                        ?: throw java.io.IOException(
                            "bad chunk size")
                    if (size < 0) throw java.io.IOException(
                        "bad chunk size")
                    if (size == 0) {
                        var trailers = 0
                        while (true) {
                            val line = readLineCapped(
                                input, deadlineMs, nowMs,
                                armTimeout)
                            if (line.isNullOrEmpty()) break
                            if (++trailers > 100)
                                throw java.io.IOException(
                                    "too many trailers")
                        }
                        break
                    }
                    if (size > cap - out.size())
                        throw java.io.IOException(
                            "WARP response too large")
                    var left = size
                    val buf = ByteArray(8192)
                    while (left > 0) {
                        deadline()
                        val n = input.read(buf, 0,
                            minOf(buf.size, left,
                                cap - out.size()))
                        if (n < 0) throw java.io.IOException(
                            "truncated chunked body")
                        out.write(buf, 0, n)
                        left -= n
                    }
                    readLineCapped(input, deadlineMs, nowMs,
                        armTimeout) // trailing CRLF
                }
            } else {
                val length = headers["content-length"]
                    ?.let { it.toIntOrNull()
                        ?: throw java.io.IOException(
                            "bad content-length") }
                if (length != null && (length < 0 ||
                        length > cap))
                    throw java.io.IOException(
                        "WARP response too large")
                val buf = ByteArray(8192)
                var left = length ?: Int.MAX_VALUE
                while (left > 0) {
                    deadline()
                    // +1 past the cap so overflow is
                    // detected, not silently truncated.
                    val room = cap - out.size() + 1
                    val n = input.read(buf, 0,
                        minOf(buf.size, left, room))
                    if (n < 0) break
                    out.write(buf, 0, n)
                    if (out.size() > cap)
                        throw java.io.IOException(
                            "WARP response too large")
                    left -= n
                }
                if (length != null && left > 0)
                    throw java.io.IOException(
                        "truncated response body")
            }
            return out.toString(Charsets.UTF_8.name())
        }

        internal fun readLineCapped(
            input: InputStream,
            deadlineMs: Long = Long.MAX_VALUE,
            nowMs: () -> Long = { System.currentTimeMillis() },
            armTimeout: (Int) -> Unit = {},
        ): String? {
            val buf = ByteArrayOutputStream()
            while (buf.size() < 8192) {
                checkStageDeadline(deadlineMs, nowMs(),
                    armTimeout)
                val b = input.read()
                if (b < 0) return if (buf.size() == 0) null
                    else buf.toString(Charsets.UTF_8.name())
                if (b == '\n'.code) {
                    return buf.toString(Charsets.UTF_8.name())
                        .removeSuffix("\r")
                }
                buf.write(b)
            }
            throw java.io.IOException("HTTP line too long")
        }
    }
}

// ---------------------------------------------------------------------
// MASQUE ECDSA P-256 keys and DER serialization
// ---------------------------------------------------------------------

/**
 * Byte-exact key formats the MASQUE data plane expects:
 * private = base64(SEC1 ECPrivateKey DER), public =
 * base64(PKIX/SPKI DER), standard base64 with padding.
 * Android's EC private key encoding is PKCS#8, not SEC1,
 * so SEC1 is assembled manually from the scalar and the
 * public point. SPKI is exactly public.encoded.
 */
object MasqueKeys {

    data class KeyMaterial(
        val privKeyDerB64: String,
        val pubKeyDerB64: String,
    )

    fun generate(random: SecureRandom = SecureRandom()): KeyMaterial {
        val gen = KeyPairGenerator.getInstance("EC")
        gen.initialize(ECGenParameterSpec("secp256r1"), random)
        val pair = gen.generateKeyPair()
        val priv = pair.private as ECPrivateKey
        val pub = pair.public as ECPublicKey
        return KeyMaterial(
            privKeyDerB64 = b64(sec1Der(priv, pub)),
            pubKeyDerB64 = b64(pub.encoded),
        )
    }

    /** SPKI DER for a public point, assembled manually
     *  (same bytes as ECPublicKey.encoded). */
    fun spkiDer(pub: ECPublicKey): ByteArray {
        val point = uncompressedPoint(pub)
        val algId = derSequence(
            derOid(1, 2, 840, 10045, 2, 1) +      // id-ecPublicKey
                derOid(1, 2, 840, 10045, 3, 1, 7)) // prime256v1
        val bitString = derTlv(0x03, byteArrayOf(0) + point)
        return derSequence(algId + bitString)
    }

    /** SEC1 ECPrivateKey: SEQUENCE { INTEGER 1,
     *  OCTET STRING d, [0] OID prime256v1,
     *  [1] BIT STRING point }. */
    fun sec1Der(priv: ECPrivateKey, pub: ECPublicKey): ByteArray {
        var d = priv.s.toByteArray()
        // Fixed 32-byte big-endian scalar.
        d = when {
            d.size > 32 -> d.copyOfRange(d.size - 32, d.size)
            d.size < 32 -> ByteArray(32 - d.size) + d
            else -> d
        }
        val version = derTlv(0x02, byteArrayOf(1))
        val privateKey = derTlv(0x04, d)
        val params = derTlv(0xa0, derOid(1, 2, 840, 10045, 3, 1, 7))
        val publicKey = derTlv(
            0xa1, derTlv(0x03, byteArrayOf(0) + uncompressedPoint(pub)))
        return derSequence(version + privateKey + params + publicKey)
    }

    fun uncompressedPoint(pub: ECPublicKey): ByteArray {
        fun fixed(v: BigInteger): ByteArray {
            var b = v.toByteArray()
            b = when {
                b.size > 32 -> b.copyOfRange(b.size - 32, b.size)
                b.size < 32 -> ByteArray(32 - b.size) + b
                else -> b
            }
            return b
        }
        return byteArrayOf(0x04) + fixed(pub.w.affineX) +
            fixed(pub.w.affineY)
    }

    /** Parse a pinned server SPKI key (base64 DER). */
    fun parseServerPublicKey(spkiB64: String): ECPublicKey? {
        val der = unb64(normalizePemKey(spkiB64)) ?: return null
        return try {
            KeyFactory.getInstance("EC")
                .generatePublic(X509EncodedKeySpec(der)) as ECPublicKey
        } catch (e: Exception) {
            null
        }
    }

    // Minimal DER writer.
    internal fun derLength(len: Int): ByteArray = when {
        len < 0x80 -> byteArrayOf(len.toByte())
        len < 0x100 -> byteArrayOf(0x81.toByte(), len.toByte())
        else -> byteArrayOf(
            0x82.toByte(), (len shr 8).toByte(), len.toByte())
    }

    internal fun derTlv(tag: Int, content: ByteArray): ByteArray =
        byteArrayOf(tag.toByte()) + derLength(content.size) + content

    internal fun derSequence(content: ByteArray): ByteArray =
        derTlv(0x30, content)

    internal fun derOid(vararg arcs: Int): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(arcs[0] * 40 + arcs[1])
        for (arc in arcs.drop(2)) {
            if (arc == 0) {
                out.write(0)
                continue
            }
            val stack = mutableListOf<Int>()
            var v = arc
            while (v > 0) {
                stack += v and 0x7f
                v = v shr 7
            }
            for (i in stack.indices.reversed()) {
                var b = stack[i]
                if (i != 0) b = b or 0x80
                out.write(b)
            }
        }
        return derTlv(0x06, out.toByteArray())
    }
}

// ---------------------------------------------------------------------
// Registration client
// ---------------------------------------------------------------------

class WarpException(
    message: String,
    val attempts: List<WarpRegAttempt> = emptyList(),
) : Exception(message)

data class WarpRegisterResult<T>(
    val account: T,
    val attempts: List<WarpRegAttempt>,
    /** True when the split round got through. The UI says
     *  only "Bypassed a network restriction." */
    val bypassedRestriction: Boolean = false,
)

/**
 * Cloudflare registration. Round 1: every host in order,
 * plain. Any HTTP response (even 4xx/5xx) is final; only
 * network/timeout failures move to the next host. Round 2:
 * TLS record split, only for hosts where TCP connected but
 * TLS failed. The host+mode that answered POST /reg is
 * pinned for the follow-up PATCH calls of the same flow;
 * the token never travels to another host.
 */
class WarpClient(
    private val transport: WarpTransport = SocketWarpTransport(),
    private val hosts: List<String> = WarpApi.DEFAULT_HOSTS,
    private val secureRandom: SecureRandom = SecureRandom(),
    private val clock: () -> Instant = { Instant.now() },
) {
    private data class Session(
        val host: String, val split: Boolean,
        val deviceId: String, val token: String,
        val attempts: List<WarpRegAttempt>,
        val responseJson: Map<String, Any?>,
    )

    private fun headers(token: String? = null): Map<String, String> {
        val h = linkedMapOf(
            "CF-Client-Version" to WarpApi.CF_CLIENT_VERSION,
            "User-Agent" to WarpApi.USER_AGENT,
            "Content-Type" to "application/json",
        )
        if (!token.isNullOrBlank()) {
            // The token comes from the API response and is
            // interpolated into a header line: CR/LF in it
            // is header injection into the next request.
            require(isValidToken(token)) {
                "WARP: token نامعتبره" }
            h["Authorization"] = "Bearer $token"
        }
        return h
    }

    internal fun registerBody(pubKeyB64: String): String =
        MiniJson.stringify(linkedMapOf<String, Any?>(
            "key" to pubKeyB64,
            "install_id" to "",
            "fcm_token" to "",
            "tos" to warpTos(clock()),
            "model" to "PC",
            "type" to "Android",
            "locale" to "en_US",
        ))

    /** POST /reg with host fallback + split round. Returns
     *  the pinned session; throws WarpException otherwise. */
    private fun postRegister(pubKeyB64: String): Session {
        val body = registerBody(pubKeyB64)
        val path = "/${WarpApi.VERSION_PATH}/reg"
        val attempts = mutableListOf<WarpRegAttempt>()
        val splitEligible = mutableListOf<String>()

        fun handle(result: WarpTransportResult, host: String,
                   split: Boolean): Session? {
            attempts += result.attempt
            return when (result) {
                is WarpTransportResult.Http -> {
                    if (result.status != 200) {
                        throw WarpException(
                            "WARP registration failed " +
                                "(HTTP ${result.status}). The " +
                                "Cloudflare client API version " +
                                "may have changed.",
                            attempts.toList())
                    }
                    val json = MiniJson.parseObject(result.body)
                    val id = json?.get("id").asStr()
                    val token = json?.get("token").asStr()
                    if (json == null || id.isNullOrBlank() ||
                        token.isNullOrBlank() ||
                        !isValidToken(token) ||
                        !isValidDeviceId(id)) {
                        // Response-stage failure: diagnosed,
                        // not retried on the next host.
                        val bad = result.attempt.copy(
                            stages = result.attempt.stages +
                                WarpStageResult(
                                    WarpStage.RESPONSE, 0,
                                    "bad response"))
                        throw WarpException(
                            "WARP registration: bad response " +
                                "from $host",
                            attempts.dropLast(1) + bad)
                    }
                    Session(host, split, id, token,
                        attempts.toList(), json)
                }
                is WarpTransportResult.NetError -> {
                    if (!split && result.tcpConnected &&
                        result.stage == WarpStage.TLS) {
                        splitEligible += host
                    }
                    null
                }
            }
        }

        for (host in hosts) {
            val result = transport.request(
                host, "POST", path, headers(), body, split = false)
            handle(result, host, split = false)?.let { return it }
        }
        for (host in splitEligible) {
            val result = transport.request(
                host, "POST", path, headers(), body, split = true)
            handle(result, host, split = true)?.let { return it }
        }
        throw WarpException(
            "WARP registration failed on all hosts: " +
                attempts.joinToString("; ") { it.userMessage() },
            attempts.toList())
    }

    private fun patch(
        session: Session, path: String, body: String,
    ): WarpTransportResult = transport.request(
        session.host, "PATCH", path, headers(session.token),
        body, session.split)

    /** PATCH {"warp_enabled":true} on the pinned session.
     *  Registration alone does not enable WARP on the
     *  device: without this every endpoint stays silent
     *  (the official client sends it right after /reg).
     *  Returns (enabled, attempt); best-effort like the
     *  license bind, but the result is recorded on the
     *  account instead of silently assumed. Enabled is
     *  true ONLY on an explicit warp_enabled=true: an
     *  unknown/invalid/missing field used to count as
     *  success and cache warpEnabled=true forever, so the
     *  enable retry path never ran again. */
    private fun enableOnSession(session: Session):
            Pair<Boolean, WarpRegAttempt> {
        val result = patch(
            session,
            "/${WarpApi.VERSION_PATH}/reg/" +
                encodePathSegment(session.deviceId),
            MiniJson.stringify(mapOf<String, Any?>(
                "warp_enabled" to true)))
        val enabled = result is WarpTransportResult.Http &&
            result.status == 200 &&
            warpEnabledFrom(result.body) == true
        return enabled to result.attempt
    }

    private fun warpEnabledFrom(body: String): Boolean? {
        val json = MiniJson.parseObject(body) ?: return null
        return json["warp_enabled"].asBool()
            ?: json["account"].asObj()
                ?.get("warp_enabled").asBool()
    }

    /** Enable WARP on an already-registered (cached)
     *  account that predates the enable PATCH. Tries the
     *  API hosts plain, then split, like registration.
     *  True only on an HTTP 200 explicitly reporting
     *  warp_enabled=true; an unknown/invalid/false body
     *  keeps retrying the remaining hosts instead of
     *  being cached as success. */
    fun enableWarp(deviceId: String, token: String): Boolean {
        if (deviceId.isBlank() || token.isBlank() ||
            !isValidDeviceId(deviceId) ||
            !isValidToken(token)) return false
        val path = "/${WarpApi.VERSION_PATH}/reg/" +
            encodePathSegment(deviceId)
        val body = MiniJson.stringify(mapOf<String, Any?>(
            "warp_enabled" to true))
        for (split in listOf(false, true)) {
            for (host in hosts) {
                val result = transport.request(
                    host, "PATCH", path, headers(token),
                    body, split)
                if (result is WarpTransportResult.Http &&
                    result.status == 200 &&
                    warpEnabledFrom(result.body) == true)
                    return true
            }
        }
        return false
    }

    /**
     * Register a WireGuard WARP account. With [license],
     * binds WARP+ best-effort: any license failure returns
     * the free account (license string kept for the cache).
     */
    fun registerWarp(license: String? = null):
            WarpRegisterResult<WarpAccount> {
        val (priv, pub) = X25519.generateKeyPair(secureRandom)
        val session = postRegister(b64(pub))
        var account = parseWarpAccount(
            session.responseJson, b64(priv), warpTos(clock()))
            ?: throw WarpException(
                "WARP registration: bad response",
                session.attempts)
        val attempts = session.attempts.toMutableList()
        val lic = license?.trim()?.takeIf { it.isNotEmpty() }
        if (lic != null) {
            account = account.copy(license = lic)
            if (session.deviceId.isNotBlank() &&
                session.token.isNotBlank()) {
                val result = patch(
                    session,
                    "/${WarpApi.VERSION_PATH}/reg/" +
                        "${encodePathSegment(session.deviceId)}/account",
                    MiniJson.stringify(
                        mapOf<String, Any?>("license" to lic)))
                attempts += result.attempt
                if (result is WarpTransportResult.Http &&
                    result.status == 200) {
                    val json = MiniJson.parseObject(result.body)
                    val plus = json?.get("warp_plus").asBool()
                        ?: json?.get("account").asObj()
                            ?.get("warp_plus").asBool()
                        ?: false
                    account = account.copy(warpPlus = plus)
                }
                // Any failure: free account stands.
            }
        }
        val (enabled, enableAttempt) =
            enableOnSession(session)
        attempts += enableAttempt
        account = account.copy(warpEnabled = enabled)
        return WarpRegisterResult(
            account, attempts, bypassedRestriction = session.split)
    }

    /**
     * Register a MASQUE account: POST /reg with a real
     * throwaway X25519 key (the API validates the curve
     * point; random bytes get 401), then PATCH the device
     * to an ECDSA P-256 key. No license on this path.
     */
    fun registerMasque(): WarpRegisterResult<MasqueAccount> {
        val (_, throwawayPub) = X25519.generateKeyPair(secureRandom)
        val session = postRegister(b64(throwawayPub))
        val keys = MasqueKeys.generate(secureRandom)
        val body = MiniJson.stringify(linkedMapOf<String, Any?>(
            "key" to keys.pubKeyDerB64,
            "key_type" to "secp256r1",
            "tunnel_type" to "masque",
        ))
        val result = patch(
            session,
            "/${WarpApi.VERSION_PATH}/reg/" +
                encodePathSegment(session.deviceId),
            body)
        val attempts = session.attempts + result.attempt
        if (result !is WarpTransportResult.Http ||
            result.status != 200) {
            val detail = when (result) {
                is WarpTransportResult.Http ->
                    "HTTP ${result.status}"
                is WarpTransportResult.NetError ->
                    "${result.stage}: ${result.error}"
            }
            throw WarpException(
                "MASQUE registration failed ($detail). The " +
                    "Cloudflare client API version may have " +
                    "changed.", attempts)
        }
        val json = MiniJson.parseObject(result.body)
            ?: throw WarpException(
                "MASQUE registration: bad response", attempts)
        var account = parseMasqueAccount(
            json, keys.privKeyDerB64, session.deviceId,
            session.token, warpTos(clock()))
            ?: throw WarpException(
                "MASQUE registration: bad response", attempts)
        val (enabled, enableAttempt) =
            enableOnSession(session)
        account = account.copy(warpEnabled = enabled)
        return WarpRegisterResult(
            account, attempts + enableAttempt,
            bypassedRestriction = session.split)
    }

    companion object {
        // ---- API-response trust boundary ----
        // Everything below is validated BEFORE it is
        // cached or interpolated into a header/path: the
        // registration response is network input, and a
        // hostile/broken endpoint (or MITM on a split
        // path) must not plant a CRLF token, a ../
        // device id, a garbage peer key or a broadcast
        // "client IP" into the stored account.

        /** Bearer token: printable, no whitespace/control
         *  (CR/LF above all), bounded length. */
        internal fun isValidToken(token: String): Boolean =
            token.length in 1..4096 &&
                token.none { it.code <= 0x20 || it.code == 0x7f }

        /** Device id: unreserved characters only, never
         *  "." / ".." path segments. */
        internal fun isValidDeviceId(id: String): Boolean =
            id.length in 1..128 && id != "." && id != ".." &&
                id.all { it.isLetterOrDigit() || it == '-' ||
                    it == '_' || it == '.' || it == '~' }

        /** Percent-encode one URL path segment (defence in
         *  depth behind isValidDeviceId, for ids read back
         *  from an old cache). */
        internal fun encodePathSegment(segment: String): String =
            buildString {
                for (byte in segment.toByteArray(Charsets.UTF_8)) {
                    val c = byte.toInt() and 0xff
                    val ch = c.toChar()
                    if (ch.isLetterOrDigit() || ch == '-' ||
                        ch == '_' || ch == '.' || ch == '~')
                        append(ch)
                    else append("%%%02X".format(c))
                }
            }

        /** WireGuard key: canonical base64 of exactly
         *  32 bytes. */
        internal fun isValidWgKeyB64(text: String): Boolean {
            val bytes = unb64(text.trim()) ?: return false
            return bytes.size == 32 && b64(bytes) == text.trim()
        }

        /** Client tunnel IPv4 (bare or /prefix): unicast,
         *  prefix 1..32 when present. */
        internal fun isValidClientV4(text: String): Boolean {
            val t = text.trim()
            val ip = t.substringBefore('/')
            if ('/' in t) {
                val prefix = t.substringAfter('/')
                if (prefix.isEmpty() ||
                    !prefix.all { it in '0'..'9' } ||
                    prefix.toIntOrNull() !in 1..32)
                    return false
            }
            return MasqueConfig.isUnicastV4(ip)
        }

        /** Client tunnel IPv6 (bare or /prefix), or blank
         *  for "none assigned". Not ::, ::1, multicast or
         *  link-local. */
        internal fun isValidClientV6(text: String): Boolean {
            val t = text.trim()
            if (t.isEmpty()) return true
            if ('/' in t) {
                val prefix = t.substringAfterLast('/')
                if (prefix.isEmpty() ||
                    !prefix.all { it in '0'..'9' } ||
                    prefix.toIntOrNull() !in 1..128)
                    return false
            }
            val cidr = if ('/' in t) t else "$t/128"
            val addr = Cidr.parse6(cidr)?.first ?: return false
            return addr.signum() != 0 &&
                addr != BigInteger.ONE &&
                addr.shiftRight(120).toInt() != 0xff &&
                addr.shiftRight(118).toInt() != 0x3fa
        }

        /** Parse a POST /reg 200 body into a WG account.
         *  Null when config / peer key / v4 address missing. */
        fun parseWarpAccount(
            json: Map<String, Any?>,
            privKeyB64: String,
            createdAt: String,
        ): WarpAccount? {
            val config = json["config"].asObj() ?: return null
            val peer = config["peers"].asList()
                ?.firstOrNull().asObj() ?: return null
            val peerPub = peer["public_key"].asStr()
                ?.takeIf { it.isNotBlank() } ?: return null
            if (!isValidWgKeyB64(peerPub)) return null
            if (!isValidWgKeyB64(privKeyB64)) return null
            val addresses = config["interface"].asObj()
                ?.get("addresses").asObj() ?: return null
            val v4 = addresses["v4"].asStr()
                ?.takeIf { it.isNotBlank() } ?: return null
            if (!isValidClientV4(v4)) return null
            val v6 = addresses["v6"].asStr() ?: ""
            if (!isValidClientV6(v6)) return null
            val deviceId = json["id"].asStr() ?: ""
            val token = json["token"].asStr() ?: ""
            if (deviceId.isNotEmpty() &&
                !isValidDeviceId(deviceId)) return null
            if (token.isNotEmpty() && !isValidToken(token))
                return null
            val endpoint = peer["endpoint"].asObj()
            val accountObj = json["account"].asObj()
            // Endpoint from the response is only used when
            // it is a well-formed host:port; otherwise the
            // known default stands (never cache a string
            // with whitespace/control/path characters as a
            // dial target).
            val endpointCandidate = endpoint?.get("host").asStr()
                ?.takeIf { it.isNotBlank() }
                ?: endpoint?.get("v4").asStr()
                    ?.takeIf { it.isNotBlank() }
            val endpointText = when {
                endpointCandidate == null ->
                    WarpApi.DEFAULT_WG_ENDPOINT
                isValidEndpoint(endpointCandidate) ->
                    endpointCandidate
                else -> {
                    val (h, port) =
                        splitEndpointSuffix(endpointCandidate)
                    if (port == null && h.isNotEmpty() &&
                        h.all { it.isLetterOrDigit() ||
                            it == '.' || it == '-' } &&
                        ".." !in h) "$h:2408"
                    else WarpApi.DEFAULT_WG_ENDPOINT
                }
            }
            return WarpAccount(
                privKey = privKeyB64,
                peerPub = peerPub,
                clientV4 = v4,
                clientV6 = v6,
                // Invalid client_id is dropped, not cached.
                clientId = config["client_id"].asStr()
                    ?.takeIf { parseReserved(it) != null } ?: "",
                accountId = accountObj?.get("id").asStr()
                    ?.takeIf { isValidDeviceId(it) } ?: "",
                deviceId = deviceId,
                token = token,
                endpoint = endpointText,
                createdAt = createdAt,
                warpPlus = accountObj?.get("warp_plus").asBool()
                    ?: false,
            )
        }

        /** Parse the MASQUE PATCH 200 body. Server key
         *  arrives as PEM; endpoint.v4 carries a ":0"
         *  suffix and the real port is endpoint.ports[0]. */
        fun parseMasqueAccount(
            json: Map<String, Any?>,
            privKeyDerB64: String,
            deviceId: String,
            token: String,
            createdAt: String,
        ): MasqueAccount? {
            val config = json["config"].asObj() ?: return null
            val peer = config["peers"].asList()
                ?.firstOrNull().asObj() ?: return null
            val serverPubRaw = peer["public_key"].asStr()
                ?.takeIf { it.isNotBlank() } ?: return null
            val serverPub = normalizePemKey(serverPubRaw)
            // The SPKI is the trust anchor the data plane
            // pins: it must be a real P-256 SPKI DER (and
            // parse as an EC key), never an arbitrary blob
            // cached on the endpoint's say-so.
            if (!MasqueConfig.isValidSpkiDer(serverPub) ||
                MasqueKeys.parseServerPublicKey(serverPub) == null)
                return null
            if (!MasqueConfig.isValidPrivateKeyDer(privKeyDerB64))
                return null
            if (deviceId.isNotEmpty() &&
                !isValidDeviceId(deviceId)) return null
            if (token.isNotEmpty() && !isValidToken(token))
                return null
            val addresses = config["interface"].asObj()
                ?.get("addresses").asObj() ?: return null
            val v4 = addresses["v4"].asStr()
                ?.takeIf { it.isNotBlank() } ?: return null
            if (!isValidClientV4(v4)) return null
            val v6 = addresses["v6"].asStr() ?: ""
            if (!isValidClientV6(v6)) return null
            val endpoint = peer["endpoint"].asObj()
            val (hostFromV4, portFromSuffix) = endpoint
                ?.get("v4").asStr()?.let { splitEndpointSuffix(it) }
                ?: (null to null)
            val portFromList = endpoint?.get("ports").asList()
                ?.firstOrNull().asInt()
                ?.takeIf { it in 1..65535 }
            return MasqueAccount(
                privKeyDer = privKeyDerB64,
                serverPubDer = serverPub,
                clientV4 = v4,
                clientV6 = v6,
                server = hostFromV4?.takeIf {
                    MasqueConfig.isUnicastV4(it) ||
                        (it.isNotEmpty() && it.all { c ->
                            c.isLetterOrDigit() || c == '.' ||
                                c == '-' } && ".." !in it)
                } ?: WarpApi.DEFAULT_MASQUE_SERVER,
                port = portFromList ?: portFromSuffix
                    ?: WarpApi.DEFAULT_MASQUE_PORT,
                deviceId = deviceId,
                token = token,
                createdAt = createdAt,
            )
        }
    }
}
