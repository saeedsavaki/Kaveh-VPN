package app.kaveh.vpn.core

import java.io.ByteArrayOutputStream
import java.util.Base64

enum class Protocol(val label: String) {
    VLESS("VLESS"), VMESS("VMess"), TROJAN("Trojan"), SHADOWSOCKS("Shadowsocks"),
    HYSTERIA2("Hysteria2"), WIREGUARD("WireGuard"), AMNEZIAWG("WireGuard Amnezia"),
    SOCKS("SOCKS"), HTTP("HTTP"), SSTP("SSTP"), L2TP("L2TP"),
    OPENVPN("OpenVPN"), OPENCONNECT("OpenConnect"), UNKNOWN("Unknown")
}

/** How a ping/speed number was obtained. UI must never present a
 *  handshake estimate as a full connection result. */
enum class TestLevel { NONE, HANDSHAKE, FULL_CONNECTION }

data class ServerConfig(
    val id: String,
    val name: String,
    val protocol: Protocol,
    val host: String,
    val port: Int,
    val group: String = "Manual",
    val city: String = "",
    val countryCode: String = "",
    val raw: String = "",
    val params: Map<String, String> = emptyMap(),
    val pingMs: Long? = null,
    val speedMbps: Double? = null,
    val testLevel: TestLevel = TestLevel.NONE,
    val isWarpGenerated: Boolean = false,
    // Per-config usage stats (Saeid item 5): persisted across sessions.
    // Real counters wire up with the engine connection (phase 2);
    // until then these stay at recorded values, never invented.
    val usedBytes: Long = 0,
    val avgSpeedMbps: Double? = null,
    val sessions: Int = 0,
) {
    /** City only in UI (Saeid: country names do not appear). */
    val displayLocation: String get() = city.ifBlank { name }

    /** OpenVPN UDP/TCP shown separately: ping tests differ. */
    val displayProtocolLabel: String get() =
        if (protocol == Protocol.OPENVPN)
            "OpenVPN " + (params["transport"] ?: "udp").uppercase()
        else protocol.label
}

object ConfigParser {

    fun parseLink(link: String, group: String = "Manual"): ServerConfig? {
        val raw = link.trim()
        // Scheme is case-insensitive (VLESS://...); the rest of the
        // link (userinfo/password) is case-sensitive, keep as-is.
        val sep = raw.indexOf("://")
        if (sep <= 0) return null
        val t = raw.substring(0, sep).lowercase() + raw.substring(sep)
        return when {
            t.startsWith("vless://") -> parseUrlStyle(t, Protocol.VLESS, group)
            t.startsWith("trojan://") -> parseUrlStyle(t, Protocol.TROJAN, group)
            t.startsWith("hysteria2://") || t.startsWith("hy2://") ->
                parseUrlStyle(t, Protocol.HYSTERIA2, group)
            t.startsWith("vmess://") -> parseVmess(t, group)
            t.startsWith("ss://") -> parseShadowsocks(t, group)
            t.startsWith("socks://") || t.startsWith("socks5://") ->
                parseUrlStyle(t, Protocol.SOCKS, group)
            t.startsWith("http://") || t.startsWith("https://") ->
                parseUrlStyle(t, Protocol.HTTP, group)
            t.startsWith("wireguard://") || t.startsWith("wg://") ->
                parseUrlStyle(t, Protocol.WIREGUARD, group)
            else -> null
        }
    }

    private fun splitFragment(s: String): Pair<String, String> {
        val i = s.indexOf('#')
        return if (i >= 0) s.substring(0, i) to urlDecode(s.substring(i + 1))
        else s to ""
    }

    /**
     * Percent-decode only. URLDecoder also turns '+' into a space,
     * which corrupts passwords/keys containing a literal '+'.
     */
    fun percentDecode(s: String): String {
        if ('%' !in s) return s
        val out = ByteArrayOutputStream()
        var i = 0
        while (i < s.length) {
            val c = s[i]
            if (c == '%' && i + 2 < s.length) {
                val hex = s.substring(i + 1, i + 3).toIntOrNull(16)
                if (hex != null) { out.write(hex); i += 3; continue }
            }
            out.write(c.toString().toByteArray(Charsets.UTF_8)); i++
        }
        return String(out.toByteArray(), Charsets.UTF_8)
    }

    private fun urlDecode(s: String): String = percentDecode(s)

    /**
     * Split host[:port] (IPv6 in brackets, or bare IPv6 without a
     * port). Returns host to port-or-null; null result = a port was
     * present but invalid (non-numeric / out of range) -> reject
     * the link instead of crashing or silently using a default.
     */
    fun splitHostPort(hostPort: String): Pair<String, Int?>? {
        val hp = hostPort.trim()
        if (hp.startsWith("[")) {
            val close = hp.indexOf(']')
            if (close < 0) return null
            val host = hp.substring(1, close)
            val rest = hp.substring(close + 1)
            if (rest.isEmpty()) return host to null
            if (!rest.startsWith(":")) return null
            val port = rest.substring(1).toIntOrNull() ?: return null
            return if (port in 1..65535) host to port else null
        }
        val colons = hp.count { it == ':' }
        if (colons == 0) return hp to null
        if (colons > 1) return hp to null // bare IPv6, no port
        val host = hp.substringBefore(':')
        val port = hp.substringAfter(':').toIntOrNull() ?: return null
        return if (port in 1..65535) host to port else null
    }

    private fun parseQuery(q: String?): Map<String, String> {
        if (q.isNullOrBlank()) return emptyMap()
        return q.split('&').mapNotNull {
            val kv = it.split('=', limit = 2)
            if (kv.size == 2) urlDecode(kv[0]) to urlDecode(kv[1]) else null
        }.toMap()
    }

    /** scheme://userinfo@host:port?query#name */
    private fun parseUrlStyle(link: String, proto: Protocol, group: String): ServerConfig? {
        val (main, name) = splitFragment(link)
        val afterScheme = main.substringAfter("://")
        val query = afterScheme.substringAfter('?', "")
        // Authority may carry a trailing path (hysteria2://pw@h:443/
        // is common); it is not part of host:port.
        val authority = afterScheme.substringBefore('?')
            .substringBefore('/')
        val userinfo = if ('@' in authority) authority.substringBeforeLast('@') else ""
        val hostPort = if ('@' in authority) authority.substringAfterLast('@') else authority
        val (host, parsedPort) = splitHostPort(hostPort) ?: return null
        val port = parsedPort ?: defaultPort(proto)
        if (host.isBlank() || host.any { it.isWhitespace() }) return null
        val params = parseQuery(query).toMutableMap()
        if (userinfo.isNotBlank()) params["userinfo"] = urlDecode(userinfo)
        if (proto == Protocol.WIREGUARD) {
            // wireguard://<privateKey>@host:port?publickey=...&
            // presharedkey=... — userinfo IS the private key; query
            // keys arrive in varying case, normalize them.
            if (userinfo.isNotBlank())
                params["privateKey"] = urlDecode(userinfo)
            for ((k, v) in parseQuery(query)) {
                when (k.lowercase()) {
                    "publickey" -> params["publicKey"] = v
                    "presharedkey" -> params["presharedKey"] = v
                    "privatekey" -> params["privateKey"] = v
                }
            }
        }
        return ServerConfig(
            id = link.hashCode().toString(), name = name.ifBlank { host },
            protocol = proto, host = host, port = port, group = group,
            raw = link, params = params
        )
    }

    private fun defaultPort(p: Protocol): Int = when (p) {
        Protocol.SOCKS -> 1080; Protocol.HTTP -> 8080; Protocol.WIREGUARD -> 51820
        else -> 443
    }

    private fun b64DecodeLoose(s: String): String? {
        val cleaned = s.trim().replace('-', '+').replace('_', '/')
        val padded = cleaned + "=".repeat((4 - cleaned.length % 4) % 4)
        return try { String(Base64.getDecoder().decode(padded), Charsets.UTF_8) }
        catch (e: Exception) { null }
    }

    /** vmess://base64(json) */
    private fun parseVmess(link: String, group: String): ServerConfig? {
        val json = b64DecodeLoose(link.removePrefix("vmess://")) ?: return null
        fun field(k: String): String =
            Regex(""""$k"\s*:\s*"?([^",}]*)"?""").find(json)?.groupValues?.get(1) ?: ""
        val host = field("add"); if (host.isBlank()) return null
        return ServerConfig(
            id = link.hashCode().toString(),
            name = field("ps").ifBlank { host },
            protocol = Protocol.VMESS, host = host,
            port = field("port").let { rawPort ->
                if (rawPort.isBlank()) 443
                else rawPort.toIntOrNull()
                    ?.takeIf { it in 1..65535 } ?: return null
            },
            group = group, raw = link,
            params = mapOf(
                "id" to field("id"), "aid" to field("aid"), "net" to field("net"),
                "tls" to field("tls"), "sni" to field("sni"), "path" to field("path"),
                "host" to field("host"), "scy" to field("scy")
            )
        )
    }

    /** ss://base64(method:password)@host:port#name  OR  ss://base64(method:password@host:port)#name */
    private fun parseShadowsocks(link: String, group: String): ServerConfig? {
        val (main, name) = splitFragment(link.removePrefix("ss://"))
        val query = main.substringAfter('?', "")
        val body = main.substringBefore('?')
        val decodedUser: String
        val hostPort: String
        if ('@' in body) {
            decodedUser = b64DecodeLoose(body.substringBeforeLast('@'))
                ?: urlDecode(body.substringBeforeLast('@'))
            hostPort = body.substringAfterLast('@')
        } else {
            val all = b64DecodeLoose(body) ?: return null
            if ('@' !in all) return null
            decodedUser = all.substringBeforeLast('@')
            hostPort = all.substringAfterLast('@')
        }
        val (host, port) = splitHostPort(
            hostPort.substringBefore('/')) ?: return null
        if (port == null) return null
        if (host.isBlank() || host.any { it.isWhitespace() }) return null
        val method = decodedUser.substringBefore(':')
        val password = decodedUser.substringAfter(':', "")
        return ServerConfig(
            id = link.hashCode().toString(), name = name.ifBlank { host },
            protocol = Protocol.SHADOWSOCKS, host = host, port = port,
            group = group, raw = link,
            params = parseQuery(query) + mapOf("method" to method, "password" to password)
        )
    }

    /** Subscription body: base64 of newline-separated links, or plain links. */
    fun parseSubscription(body: String, group: String): List<ServerConfig> {
        val trimmed = body.trim()
        val text = if (trimmed.contains("://")) trimmed
            else b64DecodeLoose(trimmed.replace("\n", "")) ?: trimmed
        return parseMany(text, group)
    }

    /** WireGuard .conf */
    fun parseWireGuardConf(text: String, group: String = "Manual",
                           name: String = "WireGuard"): ServerConfig? {
        if (!text.contains("[Interface]") || !text.contains("[Peer]")) return null
        fun kv(key: String): String =
            Regex("""(?im)^\s*$key\s*=\s*(.+)$""").find(text)?.groupValues?.get(1)?.trim() ?: ""
        val endpoint = kv("Endpoint")
        val (host, parsedPort) = splitHostPort(endpoint) ?: return null
        val port = parsedPort ?: 51820
        if (host.isBlank()) return null
        val amnezia = listOf("Jc", "Jmin", "Jmax", "S1", "S2", "H1", "H2", "H3", "H4")
            .any { kv(it).isNotBlank() }
        return ServerConfig(
            id = text.hashCode().toString(), name = name,
            protocol = if (amnezia) Protocol.AMNEZIAWG else Protocol.WIREGUARD,
            host = host, port = port, group = group, raw = text,
            params = mapOf(
                "privateKey" to kv("PrivateKey"), "address" to kv("Address"),
                "dns" to kv("DNS"), "publicKey" to kv("PublicKey"),
                "allowedIps" to kv("AllowedIPs"), "presharedKey" to kv("PresharedKey")
            )
        )
    }

    /** OpenVPN .ovpn */
    fun parseOvpn(text: String, group: String = "Manual",
                  name: String = "OpenVPN"): ServerConfig? {
        val low = text.lowercase()
        if (!low.contains("client") || !low.contains("remote ")) return null
        // remote host [port] [tcp|udp[-client|-server]] — the
        // transport arg on the remote line is common in provider
        // .ovpn files and wins over a generic proto line.
        val remote = Regex(
            """(?im)^\s*remote\s+(\S+)(?:\s+(\d+))?(?:\s+(tcp|udp)(?:-[a-z]+)?)?""")
            .find(text) ?: return null
        val port = remote.groupValues[2].let { rawPort ->
            if (rawPort.isBlank()) 1194
            else rawPort.toIntOrNull()
                ?.takeIf { it in 1..65535 } ?: return null
        }
        val proto = when {
            remote.groupValues[3].isNotBlank() ->
                remote.groupValues[3].lowercase()
            Regex("""(?im)^\s*proto\s+tcp""").containsMatchIn(text) -> "tcp"
            Regex("""(?im)^\s*proto\s+udp""").containsMatchIn(text) -> "udp"
            else -> "udp"
        }
        return ServerConfig(
            id = text.hashCode().toString(), name = name,
            protocol = Protocol.OPENVPN, host = remote.groupValues[1],
            port = port, group = group, raw = text,
            params = mapOf("transport" to proto)
        )
    }

    fun parseAny(text: String, group: String = "Manual"): ServerConfig? =
        parseMany(text, group).firstOrNull()

    private val LINK_SCHEMES = listOf(
        "vless://", "vmess://", "trojan://", "ss://", "hysteria2://",
        "hy2://", "socks5://", "socks://", "wireguard://", "wg://",
        "https://", "http://")

    /**
     * Parse EVERY config in pasted/imported text.
     * BUG FIXED 2026-12-20 (Saeid live test): pasting several links
     * (vless + hysteria2 + ss) produced ONE card whose title was all
     * raw links concatenated, because parseAny fed the whole blob to
     * parseLink and the first '#' fragment swallowed the rest.
     * Now links are split on line breaks AND on scheme boundaries
     * (links pasted back-to-back without newline), each becomes its
     * own profile, duplicates removed. WireGuard .conf / OpenVPN
     * .ovpn blobs and base64 subscription bodies still work.
     */
    fun parseMany(text: String, group: String = "Manual"):
            List<ServerConfig> {
        val t = text.trim()
        if (t.isEmpty()) return emptyList()
        parseWireGuardConf(t, group)?.let { return listOf(it) }
        parseOvpn(t, group)?.let { return listOf(it) }
        // Base64 subscription body (no scheme visible).
        if (!t.contains("://")) {
            val decoded = b64DecodeLoose(t.replace(Regex("\\s"), ""))
            if (decoded != null && decoded.contains("://"))
                return parseMany(decoded, group)
            return emptyList()
        }
        // Split at every scheme start so concatenated links separate.
        val low = t.lowercase()
        val found = mutableListOf<Pair<Int, Int>>() // start to scheme len
        for (scheme in LINK_SCHEMES) {
            var i = low.indexOf(scheme)
            while (i >= 0) {
                found += i to scheme.length
                i = low.indexOf(scheme, i + scheme.length)
            }
        }
        // Drop scheme matches overlapping a longer scheme:
        // "vless://" contains "ss://" at offset 3, which must not
        // split the vless link; back-to-back links still split.
        val starts = mutableListOf<Int>()
        var coveredUntil = -1
        for ((start, len) in found.sortedWith(
                compareBy({ it.first }, { -it.second }))) {
            if (start < coveredUntil) continue
            starts += start
            coveredUntil = start + len
        }
        if (starts.isEmpty())
            return listOfNotNull(parseLink(t.substringBefore('\n').trim(),
                group))
        val sorted = starts
        val out = mutableListOf<ServerConfig>()
        val seen = mutableSetOf<String>()
        for ((idx, start) in sorted.withIndex()) {
            val end = if (idx + 1 < sorted.size) sorted[idx + 1]
                else t.length
            // One link = up to next link / first whitespace break.
            val chunk = t.substring(start, end)
                .substringBefore('\n').substringBefore('\r')
                .trim().trimEnd(',', ';')
            if (chunk.isEmpty()) continue
            val cfg = parseLink(chunk, group) ?: continue
            if (seen.add(cfg.raw)) out += cfg
        }
        return out
    }
}
