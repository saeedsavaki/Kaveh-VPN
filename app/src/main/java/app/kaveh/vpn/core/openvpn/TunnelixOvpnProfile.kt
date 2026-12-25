/*
 * Adapted from Tunnelix 2.3.1 by Wolfix (Wolfix-code/Tunnelix),
 * Copyright (C) 2026 Wolfix.
 *
 * This file is part of Kaveh. It is free software under the
 * GNU General Public License, version 3 or (at your option)
 * any later version. See THIRD_PARTY_NOTICES.md and the
 * bundled GPL-3.0 text for the full licence and attribution.
 *
 * Modifications for Kaveh are marked in the code where the
 * behaviour differs from Tunnelix 2.3.1.
 */

package app.kaveh.vpn.core.openvpn

/** One `remote` line of an OpenVPN profile. */
data class TunnelixOvpnRemote(val host: String, val port: Int, val tcp: Boolean) {
    override fun toString() = "$host:$port/${if (tcp) "TCP" else "UDP"}"
}

/**
 * The subset of an OpenVPN client profile (.ovpn) that the built-in client understands.
 * Unsupported directives that would change the wire protocol make [parse] throw with a readable reason.
 */
class TunnelixOvpnProfile(
    val remotes: List<TunnelixOvpnRemote>,
    val cipher: String,
    val dataCiphers: List<String>,
    val auth: String,
    val ca: String?,
    val cert: String?,
    val key: String?,
    /** 256-byte OpenVPN static key for tls-auth, or null. */
    val tlsAuth: ByteArray?,
    /** key-direction for tls-auth (0, 1 or null = bidirectional). */
    val keyDirection: Int?,
    /** 256-byte OpenVPN static key for tls-crypt, or null. */
    val tlsCrypt: ByteArray?,
    val authUserPass: Boolean,
    /** Inline credentials from an <auth-user-pass> block. */
    val inlineUser: String?,
    val inlinePass: String?,
    /** "lzo" (comp-lzo), "stub", "stub-v2", "lz4", "lz4-v2" or null. */
    val compression: String?,
    val tunMtu: Int?,
    val tlsVersionMin: String?,
    val warnings: List<String>,
    // Kaveh extensions: routing / verification directives the
    // TUN plan and TLS check must honour (Tunnelix ignored them).
    val routes: List<String> = emptyList(),
    val excludedRoutes: List<String> = emptyList(),
    val redirectGatewayV4: Boolean = false,
    val redirectGatewayV6: Boolean = false,
    val routeNopull: Boolean = false,
    val pingSec: Int? = null,
    val pingRestartSec: Int? = null,
    val renegSec: Int? = null,
    /** Default ON: a CA-signed client cert is not a server.
     *  `remote-cert-tls client|none` in an untrusted profile
     *  does not turn this off (see parse). */
    val remoteCertTlsServer: Boolean = true,
    val verifyX509Name: String? = null,
    val verifyX509Type: String? = null,
    val staticChallenge: Boolean = false,
    val dhcpDns: List<String> = emptyList(),
    val dhcpSearchDomains: List<String> = emptyList(),
    val blockIpv6: Boolean = false,
    /** True when the profile carried an explicit
     *  data-ciphers/ncp-ciphers list: IV_CIPHERS must then
     *  advertise exactly that list — the legacy/fallback
     *  cipher is NOT added back (downgrade). */
    val dataCiphersRestricted: Boolean = false,
    /** pull-filter rules in profile order:
     *  (accept|ignore|reject, prefix). First match wins. */
    val pullFilters: List<Pair<String, String>> = emptyList(),
) {
    val firstRemote get() = remotes.first()
    val hasClientCert get() = cert != null && key != null

    fun describe(): String = buildString {
        append(remotes.joinToString { it.toString() })
        append(" · ").append(dataCiphers.firstOrNull() ?: cipher)
        if (tlsCrypt != null) append(" · tls-crypt") else if (tlsAuth != null) append(" · tls-auth")
        if (authUserPass) append(" · user/password")
    }

    companion object {
        val SUPPORTED_CIPHERS = listOf("AES-256-GCM", "AES-128-GCM", "AES-192-GCM", "CHACHA20-POLY1305", "AES-256-CBC", "AES-128-CBC", "AES-192-CBC")
        val SUPPORTED_AUTH = listOf("SHA1", "SHA256", "SHA384", "SHA512", "MD5")

        /** Quick check used by import: does this text look like an OpenVPN profile at all? */
        fun looksLike(text: String) = Regex("(?m)^\\s*remote\\s+\\S+").containsMatchIn(text) &&
            (text.contains("<ca>") || Regex("(?m)^\\s*(client|tls-client|dev\\s+tun)").containsMatchIn(text))

        fun parse(text: String): TunnelixOvpnProfile {
            val blocks = HashMap<String, String>()
            val lines = ArrayList<String>()
            var cur: String? = null
            val sb = StringBuilder()
            for (raw in text.replace("\r", "").lines()) {
                val l = raw.trim()
                if (cur != null) {
                    if (l.equals("</$cur>", true)) {
                        // <auth-user-pass> is positional (line 1
                        // user, line 2 password): trimming the
                        // block ate the empty username line of a
                        // password-only account and promoted the
                        // password to username. Keep it raw;
                        // only CR/LF are stripped, per line.
                        blocks[cur] = if (cur == "auth-user-pass")
                            sb.toString() else sb.toString().trim()
                        cur = null; sb.setLength(0)
                    }
                    else sb.append(raw).append('\n')
                    continue
                }
                val open = Regex("^<([a-z0-9-]+)>$", RegexOption.IGNORE_CASE).find(l)
                if (open != null) { cur = open.groupValues[1].lowercase(); continue }
                if (l.isEmpty() || l.startsWith("#") || l.startsWith(";")) continue
                lines += l
            }
            val warnings = ArrayList<String>()
            var defPort = 1194
            var defTcp = false
            data class R(val host: String, val port: Int?, val tcp: Boolean?)
            val rs = ArrayList<R>()
            // Modern NCP-only profiles carry no cipher
            // line; OpenVPN 2.5+ defaults to AES-256-GCM,
            // not the ancient BF-CBC that used to throw.
            var cipher = "AES-256-GCM"
            var dataCiphers = emptyList<String>()
            var auth = "SHA1"
            var keyDir: Int? = null
            var aup = false
            var comp: String? = null
            var tunMtu: Int? = null
            var tlsMin: String? = null
            var caFile: String? = null
            var certFile: String? = null
            var keyFile: String? = null
            var tlsAuthFile: String? = null
            var tlsCryptFile: String? = null
            var cipherExplicit = false
            var fallbackCipher: String? = null
            val routes = ArrayList<String>()
            val excludedRoutes = ArrayList<String>()
            var redirectV4 = false; var redirectV6 = false
            var routeNopull = false
            var pingSec: Int? = null; var pingRestartSec: Int? = null
            var renegSec: Int? = null
            var remoteCertTlsServer = true // default on; client/none cannot disable
            var verifyName: String? = null; var verifyType: String? = null
            var staticChallenge = false
            val dhcpDns = ArrayList<String>()
            val dhcpDomains = ArrayList<String>()
            var blockIpv6 = false
            val pullFilters = ArrayList<Pair<String, String>>()
            fun prefixOf(mask: String?): Int? {
                if (mask == null) return null
                if (!mask.contains('.')) return mask.toIntOrNull()?.takeIf { it in 0..32 }
                val bits = mask.split('.').map { it.toIntOrNull() ?: return null }
                if (bits.size != 4 || bits.any { it !in 0..255 }) return null
                val v = bits.fold(0L) { acc, b -> (acc shl 8) or b.toLong() }
                val inv = v.inv() and 0xFFFFFFFFL
                if (inv and (inv + 1) != 0L) return null
                return java.lang.Long.bitCount(v)
            }
            // OpenVPN route.c is_route_parm_defined():
            // "default" in any slot means unspecified.
            // network=default is therefore invalid (no
            // network), netmask=default is the host mask
            // (/32), gateway=default is the VPN gateway
            // (normal tunnel route), metric=default is 0.
            // route-ipv6 has no netmask slot at all:
            // route-ipv6 prefix [gateway] [metric], so a
            // second arg of "default"/net_gateway/an IPv6
            // gateway means a /128 host route. A bare
            // numeric second arg is kept as a prefix
            // extension some profiles emit.
            fun routeEntry(host: String?, mask: String?, v6: Boolean): String? {
                if (host == null) return null
                if (host == "default") throw IllegalArgumentException(
                    "Invalid route network 'default' in OpenVPN profile")
                if (host.contains('/')) {
                    val pfx = host.substringAfter('/')
                        .toIntOrNull()
                    val max = if (v6) 128 else 32
                    if (pfx == null || pfx !in 0..max)
                        throw IllegalArgumentException(
                            "Invalid route '$host' in OpenVPN profile")
                    return host
                }
                // Invalid mask must fail clean: defaulting
                // to /32 leaked the rest of the intended
                // network direct in a split profile.
                val p = if (v6) {
                    if (mask == null || mask == "default" ||
                        mask == "net_gateway" ||
                        mask.contains(':')) 128
                    else mask.toIntOrNull()
                        ?.takeIf { it in 0..128 }
                        ?: throw IllegalArgumentException(
                            "Invalid route-ipv6 mask '$mask'")
                } else {
                    if (mask == null || mask == "default") 32
                    else prefixOf(mask)
                        ?: throw IllegalArgumentException(
                            "Invalid route mask '$mask'")
                }
                return "$host/$p"
            }
            // Excluded only when net_gateway sits in the
            // gateway slot (v4: arg 3; v6: arg 2, or arg 3
            // after the numeric-prefix extension) -- a
            // "default" gateway is the VPN gateway.
            fun routeExcluded(a: List<String>, v6: Boolean): Boolean {
                val gw = if (!v6) a.getOrNull(3)
                    else if (a.getOrNull(1)?.contains('/') == false &&
                        a.getOrNull(2)?.toIntOrNull()
                            ?.let { it in 0..128 } == true)
                        a.getOrNull(3)
                    else a.getOrNull(2)
                return gw == "net_gateway"
            }
            fun protoTcp(p: String): Boolean = when {
                p.lowercase().startsWith("tcp") -> true
                p.lowercase().startsWith("udp") -> false
                else -> throw IllegalArgumentException(
                    "Unsupported proto '$p' in OpenVPN profile")
            }
            fun validPort(v: String?, what: String): Int? {
                if (v == null) return null
                val n = v.toIntOrNull()
                if (n == null || n !in 1..65535)
                    throw IllegalArgumentException(
                        "Invalid $what port '$v' in OpenVPN profile")
                return n
            }
            for (l in lines) {
                val a = splitArgs(l)
                if (a.isEmpty()) continue
                val v = a.getOrNull(1)
                // --directive spelling (bug 14): OpenVPN
                // accepts leading dashes; they were ignored.
                when (a[0].lowercase().trimStart('-')) {
                    "remote" -> if (v != null) {
                        // remote host [port] [proto]: a proto in
                        // the port slot is accepted, anything
                        // else non-numeric / out of range is a
                        // hard error (it used to silently become
                        // the default port / UDP).
                        val p2 = a.getOrNull(2)
                        val p3 = a.getOrNull(3)
                        when {
                            p2 == null -> rs += R(v, null, null)
                            p2.lowercase().startsWith("tcp") ||
                                p2.lowercase().startsWith("udp") ->
                                rs += R(v, null, protoTcp(p2))
                            else -> rs += R(v, validPort(p2, "remote"),
                                p3?.let { protoTcp(it) })
                        }
                    }
                    "proto" -> if (v != null) defTcp = protoTcp(v)
                    "port", "rport" -> validPort(v, a[0].lowercase())?.let { defPort = it }
                    "cipher" -> if (v != null) { cipher = v.uppercase(); cipherExplicit = true }
                    "data-ciphers", "ncp-ciphers" -> if (v != null) dataCiphers = v.split(':').map { it.trim().trimEnd('?').uppercase() }.filter { it.isNotEmpty() }
                    "auth" -> if (v != null) auth = v.uppercase()
                    "key-direction" -> {
                        val kd = v?.toIntOrNull()
                        if (kd != 0 && kd != 1)
                            throw IllegalArgumentException(
                                "Invalid key-direction: $v")
                        keyDir = kd
                    }
                    "auth-user-pass" -> aup = true
                    "comp-lzo" -> comp =
                        if (v?.lowercase() == "no") null
                        else "lzo"
                    "compress" -> comp = when (v?.lowercase()) { null, "" -> "stub"; "stub", "stub-v2", "lz4", "lz4-v2", "lzo" -> v.lowercase(); else -> "stub" }
                    "tun-mtu" -> tunMtu = v?.toIntOrNull()
                    "tls-version-min" -> tlsMin = v
                    "dev" -> if (v != null && v.lowercase().startsWith("tap")) throw IllegalArgumentException("TAP (layer-2) profiles are not supported – only 'dev tun'")
                    "dev-type" -> if (v?.lowercase() == "tap") throw IllegalArgumentException("TAP (layer-2) profiles are not supported – only 'dev tun'")
                    "secret" -> throw IllegalArgumentException("Static-key (non-TLS) OpenVPN profiles are not supported")
                    "tls-auth" -> { if (v != null && v != "[inline]") tlsAuthFile = v; a.getOrNull(2)?.toIntOrNull()?.let { keyDir = it } }
                    "tls-crypt" -> if (v != null && v != "[inline]") tlsCryptFile = v
                    "tls-crypt-v2" -> throw IllegalArgumentException("tls-crypt-v2 is not supported")
                    "ca" -> if (v != null && v != "[inline]") caFile = v
                    "cert" -> if (v != null && v != "[inline]") certFile = v
                    "key" -> if (v != null && v != "[inline]") keyFile = v
                    "pkcs12" -> if (v != null && v != "[inline]")
                        throw IllegalArgumentException(
                            "pkcs12 file profiles are not supported – export inline <ca>/<cert>/<key>")
                    "fragment" -> warnings += "'fragment' is ignored"
                    // Kaveh extensions (see profile fields).
                    "route" -> routeEntry(v, a.getOrNull(2), false)?.let {
                        if (routeExcluded(a, false)) excludedRoutes += it else routes += it }
                    "route-ipv6" -> routeEntry(v, a.getOrNull(2), true)?.let {
                        if (routeExcluded(a, true)) excludedRoutes += it else routes += it }
                    "redirect-gateway" -> {
                        redirectV4 = true
                        if (a.any { it == "ipv6" }) redirectV6 = true
                        if (a.any { it == "block-local" }) warnings += "'redirect-gateway block-local' is ignored"
                    }
                    "route-nopull" -> routeNopull = true
                    "keepalive" -> {
                        pingSec = v?.toIntOrNull()
                        pingRestartSec =
                            a.getOrNull(2)?.toIntOrNull()
                    }
                    "ping" -> pingSec = v?.toIntOrNull()
                    "ping-restart" -> pingRestartSec = v?.toIntOrNull()
                    "reneg-sec" -> renegSec = v?.toIntOrNull()
                    "remote-cert-tls" -> if (v?.lowercase() != "server")
                        warnings += "'remote-cert-tls $v' ignored – server certificate identity check stays on"
                    "ns-cert-type" -> if (v?.lowercase() != "server")
                        warnings += "'ns-cert-type $v' ignored – server certificate identity check stays on"
                    "verify-x509-name" -> {
                        // Nord shape: CN=de978.nordvpn.com
                        if (v != null && v.startsWith("CN=", true)) {
                            verifyName = v.substring(3)
                            verifyType = a.getOrNull(2) ?: "name"
                        } else { verifyName = v; verifyType = a.getOrNull(2) }
                    }
                    "tls-remote" -> { verifyName = v; verifyType = "name" }
                    "static-challenge" -> staticChallenge = true
                    "block-ipv6" -> blockIpv6 = true
                    "dhcp-option" -> when (v?.uppercase()) {
                        "DNS", "DNS6" -> a.getOrNull(2)?.let { dhcpDns += it }
                        "DOMAIN", "DOMAIN-SEARCH" -> a.getOrNull(2)?.let { dhcpDomains += it }
                        else -> warnings += "dhcp-option $v is ignored"
                    }
                    "data-ciphers-fallback" -> if (v != null)
                        fallbackCipher = v.uppercase()
                    // allow-compression only PERMITS a pushed
                    // compression; mapping asym->"stub" enabled
                    // IV_COMP_STUB framing against servers that
                    // never negotiated it (every VPN Gate
                    // profile carries the line). Only explicit
                    // comp-lzo/compress or a PUSH enables it.
                    "allow-compression" -> if (v?.lowercase() == "no") comp = null
                    "pull-filter" -> {
                        val act = v?.lowercase()
                        val pat = a.getOrNull(2)
                        if (act in listOf("accept", "ignore",
                                "reject") && !pat.isNullOrEmpty())
                            pullFilters += act!! to pat
                        else warnings +=
                            "'pull-filter $v' is invalid and ignored"
                    }
                    "http-proxy", "socks-proxy" -> warnings += "'${a[0]}' in the profile is ignored – use the app's upstream proxy setting"
                }
            }
            // <connection> blocks carry remote/proto/port;
            // they used to be swallowed as a generic block
            // and the profile died with "No remote".
            blocks["connection"]?.lines()?.forEach { rawLine ->
                val a = splitArgs(rawLine.trim())
                if (a.isEmpty()) return@forEach
                val v = a.getOrNull(1)
                when (a[0].lowercase().trimStart('-')) {
                    "remote" -> if (v != null) {
                        val p2 = a.getOrNull(2)
                        val p3 = a.getOrNull(3)
                        when {
                            p2 == null -> rs += R(v, null, null)
                            p2.lowercase().startsWith("tcp") ||
                                p2.lowercase().startsWith("udp") ->
                                rs += R(v, null, protoTcp(p2))
                            else -> rs += R(v,
                                validPort(p2, "remote"),
                                p3?.let { protoTcp(it) })
                        }
                    }
                    "proto" -> if (v != null) defTcp = protoTcp(v)
                    "port", "rport" ->
                        validPort(v, a[0].lowercase())
                            ?.let { defPort = it }
                }
            }
            if (blocks.containsKey("tls-auth") &&
                blocks.containsKey("tls-crypt"))
                throw IllegalArgumentException(
                    "Profile has both tls-auth and tls-crypt")
            if (rs.isEmpty()) throw IllegalArgumentException("No 'remote' line in the profile")
            if (blocks.containsKey("tls-crypt-v2")) throw IllegalArgumentException("tls-crypt-v2 is not supported")
            // External key/cert files cannot be read here.
            // Proceeding without them silently dropped
            // tls-auth/tls-crypt wrapping, CA verification or
            // client-cert auth — abort instead, unless the
            // same material is also inline.
            fun externalAbort(directive: String, file: String?, block: String) {
                if (file != null && !blocks.containsKey(block))
                    throw IllegalArgumentException(
                        "$directive refers to an external file ($file) – paste it inline as <$block>")
            }
            externalAbort("ca", caFile, "ca")
            externalAbort("cert", certFile, "cert")
            externalAbort("key", keyFile, "key")
            externalAbort("tls-auth", tlsAuthFile, "tls-auth")
            externalAbort("tls-crypt", tlsCryptFile, "tls-crypt")
            val remotes = rs.map { TunnelixOvpnRemote(it.host, it.port ?: defPort, it.tcp ?: defTcp) }.distinct()
            val key = blocks["key"]
            if (key != null && key.contains("ENCRYPTED")) throw IllegalArgumentException("Password-protected private keys are not supported – export the key without a passphrase")
            fun normCipher(c: String) =
                if (c == "CHACHA20POLY1305") "CHACHA20-POLY1305" else c
            val restricted = dataCiphers.isNotEmpty()
            // With an explicit data-ciphers list the fallback /
            // legacy cipher is not advertised and cannot rescue
            // an all-unsupported list. Without one, the legacy
            // cipher (or fallback) is the profile's cipher.
            if (!cipherExplicit && fallbackCipher != null)
                cipher = fallbackCipher!!
            val advertised = if (restricted)
                dataCiphers.map(::normCipher).distinct()
            else listOf(normCipher(cipher))
            if (advertised.none { it in SUPPORTED_CIPHERS })
                throw IllegalArgumentException("Unsupported cipher: ${advertised.joinToString()} (supported: ${SUPPORTED_CIPHERS.joinToString()})")
            if (auth !in SUPPORTED_AUTH) throw IllegalArgumentException("Unsupported auth digest $auth")
            // Positional, spaces kept: an empty first line is
            // a password-only account (password on line 2),
            // and leading/trailing spaces in the password are
            // part of the credential. lines() already split
            // on LF; strip a trailing CR per line only.
            val inline = blocks["auth-user-pass"]
                ?.let { raw ->
                    if (raw.isEmpty()) null
                    // Drop the one trailing LF the block
                    // writer added after the last line, so a
                    // user-only block keeps inlinePass=null
                    // (cfg password fallback) instead of "".
                    else raw.removeSuffix("\n").split('\n')
                        .map { it.removeSuffix("\r") }
                }
            return TunnelixOvpnProfile(
                remotes = remotes, cipher = normCipher(cipher), dataCiphers = advertised.filter { it in SUPPORTED_CIPHERS }, auth = auth,
                ca = blocks["ca"], cert = blocks["cert"], key = key,
                tlsAuth = blocks["tls-auth"]?.let { staticKey(it) }, keyDirection = keyDir,
                tlsCrypt = blocks["tls-crypt"]?.let { staticKey(it) },
                authUserPass = aup ||
                    blocks.containsKey("auth-user-pass"),
                inlineUser = inline?.getOrNull(0),
                inlinePass = inline?.getOrNull(1),
                compression = comp, tunMtu = tunMtu, tlsVersionMin = tlsMin, warnings = warnings,
                routes = routes.distinct(), excludedRoutes = excludedRoutes.distinct(),
                redirectGatewayV4 = redirectV4, redirectGatewayV6 = redirectV6,
                routeNopull = routeNopull, pingSec = pingSec,
                pingRestartSec = pingRestartSec, renegSec = renegSec,
                remoteCertTlsServer = remoteCertTlsServer,
                verifyX509Name = verifyName, verifyX509Type = verifyType,
                staticChallenge = staticChallenge, dhcpDns = dhcpDns.distinct(),
                dhcpSearchDomains = dhcpDomains.distinct(), blockIpv6 = blockIpv6,
                dataCiphersRestricted = restricted,
                pullFilters = pullFilters,
            )
        }

        /** pull-filter decision for one pushed option:
         *  first prefix match wins; no match = accept.
         *  Pure, tested. */
        /** Pull-filter rules from raw profile text
         *  (outside inline blocks), same tokenising as
         *  parse(). Engines auto-add checks must use this
         *  + pullFilterDecision, not regex (bug 15:
         *  quoted/short-prefix/accept-first rules bypassed
         *  the regex and our redirect/DNS defeated the
         *  profile's split intent). */
        fun pullFiltersOf(text: String):
                List<Pair<String, String>> {
            val out = ArrayList<Pair<String, String>>()
            var block: String? = null
            for (raw in text.lineSequence()) {
                val t = raw.trim()
                if (block != null) {
                    if (t.equals("</$block>", true))
                        block = null
                    continue
                }
                val open = Regex("^<([A-Za-z0-9_-]+)>$")
                    .matchEntire(t)?.groupValues?.get(1)
                    ?.lowercase()
                if (open != null && open != "connection") {
                    block = open; continue
                }
                val a = splitArgs(t)
                if (a.size >= 3 &&
                    a[0].lowercase().trimStart('-') ==
                        "pull-filter") {
                    val act = a[1].lowercase()
                    if (act in listOf("accept", "ignore",
                            "reject"))
                        out += act to a[2]
                }
            }
            return out
        }

        /** route-nopull ignores pushed routes AND dhcp
         *  options (OpenVPN man), bug 16. Pure. */
        fun routeNopullIgnores(option: String): Boolean {
            val head = option.trimStart()
                .substringBefore(' ').lowercase()
                .trimStart('-')
            return head in setOf("route", "route-ipv6",
                "redirect-gateway", "dhcp-option")
        }

        fun pullFilterDecision(
                filters: List<Pair<String, String>>,
                option: String): String {
            for ((act, pat) in filters)
                if (option.startsWith(pat)) return act
            return "accept"
        }

        /** Parses an "OpenVPN Static key V1" block (hex) into its 256 bytes. */
        fun staticKey(block: String): ByteArray {
            val hex = block.lines().map { it.trim() }.filter { it.isNotEmpty() && !it.startsWith("-----") && !it.startsWith("#") }.joinToString("")
            if (hex.length != 512 || !hex.all { it.isDigit() || it.lowercaseChar() in 'a'..'f' }) throw IllegalArgumentException("Invalid OpenVPN static key")
            return ByteArray(256) { i -> hex.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
        }

        private fun splitArgs(l: String): List<String> {
            // Inline comments (# / ;) outside quotes end the
            // directive: "remote h 1194 # tcp" must not parse
            // the comment as the proto, "proto udp ; x" neither.
            // A # glued to a token (host#frag) is kept.
            val out = ArrayList<String>(); val sb = StringBuilder(); var q: Char? = null
            var prevWs = true
            for (c in l) {
                when {
                    q != null -> { if (c == q) q = null else sb.append(c); prevWs = false }
                    c == '"' || c == '\'' -> { q = c; prevWs = false }
                    (c == '#' || c == ';') && prevWs -> break
                    c.isWhitespace() -> {
                        if (sb.isNotEmpty()) { out += sb.toString(); sb.setLength(0) }
                        prevWs = true
                    }
                    else -> { sb.append(c); prevWs = false }
                }
            }
            if (sb.isNotEmpty()) out += sb.toString()
            return out
        }
    }
}
