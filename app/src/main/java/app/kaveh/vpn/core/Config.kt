package app.kaveh.vpn.core

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.net.IDN
import java.net.InetAddress
import java.security.MessageDigest
import java.util.Base64
import java.util.zip.GZIPInputStream

enum class Protocol(val label: String) {
    VLESS("VLESS"), VMESS("VMess"), TROJAN("Trojan"), SHADOWSOCKS("Shadowsocks"),
    HYSTERIA2("Hysteria2"), WIREGUARD("WireGuard"), AMNEZIAWG("WireGuard Amnezia"),
    SOCKS("SOCKS"), HTTP("HTTP"), SSTP("SSTP"), L2TP("L2TP"),
    OPENVPN("OpenVPN"), OPENCONNECT("OpenConnect"),
    // WARP MASQUE (CONNECT-IP h3/h2) rides the Xray core's
    // native masque outbound; see core/masque/MasqueXray.kt.
    MASQUE("WARP MASQUE"), UNKNOWN("Unknown")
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
    // System-generated WARP node (Store.kt column). Set by
    // the WARP wizard builders (core/Warp.kt); lets refresh
    // tell its own cards from hand-made ones.
    val isWarpGenerated: Boolean = false,
    // Per-config usage stats (Saeid item 5): persisted across sessions.
    // Real counters wire up with the engine connection (phase 2);
    // until then these stay at recorded values, never invented.
    val usedBytes: Long = 0,
    val avgSpeedMbps: Double? = null,
    val sessions: Int = 0,
    /** Last test verdict, separate from [pingMs]: true =
     *  server answered (with or without an honest RTT
     *  number), false = tested dead, null = untested.
     *  A multi-round-trip probe (SSTP Call Connect,
     *  OpenConnect gate, SOCKS auth) proves liveness but
     *  its elapsed time is NOT a ping, so it records
     *  alive=true with pingMs=null instead of inventing
     *  a number. UI shows alive-without-number as such. */
    val alive: Boolean? = null,
) {
    /** Composite identity: same link (same id) in two
     *  sections is TWO configs (different credentials can
     *  ride each copy). Every UI/service reference —
     *  selected, connected, test results, dead set, chain,
     *  usage — must use this key, never id alone, or the
     *  first copy silently wins everywhere. Base64url
     *  group: no comma/space, safe for ChainCodec/prefs. */
    val key: String get() =
        java.util.Base64.getUrlEncoder().withoutPadding()
            .encodeToString(group.toByteArray(Charsets.UTF_8)) +
            "~" + id

    /** Match a stored reference: composite key, or a
     *  legacy bare id from before composite identity. */
    fun matchesRef(ref: String?): Boolean =
        ref != null && (key == ref || id == ref)

    /** City only in UI (Saeid: country names do not appear). */
    val displayLocation: String get() = city.ifBlank { name }

    /** OpenVPN UDP/TCP shown separately: ping tests differ. */
    val displayProtocolLabel: String get() =
        if (protocol == Protocol.OPENVPN)
            "OpenVPN " + (params["transport"] ?: "udp").uppercase()
        else protocol.label
}

/**
 * Minimal strict JSON parser/serializer (no org.json: unit
 * tests run on the JVM where the Android stub throws, and a
 * regex "parser" truncated VMess values at the first comma —
 * alpn "h2,http/1.1", host "a.com,b.com", path "/ws?x=1,y=2"
 * all lost their tail). Values: Map/List/String/JsonNumber/
 * Boolean/null. Strict grammar: trailing commas, single
 * quotes, unquoted keys, leading-zero numbers and raw
 * control characters in strings are rejected, so a value
 * that parses here re-serializes to JSON the core accepts.
 */
internal object MiniJson {
    data class JsonNumber(val raw: String)

    fun parse(text: String): Any? {
        // sing-box subscriptions routinely exceed 2 MB; the
        // subscription layer caps bodies at 16 MB, so the JSON
        // cap matches it instead of silently importing zero.
        if (text.length > 16_000_000) return null
        val p = Parser(text)
        return try {
            p.ws()
            val v = p.value(0)
            p.ws()
            if (p.atEnd()) v else null
        } catch (e: Exception) { null }
    }

    /** Parse and require a JSON object, or null. */
    fun parseObject(text: String): Map<String, Any?>? =
        parse(text) as? Map<String, Any?>

    fun stringify(v: Any?): String = buildString { write(v) }

    private fun StringBuilder.write(v: Any?) {
        when (v) {
            null -> append("null")
            is Boolean -> append(v.toString())
            is JsonNumber -> append(v.raw)
            is Number -> append(v.toString())
            is String -> {
                append('"')
                for (c in v) when (c) {
                    '"' -> append("\\\"")
                    '\\' -> append("\\\\")
                    '\n' -> append("\\n")
                    '\r' -> append("\\r")
                    '\t' -> append("\\t")
                    '\b' -> append("\\b")
                    '\u000C' -> append("\\f")
                    else -> if (c < ' ')
                        append("\\u%04x".format(c.code))
                        else append(c)
                }
                append('"')
            }
            is Map<*, *> -> {
                append('{')
                var first = true
                for ((k, value) in v) {
                    if (!first) append(',')
                    first = false
                    write(k.toString()); append(':'); write(value)
                }
                append('}')
            }
            is List<*> -> {
                append('[')
                v.forEachIndexed { i, item ->
                    if (i > 0) append(',')
                    write(item)
                }
                append(']')
            }
            else -> write(v.toString())
        }
    }

    private class Parser(private val s: String) {
        private var i = 0
        fun atEnd() = i >= s.length
        fun ws() { while (i < s.length && s[i] in " \t\n\r") i++ }
        private fun fail(): Nothing =
            throw IllegalArgumentException("json")
        private fun peek(): Char =
            if (i < s.length) s[i] else fail()

        fun value(depth: Int): Any? {
            if (depth > 64) fail()
            return when (peek()) {
                '{' -> obj(depth)
                '[' -> arr(depth)
                '"' -> string()
                't' -> lit("true", true)
                'f' -> lit("false", false)
                'n' -> lit("null", null)
                else -> number()
            }
        }

        private fun lit(word: String, v: Any?): Any? {
            if (!s.startsWith(word, i)) fail()
            i += word.length
            return v
        }

        private fun obj(depth: Int): Map<String, Any?> {
            i++ // {
            val out = LinkedHashMap<String, Any?>()
            ws()
            if (peek() == '}') { i++; return out }
            while (true) {
                ws()
                if (peek() != '"') fail()
                val key = string()
                ws()
                if (peek() != ':') fail()
                i++; ws()
                out[key] = value(depth + 1)
                ws()
                when (peek()) {
                    ',' -> i++
                    '}' -> { i++; return out }
                    else -> fail()
                }
            }
        }

        private fun arr(depth: Int): List<Any?> {
            i++ // [
            val out = mutableListOf<Any?>()
            ws()
            if (peek() == ']') { i++; return out }
            while (true) {
                ws()
                out += value(depth + 1)
                ws()
                when (peek()) {
                    ',' -> i++
                    ']' -> { i++; return out }
                    else -> fail()
                }
            }
        }

        fun string(): String {
            i++ // opening quote
            val out = StringBuilder()
            while (true) {
                if (i >= s.length) fail()
                val c = s[i++]
                when {
                    c == '"' -> return out.toString()
                    c < ' ' -> fail()
                    c == '\\' -> {
                        if (i >= s.length) fail()
                        when (val e = s[i++]) {
                            '"' -> out.append('"')
                            '\\' -> out.append('\\')
                            '/' -> out.append('/')
                            'b' -> out.append('\b')
                            'f' -> out.append('\u000C')
                            'n' -> out.append('\n')
                            'r' -> out.append('\r')
                            't' -> out.append('\t')
                            'u' -> {
                                val hex = s.substring(i,
                                    minOf(i + 4, s.length))
                                if (hex.length < 4 ||
                                    hex.any { it !in
                                        "0123456789abcdefABCDEF" })
                                    fail()
                                i += 4
                                out.append(hex.toInt(16).toChar())
                            }
                            else -> fail()
                        }
                    }
                    else -> out.append(c)
                }
            }
        }

        private fun number(): JsonNumber {
            val start = i
            if (peek() == '-') i++
            if (i >= s.length) fail()
            when {
                s[i] == '0' -> i++
                s[i] in '1'..'9' ->
                    while (i < s.length && s[i].isDigit()) i++
                else -> fail()
            }
            if (i < s.length && s[i] == '.') {
                i++
                if (i >= s.length || !s[i].isDigit()) fail()
                while (i < s.length && s[i].isDigit()) i++
            }
            if (i < s.length && (s[i] == 'e' || s[i] == 'E')) {
                i++
                if (i < s.length && (s[i] == '+' || s[i] == '-'))
                    i++
                if (i >= s.length || !s[i].isDigit()) fail()
                while (i < s.length && s[i].isDigit()) i++
            }
            return JsonNumber(s.substring(start, i))
        }
    }
}

object ConfigParser {

    /** Stable config id: first 16 hex chars of SHA-256(raw).
     *  String.hashCode() collided across different links and
     *  produced negative ids; ids key stored configs/chain
     *  selection, so collisions silently mixed profiles up. */
    fun stableId(raw: String): String =
        MessageDigest.getInstance("SHA-256")
            .digest(raw.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }.take(16)

    /** Query keys whose canonical spelling the builder reads.
     *  Links arrive with SECURITY=, ServiceName=, PBK= ... and
     *  were silently ignored (case-sensitive map). Values are
     *  never touched, only known keys are canonicalised. */
    private val KNOWN_KEYS = listOf(
        "security", "type", "pbk", "sid", "sni", "host", "path",
        "flow", "fp", "alpn", "serviceName", "headerType",
        "authority", "extra", "spx", "publicKey", "shortId",
        "obfs", "obfs-password", "insecure", "mport", "plugin",
        "hop-interval",
        "method", "password", "address", "mtu", "reserved",
        "dns", "allowedIPs", "persistentKeepalive", "privateKey",
        "presharedKey", "mode", "multiMode", "encryption",
        // Core-26 share-link keys the builder now honours;
        // without canonicalisation PCS=/VCN=/PQV= were dropped.
        "pcs", "vcn", "ech", "echConfigList", "pqv",
        "mldsa65Verify", "fm", "packetEncoding", "seed",
        "quicSecurity", "key", "downloadSettings",
        "up", "down", "upmbps", "downmbps", "pinSHA256",
        // VMess AEAD / Hy2 / SOCKS spellings that used to be
        // dropped when their case differed (NET=, TLS=, AID=,
        // SCY=, HopInterval=, UserName=).
        "net", "tls", "aid", "scy", "hopInterval", "username",
        "detour", "dialerProxy", "socksVersion", "maxEarlyData",
        "disable_sni", "disableSni",
        "earlyDataHeaderName"
    ).associateBy { it.lowercase() }

    /** Query aliases that mean SNI in other clients' links. */
    private val KEY_ALIASES = mapOf(
        "peer" to "sni", "servername" to "sni",
        "server_name" to "sni", "dialer-proxy" to "dialerProxy",
        "hop_interval" to "hop-interval",
        "packet-encoding" to "packetEncoding",
        // Kebab-case spellings other clients emit; without
        // these the gRPC service name / early-data settings
        // were silently dropped.
        "service-name" to "serviceName",
        "header-type" to "headerType",
        "max-early-data" to "maxEarlyData",
        "early-data-header-name" to "earlyDataHeaderName",
        "allowinsecure" to "insecure",
    )

    /** Markdown `[name](vless://…)` leaves a trailing `)`
     *  glued to the link (fragment name or last query value).
     *  Drop trailing parens only while they are unbalanced,
     *  so a name legitimately ending in "(1)" survives. */
    internal fun stripMarkdownParen(s: String): String {
        // Single pass: the old loop recounted every paren
        // and re-copied the string per dropped ')', which
        // is quadratic on a pasted blob ending in many ')'.
        val out = s.trim()
        var excess = 0
        for (c in out) when (c) {
            '(' -> excess--
            ')' -> excess++
        }
        if (excess <= 0) return out
        var end = out.length
        while (excess > 0 && end > 0 && out[end - 1] == ')') {
            end--; excess--
            while (end > 0 && out[end - 1].isWhitespace()) end--
        }
        return out.substring(0, end)
    }

    fun parseLink(link: String, group: String = "Manual"): ServerConfig? {
        // A link pasted with chat text after it on the same
        // line ("vless://…?security=tls بزن روش") glued the
        // text into the last query value and the builder then
        // rejected security="tls بزن روش". Whitespace BEFORE
        // the fragment ends the link; whitespace inside the
        // fragment is part of the (unencoded) name and stays.
        val trimmedLink = link.trim()
        val wsAt = trimmedLink.indexOfFirst { it.isWhitespace() }
        val hashAt = trimmedLink.indexOf('#')
        val cut = if (wsAt >= 0 && (hashAt < 0 || wsAt < hashAt))
            trimmedLink.substring(0, wsAt) else trimmedLink
        val raw = stripMarkdownParen(cut)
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
            t.startsWith("vmess://") ->
                // AEAD form vmess://uuid@host:port?query#name has
                // an '@'; the legacy form is base64(JSON) and the
                // base64 alphabet contains no '@'.
                if ('@' in t.removePrefix("vmess://")
                        .substringBefore('#'))
                    parseUrlStyle(t, Protocol.VMESS, group)
                else parseVmess(t, group)
            t.startsWith("ss://") ||
                t.startsWith("shadowsocks://") ->
                parseShadowsocks(t, group)
            t.startsWith("socks://") || t.startsWith("socks5://") ||
                t.startsWith("socks5h://") ||
                t.startsWith("socks4://") ||
                t.startsWith("socks4a://") ->
                parseUrlStyle(t, Protocol.SOCKS, group)
            t.startsWith("http://") || t.startsWith("https://") ->
                parseUrlStyle(t, Protocol.HTTP, group)
            t.startsWith("wireguard://") || t.startsWith("wg://") ->
                parseUrlStyle(t, Protocol.WIREGUARD, group)
            t.startsWith("masque://") -> parseMasque(t, group)
            else -> null
        }
    }

    /** masque:// WARP node link (LxBox shape, spec 3.3):
     *  parsed by MasqueConfig, stored in the same params the
     *  WARP wizard writes so test/connect share one path. */
    private fun parseMasque(link: String, group: String):
            ServerConfig? {
        val cfg = try {
            app.kaveh.vpn.core.masque.MasqueConfig.parseUri(link)
        } catch (e: Exception) { return null }
        val name = splitFragment(link).second
            .ifBlank { "🔥🎭 WARP (MASQUE)" }
        val params = linkedMapOf(
            "warpTransport" to "masque",
            "privateKey" to cfg.privateKeyDerB64,
            "publicKey" to cfg.serverPublicKeyDerB64,
            "address" to listOfNotNull(cfg.addressV4,
                cfg.addressV6).joinToString(","),
            "allowedIPs" to "0.0.0.0/0,::/0",
            "mtu" to cfg.mtu.toString(),
            "profile" to cfg.profile,
            "vhttp" to cfg.vhttp.name.lowercase(),
            // path/authority/dns used to be dropped here,
            // so the builder's loud rejection of a custom
            // path never fired and the node connected with
            // defaults silently.
            "masque_path" to cfg.path,
            "masque_authority" to cfg.authority,
            "dns" to cfg.dns.joinToString(","),
        )
        cfg.sni?.takeIf { it.isNotBlank() }
            ?.let { params["sni"] = it }
        if (cfg.disableSni) params["disable_sni"] = "1"
        cfg.idleTimeoutSec?.let {
            params["idle_timeout"] = "${it}s" }
        cfg.keepAliveSec?.let {
            params["keep_alive"] = "${it}s" }
        return ServerConfig(
            id = stableId(link), name = name,
            protocol = Protocol.MASQUE, host = cfg.host,
            port = cfg.port, group = group, raw = "",
            params = params, isWarpGenerated = true)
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
    /** True only for a syntactically valid IPv6 literal.
     *  The character guard runs first so InetAddress never
     *  falls back to a DNS lookup for a name. */
    internal fun isValidIpv6(host: String): Boolean {
        val h = host.substringBefore('%')
        if (':' !in h ||
            h.any { it !in "0123456789abcdefABCDEF:." })
            return false
        return try {
            InetAddress.getByName(h).address.size == 16
        } catch (e: Exception) { false }
    }

    /**
     * Canonical host: percent-decoded, IDN labels punycoded,
     * brackets/trailing dot stripped. Null = not a host at
     * all (whitespace, path/query characters, a multi-colon
     * string that is not an IPv6 literal).
     */
    internal fun normalizeHost(raw: String): String? {
        var h = percentDecode(raw.trim())
        if (h.startsWith("[") && h.endsWith("]"))
            h = h.substring(1, h.length - 1)
        if (h.isEmpty() ||
            h.any { it.isWhitespace() || it in "/?#@\\[]<>\u0000" })
            return null
        if (':' in h)
            return if (isValidIpv6(h)) h.lowercase() else null
        h = h.removeSuffix(".")
        if (h.isEmpty() || h.startsWith(".") ||
            h.contains("..")) return null
        if (h.all { it.code < 128 }) return h
        return try {
            h.split('.').joinToString(".") {
                IDN.toASCII(it, IDN.ALLOW_UNASSIGNED) }
                .takeIf { it.isNotEmpty() }
        } catch (e: Exception) { null }
    }

    fun splitHostPort(hostPort: String): Pair<String, Int?>? {
        val hp = hostPort.trim()
        if (hp.startsWith("[")) {
            val close = hp.indexOf(']')
            if (close < 0) return null
            val host = hp.substring(1, close)
            // Bracketed form is IPv6; "[a:b:c]" is not a host.
            if (':' in host && !isValidIpv6(host)) return null
            val rest = hp.substring(close + 1)
            if (rest.isEmpty()) return host to null
            if (!rest.startsWith(":")) return null
            val port = rest.substring(1).toIntOrNull() ?: return null
            return if (port in 1..65535) host to port else null
        }
        val colons = hp.count { it == ':' }
        if (colons == 0) return hp to null
        if (colons > 1)
            // Bare IPv6 without a port — but only if it really
            // is one; "a:b:c" used to be saved as a host.
            return if (isValidIpv6(hp)) hp to null else null
        val host = hp.substringBefore(':')
        val port = hp.substringAfter(':').toIntOrNull() ?: return null
        return if (port in 1..65535) host to port else null
    }

    // Internal bookkeeping params must never be injectable
    // from a link query (a crafted link could fake a fresh
    // ping, hide itself, or plant headers).
    // detour/dialerProxy deliberately NOT reserved
    // (bug 23): dropping them from a link query dialed
    // direct past the intended hop. Keeping them is
    // fail-closed — the builder rejects in Persian.
    private val RESERVED_PARAMS = setOf(
        "test_error", "last_tested_ms", "originalhost",
        "unsupportedreasonfa", "headersjson", "pingms",
        "ping_ms", "test_kind")

    /** Marker structuredConfig puts in the synthetic raw
     *  when the real params are unsupported/detour: the raw
     *  itself must not reimport as a direct, supported
     *  config. The value is ignored (generic Persian reason
     *  below), so a crafted link can only mark ITSELF
     *  unsupported — fail-closed, never a bypass. */
    internal const val UNSUPPORTED_MARKER = "kavehUnsupported"

    private fun parseQuery(q: String?): Map<String, String> {
        if (q.isNullOrBlank()) return emptyMap()
        return q.split('&').mapNotNull {
            val kv = it.split('=', limit = 2)
            if (kv.size == 2) {
                val key = urlDecode(kv[0])
                when {
                    key.equals(UNSUPPORTED_MARKER, true) ->
                        "unsupportedReasonFa" to
                            "این کانفیگ از قابلیتی استفاده می‌کنه " +
                            "که کاوه پشتیبانی نمی‌کنه (مثل زنجیره " +
                            "داخلی detour)؛ برای جلوگیری از اتصال " +
                            "مستقیم بی‌صدا وصل نمی‌شه."
                    key.lowercase() in RESERVED_PARAMS -> null
                    else -> (KEY_ALIASES[key.lowercase()]
                        ?: KNOWN_KEYS[key.lowercase()] ?: key) to
                        urlDecode(kv[1])
                }
            } else null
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
        // Some links carry the ws/xhttp path in the URL path
        // itself (vless://id@host:443/ws-path?type=ws) with no
        // ?path=; dropping it dialed "/" and the upgrade 404'd.
        val urlPath = afterScheme.substringBefore('?')
            .substringAfter('/', "").let {
                if (it.isEmpty()) "" else "/" + urlDecode(it) }
        val userinfo = if ('@' in authority) authority.substringBeforeLast('@') else ""
        var hostPort = if ('@' in authority) authority.substringAfterLast('@') else authority
        // Hysteria2 port hopping: host:443,8443-8500 (or a bare
        // range host:443-8500). First port is the connect port;
        // the full spec is kept as the mport param.
        var hopSpec: String? = null
        if (proto == Protocol.HYSTERIA2) {
            val comma = hostPort.indexOf(',')
            val portPart = hostPort.substringAfterLast(':', "")
            when {
                comma >= 0 -> {
                    val tail = hostPort.substring(comma + 1)
                    if (!tail.matches(Regex("[0-9,\\-]+")))
                        return null
                    hopSpec = hostPort.substring(comma + 1)
                        .let { hostPort.substring(0, comma)
                            .substringAfterLast(':') + "," + it }
                    hostPort = hostPort.substring(0, comma)
                }
                '-' in portPart &&
                    portPart.matches(Regex("[0-9\\-]+")) -> {
                    hopSpec = portPart
                    hostPort = hostPort.substringBeforeLast(':') +
                        ":" + portPart.substringBefore('-')
                }
            }
        }
        val (rawHost, parsedPort) = splitHostPort(hostPort) ?: return null
        val host = normalizeHost(rawHost) ?: return null
        val port = parsedPort ?: if (link.substringBefore("://")
                .lowercase() == "https") 443 else defaultPort(proto)
        val params = parseQuery(query).toMutableMap()
        if (urlPath.isNotBlank() && urlPath != "/" &&
            params["path"].isNullOrBlank() &&
            proto != Protocol.HYSTERIA2)
            params["path"] = urlPath
        if (proto == Protocol.SOCKS || proto == Protocol.HTTP) {
            // Split user:pass on the RAW userinfo, decode each
            // half after: decoding first turned an encoded
            // colon in the username (%3A) into the separator
            // and shifted the password.
            if (userinfo.isNotEmpty()) {
                val user = urlDecode(
                    userinfo.substringBefore(':'))
                val pass = if (':' in userinfo) urlDecode(
                    userinfo.substringAfter(':')) else ""
                if (user.isNotEmpty()) params["username"] = user
                if (pass.isNotEmpty()) params["password"] = pass
                params["userinfo"] =
                    if (pass.isEmpty()) user else "$user:$pass"
            }
            // A password with no username can never be sent
            // (SOCKS/HTTP auth needs the pair); reject the
            // link instead of silently dialing unauthenticated.
            if (!params["password"].isNullOrEmpty() &&
                params["username"].isNullOrEmpty()) return null
            val scheme = link.substringBefore("://").lowercase()
            if (scheme == "socks4" || scheme == "socks4a")
                params["socksVersion"] = "4"
        } else if (userinfo.isNotBlank())
            params["userinfo"] = urlDecode(userinfo)
        // https:// proxy links are HTTP-over-TLS; dropping the
        // scheme sent the proxy credentials in plaintext.
        if (link.substringBefore("://").lowercase() == "https")
            params["security"] = "tls"
        if (hopSpec != null && params["mport"].isNullOrBlank())
            params["mport"] = hopSpec
        // VMess AEAD: userinfo is the UUID the builder reads as id.
        if (proto == Protocol.VMESS && userinfo.isNotBlank())
            params["id"] = urlDecode(userinfo)
        // A vless/vmess/trojan/hy2 link with no credential at
        // all can never connect; reject it instead of saving
        // a dead card (subscription announcement nodes are
        // exactly this shape).
        if (proto == Protocol.VLESS || proto == Protocol.VMESS ||
            proto == Protocol.TROJAN ||
            proto == Protocol.HYSTERIA2) {
            val hasCredential = userinfo.isNotBlank() ||
                params.entries.any {
                    (it.key.equals("password", true) ||
                        it.key.equals("id", true)) &&
                        it.value.isNotBlank()
                }
            if (!hasCredential) return null
        }
        if (proto == Protocol.WIREGUARD) {
            // wireguard://<privateKey>@host:port?publickey=...&
            // presharedkey=... — userinfo IS the private key; query
            // keys arrive in varying case, normalize them.
            if (userinfo.isNotBlank())
                params["privateKey"] = urlDecode(userinfo)
            // Alias spellings other clients emit (Tunnelix 2.3.1
            // accepts the same set): public_key/psk/keepalive/
            // allowed_ips/addresses used to be dropped silently,
            // so the card connected with defaults instead.
            for ((k, v) in parseQuery(query)) {
                when (k.lowercase().replace('-', '_')) {
                    "publickey", "public_key", "peer_public_key",
                    "pubkey", "peerpublickey" ->
                        params["publicKey"] = v
                    "presharedkey", "pre_shared_key",
                    "preshared_key", "psk" ->
                        params["presharedKey"] = v
                    "privatekey", "private_key", "secretkey",
                    "secret_key" -> params["privateKey"] = v
                    "keepalive", "persistent_keepalive" ->
                        params["persistentKeepalive"] = v
                    "allowed_ips" -> params["allowedIPs"] = v
                    "addresses", "ip", "local_address",
                    "localaddress" -> params["address"] = v
                }
            }
            // No valid key pair = dead card (Tunnelix validate()):
            // a non-32-byte key can never handshake, so it is
            // rejected at import instead of failing at connect.
            if (!isWgKey(params["privateKey"]) ||
                !isWgKey(params["publicKey"])) return null
            params["presharedKey"]?.takeIf { it.isNotBlank() }
                ?.let { if (!isWgKey(it)) return null }
        }
        return ServerConfig(
            id = stableId(link), name = name.ifBlank { host },
            // A WG link carrying Amnezia params (the synthetic
            // raw of a Clash amnezia-wg-option config) is an
            // AmneziaWG config; reparsing it as plain WG
            // silently dropped the obfuscation.
            protocol = if (proto == Protocol.WIREGUARD &&
                !params["amnezia"].isNullOrBlank())
                Protocol.AMNEZIAWG else proto,
            host = host, port = port, group = group,
            raw = link, params = params
        )
    }

    private fun defaultPort(p: Protocol): Int = when (p) {
        Protocol.SOCKS -> 1080; Protocol.HTTP -> 8080; Protocol.WIREGUARD -> 51820
        else -> 443
    }

    private fun b64DecodeBytes(s: String): ByteArray? {
        // Subscription size cap: ~16 MB decoded is the most a
        // link list can legitimately be (gunzip cap matches).
        if (s.length > 24_000_000) return null
        val cleaned = s.trim().replace('-', '+').replace('_', '/')
        if (cleaned.isEmpty() ||
            cleaned.any { it !in
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=" })
            return null
        val padded = cleaned + "=".repeat((4 - cleaned.length % 4) % 4)
        return try { Base64.getDecoder().decode(padded) }
        catch (e: Exception) { null }
    }

    private fun b64DecodeLoose(s: String): String? =
        b64DecodeBytes(s)?.let { String(it, Charsets.UTF_8) }

    /** Scalar JSON/YAML value as a plain string: strings as-is,
     *  numbers without a trailing ".0", lists comma-joined
     *  (VMess/Clash alpn and host lists arrive both ways). */
    internal fun scalarString(v: Any?): String = when (v) {
        null -> ""
        is String -> v
        is MiniJson.JsonNumber -> v.raw.removeSuffix(".0")
        is Boolean -> v.toString()
        is List<*> -> v.joinToString(",") { scalarString(it) }
        else -> ""
    }

    /** vmess://base64(json) — parsed with a real JSON parser.
     *  The old regex field extractor stopped at the first
     *  comma, so alpn "h2,http/1.1", host "a.com,b.com" and
     *  path "/ws?x=1,y=2" were silently truncated, and a
     *  value containing an escaped quote broke it too. */
    private fun parseVmess(link: String, group: String): ServerConfig? {
        // Some generators append #name after the base64 body;
        // '#' is not base64 and broke the decode.
        val (body, fragName) = splitFragment(
            link.removePrefix("vmess://"))
        val json = b64DecodeLoose(body) ?: return null
        val obj = MiniJson.parseObject(json) ?: return null
        fun field(k: String): String = scalarString(obj[k])
        // Some generators put host:port in "add" and leave
        // "port" blank (or repeat it); the port embedded in
        // add is not part of the host name.
        val (addHost, addPort) = splitHostPort(
            field("add").trim()) ?: return null
        val host = normalizeHost(addHost) ?: return null
        // No UUID = announcement/dead node, not a server.
        if (field("id").isBlank()) return null
        return ServerConfig(
            id = stableId(link),
            name = field("ps").ifBlank { fragName }.ifBlank { host },
            protocol = Protocol.VMESS, host = host,
            port = field("port").let { rawPort ->
                if (rawPort.isBlank()) addPort ?: 443
                else rawPort.toIntOrNull()
                    ?.takeIf { it in 1..65535 } ?: return null
            },
            group = group, raw = link,
            params = mapOf(
                "id" to field("id"), "aid" to field("aid"), "net" to field("net"),
                "tls" to field("tls"), "sni" to field("sni"), "path" to field("path"),
                "host" to field("host"), "scy" to field("scy"),
                // type = header camouflage (none/http) for VMess,
                // alpn/fp feed tlsSettings; dropping them broke
                // fingerprint/ALPN-pinned servers.
                "type" to field("type"), "alpn" to field("alpn"),
                "fp" to field("fp"),
                // gRPC VMess carries the service name in path.
                "serviceName" to if (field("net")
                        .equals("grpc", true)) field("path") else ""
            )
        )
    }

    // ?plugin=... (SIP003) is preserved in params; SsPlugin maps
    // v2ray-plugin/obfs-local onto core transports or the obfs-tls
    // relay, and reports anything else as unsupported.
    /** ss://base64(method:password)@host:port#name  OR  ss://base64(method:password@host:port)#name */
    private fun parseShadowsocks(link: String, group: String): ServerConfig? {
        val (main, name) = splitFragment(
            link.removePrefix("shadowsocks://")
                .removePrefix("ss://"))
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
        val (rawHost, port) = splitHostPort(
            hostPort.substringBefore('/')) ?: return null
        if (port == null) return null
        val host = normalizeHost(rawHost) ?: return null
        val method = decodedUser.substringBefore(':')
        val password = decodedUser.substringAfter(':', "")
        // Empty method/password = dead/announcement node.
        if (method.isBlank() || password.isEmpty()) return null
        return ServerConfig(
            id = stableId(link), name = name.ifBlank { host },
            protocol = Protocol.SHADOWSOCKS, host = host, port = port,
            group = group, raw = link,
            params = parseQuery(query) + mapOf("method" to method, "password" to password)
        )
    }

    /** Gunzip when [bytes] really is gzip (magic 1f 8b), else null.
     *  Output capped: a subscription is links, not a bomb. */
    private fun gunzipOrNull(bytes: ByteArray): ByteArray? {
        if (bytes.size < 2 || bytes[0] != 0x1f.toByte() ||
            bytes[1] != 0x8b.toByte()) return null
        return try {
            GZIPInputStream(ByteArrayInputStream(bytes)).use { gz ->
                val out = ByteArrayOutputStream()
                val buf = ByteArray(8192)
                while (true) {
                    val n = gz.read(buf)
                    if (n < 0) break
                    out.write(buf, 0, n)
                    if (out.size() > 16_000_000) return null
                }
                out.toByteArray()
            }
        } catch (e: Exception) { null }
    }

    /**
     * Subscription body in every shape providers actually send:
     * plain links, base64 of links, gzip (raw bytes mapped
     * through ISO-8859-1, or base64 of gzip), Clash YAML
     * (`proxies:`) and sing-box JSON (`outbounds:`/`endpoints:`).
     * The old version only knew links/base64-links, so a Clash
     * or sing-box subscription imported as zero configs.
     */
    /** Nesting cap for gzip/base64 subscription wrappers:
     *  real providers nest at most base64(gzip(links)); a
     *  deeper tower is a bomb/loop, not a subscription. */
    private const val MAX_WRAP_DEPTH = 4
    private const val MAX_SUB_BYTES = 16_000_000

    fun parseSubscription(body: String, group: String):
            List<ServerConfig> =
        parseSubscriptionDepth(body, group, 0)

    private fun parseSubscriptionDepth(
        body: String, group: String, depth: Int,
    ): List<ServerConfig> {
        if (depth > MAX_WRAP_DEPTH ||
            body.length > MAX_SUB_BYTES) return emptyList()
        // Raw gzip that reached us as a String byte-per-char.
        if (body.length >= 2 && body[0].code == 0x1f &&
            body[1].code == 0x8b) {
            gunzipOrNull(body.toByteArray(Charsets.ISO_8859_1))
                ?.let { return parseSubscriptionDepth(
                    String(it, Charsets.UTF_8), group, depth + 1) }
            return emptyList()
        }
        val trimmed = body.trim().trimStart('\uFEFF')
        if (trimmed.isEmpty()) return emptyList()
        parseStructured(trimmed, group)?.let { return it }
        if (trimmed.contains("://")) return parseManyDepth(
            trimmed, group, depth, allowBareHttp = false)
        val decoded = b64DecodeBytes(
            trimmed.replace(Regex("\\s"), "")) ?: return emptyList()
        if (decoded.size > MAX_SUB_BYTES) return emptyList()
        gunzipOrNull(decoded)?.let {
            return parseSubscriptionDepth(
                String(it, Charsets.UTF_8), group, depth + 1)
        }
        val text = String(decoded, Charsets.UTF_8)
        if (text == trimmed) return emptyList()
        return parseSubscriptionDepth(text, group, depth + 1)
    }

    /** Byte form: the only lossless route for a raw gzip body
     *  (a UTF-8 String round-trip destroys it). Callers that
     *  fetch bytes should use this overload. */
    fun parseSubscription(bytes: ByteArray, group: String):
            List<ServerConfig> {
        if (bytes.size > MAX_SUB_BYTES) return emptyList()
        val plain = gunzipOrNull(bytes) ?: bytes
        if (plain.size > MAX_SUB_BYTES) return emptyList()
        return parseSubscriptionDepth(
            String(plain, Charsets.UTF_8).trimStart('\uFEFF'),
            group, 1)
    }

    /** Clash YAML / sing-box JSON, or null when neither shape. */
    private fun parseStructured(text: String, group: String):
            List<ServerConfig>? {
        val t = text.trim()
        if (t.startsWith("{") || t.startsWith("[")) {
            parseSingBox(t, group)?.let { return it }
        }
        if (Regex("""(?m)^\s*proxies\s*:""").containsMatchIn(t))
            return parseClash(t, group)
        return null
    }

    private fun percentEncode(s: String): String = buildString {
        for (b in s.toByteArray(Charsets.UTF_8)) {
            val c = b.toInt().toChar()
            if (c in 'A'..'Z' || c in 'a'..'z' || c in '0'..'9' ||
                c in "-._~") append(c)
            else append("%%%02X".format(b.toInt() and 0xff))
        }
    }

    /** Synthetic share link for a structured (Clash/sing-box)
     *  config, so raw/export/reparse keep working and the id
     *  is stable. Params stay authoritative; the link is a
     *  faithful-enough rendering of them. */
    private fun structuredConfig(
        name: String, proto: Protocol, host: String, port: Int,
        group: String, params: Map<String, String>,
        scheme: String, userinfo: String,
    ): ServerConfig? {
        val cleanHost = normalizeHost(host) ?: return null
        if (port !in 1..65535) return null
        // SOCKS/HTTP password without a username can never be
        // sent; reject instead of dialing unauthenticated.
        if ((proto == Protocol.SOCKS || proto == Protocol.HTTP) &&
            !params["password"].isNullOrEmpty() &&
            params["username"].isNullOrEmpty()) return null
        val hostPart = if (':' in cleanHost) "[$cleanHost]"
            else cleanHost
        // Internal/reserved params never ride in the
        // synthetic raw: headersJson can carry credentials
        // (Authorization/Cookie headers) into a shareable
        // link, and detour/dialerProxy/unsupportedReasonFa/
        // originalHost are dropped by parseQuery on reparse
        // anyway — embedding them only leaked them while
        // the reimport silently became a direct config.
        // Unsupported/detour configs get the safe marker
        // instead, so raw alone reparses as unsupported.
        val needsMarker = params.entries.any {
            it.value.isNotBlank() && it.key.lowercase() in
                setOf("unsupportedreasonfa", "detour",
                    "dialerproxy") }
        val queryParts = params.entries
            .filter { it.value.isNotBlank() &&
                it.key.lowercase() !in RESERVED_PARAMS &&
                it.key.lowercase() !in setOf(
                    "detour", "dialerproxy") &&
                it.key !in setOf("userinfo", "id", "password",
                    "username", "method") }
            .map {
                "${percentEncode(it.key)}=${percentEncode(it.value)}" }
            .toMutableList()
        if (needsMarker) queryParts += "$UNSUPPORTED_MARKER=1"
        val query = queryParts.joinToString("&")
        val raw = buildString {
            append(scheme).append("://")
            if (userinfo.isNotBlank())
                append(percentEncode(userinfo)).append('@')
            append(hostPart).append(':').append(port)
            if (query.isNotEmpty()) append('?').append(query)
            append('#').append(
                percentEncode(name.ifBlank { cleanHost }))
        }
        // The synthetic raw cannot carry every effective
        // param (SOCKS/HTTP password and username are not in
        // it), so two structured configs differing only in
        // password used to share an id and overwrite each
        // other. Hash the effective params into the id.
        val effective = params.entries
            .filter { it.value.isNotBlank() }
            .sortedBy { it.key }
            .joinToString("\n") { "${it.key}=${it.value}" }
        return ServerConfig(
            id = stableId(raw + "\n" + effective),
            name = name.ifBlank { cleanHost },
            protocol = proto, host = cleanHost, port = port,
            group = group, raw = raw,
            params = params.filterValues { it.isNotBlank() })
    }

    // ---- sing-box JSON ----

    private fun parseSingBox(text: String, group: String):
            List<ServerConfig>? {
        val root = MiniJson.parse(text) ?: return null
        val outbounds: List<Any?> = when (root) {
            is Map<*, *> -> {
                @Suppress("UNCHECKED_CAST")
                val m = root as Map<String, Any?>
                val obs = (m["outbounds"] as? List<*>) ?: emptyList<Any?>()
                val eps = (m["endpoints"] as? List<*>) ?: emptyList<Any?>()
                if (obs.isEmpty() && eps.isEmpty()) {
                    // A single outbound object, not a full config.
                    if (m["type"] != null && m["server"] != null)
                        listOf(m) else return null
                } else obs + eps
            }
            is List<*> -> {
                // JSON array of share-link strings.
                val links = root.filterIsInstance<String>()
                    .filter { it.contains("://") }
                if (links.isNotEmpty())
                    return parseMany(links.joinToString("\n"), group)
                root
            }
            else -> return null
        }
        val out = mutableListOf<ServerConfig>()
        val seen = mutableSetOf<String>()
        for (item in outbounds) {
            @Suppress("UNCHECKED_CAST")
            val o = item as? Map<String, Any?> ?: continue
            val cfg = singBoxOutbound(o, group) ?: continue
            if (seen.add(cfg.id)) out += cfg
        }
        return out
    }

    /** YAML/JSON boolean spellings: true/True/TRUE/1/yes/on. */
    internal fun boolString(v: String?): Boolean =
        v?.trim()?.lowercase() in setOf("true", "1", "yes", "on")

    /** Certificate pin as lowercase hex: hex input passes
     *  through (colons stripped); base64 of 32 bytes (the
     *  sing-box certificate_public_key_sha256 shape) is
     *  converted. Anything else is kept verbatim so the
     *  builder's pin filter drops it rather than guessing. */
    internal fun pinToHex(raw: String): String {
        val v = raw.trim()
        val hex = v.replace(":", "").replace(" ", "")
        if (hex.matches(Regex("[0-9a-fA-F]{64}")))
            return hex.lowercase()
        val decoded = b64DecodeBytes(v)
        if (decoded != null && decoded.size == 32)
            return decoded.joinToString("") { "%02x".format(it) }
        return v
    }

    @Suppress("UNCHECKED_CAST")
    private fun singBoxOutbound(o: Map<String, Any?>,
                                group: String): ServerConfig? {
        fun f(k: String) = scalarString(o[k])
        fun sub(k: String) = o[k] as? Map<String, Any?>
        val type = f("type").lowercase()
        val name = f("tag")
        val tls = sub("tls")
        val transport = sub("transport")
        val params = mutableMapOf<String, String>()
        // TLS block (shared shape across sing-box outbounds).
        if (tls != null) {
            val reality = tls["reality"] as? Map<String, Any?>
            // sing-box default is enabled=false for both tls
            // and reality: missing means OFF, not on.
            val realityOn = reality != null &&
                boolString(scalarString(reality["enabled"]))
            params["security"] = when {
                realityOn -> "reality"
                boolString(scalarString(tls["enabled"])) -> "tls"
                else -> "none"
            }
            scalarString(tls["server_name"]).takeIf { it.isNotBlank() }
                ?.let { params["sni"] = it }
            scalarString(tls["alpn"]).takeIf { it.isNotBlank() }
                ?.let { params["alpn"] = it }
            if (boolString(scalarString(tls["insecure"])))
                params["insecure"] = "1"
            // Certificate pin: sing-box spells it
            // certificate_public_key_sha256 (base64); it is a
            // pin, NOT a uTLS fingerprint, so it goes to
            // pinSHA256, never to fp.
            scalarString(tls["certificate_public_key_sha256"])
                .takeIf { it.isNotBlank() }
                ?.let { params["pinSHA256"] = pinToHex(it) }
            val utls = tls["utls"] as? Map<String, Any?>
            if (utls != null &&
                boolString(scalarString(utls["enabled"])))
                scalarString(utls["fingerprint"])
                    .takeIf { it.isNotBlank() }
                    ?.let { params["fp"] = it }
            // ECH + custom CA: map to the builder's ech /
            // pinSHA256 shapes instead of dropping them.
            val ech = tls["ech"] as? Map<String, Any?>
            if (ech != null &&
                boolString(scalarString(ech["enabled"]))) {
                val cfgList = scalarString(ech["config"])
                    .ifBlank { scalarString(ech["config_list"]) }
                if (cfgList.isNotBlank()) params["ech"] = cfgList
                else params["unsupportedReasonFa"] =
                    "ECH این کانفیگ کانفیگ‌لیست نداره؛ با کاوه وصل نمی‌شه."
            }
            scalarString(tls["certificate"])
                .takeIf { it.isNotBlank() }
                ?.let { params["unsupportedReasonFa"] =
                    "گواهی سفارشی این کانفیگ رو کاوه نمی‌تونه اعمال کنه؛ وصل نمی‌شه." }
            // Bug 31: certificate_path/key_path dropped.
            if (scalarString(tls["certificate_path"])
                    .isNotBlank() ||
                scalarString(tls["key_path"]).isNotBlank() ||
                scalarString(tls["key"]).isNotBlank())
                params["unsupportedReasonFa"] =
                    "گواهی/کلید فایلی (certificate_path) " +
                    "این کانفیگ رو کاوه نمی‌تونه اعمال " +
                    "کنه؛ وصل نمی‌شه."
            if (boolString(scalarString(
                    tls["disable_sni"])))
                params["disable_sni"] = "1"
            if (realityOn) {
                scalarString(reality!!["public_key"])
                    .takeIf { it.isNotBlank() }
                    ?.let { params["pbk"] = it }
                scalarString(reality["short_id"])
                    .takeIf { it.isNotBlank() }
                    ?.let { params["sid"] = it }
            }
        }
        if (transport != null) {
            val tt = scalarString(transport["type"]).lowercase()
            if (tt.isNotBlank()) params["type"] = tt
            scalarString(transport["path"]).takeIf { it.isNotBlank() }
                ?.let { params["path"] = it }
            scalarString(transport["service_name"])
                .takeIf { it.isNotBlank() }
                ?.let { params["serviceName"] = it }
            scalarString(transport["host"]).takeIf { it.isNotBlank() }
                ?.let { params["host"] = it }
            val headers = transport["headers"] as? Map<String, Any?>
            headers?.entries?.firstOrNull {
                it.key.equals("host", true) }?.let {
                scalarString(it.value).takeIf { s -> s.isNotBlank() }
                    ?.let { s -> params["host"] = s } }
            // Custom WS headers (User-Agent, …) are wire
            // visible; keep them all for the builder instead
            // of extracting Host and dropping the rest.
            if (!headers.isNullOrEmpty()) {
                val clean = headers.entries.mapNotNull { (k, v) ->
                    scalarString(v).takeIf { it.isNotBlank() }
                        ?.let { k to it } }.toMap()
                if (clean.isNotEmpty())
                    params["headersJson"] =
                        MiniJson.stringify(clean)
            }
            scalarString(transport["max_early_data"])
                .takeIf { it.isNotBlank() }
                ?.let { params["maxEarlyData"] = it }
            scalarString(transport["early_data_header_name"])
                .takeIf { it.isNotBlank() }
                ?.let { params["earlyDataHeaderName"] = it }
            scalarString(transport["mode"]).takeIf { it.isNotBlank() }
                ?.let { params["mode"] = it }
            // sing-box "http" transport is the old HTTP/2
            // transport, which this core does not have; mapping
            // it to tcp dialed the wrong protocol silently.
            // Keep the config but mark it so connect/test fail
            // with a clear Persian reason.
            if (tt == "http" || tt == "h2")
                params["unsupportedReasonFa"] =
                    "ترنسپورت HTTP/2 این کانفیگ رو هسته Xray " +
                        "نداره؛ این سرور با کاوه وصل نمی‌شه."
        }
        // detour = dial through another outbound (chain).
        // Kaveh's chain is a user setting, not per-config, so
        // honouring it silently as a direct dial would leak
        // past the intended hop: mark it, builder rejects in
        // Persian instead of connecting direct.
        f("detour").takeIf { it.isNotBlank() }
            ?.let { params["detour"] = it }
        // sing-box multiplex is smux/yamux framing, not
        // Xray mux.cool; enabling Xray mux instead would
        // speak the wrong protocol to the server.
        val multiplex = sub("multiplex")
        if (multiplex != null &&
            boolString(scalarString(multiplex["enabled"])))
            params["unsupportedReasonFa"] =
                "multiplex این کانفیگ (sing-box) با هسته Xray " +
                    "سازگار نیست؛ این سرور با کاوه وصل نمی‌شه."
        f("flow").takeIf { it.isNotBlank() }
            ?.let { params["flow"] = it }
        f("packet_encoding").takeIf { it.isNotBlank() }
            ?.let { params["packetEncoding"] = it }
        // UDP limits: network=tcp / udp_over_tcp must not
        // silently become full UDP.
        when (f("network").lowercase()) {
            "tcp" -> params["udp"] = "false"
            "udp" -> params["udp"] = "udp-only"
        }
        val uot = o["udp_over_tcp"]
        val uotOn = when (uot) {
            is Map<*, *> -> boolString(
                scalarString((uot as Map<String, Any?>)["enabled"]))
            else -> boolString(scalarString(uot))
        }
        if (uotOn) params["unsupportedReasonFa"] =
            "UDP-over-TCP این کانفیگ رو هسته Xray نداره؛ با کاوه وصل نمی‌شه."
        f("encryption").takeIf { it.isNotBlank() }
            ?.let { params["encryption"] = it }

        if (type == "wireguard") {
            // Endpoint shape (peers[]) and legacy outbound shape.
            val peerList = (o["peers"] as? List<*>)
                .orEmpty()
            if (peerList.size > 1)
                params["parseWarningFa"] =
                    "این کانفیگ WireGuard چند peer داره؛ " +
                    "کاوه فقط اولی رو می‌شناسه و شبکه‌های " +
                    "بقیه peerها از تونل رد نمی‌شن"
            val peer = peerList
                .firstOrNull() as? Map<String, Any?>
            val host = peer?.let { scalarString(it["address"]) }
                ?.takeIf { it.isNotBlank() } ?: f("server")
            val port = peer?.let {
                scalarString(it["port"]).toIntOrNull() }
                ?: f("server_port").toIntOrNull() ?: 51820
            params["privateKey"] = f("private_key")
            params["publicKey"] = peer?.let {
                scalarString(it["public_key"]) }
                ?.takeIf { it.isNotBlank() } ?: f("peer_public_key")
            val psk = peer?.let {
                scalarString(it["pre_shared_key"]) }
                ?.takeIf { it.isNotBlank() } ?: f("pre_shared_key")
            if (psk.isNotBlank()) params["presharedKey"] = psk
            val addr = scalarString(o["address"])
                .ifBlank { scalarString(o["local_address"]) }
            if (addr.isNotBlank()) params["address"] = addr
            peer?.let { scalarString(it["allowed_ips"]) }
                ?.takeIf { it.isNotBlank() }
                ?.let { params["allowedIPs"] = it }
            peer?.let {
                scalarString(it["persistent_keepalive_interval"]) }
                ?.takeIf { it.isNotBlank() }
                ?.let { params["persistentKeepalive"] = it }
            // Reserved bytes live on the peer (endpoint shape)
            // or the outbound (legacy); dropping them broke
            // Cloudflare-WARP-style peers that check them.
            val reserved = peer?.let {
                scalarString(it["reserved"]) }
                ?.takeIf { it.isNotBlank() }
                ?: f("reserved").takeIf { it.isNotBlank() }
            if (reserved != null) params["reserved"] = reserved
            f("mtu").takeIf { it.isNotBlank() }
                ?.let { params["mtu"] = it }
            f("dns").takeIf { it.isNotBlank() }
                ?.let { params["dns"] = it }
            if (params["privateKey"].isNullOrBlank() ||
                params["publicKey"].isNullOrBlank()) return null
            return structuredConfig(name, Protocol.WIREGUARD,
                host, port, group, params, "wireguard",
                params["privateKey"] ?: "")
        }

        val host = f("server")
        val port = f("server_port").toIntOrNull() ?: return null
        return when (type) {
            "vless" -> {
                params["userinfo"] = f("uuid")
                if (params["userinfo"].isNullOrBlank()) null
                else structuredConfig(name, Protocol.VLESS, host,
                    port, group, params, "vless", f("uuid"))
            }
            "vmess" -> {
                params["id"] = f("uuid")
                params["aid"] = f("alter_id").ifBlank { "0" }
                params["scy"] = f("security").ifBlank { "auto" }
                params["net"] = params["type"] ?: "tcp"
                // type here IS the transport; without an
                // explicit headerType the builder read it as
                // header camouflage ("tcp"/"h2" header).
                params["headerType"] = "none"
                if (params["id"].isNullOrBlank()) null
                else structuredConfig(name, Protocol.VMESS, host,
                    port, group, params, "vmess", f("uuid"))
            }
            "trojan" -> {
                params["userinfo"] = f("password")
                if (params["userinfo"].isNullOrBlank()) null
                else structuredConfig(name, Protocol.TROJAN, host,
                    port, group, params, "trojan", f("password"))
            }
            "shadowsocks" -> {
                params["method"] = f("method")
                params["password"] = f("password")
                val plugin = f("plugin")
                if (plugin.isNotBlank()) {
                    val opts = f("plugin_opts")
                    params["plugin"] =
                        if (opts.isBlank()) plugin
                        else "$plugin;$opts"
                }
                if (params["method"].isNullOrBlank() ||
                    params["password"].isNullOrBlank()) null
                else structuredConfig(name, Protocol.SHADOWSOCKS,
                    host, port, group, params, "ss",
                    "${f("method")}:${f("password")}")
            }
            "hysteria2", "hy2" -> {
                params["userinfo"] = f("password")
                val obfs = sub("obfs")
                if (obfs != null) {
                    params["obfs"] =
                        scalarString(obfs["type"]).ifBlank { "salamander" }
                    params["obfs-password"] =
                        scalarString(obfs["password"])
                }
                f("up_mbps").takeIf { it.isNotBlank() }
                    ?.let { params["up"] = it }
                f("down_mbps").takeIf { it.isNotBlank() }
                    ?.let { params["down"] = it }
                val ports = scalarString(o["server_ports"])
                    .ifBlank { f("hop_ports") }
                    .replace(":", "-")
                if (ports.isNotBlank()) params["mport"] = ports
                f("hop_interval").takeIf { it.isNotBlank() }
                    ?.let { params["hop-interval"] =
                        it.removeSuffix("s") }
                if (params["userinfo"].isNullOrBlank()) null
                else structuredConfig(name, Protocol.HYSTERIA2,
                    host, port, group, params, "hysteria2",
                    f("password"))
            }
            "socks" -> {
                if (f("username").isNotBlank())
                    params["username"] = f("username")
                if (f("password").isNotBlank())
                    params["password"] = f("password")
                // version 4/4a is not SOCKS5; the builder
                // rejects it in Persian instead of speaking
                // v5 to a v4 server.
                f("version").takeIf { it.isNotBlank() }
                    ?.let { params["socksVersion"] = it }
                structuredConfig(name, Protocol.SOCKS, host, port,
                    group, params, "socks", f("username"))
            }
            "http" -> {
                if (f("username").isNotBlank())
                    params["username"] = f("username")
                if (f("password").isNotBlank())
                    params["password"] = f("password")
                structuredConfig(name, Protocol.HTTP, host, port,
                    group, params, "http", f("username"))
            }
            else -> null // direct/block/dns/selector/urltest/tuic…
        }
    }

    // ---- Clash YAML (subset) ----

    /** Strip a YAML comment (# outside quotes, preceded by space). */
    private fun yamlStripComment(line: String): String {
        var inS = false; var inD = false
        for (i in line.indices) {
            val c = line[i]
            when {
                inS -> if (c == '\'') inS = false
                inD -> if (c == '"' && line.getOrNull(i - 1) != '\\')
                    inD = false
                c == '\'' -> inS = true
                c == '"' -> inD = true
                c == '#' && (i == 0 || line[i - 1].isWhitespace()) ->
                    return line.substring(0, i).trimEnd()
            }
        }
        return line.trimEnd()
    }

    private fun yamlScalar(raw: String): String {
        val v = raw.trim()
        return when {
            v.length >= 2 && v.startsWith("\"") && v.endsWith("\"") ->
                (MiniJson.parse(v) as? String) ?: v.drop(1).dropLast(1)
            v.length >= 2 && v.startsWith("'") && v.endsWith("'") ->
                v.drop(1).dropLast(1).replace("''", "'")
            else -> v
        }
    }

    /** Inline flow list [a, b] / scalar -> comma-joined values. */
    private fun yamlListOrScalar(raw: String): String {
        val v = raw.trim()
        if (v.startsWith("[") && v.endsWith("]"))
            return splitFlow(v.drop(1).dropLast(1))
                .joinToString(",") { yamlScalar(it) }
        return yamlScalar(v)
    }

    /** Split on top-level commas (quotes/brackets aware). */
    private fun splitFlow(s: String): List<String> {
        val out = mutableListOf<String>()
        var depth = 0; var inS = false; var inD = false
        var cur = StringBuilder()
        for (i in s.indices) {
            val c = s[i]
            when {
                inS -> { cur.append(c); if (c == '\'') inS = false }
                inD -> { cur.append(c)
                    if (c == '"' && s.getOrNull(i - 1) != '\\')
                        inD = false }
                c == '\'' -> { inS = true; cur.append(c) }
                c == '"' -> { inD = true; cur.append(c) }
                c in "[{" -> { depth++; cur.append(c) }
                c in "]}" -> { depth--; cur.append(c) }
                c == ',' && depth == 0 -> {
                    out += cur.toString(); cur = StringBuilder() }
                else -> cur.append(c)
            }
        }
        if (cur.isNotBlank()) out += cur.toString()
        return out.map { it.trim() }.filter { it.isNotEmpty() }
    }

    private fun parseClash(text: String, group: String):
            List<ServerConfig> {
        val lines = text.lines().map { yamlStripComment(it) }
        // The TOP-LEVEL proxies key: shallowest indent, first
        // occurrence. A nested `proxies: [DE]` under
        // proxy-groups must not be mistaken for it.
        val keyRe = Regex("""^(\s*)proxies\s*:\s*(.*)$""")
        val candidates = lines.withIndex().mapNotNull { (i, line) ->
            keyRe.find(line)?.let {
                Triple(i, it.groupValues[1].length,
                    it.groupValues[2].trim()) } }
        val (proxiesAt, proxiesIndent, proxiesValue) = candidates
            .minWithOrNull(compareBy({ it.second }, { it.first }))
            ?: return emptyList()
        // Inline form: proxies: [{name: x, type: ss, ...}, ...]
        if (proxiesValue.startsWith("[")) {
            val inner = proxiesValue.removePrefix("[")
                .removeSuffix("]").trim()
            if (inner.isEmpty()) return emptyList()
            val out = mutableListOf<ServerConfig>()
            val seen = mutableSetOf<String>()
            for (item in splitFlow(inner)) {
                val cfg = clashProxy(listOf(item), group)
                    ?: continue
                if (seen.add(cfg.id)) out += cfg
            }
            return out
        }
        // Section boundary: the next key at (or above) the
        // proxies indent ends the list. The LAST proxy used
        // to swallow proxy-groups:/rules: whole, inheriting
        // fields (mode, password, …) from the next section.
        var sectionEnd = lines.size
        for (i in proxiesAt + 1 until lines.size) {
            val line = lines[i]
            if (line.isBlank()) continue
            val indent = line.length - line.trimStart().length
            val isDash = line.trimStart().startsWith("- ") ||
                line.trim() == "-"
            if (indent < proxiesIndent ||
                (indent == proxiesIndent && !isDash)) {
                sectionEnd = i; break
            }
        }
        val itemStarts = mutableListOf<Int>()
        var itemIndent: Int? = null
        for (i in proxiesAt + 1 until sectionEnd) {
            val line = lines[i]
            if (line.isBlank()) continue
            val indent = line.length - line.trimStart().length
            if (line.trimStart().startsWith("- ") ||
                line.trim() == "-") {
                if (itemIndent == null) itemIndent = indent
                if (indent == itemIndent) itemStarts += i
            }
        }
        val out = mutableListOf<ServerConfig>()
        val seen = mutableSetOf<String>()
        for ((idx, start) in itemStarts.withIndex()) {
            val end = if (idx + 1 < itemStarts.size)
                itemStarts[idx + 1] else sectionEnd
            val cfg = clashProxy(lines.subList(start, end), group)
                ?: continue
            if (seen.add(cfg.id)) out += cfg
        }
        return out
    }

    private fun clashProxy(itemLines: List<String>,
                           group: String): ServerConfig? {
        // Flatten the item (incl. nested ws-opts/headers/…)
        // into key -> value; first occurrence wins so a nested
        // headers Host cannot shadow the top-level host, and
        // both spellings are kept (host vs Host).
        val fields = LinkedHashMap<String, String>()
        val headers = LinkedHashMap<String, String>()
        var yamlAnchor = false
        // Parent-block presence for features the flattening
        // would otherwise lose (smux/amnezia-wg-option):
        // their subkeys flatten into fields, so remember
        // the parent was there at all.
        var smuxPresent = false
        var amneziaPresent = false
        fun put(k: String, v: String) {
            if (k !in fields && v.isNotBlank()) fields[k] = v
        }
        // Inline flow maps nest (ws-opts: {headers: {Host: x}});
        // flatten recursively or the Host header is lost.
        fun putFlowMap(mapText: String, inHeaders: Boolean = false) {
            for (part in splitFlow(
                mapText.drop(1).dropLast(1))) {
                val kv = part.split(':', limit = 2)
                if (kv.size != 2) continue
                val k = kv[0].trim().trim('"', '\'')
                val v = kv[1].trim()
                if (v.startsWith("*") || v.startsWith("&"))
                    yamlAnchor = true
                if (k == "smux") smuxPresent = true
                if (k == "amnezia-wg-option")
                    amneziaPresent = true
                if (v.startsWith("{") && v.endsWith("}"))
                    putFlowMap(v, inHeaders || k == "headers")
                else if (inHeaders)
                    headers.putIfAbsent(k, yamlListOrScalar(v))
                else put(k, yamlListOrScalar(v))
            }
        }
        // Keys whose block-list entries are scalars even when
        // they contain ':' (IPv6 addresses/CIDRs).
        val scalarListKeys = setOf(
            "alpn", "dns", "allowed-ips", "ipv6", "ip",
            "address", "reserved", "hosts", "server_ports",
            "ports")
        var pendingListKey: String? = null
        // Indent of the `headers:` key whose entries are
        // being collected, or null. Without it the headers
        // mode never ended: every following key (path/sni/
        // udp/...) was swallowed as a header. Entries are
        // indented deeper than the key; a line at or above
        // the key's indent ends the block.
        var headersIndent: Int? = null
        for (rawLine in itemLines) {
            var line = rawLine.trim()
            if (line.isEmpty()) continue
            val rawIndent = rawLine.length -
                rawLine.trimStart().length
            val isItem = line.startsWith("- ") || line == "-"
            // A key on the dash line ("- headers:") sits at
            // the item's key column, two past the dash.
            val indent = if (isItem) rawIndent + 2
                else rawIndent
            if (headersIndent != null &&
                indent <= headersIndent!!) {
                headersIndent = null
                if (pendingListKey == "headers")
                    pendingListKey = null
            }
            if (isItem) line = line.removePrefix("-").trim()
            if (line.isEmpty()) continue
            // Block-list entry under alpn:/dns:/allowed-ips: etc.
            // IPv6 entries contain ':' but are scalars, not
            // nested maps ("- fd00::2/128" under ipv6:).
            if (isItem && pendingListKey != null &&
                headersIndent == null &&
                (pendingListKey in scalarListKeys ||
                    !line.contains(':'))) {
                val k = pendingListKey!!
                fields[k] = listOfNotNull(fields[k],
                    yamlScalar(line)).joinToString(",")
                continue
            }
            // Inline flow map: {name: x, type: ss, ...}
            if (line.startsWith("{") && line.endsWith("}")) {
                putFlowMap(line, headersIndent != null)
                pendingListKey = null
                continue
            }
            val kv = Regex(
                """^["']?([A-Za-z0-9_-]+)["']?\s*:\s*(.*)$""")
                .find(line) ?: continue
            val key = kv.groupValues[1]
            val value = kv.groupValues[2].trim()
            if (key == "smux") smuxPresent = true
            if (key == "amnezia-wg-option")
                amneziaPresent = true
            if (value.isEmpty()) {
                // Nested map or block list follows. Inside a
                // headers block an empty value is a header
                // with no value, not a new parent block.
                if (headersIndent == null) {
                    pendingListKey = key
                    if (key == "headers")
                        headersIndent = indent
                }
                continue
            }
            if (value.startsWith("*") || value.startsWith("&") ||
                key == "<<") yamlAnchor = true
            if (headersIndent != null) {
                headers.putIfAbsent(key, yamlListOrScalar(value))
                continue
            }
            if (value.startsWith("{") && value.endsWith("}")) {
                // e.g. plugin-opts: {mode: websocket, tls: true}
                // or ws-opts: {path: /ws, headers: {Host: cdn}}
                // A flow headers map is complete on this line:
                // it must not leave headers mode pending over
                // the following keys.
                putFlowMap(value, key == "headers")
                pendingListKey = null
                continue
            }
            put(key, yamlListOrScalar(value))
            pendingListKey = null
        }
        fun f(vararg keys: String): String =
            keys.firstNotNullOfOrNull { fields[it] } ?: ""
        val type = f("type").lowercase()
        val name = f("name")
        val host = f("server")
        val port = f("port").toIntOrNull() ?: return null
        val params = mutableMapOf<String, String>()
        val network = f("network").lowercase()
        if (network.isNotBlank()) params["type"] = network
        if (headers.isNotEmpty()) {
            params["headersJson"] = MiniJson.stringify(headers)
            // Host header is also the WS/HTTP host param the
            // builder reads; collecting headers must not
            // swallow it.
            headers.entries.firstOrNull {
                it.key.equals("host", true) }?.value
                ?.takeIf { it.isNotBlank() }
                ?.let { params["host"] = it }
        }
        // Clash h2/http network is HTTP/2 transport, which
        // this core does not have: mark, never dial plain TCP.
        if (network == "h2" || network == "http")
            params["unsupportedReasonFa"] =
                "ترنسپورت HTTP/2 این کانفیگ رو هسته Xray نداره؛ با کاوه وصل نمی‌شه."
        if (yamlAnchor && params["unsupportedReasonFa"] == null)
            params["unsupportedReasonFa"] =
                "این کانفیگ YAML از anchor/alias استفاده می‌کنه که کاوه نمی‌خونه؛ وصل نمی‌شه."
        if (f("udp").isNotBlank() && !boolString(f("udp")))
            params["udp"] = "false"
        // smux (mihomo multiplex framing) and udp-over-tcp
        // were silently ignored: the config then dialed
        // plain and spoke the wrong protocol to the server.
        // Xray mux.cool is not smux; mark unsupported.
        val smuxOn = boolString(f("smux")) ||
            (smuxPresent && boolString(f("enabled")))
        if (smuxOn && params["unsupportedReasonFa"] == null)
            params["unsupportedReasonFa"] =
                "smux این کانفیگ Clash با هسته Xray سازگار نیست؛ با کاوه وصل نمی‌شه."
        if (boolString(f("udp-over-tcp")) &&
            params["unsupportedReasonFa"] == null)
            params["unsupportedReasonFa"] =
                "UDP-over-TCP این کانفیگ Clash رو هسته Xray نداره؛ با کاوه وصل نمی‌شه."
        if (amneziaPresent && type != "wireguard" &&
            type != "wg" &&
            params["unsupportedReasonFa"] == null)
            params["unsupportedReasonFa"] =
                "amnezia-wg-option روی این نوع کانفیگ Clash پشتیبانی نمی‌شه؛ وصل نمی‌شه."
        f("encryption").takeIf { it.isNotBlank() }
            ?.let { params["encryption"] = it }
        if (f("certificate-path", "certificate_path",
                "ca", "cert", "key-path").isNotBlank() &&
            params["unsupportedReasonFa"] == null)
            params["unsupportedReasonFa"] =
                "گواهی فایلی این کانفیگ رو کاوه نمی‌تونه " +
                "اعمال کنه؛ وصل نمی‌شه."
        if (boolString(f("disable-sni", "disable_sni")))
            params["disable_sni"] = "1"
        // ech-opts: enable + config-list (flattened keys).
        if (boolString(f("enable")) &&
            f("config-list", "config").isNotBlank())
            params["ech"] = f("config-list", "config")
        val sni = f("sni", "servername")
        if (sni.isNotBlank()) params["sni"] = sni
        f("alpn").takeIf { it.isNotBlank() }
            ?.let { params["alpn"] = it }
        // client-fingerprint = uTLS fp; fingerprint = the
        // certificate SHA-256 pin. Sending the pin as fp made
        // the core use it as a ClientHello fingerprint.
        f("client-fingerprint").takeIf { it.isNotBlank() }
            ?.let { params["fp"] = it }
        f("fingerprint", "tls-fingerprint")
            .takeIf { it.isNotBlank() }
            ?.let { params["pinSHA256"] = pinToHex(it) }
        if (boolString(f("skip-cert-verify")))
            params["insecure"] = "1"
        f("flow").takeIf { it.isNotBlank() }
            ?.let { params["flow"] = it }
        // dialer-proxy = chain through another proxy; the
        // builder rejects it in Persian rather than dialing
        // direct past the intended hop.
        f("dialer-proxy").takeIf { it.isNotBlank() }
            ?.let { params["dialerProxy"] = it }
        // xhttp mode / packet-encoding (flattened from
        // xhttp-opts or top level).
        if (network == "xhttp")
            f("mode").takeIf { it.isNotBlank() }
                ?.let { params["mode"] = it }
        f("packet-encoding", "packet_encoding")
            .takeIf { it.isNotBlank() }
            ?.let { params["packetEncoding"] = it }
        f("max-early-data").takeIf { it.isNotBlank() }
            ?.let { params["maxEarlyData"] = it }
        f("early-data-header-name").takeIf { it.isNotBlank() }
            ?.let { params["earlyDataHeaderName"] = it }
        // ws/grpc/xhttp/h2 opts (flattened keys).
        f("path").takeIf { it.isNotBlank() }
            ?.let { params["path"] = it }
        val hostHeader = f("Host", "host")
        if (hostHeader.isNotBlank()) params["host"] = hostHeader
        f("grpc-service-name", "serviceName")
            .takeIf { it.isNotBlank() }
            ?.let { params["serviceName"] = it }
        val realityPub = f("public-key")
        val tlsOn = boolString(f("tls"))
        params["security"] = when {
            realityPub.isNotBlank() -> "reality"
            tlsOn -> "tls"
            // mihomo Trojan is inherently TLS and has no
            // tls field; "none" sent the password plaintext
            // to a TLS port.
            type == "trojan" -> "tls"
            else -> "none"
        }
        if (realityPub.isNotBlank()) {
            params["pbk"] = realityPub
            f("short-id").takeIf { it.isNotBlank() }
                ?.let { params["sid"] = it }
        }
        return when (type) {
            "ss", "shadowsocks" -> {
                params["method"] = f("cipher")
                params["password"] = f("password")
                val plugin = f("plugin")
                if (plugin.isNotBlank()) {
                    val opts = mutableListOf<String>()
                    f("mode").takeIf { it.isNotBlank() }
                        ?.let { opts += "mode=$it" }
                    if (boolString(f("tls"))) opts += "tls"
                    if (hostHeader.isNotBlank())
                        opts += "host=$hostHeader"
                    f("path").takeIf { it.isNotBlank() }
                        ?.let { opts += "path=$it" }
                    f("mux").takeIf { it.isNotBlank() }
                        ?.let { opts += "mux=$it" }
                    params["plugin"] = (listOf(plugin) + opts)
                        .joinToString(";")
                }
                if (params["method"].isNullOrBlank() ||
                    params["password"].isNullOrBlank()) null
                else structuredConfig(name, Protocol.SHADOWSOCKS,
                    host, port, group, params, "ss",
                    "${params["method"]}:${params["password"]}")
            }
            "vmess" -> {
                params["id"] = f("uuid")
                params["aid"] = f("alterId", "alter-id")
                    .ifBlank { "0" }
                params["scy"] = f("cipher").ifBlank { "auto" }
                params["net"] = network.ifBlank { "tcp" }
                // network is the transport, not header
                // camouflage: headerType must not become
                // "tcp"/"h2" (the builder also guards this).
                params["headerType"] =
                    f("headerType", "header-type")
                        .ifBlank { "none" }
                if (params["id"].isNullOrBlank()) null
                else structuredConfig(name, Protocol.VMESS, host,
                    port, group, params, "vmess", f("uuid"))
            }
            "vless" -> {
                params["userinfo"] = f("uuid")
                if (params["userinfo"].isNullOrBlank()) null
                else structuredConfig(name, Protocol.VLESS, host,
                    port, group, params, "vless", f("uuid"))
            }
            "trojan" -> {
                params["userinfo"] = f("password")
                if (params["userinfo"].isNullOrBlank()) null
                else structuredConfig(name, Protocol.TROJAN, host,
                    port, group, params, "trojan", f("password"))
            }
            "hysteria2", "hy2" -> {
                params["userinfo"] = f("password")
                f("obfs").takeIf { it.isNotBlank() }
                    ?.let { params["obfs"] = it }
                f("obfs-password").takeIf { it.isNotBlank() }
                    ?.let { params["obfs-password"] = it }
                f("ports", "mport").takeIf { it.isNotBlank() }
                    ?.let { params["mport"] = it }
                f("hop-interval", "hop_interval")
                    .takeIf { it.isNotBlank() }
                    ?.let { params["hop-interval"] =
                        it.trim().removeSuffix("s") }
                f("up").takeIf { it.isNotBlank() }
                    ?.let { params["up"] = it }
                f("down").takeIf { it.isNotBlank() }
                    ?.let { params["down"] = it }
                if (params["userinfo"].isNullOrBlank()) null
                else structuredConfig(name, Protocol.HYSTERIA2,
                    host, port, group, params, "hysteria2",
                    f("password"))
            }
            "socks5", "socks" -> {
                if (f("username").isNotBlank())
                    params["username"] = f("username")
                if (f("password").isNotBlank())
                    params["password"] = f("password")
                structuredConfig(name, Protocol.SOCKS, host, port,
                    group, params, "socks", f("username"))
            }
            "http" -> {
                if (f("username").isNotBlank())
                    params["username"] = f("username")
                if (f("password").isNotBlank())
                    params["password"] = f("password")
                structuredConfig(name, Protocol.HTTP, host, port,
                    group, params, "http", f("username"))
            }
            "wireguard", "wg" -> {
                params["privateKey"] = f("private-key")
                params["publicKey"] = f("public-key")
                f("pre-shared-key", "preshared-key")
                    .takeIf { it.isNotBlank() }
                    ?.let { params["presharedKey"] = it }
                val addr = listOf(f("ip"), f("ipv6"))
                    .filter { it.isNotBlank() }.joinToString(",")
                if (addr.isNotBlank()) params["address"] = addr
                f("dns").takeIf { it.isNotBlank() }
                    ?.let { params["dns"] = it }
                f("mtu").takeIf { it.isNotBlank() }
                    ?.let { params["mtu"] = it }
                f("allowed-ips").takeIf { it.isNotBlank() }
                    ?.let { params["allowedIPs"] = it }
                f("persistent-keepalive", "keepalive")
                    .takeIf { it.isNotBlank() }
                    ?.let { params["persistentKeepalive"] = it }
                f("reserved").takeIf { it.isNotBlank() }
                    ?.let { params["reserved"] = it }
                // public-key was read as REALITY above; WG is
                // not a TLS/Reality outbound.
                params.remove("security"); params.remove("pbk")
                params.remove("sid")
                // amnezia-wg-option was silently ignored and
                // the config dialed plain WireGuard against
                // an Amnezia server. Map its flattened
                // subkeys onto the params["amnezia"] shape
                // AwgParams reads, as an AMNEZIAWG config;
                // present-but-unrecognised fails closed.
                var awg = false
                if (amneziaPresent) {
                    val awgKeys = listOf(
                        "jc" to "Jc", "jmin" to "Jmin",
                        "jmax" to "Jmax", "s1" to "S1",
                        "s2" to "S2", "s3" to "S3", "s4" to "S4",
                        "h1" to "H1", "h2" to "H2", "h3" to "H3",
                        "h4" to "H4", "i1" to "I1", "i2" to "I2",
                        "i3" to "I3", "i4" to "I4", "i5" to "I5")
                    val parts = awgKeys.mapNotNull { (k, label) ->
                        f(k, label).takeIf { it.isNotBlank() }
                            ?.let { "$label = $it" } }
                    if (parts.isEmpty()) {
                        if (params["unsupportedReasonFa"] == null)
                            params["unsupportedReasonFa"] =
                                "amnezia-wg-option این کانفیگ رو کاوه نمی‌خونه؛ وصل نمی‌شه."
                    } else {
                        params["amnezia"] =
                            parts.joinToString("; ")
                        awg = true
                    }
                }
                if (!isWgKey(params["privateKey"]) ||
                    !isWgKey(params["publicKey"])) null
                else structuredConfig(name,
                    if (awg) Protocol.AMNEZIAWG
                    else Protocol.WIREGUARD,
                    host, port, group, params, "wireguard",
                    params["privateKey"] ?: "")
            }
            else -> null // tuic/hysteria(v1)/snell/… unsupported
        }
    }

    /** True for a real WireGuard key: base64 (std or url-safe,
     *  padded or not) decoding to exactly 32 bytes. */
    internal fun isWgKey(k: String?): Boolean {
        val t = k?.trim().orEmpty()
        if (t.isEmpty()) return false
        val norm = t.replace('-', '+').replace('_', '/')
        if (norm.any { it !in
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=" })
            return false
        return try {
            Base64.getDecoder().decode(
                norm + "=".repeat((4 - norm.length % 4) % 4)
            ).size == 32
        } catch (e: Exception) { false }
    }

    private fun validCidrEntry(e: String): Boolean =
        if (':' in e) Cidr.parse6(e) != null
        else Cidr.parse(e) != null

    /** Every WireGuard/AmneziaWG .conf block in [text].
     *  Tunnelix 2.3.1 comparison (2026-12-22): it splits
     *  several [Interface] blocks, reads "# Name =", is
     *  section-aware (first [Peer] only), accumulates repeated
     *  Address/DNS/AllowedIPs lines, strips inline comments
     *  and validates keys/addresses at import. Kaveh did none
     *  of that: a pasted multi-conf blob became one card from
     *  the first value of each key, name always "WireGuard",
     *  Reserved dropped, invalid keys saved as dead cards. */
    fun parseWireGuardConfs(text: String,
                            group: String = "Manual"):
            List<ServerConfig> {
        if (!text.contains("[Interface]", ignoreCase = true))
            return emptyList()
        // Chunk by [Interface] lines; a "# Name =" line just
        // above a block belongs to that block, not the last.
        val chunks = mutableListOf<String>()
        var cur = mutableListOf<String>()
        var carry = ""
        fun flush() {
            if (cur.any { it.trim().equals("[Interface]", true) })
                chunks += cur.joinToString("\n")
            cur = mutableListOf()
        }
        for (line in text.lineSequence()) {
            if (line.trim().equals("[Interface]", true) &&
                cur.any { it.trim().equals("[Interface]", true) }) {
                val nameIdx = cur.indexOfLast {
                    Regex("(?i)^\\s*#\\s*Name\\s*=")
                        .containsMatchIn(it) }
                if (nameIdx >= 0) {
                    carry = cur[nameIdx]
                    cur = cur.take(nameIdx).toMutableList()
                }
                flush()
                if (carry.isNotEmpty()) { cur += carry; carry = "" }
            }
            cur += line
        }
        flush()
        return chunks.mapNotNull {
            parseOneWireGuardConf(it, group) }
    }

    private fun parseOneWireGuardConf(text: String,
                                      group: String):
            ServerConfig? {
        var section = ""
        var peerSeen = false
        var peerCount = 0
        var name = ""
        val iface = mutableMapOf<String, String>()
        val peer = mutableMapOf<String, String>()
        val addresses = mutableListOf<String>()
        val dns = mutableListOf<String>()
        val allowed = mutableListOf<String>()
        fun splitList(v: String) = v.split(',', ' ', ';', '\t')
            .map { it.trim() }.filter { it.isNotEmpty() }
        for (rawLine in text.lineSequence()) {
            var line = rawLine.trim()
            if (line.startsWith("#")) {
                val m = Regex("(?i)^#\\s*Name\\s*=\\s*(.+)$")
                    .find(line)
                if (m != null && name.isEmpty())
                    name = m.groupValues[1].trim()
                continue
            }
            // Inline comment: values never contain '#'
            // (keys are base64, specs are <b 0x..> tags).
            line = line.substringBefore('#').trim()
            if (line.isEmpty()) continue
            if (line.startsWith("[")) {
                val sec = line.trim('[', ']', ' ').lowercase()
                section = when {
                    sec == "interface" -> "interface"
                    sec == "peer" && !peerSeen -> {
                        peerSeen = true; peerCount++; "peer" }
                    sec == "peer" -> { peerCount++; "skip" }
                    else -> "skip"
                }
                continue
            }
            val eq = line.indexOf('=')
            if (eq < 0) continue
            val key = line.substring(0, eq).trim().lowercase()
            val value = line.substring(eq + 1).trim()
            when (section) {
                "interface" -> when (key) {
                    "address" -> addresses += splitList(value)
                    "dns" -> dns += splitList(value)
                    else -> iface.putIfAbsent(key, value)
                }
                "peer" -> when (key) {
                    "allowedips" -> allowed += splitList(value)
                    else -> peer.putIfAbsent(key, value)
                }
            }
        }
        if (!peerSeen) return null
        val endpoint = peer["endpoint"].orEmpty()
        val (rawHost, parsedPort) =
            splitHostPort(endpoint) ?: return null
        val port = parsedPort ?: 51820
        val host = normalizeHost(rawHost) ?: return null
        val privateKey = iface["privatekey"].orEmpty()
        val publicKey = peer["publickey"].orEmpty()
        val presharedKey = peer["presharedkey"].orEmpty()
        if (!isWgKey(privateKey) || !isWgKey(publicKey))
            return null
        if (presharedKey.isNotBlank() && !isWgKey(presharedKey))
            return null
        if (addresses.any { !validCidrEntry(it) } ||
            allowed.any { !validCidrEntry(it) }) return null
        val amneziaKeys = listOf("jc", "jmin", "jmax", "s1",
            "s2", "s3", "s4", "h1", "h2", "h3", "h4", "i1",
            "i2", "i3", "i4", "i5", "headerprotectionkey",
            "contentpaddingaddition")
        val amnezia = amneziaKeys.any {
            !iface[it].isNullOrBlank() }
        val params = mutableMapOf(
            "privateKey" to privateKey,
            "address" to addresses.joinToString(","),
            "dns" to dns.joinToString(","),
            "publicKey" to publicKey,
            "allowedIps" to allowed.joinToString(","),
            "presharedKey" to presharedKey,
            "mtu" to iface["mtu"].orEmpty(),
            "persistentKeepalive" to
                peer["persistentkeepalive"].orEmpty())
        if (peerCount > 1) params["parseWarningFa"] =
            "این کانفیگ WireGuard چند peer داره؛ کاوه " +
            "فقط اولی رو می‌شناسه و شبکه‌های بقیه " +
            "peerها از تونل رد نمی‌شن"
        // Reserved (WARP client-id bytes) may sit in either
        // section; it used to be dropped from .conf imports.
        (peer["reserved"] ?: iface["reserved"])
            ?.takeIf { it.isNotBlank() }
            ?.let { params["reserved"] = it }
        return ServerConfig(
            id = stableId(text.trim()),
            name = name.ifBlank {
                "WireGuard " + if (':' in host)
                    "[$host]:$port" else "$host:$port" },
            protocol = if (amnezia) Protocol.AMNEZIAWG
                else Protocol.WIREGUARD,
            host = host, port = port, group = group,
            raw = text.trim(), params = params)
    }

    /** WireGuard .conf (first block; see parseWireGuardConfs). */
    fun parseWireGuardConf(text: String, group: String = "Manual",
                           name: String = ""): ServerConfig? =
        parseWireGuardConfs(text, group).firstOrNull()
            ?.let { if (name.isBlank()) it
                    else it.copy(name = name) }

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
        val ovpnHost = normalizeHost(
            remote.groupValues[1].removeSurrounding("[", "]"))
            ?: return null
        return ServerConfig(
            id = stableId(text), name = name,
            protocol = Protocol.OPENVPN, host = ovpnHost,
            port = port, group = group, raw = text,
            params = mapOf("transport" to proto)
        )
    }

    fun parseAny(text: String, group: String = "Manual"): ServerConfig? =
        parseMany(text, group).firstOrNull()

    private val LINK_SCHEMES = listOf(
        "vless://", "vmess://", "trojan://", "shadowsocks://",
        "ss://", "hysteria2://",
        "hy2://", "socks5h://", "socks5://", "socks4a://",
        "socks4://", "socks://",
        "wireguard://", "wg://", "masque://",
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
            List<ServerConfig> = parseManyDepth(text, group, 0)

    private fun parseManyDepth(text: String, group: String,
                               depth: Int,
                               allowBareHttp: Boolean = true):
            List<ServerConfig> {
        if (depth > MAX_WRAP_DEPTH ||
            text.length > MAX_SUB_BYTES) return emptyList()
        val t = text.trim()
        if (t.isEmpty()) return emptyList()
        // Raw gzip pasted/file-imported as byte-per-char text.
        if (t.length >= 2 && t[0].code == 0x1f && t[1].code == 0x8b) {
            gunzipOrNull(t.toByteArray(Charsets.ISO_8859_1))?.let {
                return parseManyDepth(
                    String(it, Charsets.UTF_8), group,
                    depth + 1, allowBareHttp) }
            return emptyList()
        }
        parseWireGuardConfs(t, group).takeIf { it.isNotEmpty() }
            ?.let { return it }
        parseOvpn(t, group)?.let { return listOf(it) }
        // Clash YAML / sing-box JSON pasted or file-imported.
        parseStructured(t, group)?.let { return it }
        // Base64 subscription body (no scheme visible); the
        // decoded body may itself be gzip / Clash / sing-box.
        if (!t.contains("://")) {
            val decoded = b64DecodeBytes(
                t.replace(Regex("\\s"), ""))
            if (decoded != null &&
                decoded.size <= MAX_SUB_BYTES) {
                gunzipOrNull(decoded)?.let {
                    return parseManyDepth(
                        String(it, Charsets.UTF_8), group,
                        depth + 1, allowBareHttp) }
                val text2 = String(decoded, Charsets.UTF_8)
                if (text2.contains("://") ||
                    parseStructured(text2, group) != null)
                    return parseManyDepth(text2, group,
                        depth + 1, allowBareHttp)
            }
            return emptyList()
        }
        // Split at every scheme start so concatenated links separate.
        val low = t.lowercase()
        val found = mutableListOf<Triple<Int, Int, String>>()
        for (scheme in LINK_SCHEMES) {
            var i = low.indexOf(scheme)
            while (i >= 0) {
                found += Triple(i, scheme.length, scheme)
                i = low.indexOf(scheme, i + scheme.length)
            }
        }
        // Drop scheme matches overlapping a longer scheme:
        // "vless://" contains "ss://" at offset 3, which must not
        // split the vless link; back-to-back links still split.
        // Also drop a scheme that lives INSIDE the previous
        // link's fragment or query value: "#DE https://t.me/x"
        // used to spawn a bogus HTTP-proxy card and truncate
        // the real name, and an unencoded https:// inside
        // ?extra={...} split the link in half. An http(s)
        // authority WITH userinfo (@) is a real proxy link and
        // still splits; a bare URL in a name does not.
        val starts = mutableListOf<Int>()
        var coveredUntil = -1
        for ((start, len, scheme) in found.sortedWith(
                compareBy({ it.first }, { -it.second }))) {
            if (start < coveredUntil) continue
            val prevStart = starts.lastOrNull()
            if (prevStart != null && start > prevStart) {
                val between = t.substring(prevStart, start)
                val lineBetween = between.substringAfterLast('\n')
                val hashAt = lineBetween.indexOf('#')
                val inFragment = hashAt >= 0
                val prevChar = t.getOrNull(start - 1)
                val inQueryValue = prevChar != null &&
                    prevChar in "={\"'([,;"
                val httpLike = scheme == "http://" ||
                    scheme == "https://"
                val authority = t.substring(start + len)
                    .substringBefore('/').substringBefore('?')
                    .substringBefore('#')
                    .substringBefore('\n').substringBefore(' ')
                val hasUserinfo = '@' in authority
                if (inQueryValue ||
                    (inFragment && httpLike && !hasUserinfo))
                    continue
            }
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
            // A bare http(s):// URL with no credentials is
            // only a proxy link when it is the WHOLE input
            // the user pasted. Inside a subscription body /
            // announcement / HTML block page it is just a
            // link in text; turning it into a fake HTTP
            // proxy card replaced the whole healthy group.
            val lowChunk = chunk.lowercase()
            if ((lowChunk.startsWith("http://") ||
                    lowChunk.startsWith("https://")) &&
                '@' !in chunk.substringAfter("://")
                    .substringBefore('/')
                    .substringBefore('?')
                    .substringBefore('#') &&
                (!allowBareHttp || sorted.size > 1))
                continue
            val cfg = parseLink(chunk, group) ?: continue
            // MASQUE configs carry raw="" (secrets stay out
            // of raw): deduping by raw collapsed every
            // masque link in a blob into the first one.
            if (seen.add(cfg.raw.ifBlank { cfg.key }))
                out += cfg
        }
        return out
    }
}
