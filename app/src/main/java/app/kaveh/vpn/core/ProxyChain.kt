package app.kaveh.vpn.core

/**
 * Multi-hop proxy chain (YPtun-style selective chain), pure Kotlin:
 * no Android, no dependency on ServerConfig/XrayConfigBuilder, so it
 * unit-tests on a plain JVM and drops into core/ unchanged.
 *
 * ORDER CONTRACT (the one thing every caller must agree on):
 * [ProxyChain.hops] is OUTER-first — hops[0] is dialed directly by
 * this device, hops[1] is dialed through hops[0], ..., and the main
 * config is dialed through hops.last(). Traffic: device -> hops[0]
 * -> hops[1] -> ... -> main -> destination.
 *
 * Xray wiring: each outbound except hops[0] carries
 * streamSettings.sockopt.dialerProxy = tag of the hop it dials
 * through. The legacy v2ray "proxySettings" object is NOT used:
 * current Xray expresses chaining only via sockopt.dialerProxy
 * (which is also what Kaveh's existing single-hop chain emits).
 */

/** Mirror of core Protocol names (same spelling on purpose, so the
 *  integration mapping is ChainProtocol.valueOf(protocol.name)). */
enum class ChainProtocol {
    VLESS, VMESS, TROJAN, SHADOWSOCKS, HYSTERIA2, WIREGUARD,
    AMNEZIAWG, SOCKS, HTTP, SSTP, L2TP, OPENVPN, OPENCONNECT,
    UNKNOWN
}

/**
 * One node that can sit in (or at the end of) a chain. The caller
 * fills the capability flags from the real config:
 * - [fragmentApplies]: XrayConfigBuilder.fragmentApplies(config)
 * - [ssRelayTls]: SsPlugin.plan(config) is Plan.RelayTls
 * - [detourId]: params["detour"] ?: params["dialerProxy"] of an
 *   imported sing-box/Clash config, already resolved to a config id
 *   by the caller (the raw value is an outbound tag/name there).
 * - [transport]: effective transport name (kcp/quic/ws/...),
 *   so a UDP transport on a TCP protocol is visible here.
 */
data class ChainNode(
    val id: String,
    val protocol: ChainProtocol,
    val host: String = "",
    val port: Int = 0,
    val label: String = "",
    val fragmentApplies: Boolean = false,
    val ssRelayTls: Boolean = false,
    val detourId: String? = null,
    val transport: String = "",
) {
    /** UDP-carried node: Hysteria2 itself, or a UDP
     *  transport (kcp/quic/hysteria) under another protocol.
     *  UDP through sockopt.dialerProxy is unproven in Kaveh,
     *  so a chain containing one fails closed (same stance
     *  as WireGuard/MASQUE), never a discarded warning. */
    val isUdpCarried: Boolean get() =
        protocol == ChainProtocol.HYSTERIA2 ||
            transport.trim().lowercase() in
                setOf("kcp", "mkcp", "quic", "hysteria")
}

enum class ChainIssueCode {
    TOO_MANY_HOPS, BLANK_ID, DUPLICATE_HOP, MAIN_IN_CHAIN,
    UNSUPPORTED_HOP_PROTOCOL, UNSUPPORTED_MAIN_PROTOCOL,
    SS_RELAY_HOP, SS_RELAY_MAIN_WITH_CHAIN,
    MISSING_DETOUR_TARGET, DETOUR_CYCLE,
    SAME_ENDPOINT, UDP_THROUGH_CHAIN_UNPROVEN, BAD_ENDPOINT,
}

data class ChainIssue(
    val code: ChainIssueCode,
    val messageFa: String,
    /** Index into hops, or -1 for the main config / whole chain. */
    val hopIndex: Int = -1,
)

data class ChainValidation(
    val errors: List<ChainIssue>,
    val warnings: List<ChainIssue>,
) {
    val isValid: Boolean get() = errors.isEmpty()
    /** First error as a throwable, matching the existing style of
     *  loadChainConfig/outboundJson (Persian IllegalArgument). */
    fun requireValid() {
        errors.firstOrNull()?.let {
            throw IllegalArgumentException(it.messageFa) }
    }
}

data class ProxyChain(val hops: List<ChainNode>) {

    val isEmpty: Boolean get() = hops.isEmpty()
    val size: Int get() = hops.size

    /**
     * Outbound tag of hop [index]. A single hop keeps the legacy
     * tag "chain" so existing configs/tests/logs do not change;
     * multi-hop uses chain-1..chain-n (outer-first numbering).
     * None of these collide with proxy/direct/block/dns-out/fragment.
     */
    fun tagOf(index: Int): String {
        require(index in hops.indices) { "hop index out of range" }
        return if (hops.size == 1) "chain" else "chain-${index + 1}"
    }

    /** Tag the MAIN outbound must name in sockopt.dialerProxy,
     *  before fragment is considered; null = chain off. */
    fun dialerTagForMain(): String? =
        if (hops.isEmpty()) null else tagOf(hops.lastIndex)

    /** Tag hop [index] dials through (its neighbour is index-1
     *  because hops are outer-first); null for hops[0], which
     *  dials directly (or through fragment, see below). */
    fun dialerTagForHop(index: Int): String? {
        require(index in hops.indices) { "hop index out of range" }
        return if (index == 0) null else tagOf(index - 1)
    }

    fun validate(main: ChainNode,
                 maxHops: Int = MAX_HOPS): ChainValidation {
        val errors = mutableListOf<ChainIssue>()
        val warnings = mutableListOf<ChainIssue>()
        if (hops.size > maxHops) errors += ChainIssue(
            ChainIssueCode.TOO_MANY_HOPS,
            "زنجیره حداکثر $maxHops پرش می‌تونه داشته باشه؛ " +
                "یکی رو حذف کن.")
        if (main.id.isBlank()) errors += ChainIssue(
            ChainIssueCode.BLANK_ID,
            "سرور اصلی شناسه نداره؛ زنجیره ساخته نمی‌شه.")
        if (hops.isNotEmpty() &&
            main.protocol !in CHAINABLE_MAIN) errors += ChainIssue(
            ChainIssueCode.UNSUPPORTED_MAIN_PROTOCOL,
            "سرور اصلی با این پروتکل از داخل زنجیره وصل نمی‌شه؛ " +
                "زنجیره رو خاموش کن یا سرور دیگه‌ای انتخاب کن.")
        if (hops.isNotEmpty() && main.ssRelayTls) errors +=
            ChainIssue(ChainIssueCode.SS_RELAY_MAIN_WITH_CHAIN,
                "Shadowsocks با پلاگین obfs-tls با زنجیره کار " +
                    "نمی‌کنه؛ زنجیره رو خاموش کن.")
        val seen = HashMap<String, Int>()
        hops.forEachIndexed { i, hop ->
            val name = hop.label.ifBlank { hop.id }
            if (hop.id.isBlank()) errors += ChainIssue(
                ChainIssueCode.BLANK_ID,
                "پرش ${i + 1} زنجیره شناسه نداره.", i)
            else if (hop.id == main.id) errors += ChainIssue(
                ChainIssueCode.MAIN_IN_CHAIN,
                "سرور اصلی خودش تو زنجیره‌ست ($name)؛ این حلقه‌ست " +
                    "و وصل نمی‌شه، از زنجیره حذفش کن.", i)
            else seen.put(hop.id, i)?.let { first ->
                errors += ChainIssue(ChainIssueCode.DUPLICATE_HOP,
                    "«$name» دو بار تو زنجیره‌ست (پرش " +
                        "${first + 1} و ${i + 1})؛ این حلقه‌ست.", i)
            }
            if (hop.protocol !in CHAINABLE_HOP) errors += ChainIssue(
                ChainIssueCode.UNSUPPORTED_HOP_PROTOCOL,
                "پرش ${i + 1} زنجیره ($name) با این پروتکل کار " +
                    "نمی‌کنه؛ زنجیره رو عوض کن.", i)
            if (hop.ssRelayTls) errors += ChainIssue(
                ChainIssueCode.SS_RELAY_HOP,
                "پرش ${i + 1} زنجیره ($name) پلاگین obfs-tls " +
                    "داره و تو زنجیره پشتیبانی نمی‌شه؛ عوضش کن.", i)
            if (hop.host.isNotBlank() && hop.port !in 1..65535)
                errors += ChainIssue(ChainIssueCode.BAD_ENDPOINT,
                    "پورت پرش ${i + 1} زنجیره ($name) معتبر نیست.", i)
            // ERROR, not warning: the builder only honours
            // requireValid(), so a warning here was silently
            // discarded and the UDP node dialed through
            // dialerProxy anyway (unproven path).
            if (hop.isUdpCarried)
                errors += ChainIssue(
                    ChainIssueCode.UDP_THROUGH_CHAIN_UNPROVEN,
                    "پرش ${i + 1} زنجیره ($name) ‏UDP ـه " +
                        "(Hysteria2 یا ترنسپورت kcp/quic) و " +
                        "عبورش از داخل زنجیره تو کاوه کار " +
                        "نمی‌کنه؛ زنجیره رو عوض کن یا خاموشش کن.",
                    i)
        }
        if (hops.isNotEmpty() && main.isUdpCarried)
            errors += ChainIssue(
                ChainIssueCode.UDP_THROUGH_CHAIN_UNPROVEN,
                "سرور اصلی UDP ـه (Hysteria2 یا ترنسپورت " +
                    "kcp/quic) و عبورش از داخل زنجیره تو کاوه " +
                    "کار نمی‌کنه؛ زنجیره رو خاموش کن یا سرور " +
                    "دیگه‌ای انتخاب کن.")
        // Same endpoint twice under different ids (e.g. the same
        // server imported from two subscriptions): not a hard loop
        // in Xray, but a useless hop that doubles latency.
        val endpoints = HashMap<String, Int>()
        (hops + main).forEachIndexed { i, n ->
            if (n.host.isBlank() || n.port !in 1..65535)
                return@forEachIndexed
            val key = "${n.protocol}/${n.host.lowercase()}:${n.port}"
            if (endpoints.put(key, i) != null)
                warnings += ChainIssue(
                    ChainIssueCode.SAME_ENDPOINT,
                    "دو نقطه‌ی زنجیره یه سرورن (${n.host}:${n.port})؛" +
                        " یکیش اضافه‌ست.",
                    if (i < hops.size) i else -1)
        }
        return ChainValidation(errors, warnings)
    }

    /**
     * Where the fragment freedom outbound may sit. Fragment only
     * fragments the TLS ClientHello of the connection it directly
     * carries, so with a chain it can only be the dialer of the
     * OUTERMOST hop. Putting it on the main/inner hop would make
     * that hop dial directly through fragment, bypassing the outer
     * hops (real-IP leak past the chain). If the outermost hop does
     * not speak TCP+TLS, fragment is dropped WITH a reason — never
     * emitted as an orphan outbound nobody dials (the current
     * single-hop builder does emit that orphan when the main is
     * TLS but the chain hop is not).
     */
    fun planFragment(enabled: Boolean, main: ChainNode):
            FragmentPlan {
        if (!enabled) return FragmentPlan(
            forMain = false, forHopIndex = null, droppedReasonFa = null)
        if (hops.isEmpty()) return if (main.fragmentApplies)
            FragmentPlan(forMain = true, forHopIndex = null,
                droppedReasonFa = null)
        else FragmentPlan(forMain = false, forHopIndex = null,
            droppedReasonFa = "فرگمنت روی این سرور اعمال نمی‌شه.")
        return if (hops[0].fragmentApplies)
            FragmentPlan(forMain = false, forHopIndex = 0,
                droppedReasonFa = null)
        else FragmentPlan(forMain = false, forHopIndex = null,
            droppedReasonFa = "فرگمنت با این زنجیره اعمال نمی‌شه: " +
                "پرش اول زنجیره TCP+TLS نیست و فرگمنت فقط روی " +
                "همون پرش می‌تونه بشینه.")
    }

    /** Full dialer wiring for main + every hop, fragment included. */
    fun wiring(main: ChainNode, fragmentEnabled: Boolean): Wiring {
        val frag = planFragment(fragmentEnabled, main)
        val mainDialer = when {
            hops.isNotEmpty() -> dialerTagForMain()
            frag.forMain -> FRAGMENT_TAG
            else -> null
        }
        val hopWirings = hops.mapIndexed { i, hop ->
            HopWiring(
                node = hop, index = i, tag = tagOf(i),
                dialerTag = when {
                    i == 0 && frag.forHopIndex == 0 -> FRAGMENT_TAG
                    else -> dialerTagForHop(i)
                })
        }
        return Wiring(mainDialerTag = mainDialer, hops = hopWirings,
            fragment = frag)
    }

    companion object {
        const val MAX_HOPS = 4
        const val FRAGMENT_TAG = "fragment"
        val RESERVED_TAGS = setOf(
            "proxy", "direct", "block", "dns-out", FRAGMENT_TAG)

        /** Protocols usable as a hop: Xray outbounds that can be
         *  dialed through another outbound. WireGuard/AmneziaWG
         *  cannot (existing builder throws), the PPP/OpenVPN/
         *  OpenConnect engines are not Xray outbounds at all. */
        val CHAINABLE_HOP: Set<ChainProtocol> = setOf(
            ChainProtocol.VLESS, ChainProtocol.VMESS,
            ChainProtocol.TROJAN, ChainProtocol.SHADOWSOCKS,
            ChainProtocol.HYSTERIA2, ChainProtocol.SOCKS,
            ChainProtocol.HTTP)
        /** Main may be anything chainable; WireGuard main through
         *  a chain is rejected by the existing builder/service. */
        val CHAINABLE_MAIN: Set<ChainProtocol> = CHAINABLE_HOP

        fun isCandidate(node: ChainNode, mainId: String): Boolean =
            node.id.isNotBlank() && node.id != mainId &&
                node.protocol in CHAINABLE_HOP && !node.ssRelayTls &&
                !node.isUdpCarried
    }
}

data class FragmentPlan(
    val forMain: Boolean,
    val forHopIndex: Int?,
    val droppedReasonFa: String?,
) {
    val emitted: Boolean get() = forMain || forHopIndex != null
}

data class HopWiring(
    val node: ChainNode,
    val index: Int,
    val tag: String,
    val dialerTag: String?,
)

data class Wiring(
    val mainDialerTag: String?,
    val hops: List<HopWiring>,
    val fragment: FragmentPlan,
)

object ProxyChainJson {

    /** streamSettings.sockopt fragment for a dialer tag, or null. */
    fun sockoptJson(dialerTag: String?): String? =
        dialerTag?.let { """{"dialerProxy": "${esc(it)}"}""" }

    private fun esc(s: String): String = buildString(s.length) {
        for (c in s) when (c) {
            '\\' -> append("\\\\"); '"' -> append("\\\"")
            '\n' -> append("\\n"); '\r' -> append("\\r")
            '\t' -> append("\\t")
            else -> if (c < ' ') append("\\u%04x".format(c.code))
                    else append(c)
        }
    }

    /**
     * Assemble [main, hop1, hop2, ...] outbound JSON strings from
     * renderer output. Renderer contract = today's outboundJson:
     * every outbound is emitted with "tag": "proxy" and with
     * sockopt.dialerProxy already set to the dialerTag it was
     * handed (or absent when handed null). This function renames
     * hop tags and VERIFIES the dialer wiring instead of trusting
     * it: a missing/wrong dialerProxy would silently dial direct
     * past the chain, so any mismatch throws (fail closed).
     *
     * Structural (MiniJson), not regex-over-JSON: a nested
     * {"tag":"proxy"} (xhttp downloadSettings/extra, a header
     * value, ...) used to false-reject a valid outbound, and
     * the regex rename rewrote nested tags too. Only the
     * TOP-LEVEL tag and streamSettings.sockopt.dialerProxy
     * are the wiring; any other nested dialerProxy (the
     * downloadSettings one the builder injects) must still
     * name the same dialer, never a bypass.
     */
    fun assembleOutbounds(mainJson: String,
                          hopJsons: List<String>,
                          wiring: Wiring): List<String> {
        require(hopJsons.size == wiring.hops.size) {
            "تعداد خروجی‌های زنجیره با پرش‌ها نمی‌خونه." }
        val main = parseOutbound(mainJson, "سرور اصلی")
        checkDialer(main, wiring.mainDialerTag, "سرور اصلی")
        val out = mutableListOf(mainJson)
        val tags = mutableListOf("proxy")
        wiring.hops.forEachIndexed { i, hop ->
            val who = "پرش ${i + 1} زنجیره"
            val obj = parseOutbound(hopJsons[i], who)
            checkDialer(obj, hop.dialerTag, who)
            // Rename only the top-level tag value span in
            // the renderer's own text (formatting and any
            // nested "tag":"proxy" stay untouched); fall
            // back to re-serialising if the span is not
            // found in plain form.
            out += renameTopLevelTag(hopJsons[i], hop.tag)
                ?: MiniJson.stringify(
                    LinkedHashMap(obj).apply {
                        this["tag"] = hop.tag })
            tags += hop.tag
        }
        if (tags.distinct().size != tags.size)
            throw IllegalArgumentException(
                "تگ خروجی‌های زنجیره تکراریه؛ وصل نمی‌شه.")
        return out
    }

    /** Replace the value of the TOP-LEVEL "tag" key in
     *  [json] with [newTag], or null when it is not in
     *  plain (unescaped) form. Depth/string aware, so a
     *  nested {"tag":"proxy"} is never the one renamed. */
    private fun renameTopLevelTag(json: String,
                                  newTag: String): String? {
        var i = 0
        var depth = 0
        fun stringEnd(from: Int): Int {
            var j = from + 1
            while (j < json.length) {
                when (json[j]) {
                    '\\' -> j += 2
                    '"' -> return j + 1
                    else -> j++
                }
            }
            return -1
        }
        while (i < json.length) {
            when (json[i]) {
                '"' -> {
                    val end = stringEnd(i)
                    if (end < 0) return null
                    if (depth == 1 &&
                        json.substring(i + 1, end - 1) == "tag") {
                        var j = end
                        while (j < json.length &&
                            json[j].isWhitespace()) j++
                        if (j < json.length && json[j] == ':') {
                            j++
                            while (j < json.length &&
                                json[j].isWhitespace()) j++
                            if (j < json.length &&
                                json[j] == '"') {
                                val valueEnd = stringEnd(j)
                                if (valueEnd < 0) return null
                                return json.replaceRange(
                                    j, valueEnd,
                                    "\"${esc(newTag)}\"")
                            }
                        }
                    }
                    i = end
                }
                '{', '[' -> { depth++; i++ }
                '}', ']' -> { depth--; i++ }
                else -> i++
            }
        }
        return null
    }

    private fun parseOutbound(json: String,
                              whoFa: String):
            Map<String, Any?> {
        val obj = MiniJson.parseObject(json)
            ?: throw IllegalArgumentException(
                "خروجی $whoFa JSON معتبر نیست؛ وصل نمی‌شه.")
        if (obj["tag"] != "proxy")
            throw IllegalArgumentException(
                "خروجی $whoFa تگ proxy نداره؛ وصل نمی‌شه.")
        return obj
    }

    private fun checkDialer(obj: Map<String, Any?>,
                            dialerTag: String?,
                            whoFa: String) {
        val stream = obj["streamSettings"] as? Map<*, *>
        val sockopt = stream?.get("sockopt") as? Map<*, *>
        val topDialer = sockopt?.get("dialerProxy")
        if (dialerTag == null) {
            if (topDialer != null)
                throw IllegalArgumentException(
                    "$whoFa نباید dialerProxy داشته باشه ولی داره؛" +
                        " برای جلوگیری از مسیر اشتباه وصل نمی‌شه.")
        } else if (topDialer != dialerTag) {
            throw IllegalArgumentException(
                "$whoFa باید از داخل «$dialerTag» وصل بشه ولی " +
                    "dialerProxy ـش اون نیست؛ برای جلوگیری از " +
                    "اتصال مستقیم بی‌صدا وصل نمی‌شه.")
        }
        // Nested dialerProxy (xhttp downloadSettings): the
        // builder injects the same dialer there; anything
        // else (direct, another hop, a non-string) is a
        // bypass of the chain for the download leg.
        fun walk(v: Any?) {
            when (v) {
                is Map<*, *> -> for ((k, value) in v) {
                    if (k == "dialerProxy") {
                        if (value != dialerTag)
                            throw IllegalArgumentException(
                                "$whoFa یه dialerProxy داخلی " +
                                    "داره که با زنجیره نمی‌خونه؛ " +
                                    "برای جلوگیری از اتصال " +
                                    "مستقیم بی‌صدا وصل نمی‌شه.")
                    } else walk(value)
                }
                is List<*> -> v.forEach { walk(it) }
            }
        }
        // Top-level sockopt already checked exactly; walk
        // everything else so a second dialer cannot hide.
        for ((k, value) in obj)
            if (k != "streamSettings") walk(value)
        stream?.forEach { (k, value) ->
            if (k != "sockopt") walk(value) }
        sockopt?.forEach { (k, value) ->
            if (k != "dialerProxy") walk(value) }
    }

    /**
     * Reference renderer for plain SOCKS5/HTTP hops, for tests and
     * demos ONLY. In Kaveh, outboundJson stays the renderer for
     * every protocol (credentials, transports, plugins live there);
     * do not grow a second full renderer here.
     */
    fun renderSocksHttpHop(node: ChainNode, dialerTag: String?,
                           user: String = "",
                           pass: String = ""): String {
        require(node.protocol == ChainProtocol.SOCKS ||
            node.protocol == ChainProtocol.HTTP) {
            "reference renderer is socks/http only" }
        val proto = if (node.protocol == ChainProtocol.SOCKS)
            "socks" else "http"
        val users = if (user.isNotEmpty() && pass.isNotEmpty())
            """, "users": [{"user": "${esc(user)}", """ +
                """"pass": "${esc(pass)}"}]""" else ""
        val stream = sockoptJson(dialerTag)?.let {
            """, "streamSettings": {"sockopt": $it}""" } ?: ""
        return """{"tag": "proxy", "protocol": "$proto", """ +
            """"settings": {"servers": [{"address": """ +
            """"${esc(node.host)}", "port": ${node.port}$users}]""" +
            """}$stream}"""
    }
}

/** Ordered selection edits for the settings UI (pure, testable). */
object ChainSelection {
    fun add(ids: List<String>, id: String,
            maxHops: Int = ProxyChain.MAX_HOPS): List<String> =
        if (id.isBlank() || id in ids || ids.size >= maxHops) ids
        else ids + id

    fun remove(ids: List<String>, id: String): List<String> =
        ids - id

    /** Tap behaviour: selected -> remove, unselected -> append
     *  (append = innermost, i.e. dialed last before main). */
    fun toggle(ids: List<String>, id: String,
               maxHops: Int = ProxyChain.MAX_HOPS): List<String> =
        if (id in ids) remove(ids, id) else add(ids, id, maxHops)

    fun move(ids: List<String>, from: Int, to: Int): List<String> {
        if (from !in ids.indices || to !in ids.indices ||
            from == to) return ids
        val out = ids.toMutableList()
        out.add(to, out.removeAt(from))
        return out
    }
}

/**
 * Persistence codec for the ordered hop ids (SharedPreferences).
 * New format "v1:id1,id2" (outer-first). A legacy single
 * chain_config_id value (no prefix) decodes as a one-hop chain, so
 * upgrading users keep their chain. Duplicates are PRESERVED on
 * decode so validate() can report the loop instead of the codec
 * silently rewriting the user's selection.
 */
object ChainCodec {
    private const val PREFIX = "v1:"

    // Total codec: ids can embed a manual username with
    // comma/space (manual-...-user name,1) — the old
    // require() crashed the chain toggle click. Escape
    // %, comma and whitespace; decode reverses it.
    private fun esc(id: String): String = buildString {
        for (c in id) when {
            c == '%' -> append("%25")
            c == ',' -> append("%2C")
            c.isWhitespace() -> append(
                "%" + c.code.toString(16).uppercase()
                    .padStart(2, '0'))
            else -> append(c)
        }
    }

    private fun unesc(s: String): String {
        if ('%' !in s) return s
        val out = StringBuilder()
        var i = 0
        while (i < s.length) {
            val hex = if (s[i] == '%' && i + 2 < s.length)
                s.substring(i + 1, i + 3)
                    .toIntOrNull(16) else null
            if (hex != null) {
                out.append(hex.toChar()); i += 3
            } else { out.append(s[i]); i++ }
        }
        return out.toString()
    }

    fun encode(ids: List<String>): String =
        if (ids.isEmpty()) ""
        else PREFIX + ids.joinToString(",") { esc(it) }

    fun decode(raw: String?): List<String> {
        val s = raw?.trim().orEmpty()
        if (s.isEmpty()) return emptyList()
        if (!s.startsWith(PREFIX)) return listOf(s)
        return s.removePrefix(PREFIX).split(',')
            .map { unesc(it.trim()) }
            .filter { it.isNotEmpty() }
    }
}

data class DetourResolution(
    val chain: ProxyChain,
    val issues: List<ChainIssue>,
) {
    val isValid: Boolean get() = issues.isEmpty()
}

/**
 * Resolve an imported per-config chain (sing-box detour / Clash
 * dialer-proxy) into an ordered ProxyChain. main.detourId names
 * the hop dialed just before main (innermost); that hop's own
 * detourId names the next one out, and so on. The collected list
 * is therefore inner-first and is reversed to the outer-first
 * contract. Cycles (a -> b -> a, or back to main) and missing
 * targets are reported, never silently dialed direct — today
 * outboundJson rejects every detour config outright; this is the
 * path to honouring the ones whose targets were imported too.
 */
fun resolveDetours(main: ChainNode,
                   byId: Map<String, ChainNode>,
                   maxHops: Int = ProxyChain.MAX_HOPS):
        DetourResolution {
    val issues = mutableListOf<ChainIssue>()
    val innerFirst = mutableListOf<ChainNode>()
    val visited = mutableSetOf(main.id)
    var nextId = main.detourId?.takeIf { it.isNotBlank() }
    while (nextId != null) {
        if (innerFirst.size >= maxHops) {
            issues += ChainIssue(ChainIssueCode.TOO_MANY_HOPS,
                "زنجیره‌ی داخلی این کانفیگ بیشتر از $maxHops " +
                    "پرش داره؛ وصل نمی‌شه.")
            break
        }
        if (!visited.add(nextId)) {
            issues += ChainIssue(ChainIssueCode.DETOUR_CYCLE,
                "زنجیره‌ی داخلی این کانفیگ حلقه داره " +
                    "(برمی‌گرده به «$nextId»)؛ وصل نمی‌شه.")
            break
        }
        val hop = byId[nextId]
        if (hop == null) {
            issues += ChainIssue(
                ChainIssueCode.MISSING_DETOUR_TARGET,
                "پرش زنجیره‌ی داخلی این کانفیگ («$nextId») تو " +
                    "کانفیگ‌ها پیدا نشد؛ برای جلوگیری از اتصال " +
                    "مستقیم بی‌صدا وصل نمی‌شه.")
            break
        }
        innerFirst += hop
        nextId = hop.detourId?.takeIf { it.isNotBlank() }
    }
    val chain = ProxyChain(innerFirst.reversed())
    if (issues.isEmpty())
        issues += chain.validate(main, maxHops).errors
    return DetourResolution(chain, issues)
}
