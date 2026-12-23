package app.kaveh.vpn.core

import java.net.IDN
import java.util.Base64

/**
 * Happ routing-profile support (selective port of the Happ
 * subscription-routing format; see README.md in the staging
 * folder for sources). Pure Kotlin/JVM: no Android types, no
 * network, no device identifiers. In particular this code
 * never sends an HWID (X-HWID / x-device-*) anywhere — it
 * only parses a profile the caller already received, and it
 * refuses to fetch profile/geo URLs by itself.
 *
 * A profile arrives as one of:
 *  - `happ://routing/add/<base64-json>`     (store only)
 *  - `happ://routing/onadd/<base64-json>`   (store + activate)
 *  - `happ://routing/off`                   (deactivate)
 *  - the `Routing` subscription response header (a happ://
 *    link, plain one-line JSON, or base64 JSON)
 *  - a `happ://routing/...` line (or `#routing:` line) inside
 *    the subscription body
 * plus a separate `routing-enable: 1|true|0|false` header.
 *
 * Fail-safe contract: a structurally malformed profile is
 * rejected whole ([HappResult.Invalid]) so the caller keeps
 * its existing routing; individual dangerous/invalid entries
 * (ext: file references, catch-all CIDRs, bad regexps, ...)
 * are dropped with a warning instead of reaching Xray, where
 * one bad rule can make the core refuse the whole config or,
 * worse, silently route everything direct.
 */

enum class HappAction { ADD, ON_ADD, OFF }

enum class HappGroup(val tag: String) {
    BLOCK("block"), PROXY("proxy"), DIRECT("direct")
}

data class HappDns(
    /** "DoH" or "DoU". */
    val type: String,
    /** Xray DNS server address: https://host/path for DoH,
     *  a plain IP/host (UDP) for DoU. Already validated. */
    val address: String,
    /** Bootstrap IP from RemoteDNSIP/DomesticDNSIP, if any. */
    val bootstrapIp: String? = null,
)

data class HappProfile(
    val name: String,
    /** Unmatched traffic: true = proxy, false = direct.
     *  Default true (fail-safe: no leak). */
    val globalProxy: Boolean = true,
    /** Group check order; first matching group wins. */
    val routeOrder: List<HappGroup> = HappRouting.DEFAULT_ORDER,
    val directSites: List<String> = emptyList(),
    val directIp: List<String> = emptyList(),
    val proxySites: List<String> = emptyList(),
    val proxyIp: List<String> = emptyList(),
    val blockSites: List<String> = emptyList(),
    val blockIp: List<String> = emptyList(),
    /** AsIs | IPIfNonMatch | IPOnDemand (canonical case). */
    val domainStrategy: String = "IPIfNonMatch",
    val remoteDns: HappDns? = null,
    val domesticDns: HappDns? = null,
    /** dns.hosts entries, domain -> literal IP only. */
    val dnsHosts: Map<String, String> = emptyMap(),
    /** Validated https URLs. NEVER downloaded by this code;
     *  the caller decides (consent + checksum) or ignores
     *  them and uses Kaveh's bundled geo files. */
    val geoipUrl: String? = null,
    val geositeUrl: String? = null,
    val lastUpdated: String? = null,
    /** Parsed but not applied by Kaveh (no FakeDNS inbound). */
    val fakeDns: Boolean = false,
    val useChunkFiles: Boolean = false,
) {
    fun sites(g: HappGroup): List<String> = when (g) {
        HappGroup.BLOCK -> blockSites
        HappGroup.PROXY -> proxySites
        HappGroup.DIRECT -> directSites
    }

    fun ips(g: HappGroup): List<String> = when (g) {
        HappGroup.BLOCK -> blockIp
        HappGroup.PROXY -> proxyIp
        HappGroup.DIRECT -> directIp
    }

    val usesGeo: Boolean get() =
        HappGroup.values().any { g ->
            sites(g).any { it.startsWith("geosite:") } ||
                ips(g).any { it.startsWith("geoip:") }
        }
}

sealed class HappResult {
    data class Profile(
        val profile: HappProfile,
        val action: HappAction,
        val warnings: List<String> = emptyList(),
    ) : HappResult()

    object Off : HappResult()

    /** Header value was an https URL. Not fetched here:
     *  fetching is the caller's explicit, consented step. */
    data class RemoteUrl(val url: String) : HappResult()

    data class Invalid(val reason: String) : HappResult()
}

data class HappCompileOptions(
    val proxyTag: String = "proxy",
    val directTag: String = "direct",
    val blockTag: String = "block",
    /** Geo files present+verified (Kaveh: XrayEnv.geoOk).
     *  When false, geoip:/geosite: entries are dropped —
     *  Xray refuses the whole config on a missing category. */
    val geoAvailable: Boolean = true,
    /** Optional allow-lists of categories that exist in the
     *  geo files actually shipped. When non-null, unknown
     *  categories are dropped instead of breaking the core. */
    val knownGeosite: Set<String>? = null,
    val knownGeoip: Set<String>? = null,
    /** GlobalProxy=false means "everything unmatched goes
     *  direct" — a leak if the user did not ask for split
     *  tunnelling. Default false: catch-all stays proxy and
     *  a warning is emitted. Enable only after user consent. */
    val allowDirectCatchAll: Boolean = false,
    /** Emit the final catch-all rule. Disable when another
     *  rule already owns the tail (e.g. WireGuard split
     *  AllowedIPs in XrayConfigBuilder). */
    val includeCatchAll: Boolean = true,
    /** Emit split-DNS servers + their tag routing rules. */
    val includeDns: Boolean = true,
)

data class HappCompiled(
    /** Xray routing rule JSON objects, in check order,
     *  ready to splice into XrayConfigBuilder's rule list
     *  AFTER its DNS/IPv6/UDP safety rules. */
    val rulesJson: List<String>,
    val domainStrategy: String,
    /** Xray dns.servers entries (JSON objects as strings):
     *  domestic first (scoped to DirectSites), then remote.
     *  Empty when the profile carries no usable DNS. */
    val dnsServersJson: List<String>,
    /** dns.hosts JSON object, or null. */
    val dnsHostsJson: String?,
    /** inboundTag rules that pin domestic DNS queries to
     *  direct and remote DNS queries to proxy. These must
     *  sit with the other dns-module rules, before [rulesJson]. */
    val dnsRoutingRulesJson: List<String>,
    val catchAllTag: String,
    val warnings: List<String>,
)

object HappRouting {
    val DEFAULT_ORDER = listOf(
        HappGroup.BLOCK, HappGroup.DIRECT, HappGroup.PROXY)

    const val MAX_JSON_CHARS = 256 * 1024
    const val MAX_ENTRIES_PER_LIST = 2000
    const val MAX_TOTAL_ENTRIES = 6000
    const val MAX_ENTRY_CHARS = 512
    const val MAX_REGEXP_CHARS = 1024
    const val MAX_NAME_CHARS = 128
    const val MAX_DNS_HOSTS = 256
    /** Explicit CIDRs wider than this are dropped: a direct
     *  /0../7 (or v6 shorter than /16) would quietly turn the
     *  VPN off for a huge slice of the internet. Country
     *  ranges belong in geoip: categories. */
    const val MIN_V4_PREFIX = 8
    const val MIN_V6_PREFIX = 16

    // ------------------------------------------------ entry points

    /** Parse a happ://routing/... link (also accepts a
     *  percent-encoded link, as panels sometimes emit). */
    fun parseLink(raw: String): HappResult {
        var s = raw.trim()
        if (s.startsWith("happ%3A", ignoreCase = true))
            s = percentDecode(s)
        if (!s.lowercase().startsWith("happ://routing/"))
            return HappResult.Invalid("not a happ routing link")
        val rest = s.substring("happ://routing/".length)
        val actionPart = rest.substringBefore('/')
            .substringBefore('?').substringBefore('#')
            .lowercase()
        return when (actionPart) {
            "off" -> HappResult.Off
            "add", "onadd" -> {
                val payload = rest.substringAfter('/', "")
                    .substringBefore('#').trim()
                if (payload.isEmpty())
                    return HappResult.Invalid("empty routing payload")
                val json = decodeBase64Text(payload)
                    ?: return HappResult.Invalid(
                        "routing payload is not valid base64")
                parseJson(json, if (actionPart == "onadd")
                    HappAction.ON_ADD else HappAction.ADD)
            }
            else -> HappResult.Invalid(
                "unknown routing action: $actionPart")
        }
    }

    /** Parse the value of a `Routing` response header (or a
     *  `#routing:` body line): happ:// link, plain JSON,
     *  `base64:<...>` / bare base64 JSON, `off`, or an https
     *  URL (returned unfetched as [HappResult.RemoteUrl]). */
    fun parseHeaderValue(raw: String?): HappResult {
        val s = raw?.trim().orEmpty()
        if (s.isEmpty())
            return HappResult.Invalid("empty routing header")
        if (s.equals("off", ignoreCase = true) ||
            s.equals("happ://routing/off", ignoreCase = true))
            return HappResult.Off
        if (s.startsWith("happ://", ignoreCase = true) ||
            s.startsWith("happ%3A", ignoreCase = true))
            return parseLink(s)
        if (s.startsWith("https://", ignoreCase = true)) {
            return if (validHttpsUrl(s) != null)
                HappResult.RemoteUrl(s)
            else HappResult.Invalid("invalid routing profile URL")
        }
        if (s.startsWith("{"))
            return parseJson(s, HappAction.ON_ADD)
        val b64 = if (s.startsWith("base64:", ignoreCase = true))
            s.substring(7) else s
        val json = decodeBase64Text(b64)
            ?: return HappResult.Invalid(
                "routing header is neither link, JSON nor base64")
        return parseJson(json, HappAction.ON_ADD)
    }

    /** `routing-enable` header: only 1/true enable; 0/false
     *  (and any other non-empty value, per panel practice)
     *  disable; absent/empty = null (no opinion). */
    fun parseRoutingEnable(raw: String?): Boolean? {
        val s = raw?.trim()?.lowercase().orEmpty()
        if (s.isEmpty()) return null
        return s == "1" || s == "true"
    }

    /** Find a routing profile inside a subscription body:
     *  a `happ://routing/...` line or a `#routing: <value>`
     *  line. Caller passes the already-decoded body text
     *  (base64/gzip unwrapping stays in ConfigParser). The
     *  header wins over the body — caller checks header first. */
    fun extractFromBody(body: String): HappResult? {
        if (body.length > 16_000_000) return null
        for (line in body.lineSequence()) {
            val t = line.trim().trimEnd(',', ';')
            when {
                t.startsWith("#routing:", ignoreCase = true) ->
                    return parseHeaderValue(
                        t.substring("#routing:".length).trim())
                t.startsWith("happ://routing/", ignoreCase = true) ->
                    return parseLink(t.substringBefore(' '))
            }
        }
        return null
    }

    // ------------------------------------------------ JSON profile

    fun parseJson(json: String,
                  action: HappAction = HappAction.ON_ADD):
            HappResult {
        if (json.length > MAX_JSON_CHARS)
            return HappResult.Invalid("routing profile too large")
        val root = MiniJsonHapp.parse(json) as? Map<*, *>
            ?: return HappResult.Invalid(
                "routing profile is not a JSON object")
        @Suppress("UNCHECKED_CAST")
        val obj = root as Map<String, Any?>
        val warnings = mutableListOf<String>()

        // Structural type errors reject the whole profile
        // (mins behaviour): guessing at a provider's intent
        // here can flip traffic direct.
        fun str(key: String): String? {
            val v = obj[key] ?: return null
            if (v !is String)
                throw BadProfile("$key must be a string")
            return v
        }
        fun bool(key: String): Boolean? {
            val v = obj[key] ?: return null
            return when (v) {
                is Boolean -> v
                is String -> when (v.trim().lowercase()) {
                    "true", "1" -> true
                    "false", "0" -> false
                    else -> throw BadProfile(
                        "$key must be a boolean")
                }
                else -> throw BadProfile("$key must be a boolean")
            }
        }
        fun list(key: String): List<String> {
            val v = obj[key] ?: return emptyList()
            val items: List<String> = when (v) {
                is String -> v.split(',', '\n', ';')
                is List<*> -> v.map {
                    it as? String ?: throw BadProfile(
                        "$key must be a list of strings")
                }
                else -> throw BadProfile(
                    "$key must be a string or list of strings")
            }
            val cleaned = items.map { it.trim() }
                .filter { it.isNotEmpty() }
            if (cleaned.size > MAX_ENTRIES_PER_LIST)
                throw BadProfile("$key has too many entries")
            return cleaned
        }

        return try {
            val knownKeys = setOf(
                "Name", "GlobalProxy", "RouteOrder",
                "DirectSites", "DirectIp", "ProxySites", "ProxyIp",
                "BlockSites", "BlockIp", "DomainStrategy",
                "RemoteDNSType", "RemoteDNSDomain", "RemoteDNSIP",
                "DomesticDNSType", "DomesticDNSDomain",
                "DomesticDNSIP", "RemoteDns", "DomesticDns",
                "DnsHosts", "Geoipurl", "Geositeurl",
                "LastUpdated", "FakeDNS", "UseChunkFiles")
            obj.keys.filter { it !in knownKeys }.forEach {
                warnings += "unknown key ignored: $it"
            }

            val name = str("Name")?.trim()
                ?.take(MAX_NAME_CHARS)
                ?.takeIf { it.isNotEmpty() }
                ?: run {
                    warnings += "Name missing; using default"
                    "Happ routing"
                }

            // RouteOrder: dash-joined group names, first match
            // wins; repeats/invalid words ignored, missing
            // groups appended so their lists still apply.
            val order = mutableListOf<HappGroup>()
            str("RouteOrder")?.split('-', ',', ' ')?.forEach { w ->
                val g = when (w.trim().lowercase()) {
                    "block" -> HappGroup.BLOCK
                    "proxy" -> HappGroup.PROXY
                    "direct" -> HappGroup.DIRECT
                    "" -> null
                    else -> {
                        warnings += "RouteOrder word ignored: $w"
                        null
                    }
                }
                if (g != null && g !in order) order += g
            }
            if (order.isEmpty()) order += DEFAULT_ORDER
            else DEFAULT_ORDER.forEach {
                if (it !in order) order += it
            }

            val strategyRaw = str("DomainStrategy")?.trim()
            val strategy = when (strategyRaw?.lowercase()) {
                null, "" -> "IPIfNonMatch"
                "asis" -> "AsIs"
                "ipifnonmatch" -> "IPIfNonMatch"
                "ipondemand" -> "IPOnDemand"
                else -> {
                    warnings += "DomainStrategy invalid, " +
                        "using IPIfNonMatch: $strategyRaw"
                    "IPIfNonMatch"
                }
            }

            // Six lists, validated entry by entry. geoip: in a
            // Sites list (and geosite: in an Ip list) is moved
            // to the matching list of the same group: Xray
            // domain rules only accept geosite:, ip rules only
            // geoip:, and panels do mix them up.
            val sites = mutableMapOf<HappGroup, MutableList<String>>()
            val ips = mutableMapOf<HappGroup, MutableList<String>>()
            HappGroup.values().forEach {
                sites[it] = mutableListOf()
                ips[it] = mutableListOf()
            }
            var total = 0
            fun addEntries(group: HappGroup, raw: List<String>,
                           ipList: Boolean, key: String) {
                for (entry in raw) {
                    if (++total > MAX_TOTAL_ENTRIES)
                        throw BadProfile("too many routing entries")
                    val e = entry.trim()
                    val lower = e.lowercase()
                    when {
                        lower.startsWith("ext:") ||
                            lower.startsWith("ext-domain:") ->
                            warnings += "$key entry dropped " +
                                "(external file reference): $e"
                        lower.startsWith("geoip:") -> {
                            val v = cleanGeoEntry(e, "geoip")
                            if (v == null) warnings +=
                                "$key entry dropped (bad geoip): $e"
                            else ips.getValue(group) += v
                        }
                        lower.startsWith("geosite:") -> {
                            val v = cleanGeoEntry(e, "geosite")
                            if (v == null) warnings +=
                                "$key entry dropped (bad geosite): $e"
                            else sites.getValue(group) += v
                        }
                        ipList -> {
                            val v = cleanIpEntry(e)
                            if (v == null) warnings +=
                                "$key entry dropped (bad IP/CIDR): $e"
                            else ips.getValue(group) += v
                        }
                        else -> {
                            val v = cleanDomainEntry(e, group)
                            if (v == null) warnings +=
                                "$key entry dropped (bad domain): $e"
                            else sites.getValue(group) += v
                        }
                    }
                }
            }
            addEntries(HappGroup.DIRECT, list("DirectSites"), false, "DirectSites")
            addEntries(HappGroup.DIRECT, list("DirectIp"), true, "DirectIp")
            addEntries(HappGroup.PROXY, list("ProxySites"), false, "ProxySites")
            addEntries(HappGroup.PROXY, list("ProxyIp"), true, "ProxyIp")
            addEntries(HappGroup.BLOCK, list("BlockSites"), false, "BlockSites")
            addEntries(HappGroup.BLOCK, list("BlockIp"), true, "BlockIp")

            val profile = HappProfile(
                name = name,
                globalProxy = bool("GlobalProxy") ?: true,
                routeOrder = order,
                directSites = sites.getValue(HappGroup.DIRECT).distinct(),
                directIp = ips.getValue(HappGroup.DIRECT).distinct(),
                proxySites = sites.getValue(HappGroup.PROXY).distinct(),
                proxyIp = ips.getValue(HappGroup.PROXY).distinct(),
                blockSites = sites.getValue(HappGroup.BLOCK).distinct(),
                blockIp = ips.getValue(HappGroup.BLOCK).distinct(),
                domainStrategy = strategy,
                remoteDns = parseDns(
                    str("RemoteDNSType"), str("RemoteDNSDomain"),
                    str("RemoteDNSIP"), str("RemoteDns"),
                    "RemoteDNS", warnings),
                domesticDns = parseDns(
                    str("DomesticDNSType"), str("DomesticDNSDomain"),
                    str("DomesticDNSIP"), str("DomesticDns"),
                    "DomesticDNS", warnings),
                dnsHosts = parseDnsHosts(obj["DnsHosts"], warnings),
                geoipUrl = parseGeoUrl(
                    str("Geoipurl"), "Geoipurl", warnings),
                geositeUrl = parseGeoUrl(
                    str("Geositeurl"), "Geositeurl", warnings),
                lastUpdated = when (val v = obj["LastUpdated"]) {
                    null -> null
                    is String -> v.trim().take(64)
                        .takeIf { it.isNotEmpty() }
                    is MiniJsonHapp.Num -> v.raw.take(64)
                    else -> throw BadProfile(
                        "LastUpdated must be a string or number")
                },
                fakeDns = bool("FakeDNS") ?: false,
                useChunkFiles = bool("UseChunkFiles") ?: false,
            )
            if (profile.fakeDns)
                warnings += "FakeDNS requested but not applied " +
                    "(Kaveh has no FakeDNS inbound)"
            if (strategy == "AsIs" &&
                HappGroup.values().any {
                    profile.ips(it).isNotEmpty() })
                warnings += "DomainStrategy AsIs with IP rules: " +
                    "IP rules only match IP destinations, " +
                    "sniffed domains will not hit them"
            HappResult.Profile(profile, action, warnings)
        } catch (e: BadProfile) {
            HappResult.Invalid(e.message ?: "invalid profile")
        }
    }

    private class BadProfile(msg: String) : Exception(msg)

    // ------------------------------------------------ compile to Xray

    fun compile(profile: HappProfile,
                options: HappCompileOptions = HappCompileOptions()):
            HappCompiled {
        val warnings = mutableListOf<String>()
        fun tag(g: HappGroup) = when (g) {
            HappGroup.BLOCK -> options.blockTag
            HappGroup.PROXY -> options.proxyTag
            HappGroup.DIRECT -> options.directTag
        }
        fun filterGeo(entries: List<String>, kind: String,
                      known: Set<String>?): List<String> =
            entries.filter { e ->
                if (!e.startsWith("$kind:")) return@filter true
                if (!options.geoAvailable) {
                    warnings += "geo entry dropped (geo files " +
                        "unavailable): $e"
                    return@filter false
                }
                val cat = e.substring(kind.length + 1)
                    .substringBefore('@')
                if (known != null && cat !in known) {
                    warnings += "geo entry dropped (category " +
                        "not in shipped geo files): $e"
                    return@filter false
                }
                true
            }

        val rules = mutableListOf<String>()
        for (group in profile.routeOrder) {
            // Domain and IP entries MUST be separate rules:
            // fields inside one Xray field-rule are ANDed, so
            // a combined rule would match almost nothing.
            val domains = filterGeo(profile.sites(group),
                "geosite", options.knownGeosite)
            if (domains.isNotEmpty())
                rules += ruleJson("domain", domains, tag(group))
            val ips = filterGeo(profile.ips(group),
                "geoip", options.knownGeoip)
            if (ips.isNotEmpty())
                rules += ruleJson("ip", ips, tag(group))
        }

        val catchAll = if (profile.globalProxy) options.proxyTag
            else if (options.allowDirectCatchAll) options.directTag
            else {
                warnings += "GlobalProxy=false (unmatched = " +
                    "direct) not applied without user consent; " +
                    "catch-all stays proxy"
                options.proxyTag
            }
        if (options.includeCatchAll)
            rules += "{\"type\":\"field\",\"network\":\"tcp,udp\"," +
                "\"outboundTag\":${jsonStr(catchAll)}}"

        // Split DNS: domestic resolver scoped to DirectSites
        // (skipFallback so other names never leak to it),
        // remote resolver for everything else. Tag rules pin
        // domestic queries direct and remote queries to proxy,
        // mirroring Kaveh's existing dns-ir/dns-module wiring.
        val dnsServers = mutableListOf<String>()
        val dnsRules = mutableListOf<String>()
        if (options.includeDns) {
            profile.domesticDns?.let { dns ->
                val domains = filterGeo(profile.directSites,
                    "geosite", options.knownGeosite)
                if (domains.isNotEmpty()) {
                    dnsServers += buildString {
                        append("{\"address\":")
                            .append(jsonStr(dns.address))
                        append(",\"domains\":[")
                        append(domains.joinToString(",") {
                            jsonStr(it) })
                        append("],\"skipFallback\":true,")
                        append("\"tag\":\"dns-happ-domestic\"}")
                    }
                    dnsRules += "{\"type\":\"field\"," +
                        "\"inboundTag\":[\"dns-happ-domestic\"]," +
                        "\"outboundTag\":" +
                        "${jsonStr(options.directTag)}}"
                } else warnings += "DomesticDNS ignored: " +
                    "no DirectSites to scope it to"
            }
            profile.remoteDns?.let { dns ->
                dnsServers += "{\"address\":" +
                    "${jsonStr(dns.address)}," +
                    "\"tag\":\"dns-happ-remote\"}"
                dnsRules += "{\"type\":\"field\"," +
                    "\"inboundTag\":[\"dns-happ-remote\"]," +
                    "\"outboundTag\":${jsonStr(options.proxyTag)}}"
            }
        }
        // dns.hosts: explicit DnsHosts plus the DoH
        // bootstrap IPs (RemoteDNSIP/DomesticDNSIP), which
        // were parsed and then never used — resolving the
        // DoH hostname itself then depended on the very DNS
        // being bootstrapped. An explicit DnsHosts entry
        // for the same name wins.
        val hosts = LinkedHashMap(profile.dnsHosts)
        if (options.includeDns) {
            for (dns in listOfNotNull(profile.remoteDns,
                    profile.domesticDns)) {
                val ip = dns.bootstrapIp ?: continue
                if (dns.type != "DoH") continue
                val host = httpsHost(dns.address) ?: continue
                if (!isValidIp(host)) hosts.putIfAbsent(host, ip)
            }
        }
        val hostsJson = if (options.includeDns &&
            hosts.isNotEmpty())
            hosts.entries.joinToString(",", "{", "}") {
                "${jsonStr(it.key)}:${jsonStr(it.value)}"
            } else null

        return HappCompiled(
            rulesJson = rules,
            domainStrategy = profile.domainStrategy,
            dnsServersJson = dnsServers,
            dnsHostsJson = hostsJson,
            dnsRoutingRulesJson = dnsRules,
            catchAllTag = catchAll,
            warnings = warnings,
        )
    }

    private fun ruleJson(field: String, values: List<String>,
                         outboundTag: String): String =
        "{\"type\":\"field\",\"$field\":[" +
            values.joinToString(",") { jsonStr(it) } +
            "],\"outboundTag\":${jsonStr(outboundTag)}}"

    // ------------------------------------------------ persistence

    /** Canonical JSON for storing one profile per
     *  subscription group (prefs/file), NOT per config —
     *  ServerConfig.params would duplicate it thousands of
     *  times. Round-trips through [parseJson]. */
    fun toJson(p: HappProfile): String {
        fun arr(v: List<String>) =
            v.joinToString(",", "[", "]") { jsonStr(it) }
        fun dnsJson(prefix: String, d: HappDns?): String =
            if (d == null) "" else
                ",\"${prefix}Type\":${jsonStr(d.type)}," +
                "\"${prefix}Domain\":${jsonStr(d.address)}," +
                "\"${prefix}IP\":${jsonStr(d.bootstrapIp ?: "")}"
        return buildString {
            append("{\"Name\":").append(jsonStr(p.name))
            append(",\"GlobalProxy\":")
                .append(jsonStr(p.globalProxy.toString()))
            append(",\"RouteOrder\":").append(jsonStr(
                p.routeOrder.joinToString("-") { it.tag }))
            append(",\"DirectSites\":").append(arr(p.directSites))
            append(",\"DirectIp\":").append(arr(p.directIp))
            append(",\"ProxySites\":").append(arr(p.proxySites))
            append(",\"ProxyIp\":").append(arr(p.proxyIp))
            append(",\"BlockSites\":").append(arr(p.blockSites))
            append(",\"BlockIp\":").append(arr(p.blockIp))
            append(",\"DomainStrategy\":")
                .append(jsonStr(p.domainStrategy))
            append(dnsJson("RemoteDNS", p.remoteDns))
            append(dnsJson("DomesticDNS", p.domesticDns))
            append(",\"DnsHosts\":{")
            append(p.dnsHosts.entries.joinToString(",") {
                "${jsonStr(it.key)}:${jsonStr(it.value)}"
            })
            append("}")
            append(",\"Geoipurl\":").append(jsonStr(p.geoipUrl ?: ""))
            append(",\"Geositeurl\":")
                .append(jsonStr(p.geositeUrl ?: ""))
            append(",\"LastUpdated\":")
                .append(jsonStr(p.lastUpdated ?: ""))
            append(",\"FakeDNS\":").append(jsonStr(p.fakeDns.toString()))
            append(",\"UseChunkFiles\":")
                .append(jsonStr(p.useChunkFiles.toString()))
            append("}")
        }
    }

    // ------------------------------------------------ entry validation

    private val GEO_CAT =
        Regex("^[a-z0-9][a-z0-9_\\-]*(@[a-z0-9_!\\-]+)?$")

    private fun cleanGeoEntry(e: String, kind: String): String? {
        val cat = e.substring(kind.length + 1).trim().lowercase()
        if (cat.isEmpty() || cat.length > 128) return null
        // Negations (geoip:!cn) are not portable across geo
        // files/clients; drop rather than guess.
        if (!GEO_CAT.matches(cat)) return null
        return "$kind:$cat"
    }

    /** Broad direct/block entries are a catch-all in
     *  disguise: keyword:e / keyword:com / domain:com /
     *  regexp:[a-z] direct or block nearly everything.
     *  Proxy-group breadth is harmless (proxy is the
     *  default anyway). Country TLDs (domain:ir) stay:
     *  that is a deliberate, bounded choice. */
    private val GENERIC_TLDS = setOf(
        "com", "net", "org", "io", "co", "me", "info",
        "biz", "xyz", "online", "site", "top", "app",
        "dev", "gg", "tv", "cc", "pro", "live", "world")
    private fun isBroadEntry(kind: String, value: String):
            Boolean = when (kind) {
        "keyword" -> value.length < 4 ||
            value in GENERIC_TLDS ||
            value in setOf("www", "http", "https", "cdn",
                "api", "mail", "web", "site", "online")
        "domain", "plain" ->
            ('.' !in value && value in GENERIC_TLDS) ||
                value.length < 2
        "regexp" -> {
            // Literal letters outside classes/escapes:
            // [a-z], .*\..* carry none and match all.
            var lit = 0; var inClass = false; var i = 0
            while (i < value.length) {
                val c = value[i]
                when {
                    c == '\\' -> i++
                    c == '[' -> inClass = true
                    c == ']' -> inClass = false
                    !inClass && c.isLetterOrDigit() -> lit++
                }
                i++
            }
            lit < 3
        }
        else -> false
    }

    private fun cleanDomainEntry(e: String,
                                 group: HappGroup): String? {
        val guarded = group != HappGroup.PROXY
        if (e.length > MAX_REGEXP_CHARS) return null
        val lower = e.lowercase()
        return when {
            lower.startsWith("regexp:") -> {
                val pat = e.substring(7)
                // Xray uses RE2, not Java regex: a Java-valid
                // lookahead/backreference made the CORE refuse
                // the whole config. Reject RE2-incompatible
                // constructs and every catch-all spelling
                // (regexp:. bypassed the old exact-match list),
                // and lowercase the prefix (REGEXP: was kept
                // verbatim and Xray does not recognise it).
                if (pat.isEmpty() || isCatchAllRegexp(pat) ||
                    (guarded && isBroadEntry("regexp", pat)) ||
                    !isRe2Compatible(pat)) null
                else try {
                    // Java syntax check only; (?P<name> is
                    // RE2-valid but Java spells it (?<name>.
                    java.util.regex.Pattern.compile(
                        pat.replace("(?P<", "(?<"))
                    "regexp:$pat"
                } catch (ex: Exception) { null }
            }
            lower.startsWith("keyword:") -> {
                val kw = e.substring(8).trim().lowercase()
                if (kw.isEmpty() || kw.length > MAX_ENTRY_CHARS ||
                    (guarded && isBroadEntry("keyword", kw)) ||
                    kw.any { it.isWhitespace() || it == '"' }) null
                else "keyword:$kw"
            }
            lower.startsWith("domain:") ->
                cleanHost(e.substring(7))?.takeIf {
                    !guarded || !isBroadEntry("domain", it)
                }?.let { "domain:$it" }
            lower.startsWith("full:") ->
                cleanHost(e.substring(5))?.let { "full:$it" }
            // Unknown prefix (foo:bar) is not Xray domain syntax.
            ':' in e -> null
            // No prefix: Xray treats it as a domain substring
            // (keyword) match. Keep Happ/Xray semantics as-is;
            // do not silently rewrite to domain:.
            else -> cleanHost(e)?.takeIf {
                !guarded || !isBroadEntry("plain", it) }
        }
    }

    /** True when [pat] matches (nearly) every domain: a
     *  direct/block catch-all in regexp clothing. Anchors,
     *  flag groups and one wrapping group are stripped, and
     *  any top-level alternative that is a catch-all core
     *  (.*, .+, .{0,}, [\\s\\S]*, lazy variants, a bare .)
     *  condemns the whole pattern. */
    internal fun isCatchAllRegexp(pat: String): Boolean {
        fun core(raw: String): String {
            var t = raw.trim()
            // Leading flag group (?i) / (?is) etc.
            if (t.startsWith("(?")) {
                val close = t.indexOf(')')
                if (close > 0 && t.substring(2, close)
                        .all { it.isLetter() || it == '-' })
                    t = t.substring(close + 1)
            }
            t = t.removePrefix("^").removePrefix("\\A")
                .removeSuffix("$").removeSuffix("\\z")
                .removeSuffix("\\Z")
            // Unwrap whole-pattern groups, repeatedly:
            // (.*), (?:.+), ((.*)), (.*)+, (?:.*)*
            while (true) {
                if (t.length > 1 && t.endsWith(")") == false &&
                    t[t.length - 2] == ')' &&
                    t.last() in "*+?")
                    t = t.dropLast(1)
                val open = listOf("(?:", "(").firstOrNull {
                    t.startsWith(it) && t.endsWith(")") &&
                        t.length > it.length } ?: break
                t = t.substring(open.length, t.length - 1)
                    .removePrefix("^").removeSuffix("$")
            }
            return t.removeSuffix("?").let {
                // Lazy quantifier: .*? / .+? / .{0,}?
                if (it.endsWith("*") || it.endsWith("+") ||
                    it.endsWith("}")) it else t }
        }
        // Split top-level alternatives (group/class aware).
        val alts = mutableListOf<String>()
        var depth = 0; var inClass = false; var cur = ""
        var i = 0
        while (i < pat.length) {
            val c = pat[i]
            when {
                c == '\\' && i + 1 < pat.length -> {
                    cur += pat.substring(i, i + 2); i += 2
                    continue }
                c == '[' -> inClass = true
                c == ']' -> inClass = false
                !inClass && c == '(' -> depth++
                !inClass && c == ')' -> depth--
                !inClass && depth == 0 && c == '|' -> {
                    alts += cur; cur = ""; i++; continue }
            }
            cur += c; i++
        }
        alts += cur
        val catchAll = setOf(".", ".*", ".+", ".?",
            "[\\s\\S]*", "[\\s\\S]+", "[\\d\\D]*",
            "[\\d\\D]+", "[\\w\\W]*", "[\\w\\W]+", "[^]*")
        return alts.any { alt ->
            val c = core(alt)
            c in catchAll ||
                Regex("^\\.\\{\\d*,\\d*\\}$").matches(c) ||
                Regex("^\\.\\{0,\\d+\\}$").matches(c) ||
                // Grouped alternation: (.*|foo) unwraps to
                // a top-level alternative list; recheck it.
                (c.length < alt.trim().length &&
                    isCatchAllRegexp(c))
        }
    }

    /** RE2 (Go regexp/syntax) compatibility gate: rejects
     *  lookahead/lookbehind, backreferences, atomic groups,
     *  possessive quantifiers, conditionals/subroutines,
     *  Java-only escapes (\\h \\G \\K \\R \\X \\Z...) and
     *  Java-only flags (x/u/d...) / \\p{Is...} classes.
     *  Escaped or in-class literals are not constructs. */
    internal fun isRe2Compatible(pat: String): Boolean {
        var i = 0
        var inClass = false
        // 0 = none, 1 = quantifier, 2 = lazy marker
        var quantState = 0
        while (i < pat.length) {
            val c = pat[i]
            when {
                c == '\\' -> {
                    if (i + 1 >= pat.length) return false
                    val e = pat[i + 1]
                    when {
                        // Backreference (outside a class,
                        // where \\1 is an octal escape RE2
                        // also accepts).
                        !inClass && e in '1'..'9' -> return false
                        e == 'k' || e == 'G' || e == 'K' ||
                            e == 'h' || e == 'H' || e == 'R' ||
                            e == 'X' || e == 'C' || e == 'Z' ||
                            e == 'e' -> return false
                        (e == 'p' || e == 'P') &&
                            pat.getOrNull(i + 2) == '{' -> {
                            val close = pat.indexOf('}', i + 3)
                            if (close < 0) return false
                            val name = pat.substring(i + 3, close)
                            // Java Is/In/java.* classes are
                            // not RE2 Unicode groups/scripts.
                            if (name.startsWith("Is") ||
                                name.startsWith("In") ||
                                name.contains('.')) return false
                            i = close + 1
                            quantState = 0
                            continue
                        }
                    }
                    i += 2
                    quantState = 0
                }
                c == '[' && !inClass -> {
                    inClass = true; i++
                    quantState = 0
                }
                c == ']' && inClass -> {
                    inClass = false; i++
                    quantState = 0
                }
                !inClass && c == '(' &&
                    pat.getOrNull(i + 1) == '?' -> {
                    val n = pat.getOrNull(i + 2)
                        ?: return false
                    when {
                        // (?: (?= (?! are lookahead except
                        // the non-capturing form.
                        n == ':' -> i += 3
                        n == 'P' -> {
                            // (?P<name>...) only; (?P=name)
                            // is a backreference.
                            if (pat.getOrNull(i + 3) != '<')
                                return false
                            val close = pat.indexOf('>', i + 4)
                            if (close < 0) return false
                            i = close + 1
                        }
                        n == '<' -> {
                            // (?<name>...) only; (?<= (?<!
                            // are lookbehind.
                            val after = pat.getOrNull(i + 3)
                            if (after == '=' || after == '!')
                                return false
                            val close = pat.indexOf('>', i + 3)
                            if (close < 0) return false
                            i = close + 1
                        }
                        // Flag group (?imsU) / (?imsU-imsU:...)
                        n.isLetter() || n == '-' -> {
                            var j = i + 2
                            while (j < pat.length &&
                                (pat[j].isLetter() ||
                                    pat[j] == '-')) {
                                if (pat[j] !in "imsU-")
                                    return false
                                j++
                            }
                            if (j >= pat.length ||
                                (pat[j] != ')' && pat[j] != ':'))
                                return false
                            i = j + 1
                        }
                        // (?> atomic, (?# comment, (?( cond,
                        // (?& (?R subroutine, (?= (?!, ...
                        else -> return false
                    }
                    quantState = 0
                }
                !inClass && (c == '*' || c == '+' ||
                    c == '?') -> {
                    // Possessive quantifiers (*+ ++ ?+) and
                    // nested repetitions are RE2-invalid;
                    // a single ? right after a quantifier is
                    // the lazy marker, which RE2 accepts.
                    when {
                        quantState == 2 -> return false
                        quantState == 1 && c == '?' ->
                            quantState = 2
                        quantState == 1 -> return false
                        else -> quantState = 1
                    }
                    i++
                }
                !inClass && c == '}' -> {
                    // {n,m}+ possessive (a literal } with
                    // no {n,m} before it is just a char).
                    val braceQuantifier = Regex(
                        "\\{\\d+(,\\d*)?$")
                        .containsMatchIn(pat.substring(0, i))
                    if (braceQuantifier &&
                        pat.getOrNull(i + 1) == '+')
                        return false
                    quantState = if (braceQuantifier) 1 else 0
                    i++
                }
                else -> {
                    // Java class intersection [a-z&&[^b]]
                    // is not RE2 syntax.
                    if (inClass && c == '&' &&
                        pat.getOrNull(i + 1) == '&')
                        return false
                    quantState = 0
                    i++
                }
            }
        }
        return true
    }

    /** Hostname/suffix validation + IDN punycode. A bare TLD
     *  suffix like "ru" is legitimate (domain:ru style). */
    private fun cleanHost(raw: String): String? {
        var h = raw.trim().lowercase().trimEnd('.')
        if (h.startsWith("*.")) h = h.substring(2)
        if (h.isEmpty() || h.length > 253) return null
        if (h.any { it.isWhitespace() || it in "\"'<>|\\^`{}" })
            return null
        val ascii = try {
            if (h.all { it.code < 128 }) h
            else IDN.toASCII(h, IDN.ALLOW_UNASSIGNED)
        } catch (ex: Exception) { return null }
        if (!Regex("^[a-z0-9_\\-]+(\\.[a-z0-9_\\-]+)*$")
                .matches(ascii)) return null
        if (ascii.startsWith("-") || ascii.contains(".-") ||
            ascii.contains("-.")) return null
        return ascii
    }

    private fun cleanIpEntry(e: String): String? {
        if (e.length > MAX_ENTRY_CHARS) return null
        val addr = e.substringBefore('/')
        val prefix = if ('/' in e)
            e.substringAfter('/').toIntOrNull() ?: return null
        else null
        if (':' in addr) {
            if (!isValidIpv6(addr)) return null
            val p = prefix ?: 128
            if (p !in MIN_V6_PREFIX..128) return null
            return if (prefix == null) addr.lowercase()
            else "${addr.lowercase()}/$p"
        }
        if (!isValidIpv4(addr)) return null
        val p = prefix ?: 32
        if (p !in MIN_V4_PREFIX..32) return null
        return if (prefix == null) addr else "$addr/$p"
    }

    internal fun isValidIpv4(s: String): Boolean {
        val parts = s.split('.')
        if (parts.size != 4) return false
        return parts.all {
            it.isNotEmpty() && it.length <= 3 &&
                it.all { c -> c.isDigit() } &&
                (it.length == 1 || it[0] != '0') &&
                (it.toIntOrNull() ?: -1) in 0..255
        }
    }

    internal fun isValidIpv6(s: String): Boolean {
        if (s.isEmpty() || s.length > 45) return false
        if (!s.all { it.isDigit() || it in 'a'..'f' ||
                it in 'A'..'F' || it == ':' || it == '.' })
            return false
        // InetAddress.getByName on a literal never does DNS,
        // but only after the charset gate above.
        return try {
            val a = java.net.InetAddress.getByName(s)
            a is java.net.Inet6Address && ':' in s
        } catch (ex: Exception) { false }
    }

    internal fun isValidIp(s: String): Boolean =
        isValidIpv4(s) || isValidIpv6(s)

    // ------------------------------------------------ DNS / geo URLs

    private fun parseDns(typeRaw: String?, domainRaw: String?,
                         ipRaw: String?, legacyRaw: String?,
                         label: String,
                         warnings: MutableList<String>): HappDns? {
        val type = typeRaw?.trim()
        val domain = domainRaw?.trim().orEmpty()
        val ip = ipRaw?.trim().orEmpty()
        val legacy = legacyRaw?.trim().orEmpty()
        if (type.isNullOrEmpty() && domain.isEmpty() &&
            ip.isEmpty() && legacy.isEmpty()) return null
        if (ip.isNotEmpty() && !isValidIp(ip)) {
            warnings += "$label IP invalid, DNS ignored: $ip"
            return null
        }
        val effectiveType = when (type?.lowercase()) {
            null, "" -> when {
                domain.startsWith("https://",
                    ignoreCase = true) -> "DoH"
                domain.isNotEmpty() -> "DoH"
                legacy.isNotEmpty() && !isValidIp(legacy) -> "DoH"
                else -> "DoU"
            }
            "doh" -> "DoH"
            "dou" -> "DoU"
            else -> {
                warnings += "$label type invalid, DNS ignored: $type"
                return null
            }
        }
        val address: String = if (effectiveType == "DoH") {
            val candidate = when {
                domain.isNotEmpty() -> domain
                legacy.isNotEmpty() && !isValidIp(legacy) -> legacy
                ip.isNotEmpty() -> ip
                legacy.isNotEmpty() -> legacy
                else -> ""
            }
            normalizeDoh(candidate) ?: run {
                warnings += "$label DoH address invalid, " +
                    "DNS ignored: $candidate"
                return null
            }
        } else {
            // DoU: plain UDP resolver. Prefer the literal IP;
            // a hostname is kept only if it is a clean host.
            val candidate = when {
                ip.isNotEmpty() -> ip
                isValidIp(domain) -> domain
                isValidIp(legacy) -> legacy
                domain.isNotEmpty() -> cleanHost(
                    domain.removePrefix("udp://")) ?: ""
                legacy.isNotEmpty() -> cleanHost(legacy) ?: ""
                else -> ""
            }
            if (candidate.isEmpty()) {
                warnings += "$label DoU address invalid, DNS ignored"
                return null
            }
            candidate
        }
        return HappDns(effectiveType, address,
            ip.takeIf { it.isNotEmpty() })
    }

    /** DoH address: https URL kept (no credentials/fragment),
     *  bare host/IP becomes https://host/dns-query. Plain
     *  http is rejected — DNS must not downgrade. */
    private fun normalizeDoh(raw: String): String? {
        val s = raw.trim()
        if (s.isEmpty()) return null
        if (s.startsWith("http://", ignoreCase = true)) return null
        if (s.startsWith("https://", ignoreCase = true))
            return validHttpsUrl(s)
        val host = if (isValidIp(s)) {
            if (':' in s) "[$s]" else s
        } else cleanHost(s) ?: return null
        return "https://$host/dns-query"
    }

    /** Host part of an https URL authority, bracket-aware:
     *  https://[::1]:443/x -> ::1. Null when malformed. */
    internal fun httpsHost(s: String): String? {
        if (!s.startsWith("https://", ignoreCase = true))
            return null
        val authority = s.substring(8).substringBefore('/')
            .substringBefore('?')
        if (authority.isEmpty() || '@' in authority) return null
        return if (authority.startsWith("[")) {
            val close = authority.indexOf(']')
            if (close <= 1) null
            else authority.substring(1, close)
        } else authority.substringBefore(':')
            .takeIf { it.isNotEmpty() }
    }

    /** https URL with a real host, no userinfo, no fragment,
     *  no whitespace/control characters. Returns it or null.
     *  IPv6 literals must be bracketed (https://[::1]/...);
     *  the old substringBefore(':') host split rejected
     *  every bracketed IPv6 URL. */
    internal fun validHttpsUrl(s: String): String? {
        if (s.length > 2048) return null
        if (!s.startsWith("https://", ignoreCase = true))
            return null
        if (s.any { it.isWhitespace() || it.code < 0x20 })
            return null
        val rest = s.substring(8)
        if (rest.isEmpty() || '#' in rest) return null
        val authority = rest.substringBefore('/')
            .substringBefore('?')
        if (authority.isEmpty() || '@' in authority) return null
        val host: String
        val port: String
        if (authority.startsWith("[")) {
            val close = authority.indexOf(']')
            if (close <= 1) return null
            host = authority.substring(1, close)
            val tail = authority.substring(close + 1)
            if (tail.isNotEmpty() && !tail.startsWith(":"))
                return null
            port = tail.removePrefix(":")
            // Bracketed form is for IP literals only.
            if (!isValidIp(host)) return null
        } else {
            // Unbracketed multi-colon authority is not a
            // valid URL host (bare IPv6).
            if (authority.count { it == ':' } > 1) return null
            host = authority.substringBefore(':')
            port = authority.substringAfter(':', "")
            if (!isValidIp(host) && cleanHost(host) == null)
                return null
        }
        if (port.isNotEmpty() &&
            (port.toIntOrNull() ?: -1) !in 1..65535) return null
        return s
    }

    /**
     * Category codes present in a geoip.dat/geosite.dat
     * (lowercased), or null when the bytes are not a
     * well-formed geo list. The .dat files are protobuf:
     * GeoIPList/GeoSiteList { repeated entry = 1 }, each
     * entry's field 1 is its country/category code string.
     * A shallow wire-format scan lists the codes without a
     * protobuf dependency, so HappStore can pass real
     * allowlists to compile() and an unknown/custom
     * category is dropped instead of making the core
     * refuse the whole config.
     */
    internal fun geoCategories(bytes: ByteArray): Set<String>? {
        var i = 0
        fun varint(): Long? {
            var result = 0L; var shift = 0
            while (true) {
                if (i >= bytes.size || shift > 63) return null
                val b = bytes[i++].toInt() and 0xff
                result = result or
                    ((b and 0x7f).toLong() shl shift)
                if (b and 0x80 == 0) return result
                shift += 7
            }
        }
        // Skip one field body of wire type [wt]; false = bad.
        fun skip(wt: Long): Boolean = when (wt) {
            0L -> varint() != null
            1L -> if (i + 8 <= bytes.size) {
                i += 8; true } else false
            2L -> {
                val len = varint() ?: return false
                if (len < 0 || len > bytes.size - i) false
                else { i += len.toInt(); true }
            }
            5L -> if (i + 4 <= bytes.size) {
                i += 4; true } else false
            else -> false
        }
        val codes = mutableSetOf<String>()
        while (i < bytes.size) {
            val tag = varint() ?: return null
            val field = tag ushr 3; val wt = tag and 7
            if (field != 1L || wt != 2L) {
                if (!skip(wt)) return null
                continue
            }
            val entryLen = varint() ?: return null
            if (entryLen < 0 || entryLen > bytes.size - i)
                return null
            val entryEnd = i + entryLen.toInt()
            // First field-1 string inside the entry is the
            // category code; skip the rest of the entry.
            var code: String? = null
            while (i < entryEnd) {
                val innerTag = varint() ?: return null
                val innerField = innerTag ushr 3
                val innerWt = innerTag and 7
                if (innerField == 1L && innerWt == 2L &&
                    code == null) {
                    val len = varint() ?: return null
                    if (len < 0 || len > entryEnd - i)
                        return null
                    code = String(bytes, i, len.toInt(),
                        Charsets.UTF_8)
                    i += len.toInt()
                } else if (!skip(innerWt)) return null
                if (i > entryEnd) return null
            }
            if (i != entryEnd) return null
            code?.trim()?.lowercase()
                ?.takeIf { it.isNotEmpty() }
                ?.let { codes += it }
        }
        return codes.takeIf { it.isNotEmpty() }
    }

    private fun parseGeoUrl(raw: String?, label: String,
                            warnings: MutableList<String>):
            String? {
        val s = raw?.trim().orEmpty()
        if (s.isEmpty()) return null
        val ok = validHttpsUrl(s)
        if (ok == null)
            warnings += "$label invalid (https required), " +
                "ignored: $s"
        return ok
    }

    private fun parseDnsHosts(raw: Any?,
                              warnings: MutableList<String>):
            Map<String, String> {
        if (raw == null) return emptyMap()
        if (raw !is Map<*, *>)
            throw BadProfile("DnsHosts must be an object")
        val out = LinkedHashMap<String, String>()
        for ((k, v) in raw) {
            if (out.size >= MAX_DNS_HOSTS) {
                warnings += "DnsHosts truncated at $MAX_DNS_HOSTS"
                break
            }
            val host = cleanHost(k.toString())
            val ip = (v as? String)?.trim()
            // IP values only: a domain value would let the
            // profile redirect names through another name
            // resolution step Kaveh does not audit.
            if (host == null || ip == null || !isValidIp(ip)) {
                warnings += "DnsHosts entry dropped: $k -> $v"
                continue
            }
            out[host] = ip
        }
        return out
    }

    // ------------------------------------------------ small helpers

    internal fun decodeBase64Text(raw: String): String? {
        val cleaned = raw.trim()
            .replace(Regex("\\s"), "")
            .replace('-', '+').replace('_', '/')
        if (cleaned.isEmpty() ||
            cleaned.length > MAX_JSON_CHARS * 2) return null
        if (!cleaned.all { it.isLetterOrDigit() || it == '+' ||
                it == '/' || it == '=' }) return null
        val padded = cleaned + "=".repeat(
            (4 - cleaned.length % 4) % 4)
        return try {
            val bytes = Base64.getDecoder().decode(padded)
            if (bytes.size > MAX_JSON_CHARS) null
            else String(bytes, Charsets.UTF_8)
        } catch (e: Exception) { null }
    }

    private fun percentDecode(s: String): String {
        val bytes = java.io.ByteArrayOutputStream()
        var i = 0
        while (i < s.length) {
            if (s[i] == '%' && i + 2 < s.length) {
                val hex = s.substring(i + 1, i + 3)
                val v = hex.toIntOrNull(16)
                if (v != null) {
                    bytes.write(v); i += 3; continue
                }
            }
            bytes.write(s[i].code); i++
        }
        return String(bytes.toByteArray(), Charsets.UTF_8)
    }

    internal fun jsonStr(s: String): String = buildString {
        append('"')
        for (c in s) when (c) {
            '"' -> append("\\\"")
            '\\' -> append("\\\\")
            '\n' -> append("\\n")
            '\r' -> append("\\r")
            '\t' -> append("\\t")
            else -> if (c.code < 0x20)
                append("\\u%04x".format(c.code)) else append(c)
        }
        append('"')
    }
}

/**
 * Minimal strict JSON parser for this file only, so the
 * staging copy is self-contained and unit-testable without
 * Android/org.json. On integration, Kaveh's existing
 * MiniJson (Config.kt, internal) can replace it 1:1 — same
 * value shapes (Map/List/String/Num/Boolean/null). Depth and
 * size are capped; trailing garbage is rejected.
 */
internal object MiniJsonHapp {
    data class Num(val raw: String)

    fun parse(text: String): Any? {
        if (text.length > HappRouting.MAX_JSON_CHARS) return null
        val p = Parser(text)
        return try {
            p.ws()
            val v = p.value(0)
            p.ws()
            if (p.atEnd()) v else null
        } catch (e: Exception) { null }
    }

    private class Parser(private val s: String) {
        private var i = 0
        fun atEnd() = i >= s.length
        fun ws() {
            while (i < s.length && s[i] in " \t\n\r") i++
        }
        private fun fail(): Nothing =
            throw IllegalArgumentException("json")
        private fun peek(): Char =
            if (i < s.length) s[i] else fail()

        fun value(depth: Int): Any? {
            if (depth > 32) fail()
            ws()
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
                i++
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
            val sb = StringBuilder()
            while (true) {
                if (i >= s.length) fail()
                val c = s[i++]
                when {
                    c == '"' -> return sb.toString()
                    c == '\\' -> {
                        if (i >= s.length) fail()
                        when (val e = s[i++]) {
                            '"' -> sb.append('"')
                            '\\' -> sb.append('\\')
                            '/' -> sb.append('/')
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                if (i + 4 > s.length) fail()
                                val hex = s.substring(i, i + 4)
                                val code = hex.toIntOrNull(16)
                                    ?: fail()
                                i += 4
                                if (code in 0xD800..0xDBFF &&
                                    i + 6 <= s.length &&
                                    s[i] == '\\' && s[i + 1] == 'u') {
                                    val lo = s.substring(
                                        i + 2, i + 6)
                                        .toIntOrNull(16)
                                    if (lo != null &&
                                        lo in 0xDC00..0xDFFF) {
                                        i += 6
                                        sb.appendCodePoint(
                                            0x10000 +
                                                ((code - 0xD800)
                                                    shl 10) +
                                                (lo - 0xDC00))
                                    } else sb.append(code.toChar())
                                } else sb.append(code.toChar())
                            }
                            else -> fail()
                        }
                    }
                    c.code < 0x20 -> fail()
                    else -> sb.append(c)
                }
            }
        }

        private fun number(): Num {
            val start = i
            if (peek() == '-') i++
            if (i >= s.length || !s[i].isDigit()) fail()
            if (s[i] == '0') i++ else
                while (i < s.length && s[i].isDigit()) i++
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
            return Num(s.substring(start, i))
        }
    }
}
