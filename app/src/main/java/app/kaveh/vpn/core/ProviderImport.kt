package app.kaveh.vpn.core

/**
 * Provider bulk import (phase 2). Parsers are pure and unit-tested on
 * fixtures shaped like the real public lists, which were downloaded
 * and inspected live on 2026-12-20:
 *  - IPVanish configs.zip: 3619 .ovpn, ipvanish-US-Buffalo-buf-a36.ovpn
 *    (proto udp, remote buf-a36.ipvanish.com 443)
 *  - PIA openvpn.zip: 166 .ovpn, albania.ovpn (remote al.privacy.network 1198)
 *  - Nord ovpn.zip: 30684 .ovpn under ovpn_udp/ + ovpn_tcp/, *_2.6 dupes,
 *    de978.nordvpn.com.udp.ovpn (remote <ip> 1231)
 *  - TorGuard TCP/UDP zips: 52 .ovpn each,
 *    TorGuard.Australia.Sydney.ovpn (remote au.torguard.com 1195)
 *  - PrivateVPN serverlist page: 83 *.pvdata.host hosts (de-ber, ...)
 * Credentials are applied to every imported config. City only in UI:
 * where the source has no city (PIA/Nord), display the server host
 * label, never a country name.
 */
object ProviderImport {

    val zipUrls: Map<String, List<String>> = mapOf(
        "pia" to listOf(
            "https://www.privateinternetaccess.com/openvpn/openvpn.zip"),
        "ipvanish" to listOf(
            "https://configs.ipvanish.com/configs/configs.zip"),
        "nordvpn" to listOf(
            "https://downloads.nordcdn.com/configs/archives/servers/ovpn.zip"),
        "torguard" to listOf(
            "https://torguard.net/downloads/OpenVPN-UDP-Linux.zip",
            "https://torguard.net/downloads/OpenVPN-TCP-Linux.zip"),
    )

    private fun withCreds(c: ServerConfig, user: String, pass: String) =
        c.copy(params = c.params + mapOf("username" to user,
            "password" to pass))

    /** Generic: .ovpn entries (filename to text) -> configs. */
    fun fromOvpnEntries(providerId: String, group: String,
                        entries: List<Pair<String, String>>,
                        username: String, password: String,
                        limit: Int = 20000): List<ServerConfig> {
        val out = mutableListOf<ServerConfig>()
        val seen = mutableSetOf<String>()
        for ((file, text) in entries) {
            if (!file.endsWith(".ovpn", true)) continue
            if (file.contains("_2.6.")) continue // Nord duplicate variant
            val base = file.substringAfterLast('/').removeSuffix(".ovpn")
            val parsed = ConfigParser.parseOvpn(text, group, base)
                ?: continue
            val key = parsed.host + ":" + parsed.port + ":" +
                (parsed.params["transport"] ?: "")
            if (!seen.add(key)) continue
            var (city, cc) = cityCountry(providerId, base, parsed.host)
            if (cc.isEmpty()) {
                // Nord: remote is an IP; country is in filename de978...
                val m = Regex("""(?:^|/)([a-z]{2})\d+\.""").find(file)
                if (m != null) {
                    cc = m.groupValues[1].uppercase()
                    city = base.substringBefore('.')
                }
            }
            out += withCreds(parsed.copy(
                id = "$providerId-$key".hashCode().toString(),
                name = city.ifBlank { base }, city = city,
                countryCode = cc), username, password)
            if (out.size >= limit) break
        }
        return out
    }

    /** Extract (city, countryCode) from provider filename/host shapes. */
    fun cityCountry(providerId: String, base: String,
                    host: String): Pair<String, String> = when (providerId) {
        "ipvanish" -> {
            // ipvanish-US-Buffalo-buf-a36 / ipvanish-EC-Quito---Virtual-uio-c03
            val parts = base.split('-')
            val cc = parts.getOrNull(1)?.uppercase() ?: ""
            val city = parts.getOrNull(2)?.replace('_', ' ') ?: ""
            city to cc
        }
        "torguard" -> {
            // TorGuard.Australia.Sydney / TorGuard.Austria
            val parts = base.split('.')
            val city = parts.getOrNull(2) ?: ""
            val cc = countryNameToCode[parts.getOrNull(1)?.lowercase()] ?: ""
            city to cc
        }
        "nordvpn" -> {
            // de978.nordvpn.com.udp -> host label de978, cc DE, no city
            val label = host.substringBefore('.')
            val cc = label.takeWhile { it.isLetter() }.uppercase()
            label to cc
        }
        "pia" -> {
            // al.privacy.network -> no city in source; host label only
            val label = host.substringBefore('.')
            label to label.uppercase().take(2)
        }
        else -> "" to ""
    }

    /** PrivateVPN: parse *.pvdata.host (+ *.ipdatafone.net) from the
     *  public serverlist page; build OpenVPN UDP/TCP, SOCKS, HTTP and
     *  OpenConnect configs per analyzer domain+port rules. */
    fun privateVpnFromHtml(html: String, username: String,
                           password: String): List<ServerConfig> {
        val pv = Regex("""([a-z]{2})-([a-z]{3})\.pvdata\.host""")
            .findAll(html).map { it.value to (it.groupValues[1] to
                it.groupValues[2]) }.distinctBy { it.first }.toList()
        val oc = Regex("""([a-z]{2})-([a-z]{3})\.ipdatafone\.net""")
            .findAll(html).map { it.value to (it.groupValues[1] to
                it.groupValues[2]) }.distinctBy { it.first }.toList()
        val out = mutableListOf<ServerConfig>()
        for ((host, ccCity) in pv) {
            val (cc, cityCode) = ccCity
            val city = cityCodeNames[cityCode] ?: cityCode.uppercase()
            fun cfg(proto: Protocol, port: Int, transport: String) =
                ServerConfig(
                    id = "privatevpn-$host-$port-$transport",
                    name = city, protocol = proto, host = host, port = port,
                    group = "PrivateVPN", city = city,
                    countryCode = cc.uppercase(),
                    params = mapOf("username" to username,
                        "password" to password, "transport" to transport))
            out += cfg(Protocol.OPENVPN, 1194, "udp")
            out += cfg(Protocol.OPENVPN, 443, "tcp")
            out += cfg(Protocol.SOCKS, 1080, "tcp")
            out += cfg(Protocol.HTTP, 8080, "tcp")
        }
        for ((host, ccCity) in oc) {
            val (cc, cityCode) = ccCity
            val city = cityCodeNames[cityCode] ?: cityCode.uppercase()
            out += ServerConfig(
                id = "privatevpn-oc-$host", name = city,
                protocol = Protocol.OPENCONNECT, host = host, port = 443,
                group = "PrivateVPN", city = city,
                countryCode = cc.uppercase(),
                params = mapOf("username" to username,
                    "password" to password))
        }
        return out
    }

    /**
     * Extra protocols beyond the OpenVPN zip / serverlist page,
     * generated per host from the provider catalog (filled from
     * official tutorials research 2026-12-20).
     */
    /**
     * Base list + catalog extras. If the base fetch failed (empty
     * base), extras must NOT turn the import into a fake success:
     * Nord's fixed SOCKS list exists independently of its zip, so
     * a failed zip download used to import SOCKS-only and report
     * success. Empty base = honest error, no configs.
     */
    fun withExtras(base: List<ServerConfig>,
                   extra: List<ServerConfig>,
                   baseError: String):
            Pair<List<ServerConfig>, String> =
        if (base.isEmpty()) emptyList<ServerConfig>() to baseError
        else (base + extra) to ""

    fun extraProtocolConfigs(providerId: String,
                             base: List<ServerConfig>,
                             username: String,
                             password: String): List<ServerConfig> =
        ProviderCatalog.extraConfigs(providerId, base, username, password)

    /** Surfshark: location list is behind account login (not public),
     *  so bulk fetch is honestly impossible; user enters one host like
     *  at-vie.prod.surfshark.com with MANUAL credentials. */
    fun surfsharkManual(host: String, username: String,
                        password: String): ServerConfig? {
        val h = host.trim().lowercase()
        val m = Regex("""^([a-z]{2})-([a-z]{3})\.prod\.surfshark\.com$""")
            .matchEntire(h) ?: return null
        val city = cityCodeNames[m.groupValues[2]]
            ?: m.groupValues[2].uppercase()
        return ServerConfig(
            id = "surfshark-$h", name = city, protocol = Protocol.OPENVPN,
            host = h, port = 1194, group = "Surfshark", city = city,
            countryCode = m.groupValues[1].uppercase(),
            params = mapOf("username" to username, "password" to password,
                "transport" to "udp"))
    }

    /** Windscribe: config generator is behind account login, so
     *  like Surfshark the user enters one *.windscribe.com host
     *  with the OpenVPN credentials from the generator page. */
    fun windscribeManual(host: String, username: String,
                         password: String): List<ServerConfig> {
        val h = host.trim().lowercase()
        if (Regex("""^[a-z0-9-]+\.windscribe\.com$""")
                .matchEntire(h) == null) return emptyList()
        val label = h.substringBefore('.')
        fun cfg(port: Int, transport: String) = ServerConfig(
            id = "windscribe-$h-$transport", name = label,
            protocol = Protocol.OPENVPN, host = h, port = port,
            group = "Windscribe", city = label,
            params = mapOf("username" to username,
                "password" to password, "transport" to transport))
        return listOf(cfg(1194, "udp"), cfg(443, "tcp"))
    }

    // Common city codes (PrivateVPN/Surfshark host prefixes).
    val cityCodeNames: Map<String, String> = mapOf(
        "par" to "Paris", "ber" to "Berlin", "fra" to "Frankfurt",
        "vie" to "Vienna", "lon" to "London", "ams" to "Amsterdam",
        "zur" to "Zurich", "mad" to "Madrid", "mil" to "Milan",
        "sto" to "Stockholm", "osl" to "Oslo", "cph" to "Copenhagen",
        "hel" to "Helsinki", "dub" to "Dublin", "bru" to "Brussels",
        "war" to "Warsaw", "pra" to "Prague", "bud" to "Budapest",
        "lis" to "Lisbon", "ath" to "Athens", "ist" to "Istanbul",
        "tor" to "Toronto", "mon" to "Montreal", "van" to "Vancouver",
        "nyc" to "New York", "lax" to "Los Angeles", "chi" to "Chicago",
        "dal" to "Dallas", "mia" to "Miami", "sea" to "Seattle",
        "syd" to "Sydney", "mel" to "Melbourne", "per" to "Perth",
        "bri" to "Brisbane", "tok" to "Tokyo", "osa" to "Osaka",
        "seo" to "Seoul", "sin" to "Singapore", "hkg" to "Hong Kong",
        "dub2" to "Dubai", "bue" to "Buenos Aires", "sao" to "Sao Paulo",
        "san" to "Santiago", "mex" to "Mexico City", "joh" to "Johannesburg",
        "mum" to "Mumbai", "del" to "Delhi", "ban" to "Bangkok",
        "kua" to "Kuala Lumpur", "jak" to "Jakarta", "man" to "Manila",
        "tai" to "Taipei", "auc" to "Auckland", "rey" to "Reykjavik",
        "rig" to "Riga", "tal" to "Tallinn", "vil" to "Vilnius",
        "sof" to "Sofia", "buc" to "Bucharest", "zag" to "Zagreb",
        "bel" to "Belgrade", "kyi" to "Kyiv", "min" to "Minsk",
        "mos" to "Moscow", "tbi" to "Tbilisi", "ala" to "Almaty",
    )

    val countryNameToCode: Map<String, String> = mapOf(
        "australia" to "AU", "austria" to "AT", "belgium" to "BE",
        "brazil" to "BR", "bulgaria" to "BG", "canada" to "CA",
        "chile" to "CL", "czech" to "CZ", "denmark" to "DK",
        "finland" to "FI", "france" to "FR", "germany" to "DE",
        "greece" to "GR", "hongkong" to "HK", "hungary" to "HU",
        "iceland" to "IS", "india" to "IN", "ireland" to "IE",
        "israel" to "IL", "italy" to "IT", "japan" to "JP",
        "korea" to "KR", "latvia" to "LV", "lithuania" to "LT",
        "luxembourg" to "LU", "malaysia" to "MY", "mexico" to "MX",
        "netherlands" to "NL", "newzealand" to "NZ", "norway" to "NO",
        "poland" to "PL", "portugal" to "PT", "romania" to "RO",
        "russia" to "RU", "singapore" to "SG", "slovakia" to "SK",
        "southafrica" to "ZA", "spain" to "ES", "sweden" to "SE",
        "switzerland" to "CH", "taiwan" to "TW", "thailand" to "TH",
        "turkey" to "TR", "ukraine" to "UA", "uk" to "GB",
        "usa" to "US", "vietnam" to "VN",
    )
}
