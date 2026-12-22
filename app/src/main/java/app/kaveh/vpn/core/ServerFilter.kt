package app.kaveh.vpn.core

/**
 * Servers-section filter chips. Saeid 2026-12-20: OpenVPN UDP and
 * TCP must be separate sections because their ping tests differ
 * (UDP hard-reset probe vs TCP connect probe).
 */
sealed class ServerFilter(val label: String) {
    data class ByProtocol(val protocol: Protocol) :
        ServerFilter(protocol.label)
    data object OpenVpnUdp : ServerFilter("OpenVPN UDP")
    data object OpenVpnTcp : ServerFilter("OpenVPN TCP")

    fun matches(c: ServerConfig): Boolean = when (this) {
        is ByProtocol -> c.protocol == protocol
        OpenVpnUdp -> ProviderProtocolChoice.OPENVPN_UDP.matches(c)
        OpenVpnTcp -> ProviderProtocolChoice.OPENVPN_TCP.matches(c)
    }
}

object ServerFilters {
    /** Chips for protocols actually present; OpenVPN appears as
     *  UDP/TCP chips (only transports present), never merged.
     *  There is deliberately no "All" chip/section (Saeid
     *  2026-12-22: «بخش all کانفیگ پاک کن کلا»). */
    fun options(configs: List<ServerConfig>): List<ServerFilter> {
        val out = mutableListOf<ServerFilter>()
        for (p in Protocol.entries) {
            if (p == Protocol.OPENVPN) {
                if (configs.any { ServerFilter.OpenVpnUdp.matches(it) })
                    out += ServerFilter.OpenVpnUdp
                if (configs.any { ServerFilter.OpenVpnTcp.matches(it) })
                    out += ServerFilter.OpenVpnTcp
            } else if (configs.any { it.protocol == p }) {
                out += ServerFilter.ByProtocol(p)
            }
        }
        return out
    }

    fun count(configs: List<ServerConfig>, f: ServerFilter): Int =
        configs.count { f.matches(it) }

    fun apply(configs: List<ServerConfig>, f: ServerFilter?):
            List<ServerConfig> =
        if (f == null) emptyList()
        else configs.filter { f.matches(it) }

    /** Effective chip: the saved one while its protocol is still
     *  present, otherwise the protocol holding the most configs
     *  (ties keep Protocol order). Legacy saved "ALL"/junk keys
     *  arrive here as null and land on that largest protocol —
     *  never on a resurrected All section. Null only when there
     *  are no configs at all. */
    fun resolve(configs: List<ServerConfig>,
                requested: ServerFilter?): ServerFilter? {
        val opts = options(configs)
        if (requested != null && requested in opts) return requested
        return opts.maxByOrNull { count(configs, it) }
    }
}

/**
 * Server-list sections (Saeid 2026-12-22: «کل بخش بندیت مسخرس»).
 * ONE level only: sections are by SOURCE (PrivateVPN, subscription
 * name, Manual, VPN Gate, ...). Protocol chips are filters, never
 * sections — there is no "All (84)" or "L2TP (83)" header. A
 * section's count and its test button cover exactly the cards
 * under it after filter + search. No All section exists at all
 * (removed 2026-12-22); a null filter (no configs) shows none.
 */
object ServerSections {
    data class Section(val name: String,
                       val configs: List<ServerConfig>) {
        val count: Int get() = configs.size
    }

    /** Source name for a config. Legacy VPN Gate imports carried
     *  the protocol in the group ("VPN Gate L2TP"); the source is
     *  VPN Gate, the protocol is the chip's job. */
    fun sourceOf(c: ServerConfig): String {
        val g = c.group.trim()
        return when {
            g.isEmpty() -> "Manual"
            g == "VPN Gate" || g.startsWith("VPN Gate ") -> "VPN Gate"
            else -> g
        }
    }

    fun sections(configs: List<ServerConfig>, filter: ServerFilter?,
                 search: String,
                 sortByPing: Boolean = false): List<Section> {
        val shown = ServerSearch.apply(
            ServerFilters.apply(configs, filter), search)
        return shown.groupBy { sourceOf(it) }
            .map { (name, list) -> Section(name,
                if (sortByPing) ConfigTools.sortByPing(list) else list) }
    }
}

/** Live search in the server lists (Saeid: «یه قسمت سرچ هم باشه»).
 *  Matches name, city, country code, protocol, group and host,
 *  case-insensitive; every word in the query must match somewhere. */
object ServerSearch {
    /** Persian/Arabic normalization: Arabic ي/ك/ة/ى, ZWNJ,
     *  tatweel/diacritics and Persian digits must match
     *  their Persian forms (query typed either way). */
    internal fun normalize(text: String): String = buildString {
        for (ch in text.lowercase(java.util.Locale.ROOT)) {
            when (ch) {
                '\u064A', '\u0649' -> append('\u06CC') // ي ى -> ی
                '\u0643' -> append('\u06A9')          // ك -> ک
                '\u0629' -> append('\u0647')          // ة -> ه
                '\u0623', '\u0625', '\u0622' ->
                    append('\u0627')                   // أ إ آ -> ا
                '\u0624' -> append('\u0648')          // ؤ -> و
                '\u200C', '\u200D', '\u0640' -> Unit // ZWNJ/ZWJ/tatweel
                in '\u064B'..'\u0652', '\u0670' -> Unit // diacritics
                in '\u06F0'..'\u06F9' ->
                    append('0' + (ch - '\u06F0'))
                in '\u0660'..'\u0669' ->
                    append('0' + (ch - '\u0660'))
                else -> append(ch)
            }
        }
    }

    // Country names (EN + FA) so "germany"/"آلمان" finds DE
    // even though cards show city only.
    private val countryNames: Map<String, String> = mapOf(
        "DE" to "germany آلمان", "NL" to "netherlands هلند",
        "GB" to "united kingdom britain انگلیس بریتانیا",
        "US" to "usa america united states آمریکا",
        "FR" to "france فرانسه", "JP" to "japan ژاپن",
        "SG" to "singapore سنگاپور", "CH" to "switzerland سوئیس",
        "SE" to "sweden سوئد", "NO" to "norway نروژ",
        "FI" to "finland فنلاند", "DK" to "denmark دانمارک",
        "AT" to "austria اتریش", "BE" to "belgium بلژیک",
        "ES" to "spain اسپانیا", "IT" to "italy ایتالیا",
        "PL" to "poland لهستان", "CZ" to "czech چک",
        "TR" to "turkey ترکیه", "AE" to "uae emirates امارات",
        "CA" to "canada کانادا", "AU" to "australia استرالیا",
        "HK" to "hong kong هنگ کنگ", "KR" to "korea کره",
        "IN" to "india هند", "BR" to "brazil برزیل",
        "RU" to "russia روسیه", "UA" to "ukraine اوکراین",
        "IR" to "iran ایران", "IQ" to "iraq عراق",
        "PK" to "pakistan پاکستان", "AF" to "afghanistan افغانستان",
        "AM" to "armenia ارمنستان", "GE" to "georgia گرجستان",
        "AZ" to "azerbaijan آذربایجان", "KZ" to "kazakhstan قزاقستان",
        "IE" to "ireland ایرلند", "PT" to "portugal پرتغال",
        "GR" to "greece یونان", "HU" to "hungary مجارستان",
        "RO" to "romania رومانی", "BG" to "bulgaria بلغارستان",
        "HR" to "croatia کرواسی", "RS" to "serbia صربستان",
        "SK" to "slovakia اسلواکی", "SI" to "slovenia اسلوونی",
        "LT" to "lithuania لیتوانی", "LV" to "latvia لتونی",
        "EE" to "estonia استونی", "IS" to "iceland ایسلند",
        "LU" to "luxembourg لوکزامبورگ", "MT" to "malta مالت",
        "CY" to "cyprus قبرس", "IL" to "israel اسرائیل",
        "EG" to "egypt مصر", "ZA" to "south africa آفریقای جنوبی",
        "MX" to "mexico مکزیک", "AR" to "argentina آرژانتین",
        "CL" to "chile شیلی", "CO" to "colombia کلمبیا",
        "NZ" to "new zealand نیوزیلند", "TW" to "taiwan تایوان",
        "TH" to "thailand تایلند", "VN" to "vietnam ویتنام",
        "ID" to "indonesia اندونزی", "MY" to "malaysia مالزی",
        "PH" to "philippines فیلیپین", "BD" to "bangladesh بنگلادش",
        "LK" to "sri lanka سریلانکا", "NP" to "nepal نپال",
        "UZ" to "uzbekistan ازبکستان", "TM" to "turkmenistan ترکمنستان",
        "KG" to "kyrgyzstan قرقیزستان", "TJ" to "tajikistan تاجیکستان",
        "BY" to "belarus بلاروس", "MD" to "moldova مولداوی",
        "AL" to "albania آلبانی", "MK" to "macedonia مقدونیه",
        "BA" to "bosnia بوسنی", "ME" to "montenegro مونته نگرو",
        "QA" to "qatar قطر", "SA" to "saudi عربستان",
        "KW" to "kuwait کویت", "OM" to "oman عمان",
        "JO" to "jordan اردن", "LB" to "lebanon لبنان",
    )

    private fun tokens(query: String): List<String> =
        normalize(query).trim()
            .split(Regex("\\s+")).filter { it.isNotEmpty() }

    private fun matchesTokens(c: ServerConfig,
                              tokens: List<String>): Boolean {
        if (tokens.isEmpty()) return true
        val fields = listOf(c.name, c.city, c.countryCode,
            c.group, c.host, c.protocol.label,
            c.displayProtocolLabel, c.displayLocation,
            countryNames[c.countryCode.uppercase()] ?: "")
            .map { normalize(it) }
        return tokens.all { token ->
            fields.any { it.contains(token) } }
    }

    fun matches(c: ServerConfig, query: String): Boolean =
        matchesTokens(c, tokens(query))

    fun apply(configs: List<ServerConfig>, query: String):
            List<ServerConfig> {
        if (query.isBlank()) return configs
        val tokens = tokens(query)
        return configs.filter { matchesTokens(it, tokens) }
    }
}
