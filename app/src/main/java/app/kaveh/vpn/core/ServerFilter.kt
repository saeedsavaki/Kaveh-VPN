package app.kaveh.vpn.core

/**
 * Servers-section filter chips. Saeid 2026-12-24:
 * «کانفیگای vmess vless shadow hy2 و ... بجز ساکس و
 * http دیگه بخش بندی نکن» — the Xray family is ONE chip
 * and never split per protocol (his subscription showed
 * Hysteria2 (2) / Shadowsocks (3) chips hiding each
 * other). SOCKS and HTTP keep their own chips/sections.
 * OpenVPN UDP/TCP stay separate (ping tests differ).
 */
sealed class ServerFilter(val label: String) {
    /** All chip (Saeid ordered it back): every protocol. */
    data object All : ServerFilter("All")
    data class ByProtocol(val protocol: Protocol) :
        ServerFilter(protocol.label)
    data object XrayFamily : ServerFilter("Xray")
    data object OpenVpnUdp : ServerFilter("OpenVPN UDP")
    data object OpenVpnTcp : ServerFilter("OpenVPN TCP")

    fun matches(c: ServerConfig): Boolean = when (this) {
        All -> true
        is ByProtocol -> c.protocol == protocol
        XrayFamily -> c.protocol in XRAY_FAMILY
        OpenVpnUdp -> ProviderProtocolChoice.OPENVPN_UDP.matches(c)
        OpenVpnTcp -> ProviderProtocolChoice.OPENVPN_TCP.matches(c)
    }

    companion object {
        /** Xray-core family minus SOCKS/HTTP (Saeid: those
         *  two stay sectioned separately). */
        val XRAY_FAMILY = setOf(
            Protocol.VLESS, Protocol.VMESS, Protocol.TROJAN,
            Protocol.SHADOWSOCKS, Protocol.HYSTERIA2,
            Protocol.WIREGUARD, Protocol.AMNEZIAWG,
            Protocol.MASQUE)
    }
}

object ServerFilters {
    /** Chips actually present: one Xray chip for the whole
     *  family, SOCKS/HTTP their own, OpenVPN UDP/TCP,
     *  other protocols their own. */
    fun options(configs: List<ServerConfig>): List<ServerFilter> {
        if (configs.isEmpty()) return emptyList()
        // All first and default-selected; the rest are
        // protocol filter chips.
        val out = mutableListOf<ServerFilter>(ServerFilter.All)
        if (configs.any { it.protocol in
                ServerFilter.XRAY_FAMILY })
            out += ServerFilter.XrayFamily
        for (p in Protocol.entries) {
            if (p in ServerFilter.XRAY_FAMILY ||
                p == Protocol.UNKNOWN) continue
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

    /** Chip counts in ONE pass over the configs (the UI
     *  used to recount the whole list per chip per
     *  recomposition). */
    fun counts(configs: List<ServerConfig>,
               options: List<ServerFilter>):
            Map<ServerFilter, Int> {
        val out = LinkedHashMap<ServerFilter, Int>()
        for (o in options) out[o] = 0
        for (c in configs) for (o in options)
            if (o.matches(c)) out[o] = out.getValue(o) + 1
        return out
    }

    /** Null filter = All (every protocol), never empty. */
    fun apply(configs: List<ServerConfig>, f: ServerFilter?):
            List<ServerConfig> =
        if (f == null || f == ServerFilter.All) configs
        else configs.filter { f.matches(it) }

    /** Effective chip: the saved one while present (a saved
     *  per-protocol Xray chip from older versions lands on
     *  the merged Xray chip), otherwise All (the default).
     *  Null only with no configs. */
    fun resolve(configs: List<ServerConfig>,
                requested: ServerFilter?): ServerFilter? {
        val opts = options(configs)
        val wanted = if (requested is ServerFilter.ByProtocol &&
                requested.protocol in ServerFilter.XRAY_FAMILY)
            ServerFilter.XrayFamily else requested
        if (wanted != null && wanted in opts) return wanted
        return opts.firstOrNull()
    }
}

/**
 * Server-list sections. Saeid 2026-12-24 final shape:
 * - "All" first: truly every server matching the search,
 *   whatever chip is picked (chips filter the source
 *   sections below it, never the All section).
 * - Each subscription its OWN section with all its
 *   configs together, never split by protocol inside it
 *   («مگه اینکه اون کانفیگایی که گفتم تو ساب باشن در
 *   اونصورت باید برن تو بخش اون ساب»).
 * - Loose Xray-family configs get NO source/protocol
 *   section; they live in All only.
 * - SOCKS and HTTP keep separate sections.
 * - Other protocols (L2TP/SSTP/OpenVPN/OpenConnect)
 *   keep their source sections.
 */
object ServerSections {
    data class Section(val name: String,
                       val configs: List<ServerConfig>) {
        val count: Int get() = configs.size
    }

    // Protocol words that legacy imports glued onto the source
    // name ("PrivateVPN L2TP"). The protocol is the chip's job,
    // never part of the section name — otherwise one source
    // splits into one section per protocol. Longest first so
    // "OpenVPN UDP" wins over "OpenVPN".
    private val protocolSuffixes = listOf(
        "wireguard amnezia", "openvpn udp", "openvpn tcp",
        "shadowsocks", "hysteria2", "openconnect", "wireguard",
        "amneziawg", "openvpn", "hysteria", "ikev2", "ipsec",
        "vless", "vmess", "trojan", "socks", "http", "hy2",
        "sstp", "l2tp", "awg", "ss", "warp masque", "masque")
        .sortedByDescending { it.length }

    // Known sources keep ONE display casing however a legacy
    // import spelled them ("privatevpn" first-seen used to
    // become the section header forever).
    private val canonicalSources = mapOf(
        "manual" to "Manual", "vpn gate" to "VPN Gate",
        "privatevpn" to "PrivateVPN", "nordvpn" to "NordVPN",
        "surfshark" to "Surfshark",
        "windscribe" to "Windscribe", "torguard" to "TorGuard",
        "warp" to "WARP", "warp generator" to "WARP GENERATOR")

    /** Source name for a config (Saeid 2026-12-23: sections by
     *  source/subscription, never per server or per protocol;
     *  an added L2TP must not become two sections).
     *  - User-added configs are ONE "Manual" source however
     *    they arrived (form, paste, clipboard, QR); legacy
     *    stored groups "Clipboard"/"QR" fold into it.
     *  - Legacy VPN Gate groups carried the protocol
     *    ("VPN Gate L2TP"); the source is VPN Gate.
     *  - A trailing protocol word is stripped from any source
     *    ("PrivateVPN L2TP" -> "PrivateVPN"). Subscription
     *    groups end in a hex tag, never a protocol word, so
     *    two subscriptions can never fold into each other.
     *  - A group that is ONLY a protocol word is a legacy
     *    per-protocol section; it folds into Manual. */
    private val WHITESPACE = Regex("\\s+")

    fun sourceOf(c: ServerConfig): String {
        var g = c.group.trim().replace(WHITESPACE, " ")
        if (g.isEmpty()) return "Manual"
        // Strip glued protocol words REPEATEDLY: legacy names
        // like "PrivateVPN L2TP OpenVPN", "PrivateVPN_L2TP"
        // or "PrivateVPN (L2TP)" are still the one PrivateVPN
        // source, never a second section. Subscription groups
        // end in a hex tag, so they can never strip into
        // another subscription.
        while (true) {
            val lower = g.lowercase(java.util.Locale.ROOT)
            if (lower in setOf("manual", "clipboard", "qr"))
                return "Manual"
            if (lower == "vpn gate" ||
                lower.startsWith("vpn gate ") ||
                lower.startsWith("vpn gate_") ||
                lower.startsWith("vpn gate-"))
                return "VPN Gate"
            canonicalSources[lower]?.let { return it }
            var stripped: String? = null
            for (suffix in protocolSuffixes) {
                if (lower == suffix) return "Manual"
                // Parenthesised protocol: "Foo (L2TP)".
                if (lower.endsWith(" ($suffix)")) {
                    stripped = g.dropLast(suffix.length + 3)
                        .trim()
                    break
                }
                for (sep in listOf(" ", " · ", " - ", " – ",
                        " | ", " / ", "·", "-", "|", "/",
                        "_", ":", " : ")) {
                    if (lower.endsWith(sep + suffix)) {
                        stripped = g.dropLast(
                            sep.length + suffix.length).trim()
                            .trim('·', '-', '–', '|', '/',
                                '_', ':').trim()
                        break
                    }
                }
                if (stripped != null) break
            }
            if (stripped.isNullOrEmpty()) break
            g = stripped
        }
        return canonicalSources[
            g.lowercase(java.util.Locale.ROOT)] ?: g
    }

    fun sections(configs: List<ServerConfig>, filter: ServerFilter?,
                 search: String,
                 sortByPing: Boolean = false): List<Section> {
        // All section: search only, chip ignored — it must
        // truly hold every matching config. Source
        // sections below stay chip-filtered as before.
        val allShown = ServerSearch.apply(configs, search)
        val shown = ServerSearch.apply(
            ServerFilters.apply(configs, filter), search)
        // Group by the NORMALIZED source key (case/spacing
        // variants of one source are one section), keeping the
        // first-seen display name and first-seen order. Two
        // subscriptions differ in their hex tag, so their keys
        // differ and they stay two sections.
        val byKey = LinkedHashMap<String, MutableList<ServerConfig>>()
        val display = LinkedHashMap<String, String>()
        for (c in shown) {
            val source = sourceOf(c)
            val isSub = SubscriptionSource
                .isSubscriptionGroup(source)
            val name = when {
                // Subscription configs: that sub's section,
                // all protocols together (incl. its
                // SOCKS/HTTP — Saeid's sub exception).
                isSub -> source
                // SOCKS / HTTP: separate sections PER
                // SOURCE, so the chip count is the sum of
                // its sections and one provider's proxies
                // never merge with another's. Manual keeps
                // the plain "SOCKS"/"HTTP" header.
                c.protocol == Protocol.SOCKS ->
                    if (source == "Manual") "SOCKS"
                    else "$source SOCKS"
                c.protocol == Protocol.HTTP ->
                    if (source == "Manual") "HTTP"
                    else "$source HTTP"
                // Loose Xray family: All only, no section.
                c.protocol in ServerFilter.XRAY_FAMILY ->
                    continue
                else -> source
            }
            val key = name.lowercase(java.util.Locale.ROOT)
            byKey.getOrPut(key) { mutableListOf() } += c
            if (key !in display) display[key] = name
        }
        val sourceSections = byKey.map { (key, list) ->
            // A source literally named "All" must not
            // collide with the All section header/key.
            val name = if (key == "all") "All (منبع)"
                else display[key]!!
            Section(name, if (sortByPing)
                ConfigTools.sortByPing(list) else list) }
        // Saeid 2026-12-24: «All رو دوباره بیار» — All
        // section first with EVERY search-matching server
        // (chip ignored), chip-filtered source sections
        // below it. Its Test All therefore tests exactly
        // the cards shown in it.
        if (allShown.isEmpty()) return emptyList()
        return listOf(Section("All", if (sortByPing)
            ConfigTools.sortByPing(allShown) else allShown)) +
            sourceSections
    }
}

/**
 * Subscription identity (Saeid 2026-12-23: every subscription
 * its OWN section; subscriptions must never mix or delete each
 * other). The group name carries the host plus 8 hex of the
 * SHA-256 of the exact trimmed URL, so two subscriptions on
 * the same host with different tokens/paths/fragments are two
 * different groups, and re-importing one replaces exactly its
 * own group. Identity is the canonical URL (scheme/host
 * case and default port normalised); the pre-canonical
 * group spelling is removed as an alias on re-import, so
 * existing sections migrate instead of duplicating.
 */
object SubscriptionSource {
    private fun tagOf(text: String): String =
        java.security.MessageDigest.getInstance("SHA-256")
            .digest(text.toByteArray(Charsets.UTF_8))
            .take(4).joinToString("") { "%02x".format(it) }

    private fun hostOf(uri: java.net.URI): String? {
        val raw = uri.host ?: return null
        val lower = raw.lowercase(java.util.Locale.ROOT)
        return try {
            java.net.IDN.toASCII(lower)
        } catch (e: Exception) { lower }
    }

    /** Canonical identity text: scheme/host case and an
     *  explicit default port do not make a second
     *  subscription ("HTTPS://PANEL…:443/sub?token=x" is the
     *  same sub as "https://panel…/sub?token=x" and must
     *  land in the same section). Path, query, fragment and
     *  userinfo stay byte-exact: tokens are case-sensitive
     *  and a different token is a different subscription. */
    internal fun canonicalUrl(url: String): String {
        val t = url.trim()
        val uri = try { java.net.URI(t) }
            catch (e: Exception) { return t }
        val scheme = uri.scheme?.lowercase(
            java.util.Locale.ROOT) ?: return t
        val host = hostOf(uri) ?: return t
        val defaultPort = when (scheme) {
            "https" -> 443; "http" -> 80; else -> -1 }
        val port = uri.port.takeIf {
            it > 0 && it != defaultPort }
        return buildString {
            append(scheme).append("://")
            uri.rawUserInfo?.let { append(it).append('@') }
            if (':' in host) append('[').append(host).append(']')
            else append(host)
            port?.let { append(':').append(it) }
            append(uri.rawPath ?: "")
            uri.rawQuery?.let { append('?').append(it) }
            uri.rawFragment?.let { append('#').append(it) }
        }
    }

    fun groupName(url: String): String {
        val host = try { hostOf(java.net.URI(url.trim())) }
            catch (e: Exception) { null }
        val tag = tagOf(canonicalUrl(url))
        return if (host.isNullOrBlank()) "Subscription · $tag"
            else "Subscription · $host · $tag"
    }

    /** Pre-canonicalisation group name (exact trimmed URL).
     *  Re-import removes this alias too, so an existing
     *  section is migrated, never orphaned as a duplicate. */
    fun legacyGroupName(url: String): String {
        val host = try {
            java.net.URI(url.trim()).host?.lowercase(
                java.util.Locale.ROOT)
        } catch (e: Exception) { null }
        val tag = tagOf(url.trim())
        return if (host.isNullOrBlank()) "Subscription · $tag"
            else "Subscription · $host · $tag"
    }

    // Full generated shape only: "Subscription · host ·
    // hex8" or host-less "Subscription · hex8". A manual
    // group merely starting with the word
    // ("SubscriptionXYZ", "Subscription Foo") is NOT a
    // subscription. Legacy pre-identity imports used the
    // exact "My Subscription" group and stay recognised.
    private val GROUP_RE = Regex(
        "^Subscription · (?:.+ · )?[0-9a-f]{8}$")

    fun isSubscriptionGroup(group: String): Boolean {
        val g = group.trim()
        return g == "My Subscription" || GROUP_RE.matches(g)
    }

    /** Replace exactly [group]'s configs (plus any [aliases]
     *  of the same subscription) with [fresh]; every other
     *  subscription/source keeps its configs untouched,
     *  including a same-id copy in another group. */
    fun replace(existing: List<ServerConfig>,
                fresh: List<ServerConfig>,
                group: String,
                aliases: Set<String> = emptySet()):
            ConfigMerge.Result =
        ConfigMerge.merge(
            existing.filter {
                it.group != group && it.group !in aliases },
            fresh)
}

/**
 * Every subscription's URL + last successful update, one
 * entry per section. The old single stored URL meant
 * importing a second subscription silently forgot the
 * first: it never auto-updated again. Pure encode/decode;
 * the caller encrypts the whole blob at rest (URLs carry
 * tokens). Deleting a section prunes its entry, so
 * auto-update cannot resurrect a deleted subscription.
 */
object SubscriptionRegistry {
    data class Entry(val group: String, val url: String,
                     val updatedMs: Long,
                     /** Last auto-update ATTEMPT (success or
                      *  failure): a failing sub backs off
                      *  instead of refetching every launch. */
                     val lastAttemptMs: Long = 0)

    const val MAX_ENTRIES = 128
    const val MAX_URL_CHARS = 8192

    private fun enc(s: String): String =
        java.util.Base64.getUrlEncoder().withoutPadding()
            .encodeToString(s.toByteArray(Charsets.UTF_8))

    private fun dec(s: String): String? = try {
        String(java.util.Base64.getUrlDecoder().decode(s),
            Charsets.UTF_8)
    } catch (e: Exception) { null }

    fun encode(entries: List<Entry>): String {
        if (entries.size > MAX_ENTRIES)
            AppLog.add("رجیستری اشتراک‌ها پره " +
                "($MAX_ENTRIES)؛ ${entries.size - MAX_ENTRIES} " +
                "اشتراک قدیمی ذخیره نشد")
        return entries.take(MAX_ENTRIES).joinToString("\n") {
            enc(it.group) + "\t" + enc(it.url) + "\t" +
                it.updatedMs + "\t" + it.lastAttemptMs
        }
    }

    // Corrupt-line warning logged once per distinct blob:
    // decode runs on every registry read and must not
    // flood the log ring with the same line.
    @Volatile private var lastCorruptHash = 0

    fun decode(text: String): List<Entry> {
        val byGroup = LinkedHashMap<String, Entry>()
        var corrupt = 0
        var overflow = false
        for (line in text.lineSequence()) {
            if (line.isBlank()) continue
            val f = line.split('\t')
            // 3 fields = pre-attempt-tracking blob.
            if (f.size != 3 && f.size != 4) {
                corrupt++; continue }
            val group = dec(f[0])?.takeIf { it.isNotBlank() }
            val url = dec(f[1])?.takeIf {
                it.isNotBlank() && it.length <= MAX_URL_CHARS }
            val at = f[2].toLongOrNull()?.coerceAtLeast(0)
            val attempt = if (f.size == 4)
                f[3].toLongOrNull()?.coerceAtLeast(0) else 0L
            if (group == null || url == null || at == null ||
                attempt == null) { corrupt++; continue }
            if (group !in byGroup &&
                byGroup.size >= MAX_ENTRIES) {
                overflow = true; continue }
            byGroup[group] = Entry(group, url, at, attempt)
        }
        if ((corrupt > 0 || overflow) &&
            text.hashCode() != lastCorruptHash) {
            lastCorruptHash = text.hashCode()
            if (corrupt > 0) AppLog.add(
                "$corrupt خط خراب تو رجیستری اشتراک‌ها " +
                    "رد شد؛ بقیه اشتراک‌ها سالمن")
            if (overflow) AppLog.add(
                "رجیستری اشتراک‌ها پره ($MAX_ENTRIES)؛ " +
                    "اشتراک اضافه خونده نشد")
        }
        return byGroup.values.toList()
    }

    /** Insert or refresh one subscription; other entries
     *  keep their URL and timestamp untouched. */
    fun upsert(entries: List<Entry>, url: String,
               updatedMs: Long): List<Entry> {
        val group = SubscriptionSource.groupName(url)
        val rest = entries.filter { it.group != group }
        val out = rest + Entry(group, url.trim(), updatedMs,
            lastAttemptMs = updatedMs)
        if (out.size > MAX_ENTRIES)
            AppLog.add("رجیستری اشتراک‌ها پره " +
                "($MAX_ENTRIES)؛ قدیمی‌ترین اشتراک " +
                "از آپدیت خودکار افتاد")
        return out.takeLast(MAX_ENTRIES)
    }

    /** Record an auto-update attempt (before fetching, so
     *  even a crash mid-fetch backs off). */
    fun markAttempt(entries: List<Entry>,
                    groups: Set<String>,
                    nowMs: Long): List<Entry> =
        entries.map { if (it.group in groups)
            it.copy(lastAttemptMs = nowMs) else it }

    /** Drop entries whose section was deleted this session
     *  (canonical or legacy group spelling). An entry
     *  whose group (canonical OR legacy spelling) is
     *  still present in [newGroups] is NEVER pruned: a
     *  legacy->canonical migration removes the legacy
     *  spelling in the same save that adds the canonical
     *  one, and pruning on the legacy name alone forgot
     *  the subscription forever. */
    fun pruneRemoved(entries: List<Entry>,
                     removedGroups: Set<String>,
                     newGroups: Set<String> = emptySet()):
            List<Entry> =
        if (removedGroups.isEmpty()) entries
        else entries.filter { entry ->
            val canonical = SubscriptionSource
                .groupName(entry.url)
            val legacy = SubscriptionSource
                .legacyGroupName(entry.url)
            val stillPresent = entry.group in newGroups ||
                canonical in newGroups || legacy in newGroups
            stillPresent || (entry.group !in removedGroups &&
                canonical !in removedGroups &&
                legacy !in removedGroups)
        }

    /** Failed-attempt backoff cap: retry a failing sub at
     *  most hourly, never on every launch. */
    const val FAIL_BACKOFF_MS = 3600_000L

    fun due(entries: List<Entry>, nowMs: Long,
            intervalMs: Long): List<Entry> =
        entries.filter {
            nowMs - it.updatedMs > intervalMs &&
                nowMs - it.lastAttemptMs >
                    minOf(intervalMs, FAIL_BACKOFF_MS)
        }
}

/**
 * Server-card live badge (Saeid 2026-12-23): Kaveh's own mark
 * — a small golden Derafsh + glowing dot + «زنده» — never a
 * green Tunnelix-style tick. The number is shown only when it
 * is a real measured ping: a fresh successful test. A stale
 * ping keeps its number muted WITHOUT the live badge (it was
 * real once, it is not proof the server is alive now); an
 * untested card shows no number at all.
 */
object ServerCardBadge {
    sealed class State {
        /** Fresh success. [pingMs] is null when the probe
         *  proved liveness without an honest RTT number
         *  (aliveNoMs): the badge shows «زنده» with no
         *  invented number, never "null ms". */
        data class Live(val pingMs: Long?) : State()
        data class StalePing(val pingMs: Long?) : State()
        data class Error(val shortError: String) : State()
        data object Untested : State()
    }

    fun state(c: ServerConfig,
              nowMs: Long = System.currentTimeMillis()): State {
        val ping = c.pingMs?.takeIf { it > 0 }
        val error = c.params["test_error"]
            ?.takeIf { it.isNotBlank() }
        return when {
            error != null -> State.Error(error)
            (ping != null || c.alive == true) &&
                TestResultMerge.isFresh(c, nowMs) ->
                State.Live(ping)
            ping != null || c.alive == true ->
                State.StalePing(ping)
            else -> State.Untested
        }
    }

    /** Ms until a fresh verdict stops being fresh (0 when
     *  already stale/untested): the badge schedules one
     *  wake-up at expiry instead of staying «زنده» forever
     *  on a screen nobody recomposes. */
    fun freshRemainingMs(c: ServerConfig,
                         nowMs: Long =
                             System.currentTimeMillis()): Long {
        if (state(c, nowMs) !is State.Live) return 0
        val at = c.params["last_tested_ms"]?.toLongOrNull()
            ?: return 0
        return (at + 30 * 60_000L - nowMs).coerceAtLeast(0)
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

    private val WHITESPACE = Regex("\\s+")

    private fun tokens(query: String): List<String> =
        normalize(query).trim()
            .split(WHITESPACE).filter { it.isNotEmpty() }

    private fun matchesTokens(c: ServerConfig,
                              tokens: List<String>): Boolean {
        if (tokens.isEmpty()) return true
        // sourceOf too: searching the shown section name
        // ("Manual") must find legacy Clipboard/QR/blank
        // cards that render under it.
        val fields = listOf(c.name, c.city, c.countryCode,
            c.group, ServerSections.sourceOf(c), c.host,
            c.protocol.label,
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
