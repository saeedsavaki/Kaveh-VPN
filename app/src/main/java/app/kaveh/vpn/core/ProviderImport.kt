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
 *
 * OFFLINE IMPORT (Saeid 2026-12-21): the list domains above are
 * filtered in Iran, so the default import builds configs from the
 * bundled static catalog in [ProviderCatalog] (official lists
 * snapshotted 2026-12-21) + the user's own username/password.
 * No fetch, and credentials never leave the phone for import.
 * [fetchOnlineConfigs] is the optional refresh; if it fails the
 * bundled import still works. ResilientFetch.fetch serves the
 * bundled bytes for these exact list URLs so the current UI
 * import flow works offline with no UI change.
 */
object ProviderImport {

    const val PRIVATEVPN_LIST_URL =
        "https://privatevpn.com/serverlist/"

    val zipUrls: Map<String, List<String>> = mapOf(
        // PIA TCP is a separate official zip (port 502); without
        // it the OpenVPN TCP checkbox imported nothing.
        "pia" to listOf(
            "https://www.privateinternetaccess.com/openvpn/openvpn.zip",
            "https://www.privateinternetaccess.com/openvpn/openvpn-tcp.zip"),
        "ipvanish" to listOf(
            "https://configs.ipvanish.com/configs/configs.zip"),
        "nordvpn" to listOf(
            "https://downloads.nordcdn.com/configs/archives/servers/ovpn.zip"),
        "torguard" to listOf(
            "https://torguard.net/downloads/OpenVPN-UDP-Linux.zip",
            "https://torguard.net/downloads/OpenVPN-TCP-Linux.zip"),
        // Surfshark bulk OpenVPN bundle from its official
        // manual-setup guide (support.surfshark.com Linux
        // Terminal: wget this URL, unzip, connect with the
        // service credentials; rechecked 2026-12-23, HTTP
        // 200 without login). Entries are
        // <cc>-<city>.prod.surfshark.com_udp/_tcp.ovpn.
        // No bundled snapshot yet, so offline import stays
        // manual-host; this is the online bulk refresh.
        "surfshark" to listOf(
            "https://surfshark.com/api/v1/server/configurations"),
    )

    /**
     * Bundled-catalog bytes for a known provider list URL, or
     * null for any other URL. Lets ResilientFetch answer the
     * existing import flow locally (zip/html shaped exactly like
     * the official response) instead of hitting a filtered
     * domain. Never contains credentials.
     */
    fun bundledResponseFor(url: String): ByteArray? = when (url) {
        PRIVATEVPN_LIST_URL ->
            ProviderCatalog.bundledPrivateVpnHtml()
                ?.toByteArray(Charsets.UTF_8)
        "https://www.privateinternetaccess.com/openvpn/openvpn.zip" ->
            ProviderCatalog.bundledZipBytes("pia", "udp")
        "https://www.privateinternetaccess.com/openvpn/openvpn-tcp.zip" ->
            ProviderCatalog.bundledZipBytes("pia", "tcp")
        "https://configs.ipvanish.com/configs/configs.zip" ->
            ProviderCatalog.bundledZipBytes("ipvanish", "udp")
        "https://downloads.nordcdn.com/configs/archives/servers/ovpn.zip" ->
            ProviderCatalog.bundledZipBytes("nordvpn")
        "https://torguard.net/downloads/OpenVPN-UDP-Linux.zip" ->
            ProviderCatalog.bundledZipBytes("torguard", "udp")
        "https://torguard.net/downloads/OpenVPN-TCP-Linux.zip" ->
            ProviderCatalog.bundledZipBytes("torguard", "tcp")
        else -> null
    }

    /**
     * Full offline import for one provider: bundled catalog +
     * user credentials + extra protocols, zero network.
     * Surfshark/Windscribe have no public static list, so they
     * return empty here and stay manual-host (already offline).
     */
    fun bundledConfigs(providerId: String, group: String,
                       username: String,
                       password: String): List<ServerConfig> {
        val base = when (providerId) {
            "privatevpn" -> ProviderCatalog.bundledPrivateVpnHtml()
                ?.let { privateVpnFromHtml(it, username, password) }
                ?: emptyList()
            "pia", "torguard" -> listOf("udp", "tcp").flatMap { tr ->
                fromOvpnEntries(providerId, group,
                    ProviderCatalog.bundledOvpnEntries(providerId, tr),
                    username, password)
            }
            "ipvanish" -> fromOvpnEntries(providerId, group,
                ProviderCatalog.bundledOvpnEntries(providerId, "udp"),
                username, password)
            "nordvpn" -> fromOvpnEntries(providerId, group,
                ProviderCatalog.bundledOvpnEntries(providerId),
                username, password)
            else -> emptyList()
        }
        if (base.isEmpty()) return emptyList()
        return dedupeGenerated(base + extraProtocolConfigs(
            providerId, base, username, password))
    }

    /** Per-entry decompressed cap for zip import (4 MB; a
     *  real .ovpn with inline certs is well under 1 MB). */
    const val MAX_ZIP_ENTRY_BYTES = 4 * 1024 * 1024
    /** Total extracted .ovpn text cap for zip import (64 MB). */
    const val MAX_ZIP_TOTAL_BYTES = 64 * 1024 * 1024
    /** Entry-count cap: Nord's full zip carries ~15k real
     *  entries (UDP+TCP) and grows; 20000 truncated it
     *  mid-alphabet before the per-country cap could run. */
    const val MAX_ZIP_ENTRIES = 40000
    /** Scanned-entry cap incl. non-.ovpn/_2.6 duplicates
     *  (Nord's zip scans ~31k): a zip of millions of junk
     *  entries must not loop forever. */
    const val MAX_ZIP_SCANNED_ENTRIES = 80000

    /**
     * .ovpn entries from zip bytes (official or bundled).
     * Streaming with hard caps: an entry decompressing past
     * [maxEntryBytes] is skipped (never fully allocated), and
     * extraction stops once [maxTotalBytes] of .ovpn text has
     * been read — a zip bomb must not OOM the app.
     */
    data class ZipReport(
        val entries: List<Pair<String, String>>,
        /** True when caps/corruption cut the list short:
         *  partial success must be surfaced, not silent. */
        val truncated: Boolean,
        val skippedOversized: Int = 0)

    fun ovpnEntriesFromZip(bytes: ByteArray,
                           limit: Int = MAX_ZIP_ENTRIES,
                           maxEntryBytes: Int = MAX_ZIP_ENTRY_BYTES,
                           maxTotalBytes: Int = MAX_ZIP_TOTAL_BYTES,
                           maxScannedEntries: Int =
                               MAX_ZIP_SCANNED_ENTRIES):
            List<Pair<String, String>> =
        ovpnEntriesFromZipWithReport(bytes, limit,
            maxEntryBytes, maxTotalBytes,
            maxScannedEntries).entries

    fun ovpnEntriesFromZipWithReport(
            bytes: ByteArray,
            limit: Int = MAX_ZIP_ENTRIES,
            maxEntryBytes: Int = MAX_ZIP_ENTRY_BYTES,
            maxTotalBytes: Int = MAX_ZIP_TOTAL_BYTES,
            maxScannedEntries: Int = MAX_ZIP_SCANNED_ENTRIES):
            ZipReport {
        val out = mutableListOf<Pair<String, String>>()
        var truncated = false
        var skippedOversized = 0
        // Not a zip at all (block page): empty + truncated,
        // never a clean empty import.
        if (bytes.size < 4 || bytes[0] != 'P'.code.toByte() ||
                bytes[1] != 'K'.code.toByte())
            return ZipReport(out, truncated = true)
        var total = 0L
        // Hard decompression budget incl. skipped/drained
        // entries: the old code drained oversized and
        // non-.ovpn entries via nextEntry uncounted, so a
        // zip bomb of skipped entries decompressed without
        // bound. 4x the kept-text cap covers Nord's _2.6
        // duplicates with room to spare.
        val hardCap = maxTotalBytes.toLong() * 4
        var decompressed = 0L
        var scanned = 0
        java.util.zip.ZipInputStream(bytes.inputStream()).use { zip ->
            var entry = zip.nextEntry
            while (entry != null) {
                if (out.size >= limit) {
                    truncated = true; break }
                if (++scanned > maxScannedEntries) {
                    truncated = true; break }
                if (entry.name.endsWith(".ovpn", true) &&
                    !entry.name.contains("_2.6.")) {
                    val remaining = maxTotalBytes - total
                    if (remaining <= 0) {
                        truncated = true; break }
                    val cap = minOf(maxEntryBytes.toLong(), remaining)
                    val (data, readBytes) =
                        readZipEntryCapped(zip, cap)
                    decompressed += readBytes
                    if (data != null) {
                        total += data.size
                        out += entry.name to
                            data.toString(Charsets.UTF_8)
                    } else {
                        skippedOversized++
                        truncated = true
                        // Oversized: drain the rest, counted.
                        decompressed += drainZipEntry(
                            zip, hardCap - decompressed)
                    }
                } else {
                    decompressed += drainZipEntry(
                        zip, hardCap - decompressed)
                }
                if (decompressed > hardCap) {
                    truncated = true; break }
                entry = zip.nextEntry
            }
        }
        return ZipReport(out, truncated, skippedOversized)
    }

    /** Drain one zip entry without allocating, counting
     *  bytes; stops early past [budget] (caller then stops
     *  extraction entirely). Returns bytes drained. */
    private fun drainZipEntry(
            zip: java.util.zip.ZipInputStream,
            budget: Long): Long {
        val buf = ByteArray(64 * 1024)
        var total = 0L
        while (true) {
            val n = zip.read(buf)
            if (n < 0) break
            total += n
            if (total > budget) break
        }
        return total
    }

    /** Read one zip entry, returning null as soon as it grows
     *  past [cap] bytes, plus how many bytes were read (the
     *  remainder is left for the caller to drain, counted). */
    private fun readZipEntryCapped(
            zip: java.util.zip.ZipInputStream,
            cap: Long): Pair<ByteArray?, Long> {
        val out = java.io.ByteArrayOutputStream()
        val buf = ByteArray(64 * 1024)
        var total = 0L
        while (true) {
            val n = zip.read(buf)
            if (n < 0) break
            total += n
            if (total > cap) return null to total
            out.write(buf, 0, n)
        }
        return out.toByteArray() to total
    }

    /**
     * Optional online refresh from the official lists (bypasses
     * the bundled catalog). Failure returns empty + Persian
     * error; callers keep the bundled configs. Credentials are
     * applied locally only, never sent to the list servers.
     */
    fun fetchOnlineConfigs(providerId: String, group: String,
                           username: String, password: String):
            Pair<List<ServerConfig>, String> {
        if (providerId == "privatevpn") {
            val r = ResilientFetch.fetchOnline(PRIVATEVPN_LIST_URL,
                maxBytes = 4 * 1024 * 1024)
            val html = (if (r.ok) r.text() else null)
                ?: return emptyList<ServerConfig>() to
                    r.messageFa().ifBlank {
                        "لیست PrivateVPN نیومد (جواب ${r.httpCode})" }
            val base = privateVpnFromHtml(html, username, password)
            return withExtras(base,
                extraProtocolConfigs("privatevpn", base,
                    username, password),
                "لیست سرور PrivateVPN خونده نشد")
        }
        val urls = zipUrls[providerId]
            ?: return emptyList<ServerConfig>() to
                "برای این سرویس لیست عمومی نداریم"
        var lastError = ""
        val configs = urls.flatMap { url ->
            val r = ResilientFetch.fetchOnline(url, timeoutMs = 60000)
            if (!r.ok || r.bytes == null) {
                lastError = r.messageFa().ifBlank {
                    "دانلود لیست نشد (جواب ${r.httpCode})" }
                emptyList()
            } else {
                try {
                    val report =
                        ovpnEntriesFromZipWithReport(r.bytes)
                    if (report.truncated)
                        lastError = "لیست سرور کامل نیومد " +
                            "(بریده شد)؛ بخشی از سرورها نیستن"
                    fromOvpnEntries(providerId, group,
                        report.entries,
                        username, password)
                } catch (e: Exception) {
                    // Corrupt/block-page zip: Persian error
                    // per contract, not a raw ZipException.
                    lastError = "فایل لیست سرور خراب بود؛ " +
                        "دوباره تلاش کن"
                    emptyList()
                }
            }
        }
        val extra = extraProtocolConfigs(
            providerId, configs, username, password)
        // Partial success (one zip of two failed) must say so,
        // not report a clean full import.
        return withExtras(configs, extra,
            lastError.ifBlank { "لیست سرور نیومد؛ اینترنت رو چک کن" },
            partialError = if (configs.isNotEmpty()) lastError
                else "")
    }

    private fun withCreds(c: ServerConfig, providerId: String,
                          user: String, pass: String) =
        c.copy(params = c.params + mapOf(
            "provider_id" to providerId,
            "username" to user.trim(), "password" to pass))

    /** Generic: .ovpn entries (filename to text) -> configs. */
    fun fromOvpnEntries(providerId: String, group: String,
                        entries: List<Pair<String, String>>,
                        username: String, password: String,
                        limit: Int = MAX_ZIP_ENTRIES): List<ServerConfig> {
        // Nord memory: ~15k entries each carrying a ~2.9k
        // template were all parsed into configs (raw
        // retained) before the per-country cap discarded
        // ~88% — transient peak well over 100MB. Pre-sample
        // entries per country/transport from the filename
        // (40 kept, cap to 15 after parse) so the parse
        // itself is bounded.
        val effectiveEntries = if (providerId == "nordvpn") {
            val groups = entries.groupBy { (file, _) ->
                val cc = Regex(
                    "(?:^|/)([a-z]{2})(?:\\d+|-)[a-z0-9-]*\\.")
                    .find(file)?.groupValues?.get(1)
                    ?.uppercase() ?: "??"
                cc to if (file.contains("tcp", true))
                    "tcp" else "udp"
            }
            groups.values.flatMap { list ->
                if (list.size <= 40) list
                else (0 until 40).map { i ->
                    list[(i.toLong() * list.size / 40)
                        .toInt()] }
            }
        } else entries
        val out = mutableListOf<ServerConfig>()
        val seen = mutableSetOf<String>()
        for ((file, text) in effectiveEntries) {
            if (!file.endsWith(".ovpn", true)) continue
            if (file.contains("_2.6.")) continue // Nord duplicate variant
            // .OVPN is accepted above, so strip the suffix
            // case-insensitively too (it leaked into city/name).
            val fileName = file.substringAfterLast('/')
            val base = if (fileName.endsWith(".ovpn", true))
                fileName.dropLast(5) else fileName
            val parsed = ConfigParser.parseOvpn(text, group, base)
                ?: continue
            val key = parsed.host.lowercase() + ":" +
                parsed.port + ":" +
                (parsed.params["transport"] ?: "").lowercase()
            if (!seen.add(key)) continue
            var (city, cc) = cityCountry(providerId, base, parsed.host)
            if (cc.isEmpty()) {
                // Nord: remote is an IP; country is in filename
                // de978... (also ca-us100 style double servers,
                // which used to show the first IP octet as city).
                val m = Regex("""(?:^|/)([a-z]{2})(?:\d+|-)[a-z0-9-]*\.""")
                    .find(file)
                if (m != null) {
                    cc = m.groupValues[1].uppercase()
                    city = base.substringBefore('.')
                }
            }
            out += withCreds(parsed.copy(
                // Structured id: provider/protocol/transport/
                // host/port, stable across imports (the old
                // hashCode id could collide across providers).
                id = "$providerId-openvpn-" +
                    "${(parsed.params["transport"] ?: "udp")
                        .lowercase()}-${parsed.host}-${parsed.port}",
                name = city.ifBlank { base }, city = city,
                countryCode = cc), providerId, username, password)
            if (out.size >= limit) break
        }
        // Nord ships ~15k .ovpn files (hundreds per country);
        // keeping all of them made the config store tens of MB
        // and every save/test-all crawl. Cap per country and
        // transport, sampled evenly across the server numbers
        // so the kept set is spread out, not just the first ids.
        // SOCKS extras are added by the caller and stay uncapped.
        return if (providerId == "nordvpn")
            capPerCountry(out, NORD_PER_COUNTRY_TRANSPORT)
        else out
    }

    /** Nord keep-set: this many servers per country per
     *  transport (UDP/TCP), evenly sampled. */
    const val NORD_PER_COUNTRY_TRANSPORT = 15

    internal fun capPerCountry(configs: List<ServerConfig>,
                               perGroup: Int): List<ServerConfig> {
        if (perGroup <= 0) return configs
        val groups = configs.groupBy {
            it.countryCode.uppercase() to
                (it.params["transport"] ?: "") }
        if (groups.values.all { it.size <= perGroup })
            return configs
        val keep = mutableSetOf<String>()
        for ((_, list) in groups) {
            if (list.size <= perGroup) {
                list.forEach { keep += it.id }
            } else {
                val sorted = list.sortedBy { it.host }
                for (i in 0 until perGroup) {
                    val idx = (i.toLong() * sorted.size /
                        perGroup).toInt()
                    keep += sorted[idx].id
                }
            }
        }
        // Preserve original order for the kept subset.
        return configs.filter { it.id in keep }
    }

    /** ISO code for a provider country token: UK->GB and
     *  friends; two-letter codes pass through uppercased. */
    fun normalizeCountryCode(raw: String): String =
        when (val up = raw.trim().uppercase()) {
            "UK" -> "GB"; "EL" -> "GR"; "TP" -> "TL"
            else -> if (up.length == 2 &&
                up.all { it in 'A'..'Z' }) up else ""
        }

    /** Extract (city, countryCode) from provider filename/host shapes. */
    fun cityCountry(providerId: String, base: String,
                    host: String): Pair<String, String> = when (providerId) {
        "ipvanish" -> {
            // ipvanish-US-Buffalo-buf-a36 / ipvanish-EC-Quito---Virtual-uio-c03
            val parts = base.split('-')
            val cc = normalizeCountryCode(parts.getOrNull(1) ?: "")
            val city = parts.getOrNull(2)?.replace('_', ' ') ?: ""
            city to cc
        }
        "torguard" -> {
            // TorGuard.Australia.Sydney / TorGuard.Hong.Kong /
            // TorGuard.South.Korea / TorGuard.USA-ATLANTA /
            // TorGuard.UK.London / TorGuard.UAE
            val rest = base.removePrefix("TorGuard.")
                .removePrefix("torguard.")
            val flat = rest.lowercase()
                .replace(".", "").replace("-", "")
                .replace("_", "").replace(" ", "")
            // Longest country-name prefix wins (southkorea
            // before korea, hongkong before kong...).
            val match = countryNameToCode.entries
                .filter { flat.startsWith(it.key) }
                .maxByOrNull { it.key.length }
            val cc = match?.value ?: ""
            val city = when {
                rest.contains('.') ->
                    rest.substringAfterLast('.')
                        .replace('-', ' ')
                rest.contains('-') ->
                    rest.substringAfter('-').replace('-', ' ')
                else -> ""
            }.let { c ->
                // "Kong"/"Korea"/"Zealand" are country tails,
                // not cities.
                if (c.lowercase() in setOf("kong", "korea",
                        "zealand")) "" else c
            }
            city to cc
        }
        "nordvpn" -> {
            // de978.nordvpn.com.udp -> host label de978, cc DE, no city
            val label = host.substringBefore('.')
            val cc = normalizeCountryCode(
                label.takeWhile { it.isLetter() })
            label to cc
        }
        "pia" -> {
            // Filename carries the country: uk_london,
            // au_melbourne, armenia, south_korea, us_east.
            // Host label alone gave wrong flags (UK, YE for
            // yerevan, SO for sofia...).
            val label = host.substringBefore('.')
            val tokens = base.lowercase().split('_')
            val first = tokens.firstOrNull() ?: ""
            val cc = when {
                first.length == 2 ->
                    normalizeCountryCode(first)
                else -> {
                    val flat = base.lowercase()
                        .replace("_", "")
                    countryNameToCode.entries
                        .filter { flat.startsWith(it.key) }
                        .maxByOrNull { it.key.length }
                        ?.value ?: ""
                }
            }
            label to cc
        }
        "surfshark" -> {
            // at-vie.prod.surfshark.com -> Vienna, AT
            val m = Regex(
                """^([a-z]{2})-([a-z]{3})\.prod\.surfshark\.com$""")
                .matchEntire(host.lowercase())
            if (m == null) "" to ""
            else cityName(m.groupValues[1],
                m.groupValues[2]) to
                normalizeCountryCode(m.groupValues[1])
        }
        else -> "" to ""
    }

    /** Official PrivateVPN CA (privatevpn.com/client/ca.zip,
     *  fetched 2026-12-21). Without it OpenVPN refuses to start
     *  at all ("You must define CA file", live-verified). Note:
     *  the cert itself expired 2024-04-23; it is still the only
     *  CA the provider publishes, so server-chain acceptance
     *  must be live-tested on device. */
    const val PRIVATEVPN_CA = """-----BEGIN CERTIFICATE-----
MIIE3zCCA8egAwIBAgIJAMXxdK4eMVKxMA0GCSqGSIb3DQEBBQUAMIGlMQswCQYD
VQQGEwJTRTELMAkGA1UECBMCQ0ExEjAQBgNVBAcTCVN0b2NraG9sbTETMBEGA1UE
ChMKUHJpdmF0ZVZQTjETMBEGA1UECxMKUHJpdmF0ZVZQTjETMBEGA1UEAxMKUHJp
dmF0ZVZQTjERMA8GA1UEKRMIY2hhbmdlbWUxIzAhBgkqhkiG9w0BCQEWFHN1cHBv
cnRAcHJpdmF0dnBuLnNlMB4XDTE0MDQyNjA3MjcxNVoXDTI0MDQyMzA3MjcxNVow
gaUxCzAJBgNVBAYTAlNFMQswCQYDVQQIEwJDQTESMBAGA1UEBxMJU3RvY2tob2xt
MRMwEQYDVQQKEwpQcml2YXRlVlBOMRMwEQYDVQQLEwpQcml2YXRlVlBOMRMwEQYD
VQQDEwpQcml2YXRlVlBOMREwDwYDVQQpEwhjaGFuZ2VtZTEjMCEGCSqGSIb3DQEJ
ARYUc3VwcG9ydEBwcml2YXR2cG4uc2UwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAw
ggEKAoIBAQC/H+vc6QChwv2fj5XLzQcO05b3zIpPqQWsKunWyLnKUybFz79pUfhv
07L9arJj2LPwW0DVcyl9dxUWgqJOcWG5UrwYWF3ZDlGHkJywH5XKpnmdiqR8kkPi
atGm28aMpYIOvP+uIFrMD509cZONC0WIyVUrV9tpRX7LfKBti509ifPH+tINm5R9
B9dMQJKBI951wYXD8cCBodXsan++yOzuazkKHn1U1tY3TdqdIyD2HiBUbXhSH86w
fAmvY/O7L6f+YHzyI4hHseLzEo9htbaOQLvtg57cr2eBl2K46qiDwKn2q1aiJ2kx
uNkK1Q1uYAUzdyJHUsbbg+FZFxra8uAxAgMBAAGjggEOMIIBCjAdBgNVHQ4EFgQU
cLPgc+zc/6yPLEOKVPL62EW9rLAwgdoGA1UdIwSB0jCBz4AUcLPgc+zc/6yPLEOK
VPL62EW9rLChgaukgagwgaUxCzAJBgNVBAYTAlNFMQswCQYDVQQIEwJDQTESMBAG
A1UEBxMJU3RvY2tob2xtMRMwEQYDVQQKEwpQcml2YXRlVlBOMRMwEQYDVQQLEwpQ
cml2YXRlVlBOMRMwEQYDVQQDEwpQcml2YXRlVlBOMREwDwYDVQQpEwhjaGFuZ2Vt
ZTEjMCEGCSqGSIb3DQEJARYUc3VwcG9ydEBwcml2YXR2cG4uc2WCCQDF8XSuHjFS
sTAMBgNVHRMEBTADAQH/MA0GCSqGSIb3DQEBBQUAA4IBAQA0UbskTX1IX6NLfAs3
8gPj321zN2ryj3ADxS8sLjy/+hUbdHu3FyQ12pI7jIVeAK4n7DccBRAMDBTWfNtv
jqFiWp10G2cI6d2xwDaDZFJNSWDyl4OYQjE4RtyBwH4IskKAdrT0oXg+kVgo8TiU
BwAvzuoZFWFHYYYhfCh9bGdicLCtBfiZ6zjlAltjVA0tjdbYCG5WkPqsXAUeKBmf
oQ5n10nzGdkZSMwlp9g5tFfni9kq/oSAupS5XXyvUG3IpFsdZWuZUo6fr5Hp6Ve5
Yvux4/hgnPLuT8E/46EKkATabVnpNa3/CgSqiJLEd4m6ZUiykqI7Hq3juKkK6DrT
ilw/
-----END CERTIFICATE-----"""


    /** Surfshark official CA + tls-auth static key (support
     *  DD-WRT guide, rechecked 2026-12-23). Manual configs
     *  carried neither, so OpenVPN could never start: the
     *  "incomplete provider configs" Saeid reported. */
    const val SURFSHARK_CA = """-----BEGIN CERTIFICATE-----
MIIFTTCCAzWgAwIBAgIJAMs9S3fqwv+mMA0GCSqGSIb3DQEBCwUAMD0xCzAJBgNV
BAYTAlZHMRIwEAYDVQQKDAlTdXJmc2hhcmsxGjAYBgNVBAMMEVN1cmZzaGFyayBS
b290IENBMB4XDTE4MDMxNDA4NTkyM1oXDTI4MDMxMTA4NTkyM1owPTELMAkGA1UE
BhMCVkcxEjAQBgNVBAoMCVN1cmZzaGFyazEaMBgGA1UEAwwRU3VyZnNoYXJrIFJv
b3QgQ0EwggIiMA0GCSqGSIb3DQEBAQUAA4ICDwAwggIKAoICAQDEGMNj0aisM63o
SkmVJyZPaYX7aPsZtzsxo6m6p5Wta3MGASoryRsBuRaH6VVa0fwbI1nw5ubyxkua
Na4v3zHVwuSq6F1p8S811+1YP1av+jqDcMyojH0ujZSHIcb/i5LtaHNXBQ3qN48C
c7sqBnTIIFpmb5HthQ/4pW+a82b1guM5dZHsh7q+LKQDIGmvtMtO1+NEnmj81BAp
FayiaD1ggvwDI4x7o/Y3ksfWSCHnqXGyqzSFLh8QuQrTmWUm84YHGFxoI1/8AKdI
yVoB6BjcaMKtKs/pbctk6vkzmYf0XmGovDKPQF6MwUekchLjB5gSBNnptSQ9kNgn
TLqi0OpSwI6ixX52Ksva6UM8P01ZIhWZ6ua/T/tArgODy5JZMW+pQ1A6L0b7egIe
ghpwKnPRG+5CzgO0J5UE6gv000mqbmC3CbiS8xi2xuNgruAyY2hUOoV9/BuBev8t
tE5ZCsJH3YlG6NtbZ9hPc61GiBSx8NJnX5QHyCnfic/X87eST/amZsZCAOJ5v4EP
SaKrItt+HrEFWZQIq4fJmHJNNbYvWzCE08AL+5/6Z+lxb/Bm3dapx2zdit3x2e+m
iGHekuiE8lQWD0rXD4+T+nDRi3X+kyt8Ex/8qRiUfrisrSHFzVMRungIMGdO9O/z
CINFrb7wahm4PqU2f12Z9TRCOTXciQIDAQABo1AwTjAdBgNVHQ4EFgQUYRpbQwyD
ahLMN3F2ony3+UqOYOgwHwYDVR0jBBgwFoAUYRpbQwyDahLMN3F2ony3+UqOYOgw
DAYDVR0TBAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAgEAn9zV7F/XVnFNZhHFrt0Z
S1Yqz+qM9CojLmiyblMFh0p7t+Hh+VKVgMwrz0LwDH4UsOosXA28eJPmech6/bjf
ymkoXISy/NUSTFpUChGO9RabGGxJsT4dugOw9MPaIVZffny4qYOc/rXDXDSfF2b+
303lLPI43y9qoe0oyZ1vtk/UKG75FkWfFUogGNbpOkuz+et5Y0aIEiyg0yh6/l5Q
5h8+yom0HZnREHhqieGbkaGKLkyu7zQ4D4tRK/mBhd8nv+09GtPEG+D5LPbabFVx
KjBMP4Vp24WuSUOqcGSsURHevawPVBfgmsxf1UCjelaIwngdh6WfNCRXa5QQPQTK
ubQvkvXONCDdhmdXQccnRX1nJWhPYi0onffvjsWUfztRypsKzX4dvM9k7xnIcGSG
EnCC4RCgt1UiZIj7frcCMssbA6vJ9naM0s7JF7N3VKeHJtqe1OCRHMYnWUZt9vrq
X6IoIHlZCoLlv39wFW9QNxelcAOCVbD+19MZ0ZXt7LitjIqe7yF5WxDQN4xru087
FzQ4Hfj7eH1SNLLyKZkA1eecjmRoi/OoqAt7afSnwtQLtMUc2bQDg6rHt5C0e4dC
LqP/9PGZTSJiwmtRHJ/N5qYWIh9ju83APvLm/AGBTR2pXmj9G3KdVOkpIC7L35dI
623cSEC3Q3UZutsEm/UplsM=
-----END CERTIFICATE-----"""
    const val SURFSHARK_TLS_AUTH = """-----BEGIN OpenVPN Static key V1-----
b02cb1d7c6fee5d4f89b8de72b51a8d0
c7b282631d6fc19be1df6ebae9e2779e
6d9f097058a31c97f57f0c35526a44ae
09a01d1284b50b954d9246725a1ead1f
f224a102ed9ab3da0152a15525643b2e
ee226c37041dc55539d475183b889a10
e18bb94f079a4a49888da566b9978346
0ece01daaf93548beea6c827d9674897
e7279ff1a19cb092659e8c1860fbad0d
b4ad0ad5732f1af4655dbd66214e552f
04ed8fd0104e1d4bf99c249ac229ce16
9d9ba22068c6c0ab742424760911d463
6aafb4b85f0c952a9ce4275bc821391a
a65fcd0d2394f006e3fba0fd34c4bc4a
b260f4b45dec3285875589c97d3087c9
134d3a3aa2f904512e85aa2dc2202498
-----END OpenVPN Static key V1-----"""

    /** Windscribe Node CA + tls-auth static key from the
     *  generated .ovpn shape (valid to 2040; re-verify on a
     *  real account). Manual configs carried neither. */
    const val WINDSCRIBE_CA = """-----BEGIN CERTIFICATE-----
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
ZYGQgrLt+ot8MbLhJlkp4Q==
-----END CERTIFICATE-----"""
    const val WINDSCRIBE_TLS_AUTH = """-----BEGIN OpenVPN Static key V1-----
5801926a57ac2ce27e3dfd1dd6ef8204
2d82bd4f3f0021296f57734f6f1ea714
a6623845541c4b0c3dea0a050fe6746c
b66dfab14cda27e5ae09d7c155aa554f
399fa4a863f0e8c1af787e5c602a801d
3a2ec41e395a978d56729457fe6102d7
d9e9119aa83643210b33c678f9d4109e
3154ac9c759e490cb309b319cf708cae
83ddadc3060a7a26564d1a24411cd552
fe6620ea16b755697a4fc5e6e9d0cfc0
c5c4a1874685429046a424c026db672e
4c2c492898052ba59128d46200b40f88
0027a8b6610a4d559bdc9346d33a0a6b
08e75c7fd43192b162bfd0aef0c716b3
1584827693f676f9a5047123466f0654
eade34972586b31c6ce7e395f4b478cb
-----END OpenVPN Static key V1-----"""

    /** PrivateVPN: parse *.pvdata.host (+ *.ipdatafone.net) from the
     *  public serverlist page; build OpenVPN UDP/TCP, SOCKS, HTTP and
     *  OpenConnect configs per analyzer domain+port rules. */
    fun privateVpnFromHtml(html: String, username: String,
                           password: String): List<ServerConfig> {
        // Caps: a hostile/huge page must not mint unbounded
        // hosts/configs (real list is ~83 hosts).
        val page = html.take(2_000_000)
        val pv = Regex("""([a-z]{2})-([a-z]{3})\.pvdata\.host""")
            .findAll(page).map { it.value to (it.groupValues[1] to
                it.groupValues[2]) }.distinctBy { it.first }
            .take(500).toList()
        val oc = Regex("""([a-z]{2})-([a-z]{3}[0-9]?)\.ipdatafone\.net""")
            .findAll(page).map { it.value to (it.groupValues[1] to
                it.groupValues[2]) }.distinctBy { it.first }
            .take(500).toList()
        val out = mutableListOf<ServerConfig>()
        for ((host, ccCity) in pv) {
            val (cc, cityCode) = ccCity
            val city = cityName(cc, cityCode)
            fun cfg(proto: Protocol, port: Int, transport: String) =
                ServerConfig(
                    id = "privatevpn-${proto.name.lowercase()}-" +
                        "$transport-$host-$port",
                    name = city, protocol = proto, host = host, port = port,
                    group = "PrivateVPN", city = city,
                    countryCode = normalizeCountryCode(cc),
                    params = mapOf("provider_id" to "privatevpn",
                        "username" to username.trim(),
                        "password" to password, "transport" to transport) +
                        if (proto == Protocol.OPENVPN)
                            mapOf("ca" to PRIVATEVPN_CA,
                                "ovpn_auth" to "SHA256")
                        else emptyMap())
            out += cfg(Protocol.OPENVPN, 1194, "udp")
            out += cfg(Protocol.OPENVPN, 443, "tcp")
            out += cfg(Protocol.SOCKS, 1080, "tcp")
            out += cfg(Protocol.HTTP, 8080, "tcp")
        }
        for ((host, ccCity) in oc) {
            val (cc, cityCode) = ccCity
            val city = cityName(cc, cityCode.trimEnd { it.isDigit() })
            out += ServerConfig(
                id = "privatevpn-openconnect-tcp-$host-443",
                name = city,
                protocol = Protocol.OPENCONNECT, host = host, port = 443,
                group = "PrivateVPN", city = city,
                countryCode = normalizeCountryCode(cc),
                params = mapOf("provider_id" to "privatevpn",
                    "username" to username.trim(),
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
                   baseError: String,
                   partialError: String = ""):
            Pair<List<ServerConfig>, String> =
        if (base.isEmpty()) emptyList<ServerConfig>() to baseError
        else dedupeGenerated(base + extra) to partialError

    /**
     * Drop generated duplicates by protocol/host/port
     * (+transport, so OpenVPN UDP and TCP on the same host:port
     * both survive). PrivateVPN's serverlist import and the
     * catalog extras both generate SOCKS:1080 / HTTP:8080 for
     * every host; without this each appeared twice.
     */
    fun dedupeGenerated(configs: List<ServerConfig>):
            List<ServerConfig> = configs.distinctBy {
        listOf(it.protocol.name, it.host.lowercase(),
            it.port.toString(),
            if (it.protocol == Protocol.OPENVPN)
                (it.params["transport"] ?: "").lowercase()
            else "")
            .joinToString("|")
    }

    fun extraProtocolConfigs(providerId: String,
                             base: List<ServerConfig>,
                             username: String,
                             password: String): List<ServerConfig> =
        ProviderCatalog.extraConfigs(providerId, base, username, password)

    /** Surfshark: location list is behind account login (not public),
     *  so bulk fetch is honestly impossible; user enters one host like
     *  at-vie.prod.surfshark.com with MANUAL credentials. */
    fun surfsharkManual(host: String, username: String,
password: String): List<ServerConfig> {
        val h = host.trim().lowercase()
        val m = Regex("""^([a-z]{2})-([a-z]{3})\.prod\.surfshark\.com$""")
            .matchEntire(h) ?: return emptyList()
        val city = cityName(m.groupValues[1], m.groupValues[2])
        fun cfg(port: Int, transport: String) = ServerConfig(
            id = "surfshark-openvpn-$transport-$h-$port",
            name = city, protocol = Protocol.OPENVPN,
            host = h, port = port, group = "Surfshark",
            city = city,
            countryCode = normalizeCountryCode(m.groupValues[1]),
            params = mapOf("provider_id" to "surfshark",
                "username" to username.trim(),
                "password" to password, "transport" to transport,
                "ca" to SURFSHARK_CA,
                "tls_auth" to SURFSHARK_TLS_AUTH,
                "ovpn_auth" to "SHA512"))
        return listOf(cfg(1194, "udp"), cfg(1443, "tcp"))
    }

    /** Windscribe: config generator is behind account login, so
     *  like Surfshark the user enters one *.windscribe.com host
     *  with the OpenVPN credentials from the generator page. */
    fun windscribeManual(host: String, username: String,
                         password: String): List<ServerConfig> {
        val h = host.trim().lowercase()
        if (Regex("""^[a-z0-9-]+\.(windscribe\.com|whiskergalaxy\.com)$""")
                .matchEntire(h) == null) return emptyList()
        val label = h.substringBefore('.')
        fun cfg(port: Int, transport: String) = ServerConfig(
            id = "windscribe-openvpn-$transport-$h-$port",
            name = label,
            protocol = Protocol.OPENVPN, host = h, port = port,
            group = "Windscribe", city = label,
            params = mapOf("provider_id" to "windscribe",
                "username" to username.trim(),
                "password" to password, "transport" to transport,
                "ca" to WINDSCRIBE_CA,
                "tls_auth" to WINDSCRIBE_TLS_AUTH,
                "ovpn_auth" to "SHA512"))
        // Every official OpenVPN port (Windscribe Desktop
        // wiki, rechecked 2026-12-23): UDP 443/80/53/123/
        // 1194/54783, TCP 443/587/21/22/80/123/3306/8080/
        // 54783/1194. Saeid 2026-12-23: complete even if
        // volume grows. Useful anti-filter ports first.
        return listOf(
            cfg(1194, "udp"), cfg(443, "udp"), cfg(53, "udp"),
            cfg(80, "udp"), cfg(123, "udp"), cfg(54783, "udp"),
            cfg(443, "tcp"), cfg(80, "tcp"), cfg(8080, "tcp"),
            cfg(1194, "tcp"), cfg(587, "tcp"), cfg(21, "tcp"),
            cfg(22, "tcp"), cfg(123, "tcp"), cfg(3306, "tcp"),
            cfg(54783, "tcp"))
    }

    /** City name for a cc-code host prefix. Ambiguous codes
     *  (dub=Dublin/Dubai, man=Manila/Manchester, ...) resolve by
     *  country first; names verified on the PrivateVPN
     *  serverlist page 2026-12-21. */
    fun cityName(cc: String, code: String): String =
        cityCodeNames["${cc.lowercase()}-$code"]
            ?: cityCodeNames[code] ?: code.uppercase()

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
        "wie" to "Vienna", "cop" to "Copenhagen",
        "esp" to "Espoo", "hon" to "Hong Kong",
        "tel" to "Tel Aviv", "lux" to "Luxembourg City",
        "buk" to "Bucharest", "got" to "Gothenburg",
        "kis" to "Kista", "atl" to "Atlanta", "buf" to "Buffalo",
        "den" to "Denver", "las" to "Las Vegas",
        "los" to "Los Angeles", "pho" to "Phoenix",
        "hoc" to "Ho Chi Minh City", "bog" to "Bogota",
        "lag" to "Lagos", "pan" to "Panama City",
        "nik" to "Nikolaev", "sia" to "Siauliai",
        "bal" to "Ballasalla", "qor" to "Qormi",
        "bra" to "Bratislava", "jer" to "New Jersey",
        // Country-qualified overrides for ambiguous codes.
        "ae-dub" to "Dubai", "ie-dub" to "Dublin",
        "in-ban" to "Bangalore", "th-ban" to "Bangkok",
        "md-chi" to "Chisinau", "us-chi" to "Chicago",
        "uk-man" to "Manchester", "ph-man" to "Manila",
        "cy-lim" to "Limassol", "pe-lim" to "Lima",
        "cl-san" to "Santiago", "cr-san" to "San Jose",
        "ca-tor" to "Toronto", "pl-tor" to "Torun",
    )

    // Keys are flattened (no space/underscore/dot): callers
    // flatten the provider token the same way and take the
    // longest prefix match.
    val countryNameToCode: Map<String, String> = mapOf(
        "albania" to "AL", "algeria" to "DZ", "andorra" to "AD",
        "argentina" to "AR", "armenia" to "AM", "bahamas" to "BS",
        "bangladesh" to "BD", "bolivia" to "BO",
        "bosniaandherzegovina" to "BA", "cambodia" to "KH",
        "china" to "CN", "colombia" to "CO", "costarica" to "CR",
        "croatia" to "HR", "cyprus" to "CY",
        "czechrepublic" to "CZ", "ecuador" to "EC",
        "egypt" to "EG", "estonia" to "EE", "georgia" to "GE",
        "greenland" to "GL", "guatemala" to "GT",
        "hungary" to "HU", "indonesia" to "ID",
        "isleofman" to "IM", "kazakhstan" to "KZ",
        "latvia" to "LV", "liechtenstein" to "LI",
        "lithuania" to "LT", "luxembourg" to "LU",
        "macao" to "MO", "malta" to "MT", "moldova" to "MD",
        "monaco" to "MC", "mongolia" to "MN",
        "montenegro" to "ME", "morocco" to "MA", "nepal" to "NP",
        "nigeria" to "NG", "northmacedonia" to "MK",
        "panama" to "PA", "peru" to "PE", "philippines" to "PH",
        "qatar" to "QA", "serbia" to "RS", "slovenia" to "SI",
        "southafrica" to "ZA", "southkorea" to "KR",
        "srilanka" to "LK", "uae" to "AE",
        "unitedarabemirates" to "AE", "uruguay" to "UY",
        "venezuela" to "VE",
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
