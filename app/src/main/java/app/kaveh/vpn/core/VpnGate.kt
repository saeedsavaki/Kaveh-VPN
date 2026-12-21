package app.kaveh.vpn.core

import java.util.Base64
import java.util.zip.GZIPInputStream

/**
 * VPN Gate free servers. Real API: https://www.vpngate.net/api/iphone/
 * (CSV). Verified live 2026-12-20 and again 2026-12-21 from this
 * environment: HTTPS gives "Empty reply from server" (curl 52,
 * server-side broken), HTTP returns 200 with ~100 rows. The old
 * flow tried HTTPS first with a 30s timeout plus serial DoH/IP
 * fallbacks, so on a filtered network the list effectively never
 * arrived (Saeid 2026-12-21: «VPN Gate هم کلا سرورها رو بالا
 * نمیاره»). Also, the HTTP fallback had no DoH-IP path at all:
 * poisoned DNS for vpngate.net killed both attempts.
 *
 * [fetchCsv] now tries, in order, each with a bounded budget:
 *  1. jsDelivr HTTPS mirrors of the same official CSV
 *     (third-party hourly mirror repo, verified live
 *     2026-12-21: same CSV format, ~98-100 rows; rows are
 *     validated by [parseCsv] before acceptance, and VPN Gate
 *     servers are untrusted volunteers either way),
 *  2. official HTTPS (in case the server is fixed),
 *  3. official HTTP last (works; cleartext allowed only for
 *     vpngate.net via network security config) with DoH-IP
 *     fallback when DNS is poisoned — cleartext is the last
 *     online resort, never preferred over an HTTPS source,
 *  4. a dated in-APK snapshot ([SNAPSHOT_DATE], 100 rows from
 *     the official CSV) so the tabs are never empty offline.
 * Snapshot configs carry params["snapshot"] = date; UI should
 * label them as possibly stale (servers churn daily).
 *
 * Order is Saeid's: SSTP, L2TP, OpenVPN UDP, OpenVPN TCP.
 * VPN Gate credentials are public: username "vpn", password "vpn",
 * L2TP/IPsec pre-shared key "vpn". Host DDNS: <hostname>.opengw.net.
 * CSV has no city — display hostname, flag from country code, never
 * show country name (city-only rule).
 */
object VpnGate {
    const val HTTPS_URL = "https://www.vpngate.net/api/iphone/"
    const val HTTP_URL = "http://www.vpngate.net/api/iphone/"
    const val SNAPSHOT_DATE = "2026-12-21"
    const val ASSET_NAME = "vpngate-snapshot.bin"
    val ORDER = listOf("SSTP", "L2TP", "OpenVPN UDP", "OpenVPN TCP")

    /** Online endpoints in try order: url to budgetMs. HTTPS
     *  mirrors first, then official HTTPS, official HTTP last
     *  (before the offline snapshot in [fetchCsv]). */
    val ENDPOINTS: List<Pair<String, Long>> = listOf(
        "https://cdn.jsdelivr.net/gh/GeorgeXie2333/" +
            "vpngate-list-mirror@latest/data/vpngate.csv" to 10000L,
        "https://fastly.jsdelivr.net/gh/GeorgeXie2333/" +
            "vpngate-list-mirror@latest/data/vpngate.csv" to 8000L,
        "https://gcore.jsdelivr.net/gh/GeorgeXie2333/" +
            "vpngate-list-mirror@latest/data/vpngate.csv" to 8000L,
        HTTPS_URL to 8000L,
        HTTP_URL to 12000L,
    )

    fun isListUrl(url: String): Boolean =
        url == HTTPS_URL || url == HTTP_URL

    data class Row(
        val hostName: String, val ip: String, val pingMs: Long?,
        val speedBps: Long, val countryCode: String,
        val openVpnConfig: String,
        val snapshotDate: String = "",
    )

    /**
     * CSV text + source label ("online:<host>" or
     * "snapshot-2026-12-21"). Never empty: the snapshot is the
     * last resort. Blocking, IO.
     */
    fun fetchCsv(): Pair<String, String> {
        for ((url, budget) in ENDPOINTS) {
            val r = ResilientFetch.fetchOnline(
                url, timeoutMs = 9000,
                allowCleartextIpFallback = url == HTTP_URL,
                budgetMs = budget)
            val csv = if (r.ok) r.text() else null
            // Validate before accepting: a block page or broken
            // mirror must not replace the snapshot with garbage.
            if (csv != null && parseCsv(csv).size >= 10) {
                val host = try {
                    java.net.URL(url).host
                } catch (e: Exception) { url }
                return csv to "online:$host"
            }
        }
        return snapshotCsv() to "snapshot-$SNAPSHOT_DATE"
    }

    fun parseCsv(csv: String): List<Row> {
        var snapshotDate = ""
        val lines = csv.lineSequence()
            .filter { line ->
                if (line.startsWith("#KAVEH-SNAPSHOT")) {
                    snapshotDate = line
                        .removePrefix("#KAVEH-SNAPSHOT").trim()
                    false
                } else !line.startsWith("*") && line.isNotBlank()
            }
            .map { if (it.startsWith("#HostName")) it.removePrefix("#") else it }
            .toList()
        if (lines.size < 2) return emptyList()
        val header = splitCsv(lines[0])
        fun idx(name: String) = header.indexOf(name)
        val iHost = idx("HostName"); val iIp = idx("IP")
        val iScore = idx("Score")
        val iPing = idx("Ping"); val iSpeed = idx("Speed")
        val iCc = idx("CountryShort"); val iCfg = idx("OpenVPN_ConfigData_Base64")
        if (iHost < 0 || iIp < 0 || iCfg < 0) return emptyList()
        return lines.drop(1).mapNotNull { line ->
            val f = splitCsv(line)
            if (f.size <= maxOf(iHost, iIp, iCfg)) return@mapNotNull null
            // Strict row validation: a mirror/block page must not
            // smuggle in rows with a missing country code or
            // non-numeric / insane ping, speed or score fields.
            // (Score is absent from our compact snapshot CSV, so
            // it is only required when the column exists.)
            val cc = f.getOrNull(iCc)?.trim()?.uppercase() ?: ""
            if (cc.length != 2 || !cc.all { it in 'A'..'Z' })
                return@mapNotNull null
            // Ping/speed must be numeric and non-negative. The
            // real CSV uses a huge sentinel (1_000_000_000) for
            // unknown ping: that is "unknown", not a reason to
            // drop the server, so out-of-range values become
            // null/0 (sorted last) instead of being trusted.
            val pingRaw = f.getOrNull(iPing)?.trim()?.toLongOrNull()
            if (iPing >= 0 && (pingRaw == null || pingRaw < 0))
                return@mapNotNull null
            val ping = pingRaw?.takeIf { it in 0..10_000L }
            val speedRaw = f.getOrNull(iSpeed)?.trim()?.toLongOrNull()
            if (iSpeed >= 0 && (speedRaw == null || speedRaw < 0))
                return@mapNotNull null
            val speed = speedRaw?.takeIf {
                it in 0..10_000_000_000L }
            val score = f.getOrNull(iScore)?.trim()?.toLongOrNull()
            if (iScore >= 0 &&
                (score == null || score !in 0..100_000_000L))
                return@mapNotNull null
            val cfg = try {
                String(Base64.getDecoder().decode(f[iCfg].trim()),
                    Charsets.UTF_8)
            } catch (e: Exception) { "" }
            Row(
                hostName = f[iHost].trim(), ip = f[iIp].trim(),
                pingMs = ping,
                speedBps = speed ?: 0,
                countryCode = cc,
                openVpnConfig = cfg,
                snapshotDate = snapshotDate
            )
        }.filter {
            // Hostname comes from a remote CSV and is interpolated
            // into a DDNS host: accept only a plain label.
            Regex("^[A-Za-z0-9][A-Za-z0-9-]{0,62}$")
                .matches(it.hostName) &&
                IpValidation.isValidIpv4(it.ip)
        }.distinctBy { it.hostName.lowercase() }
    }

    /** Minimal CSV split honoring double quotes. */
    internal fun splitCsv(line: String): List<String> {
        val out = mutableListOf<String>(); val sb = StringBuilder()
        var inQ = false
        for (ch in line) {
            when {
                ch == '"' -> inQ = !inQ
                ch == ',' && !inQ -> { out += sb.toString(); sb.clear() }
                else -> sb.append(ch)
            }
        }
        out += sb.toString()
        return out
    }

    /**
     * Build configs for one protocol tab, best CSV score first
     * (CSV ping asc, used ONLY to order the list). The CSV
     * ping/speed are the provider's numbers, not a test by this
     * phone, so configs carry pingMs/speedMbps = null and
     * testLevel = NONE until the user actually tests them.
     * SSTP/L2TP use the DDNS host; OpenVPN uses the real .ovpn
     * from CSV, split by its proto line into UDP/TCP tabs.
     */
    fun configsFor(rows: List<Row>, tab: String,
                   limit: Int = 50): List<ServerConfig> {
        val sorted = rows.sortedBy { it.pingMs ?: Long.MAX_VALUE }
        fun snap(r: Row): Map<String, String> =
            if (r.snapshotDate.isBlank()) emptyMap()
            else mapOf("snapshot" to r.snapshotDate)
        return when (tab) {
            "SSTP" -> sorted.take(limit).map { r ->
                ServerConfig(
                    id = "vpngate-sstp-${r.hostName}",
                    name = r.hostName, protocol = Protocol.SSTP,
                    host = "${r.hostName}.opengw.net", port = 443,
                    group = "VPN Gate SSTP", city = r.hostName,
                    countryCode = r.countryCode,
                    params = mapOf("username" to "vpn",
                        "password" to "vpn") + snap(r),
                    pingMs = null, speedMbps = null,
                    testLevel = TestLevel.NONE)
            }
            "L2TP" -> sorted.take(limit).map { r ->
                ServerConfig(
                    id = "vpngate-l2tp-${r.hostName}",
                    name = r.hostName, protocol = Protocol.L2TP,
                    host = "${r.hostName}.opengw.net", port = 1701,
                    group = "VPN Gate L2TP", city = r.hostName,
                    countryCode = r.countryCode,
                    params = mapOf("username" to "vpn",
                        "password" to "vpn", "psk" to "vpn") + snap(r),
                    pingMs = null, speedMbps = null,
                    testLevel = TestLevel.NONE)
            }
            "OpenVPN UDP", "OpenVPN TCP" -> {
                val wantTcp = tab.endsWith("TCP")
                sorted.mapNotNull { r ->
                    val parsed = ConfigParser.parseOvpn(
                        r.openVpnConfig, "VPN Gate $tab", r.hostName)
                        ?: return@mapNotNull null
                    val isTcp = parsed.params["transport"] == "tcp"
                    if (isTcp != wantTcp) return@mapNotNull null
                    parsed.copy(
                        id = "vpngate-ovpn-${r.hostName}-${parsed.port}",
                        city = r.hostName, countryCode = r.countryCode,
                        params = parsed.params + mapOf(
                            "username" to "vpn",
                            "password" to "vpn") + snap(r),
                        pingMs = null, speedMbps = null,
                        testLevel = TestLevel.NONE)
                }.take(limit)
            }
            else -> emptyList()
        }
    }

    // ---- In-APK snapshot (last-resort fallback) ----
    // 100 rows from the official CSV on SNAPSHOT_DATE, compacted:
    // shared dummy cert/key + shared CA stored once, per-server
    // host/ip/ping/speed/cc/proto/port. gzip 7,415 bytes; ships
    // as asset ASSET_NAME and embedded below for the same reason
    // as ProviderCatalog (core has no Context). [initFromAsset]
    // lets UI pass the asset; then the embedded copy can go.

    @Volatile private var assetGzip: ByteArray? = null
    @Volatile private var snapshotCache: List<Row>? = null

    fun initFromAsset(gzipBytes: ByteArray) {
        if (gzipBytes.isNotEmpty()) {
            assetGzip = gzipBytes
            snapshotCache = null
        }
    }

    fun snapshotRows(): List<Row> {
        snapshotCache?.let { return it }
        synchronized(this) {
            snapshotCache?.let { return it }
            // Asset only (wired in MainActivity.onCreate); an
            // embedded base64 copy cost ~93KB of dex for nothing.
            val gz = assetGzip ?: ByteArray(0)
            if (gz.isEmpty()) return emptyList()
            val text = GZIPInputStream(gz.inputStream())
                .readBytes().toString(Charsets.UTF_8)
            var cert = ""; var key = ""
            var section: String? = null
            val body = StringBuilder()
            val rows = mutableListOf<Row>()
            fun flushSection() {
                when (section) {
                    "cert" -> cert = body.toString().trim()
                    "key" -> key = body.toString().trim()
                }
                body.setLength(0)
            }
            for (line in text.lineSequence()) {
                when {
                    line == "[cert]" || line == "[key]" -> {
                        section = line.removeSurrounding("[", "]")
                        body.setLength(0)
                    }
                    line == "[/cert]" || line == "[/key]" ->
                        flushSection().also { section = null }
                    line == "[servers]" -> section = "servers"
                    line.isBlank() || line.startsWith("#") -> Unit
                    section == "cert" || section == "key" ->
                        body.appendLine(line)
                    section == "servers" -> {
                        val p = line.split('|')
                        if (p.size >= 8) {
                            rows += Row(
                                hostName = p[0], ip = p[1],
                                pingMs = p[2].toLongOrNull(),
                                speedBps = p[3].toLongOrNull() ?: 0,
                                countryCode = p[4],
                                openVpnConfig = snapshotOvpn(
                                    proto = p[5], ip = p[1],
                                    port = p[6], caBody = p[7],
                                    cert = cert, key = key),
                                snapshotDate = SNAPSHOT_DATE)
                        }
                    }
                }
            }
            snapshotCache = rows
            return rows
        }
    }

    /** Rebuild the SoftEther .ovpn profile (same directives,
     *  CA/cert/key as the official CSV config; comment boilerplate
     *  dropped). */
    private fun snapshotOvpn(proto: String, ip: String,
                             port: String, caBody: String,
                             cert: String, key: String): String {
        val ca = caBody.chunked(64).joinToString("\n")
        return """
            dev tun
            proto $proto
            remote $ip $port
            cipher AES-128-CBC
            data-ciphers AES-128-CBC
            auth SHA1
            resolv-retry infinite
            nobind
            persist-key
            persist-tun
            client
            verb 3
            <ca>
            -----BEGIN CERTIFICATE-----
            $ca
            -----END CERTIFICATE-----
            </ca>
            <cert>
            $cert
            </cert>
            <key>
            $key
            </key>
            """.trimIndent() + "\n"
    }

    /** Snapshot as CSV text (same shape parseCsv accepts, with
     *  an honest #KAVEH-SNAPSHOT date marker). */
    fun snapshotCsv(): String {
        val sb = StringBuilder()
        sb.appendLine("#KAVEH-SNAPSHOT $SNAPSHOT_DATE")
        sb.appendLine("#HostName,IP,Ping,Speed,CountryShort," +
            "OpenVPN_ConfigData_Base64")
        for (r in snapshotRows()) {
            val b64 = Base64.getEncoder().encodeToString(
                r.openVpnConfig.toByteArray(Charsets.UTF_8))
            sb.appendLine("${r.hostName},${r.ip},${r.pingMs ?: ""}," +
                "${r.speedBps},${r.countryCode},$b64")
        }
        return sb.toString()
    }

}
