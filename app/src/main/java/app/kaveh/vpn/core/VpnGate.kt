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
    val ORDER = listOf("SSTP", "L2TP", "OpenVPN")

    /** Online endpoints in try order: url to budgetMs. HTTPS
     *  mirrors first, then official HTTPS, official HTTP last
     *  (before the offline snapshot in [fetchCsv]). */
    // Shorter total budget (was 46s of serial waiting before
    // the snapshot): a dead mirror must not hold the screen.
    val ENDPOINTS: List<Pair<String, Long>> = listOf(
        "https://cdn.jsdelivr.net/gh/GeorgeXie2333/" +
            "vpngate-list-mirror@latest/data/vpngate.csv" to 6000L,
        "https://fastly.jsdelivr.net/gh/GeorgeXie2333/" +
            "vpngate-list-mirror@latest/data/vpngate.csv" to 5000L,
        "https://gcore.jsdelivr.net/gh/GeorgeXie2333/" +
            "vpngate-list-mirror@latest/data/vpngate.csv" to 5000L,
        HTTPS_URL to 5000L,
        HTTP_URL to 8000L,
    )

    /** Japan-only list: an online answer is accepted by its
     *  JP row count, not its total. A mirror full of other
     *  countries used to pass the old >=10 total check and
     *  then show an empty Japan list. */
    const val MIN_JP_ROWS = 10
    fun jpCount(rows: List<Row>): Int =
        rows.count { it.countryCode == "JP" }
    /** Accept a remote list only if it is really VPN Gate
     *  data: enough JP rows AND most of them carry a real
     *  OpenVPN profile (remote line). A stale/hijacked mirror
     *  serving hostnames without profiles is rejected and
     *  the next endpoint / snapshot wins. (Mirror freshness
     *  itself cannot be proven from the CSV — it carries no
     *  date — so shape validation is the honest check.) */
    fun isAcceptable(rows: List<Row>): Boolean {
        val jp = rows.filter { it.countryCode == "JP" }
        if (jp.size < MIN_JP_ROWS) return false
        val withProfile = jp.count {
            it.openVpnConfig.contains("remote ") }
        return withProfile * 2 >= jp.size
    }

    fun isListUrl(url: String): Boolean =
        url == HTTPS_URL || url == HTTP_URL

    data class Row(
        val hostName: String, val ip: String, val pingMs: Long?,
        val speedBps: Long, val countryCode: String,
        val openVpnConfig: String,
        val snapshotDate: String = "",
        // VPN Gate's own reported numbers (Tunnelix-style
        // sorting); never shown as this phone's ping.
        val score: Long = 0, val sessions: Long = 0,
        val users: Long = 0,
    )

    enum class Sort(val label: String) {
        SPEED("Speed"), PING("Ping"), SCORE("Score"),
        USERS("Users"), SESSIONS("Sessions")
    }

    /**
     * CSV text + source label ("online:<host>" or
     * "snapshot-2026-12-21"). Never empty: the snapshot is the
     * last resort. Blocking, IO.
     */
    // Shared in-flight fetch: concurrent callers (double
    // tap / re-entry racing the first load) JOIN the same
    // sweep and get its real result, instead of the second
    // caller being handed the stale snapshot while the
    // fresh list was already on its way.
    private val fetchLock = Any()
    @Volatile private var inFlight:
        java.util.concurrent.CompletableFuture<
            Pair<String, String>>? = null

    fun fetchCsv(): Pair<String, String> {
        val (future, owner) = synchronized(fetchLock) {
            val existing = inFlight
            if (existing != null && !existing.isDone)
                existing to false
            else {
                val f = java.util.concurrent
                    .CompletableFuture<Pair<String, String>>()
                inFlight = f
                f to true
            }
        }
        if (!owner) {
            return try {
                future.get(60,
                    java.util.concurrent.TimeUnit.SECONDS)
            } catch (e: Exception) {
                snapshotCsv() to "snapshot-$SNAPSHOT_DATE"
            }
        }
        try {
            val result = fetchCsvOnline()
            future.complete(result)
            return result
        } catch (e: Exception) {
            val fallback = snapshotCsv() to
                "snapshot-$SNAPSHOT_DATE"
            future.complete(fallback)
            return fallback
        } finally {
            synchronized(fetchLock) {
                if (inFlight === future) inFlight = null
            }
        }
    }

    private fun fetchCsvOnline(): Pair<String, String> {
        run {
            for ((url, budget) in ENDPOINTS) {
                val csv = try {
                    val r = ResilientFetch.fetchOnline(
                        url, timeoutMs = minOf(6000L, budget).toInt(),
                        allowCleartextIpFallback = url == HTTP_URL,
                        budgetMs = budget,
                        maxBytes = 5 * 1024 * 1024)
                    if (r.ok) r.text() else null
                } catch (e: Exception) { null }
                // Validate before accepting: a block page or
                // broken mirror must not replace the snapshot
                // with garbage, and acceptance is by JP count
                // (the list is Japan-only).
                if (csv != null && isAcceptable(parseCsv(csv))) {
                    val host = try {
                        java.net.URL(url).host
                    } catch (e: Exception) { url }
                    return csv to "online:$host"
                }
            }
            return snapshotCsv() to "snapshot-$SNAPSHOT_DATE"
        }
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
        val iSessions = idx("NumVpnSessions")
        val iUsers = idx("TotalUsers")
        if (iHost < 0 || iIp < 0 || iCfg < 0) return emptyList()
        // Scan wide, cap after filtering: take(1000) before
        // the JP filter lost every JP row when the first
        // 1000 rows were other countries.
        val parsed = lines.drop(1).take(5000).mapNotNull { line ->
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
            // Blank ping/speed = unknown, not a corrupt row:
            // snapshotCsv writes "" for unknown ping, and the
            // old check dropped those snapshot servers on the
            // round-trip. Non-blank garbage still drops.
            val pingText = f.getOrNull(iPing)?.trim().orEmpty()
            val pingRaw = pingText.toLongOrNull()
            if (iPing >= 0 && pingText.isNotEmpty() &&
                (pingRaw == null || pingRaw < 0))
                return@mapNotNull null
            // Ping 0 is unknown, not instant.
            val ping = pingRaw?.takeIf { it in 1..10_000L }
            val speedText = f.getOrNull(iSpeed)?.trim().orEmpty()
            val speedRaw = speedText.toLongOrNull()
            if (iSpeed >= 0 && speedText.isNotEmpty() &&
                (speedRaw == null || speedRaw < 0))
                return@mapNotNull null
            val speed = speedRaw?.takeIf {
                it in 0..10_000_000_000L }
            val score = f.getOrNull(iScore)?.trim()?.toLongOrNull()
            if (iScore >= 0 &&
                (score == null || score !in 0..100_000_000L))
                return@mapNotNull null
            if (f[iCfg].length > 200_000)
                return@mapNotNull null
            val cfg = try {
                String(Base64.getDecoder().decode(f[iCfg].trim()),
                    Charsets.UTF_8)
            } catch (e: Exception) { "" }
            // Decoded profile byte cap (b64 cap alone
            // allowed ~150KB profiles per row).
            if (cfg.length > 65_536) return@mapNotNull null
            Row(
                hostName = f[iHost].trim(), ip = f[iIp].trim(),
                pingMs = ping,
                speedBps = speed ?: 0,
                countryCode = cc,
                openVpnConfig = cfg,
                snapshotDate = snapshotDate,
                score = score ?: 0,
                // Sane caps like score: a hijacked mirror
                // could otherwise pin a fake server first in
                // Users/Sessions sort with Long.MAX_VALUE.
                sessions = f.getOrNull(iSessions)?.trim()
                    ?.toLongOrNull()
                    ?.coerceIn(0L, 100_000_000L) ?: 0,
                users = f.getOrNull(iUsers)?.trim()
                    ?.toLongOrNull()
                    ?.coerceIn(0L, 100_000_000L) ?: 0
            )
        }.filter {
            // Hostname comes from a remote CSV and is
            // interpolated into a DDNS host: plain label
            // only. IP must be PUBLIC: a mirror/MITM row
            // pointing OpenVPN at 127.0.0.1 / LAN is dropped.
            Regex("^[A-Za-z0-9][A-Za-z0-9-]{0,62}$")
                .matches(it.hostName) &&
                ResilientFetch.isPublicIpv4(it.ip)
        }.distinctBy { it.hostName.lowercase() }
        // Cap after filtering, JP rows first-class: keep
        // up to 1000 JP + 1000 others, original order.
        var jpKept = 0; var otherKept = 0
        return parsed.filter {
            if (it.countryCode == "JP") ++jpKept <= 1000
            else ++otherKept <= 1000
        }
    }

    /** Minimal CSV split honoring double quotes, including
     *  the "" escape inside a quoted field (the old toggle
     *  silently ate the quote characters). */
    internal fun splitCsv(line: String): List<String> {
        val out = mutableListOf<String>(); val sb = StringBuilder()
        var inQ = false
        var i = 0
        while (i < line.length) {
            val ch = line[i]
            when {
                ch == '"' && inQ && i + 1 < line.length &&
                    line[i + 1] == '"' -> {
                    sb.append('"'); i++
                }
                ch == '"' -> inQ = !inQ
                ch == ',' && !inQ -> {
                    out += sb.toString(); sb.clear()
                }
                else -> sb.append(ch)
            }
            i++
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
                   limit: Int = 50,
                   sort: Sort = Sort.PING): List<ServerConfig> {
        // Japan only (Saeid 2026-12-22: other countries
        // are not good).
        val jpRows = rows.filter { it.countryCode == "JP" &&
            ResilientFetch.isPublicIpv4(it.ip) }
        // Secondary key is always ping: snapshot rows carry
        // score/users/sessions = 0 (not in the bundled asset),
        // so sorting by those used to be a no-op in arbitrary
        // asset order. All-zero now falls back to ping order,
        // and real values still win first.
        val byPing = compareBy<Row> { it.pingMs ?: Long.MAX_VALUE }
        val sorted = when (sort) {
            Sort.SPEED -> jpRows.sortedWith(
                compareByDescending<Row> { it.speedBps }.then(byPing))
            Sort.PING -> jpRows.sortedWith(byPing)
            Sort.SCORE -> jpRows.sortedWith(
                compareByDescending<Row> { it.score }.then(byPing))
            Sort.USERS -> jpRows.sortedWith(
                compareByDescending<Row> { it.users }.then(byPing))
            Sort.SESSIONS -> jpRows.sortedWith(
                compareByDescending<Row> { it.sessions }.then(byPing))
        }
        // Zero/unknown gate numbers are omitted, never shown
        // as a real "0" (snapshot score/users/sessions).
        fun snap(r: Row): Map<String, String> {
            val m = mutableMapOf<String, String>()
            if (r.snapshotDate.isNotBlank())
                m["snapshot"] = r.snapshotDate
            val mbps = r.speedBps / 1_000_000
            if (mbps > 0) m["gate_speed"] = mbps.toString()
            r.pingMs?.let { m["gate_ping"] = it.toString() }
            if (r.score > 0) m["gate_score"] = r.score.toString()
            if (r.users > 0) m["gate_users"] = r.users.toString()
            if (r.sessions > 0)
                m["gate_sessions"] = r.sessions.toString()
            return m
        }
        return when (tab) {
            "SSTP" -> sorted.take(limit).map { r ->
                ServerConfig(
                    id = "vpngate-sstp-tcp-${r.hostName}.opengw.net-443",
                    name = r.hostName, protocol = Protocol.SSTP,
                    host = "${r.hostName}.opengw.net", port = 443,
                    group = "VPN Gate", city = r.hostName,
                    countryCode = r.countryCode,
                    params = mapOf("username" to "vpn",
                        "password" to "vpn") + snap(r),
                    pingMs = null, speedMbps = null,
                    testLevel = TestLevel.NONE)
            }
            "L2TP" -> sorted.take(limit).map { r ->
                ServerConfig(
                    id = "vpngate-l2tp-udp-${r.hostName}.opengw.net-1701",
                    name = r.hostName, protocol = Protocol.L2TP,
                    host = "${r.hostName}.opengw.net", port = 1701,
                    group = "VPN Gate", city = r.hostName,
                    countryCode = r.countryCode,
                    params = mapOf("username" to "vpn",
                        "password" to "vpn", "psk" to "vpn") + snap(r),
                    pingMs = null, speedMbps = null,
                    testLevel = TestLevel.NONE)
            }
            // Saeid 2026-12-23: VPN Gate OpenVPN is ONE
            // section (UDP+TCP together), never two.
            "OpenVPN", "OpenVPN UDP", "OpenVPN TCP" -> {
                val wantTcp: Boolean? = when (tab) {
                    "OpenVPN TCP" -> true
                    "OpenVPN UDP" -> false
                    else -> null
                }
                sorted.mapNotNull { r ->
                    val parsed = ConfigParser.parseOvpn(
                        r.openVpnConfig, "VPN Gate", r.hostName)
                        ?: return@mapNotNull null
                    // Bind remote to the row: a compromised
                    // mirror / cleartext MITM could point a
                    // "JP" profile at an arbitrary attacker
                    // IP while the card shows the JP host.
                    val remoteOk = parsed.host == r.ip ||
                        parsed.host.equals(
                            "${r.hostName}.opengw.net", true) ||
                        parsed.host.equals(r.hostName, true)
                    if (!remoteOk) return@mapNotNull null
                    val isTcp = parsed.params["transport"] == "tcp"
                    if (wantTcp != null && isTcp != wantTcp)
                        return@mapNotNull null
                    parsed.copy(
                        id = "vpngate-openvpn-" +
                            "${if (isTcp) "tcp" else "udp"}-" +
                            "${parsed.host}-${parsed.port}",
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
        if (gzipBytes.isEmpty()) return
        // Valid gzip wrapping garbage must not replace a
        // working snapshot: validate structure (enough
        // public JP rows) before swapping, capped gunzip.
        val rows = try {
            val text = ResilientFetch.readCapped(
                GZIPInputStream(gzipBytes.inputStream()),
                5 * 1024 * 1024).toString(Charsets.UTF_8)
            parseSnapshotText(text)
        } catch (e: Exception) { emptyList() }
        if (jpCount(rows) >= MIN_JP_ROWS) {
            synchronized(this) {
                assetGzip = gzipBytes
                snapshotCache = rows
            }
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
            val text = try {
                ResilientFetch.readCapped(
                    GZIPInputStream(gz.inputStream()),
                    5 * 1024 * 1024).toString(Charsets.UTF_8)
            } catch (e: Exception) { return emptyList() }
            val rows = parseSnapshotText(text)
            snapshotCache = rows
            return rows
        }
    }

    internal fun parseSnapshotText(text: String): List<Row> {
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
                        // Validate snapshot rows like remote
                        // ones: a corrupt asset line must not
                        // become a config with a junk host.
                        if (p.size >= 8 &&
                            Regex("^[A-Za-z0-9][A-Za-z0-9-]{0,62}$")
                                .matches(p[0]) &&
                            ResilientFetch.isPublicIpv4(p[1]) &&
                            p[4].length == 2 &&
                            p[4].all { it in 'A'..'Z' } &&
                            // proto is interpolated into the
                            // .ovpn text: whitelist it.
                            p[5] in setOf("udp", "tcp",
                                "udp4", "tcp4", "udp6", "tcp6") &&
                            (p[6].toIntOrNull() ?: 0) in 1..65535) {
                            rows += Row(
                                hostName = p[0], ip = p[1],
                                pingMs = p[2].toLongOrNull()
                                    ?.takeIf { it in 1..10_000L },
                                speedBps = p[3].toLongOrNull()
                                    ?.takeIf {
                                        it in 0..10_000_000_000L }
                                    ?: 0,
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
            return rows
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
