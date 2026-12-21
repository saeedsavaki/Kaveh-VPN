package app.kaveh.vpn.core

import java.util.Base64

/**
 * VPN Gate free servers. Real API: https://www.vpngate.net/api/iphone/
 * (CSV). Verified live 2026-12-20 from this environment: HTTPS gave
 * "Empty reply from server" (curl 52), HTTP returned 200 with 96 rows.
 * App tries HTTPS first, then HTTP (cleartext allowed only for
 * vpngate.net via network security config).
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
    val ORDER = listOf("SSTP", "L2TP", "OpenVPN UDP", "OpenVPN TCP")

    data class Row(
        val hostName: String, val ip: String, val pingMs: Long?,
        val speedBps: Long, val countryCode: String,
        val openVpnConfig: String,
    )

    fun parseCsv(csv: String): List<Row> {
        val lines = csv.lineSequence()
            .filter { !it.startsWith("*") && it.isNotBlank() }
            .map { if (it.startsWith("#HostName")) it.removePrefix("#") else it }
            .toList()
        if (lines.size < 2) return emptyList()
        val header = splitCsv(lines[0])
        fun idx(name: String) = header.indexOf(name)
        val iHost = idx("HostName"); val iIp = idx("IP")
        val iPing = idx("Ping"); val iSpeed = idx("Speed")
        val iCc = idx("CountryShort"); val iCfg = idx("OpenVPN_ConfigData_Base64")
        if (iHost < 0 || iIp < 0 || iCfg < 0) return emptyList()
        return lines.drop(1).mapNotNull { line ->
            val f = splitCsv(line)
            if (f.size <= maxOf(iHost, iIp, iCfg)) return@mapNotNull null
            val cfg = try {
                String(Base64.getDecoder().decode(f[iCfg].trim()),
                    Charsets.UTF_8)
            } catch (e: Exception) { "" }
            Row(
                hostName = f[iHost].trim(), ip = f[iIp].trim(),
                pingMs = f.getOrNull(iPing)?.trim()?.toLongOrNull(),
                speedBps = f.getOrNull(iSpeed)?.trim()?.toLongOrNull() ?: 0,
                countryCode = f.getOrNull(iCc)?.trim() ?: "",
                openVpnConfig = cfg
            )
        }.filter {
            // Hostname comes from a remote CSV and is interpolated
            // into a DDNS host: accept only a plain label.
            Regex("^[A-Za-z0-9][A-Za-z0-9-]{0,62}$")
                .matches(it.hostName) &&
                IpValidation.isValidIpv4(it.ip)
        }.distinctBy { it.hostName.lowercase() }
            .map { it.copy(
                pingMs = it.pingMs?.takeIf { p -> p >= 0 },
                speedBps = it.speedBps.coerceAtLeast(0),
                countryCode = it.countryCode.uppercase()
                    .takeIf { cc -> cc.length == 2 &&
                        cc.all { ch -> ch in 'A'..'Z' } } ?: "") }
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
     * Build configs for one protocol tab, best score first (ping asc).
     * SSTP/L2TP use the DDNS host; OpenVPN uses the real .ovpn from CSV,
     * split by its proto line into UDP/TCP tabs.
     */
    fun configsFor(rows: List<Row>, tab: String,
                   limit: Int = 50): List<ServerConfig> {
        val sorted = rows.sortedBy { it.pingMs ?: Long.MAX_VALUE }
        return when (tab) {
            "SSTP" -> sorted.take(limit).map { r ->
                ServerConfig(
                    id = "vpngate-sstp-${r.hostName}",
                    name = r.hostName, protocol = Protocol.SSTP,
                    host = "${r.hostName}.opengw.net", port = 443,
                    group = "VPN Gate SSTP", city = r.hostName,
                    countryCode = r.countryCode,
                    params = mapOf("username" to "vpn", "password" to "vpn"),
                    pingMs = r.pingMs,
                    speedMbps = if (r.speedBps > 0) r.speedBps / 1e6 else null,
                    testLevel = TestLevel.HANDSHAKE)
            }
            "L2TP" -> sorted.take(limit).map { r ->
                ServerConfig(
                    id = "vpngate-l2tp-${r.hostName}",
                    name = r.hostName, protocol = Protocol.L2TP,
                    host = "${r.hostName}.opengw.net", port = 1701,
                    group = "VPN Gate L2TP", city = r.hostName,
                    countryCode = r.countryCode,
                    params = mapOf("username" to "vpn", "password" to "vpn",
                        "psk" to "vpn"),
                    pingMs = r.pingMs,
                    speedMbps = if (r.speedBps > 0) r.speedBps / 1e6 else null,
                    testLevel = TestLevel.HANDSHAKE)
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
                            "username" to "vpn", "password" to "vpn"),
                        pingMs = r.pingMs,
                        speedMbps = if (r.speedBps > 0)
                            r.speedBps / 1e6 else null,
                        testLevel = TestLevel.HANDSHAKE)
                }.take(limit)
            }
            else -> emptyList()
        }
    }
}
