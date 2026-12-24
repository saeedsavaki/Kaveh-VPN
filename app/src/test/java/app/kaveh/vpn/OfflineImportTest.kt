package app.kaveh.vpn

import app.kaveh.vpn.core.*
import org.junit.Assert.*
import org.junit.BeforeClass
import org.junit.Test
import java.util.Base64

/**
 * Saeid 2026-12-21: provider account import + VPN Gate must work
 * with no other VPN from a filtered network. Bundled catalog
 * (official lists snapshotted 2026-12-21) builds the same configs
 * the online zips/pages used to, with zero network.
 */
class OfflineImportTest {
    companion object {
        @BeforeClass @JvmStatic fun loadAssets() {
            // Catalog/snapshot live only as APK assets now.
            fun read(name: String): ByteArray {
                for (base in listOf("app/src/main/assets/",
                        "src/main/assets/")) {
                    val f = java.io.File(base + name)
                    if (f.exists()) return f.readBytes()
                }
                error("asset not found: $name")
            }
            ProviderCatalog.initFromAsset(
                read(ProviderCatalog.ASSET_NAME))
            VpnGate.initFromAsset(read(VpnGate.ASSET_NAME))
        }
    }

    @Test fun bundledCatalogCounts() {
        val counts = ProviderCatalog.bundledCounts()
        assertEquals(83, counts["privatevpn"])
        assertEquals(166, counts["pia"])
        assertEquals(3619, counts["ipvanish"])
        assertEquals(52, counts["torguard"])
        assertEquals(7671, counts["nordvpn"])
    }

    @Test fun privateVpnBundledOffline() {
        val all = ProviderImport.bundledConfigs(
            "privatevpn", "PrivateVPN", "user1", "pass1")
        // 83 hosts x (OpenVPN udp+tcp, SOCKS, HTTP) + L2TP
        // extra + 34 official OpenConnect hosts.
        assertEquals(83 * 5 + 34, all.size)
        assertEquals(83, all.count { it.protocol == Protocol.SOCKS })
        assertEquals(83, all.count { it.protocol == Protocol.HTTP })
        assertEquals(34, all.count {
            it.protocol == Protocol.OPENCONNECT })
        assertEquals(83, all.count { it.protocol == Protocol.L2TP })
        assertTrue(all.filter { it.protocol == Protocol.L2TP }
            .all { it.params["psk"] == "privatvpn" &&
                it.port == 1701 })
        assertTrue(all.all {
            it.params["username"] == "user1" &&
                it.params["password"] == "pass1" })
        val dubai = all.first { it.host == "ae-dub.pvdata.host" }
        assertEquals("Dubai", dubai.city)
        assertEquals("AE", dubai.countryCode)
        val manchester = all.first {
            it.host == "uk-man.pvdata.host" }
        assertEquals("Manchester", manchester.city)
        // Protocol checkbox still works on bundled configs.
        val l2tpOnly = ProviderProtocolSelection.filter(all,
            setOf(ProviderProtocolChoice.L2TP))
        assertEquals(83, l2tpOnly.size)
    }

    @Test fun piaBundledUdpAndTcp() {
        val all = ProviderImport.bundledConfigs(
            "pia", "PIA", "u", "p")
        assertEquals(332, all.size)
        val udp = all.filter {
            it.params["transport"] == "udp" }
        val tcp = all.filter {
            it.params["transport"] == "tcp" }
        assertEquals(166, udp.size)
        assertEquals(166, tcp.size)
        assertTrue(udp.all { it.port == 1198 &&
            it.host.endsWith(".privacy.network") })
        assertTrue(tcp.all { it.port == 502 })
        assertTrue(all.all { it.raw.contains("<ca>") &&
            !it.raw.contains("{host}") })
        val tcpOnly = ProviderProtocolSelection.filter(all,
            setOf(ProviderProtocolChoice.OPENVPN_TCP))
        assertEquals(166, tcpOnly.size)
    }

    @Test fun ipVanishBundledWithInlinedCa() {
        val all = ProviderImport.bundledConfigs(
            "ipvanish", "IPVanish", "u", "p")
        // 3619 official hosts x 4 official OpenVPN combos
        // (UDP/TCP 443+1194, completed 2026-12-23).
        assertEquals(3619 * 4, all.size)
        assertTrue(all.all { it.protocol == Protocol.OPENVPN &&
            it.host.endsWith(".ipvanish.com") })
        assertEquals(
            setOf("udp" to 443, "tcp" to 443,
                "udp" to 1194, "tcp" to 1194),
            all.map { it.params["transport"] to it.port }
                .toSet())
        // CA inlined (official zip referenced an external file
        // that never exists on the phone).
        assertTrue(all.all { it.raw.contains("<ca>") &&
            it.raw.contains("verify-x509-name ${it.host} name") &&
            !it.raw.contains("ca ca.ipvanish.com.crt") })
        val buffalo = all.firstOrNull {
            it.host == "buf-a36.ipvanish.com" }
        assertNotNull(buffalo)
        assertEquals("Buffalo", buffalo!!.city)
        assertEquals("US", buffalo.countryCode)
    }

    @Test fun torGuardBundledAllProtocols() {
        val all = ProviderImport.bundledConfigs(
            "torguard", "TorGuard", "u", "p")
        // 52 udp + 52 tcp + 52 x (OpenConnect, L2TP, SSTP)
        assertEquals(52 * 2 + 52 * 3, all.size)
        assertEquals(52, all.count {
            it.protocol == Protocol.OPENCONNECT })
        assertEquals(52, all.count { it.protocol == Protocol.SSTP })
        assertTrue(all.filter { it.protocol == Protocol.L2TP }
            .all { it.params["psk"] == "torguard" })
        val ovpn = all.filter { it.protocol == Protocol.OPENVPN }
        assertTrue(ovpn.all { it.port == 1195 &&
            it.raw.contains("<tls-auth>") &&
            it.raw.contains("<ca>") &&
            !it.raw.contains("ca ca.crt") &&
            !it.raw.contains("update-resolv-conf") })
        val sstpOnly = ProviderProtocolSelection.filter(all,
            setOf(ProviderProtocolChoice.SSTP))
        assertEquals(52, sstpOnly.size)
    }

    @Test fun nordBundledEntriesAndSpotCheck() {
        val entries = ProviderCatalog.bundledOvpnEntries("nordvpn")
        assertEquals(7671 * 2, entries.size)
        val configs = ProviderImport.bundledConfigs(
            "nordvpn", "NordVPN", "u", "p")
        // Catalog still holds 7671 udp + 7671 tcp, but import
        // caps Nord at 15 per country per transport (storage:
        // 15k configs was tens of MB) + 12 fixed SOCKS5.
        assertTrue("capped import, was ${configs.size}",
            configs.size in 1000..2500)
        val perGroup = configs.filter {
            it.protocol == Protocol.OPENVPN }.groupBy {
            it.countryCode to it.params["transport"] }
        assertTrue(perGroup.values.all { it.size <= 15 })
        val ovpn = configs.filter {
            it.protocol == Protocol.OPENVPN }
        assertTrue(ovpn.all { it.port == 1231 &&
            it.raw.contains("remote ${it.host} 1231") &&
            it.raw.contains("verify-x509-name CN=") &&
            it.raw.contains("<tls-auth>") })
        // ca-us100 double-server label: city is the label, not an
        // IP octet; country from the label prefix.
        // ca-us100 may be sampled out by the cap; when present
        // its country must be CA. Many countries must survive.
        ovpn.firstOrNull { it.city == "ca-us100" }?.let {
            assertEquals("CA", it.countryCode) }
        assertTrue(ovpn.map { it.countryCode }.distinct().size > 40)
        // 11 official Nord SOCKS5 hosts (san-francisco
        // dropped from Nord's list, rechecked 2026-12-23).
        assertEquals(11, configs.count {
            it.protocol == Protocol.SOCKS && it.port == 1080 })
    }

    @Test fun surfsharkWindscribeStayManual() {
        // No public static list: bundled import is honestly
        // empty, manual host (already offline) still works.
        assertTrue(ProviderImport.bundledConfigs(
            "surfshark", "Surfshark", "u", "p").isEmpty())
        assertTrue(ProviderImport.bundledConfigs(
            "windscribe", "Windscribe", "u", "p").isEmpty())
        assertTrue(ProviderImport.surfsharkManual(
            "at-vie.prod.surfshark.com", "u", "p").isNotEmpty())
        assertEquals(16, ProviderImport.windscribeManual(
            "fra-123.windscribe.com", "u", "p").size)
    }

    @Test fun bundledResponseForKnownUrlsOnly() {
        val piaZip = ProviderImport.bundledResponseFor(
            "https://www.privateinternetaccess.com/openvpn/openvpn.zip")
        assertNotNull(piaZip)
        assertEquals(166,
            ProviderImport.ovpnEntriesFromZip(piaZip!!).size)
        val tgTcp = ProviderImport.bundledResponseFor(
            "https://torguard.net/downloads/OpenVPN-TCP-Linux.zip")
        assertEquals(52,
            ProviderImport.ovpnEntriesFromZip(tgTcp!!).size)
        val pvHtml = ProviderImport.bundledResponseFor(
            ProviderImport.PRIVATEVPN_LIST_URL)
        assertEquals(83, ProviderImport.privateVpnFromHtml(
            pvHtml!!.toString(Charsets.UTF_8), "u", "p")
            .map { it.host }.distinct().size)
        assertNull(ProviderImport.bundledResponseFor(
            "https://example.com/list.zip"))
    }

    @Test fun resilientFetchServesBundledWithoutNetwork() {
        val r = ResilientFetch.fetch(
            "https://configs.ipvanish.com/configs/configs.zip")
        assertTrue(r.ok)
        assertTrue(r.detail.startsWith("bundled-catalog-"))
        assertEquals(3619,
            ProviderImport.ovpnEntriesFromZip(r.bytes!!).size)
    }

    @Test fun cityNameAmbiguousCodes() {
        assertEquals("Dubai", ProviderImport.cityName("ae", "dub"))
        assertEquals("Dublin", ProviderImport.cityName("ie", "dub"))
        assertEquals("Manchester",
            ProviderImport.cityName("uk", "man"))
        assertEquals("Manila",
            ProviderImport.cityName("ph", "man"))
        assertEquals("Vienna",
            ProviderImport.cityName("at", "wie"))
    }
}

class VpnGateOfflineTest {
    companion object {
        @BeforeClass @JvmStatic fun loadAssets() =
            OfflineImportTest.loadAssets()
    }

    @Test fun tabOrderPreserved() {
        assertEquals(
            listOf("SSTP", "L2TP", "OpenVPN"),
            VpnGate.ORDER)
    }

    @Test fun snapshotRowsAndTabs() {
        val rows = VpnGate.snapshotRows()
        assertEquals(100, rows.size)
        assertTrue(rows.all {
            it.snapshotDate == VpnGate.SNAPSHOT_DATE })
        val sstp = VpnGate.configsFor(rows, "SSTP")
        val l2tp = VpnGate.configsFor(rows, "L2TP")
        val udp = VpnGate.configsFor(rows, "OpenVPN UDP")
        val tcp = VpnGate.configsFor(rows, "OpenVPN TCP")
        assertEquals(50, sstp.size)
        assertEquals(50, l2tp.size)
        assertEquals(9, udp.size)  // Japan only (Saeid)
        assertEquals(42, tcp.size)  // Japan only (Saeid)
        assertTrue(sstp.all { it.protocol == Protocol.SSTP &&
            it.port == 443 &&
            it.host.endsWith(".opengw.net") &&
            it.params["username"] == "vpn" &&
            it.params["snapshot"] == VpnGate.SNAPSHOT_DATE })
        assertTrue(l2tp.all { it.protocol == Protocol.L2TP &&
            it.port == 1701 && it.params["psk"] == "vpn" })
        assertTrue(udp.all {
            it.params["transport"] == "udp" &&
            it.raw.contains("<ca>") &&
            it.raw.contains("<cert>") &&
            it.raw.contains("<key>") })
        assertTrue(tcp.all { it.params["transport"] == "tcp" })
    }

    @Test fun snapshotCsvRoundTrip() {
        val rows = VpnGate.parseCsv(VpnGate.snapshotCsv())
        assertEquals(100, rows.size)
        assertTrue(rows.all {
            it.snapshotDate == VpnGate.SNAPSHOT_DATE })
        assertEquals(9, VpnGate.configsFor(rows, "OpenVPN UDP")
            .size)  // Japan only (Saeid)
    }

    @Test fun parseRealShapeCsvWithQuotedCommas() {
        val cfg = Base64.getEncoder().encodeToString(
            ("client\ndev tun\nproto udp\n" +
                "remote 1.2.3.4 1194\n").toByteArray())
        val csv = "*vpn_servers\n" +
            "#HostName,IP,Score,Ping,Speed,CountryLong," +
            "CountryShort,NumVpnSessions,Uptime,TotalUsers," +
            "TotalTraffic,LogType,Operator,Message," +
            "OpenVPN_ConfigData_Base64\n" +
            "public-vpn-1,1.2.3.4,100,10,1000000,Japan,JP,1,1,1," +
            "1,2weeks,\"Op, Inc\",\"hello, world\",$cfg\n" +
            "*\n"
        val rows = VpnGate.parseCsv(csv)
        assertEquals(1, rows.size)
        assertEquals("public-vpn-1", rows[0].hostName)
        assertEquals("JP", rows[0].countryCode)
        assertEquals("", rows[0].snapshotDate)
        val udp = VpnGate.configsFor(rows, "OpenVPN UDP")
        assertEquals(1, udp.size)
        assertFalse(udp[0].params.containsKey("snapshot"))
    }

    @Test fun endpointsHttpsMirrorsFirstHttpLast() {
        // HTTPS mirrors, then official HTTPS, official HTTP last
        // (cleartext never preferred over an HTTPS source).
        val urls = VpnGate.ENDPOINTS.map { it.first }
        assertTrue(urls.first().contains("cdn.jsdelivr.net"))
        assertEquals(VpnGate.HTTP_URL, urls.last())
        assertTrue(urls.indexOf(VpnGate.HTTPS_URL) <
            urls.indexOf(VpnGate.HTTP_URL))
        assertTrue(urls.dropLast(1).all { it.startsWith("https://") })
        assertTrue(VpnGate.isListUrl(VpnGate.HTTPS_URL))
        assertTrue(VpnGate.isListUrl(VpnGate.HTTP_URL))
        assertFalse(VpnGate.isListUrl("https://example.com/"))
    }
}
