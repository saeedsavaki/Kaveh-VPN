package app.kaveh.vpn

import app.kaveh.vpn.core.*
import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.util.Base64
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/** Regression tests for the 2026-12-21 audit fixes. */
class AuditFixTest {

    @Test fun vpnGateCsvPingSpeedNotStoredAsTested() {
        val cfg = Base64.getEncoder().encodeToString(
            "client\ndev tun\nproto udp\nremote 1.2.3.4 1194\n"
                .toByteArray())
        val csv = "#HostName,IP,Score,Ping,Speed,CountryLong," +
            "CountryShort,OpenVPN_ConfigData_Base64\n" +
            "public-vpn-1,1.2.3.4,100,20,50000000,Japan,JP,$cfg\n" +
            "public-vpn-2,5.6.7.8,90,10,80000000,Korea,KR,$cfg\n"
        val rows = VpnGate.parseCsv(csv)
        assertEquals(2, rows.size)
        for (tab in VpnGate.ORDER) {
            val configs = VpnGate.configsFor(rows, tab)
            if (tab != "OpenVPN TCP")
                assertTrue(configs.isNotEmpty())
            assertTrue(configs.all {
                it.pingMs == null && it.speedMbps == null &&
                    it.testLevel == TestLevel.NONE })
        }
        // CSV ping still orders the list (best first).
        assertEquals("public-vpn-2.opengw.net",
            VpnGate.configsFor(rows, "SSTP")[0].host)
    }

    @Test fun vpnGateRejectsBadCountryAndNumericFields() {
        val cfg = Base64.getEncoder().encodeToString(
            "client\nremote 1.2.3.4 1194\n".toByteArray())
        fun row(host: String, score: String, ping: String,
                speed: String, cc: String) =
            "$host,1.2.3.4,$score,$ping,$speed,X,$cc,$cfg"
        val csv = "#HostName,IP,Score,Ping,Speed,CountryLong," +
            "CountryShort,OpenVPN_ConfigData_Base64\n" + listOf(
                row("good-1", "100", "20", "1000000", "DE"),
                row("no-cc", "100", "20", "1000000", ""),
                row("bad-cc", "100", "20", "1000000", "D1"),
                row("bad-ping", "100", "fast", "1000000", "DE"),
                row("huge-ping", "100", "999999", "1000000", "DE"),
                row("neg-score", "-5", "20", "1000000", "DE"),
                row("bad-speed", "100", "20", "lots", "DE"),
            ).joinToString("\n")
        val rows = VpnGate.parseCsv(csv)
        // Huge ping is the CSV "unknown" sentinel: row kept,
        // ping unknown (null), never trusted as a number.
        assertEquals(listOf("good-1", "huge-ping"),
            rows.map { it.hostName })
        assertNull(rows[1].pingMs)
    }

    @Test fun dohRejectsPrivateLoopbackLinkLocal() {
        val json = """{"Answer":[
            {"data":"1.2.3.4"},{"data":"10.0.0.5"},
            {"data":"127.0.0.1"},{"data":"169.254.1.1"},
            {"data":"172.16.0.9"},{"data":"172.32.0.9"},
            {"data":"192.168.1.1"},{"data":"100.64.0.1"},
            {"data":"0.0.0.0"},{"data":"224.0.0.1"},
            {"data":"8.8.8.8"}]}"""
        assertEquals(listOf("1.2.3.4", "172.32.0.9", "8.8.8.8"),
            ResilientFetch.parseDohAnswers(json))
        assertFalse(ResilientFetch.isPublicIpv4("192.168.0.1"))
        assertTrue(ResilientFetch.isPublicIpv4("9.9.9.9"))
    }

    @Test fun headerValuesSanitizedAgainstCrlfInjection() {
        assertEquals("abcInjected: x",
            ResilientFetch.sanitizeHeaderValue(
                "abc\r\nInjected: x"))
        val clean = ResilientFetch.sanitizeHeaders(mapOf(
            "Authorization" to "Basic abc\r\nX-Evil: 1",
            "Bad\r\nName" to "v"))
        assertTrue(clean.values.none {
            it.contains('\r') || it.contains('\n') })
        assertTrue(clean.keys.none {
            it.contains('\r') || it.contains('\n') ||
                it.contains(':') })
    }

    private fun zipOf(vararg entries: Pair<String, String>):
            ByteArray {
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use { zip ->
            for ((name, text) in entries) {
                zip.putNextEntry(ZipEntry(name))
                zip.write(text.toByteArray(Charsets.UTF_8))
                zip.closeEntry()
            }
        }
        return out.toByteArray()
    }

    @Test fun zipEntryAndTotalCaps() {
        val zip = zipOf(
            "small.ovpn" to "client\nremote a 1194\n",
            "big.ovpn" to "x".repeat(5000),
            "small2.ovpn" to "client\nremote b 1194\n")
        // Per-entry cap: big entry skipped, small ones kept.
        val capped = ProviderImport.ovpnEntriesFromZip(
            zip, maxEntryBytes = 1000, maxTotalBytes = 100_000)
        assertEquals(listOf("small.ovpn", "small2.ovpn"),
            capped.map { it.first })
        // Total cap: extraction stops once the budget is spent.
        val totalCapped = ProviderImport.ovpnEntriesFromZip(
            zip, maxEntryBytes = 100_000, maxTotalBytes = 30)
        assertEquals(listOf("small.ovpn"),
            totalCapped.map { it.first })
        // Defaults are the audited 32 MB / 128 MB.
        assertEquals(32 * 1024 * 1024,
            ProviderImport.MAX_ZIP_ENTRY_BYTES)
        assertEquals(128 * 1024 * 1024,
            ProviderImport.MAX_ZIP_TOTAL_BYTES)
    }

    @Test fun removingActiveSkipsRefusedAndExpiredSpares() {
        val now = 1_000_000L
        val active = ProviderAccount("a", "pia", "a", "a", "p")
        val refused = ProviderAccount("b", "pia", "b", "b", "p",
            health = "refused")
        val expired = ProviderAccount("c", "pia", "c", "c", "p",
            expiryMs = now - 1)
        val good = ProviderAccount("d", "pia", "d", "d", "p",
            expiryMs = now + 86_400_000L)
        val accounts = listOf(active, refused, expired, good)
        val (_, nextActive) = ProviderAccounts.remove(
            accounts, mapOf("pia" to "a"), "a", nowMs = now)
        assertEquals("d", nextActive["pia"])
        // No usable spare: no active account, not a dead one.
        val (_, noneActive) = ProviderAccounts.remove(
            listOf(active, refused, expired),
            mapOf("pia" to "a"), "a", nowMs = now)
        assertFalse(noneActive.containsKey("pia"))
    }

    @Test fun jsonEscapeControlChars() {
        assertEquals("a\\tb\\nc\\u0001d\\\"e\\\\f\\f",
            ProviderExpiry.jsonEscape("a\tb\nc\u0001d\"e\\f\u000c"))
    }

    @Test fun nordPlanComesFromLatestExpiryService() {
        val json = """[
            {"expires_at":"2025-01-01 00:00:00",
             "service":{"name":"NordVPN Basic"}},
            {"expires_at":"2028-01-01 00:00:00",
             "service":{"name":"NordVPN Plus"}},
            {"expires_at":"2026-01-01 00:00:00",
             "service":{"name":"NordPass"}}]"""
        val info = ProviderExpiry.parseNordServices(json)
        assertEquals(ProviderExpiry.parseDateMs(
            "2028-01-01 00:00:00"), info.expiryMs)
        assertEquals("NordVPN Plus", info.plan)
    }

    @Test fun privateVpnGeneratedListHasNoSocksHttpDupes() {
        val base = ProviderImport.privateVpnFromHtml(
            "de-ber.pvdata.host", "u", "p")
        val all = ProviderImport.withExtras(base,
            ProviderImport.extraProtocolConfigs(
                "privatevpn", base, "u", "p"), "err").first
        assertEquals(1, all.count {
            it.protocol == Protocol.SOCKS && it.port == 1080 })
        assertEquals(1, all.count {
            it.protocol == Protocol.HTTP && it.port == 8080 })
        assertEquals(1, all.count {
            it.protocol == Protocol.L2TP })
        // OpenVPN UDP+TCP on the same host both survive.
        assertEquals(2, all.count {
            it.protocol == Protocol.OPENVPN })
    }

    @Test fun bundledCatalogAbsenceIsNullNotEmptySuccess() {
        // Unknown provider: no bundled entries -> null, so the
        // caller can fall back online.
        assertNull(ProviderCatalog.bundledZipBytes("nosuchprovider"))
        assertNull(ProviderImport.bundledResponseFor(
            "https://example.com/list.zip"))
    }

    @Test fun appLogSanitizesBasicSpacedPasswordUsername() {
        val basic = AppLog.sanitize(
            "auth failed Authorization: Basic dXNlcjpwYXNz end")
        assertFalse(basic.contains("dXNlcjpwYXNz"))
        val spaced = AppLog.sanitize(
            "login password=my secret phrase here")
        assertFalse(spaced.contains("my secret"))
        assertFalse(spaced.contains("phrase"))
        val quoted = AppLog.sanitize(
            "password=\"two words\" host=x")
        assertFalse(quoted.contains("two words"))
        val user = AppLog.sanitize(
            "connect username=someone@example.com failed")
        assertFalse(user.contains("someone@example.com"))
        val user2 = AppLog.sanitize("user=alice host=x")
        assertFalse(user2.contains("alice"))
    }

    @Test fun analyzerTuicIsUnknown() {
        assertEquals("unknown", Analyzer.classifyConfigText(
            "tuic://uuid@host:443").protocol)
    }
}
