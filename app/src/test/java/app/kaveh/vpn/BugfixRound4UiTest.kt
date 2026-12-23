package app.kaveh.vpn

import app.kaveh.vpn.core.*
import org.junit.Assert.*
import org.junit.Test

/** Bugfix round 4 (2026-12-22): test-result merge, picker
 *  ticks, provider account switching/expiry, country codes,
 *  resilient fetch parsing, store validation, manual host
 *  parsing. Pure logic only; no build/device claims. */
class BugfixRound4UiTest {

    private fun cfg(id: String, protocol: Protocol = Protocol.SSTP,
                    ping: Long? = null,
                    params: Map<String, String> = emptyMap(),
                    group: String = "g") = ServerConfig(
        id = id, name = id, protocol = protocol,
        host = "$id.example.com", port = 443, group = group,
        pingMs = ping, params = params)

    // 1) Merge only test fields onto the current config.
    @Test fun testMergeKeepsCurrentFieldsAndInfraIsNotDead() {
        val current = cfg("a", ping = 90, params = mapOf(
            "username" to "new", "password" to "p2"))
        val ok = TestResultMerge.apply(current,
            HandshakeResult(true, 42, "ok"), nowMs = 1000)
        assertEquals(42L, ok.pingMs)
        assertEquals("new", ok.params["username"])
        // SSTP ping = TLS gate, no login: HANDSHAKE.
        assertEquals(TestLevel.HANDSHAKE, ok.testLevel)
        val infra = TestResultMerge.apply(current,
            HandshakeResult(false, null, "core", infraError = true))
        assertEquals(current, infra) // untouched, never dead
        val fail = TestResultMerge.apply(current,
            HandshakeResult(false, null, "timed out"), nowMs = 2000)
        assertNull(fail.pingMs)
        assertEquals("Timeout", fail.params["test_error"])
        assertEquals("new", fail.params["username"])
        val l2tp = TestResultMerge.apply(
            cfg("b", Protocol.L2TP),
            HandshakeResult(true, 10, "ok"))
        assertEquals(TestLevel.HANDSHAKE, l2tp.testLevel)
    }

    @Test fun freshPingOnlyWithinWindow() {
        val c = cfg("a", ping = 50,
            params = mapOf("last_tested_ms" to "100000"))
        assertTrue(TestResultMerge.isFresh(c, 100000 + 60_000))
        assertFalse(TestResultMerge.isFresh(
            c, 100000 + 31 * 60_000))
        assertFalse(TestResultMerge.isFresh(cfg("b", ping = 1), 0))
    }

    // 6) Picker ticks: only tested-successful.
    @Test fun pickerTicksOnlyTestedSuccessful() {
        val list = listOf(cfg("ok", ping = 50), cfg("new"),
            cfg("dead", params = mapOf("test_error" to "Timeout")),
            cfg("stale", ping = 10,
                params = mapOf("test_error" to "Failed")))
        assertEquals(setOf(list[0].key), initiallyChecked(list))
    }

    // 7) Account switch by provider_id, legacy group fallback.
    @Test fun switchByProviderIdNotGroupName() {
        val acc = ProviderAccount("id1", "pia", "b", "b@x", "p2")
        val mine = cfg("1", group = "Renamed", params = mapOf(
            "provider_id" to "pia", "username" to "a",
            "password" to "p1"))
        val other = cfg("2", group = "PIA", params = mapOf(
            "provider_id" to "nordvpn", "username" to "a",
            "password" to "p1"))
        val legacy = cfg("3", group = "PIA", params = mapOf(
            "username" to "a", "password" to "p1"))
        val (next, changed) = ProviderAccounts.applyToConfigs(
            listOf(mine, other, legacy), "PIA", acc)
        assertEquals(2, changed)
        assertEquals("b@x", next[0].params["username"])
        assertEquals("a", next[1].params["username"])
        assertEquals("b@x", next[2].params["username"])
        assertEquals("pia", next[2].params["provider_id"])
    }

    // 8) IPVanish: only 401 is refused.
    @Test fun ipVanishOnly401Refused() {
        assertTrue(ProviderExpiry.ipVanishRefused(401, "{}"))
        assertFalse(ProviderExpiry.ipVanishRefused(403,
            """{"code":"rate_limited"}"""))
        assertFalse(ProviderExpiry.ipVanishRefused(200,
            """{"code":"bad_login"}"""))
        assertFalse(ProviderExpiry.ipVanishRefused(500, "{}"))
    }

    @Test fun autoSwitchToHealthySpareOnly() {
        var (accounts, active) = ProviderAccounts.upsert(
            emptyList(), emptyMap(), "pia", "", "a", "p", 100)
        val r = ProviderAccounts.upsert(accounts, active,
            "pia", "", "b", "p", 200)
        accounts = r.first; active = r.second
        // Active healthy: no switch.
        assertNull(ProviderAccounts.autoSwitchIfActiveDead(
            accounts, active, "pia", 300).second)
        accounts = ProviderAccounts.markHealth(
            accounts, accounts[0].id, "refused")
        val (nextActive, spare) = ProviderAccounts
            .autoSwitchIfActiveDead(accounts, active, "pia", 300)
        assertEquals("b", spare?.username)
        assertEquals(spare?.id, nextActive["pia"])
    }

    // 18) Activate on import, token clearable, username trimmed.
    @Test fun upsertActivateTokenClearTrim() {
        var (accounts, active) = ProviderAccounts.upsert(
            emptyList(), emptyMap(), "nordvpn", "", " a ", "p",
            100, accessToken = "tok")
        assertEquals("a", accounts[0].username)
        assertEquals("tok", accounts[0].accessToken)
        val r = ProviderAccounts.upsert(accounts, active,
            "nordvpn", "", "b", "p", 200, activate = true)
        accounts = r.first; active = r.second
        assertEquals(accounts[1].id, active["nordvpn"])
        val r2 = ProviderAccounts.upsert(accounts, active,
            "nordvpn", "", "a", "p2", 300, accessToken = "")
        assertEquals("", r2.first[0].accessToken)
    }

    // 9) ResilientFetch parsing + cap.
    @Test fun httpInterimAndContentLength() {
        val raw = ("HTTP/1.1 103 Early Hints\r\n" +
            "Link: </style.css>\r\n\r\n" +
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n" +
            "helloEXTRA").toByteArray()
        val r = ResilientFetch.parseHttpResponse(raw)
        assertTrue(r.ok)
        assertEquals("hello", r.text())
        val short = ("HTTP/1.1 200 OK\r\n" +
            "Content-Length: 10\r\n\r\nabc").toByteArray()
        assertFalse(ResilientFetch.parseHttpResponse(short).ok)
        assertTrue(ResilientFetch.MAX_BYTES < 128 * 1024 * 1024)
    }

    @Test fun readCappedDeadlineInsideLoop() {
        val drip = object : java.io.InputStream() {
            override fun read(): Int = 'x'.code
            override fun read(b: ByteArray, off: Int,
                              len: Int): Int {
                Thread.sleep(30); b[off] = 'x'.code.toByte()
                return 1
            }
        }
        try {
            ResilientFetch.readCapped(drip, 1_000_000,
                System.currentTimeMillis() + 80)
            fail("deadline must stop the drip")
        } catch (e: ResilientFetch.DeadlineException) {
            // expected
        }
    }

    // 13) Ranking merge updates test_error, keeps full result.
    @Test fun rankingMergeTestError() {
        val c = cfg("a", Protocol.L2TP, ping = 80)
        val dead = RankingMerge.merge(c,
            HandshakeResult(false, null, "auth refused"),
            nowMs = 5000)
        assertNull(dead.pingMs)
        assertEquals("Rejected", dead.params["test_error"])
        assertEquals("5000", dead.params["last_tested_ms"])
        val full = c.copy(testLevel = TestLevel.FULL_CONNECTION)
        val kept = RankingMerge.merge(full,
            HandshakeResult(false, null, "timed out"))
        assertEquals(80L, kept.pingMs)
        assertEquals("Timeout", kept.params["test_error"])
    }

    // 12) History order: known, unknown, known-dead last.
    @Test fun orderForTestDeadLastAndShortlist() {
        val list = listOf(
            cfg("dead", params = mapOf("test_error" to "Timeout")),
            cfg("unknown"), cfg("fast", ping = 10))
        assertEquals(listOf("fast", "unknown", "dead"),
            TestPlan.orderForTest(list).map { it.id })
        val many = (1..200).map { cfg("c$it", ping = it.toLong()) }
        assertEquals(TestPlan.CONNECT_XRAY_CAP,
            TestPlan.connectShortlist(many).size)
        assertEquals("c1",
            TestPlan.connectShortlist(many).first().id)
    }

    // 19/20) Provider ids + provider_id stamp + partial error.
    @Test fun providerIdsAndPartialError() {
        val pv = ProviderImport.privateVpnFromHtml(
            "<html>de-ber.pvdata.host</html>", " u ", "p")
        assertTrue(pv.isNotEmpty())
        assertTrue(pv.all {
            it.params["provider_id"] == "privatevpn" &&
                it.params["username"] == "u" })
        assertTrue(pv.any { it.id ==
            "privatevpn-openvpn-udp-de-ber.pvdata.host-1194" })
        val ss = ProviderImport.surfsharkManual(
            "at-vie.prod.surfshark.com", "u", "p").first()
        assertEquals(
            "surfshark-openvpn-udp-at-vie.prod.surfshark.com-1194",
            ss.id)
        assertEquals("AT", ss.countryCode)
        val (configs, partial) = ProviderImport.withExtras(
            pv, emptyList(), "err", partialError = "tcp failed")
        assertTrue(configs.isNotEmpty())
        assertEquals("tcp failed", partial)
        assertTrue(ProviderImport.MAX_ZIP_ENTRIES > 20000)
    }

    // 27) PIA / TorGuard country mapping (UK -> GB etc).
    @Test fun providerCountryCodes() {
        assertEquals("GB", ProviderImport.cityCountry(
            "pia", "uk_london", "uk-london.privacy.network").second)
        assertEquals("AM", ProviderImport.cityCountry(
            "pia", "armenia", "yerevan.privacy.network").second)
        assertEquals("BG", ProviderImport.cityCountry(
            "pia", "bulgaria", "sofia.privacy.network").second)
        assertEquals("KR", ProviderImport.cityCountry(
            "pia", "south_korea", "kr.privacy.network").second)
        assertEquals("GB", ProviderImport.cityCountry(
            "torguard", "TorGuard.UK.London",
            "uk.torguard.com").second)
        assertEquals("HK", ProviderImport.cityCountry(
            "torguard", "TorGuard.Hong.Kong",
            "hk.torguard.com").second)
        assertEquals("KR", ProviderImport.cityCountry(
            "torguard", "TorGuard.South.Korea",
            "sk.torguard.com").second)
        assertEquals("US", ProviderImport.cityCountry(
            "torguard", "TorGuard.USA-ATLANTA",
            "us-atl.torguard.com").second)
        assertEquals("AE", ProviderImport.cityCountry(
            "torguard", "TorGuard.UAE",
            "uae.torguard.com").second)
        assertEquals(Flags.emoji("GB"), Flags.emoji("UK"))
    }

    // 21) VPN Gate remote validation.
    @Test fun vpnGateAcceptanceNeedsProfiles() {
        fun row(i: Int, profile: Boolean) = VpnGate.Row(
            hostName = "jp$i", ip = "1.2.3.4", pingMs = 10,
            speedBps = 0, countryCode = "JP",
            openVpnConfig = if (profile)
                "client\nremote 1.2.3.4 1194\n" else "")
        assertTrue(VpnGate.isAcceptable(
            (1..12).map { row(it, true) }))
        assertFalse(VpnGate.isAcceptable(
            (1..12).map { row(it, false) }))
        assertFalse(VpnGate.isAcceptable(
            (1..5).map { row(it, true) }))
    }

    // 24) Geo tag compare: no downgrade.
    @Test fun geoTagCompare() {
        assertTrue(GeoUpdater.compareTags(
            "202612220000", "202612210000") > 0)
        assertTrue(GeoUpdater.compareTags(
            "202612210000", "202612220000") < 0)
        assertEquals(0, GeoUpdater.compareTags("5", "5"))
    }

    // 25) Store validation + bad-line report.
    @Test fun storeValidationAndReport() {
        val good = cfg("ok", ping = 10)
        val text = ConfigStore.serializeAll(listOf(good)) +
            "\nnot-a-config-line"
        val report = ConfigStore.deserializeAllWithReport(text)
        assertEquals(1, report.configs.size)
        assertEquals(1, report.badLines)
        // NaN speed / bad port / blank id lines are dropped
        // or cleaned, never crash.
        val nan = good.copy(speedMbps = Double.NaN)
        val back = ConfigStore.deserialize(
            ConfigStore.serialize(nan))
        assertNull(back?.speedMbps)
        val badPort = ConfigStore.serialize(good)
            .split('\t').toMutableList()
            .also { it[4] = "99999" }.joinToString("\t")
        assertNull(ConfigStore.deserialize(badPort))
    }

    // 16/23/26) Flag NaN guard, subscription fragment,
    // manual host parsing.
    @Test fun flagAndManualParsing() {
        assertEquals(0f, flagHeightPx(Float.NaN, 100f))
        assertEquals(0f, flagHeightPx(0f, 0f))
        assertTrue(looksLikeSubscriptionUrl(
            "https://example.com/#token123"))
        assertEquals("vpn.example.com" to 8443,
            parseManualHostPort("https://vpn.example.com:8443/x"))
        assertEquals("::1" to 443,
            parseManualHostPort("[::1]:443"))
        assertEquals("2001:db8::1" to null,
            parseManualHostPort("2001:db8::1"))
        assertEquals("host.example" to null,
            parseManualHostPort(" host.example "))
        assertNull(parseManualHostPort("not a host"))
        assertTrue(isValidManualHost("vpn.example.com"))
        assertFalse(isValidManualHost("-bad-.example"))
    }

    // 22) History batch append + prune in one go.
    @Test fun historyAppendBatch() {
        val now = 10_000_000L
        val out = History.appendBatch(
            listOf(HistoryPoint(now - 1000, 10, null, "A")),
            listOf(HistoryPoint(now, 20, null, "B"),
                HistoryPoint(now, 30, null, "C")), now)
        assertEquals(3, out.size)
    }
}
