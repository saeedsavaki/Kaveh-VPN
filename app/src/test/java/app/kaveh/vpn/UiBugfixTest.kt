package app.kaveh.vpn

import app.kaveh.vpn.core.*
import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayInputStream

/** UI bugfix round 2026-12-22: flag fit, paste/subscription
 *  detection, picker ticks, VPN Gate JP acceptance/sort,
 *  provider labels/selection, file cap, filter keys. */
class UiBugfixTest {

    @Test fun flagFitsShortScreenWhole() {
        // Wide/short (landscape-ish): height caps the flag,
        // ribbons + halo included, never clipped.
        val w = 2400f; val h = 1080f
        assertTrue(flagExtentPx(w, h) <= h + 0.01f)
        assertEquals((h - w * 0.034f) / 1.18f, flagHeightPx(w, h), 0.01f)
        // Normal tall phone: width-derived height unchanged.
        val pw = 1080f; val ph = 2400f
        assertEquals(pw * 0.94f / 1.45f, flagHeightPx(pw, ph), 0.01f)
        assertTrue(flagExtentPx(pw, ph) <= ph)
    }

    @Test fun subscriptionDetectionWithUserinfo() {
        assertTrue(looksLikeSubscriptionUrl(
            "https://example.com/sub?token=abc"))
        // userinfo + path/query is a subscription, not a proxy
        assertTrue(looksLikeSubscriptionUrl(
            "https://user:pass@example.com/sub/abc"))
        assertTrue(looksLikeSubscriptionUrl(
            "http://user:pass@example.com:8080/?token=x"))
        // bare proxy link with userinfo stays a proxy
        assertFalse(looksLikeSubscriptionUrl(
            "http://user:pass@example.com:8080"))
        assertFalse(looksLikeSubscriptionUrl(
            "https://example.com/"))
        assertFalse(looksLikeSubscriptionUrl(
            "vless://123e4567-e89b-12d3-a456-426614174000@example.com:443?security=tls"))
        assertFalse(looksLikeSubscriptionUrl(
            "https://example.com/a https://example.com/b"))
        assertFalse(looksLikeSubscriptionUrl(""))
    }

    @Test fun testUrlValidation() {
        assertTrue(isValidTestUrl(
            "https://www.gstatic.com/generate_204"))
        assertTrue(isValidTestUrl("http://example.com/204"))
        assertFalse(isValidTestUrl("httpgarbage"))
        assertFalse(isValidTestUrl("https://"))
        assertFalse(isValidTestUrl("ftp://example.com/x"))
        assertFalse(isValidTestUrl("https://exa mple.com"))
        assertFalse(isValidTestUrl(""))
    }

    @Test fun importFileSizeCap() {
        assertEquals("abc", readCappedText(
            ByteArrayInputStream("abc".toByteArray()), 10))
        assertNull(readCappedText(
            ByteArrayInputStream(ByteArray(11)), 10))
        assertEquals("", readCappedText(
            ByteArrayInputStream(ByteArray(0)), 10))
    }

    @Test fun serverFilterKeyRoundTrip() {
        for (f in listOf(ServerFilter.All,
                ServerFilter.OpenVpnUdp,
                ServerFilter.OpenVpnTcp,
                ServerFilter.ByProtocol(Protocol.L2TP),
                ServerFilter.ByProtocol(Protocol.VLESS))) {
            assertEquals(f, serverFilterFromKey(serverFilterKey(f)))
        }
        // Legacy ALL = the All chip; junk decodes to null
        // and resolve defaults to All.
        assertEquals(ServerFilter.All, serverFilterFromKey("ALL"))
        assertEquals(null, serverFilterFromKey("junk"))
        assertEquals(null, serverFilterFromKey("P:NOPE"))
    }

    private fun cfg(id: String, ping: Long? = null,
                    error: String? = null) = ServerConfig(
        id = id, name = id, protocol = Protocol.SSTP,
        host = "$id.example.com", port = 443, group = "g",
        pingMs = ping,
        params = if (error == null) emptyMap()
            else mapOf("test_error" to error))

    @Test fun pickerInitialTicksAndFailureUnticks() {
        val list = listOf(cfg("ok", ping = 50), cfg("new"),
            cfg("dead", error = "Timeout"))
        assertEquals(setOf(list[0].key), initiallyChecked(list))
        val fail = HandshakeResult(false, null, "timed out")
        assertEquals(emptySet<String>(),
            checkedAfterResult(setOf("ok"), "ok", fail))
        val infra = HandshakeResult(false, null, "core", infraError = true)
        assertEquals(setOf("ok"),
            checkedAfterResult(setOf("ok"), "ok", infra))
        val ok = HandshakeResult(true, 42, "")
        assertEquals(setOf("ok", "dead"),
            checkedAfterResult(setOf("ok"), "dead", ok))
        assertEquals("Timeout", candidateTestError("جواب نداد"))
        assertEquals("Rejected", candidateTestError("auth refused"))
        assertEquals("Failed", candidateTestError("???"))
    }

    private fun gateRow(host: String, cc: String, ping: Long?,
                        score: Long = 0, users: Long = 0,
                        sessions: Long = 0, speed: Long = 0) =
        VpnGate.Row(hostName = host, ip = "1.2.3.4", pingMs = ping,
            speedBps = speed, countryCode = cc, openVpnConfig = "remote 1.2.3.4 1194",
            score = score, sessions = sessions, users = users)

    @Test fun vpnGateAcceptanceByJpCount() {
        val manyNonJp = (1..50).map { gateRow("kr$it", "KR", 10) }
        assertFalse(VpnGate.isAcceptable(manyNonJp))
        val enoughJp = manyNonJp +
            (1..VpnGate.MIN_JP_ROWS).map { gateRow("jp$it", "JP", 10) }
        assertTrue(VpnGate.isAcceptable(enoughJp))
        assertFalse(VpnGate.isAcceptable(
            (1 until VpnGate.MIN_JP_ROWS).map { gateRow("jp$it", "JP", 10) }))
    }

    @Test fun vpnGateBudgetShorter() {
        assertTrue(VpnGate.ENDPOINTS.sumOf { it.second } <= 30_000L)
        assertEquals(VpnGate.HTTPS_URL,
            VpnGate.ENDPOINTS.first().first)
        assertTrue(VpnGate.ENDPOINTS.all {
            it.first.startsWith("https://") })
    }

    @Test fun vpnGateZeroSortFallsBackToPingAndHidesZero() {
        // Snapshot-like rows: score/users/sessions all zero.
        val rows = listOf(
            gateRow("slow", "JP", 300),
            gateRow("fast", "JP", 20),
            gateRow("mid", "JP", 100))
        for (sort in VpnGate.Sort.values()) {
            val names = VpnGate.configsFor(rows, "SSTP", sort = sort)
                .map { it.name }
            assertEquals(sort.name, listOf("fast", "mid", "slow"), names)
        }
        val params = VpnGate.configsFor(rows, "SSTP")[0].params
        assertFalse(params.containsKey("gate_score"))
        assertFalse(params.containsKey("gate_users"))
        assertFalse(params.containsKey("gate_sessions"))
        assertFalse(params.containsKey("gate_speed"))
        assertEquals("20", params["gate_ping"])
        // Real score still wins over ping.
        val scored = listOf(
            gateRow("fast", "JP", 20, score = 10),
            gateRow("scored", "JP", 300, score = 999))
        assertEquals("scored", VpnGate.configsFor(
            scored, "SSTP", sort = VpnGate.Sort.SCORE)[0].name)
        assertEquals("999", VpnGate.configsFor(
            scored, "SSTP", sort = VpnGate.Sort.SCORE)[0]
            .params["gate_score"])
    }

    @Test fun providerOpenConnectLabelAndEmptySelection() {
        assertEquals("OpenConnect",
            ProviderProtocolSelection.labelFor(
                "privatevpn", ProviderProtocolChoice.OPENCONNECT))
        assertEquals("OpenConnect",
            ProviderProtocolSelection.labelFor(
                "torguard", ProviderProtocolChoice.OPENCONNECT))
        assertEquals("L2TP", ProviderProtocolSelection.labelFor(
            "privatevpn", ProviderProtocolChoice.L2TP))
        // Explicitly saved empty selection stays empty;
        // never-saved defaults to all.
        assertTrue(ProviderProtocolSelection.decode("", "pia").isEmpty())
        assertEquals(ProviderProtocolSelection.choicesFor("pia").toSet(),
            ProviderProtocolSelection.decode(null, "pia"))
    }
}
