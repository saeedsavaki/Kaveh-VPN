package app.kaveh.vpn

import app.kaveh.vpn.core.Protocol
import app.kaveh.vpn.core.ServerConfig
import app.kaveh.vpn.core.TestLevel
import app.kaveh.vpn.service.KillSwitchPolicy
import app.kaveh.vpn.service.ProxyModePolicy
import app.kaveh.vpn.service.VpnNotificationText
import app.kaveh.vpn.service.VpnPhase
import app.kaveh.vpn.service.VpnUiPush
import app.kaveh.vpn.service.freshBestForAutoConnect
import app.kaveh.vpn.service.mergeStoredTestFields
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.atomic.AtomicInteger

/**
 * Deep-fix round (UI/service partition): kill-switch funnel
 * policy, proxy-mode TUN, notification/widget text,
 * auto-connect freshness, store merge, dedupe, paste cap,
 * manual OpenConnect params, Xray probe gate.
 */
class DeepFixUiTest {

    private fun cfg(
        id: String,
        pingMs: Long? = null,
        testedAtMs: Long? = null,
        params: Map<String, String> = emptyMap(),
        testLevel: TestLevel = TestLevel.NONE,
    ) = ServerConfig(
        id = id, name = id, protocol = Protocol.VLESS,
        host = "example.com", port = 443,
        params = params + listOfNotNull(
            testedAtMs?.let { "last_tested_ms" to it.toString() }
        ).toMap(),
        pingMs = pingMs, testLevel = testLevel)

    // ---- 1: kill-switch single policy ----
    @Test fun killSwitchFirstEverFailureReleases() {
        // Never connected, nothing held: never blackhole.
        assertFalse(KillSwitchPolicy.shouldHold(
            killSwitchOn = true, wasConnected = false,
            blackholeHeld = false))
    }

    @Test fun killSwitchHoldsAfterConnectedOrHeld() {
        assertTrue(KillSwitchPolicy.shouldHold(true, true, false))
        assertTrue(KillSwitchPolicy.shouldHold(true, false, true))
        assertTrue(KillSwitchPolicy.shouldHold(true, true, true))
    }

    @Test fun killSwitchOffNeverHolds() {
        assertFalse(KillSwitchPolicy.shouldHold(false, true, true))
        assertFalse(KillSwitchPolicy.shouldHold(false, false, false))
    }

    // ---- 2: proxy mode never hands a TUN fd to the core ----
    @Test fun proxyModeFdIsAlwaysZero() {
        assertEquals(0, ProxyModePolicy.tunFdForCore(true, 42))
        assertEquals(0, ProxyModePolicy.tunFdForCore(true, null))
        assertEquals(42, ProxyModePolicy.tunFdForCore(false, 42))
        assertEquals(0, ProxyModePolicy.tunFdForCore(false, null))
        assertTrue(ProxyModePolicy.effectiveProxyMode(true, true))
        assertFalse(ProxyModePolicy.effectiveProxyMode(true, false))
        assertFalse(ProxyModePolicy.effectiveProxyMode(false, true))
    }

    // ---- 17/20: notification + widget text by phase ----
    @Test fun notificationTextByPhase() {
        assertEquals("Connecting…", VpnNotificationText
            .forPhase(VpnPhase.CONNECTING, false))
        assertEquals("Connected", VpnNotificationText
            .forPhase(VpnPhase.CONNECTED, false))
        assertEquals("Kill switch — traffic blocked",
            VpnNotificationText.forPhase(VpnPhase.IDLE, true))
        assertEquals("Kaveh", VpnNotificationText
            .forPhase(VpnPhase.IDLE, false))
    }

    @Test fun widgetStatusByPhase() {
        assertEquals("Connected",
            VpnUiPush.widgetStatus(VpnPhase.CONNECTED, false))
        assertEquals("Connecting…",
            VpnUiPush.widgetStatus(VpnPhase.CONNECTING, false))
        assertEquals("Kill switch",
            VpnUiPush.widgetStatus(VpnPhase.IDLE, true))
        assertEquals("Kaveh",
            VpnUiPush.widgetStatus(VpnPhase.IDLE, false))
    }

    // ---- 4: auto-connect only fresh pings ----
    @Test fun autoConnectIgnoresStaleBest() {
        val now = 10_000_000L
        val staleFast = cfg("stale", pingMs = 10,
            testedAtMs = now - 3_600_000) // 1h old
        val freshSlow = cfg("fresh", pingMs = 300,
            testedAtMs = now - 60_000)
        assertEquals("fresh", freshBestForAutoConnect(
            listOf(staleFast, freshSlow), now)?.id)
        assertNull(freshBestForAutoConnect(
            listOf(staleFast), now))
        assertNull(freshBestForAutoConnect(emptyList(), now))
        // No timestamp at all = not fresh.
        assertNull(freshBestForAutoConnect(
            listOf(cfg("nots", pingMs = 5)), now))
    }

    // ---- 12: UI save merge keeps newer stored test fields ----
    @Test fun mergeStoredTestFieldsKeepsNewerRankingResult() {
        val ui = listOf(
            cfg("a", pingMs = 500, testedAtMs = 100,
                params = mapOf("password" to "new")),
            cfg("b", pingMs = 200, testedAtMs = 900))
        val stored = listOf(
            cfg("a", pingMs = 120, testedAtMs = 800,
                params = mapOf("password" to "old"),
                testLevel = TestLevel.HANDSHAKE),
            cfg("b", pingMs = 999, testedAtMs = 100),
            cfg("deleted-by-ui", pingMs = 1, testedAtMs = 999))
        val merged = mergeStoredTestFields(ui, stored)
        // Membership is the UI list's; deleted stays deleted.
        assertEquals(listOf("a", "b"), merged.map { it.id })
        // Newer stored test fields win, UI credentials stay.
        assertEquals(120L, merged[0].pingMs)
        assertEquals(TestLevel.HANDSHAKE, merged[0].testLevel)
        assertEquals("new", merged[0].params["password"])
        assertEquals("800", merged[0].params["last_tested_ms"])
        // Older stored result never overwrites the UI's.
        assertEquals(200L, merged[1].pingMs)
    }

    @Test fun mergeStoredTestFieldsClearsStaleError() {
        val ui = listOf(cfg("a", pingMs = null, testedAtMs = 100,
            params = mapOf("test_error" to "Timeout")))
        val stored = listOf(cfg("a", pingMs = 90,
            testedAtMs = 500, testLevel = TestLevel.HANDSHAKE))
        val merged = mergeStoredTestFields(ui, stored)
        assertEquals(90L, merged[0].pingMs)
        assertNull(merged[0].params["test_error"])
    }

    // ---- 16: duplicate ids keep newest ----
    @Test fun dedupeKeepsNewestPerId() {
        val list = listOf(
            cfg("a", pingMs = 500, testedAtMs = 100),
            cfg("b", pingMs = 200, testedAtMs = 100),
            cfg("a", pingMs = 120, testedAtMs = 800),
            cfg("a", pingMs = 999, testedAtMs = 50))
        val out = dedupeConfigsKeepNewest(list)
        assertEquals(listOf("a", "b"), out.map { it.id })
        assertEquals(120L, out[0].pingMs)
    }

    @Test fun dedupeTieKeepsLaterAndUniqueUntouched() {
        val list = listOf(
            cfg("a", pingMs = 500, testedAtMs = 100),
            cfg("a", pingMs = 300, testedAtMs = 100))
        assertEquals(300L,
            dedupeConfigsKeepNewest(list)[0].pingMs)
        val unique = listOf(cfg("x"), cfg("y"))
        assertEquals(unique, dedupeConfigsKeepNewest(unique))
        assertEquals(emptyList<ServerConfig>(),
            dedupeConfigsKeepNewest(emptyList()))
    }

    // ---- 19: paste cap is explicit ----
    @Test fun capPasteTextFlagsTruncation() {
        assertEquals("abc" to false, capPasteText("abc", 10))
        assertEquals("0123456789" to true,
            capPasteText("0123456789ABC", 10))
        assertEquals("" to false, capPasteText("", 10))
    }

    // ---- 5: manual OpenConnect params ----
    @Test fun manualOcParamsStoresProtocolGroupOtp() {
        assertEquals(
            mapOf("ocProtocol" to "gp",
                "authGroup" to "staff", "otp" to "123456"),
            manualOcParams("gp", " staff ", "123456"))
        assertEquals(mapOf("ocProtocol" to "f5"),
            manualOcParams("F5", "", ""))
        // Unknown family falls back to AnyConnect, never junk.
        assertEquals(mapOf("ocProtocol" to "nc"),
            manualOcParams("bogus", " ", ""))
        for (p in OC_PROTOCOLS)
            assertEquals(p, manualOcParams(p, "", "")["ocProtocol"])
    }

    // ---- 13: reconnect-required toggles ----
    @Test fun toggleNeedsReconnectOnlySplitAndProxy() {
        assertTrue(toggleNeedsReconnect("split_tunnel"))
        assertTrue(toggleNeedsReconnect("proxy_mode"))
        assertFalse(toggleNeedsReconnect("kill_switch"))
        assertFalse(toggleNeedsReconnect("game_mode"))
    }

    // ---- 9: Xray probe gate ----
    @Test fun probeGateHonoursCallerTimeout() = runBlocking {
        val t0 = System.currentTimeMillis()
        val r = XrayProbeGate.measure(100) {
            Thread.sleep(600); 42L
        }
        val elapsed = System.currentTimeMillis() - t0
        assertEquals(-1L, r)
        assertTrue("caller waited ${elapsed}ms", elapsed < 450)
        // Let the native task drain so later tests see free
        // permits.
        delay(700)
    }

    @Test fun probeGatePermitHeldUntilNativeReturns() =
        runBlocking {
            // Fill every permit with slow native calls whose
            // callers time out immediately.
            val fillers = (1..XrayProbeGate.MAX_CONCURRENT).map {
                async {
                    XrayProbeGate.measure(50) {
                        Thread.sleep(600); 1L
                    }
                }
            }
            fillers.forEach { assertEquals(-1L, it.await()) }
            // Permits are still held by the running native
            // calls: this probe must queue until they return,
            // not run alongside them.
            val t0 = System.currentTimeMillis()
            val r = XrayProbeGate.measure(5_000) { 42L }
            val elapsed = System.currentTimeMillis() - t0
            assertEquals(42L, r)
            assertTrue("permit released early (${elapsed}ms)",
                elapsed >= 350)
        }

    @Test fun probeGateBoundsConcurrency() = runBlocking {
        val running = AtomicInteger(0)
        val maxSeen = AtomicInteger(0)
        val jobs = (1..24).map {
            async {
                XrayProbeGate.measure(10_000) {
                    val now = running.incrementAndGet()
                    maxSeen.updateAndGet { maxOf(it, now) }
                    Thread.sleep(80)
                    running.decrementAndGet()
                    7L
                }
            }
        }
        jobs.forEach { assertEquals(7L, it.await()) }
        assertTrue("max concurrent ${maxSeen.get()}",
            maxSeen.get() in 1..XrayProbeGate.MAX_CONCURRENT)
    }
}
