package app.kaveh.vpn

import app.kaveh.vpn.core.EngineKind
import app.kaveh.vpn.core.VpnGate
import app.kaveh.vpn.core.ppp.SstpClient
import app.kaveh.vpn.core.ppp.SstpClient.Companion.GatePinDecision
import app.kaveh.vpn.service.AlwaysOnPolicy
import app.kaveh.vpn.service.ConfigRecoveryPolicy
import app.kaveh.vpn.service.NetworkChangePolicy
import app.kaveh.vpn.service.VpnPhase
import org.junit.Assert.*
import org.junit.Test

/** vc332: Claude review findings (Always-on, SSTP cert,
 *  VPN Gate source, config recovery) + network-flap fixes
 *  in Claude's own patch 4. */
class Vc332ClaudeReviewTest {

    // 1. Always-on decision.
    @Test fun alwaysOnReconnectsLastConfig() {
        val ao = "android.net.VpnService"
        assertEquals(AlwaysOnPolicy.Decision.RECONNECT,
            AlwaysOnPolicy.decide(ao, VpnPhase.IDLE, true))
        assertEquals(AlwaysOnPolicy.Decision.FAIL_SAFE,
            AlwaysOnPolicy.decide(ao, VpnPhase.IDLE, false))
        // Already up/connecting: never tear down.
        assertEquals(AlwaysOnPolicy.Decision.KEEP,
            AlwaysOnPolicy.decide(ao, VpnPhase.CONNECTED, true))
        assertEquals(AlwaysOnPolicy.Decision.KEEP,
            AlwaysOnPolicy.decide(ao, VpnPhase.CONNECTING, false))
        // Null-intent system restart behaves like always-on.
        assertEquals(AlwaysOnPolicy.Decision.RECONNECT,
            AlwaysOnPolicy.decide(null, VpnPhase.IDLE, true))
        // Manual actions are not always-on.
        assertFalse(AlwaysOnPolicy.isAlwaysOnAction(
            "app.kaveh.vpn.STOP"))
        assertTrue(AlwaysOnPolicy.isAlwaysOnAction(ao))
        assertTrue(AlwaysOnPolicy.isAlwaysOnAction(null))
    }

    // 2. SSTP Gate cert: name match + TOFU pin.
    @Test fun sstpGateCertNameMatch() {
        assertTrue(SstpClient.certNameMatches(
            listOf("*.opengw.net"), "vpn123.opengw.net"))
        assertTrue(SstpClient.certNameMatches(
            listOf("vpn123.opengw.net"), "vpn123.opengw.net"))
        // MITM cert for its own domain must not pass.
        assertFalse(SstpClient.certNameMatches(
            listOf("evil.example.com"), "vpn123.opengw.net"))
        assertFalse(SstpClient.certNameMatches(
            listOf("*.opengw.net"), "a.b.opengw.net"))
        assertFalse(SstpClient.certNameMatches(
            listOf("*.opengw.net"), "opengw.net"))
        assertFalse(SstpClient.certNameMatches(
            emptyList(), "vpn123.opengw.net"))
        // Random-CN self-signed cert names never match:
        // that path is pin-only, by design.
        assertFalse(SstpClient.certNameMatches(
            listOf("x7f2random"), "vpn123.opengw.net"))
    }

    @Test fun sstpGatePinDecision() {
        assertEquals(
            GatePinDecision.ACCEPT_NEW,
            SstpClient.gatePinDecision(null, "ab12"))
        assertEquals(
            GatePinDecision.ACCEPT_NEW,
            SstpClient.gatePinDecision("", "ab12"))
        assertEquals(
            GatePinDecision.ACCEPT_MATCH,
            SstpClient.gatePinDecision("AB12", "ab12"))
        assertEquals(
            GatePinDecision.REJECT_CHANGED,
            SstpClient.gatePinDecision("ab12", "cd34"))
    }

    // 3. VPN Gate source: official HTTPS first, no HTTP.
    @Test fun vpnGateEndpointsHttpsOnly() {
        val urls = VpnGate.ENDPOINTS.map { it.first }
        assertEquals(VpnGate.HTTPS_URL, urls.first())
        assertTrue(urls.all { it.startsWith("https://") })
        assertFalse(urls.any { it.startsWith("http://") })
    }

    // 4. Config recovery candidate picker.
    @Test fun configRecoveryPicksFirstDecryptable() {
        val decrypt = { t: String ->
            if (t.startsWith("ok:")) t.removePrefix("ok:")
            else null }
        assertEquals("bak-data",
            ConfigRecoveryPolicy.firstRecoverable(
                listOf("ok:bak-data", "ok:quarantine"), decrypt))
        assertEquals("quarantine",
            ConfigRecoveryPolicy.firstRecoverable(
                listOf("corrupt", null, "", "ok:quarantine"),
                decrypt))
        assertNull(ConfigRecoveryPolicy.firstRecoverable(
            listOf("corrupt", null), decrypt))
        assertNull(ConfigRecoveryPolicy.firstRecoverable(
            emptyList(), decrypt))
    }

    // 5a. Flap inside rate-limit interval: defer, then run.
    @Test fun networkFlapDeferral() {
        val last = 100_000L
        // 5s after a reconnect: 10s of wait remain.
        assertEquals(10_000L, NetworkChangePolicy
            .reconnectWaitMs(last + 5_000, last))
        assertEquals(0L, NetworkChangePolicy
            .reconnectWaitMs(last + 15_000, last))
        assertEquals(0L, NetworkChangePolicy
            .reconnectWaitMs(last, 0L))
        // Defer only a would-be L2TP/SSTP reconnect.
        assertTrue(NetworkChangePolicy.shouldDeferPick(
            firstPick = false, connected = true,
            EngineKind.L2TP, proxyMode = false, waitMs = 10_000))
        assertTrue(NetworkChangePolicy.shouldDeferPick(
            firstPick = false, connected = true,
            EngineKind.SSTP, proxyMode = false, waitMs = 1))
        assertFalse(NetworkChangePolicy.shouldDeferPick(
            firstPick = true, connected = true,
            EngineKind.L2TP, proxyMode = false, waitMs = 10_000))
        assertFalse(NetworkChangePolicy.shouldDeferPick(
            firstPick = false, connected = false,
            EngineKind.L2TP, proxyMode = false, waitMs = 10_000))
        assertFalse(NetworkChangePolicy.shouldDeferPick(
            firstPick = false, connected = true,
            EngineKind.XRAY, proxyMode = false, waitMs = 10_000))
        assertFalse(NetworkChangePolicy.shouldDeferPick(
            firstPick = false, connected = true,
            EngineKind.L2TP, proxyMode = true, waitMs = 10_000))
        assertFalse(NetworkChangePolicy.shouldDeferPick(
            firstPick = false, connected = true,
            EngineKind.L2TP, proxyMode = false, waitMs = 0))
        // Simulated flap: reconnect at t, network changes at
        // t+5s (deferred), retry at t+15s runs exactly once;
        // after that wait is 0 and shouldReconnect passes.
        val retryAt = last + 5_000 +
            NetworkChangePolicy.reconnectWaitMs(last + 5_000, last)
        assertTrue(NetworkChangePolicy.shouldReconnect(
            EngineKind.L2TP, connected = true,
            proxyMode = false, nowMs = retryAt,
            lastReconnectMs = last))
    }

    // 5b. Engine death before debounce: check scheduling.
    @Test fun netReconnectCheckPolicy() {
        assertTrue(NetworkChangePolicy.shouldCheckNetReconnect(
            EngineKind.L2TP, wasConnected = true,
            proxyMode = false, consecutive = 0))
        assertTrue(NetworkChangePolicy.shouldCheckNetReconnect(
            EngineKind.SSTP, wasConnected = true,
            proxyMode = false, consecutive = 2))
        // Cap: no infinite reconnect loop.
        assertFalse(NetworkChangePolicy.shouldCheckNetReconnect(
            EngineKind.L2TP, wasConnected = true,
            proxyMode = false, consecutive = 3))
        // Never-connected / proxy / other engines: no check.
        assertFalse(NetworkChangePolicy.shouldCheckNetReconnect(
            EngineKind.L2TP, wasConnected = false,
            proxyMode = false, consecutive = 0))
        assertFalse(NetworkChangePolicy.shouldCheckNetReconnect(
            EngineKind.L2TP, wasConnected = true,
            proxyMode = true, consecutive = 0))
        assertFalse(NetworkChangePolicy.shouldCheckNetReconnect(
            EngineKind.XRAY, wasConnected = true,
            proxyMode = false, consecutive = 0))
    }

    @Test fun networkChangedAroundFailure() {
        val fail = 100_000L
        // Event 3s before failure (engine died from it).
        assertTrue(NetworkChangePolicy.networkChangedAround(
            fail - 3_000, fail, sessionNetPresent = true,
            sessionNetKnown = true, underlyingChanged = false))
        // Event after failure (callback lagged the engine).
        assertTrue(NetworkChangePolicy.networkChangedAround(
            fail + 1_500, fail, sessionNetPresent = true,
            sessionNetKnown = true, underlyingChanged = false))
        // Session network gone / different network picked.
        assertTrue(NetworkChangePolicy.networkChangedAround(
            0L, fail, sessionNetPresent = false,
            sessionNetKnown = true, underlyingChanged = false))
        assertTrue(NetworkChangePolicy.networkChangedAround(
            0L, fail, sessionNetPresent = true,
            sessionNetKnown = true, underlyingChanged = true))
        // Auth failure, no network change: no reconnect.
        assertFalse(NetworkChangePolicy.networkChangedAround(
            fail - 60_000, fail, sessionNetPresent = true,
            sessionNetKnown = true, underlyingChanged = false))
        assertFalse(NetworkChangePolicy.networkChangedAround(
            0L, fail, sessionNetPresent = false,
            sessionNetKnown = false, underlyingChanged = false))
    }
}
