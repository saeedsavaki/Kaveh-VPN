package app.kaveh.vpn

import app.kaveh.vpn.core.Protocol
import app.kaveh.vpn.core.ServerConfig
import app.kaveh.vpn.core.TestPlan
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TestPlanTest {
    private fun cfg(id: String, ping: Long?) = ServerConfig(
        id = id, name = id, protocol = Protocol.L2TP,
        host = "h", port = 500, pingMs = ping)

    @Test fun phaseTimeoutsFromPref() {
        assertEquals(1500 to 3000, TestPlan.phaseTimeouts(4000))
        assertEquals(750 to 1500, TestPlan.phaseTimeouts(2000))
        assertEquals(3000 to 6000, TestPlan.phaseTimeouts(8000))
        // Out-of-range prefs are clamped, never zero/negative.
        assertEquals(375 to 750, TestPlan.phaseTimeouts(10))
    }

    @Test fun historyOrderFastestKnownFirst() {
        val list = listOf(cfg("unknown1", null), cfg("slow", 800),
            cfg("fast", 120), cfg("unknown2", null), cfg("mid", 300))
        assertEquals(listOf("fast", "mid", "slow",
            "unknown1", "unknown2"),
            TestPlan.orderForTest(list).map { it.id })
    }

    @Test fun earlyStopOnlyForConnectBest() {
        assertTrue(TestPlan.shouldEarlyStop(10, 200, true))
        assertTrue(TestPlan.shouldEarlyStop(40, 350, true))
        assertFalse(TestPlan.shouldEarlyStop(9, 200, true))
        assertFalse(TestPlan.shouldEarlyStop(40, 351, true))
        assertFalse(TestPlan.shouldEarlyStop(40, null, true))
        // Plain test-all never stops early (dead-cleanup).
        assertFalse(TestPlan.shouldEarlyStop(40, 100, false))
    }

    @Test fun connectBudgetStopsWithFreshAnswer() {
        assertTrue(TestPlan.connectBudgetHit(6_000, 1, true))
        assertFalse(TestPlan.connectBudgetHit(5_999, 1, true))
        assertTrue(TestPlan.connectBudgetHit(60_000, 0, true)) // hard deadline even with no fresh answer
        assertFalse(TestPlan.connectBudgetHit(60_000, 5, false))
    }

    @Test fun freshBestIgnoresStalePing() {
        // Stale config has the lower (old) ping but did not
        // answer in this sweep; the fresh answer must win.
        val stale = cfg("stale", 50)
        val fresh = cfg("fresh", 200)
        // Fresh set holds composite keys, never bare ids.
        assertEquals("fresh", TestPlan.pickFreshBest(
            listOf(stale, fresh), setOf(fresh.key))?.id)
        assertEquals(null, TestPlan.pickFreshBest(
            listOf(stale), emptySet()))
    }
}
