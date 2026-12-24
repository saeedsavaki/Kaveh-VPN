package app.kaveh.vpn

import app.kaveh.vpn.core.HandshakeTester
import app.kaveh.vpn.core.wg.AmneziaWgClient
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Random

/**
 * vc252 reference-gap fixes: AmneziaWG retransmit
 * jitter + connect budget, L2TP multi-sample median.
 * (Traffic-check cap/fallback lives in the service and
 * is compile-checked; its URL list is private.)
 */
class Vc252ReferenceGapsTest {

    @Test
    fun awgJitterWithinZeroTo333() {
        val rnd = Random(42)
        var sawPositive = false
        repeat(2_000) {
            val j = AmneziaWgClient.handshakeJitterMs(
                AmneziaWgClient.REKEY_TIMEOUT_MS, rnd)
            assertTrue("jitter $j out of range",
                j in 0..333)
            if (j > 0) sawPositive = true
        }
        assertTrue(sawPositive)
    }

    @Test
    fun awgConnectBudgetNearReference() {
        assertEquals(100_000,
            AmneziaWgClient.CONNECT_TIMEOUT_MS)
        assertEquals(20,
            AmneziaWgClient.MAX_CONNECT_ATTEMPTS)
        // 20 attempts at 5s+jitter fits the ~100s budget.
        assertTrue(
            AmneziaWgClient.MAX_CONNECT_ATTEMPTS *
                (AmneziaWgClient.REKEY_TIMEOUT_MS +
                    AmneziaWgClient.MAX_JITTER_MS) >=
                AmneziaWgClient.CONNECT_TIMEOUT_MS)
    }

    @Test
    fun l2tpMedianOfSamples() {
        assertEquals(300L,
            HandshakeTester.medianMs(listOf(300)))
        assertEquals(310L, HandshakeTester.medianMs(
            listOf(900, 280, 310)))
        assertEquals(280L, HandshakeTester.medianMs(
            listOf(310, 280)))
    }
}
