package app.kaveh.vpn

import app.kaveh.vpn.core.HandshakeTester
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assume
import org.junit.Test
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.Collections
import java.util.concurrent.Executors

/**
 * Regression (Saeid's A17 log 2026-12-23): «بهترین: Miami —
 * 3 ms (پینگ L2TP)» from Iran, impossible. Cause: the IKE
 * gate built ONE msg1/cookie and retransmitted the identical
 * packet, while udpExchangeTimed timed from the LAST send —
 * a reply to attempt 1 arriving just after a retransmit was
 * accepted with a fake few-ms RTT. Fix: fresh cookie per
 * attempt, only the current attempt's reply counts
 * (HandshakeTester.IkePingProbe), plus a Karn guard in
 * udpExchangeTimed (identical retransmit timed from its
 * first send).
 */
class IkePingRttRegressionTest {

    /** Valid msg2 (SA AES128/SHA1/g14 + NAT-T VID, nonzero
     *  responder cookie) carrying [cookie] — same shape
     *  TestConnectParityTest pins as IkeVerdict.SA. */
    private fun ikeSaReply(cookie: ByteArray): ByteArray {
        fun u16(v: Int) = byteArrayOf(
            (v shr 8).toByte(), v.toByte())
        fun payload(next: Int, body: ByteArray) =
            byteArrayOf(next.toByte(), 0) +
                u16(4 + body.size) + body
        fun attr(t: Int, v: Int) = u16(0x8000 or t) + u16(v)
        val transform = byteArrayOf(2, 1, 0, 0) +
            attr(1, 7) + attr(2, 2) + attr(3, 1) + attr(4, 14)
        val proposal = byteArrayOf(1, 1, 0, 1) +
            payload(0, transform)
        val saBody = byteArrayOf(0, 0, 0, 1, 0, 0, 0, 1) +
            payload(0, proposal)
        val vid = byteArrayOf(0x4a, 0x13, 0x1c,
            0x81.toByte(), 0x07, 0x03, 0x58, 0x45, 0x5c,
            0x57, 0x28, 0xf2.toByte(), 0x0e,
            0x95.toByte(), 0x45, 0x2f)
        val body = payload(13, saBody) + payload(0, vid)
        val r = ByteArray(28 + body.size)
        cookie.copyInto(r, 0)
        ByteArray(8) { 3 }.copyInto(r, 8)
        r[16] = 1
        r[17] = 0x10
        r[18] = 2
        body.copyInto(r, 28)
        return r
    }

    /** This build VM intercepts loopback traffic (see
     *  TestConnectParityTest); skip socket tests there, they
     *  run for real anywhere loopback UDP works. The
     *  deterministic cookie test below always runs. */
    private fun assumeUdpLoopbackWorks() {
        val ok = try {
            val loopback = InetAddress.getByName("127.0.0.1")
            val srv = DatagramSocket(0, loopback)
            val t = Thread {
                val buf = ByteArray(16)
                val p = DatagramPacket(buf, buf.size)
                srv.receive(p)
                srv.send(DatagramPacket(buf, p.length,
                    p.address, p.port))
            }
            t.isDaemon = true; t.start()
            val cli = DatagramSocket()
            cli.soTimeout = 2_000
            cli.send(DatagramPacket("ok".toByteArray(), 2,
                loopback, srv.localPort))
            val buf = ByteArray(16)
            val p = DatagramPacket(buf, buf.size)
            cli.receive(p)
            cli.close(); srv.close()
            String(buf, 0, p.length) == "ok"
        } catch (e: Exception) { false }
        Assume.assumeTrue(
            "loopback UDP intercepted in this environment", ok)
    }

    /** Fake UDP server: records every request, answers the
     *  i-th request after delaysMs[i] (null = never) with
     *  replyFor(request). Returns (port, received, close). */
    private fun fakeServer(
        delaysMs: List<Long?>,
        replyFor: (ByteArray) -> ByteArray,
    ): Triple<Int, MutableList<ByteArray>, () -> Unit> {
        val loopback = InetAddress.getByName("127.0.0.1")
        val server = DatagramSocket(0, loopback)
        val received = Collections.synchronizedList(
            mutableListOf<ByteArray>())
        val pool = Executors.newCachedThreadPool { r ->
            Thread(r).apply { isDaemon = true } }
        val thread = Thread {
            var index = 0
            while (!server.isClosed) {
                val buf = ByteArray(2048)
                val pkt = DatagramPacket(buf, buf.size)
                try {
                    server.receive(pkt)
                } catch (e: Exception) { break }
                val req = buf.copyOf(pkt.length)
                received.add(req)
                val delay = delaysMs.getOrNull(index++)
                if (delay != null) pool.execute {
                    Thread.sleep(delay)
                    val resp = replyFor(req)
                    try {
                        server.send(DatagramPacket(resp,
                            resp.size, pkt.address, pkt.port))
                    } catch (e: Exception) { }
                }
            }
        }
        thread.isDaemon = true; thread.start()
        return Triple(server.localPort, received) {
            server.close(); pool.shutdownNow()
        }
    }

    @Test fun eachAttemptHasOwnCookieAndOnlyItsReplyCounts() {
        val probe = HandshakeTester.IkePingProbe(500)
        val p1 = probe.packetForAttempt()
        val p2 = probe.packetForAttempt()
        // Unique cookie per attempt; everything after the
        // cookie is the same connect msg1 bytes.
        assertFalse(p1.copyOf(8).contentEquals(p2.copyOf(8)))
        assertTrue(p1.copyOfRange(8, p1.size)
            .contentEquals(p2.copyOfRange(8, p2.size)))
        // Late reply to attempt 1 must NOT count in attempt 2;
        // attempt 2's own reply must.
        assertFalse(probe.validate(ikeSaReply(p1.copyOf(8))))
        assertTrue(probe.validate(ikeSaReply(p2.copyOf(8))))
        // UDP 4500: non-ESP marker prefix, cookie after it.
        val probe4500 = HandshakeTester.IkePingProbe(4500)
        val q = probe4500.packetForAttempt()
        assertTrue(q.copyOf(4).all { it == 0.toByte() })
        assertTrue(probe4500.validate(
            ByteArray(4) + ikeSaReply(q.copyOfRange(4, 12))))
    }

    @Test fun lateReplyToFirstAttemptDoesNotFakeSmallRtt() {
        assumeUdpLoopbackWorks()
        // Budget 1200ms / 3 attempts = 400ms windows. Server
        // answers attempt 1 after 500ms (100ms INTO attempt
        // 2's window — the old code reported ~100ms here, the
        // Miami-3ms shape) and attempt 2 after a real 250ms.
        // Correct RTT is attempt 2's own ~250ms.
        val (port, received, close) = fakeServer(
            listOf(500L, 250L, null)) { req ->
            ikeSaReply(req.copyOf(8)) }
        val probe = HandshakeTester.IkePingProbe(500)
        val rtt = HandshakeTester.udpExchangeTimed(
            InetAddress.getByName("127.0.0.1"), port,
            timeoutMs = 1_200, attempts = 3,
            packetForAttempt = { probe.packetForAttempt() },
            validate = { probe.validate(it) })
        close()
        assertNotNull("no RTT measured", rtt)
        assertTrue("fake-small or inflated RTT: $rtt ms",
            rtt!! in 200..399)
        assertTrue("expected 2 attempts, got ${received.size}",
            received.size >= 2)
        assertFalse("attempts reused one cookie",
            received[0].copyOf(8)
                .contentEquals(received[1].copyOf(8)))
    }

    @Test fun identicalRetransmitIsTimedFromFirstSend() {
        assumeUdpLoopbackWorks()
        // Karn guard: even a caller retransmitting identical
        // bytes cannot get an RTT below the real round trip.
        // Reply to the first send arrives 500ms after it,
        // 100ms after the retransmit; old code said ~100ms.
        val (port, _, close) = fakeServer(
            listOf(500L, null, null)) { byteArrayOf(9) }
        val packet = byteArrayOf(1, 2, 3)
        val rtt = HandshakeTester.udpExchangeTimed(
            InetAddress.getByName("127.0.0.1"), port,
            timeoutMs = 1_200, attempts = 3,
            packetForAttempt = { packet },
            validate = { it.contentEquals(byteArrayOf(9)) })
        close()
        assertNotNull("no RTT measured", rtt)
        assertTrue("RTT $rtt ms is below the real 500ms " +
            "round trip", rtt!! >= 450)
        assertEquals(true, rtt <= 1_200)
    }
}
