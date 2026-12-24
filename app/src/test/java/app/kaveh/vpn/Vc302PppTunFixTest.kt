package app.kaveh.vpn

import app.kaveh.vpn.core.TunRoutePlan
import app.kaveh.vpn.core.ppp.L2tpClient
import app.kaveh.vpn.core.ppp.MppeDirection
import app.kaveh.vpn.core.ppp.PppNat
import app.kaveh.vpn.core.ppp.PppSession
import app.kaveh.vpn.core.ppp.PppTransport
import app.kaveh.vpn.core.ppp.Rc4
import app.kaveh.vpn.core.ppp.SstpClient
import app.kaveh.vpn.service.DnsFallbackPolicy
import app.kaveh.vpn.service.TunPumpPolicy
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * vc302 fix round, pure parts: DNS fallback decided
 * before the route plan (split-tunnel leak), TUN pump
 * POLLNVAL classification, ICMP embedded-header NAT,
 * RC4 scratch reuse, HELLO Ns ack math, hot-path log
 * gates and Persian stage errors.
 */
class Vc302PppTunFixTest {

    // ---------- 3: DNS fallback before plan ----------

    @Test fun dnsFallbackWhenEmptyOrAllInvalid() {
        assertEquals(listOf("1.1.1.1"),
            DnsFallbackPolicy.effective(emptyList()))
        assertEquals(listOf("1.1.1.1"),
            DnsFallbackPolicy.effective(
                listOf("bogus", "999.1.1.1", "")))
        // Valid entries kept, invalid dropped, deduped.
        assertEquals(listOf("8.8.8.8"),
            DnsFallbackPolicy.effective(
                listOf("bogus", "8.8.8.8", "8.8.8.8")))
        // The fallback gets a host route in a split plan.
        val plan = TunRoutePlan.amnezia(
            listOf("10.0.0.0" to 8),
            DnsFallbackPolicy.effective(emptyList()))
        assertTrue("1.1.1.1/32" in plan.routes)
    }

    // ---------- 1: POLLNVAL = replaced, not dead ----------

    @Test fun pollnvalIsReplacedOrDead() {
        assertTrue(TunPumpPolicy.isReplacedOrDead(
            TunPumpPolicy.POLLNVAL))
        assertTrue(TunPumpPolicy.isReplacedOrDead(
            TunPumpPolicy.POLLNVAL or TunPumpPolicy.POLLIN))
        assertTrue(TunPumpPolicy.isReplacedOrDead(
            TunPumpPolicy.POLLERR))
        assertTrue(TunPumpPolicy.isReplacedOrDead(
            TunPumpPolicy.POLLHUP))
        // Readable data still drains even with ERR/HUP.
        assertFalse(TunPumpPolicy.isReplacedOrDead(
            TunPumpPolicy.POLLIN or TunPumpPolicy.POLLHUP))
        assertFalse(TunPumpPolicy.isReplacedOrDead(
            TunPumpPolicy.POLLIN))
        assertFalse(TunPumpPolicy.isReplacedOrDead(0))
    }

    // ---------- 8: HELLO Ns ack math ----------

    @Test fun nsAckedMath() {
        assertFalse(L2tpClient.nsAcked(5, 5)) // not yet
        assertTrue(L2tpClient.nsAcked(6, 5))  // exact ack
        assertTrue(L2tpClient.nsAcked(9, 5))  // ahead
        assertFalse(L2tpClient.nsAcked(4, 5)) // behind
        assertTrue(L2tpClient.nsAcked(0, 0xffff)) // wrap
        assertFalse(L2tpClient.nsAcked(0xffff, 0xffff))
    }

    // ---------- 11: RC4 scratch reuse ----------

    @Test fun rc4ScratchReuseMatchesFresh() {
        val scratch = IntArray(256)
        val key1 = ByteArray(16) { it.toByte() }
        val key2 = ByteArray(8) { (it * 7).toByte() }
        val data = ByteArray(300) { (it * 3).toByte() }
        for ((key, len) in listOf(key1 to 300, key2 to 17,
                key1 to 0, key2 to 300)) {
            val out = ByteArray(len + 2)
            Rc4.cryptInto(key, data, 0, len, scratch, out, 2)
            assertArrayEquals(
                Rc4.crypt(key, data.copyOf(len)),
                out.copyOfRange(2, 2 + len))
        }
    }

    @Test fun mppeStatelessRoundtripManyPackets() {
        val key = ByteArray(16) { (it + 1).toByte() }
        val send = MppeDirection(key, 128, stateless = true)
        val recv = MppeDirection(key, 128, stateless = true)
        repeat(600) { i ->
            val payload = byteArrayOf(0, 0x21) +
                ByteArray(100) { (it + i).toByte() }
            val frame = send.encrypt(payload)
            assertArrayEquals(payload, recv.decrypt(frame))
        }
    }

    @Test fun mppeStatefulRoundtrip() {
        val key = ByteArray(16) { (it + 3).toByte() }
        val send = MppeDirection(key, 128, stateless = false)
        val recv = MppeDirection(key, 128, stateless = false)
        repeat(300) { i ->
            val payload = ByteArray(64) { (it + i).toByte() }
            assertArrayEquals(payload,
                recv.decrypt(send.encrypt(payload)))
        }
    }

    // ---------- 11: ICMP embedded NAT ----------

    private fun parse(ip: String): ByteArray =
        ip.split('.').map { it.toInt().toByte() }
            .toByteArray()

    private fun checksum(b: ByteArray, off: Int,
                         len: Int): Int {
        var sum = 0L
        var i = off
        while (i + 1 < off + len) {
            sum += ((b[i].toInt() and 0xff) shl 8) or
                (b[i + 1].toInt() and 0xff)
            i += 2
        }
        if (i < off + len)
            sum += (b[i].toInt() and 0xff) shl 8
        while (sum ushr 16 != 0L)
            sum = (sum and 0xffff) + (sum ushr 16)
        return sum.inv().toInt() and 0xffff
    }

    private fun put16(b: ByteArray, off: Int, v: Int) {
        b[off] = (v ushr 8).toByte(); b[off + 1] = v.toByte()
    }

    private fun ipHeader(proto: Int, src: String,
                         dst: String, payloadLen: Int):
            ByteArray {
        val h = ByteArray(20)
        h[0] = 0x45
        put16(h, 2, 20 + payloadLen)
        h[8] = 64; h[9] = proto.toByte()
        parse(src).copyInto(h, 12)
        parse(dst).copyInto(h, 16)
        put16(h, 10, checksum(h, 0, 20))
        return h
    }

    /** ICMP dest-unreachable quoting a UDP packet. */
    private fun icmpError(outerSrc: String, outerDst: String,
                          embSrc: String, embDst: String):
            ByteArray {
        // Embedded: IP header + 8 UDP bytes with a valid
        // pseudo-header checksum.
        val emb = ipHeader(17, embSrc, embDst, 8) +
            ByteArray(8)
        put16(emb, 20, 12345); put16(emb, 22, 53)
        put16(emb, 24, 8)
        val pseudo = parse(embSrc) + parse(embDst) +
            byteArrayOf(0, 17, 0, 8)
        put16(emb, 26, checksum(pseudo + emb.copyOfRange(20, 28),
            0, 20))
        val icmp = ByteArray(8) + emb
        icmp[0] = 3 // dest unreachable
        put16(icmp, 2, checksum(icmp, 0, icmp.size))
        return ipHeader(1, outerSrc, outerDst, icmp.size) +
            icmp
    }

    private fun assertChecksumsValid(p: ByteArray,
                                     embAddrOff: Int) {
        assertEquals(0, checksum(p, 0, 20))
        assertEquals(0, checksum(p, 20, p.size - 20))
        val emb = 28
        assertEquals(0, checksum(p, emb, 20))
        val pseudo = p.copyOfRange(emb + 12, emb + 20) +
            byteArrayOf(0, 17, 0, 8)
        assertEquals(0, checksum(
            pseudo + p.copyOfRange(emb + 20, emb + 28), 0, 20))
        assertTrue(embAddrOff >= 0)
    }

    @Test fun icmpEmbeddedNatInbound() {
        // Server error about our packet (src=IPCP local):
        // outer dst and embedded src become synthetic.
        val pkt = icmpError("8.8.8.8", "10.35.13.4",
            "10.35.13.4", "8.8.8.8")
        val out = PppNat.rewriteInbound(
            pkt, "10.35.13.4", "172.19.0.5")
        assertArrayEquals(parse("172.19.0.5"),
            out.copyOfRange(16, 20))
        assertArrayEquals(parse("172.19.0.5"),
            out.copyOfRange(28 + 12, 28 + 16))
        assertArrayEquals(parse("8.8.8.8"),
            out.copyOfRange(28 + 16, 28 + 20))
        assertChecksumsValid(out, 28 + 12)
        // Input never mutated.
        assertArrayEquals(parse("10.35.13.4"),
            pkt.copyOfRange(16, 20))
    }

    @Test fun icmpEmbeddedNatOutbound() {
        // Phone error about a packet addressed to the
        // synthetic TUN address: outer src and embedded
        // dst become the IPCP local address.
        val pkt = icmpError("172.19.0.5", "8.8.8.8",
            "8.8.8.8", "172.19.0.5")
        val out = PppNat.rewriteOutbound(
            pkt, "172.19.0.5", "10.35.13.4")
        assertArrayEquals(parse("10.35.13.4"),
            out.copyOfRange(12, 16))
        assertArrayEquals(parse("10.35.13.4"),
            out.copyOfRange(28 + 16, 28 + 20))
        assertChecksumsValid(out, 28 + 16)
    }

    @Test fun icmpNonErrorEmbeddedUntouched() {
        // Echo reply (type 0) payload is not a quote.
        val pkt = icmpError("8.8.8.8", "10.35.13.4",
            "10.35.13.4", "8.8.8.8")
        pkt[20] = 0
        put16(pkt, 22, 0)
        put16(pkt, 22, checksum(pkt, 20, pkt.size - 20))
        val out = PppNat.rewriteInbound(
            pkt, "10.35.13.4", "172.19.0.5")
        assertArrayEquals(parse("10.35.13.4"),
            out.copyOfRange(28 + 12, 28 + 16))
    }

    // ---------- 5/12: log gate + Persian errors ----------

    @Test fun oversizedFrameLoggedOncePerSession() {
        val logs = mutableListOf<String>()
        val session = PppSession(
            transport = object : PppTransport {
                override fun sendPppFrame(frame: ByteArray) {}
            },
            username = "u", password = "p",
            log = { logs += it })
        val big = ByteArray(PppSession.MAX_INBOUND_FRAME + 1)
        repeat(5) { session.onFrame(big) }
        assertEquals(1,
            logs.count { "oversized" in it })
    }

    @Test fun lcpLoopErrorIsPersianStage() {
        val sent = mutableListOf<ByteArray>()
        var closedReason: String? = null
        val session = PppSession(
            transport = object : PppTransport {
                override fun sendPppFrame(frame: ByteArray) {
                    sent += frame.copyOf()
                }
            },
            username = "u", password = "p",
            onClosed = { closedReason = it })
        session.start()
        // Nak our LCP request (MRU option) until the round
        // cap: each Nak must carry the latest request ID.
        repeat(15) {
            if (closedReason != null) return@repeat
            val last = sent.last()
            val id = last[3].toInt() and 0xff
            val nak = byteArrayOf(0xc0.toByte(), 0x21,
                3, id.toByte(), 0, 8, 1, 4, 0x04, 0xb0.toByte())
            session.onFrame(nak)
        }
        val reason = closedReason
            ?: fail("LCP loop must close the session")
        assertTrue(reason.toString().contains("LCP"))
        assertTrue(reason.toString().any {
            it in '؀'..'ۿ' })
        assertFalse(reason.toString().contains("loop"))
    }

    @Test fun sstpShortControlErrorIsPersian() {
        try {
            SstpClient.parseControlBody(byteArrayOf(0, 2))
            fail("short control must throw")
        } catch (e: IllegalStateException) {
            assertTrue(e.message!!.any { it in '؀'..'ۿ' })
        }
    }
}
