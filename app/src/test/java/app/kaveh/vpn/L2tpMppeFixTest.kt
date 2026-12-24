package app.kaveh.vpn

import app.kaveh.vpn.core.ppp.MsChapV2
import app.kaveh.vpn.core.ppp.PppSession
import app.kaveh.vpn.core.ppp.PppTransport
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 2026-12-24 A17: L2TP connected + IPCP up, zero traffic
 * on SoftEther-family servers. Control plane crossed the
 * same ESP/L2TP path; only plaintext IP got no answer
 * while MPPE was refused silently (wantMppe=false, peer
 * CCP Configure-Rejected with no log). Pins: MPPE CCP is
 * requested after MS-CHAPv2, peer CCP request is Acked,
 * unanswered CCP starts IPCP after the grace instead of
 * stalling to the connect deadline, data counters move.
 */
class L2tpMppeFixTest {

    private class Harness {
        val sent = mutableListOf<ByteArray>()
        val logs = mutableListOf<String>()
        val session = PppSession(
            transport = object : PppTransport {
                override fun sendPppFrame(frame: ByteArray) {
                    sent += frame.copyOf()
                }
            },
            username = "user", password = "pass",
            wantMppe = true, ccpStartIpcpAfterMs = 1,
            log = { logs += it })

        fun control(proto: Int, code: Int, id: Int,
                    data: ByteArray = ByteArray(0)): ByteArray =
            byteArrayOf((proto shr 8).toByte(), proto.toByte(),
                code.toByte(), id.toByte(),
                ((4 + data.size) shr 8).toByte(),
                (4 + data.size).toByte()) + data

        fun option(type: Int, value: ByteArray): ByteArray =
            byteArrayOf(type.toByte(),
                (value.size + 2).toByte()) + value

        fun frames(proto: Int, code: Int): List<ByteArray> =
            sent.filter {
                it.size >= 4 &&
                    ((it[0].toInt() and 0xff) shl 8 or
                        (it[1].toInt() and 0xff)) == proto &&
                    (it[2].toInt() and 0xff) == code
            }

        fun lastId(proto: Int, code: Int): Int =
            frames(proto, code).last()[3].toInt() and 0xff

        /** LCP + MS-CHAPv2 up; CCP request outstanding. */
        fun authUp() {
            session.start()
            val ourId = lastId(0xc021, 1)
            val peerOpts = option(3,
                byteArrayOf(0xc2.toByte(), 0x23,
                    0x81.toByte())) +
                option(5, byteArrayOf(1, 2, 3, 4))
            session.onFrame(control(0xc021, 1, 41, peerOpts))
            session.onFrame(control(0xc021, 2, ourId, peerOpts))
            val challenge = ByteArray(16) { (it * 7).toByte() }
            session.onFrame(control(0xc223, 1, 7,
                byteArrayOf(16) + challenge +
                    "server".toByteArray()))
            val response = frames(0xc223, 2).last()
            val value = response.copyOfRange(7, 7 + 49)
            val peerChallenge = value.copyOfRange(0, 16)
            val nt = value.copyOfRange(24, 48)
            val s = MsChapV2.authenticatorResponse(
                "pass", nt, peerChallenge, challenge, "user")
            session.onFrame(control(0xc223, 3, 7,
                "S=$s M=Welcome".toByteArray()))
        }
    }

    @Test fun ccpRequestedAfterAuthAndPeerCcpAcked() {
        val h = Harness()
        h.authUp()
        assertTrue(h.session.isAuthenticated)
        assertEquals(1, h.frames(0x80fd, 1).size)
        // Peer CCP request (MPPE-128 stateless) must be
        // Acked, not silently Rejected as before.
        val mppe = h.option(18,
            byteArrayOf(0x01, 0, 0, 0x40))
        h.session.onFrame(h.control(0x80fd, 1, 33, mppe))
        assertEquals(1, h.frames(0x80fd, 2).size)
        assertTrue(h.logs.any {
            it.contains("peer CCP Configure-Request") })
        // Our CCP Acked -> IPCP starts, MPPE send on.
        val ourCcpId = h.lastId(0x80fd, 1)
        h.session.onFrame(h.control(0x80fd, 2, ourCcpId,
            mppe))
        assertEquals(1, h.frames(0x8021, 1).size)
        assertTrue(h.session.dataStats()
            .contains("mppeSend=true"))
        assertTrue(h.session.dataStats()
            .contains("mppeRecv=true"))
    }

    @Test fun unansweredCcpStartsIpcpAfterGrace() {
        val h = Harness()
        h.authUp()
        assertEquals(1, h.frames(0x80fd, 1).size)
        assertTrue(h.frames(0x8021, 1).isEmpty())
        Thread.sleep(10)
        h.session.tick()
        // IPCP started despite CCP silence; no stall to
        // the connect deadline, CCP retransmit pending.
        assertEquals(1, h.frames(0x8021, 1).size)
        assertTrue(h.logs.any {
            it.contains("starting IPCP") })
    }

    @Test fun ccpRejectFallsBackToPlaintextIpcp() {
        val h = Harness()
        h.authUp()
        val ourCcpId = h.lastId(0x80fd, 1)
        val mppe = h.option(18,
            byteArrayOf(0x01, 0, 0, 0x40))
        h.session.onFrame(h.control(0x80fd, 4, ourCcpId,
            mppe))
        assertEquals(1, h.frames(0x8021, 1).size)
        assertTrue(h.session.dataStats()
            .contains("mppeSend=false"))
    }
}
