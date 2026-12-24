package app.kaveh.vpn

import app.kaveh.vpn.core.HandshakeResult
import app.kaveh.vpn.core.HandshakeTester
import app.kaveh.vpn.core.Protocol
import app.kaveh.vpn.core.TestErrorKind
import app.kaveh.vpn.core.TestLevel
import app.kaveh.vpn.core.ppp.L2tpClient
import app.kaveh.vpn.core.ppp.MppeDirection
import app.kaveh.vpn.core.ppp.MppeKeys
import app.kaveh.vpn.core.ppp.MsChapV2
import app.kaveh.vpn.core.ppp.PppIpConfig
import app.kaveh.vpn.core.ppp.PppSession
import app.kaveh.vpn.core.ppp.PppTransport
import app.kaveh.vpn.core.ppp.SstpClient
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.PipedInputStream
import java.io.PipedOutputStream
import java.net.InetAddress
import java.util.concurrent.atomic.AtomicInteger

/**
 * Bugfix round 4 (PPP/SSTP/L2TP/TestDesign): hash bitmask
 * byte, no-login SSTP ping, cancel races, MPPE direction
 * split + late replies, short-packet drops, IPCP zero IP,
 * SSTP MS-CHAPv2-only, trickle deadline, quick-mode choice
 * validation, L2TP control validation, MPPE count rules,
 * LCP malformed auth, non-IPv4 drop, nesting/close-once,
 * TestDesign gate/level/errorKind/WG/OpenVPN/DNS.
 */
class BugfixRound4PppTest {

    // ---------- helpers ----------
    private fun frame(proto: Int, code: Int, id: Int,
                      data: ByteArray): ByteArray {
        val len = 4 + data.size
        return byteArrayOf((proto shr 8).toByte(), proto.toByte(),
            code.toByte(), id.toByte(),
            (len shr 8).toByte(), len.toByte()) + data
    }

    private fun option(type: Int, value: ByteArray): ByteArray =
        byteArrayOf(type.toByte(), (value.size + 2).toByte()) + value

    private fun ipOption(type: Int, ip: String): ByteArray =
        option(type, ip.split('.').map { it.toInt().toByte() }
            .toByteArray())

    private class FakePpp(requireMsChapV2: Boolean = false) {
        val sent = mutableListOf<ByteArray>()
        var ipConfig: PppIpConfig? = null
        val ipPackets = mutableListOf<ByteArray>()
        val closedReasons = mutableListOf<String>()
        var authenticatedCount = 0
        val session = PppSession(
            transport = object : PppTransport {
                override fun sendPppFrame(frame: ByteArray) {
                    sent += frame.copyOf()
                }
            },
            username = "vpn", password = "vpn",
            wantMppe = true,
            requireMsChapV2 = requireMsChapV2,
            onAuthenticated = { authenticatedCount++ },
            onIpConfig = { ipConfig = it },
            onIpPacket = { ipPackets += it },
            onClosed = { closedReasons += it },
        )

        fun protoOf(f: ByteArray): Int =
            ((f[0].toInt() and 0xff) shl 8) or (f[1].toInt() and 0xff)
        fun codeOf(f: ByteArray): Int = f[2].toInt() and 0xff
        fun idOf(f: ByteArray): Int = f[3].toInt() and 0xff
        fun lastSent(proto: Int, code: Int): ByteArray? =
            sent.lastOrNull { protoOf(it) == proto && codeOf(it) == code }
    }

    private fun frameOf(f: FakePpp, proto: Int, code: Int,
                        id: Int, data: ByteArray) =
        frame(proto, code, id, data)

    /** LCP up with the given peer auth option, our request Acked. */
    private fun lcpUp(f: FakePpp, authOption: ByteArray?) {
        f.session.start()
        var opts = option(1, byteArrayOf(0x05, 0xdc.toByte()))
        if (authOption != null) opts += authOption
        f.session.onFrame(frame(0xc021, 1, 10, opts))
        val ourReq = f.lastSent(0xc021, 1)!!
        f.session.onFrame(frame(0xc021, 2, f.idOf(ourReq),
            ByteArray(0)))
    }

    private val chap81 = option(3,
        byteArrayOf(0xc2.toByte(), 0x23, 0x81.toByte()))
    private val chapMd5 = option(3,
        byteArrayOf(0xc2.toByte(), 0x23, 0x05))
    private val papOpt = option(3,
        byteArrayOf(0xc0.toByte(), 0x23))

    /** MS-CHAPv2 auth completed; returns the MPPE keys. */
    private fun msChapAuth(f: FakePpp): MppeKeys {
        lcpUp(f, chap81)
        val authChallenge = ByteArray(16) { (it * 7 + 1).toByte() }
        f.session.onFrame(frame(0xc223, 1, 7,
            byteArrayOf(16) + authChallenge + "srv".toByteArray()))
        val resp = f.lastSent(0xc223, 2)!!
        val peerChallenge = resp.copyOfRange(7, 23)
        val ntResponse = resp.copyOfRange(31, 55)
        val s = MsChapV2.authenticatorResponse(
            "vpn", ntResponse, peerChallenge, authChallenge, "vpn")
        f.session.onFrame(frame(0xc223, 3, 7,
            "S=$s M=ok".toByteArray()))
        assertEquals(1, f.authenticatedCount)
        return MppeKeys("vpn", ntResponse)
    }

    /** CCP both directions Acked with the given peer terms. */
    private fun ccpUp(f: FakePpp, peerBits: ByteArray) {
        val ourReq = f.lastSent(0x80fd, 1)!!
        f.session.onFrame(frame(0x80fd, 2, f.idOf(ourReq),
            option(18, byteArrayOf(0x01, 0, 0, 0x40))))
        f.session.onFrame(frame(0x80fd, 1, 21,
            option(18, peerBits)))
    }

    private fun ipcpUp(f: FakePpp) {
        var req = f.lastSent(0x8021, 1)!!
        f.session.onFrame(frame(0x8021, 3, f.idOf(req),
            ipOption(3, "10.8.0.2") + ipOption(129, "8.8.8.8")))
        req = f.lastSent(0x8021, 1)!!
        f.session.onFrame(frame(0x8021, 2, f.idOf(req),
            ipOption(3, "10.8.0.2") + ipOption(129, "8.8.8.8")))
        f.session.onFrame(frame(0x8021, 1, 31,
            ipOption(3, "10.8.0.1")))
        assertNotNull(f.ipConfig)
    }

    // ---------- 1: SSTP hash bitmask ----------
    @Test fun sstpHashBitmaskIsFourthByte() {
        assertEquals(0x02, SstpClient.hashProtocolFromBitmask(
            byteArrayOf(0, 0, 0, 0x03) + ByteArray(32)))
        assertEquals(0x01, SstpClient.hashProtocolFromBitmask(
            byteArrayOf(0, 0, 0, 0x01) + ByteArray(32)))
        // Bit in the reserved third byte does NOT count.
        try {
            SstpClient.hashProtocolFromBitmask(
                byteArrayOf(0, 0, 0x03, 0) + ByteArray(32))
            fail("no valid bit must throw")
        } catch (e: IllegalStateException) {
            assertTrue(e.message!!.contains("بیت هش"))
        }
    }

    // ---------- 2+5: SSTP probe, no login, short packet drop ----------
    @Test fun sstpProbeCallConnectOnlyNoLogin() {
        val clientToServer = PipedOutputStream()
        val serverIn = PipedInputStream(clientToServer, 65536)
        val serverToClient = PipedOutputStream()
        val clientIn = PipedInputStream(serverToClient, 65536)
        val serverSaw = StringBuilder()
        val server = Thread {
            try {
                var last4 = ""
                while (last4 != "\r\n\r\n") {
                    val b = serverIn.read()
                    if (b < 0) return@Thread
                    serverSaw.append(b.toChar())
                    last4 = (last4 + b.toChar()).takeLast(4)
                }
                serverToClient.write(("HTTP/1.1 200 OK\r\n" +
                    "Content-Length: 18446744073709551615\r\n\r\n")
                    .toByteArray())
                serverToClient.flush()
                // Call Connect Request (14 bytes).
                val req = ByteArray(14)
                var read = 0
                while (read < req.size) {
                    val n = serverIn.read(req, read, req.size - read)
                    if (n < 0) return@Thread
                    read += n
                }
                serverSaw.append("|callconnect")
                // First a malformed length<4 packet (dropped),
                // then a valid Call Connect Ack.
                serverToClient.write(byteArrayOf(
                    0x10, 0x01, 0x00, 0x03))
                val nonce = ByteArray(32) { it.toByte() }
                val attrValue = byteArrayOf(0, 0, 0, 0x03) + nonce
                val attr = byteArrayOf(0, 4, 0,
                    (4 + attrValue.size).toByte()) + attrValue
                val body = byteArrayOf(0, 2, 0, 1) + attr
                val total = 4 + body.size
                serverToClient.write(byteArrayOf(0x10, 0x01,
                    (total shr 8).toByte(), total.toByte()) + body)
                serverToClient.flush()
                // Probe must disconnect without PPP/login:
                // next read hits EOF (client closed).
                val extra = serverIn.read()
                serverSaw.append("|eof=").append(extra)
            } catch (e: Exception) {
                serverSaw.append("|err=").append(e.message)
            }
        }
        server.isDaemon = true
        server.start()
        val client = SstpClient(
            host = "127.0.0.1", port = 443,
            username = "", password = "",
            streamFactory = { clientIn to clientToServer })
        client.probe(5_000)
        server.join(5_000)
        assertTrue(serverSaw.contains("SSTP_DUPLEX_POST"))
        assertTrue(serverSaw.contains("|callconnect"))
        assertTrue("no PPP after Call Connect: $serverSaw",
            serverSaw.contains("|eof=-1"))
        assertTrue(client.closed)
        // Ping classification in TestDesign.
        assertFalse(HandshakeTester.isFullConnectProtocol(
            Protocol.SSTP))
        // vc262: OpenConnect ping is the no-login
        // TLS/HTTP gate too; login only on connect.
        assertFalse(HandshakeTester.isFullConnectProtocol(
            Protocol.OPENCONNECT))
        assertEquals("پینگ SSTP",
            HandshakeTester.testLabelFa(Protocol.SSTP))
    }

    // ---------- 3: cancel before start ----------
    @Test fun cancelBeforeSocketStopsConnect() {
        val sstp = SstpClient(host = "127.0.0.1",
            username = "u", password = "p")
        sstp.close()
        try {
            sstp.connect(1_000)
            fail("closed SSTP must not connect")
        } catch (e: IllegalStateException) {
            assertTrue(e.message!!.contains("بسته"))
        }
        val l2tp = L2tpClient(host = "256.256.256.256",
            username = "u", password = "p", psk = "k")
        l2tp.close()
        try {
            l2tp.connect(1_000)
            fail("closed L2TP must not connect")
        } catch (e: IllegalStateException) {
            assertTrue(e.message!!.contains("بسته"))
        }
    }

    // ---------- 4: MPPE directions separate, unknown option,
    //                 late Nak guard, stateful ----------
    @Test fun ccpUnknownOptionRejectedMppeStillNegotiable() {
        val f = FakePpp()
        msChapAuth(f)
        // Peer CCP request with MPPE + unknown option 99.
        f.session.onFrame(frame(0x80fd, 1, 21,
            option(18, byteArrayOf(0x01, 0, 0, 0x40)) +
                option(99, byteArrayOf(1, 2))))
        val reject = f.lastSent(0x80fd, 4)
        assertNotNull("unknown CCP option must be Rejected", reject)
        // Reject carries only the unknown option.
        assertTrue(reject!!.copyOfRange(6, reject.size)
            .contentEquals(option(99, byteArrayOf(1, 2))))
        // Peer resends without it: Acked, MPPE receive set.
        f.session.onFrame(frame(0x80fd, 1, 22,
            option(18, byteArrayOf(0x01, 0, 0, 0x40))))
        assertNotNull(f.lastSent(0x80fd, 2))
    }

    @Test fun mppeSendReceiveTermsIndependent() {
        val f = FakePpp()
        val keys = msChapAuth(f)
        // Peer wants stateful 56-bit for ITS send (our receive);
        // our send stays stateless 128 (Acked as proposed).
        ccpUp(f, byteArrayOf(0x00, 0, 0, 0x80.toByte()))
        ipcpUp(f)
        // Outgoing: decryptable as stateless 128 send.
        val ip = ByteArray(20).also { it[0] = 0x45 } +
            "out".toByteArray()
        f.session.sendIpPacket(ip)
        val sentFrame = f.sent.last()
        assertEquals(0x00fd, f.protoOf(sentFrame))
        val decSend = MppeDirection(
            keys.initialSessionKey(true, 128), 128, true)
        val plain = decSend.decrypt(
            sentFrame.copyOfRange(2, sentFrame.size))!!
        assertTrue(plain.copyOfRange(2, plain.size)
            .contentEquals(ip))
        // Incoming: stateful 56 receive direction.
        val encRecv = MppeDirection(
            keys.initialSessionKey(false, 56), 56, false)
        val inner = byteArrayOf(0x00, 0x21) + ip
        f.session.onFrame(byteArrayOf(0x00, 0xfd.toByte()) +
            encRecv.encrypt(inner))
        assertEquals(1, f.ipPackets.size)
        // Late CCP Nak after Ack must not reprogram send.
        val ourReq = f.lastSent(0x80fd, 1)!!
        f.session.onFrame(frame(0x80fd, 3, f.idOf(ourReq),
            option(18, byteArrayOf(0x00, 0, 0, 0x20))))
        f.session.sendIpPacket(ip)
        val sent2 = f.sent.last()
        val plain2 = decSend.decrypt(
            sent2.copyOfRange(2, sent2.size))!!
        assertTrue(plain2.copyOfRange(2, plain2.size)
            .contentEquals(ip))
    }

    @Test fun mppeStatefulRoundTripAcrossRekey() {
        val keys = MppeKeys("vpn", ByteArray(24) { it.toByte() })
        val enc = MppeDirection(
            keys.initialSessionKey(true, 128), 128, false)
        val dec = MppeDirection(
            keys.initialSessionKey(true, 128), 128, false)
        for (i in 0 until 600) {
            val payload = byteArrayOf(0x00, 0x21) +
                "pkt-$i".toByteArray()
            val plain = dec.decrypt(enc.encrypt(payload))!!
            assertTrue(plain.contentEquals(payload))
        }
    }

    // ---------- 5: short control packets dropped ----------
    @Test fun shortControlPacketsDroppedNotCrash() {
        val f = FakePpp()
        f.session.start()
        // Declared length 2 (< 4) for LCP/CCP/IPCP/CHAP/PAP.
        for (proto in listOf(0xc021, 0x80fd, 0x8021,
                0xc223, 0xc023)) {
            f.session.onFrame(byteArrayOf(
                (proto shr 8).toByte(), proto.toByte(),
                1, 1, 0, 2))
        }
        assertFalse(f.session.closed)
        assertTrue(f.closedReasons.isEmpty())
    }

    // ---------- 6: IPCP Ack zero IP / Ack options ----------
    @Test fun ipcpAckZeroIpFailsImmediately() {
        val f = FakePpp()
        lcpUp(f, papOpt)
        val papReq = f.lastSent(0xc023, 1)!!
        f.session.onFrame(frame(0xc023, 2, f.idOf(papReq),
            ByteArray(0)))
        val req = f.lastSent(0x8021, 1)!!
        f.session.onFrame(frame(0x8021, 2, f.idOf(req),
            ipOption(3, "0.0.0.0")))
        assertTrue(f.session.closed)
        assertEquals(1, f.closedReasons.size)
        assertTrue(f.closedReasons[0].contains("آی‌پی نداد"))
        assertNull(f.ipConfig)
    }

    @Test fun ipcpAckOptionsAdopted() {
        val f = FakePpp()
        lcpUp(f, papOpt)
        val papReq = f.lastSent(0xc023, 1)!!
        f.session.onFrame(frame(0xc023, 2, f.idOf(papReq),
            ByteArray(0)))
        val req = f.lastSent(0x8021, 1)!!
        // Ack directly assigns IP/DNS (no Nak round).
        f.session.onFrame(frame(0x8021, 2, f.idOf(req),
            ipOption(3, "10.9.0.5") + ipOption(129, "1.1.1.1")))
        f.session.onFrame(frame(0x8021, 1, 31,
            ipOption(3, "10.9.0.1")))
        assertEquals("10.9.0.5", f.ipConfig!!.localIp)
        assertEquals("1.1.1.1", f.ipConfig!!.dns1)
    }

    // ---------- 7: SSTP MS-CHAPv2 only ----------
    @Test fun sstpRefusesPapMd5AndNoAuth() {
        // PAP: Nak toward MS-CHAPv2, never Ack.
        val f1 = FakePpp(requireMsChapV2 = true)
        f1.session.start()
        f1.session.onFrame(frame(0xc021, 1, 10,
            option(1, byteArrayOf(0x05, 0xdc.toByte())) + papOpt))
        assertNotNull("PAP must be Nak'd for SSTP",
            f1.lastSent(0xc021, 3))
        assertNull(f1.lastSent(0xc021, 2))
        // CHAP-MD5: Nak too.
        val f2 = FakePpp(requireMsChapV2 = true)
        f2.session.start()
        f2.session.onFrame(frame(0xc021, 1, 10,
            option(1, byteArrayOf(0x05, 0xdc.toByte())) + chapMd5))
        assertNotNull(f2.lastSent(0xc021, 3))
        assertNull(f2.lastSent(0xc021, 2))
        // No auth at all: explicit Persian failure.
        val f3 = FakePpp(requireMsChapV2 = true)
        lcpUp(f3, null)
        assertTrue(f3.session.closed)
        assertTrue(f3.closedReasons[0].contains("MS-CHAPv2"))
        assertEquals(0, f3.authenticatedCount)
        // L2TP mode (require=false) still accepts PAP.
        val f4 = FakePpp(requireMsChapV2 = false)
        lcpUp(f4, papOpt)
        assertNotNull(f4.lastSent(0xc023, 1))
    }

    // ---------- 8: SSTP trickle packet deadline ----------
    @Test fun sstpTricklePacketHitsDeadline() {
        val clientToServer = PipedOutputStream()
        val serverIn = PipedInputStream(clientToServer, 65536)
        val serverToClient = PipedOutputStream()
        val clientIn = PipedInputStream(serverToClient, 65536)
        val server = Thread {
            try {
                var last4 = ""
                while (last4 != "\r\n\r\n") {
                    val b = serverIn.read()
                    if (b < 0) return@Thread
                    last4 = (last4 + b.toChar()).takeLast(4)
                }
                serverToClient.write(("HTTP/1.1 200 OK\r\n" +
                    "Content-Length: 18446744073709551615\r\n\r\n")
                    .toByteArray())
                serverToClient.flush()
                val req = ByteArray(14)
                var read = 0
                while (read < req.size) {
                    val n = serverIn.read(req, read, req.size - read)
                    if (n < 0) return@Thread
                    read += n
                }
                val nonce = ByteArray(32)
                val attrValue = byteArrayOf(0, 0, 0, 0x03) + nonce
                val attr = byteArrayOf(0, 4, 0,
                    (4 + attrValue.size).toByte()) + attrValue
                val body = byteArrayOf(0, 2, 0, 1) + attr
                val total = 4 + body.size
                serverToClient.write(byteArrayOf(0x10, 0x01,
                    (total shr 8).toByte(), total.toByte()) + body)
                serverToClient.flush()
                // Trickle one PPP data packet byte by byte,
                // slower than the per-packet deadline.
                val pkt = byteArrayOf(0x10, 0x00, 0x00, 0x14) +
                    ByteArray(16) { 0x45 }
                for (b in pkt) {
                    serverToClient.write(b.toInt())
                    serverToClient.flush()
                    Thread.sleep(120)
                }
            } catch (e: Exception) { }
        }
        server.isDaemon = true
        server.start()
        val client = SstpClient(
            host = "127.0.0.1", port = 443,
            username = "vpn", password = "vpn",
            streamFactory = { clientIn to clientToServer },
            packetDeadlineMs = 300)
        val start = System.currentTimeMillis()
        try {
            client.connect(20_000)
            fail("trickle must hit the packet deadline")
        } catch (e: Exception) {
            assertTrue(e.message!!.contains("کامل نفرستاد"))
        }
        assertTrue("deadline, not connect timeout",
            System.currentTimeMillis() - start < 10_000)
    }

    // ---------- 9: quick-mode choice validation ----------
    private fun espSaBody(transforms: List<ByteArray>,
                          spi: Int = 0x11223344): ByteArray {
        fun u16(v: Int) = byteArrayOf((v shr 8).toByte(), v.toByte())
        fun u32(v: Int) = byteArrayOf((v shr 24).toByte(),
            (v shr 16).toByte(), (v shr 8).toByte(), v.toByte())
        fun payload(next: Int, body: ByteArray) =
            byteArrayOf(next.toByte(), 0) + u16(4 + body.size) + body
        var chain = ByteArray(0)
        transforms.forEachIndexed { i, t ->
            chain += payload(
                if (i == transforms.lastIndex) 0 else 3, t)
        }
        val proposal = byteArrayOf(1, 3, 4,
            transforms.size.toByte()) + u32(spi) + chain
        return u32(1) + u32(1) + payload(0, proposal)
    }

    private fun espTransform(num: Int, id: Int, keyBits: Int,
                             encap: Int, auth: Int,
                             lifetime: Int? = 3600): ByteArray {
        fun u16(v: Int) = byteArrayOf((v shr 8).toByte(), v.toByte())
        fun attr(type: Int, v: Int) = u16(0x8000 or type) + u16(v)
        var attrs = attr(1, 1)
        if (lifetime != null) {
            attrs += u16(2) + u16(4) +
                byteArrayOf((lifetime shr 24).toByte(),
                    (lifetime shr 16).toByte(),
                    (lifetime shr 8).toByte(), lifetime.toByte())
        }
        attrs += attr(4, encap) + attr(5, auth)
        if (keyBits > 0) attrs += attr(6, keyBits)
        return byteArrayOf(num.toByte(), id.toByte(), 0, 0) + attrs
    }

    @Test fun quickModeChoiceValidated() {
        val offered = listOf(
            L2tpClient.Companion.OfferedEsp(1, 12, 128, 2),
            L2tpClient.Companion.OfferedEsp(2, 12, 256, 2),
            L2tpClient.Companion.OfferedEsp(5, 3, 192, 2))
        val ok = L2tpClient.parseChosenEspTransform(
            espSaBody(listOf(espTransform(2, 12, 256, 4, 2))),
            offered)
        assertEquals(256, ok.keyBits)
        assertEquals(4, ok.encapMode)
        assertEquals(3600, ok.lifetimeSec)
        // Two transforms: invalid.
        try {
            L2tpClient.parseChosenEspTransform(espSaBody(listOf(
                espTransform(1, 12, 128, 4, 2),
                espTransform(2, 12, 256, 4, 2))), offered)
            fail("two transforms must throw")
        } catch (e: IllegalStateException) { }
        // Not offered (AES-192): invalid.
        try {
            L2tpClient.parseChosenEspTransform(espSaBody(listOf(
                espTransform(1, 12, 192, 4, 2))), offered)
            fail("unoffered transform must throw")
        } catch (e: IllegalStateException) { }
        // Tunnel-mode encap: invalid.
        try {
            L2tpClient.parseChosenEspTransform(espSaBody(listOf(
                espTransform(1, 12, 128, 1, 2))), offered)
            fail("non-UDP encap must throw")
        } catch (e: IllegalStateException) { }
        // Zero lifetime: invalid.
        try {
            L2tpClient.parseChosenEspTransform(espSaBody(listOf(
                espTransform(1, 12, 128, 4, 2, lifetime = 0))),
                offered)
            fail("zero lifetime must throw")
        } catch (e: IllegalStateException) { }
    }

    // ---------- 10: L2TP control validation / Nr ----------
    @Test fun l2tpParseValidatesTunnelSessionLength() {
        fun u16(v: Int) = byteArrayOf((v shr 8).toByte(), v.toByte())
        fun avp(type: Int, value: ByteArray): ByteArray {
            val len = 6 + value.size
            return u16(0x8000 or len) + u16(0) + u16(type) + value
        }
        val body = avp(0, u16(6)) // HELLO
        val total = 12 + body.size
        val hello = u16(0xc802) + u16(total) + u16(111) +
            u16(0) + u16(5) + u16(3) + body
        val parsed = L2tpClient.parseL2tpPacket(hello, 111, 222)
        assertNotNull(parsed)
        assertEquals(0, parsed!!.sessionId)
        assertEquals(5, parsed.ns)
        // Wrong tunnel: dropped.
        assertNull(L2tpClient.parseL2tpPacket(hello, 999, 222))
        // Length beyond datagram: dropped.
        val badLen = hello.copyOf()
        badLen[3] = (total + 10).toByte()
        assertNull(L2tpClient.parseL2tpPacket(badLen, 111, 222))
        // Data for another session: dropped.
        val data = u16(0x0002) + u16(111) + u16(333) +
            byteArrayOf(0x45, 0, 0, 20)
        assertNull(L2tpClient.parseL2tpPacket(data, 111, 222))
        val goodData = u16(0x0002) + u16(111) + u16(222) +
            byteArrayOf(0x45, 0, 0, 20)
        assertNotNull(L2tpClient.parseL2tpPacket(goodData, 111, 222))
    }

    @Test fun l2tpNrOnlyForExpectedNs() {
        assertEquals(1, L2tpClient.l2tpNrAfter(0, 0, false))
        // Duplicate: no move.
        assertEquals(1, L2tpClient.l2tpNrAfter(1, 0, false))
        // Future (gap): no ack of missing messages.
        assertEquals(1, L2tpClient.l2tpNrAfter(1, 5, false))
        // ZLB: no move.
        assertEquals(1, L2tpClient.l2tpNrAfter(1, 1, true))
        assertEquals(0, L2tpClient.l2tpNrAfter(0xffff, 0xffff, false))
    }

    // ---------- 11: MPPE C=0 + old duplicate ----------
    @Test fun mppeClearPacketAdvancesCount() {
        val keys = MppeKeys("vpn", ByteArray(24) { it.toByte() })
        val enc = MppeDirection(
            keys.initialSessionKey(true, 128), 128, true)
        val dec = MppeDirection(
            keys.initialSessionKey(true, 128), 128, true)
        val p0 = byteArrayOf(0x00, 0x21) + "zero".toByteArray()
        val p1 = byteArrayOf(0x00, 0x21) + "one".toByteArray()
        val p2 = byteArrayOf(0x00, 0x21) + "two".toByteArray()
        val f0 = enc.encrypt(p0)
        val f1 = enc.encrypt(p1)
        val f2 = enc.encrypt(p2)
        // Deliver f0 as clear (C bit cleared, payload plain):
        // receiver must still advance count + rekey.
        val clear0 = byteArrayOf(f0[0],
            (f0[1].toInt() and 0xef).toByte()) + p0
        // f0 header high byte carries A/C bits; clear C (0x10).
        clear0[0] = (f0[0].toInt() and 0xef).toByte()
        assertTrue(dec.decrypt(clear0)!!.contentEquals(p0))
        assertTrue(dec.decrypt(f1)!!.contentEquals(p1))
        // Old duplicate (f0 again, encrypted form): dropped,
        // and the schedule is NOT desynced for f2.
        assertNull(dec.decrypt(f0))
        assertTrue(dec.decrypt(f2)!!.contentEquals(p2))
    }

    // ---------- 12: LCP malformed auth / terms after Ack ----------
    @Test fun lcpMalformedAuthRejectedNotAcked() {
        val f = FakePpp()
        f.session.start()
        // CHAP option without algorithm byte.
        val badAuth = option(3, byteArrayOf(0xc2.toByte(), 0x23))
        f.session.onFrame(frame(0xc021, 1, 10,
            option(1, byteArrayOf(0x05, 0xdc.toByte())) + badAuth))
        val reject = f.lastSent(0xc021, 4)
        assertNotNull("malformed auth must be Rejected", reject)
        assertNull("malformed auth must not be Acked",
            f.lastSent(0xc021, 2))
        // Auth terms were not applied: a CHAP challenge now
        // is unsolicited and gets no response.
        val before = f.sent.size
        f.session.onFrame(frame(0xc223, 1, 7,
            byteArrayOf(16) + ByteArray(16) + "srv".toByteArray()))
        assertEquals(before, f.sent.size)
    }

    // ---------- 13: non-IPv4 from TUN dropped ----------
    @Test fun nonIpv4FromTunDropped() {
        val f = FakePpp()
        lcpUp(f, papOpt)
        val papReq = f.lastSent(0xc023, 1)!!
        f.session.onFrame(frame(0xc023, 2, f.idOf(papReq),
            ByteArray(0)))
        ipcpUp(f)
        val before = f.sent.size
        val v6 = ByteArray(40).also { it[0] = 0x60 }
        f.session.sendIpPacket(v6)
        assertEquals("IPv6 must not be labelled IPv4",
            before, f.sent.size)
        val v4 = ByteArray(20).also { it[0] = 0x45 }
        f.session.sendIpPacket(v4)
        assertEquals(before + 1, f.sent.size)
    }

    // ---------- 14: MPPE nesting + close once ----------
    @Test fun mppeNestingDepthLimited() {
        val f = FakePpp()
        val keys = msChapAuth(f)
        ccpUp(f, byteArrayOf(0x01, 0, 0, 0x40))
        ipcpUp(f)
        val ip = ByteArray(20).also { it[0] = 0x45 } +
            "deep".toByteArray()
        var plain = byteArrayOf(0x00, 0x21) + ip
        // Wrap 6 layers; layer i (0=outermost) must carry
        // coherency count i for the single receiver schedule.
        for (layer in 5 downTo 0) {
            val enc = MppeDirection(
                keys.initialSessionKey(false, 128), 128, true)
            repeat(layer) { enc.encrypt(byteArrayOf(0, 0x21, 0x45)) }
            val payload = enc.encrypt(plain)
            plain = byteArrayOf(0x00, 0xfd.toByte()) + payload
        }
        f.session.onFrame(plain)
        assertTrue("deeply nested MPPE must be dropped",
            f.ipPackets.isEmpty())
        assertFalse(f.session.closed)
    }

    @Test fun closeAndFailNotifyOnce() {
        val f = FakePpp()
        f.session.start()
        val threads = (1..8).map {
            Thread { f.session.close("bye") }
        }
        threads.forEach { it.start() }
        threads.forEach { it.join() }
        f.session.close("again")
        assertEquals(1, f.closedReasons.size)
    }

    // ---------- 15: TestDesign ----------
    @Test fun errorKindAndLevelStructured() {
        assertEquals(TestErrorKind.Timeout,
            HandshakeResult(false, null, "Timeout").errorKind)
        assertEquals(TestErrorKind.Timeout,
            HandshakeResult(false, null, "سرور جواب نداد").errorKind)
        assertEquals(TestErrorKind.Rejected,
            HandshakeResult(false, null, "ورود رد شد").errorKind)
        assertEquals(TestErrorKind.Failed,
            HandshakeResult(false, null, "کانفیگ ناقصه").errorKind)
        assertNull(HandshakeResult(true, 5, "ok").errorKind)
        assertEquals(TestLevel.HANDSHAKE,
            HandshakeResult(true, 5, "ok").level)
        // OpenConnect fallback probe is HANDSHAKE level.
        val r = HandshakeTester.openConnectProbe(
            "127.0.0.1", 1, 1_000)
        assertFalse(r.ok)
        assertEquals(TestLevel.HANDSHAKE, r.level)
    }

    @Test fun loginGateTryAcquireWithTimeout() {
        var acquired = 0
        try {
            repeat(4) {
                assertTrue(HandshakeTester
                    .acquireFullConnectGate(1_000))
                acquired++
            }
            val start = System.currentTimeMillis()
            assertFalse("5th login must time out, not park",
                HandshakeTester.acquireFullConnectGate(150))
            assertTrue(System.currentTimeMillis() - start < 3_000)
        } finally {
            repeat(acquired) {
                HandshakeTester.releaseFullConnectGate()
            }
        }
    }

    @Test fun openVpnRemoteBudgetSplitsOverallDeadline() {
        assertEquals(4_000,
            HandshakeTester.openVpnRemoteBudgetMs(4_000, 1))
        assertEquals(1_000,
            HandshakeTester.openVpnRemoteBudgetMs(4_000, 4))
        assertEquals(3_000,
            HandshakeTester.openVpnRemoteBudgetMs(3_000, 1))
    }

    @Test fun dnsResolveCachedWithDeadline() {
        HandshakeTester.clearDnsCacheForTest()
        val calls = AtomicInteger(0)
        HandshakeTester.dnsResolverOverride = { _, _ ->
            calls.incrementAndGet()
            InetAddress.getByName("127.0.0.1")
        }
        try {
            val a = HandshakeTester.resolveCached(
                "example.invalid", 1_000)
            val b = HandshakeTester.resolveCached(
                "example.invalid", 1_000)
            assertEquals(a, b)
            assertEquals("second resolve must hit cache",
                1, calls.get())
            // Stuck resolver hits the deadline.
            HandshakeTester.dnsResolverOverride = { _, _ ->
                Thread.sleep(5_000)
                InetAddress.getByName("127.0.0.1")
            }
            val start = System.currentTimeMillis()
            try {
                HandshakeTester.resolveCached(
                    "stuck.invalid", 200)
                fail("stuck DNS must time out")
            } catch (e: IllegalStateException) {
                assertEquals("Timeout", e.message)
            }
            assertTrue(System.currentTimeMillis() - start < 3_000)
        } finally {
            HandshakeTester.dnsResolverOverride = null
            HandshakeTester.clearDnsCacheForTest()
        }
    }
}
