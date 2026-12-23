package app.kaveh.vpn

import app.kaveh.vpn.core.OpenConnectAuthForm
import app.kaveh.vpn.core.OpenVpnProfile
import app.kaveh.vpn.core.Protocol
import app.kaveh.vpn.core.ServerConfig
import app.kaveh.vpn.core.X25519
import app.kaveh.vpn.core.ppp.L2tpClient
import app.kaveh.vpn.core.ppp.MppeKeys
import app.kaveh.vpn.core.ppp.MsChapV2
import app.kaveh.vpn.core.ppp.PppIpConfig
import app.kaveh.vpn.core.ppp.PppSession
import app.kaveh.vpn.core.ppp.PppTransport
import app.kaveh.vpn.core.ppp.SstpClient
import app.kaveh.vpn.core.wg.AwgParams
import app.kaveh.vpn.core.wg.WgInitiator
import app.kaveh.vpn.core.wg.WgTransport
import app.kaveh.vpn.core.wg.WgTransportKeys
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.SocketTimeoutException

/**
 * Engine audit round (L2TP/SSTP/PPP/OpenConnect/OpenVPN/
 * WireGuard/AmneziaWG): MPPE client-direction keys, PPP
 * malformed/duplicate options, CCP Ack validation + MPPE
 * reserved bits + CCP retransmit after IPCP, SSTP strict
 * control parse + mid-packet timeout, L2TP ZLB ack IDs /
 * vendor AVPs / ESP UDP validation / phase-1 choice by
 * transform number / IKE reply shape, AWG H overlap + CPA
 * plain check, WG transport IHL, OpenVPN profile injection,
 * OpenConnect auth-form field assignment.
 */
class EngineAuditFixTest {

    private fun hex(s: String): ByteArray =
        ByteArray(s.length / 2) {
            s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

    private fun ByteArray.toHex(): String =
        joinToString("") { "%02x".format(it) }

    // ---------- MPPE direction (critical) ----------

    @Test fun mppeKeysAreClientDirection() {
        // RFC 3079 sample NT response; the RFC's own sample
        // derivations pass IsServer=TRUE, so its
        // SendStartKey128 is our RECEIVE key.
        val keys = MppeKeys("clientPass",
            hex("82309ecd8d708b5ea08faa3981cd83544233114a3d85d6df"))
        assertEquals("d5f0e9521e3ea9589645e86051c82226",
            keys.masterSendKey.toHex())
        assertEquals("8b7cdc149b993a1ba118cb153f56dccb",
            keys.masterReceiveKey.toHex())
        // SSTP HLAK = clientSend | clientReceive.
        assertArrayEquals(
            keys.masterSendKey + keys.masterReceiveKey,
            keys.hlak())
        assertFalse(keys.masterSendKey.contentEquals(
            keys.masterReceiveKey))
    }

    // ---------- PPP fake ----------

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

    private class FakePpp {
        val sent = mutableListOf<ByteArray>()
        var ipConfig: PppIpConfig? = null
        var authenticatedCount = 0
        val session = PppSession(
            transport = object : PppTransport {
                override fun sendPppFrame(frame: ByteArray) {
                    sent += frame.copyOf()
                }
            },
            username = "vpn", password = "vpn",
            wantMppe = true,
            onAuthenticated = { authenticatedCount++ },
            onIpConfig = { ipConfig = it },
        )
        fun protoOf(f: ByteArray): Int =
            ((f[0].toInt() and 0xff) shl 8) or (f[1].toInt() and 0xff)
        fun codeOf(f: ByteArray): Int = f[2].toInt() and 0xff
        fun idOf(f: ByteArray): Int = f[3].toInt() and 0xff
        fun lastSent(proto: Int, code: Int): ByteArray? =
            sent.lastOrNull { protoOf(it) == proto && codeOf(it) == code }
        fun countSent(proto: Int, code: Int): Int =
            sent.count { protoOf(it) == proto && codeOf(it) == code }
    }

    private val chap81 = option(3,
        byteArrayOf(0xc2.toByte(), 0x23, 0x81.toByte()))
    private val papOpt = option(3,
        byteArrayOf(0xc0.toByte(), 0x23))

    private fun msChapAuth(f: FakePpp) {
        f.session.start()
        val opts = option(1, byteArrayOf(0x05, 0xdc.toByte())) + chap81
        f.session.onFrame(frame(0xc021, 1, 10, opts))
        val ourReq = f.lastSent(0xc021, 1)!!
        f.session.onFrame(frame(0xc021, 2, f.idOf(ourReq),
            ByteArray(0)))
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
    }

    @Test fun lcpMalformedOptionDroppedNotAcked() {
        val f = FakePpp()
        f.session.start()
        val before = f.sent.size
        // MRU option, then a truncated auth option claiming
        // length 10 with only 2 bytes present.
        val data = option(1, byteArrayOf(0x05, 0xdc.toByte())) +
            byteArrayOf(3, 10, 0xc2.toByte(), 0x23)
        f.session.onFrame(frame(0xc021, 1, 10, data))
        val replies = f.sent.drop(before)
        assertTrue("malformed LCP request must get no reply",
            replies.isEmpty())
    }

    @Test fun lcpDuplicateAuthOptionRejectedNotAcked() {
        val f = FakePpp()
        f.session.start()
        val data = option(1, byteArrayOf(0x05, 0xdc.toByte())) +
            papOpt + chap81
        f.session.onFrame(frame(0xc021, 1, 10, data))
        val reply = f.sent.last()
        assertEquals(0xc021, f.protoOf(reply))
        assertEquals("duplicate auth must be Configure-Reject",
            4, f.codeOf(reply))
        assertEquals(10, f.idOf(reply))
    }

    @Test fun ccpAckWithoutMppeOptionDoesNotSettle() {
        val f = FakePpp()
        msChapAuth(f)
        val ccpReq = f.lastSent(0x80fd, 1)!!
        // Ack with NO options confirms nothing.
        f.session.onFrame(frame(0x80fd, 2, f.idOf(ccpReq),
            ByteArray(0)))
        assertNull("IPCP must not start on an empty CCP Ack",
            f.lastSent(0x8021, 1))
        // A well-formed Ack with the MPPE option settles it.
        f.session.onFrame(frame(0x80fd, 2, f.idOf(ccpReq),
            option(18, byteArrayOf(0x01, 0, 0, 0x40))))
        assertNotNull(f.lastSent(0x8021, 1))
    }

    @Test fun mppeReservedAndMultipleStrengthBitsNakd() {
        for (bits in listOf(
            byteArrayOf(0x01, 0, 0, 0x41), // S + C (MPPC)
            byteArrayOf(0x01, 0, 0, 0x50), // S + D (obsolete)
            byteArrayOf(0x01, 0, 0, 0x60), // S + L (two strengths)
            byteArrayOf(0x03, 0, 0, 0x40), // reserved first octet
        )) {
            val f = FakePpp()
            msChapAuth(f)
            f.session.onFrame(frame(0x80fd, 1, 21,
                option(18, bits)))
            val reply = f.sent.last()
            assertEquals(0x80fd, f.protoOf(reply))
            assertEquals("bits ${bits.toHex()} must be Nak'd",
                3, f.codeOf(reply))
        }
    }

    @Test fun ccpRequestRetransmittedAfterIpcpUp() {
        val f = FakePpp()
        msChapAuth(f)
        assertEquals(1, f.countSent(0x80fd, 1))
        // Peer jumps straight to IPCP; our CCP Ack never comes.
        f.session.onFrame(frame(0x8021, 1, 31,
            ipOption(3, "10.8.0.1")))
        var req = f.lastSent(0x8021, 1)!!
        f.session.onFrame(frame(0x8021, 3, f.idOf(req),
            ipOption(3, "10.8.0.2")))
        req = f.lastSent(0x8021, 1)!!
        f.session.onFrame(frame(0x8021, 2, f.idOf(req),
            ipOption(3, "10.8.0.2")))
        assertNotNull(f.ipConfig)
        // tick after IPCP up must still resend the CCP request.
        f.session.tick(System.currentTimeMillis() + 10_000)
        assertEquals(2, f.countSent(0x80fd, 1))
    }

    // ---------- SSTP ----------

    @Test fun sstpControlBodyStrict() {
        val good = byteArrayOf(0, 2, 0, 1, 0, 4, 0, 8, 1, 2, 3, 4)
        val (type, attrs) = SstpClient.parseControlBody(good)
        assertEquals(2, type)
        assertEquals(1, attrs.size)
        for (bad in listOf(
            byteArrayOf(0, 2, 0, 1, 0, 4, 0, 40, 1, 2), // truncated
            byteArrayOf(0, 2, 0, 2, 0, 4, 0, 8, 1, 2, 3, 4), // count
            good + byteArrayOf(9), // trailing
            byteArrayOf(0, 2, 0, 1, 0, 4, 0, 3, 1), // attrLen < 4
        )) {
            try {
                SstpClient.parseControlBody(bad)
                fail("malformed control body must throw")
            } catch (e: IllegalStateException) { }
        }
    }

    @Test fun sstpProbeSurvivesMidPacketTimeoutAndDataPacket() {
        val http = ("HTTP/1.1 200 OK\r\n" +
            "Content-Length: 18446744073709551615\r\n\r\n")
            .toByteArray()
        // A data packet before the Ack (must be dropped),
        // then the Call Connect Ack with crypto binding.
        val dataPkt = byteArrayOf(0x10, 0x00, 0x00, 0x08, 1, 2, 3, 4)
        val binding = byteArrayOf(0, 0, 0, 0x02) + ByteArray(32) { 7 }
        val ackBody = byteArrayOf(0, 2, 0, 1, 0, 4, 0, 40) + binding
        val ack = byteArrayOf(0x10, 0x01, 0x00,
            (4 + ackBody.size).toByte()) + ackBody
        val all = http + dataPkt + ack
        val throwAt = http.size + dataPkt.size + 10 // mid-Ack
        val input = object : InputStream() {
            var pos = 0
            var thrown = false
            override fun read(): Int =
                if (pos >= all.size) -1
                else all[pos++].toInt() and 0xff
            override fun read(b: ByteArray, off: Int,
                              len: Int): Int {
                if (!thrown && pos >= throwAt) {
                    thrown = true
                    throw SocketTimeoutException("split record")
                }
                if (pos >= all.size) return -1
                var n = minOf(len, all.size - pos)
                if (!thrown && pos < throwAt)
                    n = minOf(n, throwAt - pos)
                all.copyInto(b, off, pos, pos + n)
                pos += n
                return n
            }
        }
        val client = SstpClient(
            host = "example.com", username = "u", password = "p",
            streamFactory = { input to ByteArrayOutputStream() })
        client.probe(5_000) // must not throw
    }

    // ---------- L2TP ----------

    @Test fun l2tpAckPacketCarriesPeerIds() {
        val pkt = L2tpClient.l2tpAckPacket(222, 333, 5, 7)
        assertEquals(12, pkt.size)
        fun u16(off: Int) = ((pkt[off].toInt() and 0xff) shl 8) or
            (pkt[off + 1].toInt() and 0xff)
        assertEquals(0xc802, u16(0))
        assertEquals(222, u16(4)) // peer tunnel, not 0
        assertEquals(333, u16(6)) // peer session
        assertEquals(5, u16(8))
        assertEquals(7, u16(10))
    }

    @Test fun l2tpVendorAvpCannotSpoofStandardAvp() {
        fun u16(v: Int) = byteArrayOf(
            (v shr 8).toByte(), v.toByte())
        fun avp(vendor: Int, type: Int, value: ByteArray): ByteArray {
            val len = 6 + value.size
            return u16(0x8000 or len) + u16(vendor) + u16(type) + value
        }
        val body = avp(0, 0, u16(2)) +
            avp(1234, 9, u16(999)) + // vendor "tunnel id"
            avp(0, 9, u16(222))
        val total = 12 + body.size
        val pkt = u16(0xc802) + u16(total) + u16(111) + u16(0) +
            u16(0) + u16(0) + body
        val parsed = L2tpClient.parseL2tpPacket(pkt, 111, 0)!!
        val tunnelIds = parsed.avps.filter { it.first == 9 }
            .map { ((it.second[0].toInt() and 0xff) shl 8) or
                (it.second[1].toInt() and 0xff) }
        assertEquals(listOf(222), tunnelIds)
    }

    @Test fun espUdpPayloadValidation() {
        fun u16(v: Int) = byteArrayOf(
            (v shr 8).toByte(), v.toByte())
        val udp = u16(1701) + u16(1701) + u16(11) + u16(0) +
            "abc".toByteArray()
        val plain = udp + byteArrayOf(1, 2, 3, 4, 5, 5, 17)
        assertArrayEquals("abc".toByteArray(),
            L2tpClient.espUdpPayload(plain))
        // Wrong destination port.
        val badPort = u16(1701) + u16(9999) + u16(11) + u16(0) +
            "abc".toByteArray() + byteArrayOf(1, 2, 3, 4, 5, 5, 17)
        assertNull(L2tpClient.espUdpPayload(badPort))
        // UDP length shorter than the datagram.
        val badLen = u16(1701) + u16(1701) + u16(8) + u16(0) +
            "abc".toByteArray() + byteArrayOf(1, 2, 3, 4, 5, 5, 17)
        assertNull(L2tpClient.espUdpPayload(badLen))
        // Corrupt padding byte.
        val badPad = udp + byteArrayOf(1, 2, 9, 4, 5, 5, 17)
        assertNull(L2tpClient.espUdpPayload(badPad))
    }

    @Test fun phase1ChoiceByTransformNumber() {
        fun u16(v: Int) = byteArrayOf(
            (v shr 8).toByte(), v.toByte())
        fun u32(v: Int) = byteArrayOf(
            (v shr 24).toByte(), (v shr 16).toByte(),
            (v shr 8).toByte(), v.toByte())
        fun payload(next: Int, body: ByteArray) =
            byteArrayOf(next.toByte(), 0) + u16(4 + body.size) + body
        fun attr(type: Int, value: Int) =
            u16(0x8000 or type) + u16(value)
        fun saBody(num: Int, attrs: ByteArray): ByteArray {
            val transform = byteArrayOf(num.toByte(), 1, 0, 0) + attrs
            val proposal = byteArrayOf(1, 1, 0, 1) +
                payload(0, transform)
            return u32(1) + u32(1) + payload(0, proposal)
        }
        // Transform 2 = AES-128/SHA1/g14, key-length attribute
        // omitted: must still be 128, not our 256 default.
        val choice = L2tpClient.parseChosenPhase1Transform(
            saBody(2, attr(1, 7) + attr(2, 2) + attr(3, 1) +
                attr(4, 14)))
        assertEquals(7, choice.encrAlg)
        assertEquals(128, choice.keyLenBits)
        assertEquals(2, choice.hashAlg)
        assertEquals(14, choice.dhGroup)
        // Live 2026-12-23: a responder renumbered its choice
        // to transform 1 but stated AES-128/SHA1 in the
        // attributes (type 2 hash != our transform 1). The
        // attributes are authoritative for a supported combo.
        val renumbered = L2tpClient.parseChosenPhase1Transform(
            saBody(1, attr(1, 7) + attr(2, 2) + attr(3, 1) +
                attr(4, 14) + attr(14, 128)))
        assertEquals(128, renumbered.keyLenBits)
        assertEquals(2, renumbered.hashAlg)
        // Unsupported combination still throws.
        try {
            L2tpClient.parseChosenPhase1Transform(
                saBody(9, attr(1, 2) + attr(2, 2) + attr(4, 14)))
            fail("unsupported combo must throw")
        } catch (e: IllegalStateException) { }
        // Malformed SA.
        try {
            L2tpClient.parseChosenPhase1Transform(ByteArray(4))
            fail("short SA must throw")
        } catch (e: IllegalStateException) { }
    }

    @Test fun ikeReplyShapeCheck() {
        val msg = ByteArray(28)
        msg[16] = 1; msg[18] = 2; msg[19] = 0
        assertTrue(L2tpClient.isExpectedIkeReply(
            msg, 2, 1, encrypted = false))
        assertFalse(L2tpClient.isExpectedIkeReply(
            msg, 2, 1, encrypted = true))
        assertFalse(L2tpClient.isExpectedIkeReply(
            msg, 2, 4, encrypted = false))
        assertFalse(L2tpClient.isExpectedIkeReply(
            ByteArray(10), 2, 1, encrypted = false))
    }

    // ---------- WireGuard / AmneziaWG ----------

    @Test fun awgOverlapAndPlainCpa() {
        assertNull(AwgParams().validate())
        assertTrue(AwgParams().isPlainWireGuard)
        // H2 = 1 overlaps the default H1 = 1.
        assertNotNull(AwgParams(h2 = 1L..1L).validate())
        assertNotNull(AwgParams(h2 = 1L..10L).validate())
        // CPA alone is not plain WireGuard.
        assertFalse(AwgParams(contentPadding = 1..10)
            .isPlainWireGuard)
    }

    @Test fun wgTransportRejectsBadIhl() {
        val key = ByteArray(32) { 3 }
        val idx = byteArrayOf(1, 2, 3, 4)
        val keys = WgTransportKeys(key, key, idx, idx)
        val bad = ByteArray(20)
        bad[0] = 0x4f // version 4, IHL 60 > total length 20
        bad[3] = 20
        val t1 = WgTransport(keys)
        assertNull(t1.decryptPacket(t1.encryptPacket(bad)))
        val good = ByteArray(20)
        good[0] = 0x45
        good[3] = 20
        val t2 = WgTransport(keys)
        assertArrayEquals(good,
            t2.decryptPacket(t2.encryptPacket(good)))
    }

    @Test fun wgInitiatorResponseBeforeInitiation() {
        val (priv, pub) = X25519.generateKeyPair()
        val (_, peer) = X25519.generateKeyPair()
        val init = WgInitiator(priv, pub, peer)
        assertNull(init.processResponse(ByteArray(92)))
    }

    // ---------- OpenVPN profile ----------

    private fun ovpnConfig(
        raw: String, params: Map<String, String>): ServerConfig =
        ServerConfig("x", "x", Protocol.OPENVPN,
            "example.com", 1194, raw = raw, params = params)

    @Test fun openVpnCredentialCannotCloseAuthBlock() {
        val raw = "client\ndev tun\nremote example.com 1194\n" +
            "<ca>\n-----BEGIN CERTIFICATE-----\nabc\n" +
            "-----END CERTIFICATE-----\n</ca>\n"
        val profile = OpenVpnProfile.build(ovpnConfig(raw, mapOf(
            "username" to "</auth-user-pass>",
            "password" to "management 127.0.0.1 1234")))
        assertEquals(1,
            profile.split("</auth-user-pass>").size - 1)
        // The password stays inside the auth block.
        val authBlock = profile.substringAfter("<auth-user-pass>")
        assertTrue(authBlock.contains("management 127.0.0.1 1234"))
    }

    @Test fun openVpnCaArmourAndUnclosedInlineAndManagement() {
        val profile = OpenVpnProfile.build(ovpnConfig(
            "client\ndev tun\nremote example.com 1194\n",
            mapOf("ca" to "QUJD")))
        assertTrue(profile.contains("BEGIN CERTIFICATE"))
        val sanitized = OpenVpnProfile.sanitizeProfile(
            "management-query-proxy\n<ca>\nabc", false)
        assertFalse(sanitized.contains("management"))
        assertTrue(sanitized.trimEnd().endsWith("</ca>"))
    }

    // ---------- OpenConnect auth form ----------

    @Test fun openConnectAuthFormAssignment() {
        fun opt(type: Int, name: String, flags: Long = 0) =
            OpenConnectAuthForm.Opt(type, name, name, flags)
        // Secondary password field gets the OTP.
        assertEquals(listOf("user", "pass", "123456"),
            OpenConnectAuthForm.fill(listOf(
                opt(1, "username"), opt(2, "password"),
                opt(2, "secondary_password")),
                "user", "pass", "123456"))
        // IGNORE field untouched; token field gets OTP;
        // extra text field not sprayed.
        assertEquals(listOf(null, "user", "123456", null),
            OpenConnectAuthForm.fill(listOf(
                opt(1, "group", OpenConnectAuthForm.FLAG_IGNORE),
                opt(1, "username"), opt(5, "token"),
                opt(1, "comment")),
                "user", "pass", "123456"))
        // OTP-named text field before username.
        assertEquals(listOf("123456", "user", "pass"),
            OpenConnectAuthForm.fill(listOf(
                opt(1, "otp_code"), opt(1, "username"),
                opt(2, "password")),
                "user", "pass", "123456"))
    }

    @Test fun openVpnServerReplyAckCountZero() {
        // 14-byte server hard reset, ackCount = 0: valid shape.
        val pkt = ByteArray(14)
        pkt[0] = (8 shl 3).toByte() // SERVER_V2, key id 0
        for (i in 1..8) pkt[i] = (i + 1).toByte()
        pkt[9] = 0
        assertTrue(app.kaveh.vpn.core.HandshakeTester
            .isOpenVpnServerReply(pkt, ByteArray(8) { 9 }))
        // Truncated ack array still rejected.
        val bad = pkt.copyOf()
        bad[9] = 2
        assertFalse(app.kaveh.vpn.core.HandshakeTester
            .isOpenVpnServerReply(bad, ByteArray(8) { 9 }))
    }

    @Test fun pppAdvertisesTunSizedMru() {
        val f = FakePpp()
        f.session.start()
        val req = f.lastSent(0xc021, 1)!!
        // Options start at offset 6; first is MRU (type 1).
        assertEquals(1, req[6].toInt() and 0xff)
        val mru = ((req[8].toInt() and 0xff) shl 8) or
            (req[9].toInt() and 0xff)
        assertEquals(PppSession.MRU, mru)
        assertEquals(1200, mru)
    }
}
