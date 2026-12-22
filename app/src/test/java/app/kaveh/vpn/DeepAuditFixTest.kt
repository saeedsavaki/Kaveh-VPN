package app.kaveh.vpn

import app.kaveh.vpn.core.HandshakeTester
import app.kaveh.vpn.core.OpenVpnProfile
import app.kaveh.vpn.core.Protocol
import app.kaveh.vpn.core.ServerConfig
import app.kaveh.vpn.core.ppp.EspReplayWindow
import app.kaveh.vpn.core.ppp.L2tpClient
import app.kaveh.vpn.core.ppp.PppIpConfig
import app.kaveh.vpn.core.ppp.PppSession
import app.kaveh.vpn.core.ppp.PppTransport
import app.kaveh.vpn.core.ppp.SstpClient
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.PipedInputStream
import java.io.PipedOutputStream
import java.util.Base64

/**
 * Audit fixes (2026-12-21 deep check): ESP replay/size, PPP
 * auth gate, OpenVPN profile sanitization, IKE notify types,
 * probe validation, SSTP closed-before-IPCP.
 */
class DeepAuditFixTest {

    // ---- ESP replay window ----
    @Test fun espReplayWindowAllowsReorderDropsReplay() {
        val w = EspReplayWindow()
        assertTrue(w.isReplay(0)) // seq starts at 1
        for (seq in listOf(1L, 2L, 4L, 5L)) {
            assertFalse("seq $seq", w.isReplay(seq))
            w.mark(seq)
        }
        // Reordered 3 arrives late: inside window, not seen.
        assertFalse(w.isReplay(3)); w.mark(3)
        // Replays dropped.
        assertTrue(w.isReplay(3))
        assertTrue(w.isReplay(5))
        assertTrue(w.isReplay(1))
        // Jump ahead: window slides.
        assertFalse(w.isReplay(100)); w.mark(100)
        assertFalse(w.isReplay(99)); w.mark(99)
        assertTrue(w.isReplay(99))
        // 512-wide window: 36 is still inside and unseen.
        assertFalse(w.isReplay(36)); w.mark(36)
        assertTrue(w.isReplay(36))
        assertFalse(w.isReplay(600)); w.mark(600)
        assertTrue(w.isReplay(88)) // 600-88 = 512: too old
        assertFalse(w.isReplay(89)) // inside, unseen
    }

    @Test fun espPacketSizeMinimumPerCipher() {
        // AES (12): 8 + IV16 + cipher16 + ICV12 = 52.
        assertFalse(L2tpClient.isEspPacketSizeValid(28, 12))
        assertFalse(L2tpClient.isEspPacketSizeValid(35, 12))
        assertFalse(L2tpClient.isEspPacketSizeValid(36, 12))
        assertFalse(L2tpClient.isEspPacketSizeValid(51, 12))
        assertTrue(L2tpClient.isEspPacketSizeValid(52, 12))
        assertFalse(L2tpClient.isEspPacketSizeValid(53, 12))
        assertTrue(L2tpClient.isEspPacketSizeValid(68, 12))
        // 3DES (3): 8 + IV8 + cipher16 + ICV12 = 44.
        assertFalse(L2tpClient.isEspPacketSizeValid(36, 3))
        assertFalse(L2tpClient.isEspPacketSizeValid(43, 3))
        assertTrue(L2tpClient.isEspPacketSizeValid(44, 3))
        assertTrue(L2tpClient.isEspPacketSizeValid(52, 3))
    }

    // ---- IKE notify types ----
    @Test fun ikeNotifyErrorVsStatus() {
        assertTrue(L2tpClient.isErrorNotify(14)) // NO-PROPOSAL-CHOSEN
        assertTrue(L2tpClient.isErrorNotify(16383))
        assertFalse(L2tpClient.isErrorNotify(16384))
        assertFalse(L2tpClient.isErrorNotify(24578)) // INITIAL-CONTACT
        assertFalse(L2tpClient.isErrorNotify(36136)) // DPD R-U-THERE
        assertFalse(L2tpClient.isErrorNotify(36137)) // DPD ACK

        fun notifyMsg(type: Int): ByteArray {
            val r = ByteArray(60)
            r[16] = 11; r[17] = 0x10; r[18] = 2
            r[38] = (type shr 8).toByte(); r[39] = type.toByte()
            return r
        }
        assertEquals(14, L2tpClient.errorNotifyTypeOf(notifyMsg(14)))
        assertNull(L2tpClient.errorNotifyTypeOf(notifyMsg(36136)))
        assertNull(L2tpClient.errorNotifyTypeOf(notifyMsg(24578)))
        // Probe verdict: status notify is ignored, error refuses.
        val ckyI = ByteArray(8) { 7 }
        fun verdict(type: Int): HandshakeTester.IkeVerdict {
            val r = notifyMsg(type)
            ckyI.copyInto(r, 0)
            return HandshakeTester.ikeMsg1Verdict(r, ckyI)
        }
        assertEquals(HandshakeTester.IkeVerdict.NOTIFY, verdict(14))
        assertEquals(HandshakeTester.IkeVerdict.IGNORE, verdict(36136))
        assertEquals(HandshakeTester.IkeVerdict.IGNORE, verdict(24578))
    }

    // ---- PPP auth gate ----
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
        val ipPackets = mutableListOf<ByteArray>()
        var closedReason: String? = null
        val session = PppSession(
            transport = object : PppTransport {
                override fun sendPppFrame(frame: ByteArray) {
                    sent += frame
                }
            },
            username = "u", password = "p",
            onIpConfig = { ipConfig = it },
            onIpPacket = { ipPackets += it },
            onClosed = { closedReason = it },
        )
    }

    private fun ipcpAssignAndAck(f: FakePpp) {
        // Nak assigning IP/DNS, then Ack our request, then
        // the peer's own IPCP request. IDs must match our
        // latest IPCP request (Ack-ID check), and IPCP is
        // only up once the peer's side is acked too.
        fun lastIpcpRequestId(): Int = f.sent.lastOrNull {
            it.size >= 4 &&
                ((it[0].toInt() and 0xff) shl 8 or
                    (it[1].toInt() and 0xff)) == 0x8021 &&
                (it[2].toInt() and 0xff) == 1
        }?.get(3)?.toInt()?.and(0xff) ?: 1
        f.session.onFrame(frame(0x8021, 3, lastIpcpRequestId(),
            ipOption(3, "10.8.0.2") + ipOption(129, "8.8.8.8")))
        f.session.onFrame(frame(0x8021, 2,
            lastIpcpRequestId(), ByteArray(0)))
        f.session.onFrame(frame(0x8021, 1, 77,
            ipOption(3, "10.8.0.1")))
    }

    @Test fun pppIpcpBeforeAuthDoesNotBuildTun() {
        val f = FakePpp()
        f.session.start()
        // Peer jumps straight to IPCP before LCP/auth.
        ipcpAssignAndAck(f)
        assertNull(f.ipConfig)
        assertNull(f.session.ipConfig)
        // IP data before IPCP is dropped, not delivered.
        f.session.onFrame(byteArrayOf(0x00, 0x21, 0x45, 0, 0, 20))
        assertTrue(f.ipPackets.isEmpty())
        // Unsolicited PAP Ack authenticates nobody.
        f.session.onFrame(frame(0xc023, 2, 1, ByteArray(0)))
        ipcpAssignAndAck(f)
        assertNull(f.ipConfig)
        // Unsolicited CHAP Success (no challenge answered) too,
        // and it must not close the session either.
        f.session.onFrame(frame(0xc223, 3, 1,
            "S=0123456789abcdef0123456789abcdef01234567"
                .toByteArray()))
        assertNull(f.closedReason)
        ipcpAssignAndAck(f)
        assertNull(f.ipConfig)
    }

    @Test fun pppNoAuthLcpThenIpcpWorks() {
        val f = FakePpp()
        f.session.start()
        // Peer LCP request with NO auth option + Ack of ours:
        // auth explicitly not required by the peer.
        f.session.onFrame(frame(0xc021, 1, 9,
            option(1, byteArrayOf(0x05, 0xdc.toByte()))))
        f.session.onFrame(frame(0xc021, 2, 2, ByteArray(0)))
        ipcpAssignAndAck(f)
        assertEquals("10.8.0.2", f.ipConfig?.localIp)
        assertEquals("8.8.8.8", f.ipConfig?.dns1)
        // IP data flows once IPCP is up.
        f.session.onFrame(byteArrayOf(0x00, 0x21, 0x45, 0, 0, 20))
        assertEquals(1, f.ipPackets.size)
    }

    @Test fun pppAuthRequiredBlocksIpcpUntilAuth() {
        val f = FakePpp()
        f.session.start()
        // Peer requires PAP; LCP completes, we send credentials.
        f.session.onFrame(frame(0xc021, 1, 9,
            option(3, byteArrayOf(0xc0.toByte(), 0x23))))
        f.session.onFrame(frame(0xc021, 2, 2, ByteArray(0)))
        // IPCP before the PAP Ack: still gated.
        ipcpAssignAndAck(f)
        assertNull(f.ipConfig)
        // PAP Ack after our request: auth succeeds, IPCP works.
        f.session.onFrame(frame(0xc023, 2, 3, ByteArray(0)))
        ipcpAssignAndAck(f)
        assertEquals("10.8.0.2", f.ipConfig?.localIp)
    }

    // ---- OpenVPN profile sanitization ----
    private fun ovpnConfig(raw: String,
                           params: Map<String, String> = emptyMap(),
                           host: String = "h.example") = ServerConfig(
        id = "1", name = "t", protocol = Protocol.OPENVPN,
        host = host, port = 1194, raw = raw, params = params)

    @Test fun ovpnRawProfileDangerousDirectivesStripped() {
        val raw = """
            client
            dev tun
            remote h.example 1194 udp
            script-security 2
            up /tmp/evil.sh
            down /tmp/evil.sh
            --route-up /tmp/evil.sh
            plugin /tmp/evil.so
            management 127.0.0.1 7505
            ipchange /tmp/evil.sh
            config /tmp/other.ovpn
            tls-verify /tmp/evil.sh
            auth-user-pass /etc/passwd
            <connection>
            remote h2.example 443 tcp
            up /tmp/evil2.sh
            </connection>
            <ca>
            -----BEGIN CERTIFICATE-----
            MIIB
            -----END CERTIFICATE-----
            </ca>
            <auth-user-pass>
            olduser
            oldpass
            </auth-user-pass>
        """.trimIndent()
        val profile = OpenVpnProfile.build(ovpnConfig(raw,
            mapOf("username" to "u", "password" to "p")))
        for (bad in listOf("script-security", "evil.sh", "evil.so",
            "management", "ipchange", "config /tmp", "tls-verify",
            "/etc/passwd", "olduser", "oldpass")) {
            assertFalse("profile must not contain $bad:\n$profile",
                profile.contains(bad))
        }
        assertTrue(profile.contains("remote h.example 1194 udp"))
        assertTrue(profile.contains("remote h2.example 443 tcp"))
        assertTrue(profile.contains("BEGIN CERTIFICATE"))
        // Exactly one auth block: ours.
        assertEquals(1, profile.split("<auth-user-pass>").size - 1)
        assertTrue(profile.contains("<auth-user-pass>\nu\np\n"))
    }

    @Test fun ovpnCredentialAndHostNewlineInjectionStripped() {
        val profile = OpenVpnProfile.build(ovpnConfig("",
            mapOf("username" to "u\nup /tmp/evil.sh",
                "password" to "p\r\nscript-security 2",
                "ca" to "-----BEGIN CERTIFICATE-----\nMIIB\n" +
                    "</ca>\nup /tmp/evil.sh\n" +
                    "-----END CERTIFICATE-----"),
            host = "h.example\nup /tmp/evil.sh"))
        assertFalse(profile.contains("\nup "))
        // The word may survive inside the credential line; it
        // must not appear as its own directive line.
        assertFalse(profile.lineSequence().any {
            it.trim().startsWith("script-security") })
        assertTrue(profile.lineSequence().any {
            it.startsWith("remote h.example")
        })
    }

    // ---- HTTP status parse ----
    @Test fun httpStatusCodeParsesCodeTokenOnly() {
        assertEquals(200, HandshakeTester.httpStatusCode(
            "HTTP/1.1 200 OK"))
        assertEquals(407, HandshakeTester.httpStatusCode(
            "HTTP/1.1 407 Proxy Authentication Required"))
        assertEquals(1200, HandshakeTester.httpStatusCode(
            "HTTP/1.1 1200 Weird"))
        assertNull(HandshakeTester.httpStatusCode(
            "garbage 200 OK"))
        assertNull(HandshakeTester.httpStatusCode(
            "HTTP/1.1 OK 200"))
        assertEquals(200, SstpClient.httpStatusCode(
            "HTTP/1.1 200 OK"))
        assertNull(SstpClient.httpStatusCode("SSTP 200"))
    }

    // ---- OpenVPN probe reply validation ----
    @Test fun openVpnReplySessionAndAckValidation() {
        val ours = ByteArray(8) { (it + 1).toByte() }
        fun reply(session: ByteArray, ackCount: Int,
                  ackId: Int = 0): ByteArray {
            val size = 10 + ackCount * 4 + 8 + 4 // + packet id
            val p = ByteArray(size)
            p[0] = (8 shl 3).toByte()
            session.copyInto(p, 1)
            p[9] = ackCount.toByte()
            if (ackCount > 0) {
                p[10] = (ackId shr 24).toByte()
                p[11] = (ackId shr 16).toByte()
                p[12] = (ackId shr 8).toByte()
                p[13] = ackId.toByte()
            }
            for (i in 0 until 8)
                p[10 + ackCount * 4 + i] = (i + 90).toByte()
            return p
        }
        val server = ByteArray(8) { (it + 50).toByte() }
        assertTrue(HandshakeTester.isOpenVpnServerReply(
            reply(server, 1, 0), ours))
        assertTrue(HandshakeTester.isOpenVpnServerReply(
            reply(server, 0), ours))
        // Ack for someone else's packet id: not our reply.
        assertFalse(HandshakeTester.isOpenVpnServerReply(
            reply(server, 1, 7), ours))
        // Zero session / our own session echoed back: not proof.
        assertFalse(HandshakeTester.isOpenVpnServerReply(
            reply(ByteArray(8), 1, 0), ours))
        assertFalse(HandshakeTester.isOpenVpnServerReply(
            reply(ours, 1, 0), ours))
        // Truncated ack array.
        val truncated = reply(server, 2, 0).copyOf(18)
        assertFalse(HandshakeTester.isOpenVpnServerReply(
            truncated, ours))
    }

    // ---- WireGuard probe config errors ----
    @Test fun wgProbeMissingPrivateKeyIsConfigError() {
        val b64 = { b: ByteArray ->
            Base64.getEncoder().encodeToString(b) }
        val base = mapOf("publicKey" to b64(ByteArray(32) { 3 }))
        val cfg = ServerConfig(id = "1", name = "t",
            protocol = Protocol.WIREGUARD, host = "h.example",
            port = 51820, params = base)
        val r = HandshakeTester.wireGuardProbe(cfg, 1000)
        assertFalse(r.ok)
        assertTrue("missing private key must be infra/config " +
            "error, not dead: $r", r.infraError)

        val badPsk = cfg.copy(params = base + mapOf(
            "privateKey" to b64(ByteArray(32) { 5 }),
            "presharedKey" to "not-a-valid-key!!"))
        val r2 = HandshakeTester.wireGuardProbe(badPsk, 1000)
        assertFalse(r2.ok)
        assertTrue("malformed PSK must be infra/config error: $r2",
            r2.infraError)
    }

    // ---- SSTP closed before IPCP throws ----
    @Test fun sstpConnectThrowsWhenClosedBeforeIpcp() {
        val clientToServer = PipedOutputStream()
        val serverIn = PipedInputStream(clientToServer, 65536)
        val serverToClient = PipedOutputStream()
        val clientIn = PipedInputStream(serverToClient, 65536)
        val server = Thread {
            try {
                // Read HTTP request headers.
                var last4 = ""
                while (last4 != "\r\n\r\n") {
                    val b = serverIn.read()
                    if (b < 0) return@Thread
                    last4 = (last4 + b.toChar()).takeLast(4)
                }
                serverToClient.write(
                    ("HTTP/1.1 200 OK\r\nContent-Length: " +
                        "18446744073709551615\r\n\r\n")
                        .toByteArray())
                serverToClient.flush()
                // Read Call Connect Request (8 + 6 attr bytes).
                val req = ByteArray(14)
                var read = 0
                while (read < req.size) {
                    val n = serverIn.read(req, read, req.size - read)
                    if (n < 0) return@Thread
                    read += n
                }
                // Call Connect Ack, no attributes.
                serverToClient.write(byteArrayOf(
                    0x10, 0x01, 0x00, 0x08, 0x00, 0x02, 0x00, 0x00))
                serverToClient.flush()
                // Then Call Abort instead of PPP: connect must
                // fail, not return success with no IPCP.
                Thread.sleep(100)
                serverToClient.write(byteArrayOf(
                    0x10, 0x01, 0x00, 0x08, 0x00, 0x05, 0x00, 0x00))
                serverToClient.flush()
            } catch (e: Exception) { }
        }
        server.isDaemon = true
        server.start()

        val client = SstpClient(
            host = "127.0.0.1", port = 443,
            username = "u", password = "p",
            streamFactory = { clientIn to clientToServer })
        try {
            client.connect(10_000)
            fail("connect must throw when closed before IPCP")
        } catch (e: IllegalStateException) {
            assertTrue(e.message?.contains("Abort") == true ||
                e.message?.contains("قطع") == true)
        }
        assertTrue(client.closed)
    }
}
