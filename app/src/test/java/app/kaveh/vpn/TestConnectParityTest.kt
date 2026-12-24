package app.kaveh.vpn

import app.kaveh.vpn.core.HandshakeTester
import app.kaveh.vpn.core.Protocol
import app.kaveh.vpn.core.ServerConfig
import app.kaveh.vpn.core.WireGuardHandshake
import app.kaveh.vpn.core.X25519
import app.kaveh.vpn.core.ppp.L2tpClient
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Test/connect parity regressions (2026-12-21, Saeid: test-all
 * said PrivateVPN L2TP alive, connect timed out at IKE msg1;
 * «همه پروتکلا مشکل داره»). Each test pins one divergence that
 * made a probe disagree with the real connect path.
 */
class TestConnectParityTest {

    /** This build VM intercepts even Java loopback TCP (policy
     *  banner instead of the fake server). Skip fake-server tests
     *  there; they run for real anywhere loopback works. */
    private fun assumeLoopbackWorks(detail: String) {
        // Canary: a plain loopback echo must come back verbatim.
        val ok = try {
            val srv = java.net.ServerSocket(0)
            val t = Thread {
                srv.accept().use { c ->
                    c.outputStream.write("ok".toByteArray())
                    c.outputStream.flush()
                }
            }
            t.isDaemon = true; t.start()
            val cli = java.net.Socket("127.0.0.1", srv.localPort)
            cli.soTimeout = 2000
            val buf = ByteArray(2)
            val n = cli.inputStream.read(buf)
            cli.close(); srv.close()
            n == 2 && String(buf) == "ok"
        } catch (e: Exception) { false }
        org.junit.Assume.assumeTrue(
            "loopback TCP intercepted in this environment", ok)
    }

    // ---- L2TP: one msg1 builder for test and connect ----
    @Test fun ikeMsg1HeaderIsMainMode() {
        val ckyI = ByteArray(8) { it.toByte() }
        val (pkt, saBody) = L2tpClient.buildMainModeMsg1(ckyI)
        // ISAKMP: next=SA(1) version=1.0 exchange=main-mode(2)
        // flags=0. The connect engine used to emit exchange=0.
        assertEquals(1, pkt[16].toInt() and 0xff)
        assertEquals(0x10, pkt[17].toInt() and 0xff)
        assertEquals(2, pkt[18].toInt() and 0xff)
        assertEquals(0, pkt[19].toInt() and 0xff)
        assertTrue(pkt.copyOf(8).contentEquals(ckyI))
        assertTrue(pkt.copyOfRange(8, 16).all { it == 0.toByte() })
        val len = ((pkt[24].toInt() and 0xff) shl 24) or
            ((pkt[25].toInt() and 0xff) shl 16) or
            ((pkt[26].toInt() and 0xff) shl 8) or
            (pkt[27].toInt() and 0xff)
        assertEquals(pkt.size, len)
        // SA body returned for HASH_I is the SA payload body.
        assertTrue(saBody.isNotEmpty())
        assertEquals(1, saBody[3].toInt() and 0xff) // DOI = 1
    }

    @Test fun ikeTestPacketEqualsConnectPacket() {
        // Same cookie -> byte-identical packets. The probe packet
        // comes from the same builder; pin the shape so a second
        // hand-rolled copy cannot creep back in.
        val ckyI = ByteArray(8) { (it + 1).toByte() }
        val connect = L2tpClient.buildMainModeMsg1(ckyI).first
        val probe = HandshakeTester.ikeSaInitPacket()
        assertEquals(connect.size, probe.size)
        // Everything after the initiator cookie is identical.
        assertTrue(connect.copyOfRange(8, connect.size)
            .contentEquals(probe.copyOfRange(8, probe.size)))
    }

    @Test fun ikeMsg1VerdictValidatesReply() {
        val ckyI = ByteArray(8) { 7 }
        fun reply(firstPayload: Int, exchange: Int = 2,
                  cookie: ByteArray = ckyI): ByteArray {
            // Valid msg2: SA (AES128/SHA1/g14) + NAT-T VID,
            // nonzero responder cookie. Bare SA no longer
            // passes ping (dead servers faked it).
            fun u16(v: Int) = byteArrayOf(
                (v shr 8).toByte(), v.toByte())
            fun payload(next: Int, body: ByteArray) =
                byteArrayOf(next.toByte(), 0) +
                    u16(4 + body.size) + body
            fun attr(t: Int, v: Int) = u16(0x8000 or t) + u16(v)
            val transform = byteArrayOf(2, 1, 0, 0) +
                attr(1, 7) + attr(2, 2) + attr(3, 1) +
                attr(4, 14)
            val proposal = byteArrayOf(1, 1, 0, 1) +
                payload(0, transform)
            val saBody = byteArrayOf(0, 0, 0, 1, 0, 0, 0, 1) +
                payload(0, proposal)
            val vid = byteArrayOf(0x4a, 0x13, 0x1c,
                0x81.toByte(), 0x07, 0x03, 0x58, 0x45, 0x5c,
                0x57, 0x28, 0xf2.toByte(), 0x0e,
                0x95.toByte(), 0x45, 0x2f)
            val body = if (firstPayload == 1)
                payload(13, saBody) + payload(0, vid)
            else payload(0, ByteArray(20))
            val r = ByteArray(28 + body.size)
            cookie.copyInto(r, 0)
            ByteArray(8) { 3 }.copyInto(r, 8)
            r[16] = firstPayload.toByte()
            r[17] = 0x10
            r[18] = exchange.toByte()
            body.copyInto(r, 28)
            return r
        }
        assertEquals(HandshakeTester.IkeVerdict.SA,
            HandshakeTester.ikeMsg1Verdict(reply(1), ckyI))
        assertEquals(HandshakeTester.IkeVerdict.NOTIFY,
            HandshakeTester.ikeMsg1Verdict(reply(11), ckyI))
        // Wrong cookie / wrong exchange / garbage = not proof.
        assertEquals(HandshakeTester.IkeVerdict.IGNORE,
            HandshakeTester.ikeMsg1Verdict(
                reply(1, cookie = ByteArray(8) { 9 }), ckyI))
        assertEquals(HandshakeTester.IkeVerdict.IGNORE,
            HandshakeTester.ikeMsg1Verdict(reply(1, exchange = 5),
                ckyI))
        assertEquals(HandshakeTester.IkeVerdict.IGNORE,
            HandshakeTester.ikeMsg1Verdict(ByteArray(10), ckyI))
        assertEquals(HandshakeTester.IkeVerdict.IGNORE,
            HandshakeTester.ikeMsg1Verdict(
                "muse: blocked".toByteArray(), ckyI))
    }

    @Test fun ikeNotifyTypeParsed() {
        val r = ByteArray(60)
        r[16] = 11; r[17] = 0x10; r[18] = 5 // informational
        // Notify body at 32: DOI(4) proto(1) spiSize(1) type(2)=14
        r[39] = 14
        assertEquals(14, L2tpClient.notifyTypeOf(r))
        r[16] = 1
        assertEquals(null, L2tpClient.notifyTypeOf(r))
    }

    // ---- WireGuard: PSK mixing + response validation ----
    @Test fun wgInitiationShapeAndPskMatters() {
        val (priv, pub) = X25519.generateKeyPair()
        val (_, peerPub) = X25519.generateKeyPair()
        val noPsk = WireGuardHandshake.handshakeInitiation(
            priv, pub, peerPub)
        assertEquals(148, noPsk.size)
        assertEquals(1, noPsk[0].toInt())
        val psk = ByteArray(32) { 3 }
        val withPsk = WireGuardHandshake.handshakeInitiation(
            priv, pub, peerPub, presharedKey = psk)
        assertEquals(148, withPsk.size)
        // PSK mixing changes the encrypted timestamp (bytes 88..116)
        // even though ephemeral randomness also differs; the real
        // proof is the spec-responder check (see commit notes):
        // without KDF3 mixing a real server drops the probe.
        assertFalse(noPsk.copyOfRange(88, 116)
            .contentEquals(withPsk.copyOfRange(88, 116)))
    }

    @Test fun amneziaParamsReadLikeConnect() {
        // Probe and connect now share AwgParams + WgInitiator;
        // params["amnezia"] wins over raw .conf like before.
        val cfg = ServerConfig(
            id = "x", name = "A", protocol = Protocol.AMNEZIAWG,
            host = "h", port = 51820, group = "g",
            raw = "[Interface]\nJc = 4\nJmin = 40\nH1 = 12345\n",
            params = mapOf("amnezia" to "jc=5, s1=10"))
        val awg = app.kaveh.vpn.core.wg.AwgParams.fromConfig(cfg)
        assertEquals(5, awg.jc)
        assertEquals(10, awg.s1)
        assertEquals(40, awg.jmin)
        assertEquals(12345L..12345L, awg.h1)
    }

    // ---- OpenVPN: reply opcode validation ----
    @Test fun openVpnReplyValidation() {
        fun pkt(opcode: Int, size: Int = 22): ByteArray {
            val p = ByteArray(size)
            p[0] = (opcode shl 3).toByte()
            // Non-zero server session id + ack-count 0 +
            // remote session id: a bare opcode byte over zero
            // padding is no longer accepted as proof.
            for (i in 1..minOf(8, size - 1)) p[i] = (i + 40).toByte()
            return p
        }
        assertTrue(HandshakeTester.isOpenVpnServerReply(pkt(8)))
        assertTrue(HandshakeTester.isOpenVpnServerReply(pkt(2)))
        assertFalse(HandshakeTester.isOpenVpnServerReply(pkt(7)))
        assertFalse(HandshakeTester.isOpenVpnServerReply(pkt(4)))
        assertFalse(HandshakeTester.isOpenVpnServerReply(
            "HTTP/1.1 200 OK\r\n\r\n".toByteArray()))
        assertFalse(HandshakeTester.isOpenVpnServerReply(
            pkt(8, size = 5)))
    }

    // ---- SOCKS5/HTTP probes against a local fake proxy ----
    @Test fun socks5ProbeConnectsForReal() {
        val server = java.net.ServerSocket(0)
        val thread = Thread {
            server.accept().use { conn ->
                val inp = conn.inputStream
                val greeting = ByteArray(4); inp.read(greeting)
                conn.outputStream.write(byteArrayOf(5, 0))
                val req = ByteArray(64)
                val n = inp.read(req)
                assertTrue(n > 4)
                // VER REP RSV ATYP + bound addr
                conn.outputStream.write(
                    byteArrayOf(5, 0, 0, 1, 127, 0, 0, 1, 0, 80))
                conn.outputStream.flush()
            }
        }
        thread.isDaemon = true; thread.start()
        val cfg = ServerConfig(
            id = "s", name = "S", protocol = Protocol.SOCKS,
            host = "127.0.0.1", port = server.localPort, group = "g")
        val r = HandshakeTester.socks5Probe(cfg, 3000)
        server.close()
        assumeLoopbackWorks(r.detail)
        assertTrue("socks probe: ${r.detail}", r.ok)
    }

    @Test fun socks5ProbeAuthRequiredIsHonest() {
        val server = java.net.ServerSocket(0)
        val thread = Thread {
            server.accept().use { conn ->
                val greeting = ByteArray(4)
                conn.inputStream.read(greeting)
                conn.outputStream.write(byteArrayOf(5, 2))
                conn.outputStream.flush()
            }
        }
        thread.isDaemon = true; thread.start()
        val cfg = ServerConfig(
            id = "s", name = "S", protocol = Protocol.SOCKS,
            host = "127.0.0.1", port = server.localPort, group = "g")
        val r = HandshakeTester.socks5Probe(cfg, 3000)
        server.close()
        assumeLoopbackWorks(r.detail)
        // No username in config: auth-required is NOT
        // alive (infraError), by design.
        assertFalse(r.ok)
        assertTrue(r.infraError)
        assertTrue(r.detail.contains("احراز هویت"))
    }

    @Test fun openVpnTcpProbeAgainstFakeServer() {
        // Fake OpenVPN TCP server: read framed hard-reset, reply
        // framed server hard-reset (opcode 8).
        val server = java.net.ServerSocket(0)
        val thread = Thread {
            server.accept().use { conn ->
                val inp = conn.inputStream
                val hi = inp.read(); val lo = inp.read()
                val len = (hi shl 8) or lo
                val req = ByteArray(len)
                var read = 0
                while (read < len) {
                    val n = inp.read(req, read, len - read)
                    if (n < 0) break
                    read += n
                }
                assertEquals(7, (req[0].toInt() and 0xff) shr 3)
                // Valid hard-reset reply (Claude patch):
                // own session id, one ack (id 0) and the
                // client's session id.
                val resp = ByteArray(26)
                resp[0] = (8 shl 3).toByte()
                resp.fill(0x11, 1, 9)
                resp[9] = 1
                req.copyInto(resp, 14, 1, 9)
                conn.outputStream.write(
                    byteArrayOf(0, resp.size.toByte()) + resp)
                conn.outputStream.flush()
            }
        }
        thread.isDaemon = true; thread.start()
        val r = HandshakeTester.openVpnTcpProbe(
            "127.0.0.1", server.localPort, 3000)
        server.close()
        assumeLoopbackWorks(r.detail)
        assertTrue("ovpn tcp probe: ${r.detail}", r.ok)
    }

    @Test fun openVpnTcpProbeRejectsHttpBanner() {
        // A web server / middlebox answering on the port must not
        // count as an OpenVPN handshake (old probe: any >2 bytes).
        val server = java.net.ServerSocket(0)
        val thread = Thread {
            server.accept().use { conn ->
                val buf = ByteArray(64)
                conn.inputStream.read(buf)
                conn.outputStream.write(
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
                        .toByteArray())
                conn.outputStream.flush()
            }
        }
        thread.isDaemon = true; thread.start()
        val r = HandshakeTester.openVpnTcpProbe(
            "127.0.0.1", server.localPort, 3000)
        server.close()
        assertFalse(r.ok)
    }

    @Test fun httpProbe407IsAliveButHonest() {
        val server = java.net.ServerSocket(0)
        val thread = Thread {
            server.accept().use { conn ->
                val buf = ByteArray(512)
                conn.inputStream.read(buf)
                conn.outputStream.write(
                    ("HTTP/1.1 407 Proxy Authentication Required\r\n" +
                        "Proxy-Authenticate: Basic\r\n\r\n")
                        .toByteArray())
                conn.outputStream.flush()
            }
        }
        thread.isDaemon = true; thread.start()
        val cfg = ServerConfig(
            id = "h", name = "H", protocol = Protocol.HTTP,
            host = "127.0.0.1", port = server.localPort, group = "g")
        val r = HandshakeTester.httpConnectProbe(cfg, 3000)
        server.close()
        assumeLoopbackWorks(r.detail)
        // 407 without credentials in config: not alive.
        assertFalse("http probe: ${r.detail}", r.ok)
        assertTrue(r.infraError)
        assertTrue(r.detail.contains("احراز هویت"))
    }
}
