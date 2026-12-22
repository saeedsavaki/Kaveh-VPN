package app.kaveh.vpn

import app.kaveh.vpn.core.Cidr
import app.kaveh.vpn.core.HandshakeTester
import app.kaveh.vpn.core.OpenVpnProfile
import app.kaveh.vpn.core.Protocol
import app.kaveh.vpn.core.ServerConfig
import app.kaveh.vpn.core.ppp.L2tpClient
import app.kaveh.vpn.core.ppp.MsChapV2
import app.kaveh.vpn.core.ppp.PppSession
import app.kaveh.vpn.core.ppp.PppTransport
import app.kaveh.vpn.core.ppp.SstpClient
import app.kaveh.vpn.core.wg.AmneziaWgClient
import app.kaveh.vpn.core.wg.WgTransport
import app.kaveh.vpn.core.wg.WgTransportKeys
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.OutputStream
import java.io.PipedInputStream
import java.io.PipedOutputStream
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * Bugfix round 3 (2026-12-22): SSTP close/deadline/Host/header
 * cap, PPP pending-per-stage + Ack IDs + MS-CHAP domain +
 * challenge cache + DNS-reject permanence + peer-IPCP wait,
 * L2TP ping retransmit/RTT + IPv6-only + HELLO/Echo,
 * AmneziaWG handshake lock + PSK validation + previous-key
 * expiry, OpenVPN redirect-gateway/auth/password-only,
 * OpenConnect obtainCookie timeout, Cidr IPv6 subtraction.
 */
class BugfixRound3Test {

    private fun cfg(p: Protocol, params: Map<String, String>,
                    raw: String = "") =
        ServerConfig(id = "t", name = "t", protocol = p,
            host = "example.com", port = 443, params = params,
            raw = raw)

    // ---------- PPP harness ----------
    private class PppHarness(
        username: String = "user",
        password: String = "pass",
        wantMppe: Boolean = false,
    ) {
        val sent = mutableListOf<ByteArray>()
        val session = PppSession(
            transport = object : PppTransport {
                override fun sendPppFrame(frame: ByteArray) {
                    sent += frame.copyOf()
                }
            },
            username = username, password = password,
            wantMppe = wantMppe)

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

        fun optionTypes(frame: ByteArray): List<Int> {
            val out = mutableListOf<Int>()
            var i = 6
            while (i + 2 <= frame.size) {
                out += frame[i].toInt() and 0xff
                val len = frame[i + 1].toInt() and 0xff
                if (len < 2) break
                i += len
            }
            return out
        }

        /** LCP up both ways, no auth; IPCP request sent. */
        fun startNoAuth() {
            session.start()
            val ourId = lastId(0xc021, 1)
            val peerOpts = option(1, byteArrayOf(0x05, 0xdc.toByte())) +
                option(5, byteArrayOf(1, 2, 3, 4))
            session.onFrame(control(0xc021, 1, 41, peerOpts))
            session.onFrame(control(0xc021, 2, ourId, peerOpts))
        }
    }

    @Test fun pppLcpAckWrongIdIgnored() {
        val h = PppHarness()
        h.session.start()
        val ourId = h.lastId(0xc021, 1)
        val peerOpts = h.option(5, byteArrayOf(1, 2, 3, 4))
        h.session.onFrame(h.control(0xc021, 1, 41, peerOpts))
        // Ack with a wrong ID must not complete LCP / start IPCP.
        h.session.onFrame(h.control(0xc021, 2,
            (ourId + 1) and 0xff, peerOpts))
        assertTrue(h.frames(0x8021, 1).isEmpty())
        h.session.onFrame(h.control(0xc021, 2, ourId, peerOpts))
        assertEquals(1, h.frames(0x8021, 1).size)
    }

    @Test fun pppDnsRejectPermanentAndPeerIpcpWait() {
        val h = PppHarness()
        h.startNoAuth()
        val ip = byteArrayOf(10, 0, 0, 2)
        // Nak: assign IP + DNS.
        var id = h.lastId(0x8021, 1)
        h.session.onFrame(h.control(0x8021, 3, id,
            h.option(3, ip) +
                h.option(129, byteArrayOf(8, 8, 8, 8)) +
                h.option(131, byteArrayOf(8, 8, 4, 4))))
        // Reject both DNS options.
        id = h.lastId(0x8021, 1)
        h.session.onFrame(h.control(0x8021, 4, id,
            h.option(129, byteArrayOf(8, 8, 8, 8)) +
                h.option(131, byteArrayOf(8, 8, 4, 4))))
        var req = h.frames(0x8021, 1).last()
        assertFalse(129 in h.optionTypes(req))
        assertFalse(131 in h.optionTypes(req))
        // A later Nak round must NOT re-offer rejected DNS.
        id = h.lastId(0x8021, 1)
        h.session.onFrame(h.control(0x8021, 3, id,
            h.option(3, ip)))
        req = h.frames(0x8021, 1).last()
        assertFalse(129 in h.optionTypes(req))
        assertFalse(131 in h.optionTypes(req))
        // Wrong-ID Ack ignored; correct Ack alone is not
        // enough — the peer's own IPCP must also be acked.
        id = h.lastId(0x8021, 1)
        h.session.onFrame(h.control(0x8021, 2,
            (id + 1) and 0xff))
        assertNull(h.session.ipConfig)
        h.session.onFrame(h.control(0x8021, 2, id))
        assertNull("IPCP up before peer IPCP acked",
            h.session.ipConfig)
        h.session.onFrame(h.control(0x8021, 1, 55,
            h.option(3, byteArrayOf(10, 0, 0, 1))))
        val config = h.session.ipConfig
        assertNotNull(config)
        assertEquals("10.0.0.2", config!!.localIp)
        assertEquals("10.0.0.1", config.remoteIp)
        assertNull(config.dns1)
        assertNull(config.dns2)
    }

    @Test fun msChapDomainStrippedFromHash() {
        val auth = ByteArray(16) { it.toByte() }
        val peer = ByteArray(16) { (it + 40).toByte() }
        val withDomain = MsChapV2.ntResponse(
            auth, peer, "DOMAIN\\user", "pass")
        val bare = MsChapV2.ntResponse(auth, peer, "user", "pass")
        assertTrue(withDomain.contentEquals(bare))
        assertEquals(
            MsChapV2.authenticatorResponse(
                "pass", bare, peer, auth, "user"),
            MsChapV2.authenticatorResponse(
                "pass", bare, peer, auth, "DOMAIN\\user"))
    }

    @Test fun pppChapCacheSuccessIdAndSeparatePending() {
        val h = PppHarness(username = "DOMAIN\\user",
            password = "pass", wantMppe = true)
        h.session.start()
        val ourId = h.lastId(0xc021, 1)
        val peerOpts = h.option(3,
            byteArrayOf(0xc2.toByte(), 0x23, 0x81.toByte())) +
            h.option(5, byteArrayOf(1, 2, 3, 4))
        h.session.onFrame(h.control(0xc021, 1, 41, peerOpts))
        h.session.onFrame(h.control(0xc021, 2, ourId, peerOpts))
        val challenge = ByteArray(16) { (it * 7).toByte() }
        val challengeFrame = h.control(0xc223, 1, 7,
            byteArrayOf(16) + challenge +
                "server".toByteArray())
        h.session.onFrame(challengeFrame)
        val response1 = h.frames(0xc223, 2).last()
        // NT response hashed with the bare user name.
        val value = response1.copyOfRange(7, 7 + 49)
        val peerChallenge = value.copyOfRange(0, 16)
        val nt = value.copyOfRange(24, 48)
        assertTrue(nt.contentEquals(MsChapV2.ntResponse(
            challenge, peerChallenge, "user", "pass")))
        // Retransmitted challenge: identical cached response.
        h.session.onFrame(challengeFrame)
        val response2 = h.frames(0xc223, 2).last()
        assertTrue(response1.contentEquals(response2))
        // Success with wrong ID ignored (no CCP yet).
        val s = MsChapV2.authenticatorResponse(
            "pass", nt, peerChallenge, challenge, "user")
        h.session.onFrame(h.control(0xc223, 3, 8,
            "S=$s M=Welcome".toByteArray()))
        assertTrue(h.frames(0x80fd, 1).isEmpty())
        // Correct ID: auth succeeds, CCP request pending.
        h.session.onFrame(h.control(0xc223, 3, 7,
            "S=$s M=Welcome".toByteArray()))
        assertEquals(1, h.frames(0x80fd, 1).size)
        // Peer jumps straight to IPCP before acking CCP:
        // both CCP and IPCP requests are now outstanding.
        h.session.onFrame(h.control(0x8021, 1, 9,
            h.option(3, byteArrayOf(10, 0, 0, 1))))
        assertEquals(1, h.frames(0x8021, 1).size)
        // tick() must retransmit BOTH, not just the latest.
        h.session.tick(System.currentTimeMillis() + 3_000)
        assertTrue("CCP request not retransmitted",
            h.frames(0x80fd, 1).size >= 2)
        assertTrue("IPCP request not retransmitted",
            h.frames(0x8021, 1).size >= 2)
    }

    // ---------- SSTP ----------
    @Test fun sstpHostHeaderWithPortAndOversizedHeader() {
        val clientToServer = PipedOutputStream()
        val serverIn = PipedInputStream(clientToServer, 65536)
        val serverToClient = PipedOutputStream()
        val clientIn = PipedInputStream(serverToClient, 65536)
        val request = AtomicReference<String?>(null)
        val server = Thread {
            try {
                val buf = StringBuilder()
                var last4 = ""
                while (true) {
                    val b = serverIn.read()
                    if (b < 0) break
                    buf.append(b.toChar())
                    last4 = (last4 + b.toChar()).takeLast(4)
                    if (last4 == "\r\n\r\n") break
                }
                request.set(buf.toString())
                // Header far beyond 16KB, never terminated.
                serverToClient.write(
                    ("HTTP/1.1 200 OK\r\nX-Pad: " +
                        "a".repeat(20_000)).toByteArray())
                serverToClient.flush()
                Thread.sleep(5_000)
            } catch (ignored: Exception) { }
        }
        server.isDaemon = true
        server.start()
        val client = SstpClient(
            host = "example.com", port = 8443,
            username = "u", password = "p",
            streamFactory = { clientIn to clientToServer })
        try {
            client.connect(5_000)
            fail("oversized header must be an error")
        } catch (e: IllegalStateException) {
            assertTrue(e.message!!.contains("بزرگ"))
        }
        assertTrue(request.get()!!.contains(
            "Host: example.com:8443"))
    }

    @Test fun sstpCloseDoesNotDeadlockBehindBlockedWriter() {
        val release = CountDownLatch(1)
        val blockingOut = object : OutputStream() {
            override fun write(b: Int) { release.await() }
            override fun write(b: ByteArray) { release.await() }
            override fun write(b: ByteArray, off: Int,
                               len: Int) { release.await() }
        }
        val client = SstpClient(
            host = "example.com", port = 443,
            username = "u", password = "p",
            streamFactory = { PipedInputStream() to blockingOut })
        val connectThread = Thread {
            try { client.connect(30_000) }
            catch (ignored: Exception) { }
        }
        connectThread.isDaemon = true
        connectThread.start()
        Thread.sleep(400) // writer now blocked holding writeLock
        val closeThread = Thread { client.close() }
        closeThread.isDaemon = true
        closeThread.start()
        closeThread.join(2_000)
        assertFalse("close() deadlocked behind blocked writer",
            closeThread.isAlive)
        assertTrue(client.closed)
        release.countDown()
    }

    @Test fun sstpDeadlineFromStartTrickleHeader() {
        // Header trickles one byte per 150ms and never
        // terminates: the connect deadline (900ms from the
        // start) must fire instead of each read getting a
        // fresh budget.
        val header = "HTTP/1.1 200 OK\r\nX-Pad: ".toByteArray()
        val trickle = object : java.io.InputStream() {
            private var pos = 0
            override fun read(): Int {
                Thread.sleep(150)
                return if (pos < header.size)
                    header[pos++].toInt() and 0xff
                else 'a'.code
            }
            // One byte per bulk read too, or the client's
            // BufferedInputStream would wait to fill its
            // whole buffer before returning anything.
            override fun read(b: ByteArray, off: Int,
                              len: Int): Int {
                if (len == 0) return 0
                b[off] = read().toByte()
                return 1
            }
        }
        val client = SstpClient(
            host = "example.com", port = 443,
            username = "u", password = "p",
            streamFactory = {
                trickle to java.io.ByteArrayOutputStream() })
        val start = System.currentTimeMillis()
        try {
            client.connect(900)
            fail("trickling header must hit the deadline")
        } catch (e: IllegalStateException) {
            assertTrue(e.message!!.contains("کامل نشد"))
        }
        assertTrue("deadline not enforced from start",
            System.currentTimeMillis() - start < 2_500)
    }

    // ---------- L2TP ----------
    @Test fun l2tpIpv6OnlyExplicitError() {
        try {
            L2tpClient.resolveIpv4Only("::1")
            fail("IPv6-only must be an explicit error")
        } catch (e: IllegalStateException) {
            assertTrue(e.message!!.contains("IPv6"))
        }
        assertEquals("127.0.0.1",
            L2tpClient.resolveIpv4Only("127.0.0.1").hostAddress)
        assertEquals(6, L2tpClient.HELLO_MSG_TYPE)
        // Ping retransmits inside the port budget.
        assertEquals(3, HandshakeTester.l2tpPingAttempts(1_500))
        assertEquals(2, HandshakeTester.l2tpPingAttempts(600))
    }

    // ---------- AmneziaWG ----------
    private fun b64(b: ByteArray): String =
        Base64.getEncoder().encodeToString(b)

    private fun awgConfig(params: Map<String, String>,
                          raw: String = ""): ServerConfig =
        cfg(Protocol.AMNEZIAWG, params, raw)

    @Test fun amneziaInvalidPskExplicitError() {
        val base = mapOf(
            "privateKey" to b64(ByteArray(32) { 1 }),
            "publicKey" to b64(ByteArray(32) { 2 }))
        val short = AmneziaWgClient(
            awgConfig(base + ("presharedKey" to
                b64(ByteArray(16) { 3 }))))
        try {
            short.connect(1_000)
            fail("short PSK must be an explicit error")
        } catch (e: IllegalStateException) {
            assertTrue(e.message!!.contains("PresharedKey"))
        }
        val rawBad = AmneziaWgClient(awgConfig(base,
            raw = "[Peer]\nPresharedKey = !!!not-base64!!!\n"))
        try {
            rawBad.connect(1_000)
            fail("invalid raw PSK must be an explicit error")
        } catch (e: IllegalStateException) {
            assertTrue(e.message!!.contains("PresharedKey"))
        }
    }

    @Test fun amneziaHandshakeLockSuppressesDuplicates() {
        val sent = java.util.Collections
            .synchronizedList(mutableListOf<ByteArray>())
        val client = AmneziaWgClient(
            awgConfig(mapOf(
                "privateKey" to b64(ByteArray(32) { 1 }),
                "publicKey" to b64(ByteArray(32) { 2 }))),
            fakeTransport = Pair(
                { pkt: ByteArray -> sent += pkt.copyOf() },
                { _: Int -> null }))
        val method = AmneziaWgClient::class.java
            .getDeclaredMethod("sendHandshake",
                Boolean::class.javaPrimitiveType,
                Boolean::class.javaPrimitiveType)
        method.isAccessible = true
        val threads = (1..8).map {
            Thread { method.invoke(client, false, false) }
                .apply { isDaemon = true }
        }
        threads.forEach { it.start() }
        threads.forEach { it.join(5_000) }
        // Exactly one initiation (148 bytes) went out.
        assertEquals(1, sent.count { it.size == 148 })
        client.close()
    }

    @Test fun amneziaPreviousTransportExpiry() {
        assertFalse(AmneziaWgClient
            .isPreviousTransportExpired(0L, 1_000L))
        assertFalse(AmneziaWgClient
            .isPreviousTransportExpired(2_000L, 1_000L))
        assertTrue(AmneziaWgClient
            .isPreviousTransportExpired(2_000L, 2_000L))

        fun runCase(expiresMs: Long): List<ByteArray> {
            val delivered = mutableListOf<ByteArray>()
            val client = AmneziaWgClient(
                awgConfig(mapOf(
                    "privateKey" to b64(ByteArray(32) { 1 }),
                    "publicKey" to b64(ByteArray(32) { 2 }))),
                fakeTransport = Pair(
                    { _: ByteArray -> }, { _: Int -> null }),
                onIpPacket = { delivered += it })
            val ourIndex = byteArrayOf(9, 9, 9, 9)
            val peerIndex = byteArrayOf(7, 7, 7, 7)
            val previous = WgTransport(WgTransportKeys(
                sendKey = ByteArray(32) { 3 },
                receiveKey = ByteArray(32) { 4 },
                peerIndex = peerIndex, ourIndex = ourIndex))
            val sender = WgTransport(WgTransportKeys(
                sendKey = ByteArray(32) { 4 },
                receiveKey = ByteArray(32) { 3 },
                peerIndex = ourIndex, ourIndex = peerIndex))
            val prevField = AmneziaWgClient::class.java
                .getDeclaredField("previousTransport")
                .apply { isAccessible = true }
            val expField = AmneziaWgClient::class.java
                .getDeclaredField("previousTransportExpiresMs")
                .apply { isAccessible = true }
            prevField.set(client, previous)
            expField.setLong(client, expiresMs)
            val ip = ByteArray(20)
            ip[0] = 0x45
            ip[3] = 20
            val pkt = sender.encryptPacket(ip, 4)
            val handle = AmneziaWgClient::class.java
                .getDeclaredMethod("handlePacket",
                    ByteArray::class.java)
                .apply { isAccessible = true }
            handle.invoke(client, pkt)
            if (expiresMs <= System.currentTimeMillis())
                assertNull(prevField.get(client))
            client.close()
            return delivered
        }
        // Expired previous keypair: packet dropped.
        assertTrue(runCase(
            System.currentTimeMillis() - 1_000).isEmpty())
        // Unexpired previous keypair: still delivers.
        assertEquals(1, runCase(
            System.currentTimeMillis() + 60_000).size)
    }

    // ---------- OpenVPN profile ----------
    @Test fun openVpnRedirectGatewayNoAuthPinPasswordOnly() {
        val generated = OpenVpnProfile.build(cfg(
            Protocol.OPENVPN,
            mapOf("username" to "u", "password" to "p",
                "transport" to "udp")))
        assertTrue(generated.contains("redirect-gateway def1"))
        assertFalse(generated.contains("auth SHA256"))
        // Password-only credentials survive.
        val passOnly = OpenVpnProfile.build(cfg(
            Protocol.OPENVPN,
            mapOf("password" to "token123",
                "transport" to "udp")))
        assertTrue(passOnly.contains(
            "<auth-user-pass>\n\ntoken123\n</auth-user-pass>"))
        // Raw profile without redirect gets it appended.
        val raw = OpenVpnProfile.build(cfg(Protocol.OPENVPN,
            mapOf("username" to "u", "password" to "p"),
            raw = "client\nremote vpn.example.com 1194\n" +
                "<ca>\n-----BEGIN CERTIFICATE-----\n" +
                "AAAA\n-----END CERTIFICATE-----\n</ca>\n"))
        assertTrue(raw.contains("redirect-gateway def1"))
        // route-nopull is an explicit opt-out: respected.
        val noPull = OpenVpnProfile.build(cfg(Protocol.OPENVPN,
            mapOf("username" to "u", "password" to "p"),
            raw = "client\nremote vpn.example.com 1194\n" +
                "route-nopull\nroute 10.0.0.0 255.0.0.0\n"))
        assertFalse(noPull.contains("redirect-gateway"))
        // Existing redirect-gateway is not duplicated.
        val existing = OpenVpnProfile.build(cfg(
            Protocol.OPENVPN,
            mapOf("username" to "u", "password" to "p"),
            raw = "client\nremote vpn.example.com 1194\n" +
                "redirect-gateway def1\n"))
        assertEquals(1, existing.split("redirect-gateway")
            .size - 1)
    }

    // ---------- OpenConnect obtainCookie timeout ----------
    @Test fun blockingCallTimeoutCancelAndAbandon() {
        // Cancel path: onTimeout releases the worker.
        val latch = CountDownLatch(1)
        val cleaned = AtomicBoolean(false)
        val call = HandshakeTester.runBlockingWithTimeout(
            timeoutMs = 100, graceMs = 2_000,
            onTimeout = { latch.countDown() },
            workerFinally = { cleaned.set(true) },
        ) {
            latch.await(10, TimeUnit.SECONDS)
            7
        }
        assertTrue(call.timedOut)
        assertTrue(call.completed)
        assertEquals(7, call.value)
        assertTrue(cleaned.get())
        // Abandon path: worker ignores cancel, caller still
        // returns on time, cleanup runs when worker exits.
        val cleanedLatch = CountDownLatch(1)
        val start = System.currentTimeMillis()
        val abandoned = HandshakeTester
            .runBlockingWithTimeout(
                timeoutMs = 50, graceMs = 50,
                onTimeout = { },
                workerFinally = { cleanedLatch.countDown() },
            ) {
                Thread.sleep(800)
                9
            }
        assertTrue(abandoned.timedOut)
        assertFalse(abandoned.completed)
        assertNull(abandoned.value)
        assertTrue(System.currentTimeMillis() - start < 600)
        assertTrue(cleanedLatch.await(3, TimeUnit.SECONDS))
    }

    // ---------- Cidr IPv6 ----------
    @Test fun cidrIpv6Subtract() {
        // Half carve. v6-only includes gain no v4 default.
        assertEquals(listOf("fd80::/9"),
            Cidr.subtract(listOf("fd00::/8"),
                listOf("fd00::/9")))
        // Fully excluded.
        assertEquals(emptyList<String>(),
            Cidr.subtract(listOf("2001:db8::/32"),
                listOf("2001:db8::/32")))
        // No overlap: unchanged, canonical form.
        assertEquals(listOf("2001:db8::/32"),
            Cidr.subtract(listOf("2001:0db8:0000::/32"),
                listOf("fd00::/8")))
        // ::/0 minus a /32: no result covers the exclude,
        // and the complement is complete (128-32 ranges
        // collapse to the standard split count).
        val carved = Cidr.subtract(listOf("::/0"),
            listOf("2001:db8::/32"))
        assertTrue(carved.none { it.startsWith("2001:db8") })
        assertTrue(carved.contains("8000::/1"))
        assertTrue(carved.contains("4000::/2"))
        assertEquals(32, carved.size)
        // Mixed families carve independently.
        val mixed = Cidr.subtract(
            listOf("10.0.0.0/8", "fd00::/8"),
            listOf("10.0.0.0/9", "fd00::/9"))
        assertTrue(mixed.contains("10.128.0.0/9"))
        assertTrue(mixed.contains("fd80::/9"))
        // Full tunnel (empty includes) with a v6 exclude
        // returns carved v6 routes, not a bare ::/0.
        val full = Cidr.subtract(emptyList(),
            listOf("fd00::/8"))
        assertFalse(full.contains("::/0"))
        assertTrue(full.contains("::/1"))
        assertTrue(full.contains("0.0.0.0/0"))
        // Invalid v6 dropped, embedded IPv4 parsed.
        assertEquals(listOf("::ffff:c0a8:80/121"),
            Cidr.subtract(
                listOf("::ffff:192.168.0.0/120", "junk::zzz/8"),
                listOf("::ffff:192.168.0.0/121")))
        // Host bits in the include are masked off.
        assertEquals(listOf("2001:db8::/32"),
            Cidr.subtract(listOf("2001:db8::1/32"),
                emptyList()))
    }
}
