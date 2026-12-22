package app.kaveh.vpn

import app.kaveh.vpn.core.Cidr
import app.kaveh.vpn.core.MasqueKeys
import app.kaveh.vpn.core.Protocol
import app.kaveh.vpn.core.ServerConfig
import app.kaveh.vpn.core.SocketWarpTransport
import app.kaveh.vpn.core.TlsRecordSplit
import app.kaveh.vpn.core.WarpClient
import app.kaveh.vpn.core.X25519
import app.kaveh.vpn.core.masque.MasqueConfig
import app.kaveh.vpn.core.masque.MasqueVHttp
import app.kaveh.vpn.core.masque.MasqueXray
import app.kaveh.vpn.core.ppp.L2tpClient
import app.kaveh.vpn.core.ppp.MppeDirection
import app.kaveh.vpn.core.ppp.PppIpConfig
import app.kaveh.vpn.core.ppp.PppSession
import app.kaveh.vpn.core.ppp.PppTransport
import app.kaveh.vpn.core.ppp.SstpClient
import app.kaveh.vpn.core.wg.AmneziaWgClient
import app.kaveh.vpn.core.wg.AwgParams
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.Base64

/**
 * Deep-fix round (PPP/WG/WARP/MASQUE/Cidr/Crypto):
 * protect() fail-closed, cookie-resend bound,
 * RandomTrailers refusal, oversized PPP frames, MPPE
 * stateful desync, IPCP/CCP Terminate, Ack/IPCP
 * validation, ESP sequence exhaustion, X25519
 * small-order, MASQUE percent-decode + DER/IP validation
 * + builder rejection, WARP chunk cap/deadline/relay
 * timeout/API-response validation, Cidr strictness.
 */
class DeepFixPppWgTest {

    // ---------- 1: protect() fail-closed ----------

    @Test fun sstpProtectFalseAborts() {
        val client = SstpClient(
            host = "127.0.0.1", port = 443,
            username = "u", password = "p",
            protect = { false })
        try {
            client.connect(2_000)
            fail("protect=false must abort SSTP connect")
        } catch (e: IllegalStateException) {
            assertTrue(e.message!!.contains("SSTP"))
        }
        // Compatibility shapes must keep compiling: the
        // service's Boolean lambda and TestDesign's Unit
        // lambda (via HandshakeTester.protectTcp).
        SstpClient(host = "h", username = "u", password = "p",
            protect = { sock -> sock.isClosed })
        SstpClient(host = "h", username = "u", password = "p",
            protect = { })
        L2tpClient(host = "h", username = "u", password = "p",
            psk = "k", protect = { false })
    }

    // ---------- 2: cookie resend bound ----------

    @Test fun cookieResendRateLimitedAndCapped() {
        assertTrue(AmneziaWgClient.cookieResendAllowed(
            10_000, 0, 0))
        assertFalse(AmneziaWgClient.cookieResendAllowed(
            10_000, 9_500, 1)) // inside min interval
        assertTrue(AmneziaWgClient.cookieResendAllowed(
            11_500, 10_000, 1))
        assertFalse(AmneziaWgClient.cookieResendAllowed(
            100_000, 0,
            AmneziaWgClient.COOKIE_RESEND_MAX_PER_EPISODE))
    }

    // ---------- 4: RandomTrailers refused ----------

    @Test fun randomTrailersRefusedAtValidate() {
        fun cfg(raw: String) = ServerConfig(
            id = "t", name = "t", protocol = Protocol.AMNEZIAWG,
            host = "1.2.3.4", port = 51820, raw = raw)
        val on = AwgParams.fromConfig(
            cfg("Jc = 1\nRandomTrailers = 10\n"))
        assertTrue(on.randomTrailersEnabled)
        assertNotNull(on.validate())
        assertFalse(on.isPlainWireGuard)
        val off = AwgParams.fromConfig(
            cfg("RandomTrailers = 0\n"))
        assertFalse(off.randomTrailersEnabled)
        assertNull(off.validate())
    }

    // ---------- 14: X25519 small-order ----------

    @Test fun x25519AllZeroSharedSecretRejected() {
        val scalar = ByteArray(32) { (it + 1).toByte() }
        try {
            X25519.x25519(scalar, ByteArray(32))
            fail("small-order u=0 must be rejected")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("all-zero"))
        }
        // Base point still works.
        assertTrue(X25519.publicFromPrivate(scalar)
            .any { it != 0.toByte() })
    }

    // ---------- 13: ESP sequence exhaustion ----------

    @Test fun espSeqHardLimit() {
        assertFalse(L2tpClient.espSeqExhausted(0))
        assertFalse(L2tpClient.espSeqExhausted(
            0xefffffff.toInt()))
        assertFalse(L2tpClient.espSeqExhausted(
            (L2tpClient.ESP_SEQ_HARD_LIMIT - 1).toInt()))
        assertTrue(L2tpClient.espSeqExhausted(
            L2tpClient.ESP_SEQ_HARD_LIMIT.toInt()))
        assertTrue(L2tpClient.espSeqExhausted(-1)) // 0xffffffff
    }

    // ---------- 7: MPPE stateful desync ----------

    @Test fun mppeStatefulLossThenClearDesyncs() {
        val key = ByteArray(16) { (it * 3 + 1).toByte() }
        val sender = MppeDirection(key, 128, false)
        val receiver = MppeDirection(key, 128, false)
        val payload = byteArrayOf(0x00, 0x21, 0x45, 0, 0, 20)
        val p0 = sender.encrypt(payload)
        sender.encrypt(payload) // p1, lost
        sender.encrypt(payload) // p2, replaced by clear below
        val p3 = sender.encrypt(payload)
        assertNotNull(receiver.decrypt(p0))
        // Clear (C=0) packet at count 2 after loss of 1:
        // payload is deliverable, but the encrypted stream
        // is now desynced.
        val clear = byteArrayOf(0, 2) + payload
        assertTrue(receiver.decrypt(clear)!!
            .contentEquals(payload))
        // Next encrypted packet must be dropped as
        // desynced, not delivered as garbage.
        assertNull(receiver.decrypt(p3))
    }

    // ---------- PPP harness ----------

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
        val closedReasons = mutableListOf<String>()
        val session = PppSession(
            transport = object : PppTransport {
                override fun sendPppFrame(frame: ByteArray) {
                    sent += frame.copyOf()
                }
            },
            username = "vpn", password = "vpn",
            onIpConfig = { ipConfig = it },
            onClosed = { closedReasons += it },
        )
        fun protoOf(f: ByteArray): Int =
            ((f[0].toInt() and 0xff) shl 8) or
                (f[1].toInt() and 0xff)
        fun codeOf(f: ByteArray): Int = f[2].toInt() and 0xff
        fun idOf(f: ByteArray): Int = f[3].toInt() and 0xff
        fun lastSent(proto: Int, code: Int): ByteArray? =
            sent.lastOrNull {
                protoOf(it) == proto && codeOf(it) == code }
    }

    /** LCP up, no auth; IPCP request outstanding. */
    private fun lcpUpNoAuth(f: FakePpp) {
        f.session.start()
        val ourId = f.idOf(f.lastSent(0xc021, 1)!!)
        f.session.onFrame(frame(0xc021, 1, 10,
            option(1, byteArrayOf(0x05, 0xdc.toByte()))))
        f.session.onFrame(frame(0xc021, 2, ourId, ByteArray(0)))
    }

    // ---------- 5: oversized inbound frame ----------

    @Test fun oversizedPppFrameDroppedNotEchoed() {
        val f = FakePpp()
        f.session.start()
        val sentBefore = f.sent.size
        // ~60KB LCP Configure-Request full of unknown
        // options: must be dropped, not Reject-echoed.
        val big = frame(0xc021, 1, 7, ByteArray(60_000) { 99 })
        f.session.onFrame(big)
        assertEquals(sentBefore, f.sent.size)
        assertTrue(f.closedReasons.isEmpty())
        // Reject echo cap: peer request at the size limit
        // with unknown options -> Reject stays bounded and
        // its length field is consistent.
        val opts = ByteArray(1_400) { i ->
            if (i % 4 == 0) 99 else if (i % 4 == 1) 4 else 0
        }
        f.session.onFrame(frame(0xc021, 1, 8, opts))
        val reject = f.lastSent(0xc021, 4)
        assertNotNull(reject)
        assertTrue(reject!!.size <=
            2 + 4 + PppSession.MAX_CONTROL_DATA)
        val declared = ((reject[4].toInt() and 0xff) shl 8) or
            (reject[5].toInt() and 0xff)
        assertEquals(reject.size - 2, declared)
    }

    // ---------- 9: IPCP/CCP Terminate-Request ----------

    @Test fun ipcpTerminateAckedAndClosed() {
        val f = FakePpp()
        lcpUpNoAuth(f)
        f.session.onFrame(frame(0x8021, 5, 42, ByteArray(0)))
        val ack = f.lastSent(0x8021, 6)
        assertNotNull(ack)
        assertEquals(42, f.idOf(ack!!))
        assertTrue(f.session.closed)
        assertEquals(1, f.closedReasons.size)
    }

    @Test fun ccpTerminateAckedAndSettled() {
        val f = FakePpp()
        lcpUpNoAuth(f)
        f.session.onFrame(frame(0x80fd, 5, 43, ByteArray(0)))
        val ack = f.lastSent(0x80fd, 6)
        assertNotNull(ack)
        assertEquals(43, f.idOf(ack!!))
        assertFalse(f.session.closed)
    }

    // ---------- 12: Ack / IPCP validation ----------

    @Test fun lcpMalformedAckIgnored() {
        val f = FakePpp()
        f.session.start()
        val ourId = f.idOf(f.lastSent(0xc021, 1)!!)
        f.session.onFrame(frame(0xc021, 1, 10,
            option(1, byteArrayOf(0x05, 0xdc.toByte()))))
        // Malformed option chain in the Ack.
        f.session.onFrame(frame(0xc021, 2, ourId,
            byteArrayOf(1, 99, 0)))
        assertNull(f.lastSent(0x8021, 1))
        // Well-formed Ack completes LCP.
        f.session.onFrame(frame(0xc021, 2, ourId, ByteArray(0)))
        assertNotNull(f.lastSent(0x8021, 1))
    }

    @Test fun ipcpAckBroadcastIpRejected() {
        val f = FakePpp()
        lcpUpNoAuth(f)
        var id = f.idOf(f.lastSent(0x8021, 1)!!)
        f.session.onFrame(frame(0x8021, 3, id,
            ipOption(3, "10.0.0.2")))
        id = f.idOf(f.lastSent(0x8021, 1)!!)
        f.session.onFrame(frame(0x8021, 2, id,
            ipOption(3, "255.255.255.255")))
        assertNull(f.ipConfig)
        assertTrue(f.closedReasons.isNotEmpty())
    }

    @Test fun ipcpAckBroadcastDnsDropped() {
        val f = FakePpp()
        lcpUpNoAuth(f)
        var id = f.idOf(f.lastSent(0x8021, 1)!!)
        f.session.onFrame(frame(0x8021, 3, id,
            ipOption(3, "10.0.0.2") +
                ipOption(129, "8.8.8.8")))
        id = f.idOf(f.lastSent(0x8021, 1)!!)
        f.session.onFrame(frame(0x8021, 2, id,
            ipOption(3, "10.0.0.2") +
                ipOption(129, "255.255.255.255") +
                ipOption(131, "127.0.0.1")))
        f.session.onFrame(frame(0x8021, 1, 55,
            ipOption(3, "10.0.0.1")))
        assertNotNull(f.ipConfig)
        assertEquals("10.0.0.2", f.ipConfig!!.localIp)
        assertNull(f.ipConfig!!.dns1)
        assertNull(f.ipConfig!!.dns2)
    }

    @Test fun ipcpPeerBroadcastRemoteNakd() {
        val f = FakePpp()
        lcpUpNoAuth(f)
        f.session.onFrame(frame(0x8021, 1, 56,
            ipOption(3, "255.255.255.255")))
        assertNotNull(f.lastSent(0x8021, 3)) // Nak
        assertNull(f.lastSent(0x8021, 2))    // not Acked
    }

    // ---------- 3 + 8: MASQUE ----------

    private fun masqueCfg(
        priv: String, pub: String,
    ) = MasqueConfig(
        host = "162.159.198.2", port = 443,
        privateKeyDerB64 = priv,
        serverPublicKeyDerB64 = pub,
        addressV4 = "172.16.0.2/32",
        addressV6 = "2606:4700:110:8a36::2/128",
        vhttp = MasqueVHttp.H3)

    @Test fun masquePercentDecodeKeepsPlus() {
        assertEquals("ab+cd", MasqueConfig.dec("ab+cd"))
        assertEquals("ab+cd", MasqueConfig.dec("ab%2Bcd"))
        assertEquals("ab/cd", MasqueConfig.dec("ab%2Fcd"))
        try {
            MasqueConfig.dec("ab%zz")
            fail("bad percent escape must throw")
        } catch (e: IllegalArgumentException) { }
        // Full link: literal '+' in base64 keys survives.
        var keys = MasqueKeys.generate()
        var tries = 0
        while ('+' !in keys.privKeyDerB64 &&
            '+' !in keys.pubKeyDerB64 && tries++ < 200)
            keys = MasqueKeys.generate()
        val priv = keys.privKeyDerB64.replace("/", "%2F")
        val link = "masque://$priv@162.159.198.2:443" +
            "?publickey=${keys.pubKeyDerB64}" +
            "&address=172.16.0.2/32,2606:4700:110:8a36::2/128" +
            "&profile=cloudflare&vhttp=h3"
        val cfg = MasqueConfig.parseUri(link)
        assertEquals(keys.privKeyDerB64, cfg.privateKeyDerB64)
        assertEquals(keys.pubKeyDerB64,
            cfg.serverPublicKeyDerB64)
    }

    @Test fun masqueValidateRejectsBadIpAndKeys() {
        val keys = MasqueKeys.generate()
        masqueCfg(keys.privKeyDerB64, keys.pubKeyDerB64)
            .validate() // valid baseline
        fun bad(cfg: MasqueConfig, why: String) {
            try {
                cfg.validate()
                fail("must reject: $why")
            } catch (e: IllegalArgumentException) { }
        }
        val base = masqueCfg(keys.privKeyDerB64,
            keys.pubKeyDerB64)
        bad(base.copy(addressV4 = "999.1.1.1/32"), "999 octet")
        bad(base.copy(addressV4 = "2606:4700::2/32"),
            "v6 in v4 slot")
        bad(base.copy(addressV4 = "172.16.0.2/0"), "/0")
        bad(base.copy(addressV4 = "255.255.255.255/32"),
            "broadcast")
        bad(base.copy(addressV4 = "127.0.0.1/32"), "loopback")
        bad(base.copy(addressV6 = "172.16.0.2/128"),
            "v4 in v6 slot")
        bad(base.copy(addressV6 = "::1/128"), "v6 loopback")
        bad(base.copy(addressV6 = "ff02::1/128"), "v6 mcast")
        bad(base.copy(privateKeyDerB64 = "MHcCAQEEtest"),
            "truncated private DER")
        bad(base.copy(serverPublicKeyDerB64 = "MFkwEwYHtest"),
            "truncated SPKI")
        bad(base.copy(serverPublicKeyDerB64 =
            keys.privKeyDerB64), "private key as SPKI pin")
    }

    @Test fun masqueBuilderRejectsUnsupported() {
        val keys = MasqueKeys.generate()
        val base = masqueCfg(keys.privKeyDerB64,
            keys.pubKeyDerB64)
        // Defaults build fine.
        assertTrue(MasqueXray.outboundJson(base, MasqueVHttp.H3)
            .contains("\"protocol\":\"masque\""))
        fun bad(cfg: MasqueConfig, why: String) {
            try {
                MasqueXray.outboundJson(cfg, MasqueVHttp.H3)
                fail("builder must reject: $why")
            } catch (e: IllegalArgumentException) { }
        }
        bad(base.copy(idleTimeoutSec = 60), "idle 60")
        bad(base.copy(idleTimeoutSec = 0), "idle off")
        bad(base.copy(keepAliveSec = 10), "keepalive 10")
        bad(base.copy(path = "/custom"), "custom path")
        bad(base.copy(authority = "example.com"),
            "custom authority")
    }

    // ---------- 6: WARP chunk cap + deadline ----------

    @Test fun warpChunkedCapInsideLoop() {
        val headers = mapOf("transfer-encoding" to "chunked")
        // One chunk larger than the cap: rejected on the
        // size line, before its bytes are read.
        try {
            SocketWarpTransport.readResponseBodyCapped(
                ByteArrayInputStream(
                    "800\r\n".toByteArray()),
                headers, cap = 1024)
            fail("oversized chunk must throw")
        } catch (e: java.io.IOException) {
            assertTrue(e.message!!.contains("too large"))
        }
        // Content-Length past the cap.
        try {
            SocketWarpTransport.readResponseBodyCapped(
                ByteArrayInputStream(ByteArray(0)),
                mapOf("content-length" to "999999"),
                cap = 1024)
            fail("oversized content-length must throw")
        } catch (e: java.io.IOException) { }
        // Normal chunked body still parses.
        val body = SocketWarpTransport.readResponseBodyCapped(
            ByteArrayInputStream(
                "5\r\nhello\r\n0\r\n\r\n".toByteArray()),
            headers, cap = 1024)
        assertEquals("hello", body)
    }

    @Test fun warpHttpAbsoluteDeadline() {
        // Deadline already passed: trickle cannot extend it.
        try {
            SocketWarpTransport.readResponseBodyCapped(
                ByteArrayInputStream("x".toByteArray()),
                mapOf("content-length" to "1"),
                deadlineMs = 1_000, nowMs = { 2_000 })
            fail("past deadline must throw")
        } catch (e: java.net.SocketTimeoutException) { }
    }

    // ---------- 10: relay accept timeout ----------

    @Test fun relayAcceptTimeoutClosesUpstream() {
        val upstream = Socket()
        TlsRecordSplit.startRelay(upstream,
            acceptTimeoutMs = 300)
        val deadline = System.currentTimeMillis() + 3_000
        while (!upstream.isClosed &&
            System.currentTimeMillis() < deadline)
            Thread.sleep(50)
        assertTrue("upstream must be closed on " +
            "accept timeout", upstream.isClosed)
    }

    // ---------- 11: WARP API response trust ----------

    private fun warpJson(
        peerPub: String, v4: String,
        id: String = "dev-1", token: String = "tok-1",
    ): Map<String, Any?> = mapOf(
        "id" to id, "token" to token,
        "config" to mapOf(
            "client_id" to "AAEC",
            "peers" to listOf(mapOf(
                "public_key" to peerPub,
                "endpoint" to mapOf(
                    "host" to "engage.cloudflareclient.com:2408"))),
            "interface" to mapOf("addresses" to mapOf(
                "v4" to v4, "v6" to "2606:4700:110:1::2"))))

    @Test fun warpAccountValidation() {
        val peer = Base64.getEncoder()
            .encodeToString(ByteArray(32) { 2 })
        val priv = Base64.getEncoder()
            .encodeToString(ByteArray(32) { 1 })
        assertNotNull(WarpClient.parseWarpAccount(
            warpJson(peer, "172.16.0.2"), priv, "now"))
        // Short peer key.
        assertNull(WarpClient.parseWarpAccount(
            warpJson("cGVlcnB1Yg==", "172.16.0.2"), priv, "now"))
        // Broadcast client IP.
        assertNull(WarpClient.parseWarpAccount(
            warpJson(peer, "255.255.255.255"), priv, "now"))
        // CRLF token (header injection).
        assertNull(WarpClient.parseWarpAccount(
            warpJson(peer, "172.16.0.2",
                token = "abc\r\nInjected: x"), priv, "now"))
        // Path-traversal device id.
        assertNull(WarpClient.parseWarpAccount(
            warpJson(peer, "172.16.0.2", id = "../etc"),
            priv, "now"))
        assertFalse(WarpClient.isValidToken("a b"))
        assertFalse(WarpClient.isValidDeviceId(".."))
        assertEquals("a%2Fb%20c",
            WarpClient.encodePathSegment("a/b c"))
    }

    @Test fun masqueAccountSpkiValidation() {
        val keys = MasqueKeys.generate()
        fun json(pub: String): Map<String, Any?> = mapOf(
            "config" to mapOf(
                "peers" to listOf(mapOf(
                    "public_key" to pub,
                    "endpoint" to mapOf(
                        "v4" to "162.159.198.1:0",
                        "ports" to listOf(443)))),
                "interface" to mapOf("addresses" to mapOf(
                    "v4" to "172.16.0.2",
                    "v6" to "2606::2"))))
        assertNotNull(WarpClient.parseMasqueAccount(
            json(keys.pubKeyDerB64), keys.privKeyDerB64,
            "dev-1", "tok-1", "now"))
        assertNull(WarpClient.parseMasqueAccount(
            json("AAAA"), keys.privKeyDerB64,
            "dev-1", "tok-1", "now"))
        assertNull(WarpClient.parseMasqueAccount(
            json(keys.pubKeyDerB64), keys.privKeyDerB64,
            "../etc", "tok-1", "now"))
    }

    // ---------- 15: Cidr ----------

    @Test fun cidrV6OnlyNoV4Default() {
        assertEquals(listOf("fd80::/9"),
            Cidr.subtract(listOf("fd00::/8"),
                listOf("fd00::/9")))
        assertEquals(listOf("::/0"),
            Cidr.subtract(listOf("junk", "::/0"), emptyList()))
        // Empty includes still means full tunnel.
        assertTrue(Cidr.subtract(emptyList(), emptyList())
            .contains("0.0.0.0/0"))
    }

    @Test fun cidrStrictGrammar() {
        assertNull(Cidr.parse("+1.2.3.4/32"))
        assertNull(Cidr.parse("010.0.0.0/8"))
        assertNull(Cidr.parse("10.0.0.0/+8"))
        assertNull(Cidr.parse("10.0.0.0/-0"))
        assertNull(Cidr.parse("10.0.0.0/08"))
        assertNull(Cidr.parse("999.1.1.1/32"))
        assertNull(Cidr.parse6("+1::/8"))
        assertNull(Cidr.parse6("-0::/8"))
        assertNull(Cidr.parse6("fd00::/08"))
        assertNotNull(Cidr.parse("10.0.0.0/8"))
        assertNotNull(Cidr.parse6("2001:0db8::/32"))
    }

    @Test fun cidrNetmaskExcludesParsed() {
        assertEquals(listOf("10.128.0.0/9"),
            Cidr.subtract(listOf("10.0.0.0/8"),
                listOf("10.0.0.0/255.128.0.0")))
        assertEquals(listOf("10.128.0.0/9"),
            Cidr.subtract(listOf("10.0.0.0/8"),
                listOf("10.0.0.0 255.128.0.0")))
        // Non-contiguous mask is invalid, dropped.
        assertNull(Cidr.parse("10.0.0.0/255.0.255.0"))
    }

    @Test fun cidrMergeDedupeAndCap() {
        // Overlapping/adjacent includes merge; duplicates
        // in the output are gone.
        assertEquals(listOf("10.0.0.0/24"),
            Cidr.subtract(
                listOf("10.0.0.0/25", "10.0.0.128/25",
                    "10.0.0.0/25"),
                emptyList()))
        // Many disjoint excludes: merged + capped, no
        // blow-up, result stays bounded.
        val excludes = (0 until 3000).map {
            "10.${it / 256}.${it % 256}.0/32" }
        val out = Cidr.subtract(
            listOf("10.0.0.0/8"), excludes)
        assertTrue(out.isNotEmpty())
        assertEquals(out.distinct(), out)
    }
}
