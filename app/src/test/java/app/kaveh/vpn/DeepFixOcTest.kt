package app.kaveh.vpn

import app.kaveh.vpn.core.OpenConnectAuthForm
import app.kaveh.vpn.core.openconnect.F5ConfigParser
import app.kaveh.vpn.core.openconnect.F5Engine
import app.kaveh.vpn.core.openconnect.F5Json
import app.kaveh.vpn.core.openconnect.F5Ppp
import app.kaveh.vpn.core.openconnect.GpEngine
import app.kaveh.vpn.core.openconnect.GpProto
import app.kaveh.vpn.core.openconnect.NcEngine
import app.kaveh.vpn.core.openconnect.OcAuthException
import app.kaveh.vpn.core.openconnect.OcCallbacks
import app.kaveh.vpn.core.openconnect.OcCredentials
import app.kaveh.vpn.core.openconnect.OcDtlsClient
import app.kaveh.vpn.core.openconnect.OcException
import app.kaveh.vpn.core.openconnect.OcFormFiller
import app.kaveh.vpn.core.openconnect.OcHttpConnection
import app.kaveh.vpn.core.openconnect.OcIpConfig
import app.kaveh.vpn.core.openconnect.OcMsg
import app.kaveh.vpn.core.openconnect.OcUtil
import app.kaveh.vpn.core.openconnect.PulseWire
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.BufferedInputStream
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.io.PipedInputStream
import java.io.PipedOutputStream
import java.net.DatagramSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.Collections
import java.util.zip.GZIPOutputStream

/** Regression tests for the deep OpenConnect fix round. */
class DeepFixOcTest {

    private val cb = object : OcCallbacks {
        override fun protectSocket(socket: Socket) = true
        override fun protectDatagram(socket: DatagramSocket) = true
        override fun log(message: String) {}
        override fun onIpConfig(cfg: OcIpConfig) {}
        override fun onIpPacket(packet: ByteArray) {}
        override fun onClosed(reason: String) {}
    }

    // 1. DTLS replay window is marked only after MAC verification.
    @Test fun dtlsSpoofedHighSeqDoesNotBlackhole() {
        val cMac = ByteArray(20) { 1 }; val sMac = ByteArray(20) { 2 }
        val cKey = ByteArray(16) { 3 }; val sKey = ByteArray(16) { 4 }
        val client = OcDtlsClient(
            "127.0.0.1", 443, ByteArray(32) { 5 }, ByteArray(48) { 6 },
            "AES128-SHA", protect = { true })
        client.setKeysForTest(cMac, sMac, cKey, sKey)
        val got = mutableListOf<ByteArray>()
        client.setUpForTest(onPacket = { _, p -> got += p })
        // Spoofed epoch-1 record, huge seq, garbage payload (bad MAC).
        client.handleDatagram(
            client.record(OcDtlsClient.REC_APP_DATA, 1, 1_000_000,
                ByteArray(48) { 9 }))
        // Legitimate server record seq 0 must still be delivered.
        val server = OcDtlsClient(
            "127.0.0.1", 443, ByteArray(32) { 5 }, ByteArray(48) { 6 },
            "AES128-SHA", protect = { true })
        server.setKeysForTest(sMac, cMac, sKey, cKey)
        val ip = ByteArray(20).also { it[0] = 0x45 }
        val wire = server.encryptRecord(
            OcDtlsClient.REC_APP_DATA, byteArrayOf(0) + ip)
        client.handleDatagram(wire)
        assertEquals(1, got.size)
        // Replay of the same record is dropped.
        client.handleDatagram(wire)
        assertEquals(1, got.size)
    }

    // 17. Fragment map is capped.
    @Test fun dtlsFragmentCap() {
        val client = OcDtlsClient(
            "127.0.0.1", 443, ByteArray(32) { 5 }, ByteArray(48) { 6 },
            "AES128-SHA", protect = { true })
        fun frag(seq: Int): ByteArray {
            val body = ByteArray(12 + 4)
            body[0] = 2
            OcDtlsClient.put24(body, 1, 1000) // total
            body[4] = (seq ushr 8).toByte(); body[5] = seq.toByte()
            OcDtlsClient.put24(body, 6, 0)
            OcDtlsClient.put24(body, 9, 4)
            return body
        }
        repeat(50) { client.parseHandshake(frag(it)) }
        // No crash / unbounded growth is observable via completion;
        // a complete unfragmented message still parses afterwards.
        val whole = ByteArray(12 + 3)
        whole[0] = 2; OcDtlsClient.put24(whole, 1, 3)
        OcDtlsClient.put24(whole, 9, 3)
        assertEquals(1, client.parseHandshake(whole).size)
    }

    // 2/7/18. Form filler: OTP rules + exact group + unrelated select.
    @Test fun formFillerOtpAndGroupRules() {
        val otpOpts = listOf(
            OpenConnectAuthForm.Opt(1, "username", "Username", 0),
            OpenConnectAuthForm.Opt(2, "password", "Password", 0),
            OpenConnectAuthForm.Opt(2, "secondary_password", "OTP", 0),
        )
        // Blank OTP: never fill secondary with the main password.
        try {
            OcFormFiller(OcCredentials("u", "p", ""))
                .fill(otpOpts, null)
            fail("blank OTP must fail")
        } catch (e: OcAuthException) {
            assertEquals(OcMsg.OTP_REQUIRED, e.message)
        }
        // Test path: OTP present but must not be submitted.
        try {
            OcFormFiller(OcCredentials("u", "p", "123456"),
                authOnly = true).fill(otpOpts, null)
            fail("authOnly must not submit OTP")
        } catch (e: OcAuthException) {
            assertEquals(OcMsg.OTP_REQUIRED, e.message)
        }
        // Exact group only: "corp" must not fuzzy-match "corp-vpn".
        val filler = OcFormFiller(
            OcCredentials("u", "p", authGroup = "corp"))
        try {
            filler.groupIndex(listOf("corp-vpn", "other"))
            fail("fuzzy group match must fail")
        } catch (e: OcAuthException) { /* expected */ }
        assertEquals(1, filler.groupIndex(listOf("other", "CORP")))
        // Unrelated select does not throw for a configured group.
        val withSelect = listOf(
            OpenConnectAuthForm.Opt(1, "username", "Username", 0),
            OpenConnectAuthForm.Opt(2, "password", "Password", 0),
            OpenConnectAuthForm.Opt(3, "language", "Language", 0,
                listOf("en", "fa")),
        )
        OcFormFiller(OcCredentials("u", "p", authGroup = "corp"))
            .fill(withSelect, null)
    }

    // 3/12. OcHttp: path injection, gzip bomb, negative chunk, headers.
    private class FakeSocket(
        private val input: InputStream,
    ) : Socket() {
        private val out = ByteArrayOutputStream()
        @Volatile private var closedFlag = false
        override fun getInputStream(): InputStream = input
        override fun getOutputStream(): OutputStream = out
        override fun setSoTimeout(timeout: Int) {}
        override fun setTcpNoDelay(on: Boolean) {}
        override fun isClosed(): Boolean = closedFlag
        override fun isConnected(): Boolean = !closedFlag
        override fun close() { closedFlag = true }
    }

    private fun httpWith(response: ByteArray): OcHttpConnection =
        OcHttpConnection("gw.example", 443, { true }, "ua",
            socketFactory = { _, _ ->
                FakeSocket(ByteArrayInputStream(response)) })

    @Test fun httpPathInjectionRejected() {
        assertFalse(OcUtil.isValidHttpPath("/x HTTP/1.1\r\nInjected: 1"))
        assertFalse(OcUtil.isValidHttpPath("http://evil.example/"))
        assertTrue(OcUtil.isValidHttpPath("/ssl-tunnel?a=b"))
        try {
            httpWith(ByteArray(0)).request("GET", "/x\r\nInjected: 1")
            fail("injected path must fail")
        } catch (e: OcException) { /* expected */ }
    }

    @Test fun httpGzipBombCapped() {
        val gz = ByteArrayOutputStream()
        GZIPOutputStream(gz).use { it.write(ByteArray(9 * 1024 * 1024)) }
        val body = gz.toByteArray()
        val resp = ("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n" +
            "Content-Length: ${body.size}\r\n\r\n")
            .toByteArray() + body
        try {
            httpWith(resp).request("GET", "/")
            fail("gzip bomb must fail")
        } catch (e: OcException) { /* expected */ }
    }

    @Test fun httpNegativeChunkRejected() {
        val resp = ("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n" +
            "\r\n-1\r\nhello\r\n0\r\n\r\n").toByteArray()
        try {
            httpWith(resp).request("GET", "/")
            fail("negative chunk must fail")
        } catch (e: OcException) { /* expected */ }
    }

    @Test fun httpHeaderCountCapped() {
        val sb = StringBuilder("HTTP/1.1 200 OK\r\n")
        repeat(300) { sb.append("X-H$it: v\r\n") }
        sb.append("Content-Length: 0\r\n\r\n")
        try {
            httpWith(sb.toString().toByteArray()).request("GET", "/")
            fail("header flood must fail")
        } catch (e: OcException) { /* expected */ }
    }

    @Test fun httpTricklePastDeadline() {
        val slow = object : InputStream() {
            private val data =
                "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
                    .toByteArray()
            private var i = 0
            override fun read(): Int {
                Thread.sleep(30)
                return if (i < data.size) data[i++].toInt() and 0xff
                else -1
            }
        }
        val conn = OcHttpConnection("gw.example", 443, { true }, "ua",
            socketFactory = { _, _ -> FakeSocket(slow) })
        conn.readTimeoutMs = 120
        try {
            conn.request("GET", "/")
            fail("trickle past deadline must fail")
        } catch (e: OcException) {
            assertEquals(OcMsg.TIMEOUT, e.message)
        }
    }

    // 4. Stateful incremental frame readers (GP TLS + Pulse IF-T).
    private class TimeoutOnceStream(
        private val data: ByteArray,
        private val throwAfter: Int,
    ) : InputStream() {
        private var i = 0
        private var thrown = false
        override fun read(): Int {
            val b = ByteArray(1)
            val n = read(b, 0, 1)
            return if (n < 0) -1 else b[0].toInt() and 0xff
        }
        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (!thrown && i >= throwAfter) {
                thrown = true
                throw SocketTimeoutException("mid-frame")
            }
            if (i >= data.size) return -1
            val n = minOf(len, data.size - i,
                if (thrown) Int.MAX_VALUE else throwAfter - i)
            if (n <= 0) {
                thrown = true
                throw SocketTimeoutException("mid-frame")
            }
            data.copyInto(b, off, i, i + n)
            i += n
            return n
        }
    }

    @Test fun gpTlsFrameReaderSurvivesMidFrameTimeout() {
        val ip = ByteArray(20).also { it[0] = 0x45 }
        val wire = GpProto.tlsFrame(ip)
        val reader = GpProto.TlsFrameReader(
            TimeoutOnceStream(wire, throwAfter = 10))
        try {
            reader.readFrame()
            fail("first read should time out mid-frame")
        } catch (e: SocketTimeoutException) { /* expected */ }
        val frame = reader.readFrame()!!
        assertFalse(frame.isKeepalive)
        assertTrue(ip.contentEquals(frame.payload))
        // kind 0 with payload is consumed, stream stays in sync.
        val kind0 = GpProto.tlsFrame(ip).also { it[8] = 0 }
        val r2 = GpProto.TlsFrameReader(
            ByteArrayInputStream(kind0 + wire))
        assertTrue(r2.readFrame()!!.isKeepalive)
        assertTrue(ip.contentEquals(r2.readFrame()!!.payload))
    }

    @Test fun pulseIftReaderSurvivesMidFrameTimeout() {
        val wire = PulseWire.encodeIft(
            PulseWire.VENDOR_JUNIPER, PulseWire.TYPE_DATA, 7,
            byteArrayOf(0x45, 0, 0, 20))
        val reader = PulseWire.IftReader(
            TimeoutOnceStream(wire, throwAfter = 5))
        try {
            reader.readPacket()
            fail("first read should time out mid-frame")
        } catch (e: SocketTimeoutException) { /* expected */ }
        val pkt = reader.readPacket()
        assertEquals(PulseWire.TYPE_DATA, pkt.type)
        assertEquals(4, pkt.payload.size)
    }

    // 10/11. GP ESP + config/gateway validation.
    @Test fun gpValidation() {
        val gw = GpProto.Gateway("gw1", null, "10.0.0.1", null, 1, false)
        assertNull(GpProto.selectGateway(listOf(gw), "nope"))
        assertEquals(gw, GpProto.selectGateway(listOf(gw), ""))
        assertEquals(gw, GpProto.selectGateway(listOf(gw), "GW1"))

        fun config(sslUrl: String, akey: String): String {
            val ekey = "aa".repeat(16)
            return "<response status=\"success\">" +
                "<need-tunnel>yes</need-tunnel>" +
                "<ip-address>999.1.1.1</ip-address>" +
                "<netmask>255.0.255.0</netmask>" +
                "<dns><member>8.8.8.8</member>" +
                "<member>not-an-ip</member></dns>" +
                "<ssl-tunnel-url>$sslUrl</ssl-tunnel-url>" +
                "<gw-address>10.0.0.1</gw-address>" +
                "<ipsec><udp-port>4501</udp-port>" +
                "<enc-algo>aes-128-cbc</enc-algo>" +
                "<hmac-algo>sha1</hmac-algo>" +
                "<c2s-spi>11</c2s-spi><s2c-spi>22</s2c-spi>" +
                "<ekey-c2s><val>$ekey</val></ekey-c2s>" +
                "<ekey-s2c><val>$ekey</val></ekey-s2c>" +
                "<akey-c2s><val>$akey</val></akey-c2s>" +
                "<akey-s2c><val>$akey</val></akey-s2c>" +
                "</ipsec></response>"
        }
        // Bad akey length -> ESP null (TLS fallback), bad IPs dropped.
        val cfg = GpProto.parseGetConfig(
            config("/ssl-tunnel-connect.sslvpn", "bb"))!!
        assertNull(cfg.esp)
        assertNull(cfg.ip.addr)
        assertNull(cfg.ip.netmask)
        assertEquals(listOf("8.8.8.8"), cfg.ip.dns)
        // Valid ESP parses.
        val cfg2 = GpProto.parseGetConfig(
            config("/ssl-tunnel-connect.sslvpn", "bb".repeat(20)))!!
        assertTrue(cfg2.esp != null)
        // Request-line injection in ssl-tunnel-url -> config rejected.
        assertNull(GpProto.parseGetConfig(
            config("/x HTTP/1.1", "bb".repeat(20))))
    }

    // 13. Pulse fingerprint formats.
    @Test fun pulseFingerprint() {
        val actual = "0123456789abcdef0123456789abcdef"
        assertTrue(PulseWire.fingerprintMatches(
            "01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef", actual))
        assertTrue(PulseWire.fingerprintMatches(actual.uppercase(), actual))
        assertFalse(PulseWire.fingerprintMatches("0123", actual))
        assertFalse(PulseWire.fingerprintMatches(
            "0123456789abcdef0123456789abcdeg", actual))
        assertFalse(PulseWire.fingerprintMatches(
            "ffffffffffffffffffffffffffffffff", actual))
    }

    // 18. Nc header ranges + STF oversize.
    @Test fun ncHeaderRanges() {
        val p = NcEngine.parseConnectHeaders(mapOf(
            "x-cstp-address" to listOf("10.0.0.2"),
            "x-cstp-netmask" to listOf("255.0.255.0"),
            "x-cstp-address-ip6" to listOf("fd00::2/999"),
            "x-dtls-port" to listOf("70000"),
            "x-cstp-dpd" to listOf("999999"),
        ))
        assertNull(p.config.netmask)
        assertNull(p.config.netmask6)
        assertEquals(0, p.dtlsPort)
        assertTrue(p.cstpDpdSec in 0..3600)
        assertEquals(0, NcEngine.stfFrame(0, ByteArray(70_000)).size)
        assertTrue(NcEngine.stfFrame(0, ByteArray(10)).isNotEmpty())
    }

    // 14/16/18. F5 JSON depth, CDATA $, PPP ack rules.
    @Test fun f5JsonDepthAndCdata() {
        try {
            F5Json.parse("[".repeat(200) + "]".repeat(200))
            fail("deep JSON must fail")
        } catch (e: IllegalArgumentException) { /* expected */ }
        val cfg = F5ConfigParser.parseConnect(
            "<root><ur_Z><![CDATA[a$1b]]></ur_Z>" +
                "<Session_ID>s1</Session_ID><IPV4_0>1</IPV4_0>" +
                "<DNS9999999999>8.8.8.8</DNS9999999999>" +
                "<DNS0>1.1.1.1</DNS0></root>")
        assertEquals("a\$1b", cfg.urZ)
        assertEquals(listOf("1.1.1.1"), cfg.dns)
    }

    private fun pppFrame(proto: Int, code: Int, id: Int,
                         data: ByteArray): ByteArray {
        val body = byteArrayOf(code.toByte(), id.toByte(),
            ((data.size + 4) ushr 8).toByte(),
            (data.size + 4).toByte()) + data
        return byteArrayOf(0xff.toByte(), 0x03,
            (proto ushr 8).toByte(), proto.toByte()) + body
    }

    private fun sentId(frame: ByteArray): Int =
        frame[5].toInt() and 0xff // FF03 proto(2) code id

    @Test fun f5PppRequiresRealPeerAck() {
        val sent = mutableListOf<ByteArray>()
        val ppp = F5Ppp(
            wantV4 = true, wantV6 = false,
            desiredIp4 = "10.0.0.2", desiredIp6 = null,
            solicitDns = false, solicitNbns = false,
            sendFrame = { sent += it },
            log = {}, onIpPacket = {})
        ppp.start()
        val lcpId = sentId(sent.last())
        // Peer LCP request (no options) -> we ack it.
        ppp.onFrame(pppFrame(0xc021, 1, 9, ByteArray(0)))
        // Our LCP acked -> IPCP starts.
        ppp.onFrame(pppFrame(0xc021, 2, lcpId, ByteArray(0)))
        val ipcpId = sentId(sent.last())
        // IPCP ack for us, but peer never sent its own request:
        // grace expiry must NOT bring the network up.
        ppp.onFrame(pppFrame(0x8021, 2, ipcpId, ByteArray(0)))
        ppp.tick(System.currentTimeMillis() + 60_000)
        assertFalse(ppp.networkUp)
        // Real peer IPCP request -> ack -> network up.
        val peerOpt = byteArrayOf(3, 6, 10, 0, 0, 1)
        ppp.onFrame(pppFrame(0x8021, 1, 4, peerOpt))
        assertTrue(ppp.networkUp)
    }

    @Test fun f5PppNakZeroAndAuthRejectRetransmit() {
        val sent = mutableListOf<ByteArray>()
        val ppp = F5Ppp(
            wantV4 = true, wantV6 = false,
            desiredIp4 = "10.0.0.2", desiredIp6 = null,
            solicitDns = false, solicitNbns = false,
            sendFrame = { sent += it },
            log = {}, onIpPacket = {})
        ppp.start()
        // Auth option rejected twice (retransmit) -> still alive.
        val authOpt = byteArrayOf(3, 4, 0xc0.toByte(), 0x23)
        ppp.onFrame(pppFrame(0xc021, 1, 9, authOpt))
        ppp.onFrame(pppFrame(0xc021, 1, 9, authOpt))
        assertNull(ppp.deadReason)
        // Drive to IPCP, then Nak 0.0.0.0 -> dead, not accepted.
        val lcpId = sentId(sent.first())
        ppp.onFrame(pppFrame(0xc021, 1, 10, ByteArray(0)))
        ppp.onFrame(pppFrame(0xc021, 2, lcpId, ByteArray(0)))
        val ipcpId = sentId(sent.last())
        val nak = byteArrayOf(3, 6, 0, 0, 0, 0)
        ppp.onFrame(pppFrame(0x8021, 3, ipcpId, nak))
        assertTrue(ppp.deadReason != null)
        assertFalse(ppp.networkUp)
    }

    // 2. authenticate() must not burn OTP (GP + Nc + F5 fake gateways).
    private class PipeServer(
        private val handler: (String, String) -> Pair<String, String>,
    ) {
        val requests = Collections.synchronizedList(
            mutableListOf<Pair<String, String>>())
        fun newConnection(): Socket {
            val clientIn = PipedInputStream(65_536)
            val serverOut = PipedOutputStream(clientIn)
            val serverIn = PipedInputStream(65_536)
            val clientOut = PipedOutputStream(serverIn)
            Thread { handle(serverIn, serverOut) }
                .apply { isDaemon = true }.start()
            return PipeSocket(clientIn, clientOut)
        }

        private class PipeSocket(
            private val input: PipedInputStream,
            private val output: PipedOutputStream,
        ) : Socket() {
            @Volatile private var closedFlag = false
            override fun getInputStream(): InputStream = input
            override fun getOutputStream(): OutputStream = output
            override fun setSoTimeout(timeout: Int) {}
            override fun setTcpNoDelay(on: Boolean) {}
            override fun isClosed(): Boolean = closedFlag
            override fun isConnected(): Boolean = !closedFlag
            override fun close() {
                if (!closedFlag) {
                    closedFlag = true
                    try { output.close() } catch (_: Exception) {}
                    try { input.close() } catch (_: Exception) {}
                }
            }
        }

        private fun handle(rawIn: PipedInputStream,
                           out: PipedOutputStream) {
            try {
                val input = BufferedInputStream(rawIn)
                val head = StringBuilder()
                var state = 0
                while (state < 4) {
                    val b = input.read()
                    if (b < 0) return
                    head.append(b.toChar())
                    state = when {
                        state == 0 && b == '\r'.code -> 1
                        state == 1 && b == '\n'.code -> 2
                        state == 2 && b == '\r'.code -> 3
                        state == 3 && b == '\n'.code -> 4
                        else -> if (b == '\r'.code) 1 else 0
                    }
                }
                val path = head.lineSequence().first()
                    .split(" ").getOrNull(1) ?: return
                val len = Regex("(?im)^Content-Length:\\s*(\\d+)")
                    .find(head)?.groupValues?.get(1)?.toIntOrNull() ?: 0
                val body = ByteArray(len)
                var off = 0
                while (off < len) {
                    val n = input.read(body, off, len - off)
                    if (n < 0) break
                    off += n
                }
                val bodyText = String(body, 0, off, Charsets.UTF_8)
                requests.add(path to bodyText)
                val (extraHeaders, respBody) = handler(path, bodyText)
                val bytes = respBody.toByteArray(Charsets.UTF_8)
                out.write(("HTTP/1.1 200 OK\r\n" + extraHeaders +
                    "Content-Length: ${bytes.size}\r\n" +
                    "Connection: close\r\n\r\n")
                    .toByteArray(Charsets.US_ASCII))
                out.write(bytes)
                out.flush()
            } catch (_: Exception) {
            } finally {
                try { out.close() } catch (_: Exception) {}
                try { rawIn.close() } catch (_: Exception) {}
            }
        }
    }

    @Test(timeout = 20_000) fun gpAuthenticateDoesNotBurnOtp() {
        val server = PipeServer { path, _ ->
            when {
                path.contains("prelogin") -> "" to
                    "<prelogin-response><status>Success</status>" +
                    "</prelogin-response>"
                path.contains("login.esp") -> "" to
                    "<script>respStatus = \"Challenge\";" +
                    "respMsg = \"Enter OTP\";" +
                    "inputStr.value = \"abc\";</script>"
                else -> "" to "ok"
            }
        }
        val engine = GpEngine(
            "127.0.0.1", 443,
            OcCredentials("u", "p", "123456", authGroup = "gateway"),
            cb, socketFactory = { _, _ -> server.newConnection() })
        try {
            engine.authenticate(10_000)
            fail("OTP challenge on test path must fail")
        } catch (e: OcAuthException) {
            assertEquals(OcMsg.OTP_REQUIRED, e.message)
        }
        val logins = server.requests.filter {
            it.first.endsWith("/login.esp") }
        assertEquals(1, logins.size)
        assertFalse(logins.any { it.second.contains("123456") })
    }

    @Test(timeout = 20_000) fun ncAuthenticateDoesNotBurnOtp() {
        val form = "<?xml version=\"1.0\"?>" +
            "<config-auth type=\"auth-request\">" +
            "<auth id=\"main\"><form action=\"/\">" +
            "<input type=\"text\" name=\"username\"/>" +
            "<input type=\"password\" name=\"password\"/>" +
            "<input type=\"password\" name=\"secondary_password\"/>" +
            "</form></auth></config-auth>"
        val server = PipeServer { _, _ -> "" to form }
        val engine = NcEngine(
            "gw.example", 443,
            OcCredentials("u", "p", "123456"), cb,
            socketFactory = { _, _ -> server.newConnection() })
        try {
            engine.authenticate(10_000)
            fail("OTP form on test path must fail")
        } catch (e: OcAuthException) {
            assertEquals(OcMsg.OTP_REQUIRED, e.message)
        }
        // Only the init POST went out; no credential/OTP submission.
        assertEquals(1, server.requests.size)
        assertFalse(server.requests.any {
            it.second.contains("123456") })
    }

    @Test(timeout = 20_000) fun f5PreAuthCookiesDoNotSkipLogin() {
        val page = "<html><form id=\"auth_form\" " +
            "action=\"/my.policy\" method=\"post\">" +
            "<input type=\"text\" name=\"username\">" +
            "<input type=\"password\" name=\"password\">" +
            "<input type=\"text\" name=\"otp\" label=\"OTP\">" +
            "</form></html>"
        val server = PipeServer { _, _ ->
            "Set-Cookie: MRHSession=preauth; path=/\r\n" +
                "Set-Cookie: F5_ST=preauth; path=/\r\n" to page
        }
        val engine = F5Engine(
            "gw.example", 443,
            OcCredentials("u", "p", "123456"), cb,
            socketFactory = { _, _ -> server.newConnection() })
        try {
            engine.authenticate(10_000)
            fail("OTP form on test path must fail, not skip via cookies")
        } catch (e: OcAuthException) {
            assertEquals(OcMsg.OTP_REQUIRED, e.message)
        }
        // Login form was reached (not skipped to config fetch).
        assertEquals(1, server.requests.size)
        assertFalse(server.requests.any {
            it.first.contains("vdesk") })
    }

    // vc302: baseline cookies + a rejected password (same
    // cookies, login form again) is NOT auth success.
    // Completion needs a cookie change or an explicit APM
    // success sign; submitting a form proves nothing.
    @Test(timeout = 20_000)
    fun f5BaselineCookiesAfterSubmitAreNotSuccess() {
        val page = "<html><form id=\"auth_form\" " +
            "action=\"/my.policy\" method=\"post\">" +
            "<input type=\"text\" name=\"username\">" +
            "<input type=\"password\" name=\"password\">" +
            "</form></html>"
        val server = PipeServer { _, _ ->
            "Set-Cookie: MRHSession=preauth; path=/\r\n" +
                "Set-Cookie: F5_ST=preauth; path=/\r\n" to page
        }
        val engine = F5Engine(
            "gw.example", 443,
            OcCredentials("u", "wrong"), cb,
            socketFactory = { _, _ -> server.newConnection() })
        try {
            engine.authenticate(10_000)
            fail("baseline cookies must not complete auth")
        } catch (e: OcAuthException) {
            // Same form re-presented: credentials rejected.
        }
        assertFalse(server.requests.any {
            it.first.contains("vdesk") })
        // Explicit APM success signs, and only those.
        fun resp(location: String?, body: String) =
            app.kaveh.vpn.core.openconnect.OcHttpResponse(
                302,
                if (location == null) emptyMap()
                else mapOf("location" to listOf(location)),
                body.toByteArray(Charsets.UTF_8), "Found")
        assertTrue(engine.apmSuccessSign(
            resp("/vdesk/vpn/index.php3", ""), "/my.policy"))
        assertTrue(engine.apmSuccessSign(
            resp(null, "<a href=\"/vdesk/hangup.php3\">x</a>"),
            "/my.policy"))
        assertFalse(engine.apmSuccessSign(
            resp("/my.policy", page), "/"))
    }
}
