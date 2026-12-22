package app.kaveh.vpn

import app.kaveh.vpn.core.EngineRouter
import app.kaveh.vpn.core.GeoUpdater
import app.kaveh.vpn.core.LeakCheckResult
import app.kaveh.vpn.core.Protocol
import app.kaveh.vpn.core.ppp.Md4
import app.kaveh.vpn.core.ppp.MppeDirection
import app.kaveh.vpn.core.ppp.MppeKeys
import app.kaveh.vpn.core.ppp.MsChapV2
import app.kaveh.vpn.core.ppp.PppIpConfig
import app.kaveh.vpn.core.ppp.Rc4
import app.kaveh.vpn.core.ppp.SstpClient
import app.kaveh.vpn.core.ppp.SstpCryptoBinding
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.InputStream
import java.io.OutputStream
import java.io.PipedInputStream
import java.io.PipedOutputStream
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

private fun hex(s: String): ByteArray =
    ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

private fun ByteArray.toHex(): String =
    joinToString("") { "%02x".format(it) }

class Phase3CryptoTest {

    @Test fun md4Rfc1320Vectors() {
        assertEquals("31d6cfe0d16ae931b73c59d7e0c089c0",
            Md4.digest(ByteArray(0)).toHex())
        assertEquals("bde52cb31de33e46245e05fbdbd6fb24",
            Md4.digest("a".toByteArray()).toHex())
        assertEquals("a448017aaf21d8525fc10ae87aa6729d",
            Md4.digest("abc".toByteArray()).toHex())
        assertEquals("d9130a8164549fe818874806e1c7014b",
            Md4.digest("message digest".toByteArray()).toHex())
    }

    @Test fun msChapV2Rfc2759AndMppeRfc3079Vectors() {
        // RFC 2759 / RFC 3079 section 3.5 sample values.
        val user = "User"
        val password = "clientPass"
        val authChallenge = hex("5b5d7c7d7b3f2f3e3c2c602132262628")
        val peerChallenge = hex("21402324255e262a28295f2b3a337c7e")
        assertEquals("d02e4386bce91226",
            MsChapV2.challengeHash(peerChallenge, authChallenge, user)
                .toHex())
        val ntResponse = MsChapV2.ntResponse(
            authChallenge, peerChallenge, user, password)
        assertEquals("82309ecd8d708b5ea08faa3981cd83544233114a3d85d6df",
            ntResponse.toHex())
        assertEquals("44ebba8d5312b8d611474411f56989ae",
            MsChapV2.ntPasswordHash(password).toHex())
        assertEquals("41c00c584bd2d91c4017a2a12fa59f3f",
            MsChapV2.passwordHashHash(password).toHex())

        val keys = MppeKeys(password, ntResponse)
        // RFC 3079 sample derivations are from the SERVER side
        // (IsServer=TRUE): its SendStartKey128 8b7cdc14... is
        // the client's RECEIVE master key. Client send uses
        // Magic2, client receive Magic3.
        assertEquals("d5f0e9521e3ea9589645e86051c82226",
            keys.masterSendKey.toHex())
        assertEquals("8b7cdc149b993a1ba118cb153f56dccb",
            keys.masterReceiveKey.toHex())
        // Initial 128-bit session keys: receive matches the
        // RFC sample's send session key 405cb224...
        val sendKey = keys.initialSessionKey(true, 128)
        assertEquals("49d11d0f0cc6befba2a9b4b688f91eee", sendKey.toHex())
        assertEquals("405cb2247a7956e6e211007ae27b22d4",
            keys.initialSessionKey(false, 128).toHex())
        assertEquals("b56ca95695e14acb15f1ba3c",
            Rc4.crypt(sendKey, "test message".toByteArray()).toHex())
        // 40-bit initial keys (receive = RFC sample value).
        assertEquals("d1269ed2ae999038",
            keys.initialSessionKey(true, 40).toHex())
        assertEquals("d1269ec49fa62e3e",
            keys.initialSessionKey(false, 40).toHex())
        // HLAK is send|receive, 32 bytes.
        assertEquals(32, keys.hlak().size)
        assertArrayEquals(keys.masterSendKey + keys.masterReceiveKey,
            keys.hlak())
    }

    @Test fun mppeStatelessRoundTripWithLoss() {
        val keys = MppeKeys("clientPass",
            hex("82309ecd8d708b5ea08faa3981cd83544233114a3d85d6df"))
        val enc = MppeDirection(keys.initialSessionKey(true, 128),
            128, stateless = true)
        val dec = MppeDirection(keys.initialSessionKey(true, 128),
            128, stateless = true)
        val frames = (0..9).map {
            enc.encrypt(byteArrayOf(0x00, 0x21) + "packet-$it".toByteArray())
        }
        // Drop packets 3 and 4; receiver must resync by coherency count.
        for (i in listOf(0, 1, 2, 5, 6, 9)) {
            val plain = dec.decrypt(frames[i])!!
            assertEquals("packet-$i",
                String(plain.copyOfRange(2, plain.size)))
        }
    }

    @Test fun sstpCompoundMacDeterministic() {
        val hlak = ByteArray(32) { it.toByte() }
        val msg = ByteArray(112) { (it * 3).toByte() }
        val mac1 = SstpCryptoBinding.compoundMac(hlak, msg)
        val mac2 = SstpCryptoBinding.compoundMac(hlak, msg)
        assertEquals(32, mac1.size)
        assertArrayEquals(mac1, mac2)
        // Different HLAK -> different MAC.
        val other = SstpCryptoBinding.compoundMac(ByteArray(32), msg)
        assertTrue(!mac1.contentEquals(other))
    }
}

/**
 * Fake SSTP+PPP server over a plain socket: HTTP handshake, Call
 * Connect Ack with nonce, LCP, MS-CHAPv2, Call Connected crypto
 * binding verification, CCP/MPPE, IPCP, then MPPE data both ways.
 */
class Phase3SstpTest {

    @Test fun sstpFullNegotiationAgainstFakeServer() {
        // In-memory pipes: the build VM blocks Java TCP even on
        // loopback, so the fake server runs over piped streams.
        val clientToServer = PipedOutputStream()
        val serverIn = PipedInputStream(clientToServer, 65536)
        val serverToClient = PipedOutputStream()
        val clientIn = PipedInputStream(serverToClient, 65536)
        val serverError = AtomicReference<Throwable?>(null)
        val receivedByServer = AtomicReference<ByteArray?>(null)
        val thread = Thread {
            try {
                runFakeSstpServer(serverIn, serverToClient,
                    receivedByServer)
            } catch (t: Throwable) {
                println("SERVER-ERR: $t")
                serverError.set(t)
            }
        }
        thread.isDaemon = true
        thread.start()

        val ipLatch = CountDownLatch(1)
        val packetLatch = CountDownLatch(1)
        val gotConfig = AtomicReference<PppIpConfig?>(null)
        val gotPacket = AtomicReference<ByteArray?>(null)
        val client = SstpClient(
            host = "127.0.0.1", port = 443,
            username = "vpn", password = "vpn",
            streamFactory = { clientIn to clientToServer },
            log = { println("SSTP-CLIENT: $it") },
            onIpConfig = { gotConfig.set(it); ipLatch.countDown() },
            onIpPacket = { gotPacket.set(it); packetLatch.countDown() },
        )
        val connectThread = Thread {
            try { client.connect(15_000); client.runLoop() }
            catch (t: Throwable) { println("CLIENT-ERR: $t"); serverError.compareAndSet(null, t) }
        }
        connectThread.isDaemon = true
        connectThread.start()

        assertTrue("IPCP up", ipLatch.await(15, TimeUnit.SECONDS))
        val cfg = gotConfig.get()!!
        assertEquals("10.8.0.2", cfg.localIp)
        assertEquals("8.8.8.8", cfg.dns1)
        assertTrue("server IP packet received",
            packetLatch.await(10, TimeUnit.SECONDS))
        assertEquals("hello-from-server",
            String(gotPacket.get()!!.copyOfRange(20, gotPacket.get()!!.size)))
        // Send an IP packet client -> server (MPPE encrypted).
        val out = ByteArray(20) + "hello-from-client".toByteArray()
        out[0] = 0x45
        client.sendIpPacket(out)
        val deadline = System.currentTimeMillis() + 10_000
        while (receivedByServer.get() == null &&
            System.currentTimeMillis() < deadline) Thread.sleep(50)
        val received = receivedByServer.get()
        assertTrue("server received client packet", received != null)
        assertEquals("hello-from-client",
            String(received!!.copyOfRange(20, received.size)))
        client.close()
        val err = serverError.get()
        if (err != null) throw AssertionError("fake server/client error", err)
    }

    // ---- fake server implementation ----
    private fun runFakeSstpServer(
        input: InputStream,
        output: OutputStream,
        receivedByServer: AtomicReference<ByteArray?>,
    ) {
        // HTTP request
        val header = StringBuilder()
        var last4 = ""
        while (true) {
            val b = input.read()
            check(b >= 0) { "eof in http" }
            header.append(b.toChar())
            last4 = (last4 + b.toChar()).takeLast(4)
            if (last4 == "\r\n\r\n") break
        }
        check(header.contains("SSTP_DUPLEX_POST")) { "bad http: $header" }
        output.write(("HTTP/1.1 200 OK\r\n" +
            "Content-Length: 18446744073709551615\r\n\r\n")
            .toByteArray())
        output.flush()

        fun readFully(n: Int): ByteArray {
            val buf = ByteArray(n)
            var read = 0
            while (read < n) {
                val r = input.read(buf, read, n - read)
                check(r >= 0) { "eof" }
                read += r
            }
            return buf
        }
        fun readPacket(): Pair<Boolean, ByteArray> {
            val h = readFully(4)
            val len = ((h[2].toInt() and 0x0f) shl 8) or
                (h[3].toInt() and 0xff)
            return (h[1].toInt() and 1 != 0) to readFully(len - 4)
        }
        fun writePacket(control: Boolean, body: ByteArray) {
            val total = 4 + body.size
            val msg = byteArrayOf(0x10, if (control) 1 else 0,
                (total shr 8).toByte(), total.toByte()) + body
            output.write(msg); output.flush()
        }
        fun writeControl(type: Int, attrs: ByteArray, attrCount: Int) {
            writePacket(true, byteArrayOf((type shr 8).toByte(),
                type.toByte(), (attrCount shr 8).toByte(),
                attrCount.toByte()) + attrs)
        }
        fun writePpp(frame: ByteArray) =
            writePacket(false, byteArrayOf(0xff.toByte(), 0x03) + frame)
        fun control(proto: Int, code: Int, id: Int, data: ByteArray) =
            byteArrayOf((proto shr 8).toByte(), proto.toByte(),
                code.toByte(), id.toByte(),
                ((4 + data.size) shr 8).toByte(), (4 + data.size).toByte()) +
                data
        fun option(type: Int, value: ByteArray) =
            byteArrayOf(type.toByte(), (value.size + 2).toByte()) + value

        // Call Connect Request -> Ack with crypto binding request
        val (isControl, body) = readPacket()
        check(isControl) { "expected control" }
        check(body[1].toInt() == 1) { "expected Call Connect Request" }
        val nonce = ByteArray(32) { (it + 7).toByte() }
        // Crypto Binding Request: reserved(3) + bitmask(1)
        // + nonce(32); bitmask is the FOURTH byte.
        val attrValue = byteArrayOf(0, 0, 0, 0x03) + nonce // SHA1|SHA256
        val attr = byteArrayOf(0, 4, 0, (4 + attrValue.size).toByte()) +
            attrValue
        writeControl(2, attr, 1)

        // PPP server state
        var mppeServerSend: MppeDirection? = null
        var mppeServerReceive: MppeDirection? = null
        var keys: MppeKeys? = null
        var authChallenge = ByteArray(16) { (it * 11).toByte() }
        var chapId = 1
        var lcpSent = false
        var ccpSent = false
        var ipcpNakSent = false
        var ipcpSent = false
        var dataSent = false

        fun sendServerLcp() {
            val opts = option(1, byteArrayOf(0x05, 0xdc.toByte())) +
                option(5, byteArrayOf(1, 2, 3, 4)) +
                option(3, byteArrayOf(0xc2.toByte(), 0x23, 0x81.toByte()))
            writePpp(control(0xc021, 1, 1, opts))
            lcpSent = true
        }
        sendServerLcp()

        while (true) {
            val (ctrl, pkt) = readPacket()
            if (ctrl) {
                // Call Connected: verify crypto binding.
                val type = ((pkt[0].toInt() and 0xff) shl 8) or
                    (pkt[1].toInt() and 0xff)
                if (type == 4) {
                    val full = ByteArray(112)
                    full[0] = 0x10; full[1] = 1
                    full[2] = 0; full[3] = 112
                    pkt.copyInto(full, 4, 0, minOf(pkt.size, 108))
                    val macReceived = full.copyOfRange(80, 112)
                    val zeroed = full.copyOf()
                    for (i in 80 until 112) zeroed[i] = 0
                    val expected = SstpCryptoBinding.compoundMac(
                        keys!!.hlak(), zeroed)
                    check(macReceived.contentEquals(expected)) {
                        "crypto binding MAC mismatch"
                    }
                    check(full.copyOfRange(16, 48).contentEquals(nonce)) {
                        "nonce mismatch"
                    }
                }
                if (type == 6) return // disconnect
                continue
            }
            var frame = pkt
            if (frame.size >= 2 && frame[0] == 0xff.toByte() &&
                frame[1] == 0x03.toByte())
                frame = frame.copyOfRange(2, frame.size)
            if (frame.size < 2) continue
            val proto = ((frame[0].toInt() and 0xff) shl 8) or
                (frame[1].toInt() and 0xff)
            val payload = frame.copyOfRange(2, frame.size)
            when (proto) {
                0xc021 -> { // LCP
                    val code = payload[0].toInt() and 0xff
                    val id = payload[1].toInt() and 0xff
                    if (code == 1) {
                        // Ack client LCP request (echo options)
                        val len = ((payload[2].toInt() and 0xff) shl 8) or
                            (payload[3].toInt() and 0xff)
                        writePpp(control(0xc021, 2, id,
                            payload.copyOfRange(4, len)))
                    }
                    if (code == 2) {
                        // Client acked our LCP: send CHAP challenge.
                        val value = authChallenge
                        val data = byteArrayOf(value.size.toByte()) + value +
                            "server".toByteArray()
                        writePpp(control(0xc223, 1, chapId, data))
                    }
                }
                0xc223 -> { // CHAP response
                    val valueSize = payload[4].toInt() and 0xff
                    val value = payload.copyOfRange(5, 5 + valueSize)
                    val peerChallenge = value.copyOfRange(0, 16)
                    val ntResponse = value.copyOfRange(24, 48)
                    val expected = MsChapV2.ntResponse(
                        authChallenge, peerChallenge, "vpn", "vpn")
                    check(ntResponse.contentEquals(expected)) {
                        "NT response mismatch"
                    }
                    keys = MppeKeys("vpn", ntResponse)
                    val s = MsChapV2.authenticatorResponse(
                        "vpn", ntResponse, peerChallenge, authChallenge,
                        "vpn")
                    writePpp(control(0xc223, 3, chapId,
                        "S=$s M=Welcome".toByteArray()))
                }
                0x80fd -> { // CCP
                    val code = payload[0].toInt() and 0xff
                    val id = payload[1].toInt() and 0xff
                    val len = ((payload[2].toInt() and 0xff) shl 8) or
                        (payload[3].toInt() and 0xff)
                    val data = payload.copyOfRange(4, len)
                    if (code == 1) {
                        writePpp(control(0x80fd, 2, id, data))
                        // Server will receive MPPE with client send key.
                        mppeServerReceive = MppeDirection(
                            keys!!.initialSessionKey(true, 128),
                            128, stateless = true)
                        if (!ccpSent) {
                            ccpSent = true
                            val bits = byteArrayOf(0x01, 0, 0, 0x40)
                            writePpp(control(0x80fd, 1, 7,
                                option(18, bits)))
                        }
                    }
                    if (code == 2) {
                        mppeServerSend = MppeDirection(
                            keys!!.initialSessionKey(false, 128),
                            128, stateless = true)
                    }
                }
                0x8021 -> { // IPCP
                    val code = payload[0].toInt() and 0xff
                    val id = payload[1].toInt() and 0xff
                    if (code == 1) {
                        if (!ipcpNakSent) {
                            ipcpNakSent = true
                            val opts = option(3,
                                byteArrayOf(10, 8, 0, 2)) +
                                option(129, byteArrayOf(8, 8, 8, 8)) +
                                option(131, byteArrayOf(8, 8, 4, 4))
                            writePpp(control(0x8021, 3, id, opts))
                        } else {
                            val len = ((payload[2].toInt() and 0xff) shl 8) or
                                (payload[3].toInt() and 0xff)
                            writePpp(control(0x8021, 2, id,
                                payload.copyOfRange(4, len)))
                            if (!ipcpSent) {
                                ipcpSent = true
                                writePpp(control(0x8021, 1, 9,
                                    option(3, byteArrayOf(10, 8, 0, 1))))
                            }
                        }
                    }
                    if (code == 2 && !dataSent) {
                        dataSent = true
                        // Send MPPE-encrypted IP packet to client.
                        val ip = ByteArray(20) +
                            "hello-from-server".toByteArray()
                        ip[0] = 0x45
                        val inner = byteArrayOf(0x00, 0x21) + ip
                        val encrypted = mppeServerSend!!.encrypt(inner)
                        writePpp(byteArrayOf(0x00, 0xfd.toByte()) +
                            encrypted)
                    }
                }
                0x00fd -> { // MPPE data from client
                    val plain = mppeServerReceive!!.decrypt(payload)!!
                    val innerProto = ((plain[0].toInt() and 0xff) shl 8) or
                        (plain[1].toInt() and 0xff)
                    check(innerProto == 0x0021) { "inner proto $innerProto" }
                    receivedByServer.set(
                        plain.copyOfRange(2, plain.size))
                }
            }
        }
    }
}

class Phase3GeoAndRouterTest {
    @Test fun geoUpdaterParsing() {
        val json = """{"tag_name":"202612201021","name":"x"}"""
        assertEquals("202612201021", GeoUpdater.parseLatestTag(json))
        assertEquals(null, GeoUpdater.parseLatestTag("{}"))
        val sum = "d27a51877075086215f069707334a55be8464f090ad8fda13501d2f9abd3fde4  geoip.dat"
        assertEquals(
            "d27a51877075086215f069707334a55be8464f090ad8fda13501d2f9abd3fde4",
            GeoUpdater.parseSha256Sum(sum))
        assertEquals(
            "https://github.com/FDeghy/Iran-v2ray-rules/releases/" +
                "download/202612201021/geoip.dat",
            GeoUpdater.downloadUrl("202612201021", "geoip.dat"))
        // sha256 of empty input, known value
        assertEquals(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            GeoUpdater.sha256Hex(ByteArray(0)))
    }

    @Test fun allEnginesImplemented() {
        for (p in Protocol.values()) {
            val kind = EngineRouter.engineFor(p)
            if (p == Protocol.UNKNOWN) {
                assertTrue(!EngineRouter.isImplemented(kind))
            } else {
                assertTrue("$p implemented",
                    EngineRouter.isImplemented(kind))
            }
        }
    }

    @Test fun leakSummaryShowsDns() {
        val r = LeakCheckResult("1.2.3.4", listOf("1.1.1.1"), false, true)
        assertTrue(r.summaryFa().contains("1.1.1.1"))
        val ir = LeakCheckResult("5.6.7.8", emptyList(), true, true)
        assertTrue(ir.summaryFa().contains("نشت"))
    }
}
