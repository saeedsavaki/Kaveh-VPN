package app.kaveh.vpn

import app.kaveh.vpn.core.EngineKind
import app.kaveh.vpn.core.SsObfsTlsRelay
import app.kaveh.vpn.core.openconnect.NcEngine
import app.kaveh.vpn.core.openconnect.OcCallbacks
import app.kaveh.vpn.core.openconnect.OcCredentials
import app.kaveh.vpn.core.openconnect.OcIpConfig
import app.kaveh.vpn.service.NetworkChangePolicy
import org.junit.Assert.*
import org.junit.Test
import java.io.BufferedInputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.io.PipedInputStream
import java.io.PipedOutputStream
import java.net.DatagramSocket
import java.net.ServerSocket
import java.net.Socket
import java.util.Collections
import java.util.concurrent.atomic.AtomicBoolean

/** vc322: Claude patch bugs 1/3/4, reviewed + improved. */
class Vc322ClaudePatchTest {

    // Bug 4 policy.
    @Test fun networkScoreAndSwitch() {
        assertEquals(3, NetworkChangePolicy.score(true, false))
        assertEquals(2, NetworkChangePolicy.score(true, true))
        assertEquals(1, NetworkChangePolicy.score(false, false))
        // Same network: never.
        assertFalse(NetworkChangePolicy.shouldSwitch(
            true, true, 3, 3, sameNetwork = true))
        // Old lost (WiFi -> mobile): switch.
        assertTrue(NetworkChangePolicy.shouldSwitch(
            false, false, -1, 2, sameNetwork = false))
        // Old present but unvalidated: switch.
        assertTrue(NetworkChangePolicy.shouldSwitch(
            true, false, 1, 2, sameNetwork = false))
        // Old validated WiFi, equal-score candidate: keep (no churn).
        assertFalse(NetworkChangePolicy.shouldSwitch(
            true, true, 3, 3, sameNetwork = false))
        // Old validated cellular, validated WiFi appears: switch.
        assertTrue(NetworkChangePolicy.shouldSwitch(
            true, true, 2, 3, sameNetwork = false))
    }

    @Test fun networkReconnectScopeAndFlapCap() {
        val now = 1_000_000L
        assertTrue(NetworkChangePolicy.shouldReconnect(
            EngineKind.L2TP, true, false, now, 0))
        assertTrue(NetworkChangePolicy.shouldReconnect(
            EngineKind.SSTP, true, false, now, 0))
        // Other engines self-heal / roam: no forced reconnect.
        for (k in listOf(EngineKind.XRAY, EngineKind.OPENCONNECT,
                EngineKind.OPENVPN, EngineKind.AMNEZIAWG))
            assertFalse(NetworkChangePolicy.shouldReconnect(
                k, true, false, now, 0))
        assertFalse(NetworkChangePolicy.shouldReconnect(
            EngineKind.L2TP, false, false, now, 0))
        assertFalse(NetworkChangePolicy.shouldReconnect(
            EngineKind.L2TP, true, true, now, 0))
        // Flap cap.
        assertFalse(NetworkChangePolicy.shouldReconnect(
            EngineKind.L2TP, true, false, now, now - 1_000))
        assertTrue(NetworkChangePolicy.shouldReconnect(
            EngineKind.L2TP, true, false, now,
            now - NetworkChangePolicy.MIN_RECONNECT_INTERVAL_MS))
    }

    // Bug 3: relay bind wait is cancellable (STOP latency).
    @Test(timeout = 10_000) fun relayStartExactCancelled() {
        val relay = SsObfsTlsRelay("127.0.0.1", 443, "x.example")
        try {
            relay.startExact(port = 0, waitMs = 5_000,
                cancelled = { true })
            fail("cancelled bind must throw")
        } catch (e: IOException) {
            assertEquals("cancelled", e.message)
        }
    }

    @Test(timeout = 15_000) fun relayStartExactCancelWhileWaiting() {
        val blocker = try {
            ServerSocket(0)
        } catch (e: Exception) {
            // Build VM intercepts loopback; skip there.
            org.junit.Assume.assumeTrue(false); return
        }
        try {
            val cancelled = AtomicBoolean(false)
            Thread {
                Thread.sleep(400); cancelled.set(true)
            }.apply { isDaemon = true; start() }
            val t0 = System.currentTimeMillis()
            try {
                SsObfsTlsRelay("127.0.0.1", 443, "x.example")
                    .startExact(port = blocker.localPort,
                        waitMs = 16_000,
                        cancelled = { cancelled.get() })
                fail("waiting bind must cancel, not wait 16s")
            } catch (e: IOException) {
                assertEquals("cancelled", e.message)
            }
            assertTrue("cancel took too long",
                System.currentTimeMillis() - t0 < 5_000)
        } finally {
            try { blocker.close() } catch (_: Exception) {}
        }
    }

    // Bug 1: authenticate() releases the test session with
    // CONNECT + CSTP DISCONNECT (0x05).
    private val cb = object : OcCallbacks {
        override fun protectSocket(socket: Socket) = true
        override fun protectDatagram(socket: DatagramSocket) = true
        override fun log(message: String) {}
        override fun onIpConfig(cfg: OcIpConfig) {}
        override fun onIpPacket(packet: ByteArray) {}
        override fun onClosed(reason: String) {}
    }

    private class PipeSocket(
        private val input: InputStream,
        private val output: OutputStream,
    ) : Socket() {
        @Volatile private var closedFlag = false
        override fun getInputStream() = input
        override fun getOutputStream() = output
        override fun setSoTimeout(timeout: Int) {}
        override fun setTcpNoDelay(on: Boolean) {}
        override fun isClosed() = closedFlag
        override fun isConnected() = !closedFlag
        override fun close() {
            if (!closedFlag) {
                closedFlag = true
                try { output.close() } catch (_: Exception) {}
                try { input.close() } catch (_: Exception) {}
            }
        }
    }

    @Test(timeout = 20_000) fun ncAuthenticateReleasesSession() {
        val requests = Collections.synchronizedList(
            mutableListOf<String>())
        val frames = Collections.synchronizedList(
            mutableListOf<Int>())
        val form = "<?xml version=\"1.0\"?>" +
            "<config-auth type=\"auth-request\">" +
            "<auth id=\"main\"><form action=\"/\">" +
            "<input type=\"text\" name=\"username\"/>" +
            "<input type=\"password\" name=\"password\"/>" +
            "</form></auth></config-auth>"
        val success = "<?xml version=\"1.0\"?>" +
            "<config-auth type=\"complete\">" +
            "<auth id=\"success\"/>" +
            "<session-token>tok123</session-token>" +
            "</config-auth>"
        fun newConnection(): Socket {
            val clientIn = PipedInputStream(65_536)
            val serverOut = PipedOutputStream(clientIn)
            val serverIn = PipedInputStream(65_536)
            val clientOut = PipedOutputStream(serverIn)
            Thread {
                try {
                    val input = BufferedInputStream(serverIn)
                    var round = 0
                    while (true) {
                        val head = StringBuilder()
                        var state = 0
                        while (state < 4) {
                            val b = input.read()
                            if (b < 0) return@Thread
                            head.append(b.toChar())
                            state = when {
                                state == 0 && b == '\r'.code -> 1
                                state == 1 && b == '\n'.code -> 2
                                state == 2 && b == '\r'.code -> 3
                                state == 3 && b == '\n'.code -> 4
                                else -> if (b == '\r'.code) 1 else 0
                            }
                        }
                        val first = head.lineSequence().first()
                        requests.add(first)
                        val len = Regex("(?im)^Content-Length:\\s*(\\d+)")
                            .find(head)?.groupValues?.get(1)
                            ?.toIntOrNull() ?: 0
                        var off = 0
                        val buf = ByteArray(len)
                        while (off < len) {
                            val n = input.read(buf, off, len - off)
                            if (n < 0) break
                            off += n
                        }
                        round++
                        when {
                            first.startsWith("CONNECT") -> {
                                serverOut.write((
                                    "HTTP/1.1 200 OK\r\n" +
                                    "X-CSTP-Address: 10.0.0.2\r\n" +
                                    "X-CSTP-Netmask: 255.255.255.0\r\n" +
                                    "\r\n").toByteArray(
                                        Charsets.US_ASCII))
                                serverOut.flush()
                                // STF frame: 8-byte header + payload.
                                val hdr = ByteArray(8)
                                var got = 0
                                while (got < 8) {
                                    val n = input.read(
                                        hdr, got, 8 - got)
                                    if (n < 0) return@Thread
                                    got += n
                                }
                                frames.add(hdr[6].toInt() and 0xff)
                                val plen = ((hdr[4].toInt() and 0xff)
                                    shl 8) or (hdr[5].toInt() and 0xff)
                                var p = 0
                                val payload = ByteArray(plen)
                                while (p < plen) {
                                    val n = input.read(
                                        payload, p, plen - p)
                                    if (n < 0) break
                                    p += n
                                }
                                return@Thread
                            }
                            round == 1 -> {
                                val bytes = form.toByteArray()
                                serverOut.write((
                                    "HTTP/1.1 200 OK\r\n" +
                                    "Content-Length: ${bytes.size}\r\n" +
                                    "\r\n").toByteArray(
                                        Charsets.US_ASCII))
                                serverOut.write(bytes); serverOut.flush()
                            }
                            else -> {
                                val bytes = success.toByteArray()
                                serverOut.write((
                                    "HTTP/1.1 200 OK\r\n" +
                                    "Set-Cookie: webvpn=tok123; path=/\r\n" +
                                    "Content-Length: ${bytes.size}\r\n" +
                                    "\r\n").toByteArray(
                                        Charsets.US_ASCII))
                                serverOut.write(bytes); serverOut.flush()
                            }
                        }
                    }
                } catch (_: Exception) {
                } finally {
                    try { serverOut.close() } catch (_: Exception) {}
                    try { serverIn.close() } catch (_: Exception) {}
                }
            }.apply { isDaemon = true; start() }
            return PipeSocket(clientIn, clientOut)
        }
        val engine = NcEngine(
            "gw.example", 443, OcCredentials("u", "p"), cb,
            socketFactory = { _, _ -> newConnection() })
        engine.authenticate(10_000)
        // Server thread records asynchronously; wait briefly.
        val deadline = System.currentTimeMillis() + 5_000
        while (frames.isEmpty() &&
            System.currentTimeMillis() < deadline)
            Thread.sleep(50)
        assertTrue("CONNECT release missing: $requests",
            requests.any { it.startsWith("CONNECT /CSCOSSLC/tunnel") })
        assertEquals(listOf(NcEngine.PKT_DISCONNECT), frames.toList())
    }
}
