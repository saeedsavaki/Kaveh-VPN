package app.kaveh.vpn

import app.kaveh.vpn.core.OpenConnectAuthForm
import app.kaveh.vpn.core.openconnect.F5Engine
import app.kaveh.vpn.core.openconnect.GpEngine
import app.kaveh.vpn.core.openconnect.NcEngine
import app.kaveh.vpn.core.openconnect.OcCallbacks
import app.kaveh.vpn.core.openconnect.OcCredentials
import app.kaveh.vpn.core.openconnect.OcEngines
import app.kaveh.vpn.core.openconnect.OcException
import app.kaveh.vpn.core.openconnect.OcFormFiller
import app.kaveh.vpn.core.openconnect.OcIpConfig
import app.kaveh.vpn.core.openconnect.PulseEngine
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.io.PipedInputStream
import java.io.PipedOutputStream
import java.net.DatagramSocket
import java.net.Socket
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Pure-Kotlin OpenConnect engines (2026-12-22): family
 * selection for nc/gp/pulse/f5, unknown family is an explicit
 * error (never silently AnyConnect), auth-form filling keeps
 * OTP semantics, and no native libopenconnect/cacert ships.
 * Protocol wire behaviour is covered by the fake-gateway
 * suites run during development; live gateway test is still
 * Saeid's A17 run.
 */
class OpenConnectEngineTest {

    private val cb = object : OcCallbacks {
        override fun protectSocket(socket: Socket) = true
        override fun protectDatagram(
            socket: DatagramSocket) = true
        override fun log(message: String) { }
        override fun onIpConfig(cfg: OcIpConfig) { }
        override fun onIpPacket(packet: ByteArray) { }
        override fun onClosed(reason: String) { }
    }
    private val creds = OcCredentials("u", "p", "123456")

    @Test fun familyNormalize() {
        assertEquals("nc", OcEngines.normalize(""))
        assertEquals("nc", OcEngines.normalize("anyconnect"))
        assertEquals("nc", OcEngines.normalize("NC"))
        assertEquals("gp", OcEngines.normalize("gp"))
        assertEquals("gp",
            OcEngines.normalize("GlobalProtect"))
        assertEquals("pulse", OcEngines.normalize("pulse"))
        assertEquals("f5", OcEngines.normalize("f5"))
        assertNull(OcEngines.normalize("sstp"))
        assertNull(OcEngines.normalize("whatever"))
    }

    @Test fun createEachFamily() {
        assertTrue(OcEngines.create("", "h.example", 443,
            creds, cb) is NcEngine)
        assertTrue(OcEngines.create("gp", "h.example", 443,
            creds, cb) is GpEngine)
        assertTrue(OcEngines.create("pulse", "h.example",
            443, creds, cb) is PulseEngine)
        assertTrue(OcEngines.create("f5", "h.example", 443,
            creds, cb) is F5Engine)
    }

    @Test fun unknownFamilyThrows() {
        try {
            OcEngines.create("ikev2", "h.example", 443,
                creds, cb)
            fail("unknown family must throw")
        } catch (e: OcException) {
            assertTrue(e.message!!.contains("ikev2"))
        }
    }

    @Test fun formFillerOtpSecondary() {
        val filler = OcFormFiller(creds)
        val opts = listOf(
            OpenConnectAuthForm.Opt(
                OpenConnectAuthForm.TYPE_TEXT,
                "username", "Username", 0),
            OpenConnectAuthForm.Opt(
                OpenConnectAuthForm.TYPE_PASSWORD,
                "password", "Password", 0),
            OpenConnectAuthForm.Opt(
                OpenConnectAuthForm.TYPE_PASSWORD,
                "secondary_password", "Secondary", 0),
        )
        assertEquals(listOf("u", "p", "123456"),
            filler.fill(opts, null))
    }

    @Test fun noNativeOpenConnectShips() {
        for (base in listOf("app/src/main/", "src/main/")) {
            val root = File(base)
            if (!root.exists()) continue
            assertTrue(!File(root,
                "jniLibs/arm64-v8a/libopenconnect.so")
                .exists())
            assertTrue(!File(root,
                "jniLibs/armeabi-v7a/libopenconnect.so")
                .exists())
            assertTrue(!File(root, "assets/cacert.pem")
                .exists())
            assertTrue(!File(root,
                "java/org/infradead/libopenconnect/" +
                    "LibOpenConnect.java").exists())
            return
        }
        fail("src/main not found")
    }

    // ---- GP async HIP (fake gateway over in-memory sockets) ----

    private fun gpEngine(
        server: GpFakeServer,
        logs: MutableList<String>,
        ipConfig: CountDownLatch,
    ): GpEngine {
        val callbacks = object : OcCallbacks {
            override fun protectSocket(socket: Socket) = true
            override fun protectDatagram(
                socket: DatagramSocket) = true
            override fun log(message: String) { logs.add(message) }
            override fun onIpConfig(cfg: OcIpConfig) {
                ipConfig.countDown()
            }
            override fun onIpPacket(packet: ByteArray) { }
            override fun onClosed(reason: String) { }
        }
        return GpEngine(
            "127.0.0.1", 443,
            OcCredentials("u", "p", authGroup = "gateway"),
            callbacks,
            socketFactory = { _, _ -> server.newConnection() },
        )
    }

    private fun awaitTrue(timeoutMs: Long, cond: () -> Boolean): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (cond()) return true
            Thread.sleep(20)
        }
        return cond()
    }

    @Test(timeout = 20_000) fun gpHipDoesNotBlockConnect() {
        // HIP check response is held back: connect must still return
        // promptly (tunnel up + onIpConfig), HIP finishes afterwards.
        val server = GpFakeServer(hipWaitsForClientClose = false)
        val logs = Collections.synchronizedList(mutableListOf<String>())
        val ipConfig = CountDownLatch(1)
        val engine = gpEngine(server, logs, ipConfig)
        try {
            val t0 = System.currentTimeMillis()
            engine.connect(10_000)
            val elapsed = System.currentTimeMillis() - t0
            assertEquals(0L, ipConfig.count)
            assertTrue("connect blocked on HIP (${elapsed}ms)",
                elapsed < 3_000)
            assertTrue(server.hipCheckArrived.await(5, TimeUnit.SECONDS))
            server.releaseHip.countDown()
            assertTrue(server.hipReportArrived.await(5, TimeUnit.SECONDS))
            assertTrue(awaitTrue(5_000) {
                logs.any { it.contains("گزارش HIP فرستاده شد") }
            })
        } finally {
            server.releaseHip.countDown()
            engine.close()
            server.close()
        }
    }

    @Test(timeout = 20_000) fun gpHipCancelledOnClose() {
        // HIP check is in flight (server never answers): close() must
        // close its socket, and afterwards no report and no HIP log.
        val server = GpFakeServer(hipWaitsForClientClose = true)
        val logs = Collections.synchronizedList(mutableListOf<String>())
        val ipConfig = CountDownLatch(1)
        val engine = gpEngine(server, logs, ipConfig)
        try {
            engine.connect(10_000)
            assertEquals(0L, ipConfig.count)
            assertTrue(server.hipCheckArrived.await(5, TimeUnit.SECONDS))
            engine.close()
            assertTrue("HIP socket not closed by close()",
                server.hipSocketClosedByClient.await(5, TimeUnit.SECONDS))
            Thread.sleep(300)
            assertEquals(1L, server.hipReportArrived.count)
            assertFalse(server.paths.any {
                it.contains("hipreport.esp")
            })
            assertFalse(logs.any { it.contains("HIP") })
        } finally {
            engine.close()
            server.close()
        }
    }
}

/**
 * Minimal GlobalProtect gateway for the async-HIP tests: prelogin,
 * login (jnlp), getconfig (no ESP -> TLS tunnel), START_TUNNEL, HIP
 * check/report, logout. Connections are in-memory pipe pairs, not
 * real TCP, so the test needs no network. The HIP check either
 * waits for [releaseHip] before answering "needed", or waits until
 * the client closes its socket (proving close() aborted the
 * in-flight HIP request).
 */
private class GpFakeServer(private val hipWaitsForClientClose: Boolean) {
    val paths = Collections.synchronizedList(mutableListOf<String>())
    val hipCheckArrived = CountDownLatch(1)
    val hipReportArrived = CountDownLatch(1)
    val hipSocketClosedByClient = CountDownLatch(1)
    val releaseHip = CountDownLatch(1)

    /** One client socket wired to a handler thread on pipe pairs. */
    fun newConnection(): Socket {
        val clientIn = PipedInputStream(PIPE_SIZE)
        val serverOut = PipedOutputStream(clientIn)
        val serverIn = PipedInputStream(PIPE_SIZE)
        val clientOut = PipedOutputStream(serverIn)
        Thread { handle(serverIn, serverOut) }
            .apply { isDaemon = true }.start()
        return PipeSocket(clientIn, clientOut)
    }

    fun close() {
        releaseHip.countDown()
    }

    private class PipeSocket(
        private val input: PipedInputStream,
        private val output: PipedOutputStream,
    ) : Socket() {
        private val closedFlag = AtomicBoolean(false)
        @Volatile private var timeout = 0
        override fun getInputStream(): InputStream = input
        override fun getOutputStream(): OutputStream = output
        override fun setSoTimeout(timeout: Int) { this.timeout = timeout }
        override fun getSoTimeout(): Int = timeout
        override fun close() {
            if (closedFlag.compareAndSet(false, true)) {
                try { output.close() } catch (_: Exception) {}
                try { input.close() } catch (_: Exception) {}
            }
        }
    }

    private fun handle(rawIn: PipedInputStream, out: PipedOutputStream) {
        try {
            val input = BufferedInputStream(rawIn)
            val head = readHead(input) ?: return
            val path = head.lineSequence().first()
                .split(" ").getOrNull(1) ?: return
            paths.add(path)
            val len = Regex("(?im)^Content-Length:\\s*(\\d+)")
                .find(head)?.groupValues?.get(1)?.toIntOrNull() ?: 0
            var left = len
            val buf = ByteArray(8192)
            while (left > 0) {
                val n = input.read(buf, 0, minOf(buf.size, left))
                if (n < 0) break
                left -= n
            }
            when {
                path.startsWith("/ssl-tunnel") -> {
                    out.write("START_TUNNEL".toByteArray(Charsets.US_ASCII))
                    out.flush()
                    while (input.read() >= 0) { /* until client closes */ }
                }
                path.contains("hipreportcheck") -> {
                    hipCheckArrived.countDown()
                    if (hipWaitsForClientClose) {
                        try {
                            if (input.read() < 0) {
                                hipSocketClosedByClient.countDown()
                            }
                        } catch (_: Exception) {
                            hipSocketClosedByClient.countDown()
                        }
                    } else {
                        releaseHip.await(10, TimeUnit.SECONDS)
                        respond(out, "<response>" +
                            "<hip-report-needed>yes</hip-report-needed>" +
                            "</response>")
                    }
                }
                path.contains("hipreport.esp") -> {
                    hipReportArrived.countDown()
                    respond(out, "ok")
                }
                path.contains("prelogin") -> respond(out,
                    "<prelogin-response><status>Success</status>" +
                        "</prelogin-response>")
                path.contains("login.esp") -> {
                    val args = MutableList(18) { "" }
                    args[1] = "cookie123"
                    args[3] = "portal.example"
                    args[4] = "u"
                    args[7] = "dom"
                    respond(out, "<jnlp><application-desc>" +
                        args.joinToString("") {
                            "<argument>$it</argument>"
                        } + "</application-desc></jnlp>")
                }
                path.contains("getconfig") -> respond(out,
                    "<response status=\"success\">" +
                        "<need-tunnel>yes</need-tunnel>" +
                        "<ip-address>10.0.0.2</ip-address>" +
                        "<netmask>255.255.255.0</netmask>" +
                        "<ssl-tunnel-url>/ssl-tunnel-connect.sslvpn" +
                        "</ssl-tunnel-url></response>")
                else -> respond(out, "ok")
            }
        } catch (_: Exception) {
            // client went away; test assertions decide
        } finally {
            try { out.close() } catch (_: Exception) {}
            try { rawIn.close() } catch (_: Exception) {}
        }
    }

    private fun readHead(input: BufferedInputStream): String? {
        val out = ByteArrayOutputStream()
        var state = 0
        while (true) {
            val b = input.read()
            if (b < 0) return if (out.size() == 0) null
                else String(out.toByteArray(), Charsets.US_ASCII)
            out.write(b)
            state = when {
                state == 0 && b == '\r'.code -> 1
                state == 1 && b == '\n'.code -> 2
                state == 2 && b == '\r'.code -> 3
                state == 3 && b == '\n'.code -> 4
                else -> if (b == '\r'.code) 1 else 0
            }
            if (state == 4) {
                return String(out.toByteArray(), Charsets.US_ASCII)
            }
        }
    }

    private fun respond(out: OutputStream, body: String) {
        val bytes = body.toByteArray(Charsets.UTF_8)
        out.write(("HTTP/1.1 200 OK\r\n" +
            "Content-Length: ${bytes.size}\r\n" +
            "Connection: close\r\n\r\n")
            .toByteArray(Charsets.US_ASCII))
        out.write(bytes)
        out.flush()
    }

    private companion object { const val PIPE_SIZE = 65_536 }
}
