package app.kaveh.vpn.core

import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.SecureRandom

/**
 * Shadowsocks SIP003 plugins. Xray's shadowsocks outbound cannot
 * run plugin binaries, but the two plugin families that dominate
 * real links map onto transports the core already has, and the
 * third (simple-obfs tls) is a fixed fake-TLS framing we run as a
 * tiny loopback relay in-process. Interop verified 2026-12-21
 * against sing-box 1.14.10's plugin client + Xray 26.11.9:
 *  - v2ray-plugin websocket -> SS outbound over ws (+TLS/mux)
 *  - obfs-local obfs=http   -> SS outbound over tcp http header
 *  - obfs-local obfs=tls    -> SsObfsTlsRelay (this file)
 * Anything else (shadow-tls, kcptun, quic mode...) is reported
 * as unsupported instead of silently connecting without the
 * plugin, which always failed against the real server.
 */
object SsPlugin {

    /** Fixed loopback port the obfs-tls relay listens on while a
     *  relay config is connected/tested. The Xray JSON points the
     *  SS outbound here; the service owns the relay lifecycle. */
    const val RELAY_PORT = 18189

    sealed interface Plan {
        object None : Plan
        /** Emit SS outbound with these stream-param overrides. */
        data class Native(val overrides: Map<String, String>,
                          val forceMux: Boolean) : Plan
        /** SS outbound goes to 127.0.0.1:RELAY_PORT; relay wraps
         *  each connection in fake-TLS framing to the server. */
        data class RelayTls(val obfsHost: String) : Plan
        data class Unsupported(val reasonFa: String) : Plan
    }

    data class Parsed(val name: String,
                      val opts: Map<String, String>,
                      val flags: Set<String>)

    /** SIP003 plugin string: `name;key=value;flag`, with `\;`,
     *  `\=` and `\\` escapes inside values. */
    fun parse(raw: String): Parsed? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return null
        val parts = mutableListOf<String>()
        val cur = StringBuilder()
        var i = 0
        while (i < trimmed.length) {
            val ch = trimmed[i]
            if (ch == '\\' && i + 1 < trimmed.length) {
                cur.append(trimmed[i + 1]); i += 2
            } else if (ch == ';') {
                parts += cur.toString(); cur.clear(); i++
            } else { cur.append(ch); i++ }
        }
        parts += cur.toString()
        val name = parts.firstOrNull()?.trim()?.lowercase()
            ?.takeIf { it.isNotEmpty() } ?: return null
        val opts = mutableMapOf<String, String>()
        val flags = mutableSetOf<String>()
        for (part in parts.drop(1)) {
            val eq = part.indexOf('=')
            if (eq > 0) opts[part.substring(0, eq).trim()
                .lowercase()] = part.substring(eq + 1).trim()
            else if (part.isNotBlank())
                flags += part.trim().lowercase()
        }
        return Parsed(name, opts, flags)
    }

    fun plan(config: ServerConfig): Plan {
        if (config.protocol != Protocol.SHADOWSOCKS) return Plan.None
        val raw = config.params["plugin"]?.takeIf { it.isNotBlank() }
            ?: return Plan.None
        val p = parse(raw) ?: return Plan.None
        val o = p.opts
        return when (p.name) {
            "v2ray-plugin", "xray-plugin" -> {
                val mode = (o["mode"] ?: o["obfs"] ?: "websocket")
                    .lowercase()
                val tls = "tls" in p.flags ||
                    o["tls"]?.lowercase() in listOf("1", "true") ||
                    mode == "https"
                val host = o["host"] ?: o["obfs-host"] ?: config.host
                val path = o["path"] ?: "/"
                val mux = (o["mux"]?.toIntOrNull() ?: 0) != 0
                when (mode) {
                    "websocket", "ws", "http", "https" -> Plan.Native(
                        mapOf(
                            "type" to "ws",
                            "host" to host,
                            "path" to path,
                            "security" to if (tls) "tls" else "none",
                            "sni" to host,
                            "headerType" to "none",
                        ), forceMux = mux)
                    "grpc" -> Plan.Native(
                        mapOf(
                            "type" to "grpc",
                            "host" to host,
                            "serviceName" to path.trim('/'),
                            "security" to if (tls) "tls" else "none",
                            "sni" to host,
                            "headerType" to "none",
                        ), forceMux = mux)
                    else -> Plan.Unsupported(
                        "پلاگین Shadowsocks با حالت «$mode» " +
                            "پشتیبانی نمی‌شه؛ این سرور وصل نمی‌شه.")
                }
            }
            "obfs-local", "simple-obfs", "obfs" -> {
                val mode = (o["obfs"] ?: o["mode"] ?: "http")
                    .lowercase()
                val host = o["obfs-host"] ?: o["host"] ?: config.host
                when (mode) {
                    "http" -> Plan.Native(
                        mapOf(
                            "type" to "tcp",
                            "headerType" to "http",
                            "host" to host,
                            "path" to "/",
                            "security" to "none",
                        ), forceMux = false)
                    "tls" -> Plan.RelayTls(host)
                    else -> Plan.Unsupported(
                        "پلاگین obfs با حالت «$mode» " +
                            "پشتیبانی نمی‌شه؛ این سرور وصل نمی‌شه.")
                }
            }
            else -> Plan.Unsupported(
                "پلاگین Shadowsocks «${p.name}» پشتیبانی نمی‌شه؛ " +
                    "این سرور وصل نمی‌شه.")
        }
    }

    /** Persian error when this config cannot connect as-is. */
    fun unsupportedReason(config: ServerConfig): String? =
        (plan(config) as? Plan.Unsupported)?.reasonFa
}

/**
 * Shadowsocks cipher/password validation against what the
 * bundled Xray core actually accepts (verified 2026-12-22
 * against Xray 26.11.9 config load, same core family as the
 * AAR): AEAD + 2022 methods load; legacy stream ciphers
 * (aes-*-cfb, rc4-md5, chacha20, salsa20, none/plain) make
 * the WHOLE core config fail to load, which on the phone
 * looked like a generic "وصل نشد" with a raw English error.
 * Catching it here gives a clear Persian reason before any
 * connect/test attempt, and the key itself is never echoed
 * (the core's own error message prints it verbatim).
 */
object SsCheck {

    /** Methods the core loads (lowercase canonical form). */
    val SUPPORTED = setOf(
        "aes-128-gcm", "aes-256-gcm",
        "chacha20-poly1305", "xchacha20-poly1305",
        "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
        "2022-blake3-chacha20-poly1305",
    )

    /** Link spellings the core also accepts, canonicalised so
     *  logs/tests compare one form. */
    private val ALIASES = mapOf(
        "chacha20-ietf-poly1305" to "chacha20-poly1305",
        "xchacha20-ietf-poly1305" to "xchacha20-poly1305",
    )

    fun canonicalMethod(raw: String?): String {
        val m = raw?.trim()?.lowercase().orEmpty()
        return ALIASES[m] ?: m
    }

    /** Required decoded key length for 2022 methods, else null. */
    fun keyLength2022(method: String): Int? = when (method) {
        "2022-blake3-aes-128-gcm" -> 16
        "2022-blake3-aes-256-gcm",
        "2022-blake3-chacha20-poly1305" -> 32
        else -> null
    }

    /** Persian reason this SS config cannot connect, or null. */
    fun reasonFa(config: ServerConfig): String? {
        if (config.protocol != Protocol.SHADOWSOCKS) return null
        SsPlugin.unsupportedReason(config)?.let { return it }
        val method = canonicalMethod(config.params["method"])
        if (method.isEmpty())
            return "روش رمز Shadowsocks تو کانفیگ نیست؛ " +
                "کانفیگ ناقصه و وصل نمی‌شه."
        if (method !in SUPPORTED)
            return "روش رمز Shadowsocks «$method» قدیمیه و " +
                "هسته Xray قبولش نمی‌کنه؛ این سرور با کاوه " +
                "وصل نمی‌شه. از ارائه‌دهنده کانفیگ با رمز " +
                "aes-256-gcm یا chacha20-poly1305 بگیر."
        val password = config.params["password"].orEmpty()
        if (password.isEmpty())
            return "پسورد Shadowsocks تو کانفیگ نیست؛ " +
                "کانفیگ ناقصه و وصل نمی‌شه."
        keyLength2022(method)?.let { need ->
            // EIH multi-key form "iPSK:uPSK": every segment
            // must be a full-length base64 key.
            val ok = password.trim().split(':').all { seg ->
                val decoded = try {
                    java.util.Base64.getDecoder().decode(
                        seg.replace('-', '+').replace('_', '/'))
                } catch (e: Exception) { null }
                decoded != null && decoded.size == need
            }
            if (!ok)
                return "کلید Shadowsocks 2022 این کانفیگ " +
                    "درست نیست (باید base64 از $need بایت " +
                    "باشه)؛ وصل نمی‌شه."
        }
        return null
    }
}

/**
 * simple-obfs `tls` client framing as a loopback relay: Xray's SS
 * outbound dials 127.0.0.1:[SsPlugin.RELAY_PORT], we dial the real
 * server and wrap the stream exactly like obfs-local does:
 * first chunk rides inside a fake TLS ClientHello's session-ticket
 * extension (SNI = obfs-host), the server's fake ServerHello
 * flight (105 bytes) is discarded, and every later chunk travels
 * as a TLS application-data record (0x17 0x03 0x03 len). Layout
 * verified against sing-box's obfs client 2026-12-21.
 */
class SsObfsTlsRelay(
    private val serverHost: String,
    private val serverPort: Int,
    private val obfsHost: String,
    private val protect: (Socket) -> Unit = {},
) {
    @Volatile private var server: ServerSocket? = null
    private val clients = mutableSetOf<Socket>()
    private val random = SecureRandom()

    /** Bind and start accepting; returns the bound port. */
    fun start(port: Int = SsPlugin.RELAY_PORT): Int {
        val ss = ServerSocket()
        ss.reuseAddress = true
        ss.bind(InetSocketAddress("127.0.0.1", port))
        server = ss
        Thread {
            while (!ss.isClosed) {
                val client = try { ss.accept() }
                    catch (e: Exception) { break }
                synchronized(clients) { clients += client }
                Thread { handle(client) }.apply {
                    isDaemon = true; start() }
            }
        }.apply { isDaemon = true; start() }
        return ss.localPort
    }

    fun stop() {
        try { server?.close() } catch (e: Exception) { }
        server = null
        synchronized(clients) {
            clients.forEach { try { it.close() } catch (e: Exception) { } }
            clients.clear()
        }
    }

    private fun handle(client: Socket) {
        var upstream: Socket? = null
        try {
            client.tcpNoDelay = true
            val up = Socket()
            protect(up)
            up.tcpNoDelay = true
            up.connect(InetSocketAddress(serverHost, serverPort),
                15_000)
            upstream = up
            synchronized(clients) { clients += up }
            pump(client.getInputStream(),
                client.getOutputStream(),
                up.getInputStream(), up.getOutputStream())
            try { up.shutdownOutput() } catch (e: Exception) { }
        } catch (e: Exception) {
            // Dead server / reset: closing both ends is the
            // honest signal to the core.
        } finally {
            try { client.close() } catch (e: Exception) { }
            try { upstream?.close() } catch (e: Exception) { }
            synchronized(clients) {
                clients -= client
                upstream?.let { clients -= it }
            }
        }
    }

    /** Framing pump, stream-based so it is unit-testable
     *  without sockets (build VM intercepts Java loopback). */
    internal fun pump(cin: InputStream, cout: OutputStream,
                      uin: InputStream, uout: OutputStream) {
            // First chunk -> inside the ClientHello. SS writes
            // its salt+header first; one read is the chunk the
            // real obfs-local would embed.
            val first = ByteArray(CHUNK)
            val firstLen = cin.read(first)
            if (firstLen < 0) return
            uout.write(clientHello(first.copyOf(firstLen)))
            uout.flush()
            // Upstream -> client: discard the fake ServerHello
            // flight, then unframe application-data records.
            val reader = Thread {
                try {
                    discardFully(uin, SERVER_FLIGHT)
                    var firstRecord = true
                    while (true) {
                        // First record's type/version already
                        // rode inside the 105-byte flight; later
                        // records carry their own 3-byte prefix.
                        if (!firstRecord) discardFully(uin, 3)
                        firstRecord = false
                        val len = readRecordLength(uin) ?: break
                        copyFully(uin, cout, len)
                        cout.flush()
                    }
                } catch (e: Exception) { }
                try { cout.close() } catch (e: Exception) { }
            }.apply { isDaemon = true; start() }
            // Client -> upstream: frame as app-data records.
            val buf = ByteArray(CHUNK)
            while (true) {
                val n = cin.read(buf)
                if (n < 0) break
                uout.write(byteArrayOf(0x17, 0x03, 0x03,
                    (n ushr 8).toByte(), n.toByte()))
                uout.write(buf, 0, n)
                uout.flush()
            }
            reader.join(2_000)
    }

    private fun discardFully(input: InputStream, count: Int) {
        var left = count
        val buf = ByteArray(minOf(left, 4096))
        while (left > 0) {
            val n = input.read(buf, 0, minOf(left, buf.size))
            if (n < 0) throw java.io.EOFException()
            left -= n
        }
    }

    /** 2-byte record length; type/version bytes are discarded
     *  by the caller, len is authoritative (same as the
     *  reference client). */
    private fun readRecordLength(input: InputStream): Int? {
        val head = ByteArray(2)
        var got = 0
        while (got < 2) {
            val n = input.read(head, got, 2 - got)
            if (n < 0) return null
            got += n
        }
        return ((head[0].toInt() and 0xff) shl 8) or
            (head[1].toInt() and 0xff)
    }

    private fun copyFully(input: InputStream, out: OutputStream,
                          count: Int) {
        var left = count
        val buf = ByteArray(minOf(maxOf(count, 1), CHUNK))
        while (left > 0) {
            val n = input.read(buf, 0, minOf(left, buf.size))
            if (n < 0) throw java.io.EOFException()
            out.write(buf, 0, n)
            left -= n
        }
    }

    /** Fake TLS 1.2 ClientHello carrying [data] in the
     *  session-ticket extension, SNI = obfsHost. Byte layout
     *  matches obfs-local (verified against sing-box capture). */
    internal fun clientHello(data: ByteArray): ByteArray {
        val host = obfsHost.toByteArray(Charsets.UTF_8)
        val out = java.io.ByteArrayOutputStream()
        fun u16(v: Int) {
            out.write((v ushr 8) and 0xff); out.write(v and 0xff)
        }
        // Record header: handshake, TLS1.0, length.
        out.write(22); out.write(0x03); out.write(0x01)
        u16(212 + data.size + host.size)
        // ClientHello, length, TLS1.2.
        out.write(1); out.write(0)
        u16(208 + data.size + host.size)
        out.write(0x03); out.write(0x03)
        // Random: unix time + 28 random bytes; session id 32.
        val ts = (System.currentTimeMillis() / 1000).toInt()
        out.write((ts ushr 24) and 0xff); out.write((ts ushr 16) and 0xff)
        out.write((ts ushr 8) and 0xff); out.write(ts and 0xff)
        out.write(ByteArray(28).also { random.nextBytes(it) })
        out.write(32)
        out.write(ByteArray(32).also { random.nextBytes(it) })
        // Cipher suites (same list obfs-local sends).
        u16(0x38)
        out.write(byteArrayOf(
            0xc0.toByte(), 0x2c, 0xc0.toByte(), 0x30, 0x00, 0x9f.toByte(),
            0xcc.toByte(), 0xa9.toByte(), 0xcc.toByte(), 0xa8.toByte(),
            0xcc.toByte(), 0xaa.toByte(), 0xc0.toByte(), 0x2b,
            0xc0.toByte(), 0x2f, 0x00, 0x9e.toByte(), 0xc0.toByte(),
            0x24, 0xc0.toByte(), 0x28, 0x00, 0x6b, 0xc0.toByte(), 0x23,
            0xc0.toByte(), 0x27, 0x00, 0x67, 0xc0.toByte(), 0x0a,
            0xc0.toByte(), 0x14, 0x00, 0x39, 0xc0.toByte(), 0x09,
            0xc0.toByte(), 0x13, 0x00, 0x33, 0x00, 0x9d.toByte(), 0x00,
            0x9c.toByte(), 0x00, 0x3d, 0x00, 0x3c, 0x00, 0x35, 0x00,
            0x2f, 0x00, 0xff.toByte()))
        // Compression: null only.
        out.write(1); out.write(0)
        // Extensions.
        u16(79 + data.size + host.size)
        // Session ticket = the payload.
        u16(0x0023); u16(data.size); out.write(data)
        // Server name (SNI).
        u16(0x0000); u16(host.size + 5); u16(host.size + 3)
        out.write(0); u16(host.size); out.write(host)
        // EC point formats, supported groups, signature algos,
        // encrypt-then-mac, extended master secret.
        out.write(byteArrayOf(0x00, 0x0b, 0x00, 0x04, 0x03, 0x01,
            0x00, 0x02))
        out.write(byteArrayOf(0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08,
            0x00, 0x1d, 0x00, 0x17, 0x00, 0x19, 0x00, 0x18))
        out.write(byteArrayOf(0x00, 0x0d, 0x00, 0x20, 0x00, 0x1e,
            0x06, 0x01, 0x06, 0x02, 0x06, 0x03, 0x05, 0x01, 0x05,
            0x02, 0x05, 0x03, 0x04, 0x01, 0x04, 0x02, 0x04, 0x03,
            0x03, 0x01, 0x03, 0x02, 0x03, 0x03, 0x02, 0x01, 0x02,
            0x02, 0x02, 0x03))
        out.write(byteArrayOf(0x00, 0x16, 0x00, 0x00))
        out.write(byteArrayOf(0x00, 0x17, 0x00, 0x00))
        return out.toByteArray()
    }

    companion object {
        private const val CHUNK = 16 * 1024
        /** Fake ServerHello record (96) + ChangeCipherSpec (6)
         *  + first app-data record type/version (3); the 2-byte
         *  length and payload follow. */
        private const val SERVER_FLIGHT = 105
    }
}
