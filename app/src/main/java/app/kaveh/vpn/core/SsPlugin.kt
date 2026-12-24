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

    /** Port the currently-running relay actually bound.
     *  Normally RELAY_PORT; an ephemeral fallback when the
     *  fixed port stayed busy (parallel obfs-tls tests used
     *  to crash the whole sweep with BindException, and a
     *  test while an obfs config was connected could never
     *  bind). The builder reads this AFTER the relay starts
     *  (test path) so JSON and relay agree. */
    @Volatile var activeRelayPort: Int = RELAY_PORT

    /**
     * Per-endpoint relay ports: parallel obfs-tls tests each
     * bind their own port (fixed first, ephemeral after) and
     * register it under their server endpoint, so the builder
     * for config A never reads the port test B just bound
     * (the old single global was a race). A stack per key:
     * duplicate configs for one server can run at once, and
     * stopping one relay only removes its own port.
     */
    private val relayPorts =
        mutableMapOf<String, MutableList<Int>>()

    private fun relayKey(host: String, port: Int,
                         obfsHost: String) =
        "${host.lowercase()}|$port|${obfsHost.lowercase()}"

    internal fun registerRelay(host: String, port: Int,
                               obfsHost: String,
                               boundPort: Int) {
        synchronized(relayPorts) {
            relayPorts.getOrPut(
                relayKey(host, port, obfsHost)) {
                mutableListOf() } += boundPort
        }
    }

    internal fun unregisterRelay(host: String, port: Int,
                                 obfsHost: String,
                                 boundPort: Int) {
        synchronized(relayPorts) {
            val key = relayKey(host, port, obfsHost)
            relayPorts[key]?.remove(boundPort)
            if (relayPorts[key].isNullOrEmpty())
                relayPorts.remove(key)
        }
    }

    fun relayPortFor(host: String, port: Int,
                     obfsHost: String): Int? =
        synchronized(relayPorts) {
            relayPorts[relayKey(host, port, obfsHost)]
                ?.lastOrNull()
        }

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

    /** SHA-256 hex pin from a v2ray-plugin certRaw value
     *  (base64 DER, or base64 of a PEM block), or null when
     *  it does not decode to a certificate-shaped blob. */
    internal fun certRawPin(raw: String): String? {
        fun b64(s: String): ByteArray? = try {
            val norm = s.trim().replace('-', '+')
                .replace('_', '/').replace(Regex("\\s"), "")
            java.util.Base64.getDecoder().decode(
                norm + "=".repeat((4 - norm.length % 4) % 4))
        } catch (e: Exception) { null }
        var der = b64(raw) ?: return null
        val asText = String(der, Charsets.UTF_8)
        if (asText.contains("BEGIN CERTIFICATE")) {
            val body = asText.substringAfter(
                "BEGIN CERTIFICATE-----")
                .substringBefore("-----END CERTIFICATE")
            der = b64(body) ?: return null
        }
        if (der.size < 32) return null
        return java.security.MessageDigest
            .getInstance("SHA-256").digest(der)
            .joinToString("") { "%02x".format(it) }
    }

    fun plan(config: ServerConfig): Plan {
        if (config.protocol != Protocol.SHADOWSOCKS) return Plan.None
        val raw = config.params["plugin"]?.takeIf { it.isNotBlank() }
            ?: return Plan.None
        // Non-blank plugin with an empty name (";tls", ";")
        // used to parse to null and silently become
        // Plan.None: connect dialed plain SS at a plugin
        // endpoint. A plugin we cannot even name is
        // unsupported, never absent.
        val p = parse(raw) ?: return Plan.Unsupported(
            "پلاگین Shadowsocks این کانفیگ اسم نداره و " +
                "قابل خوندن نیست؛ این سرور وصل نمی‌شه.")
        val o = p.opts
        return when (p.name) {
            "v2ray-plugin", "xray-plugin" -> {
                val mode = (o["mode"] ?: o["obfs"] ?: "websocket")
                    .lowercase()
                val tls = "tls" in p.flags ||
                    ConfigParser.boolString(o["tls"]) ||
                    mode == "https"
                // Host may be a comma list; SNI/Host take one.
                // After DoH pinning config.host is an IP; the
                // plugin SNI/Host must stay the original name.
                val fallbackHost =
                    config.params["originalHost"]
                        ?.takeIf { it.isNotBlank() }
                        ?: config.host
                val host = (o["host"] ?: o["obfs-host"]
                    ?: fallbackHost).split(',').first().trim()
                    .ifBlank { fallbackHost }
                val path = o["path"] ?: o["obfs-uri"]
                    ?: o["uri"] ?: "/"
                // mux=true/1/yes (and a bare mux flag), not
                // only mux=<number>.
                val mux = "mux" in p.flags ||
                    ConfigParser.boolString(o["mux"]) ||
                    (o["mux"]?.toIntOrNull() ?: 0) != 0
                // certRaw pins the server certificate; cert=
                // names a file we cannot read. Either way,
                // silently verifying normally (or not at all)
                // is wrong: pin when we can, reject when not.
                val certRaw = o["certraw"] ?: o["cert-raw"]
                val pin = certRaw?.let { certRawPin(it) }
                if (certRaw != null && pin == null)
                    return Plan.Unsupported(
                        "certRaw پلاگین Shadowsocks معتبر نیست؛ " +
                            "این سرور وصل نمی‌شه.")
                if (o["cert"] != null)
                    return Plan.Unsupported(
                        "پلاگین Shadowsocks با cert فایلی " +
                            "پشتیبانی نمی‌شه؛ این سرور وصل نمی‌شه.")
                val pinOverrides = if (pin != null)
                    mapOf("pinSHA256" to pin) else emptyMap()
                when (mode) {
                    "websocket", "ws", "http", "https" -> Plan.Native(
                        mapOf(
                            "type" to "ws",
                            "host" to host,
                            "path" to path,
                            "security" to if (tls) "tls" else "none",
                            "sni" to host,
                            // ws upgrade cannot ride h2.
                            "alpn" to "http/1.1",
                            "headerType" to "none",
                        ) + pinOverrides, forceMux = mux)
                    "grpc" -> Plan.Native(
                        mapOf(
                            "type" to "grpc",
                            "host" to host,
                            "serviceName" to
                                path.trimStart('/'),
                            "security" to if (tls) "tls" else "none",
                            "sni" to host,
                            "alpn" to "h2",
                            "headerType" to "none",
                        ) + pinOverrides,
                        // mux.cool over gRPC: the transport
                        // already multiplexes and servers
                        // reject mux streams there (same
                        // rule as muxApplies). A mux=1 opt
                        // on a grpc plugin used to force it
                        // anyway and blackhole the config.
                        forceMux = false)
                    else -> Plan.Unsupported(
                        "پلاگین Shadowsocks با حالت «$mode» " +
                            "پشتیبانی نمی‌شه؛ این سرور وصل نمی‌شه.")
                }
            }
            "obfs-local", "simple-obfs", "obfs" -> {
                val mode = (o["obfs"] ?: o["mode"] ?: "http")
                    .lowercase()
                val fallbackHost =
                    config.params["originalHost"]
                        ?.takeIf { it.isNotBlank() }
                        ?: config.host
                val host = (o["obfs-host"] ?: o["host"]
                    ?: fallbackHost).split(',').first().trim()
                    .ifBlank { fallbackHost }
                when (mode) {
                    "http" -> Plan.Native(
                        mapOf(
                            "type" to "tcp",
                            "headerType" to "http",
                            "host" to host,
                            // obfs-uri is the fake HTTP path;
                            // hardcoding "/" 404'd on servers
                            // that check it.
                            "path" to (o["obfs-uri"]
                                ?: o["uri"] ?: o["path"] ?: "/"),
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
                    val norm = seg.trim()
                        .replace('-', '+').replace('_', '/')
                    java.util.Base64.getDecoder().decode(
                        norm + "=".repeat(
                            (4 - norm.length % 4) % 4))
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

    private var boundPort: Int = -1

    /** Bind and start accepting; returns the bound port.
     *  The fixed port is tried first (the connect path
     *  builds its JSON before the relay starts, so it must
     *  land there when free); if another obfs-tls test in
     *  the same sweep holds it, bind an ephemeral port
     *  immediately instead of stalling the sweep, and
     *  register it under this relay's endpoint so the
     *  builder for THIS config finds THIS port.
     *  Never throws BindException into the sweep. */
    fun start(port: Int = SsPlugin.RELAY_PORT): Int {
        val ss = ServerSocket()
        ss.reuseAddress = true
        try {
            ss.bind(InetSocketAddress("127.0.0.1", port))
        } catch (e: java.net.BindException) {
            try { ss.close() } catch (ignored: Exception) { }
            if (port != SsPlugin.RELAY_PORT) throw e
            val eph = ServerSocket()
            eph.reuseAddress = true
            eph.bind(InetSocketAddress("127.0.0.1", 0))
            return startAccepting(eph)
        }
        return startAccepting(ss)
    }

    /** Connect-path start: the core JSON already names
     *  [port], so an ephemeral fallback would leave the live
     *  core dialing a test relay (wrong server, then a dead
     *  port when the test ends). Wait for the fixed port to
     *  free instead; throw if it never does. */
    fun startExact(port: Int = SsPlugin.RELAY_PORT,
                   waitMs: Long = 15_000,
                   cancelled: () -> Boolean = { false }): Int {
        val deadline = System.currentTimeMillis() + waitMs
        while (true) {
            if (cancelled())
                throw java.io.IOException("cancelled")
            val ss = ServerSocket()
            ss.reuseAddress = true
            try {
                ss.bind(InetSocketAddress("127.0.0.1", port))
                // STOP may have landed while bind ran: never
                // register/accept for a dead generation.
                if (cancelled()) {
                    try { ss.close() } catch (_: Exception) {}
                    throw java.io.IOException("cancelled")
                }
                return startAccepting(ss)
            } catch (e: java.net.BindException) {
                try { ss.close() } catch (ignored: Exception) { }
                if (System.currentTimeMillis() >= deadline)
                    throw e
                Thread.sleep(200)
            }
        }
    }

    private fun startAccepting(ss: ServerSocket): Int {
        boundPort = ss.localPort
        SsPlugin.activeRelayPort = boundPort
        SsPlugin.registerRelay(serverHost, serverPort,
            obfsHost, boundPort)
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
        if (boundPort > 0)
            SsPlugin.unregisterRelay(serverHost, serverPort,
                obfsHost, boundPort)
        if (SsPlugin.activeRelayPort == boundPort)
            SsPlugin.activeRelayPort = SsPlugin.RELAY_PORT
        boundPort = -1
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
            // Resolve under a deadline (InetSocketAddress
            // resolved inside connect with none, and the
            // DNS query itself bypassed protect()).
            val addr = HandshakeTester.resolveCached(
                serverHost, budgetMs = 5_000)
            up.connect(InetSocketAddress(addr, serverPort),
                15_000)
            upstream = up
            synchronized(clients) { clients += up }
            // Handshake timeout: first chunk and the fake
            // ServerHello flight must arrive promptly; once
            // established, idle connections may live as long
            // as the core keeps them (timeout cleared).
            client.soTimeout = 15_000
            up.soTimeout = 15_000
            pump(client.getInputStream(),
                client.getOutputStream(),
                up.getInputStream(), up.getOutputStream(),
                onEstablished = {
                    try { client.soTimeout = 0 }
                    catch (e: Exception) { }
                    try { up.soTimeout = 0 }
                    catch (e: Exception) { }
                })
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
                      uin: InputStream, uout: OutputStream,
                      onEstablished: () -> Unit = {}) {
        fun closeQuietly(c: java.io.Closeable) {
            try { c.close() } catch (e: Exception) { }
        }
        fun closeAll() {
            closeQuietly(cin); closeQuietly(cout)
            closeQuietly(uin); closeQuietly(uout)
        }
        try {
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
            // When this side ends, close BOTH directions so
            // the client->upstream loop cannot block forever
            // on a dead server (and vice versa below).
            val reader = Thread {
                try {
                    discardFully(uin, SERVER_FLIGHT)
                    var firstRecord = true
                    var established = false
                    while (true) {
                        // First record's type/version already
                        // rode inside the 105-byte flight; later
                        // records carry their own 3-byte prefix.
                        if (!firstRecord) discardFully(uin, 3)
                        firstRecord = false
                        val len = readRecordLength(uin) ?: break
                        copyFully(uin, cout, len)
                        cout.flush()
                        // Established only after the first
                        // real record: clearing timeouts at
                        // flight-discard let a server stall
                        // mid-record forever.
                        if (!established) {
                            established = true
                            onEstablished()
                        }
                    }
                } catch (e: Exception) { }
                closeAll()
            }.apply { isDaemon = true; start() }
            // Client -> upstream: frame as app-data records.
            try {
                val buf = ByteArray(CHUNK)
                while (true) {
                    val n = cin.read(buf)
                    if (n < 0) break
                    uout.write(byteArrayOf(0x17, 0x03, 0x03,
                        (n ushr 8).toByte(), n.toByte()))
                    uout.write(buf, 0, n)
                    uout.flush()
                }
            } catch (e: Exception) {
                // Reader closed cin (upstream died) or the
                // client reset: either way both ends close.
            } finally {
                closeQuietly(uin); closeQuietly(cout)
            }
            reader.join(2_000)
            closeAll()
        } finally {
            closeAll()
        }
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
