package app.kaveh.vpn.core.wg

import app.kaveh.vpn.core.ServerConfig
import app.kaveh.vpn.core.X25519
import app.kaveh.vpn.core.ppp.L2tpClient
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.security.SecureRandom
import java.util.Base64

/** TUN parameters handed to the service once handshake succeeds. */
data class WgIpConfig(
    val addresses: List<Pair<String, Int>>, // ip to prefix length
    val dns: List<String>,
    val mtu: Int,
    val allowedIps: List<Pair<String, Int>>,
)

/**
 * Pure-Kotlin WireGuard/AmneziaWG client engine, written from
 * the WireGuard protocol spec and the public AmneziaWG docs.
 * Exists because the Xray core silently ignores Amnezia
 * parameters in its wireguard outbound, so "Amnezia" configs
 * connected as plain WireGuard and Amnezia servers dropped
 * them. No native library, a few KB of bytecode.
 *
 * Interface mirrors SstpClient/L2tpClient: connect() blocks
 * until handshake + onIpConfig, runLoop() pumps inbound,
 * sendIpPacket() is called from the TUN pump thread.
 */
class AmneziaWgClient(
    private val config: ServerConfig,
    private val protect: (DatagramSocket) -> Unit = {},
    /** Test hook: in-memory packet transport (build VM blocks
     *  UDP sockets entirely). send + receive(timeoutMs). */
    private val fakeTransport:
        Pair<(ByteArray) -> Unit, (Int) -> ByteArray?>? = null,
    private val log: (String) -> Unit = {},
    private val onIpConfig: (WgIpConfig) -> Unit = {},
    private val onIpPacket: (ByteArray) -> Unit = {},
    private val onClosed: (String) -> Unit = {},
) {
    @Volatile var closed = false; private set
    @Volatile var bytesIn = 0L; private set
    @Volatile var bytesOut = 0L; private set

    private val random = SecureRandom()
    // Obfuscation randomness (magic/prefix/padding/junk) does
    // not need a CSPRNG per packet; SecureRandom.nextBytes on
    // every packet was measurable CPU/battery. Keys and the
    // handshake still use SecureRandom.
    private val fastRandom = java.util.Random(random.nextLong())
    // Cached once: ipConfigMtu() ran a regex over the raw
    // config on every sent packet.
    private val mtuCached: Int by lazy { ipConfigMtu() }
    private val recvBuffer = ByteArray(65535)
    private val awg = AwgParams.fromConfig(config)
    private var socket: DatagramSocket? = null
    private var serverAddr: InetAddress? = null

    private val staticPriv = b64(config.params["privateKey"]
        ?: config.params["userinfo"])
    private val peerPub = b64(config.params["publicKey"]
        ?: config.params["publickey"])
    private val preshared = b64(config.params["presharedKey"]
        ?: config.params["presharedkey"])

    @Volatile private var transport: WgTransport? = null
    @Volatile private var previousTransport: WgTransport? = null
    private var initiator: WgInitiator? = null
    @Volatile private var lastSendMs = 0L
    @Volatile private var lastReceiveMs = 0L
    @Volatile private var lastHandshakeMs = 0L
    @Volatile private var handshakeSentMs = 0L
    @Volatile private var awaitingResponse = false

    private val keepaliveSec: Int =
        (config.params["persistentKeepalive"]?.toIntOrNull()
            ?: Regex("(?im)^\\s*PersistentKeepalive\\s*=\\s*(\\d+)")
                .find(config.raw)?.groupValues?.get(1)?.toIntOrNull()
            ?: 0).coerceIn(0, 3600)

    private var savedCookie: ByteArray? = null

    fun connect(timeoutMs: Int = 30_000) {
        require(staticPriv.size == 32) {
            "کلید خصوصی AmneziaWG تو کانفیگ نیست" }
        require(peerPub.size == 32) {
            "کلید عمومی سرور AmneziaWG تو کانفیگ نیست" }
        awg.validate()?.let { throw IllegalStateException(it) }
        try {
            connectInner(timeoutMs)
        } catch (e: Exception) {
            close()
            throw e
        }
    }

    private fun connectInner(timeoutMs: Int) {
        if (fakeTransport == null) {
            val addr = L2tpClient.resolveIpv4First(config.host)
            serverAddr = addr
            val sock = DatagramSocket()
            protect(sock)
            sock.connect(addr, config.port)
            socket = sock
        }
        val deadline = System.currentTimeMillis() + timeoutMs
        sendHandshake()
        while (!closed && transport == null) {
            val remaining = deadline - System.currentTimeMillis()
            if (remaining <= 0) throw IllegalStateException(
                "سرور AmneziaWG جواب نداد؛ آدرس/پورت یا " +
                    "پارامترهای Amnezia رو چک کن")
            val pkt = receive(minOf(500, remaining.toInt())
                .coerceAtLeast(50))
            if (pkt != null) handlePacket(pkt)
            if (transport == null && !closed &&
                System.currentTimeMillis() - handshakeSentMs >=
                REKEY_TIMEOUT_MS && remaining > 1000) {
                log("AmneziaWG: تلاش دوباره برای اتصال")
                sendHandshake()
            }
        }
        if (closed) throw IllegalStateException("cancelled")
        onIpConfig(ipConfig())
        log("AmneziaWG وصل شد")
    }

    /** Blocking inbound pump after connect(). */
    fun runLoop() {
        try {
            while (!closed) {
                val pkt = receive(1000)
                if (pkt != null) handlePacket(pkt)
                timers()
            }
        } catch (e: Exception) {
            if (!closed) onClosed(
                "AmneziaWG قطع شد: ${e.message ?: e.javaClass.simpleName}")
        }
    }

    fun sendIpPacket(packet: ByteArray) {
        if (closed) return
        val t = transport ?: return
        if (!awaitingResponse &&
            System.currentTimeMillis() - lastHandshakeMs >=
                REKEY_AFTER_MS) {
            // Stale keys after idle: rekey first; this packet
            // is dropped, TCP/upper layers retransmit.
            sendHandshake()
            return
        }
        val room = (mtuCached - packet.size).coerceAtLeast(0)
        val padRange = awg.contentPadding
        val extra = if (padRange.last > 0)
            (padRange.first + fastRandom.nextInt(
                padRange.last - padRange.first + 1))
                .coerceAtMost(room) else 0
        val framed = t.encryptPacket(
            packet, awg.magic(awg.h4, fastRandom), extra,
            headroom = awg.s4)
        val prefix = awg.prefix(awg.s4, fastRandom)
        prefix.copyInto(framed)
        if (awg.headerProtectionKey != null) {
            // Header protection covers the first 16 bytes after
            // the prefix, in place.
            val body = framed.copyOfRange(awg.s4, awg.s4 + 16)
            awg.applyHeaderProtection(prefix, body, 16)
            body.copyInto(framed, awg.s4)
        }
        send(framed)
        bytesOut += packet.size
        lastSendMs = System.currentTimeMillis()
    }

    fun close() {
        closed = true
        try { socket?.close() } catch (e: Exception) { }
        socket = null
    }

    // ---------- handshake ----------
    private fun sendHandshake() {
        val staticPub = X25519.publicFromPrivate(staticPriv)
        val init = WgInitiator(
            staticPriv, staticPub, peerPub,
            if (preshared.size == 32) preshared else ByteArray(32),
            random)
        init.importCookie(savedCookie)
        initiator = init
        // I1-I5 signature packets, then junk train, then init.
        for (tpl in awg.iPackets) {
            val pkt = awg.renderCps(tpl, fastRandom)
            if (pkt.isNotEmpty()) send(pkt)
        }
        val jmin = awg.jmin
        val jmax = maxOf(jmin, awg.jmax)
        repeat(awg.jc) {
            val size = if (jmax > jmin)
                jmin + fastRandom.nextInt(jmax - jmin + 1)
                else jmin
            if (size > 0) send(ByteArray(size).also {
                fastRandom.nextBytes(it) })
        }
        val msg = init.buildInitiation(awg.magic(awg.h1, fastRandom))
        val prefix = awg.prefix(awg.s1, fastRandom)
        awg.applyHeaderProtection(prefix, msg, msg.size)
        send(prefix + msg)
        handshakeSentMs = System.currentTimeMillis()
        awaitingResponse = true
        lastSendMs = handshakeSentMs
    }

    private fun handlePacket(pkt: ByteArray) {
        // Response?
        if (awaitingResponse) stripAndUnprotect(
                pkt, awg.s2, awg.h2, 92)?.let { resp ->
            val keys = initiator?.processResponse(resp)
            if (keys != null) {
                previousTransport = transport
                transport = WgTransport(keys)
                awaitingResponse = false
                lastHandshakeMs = System.currentTimeMillis()
                lastReceiveMs = lastHandshakeMs
                // Spec: initiator sends a keepalive first so the
                // responder can confirm the session.
                sendKeepalive()
                return
            }
        }
        // Cookie reply?
        stripAndUnprotect(pkt, awg.s3, awg.h3, 64)?.let { cookie ->
            if (initiator?.processCookieReply(cookie) == true) {
                log("AmneziaWG: کوکی سرور گرفته شد، تلاش دوباره")
                savedCookie = initiator?.exportCookie()
                // Full resend (I-packets + junk + initiation
                // with mac2), cookie carried to new initiator.
                sendHandshake()
                return
            }
        }
        // Transport data (current or previous keypair).
        if (pkt.size >= awg.s4 + 32) {
            // Header protection hides the magic: unprotect
            // first (in place; pkt is our own copy), then
            // validate the range.
            if (awg.headerProtectionKey != null) {
                val head = pkt.copyOfRange(awg.s4, awg.s4 + 16)
                awg.applyHeaderProtection(
                    pkt.copyOf(awg.s4), head, 16)
                head.copyInto(pkt, awg.s4)
            }
            val header = readMagic(pkt, awg.s4)
            if (header in awg.h4) {
                for (t in listOfNotNull(transport,
                        previousTransport)) {
                    val plain = t.decryptPacket(pkt, awg.s4)
                    if (plain != null) {
                        lastReceiveMs = System.currentTimeMillis()
                        if (plain.isNotEmpty()) {
                            bytesIn += plain.size
                            onIpPacket(plain)
                        }
                        return
                    }
                }
            }
        }
        // Anything else: junk/other peer, drop silently.
    }

    /** Strip S prefix, undo header protection, validate magic
     *  range and fixed size (trailer bytes tolerated). */
    private fun stripAndUnprotect(pkt: ByteArray, s: Int,
                                  range: LongRange,
                                  fixedSize: Int): ByteArray? {
        if (pkt.size < s + fixedSize) return null
        val body = pkt.copyOfRange(s, s + fixedSize)
        awg.applyHeaderProtection(pkt.copyOf(s), body, fixedSize)
        return if (readMagic(body) in range) body else null
    }

    private fun readMagic(body: ByteArray, offset: Int = 0): Long {
        if (body.size - offset < 4) return -1
        var v = 0L
        for (i in 0 until 4)
            v = v or ((body[offset + i].toLong() and 0xff)
                shl (8 * i))
        return v
    }

    private fun sendKeepalive() {
        val t = transport ?: return
        val framed = t.encryptPacket(
            ByteArray(0), awg.magic(awg.h4, fastRandom),
            headroom = awg.s4)
        val prefix = awg.prefix(awg.s4, fastRandom)
        prefix.copyInto(framed)
        if (awg.headerProtectionKey != null) {
            val body = framed.copyOfRange(awg.s4, awg.s4 + 16)
            awg.applyHeaderProtection(prefix, body, 16)
            body.copyInto(framed, awg.s4)
        }
        send(framed)
        lastSendMs = System.currentTimeMillis()
    }

    private fun timers() {
        val now = System.currentTimeMillis()
        if (transport != null &&
            now - lastReceiveMs > REJECT_AFTER_MS &&
            lastReceiveMs > 0) {
            onClosed("AmneziaWG: سرور دیگه جواب نمی‌ده")
            close()
            return
        }
        if (awaitingResponse &&
            now - handshakeSentMs >= REKEY_TIMEOUT_MS) {
            // Rekey attempt budget: keys older than reject-after
            // with no response = dead peer, stop pretending.
            if (transport != null &&
                now - lastHandshakeMs > REJECT_AFTER_MS) {
                onClosed("AmneziaWG: سرور دیگه جواب نمی‌ده")
                close()
                return
            }
            sendHandshake()
            return
        }
        // Rekey only when the tunnel is actually in use; idle
        // tunnels rekey on next send (sendIpPacket) instead of
        // waking the radio every 120s (battery).
        if (transport != null && !awaitingResponse &&
            now - lastHandshakeMs >= REKEY_AFTER_MS &&
            now - lastSendMs < 15_000) {
            log("AmneziaWG: تازه‌سازی کلیدها")
            sendHandshake()
            return
        }
        if (keepaliveSec > 0 && transport != null &&
            now - lastSendMs >= keepaliveSec * 1000L)
            sendKeepalive()
        // WireGuard keepalive timeout: data arrived but
        // nothing was sent back for 10s -> send a keepalive
        // so the peer/NAT mapping does not go stale
        // (wireguard-go timers; without it receive-only
        // flows die behind NAT).
        if (transport != null && !awaitingResponse &&
            lastReceiveMs > lastSendMs &&
            now - lastReceiveMs >= 10_000 &&
            now - lastSendMs >= 10_000)
            sendKeepalive()
    }

    // ---------- config ----------
    private fun ipConfigMtu(): Int =
        (config.params["mtu"]?.toIntOrNull()
            ?: Regex("(?im)^\\s*MTU\\s*=\\s*(\\d+)")
                .find(config.raw)?.groupValues?.get(1)?.toIntOrNull()
            ?: 1280).coerceIn(576, 9000)

    private fun ipConfig(): WgIpConfig {
        fun parseList(raw: String?): List<Pair<String, Int>> =
            (raw ?: "").split(',').map { it.trim() }
                .filter { it.isNotEmpty() }.map { entry ->
                    val parts = entry.split('/')
                    val ip = parts[0].trim()
                    val prefix = parts.getOrNull(1)?.toIntOrNull()
                        ?: if (':' in ip) 128 else 32
                    ip to prefix
                }
        fun rawKv(key: String): String? =
            Regex("(?im)^\\s*$key\\s*=\\s*(.+)$")
                .find(config.raw)?.groupValues?.get(1)?.trim()
        val addresses = parseList(
            config.params["address"]?.takeIf { it.isNotBlank() }
                ?: rawKv("Address"))
            .ifEmpty { listOf("172.16.0.2" to 32) }
        val dns = (config.params["dns"]?.takeIf { it.isNotBlank() }
            ?: rawKv("DNS") ?: "").split(',')
            .map { it.trim() }.filter { it.isNotEmpty() }
        val allowed = parseList(
            (config.params["allowedIps"]
                ?: config.params["allowedips"])
                ?.takeIf { it.isNotBlank() }
                ?: rawKv("AllowedIPs"))
            .ifEmpty {
                listOf("0.0.0.0" to 0) +
                    if (addresses.any { ':' in it.first })
                        listOf("::" to 0) else emptyList()
            }
        return WgIpConfig(addresses, dns, ipConfigMtu(), allowed)
    }

    // ---------- transport ----------
    private fun send(packet: ByteArray) {
        val fake = fakeTransport
        if (fake != null) { fake.first(packet); return }
        val sock = socket ?: return
        val addr = serverAddr ?: return
        sock.send(DatagramPacket(packet, packet.size, addr,
            config.port))
    }

    private fun receive(timeoutMs: Int): ByteArray? {
        val fake = fakeTransport
        if (fake != null) return fake.second(timeoutMs)
        val sock = socket ?: return null
        sock.soTimeout = timeoutMs
        val pkt = DatagramPacket(recvBuffer, recvBuffer.size)
        return try {
            sock.receive(pkt)
            recvBuffer.copyOf(pkt.length)
        } catch (e: java.net.SocketTimeoutException) {
            null
        } catch (e: java.net.PortUnreachableException) {
            null // ICMP unreachable: server may come back
        }
    }

    private fun b64(s: String?): ByteArray = try {
        Base64.getDecoder().decode((s ?: "").trim())
    } catch (e: Exception) { ByteArray(0) }

    companion object {
        const val REKEY_TIMEOUT_MS = 5_000L
        const val REKEY_AFTER_MS = 120_000L
        const val REJECT_AFTER_MS = 180_000L
    }
}
