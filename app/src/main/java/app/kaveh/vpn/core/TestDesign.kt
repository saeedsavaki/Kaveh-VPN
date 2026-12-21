package app.kaveh.vpn.core

import app.kaveh.vpn.core.ppp.L2tpClient
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.security.SecureRandom
import java.util.Base64
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Per-protocol config tests (Saeid 2026-12-20: «هر بخشی باید تست
 * مختص به خودش داشته باشه»). Root rule after the 2026-12-21
 * test-alive/connect-dead failures («همه پروتکلا مشکل داره»):
 * a probe must walk the SAME path connect walks — same packet
 * bytes (shared builders where the engine is ours), same host
 * resolution, same ports in the same order, same obfuscation —
 * and must VALIDATE the reply as that protocol's reply (cookie /
 * opcode / receiver index / status), never "any bytes came back".
 * A probe that cannot check credentials says so in its detail
 * instead of claiming a full handshake.
 *
 *   VLESS/VMess/Trojan/SS/Hysteria2 : Xray core measureDelay
 *       (real outbound + HTTPS fetch) — handled in UI layer because
 *       it needs the native core; label "تست Xray (HTTPS)".
 *   WireGuard/AmneziaWG : real Noise-IK initiation incl. PSK
 *       mixing, reserved bytes and Amnezia junk/magic/prefix;
 *       handshake response with matching receiver index required.
 *   OpenVPN UDP/TCP : control-channel hard-reset, server
 *       hard-reset opcode required (any-UDP/any-TCP is not proof).
 *   SSTP : TLS (SNI like connect) + SSTP_DUPLEX_POST, 200 required.
 *   L2TP/IPsec : the connect engine's own msg1 bytes, UDP 500
 *       then 4500+marker like connect; SA payload required,
 *       Notify refusal reported as refusal.
 *   OpenConnect : TLS + HTTPS GET. Stage-1 only: proves an HTTPS
 *       gateway answers, NOT that auth/tunnel works; detail says so.
 *   SOCKS5 : greeting; no-auth method then a real CONNECT;
 *       auth method = alive but credentials untested (never send
 *       credentials in test-all: lockout risk).
 *   HTTP proxy : CONNECT without login; 200/407 = alive.
 * Level-2 (full tunnel + speed) stays separate.
 */
data class HandshakeResult(val ok: Boolean, val ms: Long?,
                           val detail: String,
                           /** True when OUR test infra failed (core
                            * init etc.), not the server: must never
                            * mark the config dead. */
                           val infraError: Boolean = false)

object HandshakeTester {

    /** Set by KavehVpnService while our tunnel is up: probe
     *  sockets must bypass the tunnel (like connect sockets do),
     *  otherwise a test while connected measures through the
     *  current server and can say alive while direct connect
     *  would fail. Null when no tunnel: direct anyway. */
    @Volatile var protectTcp: ((Socket) -> Unit)? = null
    @Volatile var protectUdp: ((DatagramSocket) -> Unit)? = null

    /** Persian label; OpenVPN UDP/TCP tests differ, label so. */
    fun testLabelFa(c: ServerConfig): String =
        if (c.protocol == Protocol.OPENVPN)
            if (c.params["transport"] == "tcp")
                "پینگ OpenVPN TCP" else "پینگ OpenVPN UDP"
        else testLabelFa(c.protocol)

    fun testLabelFa(p: Protocol): String = when (p) {
        Protocol.VLESS, Protocol.VMESS, Protocol.TROJAN,
        Protocol.SHADOWSOCKS, Protocol.HYSTERIA2 ->
            "پینگ Xray"
        Protocol.WIREGUARD -> "پینگ WireGuard"
        Protocol.AMNEZIAWG -> "پینگ AmneziaWG"
        Protocol.OPENVPN -> "پینگ OpenVPN"
        Protocol.SSTP -> "پینگ SSTP"
        Protocol.L2TP -> "پینگ L2TP"
        Protocol.OPENCONNECT -> "پینگ OpenConnect"
        Protocol.SOCKS -> "پینگ SOCKS5"
        Protocol.HTTP -> "پینگ HTTP"
        Protocol.UNKNOWN -> "تست نامشخص"
    }

    fun test(config: ServerConfig, timeoutMs: Int = 4000):
            HandshakeResult = when (config.protocol) {
        Protocol.L2TP -> ikeProbe(config.host, timeoutMs)
        Protocol.OPENVPN ->
            if (config.params["transport"] == "tcp")
                openVpnTcpProbe(config.host, config.port, timeoutMs)
            else openVpnUdpProbe(config.host, config.port, timeoutMs)
        Protocol.SSTP -> sstpProbe(config.host,
            if (config.port == 0) 443 else config.port, timeoutMs)
        Protocol.OPENCONNECT -> openConnectProbe(config.host,
            if (config.port == 0) 443 else config.port, timeoutMs)
        Protocol.WIREGUARD, Protocol.AMNEZIAWG ->
            wireGuardProbe(config, timeoutMs)
        Protocol.SOCKS -> socks5Probe(config, timeoutMs)
        Protocol.HTTP -> httpConnectProbe(config, timeoutMs)
        // Xray family is tested via core measureDelay in the UI
        // layer; reaching here means core was unavailable, so say
        // exactly that instead of faking a handshake number.
        Protocol.VLESS, Protocol.VMESS, Protocol.TROJAN,
        Protocol.SHADOWSOCKS, Protocol.HYSTERIA2 ->
            tcpConnect(config.host, config.port, timeoutMs).copy(
                detail = "فقط پینگ ساده گرفته شد")
        Protocol.UNKNOWN -> HandshakeResult(false, null,
            "پروتکل شناخته نشد")
    }

    // ---- WireGuard / AmneziaWG: same builder as connect ----
    // The probe builds its initiation with WgInitiator and
    // AwgParams — literally the connect engine's code — and
    // validates the response cryptographically (mac1 + AEAD
    // empty payload via processResponse). The old probe built
    // its own packet and replaced the H1 magic AFTER mac1 was
    // computed, so an Amnezia server dropped it: test said
    // dead, or worse, disagreed with connect.
    fun wireGuardProbe(config: ServerConfig, timeoutMs: Int):
            HandshakeResult {
        val start = System.nanoTime()
        return try {
            val peerPub = b64(config.params["publicKey"]
                ?: config.params["publickey"])
            if (peerPub.size != 32) return HandshakeResult(false, null,
                "کلید عمومی WireGuard تو کانفیگ نیست")
            val priv = b64(config.params["privateKey"]
                ?: config.params["userinfo"])
            // No private key = broken config, not a dead server.
            // Generating a random static key (old behaviour)
            // guaranteed the server dropped us and the config
            // was marked dead. infraError: never mark dead.
            if (priv.size != 32) return HandshakeResult(false, null,
                "کلید خصوصی WireGuard تو کانفیگ نیست؛ کانفیگ ناقصه",
                infraError = true)
            val staticPriv = priv
            val staticPub = X25519.publicFromPrivate(priv)
            val rawPsk = config.params["presharedKey"]
                ?: config.params["presharedkey"]
            val psk = b64(rawPsk)
            // A present-but-malformed PSK silently treated as
            // zero (old behaviour) also guarantees a drop and a
            // false "dead". It is a config error, not a verdict
            // on the server.
            if (!rawPsk.isNullOrBlank() && psk.size != 32)
                return HandshakeResult(false, null,
                    "کلید اشتراکی WireGuard تو کانفیگ خرابه؛ " +
                        "کانفیگ ناقصه",
                    infraError = true)
            val awg = app.kaveh.vpn.core.wg.AwgParams
                .fromConfig(config)
            val random = SecureRandom()
            val initiator = app.kaveh.vpn.core.wg.WgInitiator(
                staticPriv, staticPub, peerPub,
                if (psk.size == 32) psk else ByteArray(32), random)
            // Reserved bytes (WARP-style) live in the type
            // field, so they must be set before mac1 — same
            // rule as the Amnezia H1 magic.
            val reserved = (config.params["reserved"] ?: "")
                .split(',').mapNotNull { it.trim().toIntOrNull() }
            val headerMagic = if (reserved.size == 3 &&
                    awg.isPlainWireGuard)
                1L or (reserved[0].toLong() shl 8) or
                    (reserved[1].toLong() shl 16) or
                    (reserved[2].toLong() shl 24)
            else awg.magic(awg.h1, random)
            val msg = initiator.buildInitiation(headerMagic)
            val prefix = awg.prefix(awg.s1, random)
            awg.applyHeaderProtection(prefix, msg, msg.size)
            val packet = prefix + msg
            val addr = L2tpClient.resolveIpv4First(config.host)
            val ok = udpExchange(addr, config.port, timeoutMs,
                attempts = 2,
                beforeSend = { sock ->
                    for (tpl in awg.iPackets) {
                        val pkt = awg.renderCps(tpl, random)
                        if (pkt.isNotEmpty()) sock.send(
                            DatagramPacket(pkt, pkt.size,
                                addr, config.port))
                    }
                    val jmin = awg.jmin
                    val jmax = maxOf(jmin, awg.jmax)
                    repeat(awg.jc) {
                        val size = if (jmax > jmin)
                            jmin + random.nextInt(jmax - jmin + 1)
                            else jmin
                        if (size > 0) {
                            val junk = ByteArray(size).also {
                                random.nextBytes(it) }
                            sock.send(DatagramPacket(junk, junk.size,
                                addr, config.port))
                        }
                    }
                },
                sendPacket = packet,
                validate = { resp ->
                    isAwgResponse(resp, initiator, awg)
                })
            if (ok) HandshakeResult(true,
                (System.nanoTime() - start) / 1_000_000,
                "پینگ ${if (awg.isPlainWireGuard) "WireGuard"
                    else "AmneziaWG"} جواب داد")
            else HandshakeResult(false, null,
                "پینگ WireGuard جواب نداد")
        } catch (e: Exception) {
            HandshakeResult(false, null,
                "پینگ WireGuard جواب نداد")
        }
    }

    private fun isAwgResponse(
        resp: ByteArray,
        initiator: app.kaveh.vpn.core.wg.WgInitiator,
        awg: app.kaveh.vpn.core.wg.AwgParams): Boolean {
        fun magicOf(body: ByteArray): Long {
            var magic = 0L
            for (i in 0 until 4)
                magic = magic or
                    ((body[i].toLong() and 0xff) shl (8 * i))
            return magic
        }
        // Handshake response (92 bytes after the S2 prefix).
        if (resp.size >= awg.s2 + 92) {
            val body = resp.copyOfRange(awg.s2, awg.s2 + 92)
            awg.applyHeaderProtection(resp.copyOf(awg.s2), body, 92)
            if (magicOf(body) in awg.h2 &&
                initiator.processResponse(body) != null)
                return true
        }
        // Cookie reply (64 bytes after the S3 prefix): the
        // server is alive but under load and asking for mac2.
        // A cryptographically valid cookie for our initiation
        // (receiver index + AEAD under the cookie key, checked
        // by processCookieReply) proves liveness just as a
        // handshake response does; counting it dead was wrong.
        if (resp.size >= awg.s3 + 64) {
            val body = resp.copyOfRange(awg.s3, awg.s3 + 64)
            awg.applyHeaderProtection(resp.copyOf(awg.s3), body, 64)
            if (magicOf(body) in awg.h3 &&
                initiator.processCookieReply(body))
                return true
        }
        return false
    }

    private fun b64(s: String?): ByteArray = try {
        Base64.getDecoder().decode(s ?: "")
    } catch (e: Exception) { ByteArray(0) }

    // ---- OpenVPN ----
    fun openVpnUdpProbe(host: String, port: Int, timeoutMs: Int):
            HandshakeResult {
        val start = System.nanoTime()
        return try {
            val addr = L2tpClient.resolveIpv4First(host)
            val pkt = openVpnHardReset()
            val ourSession = pkt.copyOfRange(1, 9)
            val ok = udpExchange(addr, port, timeoutMs, attempts = 2,
                sendPacket = pkt,
                validate = { isOpenVpnServerReply(it, ourSession) })
            if (ok) HandshakeResult(true,
                (System.nanoTime() - start) / 1_000_000,
                "پینگ OpenVPN UDP جواب داد")
            else HandshakeResult(false, null,
                "سرور OpenVPN جواب نداد")
        } catch (e: Exception) {
            HandshakeResult(false, null,
                "OpenVPN UDP جواب نداد")
        }
    }

    fun openVpnTcpProbe(host: String, port: Int, timeoutMs: Int):
            HandshakeResult {
        val start = System.nanoTime()
        val deadline = deadlineFrom(timeoutMs)
        return try {
            Socket().use { sock ->
                protectTcp?.invoke(sock)
                sock.soTimeout = remainingMs(deadline)
                sock.connect(InetSocketAddress(host, port),
                    remainingMs(deadline))
                val pkt = openVpnHardReset()
                val ourSession = pkt.copyOfRange(1, 9)
                val framed = byteArrayOf(
                    (pkt.size shr 8).toByte(), pkt.size.toByte()) + pkt
                sock.outputStream.write(framed)
                sock.outputStream.flush()
                // Read the 2-byte length prefix, then the packet;
                // any-TCP-bytes (portal page, middlebox banner)
                // must not count as an OpenVPN handshake. Every
                // read re-arms soTimeout from the ONE deadline.
                val inp = sock.inputStream
                sock.soTimeout = remainingMs(deadline)
                val hi = inp.read()
                sock.soTimeout = remainingMs(deadline)
                val lo = inp.read()
                if (hi < 0 || lo < 0) return HandshakeResult(false,
                    null, "OpenVPN TCP جواب نداد")
                val len = (hi shl 8) or lo
                if (len < 14 || len > 65535) return HandshakeResult(
                    false, null, "جواب OpenVPN TCP نبود")
                val buf = ByteArray(len)
                var read = 0
                while (read < len) {
                    sock.soTimeout = remainingMs(deadline)
                    val n = inp.read(buf, read, len - read)
                    if (n < 0) break
                    read += n
                }
                if (read == len &&
                    isOpenVpnServerReply(buf, ourSession))
                    HandshakeResult(true,
                        (System.nanoTime() - start) / 1_000_000,
                        "پینگ OpenVPN TCP جواب داد")
                else HandshakeResult(false, null,
                    "جواب OpenVPN TCP نبود")
            }
        } catch (e: Exception) {
            HandshakeResult(false, null,
                "OpenVPN TCP جواب نداد")
        }
    }

    /**
     * Server hard-reset validation, beyond the opcode:
     * opcode 2 (V1) or 8 (V2) in top 5 bits, key-id 0, a
     * non-zero server session id different from ours, and a
     * well-formed ack array (count + 4-byte ack ids + 8-byte
     * remote session id fits the packet; when acks are present
     * one must ack our packet id 0). A random UDP/TCP payload
     * starting with the right opcode byte is not proof.
     */
    internal fun isOpenVpnServerReply(
        pkt: ByteArray,
        ourSessionId: ByteArray? = null): Boolean {
        if (pkt.size < 14) return false
        val opcode = (pkt[0].toInt() and 0xff) shr 3
        if (opcode != 2 && opcode != 8) return false
        if (pkt[0].toInt() and 0x07 != 0) return false // key id
        val session = pkt.copyOfRange(1, 9)
        if (session.all { it == 0.toByte() }) return false
        if (ourSessionId != null &&
            session.contentEquals(ourSessionId)) return false
        val ackCount = pkt[9].toInt() and 0xff
        // ack ids (4 each) + remote session id (8) must fit.
        if (pkt.size < 10 + ackCount * 4 + 8) return false
        if (ackCount > 0) {
            var acksOurs = false
            for (i in 0 until ackCount) {
                val off = 10 + i * 4
                val ackId = ((pkt[off].toInt() and 0xff) shl 24) or
                    ((pkt[off + 1].toInt() and 0xff) shl 16) or
                    ((pkt[off + 2].toInt() and 0xff) shl 8) or
                    (pkt[off + 3].toInt() and 0xff)
                if (ackId == 0) acksOurs = true
            }
            if (!acksOurs) return false
        }
        return true
    }

    private fun openVpnHardReset(): ByteArray {
        val pkt = ByteArray(14)
        SecureRandom().nextBytes(pkt)
        pkt[0] = (7 shl 3).toByte() // P_CONTROL_HARD_RESET_CLIENT_V2
        for (i in 9..13) pkt[i] = 0
        return pkt
    }

    // ---- SSTP: TLS + SSTP_DUPLEX_POST ----
    fun sstpProbe(host: String, port: Int, timeoutMs: Int):
            HandshakeResult {
        val start = System.nanoTime()
        val deadline = deadlineFrom(timeoutMs)
        return try {
            tlsSocket(host, port, remainingMs(deadline)).use { sock ->
                val uuid = "{" + java.util.UUID.randomUUID()
                    .toString().uppercase() + "}"
                val req = "SSTP_DUPLEX_POST " +
                    "/sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/ " +
                    "HTTP/1.1\r\nHost: $host\r\n" +
                    "Content-Length: 18446744073709551615\r\n" +
                    "SSTPCORRELATIONID: $uuid\r\n\r\n"
                sock.outputStream.write(
                    req.toByteArray(Charsets.US_ASCII))
                sock.outputStream.flush()
                val status = readStatusLine(sock, deadline)
                if (httpStatusCode(status) == 200)
                    HandshakeResult(true,
                    (System.nanoTime() - start) / 1_000_000,
                    "پینگ SSTP جواب داد")
                else HandshakeResult(false, null,
                    "سرور SSTP اتصال را رد کرد")
            }
        } catch (e: Exception) {
            HandshakeResult(false, null,
                "SSTP جواب نداد")
        }
    }

    // ---- OpenConnect: TLS + HTTPS (stage-1 only) ----
    fun openConnectProbe(host: String, port: Int, timeoutMs: Int):
            HandshakeResult {
        val start = System.nanoTime()
        val deadline = deadlineFrom(timeoutMs)
        return try {
            tlsSocket(host, port, remainingMs(deadline)).use { sock ->
                val req = "GET / HTTP/1.1\r\nHost: $host\r\n" +
                    "User-Agent: AnyConnect\r\n" +
                    "Connection: close\r\n\r\n"
                sock.outputStream.write(
                    req.toByteArray(Charsets.US_ASCII))
                sock.outputStream.flush()
                val status = readStatusLine(sock, deadline)
                if (httpStatusCode(status) != null)
                    HandshakeResult(true,
                    (System.nanoTime() - start) / 1_000_000,
                    "سرور OpenConnect جواب داد؛ ورود به حساب در پینگ تست نشد")
                else HandshakeResult(false, null,
                    "سرور OpenConnect جواب نداد")
            }
        } catch (e: Exception) {
            HandshakeResult(false, null,
                "OpenConnect جواب نداد")
        }
    }

    private fun tlsSocket(host: String, port: Int, timeoutMs: Int):
            SSLSocket {
        val factory = SSLSocketFactory.getDefault()
        val sock = factory.createSocket() as SSLSocket
        try {
            protectTcp?.invoke(sock)
            // One overall budget for connect + handshake: each
            // stage gets only what is left of timeoutMs.
            val deadline = deadlineFrom(timeoutMs)
            sock.soTimeout = remainingMs(deadline)
            sock.connect(InetSocketAddress(host, port),
                remainingMs(deadline))
            // Hostname verification exactly like connect: without
            // endpointIdentificationAlgorithm any valid cert for
            // any name passed, so a MITM tested "alive".
            // SNI only for DNS names (SNIHostName rejects IPs);
            // verification still checks IP SANs for literals.
            val params = sock.sslParameters
            params.endpointIdentificationAlgorithm = "HTTPS"
            if (!host.matches(Regex("[0-9.]+")) && ':' !in host) {
                try {
                    params.serverNames = listOf(SNIHostName(host))
                } catch (e: IllegalArgumentException) { }
            }
            sock.sslParameters = params
            sock.soTimeout = remainingMs(deadline)
            sock.startHandshake()
        } catch (e: Exception) {
            // Caller only gets the socket on success; a failed
            // connect/handshake must not leak the fd.
            try { sock.close() } catch (ignored: Exception) { }
            throw e
        }
        return sock
    }

    /** Status code from an HTTP status line, or null. Parses
     *  the code token; " 200" appearing anywhere in the line
     *  (reason phrase, garbage) is not a 200. */
    internal fun httpStatusCode(statusLine: String): Int? {
        val parts = statusLine.trim().split(Regex("\\s+"))
        if (parts.size < 2 || !parts[0].startsWith("HTTP/"))
            return null
        return parts[1].toIntOrNull()
    }

    /** Milliseconds left until [deadlineMs] (epoch), at least 1
     *  so soTimeout/connect never become infinite (0). TCP
     *  probes budget against ONE overall deadline: a peer
     *  trickling one byte per read must not stretch a 4s probe
     *  into minutes (per-read soTimeout reset on every byte). */
    private fun remainingMs(deadlineMs: Long): Int =
        (deadlineMs - System.currentTimeMillis())
            .coerceIn(1, Int.MAX_VALUE.toLong()).toInt()

    private fun deadlineFrom(timeoutMs: Int): Long =
        System.currentTimeMillis() + timeoutMs

    private fun readStatusLine(sock: Socket,
                               deadlineMs: Long): String {
        val sb = StringBuilder()
        val inp = sock.inputStream
        while (sb.length < 512) {
            sock.soTimeout = remainingMs(deadlineMs)
            val b = inp.read()
            if (b < 0 || b == '\n'.code) break
            if (b != '\r'.code) sb.append(b.toChar())
        }
        return sb.toString().trim()
    }

    // ---- L2TP/IPsec: connect engine's own msg1, connect's path ----
    fun ikeProbe(host: String, timeoutMs: Int): HandshakeResult {
        val start = System.nanoTime()
        val addr = try {
            L2tpClient.resolveIpv4First(host)
        } catch (e: Exception) {
            return HandshakeResult(false, null,
                "آدرس سرور L2TP پیدا نشد")
        }
        val ckyI = ByteArray(8).also { SecureRandom().nextBytes(it) }
        val (msg1, _) = L2tpClient.buildMainModeMsg1(ckyI)
        // Same order as L2tpClient.exchangeMsg1: UDP 500 first,
        // then UDP 4500 with the NAT-T non-ESP marker. (The old
        // probe sent plain IKE to 4500 without the marker, which
        // NAT-T servers read as ESP and drop, and counted ANY UDP
        // reply as success.)
        val ports = listOf(500, 4500)
        for ((index, port) in ports.withIndex()) {
            val elapsed = (System.nanoTime() - start) / 1_000_000
            val remaining = timeoutMs - elapsed
            if (remaining <= 0) break
            val budget = if (index == 0)
                maxOf(remaining * 55 / 100, 1) else remaining
            var notify: Int? = null
            val packet = if (port == 4500) ByteArray(4) + msg1
                else msg1
            val ok = udpExchange(addr, port, budget.toInt(),
                attempts = 2, sendPacket = packet,
                validate = { resp ->
                    val body = if (port == 4500 &&
                        resp.size > 4 &&
                        resp.copyOf(4).all { it == 0.toByte() })
                        resp.copyOfRange(4, resp.size) else resp
                    when (ikeMsg1Verdict(body, ckyI)) {
                        IkeVerdict.SA -> true
                        IkeVerdict.NOTIFY -> {
                            notify = L2tpClient.notifyTypeOf(body)
                            true // stop waiting; refusal is final
                        }
                        IkeVerdict.IGNORE -> false
                    }
                })
            if (notify != null) return HandshakeResult(false, null,
                "سرور L2TP اتصال را رد کرد")
            if (ok) return HandshakeResult(true,
                (System.nanoTime() - start) / 1_000_000,
                "پینگ L2TP جواب داد")
        }
        return HandshakeResult(false, null,
            "سرور L2TP جواب نداد")
    }

    internal enum class IkeVerdict { SA, NOTIFY, IGNORE }

    /** A msg1 reply counts only if it carries our initiator
     *  cookie, is main-mode (exchange 2), and its first payload
     *  is SA (accepted) or Notify (refused). */
    internal fun ikeMsg1Verdict(resp: ByteArray,
                                ckyI: ByteArray): IkeVerdict {
        if (resp.size < 28) return IkeVerdict.IGNORE
        if (!resp.copyOf(8).contentEquals(ckyI))
            return IkeVerdict.IGNORE
        if ((resp[18].toInt() and 0xff) != 2)
            return IkeVerdict.IGNORE
        return when (resp[16].toInt() and 0xff) {
            1 -> IkeVerdict.SA
            // Only ERROR notifies (<16384) are a refusal; status
            // notifies (INITIAL-CONTACT, DPD, ...) are ignored
            // and the probe keeps waiting for the SA reply.
            11 -> if (L2tpClient.errorNotifyTypeOf(resp) != null)
                IkeVerdict.NOTIFY else IkeVerdict.IGNORE
            else -> IkeVerdict.IGNORE
        }
    }

    /** Kept for tests/callers: the exact bytes connect sends. */
    internal fun ikeSaInitPacket(): ByteArray {
        val ckyI = ByteArray(8).also { SecureRandom().nextBytes(it) }
        return L2tpClient.buildMainModeMsg1(ckyI).first
    }

    // ---- SOCKS5 ----
    fun socks5Probe(config: ServerConfig, timeoutMs: Int):
            HandshakeResult {
        val start = System.nanoTime()
        val deadline = deadlineFrom(timeoutMs)
        return try {
            Socket().use { sock ->
                protectTcp?.invoke(sock)
                sock.soTimeout = remainingMs(deadline)
                sock.connect(InetSocketAddress(config.host,
                    config.port), remainingMs(deadline))
                sock.outputStream.write(byteArrayOf(5, 2, 0, 2))
                sock.outputStream.flush()
                val resp = readFully(sock, 2, deadline)
                if (resp == null || resp[0].toInt() != 5)
                    return HandshakeResult(false, null,
                        "SOCKS5 جواب درست نداد")
                when (resp[1].toInt() and 0xff) {
                    2 -> HandshakeResult(true,
                        (System.nanoTime() - start) / 1_000_000,
                        "SOCKS5 زنده است؛ احراز هویت لازم است و " +
                            "در تست بدون لاگین بررسی نشد")
                    0 -> {
                        // No-auth selected: prove a real CONNECT,
                        // like the Xray socks outbound would do.
                        val target = "www.gstatic.com".toByteArray()
                        val req = byteArrayOf(5, 1, 0, 3,
                            target.size.toByte()) + target +
                            byteArrayOf(0x01, 0xbb.toByte()) // 443
                        sock.outputStream.write(req)
                        sock.outputStream.flush()
                        val head = readFully(sock, 4, deadline)
                        if (head != null && head[0].toInt() == 5 &&
                            head[1].toInt() == 0)
                            HandshakeResult(true,
                                (System.nanoTime() - start) / 1_000_000,
                                "SOCKS5 اتصال واقعی برقرار کرد")
                        else HandshakeResult(false, null,
                            "SOCKS5 اتصال را رد کرد")
                    }
                    else -> HandshakeResult(false, null,
                        "SOCKS5 روش احراز هویت قابل قبول ندارد")
                }
            }
        } catch (e: Exception) {
            HandshakeResult(false, null,
                "SOCKS5 جواب نداد")
        }
    }

    private fun readFully(sock: Socket, n: Int,
                          deadlineMs: Long): ByteArray? {
        val buf = ByteArray(n)
        var read = 0
        while (read < n) {
            sock.soTimeout = remainingMs(deadlineMs)
            val r = sock.inputStream.read(buf, read, n - read)
            if (r < 0) return null
            read += r
        }
        return buf
    }

    // ---- HTTP proxy CONNECT ----
    fun httpConnectProbe(config: ServerConfig, timeoutMs: Int):
            HandshakeResult {
        val start = System.nanoTime()
        val deadline = deadlineFrom(timeoutMs)
        return try {
            Socket().use { sock ->
                protectTcp?.invoke(sock)
                sock.soTimeout = remainingMs(deadline)
                sock.connect(InetSocketAddress(config.host,
                    config.port), remainingMs(deadline))
                // Stage-1 test WITHOUT login: never send
                // credentials in test-all, so repeated tests cannot
                // lock the account. 407 = proxy alive and asking
                // for auth = pass for stage 1.
                val req = "CONNECT www.gstatic.com:443 HTTP/1.1\r\n" +
                    "Host: www.gstatic.com:443\r\n\r\n"
                sock.outputStream.write(req.toByteArray())
                sock.outputStream.flush()
                val status = readStatusLine(sock, deadline)
                val code = httpStatusCode(status)
                if (code == 200 || code == 407)
                    HandshakeResult(true,
                    (System.nanoTime() - start) / 1_000_000,
                    "پروکسی HTTP جواب داد" +
                        if (code == 407)
                            " (احراز هویت در تست بررسی نشد)" else "")
                else HandshakeResult(false, null,
                    "پروکسی HTTP اتصال را رد کرد")
            }
        } catch (e: Exception) {
            HandshakeResult(false, null,
                "HTTP پروکسی جواب نداد")
        }
    }

    // ---- shared UDP exchange ----
    /**
     * Connected-socket UDP probe: kernel filters replies to the
     * exact server address/port (connect does the same), one
     * retransmit inside the budget, and only a reply [validate]
     * accepts counts. Invalid replies keep the wait going until
     * the attempt window ends instead of ending the probe.
     */
    private fun udpExchange(addr: InetAddress, port: Int,
                            timeoutMs: Int, attempts: Int,
                            beforeSend: (DatagramSocket) -> Unit = {},
                            sendPacket: ByteArray,
                            validate: (ByteArray) -> Boolean): Boolean {
        if (timeoutMs <= 0) return false
        val deadline = System.currentTimeMillis() + timeoutMs
        DatagramSocket().use { sock ->
            protectUdp?.invoke(sock)
            sock.connect(addr, port)
            for (attempt in 0 until attempts) {
                val remaining = deadline - System.currentTimeMillis()
                if (remaining <= 0) break
                beforeSend(sock)
                sock.send(DatagramPacket(sendPacket, sendPacket.size,
                    addr, port))
                val windowEnd = System.currentTimeMillis() +
                    remaining / (attempts - attempt)
                while (System.currentTimeMillis() < windowEnd) {
                    sock.soTimeout = maxOf(1,
                        (windowEnd - System.currentTimeMillis())
                            .toInt())
                    val buf = ByteArray(2048)
                    val resp = DatagramPacket(buf, buf.size)
                    try {
                        sock.receive(resp)
                    } catch (e: Exception) {
                        break // timeout or ICMP unreachable
                    }
                    if (validate(buf.copyOf(resp.length)))
                        return true
                }
            }
        }
        return false
    }

    fun tcpConnect(host: String, port: Int, timeoutMs: Int):
            HandshakeResult {
        val start = System.nanoTime()
        return try {
            Socket().use {
                protectTcp?.invoke(it)
                it.connect(InetSocketAddress(host, port), timeoutMs)
            }
            HandshakeResult(true,
                (System.nanoTime() - start) / 1_000_000, "پینگ جواب داد")
        } catch (e: Exception) {
            HandshakeResult(false, null, "سرور جواب نداد")
        }
    }

    fun tlsHandshake(host: String, port: Int, timeoutMs: Int):
            HandshakeResult {
        val start = System.nanoTime()
        return try {
            tlsSocket(host, port, timeoutMs).use { }
            HandshakeResult(true,
                (System.nanoTime() - start) / 1_000_000,
                "پینگ جواب داد")
        } catch (e: Exception) {
            val answered = e is javax.net.ssl.SSLException
            if (answered) HandshakeResult(true,
                (System.nanoTime() - start) / 1_000_000,
                "TLS answered")
            else HandshakeResult(false, null, e.javaClass.simpleName)
        }
    }
}
