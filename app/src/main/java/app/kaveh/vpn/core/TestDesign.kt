package app.kaveh.vpn.core

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.security.SecureRandom
import java.util.Base64
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Per-protocol config tests (Saeid 2026-12-20: «هر بخشی باید تست
 * مختص به خودش داشته باشه» — a generic handshake for everything was
 * wrong). Each protocol gets its OWN real probe, and the result
 * detail names exactly what ran:
 *   VLESS/VMess/Trojan/SS/Hysteria2 : Xray core measureDelay
 *       (real outbound + HTTPS fetch) — handled in UI layer because
 *       it needs the native core; label "تست Xray (HTTPS)".
 *   WireGuard/AmneziaWG : real WG Noise-IK handshake initiation,
 *       handshake response (type 2) required.
 *   OpenVPN UDP : control-channel hard-reset, server reply required.
 *   OpenVPN TCP : length-prefixed hard-reset over TCP, reply required
 *       (NOT a TLS ClientHello — OpenVPN TCP is not TLS-first).
 *   SSTP : TLS + SSTP_DUPLEX_POST, HTTP 200 required.
 *   L2TP/IPsec : IKEv1 main-mode SA proposal, SA response required.
 *   OpenConnect : TLS + HTTPS GET, HTTP response required.
 *   SOCKS5 : greeting + method selection.
 *   HTTP proxy : CONNECT request, 200 required.
 * No fake ping, no generic TCP connect masquerading as a protocol
 * test. Level-2 (full tunnel + speed) stays separate.
 */
data class HandshakeResult(val ok: Boolean, val ms: Long?,
                           val detail: String,
                           /** True when OUR test infra failed (core
                            * init etc.), not the server: must never
                            * mark the config dead. */
                           val infraError: Boolean = false)

object HandshakeTester {

    /** Persian label; OpenVPN UDP/TCP tests differ, label so. */
    fun testLabelFa(c: ServerConfig): String =
        if (c.protocol == Protocol.OPENVPN)
            if (c.params["transport"] == "tcp")
                "هندشیک OpenVPN TCP" else "هندشیک OpenVPN UDP"
        else testLabelFa(c.protocol)

    fun testLabelFa(p: Protocol): String = when (p) {
        Protocol.VLESS, Protocol.VMESS, Protocol.TROJAN,
        Protocol.SHADOWSOCKS, Protocol.HYSTERIA2 ->
            "تست Xray (اتصال واقعی + HTTPS)"
        Protocol.WIREGUARD -> "هندشیک WireGuard"
        Protocol.AMNEZIAWG -> "هندشیک AmneziaWG"
        Protocol.OPENVPN -> "هندشیک OpenVPN"
        Protocol.SSTP -> "هندشیک SSTP (TLS+HTTP)"
        Protocol.L2TP -> "هندشیک IKE/IPsec"
        Protocol.OPENCONNECT -> "هندشیک OpenConnect (TLS+HTTPS)"
        Protocol.SOCKS -> "هندشیک SOCKS5"
        Protocol.HTTP -> "تست HTTP CONNECT"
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
                detail = "فقط اتصال TCP (هسته Xray در دسترس نبود)")
        Protocol.UNKNOWN -> HandshakeResult(false, null,
            "پروتکل شناخته نشد")
    }

    // ---- WireGuard / AmneziaWG: real Noise-IK initiation ----
    fun wireGuardProbe(config: ServerConfig, timeoutMs: Int):
            HandshakeResult {
        val start = System.nanoTime()
        return try {
            val peerPub = try {
                Base64.getDecoder().decode(
                    config.params["publicKey"] ?: "")
            } catch (e: Exception) { ByteArray(0) }
            if (peerPub.size != 32) return HandshakeResult(false, null,
                "کلید عمومی WireGuard تو کانفیگ نیست")
            val priv = try {
                Base64.getDecoder().decode(
                    config.params["privateKey"] ?: "")
            } catch (e: Exception) { ByteArray(0) }
            val (staticPriv, staticPub) = if (priv.size == 32)
                priv to X25519.publicFromPrivate(priv)
            else X25519.generateKeyPair()
            val pkt = Warp.handshakeInitiation(
                staticPriv, staticPub, peerPub)
            DatagramSocket().use { sock ->
                sock.soTimeout = timeoutMs
                val addr = InetAddress.getByName(config.host)
                sock.send(DatagramPacket(pkt, pkt.size, addr,
                    config.port))
                val buf = ByteArray(2048)
                val resp = DatagramPacket(buf, buf.size)
                sock.receive(resp)
                if (Warp.isHandshakeResponse(buf.copyOf(resp.length)))
                    HandshakeResult(true,
                        (System.nanoTime() - start) / 1_000_000,
                        "هندشیک WireGuard جواب داد")
                else HandshakeResult(false, null,
                    "جواب هندشیک WireGuard نبود")
            }
        } catch (e: Exception) {
            HandshakeResult(false, null,
                "هندشیک WireGuard جواب نداد (${e.javaClass.simpleName})")
        }
    }

    // ---- OpenVPN ----
    fun openVpnUdpProbe(host: String, port: Int, timeoutMs: Int):
            HandshakeResult {
        val r = udpSendReceive(host, port, openVpnHardReset(), timeoutMs)
        return if (r.ok) r.copy(
            detail = "هندشیک OpenVPN (UDP) جواب داد")
        else HandshakeResult(false, null, "OpenVPN UDP جواب نداد")
    }

    fun openVpnTcpProbe(host: String, port: Int, timeoutMs: Int):
            HandshakeResult {
        val start = System.nanoTime()
        return try {
            Socket().use { sock ->
                sock.soTimeout = timeoutMs
                sock.connect(InetSocketAddress(host, port), timeoutMs)
                val pkt = openVpnHardReset()
                val framed = byteArrayOf(
                    (pkt.size shr 8).toByte(), pkt.size.toByte()) + pkt
                sock.outputStream.write(framed)
                sock.outputStream.flush()
                val buf = ByteArray(2048)
                val n = sock.inputStream.read(buf)
                if (n > 2) HandshakeResult(true,
                    (System.nanoTime() - start) / 1_000_000,
                    "هندشیک OpenVPN (TCP) جواب داد")
                else HandshakeResult(false, null,
                    "OpenVPN TCP جواب نداد")
            }
        } catch (e: Exception) {
            HandshakeResult(false, null,
                "OpenVPN TCP جواب نداد (${e.javaClass.simpleName})")
        }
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
        return try {
            tlsSocket(host, port, timeoutMs).use { sock ->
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
                val status = readStatusLine(sock)
                if (status.contains(" 200")) HandshakeResult(true,
                    (System.nanoTime() - start) / 1_000_000,
                    "هندشیک SSTP جواب داد ($status)")
                else HandshakeResult(false, null,
                    "SSTP قبول نکرد: $status")
            }
        } catch (e: Exception) {
            HandshakeResult(false, null,
                "SSTP جواب نداد (${e.javaClass.simpleName})")
        }
    }

    // ---- OpenConnect: TLS + HTTPS ----
    fun openConnectProbe(host: String, port: Int, timeoutMs: Int):
            HandshakeResult {
        val start = System.nanoTime()
        return try {
            tlsSocket(host, port, timeoutMs).use { sock ->
                val req = "GET / HTTP/1.1\r\nHost: $host\r\n" +
                    "User-Agent: AnyConnect\r\n" +
                    "Connection: close\r\n\r\n"
                sock.outputStream.write(
                    req.toByteArray(Charsets.US_ASCII))
                sock.outputStream.flush()
                val status = readStatusLine(sock)
                if (status.startsWith("HTTP/")) HandshakeResult(true,
                    (System.nanoTime() - start) / 1_000_000,
                    "هندشیک OpenConnect جواب داد ($status)")
                else HandshakeResult(false, null,
                    "OpenConnect جواب HTTP نداد")
            }
        } catch (e: Exception) {
            HandshakeResult(false, null,
                "OpenConnect جواب نداد (${e.javaClass.simpleName})")
        }
    }

    private fun tlsSocket(host: String, port: Int, timeoutMs: Int):
            SSLSocket {
        val factory = SSLSocketFactory.getDefault()
        val sock = factory.createSocket() as SSLSocket
        try {
            sock.soTimeout = timeoutMs
            sock.connect(InetSocketAddress(host, port), timeoutMs)
            sock.startHandshake()
        } catch (e: Exception) {
            // Caller only gets the socket on success; a failed
            // connect/handshake must not leak the fd.
            try { sock.close() } catch (ignored: Exception) { }
            throw e
        }
        return sock
    }

    private fun readStatusLine(sock: Socket): String {
        val sb = StringBuilder()
        val inp = sock.inputStream
        while (sb.length < 512) {
            val b = inp.read()
            if (b < 0 || b == '\n'.code) break
            if (b != '\r'.code) sb.append(b.toChar())
        }
        return sb.toString().trim()
    }

    // ---- L2TP/IPsec: IKEv1 SA proposal ----
    fun ikeProbe(host: String, timeoutMs: Int): HandshakeResult {
        for (port in listOf(500, 4500)) {
            val r = udpSendReceive(host, port, ikeSaInitPacket(),
                timeoutMs)
            if (r.ok) return r.copy(
                detail = "هندشیک IKE روی UDP $port جواب داد")
        }
        return HandshakeResult(false, null,
            "IKE روی UDP 500/4500 جواب نداد")
    }

    /** Real IKEv1 main-mode message 1: SA proposal + NAT-T VIDs. */
    internal fun ikeSaInitPacket(): ByteArray {
        fun u16(v: Int) = byteArrayOf((v shr 8).toByte(), v.toByte())
        fun u32(v: Int) = byteArrayOf((v shr 24).toByte(),
            (v shr 16).toByte(), (v shr 8).toByte(), v.toByte())
        fun payload(next: Int, body: ByteArray) =
            byteArrayOf(next.toByte(), 0) + u16(4 + body.size) + body
        fun attr(type: Int, value: Int) =
            byteArrayOf((0x80 or type).toByte(), 0) + u16(value)
        fun transform(num: Int, encr: Int, keyBits: Int, group: Int):
                ByteArray {
            var attrs = attr(1, encr) + attr(2, 2) + attr(3, 1) +
                attr(4, group) + attr(11, 1)
            if (keyBits > 0) attrs += attr(14, keyBits)
            return byteArrayOf(num.toByte(), 1, 0, 0) + attrs
        }
        val transforms = listOf(
            transform(1, 7, 256, 14), transform(2, 7, 128, 14),
            transform(3, 7, 256, 2), transform(4, 5, 0, 2))
        var chain = ByteArray(0)
        transforms.forEachIndexed { i, t ->
            chain += payload(if (i == transforms.lastIndex) 0 else 3, t)
        }
        val proposal = byteArrayOf(1, 1, 0, transforms.size.toByte()) +
            chain
        val saBody = u32(1) + u32(1) + payload(0, proposal)
        fun hex(h: String) = ByteArray(h.length / 2) {
            h.substring(it * 2, it * 2 + 2).toInt(16).toByte()
        }
        val ckyI = ByteArray(8).also { SecureRandom().nextBytes(it) }
        val body = payload(13, saBody) +
            payload(13, hex("4a131c81070358455c5728f20e95452f")) +
            payload(0, hex("cd60464335df21f87cfdb2fc68b6a448"))
        val header = ckyI + ByteArray(8) +
            byteArrayOf(1, 0x10, 2, 0) + u32(0) +
            u32(28 + body.size)
        return header + body
    }

    // ---- SOCKS5 ----
    fun socks5Probe(config: ServerConfig, timeoutMs: Int):
            HandshakeResult {
        val start = System.nanoTime()
        return try {
            Socket().use { sock ->
                sock.soTimeout = timeoutMs
                sock.connect(InetSocketAddress(config.host,
                    config.port), timeoutMs)
                sock.outputStream.write(byteArrayOf(5, 2, 0, 2))
                sock.outputStream.flush()
                val resp = ByteArray(2)
                var read = 0
                while (read < 2) {
                    val n = sock.inputStream.read(resp, read, 2 - read)
                    if (n < 0) break
                    read += n
                }
                if (read == 2 && resp[0].toInt() == 5 &&
                    (resp[1].toInt() and 0xff) != 0xff)
                    HandshakeResult(true,
                        (System.nanoTime() - start) / 1_000_000,
                        "هندشیک SOCKS5 جواب داد")
                else HandshakeResult(false, null,
                    "SOCKS5 جواب درست نداد")
            }
        } catch (e: Exception) {
            HandshakeResult(false, null,
                "SOCKS5 جواب نداد (${e.javaClass.simpleName})")
        }
    }

    // ---- HTTP proxy CONNECT ----
    fun httpConnectProbe(config: ServerConfig, timeoutMs: Int):
            HandshakeResult {
        val start = System.nanoTime()
        return try {
            Socket().use { sock ->
                sock.soTimeout = timeoutMs
                sock.connect(InetSocketAddress(config.host,
                    config.port), timeoutMs)
                // Stage-1 test WITHOUT login (ovpn-pin pattern):
                // never send credentials in test-all, so repeated
                // tests cannot lock the account. 407 = proxy alive
                // and asking for auth = pass for stage 1.
                val req = "CONNECT www.gstatic.com:443 HTTP/1.1\r\n" +
                    "Host: www.gstatic.com:443\r\n\r\n"
                sock.outputStream.write(req.toByteArray())
                sock.outputStream.flush()
                val status = readStatusLine(sock)
                if (status.contains(" 200") ||
                    status.contains(" 407")) HandshakeResult(true,
                    (System.nanoTime() - start) / 1_000_000,
                    "HTTP پروکسی بدون لاگین جواب داد")
                else HandshakeResult(false, null,
                    "HTTP CONNECT قبول نشد: $status")
            }
        } catch (e: Exception) {
            HandshakeResult(false, null,
                "HTTP پروکسی جواب نداد (${e.javaClass.simpleName})")
        }
    }

    // ---- shared ----
    private fun udpSendReceive(host: String, port: Int,
                               payload: ByteArray,
                               timeoutMs: Int): HandshakeResult {
        val start = System.nanoTime()
        return try {
            DatagramSocket().use { sock ->
                sock.soTimeout = timeoutMs
                val addr = InetAddress.getByName(host)
                sock.send(DatagramPacket(payload, payload.size, addr,
                    port))
                val buf = ByteArray(2048)
                val resp = DatagramPacket(buf, buf.size)
                sock.receive(resp)
                HandshakeResult(true,
                    (System.nanoTime() - start) / 1_000_000, "UDP reply")
            }
        } catch (e: Exception) {
            HandshakeResult(false, null, e.javaClass.simpleName)
        }
    }

    fun tcpConnect(host: String, port: Int, timeoutMs: Int):
            HandshakeResult {
        val start = System.nanoTime()
        return try {
            Socket().use {
                it.connect(InetSocketAddress(host, port), timeoutMs)
            }
            HandshakeResult(true,
                (System.nanoTime() - start) / 1_000_000, "TCP connect")
        } catch (e: Exception) {
            HandshakeResult(false, null, e.javaClass.simpleName)
        }
    }

    fun tlsHandshake(host: String, port: Int, timeoutMs: Int):
            HandshakeResult {
        val start = System.nanoTime()
        return try {
            tlsSocket(host, port, timeoutMs).use { }
            HandshakeResult(true,
                (System.nanoTime() - start) / 1_000_000,
                "TLS handshake")
        } catch (e: Exception) {
            val answered = e is javax.net.ssl.SSLException
            if (answered) HandshakeResult(true,
                (System.nanoTime() - start) / 1_000_000,
                "TLS answered (${e.javaClass.simpleName})")
            else HandshakeResult(false, null, e.javaClass.simpleName)
        }
    }
}
