package app.kaveh.vpn.core

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import javax.net.ssl.SSLSocketFactory

/**
 * Two-level config test design (Saeid asked specifically for
 * L2TP / OpenVPN UDP+TCP / OpenConnect / SSTP).
 *
 * Level 1 — list / Test-all, parallel, no credentials where possible:
 * real protocol handshake timing, NOT ICMP and NOT fake ping.
 *   L2TP/IPsec : IKE negotiation probe on UDP 500 (4500 fallback)
 *   OpenVPN UDP: control-channel hard-reset probe over UDP
 *   OpenVPN TCP: TCP connect + TLS ClientHello timing
 *   OpenConnect: HTTPS/TLS to gateway (CSTP is HTTPS-based)
 *   SSTP       : TLS handshake on 443
 *   Xray family: Exclave-style HTTPS URL test via core measureDelay
 * Result is labelled HANDSHAKE and shown as handshake ms.
 *
 * Level 2 — selected/top configs, sequential (one tunnel at a time):
 * full real connection with credentials, then HTTPS URL fetch + speed
 * through the tunnel. Result labelled FULL_CONNECTION and replaces
 * the handshake estimate.
 *
 * UI distinguishes the two levels so numbers are never presented as
 * more than they are.
 */
data class HandshakeResult(val ok: Boolean, val ms: Long?, val detail: String)

object HandshakeTester {

    fun test(config: ServerConfig, timeoutMs: Int = 3000): HandshakeResult =
        when (config.protocol) {
            Protocol.L2TP -> ikeProbe(config.host, timeoutMs)
            Protocol.OPENVPN ->
                if (config.params["transport"] == "tcp")
                    tlsHandshake(config.host, config.port, timeoutMs)
                else openVpnUdpProbe(config.host, config.port, timeoutMs)
            Protocol.OPENCONNECT, Protocol.SSTP ->
                tlsHandshake(config.host, if (config.port == 0) 443 else config.port,
                    timeoutMs)
            Protocol.WIREGUARD, Protocol.AMNEZIAWG, Protocol.HYSTERIA2 ->
                udpProbe(config.host, config.port, timeoutMs)
            else -> tcpConnect(config.host, config.port, timeoutMs)
        }

    /** IKEv1 SA initiation-ish probe: any IKE response proves the
     *  gateway answers IKE on UDP 500. No credentials involved. */
    fun ikeProbe(host: String, timeoutMs: Int): HandshakeResult {
        for (port in listOf(500, 4500)) {
            val r = udpSendReceive(host, port, ikeSaInitPacket(), timeoutMs)
            if (r.ok) return r.copy(detail = "IKE answered on UDP $port")
        }
        return HandshakeResult(false, null, "IKE no answer on UDP 500/4500")
    }

    /** OpenVPN hard-reset client packet (P_CONTROL_HARD_RESET_CLIENT_V2).
     *  A control-channel reply proves an OpenVPN server is listening. */
    fun openVpnUdpProbe(host: String, port: Int, timeoutMs: Int): HandshakeResult {
        val pkt = ByteArray(14)
        pkt[0] = (7 shl 3).toByte() // opcode 7, key_id 0
        // session id 8 bytes random-ish, packet id 4 bytes zero
        for (i in 1..8) pkt[i] = (i * 37).toByte()
        val r = udpSendReceive(host, port, pkt, timeoutMs)
        return if (r.ok) r.copy(detail = "OpenVPN control channel answered (UDP)")
        else HandshakeResult(false, null, "OpenVPN UDP no answer")
    }

    fun udpProbe(host: String, port: Int, timeoutMs: Int): HandshakeResult =
        udpSendReceive(host, port, ByteArray(32) { 1 }, timeoutMs)

    private fun udpSendReceive(host: String, port: Int, payload: ByteArray,
                               timeoutMs: Int): HandshakeResult {
        val start = System.nanoTime()
        return try {
            DatagramSocket().use { sock ->
                sock.soTimeout = timeoutMs
                val addr = InetAddress.getByName(host)
                sock.send(DatagramPacket(payload, payload.size, addr, port))
                val buf = ByteArray(2048)
                sock.receive(DatagramPacket(buf, buf.size))
                HandshakeResult(true, (System.nanoTime() - start) / 1_000_000,
                    "UDP reply")
            }
        } catch (e: Exception) {
            HandshakeResult(false, null, e.javaClass.simpleName)
        }
    }

    fun tcpConnect(host: String, port: Int, timeoutMs: Int): HandshakeResult {
        val start = System.nanoTime()
        return try {
            Socket().use { it.connect(InetSocketAddress(host, port), timeoutMs) }
            HandshakeResult(true, (System.nanoTime() - start) / 1_000_000,
                "TCP connect")
        } catch (e: Exception) {
            HandshakeResult(false, null, e.javaClass.simpleName)
        }
    }

    /** TLS handshake timing (OpenConnect CSTP / SSTP / OpenVPN TCP). */
    fun tlsHandshake(host: String, port: Int, timeoutMs: Int): HandshakeResult {
        val start = System.nanoTime()
        return try {
            val factory = SSLSocketFactory.getDefault()
            (factory.createSocket() as javax.net.ssl.SSLSocket).use { sock ->
                sock.soTimeout = timeoutMs
                sock.connect(InetSocketAddress(host, port), timeoutMs)
                sock.startHandshake()
            }
            HandshakeResult(true, (System.nanoTime() - start) / 1_000_000,
                "TLS handshake")
        } catch (e: Exception) {
            // A TLS alert still proves a TLS server answered; certificate
            // errors are expected for VPN gateways with self-signed certs.
            val answered = e is javax.net.ssl.SSLHandshakeException ||
                e is javax.net.ssl.SSLException
            if (answered) HandshakeResult(true,
                (System.nanoTime() - start) / 1_000_000,
                "TLS answered (${e.javaClass.simpleName})")
            else HandshakeResult(false, null, e.javaClass.simpleName)
        }
    }

    private fun ikeSaInitPacket(): ByteArray {
        // Minimal IKE header: initiator SPI + version/exchange flags.
        val p = ByteArray(28)
        for (i in 0..7) p[i] = (i + 1).toByte()   // initiator SPI
        p[17] = 0x10                               // version 1.0
        p[18] = 2                                  // exchange: identity protection
        p[19] = 0                                  // flags
        p[27] = 28                                 // length
        return p
    }
}
