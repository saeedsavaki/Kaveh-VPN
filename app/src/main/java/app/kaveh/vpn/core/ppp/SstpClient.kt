package app.kaveh.vpn.core.ppp

import java.io.BufferedInputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.Socket
import java.security.MessageDigest
import java.util.UUID
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * SSTP client (MS-SSTP): HTTPS handshake, Call Connect Request/Ack,
 * PPP session inside data packets, Call Connected with crypto binding
 * (SHA-256) after PPP authentication.
 *
 * Blocking I/O on the caller's thread; [connect] returns after IPCP is
 * up (or throws), then [runLoop] pumps packets until close. The TUN
 * side is wired by the VpnService via [onIpConfig]/[onIpPacket] and
 * [sendIpPacket].
 *
 * NOT live-tested against a real SSTP server yet (no device/server in
 * the build environment); protocol logic is unit-tested against a
 * fake SSTP+PPP server over a plain socket.
 */
class SstpClient(
    private val host: String,
    private val port: Int = 443,
    private val username: String,
    private val password: String,
    /** Protect the outer socket from the VPN tunnel (VpnService.protect). */
    private val protect: (Socket) -> Unit = {},
    /**
     * Test hook: in-memory streams instead of a TLS socket (the
     * build VM blocks Java TCP even on loopback). Null = real TLS.
     */
    private val streamFactory:
        (() -> Pair<java.io.InputStream, java.io.OutputStream>)? = null,
    private val log: (String) -> Unit = {},
    private val onIpConfig: (PppIpConfig) -> Unit = {},
    private val onIpPacket: (ByteArray) -> Unit = {},
    private val onClosed: (String) -> Unit = {},
) {
    @Volatile var closed = false; private set
    @Volatile private var closeReason: String? = null
    @Volatile private var lastReceiveMs = 0L
    /** Bytes of the current SSTP packet already read; a read
     *  timeout with a partial packet means the stream is
     *  desynced/dead, not merely idle. */
    private var partialPacketBytes = 0
    private var socket: Socket? = null
    private var input: InputStream? = null
    private var output: OutputStream? = null
    private val writeLock = Any()
    private var nonce: ByteArray? = null
    private var certHash: ByteArray = ByteArray(32)
    private var hashProtocol: Int = 0x02 // SHA-256
    lateinit var ppp: PppSession; private set
    @Volatile var bytesIn = 0L; private set
    @Volatile var bytesOut = 0L; private set

    /** Connect + negotiate until IPCP up. Throws on failure.
     *  Every throw path closes the socket/streams (no fd leak),
     *  and closing before IPCP is a failure, never a success. */
    fun connect(timeoutMs: Int = 30_000) {
        try {
            connectInternal(timeoutMs)
        } catch (e: Exception) {
            closeSocketOnly()
            throw e
        }
    }

    private fun connectInternal(timeoutMs: Int) {
        log("SSTP connecting to $host:$port")
        if (streamFactory != null) {
            val (inp, out) = streamFactory.invoke()
            input = BufferedInputStream(inp)
            output = out
        } else {
            val sock = tlsSocket()
            socket = sock
            sock.soTimeout = timeoutMs
            input = BufferedInputStream(sock.getInputStream())
            output = sock.getOutputStream()
        }

        httpHandshake()
        sendCallConnectRequest()
        readCallConnectAck()

        ppp = PppSession(
            transport = object : PppTransport {
                override fun sendPppFrame(frame: ByteArray) =
                    // FF03 address/control prefix: accepted by all
                    // SSTP servers (ACFC only permits omission).
                    sendDataPacket(byteArrayOf(0xff.toByte(), 0x03) + frame)
            },
            username = username,
            password = password,
            wantMppe = true,
            log = log,
            onAuthenticated = { hlak -> sendCallConnected(hlak) },
            onIpConfig = onIpConfig,
            onIpPacket = { pkt -> bytesIn += pkt.size; onIpPacket(pkt) },
            onClosed = { reason ->
                closeReason = reason; close(); onClosed(reason)
            },
        )
        ppp.start()
        // Pump until IPCP up (then caller runs runLoop), with deadline.
        val deadline = System.currentTimeMillis() + timeoutMs
        while (ppp.ipConfig == null && !closed) {
            if (System.currentTimeMillis() > deadline)
                throw IllegalStateException(
                    "SSTP/PPP negotiation timed out (auth or IPCP)")
            pumpOne()
        }
        if (ppp.ipConfig == null) throw IllegalStateException(
            closeReason ?: "SSTP closed before IPCP was up")
        lastReceiveMs = System.currentTimeMillis()
        // Finite timeout so runLoop can send Echo-Requests and
        // detect a dead peer instead of blocking forever.
        socket?.soTimeout = READ_TIMEOUT_MS
    }

    /** Blocking pump after connect(); returns when closed.
     *  Dead-peer detection: finite read timeout, an SSTP
     *  Echo-Request after [ECHO_AFTER_IDLE_MS] of silence, and
     *  close+onClosed when nothing valid arrives for
     *  [DEAD_AFTER_MS]. (Stream-factory test mode has no socket
     *  timeout, so reads there simply block as before.) */
    fun runLoop() {
        if (lastReceiveMs == 0L)
            lastReceiveMs = System.currentTimeMillis()
        var lastEchoMs = 0L
        try {
            while (!closed) {
                try {
                    pumpOne()
                } catch (e: java.net.SocketTimeoutException) {
                    if (closed) break
                    if (partialPacketBytes > 0) throw
                        IllegalStateException(
                            "SSTP server stalled mid-packet")
                    val now = System.currentTimeMillis()
                    val silentMs = now - lastReceiveMs
                    if (silentMs >= DEAD_AFTER_MS) throw
                        IllegalStateException(
                            "SSTP server not responding")
                    if (silentMs >= ECHO_AFTER_IDLE_MS &&
                        now - lastEchoMs >= ECHO_AFTER_IDLE_MS) {
                        sendControlMessage(0x0008, ByteArray(0))
                        lastEchoMs = now
                    }
                }
            }
        } catch (e: Exception) {
            if (!closed) {
                log("SSTP loop ended: ${e.message}")
                close()
                onClosed(e.message ?: "SSTP connection lost")
            }
        }
    }

    fun sendIpPacket(packet: ByteArray) {
        if (closed || !::ppp.isInitialized) return
        bytesOut += packet.size
        ppp.sendIpPacket(packet)
    }

    fun close() {
        if (closed) return
        closed = true
        try {
            // Call Disconnect (best effort)
            sendControlMessage(0x0006, ByteArray(0))
        } catch (e: Exception) { }
        closeSocketOnly()
    }

    /** Close socket/streams without protocol chatter; used on
     *  connect-failure paths where the peer may not even speak
     *  SSTP yet. Idempotent. */
    private fun closeSocketOnly() {
        closed = true
        try { socket?.close() } catch (e: Exception) { }
        try { input?.close() } catch (e: Exception) { }
        try { output?.close() } catch (e: Exception) { }
        socket = null; input = null; output = null
    }

    // ---------- TLS ----------
    private fun tlsSocket(): Socket {
        val factory = SSLSocketFactory.getDefault()
        val sock = factory.createSocket() as SSLSocket
        try {
            return tlsSocketConnected(sock)
        } catch (e: Exception) {
            try { sock.close() } catch (ignored: Exception) { }
            throw e
        }
    }

    private fun tlsSocketConnected(sock: SSLSocket): Socket {
        // Protect BEFORE connecting: protecting after the TLS
        // handshake is too late, the connection already went
        // through whatever tunnel was up.
        protect(sock)
        sock.connect(java.net.InetSocketAddress(host, port), 15_000)
        // Hostname verification is mandatory: without
        // endpointIdentificationAlgorithm the handshake only
        // checks the chain, so any valid cert for any name
        // (MITM with a cert for its own domain) was accepted.
        // SNI is only for DNS names — SNIHostName rejects IP
        // literals; verification still checks IP SANs for them.
        val params = sock.sslParameters
        params.endpointIdentificationAlgorithm = "HTTPS"
        if (!host.matches(Regex("[0-9.]+")) && ':' !in host) {
            try {
                params.serverNames = listOf(
                    javax.net.ssl.SNIHostName(host))
            } catch (e: IllegalArgumentException) {
                log("SSTP: invalid SNI host name, skipping SNI")
            }
        }
        sock.sslParameters = params
        sock.startHandshake()
        // Certificate hash for crypto binding: SHA-256 of server cert.
        val cert = sock.session.peerCertificates.firstOrNull()
        if (cert != null) {
            certHash = MessageDigest.getInstance("SHA-256")
                .digest(cert.encoded)
        }
        log("SSTP TLS up: ${sock.session.protocol} " +
            sock.session.cipherSuite)
        return sock
    }

    // ---------- HTTP ----------
    private fun httpHandshake() {
        val uuid = "{" + UUID.randomUUID().toString().uppercase() + "}"
        val request = buildString {
            append("SSTP_DUPLEX_POST ")
            append("/sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/ HTTP/1.1\r\n")
            append("Host: $host\r\n")
            append("Content-Length: 18446744073709551615\r\n")
            append("SSTPCORRELATIONID: $uuid\r\n")
            append("\r\n")
        }
        writeRaw(request.toByteArray(Charsets.US_ASCII))
        // Read status line + headers.
        val header = readHttpHeader()
        val statusLine = header.lineSequence().firstOrNull() ?: ""
        log("SSTP HTTP response: $statusLine")
        if (httpStatusCode(statusLine) != 200) {
            throw IllegalStateException(
                "SSTP HTTPS handshake rejected: $statusLine")
        }
    }

    private fun readHttpHeader(): String {
        val buf = StringBuilder()
        var last4 = ""
        val inp = input!!
        while (buf.length < 16384) {
            val b = inp.read()
            if (b < 0) throw IllegalStateException(
                "SSTP server closed during HTTPS handshake")
            buf.append(b.toChar())
            last4 = (last4 + b.toChar()).takeLast(4)
            if (last4 == "\r\n\r\n") break
        }
        return buf.toString()
    }

    // ---------- SSTP control ----------
    private fun sendCallConnectRequest() {
        // Attribute: Encapsulated Protocol ID (0x01), value PPP=0x0001.
        val attr = byteArrayOf(0x00, 0x01, 0x00, 0x06, 0x00, 0x01)
        sendControlMessage(0x0001, attr)
    }

    private fun readCallConnectAck() {
        val (type, attrs) = readControlMessage()
        when (type) {
            0x0002 -> { // Call Connect Ack
                for ((attrId, value) in attrs) {
                    if (attrId == 0x04 && value.size >= 36) {
                        // Crypto Binding Request: hash bitmask(3) +
                        // reserved(1) + nonce(32)
                        val bitmask = value[2].toInt() and 0xff
                        hashProtocol = when {
                            bitmask and 0x02 != 0 -> 0x02
                            bitmask and 0x01 != 0 -> 0x01
                            else -> 0x02
                        }
                        nonce = value.copyOfRange(4, 36)
                    }
                }
                log("SSTP Call Connect Ack (hash protocol $hashProtocol)")
            }
            0x0003 -> throw IllegalStateException(
                "SSTP Call Connect Nak (server refused)")
            0x0005 -> throw IllegalStateException("SSTP Call Abort")
            else -> throw IllegalStateException(
                "Unexpected SSTP message type $type")
        }
    }

    private fun sendCallConnected(hlak: ByteArray) {
        // Crypto Binding attribute (0x03), total message 112 bytes:
        // header(4) + msg type(2) + attr count(2) + attr header(4) +
        // reserved(3) + hash protocol(1) + nonce(32) + cert hash(32) +
        // compound MAC(32) = 112. For SHA-1 the MAC is 20 bytes and
        // the rest is padding; we always offer SHA-256 when allowed.
        val msg = ByteArray(112)
        msg[0] = 0x10 // version 1.0
        msg[1] = 0x01 // control bit
        msg[2] = (112 shr 8).toByte(); msg[3] = 112.toByte()
        msg[4] = 0x00; msg[5] = 0x04 // Call Connected
        msg[6] = 0x00; msg[7] = 0x01 // one attribute
        msg[8] = 0x00; msg[9] = 0x03 // Crypto Binding attribute
        val attrLen = 112 - 8
        msg[10] = (attrLen shr 8).toByte(); msg[11] = attrLen.toByte()
        // bytes 12..14 reserved, 15 = hash protocol chosen
        msg[15] = hashProtocol.toByte()
        (nonce ?: ByteArray(32)).copyInto(msg, 16)
        certHash.copyInto(msg, 48)
        // Compound MAC over the 112 bytes with MAC+padding zeroed.
        val mac = if (hashProtocol == 0x02) {
            SstpCryptoBinding.compoundMac(hlak, msg)
        } else {
            // SHA-1 variant: CMK via PRF+ with HMAC-SHA1, MAC 20 bytes.
            compoundMacSha1(hlak, msg)
        }
        mac.copyInto(msg, 80)
        writeRaw(msg)
        log("SSTP Call Connected sent (crypto binding)")
    }

    private fun compoundMacSha1(hlak: ByteArray,
                                msg112: ByteArray): ByteArray {
        val seed = "SSTP inner method derived CMK"
            .toByteArray(Charsets.US_ASCII)
        val mac = javax.crypto.Mac.getInstance("HmacSHA1")
        mac.init(javax.crypto.spec.SecretKeySpec(hlak, "HmacSHA1"))
        // PRF+ 32 bytes: T1(20) | T2(20), LEN little-endian 32.
        mac.update(seed); mac.update(byteArrayOf(32, 0)); mac.update(1)
        val t1 = mac.doFinal()
        mac.update(t1); mac.update(seed)
        mac.update(byteArrayOf(32, 0)); mac.update(2)
        val t2 = mac.doFinal()
        val cmk = (t1 + t2).copyOf(32)
        val mac2 = javax.crypto.Mac.getInstance("HmacSHA1")
        mac2.init(javax.crypto.spec.SecretKeySpec(cmk, "HmacSHA1"))
        return mac2.doFinal(msg112)
    }

    private fun sendControlMessage(type: Int, attrs: ByteArray) {
        val attrCount = if (attrs.isEmpty()) 0 else 1
        val total = 4 + 2 + 2 + attrs.size
        val msg = ByteArray(total)
        msg[0] = 0x10
        msg[1] = 0x01
        msg[2] = (total shr 8).toByte(); msg[3] = total.toByte()
        msg[4] = (type shr 8).toByte(); msg[5] = type.toByte()
        msg[6] = (attrCount shr 8).toByte(); msg[7] = attrCount.toByte()
        attrs.copyInto(msg, 8)
        writeRaw(msg)
    }

    private fun sendDataPacket(pppFrame: ByteArray) {
        val total = 4 + pppFrame.size
        val msg = ByteArray(total)
        msg[0] = 0x10
        msg[1] = 0x00 // data packet
        msg[2] = (total shr 8).toByte(); msg[3] = total.toByte()
        pppFrame.copyInto(msg, 4)
        writeRaw(msg)
    }

    /** Read one SSTP packet; dispatch data to PPP, handle control. */
    private fun pumpOne() {
        partialPacketBytes = 0
        val header = readFully(4)
        val isControl = header[1].toInt() and 0x01 != 0
        val length = ((header[2].toInt() and 0x0f) shl 8) or
            (header[3].toInt() and 0xff)
        if (length < 4) throw IllegalStateException("Bad SSTP length $length")
        val body = readFully(length - 4)
        partialPacketBytes = 0
        lastReceiveMs = System.currentTimeMillis()
        if (!isControl) {
            ppp.onFrame(body)
            return
        }
        if (body.size < 4) return
        val type = ((body[0].toInt() and 0xff) shl 8) or
            (body[1].toInt() and 0xff)
        when (type) {
            0x0005 -> { // Call Abort
                closeReason = "SSTP Call Abort from server"
                close(); onClosed(closeReason!!)
            }
            0x0006 -> { // Call Disconnect
                try { sendControlMessage(0x0007, ByteArray(0)) }
                catch (e: Exception) { }
                closeReason = "SSTP disconnected by server"
                close(); onClosed(closeReason!!)
            }
            0x0007 -> {
                closeReason = "SSTP disconnect ack"
                close(); onClosed(closeReason!!)
            }
            0x0008 -> { // Echo Request -> Echo Response, else the
                // server may drop an apparently-dead client.
                try { sendControlMessage(0x0009, ByteArray(0)) }
                catch (e: Exception) { }
            }
            0x0009 -> { /* Echo Response: peer alive (timestamp
                already updated above) */ }
            else -> log("SSTP control message $type ignored")
        }
    }

    private fun readControlMessage(): Pair<Int, List<Pair<Int, ByteArray>>> {
        val header = readFully(4)
        val length = ((header[2].toInt() and 0x0f) shl 8) or
            (header[3].toInt() and 0xff)
        val body = readFully(length - 4)
        if (body.size < 4) throw IllegalStateException("Short SSTP control")
        val type = ((body[0].toInt() and 0xff) shl 8) or
            (body[1].toInt() and 0xff)
        val attrCount = ((body[2].toInt() and 0xff) shl 8) or
            (body[3].toInt() and 0xff)
        val attrs = mutableListOf<Pair<Int, ByteArray>>()
        var off = 4
        repeat(attrCount) {
            if (off + 4 > body.size) return@repeat
            val attrId = ((body[off].toInt() and 0xff) shl 8) or
                (body[off + 1].toInt() and 0xff)
            val attrLen = ((body[off + 2].toInt() and 0xff) shl 8) or
                (body[off + 3].toInt() and 0xff)
            if (attrLen < 4 || off + attrLen > body.size) return@repeat
            attrs += attrId to body.copyOfRange(off + 4, off + attrLen)
            off += attrLen
        }
        return type to attrs
    }

    private fun readFully(n: Int): ByteArray {
        val buf = ByteArray(n)
        var read = 0
        val inp = input!!
        while (read < n) {
            val r = inp.read(buf, read, n - read)
            if (r < 0) throw IllegalStateException("SSTP connection closed")
            read += r
            partialPacketBytes += r
        }
        return buf
    }

    private fun writeRaw(data: ByteArray) {
        synchronized(writeLock) {
            val out = output ?: throw IllegalStateException("not connected")
            out.write(data)
            out.flush()
        }
    }

    companion object {
        private const val READ_TIMEOUT_MS = 15_000
        private const val ECHO_AFTER_IDLE_MS = 30_000L
        private const val DEAD_AFTER_MS = 90_000L

        /** Status code from an HTTP status line, or null.
         *  Parses the code token; a body/header merely
         *  containing " 200" somewhere is not a 200. */
        internal fun httpStatusCode(statusLine: String): Int? {
            val parts = statusLine.trim().split(Regex("\\s+"))
            if (parts.size < 2 || !parts[0].startsWith("HTTP/"))
                return null
            return parts[1].toIntOrNull()
        }
    }
}
