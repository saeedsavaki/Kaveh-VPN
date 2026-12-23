package app.kaveh.vpn.core.openconnect

import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.SocketTimeoutException
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Hand-written Cisco legacy DTLS ("DTLS 0.9", session-resumption
 * hack) client. No platform DTLS exists on Android, and no
 * library does the 0.9 deviations, so this is implemented from
 * the wire spec (draft-mavrogiannopoulos-openconnect-02)
 * cross-checked against OpenSSL's DTLS1_BAD_VER behaviour
 * (the implementation that demonstrably talks to Cisco ASA):
 *
 *  - record + handshake version bytes {1,0}, not {254,255}
 *  - Finished hash covers handshake BODIES only (the 12-byte
 *    DTLS handshake header is excluded), and the hash resets
 *    on every ClientHello, so HelloVerifyRequest and the first
 *    ClientHello are NOT in the hash (OpenSSL statem behaviour;
 *    this contradicts one line of the research spec, OpenSSL
 *    wins — it is what works against real gateways)
 *  - ChangeCipherSpec payload is 3 bytes: 0x01 + the CCS's own
 *    2-byte handshake sequence number, and CCS consumes a
 *    sequence number (Finished gets the next one)
 *  - CBC records carry an explicit IV (like DTLS 1.0/TLS 1.1+)
 *  - TLS 1.0 PRF (MD5+SHA-1 split secret), MAC-then-encrypt
 *    HMAC-SHA1, epoch 0 plaintext / epoch 1 encrypted,
 *    48-bit record sequence numbers, 64-packet replay window
 *
 * DTLS 1.2 AES-GCM (X-DTLS12-CipherSuite) is deliberately NOT
 * implemented/advertised: advertising it suppresses legacy
 * fallback on Cisco gateways, and its Finished/hash rules are
 * not capture-verified here. Legacy CBC-SHA only.
 *
 * Opportunistic by design: any failure here must leave CSTP
 * carrying traffic. Never log keys/secrets.
 */
class OcDtlsClient(
    hostIn: String,
    private val port: Int,
    private val sessionId: ByteArray,
    private val masterSecret: ByteArray,
    cipherName: String,
    private val protect: (DatagramSocket) -> Boolean,
    private val log: (String) -> Unit = {},
    /** Test seam: return an unconnected DatagramSocket. */
    private val datagramFactory: (() -> DatagramSocket)? = null,
    private val random: SecureRandom = SecureRandom(),
) {
    private val host: String = hostIn.trim()
        .removePrefix("[").removeSuffix("]")
    enum class CipherSuite(val wireName: String, val code: Int, val keyLen: Int) {
        AES128_SHA("AES128-SHA", 0x002F, 16),
        AES256_SHA("AES256-SHA", 0x0035, 32);

        companion object {
            fun fromName(name: String): CipherSuite? =
                values().firstOrNull { it.wireName.equals(name.trim(), true) }
        }
    }

    val cipher: CipherSuite = CipherSuite.fromName(cipherName)
        ?: throw OcException(OcMsg.UNSUPPORTED)

    init {
        require(masterSecret.size == 48) { "master secret must be 48 bytes" }
        require(sessionId.size in 1..32) { "bad session id" }
    }

    @Volatile var up: Boolean = false
        private set
    @Volatile private var closedFlag = false
    @Volatile var lastRxMs: Long = 0
        private set
    @Volatile var lastTxMs: Long = 0
        private set

    private var socket: DatagramSocket? = null
    private var readerThread: Thread? = null
    private val sendLock = Any()

    private var clientMacKey: ByteArray? = null
    private var serverMacKey: ByteArray? = null
    private var clientKey: ByteArray? = null
    private var serverKey: ByteArray? = null

    private var clientRandom = ByteArray(32)
    private var serverRandom: ByteArray? = null

    private var sendSeqEpoch0 = 0L
    private var sendSeqEpoch1 = 0L
    private val replay = ReplayWindow()

    private var writeMsgSeq = 0
    private var hashBodies = ArrayList<ByteArray>()
    private var lastFlight: ByteArray? = null
    private var onPacket: ((Int, ByteArray) -> Unit)? = null
    private var onDead: ((String) -> Unit)? = null
    @Volatile private var lastFlightResendMs: Long = 0

    /**
     * Abbreviated handshake. Blocking; retransmits with
     * 1s/2s/4s backoff until [timeoutMs]. Throws OcException
     * on any failure (caller keeps CSTP).
     */
    fun handshake(timeoutMs: Int = 4_000) {
        val sock = datagramFactory?.invoke() ?: DatagramSocket()
        if (!protect(sock)) {
            try { sock.close() } catch (_: Exception) {}
            throw OcException(OcMsg.PROTECT_FAIL)
        }
        socket = sock
        try {
            sock.connect(InetAddress.getByName(host), port)
        } catch (e: IOException) {
            throw OcException(OcMsg.CONNECT_FAIL, e)
        }
        random.nextBytes(clientRandom)
        val deadline = System.currentTimeMillis() + timeoutMs
        var cookie = ByteArray(0)
        var retransmitMs = 1000
        var serverHelloSeen = false
        var ccsSeen = false

        var hvrSeen = false
        sendClientHello(cookie)
        while (System.currentTimeMillis() < deadline) {
            if (closedFlag) throw OcException(OcMsg.TUNNEL_DEAD)
            val remaining = (deadline - System.currentTimeMillis())
                .toInt().coerceAtLeast(1)
            sock.soTimeout = minOf(retransmitMs, remaining)
            val datagram = try {
                receiveDatagram(sock)
            } catch (_: SocketTimeoutException) {
                val flight = lastFlight
                if (serverHelloSeen && flight != null) {
                    rawSend(flight)
                } else {
                    resendClientHello(cookie)
                }
                retransmitMs = minOf(retransmitMs * 2, 4000)
                continue
            }
            lastRxMs = System.currentTimeMillis()
            for (rec in parseRecords(datagram)) {
                when (rec.type) {
                    // Epoch-0 alerts are unauthenticated: a spoofed
                    // datagram must not abort the handshake. Only an
                    // authenticated (epoch-1, MAC-verified) alert counts.
                    REC_ALERT -> {
                        if (rec.epoch == 1 && serverHelloSeen) {
                            val plain = decryptRecord(rec)
                            if (plain != null && plain.size >= 2) {
                                throw OcException(OcMsg.SERVER_DISCONNECT)
                            }
                        }
                    }
                    REC_CCS -> {
                        if (rec.epoch != 0 || rec.payload.isEmpty() ||
                            rec.payload[0] != 1.toByte()
                        ) continue
                        ccsSeen = true
                    }
                    REC_HANDSHAKE -> {
                        if (rec.epoch == 0) {
                            for (msg in parseHandshake(rec.payload)) {
                                when (msg.type) {
                                    HS_HELLO_VERIFY -> {
                                        // Only the first HVR counts: a
                                        // spoofed repeat must not reset
                                        // the Finished hash / loop us.
                                        if (serverHelloSeen || hvrSeen) continue
                                        val c = try {
                                            parseHelloVerify(msg.body)
                                        } catch (_: OcException) { continue }
                                        hvrSeen = true
                                        cookie = c
                                        sendClientHello(cookie)
                                        retransmitMs = 1000
                                    }
                                    HS_SERVER_HELLO -> {
                                        if (serverHelloSeen) continue
                                        try {
                                            parseServerHello(msg.body)
                                        } catch (_: OcException) { continue }
                                        hashBodies += msg.body
                                        serverHelloSeen = true
                                        deriveKeys()
                                    }
                                    else -> Unit // junk: drop, don't abort
                                }
                            }
                        } else if (rec.epoch == 1) {
                            if (!serverHelloSeen || !ccsSeen) continue
                            val plain = decryptRecord(rec) ?: continue
                            for (msg in parseHandshake(plain)) {
                                if (msg.type != HS_FINISHED) continue
                                try {
                                    verifyServerFinished(msg.body)
                                } catch (_: OcException) { continue }
                                // Mark Finished in replay
                                // window: its seq must not
                                // be reusable by app data.
                                replay.checkAndMark(rec.seq)
                                hashBodies += msg.body
                                sendClientFlight()
                                up = true
                                lastRxMs = System.currentTimeMillis()
                                log("dtls: legacy ${cipher.wireName} up")
                                return
                            }
                        }
                    }
                    else -> Unit
                }
            }
        }
        throw OcException(OcMsg.TIMEOUT)
    }

    fun start(
        onPacket: (Int, ByteArray) -> Unit,
        onDead: (String) -> Unit,
    ) {
        check(up) { "handshake first" }
        this.onPacket = onPacket
        this.onDead = onDead
        val sock = socket!!
        sock.soTimeout = 0
        readerThread = Thread({
            val buf = ByteArray(65536)
            try {
                while (!closedFlag) {
                    val pkt = DatagramPacket(buf, buf.size)
                    sock.receive(pkt)
                    handleDatagram(buf.copyOf(pkt.length))
                }
            } catch (_: IOException) {
                if (!closedFlag) die(OcMsg.TUNNEL_DEAD)
            }
        }, "oc-dtls-rx").apply { isDaemon = true; start() }
    }

    internal fun handleDatagram(data: ByteArray) {
        for (rec in parseRecords(data)) {
            when (rec.type) {
                REC_APP_DATA -> {
                    if (rec.epoch != 1) continue
                    // MAC-verify BEFORE marking the replay window:
                    // otherwise a spoofed high-seq datagram blackholes
                    // every legitimate packet behind it.
                    val plain = decryptRecord(rec) ?: continue
                    if (!replay.checkAndMark(rec.seq)) continue
                    lastRxMs = System.currentTimeMillis()
                    if (plain.isEmpty()) continue
                    try {
                        onPacket?.invoke(
                            plain[0].toInt() and 0xff,
                            plain.copyOfRange(1, plain.size))
                    } catch (_: Throwable) {
                    }
                }
                REC_ALERT -> {
                    if (rec.epoch == 1) {
                        val plain = decryptRecord(rec) ?: continue
                        if (!replay.checkAndMark(rec.seq)) continue
                        if (plain.size >= 2) die(OcMsg.SERVER_DISCONNECT)
                    }
                }
                REC_HANDSHAKE, REC_CCS -> {
                    // Unauthenticated resend trigger: rate-limit so a
                    // spoofed flood cannot make us flood back.
                    val flight = lastFlight
                    val now = System.currentTimeMillis()
                    if (flight != null && !closedFlag &&
                        now - lastFlightResendMs >= 1_000
                    ) {
                        lastFlightResendMs = now
                        try { rawSend(flight) } catch (_: Throwable) {}
                    }
                }
                else -> Unit
            }
        }
    }

    private fun die(reason: String) {
        if (!up) return
        up = false
        try {
            onDead?.invoke(reason)
        } catch (_: Throwable) {
        }
    }

    fun send(type: Int, payload: ByteArray) {
        if (!up || closedFlag) throw IOException("dtls down")
        val plain = ByteArray(1 + payload.size)
        plain[0] = type.toByte()
        payload.copyInto(plain, 1)
        synchronized(sendLock) {
            rawSend(encryptRecord(REC_APP_DATA, plain))
        }
        lastTxMs = System.currentTimeMillis()
    }

    fun close(sendCloseNotify: Boolean = true) {
        if (closedFlag) return
        closedFlag = true
        if (sendCloseNotify && up) {
            try {
                synchronized(sendLock) {
                    rawSend(encryptRecord(
                        REC_ALERT, byteArrayOf(1, 0)))
                }
            } catch (_: Throwable) {
            }
        }
        up = false
        try { socket?.close() } catch (_: Exception) {}
        socket = null
        clientMacKey?.fill(0); serverMacKey?.fill(0)
        clientKey?.fill(0); serverKey?.fill(0)
    }

    // ---- handshake construction ----

    private fun sendClientHello(cookie: ByteArray) {
        hashBodies = ArrayList()
        val body = buildClientHelloBody(cookie)
        hashBodies += body
        rawSend(handshakeRecord(body, HS_CLIENT_HELLO))
        lastTxMs = System.currentTimeMillis()
    }

    private fun resendClientHello(cookie: ByteArray) {
        val body = buildClientHelloBody(cookie)
        rawSend(handshakeRecord(body, HS_CLIENT_HELLO,
            seqOverride = writeMsgSeq - 1))
        lastTxMs = System.currentTimeMillis()
    }

    internal fun buildClientHelloBody(cookie: ByteArray): ByteArray {
        val out = ArrayList<Byte>()
        out += 1; out += 0
        clientRandom.forEach { out += it }
        out += sessionId.size.toByte()
        sessionId.forEach { out += it }
        out += cookie.size.toByte()
        cookie.forEach { out += it }
        out += 0; out += 2
        out += (cipher.code ushr 8).toByte()
        out += (cipher.code and 0xff).toByte()
        out += 1; out += 0
        return out.toByteArray()
    }

    private fun handshakeRecord(
        body: ByteArray,
        type: Int,
        seqOverride: Int? = null,
    ): ByteArray {
        val seq = seqOverride ?: writeMsgSeq++
        val msg = ByteArray(12 + body.size)
        msg[0] = type.toByte()
        put24(msg, 1, body.size)
        msg[4] = (seq ushr 8).toByte(); msg[5] = seq.toByte()
        put24(msg, 6, 0)
        put24(msg, 9, body.size)
        body.copyInto(msg, 12)
        return record(REC_HANDSHAKE, 0, sendSeqEpoch0++, msg)
    }

    private fun sendClientFlight() {
        val ccsSeq = writeMsgSeq++
        val ccsPayload = byteArrayOf(
            1, (ccsSeq ushr 8).toByte(), ccsSeq.toByte())
        val ccs = record(REC_CCS, 0, sendSeqEpoch0++, ccsPayload)
        val verify = finishedVerifyData("client finished", hashBodies)
        val finMsg = ByteArray(12 + verify.size)
        finMsg[0] = HS_FINISHED.toByte()
        put24(finMsg, 1, verify.size)
        val finSeq = writeMsgSeq++
        finMsg[4] = (finSeq ushr 8).toByte(); finMsg[5] = finSeq.toByte()
        put24(finMsg, 6, 0)
        put24(finMsg, 9, verify.size)
        verify.copyInto(finMsg, 12)
        val flight = ccs + encryptRecord(REC_HANDSHAKE, finMsg)
        lastFlight = flight
        rawSend(flight)
        lastTxMs = System.currentTimeMillis()
    }

    private fun parseHelloVerify(body: ByteArray): ByteArray {
        if (body.size < 3) throw OcException(OcMsg.TUNNEL_FAIL)
        val len = body[2].toInt() and 0xff
        if (body.size < 3 + len) throw OcException(OcMsg.TUNNEL_FAIL)
        return body.copyOfRange(3, 3 + len)
    }

    private fun parseServerHello(body: ByteArray) {
        if (body.size < 2 + 32 + 1) throw OcException(OcMsg.TUNNEL_FAIL)
        serverRandom = body.copyOfRange(2, 34)
        var p = 34
        val sidLen = body[p].toInt() and 0xff; p++
        if (body.size < p + sidLen + 3) throw OcException(OcMsg.TUNNEL_FAIL)
        val sid = body.copyOfRange(p, p + sidLen); p += sidLen
        if (!sid.contentEquals(sessionId)) {
            throw OcException(OcMsg.TUNNEL_FAIL)
        }
        val chosen = ((body[p].toInt() and 0xff) shl 8) or
            (body[p + 1].toInt() and 0xff)
        if (chosen != cipher.code) throw OcException(OcMsg.UNSUPPORTED)
    }

    private fun verifyServerFinished(body: ByteArray) {
        val expected = finishedVerifyData("server finished", hashBodies)
        if (!OcUtil.constantTimeEquals(expected, body)) {
            throw OcException(OcMsg.TUNNEL_FAIL)
        }
    }

    // ---- key derivation (TLS 1.0 PRF) ----

    private fun deriveKeys() {
        val sr = serverRandom ?: throw OcException(OcMsg.TUNNEL_FAIL)
        val macLen = 20
        val keyLen = cipher.keyLen
        val ivLen = 16
        val needed = 2 * (macLen + keyLen + ivLen)
        val block = prf(masterSecret, "key expansion",
            sr + clientRandom, needed)
        var p = 0
        clientMacKey = block.copyOfRange(p, p + macLen); p += macLen
        serverMacKey = block.copyOfRange(p, p + macLen); p += macLen
        clientKey = block.copyOfRange(p, p + keyLen); p += keyLen
        serverKey = block.copyOfRange(p, p + keyLen)
        // Write IVs follow in the block; unused, explicit IV.
    }

    internal fun finishedVerifyData(
        label: String,
        bodies: List<ByteArray>,
    ): ByteArray {
        val md5 = MessageDigest.getInstance("MD5")
        val sha1 = MessageDigest.getInstance("SHA-1")
        for (b in bodies) {
            md5.update(b); sha1.update(b)
        }
        return prf(masterSecret, label, md5.digest() + sha1.digest(), 12)
    }

    companion object {
        internal const val REC_CCS = 20
        internal const val REC_ALERT = 21
        internal const val REC_HANDSHAKE = 22
        internal const val REC_APP_DATA = 23
        internal const val HS_CLIENT_HELLO = 1
        internal const val HS_SERVER_HELLO = 2
        internal const val HS_HELLO_VERIFY = 3
        internal const val HS_FINISHED = 20

        /** TLS 1.0/1.1 PRF: P_MD5(S1) XOR P_SHA1(S2). */
        internal fun prf(
            secret: ByteArray,
            label: String,
            seed: ByteArray,
            length: Int,
        ): ByteArray {
            val half = (secret.size + 1) / 2
            val s1 = secret.copyOfRange(0, half)
            val s2 = secret.copyOfRange(secret.size - half, secret.size)
            val labelSeed = label.toByteArray(Charsets.US_ASCII) + seed
            val a = pHash("HmacMD5", s1, labelSeed, length)
            val b = pHash("HmacSHA1", s2, labelSeed, length)
            return ByteArray(length) {
                (a[it].toInt() xor b[it].toInt()).toByte()
            }
        }

        private fun pHash(
            macAlg: String,
            secret: ByteArray,
            seed: ByteArray,
            length: Int,
        ): ByteArray {
            val mac = Mac.getInstance(macAlg)
            mac.init(SecretKeySpec(secret, macAlg))
            val out = java.io.ByteArrayOutputStream()
            var a = mac.doFinal(seed)
            while (out.size() < length) {
                mac.reset()
                mac.update(a); mac.update(seed)
                out.write(mac.doFinal())
                mac.reset()
                a = mac.doFinal(a)
            }
            return out.toByteArray().copyOf(length)
        }

        internal fun put24(buf: ByteArray, off: Int, v: Int) {
            buf[off] = (v ushr 16).toByte()
            buf[off + 1] = (v ushr 8).toByte()
            buf[off + 2] = v.toByte()
        }

        internal fun get24(buf: ByteArray, off: Int): Int =
            ((buf[off].toInt() and 0xff) shl 16) or
                ((buf[off + 1].toInt() and 0xff) shl 8) or
                (buf[off + 2].toInt() and 0xff)
    }

    // ---- record layer ----

    internal class Record(
        val type: Int,
        val epoch: Int,
        val seq: Long,
        val payload: ByteArray,
    )

    internal fun record(
        type: Int,
        epoch: Int,
        seq: Long,
        payload: ByteArray,
    ): ByteArray {
        val out = ByteArray(13 + payload.size)
        out[0] = type.toByte()
        out[1] = 1; out[2] = 0
        out[3] = (epoch ushr 8).toByte(); out[4] = epoch.toByte()
        for (i in 0 until 6) {
            out[5 + i] = (seq ushr (40 - 8 * i)).toByte()
        }
        out[11] = (payload.size ushr 8).toByte()
        out[12] = payload.size.toByte()
        payload.copyInto(out, 13)
        return out
    }

    internal fun parseRecords(data: ByteArray): List<Record> {
        val out = ArrayList<Record>()
        var p = 0
        while (p + 13 <= data.size) {
            val type = data[p].toInt() and 0xff
            val epoch = ((data[p + 3].toInt() and 0xff) shl 8) or
                (data[p + 4].toInt() and 0xff)
            var seq = 0L
            for (i in 0 until 6) {
                seq = (seq shl 8) or (data[p + 5 + i].toLong() and 0xff)
            }
            val len = ((data[p + 11].toInt() and 0xff) shl 8) or
                (data[p + 12].toInt() and 0xff)
            if (p + 13 + len > data.size) break
            // Record version: legacy Cisco {1,0} or
            // DTLS 1.0 {254,255}; anything else is not
            // our peer's record layer.
            val v0 = data[p + 1].toInt() and 0xff
            val v1 = data[p + 2].toInt() and 0xff
            if (!((v0 == 1 && v1 == 0) ||
                    (v0 == 254 && v1 == 255))) break
            out += Record(type, epoch, seq,
                data.copyOfRange(p + 13, p + 13 + len))
            p += 13 + len
        }
        return out
    }

    internal class HsMsg(val type: Int, val seq: Int, val body: ByteArray)

    private val fragments = HashMap<Long, FragmentBuffer>()

    private class FragmentBuffer(val total: Int) {
        val data = ByteArray(total)
        val filled = BooleanArray(total)
        var filledCount = 0
        fun add(off: Int, bytes: ByteArray): Boolean {
            for (i in bytes.indices) {
                val pos = off + i
                if (pos in 0 until total && !filled[pos]) {
                    filled[pos] = true
                    data[pos] = bytes[i]
                    filledCount++
                }
            }
            return filledCount >= total
        }
    }

    internal fun parseHandshake(payload: ByteArray): List<HsMsg> {
        val out = ArrayList<HsMsg>()
        var p = 0
        while (p + 12 <= payload.size) {
            val type = payload[p].toInt() and 0xff
            val total = get24(payload, p + 1)
            val seq = ((payload[p + 4].toInt() and 0xff) shl 8) or
                (payload[p + 5].toInt() and 0xff)
            val fragOff = get24(payload, p + 6)
            val fragLen = get24(payload, p + 9)
            if (p + 12 + fragLen > payload.size) break
            val frag = payload.copyOfRange(p + 12, p + 12 + fragLen)
            if (fragOff == 0 && fragLen == total) {
                out += HsMsg(type, seq, frag)
            } else if (total in 1..16384 && fragOff + fragLen <= total) {
                val key = (type.toLong() shl 16) or seq.toLong()
                if (key !in fragments && fragments.size >= 8) {
                    p += 12 + fragLen
                    continue
                }
                val existing = fragments[key]
                if (existing != null && existing.total != total) {
                    p += 12 + fragLen
                    continue
                }
                val buf = fragments.getOrPut(key) { FragmentBuffer(total) }
                if (buf.add(fragOff, frag)) {
                    fragments.remove(key)
                    out += HsMsg(type, seq, buf.data)
                }
            }
            p += 12 + fragLen
        }
        return out
    }

    /** Encrypt one epoch-1 record (explicit IV, MAC-then-encrypt). */
    internal fun encryptRecord(type: Int, plain: ByteArray): ByteArray {
        val seq = sendSeqEpoch1++
        val mac = recordMac(clientMacKey!!, 1, seq, type, plain)
        val iv = ByteArray(16).also { random.nextBytes(it) }
        val padLen = 16 - ((plain.size + mac.size) % 16)
        val padded = ByteArray(plain.size + mac.size + padLen)
        plain.copyInto(padded, 0)
        mac.copyInto(padded, plain.size)
        for (i in plain.size + mac.size until padded.size) {
            padded[i] = (padLen - 1).toByte()
        }
        val cipher = Cipher.getInstance("AES/CBC/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE,
            SecretKeySpec(clientKey!!, "AES"), IvParameterSpec(iv))
        return record(type, 1, seq, iv + cipher.doFinal(padded))
    }

    /** Decrypt+verify one epoch-1 record; null = drop silently. */
    internal fun decryptRecord(rec: Record): ByteArray? {
        val key = serverKey ?: return null
        val macKey = serverMacKey ?: return null
        val payload = rec.payload
        if (payload.size < 32 || (payload.size - 16) % 16 != 0) return null
        val iv = payload.copyOfRange(0, 16)
        val cipher = Cipher.getInstance("AES/CBC/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE,
            SecretKeySpec(key, "AES"), IvParameterSpec(iv))
        val plain = try {
            cipher.doFinal(payload, 16, payload.size - 16)
        } catch (_: Exception) {
            return null
        }
        if (plain.isEmpty()) return null
        val padLen = (plain[plain.size - 1].toInt() and 0xff) + 1
        if (padLen > plain.size || padLen > 256) return null
        var padOk = 0
        for (i in plain.size - padLen until plain.size) {
            padOk = padOk or (plain[i].toInt() xor (padLen - 1))
        }
        val contentLen = plain.size - padLen - 20
        if (contentLen < 0) return null
        val content = plain.copyOfRange(0, contentLen)
        val mac = plain.copyOfRange(contentLen, contentLen + 20)
        val expected = recordMac(macKey, rec.epoch, rec.seq, rec.type, content)
        if (padOk != 0 || !OcUtil.constantTimeEquals(expected, mac)) {
            return null
        }
        return content
    }

    private fun recordMac(
        macKey: ByteArray,
        epoch: Int,
        seq: Long,
        type: Int,
        plain: ByteArray,
    ): ByteArray {
        val mac = Mac.getInstance("HmacSHA1")
        mac.init(SecretKeySpec(macKey, "HmacSHA1"))
        val header = ByteArray(13)
        header[0] = (epoch ushr 8).toByte(); header[1] = epoch.toByte()
        for (i in 0 until 6) {
            header[2 + i] = (seq ushr (40 - 8 * i)).toByte()
        }
        header[8] = type.toByte()
        header[9] = 1; header[10] = 0
        header[11] = (plain.size ushr 8).toByte()
        header[12] = plain.size.toByte()
        mac.update(header)
        return mac.doFinal(plain)
    }

    /** 64-packet sliding replay window for epoch 1. */
    internal class ReplayWindow {
        private var highest: Long = -1
        private var bitmap: Long = 0

        @Synchronized
        fun checkAndMark(seq: Long): Boolean {
            if (seq > highest) {
                val shift = seq - highest
                bitmap = if (shift >= 64) 0 else bitmap shl shift.toInt()
                bitmap = bitmap or 1L
                highest = seq
                return true
            }
            val diff = highest - seq
            if (diff >= 64) return false
            val mask = 1L shl diff.toInt()
            if (bitmap and mask != 0L) return false
            bitmap = bitmap or mask
            return true
        }
    }

    private fun receiveDatagram(sock: DatagramSocket): ByteArray {
        val buf = ByteArray(65536)
        val pkt = DatagramPacket(buf, buf.size)
        sock.receive(pkt)
        return buf.copyOf(pkt.length)
    }

    private fun rawSend(data: ByteArray) {
        val sock = socket ?: throw IOException("dtls closed")
        sock.send(DatagramPacket(data, data.size))
    }

    internal fun setUpForTest(
        onPacket: (Int, ByteArray) -> Unit,
        onDead: (String) -> Unit = {},
    ) {
        up = true
        this.onPacket = onPacket
        this.onDead = onDead
    }

    internal fun setKeysForTest(
        cMac: ByteArray, sMac: ByteArray,
        cKey: ByteArray, sKey: ByteArray,
    ) {
        clientMacKey = cMac; serverMacKey = sMac
        clientKey = cKey; serverKey = sKey
    }
}
