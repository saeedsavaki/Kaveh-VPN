package app.kaveh.vpn.core.ppp

import java.math.BigInteger
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * L2TP/IPsec client in pure Kotlin: IKEv1 main mode with pre-shared
 * key (RFC 2409), NAT-T (RFC 3947), quick mode, ESP transport mode
 * (AES-CBC or 3DES-CBC + HMAC-SHA1-96), L2TP (RFC 2661) and the
 * shared PPP session. This is the only rootless way to do L2TP on
 * Android (kernel IPsec/PPP devices are not available to apps).
 *
 * NOT live-tested against a real L2TP/IPsec server yet (build VM
 * has no UDP egress at all). 2026-12-21: fixed ISAKMP header bug
 * (exchange-type byte dropped) that made every connect time out
 * at msg1 while the config test reported servers alive; msg1 is
 * now built by one shared builder for test and connect.
 */
/**
 * ESP anti-replay sliding window (RFC 4303): accepts reordered
 * packets inside the window, drops replays and packets older
 * than the window. [isReplay] is a peek (check before decrypt);
 * [mark] is only called after ICV + decrypt succeed, so a forged
 * packet with a huge sequence number cannot poison the window
 * and lock out the real peer.
 */
internal class EspReplayWindow(private val windowSize: Int = 64) {
    private var highest = 0L
    private var bitmap = 0L // bit i = seq (highest - i) seen

    fun isReplay(seq: Long): Boolean {
        if (seq <= 0) return true // ESP sequence starts at 1
        if (highest == 0L || seq > highest) return false
        val diff = highest - seq
        if (diff >= windowSize) return true // too old
        return bitmap and (1L shl diff.toInt()) != 0L
    }

    fun mark(seq: Long) {
        if (seq <= 0) return
        if (highest == 0L || seq > highest) {
            val shift = if (highest == 0L) windowSize.toLong()
                else seq - highest
            bitmap = if (shift >= windowSize) 1L
                else (bitmap shl shift.toInt()) or 1L
            highest = seq
        } else {
            val diff = highest - seq
            if (diff < windowSize)
                bitmap = bitmap or (1L shl diff.toInt())
        }
    }
}

class L2tpClient(
    private val host: String,
    private val username: String,
    private val password: String,
    private val psk: String,
    private val protect: (DatagramSocket) -> Unit = {},
    private val log: (String) -> Unit = {},
    private val onIpConfig: (PppIpConfig) -> Unit = {},
    private val onIpPacket: (ByteArray) -> Unit = {},
    private val onClosed: (String) -> Unit = {},
) {
    @Volatile var closed = false; private set
    @Volatile var bytesIn = 0L; private set
    @Volatile var bytesOut = 0L; private set
    lateinit var ppp: PppSession; private set

    private val random = SecureRandom()
    private var socket: DatagramSocket? = null
    private lateinit var serverAddr: InetAddress
    private var serverPort = 500
    private var floated = false // NAT-T: UDP 4500 encapsulation
    private lateinit var localAddr: InetAddress
    private var localPort = 500

    // IKE state
    private val ckyI = ByteArray(8).also { random.nextBytes(it) }
    private var ckyR = ByteArray(8)
    private var encrAlg = 7 // AES-CBC
    private var keyLenBits = 256
    private var hashAlg = 2 // SHA1
    private var dhGroup = 14
    private var skeyid = ByteArray(0)
    private var skeyidD = ByteArray(0)
    private var skeyidA = ByteArray(0)
    private var ikeKey = ByteArray(0)
    private var iv = ByteArray(16)
    private var phase1Iv = ByteArray(16)
    private var saBodyI = ByteArray(0)

    // ESP state
    private var espOutSpi = 0
    private var espInSpi = 0
    private var espOutKey = ByteArray(0)
    private var espOutAuthKey = ByteArray(0)
    private var espInKey = ByteArray(0)
    private var espInAuthKey = ByteArray(0)
    private var espTransform = 12 // AES
    private var espSeq = 0
    private val espReplay = EspReplayWindow()
    @Volatile private var lastValidReceiveMs = 0L
    @Volatile private var closeReason: String? = null
    private val sendLock = Any()

    // L2TP state
    private var ourTunnelId = 1 + random.nextInt(60000)
    private var peerTunnelId = 0
    private var ourSessionId = 1 + random.nextInt(60000)
    private var peerSessionId = 0
    private var l2tpNs = 0
    private var l2tpNr = 0

    /** Connect until IPCP up. Every throw path closes the
     *  socket (no fd leak); closing before IPCP is a failure,
     *  never a success. */
    fun connect(timeoutMs: Int = 30_000) {
        try {
            connectInternal(timeoutMs)
        } catch (e: Exception) {
            try { close() } catch (ignored: Exception) { }
            try { socket?.close() } catch (ignored: Exception) { }
            throw e
        }
    }

    private fun connectInternal(timeoutMs: Int) {
        serverAddr = resolveIpv4First(host)
        val sock = DatagramSocket()
        socket = sock
        protect(sock)
        sock.connect(serverAddr, 500)
        localAddr = sock.localAddress
        if (localAddr.isAnyLocalAddress) {
            // Some stacks report 0.0.0.0 here; NAT-D / IDii / IDci
            // built from the wildcard address are wrong (false NAT
            // detection, bogus traffic selectors). Use the real
            // interface address that routes to the server.
            localAddr = interfaceAddressFor(serverAddr) ?: localAddr
        }
        localPort = sock.localPort
        sock.soTimeout = 5_000
        val deadline = System.currentTimeMillis() + timeoutMs

        phase1(deadline)
        quickMode(deadline)
        l2tpControl(deadline)

        ppp = PppSession(
            transport = object : PppTransport {
                override fun sendPppFrame(frame: ByteArray) =
                    sendL2tpData(byteArrayOf(0xff.toByte(), 0x03) + frame)
            },
            username = username,
            password = password,
            wantMppe = true,
            log = log,
            onAuthenticated = { },
            onIpConfig = onIpConfig,
            onIpPacket = { pkt -> bytesIn += pkt.size; onIpPacket(pkt) },
            onClosed = { reason ->
                closeReason = reason; close(); onClosed(reason)
            },
        )
        ppp.start()
        sock.soTimeout = 1_000
        while (ppp.ipConfig == null && !closed) {
            if (System.currentTimeMillis() > deadline)
                throw IllegalStateException(
                    "ورود به سرور L2TP کامل نشد؛ نام کاربری یا رمز را چک کن")
            pumpOne()
        }
        if (ppp.ipConfig == null) throw IllegalStateException(
            closeReason ?: "اتصال L2TP قبل از کامل شدن قطع شد")
        lastValidReceiveMs = System.currentTimeMillis()
        sock.soTimeout = 20_000
    }

    fun runLoop() {
        var lastKeepalive = System.currentTimeMillis()
        if (lastValidReceiveMs == 0L)
            lastValidReceiveMs = System.currentTimeMillis()
        try {
            while (!closed) {
                // pumpOne swallows socket timeouts, so keepalive
                // and dead-peer checks run here on a 10s cadence.
                pumpOne(10_000)
                if (closed) break
                val now = System.currentTimeMillis()
                // Dead peer: no valid ESP packet for 180s means
                // the server/NAT mapping is gone; surface it
                // instead of showing CONNECTED forever.
                if (now - lastValidReceiveMs >= 180_000) {
                    log("سرور L2TP جواب نمی‌ده؛ اتصال قطع شد")
                    close()
                    onClosed("سرور L2TP جواب نمی‌ده؛ اتصال قطع شد")
                    break
                }
                // NAT keepalive regardless of floated: the
                // floated flag only reflects what NAT-D told us;
                // a NAT can still be in the path (or appear),
                // and a 1-byte 0xFF every 20s is cheap insurance
                // for the UDP mapping.
                if (now - lastKeepalive >= 20_000) {
                    try { sendRaw(byteArrayOf(0xff.toByte())) }
                    catch (e: Exception) { }
                    lastKeepalive = now
                }
            }
        } catch (e: Exception) {
            if (!closed) {
                log("اتصال L2TP قطع شد")
                close()
                onClosed(e.message ?: "L2TP connection lost")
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
            // StopCCN (best effort)
            sendL2tpControl(4, listOf(avp(9, u16(ourTunnelId))))
        } catch (e: Exception) { }
        try { socket?.close() } catch (e: Exception) { }
    }

    // ================= IKE phase 1 =================
    private fun phase1(deadline: Long) {
        // Message 1: SA proposal + NAT-T vendor IDs. Built by the
        // SAME builder the config test uses (buildMainModeMsg1), so
        // test and connect can never send different packets again —
        // that divergence (test packet correct, connect packet with
        // exchange-type byte 0) is exactly what made test-all say
        // "alive" while connect got no response (2026-12-21).
        val (msg1, saBody) = buildMainModeMsg1(ckyI)
        saBodyI = saBody
        val resp2 = exchangeMsg1(msg1, deadline)
        parseHeader(resp2)
        val payloads2 = parsePayloads(resp2)
        val sa2 = payloads2.firstOrNull { it.type == 1 }
            ?: throw IllegalStateException("سرور L2TP اتصال را قبول نکرد")
        parseChosenPhase1(sa2.body)
        log("در حال اتصال به سرور L2TP…")

        // DH
        val prime = dhPrime(dhGroup)
        val priv = BigInteger(256, random).mod(prime)
        val pub = BigInteger.valueOf(2).modPow(priv, prime)
        val pubBytes = pad(pub.toByteArray(), primeLen(dhGroup))
        val ni = ByteArray(32).also { random.nextBytes(it) }

        // Message 3: KE + Ni + NAT-D x2. Remote NAT-D uses the
        // port msg1 actually reached (500 normally, 4500 when the
        // 500 path was silent and we floated before msg3).
        val remotePortForNatD = serverPort
        val natDRemote = natDHash(serverAddr, remotePortForNatD)
        val natDLocal = natDHash(localAddr, localPort)
        val msg3 = ikeHeader(nextPayload = 4, exchange = 2, flags = 0,
            msgId = 0) +
            payload(10, pubBytes) +
            payload(20, ni) +
            payload(20, natDRemote) +
            payload(0, natDLocal)
        val resp4 = exchange(msg3, deadline, "اتصال L2TP") {
            // Only a KE-first main-mode reply counts; a retransmitted
            // msg2 (SA-first) must not be consumed as msg4.
            exchangeType(it) == 2 && firstType(it) == 4
        }
        val payloads4 = parsePayloads(resp4)
        val keR = payloads4.firstOrNull { it.type == 4 }?.body
            ?: throw IllegalStateException("سرور L2TP جواب درستی نداد")
        val nr = payloads4.firstOrNull { it.type == 10 }?.body
            ?: throw IllegalStateException("سرور L2TP جواب درستی نداد")
        val natDs = payloads4.filter { it.type == 20 }.map { it.body }

        // NAT detection: if server's NAT-D set doesn't contain the
        // hashes we expect, a NAT is in the path -> float to 4500.
        val expectLocal = natDHash(localAddr, localPort)
        val expectRemote = natDHash(serverAddr, remotePortForNatD)
        val natDetected = natDs.isNotEmpty() &&
            (natDs.none { it.contentEquals(expectLocal) } ||
                natDs.none { it.contentEquals(expectRemote) })
        if (natDetected) {
            floated = true
            serverPort = 4500
            socket!!.disconnect()
            socket!!.connect(serverAddr, 4500)
            log("در حال اتصال به سرور L2TP…")
        }

        val shared = BigInteger(1, keR).modPow(priv, prime)
        val gxy = pad(shared.toByteArray(), primeLen(dhGroup))

        skeyid = prf(psk.toByteArray(Charsets.UTF_8), ni + nr)
        skeyidD = prf(skeyid, gxy + ckyI + ckyR + byteArrayOf(0))
        skeyidA = prf(skeyid, skeyidD + gxy + ckyI + ckyR + byteArrayOf(1))
        val skeyidE = prf(skeyid, skeyidA + gxy + ckyI + ckyR +
            byteArrayOf(2))
        ikeKey = expandKey(skeyidE, keyLenBits / 8)
        iv = hash(pubBytes + keR).copyOf(blockSize())

        // Message 5: IDii + HASH_I (encrypted)
        val idBody = byteArrayOf(1, 0, 0, 0) + localAddr.address
        val hashI = prf(skeyid, pubBytes + keR + ckyI + ckyR + saBodyI +
            idBody)
        val plain5 = payload(8, idBody) +
            payload(0, hashI)
        val msg5 = ikeHeader(nextPayload = 5, exchange = 2, flags = 1,
            msgId = 0) + encryptIke(plain5)
        val resp6 = exchange(msg5, deadline, "اتصال L2TP") {
            exchangeType(it) == 2 && (it[19].toInt() and 1) != 0
        }
        val plain6 = decryptIke(resp6)
        val payloads6 = parsePayloadChain(plain6, firstType(resp6))
        val idR = payloads6.firstOrNull { it.type == 5 }?.body
            ?: throw IllegalStateException("کلید اشتراکی L2TP درست نیست")
        val hashR = payloads6.firstOrNull { it.type == 8 }?.body
            ?: throw IllegalStateException("کلید اشتراکی L2TP درست نیست")
        val expectedHashR = prf(skeyid, keR + pubBytes + ckyR + ckyI +
            saBodyI + idR)
        if (!hashR.contentEquals(expectedHashR)) {
            throw IllegalStateException("کلید اشتراکی L2TP درست نیست")
        }
        phase1Iv = iv.copyOf()
        log("در حال اتصال به سرور L2TP…")
    }

    private fun parseChosenPhase1(saBody: ByteArray) {
        // SA body: DOI(4) Situation(4) Proposal payload...
        var off = 8
        if (saBody.size < off + 4) return
        val propLen = u16At(saBody, off + 2)
        val propBody = saBody.copyOfRange(off + 4,
            minOf(off + propLen, saBody.size))
        // Proposal body: num, proto, spiSize, numTransforms, [SPI], transforms
        var tOff = 4 + (propBody.getOrNull(2)?.toInt()?.and(0xff) ?: 0)
        while (tOff + 4 <= propBody.size) {
            val tLen = u16At(propBody, tOff + 2)
            if (tLen < 8 || tOff + tLen > propBody.size) break
            val tBody = propBody.copyOfRange(tOff + 4, tOff + tLen)
            // Transform body: num, id, reserved(2), attrs
            var aOff = 4
            while (aOff + 4 <= tBody.size) {
                val typeRaw = u16At(tBody, aOff)
                val type = typeRaw and 0x7fff
                if (typeRaw and 0x8000 != 0) {
                    val value = u16At(tBody, aOff + 2)
                    when (type) {
                        1 -> encrAlg = value
                        2 -> hashAlg = value
                        4 -> dhGroup = value
                        14 -> keyLenBits = value
                    }
                    aOff += 4
                } else {
                    val len = u16At(tBody, aOff + 2)
                    aOff += 4 + len
                }
            }
            tOff += tLen
        }
        if (encrAlg == 5) keyLenBits = 192 // 3DES
        if (encrAlg == 7 && keyLenBits == 0) keyLenBits = 128
    }

    // ================= Quick mode =================
    private fun quickMode(deadline: Long) {
        espInSpi = random.nextInt()
        val msgId = random.nextInt()
        val ni = ByteArray(32).also { random.nextBytes(it) }
        val encapMode = if (floated) 4 else 2 // UDP-transport / transport
        val transforms = listOf(
            espTransform(1, 12, 256, encapMode), // AES-256
            espTransform(2, 3, 0, encapMode),    // 3DES
        )
        val proposalBody = byteArrayOf(1, 3, 4, transforms.size.toByte()) +
            u32(espInSpi) + chain(3, transforms)
        val saBody = u32(1) + u32(1) + payload(0, proposalBody)
        val idCi = byteArrayOf(1, 17, 0x06, 0xa5.toByte()) +
            localAddr.address // proto UDP, port 1701
        val idCr = byteArrayOf(1, 17, 0x06, 0xa5.toByte()) +
            serverAddr.address
        val rest = payload(10, saBody) +
            payload(5, ni) +
            payload(5, idCi) +
            payload(0, idCr)
        val hash1 = prf(skeyidA, u32(msgId) + rest)
        val plain1 = payload(1, hash1) + rest
        iv = hash(phase1Iv + u32(msgId)).copyOf(blockSize())
        val msg1 = ikeHeader(nextPayload = 8, exchange = 32, flags = 1,
            msgId = msgId) + encryptIke(plain1)
        val resp2 = exchange(msg1, deadline, "اتصال L2TP") {
            exchangeType(it) == 32 && msgIdOf(it) == msgId
        }
        val plain2 = decryptIke(resp2)
        val payloads = parsePayloadChain(plain2, firstType(resp2))
        val sa2 = payloads.firstOrNull { it.type == 1 }
            ?: throw IllegalStateException("سرور L2TP اتصال را قبول نکرد")
        val nr = payloads.firstOrNull { it.type == 10 }?.body
            ?: throw IllegalStateException("سرور L2TP جواب درستی نداد")
        parseChosenEsp(sa2.body)
        log("در حال اتصال به سرور L2TP…")

        // Verify HASH(2)
        val hash2 = payloads.firstOrNull { it.type == 8 }?.body
        val rest2 = plain2.copyOfRange(4 + (hash2?.size ?: 0), plain2.size)
        val expected2 = prf(skeyidA, u32(msgId) + ni + rest2)
        if (hash2 == null || !hash2.contentEquals(expected2)) {
            throw IllegalStateException("سرور L2TP جواب درستی نداد")
        }

        // Message 3: HASH(3)
        val hash3 = prf(skeyidA, byteArrayOf(0) + u32(msgId) + ni + nr)
        val plain3 = payload(0, hash3)
        val msg3 = ikeHeader(nextPayload = 8, exchange = 32, flags = 1,
            msgId = msgId) + encryptIke(plain3)
        sendIke(msg3)

        // ESP key material per direction (SPI of that SA).
        val keyLen = if (espTransform == 12) 32 else 24
        val authLen = 20
        val outMat = keymat(espOutSpi, ni, nr, keyLen + authLen)
        val inMat = keymat(espInSpi, ni, nr, keyLen + authLen)
        espOutKey = outMat.copyOf(keyLen)
        espOutAuthKey = outMat.copyOfRange(keyLen, keyLen + authLen)
        espInKey = inMat.copyOf(keyLen)
        espInAuthKey = inMat.copyOfRange(keyLen, keyLen + authLen)
        log("در حال اتصال به سرور L2TP…")
    }

    private fun espTransform(num: Int, transformId: Int, keyBits: Int,
                             encapMode: Int): ByteArray {
        var attrs = attr(1, 1) + attrVar(2, u32(3600)) +
            attr(4, encapMode) + attr(5, 2) // auth HMAC-SHA1
        if (keyBits > 0) attrs += attr(6, keyBits)
        return byteArrayOf(num.toByte(), transformId.toByte(), 0, 0) +
            attrs
    }

    private fun parseChosenEsp(saBody: ByteArray) {
        var off = 8
        if (saBody.size < off + 4) return
        val propLen = u16At(saBody, off + 2)
        val propBody = saBody.copyOfRange(off + 4,
            minOf(off + propLen, saBody.size))
        val spiSize = propBody.getOrNull(2)?.toInt()?.and(0xff) ?: 0
        if (spiSize == 4 && propBody.size >= 8) {
            espOutSpi = u32At(propBody, 4)
        }
        var tOff = 4 + spiSize
        while (tOff + 4 <= propBody.size) {
            val tLen = u16At(propBody, tOff + 2)
            if (tLen < 8 || tOff + tLen > propBody.size) break
            espTransform = propBody[tOff + 5].toInt() and 0xff
            tOff += tLen
        }
    }

    private fun keymat(spi: Int, ni: ByteArray, nr: ByteArray,
                       len: Int): ByteArray {
        var out = prf(skeyidD, byteArrayOf(3) + u32(spi) + ni + nr)
        while (out.size < len) {
            out += prf(skeyidD, out.copyOfRange(out.size - 20, out.size) +
                byteArrayOf(3) + u32(spi) + ni + nr)
        }
        return out.copyOf(len)
    }

    // ================= ESP =================
    private fun espEncrypt(udpPayload: ByteArray): ByteArray {
        // Transport mode: encrypt UDP header + payload.
        val udpHeader = u16(1701) + u16(1701) +
            u16(udpPayload.size + 8) + u16(0)
        val plain = udpHeader + udpPayload
        val block = if (espTransform == 12) 16 else 8
        val padLen = (block - (plain.size + 2) % block) % block
        val padded = plain + ByteArray(padLen) { (it + 1).toByte() } +
            byteArrayOf(padLen.toByte(), 17)
        val espIv = ByteArray(block).also { random.nextBytes(it) }
        val cipher = Cipher.getInstance(
            if (espTransform == 12) "AES/CBC/NoPadding"
            else "DESede/CBC/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE,
            SecretKeySpec(espOutKey,
                if (espTransform == 12) "AES" else "DESede"),
            IvParameterSpec(espIv))
        val encrypted = cipher.doFinal(padded)
        espSeq++
        val header = u32(espOutSpi) + u32(espSeq) + espIv
        val mac = Mac.getInstance("HmacSHA1")
        mac.init(SecretKeySpec(espOutAuthKey, "HmacSHA1"))
        val icv = mac.doFinal(header + encrypted).copyOf(12)
        return header + encrypted + icv
    }

    private fun espDecrypt(packet: ByteArray): ByteArray? {
        // Size first: header(8) + IV(block) + at least one
        // ciphertext block + ICV(12). The old check (28) let a
        // 28..35-byte AES packet reach copyOfRange(24, size-12)
        // with end < start and crash the run loop.
        if (!isEspPacketSizeValid(packet.size, espTransform))
            return null
        val spi = u32At(packet, 0)
        if (spi != espInSpi) return null
        // Anti-replay sliding window: reordering inside the
        // window is normal UDP behaviour, replays are not.
        // Peek now, mark only after ICV/decrypt succeed.
        val seq = u32At(packet, 4).toLong() and 0xffffffffL
        if (espReplay.isReplay(seq)) return null
        val block = if (espTransform == 12) 16 else 8
        val mac = Mac.getInstance("HmacSHA1")
        mac.init(SecretKeySpec(espInAuthKey, "HmacSHA1"))
        val expected = mac.doFinal(
            packet.copyOfRange(0, packet.size - 12)).copyOf(12)
        val actual = packet.copyOfRange(packet.size - 12, packet.size)
        if (!MessageDigest.isEqual(expected, actual)) {
            log("یک بسته‌ی خراب از سرور L2TP رسید و رد شد")
            return null
        }
        val espIv = packet.copyOfRange(8, 8 + block)
        val encrypted = packet.copyOfRange(8 + block, packet.size - 12)
        val cipher = Cipher.getInstance(
            if (espTransform == 12) "AES/CBC/NoPadding"
            else "DESede/CBC/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE,
            SecretKeySpec(espInKey,
                if (espTransform == 12) "AES" else "DESede"),
            IvParameterSpec(espIv))
        val plain = try { cipher.doFinal(encrypted) }
            catch (e: Exception) { return null }
        if (plain.size < 10) return null
        val padLen = plain[plain.size - 2].toInt() and 0xff
        val nextHeader = plain[plain.size - 1].toInt() and 0xff
        if (nextHeader != 17 || padLen + 2 > plain.size) return null
        val udp = plain.copyOfRange(0, plain.size - 2 - padLen)
        if (udp.size < 8) return null
        espReplay.mark(seq)
        lastValidReceiveMs = System.currentTimeMillis()
        return udp.copyOfRange(8, udp.size) // L2TP packet
    }

    // ================= L2TP =================
    private fun l2tpControl(deadline: Long) {
        // SCCRQ
        var resp = l2tpExchange(1, listOf(
            avp(2, byteArrayOf(1, 0)),              // protocol version
            avp(3, u32(3)),                          // framing caps
            avp(7, "Kaveh".toByteArray()),           // host name
            avp(8, "Kaveh".toByteArray()),           // vendor
            avp(9, u16(ourTunnelId)),                // assigned tunnel id
            avp(10, u16(8)),                         // receive window
        ), deadline, expectMsg = 2)
        peerTunnelId = avpU16(resp, 9)
            ?: throw IllegalStateException("سرور L2TP اتصال را قبول نکرد")
        log("در حال اتصال به سرور L2TP…")
        sendL2tpControl(3, emptyList()) // SCCCN
        // ICRQ
        resp = l2tpExchange(10, listOf(
            avp(14, u16(ourSessionId)),
            avp(15, u32(1)),
        ), deadline, expectMsg = 11)
        peerSessionId = avpU16(resp, 14)
            ?: throw IllegalStateException("سرور L2TP اتصال را قبول نکرد")
        sendL2tpControl(12, listOf(avp(24, u32(100_000_000)))) // ICCN
        log("در حال اتصال به سرور L2TP…")
    }

    private fun l2tpExchange(msgType: Int, avps: List<ByteArray>,
                             deadline: Long,
                             expectMsg: Int): List<Pair<Int, ByteArray>> {
        var attempts = 0
        while (System.currentTimeMillis() < deadline) {
            sendL2tpControl(msgType, avps)
            attempts++
            val waitUntil = System.currentTimeMillis() + 2_000
            while (System.currentTimeMillis() < waitUntil) {
                val pkt = receiveEsp(500) ?: continue
                val parsed = parseL2tp(pkt) ?: continue
                if (!parsed.control) continue
                l2tpNr = (parsed.ns + 1) and 0xffff
                val type = avpU16(parsed.avps, 0)
                if (type == expectMsg) {
                    sendL2tpAck()
                    return parsed.avps
                }
                if (type == 4) throw IllegalStateException("سرور L2TP اتصال را رد کرد")
            }
            if (attempts >= 5) break
        }
        throw IllegalStateException("سرور L2TP جواب نداد")
    }

    private data class L2tpPacket(
        val control: Boolean, val ns: Int,
        val avps: List<Pair<Int, ByteArray>>, val data: ByteArray,
    )

    private fun parseL2tp(pkt: ByteArray): L2tpPacket? {
        if (pkt.size < 6) return null
        val flags = u16At(pkt, 0)
        val control = flags and 0x8000 != 0
        val hasLength = flags and 0x4000 != 0
        val hasSeq = flags and 0x0800 != 0
        var off = 2
        if (hasLength) off += 2
        off += 4 // tunnel + session
        if (off > pkt.size) return null
        var ns = 0
        if (hasSeq) {
            if (pkt.size < off + 4) return null
            ns = u16At(pkt, off)
            off += 4
        }
        if (!control) {
            return L2tpPacket(false, ns, emptyList(),
                pkt.copyOfRange(off, pkt.size))
        }
        val avps = mutableListOf<Pair<Int, ByteArray>>()
        while (off + 6 <= pkt.size) {
            val len = u16At(pkt, off) and 0x03ff
            if (len < 6 || off + len > pkt.size) break
            val type = u16At(pkt, off + 4)
            avps += type to pkt.copyOfRange(off + 6, off + len)
            off += len
        }
        return L2tpPacket(true, ns, avps, ByteArray(0))
    }

    private fun sendL2tpControl(msgType: Int, avps: List<ByteArray>) {
        val body = avp(0, u16(msgType)) +
            avps.fold(ByteArray(0)) { a, b -> a + b }
        val total = 12 + body.size
        val pkt = u16(0xc802) + u16(total) + u16(peerTunnelId) +
            u16(peerSessionId) + u16(l2tpNs) + u16(l2tpNr) + body
        l2tpNs = (l2tpNs + 1) and 0xffff
        sendEsp(pkt)
    }

    private fun sendL2tpAck() {
        val pkt = u16(0xc802) + u16(12) + u16(peerTunnelId) +
            u16(peerSessionId) + u16(l2tpNs) + u16(l2tpNr)
        sendEsp(pkt)
    }

    private fun sendL2tpData(pppFrame: ByteArray) {
        val pkt = u16(0x0002) + u16(peerTunnelId) +
            u16(peerSessionId) + pppFrame
        sendEsp(pkt)
    }

    private fun avp(type: Int, value: ByteArray): ByteArray {
        val len = 6 + value.size
        val mandatory = if (type in listOf(0, 2, 9, 14)) 0x8000 else 0
        return u16(mandatory or len) + u16(0) + u16(type) + value
    }

    private fun avpValue(avps: List<Pair<Int, ByteArray>>,
                         type: Int): ByteArray? =
        avps.firstOrNull { it.first == type }?.second

    private fun avpU16(avps: List<Pair<Int, ByteArray>>,
                       type: Int): Int? =
        avpValue(avps, type)?.takeIf { it.size >= 2 }
            ?.let { u16At(it, 0) }

    // ================= packet pump =================
    private fun pumpOne(timeoutMs: Int = 20_000) {
        val pkt = receiveEsp(timeoutMs) ?: return
        val parsed = parseL2tp(pkt) ?: return
        if (parsed.control) {
            l2tpNr = (parsed.ns + 1) and 0xffff
            val type = avpU16(parsed.avps, 0)
            if (type == 4 || type == 14) { // StopCCN / CDN
                closeReason = "اتصال L2TP از طرف سرور قطع شد"
                close()
                onClosed(closeReason!!)
            } else if (parsed.avps.isNotEmpty()) {
                sendL2tpAck()
            }
        } else {
            ppp.onFrame(parsed.data)
        }
    }

    private fun sendEsp(l2tpPacket: ByteArray) {
        synchronized(sendLock) {
            sendRaw(espEncrypt(l2tpPacket))
        }
    }

    private fun sendRaw(data: ByteArray) {
        val sock = socket ?: return
        sock.send(DatagramPacket(data, data.size, serverAddr, serverPort))
    }

    private fun sendIke(msg: ByteArray) {
        // Patch total length into the ISAKMP header.
        val len = msg.size
        msg[24] = (len shr 24).toByte(); msg[25] = (len shr 16).toByte()
        msg[26] = (len shr 8).toByte(); msg[27] = len.toByte()
        if (floated) sendRaw(ByteArray(4) + msg) else sendRaw(msg)
    }

    private fun receiveEsp(timeoutMs: Int): ByteArray? {
        val sock = socket ?: return null
        val oldTimeout = sock.soTimeout
        sock.soTimeout = timeoutMs
        try {
            val buf = ByteArray(65535)
            val pkt = DatagramPacket(buf, buf.size)
            sock.receive(pkt)
            val data = buf.copyOf(pkt.length)
            if (data.size == 1 && data[0] == 0xff.toByte()) return null
            // IKE packet (non-ESP marker or phase1 retransmit): ignore
            // during data phase except informational deletes.
            if (data.size >= 4 && data.copyOf(4).all { it == 0.toByte() }) {
                return null
            }
            return espDecrypt(data)
        } catch (e: java.net.SocketTimeoutException) {
            return null
        } finally {
            try { sock.soTimeout = oldTimeout }
            catch (e: Exception) { }
        }
    }

    /**
     * Main-mode msg1 with the same path the config test probes:
     * UDP 500 first; if silent, float to UDP 4500 with the NAT-T
     * non-ESP marker and retry (some networks block 500 but pass
     * 4500; some servers answer IKE only there). Test and connect
     * must walk the identical path or "test alive / connect dead"
     * comes back.
     */
    private fun exchangeMsg1(msg1: ByteArray, deadline: Long): ByteArray {
        val accept: (ByteArray) -> Boolean = { exchangeType(it) == 2 }
        try {
            return exchange(msg1, deadline, "اتصال L2TP",
                maxAttempts = 3, attemptWaitMs = 2_000, accept = accept)
        } catch (e: IkeRefusedException) {
            throw e // definitive refusal; 4500 retry cannot help
        } catch (e: IllegalStateException) {
            log("سرور L2TP جواب نداد؛ یک راه دیگر را امتحان می‌کنم…")
        }
        floated = true
        serverPort = 4500
        socket!!.disconnect()
        socket!!.connect(serverAddr, 4500)
        localPort = socket!!.localPort
        return exchange(msg1, deadline, "اتصال L2TP",
            maxAttempts = 3, attemptWaitMs = 2_000, accept = accept)
    }

    /** Send IKE message, wait for a response [accept] approves,
     *  with retransmits. Non-matching packets (retransmitted
     *  earlier messages, duplicates) are ignored, not consumed.
     *  An unencrypted Notify payload is a definitive refusal and
     *  throws immediately with its type. */
    private fun exchange(msg: ByteArray, deadline: Long,
                         what: String,
                         maxAttempts: Int = 5,
                         attemptWaitMs: Long = 3_000,
                         accept: (ByteArray) -> Boolean): ByteArray {
        var attempts = 0
        while (System.currentTimeMillis() < deadline) {
            sendIke(msg)
            attempts++
            val waitUntil = System.currentTimeMillis() + attemptWaitMs
            while (System.currentTimeMillis() < waitUntil) {
                val resp = receiveIke(500) ?: continue
                // Only ERROR notifies (<16384, e.g. NO-PROPOSAL-
                // CHOSEN=14) are a definitive refusal. Status
                // notifies (>=16384: INITIAL-CONTACT=24578, DPD
                // R-U-THERE=36136, ...) are informational and
                // must not kill the exchange.
                errorNotifyTypeOf(resp)?.let { type ->
                    throw IkeRefusedException(type)
                }
                if (accept(resp)) return resp
                log("در حال اتصال به سرور L2TP…")
            }
            if (attempts >= maxAttempts) break
        }
        throw IllegalStateException(
            "سرور L2TP جواب نداد؛ ممکنه شبکه‌ت این پروتکل " +
                "رو بسته باشه")
    }

    private fun receiveIke(timeoutMs: Int): ByteArray? {
        val sock = socket ?: return null
        val oldTimeout = sock.soTimeout
        sock.soTimeout = timeoutMs
        try {
            val buf = ByteArray(65535)
            val pkt = DatagramPacket(buf, buf.size)
            sock.receive(pkt)
            var data = buf.copyOf(pkt.length)
            if (data.size == 1 && data[0] == 0xff.toByte()) return null
            if (data.size >= 4 &&
                data.copyOf(4).all { it == 0.toByte() }) {
                data = data.copyOfRange(4, data.size)
            }
            if (data.size < 28) return null
            // Must carry our initiator cookie.
            if (!data.copyOf(8).contentEquals(ckyI)) return null
            return data
        } catch (e: java.net.SocketTimeoutException) {
            return null
        } finally {
            try { sock.soTimeout = oldTimeout }
            catch (e: Exception) { }
        }
    }

    // ================= IKE helpers =================
    private data class IkePayload(val type: Int, val body: ByteArray)

    private fun ikeHeader(nextPayload: Int, exchange: Int, flags: Int,
                          msgId: Int): ByteArray =
        // ISAKMP header: cookies(16) nextPayload(1) version(1)
        // exchangeType(1) flags(1) msgId(4) length(4).
        // BUG FIXED 2026-12-21: this used to emit
        // (next, 0x10, flags, 0) — the exchange type was dropped,
        // flags landed in the exchange slot (0 for msg1/msg3, so
        // servers silently dropped them; 1=Base mode for msg5/quick
        // with the encryption flag missing). The config test built
        // its own correct packet, hence test-alive/connect-dead.
        ckyI + ckyR + byteArrayOf(nextPayload.toByte(), 0x10,
            exchange.toByte(), flags.toByte()) +
            u32(msgId) + u32(0) // length patched later

    private fun parseHeader(msg: ByteArray) {
        if (msg.size >= 16) ckyR = msg.copyOfRange(8, 16)
    }

    private fun firstType(msg: ByteArray): Int =
        msg[16].toInt() and 0xff

    private fun exchangeType(msg: ByteArray): Int =
        msg[18].toInt() and 0xff

    private fun msgIdOf(msg: ByteArray): Int = u32At(msg, 20)

    private fun parsePayloads(msg: ByteArray): List<IkePayload> =
        parsePayloadChain(msg.copyOfRange(28, msg.size), firstType(msg))

    private fun parsePayloadChain(data: ByteArray,
                                  first: Int): List<IkePayload> {
        val out = mutableListOf<IkePayload>()
        var type = first
        var off = 0
        while (type != 0 && off + 4 <= data.size) {
            val next = data[off].toInt() and 0xff
            val len = u16At(data, off + 2)
            if (len < 4 || off + len > data.size) break
            out += IkePayload(type, data.copyOfRange(off + 4, off + len))
            type = next
            off += len
        }
        return out
    }

    /** Build a generic payload; [nextType] is the type of the
     *  FOLLOWING payload in the chain (0 = last). */
    private fun payload(nextType: Int, body: ByteArray): ByteArray {
        val len = 4 + body.size
        return byteArrayOf(nextType.toByte(), 0) + u16(len) + body
    }

    /** Chain nested payloads (transforms) with correct next pointers. */
    private fun chain(type: Int, bodies: List<ByteArray>): ByteArray {
        var out = ByteArray(0)
        bodies.forEachIndexed { i, body ->
            out += payload(if (i == bodies.lastIndex) 0 else type, body)
        }
        return out
    }

    private fun encryptIke(plain: ByteArray): ByteArray {
        val block = blockSize()
        val padLen = (block - plain.size % block) % block
        val padded = plain + ByteArray(padLen)
        val cipher = ikeCipher(Cipher.ENCRYPT_MODE, iv)
        val encrypted = cipher.doFinal(padded)
        iv = encrypted.copyOfRange(encrypted.size - block, encrypted.size)
        return encrypted
    }

    private fun decryptIke(msg: ByteArray): ByteArray {
        val encrypted = msg.copyOfRange(28, msg.size)
        val block = blockSize()
        val cipher = ikeCipher(Cipher.DECRYPT_MODE, iv)
        val plain = cipher.doFinal(encrypted)
        iv = encrypted.copyOfRange(encrypted.size - block, encrypted.size)
        return plain
    }

    private fun ikeCipher(mode: Int, ivBytes: ByteArray): Cipher {
        val (alg, keyAlg) = if (encrAlg == 5)
            "DESede/CBC/NoPadding" to "DESede"
        else "AES/CBC/NoPadding" to "AES"
        val cipher = Cipher.getInstance(alg)
        cipher.init(mode, SecretKeySpec(ikeKey, keyAlg),
            IvParameterSpec(ivBytes.copyOf(blockSize())))
        return cipher
    }

    private fun blockSize() = if (encrAlg == 5) 8 else 16

    private fun expandKey(skeyidE: ByteArray, len: Int): ByteArray {
        if (len <= skeyidE.size) return skeyidE.copyOf(len)
        var out = prf(skeyidE, byteArrayOf(0))
        while (out.size < len) {
            out += prf(skeyidE, out.copyOfRange(out.size - 20, out.size))
        }
        return out.copyOf(len)
    }

    private fun prf(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA1")
        mac.init(SecretKeySpec(key, "HmacSHA1"))
        return mac.doFinal(data)
    }

    private fun hash(data: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-1").digest(data)

    private fun natDHash(addr: InetAddress, port: Int): ByteArray =
        hash(ckyI + ckyR + addr.address + u16(port))

    private fun dhPrime(group: Int): BigInteger = BigInteger(
        if (group == 14) DH14 else DH2, 16)

    private fun primeLen(group: Int) = if (group == 14) 256 else 128

    private fun pad(bytes: ByteArray, len: Int): ByteArray {
        val stripped = bytes.dropWhile { it == 0.toByte() }.toByteArray()
        return if (stripped.size >= len) stripped.copyOfRange(
            stripped.size - len, stripped.size)
        else ByteArray(len - stripped.size) + stripped
    }

    private fun attr(type: Int, value: Int): ByteArray =
        u16(0x8000 or type) + u16(value)

    private fun attrVar(type: Int, value: ByteArray): ByteArray =
        u16(type) + u16(value.size) + value

    private fun u16(v: Int) = byteArrayOf((v shr 8).toByte(), v.toByte())
    private fun u32(v: Int) = byteArrayOf(
        (v shr 24).toByte(), (v shr 16).toByte(), (v shr 8).toByte(),
        v.toByte())
    private fun u16At(b: ByteArray, off: Int) =
        ((b[off].toInt() and 0xff) shl 8) or (b[off + 1].toInt() and 0xff)
    private fun u32At(b: ByteArray, off: Int) =
        ((b[off].toInt() and 0xff) shl 24) or
            ((b[off + 1].toInt() and 0xff) shl 16) or
            ((b[off + 2].toInt() and 0xff) shl 8) or
            (b[off + 3].toInt() and 0xff)

    /** Server sent an IKE Notify refusal (type kept for code,
     *  plain Persian message for the user). */
    class IkeRefusedException(val notifyType: Int) :
        IllegalStateException("سرور L2TP اتصال را رد کرد")

    companion object {
        /**
         * The one and only IKEv1 main-mode message 1 builder.
         * Connect (phase1) and the config test (HandshakeTester)
         * both send exactly these bytes; only the initiator cookie
         * differs per attempt. Returns packet to SA body (the SA
         * body feeds HASH_I in msg5).
         */
        fun buildMainModeMsg1(ckyI: ByteArray):
                Pair<ByteArray, ByteArray> {
            fun u16(v: Int) =
                byteArrayOf((v shr 8).toByte(), v.toByte())
            fun u32(v: Int) = byteArrayOf(
                (v shr 24).toByte(), (v shr 16).toByte(),
                (v shr 8).toByte(), v.toByte())
            fun payload(next: Int, body: ByteArray) =
                byteArrayOf(next.toByte(), 0) +
                    u16(4 + body.size) + body
            fun attr(type: Int, value: Int) =
                u16(0x8000 or type) + u16(value)
            fun attrVar(type: Int, value: ByteArray) =
                u16(type) + u16(value.size) + value
            fun transform(num: Int, encr: Int, keyBits: Int,
                          group: Int): ByteArray {
                var attrs = attr(1, encr) + attr(2, 2) + attr(3, 1) +
                    attr(4, group) + attr(11, 1) +
                    attrVar(12, u32(86400))
                if (keyBits > 0) attrs += attr(14, keyBits)
                return byteArrayOf(num.toByte(), 1, 0, 0) + attrs
            }
            val transforms = listOf(
                transform(1, 7, 256, 14),  // AES-256 group14
                transform(2, 7, 128, 14),  // AES-128 group14
                transform(3, 7, 256, 2),   // AES-256 group2
                transform(4, 5, 0, 2),     // 3DES group2
            )
            var chain = ByteArray(0)
            transforms.forEachIndexed { i, t ->
                chain += payload(
                    if (i == transforms.lastIndex) 0 else 3, t)
            }
            val proposal = byteArrayOf(1, 1, 0,
                transforms.size.toByte()) + chain
            val saBody = u32(1) + u32(1) + payload(0, proposal)
            fun hex(h: String) = ByteArray(h.length / 2) {
                h.substring(it * 2, it * 2 + 2).toInt(16).toByte()
            }
            val body = payload(13, saBody) +
                payload(13, hex("4a131c81070358455c5728f20e95452f")) +
                payload(0, hex("cd60464335df21f87cfdb2fc68b6a448"))
            // next=SA(1), version 1.0, exchange=main mode(2), flags=0
            val header = ckyI + ByteArray(8) +
                byteArrayOf(1, 0x10, 2, 0) + u32(0) +
                u32(28 + body.size)
            return (header + body) to saBody
        }

        /**
         * Notify type if [msg] is an unencrypted IKE message whose
         * first payload is Notify (11), else null. Shared by
         * connect and test so a refusal is never read as "alive".
         */
        fun notifyTypeOf(msg: ByteArray): Int? {
            if (msg.size < 28 + 4 + 8) return null
            if ((msg[16].toInt() and 0xff) != 11) return null
            if ((msg[19].toInt() and 1) != 0) return null // encrypted
            // Notify body: DOI(4) protocol(1) spiSize(1) type(2)
            return ((msg[38].toInt() and 0xff) shl 8) or
                (msg[39].toInt() and 0xff)
        }

        /** RFC 2408: notify types < 16384 are errors (refusal),
         *  >= 16384 are status/informational. */
        fun isErrorNotify(type: Int): Boolean = type in 0 until 16384

        /** Notify type only when it is an error refusal. */
        fun errorNotifyTypeOf(msg: ByteArray): Int? =
            notifyTypeOf(msg)?.takeIf { isErrorNotify(it) }

        /**
         * Minimum well-formed ESP packet: SPI+seq(8) + IV +
         * ciphertext (whole blocks, at least enough for UDP
         * header 8 + pad-len + next-header) + ICV(12).
         * AES: 8+16+16+12=52. 3DES: 8+8+16+12=44.
         */
        internal fun isEspPacketSizeValid(size: Int,
                                          transform: Int): Boolean {
            val block = if (transform == 12) 16 else 8
            val minCipher = if (transform == 12) 16 else 16
            val min = 8 + block + minCipher + 12
            if (size < min) return false
            return (size - 8 - block - 12) % block == 0
        }

        /**
         * Resolve preferring IPv4. L2TP/IPsec identity and traffic
         * selectors here are IPv4 (ID type 1); an IPv6 answer from
         * getByName would silently produce malformed payloads.
         * Test probes use the same resolution as connect.
         */
        fun resolveIpv4First(host: String): InetAddress {
            val all = InetAddress.getAllByName(host)
            return all.firstOrNull {
                it is java.net.Inet4Address
            } ?: all.first()
        }

        private fun interfaceAddressFor(
            server: InetAddress): InetAddress? = try {
            java.net.NetworkInterface.getNetworkInterfaces()
                ?.toList().orEmpty()
                .filter { it.isUp && !it.isLoopback }
                .flatMap { it.inetAddresses.toList() }
                .firstOrNull {
                    it is java.net.Inet4Address &&
                        !it.isLoopbackAddress
                }
        } catch (e: Exception) { null }

        // RFC 3526 group 14 (2048-bit MODP), exact prime
        private const val DH14 =
            "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74" +
            "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437" +
            "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
            "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05" +
            "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB" +
            "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
            "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718" +
            "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF"
        // RFC 2409 group 2 (1024-bit MODP), exact prime
        private const val DH2 =
            "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74" +
            "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437" +
            "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
            "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF"
    }
}
