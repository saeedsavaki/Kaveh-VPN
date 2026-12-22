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
 * 2026-12-22: Saeid's A17 test (PrivateVPN sk-bra, ping 118ms)
 * failed with the generic "bad reply" error. Root cause found by
 * code audit + simulated QM2 packet: HASH(2) was verified over
 * the decrypted plaintext INCLUDING CBC zero padding, while the
 * server hashes the unpadded payloads (RFC 2409) — mismatch on
 * every connect whose QM2 plaintext was not block-aligned.
 * decryptIke now trims padding via the payload chain. QM1 also
 * now sends the NAT-OA payloads RFC 3947 requires with
 * UDP-encapsulated transport mode (they were missing).
 * 2026-12-22 (Saeid: «اسکی برو تو بخش مهندسی» Tunnelix): the
 * connection engineering was aligned with the public Tunnelix
 * client (Wolfix-code/Tunnelix, GPL-3.0-or-later) by
 * reimplementing its parameters/behaviour in our own code — no
 * Tunnelix code was copied: NAT-T always forced (fake local
 * NAT-D, float to UDP 4500 at msg5, ESP always UDP-encapsulated,
 * because an app cannot send raw ESP), legacy phase-1 transform
 * list incl. SHA-256/MD5 and MODP1536 with the chosen hash
 * actually honoured, four NAT-T vendor IDs (RFC + drafts) with
 * draft payload types, legacy quick-mode transforms incl.
 * AES-128 and HMAC-SHA256/MD5 ESP auth, per-exchange deadline
 * with doubling retransmit waits, IDii proto UDP/port 500, and
 * no MPPE over L2TP (IPsec already encrypts; asking for CCP
 * could stall IPCP on servers that never answer it).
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
    private var espKeyBits = 256
    private var espAuthAlg = 2 // HMAC-SHA1
    private var espIcvLen = 12
    private var natDraftOnly = false
    private var espSeq = 0
    private val espReplay = EspReplayWindow()
    // Quick-mode msg3, resent if the server retransmits QM2
    // (our QM3 was lost; without this the server never installs
    // the ESP SA and L2TP SCCRQ retries go nowhere).
    private var qmMsgId: Int? = null
    private var qmMsg3: ByteArray? = null
    private var lastQm3ResendMs = 0L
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
            // No MPPE over L2TP: IPsec already encrypts, and
            // servers that never answer CCP would stall IPCP.
            wantMppe = false,
            log = log,
            onAuthenticated = { },
            onIpConfig = onIpConfig,
            onIpPacket = { pkt -> bytesIn += pkt.size; onIpPacket(pkt) },
            onClosed = { reason ->
                val fa = pppReasonFa(reason)
                closeReason = fa; close(); onClosed(fa)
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
        diag("ppp-ipcp", emptyList(),
            "authenticated=true ipAssigned=true")
        lastValidReceiveMs = System.currentTimeMillis()
        sock.soTimeout = 20_000
    }

    /** PPP session close reasons (English, shared with SSTP)
     *  mapped to honest Persian stage messages for L2TP. */
    private fun pppReasonFa(reason: String): String = when {
        reason.contains("authentication failed", true) ->
            "لاگین L2TP رد شد؛ نام کاربری یا رمز درست نیست"
        reason.contains("authenticator", true) ->
            "احراز هویت L2TP کامل نشد؛ پاسخ سرور درست نبود"
        reason.contains("terminated", true) ->
            "سرور L2TP نشست PPP را قطع کرد"
        else -> "اتصال L2TP قطع شد ($reason)"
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
            // StopCCN (best effort, only once the ESP SA and the
            // peer tunnel exist; before that espEncrypt has no
            // keys and there is nothing to stop).
            if (peerTunnelId != 0 && espOutKey.isNotEmpty())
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
            ?: throw IllegalStateException(
                "سرور L2TP در مرحله‌ی شروع IKE (پیام ۲) " +
                    "جواب درستی نداد")
        parseChosenPhase1(sa2.body)
        val vids = payloads2.filter { it.type == 13 }.map { it.body }
        val vidRfc = vids.any {
            it.contentEquals(hexBytes(VID_RFC3947)) }
        val vidDraft = vids.any {
            it.contentEquals(hexBytes(VID_DRAFT03)) ||
                it.contentEquals(hexBytes(VID_DRAFT02N)) ||
                it.contentEquals(hexBytes(VID_DRAFT02)) }
        natDraftOnly = vidDraft && !vidRfc
        diag("ike-msg2", payloads2,
            "encr=$encrAlg keyBits=$keyLenBits hash=$hashAlg " +
                "group=$dhGroup port=$serverPort " +
                "natT=${if (vidRfc) "rfc" else if (vidDraft)
                    "draft" else "none"}")
        log("در حال اتصال به سرور L2TP…")

        // DH
        val prime = dhPrime(dhGroup)
        val priv = BigInteger(256, random).mod(prime)
        val pub = BigInteger.valueOf(2).modPow(priv, prime)
        val pubBytes = pad(pub.toByteArray(), primeLen(dhGroup))
        val ni = ByteArray(32).also { random.nextBytes(it) }

        // Message 3: KE + Ni + NAT-D x2. NAT-T is ALWAYS
        // forced: the local NAT-D is random, so the server
        // always sees a NAT and agrees to UDP encapsulation.
        // An Android app cannot send raw ESP (IP proto 50), so
        // "no NAT detected -> plain ESP" can never work here.
        // Remote NAT-D uses the port msg1 actually reached
        // (500 normally, 4500 when the 500 path was silent).
        val natDType = if (natDraftOnly) 130 else 20
        val natDRemote = natDHash(serverAddr, serverPort)
        val natDLocal = ByteArray(natDRemote.size)
            .also { random.nextBytes(it) }
        val msg3 = ikeHeader(nextPayload = 4, exchange = 2, flags = 0,
            msgId = 0) +
            payload(10, pubBytes) +
            payload(natDType, ni) +
            payload(natDType, natDRemote) +
            payload(0, natDLocal)
        val resp4 = exchange(msg3, deadline, "تبادل کلید IKE (پیام ۳)") {
            // Only a KE-first main-mode reply counts; a retransmitted
            // msg2 (SA-first) must not be consumed as msg4.
            exchangeType(it) == 2 && firstType(it) == 4
        }
        val payloads4 = parsePayloads(resp4)
        diag("ike-msg4", payloads4, "bytes=${resp4.size}")
        val keR = payloads4.firstOrNull { it.type == 4 }?.body
            ?: throw IllegalStateException(
                "سرور L2TP در مرحله‌ی تبادل کلید IKE " +
                    "(پیام ۴، بدون KE) جواب درستی نداد")
        val nr = payloads4.firstOrNull { it.type == 10 }?.body
            ?: throw IllegalStateException(
                "سرور L2TP در مرحله‌ی تبادل کلید IKE " +
                    "(پیام ۴، بدون nonce) جواب درستی نداد")
        diag("nat-d",
            payloads4.filter { it.type == natDType },
            "forcedNatT=true draftOnly=$natDraftOnly")
        // Float to UDP 4500 for msg5 onwards, always.
        if (!floated) {
            floated = true
            serverPort = 4500
            socket!!.disconnect()
            socket!!.connect(serverAddr, 4500)
            localPort = socket!!.localPort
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

        // Message 5: IDii + HASH_I (encrypted, on UDP 4500).
        // IDii proto UDP / port 500, like legacy L2TP clients.
        val idBody = byteArrayOf(1, 17, 0x01, 0xf4.toByte()) +
            localAddr.address
        val hashI = prf(skeyid, pubBytes + keR + ckyI + ckyR + saBodyI +
            idBody)
        val plain5 = payload(8, idBody) +
            payload(0, hashI)
        val msg5 = ikeHeader(nextPayload = 5, exchange = 2, flags = 1,
            msgId = 0) + encryptIke(plain5)
        val resp6 = exchange(msg5, deadline, "احراز IKE (پیام ۵)") {
            exchangeType(it) == 2 && (it[19].toInt() and 1) != 0
        }
        val plain6 = decryptIke(resp6)
        val payloads6 = parsePayloadChain(plain6, firstType(resp6))
        diag("ike-msg6", payloads6, "bytes=${resp6.size}")
        val idR = payloads6.firstOrNull { it.type == 5 }?.body
            ?: throw IllegalStateException(
                "کلید اشتراکی L2TP درست نیست " +
                    "(مرحله‌ی احراز IKE، پیام ۶)")
        val hashR = payloads6.firstOrNull { it.type == 8 }?.body
            ?: throw IllegalStateException(
                "کلید اشتراکی L2TP درست نیست " +
                    "(مرحله‌ی احراز IKE، پیام ۶)")
        val expectedHashR = prf(skeyid, keR + pubBytes + ckyR + ckyI +
            saBodyI + idR)
        if (!hashR.contentEquals(expectedHashR)) {
            throw IllegalStateException(
                "کلید اشتراکی L2TP درست نیست " +
                    "(امضای سرور در پیام ۶ IKE نخوند)")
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
        // UDP-encapsulated transport always (forced NAT-T);
        // draft NAT-T uses the pre-RFC encapsulation value.
        val encapMode = if (natDraftOnly) 61444 else 4
        // Legacy transform list, widest server compatibility
        // first: AES-128/256 x HMAC-SHA1/SHA256, 3DES, MD5.
        val transforms = listOf(
            espTransform(1, 12, 128, encapMode, authAlg = 2),
            espTransform(2, 12, 256, encapMode, authAlg = 2),
            espTransform(3, 12, 128, encapMode, authAlg = 5),
            espTransform(4, 12, 256, encapMode, authAlg = 5),
            espTransform(5, 3, 0, encapMode, authAlg = 2),
            espTransform(6, 12, 128, encapMode, authAlg = 1),
        )
        val proposalBody = byteArrayOf(1, 3, 4, transforms.size.toByte()) +
            u32(espInSpi) + chain(3, transforms)
        val saBody = u32(1) + u32(1) + payload(0, proposalBody)
        val idCi = byteArrayOf(1, 17, 0x06, 0xa5.toByte()) +
            localAddr.address // proto UDP, port 1701
        val idCr = byteArrayOf(1, 17, 0x06, 0xa5.toByte()) +
            serverAddr.address
        // RFC 3947 section 5.2: with UDP-encapsulated transport
        // mode the initiator MUST send both NAT-OA payloads
        // (original initiator address first, responder second)
        // in QM1. They were missing; strict responders can
        // refuse or mis-install the transport SA without them.
        val natOaI = byteArrayOf(1, 0, 0, 0) + localAddr.address
        val natOaR = byteArrayOf(1, 0, 0, 0) + serverAddr.address
        val rest = payload(10, saBody) +
            payload(5, ni) +
            quickModeIdPayloads(idCi, idCr, natOaI, natOaR,
                natOaType = if (natDraftOnly) 131 else 21)
        val hash1 = prf(skeyidA, u32(msgId) + rest)
        val plain1 = payload(1, hash1) + rest
        iv = hash(phase1Iv + u32(msgId)).copyOf(blockSize())
        val msg1 = ikeHeader(nextPayload = 8, exchange = 32, flags = 1,
            msgId = msgId) + encryptIke(plain1)
        val resp2 = exchange(msg1, deadline, "ساخت تونل IPsec (quick mode)") {
            exchangeType(it) == 32 && msgIdOf(it) == msgId
        }
        val plain2 = decryptIke(resp2)
        val payloads = parsePayloadChain(plain2, firstType(resp2))
        diag("qm-msg2", payloads,
            "bytes=${resp2.size} floated=$floated")
        val sa2 = payloads.firstOrNull { it.type == 1 }
            ?: throw IllegalStateException(
                "سرور L2TP در مرحله‌ی ساخت تونل IPsec " +
                    "(quick mode، بدون SA) جواب درستی نداد")
        val nr = payloads.firstOrNull { it.type == 10 }?.body
            ?: throw IllegalStateException(
                "سرور L2TP در مرحله‌ی ساخت تونل IPsec " +
                    "(quick mode، بدون nonce) جواب درستی نداد")
        parseChosenEsp(sa2.body)
        diag("qm-chosen", payloads,
            "espTransform=$espTransform espKeyBits=$espKeyBits " +
                "espAuth=$espAuthAlg encap=$encapMode")
        log("در حال اتصال به سرور L2TP…")

        // Verify HASH(2) over the UNPADDED payloads after the
        // hash payload (RFC 2409). decryptIke trims CBC padding;
        // hashing the padded plaintext was the 2026-12-22 bug.
        if (!quickModeHash2Valid(skeyidA, msgId, ni, plain2,
                firstType(resp2), hashAlg)) {
            throw IllegalStateException(
                "سرور L2TP در مرحله‌ی ساخت تونل IPsec " +
                    "(quick mode) جواب درستی نداد؛ " +
                    "امضای پاسخش نخوند")
        }

        // Message 3: HASH(3)
        val hash3 = prf(skeyidA, byteArrayOf(0) + u32(msgId) + ni + nr)
        val plain3 = payload(0, hash3)
        val msg3 = ikeHeader(nextPayload = 8, exchange = 32, flags = 1,
            msgId = msgId) + encryptIke(plain3)
        qmMsgId = msgId
        qmMsg3 = msg3
        sendIke(msg3)

        // ESP key material per direction (SPI of that SA).
        val keyLen = if (espTransform == 12) espKeyBits / 8 else 24
        val (authLen, icvLen) = espAuthParams(espAuthAlg)
        espIcvLen = icvLen
        val outMat = keymat(espOutSpi, ni, nr, keyLen + authLen)
        val inMat = keymat(espInSpi, ni, nr, keyLen + authLen)
        espOutKey = outMat.copyOf(keyLen)
        espOutAuthKey = outMat.copyOfRange(keyLen, keyLen + authLen)
        espInKey = inMat.copyOf(keyLen)
        espInAuthKey = inMat.copyOfRange(keyLen, keyLen + authLen)
        log("در حال اتصال به سرور L2TP…")
    }

    private fun espTransform(num: Int, transformId: Int, keyBits: Int,
                             encapMode: Int,
                             authAlg: Int = 2): ByteArray {
        var attrs = attr(1, 1) + attrVar(2, u32(3600)) +
            attr(4, encapMode) + attr(5, authAlg)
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
            // Transform attrs: 5 = auth alg, 6 = key length.
            // The chosen AES key size / auth MUST be honoured;
            // assuming AES-256/HMAC-SHA1 breaks every server
            // that picks another offered transform.
            var aOff = tOff + 8
            val tEnd = minOf(tOff + tLen, propBody.size)
            while (aOff + 4 <= tEnd) {
                val typeRaw = u16At(propBody, aOff)
                val type = typeRaw and 0x7fff
                if (typeRaw and 0x8000 != 0) {
                    val value = u16At(propBody, aOff + 2)
                    when (type) {
                        5 -> espAuthAlg = value
                        6 -> espKeyBits = value
                    }
                    aOff += 4
                } else {
                    aOff += 4 + u16At(propBody, aOff + 2)
                }
            }
            tOff += tLen
        }
        if (espTransform == 3) espKeyBits = 192
    }

    /** ESP auth key length + ICV length per auth algorithm
     *  (RFC 2407 ids: 1 HMAC-MD5, 2 HMAC-SHA1, 5 HMAC-SHA256). */
    private fun espAuthParams(authAlg: Int): Pair<Int, Int> =
        when (authAlg) {
            1 -> 16 to 12
            5 -> 32 to 16
            else -> 20 to 12
        }

    private fun espMacName(): String = when (espAuthAlg) {
        1 -> "HmacMD5"
        5 -> "HmacSHA256"
        else -> "HmacSHA1"
    }

    private fun keymat(spi: Int, ni: ByteArray, nr: ByteArray,
                       len: Int): ByteArray {
        var out = prf(skeyidD, byteArrayOf(3) + u32(spi) + ni + nr)
        val prfLen = out.size
        while (out.size < len) {
            out += prf(skeyidD,
                out.copyOfRange(out.size - prfLen, out.size) +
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
        val mac = Mac.getInstance(espMacName())
        mac.init(SecretKeySpec(espOutAuthKey, espMacName()))
        val icv = mac.doFinal(header + encrypted).copyOf(espIcvLen)
        return header + encrypted + icv
    }

    private fun espDecrypt(packet: ByteArray): ByteArray? {
        // Size first: header(8) + IV(block) + at least one
        // ciphertext block + ICV(12). The old check (28) let a
        // 28..35-byte AES packet reach copyOfRange(24, size-12)
        // with end < start and crash the run loop.
        if (!isEspPacketSizeValid(packet.size, espTransform,
                espIcvLen))
            return null
        val spi = u32At(packet, 0)
        if (spi != espInSpi) return null
        // Anti-replay sliding window: reordering inside the
        // window is normal UDP behaviour, replays are not.
        // Peek now, mark only after ICV/decrypt succeed.
        val seq = u32At(packet, 4).toLong() and 0xffffffffL
        if (espReplay.isReplay(seq)) return null
        val block = if (espTransform == 12) 16 else 8
        val mac = Mac.getInstance(espMacName())
        mac.init(SecretKeySpec(espInAuthKey, espMacName()))
        val expected = mac.doFinal(
            packet.copyOfRange(0, packet.size - espIcvLen))
            .copyOf(espIcvLen)
        val actual = packet.copyOfRange(
            packet.size - espIcvLen, packet.size)
        if (!MessageDigest.isEqual(expected, actual)) {
            log("یک بسته‌ی خراب از سرور L2TP رسید و رد شد")
            return null
        }
        val espIv = packet.copyOfRange(8, 8 + block)
        val encrypted = packet.copyOfRange(8 + block,
            packet.size - espIcvLen)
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
            ?: throw IllegalStateException(
                "سرور L2TP در مرحله‌ی تونل L2TP (SCCRP) " +
                    "جواب درستی نداد")
        diag("l2tp-sccrp", emptyList(),
            "avps=${resp.map { it.first }}")
        log("در حال اتصال به سرور L2TP…")
        sendL2tpControl(3, emptyList()) // SCCCN
        // ICRQ
        resp = l2tpExchange(10, listOf(
            avp(14, u16(ourSessionId)),
            avp(15, u32(1)),
        ), deadline, expectMsg = 11)
        peerSessionId = avpU16(resp, 14)
            ?: throw IllegalStateException(
                "سرور L2TP در مرحله‌ی نشست L2TP (ICRP) " +
                    "جواب درستی نداد")
        diag("l2tp-icrp", emptyList(),
            "avps=${resp.map { it.first }}")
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
                l2tpNr = l2tpNrAfter(l2tpNr, parsed.ns,
                    parsed.avps.isEmpty())
                val type = avpU16(parsed.avps, 0)
                if (type == expectMsg) {
                    sendL2tpAck()
                    return parsed.avps
                }
                // SCCRP retransmitted while we wait for ICRP:
                // our SCCCN was lost, send it again or the
                // server never opens the session.
                if (type == 2 && expectMsg == 11)
                    sendL2tpControl(3, emptyList())
                if (type == 4) throw IllegalStateException(
                    "سرور L2TP اتصال را رد کرد (StopCCN)")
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
            l2tpNr = l2tpNrAfter(l2tpNr, parsed.ns,
                parsed.avps.isEmpty())
            val type = avpU16(parsed.avps, 0)
            if (type == 2) {
                // SCCRP retransmit: SCCCN was lost.
                sendL2tpControl(3, emptyList())
            } else if (type == 11) {
                // ICRP retransmit: ICCN was lost.
                sendL2tpControl(12,
                    listOf(avp(24, u32(100_000_000))))
            } else if (type == 4 || type == 14) { // StopCCN / CDN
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
            // IKE packet (non-ESP marker or phase1 retransmit):
            // ignore during data phase, EXCEPT a retransmitted
            // quick-mode msg2, which means our QM3 never arrived
            // and the server has no ESP SA yet — resend QM3
            // (throttled) instead of retrying SCCRQ forever.
            if (data.size >= 4 && data.copyOf(4).all { it == 0.toByte() }) {
                val ike = data.copyOfRange(4, data.size)
                val qm3 = qmMsg3
                val qid = qmMsgId
                val now = System.currentTimeMillis()
                if (qm3 != null && qid != null &&
                    isQuickModeRetransmit(ike, qid, ckyI) &&
                    now - lastQm3ResendMs >= 1_000) {
                    lastQm3ResendMs = now
                    diag("qm-msg2-retransmit", emptyList(),
                        "resending qm-msg3")
                    try { sendIke(qm3.copyOf()) }
                    catch (e: Exception) { }
                }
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
        // UDP 500 gets at most half the remaining budget (cap
        // 7.5s) so the 4500 fallback still has time; a live
        // server answers msg1 in well under a second.
        val remaining = deadline - System.currentTimeMillis()
        val subDeadline = System.currentTimeMillis() +
            minOf(7_500L, maxOf(remaining / 2, 1_000L))
        try {
            return exchange(msg1, minOf(deadline, subDeadline),
                "شروع IKE (پیام ۱)", accept = accept)
        } catch (e: IkeRefusedException) {
            throw e // definitive refusal; 4500 retry cannot help
        } catch (e: IllegalStateException) {
            if (System.currentTimeMillis() >= deadline) throw e
            log("سرور L2TP جواب نداد؛ یک راه دیگر را امتحان می‌کنم…")
        }
        floated = true
        serverPort = 4500
        socket!!.disconnect()
        socket!!.connect(serverAddr, 4500)
        localPort = socket!!.localPort
        return exchange(msg1, deadline, "شروع IKE (پیام ۱)",
            accept = accept)
    }

    /** Send IKE message, wait for a response [accept] approves,
     *  with retransmits. Non-matching packets (retransmitted
     *  earlier messages, duplicates) are ignored, not consumed.
     *  An unencrypted Notify payload is a definitive refusal and
     *  throws immediately with its type. */
    private fun exchange(msg: ByteArray, deadline: Long,
                         what: String,
                         accept: (ByteArray) -> Boolean): ByteArray {
        // Per-exchange deadline (cap 15s inside the overall
        // connect deadline) with doubling retransmit waits
        // 2.5s -> 5s -> 6s: patient on lossy mobile links,
        // bounded so one stuck exchange cannot eat everything.
        val exchangeDeadline = minOf(deadline,
            System.currentTimeMillis() + 15_000)
        var waitMs = 2_500L
        while (System.currentTimeMillis() < exchangeDeadline) {
            sendIke(msg)
            val waitUntil = minOf(exchangeDeadline,
                System.currentTimeMillis() + waitMs)
            waitMs = minOf(waitMs * 2, 6_000)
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
                diag("ike-ignored", emptyList(),
                    "stage=$what exch=${exchangeType(resp)} " +
                        "first=${firstType(resp)} " +
                        "bytes=${resp.size}")
            }
        }
        throw IllegalStateException(
            "سرور L2TP در مرحله‌ی $what جواب نداد؛ " +
                "ممکنه شبکه‌ت این پروتکل رو بسته باشه")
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
        // Strip CBC zero padding: hashes (HASH(2)) are computed
        // over the payloads only. Returning the padded plaintext
        // made quick-mode verification fail on real servers
        // (2026-12-22). Malformed chain -> return as-is and let
        // the caller's stage checks report it.
        return trimIkePadding(plain, firstType(msg))
    }

    /** Safe diagnostic line: stage, payload types/lengths and
     *  negotiated algorithm ids only. Never keys, PSK, password,
     *  cookies, nonces or addresses. */
    private fun diag(stage: String, payloads: List<IkePayload>,
                     extra: String = "") {
        val shape = payloads.joinToString(",") {
            "${it.type}:${it.body.size}"
        }
        log("L2TP diag [$stage] payloads=[$shape] $extra".trim())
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
        val prfLen = out.size
        while (out.size < len) {
            out += prf(skeyidE,
                out.copyOfRange(out.size - prfLen, out.size))
        }
        return out.copyOf(len)
    }

    /** PRF/hash of the CHOSEN phase-1 hash algorithm
     *  (RFC 2409 ids: 1 MD5, 2 SHA1, 4 SHA256). Offering a
     *  hash and then always using SHA1 breaks any server
     *  that picks another offered transform. */
    private fun prfName(): String = when (hashAlg) {
        1 -> "HmacMD5"
        4 -> "HmacSHA256"
        else -> "HmacSHA1"
    }

    private fun prf(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance(prfName())
        mac.init(SecretKeySpec(key, prfName()))
        return mac.doFinal(data)
    }

    private fun hash(data: ByteArray): ByteArray =
        MessageDigest.getInstance(when (hashAlg) {
            1 -> "MD5"
            4 -> "SHA-256"
            else -> "SHA-1"
        }).digest(data)

    private fun natDHash(addr: InetAddress, port: Int): ByteArray =
        hash(ckyI + ckyR + addr.address + u16(port))

    private fun dhPrime(group: Int): BigInteger = BigInteger(
        when (group) {
            14 -> DH14
            5 -> DH5
            else -> DH2
        }, 16)

    private fun primeLen(group: Int) = when (group) {
        14 -> 256
        5 -> 192
        else -> 128
    }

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
        IllegalStateException(
            "سرور L2TP اتصال را رد کرد: " + when (notifyType) {
                14 -> "هیچ پیشنهاد رمزنگاری مشترکی قبول نشد " +
                    "(NO-PROPOSAL-CHOSEN)"
                24 -> "احراز هویت رد شد؛ کلید اشتراکی را چک کن " +
                    "(AUTHENTICATION-FAILED)"
                18 -> "اطلاعات هویتی قبول نشد " +
                    "(INVALID-ID-INFORMATION)"
                16 -> "پکت IKE خراب خوانده شد (PAYLOAD-MALFORMED)"
                else -> "notify=$notifyType"
            })

    companion object {
        // NAT-T vendor IDs (MD5 of the draft/RFC names, public
        // constants from RFC 3947 and its drafts).
        internal const val VID_RFC3947 =
            "4a131c81070358455c5728f20e95452f"
        internal const val VID_DRAFT03 =
            "7d9419a65310ca6f2c179d9215529d56"
        internal const val VID_DRAFT02N =
            "90cb80913ebb696e086381b5ec427b1f"
        internal const val VID_DRAFT02 =
            "cd60464335df21f87cfdb2fc68b6a448"

        internal fun hexBytes(h: String): ByteArray =
            ByteArray(h.length / 2) {
                h.substring(it * 2, it * 2 + 2).toInt(16).toByte()
            }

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
                          hashAlg: Int, group: Int): ByteArray {
                var attrs = attr(1, encr) + attr(2, hashAlg) +
                    attr(3, 1) + attr(4, group) + attr(11, 1) +
                    attrVar(12, u32(28800))
                if (keyBits > 0) attrs += attr(14, keyBits)
                return byteArrayOf(num.toByte(), 1, 0, 0) + attrs
            }
            // Legacy transform list (widest compatibility):
            // AES-256/SHA256/g14 first, down to 3DES/MD5/g2 for
            // old L2TP servers. Every offered hash is honoured
            // by prf()/hash() if the server picks it.
            val transforms = listOf(
                transform(1, 7, 256, 4, 14),
                transform(2, 7, 128, 2, 14),
                transform(3, 7, 256, 2, 2),
                transform(4, 7, 128, 2, 2),
                transform(5, 7, 128, 2, 5),
                transform(6, 5, 0, 2, 2),
                transform(7, 7, 128, 1, 2),
                transform(8, 5, 0, 1, 2),
            )
            var chain = ByteArray(0)
            transforms.forEachIndexed { i, t ->
                chain += payload(
                    if (i == transforms.lastIndex) 0 else 3, t)
            }
            val proposal = byteArrayOf(1, 1, 0,
                transforms.size.toByte()) + chain
            val saBody = u32(1) + u32(1) + payload(0, proposal)
            // NAT-T vendor IDs: RFC 3947 + draft-03/02, so
            // draft-only servers also agree to encapsulation.
            val vids = listOf(VID_RFC3947, VID_DRAFT03,
                VID_DRAFT02N, VID_DRAFT02)
            var body = payload(13, saBody)
            vids.forEachIndexed { i, v ->
                body += payload(
                    if (i == vids.lastIndex) 0 else 13,
                    hexBytes(v))
            }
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
                                          transform: Int,
                                          icvLen: Int = 12): Boolean {
            val block = if (transform == 12) 16 else 8
            val min = 8 + block + 16 + icvLen
            if (size < min) return false
            return (size - 8 - block - icvLen) % block == 0
        }

        /**
         * Bytes actually occupied by the payload chain starting
         * with [firstType] in [data], or null if the chain is
         * malformed. The remainder of a decrypted IKE message is
         * CBC zero padding and must not enter any hash.
         */
        internal fun payloadChainLength(data: ByteArray,
                                        firstType: Int): Int? {
            var type = firstType
            var off = 0
            while (type != 0) {
                if (off + 4 > data.size) return null
                val next = data[off].toInt() and 0xff
                val len = ((data[off + 2].toInt() and 0xff) shl 8) or
                    (data[off + 3].toInt() and 0xff)
                if (len < 4 || off + len > data.size) return null
                off += len
                type = next
            }
            return off
        }

        /** Decrypted IKE plaintext without CBC zero padding. */
        internal fun trimIkePadding(plain: ByteArray,
                                    firstType: Int): ByteArray {
            val len = payloadChainLength(plain, firstType)
                ?: return plain
            return plain.copyOf(len)
        }

        /**
         * RFC 2409 HASH(2) check: prf(SKEYID_a, msgId | Ni |
         * SA | Nr | [KE] | IDci | IDcr | [NAT-OA...]) where the
         * payloads after HASH(2) enter WITHOUT CBC padding.
         * [plain2] may be padded or trimmed; padding is removed
         * here so no caller can reintroduce the 2026-12-22 bug.
         */
        internal fun quickModeHash2Valid(
            skeyidA: ByteArray, msgId: Int, ni: ByteArray,
            plain2: ByteArray, firstType: Int,
            hashAlg: Int = 2): Boolean {
            val trimmed = trimIkePadding(plain2, firstType)
            if (firstType != 8 || trimmed.size < 4) return false
            val hashLen = ((trimmed[2].toInt() and 0xff) shl 8) or
                (trimmed[3].toInt() and 0xff)
            if (hashLen < 4 || hashLen > trimmed.size) return false
            val hash2 = trimmed.copyOfRange(4, hashLen)
            val rest = trimmed.copyOfRange(hashLen, trimmed.size)
            val macName = when (hashAlg) {
                1 -> "HmacMD5"
                4 -> "HmacSHA256"
                else -> "HmacSHA1"
            }
            val mac = Mac.getInstance(macName)
            mac.init(SecretKeySpec(skeyidA, macName))
            val msgIdBytes = byteArrayOf(
                (msgId shr 24).toByte(), (msgId shr 16).toByte(),
                (msgId shr 8).toByte(), msgId.toByte())
            val expected = mac.doFinal(msgIdBytes + ni + rest)
            return MessageDigest.isEqual(hash2, expected)
        }

        /**
         * QM1 identity payloads chained with correct next
         * pointers: IDci, IDcr, then NAT-OAi/NAT-OAr (type 21)
         * when NAT-T UDP encapsulation is proposed.
         */
        internal fun quickModeIdPayloads(
            idCi: ByteArray, idCr: ByteArray,
            natOaI: ByteArray?, natOaR: ByteArray?,
            natOaType: Int = 21): ByteArray {
            fun payload(next: Int, body: ByteArray): ByteArray {
                val len = 4 + body.size
                return byteArrayOf(next.toByte(), 0,
                    (len shr 8).toByte(), len.toByte()) + body
            }
            return if (natOaI != null && natOaR != null)
                payload(5, idCi) + payload(natOaType, idCr) +
                    payload(natOaType, natOaI) + payload(0, natOaR)
            else
                payload(5, idCi) + payload(0, idCr)
        }

        /**
         * L2TP Nr after a received control packet. A ZLB ack
         * (no AVPs) carries Ns = next message the peer WILL
         * send; acking ns+1 would claim a message never
         * received, so Nr only advances on real messages.
         */
        internal fun l2tpNrAfter(currentNr: Int, ns: Int,
                                 isZlb: Boolean): Int =
            if (isZlb) currentNr else (ns + 1) and 0xffff

        /** True if [ike] (marker already stripped) is our
         *  quick-mode exchange retransmitted by the server. */
        internal fun isQuickModeRetransmit(
            ike: ByteArray, qmMsgId: Int,
            ckyI: ByteArray): Boolean {
            if (ike.size < 28) return false
            if (!ike.copyOf(8).contentEquals(ckyI)) return false
            if ((ike[18].toInt() and 0xff) != 32) return false
            val id = ((ike[20].toInt() and 0xff) shl 24) or
                ((ike[21].toInt() and 0xff) shl 16) or
                ((ike[22].toInt() and 0xff) shl 8) or
                (ike[23].toInt() and 0xff)
            return id == qmMsgId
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
        // RFC 3526 group 5 (1536-bit MODP), exact prime
        // (verified: p and (p-1)/2 both prime).
        private const val DH5 =
            "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74" +
            "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437" +
            "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
            "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05" +
            "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB" +
            "9ED529077096966D670C354E4ABC9804F1746C08CA237327FFFFFFFFFFFFFFFF"
        // RFC 2409 group 2 (1024-bit MODP), exact prime
        private const val DH2 =
            "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74" +
            "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437" +
            "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
            "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF"
    }
}
