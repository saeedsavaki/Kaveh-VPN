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
internal class EspReplayWindow(
        private val windowSize: Int = 512) {
    // 512, not the RFC minimum 64: burst reordering on Wi-Fi
    // routinely exceeds 64 packets and valid ESP was dropped.
    private var highest = 0L
    private val words = LongArray((windowSize + 63) / 64)

    private fun bit(diff: Long): Boolean =
        words[(diff / 64).toInt()] and
            (1L shl (diff % 64).toInt()) != 0L

    private fun setBit(diff: Long) {
        val i = (diff / 64).toInt()
        words[i] = words[i] or (1L shl (diff % 64).toInt())
    }

    fun isReplay(seq: Long): Boolean {
        if (seq <= 0) return true // ESP sequence starts at 1
        if (highest == 0L || seq > highest) return false
        val diff = highest - seq
        if (diff >= windowSize) return true // too old
        return bit(diff)
    }

    fun mark(seq: Long) {
        if (seq <= 0) return
        if (highest == 0L || seq > highest) {
            val shift = if (highest == 0L) windowSize.toLong()
                else seq - highest
            if (shift >= windowSize) {
                words.fill(0)
            } else {
                val wordShift = (shift / 64).toInt()
                val bitShift = (shift % 64).toInt()
                for (i in words.lastIndex downTo 0) {
                    var v = 0L
                    val src = i - wordShift
                    if (src >= 0) {
                        v = words[src] shl bitShift
                        if (bitShift > 0 && src > 0)
                            v = v or (words[src - 1] ushr
                                (64 - bitShift))
                    }
                    words[i] = v
                }
            }
            highest = seq
            setBit(0)
        } else {
            val diff = highest - seq
            if (diff < windowSize) setBit(diff)
        }
    }
}

/** One parsed L2TP packet (header validated). */
internal data class L2tpPacket(
    val control: Boolean,
    val tunnelId: Int,
    val sessionId: Int,
    val ns: Int,
    val nr: Int,
    val avps: List<Pair<Int, ByteArray>>,
    val data: ByteArray,
)

class L2tpClient(
    private val host: String,
    private val username: String,
    private val password: String,
    private val psk: String,
    /** Returns VpnService.protect()'s result: false must
     *  fail closed (like AmneziaWgClient), never proceed
     *  with an unprotected outer socket that can loop
     *  into the TUN. The old (DatagramSocket) -> Unit
     *  type discarded the Boolean the service passed. */
    private val protect: (DatagramSocket) -> Boolean = { true },
    private val log: (String) -> Unit = {},
    private val onIpConfig: (PppIpConfig) -> Unit = {},
    private val onIpPacket: (ByteArray) -> Unit = {},
    private val onClosed: (String) -> Unit = {},
) {
    @Volatile var closed = false; private set
    fun dataStats(): String =
        (if (::ppp.isInitialized) ppp.dataStats()
            else "ppp not started") +
            " bytesIn=$bytesIn bytesOut=$bytesOut"
    @Volatile var bytesIn = 0L; private set
    @Volatile var bytesOut = 0L; private set
    lateinit var ppp: PppSession; private set

    private val random = SecureRandom()
    @Volatile private var socket: DatagramSocket? = null
    /** Exactly one close wins; onClosed fires exactly once. */
    private val closeOnce =
        java.util.concurrent.atomic.AtomicBoolean(false)
    private val notifiedOnce =
        java.util.concurrent.atomic.AtomicBoolean(false)

    private fun notifyClosedOnce(reason: String) {
        if (notifiedOnce.compareAndSet(false, true))
            onClosed(reason)
    }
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

    // ESP state. One EspSa per SA generation so rekey can
    // install a fresh SA and switch outbound traffic to it
    // while the old SA stays acceptable inbound for a grace
    // window (packets already in flight on the old SPI).
    private class EspSa(
        val spiIn: Int,
        val spiOut: Int,
        val outKey: ByteArray,
        val outAuthKey: ByteArray,
        val inKey: ByteArray,
        val inAuthKey: ByteArray,
        val transform: Int,
        val keyBits: Int,
        val authAlg: Int,
        val icvLen: Int,
        val createdMs: Long,
        val lifetimeSec: Int?,
    ) {
        var seqOut = 0
        val replay = EspReplayWindow()
        fun macName(): String = when (authAlg) {
            1 -> "HmacMD5"
            5 -> "HmacSHA256"
            else -> "HmacSHA1"
        }
        // Cached per SA (Cipher/Mac lookup + key schedule
        // per packet was hot-path waste). Thread safety:
        // Cipher/Mac are NOT thread-safe, but encrypt only
        // runs under sendLock (sendEsp) and decrypt only on
        // the single receive pump thread, and the two
        // directions use separate instances — verified at
        // every espEncrypt/espDecrypt call site.
        private val cipherName =
            if (transform == 12) "AES/CBC/NoPadding"
            else "DESede/CBC/NoPadding"
        private val keyName =
            if (transform == 12) "AES" else "DESede"
        val encCipher: Cipher = Cipher.getInstance(cipherName)
        val decCipher: Cipher = Cipher.getInstance(cipherName)
        val encMac: Mac = Mac.getInstance(macName())
        val decMac: Mac = Mac.getInstance(macName())
        val outKeySpec = SecretKeySpec(outKey, keyName)
        val inKeySpec = SecretKeySpec(inKey, keyName)
        val outAuthSpec = SecretKeySpec(outAuthKey, macName())
        val inAuthSpec = SecretKeySpec(inAuthKey, macName())
        /** Full-length MAC scratch (encrypt: sendLock;
         *  decrypt: pump thread — separate arrays). */
        val encMacScratch = ByteArray(encMac.macLength)
        val decMacScratch = ByteArray(decMac.macLength)
    }

    @Volatile private var espSa: EspSa? = null
    /** Previous SA, inbound-only grace after a rekey switch. */
    @Volatile private var oldEspSa: EspSa? = null
    @Volatile private var oldEspSaUntilMs = 0L
    /** Responder rekey: new SA acceptable inbound from QM2,
     *  outbound switches only when QM3 validates. */
    @Volatile private var pendingInboundSa: EspSa? = null
    private var natDraftOnly = false
    // Quick-mode msg3, resent if the server retransmits QM2
    // (our QM3 was lost; without this the server never installs
    // the ESP SA and L2TP SCCRQ retries go nowhere). Updated
    // on every initiator quick mode, initial and rekey alike.
    private var qmMsgId: Int? = null
    private var qmMsg3: ByteArray? = null
    private var lastQm3ResendMs = 0L
    /** IKE SA lifetime the responder chose (seconds), when
     *  it said. ESP rekey runs under this IKE SA; a short
     *  IKE lifetime is surfaced in diag instead of ignored. */
    private var ikeLifetimeSec: Int? = null
    @Volatile private var ikeEstablishedMs = 0L
    private var nextRekeyAttemptMs = 0L

    /** Initiator rekey in flight (non-blocking: data keeps
     *  flowing on the old SA while QM retransmits). */
    private class RekeyInitiator(
        val msgId: Int,
        val ni: ByteArray,
        val newInSpi: Int,
        val offered: List<OfferedEsp>,
        val qm1: ByteArray,
        val deadlineMs: Long,
    ) {
        var attempts = 0
        var nextSendMs = 0L
        var waitMs = 2_500L
    }
    private var rekeyInitiator: RekeyInitiator? = null

    /** Responder rekey in flight: QM2 sent, waiting QM3.
     *  QM1 retransmits get the identical QM2 resent. */
    private class RekeyResponder(
        val msgId: Int,
        val ni: ByteArray,
        val nr: ByteArray,
        val qm2: ByteArray,
        val newSa: EspSa,
        val expiresMs: Long,
    )
    private var rekeyResponder: RekeyResponder? = null
    @Volatile private var lastValidReceiveMs = 0L
    @Volatile private var closeReason: String? = null
    private val sendLock = Any()

    // L2TP state. peer ids / Nr are written on the
    // connect/pump thread and read on TUN/close threads.
    private var ourTunnelId = 1 + random.nextInt(60000)
    @Volatile private var peerTunnelId = 0
    private var ourSessionId = 1 + random.nextInt(60000)
    @Volatile private var peerSessionId = 0
    /** Guarded by sendLock (allocation + send atomic). */
    private var l2tpNs = 0
    @Volatile private var l2tpNr = 0
    /** Ns of an unacked HELLO: retransmitted verbatim
     *  until the peer's Nr acks it. Allocating a fresh Ns
     *  per keepalive left a gap when one HELLO was lost,
     *  and the peer then held every later control message
     *  as out-of-order. Pump/runLoop thread only. */
    private var helloNs: Int? = null
    private var icvLogDone = false
    private var oversizedLogDone = false
    /** Reused receive buffer/packet (single receive
     *  thread at a time: connect exchanges, then runLoop;
     *  senders never receive). Was ByteArray(65535) plus a
     *  DatagramPacket allocated per packet. */
    private val recvBuf = ByteArray(65535)
    private val recvPacket =
        DatagramPacket(recvBuf, recvBuf.size)
    /** Ns of our SCCCN / ICCN, reused verbatim on every
     *  retransmit (a fresh Ns looks like a new control
     *  message and can duplicate tunnel/session state). */
    private var scccnNs: Int? = null
    private var iccnNs: Int? = null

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
        // Cancel before the socket exists must stop the
        // connect, not be forgotten once the socket is made.
        if (closed) throw IllegalStateException(
            "اتصال L2TP قبل از شروع بسته شده")
        serverAddr = resolveIpv4Only(host)
        if (closed) throw IllegalStateException(
            "اتصال L2TP قبل از شروع بسته شده")
        val sock = DatagramSocket()
        socket = sock
        if (closed) {
            try { sock.close() } catch (e: Exception) { }
            throw IllegalStateException(
                "اتصال L2TP قبل از شروع بسته شده")
        }
        if (!protect(sock)) {
            try { sock.close() } catch (e: Exception) { }
            throw IllegalStateException(
                "سوکت L2TP از تونل جدا نشد؛ اتصال لغو شد")
        }
        sock.connect(serverAddr, 500)
        if (closed) throw IllegalStateException(
            "اتصال L2TP قبل از شروع بسته شده")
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
            // MPPE ON (2026-12-24 A17: connected, IPCP up,
            // zero traffic on SoftEther-family servers with
            // MPPE refused silently — control plane crossed
            // the same ESP/L2TP path, only plaintext IP got
            // no answer). CCP Reject falls back to plaintext;
            // unanswered CCP starts IPCP after 3s instead of
            // stalling to the connect deadline.
            wantMppe = true,
            ccpStartIpcpAfterMs = 3_000,
            log = log,
            onAuthenticated = { },
            onIpConfig = onIpConfig,
            onIpPacket = { pkt -> bytesIn += pkt.size; onIpPacket(pkt) },
            onClosed = { reason ->
                if (!closed) {
                    val fa = pppReasonFa(reason)
                    closeReason = fa; close()
                    notifyClosedOnce(fa)
                }
            },
        )
        ppp.start()
        sock.soTimeout = 1_000
        while (ppp.ipConfig == null && !closed) {
            if (System.currentTimeMillis() > deadline)
                throw IllegalStateException(when {
                    ppp.isAuthenticated ->
                        "احراز هویت L2TP شد ولی سرور آی‌پی " +
                            "نداد؛ IPCP جواب نداد"
                    ppp.isLcpDone ->
                        "ورود به سرور L2TP کامل نشد؛ سرور " +
                            "در مرحله احراز هویت جواب نداد"
                    else ->
                        "ورود به سرور L2TP کامل نشد؛ سرور " +
                            "در مرحله شروع PPP (LCP) جواب نداد"
                })
            pumpOne(((deadline - System.currentTimeMillis())
                .coerceIn(200, 3_000)).toInt())
            ppp.tick()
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
        // Already Persian (PppSession reasons): pass through
        // instead of wrapping in a second generic prefix.
        reason.any { it in '\u0600'..'\u06FF' } -> reason
        reason.contains("authentication failed", true) ->
            "لاگین L2TP رد شد؛ نام کاربری یا رمز درست نیست"
        reason.contains("not supported", true) ->
            "سرور L2TP روش احراز هویتی می‌خواد که کاوه " +
                "پشتیبانی نمی‌کنه"
        reason.contains("authenticator", true) ->
            "احراز هویت L2TP کامل نشد؛ پاسخ سرور درست نبود"
        reason.contains("IPCP IP option rejected", true) ->
            "سرور L2TP آی‌پی درخواستی را رد کرد؛ " +
                "دوباره تلاش کن"
        reason.contains("IPCP", true) ->
            "سرور L2TP آی‌پی نداد؛ IPCP کامل نشد"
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
                // The wait shrinks when a rekey is due or a
                // quick-mode retransmit is pending, so rekey
                // timing is not quantized to 10s.
                pumpOne(rekeyPumpTimeoutMs())
                if (closed) break
                // Retransmit a still-unacked CCP request
                // (settled stages no-op inside tick).
                if (::ppp.isInitialized) ppp.tick()
                // ESP rekey before the SA lifetime expires
                // (Tunnelix behaviour): fresh quick mode, new
                // keys, switch without disconnecting, Delete
                // for the old SA. Non-blocking state machine;
                // data keeps flowing on the old SA meanwhile.
                tickRekey()
                val now = System.currentTimeMillis()
                // Dead peer: no valid ESP packet for 180s means
                // the server/NAT mapping is gone; surface it
                // instead of showing CONNECTED forever.
                // IKE key expiry: close BEFORE the SA dies
                // so the service reconnects with a fresh
                // IKE SA instead of blackholing.
                val ikeDelay = ikeExpiryDelayMs(now)
                if (ikeDelay != null && ikeDelay <= 0) {
                    val reason = "پایان عمر کلید IKE؛ " +
                        "اتصال L2TP برای کلید تازه بسته شد"
                    log(reason)
                    close()
                    notifyClosedOnce(reason)
                    break
                }
                if (now - lastValidReceiveMs >= 180_000) {
                    log("سرور L2TP جواب نمی‌ده؛ اتصال قطع شد")
                    close()
                    notifyClosedOnce(
                        "سرور L2TP جواب نمی‌ده؛ اتصال قطع شد")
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
                    // Dead-peer detection as far as the
                    // protocols allow without negotiated IKE
                    // DPD: L2TP HELLO (RFC 2661, peer must
                    // ZLB-ack) + PPP LCP Echo-Request (peer
                    // must Echo-Reply). Either reply is a
                    // valid ESP packet and refreshes
                    // lastValidReceiveMs; silence past the
                    // 180s threshold above declares the peer
                    // dead instead of showing CONNECTED on a
                    // black hole. (IKE DPD proper needs the
                    // DPD vendor ID negotiated in phase 1,
                    // which this client does not offer; the
                    // L2TP/PPP probes cover the same failure.)
                    try {
                        if (peerTunnelId != 0 &&
                            espSa != null)
                            // HELLO is a tunnel message:
                            // session ID must be 0. Same Ns
                            // until acked (see helloNs).
                            helloNs = sendL2tpControl(
                                HELLO_MSG_TYPE, emptyList(),
                                fixedNs = helloNs,
                                sessionId = 0)
                    } catch (e: Exception) { }
                    try {
                        if (::ppp.isInitialized)
                            ppp.sendEchoRequest()
                    } catch (e: Exception) { }
                    lastKeepalive = now
                }
            }
        } catch (e: Exception) {
            if (!closed) {
                log("اتصال L2TP قطع شد")
                close()
                notifyClosedOnce(
                    e.message ?: "اتصال L2TP قطع شد")
            }
        }
    }

    fun sendIpPacket(packet: ByteArray) {
        if (closed || !::ppp.isInitialized) return
        bytesOut += packet.size
        ppp.sendIpPacket(packet)
    }

    fun close() {
        if (!closeOnce.compareAndSet(false, true)) return
        closed = true
        try { if (::ppp.isInitialized) ppp.close() }
        catch (e: Exception) { }
        try {
            // StopCCN (best effort, only once the ESP SA and the
            // peer tunnel exist; before that espEncrypt has no
            // keys and there is nothing to stop). Tunnel
            // message: session ID 0, not the session's.
            if (peerTunnelId != 0 && espSa != null)
                // StopCCN must carry Result Code (AVP 1:
                // result 1 = general clear, error 0) AND
                // Assigned Tunnel ID (RFC 2661); without the
                // result code strict servers ignore the
                // StopCCN and keep the tunnel half-open.
                sendL2tpControl(4,
                    listOf(
                        avp(1, u16(1) + u16(0)),
                        avp(9, u16(ourTunnelId))),
                    sessionId = 0)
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
                    "draft" else "none"} " +
                "ikeLifetimeSec=$ikeLifetimeSec")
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
            isExpectedIkeReply(it, 2, 4, encrypted = false)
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

        // Reject degenerate DH public values (0/1/p-1): the
        // shared secret would be predictable.
        val keRInt = BigInteger(1, keR)
        if (keRInt <= BigInteger.ONE ||
            keRInt >= prime - BigInteger.ONE)
            throw IllegalStateException(
                "سرور L2TP در مرحله‌ی تبادل کلید IKE " +
                    "(پیام ۴) مقدار نامعتبر فرستاد")
        val shared = keRInt.modPow(priv, prime)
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
            isExpectedIkeReply(it, 2, 5, encrypted = true)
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
        val chosen = parseChosenPhase1Transform(saBody)
        encrAlg = chosen.encrAlg
        keyLenBits = chosen.keyLenBits
        hashAlg = chosen.hashAlg
        dhGroup = chosen.dhGroup
        ikeLifetimeSec = chosen.lifetimeSec
        ikeEstablishedMs = System.currentTimeMillis()
    }

    /** Ms until we proactively close for IKE key expiry:
     *  margin min(60s, 10%), floor lifetime 120s so a
     *  bogus tiny lifetime cannot loop reconnects.
     *  Null = no lifetime said. Pure, tested. Minimum
     *  fix only: full IKE SA rekey stays out (Saeid). */
    internal fun ikeExpiryDelayMs(nowMs: Long): Long? =
        ikeExpiryDelayMs(ikeLifetimeSec, ikeEstablishedMs,
            nowMs)

    // ================= Quick mode =================
    /** Legacy ESP transform list, widest server
     *  compatibility first. The offered tuples are kept so
     *  the responder's choice can be validated exactly. */
    private fun offeredEsp(): List<OfferedEsp> = listOf(
        OfferedEsp(1, 12, 128, 2),
        OfferedEsp(2, 12, 256, 2),
        OfferedEsp(3, 12, 128, 5),
        OfferedEsp(4, 12, 256, 5),
        OfferedEsp(5, 3, 192, 2),
        OfferedEsp(6, 12, 128, 1),
    )

    private fun newSpi(): Int {
        // SPI 0 is reserved; also avoid colliding with the
        // SPIs already in use (current/old/pending), or the
        // inbound demux by SPI becomes ambiguous.
        while (true) {
            val spi = random.nextInt()
            if (spi != 0 && spi != espSa?.spiIn &&
                spi != espSa?.spiOut &&
                spi != oldEspSa?.spiIn &&
                spi != pendingInboundSa?.spiIn)
                return spi
        }
    }

    /** QM1 as initiator. Returns the wire bytes; the IV
     *  chain is derived from phase1Iv + msgId (RFC 2409),
     *  independent of any other exchange, so a rekey QM
     *  can run while ESP data flows on the old SA. */
    private fun buildQm1(msgId: Int, ni: ByteArray,
                         newInSpi: Int,
                         offered: List<OfferedEsp>): ByteArray {
        val encapMode = if (natDraftOnly) 61444 else 4
        val transforms = offered.map {
            espTransform(it.num, it.transformId,
                if (it.transformId == 12) it.keyBits else 0,
                encapMode, authAlg = it.authAlg)
        }
        val proposalBody = byteArrayOf(1, 3, 4,
            transforms.size.toByte()) +
            u32(newInSpi) + chain(3, transforms)
        val saBody = u32(1) + u32(1) + payload(0, proposalBody)
        val idCi = byteArrayOf(1, 17, 0x06, 0xa5.toByte()) +
            localAddr.address // proto UDP, port 1701
        val idCr = byteArrayOf(1, 17, 0x06, 0xa5.toByte()) +
            serverAddr.address
        // RFC 3947 section 5.2: with UDP-encapsulated
        // transport mode the initiator MUST send both
        // NAT-OA payloads in QM1.
        val natOaI = byteArrayOf(1, 0, 0, 0) + localAddr.address
        val natOaR = byteArrayOf(1, 0, 0, 0) + serverAddr.address
        val rest = payload(10, saBody) +
            payload(5, ni) +
            quickModeIdPayloads(idCi, idCr, natOaI, natOaR,
                natOaType = if (natDraftOnly) 131 else 21)
        val hash1 = prf(skeyidA, u32(msgId) + rest)
        val plain1 = payload(1, hash1) + rest
        val qmIv = hash(phase1Iv + u32(msgId))
            .copyOf(blockSize())
        return ikeHeader(nextPayload = 8, exchange = 32,
            flags = 1, msgId = msgId) +
            encryptIkeWith(plain1, qmIv).first
    }

    /** Derive the ESP SA pair from a validated QM choice.
     *  Key material per direction is keyed by that SA's
     *  SPI (RFC 2409 KEYMAT), Ni/Nr in initiator/responder
     *  order regardless of which side we are. */
    private fun deriveEspSa(chosen: ChosenEsp, spiIn: Int,
                            ni: ByteArray,
                            nr: ByteArray): EspSa {
        val keyLen = if (chosen.transformId == 12)
            chosen.keyBits / 8 else 24
        val (authLen, icvLen) = espAuthParams(chosen.authAlg)
        val outMat = keymat(chosen.spi, ni, nr,
            keyLen + authLen)
        val inMat = keymat(spiIn, ni, nr, keyLen + authLen)
        return EspSa(
            spiIn = spiIn, spiOut = chosen.spi,
            outKey = outMat.copyOf(keyLen),
            outAuthKey = outMat.copyOfRange(
                keyLen, keyLen + authLen),
            inKey = inMat.copyOf(keyLen),
            inAuthKey = inMat.copyOfRange(
                keyLen, keyLen + authLen),
            transform = chosen.transformId,
            keyBits = chosen.keyBits,
            authAlg = chosen.authAlg, icvLen = icvLen,
            createdMs = System.currentTimeMillis(),
            lifetimeSec = chosen.lifetimeSec)
    }

    /**
     * Validate QM2 (initiator role) and build QM3 + the new
     * SA. Throws a Persian stage error on any violation;
     * the caller decides whether that is fatal (initial
     * connect) or a failed rekey attempt (old SA keeps
     * running).
     */
    private fun processQm2(resp2: ByteArray, msgId: Int,
                           ni: ByteArray, newInSpi: Int,
                           offered: List<OfferedEsp>,
                           qm1: ByteArray):
            Pair<EspSa, ByteArray> {
        // QM2 IV = last ciphertext block of QM1 (CBC chain
        // within the exchange, RFC 2409), independent of
        // the shared phase-1 iv field so data-phase IKE
        // exchanges cannot desync each other.
        val iv2 = qm1.copyOfRange(
            qm1.size - blockSize(), qm1.size)
        val (plain2, iv3) = decryptIkeWith(resp2, iv2)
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
        // We offer no PFS group in quick mode; a KE payload
        // means the responder derived ESP keys with a DH
        // secret we never computed.
        if (payloads.any { it.type == 4 })
            throw IllegalStateException(
                "سرور L2TP در quick mode کلید PFS فرستاد " +
                    "که کاوه پیشنهاد نداده بود؛ اتصال قطع شد")
        val chosen = parseChosenEsp(sa2.body, offered)
        diag("qm-chosen", payloads,
            "espTransform=${chosen.transformId} " +
                "espKeyBits=${chosen.keyBits} " +
                "espAuth=${chosen.authAlg} " +
                "encap=${chosen.encapMode} " +
                "lifetimeSec=${chosen.lifetimeSec}")
        // HASH(2) over the UNPADDED payloads (RFC 2409).
        if (!quickModeHash2Valid(skeyidA, msgId, ni, plain2,
                firstType(resp2), hashAlg))
            throw IllegalStateException(
                "سرور L2TP در مرحله‌ی ساخت تونل IPsec " +
                    "(quick mode) جواب درستی نداد؛ " +
                    "امضای پاسخش نخوند")
        val hash3 = prf(skeyidA,
            byteArrayOf(0) + u32(msgId) + ni + nr)
        val msg3 = ikeHeader(nextPayload = 8, exchange = 32,
            flags = 1, msgId = msgId) +
            encryptIkeWith(payload(0, hash3), iv3).first
        return deriveEspSa(chosen, newInSpi, ni, nr) to msg3
    }

    private fun quickMode(deadline: Long) {
        val newInSpi = newSpi()
        var msgId = random.nextInt()
        if (msgId == 0) msgId = 1
        val ni = ByteArray(32).also { random.nextBytes(it) }
        val offered = offeredEsp()
        val msg1 = buildQm1(msgId, ni, newInSpi, offered)
        val resp2 = exchange(msg1, deadline,
            "ساخت تونل IPsec (quick mode)") {
            isExpectedIkeReply(it, 32, 8, encrypted = true) &&
                msgIdOf(it) == msgId
        }
        val (sa, msg3) = processQm2(resp2, msgId, ni,
            newInSpi, offered, msg1)
        qmMsgId = msgId
        qmMsg3 = msg3
        sendIke(msg3)
        espSa = sa
        log("در حال اتصال به سرور L2TP…")
    }

    // ================= ESP rekey =================
    /** Install [newSa] as current, keep the old SA
     *  inbound-only for a grace window, and Delete the old
     *  SA. Outbound switches atomically under sendLock so
     *  the TUN pump thread never encrypts half on each. */
    private fun installNewSa(newSa: EspSa, why: String) {
        val old: EspSa?
        synchronized(sendLock) {
            old = espSa
            espSa = newSa
            if (old != null && old !== newSa) {
                oldEspSa = old
                oldEspSaUntilMs =
                    System.currentTimeMillis() + 60_000
            }
            if (pendingInboundSa === newSa)
                pendingInboundSa = null
        }
        nextRekeyAttemptMs = 0L
        diag("esp-rekey", emptyList(),
            "switched=$why lifetimeSec=${newSa.lifetimeSec}")
        log("کلید تونل L2TP تازه شد (rekey)؛ اتصال قطع نشد")
        if (old != null && old !== newSa) {
            try { sendDeleteSa(old.spiIn) }
            catch (e: Exception) { }
        }
    }

    /** How long pumpOne may block: 10s normally, less when
     *  a rekey retransmit/due time is nearer. */
    private fun rekeyPumpTimeoutMs(): Int {
        val now = System.currentTimeMillis()
        var wait = 10_000L
        rekeyInitiator?.let {
            wait = minOf(wait,
                (it.nextSendMs - now).coerceAtLeast(200))
        }
        espSa?.let { sa ->
            val due = rekeyDueMs(sa.createdMs,
                sa.lifetimeSec ?: DEFAULT_ESP_LIFETIME_SEC)
            if (due > now) wait = minOf(wait,
                (due - now).coerceAtLeast(200))
        }
        return wait.coerceIn(200, 10_000).toInt()
    }

    /**
     * Rekey state machine, ticked from runLoop. Starts a
     * fresh quick mode before the ESP SA lifetime expires
     * (or before the sequence number wraps), retransmits
     * QM1 with doubling waits while data flows on the old
     * SA, and backs off on failure instead of dropping the
     * tunnel: the old SA stays valid until its expiry, and
     * the dead-peer check surfaces a truly dead tunnel.
     */
    private fun tickRekey() {
        if (closed) return
        val now = System.currentTimeMillis()
        // Expire the responder-pending state and the old-SA
        // inbound grace.
        rekeyResponder?.let {
            if (now > it.expiresMs) {
                rekeyResponder = null
                if (pendingInboundSa === it.newSa)
                    pendingInboundSa = null
            }
        }
        if (oldEspSa != null && now > oldEspSaUntilMs)
            oldEspSa = null
        val pending = rekeyInitiator
        if (pending != null) {
            if (now > pending.deadlineMs) {
                rekeyInitiator = null
                nextRekeyAttemptMs = now + 30_000
                log("تازه‌سازی کلید L2TP جواب نگرفت؛ " +
                    "با کلید قبلی ادامه می‌دم و دوباره " +
                    "تلاش می‌کنم")
                return
            }
            if (now >= pending.nextSendMs) {
                try { sendIke(pending.qm1.copyOf()) }
                catch (e: Exception) { }
                pending.attempts++
                pending.nextSendMs = now + pending.waitMs
                pending.waitMs =
                    minOf(pending.waitMs * 2, 6_000)
            }
            return
        }
        val sa = espSa ?: return
        if (now < nextRekeyAttemptMs) return
        val due = rekeyDueMs(sa.createdMs,
            sa.lifetimeSec ?: DEFAULT_ESP_LIFETIME_SEC)
        val seqNearWrap =
            (sa.seqOut.toLong() and 0xffffffffL) >=
                0xefffffffL
        if (now < due && !seqNearWrap) return
        // Start initiator rekey.
        var msgId = random.nextInt()
        if (msgId == 0) msgId = 1
        val ni = ByteArray(32).also { random.nextBytes(it) }
        val newInSpi = newSpi()
        val offered = offeredEsp()
        val qm1 = try {
            buildQm1(msgId, ni, newInSpi, offered)
        } catch (e: Exception) {
            nextRekeyAttemptMs = now + 30_000
            return
        }
        val state = RekeyInitiator(msgId, ni, newInSpi,
            offered, qm1, deadlineMs = now + 30_000)
        rekeyInitiator = state
        diag("esp-rekey", emptyList(),
            "initiating lifetimeSec=${sa.lifetimeSec} " +
                "ageSec=${(now - sa.createdMs) / 1000}")
        try { sendIke(qm1.copyOf()) } catch (e: Exception) { }
        state.attempts = 1
        state.nextSendMs = now + state.waitMs
        state.waitMs = minOf(state.waitMs * 2, 6_000)
    }

    /** QM2 for our initiator rekey arrived: validate, send
     *  QM3, switch outbound to the new SA immediately
     *  (standard initiator behaviour), Delete the old. */
    private fun onRekeyQm2(ike: ByteArray) {
        val state = rekeyInitiator ?: return
        if (msgIdOf(ike) != state.msgId) return
        val (newSa, msg3) = try {
            processQm2(ike, state.msgId, state.ni,
                state.newInSpi, state.offered, state.qm1)
        } catch (e: Exception) {
            // A malformed QM2 must not kill the tunnel; the
            // retransmit timer will try again, then back off.
            diag("esp-rekey", emptyList(),
                "qm2-invalid=${e.javaClass.simpleName}")
            return
        }
        rekeyInitiator = null
        qmMsgId = state.msgId
        qmMsg3 = msg3
        try { sendIke(msg3.copyOf()) } catch (e: Exception) { }
        installNewSa(newSa, "initiator")
    }

    /**
     * Server-initiated quick mode (its own rekey): validate
     * HASH(1), pick a supported transform, answer QM2 and
     * accept the new SA inbound immediately; outbound
     * switches only when QM3 validates. QM1 retransmits
     * get the identical QM2 resent.
     */
    private fun onResponderQm1(ike: ByteArray) {
        val msgId = msgIdOf(ike)
        rekeyResponder?.let {
            if (it.msgId == msgId) {
                try { sendIke(it.qm2.copyOf()) }
                catch (e: Exception) { }
                return
            }
        }
        // Simultaneous rekey: deterministic tie-break by
        // quick-mode message ID (lower wins) so both sides
        // reach the same decision. Unconditional yield
        // blackholed when the peer also yielded: neither
        // rekey completed and the old SA expired.
        if (rekeyInitiator != null) {
            val ours = rekeyInitiator!!.msgId.toLong() and
                0xffffffffL
            val theirs = msgId.toLong() and 0xffffffffL
            if (ours < theirs) {
                diag("esp-rekey", emptyList(),
                    "simultaneous: our QM wins, ignoring peer")
                return
            }
            diag("esp-rekey", emptyList(),
                "simultaneous: answering as responder")
            rekeyInitiator = null
        }
        val qmIv = hash(phase1Iv + u32(msgId))
            .copyOf(blockSize())
        val (plain, iv2) = try {
            decryptIkeWith(ike, qmIv)
        } catch (e: Exception) { return }
        if (firstType(ike) != 8) return
        val payloads = parsePayloadChain(plain, firstType(ike))
        // HASH(1) over everything after the hash payload.
        val trimmed = trimIkePadding(plain, firstType(ike))
        if (trimmed.size < 4) return
        val hashLen = u16At(trimmed, 2)
        if (hashLen < 4 || hashLen > trimmed.size) return
        val hash1 = trimmed.copyOfRange(4, hashLen)
        val rest = trimmed.copyOfRange(hashLen, trimmed.size)
        if (!MessageDigest.isEqual(hash1,
                prf(skeyidA, u32(msgId) + rest))) {
            diag("esp-rekey", payloads, "qm1-hash-invalid")
            return
        }
        val saBody = payloads.firstOrNull { it.type == 1 }
            ?.body ?: return
        val ni = payloads.firstOrNull { it.type == 10 }
            ?.body ?: return
        if (payloads.any { it.type == 4 }) return // PFS KE
        val idPayloads = payloads.filter { it.type == 5 }
        if (idPayloads.size < 2) return
        val chosen = chooseResponderEsp(saBody) ?: run {
            diag("esp-rekey", payloads,
                "qm1-no-supported-transform")
            try { sendNotify(14) } catch (e: Exception) { }
            return
        }
        val nr = ByteArray(32).also { random.nextBytes(it) }
        val newInSpi = newSpi()
        // SA body for QM2: one proposal, chosen transform,
        // our new inbound SPI.
        val encapMode = if (natDraftOnly) 61444 else 4
        val transform = espTransform(1, chosen.transformId,
            if (chosen.transformId == 12) chosen.keyBits else 0,
            encapMode, authAlg = chosen.authAlg)
        val proposalBody = byteArrayOf(1, 3, 4, 1) +
            u32(newInSpi) + chain(3, listOf(transform))
        val respSaBody = u32(1) + u32(1) +
            payload(0, proposalBody)
        // QM2 rest: SA, Nr, IDci (server), IDcr (us) —
        // echoed from QM1 in initiator/responder order,
        // plus both NAT-OA payloads: RFC 3947 5.2 requires
        // them from BOTH ends in UDP-encapsulated transport
        // mode (initiator in QM1, responder in QM2).
        val natOaI = byteArrayOf(1, 0, 0, 0) +
            serverAddr.address
        val natOaR = byteArrayOf(1, 0, 0, 0) +
            localAddr.address
        val rest2 = payload(10, respSaBody) +
            payload(5, nr) +
            quickModeIdPayloads(idPayloads[0].body,
                idPayloads[1].body, natOaI, natOaR,
                natOaType = if (natDraftOnly) 131 else 21)
        val hash2 = prf(skeyidA, u32(msgId) + ni + rest2)
        val plain2 = payload(1, hash2) + rest2
        val qm2 = ikeHeader(nextPayload = 8, exchange = 32,
            flags = 1, msgId = msgId) +
            encryptIkeWith(plain2, iv2).first
        // chosen.spi is the server's inbound SPI = our
        // outbound; deriveEspSa expects exactly that.
        val newSa = deriveEspSa(chosen, newInSpi, ni, nr)
        pendingInboundSa = newSa
        rekeyResponder = RekeyResponder(msgId, ni, nr, qm2,
            newSa,
            expiresMs = System.currentTimeMillis() + 60_000)
        diag("esp-rekey", payloads,
            "responder-qm2 lifetimeSec=${chosen.lifetimeSec}")
        try { sendIke(qm2.copyOf()) } catch (e: Exception) { }
    }

    /** QM3 for a responder rekey: validate HASH(3), then
     *  switch outbound and Delete the old SA. */
    private fun onResponderQm3(ike: ByteArray) {
        val state = rekeyResponder ?: return
        if (msgIdOf(ike) != state.msgId) return
        // IV after QM2 = its last ciphertext block.
        val iv3 = state.qm2.copyOfRange(
            state.qm2.size - blockSize(), state.qm2.size)
        val (plain, _) = try {
            decryptIkeWith(ike, iv3)
        } catch (e: Exception) { return }
        if (firstType(ike) != 8) return
        val payloads = parsePayloadChain(plain, firstType(ike))
        val hash3 = payloads.firstOrNull { it.type == 8 }
            ?.body ?: return
        val expected = prf(skeyidA,
            byteArrayOf(0) + u32(state.msgId) +
                state.ni + state.nr)
        if (!MessageDigest.isEqual(hash3, expected)) {
            diag("esp-rekey", payloads, "qm3-hash-invalid")
            return
        }
        rekeyResponder = null
        installNewSa(state.newSa, "responder")
    }

    /** Pick a supported transform from a responder-role
     *  QM1 SA. Returns ChosenEsp with spi = initiator's
     *  (server's) inbound SPI from the proposal. */
    private fun chooseResponderEsp(saBody: ByteArray):
            ChosenEsp? {
        // Reuse the strict parser shape checks by trying
        // each offered tuple against the proposal: the
        // parser requires exactly one transform, which a
        // QM1 offer list does not satisfy, so parse the
        // offer list directly here.
        if (saBody.size < 12) return null
        var off = 8
        val proposals = mutableListOf<ByteArray>()
        while (off + 4 <= saBody.size) {
            val len = u16At(saBody, off + 2)
            if (len < 4 || off + len > saBody.size)
                return null
            proposals += saBody.copyOfRange(off + 4, off + len)
            off += len
        }
        if (proposals.size != 1) return null
        val prop = proposals[0]
        if (prop.size < 8 || (prop[1].toInt() and 0xff) != 3)
            return null
        val spiSize = prop[2].toInt() and 0xff
        if (spiSize != 4) return null
        val peerSpi = u32At(prop, 4)
        if (peerSpi == 0) return null
        var tOff = 4 + spiSize
        val supported = offeredEsp()
        while (tOff + 4 <= prop.size) {
            val tLen = u16At(prop, tOff + 2)
            if (tLen < 8 || tOff + tLen > prop.size)
                return null
            val t = prop.copyOfRange(tOff, tOff + tLen)
            tOff += tLen
            val transformId = t[5].toInt() and 0xff
            var encap: Int? = null
            var auth: Int? = null
            var keyBitsAttr: Int? = null
            var lifeType: Int? = null
            var lifeDuration: Long? = null
            var aOff = 8
            var malformed = false
            while (aOff + 4 <= t.size) {
                val typeRaw = u16At(t, aOff)
                val type = typeRaw and 0x7fff
                if (typeRaw and 0x8000 != 0) {
                    val value = u16At(t, aOff + 2)
                    when (type) {
                        1 -> lifeType = value
                        2 -> lifeDuration = value.toLong()
                        4 -> encap = value
                        5 -> auth = value
                        6 -> keyBitsAttr = value
                    }
                    aOff += 4
                } else {
                    val vLen = u16At(t, aOff + 2)
                    if (aOff + 4 + vLen > t.size) {
                        malformed = true; break
                    }
                    if (type == 2 && vLen in 1..4) {
                        var v = 0L
                        for (i in 0 until vLen)
                            v = (v shl 8) or
                                (t[aOff + 4 + i].toLong()
                                    and 0xff)
                        lifeDuration = v
                    }
                    aOff += 4 + vLen
                }
            }
            if (malformed) continue
            // Only the encapsulation flavour matching the
            // negotiated NAT-T version: answering QM2 in our
            // mode for a transform offered in the other mode
            // mismatches the peer's NAT-OA expectations.
            if (encap != if (natDraftOnly) 61444 else 4)
                continue
            val keyBits = keyBitsAttr
                ?: if (transformId == 12) 128 else 192
            val match = supported.firstOrNull {
                it.transformId == transformId &&
                    it.keyBits == keyBits &&
                    it.authAlg == auth
            } ?: continue
            val lifetimeSec = when {
                lifeType == null && lifeDuration == null ->
                    null
                lifeType != null && lifeType != 1 -> continue
                lifeDuration == null ||
                    lifeDuration <= 0 ||
                    lifeDuration > 7 * 24 * 3600 -> continue
                else -> lifeDuration.toInt()
            }
            return ChosenEsp(peerSpi, match.transformId,
                match.keyBits, match.authAlg, encap!!,
                lifetimeSec)
        }
        return null
    }

    /** Informational exchange (Delete / Notify): HASH +
     *  one payload, encrypted under the IKE SA. */
    private fun sendInformational(payloadType: Int,
                                  payloadBody: ByteArray) {
        var msgId = random.nextInt()
        if (msgId == 0) msgId = 1
        val body = payload(0, payloadBody)
        val hash = prf(skeyidA, u32(msgId) + body)
        val plain = payload(payloadType, hash) + body
        val ivInfo = hash(phase1Iv + u32(msgId))
            .copyOf(blockSize())
        val msg = ikeHeader(nextPayload = 8, exchange = 5,
            flags = 1, msgId = msgId) +
            encryptIkeWith(plain, ivInfo).first
        sendIke(msg)
    }

    /** Delete SA notify for the SA we owned inbound
     *  ([spiIn] was ours; the peer deletes its outbound
     *  SA with that SPI and the pair with it). */
    private fun sendDeleteSa(spiIn: Int) {
        // Delete body: DOI(4) protocol ESP(1) spiSize(1)
        // numSpis(2) SPI...
        val body = u32(1) + byteArrayOf(3, 4) + u16(1) +
            u32(spiIn)
        sendInformational(12, body)
    }

    private fun sendNotify(notifyType: Int,
                           extra: ByteArray = ByteArray(0)) {
        // Notify body: DOI(4) protocol ISAKMP(1) spiSize(0)
        // type(2) [data]
        val body = u32(1) + byteArrayOf(1, 0) +
            u16(notifyType) + extra
        sendInformational(11, body)
    }

    /**
     * Data-phase IKE packet (non-ESP marker stripped):
     * quick-mode rekey messages, Delete SA, DPD, notifies.
     * Anything unauthenticated or malformed is dropped;
     * HASH validation happens per message type before any
     * state changes.
     */
    private fun handleIkePacket(ike: ByteArray) {
        if (ike.size < 28) return
        if (!ike.copyOf(8).contentEquals(ckyI)) return
        val exchange = exchangeType(ike)
        val msgId = msgIdOf(ike)
        when (exchange) {
            32 -> {
                // Our initiator rekey QM2?
                if (rekeyInitiator != null &&
                    msgId == rekeyInitiator!!.msgId) {
                    onRekeyQm2(ike); return
                }
                // QM3 for a responder rekey? (HASH-only
                // payload chain, same msgId as QM1/QM2.)
                if (rekeyResponder != null &&
                    msgId == rekeyResponder!!.msgId) {
                    // A QM1 retransmit has SA after HASH;
                    // QM3 is HASH alone. Peek the chain: if
                    // the payload after HASH exists it is a
                    // retransmitted QM1, else QM3.
                    val ivPeek = hash(phase1Iv + u32(msgId))
                        .copyOf(blockSize())
                    val plain = try {
                        decryptIkeWith(ike, ivPeek).first
                    } catch (e: Exception) { null }
                    val types = if (plain == null) emptyList()
                        else parsePayloadChain(plain,
                            firstType(ike)).map { it.type }
                    if (1 in types) onResponderQm1(ike)
                    else onResponderQm3(ike)
                    return
                }
                // Retransmitted QM2 of the initial / last
                // initiator quick mode: QM3 was lost, resend.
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
                    return
                }
                // Otherwise a fresh server-initiated QM1,
                // but only once an ESP SA exists (before
                // that it is connect-phase noise).
                if (espSa != null) onResponderQm1(ike)
            }
            5 -> handleInformational(ike)
            else -> diag("ike-ignored", emptyList(),
                "exchange=$exchange bytes=${ike.size}")
        }
    }

    private fun handleInformational(ike: ByteArray) {
        if ((ike[19].toInt() and 1) == 0) {
            // Unencrypted notify: only error types matter,
            // and only as a log line in data phase.
            errorNotifyTypeOf(ike)?.let {
                diag("ike-notify", emptyList(), "type=$it")
            }
            return
        }
        val msgId = msgIdOf(ike)
        val ivInfo = hash(phase1Iv + u32(msgId))
            .copyOf(blockSize())
        val (plain, _) = try {
            decryptIkeWith(ike, ivInfo)
        } catch (e: Exception) { return }
        if (firstType(ike) != 8) return
        val trimmed = trimIkePadding(plain, firstType(ike))
        if (trimmed.size < 4) return
        val hashLen = u16At(trimmed, 2)
        if (hashLen < 4 || hashLen > trimmed.size) return
        val hashPayload = trimmed.copyOfRange(4, hashLen)
        val rest = trimmed.copyOfRange(hashLen, trimmed.size)
        if (!MessageDigest.isEqual(hashPayload,
                prf(skeyidA, u32(msgId) + rest)))
            return // unauthenticated: drop
        val payloads = parsePayloadChain(plain, firstType(ike))
        for (payload in payloads) {
            when (payload.type) {
                12 -> onDeleteSa(payload.body)
                11 -> onNotify(payload.body)
            }
        }
    }

    private fun onDeleteSa(body: ByteArray) {
        // DOI(4) protocol(1) spiSize(1) numSpis(2) SPIs...
        if (body.size < 8) return
        val proto = body[4].toInt() and 0xff
        val spiSize = body[5].toInt() and 0xff
        val numSpis = u16At(body, 6)
        if (proto == 1) {
            // Server deleted the IKE SA itself (phase-1
            // lifetime end; no phase-1 rekey yet): surface a
            // clean close instead of blackholing under a
            // dead IKE SA until the dead-peer check.
            closeReason =
                "سرور L2TP نشست IKE را بست (پایان عمر کلید)"
            close()
            notifyClosedOnce(closeReason!!)
            return
        }
        if (proto != 3 || spiSize != 4) return
        var off = 8
        repeat(numSpis) {
            if (off + 4 > body.size) return
            val spi = u32At(body, off)
            off += 4
            diag("ike-delete-sa", emptyList(), "spiPresent=true")
            when {
                // Server deleted the SA pair we already
                // replaced: expected during rekey.
                spi == oldEspSa?.spiOut -> { /* grace kept */ }
                // Server deleted the CURRENT outbound SA
                // with no replacement in flight: the tunnel
                // is dead, surface it instead of blackholing
                // until the 180s dead-peer check.
                spi == espSa?.spiOut &&
                    rekeyInitiator == null &&
                    rekeyResponder == null -> {
                    closeReason =
                        "سرور L2TP تونل IPsec را بست (Delete SA)"
                    close()
                    notifyClosedOnce(closeReason!!)
                }
            }
        }
    }

    private fun onNotify(body: ByteArray) {
        // DOI(4) protocol(1) spiSize(1) type(2) [data]
        if (body.size < 8) return
        val type = u16At(body, 6)
        when (type) {
            // DPD R-U-THERE (RFC 3706): body is DOI, proto,
            // spiSize=16, type, 16-byte cookie SPI, then the
            // 4-byte sequence. The ACK must carry the same
            // cookie SPI and sequence, or the peer rejects
            // it and declares us dead. (The old code echoed
            // the first 4 cookie bytes as the sequence with
            // spiSize 0.)
            36136 -> {
                val spiSize = body[5].toInt() and 0xff
                val seqAt = 8 + spiSize
                if (body.size >= seqAt + 4) {
                    val seq = body.copyOfRange(seqAt, seqAt + 4)
                    val ackBody = u32(1) +
                        byteArrayOf(1, 16) + u16(36137) +
                        ckyI + ckyR + seq
                    try { sendInformational(11, ackBody) }
                    catch (e: Exception) { }
                }
            }
            else -> diag("ike-notify", emptyList(),
                "type=$type")
        }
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

    private fun parseChosenEsp(
        saBody: ByteArray,
        offered: List<OfferedEsp>): ChosenEsp =
        parseChosenEspTransform(saBody, offered,
            expectedEncap = if (natDraftOnly) 61444 else 4)

    /** ESP auth key length + ICV length per auth algorithm
     *  (RFC 2407 ids: 1 HMAC-MD5, 2 HMAC-SHA1, 5 HMAC-SHA256). */
    private fun espAuthParams(authAlg: Int): Pair<Int, Int> =
        when (authAlg) {
            1 -> 16 to 12
            5 -> 32 to 16
            else -> 20 to 12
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
    /** Caller holds sendLock: SA read + seq increment are
     *  atomic against a rekey switch, and the SA's cached
     *  encrypt Cipher/Mac are only ever used here. */
    private fun espEncrypt(udpPayload: ByteArray): ByteArray {
        val sa = espSa ?: throw IllegalStateException(
            "ESP SA هنوز ساخته نشده")
        // Oversized payload would wrap the u16 UDP length
        // below. L2TP data is one PPP frame (<= MRU +
        // overhead); anything near this cap is a bug or an
        // echoed peer frame, never legitimate.
        require(udpPayload.size <= MAX_ESP_UDP_PAYLOAD) {
            "ESP payload too large: ${udpPayload.size}" }
        // Sequence exhaustion: rekey is attempted from
        // 0xefffffff, but if rekey permanently fails the
        // counter must never wrap — a wrapped sequence
        // reuses (key, seq) pairs and the peer's replay
        // window rejects everything anyway. Hard-close
        // well before the wrap so the outer layer can
        // reconnect with a fresh SA.
        if (espSeqExhausted(sa.seqOut)) {
            val reason = "کلید تونل L2TP تموم شد و تازه‌سازی " +
                "جواب نداد؛ اتصال بسته شد تا دوباره وصل بشه"
            log(reason)
            close()
            notifyClosedOnce(reason)
            throw IllegalStateException(reason)
        }
        // Transport mode: encrypt UDP header + payload.
        // Built in place: one padded-plaintext array and
        // one output array, no concat copies.
        val block = if (sa.transform == 12) 16 else 8
        val plainSize = 8 + udpPayload.size
        val padLen = (block - (plainSize + 2) % block) % block
        val padded = ByteArray(plainSize + padLen + 2)
        // UDP header: 1701 -> 1701, length, checksum 0.
        padded[0] = (1701 shr 8).toByte(); padded[1] = 1701.toByte()
        padded[2] = (1701 shr 8).toByte(); padded[3] = 1701.toByte()
        val udpLen = udpPayload.size + 8
        padded[4] = (udpLen shr 8).toByte()
        padded[5] = udpLen.toByte()
        udpPayload.copyInto(padded, 8)
        for (i in 0 until padLen)
            padded[plainSize + i] = (i + 1).toByte()
        padded[plainSize + padLen] = padLen.toByte()
        padded[plainSize + padLen + 1] = 17 // UDP
        val headerLen = 8 + block
        val out = ByteArray(headerLen + padded.size + sa.icvLen)
        sa.seqOut++
        u32(sa.spiOut).copyInto(out, 0)
        u32(sa.seqOut).copyInto(out, 4)
        val espIv = ByteArray(block).also { random.nextBytes(it) }
        espIv.copyInto(out, 8)
        sa.encCipher.init(Cipher.ENCRYPT_MODE, sa.outKeySpec,
            IvParameterSpec(espIv))
        sa.encCipher.doFinal(padded, 0, padded.size,
            out, headerLen)
        sa.encMac.init(sa.outAuthSpec)
        sa.encMac.update(out, 0, headerLen + padded.size)
        sa.encMac.doFinal(sa.encMacScratch, 0)
        sa.encMacScratch.copyInto(out,
            headerLen + padded.size, 0, sa.icvLen)
        return out
    }

    /** Decrypt the first [length] bytes of [packet] (the
     *  reused receive buffer: no per-packet copy). Pump
     *  thread only, so the SA's cached decrypt Cipher/Mac
     *  are single-threaded. */
    private fun espDecrypt(packet: ByteArray,
                           length: Int = packet.size): ByteArray? {
        if (length < 8) return null
        val spi = u32At(packet, 0)
        // Demux by SPI across SA generations: current,
        // responder-pending (accepted from QM2), and the
        // old SA inside its post-rekey grace window.
        val now = System.currentTimeMillis()
        val sa = when (spi) {
            espSa?.spiIn -> espSa
            pendingInboundSa?.spiIn -> pendingInboundSa
            oldEspSa?.spiIn ->
                if (now <= oldEspSaUntilMs) oldEspSa else null
            else -> null
        } ?: return null
        // Size first: header(8) + IV(block) + at least one
        // ciphertext block + ICV.
        if (!isEspPacketSizeValid(length, sa.transform,
                sa.icvLen))
            return null
        // Anti-replay sliding window per SA generation:
        // reordering inside the window is normal UDP
        // behaviour, replays are not. Peek now, mark only
        // after ICV/decrypt succeed.
        val seq = u32At(packet, 4).toLong() and 0xffffffffL
        if (sa.replay.isReplay(seq)) return null
        val block = if (sa.transform == 12) 16 else 8
        sa.decMac.init(sa.inAuthSpec)
        sa.decMac.update(packet, 0, length - sa.icvLen)
        sa.decMac.doFinal(sa.decMacScratch, 0)
        var icvDiff = 0
        for (i in 0 until sa.icvLen)
            icvDiff = icvDiff or (sa.decMacScratch[i].toInt() xor
                packet[length - sa.icvLen + i].toInt())
        if (icvDiff != 0) {
            // Once per session: forged/corrupt packets must
            // not flood the log per packet.
            if (!icvLogDone) {
                icvLogDone = true
                log("یک بسته‌ی خراب از سرور L2TP رسید و رد شد")
            }
            return null
        }
        val encLen = length - sa.icvLen - (8 + block)
        val plain = ByteArray(encLen)
        sa.decCipher.init(Cipher.DECRYPT_MODE, sa.inKeySpec,
            IvParameterSpec(packet, 8, block))
        try {
            sa.decCipher.doFinal(packet, 8 + block, encLen,
                plain, 0)
        } catch (e: Exception) { return null }
        val payload = espUdpPayload(plain) ?: return null
        sa.replay.mark(seq)
        lastValidReceiveMs = System.currentTimeMillis()
        if (sa === pendingInboundSa) {
            // Peer already sends on the new SA, so its QM3
            // (or our receipt of it) is moot: switch
            // outbound now instead of blackholing egress
            // on the deleted old SPI until dead-peer.
            rekeyResponder = null
            installNewSa(sa, "responder-esp")
        }
        return payload // L2TP packet
    }

    // ================= L2TP =================
    private fun l2tpControl(deadline: Long) {
        // SCCRQ (tunnel message: session ID 0)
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
        // Tunnel authentication: a Challenge AVP (11) in
        // SCCRP demands a Challenge-Response AVP (13) in
        // SCCCN keyed by the tunnel secret. We do not
        // implement it; failing explicitly beats sending an
        // SCCCN the server silently drops until timeout.
        if (avpValue(resp, 11) != null) {
            throw IllegalStateException(
                "سرور L2TP احراز هویت تونل می‌خواد " +
                    "(Challenge AVP) و کاوه پشتیبانی نمی‌کنه")
        }
        log("در حال اتصال به سرور L2TP…")
        scccnNs = sendL2tpControl(3, emptyList(),
            sessionId = 0) // SCCCN
        // ICRQ (session not assigned by peer yet: ID 0)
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
        iccnNs = sendL2tpControl(12,
            listOf(avp(19, u32(1)),
                avp(24, u32(100_000_000))),
            sessionId = peerSessionId) // ICCN
        log("در حال اتصال به سرور L2TP…")
    }

    private fun l2tpExchange(msgType: Int, avps: List<ByteArray>,
                             deadline: Long,
                             expectMsg: Int): List<Pair<Int, ByteArray>> {
        var attempts = 0
        var fixedNs: Int? = null
        // Header session ID for our request: 0 until the
        // peer assigns its session ID (SCCRQ/SCCCN/ICRQ).
        val requestSessionId = 0
        while (System.currentTimeMillis() < deadline) {
            // Retransmission reuses the same Ns (RFC 2661):
            // a fresh Ns per retry looks like a new control
            // message and can duplicate the tunnel/session.
            fixedNs = sendL2tpControl(msgType, avps, fixedNs,
                sessionId = requestSessionId)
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
                    // ZLB ack: header IDs are the RECEIVER's
                    // (the server's). Session ID is the peer's
                    // for session messages (ICRP carries it in
                    // AVP 14), 0 for tunnel messages (SCCRP);
                    // tunnel ID is the peer's assigned tunnel
                    // (SCCRP AVP 9) — peerTunnelId is still 0
                    // at this point, and acking tunnel 0 told
                    // the server nothing, so it retransmitted
                    // SCCRP until its own timeout.
                    val ackSession = if (expectMsg == 11)
                        avpU16(parsed.avps, 14) ?: 0 else 0
                    val ackTunnel = if (expectMsg == 2)
                        avpU16(parsed.avps, 9) ?: peerTunnelId
                    else peerTunnelId
                    sendL2tpAck(ackSession, ackTunnel)
                    return parsed.avps
                }
                // SCCRP retransmitted while we wait for ICRP:
                // our SCCCN was lost; resend it with its
                // ORIGINAL Ns or the server never opens the
                // session (a new Ns is a new message).
                if (type == 2 && expectMsg == 11)
                    sendL2tpControl(3, emptyList(), scccnNs,
                        sessionId = 0)
                if (type == 4) throw IllegalStateException(
                    "سرور L2TP اتصال را رد کرد (StopCCN)")
            }
            if (attempts >= 5) break
        }
        throw IllegalStateException(
            if (expectMsg == 2)
                "سرور L2TP در مرحله‌ی تونل L2TP (SCCRP) " +
                    "جواب نداد"
            else
                "سرور L2TP در مرحله‌ی نشست L2TP (ICRP) " +
                    "جواب نداد")
    }

    private fun parseL2tp(pkt: ByteArray): L2tpPacket? =
        parseL2tpPacket(pkt, ourTunnelId, ourSessionId)

    /** Returns the Ns used. With [fixedNs] (retransmit) the
     *  sequence counter is not advanced again. [sessionId]
     *  is the header Session ID: 0 for tunnel messages
     *  (SCCRQ/SCCCN/HELLO/StopCCN), the peer's assigned
     *  session ID for session messages (ICCN, data). */
    private fun sendL2tpControl(msgType: Int,
                                avps: List<ByteArray>,
                                fixedNs: Int? = null,
                                sessionId: Int = peerSessionId): Int {
        val body = avp(0, u16(msgType)) +
            avps.fold(ByteArray(0)) { a, b -> a + b }
        val total = 12 + body.size
        // Ns allocation + packet build + send atomic under
        // sendLock: HELLO (runLoop), StopCCN (close thread)
        // and retransmits (pump) racing here allocated the
        // same Ns twice / sent out of Ns order, which the
        // peer treats as duplicates and drops.
        synchronized(sendLock) {
            val ns = fixedNs ?: l2tpNs
            if (fixedNs == null)
                l2tpNs = (l2tpNs + 1) and 0xffff
            val pkt = ByteArray(total)
            u16(0xc802).copyInto(pkt, 0)
            u16(total).copyInto(pkt, 2)
            u16(peerTunnelId).copyInto(pkt, 4)
            u16(sessionId).copyInto(pkt, 6)
            u16(ns).copyInto(pkt, 8)
            u16(l2tpNr).copyInto(pkt, 10)
            body.copyInto(pkt, 12)
            sendEsp(pkt) // reentrant sendLock
            return ns
        }
    }

    private fun sendL2tpAck(sessionId: Int,
                            tunnelId: Int = peerTunnelId) {
        synchronized(sendLock) {
            sendEsp(l2tpAckPacket(tunnelId, sessionId,
                l2tpNs, l2tpNr))
        }
    }

    private fun sendL2tpData(pppFrame: ByteArray) {
        if (pppFrame.size > MAX_ESP_UDP_PAYLOAD - 6) {
            // Drop, never throw into the PPP pump: one
            // oversized frame must not kill the session.
            // Logged once per session (hot path).
            if (!oversizedLogDone) {
                oversizedLogDone = true
                log("L2TP: oversized PPP frame dropped " +
                    "(${pppFrame.size})")
            }
            return
        }
        val pkt = ByteArray(6 + pppFrame.size)
        u16(0x0002).copyInto(pkt, 0)
        u16(peerTunnelId).copyInto(pkt, 2)
        u16(peerSessionId).copyInto(pkt, 4)
        pppFrame.copyInto(pkt, 6)
        sendEsp(pkt)
    }

    private fun avp(type: Int, value: ByteArray): ByteArray {
        val len = 6 + value.size
        val mandatory = if (type in listOf(0, 1, 2, 9, 14)) 0x8000 else 0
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
            // Any control packet's Nr acks our HELLO.
            helloNs?.let { if (nsAcked(parsed.nr, it))
                helloNs = null }
            val type = avpU16(parsed.avps, 0)
            if (type == 2) {
                // SCCRP retransmit: SCCCN was lost. Resend
                // with its original Ns, session ID 0.
                sendL2tpControl(3, emptyList(), scccnNs,
                    sessionId = 0)
            } else if (type == 11) {
                // ICRP retransmit: ICCN was lost. Original Ns.
                sendL2tpControl(12,
                    listOf(avp(24, u32(100_000_000))), iccnNs,
                    sessionId = peerSessionId)
            } else if (type == HELLO_MSG_TYPE) {
                // Peer HELLO keepalive: ZLB-ack it (tunnel
                // message, session ID 0), or the peer's own
                // dead-peer detection drops us.
                sendL2tpAck(sessionId = 0)
            } else if (type == 4 || type == 14) { // StopCCN / CDN
                val rc = avpValue(parsed.avps, 1)
                val code = if (rc != null && rc.size >= 2)
                    u16At(rc, 0) else -1
                log("L2TP diag stopccn type=$type result=$code")
                closeReason = "اتصال L2TP از طرف سرور قطع شد" +
                    if (code >= 0) " (کد $code)" else ""
                close()
                notifyClosedOnce(closeReason!!)
            } else if (parsed.avps.isNotEmpty()) {
                // Ack in the same scope the message arrived:
                // tunnel (0) or our session (peer's ID).
                sendL2tpAck(
                    if (parsed.sessionId == 0) 0
                    else peerSessionId)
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
            recvPacket.setLength(recvBuf.size)
            sock.receive(recvPacket)
            val len = recvPacket.length
            if (len == 1 && recvBuf[0] == 0xff.toByte())
                return null
            // IKE packet (non-ESP marker): data-phase IKE —
            // rekey quick mode (either role), Delete SA, DPD,
            // QM2 retransmit. Handled by handleIkePacket;
            // ESP data keeps flowing around it.
            if (len >= 4 && recvBuf[0].toInt() == 0 &&
                recvBuf[1].toInt() == 0 &&
                recvBuf[2].toInt() == 0 &&
                recvBuf[3].toInt() == 0) {
                try {
                    handleIkePacket(
                        recvBuf.copyOfRange(4, len))
                } catch (e: Exception) {
                    diag("ike-handler", emptyList(),
                        "error=${e.javaClass.simpleName}")
                }
                return null
            }
            return espDecrypt(recvBuf, len)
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
        val accept: (ByteArray) -> Boolean = {
            isExpectedIkeReply(it, 2, 1, encrypted = false) }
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
            recvPacket.setLength(recvBuf.size)
            sock.receive(recvPacket)
            var data = recvBuf.copyOf(recvPacket.length)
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

    /** Encrypt with an explicit IV; returns ciphertext to
     *  next IV (last ciphertext block). Each quick-mode /
     *  informational exchange derives its own IV from
     *  phase1Iv + msgId, so concurrent exchanges (rekey
     *  while data flows) cannot desync a shared IV field. */
    private fun encryptIkeWith(plain: ByteArray,
                               ivIn: ByteArray):
            Pair<ByteArray, ByteArray> {
        val block = blockSize()
        val padLen = (block - plain.size % block) % block
        val padded = plain + ByteArray(padLen)
        val cipher = ikeCipher(Cipher.ENCRYPT_MODE, ivIn)
        val encrypted = cipher.doFinal(padded)
        return encrypted to encrypted.copyOfRange(
            encrypted.size - block, encrypted.size)
    }

    private fun decryptIkeWith(msg: ByteArray,
                               ivIn: ByteArray):
            Pair<ByteArray, ByteArray> {
        val encrypted = msg.copyOfRange(28, msg.size)
        val block = blockSize()
        // A truncated / non-block-aligned ciphertext is a
        // malformed reply, not a cipher crash with a raw
        // IllegalBlockSizeException message for the user.
        if (encrypted.isEmpty() || encrypted.size % block != 0)
            throw IllegalStateException(
                "سرور L2TP جواب رمزنگاری‌شده‌ی خراب فرستاد")
        val cipher = ikeCipher(Cipher.DECRYPT_MODE, ivIn)
        val plain = cipher.doFinal(encrypted)
        val nextIv = encrypted.copyOfRange(
            encrypted.size - block, encrypted.size)
        // Strip CBC zero padding: hashes (HASH(2)) are
        // computed over the payloads only.
        return trimIkePadding(plain, firstType(msg)) to nextIv
    }

    private fun encryptIke(plain: ByteArray): ByteArray {
        val (encrypted, nextIv) = encryptIkeWith(plain, iv)
        iv = nextIv
        return encrypted
    }

    private fun decryptIke(msg: ByteArray): ByteArray {
        val (plain, nextIv) = decryptIkeWith(msg, iv)
        iv = nextIv
        return plain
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
        // Empty PSK is a real server config; HMAC pads a
        // short key with zeros, so one zero byte is the
        // same key — SecretKeySpec just rejects empty.
        mac.init(SecretKeySpec(
            if (key.isEmpty()) byteArrayOf(0) else key,
            prfName()))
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
        /** L2TP HELLO control message type (RFC 2661). */
        internal const val HELLO_MSG_TYPE = 6
        /** ESP lifetime we offer in quick mode; also the
         *  assumed lifetime when the responder omits it. */
        internal const val DEFAULT_ESP_LIFETIME_SEC = 3600

        /** Largest UDP payload carried inside ESP (one
         *  L2TP packet). Far above a PPP frame, far below
         *  the u16 UDP length wrap. */
        internal const val MAX_ESP_UDP_PAYLOAD = 4096

        /** ESP outbound sequence at/after which the SA is
         *  exhausted: hard-close instead of wrapping.
         *  Rekey starts at 0xefffffff (tickRekey); this is
         *  the last-resort bound when rekey never lands. */
        internal const val ESP_SEQ_HARD_LIMIT = 0xffff0000L

        /** Ping gate verdict helper: a msg2 SA counts only
         *  when its chosen transform actually parses as a
         *  combination connect can run. Dead/half servers
         *  that answered msg1 with garbage SA passed the
         *  old opcode-only gate (Saeid, 2026-12-23). */
        internal fun isValidMsg2Sa(resp: ByteArray): Boolean {
            if (resp.size < 28 + 4) return false
            // ISAKMP header: version 1.0, no encryption/commit/
            // auth-only flags, msgId 0 (phase 1), nonzero
            // responder cookie. A garbage/dead responder that
            // echoes anything must not pass ping.
            if ((resp[17].toInt() and 0xff) != 0x10) return false
            if ((resp[19].toInt() and 0xff) != 0) return false
            if (resp.copyOfRange(20, 24).any { it != 0.toByte() })
                return false
            if (resp.copyOfRange(8, 16).all { it == 0.toByte() })
                return false
            // Walk payload chain: SA may not be first; NAT-T
            // vendor ID (RFC 3947 or draft) is required
            // because connect forces UDP encapsulation.
            var next = resp[16].toInt() and 0xff
            var off = 28
            var saOk = false
            var natT = false
            // Same four NAT-T VIDs connect accepts; ping
            // must not call a draft-03-only server dead
            // while connect would succeed.
            val natVids = listOf(VID_RFC3947, VID_DRAFT03,
                VID_DRAFT02N, VID_DRAFT02).map { hexBytes(it) }
            while (next != 0 && off + 4 <= resp.size) {
                val len = ((resp[off + 2].toInt() and 0xff) shl 8) or
                    (resp[off + 3].toInt() and 0xff)
                if (len < 4 || off + len > resp.size) return false
                val body = resp.copyOfRange(off + 4, off + len)
                when (next) {
                    1 -> saOk = try {
                        parseChosenPhase1Transform(body); true
                    } catch (e: Exception) { false }
                    13 -> if (natVids.any {
                        body.contentEquals(it) }) natT = true
                }
                next = resp[off].toInt() and 0xff
                off += len
            }
            return saOk && natT
        }

        /** Default IKE SA lifetime when the responder
         *  omits it (bug 19): 8h, the common gateway
         *  default; assuming infinite left a dead SA. */
        internal const val DEFAULT_IKE_LIFETIME_SEC = 28800

        internal fun ikeExpiryDelayMs(lifetimeSec: Int?,
                establishedMs: Long, nowMs: Long): Long? {
            val life = lifetimeSec
                ?: DEFAULT_IKE_LIFETIME_SEC
            if (establishedMs <= 0L) return null
            val effSec = life.coerceAtLeast(120).toLong()
            val marginSec = minOf(60L, effSec / 10)
            return establishedMs + (effSec - marginSec) *
                1000L - nowMs
        }

        internal fun espSeqExhausted(seqOut: Int): Boolean =
            (seqOut.toLong() and 0xffffffffL) >=
                ESP_SEQ_HARD_LIMIT

        /**
         * When to start ESP rekey: before the SA lifetime
         * expires, with a margin of 20% of the lifetime
         * capped at 300s (3600s SA -> rekey at 3300s;
         * 300s SA -> 240s; 120s SA -> 96s). The margin is
         * the window in which QM retransmits/backoff can
         * still succeed on the old SA.
         */
        internal fun rekeyDueMs(createdMs: Long,
                                lifetimeSec: Int): Long {
            val lifetime = lifetimeSec.coerceAtLeast(30)
            val marginSec = minOf(300, lifetime / 5)
                .coerceAtLeast(10)
                .coerceAtMost(lifetime / 2)
            return createdMs +
                (lifetime - marginSec) * 1000L
        }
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
        // RFC 3706 DPD vendor ID (hash + version 1.0).
        internal const val VID_DPD =
            "afcad71368a1f1c96b8696fc77570100"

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
                VID_DRAFT02N, VID_DRAFT02, VID_DPD)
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


        /** One ESP transform we offered in quick mode. */
        internal data class OfferedEsp(
            val num: Int, val transformId: Int,
            val keyBits: Int, val authAlg: Int)

        internal data class ChosenEsp(
            val spi: Int, val transformId: Int,
            val keyBits: Int, val authAlg: Int,
            val encapMode: Int, val lifetimeSec: Int?)

        /**
         * Validate the responder's quick-mode SA choice:
         * exactly ONE proposal with exactly ONE transform,
         * that transform is one of the offered tuples
         * (number + id + key length + auth), encapsulation
         * is UDP-encapsulated transport (RFC 3947 mode 4 or
         * draft 61444 — anything else cannot work from an
         * app that cannot send raw ESP), and the lifetime,
         * when present, is a sane seconds value. Throws a
         * Persian stage error on any violation instead of
         * installing a black-hole SA.
         */
        internal fun parseChosenEspTransform(
            saBody: ByteArray,
            offered: List<OfferedEsp>,
            expectedEncap: Int? = null): ChosenEsp {
            fun bad(why: String): Nothing =
                throw IllegalStateException(
                    "سرور L2TP در مرحله‌ی ساخت تونل IPsec " +
                        "(quick mode) پیشنهاد نامعتبر داد ($why)")
            fun u16At(b: ByteArray, off: Int) =
                ((b[off].toInt() and 0xff) shl 8) or
                    (b[off + 1].toInt() and 0xff)
            fun u32At(b: ByteArray, off: Int) =
                ((b[off].toInt() and 0xff) shl 24) or
                    ((b[off + 1].toInt() and 0xff) shl 16) or
                    ((b[off + 2].toInt() and 0xff) shl 8) or
                    (b[off + 3].toInt() and 0xff)
            // SA body: DOI(4) Situation(4) Proposal...
            if (saBody.size < 8 + 4) bad("SA کوتاهه")
            var off = 8
            val proposals = mutableListOf<ByteArray>()
            while (off + 4 <= saBody.size) {
                val len = u16At(saBody, off + 2)
                if (len < 4 || off + len > saBody.size)
                    bad("طول proposal خرابه")
                proposals += saBody.copyOfRange(off + 4,
                    off + len)
                off += len
            }
            if (proposals.size != 1)
                bad("تعداد proposal ${proposals.size} تاست")
            val prop = proposals[0]
            // Proposal: num, proto, spiSize, numTransforms,
            // [SPI], transforms...
            if (prop.size < 4) bad("proposal کوتاهه")
            if ((prop[1].toInt() and 0xff) != 3)
                bad("پروتکل ESP نیست")
            val spiSize = prop[2].toInt() and 0xff
            if (spiSize != 4 || prop.size < 8)
                bad("SPI نداره")
            val spi = u32At(prop, 4)
            if (spi == 0) bad("SPI صفره")
            val declaredTransforms = prop[3].toInt() and 0xff
            var tOff = 4 + spiSize
            val transforms = mutableListOf<ByteArray>()
            while (tOff + 4 <= prop.size) {
                val tLen = u16At(prop, tOff + 2)
                if (tLen < 8 || tOff + tLen > prop.size)
                    bad("طول transform خرابه")
                transforms += prop.copyOfRange(tOff, tOff + tLen)
                tOff += tLen
            }
            if (transforms.size != 1 ||
                declaredTransforms != 1)
                bad("transform باید دقیقاً یکی باشه، " +
                    "${transforms.size} تا اومد")
            val t = transforms[0]
            val num = t[4].toInt() and 0xff
            val transformId = t[5].toInt() and 0xff
            // Attributes: TV (0x8000|type, value) or TLV.
            var lifeType: Int? = null
            var lifeDuration: Long? = null
            var encap: Int? = null
            var auth: Int? = null
            var keyBitsAttr: Int? = null
            var aOff = 8
            while (aOff + 4 <= t.size) {
                val typeRaw = u16At(t, aOff)
                val type = typeRaw and 0x7fff
                if (typeRaw and 0x8000 != 0) {
                    val value = u16At(t, aOff + 2)
                    when (type) {
                        1 -> lifeType = value
                        2 -> lifeDuration = value.toLong()
                        4 -> encap = value
                        5 -> auth = value
                        6 -> keyBitsAttr = value
                    }
                    aOff += 4
                } else {
                    val vLen = u16At(t, aOff + 2)
                    if (aOff + 4 + vLen > t.size)
                        bad("طول attribute خرابه")
                    if (type == 2 && vLen in 1..4) {
                        var v = 0L
                        for (i in 0 until vLen)
                            v = (v shl 8) or
                                (t[aOff + 4 + i].toLong() and 0xff)
                        lifeDuration = v
                    }
                    aOff += 4 + vLen
                }
            }
            // Encapsulation MUST be UDP-encapsulated
            // transport; tunnel/plain-transport ESP cannot
            // be sent by an Android app at all.
            if (encap != 4 && encap != 61444)
                bad("encapsulation=$encap، UDP نیست")
            if (expectedEncap != null &&
                encap != expectedEncap)
                bad("encapsulation=$encap با NAT-T " +
                    "مذاکره‌شده نمی‌خونه")
            // Lifetime: absent = responder default (accept);
            // present must be seconds, positive and sane.
            // (No IKE rekey is implemented, so a very short
            // lifetime means the SA dies mid-session — that
            // is surfaced in diag, not hidden.)
            var lifetimeSec: Int? = null
            if (lifeType != null || lifeDuration != null) {
                if (lifeType != null && lifeType != 1)
                    bad("lifetime از نوع ثانیه نیست")
                val d = lifeDuration
                    ?: bad("lifetime مقدار نداره")
                if (d <= 0 || d > 7 * 24 * 3600)
                    bad("lifetime=$d ثانیه معتبر نیست")
                lifetimeSec = d.toInt()
            }
            val keyBits = keyBitsAttr
                ?: if (transformId == 12) 128 else 192
            // Responders may renumber chosen transform to 1
            // (seen live phase-1); match attributes only.
            val match = offered.firstOrNull {
                it.transformId == transformId &&
                    it.keyBits == keyBits &&
                    it.authAlg == auth
            } ?: bad("transform انتخابی جزو پیشنهادها نبود " +
                "(num=$num id=$transformId bits=$keyBits " +
                "auth=$auth)")
            return ChosenEsp(spi, match.transformId,
                match.keyBits, match.authAlg, encap!!,
                lifetimeSec)
        }

        /**
         * Parse + validate one L2TP packet: version 2,
         * length field consistent with the datagram,
         * tunnel ID is the one WE assigned, session ID is
         * 0 or ours for control and exactly ours for data,
         * control packets carry Ns/Nr, AVP chain well
         * formed. Anything else is dropped (null), never
         * half-parsed into the state machine.
         */
        internal fun parseL2tpPacket(
            pkt: ByteArray,
            ourTunnelId: Int,
            ourSessionId: Int): L2tpPacket? {
            if (pkt.size < 6) return null
            fun u16At(b: ByteArray, off: Int) =
                ((b[off].toInt() and 0xff) shl 8) or
                    (b[off + 1].toInt() and 0xff)
            val flags = u16At(pkt, 0)
            if (flags and 0x000f != 2) return null // version
            val control = flags and 0x8000 != 0
            val hasLength = flags and 0x4000 != 0
            val hasSeq = flags and 0x0800 != 0
            val hasOffset = flags and 0x0400 != 0
            var end = pkt.size
            var off = 2
            if (hasLength) {
                if (pkt.size < 4) return null
                val length = u16At(pkt, 2)
                if (length < 6 || length > pkt.size)
                    return null
                end = length
                off += 2
            }
            if (off + 4 > end) return null
            val tunnelId = u16At(pkt, off)
            val sessionId = u16At(pkt, off + 2)
            off += 4
            // Header Tunnel ID is assigned by the RECEIVER
            // (us): a packet for another tunnel is not ours.
            if (tunnelId != ourTunnelId) return null
            if (control) {
                if (!hasSeq) return null
                if (sessionId != 0 &&
                    sessionId != ourSessionId) return null
            } else {
                if (sessionId != ourSessionId) return null
            }
            var ns = 0
            var nr = 0
            if (hasSeq) {
                if (off + 4 > end) return null
                ns = u16At(pkt, off)
                nr = u16At(pkt, off + 2)
                off += 4
            }
            if (hasOffset) {
                if (off + 2 > end) return null
                val offsetSize = u16At(pkt, off)
                off += 2 + offsetSize
                if (off > end) return null
            }
            if (!control) {
                return L2tpPacket(false, tunnelId, sessionId,
                    ns, nr, emptyList(),
                    pkt.copyOfRange(off, end))
            }
            val avps = mutableListOf<Pair<Int, ByteArray>>()
            while (off < end) {
                if (off + 6 > end) return null
                val len = u16At(pkt, off) and 0x03ff
                if (len < 6 || off + len > end) return null
                val vendorId = u16At(pkt, off + 2)
                val type = u16At(pkt, off + 4)
                // Vendor-specific AVPs (vendor ID != 0) live
                // in their own type space: a vendor AVP with
                // type 0/9/14 is NOT Message Type / Assigned
                // Tunnel ID / Assigned Session ID. They used
                // to be parsed as the standard AVPs, so a
                // vendor extension could spoof the tunnel /
                // session IDs we then used for every packet.
                if (vendorId == 0)
                    avps += type to pkt.copyOfRange(off + 6,
                        off + len)
                off += len
            }
            return L2tpPacket(true, tunnelId, sessionId, ns,
                nr, avps, ByteArray(0))
        }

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

        /** ZLB ack packet: header IDs are the receiver's
         *  (peer's) assigned tunnel/session IDs. */
        internal fun l2tpAckPacket(peerTunnelId: Int,
                                   peerSessionId: Int,
                                   ns: Int, nr: Int): ByteArray {
            fun u16(v: Int) = byteArrayOf(
                (v shr 8).toByte(), v.toByte())
            return u16(0xc802) + u16(12) + u16(peerTunnelId) +
                u16(peerSessionId) + u16(ns) + u16(nr)
        }

        /**
         * L2TP payload from decrypted ESP plaintext (UDP
         * header + payload + padding + pad-len + next-header),
         * or null when malformed. The UDP length field must
         * match the datagram exactly and the destination port
         * must be 1701 (the quick-mode traffic selector):
         * neither was checked, so trailing garbage after a
         * short UDP datagram was handed to the L2TP parser
         * as if it were part of the packet.
         */
        internal fun espUdpPayload(plain: ByteArray): ByteArray? {
            if (plain.size < 10) return null
            val padLen = plain[plain.size - 2].toInt() and 0xff
            val nextHeader = plain[plain.size - 1].toInt() and 0xff
            if (nextHeader != 17 || padLen + 2 > plain.size)
                return null
            // Padding bytes are 1,2,3,... (RFC 4303).
            for (i in 0 until padLen) {
                val idx = plain.size - 2 - padLen + i
                if ((plain[idx].toInt() and 0xff) != i + 1)
                    return null
            }
            val udp = plain.copyOfRange(0, plain.size - 2 - padLen)
            if (udp.size < 8) return null
            fun u16At(b: ByteArray, off: Int) =
                ((b[off].toInt() and 0xff) shl 8) or
                    (b[off + 1].toInt() and 0xff)
            if (u16At(udp, 2) != 1701) return null // dst port
            if (u16At(udp, 4) != udp.size) return null // length
            return udp.copyOfRange(8, udp.size)
        }

        /** True when [msg] is the IKE reply shape a stage
         *  expects: exchange type, first payload type and
         *  encryption flag all match. Consuming a
         *  retransmitted earlier message (or a status
         *  notify) as the stage reply desynced the IV chain
         *  and surfaced as a generic decrypt failure. */
        internal fun isExpectedIkeReply(
            msg: ByteArray, exchange: Int, firstPayload: Int,
            encrypted: Boolean): Boolean {
            if (msg.size < 28) return false
            if ((msg[18].toInt() and 0xff) != exchange)
                return false
            if ((msg[16].toInt() and 0xff) != firstPayload)
                return false
            return ((msg[19].toInt() and 1) != 0) == encrypted
        }

        internal data class Phase1Choice(
            val encrAlg: Int, val keyLenBits: Int,
            val hashAlg: Int, val dhGroup: Int,
            val lifetimeSec: Int? = null)

        // The phase-1 transforms buildMainModeMsg1 offers,
        // by transform number: (encr, keyBits, hash, group).
        private val offeredPhase1 = mapOf(
            1 to Phase1Choice(7, 256, 4, 14),
            2 to Phase1Choice(7, 128, 2, 14),
            3 to Phase1Choice(7, 256, 2, 2),
            4 to Phase1Choice(7, 128, 2, 2),
            5 to Phase1Choice(7, 128, 2, 5),
            6 to Phase1Choice(5, 192, 2, 2),
            7 to Phase1Choice(7, 128, 1, 2),
            8 to Phase1Choice(5, 192, 1, 2),
        )

        /**
         * Validate the responder's phase-1 SA choice: exactly
         * one ISAKMP proposal, exactly one transform, and the
         * transform NUMBER must be one we offered — attributes
         * present must agree with that offered tuple. The old
         * parser ignored the transform number and read only
         * attributes, with field defaults (AES-256/SHA1/g14)
         * filling any attribute the responder omitted: a
         * server choosing transform 2 (AES-128) without a
         * key-length attribute left us deriving a 256-bit IKE
         * key, and msg6 decryption failed as a "wrong PSK".
         * Malformed SA bodies threw nothing and ran on the
         * defaults. Both now fail with a stage message.
         */
        internal fun parseChosenPhase1Transform(
            saBody: ByteArray): Phase1Choice {
            fun bad(why: String): Nothing =
                throw IllegalStateException(
                    "سرور L2TP پیشنهاد رمزنگاری ناشناخته‌ای " +
                        "انتخاب کرد ($why)")
            fun u16At(b: ByteArray, off: Int) =
                ((b[off].toInt() and 0xff) shl 8) or
                    (b[off + 1].toInt() and 0xff)
            if (saBody.size < 8 + 4) bad("SA کوتاهه")
            var off = 8
            val proposals = mutableListOf<ByteArray>()
            while (off + 4 <= saBody.size) {
                val len = u16At(saBody, off + 2)
                if (len < 4 || off + len > saBody.size)
                    bad("طول proposal خرابه")
                proposals += saBody.copyOfRange(off + 4,
                    off + len)
                off += len
            }
            if (off != saBody.size || proposals.size != 1)
                bad("تعداد proposal ${proposals.size} تاست")
            val prop = proposals[0]
            if (prop.size < 4) bad("proposal کوتاهه")
            if ((prop[1].toInt() and 0xff) != 1)
                bad("پروتکل ISAKMP نیست")
            val spiSize = prop[2].toInt() and 0xff
            if (spiSize != 0) bad("SPI داره")
            val declared = prop[3].toInt() and 0xff
            var tOff = 4
            val transforms = mutableListOf<ByteArray>()
            while (tOff + 4 <= prop.size) {
                val tLen = u16At(prop, tOff + 2)
                if (tLen < 8 || tOff + tLen > prop.size)
                    bad("طول transform خرابه")
                transforms += prop.copyOfRange(tOff, tOff + tLen)
                tOff += tLen
            }
            if (tOff != prop.size || transforms.size != 1 ||
                declared != 1)
                bad("transform باید دقیقاً یکی باشه")
            val t = transforms[0]
            val num = t[4].toInt() and 0xff
            // Some responders renumber their chosen transform
            // to 1 and state the real choice only in the
            // attributes (seen live 2026-12-23: attribute
            // type 2 hash did not match our transform 1, and
            // the strict check killed a valid negotiation).
            // Attributes present are authoritative when the
            // combination is one we can actually run; the
            // offered tuple only fills omitted attributes.
            val offered = offeredPhase1[num]
                ?: Phase1Choice(7, 128, 2, 2)
            if ((t[5].toInt() and 0xff) != 1)
                bad("transform از نوع KEY_IKE نیست")
            var aOff = 8
            var lifeType: Int? = null
            var lifeDuration: Long? = null
            var attrEncr: Int? = null
            var attrHash: Int? = null
            var attrGroup: Int? = null
            var attrKeyBits: Int? = null
            while (aOff + 4 <= t.size) {
                val typeRaw = u16At(t, aOff)
                val type = typeRaw and 0x7fff
                if (typeRaw and 0x8000 != 0) {
                    val value = u16At(t, aOff + 2)
                    when (type) {
                        1 -> attrEncr = value
                        2 -> attrHash = value
                        3 -> if (value != 1) bad(
                            "روش احراز IKE پشتیبانی نمی‌شه " +
                                "(attribute نوع 3 = $value)")
                        4 -> attrGroup = value
                        14 -> attrKeyBits = value
                    }
                    if (type == 11) lifeType = value
                    if (type == 12) lifeDuration = value.toLong()
                    aOff += 4
                } else {
                    val vLen = u16At(t, aOff + 2)
                    if (aOff + 4 + vLen > t.size)
                        bad("طول attribute خرابه")
                    if (type == 12 && vLen in 1..4) {
                        var v = 0L
                        for (i in 0 until vLen)
                            v = (v shl 8) or
                                (t[aOff + 4 + i].toLong()
                                    and 0xff)
                        lifeDuration = v
                    }
                    aOff += 4 + vLen
                }
            }
            if (aOff != t.size) bad("attribute ناقصه")
            // IKE SA lifetime (seconds) when the responder
            // stated one: ESP rekey runs under this IKE SA,
            // so a short IKE lifetime must be visible in
            // diag instead of silently expiring mid-session.
            val lifetimeSec = when {
                lifeType == null && lifeDuration == null ->
                    null
                lifeType != null && lifeType != 1 -> null
                lifeDuration == null || lifeDuration <= 0 ||
                    lifeDuration > 30 * 24 * 3600 -> null
                else -> lifeDuration.toInt()
            }
            val encr = attrEncr ?: offered.encrAlg
            val hash = attrHash ?: offered.hashAlg
            val group = attrGroup ?: offered.dhGroup
            val keyBits = attrKeyBits ?: offered.keyLenBits
            val supported = (encr == 7 &&
                    keyBits in listOf(128, 192, 256) ||
                encr == 5 && keyBits == 192) &&
                hash in listOf(1, 2, 4) &&
                group in listOf(2, 5, 14)
            if (!supported) bad(
                "ترکیب انتخابی پشتیبانی نمی‌شه " +
                    "(encr=$encr bits=$keyBits hash=$hash " +
                    "group=$group)")
            return Phase1Choice(encr, keyBits, hash, group,
                lifetimeSec)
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
            // Nr advances ONLY for the exact Ns we expected
            // next. A duplicate must not move it, and a
            // future Ns (gap) must not ack messages that
            // never arrived.
            if (isZlb || ns != currentNr) currentNr
            else (ns + 1) and 0xffff

        /** True when a peer Nr acks our control Ns [ns]
         *  (Nr is the next Ns the peer expects, so acked
         *  means Nr == ns+1 or ahead of it within half the
         *  16-bit space). Used to stop HELLO retransmits. */
        internal fun nsAcked(nr: Int, ns: Int): Boolean =
            ((nr - (ns + 1)) and 0xffff) < 0x8000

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

        /**
         * L2TP resolution: IPv4 or an EXPLICIT error. An
         * IPv6-only answer used to fall through and produce
         * malformed IKE identity/selector payloads, surfacing
         * as a generic timeout instead of the real cause.
         */
        fun resolveIpv4Only(host: String): InetAddress {
            val all = InetAddress.getAllByName(host)
            return all.firstOrNull {
                it is java.net.Inet4Address
            } ?: throw IllegalStateException(
                "سرور L2TP فقط IPv6 داره و کاوه برای L2TP " +
                    "IPv6 پشتیبانی نمی‌کنه؛ آدرس IPv4 سرور رو بزن")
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
