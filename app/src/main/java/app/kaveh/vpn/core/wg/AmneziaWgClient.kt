package app.kaveh.vpn.core.wg

import app.kaveh.vpn.core.Cidr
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
    /** Returns VpnService.protect()'s result: false must
     *  fail closed, never proceed with an unprotected
     *  outer socket that can loop into the TUN. */
    private val protect: (DatagramSocket) -> Boolean =
        { true },
    /** Test hook: in-memory packet transport (build VM blocks
     *  UDP sockets entirely). send + receive(timeoutMs). */
    private val fakeTransport:
        Pair<(ByteArray) -> Unit, (Int) -> ByteArray?>? = null,
    private val log: (String) -> Unit = {},
    private val onIpConfig: (WgIpConfig) -> Unit = {},
    private val onIpPacket: (ByteArray) -> Unit = {},
    private val onClosed: (String) -> Unit = {},
    /** Handshake retransmit interval (WireGuard
     *  REKEY_TIMEOUT, 5s). Test hook only: production
     *  always uses the spec default. */
    private val handshakeRetryMs: Long = REKEY_TIMEOUT_MS,
) {
    @Volatile var closed = false; private set
    @Volatile var bytesIn = 0L; private set
    @Volatile var bytesOut = 0L; private set

    private val random = SecureRandom()
    // Obfuscation randomness (magic/prefix/padding/junk) does
    // not need a CSPRNG per packet; SecureRandom.nextBytes on
    // every packet was measurable CPU/battery. Keys and the
    // handshake still use SecureRandom.
    // SecureRandom, not java.util.Random: junk/prefix/
    // magic values are observable on the wire and a 48-bit
    // LCG state is recoverable from them, which would let
    // a DPI observer predict future obfuscation values —
    // exactly what Amnezia parameters exist to prevent.
    private val fastRandom = random
    // Cached once: ipConfigMtu() ran a regex over the raw
    // config on every sent packet.
    private val mtuCached: Int by lazy { ipConfigMtu() }
    private val recvBuffer = ByteArray(65535)
    private val awg = AwgParams.fromConfig(config)
    @Volatile private var socket: DatagramSocket? = null
    @Volatile private var serverAddr: InetAddress? = null
    /** Serializes socket replacement on network change: the
     *  send thread, receive thread and close() must not swap
     *  or close the socket under each other. */
    private val socketLock = Any()
    @Volatile private var inHandshakeSend = false
    /** Parsed once in connect() (Address/AllowedIPs validated
     *  before any handshake packet leaves) and reused for the
     *  TUN config and inbound cryptokey-routing checks. */
    @Volatile private var parsedIpConfig: WgIpConfig? = null

    private val staticPriv = b64(config.params["privateKey"]
        ?: config.params["userinfo"])
    private val peerPub = b64(config.params["publicKey"]
        ?: config.params["publickey"])
    private val rawPreshared: String? =
        (config.params["presharedKey"]
            ?: config.params["presharedkey"])
            ?.takeIf { it.isNotBlank() }
            ?: Regex("(?im)^\\s*PresharedKey\\s*=\\s*(\\S+)")
                .find(config.raw)?.groupValues?.get(1)
    private val preshared = b64(rawPreshared)

    @Volatile private var transport: WgTransport? = null
    @Volatile private var previousTransport: WgTransport? = null
    /** When the current / previous keypair was installed.
     *  The previous keypair EXPIRES at its own
     *  REJECT_AFTER_MS age (WireGuard spec); it used to be
     *  kept and tried forever. */
    @Volatile private var transportCreatedMs = 0L
    @Volatile private var previousTransportExpiresMs = 0L
    /** Serializes handshake initiation/response handling.
     *  sendHandshake is called from the connect thread, the
     *  runLoop timers, the TUN send thread and the cookie
     *  path; without the lock two initiators raced and the
     *  response was matched against whichever overwrote
     *  [initiator] last. */
    private val handshakeLock = Any()
    private var initiator: WgInitiator? = null
    @Volatile private var lastSendMs = 0L
    @Volatile private var lastDataSendMs = 0L
    @Volatile private var lastReceiveMs = 0L
    @Volatile private var lastHandshakeMs = 0L
    @Volatile private var handshakeSentMs = 0L
    /** Retransmit delay for the outstanding handshake:
     *  REKEY_TIMEOUT + random 0..333ms jitter (reference
     *  WireGuard behaviour; a fixed 5.000s cadence is a
     *  DPI fingerprint and synchronises retries). */
    @Volatile private var nextRetryDelayMs: Long =
        handshakeRetryMs
    @Volatile private var awaitingResponse = false

    /** Stage-log diagnostics for the current handshake
     *  episode (one connect, or one rekey): how many
     *  initiations went out, when the episode started, and
     *  what came back. A silent 24s "connecting…" with no
     *  Log-tab line (A17, 2026-12-23) is what these exist
     *  to prevent. Counts only — never keys or packet
     *  contents. */
    @Volatile private var handshakeAttempts = 0
    @Volatile private var episodeStartMs = 0L
    @Volatile private var invalidPacketsThisEpisode = 0
    @Volatile private var invalidResponsesThisEpisode = 0
    @Volatile private var cookiesThisEpisode = 0
    @Volatile private var invalidDiagLogsThisEpisode = 0

    private fun resetEpisodeDiag() {
        handshakeAttempts = 0
        episodeStartMs = 0L
        invalidPacketsThisEpisode = 0
        invalidResponsesThisEpisode = 0
        cookiesThisEpisode = 0
        invalidDiagLogsThisEpisode = 0
    }

    private fun fmtSec(ms: Long): String {
        val tenths = ms.coerceAtLeast(0) / 100
        return "${tenths / 10}.${tenths % 10}"
    }

    private fun episodeElapsedSec(): String =
        if (episodeStartMs == 0L) "0.0"
        else fmtSec(System.currentTimeMillis() - episodeStartMs)

    /** Invalid/unrelated packet log, capped per episode:
     *  anyone can spray UDP at the socket, and an uncapped
     *  line per packet would flood the Log tab. The count
     *  still lands in the timeout reason. */
    private fun logInvalidPacket(what: String) {
        if (invalidDiagLogsThisEpisode >=
            MAX_INVALID_PACKET_LOGS) return
        invalidDiagLogsThisEpisode++
        log("AmneziaWG: $what (t=${episodeElapsedSec()}s)")
    }

    private val keepaliveSec: Int =
        (config.params["persistentKeepalive"]?.toIntOrNull()
            ?: Regex("(?im)^\\s*PersistentKeepalive\\s*=\\s*(\\d+)")
                .find(config.raw)?.groupValues?.get(1)?.toIntOrNull()
            ?: 0).coerceIn(0, 3600)

    private var savedCookie: Pair<ByteArray, Long>? = null
    /** Cookie-resend rate limit state. A cookie reply is
     *  craftable by anyone who saw our initiation (the
     *  cookie key derives from the peer's PUBLIC key and
     *  the AAD is our mac1, both on the wire), so every
     *  valid-looking cookie used to trigger a full
     *  I-train + junk train + initiation (~164KB at max
     *  Jc/Jmax) with no bound — a 64-byte packet bought
     *  three orders of magnitude of outbound traffic, as
     *  fast as the attacker could send. Cookie retries
     *  are now initiation-only (no I/junk), at most one
     *  per [COOKIE_RESEND_MIN_MS], capped per handshake
     *  episode; the cookie itself is still saved, so the
     *  normal 5s retransmit carries mac2 either way. */
    private var lastCookieResendMs = 0L
    private var cookieResendsThisEpisode = 0

    fun connect(timeoutMs: Int = CONNECT_TIMEOUT_MS) {
        require(staticPriv.size == 32) {
            "کلید خصوصی AmneziaWG تو کانفیگ نیست" }
        require(peerPub.size == 32) {
            "کلید عمومی سرور AmneziaWG تو کانفیگ نیست" }
        // Present-but-invalid PSK is an explicit config
        // error, never silently treated as no-PSK (which
        // guarantees the server drops every handshake and
        // looks like a dead server).
        if (!rawPreshared.isNullOrBlank() &&
            preshared.size != 32)
            throw IllegalStateException(
                "کلید اشتراکی (PresharedKey) AmneziaWG تو " +
                    "کانفیگ خرابه؛ باید ۳۲ بایت base64 باشه")
        awg.validate()?.let { throw IllegalStateException(it) }
        // WARP node built by an old version without the
        // client_id reserved bytes: Cloudflare handshakes
        // but passes no data, which looked like a dead
        // server. Name it and point at regeneration
        // (new nodes carry reserved by default).
        if (config.isWarpGenerated && awg.reserved == null)
            throw IllegalStateException(
                "این سرور WARP قدیمیه و client_id نداره؛ " +
                    "بدون اون ترافیک رد نمی‌شه. از بخش WARP " +
                    "دوباره سرور بساز.")
        if (awg.unsupportedParams.isNotEmpty())
            log("AmneziaWG: این پارامترها پشتیبانی نمی‌شن و " +
                "نادیده گرفته شدن: " +
                awg.unsupportedParams.joinToString("، "))
        // Address is mandatory and AllowedIPs must parse:
        // fail here, before the handshake, with the real
        // reason instead of inventing 172.16.0.2/32 after a
        // successful handshake or silently dropping routes.
        parsedIpConfig = ipConfig()
        try {
            connectInner(timeoutMs)
        } catch (e: Exception) {
            close()
            throw e
        }
    }

    private fun connectInner(timeoutMs: Int) {
        // Deadline starts before DNS: a filtered resolver
        // used to block far past timeoutMs.
        val startMs = System.currentTimeMillis()
        val deadline = startMs + timeoutMs
        resetEpisodeDiag()
        var packetsReceived = 0
        log("AmneziaWG: شروع اتصال به ${config.host}:" +
            "${config.port} (تایم‌اوت ${fmtSec(timeoutMs.toLong())}s)")
        if (fakeTransport == null) {
            log("AmneziaWG: در حال حل آدرس ${config.host} …")
            val dnsStartMs = System.currentTimeMillis()
            val addr = try {
                resolveEndpoint()
            } catch (e: Exception) {
                log("AmneziaWG: حل آدرس سرور نشد بعد از " +
                    "${System.currentTimeMillis() - dnsStartMs}ms: " +
                    (e.message ?: e.javaClass.simpleName))
                throw e
            }
            // Resolved IP masked: the Log tab gets shared
            // in bug reports, the full server IP does not
            // need to ride along.
            log("AmneziaWG: آدرس سرور حل شد: " +
                "${maskEndpointIp(addr.hostAddress ?: "")}:" +
                "${config.port} " +
                "(${System.currentTimeMillis() - dnsStartMs}ms)")
            serverAddr = addr
            val sock = DatagramSocket()
            if (!protect(sock)) {
                try { sock.close() } catch (e: Exception) { }
                log("AmneziaWG: سوکت از تونل جدا نشد؛ " +
                    "اتصال لغو شد")
                throw IllegalStateException(
                    "سوکت AmneziaWG از تونل جدا نشد؛ " +
                        "اتصال لغو شد")
            }
            sock.connect(addr, config.port)
            socket = sock
        }
        log("AmneziaWG diag endpoint=${config.host}:" +
            "${config.port} jc=${awg.jc} s1=${awg.s1} " +
            "s2=${awg.s2} h1=${awg.h1} h2=${awg.h2} " +
            "psk=${preshared.size == 32}")
        sendHandshake()
        while (!closed && transport == null) {
            val remaining = deadline - System.currentTimeMillis()
            if (remaining <= 0) {
                val reason = connectTimeoutReason(
                    timeoutMs, packetsReceived)
                log(reason)
                throw IllegalStateException(reason)
            }
            val pkt = receive(minOf(500, remaining.toInt())
                .coerceAtLeast(50))
            if (pkt != null) {
                packetsReceived++
                handlePacket(pkt)
            }
            if (transport == null && !closed &&
                handshakeAttempts >= MAX_CONNECT_ATTEMPTS &&
                System.currentTimeMillis() - handshakeSentMs >=
                nextRetryDelayMs) {
                val reason = connectTimeoutReason(
                    timeoutMs, packetsReceived)
                log(reason)
                throw IllegalStateException(reason)
            }
            if (transport == null && !closed &&
                System.currentTimeMillis() - handshakeSentMs >=
                nextRetryDelayMs && remaining > 1000) {
                log("AmneziaWG: هنوز پاسخ هندشیک نیامده " +
                    "(تلاش $handshakeAttempts انجام شد، " +
                    "t=${episodeElapsedSec()}s)؛ " +
                    "هندشیک دوباره فرستاده می‌شه")
                sendHandshake()
            }
        }
        if (closed) {
            log("AmneziaWG: اتصال لغو شد (تلاش " +
                "$handshakeAttempts، t=${episodeElapsedSec()}s)")
            throw IllegalStateException("cancelled")
        }
        onIpConfig(parsedIpConfig ?: ipConfig())
        log("AmneziaWG وصل شد (تلاش $handshakeAttempts، " +
            "${fmtSec(System.currentTimeMillis() - startMs)}s)")
    }

    /** Final timeout reason, logged and thrown: attempts,
     *  and whether the server stayed completely silent
     *  (address/port/UDP filtering) or answered with
     *  packets that were not a valid handshake response
     *  (keys or Amnezia parameters mismatch). Keeps the
     *  «جواب نداد» wording the error classifier keys on. */
    private fun connectTimeoutReason(
        timeoutMs: Int, packetsReceived: Int,
    ): String {
        val base = "سرور AmneziaWG جواب نداد؛ تایم‌اوت بعد " +
            "از ${fmtSec(timeoutMs.toLong())}s و " +
            "$handshakeAttempts تلاش؛ "
        return if (packetsReceived == 0) base +
            "هیچ پکتی از سرور نرسید — آدرس/پورت اشتباه، " +
            "سرور خاموش، یا UDP فیلتر/بسته‌ست"
        else base + "$packetsReceived پکت از سرور رسید ولی " +
            "پاسخ معتبر هندشیک نبود (پاسخ نامعتبر: " +
            "$invalidResponsesThisEpisode، پکت نامربوط: " +
            "$invalidPacketsThisEpisode، کوکی: " +
            "$cookiesThisEpisode) — کلیدها یا پارامترهای " +
            "Amnezia (H/S/J) با سرور نمی‌خونه"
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
        // Never encrypt with an expired keypair (age past
        // REJECT_AFTER_MS): the peer has deleted it, so the
        // packet is a black hole and counter/key reuse
        // territory. Drop it; timers rekey or declare dead.
        if (transportCreatedMs != 0L &&
            System.currentTimeMillis() - transportCreatedMs >=
            REJECT_AFTER_MS) return
        if (!awaitingResponse &&
            System.currentTimeMillis() - lastHandshakeMs >=
                REKEY_AFTER_MS) {
            // Stale keys after idle: rekey first; this packet
            // is dropped, TCP/upper layers retransmit.
            sendHandshake()
            return
        }
        // CPA room is bounded by the REAL TUN MTU (the value
        // the service installs, capped at 1380), not the raw
        // config MTU which could claim 9000 and pad every
        // packet into fragmentation. The 16-byte plaintext
        // rounding counts against the room too.
        val padRange = awg.contentPadding
        val extra = if (padRange.last > 0) cpaExtra(
            padRange, packet.size, mtuCached,
            padRange.first + fastRandom.nextInt(
                padRange.last - padRange.first + 1)) else 0
        val framed = t.encryptPacket(
            packet, awg.headerMagic(awg.h4, 4, fastRandom),
            extra, headroom = awg.s4)
        val prefix = awg.prefix(awg.s4, fastRandom)
        prefix.copyInto(framed)
        if (awg.headerProtectionKey != null) {
            // Header protection covers the first 16 bytes after
            // the prefix, in place.
            val body = framed.copyOfRange(awg.s4, awg.s4 + 16)
            awg.applyHeaderProtection(prefix, body, 16)
            body.copyInto(framed, awg.s4)
        }
        send(framed, handshake = false)
        bytesOut += packet.size
        lastSendMs = System.currentTimeMillis()
        lastDataSendMs = lastSendMs
    }

    fun close() {
        closed = true
        synchronized(socketLock) {
            try { socket?.close() } catch (e: Exception) { }
            socket = null
        }
    }

    // ---------- handshake ----------
    private fun sendHandshake(force: Boolean = false,
                              cookieRetry: Boolean = false) {
        synchronized(handshakeLock) {
            if (closed) return
            // Duplicate suppression inside the lock: timers,
            // the TUN thread and the connect loop can all
            // decide to rekey at once; only the first
            // initiation goes out, the rest see a fresh
            // awaitingResponse and stand down. The cookie
            // resend passes force=true (it must go out even
            // though a handshake is outstanding).
            if (!force && awaitingResponse &&
                System.currentTimeMillis() - handshakeSentMs <
                nextRetryDelayMs) return
            sendHandshakeLocked(includeJunk = !cookieRetry)
        }
    }

    private fun sendHandshakeLocked(includeJunk: Boolean = true) {
        // A scheduled (non-cookie) initiation starts a new
        // episode for the cookie-resend cap.
        if (includeJunk) cookieResendsThisEpisode = 0
        // Fresh rekey episode (tunnel up, no handshake
        // outstanding): restart the stage-log counters so
        // attempts read 1, 2, … per episode. Connect resets
        // in connectInner; retries and cookie resends have
        // awaitingResponse set and keep counting.
        if (transport != null && !awaitingResponse)
            resetEpisodeDiag()
        val staticPub = X25519.publicFromPrivate(staticPriv)
        val init = WgInitiator(
            staticPriv, staticPub, peerPub,
            if (preshared.size == 32) preshared else ByteArray(32),
            random)
        savedCookie?.let { (cookie, atMs) ->
            init.importCookie(cookie, atMs) }
        initiator = init
        inHandshakeSend = true
        try {
            // I1-I5 signature packets, then junk train, then
            // init. Cookie retries skip both trains: they
            // are attacker-triggerable, and the server that
            // asked for a cookie only needs the initiation
            // with mac2.
            for (tpl in if (includeJunk) awg.iPackets
                else emptyList()) {
                val pkt = awg.renderCps(tpl, fastRandom)
                if (pkt.isNotEmpty()) send(pkt, handshake = true)
            }
            val jmin = awg.jmin
            val jmax = maxOf(jmin, awg.jmax)
            repeat(if (includeJunk) awg.jc else 0) {
                val size = if (jmax > jmin)
                    jmin + fastRandom.nextInt(jmax - jmin + 1)
                    else jmin
                if (size > 0) send(ByteArray(size).also {
                    fastRandom.nextBytes(it) }, handshake = true)
            }
            val msg = init.buildInitiation(
                awg.headerMagic(awg.h1, 1, fastRandom))
            val prefix = awg.prefix(awg.s1, fastRandom)
            awg.applyHeaderProtection(prefix, msg, msg.size)
            send(prefix + msg, handshake = true)
        } finally {
            inHandshakeSend = false
        }
        handshakeSentMs = System.currentTimeMillis()
        nextRetryDelayMs = handshakeRetryMs +
            handshakeJitterMs(handshakeRetryMs, fastRandom)
        awaitingResponse = true
        lastSendMs = handshakeSentMs
        handshakeAttempts++
        if (handshakeAttempts == 1)
            episodeStartMs = handshakeSentMs
        log("AmneziaWG: هندشیک فرستاده شد (تلاش " +
            "$handshakeAttempts، t=${episodeElapsedSec()}s" +
            (if (includeJunk) "" else "، با کوکی سرور") + ")")
    }

    private fun handlePacket(pkt: ByteArray) {
        // Set when the packet is handshake-shaped (response
        // or cookie magic/size match) but fails validation;
        // logged at the fallthrough below so a packet that
        // still decrypts as transport data is not mislabelled.
        var diagInvalid: String? = null
        // Handshake response / cookie handling is serialized
        // with sendHandshake: the initiator a response is
        // matched against cannot be swapped mid-check.
        synchronized(handshakeLock) {
            // Response?
            if (awaitingResponse) stripAndUnprotect(
                    pkt, awg.s2, awg.h2, 2, 92)?.let { resp ->
                val keys = initiator?.processResponse(resp)
                if (keys != null) {
                    val now = System.currentTimeMillis()
                    // Previous keypair keeps its OWN expiry:
                    // installed + REJECT_AFTER_MS, not
                    // "whenever the next rekey happens".
                    previousTransport = transport
                    previousTransportExpiresMs =
                        if (transport != null &&
                            transportCreatedMs != 0L)
                            transportCreatedMs + REJECT_AFTER_MS
                        else 0L
                    transport = WgTransport(keys)
                    transportCreatedMs = now
                    awaitingResponse = false
                    cookieResendsThisEpisode = 0
                    // Initiator is spent once the response is
                    // consumed; retaining it kept ephemeral
                    // state alive and let a late cookie reply
                    // match a dead initiation.
                    initiator = null
                    lastHandshakeMs = now
                    lastReceiveMs = now
                    log("AmneziaWG: پاسخ هندشیک سرور رسید و " +
                        "معتبر بود (تلاش $handshakeAttempts، " +
                        "t=${episodeElapsedSec()}s)")
                    // Spec: initiator sends a keepalive first
                    // so the responder can confirm the session.
                    sendKeepalive()
                    return
                }
                // Response-shaped but rejected (sender index,
                // mac1 or AEAD): keys/params mismatch, not a
                // silent server. Counted for the timeout
                // reason, logged at the fallthrough.
                diagInvalid = "response"
            }
            // Cookie reply? Only while a response is actually
            // outstanding; at any other time it is stray or
            // replayed and must not trigger a resend.
            if (awaitingResponse) stripAndUnprotect(
                    pkt, awg.s3, awg.h3, 3, 64)?.let { cookie ->
                if (initiator?.processCookieReply(cookie)
                        == true) {
                    cookiesThisEpisode++
                    savedCookie = initiator?.exportCookieWithTime()
                    val now = System.currentTimeMillis()
                    if (!cookieResendAllowed(now,
                            lastCookieResendMs,
                            cookieResendsThisEpisode)) {
                        // Rate-limited/capped: the cookie is
                        // saved above, so the scheduled
                        // retransmit still carries mac2.
                        // No train leaves on an attacker's
                        // schedule.
                        log("AmneziaWG: کوکی سرور رسید ولی " +
                            "تلاش دوباره محدود شد " +
                            "(t=${episodeElapsedSec()}s)")
                        return
                    }
                    lastCookieResendMs = now
                    cookieResendsThisEpisode++
                    log("AmneziaWG: کوکی سرور رسید، هندشیک با " +
                        "کوکی دوباره فرستاده می‌شه " +
                        "(t=${episodeElapsedSec()}s)")
                    // Initiation-only resend with mac2,
                    // cookie carried to the new initiator.
                    // force: a handshake is outstanding by
                    // definition here. (Reentrant: same
                    // thread, same lock.)
                    sendHandshake(force = true,
                        cookieRetry = true)
                    return
                }
                if (diagInvalid == null) diagInvalid = "cookie"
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
            if (awg.magicMatches(header, awg.h4, 4)) {
                // Expired previous keypair is dropped, not
                // tried: after REJECT_AFTER_MS the peer has
                // deleted it and accepting it extends the
                // replay/key lifetime past the spec bound.
                if (previousTransport != null &&
                    isPreviousTransportExpired(
                        previousTransportExpiresMs,
                        System.currentTimeMillis())) {
                    previousTransport = null
                    previousTransportExpiresMs = 0L
                }
                for (t in listOfNotNull(transport,
                        previousTransport)) {
                    val plain = t.decryptPacket(pkt, awg.s4)
                    if (plain != null) {
                        if (plain.isEmpty()) {
                            lastReceiveMs =
                                System.currentTimeMillis()
                            return
                        }
                        // Cryptokey routing inbound: a packet
                        // whose source is outside AllowedIPs
                        // is dropped, not delivered to the TUN
                        // (spoofed-source injection through a
                        // compromised/misrouted peer).
                        val allowed = parsedIpConfig?.allowedIps
                            ?: runCatching { ipConfig().allowedIps }
                                .getOrElse {
                                    listOf("0.0.0.0" to 0) }
                        if (!sourceAllowed(plain, allowed))
                            return
                        lastReceiveMs = System.currentTimeMillis()
                        bytesIn += plain.size
                        onIpPacket(plain)
                        return
                    }
                }
            }
        }
        // Anything else is dropped. While a handshake is
        // outstanding it is still diagnostic gold — the
        // difference between "server silent" and "server
        // answering garbage" — so count it and log (capped)
        // instead of the old silent drop. Unrelated packets
        // are only logged before the tunnel is up: during a
        // rekey they are usually just data that failed
        // decrypt under the old keypair.
        if (awaitingResponse) {
            when (diagInvalid) {
                "response" -> {
                    invalidResponsesThisEpisode++
                    logInvalidPacket("پاسخ هندشیک رسید ولی " +
                        "معتبر نبود (کلیدها/پارامترها نمی‌خونه)")
                }
                "cookie" -> {
                    invalidPacketsThisEpisode++
                    logInvalidPacket("پکت کوکی رسید ولی معتبر نبود")
                }
                else -> if (transport == null) {
                    invalidPacketsThisEpisode++
                    logInvalidPacket("پکت نامربوط رسید " +
                        "(${pkt.size} بایت) و نادیده گرفته شد")
                }
            }
        }
    }

    /** Strip S prefix, undo header protection, validate magic
     *  range and fixed size. Tail bytes past the fixed size
     *  are ignored for HANDSHAKE messages only; transport
     *  trailers cannot be tolerated (AEAD), which is why
     *  RandomTrailers configs are refused in validate(). */
    private fun stripAndUnprotect(pkt: ByteArray, s: Int,
                                  range: LongRange, type: Long,
                                  fixedSize: Int): ByteArray? {
        if (pkt.size < s + fixedSize) return null
        val body = pkt.copyOfRange(s, s + fixedSize)
        awg.applyHeaderProtection(pkt.copyOf(s), body, fixedSize)
        return if (awg.magicMatches(readMagic(body), range, type))
            body else null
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
            ByteArray(0),
            awg.headerMagic(awg.h4, 4, fastRandom),
            headroom = awg.s4)
        val prefix = awg.prefix(awg.s4, fastRandom)
        prefix.copyInto(framed)
        if (awg.headerProtectionKey != null) {
            val body = framed.copyOfRange(awg.s4, awg.s4 + 16)
            awg.applyHeaderProtection(prefix, body, 16)
            body.copyInto(framed, awg.s4)
        }
        // Keepalive: retry-once semantics like handshake
        // packets; a failure here must not recursively start
        // a rekey from inside handlePacket's lock.
        send(framed, handshake = true)
        lastSendMs = System.currentTimeMillis()
    }

    private fun timers() {
        val now = System.currentTimeMillis()
        if (previousTransport != null &&
            isPreviousTransportExpired(
                previousTransportExpiresMs, now)) {
            previousTransport = null
            previousTransportExpiresMs = 0L
        }
        // Silence alone is NOT death: an idle WireGuard tunnel
        // legitimately receives nothing for hours (keepalives
        // are not acked). The old check killed every idle
        // AmneziaWG tunnel after 180s. Death is declared only
        // via the rekey budget below: we asked for a new
        // handshake and the peer never answered.
        if (transport != null && !awaitingResponse &&
            lastDataSendMs > lastReceiveMs &&
            now - lastDataSendMs >= 15_000 &&
            now - lastHandshakeMs >= 15_000) {
            // Data went out, nothing came back for 15s:
            // probe with a fresh handshake (wireguard-go
            // behaviour) instead of blackholing until the
            // 120s rekey age.
            sendHandshake()
            return
        }
        if (awaitingResponse &&
            now - handshakeSentMs >= nextRetryDelayMs) {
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
        // waking the radio every 120s (battery). "In use" is
        // DATA sent, not any send: keepalives refresh
        // lastSendMs every keepaliveSec, so with a short
        // keepalive an idle tunnel looked permanently busy
        // and rekeyed on schedule forever.
        if (transport != null && !awaitingResponse &&
            rekeyDue(now, lastHandshakeMs, lastDataSendMs)) {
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
    /** The MTU the TUN actually gets (service cap 1380):
     *  CPA room and WgIpConfig both use this, never a raw
     *  config value the TUN will not have. */
    private fun ipConfigMtu(): Int =
        (config.params["mtu"]?.toIntOrNull()
            ?: Regex("(?im)^\\s*MTU\\s*=\\s*(\\d+)")
                .find(config.raw)?.groupValues?.get(1)?.toIntOrNull()
            ?: 1280).coerceIn(576, 1380)

    private fun ipConfig(): WgIpConfig {
        // Strict entry parsing: an invalid Address/AllowedIPs
        // entry is an explicit config error naming the entry,
        // never silently dropped (a dropped AllowedIPs entry
        // quietly reroutes that range outside the tunnel).
        fun parseList(raw: String?, field: String,
                      normalize: Boolean):
                List<Pair<String, Int>> =
            (raw ?: "").split(',').map { it.trim() }
                .filter { it.isNotEmpty() }.map { entry ->
                    val parts = entry.split('/')
                    if (parts.size > 2) throw IllegalStateException(
                        "$field تو کانفیگ AmneziaWG نامعتبره: $entry")
                    val ip = parts[0].trim()
                    val is6 = ':' in ip
                    val prefix = if (parts.size == 2)
                        parts[1].trim().toIntOrNull()
                            ?: throw IllegalStateException(
                                "$field تو کانفیگ AmneziaWG " +
                                    "نامعتبره: $entry")
                        else if (is6) 128 else 32
                    val parsed = if (is6)
                        Cidr.parse6("$ip/$prefix")
                        else Cidr.parse("$ip/$prefix")
                    if (parsed == null) throw IllegalStateException(
                        "$field تو کانفیگ AmneziaWG نامعتبره: $entry")
                    if (!normalize) ip to prefix
                    else if (is6) {
                        val (net, pfx) =
                            Cidr.parse6("$ip/$prefix")!!
                        Cidr.format6(net, pfx)
                            .substringBefore('/') to pfx
                    } else {
                        val (net, pfx) =
                            Cidr.parse("$ip/$prefix")!!
                        Cidr.format(net, pfx)
                            .substringBefore('/') to pfx
                    }
                }
        fun rawKv(key: String): String? =
            Regex("(?im)^\\s*$key\\s*=\\s*(.+)$")
                .find(config.raw)?.groupValues?.get(1)?.trim()
        val addressRaw = config.params["address"]
            ?.takeIf { it.isNotBlank() } ?: rawKv("Address")
        // Address is mandatory: inventing 172.16.0.2/32 made a
        // broken config handshake "successfully" and then
        // blackhole (server cryptokey table has no such IP).
        if (addressRaw.isNullOrBlank())
            throw IllegalStateException(
                "Address تو کانفیگ AmneziaWG نیست؛ " +
                    "کانفیگ کامل رو اد کن")
        val addresses = parseList(addressRaw, "Address",
            normalize = false)
        if (addresses.isEmpty()) throw IllegalStateException(
            "Address تو کانفیگ AmneziaWG نیست؛ کانفیگ کامل رو اد کن")
        // DNS entries strictly validated as IPs (see
        // parseDns): "999.999.999.999" and "1:2" used to
        // pass the shape filter and poison the route plan.
        val dns = parseDns(
            config.params["dns"]?.takeIf { it.isNotBlank() }
                ?: rawKv("DNS") ?: "")
        val allowedRaw = (config.params["allowedIps"]
            ?: config.params["allowedIPs"]
            ?: config.params["allowedips"])
            ?.takeIf { it.isNotBlank() }
            ?: rawKv("AllowedIPs")
        val allowed = if (allowedRaw.isNullOrBlank())
            listOf("0.0.0.0" to 0) +
                if (addresses.any { ':' in it.first })
                    listOf("::" to 0) else emptyList()
            else parseList(allowedRaw, "AllowedIPs",
                normalize = true).ifEmpty {
                throw IllegalStateException(
                    "AllowedIPs تو کانفیگ AmneziaWG خالیه") }
        return WgIpConfig(addresses, dns, ipConfigMtu(), allowed)
    }

    // ---------- transport ----------
    private fun sendRaw(packet: ByteArray) {
        val sock = socket ?: return
        // Address-less send on the connected socket: the
        // old two-volatile-read shape (socket + serverAddr)
        // could pair a new socket with the old address
        // during reopen and throw IllegalArgumentException
        // (address mismatch), killing the tunnel on exactly
        // the handover reopen exists for.
        sock.send(DatagramPacket(packet, packet.size))
    }

    /** Fresh socket + re-resolve + protect after a network
     *  change. The old connected UDP socket is bound to the
     *  dead network/route: sends fail with ENETUNREACH and
     *  receives never arrive, which used to kill the tunnel
     *  on every Wi-Fi/mobile handover. */
    @Volatile private var lastReopenMs = 0L

    /** Endpoint resolution with private/loopback
     *  rejection: poisoned DNS returning 127.0.0.1 or a
     *  LAN address used to spray junk+handshake at the
     *  local network. A config whose host is itself a
     *  private IP literal is the user's explicit choice
     *  and stays allowed. */
    private fun resolveEndpoint(): InetAddress {
        val addr = L2tpClient.resolveIpv4First(config.host)
        val hostIsLiteral = config.host.all {
            it.isDigit() || it == '.' }
        if (!hostIsLiteral && (addr.isLoopbackAddress ||
                addr.isSiteLocalAddress ||
                addr.isLinkLocalAddress))
            throw IllegalStateException(
                "آدرس سرور AmneziaWG به IP خصوصی رسید؛ " +
                    "DNS مشکوکه، اتصال لغو شد")
        return addr
    }

    private fun reopenSocket(): Boolean {
        if (fakeTransport != null || closed) return false
        // Rate limit: every data-packet IOException used
        // to trigger reopen+DNS+full handshake train with
        // no backoff (per-packet storm on a dead endpoint).
        val now = System.currentTimeMillis()
        if (now - lastReopenMs < 3_000) return false
        lastReopenMs = now
        // Resolve OUTSIDE socketLock: DNS under the lock
        // blocked close()/disconnect for the whole
        // filtered-DNS timeout.
        val addr = try { resolveEndpoint() }
            catch (e: Exception) {
                log("AmneziaWG: سوکت تازه ساخته نشد: " +
                    (e.message ?: e.javaClass.simpleName))
                return false
            }
        synchronized(socketLock) {
            if (closed) return false
            return try {
                val sock = DatagramSocket()
                if (!protect(sock)) {
                    try { sock.close() }
                    catch (e: Exception) { }
                    log("AmneziaWG: سوکت تازه از تونل " +
                        "جدا نشد")
                    return false
                }
                sock.connect(addr, config.port)
                val old = socket
                socket = sock
                serverAddr = addr
                try { old?.close() } catch (e: Exception) { }
                true
            } catch (e: Exception) {
                log("AmneziaWG: سوکت تازه ساخته نشد: " +
                    (e.message ?: e.javaClass.simpleName))
                false
            }
        }
    }

    private fun send(packet: ByteArray, handshake: Boolean) {
        val fake = fakeTransport
        if (fake != null) { fake.first(packet); return }
        try {
            sendRaw(packet)
        } catch (e: Exception) {
            if (e !is java.io.IOException &&
                e !is IllegalArgumentException) throw e
            // Transient send failure (network change): fresh
            // socket + re-resolve, then handshake packets are
            // retried once on it; data packets are dropped and
            // a fresh handshake re-establishes the endpoint
            // instead of the pump thread dying with the error.
            if (closed) return
            log("AmneziaWG: ارسال نشد، سوکت تازه و هندشیک تازه")
            if (!reopenSocket()) return
            if (handshake) {
                try { sendRaw(packet) }
                catch (ignored: java.io.IOException) { }
            } else if (!inHandshakeSend) {
                sendHandshake(force = true)
            }
        }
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
        } catch (e: java.net.SocketException) {
            // Socket died under us (network change, or our own
            // reopen from the send thread closed it). If it was
            // already swapped, just report timeout; otherwise
            // reopen + fresh handshake and keep the loop alive
            // instead of declaring the tunnel dead.
            if (closed || socket !== sock) return null
            log("AmneziaWG: سوکت قطع شد، سوکت تازه و هندشیک تازه")
            if (reopenSocket() && !inHandshakeSend)
                sendHandshake(force = true)
            null
        }
    }

    /** Same normalisation import and the ping probe accept
     *  (url-safe alphabet, missing padding): the strict
     *  decoder rejected keys the probe had just validated,
     *  so test said alive and connect said "key missing"
     *  for the same config. */
    private fun b64(s: String?): ByteArray = try {
        val norm = (s ?: "").trim()
            .replace('-', '+').replace('_', '/')
        if (norm.isEmpty()) ByteArray(0)
        else Base64.getDecoder().decode(
            norm + "=".repeat((4 - norm.length % 4) % 4))
    } catch (e: Exception) { ByteArray(0) }

    companion object {
        /** Rekey-age + recently-sent-DATA check for timers().
         *  lastDataSendMs only (keepalives must not count as
         *  use); 0 = no data ever sent = idle. */
        internal fun rekeyDue(nowMs: Long,
                              lastHandshakeMs: Long,
                              lastDataSendMs: Long): Boolean =
            nowMs - lastHandshakeMs >= REKEY_AFTER_MS &&
                lastDataSendMs != 0L &&
                nowMs - lastDataSendMs < 15_000

        /**
         * Strict DNS list validation. An IP-shaped entry
         * (digits/dots only, or containing ':') must be a
         * real IPv4/IPv6 address — 999.999.999.999 and 1:2
         * are config errors (Persian), never silently kept
         * or dropped. A search-domain entry (wg-quick
         * allows them in DNS=) is not an IP and is dropped
         * as before; it cannot poison the route plan.
         * A /prefix suffix is stripped after validating it.
         */
        internal fun parseDns(raw: String): List<String> {
            val out = mutableListOf<String>()
            for (entry in raw.split(',')
                .map { it.trim() }.filter { it.isNotEmpty() }) {
                val bare = entry.substringBefore('/')
                val prefix = entry.substringAfter('/', "")
                val ipShaped = ':' in bare ||
                    bare.all { it.isDigit() || it == '.' }
                if (!ipShaped) continue // search domain
                val valid = if (':' in bare)
                    Cidr.parse6("$bare/128") != null &&
                        (prefix.isEmpty() ||
                            prefix.toIntOrNull()
                                ?.takeIf { it in 0..128 } != null)
                    else Cidr.parse("$bare/32") != null &&
                        (prefix.isEmpty() ||
                            prefix.toIntOrNull()
                                ?.takeIf { it in 0..32 } != null)
                if (!valid) throw IllegalStateException(
                    "DNS تو کانفیگ AmneziaWG نامعتبره: $entry؛ " +
                        "آدرس آی‌پی درست بذار")
                out += bare
            }
            return out.distinct()
        }

        /** Previous-keypair expiry check (spec
         *  REJECT_AFTER_TIME from its installation). */
        internal fun isPreviousTransportExpired(
            expiresMs: Long, nowMs: Long): Boolean =
            expiresMs != 0L && nowMs >= expiresMs

        /** CPA extra padding bounded by the real TUN MTU:
         *  plaintext (rounded up to 16) + extra must fit the
         *  MTU the TUN was actually built with. */
        internal fun cpaExtra(padRange: IntRange,
                              packetSize: Int, tunMtu: Int,
                              chosen: Int): Int {
            if (padRange.last <= 0) return 0
            val plainBase = (packetSize + 15) / 16 * 16
            val room = (tunMtu - plainBase).coerceAtLeast(0)
            return chosen.coerceIn(padRange.first, padRange.last)
                .coerceAtMost(room)
        }

        /** Inbound cryptokey routing: source address of [packet]
         *  must fall inside one of the peer's AllowedIPs. */
        internal fun sourceAllowed(packet: ByteArray,
                allowed: List<Pair<String, Int>>): Boolean {
            if (packet.isEmpty()) return false
            return when ((packet[0].toInt() ushr 4) and 0xf) {
                4 -> {
                    if (packet.size < 20) return false
                    var src = 0L
                    for (i in 12 until 16)
                        src = (src shl 8) or
                            (packet[i].toLong() and 0xff)
                    allowed.any { (ip, prefix) ->
                        ':' !in ip && prefix in 0..32 &&
                            Cidr.parse("$ip/$prefix")?.let {
                                (net, _) ->
                                prefix == 0 ||
                                    (src ushr (32 - prefix)) ==
                                        (net ushr (32 - prefix))
                            } == true
                    }
                }
                6 -> {
                    if (packet.size < 40) return false
                    val src = java.math.BigInteger(
                        1, packet.copyOfRange(8, 24))
                    allowed.any { (ip, prefix) ->
                        ':' in ip && prefix in 0..128 &&
                            Cidr.parse6("$ip/$prefix")?.let {
                                (net, _) ->
                                prefix == 0 ||
                                    src.shiftRight(128 - prefix) ==
                                        net.shiftRight(128 - prefix)
                            } == true
                    }
                }
                else -> false
            }
        }

        /** Cookie-retry bounds: see lastCookieResendMs. */
        const val COOKIE_RESEND_MIN_MS = 1_500L
        const val COOKIE_RESEND_MAX_PER_EPISODE = 3

        internal fun cookieResendAllowed(
            nowMs: Long, lastResendMs: Long,
            resendsThisEpisode: Int,
        ): Boolean =
            resendsThisEpisode < COOKIE_RESEND_MAX_PER_EPISODE &&
                (lastResendMs == 0L ||
                    nowMs - lastResendMs >= COOKIE_RESEND_MIN_MS)

        const val REKEY_TIMEOUT_MS = 5_000L
        /** Connect budget near the reference: ~100s /
         *  20 handshake attempts (5s + jitter each).
         *  User cancel stays immediate: close() closes
         *  the socket and the connect loop checks
         *  [closed] every receive slice (<=500ms). */
        const val CONNECT_TIMEOUT_MS = 100_000
        const val MAX_CONNECT_ATTEMPTS = 20
        const val MAX_JITTER_MS = 333L

        /** Random 0..333ms retransmit jitter, scaled
         *  down for the small retry intervals tests use
         *  so timing tests stay deterministic-ish. */
        internal fun handshakeJitterMs(
            retryMs: Long,
            random: java.util.Random,
        ): Long {
            val cap = minOf(MAX_JITTER_MS, retryMs / 15)
            return if (cap <= 0) 0
                else random.nextInt(cap.toInt() + 1).toLong()
        }
        const val REKEY_AFTER_MS = 120_000L
        const val REJECT_AFTER_MS = 180_000L

        /** Detailed invalid-packet log lines per handshake
         *  episode; further packets only bump the counter
         *  reported in the timeout reason. */
        const val MAX_INVALID_PACKET_LOGS = 5

        /** Resolved endpoint IP for the stage log, masked:
         *  IPv4 keeps two octets, IPv6 the first group,
         *  anything else collapses to "*". Enough to see
         *  DNS landed somewhere sane, not enough to leak
         *  the server address into a shared log. */
        internal fun maskEndpointIp(ip: String): String {
            val v4 = ip.split('.')
            if (v4.size == 4 && v4.all {
                    val n = it.toIntOrNull()
                    n != null && n in 0..255 })
                return "${v4[0]}.${v4[1]}.*.*"
            if (':' in ip) return ip.substringBefore(':') + ":*"
            return "*"
        }
    }
}
