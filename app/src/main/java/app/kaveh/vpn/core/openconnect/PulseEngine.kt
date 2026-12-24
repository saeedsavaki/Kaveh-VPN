package app.kaveh.vpn.core.openconnect

import app.kaveh.vpn.core.Cidr

import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.security.MessageDigest
import java.security.cert.CertificateException
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLException
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Pulse Connect Secure (Ivanti) engine: IF-T/TLS + Expanded Juniper EAP AVP auth,
 * type-1 config, raw-IP data (IF-T type 4) over the same TLS connection.
 *
 * Implemented from /tmp/oc-pulse-f5.md (OpenConnect pulse.c behaviour summary).
 *
 * HONEST GAPS / DECISIONS (do not remove without re-verifying):
 * - ESP/UDP is NOT implemented: the spec lacks ESP alg numeric IDs, HMAC truncation,
 *   probe/NAT-keepalive format and next-header values ("MUST VERIFY from esp.c").
 *   Guessing would produce a broken or insecure data plane, so this is TLS-only.
 *   ESP config packets (signature 0x21202400) are logged and ignored; no ESP-enable
 *   is sent. Unproven against a real server that insists on an ESP reply.
 * - EAP-TTLS / EAP-TLS (client-certificate branch) is detected and rejected with a
 *   clear Persian error. Nested TLS via SSLEngine is not implemented.
 * - Host Checker/TNCC, SAML/browser SSO, push MFA: not supported (same as upstream).
 * - No understood Pulse DPD exists upstream; keepalive here is best-effort only:
 *   SO_KEEPALIVE plus a silence heuristic (default 240 s) after which the tunnel is
 *   declared dead. No DPD packet is invented.
 * - Cookie reconnect is not exposed: OcCredentials has no cookie field, so every
 *   connect() re-authenticates with credentials. The issued cookie (AVP 0xd53) is
 *   kept in memory only, never logged, and only used to recognise auth success.
 * - authenticate() performs auth + config read, then logs out. It never
 *   submits an OTP/secondary/GTC code (fails OTP_REQUIRED instead, so a
 *   ping test cannot burn the code); it may replace an existing session.
 * - Existing-session AVP (0xd65): there is no UI callback in the contract, so the
 *   first existing session is selected for closure automatically and logged.
 * - Realm choice: creds.authGroup selects the realm; if empty and several realms
 *   are offered, the first is chosen and logged. If authGroup is set but not
 *   offered, auth fails instead of silently using another realm.
 * - User-Agent defaults to a recent Pulse client string (upstream does the same to
 *   get full IPv6); this can make some servers demand EAP-TTLS/certificates.
 *   Override via the internal constructor parameter if that bites.
 * - OcIpConfig.netmask6 is emitted as an IPv6 address-form netmask (parallel to the
 *   dotted IPv4 netmask), splitIncludes/splitExcludes as CIDR strings "addr/prefix".
 *   The contract does not pin these formats down; integrator must confirm.
 * - IF-T sequence starts at 0 and increments per sent packet (assumed; servers are
 *   not known to validate it strictly). AVP strings are sent without NUL terminator.
 * - HTTP upgrade redirects are not followed; pass a host with path
 *   ("vpn.example.com/realm") or the internal urlPath parameter if the gateway
 *   requires a specific URL path.
 *
 * Security: protectSocket() is fail-closed and called before connect() on the
 * default TLS path. Credentials, OTP, cookie and session ids are never logged.
 * Password/OTP submissions are capped to avoid account lockout from retry loops.
 */
class PulseEngine(
    host: String,
    port: Int,
    creds: OcCredentials,
    cb: OcCallbacks,
    /** Returns an UNCONNECTED socket; engine protects, connects and (for SSLSocket) handshakes. */
    internal val socketFactory: () -> Socket = { SSLSocketFactory.getDefault().createSocket() },
    internal val userAgent: String = DEFAULT_USER_AGENT,
    internal val clientHostName: String = "kaveh",
    internal val urlPath: String? = null,
    internal val silenceTimeoutMs: Long = 240_000,
) : OcEngine(host, port, creds, cb) {

    companion object {
        const val DEFAULT_USER_AGENT = "Pulse-Secure/22.2.1.1295"
        private const val MAX_AUTH_ROUNDS = 24
        private const val MAX_PASSWORD_SUBMISSIONS = 2
        // OTP is single-use across secondary-password AND
        // GTC prompts combined.
        private const val MAX_GTC_SUBMISSIONS = 1
        private const val MAX_IDENTITY_SUBMISSIONS = 3
    }

    private val writeLock = Any()
    private val pending = ArrayDeque<PulseWire.IftPacket>()
    // Early DATA before END_OF_CONFIG: separate queue
    // only runLoop drains. Sharing `pending` made
    // readConfig remove+requeue it forever (busy loop,
    // deadline never fired).
    private val earlyData = ArrayDeque<PulseWire.IftPacket>()
    private val explicitClose = AtomicBoolean(false)
    private val byeSent = AtomicBoolean(false)

    @Volatile private var socket: Socket? = null
    @Volatile private var input: BufferedInputStream? = null
    @Volatile private var output: OutputStream? = null
    @Volatile private var authenticated = false
    @Volatile private var tunnelReady = false
    private var seq = 0 // guarded by writeLock

    // Auth state (single-threaded during connect/authenticate).
    private var authCookie: String? = null // bearer credential: never log
    private var uaSent = false
    private var usernameSent = false
    private var passwordSubmissions = 0
    private var primaryPasswordSent = false
    private var gtcSubmissions = 0
    private var identitySubmissions = 0
    private val socketLock = Any()
    @Volatile private var iftReader: PulseWire.IftReader? = null

    private val hostname: String
    private val path: String

    init {
        var h = host.trim()
        h = h.removePrefix("https://").removePrefix("http://")
        val hostPart: String
        val pathPart: String?
        if (h.startsWith("[")) {
            // IPv6 literal, optionally [addr]:port/path.
            val close = h.indexOf(']')
            require(close > 1) { "Pulse host is invalid" }
            hostPart = h.substring(1, close)
            val rest = h.substring(close + 1)
            pathPart = rest.substringAfter('/', "")
                .takeIf { it.isNotEmpty() }?.let { "/$it" }
        } else {
            val slash = h.indexOf('/')
            val hp = if (slash >= 0) h.substring(0, slash) else h
            pathPart = if (slash >= 0) h.substring(slash) else null
            // Bare IPv6 literal (several colons) is the whole host;
            // a single colon is an embedded :port (constructor wins).
            hostPart = if (hp.count { it == ':' } > 1) hp
                else hp.substringBefore(':')
        }
        hostname = hostPart.trim()
        path = OcUtil.requireHttpPath(
            (urlPath ?: pathPart ?: "/").let {
                if (it.startsWith("/")) it else "/$it" })
        require(hostname.isNotEmpty() &&
            hostname.none { it.isWhitespace() || it.code < 0x20 }) {
            "Pulse host is empty" }
    }

    // ------------------------------------------------------------------ API

    override fun authenticate(timeoutMs: Int) {
        val gen = beginAttempt(authOnly = true)
        try {
            doConnect(timeoutMs, gen)
            checkAlive(gen)
            cb.log("Pulse: احراز هویت و دریافت تنظیمات موفق بود (تست ورود)")
        } finally {
            authOnly = false
            closeInternal(sendBye = true)
        }
    }

    override fun connect(timeoutMs: Int) {
        val gen = beginAttempt(authOnly = false)
        try {
            val config = doConnect(timeoutMs, gen)
            checkAlive(gen)
            try {
                cb.onIpConfig(config)
            } catch (t: Throwable) {
                throw if (t is OcException || t is OcAuthException || t is OcCertException) t
                else OcException("ساختن تونل روی گوشی ناموفق بود", t)
            }
            checkAlive(gen)
            tunnelReady = true
            cb.log("Pulse: تونل TLS آماده است (ESP پشتیبانی نمی‌شود، فقط TLS)")
        } catch (t: Throwable) {
            closeInternal(sendBye = authenticated)
            throw t
        }
    }

    override fun runLoop() {
        val sock = socket ?: throw OcException("Pulse: اتصال برقرار نیست")
        if (!tunnelReady) throw OcException("Pulse: تونل آماده نیست")
        var lastRx = System.currentTimeMillis()
        var silenceWarned = false
        try {
            sock.soTimeout = 5_000
            while (!explicitClose.get() && !closed) {
                val pkt = try {
                    nextPacket(drainEarly = true)
                } catch (e: SocketTimeoutException) {
                    // No known Pulse DPD upstream (unverified
                    // against a real server): warn once at
                    // half the silence window so the log
                    // shows the stall before the close.
                    val silentMs =
                        System.currentTimeMillis() - lastRx
                    if (!silenceWarned &&
                        silentMs > silenceTimeoutMs / 2) {
                        silenceWarned = true
                        cb.log("Pulse: ${silentMs / 1000} " +
                            "ثانیه پاسخی از سرور نیومده؛ " +
                            "اگه ادامه بده اتصال بسته می‌شه")
                    }
                    if (silentMs > silenceTimeoutMs) {
                        notifyClosedOnce("اتصال Pulse قطع شد (مدت زیادی پاسخی از سرور نیامد)")
                        return
                    }
                    continue
                }
                lastRx = System.currentTimeMillis()
                silenceWarned = false
                when {
                    pkt.vendorLow24 == PulseWire.VENDOR_JUNIPER && pkt.type == PulseWire.TYPE_DATA -> {
                        if (OcUtil.ipVersion(pkt.payload) != 0) {
                            try { cb.onIpPacket(pkt.payload) }
                            catch (_: Throwable) {}
                        }
                    }
                    pkt.vendorLow24 == PulseWire.VENDOR_JUNIPER && pkt.type == PulseWire.TYPE_BYE -> {
                        notifyClosedOnce("سرور Pulse اتصال را بست")
                        return
                    }
                    pkt.vendorLow24 == PulseWire.VENDOR_JUNIPER && pkt.type == PulseWire.TYPE_CONFIG -> {
                        // ESP rekey in mainloop: TLS-only engine, nothing to do.
                        cb.log("Pulse: بسته تنظیمات/ESP در حین اتصال نادیده گرفته شد (فقط TLS)")
                    }
                    pkt.vendorLow24 == PulseWire.VENDOR_JUNIPER && pkt.type == PulseWire.TYPE_LICENCE -> {
                        // Licence info; upstream (ab)uses it to resend ESP probes. Ignore.
                    }
                    else -> cb.log(
                        "Pulse: بسته ناشناخته نادیده گرفته شد " +
                            "(vendor=0x${pkt.vendor.toString(16)} type=0x${pkt.type.toString(16)})"
                    )
                }
            }
        } catch (t: Throwable) {
            if (!explicitClose.get() && !closed) {
                notifyClosedOnce(
                    when (t) {
                        is EOFException -> "اتصال Pulse قطع شد (سرور بست)"
                        is IOException -> "اتصال Pulse قطع شد (${t.javaClass.simpleName})"
                        else -> "اتصال Pulse قطع شد"
                    }
                )
            }
        } finally {
            closeInternal(sendBye = false)
        }
    }

    override fun sendIpPacket(packet: ByteArray) {
        if (explicitClose.get() || closed || !tunnelReady) return
        if (packet.isEmpty() || packet.size > 65_535 ||
            OcUtil.ipVersion(packet) == 0) return
        try {
            writePacket(PulseWire.VENDOR_JUNIPER, PulseWire.TYPE_DATA, packet)
        } catch (_: Exception) {
            // Drop; never crash the caller's pump.
        }
    }

    override fun close() {
        explicitClose.set(true)
        markClosed()
        closeInternal(sendBye = authenticated)
    }

    // ------------------------------------------------------------- connect

    private fun doConnect(timeoutMs: Int, gen: Int): OcIpConfig {
        check(socket == null) { "PulseEngine is single-use" }
        if (creds.username.isEmpty() || creds.password.isEmpty()) {
            throw OcAuthException("نام کاربری و رمز عبور لازم است")
        }
        val deadline = System.currentTimeMillis() + timeoutMs
        checkAlive(gen)
        openSocket(deadline)
        try {
            checkAlive(gen)
            httpUpgrade(deadline)
            checkAlive(gen)
            negotiateVersion(deadline)
            checkAlive(gen)
            sendClientInfo()
            authenticateEap(deadline)
            checkAlive(gen)
            authenticated = true
            val cfg = readConfig(deadline)
            checkAlive(gen)
            return cfg
        } catch (t: Throwable) {
            if (explicitClose.get() && t !is OcAuthException && t !is OcCertException) {
                throw OcException("اتصال Pulse لغو شد", t)
            }
            throw t
        }
    }

    private fun openSocket(deadline: Long) {
        val sock = socketFactory()
        synchronized(socketLock) {
            if (closed || explicitClose.get()) {
                runCatching { sock.close() }
                throw OcException("اتصال Pulse لغو شد")
            }
            socket = sock
        }
        // Fail-closed: never let traffic leave unprotected.
        if (!cb.protectSocket(sock)) {
            runCatching { sock.close() }
            throw OcException("محافظت از سوکت Pulse ناموفق بود؛ اتصال متوقف شد")
        }
        try {
            sock.tcpNoDelay = true
            runCatching { sock.keepAlive = true }
            val remain = remainingMs(deadline)
            sock.connect(InetSocketAddress(hostname, port), remain)
            if (sock is SSLSocket) {
                val params = sock.sslParameters
                params.endpointIdentificationAlgorithm = "HTTPS"
                if (!OcUtil.isValidIp(hostname)) {
                    runCatching { params.serverNames = listOf(SNIHostName(hostname)) }
                }
                sock.sslParameters = params
                sock.soTimeout = remainingMs(deadline)
                sock.startHandshake()
            }
        } catch (e: SSLHandshakeException) {
            throw OcCertException("گواهی سرور Pulse معتبر نیست یا اتصال امن برقرار نشد", e)
        } catch (e: CertificateException) {
            throw OcCertException("گواهی سرور Pulse معتبر نیست", e)
        } catch (e: SSLException) {
            throw OcCertException("اتصال امن به سرور Pulse برقرار نشد", e)
        } catch (e: SocketTimeoutException) {
            throw OcException("اتصال به سرور Pulse زمان‌بر شد (تایم‌اوت)", e)
        } catch (e: IOException) {
            throw OcException("اتصال به سرور Pulse برقرار نشد (${e.javaClass.simpleName})", e)
        }
        if (closed || explicitClose.get()) {
            runCatching { sock.close() }
            throw OcException("اتصال Pulse لغو شد")
        }
        input = BufferedInputStream(sock.getInputStream(), 32_768)
        output = sock.getOutputStream()
        iftReader = PulseWire.IftReader(input!!)
    }

    private fun httpUpgrade(deadline: Long) {
        OcUtil.requireHttpPath(path)
        val hostForHeader =
            if (':' in hostname) "[$hostname]" else hostname
        val hostHeader = if (port == 443) hostForHeader
            else "$hostForHeader:$port"
        val req = buildString {
            append("GET ").append(path).append(" HTTP/1.1\r\n")
            append("Host: ").append(hostHeader).append("\r\n")
            append("User-Agent: ")
                .append(userAgent.filter { it.code >= 0x20 && it.code != 0x7f })
                .append("\r\n")
            append("Content-Type: EAP\r\n")
            append("Upgrade: IF-T/TLS 1.0\r\n")
            append("Connection: Upgrade\r\n")
            append("Content-Length: 0\r\n")
            append("\r\n")
        }
        val out = output ?: throw OcException("Pulse: سوکت آماده نیست")
        try {
            out.write(req.toByteArray(Charsets.US_ASCII))
            out.flush()
        } catch (e: IOException) {
            throw OcException("ارسال درخواست به سرور Pulse ناموفق بود", e)
        }
        val head = readHttpHead(deadline)
        val statusLine = head.lineSequence().firstOrNull().orEmpty()
        val status = statusLine.split(' ').getOrNull(1)?.toIntOrNull()
            ?: throw OcException("پاسخ سرور Pulse قابل فهم نیست")
        if (status != 101) {
            val location = head.lineSequence()
                .firstOrNull { it.startsWith("Location:", ignoreCase = true) }
                ?.substringAfter(':')?.trim()
            if (location != null) {
                // Scrub query/fragment: redirect targets can carry tokens.
                val safe = location.substringBefore('?')
                    .substringBefore('#').take(200)
                cb.log("Pulse: سرور به مسیر دیگری ارجاع داد: $safe")
            }
            throw when (status) {
                401, 403 -> OcAuthException("سرور Pulse درخواست ورود را رد کرد (HTTP $status)")
                else -> OcException(
                    "سرور Pulse ارتقای IF-T/TLS را قبول نکرد (HTTP $status)" +
                        if (location != null) "؛ مسیر سرور را بررسی کنید" else ""
                )
            }
        }
    }

    /** Reads until CRLFCRLF from the buffered stream; bytes after headers stay buffered. */
    private fun readHttpHead(deadline: Long): String {
        val inp = input ?: throw OcException("Pulse: سوکت آماده نیست")
        socket?.soTimeout = remainingMs(deadline)
        val buf = ByteArrayOutputStream()
        var matched = 0
        val end = byteArrayOf('\r'.code.toByte(), '\n'.code.toByte(), '\r'.code.toByte(), '\n'.code.toByte())
        try {
            while (buf.size() < 65_536) {
                val b = inp.read()
                if (b < 0) throw EOFException("eof in http head")
                buf.write(b)
                matched = if (b.toByte() == end[matched]) matched + 1 else if (b.toByte() == end[0]) 1 else 0
                if (matched == 4) return buf.toString(Charsets.ISO_8859_1.name())
            }
        } catch (e: SocketTimeoutException) {
            throw OcException("پاسخ سرور Pulse زمان‌بر شد (تایم‌اوت)", e)
        } catch (e: IOException) {
            throw OcException("خواندن پاسخ سرور Pulse ناموفق بود", e)
        }
        throw OcException("پاسخ سرور Pulse بیش از حد بزرگ است")
    }

    private fun negotiateVersion(deadline: Long) {
        writePacket(PulseWire.VENDOR_TCG, PulseWire.AUTH_VERSION_REQUEST, PulseWire.u32Bytes(0x0001_0202))
        val pkt = readPacketDeadline(deadline)
        if (pkt.vendorLow24 != PulseWire.VENDOR_TCG || pkt.type != PulseWire.AUTH_VERSION_RESPONSE ||
            pkt.payload.size < 4
        ) {
            throw OcException("مذاکره نسخه IF-T با سرور Pulse ناموفق بود")
        }
        val serverVersion = pkt.payload[3].toInt() and 0xff
        cb.log("Pulse: نسخه IF-T سرور = $serverVersion")
    }

    private fun sendClientInfo() {
        val localIp = runCatching { socket?.localAddress?.hostAddress }.getOrNull()
            ?.takeIf { it.isNotEmpty() && it != "0.0.0.0" && it != "::" }
        val name = clientHostName.replace(Regex("[\\s\\r\\n]"), "_").ifEmpty { "kaveh" }
        val text = buildString {
            append("clientHostName=").append(name)
            if (localIp != null) append(" clientIp=").append(localIp)
            append("\n")
        }
        writePacket(
            PulseWire.VENDOR_JUNIPER, PulseWire.TYPE_CLIENT_INFO,
            text.toByteArray(Charsets.UTF_8) + byteArrayOf(0)
        )
    }

    // ---------------------------------------------------------------- auth

    private fun authenticateEap(deadline: Long) {
        var rounds = 0
        while (true) {
            if (++rounds > MAX_AUTH_ROUNDS + 8) {
                throw OcAuthException("ورود به Pulse بیش از حد طول کشید؛ احتمالاً اطلاعات ورود اشتباه است")
            }
            val pkt = readPacketDeadline(deadline)
            when {
                pkt.vendorLow24 == PulseWire.VENDOR_TCG &&
                    pkt.type == PulseWire.AUTH_SUCCESS -> return
                pkt.vendorLow24 == PulseWire.VENDOR_TCG &&
                    pkt.type == PulseWire.AUTH_CHALLENGE -> {
                    // payload: auth-type u32, then EAP packet (may be empty first time)
                    if (pkt.payload.size < 4) throw OcException("بسته احراز هویت Pulse ناقص است")
                    val authType = PulseWire.u32(pkt.payload, 0)
                    if (authType != PulseWire.JUNIPER_1) {
                        throw OcException("نوع احراز هویت Pulse پشتیبانی نمی‌شود (0x${authType.toString(16)})")
                    }
                    val eap = pkt.payload.copyOfRange(4, pkt.payload.size)
                    if (eap.isEmpty()) {
                        sendIdentity()
                        continue
                    }
                    handleEap(eap)
                }
                pkt.vendorLow24 == PulseWire.VENDOR_JUNIPER &&
                    (pkt.type == PulseWire.TYPE_CONFIG || pkt.type == PulseWire.TYPE_END_OF_CONFIG) -> {
                    // Server skipped explicit auth-success; hand packet to config phase.
                    if (pending.size < 256) pending.addLast(pkt)
                    return
                }
                pkt.vendorLow24 == PulseWire.VENDOR_JUNIPER && pkt.type == PulseWire.TYPE_BYE -> {
                    throw OcAuthException("سرور Pulse اتصال را بست؛ ورود ناموفق بود")
                }
                else -> cb.log(
                    "Pulse: بسته ناشناخته در مرحله ورود نادیده گرفته شد " +
                        "(vendor=0x${pkt.vendor.toString(16)} type=0x${pkt.type.toString(16)})"
                )
            }
        }
    }

    private fun sendIdentity() {
        if (++identitySubmissions > MAX_IDENTITY_SUBMISSIONS) {
            throw OcAuthException("سرور Pulse بارها هویت خواست؛ ورود ناموفق بود")
        }
        val identity = "anonymous".toByteArray(Charsets.US_ASCII)
        val eap = PulseWire.eapPacket(code = 2, id = 1, type = PulseWire.EAP_IDENTITY, body = identity)
        writeAuthResponse(eap)
    }

    private fun handleEap(eap: ByteArray) {
        if (eap.size < 4) throw OcException("بسته EAP سرور Pulse ناقص است")
        val code = eap[0].toInt() and 0xff
        val id = eap[1].toInt() and 0xff
        val len = PulseWire.u16(eap, 2)
        if (len < 4 || len > eap.size) throw OcException("طول بسته EAP سرور Pulse نامعتبر است")
        when (code) {
            3 -> { cb.log("Pulse: EAP Success دریافت شد"); return } // expect IF-T auth success next
            4 -> throw OcAuthException("نام کاربری یا رمز عبور اشتباه است")
            1 -> Unit // Request, handled below
            else -> throw OcException("کد EAP پشتیبانی نمی‌شود ($code)")
        }
        if (len < 5) throw OcException("بسته EAP سرور Pulse ناقص است")
        val type = eap[4].toInt() and 0xff
        when (type) {
            PulseWire.EAP_IDENTITY -> sendIdentity()
            PulseWire.EAP_TTLS, PulseWire.EAP_TLS -> throw OcException(
                "این سرور Pulse ورود با گواهی (EAP-TTLS) می‌خواهد که در این نسخه پشتیبانی نمی‌شود"
            )
            PulseWire.EAP_GTC -> {
                val token = nextToken()
                writeAuthResponse(PulseWire.gtcResponse(id, token))
            }
            PulseWire.EAP_EXPANDED -> {
                if (len < 12) throw OcException("بسته EAP توسعه‌یافته Pulse ناقص است")
                val vendor = (((eap[5].toInt() and 0xff) shl 16) or
                    ((eap[6].toInt() and 0xff) shl 8) or (eap[7].toInt() and 0xff)).toLong()
                if (vendor != PulseWire.VENDOR_JUNIPER) {
                    throw OcException("فروشنده EAP پشتیبانی نمی‌شود (0x${vendor.toString(16)})")
                }
                val subtype = PulseWire.u32(eap, 8)
                when (subtype) {
                    1L -> {
                        val avps = PulseWire.parseAvps(eap, 12, len)
                        val replyAvps = handleAvpRound(avps, id)
                        writeAuthResponse(PulseWire.expandedResponse(id, 1, replyAvps))
                    }
                    2L -> {
                        // Top-level password request (normally nested in AVP 79).
                        val pass = nextPassword(secondary = false, primaryAlso = true)
                        writeAuthResponse(PulseWire.passwordExpandedResponse(id, pass))
                    }
                    else -> throw OcException("زیرنوع EAP Juniper پشتیبانی نمی‌شود ($subtype)")
                }
            }
            else -> throw OcException("روش ورود EAP سرور Pulse پشتیبانی نمی‌شود (نوع $type)")
        }
    }

    private fun nextPassword(secondary: Boolean, primaryAlso: Boolean): String {
        // A recognised secondary prompt gets the OTP or nothing --
        // never the main password. When primary+secondary arrive in
        // one round, the first answer is the primary password and a
        // later secondary round gets the OTP.
        val wantOtp = secondary && !(primaryAlso && !primaryPasswordSent)
        if (wantOtp) {
            guardOtpSubmission()
            if (creds.otp.isEmpty()) {
                throw OcAuthException(OcMsg.OTP_REQUIRED)
            }
            if (gtcSubmissions >= MAX_GTC_SUBMISSIONS) {
                throw OcAuthException("کد یکبارمصرف پذیرفته نشد؛ برای جلوگیری از قفل شدن حساب متوقف شد")
            }
            gtcSubmissions++
        }
        if (passwordSubmissions >= MAX_PASSWORD_SUBMISSIONS) {
            throw OcAuthException("رمز عبور پذیرفته نشد؛ برای جلوگیری از قفل شدن حساب متوقف شد")
        }
        passwordSubmissions++
        return if (wantOtp) {
            creds.otp
        } else {
            primaryPasswordSent = true
            creds.password
        }
    }

    private fun nextToken(): String {
        // GTC is an OTP prompt: never answer it with the main
        // password, and never burn a code on the test path.
        guardOtpSubmission()
        if (creds.otp.isEmpty()) {
            throw OcAuthException(OcMsg.OTP_REQUIRED)
        }
        if (gtcSubmissions >= MAX_GTC_SUBMISSIONS) {
            throw OcAuthException("کد یکبارمصرف پذیرفته نشد؛ برای جلوگیری از قفل شدن حساب متوقف شد")
        }
        gtcSubmissions++
        return creds.otp
    }

    /**
     * One Expanded Juniper subtype-1 round. Returns AVPs for the response.
     * Throws OcAuthException/OcCertException/OcException on terminal conditions.
     */
    private fun handleAvpRound(avps: List<PulseWire.Avp>, eapId: Int): List<ByteArray> {
        fun find(code: Int) = avps.filter { it.code == code && it.vendor == PulseWire.VENDOR_JUNIPER2 }
        fun first(code: Int) = find(code).firstOrNull()

        // Auth failure code.
        first(PulseWire.AVP_AUTH_FAILURE)?.let { avp ->
            val code = if (avp.value.size >= 4) PulseWire.u32(avp.value, 0) else -1L
            if (code != 0L) {
                throw if (code == 0x0dL) OcAuthException("حساب کاربری قفل شده است؛ بعداً تلاش کنید")
                else OcAuthException("نام کاربری یا رمز عبور اشتباه است")
            }
        }

        // Server certificate fingerprint (MD5 hex). Verify when we have a TLS peer cert.
        first(PulseWire.AVP_CERT_MD5)?.let { avp ->
            // Accept colon/space/dash-separated form, but require
            // exactly 32 hex chars and fail closed on anything else.
            val actual = peerCertMd5Hex()
            when {
                actual == null -> cb.log("Pulse: اثر انگشت گواهی سرور دریافت شد ولی قابل بررسی نبود")
                !PulseWire.fingerprintMatches(avp.stringValue(), actual) ->
                    throw OcCertException("گواهی سرور Pulse با اثر انگشت اعلام‌شده نمی‌خواند؛ اتصال متوقف شد")
                else -> cb.log("Pulse: اثر انگشت گواهی سرور تأیید شد")
            }
        }

        // Auth cookie issued -> success path: empty Expanded response, expect auth success.
        first(PulseWire.AVP_COOKIE)?.let { avp ->
            authCookie = avp.stringValue().trimEnd('\u0000')
            cb.log("Pulse: کوکی ورود دریافت شد")
            return emptyList()
        }

        val reply = mutableListOf<ByteArray>()
        var actionable = false

        // Realm choice / entry.
        val realmEntries = find(PulseWire.AVP_REALM_ENTRY).map { it.stringValue().trimEnd('\u0000') }
        val realmFreeText = first(PulseWire.AVP_REALM_FREETEXT)
        if (realmEntries.isNotEmpty() || realmFreeText != null) {
            actionable = true
            val chosen = chooseRealm(realmEntries)
            reply += PulseWire.juniperAvp(PulseWire.AVP_REALM_CHOSEN, chosen.toByteArray(Charsets.UTF_8))
        }

        // Existing session: auto-select first for closure (no UI callback exists).
        find(PulseWire.AVP_EXISTING_SESSION).firstOrNull()?.let { entry ->
            // Ping (authOnly) must never close the user's
            // live session just to prove reachability.
            if (authOnly) throw OcException(
                "Pulse: نشست فعال روی سرور هست؛ تست برای " +
                    "نبستن اون متوقف شد")
            actionable = true
            val nested = runCatching { PulseWire.parseAvps(entry.value, 0, entry.value.size) }
                .getOrDefault(emptyList())
            val sessionId = nested.firstOrNull { it.code == PulseWire.AVP_SESSION_ID }?.value
            if (sessionId != null) {
                cb.log("Pulse: نشست قبلی روی سرور وجود دارد؛ بستن آن درخواست شد")
                reply += PulseWire.juniperAvp(PulseWire.AVP_SESSION_CHOSEN, sessionId)
            }
        }

        // Sign-in prompt/message.
        first(PulseWire.AVP_SIGNIN_PROMPT)?.let { avp ->
            actionable = true
            val msg = avp.stringValue().trim().take(200)
            if (msg.isNotEmpty()) cb.log("Pulse: پیام سرور: $msg")
            reply += PulseWire.juniperAvp(PulseWire.AVP_SIGNIN_REPLY, PulseWire.u32Bytes(1))
        }

        // Credential prompts.
        val primaryUser = first(PulseWire.AVP_PRIMARY_USER_LABEL)
        val primaryPass = first(PulseWire.AVP_PRIMARY_PASS_LABEL)
        val secondaryUser = first(PulseWire.AVP_SECONDARY_USER_LABEL)
        val secondaryPass = first(PulseWire.AVP_SECONDARY_PASS_LABEL)
        val promptFlags = first(PulseWire.AVP_PROMPT_FLAGS)?.let {
            if (it.value.size >= 4) PulseWire.u32(it.value, 0).toInt() else null
        }
        val secondary = secondaryUser != null || secondaryPass != null

        var nestedPasswordId: Int? = null
        var nestedPasswordCode: Int? = null
        var nestedGtcId: Int? = null
        for (avp in avps.filter { it.code == PulseWire.AVP_EAP_MESSAGE && it.vendor == null }) {
            val nested = avp.value
            if (nested.size < 5) continue
            val nId = nested[1].toInt() and 0xff
            val nType = nested[4].toInt() and 0xff
            when (nType) {
                PulseWire.EAP_GTC -> nestedGtcId = nId
                PulseWire.EAP_TTLS, PulseWire.EAP_TLS -> throw OcException(
                    "این سرور Pulse ورود با گواهی (EAP-TTLS) می‌خواهد که در این نسخه پشتیبانی نمی‌شود"
                )
                PulseWire.EAP_EXPANDED -> {
                    if (nested.size >= 12 && PulseWire.u32(nested, 8) == 2L) {
                        nestedPasswordId = nId
                        if (nested.size > 12) nestedPasswordCode = nested[12].toInt() and 0xff
                    }
                }
            }
        }

        val wantUser = promptFlags == 1 || promptFlags == 5 ||
            primaryUser != null || secondaryUser != null ||
            nestedPasswordCode == 0x81 ||
            (nestedPasswordId != null && !usernameSent && promptFlags != 3)
        val wantPass = promptFlags == 1 || promptFlags == 3 ||
            primaryPass != null || secondaryPass != null || nestedPasswordId != null

        if (wantUser) {
            actionable = true
            usernameSent = true
            reply += PulseWire.juniperAvp(
                PulseWire.AVP_USERNAME, creds.username.toByteArray(Charsets.UTF_8)
            )
        }
        if (wantPass) {
            actionable = true
            val pass = nextPassword(
                secondary = secondary,
                primaryAlso = primaryPass != null)
            val nestedEap = PulseWire.passwordNestedEap(nestedPasswordId ?: eapId, pass)
            reply += PulseWire.eapMessageAvp(nestedEap)
        }
        if (nestedGtcId != null) {
            actionable = true
            val token = nextToken()
            reply += PulseWire.eapMessageAvp(PulseWire.gtcNestedEap(nestedGtcId, token))
        }

        if (!actionable) {
            // Server-info round (licensing etc.): answer with client UA once,
            // afterwards an empty Expanded response. Unknown mandatory AVPs fail.
            val unknownMandatory = avps.filter {
                it.mandatory && it.code !in PulseWire.KNOWN_AVP_CODES
            }
            if (unknownMandatory.isNotEmpty()) {
                val codes = unknownMandatory.joinToString(",") { "0x${it.code.toString(16)}" }
                throw OcException("سرور Pulse درخواست ناشناخته‌ای فرستاد که پشتیبانی نمی‌شود ($codes)")
            }
            if (!uaSent) {
                uaSent = true
                reply += PulseWire.juniperAvp(
                    PulseWire.AVP_USER_AGENT, userAgent.toByteArray(Charsets.UTF_8)
                )
            }
        }
        return reply
    }

    private fun chooseRealm(entries: List<String>): String {
        val wanted = creds.authGroup.trim()
        if (entries.isEmpty()) {
            // Free-text realm entry.
            if (wanted.isEmpty()) throw OcAuthException("نام قلمرو (Realm) سرور Pulse را وارد کنید")
            return wanted
        }
        if (wanted.isEmpty()) {
            if (entries.size > 1) {
                cb.log("Pulse: چند قلمرو پیشنهاد شد؛ اولی انتخاب شد: ${entries.first()}")
            }
            return entries.first()
        }
        return entries.firstOrNull { it == wanted }
            ?: entries.firstOrNull { it.equals(wanted, ignoreCase = true) }
            ?: throw OcAuthException(
                "قلمرو «$wanted» روی این سرور نیست؛ قلمروهای موجود: ${entries.joinToString("، ")}"
            )
    }

    private fun peerCertMd5Hex(): String? {
        val sock = socket as? SSLSocket ?: return null
        return runCatching {
            val cert = sock.session.peerCertificates.firstOrNull() ?: return null
            MessageDigest.getInstance("MD5").digest(cert.encoded)
                .joinToString("") { "%02x".format(it) }
        }.getOrNull()
    }

    private fun writeAuthResponse(eap: ByteArray) {
        val payload = PulseWire.u32Bytes(PulseWire.JUNIPER_1) + eap
        writePacket(PulseWire.VENDOR_TCG, PulseWire.AUTH_RESPONSE, payload)
    }

    // -------------------------------------------------------------- config

    private fun readConfig(deadline: Long): OcIpConfig {
        var merged: OcIpConfig? = null
        while (true) {
            val pkt = readPacketDeadline(deadline)
            when {
                pkt.vendorLow24 == PulseWire.VENDOR_JUNIPER && pkt.type == PulseWire.TYPE_END_OF_CONFIG -> {
                    val cfg = merged ?: throw OcException("سرور Pulse تنظیمات شبکه نفرستاد")
                    if (cfg.addr == null && cfg.addr6 == null) {
                        throw OcException("سرور Pulse آدرس IP نداد")
                    }
                    return cfg
                }
                pkt.vendorLow24 == PulseWire.VENDOR_JUNIPER && pkt.type == PulseWire.TYPE_CONFIG -> {
                    val full = pkt.fullBytes()
                    when (val sig = if (full.size >= 0x24) PulseWire.u32(full, 0x20) else -1L) {
                        PulseWire.CONFIG_SIG_MAIN -> {
                            val parsed = PulseWire.parseMainConfig(full)
                            parsed.warnings.forEach { cb.log("Pulse: $it") }
                            merged = if (merged == null) parsed.config
                            else PulseWire.mergeConfig(merged, parsed.config)
                        }
                        PulseWire.CONFIG_SIG_ESP ->
                            cb.log("Pulse: تنظیمات ESP دریافت شد ولی نادیده گرفته شد (فقط TLS)")
                        else -> cb.log(
                            "Pulse: بسته تنظیمات ناشناخته نادیده گرفته شد (sig=0x${sig.toString(16)})"
                        )
                    }
                }
                pkt.vendorLow24 == PulseWire.VENDOR_JUNIPER && pkt.type == PulseWire.TYPE_DATA -> {
                    if (earlyData.size < 256)
                        earlyData.addLast(pkt)
                }
                pkt.vendorLow24 == PulseWire.VENDOR_JUNIPER && pkt.type == PulseWire.TYPE_LICENCE -> Unit
                pkt.vendorLow24 == PulseWire.VENDOR_JUNIPER && pkt.type == PulseWire.TYPE_BYE ->
                    throw OcException("سرور Pulse هنگام دریافت تنظیمات اتصال را بست")
                else -> cb.log(
                    "Pulse: بسته ناشناخته در مرحله تنظیمات نادیده گرفته شد " +
                        "(vendor=0x${pkt.vendor.toString(16)} type=0x${pkt.type.toString(16)})"
                )
            }
        }
    }

    // ------------------------------------------------------------------ IO

    private fun remainingMs(deadline: Long): Int {
        val remain = deadline - System.currentTimeMillis()
        if (remain <= 0) throw OcException("اتصال به Pulse زمان‌بر شد (تایم‌اوت)")
        return remain.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
    }

    private fun readPacketDeadline(deadline: Long): PulseWire.IftPacket {
        if (pending.isNotEmpty()) return pending.removeFirst()
        socket?.soTimeout = remainingMs(deadline)
        return try {
            nextPacket()
        } catch (e: SocketTimeoutException) {
            throw OcException("پاسخ سرور Pulse زمان‌بر شد (تایم‌اوت)", e)
        } catch (e: EOFException) {
            throw OcException("سرور Pulse اتصال را بست", e)
        } catch (e: IOException) {
            if (explicitClose.get()) throw OcException("اتصال Pulse لغو شد", e)
            throw OcException("خواندن از سرور Pulse ناموفق بود (${e.javaClass.simpleName})", e)
        }
    }

    private fun nextPacket(
            drainEarly: Boolean = false):
            PulseWire.IftPacket {
        if (pending.isNotEmpty()) return pending.removeFirst()
        if (drainEarly && earlyData.isNotEmpty())
            return earlyData.removeFirst()
        val reader = iftReader
            ?: throw OcException("Pulse: سوکت آماده نیست")
        // Stateful: a mid-frame timeout keeps partial bytes.
        return reader.readPacket()
    }

    private fun writePacket(vendor: Long, type: Int, payload: ByteArray) {
        val out = output ?: throw OcException("Pulse: سوکت آماده نیست")
        synchronized(writeLock) {
            val bytes = PulseWire.encodeIft(vendor, type, seq, payload)
            seq++
            try {
                out.write(bytes)
                out.flush()
            } catch (e: IOException) {
                if (explicitClose.get() || closed) return
                throw OcException("ارسال به سرور Pulse ناموفق بود (${e.javaClass.simpleName})", e)
            }
        }
    }

    private fun closeInternal(sendBye: Boolean) {
        if (sendBye && authenticated && byeSent.compareAndSet(false, true)) {
            runCatching { writePacket(PulseWire.VENDOR_JUNIPER, PulseWire.TYPE_BYE, ByteArray(0)) }
        }
        val sock: Socket?
        synchronized(socketLock) {
            sock = socket
            socket = null
            input = null
            output = null
            iftReader = null
        }
        runCatching { sock?.close() }
        tunnelReady = false
    }
}

/**
 * Pure wire-format helpers for Pulse IF-T/EAP/AVP/config. No I/O except
 * [readIftPacket] over a supplied stream, so everything here is unit-testable.
 */
internal object PulseWire {
    const val VENDOR_JUNIPER = 0xa4cL
    const val VENDOR_JUNIPER2 = 0x583L
    const val VENDOR_TCG = 0x5597L
    const val JUNIPER_1 = (0xa4cL shl 8) or 1L

    const val AUTH_VERSION_REQUEST = 1
    const val AUTH_VERSION_RESPONSE = 2
    const val AUTH_CHALLENGE = 5
    const val AUTH_RESPONSE = 6
    const val AUTH_SUCCESS = 7

    const val TYPE_CONFIG = 1
    const val TYPE_DATA = 4
    const val TYPE_ESP_ENABLE = 5
    const val TYPE_CLIENT_INFO = 0x88
    const val TYPE_BYE = 0x89
    const val TYPE_END_OF_CONFIG = 0x8f
    const val TYPE_LICENCE = 0x96

    const val EAP_IDENTITY = 1
    const val EAP_GTC = 6
    const val EAP_TLS = 0x0d
    const val EAP_TTLS = 0x15
    const val EAP_EXPANDED = 0xfe

    const val AVP_EAP_MESSAGE = 79
    const val AVP_REALM_ENTRY = 0xd4e
    const val AVP_REALM_FREETEXT = 0xd4f
    const val AVP_REALM_CHOSEN = 0xd50
    const val AVP_COOKIE = 0xd53
    const val AVP_CERT_MD5 = 0xd55
    const val AVP_AUTH_FAILURE = 0xd60
    const val AVP_EXISTING_SESSION = 0xd65
    const val AVP_SESSION_ID = 0xd66
    const val AVP_SESSION_CHOSEN = 0xd69
    const val AVP_USERNAME = 0xd6d
    const val AVP_USER_AGENT = 0xd70
    const val AVP_PROMPT_FLAGS = 0xd73
    const val AVP_SIGNIN_PROMPT = 0xd7b
    const val AVP_SIGNIN_REPLY = 0xd7c
    const val AVP_PRIMARY_USER_LABEL = 0xd80
    const val AVP_PRIMARY_PASS_LABEL = 0xd81
    const val AVP_SECONDARY_USER_LABEL = 0xd82
    const val AVP_SECONDARY_PASS_LABEL = 0xd83

    /** AVP codes we understand or deliberately ignore (server-info licensing etc.). */
    val KNOWN_AVP_CODES: Set<Int> = setOf(
        AVP_EAP_MESSAGE, AVP_REALM_ENTRY, AVP_REALM_FREETEXT, AVP_REALM_CHOSEN,
        AVP_COOKIE, AVP_CERT_MD5, AVP_AUTH_FAILURE, AVP_EXISTING_SESSION,
        AVP_SESSION_ID, 0xd67, 0xd68, AVP_SESSION_CHOSEN, AVP_USERNAME,
        AVP_USER_AGENT, AVP_PROMPT_FLAGS, AVP_SIGNIN_PROMPT, AVP_SIGNIN_REPLY,
        AVP_PRIMARY_USER_LABEL, AVP_PRIMARY_PASS_LABEL,
        AVP_SECONDARY_USER_LABEL, AVP_SECONDARY_PASS_LABEL,
        0xd49, 0xd4a, 0xd56, // server-info / licensing, ignored upstream too
    )

    const val CONFIG_SIG_MAIN = 0x2c20f000L
    const val CONFIG_SIG_ESP = 0x21202400L

    private const val MAX_IFT_PACKET = 4 * 1024 * 1024

    data class IftPacket(val vendor: Long, val type: Int, val seq: Long, val payload: ByteArray) {
        val vendorLow24: Long get() = vendor and 0xffffffL
        /** Reconstructs the full packet (config parser uses absolute offsets). */
        fun fullBytes(): ByteArray = encodeIft(vendor, type, seq.toInt(), payload)
    }

    data class Avp(val code: Int, val flags: Int, val vendor: Long?, val value: ByteArray) {
        val mandatory: Boolean get() = flags and 0x40 != 0
        fun stringValue(): String = value.toString(Charsets.UTF_8)
    }

    data class ParsedConfig(val config: OcIpConfig, val warnings: List<String>)

    // ------------------------------------------------------------ primitives

    fun u16(b: ByteArray, off: Int): Int =
        ((b[off].toInt() and 0xff) shl 8) or (b[off + 1].toInt() and 0xff)

    fun u32(b: ByteArray, off: Int): Long =
        ((b[off].toLong() and 0xff) shl 24) or ((b[off + 1].toLong() and 0xff) shl 16) or
            ((b[off + 2].toLong() and 0xff) shl 8) or (b[off + 3].toLong() and 0xff)

    fun u32Bytes(v: Long): ByteArray = byteArrayOf(
        (v shr 24).toByte(), (v shr 16).toByte(), (v shr 8).toByte(), v.toByte()
    )

    fun ipv4(b: ByteArray, off: Int): String =
        (0..3).joinToString(".") { (b[off + it].toInt() and 0xff).toString() }

    fun formatIpv6(bytes: ByteArray, off: Int = 0): String {
        val groups = IntArray(8) { u16(bytes, off + it * 2) }
        // Longest run of >=2 zero groups -> "::"
        var bestStart = -1; var bestLen = 0; var curStart = -1; var curLen = 0
        for (i in 0..7) {
            if (groups[i] == 0) {
                if (curStart < 0) { curStart = i; curLen = 1 } else curLen++
                if (curLen > bestLen) { bestStart = curStart; bestLen = curLen }
            } else { curStart = -1; curLen = 0 }
        }
        if (bestLen < 2) { bestStart = -1; bestLen = 0 }
        val sb = StringBuilder()
        var i = 0
        while (i < 8) {
            if (i == bestStart) {
                if (sb.isEmpty() || sb.last() != ':') sb.append(':')
                sb.append(':')
                i += bestLen
                if (i >= 8) break
                continue
            }
            if (sb.isNotEmpty() && sb.last() != ':') sb.append(':')
            sb.append(groups[i].toString(16))
            i++
        }
        if (sb.isEmpty()) sb.append("::")
        return sb.toString()
    }

    fun ipv6Netmask(prefix: Int): String {
        val bytes = ByteArray(16)
        for (i in 0 until prefix.coerceIn(0, 128)) {
            bytes[i / 8] = (bytes[i / 8].toInt() or (0x80 shr (i % 8))).toByte()
        }
        return formatIpv6(bytes)
    }

    // ----------------------------------------------------------------- IF-T

    fun encodeIft(vendor: Long, type: Int, seq: Int, payload: ByteArray): ByteArray {
        val out = ByteArray(16 + payload.size)
        u32Bytes(vendor).copyInto(out, 0)
        u32Bytes(type.toLong()).copyInto(out, 4)
        u32Bytes((16 + payload.size).toLong()).copyInto(out, 8)
        u32Bytes(seq.toLong() and 0xffffffffL).copyInto(out, 12)
        payload.copyInto(out, 16)
        return out
    }

    /** Colon/space/dash-separated MD5 fingerprint, exactly 32 hex. */
    fun fingerprintMatches(raw: String, actualHex: String): Boolean {
        val expected = raw.trim().lowercase().filter { it !in ": -" }
        return expected.length == 32 &&
            expected.all { it in "0123456789abcdef" } &&
            expected.equals(actualHex, ignoreCase = true)
    }

    fun readIftPacket(input: InputStream): IftPacket =
        IftReader(input).readPacket()

    /**
     * Stateful incremental IF-T reader: partial header/payload
     * survives SocketTimeoutException, so a timeout mid-frame
     * resumes the same frame instead of desyncing the stream.
     */
    class IftReader(private val input: InputStream) {
        private val header = ByteArray(16)
        private var headerOff = 0
        private var payload: ByteArray? = null
        private var payloadOff = 0
        private var vendor = 0L
        private var type = 0
        private var seq = 0L

        fun readPacket(): IftPacket {
            if (payload == null) {
                while (headerOff < 16) {
                    val n = input.read(header, headerOff, 16 - headerOff)
                    if (n < 0) {
                        throw EOFException("eof after $headerOff/16 bytes")
                    }
                    headerOff += n
                }
                vendor = u32(header, 0)
                type = u32(header, 4).toInt()
                val totalLen = u32(header, 8)
                seq = u32(header, 12)
                if (totalLen < 16 || totalLen > MAX_IFT_PACKET) {
                    throw OcException(
                        "طول بسته IF-T سرور Pulse نامعتبر است ($totalLen)")
                }
                payload = ByteArray((totalLen - 16).toInt())
                payloadOff = 0
            }
            val buf = payload!!
            while (payloadOff < buf.size) {
                val n = input.read(buf, payloadOff, buf.size - payloadOff)
                if (n < 0) {
                    throw EOFException("eof after $payloadOff/${buf.size} bytes")
                }
                payloadOff += n
            }
            headerOff = 0
            payload = null
            payloadOff = 0
            return IftPacket(vendor, type, seq, buf)
        }
    }

    fun readExactly(input: InputStream, n: Int): ByteArray {
        val buf = ByteArray(n)
        var off = 0
        while (off < n) {
            val r = input.read(buf, off, n - off)
            if (r < 0) throw EOFException("eof after $off/$n bytes")
            off += r
        }
        return buf
    }

    // ------------------------------------------------------------------ AVP

    /** Diameter-like AVP, zero-padded to 4-byte alignment. */
    fun encodeAvp(code: Int, flags: Int, vendor: Long?, value: ByteArray): ByteArray {
        val headerLen = if (vendor != null) 12 else 8
        val len = headerLen + value.size
        val padded = (len + 3) and 3.inv()
        val out = ByteArray(padded)
        u32Bytes(code.toLong()).copyInto(out, 0)
        val flagsLen = ((flags.toLong() and 0xff) shl 24) or len.toLong()
        u32Bytes(flagsLen).copyInto(out, 4)
        var off = 8
        if (vendor != null) {
            u32Bytes(vendor).copyInto(out, 8)
            off = 12
        }
        value.copyInto(out, off)
        return out
    }

    /** Outgoing Juniper AVP: vendor flag + mandatory, vendor 0x583 (assumption, see header). */
    fun juniperAvp(code: Int, value: ByteArray): ByteArray =
        encodeAvp(code, 0xc0, VENDOR_JUNIPER2, value)

    fun eapMessageAvp(nestedEap: ByteArray): ByteArray =
        encodeAvp(AVP_EAP_MESSAGE, 0x40, null, nestedEap)

    fun parseAvps(b: ByteArray, start: Int, end: Int): List<Avp> {
        val result = mutableListOf<Avp>()
        var off = start
        while (off + 8 <= end) {
            val code = u32(b, off).toInt()
            val flagsLen = u32(b, off + 4)
            val flags = (flagsLen shr 24).toInt() and 0xff
            val len = (flagsLen and 0xffffffL).toInt()
            val hasVendor = flags and 0x80 != 0
            val headerLen = if (hasVendor) 12 else 8
            if (len < headerLen || off + len > end) {
                throw OcException("ساختار AVP سرور Pulse نامعتبر است (code=0x${code.toString(16)})")
            }
            val vendor = if (hasVendor) u32(b, off + 8) else null
            val value = b.copyOfRange(off + headerLen, off + len)
            result += Avp(code, flags, vendor, value)
            off += (len + 3) and 3.inv()
        }
        if (off != end && end - off >= 4) {
            // Trailing garbage that is not just padding.
            val rest = b.copyOfRange(off, end)
            if (rest.any { it != 0.toByte() }) {
                throw OcException("داده اضافی ناشناخته در بسته AVP سرور Pulse")
            }
        }
        return result
    }

    // ------------------------------------------------------------------ EAP

    fun eapPacket(code: Int, id: Int, type: Int, body: ByteArray): ByteArray {
        val len = 5 + body.size
        val out = ByteArray(len)
        out[0] = code.toByte()
        out[1] = id.toByte()
        out[2] = (len shr 8).toByte()
        out[3] = len.toByte()
        out[4] = type.toByte()
        body.copyInto(out, 5)
        return out
    }

    /** Expanded Juniper EAP response: fe 00 0a 4c + subtype u32 + AVPs. */
    fun expandedResponse(id: Int, subtype: Long, avps: List<ByteArray>): ByteArray {
        val body = ByteArrayOutputStream()
        body.write(byteArrayOf(0x00, 0x0a, 0x4c))
        body.write(u32Bytes(subtype))
        avps.forEach { body.write(it) }
        return eapPacket(2, id, EAP_EXPANDED, body.toByteArray())
    }

    /** Nested password EAP (subtype 2): payload 02 02 <len+2> <password>. */
    fun passwordNestedEap(id: Int, password: String): ByteArray {
        val pass = password.toByteArray(Charsets.UTF_8)
        if (pass.size > 253) throw OcAuthException("رمز عبور بیش از حد طولانی است")
        val body = ByteArrayOutputStream()
        body.write(byteArrayOf(0x00, 0x0a, 0x4c))
        body.write(u32Bytes(2))
        body.write(byteArrayOf(0x02, 0x02, (pass.size + 2).toByte()))
        body.write(pass)
        return eapPacket(2, id, EAP_EXPANDED, body.toByteArray())
    }

    /** Top-level subtype-2 password response (same payload, no AVP wrapper). */
    fun passwordExpandedResponse(id: Int, password: String): ByteArray =
        passwordNestedEap(id, password)

    fun gtcNestedEap(id: Int, token: String): ByteArray {
        val bytes = token.toByteArray(Charsets.UTF_8)
        if (bytes.size > 253) throw OcAuthException("کد یکبارمصرف بیش از حد طولانی است")
        return eapPacket(2, id, EAP_GTC, bytes)
    }

    fun gtcResponse(id: Int, token: String): ByteArray = gtcNestedEap(id, token)

    // --------------------------------------------------------------- config

    /**
     * Parses a main config packet (signature 0x2c20f000 at 0x20) using absolute
     * offsets. Malformed optional parts are skipped with warnings rather than
     * failing the whole connect (upstream tolerance for newer servers).
     */
    fun parseMainConfig(pkt: ByteArray): ParsedConfig {
        val warnings = mutableListOf<String>()
        if (pkt.size < 0x2c) throw OcException("بسته تنظیمات Pulse ناقص است")
        if (u32(pkt, 0x20) != CONFIG_SIG_MAIN) throw OcException("امضای بسته تنظیمات Pulse نامعتبر است")
        for (off in intArrayOf(0x10, 0x14, 0x18, 0x1c, 0x24)) {
            if (u32(pkt, off) != 0L) warnings += "فیلد صفر مورد انتظار در تنظیمات صفر نیست (offset=0x${off.toString(16)})"
        }
        val declared = u32(pkt, 0x28)
        if (declared != (pkt.size - 0x10).toLong()) {
            warnings += "طول اعلام‌شده تنظیمات با طول بسته نمی‌خواند"
        }

        var addr: String? = null
        var netmask: String? = null
        var addr6: String? = null
        var netmask6: String? = null
        var gateway: String? = null
        var mtu = 1400
        var domain: String? = null
        val dns = mutableListOf<String>()
        val nbns = mutableListOf<String>()
        val includes = mutableListOf<String>()
        val excludes = mutableListOf<String>()

        // Routing block at 0x2c.
        var cursor = 0x2c
        if (pkt.size >= 0x34 && u16(pkt, 0x2c) == 0x2e00) {
            val routingLen = u16(pkt, 0x2e)
            val entries = pkt[0x30].toInt() and 0xff
            val expected = entries * 0x10 + 8
            if (routingLen != expected) {
                warnings += "طول بلوک مسیریابی تنظیمات غیرمنتظره است ($routingLen != $expected)"
            }
            var off = 0x34
            repeat(entries) {
                if (off + 16 > pkt.size) {
                    warnings += "ورودی مسیریابی تنظیمات ناقص است"
                    return@repeat
                }
                val routeType = u32(pkt, off)
                val start = pkt.copyOfRange(off + 8, off + 12)
                val end = pkt.copyOfRange(off + 12, off + 16)
                // Exact CIDR decomposition of the range.
                // The old mask approximation widened a
                // non-CIDR exclude range to a larger CIDR,
                // routing addresses the server never
                // excluded outside the tunnel (leak). An
                // invalid range (start > end) fails closed:
                // connecting with guessed routes is worse
                // than not connecting.
                fun u32addr(b: ByteArray): Long =
                    b.fold(0L) { acc, x ->
                        (acc shl 8) or (x.toInt() and 0xff).toLong()
                    }
                when (routeType) {
                    0x07000010L, 0xf1000010L -> {
                        val cidrs = Cidr.rangeToCidrs4(
                            u32addr(start), u32addr(end))
                            ?: throw OcException(
                                "بازه مسیریابی Pulse نامعتبر است " +
                                    "(${ipv4(start, 0)} تا ${ipv4(end, 0)})؛ " +
                                    "برای جلوگیری از نشت ترافیک اتصال متوقف شد")
                        if (routeType == 0x07000010L)
                            includes += cidrs
                        else excludes += cidrs
                    }
                    else -> warnings += "نوع مسیر ناشناخته در تنظیمات نادیده گرفته شد (0x${routeType.toString(16)})"
                }
                off += 16
            }
            cursor = 0x2c + routingLen
        } else {
            warnings += "بلوک مسیریابی در تنظیمات پیدا نشد"
        }

        // IE block: u32 length (incl. itself + marker), u32 0x03000000, then TLVs.
        if (cursor + 8 <= pkt.size) {
            val ieLen = u32(pkt, cursor).toInt()
            if (u32(pkt, cursor + 4) != 0x03000000L) {
                warnings += "نشانگر بلوک تنظیمات غیرمنتظره است"
            }
            val ieEnd = minOf(pkt.size, cursor + maxOf(ieLen, 8))
            var off = cursor + 8
            while (off + 4 <= ieEnd) {
                val type = u16(pkt, off)
                val len = u16(pkt, off + 2)
                val vOff = off + 4
                if (vOff + len > ieEnd) {
                    warnings += "TLV تنظیمات ناقص است (type=0x${type.toString(16)})"
                    break
                }
                when (type) {
                    0x0001 -> if (len >= 4) addr = ipv4(pkt, vOff)
                    0x0002 -> if (len >= 4) netmask = ipv4(pkt, vOff)
                    0x0003 -> if (len >= 4) dns += ipv4(pkt, vOff)
                    0x0004 -> if (len >= 4) nbns += ipv4(pkt, vOff)
                    0x0008 -> if (len >= 17) {
                        addr6 = formatIpv6(pkt, vOff)
                        val p6 = pkt[vOff + 16].toInt() and 0xff
                        netmask6 = if (p6 in 0..128) ipv6Netmask(p6)
                            else null
                    }
                    0x000a -> if (len >= 16) dns += formatIpv6(pkt, vOff)
                    0x000f, 0x0010 -> if (len >= 17) {
                        val prefix = (pkt[vOff + 16].toInt() and 0xff).coerceIn(0, 128)
                        val masked = ByteArray(16)
                        for (i in 0 until 16) {
                            val bits = (prefix - i * 8).coerceIn(0, 8)
                            val m = if (bits == 0) 0 else (0xff shl (8 - bits)) and 0xff
                            masked[i] = (pkt[vOff + i].toInt() and m).toByte()
                        }
                        val cidr = "${formatIpv6(masked)}/$prefix"
                        if (type == 0x000f) includes += cidr else excludes += cidr
                    }
                    0x4005 -> if (len >= 4) {
                        val v = u32(pkt, vOff).toInt()
                        if (v in 68..9000) mtu = v
                        else warnings += "MTU تنظیمات نامعتبر نادیده گرفته شد ($v)"
                    }
                    0x4006 -> {
                        val raw = pkt.copyOfRange(vOff, vOff + len).toString(Charsets.UTF_8)
                        val domains = raw.trimEnd('\u0000').replace(',', ' ')
                            .split(Regex("\\s+")).filter { it.isNotEmpty() }
                        if (domains.isNotEmpty()) domain = domains.joinToString(" ")
                    }
                    0x400b -> if (len >= 4) gateway = ipv4(pkt, vOff)
                    0x4010, 0x4011, 0x4012, 0x4013, 0x4014, 0x4016, 0x4017, 0x401a ->
                        warnings += "تنظیم ESP نادیده گرفته شد (فقط TLS)"
                    else -> Unit // unknown TLV: ignore
                }
                off = vOff + len
            }
        } else {
            warnings += "بلوک IE در تنظیمات پیدا نشد"
        }

        val config = OcIpConfig(
            addr = addr?.takeIf { it != "0.0.0.0" && OcUtil.isIpv4(it) },
            netmask = netmask?.takeIf {
                OcUtil.netmaskToPrefix(it) != null },
            addr6 = addr6?.takeIf { it != "::" && OcUtil.isIpv6(it) },
            netmask6 = netmask6?.takeIf { OcUtil.isIpv6(it) },
            dns = dns.filter {
                it != "0.0.0.0" && it != "::" && OcUtil.isValidIp(it)
            }.distinct(),
            nbns = nbns.filter {
                it != "0.0.0.0" && OcUtil.isIpv4(it)
            }.distinct(),
            domain = domain?.takeIf {
                it.none { c -> c.code < 0x20 } },
            gatewayAddr = gateway?.takeIf {
                it != "0.0.0.0" && OcUtil.isIpv4(it) },
            mtu = mtu.coerceIn(576, 1500),
            splitIncludes = includes.distinct(),
            splitExcludes = excludes.distinct(),
        )
        return ParsedConfig(config, warnings)
    }

    fun mergeConfig(a: OcIpConfig, b: OcIpConfig): OcIpConfig = OcIpConfig(
        addr = b.addr ?: a.addr,
        netmask = b.netmask ?: a.netmask,
        addr6 = b.addr6 ?: a.addr6,
        netmask6 = b.netmask6 ?: a.netmask6,
        dns = (a.dns + b.dns).distinct(),
        nbns = (a.nbns + b.nbns).distinct(),
        domain = b.domain ?: a.domain,
        proxyPac = b.proxyPac ?: a.proxyPac,
        gatewayAddr = b.gatewayAddr ?: a.gatewayAddr,
        mtu = if (b.mtu != 1400) b.mtu else a.mtu,
        splitDns = (a.splitDns + b.splitDns).distinct(),
        splitIncludes = (a.splitIncludes + b.splitIncludes).distinct(),
        splitExcludes = (a.splitExcludes + b.splitExcludes).distinct(),
    )
}
