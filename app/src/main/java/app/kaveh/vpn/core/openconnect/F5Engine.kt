package app.kaveh.vpn.core.openconnect

import app.kaveh.vpn.core.OpenConnectAuthForm
import java.io.IOException
import java.io.OutputStream
import java.net.InetAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.net.URI
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicBoolean

/**
 * F5 BIG-IP APM (`f5`) engine — pure Kotlin/JVM, TLS transport only.
 *
 * Flow (per oc-pulse-f5 research §2, OpenConnect f5.c behaviour):
 *   GET / -> /my.policy form loop (HTML `auth_form`, JSON
 *   `appLoader.configure` forms, `hidden_form` choice=1 workaround,
 *   domain <select> via authGroup, OTP second form)
 *   -> auth complete when BOTH MRHSession and F5_ST cookies exist
 *   -> GET vdesk/vpn/index.php3 + connect.php3 XML config
 *   -> GET /myvpn?... on a fresh TLS connection, then PPP
 *      (LCP/IPCP/IP6CP, no PAP/CHAP/CCP) in RFC 1662 HDLC framing
 *      (0x7e flags, 0x7d escape, FCS-16) over that TLS stream.
 *   -> LCP Echo keepalive; logout = PPP Terminate + close +
 *      GET vdesk/hangup.php3?hangup_error=1 with session cookies.
 *
 * NOT implemented / honest gaps:
 *  - DTLS: Android platform JSSE has no DTLS; TLS-only (TCP-over-TCP
 *    penalty). Servers that require DTLS will not work.
 *  - F5 "fast"/header PPP encapsulation (hdlc_framing=0): its 4-byte
 *    header semantics are unverified upstream, so we always request
 *    hdlc_framing=yes instead of guessing the fast header.
 *  - JS/SAML/OIDC/push-MFA/endpoint-inspection APM policies, client
 *    certificates, f5-vpn:// URIs, multiple Network Access resources
 *    (first favorite wins, like upstream).
 *  - No reconnect in v1: tunnel death -> cb.onClosed.
 *
 * Why not reuse core/ppp/PppSession: it CAN do no-auth + IPCP, but it
 * has no IP6CP and drops IPv6 data both ways, rejects the LCP
 * Asyncmap option, never emits the FF03 address/control prefix HDLC
 * peers expect before ACFC, and would accept PAP/CHAP (F5 must not).
 * So this file carries a minimal own PPP (F5Ppp below): LCP/IPCP/
 * IP6CP only, auth/CCP protocol-rejected.
 *
 * Contract assumptions (OcCommon/OcHttp written by another agent):
 *  - OcHttpConnection(host, port, protect, userAgent, log,
 *    socketFactory) with socketFactory: ((String,Int)->Socket)? ;
 *    protect returning false (or throwing) is fail-closed there.
 *  - request() does NOT follow redirects; Set-Cookie is exposed in
 *    response headers (lowercase keys, list values) and also kept in
 *    its jar. We additionally track MRHSession/F5_ST ourselves from
 *    Set-Cookie because the contract exposes no jar getter, and the
 *    values are needed for the hangup request on a new connection.
 *  - openTunnelRequest() returns head only; conn.input is positioned
 *    at tunnel bytes (buffered bytes preserved), conn.output/socket
 *    are the live tunnel streams.
 * Small helpers (urlEncode/formEncode/entity decode) are private
 * copies here instead of OcCommon's, whose exact signatures the
 * contract does not pin; dedupe at integration if desired.
 *
 * Security: credentials/OTP/cookie values are never logged (only
 * form ids, field names, statuses, cookie names). Redirects to a
 * different host are refused so credentials cannot be POSTed away.
 * protectSocket is fail-closed: a false return aborts the connect.
 */
class F5Engine(
    host: String,
    port: Int,
    creds: OcCredentials,
    cb: OcCallbacks,
    /** Test seam: plain-socket factory for fake servers. Null = the
     *  OcHttpConnection default (TLS with SNI + hostname verify). */
    internal val socketFactory: ((String, Int) -> Socket)? = null,
) : OcEngine(host, port, creds, cb) {

    companion object {
        // Browser-like UA: some APM policies serve the real
        // auth_form only to browser UAs (research §2.2.5). Decision,
        // disclosed — not an upstream-identical UA.
        const val USER_AGENT =
            "Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 " +
                "(KHTML, like Gecko) Chrome/120.0 Mobile Safari/537.36"
        private const val MAX_FORMS = 8
        private const val MAX_REDIRECTS = 6
        private const val ECHO_IDLE_MS = 20_000L
        private const val DEAD_RX_MS = 75_000L

        /** Echo interval from the server idle timeout
         *  (bug 20): idle_session_timeout was parsed and
         *  ignored; a 30s idle gateway killed the tunnel
         *  between 20s echoes. Echo at idle/3, capped
         *  1s..20s. Pure, tested. */
        internal fun echoIntervalMs(
                idleTimeoutSec: Int?): Long {
            val idle = idleTimeoutSec?.takeIf { it > 0 }
                ?: return ECHO_IDLE_MS
            return (idle * 1000L / 3)
                .coerceIn(1_000L, ECHO_IDLE_MS)
        }
    }

    private val closeOnce = AtomicBoolean(false)
    private val hungUp = AtomicBoolean(false)
    @Volatile private var authConn: OcHttpConnection? = null
    @Volatile private var tunnelConn: OcHttpConnection? = null
    @Volatile private var ppp: F5Ppp? = null
    // Shared across negotiate()/runLoop() so a frame split across
    // the transition is not lost.
    private val tunnelDecoder = F5Hdlc.Decoder()
    @Volatile private var xmlConfig: F5XmlConfig? = null
    @Volatile private var authComplete = false
    @Volatile private var configDelivered = false
    @Volatile private var initialAuthCookies: Pair<String?, String?> =
        null to null
    @Volatile private var authCookieBaselineCaptured = false
    /** Test seam: counts down when the hangup thread finished. */
    internal val hangupDone = CountDownLatch(1)

    // Cookie values tracked from Set-Cookie (never logged).
    private val cookies = LinkedHashMap<String, String>()
    private val writeLock = Any()
    private val earlyPackets = ArrayDeque<ByteArray>()

    // ---------------- OcEngine API ----------------

    override fun authenticate(timeoutMs: Int) {
        val gen = beginAttempt(authOnly = true)
        try {
            doAuthAndConfig(timeoutMs, gen)
            checkAlive(gen)
        } finally {
            authOnly = false
            // Ping-test path: do not leave a live APM session
            // behind (it can block the real login as an
            // "existing session"). Best-effort hangup, then close.
            hangupBlocking()
            try { authConn?.close() } catch (_: Exception) {}
            authConn = null
        }
    }

    override fun connect(timeoutMs: Int) {
        check(ppp == null) { "F5Engine.connect called twice" }
        val gen = beginAttempt(authOnly = false)
        val deadline = System.currentTimeMillis() + timeoutMs
        val cfg = try {
            doAuthAndConfig(timeoutMs, gen)
        } catch (e: Throwable) {
            if (!closed) hangupBlocking()
            throw e
        }
        checkAlive(gen)
        // Auth connection no longer needed; cookies are tracked
        // locally for hangup. Tunnel uses a fresh connection and
        // (like upstream) sends no cookies on /myvpn.
        try { authConn?.close() } catch (_: Exception) {}
        authConn = null
        if (closed) throw OcException("اتصال لغو شد")

        val conn = newHttp()
        tunnelConn = conn
        if (closed) {
            try { conn.close() } catch (_: Exception) {}
            if (tunnelConn === conn) tunnelConn = null
            throw OcException("اتصال لغو شد")
        }
        try {
            connectTunnel(conn, cfg, deadline, timeoutMs, gen)
        } catch (e: Exception) {
            try { conn.close() } catch (_: Exception) {}
            if (tunnelConn === conn) tunnelConn = null
            // Connect failure: do not leave a live APM session that a
            // later connect would reuse as if still valid.
            if (!closed) hangupBlocking()
            throw e
        }
    }

    private fun connectTunnel(conn: OcHttpConnection,
                              cfg: F5XmlConfig, deadline: Long,
                              timeoutMs: Int, gen: Int) {
        checkAlive(gen)
        val remaining = (deadline - System.currentTimeMillis())
            .coerceIn(1_000, timeoutMs.toLong()).toInt()
        conn.readTimeoutMs = remaining
        val resp = try {
            conn.openTunnelRequest("GET", tunnelPath(cfg),
                emptyMap(), null)
        } catch (e: OcException) { throw e
        } catch (e: OcCertException) { throw e
        } catch (e: IOException) {
            throw OcException(
                "اتصال به تونل F5 برقرار نشد: ${e.message}", e)
        }
        when (resp.status) {
            200, 201 -> Unit
            504 -> throw OcAuthException(
                "سرور F5 اجازه‌ی تونل نداد (504)؛ شاید دسترسی VPN برای این حساب فعال نیست")
            401, 403 -> throw OcAuthException(
                "سرور F5 تونل را رد کرد (${resp.status})؛ نشست منقضی شده یا دسترسی نداری")
            else -> throw OcException(
                "پاسخ غیرمنتظره‌ی سرور F5 برای تونل: ${resp.status} ${resp.reason}")
        }
        val headerIp4 = resp.header("x-vpn-client-ip")?.trim()
            ?.takeIf { OcUtil.isIpv4(it) }
        val headerIp6 = resp.header("x-vpn-client-ipv6")?.trim()
            ?.substringBefore('/')?.trim()
            ?.takeIf { OcUtil.isIpv6(it) }
        if (!cfg.hdlcFraming) cb.log(
            "F5: server XML said hdlc_framing=0 (fast mode, " +
                "unverified upstream); requested HDLC instead")

        val session = F5Ppp(
            wantV4 = cfg.ipv4Enabled,
            wantV6 = cfg.ipv6Enabled,
            desiredIp4 = headerIp4,
            desiredIp6 = headerIp6,
            solicitDns = cfg.dns.none { ':' !in it },
            solicitNbns = cfg.nbns.isEmpty(),
            sendFrame = { frame -> writeTunnelFrame(conn, frame) },
            log = { cb.log("F5 PPP: $it") },
            onIpPacket = { pkt -> deliverIpPacket(pkt) },
        )
        ppp = session
        session.start()
        negotiate(conn, tunnelDecoder, session, deadline, gen)
        checkAlive(gen)
        val ipConfig = buildIpConfig(cfg, session, headerIp4,
            headerIp6)
        checkAlive(gen)
        // May throw (TUN failure): abort everything, propagate.
        try {
            cb.onIpConfig(ipConfig)
        } catch (e: Exception) {
            close()
            throw e
        }
        configDelivered = true
        flushEarlyPackets()
        cb.log("F5: tunnel up (ipv4=${ipConfig.addr != null} " +
            "ipv6=${ipConfig.addr6 != null} mtu=${ipConfig.mtu})")
    }

    override fun runLoop() {
        val conn = tunnelConn ?: return
        val session = ppp ?: return
        val decoder = tunnelDecoder
        val buf = ByteArray(8192)
        var lastRx = System.currentTimeMillis()
        var lastTx = lastRx
        var death: String? = null
        try {
            conn.socket?.soTimeout = 1_000
        } catch (_: Exception) {}
        while (!closed) {
            val n = try {
                conn.input!!.read(buf)
            } catch (_: SocketTimeoutException) {
                val now = System.currentTimeMillis()
                session.tick(now)
                if (now - lastTx >= echoIntervalMs(
                        xmlConfig?.idleSessionTimeoutSec)) {
                    try { session.sendEchoRequest(); lastTx = now }
                    catch (_: Exception) {}
                }
                if (now - lastRx > DEAD_RX_MS) {
                    death = "سرور F5 دیگر پاسخ نمی‌دهد (قطع شد)"
                    break
                }
                continue
            } catch (e: IOException) {
                if (!closed) death =
                    "اتصال F5 قطع شد: ${e.message ?: "خطای شبکه"}"
                break
            }
            if (n < 0) {
                if (!closed) death = "سرور F5 اتصال را بست"
                break
            }
            if (n == 0) continue
            lastRx = System.currentTimeMillis()
            for (frame in decoder.feed(buf, 0, n)) {
                session.onFrame(frame)
                if (session.deadReason != null) break
            }
            session.tick(System.currentTimeMillis())
            val dead = session.deadReason
            if (dead != null) { death = dead; break }
        }
        try { conn.close() } catch (_: Exception) {}
        if (tunnelConn === conn) tunnelConn = null
        if (death != null && !closed) {
            notifyClosedOnce(death)
            hangupBlocking()
        }
    }

    override fun sendIpPacket(packet: ByteArray) {
        val session = ppp ?: return
        if (closed || !configDelivered) return
        try { session.sendIpPacket(packet) } catch (_: Exception) {}
    }

    override fun close() {
        if (!closeOnce.compareAndSet(false, true)) return
        markClosed()
        try { ppp?.terminate() } catch (_: Exception) {}
        try { tunnelConn?.close() } catch (_: Exception) {}
        try { authConn?.close() } catch (_: Exception) {}
        tunnelConn = null
        authConn = null
        if (authComplete && !hungUp.get()) {
            // Hangup is network I/O; close() must unblock callers
            // promptly, so it runs on a short-lived daemon thread.
            Thread({
                try { hangupBlocking() } finally {
                    hangupDone.countDown()
                }
            }, "f5-hangup").apply { isDaemon = true }.start()
        } else {
            hangupDone.countDown()
        }
    }

    // ---------------- auth + config ----------------

    private fun newHttp(): OcHttpConnection = OcHttpConnection(
        hostIn = host,
        port = port,
        protect = { socket ->
            val ok = try { cb.protectSocket(socket) }
                     catch (_: Exception) { false }
            if (!ok) {
                try { socket.close() } catch (_: Exception) {}
                // Fail-closed: never let VPN traffic leave
                // unprotected (it would loop into the TUN).
                throw OcException(
                    "محافظت از سوکت F5 انجام نشد؛ اتصال لغو شد")
            }
            true
        },
        userAgent = USER_AGENT,
        log = { cb.log(it) },
        socketFactory = socketFactory,
    )

    private class Step(val response: OcHttpResponse, val path: String)

    /** One request + manual redirect following (same host only). */
    private fun requestFollowing(
        conn: OcHttpConnection,
        method: String,
        startPath: String,
        body: ByteArray?,
        stopWhenAuthComplete: Boolean,
        deadline: Long,
    ): Step {
        var m = method
        var path = startPath
        var payload = body
        var redirects = 0
        while (true) {
            if (closed) throw OcException("اتصال لغو شد")
            val remaining = deadline - System.currentTimeMillis()
            if (remaining <= 0) throw OcException(
                "مهلت ورود به F5 تمام شد")
            conn.readTimeoutMs =
                remaining.coerceIn(1_000, 30_000).toInt()
            val headers = if (payload != null) mapOf(
                "Content-Type" to
                    "application/x-www-form-urlencoded")
                else emptyMap()
            val resp = try {
                conn.request(m, path, headers, payload)
            } catch (e: OcException) { throw e
            } catch (e: OcCertException) { throw e
            } catch (e: IOException) {
                throw OcException(
                    "ارتباط با سرور F5 قطع شد: ${e.message}", e)
            }
            trackCookies(resp)
            if (!authCookieBaselineCaptured) {
                // Cookies present on the very first response are the
                // pre-auth baseline, not proof of login.
                initialAuthCookies =
                    cookieValue("MRHSession") to cookieValue("F5_ST")
                authCookieBaselineCaptured = true
            }
            if (stopWhenAuthComplete &&
                authCompletionAccepted(resp, path))
                return Step(resp, path)
            val location = resp.header("location")?.trim()
            if (resp.status in intArrayOf(301, 302, 303, 307, 308) &&
                !location.isNullOrEmpty()) {
                if (++redirects > MAX_REDIRECTS) throw OcException(
                    "سرور F5 زیادی ریدایرکت می‌کند")
                path = resolveLocation(path, location)
                if (resp.status == 303 ||
                    ((resp.status == 301 || resp.status == 302) &&
                        m == "POST")) {
                    m = "GET"; payload = null
                }
                continue
            }
            return Step(resp, path)
        }
    }

    private fun resolveLocation(currentPath: String,
                                location: String): String {
        val loc = location.trim()
        if (loc.startsWith("//")) throw OcException(
            "ریدایرکت نامعتبر از سرور F5")
        if (loc.startsWith("http://", true)) throw OcException(
            "سرور F5 به آدرس ناامن ریدایرکت کرد؛ اطلاعات ورود ارسال نشد")
        if (loc.startsWith("https://", true)) {
            val uri = try { URI(loc) } catch (e: Exception) {
                throw OcException("ریدایرکت نامعتبر از سرور F5", e)
            }
            val uriPort = if (uri.port == -1) 443 else uri.port
            if (!uri.host.equals(host, ignoreCase = true) ||
                uriPort != port) throw OcException(
                "سرور F5 به میزبان دیگری ریدایرکت کرد؛ برای امنیت اطلاعات ورود ارسال نشد")
            val p = uri.rawPath?.takeIf { it.isNotEmpty() } ?: "/"
            return OcUtil.requireHttpPath(
                if (uri.rawQuery != null) "$p?${uri.rawQuery}" else p)
        }
        if (loc.startsWith("/")) return OcUtil.requireHttpPath(loc)
        val dir = currentPath.substringBefore('?')
            .substringBeforeLast('/', "")
        return OcUtil.requireHttpPath("$dir/$loc")
    }

    private fun trackCookies(resp: OcHttpResponse) {
        val lines = resp.headers["set-cookie"] ?: return
        synchronized(cookies) {
            for (line in lines) {
                val first = line.substringBefore(';').trim()
                val eq = first.indexOf('=')
                if (eq <= 0) continue
                val name = first.substring(0, eq).trim()
                val value = first.substring(eq + 1).trim()
                    .removeSurrounding("\"")
                val deleted = value.isEmpty() ||
                    Regex("(?i)max-age\\s*=\\s*0\\b")
                        .containsMatchIn(line)
                if (deleted) cookies.remove(name)
                else cookies[name] = value
            }
        }
    }

    private fun cookieValue(name: String): String? =
        synchronized(cookies) {
            cookies[name] ?: cookies.entries
                .firstOrNull { it.key.equals(name, true) }?.value
        }

    private fun authCookiesComplete(): Boolean =
        !cookieValue("MRHSession").isNullOrEmpty() &&
            !cookieValue("F5_ST").isNullOrEmpty()

    /**
     * Explicit APM success sign in a response: a redirect
     * or landing in the post-auth /vdesk area, or a body
     * carrying the vdesk VPN/logout links that only an
     * authenticated session is served. A login form page
     * never carries these.
     */
    internal fun apmSuccessSign(resp: OcHttpResponse,
                                path: String): Boolean {
        fun isVdesk(p: String?): Boolean {
            if (p.isNullOrBlank()) return false
            val pathOnly = p.substringBefore('?')
                .substringBefore('#')
            val rel = if ("://" in pathOnly)
                "/" + pathOnly.substringAfter("://")
                    .substringAfter('/', "")
                else pathOnly
            return rel.startsWith("/vdesk/", true) ||
                rel.equals("/vdesk", true)
        }
        if (isVdesk(path) || isVdesk(resp.header("location")))
            return true
        val body = try { bodyText(resp) } catch (_: Exception) { "" }
        return "/vdesk/vpn/index.php3" in body ||
            "vdesk/hangup" in body
    }

    /**
     * Pre-existing MRHSession+F5_ST cookies (e.g. set by the
     * very first GET) are NOT proof of login — not even
     * after a form submission: a rejected password returns
     * the same baseline cookies with the login form again,
     * and the old "submitted => complete" rule declared
     * auth success on wrong credentials. Completion needs
     * an actual cookie change from the baseline, or an
     * explicit APM success sign in the response.
     */
    private fun authCompletionAccepted(
        resp: OcHttpResponse? = null,
        path: String = "",
    ): Boolean {
        if (!authCookiesComplete()) return false
        if (!authCookieBaselineCaptured) return false
        val now = cookieValue("MRHSession") to cookieValue("F5_ST")
        if (now != initialAuthCookies) return true
        return resp != null && apmSuccessSign(resp, path)
    }

    private fun doAuthAndConfig(timeoutMs: Int, gen: Int): F5XmlConfig {
        xmlConfig?.let { if (authComplete && !hungUp.get()) return it }
        checkAlive(gen)
        hungUp.set(false)
        authCookieBaselineCaptured = false
        initialAuthCookies = null to null
        val deadline = System.currentTimeMillis() + timeoutMs
        val conn = newHttp()
        authConn = conn
        if (closed) {
            try { conn.close() } catch (_: Exception) {}
            throw OcException("اتصال لغو شد")
        }
        var step = requestFollowing(
            conn, "GET", "/", null,
            stopWhenAuthComplete = true, deadline = deadline)
        val seenSignatures = HashMap<String, Int>()
        var formsSubmitted = 0
        var passwordSubmissions = 0
        var firstForm = true
        while (!authCompletionAccepted(
                step.response, step.path)) {
            checkAlive(gen)
            if (step.response.status == 401 ||
                step.response.status == 403)
                throw OcAuthException(
                    "سرور F5 ورود را رد کرد (${step.response.status})؛ نام کاربری یا رمز اشتباه است")
            if (step.response.status >= 400) throw OcException(
                "خطای سرور F5 هنگام ورود: ${step.response.status} ${step.response.reason}")
            val html = bodyText(step.response)
            var form = F5Forms.parse(html)
            if (form == null) {
                if (firstForm) {
                    // Some APM setups JS-create the logon form;
                    // upstream synthesises username+password.
                    cb.log("F5: no form in first page; " +
                        "synthesising auth_form")
                    form = F5Forms.synthesisedAuthForm()
                } else throw OcException(
                    "فرم ورود F5 شناخته نشد؛ این سیاست ورود (مثلاً SAML یا جاوااسکریپت) پشتیبانی نمی‌شود")
            }
            firstForm = false
            if (++formsSubmitted > MAX_FORMS) throw OcAuthException(
                "ورود به F5 کامل نشد؛ شاید رمز یا کد یکبارمصرف اشتباه است")
            val signature = form.id + "|" + form.fields.joinToString(
                ",") { "${it.name}:${it.type}" }
            val seen = (seenSignatures[signature] ?: 0) + 1
            seenSignatures[signature] = seen
            // hidden_form may legitimately repeat around an OTP
            // step; every other identical form re-presented means
            // the previous submission was rejected.
            val allowed = if (form.id == "hidden_form") 2 else 1
            if (seen > allowed) throw OcAuthException(
                "سرور F5 دوباره همان فرم را نشان داد؛ نام کاربری، رمز یا کد یکبارمصرف اشتباه است")
            // Global password cap: slightly different forms
            // used to each re-send the password (lockout).
            if (form.fields.any { it.type == "password" }) {
                if (++passwordSubmissions > 2)
                    throw OcAuthException(
                        "رمز عبور پذیرفته نشد؛ برای جلوگیری " +
                            "از قفل شدن حساب متوقف شد")
            }
            if (form.method.equals("get", true) &&
                form.fields.any {
                    it.type == "password" || isOtpField(it) })
                throw OcException(
                    "فرم ورود F5 رمز را با GET می‌فرستد؛ " +
                        "برای امنیت متوقف شد")
            val values = fillForm(form)
            cb.log("F5: submitting form '${form.id}' " +
                "(${form.fields.size} fields)")
            val actionPath = form.action?.takeIf { it.isNotBlank() }
                ?.let { resolveLocation(step.path, it) }
                ?: "/my.policy"
            val encoded = formEncode(values)
            step = if (form.method.equals("get", true)) {
                val sep = if ('?' in actionPath) "&" else "?"
                requestFollowing(conn, "GET",
                    actionPath + sep + encoded, null,
                    stopWhenAuthComplete = true, deadline = deadline)
            } else {
                requestFollowing(conn, "POST", actionPath,
                    encoded.toByteArray(Charsets.UTF_8),
                    stopWhenAuthComplete = true, deadline = deadline)
            }
        }
        authComplete = true
        cb.log("F5: APM auth complete (MRHSession+F5_ST present)")

        val cfg = fetchConfig(conn, deadline)
        xmlConfig = cfg
        return cfg
    }

    /** Ordered name=value pairs to POST for [form]. */
    private fun fillForm(form: F5Form): List<Pair<String, String>> {
        val fields = form.fields.filter { !it.disabled }
        val otpField = fields.firstOrNull { f ->
            f.type != "hidden" && isOtpField(f)
        }
        val passwordFields = fields.filter { it.type == "password" }
        // Recognised OTP/secondary field: OTP or nothing -- never
        // the main password, and never submit OTP on the test path.
        if (otpField != null || passwordFields.size > 1) {
            guardOtpSubmission()
            if (creds.otp.isBlank()) throw OcAuthException(
                OcMsg.OTP_REQUIRED)
        }
        // Map to the shared OpenConnect form filler for the
        // username/password/OTP/select basics, then apply
        // F5-specific overrides below.
        val opts = fields.map { f ->
            OpenConnectAuthForm.Opt(
                type = when (f.type) {
                    "password" -> 2
                    "select" -> 3
                    "hidden" -> 4
                    "token" -> 5
                    else -> 1
                },
                name = f.name,
                label = f.label,
                flags = 0L,
                choices = f.options.map { it.label },
            )
        }
        val filled = OpenConnectAuthForm.fill(
            opts, creds.username, creds.password, creds.otp,
            creds.authGroup)
        val out = ArrayList<Pair<String, String>>()
        var submitIncluded = false
        var passwordSeen = 0
        fields.forEachIndexed { i, f ->
            if (f.type == "password") passwordSeen++
            when {
                f.type == "submit" -> {
                    if (!submitIncluded && f.name.isNotEmpty()) {
                        out += f.name to f.value
                        submitIncluded = true
                    }
                }
                f.type in setOf("button", "image", "reset",
                                "file") -> Unit
                f.type == "checkbox" || f.type == "radio" -> {
                    if (f.checked) out += f.name to
                        f.value.ifEmpty { "on" }
                }
                f.type == "hidden" -> {
                    // JS would flip hidden_form choice 0 -> 1 and
                    // submit; without JS we do it ourselves
                    // (upstream --form-entry workaround).
                    val v = if (form.id == "hidden_form" &&
                        f.name == "choice") "1" else f.value
                    out += f.name to v
                }
                f.type == "select" -> {
                    out += f.name to selectValue(f, filled[i])
                }
                isOtpField(f) && creds.otp.isNotBlank() ->
                    out += f.name to creds.otp
                isUsernameField(f) ->
                    out += f.name to creds.username
                f.type == "password" && passwordSeen > 1 ->
                    out += f.name to creds.otp
                f.type == "password" && isPasswordField(f) ->
                    out += f.name to creds.password
                f.type == "text" && creds.authGroup.isNotBlank() &&
                    Regex("domain|realm|group")
                        .containsMatchIn(f.name.lowercase()) ->
                    out += f.name to creds.authGroup
                else -> out += f.name to (filled[i] ?: f.value)
            }
        }
        return out
    }

    private fun selectValue(field: F5Field,
                            filledLabel: String?): String {
        val group = creds.authGroup.trim()
        val groupField = Regex("domain|realm|group")
            .containsMatchIn(
                (field.name + " " + (field.label ?: "")).lowercase())
        if (group.isNotEmpty() && groupField) {
            val match = field.options.firstOrNull {
                it.label.equals(group, true) ||
                    it.value.equals(group, true)
            } ?: throw OcAuthException(
                "دامنه/گروه «$group» در سرور F5 وجود ندارد")
            return match.value
        }
        if (filledLabel != null) field.options
            .firstOrNull { it.label == filledLabel }
            ?.let { return it.value }
        return field.options.firstOrNull { it.selected }?.value
            ?: field.options.firstOrNull()?.value
            ?: field.value
    }

    private fun isOtpField(f: F5Field): Boolean {
        if (f.type == "token") return true
        return OcOtpField.isOtpText(
            "${f.name} ${f.label ?: ""}")
    }

    private fun isUsernameField(f: F5Field): Boolean {
        val n = f.name.lowercase()
        return n in setOf("username", "user", "login", "userid",
            "user_name", "logonusername") ||
            n.contains("username")
    }

    private fun isPasswordField(f: F5Field): Boolean {
        val n = f.name.lowercase()
        return n.contains("password") || n == "passwd" ||
            n == "pass" || n == "pwd"
    }

    private fun fetchConfig(conn: OcHttpConnection,
                            deadline: Long): F5XmlConfig {
        val index = requestFollowing(conn, "GET",
            "/vdesk/vpn/index.php3?outform=xml&client_version=2.0",
            null, stopWhenAuthComplete = false, deadline = deadline)
        if (index.response.status != 200) throw OcException(
            "گرفتن فهرست VPN از F5 ناموفق بود (${index.response.status})")
        val params = F5ConfigParser.parseIndexParams(
            bodyText(index.response))
            ?: throw OcException(
                "روی سرور F5 هیچ منبع Network Access پیدا نشد")
        val query = if (params.all {
                it.isLetterOrDigit() || it in "_=&%./-" }) params
            else formEncode(params.split('&').mapNotNull { pair ->
                val eq = pair.indexOf('=')
                if (eq < 0) null
                else pair.substring(0, eq) to
                    pair.substring(eq + 1)
            })
        val connect = requestFollowing(conn, "GET",
            "/vdesk/vpn/connect.php3?$query" +
                "&outform=xml&client_version=2.0",
            null, stopWhenAuthComplete = false, deadline = deadline)
        if (connect.response.status != 200) throw OcException(
            "گرفتن تنظیمات VPN از F5 ناموفق بود (${connect.response.status})")
        return F5ConfigParser.parseConnect(bodyText(connect.response))
    }

    private fun tunnelPath(cfg: F5XmlConfig): String {
        val hostname = try {
            InetAddress.getLocalHost().hostName
                ?.takeIf { it.isNotBlank() } ?: "kaveh"
        } catch (_: Exception) { "kaveh" }
        val host64 = Base64.getEncoder().encodeToString(
            hostname.toByteArray(Charsets.UTF_8))
        return "/myvpn?sess=${urlEncode(cfg.sessionId)}" +
            "&hdlc_framing=yes" +
            "&ipv4=${if (cfg.ipv4Enabled) "yes" else "no"}" +
            "&ipv6=${if (cfg.ipv6Enabled) "yes" else "no"}" +
            "&Z=${urlEncode(cfg.urZ)}" +
            "&hostname=${urlEncode(host64)}"
    }

    // ---------------- tunnel / PPP plumbing ----------------

    private fun writeTunnelFrame(conn: OcHttpConnection,
                                 frame: ByteArray) {
        val asyncmap = ppp?.outgoingAsyncmap ?: 0xffffffffL
        val encoded = F5Hdlc.encode(frame, asyncmap)
        synchronized(writeLock) {
            val out: OutputStream = conn.output!!
            out.write(encoded)
            out.flush()
        }
    }

    private fun negotiate(conn: OcHttpConnection,
                          decoder: F5Hdlc.Decoder,
                          session: F5Ppp, deadline: Long, gen: Int) {
        val buf = ByteArray(8192)
        try { conn.socket?.soTimeout = 500 } catch (_: Exception) {}
        while (!session.networkUp) {
            checkAlive(gen)
            session.deadReason?.let { throw OcException(it) }
            if (System.currentTimeMillis() > deadline)
                throw OcException(
                    "مذاکره‌ی PPP با سرور F5 در مهلت مقرر تمام نشد")
            val n = try {
                conn.input!!.read(buf)
            } catch (_: SocketTimeoutException) {
                session.tick(System.currentTimeMillis())
                continue
            } catch (e: IOException) {
                throw OcException(
                    "تونل F5 هنگام مذاکره قطع شد: ${e.message}", e)
            }
            if (n < 0) throw OcException(
                "سرور F5 تونل را هنگام مذاکره بست")
            if (n == 0) continue
            for (frame in decoder.feed(buf, 0, n))
                session.onFrame(frame)
            session.tick(System.currentTimeMillis())
        }
    }

    private fun deliverIpPacket(packet: ByteArray) {
        if (!configDelivered) {
            synchronized(earlyPackets) {
                if (earlyPackets.size < 64)
                    earlyPackets.addLast(packet)
            }
            return
        }
        cb.onIpPacket(packet)
    }

    private fun flushEarlyPackets() {
        val queued = synchronized(earlyPackets) {
            val copy = earlyPackets.toList()
            earlyPackets.clear()
            copy
        }
        queued.forEach { cb.onIpPacket(it) }
    }

    private fun buildIpConfig(cfg: F5XmlConfig, session: F5Ppp,
                              headerIp4: String?, headerIp6: String? = null,
    ): OcIpConfig {
        val addr = (session.localIp4 ?: headerIp4)
            ?.takeIf { OcUtil.isIpv4(it) && it != "0.0.0.0" }
        // Link-local fe80:: is NOT a tunnel address: using
        // it as the TUN address with a ::/0 route broke
        // v6. Without a global v6 the service captures
        // ::/0 onto a ULA placeholder (capture+drop, no
        // leak) instead.
        val addr6 = headerIp6
            ?.takeIf { OcUtil.isIpv6(it) &&
                !it.lowercase().startsWith("fe8") &&
                !it.lowercase().startsWith("fe9") &&
                !it.lowercase().startsWith("fea") &&
                !it.lowercase().startsWith("feb") }
        if (cfg.ipv4Enabled && addr == null) throw OcException(
            "سرور F5 آدرس IPv4 نداد")
        if (addr == null && addr6 == null) throw OcException(
            "سرور F5 هیچ آدرس IP نداد")
        val dns = (cfg.dns + session.dnsFromIpcp)
            .filter { OcUtil.isValidIp(it) }.distinct()
        val nbns = (cfg.nbns + session.nbnsFromIpcp)
            .filter { OcUtil.isIpv4(it) }.distinct()
        val includes = cfg.splitIncludes.toMutableList()
        if (cfg.useDefaultGateway) {
            if (cfg.ipv4Enabled && "0.0.0.0/0" !in includes)
                includes += "0.0.0.0/0"
            if (cfg.ipv6Enabled && "::/0" !in includes)
                includes += "::/0"
        }
        val mtu = minOf(F5Ppp.OUR_MRU, session.peerMru)
            .coerceIn(296, F5Ppp.OUR_MRU)
        return OcIpConfig(
            addr = addr,
            netmask = when {
                addr == null -> null
                cfg.useDefaultGateway -> "0.0.0.0"
                else -> "255.255.255.255"
            },
            addr6 = addr6,
            netmask6 = when {
                addr6 == null -> null
                cfg.useDefaultGateway -> "::"
                else -> "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
            },
            dns = dns,
            nbns = nbns,
            domain = cfg.dnsSuffixes.joinToString(" ")
                .takeIf { it.isNotEmpty() },
            proxyPac = null,
            gatewayAddr = session.peerIp4
                ?.takeIf { OcUtil.isIpv4(it) && it != "0.0.0.0" },
            mtu = mtu,
            splitDns = emptyList(),
            splitIncludes = includes,
            splitExcludes = cfg.splitExcludes,
        )
    }

    private fun hangupBlocking() {
        if (!authComplete) {
            xmlConfig = null
            return
        }
        if (!hungUp.compareAndSet(false, true)) return
        // Invalidate first: a later connect must never reuse this
        // session/config, whatever the hangup request does.
        authComplete = false
        xmlConfig = null
        configDelivered = false
        val cookieHeader = synchronized(cookies) {
            val h = cookies.entries.joinToString("; ") {
                "${it.key}=${it.value}" }
            cookies.clear()
            h
        }
        if (cookieHeader.isEmpty()) return
        var conn: OcHttpConnection? = null
        try {
            conn = newHttp()
            conn.readTimeoutMs = 3_000
            conn.request("GET",
                "/vdesk/hangup.php3?hangup_error=1",
                mapOf("Cookie" to cookieHeader), null)
            cb.log("F5: logout hangup sent")
        } catch (_: Exception) {
            cb.log("F5: logout hangup failed (ignored)")
        } finally {
            try { conn?.close() } catch (_: Exception) {}
        }
    }

    private fun bodyText(resp: OcHttpResponse): String {
        val charset = resp.header("content-type")
            ?.substringAfter("charset=", "")
            ?.substringBefore(';')?.trim()
            ?.takeIf { it.isNotEmpty() }
        val cs = try {
            if (charset != null) charset(charset) else Charsets.UTF_8
        } catch (_: Exception) { Charsets.UTF_8 }
        return String(resp.body, cs)
    }
}

// ---------------- small private helpers ----------------

internal fun urlEncode(value: String): String {
    val sb = StringBuilder()
    for (b in value.toByteArray(Charsets.UTF_8)) {
        val c = b.toInt() and 0xff
        val ch = c.toChar()
        if (ch.isLetterOrDigit() || ch in "-_.~") sb.append(ch)
        else sb.append('%').append("%02X".format(c))
    }
    return sb.toString()
}

internal fun formEncode(pairs: List<Pair<String, String>>): String =
    pairs.joinToString("&") {
        // application/x-www-form-urlencoded: space as '+'
        urlEncode(it.first).replace("%20", "+") + "=" +
            urlEncode(it.second).replace("%20", "+")
    }

internal fun htmlDecode(text: String): String {
    if ('&' !in text) return text
    return Regex("&(#x[0-9a-fA-F]+|#\\d+|[a-zA-Z]+);")
        .replace(text) { m ->
            when (val body = m.groupValues[1]) {
                "amp" -> "&"; "lt" -> "<"; "gt" -> ">"
                "quot" -> "\""; "apos" -> "'"; "nbsp" -> " "
                else -> try {
                    when {
                        body.startsWith("#x") ->
                            body.substring(2).toInt(16).toChar()
                                .toString()
                        body.startsWith("#") ->
                            body.substring(1).toInt().toChar()
                                .toString()
                        else -> m.value
                    }
                } catch (_: Exception) { m.value }
            }
        }
}

// ---------------- APM form parsing ----------------

internal data class F5Option(
    val value: String, val label: String, val selected: Boolean)

internal data class F5Field(
    val name: String,
    val type: String,
    val label: String? = null,
    val value: String = "",
    val disabled: Boolean = false,
    val checked: Boolean = false,
    val options: List<F5Option> = emptyList(),
)

internal data class F5Form(
    val id: String,
    val action: String?,
    val method: String,
    val fields: List<F5Field>,
)

internal object F5Forms {

    fun synthesisedAuthForm(): F5Form = F5Form(
        id = "auth_form", action = "/my.policy", method = "post",
        fields = listOf(
            F5Field("username", "text", "Username"),
            F5Field("password", "password", "Password"),
        ))

    /** HTML form first; JSON appLoader form if no HTML form. */
    fun parse(page: String): F5Form? =
        parseHtml(page) ?: parseJson(page)

    private fun attrs(raw: String): Map<String, String> {
        val out = HashMap<String, String>()
        val re = Regex(
            """([a-zA-Z_][\w.-]*)\s*(?:=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?""")
        for (m in re.findAll(raw)) {
            val name = m.groupValues[1].lowercase()
            val value = m.groupValues[2].ifEmpty {
                m.groupValues[3].ifEmpty { m.groupValues[4] } }
            out[name] = htmlDecode(value)
        }
        return out
    }

    private fun stripTags(html: String): String =
        htmlDecode(html.replace(Regex("(?is)<[^>]+>"), " "))
            .replace(Regex("\\s+"), " ").trim()

    fun parseHtml(page: String): F5Form? {
        val formRe = Regex("(?is)<form\\b([^>]*)>(.*?)(?:</form>|$)")
        val forms = formRe.findAll(page).toList()
        if (forms.isEmpty()) return null
        val chosen = forms.firstOrNull {
            val a = attrs(it.groupValues[1])
            (a["id"] ?: a["name"]) in
                setOf("auth_form", "hidden_form")
        } ?: forms.firstOrNull {
            val body = it.groupValues[2].lowercase()
            "password" in body || "username" in body
        } ?: return null
        val fa = attrs(chosen.groupValues[1])
        val body = chosen.groupValues[2]
        val labels = HashMap<String, String>()
        for (m in Regex("(?is)<label\\b([^>]*)>(.*?)</label>")
            .findAll(body)) {
            val forId = attrs(m.groupValues[1])["for"] ?: continue
            labels[forId] = stripTags(m.groupValues[2])
        }
        data class At(val pos: Int, val field: F5Field)
        val found = ArrayList<At>()
        for (m in Regex("(?is)<input\\b([^>]*?)/?>").findAll(body)) {
            val a = attrs(m.groupValues[1])
            val name = a["name"]?.takeIf { it.isNotEmpty() }
                ?: continue
            found += At(m.range.first, F5Field(
                name = name,
                type = (a["type"] ?: "text").lowercase(),
                label = a["id"]?.let { labels[it] }
                    ?: a["title"] ?: a["placeholder"],
                value = a["value"] ?: "",
                disabled = "disabled" in a,
                checked = "checked" in a,
            ))
        }
        for (m in Regex("(?is)<select\\b([^>]*)>(.*?)</select>")
            .findAll(body)) {
            val a = attrs(m.groupValues[1])
            val name = a["name"]?.takeIf { it.isNotEmpty() }
                ?: continue
            val options = Regex(
                "(?is)<option\\b([^>]*)>(.*?)</option>")
                .findAll(m.groupValues[2]).map { om ->
                    val oa = attrs(om.groupValues[1])
                    val label = stripTags(om.groupValues[2])
                    F5Option(
                        value = oa["value"] ?: label,
                        label = label,
                        selected = "selected" in oa)
                }.toList()
            found += At(m.range.first, F5Field(
                name = name, type = "select",
                label = a["id"]?.let { labels[it] } ?: a["title"],
                value = options.firstOrNull { it.selected }?.value
                    ?: options.firstOrNull()?.value ?: "",
                disabled = "disabled" in a,
                options = options,
            ))
        }
        for (m in Regex(
            "(?is)<textarea\\b([^>]*)>(.*?)</textarea>")
            .findAll(body)) {
            val a = attrs(m.groupValues[1])
            val name = a["name"]?.takeIf { it.isNotEmpty() }
                ?: continue
            found += At(m.range.first, F5Field(
                name = name, type = "text",
                label = a["id"]?.let { labels[it] },
                value = htmlDecode(m.groupValues[2]).trim(),
                disabled = "disabled" in a,
            ))
        }
        if (found.isEmpty()) return null
        return F5Form(
            id = fa["id"] ?: fa["name"] ?: "form",
            action = fa["action"],
            method = fa["method"] ?: "post",
            fields = found.sortedBy { it.pos }.map { it.field },
        )
    }

    fun parseJson(page: String): F5Form? {
        val marker = page.indexOf("appLoader.configure")
        if (marker < 0) return null
        val start = page.indexOf('{', marker)
        if (start < 0) return null
        val jsonText = balancedObject(page, start) ?: return null
        val root = try {
            F5Json.parse(jsonText) as? Map<*, *> ?: return null
        } catch (_: Exception) { return null }
        val logon = root["logon"] as? Map<*, *>
        val form = (logon?.get("form") as? Map<*, *>)
            ?: (root["form"] as? Map<*, *>) ?: return null
        val rawFields = form["fields"] as? List<*> ?: return null
        val fields = rawFields.mapNotNull { item ->
            val f = item as? Map<*, *> ?: return@mapNotNull null
            val name = (f["name"] as? String)
                ?: (f["id"] as? String) ?: return@mapNotNull null
            val rawType = (f["type"] as? String)
                ?.lowercase() ?: "text"
            val type = when (rawType) {
                "password", "hidden", "select", "submit",
                "checkbox", "radio", "token" -> rawType
                else -> "text"
            }
            val options = ((f["options"] as? List<*>)
                ?: (f["choices"] as? List<*>)
                ?: emptyList<Any?>()).mapNotNull { o ->
                when (o) {
                    is String -> F5Option(o, o, false)
                    is Map<*, *> -> {
                        val v = o["value"]?.toString()
                            ?: return@mapNotNull null
                        val l = (o["caption"] as? String)
                            ?: (o["label"] as? String) ?: v
                        F5Option(v, l, o["selected"] == true)
                    }
                    else -> null
                }
            }
            F5Field(
                name = name,
                type = type,
                label = (f["caption"] as? String)
                    ?: (f["title"] as? String)
                    ?: (f["label"] as? String),
                value = f["value"]?.toString() ?: "",
                disabled = f["disabled"] == true,
                checked = f["checked"] == true,
                options = options,
            )
        }
        if (fields.isEmpty()) return null
        return F5Form(
            id = (form["id"] as? String) ?: "auth_form",
            action = (form["action"] as? String)
                ?: (form["url"] as? String) ?: "/my.policy",
            method = (form["method"] as? String) ?: "post",
            fields = fields,
        )
    }

    private fun balancedObject(s: String, start: Int): String? {
        var depth = 0
        var inString = false
        var escaped = false
        for (i in start until s.length) {
            val c = s[i]
            if (inString) {
                when {
                    escaped -> escaped = false
                    c == '\\' -> escaped = true
                    c == '"' -> inString = false
                }
            } else when (c) {
                '"' -> inString = true
                '{' -> if (++depth > 64) return null
                '}' -> if (--depth == 0)
                    return s.substring(start, i + 1)
            }
        }
        return null
    }
}

/** Minimal JSON parser — enough for appLoader.configure. */
internal object F5Json {
    fun parse(text: String): Any? {
        val p = Parser(text)
        val v = p.value()
        p.ws()
        if (!p.atEnd()) throw IllegalArgumentException("trailing")
        return v
    }

    private class Parser(private val s: String) {
        private var i = 0
        fun atEnd() = i >= s.length
        fun ws() { while (i < s.length && s[i].isWhitespace()) i++ }
        private fun peek(): Char {
            ws(); if (i >= s.length)
                throw IllegalArgumentException("eof")
            return s[i]
        }
        fun value(depth: Int = 0): Any? {
            if (depth > 64) throw IllegalArgumentException("too deep")
            return when (peek()) {
            '{' -> obj(depth)
            '[' -> arr(depth)
            '"' -> string()
            't' -> literal("true", true)
            'f' -> literal("false", false)
            'n' -> literal("null", null)
            else -> number()
            }
        }
        private fun literal(word: String, v: Any?): Any? {
            if (!s.startsWith(word, i))
                throw IllegalArgumentException("literal")
            i += word.length; return v
        }
        private fun obj(depth: Int): Map<String, Any?> {
            i++; val out = LinkedHashMap<String, Any?>()
            if (peek() == '}') { i++; return out }
            while (true) {
                val key = string()
                if (peek() != ':')
                    throw IllegalArgumentException("colon")
                i++; out[key] = value(depth + 1)
                when (peek()) {
                    ',' -> i++
                    '}' -> { i++; return out }
                    else -> throw IllegalArgumentException("obj")
                }
            }
        }
        private fun arr(depth: Int): List<Any?> {
            i++; val out = ArrayList<Any?>()
            if (peek() == ']') { i++; return out }
            while (true) {
                out += value(depth + 1)
                when (peek()) {
                    ',' -> i++
                    ']' -> { i++; return out }
                    else -> throw IllegalArgumentException("arr")
                }
            }
        }
        private fun string(): String {
            if (peek() != '"')
                throw IllegalArgumentException("string")
            i++; val sb = StringBuilder()
            while (i < s.length) {
                val c = s[i++]
                when (c) {
                    '"' -> return sb.toString()
                    '\\' -> {
                        if (i >= s.length) break
                        when (val e = s[i++]) {
                            '"' -> sb.append('"')
                            '\\' -> sb.append('\\')
                            '/' -> sb.append('/')
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                if (i + 4 > s.length)
                                    throw IllegalArgumentException(
                                        "unicode")
                                sb.append(s.substring(i, i + 4)
                                    .toInt(16).toChar())
                                i += 4
                            }
                            else -> throw IllegalArgumentException(
                                "escape $e")
                        }
                    }
                    else -> sb.append(c)
                }
            }
            throw IllegalArgumentException("unterminated string")
        }
        private fun number(): Double {
            val start = i
            while (i < s.length && s[i] in "-+0123456789.eE") i++
            if (start == i)
                throw IllegalArgumentException("number")
            return s.substring(start, i).toDouble()
        }
    }
}

// ---------------- config XML parsing ----------------

internal data class F5XmlConfig(
    val urZ: String,
    val sessionId: String,
    val ipv4Enabled: Boolean,
    val ipv6Enabled: Boolean,
    val hdlcFraming: Boolean,
    val useDefaultGateway: Boolean,
    val dns: List<String>,
    val nbns: List<String>,
    val dnsSuffixes: List<String>,
    val splitIncludes: List<String>,
    val splitExcludes: List<String>,
    val idleSessionTimeoutSec: Int?,
)

internal object F5ConfigParser {

    /** First VPN favorite's <params> (upstream behaviour). */
    fun parseIndexParams(xml: String): String? {
        val favorites = Regex(
            "(?is)<favorite\\b[^>]*>(.*?)</favorite>")
            .findAll(xml).map { it.groupValues[1] }.toList()
        val blocks = favorites.ifEmpty { listOf(xml) }
        var firstParams: String? = null
        for (block in blocks) {
            val params = tagText(block, "params") ?: continue
            if (firstParams == null) firstParams = params
            if ("resourcename=" in params) return params
        }
        return firstParams
    }

    fun parseConnect(xml: String): F5XmlConfig {
        val tags = LinkedHashMap<String, MutableList<String>>()
        for (m in Regex(
            "(?s)<([A-Za-z][A-Za-z0-9_]*)>" +
                "(<!\\[CDATA\\[.*?]]>|[^<]*)</\\1>")
            .findAll(xml)) {
            val raw = m.groupValues[2]
            val unwrapped = Regex("(?s)<!\\[CDATA\\[(.*?)]]>")
                .replace(raw) { it.groupValues[1] }
            val value = htmlDecode(unwrapped).trim()
            tags.getOrPut(m.groupValues[1]) { ArrayList() } += value
        }
        fun first(name: String): String? = tags[name]?.firstOrNull()
            ?: tags.entries.firstOrNull {
                it.key.equals(name, true) }?.value?.firstOrNull()
        fun enabled(name: String): Boolean {
            val v = first(name)?.lowercase() ?: return false
            return v !in setOf("", "0", "false", "no", "off")
        }
        fun indexed(pattern: Regex): List<String> =
            tags.entries.mapNotNull { (k, vs) ->
                val m = pattern.matchEntire(k) ?: return@mapNotNull null
                (m.groupValues[1].toIntOrNull() ?: return@mapNotNull null) to vs
            }.sortedBy { it.first }
                .flatMap { it.second }
                .flatMap { it.split(Regex("[\\s,]+")) }
                .filter { it.isNotEmpty() }

        val urZ = first("ur_Z")?.takeIf { it.isNotEmpty() }
            ?: throw OcException(
                "تنظیمات F5 ناقص است (ur_Z نیست)")
        val sessionId = first("Session_ID")
            ?.takeIf { it.isNotEmpty() }
            ?: throw OcException(
                "تنظیمات F5 ناقص است (Session_ID نیست)")
        val v4 = enabled("IPV4_0")
        val v6 = enabled("IPV6_0")
        if (!v4 && !v6) throw OcException(
            "سرور F5 نه IPv4 فعال دارد نه IPv6")
        val dns = (indexed(Regex("DNS(\\d+)")) +
            indexed(Regex("DNS6_(\\d+)")))
            .filter { isIpLiteral(it) }.distinct()
        val nbns = indexed(Regex("WINS(\\d+)"))
            .filter { isIpLiteral(it) }.distinct()
        val suffixes = indexed(Regex("DNSSuffix(\\d+)")).distinct()
        fun checked(raw: List<String>): List<String> =
            raw.map { normaliseRoute(it) ?: throw OcException(
                "سرور F5 مسیر split نامعتبر فرستاد ($it)؛ " +
                    "برای جلوگیری از نشت ترافیک اتصال " +
                    "متوقف شد") }.distinct()
        val includes = checked(indexed(Regex("LAN(\\d+)")) +
            indexed(Regex("LAN6_(\\d+)")))
        val excludes = checked(
            indexed(Regex("ExcludeSubnets(\\d+)")) +
            indexed(Regex("ExcludeSubnets6_(\\d+)")))
        return F5XmlConfig(
            urZ = urZ,
            sessionId = sessionId,
            ipv4Enabled = v4,
            ipv6Enabled = v6,
            hdlcFraming = enabled("hdlc_framing"),
            useDefaultGateway = enabled("UseDefaultGateway0"),
            dns = dns,
            nbns = nbns,
            dnsSuffixes = suffixes,
            splitIncludes = includes,
            splitExcludes = excludes,
            idleSessionTimeoutSec =
                first("idle_session_timeout")?.toIntOrNull(),
        )
    }

    private fun tagText(xml: String, tag: String): String? =
        Regex("(?is)<$tag\\b[^>]*>(.*?)</$tag>")
            .find(xml)?.groupValues?.get(1)
            ?.let { htmlDecode(it).trim() }
            ?.takeIf { it.isNotEmpty() }

    private fun isIpLiteral(s: String): Boolean =
        OcUtil.isValidIp(s)

    private fun normaliseRoute(raw: String): String? {
        val s = raw.trim()
        if (s.isEmpty()) return null
        val addr = s.substringBefore('/')
        if (!isIpLiteral(addr)) return null
        val v6 = ':' in addr
        if ('/' !in s) return s + if (v6) "/128" else "/32"
        val suffix = s.substringAfter('/')
        // Netmask form 10.0.0.0/255.0.0.0 is common from
        // F5; it used to parse as invalid and vanish.
        val prefix = suffix.toIntOrNull()
            ?: OcUtil.netmaskToPrefix(suffix)
            ?: return null
        if (suffix.contains('.'))
            return addr + "/" + prefix
        if (prefix !in 0..(if (v6) 128 else 32)) return null
        return s
    }
}

// ---------------- RFC 1662 HDLC-like framing ----------------

internal object F5Hdlc {
    const val FLAG = 0x7e
    const val ESCAPE = 0x7d
    private const val MAX_FRAME = 16_384

    private val table = IntArray(256) { i ->
        var fcs = i
        repeat(8) {
            fcs = if (fcs and 1 != 0) (fcs ushr 1) xor 0x8408
                  else fcs ushr 1
        }
        fcs
    }

    fun fcsUpdate(fcs: Int, data: ByteArray,
                  off: Int = 0, len: Int = data.size): Int {
        var f = fcs
        for (i in off until off + len)
            f = (f ushr 8) xor table[(f xor data[i].toInt()) and 0xff]
        return f
    }

    /** Transmitted FCS value (complemented), low byte first. */
    fun fcs16(data: ByteArray): Int =
        fcsUpdate(0xffff, data) xor 0xffff

    fun encode(frame: ByteArray, asyncmap: Long): ByteArray {
        val fcs = fcs16(frame)
        val out = ArrayList<Byte>(frame.size + 8)
        out += FLAG.toByte()
        fun emit(b: Int) {
            val v = b and 0xff
            if (v == FLAG || v == ESCAPE ||
                (v < 0x20 && (asyncmap ushr v) and 1L == 1L)) {
                out += ESCAPE.toByte()
                out += (v xor 0x20).toByte()
            } else out += v.toByte()
        }
        for (b in frame) emit(b.toInt())
        emit(fcs and 0xff)
        emit((fcs ushr 8) and 0xff)
        out += FLAG.toByte()
        return ByteArray(out.size) { out[it] }
    }

    class Decoder {
        private var buf = ByteArray(2048)
        private var len = 0
        private var escaped = false
        private var inFrame = false
        var badFcsCount = 0; private set
        var overflowCount = 0; private set

        fun feed(data: ByteArray, off: Int, count: Int):
                List<ByteArray> {
            val frames = ArrayList<ByteArray>()
            for (i in off until off + count) {
                val b = data[i].toInt() and 0xff
                when {
                    b == FLAG -> {
                        if (inFrame && len > 0) finish()?.let {
                            frames += it }
                        len = 0; escaped = false; inFrame = true
                    }
                    !inFrame -> Unit
                    b == ESCAPE && !escaped -> escaped = true
                    else -> {
                        val v = if (escaped) b xor 0x20 else b
                        escaped = false
                        if (len >= MAX_FRAME) {
                            overflowCount++
                            len = 0; inFrame = false
                        } else {
                            if (len == buf.size)
                                buf = buf.copyOf(buf.size * 2)
                            buf[len++] = v.toByte()
                        }
                    }
                }
            }
            return frames
        }

        private fun finish(): ByteArray? {
            if (len < 3) return null
            if (fcsUpdate(0xffff, buf, 0, len) != 0xf0b8) {
                badFcsCount++
                return null
            }
            return buf.copyOf(len - 2)
        }
    }
}

// ---------------- minimal PPP (LCP/IPCP/IP6CP, no auth) ----------------

/**
 * PPP client for F5: LCP -> IPCP and/or IP6CP -> data.
 * No PAP/CHAP (Auth option Configure-Rejected once; insisted auth
 * kills the session), no CCP/MPPE, no VJ. Always sends
 * FF03 + 2-byte protocol (legal with or without ACFC/PFC).
 */
internal class F5Ppp(
    private var wantV4: Boolean,
    private var wantV6: Boolean,
    desiredIp4: String?,
    desiredIp6: String?,
    private val solicitDns: Boolean,
    private val solicitNbns: Boolean,
    private val sendFrame: (ByteArray) -> Unit,
    private val log: (String) -> Unit,
    private val onIpPacket: (ByteArray) -> Unit,
) {
    companion object {
        const val OUR_MRU = 1400
        const val PROTO_IPV4 = 0x0021
        const val PROTO_IPV6 = 0x0057
        const val PROTO_IPCP = 0x8021
        const val PROTO_IP6CP = 0x8057
        const val PROTO_LCP = 0xc021
        private const val RETRANSMIT_MS = 3_000L
        private const val MAX_ROUNDS = 10
    }

    @Volatile var networkUp = false; private set
    @Volatile var deadReason: String? = null; private set
    @Volatile var peerMru = 1500; private set
    @Volatile var outgoingAsyncmap = 0xffffffffL; private set
    var localIp4: String? = desiredIp4
        ?.takeIf { OcUtil.isIpv4(it) && it != "0.0.0.0" }
        private set
    var peerIp4: String? = null; private set
    var localIp6LinkLocal: String? = null; private set
    val dnsFromIpcp = ArrayList<String>()
    val nbnsFromIpcp = ArrayList<String>()

    private val random = SecureRandom()
    private var magic = random.nextInt()
    private var nextId = random.nextInt(256)
    private var terminated = false
    private var authOptionRejected = false
    private var authRejectCount = 0
    private var mruNakSent = false
    private var droppedEarlyLogged = false

    private class Pending(
        var frame: ByteArray, var id: Int, var sentMs: Long,
        var acked: Boolean = false, var rounds: Int = 0)

    private var lcpOptions = mutableListOf(
        opt(1, u16(OUR_MRU)),
        opt(2, u32(0)),
        opt(5, u32(magic)),
        opt(7, ByteArray(0)),
        opt(8, ByteArray(0)),
    )
    private var lcpPending: Pending? = null
    private var peerLcpAcked = false
    private var ipcpOptions = mutableListOf<Pair<Int, ByteArray>>()
    private var ipcpPending: Pending? = null
    private var peerIpcpAcked = false
    private var ipcpStarted = false
    private var ip6Id: ByteArray = identifierFrom(desiredIp6)
    private var ip6cpPending: Pending? = null
    private var peerIp6cpAcked = false
    private var ip6cpStarted = false

    init {
        if (wantV4) {
            ipcpOptions += 3 to ipBytes(desiredIp4 ?: "0.0.0.0")
            if (solicitDns) {
                ipcpOptions += 129 to ipBytes("0.0.0.0")
                ipcpOptions += 131 to ipBytes("0.0.0.0")
            }
            if (solicitNbns) {
                ipcpOptions += 130 to ipBytes("0.0.0.0")
                ipcpOptions += 132 to ipBytes("0.0.0.0")
            }
        }
    }

    fun start() {
        lcpPending = sendConfigure(PROTO_LCP, lcpOptions.map {
            (it[0].toInt() and 0xff) to
                it.copyOfRange(2, it.size) })
    }

    fun tick(nowMs: Long) {
        if (deadReason != null || terminated) return
        for (pending in listOf(lcpPending, ipcpPending,
                               ip6cpPending)) {
            if (pending == null || pending.acked) continue
            if (nowMs - pending.sentMs >= RETRANSMIT_MS) {
                pending.sentMs = nowMs
                try { sendFrame(pending.frame) }
                catch (e: Exception) {
                    die("ارسال PPP ناموفق بود: ${e.message}")
                    return
                }
            }
        }
        // No assumed peer ack: networkUp requires the peer's real
        // Configure-Request acked by us; negotiate() deadline fails
        // the connect otherwise.
        checkNetworkUp()
    }

    fun sendEchoRequest() {
        if (deadReason != null || terminated) return
        sendControl(PROTO_LCP, 9, newId(), u32(magic))
    }

    fun terminate() {
        if (terminated) return
        terminated = true
        try {
            sendControl(PROTO_LCP, 5, newId(), ByteArray(0))
        } catch (_: Exception) {}
    }

    fun sendIpPacket(packet: ByteArray) {
        if (!networkUp || deadReason != null || terminated) return
        if (packet.isEmpty()) return
        val proto = when (packet[0].toInt() ushr 4) {
            4 -> if (wantV4) PROTO_IPV4 else return
            6 -> if (wantV6) PROTO_IPV6 else return
            else -> return
        }
        if (packet.size > peerMru) {
            log("oversize IP packet dropped " +
                "(${packet.size} > peer MRU $peerMru)")
            return
        }
        sendFrame(frame(proto, packet))
    }

    fun onFrame(raw: ByteArray) {
        if (deadReason != null || terminated) return
        var frame = raw
        if (frame.size >= 2 && frame[0] == 0xff.toByte() &&
            frame[1] == 0x03.toByte())
            frame = frame.copyOfRange(2, frame.size)
        if (frame.isEmpty()) return
        val proto: Int
        val payload: ByteArray
        if (frame[0].toInt() and 1 == 1) {
            proto = frame[0].toInt() and 0xff
            payload = frame.copyOfRange(1, frame.size)
        } else {
            if (frame.size < 2) return
            proto = u16At(frame, 0)
            payload = frame.copyOfRange(2, frame.size)
        }
        when (proto) {
            PROTO_LCP -> handleLcp(payload)
            PROTO_IPCP -> if (lcpOpen()) handleNcp(
                PROTO_IPCP, payload) else log("IPCP before LCP")
            PROTO_IP6CP -> if (lcpOpen()) handleNcp(
                PROTO_IP6CP, payload) else log("IP6CP before LCP")
            PROTO_IPV4, PROTO_IPV6 -> deliver(proto, payload)
            else -> {
                if (lcpOpen()) {
                    val rejected = u16(proto) + payload.copyOf(
                        minOf(payload.size,
                            (peerMru - 10).coerceAtLeast(0)))
                    sendControl(PROTO_LCP, 8, newId(), rejected)
                }
            }
        }
    }

    private fun deliver(proto: Int, packet: ByteArray) {
        val version = if (packet.isEmpty()) -1
                      else packet[0].toInt() ushr 4
        if ((proto == PROTO_IPV4 && version != 4) ||
            (proto == PROTO_IPV6 && version != 6)) return
        if (!networkUp) {
            if (!droppedEarlyLogged) {
                droppedEarlyLogged = true
                log("IP packet before network up dropped")
            }
            return
        }
        onIpPacket(packet)
    }

    private fun lcpOpen(): Boolean =
        lcpPending?.acked == true && peerLcpAcked

    private fun checkNetworkUp() {
        if (networkUp || deadReason != null) return
        if (!lcpOpen()) return
        if (wantV4 && !(ipcpPending?.acked == true &&
                peerIpcpAcked)) return
        if (wantV6 && !(ip6cpPending?.acked == true &&
                peerIp6cpAcked)) return
        if (!wantV4 && !wantV6) {
            die("هیچ خانواده‌ی IP برای تونل F5 فعال نیست")
            return
        }
        networkUp = true
        log("PPP network up (v4=$wantV4 v6=$wantV6)")
    }

    private fun die(reason: String) {
        if (deadReason == null) {
            deadReason = reason
            log(reason)
        }
    }

    private fun handleLcp(p: ByteArray) {
        val pkt = parseControl(p) ?: return
        val (code, id, data) = pkt
        when (code) {
            1 -> {
                if (networkUp) {
                    die("سرور F5 مذاکره‌ی PPP را از اول شروع کرد؛ اتصال بسته شد")
                    return
                }
                val options = parseOptions(data) ?: run {
                    log("malformed LCP options dropped"); return }
                var nak = ByteArray(0)
                var reject = ByteArray(0)
                var newPeerMru: Int? = null
                var newAsyncmap: Long? = null
                for ((type, value) in options) {
                    when (type) {
                        1 -> if (value.size == 2) {
                            val mru = u16At(value, 0)
                            if (mru < 576 && !mruNakSent) {
                                mruNakSent = true
                                nak += opt(1, u16(OUR_MRU))
                            } else newPeerMru =
                                mru.coerceIn(296, 16384)
                        } else reject += opt(type, value)
                        2 -> if (value.size == 4)
                            newAsyncmap = u32At(value, 0)
                            else reject += opt(type, value)
                        3 -> {
                            // Idempotent re-reject: a retransmitted
                            // Configure-Request (our Reject was lost)
                            // gets the same Reject, not a dead session.
                            if (++authRejectCount > 10) {
                                die("سرور F5 احراز هویت PPP (PAP/CHAP) می‌خواهد که پشتیبانی نمی‌شود")
                                return
                            }
                            authOptionRejected = true
                            reject += opt(type, value)
                        }
                        5 -> if (value.size == 4) {
                            if (u32At(value, 0) ==
                                (magic.toLong() and 0xffffffffL))
                                nak += opt(5, u32(
                                    random.nextInt()))
                        } else reject += opt(type, value)
                        7, 8 -> if (value.isNotEmpty())
                            reject += opt(type, value)
                        else -> reject += opt(type, value)
                    }
                }
                when {
                    reject.isNotEmpty() ->
                        sendControl(PROTO_LCP, 4, id, reject)
                    nak.isNotEmpty() ->
                        sendControl(PROTO_LCP, 3, id, nak)
                    else -> {
                        newPeerMru?.let { peerMru = it }
                        newAsyncmap?.let { outgoingAsyncmap = it }
                        sendControl(PROTO_LCP, 2, id, data)
                        peerLcpAcked = true
                        maybeStartNcps()
                    }
                }
            }
            2, 3, 4 -> {
                val pending = lcpPending ?: return
                if (id != pending.id || pending.acked) return
                when (code) {
                    2 -> {
                        pending.acked = true
                        maybeStartNcps()
                    }
                    3 -> {
                        if (++pending.rounds > MAX_ROUNDS)
                            return die("مذاکره‌ی LCP با F5 به نتیجه نرسید")
                        val options = parseOptions(data) ?: return
                        for ((type, value) in options) {
                            lcpOptions = lcpOptions.map { o ->
                                if ((o[0].toInt() and 0xff) != type)
                                    o
                                else when (type) {
                                    1 -> if (value.size == 2)
                                        opt(1, u16(u16At(value, 0)
                                            .coerceIn(576, OUR_MRU)))
                                        else o
                                    2 -> if (value.size == 4)
                                        opt(2, value) else o
                                    5 -> if (value.size == 4) {
                                        magic = u32At(value, 0)
                                            .toInt()
                                        opt(5, value)
                                    } else o
                                    else -> o
                                }
                            }.toMutableList()
                        }
                        resendLcp()
                    }
                    4 -> {
                        if (++pending.rounds > MAX_ROUNDS)
                            return die("مذاکره‌ی LCP با F5 به نتیجه نرسید")
                        val options = parseOptions(data) ?: return
                        val rejected = options.map { it.first }
                            .toSet()
                        lcpOptions = lcpOptions.filter {
                            (it[0].toInt() and 0xff) !in rejected
                        }.toMutableList()
                        resendLcp()
                    }
                }
            }
            5 -> {
                sendControl(PROTO_LCP, 6, id, ByteArray(0))
                die("سرور F5 نشست PPP را بست")
            }
            8 -> {
                if (data.size >= 2) when (u16At(data, 0)) {
                    PROTO_IPCP -> disableFamily(v4 = true)
                    PROTO_IP6CP -> disableFamily(v4 = false)
                }
            }
            9 -> {
                val rest = if (data.size > 4)
                    data.copyOfRange(4, data.size)
                    else ByteArray(0)
                sendControl(PROTO_LCP, 10, id, u32(magic) + rest)
            }
            else -> Unit
        }
    }

    private fun disableFamily(v4: Boolean) {
        if (v4) {
            if (!wantV4) return
            wantV4 = false
            log("IPCP protocol-rejected; IPv4 disabled")
        } else {
            if (!wantV6) return
            wantV6 = false
            log("IP6CP protocol-rejected; IPv6 disabled")
        }
        if (!wantV4 && !wantV6)
            die("سرور F5 هر دو خانواده‌ی IP را رد کرد")
        else checkNetworkUp()
    }

    private fun resendLcp() {
        val pending = sendConfigure(PROTO_LCP, lcpOptions.map {
            (it[0].toInt() and 0xff) to
                it.copyOfRange(2, it.size) })
        pending.rounds = lcpPending?.rounds ?: 0
        lcpPending = pending
    }

    private fun maybeStartNcps() {
        if (!lcpOpen()) return
        if (wantV4 && !ipcpStarted) {
            ipcpStarted = true
            ipcpPending = sendConfigure(PROTO_IPCP, ipcpOptions)
        }
        if (wantV6 && !ip6cpStarted) {
            ip6cpStarted = true
            ip6cpPending = sendConfigure(PROTO_IP6CP,
                listOf(1 to ip6Id))
        }
        checkNetworkUp()
    }

    private fun handleNcp(proto: Int, p: ByteArray) {
        val pkt = parseControl(p) ?: return
        val (code, id, data) = pkt
        val isV4 = proto == PROTO_IPCP
        when (code) {
            1 -> {
                val options = parseOptions(data) ?: return
                var reject = ByteArray(0)
                for ((type, value) in options) {
                    val acceptable = if (isV4)
                        type == 3 && value.size == 4
                    else type == 1 && value.size == 8
                    if (!acceptable) reject += opt(type, value)
                }
                if (reject.isNotEmpty()) {
                    sendControl(proto, 4, id, reject)
                    return
                }
                if (isV4) {
                    val peerOpt = options.firstOrNull { it.first == 3 }
                    if (peerOpt != null &&
                        ipString(peerOpt.second) == "0.0.0.0") {
                        // Ask peer to pick a real address.
                        sendControl(proto, 3, id,
                            opt(3, ipBytes(localIp4 ?: "10.0.0.1")))
                        return
                    }
                }
                for ((type, value) in options)
                    if (isV4 && type == 3) peerIp4 = ipString(value)
                sendControl(proto, 2, id, data)
                if (isV4) peerIpcpAcked = true
                else peerIp6cpAcked = true
                checkNetworkUp()
            }
            2, 3, 4 -> {
                val pending = (if (isV4) ipcpPending
                               else ip6cpPending) ?: return
                if (id != pending.id || pending.acked) return
                when (code) {
                    2 -> {
                        if (isV4 && (localIp4 == null ||
                                localIp4 == "0.0.0.0" ||
                                !OcUtil.isIpv4(localIp4!!))) {
                            return die("سرور F5 آدرس IPv4 معتبر نداد")
                        }
                        pending.acked = true
                        if (!isV4) updateLinkLocal()
                        checkNetworkUp()
                    }
                    3 -> {
                        if (++pending.rounds > MAX_ROUNDS)
                            return die("مذاکره‌ی ${if (isV4) "IPCP" else "IP6CP"} با F5 به نتیجه نرسید")
                        val options = parseOptions(data) ?: return
                        if (isV4) {
                            for ((type, value) in options) {
                                if (value.size != 4) continue
                                when (type) {
                                    3 -> {
                                        val ip = ipString(value)
                                        if (ip == "0.0.0.0") {
                                            return die(
                                                "سرور F5 آدرس IPv4 نداد")
                                        }
                                        localIp4 = ip
                                    }
                                    129, 131 -> addUnique(
                                        dnsFromIpcp,
                                        ipString(value))
                                    130, 132 -> addUnique(
                                        nbnsFromIpcp,
                                        ipString(value))
                                    else -> continue
                                }
                                setIpcpOption(type, value)
                            }
                            val rounds = pending.rounds
                            ipcpPending = sendConfigure(
                                PROTO_IPCP, ipcpOptions)
                            ipcpPending?.rounds = rounds
                        } else {
                            for ((type, value) in options)
                                if (type == 1 && value.size == 8)
                                    ip6Id = value.copyOf()
                            val rounds = pending.rounds
                            ip6cpPending = sendConfigure(
                                PROTO_IP6CP, listOf(1 to ip6Id))
                            ip6cpPending?.rounds = rounds
                        }
                    }
                    4 -> {
                        if (++pending.rounds > MAX_ROUNDS)
                            return die("مذاکره‌ی ${if (isV4) "IPCP" else "IP6CP"} با F5 به نتیجه نرسید")
                        val options = parseOptions(data) ?: return
                        val rejected = options.map { it.first }
                            .toSet()
                        if (isV4) {
                            if (3 in rejected &&
                                (localIp4 == null ||
                                    localIp4 == "0.0.0.0"))
                                return die("سرور F5 آدرس IPv4 نداد (IPCP رد شد)")
                            ipcpOptions = ipcpOptions.filter {
                                it.first !in rejected
                            }.toMutableList()
                            val rounds = pending.rounds
                            ipcpPending = sendConfigure(
                                PROTO_IPCP, ipcpOptions)
                            ipcpPending?.rounds = rounds
                        } else {
                            disableFamily(v4 = false)
                        }
                    }
                }
            }
            5 -> {
                sendControl(proto, 6, id, ByteArray(0))
                disableFamily(v4 = isV4)
            }
            else -> Unit
        }
    }

    private fun setIpcpOption(type: Int, value: ByteArray) {
        val idx = ipcpOptions.indexOfFirst { it.first == type }
        if (idx >= 0) ipcpOptions[idx] = type to value.copyOf()
        else ipcpOptions += type to value.copyOf()
    }

    private fun addUnique(list: ArrayList<String>, v: String) {
        if (v != "0.0.0.0" && v !in list) list += v
    }

    private fun updateLinkLocal() {
        if (ip6Id.all { it == 0.toByte() }) return
        val sb = StringBuilder("fe80::")
        for (i in 0 until 4) {
            if (i > 0) sb.append(':')
            sb.append("%x".format(
                ((ip6Id[i * 2].toInt() and 0xff) shl 8) or
                    (ip6Id[i * 2 + 1].toInt() and 0xff)))
        }
        localIp6LinkLocal = sb.toString()
    }

    private fun identifierFrom(ip6: String?): ByteArray {
        if (ip6 != null) {
            try {
                val bytes = InetAddress.getByName(ip6).address
                if (bytes.size == 16)
                    return bytes.copyOfRange(8, 16)
            } catch (_: Exception) {}
        }
        return ByteArray(8)
    }

    private fun newId(): Int {
        nextId = (nextId + 1) and 0xff
        return nextId
    }

    private fun frame(proto: Int, payload: ByteArray): ByteArray =
        byteArrayOf(0xff.toByte(), 0x03) + u16(proto) + payload

    private fun sendControl(proto: Int, code: Int, id: Int,
                            data: ByteArray) {
        val body = byteArrayOf(code.toByte(), id.toByte()) +
            u16(data.size + 4) + data
        sendFrame(frame(proto, body))
    }

    private fun sendConfigure(
        proto: Int,
        options: List<Pair<Int, ByteArray>>,
    ): Pending {
        val id = newId()
        val data = options.fold(ByteArray(0)) { acc, (t, v) ->
            acc + opt(t, v) }
        val body = byteArrayOf(1, id.toByte()) +
            u16(data.size + 4) + data
        val wire = frame(proto, body)
        sendFrame(wire)
        return Pending(wire, id, System.currentTimeMillis())
    }

    private data class Control(
        val code: Int, val id: Int, val data: ByteArray)

    private fun parseControl(p: ByteArray): Control? {
        if (p.size < 4) return null
        val declared = u16At(p, 2)
        if (declared < 4) return null
        val len = minOf(declared, p.size)
        return Control(p[0].toInt() and 0xff,
            p[1].toInt() and 0xff, p.copyOfRange(4, len))
    }

    private fun parseOptions(
        data: ByteArray): List<Pair<Int, ByteArray>>? {
        val out = ArrayList<Pair<Int, ByteArray>>()
        var i = 0
        while (i < data.size) {
            if (i + 2 > data.size) return null
            val type = data[i].toInt() and 0xff
            val len = data[i + 1].toInt() and 0xff
            if (len < 2 || i + len > data.size) return null
            out += type to data.copyOfRange(i + 2, i + len)
            i += len
        }
        return out
    }

    private fun opt(type: Int, value: ByteArray): ByteArray =
        byteArrayOf(type.toByte(), (value.size + 2).toByte()) + value

    private fun u16(v: Int) = byteArrayOf(
        (v ushr 8).toByte(), v.toByte())

    private fun u32(v: Int) = byteArrayOf(
        (v ushr 24).toByte(), (v ushr 16).toByte(),
        (v ushr 8).toByte(), v.toByte())

    private fun u16At(b: ByteArray, off: Int): Int =
        ((b[off].toInt() and 0xff) shl 8) or
            (b[off + 1].toInt() and 0xff)

    private fun u32At(b: ByteArray, off: Int): Long =
        ((b[off].toLong() and 0xff) shl 24) or
            ((b[off + 1].toLong() and 0xff) shl 16) or
            ((b[off + 2].toLong() and 0xff) shl 8) or
            (b[off + 3].toLong() and 0xff)

    private fun ipBytes(ip: String): ByteArray {
        val parts = ip.split('.')
        if (parts.size != 4) return ByteArray(4)
        return ByteArray(4) {
            (parts[it].toIntOrNull() ?: 0).toByte() }
    }

    private fun ipString(b: ByteArray): String =
        b.joinToString(".") { (it.toInt() and 0xff).toString() }
}
