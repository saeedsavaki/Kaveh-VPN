package app.kaveh.vpn.core.openconnect

import java.io.BufferedInputStream
import java.io.ByteArrayInputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.UUID
import java.util.concurrent.ConcurrentLinkedQueue
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLException
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.xml.parsers.DocumentBuilderFactory
import org.w3c.dom.Document
import org.w3c.dom.Element
import org.w3c.dom.Node

/**
 * GlobalProtect engine (portal/gateway HTTPS auth + ESP-in-UDP or TLS tunnel).
 *
 * Behaviour re-derived from the protocol spec in /tmp/oc-gp.md (OpenConnect
 * documentation and published traces). No third-party code copied.
 *
 * Supported: portal prelogin/getconfig with gateway selection, direct-gateway
 * fallback, gateway login with JS/XML challenge (OTP) loop, jnlp parsing,
 * gateway getconfig -> [OcIpConfig], ESP (AES-CBC + HMAC-SHA1-96 / SHA256-128)
 * probed first with ICMP monitor-ping activation and DPD, TLS tunnel fallback
 * (START_TUNNEL + 16-byte framing + keepalive echo), best-effort HIP
 * check/report (async on a daemon thread after the tunnel is up, so it
 * never delays connect; cancelled by close()), best-effort logout on close.
 *
 * NOT supported (disclosed): SAML/SSO (detected at prelogin, clear Persian
 * error), ESP AES-GCM (not advertised), portal root-ca custom trust for
 * gateway-by-IP (platform trust only via OcHttp), client-cert/Kerberos/
 * pre-logon auth, rekey/reconnect after tunnel death (death -> onClosed).
 *
 * [socketFactory] is for tests: when non-null, every TCP connection (HTTP and
 * the TLS tunnel) is made through it and HTTP is spoken by a minimal built-in
 * client, so a fake plain-socket server can drive the whole engine. In
 * production it is null: HTTPS goes through [OcHttpConnection] (SNI + hostname
 * verification + platform trust) and the TLS tunnel uses its own SSLSocket
 * (the START_TUNNEL handshake is not HTTP, so it cannot go through the HTTP
 * layer). Every socket is protect()ed fail-closed before connect/use.
 */
class GpEngine(
    host: String,
    port: Int,
    creds: OcCredentials,
    cb: OcCallbacks,
    internal val socketFactory: ((String, Int) -> Socket)? = null,
    internal val datagramFactory: () -> DatagramSocket = { DatagramSocket() },
    internal val hostId: String = UUID.randomUUID().toString(),
    internal val computer: String = "Kaveh",
    internal val espProbeTimeoutMs: Int = 5_000,
) : OcEngine(host, port, creds, cb) {

    // ---- session state (filled by authenticate/connect) ----
    @Volatile private var gatewayHost: String = host
    @Volatile private var gatewayPort: Int = port
    @Volatile private var gatewayIpv4: String? = null
    @Volatile private var jnlp: GpProto.Jnlp? = null
    @Volatile private var config: GpProto.GpConfig? = null
    @Volatile private var portalUserAuthCookie: String = "empty"
    @Volatile private var portalPrelogonCookie: String = "empty"

    // ---- tunnel state ----
    @Volatile private var espSocket: DatagramSocket? = null
    @Volatile private var espState: EspState? = null
    @Volatile private var tlsSocket: Socket? = null
    @Volatile private var tlsIn: BufferedInputStream? = null
    @Volatile private var tlsOut: OutputStream? = null
    @Volatile private var lastTlsSendMs: Long = 0
    @Volatile private var lastInboundMs: Long = 0
    @Volatile private var sessionStartMs: Long = 0
    private val pendingInbound = ConcurrentLinkedQueue<ByteArray>()
    private val sendLock = Any()
    @Volatile private var logoutDone = false
    private val random = SecureRandom()
    /** Shared across portal+gateway in one connect: OTP submitted once. */
    @Volatile private var otpUsedShared = false
    @Volatile private var concatTriedShared = false
    private val activeHttps =
        java.util.Collections.newSetFromMap(
            java.util.concurrent.ConcurrentHashMap<GpHttp, Boolean>())

    // ---- async HIP state (guarded by hipLock for log/cancel ordering) ----
    private val hipLock = Any()
    @Volatile private var hipCancelled = false
    @Volatile private var hipGeneration = 0
    @Volatile private var hipThread: Thread? = null
    @Volatile private var hipHttp: GpHttp? = null

    private class EspState(val cfg: GpProto.EspConfig) {
        @Volatile var outSeq: Long = 0
        val replay = GpProto.ReplayWindow()
    }

    // =====================================================================
    // OcEngine API
    // =====================================================================

    override fun authenticate(timeoutMs: Int) {
        val gen = beginAttempt(authOnly = true)
        val deadline = System.currentTimeMillis() + timeoutMs
        try {
            authAndConfig(deadline, gen)
            checkAlive(gen)
        } finally {
            authOnly = false
            // Auth-only probe: do not leave a live session behind.
            logoutBestEffort(async = false)
        }
    }

    override fun connect(timeoutMs: Int) {
        val gen = beginAttempt(authOnly = false)
        val deadline = System.currentTimeMillis() + timeoutMs
        try {
            val cfg = authAndConfig(deadline, gen)
            checkAlive(gen)
            var mtu = 1400
            val esp = cfg.esp
            var espUp = false
            if (esp != null && esp.supported) {
                espUp = tryEsp(esp, cfg)
                if (espUp) mtu = 1350 else cb.log("GlobalProtect: ESP جواب نداد، تونل TLS")
            } else if (esp != null) {
                cb.log("GlobalProtect: ESP با الگوریتم ${esp.encAlgo}/${esp.hmacAlgo} پشتیبانی نمی‌شود، تونل TLS")
            }
            checkAlive(gen)
            if (!espUp) openTlsTunnel(cfg, deadline)
            checkAlive(gen)
            lastInboundMs = System.currentTimeMillis()
            sessionStartMs = lastInboundMs
            val expDelay = GpProto.expiryDelayMs(
                cfg.lifetimeSec, cfg.timeoutSec,
                sessionStartMs, sessionStartMs)
            if (expDelay != null)
                cb.log("GlobalProtect: عمر کلید/نشست " +
                    "${expDelay / 1000} ثانیه؛ قبل انقضا " +
                    "اتصال دوباره می‌شه")
            try {
                cb.onIpConfig(cfg.ip.copy(mtu = mtu))
            } catch (e: Exception) {
                close()
                throw e
            }
            checkAlive(gen)
            // HIP only after the tunnel is up and connect has been announced;
            // it runs on its own daemon thread and never blocks connect().
            startHipAsync(cfg)
        } catch (e: Throwable) {
            if (!closed) {
                // Self-close sockets on failure; keep session logout.
                cancelHip()
                closeSocketQuietly(tlsSocket); tlsSocket = null
                try { espSocket?.close() } catch (_: Exception) {}
                espSocket = null; espState = null
                logoutBestEffort(async = true)
            }
            throw e
        }
    }

    override fun runLoop() {
        try {
            if (espSocket != null) espLoop() else tlsLoop()
        } catch (e: Exception) {
            if (!closed) notifyClosedOnce("اتصال GlobalProtect قطع شد: ${e.message ?: e.javaClass.simpleName}")
        } finally {
            if (!closed) {
                cancelHip()
                closeSocketQuietly(tlsSocket); tlsSocket = null
                try { espSocket?.close() } catch (_: Exception) {}
                espSocket = null; espState = null
            }
        }
    }

    override fun sendIpPacket(packet: ByteArray) {
        if (closed || packet.isEmpty() || packet.size > 0xffff ||
            OcUtil.ipVersion(packet) == 0) return
        val esp = espSocket
        val state = espState
        if (esp != null && state != null) {
            synchronized(sendLock) {
                try {
                    val seq = ++state.outSeq
                    val iv = ByteArray(16).also { random.nextBytes(it) }
                    val wire = GpProto.espEncrypt(state.cfg, outbound = true, seq, packet, iv)
                    esp.send(DatagramPacket(wire, wire.size))
                } catch (e: Exception) {
                    // Never let a crypto/send failure kill the caller pump.
                    if (!closed) cb.log("GlobalProtect: خطای ارسال ESP: ${e.message}")
                }
            }
            return
        }
        val out = tlsOut ?: return
        synchronized(sendLock) {
            try {
                out.write(GpProto.tlsFrame(packet))
                out.flush()
                lastTlsSendMs = System.currentTimeMillis()
            } catch (e: Exception) {
                if (!closed) cb.log("GlobalProtect: خطای ارسال TLS: ${e.message}")
                closeSocketQuietly(tlsSocket)
            }
        }
    }

    override fun close() {
        if (closed) return
        markClosed()
        cancelHip()
        // Abort any in-flight auth/HIP request socket.
        for (h in activeHttps.toList()) {
            try { h.close() } catch (_: Exception) {}
        }
        closeSocketQuietly(tlsSocket)
        try { espSocket?.close() } catch (_: Exception) {}
        logoutBestEffort(async = true)
    }

    // =====================================================================
    // Auth: portal -> gateway -> getconfig
    // =====================================================================

    private fun authAndConfig(deadline: Long, gen: Int): GpProto.GpConfig {
        otpUsedShared = false
        concatTriedShared = false
        checkAlive(gen)
        val skipPortal = creds.authGroup.equals("gateway", ignoreCase = true)
        if (!skipPortal) {
            val policy = tryPortal(deadline)
            if (policy != null && policy.gateways.isNotEmpty()) {
                val gw = GpProto.selectGateway(policy.gateways, creds.authGroup)
                    ?: throw OcAuthException(
                        if (creds.authGroup.isNotBlank())
                            "GlobalProtect: گیت‌وی «${creds.authGroup}» روی این پورتال نیست"
                        else "GlobalProtect: گیت‌وی پیدا نشد")
                portalUserAuthCookie = policy.portalUserAuthCookie ?: "empty"
                portalPrelogonCookie = policy.portalPrelogonCookie ?: "empty"
                if (policy.rootCaPem != null) {
                    // Disclosed gap: custom trust scoped to portal root-ca is not
                    // implemented; gateway TLS uses platform trust only.
                    cb.log("GlobalProtect: پورتال root-ca فرستاد؛ اعتماد سفارشی پیاده نشده (فقط اعتماد سیستمی)")
                }
                gatewayHost = gw.ipv4 ?: gw.name
                gatewayIpv4 = gw.ipv4
                gatewayPort = if (gatewayHost.equals(host, ignoreCase = true)) port else 443
                cb.log("GlobalProtect: گیت‌وی ${gw.name} انتخاب شد")
            } else {
                cb.log("GlobalProtect: پورتال جواب نداد/گیت‌وی نداشت، اتصال مستقیم به گیت‌وی")
                gatewayHost = host; gatewayPort = port; gatewayIpv4 = null
            }
        }
        checkAlive(gen)
        gatewayLogin(deadline)
        checkAlive(gen)
        val cfg = gatewayGetConfig(deadline)
        checkAlive(gen)
        config = cfg
        return cfg
    }

    /** Returns policy, or null when the portal endpoint is absent (direct-gateway fallback). Auth errors throw. */
    private fun tryPortal(deadline: Long): GpProto.PortalPolicy? {
        val http = newHttp(host, port, deadline)
        try {
            val pre = http.post("/global-protect/prelogin.esp" + preloginQuery(), emptyMap())
            val prelogin = GpProto.parsePrelogin(pre.text)
            if (prelogin != null) checkSaml(prelogin)
            if (pre.status !in 200..299 || prelogin == null) {
                if (pre.status == 512) throw OcAuthException("GlobalProtect: ${GpProto.parseChallenge(pre.text)?.message ?: "خطای احراز هویت پورتال"}")
                return null // endpoint absent / not a portal -> direct gateway
            }
            val form = LinkedHashMap<String, String>()
            form["user"] = creds.username
            form["passwd"] = creds.password
            form["inputStr"] = ""
            form["ok"] = "Login"
            form["clientVer"] = "4100"
            form["portal-userauthcookie"] = ""
            form["portal-prelogonuserauthcookie"] = ""
            form["clientos"] = CLIENT_OS
            form["clientgpversion"] = CLIENT_VERSION
            form["computer"] = computer
            form["os-version"] = OS_VERSION
            form["host-id"] = hostId
            form["prelogin-cookie"] = ""
            form["ipv6-support"] = "yes"
            form["serialno"] = ""
            form["csc-digest"] = ""
            form["config-digest"] = ""
            form["csc-support"] = "yes"
            val body = challengeLoop(http, "/global-protect/getconfig.esp", form, deadline)
            val policy = GpProto.parsePortalPolicy(body)
                ?: throw OcException("GlobalProtect: پاسخ پورتال قابل خواندن نیست")
            return policy
        } finally {
            http.close()
        }
    }

    private fun gatewayLogin(deadline: Long) {
        val http = newHttp(gatewayHost, gatewayPort, deadline)
        try {
            // Prelogin is mainly for SAML detection; absence is not fatal.
            try {
                val pre = http.post("/ssl-vpn/prelogin.esp" + preloginQuery(), emptyMap())
                GpProto.parsePrelogin(pre.text)?.let { checkSaml(it) }
            } catch (e: OcAuthException) {
                throw e
            } catch (e: Exception) {
                cb.log("GlobalProtect: prelogin گیت‌وی ناموفق (${e.message})، ادامه با login")
            }
            val form = LinkedHashMap<String, String>()
            form["prot"] = "https:"
            form["server"] = gatewayHost
            form["inputStr"] = ""
            form["jnlpReady"] = "jnlpReady"
            form["user"] = creds.username
            form["passwd"] = creds.password
            form["computer"] = computer
            form["ok"] = "Login"
            form["direct"] = "yes"
            form["clientVer"] = "4100"
            form["os-version"] = OS_VERSION
            form["preferred-ip"] = ""
            form["preferred-ipv6"] = ""
            form["clientos"] = CLIENT_OS
            form["clientgpversion"] = CLIENT_VERSION
            form["portal-userauthcookie"] = portalUserAuthCookie
            form["portal-prelogonuserauthcookie"] = portalPrelogonCookie
            form["host-id"] = hostId
            form["prelogin-cookie"] = ""
            form["ipv6-support"] = "yes"
            form["client-ip"] = localIpv4()
            form["client-ipv6"] = ""
            form["internal"] = "no"
            form["serialno"] = ""
            form["connect-method"] = "on-demand"
            form["selection-type"] = "auto"
            val body = challengeLoop(http, "/ssl-vpn/login.esp", form, deadline)
            val parsed = GpProto.parseJnlp(body)
                ?: throw OcAuthException("GlobalProtect: ورود به گیت‌وی ناموفق بود")
            if (parsed.authcookie.isBlank()) throw OcAuthException("GlobalProtect: ورود به گیت‌وی ناموفق بود")
            jnlp = parsed
            if (!parsed.portalUserAuthCookie.isNullOrBlank()) portalUserAuthCookie = parsed.portalUserAuthCookie
            if (!parsed.portalPrelogonCookie.isNullOrBlank()) portalPrelogonCookie = parsed.portalPrelogonCookie
            cb.log("GlobalProtect: ورود به گیت‌وی انجام شد")
        } finally {
            http.close()
        }
    }

    private fun gatewayGetConfig(deadline: Long): GpProto.GpConfig {
        val j = jnlp ?: throw OcException("GlobalProtect: اول باید وارد شد")
        val http = newHttp(gatewayHost, gatewayPort, deadline)
        try {
            val form = LinkedHashMap<String, String>()
            form["user"] = j.user.ifBlank { creds.username }
            form["preferred-ip"] = j.preferredIp ?: ""
            form["preferred-ipv6"] = ""
            form["portal"] = j.portal
            form["authcookie"] = j.authcookie
            form["client-type"] = "1"
            form["os-version"] = OS_VERSION
            form["app-version"] = CLIENT_VERSION
            form["protocol-version"] = "p1"
            form["clientos"] = CLIENT_OS
            // Advertise only what is implemented (no GCM) so the server picks CBC.
            form["enc-algo"] = "aes-128-cbc,aes-256-cbc,"
            form["hmac-algo"] = "sha1,sha256,"
            val resp = http.post("/ssl-vpn/getconfig.esp", form)
            if (resp.status !in 200..299) throw OcException("GlobalProtect: گرفتن تنظیمات تونل ناموفق بود (HTTP ${resp.status})")
            val cfg = GpProto.parseGetConfig(resp.text)
                ?: throw OcException("GlobalProtect: پاسخ تنظیمات تونل قابل خواندن نیست")
            if (!cfg.needTunnel) throw OcException("GlobalProtect: سرور تونل نمی‌دهد (need-tunnel=no)")
            if (cfg.ip.addr == null && cfg.ip.addr6 == null) throw OcException("GlobalProtect: سرور آی‌پی نداد")
            cb.log("GlobalProtect: تنظیمات تونل گرفته شد")
            return cfg
        } finally {
            http.close()
        }
    }

    /**
     * POSTs [form] to [path], answering challenge/OTP rounds and one
     * password+OTP concatenated retry. Returns the success body.
     * Challenge answer comes from creds.otp (first challenge only).
     */
    private fun challengeLoop(http: GpHttp, path: String, form: LinkedHashMap<String, String>, deadline: Long): String {
        // otpUsed/concat state is shared portal+gateway (fields),
        // so one connect submits the OTP at most once in total.
        var rounds = 0
        while (true) {
            if (closed) throw OcException("GlobalProtect: اتصال لغو شد")
            if (System.currentTimeMillis() > deadline) throw OcException("GlobalProtect: زمان احراز هویت تمام شد")
            val resp = http.post(path, form)
            val text = resp.text
            val challenge = GpProto.parseChallenge(text)
            if (challenge != null) {
                if (challenge.isError) {
                    // One retry with password+OTP concatenated (RADIUS style).
                    // Only when the server actually hints at
                    // a second factor: a plain wrong-password
                    // error used to burn the OTP on a
                    // password+OTP retry and add a failed
                    // attempt toward account lockout.
                    val otpHint = Regex(
                        "(?i)otp|token|passcode|one[- ]?time|" +
                            "second|2fa|mfa|challenge|verification")
                        .containsMatchIn(challenge.message)
                    if (otpHint && !concatTriedShared && creds.otp.isNotEmpty() && !otpUsedShared &&
                        form["inputStr"].isNullOrEmpty() && form["passwd"] == creds.password
                    ) {
                        guardOtpSubmission()
                        concatTriedShared = true
                        otpUsedShared = true
                        form["passwd"] = creds.password + creds.otp
                        continue
                    }
                    throw OcAuthException("GlobalProtect: ${challenge.message.ifBlank { "نام کاربری یا رمز عبور اشتباه است" }}")
                }
                if (++rounds > 5) throw OcAuthException("GlobalProtect: چالش احراز هویت بیش از حد تکرار شد")
                guardOtpSubmission()
                if (otpUsedShared || creds.otp.isEmpty()) {
                    throw OcAuthException(
                        "GlobalProtect: کد یکبارمصرف لازم است" +
                            if (challenge.message.isNotBlank()) ": ${challenge.message}" else ""
                    )
                }
                otpUsedShared = true
                form["passwd"] = creds.otp
                form["inputStr"] = challenge.inputStr
                continue
            }
            if (resp.status == 512) throw OcAuthException("GlobalProtect: نام کاربری یا رمز عبور اشتباه است")
            if (resp.status !in 200..299) throw OcException("GlobalProtect: سرور خطا داد (HTTP ${resp.status})")
            return text
        }
    }

    private fun checkSaml(prelogin: GpProto.Prelogin) {
        if (!prelogin.samlMethod.isNullOrBlank() || !prelogin.samlRequest.isNullOrBlank()) {
            throw OcAuthException(
                "GlobalProtect: این سرور ورود SAML/SSO می‌خواهد که در کاوه پشتیبانی نمی‌شود؛ " +
                    "با نام کاربری و رمز عبور نمی‌شود وارد شد"
            )
        }
    }

    private fun preloginQuery(): String =
        "?kerberos-support=yes&tmp=tmp&clientVer=4100&host-id=${GpProto.urlEncode(hostId)}" +
            "&clientos=$CLIENT_OS&os-version=${GpProto.urlEncode(OS_VERSION)}&ipv6-support=yes&default-browser=0"

    private fun localIpv4(): String = try {
        InetAddress.getLocalHost().hostAddress ?: ""
    } catch (_: Exception) { "" }

    // =====================================================================
    // HIP (best-effort, async after tunnel up)
    // =====================================================================

    /** Immutable copy of everything HIP needs; the background thread never
     *  touches the mutable session fields, so close()/reconnect cannot race it. */
    private data class HipSnapshot(
        val host: String,
        val port: Int,
        val user: String,
        val portal: String,
        val domain: String,
        val authcookie: String,
        val clientIp: String,
        val clientIpv6: String,
    )

    private fun hipAborted(gen: Int): Boolean =
        closed || hipCancelled || gen != hipGeneration

    /** Logs only while this HIP run is still live. The check and the log are
     *  atomic w.r.t. cancelHip(), so nothing is logged after close(). */
    private fun hipLog(gen: Int, message: String) {
        synchronized(hipLock) {
            if (!hipAborted(gen)) {
                try { cb.log(message) } catch (_: Throwable) {}
            }
        }
    }

    private fun startHipAsync(cfg: GpProto.GpConfig) {
        val j = jnlp ?: return
        val snap = HipSnapshot(
            host = gatewayHost,
            port = gatewayPort,
            user = j.user.ifBlank { creds.username },
            portal = j.portal,
            domain = j.domain,
            authcookie = j.authcookie,
            clientIp = cfg.ip.addr ?: "",
            clientIpv6 = cfg.ip.addr6 ?: "",
        )
        val oldHttp: GpHttp?
        synchronized(hipLock) {
            if (closed || hipCancelled) return
            val gen = ++hipGeneration
            oldHttp = hipHttp
            hipHttp = null
            val t = Thread { runHip(snap, gen) }
            t.isDaemon = true
            t.name = "kaveh-gp-hip"
            hipThread = t
            t.start()
        }
        // A second HIP start cancels the first one's socket.
        try { oldHttp?.close() } catch (_: Exception) {}
    }

    /** Cancels a running HIP: no log/effect afterwards, socket closed so the
     *  daemon thread unblocks and dies. Never blocks the caller. */
    private fun cancelHip() {
        val http: GpHttp?
        val thread: Thread?
        synchronized(hipLock) {
            hipCancelled = true
            hipGeneration++
            http = hipHttp
            hipHttp = null
            thread = hipThread
            hipThread = null
        }
        // If the HIP thread has not registered its http yet, its registration
        // check sees hipCancelled and closes it before any request is sent.
        try { http?.close() } catch (_: Exception) {}
        thread?.interrupt()
    }

    /** Arms [http] with the time left until [deadline]; false = give up. */
    private fun hipArm(http: GpHttp, gen: Int, deadline: Long): Boolean {
        if (hipAborted(gen)) return false
        val remaining = deadline - System.currentTimeMillis()
        if (remaining <= 0) {
            hipLog(gen, "GlobalProtect: HIP ناموفق بود، ادامه بدون آن: مهلت تمام شد")
            return false
        }
        http.setReadTimeoutMs(remaining.coerceAtMost(Int.MAX_VALUE.toLong()).toInt())
        return !hipAborted(gen)
    }

    private fun runHip(snap: HipSnapshot, gen: Int) {
        // Independent budget: HIP no longer eats the connect deadline.
        val deadline = System.currentTimeMillis() + HIP_DEADLINE_MS
        var http: GpHttp? = null
        try {
            if (hipAborted(gen)) return
            val h = newHttp(
                snap.host, snap.port, deadline,
                abortCheck = { hipAborted(gen) },
                logFn = { m -> hipLog(gen, m) },
            )
            http = h
            synchronized(hipLock) {
                if (hipAborted(gen)) {
                    h.close()
                    return
                }
                hipHttp = h
            }
            val base = LinkedHashMap<String, String>()
            base["user"] = snap.user
            base["portal"] = snap.portal
            base["domain"] = snap.domain
            base["authcookie"] = snap.authcookie
            base["computer"] = computer
            base["client-ip"] = snap.clientIp
            base["client-ipv6"] = snap.clientIpv6
            val report = GpProto.hipReportXml(computer, hostId)
            base["md5"] = GpProto.md5Hex(hostId + report)
            if (!hipArm(h, gen, deadline)) return
            val check = h.post("/ssl-vpn/hipreportcheck.esp", base)
            if (hipAborted(gen)) return
            val needed = check.text.contains("yes", ignoreCase = true) &&
                (check.text.contains("hip-report-needed", ignoreCase = true) ||
                    check.text.contains("hipreport-needed", ignoreCase = true))
            if (needed) {
                if (!hipArm(h, gen, deadline)) return
                val form = LinkedHashMap(base)
                form["report"] = report
                val resp = h.post("/ssl-vpn/hipreport.esp", form)
                hipLog(gen, "GlobalProtect: گزارش HIP فرستاده شد (HTTP ${resp.status})")
            } else {
                hipLog(gen, "GlobalProtect: HIP لازم نبود")
            }
        } catch (e: Exception) {
            // Many servers ask but do not enforce; proceed without the report.
            // A cancel-induced socket error is not logged after close().
            if (!hipAborted(gen)) {
                hipLog(gen, "GlobalProtect: HIP ناموفق بود، ادامه بدون آن: ${e.message}")
            }
        } finally {
            synchronized(hipLock) {
                if (hipHttp === http) hipHttp = null
                if (hipThread === Thread.currentThread()) hipThread = null
            }
            try { http?.close() } catch (_: Exception) {}
        }
    }

    // =====================================================================
    // ESP tunnel
    // =====================================================================

    /** Probes ESP with monitor pings. On success the socket/state stay open. */
    private fun tryEsp(esp: GpProto.EspConfig, cfg: GpProto.GpConfig): Boolean {
        val gwAddr = cfg.gwAddress ?: gatewayIpv4
        val myAddr = cfg.ip.addr
        if (gwAddr == null || myAddr == null) {
            cb.log("GlobalProtect: آدرس گیت‌وی/آی‌پی برای تست ESP نیست")
            return false
        }
        val sock = datagramFactory()
        try {
            if (!cb.protectDatagram(sock)) {
                sock.close()
                throw OcException("GlobalProtect: protect سوکت ESP ناموفق بود")
            }
            val target = InetAddress.getByName(gatewayIpv4 ?: gatewayHost)
            sock.connect(InetSocketAddress(target, esp.udpPort))
            sock.soTimeout = 250
            val state = EspState(esp)
            espSocket = sock
            espState = state
            if (closed) {
                try { sock.close() } catch (_: Exception) {}
                espSocket = null; espState = null
                return false
            }
            val deadlineMs = System.currentTimeMillis() + espProbeTimeoutMs
            var pingsSent = 0
            var nextPing = 0L
            val buf = ByteArray(65535)
            while (System.currentTimeMillis() < deadlineMs && !closed) {
                val now = System.currentTimeMillis()
                if (pingsSent < 3 && now >= nextPing) {
                    sendMonitorPing(sock, state, cfg, pingsSent)
                    pingsSent++
                    nextPing = now + 300
                }
                try {
                    val pkt = DatagramPacket(buf, buf.size)
                    sock.receive(pkt)
                    val inner = decryptInbound(state, buf, pkt.length) ?: continue
                    lastInboundMs = System.currentTimeMillis()
                    if (GpProto.isMonitorReply(inner, gwAddr)) {
                        cb.log("GlobalProtect: تونل ESP برقرار شد")
                        return true
                    }
                    if (pendingInbound.size < 256) pendingInbound.add(inner)
                } catch (_: SocketTimeoutException) {
                    // keep probing until deadline
                }
            }
            cb.log("GlobalProtect: ESP در ${espProbeTimeoutMs}ms جواب نداد")
        } catch (e: OcException) {
            throw e
        } catch (e: Exception) {
            cb.log("GlobalProtect: خطای ESP: ${e.message}")
        }
        try { sock.close() } catch (_: Exception) {}
        espSocket = null
        espState = null
        return false
    }

    private fun sendMonitorPing(sock: DatagramSocket, state: EspState, cfg: GpProto.GpConfig, seqNo: Int) {
        val src = cfg.ip.addr ?: return
        val dst = cfg.gwAddress ?: gatewayIpv4 ?: return
        val icmp = GpProto.icmpEchoRequest(src, dst, id = 0x4750, seq = seqNo)
        synchronized(sendLock) {
            val seq = ++state.outSeq
            val iv = ByteArray(16).also { random.nextBytes(it) }
            val wire = GpProto.espEncrypt(state.cfg, outbound = true, seq, icmp, iv)
            try {
                sock.send(DatagramPacket(wire, wire.size))
            } catch (e: IOException) {
                if (!closed) cb.log("GlobalProtect: خطای پینگ ESP: ${e.message}")
            }
        }
    }

    private fun decryptInbound(state: EspState, buf: ByteArray, len: Int): ByteArray? {
        val dec = GpProto.espDecrypt(state.cfg, outbound = false, buf.copyOf(len)) ?: return null
        if (!state.replay.accept(dec.seq)) return null
        return dec.packet
    }

    private fun gpExpired(cfg: GpProto.GpConfig,
            nowMs: Long): Boolean {
        val d = GpProto.expiryDelayMs(cfg.lifetimeSec,
            cfg.timeoutSec, sessionStartMs, nowMs)
        return d != null && d <= 0
    }

    private fun espLoop() {
        val sock = espSocket ?: return
        val state = espState ?: return
        val cfg = config
        sock.soTimeout = 1_000
        while (true) {
            // Drain the whole probe queue, not one packet per second.
            while (true) {
                val queued = pendingInbound.poll() ?: break
                if (OcUtil.ipVersion(queued) != 0) {
                    try { cb.onIpPacket(queued) } catch (_: Throwable) {}
                }
            }
            if (closed) return
            // DPD by timestamp every iteration: a garbage flood that
            // never times out must not starve dead-peer detection.
            val now = System.currentTimeMillis()
            if (cfg != null && gpExpired(cfg, now)) {
                notifyClosedOnce("پایان عمر کلید " +
                    "GlobalProtect؛ اتصال برای کلید تازه " +
                    "بسته شد")
                return
            }
            // Monitor ping needs both addresses; gw falls
            // back to the resolved gateway IP exactly like
            // tryEsp/sendMonitorPing (bug 13: gwAddress
            // null + gatewayIpv4 present sent NO pings and
            // the 35s silence check killed a live idle
            // tunnel). Death only when pings were actually
            // sent and unanswered.
            val pingPossible = cfg != null &&
                (cfg.gwAddress ?: gatewayIpv4) != null &&
                cfg.ip.addr != null
            if (pingPossible) {
                if (now - lastInboundMs >= 10_000 && now - lastDpdMs >= 10_000) {
                    lastDpdMs = now
                    sendMonitorPing(sock, state, cfg!!, (now / 1000).toInt() and 0xffff)
                }
            }
            if (GpProto.espDpdDead(now, lastInboundMs,
                    lastDpdMs, pingPossible)) {
                notifyClosedOnce("GlobalProtect: تونل ESP جواب نمی‌دهد (DPD)")
                return
            }
            val buf = ByteArray(65535)
            try {
                val pkt = DatagramPacket(buf, buf.size)
                sock.receive(pkt)
                val inner = decryptInbound(state, buf, pkt.length) ?: continue
                lastInboundMs = System.currentTimeMillis()
                if (cfg != null && GpProto.isMonitorReply(inner, cfg.gwAddress ?: gatewayIpv4)) continue
                if (OcUtil.ipVersion(inner) == 0) continue
                try { cb.onIpPacket(inner) } catch (_: Throwable) {}
            } catch (_: SocketTimeoutException) {
                if (closed) return
                continue
            }
        }
    }

    @Volatile private var lastDpdMs: Long = 0

    // =====================================================================
    // TLS tunnel
    // =====================================================================

    private fun openTlsTunnel(cfg: GpProto.GpConfig, deadline: Long) {
        val j = jnlp ?: throw OcException("GlobalProtect: اول باید وارد شد")
        val timeout = (deadline - System.currentTimeMillis()).coerceIn(1_000, 30_000).toInt()
        OcUtil.requireHttpPath(cfg.sslTunnelUrl)
        val sock = rawSocket(gatewayHost, gatewayPort, timeout)
        if (closed) {
            closeSocketQuietly(sock)
            throw OcException("GlobalProtect: اتصال لغو شد")
        }
        try {
            val out = sock.getOutputStream()
            val input = BufferedInputStream(sock.getInputStream())
            val user = GpProto.urlEncode(j.user.ifBlank { creds.username })
            val req = "GET ${cfg.sslTunnelUrl}?user=$user&authcookie=${GpProto.urlEncode(j.authcookie)} HTTP/1.1\r\n\r\n"
            out.write(req.toByteArray(Charsets.US_ASCII))
            out.flush()
            sock.soTimeout = timeout
            val magic = ByteArray(12) // "START_TUNNEL"
            var read = 0
            while (read < magic.size) {
                val n = input.read(magic, read, magic.size - read)
                if (n < 0) break
                read += n
            }
            val head = String(magic, 0, read, Charsets.US_ASCII)
            if (head != "START_TUNNEL") {
                throw OcException("GlobalProtect: تونل TLS شروع نشد (پاسخ سرور: ${head.take(40)})")
            }
            if (closed) throw OcException("GlobalProtect: اتصال لغو شد")
            sock.soTimeout = 1_000
            tlsSocket = sock
            tlsIn = input
            tlsOut = out
            lastTlsSendMs = System.currentTimeMillis()
            cb.log("GlobalProtect: تونل TLS برقرار شد")
        } catch (e: Exception) {
            closeSocketQuietly(sock)
            if (e is OcException || e is OcCertException) throw e
            throw OcException("GlobalProtect: تونل TLS برقرار نشد: ${e.message}", e)
        }
    }

    private fun tlsLoop() {
        val input = tlsIn ?: return
        val keepaliveThread = Thread {
            while (!closed && tlsSocket != null) {
                try { Thread.sleep(1_000) } catch (_: InterruptedException) { return@Thread }
                val now = System.currentTimeMillis()
                if (now - lastTlsSendMs >= 10_000) {
                    synchronized(sendLock) {
                        try {
                            tlsOut?.write(GpProto.TLS_KEEPALIVE)
                            tlsOut?.flush()
                            lastTlsSendMs = now
                        } catch (_: IOException) {
                            closeSocketQuietly(tlsSocket)
                        }
                    }
                }
                if (now - lastInboundMs > 120_000) {
                    closeSocketQuietly(tlsSocket)
                    return@Thread
                }
                val cfgNow = config
                if (cfgNow != null && gpExpired(cfgNow, now)) {
                    notifyClosedOnce("پایان عمر کلید " +
                        "GlobalProtect؛ اتصال برای کلید " +
                        "تازه بسته شد")
                    closeSocketQuietly(tlsSocket)
                    return@Thread
                }
            }
        }
        keepaliveThread.isDaemon = true
        keepaliveThread.start()
        // Stateful reader: a timeout mid-frame keeps the partial
        // bytes; the next read resumes the same frame (no desync).
        val reader = GpProto.TlsFrameReader(input)
        try {
            while (!closed) {
                val frame = try {
                    reader.readFrame()
                } catch (_: SocketTimeoutException) {
                    continue
                } ?: break
                lastInboundMs = System.currentTimeMillis()
                when {
                    frame.isKeepalive -> {
                        // Echo peer keepalive immediately, identical packet.
                        synchronized(sendLock) {
                            tlsOut?.write(GpProto.TLS_KEEPALIVE)
                            tlsOut?.flush()
                            lastTlsSendMs = System.currentTimeMillis()
                        }
                    }
                    frame.payload.isNotEmpty() &&
                        OcUtil.ipVersion(frame.payload) != 0 -> {
                        try { cb.onIpPacket(frame.payload) }
                        catch (_: Throwable) {}
                    }
                }
            }
        } finally {
            keepaliveThread.interrupt()
        }
        if (!closed) notifyClosedOnce("GlobalProtect: تونل TLS قطع شد")
    }

    /** Raw TCP socket for the TLS tunnel: injected factory, or verified TLS. Protect fail-closed. */
    private fun rawSocket(host: String, port: Int, timeoutMs: Int): Socket {
        val factory = socketFactory
        if (factory != null) {
            val s = factory(host, port)
            if (!cb.protectSocket(s)) {
                closeSocketQuietly(s)
                throw OcException("GlobalProtect: protect سوکت ناموفق بود")
            }
            return s
        }
        val s = SSLSocketFactory.getDefault().createSocket() as SSLSocket
        if (!cb.protectSocket(s)) {
            closeSocketQuietly(s)
            throw OcException("GlobalProtect: protect سوکت ناموفق بود")
        }
        try {
            // One deadline for DNS + TCP + TLS handshake:
            // InetSocketAddress(host, ...) resolved DNS
            // with no timeout, and startHandshake ran with
            // soTimeout=0 (infinite).
            val deadline = System.currentTimeMillis() +
                timeoutMs
            fun remainingMs(): Int {
                val left = deadline -
                    System.currentTimeMillis()
                if (left <= 0) throw OcException(
                    "GlobalProtect: اتصال به سرور زمان‌بر شد (تایم‌اوت)")
                return left.coerceAtMost(
                    Int.MAX_VALUE.toLong()).toInt()
            }
            val addr = OcDns.resolveWithDeadline(
                host, remainingMs().toLong())
            val params = s.sslParameters
            params.endpointIdentificationAlgorithm = "HTTPS"
            if (!GpProto.isIpLiteral(host)) params.serverNames = listOf(SNIHostName(host))
            s.sslParameters = params
            s.connect(InetSocketAddress(addr, port),
                remainingMs())
            s.soTimeout = remainingMs()
            s.startHandshake()
        } catch (e: OcException) {
            closeSocketQuietly(s)
            throw e
        } catch (e: SSLException) {
            closeSocketQuietly(s)
            throw OcCertException("GlobalProtect: گواهی سرور معتبر نیست: ${e.message}", e)
        } catch (e: IOException) {
            closeSocketQuietly(s)
            throw OcException("GlobalProtect: اتصال به سرور برقرار نشد: ${e.message}", e)
        }
        return s
    }

    // =====================================================================
    // Logout (best-effort)
    // =====================================================================

    private fun logoutBestEffort(async: Boolean) {
        val j = jnlp ?: return
        if (logoutDone) return
        logoutDone = true
        val work = Runnable {
            try {
                val http = newHttp(gatewayHost, gatewayPort,
                    System.currentTimeMillis() + 5_000,
                    abortCheck = { false })
                try {
                    val form = LinkedHashMap<String, String>()
                    form["user"] = j.user.ifBlank { creds.username }
                    form["portal"] = j.portal
                    form["authcookie"] = j.authcookie
                    form["domain"] = j.domain
                    form["computer"] = computer
                    form["os-version"] = OS_VERSION
                    http.post("/ssl-vpn/logout.esp", form)
                } finally {
                    http.close()
                }
            } catch (_: Exception) {
                // best-effort only
            }
        }
        if (async) Thread(work).apply { isDaemon = true }.start() else work.run()
    }

    // =====================================================================
    // HTTP abstraction (OcHttp in production, plain client for tests)
    // =====================================================================

    private class Resp(val status: Int, val body: ByteArray) {
        val text: String get() = String(body, Charsets.UTF_8)
    }

    private interface GpHttp {
        fun post(path: String, form: Map<String, String>): Resp
        /** Bounds the next request's connect/read waits. */
        fun setReadTimeoutMs(ms: Int)
        /** Aborts any in-flight request (closes its socket); later posts fail. */
        fun close()
    }

    /**
     * [abortCheck] is consulted before a request is sent and, via the
     * protect() callback, before a fresh socket connects: once it turns
     * true the socket is refused fail-closed, so a cancelled HIP sends
     * nothing even if close() raced socket creation. Protect stays
     * fail-closed exactly as before for every caller.
     */
    private fun newHttp(
        host: String,
        port: Int,
        deadline: Long,
        abortCheck: (() -> Boolean)? = null,
        logFn: (String) -> Unit = { m -> cb.log(m) },
    ): GpHttp {
        val timeout = (deadline - System.currentTimeMillis()).coerceIn(1_000, 30_000).toInt()
        // Default: abort when the engine is closed. Logout passes an
        // explicit check so it can still run after close().
        val abort = abortCheck ?: { closed }
        val inner: GpHttp = if (socketFactory != null) {
            PlainHttp(host, port, timeout, abort)
        } else {
            OcHttpAdapter(host, port, timeout, abort, logFn)
        }
        val wrapper = object : GpHttp {
            override fun post(path: String, form: Map<String, String>): Resp {
                OcUtil.requireHttpPath(path)
                return inner.post(path, form)
            }
            override fun setReadTimeoutMs(ms: Int) = inner.setReadTimeoutMs(ms)
            override fun close() {
                activeHttps.remove(this)
                inner.close()
            }
        }
        activeHttps.add(wrapper)
        return wrapper
    }

    private inner class OcHttpAdapter(
        host: String,
        port: Int,
        timeoutMs: Int,
        private val abortCheck: () -> Boolean,
        logFn: (String) -> Unit,
    ) : GpHttp {
        @Volatile private var aborted = false
        // Socket captured at protect() time, before connect: OcHttpConnection
        // only publishes its socket after connect+handshake, so closing just
        // the connection would miss a socket still connecting.
        @Volatile private var pendingSocket: Socket? = null

        private val conn = OcHttpConnection(
            host, port,
            { s ->
                pendingSocket = s
                !aborted && !abortCheck() && cb.protectSocket(s)
            },
            USER_AGENT,
            logFn,
        ).apply { readTimeoutMs = timeoutMs }

        override fun post(path: String, form: Map<String, String>): Resp {
            if (aborted || abortCheck()) throw OcException("GlobalProtect: درخواست لغو شد")
            val body = GpProto.formEncode(form).toByteArray(Charsets.UTF_8)
            val r = conn.request(
                "POST", path,
                mapOf("Content-Type" to "application/x-www-form-urlencoded"),
                body,
            )
            return Resp(r.status, r.body)
        }

        override fun setReadTimeoutMs(ms: Int) {
            conn.readTimeoutMs = ms
            conn.connectTimeoutMs = ms.coerceAtMost(10_000)
        }

        override fun close() {
            aborted = true
            closeSocketQuietly(pendingSocket)
            conn.close()
        }
    }

    /** Minimal HTTP/1.1 client over the injected socket factory (tests only). */
    private inner class PlainHttp(
        private val host: String,
        private val port: Int,
        timeoutMs: Int,
        private val abortCheck: () -> Boolean,
    ) : GpHttp {
        private val cookies = LinkedHashMap<String, String>()
        @Volatile private var timeoutMs: Int = timeoutMs
        @Volatile private var aborted = false
        @Volatile private var currentSocket: Socket? = null

        override fun post(path: String, form: Map<String, String>): Resp {
            if (aborted || abortCheck()) throw OcException("GlobalProtect: درخواست لغو شد")
            val factory = socketFactory ?: throw OcException("GlobalProtect: سوکت فکتوری نیست")
            val sock = factory(host, port)
            currentSocket = sock
            if (!cb.protectSocket(sock)) {
                if (currentSocket === sock) currentSocket = null
                closeSocketQuietly(sock)
                throw OcException("GlobalProtect: protect سوکت ناموفق بود")
            }
            if (aborted || abortCheck()) {
                // Cancelled while the socket was being made: send nothing.
                if (currentSocket === sock) currentSocket = null
                closeSocketQuietly(sock)
                throw OcException("GlobalProtect: درخواست لغو شد")
            }
            try {
                sock.soTimeout = timeoutMs
                val body = GpProto.formEncode(form).toByteArray(Charsets.UTF_8)
                val head = StringBuilder()
                head.append("POST ").append(path).append(" HTTP/1.1\r\n")
                head.append("Host: ").append(host).append("\r\n")
                head.append("User-Agent: ").append(USER_AGENT).append("\r\n")
                head.append("Content-Type: application/x-www-form-urlencoded\r\n")
                head.append("Content-Length: ").append(body.size).append("\r\n")
                if (cookies.isNotEmpty()) {
                    head.append("Cookie: ")
                        .append(cookies.entries.joinToString("; ") { "${it.key}=${it.value}" })
                        .append("\r\n")
                }
                head.append("Connection: close\r\n\r\n")
                val out = sock.getOutputStream()
                out.write(head.toString().toByteArray(Charsets.US_ASCII))
                out.write(body)
                out.flush()
                val input = BufferedInputStream(sock.getInputStream())
                return readResponse(input)
            } finally {
                if (currentSocket === sock) currentSocket = null
                closeSocketQuietly(sock)
            }
        }

        override fun setReadTimeoutMs(ms: Int) {
            timeoutMs = ms
            try { currentSocket?.soTimeout = ms } catch (_: Exception) {}
        }

        private fun readResponse(input: BufferedInputStream): Resp {
            val headBytes = ArrayList<Byte>()
            var state = 0 // match \r\n\r\n
            while (true) {
                val b = input.read()
                if (b < 0) break
                headBytes.add(b.toByte())
                if (headBytes.size > 65_536) {
                    throw OcException("GlobalProtect: پاسخ HTTP بیش از حد بزرگ است")
                }
                state = when {
                    state == 0 && b == '\r'.code -> 1
                    state == 1 && b == '\n'.code -> 2
                    state == 2 && b == '\r'.code -> 3
                    state == 3 && b == '\n'.code -> 4
                    else -> if (b == '\r'.code) 1 else 0
                }
                if (state == 4) break
            }
            val head = String(headBytes.toByteArray(), Charsets.US_ASCII)
            val lines = head.split("\r\n")
            val status = lines.firstOrNull()?.split(" ")?.getOrNull(1)?.toIntOrNull()
                ?: throw OcException("GlobalProtect: پاسخ HTTP خراب است (${lines.firstOrNull()?.take(60)})")
            val headers = HashMap<String, MutableList<String>>()
            for (line in lines.drop(1)) {
                val i = line.indexOf(':')
                if (i <= 0) continue
                headers.getOrPut(line.substring(0, i).trim().lowercase()) { ArrayList() }
                    .add(line.substring(i + 1).trim())
            }
            headers["set-cookie"]?.forEach { c ->
                val pair = c.substringBefore(';')
                val eq = pair.indexOf('=')
                if (eq > 0) cookies[pair.substring(0, eq).trim()] = pair.substring(eq + 1).trim()
            }
            val body: ByteArray = when {
                headers["transfer-encoding"]?.any { it.contains("chunked", true) } == true ->
                    readChunked(input)
                headers["content-length"] != null -> {
                    val len = headers["content-length"]!!.first().toIntOrNull() ?: -1
                    if (len < 0 || len > 8 * 1024 * 1024) {
                        throw OcException("GlobalProtect: طول پاسخ HTTP نامعتبر است")
                    }
                    readExactly(input, len)
                }
                else -> {
                    val all = input.readBytes()
                    if (all.size > 8 * 1024 * 1024) {
                        throw OcException("GlobalProtect: پاسخ HTTP بیش از حد بزرگ است")
                    }
                    all
                }
            }
            return Resp(status, body)
        }

        private fun readChunked(input: InputStream): ByteArray {
            val out = java.io.ByteArrayOutputStream()
            while (true) {
                val sizeLine = readLine(input) ?: break
                val size = sizeLine.trim().substringBefore(';').toIntOrNull(16)
                    ?: throw OcException("GlobalProtect: پاسخ HTTP خراب است")
                if (size < 0 || out.size() + size > 8 * 1024 * 1024) {
                    throw OcException("GlobalProtect: پاسخ HTTP بیش از حد بزرگ است")
                }
                if (size == 0) {
                    // trailers until empty line
                    while (true) {
                        val l = readLine(input)
                        if (l.isNullOrEmpty()) break
                    }
                    break
                }
                out.write(readExactly(input, size))
                readLine(input) // trailing CRLF
            }
            return out.toByteArray()
        }

        private fun readLine(input: InputStream): String? {
            val sb = StringBuilder()
            while (true) {
                val b = input.read()
                if (b < 0) return if (sb.isEmpty()) null else sb.toString()
                if (b == '\n'.code) return sb.toString().trimEnd('\r')
                sb.append(b.toChar())
                if (sb.length > 16_384) {
                    throw OcException("GlobalProtect: پاسخ HTTP خراب است")
                }
            }
        }

        private fun readExactly(input: InputStream, len: Int): ByteArray {
            val buf = ByteArray(len)
            var off = 0
            while (off < len) {
                val n = input.read(buf, off, len - off)
                if (n < 0) break
                off += n
            }
            return if (off == len) buf else buf.copyOf(off)
        }

        override fun close() {
            aborted = true
            closeSocketQuietly(currentSocket)
        }
    }

    private fun closeSocketQuietly(s: Socket?) {
        try { s?.close() } catch (_: Exception) {}
    }

    companion object {
        /** Whole async HIP check+report budget, from tunnel-up. */
        const val HIP_DEADLINE_MS = 15_000L
        const val USER_AGENT = "PAN GlobalProtect"
        const val CLIENT_OS = "Windows"
        const val CLIENT_VERSION = "6.0.0-262"
        const val OS_VERSION = "Microsoft Windows 11 Pro , 64-bit"
    }
}

// =========================================================================
// Pure protocol helpers (unit-testable without sockets)
// =========================================================================

internal object GpProto {
    /** ESP DPD death: silence >35s AND monitor pings
     *  were possible and sent since the last inbound.
     *  Idle silence with no ping path is not death. */
    fun espDpdDead(nowMs: Long, lastInboundMs: Long,
                   lastPingMs: Long,
                   pingPossible: Boolean): Boolean =
        pingPossible && lastInboundMs > 0 &&
            lastPingMs > lastInboundMs &&
            nowMs - lastInboundMs > 35_000

    // ---- data ----

    data class Prelogin(
        val status: String?,
        val authMessage: String?,
        val usernameLabel: String?,
        val passwordLabel: String?,
        val samlMethod: String?,
        val samlRequest: String?,
    )

    data class Challenge(val inputStr: String, val message: String, val isError: Boolean)

    data class Gateway(
        val name: String,
        val description: String?,
        val ipv4: String?,
        val ipv6: String?,
        val priority: Int,
        val manual: Boolean,
    )

    data class PortalPolicy(
        val gateways: List<Gateway>,
        val portalUserAuthCookie: String?,
        val portalPrelogonCookie: String?,
        val rootCaPem: String?,
    )

    data class Jnlp(
        val authcookie: String,
        val portal: String,
        val user: String,
        val domain: String,
        val preferredIp: String?,
        val portalUserAuthCookie: String?,
        val portalPrelogonCookie: String?,
    )

    data class EspConfig(
        val udpPort: Int,
        val encAlgo: String,
        val hmacAlgo: String,
        val c2sSpi: Long,
        val s2cSpi: Long,
        val ekeyC2s: ByteArray,
        val akeyC2s: ByteArray,
        val ekeyS2c: ByteArray,
        val akeyS2c: ByteArray,
    ) {
        val supported: Boolean
            get() = (encAlgo == "aes-128-cbc" || encAlgo == "aes-256-cbc") &&
                (hmacAlgo == "sha1" || hmacAlgo == "sha256")
        val icvLen: Int get() = if (hmacAlgo == "sha256") 16 else 12
    }

    data class GpConfig(
        val ip: OcIpConfig,
        val needTunnel: Boolean,
        val sslTunnelUrl: String,
        val gwAddress: String?,
        val gwAddress6: String?,
        val lifetimeSec: Long,
        val timeoutSec: Long,
        val esp: EspConfig?,
        val quarantine: Boolean,
    )

    data class EspDecrypted(val seq: Long, val packet: ByteArray)

    data class TlsFrame(val isKeepalive: Boolean, val payload: ByteArray)

    /** Ms until proactive close for key/session expiry:
     *  smallest positive of lifetime/timeout, margin
     *  min(60s,10%), floor 120s anti-loop. Null = server
     *  said neither. Pure, tested. */
    fun expiryDelayMs(lifetimeSec: Long, timeoutSec: Long,
            startMs: Long, nowMs: Long): Long? {
        val vals = listOf(lifetimeSec, timeoutSec)
            .filter { it > 0 }
        if (vals.isEmpty() || startMs <= 0L) return null
        val eff = vals.min().coerceAtLeast(120L)
        val margin = minOf(60L, eff / 10)
        return startMs + (eff - margin) * 1000L - nowMs
    }

    // ---- encoding ----

    fun urlEncode(s: String): String {
        val sb = StringBuilder()
        for (b in s.toByteArray(Charsets.UTF_8)) {
            val c = b.toInt() and 0xff
            if (c in 'A'.code..'Z'.code || c in 'a'.code..'z'.code || c in '0'.code..'9'.code ||
                c == '-'.code || c == '_'.code || c == '.'.code || c == '~'.code
            ) {
                sb.append(c.toChar())
            } else {
                sb.append('%').append(String.format("%02X", c))
            }
        }
        return sb.toString()
    }

    fun formEncode(form: Map<String, String>): String =
        form.entries.joinToString("&") { "${urlEncode(it.key)}=${urlEncode(it.value)}" }

    fun hexDecode(s: String): ByteArray {
        val clean = s.trim().removePrefix("0x").removePrefix("0X").filter { !it.isWhitespace() }
        if (clean.length % 2 != 0) return ByteArray(0)
        val out = ByteArray(clean.length / 2)
        for (i in out.indices) {
            out[i] = clean.substring(i * 2, i * 2 + 2).toIntOrNull(16)?.toByte() ?: return ByteArray(0)
        }
        return out
    }

    fun md5Hex(s: String): String =
        MessageDigest.getInstance("MD5").digest(s.toByteArray(Charsets.UTF_8))
            .joinToString("") { String.format("%02x", it) }

    fun isIpLiteral(host: String): Boolean =
        host.contains(':') || host.all { it.isDigit() || it == '.' }

    // ---- XML (hardened) ----

    fun parseXml(text: String): Document? {
        val trimmed = text.trim()
        if (!trimmed.startsWith("<")) return null
        return try {
            val f = DocumentBuilderFactory.newInstance()
            f.isNamespaceAware = false
            // Each feature guarded: an Android parser
            // missing one feature used to break ALL of GP.
            for ((feature, value) in listOf(
                "http://apache.org/xml/features/disallow-doctype-decl" to true,
                "http://xml.org/sax/features/external-general-entities" to false,
                "http://xml.org/sax/features/external-parameter-entities" to false,
            )) try { f.setFeature(feature, value) }
            catch (_: Exception) { }
            f.isExpandEntityReferences = false
            f.newDocumentBuilder().parse(ByteArrayInputStream(trimmed.toByteArray(Charsets.UTF_8)))
        } catch (_: Exception) {
            null
        }
    }

    private fun elements(root: Node, tag: String): List<Element> {
        val out = ArrayList<Element>()
        fun walk(n: Node) {
            if (n is Element && n.tagName.equals(tag, ignoreCase = true)) out.add(n)
            var c = n.firstChild
            while (c != null) {
                walk(c)
                c = c.nextSibling
            }
        }
        walk(root)
        return out
    }

    private fun childText(el: Element, tag: String): String? {
        var c = el.firstChild
        while (c != null) {
            if (c is Element && c.tagName.equals(tag, ignoreCase = true)) {
                return c.textContent?.trim()?.ifEmpty { null }
            }
            c = c.nextSibling
        }
        return null
    }

    private fun descendantText(doc: Document, tag: String): String? =
        elements(doc, tag).firstOrNull()?.textContent?.trim()?.ifEmpty { null }

    private fun memberTexts(doc: Document, containerTag: String): List<String> {
        val out = ArrayList<String>()
        for (container in elements(doc, containerTag)) {
            var c = container.firstChild
            while (c != null) {
                if (c is Element && c.tagName.equals("member", ignoreCase = true)) {
                    c.textContent?.trim()?.ifEmpty { null }?.let { out.add(it) }
                }
                c = c.nextSibling
            }
        }
        return out
    }

    // ---- prelogin / challenge ----

    fun parsePrelogin(text: String): Prelogin? {
        val doc = parseXml(text) ?: return null
        if (elements(doc, "prelogin-response").isEmpty() &&
            descendantText(doc, "status") == null && descendantText(doc, "saml-auth-method") == null
        ) return null
        return Prelogin(
            status = descendantText(doc, "status"),
            authMessage = descendantText(doc, "authentication-message"),
            usernameLabel = descendantText(doc, "username-label"),
            passwordLabel = descendantText(doc, "password-label"),
            samlMethod = descendantText(doc, "saml-auth-method"),
            samlRequest = descendantText(doc, "saml-request"),
        )
    }

    private val jsStatus = Regex("""respStatus\s*=\s*"([^"]*)"""")
    private val jsMsg = Regex("""respMsg\s*=\s*"([^"]*)"""")
    private val jsInput = Regex("""inputStr\.value\s*=\s*"([^"]*)"""")

    /** Parses JS or XML challenge/error bodies. Null when body is not a challenge. */
    fun parseChallenge(text: String): Challenge? {
        val status = jsStatus.find(text)?.groupValues?.get(1)
        if (status != null) {
            return when {
                status.equals("Challenge", ignoreCase = true) -> Challenge(
                    inputStr = jsInput.find(text)?.groupValues?.get(1) ?: "",
                    message = jsMsg.find(text)?.groupValues?.get(1) ?: "",
                    isError = false,
                )
                status.equals("Error", ignoreCase = true) -> Challenge(
                    inputStr = "",
                    message = jsMsg.find(text)?.groupValues?.get(1) ?: "",
                    isError = true,
                )
                else -> null
            }
        }
        val doc = parseXml(text) ?: return null
        val challenge = elements(doc, "challenge").firstOrNull() ?: return null
        return Challenge(
            inputStr = childText(challenge, "inputstr") ?: "",
            message = childText(challenge, "respmsg") ?: "",
            isError = false,
        )
    }

    // ---- portal policy ----

    fun parsePortalPolicy(text: String): PortalPolicy? {
        val doc = parseXml(text) ?: return null
        val gateways = ArrayList<Gateway>()
        // gateways/external/list/entry[@name]; fall back to any entry under gateways.
        val containers = elements(doc, "gateways")
        val entries = if (containers.isNotEmpty()) {
            containers.flatMap { elements(it, "entry") }
        } else {
            emptyList()
        }
        for (entry in entries) {
            val name = entry.getAttribute("name")?.trim()?.ifEmpty { null }
                ?: childText(entry, "name") ?: continue
            // Skip nested priority-rule/entry (no address children of its own).
            val ipv4 = childText(entry, "ipv4")
            val ipv6 = childText(entry, "ipv6")
            val desc = childText(entry, "description")
            if (ipv4 == null && ipv6 == null && desc == null &&
                entry.parentNode?.nodeName?.equals("priority-rule", true) == true
            ) continue
            var priority = childText(entry, "priority")?.toIntOrNull()
            if (priority == null) {
                // priority-rule/entry/priority
                val rule = elements(entry, "priority-rule").firstOrNull()
                if (rule != null) priority = descendantIn(rule, "priority")?.toIntOrNull()
            }
            if (name.any { it.isWhitespace() || it.code < 0x20 }) continue
            gateways.add(
                Gateway(
                    name = name,
                    description = desc,
                    ipv4 = ipv4?.takeIf { OcUtil.isIpv4(it) },
                    ipv6 = ipv6?.takeIf { OcUtil.isIpv6(it) },
                    priority = priority ?: Int.MAX_VALUE,
                    manual = childText(entry, "manual")?.equals("yes", true) == true,
                )
            )
        }
        val rootCa = elements(doc, "root-ca").firstOrNull()?.let { descendantIn(it, "cert") }
        return PortalPolicy(
            gateways = gateways,
            portalUserAuthCookie = descendantText(doc, "portal-userauthcookie"),
            portalPrelogonCookie = descendantText(doc, "portal-prelogonuserauthcookie"),
            rootCaPem = rootCa,
        )
    }

    private fun descendantIn(el: Element, tag: String): String? =
        elements(el, tag).firstOrNull { it !== el }?.textContent?.trim()?.ifEmpty { null }

    /** authGroup matching a gateway name/description wins; else lowest
     *  priority number. A configured-but-unmatched group is an error
     *  (null), never a silent pick of a different gateway. */
    fun selectGateway(gateways: List<Gateway>, authGroup: String): Gateway? {
        if (gateways.isEmpty()) return null
        if (authGroup.isNotBlank()) {
            return gateways.firstOrNull {
                it.name.equals(authGroup, ignoreCase = true) ||
                    (it.description?.equals(authGroup, ignoreCase = true) == true)
            }
        }
        return gateways.minByOrNull { it.priority }
    }

    // ---- jnlp ----

    fun parseJnlp(text: String): Jnlp? {
        val doc = parseXml(text) ?: return null
        val args = elements(doc, "argument").map { it.textContent?.trim() ?: "" }
        if (args.size < 5) return null
        fun arg(i: Int): String = args.getOrElse(i) { "" }
            .let { if (it == "(null)") "" else it }
        return Jnlp(
            authcookie = arg(1),
            portal = arg(3),
            user = arg(4),
            domain = arg(7).ifEmpty { "(empty_domain)" },
            preferredIp = arg(15).ifEmpty { null }
                ?.takeIf { OcUtil.isValidIp(it) },
            portalUserAuthCookie = arg(16).ifEmpty { null },
            portalPrelogonCookie = arg(17).ifEmpty { null },
        )
    }

    /** Invalid split route = explicit failure. Silently
     *  filtering it turned a split tunnel into a leak
     *  while the UI said connected. */
    private fun checkedRoutes(routes: List<String>):
            List<String> = routes.map { raw ->
        // Netmask form 10.0.0.0/255.0.0.0 -> /8.
        val s = raw.trim()
        val suffix = s.substringAfter('/', "")
        val normalised = if (suffix.contains('.'))
            OcUtil.netmaskToPrefix(suffix)?.let {
                s.substringBefore('/') + "/" + it } ?: s
        else s
        if (!OcUtil.isValidRoute(normalised))
            throw OcException(
                "GlobalProtect: مسیر split نامعتبر از " +
                    "سرور اومد ($raw)؛ برای جلوگیری از " +
                    "نشت ترافیک اتصال متوقف شد")
        normalised
    }

    // ---- gateway getconfig ----

    fun parseGetConfig(text: String): GpConfig? {
        val doc = parseXml(text) ?: return null
        val root = doc.documentElement ?: return null
        val status = root.getAttribute("status")
        if (!status.isNullOrEmpty() && !status.equals("success", ignoreCase = true)) return null
        val dns = memberTexts(doc, "dns") + memberTexts(doc, "dns-v6")
        val suffixes = memberTexts(doc, "dns-suffix")
        val includes = memberTexts(doc, "access-routes") + memberTexts(doc, "access-routes-v6")
        val excludes = memberTexts(doc, "exclude-access-routes") + memberTexts(doc, "exclude-access-routes-v6")
        val addr6 = descendantText(doc, "ip-address-v6")
            ?: descendantText(doc, "ipv6-address")
            ?: descendantText(doc, "ip6-address")
        val netmask6 = descendantText(doc, "netmask-v6")
            ?: descendantText(doc, "ipv6-netmask")
            ?: descendantText(doc, "prefix-v6")
        val addr6Clean = addr6?.substringBefore('/')?.trim()
        val prefix6 = addr6?.substringAfter('/', "")
            ?.takeIf { it.isNotEmpty() }?.toIntOrNull()
        val sslUrl = descendantText(doc, "ssl-tunnel-url")
            ?: "/ssl-tunnel-connect.sslvpn"
        if (!OcUtil.isValidHttpPath(sslUrl)) return null
        val ip = OcIpConfig(
            addr = descendantText(doc, "ip-address")
                ?.takeIf { OcUtil.isIpv4(it) },
            netmask = descendantText(doc, "netmask")
                ?.takeIf { OcUtil.netmaskToPrefix(it) != null },
            addr6 = addr6Clean?.takeIf { OcUtil.isIpv6(it) },
            netmask6 = when {
                prefix6 != null && prefix6 in 0..128 -> "/$prefix6"
                netmask6 == null -> null
                netmask6.toIntOrNull()?.let { it in 0..128 } == true ->
                    "/${netmask6.toInt()}"
                OcUtil.isIpv6(netmask6) -> netmask6
                else -> null
            },
            dns = dns.filter { OcUtil.isValidIp(it) },
            nbns = memberTexts(doc, "wins").filter { OcUtil.isIpv4(it) },
            domain = suffixes.firstOrNull()
                ?.takeIf { it.none { c -> c.isWhitespace() || c.code < 0x20 } },
            gatewayAddr = descendantText(doc, "default-gateway")
                ?.takeIf { OcUtil.isValidIp(it) },
            mtu = 1400, // server sends 0; engine overrides per tunnel type
            splitDns = suffixes.filter {
                it.none { c -> c.isWhitespace() || c.code < 0x20 } },
            splitIncludes = checkedRoutes(includes),
            splitExcludes = checkedRoutes(excludes),
        )
        return GpConfig(
            ip = ip,
            needTunnel = descendantText(doc, "need-tunnel")?.equals("yes", true) ?: true,
            sslTunnelUrl = sslUrl,
            gwAddress = descendantText(doc, "gw-address")
                ?.takeIf { OcUtil.isIpv4(it) },
            gwAddress6 = descendantText(doc, "gw-address-v6")
                ?.takeIf { OcUtil.isIpv6(it) },
            lifetimeSec = descendantText(doc, "lifetime")?.toLongOrNull() ?: 0,
            timeoutSec = descendantText(doc, "timeout")?.toLongOrNull() ?: 0,
            esp = parseEsp(doc),
            quarantine = descendantText(doc, "quarantine")?.equals("yes", true) == true,
        )
    }

    private fun parseEsp(doc: Document): EspConfig? {
        val ipsec = elements(doc, "ipsec").firstOrNull() ?: return null
        fun key(tag: String): ByteArray {
            val el = elements(ipsec, tag).firstOrNull() ?: return ByteArray(0)
            val v = childText(el, "val") ?: el.textContent?.trim() ?: ""
            return hexDecode(v)
        }
        fun spi(tag: String): Long {
            val v = descendantIn(ipsec, tag) ?: return 0
            return v.trim().removePrefix("0x").removePrefix("0X").toLongOrNull(16) ?: 0
        }
        val esp = EspConfig(
            udpPort = descendantIn(ipsec, "udp-port")?.toIntOrNull() ?: 4501,
            encAlgo = (descendantIn(ipsec, "enc-algo") ?: "").lowercase(),
            hmacAlgo = (descendantIn(ipsec, "hmac-algo") ?: "").lowercase(),
            c2sSpi = spi("c2s-spi"),
            s2cSpi = spi("s2c-spi"),
            ekeyC2s = key("ekey-c2s"),
            akeyC2s = key("akey-c2s"),
            ekeyS2c = key("ekey-s2c"),
            akeyS2c = key("akey-s2c"),
        )
        if (esp.c2sSpi == 0L || esp.s2cSpi == 0L || esp.ekeyC2s.isEmpty() || esp.ekeyS2c.isEmpty()) return null
        if (esp.udpPort !in 1..65535) return null
        if (esp.c2sSpi !in 1..0xffffffffL || esp.s2cSpi !in 1..0xffffffffL) return null
        if (esp.supported) {
            // Exact key lengths for the negotiated algorithms; anything
            // else would crash SecretKeySpec in the send pump.
            val ekeyLen = if (esp.encAlgo == "aes-256-cbc") 32 else 16
            val akeyLen = if (esp.hmacAlgo == "sha256") 32 else 20
            if (esp.ekeyC2s.size != ekeyLen || esp.ekeyS2c.size != ekeyLen ||
                esp.akeyC2s.size != akeyLen || esp.akeyS2c.size != akeyLen
            ) return null
        }
        return esp
    }

    // ---- ESP (RFC 4303 tunnel mode, AES-CBC + HMAC truncated) ----

    fun espEncrypt(cfg: EspConfig, outbound: Boolean, seq: Long, packet: ByteArray, iv: ByteArray): ByteArray {
        val spi = if (outbound) cfg.c2sSpi else cfg.s2cSpi
        val ekey = if (outbound) cfg.ekeyC2s else cfg.ekeyS2c
        val akey = if (outbound) cfg.akeyC2s else cfg.akeyS2c
        val nextHeader = if (packet.isNotEmpty() && (packet[0].toInt() ushr 4) == 6) 41 else 4
        var padLen = 16 - ((packet.size + 2) % 16)
        if (padLen == 0) padLen = 16
        val plain = ByteArray(packet.size + padLen + 2)
        packet.copyInto(plain)
        for (i in 0 until padLen) plain[packet.size + i] = (i + 1).toByte()
        plain[plain.size - 2] = padLen.toByte()
        plain[plain.size - 1] = nextHeader.toByte()
        val cipher = Cipher.getInstance("AES/CBC/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(ekey, "AES"), IvParameterSpec(iv))
        val ct = cipher.doFinal(plain)
        val out = ByteArray(8 + 16 + ct.size + cfg.icvLen)
        put32(out, 0, spi)
        put32(out, 4, seq)
        iv.copyInto(out, 8)
        ct.copyInto(out, 24)
        val icv = hmac(cfg.hmacAlgo, akey, out, 0, 24 + ct.size)
        icv.copyInto(out, 24 + ct.size, 0, cfg.icvLen)
        return out
    }

    fun espDecrypt(cfg: EspConfig, outbound: Boolean, wire: ByteArray): EspDecrypted? {
        val spi = if (outbound) cfg.c2sSpi else cfg.s2cSpi
        val ekey = if (outbound) cfg.ekeyC2s else cfg.ekeyS2c
        val akey = if (outbound) cfg.akeyC2s else cfg.akeyS2c
        if (wire.size < 8 + 16 + 16 + cfg.icvLen) return null
        if (get32(wire, 0) != spi) return null
        val ctLen = wire.size - 24 - cfg.icvLen
        if (ctLen <= 0 || ctLen % 16 != 0) return null
        val expected = hmac(cfg.hmacAlgo, akey, wire, 0, 24 + ctLen)
        val actual = wire.copyOfRange(24 + ctLen, wire.size)
        if (!MessageDigest.isEqual(expected.copyOf(cfg.icvLen), actual)) return null
        val seq = get32(wire, 4)
        if (seq == 0L) return null
        val iv = wire.copyOfRange(8, 24)
        val cipher = Cipher.getInstance("AES/CBC/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(ekey, "AES"), IvParameterSpec(iv))
        val plain = try {
            cipher.doFinal(wire, 24, ctLen)
        } catch (_: Exception) {
            return null
        }
        val padLen = plain[plain.size - 2].toInt() and 0xff
        val nextHeader = plain[plain.size - 1].toInt() and 0xff
        if (nextHeader != 4 && nextHeader != 41) return null
        val pktLen = plain.size - 2 - padLen
        if (pktLen <= 0) return null
        for (i in 0 until padLen) {
            if (plain[pktLen + i].toInt() != i + 1) return null
        }
        val pkt = plain.copyOf(pktLen)
        val ver = OcUtil.ipVersion(pkt)
        if (ver == 0) return null
        if ((nextHeader == 4 && ver != 4) ||
            (nextHeader == 41 && ver != 6)) return null
        return EspDecrypted(seq, pkt)
    }

    private fun hmac(algo: String, key: ByteArray, data: ByteArray, off: Int, len: Int): ByteArray {
        val mac = Mac.getInstance(if (algo == "sha256") "HmacSHA256" else "HmacSHA1")
        mac.init(SecretKeySpec(key, mac.algorithm))
        mac.update(data, off, len)
        return mac.doFinal()
    }

    private fun put32(buf: ByteArray, off: Int, v: Long) {
        buf[off] = (v ushr 24).toByte()
        buf[off + 1] = (v ushr 16).toByte()
        buf[off + 2] = (v ushr 8).toByte()
        buf[off + 3] = v.toByte()
    }

    private fun get32(buf: ByteArray, off: Int): Long =
        ((buf[off].toLong() and 0xff) shl 24) or ((buf[off + 1].toLong() and 0xff) shl 16) or
            ((buf[off + 2].toLong() and 0xff) shl 8) or (buf[off + 3].toLong() and 0xff)

    /** Anti-replay sliding window (64 packets). Server seq starts at 1. */
    class ReplayWindow(private val size: Int = 64) {
        private var highest: Long = 0
        private var bitmap: Long = 0

        @Synchronized
        fun accept(seq: Long): Boolean {
            if (seq <= 0) return false
            if (seq > highest) {
                val shift = seq - highest
                bitmap = if (shift >= size) 0 else bitmap shl shift.toInt()
                bitmap = bitmap or 1L
                highest = seq
                return true
            }
            val diff = highest - seq
            if (diff >= size) return false
            val mask = 1L shl diff.toInt()
            if (bitmap and mask != 0L) return false
            bitmap = bitmap or mask
            return true
        }
    }

    // ---- ICMP monitor ping ----

    val MONITOR_MAGIC: ByteArray =
        "monitor\u0000\u0000pan ha ".toByteArray(Charsets.US_ASCII) // 16 bytes

    fun icmpEchoRequest(srcIp: String, dstIp: String, id: Int, seq: Int): ByteArray {
        val payload = ByteArray(56)
        MONITOR_MAGIC.copyInto(payload)
        for (i in MONITOR_MAGIC.size until payload.size) payload[i] = (0x30 + i - 16).toByte()
        val icmpLen = 8 + payload.size
        val pkt = ByteArray(20 + icmpLen)
        pkt[0] = 0x45
        pkt[2] = ((pkt.size ushr 8) and 0xff).toByte()
        pkt[3] = (pkt.size and 0xff).toByte()
        pkt[8] = 64 // TTL
        pkt[9] = 1 // ICMP
        ipv4Bytes(srcIp).copyInto(pkt, 12)
        ipv4Bytes(dstIp).copyInto(pkt, 16)
        val ipCsum = checksum(pkt, 0, 20)
        pkt[10] = (ipCsum ushr 8).toByte()
        pkt[11] = ipCsum.toByte()
        pkt[20] = 8 // echo request
        pkt[24] = (id ushr 8).toByte()
        pkt[25] = id.toByte()
        pkt[26] = (seq ushr 8).toByte()
        pkt[27] = seq.toByte()
        payload.copyInto(pkt, 28)
        val icmpCsum = checksum(pkt, 20, icmpLen)
        pkt[22] = (icmpCsum ushr 8).toByte()
        pkt[23] = icmpCsum.toByte()
        return pkt
    }

    fun isMonitorReply(packet: ByteArray, gwAddress: String?): Boolean {
        if (packet.size < 20 + 8 + MONITOR_MAGIC.size) return false
        if ((packet[0].toInt() ushr 4) != 4) return false
        val ihl = (packet[0].toInt() and 0x0f) * 4
        if (packet.size < ihl + 8 + MONITOR_MAGIC.size) return false
        if (packet[9].toInt() != 1) return false // ICMP
        if (packet[ihl].toInt() != 0) return false // echo reply
        if (gwAddress != null) {
            val src = "${packet[12].toInt() and 0xff}.${packet[13].toInt() and 0xff}." +
                "${packet[14].toInt() and 0xff}.${packet[15].toInt() and 0xff}"
            if (src != gwAddress) return false
        }
        for (i in MONITOR_MAGIC.indices) {
            if (packet[ihl + 8 + i] != MONITOR_MAGIC[i]) return false
        }
        return true
    }

    private fun ipv4Bytes(ip: String): ByteArray {
        val parts = ip.split('.')
        val out = ByteArray(4)
        for (i in 0 until 4) out[i] = (parts.getOrNull(i)?.toIntOrNull() ?: 0).toByte()
        return out
    }

    private fun checksum(buf: ByteArray, off: Int, len: Int): Int {
        var sum = 0L
        var i = off
        while (i + 1 < off + len) {
            sum += ((buf[i].toInt() and 0xff) shl 8) or (buf[i + 1].toInt() and 0xff)
            i += 2
        }
        if (i < off + len) sum += (buf[i].toInt() and 0xff) shl 8
        while (sum ushr 16 != 0L) sum = (sum and 0xffff) + (sum ushr 16)
        return (sum.inv() and 0xffff).toInt()
    }

    // ---- TLS tunnel framing ----

    val TLS_KEEPALIVE: ByteArray = byteArrayOf(
        0x1a, 0x2b, 0x3c, 0x4d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    )

    fun tlsFrame(packet: ByteArray): ByteArray {
        val out = ByteArray(16 + packet.size)
        out[0] = 0x1a; out[1] = 0x2b; out[2] = 0x3c; out[3] = 0x4d
        val etherType = if (packet.isNotEmpty() && (packet[0].toInt() ushr 4) == 6) 0x86dd else 0x0800
        out[4] = (etherType ushr 8).toByte()
        out[5] = etherType.toByte()
        out[6] = (packet.size ushr 8).toByte()
        out[7] = packet.size.toByte()
        out[8] = 1 // LE kind=1 (data)
        packet.copyInto(out, 16)
        return out
    }

    /** Reads one frame. Null on clean EOF; throws on desync. SocketTimeoutException propagates. */
    fun readTlsFrame(input: InputStream): TlsFrame? =
        TlsFrameReader(input).readFrame()

    /**
     * Stateful incremental TLS-tunnel frame reader. Partial header /
     * payload bytes survive a SocketTimeoutException, so a timeout
     * mid-frame resumes the same frame instead of desyncing the
     * stream (timeout is only meaningful between frames).
     */
    class TlsFrameReader(private val input: InputStream) {
        private val head = ByteArray(16)
        private var headOff = 0
        private var payload: ByteArray? = null
        private var payloadOff = 0
        private var frameKind = 0
        private var frameLen = 0

        fun readFrame(): TlsFrame? {
            if (payload == null) {
                while (headOff < 16) {
                    val n = input.read(head, headOff, 16 - headOff)
                    if (n < 0) {
                        if (headOff == 0) return null
                        throw IOException("GlobalProtect: فریم TLS ناقص قطع شد")
                    }
                    headOff += n
                }
                if (head[0] != 0x1a.toByte() || head[1] != 0x2b.toByte() ||
                    head[2] != 0x3c.toByte() || head[3] != 0x4d.toByte()
                ) {
                    throw IOException("GlobalProtect: فریم TLS خراب است (magic اشتباه)")
                }
                frameLen = ((head[6].toInt() and 0xff) shl 8) or
                    (head[7].toInt() and 0xff)
                frameKind = head[8].toInt() and 0xff
                payload = ByteArray(frameLen)
                payloadOff = 0
            }
            val buf = payload!!
            while (payloadOff < frameLen) {
                val n = input.read(buf, payloadOff, frameLen - payloadOff)
                if (n < 0) throw IOException("GlobalProtect: فریم TLS ناقص قطع شد")
                payloadOff += n
            }
            // Frame complete: reset for the next one. kind 0 with a
            // payload is consumed (discarded) to stay in sync.
            headOff = 0
            payload = null
            payloadOff = 0
            return if (frameKind == 0 || frameLen == 0) {
                TlsFrame(isKeepalive = true, payload = ByteArray(0))
            } else {
                TlsFrame(isKeepalive = false, payload = buf)
            }
        }
    }

    // ---- HIP report (minimal) ----

    fun hipReportXml(computer: String, hostId: String): String {
        fun esc(s: String) = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        return """<?xml version="1.0" encoding="UTF-8"?>
<hip-report name="hip-report"><md5-sum></md5-sum><user-name></user-name>
<domain></domain><host-name>${esc(computer)}</host-name><host-id>${esc(hostId)}</host-id>
<ip-address></ip-address><ipv6-address></ipv6-address>
<generate-time>${System.currentTimeMillis() / 1000}</generate-time>
<hip-report-version>4</hip-report-version>
<categories><entry name="host-info"><os-vendor>Google</os-vendor>
<os>Android</os><os-version></os-version><host-name>${esc(computer)}</host-name>
<domain></domain><serial-number></serial-number><client-version>6.0.0-262</client-version>
</entry></categories></hip-report>"""
    }
}
