package app.kaveh.vpn.core.openconnect

import app.kaveh.vpn.core.OpenConnectAuthForm
import app.kaveh.vpn.core.OpenConnectHost
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.net.DatagramSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.net.URI
import java.security.SecureRandom
import org.w3c.dom.Element

/**
 * AnyConnect / ocserv ("nc") engine: aggregate-auth XML login,
 * CSTP tunnel (CONNECT + STF framing), opportunistic legacy
 * DTLS (see OcDtlsClient) with CSTP fallback.
 *
 * Not implemented (disclosed, clear Persian message): SAML/SSO,
 * CSD/host-scan, STRAP, DTLS 1.2 GCM, ocserv PSK-NEGOTIATE,
 * compression (never offered), legacy HTML-form auth.
 *
 * Credentials, cookies and the DTLS master secret never logged.
 */
class NcEngine(
    host: String,
    port: Int,
    creds: OcCredentials,
    cb: OcCallbacks,
    private val socketFactory: ((String, Int) -> Socket)? = null,
    private val datagramFactory: (() -> DatagramSocket)? = null,
    private val enableDtls: Boolean = true,
    private val initialPath: String = "/",
) : OcEngine(host, port, creds, cb) {

    companion object {
        const val USER_AGENT = "Open AnyConnect VPN Agent v5.01"
        const val PKT_DATA = 0x00
        const val PKT_DPD_REQ = 0x03
        const val PKT_DPD_RESP = 0x04
        const val PKT_DISCONNECT = 0x05
        const val PKT_KEEPALIVE = 0x07
        const val PKT_COMPRESSED = 0x08
        const val PKT_TERMINATE = 0x09

        internal fun reauthFailMessage(
            base: String, hasOtp: Boolean): String =
            if (hasOtp) base +
                " کد یکبارمصرف قبلی سوخته؛ برای اتصال" +
                " دوباره کد تازه وارد کن."
            else base

        /** STF frame: 'S','T','F',1,len16,type,0,payload. */
        internal fun stfFrame(type: Int, payload: ByteArray): ByteArray {
            if (payload.size > 0xffff) return ByteArray(0) // drop, never truncate length
            val out = ByteArray(8 + payload.size)
            out[0] = 'S'.code.toByte(); out[1] = 'T'.code.toByte()
            out[2] = 'F'.code.toByte(); out[3] = 1
            out[4] = (payload.size ushr 8).toByte()
            out[5] = payload.size.toByte()
            out[6] = type.toByte(); out[7] = 0
            payload.copyInto(out, 8)
            return out
        }

        /** Parse CONNECT response headers into config+params. */
        internal fun parseConnectHeaders(
            headers: Map<String, List<String>>,
        ): TunnelParams {
            fun first(name: String): String? =
                headers[name]?.firstOrNull()?.trim()?.trim('"')
            fun all(name: String): List<String> =
                (headers[name] ?: emptyList())
                    .map { it.trim().trim('"') }
                    .filter { it.isNotEmpty() }
            fun intOr(name: String, default: Int): Int =
                first(name)?.toIntOrNull() ?: default

            val addr6Raw = first("x-cstp-address-ip6")
            val addr6 = addr6Raw?.substringBefore('/')
            val prefix6 = addr6Raw?.substringAfter('/', "")
                ?.toIntOrNull()?.takeIf { it in 0..128 }
            val mtu = minOf(
                intOr("x-cstp-mtu", 1400),
                intOr("x-cstp-base-mtu", Int.MAX_VALUE),
            ).coerceIn(576, 1500)
            val config = OcIpConfig(
                addr = first("x-cstp-address")
                    ?.takeIf { OcUtil.isIpv4(it) },
                netmask = first("x-cstp-netmask")
                    ?.takeIf { OcUtil.netmaskToPrefix(it) != null },
                addr6 = addr6?.takeIf { OcUtil.isIpv6(it) },
                netmask6 = prefix6?.let { "/$it" },
                dns = all("x-cstp-dns")
                    .filter { OcUtil.isIpv4(it) || OcUtil.isIpv6(it) },
                nbns = all("x-cstp-nbns").filter { OcUtil.isIpv4(it) },
                domain = first("x-cstp-default-domain"),
                proxyPac = first("x-cstp-msie-proxy-pac-url")
                    ?: first("x-cstp-proxy-pac-url"),
                mtu = mtu,
                splitDns = all("x-cstp-split-dns")
                    .filter { it.none { c -> c.isWhitespace() || c.code < 0x20 } },
                // IPv6 split headers were ignored entirely:
                // v4 split + v6 split meant v6 traffic went
                // direct while the UI said connected. An
                // invalid split entry now fails the connect
                // instead of silently leaking that network.
                splitIncludes = checkedRoutes(
                    all("x-cstp-split-include") +
                        all("x-cstp-split-include-ip6")),
                splitExcludes = checkedRoutes(
                    all("x-cstp-split-exclude") +
                        all("x-cstp-split-exclude-ip6")),
            )
            return TunnelParams(
                config = config,
                cstpDpdSec = intOr("x-cstp-dpd", 0).coerceIn(0, 3600),
                cstpKeepaliveSec = intOr("x-cstp-keepalive", 0).coerceIn(0, 3600),
                dtlsPort = intOr("x-dtls-port", 0)
                    .takeIf { it in 1..65535 } ?: 0,
                dtlsMtu = intOr("x-dtls-mtu", mtu).coerceIn(576, 1500),
                dtlsDpdSec = intOr("x-dtls-dpd", 0).coerceIn(0, 3600),
                dtlsKeepaliveSec = intOr("x-dtls-keepalive", 0).coerceIn(0, 3600),
                dtlsSessionIdHex = first("x-dtls-session-id"),
                dtlsCipher = first("x-dtls-ciphersuite"),
                banner = first("x-cstp-banner"),
                // Bug 18: session/idle timeouts were
                // dropped; the gateway then killed the
                // session silently (zombie tunnel).
                sessionTimeoutSec = intOr(
                    "x-cstp-session-timeout", 0)
                    .coerceIn(0, 7 * 24 * 3600),
                idleTimeoutSec = intOr(
                    "x-cstp-idle-timeout", 0)
                    .coerceIn(0, 7 * 24 * 3600),
            )
        }

        /** Ms until proactive close/re-auth: margin
         *  min(60s,10%), floor timeout 60s. Null = none.
         *  Pure, tested. */
        internal fun timeoutDelayMs(timeoutSec: Int,
                startMs: Long, nowMs: Long): Long? {
            if (timeoutSec <= 0 || startMs <= 0) return null
            val eff = timeoutSec.coerceAtLeast(60).toLong()
            val margin = minOf(60L, eff / 10)
            return startMs + (eff - margin) * 1000L - nowMs
        }

        private fun checkedRoutes(
                routes: List<String>): List<String> {
            for (r in routes)
                if (!validRoute(r) && !validRoute6(r))
                    throw OcException(
                        "مسیر split نامعتبر از سرور اومد: $r")
            return routes
        }

        private fun validRoute6(s: String): Boolean {
            val ip = s.substringBefore('/')
            val mask = s.substringAfter('/', "")
            return OcUtil.isIpv6(ip) &&
                (mask.toIntOrNull() ?: -1) in 0..128
        }

        private fun validRoute(s: String): Boolean {
            val ip = s.substringBefore('/')
            val mask = s.substringAfter('/', "")
            if (!OcUtil.isIpv4(ip) || mask.isEmpty()) return false
            if (ip == "0.0.0.0" && mask == "255.255.255.255") return false
            return OcUtil.isIpv4(mask) ||
                (mask.toIntOrNull() ?: -1) in 0..32
        }
    }

    internal class TunnelParams(
        val config: OcIpConfig,
        val cstpDpdSec: Int,
        val cstpKeepaliveSec: Int,
        val dtlsPort: Int,
        val dtlsMtu: Int,
        val dtlsDpdSec: Int,
        val dtlsKeepaliveSec: Int,
        val dtlsSessionIdHex: String?,
        val dtlsCipher: String?,
        val banner: String?,
        val sessionTimeoutSec: Int = 0,
        val idleTimeoutSec: Int = 0,
    )

    @Volatile private var http: OcHttpConnection? = null
    // True only between CONNECT 200 and death/close.
    // TUN pump keeps running during reauth/reconnect;
    // without this gate sendIpPacket wrote STF frames
    // into the fresh auth HTTP stream, corrupting it.
    @Volatile private var tunnelUp = false
    @Volatile private var dtls: OcDtlsClient? = null
    @Volatile private var params: TunnelParams? = null
    @Volatile private var cookie: String? = null
    @Volatile private var currentHost: String = host
    @Volatile private var currentPort: Int = port
    @Volatile private var currentPath: String = initialPath
    @Volatile private var dtlsMasterSecret: ByteArray? = null
    private val cstpSendLock = Any()
    private val random = SecureRandom()
    @Volatile private var lastCstpRxMs = 0L
    @Volatile private var lastCstpTxMs = 0L
    @Volatile private var tunnelStartMs = 0L
    @Volatile private var lastDataMs = 0L
    @Volatile private var dtlsDeadAtMs = 0L
    @Volatile private var dtlsRetries = 0
    private val stateLock = Any()
    @Volatile private var dtlsGen = 0

    override fun authenticate(timeoutMs: Int) {
        val gen = beginAttempt(authOnly = true)
        val deadline = System.currentTimeMillis() + timeoutMs
        var authOk = false
        try {
            doAuth(deadline, gen)
            checkAlive(gen)
            authOk = true
        } finally {
            // Auth alone leaves a server session behind when
            // the socket just closes; repeated tests then hit
            // the gateway session limit. Release it properly.
            if (authOk && cookie != null) releaseTestSession()
            authOnly = false
            synchronized(stateLock) {
                try { http?.close() } catch (_: Throwable) {}
                http = null
            }
        }
    }

    /** Login test release: CONNECT, then CSTP DISCONNECT
     *  (0x05), the same packet a normal disconnect sends,
     *  so the gateway frees the test session. Best effort:
     *  a release failure never fails the test itself.
     *  Caveat, logged: on a single-session ASA the test
     *  CONNECT itself can drop a real session of the same
     *  account — that is inherent to an auth test that
     *  reaches CONNECT, and the log says so plainly. */
    private fun releaseTestSession() {
        try {
            log("nc: releasing test session via CONNECT+DISCONNECT" +
                " (single-session gateways may drop a real session)")
            val conn = http?.takeIf { !it.isClosed }
                ?: newHttp(currentHost, currentPort).also { c ->
                    cookie?.let { c.setCookie("webvpn", it) }
                }
            conn.connectTimeoutMs = 3_000
            conn.readTimeoutMs = 3_000
            val resp = conn.openTunnelRequest(
                "CONNECT", "/CSCOSSLC/tunnel", linkedMapOf(
                    "X-CSTP-Version" to "1",
                    "X-CSTP-Hostname" to "kaveh",
                    "X-CSTP-MTU" to "1280",
                    "X-CSTP-Base-MTU" to "1280",
                    "X-CSTP-Address-Type" to "IPv6,IPv4",
                    "X-CSTP-Protocol" to
                        "Copyright (c) 2004 Cisco Systems, Inc.",
                ))
            if (resp.status == 200) {
                sendCstp(PKT_DISCONNECT, byteArrayOf(0xb0.toByte()))
            }
            log("nc: test session release status=${resp.status}")
        } catch (e: Throwable) {
            log("nc: test session release failed " +
                e.javaClass.simpleName)
        }
    }

    override fun connect(timeoutMs: Int) {
        val gen = beginAttempt(authOnly = false)
        val deadline = System.currentTimeMillis() + timeoutMs
        try {
            doAuth(deadline, gen)
            checkAlive(gen)
            openTunnel(deadline, gen)
            checkAlive(gen)
        } catch (e: Throwable) {
            closeInternal(sendDisconnect = false)
            throw e
        }
        if (isAlive(gen)) startDtlsAsync()
    }

    override fun runLoop() {
        var reconnects = 0
        // Window cap: reconnects used to reset after every
        // success, so a flapping server looped forever
        // (death -> reconnect -> death) draining battery.
        val reconnectTimes = ArrayDeque<Long>()
        while (!closed) {
            val death = cstpLoop()
            tunnelUp = false
            if (closed || death == null) return
            if (death == Death.SERVER) {
                closeInternal(sendDisconnect = false)
                notifyClosedOnce(OcMsg.SERVER_DISCONNECT)
                return
            }
            if (death == Death.REAUTH) {
                // Session/idle timeout approaching: close
                // cleanly and re-authenticate instead of
                // riding a session the gateway is about
                // to kill (bug 18). Window-capped below
                // via reconnectTimes like other deaths.
                log("nc: session/idle timeout, re-auth")
                try {
                    synchronized(stateLock) { dtlsGen++ }
                    dtls?.close(sendCloseNotify = false)
                    dtls = null
                    // Claude review vc372: release the old
                    // session before re-auth, else a
                    // single-session gateway may reject the
                    // new login / keep the licence occupied.
                    runCatching {
                        sendCstp(PKT_DISCONNECT,
                            byteArrayOf(0xb0.toByte()))
                    }
                    http?.close(); http = null
                    if (closed) return
                    val gen = beginAttempt(authOnly = false)
                    doAuth(System.currentTimeMillis() +
                        30_000, gen)
                    openTunnel(System.currentTimeMillis() +
                        30_000, gen)
                    if (closed) { closeInternal(false); return }
                    reconnects = 0
                    dtlsRetries = 0
                    startDtlsAsync()
                    continue
                } catch (e: OcAuthException) {
                    // A burned OTP cannot re-auth: say a
                    // fresh code is needed, not just
                    // "auth failed".
                    notifyClosedOnce(reauthFailMessage(
                        e.message ?: OcMsg.AUTH_FAIL,
                        creds.otp.isNotBlank()))
                    return
                } catch (e: Exception) {
                    if (closed) return
                    log("nc: re-auth failed: " +
                        e.javaClass.simpleName)
                    // fall through to bounded reconnect
                }
            }
            if (reconnects >= 3) {
                closeInternal(sendDisconnect = false)
                notifyClosedOnce(OcMsg.TUNNEL_DEAD)
                return
            }
            val nowMs = System.currentTimeMillis()
            while (reconnectTimes.isNotEmpty() &&
                nowMs - reconnectTimes.first() > 300_000)
                reconnectTimes.removeFirst()
            if (reconnectTimes.size >= 6) {
                closeInternal(sendDisconnect = false)
                notifyClosedOnce(
                    "اتصال AnyConnect مدام قطع و وصل می‌شه؛ " +
                        "برای جلوگیری از حلقه متوقف شد")
                return
            }
            reconnectTimes.addLast(nowMs)
            reconnects++
            log("nc: cstp dead, reconnect attempt $reconnects")
            val backoffMs = when (reconnects) {
                1 -> 2_000L; 2 -> 5_000L; else -> 10_000L
            }
            if (!sleepInterruptible(backoffMs)) return
            try {
                if (closed) return
                synchronized(stateLock) { dtlsGen++ }
                dtls?.close(sendCloseNotify = false); dtls = null
                http?.close(); http = null
                if (closed) return
                openTunnel(System.currentTimeMillis() + 30_000,
                    beginAttempt(authOnly = false))
                if (closed) { closeInternal(false); return }
                reconnects = 0
                dtlsRetries = 0
                startDtlsAsync()
            } catch (e: OcAuthException) {
                notifyClosedOnce(e.message ?: OcMsg.AUTH_FAIL)
                return
            } catch (e: Exception) {
                if (closed) return
                log("nc: reconnect failed: ${e.javaClass.simpleName}")
            }
        }
    }

    override fun sendIpPacket(packet: ByteArray) {
        if (closed || !tunnelUp || packet.size > 0xffff ||
            OcUtil.ipVersion(packet) == 0) return
        lastDataMs = System.currentTimeMillis()
        val d = dtls
        val p = params
        if (d != null && d.up && p != null &&
            packet.size <= p.dtlsMtu
        ) {
            try {
                d.send(PKT_DATA, packet)
                return
            } catch (_: IOException) {
                markDtlsDead(d)
            }
        }
        sendCstp(PKT_DATA, packet)
    }

    override fun close() {
        if (closed) return
        markClosed()
        synchronized(stateLock) { dtlsGen++ }
        closeInternal(sendDisconnect = true)
    }

    private fun closeInternal(sendDisconnect: Boolean) {
        tunnelUp = false
        if (sendDisconnect) {
            try {
                sendCstp(PKT_DISCONNECT, byteArrayOf(0xb0.toByte()))
            } catch (_: Throwable) {
            }
        }
        val d: OcDtlsClient?
        val h: OcHttpConnection?
        synchronized(stateLock) {
            d = dtls; dtls = null
            h = http; http = null
        }
        try { d?.close() } catch (_: Throwable) {}
        try { h?.close() } catch (_: Throwable) {}
    }

    // ---------------- auth ----------------

    private fun newHttp(h: String, p: Int): OcHttpConnection {
        val conn = OcHttpConnection(
            hostIn = h, port = p,
            protect = { cb.protectSocket(it) },
            userAgent = USER_AGENT,
            log = { log(it) },
            socketFactory = socketFactory,
        )
        synchronized(stateLock) {
            if (closed) {
                try { conn.close() } catch (_: Throwable) {}
                throw OcException(OcMsg.TUNNEL_DEAD)
            }
            http = conn
        }
        return conn
    }

    private fun authHeaders(bodyLen: Int): Map<String, String> {
        val padLen = (64 - ((bodyLen + 320) % 64)) % 64
        return linkedMapOf(
            "X-Transcend-Version" to "1",
            "X-Aggregate-Auth" to "1",
            "X-AnyConnect-Platform" to "linux-64",
            "Content-Type" to "application/xml; charset=utf-8",
            "X-Pad" to "0".repeat(maxOf(padLen, 1)),
        )
    }

    private fun initXml(): ByteArray {
        val groupUrl = "https://$currentHost" +
            (if (currentPort == 443) "" else ":$currentPort") +
            currentPath
        return ("""<?xml version="1.0" encoding="UTF-8"?>""" +
            """<config-auth client="vpn" type="init" """ +
            """aggregate-auth-version="2">""" +
            """<version who="vpn">v5.01</version>""" +
            """<device-id>linux-64</device-id>""" +
            """<group-access>${OcUtil.xmlEscape(groupUrl)}</group-access>""" +
            """</config-auth>""").toByteArray(Charsets.UTF_8)
    }

    private fun doAuth(deadlineMs: Long, gen: Int) {
        if (!OpenConnectHost.isValid(host)) {
            throw OcException(OcMsg.BAD_HOST)
        }
        currentHost = host; currentPort = port; currentPath = initialPath
        var conn = newHttp(currentHost, currentPort)
        var filler = OcFormFiller(creds, authOnly)
        var redirects = 0
        var submittedCreds = false
        var body = initXml()
        var path = currentPath

        for (round in 0 until 12) {
            checkAlive(gen)
            val remaining = deadlineMs - System.currentTimeMillis()
            if (remaining <= 0) throw OcException(OcMsg.TIMEOUT)
            conn.readTimeoutMs = remaining.coerceIn(1_000, 60_000).toInt()
            val resp = conn.request(
                "POST", path, authHeaders(body.size), body)

            if (resp.status in intArrayOf(301, 302, 303, 307, 308)) {
                val location = resp.header("location")
                    ?: throw OcException(OcMsg.CONNECT_FAIL)
                if (++redirects > 3) throw OcException(OcMsg.CONNECT_FAIL)
                val uri = try {
                    URI(location)
                } catch (_: Exception) {
                    throw OcException(OcMsg.CONNECT_FAIL)
                }
                // https only: credentials/cookies never follow a
                // plaintext downgrade. Relative redirects keep the
                // current host:port and any query.
                if (uri.scheme != null &&
                    !uri.scheme.equals("https", true)
                ) throw OcException(OcMsg.BAD_HOST)
                val newHost = uri.host ?: currentHost
                if (!OpenConnectHost.isValid(newHost)) {
                    throw OcException(OcMsg.BAD_HOST)
                }
                val newPort = when {
                    uri.port > 0 -> uri.port
                    uri.host != null -> 443
                    else -> currentPort
                }
                if (newPort !in 1..65535) throw OcException(OcMsg.BAD_HOST)
                val sameHost = newHost.equals(currentHost, true)
                // After credentials were submitted, a
                // cross-host redirect would re-send
                // password/OTP to a server-chosen host.
                if (!sameHost && submittedCreds)
                    throw OcException(OcMsg.BAD_HOST)
                val savedCookies = if (sameHost) conn.cookies()
                    else emptyMap()
                conn.close()
                currentHost = newHost; currentPort = newPort
                val rp = uri.rawPath?.ifEmpty { "/" } ?: "/"
                currentPath = if (uri.rawQuery != null) {
                    "$rp?${uri.rawQuery}"
                } else rp
                OcUtil.requireHttpPath(currentPath)
                checkAlive(gen)
                conn = newHttp(currentHost, currentPort)
                savedCookies.forEach { (k, v) -> conn.setCookie(k, v) }
                // Keep the same filler: its submission caps
                // must not reset per redirect.
                body = initXml()
                path = currentPath
                continue
            }

            if (resp.body.isEmpty()) {
                throw when (resp.status) {
                    401, 403 -> OcAuthException(OcMsg.AUTH_FAIL)
                    else -> OcException(OcMsg.CONNECT_FAIL)
                }
            }
            val doc = try {
                OcUtil.parseXml(resp.body)
            } catch (_: Exception) {
                throw when (resp.status) {
                    401, 403 -> OcAuthException(OcMsg.AUTH_FAIL)
                    else -> OcException(OcMsg.UNSUPPORTED)
                }
            }
            val root = doc.documentElement
                ?: throw OcException(OcMsg.UNSUPPORTED)
            val type = root.getAttribute("type") ?: ""
            val authEl = with(OcUtil) { root.firstChildElement("auth") }
            val authId = authEl?.getAttribute("id") ?: ""

            if (type == "complete" || authId == "success") {
                val token = with(OcUtil) { root.childText("session-token") }
                cookie = conn.cookie("webvpn") ?: token
                    ?: throw OcException(OcMsg.TUNNEL_FAIL)
                if (conn.cookie("webvpn") == null && token != null) {
                    conn.setCookie("webvpn", token)
                }
                log("nc: auth ok")
                return
            }
            if (authId == "failure" ||
                (resp.status == 401 && authEl == null)
            ) {
                throw OcAuthException(serverError(authEl) ?: OcMsg.AUTH_FAIL)
            }
            val xmlText = String(resp.body, Charsets.UTF_8)
            if ("sso-v2-login" in xmlText ||
                ("single-sign-on" in xmlText && authEl == null)
            ) {
                throw OcException(
                    "این سرور ورود سازمانی (SSO) می‌خواهد که هنوز پشتیبانی نمی‌شود.")
            }
            if (authEl == null) {
                if (with(OcUtil) {
                        root.firstChildElement("host-scan") != null
                    }
                ) {
                    throw OcException(
                        "این سرور بررسی امنیتی دستگاه (CSD) می‌خواهد که پشتیبانی نمی‌شود.")
                }
                throw OcException(OcMsg.UNSUPPORTED)
            }

            val form = with(OcUtil) { authEl.firstChildElement("form") }
                ?: throw OcException(OcMsg.UNSUPPORTED)
            val fields = parseForm(form)
            val error = serverError(authEl)
            val values = filler.fill(fields.map { it.opt }, error)
            submittedCreds = true
            val opaque = with(OcUtil) {
                root.firstChildElement("opaque")
            }?.let { OcUtil.serializeNode(it) } ?: ""
            body = authReplyXml(opaque, fields, values)
            val action = form.getAttribute("action")?.ifEmpty { null }
            path = resolveAction(action, path)
        }
        throw OcAuthException(OcMsg.AUTH_LOOP)
    }

    private fun serverError(authEl: Element?): String? {
        if (authEl == null) return null
        val err = with(OcUtil) { authEl.firstChildElement("error") }
            ?.textContent?.trim()
        return err?.ifEmpty { null }?.take(200)
    }

    private class FormField(
        val name: String,
        val opt: OpenConnectAuthForm.Opt,
        val hiddenValue: String?,
    )

    private fun parseForm(form: Element): List<FormField> {
        val out = ArrayList<FormField>()
        for (el in with(OcUtil) { form.childElements() }) {
            when (el.tagName) {
                "input" -> {
                    val name = el.getAttribute("name") ?: continue
                    if (name.isEmpty()) continue
                    val type = (el.getAttribute("type") ?: "text")
                        .lowercase()
                    val label = el.getAttribute("label")
                    val optType = when {
                        type == "hidden" -> TYPE_HIDDEN
                        isOtpFieldName(name, label) ->
                            OpenConnectAuthForm.TYPE_TOKEN
                        type == "password" ->
                            OpenConnectAuthForm.TYPE_PASSWORD
                        else -> OpenConnectAuthForm.TYPE_TEXT
                    }
                    out += FormField(
                        name,
                        OpenConnectAuthForm.Opt(optType, name, label, 0L),
                        hiddenValue = el.getAttribute("value"),
                    )
                }
                "select" -> {
                    val name = el.getAttribute("name") ?: continue
                    if (name.isEmpty()) continue
                    val options = with(OcUtil) {
                        el.childElements("option")
                    }
                    var choices = options.map {
                        it.textContent?.trim() ?: ""
                    }.filter { it.isNotEmpty() }
                    val selectedIdx = options.indexOfFirst {
                        it.getAttribute("selected") == "true"
                    }
                    if (selectedIdx > 0 && selectedIdx < choices.size) {
                        choices = listOf(choices[selectedIdx]) +
                            choices.filterIndexed { i, _ -> i != selectedIdx }
                    }
                    out += FormField(
                        name,
                        OpenConnectAuthForm.Opt(
                            OpenConnectAuthForm.TYPE_SELECT,
                            name, el.getAttribute("label"), 0L, choices),
                        hiddenValue = null,
                    )
                }
            }
        }
        return out
    }

    private fun isOtpFieldName(name: String, label: String?): Boolean =
        OcOtpField.isOtpText(name + " " + (label ?: ""))

    private fun authReplyXml(
        opaqueXml: String,
        fields: List<FormField>,
        values: List<String?>,
    ): ByteArray {
        val sb = StringBuilder()
        sb.append("""<?xml version="1.0" encoding="UTF-8"?>""")
        sb.append(
            """<config-auth client="vpn" type="auth-reply" """ +
                """aggregate-auth-version="2">""")
        sb.append("""<version who="vpn">v5.01</version>""")
        sb.append("""<device-id>linux-64</device-id>""")
        sb.append("""<session-token/><session-id/>""")
        sb.append(opaqueXml)
        sb.append("<auth>")
        fields.forEachIndexed { i, field ->
            // Field name is written raw as an XML tag: a
            // hostile/compromised gateway could inject
            // arbitrary XML into our auth reply.
            if (!field.name.matches(
                    Regex("[A-Za-z_][A-Za-z0-9_.-]*")))
                throw OcException(
                    "نام فیلد فرم ورود AnyConnect نامعتبره؛ " +
                        "اتصال متوقف شد")
            val value = values.getOrNull(i) ?: field.hiddenValue
            if (value != null) {
                sb.append('<').append(field.name).append('>')
                    .append(OcUtil.xmlEscape(value))
                    .append("</").append(field.name).append('>')
            }
        }
        sb.append("</auth></config-auth>")
        return sb.toString().toByteArray(Charsets.UTF_8)
    }

    private fun resolveAction(action: String?, current: String): String {
        if (action.isNullOrEmpty()) return current
        if (action.startsWith("/") && !action.startsWith("//")) {
            return OcUtil.requireHttpPath(action)
        }
        val uri = try {
            URI(action)
        } catch (_: Exception) {
            throw OcException(OcMsg.BAD_HOST)
        }
        if (uri.scheme != null && !uri.scheme.equals("https", true)) {
            throw OcException(OcMsg.BAD_HOST)
        }
        if (uri.host != null &&
            !uri.host.equals(currentHost, true)
        ) {
            throw OcException(OcMsg.BAD_HOST)
        }
        val p = uri.rawPath?.ifEmpty { "/" }
            ?: return current
        val resolved = if (p.startsWith("/")) p else {
            val dir = current.substringBefore('?')
                .substringBeforeLast('/', "")
            "$dir/$p"
        }
        return OcUtil.requireHttpPath(
            if (uri.rawQuery != null) "$resolved?${uri.rawQuery}"
            else resolved)
    }

    // ---------------- CSTP tunnel ----------------

    private fun openTunnel(deadlineMs: Long, gen: Int) {
        var conn = http
        if (conn == null || conn.isClosed) {
            conn = newHttp(currentHost, currentPort)
            cookie?.let { conn.setCookie("webvpn", it) }
        }
        checkAlive(gen)
        try {
            doConnect(conn, deadlineMs, gen)
        } catch (e: OcAuthException) {
            throw e
        } catch (e: IpConfigRejected) {
            throw e.cause ?: e
        } catch (e: OcException) {
            if (closed) throw e
            checkAlive(gen)
            log("nc: CONNECT failed (${e.javaClass.simpleName}), retry fresh")
            try { conn.close() } catch (_: Throwable) {}
            val fresh = newHttp(currentHost, currentPort)
            cookie?.let { fresh.setCookie("webvpn", it) }
            doConnect(fresh, deadlineMs, gen)
        }
    }

    private fun doConnect(conn: OcHttpConnection, deadlineMs: Long, gen: Int) {
        checkAlive(gen)
        val remaining = deadlineMs - System.currentTimeMillis()
        if (remaining <= 0) throw OcException(OcMsg.TIMEOUT)
        conn.readTimeoutMs = remaining.coerceIn(1_000, 60_000).toInt()
        val headers = linkedMapOf(
            "X-CSTP-Version" to "1",
            "X-CSTP-Hostname" to "kaveh",
            "X-CSTP-MTU" to "1280",
            "X-CSTP-Base-MTU" to "1280",
            "X-CSTP-Address-Type" to "IPv6,IPv4",
            "X-CSTP-Protocol" to
                "Copyright (c) 2004 Cisco Systems, Inc.",
        )
        if (enableDtls) {
            val secret = ByteArray(48).also { random.nextBytes(it) }
            dtlsMasterSecret = secret
            headers["X-DTLS-Master-Secret"] = OcUtil.hexEncode(secret)
            headers["X-DTLS-CipherSuite"] = "AES256-SHA:AES128-SHA"
        }
        val resp = conn.openTunnelRequest(
            "CONNECT", "/CSCOSSLC/tunnel", headers)
        if (resp.status != 200) {
            throw when (resp.status) {
                401, 403 -> OcAuthException(OcMsg.AUTH_FAIL)
                else -> OcException(OcMsg.TUNNEL_FAIL)
            }
        }
        val p = parseConnectHeaders(resp.headers)
        if (p.config.addr == null && p.config.addr6 == null) {
            throw OcException(OcMsg.TUNNEL_FAIL)
        }
        checkAlive(gen)
        params = p
        synchronized(stateLock) {
            if (closed) throw OcException(OcMsg.TUNNEL_DEAD)
            http = conn
        }
        lastCstpRxMs = System.currentTimeMillis()
        lastCstpTxMs = lastCstpRxMs
        tunnelStartMs = lastCstpRxMs
        lastDataMs = lastCstpRxMs
        log("nc: cstp up mtu=${p.config.mtu} " +
            "dtls=${p.dtlsCipher ?: "none"}")
        checkAlive(gen)
        try {
            cb.onIpConfig(p.config)
        } catch (e: Throwable) {
            throw IpConfigRejected(e)
        }
        tunnelUp = true
    }

    private enum class Death { IO, DPD, SERVER, REAUTH }

    private class IpConfigRejected(cause: Throwable) :
        OcException(OcMsg.TUNNEL_FAIL, cause)

    private fun cstpLoop(): Death? {
        val conn = http ?: return Death.IO
        val inp = conn.input ?: return Death.IO
        val p = params ?: return Death.IO
        val dpdSec = if (p.cstpDpdSec > 0) p.cstpDpdSec else 30
        val keepaliveSec =
            if (p.cstpKeepaliveSec > 0) p.cstpKeepaliveSec else 20
        try {
            conn.socket?.soTimeout = 1000
        } catch (_: Exception) {
        }
        var dpdReqSentAt = 0L
        var lastKeepaliveReplyAt = 0L
        val header = ByteArray(8)
        while (!closed) {
            val now = System.currentTimeMillis()
            val sessDelay = timeoutDelayMs(
                p.sessionTimeoutSec, tunnelStartMs, now)
            val idleDelay = timeoutDelayMs(
                p.idleTimeoutSec, lastDataMs, now)
            if ((sessDelay != null && sessDelay <= 0) ||
                (idleDelay != null && idleDelay <= 0)) {
                log("nc: session/idle timeout reached")
                return Death.REAUTH
            }
            if (now - lastCstpRxMs >= dpdSec * 1000L) {
                if (now - lastCstpRxMs >= dpdSec * 2000L &&
                    dpdReqSentAt > 0
                ) {
                    log("nc: cstp DPD timeout")
                    return Death.DPD
                }
                if (now - dpdReqSentAt >= dpdSec * 1000L) {
                    try {
                        sendCstp(PKT_DPD_REQ, ByteArray(0))
                        dpdReqSentAt = now
                    } catch (_: IOException) {
                        return Death.IO
                    }
                }
            } else {
                dpdReqSentAt = 0
            }
            if (now - lastCstpTxMs >= keepaliveSec * 1000L) {
                try {
                    sendCstp(PKT_KEEPALIVE, ByteArray(0))
                } catch (_: IOException) {
                    return Death.IO
                }
            }
            checkDtlsHealth(now)

            val first = try {
                inp.read()
            } catch (_: SocketTimeoutException) {
                continue
            } catch (_: IOException) {
                return if (closed) null else Death.IO
            }
            if (first < 0) return if (closed) null else Death.IO
            header[0] = first.toByte()
            try {
                readExactly(inp, header, 1, 7, dpdSec * 2000L)
            } catch (_: IOException) {
                return if (closed) null else Death.IO
            }
            if (header[0] != 'S'.code.toByte() ||
                header[1] != 'T'.code.toByte() ||
                header[2] != 'F'.code.toByte() || header[3] != 1.toByte()
            ) {
                log("nc: bad STF magic, tunnel desync")
                return Death.IO
            }
            val len = ((header[4].toInt() and 0xff) shl 8) or
                (header[5].toInt() and 0xff)
            val type = header[6].toInt() and 0xff
            val payload = ByteArray(len)
            try {
                if (len > 0) {
                    readExactly(inp, payload, 0, len, dpdSec * 2000L)
                }
            } catch (_: IOException) {
                return if (closed) null else Death.IO
            }
            lastCstpRxMs = System.currentTimeMillis()
            when (type) {
                PKT_DATA -> deliverData(payload)
                PKT_DPD_REQ -> try {
                    sendCstp(PKT_DPD_RESP, payload)
                } catch (_: IOException) {
                    return Death.IO
                }
                PKT_DPD_RESP, PKT_KEEPALIVE -> {
                    if (type == PKT_KEEPALIVE &&
                        now - lastKeepaliveReplyAt >= 5_000
                    ) {
                        lastKeepaliveReplyAt = now
                        try {
                            sendCstp(PKT_KEEPALIVE, ByteArray(0))
                        } catch (_: IOException) {
                            return Death.IO
                        }
                    }
                }
                PKT_DISCONNECT, PKT_TERMINATE -> {
                    log("nc: server disconnect/terminate")
                    return if (closed) null else Death.SERVER
                }
                PKT_COMPRESSED -> log("nc: compressed pkt dropped")
                else -> log("nc: unknown cstp type $type dropped")
            }
        }
        return null
    }

    private fun deliverData(payload: ByteArray) {
        if (OcUtil.ipVersion(payload) == 0) return
        lastDataMs = System.currentTimeMillis()
        try {
            cb.onIpPacket(payload)
        } catch (_: Throwable) {
        }
    }

    private fun readExactly(
        inp: InputStream, buf: ByteArray, off: Int, len: Int,
        timeoutMs: Long,
    ) {
        val deadline = System.currentTimeMillis() + timeoutMs
        var got = 0
        while (got < len) {
            if (closed) throw IOException("closed")
            if (System.currentTimeMillis() > deadline) {
                throw IOException("cstp frame stall")
            }
            val r = try {
                inp.read(buf, off + got, len - got)
            } catch (_: SocketTimeoutException) {
                continue
            }
            if (r < 0) throw EOFException("cstp")
            got += r
        }
    }

    private fun sendCstp(type: Int, payload: ByteArray) {
        if (payload.size > 0xffff) return
        val conn = http ?: throw IOException("no tunnel")
        val out = conn.output ?: throw IOException("no tunnel")
        synchronized(cstpSendLock) {
            out.write(stfFrame(type, payload))
            out.flush()
        }
        lastCstpTxMs = System.currentTimeMillis()
    }

    // ---------------- DTLS (opportunistic) ----------------

    private fun startDtlsAsync() {
        if (!enableDtls || closed) return
        val p = params ?: return
        val cipherName = p.dtlsCipher ?: return
        if (OcDtlsClient.CipherSuite.fromName(cipherName) == null) {
            log("nc: dtls cipher $cipherName unsupported, cstp only")
            return
        }
        val sidHex = p.dtlsSessionIdHex ?: return
        val sid = OcUtil.hexDecode(sidHex) ?: return
        val secret = dtlsMasterSecret ?: return
        val dtlsPort = if (p.dtlsPort > 0) p.dtlsPort else currentPort
        val tunnel = http
        val myGen = synchronized(stateLock) { ++dtlsGen }
        Thread({
            val client = OcDtlsClient(
                hostIn = currentHost,
                port = dtlsPort,
                sessionId = sid,
                masterSecret = secret,
                cipherName = cipherName,
                protect = { cb.protectDatagram(it) },
                log = { log(it) },
                datagramFactory = datagramFactory,
            )
            try {
                client.handshake(timeoutMs = 4_000)
            } catch (e: Exception) {
                try { client.close(false) } catch (_: Throwable) {}
                // Stale thread (reconnect/close superseded us): must
                // not mark the new client dead or schedule retries.
                if (myGen == dtlsGen && !closed) {
                    log("nc: dtls handshake failed " +
                        "(${e.javaClass.simpleName}), cstp only")
                    markDtlsDead(null, myGen)
                }
                return@Thread
            }
            val install = synchronized(stateLock) {
                if (!closed && myGen == dtlsGen && http === tunnel) {
                    dtls = client
                    dtlsRetries = 0
                    true
                } else false
            }
            if (!install) {
                client.close()
                return@Thread
            }
            client.start(
                onPacket = { type, payload ->
                    if (dtls === client) onDtlsPacket(client, type, payload)
                },
                onDead = {
                    if (dtls === client) {
                        log("nc: dtls dead, cstp carries traffic")
                        markDtlsDead(client)
                    }
                },
            )
        }, "oc-nc-dtls").apply { isDaemon = true; start() }
    }

    private fun onDtlsPacket(client: OcDtlsClient, type: Int, payload: ByteArray) {
        when (type) {
            PKT_DATA -> deliverData(payload)
            PKT_DPD_REQ -> try {
                client.send(PKT_DPD_RESP, payload)
            } catch (_: IOException) {
                markDtlsDead(client)
            }
            PKT_DPD_RESP, PKT_KEEPALIVE -> Unit
            PKT_DISCONNECT, PKT_TERMINATE -> markDtlsDead(client)
            else -> Unit
        }
    }

    /** Only the current client (or a failed handshake of the current
     *  generation, [client]==null) may clear DTLS state. */
    private fun markDtlsDead(client: OcDtlsClient?, gen: Int = dtlsGen) {
        val victim: OcDtlsClient?
        synchronized(stateLock) {
            if (client != null && dtls !== client) return
            if (client == null && gen != dtlsGen) return
            victim = dtls
            dtls = null
            dtlsDeadAtMs = System.currentTimeMillis()
        }
        try { victim?.close(sendCloseNotify = false) } catch (_: Throwable) {}
    }

    private fun checkDtlsHealth(now: Long) {
        if (!enableDtls || closed) return
        val p = params ?: return
        val d = dtls
        if (d != null && d.up) {
            val dpdSec = if (p.dtlsDpdSec > 0) p.dtlsDpdSec else 30
            val keepaliveSec =
                if (p.dtlsKeepaliveSec > 0) p.dtlsKeepaliveSec else 20
            if (d.lastRxMs > 0 && now - d.lastRxMs >= dpdSec * 2000L) {
                log("nc: dtls DPD timeout, falling back to cstp")
                markDtlsDead(d)
                return
            }
            if (d.lastRxMs > 0 && now - d.lastRxMs >= dpdSec * 1000L &&
                now - d.lastTxMs >= 1000
            ) {
                try {
                    d.send(PKT_DPD_REQ, ByteArray(0))
                } catch (_: IOException) {
                    markDtlsDead(d)
                }
            } else if (now - d.lastTxMs >= keepaliveSec * 1000L) {
                try {
                    d.send(PKT_KEEPALIVE, ByteArray(0))
                } catch (_: IOException) {
                    markDtlsDead(d)
                }
            }
        } else if (d == null && dtlsDeadAtMs > 0 &&
            dtlsRetries < 2 && now - dtlsDeadAtMs >= 15_000
        ) {
            dtlsRetries++
            dtlsDeadAtMs = 0
            log("nc: retrying dtls ($dtlsRetries)")
            startDtlsAsync()
        }
    }

    private fun sleepInterruptible(ms: Long): Boolean {
        val end = System.currentTimeMillis() + ms
        while (System.currentTimeMillis() < end) {
            if (closed) return false
            try {
                Thread.sleep(minOf(200, end - System.currentTimeMillis()))
            } catch (_: InterruptedException) {
                return !closed
            }
        }
        return !closed
    }
}

private const val TYPE_HIDDEN = 4
