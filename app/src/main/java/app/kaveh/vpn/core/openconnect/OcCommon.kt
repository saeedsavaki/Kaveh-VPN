package app.kaveh.vpn.core.openconnect

import app.kaveh.vpn.core.OpenConnectAuthForm
import app.kaveh.vpn.core.OpenConnectAuthGuard
import java.io.ByteArrayInputStream
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.Socket
import java.net.URLEncoder
import java.util.Base64
import java.util.concurrent.atomic.AtomicBoolean
import javax.xml.parsers.DocumentBuilderFactory
import org.w3c.dom.Document
import org.w3c.dom.Element
import org.w3c.dom.Node

/**
 * Shared types/helpers for the pure-Kotlin OpenConnect-family
 * engines (AnyConnect/nc, GlobalProtect, Pulse, F5).
 * Pure JVM: no Android APIs, JCA only, minSdk 26 safe.
 * Credentials/cookies/tokens are never logged anywhere here.
 */

/**
 * ONE OTP-field recognizer shared by the form filler and
 * every authOnly (ping) guard. The guard used to know fewer
 * names than the filler, so a "verification_code" field was
 * filled with the OTP during ping and burned it. Strong
 * names always count; weak names (token/second/
 * verification/challenge) count unless the field calls
 * itself a password.
 */
object OcOtpField {
    private val strong = Regex(
        "(?i)otp|2fa|mfa|passcode|one[- ]?time")
    private val weak = Regex(
        "(?i)token|secondary|second|verification|challenge")
    fun isOtpText(text: String): Boolean =
        strong.containsMatchIn(text) ||
            (weak.containsMatchIn(text) &&
                !text.contains("password", ignoreCase = true))
}

data class OcIpConfig(
    val addr: String? = null,
    val netmask: String? = null,
    val addr6: String? = null,
    val netmask6: String? = null,
    val dns: List<String> = emptyList(),
    val nbns: List<String> = emptyList(),
    val domain: String? = null,
    val proxyPac: String? = null,
    val gatewayAddr: String? = null,
    val mtu: Int = 1400,
    val splitDns: List<String> = emptyList(),
    val splitIncludes: List<String> = emptyList(),
    val splitExcludes: List<String> = emptyList(),
)

data class OcCredentials(
    val username: String,
    val password: String,
    val otp: String = "",
    val authGroup: String = "",
)

/** User-facing message is Persian; keep technical detail short. */
open class OcException(message: String, cause: Throwable? = null) :
    Exception(message, cause)

/** Bad credentials / OTP rejected / account locked by gateway. */
class OcAuthException(message: String) : OcException(message)

/** TLS certificate validation failed. Never auto-retry insecurely. */
class OcCertException(message: String, cause: Throwable? = null) :
    OcException(message, cause)

interface OcCallbacks {
    /** VpnService.protect(); false must fail the connection closed. */
    fun protectSocket(socket: Socket): Boolean
    fun protectDatagram(socket: DatagramSocket): Boolean
    fun log(message: String)
    /** May throw to abort (e.g. TUN setup failed). */
    fun onIpConfig(config: OcIpConfig)
    fun onIpPacket(packet: ByteArray)
    fun onClosed(reason: String)
}

abstract class OcEngine(
    protected val host: String,
    protected val port: Int,
    protected val creds: OcCredentials,
    protected val cb: OcCallbacks,
) {
    @Volatile
    var closed: Boolean = false
        protected set

    private val closedNotified = AtomicBoolean(false)

    /** Bumped by close(); a phase holding an older token must abort. */
    private val generation = java.util.concurrent.atomic.AtomicInteger(0)

    /** True only inside authenticate() (the ping/test path): an OTP
     *  challenge must fail with OTP_REQUIRED instead of submitting
     *  (and thereby burning) the one-time code. */
    @Volatile protected var authOnly: Boolean = false

    protected fun beginAttempt(authOnly: Boolean = false): Int {
        this.authOnly = authOnly
        return generation.get()
    }

    /** Call from close() instead of setting [closed] directly. */
    protected fun markClosed(): Int {
        closed = true
        return generation.incrementAndGet()
    }

    protected fun checkAlive(gen: Int) {
        if (closed || gen != generation.get()) {
            throw OcException(OcMsg.TUNNEL_DEAD)
        }
    }

    protected fun isAlive(gen: Int): Boolean =
        !closed && gen == generation.get()

    /** OTP is about to be submitted: refuse on the test path. */
    protected fun guardOtpSubmission() {
        if (authOnly) throw OcAuthException(OcMsg.OTP_REQUIRED)
    }

    /**
     * Auth only (ping test): full login, no tunnel/TUN.
     * Throws OcAuthException/OcCertException/OcException.
     * Must close its sockets before returning/throwing.
     */
    abstract fun authenticate(timeoutMs: Int = 20_000)

    /** Auth + tunnel setup; calls cb.onIpConfig before returning. */
    abstract fun connect(timeoutMs: Int = 30_000)

    /**
     * Blocking packet loop until close()/death. Calls
     * cb.onClosed exactly once on unexpected death
     * (not on explicit close()).
     */
    abstract fun runLoop()

    abstract fun sendIpPacket(packet: ByteArray)

    /** Any thread, idempotent, unblocks runLoop/connect. */
    abstract fun close()

    protected fun notifyClosedOnce(reason: String) {
        if (!closed && closedNotified.compareAndSet(false, true)) {
            try {
                cb.onClosed(reason)
            } catch (_: Throwable) {
                // Callback failure must not kill the loop thread.
            }
        }
    }

    protected fun log(message: String) {
        try {
            cb.log(message)
        } catch (_: Throwable) {
        }
    }
}

/** Persian user-facing messages shared by all engines. */
object OcMsg {
    const val BAD_HOST = "آدرس سرور معتبر نیست."
    const val CONNECT_FAIL = "اتصال به سرور برقرار نشد."
    const val TIMEOUT = "سرور پاسخ نداد؛ اتصال قطع شد."
    const val CERT_FAIL =
        "گواهی امنیتی سرور معتبر نیست؛ اتصال برای امنیت شما متوقف شد."
    const val AUTH_FAIL = "نام کاربری یا رمز عبور اشتباه است."
    const val OTP_FAIL = "کد تأیید (OTP) اشتباه یا منقضی شده است."
    const val OTP_REQUIRED =
        "این سرور کد تأیید (OTP) می‌خواهد؛ برای تست، کد یکبارمصرف ارسال نشد تا نسوزد. برای اتصال، کد را وارد کن."
    const val AUTH_LOOP =
        "سرور دوباره اطلاعات ورود خواست؛ برای جلوگیری از قفل شدن حساب، تلاش متوقف شد."
    const val GROUP_NOT_OFFERED =
        "گروه انتخاب‌شده روی این سرور وجود ندارد."
    const val TUNNEL_FAIL = "تونل برقرار نشد."
    const val TUNNEL_DEAD = "اتصال تونل قطع شد."
    const val SERVER_DISCONNECT = "سرور اتصال را قطع کرد."
    const val PROTECT_FAIL = "حفاظت از سوکت ممکن نشد؛ اتصال متوقف شد."
    const val UNSUPPORTED = "این سرور روش ورود پشتیبانی‌نشده‌ای می‌خواهد."
}

/**
 * DNS resolution with a hard deadline. InetAddress.getByName
 * (and the InetSocketAddress(host, ...) constructor) block
 * in the resolver with no timeout: on a filtered network a
 * gateway connect could hang minutes past its budget before
 * the TCP/TLS timeouts even started. Resolution runs on a
 * daemon thread; the caller unblocks at the deadline (the
 * resolver thread itself cannot be interrupted and is left
 * to finish in the background). IP literals never resolve.
 */
object OcDns {
    internal fun resolveWithDeadline(
        host: String,
        timeoutMs: Long,
        resolver: (String) -> InetAddress =
            { InetAddress.getByName(it) },
    ): InetAddress {
        if (OcUtil.isIpv4(host) || OcUtil.isIpv6(host))
            return resolver(host)
        if (timeoutMs <= 0)
            throw OcException(OcMsg.TIMEOUT)
        val result =
            java.util.concurrent.atomic.AtomicReference<InetAddress?>()
        val failure =
            java.util.concurrent.atomic.AtomicReference<Throwable?>()
        val done = java.util.concurrent.CountDownLatch(1)
        Thread({
            try {
                result.set(resolver(host))
            } catch (t: Throwable) {
                failure.set(t)
            } finally {
                done.countDown()
            }
        }, "oc-dns").apply { isDaemon = true }.start()
        if (!done.await(timeoutMs,
                java.util.concurrent.TimeUnit.MILLISECONDS))
            throw OcException(OcMsg.TIMEOUT)
        failure.get()?.let { throw it }
        return result.get()
            ?: throw OcException(OcMsg.CONNECT_FAIL)
    }
}

object OcUtil {
    private val httpPathRe = Regex("^/[^\\s\\r\\n]*$")

    /** Request-target safe to put verbatim on an HTTP request line. */
    fun isValidHttpPath(path: String): Boolean =
        path.length in 1..8192 && httpPathRe.matches(path) &&
            path.none { it.code < 0x20 || it.code == 0x7f }

    fun requireHttpPath(path: String): String {
        if (!isValidHttpPath(path)) throw OcException(OcMsg.CONNECT_FAIL)
        return path
    }

    fun isValidIp(s: String?): Boolean =
        s != null && (isIpv4(s) || isIpv6(s))

    /** Route "addr/prefix" (or bare addr) with a sane prefix. */
    fun isValidRoute(s: String): Boolean {
        val addr = s.substringBefore('/')
        val v6 = ':' in addr
        if (if (v6) !isIpv6(addr) else !isIpv4(addr)) return false
        if ('/' !in s) return true
        val p = s.substringAfter('/').toIntOrNull() ?: return false
        return p in 0..(if (v6) 128 else 32)
    }

    fun urlEncode(s: String): String =
        URLEncoder.encode(s, "UTF-8").replace("+", "%20")

    fun formEncode(fields: Map<String, String>): String =
        fields.entries.joinToString("&") {
            urlEncode(it.key) + "=" + urlEncode(it.value)
        }

    fun xmlEscape(s: String): String = buildString(s.length) {
        for (c in s) when (c) {
            '&' -> append("&amp;")
            '<' -> append("&lt;")
            '>' -> append("&gt;")
            '"' -> append("&quot;")
            '\'' -> append("&apos;")
            else -> append(c)
        }
    }

    /**
     * Hardened XML parse: DOCTYPE disallowed (XXE/billion-laughs
     * from a hostile gateway), no external entities, no XInclude.
     */
    fun parseXml(bytes: ByteArray): Document {
        val f = DocumentBuilderFactory.newInstance()
        f.isNamespaceAware = false
        f.isXIncludeAware = false
        f.isExpandEntityReferences = false
        for ((name, value) in listOf(
            "http://apache.org/xml/features/disallow-doctype-decl" to true,
            "http://xml.org/sax/features/external-general-entities" to false,
            "http://xml.org/sax/features/external-parameter-entities" to false,
            "http://apache.org/xml/features/nonvalidating/load-external-dtd" to false,
        )) {
            try {
                f.setFeature(name, value)
            } catch (_: Exception) {
            }
        }
        val builder = f.newDocumentBuilder()
        builder.setEntityResolver { _, _ ->
            org.xml.sax.InputSource(ByteArrayInputStream(ByteArray(0)))
        }
        return builder.parse(ByteArrayInputStream(bytes))
    }

    fun Element.childElements(tag: String? = null): List<Element> {
        val out = ArrayList<Element>()
        val kids = childNodes
        for (i in 0 until kids.length) {
            val n = kids.item(i)
            if (n is Element && (tag == null || n.tagName == tag)) out += n
        }
        return out
    }

    fun Element.firstChildElement(tag: String): Element? =
        childElements(tag).firstOrNull()

    fun Element.childText(tag: String): String? =
        firstChildElement(tag)?.textContent?.trim()?.ifEmpty { null }

    fun Element.attr(name: String): String? =
        getAttribute(name)?.ifEmpty { null }

    /** Depth-first search by tag name (document order). */
    fun Element.findAll(tag: String): List<Element> {
        val out = ArrayList<Element>()
        fun walk(e: Element, depth: Int = 0) {
            if (depth > 64) return
            if (e.tagName == tag) out += e
            for (c in e.childElements()) walk(c, depth + 1)
        }
        walk(this)
        return out
    }

    /**
     * Re-serialise a DOM subtree (for echoing AnyConnect
     * opaque verbatim). Attribute order may differ from the
     * wire; gateways parse XML, so that is fine.
     */
    fun serializeNode(node: Node): String {
        val sb = StringBuilder()
        fun write(n: Node, depth: Int = 0) {
            if (depth > 64) return
            when (n.nodeType) {
                Node.ELEMENT_NODE -> {
                    val e = n as Element
                    sb.append('<').append(e.tagName)
                    val attrs = e.attributes
                    for (i in 0 until attrs.length) {
                        val a = attrs.item(i)
                        sb.append(' ').append(a.nodeName).append("=\"")
                            .append(xmlEscape(a.nodeValue ?: ""))
                            .append('"')
                    }
                    val kids = e.childNodes
                    if (kids.length == 0) {
                        sb.append("/>")
                    } else {
                        sb.append('>')
                        for (i in 0 until kids.length) write(kids.item(i), depth + 1)
                        sb.append("</").append(e.tagName).append('>')
                    }
                }
                Node.TEXT_NODE, Node.CDATA_SECTION_NODE ->
                    sb.append(xmlEscape(n.nodeValue ?: ""))
                else -> Unit
            }
        }
        write(node)
        return sb.toString()
    }

    private val hexDigits = "0123456789abcdef".toCharArray()

    fun hexEncode(bytes: ByteArray): String {
        val sb = StringBuilder(bytes.size * 2)
        for (b in bytes) {
            val v = b.toInt() and 0xff
            sb.append(hexDigits[v ushr 4]).append(hexDigits[v and 0xf])
        }
        return sb.toString()
    }

    fun hexDecode(s: String): ByteArray? {
        val t = s.trim().removePrefix("0x")
        if (t.length % 2 != 0) return null
        val out = ByteArray(t.length / 2)
        for (i in out.indices) {
            val hi = Character.digit(t[2 * i], 16)
            val lo = Character.digit(t[2 * i + 1], 16)
            if (hi < 0 || lo < 0) return null
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }

    fun base64Encode(bytes: ByteArray): String =
        Base64.getEncoder().encodeToString(bytes)

    fun base64Decode(s: String): ByteArray? = try {
        Base64.getDecoder().decode(s.trim())
    } catch (_: IllegalArgumentException) {
        null
    }

    /** 4, 6, or 0 if the packet is too short / not IP. */
    fun ipVersion(packet: ByteArray): Int {
        if (packet.isEmpty()) return 0
        return when (packet[0].toInt() ushr 4 and 0xf) {
            4 -> if (packet.size >= 20) 4 else 0
            6 -> if (packet.size >= 40) 6 else 0
            else -> 0
        }
    }

    fun isIpv4(s: String): Boolean {
        val parts = s.trim().split('.')
        if (parts.size != 4) return false
        return parts.all {
            it.isNotEmpty() && it.length <= 3 &&
                it.all { c -> c.isDigit() } &&
                (it.toIntOrNull() ?: 256) in 0..255
        }
    }

    fun isIpv6(s: String): Boolean {
        val t = s.trim().substringBefore('%')
        if (':' !in t) return false
        if (!t.all { it.isDigit() || it in "abcdefABCDEF:.%" }) return false
        return try {
            InetAddress.getByName(t).address.size == 16
        } catch (_: Exception) {
            false
        }
    }

    /** "255.255.255.0" -> 24, null if not a contiguous mask. */
    fun netmaskToPrefix(mask: String): Int? {
        if (!isIpv4(mask)) return null
        var bits = 0L
        for (p in mask.trim().split('.')) bits = (bits shl 8) or p.toLong()
        val inv = bits.inv() and 0xffffffffL
        if (inv and (inv + 1) != 0L) return null
        return java.lang.Long.bitCount(bits)
    }

    fun prefixToNetmask(prefix: Int): String? {
        if (prefix !in 0..32) return null
        val bits = if (prefix == 0) 0L
        else (0xffffffffL shl (32 - prefix)) and 0xffffffffL
        return (24 downTo 0 step 8).joinToString(".") {
            ((bits ushr it) and 0xff).toString()
        }
    }

    /** Constant-time equality for MACs / Finished verify_data. */
    fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean =
        java.security.MessageDigest.isEqual(a, b)
}

/**
 * Bridges a gateway auth form to the existing, already-tested
 * [OpenConnectAuthForm.fill] + [OpenConnectAuthGuard] in
 * Engines.kt (reused, not copied). One instance per login
 * attempt; the guard caps submissions so bad credentials
 * cannot loop and lock the account.
 */
class OcFormFiller(
    private val creds: OcCredentials,
    private val authOnly: Boolean = false,
) {
    private val guard = OpenConnectAuthGuard()

    /**
     * Index of the configured auth group in [choices], or -1
     * when no group is configured. Throws when a group is
     * configured but the gateway does not offer it.
     */
    fun groupIndex(choices: List<String>): Int {
        val wanted = creds.authGroup.trim()
        if (wanted.isEmpty()) return -1
        // Exact (case-insensitive) match only: a fuzzy substring hit
        // can silently land the user in the wrong realm/group.
        val exact = choices.indexOfFirst { it.equals(wanted, true) }
        if (exact >= 0) return exact
        throw OcAuthException(OcMsg.GROUP_NOT_OFFERED)
    }

    /**
     * Fill one form round. [error] is the gateway's error
     * banner for this round (null on the first). Throws
     * OcAuthException when the guard rejects another submission.
     */
    fun fill(
        opts: List<OpenConnectAuthForm.Opt>,
        error: String?,
    ): List<String?> {
        // OTP/secondary fields: never fill with the main password,
        // and never submit an OTP at all on the test path.
        var passwordSeen = 0
        for (opt in opts) {
            if (opt.flags and OpenConnectAuthForm.FLAG_IGNORE != 0L) continue
            val text = ((opt.name ?: "") + " " + (opt.label ?: ""))
                .lowercase()
            val isSecondPassword =
                opt.type == OpenConnectAuthForm.TYPE_PASSWORD &&
                    ++passwordSeen > 1
            val isOtp = opt.type == OpenConnectAuthForm.TYPE_TOKEN ||
                isSecondPassword || OcOtpField.isOtpText(text)
            if (isOtp) {
                if (authOnly || creds.otp.isBlank()) {
                    throw OcAuthException(OcMsg.OTP_REQUIRED)
                }
            }
        }
        for (opt in opts) {
            // Only a group/domain/realm select is checked against the
            // configured group; an unrelated select must not throw.
            val text = ((opt.name ?: "") + " " + (opt.label ?: ""))
                .lowercase()
            if (opt.type == OpenConnectAuthForm.TYPE_SELECT &&
                opt.choices.isNotEmpty() &&
                Regex("group|domain|realm").containsMatchIn(text)
            ) groupIndex(opt.choices)
        }
        val signature = opts.joinToString("|") {
            "${it.type}:${it.name ?: ""}:${it.choices.joinToString(",")}"
        }
        if (!guard.allow(error, signature)) {
            val serverText = error?.trim()?.take(200)
            throw OcAuthException(
                if (!serverText.isNullOrEmpty())
                    "${OcMsg.AUTH_FAIL} ($serverText)"
                else OcMsg.AUTH_LOOP
            )
        }
        return OpenConnectAuthForm.fill(
            opts, creds.username, creds.password,
            creds.otp, creds.authGroup,
        )
    }
}
