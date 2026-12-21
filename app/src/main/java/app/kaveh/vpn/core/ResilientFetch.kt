package app.kaveh.vpn.core

import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.Socket
import java.net.URL
import java.net.URLEncoder
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Resilient HTTPS fetch for provider server lists / subscriptions /
 * VPN Gate, usable WITHOUT another VPN on a filtered network
 * (Saeid 2026-12-20: «با فیلترشکن آورد، بدون فیلترشکنم باید بشه»).
 *
 * Strategy, in order:
 * 1. Normal HTTPS (system DNS).
 * 2. If DNS/connect/TLS fails (typical Iran filtering: poisoned DNS,
 *    blocked SNI/IP), resolve the host via DNS-over-HTTPS to IP
 *    literals (1.1.1.1 / 8.8.8.8 — no system DNS needed), then open
 *    TLS directly to a resolved IP with correct SNI + Host header
 *    and full certificate hostname verification. This defeats DNS
 *    poisoning; if SNI itself is filtered the error says so honestly.
 * Errors are classified so UI can distinguish "blocked" from
 * "wrong credentials / server error".
 */
object ResilientFetch {

    enum class FailKind { DNS, CONNECT, TLS, HTTP, TIMEOUT, UNKNOWN }

    data class Result(val bytes: ByteArray?, val httpCode: Int = 0,
                      val fail: FailKind? = null,
                      val detail: String = "") {
        val ok: Boolean get() = bytes != null && httpCode in 200..299
        fun text(): String? = bytes?.toString(Charsets.UTF_8)
        fun messageFa(): String = when {
            ok -> ""
            fail == FailKind.DNS ->
                "اسم سرور پیدا نشد؛ DNS شبکه‌ت احتمالاً فیلتر/مسمومه. " +
                    "با VPN دیگه یا DNS دیگه دوباره تلاش کن."
            fail == FailKind.TLS ->
                "اتصال امن به سرور لیست قطع شد؛ احتمالاً SNI/IP " +
                    "فیلتر شده. دوباره تلاش کن یا با VPN بیار."
            fail == FailKind.CONNECT || fail == FailKind.TIMEOUT ->
                "به سرور لیست نرسیدیم (تایم‌اوت/قطع اتصال)؛ " +
                    "احتمالاً فیلتره. اینترنت رو چک کن و دوباره بزن."
            fail == FailKind.HTTP ->
                "سرور لیست جواب $httpCode داد؛ لینک/اشتراک رو چک کن."
            else -> "آوردن لیست نشد: $detail"
        }
    }

    private val DOH_ENDPOINTS = listOf(
        "https://1.1.1.1/dns-query",
        "https://8.8.8.8/resolve",
        "https://cloudflare-dns.com/dns-query",
    )

    /** Hard cap on any response body (Nord's ovpn.zip is the
     *  biggest legitimate one, tens of MB). Unbounded readBytes
     *  let a hostile/broken server OOM the app. */
    const val MAX_BYTES = 128 * 1024 * 1024

    class TooLargeException : Exception("response too large")

    /** Read at most [max] bytes; throw TooLargeException past it. */
    fun readCapped(input: java.io.InputStream, max: Int): ByteArray {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(64 * 1024)
        var total = 0
        while (true) {
            val n = input.read(buf)
            if (n < 0) break
            total += n
            if (total > max) throw TooLargeException()
            out.write(buf, 0, n)
        }
        return out.toByteArray()
    }

    /** Same scheme+host+effective port. Pure, tested. */
    fun sameOrigin(a: String, b: String): Boolean = try {
        val ua = URL(a); val ub = URL(b)
        fun port(u: URL) = if (u.port > 0) u.port else u.defaultPort
        ua.protocol.equals(ub.protocol, true) &&
            ua.host.equals(ub.host, true) && port(ua) == port(ub)
    } catch (e: Exception) { false }

    private val SENSITIVE_HEADERS = setOf(
        "authorization", "cookie", "x-api-key", "api-key",
        "x-auth-token", "proxy-authorization")

    /** Drop credential-bearing headers. Pure, tested. */
    fun stripSensitiveHeaders(headers: Map<String, String>):
            Map<String, String> = headers.filterKeys {
        it.lowercase() !in SENSITIVE_HEADERS
    }

    /** Parse DoH JSON answer A records. Pure, tested. */
    fun parseDohAnswers(json: String): List<String> =
        Regex(""""data"\s*:\s*"(\d{1,3}(?:\.\d{1,3}){3})"""")
            .findAll(json).map { it.groupValues[1] }
            .filter { ip -> ip.split('.').all {
                (it.toIntOrNull() ?: 999) in 0..255 } }
            .distinct().toList()

    fun resolveViaDoh(host: String): List<String> {
        for (endpoint in DOH_ENDPOINTS) {
            try {
                val url = endpoint + "?name=" +
                    URLEncoder.encode(host, "UTF-8") + "&type=A"
                val conn = URL(url).openConnection() as HttpURLConnection
                conn.connectTimeout = 8000; conn.readTimeout = 8000
                conn.setRequestProperty("Accept", "application/dns-json")
                if (conn.responseCode in 200..299) {
                    val ips = parseDohAnswers(
                        readCapped(conn.inputStream, 1_000_000)
                            .toString(Charsets.UTF_8))
                    if (ips.isNotEmpty()) return ips
                }
            } catch (e: Exception) { /* try next resolver */ }
        }
        return emptyList()
    }

    /** Fetch [url] with direct-then-DoH-IP fallback. Blocking, IO. */
    fun fetch(url: String, timeoutMs: Int = 20000,
              maxRedirects: Int = 5): Result =
        request("GET", url, emptyMap(), null, timeoutMs, maxRedirects)

    /**
     * Authenticated request (provider account APIs) with the same
     * direct-then-DoH-IP fallback. Headers/body may carry
     * credentials: never logged here. Non-2xx bodies are returned
     * (bytes set, ok=false) so callers can read error JSON.
     * Blocking, IO.
     */
    fun request(method: String, url: String,
                headers: Map<String, String> = emptyMap(),
                body: ByteArray? = null,
                timeoutMs: Int = 20000,
                maxRedirects: Int = 5): Result {
        var current = url
        var m = method
        var b = body
        var hdrs = headers
        repeat(maxRedirects + 1) {
            val r = fetchOnce(m, current, hdrs, b, timeoutMs)
            if (r.httpCode in listOf(301, 302, 303, 307, 308)) {
                val loc = r.detail
                if (loc.isBlank()) return r
                val next = try {
                    URL(URL(current), loc).toString()
                } catch (e: Exception) { return r }
                // Credentials/body must never leak cross-host (or
                // on https->http downgrade): strip sensitive
                // headers and drop the body there. Same-host
                // redirects keep both (provider APIs need it).
                if (!sameOrigin(current, next)) {
                    hdrs = stripSensitiveHeaders(hdrs)
                    b = null
                    if (m !in listOf("GET", "HEAD")) m = "GET"
                }
                current = next
                if (r.httpCode == 303 ||
                    (r.httpCode in listOf(301, 302) && m == "POST")) {
                    m = "GET"; b = null
                }
            } else return r
        }
        return Result(null, fail = FailKind.HTTP,
            detail = "too many redirects")
    }

    private fun fetchOnce(method: String, url: String,
                          headers: Map<String, String>,
                          body: ByteArray?, timeoutMs: Int): Result {
        val u = try { URL(url) } catch (e: Exception) {
            return Result(null, fail = FailKind.UNKNOWN,
                detail = "bad url")
        }
        // 1) Normal path.
        try {
            val conn = u.openConnection() as HttpURLConnection
            conn.connectTimeout = timeoutMs
            conn.readTimeout = timeoutMs
            conn.instanceFollowRedirects = false
            conn.setRequestProperty("User-Agent", "Kaveh/0.2")
            conn.setRequestProperty("Accept-Encoding", "gzip")
            headers.forEach { (k, v) -> conn.setRequestProperty(k, v) }
            conn.requestMethod = method
            if (body != null) {
                conn.doOutput = true
                conn.setRequestProperty("Content-Length",
                    body.size.toString())
                conn.outputStream.use { it.write(body) }
            }
            val code = conn.responseCode
            if (code in listOf(301, 302, 303, 307, 308)) {
                return Result(ByteArray(0), code,
                    detail = conn.getHeaderField("Location") ?: "")
            }
            val raw = try {
                (if (code in 200..299) conn.inputStream
                    else conn.errorStream)
                    ?.let { readCapped(it, MAX_BYTES) }
                    ?: ByteArray(0)
            } catch (e: TooLargeException) {
                return Result(null, code, FailKind.HTTP,
                    detail = "response too large")
            }
            val decoded = try {
                maybeGunzip(raw, conn.contentEncoding ?: "")
            } catch (e: TooLargeException) {
                return Result(null, code, FailKind.HTTP,
                    detail = "response too large")
            }
            if (code !in 200..299)
                return Result(decoded, code, FailKind.HTTP)
            return Result(decoded, code)
        } catch (e: java.net.UnknownHostException) {
            // fall through to DoH
        } catch (e: javax.net.ssl.SSLException) {
            // SNI filtering often resets TLS; DoH-IP may still work
            // if only DNS was poisoned. Try it, else report TLS.
            val viaIp = fetchViaDohIp(method, u, headers, body, timeoutMs)
            return viaIp ?: Result(null, fail = FailKind.TLS,
                detail = e.javaClass.simpleName)
        } catch (e: java.net.SocketTimeoutException) {
            val viaIp = fetchViaDohIp(method, u, headers, body, timeoutMs)
            return viaIp ?: Result(null, fail = FailKind.TIMEOUT,
                detail = e.javaClass.simpleName)
        } catch (e: Exception) {
            val viaIp = fetchViaDohIp(method, u, headers, body, timeoutMs)
            return viaIp ?: Result(null, fail = FailKind.CONNECT,
                detail = e.javaClass.simpleName)
        }
        // 2) DNS failed: DoH + direct IP TLS.
        return fetchViaDohIp(method, u, headers, body, timeoutMs)
            ?: Result(null, fail = FailKind.DNS)
    }

    private fun fetchViaDohIp(method: String, u: URL,
                              headers: Map<String, String>,
                              body: ByteArray?,
                              timeoutMs: Int): Result? {
        if (u.protocol != "https") return null
        val host = u.host
        val port = if (u.port > 0) u.port else 443
        val path = (u.path.ifBlank { "/" }) +
            if (u.query.isNullOrBlank()) "" else "?${u.query}"
        for (ip in resolveViaDoh(host).take(4)) {
            try {
                val factory = SSLSocketFactory.getDefault()
                val sock = factory.createSocket() as SSLSocket
                sock.soTimeout = timeoutMs
                // Connect to the DoH-resolved IP, but SNI + cert
                // verification use the real hostname.
                val params = sock.sslParameters
                params.serverNames =
                    listOf<javax.net.ssl.SNIServerName>(SNIHostName(host))
                params.endpointIdentificationAlgorithm = "HTTPS"
                sock.sslParameters = params
                try {
                sock.connect(java.net.InetSocketAddress(
                    InetAddress.getByName(ip), port), timeoutMs)
                sock.startHandshake()
                val verifier = javax.net.ssl.HttpsURLConnection
                    .getDefaultHostnameVerifier()
                if (!verifier.verify(host, sock.session)) {
                    throw java.io.IOException("hostname verify failed")
                }
                val sb = StringBuilder()
                sb.append("$method $path HTTP/1.1\r\nHost: $host\r\n")
                sb.append("User-Agent: Kaveh/0.2\r\n")
                sb.append("Accept-Encoding: gzip\r\n")
                headers.forEach { (k, v) ->
                    sb.append("$k: $v\r\n") }
                if (body != null)
                    sb.append("Content-Length: ${body.size}\r\n")
                sb.append("Connection: close\r\n\r\n")
                sock.outputStream.write(
                    sb.toString().toByteArray(Charsets.UTF_8))
                if (body != null) sock.outputStream.write(body)
                sock.outputStream.flush()
                val all = readCapped(sock.inputStream, MAX_BYTES)
                return parseHttpResponse(all)
                } finally {
                    try { sock.close() } catch (e: Exception) { }
                }
            } catch (e: Exception) { /* try next IP */ }
        }
        return null
    }

    /** Minimal HTTP/1.1 response parser (chunked + gzip). Pure. */
    fun parseHttpResponse(all: ByteArray): Result {
        val sep = indexOfHeaderEnd(all)
        if (sep < 0) return Result(null, fail = FailKind.UNKNOWN,
            detail = "bad http response")
        val head = String(all, 0, sep, Charsets.UTF_8)
        val lines = head.split("\r\n")
        val code = lines.firstOrNull()
            ?.split(' ')?.getOrNull(1)?.toIntOrNull() ?: 0
        val headers = lines.drop(1).mapNotNull {
            val kv = it.split(':', limit = 2)
            if (kv.size == 2) kv[0].trim().lowercase() to
                kv[1].trim() else null
        }.toMap()
        if (code in listOf(301, 302, 303, 307, 308)) {
            return Result(ByteArray(0), code,
                detail = headers["location"] ?: "")
        }
        var body = all.copyOfRange(sep + 4, all.size)
        if ((headers["transfer-encoding"] ?: "")
                .contains("chunked", true)) {
            body = dechunk(body)
        }
        return try {
            Result(maybeGunzip(body,
                headers["content-encoding"] ?: ""), code,
                if (code in 200..299) null else FailKind.HTTP)
        } catch (e: TooLargeException) {
            Result(null, code, FailKind.HTTP,
                detail = "response too large")
        }
    }

    private fun indexOfHeaderEnd(b: ByteArray): Int {
        for (i in 0 until b.size - 3) {
            if (b[i] == '\r'.code.toByte() &&
                b[i + 1] == '\n'.code.toByte() &&
                b[i + 2] == '\r'.code.toByte() &&
                b[i + 3] == '\n'.code.toByte()) return i
        }
        return -1
    }

    fun dechunk(body: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        var pos = 0
        while (pos < body.size) {
            var eol = -1
            for (i in pos until body.size - 1) {
                if (body[i] == '\r'.code.toByte() &&
                    body[i + 1] == '\n'.code.toByte()) { eol = i; break }
            }
            if (eol < 0) break
            val size = String(body, pos, eol - pos, Charsets.UTF_8)
                .trim().substringBefore(';').toIntOrNull(16) ?: break
            if (size == 0) break
            val start = eol + 2
            val end = minOf(start + size, body.size)
            out.write(body, start, end - start)
            pos = end + 2
        }
        return out.toByteArray()
    }

    private fun maybeGunzip(bytes: ByteArray, encoding: String):
            ByteArray {
        val isGzip = encoding.contains("gzip", true) ||
            (bytes.size > 2 && bytes[0] == 0x1f.toByte() &&
                bytes[1] == 0x8b.toByte())
        if (!isGzip) return bytes
        return try {
            readCapped(
                java.util.zip.GZIPInputStream(bytes.inputStream()),
                MAX_BYTES)
        } catch (e: TooLargeException) { throw e }
        catch (e: Exception) { bytes }
    }
}
