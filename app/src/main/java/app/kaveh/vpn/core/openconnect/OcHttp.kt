package app.kaveh.vpn.core.openconnect

import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.security.cert.CertificateException
import java.util.zip.GZIPInputStream
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

class OcHttpResponse(
    val status: Int,
    /** Lowercase header names; repeated headers keep order. */
    val headers: Map<String, List<String>>,
    val body: ByteArray,
    val reason: String,
) {
    fun header(name: String): String? =
        headers[name.lowercase()]?.firstOrNull()

    fun headersAll(name: String): List<String> =
        headers[name.lowercase()] ?: emptyList()
}

/**
 * Minimal HTTP/1.1 client over one TLS connection, built for
 * VPN gateway auth + tunnel upgrade (CONNECT). Keep-alive
 * reuse, cookie jar, chunked/Content-Length/close bodies.
 * No gzip advertised (identity); a gzipped reply is still
 * decoded defensively. Redirects are NOT followed here —
 * engines decide (host changes need cert re-validation).
 *
 * [socketFactory] is a test seam: when set, it must return an
 * already-connected socket (plain socket to a fake gateway in
 * unit tests). Production path (null) creates an SSLSocket,
 * calls [protect] BEFORE connect (fail-closed), sets SNI and
 * HTTPS hostname verification, platform trust only.
 */
class OcHttpConnection(
    hostIn: String,
    val port: Int,
    private val protect: (Socket) -> Boolean,
    private val userAgent: String,
    private val log: (String) -> Unit = {},
    private val socketFactory: ((String, Int) -> Socket)? = null,
) {
    /** Bracketed IPv6 literal ([::1]) accepted by host
     *  validation; sockets/SNI need it bare. */
    val host: String = hostIn.trim()
        .removePrefix("[").removeSuffix("]")
    var connectTimeoutMs: Int = 10_000
    var readTimeoutMs: Int = 30_000
        set(value) {
            field = value
            try {
                socket?.soTimeout = value
            } catch (_: Exception) {
            }
        }

    var socket: Socket? = null
        private set
    var input: BufferedInputStream? = null
        private set
    var output: OutputStream? = null
        private set

    private val cookies = LinkedHashMap<String, String>()
    private var tunnelMode = false
    /** Absolute deadline for the in-flight request (head+body). */
    @Volatile private var requestDeadlineMs: Long = 0

    private fun armDeadline() {
        val remain = requestDeadlineMs - System.currentTimeMillis()
        if (remain <= 0) throw OcException(OcMsg.TIMEOUT)
        try { socket?.soTimeout = remain.coerceAtMost(Int.MAX_VALUE.toLong()).toInt() }
        catch (_: Exception) {}
    }

    val isClosed: Boolean get() = socket?.isClosed ?: true

    fun cookies(): Map<String, String> = LinkedHashMap(cookies)

    fun setCookie(name: String, value: String) {
        cookies[name] = value
    }

    fun cookie(name: String): String? = cookies[name]

    private fun ensureConnected() {
        val s = socket
        if (s != null && !s.isClosed && s.isConnected) return
        closeQuietly()
        val fresh: Socket = if (socketFactory != null) {
            val injected = socketFactory.invoke(host, port)
            if (!protect(injected)) {
                try { injected.close() } catch (_: Exception) {}
                throw OcException(OcMsg.PROTECT_FAIL)
            }
            injected
        } else {
            val ssl = SSLSocketFactory.getDefault()
                .createSocket() as SSLSocket
            if (!protect(ssl)) {
                try { ssl.close() } catch (_: Exception) {}
                throw OcException(OcMsg.PROTECT_FAIL)
            }
            try {
                // One deadline for DNS + TCP + TLS handshake:
                // InetSocketAddress(host, ...) resolved DNS
                // with no timeout, and startHandshake ran
                // with soTimeout=0 (infinite) because the
                // read timeout was only set after connect.
                val deadline = System.currentTimeMillis() +
                    connectTimeoutMs
                fun remainingMs(): Int {
                    val left = deadline -
                        System.currentTimeMillis()
                    if (left <= 0)
                        throw OcException(OcMsg.TIMEOUT)
                    return left.coerceAtMost(
                        Int.MAX_VALUE.toLong()).toInt()
                }
                val addr = OcDns.resolveWithDeadline(
                    host, remainingMs().toLong())
                val params: SSLParameters = ssl.sslParameters
                if (!OcUtil.isIpv4(host) && !OcUtil.isIpv6(host)) {
                    params.serverNames = listOf(SNIHostName(host))
                }
                params.endpointIdentificationAlgorithm = "HTTPS"
                ssl.sslParameters = params
                ssl.connect(InetSocketAddress(addr, port),
                    remainingMs())
                ssl.soTimeout = remainingMs()
                ssl.startHandshake()
            } catch (e: SSLHandshakeException) {
                try { ssl.close() } catch (_: Exception) {}
                throw OcCertException(OcMsg.CERT_FAIL, e)
            } catch (e: CertificateException) {
                try { ssl.close() } catch (_: Exception) {}
                throw OcCertException(OcMsg.CERT_FAIL, e)
            } catch (e: SocketTimeoutException) {
                try { ssl.close() } catch (_: Exception) {}
                throw OcException(OcMsg.TIMEOUT, e)
            } catch (e: OcException) {
                try { ssl.close() } catch (_: Exception) {}
                throw e
            } catch (e: IOException) {
                try { ssl.close() } catch (_: Exception) {}
                throw OcException(OcMsg.CONNECT_FAIL, e)
            }
            ssl
        }
        fresh.soTimeout = readTimeoutMs
        fresh.tcpNoDelay = true
        socket = fresh
        input = BufferedInputStream(fresh.getInputStream(), 16384)
        output = fresh.getOutputStream()
    }

    /**
     * One request/response round. Reuses the keep-alive
     * connection. If the peer silently closed an idle socket,
     * a GET is retried once on a fresh connection; a POST is
     * never auto-retried (auth POSTs must not double-submit).
     */
    fun request(
        method: String,
        path: String,
        headers: Map<String, String> = emptyMap(),
        body: ByteArray? = null,
    ): OcHttpResponse {
        check(!tunnelMode) { "connection already upgraded to tunnel" }
        val reused = socket != null && !isClosed
        try {
            return doRequest(method, path, headers, body, headOnly = false)
        } catch (e: StaleConnectionException) {
            closeQuietly()
            if (reused && method.equals("GET", true)) {
                return doRequest(method, path, headers, body, false)
            }
            throw OcException(OcMsg.CONNECT_FAIL, e)
        }
    }

    /**
     * Sends the request and reads only the response head when
     * the status is in [tunnelStatuses]; streams are then
     * positioned exactly at tunnel data. Other statuses get
     * their body read normally.
     */
    fun openTunnelRequest(
        method: String,
        path: String,
        headers: Map<String, String> = emptyMap(),
        body: ByteArray? = null,
        tunnelStatuses: Set<Int> = setOf(200),
    ): OcHttpResponse {
        check(!tunnelMode) { "connection already upgraded to tunnel" }
        val resp = doRequest(method, path, headers, body, headOnly = true)
        if (resp.status in tunnelStatuses) {
            tunnelMode = true
            return resp
        }
        val fullBody = readBody(resp.headers, resp.status)
        return OcHttpResponse(resp.status, resp.headers, fullBody, resp.reason)
    }

    private class StaleConnectionException(cause: Throwable? = null) :
        IOException("stale connection", cause)

    private fun doRequest(
        method: String,
        path: String,
        headers: Map<String, String>,
        body: ByteArray?,
        headOnly: Boolean,
    ): OcHttpResponse {
        OcUtil.requireHttpPath(path)
        if (method.isEmpty() || method.any { it.isWhitespace() || it.code < 0x20 }) {
            throw OcException(OcMsg.CONNECT_FAIL)
        }
        requestDeadlineMs = System.currentTimeMillis() + readTimeoutMs
        ensureConnected()
        val out = output!!
        val head = buildHead(method, path, headers, body)
        try {
            out.write(head)
            if (body != null && body.isNotEmpty()) out.write(body)
            out.flush()
        } catch (e: IOException) {
            throw StaleConnectionException(e)
        }
        val resp = readHead()
        harvestCookies(resp.headers)
        if (headOnly) return resp
        val respBody = readBody(resp.headers, resp.status)
        val conn = resp.header("connection")?.lowercase()
        if (conn != null && "close" in conn) closeQuietly()
        return OcHttpResponse(resp.status, resp.headers, respBody, resp.reason)
    }

    private fun buildHead(
        method: String,
        path: String,
        headers: Map<String, String>,
        body: ByteArray?,
    ): ByteArray {
        OcUtil.requireHttpPath(path)
        fun noCtl(v: String) = v.none { it.code < 0x20 || it.code == 0x7f }
        require(noCtl(host) && host.none { it.isWhitespace() }) { "bad host" }
        require(noCtl(userAgent)) { "bad user-agent" }
        val callerKeys = headers.keys.map { it.lowercase() }.toSet()
        val sb = StringBuilder()
        sb.append(method.uppercase()).append(' ').append(path)
            .append(" HTTP/1.1\r\n")
        if ("host" !in callerKeys) {
            sb.append("Host: ").append(hostHeader()).append("\r\n")
        }
        if ("user-agent" !in callerKeys) {
            sb.append("User-Agent: ").append(userAgent).append("\r\n")
        }
        if ("accept" !in callerKeys) sb.append("Accept: */*\r\n")
        if ("accept-encoding" !in callerKeys) {
            sb.append("Accept-Encoding: identity\r\n")
        }
        if ("connection" !in callerKeys) {
            sb.append("Connection: keep-alive\r\n")
        }
        if ("cookie" !in callerKeys && cookies.isNotEmpty()) {
            sb.append("Cookie: ")
                .append(cookies.entries
                    .filter { (k, v) ->
                        k.isNotEmpty() && k.none { it.isWhitespace() || it in "=;\r\n" } &&
                            v.none { it.code < 0x20 || it in ";\r\n" }
                    }
                    .joinToString("; ") {
                        "${it.key}=${it.value}"
                    })
                .append("\r\n")
        }
        for ((k, v) in headers) {
            require(k.matches(Regex("[!#$%&'*+.^_`|~0-9A-Za-z-]+")) &&
                noCtl(v)) {
                "bad header"
            }
            sb.append(k).append(": ").append(v).append("\r\n")
        }
        if (body != null && "content-length" !in callerKeys) {
            sb.append("Content-Length: ").append(body.size).append("\r\n")
        }
        sb.append("\r\n")
        return sb.toString().toByteArray(Charsets.UTF_8)
    }

    private fun hostHeader(): String {
        val h = if (':' in host && !host.startsWith("[")) "[$host]" else host
        return if (port == 443) h else "$h:$port"
    }

    /** Reads status line + headers. Skips 100-continue heads. */
    private fun readHead(): OcHttpResponse {
        val inp = input!!
        while (true) {
            val statusLine = readLine(inp)
                ?: throw StaleConnectionException()
            if (statusLine.isEmpty()) continue
            val parts = statusLine.split(' ', limit = 3)
            if (parts.size < 2 || !parts[0].startsWith("HTTP/")) {
                throw OcException(OcMsg.CONNECT_FAIL)
            }
            val status = parts[1].toIntOrNull()
                ?: throw OcException(OcMsg.CONNECT_FAIL)
            val reason = parts.getOrElse(2) { "" }
            val headers = LinkedHashMap<String, MutableList<String>>()
            var lastKey: String? = null
            var headBytes = statusLine.length
            var headerCount = 0
            while (true) {
                val line = readLine(inp) ?: throw EOFException("headers")
                if (line.isEmpty()) break
                headBytes += line.length + 2
                if (headBytes > MAX_HEAD || ++headerCount > MAX_HEADERS) {
                    throw OcException(OcMsg.CONNECT_FAIL)
                }
                if ((line[0] == ' ' || line[0] == '\t') && lastKey != null) {
                    val list = headers[lastKey]!!
                    list[list.lastIndex] =
                        list[list.lastIndex] + " " + line.trim()
                    continue
                }
                val colon = line.indexOf(':')
                if (colon <= 0) continue
                val key = line.substring(0, colon).trim().lowercase()
                val value = line.substring(colon + 1).trim()
                headers.getOrPut(key) { ArrayList() } += value
                lastKey = key
            }
            if (status == 100) continue
            return OcHttpResponse(status, headers, ByteArray(0), reason)
        }
    }

    private fun readLine(inp: InputStream): String? {
        val sb = StringBuilder()
        var prevCr = false
        while (true) {
            armDeadline()
            val b = try {
                inp.read()
            } catch (e: SocketTimeoutException) {
                throw OcException(OcMsg.TIMEOUT, e)
            }
            if (b < 0) {
                return if (sb.isEmpty() && !prevCr) null else sb.toString()
            }
            if (prevCr) {
                if (b == '\n'.code) return sb.toString()
                sb.append('\r')
                prevCr = false
            }
            when (b) {
                '\r'.code -> prevCr = true
                '\n'.code -> return sb.toString()
                else -> {
                    sb.append(b.toChar())
                    if (sb.length > 16384) throw OcException(OcMsg.CONNECT_FAIL)
                }
            }
        }
    }

    private fun readBody(headers: Map<String, List<String>>,
                         status: Int = 200): ByteArray {
        // 1xx/204/304 never carry a body; reading the
        // declared Content-Length desynced the stream.
        if (status in 100..199 || status == 204 ||
            status == 304) return ByteArray(0)
        val inp = input!!
        val te = headers["transfer-encoding"]?.joinToString(",")?.lowercase()
        val raw: ByteArray = when {
            te != null && "chunked" in te -> readChunked(inp)
            headers["content-length"] != null -> {
                val cls = headers["content-length"]!!
                    .map { it.trim().toLongOrNull() }
                if (cls.any { it == null } || cls.distinct().size > 1) {
                    throw OcException(OcMsg.CONNECT_FAIL)
                }
                val len = cls.first() ?: 0L
                if (len < 0 || len > MAX_BODY) {
                    throw OcException(OcMsg.CONNECT_FAIL)
                }
                readExactly(inp, len.toInt())
            }
            else -> {
                val conn = headers["connection"]?.firstOrNull()?.lowercase()
                if (conn != null && "close" in conn) readToClose(inp)
                else ByteArray(0)
            }
        }
        val ce = headers["content-encoding"]?.firstOrNull()?.lowercase()
        return if (ce != null && "gzip" in ce && raw.isNotEmpty()) {
            // Cap decompressed size: a small gzip bomb must not OOM.
            try {
                val gz = GZIPInputStream(raw.inputStream())
                val out = ByteArrayOutputStream()
                val buf = ByteArray(8192)
                while (true) {
                    val n = gz.read(buf)
                    if (n < 0) break
                    if (out.size() + n > MAX_BODY) {
                        throw OcException(OcMsg.CONNECT_FAIL)
                    }
                    out.write(buf, 0, n)
                }
                out.toByteArray()
            } catch (e: OcException) {
                throw e
            } catch (_: IOException) {
                raw
            }
        } else raw
    }

    private fun readChunked(inp: InputStream): ByteArray {
        val out = ByteArrayOutputStream()
        while (true) {
            val sizeLine = readLine(inp) ?: throw EOFException("chunk")
            val size = sizeLine.substringBefore(';').trim()
                .toIntOrNull(16) ?: throw OcException(OcMsg.CONNECT_FAIL)
            if (size < 0 || size > MAX_BODY) {
                throw OcException(OcMsg.CONNECT_FAIL)
            }
            if (size == 0) {
                var trailers = 0
                while (true) {
                    val t = readLine(inp) ?: break
                    if (t.isEmpty()) break
                    if (++trailers > MAX_HEADERS) {
                        throw OcException(OcMsg.CONNECT_FAIL)
                    }
                }
                break
            }
            if (out.size() + size > MAX_BODY) {
                throw OcException(OcMsg.CONNECT_FAIL)
            }
            out.write(readExactly(inp, size))
            val cr = inp.read()
            val lf = inp.read()
            if (cr != '\r'.code || lf != '\n'.code) {
                throw OcException(OcMsg.CONNECT_FAIL)
            }
        }
        return out.toByteArray()
    }

    private fun readExactly(inp: InputStream, n: Int): ByteArray {
        val buf = ByteArray(n)
        var off = 0
        while (off < n) {
            armDeadline()
            val r = try {
                inp.read(buf, off, n - off)
            } catch (e: SocketTimeoutException) {
                throw OcException(OcMsg.TIMEOUT, e)
            }
            if (r < 0) throw EOFException("body $off/$n")
            off += r
        }
        return buf
    }

    private fun readToClose(inp: InputStream): ByteArray {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(8192)
        while (true) {
            armDeadline()
            val r = try {
                inp.read(buf)
            } catch (e: SocketTimeoutException) {
                throw OcException(OcMsg.TIMEOUT, e)
            }
            if (r < 0) break
            out.write(buf, 0, r)
            if (out.size() > MAX_BODY) throw OcException(OcMsg.CONNECT_FAIL)
        }
        closeQuietly()
        return out.toByteArray()
    }

    private fun harvestCookies(headers: Map<String, List<String>>) {
        for (sc in headers["set-cookie"] ?: emptyList()) {
            val first = sc.substringBefore(';').trim()
            val eq = first.indexOf('=')
            if (eq <= 0) continue
            val name = first.substring(0, eq).trim()
            val value = first.substring(eq + 1).trim()
            if (value.isEmpty() || value.equals("deleted", true)) {
                cookies.remove(name)
            } else {
                cookies[name] = value
            }
        }
    }

    private fun closeQuietly() {
        try { socket?.close() } catch (_: Exception) {}
        socket = null
        input = null
        output = null
        tunnelMode = false
    }

    fun close() = closeQuietly()

    companion object {
        private const val MAX_BODY = 8 * 1024 * 1024
        private const val MAX_HEAD = 64 * 1024
        private const val MAX_HEADERS = 200
    }
}
