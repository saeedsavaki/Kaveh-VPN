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
 * (Saeid 2026-12-20: «با فیلترشکن آورد، بدون فیلترشکنم باید بشه»,
 * 2026-12-21: provider import + VPN Gate must work with no other
 * VPN from Iran).
 *
 * [fetch] first answers known provider-list / VPN Gate URLs from
 * the bundled offline catalog/snapshot (ProviderCatalog/VpnGate)
 * so account import needs no network at all; VPN Gate still tries
 * its online endpoints first and only falls back to the dated
 * snapshot. Everything else, and [fetchOnline] explicitly, uses:
 * 1. Normal HTTPS (system DNS).
 * 2. If DNS/connect/TLS fails (typical Iran filtering: poisoned DNS,
 *    blocked SNI/IP), resolve the host via DNS-over-HTTPS to IP
 *    literals (1.1.1.1 / 8.8.8.8 — no system DNS needed), then open
 *    TLS directly to a resolved IP with correct SNI + Host header
 *    and full certificate hostname verification. This defeats DNS
 *    poisoning; if SNI itself is filtered the error says so honestly.
 * DoH resolvers race in parallel (a filtered resolver must not eat
 * its full timeout serially) and every attempt shares one overall
 * deadline, so a filtered network fails in bounded time instead
 * of stacking timeouts for minutes (the old VPN Gate behaviour).
 * Errors are classified so UI can distinguish "blocked" from
 * "wrong credentials / server error".
 */
object ResilientFetch {

    enum class FailKind { DNS, CONNECT, TLS, HTTP, TIMEOUT, UNKNOWN }

    data class Result(val bytes: ByteArray?, val httpCode: Int = 0,
                      val fail: FailKind? = null,
                      val detail: String = "",
                      val headers: Map<String, String> =
                          emptyMap()) {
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

    // JSON DoH endpoints verified live 2026-12-21. IP literals
    // first (no system DNS needed); name-based ones add diversity
    // when the literal IPs are filtered but SNI is not.
    // 9.9.9.9/Quad9 and OpenDNS were tested and rejected: they
    // require RFC8484 wire format, not JSON.
    private val DOH_ENDPOINTS = listOf(
        "https://1.1.1.1/dns-query",
        "https://8.8.8.8/resolve",
        "https://1.0.0.1/dns-query",
        "https://8.8.4.4/resolve",
        "https://cloudflare-dns.com/dns-query",
        "https://dns.google/resolve",
        "https://dns.adguard-dns.com/resolve",
    )

    /** Hard cap on any response body (Nord's ovpn.zip, the
     *  biggest legitimate one, is ~69 MB; geo files ~17 MB).
     *  Unbounded readBytes let a hostile/broken server OOM
     *  the app; 128 MB in RAM (plus copies) was too much. */
    const val MAX_BYTES = 80 * 1024 * 1024

    class TooLargeException : Exception("response too large")
    class DeadlineException : Exception("deadline")

    /**
     * Read at most [max] bytes; throw TooLargeException past
     * it. The deadline is checked INSIDE the read loop: a
     * slow-drip body (one byte just inside every readTimeout)
     * used to outlive the overall budget indefinitely.
     */
    fun readCapped(input: java.io.InputStream, max: Int,
                   deadlineMs: Long = 0): ByteArray {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(64 * 1024)
        var total = 0
        while (true) {
            if (deadlineMs > 0 &&
                System.currentTimeMillis() > deadlineMs)
                throw DeadlineException()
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

    /**
     * True only for a public IPv4 address. DoH answers are
     * attacker-influencable (a hostile/compromised resolver or a
     * poisoned answer): private, loopback, link-local, CGNAT,
     * documentation, multicast and reserved answers must never
     * make the app dial the LAN or itself. Pure, tested.
     */
    fun isPublicIpv4(ip: String): Boolean {
        val o = ip.split('.').map { it.toIntOrNull() ?: return false }
        if (o.size != 4 || o.any { it !in 0..255 }) return false
        val (a, b) = o[0] to o[1]
        return when {
            a == 0 || a == 10 || a == 127 -> false      // this-net/private/loopback
            a == 169 && b == 254 -> false               // link-local
            a == 172 && b in 16..31 -> false            // private
            a == 192 && b == 168 -> false               // private
            a == 192 && b == 0 -> false                 // 192.0.0/24 + TEST-NET-1
            a == 198 && (b == 51 || b in 18..19) -> false // TEST-NET-2/benchmark
            a == 203 && b == 0 -> false                 // TEST-NET-3
            a == 100 && b in 64..127 -> false           // CGNAT shared space
            a == 192 && b == 88 -> false                // 6to4 relay (deprecated)
            a == 198 && b == 97 -> false                // 198.97.38/24 special
            a >= 224 -> false                           // multicast/reserved
            else -> true
        }
    }

    /** Public IPv6 literal only: global unicast 2000::/3
     *  minus documentation/benchmark/discard; IPv4-mapped
     *  and 6to4 embed a public IPv4 or are rejected. */
    fun isPublicIpv6(ip: String): Boolean {
        val addr = try {
            InetAddress.getByName(ip.trim('[', ']'))
        } catch (e: Exception) { return false }
        return isPublicAddress(addr)
    }

    fun isPublicAddress(addr: InetAddress): Boolean {
        val b = addr.address
        if (b.size == 4)
            return isPublicIpv4(b.joinToString(".") {
                (it.toInt() and 0xFF).toString() })
        if (b.size != 16) return false
        fun u(i: Int) = b[i].toInt() and 0xFF
        // IPv4-mapped ::ffff:a.b.c.d
        if ((0..9).all { u(it) == 0 } && u(10) == 0xFF &&
                u(11) == 0xFF)
            return isPublicIpv4(
                "${u(12)}.${u(13)}.${u(14)}.${u(15)}")
        if (addr.isLoopbackAddress || addr.isLinkLocalAddress ||
            addr.isSiteLocalAddress || addr.isAnyLocalAddress ||
            addr.isMulticastAddress) return false
        if (u(0) and 0xFE == 0xFC) return false   // ULA fc00::/7
        if (u(0) == 0x01 && u(1) == 0) return false // 100::/64 discard
        if (u(0) and 0xE0 != 0x20) return false   // not 2000::/3
        if (u(0) == 0x20 && u(1) == 0x01 && u(2) == 0x0D &&
            u(3) == 0xB8) return false            // documentation
        if (u(0) == 0x20 && u(1) == 0x01 && u(2) == 0x00 &&
            u(3) == 0x02) return false            // benchmarking
        if (u(0) == 0x20 && u(1) == 0x02)         // 6to4 embeds v4
            return isPublicIpv4("${u(2)}.${u(3)}.${u(4)}.${u(5)}")
        return true
    }

    /** inet_aton-style numeric IPv4 forms (2130706433,
     *  0x7f000001, 0177.0.0.1, 127.1) as dotted quad, or
     *  null when [host] is not a numeric literal. These
     *  bypassed the literal-IP SSRF check as "hostnames". */
    fun parseNumericIpv4(host: String): String? {
        val parts = host.trim().trim('[', ']').split('.')
        if (parts.isEmpty() || parts.size > 4) return null
        val nums = parts.map { part ->
            if (part.isEmpty()) return null
            val v = when {
                part.startsWith("0x", true) ->
                    part.drop(2).toLongOrNull(16)
                part.length > 1 && part[0] == '0' &&
                    part.all { it.isDigit() } ->
                    part.toLongOrNull(8)
                part.all { it.isDigit() } -> part.toLongOrNull()
                else -> null
            } ?: return null
            if (v < 0 || v > 0xFFFF_FFFFL) return null
            v
        }
        // inet_aton: last part fills remaining bytes.
        val bytes = LongArray(4)
        for (i in 0 until nums.size - 1) {
            if (nums[i] > 255) return null
            bytes[i] = nums[i]
        }
        val last = nums.last()
        val remaining = 4 - (nums.size - 1)
        if (last >= (1L shl (8 * remaining))) return null
        for (i in 0 until remaining)
            bytes[nums.size - 1 + i] =
                (last shr (8 * (remaining - 1 - i))) and 0xFF
        return bytes.joinToString(".")
    }

    /** Percent-decode (userinfo): '+' is literal here,
     *  unlike form encoding where URLDecoder made it a
     *  space and broke passwords containing '+'. Pure. */
    fun percentDecode(s: String): String {
        val out = java.io.ByteArrayOutputStream()
        var i = 0
        while (i < s.length) {
            if (s[i] == '%' && i + 2 < s.length) {
                val v = s.substring(i + 1, i + 3)
                    .toIntOrNull(16)
                if (v != null) {
                    out.write(v); i += 3; continue
                }
            }
            out.write(s[i].toString()
                .toByteArray(Charsets.UTF_8))
            i++
        }
        return out.toString(Charsets.UTF_8.name())
    }

    /**
     * Parse DoH JSON Answer A records (public IPs only).
     * Only the Answer array is read (a "data" IP in
     * Question/Authority/additional is not an answer);
     * with [expectedName], records must be type 1 and
     * named for the host or its CNAME chain. Pure.
     */
    fun parseDohAnswers(json: String,
                        expectedName: String? = null):
            List<String> {
        val answerAt = Regex(""""Answer"\s*:\s*\[""")
            .find(json)?.range?.last ?: return emptyList()
        // Balanced objects inside the Answer array.
        val objects = mutableListOf<String>()
        var depth = 0; var start = -1
        var inStr = false; var esc = false
        var i = answerAt + 1
        while (i < json.length) {
            val ch = json[i]
            if (inStr) {
                if (esc) esc = false
                else if (ch == '\\') esc = true
                else if (ch == '"') inStr = false
            } else when (ch) {
                '"' -> inStr = true
                '{' -> { if (depth == 0) start = i; depth++ }
                '}' -> {
                    depth--
                    if (depth == 0 && start >= 0) {
                        objects += json.substring(start, i + 1)
                        start = -1
                    }
                }
                ']' -> if (depth == 0) break
            }
            i++
        }
        fun field(obj: String, k: String): String? =
            Regex(""""$k"\s*:\s*"([^"]*)"""")
                .find(obj)?.groupValues?.get(1)
        fun typeOf(obj: String): Int? =
            Regex(""""type"\s*:\s*(\d+)""")
                .find(obj)?.groupValues?.get(1)?.toIntOrNull()
        fun normName(n: String?) =
            n?.trim()?.trimEnd('.')?.lowercase()
        val allowedNames = mutableSetOf<String>()
        if (expectedName != null) {
            var cur = normName(expectedName)
            val cnames = objects.filter { typeOf(it) == 5 }
                .mapNotNull {
                    val n = normName(field(it, "name"))
                    val t = normName(field(it, "data"))
                    if (n != null && t != null) n to t
                    else null }.toMap()
            while (cur != null && allowedNames.add(cur))
                cur = cnames[cur]
        }
        return objects.mapNotNull { obj ->
            val type = typeOf(obj)
            if (expectedName != null) {
                if (type != 1) return@mapNotNull null
                if (normName(field(obj, "name")) !in
                    allowedNames) return@mapNotNull null
            } else if (type != null && type != 1) {
                return@mapNotNull null
            }
            field(obj, "data")
        }.filter { isPublicIpv4(it) }.distinct()
    }

    /**
     * Strip CR/LF (and other controls) from a header value so a
     * credential or token containing them can never inject extra
     * headers/request lines on the raw-socket DoH-IP path (and
     * never throws on the HttpURLConnection path). Pure, tested.
     */
    fun sanitizeHeaderValue(v: String): String =
        v.filter { it == '\t' || (it >= ' ' && it != '\u007f') }
            .trim()

    fun sanitizeHeaders(headers: Map<String, String>):
            Map<String, String> = headers.entries.mapNotNull { (k, v) ->
        val name = k.filter { it in '!'..'~' && it != ':' }
        if (name.isBlank()) null else name to sanitizeHeaderValue(v)
    }.toMap()

    /**
     * Resolve via DoH, racing all resolvers in parallel and
     * returning the first non-empty answer. Serial tries meant a
     * filtered network burned 8s per dead resolver before the
     * real attempt even started.
     */
    fun resolveViaDoh(host: String, budgetMs: Long = 6000):
            List<String> {
        if (budgetMs <= 0) return emptyList()
        val pool = java.util.concurrent.Executors
            .newFixedThreadPool(DOH_ENDPOINTS.size) { r ->
                Thread(r, "kaveh-doh").apply { isDaemon = true }
            }
        try {
            val futures = DOH_ENDPOINTS.map { endpoint ->
                pool.submit<List<String>> {
                    try {
                        val url = endpoint + "?name=" +
                            URLEncoder.encode(host, "UTF-8") +
                            "&type=A"
                        val conn = URL(url).openConnection()
                            as HttpURLConnection
                        val t = minOf(5000L, budgetMs).toInt()
                            .coerceAtLeast(1000)
                        conn.connectTimeout = t
                        conn.readTimeout = t
                        conn.setRequestProperty(
                            "Accept", "application/dns-json")
                        if (conn.responseCode in 200..299) {
                            parseDohAnswers(
                                readCapped(conn.inputStream,
                                    1_000_000,
                                    System.currentTimeMillis() + t)
                                    .toString(Charsets.UTF_8),
                                expectedName = host)
                        } else emptyList()
                    } catch (e: Exception) { emptyList() }
                }
            }
            val deadline = System.currentTimeMillis() + budgetMs
            // Poll: first non-empty answer wins.
            while (System.currentTimeMillis() < deadline) {
                for (f in futures) {
                    if (f.isDone) {
                        val ips = try { f.get() }
                            catch (e: Exception) { emptyList() }
                        if (ips.isNotEmpty()) return ips
                    }
                }
                if (futures.all { it.isDone }) break
                Thread.sleep(50)
            }
            return emptyList()
        } finally {
            pool.shutdownNow()
        }
    }

    /**
     * Fetch [url]. Known provider-list URLs are answered from the
     * bundled offline catalog and VPN Gate URLs from its online
     * endpoints with dated-snapshot fallback, so account import
     * works with no other VPN on a filtered network. All other
     * URLs go online via [fetchOnline]. Blocking, IO.
     */
    fun fetch(url: String, timeoutMs: Int = 20000,
              maxRedirects: Int = 5,
              maxBytes: Int = MAX_BYTES): Result {
        ProviderImport.bundledResponseFor(url)?.let { bytes ->
            return Result(bytes, 200,
                detail = "bundled-catalog-" +
                    ProviderCatalog.BUNDLED_DATE)
        }
        if (VpnGate.isListUrl(url)) {
            val (csv, source) = VpnGate.fetchCsv()
            return Result(csv.toByteArray(Charsets.UTF_8), 200,
                detail = source)
        }
        return fetchOnline(url, timeoutMs, maxRedirects,
            maxBytes = maxBytes)
    }

    /**
     * Online fetch with direct-then-DoH-IP fallback, bypassing
     * the bundled catalog (optional catalog refresh). One overall
     * deadline ([budgetMs], default ~2.5x [timeoutMs]) bounds the
     * direct attempt + DoH race + IP attempts together.
     * [allowCleartextIpFallback] permits the DoH-IP fallback for
     * plain http too — only for hosts the app already allows
     * cleartext for (VPN Gate), never as a general bypass.
     * Blocking, IO.
     */
    fun fetchOnline(url: String, timeoutMs: Int = 20000,
                    maxRedirects: Int = 5,
                    allowCleartextIpFallback: Boolean = false,
                    budgetMs: Long = timeoutMs * 5L / 2,
                    maxBytes: Int = MAX_BYTES): Result =
        request("GET", url, emptyMap(), null, timeoutMs,
            maxRedirects, allowCleartextIpFallback, budgetMs,
            maxBytes)

    /**
     * Authenticated request (provider account APIs) with the same
     * direct-then-DoH-IP fallback. Headers/body may carry
     * credentials: never logged here, and never sent to bundled
     * catalog endpoints (this always goes online). Non-2xx bodies
     * are returned (bytes set, ok=false) so callers can read
     * error JSON. Blocking, IO.
     */
    fun request(method: String, url: String,
                headers: Map<String, String> = emptyMap(),
                body: ByteArray? = null,
                timeoutMs: Int = 20000,
                maxRedirects: Int = 5,
                allowCleartextIpFallback: Boolean = false,
                budgetMs: Long = timeoutMs * 5L / 2,
                maxBytes: Int = MAX_BYTES): Result {
        val deadline = System.currentTimeMillis() + budgetMs
        var current = url
        var m = method
        var b = body
        var hdrs = headers
        var hop = 0
        repeat(maxRedirects + 1) {
            // The overall deadline bounds the whole redirect
            // chain, not just each hop.
            if (remainingMs(deadline) <= 0) return Result(null,
                fail = FailKind.TIMEOUT, detail = "deadline")
            // A literal private IP is allowed only as the
            // user's initial URL, never as a redirect hop.
            val r = fetchOnce(m, current, hdrs, b, timeoutMs,
                allowCleartextIpFallback, deadline,
                allowLiteralPrivate = hop == 0,
                maxBytes = maxBytes)
            hop++
            if (r.httpCode in listOf(301, 302, 303, 307, 308)) {
                val loc = r.detail
                if (loc.isBlank()) return r
                val next = try {
                    URL(URL(current), loc).toString()
                } catch (e: Exception) { return r }
                // https -> http downgrade is refused, not
                // followed with credentials stripped: the
                // body itself would be MITM-readable.
                if (URL(current).protocol == "https" &&
                    URL(next).protocol == "http")
                    return Result(null, r.httpCode,
                        FailKind.HTTP,
                        detail = "https downgrade blocked")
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

    private fun remainingMs(deadline: Long): Long =
        deadline - System.currentTimeMillis()

    private fun fetchOnce(method: String, url: String,
                          headers: Map<String, String>,
                          body: ByteArray?, timeoutMs: Int,
                          allowCleartextIpFallback: Boolean,
                          deadline: Long,
                          allowLiteralPrivate: Boolean = false,
                          maxBytes: Int = MAX_BYTES):
            Result {
        val u = try { URL(url) } catch (e: Exception) {
            return Result(null, fail = FailKind.UNKNOWN,
                detail = "bad url")
        }
        // SSRF guard: a subscription/provider URL (or a
        // redirect from one) resolving to a non-public
        // address must not be fetched from inside the home
        // network. A literal private IP is allowed only
        // as the initial user URL. Resolution failure
        // fails CLOSED for the direct path (the old code
        // proceeded and let HttpURLConnection re-resolve
        // unchecked) but still allows the DoH-IP path,
        // which pins public IPs + verifies the hostname —
        // that is the filtered-network lifeline.
        val numericIp = parseNumericIpv4(u.host)
        val isV6Literal = ':' in u.host
        var pinnedIps: List<String>? = null
        if (numericIp != null || isV6Literal) {
            val public = if (numericIp != null)
                isPublicIpv4(numericIp)
            else isPublicIpv6(u.host)
            if (!public && !allowLiteralPrivate)
                return Result(null, fail = FailKind.CONNECT,
                    detail = "private address blocked")
        } else {
            val addrs = try {
                HandshakeTester.resolveCachedAll(u.host,
                    budgetMs = minOf(3_000,
                        remainingMs(deadline).toInt()
                            .coerceAtLeast(100)))
            } catch (e: Exception) { null }
            if (addrs == null || addrs.isEmpty()) {
                return fetchViaDohIp(method, u, headers, body,
                    timeoutMs, allowCleartextIpFallback,
                    deadline, maxBytes)
                    ?: Result(null, fail = FailKind.DNS)
            }
            if (addrs.any { !isPublicAddress(it) })
                return Result(null, fail = FailKind.CONNECT,
                    detail = "private address blocked")
            pinnedIps = addrs.map { it.hostAddress }
        }
        // 1) Normal path, PINNED to the validated
        // addresses: HttpURLConnection re-resolved the
        // hostname unchecked (DNS-rebinding TOCTOU: TTL-0
        // second answer 192.168.x.x reached the LAN).
        // Raw socket to a validated public IP, SNI/Host =
        // real hostname, cert verified against it.
        if (pinnedIps != null) {
            val direct = fetchViaDohIp(method, u, headers,
                body, timeoutMs,
                allowCleartextIpFallback = true,
                deadline, maxBytes,
                pinnedIps = pinnedIps)
            if (direct != null &&
                (direct.ok || direct.httpCode != 0))
                return direct
            // Direct pinned failed: DoH-IP fallback.
            return fetchViaDohIp(method, u, headers, body,
                timeoutMs, allowCleartextIpFallback,
                deadline, maxBytes)
                ?: direct
                ?: Result(null, fail = FailKind.CONNECT)
        }
        try {
            val conn = u.openConnection() as HttpURLConnection
            // Direct attempt gets at most 2/3 of the
            // remaining budget so a stalling direct TLS
            // handshake cannot starve the DoH fallback.
            val t = minOf(timeoutMs.toLong(),
                remainingMs(deadline) * 2 / 3)
                .toInt().coerceAtLeast(1000)
            conn.connectTimeout = t
            // Read timeout is the remaining budget, not the full
            // per-attempt timeout: a slow-drip body must not
            // outlive the overall deadline.
            conn.readTimeout = t
            conn.instanceFollowRedirects = false
            conn.setRequestProperty("User-Agent", "Kaveh/0.2")
            conn.setRequestProperty("Accept-Encoding", "gzip")
            sanitizeHeaders(headers).forEach { (k, v) ->
                conn.setRequestProperty(k, v) }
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
                    ?.let { readCapped(it, maxBytes, deadline) }
                    ?: ByteArray(0)
            } catch (e: TooLargeException) {
                conn.disconnect()
                return Result(null, code, FailKind.HTTP,
                    detail = "response too large")
            } catch (e: DeadlineException) {
                conn.disconnect()
                return Result(null, code, FailKind.TIMEOUT,
                    detail = "deadline")
            }
            conn.disconnect()
            val decoded = try {
                maybeGunzip(raw, conn.contentEncoding ?: "",
                    maxBytes)
            } catch (e: TooLargeException) {
                return Result(null, code, FailKind.HTTP,
                    detail = "response too large")
            } catch (e: IllegalStateException) {
                return Result(null, code, FailKind.UNKNOWN,
                    detail = e.message ?: "bad body")
            }
            if (code !in 200..299)
                return Result(decoded, code, FailKind.HTTP)
            return Result(decoded, code)
        } catch (e: java.net.UnknownHostException) {
            // fall through to DoH
        } catch (e: javax.net.ssl.SSLException) {
            // SNI filtering often resets TLS; DoH-IP may still work
            // if only DNS was poisoned. Try it, else report TLS.
            val viaIp = fetchViaDohIp(method, u, headers, body,
                timeoutMs, allowCleartextIpFallback, deadline,
                maxBytes)
            return viaIp ?: Result(null, fail = FailKind.TLS,
                detail = e.javaClass.simpleName)
        } catch (e: java.net.SocketTimeoutException) {
            val viaIp = fetchViaDohIp(method, u, headers, body,
                timeoutMs, allowCleartextIpFallback, deadline,
                maxBytes)
            return viaIp ?: Result(null, fail = FailKind.TIMEOUT,
                detail = e.javaClass.simpleName)
        } catch (e: Exception) {
            val viaIp = fetchViaDohIp(method, u, headers, body,
                timeoutMs, allowCleartextIpFallback, deadline,
                maxBytes)
            return viaIp ?: Result(null, fail = FailKind.CONNECT,
                detail = e.javaClass.simpleName)
        }
        // 2) DNS failed: DoH + direct IP.
        return fetchViaDohIp(method, u, headers, body, timeoutMs,
            allowCleartextIpFallback, deadline, maxBytes)
            ?: Result(null, fail = FailKind.DNS)
    }

    private fun fetchViaDohIp(method: String, u: URL,
                              headers: Map<String, String>,
                              body: ByteArray?,
                              timeoutMs: Int,
                              allowCleartextIpFallback: Boolean,
                              deadline: Long,
                              maxBytes: Int = MAX_BYTES,
                              pinnedIps: List<String>? = null):
            Result? {
        val https = u.protocol == "https"
        if (!https && !(u.protocol == "http" &&
                allowCleartextIpFallback)) return null
        if (remainingMs(deadline) <= 0) return null
        val host = u.host
        val port = if (u.port > 0) u.port else if (https) 443 else 80
        val path = (u.path.ifBlank { "/" }) +
            if (u.query.isNullOrBlank()) "" else "?${u.query}"
        // Two rounds: a first resolver answer whose IPs
        // are all dead/garbage must not end the attempt
        // when another resolver would answer differently.
        val triedIps = mutableSetOf<String>()
        for (round in 0..1) {
        val ips = (pinnedIps ?: resolveViaDoh(host,
            budgetMs = minOf(6000L, remainingMs(deadline))))
            .filter { it !in triedIps }
        if (ips.isEmpty()) break
        for (ip in ips.take(3)) {
            triedIps += ip
            if (remainingMs(deadline) <= 0) return null
            try {
                val sock: Socket = if (https) {
                    val s = SSLSocketFactory.getDefault()
                        .createSocket() as SSLSocket
                    // Connect to the DoH-resolved IP, but SNI +
                    // cert verification use the real hostname.
                    val params = s.sslParameters
                    params.serverNames =
                        listOf<javax.net.ssl.SNIServerName>(
                            SNIHostName(host))
                    params.endpointIdentificationAlgorithm = "HTTPS"
                    s.sslParameters = params
                    s
                } else Socket()
                try {
                    sock.soTimeout = minOf(timeoutMs.toLong(),
                        remainingMs(deadline)).toInt()
                        .coerceAtLeast(1000)
                    sock.connect(java.net.InetSocketAddress(
                        InetAddress.getByName(ip), port),
                        minOf(10000L, remainingMs(deadline))
                            .toInt().coerceAtLeast(1000))
                    if (sock is SSLSocket) {
                        sock.startHandshake()
                        val verifier =
                            javax.net.ssl.HttpsURLConnection
                                .getDefaultHostnameVerifier()
                        if (!verifier.verify(host, sock.session)) {
                            throw java.io.IOException(
                                "hostname verify failed")
                        }
                    }
                    val sb = StringBuilder()
                    // Host must carry a non-default port (and
                    // brackets for IPv6), or virtual-hosted
                    // servers answer for the wrong site.
                    val hostHeader = buildString {
                        append(if (':' in host) "[$host]" else host)
                        val defaultPort = if (https) 443 else 80
                        if (port != defaultPort) append(":$port")
                    }
                    sb.append("$method $path HTTP/1.1\r\n" +
                        "Host: $hostHeader\r\n")
                    sb.append("User-Agent: Kaveh/0.2\r\n")
                    sb.append("Accept-Encoding: gzip\r\n")
                    // URL userinfo (user:pass@host subs)
                    // was dropped on this path, losing
                    // Basic auth on DoH fallback.
                    u.userInfo?.takeIf { it.isNotBlank() }
                        ?.let { ui ->
                            // Percent-decode only: '+' in a
                            // password is literal, URLDecoder
                            // turned it into a space.
                            val decoded = percentDecode(ui)
                            sb.append("Authorization: Basic " +
                                java.util.Base64.getEncoder()
                                    .encodeToString(
                                        decoded.toByteArray(
                                            Charsets.UTF_8)) +
                                "\r\n")
                        }
                    sanitizeHeaders(headers).forEach { (k, v) ->
                        sb.append("$k: $v\r\n") }
                    if (body != null)
                        sb.append("Content-Length: ${body.size}\r\n")
                    sb.append("Connection: close\r\n\r\n")
                    sock.outputStream.write(
                        sb.toString().toByteArray(Charsets.UTF_8))
                    if (body != null) sock.outputStream.write(body)
                    sock.outputStream.flush()
                    // Deadline inside the read loop + soTimeout
                    // refreshed to the remaining budget before
                    // every read: drip feeds cannot stretch it.
                    val all = readSocketCapped(sock, deadline, maxBytes)
                    return parseHttpResponse(all, maxBytes)
                } finally {
                    try { sock.close() } catch (e: Exception) { }
                }
            } catch (e: TooLargeException) {
                return Result(null, fail = FailKind.HTTP,
                    detail = "response too large")
            } catch (e: Exception) { /* try next IP */ }
        }
        }
        return null
    }

    private fun readSocketCapped(sock: Socket,
                                 deadline: Long,
                                 maxBytes: Int = MAX_BYTES):
            ByteArray {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(64 * 1024)
        var total = 0
        // Expected total size once final headers are parsed
        // (interim 1xx headers are skipped); -1 = unknown
        // (chunked/no length: read to close, deadline-bound).
        var expectedTotal = -1L
        var headerScanFrom = 0
        while (true) {
            val remaining = remainingMs(deadline)
            if (remaining <= 0) throw DeadlineException()
            sock.soTimeout = remaining.toInt().coerceAtLeast(1)
            val n = sock.inputStream.read(buf)
            if (n < 0) break
            total += n
            if (total > maxBytes + 65_536)
                throw TooLargeException()
            out.write(buf, 0, n)
            // Stop as soon as a complete response is in hand:
            // a keep-alive server must not hold us until the
            // deadline waiting for a close that never comes.
            // Header scan runs once (not per chunk copy).
            if (expectedTotal < 0 && total > headerScanFrom) {
                val soFar = out.toByteArray()
                var rest = soFar; var skipped = 0
                while (true) {
                    val sep = indexOfHeaderEnd(rest)
                    if (sep < 0) break
                    val head = String(rest, 0, sep,
                        Charsets.UTF_8)
                    val code = head.lineSequence().firstOrNull()
                        ?.split(' ')?.getOrNull(1)
                        ?.toIntOrNull() ?: 0
                    if (code in 100..199 && code != 101) {
                        skipped += sep + 4
                        rest = rest.copyOfRange(sep + 4,
                            rest.size)
                        continue
                    }
                    val cl = Regex(
                        "(?im)^content-length:\\s*(\\d+)")
                        .find(head)?.groupValues?.get(1)
                        ?.toLongOrNull()
                    val noBody = code in listOf(204, 304) ||
                        code in listOf(301, 302, 303, 307, 308)
                    expectedTotal = when {
                        noBody -> (skipped + sep + 4).toLong()
                        cl != null -> skipped + sep + 4 + cl
                        // Chunked/no-length: completeness
                        // is checked per chunk below via
                        // isCompleteResponse instead of
                        // reading to close (keep-alive
                        // chunked hung to the deadline).
                        else -> Long.MAX_VALUE
                    }
                    break
                }
                headerScanFrom = total
            }
            if (expectedTotal == Long.MAX_VALUE) {
                // Gate the full completeness walk on a
                // plausible final-chunk marker in the tail
                // (walking every chunk per read is O(n^2)
                // on a large chunked body; trailers mean
                // the marker is not at the very end).
                val soFar = out.toByteArray()
                val tail = String(soFar.copyOfRange(
                    maxOf(0, soFar.size - 8192),
                    soFar.size), Charsets.UTF_8)
                if ((tail.contains("\r\n0\r\n") ||
                        tail.contains("\r\n0;")) &&
                    isCompleteResponse(soFar)) break
            }
            // Header drip-feed cap: no header end within
            // 64KB is not a real response; the per-chunk
            // whole-buffer copy was quadratic on it.
            if (expectedTotal < 0 && total > 65_536)
                throw java.io.IOException("headers too large")
            if (expectedTotal in 0..total.toLong()) break
        }
        return out.toByteArray()
    }

    /** Header map + duplicate-Content-Length verdict.
     *  Differing duplicate CL (or a non-numeric/negative
     *  one) is a smuggling shape: caller must fail. */
    internal fun parseHeaders(lines: List<String>):
            Pair<Map<String, String>, Boolean> {
        val map = LinkedHashMap<String, String>()
        var badCl = false
        for (line in lines.drop(1)) {
            val kv = line.split(':', limit = 2)
            if (kv.size != 2) continue
            val k = kv[0].trim().lowercase()
            val v = kv[1].trim()
            if (k == "content-length") {
                if (v.isEmpty() || !v.all { it.isDigit() })
                    badCl = true
                val prev = map[k]
                if (prev != null && prev != v) badCl = true
            }
            if (k !in map) map[k] = v
        }
        return map to badCl
    }

    /** True when [all] holds a full final response (headers +
     *  Content-Length body, or the terminating chunk). */
    internal fun isCompleteResponse(all: ByteArray): Boolean {
        var rest = all
        while (true) {
            val sep = indexOfHeaderEnd(rest)
            if (sep < 0) return false
            val head = String(rest, 0, sep, Charsets.UTF_8)
            val lines = head.split("\r\n")
            val code = lines.firstOrNull()
                ?.split(' ')?.getOrNull(1)?.toIntOrNull() ?: 0
            val body = rest.copyOfRange(sep + 4, rest.size)
            if (code in 100..199 && code != 101) {
                rest = body; continue
            }
            if (code in listOf(204, 304) ||
                code in listOf(301, 302, 303, 307, 308))
                return true
            val (headers, badCl) = parseHeaders(lines)
            if (badCl) return true // parser will reject
            if ((headers["transfer-encoding"] ?: "")
                    .contains("chunked", true))
                return chunkedComplete(body)
            val cl = headers["content-length"]?.toLongOrNull()
            return cl != null && body.size >= cl
        }
    }

    /**
     * Minimal HTTP/1.1 response parser (chunked + gzip).
     * Interim 1xx responses (100 Continue, 103 Early Hints)
     * are skipped to the final response; the body is bounded
     * by Content-Length so keep-alive trailing bytes never
     * leak into it, and a short body is an honest failure.
     * Pure.
     */
    fun parseHttpResponse(all: ByteArray,
                          maxBytes: Int = MAX_BYTES): Result {
        var rest = all
        while (true) {
            val sep = indexOfHeaderEnd(rest)
            if (sep < 0) return Result(null,
                fail = FailKind.UNKNOWN,
                detail = "bad http response")
            val head = String(rest, 0, sep, Charsets.UTF_8)
            val lines = head.split("\r\n")
            val code = lines.firstOrNull()
                ?.split(' ')?.getOrNull(1)?.toIntOrNull() ?: 0
            val (headers, badCl) = parseHeaders(lines)
            if (badCl) return Result(null, code,
                FailKind.UNKNOWN,
                detail = "bad content-length")
            var body = rest.copyOfRange(sep + 4, rest.size)
            if (code in 100..199 && code != 101) {
                if (body.isEmpty()) return Result(null,
                    fail = FailKind.UNKNOWN,
                    detail = "interim response only")
                rest = body; continue
            }
            if (code in listOf(301, 302, 303, 307, 308)) {
                return Result(ByteArray(0), code,
                    detail = headers["location"] ?: "")
            }
            if (code == 204 || code == 304) body = ByteArray(0)
            else if ((headers["transfer-encoding"] ?: "")
                    .contains("chunked", true)) {
                body = try { dechunk(body, maxBytes) }
                    catch (e: IllegalStateException) {
                        return Result(null, code,
                            FailKind.UNKNOWN,
                            detail = e.message
                                ?: "bad chunked body")
                    }
            } else {
                val cl = headers["content-length"]
                    ?.toLongOrNull()
                if (cl != null) {
                    if (cl < 0 || cl > maxBytes) return Result(
                        null, code, FailKind.HTTP,
                        detail = "response too large")
                    if (body.size < cl) return Result(null,
                        code, FailKind.UNKNOWN,
                        detail = "incomplete body")
                    body = body.copyOf(cl.toInt())
                }
            }
            return try {
                Result(maybeGunzip(body,
                    headers["content-encoding"] ?: "",
                    maxBytes), code,
                    if (code in 200..299) null else FailKind.HTTP,
                    headers = headers)
            } catch (e: TooLargeException) {
                Result(null, code, FailKind.HTTP,
                    detail = "response too large")
            } catch (e: IllegalStateException) {
                Result(null, code, FailKind.UNKNOWN,
                    detail = e.message ?: "bad body")
            }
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

    fun dechunk(body: ByteArray,
                maxBytes: Int = MAX_BYTES): ByteArray {
        val out = ByteArrayOutputStream()
        var pos = 0
        while (pos < body.size) {
            var eol = -1
            for (i in pos until body.size - 1) {
                if (body[i] == '\r'.code.toByte() &&
                    body[i + 1] == '\n'.code.toByte()) { eol = i; break }
            }
            if (eol < 0) throw IllegalStateException(
                "incomplete chunked body")
            val sizeText = String(body, pos, eol - pos,
                Charsets.UTF_8).trim().substringBefore(';')
                .trim()
            // Hex digits only: "-1"/"+5"/"0x10" are not
            // chunk sizes (negative size crashed/misread).
            if (sizeText.isEmpty() || sizeText.length > 8 ||
                !sizeText.all { it in '0'..'9' ||
                    it in 'a'..'f' || it in 'A'..'F' })
                throw IllegalStateException("bad chunk size")
            val size = sizeText.toLong(16)
            if (size > maxBytes) throw IllegalStateException(
                "chunk too large")
            val start = eol + 2
            if (size == 0L) {
                // Trailers until an empty line; a body
                // ending right after the 0-chunk is also
                // accepted (close-delimited).
                var t = start
                while (t < body.size) {
                    var te = -1
                    for (i in t until body.size - 1) {
                        if (body[i] == '\r'.code.toByte() &&
                            body[i + 1] ==
                            '\n'.code.toByte()) { te = i; break }
                    }
                    if (te < 0) throw IllegalStateException(
                        "incomplete chunk trailers")
                    if (te == t) break
                    t = te + 2
                }
                return out.toByteArray()
            }
            if (size > body.size - start - 2)
                throw IllegalStateException(
                    "incomplete chunked body")
            val end = start + size.toInt()
            // Chunk data must be followed by CRLF.
            if (body[end] != '\r'.code.toByte() ||
                body[end + 1] != '\n'.code.toByte())
                throw IllegalStateException("bad chunk ending")
            out.write(body, start, size.toInt())
            if (out.size() > maxBytes)
                throw TooLargeException()
            pos = end + 2
        }
        throw IllegalStateException("incomplete chunked body")
    }

    /** True when chunked [body] holds the final chunk
     *  (trailers included). */
    internal fun chunkedComplete(body: ByteArray): Boolean =
        try { dechunk(body); true }
        catch (e: Exception) { false }

    private fun maybeGunzip(bytes: ByteArray, encoding: String,
                            maxBytes: Int = MAX_BYTES):
            ByteArray {
        val isGzip = encoding.contains("gzip", true) ||
            (bytes.size > 2 && bytes[0] == 0x1f.toByte() &&
                bytes[1] == 0x8b.toByte())
        if (!isGzip) return bytes
        return try {
            readCapped(
                java.util.zip.GZIPInputStream(bytes.inputStream()),
                maxBytes)
        } catch (e: TooLargeException) { throw e }
        // Corrupt gzip returned as raw "success" imported
        // a partial subscription as if complete.
        catch (e: Exception) {
            throw IllegalStateException("corrupt gzip") }
    }
}
