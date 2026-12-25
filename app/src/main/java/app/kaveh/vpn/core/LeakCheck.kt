package app.kaveh.vpn.core

/**
 * Post-connect exit-IP leak check logic (pure, unit-tested).
 *
 * Live A17 failure 2026-12-24 (two versions): the old check
 * fetched ONE endpoint (api.ipify.org) through
 * HttpURLConnection + java.net.Proxy SOCKS 127.0.0.1:10808.
 * That path is broken three ways: HttpURLConnection resolves
 * the hostname LOCALLY (outside the tunnel, where DNS is
 * filtered/poisoned in Iran) instead of SOCKS5 remote DNS;
 * the 10808 inbound demands user/pass when connection
 * sharing is on and the check sent none; and a single
 * endpoint + swallowed exception meant one failure = silent
 * «آی‌پی عمومی پیدا نشد» with no reason in the log.
 *
 * Fix: the transport is injected (Xray = the health inbound
 * 10809 manual SOCKS5 remote-DNS path the traffic check
 * already proves; other engines = socket bound to the VPN
 * network). Here: ordered multi-endpoint fallback, IP
 * validation, country from the same trace answer when
 * possible, every failure reported to [log] with its exact
 * reason, bounded total budget, one retry round.
 */
object LeakCheck {

    data class Endpoint(val url: String, val trace: Boolean)

    /** First endpoint is an IP literal: no DNS at all, and
     *  Cloudflare trace also returns loc= country. All six
     *  live-tested 2026-12-24 (HTTP 200 from this machine). */
    val endpoints = listOf(
        Endpoint("https://1.1.1.1/cdn-cgi/trace", trace = true),
        Endpoint("https://www.cloudflare.com/cdn-cgi/trace",
            trace = true),
        Endpoint("https://api.ipify.org", trace = false),
        Endpoint("https://icanhazip.com", trace = false),
        Endpoint("https://checkip.amazonaws.com", trace = false),
        Endpoint("https://ifconfig.me/ip", trace = false),
    )

    /** Country lookups, tried only when trace gave no loc.
     *  ipwho.is + api.country.is + geojs, all live-tested
     *  2026-12-24. Failure = country unknown, never a
     *  failed whole check. */
    fun countryUrls(ip: String) = listOf(
        "https://ipwho.is/$ip",
        "https://api.country.is/$ip",
        "https://get.geojs.io/v1/ip/country/$ip.json",
    )

    data class FetchResult(val body: String?, val error: String?)

    data class Outcome(
        val ip: String?, val countryCode: String?,
        val viaHost: String?,
    )

    fun isValidIp(s: String): Boolean {
        val t = s.trim()
        if (t.contains(':')) {
            // IPv6: hex groups and colons only, at least one
            // "::" or exactly 8 groups; zone ids rejected.
            if (!t.all { it in '0'..'9' || it in 'a'..'f' ||
                    it in 'A'..'F' || it == ':' }) return false
            if (t.startsWith(":") && !t.startsWith("::"))
                return false
            if (t.endsWith(":") && !t.endsWith("::"))
                return false
            val groups = t.split(':').filter { it.isNotEmpty() }
            if (groups.any { it.length > 4 }) return false
            return if (t.contains("::")) groups.size <= 7
                else groups.size == 8
        }
        val parts = t.split('.')
        if (parts.size != 4) return false
        return parts.all { p ->
            p.isNotEmpty() && p.length <= 3 &&
                p.all { it.isDigit() } &&
                (p.length == 1 || p[0] != '0') &&
                (p.toIntOrNull() ?: -1) in 0..255
        }
    }

    /** Parse one endpoint body. Returns ip to countryCode
     *  (country only from trace loc=), or null if the body
     *  is not a valid IP answer (block page, HTML, junk). */
    fun parseEndpoint(ep: Endpoint, body: String):
            Pair<String, String?>? {
        if (ep.trace) {
            var ip: String? = null
            var loc: String? = null
            for (line in body.lineSequence()) {
                val eq = line.indexOf('=')
                if (eq <= 0) continue
                when (line.substring(0, eq).trim()) {
                    "ip" -> ip = line.substring(eq + 1).trim()
                    "loc" -> loc = line.substring(eq + 1).trim()
                }
            }
            val v = ip?.takeIf { isValidIp(it) } ?: return null
            return v to loc?.takeIf {
                it.length == 2 && it.all { c -> c.isLetter() }
            }?.uppercase()
        }
        val v = body.trim().lineSequence().firstOrNull()
            ?.trim() ?: return null
        return if (isValidIp(v)) v to null else null
    }

    fun parseCountry(body: String): String? {
        val cc = Regex(
            """"country_code"\s*:\s*"([A-Za-z]{2})"""")
            .find(body)?.groupValues?.get(1)
            ?: Regex(""""country"\s*:\s*"([A-Za-z]{2})"""")
                .find(body)?.groupValues?.get(1)
            ?: body.trim().takeIf {
                it.length == 2 && it.all { c -> c.isLetter() } }
        return cc?.uppercase()
    }

    private fun hostOf(url: String): String =
        url.substringAfter("://").substringBefore('/')
            .substringBefore(':')

    /**
     * Run the check. [fetch] performs one HTTPS GET through
     * the tunnel with the given per-request timeout and
     * returns body or an exact error string. [nowMs] and
     * [sleep] are injectable for tests. Two rounds max;
     * each round bounded by [roundBudgetMs]; per-endpoint
     * timeout capped at [perEndpointMs] and by the round
     * deadline. Every failure is logged with host + reason.
     */
    fun run(
        fetch: (url: String, timeoutMs: Int) -> FetchResult,
        log: (String) -> Unit,
        // 8s/endpoint, 20s/round (was 3s/6s): on a slow
        // tunnel the old budget timed out every endpoint
        // and reported «آی‌پی عمومی پیدا نشد» while the
        // health check (15s) proved traffic. Async only;
        // worst-case failure verdict ~44s, success stops
        // at the first answering endpoint.
        roundBudgetMs: Long = 20_000,
        perEndpointMs: Int = 8_000,
        retryDelayMs: Long = 2_500,
        nowMs: () -> Long = System::currentTimeMillis,
        sleep: (Long) -> Unit = { Thread.sleep(it) },
    ): Outcome {
        var lastOutcome = Outcome(null, null, null)
        for (round in 0..1) {
            if (round > 0) sleep(retryDelayMs)
            val deadline = nowMs() + roundBudgetMs
            fun remaining(): Int =
                (deadline - nowMs()).coerceIn(0, perEndpointMs
                    .toLong()).toInt()
            for (ep in endpoints) {
                val t = remaining()
                if (t < 400) break
                val r = try {
                    fetch(ep.url, t)
                } catch (e: Exception) {
                    FetchResult(null,
                        e.message ?: e.javaClass.simpleName)
                }
                val parsed = r.body?.let {
                    parseEndpoint(ep, it) }
                if (parsed == null) {
                    log("تست نشت: ${hostOf(ep.url)} جواب نداد" +
                        " (${r.error ?: "پاسخ نامعتبر"})")
                    continue
                }
                val (ip, loc) = parsed
                var country = loc
                if (country == null) {
                    for (cu in countryUrls(ip)) {
                        val ct = remaining()
                        if (ct < 400) break
                        val cr = try {
                            fetch(cu, ct)
                        } catch (e: Exception) {
                            FetchResult(null, e.message
                                ?: e.javaClass.simpleName)
                        }
                        country = cr.body?.let {
                            parseCountry(it) }
                        if (country != null) break
                        log("تست نشت: کشور آی‌پی از " +
                            "${hostOf(cu)} معلوم نشد" +
                            " (${cr.error ?: "پاسخ نامعتبر"})")
                    }
                }
                log("تست نشت: آی‌پی خروجی $ip" +
                    (country?.let { " ($it)" } ?: "") +
                    " از ${hostOf(ep.url)}")
                return Outcome(ip, country, hostOf(ep.url))
            }
            lastOutcome = Outcome(null, null, null)
        }
        log("تست نشت: هیچ سایتی از داخل تونل جواب نداد؛ " +
            "آی‌پی عمومی پیدا نشد")
        return lastOutcome
    }

    /** Read status + headers + body (Content-Length,
     *  chunked, or to EOF), capped at 64KB. Stops as
     *  soon as the body is complete so a 204 delay
     *  probe never waits for EOF. */
    fun readHttpResponse(
            sin: java.io.BufferedInputStream,
            beforeRead: () -> Unit): Pair<Int?, String?> {
        val headerBytes = java.io.ByteArrayOutputStream()
        var matched = 0
        val end = byteArrayOf(13, 10, 13, 10)
        while (headerBytes.size() < 16_384) {
            beforeRead()
            val b = sin.read()
            if (b < 0) break
            headerBytes.write(b)
            matched = if (b.toByte() == end[matched])
                matched + 1
                else if (b == 13) 1 else 0
            if (matched == 4) break
        }
        val headerText = headerBytes.toString("UTF-8")
        val code = headerText.lineSequence().firstOrNull()
            ?.trim()?.split(' ')?.getOrNull(1)?.toIntOrNull()
            ?: return null to null
        if (code == 204 || code == 304) return code to ""
        val headers = headerText.lineSequence().drop(1)
            .mapNotNull {
                val c = it.indexOf(':')
                if (c <= 0) null else
                    it.substring(0, c).trim().lowercase() to
                        it.substring(c + 1).trim()
            }.toMap()
        val body = java.io.ByteArrayOutputStream()
        val buf = ByteArray(4096)
        fun pump(max: Int): Boolean {
            var left = max
            while (left > 0 && body.size() < 65_536) {
                beforeRead()
                val r = sin.read(buf, 0,
                    minOf(buf.size, left,
                        65_536 - body.size()))
                if (r < 0) return false
                body.write(buf, 0, r); left -= r
            }
            return true
        }
        when {
            headers["transfer-encoding"]
                ?.contains("chunked", true) == true -> {
                while (body.size() < 65_536) {
                    val sizeLine = StringBuilder()
                    while (sizeLine.length < 32) {
                        beforeRead()
                        val b = sin.read()
                        if (b < 0 || b == '\n'.code) break
                        if (b != '\r'.code)
                            sizeLine.append(b.toChar())
                    }
                    val size = sizeLine.toString()
                        .substringBefore(';').trim()
                        .toIntOrNull(16) ?: break
                    if (size == 0) break
                    if (!pump(size)) break
                    // trailing CRLF after each chunk
                    beforeRead(); sin.read()
                    beforeRead(); sin.read()
                }
            }
            headers["content-length"] != null -> {
                val len = headers["content-length"]
                    ?.toIntOrNull() ?: 0
                if (len > 0) pump(len)
            }
            else -> pump(65_536)
        }
        return code to body.toString("UTF-8")
    }
}
