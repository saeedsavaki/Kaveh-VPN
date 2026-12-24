package app.kaveh.vpn.core

/**
 * Size-neutral extras (Saeid 2026-12-20: «کدوماشون اندازه اپ رو
 * بالا نمیبره اد کن») — pure code, no native libs.
 */
object UpdateCheck {
    // /releases (not /releases/latest): latest excludes
    // prereleases, and Kaveh ships -beta prereleases, so the
    // check would 404 / miss every beta. Fetch several
    // releases: the first entry is the most
    // recently CREATED, which is not always the highest
    // version (a hotfix re-release of an old line, or a
    // beta published after a stable, would hide the real
    // newest). parseLatest picks the maximum version.
    const val LATEST_URL =
        "https://api.github.com/repos/saeedsavaki/Kaveh-VPN/releases?per_page=30"
    // Bug 38: no hardcoded current version; callers
    // pass the installed versionName. Kept only as a
    // last-resort default for pure tests.
    const val CURRENT = "0.6-beta"

    data class Release(val tag: String, val url: String)

    fun parseLatest(json: String): Release? {
        val parsed = MiniJson.parse(json)
        @Suppress("UNCHECKED_CAST")
        val items: List<Map<String, Any?>> = when (parsed) {
            is List<*> -> parsed.filterIsInstance<
                Map<String, Any?>>()
            is Map<*, *> ->
                listOf(parsed as Map<String, Any?>)
            else -> emptyList()
        }
        val releases = items.mapNotNull { item ->
            // Drafts are not downloadable releases.
            if (item["draft"] == true) return@mapNotNull null
            val tag = (item["tag_name"] as? String)
                ?.takeIf { it.isNotBlank() }
                ?: return@mapNotNull null
            Release(tag.removePrefix("v"),
                item["html_url"] as? String ?: "")
        }
        if (releases.isNotEmpty())
            return releases.maxWithOrNull(
                Comparator { a: Release, b: Release ->
                    compareVersions(a.tag, b.tag) })
        // Fallback for a non-JSON-array body.
        val tag = ProviderExpiry.jsonField(json, "tag_name")
            ?: return null
        val url = ProviderExpiry.jsonField(json, "html_url") ?: ""
        return Release(tag.removePrefix("v"), url)
    }

    /** Version order: numeric dotted parts, stable beats
     *  prerelease, then prerelease chunks (beta2 > beta,
     *  beta.10 > beta.2). "0.2-beta" < "0.2" < "0.3". */
    internal fun compareVersions(a: String, b: String): Int {
        fun nums(v: String) = v.removePrefix("v")
            .substringBefore('-').split('.')
            .map { it.toIntOrNull() ?: 0 }
        val x = nums(a); val y = nums(b)
        for (i in 0 until maxOf(x.size, y.size)) {
            val d = x.getOrElse(i) { 0 } -
                y.getOrElse(i) { 0 }
            if (d != 0) return d
        }
        val aPre = a.removePrefix("v").substringAfter('-', "")
        val bPre = b.removePrefix("v").substringAfter('-', "")
        if (aPre.isEmpty() != bPre.isEmpty())
            return if (aPre.isEmpty()) 1 else -1
        if (aPre.isEmpty()) return 0
        val aChunks = aPre.split('.', '-')
        val bChunks = bPre.split('.', '-')
        for (i in 0 until maxOf(aChunks.size, bChunks.size)) {
            val ac = aChunks.getOrElse(i) { "" }
            val bc = bChunks.getOrElse(i) { "" }
            val an = ac.toIntOrNull(); val bn = bc.toIntOrNull()
            val d = when {
                an != null && bn != null -> an - bn
                an != null -> 1
                bn != null -> -1
                else -> ac.compareTo(bc)
            }
            if (d != 0) return d
        }
        return 0
    }

    fun isNewer(tag: String, current: String = CURRENT): Boolean =
        compareVersions(tag, current) > 0
}

object LocationSpoof {
    /** Capital coordinates per country code (small table). */
    val coords: Map<String, Pair<Double, Double>> = mapOf(
        "DE" to (52.52 to 13.405), "NL" to (52.37 to 4.90),
        "FR" to (48.85 to 2.35), "GB" to (51.51 to -0.13),
        "US" to (38.90 to -77.04), "CA" to (45.42 to -75.70),
        "CH" to (46.95 to 7.45), "SE" to (59.33 to 18.07),
        "NO" to (59.91 to 10.75), "FI" to (60.17 to 24.94),
        "DK" to (55.68 to 12.57), "AT" to (48.21 to 16.37),
        "ES" to (40.42 to -3.70), "IT" to (41.90 to 12.50),
        "PL" to (52.23 to 21.01), "CZ" to (50.08 to 14.44),
        "HU" to (47.50 to 19.04), "PT" to (38.72 to -9.14),
        "IE" to (53.35 to -6.26), "BE" to (50.85 to 4.35),
        "TR" to (39.93 to 32.86), "AE" to (24.45 to 54.38),
        "JP" to (35.68 to 139.69), "KR" to (37.57 to 126.98),
        "SG" to (1.35 to 103.82), "HK" to (22.32 to 114.17),
        "AU" to (-35.28 to 149.13), "NZ" to (-41.29 to 174.78),
        "BR" to (-15.79 to -47.88), "MX" to (19.43 to -99.13),
        "IN" to (28.61 to 77.21), "ZA" to (-25.75 to 28.19),
        "UA" to (50.45 to 30.52), "RO" to (44.43 to 26.10),
        "BG" to (42.70 to 23.32), "GR" to (37.98 to 23.73),
        "IS" to (64.15 to -21.94), "LV" to (56.95 to 24.11),
        "LT" to (54.69 to 25.28), "EE" to (59.44 to 24.75),
        "SK" to (48.15 to 17.11), "SI" to (46.05 to 14.51),
        "HR" to (45.81 to 15.98), "RS" to (44.82 to 20.46),
        "AL" to (41.33 to 19.82), "MD" to (47.01 to 28.86),
        "GE" to (41.72 to 44.78), "AM" to (40.19 to 44.51),
        "KZ" to (51.17 to 71.43), "IL" to (31.77 to 35.21),
    )

    fun forConfig(c: ServerConfig): Pair<Double, Double>? =
        coords[c.countryCode.uppercase()]
}

object DohPin {
    // Bug 28: cache DoH answers per host (5 min) so
    // test and connect pin the SAME IPs, and a dead
    // first IP can fall through to the next.
    private val cache =
        java.util.concurrent.ConcurrentHashMap<
            String, Pair<Long, List<String>>>()

    internal fun cached(host: String, nowMs: Long):
            List<String>? {
        val e = cache[host.lowercase()] ?: return null
        return if (nowMs - e.first <= 300_000) e.second
            else null
    }

    internal fun store(host: String, ips: List<String>,
                       nowMs: Long) {
        if (ips.isNotEmpty())
            cache[host.lowercase()] = nowMs to ips
    }

    /** Resolve via cache then DoH; blocking, IO thread. */
    fun resolve(host: String): List<String> {
        cached(host, System.currentTimeMillis())
            ?.let { return it }
        val ips = ResilientFetch.resolveViaDoh(host)
        store(host, ips, System.currentTimeMillis())
        return ips
    }

    /** First TCP-reachable IP (bug 28: first DoH IP may
     *  be dead/filtered); falls back to first. Blocking. */
    fun firstReachable(ips: List<String>, port: Int,
                       timeoutMs: Int = 1500): String? {
        if (ips.size <= 1) return ips.firstOrNull()
        for (ip in ips.take(3)) {
            try {
                java.net.Socket().use { s ->
                    s.connect(java.net.InetSocketAddress(
                        ip, port), timeoutMs) }
                return ip
            } catch (e: Exception) { }
        }
        return ips.firstOrNull()
    }
    fun isIpLiteral(host: String): Boolean =
        Regex("""^\d{1,3}(\.\d{1,3}){3}$""").matches(host) ||
            host.contains(':')

    /** Pinned copy: host = resolved IP, original kept for SNI. */
    fun pinned(c: ServerConfig, ip: String): ServerConfig {
        if (isIpLiteral(c.host) || ip.isBlank()) return c
        val params = c.params.toMutableMap()
        // SNI/authority fall back to the host param in the
        // builder; only pin them to c.host when BOTH are
        // blank. Setting sni=c.host unconditionally (when
        // sni was blank but a CDN host param was present)
        // overrode that fallback and TLS verification
        // failed against the wrong name.
        val hostParamBlank = params["host"].isNullOrBlank()
        if (params["sni"].isNullOrBlank() && hostParamBlank)
            params["sni"] = c.host
        // WS/xhttp Host header also falls back to c.host in
        // the builder; pinning must not turn it into the IP
        // (CDN-fronted servers 404 on an IP Host header).
        if (params["host"].isNullOrBlank()) params["host"] = c.host
        // gRPC authority likewise: without it the builder
        // fell back to the pinned IP and the server rejected
        // the :authority. SsPlugin.plan reads originalHost
        // for its SNI/Host fallback for the same reason.
        if (params["authority"].isNullOrBlank() &&
            hostParamBlank)
            params["authority"] = c.host
        params["originalHost"] = c.host
        return c.copy(host = ip, params = params)
    }
}
