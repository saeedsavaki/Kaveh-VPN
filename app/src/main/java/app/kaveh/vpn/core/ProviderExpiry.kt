package app.kaveh.vpn.core

import java.net.URLEncoder
import java.text.SimpleDateFormat
import java.util.Base64
import java.util.Locale
import java.util.TimeZone

/**
 * Real account expiry/plan from provider services (Saeid
 * 2026-12-20: «تاریخ انقضا هم بگیر از سرویس»).
 *
 * Honest per-provider reality (researched 2026-12-20):
 * - PIA / IPVanish: account username/password is what Kaveh
 *   stores, so account APIs can answer (see fetchers below).
 * - NordVPN: service credentials CANNOT fetch expiry; an access
 *   token from Nord Account can (GET /v1/users/services).
 * - PrivateVPN: no public account API, so expiry cannot be
 *   fetched from the service at all; manual date entry only.
 * - Surfshark / TorGuard / Windscribe: manual/service
 *   credentials cannot fetch expiry and no verified consumer
 *   account API exists; UI says so and offers manual date
 *   entry instead of guessing.
 *
 * Passwords/tokens are sent only to the provider's own HTTPS API
 * via ResilientFetch (DoH fallback) and never logged.
 */
object ProviderExpiry {

    data class Info(
        val expiryMs: Long = 0,
        val plan: String = "",
        val refused: Boolean = false,
        /** Persian explanation when expiry could not be fetched. */
        val noteFa: String = "",
        /** Login/token accepted by the service (even if it did
         *  not return a date): clears a stale "refused" health. */
        val authenticated: Boolean = false
    ) {
        val found: Boolean get() = expiryMs > 0
    }

    /** Providers whose stored credentials can fetch expiry. */
    fun canFetch(providerId: String, account: ProviderAccount): Boolean =
        when (providerId) {
            "pia", "ipvanish" -> true
            "nordvpn" -> account.accessToken.isNotBlank()
            else -> false
        }

    fun impossibleNoteFa(providerId: String): String = when (providerId) {
        "nordvpn" -> "با یوزر/پسورد سرویس Nord تاریخ انقضا گرفته " +
            "نمی‌شه؛ توکن دسترسی Nord Account رو بزن یا تاریخ رو دستی وارد کن."
        "surfshark" -> "با یوزر/پسورد دستی Surfshark تاریخ انقضا " +
            "گرفته نمی‌شه و API حساب تأییدشده‌ای نداره؛ تاریخ رو دستی وارد کن."
        "torguard" -> "TorGuard API حساب برای کاربر نداره و با " +
            "یوزر/پسورد سرویس انقضا گرفته نمی‌شه؛ تاریخ رو دستی وارد کن."
        "privatevpn" -> "PrivateVPN API حساب عمومی نداره؛ تاریخ " +
            "انقضا از سرویس گرفته نمی‌شه، دستی وارد کن."
        "windscribe" -> "برای Windscribe تاریخ انقضا از سرویس گرفته " +
            "نمی‌شه؛ دستی وارد کن."
        else -> "تاریخ انقضا از این سرویس گرفته نمی‌شه؛ دستی وارد کن."
    }

    // ---- date parsing (pure, tested) ----
    fun parseDateMs(raw: String?): Long {
        val s = raw?.trim()?.trim('"') ?: return 0
        if (s.isBlank() || s == "null") return 0
        s.toLongOrNull()?.let { n ->
            return when {
                n > 10_000_000_000L -> n            // epoch ms
                n > 1_000_000_000L -> n * 1000      // epoch s
                else -> 0
            }
        }
        val patterns = listOf(
            "yyyy-MM-dd'T'HH:mm:ss.SSSXXX", "yyyy-MM-dd'T'HH:mm:ssXXX",
            "yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", "yyyy-MM-dd'T'HH:mm:ss'Z'",
            "yyyy-MM-dd HH:mm:ss", "yyyy-MM-dd")
        for (pat in patterns) {
            try {
                val f = SimpleDateFormat(pat, Locale.US)
                f.timeZone = TimeZone.getTimeZone("UTC")
                f.isLenient = false
                // Full-consumption parse: DateFormat.parse
                // happily accepts "2027-01-01junk" by prefix.
                val pos = java.text.ParsePosition(0)
                val date = f.parse(s, pos)
                if (date != null && pos.index == s.length)
                    return date.time
            } catch (e: Exception) { /* next */ }
        }
        return 0
    }

    /** First JSON string/number value for any of [keys]. Pure. */
    fun jsonField(json: String, vararg keys: String): String? {
        for (k in keys) {
            val m = Regex(
                "\"" + Regex.escape(k) +
                    "\"\\s*:\\s*(?:\"([^\"]*)\"|(-?\\d+(?:\\.\\d+)?)|" +
                    "(true|false))").find(json)
            if (m != null) return m.groupValues.drop(1)
                .firstOrNull { it.isNotEmpty() }
        }
        return null
    }

    // ---- structural JSON (depth-capped) ----
    // First-regex-match-anywhere picked expiry/plan from
    // unrelated nested objects (an old trial, an error
    // blob). Parse structure and read fields from the
    // object they belong to.
    internal fun parseJson(text: String): Any? {
        var i = 0
        fun ws() { while (i < text.length &&
            text[i] in " \t\r\n") i++ }
        fun value(depth: Int): Any? {
            if (depth > 32) return null
            ws(); if (i >= text.length) return null
            return when (text[i]) {
                '{' -> {
                    i++; val m = LinkedHashMap<String, Any?>()
                    ws()
                    if (i < text.length && text[i] == '}') {
                        i++; return m }
                    while (i < text.length) {
                        ws()
                        val k = value(depth + 1) as? String
                            ?: return null
                        ws()
                        if (i >= text.length ||
                            text[i] != ':') return null
                        i++; ws()
                        if (i >= text.length ||
                            text[i] in ",}]") return null
                        m[k] = value(depth + 1)
                        ws()
                        if (i >= text.length) return null
                        when (text[i]) {
                            ',' -> i++
                            '}' -> { i++; return m }
                            else -> return null
                        }
                    }
                    null
                }
                '[' -> {
                    i++; val l = mutableListOf<Any?>()
                    ws()
                    if (i < text.length && text[i] == ']') {
                        i++; return l }
                    while (i < text.length) {
                        ws()
                        if (i < text.length &&
                            text[i] in ",]}") return null
                        l += value(depth + 1)
                        ws()
                        if (i >= text.length) return null
                        when (text[i]) {
                            ',' -> i++
                            ']' -> { i++; return l }
                            else -> return null
                        }
                    }
                    null
                }
                '"' -> {
                    i++; val sb = StringBuilder()
                    while (i < text.length) {
                        val c = text[i++]
                        when (c) {
                            '"' -> return sb.toString()
                            '\\' -> {
                                if (i >= text.length)
                                    return null
                                when (val e = text[i++]) {
                                    '"', '\\', '/' ->
                                        sb.append(e)
                                    'b' -> sb.append('\b')
                                    'f' -> sb.append('\u000C')
                                    'n' -> sb.append('\n')
                                    'r' -> sb.append('\r')
                                    't' -> sb.append('\t')
                                    'u' -> {
                                        if (i + 4 > text.length)
                                            return null
                                        sb.append(text.substring(
                                            i, i + 4)
                                            .toIntOrNull(16)
                                            ?.toChar() ?: return null)
                                        i += 4
                                    }
                                    else -> return null
                                }
                            }
                            else -> sb.append(c)
                        }
                    }
                    null
                }
                't' -> if (text.startsWith("true", i)) {
                    i += 4; true } else null
                'f' -> if (text.startsWith("false", i)) {
                    i += 5; false } else null
                'n' -> if (text.startsWith("null", i)) {
                    i += 4; null } else null
                else -> {
                    val start = i
                    while (i < text.length &&
                        text[i] in "-+0123456789.eE") i++
                    if (i == start) null
                    else text.substring(start, i)
                        .toDoubleOrNull()
                }
            }
        }
        val v = value(0)
        ws()
        return if (i >= text.length) v else null
    }

    private fun asMap(v: Any?): Map<*, *>? = v as? Map<*, *>
    private fun fieldText(m: Map<*, *>, k: String): String? =
        when (val v = m[k]) {
            is String -> v
            is Double -> if (v % 1.0 == 0.0)
                v.toLong().toString() else v.toString()
            is Boolean -> v.toString()
            else -> null
        }

    /** Escape a string for embedding in JSON, including all
     *  control characters (a raw tab/control in a password made
     *  the login body invalid JSON). Pure, tested. */
    fun jsonEscape(s: String): String = buildString {
        for (ch in s) when (ch) {
            '\\' -> append("\\\\")
            '"' -> append("\\\"")
            '\n' -> append("\\n")
            '\r' -> append("\\r")
            '\t' -> append("\\t")
            '\b' -> append("\\b")
            '\u000c' -> append("\\f")
            else -> if (ch < ' ')
                append("\\u%04x".format(ch.code)) else append(ch)
        }
    }

    fun formBody(vararg kv: Pair<String, String>): ByteArray =
        kv.joinToString("&") {
            URLEncoder.encode(it.first, "UTF-8") + "=" +
                URLEncoder.encode(it.second, "UTF-8")
        }.toByteArray(Charsets.UTF_8)

    fun basicAuth(user: String, pass: String): String =
        "Basic " + Base64.getEncoder()
            .encodeToString("$user:$pass".toByteArray(Charsets.UTF_8))

    // ---- response parsers (pure, fixture-tested) ----

    /** Nord GET /v1/users/services: array (or wrapped),
     *  may include expired/cancelled services; pick the
     *  latest expiry among ACTIVE services only, plan from
     *  that same object. Numeric expires_at accepted. */
    fun parseNordServices(json: String): Info {
        val root = parseJson(json)
        val items: List<*> = when {
            root is List<*> -> root
            asMap(root)?.get("services") is List<*> ->
                asMap(root)!!["services"] as List<*>
            asMap(root) != null -> listOf(root)
            else -> emptyList<Any?>()
        }
        var bestExpiry = 0L; var bestPlan = ""
        for (item in items) {
            val obj = asMap(item) ?: continue
            val service = asMap(obj["service"])
            val status = (fieldText(obj, "status")
                ?: service?.let { fieldText(it, "status") }
                ?: "").lowercase()
            val inactive = status in setOf("expired",
                "cancelled", "canceled", "inactive",
                "terminated", "refunded") ||
                fieldText(obj, "is_active") == "false" ||
                fieldText(obj, "expired") == "true" ||
                service?.let {
                    fieldText(it, "is_active") } == "false"
            if (inactive) continue
            val expiry = parseDateMs(
                fieldText(obj, "expires_at")
                    ?: fieldText(obj, "expiry_date")
                    ?: service?.let {
                        fieldText(it, "expires_at") })
            if (expiry <= bestExpiry) continue
            bestExpiry = expiry
            bestPlan = listOfNotNull(
                service?.let { fieldText(it, "name") },
                fieldText(obj, "name"),
                fieldText(obj, "plan"))
                .firstOrNull { it.contains("Nord", true) ||
                    it.contains("VPN", true) } ?: ""
        }
        if (bestExpiry <= 0L) return Info(
            noteFa = "Nord سرویس فعالی با تاریخ انقضا برنگردوند")
        return Info(expiryMs = bestExpiry,
            plan = bestPlan.ifBlank { "NordVPN" })
    }

    /** Generic expiry fields used by PIA/IPVanish APIs.
     *  Structural: root object first, then the known
     *  subscription/account/data containers; fields are
     *  read from one object, never first-match-anywhere.
     *  due_date/next_due_date are billing dates, NOT
     *  expiry, and are deliberately not read. */
    fun parseGenericExpiry(json: String, planKeys: List<String>): Info {
        val expiryKeys = listOf(
            "expires_at", "expiry_date", "expiration_date",
            "expires", "expiry", "expire_date", "end_date",
            "subscription_expiry", "valid_until",
            "expiration_time", "sub_end_epoch")
        val root = asMap(parseJson(json))
        val candidates = mutableListOf<Map<*, *>>()
        if (root != null) {
            candidates += root
            for (k in listOf("subscription", "account",
                    "data", "user", "result")) {
                asMap(root[k])?.let { candidates += it }
            }
        }
        for (obj in candidates) {
            val expiry = expiryKeys.firstNotNullOfOrNull {
                parseDateMs(fieldText(obj, it))
                    .takeIf { ms -> ms > 0 } } ?: 0L
            val plan = planKeys.firstNotNullOfOrNull {
                fieldText(obj, it)?.takeIf { v ->
                    v.isNotBlank() } }
                ?: root?.let { r ->
                    planKeys.firstNotNullOfOrNull {
                        fieldText(r, it)?.takeIf { v ->
                            v.isNotBlank() } } } ?: ""
            if (expiry > 0 || obj === root) {
                val active = listOf("active", "is_active",
                    "subscription_active")
                    .firstNotNullOfOrNull {
                        fieldText(obj, it) }
                val expired = fieldText(obj, "expired")
                val status = (fieldText(obj, "status") ?: "")
                    .lowercase()
                if (expiry > 0) return Info(
                    expiryMs = expiry, plan = plan,
                    refused = expired == "true" ||
                        status in setOf("expired",
                            "cancelled", "canceled"))
                if (obj === candidates.lastOrNull())
                    return Info(expiryMs = 0, plan = plan,
                        refused = expired == "true" ||
                            (active == "false"))
            }
        }
        // Unparseable shape: no expiry invented.
        return Info()
    }

    // ---- fetchers (blocking IO; call off UI thread) ----

    fun fetch(account: ProviderAccount): Info = try {
        when (account.providerId) {
            "nordvpn" -> fetchNord(account)
            "pia" -> fetchPia(account)
            "ipvanish" -> fetchIpVanish(account)
            "privatevpn" -> Info(
                noteFa = impossibleNoteFa("privatevpn"))
            else -> Info(noteFa = impossibleNoteFa(account.providerId))
        }
    } catch (e: Exception) {
        Info(noteFa = "گرفتن تاریخ انقضا نشد (${e.javaClass.simpleName})")
    }

    private fun fetchNord(account: ProviderAccount): Info {
        if (account.accessToken.isBlank())
            return Info(noteFa = impossibleNoteFa("nordvpn"))
        val r = ResilientFetch.request("GET",
            "https://api.nordvpn.com/v1/users/services",
            mapOf("Authorization" to
                basicAuth("token", account.accessToken.trim()),
                "Accept" to "application/json"))
        val body = r.text() ?: ""
        return when {
            r.ok -> parseNordServices(body).copy(authenticated = true)
            r.httpCode == 401 || r.httpCode == 403 -> Info(
                refused = false,
                noteFa = "توکن Nord قبول نشد؛ توکن جدید از " +
                    "Nord Account بگیر")
            else -> Info(noteFa = r.messageFa().ifBlank {
                "Nord جواب ${r.httpCode} داد" })
        }
    }

    private fun fetchPia(account: ProviderAccount): Info {
        // Official client flow: POST token, then account details.
        val tok = ResilientFetch.request("POST",
            "https://www.privateinternetaccess.com/api/client/v2/token",
            mapOf("Content-Type" to "application/json",
                "Accept" to "application/json"),
            ("{\"username\":\"${jsonEscape(account.username)}\"," +
                "\"password\":\"${jsonEscape(account.password)}\"}")
                .toByteArray(Charsets.UTF_8))
        val tokBody = tok.text() ?: ""
        if (!tok.ok) return Info(
            refused = tok.httpCode in listOf(401, 403),
            noteFa = if (tok.httpCode in listOf(401, 403))
                "PIA یوزر/پسورد رو رد کرد؛ ممکنه اکانت تموم شده باشه"
            else tok.messageFa().ifBlank {
                "PIA جواب ${tok.httpCode} داد" })
        val token = jsonField(tokBody, "token") ?: return Info(
            noteFa = "PIA توکن برنگردوند")
        // Token JWT may itself carry subscription expiry claims;
        // account endpoint is authoritative when it answers.
        val acc = ResilientFetch.request("GET",
            "https://www.privateinternetaccess.com/api/client/v2/account",
            mapOf("Authorization" to "Token $token",
                "Accept" to "application/json"))
        val accBody = acc.text() ?: ""
        if (acc.ok) {
            val info = parseGenericExpiry(accBody,
                listOf("plan", "plan_name", "subscription_plan"))
            if (info.found || info.plan.isNotBlank())
                return info.copy(authenticated = true)
        }
        val fromJwt = parsePiaJwt(token)
        return if (fromJwt.found)
            fromJwt.copy(authenticated = true)
        else Info(authenticated = true,
            noteFa = "PIA لاگین شد ولی تاریخ انقضا برنگردوند؛ " +
                "دستی وارد کن")
    }

    /** PIA token JWT payload claims (pure). */
    fun parsePiaJwt(token: String): Info {
        val parts = token.split('.')
        if (parts.size < 2) return Info()
        val payload = try {
            String(Base64.getUrlDecoder().decode(
                parts[1].padEnd((parts[1].length + 3) / 4 * 4, '=')),
                Charsets.UTF_8)
        } catch (e: Exception) { return Info() }
        return parseGenericExpiry(payload,
            listOf("plan", "plan_name", "subscription_plan"))
    }

    /** IPVanish refusal classifier (pure): ONLY 401 means the
     *  credentials were refused. A 200 carrying an error code,
     *  a 403 block, or any other answer must not mark the
     *  account expired/refused (Saeid's rule). */
    fun ipVanishRefused(httpCode: Int, body: String): Boolean =
        httpCode == 401

    private fun fetchIpVanish(account: ProviderAccount): Info {
        // Unofficial app login API (reverse-engineered, several
        // public implementations): login response itself carries
        // sub_end_epoch (subscription end) + account_type.
        val bodyJson = "{\"api_key\":" +
            "\"15cb936e6d19cd7db1d6f94b96017541\"," +
            "\"client\":\"Android-4.1.2.3\",\"os\":\"30\"," +
            "\"username\":\"${jsonEscape(account.username)}\"," +
            "\"password\":\"${jsonEscape(account.password)}\"," +
            "\"uuid\":\"${java.util.UUID.randomUUID()}\"}"
        val r = ResilientFetch.request("POST",
            "https://api.ipvanish.com/api/v3/login",
            mapOf("Content-Type" to "application/json",
                "Accept" to "application/json",
                "X-Client" to "ipvanish",
                "X-Platform" to "Android"),
            bodyJson.toByteArray(Charsets.UTF_8))
        val body = r.text() ?: ""
        val invalid = !r.ok || (jsonField(body, "code") != null &&
            jsonField(body, "account_type") == null)
        if (invalid) return Info(
            // 403 = temporary rate-limit/block, NOT a refused or
            // expired account; marking it refused stranded spares.
            refused = ipVanishRefused(r.httpCode, body),
            noteFa = if (r.httpCode == 403)
                "IPVanish موقتاً بلاک کرده (تلاش زیاد)؛ بعداً دوباره بزن"
            else if (r.httpCode == 401)
                "IPVanish یوزر/پسورد رو رد کرد؛ ممکنه اکانت تموم شده باشه"
            else if (jsonField(body, "code") != null)
                "IPVanish لاگین رو قبول نکرد ولی اکانت تموم‌شده حساب نشد؛ بعداً دوباره بزن"
            else r.messageFa().ifBlank {
                "IPVanish جواب ${r.httpCode} داد" })
        val info = parseGenericExpiry(body,
            listOf("account_type", "plan", "plan_name"))
        return if (info.found) info.copy(authenticated = true,
            plan = if (info.plan.isNotBlank())
                "IPVanish نوع ${info.plan}" else "IPVanish")
        else Info(plan = info.plan, authenticated = true,
            noteFa = "IPVanish لاگین شد ولی تاریخ انقضا تو جوابش " +
                "نبود؛ دستی وارد کن")
    }
}
