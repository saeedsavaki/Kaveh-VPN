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
                return f.parse(s)?.time ?: continue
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

    /** Nord GET /v1/users/services: array, may include expired
     *  services; pick the service with the latest expiry and
     *  take the plan name from THAT service object (the first
     *  name in the array may belong to an expired/other plan). */
    fun parseNordServices(json: String): Info {
        // Split into top-level objects (brace counting that
        // respects strings/escapes) so each expires_at stays
        // paired with the name in its own object.
        val objects = mutableListOf<String>()
        var depth = 0; var inStr = false; var esc = false
        var objStart = -1
        for (i in json.indices) {
            val ch = json[i]
            if (inStr) {
                if (esc) esc = false
                else if (ch == '\\') esc = true
                else if (ch == '"') inStr = false
                continue
            }
            when (ch) {
                '"' -> inStr = true
                '{' -> { if (depth == 0) objStart = i; depth++ }
                '}' -> {
                    if (depth > 0) depth--
                    if (depth == 0 && objStart >= 0) {
                        objects += json.substring(objStart, i + 1)
                        objStart = -1
                    }
                }
            }
        }
        var bestExpiry = 0L; var bestPlan = ""
        for (obj in objects) {
            val expiry = Regex(
                "\"expires_at\"\\s*:\\s*\"([^\"]+)\"")
                .find(obj)?.let { parseDateMs(it.groupValues[1]) }
                ?: 0L
            if (expiry <= bestExpiry) continue
            bestExpiry = expiry
            bestPlan = Regex("\"name\"\\s*:\\s*\"([^\"]+)\"")
                .findAll(obj).map { it.groupValues[1] }
                .firstOrNull { it.contains("Nord", true) ||
                    it.contains("VPN", true) } ?: ""
        }
        if (bestExpiry <= 0L) return Info(
            noteFa = "Nord سرویس فعالی با تاریخ انقضا برنگردوند")
        return Info(expiryMs = bestExpiry,
            plan = bestPlan.ifBlank { "NordVPN" })
    }

    /** Generic expiry fields used by PIA/IPVanish APIs. */
    fun parseGenericExpiry(json: String, planKeys: List<String>): Info {
        val expiry = parseDateMs(jsonField(json,
            "expires_at", "expiry_date", "expiration_date",
            "expires", "expiry", "expire_date", "end_date",
            "subscription_expiry", "valid_until", "renewal_date",
            "expiration_time", "sub_end_epoch",
            "next_due_date", "due_date"))
        val plan = jsonField(json, *planKeys.toTypedArray()) ?: ""
        val active = jsonField(json, "active", "is_active",
            "subscription_active")
        val expired = jsonField(json, "expired")
        return Info(expiryMs = expiry, plan = plan,
            refused = expired == "true" ||
                (active == "false" && expiry == 0L))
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

    /** IPVanish refusal classifier (pure): 401 / error code =
     *  credentials refused; 403 = temporary block, not refused. */
    fun ipVanishRefused(httpCode: Int, body: String): Boolean =
        httpCode == 401 ||
            (httpCode != 403 && jsonField(body, "code") != null &&
                jsonField(body, "account_type") == null)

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
            else if (r.httpCode == 401 ||
                jsonField(body, "code") != null)
                "IPVanish یوزر/پسورد رو رد کرد؛ ممکنه اکانت تموم شده باشه"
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
