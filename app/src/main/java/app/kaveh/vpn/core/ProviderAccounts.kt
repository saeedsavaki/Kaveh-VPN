package app.kaveh.vpn.core

import java.util.Base64

/**
 * Multi-account roster per provider (own design).
 *
 * Before this, credentials were baked into every imported config and
 * nowhere else: a second account meant retyping and re-importing the
 * whole server list, and switching back meant doing it again. Now an
 * account is stored once, one per provider is active, spares wait
 * their turn, and switching rewrites username/password on that
 * provider's already-imported configs — no refetch, no retyping.
 *
 * Storage note: fields here are base64url encoded only to
 * survive the line format; the serialized roster itself is
 * stored AES-256-GCM encrypted with an Android Keystore key
 * (SecureConfigStore, same as the config file; app-private
 * storage, allowBackup=false). Legacy plaintext is read once
 * and rewritten encrypted.
 */
data class ProviderAccount(
    val id: String,
    val providerId: String,
    val label: String,
    val username: String,
    val password: String,
    val addedAtMs: Long = 0,
    /** "ok" | "refused" (expired/rejected) | "" unknown. */
    val health: String = "",
    /** Real expiry from provider (or manual entry), epoch ms. */
    val expiryMs: Long = 0,
    val plan: String = "",
    /** "service" | "manual" | "" unknown. */
    val expirySource: String = "",
    val expiryCheckedMs: Long = 0,
    /** Nord access token (optional, expiry lookup only). */
    val accessToken: String = ""
) {
    fun remainingDays(nowMs: Long): Long? =
        if (expiryMs <= 0) null
        else {
            // Ceil: 12h left = 1 day, expiry day itself
            // (timestamp at midnight, now afternoon) = 0,
            // not -1 "finished" on the final day.
            val diff = expiryMs - nowMs
            if (diff >= 0) (diff + 86_399_999L) / 86_400_000L
            else -((-diff) / 86_400_000L)
        }
    fun isExpired(nowMs: Long): Boolean =
        health == "refused" || (expiryMs > 0 && expiryMs <= nowMs)
}

object ProviderAccounts {
    private fun enc(s: String): String =
        Base64.getUrlEncoder().withoutPadding()
            .encodeToString(s.toByteArray(Charsets.UTF_8))

    private fun dec(s: String): String = try {
        String(Base64.getUrlDecoder().decode(s), Charsets.UTF_8)
    } catch (e: Exception) { "" }

    private fun decOrNull(s: String): String? = try {
        String(Base64.getUrlDecoder().decode(s), Charsets.UTF_8)
    } catch (e: Exception) { null }

    fun serialize(a: ProviderAccount): String = listOf(
        enc(a.id), enc(a.providerId), enc(a.label), enc(a.username),
        enc(a.password), a.addedAtMs.toString(), enc(a.health),
        a.expiryMs.toString(), enc(a.plan), enc(a.expirySource),
        a.expiryCheckedMs.toString(), enc(a.accessToken)
    ).joinToString("\t")

    fun deserialize(line: String): ProviderAccount? {
        val f = line.split('\t')
        if (f.size < 7) return null
        val a = ProviderAccount(
            id = dec(f[0]), providerId = dec(f[1]), label = dec(f[2]),
            username = dec(f[3]), password = dec(f[4]),
            addedAtMs = f[5].toLongOrNull() ?: 0, health = dec(f[6]),
            expiryMs = f.getOrNull(7)?.toLongOrNull() ?: 0,
            plan = dec(f.getOrNull(8) ?: ""),
            expirySource = dec(f.getOrNull(9) ?: ""),
            expiryCheckedMs = f.getOrNull(10)?.toLongOrNull() ?: 0,
            accessToken = dec(f.getOrNull(11) ?: ""))
        // A corrupt password field decoding to empty must
        // not become a valid account with a blank password.
        if (f[4].isNotBlank() && decOrNull(f[4]).isNullOrEmpty())
            return null
        if (a.id.isBlank() || a.providerId.isBlank() ||
            a.username.isBlank() || a.password.isBlank())
            return null
        return a.copy(
            health = if (a.health in setOf("ok", "refused"))
                a.health else "",
            expiryMs = a.expiryMs.coerceAtLeast(0),
            addedAtMs = a.addedAtMs.coerceAtLeast(0),
            expiryCheckedMs = a.expiryCheckedMs.coerceAtLeast(0))
    }

    fun serializeAll(list: List<ProviderAccount>): String =
        list.joinToString("\n") { serialize(it) }

    fun deserializeAll(text: String): List<ProviderAccount> =
        text.lineSequence().filter { it.isNotBlank() }
            .mapNotNull { deserialize(it) }
            // A duplicated storage line must not become two
            // roster rows sharing one id (remove/upsert then
            // hit both). First occurrence wins.
            .distinctBy { it.id }
            .distinctBy { it.providerId to
                it.username.trim().lowercase() }
            .toList()

    /** Active account id per provider, persisted separately. */
    fun encodeActive(active: Map<String, String>): String =
        active.entries.joinToString("\n") { enc(it.key) + "\t" + enc(it.value) }

    fun decodeActive(text: String?): Map<String, String> =
        text.orEmpty().lineSequence().filter { it.contains('\t') }
            .associate {
                dec(it.substringBefore('\t')) to dec(it.substringAfter('\t'))
            }.filter { it.key.isNotBlank() && it.value.isNotBlank() }

    /**
     * Add or refresh an account. Same provider+username = same
     * account (password/label updated, health reset). A new account
     * becomes active only when the provider has no active one yet;
     * later ones wait as spares.
     */
    fun upsert(
        accounts: List<ProviderAccount>,
        active: Map<String, String>,
        providerId: String, label: String,
        username: String, password: String, nowMs: Long,
        accessToken: String = "",
        /** Importing with this account makes it the active
         *  one, so imported configs and the active account
         *  never disagree. Plain save-for-later keeps the
         *  current active account. */
        activate: Boolean = false
    ): Pair<List<ProviderAccount>, Map<String, String>> {
        val user = username.trim()
        // Username identity is case-insensitive (emails):
        // "Alice@x" and "alice@x" are one account, not two
        // roster rows fighting over the active slot.
        val existing = accounts.firstOrNull {
            it.providerId == providerId &&
                it.username.trim().equals(user, ignoreCase = true)
        }
        val account = if (existing != null) existing.copy(
            label = label.ifBlank { existing.label },
            password = password, health = "",
            // Renewal: a stale (already-past) expiry must not keep
            // marking the renewed account expired until the next
            // service refresh. A future expiry is kept.
            expiryMs = if (existing.expiryMs in 1..nowMs) 0
                else existing.expiryMs,
            plan = if (existing.expiryMs in 1..nowMs) ""
                else existing.plan,
            expirySource = if (existing.expiryMs in 1..nowMs) ""
                else existing.expirySource,
            expiryCheckedMs = if (existing.expiryMs in 1..nowMs) 0
                else existing.expiryCheckedMs,
            // The token field is authoritative: clearing it
            // in the form really clears the stored token
            // (it used to be impossible to remove).
            accessToken = accessToken.trim())
        else ProviderAccount(
            // Random suffix: same-ms upserts of different
            // users collided on provider+ms+hash alone.
            id = "$providerId-${nowMs}-" +
                "${user.hashCode().toUInt()}-" +
                java.util.UUID.randomUUID().toString()
                    .take(8),
            providerId = providerId,
            label = label.trim().ifBlank { user },
            username = user, password = password, addedAtMs = nowMs,
            accessToken = accessToken.trim())
        val next = if (existing != null)
            accounts.map { if (it.id == existing.id) account else it }
        else accounts + account
        val nextActive = if (activate ||
            active[providerId] == null ||
            next.none { it.id == active[providerId] })
            active + (providerId to account.id) else active
        return next to nextActive
    }

    /**
     * Remove; if it was active, the oldest usable spare takes
     * over. Refused/expired spares are skipped: activating one
     * would silently rewrite every imported config to dead
     * credentials. If no usable spare exists, the provider is
     * left with no active account.
     */
    fun remove(
        accounts: List<ProviderAccount>,
        active: Map<String, String>, accountId: String,
        nowMs: Long = System.currentTimeMillis()
    ): Pair<List<ProviderAccount>, Map<String, String>> {
        val gone = accounts.firstOrNull { it.id == accountId }
            ?: return accounts to active
        val next = accounts.filter { it.id != accountId }
        var nextActive = active
        if (active[gone.providerId] == accountId) {
            val spare = next.firstOrNull {
                it.providerId == gone.providerId && !it.isExpired(nowMs) }
            nextActive = if (spare != null)
                active + (gone.providerId to spare.id)
            else active - gone.providerId
        }
        return next to nextActive
    }

    fun applyExpiry(
        accounts: List<ProviderAccount>, accountId: String,
        expiryMs: Long, plan: String, source: String,
        checkedMs: Long, refused: Boolean = false,
        /** Service login succeeded even if no date came back:
         *  a previous "refused" health must clear. */
        authenticated: Boolean = false
    ): List<ProviderAccount> = accounts.map {
        if (it.id == accountId) it.copy(
            // Authenticated but no date + old date already past =
            // renewed account; drop the stale expiry.
            expiryMs = when {
                expiryMs > 0 -> expiryMs
                authenticated && it.expiryMs in 1..checkedMs -> 0
                else -> it.expiryMs
            },
            plan = plan.ifBlank {
                if (authenticated && expiryMs <= 0 &&
                    it.expiryMs in 1..checkedMs) "" else it.plan },
            expirySource = source, expiryCheckedMs = checkedMs,
            health = when {
                refused || (expiryMs > 0 && expiryMs <= checkedMs) ->
                    "refused"
                expiryMs > checkedMs -> "ok"
                authenticated -> "ok"
                else -> it.health
            }) else it
    }

    fun markHealth(
        accounts: List<ProviderAccount>, accountId: String, health: String
    ): List<ProviderAccount> = accounts.map {
        if (it.id == accountId) it.copy(health = health) else it
    }

    /** Spares for a provider, in the order added, skipping
     *  refused/expired ones. */
    fun spares(
        accounts: List<ProviderAccount>,
        active: Map<String, String>, providerId: String,
        nowMs: Long = System.currentTimeMillis()
    ): List<ProviderAccount> = accounts.filter {
        it.providerId == providerId && it.id != active[providerId] &&
            !it.isExpired(nowMs)
    }

    /**
     * Switch: rewrite credentials on this provider's imported
     * configs that carry a username/password. Matching is by
     * the provider id stamped in params at import time, NOT
     * the group name (a renamed/shared group must not rewrite
     * another provider's configs); legacy configs without the
     * stamp fall back to the group name. Returns updated list
     * + changed count.
     */
    fun applyToConfigs(
        configs: List<ServerConfig>, providerGroup: String,
        account: ProviderAccount
    ): Pair<List<ServerConfig>, Int> {
        var changed = 0
        val next = configs.map { c ->
            val stamped = c.params["provider_id"]
            val mine = if (!stamped.isNullOrBlank())
                stamped == account.providerId
            else c.group == providerGroup
            // Credentials may live only in the raw link /
            // profile (userinfo, auth-user-pass) with no
            // username/password params: those configs were
            // skipped and kept dialing the old account.
            val rawCreds = c.raw.contains("://") &&
                Regex("://[^/@\\s]+@").containsMatchIn(c.raw) ||
                c.raw.lineSequence().any {
                    it.trim().startsWith("auth-user-pass") }
            if (mine &&
                (c.params.containsKey("username") ||
                    c.params.containsKey("password") ||
                    rawCreds)) {
                fun pct(v: String) = java.net.URLEncoder
                    .encode(v, "UTF-8").replace("+", "%20")
                val rawSame = !rawCreds || c.raw.contains(
                    "://" + pct(account.username) + ":" +
                        pct(account.password) + "@")
                val sameCreds =
                    c.params["username"] == account.username &&
                    c.params["password"] == account.password &&
                    rawSame
                if (!sameCreds) changed++
                // New credentials = old ping/verdict is void.
                val cleaned = if (sameCreds) c.params
                    else c.params - "test_error" -
                        "last_tested_ms"
                val newRaw = if (sameCreds) c.raw else
                    Regex("(://)[^/@\\s]+@").replace(c.raw) {
                        it.groupValues[1] +
                            pct(account.username) + ":" +
                            pct(account.password) + "@" }
                c.copy(
                    raw = newRaw,
                    pingMs = if (sameCreds) c.pingMs else null,
                    speedMbps = if (sameCreds) c.speedMbps
                        else null,
                    params = cleaned + mapOf(
                        "username" to account.username,
                        "password" to account.password,
                        "provider_id" to account.providerId))
            } else c
        }
        return next to changed
    }

    /**
     * If the active account of [providerId] is expired/refused
     * and a healthy spare exists, switch to it. Returns the
     * new active map + the spare switched to (null = no
     * switch). Used by the automatic expiry check; there is
     * no manual "finished" button anymore.
     */
    fun autoSwitchIfActiveDead(
        accounts: List<ProviderAccount>,
        active: Map<String, String>, providerId: String,
        nowMs: Long = System.currentTimeMillis()
    ): Pair<Map<String, String>, ProviderAccount?> {
        val current = accounts.firstOrNull {
            it.id == active[providerId] &&
                it.providerId == providerId } ?: return active to null
        if (!current.isExpired(nowMs)) return active to null
        val spare = spares(accounts, active, providerId, nowMs)
            .firstOrNull() ?: return active to null
        return (active + (providerId to spare.id)) to spare
    }
}
