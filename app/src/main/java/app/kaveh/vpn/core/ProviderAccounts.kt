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
        else Math.floorDiv(expiryMs - nowMs, 86_400_000L)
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
        return if (a.id.isBlank() || a.providerId.isBlank()) null else a
    }

    fun serializeAll(list: List<ProviderAccount>): String =
        list.joinToString("\n") { serialize(it) }

    fun deserializeAll(text: String): List<ProviderAccount> =
        text.lineSequence().filter { it.isNotBlank() }
            .mapNotNull { deserialize(it) }.toList()

    /** Active account id per provider, persisted separately. */
    fun encodeActive(active: Map<String, String>): String =
        active.entries.joinToString("\n") { enc(it.key) + "\t" + enc(it.value) }

    fun decodeActive(text: String?): Map<String, String> =
        text.orEmpty().lineSequence().filter { it.contains('\t') }
            .associate {
                dec(it.substringBefore('\t')) to dec(it.substringAfter('\t'))
            }.filterKeys { it.isNotBlank() }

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
        accessToken: String = ""
    ): Pair<List<ProviderAccount>, Map<String, String>> {
        val user = username.trim()
        val existing = accounts.firstOrNull {
            it.providerId == providerId && it.username == user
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
            accessToken = accessToken.ifBlank { existing.accessToken })
        else ProviderAccount(
            id = "$providerId-${nowMs}-${user.hashCode().toUInt()}",
            providerId = providerId,
            label = label.ifBlank { user },
            username = user, password = password, addedAtMs = nowMs,
            accessToken = accessToken)
        val next = if (existing != null)
            accounts.map { if (it.id == existing.id) account else it }
        else accounts + account
        val nextActive = if (active[providerId] == null ||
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
     * configs (group == provider display name) that carry a
     * username/password. Returns updated list + changed count.
     * Configs of other providers/groups are untouched.
     */
    fun applyToConfigs(
        configs: List<ServerConfig>, providerGroup: String,
        account: ProviderAccount
    ): Pair<List<ServerConfig>, Int> {
        var changed = 0
        val next = configs.map { c ->
            if (c.group == providerGroup &&
                (c.params.containsKey("username") ||
                    c.params.containsKey("password"))) {
                changed++
                c.copy(params = c.params + mapOf(
                    "username" to account.username,
                    "password" to account.password))
            } else c
        }
        return next to changed
    }
}
