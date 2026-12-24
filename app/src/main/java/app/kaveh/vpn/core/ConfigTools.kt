package app.kaveh.vpn.core

import java.security.MessageDigest

/**
 * Small list utilities (patterns Saeid approved from other
 * clients' menus, implemented from scratch):
 * duplicate cleanup, sort by test result, clipboard export.
 */
object ConfigTools {

    /**
     * Identity for duplicate detection: same protocol, host,
     * port, transport and username AND the same credential
     * material. The credential identity is a SHA-256 hash of
     * the raw link/profile (fragment/name stripped) plus all
     * params, so two configs on the same server with a
     * different UUID/password/key are NOT duplicates and are
     * never deleted as such.
     */
    fun dedupeKey(c: ServerConfig): String {
        // Link fragment is only the display name; an
        // OpenVPN/WireGuard profile body is identity whole
        // (an early comment must not hide a different CA).
        val rawTrim = c.raw.trim()
        val rawIdentity = if ('\n' in rawTrim) rawTrim
            else rawTrim.substringBefore('#')
        // Volatile metadata is not identity: after a test
        // sweep one copy carries test_error/last_tested_ms
        // and its twin does not, and dedupe silently kept
        // both. Same for VPN Gate reported numbers.
        val paramsIdentity = c.params.entries
            .filter { (k, _) ->
                k != "test_error" && k != "last_tested_ms" &&
                    k != "snapshot" && !k.startsWith("gate_") }
            .sortedBy { it.key }
            .joinToString("\n") { "${it.key}=${it.value}" }
        val digest = MessageDigest.getInstance("SHA-256")
            .digest((rawIdentity + "\n" + paramsIdentity)
                .toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }
        return listOf(c.group, c.protocol.name, c.host.lowercase(),
            c.port.toString(),
            (c.params["transport"] ?: "").lowercase(),
            (c.params["username"] ?: "").lowercase(),
            digest).joinToString("|")
    }

    /** Keep the copy with the best (lowest) ping; untested copies
     *  lose to tested ones. Returns kept list + removed count. */
    fun dedupe(configs: List<ServerConfig>):
            Pair<List<ServerConfig>, Int> {
        // Keep the best OBJECT itself (with its own ping /
        // stats), in the order the kept copies appeared.
        // Filtering the input by kept ids returned the FIRST
        // copy sharing an id, silently discarding the best
        // copy's ping when duplicates shared an id.
        val best = LinkedHashMap<String,
            Pair<Int, ServerConfig>>()
        // Rank: alive < untested < dead (test_error), then
        // lowest ping. A verdict >24h fresher than the
        // other's wins outright — a stale alive ping must
        // not hide today's failure (and vice versa).
        fun category(c: ServerConfig) = when {
            c.params["test_error"] != null -> 3
            c.pingMs != null -> 0
            c.alive == true -> 1
            else -> 2
        }
        fun testedAt(c: ServerConfig) =
            c.params["last_tested_ms"]?.toLongOrNull() ?: 0L
        fun better(a: ServerConfig, b: ServerConfig): Boolean {
            val ta = testedAt(a); val tb = testedAt(b)
            if (ta > 0 && tb > 0 &&
                kotlin.math.abs(ta - tb) > 86_400_000L)
                return ta > tb
            if (category(a) != category(b))
                return category(a) < category(b)
            val pa = a.pingMs ?: Long.MAX_VALUE
            val pb = b.pingMs ?: Long.MAX_VALUE
            if (pa != pb) return pa < pb
            if (ta != tb) return ta > tb
            return (a.speedMbps ?: 0.0) > (b.speedMbps ?: 0.0)
        }
        for ((index, c) in configs.withIndex()) {
            val k = dedupeKey(c)
            val cur = best[k]
            if (cur == null) { best[k] = index to c; continue }
            val winner = if (better(c, cur.second)) c
                else cur.second
            val loser = if (winner === c) cur.second else c
            // Usage stats are cumulative history, not a
            // verdict: never discard the larger counters.
            val merged = if (loser.usedBytes <=
                    winner.usedBytes &&
                    loser.sessions <= winner.sessions) winner
                else winner.copy(
                    usedBytes = maxOf(winner.usedBytes,
                        loser.usedBytes),
                    sessions = maxOf(winner.sessions,
                        loser.sessions))
            best[k] = (if (winner === c) index
                else cur.first) to merged
        }
        val kept = best.values.sortedBy { it.first }
            .map { it.second }
        return kept to (configs.size - kept.size)
    }

    /** Lowest ping first; untested/dead (null ping) last. Stable
     *  for equal pings so the list does not jump around. */
    fun sortByPing(configs: List<ServerConfig>):
            List<ServerConfig> =
        // Dead (test_error) last even with a stale ping:
        // it used to rank among the alive by that ping.
        configs.sortedWith(compareBy(
            { it.params["test_error"] != null },
            { it.pingMs == null && it.alive != true },
            { it.pingMs == null },
            { it.pingMs ?: Long.MAX_VALUE }))

    /**
     * Clipboard export text: name / protocol / host / port only,
     * one line per config. Raw share links are NEVER exported:
     * they embed UUIDs/passwords/keys, and the UI promises the
     * password is not copied. Returns text + (exported,
     * redacted) counts; every exported line is redacted, so
     * both counts equal the number of configs.
     */
    fun exportText(configs: List<ServerConfig>):
            Triple<String, Int, Int> {
        val sb = StringBuilder()
        for (c in configs) {
            val name = c.name.replace(Regex("\\s+"), " ").trim()
            val host = c.host.replace(Regex("\\s+"), "")
            sb.appendLine("# $name ${c.displayProtocolLabel} " +
                "$host:${c.port}")
        }
        return Triple(sb.toString().trim(),
            configs.size, configs.size)
    }
}
