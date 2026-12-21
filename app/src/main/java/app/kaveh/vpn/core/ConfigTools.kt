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
        val rawIdentity = c.raw.trim().substringBefore('#')
        val paramsIdentity = c.params.entries
            .sortedBy { it.key }
            .joinToString("\n") { "${it.key}=${it.value}" }
        val digest = MessageDigest.getInstance("SHA-256")
            .digest((rawIdentity + "\n" + paramsIdentity)
                .toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }
        return listOf(c.protocol.name, c.host.lowercase(),
            c.port.toString(),
            (c.params["transport"] ?: "").lowercase(),
            (c.params["username"] ?: "").lowercase(),
            digest).joinToString("|")
    }

    /** Keep the copy with the best (lowest) ping; untested copies
     *  lose to tested ones. Returns kept list + removed count. */
    fun dedupe(configs: List<ServerConfig>):
            Pair<List<ServerConfig>, Int> {
        val best = LinkedHashMap<String, ServerConfig>()
        for (c in configs) {
            val k = dedupeKey(c)
            val cur = best[k]
            if (cur == null) { best[k] = c; continue }
            val curPing = cur.pingMs ?: Long.MAX_VALUE
            val newPing = c.pingMs ?: Long.MAX_VALUE
            if (newPing < curPing) best[k] = c
        }
        val keptIds = best.values.map { it.id }.toSet()
        // Preserve original order of the kept copies.
        val kept = configs.filter { it.id in keptIds }
            .distinctBy { it.id }
        return kept to (configs.size - kept.size)
    }

    /** Lowest ping first; untested/dead (null ping) last. Stable
     *  for equal pings so the list does not jump around. */
    fun sortByPing(configs: List<ServerConfig>): List<ServerConfig> =
        configs.sortedWith(compareBy(
            { it.pingMs == null }, { it.pingMs ?: Long.MAX_VALUE }))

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
