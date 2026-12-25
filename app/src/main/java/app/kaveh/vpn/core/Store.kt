package app.kaveh.vpn.core

import java.util.Base64

/**
 * Full config persistence (phase 2). Phase 1 stored only group+raw in
 * SharedPreferences, which lost manual SSTP/L2TP/OpenConnect configs
 * (raw="") and could not hold thousands of provider configs. Now every
 * field round-trips through one line per config in a file.
 * Format: tab-separated, free-text fields base64url-encoded.
 */
object ConfigStore {
    private fun enc(s: String): String =
        Base64.getUrlEncoder().withoutPadding()
            .encodeToString(s.toByteArray(Charsets.UTF_8))

    private fun dec(s: String): String = try {
        String(Base64.getUrlDecoder().decode(s), Charsets.UTF_8)
    } catch (e: Exception) { "" }

    fun serialize(c: ServerConfig): String {
        val params = c.params.entries.joinToString("&") {
            enc(it.key) + "=" + enc(it.value)
        }
        return listOf(
            enc(c.id), enc(c.name), c.protocol.name, enc(c.host),
            c.port.toString(), enc(c.group), enc(c.city),
            enc(c.countryCode), enc(c.raw), enc(params),
            c.pingMs?.toString() ?: "", c.speedMbps?.toString() ?: "",
            c.testLevel.name, if (c.isWarpGenerated) "1" else "0",
            c.usedBytes.toString(), c.avgSpeedMbps?.toString() ?: "",
            c.sessions.toString(),
            // Column 18 (alive verdict); older stores have
            // 17 columns and read back as alive=null.
            when (c.alive) { true -> "1"; false -> "0"; null -> "" }
        ).joinToString("\t")
    }

    fun deserialize(line: String): ServerConfig? {
        val f = line.split('\t')
        if (f.size < 17) return null
        val params = dec(f[9]).split('&').filter { it.contains('=') }
            .associate {
                dec(it.substringBefore('=')) to dec(it.substringAfter('='))
            }.filterKeys { it.isNotBlank() }
        // Corrupt-line validation: a blank id/host or an
        // out-of-range port is not a usable config; dropping
        // the line beats resurrecting a broken card (and a
        // NaN/negative stat must never reach the UI/sort).
        val id = dec(f[0]); val host = dec(f[3])
        val port = f[4].toIntOrNull()
        if (id.isBlank() || host.isBlank() ||
            port == null || port !in 1..65535) return null
        fun cleanDouble(raw: String): Double? =
            raw.toDoubleOrNull()?.takeIf { it.isFinite() && it >= 0 }
        val cc = dec(f[7]).uppercase()
        return ServerConfig(
            id = id, name = dec(f[1]),
            protocol = try { Protocol.valueOf(f[2]) }
                catch (e: Exception) { Protocol.UNKNOWN },
            host = host, port = port,
            group = dec(f[5]), city = dec(f[6]),
            countryCode = if (cc.length == 2 &&
                cc.all { it in 'A'..'Z' }) cc else "",
            raw = dec(f[8]), params = params,
            pingMs = f[10].toLongOrNull()?.takeIf { it >= 0 },
            speedMbps = cleanDouble(f[11]),
            // Legacy: Xray real-delay results were stored
            // as HANDSHAKE; they are real traffic, so the
            // «واقعی» label needs FULL_CONNECTION.
            testLevel = (try { TestLevel.valueOf(f[12]) }
                catch (e: Exception) { TestLevel.NONE })
                .let { lvl ->
                    val proto = try {
                        Protocol.valueOf(f[2]) }
                        catch (e: Exception) {
                            Protocol.UNKNOWN }
                    if (lvl == TestLevel.HANDSHAKE &&
                        (f[10].toLongOrNull() ?: 0) > 0 &&
                        RealDelay.isRealDelayProtocol(proto))
                        TestLevel.FULL_CONNECTION else lvl },
            isWarpGenerated = f[13] == "1",
            usedBytes = (f[14].toLongOrNull() ?: 0).coerceAtLeast(0),
            avgSpeedMbps = cleanDouble(f[15]),
            sessions = (f[16].toIntOrNull() ?: 0).coerceAtLeast(0),
            alive = when (f.getOrNull(17)) {
                "1" -> true; "0" -> false; else -> null }
        )
    }

    fun serializeAll(list: List<ServerConfig>): String =
        list.joinToString("\n") { serialize(it) }

    /** Storage packing: thousands of provider configs (Nord!)
     *  repeat the same .ovpn CA/key text per config, so the
     *  serialized store was tens of MB rewritten on every save.
     *  GZIP before encryption collapses that repetition; the
     *  marker keeps legacy uncompressed stores readable. */
    private const val GZ_PREFIX = "KAVEHGZ1:"

    fun packForStorage(list: List<ServerConfig>): String {
        val raw = serializeAll(list).toByteArray(Charsets.UTF_8)
        val out = java.io.ByteArrayOutputStream()
        // Best-speed: saves happen on ping/import updates, and
        // level 1 already collapses the repeated CA text ~10x.
        val gz = object : java.util.zip.GZIPOutputStream(out) {
            init { def.setLevel(java.util.zip.Deflater.BEST_SPEED) }
        }
        gz.use { it.write(raw) }
        return GZ_PREFIX + Base64.getEncoder()
            .encodeToString(out.toByteArray())
    }

    /** Decompressed storage cap: a corrupt/tampered gzip
     *  payload must not expand unbounded in memory. */
    const val MAX_STORAGE_PLAIN_BYTES = 64 * 1024 * 1024

    fun unpackFromStorage(
            text: String,
            maxPlainBytes: Int = MAX_STORAGE_PLAIN_BYTES):
            List<ServerConfig> {
        if (!text.startsWith(GZ_PREFIX))
            return deserializeAll(text)
        val gz = Base64.getDecoder()
            .decode(text.removePrefix(GZ_PREFIX).trim())
        val out = java.io.ByteArrayOutputStream()
        val buf = ByteArray(64 * 1024)
        java.util.zip.GZIPInputStream(gz.inputStream())
            .use { input ->
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    if (out.size() + n > maxPlainBytes)
                        throw IllegalArgumentException(
                            "config storage too large")
                    out.write(buf, 0, n)
                }
            }
        return deserializeAll(
            out.toString(Charsets.UTF_8.name()))
    }

    fun deserializeAll(text: String): List<ServerConfig> =
        deserializeAllWithReport(text).configs

    data class ParseReport(val configs: List<ServerConfig>,
                           val badLines: Int)

    /** Same as [deserializeAll] but counts corrupt lines, so a
     *  backup restore can say how many lines were dropped
     *  instead of silently importing a subset. */
    fun deserializeAllWithReport(text: String): ParseReport {
        var bad = 0
        val configs = text.lineSequence()
            .filter { it.isNotBlank() }
            .mapNotNull { line ->
                deserialize(line).also { if (it == null) bad++ } }
            .distinctBy { it.id to it.group }.toList()
        return ParseReport(configs, bad)
    }
}

/** Emoji flag from ISO country code (complete flags, never placeholders).
 *  Iran is special-cased in UI with the Lion & Sun asset. */
object Flags {
    fun emoji(countryCode: String): String {
        // UK is not an ISO code (PIA/TorGuard publish it);
        // the flag is GB. Same for the other common aliases.
        val cc = when (countryCode.uppercase()) {
            "UK" -> "GB"; "EL" -> "GR"; "TP" -> "TL"
            else -> countryCode.uppercase()
        }
        if (cc.length != 2 || !cc.all { it in 'A'..'Z' }) return ""
        return cc.map { Character.toChars(0x1F1E6 + (it - 'A')) }
            .joinToString("") { String(it) }
    }
}

/** Merge incoming configs into the existing list by id.
 *  Re-importing a provider with a different account produces the
 *  same ids with new credentials — the new copy must WIN (old
 *  dedupe-by-id silently kept the old credentials), while stats
 *  recorded against the config (ping/speed/usage) survive. */
object ConfigMerge {
    data class Result(val configs: List<ServerConfig>,
                      val added: Int, val updated: Int)

    fun merge(existing: List<ServerConfig>,
              incoming: List<ServerConfig>): Result {
        // Identity includes group: a subscription copy must
        // not steal/delete the user's manual copy of the
        // same link (same id, different group).
        val byId = existing.associateBy { it.id to it.group }
            .toMutableMap()
        var added = 0; var updated = 0
        for (cfg in incoming.distinctBy { it.id to it.group }) {
            val old = byId[cfg.id to cfg.group]
            if (old == null) {
                byId[cfg.id to cfg.group] = cfg; added++
            }
            else {
                // A verdict measured with the OLD credentials
                // must not ride onto new ones (provider account
                // switch / subscription credential rotation):
                // the card showed the old account's ping and
                // best-picker connected with the dead new one.
                // Identity = everything that decides the dial;
                // name/group/city changes keep the verdict.
                fun identity(c: ServerConfig) = listOf(
                    c.protocol.name, c.host.lowercase(),
                    c.port.toString(),
                    // Fragment is only the display name; a
                    // provider renaming nodes must not wipe
                    // every ping.
                    // Multiline profile: '#' starts comment
                    // lines, not a fragment; a credential
                    // change after the first '#' must count.
                    if ('\n' in c.raw) c.raw
                    else c.raw.substringBefore('#'),
                    c.params.filterKeys {
                        it != "test_error" &&
                            it != "last_tested_ms" }
                        .entries.sortedBy { it.key }
                        .joinToString("\n") {
                            "${it.key}=${it.value}" })
                val dialChanged = identity(old) != identity(cfg)
                if (dialChanged || old.name != cfg.name ||
                    old.group != cfg.group ||
                    old.city != cfg.city ||
                    old.countryCode != cfg.countryCode)
                    updated++
                // Keep the old test verdict WITH its timestamp:
                // preserving pingMs but dropping last_tested_ms
                // made a fresh ping look stale forever. A kept
                // test_error wins over a kept ping (coherent
                // card: error shown, not a stale number).
                val keepVerdict = cfg.pingMs == null &&
                    cfg.alive == null && !dialChanged
                val oldError = old.params["test_error"]
                var mergedParams = cfg.params
                if (keepVerdict && oldError != null)
                    mergedParams = mergedParams +
                        ("test_error" to oldError)
                if (keepVerdict &&
                    mergedParams["last_tested_ms"] == null)
                    old.params["last_tested_ms"]?.let {
                        mergedParams = mergedParams +
                            ("last_tested_ms" to it) }
                byId[cfg.id to cfg.group] = cfg.copy(
                    params = mergedParams,
                    pingMs = cfg.pingMs ?: if (
                        dialChanged ||
                        mergedParams["test_error"] != null)
                        null else old.pingMs,
                    speedMbps = cfg.speedMbps ?:
                        if (dialChanged) null else old.speedMbps,
                    testLevel = if (cfg.testLevel != TestLevel.NONE)
                        cfg.testLevel
                        else if (dialChanged) TestLevel.NONE
                        else old.testLevel,
                    alive = cfg.alive ?: if (
                        dialChanged ||
                        mergedParams["test_error"] != null)
                        if (mergedParams["test_error"] != null &&
                            !dialChanged) false else null
                        else old.alive,
                    usedBytes = old.usedBytes,
                    avgSpeedMbps = if (dialChanged) null
                        else old.avgSpeedMbps,
                    sessions = old.sessions)
            }
        }
        // Keep existing order, append genuinely new at the end.
        val existingKeys = existing.map { it.id to it.group }.toSet()
        val merged = existing.map { byId[it.id to it.group] ?: it } +
            incoming.distinctBy { it.id to it.group }
                .filter { (it.id to it.group) !in existingKeys }
                .map { byId[it.id to it.group] ?: it }
        return Result(merged.distinctBy { it.id to it.group },
            added, updated)
    }
}
