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
            c.sessions.toString()
        ).joinToString("\t")
    }

    fun deserialize(line: String): ServerConfig? {
        val f = line.split('\t')
        if (f.size < 17) return null
        val params = dec(f[9]).split('&').filter { it.contains('=') }
            .associate {
                dec(it.substringBefore('=')) to dec(it.substringAfter('='))
            }
        return ServerConfig(
            id = dec(f[0]), name = dec(f[1]),
            protocol = try { Protocol.valueOf(f[2]) }
                catch (e: Exception) { Protocol.UNKNOWN },
            host = dec(f[3]), port = f[4].toIntOrNull() ?: 443,
            group = dec(f[5]), city = dec(f[6]), countryCode = dec(f[7]),
            raw = dec(f[8]), params = params,
            pingMs = f[10].toLongOrNull(),
            speedMbps = f[11].toDoubleOrNull(),
            testLevel = try { TestLevel.valueOf(f[12]) }
                catch (e: Exception) { TestLevel.NONE },
            isWarpGenerated = f[13] == "1",
            usedBytes = f[14].toLongOrNull() ?: 0,
            avgSpeedMbps = f[15].toDoubleOrNull(),
            sessions = f[16].toIntOrNull() ?: 0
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

    fun unpackFromStorage(text: String): List<ServerConfig> {
        if (!text.startsWith(GZ_PREFIX))
            return deserializeAll(text)
        val gz = Base64.getDecoder()
            .decode(text.removePrefix(GZ_PREFIX).trim())
        val plain = java.util.zip.GZIPInputStream(
            gz.inputStream()).readBytes()
            .toString(Charsets.UTF_8)
        return deserializeAll(plain)
    }

    fun deserializeAll(text: String): List<ServerConfig> =
        text.lineSequence().filter { it.isNotBlank() }
            .mapNotNull { deserialize(it) }
            .distinctBy { it.id }.toList()
}

/** Emoji flag from ISO country code (complete flags, never placeholders).
 *  Iran is special-cased in UI with the Lion & Sun asset. */
object Flags {
    fun emoji(countryCode: String): String {
        val cc = countryCode.uppercase()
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
        val byId = existing.associateBy { it.id }.toMutableMap()
        var added = 0; var updated = 0
        for (cfg in incoming.distinctBy { it.id }) {
            val old = byId[cfg.id]
            if (old == null) { byId[cfg.id] = cfg; added++ }
            else {
                byId[cfg.id] = cfg.copy(
                    pingMs = cfg.pingMs ?: old.pingMs,
                    speedMbps = cfg.speedMbps ?: old.speedMbps,
                    testLevel = if (cfg.testLevel != TestLevel.NONE)
                        cfg.testLevel else old.testLevel,
                    usedBytes = old.usedBytes,
                    avgSpeedMbps = old.avgSpeedMbps,
                    sessions = old.sessions)
                updated++
            }
        }
        // Keep existing order, append genuinely new at the end.
        val existingIds = existing.map { it.id }.toSet()
        val merged = existing.map { byId[it.id] ?: it } +
            incoming.distinctBy { it.id }
                .filter { it.id !in existingIds }
                .map { byId[it.id] ?: it }
        return Result(merged.distinctBy { it.id }, added, updated)
    }
}
