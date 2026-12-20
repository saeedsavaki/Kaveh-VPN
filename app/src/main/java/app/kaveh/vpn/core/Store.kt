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

    fun deserializeAll(text: String): List<ServerConfig> =
        text.lineSequence().filter { it.isNotBlank() }
            .mapNotNull { deserialize(it) }.toList()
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
