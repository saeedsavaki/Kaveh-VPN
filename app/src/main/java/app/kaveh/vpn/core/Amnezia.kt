package app.kaveh.vpn.core

import java.util.concurrent.atomic.AtomicLong
import kotlin.random.Random

/**
 * "Add Amnezia" for plain WireGuard configs (pasted links /
 * imported .conf). Parameter set: junk packets (Jc/Jmin/Jmax) +
 * handshake padding (S1/S2) + header magics (H1-H4), AmneziaWG
 * 1.5/2.0 style.
 *
 * Connect runs on our own AmneziaWG engine (core/wg), since
 * the Xray core ignores these parameters. Whether a given
 * server accepts generated params depends on that server's
 * own Amnezia settings matching.
 * The UI must not show the word "Latest".
 */
data class AmneziaParams(
    val jc: Int, val jmin: Int, val jmax: Int,
    val s1: Int, val s2: Int, val s3: Int = 0, val s4: Int = 0,
    val h1: Long, val h2: Long, val h3: Long, val h4: Long,
) {
    fun toConfLines(): String = buildString {
        appendLine("Jc = $jc"); appendLine("Jmin = $jmin"); appendLine("Jmax = $jmax")
        appendLine("S1 = $s1"); appendLine("S2 = $s2")
        appendLine("S3 = $s3"); appendLine("S4 = $s4")
        appendLine("H1 = $h1"); appendLine("H2 = $h2")
        appendLine("H3 = $h3"); appendLine("H4 = $h4")
    }.trimEnd()
}

object Amnezia {
    /** Randomized full AmneziaWG set for servers that support it. */
    fun generate(random: Random = Random.Default): AmneziaParams {
        fun magic(): Long = random.nextLong(5, 2_000_000_000L)
        val hs = generateSequence { magic() }.distinct().take(4).toList()
        // Spec constraint: initiation and response must not
        // end up the same wire size (s1+148 != s2+92), or the
        // peer cannot tell them apart by length. Independent
        // draws hit s2-s1 == 56 regularly; redraw s2.
        val s1 = random.nextInt(15, 80)
        var s2 = random.nextInt(15, 80)
        while (s1 + 148 == s2 + 92) s2 = random.nextInt(15, 80)
        return AmneziaParams(
            jc = random.nextInt(3, 7),
            jmin = random.nextInt(30, 60),
            jmax = random.nextInt(70, 120),
            s1 = s1,
            s2 = s2,
            s3 = random.nextInt(15, 80),
            s4 = random.nextInt(8, 33),
            h1 = hs[0], h2 = hs[1], h3 = hs[2], h4 = hs[3]
        )
    }

    /** Insert Amnezia params into a WireGuard .conf [Interface] section. */
    fun applyToWireGuardConf(conf: String, params: AmneziaParams): String {
        // Every Amnezia key, including the 1.5/3.x ones: a
        // stale I1-I5 / HeaderProtectionKey /
        // ContentPaddingAddition left behind would silently
        // combine with the fresh set and break the server
        // match in a way nobody can see in the UI.
        val keys = listOf("Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4",
            "H1", "H2", "H3", "H4", "I1", "I2", "I3", "I4", "I5",
            "HeaderProtectionKey", "ContentPaddingAddition")
        val cleaned = conf.lineSequence().filter { line ->
            val k = line.substringBefore('=').trim()
            keys.none { it.equals(k, ignoreCase = true) }
        }.joinToString("\n")
        val lines = cleaned.lines().toMutableList()
        val idx = lines.indexOfFirst { it.trim().equals("[Interface]", true) }
        if (idx < 0) return cleaned + "\n\n[Interface]\n" + params.toConfLines() + "\n"
        lines.add(idx + 1, params.toConfLines())
        return lines.joinToString("\n")
    }

    private val copyCounter = AtomicLong(0)

    /** Copy as AmneziaWG with a NEW id/name, original kept.
     *  Random params only work if the server has the same
     *  ones, so replacing the healthy original was data loss.
     *  The id carries a counter + random suffix: timestamp
     *  alone collided for two copies in the same millisecond
     *  and the second overwrote the first in the store. */
    fun copyAsAmnezia(config: ServerConfig): ServerConfig {
        val applied = applyToConfig(config)
        return applied.copy(
            id = config.id + "-amnezia-" +
                System.currentTimeMillis().toString(36) +
                "-" + copyCounter.incrementAndGet().toString(36) +
                "-" + Random.Default.nextLong()
                    .toString(36).removePrefix("-"),
            name = (config.name.ifBlank { config.host }) +
                " (Amnezia)",
            pingMs = null,
            params = applied.params - "test_error" -
                "last_tested_ms" - "pingMs" - "ping_ms")
    }

    fun applyToConfig(config: ServerConfig): ServerConfig {
        val params = generate()
        val newRaw = if (config.raw.contains("[Interface]"))
            applyToWireGuardConf(config.raw, params) else config.raw
        return config.copy(
            protocol = Protocol.AMNEZIAWG, raw = newRaw,
            params = config.params + mapOf(
                "amnezia" to params.toConfLines().replace("\n", "; ")
            )
        )
    }
}
