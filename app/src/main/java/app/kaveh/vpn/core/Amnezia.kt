package app.kaveh.vpn.core

import kotlin.random.Random

/**
 * "Add Amnezia" for WireGuard configs, including app-generated WARP
 * configs (Saeid, 2026-12-20; he has seen many working WARP+Amnezia
 * configs). Parameter set follows the commonly used AmneziaWG 1.5/2.0
 * style values seen in circulating WARP configs: junk packets (Jc/Jmin/
 * Jmax) + handshake padding (S1/S2) + header magics (H1-H4).
 *
 * Honest status: generating these client-side is implemented and unit
 * tested. Whether a given server (incl. Cloudflare WARP endpoint)
 * accepts them needs a live connection test — not yet done.
 * The UI must not show the word "Latest".
 */
data class AmneziaParams(
    val jc: Int, val jmin: Int, val jmax: Int,
    val s1: Int, val s2: Int,
    val h1: Long, val h2: Long, val h3: Long, val h4: Long,
) {
    fun toConfLines(): String = buildString {
        appendLine("Jc = $jc"); appendLine("Jmin = $jmin"); appendLine("Jmax = $jmax")
        appendLine("S1 = $s1"); appendLine("S2 = $s2")
        appendLine("H1 = $h1"); appendLine("H2 = $h2")
        appendLine("H3 = $h3"); appendLine("H4 = $h4")
    }.trimEnd()
}

object Amnezia {
    /** Common parameter set used by circulating WARP+Amnezia configs. */
    fun warpCommonParams(): AmneziaParams = AmneziaParams(
        jc = 4, jmin = 40, jmax = 70, s1 = 0, s2 = 0,
        h1 = 1, h2 = 2, h3 = 3, h4 = 4
    )

    /** Randomized full AmneziaWG set for servers that support it. */
    fun generate(random: Random = Random.Default): AmneziaParams {
        fun magic(): Long = random.nextLong(5, 2_000_000_000L)
        val hs = generateSequence { magic() }.distinct().take(4).toList()
        return AmneziaParams(
            jc = random.nextInt(3, 7),
            jmin = random.nextInt(30, 60),
            jmax = random.nextInt(70, 120),
            s1 = random.nextInt(15, 80),
            s2 = random.nextInt(15, 80),
            h1 = hs[0], h2 = hs[1], h3 = hs[2], h4 = hs[3]
        )
    }

    /** Insert Amnezia params into a WireGuard .conf [Interface] section. */
    fun applyToWireGuardConf(conf: String, params: AmneziaParams): String {
        val keys = listOf("Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4",
            "H1", "H2", "H3", "H4")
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

    fun applyToConfig(config: ServerConfig, forWarp: Boolean): ServerConfig {
        val params = if (forWarp || config.isWarpGenerated) warpCommonParams()
            else generate()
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
