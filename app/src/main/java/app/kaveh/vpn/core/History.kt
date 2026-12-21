package app.kaveh.vpn.core

/**
 * Speed/ping chart data (Saeid approved «بزارش»; entry = tap Speed box
 * on Home, no separate tab). Points come ONLY from the app's own test
 * history — never invented. Sample: ~/workspace/kaveh-ui/chart.png
 */
data class HistoryPoint(
    val epochMs: Long,
    val pingMs: Long?,
    val speedMbps: Double?,
    val city: String,
)

object History {
    fun serialize(points: List<HistoryPoint>): String =
        points.joinToString("\n") {
            "${it.epochMs}\t${it.pingMs ?: ""}\t${it.speedMbps ?: ""}\t" +
            it.city.replace(Regex("[\\t\\r\\n]"), " ")
        }

    fun deserialize(text: String): List<HistoryPoint> =
        text.lineSequence().filter { it.isNotBlank() }.mapNotNull { line ->
            val f = line.split('\t')
            if (f.size < 4) null else HistoryPoint(
                f[0].toLongOrNull() ?: return@mapNotNull null,
                f[1].toLongOrNull()?.takeIf { it >= 0 },
                f[2].toDoubleOrNull()
                    ?.takeIf { it.isFinite() && it >= 0 }, f[3])
        }.toList()

    /** Keep at most 30 days, cap points for low power/storage. */
    fun prune(points: List<HistoryPoint>, nowMs: Long): List<HistoryPoint> =
        points.filter { it.epochMs <= nowMs &&
            nowMs - it.epochMs <= 30L * 24 * 3600 * 1000 }
            .takeLast(2000)

    fun today(points: List<HistoryPoint>, dayStartMs: Long): List<HistoryPoint> =
        points.filter { it.epochMs >= dayStartMs }
            .sortedBy { it.epochMs }

    /** Best/worst 3-hour window by average speed (fallback: ping). */
    fun bestWorstWindow(points: List<HistoryPoint>,
                        dayStartMs: Long): Pair<IntRange, IntRange>? {
        val withSpeed = points.filter { it.speedMbps != null }
        if (withSpeed.size < 3) return null
        val windows = (0..21 step 3).map { start ->
            val inWin = withSpeed.filter {
                val h = ((it.epochMs - dayStartMs) / 3600000).toInt()
                h in start until start + 3
            }
            start to if (inWin.isEmpty()) null
                else inWin.map { it.speedMbps!! }.average()
        }.filter { it.second != null }
        if (windows.isEmpty()) return null
        val best = windows.maxByOrNull { it.second!! }!!.first
        val worst = windows.minByOrNull { it.second!! }!!.first
        return (best..best + 3) to (worst..worst + 3)
    }

    /** Fastest city today by best recorded speed. City only. */
    fun fastestCity(points: List<HistoryPoint>): String? =
        points.filter { it.speedMbps != null && it.city.isNotBlank() }
            .groupBy { it.city }
            .mapValues { (_, v) -> v.maxOf { it.speedMbps!! } }
            .maxByOrNull { it.value }?.key
}
