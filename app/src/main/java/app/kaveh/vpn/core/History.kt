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

    /** Keep at most 30 days, cap points for low power/storage.
     *  Sorted first: takeLast on an unsorted (hand-edited /
     *  clock-skewed) file kept arbitrary points, not newest. */
    fun prune(points: List<HistoryPoint>, nowMs: Long):
            List<HistoryPoint> =
        // Clock skew: points up to a day in the future are
        // kept (device clock moved back), far-future corrupt
        // points are dropped instead of dominating takeLast
        // and never ageing out.
        points.filter { it.epochMs > 0 &&
            it.epochMs <= nowMs + 24L * 3600 * 1000 &&
            nowMs - it.epochMs <= 30L * 24 * 3600 * 1000 }
            .sortedBy { it.epochMs }
            .takeLast(2000)

    /** Append a whole sweep's points at once (one prune, one
     *  file write by the caller) instead of rewriting the
     *  history file per tested config. Infra failures and
     *  failures without a ping are the caller's to exclude. */
    fun appendBatch(points: List<HistoryPoint>,
                    fresh: List<HistoryPoint>,
                    nowMs: Long): List<HistoryPoint> =
        prune(points + fresh, nowMs)

    fun today(points: List<HistoryPoint>, dayStartMs: Long):
            List<HistoryPoint> =
        // Upper bound too: tomorrow's points are not today.
        points.filter { it.epochMs >= dayStartMs &&
            it.epochMs < dayStartMs + 24L * 3600 * 1000 }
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
        // Inclusive hour range of the 3-hour window
        // (best..best+3 spanned four hours).
        return (best..best + 2) to (worst..worst + 2)
    }

    /** Fastest city today by best recorded speed. City only. */
    fun fastestCity(points: List<HistoryPoint>): String? =
        points.filter { it.speedMbps != null && it.city.isNotBlank() }
            .groupBy { it.city }
            .mapValues { (_, v) -> v.maxOf { it.speedMbps!! } }
            .maxByOrNull { it.value }?.key
}
