package app.kaveh.vpn.update

import java.io.ByteArrayOutputStream
import java.io.File
import java.security.MessageDigest
import java.util.zip.Deflater
import java.util.zip.DeflaterOutputStream

/**
 * Release-side delta encoder. NOT shipped in the APK — run it on
 * the build machine when cutting a release:
 *
 *   java -cp delta-tool.jar app.kaveh.vpn.update.DeltaEncoderKt \
 *       old.apk new.apk out.kvdl
 *
 * Algorithm: index every aligned WINDOW-byte block of the old
 * file by a 64-bit rolling hash; scan the new file at every
 * offset with the same rolling hash; on a verified match extend
 * it backwards/forwards as far as bytes agree, emit COPY, and
 * emit everything skipped as INSERT literals. Unchanged ZIP
 * entries (native libs, geo data) become long COPYs even when
 * their offset shifted; changed compressed entries become
 * literals. Greedy, not optimal — good enough, and the app
 * falls back to the full APK whenever a delta is not small.
 */
object DeltaEncoder {
    const val WINDOW = 4096
    private const val BASE = 1099511628211L // odd, FNV prime-ish
    private val BASE_POW: Long = run {
        var p = 1L
        repeat(WINDOW - 1) { p *= BASE }
        p
    }

    private fun windowHash(bytes: ByteArray, off: Int): Long {
        var h = 0L
        for (i in off until off + WINDOW) h = h * BASE + (bytes[i].toLong() and 0xFF) + 1
        return h
    }

    sealed interface Op {
        data class Copy(val offset: Long, val length: Long) : Op
        data class Insert(val offset: Int, val length: Int) : Op // into target
    }

    private fun mergeAdjacent(ops: List<Op>): List<Op> {
        val out = mutableListOf<Op>()
        for (op in ops) {
            val last = out.lastOrNull()
            when {
                last is Op.Copy && op is Op.Copy &&
                    last.offset + last.length == op.offset ->
                    out[out.lastIndex] = Op.Copy(last.offset, last.length + op.length)
                last is Op.Insert && op is Op.Insert &&
                    last.offset + last.length == op.offset ->
                    out[out.lastIndex] = Op.Insert(last.offset, last.length + op.length)
                else -> out += op
            }
        }
        return out.filter {
            when (it) {
                is Op.Copy -> it.length > 0
                is Op.Insert -> it.length > 0
            }
        }
    }

    /** Serialize ops into a KVDL v1 delta (payload deflated). */
    fun encode(source: ByteArray, target: ByteArray): ByteArray {
        val ops = diff(source, target)
        val payload = ByteArrayOutputStream()
        fun uvarint(v: Long) {
            var x = v
            while (true) {
                val bits = (x and 0x7F).toInt()
                x = x ushr 7
                if (x == 0L) { payload.write(bits); return }
                payload.write(bits or 0x80)
            }
        }
        uvarint(target.size.toLong())
        payload.write(MessageDigest.getInstance("SHA-256").digest(target))
        payload.write(MessageDigest.getInstance("SHA-256").digest(source))
        uvarint(ops.size.toLong())
        for (op in ops) when (op) {
            is Op.Copy -> {
                payload.write(DeltaFormat.OP_COPY)
                uvarint(op.offset); uvarint(op.length)
            }
            is Op.Insert -> {
                payload.write(DeltaFormat.OP_INSERT)
                uvarint(op.length.toLong())
                payload.write(target, op.offset, op.length)
            }
        }
        val raw = payload.toByteArray()
        val compressed = ByteArrayOutputStream()
        DeflaterOutputStream(compressed, Deflater(Deflater.BEST_COMPRESSION))
            .use { it.write(raw) }
        val useDeflated = compressed.size() < raw.size
        val out = ByteArrayOutputStream()
        out.write(DeltaFormat.MAGIC)
        out.write(DeltaFormat.VERSION)
        out.write(if (useDeflated) DeltaFormat.FLAG_DEFLATED else 0)
        out.write(if (useDeflated) compressed.toByteArray() else raw)
        return out.toByteArray()
    }

    fun diff(source: ByteArray, target: ByteArray): List<Op> {
        val ops = mutableListOf<Op>()
        if (target.isEmpty()) return ops
        if (source.size < WINDOW || target.size < WINDOW) {
            ops += Op.Insert(0, target.size)
            return ops
        }
        val index = HashMap<Long, MutableList<Int>>()
        var b = 0
        while (b + WINDOW <= source.size) {
            index.getOrPut(windowHash(source, b)) { mutableListOf() } += b
            b += WINDOW
        }
        var i = 0
        var insertStart = 0
        var hash = windowHash(target, 0) // hash of target[i, i+WINDOW)
        while (i + WINDOW <= target.size) {
            val candidates = index[hash]
            var bestSrc = -1; var bestBack = 0; var bestFwd = 0
            if (candidates != null) {
                for (src in candidates.take(8)) {
                    var ok = true
                    for (k in 0 until WINDOW) {
                        if (source[src + k] != target[i + k]) { ok = false; break }
                    }
                    if (!ok) continue
                    var back = 0
                    while (i - back - 1 >= insertStart && src - back - 1 >= 0 &&
                        source[src - back - 1] == target[i - back - 1]) back++
                    var fwd = WINDOW
                    while (i + fwd < target.size && src + fwd < source.size &&
                        source[src + fwd] == target[i + fwd]) fwd++
                    if (back + fwd > bestBack + bestFwd) {
                        bestSrc = src; bestBack = back; bestFwd = fwd
                    }
                }
            }
            if (bestSrc >= 0) {
                val matchStart = i - bestBack
                if (matchStart > insertStart)
                    ops += Op.Insert(insertStart, matchStart - insertStart)
                ops += Op.Copy((bestSrc - bestBack).toLong(),
                    (bestBack + bestFwd).toLong())
                i = matchStart + bestBack + bestFwd
                insertStart = i
                if (i + WINDOW <= target.size) hash = windowHash(target, i)
            } else {
                // Roll hash from i to i+1 if that window exists.
                if (i + 1 + WINDOW <= target.size) {
                    hash = (hash - ((target[i].toLong() and 0xFF) + 1) * BASE_POW) *
                        BASE + (target[i + WINDOW].toLong() and 0xFF) + 1
                }
                i++
            }
        }
        if (insertStart < target.size)
            ops += Op.Insert(insertStart, target.size - insertStart)
        return mergeAdjacent(ops)
    }
}

fun main(args: Array<String>) {
    require(args.size == 3) { "usage: DeltaEncoder <old.apk> <new.apk> <out.kvdl>" }
    val source = File(args[0]).readBytes()
    val target = File(args[1]).readBytes()
    val delta = DeltaEncoder.encode(source, target)
    // Self-check before writing anything publishable.
    val rebuilt = assembleToBytes(source, delta, Hashing.sha256Hex(target))
    check(rebuilt != null && rebuilt.contentEquals(target)) {
        "roundtrip self-check FAILED; delta not written"
    }
    File(args[2]).writeBytes(delta)
    println("source=${source.size} target=${target.size} delta=${delta.size} " +
        "ratio=${"%.1f".format(delta.size * 100.0 / target.size)}%")
    println("target sha256=${Hashing.sha256Hex(target)}")
    println("source sha256=${Hashing.sha256Hex(source)}")
    println("delta  sha256=${Hashing.sha256Hex(delta)}")
}
