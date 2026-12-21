package app.kaveh.vpn.core.wg

import app.kaveh.vpn.core.ChaChaPoly
import app.kaveh.vpn.core.ServerConfig
import java.security.SecureRandom
import java.util.Base64

/**
 * AmneziaWG obfuscation parameters, parsed from a .conf (raw) or
 * the stored params["amnezia"] string. Spec versions covered:
 * 1.0 junk/S1/S2/H1-H4, 1.5 I1-I5 CPS packets, 2.0 S3/S4 and
 * H1-H4 ranges, 3.x HeaderProtectionKey + ContentPaddingAddition.
 * RandomTrailers packets from a server are tolerated on receive
 * (extra tail bytes ignored); we do not add trailers ourselves.
 * Written from the public AmneziaWG documentation, not copied.
 */
data class AwgParams(
    val jc: Int = 0, val jmin: Int = 0, val jmax: Int = 0,
    val s1: Int = 0, val s2: Int = 0, val s3: Int = 0,
    val s4: Int = 0,
    val h1: LongRange = 1L..1L, val h2: LongRange = 2L..2L,
    val h3: LongRange = 3L..3L, val h4: LongRange = 4L..4L,
    val iPackets: List<String> = emptyList(),
    val headerProtectionKey: ByteArray? = null,
    val contentPadding: IntRange = 0..0,
) {
    /** Set when HeaderProtectionKey was present but invalid:
     *  silently downgrading to unprotected would break the
     *  server match, so connect must fail loudly instead. */
    var headerProtectionKeyInvalid: Boolean = false

    fun validate(): String? {
        if (headerProtectionKeyInvalid)
            return "کلید HeaderProtectionKey تو کانفیگ خرابه"
        if (headerProtectionKey != null &&
            (s1 < 12 || s2 < 12 || s3 < 12 || s4 < 12))
            return "با HeaderProtectionKey مقدار S1 تا S4 " +
                "باید حداقل ۱۲ باشه"
        val ranges = listOf(h1, h2, h3, h4)
        for (r in ranges)
            if (r.first < 0 || r.last > 4294967295L)
                return "مقدار H تو کانفیگ Amnezia خارج از محدوده‌ست"
        for (i in ranges.indices) for (j in i + 1 until ranges.size)
            if (ranges[i].first <= ranges[j].last &&
                ranges[j].first <= ranges[i].last &&
                !(ranges[i].first == ranges[i].last &&
                    ranges[i].first in 1L..4L))
                return "بازه‌های H1 تا H4 نباید هم‌پوشانی داشته باشن"
        if (s1 + 148 == s2 + 92 && (s1 > 0 || s2 > 0))
            return "S1 و S2 نباید اندازه پکت‌ها رو یکی کنن"
        return null
    }

    val isPlainWireGuard: Boolean get() =
        jc == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0 &&
            h1 == 1L..1L && h2 == 2L..2L && h3 == 3L..3L &&
            h4 == 4L..4L && iPackets.isEmpty() &&
            headerProtectionKey == null

    fun magic(range: LongRange, random: java.util.Random): Long =
        if (range.first >= range.last) range.first
        else range.first + (random.nextLong() ushr 1) %
            (range.last - range.first + 1)

    /** S random prefix bytes; with header protection the first
     *  12 bytes double as the ChaCha20 nonce. */
    fun prefix(size: Int, random: java.util.Random): ByteArray =
        ByteArray(size).also { random.nextBytes(it) }

    /**
     * Apply header protection in place: ChaCha20 keystream
     * (key = HeaderProtectionKey, nonce = first 12 prefix bytes,
     * counter 0) XORed over [length] bytes of [packet] starting
     * after the prefix. Same operation encrypts and decrypts.
     */
    fun applyHeaderProtection(prefix: ByteArray, packet: ByteArray,
                              length: Int) {
        val key = headerProtectionKey ?: return
        if (prefix.size < 12) return
        val nonce = prefix.copyOf(12)
        val zeros = ByteArray(length)
        val stream = ChaChaPoly.keystream(key, nonce, zeros)
        for (i in 0 until length)
            packet[i] = (packet[i].toInt() xor stream[i].toInt())
                .toByte()
    }

    /** CPS signature packet (I1-I5) rendered to bytes. */
    fun renderCps(template: String, random: java.util.Random): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        var i = 0
        while (i < template.length) {
            if (template[i] != '<') { i++; continue }
            val end = template.indexOf('>', i)
            if (end < 0) break
            val tag = template.substring(i + 1, end).trim()
            i = end + 1
            when {
                tag == "t" -> {
                    val secs = System.currentTimeMillis() / 1000
                    for (s in 3 downTo 0)
                        out.write((secs ushr (8 * s)).toInt() and 0xff)
                }
                tag.startsWith("b ") || tag.startsWith("b\t") -> {
                    val hex = tag.substring(2).trim()
                        .removePrefix("0x").removePrefix("0X")
                    var j = 0
                    while (j + 1 < hex.length) {
                        hex.substring(j, j + 2).toIntOrNull(16)
                            ?.let { out.write(it) }
                        j += 2
                    }
                }
                tag.startsWith("rc ") -> {
                    val n = tag.substring(3).trim().toIntOrNull()
                        ?.coerceIn(0, 1000) ?: 0
                    val letters =
                        "abcdefghijklmnopqrstuvwxyz" +
                            "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                    repeat(n) {
                        out.write(letters[random.nextInt(
                            letters.length)].code) }
                }
                tag.startsWith("rd ") -> {
                    val n = tag.substring(3).trim().toIntOrNull()
                        ?.coerceIn(0, 1000) ?: 0
                    repeat(n) { out.write('0'.code +
                        random.nextInt(10)) }
                }
                tag.startsWith("r ") -> {
                    val n = tag.substring(2).trim().toIntOrNull()
                        ?.coerceIn(0, 1000) ?: 0
                    out.write(ByteArray(n).also {
                        random.nextBytes(it) })
                }
            }
        }
        return out.toByteArray()
    }

    companion object {
        fun fromConfig(config: ServerConfig): AwgParams {
            // params["amnezia"] wins over raw .conf, same order
            // the old Xray builder used (test/connect parity).
            fun rawValue(key: String): String? =
                Regex("(?i)(?:^|[;,])\\s*$key\\s*=\\s*([^;,]+)")
                    .find(config.params["amnezia"] ?: "")
                    ?.groupValues?.get(1)?.trim()
                    ?: Regex("(?im)^\\s*$key\\s*=\\s*(.+)$")
                        .find(config.raw)?.groupValues?.get(1)?.trim()
            fun intValue(key: String, default: Int = 0): Int =
                rawValue(key)?.toIntOrNull() ?: default
            fun rangeValue(key: String, default: Long): LongRange {
                val v = rawValue(key) ?: return default..default
                val parts = v.split('-').map { it.trim() }
                val a = parts.getOrNull(0)?.toLongOrNull()
                    ?: return default..default
                val b = parts.getOrNull(1)?.toLongOrNull() ?: a
                return minOf(a, b)..maxOf(a, b)
            }
            val hpRaw = rawValue("HeaderProtectionKey")
            val hpKey = hpRaw?.let {
                runCatching { Base64.getDecoder().decode(it) }
                    .getOrNull()?.takeIf { k -> k.size == 32 }
            }
            val cpa = rangeValue("ContentPaddingAddition", 0)
            return AwgParams(
                jc = intValue("Jc").coerceIn(0, 128),
                jmin = intValue("Jmin").coerceIn(0, 1280),
                jmax = intValue("Jmax").coerceIn(0, 1280),
                s1 = intValue("S1").coerceIn(0, 1132),
                s2 = intValue("S2").coerceIn(0, 1188),
                s3 = intValue("S3").coerceIn(0, 1216),
                s4 = intValue("S4").coerceIn(0, 32),
                h1 = rangeValue("H1", 1), h2 = rangeValue("H2", 2),
                h3 = rangeValue("H3", 3), h4 = rangeValue("H4", 4),
                iPackets = (1..5).mapNotNull { rawValue("I$it") }
                    .filter { it.isNotBlank() },
                headerProtectionKey = hpKey,
                contentPadding = cpa.first.toInt().coerceIn(0, 1024)..
                    cpa.last.toInt().coerceIn(0, 1024),
            ).also {
                it.headerProtectionKeyInvalid =
                    hpRaw != null && hpKey == null
            }
        }
    }
}
