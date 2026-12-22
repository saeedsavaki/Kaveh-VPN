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
 * RandomTrailers is REFUSED at connect (validate()): the
 * handshake strip tolerates tail bytes, but a trailer on a
 * transport packet is inside the AEAD ciphertext length,
 * so every data packet would fail authentication — the
 * old "tolerated on receive" claim meant a tunnel that
 * handshakes and then blackholes.
 * Written from the public AmneziaWG documentation, not copied.
 */
data class AwgParams(
    val jc: Int = 0, val jmin: Int = 0, val jmax: Int = 0,
    val s1: Int = 0, val s2: Int = 0, val s3: Int = 0,
    val s4: Int = 0,
    val h1: LongRange = 1L..1L, val h2: LongRange = 2L..2L,
    val h3: LongRange = 3L..3L, val h4: LongRange = 4L..4L,
    val iPackets: List<String> = emptyList(),
    /** WARP client-id reserved bytes (exactly 3), or null.
     *  They occupy bytes 1..3 of the 4-byte header field of
     *  every packet, so they only combine with the standard
     *  H1..H4 = 1,2,3,4 magics (validate() enforces it); junk
     *  train and I-packets are unaffected. Default off: DPI
     *  recognises WARP by client_id, so the node builder only
     *  writes reserved on explicit opt-in. */
    val reserved: ByteArray? = null,
    val headerProtectionKey: ByteArray? = null,
    val contentPadding: IntRange = 0..0,
) {
    /** Set when HeaderProtectionKey was present but invalid:
     *  silently downgrading to unprotected would break the
     *  server match, so connect must fail loudly instead. */
    var headerProtectionKeyInvalid: Boolean = false

    /** Names of parameters that were present in the config but
     *  invalid (non-numeric, negative, above the spec maximum,
     *  reversed range, malformed CPS template). They used to be
     *  silently clamped/defaulted, i.e. the client quietly ran
     *  different obfuscation than the server expects and the
     *  handshake just vanished. validate() fails loudly. */
    var invalidParams: List<String> = emptyList()

    /** AWG 3.1 parameters present but not implemented
     *  (custom timings). Timings use WireGuard defaults.
     *  Surfaced in the log, never silently pretended.
     *  RandomTrailers is NOT here: it is a hard refusal
     *  in validate(), see [randomTrailersEnabled]. */
    var unsupportedParams: List<String> = emptyList()

    /** RandomTrailers present with a non-off value. The
     *  peer will append random tail bytes to transport
     *  packets; our AEAD decrypt covers the whole tail,
     *  so every packet fails. Refuse loudly at connect
     *  instead of claiming tolerance. */
    var randomTrailersEnabled: Boolean = false

    fun validate(): String? {
        if (randomTrailersEnabled)
            return "RandomTrailers تو کانفیگ Amnezia هست و " +
                "کاوه پشتیبانی نمی‌کنه؛ با اون دیتا رد نمی‌شه " +
                "(هندشیک می‌شه ولی همه پکت‌ها خراب می‌رسن). " +
                "RandomTrailers رو از کانفیگ حذف کن"
        if (invalidParams.isNotEmpty())
            return "پارامتر Amnezia تو کانفیگ خرابه: " +
                invalidParams.joinToString("، ")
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
            // No exemption for the default 1..4 values: a
            // config setting H2=1 (or H2=1-10) overlaps H1=1
            // and the peer cannot tell initiation from
            // response by header. The old exemption for a
            // single-value range in 1..4 let exactly that
            // through whenever the FIRST range was default.
            if (ranges[i].first <= ranges[j].last &&
                ranges[j].first <= ranges[i].last)
                return "بازه‌های H1 تا H4 نباید هم‌پوشانی داشته باشن"
        if (s1 + 148 == s2 + 92 && (s1 > 0 || s2 > 0))
            return "S1 و S2 نباید اندازه پکت‌ها رو یکی کنن"
        if (jc > 0 && jmax < jmin)
            return "Jmax نباید از Jmin کمتر باشه"
        if (jc > 0 && jmax == 0)
            return "با Jc، مقدار Jmax باید بیشتر از صفر باشه"
        if (reserved != null && reserved.size != 3)
            return "reserved باید دقیقاً ۳ بایت باشه"
        if (reserved != null &&
            (h1 != 1L..1L || h2 != 2L..2L ||
                h3 != 3L..3L || h4 != 4L..4L))
            return "reserved فقط با H1 تا H4 استاندارد " +
                "(۱،۲،۳،۴) کار می‌کنه؛ با magic سفارشی " +
                "Amnezia نمی‌شه هر دو رو فرستاد"
        return null
    }

    val isPlainWireGuard: Boolean get() =
        jc == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0 &&
            h1 == 1L..1L && h2 == 2L..2L && h3 == 3L..3L &&
            h4 == 4L..4L && iPackets.isEmpty() &&
            reserved == null &&
            !randomTrailersEnabled &&
            headerProtectionKey == null &&
            // ContentPaddingAddition alone is still Amnezia:
            // calling it plain sent the config down the
            // plain-WG path, which ignores CPA entirely.
            contentPadding == 0..0

    fun magic(range: LongRange, random: java.util.Random): Long =
        if (range.first >= range.last) range.first
        else range.first + (random.nextLong() ushr 1) %
            (range.last - range.first + 1)

    /** Header field for [type] with the reserved bytes in
     *  bytes 1..3 (little-endian), or null without reserved. */
    fun reservedMagic(type: Long): Long? = reserved?.let { r ->
        type or ((r[0].toLong() and 0xff) shl 8) or
            ((r[1].toLong() and 0xff) shl 16) or
            ((r[2].toLong() and 0xff) shl 24)
    }

    /** Outgoing header field: reserved form when reserved is
     *  set (validate() pinned the range to the standard type),
     *  otherwise the Amnezia magic from [range]. Must be set
     *  before mac1, same rule as the H1 magic. */
    fun headerMagic(range: LongRange, type: Long,
                    random: java.util.Random): Long =
        reservedMagic(type) ?: magic(range, random)

    /** Incoming header check: the Amnezia range, or the exact
     *  reserved form of [type] (the peer echoes client_id in
     *  response/cookie/transport headers). */
    fun magicMatches(value: Long, range: LongRange,
                     type: Long): Boolean =
        value in range || value == reservedMagic(type)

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
            val invalid = mutableListOf<String>()
            // Present-but-invalid is recorded, never silently
            // downgraded to the default/clamp (the clamped value
            // is still stored so parsing stays total, but
            // validate() refuses the connect with the name).
            fun intValue(key: String, max: Int,
                         default: Int = 0): Int {
                val raw = rawValue(key) ?: return default
                val v = raw.toIntOrNull()
                if (v == null || v < 0 || v > max) {
                    invalid += key
                    return (v ?: default).coerceIn(0, max)
                }
                return v
            }
            fun rangeValue(key: String, default: Long,
                           max: Long = 4294967295L): LongRange {
                val v = rawValue(key) ?: return default..default
                val parts = v.split('-').map { it.trim() }
                val a = parts.getOrNull(0)?.toLongOrNull()
                val b = if (parts.size == 2)
                    parts[1].toLongOrNull() else a
                if (parts.size > 2 || a == null || b == null ||
                    a < 0 || b < a || b > max) {
                    invalid += key
                    val lo = (a ?: default).coerceIn(0, max)
                    val hi = (b ?: lo).coerceIn(lo, max)
                    return lo..hi
                }
                return a..b
            }
            // CPS template (I1-I5): every <...> tag must be a
            // known form with a valid argument; an unknown tag
            // used to render as nothing (silent downgrade of
            // the signature packet the server expects).
            fun cpsValid(tpl: String): Boolean {
                var i = 0
                var tags = 0
                while (i < tpl.length) {
                    if (tpl[i] != '<') {
                        if (!tpl[i].isWhitespace()) return false
                        i++; continue
                    }
                    val end = tpl.indexOf('>', i)
                    if (end < 0) return false
                    val tag = tpl.substring(i + 1, end).trim()
                    i = end + 1
                    tags++
                    val ok = when {
                        tag == "t" -> true
                        tag.startsWith("b ") ||
                            tag.startsWith("b\t") -> {
                            val hex = tag.substring(2).trim()
                                .removePrefix("0x")
                                .removePrefix("0X")
                            hex.isNotEmpty() &&
                                hex.length % 2 == 0 &&
                                hex.all {
                                    it in '0'..'9' ||
                                        it in 'a'..'f' ||
                                        it in 'A'..'F' }
                        }
                        tag.startsWith("rc ") ||
                            tag.startsWith("rd ") ||
                            tag.startsWith("r ") ->
                            tag.substringAfter(' ').trim()
                                .toIntOrNull()
                                ?.let { it in 0..1000 } == true
                        else -> false
                    }
                    if (!ok) return false
                }
                return tags > 0
            }
            val hpRaw = rawValue("HeaderProtectionKey")
            val hpKey = hpRaw?.let {
                runCatching { Base64.getDecoder().decode(it) }
                    .getOrNull()?.takeIf { k -> k.size == 32 }
            }
            // Reserved (WARP client_id): params["reserved"]
            // wins, then a Reserved= line in the raw .conf (or
            // base64 form inside params["amnezia"], where the
            // decimal comma form cannot survive value parsing).
            // Forms mirror XrayConfigBuilder: "1,2,3",
            // "[1,2,3]" or base64 of exactly 3 bytes. Present
            // but invalid is recorded, never silently dropped:
            // dropping it blackholes WARP traffic silently.
            val reservedRaw = config.params["reserved"]
                ?.takeIf { it.isNotBlank() } ?: rawValue("Reserved")
            val reserved: ByteArray? = reservedRaw?.let { raw ->
                val cleaned = raw.trim()
                    .removeSurrounding("[", "]")
                val parts = cleaned.split(',')
                    .map { it.trim() }.filter { it.isNotEmpty() }
                val numeric = parts.map { it.toIntOrNull() }
                when {
                    parts.size == 3 && numeric.all {
                        it != null && it in 0..255 } ->
                        ByteArray(3) {
                            numeric[it]!!.toByte() }
                    else -> {
                        val decoded = try {
                            val norm = cleaned
                                .replace('-', '+').replace('_', '/')
                            Base64.getDecoder().decode(norm +
                                "=".repeat(
                                    (4 - norm.length % 4) % 4))
                        } catch (e: Exception) { null }
                        if (decoded != null && decoded.size == 3)
                            decoded
                        else {
                            invalid += "reserved"
                            null
                        }
                    }
                }
            }
            val cpa = rangeValue("ContentPaddingAddition", 0, 65535)
            val iPackets = (1..5).mapNotNull { n ->
                rawValue("I$n")?.takeIf { it.isNotBlank() }
                    ?.also { if (!cpsValid(it)) invalid += "I$n" }
            }
            return AwgParams(
                jc = intValue("Jc", 128),
                jmin = intValue("Jmin", 1280),
                jmax = intValue("Jmax", 1280),
                s1 = intValue("S1", 1132),
                s2 = intValue("S2", 1188),
                s3 = intValue("S3", 1216),
                s4 = intValue("S4", 32),
                h1 = rangeValue("H1", 1), h2 = rangeValue("H2", 2),
                h3 = rangeValue("H3", 3), h4 = rangeValue("H4", 4),
                iPackets = iPackets,
                reserved = reserved,
                headerProtectionKey = hpKey,
                contentPadding = cpa.first.toInt()..cpa.last.toInt(),
            ).also {
                it.headerProtectionKeyInvalid =
                    hpRaw != null && hpKey == null
                it.invalidParams = invalid.distinct()
                // RandomTrailers: any value except an
                // explicit off (0 / false / no / off /
                // disabled / 0-0) means the peer appends
                // trailers. Unknown shapes count as on —
                // refusing a working config is recoverable,
                // blackholing silently is not.
                val rt = rawValue("RandomTrailers")
                    ?.trim()?.lowercase()
                it.randomTrailersEnabled = rt != null &&
                    rt !in setOf("0", "false", "no", "off",
                        "disabled", "0-0", "0..0", "")
                it.unsupportedParams = listOf(
                    "RekeyAfterTime",
                    "RekeyTimeout", "RejectAfterTime",
                    "KeepaliveTimeout", "MaxHandshakeAttempts",
                ).filter { rawValue(it) != null }
            }
        }
    }
}
