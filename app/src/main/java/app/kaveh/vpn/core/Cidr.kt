package app.kaveh.vpn.core

import java.math.BigInteger

/**
 * CIDR subtraction for split-exclude routes (OpenConnect
 * splitExcludes, WireGuard DisallowedIPs pattern), IPv4 and
 * IPv6. Android's Builder.excludeRoute needs API 33; minSdk
 * is 26, so routes handed to addRoute must already have the
 * excluded ranges carved out. Pure logic, unit-tested.
 * Invalid entries are dropped, never guessed — except the
 * dotted-netmask form ("10.0.0.0/255.0.0.0", also written
 * "10.0.0.0 255.0.0.0"), which is parsed for real: it used
 * to be dropped silently, so an exclude the server pushed
 * in netmask form quietly rode through the tunnel.
 *
 * Grammar is strict: decimal octets/prefixes and hex groups
 * only, no signs ("+1", "-0"), no leading zeros in decimal
 * fields ("010" is octal to some parsers — ambiguous input
 * is rejected, not reinterpreted).
 */
object Cidr {

    /** Bounds on work: a hostile/broken peer pushing tens of
     *  thousands of excludes must not turn route building
     *  into an O(n^2) stall. Excludes are merged first, so
     *  the cap only bites on genuinely disjoint ranges;
     *  excludes past the cap are dropped, which fails
     *  closed (that traffic rides the tunnel). */
    internal const val MAX_EXCLUDES = 1024
    internal const val MAX_INCLUDES = 4096

    /** Strict decimal field: digits only, no sign, no
     *  leading zero unless the field is exactly "0". */
    private fun strictDecimal(s: String, max: Int): Int? {
        if (s.isEmpty() || s.length > 3) return null
        if (s.length > 1 && s[0] == '0') return null
        if (!s.all { it in '0'..'9' }) return null
        val v = s.toInt()
        return if (v <= max) v else null
    }

    private fun strictOctets(text: String): List<Int>? {
        val octets = text.split('.')
        if (octets.size != 4) return null
        return octets.map { strictDecimal(it, 255) ?: return null }
    }

    /** Dotted netmask -> prefix length, or null when the
     *  mask is not a contiguous run of ones then zeros. */
    private fun netmaskPrefix(mask: String): Int? {
        val octets = strictOctets(mask) ?: return null
        var bits = 0L
        for (o in octets) bits = (bits shl 8) or o.toLong()
        // Contiguous ones: ~mask must be of form 2^k - 1.
        val inv = bits.inv() and 0xffffffffL
        if (inv and (inv + 1) != 0L) return null
        return java.lang.Long.bitCount(bits)
    }

    /** Parse "a.b.c.d/prefix" (prefix optional = /32, or a
     *  dotted netmask "a.b.c.d/255.255.0.0" / "a.b.c.d
     *  255.255.0.0") into (network address as unsigned
     *  long, prefix), or null. */
    internal fun parse(cidr: String): Pair<Long, Int>? {
        val t = cidr.trim()
        val spaceParts = t.split(Regex("\\s+"))
        val addrText: String
        val prefix: Int
        when {
            spaceParts.size == 2 -> {
                addrText = spaceParts[0]
                prefix = netmaskPrefix(spaceParts[1])
                    ?: return null
            }
            spaceParts.size == 1 -> {
                val parts = t.split('/')
                if (parts.size > 2) return null
                addrText = parts[0]
                prefix = if (parts.size == 2) {
                    if ('.' in parts[1])
                        netmaskPrefix(parts[1]) ?: return null
                    else strictDecimal(parts[1], 32)
                        ?: return null
                } else 32
            }
            else -> return null
        }
        val octets = strictOctets(addrText) ?: return null
        var addr = 0L
        for (o in octets) addr = (addr shl 8) or o.toLong()
        val mask = if (prefix == 0) 0L
            else (0xffffffffL shl (32 - prefix)) and 0xffffffffL
        return (addr and mask) to prefix
    }

    /** Exact minimal CIDR decomposition of the inclusive
     *  IPv4 range [start, end] (unsigned longs), or null
     *  when the range is invalid (start > end or outside
     *  0..2^32-1) — callers must fail closed on null
     *  instead of approximating a larger CIDR, which for
     *  an exclude range silently routes the extra
     *  addresses outside the tunnel. */
    internal fun rangeToCidrs4(start: Long, end: Long):
            List<String>? {
        if (start < 0 || end > 0xffffffffL || start > end)
            return null
        return decompose4(start, end)
            .map { format(it.first, it.second) }
    }

    internal fun format(addr: Long, prefix: Int): String {
        val ip = (3 downTo 0).joinToString(".") {
            ((addr shr (8 * it)) and 0xff).toString()
        }
        return "$ip/$prefix"
    }

    /**
     * [includes] minus [excludes], as a minimal CIDR list,
     * per address family (a v6 exclude never carves a v4
     * include and vice versa). Empty includes means the
     * default route 0.0.0.0/0 (full tunnel with carve-outs,
     * the OpenConnect split-exclude shape); when the
     * excludes also carry IPv6 ranges the v6 default ::/0
     * is carved the same way.
     *
     * The v4 default is ONLY for empty includes. A v6-only
     * include list used to gain a 0.0.0.0/0 it never asked
     * for (the ifEmpty fallback fired whenever no valid v4
     * include survived parsing), capturing all IPv4 into a
     * tunnel configured v6-only. Non-empty includes with
     * no valid entry of a family now yield no route for
     * that family; callers that want fail-closed capture
     * of the other family add the default explicitly
     * (TunRoutePlan does).
     *
     * Includes and excludes are merged (overlapping and
     * adjacent ranges coalesce); output is deduplicated
     * and minimal.
     */
    fun subtract(includes: List<String>,
                 excludes: List<String>): List<String> {
        val v4Includes = includes.filter { ':' !in it }
            .mapNotNull { parse(it) }.take(MAX_INCLUDES)
        val v6Includes = includes.filter { ':' in it }
            .mapNotNull { parse6(it) }.take(MAX_INCLUDES)
        val v4Excludes = excludes.filter { ':' !in it }
            .mapNotNull { parse(it) }
        val v6Excludes = excludes.filter { ':' in it }
            .mapNotNull { parse6(it) }

        val ranges4 = when {
            v4Includes.isNotEmpty() -> v4Includes
            includes.isEmpty() -> listOf(0L to 0)
            else -> emptyList()
        }
        val carved4 = subtractRanges4(ranges4, v4Excludes)

        val ranges6 = when {
            v6Includes.isNotEmpty() -> v6Includes
            includes.isEmpty() && v6Excludes.isNotEmpty() ->
                listOf(BigInteger.ZERO to 0)
            else -> emptyList()
        }
        val carved6 = subtractRanges6(ranges6, v6Excludes)

        return (carved4.map { format(it.first, it.second) } +
            carved6.map { format6(it.first, it.second) })
            .distinct()
    }

    // ---------- interval machinery (v4) ----------

    private fun mergeIntervals4(
        ranges: List<Pair<Long, Int>>,
    ): List<Pair<Long, Long>> {
        val intervals = ranges.map { (addr, prefix) ->
            addr to (addr + (1L shl (32 - prefix)) - 1)
        }.sortedBy { it.first }
        val out = mutableListOf<Pair<Long, Long>>()
        for (iv in intervals) {
            val last = out.lastOrNull()
            if (last != null && iv.first <= last.second + 1) {
                if (iv.second > last.second)
                    out[out.lastIndex] = last.first to iv.second
            } else out += iv
        }
        return out
    }

    private fun subtractRanges4(
        includes: List<Pair<Long, Int>>,
        excludes: List<Pair<Long, Int>>,
    ): List<Pair<Long, Int>> {
        if (includes.isEmpty()) return emptyList()
        var remaining = mergeIntervals4(includes)
        val mergedExcludes = mergeIntervals4(excludes)
            .take(MAX_EXCLUDES)
        for ((exStart, exEnd) in mergedExcludes) {
            val next = mutableListOf<Pair<Long, Long>>()
            for ((start, end) in remaining) {
                when {
                    exEnd < start || exStart > end ->
                        next += start to end
                    exStart <= start && exEnd >= end -> Unit
                    else -> {
                        if (exStart > start)
                            next += start to (exStart - 1)
                        if (exEnd < end)
                            next += (exEnd + 1) to end
                    }
                }
            }
            remaining = next
            if (remaining.isEmpty()) break
        }
        return remaining.flatMap { (start, end) ->
            decompose4(start, end)
        }
    }

    /** Minimal CIDR decomposition of [start, end]. */
    private fun decompose4(start: Long, end: Long):
            List<Pair<Long, Int>> {
        val out = mutableListOf<Pair<Long, Int>>()
        var cur = start
        while (cur <= end) {
            val align = if (cur == 0L) 32
                else java.lang.Long.numberOfTrailingZeros(cur)
                    .coerceAtMost(32)
            val remaining = end - cur + 1
            var sizeBits = 0
            while (sizeBits < 32 &&
                (1L shl (sizeBits + 1)) <= remaining) sizeBits++
            val bits = minOf(align, sizeBits)
            out += cur to (32 - bits)
            cur += 1L shl bits
        }
        return out
    }

    // ---------- IPv6 ----------

    /** Parse an IPv6 CIDR (prefix optional = /128) into
     *  (network address, prefix), or null. Handles "::"
     *  compression (once) and an embedded trailing IPv4
     *  part ("::ffff:192.168.0.0/120"). Zone ids and other
     *  non-literal forms are rejected. */
    internal fun parse6(cidr: String):
            Pair<BigInteger, Int>? {
        val parts = cidr.trim().split('/')
        if (parts.size > 2) return null
        val prefix = if (parts.size == 2)
            strictDecimal(parts[1], 128) ?: return null
            else 128
        val addr = parse6Address(parts[0]) ?: return null
        val hostBits = 128 - prefix
        val network = if (hostBits == 0) addr
            else addr.shiftRight(hostBits).shiftLeft(hostBits)
        return network to prefix
    }

    private fun parse6Address(text: String): BigInteger? {
        val s = text.trim().lowercase()
        if (s.isEmpty() || '%' in s) return null
        val halves = s.split("::")
        if (halves.size > 2) return null

        fun groups(part: String): List<Int>? {
            if (part.isEmpty()) return emptyList()
            val tokens = part.split(':')
            val out = mutableListOf<Int>()
            for ((i, token) in tokens.withIndex()) {
                if ('.' in token) {
                    if (i != tokens.lastIndex) return null
                    val values = strictOctets(token)
                        ?: return null
                    out += (values[0] shl 8) or values[1]
                    out += (values[2] shl 8) or values[3]
                } else {
                    // Hex digits only: toIntOrNull(16) alone
                    // accepted "+1" and "-0".
                    if (token.isEmpty() || token.length > 4 ||
                        !token.all {
                            it in '0'..'9' || it in 'a'..'f'
                        }) return null
                    out += token.toInt(16)
                }
            }
            return out
        }

        val head = groups(halves[0]) ?: return null
        val tail = if (halves.size == 2)
            groups(halves[1]) ?: return null else emptyList()
        val all: List<Int> = if (halves.size == 2) {
            if (head.size + tail.size > 7) return null
            head + List(8 - head.size - tail.size) { 0 } + tail
        } else {
            if (head.size != 8) return null
            head
        }
        var addr = BigInteger.ZERO
        for (g in all)
            addr = addr.shiftLeft(16)
                .or(BigInteger.valueOf(g.toLong()))
        return addr
    }

    /** Canonical text form: lowercase, longest zero run of
     *  length >= 2 compressed to "::" (RFC 5952 shape). */
    internal fun format6(addr: BigInteger, prefix: Int): String {
        val groups = IntArray(8) { i ->
            addr.shiftRight(16 * (7 - i))
                .and(BigInteger.valueOf(0xffff)).toInt()
        }
        var bestStart = -1
        var bestLen = 0
        var i = 0
        while (i < 8) {
            if (groups[i] == 0) {
                var j = i
                while (j < 8 && groups[j] == 0) j++
                if (j - i > bestLen) {
                    bestStart = i; bestLen = j - i
                }
                i = j
            } else i++
        }
        val body = if (bestLen >= 2) {
            val left = groups.copyOfRange(0, bestStart)
                .joinToString(":") { it.toString(16) }
            val right = groups.copyOfRange(
                bestStart + bestLen, 8)
                .joinToString(":") { it.toString(16) }
            "$left::$right"
        } else groups.joinToString(":") { it.toString(16) }
        return "$body/$prefix"
    }

    // ---------- interval machinery (v6) ----------

    private fun mergeIntervals6(
        ranges: List<Pair<BigInteger, Int>>,
    ): List<Pair<BigInteger, BigInteger>> {
        val intervals = ranges.map { (addr, prefix) ->
            addr to addr.add(
                BigInteger.ONE.shiftLeft(128 - prefix))
                .subtract(BigInteger.ONE)
        }.sortedBy { it.first }
        val out = mutableListOf<Pair<BigInteger, BigInteger>>()
        for (iv in intervals) {
            val last = out.lastOrNull()
            if (last != null &&
                iv.first <= last.second.add(BigInteger.ONE)) {
                if (iv.second > last.second)
                    out[out.lastIndex] = last.first to iv.second
            } else out += iv
        }
        return out
    }

    private fun subtractRanges6(
        includes: List<Pair<BigInteger, Int>>,
        excludes: List<Pair<BigInteger, Int>>,
    ): List<Pair<BigInteger, Int>> {
        if (includes.isEmpty()) return emptyList()
        var remaining = mergeIntervals6(includes)
        val mergedExcludes = mergeIntervals6(excludes)
            .take(MAX_EXCLUDES)
        for ((exStart, exEnd) in mergedExcludes) {
            val next =
                mutableListOf<Pair<BigInteger, BigInteger>>()
            for ((start, end) in remaining) {
                when {
                    exEnd < start || exStart > end ->
                        next += start to end
                    exStart <= start && exEnd >= end -> Unit
                    else -> {
                        if (exStart > start) next += start to
                            exStart.subtract(BigInteger.ONE)
                        if (exEnd < end) next +=
                            exEnd.add(BigInteger.ONE) to end
                    }
                }
            }
            remaining = next
            if (remaining.isEmpty()) break
        }
        return remaining.flatMap { (start, end) ->
            decompose6(start, end)
        }
    }

    /** Minimal CIDR decomposition of [start, end]. */
    private fun decompose6(start: BigInteger, end: BigInteger):
            List<Pair<BigInteger, Int>> {
        val out = mutableListOf<Pair<BigInteger, Int>>()
        var cur = start
        while (cur <= end) {
            val align = if (cur.signum() == 0) 128
                else cur.lowestSetBit.coerceAtMost(128)
            val remaining = end.subtract(cur).add(BigInteger.ONE)
            val sizeBits = remaining.bitLength() - 1
            val bits = minOf(align, sizeBits)
            out += cur to (128 - bits)
            cur = cur.add(BigInteger.ONE.shiftLeft(bits))
        }
        return out
    }
}
