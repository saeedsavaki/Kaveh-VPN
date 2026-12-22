package app.kaveh.vpn.core

/**
 * IPv4 CIDR subtraction for split-exclude routes
 * (OpenConnect splitExcludes, WireGuard DisallowedIPs
 * pattern). Android's Builder.excludeRoute needs API 33;
 * minSdk is 26, so routes handed to addRoute must already
 * have the excluded ranges carved out. Pure logic,
 * unit-tested. Invalid entries are dropped, never guessed.
 */
object Cidr {

    /** Parse "a.b.c.d/prefix" (prefix optional = /32) into
     *  (network address as unsigned long, prefix), or null. */
    internal fun parse(cidr: String): Pair<Long, Int>? {
        val parts = cidr.trim().split('/')
        if (parts.size > 2) return null
        val octets = parts[0].split('.')
        if (octets.size != 4) return null
        var addr = 0L
        for (o in octets) {
            val v = o.toIntOrNull() ?: return null
            if (v !in 0..255) return null
            addr = (addr shl 8) or v.toLong()
        }
        val prefix = if (parts.size == 2)
            parts[1].toIntOrNull() ?: return null else 32
        if (prefix !in 0..32) return null
        val mask = if (prefix == 0) 0L
            else (0xffffffffL shl (32 - prefix)) and 0xffffffffL
        return (addr and mask) to prefix
    }

    internal fun format(addr: Long, prefix: Int): String {
        val ip = (3 downTo 0).joinToString(".") {
            ((addr shr (8 * it)) and 0xff).toString()
        }
        return "$ip/$prefix"
    }

    /**
     * [includes] minus [excludes], as a minimal CIDR list.
     * Empty includes means the default route 0.0.0.0/0
     * (full tunnel with carve-outs, the OpenConnect
     * split-exclude shape). IPv6 entries in includes pass
     * through untouched (no v6 subtraction; callers use
     * excludeRoute on API 33+ for those).
     */
    fun subtract(includes: List<String>,
                 excludes: List<String>): List<String> {
        val v6 = includes.filter { ':' in it }
        var ranges = includes.filter { ':' !in it }
            .mapNotNull { parse(it) }
            .ifEmpty { listOf(0L to 0) }
        val ex = excludes.mapNotNull { parse(it) }
        for ((exAddr, exPrefix) in ex) {
            val next = mutableListOf<Pair<Long, Int>>()
            for ((addr, prefix) in ranges) {
                next += subtractOne(addr, prefix,
                    exAddr, exPrefix)
            }
            ranges = next
            if (ranges.isEmpty()) break
        }
        return ranges.map { format(it.first, it.second) } + v6
    }

    /** One range minus one excluded range. */
    private fun subtractOne(addr: Long, prefix: Int,
                            exAddr: Long, exPrefix: Int):
            List<Pair<Long, Int>> {
        val end = addr + (1L shl (32 - prefix)) - 1
        val exEnd = exAddr + (1L shl (32 - exPrefix)) - 1
        // No overlap.
        if (exEnd < addr || exAddr > end)
            return listOf(addr to prefix)
        // Fully excluded.
        if (exAddr <= addr && exEnd >= end) return emptyList()
        // Partial: split this range in half and recurse.
        // (Overlap without containment only happens when the
        // exclude is smaller and inside, since both are
        // CIDR-aligned.)
        val half = prefix + 1
        val mid = addr + (1L shl (32 - half))
        return subtractOne(addr, half, exAddr, exPrefix) +
            subtractOne(mid, half, exAddr, exPrefix)
    }
}
