package app.kaveh.vpn.core.ppp

/**
 * One-to-one NAT between a synthetic TUN address and the
 * IPCP-assigned PPP address.
 *
 * Why this exists (A17 live log 2026-12-23, vc262): IPCP
 * came up healthy (local=10.35.13.4, another server
 * 10.239.37.172) and then EVERY VpnService.Builder
 * .establish() rung died with "Cannot set address". Per
 * AOSP, that exact string is thrown only by the native
 * jniSetAddresses() inside Vpn.establish() (SIOCSIFADDR /
 * SIOCSIFNETMASK on the new tun interface) — routes, DNS,
 * split-tunnel and MTU are applied later and cannot
 * produce it. The reference rung (local/32, 0.0.0.0/0,
 * negotiated DNS) is byte-for-byte the shape Tunnelix
 * establishes with, so the rejection is Android/kernel
 * state around the IPCP address itself, not the PPP
 * negotiation and not the builder shape.
 *
 * Last-resort rung therefore establishes the TUN with a
 * synthetic address in the same /30 shape the Xray and
 * kill-switch TUNs already establish with on that phone,
 * and this object rewrites packet addresses between the
 * synthetic TUN address and the IPCP address the PPP peer
 * expects (outbound source, inbound destination), fixing
 * the IPv4 header checksum and the TCP/UDP pseudo-header
 * checksum incrementally (RFC 1624). No userspace stack,
 * no native library, no size cost worth measuring.
 *
 * Only exact address matches are rewritten; anything else
 * (malformed, non-IPv4, other source/destination) passes
 * through unchanged. The input array is never mutated.
 */
object PppNat {

    /** TUN -> PPP: source [syntheticIp] becomes [localIp]. */
    fun rewriteOutbound(packet: ByteArray,
                        syntheticIp: String,
                        localIp: String): ByteArray =
        rewrite(packet, syntheticIp, localIp, source = true)

    /** PPP -> TUN: destination [localIp] becomes
     *  [syntheticIp]. */
    fun rewriteInbound(packet: ByteArray,
                       localIp: String,
                       syntheticIp: String): ByteArray =
        rewrite(packet, localIp, syntheticIp, source = false)

    private fun rewrite(packet: ByteArray, fromIp: String,
                        toIp: String,
                        source: Boolean): ByteArray {
        if (fromIp == toIp) return packet
        val from = parseIpv4(fromIp) ?: return packet
        val to = parseIpv4(toIp) ?: return packet
        if (packet.size < 20) return packet
        val version = (packet[0].toInt() and 0xf0) ushr 4
        val ihl = (packet[0].toInt() and 0x0f) * 4
        if (version != 4 || ihl < 20 ||
            packet.size < ihl) return packet
        val totalLength = u16(packet, 2)
        if (totalLength < ihl ||
            totalLength > packet.size) return packet
        val addrOffset = if (source) 12 else 16
        for (i in 0 until 4)
            if (packet[addrOffset + i] != from[i])
                return packet

        val out = packet.copyOf(totalLength)
        for (i in 0 until 4) out[addrOffset + i] = to[i]

        // IPv4 header checksum covers the address.
        putU16(out, 10, updateChecksum(
            u16(out, 10), from, to))

        // L4 pseudo-header checksum (TCP/UDP) also covers
        // it. Only the first fragment carries the L4
        // header; later fragments need no L4 fix. ICMP and
        // other protocols do not checksum the addresses.
        val fragOffset = u16(out, 6) and 0x1fff
        if (fragOffset == 0) {
            val protocol = out[9].toInt() and 0xff
            val checksumOffset = when (protocol) {
                6 -> ihl + 16   // TCP
                17 -> ihl + 6   // UDP
                else -> -1
            }
            if (checksumOffset >= 0 &&
                out.size >= checksumOffset + 2) {
                val old = u16(out, checksumOffset)
                // UDP checksum 0 means "no checksum":
                // leave it exactly as it was.
                if (!(protocol == 17 && old == 0)) {
                    var updated = updateChecksum(
                        old, from, to)
                    // A computed UDP checksum of 0 is
                    // transmitted as 0xffff.
                    if (protocol == 17 && updated == 0)
                        updated = 0xffff
                    putU16(out, checksumOffset, updated)
                }
            }
        }
        return out
    }

    /** RFC 1624 incremental checksum update for replacing
     *  one 32-bit address (two 16-bit words). */
    internal fun updateChecksum(checksum: Int,
                                from: ByteArray,
                                to: ByteArray): Int {
        var sum = (checksum.inv() and 0xffff).toLong()
        for (i in intArrayOf(0, 2)) {
            val oldWord = ((from[i].toInt() and 0xff) shl 8) or
                (from[i + 1].toInt() and 0xff)
            val newWord = ((to[i].toInt() and 0xff) shl 8) or
                (to[i + 1].toInt() and 0xff)
            sum += (oldWord.inv() and 0xffff) + newWord
        }
        while (sum ushr 16 != 0L)
            sum = (sum and 0xffff) + (sum ushr 16)
        return sum.inv().toInt() and 0xffff
    }

    internal fun parseIpv4(ip: String): ByteArray? {
        val parts = ip.trim().split('.')
        if (parts.size != 4) return null
        val out = ByteArray(4)
        for (i in 0 until 4) {
            val part = parts[i]
            if (part.isEmpty() || part.length > 3 ||
                !part.all { it in '0'..'9' }) return null
            val value = part.toInt()
            if (value > 255) return null
            out[i] = value.toByte()
        }
        return out
    }

    private fun u16(b: ByteArray, offset: Int): Int =
        ((b[offset].toInt() and 0xff) shl 8) or
            (b[offset + 1].toInt() and 0xff)

    private fun putU16(b: ByteArray, offset: Int,
                       value: Int) {
        b[offset] = (value ushr 8).toByte()
        b[offset + 1] = value.toByte()
    }
}
