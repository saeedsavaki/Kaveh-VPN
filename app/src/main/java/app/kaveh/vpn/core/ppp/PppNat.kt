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
 *
 * ICMP errors (dest-unreachable, time-exceeded, ...) quote
 * the original packet's IP header: that embedded address
 * is NATed too (embedded destination outbound, embedded
 * source inbound), with the embedded header checksum, an
 * embedded UDP checksum when quoted, and the ICMP
 * checksum all fixed incrementally. Without it the phone
 * / peer saw an error about an address it never used and
 * path-MTU / unreachable signalling silently died.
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
        rewriteEmbeddedIcmp(out, ihl, totalLength,
            from, to, source)
        return out
    }

    /** NAT the quoted original header inside an ICMP
     *  error in [out] (already outer-rewritten). No-op for
     *  non-ICMP, non-error types, later fragments (the
     *  ICMP header is only in the first), or a truncated /
     *  non-matching embedded header. */
    private fun rewriteEmbeddedIcmp(out: ByteArray,
                                    ihl: Int,
                                    totalLength: Int,
                                    from: ByteArray,
                                    to: ByteArray,
                                    source: Boolean) {
        if ((out[9].toInt() and 0xff) != 1) return // ICMP
        if (u16(out, 6) and 0x1fff != 0) return // fragment
        if (totalLength < ihl + 8) return
        val type = out[ihl].toInt() and 0xff
        // 3 dest-unreachable, 4 source-quench, 5 redirect,
        // 11 time-exceeded, 12 parameter-problem.
        if (type !in intArrayOf(3, 4, 5, 11, 12)) return
        val emb = ihl + 8
        if (totalLength < emb + 20) return
        val embVersion = (out[emb].toInt() and 0xf0) ushr 4
        val embIhl = (out[emb].toInt() and 0x0f) * 4
        if (embVersion != 4 || embIhl < 20 ||
            totalLength < emb + embIhl) return
        // Outbound error quotes a packet addressed TO the
        // synthetic address; inbound quotes one sent FROM
        // the IPCP address. The other field is the peer's.
        val embAddr = emb + if (source) 16 else 12
        for (i in 0 until 4)
            if (out[embAddr + i] != from[i]) return
        for (i in 0 until 4) out[embAddr + i] = to[i]
        // Embedded header checksum, then the ICMP checksum
        // over both changed words (address + that checksum).
        val oldEmbCsum = u16(out, emb + 10)
        val newEmbCsum = updateChecksum(oldEmbCsum, from, to)
        putU16(out, emb + 10, newEmbCsum)
        var icmpCsum = updateChecksum(
            u16(out, ihl + 2), from, to)
        icmpCsum = updateChecksumWord(
            icmpCsum, oldEmbCsum, newEmbCsum)
        // Embedded UDP checksum (quoted at embIhl+6, inside
        // the 8 quoted L4 bytes) covers the address in its
        // pseudo-header; TCP's checksum is past the quote.
        val embProto = out[emb + 9].toInt() and 0xff
        val embFrag = u16(out, emb + 6) and 0x1fff
        if (embProto == 17 && embFrag == 0 &&
            totalLength >= emb + embIhl + 8) {
            val at = emb + embIhl + 6
            val oldUdp = u16(out, at)
            if (oldUdp != 0) {
                var newUdp = updateChecksum(oldUdp, from, to)
                if (newUdp == 0) newUdp = 0xffff
                putU16(out, at, newUdp)
                icmpCsum = updateChecksumWord(
                    icmpCsum, oldUdp, newUdp)
            }
        }
        putU16(out, ihl + 2, icmpCsum)
    }

    /** RFC 1624 update for one replaced 16-bit word. */
    internal fun updateChecksumWord(checksum: Int,
                                    oldWord: Int,
                                    newWord: Int): Int {
        var sum = (checksum.inv() and 0xffff).toLong() +
            (oldWord.inv() and 0xffff) + newWord
        while (sum ushr 16 != 0L)
            sum = (sum and 0xffff) + (sum ushr 16)
        return sum.inv().toInt() and 0xffff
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
