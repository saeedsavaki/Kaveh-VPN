/*
 * Adapted from Tunnelix 2.3.1 by Wolfix (Wolfix-code/Tunnelix),
 * Copyright (C) 2026 Wolfix.
 *
 * This file is part of Kaveh. It is free software under the
 * GNU General Public License, version 3 or (at your option)
 * any later version. See THIRD_PARTY_NOTICES.md and the
 * bundled GPL-3.0 text for the full licence and attribution.
 *
 * Modifications for Kaveh are marked in the code where the
 * behaviour differs from Tunnelix 2.3.1.
 */

package app.kaveh.vpn.core.openvpn

import java.net.DatagramSocket
import java.net.Socket
import java.util.concurrent.atomic.AtomicLong

/** A connected IP tunnel (SSTP, L2TP/IPsec or OpenVPN). All three clients expose exactly this surface. */
interface TunnelixIpTunnel {
    /** Called on the reader thread for every IP packet received from the tunnel. */
    var packetSink: ((ByteArray, Int, Int) -> Unit)?
    /** Called once when an *established* session ends (reason, isError). */
    var onClosed: ((String, Boolean) -> Unit)?
    /** False when VpnService.protect() failed for the transport socket. */
    val socketProtected: Boolean
    val rxBytes: AtomicLong
    val txBytes: AtomicLong
    val isClosed: Boolean
    /** Blocks until the tunnel is ready (or throws). */
    fun connect(): TunnelixNegotiatedInfo
    fun disconnect()
    /** Sends one IP packet (IPv4 or IPv6) into the tunnel. Must be called from a single thread. */
    fun sendIpPacket(buf: ByteArray, off: Int, len: Int)
}

/**
 * v2.3: how the protocol clients turn a server name into addresses. The app plugs in its encrypted-DNS resolver
 * ([hook] gets host and protocol: "sstp", "l2tp", "ovpn"); without a hook the system DNS is used.
 */
object TunnelixHostResolver {
    @Volatile var hook: ((String, String) -> List<java.net.InetAddress>)? = null

    fun resolve(host: String, protocol: String): Array<java.net.InetAddress> {
        val h = host.trim().removePrefix("[").removeSuffix("]")
        if (isIpLiteral(h)) return arrayOf(java.net.InetAddress.getByName(h))
        val f = hook ?: return java.net.InetAddress.getAllByName(h)
        return f(h, protocol).toTypedArray().ifEmpty { throw java.net.UnknownHostException(h) }
    }
}

/** Keeps transport sockets out of the VPN interface (Android VpnService.protect). */
interface TunnelixSocketProtector {
    fun protect(s: Socket): Boolean
    fun protect(s: DatagramSocket): Boolean

    companion object {
        val NONE = object : TunnelixSocketProtector {
            override fun protect(s: Socket) = true
            override fun protect(s: DatagramSocket) = true
        }
    }
}

/** TCP MSS clamping for packets entering a tunnel (like OpenVPN's mssfix) – avoids stalls from oversized segments. */
object TunnelixMss {
    /** Lowers the MSS option of an outgoing TCP SYN in place so that segments fit in [mtu]. */
    fun clamp(b: ByteArray, off: Int, len: Int, mtu: Int) {
        if (len < 20) return
        val ver = (b[off].toInt() ushr 4) and 0xF
        val ipHdr: Int; val proto: Int
        if (ver == 4) {
            ipHdr = (b[off].toInt() and 0x0F) * 4; proto = b[off + 9].toInt() and 0xFF
            if (((b[off + 6].toInt() and 0x1F) or b[off + 7].toInt()) != 0) return // fragment
        } else if (ver == 6) { ipHdr = 40; proto = b[off + 6].toInt() and 0xFF } else return
        if (proto != 6 || len < ipHdr + 20) return
        val t = off + ipHdr
        if ((b[t + 13].toInt() and 0x02) == 0) return // not SYN
        val maxTunnelixMss = mtu - ipHdr - 20
        val dataOff = ((b[t + 12].toInt() ushr 4) and 0xF) * 4
        var o = t + 20
        val end = minOf(t + dataOff, off + len)
        while (o < end) {
            val kind = b[o].toInt() and 0xFF
            if (kind == 0) break
            if (kind == 1) { o++; continue }
            if (o + 1 >= end) break
            val l = b[o + 1].toInt() and 0xFF
            if (l < 2) break
            if (kind == 2 && l == 4 && o + 3 < end) {
                val mss = ((b[o + 2].toInt() and 0xFF) shl 8) or (b[o + 3].toInt() and 0xFF)
                if (mss > maxTunnelixMss && maxTunnelixMss > 500) {
                    // incremental checksum update (RFC 1624)
                    var sum = (((b[t + 16].toInt() and 0xFF) shl 8) or (b[t + 17].toInt() and 0xFF)).inv() and 0xFFFF
                    sum += mss.inv() and 0xFFFF; sum += maxTunnelixMss
                    while (sum ushr 16 != 0) sum = (sum and 0xFFFF) + (sum ushr 16)
                    sum = sum.inv() and 0xFFFF
                    b[o + 2] = (maxTunnelixMss ushr 8).toByte(); b[o + 3] = maxTunnelixMss.toByte()
                    b[t + 16] = (sum ushr 8).toByte(); b[t + 17] = sum.toByte()
                }
                return
            }
            o += l
        }
    }
}

/** Result of a successful OpenVPN negotiation. Extended for
 *  Kaveh with pushed/profile routes, search domains and
 *  address prefixes so the TUN plan matches the profile. */
class TunnelixNegotiatedInfo(
    val localIPv4: java.net.Inet4Address?,
    val remoteIPv4: java.net.Inet4Address?,
    val localIPv6: java.net.Inet6Address?,
    val dnsServers: List<java.net.InetAddress>,
    val mtu: Int,
    val serverAddress: java.net.InetAddress?,
    val sni: String?,
    val tlsProtocol: String,
    val cipherSuite: String,
    val auth: String,
    val localIPv4Prefix: Int = 32,
    val localIPv6Prefix: Int = 128,
    val routes: List<String> = emptyList(),
    val excludedRoutes: List<String> = emptyList(),
    val searchDomains: List<String> = emptyList(),
    val redirectGatewayV4: Boolean = false,
    val redirectGatewayV6: Boolean = false,
    val blockIpv6: Boolean = false,
)

/**
 * Strict IP-literal check (no DNS): every IPv4 octet must be
 * 0..255 and an IPv6 literal must be a well-formed address.
 * The old shape-only regex accepted "999.999.999.999" and
 * "1:2:3", which then went to getByName() as hostnames —
 * pushed route/DNS/ifconfig values must never resolve.
 */
fun isIpLiteral(s: String): Boolean = isIpv4Literal(s) || isIpv6Literal(s)

fun isIpv4Literal(s: String): Boolean {
    val parts = s.split('.')
    if (parts.size != 4) return false
    return parts.all { p ->
        p.isNotEmpty() && p.length <= 3 && p.all { it.isDigit() } &&
            (p.length == 1 || p[0] != '0') && p.toInt() in 0..255
    }
}

fun isIpv6Literal(s: String): Boolean {
    if (':' !in s || s.any { it !in "0123456789abcdefABCDEF:." }) return false
    val halves = s.split("::")
    if (halves.size > 2) return false
    fun groups(part: String, allowV4Tail: Boolean): Int? {
        if (part.isEmpty()) return 0
        val gs = part.split(':')
        var n = 0
        for ((i, g) in gs.withIndex()) {
            if (g.isEmpty()) return null
            if ('.' in g) {
                // Embedded IPv4 tail counts as two groups and
                // must be the last group.
                if (!allowV4Tail || i != gs.lastIndex ||
                    !isIpv4Literal(g)) return null
                n += 2
            } else {
                if (g.length > 4 || g.any { it !in "0123456789abcdefABCDEF" }) return null
                n += 1
            }
        }
        return n
    }
    val left = groups(halves[0], halves.size == 1) ?: return false
    if (halves.size == 1) return left == 8
    val right = groups(halves[1], true) ?: return false
    // "::" must compress at least one all-zero group.
    return left + right < 8
}

fun base64(data: ByteArray): String = TunnelixB64.encode(data)
