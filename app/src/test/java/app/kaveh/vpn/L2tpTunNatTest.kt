package app.kaveh.vpn

import app.kaveh.vpn.core.TunRoutePlan
import app.kaveh.vpn.core.ppp.PppNat
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * vc262 A17 regression: IPCP healthy (10.35.13.4 /
 * 10.239.37.172) but establish() kept dying with
 * "Cannot set address" on the reference shape itself.
 * That string is only AOSP jniSetAddresses()
 * (SIOCSIFADDR/SIOCSIFNETMASK), so the IPCP address is
 * what the system refuses. The ladder must keep the
 * Tunnelix reference shape first and end with a
 * synthetic-address + 1:1 NAT rung that guarantees a
 * TUN, and the NAT rewrite must keep checksums valid.
 */
class L2tpTunNatTest {

    @Test fun syntheticNatIsLastRungReferenceFirst() {
        val variants = TunRoutePlan.pppVariants(
            "10.35.13.4", "10.35.53.1", "10.35.53.2")
        assertEquals("reference", variants.first().name)
        assertNull(variants.first().natLocalIp)
        val last = variants.last()
        assertEquals("synthetic-nat", last.name)
        assertEquals(listOf("172.19.0.5" to 30),
            last.addresses)
        assertEquals(listOf("0.0.0.0/0"), last.routes)
        assertEquals(listOf("10.35.53.1", "10.35.53.2"),
            last.dns)
        assertEquals("10.35.13.4", last.natLocalIp)
        // Every earlier rung still uses the IPCP address
        // directly and carries no NAT state.
        for (v in variants.dropLast(1)) {
            assertNull(v.name, v.natLocalIp)
            assertEquals(v.name, "10.35.13.4",
                v.addresses.first().first)
        }
        // No rung leaks/configures IPv6.
        for (v in variants) {
            assertTrue(v.addresses.none { ':' in it.first })
            assertTrue(v.routes.none { ':' in it })
        }
    }

    private fun ipPacket(protocol: Int, src: String,
                         dst: String, payload: ByteArray,
                         fragField: Int = 0): ByteArray {
        val total = 20 + payload.size
        val p = ByteArray(total)
        p[0] = 0x45
        p[2] = (total ushr 8).toByte()
        p[3] = total.toByte()
        p[6] = (fragField ushr 8).toByte()
        p[7] = fragField.toByte()
        p[8] = 64
        p[9] = protocol.toByte()
        parse(src).copyInto(p, 12)
        parse(dst).copyInto(p, 16)
        payload.copyInto(p, 20)
        putChecksum(p, 10, checksum(p, 0, 20))
        return p
    }

    private fun parse(ip: String): ByteArray =
        ip.split('.').map { it.toInt().toByte() }
            .toByteArray()

    private fun checksum(b: ByteArray, offset: Int,
                         length: Int,
                         pseudo: ByteArray? = null): Int {
        var sum = 0L
        fun add(data: ByteArray, off: Int, len: Int) {
            var i = off
            while (i + 1 < off + len) {
                sum += ((data[i].toInt() and 0xff) shl 8) or
                    (data[i + 1].toInt() and 0xff)
                i += 2
            }
            if (i < off + len)
                sum += (data[i].toInt() and 0xff) shl 8
        }
        if (pseudo != null) add(pseudo, 0, pseudo.size)
        add(b, offset, length)
        while (sum ushr 16 != 0L)
            sum = (sum and 0xffff) + (sum ushr 16)
        return sum.inv().toInt() and 0xffff
    }

    private fun putChecksum(b: ByteArray, offset: Int,
                            value: Int) {
        b[offset] = (value ushr 8).toByte()
        b[offset + 1] = value.toByte()
    }

    private fun pseudoHeader(p: ByteArray): ByteArray {
        val pseudo = ByteArray(12)
        p.copyInto(pseudo, 0, 12, 20)
        pseudo[9] = p[9]
        val l4Length = p.size - 20
        pseudo[10] = (l4Length ushr 8).toByte()
        pseudo[11] = l4Length.toByte()
        return pseudo
    }

    private fun assertChecksumsValid(p: ByteArray) {
        assertEquals("IP header checksum",
            0, checksum(p, 0, 20))
        val protocol = p[9].toInt() and 0xff
        if (protocol == 6 || protocol == 17) {
            val off = if (protocol == 6) 20 + 16 else 20 + 6
            val stored = ((p[off].toInt() and 0xff) shl 8) or
                (p[off + 1].toInt() and 0xff)
            if (!(protocol == 17 && stored == 0))
                assertEquals("L4 checksum", 0,
                    checksum(p, 20, p.size - 20,
                        pseudoHeader(p)))
        }
    }

    @Test fun outboundTcpRewriteKeepsChecksums() {
        val tcp = ByteArray(20 + 5)
        tcp[12] = 0x50
        "hello".toByteArray().copyInto(tcp, 20)
        val packet = ipPacket(6, "172.19.0.5",
            "93.184.216.34", tcp)
        putChecksum(packet, 20 + 16, checksum(
            packet, 20, packet.size - 20,
            pseudoHeader(packet)))
        val out = PppNat.rewriteOutbound(
            packet, "172.19.0.5", "10.35.13.4")
        assertArrayEquals(parse("10.35.13.4"),
            out.copyOfRange(12, 16))
        assertArrayEquals(parse("93.184.216.34"),
            out.copyOfRange(16, 20))
        assertChecksumsValid(out)
        // Input never mutated.
        assertArrayEquals(parse("172.19.0.5"),
            packet.copyOfRange(12, 16))
        // The reply (dst = IPCP address) rewrites back to
        // the synthetic TUN address, checksums valid.
        val reply = ipPacket(6, "93.184.216.34",
            "10.35.13.4", tcp)
        putChecksum(reply, 20 + 16, checksum(
            reply, 20, reply.size - 20,
            pseudoHeader(reply)))
        val back = PppNat.rewriteInbound(
            reply, "10.35.13.4", "172.19.0.5")
        assertArrayEquals(parse("172.19.0.5"),
            back.copyOfRange(16, 20))
        assertChecksumsValid(back)
    }

    @Test fun inboundUdpRewriteAndZeroChecksumKept() {
        val udp = ByteArray(8 + 4)
        udp[5] = 12
        val packet = ipPacket(17, "10.35.53.1",
            "10.239.37.172", udp)
        putChecksum(packet, 20 + 6, checksum(
            packet, 20, packet.size - 20,
            pseudoHeader(packet)))
        val out = PppNat.rewriteInbound(
            packet, "10.239.37.172", "172.19.0.5")
        assertArrayEquals(parse("172.19.0.5"),
            out.copyOfRange(16, 20))
        assertChecksumsValid(out)

        // UDP checksum 0 = no checksum: stays 0.
        val noChecksum = ipPacket(17, "172.19.0.5",
            "10.35.53.1", udp)
        val rewritten = PppNat.rewriteOutbound(
            noChecksum, "172.19.0.5", "10.35.13.4")
        assertEquals(0, ((rewritten[26].toInt() and 0xff)
            shl 8) or (rewritten[27].toInt() and 0xff))
        assertChecksumsValid(rewritten)
    }

    @Test fun icmpAndFragmentsAndNonMatching() {
        val icmp = byteArrayOf(8, 0, 0, 0, 0, 1, 0, 1)
        val packet = ipPacket(1, "172.19.0.5",
            "10.35.13.1", icmp)
        putChecksum(packet, 22, checksum(packet, 20, 8))
        val out = PppNat.rewriteOutbound(
            packet, "172.19.0.5", "10.35.13.4")
        assertChecksumsValid(out)
        // ICMP checksum does not cover addresses.
        assertArrayEquals(packet.copyOfRange(20, 28),
            out.copyOfRange(20, 28))

        // Non-first fragment: only the IP checksum moves.
        val fragment = ipPacket(6, "172.19.0.5",
            "93.184.216.34", ByteArray(16),
            fragField = 0x0001)
        val fragOut = PppNat.rewriteOutbound(
            fragment, "172.19.0.5", "10.35.13.4")
        assertEquals(0, checksum(fragOut, 0, 20))
        assertArrayEquals(fragment.copyOfRange(20, 36),
            fragOut.copyOfRange(20, 36))

        // Non-matching source / malformed: unchanged.
        val other = ipPacket(6, "192.168.1.2",
            "93.184.216.34", ByteArray(20))
        assertArrayEquals(other, PppNat.rewriteOutbound(
            other, "172.19.0.5", "10.35.13.4"))
        val malformed = byteArrayOf(0x45, 0, 0)
        assertArrayEquals(malformed,
            PppNat.rewriteOutbound(
                malformed, "172.19.0.5", "10.35.13.4"))
    }
}
