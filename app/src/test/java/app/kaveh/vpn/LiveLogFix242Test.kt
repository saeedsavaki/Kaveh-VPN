package app.kaveh.vpn

import app.kaveh.vpn.core.TunRoutePlan
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * Live A17 log 2026-12-23 (v0.4-beta): L2TP IPCP up with
 * local=10.35.13.6 remote=10.35.13.1
 * dns=10.35.53.1,10.35.53.2, then establish() threw
 * "Cannot set address" on every attempt.
 *
 * vc252 correction: the old shape carried a synthetic
 * fd00:1::1/126 + ::/0 copied from the Xray TUN — no
 * reference PPP client does that when IPv6CP is down,
 * and it is the prime suspect for the rejection. vc242
 * also treated Builder.allowFamily(AF_INET6) as IPv6
 * capture; per the VpnService.Builder contract it is
 * the opposite: an unconfigured family is blocked,
 * while allowFamily lets that family bypass the VPN on
 * the underlying network (a leak). So every rung now
 * has NO IPv6 address, NO IPv6 route and no allowFamily
 * field at all, and the first rung is the reference
 * PPP shape: local/32, default route, negotiated DNS.
 */
class LiveLogFix242Test {

    private val variants = TunRoutePlan.pppVariants(
        "10.35.13.6", "10.35.53.1", "10.35.53.2")

    @Test
    fun referenceShapeFirst() {
        assertEquals(
            listOf("reference", "reference-retry", "def1",
                "prefix24", "single-dns",
                "prefix24-single-dns", "mtu-default",
                "synthetic-nat"),
            variants.map { it.name })
        val ref = variants[0]
        assertEquals(listOf("10.35.13.6" to 32),
            ref.addresses)
        assertEquals(listOf("0.0.0.0/0"), ref.routes)
        // Negotiated DNS only: no public pair appended
        // when the server gave DNS.
        assertEquals(listOf("10.35.53.1", "10.35.53.2"),
            ref.dns)
    }

    @Test
    fun noRungConfiguresOrAllowsIpv6() {
        for (v in variants) {
            assertTrue(
                "${v.name} has a synthetic IPv6 address",
                v.addresses.none { ':' in it.first })
            assertTrue(
                "${v.name} has an IPv6 route",
                v.routes.none { ':' in it })
            assertTrue(
                "${v.name} has IPv6 DNS",
                v.dns.none { ':' in it })
            // Full IPv4 coverage: /0, or the def1 /1 pair
            // (0.0.0.0/1 + 128.0.0.0/1) which together
            // cover the same space.
            assertTrue("${v.name} misses IPv4 full route",
                "0.0.0.0/0" in v.routes ||
                    ("0.0.0.0/1" in v.routes &&
                        "128.0.0.0/1" in v.routes))
        }
    }

    @Test
    fun diagnosticRungsVaryPrefixAndDnsCount() {
        val byName = variants.associateBy { it.name }
        assertEquals("10.35.13.6" to 24,
            byName.getValue("prefix24").addresses[0])
        assertEquals(listOf("10.35.53.1"),
            byName.getValue("single-dns").dns)
        assertEquals("10.35.13.6" to 32,
            byName.getValue("single-dns").addresses[0])
        assertEquals("10.35.13.6" to 24,
            byName.getValue("prefix24-single-dns")
                .addresses[0])
        assertEquals(listOf("10.35.53.1"),
            byName.getValue("prefix24-single-dns").dns)
    }

    @Test
    fun noProviderDnsFallsBackToPublic() {
        val vs = TunRoutePlan.pppVariants(
            "10.35.13.4", null, "0.0.0.0")
        assertEquals(listOf("1.1.1.1", "8.8.8.8"),
            vs[0].dns)
        assertEquals(listOf("1.1.1.1"),
            vs.first { it.name == "single-dns" }.dns)
    }

    @Test
    fun invalidLocalAddressThrows() {
        for (bad in listOf("0.0.0.0", "999.1.1.1", "",
                "fd00::1", "10.35.13")) {
            try {
                TunRoutePlan.pppVariants(bad, null, null)
                fail("accepted invalid local address: $bad")
            } catch (e: IllegalArgumentException) {
                // expected
            }
        }
    }
}
