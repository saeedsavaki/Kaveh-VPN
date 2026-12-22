package app.kaveh.vpn

import app.kaveh.vpn.core.OpenConnectAuthGuard
import app.kaveh.vpn.core.OpenConnectHost
import app.kaveh.vpn.core.OpenVpnTunState
import app.kaveh.vpn.core.TunRoutePlan
import app.kaveh.vpn.core.ppp.L2tpClient
import app.kaveh.vpn.core.ppp.MppeDirection
import app.kaveh.vpn.core.ppp.PppSession
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/** OpenVPN split-tunnel route plan + tun_builder state,
 *  L2TP rekey timing, MPPE stateful continuity, and the
 *  OpenConnect auth/host guards from the deep audit. */
class OpenVpnSplitRekeyTest {

    // ---------- TunRoutePlan.openVpn ----------

    @Test fun openVpnDef1CapturesIpv6() {
        val plan = TunRoutePlan.openVpn(
            includes = listOf("0.0.0.0/1", "128.0.0.0/1"),
            excludes = emptyList(),
            dns = listOf("10.8.0.1"),
            allowV4 = true, allowV6 = true)
        assertTrue("::/0" in plan.routes)
        assertTrue(plan.hasV6Route)
        assertTrue("10.8.0.1/32" in plan.routes)
    }

    @Test fun openVpnExcludesCarvedPerFamily() {
        val plan = TunRoutePlan.openVpn(
            includes = listOf("0.0.0.0/0", "::/0"),
            excludes = listOf("192.168.0.0/16",
                "2001:db8::/32"),
            dns = emptyList(),
            allowV4 = true, allowV6 = true)
        assertFalse("0.0.0.0/0" in plan.routes)
        assertFalse("::/0" in plan.routes)
        assertTrue(plan.routes.none {
            it.startsWith("192.168") })
        assertTrue(plan.routes.none {
            it.startsWith("2001:db8") })
        assertTrue(plan.hasV4Route && plan.hasV6Route)
    }

    @Test fun openVpnSplitProfileStaysSplit() {
        val plan = TunRoutePlan.openVpn(
            includes = listOf("10.0.0.0/8"),
            excludes = emptyList(),
            dns = listOf("8.8.8.8"),
            allowV4 = true, allowV6 = true)
        assertFalse("0.0.0.0/0" in plan.routes)
        assertFalse("::/0" in plan.routes)
        assertTrue("10.0.0.0/8" in plan.routes)
        assertTrue("8.8.8.8/32" in plan.routes)
    }

    @Test fun openVpnBlockIpv6CapturesAndDrops() {
        val plan = TunRoutePlan.openVpn(
            includes = listOf("0.0.0.0/0"),
            excludes = emptyList(),
            dns = emptyList(),
            allowV4 = true, allowV6 = false)
        assertTrue("::/0" in plan.routes)
    }

    @Test fun openVpnInvalidIncludeThrows() {
        try {
            TunRoutePlan.openVpn(
                includes = listOf("10.0.0.0/8",
                    "172.16.0.0/255.240.0.0"),
                excludes = emptyList(),
                dns = emptyList(),
                allowV4 = true, allowV6 = true)
            fail("invalid include must throw, not leak")
        } catch (expected: Exception) { }
    }

    @Test fun openVpnInvalidExcludeDroppedFailClosed() {
        val plan = TunRoutePlan.openVpn(
            includes = listOf("0.0.0.0/0"),
            excludes = listOf("not-a-route"),
            dns = emptyList(),
            allowV4 = true, allowV6 = true)
        assertTrue("0.0.0.0/0" in plan.routes)
    }

    // ---------- OpenConnect plan audit cases ----------

    @Test fun openConnectV6OnlySplitDoesNotCaptureV4() {
        val plan = TunRoutePlan.openConnect(
            includes = listOf("2001:db8::/32"),
            excludes = emptyList(),
            dns = listOf("1.1.1.1"))
        assertFalse("0.0.0.0/0" in plan.routes)
        assertTrue("2001:db8::/32" in plan.routes)
    }

    @Test fun openConnectExcludeAllV6NotResurrected() {
        val plan = TunRoutePlan.openConnect(
            includes = emptyList(),
            excludes = listOf("::/0"),
            dns = emptyList())
        assertTrue("0.0.0.0/0" in plan.routes)
        assertFalse(plan.routes.any { ':' in it })
    }

    @Test fun openConnectDef1CapturesV6() {
        val plan = TunRoutePlan.openConnect(
            includes = listOf("0.0.0.0/1", "128.0.0.0/1"),
            excludes = emptyList(),
            dns = emptyList())
        assertTrue("::/0" in plan.routes)
    }

    @Test fun openConnectInvalidIncludeThrows() {
        try {
            TunRoutePlan.openConnect(
                includes = listOf("10.0.0.0/8",
                    "172.16.0.0/255.240.0.0"),
                excludes = emptyList(),
                dns = emptyList())
            fail("invalid include must throw, not leak")
        } catch (expected: Exception) { }
    }

    // ---------- OpenVpnTunState ----------

    @Test fun tunStateResetClearsStaleRoutes() {
        val st = OpenVpnTunState()
        st.reset()
        st.addAddress("10.8.0.2", 24)
        st.addRoute("10.0.0.0", 8)
        st.addDnsServer("10.8.0.1")
        assertTrue(st.plan().routes.isNotEmpty())
        st.reset()
        assertTrue(st.addresses.isEmpty())
        assertTrue(st.dns.isEmpty())
        // No routes pushed after reset: plan must fail
        // closed (no DNS-only TUN leaking direct).
        var threw = false
        try { st.plan() } catch (e: Exception) { threw = true }
        assertTrue(threw)
    }

    @Test fun tunStateRerouteGwDef1() {
        val st = OpenVpnTunState()
        st.reset()
        st.addAddress("10.8.0.2", 24)
        st.rerouteGw(true, true, 0)
        val routes = st.plan().routes
        // def1 pair merges to the full v4 default.
        assertTrue("0.0.0.0/0" in routes)
        assertTrue("::/0" in routes)
    }

    @Test fun tunStateEmulateExcludeRoutes() {
        val st = OpenVpnTunState()
        st.reset()
        st.addAddress("10.8.0.2", 24)
        st.rerouteGw(true, false,
            OpenVpnTunState.EMULATE_EXCLUDE_ROUTES)
        // With EmulateExcludeRoutes the core reports the
        // default via add_route and carve-outs via
        // exclude_route.
        st.addRoute("0.0.0.0", 0)
        st.excludeRoute("192.168.0.0", 16)
        val routes = st.plan().routes
        assertFalse("0.0.0.0/0" in routes)
        assertTrue(routes.none { it.startsWith("192.168") })
        assertTrue(routes.isNotEmpty())
    }

    @Test fun tunStateRemoteHostIgnoredAndTapRejected() {
        val st = OpenVpnTunState()
        st.reset()
        assertTrue(st.addRoute("remote_host", 32))
        st.setRemoteAddress("203.0.113.7")
        st.addRoute("10.0.0.0", 8)
        assertFalse(st.plan().routes.any {
            it.contains("remote_host") })
        assertFalse(st.setLayer(2)) // TAP
        assertTrue(st.setLayer(3))
    }

    @Test fun tunStateAllowFamily() {
        val st = OpenVpnTunState()
        st.reset()
        st.setAllowFamily(2, true)
        st.setAllowFamily(10, false)
        assertTrue(st.allowV4)
        assertFalse(st.allowV6)
    }

    // ---------- L2TP rekey timing ----------

    @Test fun rekeyDueMargins() {
        val t0 = 1_000_000L
        // 3600s lifetime: rekey at 3300s (300s margin cap)
        assertEquals(t0 + 3_300_000L,
            L2tpClient.rekeyDueMs(t0, 3600))
        // 300s: 20% = 60s margin -> 240s
        assertEquals(t0 + 240_000L,
            L2tpClient.rekeyDueMs(t0, 300))
        // 120s: 20% = 24s -> 96s
        assertEquals(t0 + 96_000L,
            L2tpClient.rekeyDueMs(t0, 120))
        // Very short: 10s minimum margin, still before
        // expiry with room to retransmit.
        val due = L2tpClient.rekeyDueMs(t0, 30)
        assertEquals(t0 + 20_000L, due)
    }

    // ---------- MPPE stateful ----------

    @Test fun mppeStatefulContinuityAcrossPackets() {
        val key = ByteArray(16) { (it * 7 + 1).toByte() }
        val enc = MppeDirection(key, 128, stateless = false)
        val dec = MppeDirection(key, 128, stateless = false)
        repeat(300) { i ->
            val plain = "packet-$i".toByteArray() +
                ByteArray(20) { i.toByte() }
            val frame = enc.encrypt(plain)
            val back = dec.decrypt(frame)
            assertNotNull("packet $i", back)
            assertTrue(plain.contentEquals(back!!))
        }
    }

    @Test fun mppeStatefulLossDropsUntilFlush() {
        val key = ByteArray(16) { (it * 3 + 5).toByte() }
        val enc = MppeDirection(key, 128, stateless = false)
        val dec = MppeDirection(key, 128, stateless = false)
        // Lose packet 5; 6..255 must drop, 256 (flush)
        // resyncs and decrypts.
        var resynced = false
        for (i in 0..260) {
            val plain = "p$i".toByteArray()
            val frame = enc.encrypt(plain)
            if (i == 5) continue
            val back = dec.decrypt(frame)
            if (i in 6..255) assertNull("packet $i", back)
            if (i == 256) {
                assertNotNull(back)
                assertTrue(plain.contentEquals(back!!))
                resynced = true
            }
            if (i > 256) assertNotNull("packet $i", back)
        }
        assertTrue(resynced)
    }

    @Test fun mppeStatefulNoKeystreamReuse() {
        val key = ByteArray(16) { (it + 9).toByte() }
        val enc = MppeDirection(key, 128, stateless = false)
        val plain = ByteArray(32)
        val c1 = enc.encrypt(plain)
        val c2 = enc.encrypt(plain)
        // Same plaintext, same key, consecutive packets:
        // ciphertexts must differ (RC4 state advanced).
        assertFalse(c1.copyOfRange(2, c1.size)
            .contentEquals(c2.copyOfRange(2, c2.size)))
    }

    // ---------- PPP fragmentation ----------

    @Test fun fragmentIpv4SplitsAndChecksums() {
        val packet = ByteArray(1400)
        packet[0] = 0x45
        packet[2] = (1400 shr 8).toByte()
        packet[3] = 1400.toByte()
        packet[8] = 64
        packet[9] = 17
        for (i in 20 until 1400) packet[i] = (i % 251).toByte()
        val frags = PppSession.fragmentIpv4(packet, 576)
        assertTrue(frags.size >= 3)
        assertTrue(frags.all { it.size <= 576 })
        // Reassemble payload.
        val payload = frags.fold(ByteArray(0)) { acc, f ->
            acc + f.copyOfRange(20, f.size) }
        assertTrue(packet.copyOfRange(20, 1400)
            .contentEquals(payload))
        // MF set on all but last; offsets increase.
        frags.forEachIndexed { idx, f ->
            val flagsOff = ((f[6].toInt() and 0xff) shl 8) or
                (f[7].toInt() and 0xff)
            if (idx < frags.size - 1)
                assertTrue(flagsOff and 0x2000 != 0)
            else assertTrue(flagsOff and 0x2000 == 0)
        }
        // DF packet is not fragmented.
        val df = packet.copyOf()
        df[6] = 0x40
        assertEquals(1,
            PppSession.fragmentIpv4(df, 576).size)
    }

    // ---------- OpenConnect guards ----------

    @Test fun authGuardStopsFailedLoginLoop() {
        val g = OpenConnectAuthGuard()
        assertTrue(g.allow(null, "1:user|2:pass"))
        // Same form again = rejected credentials.
        assertFalse(g.allow("Login failed", "1:user|2:pass"))
        val g2 = OpenConnectAuthGuard()
        assertTrue(g2.allow(null, "1:user"))
        assertTrue(g2.allow(null, "2:pass"))
        assertTrue(g2.allow(null, "5:otp"))
        assertFalse(g2.allow("bad otp", "5:otp2"))
    }

    @Test fun openConnectHostValidation() {
        assertTrue(OpenConnectHost.isValid(
            "gateway.example.com"))
        assertTrue(OpenConnectHost.isValid("203.0.113.7"))
        assertTrue(OpenConnectHost.isValid("2001:db8::1"))
        assertTrue(OpenConnectHost.isValid("[2001:db8::1]"))
        assertFalse(OpenConnectHost.isValid(
            "gateway.example@evil.example"))
        assertFalse(OpenConnectHost.isValid("host/path"))
        assertFalse(OpenConnectHost.isValid("host?x=1"))
        assertFalse(OpenConnectHost.isValid(""))
        assertFalse(OpenConnectHost.isValid("ho st"))
    }
}
