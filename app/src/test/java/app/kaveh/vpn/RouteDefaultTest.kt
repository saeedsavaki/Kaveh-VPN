package app.kaveh.vpn

import app.kaveh.vpn.core.openvpn.TunnelixOpenVpnClient
import app.kaveh.vpn.core.openvpn.TunnelixOvpnProfile
import app.kaveh.vpn.core.LeakCheck
import app.kaveh.vpn.core.ConfigStore
import app.kaveh.vpn.core.HandshakeResult
import app.kaveh.vpn.core.PingLabel
import app.kaveh.vpn.core.Protocol
import app.kaveh.vpn.core.ServerConfig
import app.kaveh.vpn.core.TestLevel
import app.kaveh.vpn.core.TestResultMerge
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.File

/**
 * Claude v0.8 review: OpenVPN route.c treats "default"
 * in any route slot as unspecified. Profile + pushed.
 */
class RouteDefaultTest {

    private fun profile(vararg routeLines: String) =
        TunnelixOvpnProfile.parse(
            (listOf(
                "client", "dev tun", "proto udp",
                "remote vpn.example.com 1194",
                "data-ciphers AES-256-GCM",
                "auth SHA256") + routeLines)
                .joinToString("\n"))

    @Test fun profileMaskAndGatewayDefault() {
        // The reported regression.
        val p = profile("route 1.2.3.4 default default")
        assertEquals(listOf("1.2.3.4/32"), p.routes)
        assertTrue(p.excludedRoutes.isEmpty())
        // Metric slot default too.
        val q = profile(
            "route 10.0.0.0 255.0.0.0 default default")
        assertEquals(listOf("10.0.0.0/8"), q.routes)
        assertTrue(q.excludedRoutes.isEmpty())
    }

    @Test fun profileNetGatewayStillExcluded() {
        val p = profile(
            "route 192.168.1.0 default net_gateway",
            "route 10.0.0.0 255.0.0.0 net_gateway")
        assertEquals(
            listOf("192.168.1.0/32", "10.0.0.0/8"),
            p.excludedRoutes)
        assertTrue(p.routes.isEmpty())
    }

    @Test fun profileNetworkDefaultInvalid() {
        try {
            profile("route default default default")
            fail("network=default must be rejected")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("default"))
        }
    }

    @Test fun profileRouteIpv6DefaultGateway() {
        // route-ipv6 prefix [gateway] [metric]: no mask.
        val p = profile(
            "route-ipv6 2001:db8::1 default",
            "route-ipv6 2001:db8::/32 default",
            "route-ipv6 2001:db8:1::1 net_gateway",
            "route-ipv6 2001:db8:2:: 64 net_gateway")
        assertEquals(
            listOf("2001:db8::1/128", "2001:db8::/32"),
            p.routes)
        assertEquals(
            listOf("2001:db8:1::1/128",
                "2001:db8:2::/64"),
            p.excludedRoutes)
    }

    @Test fun profileInvalidMaskStillRejected() {
        try {
            profile("route 10.0.0.0 255.0.255.0")
            fail("non-contiguous mask must be rejected")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("mask"))
        }
    }

    private fun pushed(line: String, v6: Boolean = false) =
        TunnelixOpenVpnClient.pushedRoute(
            line.split(" "), v6)

    @Test fun pushedMaskAndGatewayDefault() {
        val (entry, excluded, err) =
            pushed("route 1.2.3.4 default default")
        assertEquals("1.2.3.4/32", entry)
        assertFalse(excluded)
        assertNull(err)
        val (e2, x2, err2) = pushed(
            "route 10.0.0.0 255.0.0.0 default default")
        assertEquals("10.0.0.0/8", e2)
        assertFalse(x2)
        assertNull(err2)
    }

    @Test fun pushedNetGatewayExcluded() {
        val (entry, excluded, err) = pushed(
            "route 192.168.1.0 default net_gateway")
        assertEquals("192.168.1.0/32", entry)
        assertTrue(excluded)
        assertNull(err)
    }

    @Test fun pushedNetworkDefaultInvalid() {
        val (entry, _, err) =
            pushed("route default default default")
        assertNull(entry)
        assertTrue(err!!.contains("default"))
    }

    @Test fun pushedRouteIpv6DefaultGateway() {
        val (e1, x1, err1) = pushed(
            "route-ipv6 2001:db8::1 default", true)
        assertEquals("2001:db8::1/128", e1)
        assertFalse(x1); assertNull(err1)
        val (e2, x2, err2) = pushed(
            "route-ipv6 2001:db8::/32 default", true)
        assertEquals("2001:db8::/32", e2)
        assertFalse(x2); assertNull(err2)
        val (e3, x3, err3) = pushed(
            "route-ipv6 2001:db8:1::1 net_gateway", true)
        assertEquals("2001:db8:1::1/128", e3)
        assertTrue(x3); assertNull(err3)
    }

    @Test fun pushedInvalidStillRejected() {
        assertTrue(pushed("route 10.0.0.0 bogus")
            .third!!.contains("mask"))
        assertTrue(pushed("route evil.example.com default")
            .third!!.contains("non-IP"))
        assertTrue(pushed("route-ipv6 2001:db8::/999", true)
            .third!!.contains("invalid"))
    }

    @Test fun sharingDecryptFailTextNotClaimingOn() {
        // Claude service review: empty (undecryptable)
        // sharing password must not read as "on".
        val src = listOf(
            "app/src/main/java/app/kaveh/vpn/" +
                "MainActivity.kt",
            "src/main/java/app/kaveh/vpn/MainActivity.kt")
            .map { File(it) }.firstOrNull { it.exists() }
            ?.readText() ?: throw AssertionError(
                "MainActivity not found")
        assertTrue(src.contains(
            "رمز خوانده نشد، اشتراک خاموش است"))
        assertTrue(src.contains("pw.isEmpty()"))
    }

    @Test fun masqueLegPersistedAndRestored() {
        // Claude MASQUE patch: winner leg survives a
        // process restart via prefs "kaveh"/masque_leg,
        // restored in service (tile/auto/always-on)
        // and before the MainActivity probe.
        fun src(rel: String) = listOf(
            "app/src/main/java/app/kaveh/vpn/$rel",
            "src/main/java/app/kaveh/vpn/$rel")
            .map { File(it) }.firstOrNull { it.exists() }
            ?.readText() ?: throw AssertionError(
                "$rel not found")
        val main = src("MainActivity.kt")
        val svc = src("service/KavehVpnService.kt")
        assertTrue(main.contains(
            "putString(\"masque_leg\""))
        assertTrue(main.contains(
            "getString(\"masque_leg\""))
        assertTrue(svc.contains(
            "getString(\"masque_leg\""))
        assertTrue(svc.contains("learnedLeg() == null"))
    }

    @Test fun leakCheckDefaultTimeouts() {
        // Claude: 3s/endpoint + 6s/round timed out on
        // slow tunnels; defaults are now 8s/20s.
        var now = 0L
        val timeouts = mutableListOf<Int>()
        LeakCheck.run(
            fetch = { _, t ->
                timeouts += t; now += t
                LeakCheck.FetchResult(null, "timeout") },
            log = {}, nowMs = { now },
            sleep = { now += it })
        assertEquals(8_000, timeouts.first())
        // 2 rounds x (8+8+4)s = 6 endpoint starts.
        assertEquals(6, timeouts.size)
    }


    @Test fun pingLabelByTestLevelForAll() {
        // Saeid 2026-12-25: label every number by
        // testLevel, handshake number kept.
        assertEquals("600 ms · واقعی", PingLabel.format(
            600, TestLevel.FULL_CONNECTION))
        assertEquals("80 ms · دست‌دهی", PingLabel.format(
            80, TestLevel.HANDSHAKE))
        fun cfg(p: Protocol) =
            ServerConfig("x", "x", p, "h", 443)
        // Xray real traffic and WARP/MASQUE = واقعی;
        // gate probes = دست‌دهی.
        assertEquals(TestLevel.FULL_CONNECTION,
            TestResultMerge.levelFor(cfg(Protocol.VLESS)))
        assertEquals(TestLevel.FULL_CONNECTION,
            TestResultMerge.levelFor(cfg(Protocol.MASQUE)))
        assertEquals(TestLevel.HANDSHAKE,
            TestResultMerge.levelFor(cfg(Protocol.L2TP)))
        assertEquals(TestLevel.HANDSHAKE,
            TestResultMerge.levelFor(cfg(Protocol.SSTP)))
        val merged = TestResultMerge.apply(
            cfg(Protocol.VLESS),
            HandshakeResult(true, 600, "x"))
        assertEquals("600 ms · واقعی",
            PingLabel.format(merged))
        // Legacy stored Xray HANDSHAKE number migrates
        // to FULL_CONNECTION on load.
        val legacy = cfg(Protocol.VLESS).copy(
            pingMs = 600, alive = true,
            testLevel = TestLevel.HANDSHAKE)
        val loaded = ConfigStore.deserialize(
            ConfigStore.serialize(legacy))!!
        assertEquals(TestLevel.FULL_CONNECTION,
            loaded.testLevel)
        assertEquals("600 ms · واقعی",
            PingLabel.format(loaded))
    }
}
