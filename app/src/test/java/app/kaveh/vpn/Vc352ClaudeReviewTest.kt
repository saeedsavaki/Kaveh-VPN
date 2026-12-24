package app.kaveh.vpn

import app.kaveh.vpn.core.openconnect.GpProto
import app.kaveh.vpn.core.ppp.L2tpClient
import app.kaveh.vpn.core.openvpn.TunnelixOvpnProfile
import app.kaveh.vpn.service.AlwaysOnPolicy
import app.kaveh.vpn.service.BootPolicy
import org.junit.Assert.*
import org.junit.Test

/** vc352: Claude review of v0.6 fixes + IKE/GP/Pulse. */
class Vc352ClaudeReviewTest {

    @Test fun waitForNetworkCapped() {
        assertTrue(AlwaysOnPolicy.shouldWaitForNetwork(true, 0))
        assertTrue(AlwaysOnPolicy.shouldWaitForNetwork(
            true, AlwaysOnPolicy.NET_WAIT_CAP_MS - 1))
        assertFalse(AlwaysOnPolicy.shouldWaitForNetwork(
            true, AlwaysOnPolicy.NET_WAIT_CAP_MS))
        assertFalse(AlwaysOnPolicy.shouldWaitForNetwork(false, 0))
    }

    @Test fun keyExpiryMarker() {
        assertTrue(AlwaysOnPolicy.isKeyExpiry(
            "پایان عمر کلید IKE؛ اتصال بسته شد"))
        assertTrue(AlwaysOnPolicy.isKeyExpiry(
            "پایان عمر کلید GlobalProtect"))
        assertFalse(AlwaysOnPolicy.isKeyExpiry(
            "سرور جواب نمی‌ده"))
    }

    @Test fun ikeExpiryDelay() {
        val t0 = 1_000_000L
        // 3600s lifetime, margin 60s -> close at +3540s.
        assertEquals(3540_000L, L2tpClient.ikeExpiryDelayMs(
            3600, t0, t0))
        assertEquals(0L, L2tpClient.ikeExpiryDelayMs(
            3600, t0, t0 + 3540_000L))
        assertTrue(L2tpClient.ikeExpiryDelayMs(
            3600, t0, t0 + 3600_000L)!! < 0)
        // No lifetime said -> null.
        // vc362 bug 19: absent lifetime defaults to 8h.
        assertEquals((28800L - 60) * 1000,
            L2tpClient.ikeExpiryDelayMs(null, t0, t0))
        assertNull(L2tpClient.ikeExpiryDelayMs(3600, 0, t0))
        // Bogus tiny lifetime floored to 120s, margin 12s.
        assertEquals(108_000L, L2tpClient.ikeExpiryDelayMs(
            10, t0, t0))
    }

    @Test fun gpExpiryDelay() {
        val t0 = 2_000_000L
        assertEquals(3540_000L, GpProto.expiryDelayMs(
            3600, 0, t0, t0))
        // Smallest positive wins.
        assertEquals(540_000L, GpProto.expiryDelayMs(
            3600, 600, t0, t0))
        assertNull(GpProto.expiryDelayMs(0, 0, t0, t0))
        assertNull(GpProto.expiryDelayMs(3600, 0, 0, t0))
        assertEquals(108_000L, GpProto.expiryDelayMs(
            30, 0, t0, t0))
    }

    @Test fun bootPolicy() {
        assertTrue(BootPolicy.shouldStart(
            "android.intent.action.BOOT_COMPLETED", true))
        assertTrue(BootPolicy.shouldStart(
            "android.intent.action.QUICKBOOT_POWERON", true))
        assertFalse(BootPolicy.shouldStart(
            "android.intent.action.BOOT_COMPLETED", false))
        assertFalse(BootPolicy.shouldStart(
            "android.intent.action.TIME_SET", true))
        assertFalse(BootPolicy.shouldStart(null, true))
    }

    @Test fun pullFilterDecisionAndParse() {
        val f = listOf("ignore" to "redirect-gateway",
            "reject" to "dhcp-option DNS 10.",
            "accept" to "route")
        assertEquals("ignore", TunnelixOvpnProfile
            .pullFilterDecision(f, "redirect-gateway def1"))
        assertEquals("reject", TunnelixOvpnProfile
            .pullFilterDecision(f, "dhcp-option DNS 10.0.0.1"))
        assertEquals("accept", TunnelixOvpnProfile
            .pullFilterDecision(f, "route 10.0.0.0 255.0.0.0"))
        assertEquals("accept", TunnelixOvpnProfile
            .pullFilterDecision(f, "ping 10"))
        // First match wins.
        assertEquals("accept", TunnelixOvpnProfile
            .pullFilterDecision(listOf(
                "accept" to "route",
                "ignore" to "route-ipv6"),
                "route-ipv6 ::/0"))
        val prof = TunnelixOvpnProfile.parse(
            "client\ndev tun\nremote vpn.example.com 1194 udp\n" +
            "pull-filter ignore \"redirect-gateway\"\n" +
            "pull-filter reject \"dhcp-option\"\n" +
            "<ca>\n-----BEGIN CERTIFICATE-----\nAAAA\n" +
            "-----END CERTIFICATE-----\n</ca>\n")
        assertEquals(listOf("ignore" to "redirect-gateway",
            "reject" to "dhcp-option"), prof.pullFilters)
    }
}
