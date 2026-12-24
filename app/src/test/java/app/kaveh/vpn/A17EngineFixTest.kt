package app.kaveh.vpn

import app.kaveh.vpn.core.BestPicker
import app.kaveh.vpn.core.ConfigTools
import app.kaveh.vpn.core.HandshakeResult
import app.kaveh.vpn.core.HandshakeTester
import app.kaveh.vpn.core.Protocol
import app.kaveh.vpn.core.ServerConfig
import app.kaveh.vpn.core.ConfigStore
import app.kaveh.vpn.core.TestPlan
import app.kaveh.vpn.core.TestResultMerge
import app.kaveh.vpn.core.TunRoutePlan
import app.kaveh.vpn.core.openvpn.TunnelixOvpnProfile
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/** A17 log regressions: honest ping numbers, alive-without-
 *  number model, OpenConnect no-login ping gate shape,
 *  OpenVPN allow-compression, PPP TUN ladder. */
class A17EngineFixTest {
    private fun cfg(id: String, ping: Long? = null,
                    alive: Boolean? = null,
                    error: Boolean = false) = ServerConfig(
        id = id, name = id, protocol = Protocol.SSTP,
        host = "h.example", port = 443, pingMs = ping,
        alive = alive,
        params = if (error)
            mapOf("test_error" to "dead") else emptyMap())

    @Test fun aliveNoMsResultHasNoNumber() {
        val r = HandshakeResult.aliveNoMs("gate answered")
        assertTrue(r.ok)
        assertTrue(r.alive)
        assertNull(r.ms)
    }

    @Test fun zeroOrNegativePingRejected() {
        try {
            HandshakeResult(true, 0, "fake")
            fail("0ms ping must be rejected")
        } catch (expected: IllegalArgumentException) { }
        try {
            HandshakeResult(true, -5, "fake")
            fail("negative ping must be rejected")
        } catch (expected: IllegalArgumentException) { }
    }

    @Test fun mergeKeepsAliveWithoutNumber() {
        val merged = TestResultMerge.apply(cfg("a"),
            HandshakeResult.aliveNoMs("SSTP gate"), 1000)
        assertEquals(true, merged.alive)
        assertNull(merged.pingMs)
        assertNull(merged.params["test_error"])
        assertTrue(TestResultMerge.isFresh(merged, 2000))
        val dead = TestResultMerge.apply(cfg("a"),
            HandshakeResult(false, null, "no answer"), 1000)
        assertEquals(false, dead.alive)
        assertNull(dead.pingMs)
    }

    @Test fun storeRoundTripsAliveAndReadsOldFormat() {
        val c = cfg("a", alive = true)
        assertEquals(true,
            ConfigStore.deserialize(ConfigStore.serialize(c))?.alive)
        // 17-column legacy line: alive unknown, not false.
        val legacy = ConfigStore.serialize(c)
            .split("\t").take(17).joinToString("\t")
        assertNull(ConfigStore.deserialize(legacy)?.alive)
    }

    @Test fun bestPickerPrefersNumberedThenAlive() {
        val aliveOnly = cfg("alive", alive = true)
        val numbered = cfg("num", ping = 900, alive = true)
        val dead = cfg("dead", alive = false, error = true)
        assertEquals("num",
            BestPicker.pickBest(listOf(aliveOnly, numbered))
                ?.id)
        assertEquals("alive",
            BestPicker.pickBest(listOf(dead, aliveOnly))?.id)
        assertNull(BestPicker.pickBest(listOf(dead)))
    }

    @Test fun sortAndTestOrderAliveBeforeUntested() {
        val list = listOf(cfg("untested"),
            cfg("dead", alive = false, error = true),
            cfg("alive", alive = true),
            cfg("num", ping = 50, alive = true))
        assertEquals(
            listOf("num", "alive", "untested", "dead"),
            ConfigTools.sortByPing(list).map { it.id })
        assertEquals(
            listOf("num", "alive", "untested", "dead"),
            TestPlan.orderForTest(list).map { it.id })
    }

    @Test fun pingNeverLogsIn() {
        for (p in Protocol.values())
            assertFalse(p.name, TestPlan.isFullConnect(p))
        assertFalse(HandshakeTester
            .isFullConnectProtocol(Protocol.OPENCONNECT))
    }

    @Test fun openConnectPingShapeSendsNoCredentials() {
        val nc = HandshakeTester.ocPingRequest(
            "nc", "vpn.example.com", 443)
        assertEquals("POST", nc.method)
        assertTrue(nc.body!!.contains("type=\"init\""))
        assertFalse(nc.body.contains("password"))
        assertFalse(nc.body.contains("username"))
        // vc262: ping shapes are connect's first step per
        // family (GP POSTs prelogin with an empty form;
        // Pulse/F5 GET /). None carries credentials.
        for (family in listOf("gp", "pulse", "f5")) {
            val shape = HandshakeTester.ocPingRequest(
                family, "vpn.example.com", 443)
            assertTrue(shape.body.isNullOrEmpty())
        }
        assertEquals("POST", HandshakeTester
            .ocPingRequest("gp", "vpn.example.com", 443)
            .method)
        assertEquals("GET", HandshakeTester
            .ocPingRequest("pulse", "vpn.example.com", 443)
            .method)
        assertEquals("GET", HandshakeTester
            .ocPingRequest("f5", "vpn.example.com", 443)
            .method)
    }

    @Test fun openConnectPingAcceptanceNeedsGatewayProof() {
        val markers = listOf("config-auth")
        assertTrue(HandshakeTester.ocPingAccepted(
            200, "<config-auth>", markers))
        assertTrue(HandshakeTester.ocPingAccepted(
            401, "", markers))
        // Random HTTPS root: not proof of a gateway.
        assertFalse(HandshakeTester.ocPingAccepted(
            200, "<html>hello</html>", markers))
        assertFalse(HandshakeTester.ocPingAccepted(
            null, "<config-auth>", markers))
    }

    @Test fun allowCompressionAsymDoesNotEnableFraming() {
        val profile = TunnelixOvpnProfile.parse(
            """
            client
            dev tun
            proto udp
            remote vpn.example.com 1194
            cipher AES-128-CBC
            auth SHA1
            allow-compression asym
            <ca>
            -----BEGIN CERTIFICATE-----
            MIIB
            -----END CERTIFICATE-----
            </ca>
            """.trimIndent())
        assertNull(profile.compression)
    }

    @Test fun pppTunLadderHasRetryDef1AndMtuRungs() {
        val variants = TunRoutePlan.pppVariants(
            "10.35.13.6", "10.35.53.1", "10.35.53.2")
        val names = variants.map { it.name }
        assertEquals("reference", names.first())
        assertTrue("reference-retry" in names)
        assertTrue("def1" in names)
        assertTrue("mtu-default" in names)
        val def1 = variants.first { it.name == "def1" }
        assertEquals(
            listOf("0.0.0.0/1", "128.0.0.0/1"), def1.routes)
        assertEquals(0,
            variants.first { it.name == "mtu-default" }.mtu)
        // No rung configures IPv6 (leak guard).
        for (v in variants) {
            assertTrue(v.addresses.none { ':' in it.first })
            assertTrue(v.routes.none { ':' in it })
        }
    }

    @Test fun pppTunRejectsUnsettableLocalAddress() {
        for (bad in listOf("127.0.0.1", "224.0.0.1",
                "255.255.255.255")) {
            try {
                TunRoutePlan.pppVariants(bad, null, null)
                fail("$bad must be rejected")
            } catch (expected: IllegalArgumentException) { }
        }
    }
}
