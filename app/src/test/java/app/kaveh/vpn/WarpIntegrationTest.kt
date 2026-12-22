package app.kaveh.vpn

/* WARP integration tests. WARP behaviour follows LxBox
 * (Leadaxe, GPL-3.0); see THIRD_PARTY_NOTICES.md. */

import app.kaveh.vpn.core.ConfigParser
import app.kaveh.vpn.core.ConfigStore
import app.kaveh.vpn.core.EngineKind
import app.kaveh.vpn.core.EngineRouter
import app.kaveh.vpn.core.HandshakeTester
import app.kaveh.vpn.core.MasqueAccount
import app.kaveh.vpn.core.Protocol
import app.kaveh.vpn.core.RealDelay
import app.kaveh.vpn.core.ServerConfig
import app.kaveh.vpn.core.WarpAccount
import app.kaveh.vpn.core.WarpAwgParams
import app.kaveh.vpn.core.XrayConfigBuilder
import app.kaveh.vpn.core.masque.MasqueVHttp
import app.kaveh.vpn.core.warpMasqueNode
import app.kaveh.vpn.core.warpWgNode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.util.Base64

/**
 * WARP integration wiring: MASQUE protocol routing, Xray
 * builder legs (auto/h3/h2, learned winner), chain/fragment
 * rejection, masque:// link parsing, store round-trip, and
 * the AWG node carrying a generated I1 through the same
 * AwgParams the connect engine parses.
 */
class WarpIntegrationTest {

    private val mqAcc = MasqueAccount(
        privKeyDer = "MHcCAQEEIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8goAoGCCqGSM49AwEHoUQDQgAEAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4/QA==",
        serverPubDer = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4/QA==",
        clientV4 = "172.16.0.2",
        clientV6 = "2606:4700:110:8a36::2",
        server = "162.159.198.2", port = 443)

    private fun mqNode(vhttp: String = "auto") =
        warpMasqueNode(mqAcc, sni = "www.microsoft.com",
            vhttp = vhttp)

    @Test fun masqueRoutesToXray() {
        assertEquals(EngineKind.XRAY,
            EngineRouter.engineFor(Protocol.MASQUE))
        assertTrue(RealDelay.isRealDelayProtocol(
            Protocol.MASQUE))
        assertFalse(RealDelay.needsTcpFilter(mqNode()))
        assertEquals("پینگ MASQUE",
            HandshakeTester.testLabelFa(Protocol.MASQUE))
        // HandshakeTester alone must not fake a number.
        val r = HandshakeTester.test(mqNode(), 1000)
        assertFalse(r.ok)
        assertTrue(r.infraError)
    }

    @Test fun builderLegs() {
        XrayConfigBuilder.masqueAutoLeg.reset()
        val auto = XrayConfigBuilder.build(mqNode())
        assertTrue(auto.contains("\"protocol\": \"masque\"") ||
            auto.contains("\"protocol\":\"masque\""))
        assertTrue(auto.contains("\"alpn\":[\"h3\"]"))
        assertTrue(auto.contains("\"tag\":\"proxy\""))
        val h2 = XrayConfigBuilder.buildForTest(
            mqNode(), masqueLeg = MasqueVHttp.H2)
        assertTrue(h2.contains("\"alpn\":[\"h2\"]"))
        // Explicit h3 node never silently becomes h2.
        val h3 = XrayConfigBuilder.build(mqNode("h3"))
        assertTrue(h3.contains("\"alpn\":[\"h3\"]"))
        // Learned winner drives auto build (connect path).
        XrayConfigBuilder.masqueAutoLeg
            .recordSuccess(MasqueVHttp.H2)
        val learned = XrayConfigBuilder.build(mqNode())
        assertTrue(learned.contains("\"alpn\":[\"h2\"]"))
        XrayConfigBuilder.masqueAutoLeg.reset()
        // No mux/fragment on MASQUE.
        assertFalse(XrayConfigBuilder.muxApplies(mqNode()))
        assertFalse(XrayConfigBuilder
            .fragmentApplies(mqNode()))
    }

    @Test fun builderRejectsChainAndBadKeys() {
        val chain = ServerConfig(
            id = "c", name = "chain", protocol = Protocol.SOCKS,
            host = "127.0.0.1", port = 1080)
        try {
            XrayConfigBuilder.build(mqNode(), chain = chain)
            fail("MASQUE through chain must throw")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("MASQUE"))
        }
        val bad = mqNode().copy(params =
            mqNode().params - "privateKey")
        try {
            XrayConfigBuilder.build(bad)
            fail("missing MASQUE key must throw")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("MASQUE"))
        }
    }

    @Test fun masqueLinkParses() {
        val priv = "MHcCAQEEIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8goAoGCCqGSM49AwEHoUQDQgAEAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4_QA"
        val link = "masque://$priv@162.159.198.2:443" +
            "?publickey=MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4/QA==" +
            "&address=172.16.0.2/32,2606:4700:110:8a36::2/128" +
            "&profile=cloudflare&vhttp=h2&mtu=1280" +
            "&sni=www.microsoft.com&idle_timeout=300s" +
            "&keep_alive=30s#My%20WARP"
        val cfg = ConfigParser.parseLink(link, "Manual")
        assertNotNull(cfg)
        cfg!!
        assertEquals(Protocol.MASQUE, cfg.protocol)
        assertEquals("162.159.198.2", cfg.host)
        assertEquals("h2", cfg.params["vhttp"])
        assertEquals("www.microsoft.com", cfg.params["sni"])
        val json = XrayConfigBuilder.build(cfg)
        assertTrue(json.contains("\"alpn\":[\"h2\"]"))
        // In a pasted blob among other links too.
        val many = ConfigParser.parseMany(link, "Manual")
        assertEquals(1, many.size)
        assertEquals(Protocol.MASQUE, many[0].protocol)
    }

    @Test fun storeRoundTrip() {
        val node = mqNode()
        val back = ConfigStore.deserialize(
            ConfigStore.serialize(node))
        assertNotNull(back)
        assertEquals(Protocol.MASQUE, back!!.protocol)
        assertEquals(node.params["privateKey"],
            back.params["privateKey"])
        assertTrue(back.isWarpGenerated)
    }

    @Test fun awgNodeParsesInEngine() {
        val acc = WarpAccount(
            privKey = Base64.getEncoder()
                .encodeToString(ByteArray(32) { 1 }),
            peerPub = Base64.getEncoder()
                .encodeToString(ByteArray(32) { 2 }),
            clientV4 = "172.16.0.2",
            clientV6 = "2606:4700:110:1::2",
            clientId = "AAEC")
        val node = warpWgNode(acc, "162.159.192.1:2408",
            awg = WarpAwgParams(id = "www.microsoft.com"))
        assertEquals(Protocol.AMNEZIAWG, node.protocol)
        val parsed = app.kaveh.vpn.core.wg.AwgParams
            .fromConfig(node)
        assertEquals(4, parsed.jc)
        assertEquals(1, parsed.iPackets.size)
        assertTrue(parsed.iPackets[0].startsWith("<b 0x"))
        assertEquals(null, parsed.validate())
        // Reserved opt-in flows into the engine params.
        val withReserved = warpWgNode(acc,
            "162.159.192.1:2408",
            awg = WarpAwgParams(id = "www.microsoft.com"),
            includeReserved = true)
        val rp = app.kaveh.vpn.core.wg.AwgParams
            .fromConfig(withReserved)
        assertTrue(rp.reserved != null &&
            rp.reserved!!.size == 3)
        assertEquals(null, rp.validate())
    }
}
