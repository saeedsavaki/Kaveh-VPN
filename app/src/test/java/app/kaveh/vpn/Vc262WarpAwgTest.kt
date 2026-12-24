package app.kaveh.vpn

import app.kaveh.vpn.core.Protocol
import app.kaveh.vpn.core.ServerConfig
import app.kaveh.vpn.core.SsPlugin
import app.kaveh.vpn.core.WarpAccount
import app.kaveh.vpn.core.WarpAwgParams
import app.kaveh.vpn.core.WarpEndpointPool
import app.kaveh.vpn.core.XrayConfigBuilder
import app.kaveh.vpn.core.autoCandidates
import app.kaveh.vpn.core.warpNodeForCandidate
import app.kaveh.vpn.core.warpWgNode
import app.kaveh.vpn.core.wg.AwgParams
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.util.Base64
import kotlin.random.Random

/**
 * vc262 regressions (A17 log: SS/MASQUE core up but no
 * traffic, one German SS worked; WARP no server answered;
 * AmneziaWG no answer):
 * - WARP WG/AWG nodes carry client_id reserved BY DEFAULT
 *   (without it Cloudflare handshakes, passes no data).
 * - A WARP node without reserved fails loudly toward
 *   regeneration instead of blackholing silently.
 * - MASQUE auto candidates sit on shared-preset hosts
 *   where BOTH h3 and h2 answer (auto fallback works).
 * - SS v2ray-plugin grpc never forces mux.cool.
 */
class Vc262WarpAwgTest {

    private val acc = WarpAccount(
        privKey = Base64.getEncoder()
            .encodeToString(ByteArray(32) { 1 }),
        peerPub = Base64.getEncoder()
            .encodeToString(ByteArray(32) { 2 }),
        clientV4 = "172.16.0.2",
        clientV6 = "2606:4700:110:1::2",
        clientId = "AAEC") // bytes 0,1,2

    @Test fun warpWgNodeReservedByDefault() {
        val node = warpWgNode(acc, "162.159.192.1:2408")
        assertEquals("0,1,2", node.params["reserved"])
        // The Xray outbound actually emits it.
        val json = XrayConfigBuilder.buildForTest(node)
        assertTrue(json.contains("\"reserved\": [0,1,2]"))
        // Explicit opt-out still omits it.
        val bare = warpWgNode(acc, "162.159.192.1:2408",
            includeReserved = false)
        assertFalse("reserved" in bare.params)
    }

    @Test fun warpAwgNodeReservedByDefault() {
        val node = warpWgNode(acc, "162.159.192.1:2408",
            awg = WarpAwgParams(id = "www.microsoft.com"))
        assertEquals(Protocol.AMNEZIAWG, node.protocol)
        assertEquals("0,1,2", node.params["reserved"])
        val parsed = AwgParams.fromConfig(node)
        assertTrue(parsed.reserved != null &&
            parsed.reserved!!.contentEquals(
                byteArrayOf(0, 1, 2)))
        assertEquals(null, parsed.validate())
        // Header field carries type + reserved bytes.
        assertEquals(1L or (1L shl 16) or (2L shl 24),
            parsed.headerMagic(parsed.h1, 1,
                java.util.Random(0)))
    }

    @Test fun warpNodeWithoutClientIdFailsLoud() {
        val noId = acc.copy(clientId = "")
        try {
            warpWgNode(noId, "162.159.192.1:2408")
            fail("expected Persian client_id error")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("client_id"))
        }
        try {
            warpWgNode(noId, "162.159.192.1:2408",
                awg = WarpAwgParams())
            fail("expected Persian client_id error (AWG)")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("client_id"))
        }
    }

    @Test fun oldWarpNodeWithoutReservedRejected() {
        // Node as an old build stored it: warp flag, no
        // reserved. Builder must refuse with the reason,
        // not emit a blackholing outbound.
        val old = warpWgNode(acc, "162.159.192.1:2408",
            includeReserved = false)
        assertTrue(old.isWarpGenerated)
        try {
            XrayConfigBuilder.buildForTest(old)
            fail("expected old-WARP-node rejection")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("WARP"))
        }
        // A non-WARP WireGuard config without reserved
        // is perfectly normal and still builds.
        val plain = old.copy(isWarpGenerated = false)
        assertTrue(XrayConfigBuilder.buildForTest(plain)
            .contains("\"protocol\": \"wireguard\""))
    }

    @Test fun masqueAutoCandidatesOnSharedHosts() {
        val pool = WarpEndpointPool.FALLBACK
        val cands = autoCandidates(pool, masque = true,
            count = 10, random = Random(42))
        assertTrue(cands.isNotEmpty())
        for (c in cands) {
            // Shared preset only: h3-only .1 hosts have
            // no h2 fallback; random h2-block hosts burn
            // the h3 probe budget.
            assertTrue("auto host ${c.host} not shared",
                c.host in pool.masqueHostsPreset)
            assertTrue(c.port in pool.masqueH3Ports &&
                c.port in pool.masqueH2Ports)
        }
        // And the node built from one is vhttp=auto.
        val mqAcc = app.kaveh.vpn.core.MasqueAccount(
            privKeyDer = "x", serverPubDer = "y",
            clientV4 = "172.16.0.2")
        val node = warpNodeForCandidate(
            cands.first(), null, mqAcc, auto = true)
        assertEquals("auto", node!!.params["vhttp"])
    }

    @Test fun awgAutoCandidatesCarryReserved() {
        val pool = WarpEndpointPool(
            wgV4Cidr = listOf("162.159.192.0/24"),
            wgSniPool = listOf("www.google.com"))
        val cands = autoCandidates(pool, masque = false,
            count = 5, random = Random(7))
        assertTrue(cands.isNotEmpty())
        for (c in cands) {
            val node = warpNodeForCandidate(
                c, acc, null, auto = true)!!
            assertEquals("0,1,2", node.params["reserved"])
        }
    }

    @Test fun ssGrpcPluginNeverForcesMux() {
        fun ss(plugin: String) = ServerConfig(
            id = "t", name = "t",
            protocol = Protocol.SHADOWSOCKS,
            host = "1.2.3.4", port = 8388, group = "g",
            params = mapOf("method" to "aes-256-gcm",
                "password" to "pw", "plugin" to plugin))
        val grpc = SsPlugin.plan(ss(
            "v2ray-plugin;mode=grpc;host=h.example;mux=1"))
        assertTrue(grpc is SsPlugin.Plan.Native)
        assertFalse((grpc as SsPlugin.Plan.Native).forceMux)
        val ws = SsPlugin.plan(ss(
            "v2ray-plugin;mode=websocket;host=h.example;mux=1"))
        assertTrue((ws as SsPlugin.Plan.Native).forceMux)
    }
}
