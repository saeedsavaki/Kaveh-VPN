package app.kaveh.vpn

import app.kaveh.vpn.core.Cidr
import app.kaveh.vpn.core.ConfigParser
import app.kaveh.vpn.core.HandshakeTester
import app.kaveh.vpn.core.OpenVpnProfile
import app.kaveh.vpn.core.Protocol
import app.kaveh.vpn.core.ServerConfig
import app.kaveh.vpn.core.TestPlan
import app.kaveh.vpn.core.XrayConfigBuilder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/** Protocol-engineering pass 2026-12-22 (reference clients:
 *  PattNG/v2rayNG real-delay, MLM real-connection test,
 *  Tunnelix per-protocol handshake, official WG/OpenVPN/
 *  OpenConnect): share-link params the builder used to drop,
 *  CIDR subtraction for split-excludes, honest test verdicts. */
class ProtocolEngineeringTest {

    private fun cfg(p: Protocol, params: Map<String, String>,
                    raw: String = "") =
        ServerConfig(id = "t", name = "t", protocol = p,
            host = "example.com", port = 443, params = params,
            raw = raw)

    @Test fun pinNormalizedAndPcsRead() {
        val pin = "AB".repeat(32)
        val colon = pin.chunked(2).joinToString(":")
        val json = XrayConfigBuilder.build(cfg(Protocol.TROJAN,
            mapOf("userinfo" to "pw", "security" to "tls",
                "pinSHA256" to colon)))
        assertTrue(json.contains(
            "\"pinnedPeerCertSha256\": \"${pin.lowercase()}\""))
        val json2 = XrayConfigBuilder.build(cfg(Protocol.TROJAN,
            mapOf("userinfo" to "pw", "security" to "tls",
                "pcs" to pin)))
        assertTrue(json2.contains("pinnedPeerCertSha256"))
        // Malformed pin is an explicit error, never a
        // silent downgrade to plain CA verification.
        try {
            XrayConfigBuilder.build(cfg(Protocol.TROJAN,
                mapOf("userinfo" to "pw", "security" to "tls",
                    "pcs" to "not-a-pin")))
            fail("malformed pin must throw")
        } catch (expected: IllegalArgumentException) { }
    }

    @Test fun vcnEchPqvEmitted() {
        val json = XrayConfigBuilder.build(cfg(Protocol.VLESS,
            mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000", "security" to "tls",
                "vcn" to "front.example", "ech" to "AAEC")))
        assertTrue(json.contains(
            "\"verifyPeerCertByName\": \"front.example\""))
        assertTrue(json.contains("\"echConfigList\": \"AAEC\""))
        val reality = XrayConfigBuilder.build(cfg(Protocol.VLESS,
            mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000",
                "security" to "reality", "pbk" to "key",
                "pqv" to "mldsa-key")))
        assertTrue(reality.contains(
            "\"mldsa65Verify\": \"mldsa-key\""))
    }

    @Test fun hostCommaListFirstOnly() {
        val json = XrayConfigBuilder.build(cfg(Protocol.VLESS,
            mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000", "type" to "ws",
                "host" to "a.example,b.example")))
        assertTrue(json.contains("a.example"))
        assertFalse(json.contains("b.example"))
    }

    @Test fun kcpQuicSettingsEmitted() {
        val kcp = XrayConfigBuilder.build(cfg(Protocol.VLESS,
            mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000", "type" to "kcp",
                "seed" to "s3ed", "headerType" to "wechat-video")))
        assertTrue(kcp.contains("kcpSettings"))
        assertTrue(kcp.contains("\"seed\": \"s3ed\""))
        assertTrue(kcp.contains("wechat-video"))
        // QUIC transport removed from core 26: explicit
        // Persian error, not a raw core load failure.
        try {
            XrayConfigBuilder.build(cfg(Protocol.VLESS,
                mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000", "type" to "quic",
                    "quicSecurity" to "aes-128-gcm", "key" to "k",
                    "headerType" to "utp")))
            fail("quic transport must throw")
        } catch (expected: IllegalArgumentException) { }
    }

    @Test fun hy2BrutalFromBandwidth() {
        val json = XrayConfigBuilder.build(cfg(
            Protocol.HYSTERIA2,
            mapOf("userinfo" to "pw", "up" to "50",
                "down" to "200mbps")))
        assertTrue(json.contains("\"congestion\": \"brutal\""))
        assertTrue(json.contains("\"brutalUp\": \"50 mbps\""))
        assertTrue(json.contains(
            "\"brutalDown\": \"200 mbps\""))
        val none = XrayConfigBuilder.build(cfg(
            Protocol.HYSTERIA2, mapOf("userinfo" to "pw")))
        assertFalse(none.contains("brutal"))
    }

    @Test fun packetEncodingAndTrojanFlow() {
        val vless = XrayConfigBuilder.build(cfg(Protocol.VLESS,
            mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000",
                "packetEncoding" to "xudp")))
        assertTrue(vless.contains(
            "\"packetEncoding\": \"xudp\""))
        val trojan = XrayConfigBuilder.build(cfg(
            Protocol.TROJAN,
            mapOf("userinfo" to "pw",
                "flow" to "xtls-rprx-vision")))
        assertTrue(trojan.contains(
            "\"flow\": \"xtls-rprx-vision\""))
    }

    @Test fun finalmaskLinkParam() {
        val json = XrayConfigBuilder.build(cfg(Protocol.VLESS,
            mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000",
                "fm" to "{\"tcp\":[]}")))
        assertTrue(json.contains("\"finalmask\": {\"tcp\":[]}"))
        // Invalid fm fails loudly instead of silently
        // dropping finalmask obfuscation.
        try {
            XrayConfigBuilder.build(cfg(Protocol.VLESS,
                mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000", "fm" to "junk")))
            org.junit.Assert.fail("invalid fm must throw")
        } catch (expected: IllegalArgumentException) { }
    }

    @Test fun xhttpDownloadSettings() {
        val json = XrayConfigBuilder.build(cfg(Protocol.VLESS,
            mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000", "type" to "xhttp",
                "downloadSettings" to "{\"address\":\"d\"}")))
        assertTrue(json.contains("downloadSettings"))
    }

    @Test fun cidrSubtract() {
        // Full tunnel minus LAN.
        val r = Cidr.subtract(emptyList(),
            listOf("192.168.0.0/16"))
        assertFalse(r.contains("0.0.0.0/0"))
        assertTrue(r.none { it.startsWith("192.168") })
        assertTrue(r.contains("0.0.0.0/1"))
        assertTrue(r.contains("192.0.0.0/9"))
        // Include fully excluded.
        assertEquals(emptyList<String>(),
            Cidr.subtract(listOf("10.0.0.0/8"),
                listOf("10.0.0.0/8")))
        // No overlap: unchanged.
        assertEquals(listOf("10.0.0.0/8"),
            Cidr.subtract(listOf("10.0.0.0/8"),
                listOf("192.168.0.0/16")))
        // Half carve.
        assertEquals(listOf("10.0.0.128/25"),
            Cidr.subtract(listOf("10.0.0.0/24"),
                listOf("10.0.0.0/25")))
        // Invalid dropped, v6 passthrough; no valid v4
        // include = full-tunnel default (fail closed).
        assertEquals(listOf("::/0"),
            Cidr.subtract(listOf("junk", "::/0"),
                emptyList()))
    }

    @Test fun openVpnProfileCiphersAndExitNotify() {
        val udp = OpenVpnProfile.build(cfg(Protocol.OPENVPN,
            mapOf("username" to "u", "password" to "p",
                "transport" to "udp")))
        assertTrue(udp.contains("CHACHA20-POLY1305?"))
        assertTrue(udp.contains("data-ciphers-fallback"))
        assertTrue(udp.contains("explicit-exit-notify 1"))
        val tcp = OpenVpnProfile.build(cfg(Protocol.OPENVPN,
            mapOf("username" to "u", "password" to "p",
                "transport" to "tcp")))
        assertFalse(tcp.contains("explicit-exit-notify"))
    }

    @Test fun openVpnTlsAuthNotTestableNotDead() {
        val c = cfg(Protocol.OPENVPN,
            mapOf("transport" to "udp"),
            raw = "client\n<tls-crypt>\nkey\n</tls-crypt>\n")
        val r = HandshakeTester.openVpnProbe(c, 1000)
        assertFalse(r.ok)
        assertTrue(r.infraError)
        assertEquals(null, r.ms)
    }

    @Test fun openConnectPingDoesNotLogin() {
        // Ping is the first step of connect, no login
        // (Saeid: ping must not log in).
        assertTrue(!TestPlan.isFullConnect(
            Protocol.OPENCONNECT))
        assertTrue(!HandshakeTester.isFullConnectProtocol(
            Protocol.OPENCONNECT))
        assertEquals(4, TestPlan.FULL_CONNECT_PARALLELISM)
    }

    @Test fun vlessTrojanJsonBalanced() {
        // Regression: user/server object brace was eaten by
        // the flow ${} expression; core refused the config.
        for (p in listOf(Protocol.VLESS, Protocol.TROJAN,
                Protocol.VMESS)) {
            val json = XrayConfigBuilder.build(cfg(p,
                mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000", "id" to "123e4567-e89b-12d3-a456-426614174000",
                    "flow" to "xtls-rprx-vision",
                    "packetEncoding" to "xudp")))
            var depth = 0
            var inStr = false
            var esc = false
            for (ch in json) {
                if (inStr) {
                    if (esc) esc = false
                    else if (ch == '\\') esc = true
                    else if (ch == '"') inStr = false
                    continue
                }
                when (ch) {
                    '"' -> inStr = true
                    '{', '[' -> depth++
                    '}', ']' -> depth--
                }
                assertTrue("$p depth $depth", depth >= 0)
            }
            assertEquals("$p unbalanced", 0, depth)
        }
    }

    @Test fun knownKeysCanonicalized() {
        val c = ConfigParser.parseLink(
            "vless://123e4567-e89b-12d3-a456-426614174000@example.com:443?PCS=" +
                "a".repeat(64) + "&VCN=front.example" +
                "&packetEncoding=xudp#n")!!
        assertEquals("a".repeat(64), c.params["pcs"])
        assertEquals("front.example", c.params["vcn"])
        assertEquals("xudp", c.params["packetEncoding"])
    }
}
