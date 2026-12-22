package app.kaveh.vpn

import app.kaveh.vpn.core.ConfigMerge
import app.kaveh.vpn.core.ConfigParser
import app.kaveh.vpn.core.HandshakeResult
import app.kaveh.vpn.core.IpValidation
import app.kaveh.vpn.core.Protocol
import app.kaveh.vpn.core.RealDelay
import app.kaveh.vpn.core.ServerConfig
import app.kaveh.vpn.core.SsPlugin
import app.kaveh.vpn.core.SubscriptionInfoParser
import app.kaveh.vpn.core.TestLevel
import app.kaveh.vpn.core.XrayConfigBuilder
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

/**
 * Round-5 Xray/config/subscription/ping audit fixes
 * (2026-12-22): pasted-link trailing text, dead-node
 * rejection, credential whitespace, invalid flow/fp/mode,
 * connect-vs-test relay port, sweep probe grace,
 * subscription-userinfo shapes, merge verdict invalidation
 * on credential change, IPv6 validation.
 */
class BugfixRound5XrayTest {

    private fun cfg(p: Protocol,
                    params: Map<String, String> = emptyMap(),
                    host: String = "203.0.113.7") = ServerConfig(
        id = p.name + params.hashCode(), name = p.name,
        protocol = p, host = host, port = 443, params = params)

    // 1) Chat text after a pasted link must not glue into
    // the last query value; fragment name spaces stay.
    @Test fun trailingTextAfterLink() {
        val c = ConfigParser.parseMany(
            "vless://123e4567-e89b-12d3-a456-426614174000@h.example:443?security=tls " +
                "اینو بزن روش").single()
        assertEquals("tls", c.params["security"])
        // Builder accepts it (security is not "tls اینو…").
        XrayConfigBuilder.build(c)
        val named = ConfigParser.parseMany(
            "vless://123e4567-e89b-12d3-a456-426614174000@h.example:443#Germany Frankfurt 1")
            .single()
        assertEquals("Germany Frankfurt 1", named.name)
    }

    // 2) Kebab-case query aliases survive.
    @Test fun kebabQueryAliases() {
        val c = ConfigParser.parseLink(
            "vless://123e4567-e89b-12d3-a456-426614174000@h.example:443?type=grpc" +
                "&service-name=svc&security=tls#x")!!
        assertEquals("svc", c.params["serviceName"])
        val ws = ConfigParser.parseLink(
            "vless://123e4567-e89b-12d3-a456-426614174000@h.example:443?type=ws" +
                "&max-early-data=2048#x")!!
        assertEquals("2048", ws.params["maxEarlyData"])
    }

    // 3) Dead/announcement nodes rejected at parse, like
    // vless/trojan already were.
    @Test fun deadNodesRejected() {
        // VMess legacy with no UUID.
        val vmessJson = """{"v":"2","ps":"info","add":"h.example","port":"443","id":"","net":"tcp"}"""
        val body = Base64.getEncoder()
            .encodeToString(vmessJson.toByteArray())
        assertNull(ConfigParser.parseLink("vmess://$body"))
        // VMess AEAD with no credential.
        assertNull(ConfigParser.parseLink(
            "vmess://@h.example:443?security=tls#x"))
        // SS with empty password.
        val ssUser = Base64.getUrlEncoder().withoutPadding()
            .encodeToString("aes-256-gcm:".toByteArray())
        assertNull(ConfigParser.parseLink(
            "ss://$ssUser@h.example:8388#x"))
        // WireGuard link with no key pair.
        assertNull(ConfigParser.parseLink(
            "wireguard://h.example:51820#x"))
        assertNotNull(ConfigParser.parseLink(
            "wireguard://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=@h.example:51820" +
                "?publickey=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=#x"))
    }

    // 4) Trojan/Hy2/obfs passwords keep edge spaces.
    @Test fun credentialWhitespacePreserved() {
        val trojan = ConfigParser.parseLink(
            "trojan://%20pw%20@h.example:443#x")!!
        assertTrue(XrayConfigBuilder.build(trojan)
            .contains("\"password\": \" pw \""))
        val hy2 = cfg(Protocol.HYSTERIA2, mapOf(
            "userinfo" to " pw ",
            "obfs" to "salamander",
            "obfs-password" to " obfs "))
        val json = XrayConfigBuilder.build(hy2)
        assertTrue(json.contains("\"auth\": \" pw \""))
        assertTrue(json.contains("\"password\": \" obfs \""))
    }

    // 5) Invalid flow/fp/xhttp-mode dropped, not emitted
    // to refuse the whole core config.
    @Test fun invalidFlowFpModeDropped() {
        val json = XrayConfigBuilder.build(cfg(Protocol.VLESS,
            mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000", "type" to "xhttp",
                "security" to "tls", "flow" to "garbage",
                "fp" to "deadbeef", "mode" to "bogus")))
        assertFalse(json.contains("garbage"))
        assertFalse(json.contains("deadbeef"))
        assertFalse(json.contains("bogus"))
        val ok = XrayConfigBuilder.build(cfg(Protocol.VLESS,
            mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000", "type" to "tcp",
                "security" to "tls",
                "flow" to "xtls-rprx-vision",
                "fp" to "firefox")))
        assertTrue(ok.contains("xtls-rprx-vision"))
        assertTrue(ok.contains("\"fingerprint\": \"firefox\""))
    }

    // 6) Connect JSON names the fixed relay port even while
    // a test relay is registered on an ephemeral port;
    // test JSON uses the registered test port.
    @Test fun relayPortConnectVsTest() {
        val ss = cfg(Protocol.SHADOWSOCKS, mapOf(
            "method" to "aes-256-gcm", "password" to "pw",
            "plugin" to "obfs-local;obfs=tls;" +
                "obfs-host=x.example"),
            host = "relay.example").copy(port = 8388)
        SsPlugin.registerRelay("relay.example", 8388,
            "x.example", 19099)
        try {
            assertTrue(XrayConfigBuilder.build(ss).contains(
                "\"port\": ${SsPlugin.RELAY_PORT}"))
            assertTrue(XrayConfigBuilder.buildForTest(ss)
                .contains("\"port\": 19099"))
        } finally {
            SsPlugin.unregisterRelay("relay.example", 8388,
                "x.example", 19099)
        }
    }

    // 7) Sweep outer probe budget: a probe that queues
    // past the user timeout but then answers within the
    // grace is measured, not reported dead.
    @Test fun sweepProbeGrace() = runBlocking {
        val configs = listOf(
            cfg(Protocol.HYSTERIA2,
                mapOf("userinfo" to "pw")))
        var result: HandshakeResult? = null
        RealDelay.runSweep(
            configs = configs,
            filterProbe = { 1L },
            realProbe = {
                delay(1_300)
                HandshakeResult(true, 42, "ok")
            },
            userTimeoutMs = 1_000,
            realProbeTimeoutMs = 3_000,
            onResult = { _, r -> result = r })
        assertTrue(result!!.ok)
        assertEquals(42L, result!!.ms)
    }

    // 8) subscription-userinfo shapes panels actually send.
    @Test fun subscriptionInfoShapes() {
        val info = SubscriptionInfoParser.parse(
            "Upload=100.0; Download=200; Total=1000.0; " +
                "Expire=1798761600000")!!
        assertEquals(300L, info.usedBytes)
        assertEquals(1000L, info.totalBytes)
        assertEquals(1798761600L, info.expireEpochSec)
        assertNull(SubscriptionInfoParser.parse(
            "garbage=xyz; other=?"))
        assertNull(SubscriptionInfoParser.parse(null))
    }

    // 9) Merge: credential change invalidates the old
    // verdict; identical re-import keeps it and counts
    // as no update.
    @Test fun mergeCredentialChangeInvalidatesVerdict() {
        val old = cfg(Protocol.OPENVPN, mapOf(
            "username" to "old", "password" to "oldpw",
            "last_tested_ms" to "1000"))
            .copy(id = "p1", pingMs = 120,
                testLevel = TestLevel.HANDSHAKE,
                usedBytes = 500)
        val rotated = old.copy(
            params = mapOf("username" to "new",
                "password" to "newpw"),
            pingMs = null, testLevel = TestLevel.NONE,
            usedBytes = 0)
        val merged = ConfigMerge.merge(
            listOf(old), listOf(rotated))
        assertEquals(1, merged.updated)
        assertNull(merged.configs.single().pingMs)
        assertEquals(TestLevel.NONE,
            merged.configs.single().testLevel)
        // Usage stats still survive.
        assertEquals(500L, merged.configs.single().usedBytes)

        val same = ConfigMerge.merge(listOf(old),
            listOf(old.copy(pingMs = null,
                testLevel = TestLevel.NONE)))
        assertEquals(0, same.updated)
        assertEquals(120L, same.configs.single().pingMs)
    }

    // 10) IPv6 with too many explicit groups is invalid.
    @Test fun ipv6GroupCount() {
        assertFalse(IpValidation.isValidIpv6(
            "1:2::3:4:5:6:7:8"))
        assertTrue(IpValidation.isValidIpv6("1:2::3:4:5:6:7"))
        assertTrue(IpValidation.isValidIpv6("::1"))
        assertTrue(IpValidation.isValidIpv6(
            "::ffff:192.0.2.1"))
        assertFalse(IpValidation.isValidIpv6(
            "1:2:3:4:5:6:7:8:9"))
    }
}
