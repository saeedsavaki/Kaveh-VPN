package app.kaveh.vpn

import app.kaveh.vpn.core.AppLog
import app.kaveh.vpn.core.HandshakeResult
import app.kaveh.vpn.core.Protocol
import app.kaveh.vpn.core.RealDelay
import app.kaveh.vpn.core.ServerConfig
import app.kaveh.vpn.core.SsCheck
import app.kaveh.vpn.core.XrayConfigBuilder
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.util.Base64

/**
 * Shadowsocks-on-phone failure round (2026-12-22): DNS
 * architecture, SS cipher validation, mux/fragment gates,
 * log masking, and the two-stage real-delay test plan.
 * Core acceptance of ciphers/DNS shapes was verified
 * against desktop Xray 26.11.9 config load + a TCP-only
 * SS server; these tests pin the builder output.
 */
class SsRealDelayTest {

    private fun ss(method: String = "aes-256-gcm",
                   password: String = "pw",
                   params: Map<String, String> = emptyMap()) =
        ServerConfig(
            id = "ss1", name = "ss", protocol = Protocol.SHADOWSOCKS,
            host = "203.0.113.7", port = 8388,
            params = mapOf("method" to method,
                "password" to password) + params)

    private fun cfg(p: Protocol, params: Map<String, String> =
        emptyMap()) = ServerConfig(
        id = p.name, name = p.name, protocol = p,
        host = "203.0.113.7", port = 443, params = params)

    // ---- SS cipher validation ----

    @Test fun legacyCiphersRejectedWithPersianReason() {
        for (m in listOf("aes-256-cfb", "rc4-md5", "chacha20",
            "salsa20", "none", "plain", "aes-128-cfb")) {
            val reason = SsCheck.reasonFa(ss(method = m))
            assertNotNull(m, reason)
            assertTrue(reason!!.contains(m))
            try {
                XrayConfigBuilder.build(ss(method = m))
                fail("builder must reject $m")
            } catch (e: IllegalArgumentException) {
                assertTrue(e.message!!.contains("قدیمیه"))
            }
        }
    }

    @Test fun supportedCiphersAndAliasesPass() {
        for (m in listOf("aes-128-gcm", "aes-256-gcm",
            "AES-256-GCM", "chacha20-poly1305",
            "chacha20-ietf-poly1305",
            "xchacha20-ietf-poly1305")) {
            assertNull(m, SsCheck.reasonFa(ss(method = m)))
        }
        assertEquals("chacha20-poly1305",
            SsCheck.canonicalMethod(" ChaCha20-IETF-Poly1305 "))
        val json = XrayConfigBuilder.build(
            ss(method = "chacha20-ietf-poly1305"))
        assertTrue(json.contains(
            "\"method\": \"chacha20-poly1305\""))
    }

    @Test fun emptyPasswordAndMethodRejected() {
        assertNotNull(SsCheck.reasonFa(ss(password = "")))
        assertNotNull(SsCheck.reasonFa(ss(method = "")))
        assertNotNull(SsCheck.reasonFa(ss(method = "  ")))
    }

    @Test fun ss2022KeyValidation() {
        val k16 = Base64.getEncoder()
            .encodeToString(ByteArray(16) { it.toByte() })
        val k32 = Base64.getEncoder()
            .encodeToString(ByteArray(32) { it.toByte() })
        assertNull(SsCheck.reasonFa(ss(
            "2022-blake3-aes-128-gcm", k16)))
        assertNull(SsCheck.reasonFa(ss(
            "2022-blake3-aes-256-gcm", k32)))
        // EIH multi-key form.
        assertNull(SsCheck.reasonFa(ss(
            "2022-blake3-aes-256-gcm", "$k32:$k32")))
        // Wrong length / not base64: rejected, key not echoed.
        val bad = SsCheck.reasonFa(ss(
            "2022-blake3-aes-256-gcm", "aGVsbG8="))
        assertNotNull(bad)
        assertFalse(bad!!.contains("aGVsbG8"))
        assertNotNull(SsCheck.reasonFa(ss(
            "2022-blake3-aes-128-gcm", k32)))
    }

    // ---- DNS architecture ----

    @Test fun dnsAnsweredByCoreUpstreamThroughProxy() {
        val json = XrayConfigBuilder.build(ss())
        assertTrue(json.contains(
            "\"tag\": \"dns-out\", \"protocol\": \"dns\""))
        assertTrue(json.contains("\"inboundTag\": " +
            "[\"tun\", \"socks\"], \"port\": \"53\", " +
            "\"outboundTag\": \"dns-out\""))
        assertTrue(json.contains("\"inboundTag\": " +
            "[\"dns-module\"], \"outboundTag\": \"proxy\""))
        // DoH upstream for 1.1.1.1 + plain fallback.
        assertTrue(json.contains(
            "\"https://1.1.1.1/dns-query\""))
        assertTrue(json.contains("\"queryStrategy\": \"UseIPv4\""))
        // dns-module rule comes before the tun:53 rule so
        // upstream queries cannot loop into dns-out.
        assertTrue(json.indexOf("dns-module") <
            json.indexOf("\"port\": \"53\""))
    }

    @Test fun dnsUpstreamForCustomResolverIsTcp() {
        assertEquals(listOf("https://9.9.9.9/dns-query",
            "9.9.9.9"),
            XrayConfigBuilder.dnsUpstreams("9.9.9.9"))
        assertEquals(listOf("tcp://203.0.113.53", "203.0.113.53"),
            XrayConfigBuilder.dnsUpstreams("203.0.113.53"))
        // Invalid pref falls back to 1.1.1.1 DoH.
        assertEquals("https://1.1.1.1/dns-query",
            XrayConfigBuilder.dnsUpstreams("bogus").first())
    }

    @Test fun ipv6OffBlackholesIpv6OnProxies() {
        val off = XrayConfigBuilder.build(ss(), ipv6 = false)
        assertTrue(off.contains(
            "\"ip\": [\"::/0\"], \"outboundTag\": \"block\""))
        val on = XrayConfigBuilder.build(ss(), ipv6 = true)
        assertFalse(on.contains("\"::/0\""))
        assertTrue(on.contains("\"queryStrategy\": \"UseIP\""))
    }

    @Test fun iranDirectRulesOnlyWhenEnabled() {
        assertTrue(XrayConfigBuilder.build(ss())
            .contains("geosite:category-ir"))
        assertFalse(XrayConfigBuilder.build(ss(),
            iranDirect = false).contains("geosite:"))
    }

    // ---- mux / fragment gates ----

    @Test fun userMuxNeverAppliesToPlainSs() {
        val json = XrayConfigBuilder.build(ss(), mux = true)
        assertFalse(json.contains("\"mux\""))
        assertFalse(XrayConfigBuilder.muxApplies(ss()))
        // v2ray-plugin mux=1 still forces mux (server
        // expects it).
        val plugin = ss(params = mapOf("plugin" to
            "v2ray-plugin;mode=websocket;mux=1"))
        assertTrue(XrayConfigBuilder.build(plugin)
            .contains("\"mux\""))
    }

    @Test fun muxExcludedForFlowXhttpHy2() {
        assertFalse(XrayConfigBuilder.muxApplies(cfg(
            Protocol.VLESS, mapOf("flow" to "xtls-rprx-vision"))))
        assertFalse(XrayConfigBuilder.muxApplies(cfg(
            Protocol.VLESS, mapOf("type" to "xhttp"))))
        assertFalse(XrayConfigBuilder.muxApplies(
            cfg(Protocol.HYSTERIA2)))
        assertTrue(XrayConfigBuilder.muxApplies(
            cfg(Protocol.VLESS, mapOf("type" to "tcp"))))
    }

    @Test fun fragmentOnlyForTlsTransports() {
        assertFalse(XrayConfigBuilder.fragmentApplies(ss()))
        assertFalse(XrayConfigBuilder.fragmentApplies(
            cfg(Protocol.HYSTERIA2)))
        assertFalse(XrayConfigBuilder.fragmentApplies(
            cfg(Protocol.WIREGUARD)))
        assertTrue(XrayConfigBuilder.fragmentApplies(cfg(
            Protocol.VLESS, mapOf("security" to "reality"))))
        assertTrue(XrayConfigBuilder.fragmentApplies(
            cfg(Protocol.TROJAN)))
        // SS over v2ray-plugin ws+tls: fragment applies;
        // plain ws / obfs-http: not.
        assertTrue(XrayConfigBuilder.fragmentApplies(ss(
            params = mapOf("plugin" to
                "v2ray-plugin;mode=websocket;tls;host=x.example"))))
        assertFalse(XrayConfigBuilder.fragmentApplies(ss(
            params = mapOf("plugin" to
                "obfs-local;obfs=http;obfs-host=x.example"))))
        // Builder: fragment on plain SS emits no dialer.
        val json = XrayConfigBuilder.build(ss(),
            fragment = true, noise = true)
        assertFalse(json.contains("dialerProxy"))
        assertFalse(json.contains("\"tag\": \"fragment\""))
    }

    // ---- test config parity ----

    @Test fun buildForTestHasNoTunOrSocksInbound() {
        val json = XrayConfigBuilder.buildForTest(ss())
        assertFalse(json.contains("\"protocol\": \"tun\""))
        assertFalse(json.contains("\"protocol\": \"socks\""))
        assertTrue(json.contains("\"protocol\": \"shadowsocks\""))
        // Same DNS architecture as connect.
        assertTrue(json.contains("dns-module"))
        assertTrue(json.contains("https://1.1.1.1/dns-query"))
    }

    // ---- log masking ----

    @Test fun maskHostHidesFullAddress() {
        assertEquals("203.•••.•••.•••",
            AppLog.maskHost("203.0.113.7"))
        assertEquals("se•••.example",
            AppLog.maskHost("server1.example"))
        assertFalse(AppLog.maskHost("2001:db8::1")
            .contains("db8"))
    }

    @Test fun sanitizeRedactsCoreInvalidKeyEcho() {
        val key = Base64.getEncoder()
            .encodeToString(ByteArray(16) { 7 })
        val out = AppLog.sanitize(
            "failed: invalid key: $key > bad key")
        assertFalse(out.contains(key))
        assertTrue(out.contains("invalid key: •••"))
    }

    // ---- real-delay plan ----

    @Test fun realDelayProtocolsAndFilterGate() {
        for (p in listOf(Protocol.VLESS, Protocol.VMESS,
            Protocol.TROJAN, Protocol.SHADOWSOCKS,
            Protocol.HYSTERIA2, Protocol.SOCKS, Protocol.HTTP,
            Protocol.WIREGUARD))
            assertTrue(p.name, RealDelay.isRealDelayProtocol(p))
        for (p in listOf(Protocol.AMNEZIAWG, Protocol.L2TP,
            Protocol.SSTP, Protocol.OPENVPN,
            Protocol.OPENCONNECT))
            assertFalse(p.name, RealDelay.isRealDelayProtocol(p))
        assertTrue(RealDelay.needsTcpFilter(ss()))
        assertFalse(RealDelay.needsTcpFilter(
            cfg(Protocol.HYSTERIA2)))
        assertFalse(RealDelay.needsTcpFilter(
            cfg(Protocol.WIREGUARD)))
        assertFalse(RealDelay.needsTcpFilter(cfg(
            Protocol.VLESS, mapOf("type" to "kcp"))))
        assertTrue(RealDelay.needsTcpFilter(cfg(
            Protocol.VLESS, mapOf("type" to "ws"))))
    }

    @Test fun selectionCapsTcpKeepsUdp() {
        val tcp = (1..5).map {
            cfg(Protocol.VLESS).copy(id = "t$it") to
                (it * 10L) }
        val udp = listOf(cfg(Protocol.HYSTERIA2)
            .copy(id = "u1") to null)
        val sel = RealDelay.selectForRealStage(tcp + udp,
            cap = 3)
        assertEquals(listOf("t1", "t2", "t3", "u1"),
            sel.real.map { it.id })
        assertEquals(listOf("t4", "t5"),
            sel.cappedOut.map { it.id })
    }

    @Test fun sweepFilterFailureGetsNoMsAndSkipsReal() =
        runBlocking {
            val dead = ss().copy(id = "dead")
            val alive = ss().copy(id = "alive")
            val results = mutableMapOf<String, HandshakeResult>()
            var realCalls = 0
            RealDelay.runSweep(
                configs = listOf(dead, alive),
                filterProbe = { if (it.id == "dead") null
                    else 42L },
                realProbe = {
                    realCalls++
                    HandshakeResult(true, 123L, "real") },
                onResult = { c, r -> results[c.id] = r })
            assertEquals(1, realCalls)
            assertFalse(results["dead"]!!.ok)
            assertNull(results["dead"]!!.ms)
            assertEquals(123L, results["alive"]!!.ms)
        }

    @Test fun sweepCappedOutIsInfraNotDead() = runBlocking {
        val many = (1..RealDelay.REAL_CAP + 2).map {
            ss().copy(id = "s$it") }
        val results = java.util.concurrent.ConcurrentHashMap<String, HandshakeResult>()
        RealDelay.runSweep(
            configs = many,
            filterProbe = { it.id.removePrefix("s")
                .toLong() },
            realProbe = { HandshakeResult(true, 50L, "real") },
            onResult = { c, r -> results[c.id] = r })
        assertEquals(many.size, results.size)
        val capped = results.values.filter { it.infraError }
        assertEquals(2, capped.size)
        assertTrue(capped.all { it.ms == null && !it.ok })
    }
}
