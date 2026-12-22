package app.kaveh.vpn

import app.kaveh.vpn.core.Amnezia
import app.kaveh.vpn.core.BuildGate
import app.kaveh.vpn.core.ChainIssueCode
import app.kaveh.vpn.core.ChainNode
import app.kaveh.vpn.core.ChainProtocol
import app.kaveh.vpn.core.ConfigParser
import app.kaveh.vpn.core.DohPin
import app.kaveh.vpn.core.HandshakeTester
import app.kaveh.vpn.core.HappCompileOptions
import app.kaveh.vpn.core.HappDns
import app.kaveh.vpn.core.HappProfile
import app.kaveh.vpn.core.HappResult
import app.kaveh.vpn.core.HappRouting
import app.kaveh.vpn.core.Protocol
import app.kaveh.vpn.core.ProxyChain
import app.kaveh.vpn.core.ProxyChainJson
import app.kaveh.vpn.core.RealDelay
import app.kaveh.vpn.core.ServerConfig
import app.kaveh.vpn.core.SsPlugin
import app.kaveh.vpn.core.XrayConfigBuilder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.util.Base64

/**
 * Deep-fix round (Xray/config): chain UDP fail-closed,
 * Happ geo allowlists/regexp/bootstrap, Clash headers
 * indent + smux/udp-over-tcp/amnezia-wg-option, synthetic
 * raw round-trip, pinned SNI fallback, SS plugin empty
 * name, test-config parity, structural chain assembly,
 * WG key normalisation, fallback-probe honesty, mbps /
 * hopInterval guards, UDP interleave, BuildGate dialer
 * checks, Amnezia copy ids, IPv6 https URLs.
 */
class DeepFixXrayTest {

    private val uuid = "123e4567-e89b-12d3-a456-426614174000"

    private fun cfg(p: Protocol,
                    params: Map<String, String> = emptyMap(),
                    host: String = "srv.example",
                    id: String = p.name) = ServerConfig(
        id = id, name = p.name, protocol = p, host = host,
        port = 443, params = params)

    private fun vless(params: Map<String, String> = emptyMap()) =
        cfg(Protocol.VLESS,
            mapOf("userinfo" to uuid) + params)

    // 1) Hy2/kcp in a chain is a validation ERROR.
    @Test fun chainUdpIsErrorNotWarning() {
        val main = ChainNode("m", ChainProtocol.VLESS,
            "a.example", 443)
        val hy2Hop = ProxyChain(listOf(
            ChainNode("h", ChainProtocol.HYSTERIA2,
                "b.example", 443))).validate(main)
        assertFalse(hy2Hop.isValid)
        assertTrue(hy2Hop.errors.any {
            it.code == ChainIssueCode.UDP_THROUGH_CHAIN_UNPROVEN })
        val hy2Main = ProxyChain(listOf(
            ChainNode("h", ChainProtocol.SOCKS,
                "b.example", 1080))).validate(
            ChainNode("m", ChainProtocol.HYSTERIA2,
                "a.example", 443))
        assertFalse(hy2Main.isValid)
        val kcpMain = ProxyChain(listOf(
            ChainNode("h", ChainProtocol.SOCKS,
                "b.example", 1080))).validate(
            ChainNode("m", ChainProtocol.VLESS,
                "a.example", 443, transport = "kcp"))
        assertFalse(kcpMain.isValid)
        val kcpHop = ProxyChain(listOf(
            ChainNode("h", ChainProtocol.VLESS,
                "b.example", 443, transport = "mkcp")))
            .validate(main)
        assertFalse(kcpHop.isValid)
        // Plain TCP chain still valid; Hy2 not a candidate.
        assertTrue(ProxyChain(listOf(
            ChainNode("h", ChainProtocol.SOCKS,
                "b.example", 1080))).validate(main).isValid)
        assertFalse(ProxyChain.isCandidate(
            ChainNode("h", ChainProtocol.HYSTERIA2), "m"))
        // Builder path throws instead of discarding it.
        try {
            XrayConfigBuilder.build(
                cfg(Protocol.HYSTERIA2,
                    mapOf("userinfo" to "pw")),
                chain = listOf(cfg(Protocol.SOCKS,
                    id = "hop")))
            fail("Hy2 main over chain must throw")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("UDP"))
        }
        try {
            XrayConfigBuilder.build(
                vless(mapOf("type" to "kcp")),
                chain = listOf(cfg(Protocol.SOCKS,
                    id = "hop")))
            fail("kcp main over chain must throw")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("UDP"))
        }
    }

    // 2) Geo category allowlist from .dat bytes; unknown
    // category dropped at compile, known kept.
    @Test fun geoCategoriesAndAllowlist() {
        fun entry(code: String): ByteArray {
            val c = code.toByteArray()
            // field 1 (code) + field 2 (dummy payload)
            return byteArrayOf(0x0a, c.size.toByte()) + c +
                byteArrayOf(0x12, 1, 0)
        }
        fun geoDat(vararg codes: String): ByteArray {
            var out = ByteArray(0)
            for (code in codes) {
                val e = entry(code)
                out += byteArrayOf(0x0a, e.size.toByte()) + e
            }
            return out
        }
        assertEquals(setOf("ir", "private", "category-ir"),
            HappRouting.geoCategories(
                geoDat("IR", "PRIVATE", "CATEGORY-IR")))
        assertNull(HappRouting.geoCategories(
            byteArrayOf(0x0a, 5, 1, 2)))
        assertNull(HappRouting.geoCategories(ByteArray(0)))
        val profile = HappProfile(name = "x",
            directSites = listOf("geosite:category-ir",
                "geosite:custom-cat"),
            directIp = listOf("geoip:ir", "geoip:custom"))
        val compiled = HappRouting.compile(profile,
            HappCompileOptions(
                knownGeosite = setOf("category-ir"),
                knownGeoip = setOf("ir")))
        val rules = compiled.rulesJson.joinToString()
        assertTrue(rules.contains("geosite:category-ir"))
        assertTrue(rules.contains("geoip:ir"))
        assertFalse(rules.contains("custom"))
        assertTrue(compiled.warnings.any {
            it.contains("custom") })
    }

    // 3) Clash headers block ends on dedent.
    @Test fun clashHeadersDedent() {
        val yaml = """
            proxies:
              - name: x
                type: vless
                server: srv.example
                port: 443
                uuid: $uuid
                network: ws
                ws-opts:
                  headers:
                    Host: cdn.example
                    Authorization: Bearer secret-token
                  path: /ws-path
                sni: sni.example
                udp: false
            """.trimIndent()
        val c = ConfigParser.parseMany(yaml).single()
        assertEquals("/ws-path", c.params["path"])
        assertEquals("sni.example", c.params["sni"])
        assertEquals("false", c.params["udp"])
        assertEquals("cdn.example", c.params["host"])
        assertTrue(c.params["headersJson"]!!
            .contains("Authorization"))
        // Header credentials stay out of the synthetic raw.
        assertFalse(c.raw.contains("secret-token"))
        assertFalse(c.raw.contains("headersJson"))
        // Flow headers do not swallow following keys either.
        val flow = ConfigParser.parseMany("""
            proxies:
              - name: y
                type: vless
                server: srv.example
                port: 443
                uuid: $uuid
                network: ws
                ws-opts:
                  headers: {Host: cdn.example}
                  path: /flow-path
                sni: sni2.example
            """.trimIndent()).single()
        assertEquals("/flow-path", flow.params["path"])
        assertEquals("sni2.example", flow.params["sni"])
    }

    // 4) Synthetic raw: no reserved params, unsupported
    // marking survives reparse.
    @Test fun structuredRawRoundTripUnsupported() {
        val json = """{"outbounds":[{"type":"vless",
            "tag":"x","server":"srv.example","server_port":443,
            "uuid":"$uuid","detour":"hop1",
            "transport":{"type":"ws","path":"/ws",
            "headers":{"Authorization":"Bearer secret-token"}}}]}"""
        val c = ConfigParser.parseMany(json).single()
        assertEquals("hop1", c.params["detour"])
        assertFalse(c.raw.contains("secret-token"))
        assertFalse(c.raw.contains("detour"))
        assertFalse(c.raw.contains("headersJson"))
        assertTrue(c.raw.contains("kavehUnsupported=1"))
        val again = ConfigParser.parseLink(c.raw)!!
        assertNotNull(again.params["unsupportedReasonFa"])
        assertNull(again.params["detour"])
        try {
            XrayConfigBuilder.build(again)
            fail("reparsed detour config must not dial direct")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.isNotBlank())
        }
        // Unsupported-reason configs round-trip the same way.
        val clash = ConfigParser.parseMany("""
            proxies:
              - name: u
                type: vless
                server: srv.example
                port: 443
                uuid: $uuid
                network: h2
            """.trimIndent()).single()
        assertNotNull(clash.params["unsupportedReasonFa"])
        assertFalse(clash.raw.contains("unsupportedReasonFa"))
        assertNotNull(ConfigParser.parseLink(clash.raw)!!
            .params["unsupportedReasonFa"])
    }

    // 5) Happ regexp RE2 gate + catch-all + prefix case.
    @Test fun happRegexpGate() {
        val json = """{"Name":"x","DirectSites":[
            "regexp:.*","regexp:.","regexp:^.*${'$'}",
            "regexp:[\\s\\S]*","regexp:(?:.*|foo)",
            "regexp:(?=foo)bar","regexp:(a)\\1",
            "regexp:a++","regexp:(?x)a b",
            "REGEXP:^cdn[0-9]+\\.example${'$'}",
            "regexp:(?i)^ok\\.example${'$'}",
            "domain:example.com"]}"""
        val parsed = HappRouting.parseJson(json)
        assertTrue(parsed is HappResult.Profile)
        val sites = (parsed as HappResult.Profile)
            .profile.directSites
        assertEquals(listOf(
            "regexp:^cdn[0-9]+\\.example\$",
            "regexp:(?i)^ok\\.example\$",
            "domain:example.com"), sites)
        assertTrue(HappRouting.isCatchAllRegexp("."))
        assertTrue(HappRouting.isCatchAllRegexp("^(.*)+$"))
        assertFalse(HappRouting.isCatchAllRegexp(
            "^cdn[0-9]+\\.example\$"))
        assertFalse(HappRouting.isRe2Compatible("(?<=a)b"))
        assertFalse(HappRouting.isRe2Compatible("a{2,3}+"))
        assertTrue(HappRouting.isRe2Compatible(
            "(?P<name>a)b"))
        assertTrue(HappRouting.isRe2Compatible("[(?=]x"))
    }

    // 6) Pinned SNI/authority keep the host-param fallback.
    @Test fun pinnedKeepsHostFallback() {
        val c = cfg(Protocol.VLESS, mapOf(
            "userinfo" to uuid, "type" to "grpc",
            "serviceName" to "svc", "security" to "tls",
            "host" to "cdn.example"), host = "srv.example")
        val pinned = DohPin.pinned(c, "203.0.113.9")
        assertNull(pinned.params["sni"])
        assertNull(pinned.params["authority"])
        assertEquals("cdn.example", pinned.params["host"])
        val json = XrayConfigBuilder.build(pinned)
        assertTrue(json.contains("cdn.example"))
        // No host param: sni/authority pin to the original.
        val plain = DohPin.pinned(
            cfg(Protocol.VLESS, mapOf("userinfo" to uuid),
                host = "srv.example"), "203.0.113.9")
        assertEquals("srv.example", plain.params["sni"])
        assertEquals("srv.example", plain.params["authority"])
    }

    // 7) Empty-name SS plugin is unsupported, not absent.
    @Test fun ssPluginEmptyName() {
        for (plugin in listOf(";tls", ";", " ;mode=websocket")) {
            val plan = SsPlugin.plan(cfg(Protocol.SHADOWSOCKS,
                mapOf("method" to "aes-256-gcm",
                    "password" to "pw", "plugin" to plugin)))
            assertTrue(plugin, plan is SsPlugin.Plan.Unsupported)
        }
        assertTrue(SsPlugin.plan(cfg(Protocol.SHADOWSOCKS,
            mapOf("method" to "aes-256-gcm",
                "password" to "pw")))
            is SsPlugin.Plan.None)
    }

    // 8) Clash smux/udp-over-tcp unsupported;
    // amnezia-wg-option maps to AWG.
    @Test fun clashSmuxUdpOverTcpAmnezia() {
        val smux = ConfigParser.parseMany("""
            proxies:
              - name: s
                type: vless
                server: srv.example
                port: 443
                uuid: $uuid
                smux:
                  enabled: true
                  protocol: smux
            """.trimIndent()).single()
        assertTrue(smux.params["unsupportedReasonFa"]!!
            .contains("smux"))
        val smuxOff = ConfigParser.parseMany("""
            proxies:
              - name: s
                type: vless
                server: srv.example
                port: 443
                uuid: $uuid
                smux:
                  enabled: false
            """.trimIndent()).single()
        assertNull(smuxOff.params["unsupportedReasonFa"])
        val uot = ConfigParser.parseMany("""
            proxies:
              - name: u
                type: vless
                server: srv.example
                port: 443
                uuid: $uuid
                udp-over-tcp: true
            """.trimIndent()).single()
        assertTrue(uot.params["unsupportedReasonFa"]!!
            .contains("UDP-over-TCP"))
        val key = Base64.getEncoder()
            .encodeToString(ByteArray(32))
        val awg = ConfigParser.parseMany("""
            proxies:
              - name: w
                type: wireguard
                server: srv.example
                port: 51820
                ip: 10.0.0.2
                private-key: $key
                public-key: $key
                amnezia-wg-option:
                  jc: 4
                  jmin: 40
                  jmax: 70
                  s1: 20
                  s2: 30
                  h1: 111
                  h2: 222
                  h3: 333
                  h4: 444
            """.trimIndent()).single()
        assertEquals(Protocol.AMNEZIAWG, awg.protocol)
        assertTrue(awg.params["amnezia"]!!.contains("Jc = 4"))
        assertTrue(awg.params["amnezia"]!!.contains("H4 = 444"))
        val again = ConfigParser.parseLink(awg.raw)!!
        assertEquals(Protocol.AMNEZIAWG, again.protocol)
        assertTrue(again.params["amnezia"]!!
            .contains("Jc = 4"))
    }

    // 9) buildForTest parity: split-WG DNS + udp-only.
    @Test fun buildForTestParity() {
        val udpOnly = vless(mapOf("udp" to "udp-only"))
        val testJson = XrayConfigBuilder.buildForTest(udpOnly)
        assertTrue(testJson.contains("\"network\": \"tcp\""))
        assertTrue(testJson.contains("\"outboundTag\": \"block\""))
        val key = Base64.getEncoder()
            .encodeToString(ByteArray(32) { 1 })
        val wgSplit = cfg(Protocol.WIREGUARD, mapOf(
            "privateKey" to key, "publicKey" to key,
            "address" to "10.0.0.2/32",
            "allowedIPs" to "10.0.0.0/8",
            "dns" to "1.1.1.1"), host = "wg.example")
        assertEquals("direct",
            XrayConfigBuilder.dnsModuleTag(wgSplit, "1.1.1.1"))
        val wgTest = XrayConfigBuilder.buildForTest(wgSplit)
        assertTrue(wgTest.contains("\"dns-module\""))
        assertTrue(wgTest.contains(
            "\"outboundTag\": \"direct\""))
        val wgFull = wgSplit.copy(params = wgSplit.params +
            ("allowedIPs" to "0.0.0.0/0,::/0"))
        assertEquals("proxy",
            XrayConfigBuilder.dnsModuleTag(wgFull, "1.1.1.1"))
    }

    // 10) Structural chain assembly: nested tag proxy is
    // not a false reject; nested dialer bypass still is.
    @Test fun chainAssemblyStructural() {
        val main = ChainNode("m", ChainProtocol.VLESS,
            "a.example", 443)
        val wiring = ProxyChain(listOf(
            ChainNode("h", ChainProtocol.SOCKS,
                "b.example", 1080))).wiring(main, false)
        val mainJson = """{"tag":"proxy","protocol":"vless",
            "streamSettings":{"network":"xhttp",
            "xhttpSettings":{"downloadSettings":
            {"tag":"proxy","sockopt":
            {"dialerProxy":"chain"}}},
            "sockopt":{"dialerProxy":"chain"}}}"""
        val hopJson = """{"tag":"proxy","protocol":"socks",
            "settings":{"servers":[{"address":"b.example",
            "port":1080}]},
            "streamSettings":{"wsSettings":{"headers":
            {"X-Note":"\"tag\": \"proxy\""}}}}"""
        val out = ProxyChainJson.assembleOutbounds(
            mainJson, listOf(hopJson), wiring)
        assertEquals(mainJson, out[0])
        assertTrue(out[1].contains("\"tag\":\"chain\""))
        assertTrue(out[1].contains("X-Note"))
        val bypass = """{"tag":"proxy","protocol":"vless",
            "streamSettings":{"network":"xhttp",
            "xhttpSettings":{"downloadSettings":
            {"sockopt":{"dialerProxy":"direct"}}},
            "sockopt":{"dialerProxy":"chain"}}}"""
        try {
            ProxyChainJson.assembleOutbounds(
                bypass, listOf(hopJson), wiring)
            fail("nested dialerProxy bypass must throw")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.isNotBlank())
        }
    }

    // 11) Bootstrap IP lands in dns.hosts.
    @Test fun happBootstrapHosts() {
        val profile = HappProfile(name = "x",
            remoteDns = HappDns("DoH",
                "https://dns.example/dns-query",
                "203.0.113.53"),
            domesticDns = HappDns("DoH",
                "https://dom.example/dns-query",
                "198.51.100.53"),
            directSites = listOf("domain:example.ir"))
        val compiled = HappRouting.compile(profile)
        assertNotNull(compiled.dnsHostsJson)
        assertTrue(compiled.dnsHostsJson!!
            .contains("\"dns.example\":\"203.0.113.53\""))
        assertTrue(compiled.dnsHostsJson!!
            .contains("\"dom.example\":\"198.51.100.53\""))
        // Explicit DnsHosts entry wins over bootstrap.
        val explicit = HappRouting.compile(profile.copy(
            dnsHosts = mapOf("dns.example" to "192.0.2.1")))
        assertTrue(explicit.dnsHostsJson!!
            .contains("\"dns.example\":\"192.0.2.1\""))
        assertFalse(explicit.dnsHostsJson!!
            .contains("203.0.113.53"))
    }

    // 12) WG b64 url-safe/unpadded normalisation.
    @Test fun wgKeyB64Normalised() {
        val raw = ByteArray(32) { 0xfb.toByte() }
        val std = Base64.getEncoder().encodeToString(raw)
        val urlSafe = std.replace('+', '-').replace('/', '_')
            .trimEnd('=')
        assertTrue(ConfigParser.isWgKey(urlSafe))
        assertEquals(32, HandshakeTester.b64(urlSafe).size)
        assertTrue(HandshakeTester.b64(urlSafe)
            .contentEquals(raw))
        assertEquals(32, HandshakeTester.b64(std).size)
        assertEquals(0, HandshakeTester.b64("!!!").size)
        assertEquals(0, HandshakeTester.b64(null).size)
    }

    // 13) Fallback probes refuse ws/TLS configs honestly.
    @Test fun fallbackProbeHonesty() {
        val socksWs = cfg(Protocol.SOCKS,
            mapOf("type" to "ws", "path" to "/ws"))
        val r1 = HandshakeTester.socks5Probe(socksWs, 1000)
        assertFalse(r1.ok); assertTrue(r1.infraError)
        val socksTls = cfg(Protocol.SOCKS,
            mapOf("security" to "tls"))
        assertTrue(HandshakeTester
            .socks5Probe(socksTls, 1000).infraError)
        val httpWs = cfg(Protocol.HTTP,
            mapOf("type" to "websocket"))
        assertTrue(HandshakeTester
            .httpConnectProbe(httpWs, 1000).infraError)
        val httpSni = cfg(Protocol.HTTP, mapOf(
            "security" to "tls", "sni" to "cdn.example"))
        assertTrue(HandshakeTester
            .httpConnectProbe(httpSni, 1000).infraError)
        // Plain configs are still probeable (no block).
        assertNull(HandshakeTester.fallbackProbeBlockReason(
            cfg(Protocol.SOCKS)))
        assertNull(HandshakeTester.fallbackProbeBlockReason(
            cfg(Protocol.HTTP, mapOf("security" to "tls"))))
    }

    // 14) mbps NaN / hopInterval overflow guards.
    @Test fun mbpsAndHopIntervalGuards() {
        assertNull(XrayConfigBuilder.mbps("NaN"))
        assertNull(XrayConfigBuilder.mbps("NaNmbps"))
        assertNull(XrayConfigBuilder.mbps("Infinity"))
        assertEquals("100", XrayConfigBuilder.mbps("100mbps"))
        assertEquals("3600",
            XrayConfigBuilder.hopInterval("9999999999h"))
        assertEquals("3600",
            XrayConfigBuilder.hopInterval("1000000h"))
        assertEquals("30",
            XrayConfigBuilder.hopInterval("99999999999999999999"))
        assertEquals("90",
            XrayConfigBuilder.hopInterval("1m30s"))
    }

    // 15) UDP interleaved, not appended after TCP cap.
    @Test fun realDelayInterleavesUdp() {
        val tcp = (1..300).map {
            cfg(Protocol.VLESS, id = "t$it") to it.toLong() }
        val udp = listOf(cfg(Protocol.HYSTERIA2, id = "u1")
            to null)
        val sel = RealDelay.selectForRealStage(tcp + udp)
        assertEquals(301, sel.real.size)
        val udpAt = sel.real.indexOfFirst { it.id == "u1" }
        assertTrue("udpAt=$udpAt", udpAt in 1..200)
        // Small case keeps fastest-first TCP order.
        val small = RealDelay.selectForRealStage(
            (1..5).map {
                cfg(Protocol.VLESS, id = "t$it") to
                    (it * 10L) } +
                listOf(cfg(Protocol.HYSTERIA2, id = "u1")
                    to null), cap = 3)
        assertEquals(listOf("t1", "t2", "t3", "u1"),
            small.real.map { it.id })
        assertEquals(listOf("t4", "t5"),
            small.cappedOut.map { it.id })
    }

    // 16) stripMarkdownParen single-pass semantics.
    @Test fun stripMarkdownParenCases() {
        assertEquals("(a)",
            ConfigParser.stripMarkdownParen("(a))"))
        assertEquals("a) x",
            ConfigParser.stripMarkdownParen("a) x)"))
        assertEquals("",
            ConfigParser.stripMarkdownParen("))) "))
        assertEquals("x(1)",
            ConfigParser.stripMarkdownParen("x(1)"))
        assertEquals("vless://h#DE (1)",
            ConfigParser.stripMarkdownParen(
                "(vless://h#DE (1))".removePrefix("(")))
        assertEquals("a",
            ConfigParser.stripMarkdownParen("a) ) )"))
    }

    // 17) BuildGate dialerProxy shape/target checks.
    @Test fun buildGateDialerChecks() {
        fun json(dialer: String) = """{"outbounds":[
            {"tag":"proxy","protocol":"vless",
             "streamSettings":{"sockopt":
             {"dialerProxy":$dialer}}},
            {"tag":"chain","protocol":"socks"},
            {"tag":"direct","protocol":"freedom"},
            {"tag":"block","protocol":"blackhole"}]}"""
        assertTrue(BuildGate.validate(json("\"chain\""))
            .isEmpty())
        assertTrue(BuildGate.validate(json("42"))
            .isNotEmpty())
        assertTrue(BuildGate.validate(json("null"))
            .isNotEmpty())
        assertTrue(BuildGate.validate(json("\"direct\""))
            .isNotEmpty())
        assertTrue(BuildGate.validate(json("\"block\""))
            .isNotEmpty())
        assertTrue(BuildGate.validate(json("\"proxy\""))
            .isNotEmpty())
    }

    // 18) Amnezia copy ids unique in a burst; IPv6 https.
    @Test fun amneziaCopyIdsAndIpv6Url() {
        val base = cfg(Protocol.WIREGUARD, mapOf(
            "privateKey" to "k", "publicKey" to "k"),
            host = "wg.example", id = "wg1")
        val ids = (1..50).map {
            Amnezia.copyAsAmnezia(base).id }.toSet()
        assertEquals(50, ids.size)
        assertNotNull(HappRouting.validHttpsUrl(
            "https://[2001:db8::1]:8443/dns-query"))
        assertNotNull(HappRouting.validHttpsUrl(
            "https://[::1]/x"))
        assertNull(HappRouting.validHttpsUrl(
            "https://2001:db8::1/x"))
        assertNull(HappRouting.validHttpsUrl(
            "https://[example.com]/x"))
        assertNull(HappRouting.validHttpsUrl(
            "https://[::1]junk/x"))
        assertEquals("2001:db8::1", HappRouting.httpsHost(
            "https://[2001:db8::1]:8443/dns-query"))
    }
}
