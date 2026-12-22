package app.kaveh.vpn

import app.kaveh.vpn.core.BestPicker
import app.kaveh.vpn.core.ConfigParser
import app.kaveh.vpn.core.GameMode
import app.kaveh.vpn.core.HandshakeResult
import app.kaveh.vpn.core.Protocol
import app.kaveh.vpn.core.RealDelay
import app.kaveh.vpn.core.ServerConfig
import app.kaveh.vpn.core.TestLevel
import app.kaveh.vpn.core.XrayConfigBuilder
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.util.Base64
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.zip.GZIPOutputStream

/**
 * Core fix round 2026-12-22: RealDelay stop/timeout, VMess
 * real JSON, SNI/ALPN/security, extra/fm/downloadSettings
 * real JSON, sniffing routeOnly, best ranking ms-direct,
 * subscription gzip/Clash/sing-box + fragment schemes,
 * WireGuard DNS/MTU in the builder.
 */
class XrayCoreFixRoundTest {

    private fun cfg(p: Protocol, params: Map<String, String> =
        emptyMap(), ping: Long? = null,
        level: TestLevel = TestLevel.NONE) = ServerConfig(
        id = p.name + (ping ?: ""), name = p.name, protocol = p,
        host = "203.0.113.7", port = 443, params = params,
        pingMs = ping, testLevel = level)

    private fun gzip(text: String): ByteArray {
        val out = ByteArrayOutputStream()
        GZIPOutputStream(out).use {
            it.write(text.toByteArray(Charsets.UTF_8)) }
        return out.toByteArray()
    }

    // 1) RealDelay shouldStop inside the permit + user timeout

    @Test fun sweepStopWhileQueuedSkipsProbes() = runBlocking {
        // 20 UDP configs (no filter), real parallelism 8: the
        // first 8 probes run, stop lands, the 12 queued must
        // never probe (shouldStop re-checked inside permit).
        val configs = (1..20).map {
            cfg(Protocol.HYSTERIA2, mapOf("userinfo" to "pw"))
                .copy(id = "hy$it") }
        val stop = AtomicBoolean(false)
        val probed = AtomicInteger(0)
        val results = AtomicInteger(0)
        RealDelay.runSweep(
            configs = configs,
            filterProbe = { 1L },
            realProbe = {
                probed.incrementAndGet()
                delay(50)
                stop.set(true)
                HandshakeResult(true, 10, "ok")
            },
            shouldStop = { stop.get() },
            onResult = { _, _ -> results.incrementAndGet() })
        assertEquals(8, probed.get())
        assertEquals(8, results.get())
    }

    @Test fun sweepFilterStopWhileQueuedSkipsProbes() =
        runBlocking {
            val configs = (1..80).map {
                cfg(Protocol.VLESS, mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000"))
                    .copy(id = "v$it") }
            val stop = AtomicBoolean(false)
            val probed = AtomicInteger(0)
            var callbacks = 0
            RealDelay.runSweep(
                configs = configs,
                filterProbe = {
                    probed.incrementAndGet()
                    delay(30)
                    stop.set(true)
                    null // unreachable
                },
                realProbe = { HandshakeResult(true, 1, "ok") },
                shouldStop = { stop.get() },
                onResult = { _, _ -> callbacks++ })
            // At most the first filter batch (32) probed;
            // queued items saw the stop (inside their permit
            // or before starting) and got no callback
            // (never tested != dead).
            assertTrue(probed.get() in
                1..RealDelay.FILTER_PARALLELISM)
            assertEquals(0, callbacks)
        }

    @Test fun userTimeoutHonouredAndClamped() {
        assertEquals(2000L, RealDelay.effectiveRealTimeoutMs(2000))
        assertEquals(15000L, RealDelay.effectiveRealTimeoutMs(15000))
        assertEquals(RealDelay.REAL_TIMEOUT_MS,
            RealDelay.effectiveRealTimeoutMs(null))
        assertEquals(RealDelay.REAL_TIMEOUT_MS,
            RealDelay.effectiveRealTimeoutMs(0))
        assertEquals(1000L, RealDelay.effectiveRealTimeoutMs(10))
        assertEquals(30000L, RealDelay.effectiveRealTimeoutMs(999999))
        assertEquals(2000, RealDelay.effectiveFilterTimeoutMs(2000))
        assertEquals(RealDelay.FILTER_TIMEOUT_MS,
            RealDelay.effectiveFilterTimeoutMs(15000))
    }

    @Test fun sweepUserTimeoutBoundsRealProbe() = runBlocking {
        val configs = listOf(
            cfg(Protocol.HYSTERIA2, mapOf("userinfo" to "pw")))
        var result: HandshakeResult? = null
        val start = System.currentTimeMillis()
        RealDelay.runSweep(
            configs = configs,
            filterProbe = { 1L },
            realProbe = {
                delay(10_000)
                HandshakeResult(true, 1, "late")
            },
            userTimeoutMs = 1000,
            onResult = { _, r -> result = r })
        assertTrue(System.currentTimeMillis() - start < 5000)
        assertEquals(false, result!!.ok)
        assertNull(result!!.ms)
    }

    // 2) VMess real JSON: comma values survive

    @Test fun vmessCommaValuesSurvive() {
        val body = Base64.getEncoder().encodeToString(
            ("{\"v\":\"2\",\"ps\":\"srv, one\",\"add\":\"h.example\"," +
                "\"port\":443,\"id\":\"123e4567-e89b-12d3-a456-426614174000\",\"aid\":0," +
                "\"net\":\"ws\",\"type\":\"none\"," +
                "\"host\":\"a.example,b.example\"," +
                "\"path\":\"/ws?x=1,y=2\",\"tls\":\"tls\"," +
                "\"sni\":\"s1.example,s2.example\"," +
                "\"alpn\":\"h2,http/1.1\",\"fp\":\"chrome\"}")
                .toByteArray())
        val c = ConfigParser.parseLink("vmess://$body")!!
        assertEquals("srv, one", c.name)
        assertEquals(443, c.port)
        assertEquals("a.example,b.example", c.params["host"])
        assertEquals("/ws?x=1,y=2", c.params["path"])
        assertEquals("h2,http/1.1", c.params["alpn"])
        val json = XrayConfigBuilder.build(c)
        // SNI/Host take the first name; ws ALPN is http/1.1.
        assertTrue(json.contains("s1.example"))
        assertTrue(json.contains("a.example"))
        assertTrue(json.contains("\"alpn\": [\"http/1.1\"]"))
        assertFalse(json.contains("b.example"))
        assertFalse(json.contains("s2.example"))
    }

    @Test fun vmessInvalidJsonRejected() {
        val body = Base64.getEncoder().encodeToString(
            "{\"add\":\"h\",\"id\":}".toByteArray())
        assertNull(ConfigParser.parseLink("vmess://$body"))
    }

    // 3) SNI firstHost, ALPN per transport, Hy2 TLS, bad security

    @Test fun sniAndAlpnPerTransport() {
        val ws = XrayConfigBuilder.build(cfg(Protocol.VLESS,
            mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000", "type" to "ws",
                "security" to "tls", "sni" to "a.example,b.example",
                "alpn" to "h2,http/1.1")))
        assertTrue(ws.contains("\"serverName\": \"a.example\""))
        assertTrue(ws.contains("\"alpn\": [\"http/1.1\"]"))

        val grpc = XrayConfigBuilder.build(cfg(Protocol.VLESS,
            mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000", "type" to "grpc",
                "security" to "tls", "serviceName" to "svc",
                "alpn" to "http/1.1,h2")))
        assertTrue(grpc.contains("\"alpn\": [\"h2\"]"))

        val tcp = XrayConfigBuilder.build(cfg(Protocol.VLESS,
            mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000", "type" to "tcp",
                "security" to "tls", "alpn" to "h3")))
        assertTrue(tcp.contains("\"alpn\": [\"h2\",\"http/1.1\"]"))

        val xhttp = XrayConfigBuilder.build(cfg(Protocol.VLESS,
            mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000", "type" to "xhttp",
                "security" to "tls", "alpn" to "h3")))
        assertTrue(xhttp.contains("\"alpn\": [\"h3\"]"))

        assertEquals(listOf("h3"), XrayConfigBuilder.alpnFor(
            "hysteria", Protocol.HYSTERIA2, "h2,http/1.1"))
    }

    @Test fun hy2AlwaysTlsAndUnknownSecurityPersian() {
        for (sec in listOf("none", "reality")) {
            val json = XrayConfigBuilder.build(cfg(
                Protocol.HYSTERIA2,
                mapOf("userinfo" to "pw", "security" to sec,
                    "sni" to "s.example,other.example")))
            assertTrue(sec, json.contains("\"security\": \"tls\""))
            assertTrue(json.contains("tlsSettings"))
            assertTrue(json.contains("\"alpn\": [\"h3\"]"))
            assertTrue(json.contains(
                "\"serverName\": \"s.example\""))
        }
        for (sec in listOf("banana", "xtls")) {
            try {
                XrayConfigBuilder.build(cfg(Protocol.VLESS,
                    mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000", "security" to sec)))
                fail("unknown security $sec must throw")
            } catch (e: IllegalArgumentException) {
                assertTrue(e.message!!.contains(sec))
                assertTrue(e.message!!.contains("نمی‌شناسه"))
            }
        }
        // Unknown security on a SOCKS outbound too (no dialer).
        try {
            XrayConfigBuilder.build(cfg(Protocol.SOCKS,
                mapOf("security" to "banana")))
            fail("unknown socks security must throw")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("banana"))
        }
    }

    // 4) extra/fm/downloadSettings real JSON before embed

    @Test fun extraFmDownloadRealJson() {
        val good = XrayConfigBuilder.build(cfg(Protocol.VLESS,
            mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000", "type" to "xhttp",
                "extra" to "{ \"xPaddingBytes\" : \"100-1000\" ," +
                    " \"nested\" : { \"a\" : [1, 2.5, true, null] } }",
                "downloadSettings" to
                    "{\"address\":\"d.example\",\"port\":443}")))
        assertTrue(good.contains(
            "\"extra\": {\"xPaddingBytes\":\"100-1000\"," +
                "\"nested\":{\"a\":[1,2.5,true,null]}}"))
        assertTrue(good.contains(
            "\"downloadSettings\": " +
                "{\"address\":\"d.example\",\"port\":443}"))

        // Balanced braces but invalid JSON: explicit
        // Persian failure, never silently dropped.
        for (bad in listOf("{\"a\":}", "{'a':1}", "{\"a\":1,}",
                "{a:1}", "{\"a\":01}", "{\"a\":\"x\"}junk")) {
            try {
                XrayConfigBuilder.build(cfg(Protocol.VLESS,
                    mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000", "type" to "xhttp",
                        "extra" to bad)))
                org.junit.Assert.fail("bad extra must throw")
            } catch (expected: IllegalArgumentException) { }
            // Invalid downloadSettings is explicit: the
            // download stream is required, dropping it
            // dials somewhere else silently.
            try {
                XrayConfigBuilder.build(cfg(Protocol.VLESS,
                    mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000", "type" to "xhttp",
                        "downloadSettings" to bad)))
                org.junit.Assert.fail(
                    "bad downloadSettings must throw")
            } catch (expected: IllegalArgumentException) { }
            try {
                XrayConfigBuilder.build(cfg(Protocol.VLESS,
                    mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000", "fm" to bad)))
                org.junit.Assert.fail("bad fm must throw")
            } catch (expected: IllegalArgumentException) { }
        }
        val fmGood = XrayConfigBuilder.build(cfg(Protocol.VLESS,
            mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000",
                "fm" to "{ \"tcp\" : [ { \"type\" : \"fragment\" } ] }")))
        assertTrue(fmGood.contains(
            "\"finalmask\": {\"tcp\":[{\"type\":\"fragment\"}]}"))
        assertNull(XrayConfigBuilder.canonicalJsonObject("[1,2]"))
        assertNull(XrayConfigBuilder.canonicalJsonObject(""))
    }

    // 5) sniffing routeOnly

    @Test fun sniffingRouteOnly() {
        val json = XrayConfigBuilder.build(cfg(Protocol.VLESS,
            mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000")))
        assertEquals(2, json.split("\"routeOnly\": true").size - 1)
    }

    // 6) Ranking: real-delay HTTPS vs SSTP FULL by ms directly

    @Test fun bestComparesProvenByMsDirectly() {
        val vless = cfg(Protocol.VLESS, ping = 120,
            level = TestLevel.HANDSHAKE)
        val sstp = cfg(Protocol.SSTP, ping = 4000,
            level = TestLevel.FULL_CONNECTION)
        assertEquals(Protocol.VLESS,
            BestPicker.pickBest(listOf(sstp, vless))!!.protocol)
        assertEquals(Protocol.VLESS,
            GameMode.pickStable(listOf(sstp, vless))!!.protocol)
        // Faster SSTP still wins over slower real-delay.
        val fastSstp = cfg(Protocol.SSTP, ping = 90,
            level = TestLevel.FULL_CONNECTION)
        assertEquals(Protocol.SSTP,
            BestPicker.pickBest(listOf(vless, fastSstp))!!.protocol)
        // Bare handshake (L2TP gate) below proven at any ms.
        val l2tp = cfg(Protocol.L2TP, ping = 20,
            level = TestLevel.HANDSHAKE)
        assertEquals(Protocol.SSTP,
            BestPicker.pickBest(listOf(l2tp, sstp))!!.protocol)
        assertTrue(BestPicker.isProven(vless))
        assertTrue(BestPicker.isProven(sstp))
        assertFalse(BestPicker.isProven(l2tp))
    }

    // 7) Subscription gzip / Clash / sing-box / fragment scheme

    @Test fun subscriptionGzipForms() {
        val links = "trojan://pw@a.example:443#A\n" +
            "vless://123e4567-e89b-12d3-a456-426614174000@b.example:443?security=tls#B"
        // Raw gzip bytes.
        assertEquals(2, ConfigParser.parseSubscription(
            gzip(links), "sub").size)
        // Base64 of gzip.
        val b64gz = Base64.getEncoder()
            .encodeToString(gzip(links))
        assertEquals(2, ConfigParser.parseSubscription(
            b64gz, "sub").size)
        // Gzip mapped byte-per-char through ISO-8859-1.
        val asText = String(gzip(links), Charsets.ISO_8859_1)
        assertEquals(2, ConfigParser.parseSubscription(
            asText, "sub").size)
        // Gzip of base64 of links.
        val b64 = Base64.getEncoder()
            .encodeToString(links.toByteArray())
        assertEquals(2, ConfigParser.parseSubscription(
            gzip(b64), "sub").size)
    }

    @Test fun subscriptionClashYaml() {
        val yaml = """
            mixed-port: 7890
            proxies:
              - name: "DE, Frankfurt"
                type: vless
                server: de.example.com
                port: 443
                uuid: 123e4567-e89b-12d3-a456-426614174000
                network: ws
                tls: true
                servername: sni.example.com
                client-fingerprint: chrome
                ws-opts:
                  path: /ws?x=1
                  headers:
                    Host: cdn.example.com
              - name: SS One
                type: ss
                server: ss.example.com
                port: 8388
                cipher: aes-256-gcm
                password: secret
                plugin: v2ray-plugin
                plugin-opts:
                  mode: websocket
                  tls: true
                  host: plug.example.com
                  path: /plug
              - {name: Trojan1, type: trojan, server: tr.example.com, port: 443, password: pw, sni: tr-sni.example.com, alpn: [h2, http/1.1]}
              - name: Hy2
                type: hysteria2
                server: hy.example.com
                port: 443
                password: hypw
                obfs: salamander
                obfs-password: obfspw
                ports: 443,8443-8500
                sni: hy-sni.example.com
              - name: WG
                type: wireguard
                server: wg.example.com
                port: 51820
                ip: 172.16.0.2
                private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
                public-key: AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
                dns: [9.9.9.9, 1.1.1.1]
                mtu: 1280
              - name: SkipMe
                type: tuic
                server: tuic.example.com
                port: 443
            proxy-groups:
              - name: Auto
                type: url-test
                proxies: [DE]
            """.trimIndent()
        val list = ConfigParser.parseSubscription(yaml, "clash")
        assertEquals(5, list.size)
        val vless = list.first { it.protocol == Protocol.VLESS }
        assertEquals("DE, Frankfurt", vless.name)
        assertEquals("ws", vless.params["type"])
        assertEquals("tls", vless.params["security"])
        assertEquals("sni.example.com", vless.params["sni"])
        assertEquals("cdn.example.com", vless.params["host"])
        assertEquals("/ws?x=1", vless.params["path"])
        assertTrue(XrayConfigBuilder.build(vless)
            .contains("wsSettings"))
        val ss = list.first {
            it.protocol == Protocol.SHADOWSOCKS }
        assertEquals("aes-256-gcm", ss.params["method"])
        assertTrue(ss.params["plugin"]!!
            .startsWith("v2ray-plugin;mode=websocket"))
        assertTrue(XrayConfigBuilder.build(ss)
            .contains("wsSettings"))
        val trojan = list.first { it.protocol == Protocol.TROJAN }
        assertEquals("h2,http/1.1", trojan.params["alpn"])
        val hy2 = list.first {
            it.protocol == Protocol.HYSTERIA2 }
        assertEquals("443,8443-8500", hy2.params["mport"])
        assertEquals("salamander", hy2.params["obfs"])
        val wg = list.first { it.protocol == Protocol.WIREGUARD }
        assertEquals("9.9.9.9,1.1.1.1", wg.params["dns"])
        assertEquals("1280", wg.params["mtu"])
        // Also via parseMany (paste / file import).
        assertEquals(5, ConfigParser.parseMany(yaml, "clash").size)
    }

    @Test fun subscriptionSingBoxJson() {
        val json = """
            {"log": {"level": "info"},
             "outbounds": [
               {"type": "selector", "tag": "auto",
                "outbounds": ["v1"]},
               {"type": "vless", "tag": "v1",
                "server": "de.example.com", "server_port": 443,
                "uuid": "123e4567-e89b-12d3-a456-426614174000", "flow": "xtls-rprx-vision",
                "tls": {"enabled": true,
                        "server_name": "sni.example.com",
                        "alpn": ["h2", "http/1.1"],
                        "utls": {"enabled": true,
                                 "fingerprint": "chrome"},
                        "reality": {"enabled": true,
                                    "public_key": "PBK",
                                    "short_id": "ab12"}},
                "transport": {"type": "ws", "path": "/ws",
                              "headers": {"Host": "cdn.example.com"}}},
               {"type": "shadowsocks", "tag": "ss1",
                "server": "ss.example.com", "server_port": 8388,
                "method": "aes-256-gcm", "password": "secret"},
               {"type": "hysteria2", "tag": "hy1",
                "server": "hy.example.com", "server_port": 443,
                "password": "hypw", "up_mbps": 50,
                "down_mbps": 200,
                "obfs": {"type": "salamander",
                         "password": "obfspw"},
                "tls": {"enabled": true,
                        "server_name": "hy-sni.example.com"}},
               {"type": "direct", "tag": "direct"}
             ],
             "endpoints": [
               {"type": "wireguard", "tag": "wg1",
                "mtu": 1280, "address": ["172.16.0.2/32"],
                "private_key": "PRIVKEY",
                "peers": [{"address": "wg.example.com",
                           "port": 51820,
                           "public_key": "PUBKEY",
                           "allowed_ips": ["0.0.0.0/0"],
                           "persistent_keepalive_interval": 25}]}
             ]}
            """.trimIndent()
        val list = ConfigParser.parseSubscription(json, "sb")
        assertEquals(4, list.size)
        val vless = list.first { it.protocol == Protocol.VLESS }
        assertEquals("reality", vless.params["security"])
        assertEquals("PBK", vless.params["pbk"])
        assertEquals("ab12", vless.params["sid"])
        assertEquals("h2,http/1.1", vless.params["alpn"])
        assertEquals("cdn.example.com", vless.params["host"])
        // REALITY+ws is an invalid combination: builder must
        // fail honestly in Persian, not emit a dead config.
        try {
            XrayConfigBuilder.build(vless)
            org.junit.Assert.fail("reality+ws must throw")
        } catch (e: IllegalArgumentException) { }
        val hy2 = list.first {
            it.protocol == Protocol.HYSTERIA2 }
        assertEquals("50", hy2.params["up"])
        assertEquals("salamander", hy2.params["obfs"])
        val wg = list.first { it.protocol == Protocol.WIREGUARD }
        assertEquals("wg.example.com", wg.host)
        assertEquals("1280", wg.params["mtu"])
        assertEquals("25", wg.params["persistentKeepalive"])
        assertEquals(4, ConfigParser.parseMany(json, "sb").size)
    }

    @Test fun schemeInsideFragmentNotTaken() {
        val text = "vless://123e4567-e89b-12d3-a456-426614174000@a.example:443?security=tls" +
            "#DE https://t.me/channel\n" +
            "trojan://pw@b.example:443#B https://example.com/x"
        val list = ConfigParser.parseMany(text)
        assertEquals(2, list.size)
        assertTrue(list[0].name.contains("https://t.me/channel"))
        assertTrue(list[1].name.contains("https://example.com/x"))
        // A real http proxy link (userinfo) after a fragment
        // still splits, and back-to-back links still split.
        val mixed = ConfigParser.parseMany(
            "vless://123e4567-e89b-12d3-a456-426614174000@a.example:443#A " +
                "https://user:pw@proxy.example:8443#P")
        assertEquals(2, mixed.size)
        assertEquals(Protocol.HTTP, mixed[1].protocol)
        val concat = ConfigParser.parseMany(
            "vless://123e4567-e89b-12d3-a456-426614174000@a.example:443#A" +
                "trojan://pw@b.example:443#B")
        assertEquals(2, concat.size)
    }

    // 8) WireGuard DNS/MTU in the builder

    @Test fun wireGuardDnsAndMtuInBuilder() {
        val wg = cfg(Protocol.WIREGUARD, mapOf(
            "privateKey" to "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "publicKey" to "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
            "address" to "172.16.0.2/32",
            "dns" to "9.9.9.9, 8.8.8.8, not-an-ip",
            "mtu" to "1280"))
        val json = XrayConfigBuilder.build(wg,
            dnsServer = "1.1.1.1")
        // Config DNS wins over the global pref: DoH primary
        // for 9.9.9.9 + plain fallbacks incl. the second DNS.
        assertTrue(json.contains(
            "\"https://9.9.9.9/dns-query\""))
        assertTrue(json.contains("\"8.8.8.8\""))
        // Plain 1.1.1.1 fallback absent (Iran-direct DoH
        // object legitimately uses https://1.1.1.1).
        assertFalse(json.contains("\"1.1.1.1\""))
        // TUN MTU follows the smaller WG MTU; outbound too.
        assertTrue(json.contains("\"mtu\": 1280"))
        assertEquals(listOf("9.9.9.9", "8.8.8.8"),
            XrayConfigBuilder.wgDnsServers(wg))
        assertEquals(1280, XrayConfigBuilder.wgMtu(wg))
        // Test config resolves through the same DNS.
        assertTrue(XrayConfigBuilder.buildForTest(wg)
            .contains("9.9.9.9"))
        // No/invalid WG DNS+MTU: pref and defaults unchanged.
        val plain = cfg(Protocol.WIREGUARD, mapOf(
            "privateKey" to "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "publicKey" to "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
            "address" to "10.0.0.2/32",
            "dns" to "dns.example.com", "mtu" to "99999"))
        val json2 = XrayConfigBuilder.build(plain)
        assertTrue(json2.contains("https://1.1.1.1/dns-query"))
        // TUN MTU follows the WG outbound default (1280),
        // not 1400 packets into a 1280 device.
        assertFalse(json2.contains("\"mtu\": 1400"))
        assertTrue(json2.contains("\"mtu\": 1280"))
        assertNull(XrayConfigBuilder.wgMtu(plain))
    }
}
