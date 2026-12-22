package app.kaveh.vpn

import app.kaveh.vpn.core.ConfigParser
import app.kaveh.vpn.core.ConfigTools
import app.kaveh.vpn.core.DohPin
import app.kaveh.vpn.core.HandshakeResult
import app.kaveh.vpn.core.Protocol
import app.kaveh.vpn.core.RealDelay
import app.kaveh.vpn.core.ServerConfig
import app.kaveh.vpn.core.SsObfsTlsRelay
import app.kaveh.vpn.core.SsPlugin
import app.kaveh.vpn.core.UpdateCheck
import app.kaveh.vpn.core.XrayConfigBuilder
import app.kaveh.vpn.core.XudpKey
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.util.Base64

/**
 * Round-4 Xray/Config audit fixes (2026-12-22): Clash and
 * sing-box structured imports, streamSettings combinations,
 * SS plugin/relay, real-delay sweep robustness, and the
 * small parsers (hosts, schemes, update check, XUDP key).
 */
class BugfixRound4XrayTest {

    private fun cfg(p: Protocol,
                    params: Map<String, String> = emptyMap(),
                    host: String = "203.0.113.7") = ServerConfig(
        id = p.name + params.hashCode(), name = p.name,
        protocol = p, host = host, port = 443, params = params)

    private fun assertPersianThrows(block: () -> Unit) {
        try {
            block()
            fail("must throw Persian IllegalArgumentException")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message ?: "",
                (e.message ?: "").any { it.code in 0x600..0x6FF })
        }
    }

    // 1: VMess Clash network must not become headerType.
    @Test fun clashVmessNetworkNotHeaderType() {
        val yaml = """
            proxies:
              - name: v1
                type: vmess
                server: h.example
                port: 443
                uuid: 123e4567-e89b-12d3-a456-426614174000
                alterId: 0
                cipher: auto
                network: tcp
                tls: True
              - name: v2
                type: vmess
                server: h2.example
                port: 443
                uuid: 123e4567-e89b-12d3-a456-426614174001
                alterId: 0
                cipher: auto
                network: h2
                tls: true
                h2-opts:
                  host: cdn.example
                  path: /h2path
            """.trimIndent()
        val list = ConfigParser.parseSubscription(yaml, "clash")
        assertEquals(2, list.size)
        // tcp vmess builds; h2 vmess is marked unsupported
        // (core has no HTTP/2 transport) and build throws
        // Persian instead of dialing plain TCP.
        val json = XrayConfigBuilder.build(list[0])
        assertFalse(json, json.contains("tcpSettings"))
        assertFalse(json, json.contains("\"header\""))
        assertTrue(list[1].params["unsupportedReasonFa"] != null)
        assertPersianThrows { XrayConfigBuilder.build(list[1]) }
        assertEquals("cdn.example", list[1].params["host"])
    }

    // 2: Clash fingerprint is a cert pin, not fp; sing-box
    // certificate_public_key_sha256 is read as a pin.
    @Test fun fingerprintIsPinNotFp() {
        val hex = "ab".repeat(32)
        val colon = hex.chunked(2).joinToString(":").uppercase()
        val yaml = """
            proxies:
              - name: a
                type: vless
                server: h.example
                port: 443
                uuid: 123e4567-e89b-12d3-a456-426614174000
                network: tcp
                tls: TRUE
                servername: s.example
                client-fingerprint: chrome
                fingerprint: $colon
            """.trimIndent()
        val c = ConfigParser.parseSubscription(yaml, "clash")
            .single()
        assertEquals("chrome", c.params["fp"])
        assertEquals(hex, c.params["pinSHA256"])
        val json = XrayConfigBuilder.build(c)
        assertTrue(json.contains(
            "\"pinnedPeerCertSha256\": \"$hex\""))
        assertTrue(json.contains("\"fingerprint\": \"chrome\""))

        val pinBytes = ByteArray(32) { it.toByte() }
        val pinB64 = Base64.getEncoder().encodeToString(pinBytes)
        val pinHex = pinBytes.joinToString("") {
            "%02x".format(it) }
        val sb = """{"outbounds":[{"type":"vless","tag":"a",
            "server":"h.example","server_port":443,
            "uuid":"123e4567-e89b-12d3-a456-426614174000","tls":{"enabled":true,
            "server_name":"s.example",
            "certificate_public_key_sha256":"$pinB64"}}]}"""
        val sc = ConfigParser.parseSubscription(sb, "sb").single()
        assertEquals(pinHex, sc.params["pinSHA256"])
        assertNull(sc.params["fp"])
    }

    // 3: plain SS with stream params builds streamSettings.
    @Test fun plainSsStreamParams() {
        val json = XrayConfigBuilder.build(cfg(
            Protocol.SHADOWSOCKS, mapOf(
                "method" to "aes-256-gcm", "password" to "pw",
                "type" to "ws", "security" to "tls",
                "host" to "cdn.example", "path" to "/ws",
                "fm" to "{\"tcp\":[]}")))
        assertTrue(json.contains("streamSettings"))
        assertTrue(json.contains("wsSettings"))
        assertTrue(json.contains("finalmask"))
    }

    // 4: Hy2 fm merged; malformed fm is a Persian error.
    @Test fun hy2FinalmaskMerged() {
        val json = XrayConfigBuilder.build(cfg(
            Protocol.HYSTERIA2, mapOf(
                "userinfo" to "pw", "obfs" to "salamander",
                "obfs-password" to "opw",
                "fm" to "{\"udp\":[{\"type\":\"noise\"," +
                    "\"settings\":{}}]}")))
        assertTrue(json.contains("salamander"))
        assertTrue(json.contains("noise"))
        assertPersianThrows {
            XrayConfigBuilder.build(cfg(Protocol.HYSTERIA2,
                mapOf("userinfo" to "pw", "fm" to "junk")))
        }
    }

    // 5: SS obfs-tls + chain: no dialerProxy on loopback.
    @Test fun ssObfsTlsChainRejected() {
        val main = cfg(Protocol.SHADOWSOCKS, mapOf(
            "method" to "aes-256-gcm", "password" to "pw",
            "plugin" to "obfs-local;obfs=tls;obfs-host=x.example"))
        val alone = XrayConfigBuilder.build(main)
        assertTrue(alone.contains("127.0.0.1"))
        assertFalse(alone.contains("dialerProxy"))
        val chain = cfg(Protocol.VLESS,
            mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000"))
        assertPersianThrows {
            XrayConfigBuilder.build(main, chain = chain) }
    }

    // 6: RealDelay filter net order + xhttp/h3.
    @Test fun needsTcpFilterNetOrderAndH3() {
        assertFalse(RealDelay.needsTcpFilter(cfg(
            Protocol.VMESS,
            mapOf("net" to "kcp", "type" to "http"))))
        assertTrue(RealDelay.needsTcpFilter(cfg(
            Protocol.VMESS,
            mapOf("net" to "tcp", "type" to "http"))))
        assertFalse(RealDelay.needsTcpFilter(cfg(
            Protocol.VLESS,
            mapOf("type" to "xhttp", "alpn" to "h3"))))
        assertTrue(RealDelay.needsTcpFilter(cfg(
            Protocol.VLESS,
            mapOf("type" to "xhttp", "alpn" to "h2"))))
    }

    // 7: dedupe returns the best object itself.
    @Test fun dedupeReturnsBestObject() {
        fun dup(ping: Long) = ServerConfig(
            id = "same", name = "x", protocol = Protocol.VLESS,
            host = "x.example", port = 443, pingMs = ping,
            raw = "vless://123e4567-e89b-12d3-a456-426614174000@x.example:443#x",
            params = mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000"))
        val slow = dup(500)
        val other = cfg(Protocol.VLESS,
            mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174001"), host = "y.example")
        val fast = dup(100)
        val (kept, removed) =
            ConfigTools.dedupe(listOf(slow, other, fast))
        assertEquals(1, removed)
        assertEquals(2, kept.size)
        assertSame(other, kept[0])
        assertSame(fast, kept[1])
        assertEquals(100L, kept[1].pingMs)
    }

    // 8: structured SOCKS/HTTP differing only in password
    // must not share an id.
    @Test fun structuredPasswordChangesId() {
        val sb = """{"outbounds":[
            {"type":"socks","tag":"a","server":"h.example",
             "server_port":1080,"username":"u","password":"p1"},
            {"type":"socks","tag":"a","server":"h.example",
             "server_port":1080,"username":"u","password":"p2"},
            {"type":"http","tag":"b","server":"h.example",
             "server_port":8080,"username":"u","password":"p1"},
            {"type":"http","tag":"b","server":"h.example",
             "server_port":8080,"username":"u","password":"p2"}
            ]}"""
        val list = ConfigParser.parseSubscription(sb, "sb")
        assertEquals(4, list.size)
        assertEquals(4, list.map { it.id }.toSet().size)
    }

    // 9: gzip/base64 wrapper depth + size caps.
    @Test fun subscriptionWrapperCaps() {
        var body = "vless://123e4567-e89b-12d3-a456-426614174000@h.example:443#x"
        repeat(2) {
            body = Base64.getEncoder().encodeToString(
                body.toByteArray()) }
        assertEquals(1,
            ConfigParser.parseSubscription(body, "s").size)
        repeat(6) {
            body = Base64.getEncoder().encodeToString(
                body.toByteArray()) }
        assertTrue(
            ConfigParser.parseSubscription(body, "s").isEmpty())
        assertTrue(ConfigParser.parseSubscription(
            "A".repeat(16_000_001), "s").isEmpty())
        assertTrue(ConfigParser.parseMany(
            "A".repeat(16_000_001)).isEmpty())
    }

    // 10: detour / dialer-proxy rejected, never direct.
    @Test fun detourAndDialerProxyRejected() {
        val sb = """{"outbounds":[{"type":"vless","tag":"a",
            "server":"h.example","server_port":443,
            "uuid":"123e4567-e89b-12d3-a456-426614174000","detour":"other"}]}"""
        val c = ConfigParser.parseSubscription(sb, "sb").single()
        assertEquals("other", c.params["detour"])
        assertPersianThrows { XrayConfigBuilder.build(c) }

        val yaml = """
            proxies:
              - name: a
                type: vless
                server: h.example
                port: 443
                uuid: 123e4567-e89b-12d3-a456-426614174000
                network: tcp
                dialer-proxy: hop
            """.trimIndent()
        val cc = ConfigParser.parseSubscription(yaml, "clash")
            .single()
        assertEquals("hop", cc.params["dialerProxy"])
        assertPersianThrows { XrayConfigBuilder.build(cc) }
    }

    // 11: fragment off UDP transports; mux limited.
    @Test fun fragmentAndMuxGates() {
        for (net in listOf("kcp", "quic", "hysteria"))
            assertFalse(net, XrayConfigBuilder.fragmentApplies(
                cfg(Protocol.VLESS, mapOf(
                    "userinfo" to "123e4567-e89b-12d3-a456-426614174000", "type" to net,
                    "security" to "tls"))))
        assertFalse(XrayConfigBuilder.fragmentApplies(cfg(
            Protocol.VLESS, mapOf(
                "userinfo" to "123e4567-e89b-12d3-a456-426614174000", "type" to "xhttp",
                "security" to "tls", "alpn" to "h3"))))
        assertTrue(XrayConfigBuilder.fragmentApplies(cfg(
            Protocol.VLESS, mapOf(
                "userinfo" to "123e4567-e89b-12d3-a456-426614174000", "type" to "xhttp",
                "security" to "tls", "alpn" to "h2"))))
        for (net in listOf("grpc", "kcp", "quic"))
            assertFalse(net, XrayConfigBuilder.muxApplies(
                cfg(Protocol.VLESS, mapOf(
                    "userinfo" to "123e4567-e89b-12d3-a456-426614174000", "type" to net))))
        assertTrue(XrayConfigBuilder.muxApplies(cfg(
            Protocol.VLESS,
            mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000", "type" to "ws"))))
    }

    // 12: SNI fallback strips port/brackets.
    @Test fun sniFallbackStripsPortAndBrackets() {
        val json = XrayConfigBuilder.build(cfg(
            Protocol.VLESS, mapOf(
                "userinfo" to "123e4567-e89b-12d3-a456-426614174000", "security" to "tls",
                "host" to "cdn.example:8443")))
        assertTrue(json.contains(
            "\"serverName\": \"cdn.example\""))
        val json2 = XrayConfigBuilder.build(cfg(
            Protocol.VLESS, mapOf(
                "userinfo" to "123e4567-e89b-12d3-a456-426614174000", "security" to "tls",
                "sni" to "[2001:db8::1]:443")))
        assertTrue(json2.contains(
            "\"serverName\": \"2001:db8::1\""))
    }

    // 13: nb() must not trim password/path.
    @Test fun passwordAndPathNotTrimmed() {
        val json = XrayConfigBuilder.build(cfg(
            Protocol.TROJAN, mapOf("password" to " pass ")))
        assertTrue(json.contains("\"password\": \" pass \""))
        val ws = XrayConfigBuilder.build(cfg(
            Protocol.VLESS, mapOf(
                "userinfo" to "123e4567-e89b-12d3-a456-426614174000", "type" to "ws",
                "path" to "/ws ")))
        assertTrue(ws.contains("\"path\": \"/ws \""))
    }

    // 14: KNOWN_KEYS additions + peer/serverName aliases.
    @Test fun knownKeysAndSniAliases() {
        val c = ConfigParser.parseLink(
            "vless://123e4567-e89b-12d3-a456-426614174000@h.example:443?NET=ws&TLS=tls" +
                "&AID=2&SCY=AUTO&HopInterval=10" +
                "&UserName=u&peer=sni.example#x")!!
        assertEquals("ws", c.params["net"])
        assertEquals("tls", c.params["tls"])
        assertEquals("2", c.params["aid"])
        assertEquals("AUTO", c.params["scy"])
        assertEquals("10", c.params["hopInterval"])
        assertEquals("u", c.params["username"])
        assertEquals("sni.example", c.params["sni"])
        val c2 = ConfigParser.parseLink(
            "vless://123e4567-e89b-12d3-a456-426614174000@h.example:443" +
                "?serverName=s2.example#x")!!
        assertEquals("s2.example", c2.params["sni"])
    }

    // 15: Clash inline ws headers, booleans, hop-interval,
    // xhttp mode/packet-encoding, WG reserved, last-proxy
    // boundary, IPv6 block list.
    @Test fun clashRound4Fields() {
        val yaml = """
            proxies:
              - name: ws1
                type: vless
                server: h.example
                port: 443
                uuid: 123e4567-e89b-12d3-a456-426614174000
                network: ws
                tls: TRUE
                ws-opts: {path: /ws, headers: {Host: cdn.example}}
              - name: hy
                type: hysteria2
                server: hy.example
                port: 443
                password: pw
                ports: 443,8443-8500
                hop-interval: 12s
              - name: xh
                type: vless
                server: x.example
                port: 443
                uuid: 123e4567-e89b-12d3-a456-426614174001
                network: xhttp
                tls: True
                packet-encoding: xudp
                xhttp-opts: {path: /xh, host: xh.example, mode: packet-up}
              - name: wg
                type: wireguard
                server: wg.example
                port: 51820
                private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
                public-key: AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
                ip: 172.16.0.2
                ipv6:
                  - fd00::2/128
                reserved: [1, 2, 3]
            """.trimIndent()
        val list = ConfigParser.parseSubscription(yaml, "clash")
        assertEquals(4, list.size)
        assertEquals("cdn.example", list[0].params["host"])
        assertEquals("tls", list[0].params["security"])
        assertEquals("12", list[1].params["hop-interval"])
        assertTrue(XrayConfigBuilder.build(list[1])
            .contains("\"interval\": \"12\""))
        assertEquals("packet-up", list[2].params["mode"])
        assertEquals("xudp", list[2].params["packetEncoding"])
        val xhJson = XrayConfigBuilder.build(list[2])
        assertTrue(xhJson.contains("\"mode\": \"packet-up\""))
        assertTrue(xhJson.contains(
            "\"packetEncoding\": \"xudp\""))
        assertTrue(list[3].params["address"]!!
            .contains("fd00::2/128"))
        assertEquals("1,2,3", list[3].params["reserved"])
        assertTrue(XrayConfigBuilder.build(list[3])
            .contains("\"reserved\": [1,2,3]"))

        // Last proxy must not inherit from the next section.
        val bounded = """
            proxies:
              - name: a
                type: socks5
                server: h.example
                port: 1080
                username: u
            other:
              password: leaked
            """.trimIndent()
        val only = ConfigParser.parseSubscription(
            bounded, "clash").single()
        assertNull(only.params["password"])
    }

    // 16: sing-box transport http, peers reserved,
    // multiplex, socks version, headers/max_early_data,
    // large JSON.
    @Test fun singBoxRound4Fields() {
        val httpTransport = """{"outbounds":[{"type":"vless",
            "tag":"a","server":"h.example","server_port":443,
            "uuid":"123e4567-e89b-12d3-a456-426614174000","transport":{"type":"http",
            "host":["cdn.example"],"path":"/h2"}}]}"""
        val hc = ConfigParser.parseSubscription(
            httpTransport, "sb").single()
        assertPersianThrows { XrayConfigBuilder.build(hc) }

        val wg = """{"endpoints":[{"type":"wireguard",
            "tag":"wg","private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "address":["172.16.0.2/32"],
            "peers":[{"address":"wg.example","port":51820,
            "public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","reserved":[4,5,6],
            "allowed_ips":["0.0.0.0/0"]}]}]}"""
        val wc = ConfigParser.parseSubscription(wg, "sb")
            .single()
        assertEquals("4,5,6", wc.params["reserved"])
        assertTrue(XrayConfigBuilder.build(wc)
            .contains("\"reserved\": [4,5,6]"))

        val mux = """{"outbounds":[{"type":"vless","tag":"a",
            "server":"h.example","server_port":443,
            "uuid":"123e4567-e89b-12d3-a456-426614174000","multiplex":{"enabled":true,
            "protocol":"smux"}}]}"""
        assertPersianThrows {
            XrayConfigBuilder.build(
                ConfigParser.parseSubscription(mux, "sb")
                    .single()) }

        val socks4 = """{"outbounds":[{"type":"socks",
            "tag":"a","server":"h.example","server_port":1080,
            "version":"4","username":"u","password":"p"}]}"""
        assertPersianThrows {
            XrayConfigBuilder.build(
                ConfigParser.parseSubscription(socks4, "sb")
                    .single()) }

        val ws = """{"outbounds":[{"type":"vless","tag":"a",
            "server":"h.example","server_port":443,
            "uuid":"123e4567-e89b-12d3-a456-426614174000","transport":{"type":"ws",
            "path":"/ws","max_early_data":2048,
            "early_data_header_name":"Sec-WebSocket-Protocol",
            "headers":{"Host":"cdn.example",
            "User-Agent":"KavehTest"}}}]}"""
        val wsJson = XrayConfigBuilder.build(
            ConfigParser.parseSubscription(ws, "sb").single())
        assertTrue(wsJson.contains("KavehTest"))
        assertTrue(wsJson.contains("cdn.example"))
        assertTrue(wsJson.contains("\"maxEarlyData\": 2048"))

        val big = "{\"outbounds\":[{\"type\":\"vless\"," +
            "\"tag\":\"" + "x".repeat(2_100_000) +
            "\",\"server\":\"h.example\",\"server_port\":443," +
            "\"uuid\":\"123e4567-e89b-12d3-a456-426614174000\"}]}"
        assertEquals(1,
            ConfigParser.parseSubscription(big, "sb").size)
    }

    // 17: SsPlugin obfs-uri, mux=true/1, certRaw pin.
    @Test fun ssPluginRound4() {
        val obfs = SsPlugin.plan(cfg(Protocol.SHADOWSOCKS,
            mapOf("method" to "aes-256-gcm", "password" to "pw",
                "plugin" to "obfs-local;obfs=http;" +
                    "obfs-host=h.example;obfs-uri=/fake")))
        assertTrue(obfs is SsPlugin.Plan.Native)
        assertEquals("/fake",
            (obfs as SsPlugin.Plan.Native).overrides["path"])

        for (muxOpt in listOf("mux=true", "mux=1", "mux=yes")) {
            val plan = SsPlugin.plan(cfg(
                Protocol.SHADOWSOCKS, mapOf(
                    "method" to "aes-256-gcm",
                    "password" to "pw",
                    "plugin" to "v2ray-plugin;" +
                        "mode=websocket;host=h.example;$muxOpt")))
            assertTrue(muxOpt,
                (plan as SsPlugin.Plan.Native).forceMux)
        }

        val der = ByteArray(100) { (it * 7 % 256).toByte() }
        val certRaw = Base64.getEncoder().encodeToString(der)
        val pin = MessageDigest.getInstance("SHA-256")
            .digest(der).joinToString("") { "%02x".format(it) }
        val plan = SsPlugin.plan(cfg(Protocol.SHADOWSOCKS,
            mapOf("method" to "aes-256-gcm", "password" to "pw",
                "plugin" to "v2ray-plugin;mode=websocket;" +
                    "host=h.example;tls;certRaw=$certRaw")))
        assertEquals(pin,
            (plan as SsPlugin.Plan.Native)
                .overrides["pinSHA256"])
        assertTrue(SsPlugin.plan(cfg(Protocol.SHADOWSOCKS,
            mapOf("method" to "aes-256-gcm", "password" to "pw",
                "plugin" to "v2ray-plugin;mode=websocket;" +
                    "host=h.example;tls;certRaw=!!!")))
            is SsPlugin.Plan.Unsupported)
        assertTrue(SsPlugin.plan(cfg(Protocol.SHADOWSOCKS,
            mapOf("method" to "aes-256-gcm", "password" to "pw",
                "plugin" to "v2ray-plugin;mode=websocket;" +
                    "host=h.example;tls;cert=/tmp/cert.pem")))
            is SsPlugin.Plan.Unsupported)
    }

    // 18: relay per-endpoint port registry; pump closes
    // both directions and reports established.
    @Test fun relayRegistryAndPumpClose() {
        SsPlugin.registerRelay("a.example", 8388, "x.example",
            19001)
        SsPlugin.registerRelay("b.example", 8388, "x.example",
            19002)
        try {
            assertEquals(19001, SsPlugin.relayPortFor(
                "a.example", 8388, "x.example"))
            assertEquals(19002, SsPlugin.relayPortFor(
                "b.example", 8388, "x.example"))
        } finally {
            SsPlugin.unregisterRelay("a.example", 8388,
                "x.example", 19001)
            SsPlugin.unregisterRelay("b.example", 8388,
                "x.example", 19002)
        }
        assertNull(SsPlugin.relayPortFor(
            "a.example", 8388, "x.example"))

        class TrackIn(data: ByteArray) :
            ByteArrayInputStream(data) {
                var closed = false
                override fun close() {
                    closed = true; super.close() }
            }
        class TrackOut : ByteArrayOutputStream() {
            var closed = false
            override fun close() {
                closed = true; super.close() }
        }
        val cin = TrackIn("first".toByteArray())
        val cout = TrackOut()
        // 105-byte fake flight + one empty record, then EOF.
        val uin = TrackIn(ByteArray(105) + byteArrayOf(0, 0))
        val uout = TrackOut()
        var established = false
        SsObfsTlsRelay("127.0.0.1", 443, "x.example")
            .pump(cin, cout, uin, uout,
                onEstablished = { established = true })
        assertTrue(established)
        assertTrue(cin.closed && cout.closed &&
            uin.closed && uout.closed)
    }

    // 19: invalid combinations.
    @Test fun invalidCombinations() {
        val flowWs = XrayConfigBuilder.build(cfg(
            Protocol.VLESS, mapOf(
                "userinfo" to "123e4567-e89b-12d3-a456-426614174000", "type" to "ws",
                "security" to "tls",
                "flow" to "xtls-rprx-vision")))
        assertFalse(flowWs.contains("\"flow\""))
        val flowNone = XrayConfigBuilder.build(cfg(
            Protocol.VLESS, mapOf(
                "userinfo" to "123e4567-e89b-12d3-a456-426614174000", "type" to "tcp",
                "security" to "none",
                "flow" to "xtls-rprx-vision")))
        assertFalse(flowNone.contains("\"flow\""))
        assertPersianThrows {
            XrayConfigBuilder.build(cfg(Protocol.VLESS,
                mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000", "type" to "ws",
                    "security" to "reality",
                    "pbk" to "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                    "sid" to "ab"))) }
        assertPersianThrows {
            XrayConfigBuilder.build(cfg(Protocol.VLESS,
                mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000", "type" to "quic",
                    "security" to "none"))) }
        assertPersianThrows {
            XrayConfigBuilder.build(cfg(Protocol.VLESS,
                mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000", "type" to "tcp",
                    "headerType" to "srtp"))) }
    }

    // 20: WG reserved validation/base64; allowedIPs prefix.
    @Test fun wireGuardReservedAndAllowedIps() {
        fun wg(params: Map<String, String>) = cfg(
            Protocol.WIREGUARD, mapOf(
                "privateKey" to "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "publicKey" to "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                "address" to "10.0.0.2/32") + params)
        assertTrue(XrayConfigBuilder.build(
            wg(mapOf("reserved" to "AQID")))
            .contains("\"reserved\": [1,2,3]"))
        for (bad in listOf("1,2", "1,2,300", "1,2,3,4",
                "garbage!!"))
            assertPersianThrows {
                XrayConfigBuilder.build(
                    wg(mapOf("reserved" to bad))) }
        val json = XrayConfigBuilder.build(wg(mapOf(
            "allowedIPs" to "10.0.0.1,fd00::1,192.168.0.0/16")))
        assertTrue(json.contains("\"10.0.0.1/32\""))
        assertTrue(json.contains("\"fd00::1/128\""))
        assertTrue(json.contains("\"192.168.0.0/16\""))
    }

    // 21: sweep probe exceptions become failed results;
    // permit held until the work actually ends.
    @Test fun sweepExceptionsAndPermit() = runBlocking {
        val configs = (1..3).map {
            cfg(Protocol.VLESS, mapOf(
                "userinfo" to "u$it", "type" to "ws"))
                .copy(id = "c$it") }
        val results = mutableMapOf<String, HandshakeResult>()
        RealDelay.runSweep(
            configs = configs,
            filterProbe = {
                if (it.id == "c1") throw RuntimeException("boom")
                else 10L },
            realProbe = {
                if (it.id == "c2") throw RuntimeException("boom")
                else HandshakeResult(true, 50L, "ok") },
            onResult = { c, r -> results[c.id] = r })
        assertEquals(3, results.size)
        assertFalse(results["c1"]!!.ok)
        assertFalse(results["c2"]!!.ok)
        assertTrue(results["c3"]!!.ok)

        // A probe that ignores cancellation: the timeout
        // result must wait for the actual end (permit held),
        // not free the slot at the timeout instant.
        val one = listOf(configs[0])
        var timedOut: HandshakeResult? = null
        val start = System.currentTimeMillis()
        RealDelay.runSweep(
            configs = one,
            filterProbe = { 10L },
            realProbe = {
                withContext(NonCancellable) { delay(1_200) }
                HandshakeResult(true, 1L, "late") },
            userTimeoutMs = 1_000,
            onResult = { _, r -> timedOut = r })
        val elapsed = System.currentTimeMillis() - start
        assertFalse(timedOut!!.ok)
        assertTrue("elapsed=$elapsed", elapsed >= 1_100)
    }

    // 22: DohPin authority + plugin plan original host.
    @Test fun dohPinAuthorityAndPluginHost() {
        val grpc = cfg(Protocol.VLESS, mapOf(
            "userinfo" to "123e4567-e89b-12d3-a456-426614174000", "type" to "grpc",
            "serviceName" to "svc"), host = "grpc.example")
        val pinned = DohPin.pinned(grpc, "203.0.113.9")
        assertEquals("grpc.example", pinned.params["authority"])
        assertTrue(XrayConfigBuilder.build(pinned)
            .contains("\"authority\": \"grpc.example\""))

        val ss = cfg(Protocol.SHADOWSOCKS, mapOf(
            "method" to "aes-256-gcm", "password" to "pw",
            "plugin" to "v2ray-plugin;mode=websocket;tls"),
            host = "srv.example")
        val pinnedSs = DohPin.pinned(ss, "203.0.113.9")
        val plan = SsPlugin.plan(pinnedSs)
        assertEquals("srv.example",
            (plan as SsPlugin.Plan.Native).overrides["host"])
        assertEquals("srv.example", plan.overrides["sni"])
    }

    // 23: XudpKey padding invalid; ensure strips it.
    @Test fun xudpKeyPadding() {
        val key = XudpKey.generate()
        assertEquals(43, key.length)
        assertFalse(key.contains('='))
        assertTrue(XudpKey.isValid(key))
        assertFalse(XudpKey.isValid("$key="))
        assertEquals(key, XudpKey.ensure("$key="))
        assertNotEquals(key, XudpKey.ensure("junk"))
        assertTrue(XudpKey.isValid(XudpKey.ensure(null)))
    }

    // 24: shadowsocks/socks4/wireguard schemes; markdown.
    @Test fun schemesAndMarkdown() {
        val user = Base64.getUrlEncoder().withoutPadding()
            .encodeToString(
                "aes-256-gcm:pw".toByteArray())
        val ss = ConfigParser.parseLink(
            "shadowsocks://$user@h.example:8388#SS")!!
        assertEquals(Protocol.SHADOWSOCKS, ss.protocol)
        assertEquals("h.example", ss.host)

        val s4 = ConfigParser.parseLink(
            "socks4://user@h.example:1080#S4")!!
        assertEquals("4", s4.params["socksVersion"])
        assertPersianThrows { XrayConfigBuilder.build(s4) }

        val wg = ConfigParser.parseLink(
            "wireguard://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=@wg.example:51820" +
                "?publickey=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=#WG")!!
        assertEquals(Protocol.WIREGUARD, wg.protocol)

        val md = ConfigParser.parseMany(
            "[DE](vless://123e4567-e89b-12d3-a456-426614174000@h.example:443" +
                "?type=ws&path=/ws#DE)")
        assertEquals(1, md.size)
        assertEquals("DE", md[0].name)
        assertEquals("/ws", md[0].params["path"])
        val md2 = ConfigParser.parseLink(
            "vless://123e4567-e89b-12d3-a456-426614174000@h.example:443?type=ws&path=/ws)")!!
        assertEquals("/ws", md2.params["path"])
    }

    // 25: host percent-decode/punycode, multi-colon
    // non-IP rejected, VMess add with separate port.
    @Test fun hostNormalization() {
        assertEquals("example.com", ConfigParser.parseLink(
            "vless://123e4567-e89b-12d3-a456-426614174000@%65xample.com:443#x")!!.host)
        assertEquals("xn--mnchen-3ya.example",
            ConfigParser.parseLink(
                "vless://123e4567-e89b-12d3-a456-426614174000@münchen.example:443#x")!!.host)
        assertNull(ConfigParser.parseLink(
            "vless://123e4567-e89b-12d3-a456-426614174000@a:b:c#x"))
        val vmessJson = """{"v":"2","ps":"x",
            "add":"h.example:8443","port":"","id":"123e4567-e89b-12d3-a456-426614174000",
            "aid":"0","net":"tcp","type":"none","tls":""}"""
        val body = Base64.getEncoder().encodeToString(
            vmessJson.toByteArray())
        val vm = ConfigParser.parseLink("vmess://$body")!!
        assertEquals("h.example", vm.host)
        assertEquals(8443, vm.port)
    }

    // 26: SOCKS user/pass split before decode; password
    // without username is explicit.
    @Test fun socksCredentialsSplitBeforeDecode() {
        val c = ConfigParser.parseLink(
            "socks5://user%3Aname:p%40ss@h.example:1080#S")!!
        assertEquals("user:name", c.params["username"])
        assertEquals("p@ss", c.params["password"])
        val json = XrayConfigBuilder.build(c)
        assertTrue(json.contains("\"user\": \"user:name\""))
        assertTrue(json.contains("\"pass\": \"p@ss\""))
        assertNull(ConfigParser.parseLink(
            "socks5://:pass@h.example:1080#S"))
        assertPersianThrows {
            XrayConfigBuilder.build(cfg(Protocol.SOCKS,
                mapOf("password" to "pw"))) }
    }

    // 27: grpc serviceName slash, path slash, authority
    // fallback to host.
    @Test fun grpcAndPathNormalization() {
        val json = XrayConfigBuilder.build(cfg(
            Protocol.VLESS, mapOf(
                "userinfo" to "123e4567-e89b-12d3-a456-426614174000", "type" to "grpc",
                "serviceName" to "/svc",
                "host" to "grpc.example")))
        assertTrue(json.contains("\"serviceName\": \"svc\""))
        assertTrue(json.contains(
            "\"authority\": \"grpc.example\""))
        val ws = XrayConfigBuilder.build(cfg(
            Protocol.VLESS, mapOf(
                "userinfo" to "123e4567-e89b-12d3-a456-426614174000", "type" to "ws",
                "path" to "ws-path")))
        assertTrue(ws.contains("\"path\": \"/ws-path\""))
    }

    // 28: aid/scy/sid/pbk validation.
    @Test fun vmessAndRealityValidation() {
        assertPersianThrows {
            XrayConfigBuilder.build(cfg(Protocol.VMESS,
                mapOf("id" to "123e4567-e89b-12d3-a456-426614174000", "aid" to "-1"))) }
        assertPersianThrows {
            XrayConfigBuilder.build(cfg(Protocol.VMESS,
                mapOf("id" to "123e4567-e89b-12d3-a456-426614174000", "aid" to "99999"))) }
        val auto = XrayConfigBuilder.build(cfg(
            Protocol.VMESS,
            mapOf("id" to "123e4567-e89b-12d3-a456-426614174000", "scy" to "AUTO")))
        assertTrue(auto.contains("\"security\": \"auto\""))
        assertPersianThrows {
            XrayConfigBuilder.build(cfg(Protocol.VMESS,
                mapOf("id" to "123e4567-e89b-12d3-a456-426614174000", "scy" to "banana"))) }
        assertPersianThrows {
            XrayConfigBuilder.build(cfg(Protocol.VLESS,
                mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000",
                    "security" to "reality",
                    "pbk" to "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                    "sid" to "xyz"))) }
        assertPersianThrows {
            XrayConfigBuilder.build(cfg(Protocol.VLESS,
                mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000",
                    "security" to "reality",
                    "pbk" to "bad key!", "sid" to "ab"))) }
    }

    // 29: unknown protocol is a Persian exception, never
    // a freedom (direct) outbound.
    @Test fun unknownProtocolNotFreedom() {
        for (p in listOf(Protocol.UNKNOWN, Protocol.SSTP,
                Protocol.L2TP, Protocol.OPENVPN,
                Protocol.OPENCONNECT))
            assertPersianThrows {
                XrayConfigBuilder.build(cfg(p)) }
    }

    // 30: UpdateCheck picks the maximum version across
    // several releases, skipping drafts.
    @Test fun updateCheckMaxVersion() {
        assertTrue(UpdateCheck.LATEST_URL
            .contains("per_page=30"))
        val json = """[
            {"tag_name":"v0.3","html_url":"https://x/3",
             "draft":false},
            {"tag_name":"v0.10-beta","html_url":"https://x/10",
             "draft":false},
            {"tag_name":"v9.9","html_url":"https://x/9",
             "draft":true},
            {"tag_name":"v0.2","html_url":"https://x/2",
             "draft":false}]"""
        val rel = UpdateCheck.parseLatest(json)!!
        assertEquals("0.10-beta", rel.tag)
        assertEquals("https://x/10", rel.url)
        assertTrue(UpdateCheck.isNewer("0.2", "0.2-beta"))
        assertTrue(UpdateCheck.isNewer(
            "0.2-beta2", "0.2-beta"))
        assertFalse(UpdateCheck.isNewer(
            "0.2-beta", "0.2"))
    }
}
