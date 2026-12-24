package app.kaveh.vpn

import app.kaveh.vpn.core.ConfigParser
import app.kaveh.vpn.core.Protocol
import app.kaveh.vpn.core.ServerConfig
import app.kaveh.vpn.core.XrayConfigBuilder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.util.Base64

/** Audit fixes 2026-12-21 (round 2): sharing auth, https proxy
 *  TLS, query key case, JSON control-char escaping, DNS leak,
 *  sniffing, transports, Hy2 obfs/mport, WG allowedIPs, stable
 *  ids, credential validation, VMess AEAD/fragment. */
class AuditFix2Test {

    private fun cfg(p: Protocol, params: Map<String, String>) =
        ServerConfig(id = "t", name = "t", protocol = p,
            host = "example.com", port = 443, params = params)

    @Test fun escControlChars() {
        val json = XrayConfigBuilder.build(cfg(Protocol.TROJAN,
            mapOf("userinfo" to
                "p\nw\r\t\u0001x\"y\\z")))
        assertTrue(json.contains("p\\nw\\r\\t\\u0001x\\\"y\\\\z"))
        assertFalse(json.contains("p\nw"))
        assertFalse(json.any { it < ' ' && it != '\n' })
    }

    @Test fun httpsProxyIsTls() {
        val c = ConfigParser.parseLink(
            "https://user:pw@proxy.example:8443#s")!!
        assertEquals("tls", c.params["security"])
        val json = XrayConfigBuilder.build(c)
        assertTrue(json.contains("\"protocol\": \"http\""))
        assertTrue(json.contains("\"security\": \"tls\""))
        assertTrue(json.contains("tlsSettings"))
        val plain = ConfigParser.parseLink(
            "http://user:pw@proxy.example:8080#s")!!
        assertFalse(XrayConfigBuilder.build(plain)
            .contains("tlsSettings"))
        assertEquals(443, ConfigParser.parseLink(
            "https://user:pw@proxy.example#s")!!.port)
    }

    @Test fun queryKeysCaseInsensitive() {
        val c = ConfigParser.parseLink(
            "vless://123e4567-e89b-12d3-a456-426614174000@h.example:443?SECURITY=reality&Type=tcp" +
                "&PBK=KEYVALUE&SID=ab&SNI=S.Example&FP=firefox" +
                "&SPX=%2Fspider&Flow=xtls-rprx-vision#x")!!
        assertEquals("reality", c.params["security"])
        assertEquals("tcp", c.params["type"])
        // Values are never case-folded.
        assertEquals("KEYVALUE", c.params["pbk"])
        assertEquals("S.Example", c.params["sni"])
        assertEquals("firefox", c.params["fp"])
        assertEquals("/spider", c.params["spx"])
        val json = XrayConfigBuilder.build(c)
        assertTrue(json.contains("\"publicKey\": \"KEYVALUE\""))
        assertTrue(json.contains("\"spiderX\": \"/spider\""))
        assertTrue(json.contains("\"fingerprint\": \"firefox\""))
    }

    @Test fun realityLongKeyAliases() {
        val json = XrayConfigBuilder.build(cfg(Protocol.VLESS,
            mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000", "security" to "reality",
                "publicKey" to "PK", "shortId" to "01")))
        assertTrue(json.contains("\"publicKey\": \"PK\""))
        assertTrue(json.contains("\"shortId\": \"01\""))
    }

    @Test fun stableIds() {
        val a1 = ConfigParser.parseLink(
            "trojan://pw@h.example:443#A")!!
        val a2 = ConfigParser.parseLink(
            "trojan://pw@h.example:443#A")!!
        val b = ConfigParser.parseLink(
            "trojan://pw@h.example:443#B")!!
        assertEquals(a1.id, a2.id)
        assertNotEquals(a1.id, b.id)
        assertEquals(16, a1.id.length)
        assertTrue(a1.id.all { it in "0123456789abcdef" })
    }

    @Test fun wgAllowedIpsAndAddressPrefix() {
        val json = XrayConfigBuilder.build(cfg(Protocol.WIREGUARD,
            mapOf("privateKey" to "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "publicKey" to "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                "address" to "10.0.0.2, fd00::2",
                "allowedIPs" to "10.0.0.0/8,192.168.0.0/16")))
        assertTrue(json.contains(
            "\"allowedIPs\": [\"10.0.0.0/8\",\"192.168.0.0/16\"]"))
        assertTrue(json.contains("\"10.0.0.2/32\""))
        assertTrue(json.contains("\"fd00::2/128\""))
        val conf = XrayConfigBuilder.build(cfg(Protocol.WIREGUARD,
            mapOf("privateKey" to "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "publicKey" to "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                "address" to "10.0.0.2/32",
                "allowedIps" to "0.0.0.0/0")))
        assertTrue(conf.contains("\"allowedIPs\": [\"0.0.0.0/0\"]"))
        val fallback = XrayConfigBuilder.build(
            cfg(Protocol.WIREGUARD,
                mapOf("privateKey" to "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "publicKey" to "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                    "address" to "10.0.0.2/32")))
        assertTrue(fallback.contains(
            "\"allowedIPs\": [\"0.0.0.0/0\",\"::/0\"]"))
        // AmneziaWG must never silently become plain WG in
        // the Xray builder; it has its own engine.
        try {
            XrayConfigBuilder.build(cfg(Protocol.AMNEZIAWG,
                mapOf("privateKey" to "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "publicKey" to "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=")))
            fail("AmneziaWG in Xray builder must throw")
        } catch (expected: IllegalArgumentException) { }
        val awg = json
        assertFalse(awg.contains("\"jc\""))
    }

    @Test fun dnsNoLocalhostAndSniffing() {
        val json = XrayConfigBuilder.build(cfg(Protocol.VLESS,
            mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000")))
        assertFalse(json.contains("localhost"))
        // DNS architecture 2026-12-22: core answers DNS
        // (dns-out), upstream DoH through the proxy with
        // plain-IP fallback. No raw UDP relay.
        assertTrue(json.contains("geosite:category-ir"))
        assertTrue(json.contains("\"tag\": \"dns-ir\""))
        assertTrue(json.contains("\"https://1.1.1.1/dns-query\""))
        assertTrue(json.contains("\"protocol\": \"dns\""))
        assertEquals(2, json.split("\"sniffing\"").size - 1)
        assertTrue(json.contains(
            "\"destOverride\": [\"http\", \"tls\", \"quic\"]"))
    }

    @Test fun sharingRequiresAuth() {
        val c = cfg(Protocol.VLESS, mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000"))
        // Sharing without creds: loopback only, and still
        // authenticated (random per-connect pass) — the
        // loopback SOCKS is never open to other apps.
        val noCreds = XrayConfigBuilder.build(c, sharing = true)
        assertTrue(noCreds.contains("\"listen\": \"127.0.0.1\""))
        assertTrue(noCreds.contains("\"auth\": \"password\""))
        assertTrue(noCreds.contains("\"accounts\""))
        val shared = XrayConfigBuilder.build(c, sharing = true,
            sharingUser = "u1", sharingPass = "p1")
        assertTrue(shared.contains("\"listen\": \"0.0.0.0\""))
        assertTrue(shared.contains("\"auth\": \"password\""))
        assertTrue(shared.contains(
            "\"accounts\": [{\"user\": \"u1\", \"pass\": \"p1\"}]"))
        // Sharing off: loopback + random auth; the sharing
        // credentials are NOT the loopback credentials.
        val local = XrayConfigBuilder.build(c,
            sharingUser = "u1", sharingPass = "p1")
        assertTrue(local.contains("\"listen\": \"127.0.0.1\""))
        assertTrue(local.contains("\"auth\": \"password\""))
        assertFalse(local.contains("\"pass\": \"p1\""))
    }

    @Test fun transports() {
        val ws = XrayConfigBuilder.build(cfg(Protocol.VLESS,
            mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000", "type" to "websocket",
                "security" to "tls", "fp" to "safari",
                "alpn" to "h2,http/1.1", "path" to "/ws")))
        assertTrue(ws.contains("\"network\": \"ws\""))
        assertTrue(ws.contains("wsSettings"))
        assertTrue(ws.contains("\"fingerprint\": \"safari\""))
        // ws ALPN filtered per transport: h2 would kill the upgrade.
        assertTrue(ws.contains("\"alpn\": [\"http/1.1\"]"))

        val tcpHttp = XrayConfigBuilder.build(cfg(Protocol.VLESS,
            mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000", "type" to "tcp",
                "headerType" to "http", "host" to "cdn.example",
                "path" to "/cam")))
        assertTrue(tcpHttp.contains("tcpSettings"))
        assertTrue(tcpHttp.contains("\"type\": \"http\""))
        assertTrue(tcpHttp.contains("cdn.example"))

        val grpc = XrayConfigBuilder.build(cfg(Protocol.VLESS,
            mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000", "type" to "grpc",
                "security" to "tls", "serviceName" to "svc",
                "authority" to "auth.example", "mode" to "multi")))
        assertTrue(grpc.contains("\"serviceName\": \"svc\""))
        assertTrue(grpc.contains("\"authority\": \"auth.example\""))
        assertTrue(grpc.contains("\"multiMode\": true"))

        val xhttp = XrayConfigBuilder.build(cfg(Protocol.VLESS,
            mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000", "type" to "xhttp",
                "extra" to "{\"xPaddingBytes\":\"100-1000\"}")))
        assertTrue(xhttp.contains("xPaddingBytes"))
        // Invalid extra now fails loudly (Persian) instead
        // of silently dropping obfuscation settings.
        try {
            XrayConfigBuilder.build(cfg(Protocol.VLESS,
                mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000", "type" to "xhttp",
                    "extra" to "not-json{{{")))
            fail("invalid xhttp extra must throw")
        } catch (expected: IllegalArgumentException) { }
    }

    @Test fun vmessFieldsAndGrpcServiceName() {
        val body = Base64.getEncoder().encodeToString(
            ("{\"v\":\"2\",\"ps\":\"vm\",\"add\":\"h.example\"," +
                "\"port\":\"443\",\"id\":\"123e4567-e89b-12d3-a456-426614174000\",\"aid\":\"0\"," +
                "\"net\":\"grpc\",\"type\":\"none\",\"host\":\"\"," +
                "\"path\":\"svcname\",\"tls\":\"tls\"," +
                "\"sni\":\"s.example\",\"alpn\":\"h2\"," +
                "\"fp\":\"chrome\",\"scy\":\"auto\"}")
                .toByteArray())
        // #name suffix after base64 must not break decoding.
        val c = ConfigParser.parseLink("vmess://$body#fragname")!!
        assertEquals("grpc", c.params["net"])
        assertEquals("h2", c.params["alpn"])
        assertEquals("chrome", c.params["fp"])
        assertEquals("svcname", c.params["serviceName"])
        val json = XrayConfigBuilder.build(c)
        assertTrue(json.contains("\"network\": \"grpc\""))
        assertTrue(json.contains("\"serviceName\": \"svcname\""))
        assertTrue(json.contains("\"fingerprint\": \"chrome\""))
    }

    @Test fun vmessAeadLink() {
        val c = ConfigParser.parseLink(
            "vmess://123e4567-e89b-12d3-a456-426614174000@h.example:443?security=tls&type=ws" +
                "&path=%2Fws#ae")!!
        assertEquals(Protocol.VMESS, c.protocol)
        assertEquals("123e4567-e89b-12d3-a456-426614174000", c.params["id"])
        val json = XrayConfigBuilder.build(c)
        assertTrue(json.contains("\"id\": \"123e4567-e89b-12d3-a456-426614174000\""))
        assertTrue(json.contains("wsSettings"))
    }

    @Test fun hysteria2ObfsAndPortHopping() {
        val c = ConfigParser.parseLink(
            "hysteria2://pw@h.example:443,8443-8500" +
                "?obfs=salamander&obfs-password=obfspw" +
                "&insecure=1&sni=s.example#hy")!!
        assertEquals(443, c.port)
        assertEquals("443,8443-8500", c.params["mport"])
        assertEquals("salamander", c.params["obfs"])
        assertEquals("obfspw", c.params["obfs-password"])
        assertEquals("1", c.params["insecure"])
        val json = XrayConfigBuilder.build(c)
        assertTrue(json.contains("\"finalmask\""))
        assertTrue(json.contains("\"type\": \"salamander\""))
        assertTrue(json.contains("\"password\": \"obfspw\""))
        // allowInsecure is never emitted (core removed it).
        assertFalse(json.contains("allowInsecure"))
        val range = ConfigParser.parseLink(
            "hy2://pw@h.example:20000-30000#hy")!!
        assertEquals(20000, range.port)
        assertEquals("20000-30000", range.params["mport"])
    }

    @Test fun shadowsocksPluginPreserved() {
        val user = Base64.getEncoder().encodeToString(
            "aes-256-gcm:pw".toByteArray())
        val c = ConfigParser.parseLink(
            "ss://$user@h.example:8388" +
                "?plugin=v2ray-plugin%3Bmode%3Dwebsocket#ss")!!
        assertEquals("v2ray-plugin;mode=websocket",
            c.params["plugin"])
    }

    @Test fun emptyCredentialRejected() {
        assertNull(ConfigParser.parseLink(
            "vless://@h.example:443?security=tls#x"))
        assertNull(ConfigParser.parseLink(
            "vless://h.example:443?security=tls#x"))
        assertNull(ConfigParser.parseLink(
            "trojan://h.example:443#x"))
        assertNull(ConfigParser.parseLink(
            "hysteria2://h.example:443#x"))
        val t = ConfigParser.parseLink(
            "trojan://h.example:443?password=qp#x")!!
        assertTrue(XrayConfigBuilder.build(t)
            .contains("\"password\": \"qp\""))
        val v = ConfigParser.parseLink(
            "vless://h.example:443?id=123e4567-e89b-12d3-a456-426614174000#x")!!
        assertTrue(XrayConfigBuilder.build(v)
            .contains("\"id\": \"123e4567-e89b-12d3-a456-426614174000\""))
    }
}
