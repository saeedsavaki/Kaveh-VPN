package app.kaveh.vpn

import app.kaveh.vpn.core.Protocol
import app.kaveh.vpn.core.ServerConfig
import app.kaveh.vpn.core.XrayConfigBuilder
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Live-verified 2026-12-21 (Xray 26.11.9, local servers):
 *  WS+TLS died on forced h2 ALPN, plain trojan:// links sent
 *  plaintext, xhttp mode and httpupgrade settings were dropped. */
class XrayBuilderFixTest {
    private fun cfg(p: Protocol, params: Map<String, String>) =
        ServerConfig(id = "t", name = "t", protocol = p,
            host = "example.com", port = 443, params = params)

    @Test fun wsTlsAlpnIsHttp11Only() {
        val json = XrayConfigBuilder.build(cfg(Protocol.VLESS,
            mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000", "type" to "ws",
                "security" to "tls", "path" to "/ws")))
        assertTrue(json.contains("\"alpn\": [\"http/1.1\"]"))
        assertFalse(json.contains("\"h2\""))
    }

    @Test fun linkAlpnRespected() {
        // Respected where the transport can ride it: tcp TLS
        // keeps the link list; ws filters it to http/1.1 (the
        // server picking h2 killed the upgrade, see above).
        val tcp = XrayConfigBuilder.build(cfg(Protocol.VLESS,
            mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000", "type" to "tcp",
                "security" to "tls", "alpn" to "h2,http/1.1")))
        assertTrue(tcp.contains("\"alpn\": [\"h2\",\"http/1.1\"]"))
        val ws = XrayConfigBuilder.build(cfg(Protocol.VLESS,
            mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000", "type" to "ws",
                "security" to "tls", "alpn" to "h2,http/1.1")))
        assertTrue(ws.contains("\"alpn\": [\"http/1.1\"]"))
    }

    @Test fun trojanDefaultsToTls() {
        val json = XrayConfigBuilder.build(cfg(Protocol.TROJAN,
            mapOf("userinfo" to "pw", "sni" to "example.com")))
        assertTrue(json.contains("\"security\": \"tls\""))
    }

    @Test fun trojanExplicitNoneKept() {
        val json = XrayConfigBuilder.build(cfg(Protocol.TROJAN,
            mapOf("userinfo" to "pw", "security" to "none")))
        assertFalse(json.contains("\"security\": \"tls\""))
    }

    @Test fun xhttpModeAndHttpupgrade() {
        val x = XrayConfigBuilder.build(cfg(Protocol.VLESS,
            mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000", "type" to "xhttp",
                "mode" to "stream-up", "path" to "/x")))
        assertTrue(x.contains("\"mode\": \"stream-up\""))
        val h = XrayConfigBuilder.build(cfg(Protocol.VLESS,
            mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000", "type" to "httpupgrade",
                "security" to "tls", "path" to "/hu")))
        assertTrue(h.contains("httpupgradeSettings"))
        assertTrue(h.contains("\"alpn\": [\"http/1.1\"]"))
    }
}
