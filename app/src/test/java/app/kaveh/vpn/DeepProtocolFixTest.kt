package app.kaveh.vpn

import app.kaveh.vpn.core.ConfigParser
import app.kaveh.vpn.core.HandshakeTester
import app.kaveh.vpn.core.OpenVpnProfile
import app.kaveh.vpn.core.Protocol
import app.kaveh.vpn.core.RealDelay
import app.kaveh.vpn.core.ServerConfig
import app.kaveh.vpn.core.SsCheck
import app.kaveh.vpn.core.XrayConfigBuilder
import app.kaveh.vpn.core.ppp.PppSession
import app.kaveh.vpn.core.ppp.PppTransport
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.util.Base64

/** Deep protocol pass 2026-12-22 (Saeid: «تست عمیق کن ببین
 *  کجاش باگ داره»): failure modes — bad config, wrong
 *  credentials shape, dead server, lost packets, second
 *  connect — across every protocol's parser/builder/test. */
class DeepProtocolFixTest {

    private fun cfg(p: Protocol, params: Map<String, String>,
                    raw: String = "") =
        ServerConfig(id = "t", name = "t", protocol = p,
            host = "example.com", port = 443, params = params,
            raw = raw)

    // ---- parser ----
    @Test fun socks5hSchemeParses() {
        val c = ConfigParser.parseLink(
            "socks5h://user:pass@proxy.example:1080#s")
        assertNotNull(c)
        assertEquals(Protocol.SOCKS, c!!.protocol)
        assertEquals("proxy.example", c.host)
    }

    @Test fun urlPathBecomesWsPath() {
        val c = ConfigParser.parseLink(
            "vless://11111111-2222-3333-4444-555555555555" +
                "@example.com:443/my-ws-path?type=ws" +
                "&security=tls#v")!!
        assertEquals("/my-ws-path", c.params["path"])
        val json = XrayConfigBuilder.build(c)
        assertTrue(json.contains("\"path\": \"/my-ws-path\""))
    }

    @Test fun vmessJsonEscapesUnescaped() {
        val body = """{"v":"2","ps":"srv","add":"example.com",""" +
            """"port":"443","id":"11111111-2222-3333-4444-""" +
            """555555555555","aid":"0","net":"ws","type":"none",""" +
            """"host":"","path":"\/ws-path","tls":"tls"}"""
        val link = "vmess://" + Base64.getEncoder()
            .encodeToString(body.toByteArray())
        val c = ConfigParser.parseLink(link)!!
        assertEquals("/ws-path", c.params["path"])
    }

    @Test fun subscriptionBase64WithWhitespace() {
        val links = "trojan://pw@example.com:443#t"
        val b64 = Base64.getEncoder()
            .encodeToString(links.toByteArray())
        val spaced = b64.chunked(8).joinToString(" \n")
        val out = ConfigParser.parseSubscription(spaced, "sub")
        assertEquals(1, out.size)
        assertEquals(Protocol.TROJAN, out[0].protocol)
    }

    // ---- Xray builder failure modes ----
    @Test fun rawTransportMapsToTcp() {
        val json = XrayConfigBuilder.build(cfg(Protocol.VLESS,
            mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000", "type" to "raw",
                "security" to "tls")))
        assertTrue(json.contains("\"network\": \"tcp\""))
    }

    @Test fun unknownTransportThrowsPersian() {
        try {
            XrayConfigBuilder.build(cfg(Protocol.VLESS,
                mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000", "type" to "banana")))
            fail("unknown transport must throw")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("banana"))
        }
    }

    @Test fun realityWithoutPbkThrows() {
        try {
            XrayConfigBuilder.build(cfg(Protocol.VLESS,
                mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000",
                    "security" to "reality")))
            fail("reality without pbk must throw")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("REALITY"))
        }
    }

    @Test fun emptyCredentialThrows() {
        try {
            XrayConfigBuilder.build(cfg(Protocol.TROJAN,
                emptyMap()))
            fail("empty trojan password must throw")
        } catch (e: IllegalArgumentException) { }
        try {
            XrayConfigBuilder.build(cfg(Protocol.VMESS,
                emptyMap()))
            fail("empty vmess id must throw")
        } catch (e: IllegalArgumentException) { }
    }

    @Test fun hy2UnknownObfsThrows() {
        try {
            XrayConfigBuilder.build(cfg(Protocol.HYSTERIA2,
                mapOf("userinfo" to "pw", "obfs" to "gecko",
                    "obfs-password" to "x")))
            fail("unknown hy2 obfs must throw")
        } catch (e: IllegalArgumentException) { }
        try {
            XrayConfigBuilder.build(cfg(Protocol.HYSTERIA2,
                mapOf("userinfo" to "pw",
                    "obfs" to "salamander")))
            fail("salamander without password must throw")
        } catch (e: IllegalArgumentException) { }
    }

    @Test fun wireGuardChainDialerThrows() {
        val wg = cfg(Protocol.WIREGUARD, mapOf(
            "privateKey" to "PRIV", "publicKey" to "PUB"))
        val chain = cfg(Protocol.TROJAN,
            mapOf("userinfo" to "pw"))
        try {
            XrayConfigBuilder.build(wg, chain = chain)
            fail("WG through chain must throw, not dial direct")
        } catch (e: IllegalArgumentException) { }
    }

    @Test fun ss2022UnpaddedKeyAccepted() {
        val key = Base64.getEncoder()
            .encodeToString(ByteArray(16) { it.toByte() })
            .trimEnd('=')
        val c = cfg(Protocol.SHADOWSOCKS, mapOf(
            "method" to "2022-blake3-aes-128-gcm",
            "password" to key))
        assertNull(SsCheck.reasonFa(c))
    }

    // ---- real-delay filter vs chain ----
    @Test fun chainSkipsTcpFilter() {
        val c = cfg(Protocol.VLESS, mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000"))
        assertTrue(RealDelay.needsTcpFilter(c))
        RealDelay.chainInUse = true
        try {
            assertFalse(RealDelay.needsTcpFilter(c))
        } finally {
            RealDelay.chainInUse = false
        }
    }

    // ---- OpenVPN ----
    @Test fun openVpnAllRemotesProbed() {
        val raw = """
            client
            dev tun
            proto udp
            remote dead.example 1194 udp
            remote alive.example 443 tcp
            <ca>
            -----BEGIN CERTIFICATE-----
            AAAA
            -----END CERTIFICATE-----
            </ca>
        """.trimIndent()
        val c = cfg(Protocol.OPENVPN,
            mapOf("transport" to "udp"), raw = raw)
        val remotes = HandshakeTester.openVpnRemotes(c)
        assertEquals(2, remotes.size)
        assertEquals(Triple("dead.example", 1194, "udp"),
            remotes[0])
        assertEquals(Triple("alive.example", 443, "tcp"),
            remotes[1])
    }

    @Test fun openVpnFileDirectivesStripped() {
        val raw = """
            client
            dev tun
            remote example.com 1194
            ca /etc/passwd
            key /data/secret.key
            tls-auth /tmp/ta.key 1
            <ca>
            -----BEGIN CERTIFICATE-----
            AAAA
            -----END CERTIFICATE-----
            </ca>
        """.trimIndent()
        // External key/tls-auth without inline material
        // abort the build (fail closed, no silent downgrade).
        var threw = false
        try {
            OpenVpnProfile.build(
                cfg(Protocol.OPENVPN, emptyMap(), raw = raw))
        } catch (e: Exception) { threw = true }
        assertTrue(threw)
        // ca file directive with inline <ca> is stripped.
        val raw2 = raw.replace("key /data/secret.key\n", "")
            .replace("tls-auth /tmp/ta.key 1\n", "")
        val profile = OpenVpnProfile.build(
            cfg(Protocol.OPENVPN, emptyMap(), raw = raw2))
        assertFalse(profile.contains("/etc/passwd"))
        assertTrue(profile.contains("BEGIN CERTIFICATE"))
    }

    // ---- PPP retransmit + unsolicited auth ----
    @Test fun pppRetransmitsLostLcpRequest() {
        val sent = mutableListOf<ByteArray>()
        val ppp = PppSession(
            transport = object : PppTransport {
                override fun sendPppFrame(frame: ByteArray) {
                    sent += frame.copyOf()
                }
            },
            username = "u", password = "p")
        ppp.start()
        assertEquals(1, sent.size)
        // No ack arrives (lost packet): tick after 2s resends
        // the identical frame.
        ppp.tick(System.currentTimeMillis() + 3_000)
        assertEquals(2, sent.size)
        assertTrue(sent[0].contentEquals(sent[1]))
    }

    @Test fun pppUnsolicitedChapChallengeIgnored() {
        val sent = mutableListOf<ByteArray>()
        val ppp = PppSession(
            transport = object : PppTransport {
                override fun sendPppFrame(frame: ByteArray) {
                    sent += frame.copyOf()
                }
            },
            username = "u", password = "p")
        ppp.start()
        val before = sent.size
        // CHAP Challenge (proto c223, code 1) with no LCP auth
        // negotiation: must not harvest a response.
        val challenge = byteArrayOf(
            0xc2.toByte(), 0x23, 1, 7, 0, 25, 16) +
            ByteArray(16) { it.toByte() } +
            "srv".toByteArray()
        ppp.onFrame(challenge)
        assertEquals(before, sent.size)
    }
}
