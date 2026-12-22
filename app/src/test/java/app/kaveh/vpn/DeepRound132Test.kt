package app.kaveh.vpn

import app.kaveh.vpn.core.Amnezia
import app.kaveh.vpn.core.AppLog
import app.kaveh.vpn.core.ConfigMerge
import app.kaveh.vpn.core.ConfigParser
import app.kaveh.vpn.core.Protocol
import app.kaveh.vpn.core.ServerConfig
import app.kaveh.vpn.core.XrayConfigBuilder
import app.kaveh.vpn.core.openvpn.TunnelixOvpnProfile
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/** Deep specialist round, versionCode 132 (2026-12-22). */
class DeepRound132Test {
    private val priv =
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    private val pub =
        "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="

    private fun cfg(
        protocol: Protocol,
        params: Map<String, String> = emptyMap(),
        group: String = "Manual",
        id: String = "x1",
    ) = ServerConfig(id, "t", protocol, "example.com", 443,
        group = group, params = params)

    @Test fun openVpnProfileRoutesAndVerification() {
        val p = TunnelixOvpnProfile.parse("""
            client
            dev tun
            proto udp
            remote vpn.example.com 1194
            data-ciphers AES-256-GCM:AES-128-GCM?
            auth SHA256
            remote-cert-tls server
            verify-x509-name vpn.example.com name
            static-challenge "OTP" 1
            redirect-gateway def1 ipv6
            route 10.0.0.0 255.0.0.0
            route 192.168.1.0 255.255.255.0 net_gateway
            dhcp-option DNS 9.9.9.9
            dhcp-option DOMAIN-SEARCH corp.example
            ping 10
            ping-restart 60
            reneg-sec 3600
            block-ipv6
            <ca>
            -----BEGIN CERTIFICATE-----
            MIIB
            -----END CERTIFICATE-----
            </ca>
        """.trimIndent())
        assertEquals(listOf("AES-256-GCM", "AES-128-GCM"),
            p.dataCiphers)
        assertTrue(p.remoteCertTlsServer)
        assertEquals("vpn.example.com", p.verifyX509Name)
        assertTrue(p.staticChallenge)
        assertTrue(p.redirectGatewayV4)
        assertTrue(p.redirectGatewayV6)
        assertTrue(p.routes.contains("10.0.0.0/8"))
        assertTrue(p.excludedRoutes.contains("192.168.1.0/24"))
        assertEquals(listOf("9.9.9.9"), p.dhcpDns)
        assertEquals(listOf("corp.example"), p.dhcpSearchDomains)
        assertEquals(10, p.pingSec)
        assertEquals(60, p.pingRestartSec)
        assertEquals(3600, p.renegSec)
        assertTrue(p.blockIpv6)
    }

    @Test fun openVpnAuthNoneRejected() {
        try {
            TunnelixOvpnProfile.parse("""
                client
                dev tun
                remote vpn.example.com 1194
                data-ciphers AES-256-GCM
                auth NONE
            """.trimIndent())
            fail("auth NONE must be rejected")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("auth", true))
        }
    }

    @Test fun httpProxyFragmentIsNotSubscription() {
        val list = ConfigParser.parseMany(
            "http://user:pass@proxy.example.com:8080#MyProxy")
        assertEquals(1, list.size)
        assertEquals(Protocol.HTTP, list[0].protocol)
        assertEquals("MyProxy", list[0].name)
    }

    @Test fun muxExcludedForSocksAndHttp() {
        val socks = XrayConfigBuilder.build(
            cfg(Protocol.SOCKS, mapOf(
                "username" to "u", "password" to "p")),
            mux = true)
        assertFalse(socks.contains("\"mux\""))
        val http = XrayConfigBuilder.build(
            cfg(Protocol.HTTP, mapOf(
                "username" to "u", "password" to "p")),
            mux = true)
        assertFalse(http.contains("\"mux\""))
    }

    @Test fun proxyModeHasNoTunInbound() {
        val json = XrayConfigBuilder.build(
            cfg(Protocol.SOCKS), proxyMode = true)
        assertFalse(json.contains("\"tun\""))
        assertTrue(json.contains("\"socks\""))
    }

    @Test fun wireGuardKeyCanonicalisedAndAddressRequired() {
        val unpadded = priv.trimEnd('=')
        val json = XrayConfigBuilder.build(cfg(
            Protocol.WIREGUARD, mapOf(
                "privateKey" to unpadded,
                "publicKey" to pub,
                "address" to "10.0.0.2/32")))
        assertTrue(json.contains(priv))
        try {
            XrayConfigBuilder.build(cfg(
                Protocol.WIREGUARD, mapOf(
                    "privateKey" to priv,
                    "publicKey" to pub)))
            fail("missing WG address must fail loudly")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("Address"))
        }
    }

    @Test fun amneziaCopyKeepsOriginal() {
        val original = cfg(Protocol.WIREGUARD, mapOf(
            "privateKey" to priv, "publicKey" to pub,
            "address" to "10.0.0.2/32", "pingMs" to "50"))
        val copy = Amnezia.copyAsAmnezia(original)
        assertNotEquals(original.id, copy.id)
        assertTrue(copy.name.contains("Amnezia"))
        assertEquals(null, copy.params["pingMs"])
    }

    @Test fun mergeIdentityIncludesGroup() {
        val manual = cfg(Protocol.SOCKS, group = "Manual")
        val sub = cfg(Protocol.SOCKS, group = "Sub")
        val result = ConfigMerge.merge(listOf(manual),
            listOf(sub))
        assertEquals(2, result.configs.size)
    }

    @Test fun appLogMasksSecretsAndUuid() {
        val masked = AppLog.sanitize(
            "privateKey=$priv uuid=" +
                "123e4567-e89b-12d3-a456-426614174000")
        assertFalse(masked.contains(priv))
        assertFalse(masked.contains("123e4567"))
    }

    @Test fun singBoxTlsMissingEnabledMeansOff() {
        val json = """
            {"outbounds":[{"type":"vless","tag":"proxy",
            "server":"example.com","server_port":443,
            "uuid":"123e4567-e89b-12d3-a456-426614174000",
            "tls":{"server_name":"example.com"}}]}
        """.trimIndent()
        val list = ConfigParser.parseMany(json)
        assertEquals(1, list.size)
        assertFalse(list[0].params["security"] == "tls")
    }

    @Test fun clashH2UnsupportedNotPlainTcp() {
        val yaml = """
            proxies:
              - name: test
                type: vmess
                server: example.com
                port: 443
                uuid: 123e4567-e89b-12d3-a456-426614174000
                alterId: 0
                cipher: auto
                network: h2
                tls: true
        """.trimIndent()
        val list = ConfigParser.parseMany(yaml)
        assertEquals(1, list.size)
        assertTrue(list[0].params["unsupportedReasonFa"] != null)
    }
}
