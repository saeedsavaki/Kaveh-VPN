package app.kaveh.vpn

import app.kaveh.vpn.core.*
import org.junit.Assert.*
import org.junit.Test
import java.util.Base64
import kotlin.random.Random

class AnalyzerTest {
    @Test fun privateVpnTwelveCases() {
        val cases = listOf(
            Triple("fr-par.pvdata.host", 1194, "udp") to "OpenVPN",
            Triple("fr-par.pvdata.host", 443, "tcp") to "OpenVPN",
            Triple("fr-par.ipdatafone.net", null, "") to "OpenConnect",
            Triple("fr-par.pvdata.host", 1080, "") to "SOCKS5",
            Triple("fr-par.pvdata.host", 8080, "") to "HTTP proxy",
            Triple("fr-par.pvdata.host", 21000, "udp") to "OpenVPN",
            Triple("fr-par.example.com", 443, "tcp") to "unknown",
            Triple("fr-par.pvdata.host", 9999, "udp") to "unknown",
        )
        for ((input, expected) in cases) {
            val r = Analyzer.classifyPrivateVpn(input.first, input.second, input.third)
            assertEquals("$input", expected, r.protocol)
        }
        assertEquals("OpenVPN", Analyzer.classifyConfigText(
            "client\ndev tun\nproto udp\nremote x 1194").protocol)
        assertEquals("WireGuard", Analyzer.classifyConfigText(
            "[Interface]\nPrivateKey=x\n[Peer]\nPublicKey=y").protocol)
        assertEquals("VLESS", Analyzer.classifyConfigText(
            "vless://123e4567-e89b-12d3-a456-426614174000@host:443#x").protocol)
        assertEquals("unknown", Analyzer.classifyConfigText("just some text").protocol)
    }
}

class ParserTest {
    @Test fun vlessReality() {
        val c = ConfigParser.parseLink(
            "vless://11111111-2222-3333-4444-555555555555@de.example.com:443" +
            "?security=reality&pbk=KEY&sid=ab&type=tcp&flow=xtls-rprx-vision#Frankfurt")!!
        assertEquals(Protocol.VLESS, c.protocol)
        assertEquals("de.example.com", c.host); assertEquals(443, c.port)
        assertEquals("Frankfurt", c.name)
        assertEquals("reality", c.params["security"])
    }
    @Test fun trojanAndHysteria2() {
        assertEquals(Protocol.TROJAN,
            ConfigParser.parseLink("trojan://pass@h.example.com:443#T")!!.protocol)
        assertEquals(Protocol.HYSTERIA2,
            ConfigParser.parseLink("hysteria2://pass@h.example.com:8443#H")!!.protocol)
        assertEquals(Protocol.HYSTERIA2,
            ConfigParser.parseLink("hy2://pass@h.example.com:8443#H")!!.protocol)
    }
    @Test fun vmess() {
        val json = """{"v":"2","ps":"Tokyo","add":"jp.example.com","port":"443",
            "id":"123e4567-e89b-12d3-a456-426614174000","aid":"0","net":"ws","tls":"tls","sni":"jp.example.com"}"""
        val link = "vmess://" + Base64.getEncoder()
            .encodeToString(json.toByteArray())
        val c = ConfigParser.parseLink(link)!!
        assertEquals(Protocol.VMESS, c.protocol)
        assertEquals("jp.example.com", c.host); assertEquals("Tokyo", c.name)
    }
    @Test fun shadowsocksBothForms() {
        val user = Base64.getEncoder()
            .encodeToString("aes-256-gcm:secret".toByteArray())
        val c1 = ConfigParser.parseLink("ss://$user@ss.example.com:8388#SS1")!!
        assertEquals("aes-256-gcm", c1.params["method"])
        assertEquals(8388, c1.port)
        val all = Base64.getEncoder()
            .encodeToString("chacha20-ietf-poly1305:pw@ss2.example.com:443".toByteArray())
        val c2 = ConfigParser.parseLink("ss://$all#SS2")!!
        assertEquals("ss2.example.com", c2.host)
    }
    @Test fun socksHttpWireguardLinks() {
        assertEquals(Protocol.SOCKS,
            ConfigParser.parseLink("socks5://u:p@1.2.3.4:1080#S")!!.protocol)
        assertEquals(Protocol.HTTP,
            ConfigParser.parseLink("http://u:p@1.2.3.4:8080#H")!!.protocol)
    }
    @Test fun subscriptionBase64() {
        val body = Base64.getEncoder().encodeToString(
            ("vless://123e4567-e89b-12d3-a456-426614174000@a.example.com:443#A\n" +
             "trojan://p@b.example.com:443#B\n").toByteArray())
        val list = ConfigParser.parseSubscription(body, "My Subscription")
        assertEquals(2, list.size)
        assertEquals("My Subscription", list[0].group)
    }
    @Test fun wireGuardConf() {
        val conf = """
            [Interface]
            PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
            Address = 10.0.0.2/32
            [Peer]
            PublicKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
            Endpoint = wg.example.com:51820
            AllowedIPs = 0.0.0.0/0
        """.trimIndent()
        val c = ConfigParser.parseWireGuardConf(conf)!!
        assertEquals(Protocol.WIREGUARD, c.protocol)
        assertEquals("wg.example.com", c.host)
    }
    @Test fun ovpnConf() {
        val ovpn = "client\ndev tun\nproto udp\nremote vpn.example.com 1194\n"
        val c = ConfigParser.parseOvpn(ovpn)!!
        assertEquals(Protocol.OPENVPN, c.protocol)
        assertEquals("udp", c.params["transport"])
    }
}

class AmneziaTest {
    private val conf = "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.0.0.2/32\n" +
        "[Peer]\nPublicKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nEndpoint = h:51820\n"
    @Test fun applyToConf() {
        val out = Amnezia.applyToWireGuardConf(conf,
            AmneziaParams(jc = 4, jmin = 40, jmax = 70, s1 = 0,
                s2 = 0, h1 = 1, h2 = 2, h3 = 3, h4 = 4))
        assertTrue(out.contains("Jc = 4"))
        assertTrue(out.indexOf("Jc") < out.indexOf("[Peer]"))
        // Re-applying replaces, not duplicates
        val out2 = Amnezia.applyToWireGuardConf(out, Amnezia.generate(Random(1)))
        assertEquals(1, Regex("(?m)^Jc =").findAll(out2).count())
    }
    @Test fun wireGuardConfigGetsAmnezia() {
        val wg = ServerConfig("1", "WG", Protocol.WIREGUARD,
            "162.159.192.1", 2408, raw = conf)
        val updated = Amnezia.applyToConfig(wg)
        assertEquals(Protocol.AMNEZIAWG, updated.protocol)
        assertTrue(updated.raw.contains("Jc ="))
    }
    @Test fun generatedMagicsDistinct() {
        val p = Amnezia.generate(Random(42))
        assertEquals(4, setOf(p.h1, p.h2, p.h3, p.h4).size)
    }
}

class FeaturesTest {
    private fun cfg(id: String, ping: Long?, speed: Double?,
                    level: TestLevel,
                    proto: Protocol = Protocol.VLESS) = ServerConfig(
        id, id, proto, "h", 443,
        pingMs = ping, speedMbps = speed, testLevel = level)

    @Test fun bestPickerPrefersFullConnection() {
        // A bare handshake estimate (L2TP IKE gate, no login)
        // ranks below a proven full connection even at lower ms.
        val list = listOf(
            cfg("a", 20, null, TestLevel.HANDSHAKE, Protocol.L2TP),
            cfg("b", 80, 50.0, TestLevel.FULL_CONNECTION,
                Protocol.SSTP),
            cfg("c", null, null, TestLevel.NONE))
        assertEquals("b", BestPicker.pickBest(list)!!.id)
        // But a real-delay HTTPS result (VLESS HANDSHAKE) and
        // an SSTP FULL result compare by ms directly.
        val direct = listOf(
            cfg("a", 120, null, TestLevel.HANDSHAKE),
            cfg("b", 4000, null, TestLevel.FULL_CONNECTION,
                Protocol.SSTP))
        assertEquals("a", BestPicker.pickBest(direct)!!.id)
    }
    @Test fun operatorDetect() {
        assertEquals(Operator.IRANCELL, OperatorProfiles.detect("MTN Irancell", false))
        assertEquals(Operator.MCI, OperatorProfiles.detect("MCI", false))
        assertEquals(Operator.HOME_WIFI, OperatorProfiles.detect("MCI", true))
        assertEquals(Operator.UNKNOWN, OperatorProfiles.detect(null, false))
    }
    @Test fun subscriptionInfo() {
        val info = SubscriptionInfoParser.parse(
            "upload=100; download=900; total=10000; expire=2000000000")!!
        assertEquals(9000, info.remainingBytes)
        assertEquals(90.0, info.remainingPercent(), 0.01)
        assertFalse(info.needsWarning(1900000000))
        val low = SubscriptionInfoParser.parse(
            "upload=0; download=9500; total=10000; expire=0")!!
        assertTrue(low.needsWarning(1900000000))
        assertNull(SubscriptionInfoParser.parse(null))
    }
    @Test fun diagnostics() {
        assertEquals(FailureKind.UDP_BLOCKED,
            Diagnostics.classifyError("UDP timeout"))
        assertEquals(FailureKind.AUTH_FAILED,
            Diagnostics.classifyError("auth failed 401"))
        assertEquals(FailureKind.UNKNOWN,
            Diagnostics.classifyError("something weird"))
        assertTrue(Diagnostics.diagnose(FailureKind.UDP_BLOCKED)
            .messageFa.contains("UDP"))
    }
    @Test fun providerCredentialLabels() {
        val nord = Providers.all.first { it.id == "nordvpn" }
        assertEquals(CredentialKind.SERVICE, nord.credentialKind)
        assertTrue(nord.credentialKind.labelFa.contains("نه ایمیل"))
        assertEquals(listOf("privatevpn", "pia", "ipvanish"),
            Providers.enabled().map { it.id })
        val tg = Providers.all.first { it.id == "torguard" }
        assertEquals(CredentialKind.SERVICE, tg.credentialKind)
    }
    @Test fun engineRoutingHonest() {
        assertTrue(EngineRouter.isImplemented(EngineKind.XRAY))
        // Phase 3 engines (real code, not live-tested yet).
        assertTrue(EngineRouter.isImplemented(EngineKind.SSTP))
        assertTrue(EngineRouter.isImplemented(EngineKind.OPENCONNECT))
        assertFalse(EngineRouter.isImplemented(EngineKind.NONE))
        assertEquals(EngineKind.OPENVPN,
            EngineRouter.engineFor(Protocol.OPENVPN))
    }
    @Test fun xrayJsonStandard() {
        val c = ConfigParser.parseLink(
            "vless://123e4567-e89b-12d3-a456-426614174000@de.example.com:443?security=reality&pbk=K&sid=ab#F")!!
        val json = XrayConfigBuilder.build(c)
        assertTrue(json.contains("\"protocol\": \"vless\""))
        assertTrue(json.contains("realitySettings"))
        assertTrue(json.contains("geosite:category-ir"))
    }
}

class UsageAndDeadTest {
    @org.junit.Test fun usageRecording() {
        val c = ServerConfig("1", "x", Protocol.VLESS, "h", 443)
        val c1 = UsageStats.recordSession(c, 1_000_000, 50.0)
        val c2 = UsageStats.recordSession(c1, 2_000_000, 70.0)
        org.junit.Assert.assertEquals(3_000_000, c2.usedBytes)
        org.junit.Assert.assertEquals(60.0, c2.avgSpeedMbps!!, 0.01)
        org.junit.Assert.assertEquals("3.0 MB", UsageStats.formatBytes(3_000_000))
    }
    @org.junit.Test fun deadCleanup() {
        val alive = ServerConfig("a", "a", Protocol.VLESS, "h", 443,
            pingMs = 50, testLevel = TestLevel.HANDSHAKE)
        val dead = ServerConfig("d", "d", Protocol.VLESS, "h", 443)
        org.junit.Assert.assertEquals(listOf("d"),
            DeadCleanup.deadConfigs(listOf(alive, dead)).map { it.id })
    }
}

class GameSharingRankingTest {
    @org.junit.Test fun gameModeLocksLowestStable() {
        val a = ServerConfig("a", "a", Protocol.L2TP, "h", 443,
            pingMs = 30, testLevel = TestLevel.HANDSHAKE)
        val b = ServerConfig("b", "b", Protocol.SSTP, "h", 443,
            pingMs = 60, testLevel = TestLevel.FULL_CONNECTION)
        org.junit.Assert.assertEquals("b", GameMode.pickStable(listOf(a, b))!!.id)
    }
    @org.junit.Test fun sharingNoteHonest() {
        val info = ConnectionSharing.info("192.168.1.5")
        org.junit.Assert.assertTrue(info.noteFa.contains("بدون روت"))
        org.junit.Assert.assertEquals(10808, info.socksPort)
    }
    @org.junit.Test fun autoRankingInterval() {
        org.junit.Assert.assertTrue(AutoRanking.shouldRun(0, 6 * 3600))
        org.junit.Assert.assertFalse(AutoRanking.shouldRun(0, 3600))
    }
}

class PowerEfficiencyTest {
    @org.junit.Test fun backoffExponentialCapped() {
        org.junit.Assert.assertEquals(1000L, PowerEfficiency.reconnectDelayMs(0))
        org.junit.Assert.assertEquals(4000L, PowerEfficiency.reconnectDelayMs(2))
        org.junit.Assert.assertEquals(60000L, PowerEfficiency.reconnectDelayMs(20))
    }
    @org.junit.Test fun autoRankingWifiOnly() {
        org.junit.Assert.assertFalse(
            PowerEfficiency.autoRankingAllowed(false, 0, 100 * 3600))
        org.junit.Assert.assertTrue(
            PowerEfficiency.autoRankingAllowed(true, 0, 100 * 3600))
    }
}

class ShakeSwitchTest {
    @org.junit.Test fun twoStrongShakesTrigger() {
        val d = ShakeSwitch.Detector()
        org.junit.Assert.assertFalse(d.onSample(0, 3.0f, true))
        org.junit.Assert.assertFalse(d.onSample(300, 1.0f, true))
        org.junit.Assert.assertTrue(d.onSample(600, 3.2f, true))
    }
    @org.junit.Test fun safeguards() {
        val d = ShakeSwitch.Detector()
        org.junit.Assert.assertFalse(d.onSample(0, 3.0f, false)) // screen off
        org.junit.Assert.assertFalse(d.onSample(100, 1.5f, true)) // weak
        org.junit.Assert.assertFalse(ShakeSwitch.DEFAULT_ENABLED)
        org.junit.Assert.assertFalse(
            ShakeSwitch.listenerShouldRun(true, false, true))
        org.junit.Assert.assertTrue(
            ShakeSwitch.listenerShouldRun(true, true, true))
    }
}
