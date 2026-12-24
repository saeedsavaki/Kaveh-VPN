package app.kaveh.vpn

import app.kaveh.vpn.core.*
import app.kaveh.vpn.core.masque.MasqueConfig
import app.kaveh.vpn.core.openconnect.F5Engine
import app.kaveh.vpn.core.openconnect.GpProto
import app.kaveh.vpn.core.openconnect.NcEngine
import app.kaveh.vpn.core.openvpn.TunnelixOvpnProfile
import app.kaveh.vpn.core.ppp.SstpClient
import app.kaveh.vpn.service.ConfigRecoveryPolicy
import app.kaveh.vpn.service.HealthVerdictPolicy
import app.kaveh.vpn.service.PrivateDnsPolicy
import app.kaveh.vpn.service.VpnState
import app.kaveh.vpn.update.DeltaAndroid
import org.junit.Assert.*
import org.junit.Test

/** vc362 fix round: pure policies/parsers for the 46 bugs. */
class Vc362FixTest {

    private fun cfg(proto: Protocol = Protocol.VLESS,
                    params: Map<String, String> = emptyMap(),
                    host: String = "example.com") =
        ServerConfig("1", "x", proto, host, 443,
            params = mapOf("uuid" to
                "11111111-1111-1111-1111-111111111111",
                "id" to
                "11111111-1111-1111-1111-111111111111") +
                params)

    @Test fun privateDnsStrict() {
        assertTrue(PrivateDnsPolicy.isStrict(
            "hostname", "dns.google"))
        assertFalse(PrivateDnsPolicy.isStrict(
            "opportunistic", "dns.google"))
        assertFalse(PrivateDnsPolicy.isStrict(
            "hostname", ""))
        assertFalse(PrivateDnsPolicy.isStrict(null, null))
    }

    @Test fun healthVerdictNeedsHostname() {
        assertTrue(HealthVerdictPolicy.isIpLiteralHost("1.1.1.1"))
        assertFalse(HealthVerdictPolicy.isIpLiteralHost(
            "www.gstatic.com"))
        assertTrue(HealthVerdictPolicy.verdictOk(
            listOf("1.1.1.1" to true,
                "www.gstatic.com" to true)))
        assertFalse(HealthVerdictPolicy.verdictOk(
            listOf("1.1.1.1" to true)))
        assertFalse(HealthVerdictPolicy.verdictOk(emptyList()))
    }

    @Test fun killSwitchReleaseOnlyIdle() {
        assertTrue(killSwitchReleaseShouldStop(
            "IDLE", held = true, connected = false))
        assertFalse(killSwitchReleaseShouldStop(
            "CONNECTING", held = true, connected = false))
        assertFalse(killSwitchReleaseShouldStop(
            "CONNECTED", held = true, connected = true))
        assertFalse(killSwitchReleaseShouldStop(
            "IDLE", held = false, connected = false))
    }

    @Test fun shakeLongShakeNotDouble() {
        val d = ShakeSwitch.Detector(2.0f)
        // One long oscillating shake: brief dips <150ms.
        assertFalse(d.onSample(0, 3f, true))
        assertFalse(d.onSample(50, 1f, true))
        assertFalse(d.onSample(100, 3f, true))
        assertFalse(d.onSample(150, 1f, true))
        assertFalse(d.onSample(200, 3f, true))
        // Sustained quiet then second shake fires.
        val d2 = ShakeSwitch.Detector(2.0f)
        assertFalse(d2.onSample(0, 3f, true))
        assertFalse(d2.onSample(100, 0.5f, true))
        assertFalse(d2.onSample(300, 0.5f, true))
        assertTrue(d2.onSample(400, 3f, true))
        // Refractory swallows the tail.
        assertFalse(d2.onSample(500, 0.5f, true))
        assertFalse(d2.onSample(700, 0.5f, true))
        assertFalse(d2.onSample(800, 3f, true))
    }

    @Test fun gpEspDpdNeedsPing() {
        assertFalse(GpProto.espDpdDead(
            100_000, 0, 0, pingPossible = false))
        assertFalse(GpProto.espDpdDead(
            100_000, 1_000, 0, pingPossible = true))
        assertTrue(GpProto.espDpdDead(
            100_000, 1_000, 50_000, pingPossible = true))
        assertFalse(GpProto.espDpdDead(
            30_000, 1_000, 20_000, pingPossible = true))
    }

    @Test fun ovpnDoubleDashDirectives() {
        val p = TunnelixOvpnProfile.parse(
            "client\n--remote vpn.example.com 1194\n" +
                "--route-nopull\n")
        assertEquals("vpn.example.com", p.remotes[0].host)
        assertTrue(p.routeNopull)
    }

    @Test fun pullFiltersOfAndDecision() {
        val text = "client\n" +
            "pull-filter ignore redirect\n" +
            "pull-filter accept \"redirect-gateway\"\n" +
            "<ca>\npull-filter reject dhcp-option\n</ca>\n"
        val f = TunnelixOvpnProfile.pullFiltersOf(text)
        assertEquals(2, f.size)
        assertEquals("ignore",
            TunnelixOvpnProfile.pullFilterDecision(
                f, "redirect-gateway def1 ipv6"))
        assertEquals("accept",
            TunnelixOvpnProfile.pullFilterDecision(
                f, "dhcp-option DNS 1.1.1.1"))
    }

    @Test fun routeNopullIgnoresDhcp() {
        assertTrue(TunnelixOvpnProfile
            .routeNopullIgnores("dhcp-option DNS 8.8.8.8"))
        assertTrue(TunnelixOvpnProfile
            .routeNopullIgnores("redirect-gateway def1"))
        assertFalse(TunnelixOvpnProfile
            .routeNopullIgnores("tun-mtu 1400"))
    }

    @Test fun sstpGateCreds() {
        assertTrue(SstpClient.gateCredsAllowed(
            "vpn123.opengw.net", "vpn", "vpn"))
        assertFalse(SstpClient.gateCredsAllowed(
            "vpn123.opengw.net", "me", "secret"))
        assertTrue(SstpClient.gateCredsAllowed(
            "vpn.example.com", "me", "secret"))
    }

    @Test fun anyConnectTimeoutPolicy() {
        assertNull(NcEngine.timeoutDelayMs(0, 1000, 1000))
        // 3600s, margin 60s.
        assertEquals((3600L - 60) * 1000,
            NcEngine.timeoutDelayMs(3600, 0 + 1, 1))
        // Tiny timeout floored to 60s, margin 6s.
        assertEquals(54_000L,
            NcEngine.timeoutDelayMs(10, 1, 1))
        val h = NcEngine.parseConnectHeaders(mapOf(
            "x-cstp-session-timeout" to listOf("7200"),
            "x-cstp-idle-timeout" to listOf("600")))
        assertEquals(7200, h.sessionTimeoutSec)
        assertEquals(600, h.idleTimeoutSec)
    }

    @Test fun f5EchoInterval() {
        assertEquals(20_000L, F5Engine.echoIntervalMs(null))
        assertEquals(10_000L, F5Engine.echoIntervalMs(30))
        assertEquals(1_000L, F5Engine.echoIntervalMs(2))
        assertEquals(20_000L, F5Engine.echoIntervalMs(3600))
    }

    @Test fun detourLinkNotDropped() {
        val parsed = ConfigParser.parseMany(
            "vless://11111111-1111-1111-1111-" +
                "111111111111@example.com:443" +
                "?security=tls&detour=hop1#x", "Manual")
        assertEquals(1, parsed.size)
        assertEquals("hop1", parsed[0].params["detour"])
        try {
            XrayConfigBuilder.build(parsed[0])
            fail("detour must reject")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("detour"))
        }
    }

    @Test fun healthPassMintDoesNotRotate() {
        VpnState.activateHealthPass("livepass123456")
        val minted = VpnState.mintHealthPass()
        assertTrue(minted.isNotBlank())
        assertEquals("livepass123456",
            VpnState.healthPassForTest())
        VpnState.activateHealthPass(minted)
        assertEquals(minted, VpnState.healthPassForTest())
    }

    @Test fun privateDirectAndSocksBlockRules() {
        val json = XrayConfigBuilder.build(cfg(),
            iranDirect = false, sharing = true,
            sharingUser = "kaveh", sharingPass = "pw123456")
        // Unconditional tun private-direct (explicit CIDR).
        assertTrue(json.contains("192.168.0.0/16"))
        assertTrue(json.contains("\"inboundTag\": [\"tun\"]"))
        // Sharing socks private block.
        assertTrue(json.contains("\"outboundTag\": \"block\""))
        // 853 tun->proxy before private-direct.
        val i853 = json.indexOf("\"port\": \"853\"")
        val iPriv = json.indexOf("192.168.0.0/16")
        assertTrue(i853 in 0 until iPriv)
    }

    @Test fun proxyModeUsableCreds() {
        val json = XrayConfigBuilder.build(cfg(),
            proxyMode = true, sharingUser = "kaveh",
            sharingPass = "pw123456")
        assertTrue(json.contains("\"user\": \"kaveh\""))
        assertTrue(json.contains("pw123456"))
    }

    @Test fun wgFamilyMismatch() {
        val wg = cfg(Protocol.WIREGUARD, mapOf(
            "privateKey" to "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "publicKey" to "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "address" to "10.0.0.2/32",
            "allowedIPs" to "0.0.0.0/0, ::/0"))
        assertEquals("::/0",
            XrayConfigBuilder.wgAbsentFamilyBlock(wg))
        val mq = cfg(Protocol.MASQUE, mapOf(
            "address" to "172.16.0.2/32"))
        assertEquals("::/0",
            XrayConfigBuilder.wgAbsentFamilyBlock(mq))
    }

    @Test fun wgSplitDnsValidateAll() {
        val wg = cfg(Protocol.WIREGUARD, mapOf(
            "address" to "10.0.0.2/32",
            "allowedIPs" to "10.0.0.0/8",
            "dns" to "10.0.0.1, 8.8.8.8"))
        assertEquals("direct",
            XrayConfigBuilder.dnsModuleTag(wg, "1.1.1.1"))
        val ok = cfg(Protocol.WIREGUARD, mapOf(
            "address" to "10.0.0.2/32",
            "allowedIPs" to "10.0.0.0/8",
            "dns" to "10.0.0.1, 10.0.0.2"))
        assertEquals("proxy",
            XrayConfigBuilder.dnsModuleTag(ok, "1.1.1.1"))
    }

    @Test fun parserWarningsAndUnsupported() {
        // WG conf multi-peer warning.
        val conf = "[Interface]\n" +
            "PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n" +
            "Address = 10.0.0.2/32\n" +
            "[Peer]\nPublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n" +
            "Endpoint = example.com:51820\n" +
            "AllowedIPs = 0.0.0.0/0\n" +
            "[Peer]\nPublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n" +
            "Endpoint = example.org:51820\n" +
            "AllowedIPs = 10.0.0.0/8\n"
        val parsed = ConfigParser.parseMany(conf, "Manual")
        assertEquals(1, parsed.size)
        assertNotNull(parsed[0].params["parseWarningFa"])
        // masque dns=
        val priv = "MHcCAQEEIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8goAoGCCqGSM49AwEHoUQDQgAEAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4_QA"
        val mq = MasqueConfig.parseUri(
            "masque://$priv@162.159.198.2:443" +
                "?publickey=MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4/QA==" +
                "&address=172.16.0.2/32&dns=9.9.9.9,8.8.8.8")
        assertEquals(listOf("9.9.9.9", "8.8.8.8"), mq.dns)
    }

    @Test fun socksUserNoPassThrows() {
        val socks = cfg(Protocol.SOCKS, mapOf(
            "username" to "u1"))
        try {
            XrayConfigBuilder.build(socks)
            fail("user-no-pass must throw")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("بدون پسورد"))
        }
    }

    @Test fun rankingDialIdentity() {
        val a = cfg(params = mapOf("password" to "old",
            "test_error" to "x"))
        val b = cfg(params = mapOf("password" to "new"))
        assertFalse(RankingMerge.dialIdentitySame(a, b))
        val c = cfg(params = mapOf("password" to "old",
            "last_tested_ms" to "5"))
        assertTrue(RankingMerge.dialIdentitySame(a, c))
    }

    @Test fun storeCorruptPlainAndPicker() {
        val parse: (String) -> Pair<Int, Int> = { t ->
            val r = ConfigStore.deserializeAllWithReport(t)
            r.configs.size to r.badLines }
        assertTrue(ConfigRecoveryPolicy.isCorruptPlain(
            "", parse))
        assertTrue(ConfigRecoveryPolicy.isCorruptPlain(
            "garbage line\nmore garbage", parse))
        assertFalse(ConfigRecoveryPolicy.isCorruptPlain(
            "KAVEHGZ1:xyz", parse))
        // Picker skips garbage, picks parseable.
        val good = ConfigStore.packForStorage(
            listOf(cfg()))
        val picked = ConfigRecoveryPolicy
            .firstRecoverable(
                listOf("garbage", good),
                { it }) { p ->
                if (ConfigRecoveryPolicy
                        .isCorruptPlain(p, parse)) -1
                else ConfigStore.unpackFromStorage(p).size }
        assertEquals(good, picked)
    }

    @Test fun deltaHighestSeenClamp() {
        assertEquals(362L,
            DeltaAndroid.clampHighestSeen(999_999_999, 362))
        assertEquals(362L,
            DeltaAndroid.clampHighestSeen(0, 362))
        assertEquals(500L,
            DeltaAndroid.clampHighestSeen(500, 362))
    }

    @Test fun dohCache() {
        DohPin.store("Example.COM", listOf("1.2.3.4"), 1000)
        assertEquals(listOf("1.2.3.4"),
            DohPin.cached("example.com", 2000))
        assertNull(DohPin.cached("example.com",
            1000 + 300_001))
    }
}
