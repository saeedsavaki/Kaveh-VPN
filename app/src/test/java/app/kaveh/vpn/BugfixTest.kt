package app.kaveh.vpn

import app.kaveh.vpn.core.*
import org.junit.Assert.*
import org.junit.BeforeClass
import org.junit.Test
import java.util.Base64

/** Regression tests for Saeid's 2026-12-20 live-test bugs + audit. */
class BugfixTest {
    companion object {
        @BeforeClass @JvmStatic fun loadAssets() =
            OfflineImportTest.loadAssets()
    }

    // Bug 5: xudp basekey must be 32 bytes RawURL base64.
    @Test fun xudpKeyGeneratedValid() {
        val key = XudpKey.generate()
        assertTrue(XudpKey.isValid(key))
        assertEquals(32, Base64.getUrlDecoder().decode(key).size)
        assertEquals(43, key.length)
        assertFalse(key.contains('='))
    }

    @Test fun xudpKeyRejectsPathAndGarbage() {
        // The exact bug: filesDir path was passed as the key.
        assertFalse(XudpKey.isValid("/data/user/0/app.kaveh.vpn/files"))
        assertFalse(XudpKey.isValid(""))
        assertFalse(XudpKey.isValid(null))
        assertFalse(XudpKey.isValid("aGVsbG8")) // "hello", 5 bytes
        val ensured = XudpKey.ensure("/data/user/0/app.kaveh.vpn/files")
        assertTrue(XudpKey.isValid(ensured))
        val good = XudpKey.generate()
        assertEquals(good, XudpKey.ensure(good))
    }

    // Bug 6: multi-link paste splits into separate profiles.
    @Test fun multiLinkPasteSplits() {
        val text = """
            vless://fad6c240-14d0-47ce-9264-21c5f18689c1@54.170.137.127:443?encryption=none&flow=xtls-rprx-vision&security=none&type=tcp#🇩🇪 Germany · Frankfurt @configwireguard (1)
            hysteria2://7259cc2ebd655fcbe31fad663c4837359d509c6c21c5b58f37a7738239e3bae3@104.105.78.199:31443/#🇮🇹 Italy · Milan @configwireguard
            ss://2022-blake3-chacha20-poly1305:Cg2Dw4OhdBZhqbeO9ZTA3g/Gk/AvsrYZGhAJ eGnQIx4=@13.40.69.237:443#🇩🇪 Germany
        """.trimIndent().replace("AJ eGn", "AJ" + "eGn")
        val list = ConfigParser.parseMany(text)
        assertEquals(3, list.size)
        assertEquals(Protocol.VLESS, list[0].protocol)
        assertEquals(Protocol.HYSTERIA2, list[1].protocol)
        assertEquals(Protocol.SHADOWSOCKS, list[2].protocol)
        // No card title contains another raw link.
        for (cfg in list) {
            assertFalse(cfg.name.contains("://"))
            assertFalse(cfg.raw.contains("\n"))
        }
        assertTrue(list[0].name.contains("Frankfurt"))
        assertTrue(list[1].name.contains("Milan"))
    }

    @Test fun concatenatedLinksWithoutNewlineSplit() {
        val text = "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=tls#A" +
            "trojan://pass@5.6.7.8:443#B"
        val list = ConfigParser.parseMany(text)
        assertEquals(2, list.size)
        assertEquals("A", list[0].name)
        assertEquals("B", list[1].name)
    }

    @Test fun duplicateLinksDeduped() {
        val link = "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443#A"
        assertEquals(1, ConfigParser.parseMany("$link\n$link").size)
    }

    @Test fun parseManyEmptyAndGarbage() {
        assertTrue(ConfigParser.parseMany("").isEmpty())
        assertTrue(ConfigParser.parseMany("hello world").isEmpty())
        assertTrue(ConfigParser.parseMany("vless://").isEmpty())
    }

    @Test fun invalidPortRejected() {
        assertNull(ConfigParser.parseLink(
            "vless://id@1.2.3.4:99999#A"))
        assertNull(ConfigParser.parseLink(
            "vless://id@1.2.3.4:0#A"))
    }

    // Audit: Hysteria2 must build TLS streamSettings.
    @Test fun hysteria2GetsTls() {
        val cfg = ConfigParser.parseLink(
            "hysteria2://pass@1.2.3.4:443?sni=example.com&insecure=1#H")!!
        val json = XrayConfigBuilder.build(cfg)
        assertTrue(json.contains("\"security\": \"tls\""))
        // Core 26.x removed allowInsecure (true = config refused);
        // insecure=1 must NOT be emitted anymore.
        assertFalse(json.contains("allowInsecure"))
        assertTrue(json.contains("\"protocol\": \"hysteria\""))
        assertTrue(json.contains("\"hysteriaSettings\""))
        assertTrue(json.contains("\"h3\""))
    }

    // Audit: fragment outbound must be dialed through.
    @Test fun fragmentWiredViaDialerProxy() {
        val cfg = ConfigParser.parseLink(
            "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=tls#A")!!
        val json = XrayConfigBuilder.build(cfg, fragment = true,
            noise = true)
        assertTrue(json.contains("\"dialerProxy\": \"fragment\""))
        assertTrue(json.contains("\"noises\""))
        assertFalse(json.contains("\"noise\":"))
    }

    // Audit: SOCKS/HTTP credentials reach the outbound.
    @Test fun socksAuthInBuilder() {
        val cfg = ConfigParser.parseLink(
            "socks://user1:pass1@1.2.3.4:1080#S")!!
        val json = XrayConfigBuilder.build(cfg)
        assertTrue(json.contains("\"user\": \"user1\""))
        assertTrue(json.contains("\"pass\": \"pass1\""))
    }

    // Audit: sharing binds socks on 0.0.0.0 ONLY with required
    // credentials; without them it fails closed to localhost
    // (unauthenticated LAN SOCKS + geoip:private direct exposed
    // the local network).
    @Test fun sharingBindAddress() {
        val cfg = ConfigParser.parseLink(
            "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443#A")!!
        assertTrue(XrayConfigBuilder.build(cfg)
            .contains("\"listen\": \"127.0.0.1\""))
        assertTrue(XrayConfigBuilder.build(cfg, sharing = true)
            .contains("\"listen\": \"127.0.0.1\""))
        val shared = XrayConfigBuilder.build(cfg, sharing = true,
            sharingUser = "kaveh", sharingPass = "s3cret")
        assertTrue(shared.contains("\"listen\": \"0.0.0.0\""))
        assertTrue(shared.contains("\"auth\": \"password\""))
        assertTrue(shared.contains("\"user\": \"kaveh\""))
        assertTrue(shared.contains("\"pass\": \"s3cret\""))
    }

    // Audit: blank flow omitted, real flow kept.
    @Test fun flowHandling() {
        val noFlow = ConfigParser.parseLink(
            "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=tls#A")!!
        assertFalse(XrayConfigBuilder.build(noFlow)
            .contains("\"flow\""))
        val flow = ConfigParser.parseLink(
            "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?flow=xtls-rprx-vision#A")!!
        assertTrue(XrayConfigBuilder.build(flow)
            .contains("xtls-rprx-vision"))
    }

    // History city with tab cannot corrupt the file format.
    @Test fun historyCitySanitized() {
        val pts = listOf(HistoryPoint(1000, 10, 5.0, "A\tB\nC"))
        val back = History.deserialize(History.serialize(pts))
        assertEquals(1, back.size)
        assertEquals("A B C", back[0].city)
    }

    // Resilient fetch parsers (DoH + chunked HTTP).
    @Test fun dohParse() {
        val json = """{"Answer":[{"name":"x.com","type":1,"data":"1.2.3.4"},
            {"name":"x.com","type":1,"data":"5.6.7.8"},
            {"name":"x.com","type":5,"data":"alias.example"}]}"""
        assertEquals(listOf("1.2.3.4", "5.6.7.8"),
            ResilientFetch.parseDohAnswers(json))
    }

    @Test fun chunkedHttpParse() {
        val body = "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
        val resp = ("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n" +
            "\r\n" + body).toByteArray()
        val r = ResilientFetch.parseHttpResponse(resp)
        assertTrue(r.ok)
        assertEquals("hello world", r.text())
    }

    @Test fun httpRedirectAndErrorParse() {
        val redir = ("HTTP/1.1 302 Found\r\nLocation: /new\r\n\r\n")
            .toByteArray()
        val r = ResilientFetch.parseHttpResponse(redir)
        assertEquals(302, r.httpCode)
        assertEquals("/new", r.detail)
        val err = ResilientFetch.parseHttpResponse(
            "HTTP/1.1 403 Forbidden\r\n\r\nno".toByteArray())
        assertFalse(err.ok)
        assertTrue(err.messageFa().contains("403"))
    }

    @Test fun perProtocolTestLabelsDiffer() {
        val labels = Protocol.values()
            .filter { it != Protocol.UNKNOWN }
            .map { HandshakeTester.testLabelFa(it) }
        // Xray family shares one label; others must be distinct.
        assertTrue(labels.contains("پینگ WireGuard"))
        assertTrue(labels.contains("پینگ L2TP"))
        assertTrue(labels.contains("پینگ OpenVPN"))
        assertTrue(labels.contains("پینگ SSTP"))
        assertTrue(labels.contains("اتصال کامل OpenConnect"))
        assertTrue(labels.contains("پینگ SOCKS5"))
    }

    @Test fun ikePacketStructure() {
        val pkt = HandshakeTester.ikeSaInitPacket()
        // ISAKMP header 28 bytes, next payload SA(1), version 1.0,
        // exchange main mode(2), length field matches packet size.
        assertEquals(1, pkt[16].toInt())
        assertEquals(0x10, pkt[17].toInt())
        assertEquals(2, pkt[18].toInt())
        val len = ((pkt[24].toInt() and 0xff) shl 24) or
            ((pkt[25].toInt() and 0xff) shl 16) or
            ((pkt[26].toInt() and 0xff) shl 8) or
            (pkt[27].toInt() and 0xff)
        assertEquals(pkt.size, len)
        assertTrue(pkt.size > 100)
    }

    @Test fun providerExtraProtocols() {
        val tgBase = listOf(ServerConfig(
            id = "x", name = "TG", protocol = Protocol.OPENVPN,
            host = "us-ny.torguard.org", port = 1194,
            group = "TorGuard"))
        val tg = ProviderCatalog.extraConfigs(
            "torguard", tgBase, "u", "p")
        assertEquals(3, tg.size)
        assertTrue(tg.any { it.protocol == Protocol.OPENCONNECT })
        assertTrue(tg.any {
            it.protocol == Protocol.L2TP &&
                it.params["psk"] == "torguard" })
        assertTrue(tg.any { it.protocol == Protocol.SSTP })
        val nord = ProviderCatalog.extraConfigs(
            "nordvpn", emptyList(), "u", "p")
        assertTrue(nord.isNotEmpty())
        assertTrue(nord.all { it.protocol == Protocol.SOCKS &&
            it.port == 1080 })
        // Surfshark has no extra importable protocols.
        assertTrue(ProviderCatalog.extraConfigs(
            "surfshark", emptyList(), "u", "p").isEmpty())
    }

    @Test fun infraErrorFlagDefaultsFalse() {
        assertFalse(HandshakeResult(false, null, "x").infraError)
        assertTrue(HandshakeResult(false, null, "x",
            infraError = true).infraError)
    }

    @Test fun privateVpnAndPiaExtras() {
        val base = listOf(ServerConfig(
            id = "x", name = "PV", protocol = Protocol.OPENVPN,
            host = "se-sto.pvdata.host", port = 1194,
            group = "PrivateVPN"))
        val extra = ProviderCatalog.extraConfigs(
            "privatevpn", base, "u", "p")
        assertEquals(37, extra.size)
        assertTrue(extra.any {
            it.protocol == Protocol.L2TP &&
                it.params["psk"] == "privatvpn" })
        assertTrue(extra.any { it.protocol == Protocol.SOCKS &&
            it.port == 1080 })
        assertTrue(extra.any { it.protocol == Protocol.HTTP &&
            it.port == 8080 })
        assertEquals(34, extra.count {
            it.protocol == Protocol.OPENCONNECT })
        // PIA SOCKS needs separate generated proxy credentials;
        // account creds must not fabricate a broken config.
        val pia = ProviderCatalog.extraConfigs("pia", emptyList(),
            "u", "p")
        assertTrue(pia.isEmpty())
        // IPVanish retired protocols must not be generated.
        assertTrue(ProviderCatalog.extraConfigs(
            "ipvanish", base, "u", "p").isEmpty())
    }
}

/** Saeid: provider import must allow picking ONE protocol. */
class ProviderProtocolSelectionTest {
    companion object {
        @BeforeClass @JvmStatic fun loadAssets() =
            OfflineImportTest.loadAssets()
    }

    private fun cfg(proto: Protocol, host: String, port: Int,
                    transport: String? = null) = ServerConfig(
        id = "$proto-$host-$port-$transport", name = host,
        protocol = proto, host = host, port = port, group = "P",
        params = if (transport == null) emptyMap()
            else mapOf("transport" to transport))

    private val mixed = listOf(
        cfg(Protocol.OPENVPN, "a.example", 1194, "udp"),
        cfg(Protocol.OPENVPN, "a.example", 443, "tcp"),
        cfg(Protocol.OPENCONNECT, "b.example", 443),
        cfg(Protocol.L2TP, "a.example", 1701),
        cfg(Protocol.SSTP, "c.example", 443),
        cfg(Protocol.SOCKS, "a.example", 1080),
        cfg(Protocol.HTTP, "a.example", 8080))

    @Test fun onlyOneProtocolImported() {
        val only = ProviderProtocolSelection.filter(
            mixed, setOf(ProviderProtocolChoice.OPENCONNECT))
        assertEquals(1, only.size)
        assertEquals(Protocol.OPENCONNECT, only[0].protocol)
    }

    @Test fun openVpnUdpAndTcpAreSeparate() {
        val udp = ProviderProtocolSelection.filter(
            mixed, setOf(ProviderProtocolChoice.OPENVPN_UDP))
        assertEquals(listOf(1194), udp.map { it.port })
        val tcp = ProviderProtocolSelection.filter(
            mixed, setOf(ProviderProtocolChoice.OPENVPN_TCP))
        assertEquals(listOf(443), tcp.map { it.port })
    }

    @Test fun emptySelectionImportsNothing() {
        assertTrue(ProviderProtocolSelection
            .filter(mixed, emptySet()).isEmpty())
    }

    @Test fun allSelectedKeepsAllAndDedupes() {
        val dup = mixed + cfg(Protocol.SOCKS, "a.example", 1080)
        val all = ProviderProtocolSelection.filter(dup,
            ProviderProtocolChoice.entries.toSet())
        assertEquals(mixed.size, all.size)
    }

    @Test fun choicesMatchProviderCatalog() {
        // OpenConnect choice shown for PrivateVPN (Saeid);
        // count may be 0 until hosts are published again.
        assertTrue(ProviderProtocolChoice.OPENCONNECT in
            ProviderProtocolSelection.choicesFor("privatevpn"))
        // IPVanish TCP completed 2026-12-23 (official
        // TCP/UDP 443+1194 on the same hosts).
        assertTrue(ProviderProtocolChoice.OPENVPN_TCP in
            ProviderProtocolSelection.choicesFor("ipvanish"))
        assertTrue(ProviderProtocolChoice.L2TP in
            ProviderProtocolSelection.choicesFor("torguard"))
        assertFalse(ProviderProtocolChoice.L2TP in
            ProviderProtocolSelection.choicesFor("nordvpn"))
        assertEquals(listOf(ProviderProtocolChoice.OPENVPN_UDP,
                ProviderProtocolChoice.OPENVPN_TCP),
            ProviderProtocolSelection.choicesFor("surfshark"))
    }

    @Test fun persistenceRoundTripAndFallback() {
        val sel = setOf(ProviderProtocolChoice.L2TP)
        val decoded = ProviderProtocolSelection.decode(
            ProviderProtocolSelection.encode(sel), "privatevpn")
        assertEquals(sel, decoded)
        // Nothing saved -> all on.
        assertEquals(
            ProviderProtocolSelection.choicesFor("pia").toSet(),
            ProviderProtocolSelection.decode(null, "pia"))
        // Stale/foreign names -> fall back to all, never empty.
        assertEquals(
            ProviderProtocolSelection.choicesFor("pia").toSet(),
            ProviderProtocolSelection.decode("SSTP,GARBAGE", "pia"))
    }

    @Test fun privateVpnHtmlFilteredToL2tpOnly() {
        val html = "de-ber.pvdata.host uk-lon.pvdata.host " +
            "de-fra.ipdatafone.net"
        val base = ProviderImport.privateVpnFromHtml(html, "u", "p")
        val all = base + ProviderImport.extraProtocolConfigs(
            "privatevpn", base, "u", "p")
        val l2tp = ProviderProtocolSelection.filter(
            all, setOf(ProviderProtocolChoice.L2TP))
        assertEquals(2, l2tp.size)
        assertTrue(l2tp.all { it.protocol == Protocol.L2TP })
    }
}

/** Saeid: OpenVPN UDP/TCP separate in Servers (ping differs). */
class ServerFilterTest {
    private fun ovpn(transport: String, port: Int) = ServerConfig(
        id = "ovpn-$transport-$port", name = "X",
        protocol = Protocol.OPENVPN, host = "h.example",
        port = port, params = mapOf("transport" to transport))

    @Test fun openVpnChipsSplitUdpTcp() {
        val configs = listOf(ovpn("udp", 1194), ovpn("tcp", 443),
            ServerConfig(id = "1", name = "V",
                protocol = Protocol.VLESS, host = "v.example",
                port = 443))
        val opts = ServerFilters.options(configs)
        assertTrue(ServerFilter.OpenVpnUdp in opts)
        assertTrue(ServerFilter.OpenVpnTcp in opts)
        assertFalse(opts.any {
            it is ServerFilter.ByProtocol &&
                it.protocol == Protocol.OPENVPN })
        assertEquals(1, ServerFilters.count(
            configs, ServerFilter.OpenVpnUdp))
        assertEquals(1, ServerFilters.count(
            configs, ServerFilter.OpenVpnTcp))
        assertEquals(listOf(1194), ServerFilters.apply(
            configs, ServerFilter.OpenVpnUdp).map { it.port })
        assertEquals("OpenVPN UDP", ovpn("udp", 1194)
            .displayProtocolLabel)
        assertEquals("OpenVPN TCP", ovpn("tcp", 443)
            .displayProtocolLabel)
        assertEquals("پینگ OpenVPN UDP",
            HandshakeTester.testLabelFa(ovpn("udp", 1194)))
        assertEquals("پینگ OpenVPN TCP",
            HandshakeTester.testLabelFa(ovpn("tcp", 443)))
    }

    @Test fun onlyPresentTransportsShown() {
        val opts = ServerFilters.options(listOf(ovpn("udp", 1194)))
        assertTrue(ServerFilter.OpenVpnUdp in opts)
        assertFalse(ServerFilter.OpenVpnTcp in opts)
    }
}
