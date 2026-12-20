package app.kaveh.vpn

import app.kaveh.vpn.core.*
import org.junit.Assert.*
import org.junit.Test
import java.util.Base64

class StoreTest {
    @Test fun roundTripAllFields() {
        val c = ServerConfig(
            id = "x1", name = "Frankfurt", protocol = Protocol.SSTP,
            host = "de.example.com", port = 443, group = "Manual",
            city = "Frankfurt", countryCode = "DE", raw = "",
            params = mapOf("username" to "u@x", "password" to "p|pe\t"),
            pingMs = 42, speedMbps = 85.5,
            testLevel = TestLevel.HANDSHAKE, usedBytes = 12345,
            avgSpeedMbps = 70.0, sessions = 3)
        val back = ConfigStore.deserialize(ConfigStore.serialize(c))!!
        assertEquals(c, back)
    }
    @Test fun flagsEmoji() {
        assertEquals("🇩🇪", Flags.emoji("DE"))
        assertEquals("", Flags.emoji("D"))
        assertEquals("", Flags.emoji(""))
    }
}

class VpnGateTest {
    private fun csv(): String {
        val ovpnUdp = Base64.getEncoder().encodeToString(
            "client\ndev tun\nproto udp\nremote 1.2.3.4 1194\n"
                .toByteArray())
        val ovpnTcp = Base64.getEncoder().encodeToString(
            "client\ndev tun\nproto tcp\nremote 5.6.7.8 443\n"
                .toByteArray())
        return """
            *vpn_servers
            #HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64
            public-vpn-1,1.2.3.4,100,20,50000000,Japan,JP,10,100,100,100,2weeks,op,,$ovpnUdp
            public-vpn-2,5.6.7.8,90,10,80000000,Korea,KR,10,100,100,100,2weeks,op,,$ovpnTcp
        """.trimIndent()
    }
    @Test fun parseAndOrder() {
        val rows = VpnGate.parseCsv(csv())
        assertEquals(2, rows.size)
        assertEquals(listOf("SSTP", "L2TP", "OpenVPN UDP", "OpenVPN TCP"),
            VpnGate.ORDER)
        val sstp = VpnGate.configsFor(rows, "SSTP")
        assertEquals("public-vpn-2.opengw.net", sstp[0].host) // ping asc
        assertEquals("vpn", sstp[0].params["username"])
        val l2tp = VpnGate.configsFor(rows, "L2TP")
        assertEquals("vpn", l2tp[0].params["psk"])
        val udp = VpnGate.configsFor(rows, "OpenVPN UDP")
        assertEquals(1, udp.size); assertEquals("1.2.3.4", udp[0].host)
        val tcp = VpnGate.configsFor(rows, "OpenVPN TCP")
        assertEquals(1, tcp.size); assertEquals(443, tcp[0].port)
        // city-only: no country name anywhere
        assertTrue(sstp.none { it.city == "Japan" || it.city == "Korea" })
    }
}

class ProviderImportTest {
    @Test fun ipvanishEntry() {
        val entries = listOf(
            "ipvanish-US-Buffalo-buf-a36.ovpn" to
                "client\nproto udp\nremote buf-a36.ipvanish.com 443\n")
        val list = ProviderImport.fromOvpnEntries(
            "ipvanish", "IPVanish", entries, "user", "pass")
        assertEquals(1, list.size)
        assertEquals("Buffalo", list[0].city)
        assertEquals("US", list[0].countryCode)
        assertEquals("user", list[0].params["username"])
    }
    @Test fun torguardEntry() {
        val entries = listOf(
            "OpenVPN-TCP-Linux/TorGuard.Australia.Sydney.ovpn" to
                "client\nproto TCP\nremote au.torguard.com 1195\n")
        val list = ProviderImport.fromOvpnEntries(
            "torguard", "TorGuard", entries, "u@torguard", "p")
        assertEquals("Sydney", list[0].city)
        assertEquals("AU", list[0].countryCode)
        assertEquals("tcp", list[0].params["transport"])
    }
    @Test fun nordDedupAndNoCityName() {
        val entries = listOf(
            "ovpn_udp/de978.nordvpn.com.udp.ovpn" to
                "client\nproto udp\nremote 186.247.169.3 1231\n",
            "ovpn_udp/de978.nordvpn.com.udp_2.6.ovpn" to
                "client\nproto udp\nremote 186.247.169.3 1231\n")
        val list = ProviderImport.fromOvpnEntries(
            "nordvpn", "NordVPN", entries, "svc", "p")
        assertEquals(1, list.size)
        assertEquals("DE", list[0].countryCode)
    }
    @Test fun piaEntry() {
        val entries = listOf("albania.ovpn" to
            "client\nproto udp\nremote al.privacy.network 1198\n")
        val list = ProviderImport.fromOvpnEntries(
            "pia", "PIA", entries, "user", "pass")
        assertEquals(1, list.size)
        assertEquals("al.privacy.network", list[0].host)
    }
    @Test fun privateVpnHtml() {
        val html = "de-ber.pvdata.host fr-par.pvdata.host " +
            "de-ber.ipdatafone.net"
        val list = ProviderImport.privateVpnFromHtml(html, "u", "p")
        // 2 hosts x (ovpn udp+tcp, socks, http) + 1 openconnect
        assertEquals(9, list.size)
        assertTrue(list.any { it.protocol == Protocol.OPENCONNECT &&
            it.host == "de-ber.ipdatafone.net" })
        assertTrue(list.any { it.city == "Berlin" &&
            it.protocol == Protocol.OPENVPN && it.port == 1194 })
        assertTrue(list.all { it.params["username"] == "u" })
    }
    @Test fun surfsharkManual() {
        val c = ProviderImport.surfsharkManual(
            "at-vie.prod.surfshark.com", "manual-u", "manual-p")!!
        assertEquals("Vienna", c.city)
        assertEquals("AT", c.countryCode)
        assertNull(ProviderImport.surfsharkManual("example.com", "u", "p"))
    }
}

class CryptoTest {
    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }
    private fun unhex(s: String) = s.chunked(2)
        .map { it.toInt(16).toByte() }.toByteArray()

    @Test fun x25519Rfc7748Vector() {
        // RFC 7748 section 5.2 first vector
        val scalar = unhex(
            "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")
        val u = unhex(
            "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
        assertEquals(
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
            hex(X25519.x25519(scalar, u)))
        // Alice/Bob RFC 7748 6.1
        val alicePriv = unhex(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        assertEquals(
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
            hex(X25519.publicFromPrivate(alicePriv)))
    }

    @Test fun blake2sVectors() {
        // RFC 7693: BLAKE2s-256("abc")
        assertEquals(
            "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982",
            hex(Blake2s.hash("abc".toByteArray())))
        // empty
        assertEquals(
            "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9",
            hex(Blake2s.hash(ByteArray(0))))
        // keyed mac1-style: 32-byte key, 116-byte data -> 16-byte out
        val mac = Blake2s.hash(ByteArray(116) { 1 }, ByteArray(32) { 2 }, 16)
        assertEquals(16, mac.size)
    }

    @Test fun warpHandshakeShape() {
        val (priv, pub) = X25519.generateKeyPair()
        val peer = Base64.getDecoder().decode(Warp.PEER_PUBLIC_KEY)
        val msg = Warp.handshakeInitiation(priv, pub, peer)
        assertEquals(148, msg.size)
        assertEquals(1, msg[0].toInt())
        assertTrue(Warp.isHandshakeResponse(byteArrayOf(2, 0, 0, 0)))
        assertFalse(Warp.isHandshakeResponse(byteArrayOf(1, 0, 0, 0)))
    }

    @Test fun warpRegistrationParse() {
        // Shape from live 2026-12-20 registration response (discarded).
        val json = """{"config":{"client_id":"xpZ+","peers":[{"public_key":""" +
            """"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",""" +
            """"endpoint":{"host":"engage.cloudflareclient.com:2408"}}],""" +
            """"interface":{"addresses":{"v4":"172.16.0.2",""" +
            """"v6":"2606:4700:110::1"}}}}"""
        val reg = Warp.parseRegistration(json)!!
        assertEquals("172.16.0.2", reg.addressV4)
        assertEquals(3, Warp.reservedBytes(reg.clientIdB64).size)
        val cfg = Warp.buildConfig(reg, "PRIV", "162.159.192.1", 2408)
        assertTrue(cfg.isWarpGenerated)
        assertTrue(cfg.raw.contains("Endpoint = 162.159.192.1:2408"))
        assertTrue(cfg.params["reserved"]!!.isNotBlank())
    }
}

class HistoryTest {
    @Test fun chartLogic() {
        val day = 1_700_000_000_000L
        fun pt(hour: Int, ping: Long, speed: Double, city: String) =
            HistoryPoint(day + hour * 3600000L, ping, speed, city)
        val points = listOf(
            pt(1, 30, 80.0, "Frankfurt"), pt(8, 20, 95.0, "Frankfurt"),
            pt(9, 25, 90.0, "Berlin"), pt(20, 200, 25.0, "Frankfurt"),
            pt(21, 180, 30.0, "Berlin"))
        val today = History.today(points, day)
        assertEquals(5, today.size)
        val windows = History.bestWorstWindow(today, day)!!
        assertEquals(6, windows.first.first)   // 06:00-09:00 window start
        assertEquals(18, windows.second.first) // evening worst
        assertEquals("Frankfurt", History.fastestCity(today))
        assertEquals(points, History.deserialize(History.serialize(points)))
    }
}

class EnginePhase2Test {
    @Test fun openVpnImplementedOthersHonest() {
        // Phase 3: SSTP/L2TP pure-Kotlin engines + native OpenConnect
        // are implemented too (not live-tested yet, but real code).
        assertTrue(EngineRouter.isImplemented(EngineKind.OPENVPN))
        assertTrue(EngineRouter.isImplemented(EngineKind.XRAY))
        assertTrue(EngineRouter.isImplemented(EngineKind.SSTP))
        assertTrue(EngineRouter.isImplemented(EngineKind.L2TP))
        assertTrue(EngineRouter.isImplemented(EngineKind.OPENCONNECT))
        assertFalse(EngineRouter.isImplemented(EngineKind.NONE))
    }
    @Test fun openVpnProfileCredentials() {
        val c = ServerConfig(id = "1", name = "Buffalo",
            protocol = Protocol.OPENVPN, host = "buf.example.com",
            port = 443, params = mapOf("username" to "u",
                "password" to "p", "transport" to "udp"))
        val profile = OpenVpnProfile.build(c)
        assertTrue(profile.contains("remote buf.example.com 443"))
        assertTrue(profile.contains("<auth-user-pass>\nu\np\n"))
    }
}
