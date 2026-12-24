package app.kaveh.vpn

import app.kaveh.vpn.core.Cidr
import app.kaveh.vpn.core.HandshakeTester
import app.kaveh.vpn.core.Protocol
import app.kaveh.vpn.core.ServerConfig
import app.kaveh.vpn.core.WarpClient
import app.kaveh.vpn.core.WarpRegAttempt
import app.kaveh.vpn.core.WarpTransport
import app.kaveh.vpn.core.WarpTransportResult
import app.kaveh.vpn.core.XrayConfigBuilder
import app.kaveh.vpn.core.openconnect.OcDns
import app.kaveh.vpn.core.openconnect.OcException
import app.kaveh.vpn.core.openconnect.PulseWire
import app.kaveh.vpn.core.openvpn.TunnelixOpenVpnClient
import app.kaveh.vpn.core.openvpn.TunnelixOvpnProfile
import app.kaveh.vpn.core.openvpn.TunnelixVpnConfig
import app.kaveh.vpn.core.openvpn.TunnelixVpnLogger
import app.kaveh.vpn.core.randomIpInCidr
import app.kaveh.vpn.core.wg.AmneziaWgClient
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.SecureRandom
import kotlin.random.Random

/** vc302 fix round regressions. */
class Vc302FixTest {

    private fun wg(allowed: String) = ServerConfig(
        id = "t", name = "t", protocol = Protocol.WIREGUARD,
        host = "example.com", port = 51820,
        params = mapOf(
            "privateKey" to
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "publicKey" to
                "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
            "address" to "10.0.0.2/32, fd00::2/128",
            "allowedIPs" to allowed))

    // 1. Absent-family leak, both directions.
    @Test fun wgAbsentFamilyBlockedBothWays() {
        val v4Only = XrayConfigBuilder.build(
            wg("0.0.0.0/0"), ipv6 = true)
        val blockV6 = "\"ip\": [\"::/0\"], " +
            "\"outboundTag\": \"block\""
        assertTrue(v4Only.contains(blockV6))
        // Block sits before the split direct tail and
        // before the health->proxy rule.
        assertTrue(v4Only.indexOf(blockV6) <
            v4Only.indexOf("\"network\": \"tcp,udp\""))
        assertTrue(v4Only.indexOf(blockV6) <
            v4Only.indexOf("[\"health\"]"))
        assertTrue(v4Only.contains(
            "\"queryStrategy\": \"UseIPv4\""))
        assertEquals("::/0",
            XrayConfigBuilder.wgAbsentFamilyBlock(
                wg("0.0.0.0/0")))

        val v6Only = XrayConfigBuilder.build(
            wg("::/0"), ipv6 = true)
        val blockV4 = "\"ip\": [\"0.0.0.0/0\"], " +
            "\"outboundTag\": \"block\""
        assertTrue(v6Only.contains(blockV4))
        assertTrue(v6Only.indexOf(blockV4) <
            v6Only.indexOf("\"network\": \"tcp,udp\""))
        assertTrue(v6Only.contains(
            "\"queryStrategy\": \"UseIPv6\""))

        // Partial other-family entry = split intent, no
        // absent-family block; full both = no block.
        assertNull(XrayConfigBuilder.wgAbsentFamilyBlock(
            wg("0.0.0.0/0, fd00::/8")))
        assertNull(XrayConfigBuilder.wgAbsentFamilyBlock(
            wg("0.0.0.0/0, ::/0")))
        assertNull(XrayConfigBuilder.wgAbsentFamilyBlock(
            wg("10.0.0.0/8")))
    }

    // 11. buildForTest shares the safety rules.
    @Test fun buildForTestSharesSafetyRules() {
        val json = XrayConfigBuilder.buildForTest(
            wg("0.0.0.0/0"), ipv6 = true)
        assertTrue(json.contains(
            "\"ip\": [\"::/0\"], \"outboundTag\": \"block\""))
        assertTrue(json.contains("\"port\": \"53\""))
        assertTrue(json.contains(
            "\"tag\": \"dns-out\""))
        // Geo stays out of the test config (documented).
        assertFalse(json.contains("geoip:ir"))
        assertFalse(json.contains("geosite:category-ir"))
    }

    // 2. Loopback SOCKS + health always authenticated,
    // random per build when sharing is off.
    @Test fun socksAndHealthAlwaysAuthenticated() {
        val c = ServerConfig(
            id = "t", name = "t", protocol = Protocol.VLESS,
            host = "example.com", port = 443,
            params = mapOf("userinfo" to
                "123e4567-e89b-12d3-a456-426614174000"))
        val a = XrayConfigBuilder.build(c)
        val b = XrayConfigBuilder.build(c)
        assertTrue(a.contains("\"listen\": \"127.0.0.1\""))
        assertTrue(a.contains("\"user\": \"kaveh-local\""))
        // Random pass: two builds must not share it.
        fun localPass(json: String): String =
            Regex("\"user\": \"kaveh-local\", " +
                "\"pass\": \"([^\"]+)\"")
                .find(json)!!.groupValues[1]
        assertTrue(localPass(a).length >= 16)
        assertFalse(localPass(a) == localPass(b))
        // Health inbound authenticated even with no
        // caller-supplied health credentials.
        assertTrue(a.contains("\"user\": \"kaveh-health\""))
        assertEquals(2,
            a.split("\"auth\": \"password\"").size - 1)
        // Sharing on keeps the sharing credentials.
        val shared = XrayConfigBuilder.build(c,
            sharing = true, sharingUser = "kaveh",
            sharingPass = "sharepass123")
        assertTrue(shared.contains(
            "\"user\": \"kaveh\", \"pass\": \"sharepass123\""))
        assertTrue(shared.contains(
            "\"listen\": \"0.0.0.0\""))
    }

    // 3. OpenVPN password-only inline credentials.
    @Test fun ovpnPasswordOnlyInlineCredentials() {
        fun profile(block: String) =
            TunnelixOvpnProfile.parse(
                "client\ndev tun\nproto udp\n" +
                    "remote vpn.example 1194\n" +
                    "<auth-user-pass>\n" + block +
                    "</auth-user-pass>\n")
        val pwOnly = profile("\n  secret pass  \n")
        assertEquals("", pwOnly.inlineUser)
        assertEquals("  secret pass  ", pwOnly.inlinePass)
        assertTrue(pwOnly.authUserPass)
        // CRLF: only CR/LF stripped, spaces kept.
        val crlf = TunnelixOvpnProfile.parse(
            "client\r\ndev tun\r\n" +
                "remote vpn.example 1194\r\n" +
                "<auth-user-pass>\r\n\r\n" +
                " pass word \r\n</auth-user-pass>\r\n")
        assertEquals("", crlf.inlineUser)
        assertEquals(" pass word ", crlf.inlinePass)
        // Normal pair and user-only (pass stays null so
        // the configured password fallback applies).
        val pair = profile("alice\nwonder land\n")
        assertEquals("alice", pair.inlineUser)
        assertEquals("wonder land", pair.inlinePass)
        val userOnly = profile("alice\n")
        assertEquals("alice", userOnly.inlineUser)
        assertNull(userOnly.inlinePass)
    }

    // 4. WARP warp_enabled strictness + random IP edges.
    private fun warpTransport(
        handler: (String, String) -> String,
    ): Pair<WarpTransport, MutableList<String>> {
        val calls = mutableListOf<String>()
        val t = object : WarpTransport {
            override fun request(
                host: String, method: String, path: String,
                headers: Map<String, String>, body: String,
                split: Boolean,
            ): WarpTransportResult {
                calls += "$method $host"
                return WarpTransportResult.Http(
                    200, handler(host, method),
                    WarpRegAttempt(host, split,
                        emptyList(), "1.2.3.4", 200))
            }
        }
        return t to calls
    }

    @Test fun warpEnabledUnknownIsNotSuccess() {
        val regBody = """{"id":"dev-1","token":"tok-1",
            "account":{"id":"acc-1","warp_plus":false},
            "config":{"client_id":"AAEC",
             "peers":[{"public_key":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
               "endpoint":{"v4":"162.159.192.1:2408",
                           "host":"engage.cloudflareclient.com:2408"}}],
             "interface":{"addresses":{"v4":"172.16.0.2",
                                       "v6":"2606:4700:110:1::2"}}}}"""
        // Enable PATCH answers 200 with no warp_enabled:
        // not cached as enabled.
        val (t, _) = warpTransport { _, method ->
            if (method == "PATCH") """{"ok":true}"""
            else regBody
        }
        val client = WarpClient(transport = t,
            secureRandom = SecureRandom(byteArrayOf(1)))
        assertFalse(client.registerWarp().account.warpEnabled)
        // enableWarp retries past an unknown body to the
        // next host, succeeding only on explicit true.
        var patchCount = 0
        val (t2, calls2) = warpTransport { _, _ ->
            patchCount++
            if (patchCount == 1) """{"ok":true}"""
            else """{"warp_enabled":true}"""
        }
        val client2 = WarpClient(transport = t2)
        assertTrue(client2.enableWarp("dev-1", "tok-1"))
        assertTrue(calls2.size >= 2)
        // Explicit false everywhere: false, all retried.
        val (t3, calls3) = warpTransport { _, _ ->
            """{"warp_enabled":false}"""
        }
        assertFalse(WarpClient(transport = t3)
            .enableWarp("dev-1", "tok-1"))
        assertTrue(calls3.size > 1)
    }

    @Test fun randomIpExcludesNetworkAndBroadcast() {
        val rnd = Random(7)
        repeat(500) {
            val ip = randomIpInCidr("10.0.0.0/30", rnd)
            assertTrue(ip == "10.0.0.1" || ip == "10.0.0.2")
        }
        repeat(500) {
            val ip = randomIpInCidr("10.0.0.0/24", rnd)
            assertFalse(ip.endsWith(".0"))
            assertFalse(ip.endsWith(".255"))
        }
        repeat(200) {
            val ip = randomIpInCidr("2001:db8::/126", rnd)
            assertFalse(ip.endsWith("::"))
            assertFalse(ip.lowercase().endsWith(":3"))
        }
        // /32 stays the host itself.
        assertEquals("10.0.0.9",
            randomIpInCidr("10.0.0.9/32", rnd))
    }

    // 5. Pulse exclude range exact decomposition.
    @Test fun pulseExcludeRangeExactCidrs() {
        assertEquals(
            listOf("10.0.0.5/32", "10.0.0.6/31",
                "10.0.0.8/29", "10.0.0.16/30",
                "10.0.0.20/32"),
            Cidr.rangeToCidrs4(
                (10L shl 24) or 5, (10L shl 24) or 20))
        assertNull(Cidr.rangeToCidrs4(20, 5))

        fun pulsePacket(start: IntArray, end: IntArray):
                ByteArray {
            // Header 0x2c + routing block (8 + 1 entry*16).
            val pkt = ByteArray(0x2c + 24)
            fun put32(off: Int, v: Long) {
                for (i in 0..3) pkt[off + i] =
                    (v shr (24 - 8 * i)).toByte()
            }
            put32(0x20, PulseWire.CONFIG_SIG_MAIN)
            put32(0x28, (pkt.size - 0x10).toLong())
            pkt[0x2c] = 0x2e; pkt[0x2d] = 0
            pkt[0x2e] = 0; pkt[0x2f] = 24 // routingLen
            pkt[0x30] = 1 // entries
            put32(0x34, 0xf1000010L) // exclude
            for (i in 0..3) {
                pkt[0x34 + 8 + i] = start[i].toByte()
                pkt[0x34 + 12 + i] = end[i].toByte()
            }
            return pkt
        }
        val parsed = PulseWire.parseMainConfig(
            pulsePacket(intArrayOf(10, 0, 0, 5),
                intArrayOf(10, 0, 0, 20)))
        assertEquals(
            listOf("10.0.0.5/32", "10.0.0.6/31",
                "10.0.0.8/29", "10.0.0.16/30",
                "10.0.0.20/32"),
            parsed.config.splitExcludes)
        // Invalid range fails closed.
        try {
            PulseWire.parseMainConfig(
                pulsePacket(intArrayOf(10, 0, 0, 20),
                    intArrayOf(10, 0, 0, 5)))
            fail("invalid Pulse range must throw")
        } catch (e: OcException) {
            assertTrue(e.message!!.contains("Pulse"))
        }
    }

    // 6. DNS resolution deadline.
    @Test fun ocDnsDeadline() {
        val t0 = System.currentTimeMillis()
        try {
            OcDns.resolveWithDeadline("slow.example", 100) {
                Thread.sleep(5_000)
                InetAddress.getByName("127.0.0.1")
            }
            fail("slow DNS must time out")
        } catch (e: OcException) {
            assertTrue(
                System.currentTimeMillis() - t0 < 2_000)
        }
        assertEquals("127.0.0.1",
            OcDns.resolveWithDeadline("fast.example", 2_000) {
                InetAddress.getByName("127.0.0.1")
            }.hostAddress)
        // IP literal: resolver result used directly.
        assertEquals("127.0.0.1",
            OcDns.resolveWithDeadline("127.0.0.1", 1)
                .hostAddress)
    }

    // 8. AmneziaWG DNS strictness + rekey data condition.
    @Test fun awgDnsStrictAndRekeyDue() {
        assertEquals(listOf("1.1.1.1", "2606:4700:4700::1111"),
            AmneziaWgClient.parseDns(
                "1.1.1.1, 2606:4700:4700::1111"))
        // Search domain dropped, valid IP kept.
        assertEquals(listOf("9.9.9.9"),
            AmneziaWgClient.parseDns("9.9.9.9, example.com"))
        for (bad in listOf("999.999.999.999", "1:2",
                "1.2.3", "12345::1::2")) {
            try {
                AmneziaWgClient.parseDns(bad)
                fail("bad DNS $bad must throw")
            } catch (e: IllegalStateException) {
                assertTrue(e.message!!.contains("DNS"))
                assertTrue(e.message!!.contains(bad))
            }
        }
        val now = 1_000_000L
        // Handshake old + data recent: rekey.
        assertTrue(AmneziaWgClient.rekeyDue(
            now, now - 121_000, now - 1_000))
        // Handshake old + no data ever (keepalives only):
        // idle, no rekey.
        assertFalse(AmneziaWgClient.rekeyDue(
            now, now - 121_000, 0))
        // Data stale: idle.
        assertFalse(AmneziaWgClient.rekeyDue(
            now, now - 121_000, now - 60_000))
        // Handshake fresh: no rekey.
        assertFalse(AmneziaWgClient.rekeyDue(
            now, now - 10_000, now - 1_000))
    }

    // 9. OpenConnect ping RTT excludes body read.
    @Test(timeout = 15_000)
    fun ocPingRttExcludesBody() {
        val server = ServerSocket(0, 1,
            InetAddress.getByName("127.0.0.1"))
        val thread = Thread {
            server.accept().use { s ->
                val out = s.getOutputStream()
                out.write(("HTTP/1.1 200 OK\r\n" +
                    "Content-Length: 5\r\n\r\n")
                    .toByteArray(Charsets.US_ASCII))
                out.flush()
                Thread.sleep(700)
                out.write("hello".toByteArray(
                    Charsets.US_ASCII))
                out.flush()
            }
        }.apply { isDaemon = true; start() }
        Socket("127.0.0.1", server.localPort).use { sock ->
            val t0 = System.nanoTime()
            val (text, firstByteAt) =
                HandshakeTester.readHttpAnswer(sock,
                    System.currentTimeMillis() + 10_000)
            val totalMs =
                (System.nanoTime() - t0) / 1_000_000
            // This sandbox intercepts loopback TCP with a
            // permission notice instead of our server bytes;
            // the RTT logic can only be proven where real
            // loopback works (phone/CI).
            org.junit.Assume.assumeFalse(
                text.contains("Other TCP connections"))
            assertTrue("text=<" + text + ">",
                text.endsWith("hello"))
            assertTrue(firstByteAt != null)
            val rttMs = (firstByteAt!! - t0) / 1_000_000
            assertTrue("rtt ${rttMs}ms total ${totalMs}ms",
                rttMs < totalMs - 300)
            assertTrue("total ${totalMs}ms", totalMs >= 600)
        }
        thread.join(2_000)
        server.close()
    }

    // 10. OTP budget counts only actual submissions: a
    // transport failure before credentials must not stop
    // the second remote from being tried.
    @Test(timeout = 30_000)
    fun ovpnOtpNotBurnedBeforeCredentialsSent() {
        val profile = TunnelixOvpnProfile.parse(
            "client\ndev tun\nproto tcp\n" +
                "remote 127.0.0.1 1 tcp\n" +
                "remote 127.0.0.1 2 tcp\n" +
                "auth-user-pass\n" +
                "static-challenge \"OTP\" 1\n")
        val logs = mutableListOf<String>()
        val logger = object : TunnelixVpnLogger {
            override fun log(level: Char, msg: String) {
                synchronized(logs) { logs += msg }
            }
        }
        val client = TunnelixOpenVpnClient(profile,
            TunnelixVpnConfig(host = "127.0.0.1",
                username = "u", password = "p",
                otp = "123456", connectTimeoutMs = 1_000),
            logger)
        try {
            client.connect()
            fail("closed ports must fail")
        } catch (e: Exception) {
            // expected: both remotes refused
        }
        val joined = synchronized(logs) {
            logs.joinToString("\n") }
        assertTrue(joined.contains("127.0.0.1:1/TCP"))
        assertTrue(joined.contains("127.0.0.1:2/TCP"))
    }
}
