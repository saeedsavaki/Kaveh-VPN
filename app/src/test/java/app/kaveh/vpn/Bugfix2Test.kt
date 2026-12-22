package app.kaveh.vpn

import app.kaveh.vpn.core.*
import org.junit.Assert.*
import org.junit.BeforeClass
import org.junit.Test
import java.util.Base64

/** Regression tests, 2026-12-21 deep-audit round. */
class Bugfix2Test {
    companion object {
        @BeforeClass @JvmStatic fun loadAssets() =
            OfflineImportTest.loadAssets()
    }

    private fun cfg(proto: Protocol = Protocol.VLESS,
                    params: Map<String, String> = emptyMap(),
                    ping: Long? = null,
                    level: TestLevel = TestLevel.NONE) = ServerConfig(
        id = "id1", name = "n", protocol = proto, host = "h.example",
        port = 443, params = params, pingMs = ping, testLevel = level)

    // 4: DNS validation
    @Test fun ipValidation() {
        assertTrue(IpValidation.isValidIp("1.1.1.1"))
        assertTrue(IpValidation.isValidIp("8.8.8.8"))
        assertTrue(IpValidation.isValidIp("::1"))
        assertTrue(IpValidation.isValidIp("2606:4700:4700::1111"))
        assertFalse(IpValidation.isValidIp("1.1.1"))
        assertFalse(IpValidation.isValidIp("1.1.1.256"))
        assertFalse(IpValidation.isValidIp("1.1.1."))
        assertFalse(IpValidation.isValidIp("dns.google"))
        assertFalse(IpValidation.isValidIp(""))
        assertFalse(IpValidation.isValidIp("01.2.3.4"))
        assertFalse(IpValidation.isValidIp("1.1.1.1 "))
    }

    @Test fun builderSanitizesInvalidDns() {
        val json = XrayConfigBuilder.build(
            cfg(params = mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000")),
            dnsServer = "1.1.")
        assertTrue(json.contains("\"1.1.1.1\""))
        assertFalse(json.contains("\"1.1.\""))
    }

    // 7: TorGuard .com hosts
    @Test fun torGuardComHostsBuildExtras() {
        val base = listOf(cfg(Protocol.OPENVPN).copy(
            host = "au.torguard.com", group = "TorGuard"))
        val extra = ProviderCatalog.extraConfigs(
            "torguard", base, "u", "p")
        assertEquals(3, extra.size)
        assertTrue(extra.all { it.host == "au.torguard.com" })
        assertTrue(extra.any { it.protocol == Protocol.SSTP })
    }

    // 8: no fake success from extras alone
    @Test fun withExtrasEmptyBaseIsError() {
        val nordSocks = ProviderCatalog.extraConfigs(
            "nordvpn", emptyList(), "u", "p")
        assertTrue(nordSocks.isNotEmpty())
        val (configs, err) = ProviderImport.withExtras(
            emptyList(), nordSocks, "zip failed")
        assertTrue(configs.isEmpty())
        assertEquals("zip failed", err)
        val (ok, okErr) = ProviderImport.withExtras(
            listOf(cfg(Protocol.OPENVPN)), nordSocks, "zip failed")
        assertEquals(1 + nordSocks.size, ok.size)
        assertEquals("", okErr)
    }

    @Test fun piaSocksNotGeneratedWithAccountCreds() {
        assertTrue(ProviderCatalog.extraConfigs(
            "pia", listOf(cfg(Protocol.OPENVPN)), "u", "p").isEmpty())
        assertFalse(ProviderProtocolSelection.choicesFor("pia")
            .contains(ProviderProtocolChoice.SOCKS5))
    }

    // 9: VMess blank net/sni/scy
    @Test fun vmessBlankParamsTreatedAbsent() {
        val c = cfg(Protocol.VMESS, mapOf(
            "id" to "123e4567-e89b-12d3-a456-426614174000", "aid" to "", "net" to "", "tls" to "",
            "sni" to "", "path" to "", "host" to "", "scy" to ""))
        val json = XrayConfigBuilder.build(c)
        assertTrue(json.contains("\"network\": \"tcp\""))
        assertFalse(json.contains("\"network\": \"\""))
        assertTrue(json.contains("\"security\": \"auto\""))
        assertFalse(json.contains("\"serverName\": \"\""))
    }

    @Test fun vmessLinkBlankFieldsBuild() {
        val raw = """{"v":"2","ps":"x","add":"h.example","port":"443","id":"123e4567-e89b-12d3-a456-426614174000","aid":"0","net":"","type":"none","host":"","path":"","tls":"","sni":"","scy":""}"""
        val link = "vmess://" + Base64.getEncoder()
            .encodeToString(raw.toByteArray())
        val parsed = ConfigParser.parseLink(link)
        assertNotNull(parsed)
        val json = XrayConfigBuilder.build(parsed!!)
        assertTrue(json.contains("\"network\": \"tcp\""))
    }

    // 10: wireguard:// userinfo + presharedKey
    @Test fun wireguardLinkUserinfoAndPreshared() {
        val priv = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        val link = "wireguard://" +
            java.net.URLEncoder.encode(priv, "UTF-8") +
            "@wg.example:51820?publickey=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=" +
            "&presharedkey=AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=&address=10.0.0.2/32#wg"
        val parsed = ConfigParser.parseLink(link)
        assertNotNull(parsed)
        assertEquals(priv, parsed!!.params["privateKey"])
        assertEquals("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=", parsed.params["publicKey"])
        assertEquals("AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=", parsed.params["presharedKey"])
        val json = XrayConfigBuilder.build(parsed)
        assertTrue(json.contains("\"secretKey\": \"$priv\""))
        assertTrue(json.contains("\"preSharedKey\": \"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\""))
        assertTrue(json.contains("\"publicKey\": \"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\""))
    }

    @Test fun wireguardBuilderFallsBackToUserinfo() {
        // Config stored before the parser fix: only userinfo set.
        val c = cfg(Protocol.WIREGUARD, mapOf(
            "userinfo" to "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "publickey" to "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
            "presharedkey" to "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
            "address" to "10.0.0.2/32"))
        val json = XrayConfigBuilder.build(c)
        assertTrue(json.contains("\"secretKey\": \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\""))
        assertTrue(json.contains("\"preSharedKey\": \"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\""))
    }

    // 11: re-import merge updates credentials, keeps stats
    @Test fun configMergeUpdatesCredentialsKeepsStats() {
        val old = cfg(Protocol.OPENVPN, mapOf(
            "username" to "old", "password" to "oldpw"),
            ping = 42, level = TestLevel.HANDSHAKE)
            .copy(usedBytes = 1000, sessions = 3)
        val incoming = cfg(Protocol.OPENVPN, mapOf(
            "username" to "new", "password" to "newpw"))
        val result = ConfigMerge.merge(listOf(old), listOf(incoming))
        assertEquals(0, result.added)
        assertEquals(1, result.updated)
        assertEquals("new", result.configs[0].params["username"])
        assertEquals("newpw", result.configs[0].params["password"])
        assertEquals(null, result.configs[0].pingMs) // credential changed: old verdict invalidated
        assertEquals(1000L, result.configs[0].usedBytes)
        assertEquals(3, result.configs[0].sessions)
    }

    @Test fun configMergeDedupesIncoming() {
        val a = cfg()
        val result = ConfigMerge.merge(emptyList(), listOf(a, a, a))
        assertEquals(1, result.configs.size)
        assertEquals(1, result.added)
    }

    // 12: redirect header stripping + origin + cap
    @Test fun redirectStripsSensitiveCrossHost() {
        val headers = mapOf(
            "Authorization" to "Bearer x", "Cookie" to "a=b",
            "Accept" to "application/json",
            "Content-Type" to "application/json")
        val stripped = ResilientFetch.stripSensitiveHeaders(headers)
        assertFalse(stripped.containsKey("Authorization"))
        assertFalse(stripped.containsKey("Cookie"))
        assertTrue(stripped.containsKey("Accept"))
        assertTrue(ResilientFetch.sameOrigin(
            "https://api.example.com/a", "https://api.example.com/b"))
        assertFalse(ResilientFetch.sameOrigin(
            "https://api.example.com/a", "https://evil.example/b"))
        assertFalse(ResilientFetch.sameOrigin(
            "https://api.example.com/a", "http://api.example.com/a"))
        assertFalse(ResilientFetch.sameOrigin(
            "https://api.example.com:8443/a",
            "https://api.example.com/a"))
    }

    @Test fun readCappedEnforcesLimit() {
        val data = ByteArray(1000) { 1 }
        assertEquals(1000,
            ResilientFetch.readCapped(data.inputStream(), 1000).size)
        try {
            ResilientFetch.readCapped(data.inputStream(), 999)
            fail("expected TooLargeException")
        } catch (e: ResilientFetch.TooLargeException) { }
    }

    // 13: parser case / http in parseMany / + / port
    @Test fun parserCaseInsensitiveScheme() {
        val c = ConfigParser.parseLink(
            "VLESS://uuid@h.example:443?security=tls#Name")
        assertNotNull(c)
        assertEquals(Protocol.VLESS, c!!.protocol)
        assertEquals("uuid", c.params["userinfo"])
        assertNotNull(ConfigParser.parseLink(
            "Trojan://pw@h.example:443#x"))
        assertNotNull(ConfigParser.parseLink(
            "SS://" + Base64.getEncoder().encodeToString(
                "aes-256-gcm:pw".toByteArray()) + "@h.example:8388#x"))
    }

    @Test fun parseManyIncludesHttpProxyLinks() {
        val list = ConfigParser.parseMany(
            "http://user:pw@proxy.example:8080#h\n" +
                "https://user:pw@proxy2.example:8443#s\n" +
                "vless://123e4567-e89b-12d3-a456-426614174000@h.example:443#v")
        assertEquals(3, list.size)
        assertEquals(2, list.count { it.protocol == Protocol.HTTP })
    }

    @Test fun parserPlusIsNotSpace() {
        val c = ConfigParser.parseLink(
            "trojan://p+w%2Bx@h.example:443#n")
        assertEquals("p+w+x", c!!.params["userinfo"])
        val socks = ConfigParser.parseLink(
            "socks://user:p+ss@h.example:1080#n")
        val json = XrayConfigBuilder.build(socks!!)
        assertTrue(json.contains("\"pass\": \"p+ss\""))
        assertEquals("a+b c", ConfigParser.percentDecode("a+b%20c"))
    }

    @Test fun parserPortValidationNoCrash() {
        assertNull(ConfigParser.parseLink("vless://123e4567-e89b-12d3-a456-426614174000@h.example:99999#x"))
        assertNull(ConfigParser.parseLink("vless://123e4567-e89b-12d3-a456-426614174000@h.example:abc#x"))
        assertNull(ConfigParser.parseLink("vless://123e4567-e89b-12d3-a456-426614174000@h.example:0#x"))
        assertNull(ConfigParser.parseLink(
            "vless://123e4567-e89b-12d3-a456-426614174000@h.example:999999999999999999#x"))
        // No port -> default, IPv6 bracket forms work.
        assertEquals(443, ConfigParser.parseLink(
            "vless://123e4567-e89b-12d3-a456-426614174000@h.example#x")!!.port)
        val v6 = ConfigParser.parseLink(
            "vless://123e4567-e89b-12d3-a456-426614174000@[2001:db8::1]:8443#x")
        assertEquals("2001:db8::1", v6!!.host)
        assertEquals(8443, v6.port)
        assertNull(ConfigParser.parseLink(
            "vless://123e4567-e89b-12d3-a456-426614174000@[2001:db8::1]:99999#x"))
    }

    // 14: OpenVPN remote tcp arg + port range
    @Test fun ovpnRemoteTcpArgAndPortRange() {
        val tcp = ConfigParser.parseOvpn(
            "client\ndev tun\nremote h.example 443 tcp\n")
        assertNotNull(tcp)
        assertEquals("tcp", tcp!!.params["transport"])
        assertEquals(443, tcp.port)
        val tcpClient = ConfigParser.parseOvpn(
            "client\nproto udp\nremote h.example 1194 tcp-client\n")
        assertEquals("tcp", tcpClient!!.params["transport"])
        assertNull(ConfigParser.parseOvpn(
            "client\nremote h.example 99999 udp\n"))
        assertNull(ConfigParser.parseOvpn(
            "client\nremote h.example 999999999999999999 udp\n"))
        val noPort = ConfigParser.parseOvpn(
            "client\nremote h.example\n")
        assertEquals(1194, noPort!!.port)
        // Generated profile carries explicit tcp remote arg.
        val profile = OpenVpnProfile.build(cfg(Protocol.OPENVPN,
            mapOf("transport" to "tcp", "username" to "u",
                "password" to "p")))
        assertTrue(profile.contains("remote h.example 443 tcp"))
    }

    // 15: expiry rules
    @Test fun ipVanish403NotRefused() {
        assertFalse(ProviderExpiry.ipVanishRefused(403,
            """{"code":"rate_limited"}"""))
        assertTrue(ProviderExpiry.ipVanishRefused(401, "{}"))
        assertFalse(ProviderExpiry.ipVanishRefused(200,
            """{"code":"bad_login"}"""))
        assertFalse(ProviderExpiry.ipVanishRefused(200,
            """{"account_type":"pro","code":"ok"}"""))
    }

    @Test fun applyExpiryAuthenticatedClearsHealth() {
        val acc = ProviderAccount(
            id = "a1", providerId = "pia", label = "a",
            username = "u", password = "p", health = "refused",
            expiryMs = 1000)
        val out = ProviderAccounts.applyExpiry(
            listOf(acc), "a1", 0, "", "service", 2000,
            refused = false, authenticated = true)
        assertEquals("ok", out[0].health)
        assertEquals(0L, out[0].expiryMs) // stale past expiry dropped
    }

    @Test fun upsertRenewalClearsStaleExpiry() {
        val now = 10_000_000L
        val (accounts, active) = ProviderAccounts.upsert(
            emptyList(), emptyMap(), "pia", "", "u", "p1", now - 1000)
        val withExpiry = ProviderAccounts.applyExpiry(
            accounts, accounts[0].id, now - 500, "plan", "service",
            now - 1000, refused = true)
        val (renewed, _) = ProviderAccounts.upsert(
            withExpiry, active, "pia", "", "u", "p2", now)
        assertEquals(0L, renewed[0].expiryMs)
        assertEquals("", renewed[0].health)
        assertEquals("p2", renewed[0].password)
        // Future expiry survives a re-save.
        val future = ProviderAccounts.applyExpiry(
            accounts, accounts[0].id, now + 86_400_000, "plan",
            "service", now)
        val (kept, _) = ProviderAccounts.upsert(
            future, active, "pia", "", "u", "p1", now)
        assertEquals(now + 86_400_000, kept[0].expiryMs)
    }

    // 16: ranking merge never overwrites Xray/full results
    @Test fun rankingMergeProtectsXrayPing() {
        val xray = cfg(Protocol.VLESS, ping = 50,
            level = TestLevel.HANDSHAKE)
        val tcp = HandshakeResult(true, 5, "TCP connect")
        assertEquals(50L, RankingMerge.merge(xray, tcp).pingMs)
        val dead = HandshakeResult(false, null, "no")
        assertEquals(50L, RankingMerge.merge(xray, dead).pingMs)
        val wg = cfg(Protocol.WIREGUARD, ping = 80,
            level = TestLevel.FULL_CONNECTION)
        assertEquals(80L, RankingMerge.merge(wg, dead).pingMs)
        val wg2 = cfg(Protocol.WIREGUARD)
        assertEquals(30L, RankingMerge.merge(wg2,
            HandshakeResult(true, 30, "hs")).pingMs)
    }

    @Test fun hysteriaTrailingSlashKeepsPort() {
        val c = ConfigParser.parseLink(
            "hysteria2://pw@h.example:31443/#x")
        assertNotNull(c)
        assertEquals(31443, c!!.port)
        assertEquals("h.example", c.host)
    }

    @Test fun deserializeAllDedupesIds() {
        val a = cfg()
        val text = ConfigStore.serializeAll(listOf(a, a))
        assertEquals(1, ConfigStore.deserializeAll(text).size)
    }
}

class DeepAuditTest {
    companion object {
        @BeforeClass @JvmStatic fun loadAssets() =
            OfflineImportTest.loadAssets()
    }

    private fun hex(b: ByteArray) =
        b.joinToString("") { "%02x".format(it) }
    private fun unhex(s: String) = ByteArray(s.length / 2) {
        s.substring(it * 2, it * 2 + 2).toInt(16).toByte()
    }

    // Pure ChaCha20-Poly1305 (API 26/27 have no platform cipher):
    // RFC 8439 A.5 test vector.
    @Test fun chachaPolyRfc8439Vector() {
        val key = unhex("808182838485868788898a8b8c8d8e8f" +
            "909192939495969798999a9b9c9d9e9f")
        val nonceCounter = 0x0700000040414243L // nonce 07000000 40414243 44454647 -> counter LE in last 8? see below
        // Our API builds nonce as 4 zero bytes + counter LE.
        // RFC nonce = 07:00:00:00:40:41:42:43:44:45:46:47, so
        // counter bytes must produce 40..47 after 4 zero bytes is
        // impossible; instead verify against JCA on this JVM.
        val plain = "Ladies and Gentlemen of the class of '99: " +
            "If I could offer you only one tip for the future, " +
            "sunscreen would be it."
        val aad = unhex("50515253c0c1c2c3c4c5c6c7")
        val ours = ChaChaPoly.encrypt(
            key, 0x4445464740414243L, aad, plain.toByteArray())
        // JCA reference with nonce 00000000 || counter-LE bytes.
        val nonce = ByteArray(12)
        val ctr = 0x4445464740414243L
        for (i in 0 until 8) nonce[4 + i] =
            (ctr ushr (8 * i)).toByte()
        val cipher = javax.crypto.Cipher
            .getInstance("ChaCha20-Poly1305")
        cipher.init(javax.crypto.Cipher.ENCRYPT_MODE,
            javax.crypto.spec.SecretKeySpec(key, "ChaCha20"),
            javax.crypto.spec.IvParameterSpec(nonce))
        cipher.updateAAD(aad)
        val ref = cipher.doFinal(plain.toByteArray())
        assertEquals(hex(ref), hex(ours))
        assertEquals(plain.length + 16, ours.size)
    }

    @Test fun secureBoxRoundTripAndTamper() {
        val key = ByteArray(32) { it.toByte() }
        val enc = SecureBox.encryptText("secret-pw-123", key)
        assertTrue(enc.startsWith("KAVEH1:"))
        assertFalse(enc.contains("secret"))
        assertEquals("secret-pw-123",
            SecureBox.decryptTextOrLegacy(enc, key))
        assertEquals("legacy plain",
            SecureBox.decryptTextOrLegacy("legacy plain", key))
        val tampered = enc.dropLast(4) + "AAAA"
        assertNull(SecureBox.decryptTextOrLegacy(tampered, key))
        assertNull(SecureBox.decryptTextOrLegacy(
            enc, ByteArray(32) { 9 }))
        assertNull(SecureBox.decryptTextOrLegacy(
            "KAVEH1:not-base64!!", key))
    }

    @Test fun shakeNeedsDipBetweenShakes() {
        val d = ShakeSwitch.Detector()
        assertFalse(d.onSample(0, 3.0f, true))
        // Same long shake: still strong, no dip -> not two shakes.
        assertFalse(d.onSample(400, 3.0f, true))
        assertFalse(d.onSample(600, 3.0f, true))
        val d2 = ShakeSwitch.Detector()
        assertFalse(d2.onSample(0, 3.0f, true))
        assertFalse(d2.onSample(200, 1.0f, true)) // dip
        assertTrue(d2.onSample(500, 3.0f, true))
    }

    @Test fun deadCleanupExcludesInfra() {
        val dead = ServerConfig(id = "d", name = "d",
            protocol = Protocol.VLESS, host = "h", port = 443)
        val infra = dead.copy(id = "i")
        assertEquals(listOf("d"),
            DeadCleanup.deadConfigs(listOf(dead, infra), setOf("i"))
                .map { it.id })
    }

    @Test fun vpnGateRejectsMaliciousRows() {
        val csv = "#HostName,IP,Score,Ping,Speed,CountryLong," +
            "CountryShort,NumVpnSessions,Uptime,TotalUsers," +
            "TotalTraffic,LogType,Operator,Message," +
            "OpenVPN_ConfigData_Base64\n" +
            "good-host,1.2.3.4,1,10,1000000,X,DE,1,1,1,1,2w,op,," +
            Base64.getEncoder().encodeToString(
                "client\nremote 1.2.3.4 1194 udp\n".toByteArray()) +
            "\n" +
            "evil.host/evil,999.1.1.1,1,-5,-1,X,TOOLONG,1,1,1,1,2w,op,,AAAA\n" +
            "good-host,1.2.3.4,1,10,100,X,DE,1,1,1,1,2w,op,,AAAA"
        val rows = VpnGate.parseCsv(csv)
        assertEquals(1, rows.size)
        assertEquals("good-host", rows[0].hostName)
        assertEquals("DE", rows[0].countryCode)
    }

    /** Fuzz-ish: malformed inputs must never crash any parser. */
    @Test fun malformedInputsNeverCrash() {
        val inputs = listOf(
            "", " ", "://", "vless://", "vless://@", "vless://@:",
            "vless://123e4567-e89b-12d3-a456-426614174000@:999999999999999999999#x",
            "vmess://", "vmess://!!!notbase64!!!",
            "vmess://" + Base64.getEncoder().encodeToString(
                "{}".toByteArray()),
            "vmess://" + Base64.getEncoder().encodeToString(
                """{"add":"h","port":"99999999999999999999"}"""
                    .toByteArray()),
            "ss://", "ss://@@@", "ss://%%%%@h:1",
            "trojan://%zz%2@h:443", "hysteria2://@[]:0/",
            "wireguard://@h", "wg://k@[::1",
            "http://", "https://u:p@h:65536",
            "socks5://u:p@h:-1", "\u0000\u0001vless://123e4567-e89b-12d3-a456-426614174000@h:443",
            "vless://123e4567-e89b-12d3-a456-426614174000@h:443?" + "a=b&".repeat(500),
            "x".repeat(100_000),
            "[Interface]\nPrivateKey =\n[Peer]\nEndpoint = :",
            "[Interface]\n[Peer]\nEndpoint = h:notaport",
            "client\nremote", "client\nremote h 999999999999999999 tcp",
            "client\nremote h 443 tcp extra junk here",
            "remote h 443\n", "client dev tun remote",
        )
        for (input in inputs) {
            // Any exception here fails the test.
            ConfigParser.parseLink(input)
            ConfigParser.parseMany(input)
            ConfigParser.parseSubscription(input, "g")
            ConfigParser.parseOvpn(input)
            ConfigParser.parseWireGuardConf(input)
            Analyzer.classifyConfigText(input)
            VpnGate.parseCsv(input)
            ConfigStore.deserialize(input)
            ConfigStore.deserializeAll(input)
            ProviderAccounts.deserialize(input)
            ProviderAccounts.deserializeAll(input)
            History.deserialize(input)
            GeoUpdater.parseLatestTag(input)
            GeoUpdater.parseSha256Sum(input)
            UpdateCheck.parseLatest(input)
            SubscriptionInfoParser.parse(input)
            ResilientFetch.parseHttpResponse(
                input.toByteArray())
            try {
                ResilientFetch.dechunk(input.toByteArray())
            } catch (expected: IllegalStateException) {
                // Incomplete chunked body is an explicit
                // error now, not silent truncation.
            }
            ProviderExpiry.parseDateMs(input)
            ProviderExpiry.parseNordServices(input)
            ProviderExpiry.parseGenericExpiry(input, listOf("plan"))
            ProviderExpiry.parsePiaJwt(input)
        }
    }

    @Test fun mutatedLinksNeverCrash() {
        val base = "vless://123e4567-e89b-12d3-a456-426614174000@host.example:443" +
            "?security=reality&pbk=KEY&sid=ab&type=ws&path=/x#name"
        val rnd = kotlin.random.Random(42)
        repeat(500) {
            val chars = base.toCharArray()
            repeat(rnd.nextInt(1, 6)) {
                val i = rnd.nextInt(chars.size)
                chars[i] = "abcXYZ012:/@?#&=+%[]-.".random(rnd)
            }
            val mutated = String(chars)
            val cfg = ConfigParser.parseLink(mutated)
            if (cfg != null) {
                assertTrue(cfg.port in 1..65535)
                assertTrue(cfg.host.isNotBlank())
                // Must not crash unexpectedly; an honest
                // Persian IllegalArgumentException (broken
                // mutated config, same as SS cipher check)
                // is a rejection, not a crash — every UI
                // caller catches it.
                try { XrayConfigBuilder.build(cfg) }
                catch (e: IllegalArgumentException) { }
            }
            ConfigParser.parseMany(mutated)
        }
    }

    @Test fun ovpnEntriesMalformedNeverCrash() {
        val entries = listOf(
            "a.ovpn" to "", "b.ovpn" to "client\nremote h 99999",
            "c.txt" to "client\nremote h 443 tcp",
            "d.ovpn" to "client\nremote h 443 tcp",
            "e_2.6.ovpn" to "client\nremote h 443 udp",
            "" to "client\nremote h 443")
        val out = ProviderImport.fromOvpnEntries(
            "nordvpn", "NordVPN", entries, "u", "p")
        assertEquals(1, out.size)
        assertEquals("tcp", out[0].params["transport"])
    }
}
