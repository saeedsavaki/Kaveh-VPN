package app.kaveh.vpn

import app.kaveh.vpn.core.*
import app.kaveh.vpn.update.*
import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.Base64
import java.util.zip.GZIPOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/** Regression tests for the deep-fix round (store/log/fetch/
 *  vpngate/geo/providers/delta). */
class DeepFixStoreTest {

    private fun cfg(id: String = "c1", group: String = "Manual",
                    host: String = "h.example", ping: Long? = null,
                    raw: String = "",
                    params: Map<String, String> = emptyMap(),
                    protocol: Protocol = Protocol.L2TP,
                    speed: Double? = null) = ServerConfig(
        id = id, name = id, protocol = protocol, host = host,
        port = 500, group = group, raw = raw, params = params,
        pingMs = ping, speedMbps = speed)

    // 1: same id, different group survives restart round-trip.
    @Test fun storeKeepsSameIdDifferentGroup() {
        val list = listOf(cfg(group = "Manual"),
            cfg(group = "Sub"))
        val back = ConfigStore.deserializeAll(
            ConfigStore.serializeAll(list))
        assertEquals(2, back.size)
        assertEquals(setOf("Manual", "Sub"),
            back.map { it.group }.toSet())
    }

    // 11: credential change clears speed; multiline raw
    // credential after '#' counts as dial change.
    @Test fun mergeClearsSpeedOnCredentialChange() {
        val old = cfg(ping = 50, speed = 90.0,
            raw = "client\nremote h 1194\n# comment\nauth-user-pass\nuser1\npass1",
            protocol = Protocol.OPENVPN)
        val new = old.copy(pingMs = null, speedMbps = null,
            raw = old.raw.replace("pass1", "pass2"))
        val merged = ConfigMerge.merge(listOf(old),
            listOf(new)).configs.single()
        assertNull(merged.pingMs)
        assertNull(merged.speedMbps)
    }

    // 3: JSON-quoted + widened secret keys, Digest/Cookie,
    // PEM block, maskHost, entry truncation.
    @Test fun appLogSanitizeWidened() {
        val cases = listOf(
            """{"password":"hunter2"}""" to "hunter2",
            """{"apiKey": "key-123"}""" to "key-123",
            "pass=abc123" to "abc123",
            "pwd: abc123" to "abc123",
            "private-key=abc123" to "abc123",
            "Cookie: session=abc123; theme=dark" to "abc123",
            "Authorization: Digest username=\"u1\", " +
                "response=\"deadbeef\"" to "deadbeef",
            "-----BEGIN PRIVATE KEY-----\nabc123\n" +
                "-----END PRIVATE KEY-----" to "abc123",
        )
        for ((input, secret) in cases)
            assertFalse("$input leaked",
                AppLog.sanitize(input).contains(secret))
        assertEquals("203.•••.•••.•••",
            AppLog.maskHost("203.0.113.7"))
        AppLog.clear()
        AppLog.add("x".repeat(5000))
        assertTrue(AppLog.all().single().length <=
            AppLog.MAX_ENTRY_CHARS + 16)
        AppLog.clear()
    }

    // 14: AAD context binding + legacy fallback.
    @Test fun secureBoxAadContext() {
        val key = ByteArray(32) { it.toByte() }
        val enc = SecureBox.encryptText("secret", key,
            SecureBox.CONFIGS_CONTEXT)
        assertEquals("secret", SecureBox.decryptTextOrLegacy(
            enc, key, SecureBox.CONFIGS_CONTEXT))
        assertNull(SecureBox.decryptTextOrLegacy(
            enc, key, SecureBox.DEFAULT_CONTEXT))
        // Legacy no-AAD ciphertext still decrypts.
        val legacy = SecureBox.encryptText("old", key, "")
        assertEquals("old", SecureBox.decryptTextOrLegacy(
            legacy, key, SecureBox.CONFIGS_CONTEXT))
    }

    // 2/5/13: numeric IP forms, public checks, DoH parse,
    // percent-decode.
    @Test fun ssrfHelpers() {
        assertEquals("127.0.0.1",
            ResilientFetch.parseNumericIpv4("2130706433"))
        assertEquals("127.0.0.1",
            ResilientFetch.parseNumericIpv4("0x7f000001"))
        assertEquals("127.0.0.1",
            ResilientFetch.parseNumericIpv4("0177.0.0.1"))
        assertNull(ResilientFetch.parseNumericIpv4("example.com"))
        assertFalse(ResilientFetch.isPublicIpv4("100.64.1.1"))
        assertFalse(ResilientFetch.isPublicIpv6("::1"))
        assertFalse(ResilientFetch.isPublicIpv6("fe80::1"))
        assertFalse(ResilientFetch.isPublicIpv6("fd00::1"))
        assertFalse(ResilientFetch.isPublicIpv6("2001:db8::1"))
        assertFalse(ResilientFetch.isPublicIpv6(
            "::ffff:127.0.0.1"))
        assertTrue(ResilientFetch.isPublicIpv6(
            "2606:4700:4700::1111"))
        assertEquals("p+ss word",
            ResilientFetch.percentDecode("p%2Bss%20word"))
        assertEquals("a+b",
            ResilientFetch.percentDecode("a+b"))
    }

    @Test fun dohAnswerTypeAndName() {
        val json = """{"Question":[{"name":"x.com","type":1}],
            "Answer":[
              {"name":"x.com.","type":5,"data":"alias.example."},
              {"name":"alias.example.","type":1,"data":"1.2.3.4"},
              {"name":"evil.example.","type":1,"data":"5.6.7.8"},
              {"name":"x.com.","type":16,"data":"9.9.9.9"}],
            "Authority":[{"name":"x.com","type":1,
              "data":"8.8.8.8"}]}"""
        assertEquals(listOf("1.2.3.4"),
            ResilientFetch.parseDohAnswers(json, "x.com"))
        assertEquals(emptyList<String>(),
            ResilientFetch.parseDohAnswers(
                """{"data":"1.2.3.4"}""", "x.com"))
    }

    // 13: chunked trailers / negative size / dup CL.
    @Test fun httpParserEdges() {
        val trailer = ("HTTP/1.1 200 OK\r\n" +
            "Transfer-Encoding: chunked\r\n\r\n" +
            "5\r\nhello\r\n0\r\nX-T: 1\r\n\r\n")
            .toByteArray()
        assertTrue(ResilientFetch.isCompleteResponse(trailer))
        assertEquals("hello",
            ResilientFetch.parseHttpResponse(trailer).text())
        assertFalse(ResilientFetch.chunkedComplete(
            "5\r\nhello\r\n".toByteArray()))
        try {
            ResilientFetch.dechunk("-1\r\nx\r\n".toByteArray())
            fail("negative chunk accepted")
        } catch (expected: IllegalStateException) { }
        val dupCl = ("HTTP/1.1 200 OK\r\n" +
            "Content-Length: 5\r\nContent-Length: 6\r\n\r\n" +
            "hello!").toByteArray()
        assertFalse(ResilientFetch.parseHttpResponse(dupCl).ok)
        val negCl = ("HTTP/1.1 200 OK\r\n" +
            "Content-Length: -5\r\n\r\nhello").toByteArray()
        assertFalse(ResilientFetch.parseHttpResponse(negCl).ok)
    }

    // 4: VPN Gate private IP dropped, ping 0 unknown,
    // JP rows beyond first 1000 kept.
    @Test fun vpnGatePublicIpAndFilterCap() {
        val profile = Base64.getEncoder().encodeToString(
            "client\nremote 1.2.3.4 1194\n".toByteArray())
        fun row(host: String, ip: String, cc: String,
                ping: String = "20") =
            "$host,$ip,100,$ping,1000000,X,$cc,$profile"
        val header = "#HostName,IP,Score,Ping,Speed," +
            "CountryLong,CountryShort,OpenVPN_ConfigData_Base64"
        val rows = VpnGate.parseCsv(header + "\n" + listOf(
            row("good-jp", "1.2.3.4", "JP", ping = "0"),
            row("lan-jp", "192.168.1.1", "JP"),
            row("loop-jp", "127.0.0.1", "JP"),
            row("cgnat-jp", "100.64.0.9", "JP"),
        ).joinToString("\n"))
        assertEquals(listOf("good-jp"), rows.map { it.hostName })
        assertNull(rows[0].pingMs)
        val many = (1..1100).map {
            row("de-$it", "1.2.3.4", "DE") } +
            row("late-jp", "5.6.7.8", "JP")
        val parsed = VpnGate.parseCsv(
            header + "\n" + many.joinToString("\n"))
        assertTrue(parsed.any { it.hostName == "late-jp" })
    }

    // 12: garbage gzip does not replace snapshot/catalog.
    @Test fun snapshotGarbageRejected() {
        fun gz(text: String): ByteArray {
            val out = ByteArrayOutputStream()
            GZIPOutputStream(out).use {
                it.write(text.toByteArray()) }
            return out.toByteArray()
        }
        val before = VpnGate.snapshotRows()
        VpnGate.initFromAsset(gz("not a snapshot"))
        assertEquals(before, VpnGate.snapshotRows())
        val countsBefore = ProviderCatalog.bundledCounts()
        ProviderCatalog.initFromAsset(gz("[pia]\nx"))
        assertEquals(countsBefore,
            ProviderCatalog.bundledCounts())
        assertFalse(ProviderCatalog.isStructurallyValid(
            ProviderCatalog.parseCatalogText("garbage")))
    }

    // 8: sha256 filename binding + tag compare.
    @Test fun geoSumBindingAndTags() {
        val hash = "a".repeat(64)
        assertEquals(hash, GeoUpdater.parseSha256Sum(
            "$hash  geoip.dat", "geoip.dat"))
        assertNull(GeoUpdater.parseSha256Sum(
            "$hash  geosite.dat", "geoip.dat"))
        assertEquals(hash, GeoUpdater.parseSha256Sum(
            hash, "geoip.dat"))
        assertTrue(GeoUpdater.compareTags(
            "2026.10", "2026.9") > 0)
        assertTrue(GeoUpdater.compareTags("v10", "v9") > 0)
        assertEquals(0, GeoUpdater.compareTags("5", "5"))
    }

    // 9: zip truncation surfaced, PrivateVPN cap.
    @Test fun zipTruncationFlag() {
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use { zip ->
            for (i in 1..5) {
                zip.putNextEntry(ZipEntry("s$i.ovpn"))
                zip.write("client\nremote h 1194\n"
                    .toByteArray())
                zip.closeEntry()
            }
        }
        val report = ProviderImport
            .ovpnEntriesFromZipWithReport(out.toByteArray(),
                limit = 2)
        assertEquals(2, report.entries.size)
        assertTrue(report.truncated)
        assertTrue(ProviderImport
            .ovpnEntriesFromZipWithReport(
                "not a zip".toByteArray()).truncated)
        val html = (0..999).joinToString(" ") {
            "de-%03d.pvdata.host".format(it % 1000) }
        assertTrue(ProviderImport.privateVpnFromHtml(
            html, "u", "p").size <= 500 * 4)
    }

    // 10: structural expiry, due_date ignored, Nord status
    // + numeric expiry.
    @Test fun providerExpiryStructural() {
        val nested = """{"trial":{"expires_at":"2020-01-01"},
            "subscription":{"expires_at":"2030-01-01",
            "plan":"Pro"}}"""
        val info = ProviderExpiry.parseGenericExpiry(
            nested, listOf("plan"))
        assertEquals(ProviderExpiry.parseDateMs("2030-01-01"),
            info.expiryMs)
        assertEquals("Pro", info.plan)
        val dueOnly = """{"due_date":"2030-01-01",
            "next_due_date":"2030-01-01"}"""
        assertEquals(0L, ProviderExpiry.parseGenericExpiry(
            dueOnly, emptyList()).expiryMs)
        val nord = """[
            {"expires_at":1893456000,"status":"cancelled",
             "service":{"name":"NordVPN Plus"}},
            {"expires_at":"2028-01-01 00:00:00",
             "status":"active",
             "service":{"name":"NordVPN Basic"}}]"""
        val n = ProviderExpiry.parseNordServices(nord)
        assertEquals(ProviderExpiry.parseDateMs(
            "2028-01-01 00:00:00"), n.expiryMs)
        assertEquals("NordVPN Basic", n.plan)
    }

    // 15: remainingDays final day, username case, id
    // uniqueness, raw-only creds.
    @Test fun providerAccountsFixes() {
        val day = 86_400_000L
        val acc = ProviderAccount("a", "pia", "a", "u", "p",
            expiryMs = 10 * day)
        assertEquals(0L, acc.remainingDays(10 * day + day / 2))
        assertEquals(1L, acc.remainingDays(10 * day - day / 2))
        var (accounts, active) = ProviderAccounts.upsert(
            emptyList(), emptyMap(), "pia", "",
            "Alice@x.com", "p1", 1000)
        val r = ProviderAccounts.upsert(accounts, active,
            "pia", "", "alice@x.com", "p2", 1000)
        assertEquals(1, r.first.size)
        assertEquals("p2", r.first[0].password)
        val ids = (1..50).map {
            ProviderAccounts.upsert(emptyList(), emptyMap(),
                "pia", "", "u$it", "p", 1000).first[0].id }
        assertEquals(50, ids.toSet().size)
        val rawOnly = cfg(group = "PIA",
            raw = "vless://olduser:oldpass@h.example:443#x",
            params = mapOf("provider_id" to "pia"),
            protocol = Protocol.VLESS, ping = 40)
        val (next, changed) = ProviderAccounts.applyToConfigs(
            listOf(rawOnly), "PIA",
            ProviderAccount("b", "pia", "b", "new@x", "p+2"))
        assertEquals(1, changed)
        assertTrue(next[0].raw.contains("new%40x:p%2B2@"))
        assertNull(next[0].pingMs)
    }

    // 16: credential-blind collapse + transport classify.
    @Test fun protocolSelectionFixes() {
        val a = cfg(id = "a", protocol = Protocol.SOCKS,
            params = mapOf("username" to "u1",
                "password" to "p1"))
        val b = cfg(id = "b", protocol = Protocol.SOCKS,
            params = mapOf("username" to "u2",
                "password" to "p2"))
        assertEquals(2, ProviderProtocolSelection.filter(
            listOf(a, b),
            setOf(ProviderProtocolChoice.SOCKS5)).size)
        val tls = cfg(protocol = Protocol.OPENVPN,
            params = mapOf("transport" to "tls"))
        assertFalse(ProviderProtocolChoice.OPENVPN_UDP
            .matches(tls))
        val tcpClient = cfg(protocol = Protocol.OPENVPN,
            params = mapOf("transport" to "tcp-client"))
        assertTrue(ProviderProtocolChoice.OPENVPN_TCP
            .matches(tcpClient))
        val udp4 = cfg(protocol = Protocol.OPENVPN,
            params = mapOf("transport" to "udp4"))
        assertTrue(ProviderProtocolChoice.OPENVPN_UDP
            .matches(udp4))
    }

    // 17: history windows, dedupe fresher/dead, sort dead,
    // Persian search + country name.
    @Test fun historyToolsSearch() {
        val day = 1_700_000_000_000L
        val pts = listOf(
            HistoryPoint(day + 3600_000, 10, 50.0, "Berlin"),
            HistoryPoint(day + 25 * 3600_000, 10, 60.0, "Berlin"))
        assertEquals(1, History.today(pts, day).size)
        val now = day
        val pruned = History.prune(listOf(
            HistoryPoint(now + 3600_000, 1, 1.0, "A"),
            HistoryPoint(now + 365L * 86_400_000, 1, 1.0, "B"),
            HistoryPoint(now - 1000, 1, 1.0, "C")), now)
        assertEquals(listOf("C", "A"), pruned.map { it.city })
        val winPts = (0..2).map {
            HistoryPoint(day + it * 3600_000L, 10, 90.0, "A") } +
            (18..20).map {
                HistoryPoint(day + it * 3600_000L, 10, 10.0, "A") }
        val win = History.bestWorstWindow(winPts, day)!!
        assertEquals(0..2, win.first)
        assertEquals(18..20, win.second)

        val alive = cfg(id = "alive", ping = 30,
            params = mapOf("username" to "u",
                "password" to "p",
                "last_tested_ms" to "1000"))
        val deadFresh = cfg(id = "dead", ping = null,
            params = mapOf("username" to "u",
                "password" to "p", "test_error" to "Timeout",
                "last_tested_ms" to
                    (1000 + 2 * 86_400_000L).toString()))
        assertEquals(listOf("dead"), ConfigTools.dedupe(
            listOf(alive, deadFresh)).first.map { it.id })
        val deadPing = cfg(id = "deadping", ping = 10,
            params = mapOf("test_error" to "Timeout"))
        val untested = cfg(id = "untested", ping = null)
        assertEquals(listOf("alive", "untested", "deadping"),
            ConfigTools.sortByPing(
                listOf(deadPing, untested, alive))
                .map { it.id })

        val fa = cfg(id = "fa").copy(name = "سرور یک",
            city = "برلین", countryCode = "DE")
        // Arabic ي/ك spelling of the query still matches.
        assertTrue(ServerSearch.matches(fa, "سرور يك"))
        assertTrue(ServerSearch.matches(fa, "germany"))
        assertTrue(ServerSearch.matches(fa, "آلمان"))
        assertTrue(ServerSearch.matches(fa, "برلین"))
    }

    // 7: delta expiry required, highest-seen, URL port,
    // MiniJson strict, candidate binding.
    @Test fun deltaLogicFixes() {
        val now = 1_800_000_000L
        fun manifest(expires: Long, vc: Long = 162) =
            UpdateManifest(1, "app.kaveh.vpn", vc, "0.3",
                expires, "b".repeat(64),
                mapOf("arm64-v8a" to VariantArtifacts(
                    Artifact("https://github.com/x.apk",
                        25_000_000, "c".repeat(64)),
                    emptyList())))
        val installed = InstalledApp("app.kaveh.vpn", 152,
            "arm64-v8a", "a".repeat(64), "b".repeat(64))
        assertTrue(DeltaUpdateLogic.decide(
            manifest(0), installed, now)
            is UpdatePlan.Reject)
        assertTrue(DeltaUpdateLogic.decide(
            manifest(now + 86400), installed, now)
            is UpdatePlan.UseFull)
        assertTrue(DeltaUpdateLogic.decide(
            manifest(now + 86400, vc = 250), installed, now,
            highestSeenVersionCode = 300)
            is UpdatePlan.Reject)
        assertNull(DeltaUpdateLogic.httpsHostOf(
            "https://github.com:8443/x.apk"))
        assertEquals("github.com", DeltaUpdateLogic
            .httpsHostOf("https://github.com:443/x.apk"))
        assertNull(MiniJsonParser.parse("""{"a":1,}"""))
        assertNull(MiniJsonParser.parse("""[1,2,]"""))
        assertNull(MiniJsonParser.parse("""{"a":1,"a":2}"""))
        assertNull(MiniJsonParser.parse(
            "[".repeat(200) + "]".repeat(200)))
        assertNull(MiniJsonParser.parse("""{"a":01}"""))
        assertNotNull(MiniJsonParser.parse(
            """{"a":[1,null,true,"x"]}"""))
        // Candidate binding: wrong pkg/vc fails even with
        // matching hash+signer.
        val tmp = File.createTempFile("cand", ".apk")
        try {
            tmp.writeBytes(byteArrayOf(1, 2, 3))
            val art = Artifact("https://github.com/x.apk",
                3, Hashing.sha256Hex(tmp))
            assertTrue(DeltaUpdateLogic
                .candidateReadyToInstall(tmp, art,
                    "b".repeat(64), installed,
                    candidatePackageName = "app.kaveh.vpn",
                    candidateVersionCode = 162,
                    manifestVersionCode = 162))
            assertFalse(DeltaUpdateLogic
                .candidateReadyToInstall(tmp, art,
                    "b".repeat(64), installed,
                    candidatePackageName = "evil.app",
                    candidateVersionCode = 162,
                    manifestVersionCode = 162))
            assertFalse(DeltaUpdateLogic
                .candidateReadyToInstall(tmp, art,
                    "b".repeat(64), installed,
                    candidatePackageName = "app.kaveh.vpn",
                    candidateVersionCode = 151,
                    manifestVersionCode = 162))
        } finally { tmp.delete() }
    }
}
