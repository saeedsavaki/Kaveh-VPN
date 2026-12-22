package app.kaveh.vpn

import app.kaveh.vpn.core.*
import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.util.Base64
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * Deep audit round (UI/flag/VPN Gate/providers/storage/
 * settings): parallax dead zone, saved-state paste cap,
 * shake sanitize, VPN Gate snapshot round-trip, zip-bomb
 * scanned/drained caps, storage decompression cap, merge
 * verdict coherence, account roster dedupe, expiry parsing.
 */
class AuditUiStorageFixTest {

    @Test fun flagParallaxNoDeadZone() {
        // Long scroll pins at the clamp...
        var shift = 0f
        repeat(100) { shift = flagShiftAfterScroll(shift, 50f) }
        assertEquals(36f, shift, 0.001f)
        // ...and reverse scroll moves it immediately (the
        // old accumulated-scroll clamp had a dead zone).
        shift = flagShiftAfterScroll(shift, -50f)
        assertEquals(33.5f, shift, 0.001f)
        repeat(100) { shift = flagShiftAfterScroll(shift, -50f) }
        assertEquals(-36f, shift, 0.001f)
        assertEquals(-33.5f,
            flagShiftAfterScroll(shift, 50f), 0.001f)
        // Corrupt inputs never poison the shift.
        assertEquals(0f, flagShiftAfterScroll(Float.NaN, 10f), 0f)
        assertEquals(0f,
            flagShiftAfterScroll(10f, Float.POSITIVE_INFINITY), 0f)
    }

    @Test fun saveablePasteCap() {
        assertEquals("abc", saveablePasteText("abc"))
        val atCap = "x".repeat(MAX_SAVEABLE_PASTE_CHARS)
        assertEquals(atCap, saveablePasteText(atCap))
        assertEquals("",
            saveablePasteText("x".repeat(MAX_SAVEABLE_PASTE_CHARS + 1)))
        assertEquals("",
            saveablePasteText("x".repeat(200_000)))
    }

    @Test fun shakeSensitivitySanitized() {
        assertEquals(1.8f, sanitizeShakeSensitivity(Float.NaN), 0f)
        assertEquals(1.8f,
            sanitizeShakeSensitivity(Float.POSITIVE_INFINITY), 0f)
        assertEquals(1.2f, sanitizeShakeSensitivity(0.1f), 0f)
        assertEquals(3.0f, sanitizeShakeSensitivity(9f), 0f)
        assertEquals(2.0f, sanitizeShakeSensitivity(2.0f), 0f)
    }

    private fun gateCsv(ping: String, speed: String,
                        sessions: String = "3",
                        users: String = "4"): String {
        val cfg = Base64.getEncoder().encodeToString(
            "client\nproto udp\nremote 1.2.3.4 1194\n"
                .toByteArray(Charsets.UTF_8))
        return "#HostName,IP,Score,Ping,Speed,CountryShort," +
            "NumVpnSessions,TotalUsers," +
            "OpenVPN_ConfigData_Base64\n" +
            "vpn1,1.2.3.4,100,$ping,$speed,JP," +
            "$sessions,$users,$cfg\n"
    }

    @Test fun vpnGateBlankPingSpeedRowsSurvive() {
        // snapshotCsv writes "" for unknown ping; those rows
        // used to vanish on the round-trip.
        val rows = VpnGate.parseCsv(gateCsv("", ""))
        assertEquals(1, rows.size)
        assertNull(rows[0].pingMs)
        assertEquals(0L, rows[0].speedBps)
        // Non-blank garbage still drops the row.
        assertTrue(VpnGate.parseCsv(gateCsv("abc", "10"))
            .isEmpty())
        assertTrue(VpnGate.parseCsv(gateCsv("10", "-5"))
            .isEmpty())
    }

    @Test fun vpnGateSessionsUsersCapped() {
        val rows = VpnGate.parseCsv(gateCsv("10", "1000000",
            sessions = "9223372036854775807",
            users = "-9"))
        assertEquals(1, rows.size)
        assertEquals(100_000_000L, rows[0].sessions)
        assertEquals(0L, rows[0].users)
    }

    @Test fun splitCsvEscapedQuotes() {
        assertEquals(listOf("a", "b\"c", "d"),
            VpnGate.splitCsv("a,\"b\"\"c\",d"))
        assertEquals(listOf("a,b", "c"),
            VpnGate.splitCsv("\"a,b\",c"))
        assertEquals(listOf("a", "b"), VpnGate.splitCsv("a,b"))
    }

    private fun zipOf(
            entries: List<Pair<String, String>>): ByteArray {
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use { zip ->
            for ((name, text) in entries) {
                zip.putNextEntry(ZipEntry(name))
                zip.write(text.toByteArray(Charsets.UTF_8))
                zip.closeEntry()
            }
        }
        return out.toByteArray()
    }

    @Test fun zipScannedEntryCap() {
        val entries = (1..20).map { "junk$it.txt" to "x" } +
            ("real.ovpn" to "client\nremote a 1194\n")
        val capped = ProviderImport.ovpnEntriesFromZip(
            zipOf(entries), maxScannedEntries = 5)
        assertTrue(capped.isEmpty())
        val ok = ProviderImport.ovpnEntriesFromZip(
            zipOf(entries), maxScannedEntries = 100)
        assertEquals(listOf("real.ovpn"), ok.map { it.first })
    }

    @Test fun zipDrainedEntriesCountTowardBudget() {
        // Oversized/skipped entries decompress counted: a
        // bomb of skipped entries stops extraction instead
        // of draining unbounded, and never reaches the tail.
        val zip = zipOf(listOf(
            "big1.ovpn" to "x".repeat(50_000),
            "big2.ovpn" to "x".repeat(50_000),
            "real.ovpn" to "client\nremote a 1194\n"))
        val out = ProviderImport.ovpnEntriesFromZip(
            zip, maxEntryBytes = 1000, maxTotalBytes = 10_000)
        assertTrue(out.isEmpty())
        // Same shape within budget: tail still reached.
        val zip2 = zipOf(listOf(
            "big1.ovpn" to "x".repeat(5_000),
            "real.ovpn" to "client\nremote a 1194\n"))
        val out2 = ProviderImport.ovpnEntriesFromZip(
            zip2, maxEntryBytes = 1000, maxTotalBytes = 100_000)
        assertEquals(listOf("real.ovpn"), out2.map { it.first })
    }

    private fun cfg(id: String = "c1",
                    params: Map<String, String> = emptyMap(),
                    ping: Long? = null) = ServerConfig(
        id = id, name = id, protocol = Protocol.OPENVPN,
        host = "h.example.com", port = 1194,
        params = params, pingMs = ping)

    @Test fun storageDecompressionCap() {
        val packed = ConfigStore.packForStorage(
            listOf(cfg(params = mapOf("k" to "v".repeat(5000)))))
        assertEquals(1,
            ConfigStore.unpackFromStorage(packed).size)
        try {
            ConfigStore.unpackFromStorage(packed,
                maxPlainBytes = 100)
            fail("oversized storage must throw")
        } catch (e: IllegalArgumentException) {
            // expected: caller logs + leaves file untouched
        }
    }

    @Test fun mergeKeepsVerdictTimestampAndCoherence() {
        val old = cfg(params = mapOf(
            "username" to "user", "last_tested_ms" to "12345"),
            ping = 42)
        val incoming = cfg(params = mapOf("username" to "user"))
        val merged = ConfigMerge.merge(
            listOf(old), listOf(incoming)).configs[0]
        assertEquals(42L, merged.pingMs)
        assertEquals("12345", merged.params["last_tested_ms"])

        // Kept error beats kept ping: no stale number on a
        // card whose last verdict was failure.
        val oldFailed = cfg(params = mapOf(
            "username" to "user",
            "test_error" to "Timeout",
            "last_tested_ms" to "999"), ping = 42)
        val mergedFailed = ConfigMerge.merge(
            listOf(oldFailed), listOf(incoming)).configs[0]
        assertNull(mergedFailed.pingMs)
        assertEquals("Timeout",
            mergedFailed.params["test_error"])
        assertEquals("999",
            mergedFailed.params["last_tested_ms"])
    }

    @Test fun accountRosterDedupesStorageLines() {
        val a = ProviderAccount("id1", "pia", "a", "user", "pw")
        val dupId = a.copy(password = "other")
        val dupUser = a.copy(id = "id2", password = "other2")
        val text = ProviderAccounts.serializeAll(
            listOf(a, dupId, dupUser))
        val back = ProviderAccounts.deserializeAll(text)
        assertEquals(1, back.size)
        assertEquals("pw", back[0].password)
        // Blank active values are dropped, not kept as "".
        val active = ProviderAccounts.decodeActive(
            ProviderAccounts.encodeActive(
                mapOf("pia" to "", "nordvpn" to "id9")))
        assertEquals(mapOf("nordvpn" to "id9"), active)
    }

    @Test fun expiryDateRejectsTrailingGarbage() {
        assertTrue(ProviderExpiry.parseDateMs("2027-01-01") > 0)
        assertEquals(0L,
            ProviderExpiry.parseDateMs("2027-01-01junk"))
        assertEquals(0L,
            ProviderExpiry.parseDateMs("2027-13-01"))
        assertTrue(ProviderExpiry.parseDateMs(
            "2027-01-01T00:00:00Z") > 0)
    }

    @Test fun dedupeIgnoresVolatileTestMetadata() {
        // One copy tested (failed), twin untested: same
        // server+credentials, must dedupe to one, keeping
        // the tested-alive copy when pings differ.
        val tested = cfg(params = mapOf(
            "username" to "u", "password" to "p",
            "test_error" to "Timeout",
            "last_tested_ms" to "111"))
        val alive = cfg(id = "c2", params = mapOf(
            "username" to "u", "password" to "p",
            "gate_speed" to "50", "snapshot" to "2026-12-21"),
            ping = 30)
        val (kept, removed) =
            ConfigTools.dedupe(listOf(tested, alive))
        assertEquals(1, removed)
        assertEquals(listOf("c2"), kept.map { it.id })
        // Different password is NOT a duplicate.
        val other = cfg(id = "c3", params = mapOf(
            "username" to "u", "password" to "different"))
        assertEquals(0,
            ConfigTools.dedupe(listOf(alive, other)).second)
    }

    @Test fun serverSearchMultiToken() {
        val c = cfg().copy(name = "Berlin Node", city = "Berlin",
            countryCode = "DE", group = "PrivateVPN",
            host = "de-ber.pvdata.host")
        assertFalse(ServerSearch.matches(c, "berlin l2tp"))
        assertTrue(ServerSearch.matches(c, "berlin openvpn"))
        assertTrue(ServerSearch.matches(c, "DE pvdata"))
        assertTrue(ServerSearch.matches(c, "  "))
        assertFalse(ServerSearch.matches(c, "berlin paris"))
        assertEquals(1,
            ServerSearch.apply(listOf(c), "privatevpn ber").size)
        assertEquals(0,
            ServerSearch.apply(listOf(c), "privatevpn xyz").size)
    }

    @Test fun historyPruneKeepsNewestUnsorted() {
        val now = 100L * 24 * 3600 * 1000
        val points = (0 until 3000).map {
            HistoryPoint(now - it * 1000L, 10, null, "c$it")
        } // newest first (unsorted for takeLast)
        val pruned = History.prune(points, now)
        assertEquals(2000, pruned.size)
        assertEquals(now, pruned.last().epochMs)
        assertEquals(now - 1999_000L, pruned.first().epochMs)
    }

    @Test fun providerOvpnUppercaseExtension() {
        val entries = listOf(
            "TorGuard.Germany.Berlin.OVPN" to
                "client\nproto udp\nremote de.torguard.com 1195\n")
        val configs = ProviderImport.fromOvpnEntries(
            "torguard", "TorGuard", entries, "u", "p")
        assertEquals(1, configs.size)
        assertFalse(configs[0].name.contains("OVPN"))
        assertFalse(configs[0].city.contains("OVPN"))
    }

    @Test fun nordWrappedServicesShape() {
        val json = """{"services":[
            {"name":"NordVPN Basic","expires_at":"2026-01-01"},
            {"name":"NordVPN Plus","expires_at":"2028-06-15"}
        ]}"""
        val info = ProviderExpiry.parseNordServices(json)
        assertEquals(
            ProviderExpiry.parseDateMs("2028-06-15"),
            info.expiryMs)
        assertEquals("NordVPN Plus", info.plan)
        // Bare array shape still works.
        val bare = ProviderExpiry.parseNordServices(
            """[{"name":"NordVPN","expires_at":"2027-03-03"}]""")
        assertEquals(
            ProviderExpiry.parseDateMs("2027-03-03"),
            bare.expiryMs)
    }
}
