package app.kaveh.vpn

import app.kaveh.vpn.core.AppLog
import app.kaveh.vpn.core.BestPicker
import app.kaveh.vpn.core.Diagnostics
import app.kaveh.vpn.core.FailureKind
import app.kaveh.vpn.core.LeakCheckResult
import app.kaveh.vpn.core.Protocol
import app.kaveh.vpn.core.ServerConfig
import app.kaveh.vpn.core.ServerFilter
import app.kaveh.vpn.core.ServerFilters
import app.kaveh.vpn.core.ServerSections
import app.kaveh.vpn.core.SubscriptionRegistry
import app.kaveh.vpn.core.SubscriptionSource
import app.kaveh.vpn.core.TestLevel
import app.kaveh.vpn.core.TestPlan
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** vc302 fix round: All truly all, best alive-no-ms,
 *  registry migration/backoff/cap, classify boundaries,
 *  subscription-group detection, per-source SOCKS/HTTP,
 *  honest leak text. */
class FixRound302Test {
    private fun cfg(id: String, p: Protocol = Protocol.VLESS,
                    group: String = "Manual",
                    ping: Long? = null,
                    alive: Boolean? = null,
                    level: TestLevel = TestLevel.NONE) =
        ServerConfig(id = id, name = id, protocol = p,
            host = "$id.example.com", port = 443,
            group = group, pingMs = ping, alive = alive,
            testLevel = level)

    @Test fun allSectionIgnoresChipSearchStillApplies() {
        val configs = listOf(
            cfg("v1"), cfg("l1", Protocol.L2TP, "PrivateVPN"),
            cfg("k1", Protocol.SOCKS))
        // Null filter = all protocols, never empty.
        assertEquals(3, ServerFilters.apply(configs, null).size)
        assertEquals(ServerFilter.All,
            ServerFilters.resolve(configs, null))
        assertEquals("All",
            ServerFilters.options(configs).first().label)
        val sections = ServerSections.sections(configs,
            ServerFilter.ByProtocol(Protocol.L2TP), "")
        // All = every config (its Test All tests exactly
        // these shown cards); source section chip-filtered.
        assertEquals(listOf("All", "PrivateVPN"),
            sections.map { it.name })
        assertEquals(setOf("v1", "l1", "k1"),
            sections[0].configs.map { it.id }.toSet())
        assertEquals(listOf("l1"),
            sections[1].configs.map { it.id })
        // Search still shrinks All.
        val searched = ServerSections.sections(configs,
            ServerFilter.All, "v1")
        assertEquals(listOf("v1"),
            searched[0].configs.map { it.id })
        // No search match = no sections at all.
        assertTrue(ServerSections.sections(configs,
            ServerFilter.All, "zzzz").isEmpty())
        // Single-pass counts agree with per-chip counts.
        val opts = ServerFilters.options(configs)
        val counts = ServerFilters.counts(configs, opts)
        for (o in opts) assertEquals(
            ServerFilters.count(configs, o), counts[o])
        assertEquals(3, counts[ServerFilter.All])
    }

    @Test fun subscriptionGroupDetectionStrict() {
        val real = SubscriptionSource.groupName(
            "https://panel.example.com/sub?token=x")
        assertTrue(SubscriptionSource.isSubscriptionGroup(real))
        assertTrue(SubscriptionSource
            .isSubscriptionGroup("Subscription · deadbeef"))
        assertTrue(SubscriptionSource
            .isSubscriptionGroup("My Subscription"))
        assertFalse(SubscriptionSource
            .isSubscriptionGroup("SubscriptionXYZ"))
        assertFalse(SubscriptionSource
            .isSubscriptionGroup("Subscription Foo"))
        assertFalse(SubscriptionSource
            .isSubscriptionGroup("Subscription · host · xyz"))
        assertFalse(SubscriptionSource
            .isSubscriptionGroup("Manual"))
        // A manual "SubscriptionXYZ" SOCKS is per-source
        // SOCKS, not a subscription section; a real sub's
        // SOCKS stays in the sub section.
        val sections = ServerSections.sections(listOf(
            cfg("a", Protocol.SOCKS, "SubscriptionXYZ"),
            cfg("b", Protocol.SOCKS, real),
            cfg("c", Protocol.SOCKS, "My Subscription")),
            ServerFilter.ByProtocol(Protocol.SOCKS), "")
        assertEquals(
            listOf("All", "SubscriptionXYZ SOCKS", real,
                "My Subscription"),
            sections.map { it.name })
    }

    @Test fun socksHttpPerSourceChipCountIsSectionSum() {
        val configs = listOf(
            cfg("a", Protocol.SOCKS),
            cfg("b", Protocol.SOCKS, "PrivateVPN"),
            cfg("c", Protocol.SOCKS, "PrivateVPN"),
            cfg("d", Protocol.HTTP, "NordVPN"),
            cfg("e", Protocol.HTTP))
        val socks = ServerSections.sections(configs,
            ServerFilter.ByProtocol(Protocol.SOCKS), "")
        assertEquals(listOf("All", "SOCKS", "PrivateVPN SOCKS"),
            socks.map { it.name })
        assertEquals(
            ServerFilters.count(configs,
                ServerFilter.ByProtocol(Protocol.SOCKS)),
            socks.drop(1).sumOf { it.count })
        val http = ServerSections.sections(configs,
            ServerFilter.ByProtocol(Protocol.HTTP), "")
        assertEquals(listOf("All", "NordVPN HTTP", "HTTP"),
            http.map { it.name })
    }

    @Test fun bestNumericBeforeAliveNoMs() {
        // Proven but unnumbered vs bare numbered: numeric
        // ranks first.
        val provenAlive = cfg("alive", Protocol.SSTP,
            alive = true, level = TestLevel.FULL_CONNECTION)
        val numbered = cfg("num", Protocol.L2TP, ping = 900,
            alive = true, level = TestLevel.HANDSHAKE)
        assertEquals("num", BestPicker.pickBest(
            listOf(provenAlive, numbered))?.id)
        // Alive-no-ms still wins when nothing numbered.
        assertEquals("alive", BestPicker.pickBest(
            listOf(provenAlive))?.id)
    }

    @Test fun freshBestKeyOnlyAndAliveWins() {
        // Same id in two groups: only the fresh copy (by
        // key) may win; the stale twin's lower ping and
        // bare id must not steal it.
        val staleTwin = cfg("shared", ping = 10, alive = true)
        val freshAlive = cfg("shared", group = "PrivateVPN",
            alive = true)
        val best = TestPlan.pickFreshBest(
            listOf(staleTwin, freshAlive),
            setOf(freshAlive.key))
        assertEquals("PrivateVPN", best?.group)
        // Bare id in the fresh set matches nothing.
        assertEquals(null, TestPlan.pickFreshBest(
            listOf(staleTwin), setOf("shared")))
    }

    @Test fun pruneRemovedMigrationKeepsEntry() {
        val url = "HTTPS://PANEL.EXAMPLE.COM:443/sub?token=x"
        val canonical = SubscriptionSource.groupName(url)
        val legacy = SubscriptionSource.legacyGroupName(url)
        val entries = SubscriptionRegistry.upsert(
            emptyList(), url, 1000)
        // Migration save: legacy removed, canonical present
        // -> entry survives.
        assertEquals(1, SubscriptionRegistry.pruneRemoved(
            entries, setOf(legacy), setOf(canonical)).size)
        // Real delete: neither spelling present -> pruned.
        assertEquals(0, SubscriptionRegistry.pruneRemoved(
            entries, setOf(canonical, legacy),
            setOf("Manual")).size)
    }

    @Test fun registryBackoffAndLegacyDecode() {
        var entries = SubscriptionRegistry.upsert(
            emptyList(), "https://a.example.com/sub?t=1", 0)
        // Due long after interval, attempt recorded now:
        // not due again until backoff passes.
        val now = 100 * 3600_000L
        assertEquals(1, SubscriptionRegistry.due(
            entries, now, 6 * 3600_000L).size)
        entries = SubscriptionRegistry.markAttempt(
            entries, entries.map { it.group }.toSet(), now)
        assertTrue(SubscriptionRegistry.due(
            entries, now + 60_000, 6 * 3600_000L).isEmpty())
        assertEquals(1, SubscriptionRegistry.due(
            entries, now + 3600_001L, 6 * 3600_000L).size)
        // Round-trip keeps attempt; 3-field legacy blob
        // still decodes; corrupt line skipped + logged.
        val decoded = SubscriptionRegistry.decode(
            SubscriptionRegistry.encode(entries))
        assertEquals(entries, decoded)
        AppLog.clear()
        val legacyBlob = SubscriptionRegistry.encode(entries)
            .lineSequence().map {
                it.split('\t').take(3).joinToString("\t") }
            .joinToString("\n") + "\ncorrupt\tline"
        val legacyDecoded = SubscriptionRegistry
            .decode(legacyBlob)
        assertEquals(1, legacyDecoded.size)
        assertEquals(0L, legacyDecoded[0].lastAttemptMs)
        assertTrue(AppLog.all().any { "خراب" in it })
    }

    @Test fun registryCapWarnsNotSilent() {
        AppLog.clear()
        var entries = emptyList<SubscriptionRegistry.Entry>()
        for (i in 0..SubscriptionRegistry.MAX_ENTRIES)
            entries = SubscriptionRegistry.upsert(entries,
                "https://h$i.example.com/sub?t=$i", i.toLong())
        assertEquals(SubscriptionRegistry.MAX_ENTRIES,
            entries.size)
        assertTrue(AppLog.all().any { "پره" in it })
    }

    @Test fun classifyNoSubstringFalsePositives() {
        // 403 inside an IP / port is not auth.
        assertEquals(FailureKind.SERVER_NOT_ANSWERING,
            Diagnostics.classifyError(
                "connect 1.2.403.4:443 timeout"))
        assertEquals(FailureKind.UNKNOWN,
            Diagnostics.classifyError("host:14030 no route"))
        assertEquals(FailureKind.UNKNOWN,
            Diagnostics.classifyError("author unknown"))
        // Real codes/keywords still classify.
        assertEquals(FailureKind.AUTH_FAILED,
            Diagnostics.classifyError("HTTP 403 forbidden"))
        assertEquals(FailureKind.AUTH_FAILED,
            Diagnostics.classifyError("auth failed"))
        assertEquals(FailureKind.DNS_FAILED,
            Diagnostics.classifyError("dns resolve failed"))
    }

    @Test fun leakSummaryHonest() {
        val ok = LeakCheckResult("1.2.3.4",
            listOf("1.1.1.1"), false, true)
        assertTrue(ok.summaryFa().contains("ایرانی نیست"))
        assertTrue(ok.summaryFa().contains("DNS جدا تست نشده"))
        val irSplit = LeakCheckResult("5.6.7.8",
            emptyList(), true, true, iranDirectOrSplit = true)
        assertTrue(irSplit.summaryFa().contains("ممکنه عادی باشه"))
        assertFalse(irSplit.summaryFa().contains("نشت داری"))
        val ir = LeakCheckResult("5.6.7.8",
            emptyList(), true, true)
        assertTrue(ir.summaryFa().contains("نشت"))
    }
}
