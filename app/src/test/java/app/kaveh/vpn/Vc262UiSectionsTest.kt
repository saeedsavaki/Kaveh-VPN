package app.kaveh.vpn

import app.kaveh.vpn.core.Protocol
import app.kaveh.vpn.core.ServerCardBadge
import app.kaveh.vpn.core.ServerConfig
import app.kaveh.vpn.core.ServerFilter
import app.kaveh.vpn.core.ServerSearch
import app.kaveh.vpn.core.ServerSections
import app.kaveh.vpn.core.SubscriptionRegistry
import app.kaveh.vpn.core.SubscriptionSource
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * vc262 deep UI/sectioning round: source sections never
 * split by protocol spelling, every subscription keeps its
 * own stored URL/section, live badge without an invented
 * number, section-name search.
 */
class Vc262UiSectionsTest {
    private fun cfg(id: String, group: String,
                    protocol: Protocol = Protocol.L2TP) =
        ServerConfig(id = id, name = id, protocol = protocol,
            host = "$id.example.com", port = 1701, group = group)

    @Test fun legacyProtocolSpellingsStayOneSourceSection() {
        val configs = listOf(
            cfg("a", "PrivateVPN"),
            cfg("b", "PrivateVPN L2TP"),
            cfg("c", "PrivateVPN_L2TP"),
            cfg("d", "PrivateVPN (L2TP)"),
            cfg("e", "PrivateVPN L2TP OpenVPN"),
            cfg("f", "privatevpn"),
            cfg("g", "PrivateVPN: L2TP"))
        val sections = ServerSections.sections(configs,
            ServerFilter.ByProtocol(Protocol.L2TP), "")
        assertEquals(listOf("All", "PrivateVPN"),
            sections.map { it.name })
        assertEquals(7, sections[1].count)
        // Canonical casing even when lowercase came first.
        val lowerFirst = ServerSections.sections(
            listOf(cfg("x", "privatevpn"), cfg("y", "PrivateVPN")),
            ServerFilter.ByProtocol(Protocol.L2TP), "")
        assertEquals(listOf("All", "PrivateVPN"),
            lowerFirst.map { it.name })
    }

    @Test fun sameSubscriptionTypedDifferentlyIsOneSection() {
        val a = SubscriptionSource.groupName(
            "https://panel.example.com/sub?token=aaa")
        // Scheme/host case + explicit default port: same sub.
        assertEquals(a, SubscriptionSource.groupName(
            "HTTPS://PANEL.EXAMPLE.COM:443/sub?token=aaa"))
        assertEquals(a, SubscriptionSource.groupName(
            "  https://panel.example.com/sub?token=aaa "))
        // Different token (case-sensitive) / scheme: other sub.
        assertNotEquals(a, SubscriptionSource.groupName(
            "https://panel.example.com/sub?token=AAA"))
        assertNotEquals(a, SubscriptionSource.groupName(
            "http://panel.example.com/sub?token=aaa"))
        // Non-default port is a different endpoint.
        assertNotEquals(a, SubscriptionSource.groupName(
            "https://panel.example.com:8443/sub?token=aaa"))
    }

    @Test fun reimportMigratesLegacyGroupSpelling() {
        val url = "HTTPS://PANEL.EXAMPLE.COM:443/sub?token=aaa"
        val group = SubscriptionSource.groupName(url)
        val legacy = SubscriptionSource.legacyGroupName(url)
        assertNotEquals(group, legacy)
        val existing = listOf(
            cfg("old", legacy, Protocol.VLESS),
            cfg("keep", "Manual", Protocol.VLESS))
        val fresh = listOf(cfg("new", group, Protocol.VLESS))
        val result = SubscriptionSource.replace(
            existing, fresh, group, aliases = setOf(legacy))
        assertEquals(setOf("new", "keep"),
            result.configs.map { it.id }.toSet())
        assertTrue(result.configs.none { it.group == legacy })
    }

    @Test fun registryKeepsEverySubscription() {
        val a = "https://a.example.com/sub?token=1"
        val b = "https://b.example.com/sub?token=2"
        var entries = SubscriptionRegistry.upsert(
            emptyList(), a, 1000)
        entries = SubscriptionRegistry.upsert(entries, b, 2000)
        // Importing B did not forget A.
        assertEquals(2, entries.size)
        // Refreshing A keeps B's timestamp.
        entries = SubscriptionRegistry.upsert(entries, a, 3000)
        assertEquals(2000, entries.first {
            it.url == b }.updatedMs)
        // Round-trip + corrupt lines skipped.
        val decoded = SubscriptionRegistry.decode(
            SubscriptionRegistry.encode(entries) +
                "\njunk\tline\n\t\t")
        assertEquals(entries.toSet(), decoded.toSet())
        // Due is per entry.
        val due = SubscriptionRegistry.due(
            entries, nowMs = 9_000, intervalMs = 6_500)
        assertEquals(listOf(b), due.map { it.url })
        // Deleting B's section prunes only B (no resurrection).
        val pruned = SubscriptionRegistry.pruneRemoved(
            entries,
            setOf(SubscriptionSource.groupName(b)))
        assertEquals(listOf(a), pruned.map { it.url })
    }

    @Test fun liveBadgeWithoutInventedNumber() {
        val now = 1_700_000_000_000L
        // aliveNoMs verdict: alive=true, pingMs=null, fresh.
        val aliveNoMs = cfg("x", "Manual").copy(
            pingMs = null, alive = true,
            params = mapOf(
                "last_tested_ms" to (now - 60_000).toString()))
        assertEquals(ServerCardBadge.State.Live(null),
            ServerCardBadge.state(aliveNoMs, now))
        assertTrue(ServerCardBadge.freshRemainingMs(
            aliveNoMs, now) > 0)
        // Same verdict stale: no live badge.
        val stale = aliveNoMs.copy(params = mapOf(
            "last_tested_ms" to (now - 3600_000).toString()))
        assertEquals(ServerCardBadge.State.StalePing(null),
            ServerCardBadge.state(stale, now))
        assertEquals(0, ServerCardBadge.freshRemainingMs(
            stale, now))
        // Zero ping is not a number either.
        val zero = aliveNoMs.copy(pingMs = 0)
        assertEquals(ServerCardBadge.State.Live(null),
            ServerCardBadge.state(zero, now))
        // Error still wins over alive.
        val err = aliveNoMs.copy(params =
            aliveNoMs.params + ("test_error" to "Timeout"))
        assertEquals(ServerCardBadge.State.Error("Timeout"),
            ServerCardBadge.state(err, now))
    }

    @Test fun searchByShownSectionName() {
        // Cards rendering under "Manual" are findable by it
        // however their legacy group was spelled.
        for (group in listOf("Clipboard", "QR", "", "L2TP")) {
            assertTrue(group,
                ServerSearch.matches(cfg("m", group), "Manual"))
        }
        assertTrue(ServerSearch.matches(
            cfg("p", "PrivateVPN L2TP"), "PrivateVPN"))
    }
}
