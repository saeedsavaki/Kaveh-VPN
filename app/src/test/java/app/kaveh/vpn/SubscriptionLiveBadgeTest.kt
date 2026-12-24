package app.kaveh.vpn

import app.kaveh.vpn.core.Protocol
import app.kaveh.vpn.core.ServerCardBadge
import app.kaveh.vpn.core.ServerConfig
import app.kaveh.vpn.core.ServerFilter
import app.kaveh.vpn.core.ServerSections
import app.kaveh.vpn.core.SubscriptionSource
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Saeid 2026-12-23, UI/sectioning round:
 * 1) every subscription its own section; subscriptions
 *    never mix or delete each other;
 * 2) sections by source/subscription, one level, never
 *    per server/protocol; an added L2TP is not two sections;
 * 5) live badge only on a fresh real ping.
 */
class SubscriptionLiveBadgeTest {
    private fun cfg(id: String, group: String,
                    protocol: Protocol = Protocol.VLESS) =
        ServerConfig(id = id, name = id, protocol = protocol,
            host = "$id.example.com", port = 443, group = group)

    @Test fun sameHostSubscriptionsGetDifferentSections() {
        val a = SubscriptionSource.groupName(
            "https://panel.example.com/sub?token=aaa")
        val b = SubscriptionSource.groupName(
            "https://panel.example.com/sub?token=bbb")
        assertNotEquals(a, b)
        // Same URL, same section (stable identity).
        assertEquals(a, SubscriptionSource.groupName(
            "  https://panel.example.com/sub?token=aaa "))
        // Different path / fragment token / host: different.
        assertNotEquals(a, SubscriptionSource.groupName(
            "https://panel.example.com/other?token=aaa"))
        assertNotEquals(a, SubscriptionSource.groupName(
            "https://panel.example.com/sub?token=aaa#zzz"))
        assertNotEquals(a, SubscriptionSource.groupName(
            "https://other.example.com/sub?token=aaa"))

        val configs = listOf(
            cfg("a1", a), cfg("a2", a),
            cfg("b1", b), cfg("b2", b), cfg("b3", b))
        val sections = ServerSections.sections(configs,
            ServerFilter.ByProtocol(Protocol.VLESS), "")
        assertEquals(listOf("All", a, b),
            sections.map { it.name })
        assertEquals(listOf(5, 2, 3),
            sections.map { it.count })
        assertEquals(listOf("a1", "a2"),
            sections[1].configs.map { it.id })
        assertEquals(listOf("b1", "b2", "b3"),
            sections[2].configs.map { it.id })
    }

    @Test fun reimportingOneSubNeverDeletesAnother() {
        val a = SubscriptionSource.groupName(
            "https://panel.example.com/sub?token=aaa")
        val b = SubscriptionSource.groupName(
            "https://panel.example.com/sub?token=bbb")
        // Same server id in both subs + a manual copy: three
        // distinct configs, none may steal/delete another.
        val existing = listOf(
            cfg("shared", a), cfg("a-old", a),
            cfg("shared", b), cfg("b1", b),
            cfg("shared", "Manual"),
            cfg("pv1", "PrivateVPN", Protocol.L2TP))
        // Sub A refresh: a-old removed by provider, a-new in.
        val fresh = listOf(cfg("shared", a), cfg("a-new", a))
        val result = SubscriptionSource.replace(existing, fresh, a)
        val byGroup = result.configs.groupBy { it.group }
            .mapValues { (_, v) -> v.map { it.id }.toSet() }
        assertEquals(setOf("shared", "a-new"), byGroup[a])
        assertEquals(setOf("shared", "b1"), byGroup[b])
        assertEquals(setOf("shared"), byGroup["Manual"])
        assertEquals(setOf("pv1"), byGroup["PrivateVPN"])
        assertEquals(6, result.configs.size)
    }

    @Test fun addedL2tpIsOneManualSectionNotTwo() {
        // L2TP added via form (Manual), legacy clipboard/QR
        // groups, blank group and a legacy protocol-only
        // group: all one user-added source. Provider L2TP
        // with/without the protocol glued to its name and a
        // case variant: one PrivateVPN section. Many servers
        // never become many sections.
        val configs = listOf(
            cfg("m1", "Manual", Protocol.L2TP),
            cfg("m2", "Clipboard", Protocol.L2TP),
            cfg("m3", "QR", Protocol.L2TP),
            cfg("m4", "", Protocol.L2TP),
            cfg("m5", "L2TP", Protocol.L2TP),
            cfg("p1", "PrivateVPN", Protocol.L2TP),
            cfg("p2", "PrivateVPN L2TP", Protocol.L2TP),
            cfg("p3", "privatevpn", Protocol.L2TP),
            cfg("p4", " PrivateVPN  ", Protocol.L2TP))
        val sections = ServerSections.sections(configs,
            ServerFilter.ByProtocol(Protocol.L2TP), "")
        assertEquals(listOf("All", "Manual", "PrivateVPN"),
            sections.map { it.name })
        assertEquals(listOf(9, 5, 4),
            sections.map { it.count })
    }

    @Test fun oneSubscriptionOneSectionAcrossProtocols() {
        val sub = SubscriptionSource.groupName(
            "https://panel.example.com/sub?token=aaa")
        val configs = listOf(
            cfg("v1", sub, Protocol.VLESS),
            cfg("v2", sub, Protocol.VLESS),
            cfg("s1", sub, Protocol.SHADOWSOCKS),
            cfg("l1", sub, Protocol.L2TP))
        for ((protocol, count) in listOf(
                Protocol.VLESS to 2,
                Protocol.SHADOWSOCKS to 1,
                Protocol.L2TP to 1)) {
            val sections = ServerSections.sections(configs,
                ServerFilter.ByProtocol(protocol), "")
            // All first with EVERY config (chip ignored),
            // then the subscription section chip-filtered
            // to that protocol.
            assertEquals(listOf("All", sub),
                sections.map { it.name })
            assertEquals(4, sections[0].count)
            assertEquals(count, sections[1].count)
            assertTrue(sections[1].configs.all {
                it.protocol == protocol })
        }
    }

    @Test fun liveBadgeOnlyOnFreshRealPing() {
        val now = 1_700_000_000_000L
        fun card(ping: Long?, testedAt: Long?,
                 error: String? = null) = cfg("x", "Manual")
            .copy(pingMs = ping, params = buildMap {
                if (testedAt != null)
                    put("last_tested_ms", testedAt.toString())
                if (error != null) put("test_error", error)
            })
        // Fresh successful test: live, number = that ping.
        assertEquals(ServerCardBadge.State.Live(123),
            ServerCardBadge.state(card(123, now - 60_000), now))
        // Stale ping: number kept, no live badge.
        assertEquals(ServerCardBadge.State.StalePing(123),
            ServerCardBadge.state(
                card(123, now - 2 * 3600_000), now))
        // Ping with no test timestamp is not proof of life.
        assertEquals(ServerCardBadge.State.StalePing(123),
            ServerCardBadge.state(card(123, null), now))
        // A later error kills the badge even with a ping.
        assertEquals(ServerCardBadge.State.Error("Timeout"),
            ServerCardBadge.state(
                card(123, now - 60_000, "Timeout"), now))
        assertEquals(ServerCardBadge.State.Error("Rejected"),
            ServerCardBadge.state(
                card(null, now - 60_000, "Rejected"), now))
        // Untested / zero ping: no number, no badge.
        assertEquals(ServerCardBadge.State.Untested,
            ServerCardBadge.state(card(null, null), now))
        assertEquals(ServerCardBadge.State.Untested,
            ServerCardBadge.state(card(0, now - 60_000), now))
    }
}
