package app.kaveh.vpn

import app.kaveh.vpn.core.Protocol
import app.kaveh.vpn.core.ServerConfig
import app.kaveh.vpn.core.ServerFilter
import app.kaveh.vpn.core.ServerFilters
import app.kaveh.vpn.core.ServerSections
import app.kaveh.vpn.core.SubscriptionRegistry
import app.kaveh.vpn.core.SubscriptionSource
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Saeid 2026-12-24: subscription split into Hysteria2 /
 * Shadowsocks chips; «کانفیگای vmess vless shadow hy2
 * و ... بجز ساکس و http دیگه بخش بندی نکن» + exception:
 * Xray configs inside a subscription go in that sub's
 * section together. All section back. Subscription
 * management delete prunes only that sub.
 */
class GroupingSubsFixTest {
    private fun cfg(id: String, p: Protocol,
                    group: String = "Manual") = ServerConfig(
        id = id, name = id, protocol = p,
        host = "$id.example.com", port = 443, group = group)

    @Test fun xrayFamilyOneChipSocksHttpSeparate() {
        val configs = listOf(
            cfg("h1", Protocol.HYSTERIA2),
            cfg("h2", Protocol.HYSTERIA2),
            cfg("s1", Protocol.SHADOWSOCKS),
            cfg("s2", Protocol.SHADOWSOCKS),
            cfg("s3", Protocol.SHADOWSOCKS),
            cfg("v1", Protocol.VLESS),
            cfg("k1", Protocol.SOCKS),
            cfg("t1", Protocol.HTTP))
        val opts = ServerFilters.options(configs)
        // All chip first (Saeid ordered it back).
        assertEquals(
            listOf("All", "Xray", "SOCKS", "HTTP"),
            opts.map { it.label })
        assertEquals(6, ServerFilters.count(
            configs, ServerFilter.XrayFamily))
        // Default chip = All.
        assertEquals(ServerFilter.All,
            ServerFilters.resolve(configs, null))
        // Legacy saved Shadowsocks chip lands on Xray.
        assertEquals(ServerFilter.XrayFamily,
            ServerFilters.resolve(configs,
                ServerFilter.ByProtocol(
                    Protocol.SHADOWSOCKS)))
    }

    @Test fun looseXrayAllOnlySocksHttpSections() {
        val configs = listOf(
            cfg("h1", Protocol.HYSTERIA2),
            cfg("s1", Protocol.SHADOWSOCKS),
            cfg("k1", Protocol.SOCKS),
            cfg("t1", Protocol.HTTP),
            cfg("l1", Protocol.L2TP, "PrivateVPN"))
        val sections = ServerSections.sections(
            configs, ServerFilter.XrayFamily, "")
        assertEquals(listOf("All"),
            sections.map { it.name })
        // All is truly all (search only, chip ignored):
        // every config, not just the Xray chip's.
        assertEquals(5, sections[0].count)
        val socks = ServerSections.sections(configs,
            ServerFilter.ByProtocol(Protocol.SOCKS), "")
        assertEquals(listOf("All", "SOCKS"),
            socks.map { it.name })
        val http = ServerSections.sections(configs,
            ServerFilter.ByProtocol(Protocol.HTTP), "")
        assertEquals(listOf("All", "HTTP"),
            http.map { it.name })
    }

    @Test fun subXrayTogetherInSubSection() {
        val sub = SubscriptionSource.groupName(
            "https://lantern.example.com/sub?token=<redacted>")
        val configs = listOf(
            cfg("h1", Protocol.HYSTERIA2, sub),
            cfg("h2", Protocol.HYSTERIA2, sub),
            cfg("s1", Protocol.SHADOWSOCKS, sub),
            cfg("s2", Protocol.SHADOWSOCKS, sub),
            cfg("s3", Protocol.SHADOWSOCKS, sub),
            cfg("v1", Protocol.VLESS, "Manual"))
        val sections = ServerSections.sections(
            configs, ServerFilter.XrayFamily, "")
        assertEquals(listOf("All", sub),
            sections.map { it.name })
        assertEquals(6, sections[0].count)
        assertEquals(5, sections[1].count)
        assertTrue(sections[1].configs.all {
            it.group == sub })
    }

    @Test fun deleteSubPrunesOnlyThatEntry() {
        var entries = emptyList<SubscriptionRegistry.Entry>()
        entries = SubscriptionRegistry.upsert(entries,
            "https://a.example.com/sub?token=<redacted>", 100)
        entries = SubscriptionRegistry.upsert(entries,
            "https://b.example.com/sub?token=<redacted>", 200)
        assertEquals(2, entries.size)
        val a = entries.first {
            it.url.contains("a.example") }
        val after = SubscriptionRegistry.pruneRemoved(
            entries, setOf(a.group,
                SubscriptionSource.legacyGroupName(a.url)))
        assertEquals(1, after.size)
        assertTrue(after[0].url.contains("b.example"))
        // Refresh upsert keeps the other entry untouched.
        val refreshed = SubscriptionRegistry.upsert(after,
            "https://b.example.com/sub?token=<redacted>", 999)
        assertEquals(1, refreshed.size)
        assertEquals(999L, refreshed[0].updatedMs)
    }
}
