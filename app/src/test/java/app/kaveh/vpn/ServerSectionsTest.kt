package app.kaveh.vpn

import app.kaveh.vpn.core.Protocol
import app.kaveh.vpn.core.ServerConfig
import app.kaveh.vpn.core.ServerFilter
import app.kaveh.vpn.core.ServerFilters
import app.kaveh.vpn.core.ServerSections
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Saeid 2026-12-22 list: 83 PrivateVPN L2TP + 1
 * Shadowsocks. Chips are filters only; sections by
 * source. 2026-12-24 he reversed the no-All order:
 * «All رو دوباره بیار» — All section first with every
 * shown server, source sections kept below.
 */
class ServerSectionsTest {
    private fun l2tp(i: Int) = ServerConfig(
        id = "pv-$i", name = "PrivateVPN L2TP · srv-$i",
        protocol = Protocol.L2TP, host = "srv-$i.pvdata.host",
        port = 1701, group = "PrivateVPN", city = "srv-$i")
    private val ss = ServerConfig(
        id = "ss-1", name = "my ss", protocol = Protocol.SHADOWSOCKS,
        host = "example.com", port = 8388, group = "Manual")
    private val saeidList = (1..83).map { l2tp(it) } + ss

    @Test fun allChipFirstAndDefault() {
        // Saeid ordered All back: chip first, default.
        val opts = ServerFilters.options(saeidList)
        assertEquals("All", opts.first().label)
        val resolved = ServerFilters.resolve(saeidList, null)
        assertEquals(ServerFilter.All, resolved)
        val sections = ServerSections.sections(
            saeidList, resolved, "")
        assertEquals(listOf("All", "PrivateVPN"),
            sections.map { it.name })
        // All holds all 84; loose SS has no source section.
        assertEquals(listOf(84, 83), sections.map { it.count })
        // A saved Xray-family protocol chip lands on the
        // merged Xray chip; no configs resolves to null.
        assertEquals(ServerFilter.XrayFamily,
            ServerFilters.resolve(saeidList,
                ServerFilter.ByProtocol(Protocol.VLESS)))
        assertEquals(null, ServerFilters.resolve(emptyList(), null))
        assertTrue(ServerSections.sections(
            emptyList(), null, "").isEmpty())
    }

    @Test fun l2tpFilterOnlyPrivateVpnSection() {
        val sections = ServerSections.sections(saeidList,
            ServerFilter.ByProtocol(Protocol.L2TP), "")
        assertEquals(listOf("All", "PrivateVPN"),
            sections.map { it.name })
        // All ignores the chip (84 incl. the SS); the
        // source section below is chip-filtered (83 L2TP).
        assertEquals(84, sections[0].count)
        assertEquals(83, sections[1].count)
        assertTrue(sections[1].configs.all {
            it.protocol == Protocol.L2TP })
    }

    @Test fun shadowsocksFilterOnlyItsSource() {
        val sections = ServerSections.sections(saeidList,
            ServerFilter.ByProtocol(Protocol.SHADOWSOCKS), "")
        // Loose Xray family: All only, no Manual section.
        // All still holds every config (chip ignored).
        assertEquals(listOf("All"), sections.map { it.name })
        assertEquals(84, sections[0].count)
    }

    @Test fun searchShrinksSectionCountAndCards() {
        val sections = ServerSections.sections(saeidList,
            ServerFilter.ByProtocol(Protocol.L2TP), "srv-7")
        // srv-7 and srv-70..79 match the substring search.
        assertEquals(listOf("All", "PrivateVPN"),
            sections.map { it.name })
        assertEquals(11, sections[0].count)
        assertTrue(sections[0].configs.all { "srv-7" in it.name })
    }

    @Test fun legacyVpnGateGroupsMergeIntoOneSource() {
        val gate = listOf("VPN Gate SSTP", "VPN Gate L2TP",
            "VPN Gate OpenVPN UDP").mapIndexed { i, g ->
            ServerConfig(id = "g$i", name = "gate$i",
                protocol = Protocol.SSTP, host = "h$i.opengw.net",
                port = 443, group = g) }
        val sections = ServerSections.sections(gate,
            ServerFilter.ByProtocol(Protocol.SSTP), "")
        assertEquals(listOf("All", "VPN Gate"),
            sections.map { it.name })
        assertEquals(3, sections[1].count)
    }

    @Test fun blankGroupIsManualAndSortByPingKeepsSection() {
        val a = ss.copy(id = "a", group = "", pingMs = 300)
        val b = ss.copy(id = "b", group = " ", pingMs = 100)
        val sections = ServerSections.sections(listOf(a, b),
            ServerFilter.ByProtocol(Protocol.SHADOWSOCKS), "",
            sortByPing = true)
        assertEquals(listOf("All"), sections.map { it.name })
        assertEquals(listOf("b", "a"),
            sections[0].configs.map { it.id })
    }
}
