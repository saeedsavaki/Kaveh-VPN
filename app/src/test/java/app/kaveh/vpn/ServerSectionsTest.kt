package app.kaveh.vpn

import app.kaveh.vpn.core.Protocol
import app.kaveh.vpn.core.ServerConfig
import app.kaveh.vpn.core.ServerFilter
import app.kaveh.vpn.core.ServerSections
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Saeid 2026-12-22: «کل بخش بندیت مسخرس». His list: 83 PrivateVPN
 * L2TP + 1 Shadowsocks. Chips are filters only; sections are one
 * level by source. No "All (84)" / "L2TP (83)" section header.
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

    @Test fun allFilterSectionsBySourceNoAllHeader() {
        val sections = ServerSections.sections(
            saeidList, ServerFilter.All, "")
        assertEquals(listOf("PrivateVPN", "Manual"),
            sections.map { it.name })
        assertEquals(listOf(83, 1), sections.map { it.count })
        assertTrue(sections.none { it.name == "All" })
    }

    @Test fun l2tpFilterOnlyPrivateVpnSection() {
        val sections = ServerSections.sections(saeidList,
            ServerFilter.ByProtocol(Protocol.L2TP), "")
        assertEquals(1, sections.size)
        assertEquals("PrivateVPN", sections[0].name)
        assertEquals(83, sections[0].count)
        assertTrue(sections[0].configs.all {
            it.protocol == Protocol.L2TP })
    }

    @Test fun shadowsocksFilterOnlyItsSource() {
        val sections = ServerSections.sections(saeidList,
            ServerFilter.ByProtocol(Protocol.SHADOWSOCKS), "")
        assertEquals(listOf("Manual"), sections.map { it.name })
        assertEquals(1, sections[0].count)
    }

    @Test fun searchShrinksSectionCountAndCards() {
        val sections = ServerSections.sections(
            saeidList, ServerFilter.All, "srv-7")
        // srv-7 and srv-70..79 match the substring search.
        assertEquals(1, sections.size)
        assertEquals("PrivateVPN", sections[0].name)
        assertEquals(11, sections[0].count)
        assertTrue(sections[0].configs.all { "srv-7" in it.name })
    }

    @Test fun legacyVpnGateGroupsMergeIntoOneSource() {
        val gate = listOf("VPN Gate SSTP", "VPN Gate L2TP",
            "VPN Gate OpenVPN UDP").mapIndexed { i, g ->
            ServerConfig(id = "g$i", name = "gate$i",
                protocol = Protocol.SSTP, host = "h$i.opengw.net",
                port = 443, group = g) }
        val sections = ServerSections.sections(
            gate, ServerFilter.All, "")
        assertEquals(listOf("VPN Gate"), sections.map { it.name })
        assertEquals(3, sections[0].count)
    }

    @Test fun blankGroupIsManualAndSortByPingKeepsSection() {
        val a = ss.copy(id = "a", group = "", pingMs = 300)
        val b = ss.copy(id = "b", group = " ", pingMs = 100)
        val sections = ServerSections.sections(
            listOf(a, b), ServerFilter.All, "", sortByPing = true)
        assertEquals(listOf("Manual"), sections.map { it.name })
        assertEquals(listOf("b", "a"),
            sections[0].configs.map { it.id })
    }
}
