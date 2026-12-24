package app.kaveh.vpn

import app.kaveh.vpn.core.*
import org.junit.Assert.*
import org.junit.Test

/**
 * Saeid 2026-12-23: provider list was incomplete — complete
 * every provider from official sources, volume may grow.
 * IPVanish checked in depth: current protocols WireGuard /
 * OpenVPN / IKEv2; L2TP/PPTP/SSTP retired Oct 2022, IPSec
 * Apr 2026 (support.ipvanish.com). OpenVPN TCP/UDP on
 * 443+1194 is official, so all four combos are generated
 * on the 3619 official hosts. SOCKS5/WireGuard need
 * per-account generated credentials: never fabricated.
 */
class ProviderCompleteTest {

    private fun ipVanishBase() = ProviderImport.fromOvpnEntries(
        "ipvanish", "IPVanish",
        listOf("ipvanish-US-Buffalo-buf-a36.ovpn" to """
            client
            dev tun
            proto udp
            remote buf-a36.ipvanish.com 443
            explicit-exit-notify 1
            <ca>
            -----BEGIN CERTIFICATE-----
            MIIB
            -----END CERTIFICATE-----
            </ca>
            verify-x509-name buf-a36.ipvanish.com name
            """.trimIndent()),
        "user1", "pass1")

    @Test fun ipVanishAllOfficialOpenVpnCombos() {
        val base = ipVanishBase()
        assertEquals(1, base.size)
        val extra = ProviderImport.extraProtocolConfigs(
            "ipvanish", base, "user1", "pass1")
        val all = ProviderImport.dedupeGenerated(base + extra)
        assertEquals(4, all.size)
        assertEquals(
            setOf("udp" to 443, "tcp" to 443,
                "udp" to 1194, "tcp" to 1194),
            all.map { it.params["transport"] to it.port }
                .toSet())
        // Raw profile must match the clone's transport/port:
        // the engine uses raw when it has a remote line.
        for (c in all) {
            val tr = c.params["transport"]
            assertTrue(c.raw.contains("proto $tr"))
            assertTrue(c.raw.contains(
                "remote buf-a36.ipvanish.com ${c.port}"))
            assertTrue(c.raw.contains("<ca>"))
            assertEquals("user1", c.params["username"])
            assertEquals("Buffalo", c.city)
            assertEquals("US", c.countryCode)
            if (tr == "tcp")
                assertFalse(c.raw.contains(
                    "explicit-exit-notify"))
        }
        // Retired protocols are never generated.
        assertTrue(all.none {
            it.protocol == Protocol.L2TP ||
                it.protocol == Protocol.SSTP ||
                it.protocol == Protocol.SOCKS })
        assertEquals(
            listOf(ProviderProtocolChoice.OPENVPN_UDP,
                ProviderProtocolChoice.OPENVPN_TCP),
            ProviderProtocolSelection.choicesFor("ipvanish"))
        val tcpOnly = ProviderProtocolSelection.filter(all,
            setOf(ProviderProtocolChoice.OPENVPN_TCP))
        assertEquals(2, tcpOnly.size)
    }

    @Test fun surfsharkBulkZipAndTcpChoice() {
        assertEquals(
            listOf("https://surfshark.com/api/v1/" +
                "server/configurations"),
            ProviderImport.zipUrls["surfshark"])
        assertEquals(
            listOf(ProviderProtocolChoice.OPENVPN_UDP,
                ProviderProtocolChoice.OPENVPN_TCP),
            ProviderProtocolSelection.choicesFor("surfshark"))
        // Shape of an entry from the official bundle.
        val cfgs = ProviderImport.fromOvpnEntries(
            "surfshark", "Surfshark",
            listOf(
                "at-vie.prod.surfshark.com_udp.ovpn" to """
                    client
                    dev tun
                    proto udp
                    remote at-vie.prod.surfshark.com 1194
                    """.trimIndent(),
                "at-vie.prod.surfshark.com_tcp.ovpn" to """
                    client
                    dev tun
                    proto tcp
                    remote at-vie.prod.surfshark.com 1443
                    """.trimIndent()),
            "svcuser", "svcpass")
        assertEquals(2, cfgs.size)
        assertTrue(cfgs.all {
            it.city == "Vienna" && it.countryCode == "AT" &&
                it.params["username"] == "svcuser" })
        assertEquals(setOf("udp" to 1194, "tcp" to 1443),
            cfgs.map { it.params["transport"] to it.port }
                .toSet())
    }

    @Test fun windscribeAllOfficialPorts() {
        val cfgs = ProviderImport.windscribeManual(
            "fra-123.windscribe.com", "u", "p")
        assertEquals(16, cfgs.size)
        assertEquals(
            setOf(443, 80, 53, 123, 1194, 54783),
            cfgs.filter { it.params["transport"] == "udp" }
                .map { it.port }.toSet())
        assertEquals(
            setOf(443, 587, 21, 22, 80, 123, 3306, 8080,
                54783, 1194),
            cfgs.filter { it.params["transport"] == "tcp" }
                .map { it.port }.toSet())
        assertTrue(cfgs.all {
            it.params["ca"]!!.contains("BEGIN CERTIFICATE") &&
                it.params["tls_auth"]!!.contains(
                    "OpenVPN Static key") })
    }

    @Test fun nordSocksMatchesOfficialList() {
        val base = listOf(ServerConfig(
            id = "x", name = "x", protocol = Protocol.OPENVPN,
            host = "de978.nordvpn.com", port = 1231,
            group = "NordVPN"))
        val socks = ProviderImport.extraProtocolConfigs(
            "nordvpn", base, "u", "p")
        // Official list (support.nordvpn.com, 2026-12-23):
        // 11 hosts; san-francisco no longer listed.
        assertEquals(11, socks.size)
        assertTrue(socks.none {
            it.host.contains("san-francisco") })
        assertTrue(socks.all {
            it.protocol == Protocol.SOCKS && it.port == 1080 &&
                it.host.endsWith(".socks.nordhold.net") })
    }
}
