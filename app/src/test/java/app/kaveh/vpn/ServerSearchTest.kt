package app.kaveh.vpn

import app.kaveh.vpn.core.Protocol
import app.kaveh.vpn.core.ServerConfig
import app.kaveh.vpn.core.ServerSearch
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ServerSearchTest {
    private fun cfg(name: String, city: String, cc: String,
                    p: Protocol, group: String = "PrivateVPN") =
        ServerConfig(id = name, name = name, protocol = p,
            host = "de-ber.pvdata.host", port = 500, group = group,
            city = city, countryCode = cc)

    private val list = listOf(
        cfg("PrivateVPN L2TP · de-ber", "Berlin", "DE", Protocol.L2TP),
        cfg("PrivateVPN OpenVPN · uk-lon", "London", "GB",
            Protocol.OPENVPN),
        cfg("TorGuard SSTP · us-nyc", "New York", "US",
            Protocol.SSTP, group = "TorGuard"))

    @Test fun emptyQueryKeepsAll() {
        assertEquals(3, ServerSearch.apply(list, "").size)
        assertEquals(3, ServerSearch.apply(list, "  ").size)
    }

    @Test fun matchesCityCountryProtocolGroupHost() {
        assertTrue(ServerSearch.matches(list[0], "berlin"))
        assertTrue(ServerSearch.matches(list[0], "DE"))
        assertTrue(ServerSearch.matches(list[0], "l2tp"))
        assertTrue(ServerSearch.matches(list[2], "torguard"))
        assertTrue(ServerSearch.matches(list[0], "pvdata"))
        assertFalse(ServerSearch.matches(list[0], "london"))
    }

    @Test fun everyWordMustMatch() {
        assertEquals(1, ServerSearch.apply(list, "privatevpn berlin").size)
        assertEquals(0, ServerSearch.apply(list, "privatevpn tokyo").size)
    }
}
