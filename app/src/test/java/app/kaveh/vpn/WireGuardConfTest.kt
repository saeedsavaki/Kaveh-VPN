package app.kaveh.vpn

import app.kaveh.vpn.core.ConfigParser
import app.kaveh.vpn.core.Protocol
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Tunnelix 2.3.1 WireGuard-config comparison (2026-12-22):
 * multi-block .conf, "# Name =", section-aware parsing,
 * repeated list lines, inline comments, Reserved, import-time
 * key/address validation, link alias spellings.
 */
class WireGuardConfTest {
    private val priv =
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    private val pub =
        "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
    private val pub2 =
        "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="

    private fun conf(name: String, host: String,
                     pubKey: String = pub) = """
        # Name = $name
        [Interface]
        PrivateKey = $priv
        Address = 10.0.0.2/32
        Address = fd00::2/128
        DNS = 1.1.1.1
        DNS = 8.8.8.8 # second resolver
        MTU = 1280
        [Peer]
        PublicKey = $pubKey
        AllowedIPs = 0.0.0.0/0
        AllowedIPs = ::/0
        Endpoint = $host:51820
        PersistentKeepalive = 25
        Reserved = 1,2,3
        """.trimIndent()

    @Test fun multiBlockConfWithNamesAndLists() {
        val list = ConfigParser.parseMany(
            conf("First", "a.example.com") + "\n\n" +
                conf("Second", "b.example.com", pub2))
        assertEquals(2, list.size)
        assertEquals(listOf("First", "Second"),
            list.map { it.name })
        assertEquals("10.0.0.2/32,fd00::2/128",
            list[0].params["address"])
        assertEquals("1.1.1.1,8.8.8.8", list[0].params["dns"])
        assertEquals("0.0.0.0/0,::/0",
            list[0].params["allowedIps"])
        assertEquals("1,2,3", list[0].params["reserved"])
        assertEquals("25",
            list[0].params["persistentKeepalive"])
        assertTrue(list.all { it.protocol == Protocol.WIREGUARD })
    }

    @Test fun lowercaseSectionsAndSecondPeerIgnored() {
        val text = """
            [interface]
            privatekey = $priv
            address = 10.0.0.2/32
            [peer]
            publickey = $pub
            endpoint = wg.example.com:51820
            allowedips = 0.0.0.0/0
            [Peer]
            PublicKey = $pub2
            Endpoint = evil.example.com:1
            """.trimIndent()
        val c = ConfigParser.parseWireGuardConf(text)!!
        assertEquals("wg.example.com", c.host)
        assertEquals(pub, c.params["publicKey"])
    }

    @Test fun invalidKeysAndAddressesRejectedAtImport() {
        assertNull(ConfigParser.parseWireGuardConf(
            conf("X", "a.example.com").replace(priv, "PRIV")))
        assertNull(ConfigParser.parseWireGuardConf(
            conf("X", "a.example.com").replace(pub, "PUB")))
        assertNull(ConfigParser.parseWireGuardConf(
            conf("X", "a.example.com")
                .replace("10.0.0.2/32", "999.0.0.2/32")))
        assertNull(ConfigParser.parseLink(
            "wireguard://PRIV@a.example.com:51820" +
                "?publickey=$pub"))
    }

    @Test fun linkAliasesAreHonoured() {
        val c = ConfigParser.parseLink(
            "wireguard://$priv@a.example.com:51820" +
                "?public_key=$pub&psk=$pub2&keepalive=25" +
                "&allowed_ips=10.0.0.0/8&addresses=10.0.0.2/32" +
                "#Alias")!!
        assertEquals(pub, c.params["publicKey"])
        assertEquals(pub2, c.params["presharedKey"])
        assertEquals("25", c.params["persistentKeepalive"])
        assertEquals("10.0.0.0/8", c.params["allowedIPs"])
        assertEquals("10.0.0.2/32", c.params["address"])
    }
}
