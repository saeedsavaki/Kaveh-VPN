package app.kaveh.vpn

import app.kaveh.vpn.core.*
import org.junit.Assert.*
import org.junit.Test
import java.util.Base64

class YptunIntegrationTest {
    private fun vless(id: String, host: String) = ServerConfig(
        id = id, name = id, protocol = Protocol.VLESS,
        host = host, port = 443,
        params = mapOf(
            "userinfo" to "123e4567-e89b-12d3-a456-426614174000",
            "security" to "tls", "sni" to host))
    private fun socks(id: String, host: String) = ServerConfig(
        id = id, name = id, protocol = Protocol.SOCKS,
        host = host, port = 1080)

    @Test fun multiHopChainBuilder() {
        val main = vless("main", "a.example.com")
        val hops = listOf(socks("h1", "h1.example.com"),
            vless("h2", "h2.example.com"))
        val json = XrayConfigBuilder.build(main, chain = hops)
        assertTrue(json.contains("\"tag\": \"chain-1\""))
        assertTrue(json.contains("\"tag\": \"chain-2\""))
        // main dials through innermost, hop2 through hop1
        assertTrue(json.contains("\"dialerProxy\": \"chain-2\""))
        assertTrue(json.contains("\"dialerProxy\": \"chain-1\""))
        // test path walks the same chain
        val test = XrayConfigBuilder.buildForTest(main,
            chain = hops)
        assertTrue(test.contains("\"tag\": \"chain-2\""))
        // loop rejected, never silent direct
        try {
            XrayConfigBuilder.build(main,
                chain = listOf(socks("main", "x.example.com")))
            fail("loop must throw")
        } catch (e: IllegalArgumentException) { }
        // codec round trip + legacy single id
        assertEquals(listOf("a", "b"),
            ChainCodec.decode(ChainCodec.encode(
                listOf("a", "b"))))
        assertEquals(listOf("old"), ChainCodec.decode("old"))
    }

    @Test fun happProfileInBuilder() {
        val profileJson = """{"Name":"test","GlobalProxy":"true",
            "DirectSites":["geosite:category-ir","domain:example.ir"],
            "BlockSites":["domain:ads.example.com"],
            "DomainStrategy":"IPOnDemand"}"""
        val link = "happ://routing/onadd/" +
            Base64.getEncoder().encodeToString(
                profileJson.toByteArray())
        val parsed = HappRouting.parseLink(link)
        assertTrue(parsed is HappResult.Profile)
        val profile = (parsed as HappResult.Profile).profile
        // round trip through storage JSON
        val again = HappRouting.parseJson(
            HappRouting.toJson(profile))
        assertTrue(again is HappResult.Profile)
        val compiled = HappRouting.compile(profile)
        val json = XrayConfigBuilder.build(
            vless("main", "a.example.com"),
            iranDirect = true, happ = compiled)
        assertTrue(json.contains("ads.example.com"))
        assertTrue(json.contains("\"domainStrategy\": \"IPOnDemand\""))
        // Happ owns geo routing: built-in iran rule gone
        assertFalse(json.contains(
            "\"ip\": [\"geoip:ir\", \"geoip:private\"]"))
        // dangerous entry dropped, profile survives
        val bad = HappRouting.parseJson(
            """{"Name":"x","DirectIp":["0.0.0.0/0"]}""")
        assertTrue(bad is HappResult.Profile)
        val badCompiled = HappRouting.compile(
            (bad as HappResult.Profile).profile)
        assertFalse(badCompiled.rulesJson.any {
            it.contains("0.0.0.0/0") })
    }
}
