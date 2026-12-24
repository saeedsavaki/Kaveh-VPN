package app.kaveh.vpn

import app.kaveh.vpn.core.*
import org.junit.Assert.*
import org.junit.Test
import java.util.Base64

class ProviderExpiryTest {
    @Test fun parseDates() {
        assertEquals(1798761600000L,
            ProviderExpiry.parseDateMs("2027-01-01T00:00:00Z"))
        assertEquals(1798761600000L,
            ProviderExpiry.parseDateMs("2027-01-01"))
        assertEquals(1798761600000L,
            ProviderExpiry.parseDateMs("1798761600"))
        assertEquals(0L, ProviderExpiry.parseDateMs("null"))
        assertEquals(0L, ProviderExpiry.parseDateMs("garbage"))
    }

    @Test fun nordServicesPicksLatestExpiry() {
        val json = """[{"id":1,"expires_at":"2025-01-01 00:00:00",
            "service":{"name":"NordVPN"}},
            {"id":2,"expires_at":"2027-06-15 12:00:00",
            "service":{"name":"NordVPN"}}]"""
        val info = ProviderExpiry.parseNordServices(json)
        assertTrue(info.found)
        assertEquals(ProviderExpiry.parseDateMs("2027-06-15 12:00:00"),
            info.expiryMs)
        assertEquals("NordVPN", info.plan)
    }

    @Test fun genericExpiryFields() {
        val info = ProviderExpiry.parseGenericExpiry(
            """{"plan_name":"Yearly","expires_at":"2027-03-01"}""",
            listOf("plan_name"))
        assertTrue(info.found)
        assertEquals("Yearly", info.plan)
        val epoch = ProviderExpiry.parseGenericExpiry(
            """{"expiry_date":1798761600,"active":true}""",
            listOf("plan"))
        assertEquals(1798761600000L, epoch.expiryMs)
    }

    @Test fun piaJwtClaims() {
        val payload = Base64.getUrlEncoder().withoutPadding()
            .encodeToString(
                """{"expires_at":"2027-01-01","plan":"PIA Yearly"}"""
                    .toByteArray())
        val info = ProviderExpiry.parsePiaJwt("h.$payload.sig")
        assertTrue(info.found)
        assertEquals("PIA Yearly", info.plan)
    }

    @Test fun accountExpiryRoundTripAndAutoRefused() {
        var (accounts, _) = ProviderAccounts.upsert(
            emptyList(), emptyMap(), "pia", "", "u", "p", 1)
        val id = accounts.single().id
        accounts = ProviderAccounts.applyExpiry(accounts, id,
            1000, "Yearly", "service", 2000)
        assertEquals("refused", accounts.single().health)
        assertTrue(accounts.single().isExpired(2000))
        val back = ProviderAccounts.deserializeAll(
            ProviderAccounts.serializeAll(accounts)).single()
        assertEquals(accounts.single(), back)
        // Old 7-field lines still deserialize.
        val old = ProviderAccounts.deserializeAll(
            ProviderAccounts.serializeAll(accounts)
                .split('\t').take(7).joinToString("\t")).single()
        assertEquals(0L, old.expiryMs)
    }

    @Test fun canFetchHonesty() {
        val nordNoToken = ProviderAccount("1", "nordvpn", "a", "u", "p")
        assertFalse(ProviderExpiry.canFetch("nordvpn", nordNoToken))
        assertTrue(ProviderExpiry.canFetch("nordvpn",
            nordNoToken.copy(accessToken = "t")))
        assertFalse(ProviderExpiry.canFetch("surfshark", nordNoToken))
        assertFalse(ProviderExpiry.canFetch("torguard", nordNoToken))
        assertTrue(ProviderExpiry.canFetch("pia", nordNoToken))
    }

    @Test fun windscribeManual() {
        val cfgs = ProviderImport.windscribeManual(
            "fra-123.windscribe.com", "u", "p")
        assertEquals(16, cfgs.size)
        assertEquals(setOf("udp", "tcp"),
            cfgs.map { it.params["transport"] }.toSet())
        assertTrue(ProviderImport.windscribeManual(
            "evil.com", "u", "p").isEmpty())
        assertEquals(2,
            ProviderProtocolSelection.choicesFor("windscribe").size)
    }

    @Test fun updateCheckCompare() {
        assertTrue(UpdateCheck.isNewer("0.3", "0.2-beta"))
        assertTrue(UpdateCheck.isNewer("0.2", "0.2-beta"))
        assertFalse(UpdateCheck.isNewer("0.2-beta", "0.2-beta"))
        assertFalse(UpdateCheck.isNewer("0.1", "0.2-beta"))
        val rel = UpdateCheck.parseLatest(
            """{"tag_name":"v0.3","html_url":"https://x"}""")
        assertEquals("0.3", rel?.tag)
    }

    @Test fun dohPinKeepsSni() {
        val c = ServerConfig(id = "1", name = "DE",
            protocol = Protocol.VLESS, host = "de.example.com",
            port = 443)
        val pinned = DohPin.pinned(c, "1.2.3.4")
        assertEquals("1.2.3.4", pinned.host)
        assertEquals("de.example.com", pinned.params["sni"])
        assertTrue(DohPin.isIpLiteral("1.2.3.4"))
        assertFalse(DohPin.isIpLiteral("de.example.com"))
    }

    @Test fun proxyChainBuilder() {
        val main = ServerConfig(id = "1", name = "A",
            protocol = Protocol.VLESS, host = "a.example.com",
            port = 443, params = mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000",
                "security" to "tls", "sni" to "a.example.com"))
        val chain = ServerConfig(id = "2", name = "B",
            protocol = Protocol.SOCKS, host = "b.example.com",
            port = 1080)
        val json = XrayConfigBuilder.build(main, chain = chain)
        assertTrue(json.contains("\"dialerProxy\": \"chain\""))
        assertTrue(json.contains("\"tag\": \"chain\""))
        assertTrue(json.contains("b.example.com"))
        val plain = XrayConfigBuilder.build(main)
        assertFalse(plain.contains("\"tag\": \"chain\""))
    }

    @Test fun locationSpoofCoords() {
        val c = ServerConfig(id = "1", name = "Berlin",
            protocol = Protocol.OPENVPN, host = "h", port = 1194,
            countryCode = "DE")
        assertNotNull(LocationSpoof.forConfig(c))
        assertNull(LocationSpoof.forConfig(c.copy(countryCode = "XX")))
    }
}
