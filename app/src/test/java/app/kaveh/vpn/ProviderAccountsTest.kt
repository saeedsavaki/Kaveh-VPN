package app.kaveh.vpn

import app.kaveh.vpn.core.*
import org.junit.Assert.*
import org.junit.Test

class ProviderAccountsTest {
    @Test fun firstAccountBecomesActiveSecondWaitsAsSpare() {
        var (accounts, active) = ProviderAccounts.upsert(
            emptyList(), emptyMap(), "privatevpn", "", "a@x", "p1", 100)
        val first = accounts.single()
        assertEquals(first.id, active["privatevpn"])
        val r = ProviderAccounts.upsert(
            accounts, active, "privatevpn", "", "b@x", "p2", 200)
        accounts = r.first; active = r.second
        assertEquals(2, accounts.size)
        assertEquals(first.id, active["privatevpn"])
        assertEquals(listOf("b@x"),
            ProviderAccounts.spares(accounts, active, "privatevpn")
                .map { it.username })
    }

    @Test fun sameUsernameRefreshesNotDuplicates() {
        var (accounts, active) = ProviderAccounts.upsert(
            emptyList(), emptyMap(), "pia", "", "u", "old", 1)
        accounts = ProviderAccounts.markHealth(
            accounts, accounts.single().id, "refused")
        val r = ProviderAccounts.upsert(
            accounts, active, "pia", "", "u", "new", 2)
        assertEquals(1, r.first.size)
        assertEquals("new", r.first.single().password)
        assertEquals("", r.first.single().health)
    }

    @Test fun switchRewritesOnlyThatProviderConfigs() {
        val acc = ProviderAccount("id1", "privatevpn", "b", "b@x", "p2")
        val mine = ServerConfig(id = "1", name = "DE",
            protocol = Protocol.OPENVPN, host = "h", port = 1194,
            group = "PrivateVPN",
            params = mapOf("username" to "a@x", "password" to "p1",
                "transport" to "udp"))
        val other = mine.copy(id = "2", group = "PIA")
        val noCred = mine.copy(id = "3", params = mapOf("transport" to "udp"))
        val (next, changed) = ProviderAccounts.applyToConfigs(
            listOf(mine, other, noCred), "PrivateVPN", acc)
        assertEquals(1, changed)
        assertEquals("b@x", next[0].params["username"])
        assertEquals("udp", next[0].params["transport"])
        assertEquals("a@x", next[1].params["username"])
    }

    @Test fun removingActivePromotesOldestSpare() {
        var (accounts, active) = ProviderAccounts.upsert(
            emptyList(), emptyMap(), "nordvpn", "", "a", "p", 1)
        val r = ProviderAccounts.upsert(
            accounts, active, "nordvpn", "", "b", "p", 2)
        accounts = r.first; active = r.second
        val firstId = accounts.first().id
        val r2 = ProviderAccounts.remove(accounts, active, firstId)
        assertEquals(1, r2.first.size)
        assertEquals(r2.first.single().id, r2.second["nordvpn"])
    }

    @Test fun refusedSpareIsSkipped() {
        var (accounts, active) = ProviderAccounts.upsert(
            emptyList(), emptyMap(), "torguard", "", "a", "p", 1)
        var r = ProviderAccounts.upsert(
            accounts, active, "torguard", "", "b", "p", 2)
        accounts = r.first; active = r.second
        accounts = ProviderAccounts.markHealth(
            accounts, accounts[1].id, "refused")
        assertTrue(ProviderAccounts.spares(
            accounts, active, "torguard").isEmpty())
    }

    @Test fun roundTripSerialization() {
        val (accounts, active) = ProviderAccounts.upsert(
            emptyList(), emptyMap(), "surfshark", "اکانت ۱",
            "user\tname", "p@ss\nword", 42)
        val back = ProviderAccounts.deserializeAll(
            ProviderAccounts.serializeAll(accounts))
        assertEquals(accounts, back)
        assertEquals(active, ProviderAccounts.decodeActive(
            ProviderAccounts.encodeActive(active)))
    }
}
