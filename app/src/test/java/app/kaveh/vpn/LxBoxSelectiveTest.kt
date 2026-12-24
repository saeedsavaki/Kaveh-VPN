package app.kaveh.vpn

import app.kaveh.vpn.core.BestPicker
import app.kaveh.vpn.core.BuildGate
import app.kaveh.vpn.core.DnsGroup
import app.kaveh.vpn.core.Protocol
import app.kaveh.vpn.core.ServerConfig
import app.kaveh.vpn.core.TestLevel
import app.kaveh.vpn.core.TestPlan
import app.kaveh.vpn.core.XrayConfigBuilder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/** LxBox selective engineering: DNS group, sticky best,
 *  config build gate (behaviour reimplemented, GPL-3.0
 *  credit in THIRD_PARTY_NOTICES.md). */
class LxBoxSelectiveTest {

    private fun cfg(id: String, ping: Long?,
                    level: TestLevel = TestLevel.HANDSHAKE,
                    protocol: Protocol = Protocol.VLESS,
                    error: String? = null) = ServerConfig(
        id = id, name = id, protocol = protocol,
        host = "example.com", port = 443, pingMs = ping,
        testLevel = level,
        params = (if (protocol == Protocol.VLESS)
            mapOf("userinfo" to
                "11111111-2222-3333-4444-555555555555")
            else emptyMap()) +
            (if (error == null) emptyMap()
            else mapOf("test_error" to error)))

    // --- DNS group ---

    @Test fun dnsGroupParsesListInOrder() {
        assertEquals(listOf("1.1.1.1", "1.0.0.1", "9.9.9.9"),
            DnsGroup.parse("1.1.1.1, 1.0.0.1;9.9.9.9"))
        assertEquals(listOf("1.1.1.1"),
            DnsGroup.parse("1.1.1.1, 1.1.1.1"))
        assertEquals(listOf("1.1.1.1"), DnsGroup.parse("bogus"))
        assertEquals(listOf("1.1.1.1"), DnsGroup.parse(null))
        // Capped at four resolvers.
        assertEquals(4, DnsGroup.parse(
            "1.1.1.1,1.0.0.1,8.8.8.8,8.8.4.4,9.9.9.9").size)
    }

    @Test fun dnsGroupValidationRejectsHalfTyped() {
        assertTrue(DnsGroup.isValid("1.1.1.1"))
        assertTrue(DnsGroup.isValid("1.1.1.1, 1.0.0.1"))
        assertFalse(DnsGroup.isValid("1.1.1."))
        assertFalse(DnsGroup.isValid("1.1.1.1, bogus"))
        assertFalse(DnsGroup.isValid(""))
        assertFalse(DnsGroup.isValid(
            "1.1.1.1,1.0.0.1,8.8.8.8,8.8.4.4,9.9.9.9"))
        assertEquals("1.1.1.1, 1.0.0.1",
            DnsGroup.normalize(" 1.1.1.1;1.0.0.1 "))
    }

    @Test fun dnsUpstreamsExpandEveryResolver() {
        assertEquals(
            listOf("https://1.1.1.1/dns-query", "1.1.1.1",
                "https://1.0.0.1/dns-query", "1.0.0.1",
                "tcp://203.0.113.53", "203.0.113.53"),
            XrayConfigBuilder.dnsUpstreams(
                "1.1.1.1, 1.0.0.1, 203.0.113.53"))
        // Single resolver unchanged (backward compatible).
        assertEquals(
            listOf("https://9.9.9.9/dns-query", "9.9.9.9"),
            XrayConfigBuilder.dnsUpstreams("9.9.9.9"))
    }

    @Test fun builtConfigCarriesWholeDnsGroup() {
        val json = XrayConfigBuilder.build(
            cfg("a", 100), dnsServer = "1.1.1.1, 8.8.8.8")
        assertTrue(json.contains(
            "\"https://1.1.1.1/dns-query\""))
        assertTrue(json.contains(
            "\"https://8.8.8.8/dns-query\""))
        assertTrue(BuildGate.validate(json).isEmpty())
    }

    // --- Sticky best ---

    @Test fun stickyKeepsCurrentWithinTolerance() {
        val current = cfg("cur", 180)
        val faster = cfg("fast", 150)
        assertEquals("cur", BestPicker.pickBestSticky(
            listOf(current, faster), "cur")?.id)
        // Exactly at the tolerance edge still sticks.
        assertEquals("cur", BestPicker.pickBestSticky(
            listOf(cfg("cur", 200), faster), "cur")?.id)
    }

    @Test fun stickyYieldsWhenClearlySlowerOrDead() {
        val faster = cfg("fast", 150)
        assertEquals("fast", BestPicker.pickBestSticky(
            listOf(cfg("cur", 201), faster), "cur")?.id)
        assertEquals("fast", BestPicker.pickBestSticky(
            listOf(cfg("cur", null), faster), "cur")?.id)
        assertEquals("fast", BestPicker.pickBestSticky(
            listOf(cfg("cur", 160, error = "Timeout"),
                faster), "cur")?.id)
        assertEquals("fast", BestPicker.pickBestSticky(
            listOf(faster), "missing")?.id)
        assertEquals("fast", BestPicker.pickBestSticky(
            listOf(faster), null)?.id)
    }

    @Test fun stickyNeverBeatsProofTier() {
        // Current is a bare L2TP IKE estimate, fastest is a
        // proven real-delay: proof wins despite tolerance.
        val current = cfg("cur", 100,
            protocol = Protocol.L2TP)
        val proven = cfg("fast", 140)
        assertEquals("fast", BestPicker.pickBestSticky(
            listOf(current, proven), "cur")?.id)
    }

    @Test fun freshBestStickyOnlyAmongFresh() {
        val current = cfg("cur", 180)
        val faster = cfg("fast", 150)
        assertEquals("cur", TestPlan.pickFreshBest(
            listOf(current, faster),
            setOf(current.key, faster.key), "cur")?.id)
        // Current did not answer fresh: it cannot stick.
        assertEquals("fast", TestPlan.pickFreshBest(
            listOf(current, faster),
            setOf(faster.key), "cur")?.id)
    }

    // --- Build gate ---

    @Test fun gateAcceptsBuiltConfigs() {
        val c = cfg("a", 100)
        assertTrue(BuildGate.validate(
            XrayConfigBuilder.build(c)).isEmpty())
        assertTrue(BuildGate.validate(
            XrayConfigBuilder.buildForTest(c)).isEmpty())
        assertTrue(BuildGate.validate(
            XrayConfigBuilder.build(c, fragment = true,
                chain = cfg("b", 120))).isEmpty())
    }

    @Test fun gateRejectsBrokenReferences() {
        val dup = """{"outbounds":[
            {"tag":"proxy","protocol":"freedom"},
            {"tag":"proxy","protocol":"freedom"}]}"""
        assertTrue(BuildGate.validate(dup)
            .any { "تکراری" in it })

        val badRule = """{"outbounds":[
            {"tag":"proxy","protocol":"freedom"}],
            "routing":{"rules":[{"type":"field",
            "outboundTag":"ghost"}]}}"""
        assertTrue(BuildGate.validate(badRule)
            .any { "ناموجود" in it })

        val selfDial = """{"outbounds":[
            {"tag":"proxy","protocol":"vless",
             "streamSettings":{"sockopt":
             {"dialerProxy":"proxy"}}}]}"""
        assertTrue(BuildGate.validate(selfDial)
            .any { "خودش" in it })

        val missingHop = """{"outbounds":[
            {"tag":"proxy","protocol":"vless",
             "streamSettings":{"sockopt":
             {"dialerProxy":"chain"}}}]}"""
        assertTrue(BuildGate.validate(missingHop)
            .any { "هاپ ناموجود" in it })

        assertTrue(BuildGate.validate("not json")
            .isNotEmpty())
        assertTrue(BuildGate.validate("{}").isNotEmpty())
    }

    @Test fun gateRequireValidThrowsPersian() {
        try {
            BuildGate.requireValid("{}")
            fail("must throw")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("خروجی"))
        }
        val ok = """{"outbounds":[
            {"tag":"proxy","protocol":"freedom"}]}"""
        assertEquals(ok, BuildGate.requireValid(ok))
    }
}
