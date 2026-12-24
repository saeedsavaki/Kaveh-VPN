package app.kaveh.vpn

import app.kaveh.vpn.core.LeakCheck
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.BufferedInputStream
import java.io.ByteArrayInputStream

/**
 * 2026-12-24 A17 regression: «آی‌پی عمومی پیدا نشد» on
 * Xray protocols for two versions. Old path: one ipify
 * fetch via HttpURLConnection SOCKS 10808 (local DNS
 * resolve outside tunnel + no sharing auth + swallowed
 * exception). Pins: ordered fallback, trace parsing with
 * country, IP validation, country fallback, exact
 * per-endpoint failure logging, bounded budget + retry,
 * HTTP body reading (length/chunked/204).
 */
class LeakCheckFixTest {

    @Test fun validIps() {
        assertTrue(LeakCheck.isValidIp("10.35.13.4"))
        assertTrue(LeakCheck.isValidIp("1.1.1.1"))
        assertTrue(LeakCheck.isValidIp("2606:54c1:1:eff::39d:34"))
        assertTrue(LeakCheck.isValidIp("::1"))
        assertFalse(LeakCheck.isValidIp("999.1.1.1"))
        assertFalse(LeakCheck.isValidIp("01.2.3.4"))
        assertFalse(LeakCheck.isValidIp("<html>blocked</html>"))
        assertFalse(LeakCheck.isValidIp("1.2.3"))
        assertFalse(LeakCheck.isValidIp(""))
        assertFalse(LeakCheck.isValidIp("gggg::1"))
    }

    @Test fun traceParseGivesIpAndCountry() {
        val body = "fl=1\nh=1.1.1.1\nip=203.0.113.7\n" +
            "loc=NL\nwarp=off\n"
        val p = LeakCheck.parseEndpoint(
            LeakCheck.endpoints[0], body)
        assertEquals("203.0.113.7" to "NL", p)
        assertNull(LeakCheck.parseEndpoint(
            LeakCheck.endpoints[0], "<html>filter</html>"))
    }

    @Test fun plainParseValidates() {
        val ep = LeakCheck.endpoints[2]
        assertEquals("198.51.100.9" to null,
            LeakCheck.parseEndpoint(ep, "198.51.100.9\n"))
        assertNull(LeakCheck.parseEndpoint(ep, "error"))
    }

    @Test fun firstEndpointWinsNoCountryLookup() {
        val calls = mutableListOf<String>()
        val logs = mutableListOf<String>()
        val out = LeakCheck.run(
            fetch = { url, _ ->
                calls += url
                LeakCheck.FetchResult(
                    "ip=203.0.113.7\nloc=DE\n", null) },
            log = { logs += it }, sleep = {})
        assertEquals("203.0.113.7", out.ip)
        assertEquals("DE", out.countryCode)
        assertEquals(1, calls.size)
        assertTrue(logs.any { it.contains("203.0.113.7") })
    }

    @Test fun fallbackOrderAndFailureLogging() {
        val calls = mutableListOf<String>()
        val logs = mutableListOf<String>()
        val out = LeakCheck.run(
            fetch = { url, _ ->
                calls += url
                when {
                    url.contains("1.1.1.1") ->
                        LeakCheck.FetchResult(null,
                            "timeout:tls")
                    url.contains("cloudflare") ->
                        LeakCheck.FetchResult(
                            "<html>blocked</html>", null)
                    url.contains("ipify") ->
                        LeakCheck.FetchResult(
                            "198.51.100.9", null)
                    url.contains("ipwho") ->
                        LeakCheck.FetchResult(null, "io:http")
                    url.contains("country.is") ->
                        LeakCheck.FetchResult(
                            """{"ip":"198.51.100.9",""" +
                                """"country":"IR"}""", null)
                    else -> LeakCheck.FetchResult(null, "x")
                } },
            log = { logs += it }, sleep = {})
        assertEquals("198.51.100.9", out.ip)
        assertEquals("IR", out.countryCode)
        assertEquals(LeakCheck.endpoints[0].url, calls[0])
        assertEquals(LeakCheck.endpoints[1].url, calls[1])
        assertEquals(LeakCheck.endpoints[2].url, calls[2])
        // exact reasons logged, never silent
        assertTrue(logs.any {
            it.contains("1.1.1.1") &&
                it.contains("timeout:tls") })
        assertTrue(logs.any {
            it.contains("cloudflare.com") &&
                it.contains("پاسخ نامعتبر") })
    }

    @Test fun countryFailureKeepsIp() {
        val out = LeakCheck.run(
            fetch = { url, _ ->
                if (url.contains("ipify"))
                    LeakCheck.FetchResult("198.51.100.9", null)
                else LeakCheck.FetchResult(null, "down") },
            log = {}, sleep = {})
        assertEquals("198.51.100.9", out.ip)
        assertNull(out.countryCode)
    }

    @Test fun retryRoundThenHonestNull() {
        var rounds = 0
        val logs = mutableListOf<String>()
        val out = LeakCheck.run(
            fetch = { url, _ ->
                if (url == LeakCheck.endpoints[0].url)
                    rounds++
                LeakCheck.FetchResult(null, "io:dns") },
            log = { logs += it }, sleep = {})
        assertNull(out.ip)
        assertEquals(2, rounds)
        assertTrue(logs.last().contains("پیدا نشد"))
    }

    @Test fun budgetBoundsRound() {
        var now = 0L
        var calls = 0
        LeakCheck.run(
            fetch = { _, t ->
                calls++; now += t
                LeakCheck.FetchResult(null, "timeout") },
            log = {}, roundBudgetMs = 6_000,
            perEndpointMs = 3_000,
            nowMs = { now }, sleep = { now += it })
        // 2 rounds x at most 3 starts (3s+3s then <400 left
        // after second? 6000-6000=0) => <= 4 calls total
        assertTrue("calls=$calls", calls in 2..4)
    }

    @Test fun httpBodyLengthChunkedAnd204() {
        fun read(s: String) = LeakCheck.readHttpResponse(
            BufferedInputStream(ByteArrayInputStream(
                s.toByteArray(Charsets.UTF_8)))) {}
        assertEquals(200 to "1.2.3.4",
            read("HTTP/1.1 200 OK\r\nContent-Length: 7\r\n" +
                "\r\n1.2.3.4"))
        assertEquals(200 to "1.2.3.4",
            read("HTTP/1.1 200 OK\r\n" +
                "Transfer-Encoding: chunked\r\n\r\n" +
                "7\r\n1.2.3.4\r\n0\r\n\r\n"))
        assertEquals(204 to "",
            read("HTTP/1.1 204 No Content\r\n\r\n"))
    }

    @Test fun countryParsers() {
        assertEquals("AU", LeakCheck.parseCountry(
            """{"country_code":"AU"}"""))
        assertEquals("US", LeakCheck.parseCountry(
            """{"country":"US"}"""))
        assertEquals("NL", LeakCheck.parseCountry("NL\n"))
        assertNull(LeakCheck.parseCountry("<html>"))
    }
}
