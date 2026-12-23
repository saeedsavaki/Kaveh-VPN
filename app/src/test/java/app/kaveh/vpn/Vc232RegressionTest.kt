package app.kaveh.vpn

import app.kaveh.vpn.core.AppLog
import app.kaveh.vpn.core.ConfigParser
import app.kaveh.vpn.core.HappResult
import app.kaveh.vpn.core.HappRouting
import app.kaveh.vpn.core.Protocol
import app.kaveh.vpn.core.ServerConfig
import app.kaveh.vpn.core.XrayConfigBuilder
import app.kaveh.vpn.core.openconnect.F5ConfigParser
import app.kaveh.vpn.core.openconnect.GpProto
import app.kaveh.vpn.core.openconnect.OcException
import app.kaveh.vpn.core.openconnect.OcOtpField
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/** vc232 deep bug-hunt regressions. */
class Vc232RegressionTest {

    private fun cfg(group: String) = ServerConfig(
        id = "abc123", name = "n", protocol = Protocol.VLESS,
        host = "srv.example", port = 443, group = group,
        params = mapOf(
            "userinfo" to
                "11111111-2222-3333-4444-555555555555",
            "security" to "tls"))

    @Test fun compositeKeyDistinguishesGroups() {
        val a = cfg("Manual")
        val b = cfg("Subscription · x · 0123abcd")
        assertTrue(a.key != b.key)
        assertTrue(a.matchesRef(a.key))
        assertFalse(a.matchesRef(b.key))
        // Legacy bare id still resolves (migration).
        assertTrue(a.matchesRef("abc123"))
        assertFalse(a.key.contains(' '))
        assertFalse(a.key.contains(','))
    }

    @Test fun subscriptionAnnouncementMakesNoFakeProxy() {
        val html = "<html><body>Buy now " +
            "https://example.com/offer and " +
            "http://ads.example/banner</body></html>"
        assertTrue(ConfigParser.parseSubscription(
            html, "Sub").isEmpty())
        // Single bare http link pasted by the user is a
        // real proxy config.
        val one = ConfigParser.parseMany(
            "http://proxy.example:8080", "Manual")
        assertEquals(1, one.size)
        assertEquals(Protocol.HTTP, one[0].protocol)
        // Bare http inside a multi-link paste is text.
        val mixed = ConfigParser.parseMany(
            "https://example.com/page\n" +
                "vless://11111111-2222-3333-4444-" +
                "555555555555@srv.example:443" +
                "?security=tls#x", "Manual")
        assertEquals(1, mixed.size)
        assertEquals(Protocol.VLESS, mixed[0].protocol)
        // Credentialled http proxy in a subscription is real.
        val sub = ConfigParser.parseSubscription(
            "http://user:pass@proxy.example:8080", "Sub")
        assertEquals(1, sub.size)
    }

    @Test fun happBroadDirectEntriesDropped() {
        val json = """{"Name":"x","DirectSites":[
            "keyword:e","keyword:com","domain:com",
            "regexp:[a-z]","regexp:.*\\..*",
            "domain:ir","domain:example.com",
            "keyword:google"]}"""
        val parsed = HappRouting.parseJson(json)
        assertTrue(parsed is HappResult.Profile)
        val sites = (parsed as HappResult.Profile)
            .profile.directSites
        assertEquals(listOf(
            "domain:ir", "domain:example.com",
            "keyword:google"), sites)
    }

    @Test fun insecureWithoutPinWarnsNotSilent() {
        val c = cfg("Manual").copy(params = cfg("Manual")
            .params + ("insecure" to "1"))
        AppLog.clear()
        // Builds (valid-cert links carry insecure=1
        // habitually) but the log says cert is verified.
        XrayConfigBuilder.build(c)
        assertTrue(AppLog.all().any {
            it.contains("insecure=1") })
    }

    @Test fun healthInboundAuthAndPrivateTunScope() {
        val json = XrayConfigBuilder.build(cfg("Manual"),
            healthUser = "kaveh-health",
            healthPass = "secretpass123")
        assertTrue(json.contains("kaveh-health"))
        assertTrue(json.contains("secretpass123"))
        // geoip:private direct only from TUN inbound.
        val idx = json.indexOf("geoip:private")
        assertTrue(idx > 0)
        val before = json.substring(
            maxOf(0, idx - 120), idx)
        assertTrue(before.contains("\"tun\""))
    }

    @Test fun gpInvalidSplitRouteThrows() {
        val xml = "<response status=\"success\">" +
            "<ip-address>10.0.0.2</ip-address>" +
            "<access-routes><member>10.0.0.0/255.0.0.0" +
            "</member><member>999.1.1.1/8</member>" +
            "</access-routes></response>"
        try {
            GpProto.parseGetConfig(xml)
            fail("invalid split route must throw")
        } catch (e: OcException) { /* expected */ }
        val ok = GpProto.parseGetConfig(
            "<response status=\"success\">" +
                "<ip-address>10.0.0.2</ip-address>" +
                "<access-routes><member>" +
                "10.0.0.0/255.0.0.0</member>" +
                "</access-routes></response>")!!
        assertEquals(listOf("10.0.0.0/8"),
            ok.ip.splitIncludes)
    }

    @Test fun f5InvalidSplitRouteThrowsNetmaskOk() {
        try {
            F5ConfigParser.parseConnect(
                "<root><ur_Z>z</ur_Z>" +
                    "<Session_ID>s</Session_ID>" +
                    "<IPV4_0>1</IPV4_0>" +
                    "<LAN0>bad-route</LAN0></root>")
            fail("invalid F5 split route must throw")
        } catch (e: OcException) { /* expected */ }
        val ok = F5ConfigParser.parseConnect(
            "<root><ur_Z>z</ur_Z>" +
                "<Session_ID>s</Session_ID>" +
                "<IPV4_0>1</IPV4_0>" +
                "<LAN0>10.0.0.0/255.0.0.0</LAN0></root>")
        assertEquals(listOf("10.0.0.0/8"), ok.splitIncludes)
    }

    @Test fun otpFieldRecognizer() {
        assertTrue(OcOtpField.isOtpText("verification_code"))
        assertTrue(OcOtpField.isOtpText("otp"))
        assertFalse(OcOtpField.isOtpText("password"))
        assertFalse(OcOtpField.isOtpText(
            "secondary_password"))
    }

    @Test fun appLogMasksAuthKey() {
        val clean = AppLog.sanitize(
            "{\"auth\":\"hunter2secret\"}")
        assertFalse(clean.contains("hunter2secret"))
    }
}
