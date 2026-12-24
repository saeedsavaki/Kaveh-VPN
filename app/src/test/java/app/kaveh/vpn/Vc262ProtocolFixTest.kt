package app.kaveh.vpn

import app.kaveh.vpn.core.HandshakeTester
import app.kaveh.vpn.core.openvpn.TunnelixOpenVpnClient
import app.kaveh.vpn.core.ppp.SstpClient
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * vc262 A17 regressions: OpenVPN VPN Gate ping ok / connect
 * negotiation timeout after TLS; SSTP and OpenConnect gave
 * no ping at all. Each test pins the reference behaviour
 * (Tunnelix / SoftEther / connect-path first step) that the
 * old code diverged from.
 */
class Vc262ProtocolFixTest {

    // ---- SSTP: VPN Gate self-signed relay certs ----

    @Test fun vpnGateHostDetection() {
        assertTrue(SstpClient.isVpnGateHost(
            "public-vpn-81.opengw.net"))
        assertTrue(SstpClient.isVpnGateHost("OPENGW.NET"))
        assertTrue(SstpClient.isVpnGateHost(
            "x.opengw.net."))
        assertFalse(SstpClient.isVpnGateHost(
            "vpn.example.com"))
        assertFalse(SstpClient.isVpnGateHost(
            "opengw.net.evil.com"))
        assertFalse(SstpClient.isVpnGateHost(
            "fakeopengw.net"))
    }

    @Test fun gateSelfSignedFallbackOnlySelfSigned() {
        // SoftEther relay cert: random CN, subject=issuer.
        assertTrue(SstpClient.gateSelfSignedAcceptable(
            "CN=abc12345.com", "CN=abc12345.com"))
        // Public-CA leaf for another name: never accepted.
        assertFalse(SstpClient.gateSelfSignedAcceptable(
            "CN=evil.com", "CN=Some CA"))
        assertFalse(SstpClient.gateSelfSignedAcceptable(
            "", ""))
        assertFalse(SstpClient.gateSelfSignedAcceptable(
            null, null))
    }

    // ---- OpenConnect: ping = connect's first step ----

    @Test fun ocPingShapesMatchConnectFirstStep() {
        // nc: NcEngine init POST + authHeaders, no creds.
        val nc = HandshakeTester.ocPingRequest(
            "nc", "vpn.example.com", 443)
        assertEquals("POST", nc.method)
        assertEquals("/", nc.path)
        assertEquals("Open AnyConnect VPN Agent v5.01",
            nc.userAgent)
        assertTrue(nc.body!!.contains("type=\"init\""))
        assertFalse(nc.body.contains("password"))
        val ncHeaders = nc.headers.toMap()
        assertEquals("1", ncHeaders["X-Transcend-Version"])
        assertEquals("1", ncHeaders["X-Aggregate-Auth"])
        assertEquals("linux-64",
            ncHeaders["X-AnyConnect-Platform"])
        assertTrue(ncHeaders["X-Pad"]!!.isNotEmpty())
        assertTrue(ncHeaders["X-Pad"]!!.all { it == '0' })

        // gp: GpEngine POSTs prelogin (portal, then
        // gateway), never GET login.esp.
        val gp = HandshakeTester.ocPingShapes(
            "gp", "vpn.example.com", 443)
        assertEquals(2, gp.size)
        assertTrue(gp.all { it.method == "POST" })
        assertTrue(gp[0].path.startsWith(
            "/global-protect/prelogin.esp?"))
        assertTrue(gp[1].path.startsWith(
            "/ssl-vpn/prelogin.esp?"))
        assertTrue(gp.all { it.body == "" })
        assertEquals("PAN GlobalProtect", gp[0].userAgent)

        // pulse: IF-T/TLS upgrade on /, like PulseEngine.
        val pulse = HandshakeTester.ocPingRequest(
            "pulse", "vpn.example.com", 443)
        assertEquals("GET", pulse.method)
        assertEquals("/", pulse.path)
        assertEquals("Pulse-Secure/22.2.1.1295",
            pulse.userAgent)
        assertEquals("IF-T/TLS 1.0",
            pulse.headers.toMap()["Upgrade"])

        // f5: GET / like F5Engine, redirects followed.
        val f5 = HandshakeTester.ocPingRequest(
            "f5", "vpn.example.com", 443)
        assertEquals("GET", f5.method)
        assertEquals("/", f5.path)
    }

    @Test fun ocPingAcceptanceAndRedirectRules() {
        // Pulse upgrade accept.
        assertTrue(HandshakeTester.ocPingAccepted(
            101, "HTTP/1.1 101 Switching Protocols",
            listOf("if-t/tls")))
        // GP prelogin answer.
        assertTrue(HandshakeTester.ocPingAccepted(
            200, "<prelogin-response>",
            listOf("prelogin-response")))
        // Random web root still not proof.
        assertFalse(HandshakeTester.ocPingAccepted(
            200, "<html>hello</html>",
            listOf("config-auth")))
        // Redirects: same-host https only (NcEngine rule).
        assertEquals("/group",
            HandshakeTester.ocPingRedirectPath(
                302, "https://vpn.example.com/group",
                "vpn.example.com", 443))
        assertEquals("/login?x=1",
            HandshakeTester.ocPingRedirectPath(
                301, "/login?x=1", "vpn.example.com", 443))
        assertNull(HandshakeTester.ocPingRedirectPath(
            302, "https://evil.example.com/group",
            "vpn.example.com", 443))
        assertNull(HandshakeTester.ocPingRedirectPath(
            302, "http://vpn.example.com/group",
            "vpn.example.com", 443))
        assertNull(HandshakeTester.ocPingRedirectPath(
            200, "https://vpn.example.com/group",
            "vpn.example.com", 443))
    }

    // ---- OpenVPN: AUTH_FAILED toggle + cert auth ----

    @Test fun openVpnAuthToggleWithClientCert() {
        // VPN Gate shape after Kaveh inlines vpn/vpn:
        // authUserPass=true but a client cert exists, so
        // the retry must flip to certificate auth
        // (SoftEther: cert auth only with empty login).
        assertTrue(TunnelixOpenVpnClient.authToggleAllowed(
            authUserPass = true, hasClientCert = true,
            toggled = false))
        // Tunnelix original Gate shape.
        assertTrue(TunnelixOpenVpnClient.authToggleAllowed(
            authUserPass = false, hasClientCert = false,
            toggled = false))
        // Password-only account: no other mode, resend.
        assertFalse(TunnelixOpenVpnClient.authToggleAllowed(
            authUserPass = true, hasClientCert = false,
            toggled = false))
        // Toggle only once.
        assertFalse(TunnelixOpenVpnClient.authToggleAllowed(
            authUserPass = true, hasClientCert = true,
            toggled = true))
    }
}
