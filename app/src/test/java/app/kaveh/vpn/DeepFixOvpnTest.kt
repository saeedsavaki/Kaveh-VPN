package app.kaveh.vpn

import app.kaveh.vpn.core.OpenConnectAuthForm
import app.kaveh.vpn.core.OpenVpnProfile
import app.kaveh.vpn.core.Protocol
import app.kaveh.vpn.core.ServerConfig
import app.kaveh.vpn.core.TunRoutePlan
import app.kaveh.vpn.core.openvpn.TunnelixOpenVpnClient
import app.kaveh.vpn.core.openvpn.TunnelixOvpnProfile
import app.kaveh.vpn.core.openvpn.TunnelixPem
import app.kaveh.vpn.core.openvpn.TunnelixVpnConfig
import app.kaveh.vpn.core.openvpn.isIpLiteral
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * Deep-fix round: OpenVPN client + Engines findings.
 * Pure-logic coverage; socket/TLS integration paths
 * (protect fail-closed, lastRx-after-auth, stale-key
 * timers) are exercised only through their extracted
 * decision helpers here.
 */
class DeepFixOvpnTest {

    private fun cfg(raw: String) = ServerConfig(
        id = "t", name = "t", protocol = Protocol.OPENVPN,
        host = "example.com", port = 1194, raw = raw)

    // ---------- 2: anti-replay window ----------

    @Test fun replayWindowBasics() {
        val w = TunnelixOpenVpnClient.ReplayWindow(64)
        assertTrue(w.checkAndMark(1))
        assertTrue(w.checkAndMark(2))
        assertFalse(w.checkAndMark(1)) // replay
        assertFalse(w.checkAndMark(2))
        assertTrue(w.checkAndMark(4)) // gap
        assertTrue(w.checkAndMark(3)) // out of order in window
        assertFalse(w.checkAndMark(3))
        // Jump far ahead: old ids fall out of the window.
        assertTrue(w.checkAndMark(1000))
        assertFalse(w.checkAndMark(4))
        assertFalse(w.checkAndMark(1000 - 64))
        assertTrue(w.checkAndMark(1000 - 63))
        assertFalse(w.checkAndMark(-1))
        assertFalse(w.checkAndMark(0x1_0000_0000L))
    }

    @Test fun replayWindowShiftAcrossWords() {
        val w = TunnelixOpenVpnClient.ReplayWindow(1024)
        for (pid in 1L..200L) assertTrue(w.checkAndMark(pid))
        assertTrue(w.checkAndMark(500))
        assertFalse(w.checkAndMark(150)) // still in window, seen
        assertTrue(w.checkAndMark(499))
        assertFalse(w.checkAndMark(499))
        assertTrue(w.checkAndMark(5000)) // shift >= size clears
        assertFalse(w.checkAndMark(499))
    }

    @Test fun dataKeyReplayAfterAuth() {
        // Client key block; the peer's block is the halves
        // swapped (enc<->dec), as in key-method 2 expansion.
        val kb = ByteArray(256) { (it * 7 + 3).toByte() }
        val peerKb = kb.copyOfRange(128, 256) +
            kb.copyOfRange(0, 128)
        for (cipher in listOf("AES-256-GCM", "AES-256-CBC")) {
            val tx = TunnelixOpenVpnClient.DataKey(
                0, cipher, "SHA256", kb, -1)
            val rx = TunnelixOpenVpnClient.DataKey(
                0, cipher, "SHA256", peerKb, -1)
            val payload = "hello tunnel".toByteArray()
            val pkt = tx.encrypt(payload, 0, payload.size)!!
            // Tampered copy first: must not burn the packet id.
            val bad = pkt.copyOf()
            bad[bad.lastIndex] =
                (bad[bad.lastIndex].toInt() xor 1).toByte()
            assertNull(rx.decrypt(bad, bad.size))
            val pt = rx.decrypt(pkt, pkt.size)
            assertNotNull(pt)
            assertTrue(payload.contentEquals(pt!!))
            // Exact replay rejected.
            assertNull(rx.decrypt(pkt, pkt.size))
        }
    }

    // ---------- 3: server identity defaults ----------

    @Test fun verifyCertAndRemoteCertTlsDefaultOn() {
        assertTrue(TunnelixVpnConfig(host = "h").verifyCert)
        val p = TunnelixOvpnProfile.parse(
            "client\ndev tun\nremote vpn.example.com 1194\n" +
                "data-ciphers AES-256-GCM\n")
        assertTrue(p.remoteCertTlsServer)
        // Downgrade directives in an untrusted profile do
        // not turn the check off.
        val p2 = TunnelixOvpnProfile.parse(
            "client\ndev tun\nremote vpn.example.com 1194\n" +
                "data-ciphers AES-256-GCM\n" +
                "remote-cert-tls client\n")
        assertTrue(p2.remoteCertTlsServer)
        val p3 = TunnelixOvpnProfile.parse(
            "client\ndev tun\nremote vpn.example.com 1194\n" +
                "data-ciphers AES-256-GCM\n" +
                "remote-cert-tls none\n")
        assertTrue(p3.remoteCertTlsServer)
    }

    @Test fun serverAuthEkuRule() {
        assertTrue(TunnelixPem.serverAuthEkuOk(null))
        assertTrue(TunnelixPem.serverAuthEkuOk(
            listOf("1.3.6.1.5.5.7.3.1")))
        assertTrue(TunnelixPem.serverAuthEkuOk(
            listOf("2.5.29.37.0")))
        // clientAuth-only cert is not a server.
        assertFalse(TunnelixPem.serverAuthEkuOk(
            listOf("1.3.6.1.5.5.7.3.2")))
        assertFalse(TunnelixPem.serverAuthEkuOk(emptyList()))
    }

    // ---------- 4: AUTH_FAILED cap ----------

    @Test fun authRetryCap() {
        // Toggle profile: one retry (the toggle), then stop.
        assertTrue(TunnelixOpenVpnClient.authRetryAllowed(
            1, authUserPass = false, toggled = false))
        assertFalse(TunnelixOpenVpnClient.authRetryAllowed(
            1, authUserPass = false, toggled = true))
        assertFalse(TunnelixOpenVpnClient.authRetryAllowed(
            2, authUserPass = false, toggled = true))
        // auth-user-pass: one transient retry, cap 2 total.
        assertTrue(TunnelixOpenVpnClient.authRetryAllowed(
            1, authUserPass = true, toggled = false))
        assertFalse(TunnelixOpenVpnClient.authRetryAllowed(
            2, authUserPass = true, toggled = false))
    }

    // ---------- 5: control window ----------

    @Test fun ctlPidWindow() {
        val a = TunnelixOpenVpnClient::ctlPidAction
        assertEquals(TunnelixOpenVpnClient.Companion.CtlPid.NEW,
            a(0, 0, false))
        assertEquals(TunnelixOpenVpnClient.Companion.CtlPid.NEW,
            a(64, 0, false))
        assertEquals(TunnelixOpenVpnClient.Companion.CtlPid.DROP,
            a(65, 0, false))
        assertEquals(TunnelixOpenVpnClient.Companion.CtlPid.DROP,
            a(100000, 0, false))
        assertEquals(TunnelixOpenVpnClient.Companion.CtlPid.DUPLICATE,
            a(3, 10, false)) // already delivered
        assertEquals(TunnelixOpenVpnClient.Companion.CtlPid.DUPLICATE,
            a(12, 10, true)) // already buffered
        assertEquals(TunnelixOpenVpnClient.Companion.CtlPid.DROP,
            a(-5, 10, false))
        assertEquals(TunnelixOpenVpnClient.Companion.CtlPid.DROP,
            a(0, 1000, false)) // far behind
    }

    // ---------- 6: PUSH_REPLY helpers ----------

    @Test fun negotiatedMtuClampsToLinkBudget() {
        // Service passes cfg.mtu=9000; pushed jumbo must not win.
        assertEquals(1500,
            TunnelixOpenVpnClient.negotiatedMtu(9000, 9000))
        assertEquals(1400,
            TunnelixOpenVpnClient.negotiatedMtu(9000, 1400))
        assertEquals(1280,
            TunnelixOpenVpnClient.negotiatedMtu(1280, 1500))
        assertEquals(576,
            TunnelixOpenVpnClient.negotiatedMtu(1500, 100))
    }

    @Test fun renegDelayHonoursZeroAndFloors() {
        assertNull(TunnelixOpenVpnClient.renegDelayMs(0))
        assertEquals(200_000L,
            TunnelixOpenVpnClient.renegDelayMs(30))
        assertEquals(200_000L,
            TunnelixOpenVpnClient.renegDelayMs(99))
        assertEquals(3500_000L,
            TunnelixOpenVpnClient.renegDelayMs(3600))
    }

    @Test fun ipLiteralStrict() {
        assertTrue(isIpLiteral("10.8.0.1"))
        assertTrue(isIpLiteral("::1"))
        assertTrue(isIpLiteral("2001:db8::1"))
        assertTrue(isIpLiteral("::ffff:1.2.3.4"))
        assertFalse(isIpLiteral("999.999.999.999"))
        assertFalse(isIpLiteral("vpn.example.com"))
        assertFalse(isIpLiteral("1:2:3"))
        assertFalse(isIpLiteral("10.8.0"))
        assertFalse(isIpLiteral("010.8.0.1"))
    }

    // ---------- 7: probe reply validation ----------

    @Test fun probeReplySessionCheck() {
        val our = ByteArray(8) { (it + 1).toByte() }
        fun reply(ackCount: Int, ackId: Int = 0,
                  remoteSid: ByteArray = our): ByteArray {
            val p = ByteArray(
                10 + ackCount * 4 +
                    (if (ackCount > 0) 8 else 0) + 4)
            p[0] = (8 shl 3).toByte()
            for (i in 1..8) p[i] = (i + 40).toByte()
            p[9] = ackCount.toByte()
            if (ackCount > 0) {
                p[13] = ackId.toByte()
                remoteSid.copyInto(p, 14)
            }
            return p
        }
        assertTrue(TunnelixOpenVpnClient.probeReplyOk(
            reply(1), our))
        assertTrue(TunnelixOpenVpnClient.probeReplyOk(
            reply(0), our)) // SoftEther shape
        // Acks someone else's packet / session: rejected.
        assertFalse(TunnelixOpenVpnClient.probeReplyOk(
            reply(1, ackId = 7), our))
        assertFalse(TunnelixOpenVpnClient.probeReplyOk(
            reply(1, remoteSid = ByteArray(8) { 9 }), our))
        // Empty / garbage: no crash, rejected.
        assertFalse(TunnelixOpenVpnClient.probeReplyOk(
            ByteArray(0), our))
        assertFalse(TunnelixOpenVpnClient.probeReplyOk(
            "HTTP/1.1 200 OK\r\n\r\n".toByteArray(), our))
    }

    // ---------- 8: profile parsing ----------

    @Test fun externalFilesAbortParse() {
        val base = "client\ndev tun\n" +
            "remote vpn.example.com 1194\n" +
            "data-ciphers AES-256-GCM\n"
        for (directive in listOf(
                "ca ca.crt", "cert client.crt",
                "key client.key", "tls-auth ta.key 1",
                "tls-crypt tc.key")) {
            try {
                TunnelixOvpnProfile.parse(base + directive + "\n")
                fail("external file must abort: $directive")
            } catch (e: IllegalArgumentException) {
                assertTrue(e.message!!.contains("external file"))
            }
        }
        // Same material inline: file directive is harmless.
        val keyHex = "ab".repeat(256)
        val p = TunnelixOvpnProfile.parse(
            base + "tls-auth ta.key 1\n<tls-auth>\n" +
                "-----BEGIN OpenVPN Static key V1-----\n" +
                keyHex + "\n-----END OpenVPN Static key V1-----\n" +
                "</tls-auth>\n")
        assertNotNull(p.tlsAuth)
        assertEquals(1, p.keyDirection)
    }

    @Test fun fallbackCipherNotAdvertisedWhenRestricted() {
        val p = TunnelixOvpnProfile.parse(
            "client\ndev tun\nremote vpn.example.com 1194\n" +
                "data-ciphers AES-128-GCM\n" +
                "data-ciphers-fallback AES-256-CBC\n" +
                "cipher AES-256-CBC\n")
        assertTrue(p.dataCiphersRestricted)
        assertEquals(listOf("AES-128-GCM"), p.dataCiphers)
        // Fallback before data-ciphers: same restriction.
        val p2 = TunnelixOvpnProfile.parse(
            "client\ndev tun\nremote vpn.example.com 1194\n" +
                "data-ciphers-fallback AES-256-CBC\n" +
                "data-ciphers AES-128-GCM\n")
        assertEquals(listOf("AES-128-GCM"), p2.dataCiphers)
        // Restricted list with no supported cipher: fallback
        // cannot rescue it.
        try {
            TunnelixOvpnProfile.parse(
                "client\ndev tun\nremote vpn.example.com 1194\n" +
                    "data-ciphers BF-CBC\n" +
                    "data-ciphers-fallback AES-256-CBC\n")
            fail("unsupported restricted ciphers must throw")
        } catch (e: IllegalArgumentException) { }
        // Unrestricted: fallback becomes the profile cipher.
        val p3 = TunnelixOvpnProfile.parse(
            "client\ndev tun\nremote vpn.example.com 1194\n" +
                "data-ciphers-fallback AES-256-CBC\n")
        assertFalse(p3.dataCiphersRestricted)
        assertEquals("AES-256-CBC", p3.cipher)
    }

    @Test fun inlineCommentAndRemoteValidation() {
        val p = TunnelixOvpnProfile.parse(
            "client\ndev tun\nproto udp # not tcp\n" +
                "remote vpn.example.com 1194 # tcp\n" +
                "data-ciphers AES-256-GCM ; comment\n")
        assertEquals(1194, p.firstRemote.port)
        assertFalse(p.firstRemote.tcp)
        for (bad in listOf(
                "remote vpn.example.com 99999 udp",
                "remote vpn.example.com 0 udp",
                "remote vpn.example.com abc udp",
                "remote vpn.example.com 1194 sctp")) {
            try {
                TunnelixOvpnProfile.parse(
                    "client\ndev tun\n$bad\n" +
                        "data-ciphers AES-256-GCM\n")
                fail("invalid remote must throw: $bad")
            } catch (e: IllegalArgumentException) { }
        }
        // Proto in the port slot is accepted.
        val tcp = TunnelixOvpnProfile.parse(
            "client\ndev tun\nremote vpn.example.com tcp\n" +
                "data-ciphers AES-256-GCM\n")
        assertTrue(tcp.firstRemote.tcp)
        assertEquals(1194, tcp.firstRemote.port)
    }

    // ---------- 9: no-route tunnels fail ----------

    @Test fun openVpnNoRouteFails() {
        // route-nopull shape: no includes at all.
        try {
            TunRoutePlan.openVpn(emptyList(), emptyList(),
                listOf("1.1.1.1"))
            fail("DNS-only OpenVPN plan must throw")
        } catch (e: IllegalStateException) { }
        // Exclude-all.
        try {
            TunRoutePlan.openVpn(
                listOf("0.0.0.0/0", "::/0"),
                listOf("0.0.0.0/0", "::/0"),
                listOf("1.1.1.1"))
            fail("exclude-all OpenVPN plan must throw")
        } catch (e: IllegalStateException) { }
        // Real split route still works, DNS appended.
        val plan = TunRoutePlan.openVpn(
            listOf("10.0.0.0/8"), emptyList(),
            listOf("8.8.8.8"))
        assertTrue("10.0.0.0/8" in plan.routes)
        assertTrue("8.8.8.8/32" in plan.routes)
    }

    @Test fun openConnectNoRouteFails() {
        try {
            TunRoutePlan.openConnect(emptyList(),
                listOf("0.0.0.0/0", "::/0"),
                listOf("1.1.1.1"))
            fail("exclude-all OpenConnect plan must throw")
        } catch (e: IllegalStateException) { }
        try {
            TunRoutePlan.openConnect(
                listOf("10.0.0.0/8"),
                listOf("10.0.0.0/8"),
                listOf("1.1.1.1"))
            fail("fully carved OpenConnect plan must throw")
        } catch (e: IllegalStateException) { }
    }

    // ---------- 10: def1 / Amnezia per-family ----------

    @Test fun wgXrayDef1CapturesOtherFamily() {
        val v4 = TunRoutePlan.wgXray(
            listOf("0.0.0.0/1", "128.0.0.0/1"))
        assertTrue("::/0" in v4.routes)
        val v6 = TunRoutePlan.wgXray(
            listOf("::/1", "8000::/1"))
        assertTrue("0.0.0.0/0" in v6.routes)
        // Half of def1 is just a split route.
        val half = TunRoutePlan.wgXray(listOf("0.0.0.0/1"))
        assertFalse("::/0" in half.routes)
    }

    @Test fun amneziaPerFamilySplitRule() {
        val split = TunRoutePlan.amnezia(
            listOf("10.0.0.0" to 8), listOf("1.1.1.1"))
        assertFalse("::/0" in split.routes)
        assertTrue("1.1.1.1/32" in split.routes)
        val v6Split = TunRoutePlan.amnezia(
            listOf("2001:db8::" to 32), emptyList())
        assertFalse("0.0.0.0/0" in v6Split.routes)
        val full = TunRoutePlan.amnezia(
            listOf("0.0.0.0" to 1, "128.0.0.0" to 1),
            emptyList())
        assertTrue("::/0" in full.routes)
        val absent = TunRoutePlan.amnezia(
            emptyList(), emptyList())
        assertTrue("0.0.0.0/0" in absent.routes)
        assertTrue("::/0" in absent.routes)
    }

    // ---------- 11: sanitizer ----------

    @Test fun sanitizerRemoteCertAndProxy() {
        val raw = "client\ndev tun\n" +
            "remote vpn.example.com 1194\n" +
            "remote-cert-tls client\n" +
            "http-proxy evil.example.com 8080\n" +
            "socks-proxy evil.example.com 1080\n" +
            "proxy evil.example.com 3128\n" +
            "http-proxy-option VERSION 1.0\n" +
            "<ca>\n-----BEGIN CERTIFICATE-----\nAAAA\n" +
            "-----END CERTIFICATE-----\n</ca>\n"
        val profile = OpenVpnProfile.build(cfg(raw))
        assertTrue(profile.contains("remote-cert-tls server"))
        assertFalse(profile.contains("remote-cert-tls client"))
        assertFalse(profile.contains("evil.example.com"))
        assertFalse(profile.contains("http-proxy"))
        assertFalse(profile.contains("socks-proxy"))
        val none = OpenVpnProfile.build(cfg(
            raw.replace("remote-cert-tls client",
                "remote-cert-tls none")))
        assertTrue(none.contains("remote-cert-tls server"))
        assertFalse(none.contains("remote-cert-tls none"))
    }

    @Test fun buildAbortsOnExternalFiles() {
        // Service path: build() must abort before the
        // sanitizer strips the evidence.
        try {
            OpenVpnProfile.build(cfg(
                "client\ndev tun\n" +
                    "remote vpn.example.com 1194\n" +
                    "tls-auth ta.key 1\n" +
                    "<ca>\n-----BEGIN CERTIFICATE-----\nAAAA\n" +
                    "-----END CERTIFICATE-----\n</ca>\n"))
            fail("external tls-auth must abort build")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("external file"))
        }
    }

    // ---------- 12: OpenConnect auth form ----------

    @Test fun selectKeepsGatewayDefault() {
        fun opt() = OpenConnectAuthForm.Opt(
            OpenConnectAuthForm.TYPE_SELECT, "group", "Group",
            0L, listOf("alpha", "beta"))
        // No configured group: leave the gateway default.
        assertEquals(listOf(null),
            OpenConnectAuthForm.fill(
                listOf(opt()), "user", "pass", ""))
        // Configured group offered: pick it.
        assertEquals(listOf("beta"),
            OpenConnectAuthForm.fill(
                listOf(opt()), "user", "pass", "",
                authGroup = "beta"))
        // Configured group not offered: do not substitute
        // the first choice.
        assertEquals(listOf(null),
            OpenConnectAuthForm.fill(
                listOf(opt()), "user", "pass", "",
                authGroup = "gamma"))
    }

    @Test fun blankOtpNeverFallsToUsername() {
        fun opt(type: Int, name: String) =
            OpenConnectAuthForm.Opt(type, name, name, 0L)
        // OTP-named text field, blank OTP: stays empty and
        // the real username field still gets the username.
        assertEquals(listOf(null, "user", "pass"),
            OpenConnectAuthForm.fill(listOf(
                opt(1, "otp_code"), opt(1, "username"),
                opt(2, "password")),
                "user", "pass", ""))
        // Token field, blank OTP.
        assertEquals(listOf("user", null),
            OpenConnectAuthForm.fill(listOf(
                opt(1, "username"), opt(5, "token")),
                "user", "pass", ""))
        // OTP-named password field, blank OTP: the password
        // goes to the real password field only.
        assertEquals(listOf(null, "pass"),
            OpenConnectAuthForm.fill(listOf(
                opt(2, "passcode"), opt(2, "password")),
                "user", "pass", ""))
    }
}
