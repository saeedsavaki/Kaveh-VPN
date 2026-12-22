package app.kaveh.vpn

import app.kaveh.vpn.core.Amnezia
import app.kaveh.vpn.core.Blake2s
import app.kaveh.vpn.core.ChaChaPoly
import app.kaveh.vpn.core.CoreLogMask
import app.kaveh.vpn.core.OpenVpnProfile
import app.kaveh.vpn.core.Protocol
import app.kaveh.vpn.core.ServerConfig
import app.kaveh.vpn.core.TunRoutePlan
import app.kaveh.vpn.core.X25519
import app.kaveh.vpn.core.wg.AmneziaWgClient
import app.kaveh.vpn.core.wg.AwgParams
import app.kaveh.vpn.core.wg.WgInitiator
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.security.SecureRandom
import java.util.Base64
import kotlin.random.Random

/**
 * Bugfix round 4 (2026-12-22): kill-switch/DNS/route planning,
 * OpenVPN profile hardening, Xray log masking, AmneziaWG
 * network-change/source-check/CPA/cookie/timestamp/DH-zero,
 * present-but-invalid parameters, generator constraints.
 * Android-service behaviour (TUN install, blackhole hold) is
 * covered by the pure TunRoutePlan decisions tested here.
 */
class BugfixRound4WgTest {

    private fun cfg(p: Protocol, params: Map<String, String>,
                    raw: String = "") =
        ServerConfig(id = "t", name = "t", protocol = p,
            host = "example.com", port = 443, params = params,
            raw = raw)

    private fun b64(b: ByteArray): String =
        Base64.getEncoder().encodeToString(b)

    // ---------- TunRoutePlan: per-family WG decisions ----------
    @Test fun wgXrayPerFamilySplit() {
        // v4 split only: v6 stays direct (no ::/0 capture).
        val v4Split = TunRoutePlan.wgXray(listOf("10.0.0.0/8"))
        assertTrue("10.0.0.0/8" in v4Split.routes)
        assertFalse("::/0" in v4Split.routes)
        assertTrue("172.19.0.2/32" in v4Split.routes)
        // v6 split only: v4 stays direct.
        val v6Split = TunRoutePlan.wgXray(
            listOf("2001:db8::/32"))
        assertFalse("0.0.0.0/0" in v6Split.routes)
        assertTrue(v6Split.hasV6Route)
        // v4 full only: absent v6 captured (leak guard).
        val v4Full = TunRoutePlan.wgXray(listOf("0.0.0.0/0"))
        assertTrue("::/0" in v4Full.routes)
        // v6 full only: absent v4 captured, not split-direct.
        val v6Full = TunRoutePlan.wgXray(listOf("::/0"))
        assertTrue("0.0.0.0/0" in v6Full.routes)
        // Absent: full both.
        val absent = TunRoutePlan.wgXray(emptyList())
        assertTrue("0.0.0.0/0" in absent.routes)
        assertTrue("::/0" in absent.routes)
    }

    @Test fun wgXrayInvalidAllowedIpsExplicit() {
        for (bad in listOf("999.0.0.0/8", "10.0.0.0/33",
                "hello", "2001:db8::/129", "10.0.0.0/x")) {
            try {
                TunRoutePlan.wgXray(listOf(bad))
                fail("invalid AllowedIPs must throw: $bad")
            } catch (e: IllegalArgumentException) {
                assertTrue(e.message!!.contains("AllowedIPs"))
            }
        }
    }

    @Test fun amneziaPlanDnsRoutesAndCapture() {
        val split = TunRoutePlan.amnezia(
            listOf("10.0.0.0" to 8), listOf("1.1.1.1"))
        assertTrue("1.1.1.1/32" in split.routes)
        assertFalse("::/0" in split.routes) // split v4 leaves v6 direct, no blackhole
        val v6Only = TunRoutePlan.amnezia(
            listOf("::" to 0), listOf("2001:4860:4860::8888"))
        assertTrue("0.0.0.0/0" in v6Only.routes) // full v6 captures v4 fail-closed
        assertTrue("::/0" in v6Only.routes)
    }

    @Test fun openConnectPlanExplicitFullAndExcludes() {
        // Explicit 0.0.0.0/0 include = full tunnel; v6
        // captured with the v6 exclude carved out, never a
        // raw ::/0 burying the exclude.
        val full = TunRoutePlan.openConnect(
            includes = listOf("0.0.0.0/0"),
            excludes = listOf("2001:db8::/32"),
            dns = listOf("1.1.1.1"))
        assertTrue("0.0.0.0/0" in full.routes)
        assertFalse("::/0" in full.routes)
        assertTrue(full.routes.any { ':' in it })
        assertTrue(full.routes.none {
            it.startsWith("2001:db8") })
        // No includes + v6 exclude: same carving.
        val implicit = TunRoutePlan.openConnect(
            emptyList(), listOf("2001:db8::/32"), emptyList())
        assertFalse("::/0" in implicit.routes)
        assertTrue(implicit.routes.any { ':' in it })
        // No includes, no excludes: both defaults.
        val plain = TunRoutePlan.openConnect(
            emptyList(), emptyList(), emptyList())
        assertTrue("::/0" in plain.routes)
        // Split: DNS host routes inside, no defaults added.
        val split = TunRoutePlan.openConnect(
            includes = listOf("10.0.0.0/8"),
            excludes = emptyList(),
            dns = listOf("8.8.8.8", "2001:4860:4860::8888"))
        assertTrue("8.8.8.8/32" in split.routes)
        assertTrue("2001:4860:4860::8888/128" in split.routes)
        assertFalse("0.0.0.0/0" in split.routes)
        assertFalse("::/0" in split.routes)
    }

    // ---------- OpenVPN profile ----------
    @Test fun openVpnGeneratedProfileHardening() {
        val profile = OpenVpnProfile.build(cfg(Protocol.OPENVPN,
            mapOf("username" to "u", "password" to "p",
                "transport" to "udp")))
        assertTrue(profile.contains("redirect-gateway def1 ipv6"))
        assertTrue(profile.contains("ping 10"))
        assertTrue(profile.contains("ping-restart 60"))
        assertTrue(profile.contains("connect-timeout 30"))
        assertTrue(profile.contains("dhcp-option DNS 1.1.1.1"))
        assertTrue(profile.contains("allow-compression asym"))
        // No GCM cipher pin; fallback in the CBC family.
        assertFalse(profile.lineSequence().any {
            it.trim().startsWith("cipher ") })
        assertTrue(profile.contains(
            "data-ciphers-fallback AES-256-CBC"))
    }

    @Test fun openVpnRawTabRemoteAndSanitize() {
        val raw = "client\n" +
            "remote\tvpn.example.com 1194 udp\n" +
            "reneg-sec 0\nverb 9\ncompress lz4\n" +
            "auth none\ncipher none\n" +
            "data-ciphers AES-256-GCM:none\n" +
            "<ca>\n-----BEGIN CERTIFICATE-----\nAAAA\n" +
            "-----END CERTIFICATE-----\n</ca>\n"
        val profile = OpenVpnProfile.build(cfg(Protocol.OPENVPN,
            mapOf("username" to "u", "password" to "p"),
            raw = raw))
        // Tab-separated remote recognized as a raw profile.
        assertTrue(profile.contains("remote\tvpn.example.com"))
        assertTrue(profile.contains("reneg-sec 3600"))
        assertFalse(profile.contains("reneg-sec 0"))
        assertTrue(profile.contains("verb 3"))
        assertFalse(profile.contains("verb 9"))
        assertFalse(profile.contains("compress lz4"))
        assertFalse(profile.lineSequence().any {
            it.trim() == "auth none" ||
                it.trim() == "cipher none" })
        assertTrue(profile.contains("data-ciphers AES-256-GCM"))
        assertFalse(profile.contains(":none"))
        // Existing redirect absent -> appended with ipv6.
        assertTrue(profile.contains("redirect-gateway def1 ipv6"))
    }

    @Test fun openVpnExistingSettingsRespected() {
        val raw = "client\nremote vpn.example.com 1194\n" +
            "ping-restart 120\ndhcp-option DNS 9.9.9.9\n" +
            "redirect-gateway def1\n"
        val profile = OpenVpnProfile.build(cfg(Protocol.OPENVPN,
            emptyMap(), raw = raw))
        // ping appended even though ping-restart exists
        // (regex must not match the longer directive).
        assertTrue(profile.contains("ping 10"))
        assertTrue(profile.contains("ping-restart 120"))
        assertFalse(profile.contains("ping-restart 60"))
        // Profile DNS present: no fallback injected.
        assertFalse(profile.contains("dhcp-option DNS 1.1.1.1"))
        // Existing redirect gains the ipv6 flag, not duplicated.
        assertEquals(1,
            profile.split("redirect-gateway").size - 1)
        assertTrue(profile.contains("redirect-gateway def1 ipv6"))
    }

    @Test fun openVpnCipherFamilyFix() {
        val raw = "client\nremote vpn.example.com 1194\n" +
            "data-ciphers CHACHA20-POLY1305:AES-256-CBC\n" +
            "data-ciphers-fallback AES-256-GCM\n" +
            "cipher AES-128-GCM\n"
        val profile = OpenVpnProfile.build(cfg(Protocol.OPENVPN,
            emptyMap(), raw = raw))
        assertTrue(profile.contains(
            "data-ciphers-fallback AES-256-CBC"))
        assertFalse(profile.lineSequence().any {
            it.trim().startsWith("cipher ") })
    }

    // ---------- Core log masking ----------
    @Test fun coreLogMaskHidesKeys() {
        val ssKey = "aGVsbG8td29ybGQta2V5LTEyMzQ1Njc4OTA=" // 36
        val masked = CoreLogMask.mask(
            "invalid key: $ssKey uuid=" +
                "123e4567-e89b-12d3-a456-426614174000 " +
                "secretKey: \"hunter2secret\" " +
                "ss://user:pass@host:8388")
        assertFalse(masked.contains(ssKey))
        assertFalse(masked.contains("123e4567"))
        assertFalse(masked.contains("hunter2secret"))
        assertFalse(masked.contains("user:pass"))
        // Short SS2022-style key after "invalid key".
        val short = CoreLogMask.mask(
            "invalid key: AbCdEfGh12345678+/== rest")
        assertFalse(short.contains("AbCdEfGh"))
    }

    // ---------- Amnezia generator / apply ----------
    @Test fun amneziaGenerateConstraintAndCleanup() {
        for (seed in 0 until 500) {
            val p = Amnezia.generate(Random(seed))
            assertTrue("s1+148 != s2+92 (seed $seed)",
                p.s1 + 148 != p.s2 + 92)
        }
        val conf = "[Interface]\nPrivateKey = x\n" +
            "I1 = <b 0x01>\nI5 = <r 10>\n" +
            "HeaderProtectionKey = abc\n" +
            "ContentPaddingAddition = 10-20\nJc = 9\n" +
            "[Peer]\nPublicKey = y\n"
        val out = Amnezia.applyToWireGuardConf(
            conf, Amnezia.generate(Random(1)))
        assertFalse(out.contains("I1 ="))
        assertFalse(out.contains("I5 ="))
        assertFalse(out.contains("HeaderProtectionKey"))
        assertFalse(out.contains("ContentPaddingAddition"))
        assertEquals(1, Regex("(?m)^Jc =").findAll(out).count())
    }

    // ---------- AwgParams present-but-invalid ----------
    @Test fun awgPresentButInvalidExplicit() {
        fun awg(raw: String) = AwgParams.fromConfig(
            cfg(Protocol.AMNEZIAWG, emptyMap(), raw = raw))
        assertNotNull(awg("Jc = abc").validate())
        assertNotNull(awg("S4 = 99").validate())
        assertNotNull(awg("Jc = -1").validate())
        assertNotNull(awg("H1 = 200-100").validate())
        assertNotNull(awg("H1 = xyz").validate())
        assertNotNull(
            awg("ContentPaddingAddition = 70000").validate())
        assertNotNull(awg("I1 = <x 3>").validate())
        assertNotNull(awg("Jc = 4\nJmin = 90\nJmax = 40")
            .validate())
        assertNull(awg("Jc = 4\nJmin = 40\nJmax = 90\n" +
            "S1 = 33\nS2 = 47\nH1 = 100-200\n" +
            "I1 = <b 0xc000000001><r 24>").validate())
        assertTrue(awg("S4 = 99").invalidParams.contains("S4"))
    }

    // ---------- WgInitiator: DH zero, timestamp, cookie ----------
    @Test fun wgLowOrderPeerKeyRejected() {
        val (priv, pub) = X25519.generateKeyPair()
        val init = WgInitiator(priv, pub, ByteArray(32),
            ByteArray(32), SecureRandom())
        try {
            init.buildInitiation()
            fail("all-zero DH must be rejected")
        } catch (e: IllegalStateException) {
            assertTrue(e.message!!.contains("low-order"))
        }
    }

    @Test fun tai64nStrictlyMonotonic() {
        val t0 = System.currentTimeMillis()
        val a = WgInitiator.nextTai64n(t0)
        val b = WgInitiator.nextTai64n(t0) // same millisecond
        val c = WgInitiator.nextTai64n(t0 - 60_000) // rollback
        fun cmp(x: ByteArray, y: ByteArray): Int {
            for (i in x.indices) {
                val d = (x[i].toInt() and 0xff) -
                    (y[i].toInt() and 0xff)
                if (d != 0) return d
            }
            return 0
        }
        assertTrue(cmp(b, a) > 0)
        assertTrue(cmp(c, b) > 0)
    }

    private fun cookieReply(initiation: ByteArray,
                            serverPub: ByteArray,
                            cookie: ByteArray): ByteArray {
        val pkt = ByteArray(64)
        pkt[0] = 3
        initiation.copyOfRange(4, 8).copyInto(pkt, 4)
        val nonce = ByteArray(24) { (it * 3 + 1).toByte() }
        nonce.copyInto(pkt, 8)
        val cookieKey = Blake2s.hash(
            "cookie--".toByteArray() + serverPub)
        val subKey = ChaChaPoly.hChaCha20(
            cookieKey, nonce.copyOf(16))
        var counter = 0L
        for (i in 0 until 8)
            counter = counter or
                ((nonce[16 + i].toLong() and 0xff) shl (8 * i))
        ChaChaPoly.encrypt(subKey, counter,
            initiation.copyOfRange(116, 132), cookie)
            .copyInto(pkt, 32)
        return pkt
    }

    @Test fun cookieOnlyWhileAwaitingAndExpiry() {
        val (clientPriv, clientPub) = X25519.generateKeyPair()
        val (_, serverPub) = X25519.generateKeyPair()
        val cookie = ByteArray(16) { 7 }
        val init = WgInitiator(clientPriv, clientPub, serverPub,
            ByteArray(32), SecureRandom())
        val initiation = init.buildInitiation()
        val reply = cookieReply(initiation, serverPub, cookie)
        // A fresh initiator that never sent an initiation must
        // not accept the (replayed) cookie reply.
        val idle = WgInitiator(clientPriv, clientPub, serverPub,
            ByteArray(32), SecureRandom())
        // Same sender index is required, so copy it over.
        initiation.copyOfRange(4, 8).copyInto(idle.senderIndex)
        assertFalse(idle.processCookieReply(reply))
        // The awaiting initiator accepts it.
        assertTrue(init.processCookieReply(reply))
        assertTrue(init.exportCookie()!!.contentEquals(cookie))
        // Expired cookie (~120s) is not sent in mac2; fresh is.
        val stale = WgInitiator(clientPriv, clientPub, serverPub,
            ByteArray(32), SecureRandom())
        stale.importCookie(cookie,
            System.currentTimeMillis() - 121_000)
        val staleMsg = stale.buildInitiation()
        assertTrue(staleMsg.copyOfRange(132, 148)
            .all { it == 0.toByte() })
        val fresh = WgInitiator(clientPriv, clientPub, serverPub,
            ByteArray(32), SecureRandom())
        fresh.importCookie(cookie, System.currentTimeMillis())
        val freshMsg = fresh.buildInitiation()
        assertFalse(freshMsg.copyOfRange(132, 148)
            .all { it == 0.toByte() })
    }

    // ---------- AmneziaWgClient config/source/CPA ----------
    @Test fun amneziaAddressRequiredAndAllowedInvalid() {
        val base = mapOf(
            "privateKey" to b64(ByteArray(32) { 1 }),
            "publicKey" to b64(ByteArray(32) { 2 }))
        val noAddress = AmneziaWgClient(
            cfg(Protocol.AMNEZIAWG, base),
            fakeTransport = Pair({ _: ByteArray -> },
                { _: Int -> null }))
        try {
            noAddress.connect(1_000)
            fail("missing Address must be an explicit error")
        } catch (e: IllegalStateException) {
            assertTrue(e.message!!.contains("Address"))
        }
        val badAllowed = AmneziaWgClient(
            cfg(Protocol.AMNEZIAWG, base + mapOf(
                "address" to "10.8.0.2/32",
                "allowedIps" to "10.0.0.0/8,999.0.0.0/8")),
            fakeTransport = Pair({ _: ByteArray -> },
                { _: Int -> null }))
        try {
            badAllowed.connect(1_000)
            fail("invalid AllowedIPs must be an explicit error")
        } catch (e: IllegalStateException) {
            assertTrue(e.message!!.contains("AllowedIPs"))
        }
    }

    @Test fun amneziaInboundSourceCheck() {
        fun v4Packet(src: String): ByteArray {
            val pkt = ByteArray(20)
            pkt[0] = 0x45
            pkt[3] = 20
            src.split('.').forEachIndexed { i, octet ->
                pkt[12 + i] = octet.toInt().toByte()
            }
            return pkt
        }
        val allowed = listOf("10.0.0.0" to 8)
        assertTrue(AmneziaWgClient.sourceAllowed(
            v4Packet("10.1.2.3"), allowed))
        assertFalse(AmneziaWgClient.sourceAllowed(
            v4Packet("192.168.1.1"), allowed))
        assertTrue(AmneziaWgClient.sourceAllowed(
            v4Packet("192.168.1.1"),
            listOf("0.0.0.0" to 0)))
        // v6 source against v4-only allowed: dropped.
        val v6 = ByteArray(40)
        v6[0] = 0x60
        assertFalse(AmneziaWgClient.sourceAllowed(v6, allowed))
        assertTrue(AmneziaWgClient.sourceAllowed(
            v6, listOf("::" to 0)))
    }

    @Test fun cpaBoundedByRealTunMtu() {
        // Packet already at MTU: no room for CPA.
        assertEquals(0, AmneziaWgClient.cpaExtra(
            10..40, packetSize = 1280, tunMtu = 1280,
            chosen = 40))
        // Room accounts for 16-byte plaintext rounding:
        // 1270 -> plain 1280, room 0 at MTU 1280.
        assertEquals(0, AmneziaWgClient.cpaExtra(
            10..40, packetSize = 1270, tunMtu = 1280,
            chosen = 40))
        // Small packet: chosen padding fits.
        assertEquals(40, AmneziaWgClient.cpaExtra(
            10..40, packetSize = 100, tunMtu = 1280,
            chosen = 40))
        // Room smaller than chosen: capped to room.
        assertEquals(32, AmneziaWgClient.cpaExtra(
            10..40, packetSize = 1248, tunMtu = 1280,
            chosen = 40))
    }
}
