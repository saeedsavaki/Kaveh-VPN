package app.kaveh.vpn

import app.kaveh.vpn.core.*
import app.kaveh.vpn.core.openconnect.NcEngine
import app.kaveh.vpn.core.ppp.MppeDirection
import app.kaveh.vpn.core.ppp.MppeKeys
import org.junit.Assert.*
import org.junit.Test

/** Claude review of v0.7-beta: WG-full LAN + NC reauth. */
class Vc382ClaudeReviewTest {

    private fun wg(allowed: String?) = ServerConfig(
        "1", "x", Protocol.WIREGUARD, "example.com", 51820,
        params = mapOf(
            "privateKey" to
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "publicKey" to
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "address" to "10.0.0.2/32, fd00::2/128") +
            (allowed?.let { mapOf("allowedIPs" to it) }
                ?: emptyMap()))

    private fun tunPrivateDirect(json: String): Boolean =
        json.contains("\"inboundTag\": [\"tun\"], \"ip\": [")

    @Test fun wgFullIranOffPrivateRidesTunnel() {
        val json = XrayConfigBuilder.build(
            wg("0.0.0.0/0, ::/0"), iranDirect = false)
        assertFalse(tunPrivateDirect(json))
    }

    @Test fun wgFullAbsentAllowedIranOff() {
        val json = XrayConfigBuilder.build(
            wg(null), iranDirect = false)
        assertFalse(tunPrivateDirect(json))
    }

    @Test fun wgFullIranOnKeepsPrivateDirect() {
        val json = XrayConfigBuilder.build(
            wg("0.0.0.0/0, ::/0"), iranDirect = true)
        assertTrue(tunPrivateDirect(json))
    }

    @Test fun wgSplitKeepsPrivateDirect() {
        val json = XrayConfigBuilder.build(
            wg("10.0.0.0/8"), iranDirect = false)
        assertTrue(tunPrivateDirect(json))
    }

    @Test fun vlessKeepsPrivateDirect() {
        val vless = ServerConfig(
            "1", "x", Protocol.VLESS, "example.com", 443,
            params = mapOf("uuid" to
                "11111111-1111-1111-1111-111111111111",
                "id" to
                "11111111-1111-1111-1111-111111111111"))
        val json = XrayConfigBuilder.build(
            vless, iranDirect = false)
        assertTrue(tunPrivateDirect(json))
    }

    @Test fun twoMasqueLinksBothSurviveParseMany() {
        val priv = "MHcCAQEEIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8goAoGCCqGSM49AwEHoUQDQgAEAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4_QA"
        fun link(host: String) = "masque://$priv@$host:443" +
            "?publickey=MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4/QA==" +
            "&address=172.16.0.2/32&profile=cloudflare"
        val many = ConfigParser.parseMany(
            link("162.159.198.2") + "\n" +
                link("162.159.199.1"), "Manual")
        assertEquals(2, many.size)
    }

    @Test fun chainCodecCommaSpaceUsername() {
        val ids = listOf("Manual~manual-l2tp-udp-h-1701-" +
            "user name,1", "other")
        assertEquals(ids, ChainCodec.decode(
            ChainCodec.encode(ids)))
    }

    @Test fun mppeFlushKeepsCountAndResyncs() {
        val keys = MppeKeys("clientPass",
            ByteArray(24) { it.toByte() })
        val enc = MppeDirection(
            keys.initialSessionKey(true, 128), 128,
            stateless = false)
        val dec = MppeDirection(
            keys.initialSessionKey(true, 128), 128,
            stateless = false)
        repeat(3) {
            val f = enc.encrypt(
                byteArrayOf(0, 0x21) + "p$it".toByteArray())
            assertNotNull(dec.decrypt(f))
        }
        enc.flushForReset()
        val f = enc.encrypt(
            byteArrayOf(0, 0x21) + "after".toByteArray())
        // Count continues (3), A bit set.
        val header = ((f[0].toInt() and 0xff) shl 8) or
            (f[1].toInt() and 0xff)
        assertEquals(3, header and 0x0fff)
        assertTrue(header and 0x8000 != 0)
        val plain = dec.decrypt(f)!!
        assertEquals("after",
            String(plain.copyOfRange(2, plain.size)))
    }

    @Test fun wgSplitV6DnsOutsideDirect() {
        val cfg = wg("10.0.0.0/8").copy(params =
            wg("10.0.0.0/8").params +
                ("dns" to "2606:4700:4700::1111"))
        assertEquals("direct",
            XrayConfigBuilder.dnsModuleTag(cfg, "1.1.1.1"))
        assertTrue(XrayConfigBuilder.ipv6InCidr(
            "fd00::5", "fd00::/8"))
        assertFalse(XrayConfigBuilder.ipv6InCidr(
            "2606:4700:4700::1111", "fd00::/8"))
    }

    @Test fun reauthOtpMessageAsksFreshCode() {
        assertTrue(NcEngine.reauthFailMessage(
            "خطا", hasOtp = true).contains("کد تازه"))
        assertEquals("خطا", NcEngine.reauthFailMessage(
            "خطا", hasOtp = false))
    }
}
