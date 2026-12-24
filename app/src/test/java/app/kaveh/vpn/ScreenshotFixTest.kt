package app.kaveh.vpn

import app.kaveh.vpn.core.OpenVpnProfile
import app.kaveh.vpn.core.ProviderCatalog
import app.kaveh.vpn.core.ProviderImport
import app.kaveh.vpn.core.ProviderProtocolChoice
import app.kaveh.vpn.core.ProviderProtocolSelection
import app.kaveh.vpn.core.Protocol
import app.kaveh.vpn.core.ServerConfig
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** Saeid screenshots 2026-12-23: PrivateVPN OpenConnect
 *  showed «فعلاً سروری نیست» although the official
 *  help-centre AnyConnect list publishes 34 hosts. */
class ScreenshotFixTest {

    @Test fun privateVpnOpenConnectImportsOfficial34() {
        val base = listOf(ServerConfig(
            id = "x", name = "Berlin", protocol = Protocol.OPENVPN,
            host = "de-ber.pvdata.host", port = 1194,
            group = "PrivateVPN", city = "Berlin",
            countryCode = "DE"))
        val extra = ProviderCatalog.extraConfigs(
            "privatevpn", base, "user@example.com", "secret")
        val oc = extra.filter { it.protocol == Protocol.OPENCONNECT }
        assertEquals(34, oc.size)
        assertEquals(34, oc.map { it.host }.distinct().size)
        assertTrue(oc.all { it.host.endsWith(".ipdatafone.net") &&
            it.port == 443 && it.city.isNotBlank() &&
            it.countryCode.isNotBlank() })
        assertTrue(oc.any { it.host == "tw-tai2.ipdatafone.net" &&
            it.city == "Taipei" && it.countryCode == "TW" })
        assertTrue(oc.any { it.host == "uk-lon.ipdatafone.net" &&
            it.countryCode == "GB" })
        assertEquals("OpenConnect", ProviderProtocolSelection.labelFor(
            "privatevpn", ProviderProtocolChoice.OPENCONNECT))
    }

    @Test fun privateVpnHtmlParsesTai2Host() {
        val html = "tw-tai2.ipdatafone.net uk-lon.ipdatafone.net"
        val configs = ProviderImport.privateVpnFromHtml(
            html, "user@example.com", "secret")
        val oc = configs.filter {
            it.protocol == Protocol.OPENCONNECT }
        assertEquals(2, oc.size)
        assertTrue(oc.any { it.city == "Taipei" })
    }

    @Test fun surfsharkWindscribeManualComplete() {
        val ss = ProviderImport.surfsharkManual(
            "at-vie.prod.surfshark.com", "u", "p").first()
        val profile = OpenVpnProfile.build(ss)
        assertTrue(profile.contains("<ca>"))
        assertTrue(profile.contains("BEGIN CERTIFICATE"))
        assertTrue(profile.contains("<tls-auth>"))
        assertTrue(profile.contains("key-direction 1"))
        assertTrue(profile.contains("auth SHA512"))
        val ws = ProviderImport.windscribeManual(
            "fra-123.windscribe.com", "u", "p")
        assertEquals(16, ws.size)
        for (cfg in ws) {
            val p2 = OpenVpnProfile.build(cfg)
            assertTrue(p2.contains("BEGIN CERTIFICATE"))
            assertTrue(p2.contains("<tls-auth>"))
            assertTrue(p2.contains("auth SHA512"))
        }
    }
}
