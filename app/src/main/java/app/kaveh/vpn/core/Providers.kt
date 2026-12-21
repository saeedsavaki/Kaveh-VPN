package app.kaveh.vpn.core

/**
 * Username/password provider profiles (bulk import: all servers come
 * together, not one by one). Credential type differs per provider and
 * the UI label MUST say so, otherwise users type their account email
 * where service credentials are required and it fails.
 *
 * Default enabled = PrivateVPN + PIA + IPVanish (account
 * credentials); the rest are available in the same form.
 * No account has been live-tested yet.
 *
 * Server lists ship inside the APK (ProviderCatalog bundled
 * snapshot 2026-12-21) so import works with no other VPN from a
 * filtered network; the official URLs below are only the
 * optional online refresh source. Surfshark/Windscribe lists
 * are behind login, so they stay manual-host (already offline).
 */
enum class CredentialKind(val labelFa: String, val labelEn: String) {
    ACCOUNT("یوزر/پسورد حساب", "Account username / password"),
    SERVICE("یوزر/پسورد سرویس (نه ایمیل حساب)", "Service username / password (not account email)"),
    MANUAL("یوزر/پسورد دستی (نه ایمیل حساب)", "Manual username / password (not account email)")
}

data class ProviderProfile(
    val id: String,
    val displayName: String,
    val credentialKind: CredentialKind,
    val serverListSource: String,
    val hostPatternNote: String,
    val protocols: List<Protocol>,
    val enabledByDefault: Boolean,
    // Saeid removed the 2FA field (2026-12-21): no provider
    // form asks for a 2FA code anymore.
    val needs2faField: Boolean = false,
)

object Providers {
    val all: List<ProviderProfile> = listOf(
        ProviderProfile(
            id = "privatevpn", displayName = "PrivateVPN",
            credentialKind = CredentialKind.ACCOUNT,
            serverListSource = "Bundled catalog 2026-12-21 (83 hosts); refresh: https://privatevpn.com/serverlist/",
            hostPatternNote = "*.pvdata.host OpenVPN 1194 UDP/443 TCP, L2TP/IPsec, " +
                "SOCKS5 1080, HTTP 8080. OpenConnect *.ipdatafone.net list is " +
                "not on the official page anymore (checked 2026-12-21), so " +
                "OpenConnect currently imports 0.",
            protocols = listOf(Protocol.OPENVPN, Protocol.OPENCONNECT,
                Protocol.L2TP, Protocol.SOCKS, Protocol.HTTP),
            enabledByDefault = true
        ),
        ProviderProfile(
            id = "pia", displayName = "PIA",
            credentialKind = CredentialKind.ACCOUNT,
            serverListSource = "Bundled catalog 2026-12-21 (166 hosts); refresh: PIA openvpn.zip + openvpn-tcp.zip",
            hostPatternNote = "OpenVPN UDP 1198 / TCP 502, *.privacy.network",
            protocols = listOf(Protocol.OPENVPN),
            enabledByDefault = true
        ),
        ProviderProfile(
            id = "ipvanish", displayName = "IPVanish",
            credentialKind = CredentialKind.ACCOUNT,
            serverListSource = "Bundled catalog 2026-12-21 (3619 hosts); " +
                "refresh: https://configs.ipvanish.com/configs/configs.zip",
            hostPatternNote = "OpenVPN UDP 443 only in official bundle (no TCP list published)",
            protocols = listOf(Protocol.OPENVPN),
            enabledByDefault = true
        ),
        ProviderProfile(
            id = "torguard", displayName = "TorGuard",
            credentialKind = CredentialKind.SERVICE,
            serverListSource = "Bundled catalog 2026-12-21 (52 hosts); refresh: " +
                "torguard.net OpenVPN-TCP/UDP-Linux zips",
            hostPatternNote = "VPN service credentials separate from website login " +
                "(client area; username may need @torguard). WireGuard only via " +
                "config generator behind login. OpenVPN UDP/TCP 1195 plus " +
                "OpenConnect/L2TP/SSTP on the same hosts.",
            protocols = listOf(Protocol.OPENVPN, Protocol.OPENCONNECT,
                Protocol.L2TP, Protocol.SSTP),
            enabledByDefault = false
        ),
        ProviderProfile(
            id = "nordvpn", displayName = "NordVPN",
            credentialKind = CredentialKind.SERVICE,
            serverListSource = "Bundled catalog 2026-12-21 (7671 servers); refresh: Nord ovpn.zip",
            hostPatternNote = "Service credentials from Nord Account > Manual setup; " +
                "OpenVPN UDP/TCP remote IP ports 1231-1234, SOCKS5 1080",
            protocols = listOf(Protocol.OPENVPN, Protocol.SOCKS),
            enabledByDefault = false
        ),
        ProviderProfile(
            id = "surfshark", displayName = "Surfshark",
            credentialKind = CredentialKind.MANUAL,
            serverListSource = "Location list behind account login (not public), " +
                "e.g. at-vie.prod.surfshark.com",
            hostPatternNote = "Manual credentials from VPN > Manual setup",
            protocols = listOf(Protocol.OPENVPN),
            enabledByDefault = false
        ),
        ProviderProfile(
            id = "windscribe", displayName = "Windscribe",
            credentialKind = CredentialKind.MANUAL,
            serverListSource = "OpenVPN config generator behind account " +
                "login (not public); host like fra-123.windscribe.com",
            hostPatternNote = "OpenVPN username/password from " +
                "windscribe.com/getconfig/openvpn (not account password)",
            protocols = listOf(Protocol.OPENVPN),
            enabledByDefault = false
        ),
    )

    fun enabled(): List<ProviderProfile> = all.filter { it.enabledByDefault }
}
