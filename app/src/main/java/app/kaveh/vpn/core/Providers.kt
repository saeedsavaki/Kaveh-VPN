package app.kaveh.vpn.core

/**
 * Username/password provider profiles (bulk import: all servers come
 * together, not one by one). Credential type differs per provider and
 * the UI label MUST say so, otherwise users type their account email
 * where service credentials are required and it fails.
 *
 * Open choice (Saeid, pending): PrivateVPN+PIA first vs all four.
 * Mechanism supports either; default enabled = PrivateVPN + PIA.
 * No account has been live-tested yet.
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
    val needs2faField: Boolean = true,
)

object Providers {
    val all: List<ProviderProfile> = listOf(
        ProviderProfile(
            id = "privatevpn", displayName = "PrivateVPN",
            credentialKind = CredentialKind.ACCOUNT,
            serverListSource = "https://privatevpn.com/serverlist/",
            hostPatternNote = "*.pvdata.host OpenVPN 1194 UDP/443 TCP, SOCKS5 1080, " +
                "HTTP 8080; OpenConnect *.ipdatafone.net",
            protocols = listOf(Protocol.OPENVPN, Protocol.OPENCONNECT,
                Protocol.SOCKS, Protocol.HTTP),
            enabledByDefault = true
        ),
        ProviderProfile(
            id = "pia", displayName = "PIA",
            credentialKind = CredentialKind.ACCOUNT,
            serverListSource = "PIA public .ovpn files (openvpn.zip), *.privacy.network",
            hostPatternNote = "OpenVPN UDP/TCP from official .ovpn bundle",
            protocols = listOf(Protocol.OPENVPN),
            enabledByDefault = true
        ),
        ProviderProfile(
            id = "ipvanish", displayName = "IPVanish",
            credentialKind = CredentialKind.ACCOUNT,
            serverListSource = "https://configs.ipvanish.com/configs/configs.zip " +
                "(public all-servers OpenVPN configs)",
            hostPatternNote = "OpenVPN bulk import from official configs zip",
            protocols = listOf(Protocol.OPENVPN),
            enabledByDefault = true
        ),
        ProviderProfile(
            id = "torguard", displayName = "TorGuard",
            credentialKind = CredentialKind.SERVICE,
            serverListSource = "https://torguard.net/downloads/OpenVPN-TCP-Linux.zip " +
                "and OpenVPN-UDP-Linux.zip (public)",
            hostPatternNote = "VPN service credentials separate from website login " +
                "(client area; username may need @torguard). WireGuard only via " +
                "config generator behind login, so OpenVPN bulk import only.",
            protocols = listOf(Protocol.OPENVPN),
            enabledByDefault = false
        ),
        ProviderProfile(
            id = "nordvpn", displayName = "NordVPN",
            credentialKind = CredentialKind.SERVICE,
            serverListSource = "Nord public .ovpn archive (ovpn.zip), e.g. de978.nordvpn.com",
            hostPatternNote = "Service credentials from Nord Account > Manual setup; " +
                "OpenVPN UDP 1194 / TCP 443",
            protocols = listOf(Protocol.OPENVPN),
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
