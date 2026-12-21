package app.kaveh.vpn.core

/**
 * Extra protocols per provider beyond the OpenVPN zip/serverlist,
 * from official sites + manual-setup tutorials (researched
 * 2026-12-20; sources in internal notes). Only protocols our
 * engines support are generated; IKEv2/PPTP have no engine yet
 * (honest gap), app-only protocols (NordWhisper, Dausos) cannot
 * be imported.
 *
 * TorGuard (torguard.net/network/vpn-servers + support guides):
 * same <location>.torguard.org hosts serve OpenVPN, WireGuard,
 * OpenConnect (443), L2TP/IPsec (PSK "torguard"), SSTP (443).
 * NordVPN: no L2TP/PPTP since 2018, no SSTP/OpenConnect; fixed
 * SOCKS5 list on *.socks.nordhold.net:1080, service credentials.
 * Surfshark: only OpenVPN/WireGuard/IKEv2/Dausos — nothing extra
 * importable beyond the manual host config.
 */
object ProviderCatalog {

    private val NORD_SOCKS_HOSTS = listOf(
        "nl.socks.nordhold.net", "se.socks.nordhold.net",
        "us.socks.nordhold.net", "amsterdam.nl.socks.nordhold.net",
        "atlanta.us.socks.nordhold.net",
        "chicago.us.socks.nordhold.net",
        "dallas.us.socks.nordhold.net",
        "los-angeles.us.socks.nordhold.net",
        "new-york.us.socks.nordhold.net",
        "phoenix.us.socks.nordhold.net",
        "san-francisco.us.socks.nordhold.net",
        "stockholm.se.socks.nordhold.net",
    )

    fun extraConfigs(providerId: String, base: List<ServerConfig>,
                     username: String,
                     password: String): List<ServerConfig> =
        when (providerId) {
            "torguard" -> torGuardExtra(base, username, password)
            "nordvpn" -> NORD_SOCKS_HOSTS.map { host ->
                ServerConfig(
                    id = "nordvpn-socks-$host",
                    name = "NordVPN SOCKS5 · $host",
                    protocol = Protocol.SOCKS, host = host, port = 1080,
                    group = "NordVPN",
                    params = mapOf("username" to username,
                        "password" to password))
            }
            "privatevpn" -> privateVpnExtra(base, username, password)
            "pia" -> piaExtra(base, username, password)
            "ipvanish" -> ipVanishExtra(base, username, password)
            else -> emptyList()
        }

    private fun torGuardExtra(base: List<ServerConfig>,
                              username: String,
                              password: String): List<ServerConfig> {
        // Real .ovpn remotes are <loc>.torguard.com (verified in
        // the official zip); older lists used .torguard.org.
        // Accept both or extras are never built.
        val hosts = base.map { it.host.lowercase() }
            .filter { it.endsWith(".torguard.org") ||
                it.endsWith(".torguard.com") }.distinct()
        return hosts.flatMap { host ->
            val label = host.removeSuffix(".torguard.org")
                .removeSuffix(".torguard.com")
            listOf(
                ServerConfig(
                    id = "torguard-oc-$host",
                    name = "TorGuard OpenConnect · $label",
                    protocol = Protocol.OPENCONNECT, host = host,
                    port = 443, group = "TorGuard",
                    params = mapOf("username" to username,
                        "password" to password)),
                ServerConfig(
                    id = "torguard-l2tp-$host",
                    name = "TorGuard L2TP/IPsec · $label",
                    protocol = Protocol.L2TP, host = host,
                    port = 1701, group = "TorGuard",
                    params = mapOf("username" to username,
                        "password" to password, "psk" to "torguard")),
                ServerConfig(
                    id = "torguard-sstp-$host",
                    name = "TorGuard SSTP · $label",
                    protocol = Protocol.SSTP, host = host,
                    port = 443, group = "TorGuard",
                    params = mapOf("username" to username,
                        "password" to password)),
            )
        }
    }

    // PrivateVPN (official help, checked 2026-12-20): main
    // *.pvdata.host list also serves L2TP/IPsec (PSK "privatvpn"),
    // SOCKS5:1080 and HTTP proxy:8080. AnyConnect/OpenConnect is a
    // SEPARATE shorter list on *.ipdatafone.net — never derive it
    // by domain-swapping (would fabricate locations).
    private fun privateVpnExtra(base: List<ServerConfig>,
                                username: String,
                                password: String): List<ServerConfig> {
        val hosts = base.map { it.host }
            .filter { it.endsWith(".pvdata.host") }.distinct()
        return hosts.flatMap { host ->
            val label = host.removeSuffix(".pvdata.host")
            listOf(
                ServerConfig(
                    id = "privatevpn-l2tp-$host",
                    name = "PrivateVPN L2TP/IPsec · $label",
                    protocol = Protocol.L2TP, host = host,
                    port = 1701, group = "PrivateVPN",
                    params = mapOf("username" to username,
                        "password" to password, "psk" to "privatvpn")),
                ServerConfig(
                    id = "privatevpn-socks-$host",
                    name = "PrivateVPN SOCKS5 · $label",
                    protocol = Protocol.SOCKS, host = host,
                    port = 1080, group = "PrivateVPN",
                    params = mapOf("username" to username,
                        "password" to password)),
                ServerConfig(
                    id = "privatevpn-http-$host",
                    name = "PrivateVPN HTTP proxy · $label",
                    protocol = Protocol.HTTP, host = host,
                    port = 8080, group = "PrivateVPN",
                    params = mapOf("username" to username,
                        "password" to password)),
            )
        }
    }

    // PIA SOCKS5 (proxy-nl.privateinternetaccess.com:1080) needs
    // SEPARATE generated proxy credentials from the account panel;
    // the account username/password Kaveh stores will not auth.
    // Generating it with account creds fabricated a broken config
    // (and masked zip-download failures as success), so generate
    // nothing; UI explains. No L2TP/PPTP/SSTP/OpenConnect either.
    private fun piaExtra(base: List<ServerConfig>, username: String,
                         password: String): List<ServerConfig> =
        emptyList()

    // IPVanish: L2TP/PPTP/SSTP/IPSec RETIRED (2022/2026) — must
    // not be generated. IKEv2 exists (*.vpn.ipvanish.com) but
    // Kaveh has no IKEv2 engine yet; SOCKS5 host list is separate
    // and not fully published, so nothing extra is generated.
    private fun ipVanishExtra(base: List<ServerConfig>,
                              username: String,
                              password: String): List<ServerConfig> =
        emptyList()
}
