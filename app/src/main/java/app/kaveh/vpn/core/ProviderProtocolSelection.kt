package app.kaveh.vpn.core

/**
 * Which protocols to import from a username/password provider.
 * Saeid 2026-12-20: «همه پروتکلا با هم اد میشن شاید بخام یه
 * پروتکل فقط اد کنم» — bulk import must let him pick, e.g.
 * only OpenConnect or only OpenVPN UDP, instead of everything.
 *
 * Choices mirror what the import actually generates per provider
 * (ProviderImport + ProviderCatalog, official sources checked
 * 2026-12-20). No choice is shown for a protocol we cannot
 * generate (e.g. WireGuard needs per-account key generation
 * behind login; IKEv2/PPTP have no engine).
 */
enum class ProviderProtocolChoice(val label: String) {
    OPENVPN_UDP("OpenVPN UDP"),
    OPENVPN_TCP("OpenVPN TCP"),
    OPENCONNECT("OpenConnect"),
    L2TP("L2TP"),
    SSTP("SSTP"),
    SOCKS5("SOCKS5"),
    HTTP_PROXY("HTTP proxy");

    fun matches(c: ServerConfig): Boolean = when (this) {
        OPENVPN_UDP -> c.protocol == Protocol.OPENVPN &&
            (c.params["transport"] ?: "udp").lowercase() != "tcp"
        OPENVPN_TCP -> c.protocol == Protocol.OPENVPN &&
            (c.params["transport"] ?: "").lowercase() == "tcp"
        OPENCONNECT -> c.protocol == Protocol.OPENCONNECT
        L2TP -> c.protocol == Protocol.L2TP
        SSTP -> c.protocol == Protocol.SSTP
        SOCKS5 -> c.protocol == Protocol.SOCKS
        HTTP_PROXY -> c.protocol == Protocol.HTTP
    }
}

object ProviderProtocolSelection {

    /** Protocols the import generates for each provider. */
    fun choicesFor(providerId: String): List<ProviderProtocolChoice> =
        when (providerId) {
            // No PrivateVPN OpenConnect choice: the official
            // server list no longer publishes OpenConnect hosts
            // (checked 2026-12-21), so it would import zero.
            "privatevpn" -> listOf(
                ProviderProtocolChoice.OPENVPN_UDP,
                ProviderProtocolChoice.OPENVPN_TCP,
                ProviderProtocolChoice.L2TP,
                ProviderProtocolChoice.SOCKS5,
                ProviderProtocolChoice.HTTP_PROXY)
            // No PIA SOCKS5 choice: it needs separate generated
            // proxy credentials, not the account login.
            "pia" -> listOf(
                ProviderProtocolChoice.OPENVPN_UDP,
                ProviderProtocolChoice.OPENVPN_TCP)
            // No IPVanish TCP choice: no official TCP list is
            // published, so it would import zero.
            "ipvanish" -> listOf(
                ProviderProtocolChoice.OPENVPN_UDP)
            "torguard" -> listOf(
                ProviderProtocolChoice.OPENVPN_UDP,
                ProviderProtocolChoice.OPENVPN_TCP,
                ProviderProtocolChoice.OPENCONNECT,
                ProviderProtocolChoice.L2TP,
                ProviderProtocolChoice.SSTP)
            "nordvpn" -> listOf(
                ProviderProtocolChoice.OPENVPN_UDP,
                ProviderProtocolChoice.OPENVPN_TCP,
                ProviderProtocolChoice.SOCKS5)
            "surfshark" -> listOf(ProviderProtocolChoice.OPENVPN_UDP)
            "windscribe" -> listOf(
                ProviderProtocolChoice.OPENVPN_UDP,
                ProviderProtocolChoice.OPENVPN_TCP)
            else -> emptyList()
        }

    /**
     * Keep only configs whose protocol choice is selected.
     * Empty selection imports nothing (UI blocks that case).
     * Exact duplicates (same protocol/host/port/transport, e.g.
     * PrivateVPN SOCKS from both the serverlist and the catalog)
     * are collapsed.
     */
    fun filter(configs: List<ServerConfig>,
               selected: Set<ProviderProtocolChoice>):
            List<ServerConfig> =
        configs.filter { c -> selected.any { it.matches(c) } }
            .distinctBy {
                "${it.protocol}|${it.host.lowercase()}|${it.port}|" +
                    (it.params["transport"] ?: "")
            }

    /** Count per choice, for the preview line in the UI. */
    fun counts(configs: List<ServerConfig>,
               choices: List<ProviderProtocolChoice>):
            Map<ProviderProtocolChoice, Int> =
        choices.associateWith { ch ->
            filter(configs, setOf(ch)).size
        }

    // Persistence: comma-separated enum names per provider.
    // Unknown/removed names are ignored; a saved selection that
    // no longer intersects the provider's choices falls back to
    // all-selected so an update can never strand the user with
    // an empty import.
    fun encode(selected: Set<ProviderProtocolChoice>): String =
        selected.joinToString(",") { it.name }

    fun decode(saved: String?, providerId: String):
            Set<ProviderProtocolChoice> {
        val choices = choicesFor(providerId)
        if (saved.isNullOrBlank()) return choices.toSet()
        val parsed = saved.split(',')
            .mapNotNull { name ->
                ProviderProtocolChoice.entries
                    .firstOrNull { it.name == name.trim() }
            }
            .filter { it in choices }
            .toSet()
        return parsed.ifEmpty { choices.toSet() }
    }
}
