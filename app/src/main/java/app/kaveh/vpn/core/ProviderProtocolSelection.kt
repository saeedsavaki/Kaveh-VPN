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
        // Transport spellings: udp/udp4/udp6, tcp/tcp4/
        // tcp-client. Anything else (tls/quic/junk) is
        // neither — it used to fall into UDP by != tcp.
        // Missing transport keeps the legacy UDP default.
        OPENVPN_UDP -> c.protocol == Protocol.OPENVPN &&
            (c.params["transport"] ?: "udp").lowercase()
                .let { it.isBlank() || it.startsWith("udp") }
        OPENVPN_TCP -> c.protocol == Protocol.OPENVPN &&
            (c.params["transport"] ?: "").lowercase()
                .startsWith("tcp")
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
            // OpenConnect: official 34-host AnyConnect list
            // (help.privatevpn.com) in ProviderCatalog.
            "privatevpn" -> listOf(
                ProviderProtocolChoice.OPENVPN_UDP,
                ProviderProtocolChoice.OPENVPN_TCP,
                ProviderProtocolChoice.OPENCONNECT,
                ProviderProtocolChoice.L2TP,
                ProviderProtocolChoice.SOCKS5,
                ProviderProtocolChoice.HTTP_PROXY)
            // No PIA SOCKS5 choice: it needs separate generated
            // proxy credentials, not the account login.
            "pia" -> listOf(
                ProviderProtocolChoice.OPENVPN_UDP,
                ProviderProtocolChoice.OPENVPN_TCP)
            // IPVanish TCP: official configs.zip is UDP 443
            // only, but IPVanish allows OpenVPN TCP/UDP on
            // 443+1194 on the same hosts (support.ipvanish
            // .com, rechecked 2026-12-23); ProviderCatalog
            // clones the official hosts to those combos.
            "ipvanish" -> listOf(
                ProviderProtocolChoice.OPENVPN_UDP,
                ProviderProtocolChoice.OPENVPN_TCP)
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
            // Surfshark manual/bulk generates UDP 1194 and
            // TCP 1443; TCP was missing here, so the TCP
            // config could never be selected (2026-12-23).
            "surfshark" -> listOf(
                ProviderProtocolChoice.OPENVPN_UDP,
                ProviderProtocolChoice.OPENVPN_TCP)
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
            // Credential-blind collapse dropped a second
            // account's copy on the same host: identity
            // includes username/password/raw material.
            .distinctBy {
                "${it.protocol}|${it.host.lowercase()}|" +
                    "${it.port}|" +
                    (it.params["transport"] ?: "")
                        .lowercase() + "|" +
                    (it.params["username"] ?: "")
                        .lowercase() + "|" +
                    (it.params["password"] ?: "") + "|" +
                    it.raw.hashCode()
            }

    /** Checkbox label. PrivateVPN OpenConnect imports the
     *  official 34-host AnyConnect list (ProviderCatalog),
     *  so it is a plain label like every other choice. */
    fun labelFor(providerId: String,
                 choice: ProviderProtocolChoice): String =
        choice.label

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
        // null = never saved -> all on. An explicitly saved
        // empty string = user unticked everything; that must
        // survive leaving and re-entering the screen.
        if (saved == null) return choices.toSet()
        if (saved.isBlank()) return emptySet()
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
