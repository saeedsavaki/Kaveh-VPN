package app.kaveh.vpn.core

/**
 * Servers-section filter chips. Saeid 2026-12-20: OpenVPN UDP and
 * TCP must be separate sections because their ping tests differ
 * (UDP hard-reset probe vs TCP connect probe).
 */
sealed class ServerFilter(val label: String) {
    data object All : ServerFilter("All")
    data class ByProtocol(val protocol: Protocol) :
        ServerFilter(protocol.label)
    data object OpenVpnUdp : ServerFilter("OpenVPN UDP")
    data object OpenVpnTcp : ServerFilter("OpenVPN TCP")

    fun matches(c: ServerConfig): Boolean = when (this) {
        All -> true
        is ByProtocol -> c.protocol == protocol
        OpenVpnUdp -> ProviderProtocolChoice.OPENVPN_UDP.matches(c)
        OpenVpnTcp -> ProviderProtocolChoice.OPENVPN_TCP.matches(c)
    }
}

object ServerFilters {
    /** Chips for protocols actually present; OpenVPN appears as
     *  UDP/TCP chips (only transports present), never merged. */
    fun options(configs: List<ServerConfig>): List<ServerFilter> {
        val out = mutableListOf<ServerFilter>(ServerFilter.All)
        for (p in Protocol.entries) {
            if (p == Protocol.OPENVPN) {
                if (configs.any { ServerFilter.OpenVpnUdp.matches(it) })
                    out += ServerFilter.OpenVpnUdp
                if (configs.any { ServerFilter.OpenVpnTcp.matches(it) })
                    out += ServerFilter.OpenVpnTcp
            } else if (configs.any { it.protocol == p }) {
                out += ServerFilter.ByProtocol(p)
            }
        }
        return out
    }

    fun count(configs: List<ServerConfig>, f: ServerFilter): Int =
        configs.count { f.matches(it) }

    fun apply(configs: List<ServerConfig>, f: ServerFilter):
            List<ServerConfig> = configs.filter { f.matches(it) }
}

/**
 * Server-list sections (Saeid 2026-12-22: «کل بخش بندیت مسخرس»).
 * ONE level only: sections are by SOURCE (PrivateVPN, subscription
 * name, Manual, VPN Gate, ...). Protocol chips are filters, never
 * sections — there is no "All (84)" or "L2TP (83)" header. A
 * section's count and its test button cover exactly the cards
 * under it after filter + search.
 */
object ServerSections {
    data class Section(val name: String,
                       val configs: List<ServerConfig>) {
        val count: Int get() = configs.size
    }

    /** Source name for a config. Legacy VPN Gate imports carried
     *  the protocol in the group ("VPN Gate L2TP"); the source is
     *  VPN Gate, the protocol is the chip's job. */
    fun sourceOf(c: ServerConfig): String {
        val g = c.group.trim()
        return when {
            g.isEmpty() -> "Manual"
            g == "VPN Gate" || g.startsWith("VPN Gate ") -> "VPN Gate"
            else -> g
        }
    }

    fun sections(configs: List<ServerConfig>, filter: ServerFilter,
                 search: String,
                 sortByPing: Boolean = false): List<Section> {
        val shown = ServerSearch.apply(
            ServerFilters.apply(configs, filter), search)
        return shown.groupBy { sourceOf(it) }
            .map { (name, list) -> Section(name,
                if (sortByPing) ConfigTools.sortByPing(list) else list) }
    }
}

/** Live search in the server lists (Saeid: «یه قسمت سرچ هم باشه»).
 *  Matches name, city, country code, protocol, group and host,
 *  case-insensitive; every word in the query must match somewhere. */
object ServerSearch {
    fun matches(c: ServerConfig, query: String): Boolean {
        val q = query.trim().lowercase()
        if (q.isEmpty()) return true
        val hay = listOf(c.name, c.city, c.countryCode, c.group,
            c.host, c.protocol.label, c.displayProtocolLabel,
            c.displayLocation).joinToString(" ").lowercase()
        return q.split(Regex("\\s+")).all { it in hay }
    }

    fun apply(configs: List<ServerConfig>, query: String):
            List<ServerConfig> =
        if (query.isBlank()) configs
        else configs.filter { matches(it, query) }
}
