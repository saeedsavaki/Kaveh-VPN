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
