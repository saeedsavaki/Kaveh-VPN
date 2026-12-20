package app.kaveh.vpn.core

import java.net.URLDecoder
import java.util.Base64

enum class Protocol(val label: String) {
    VLESS("VLESS"), VMESS("VMess"), TROJAN("Trojan"), SHADOWSOCKS("Shadowsocks"),
    HYSTERIA2("Hysteria2"), WIREGUARD("WireGuard"), AMNEZIAWG("WireGuard Amnezia"),
    SOCKS("SOCKS"), HTTP("HTTP"), SSTP("SSTP"), L2TP("L2TP"),
    OPENVPN("OpenVPN"), OPENCONNECT("OpenConnect"), UNKNOWN("Unknown")
}

/** How a ping/speed number was obtained. UI must never present a
 *  handshake estimate as a full connection result. */
enum class TestLevel { NONE, HANDSHAKE, FULL_CONNECTION }

data class ServerConfig(
    val id: String,
    val name: String,
    val protocol: Protocol,
    val host: String,
    val port: Int,
    val group: String = "Manual",
    val city: String = "",
    val countryCode: String = "",
    val raw: String = "",
    val params: Map<String, String> = emptyMap(),
    val pingMs: Long? = null,
    val speedMbps: Double? = null,
    val testLevel: TestLevel = TestLevel.NONE,
    val isWarpGenerated: Boolean = false,
    // Per-config usage stats (Saeid item 5): persisted across sessions.
    // Real counters wire up with the engine connection (phase 2);
    // until then these stay at recorded values, never invented.
    val usedBytes: Long = 0,
    val avgSpeedMbps: Double? = null,
    val sessions: Int = 0,
) {
    /** City only in UI (Saeid: country names do not appear). */
    val displayLocation: String get() = city.ifBlank { name }
}

object ConfigParser {

    fun parseLink(link: String, group: String = "Manual"): ServerConfig? {
        val t = link.trim()
        return when {
            t.startsWith("vless://") -> parseUrlStyle(t, Protocol.VLESS, group)
            t.startsWith("trojan://") -> parseUrlStyle(t, Protocol.TROJAN, group)
            t.startsWith("hysteria2://") || t.startsWith("hy2://") ->
                parseUrlStyle(t, Protocol.HYSTERIA2, group)
            t.startsWith("vmess://") -> parseVmess(t, group)
            t.startsWith("ss://") -> parseShadowsocks(t, group)
            t.startsWith("socks://") || t.startsWith("socks5://") ->
                parseUrlStyle(t, Protocol.SOCKS, group)
            t.startsWith("http://") || t.startsWith("https://") ->
                parseUrlStyle(t, Protocol.HTTP, group)
            t.startsWith("wireguard://") || t.startsWith("wg://") ->
                parseUrlStyle(t, Protocol.WIREGUARD, group)
            else -> null
        }
    }

    private fun splitFragment(s: String): Pair<String, String> {
        val i = s.indexOf('#')
        return if (i >= 0) s.substring(0, i) to urlDecode(s.substring(i + 1))
        else s to ""
    }

    private fun urlDecode(s: String): String =
        try { URLDecoder.decode(s, "UTF-8") } catch (e: Exception) { s }

    private fun parseQuery(q: String?): Map<String, String> {
        if (q.isNullOrBlank()) return emptyMap()
        return q.split('&').mapNotNull {
            val kv = it.split('=', limit = 2)
            if (kv.size == 2) urlDecode(kv[0]) to urlDecode(kv[1]) else null
        }.toMap()
    }

    /** scheme://userinfo@host:port?query#name */
    private fun parseUrlStyle(link: String, proto: Protocol, group: String): ServerConfig? {
        val (main, name) = splitFragment(link)
        val afterScheme = main.substringAfter("://")
        val query = afterScheme.substringAfter('?', "")
        val authority = afterScheme.substringBefore('?')
        val userinfo = if ('@' in authority) authority.substringBeforeLast('@') else ""
        val hostPort = if ('@' in authority) authority.substringAfterLast('@') else authority
        val host = hostPort.substringBeforeLast(':').trim('[', ']')
        val port = hostPort.substringAfterLast(':', "").toIntOrNull() ?: defaultPort(proto)
        if (host.isBlank()) return null
        val params = parseQuery(query).toMutableMap()
        if (userinfo.isNotBlank()) params["userinfo"] = urlDecode(userinfo)
        return ServerConfig(
            id = link.hashCode().toString(), name = name.ifBlank { host },
            protocol = proto, host = host, port = port, group = group,
            raw = link, params = params
        )
    }

    private fun defaultPort(p: Protocol): Int = when (p) {
        Protocol.SOCKS -> 1080; Protocol.HTTP -> 8080; Protocol.WIREGUARD -> 51820
        else -> 443
    }

    private fun b64DecodeLoose(s: String): String? {
        val cleaned = s.trim().replace('-', '+').replace('_', '/')
        val padded = cleaned + "=".repeat((4 - cleaned.length % 4) % 4)
        return try { String(Base64.getDecoder().decode(padded), Charsets.UTF_8) }
        catch (e: Exception) { null }
    }

    /** vmess://base64(json) */
    private fun parseVmess(link: String, group: String): ServerConfig? {
        val json = b64DecodeLoose(link.removePrefix("vmess://")) ?: return null
        fun field(k: String): String =
            Regex(""""$k"\s*:\s*"?([^",}]*)"?""").find(json)?.groupValues?.get(1) ?: ""
        val host = field("add"); if (host.isBlank()) return null
        return ServerConfig(
            id = link.hashCode().toString(),
            name = field("ps").ifBlank { host },
            protocol = Protocol.VMESS, host = host,
            port = field("port").toIntOrNull() ?: 443, group = group, raw = link,
            params = mapOf(
                "id" to field("id"), "aid" to field("aid"), "net" to field("net"),
                "tls" to field("tls"), "sni" to field("sni"), "path" to field("path"),
                "host" to field("host"), "scy" to field("scy")
            )
        )
    }

    /** ss://base64(method:password)@host:port#name  OR  ss://base64(method:password@host:port)#name */
    private fun parseShadowsocks(link: String, group: String): ServerConfig? {
        val (main, name) = splitFragment(link.removePrefix("ss://"))
        val query = main.substringAfter('?', "")
        val body = main.substringBefore('?')
        val decodedUser: String
        val hostPort: String
        if ('@' in body) {
            decodedUser = b64DecodeLoose(body.substringBeforeLast('@'))
                ?: urlDecode(body.substringBeforeLast('@'))
            hostPort = body.substringAfterLast('@')
        } else {
            val all = b64DecodeLoose(body) ?: return null
            if ('@' !in all) return null
            decodedUser = all.substringBeforeLast('@')
            hostPort = all.substringAfterLast('@')
        }
        val host = hostPort.substringBeforeLast(':').trim('[', ']')
        val port = hostPort.substringAfterLast(':', "").toIntOrNull() ?: return null
        if (host.isBlank()) return null
        val method = decodedUser.substringBefore(':')
        val password = decodedUser.substringAfter(':', "")
        return ServerConfig(
            id = link.hashCode().toString(), name = name.ifBlank { host },
            protocol = Protocol.SHADOWSOCKS, host = host, port = port,
            group = group, raw = link,
            params = parseQuery(query) + mapOf("method" to method, "password" to password)
        )
    }

    /** Subscription body: base64 of newline-separated links, or plain links. */
    fun parseSubscription(body: String, group: String): List<ServerConfig> {
        val trimmed = body.trim()
        val text = if (trimmed.contains("://")) trimmed
            else b64DecodeLoose(trimmed.replace("\n", "")) ?: trimmed
        return text.lineSequence().map { it.trim() }.filter { it.isNotEmpty() }
            .mapNotNull { parseLink(it, group) }.toList()
    }

    /** WireGuard .conf */
    fun parseWireGuardConf(text: String, group: String = "Manual",
                           name: String = "WireGuard"): ServerConfig? {
        if (!text.contains("[Interface]") || !text.contains("[Peer]")) return null
        fun kv(key: String): String =
            Regex("""(?im)^\s*$key\s*=\s*(.+)$""").find(text)?.groupValues?.get(1)?.trim() ?: ""
        val endpoint = kv("Endpoint")
        val host = endpoint.substringBeforeLast(':').trim('[', ']')
        val port = endpoint.substringAfterLast(':', "").toIntOrNull() ?: 51820
        if (host.isBlank()) return null
        val amnezia = listOf("Jc", "Jmin", "Jmax", "S1", "S2", "H1", "H2", "H3", "H4")
            .any { kv(it).isNotBlank() }
        return ServerConfig(
            id = text.hashCode().toString(), name = name,
            protocol = if (amnezia) Protocol.AMNEZIAWG else Protocol.WIREGUARD,
            host = host, port = port, group = group, raw = text,
            params = mapOf(
                "privateKey" to kv("PrivateKey"), "address" to kv("Address"),
                "dns" to kv("DNS"), "publicKey" to kv("PublicKey"),
                "allowedIps" to kv("AllowedIPs"), "presharedKey" to kv("PresharedKey")
            )
        )
    }

    /** OpenVPN .ovpn */
    fun parseOvpn(text: String, group: String = "Manual",
                  name: String = "OpenVPN"): ServerConfig? {
        val low = text.lowercase()
        if (!low.contains("client") || !low.contains("remote ")) return null
        val remote = Regex("""(?im)^\s*remote\s+(\S+)\s+(\d+)""").find(text)
            ?: return null
        val proto = when {
            Regex("""(?im)^\s*proto\s+tcp""").containsMatchIn(text) -> "tcp"
            Regex("""(?im)^\s*proto\s+udp""").containsMatchIn(text) -> "udp"
            else -> "udp"
        }
        return ServerConfig(
            id = text.hashCode().toString(), name = name,
            protocol = Protocol.OPENVPN, host = remote.groupValues[1],
            port = remote.groupValues[2].toInt(), group = group, raw = text,
            params = mapOf("transport" to proto)
        )
    }

    fun parseAny(text: String, group: String = "Manual"): ServerConfig? {
        val t = text.trim()
        parseLink(t, group)?.let { return it }
        parseWireGuardConf(t, group)?.let { return it }
        parseOvpn(t, group)?.let { return it }
        return null
    }
}
