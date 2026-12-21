package app.kaveh.vpn.core

/**
 * Rule-based analyzer ported from the tested Python prototype
 * (workspace/proactivity/kaveh-analyzer/analyzer.py, 12 tests).
 * No AI, no guessing: domain + port + transport decide.
 * Unknown domain -> unknown.
 */
data class AnalysisResult(
    val protocol: String,
    val transport: String = "",
    val note: String = ""
)

object Analyzer {

    fun classifyPrivateVpn(hostname: String, port: Int? = null,
                           transport: String = ""): AnalysisResult {
        val host = hostname.trim().lowercase()
        val tr = transport.trim().lowercase()
        if (host.endsWith(".ipdatafone.net"))
            return AnalysisResult("OpenConnect", "https", "AnyConnect list domain")
        if (host.endsWith(".pvdata.host")) {
            return when {
                port == 1194 && (tr == "" || tr == "udp") ->
                    AnalysisResult("OpenVPN", "udp", "TUN")
                port == 443 && (tr == "" || tr == "tcp") ->
                    AnalysisResult("OpenVPN", "tcp", "TUN")
                port == 21000 ->
                    AnalysisResult("OpenVPN", "udp", "TAP - not usable on Android TUN")
                port == 1080 -> AnalysisResult("SOCKS5")
                port == 8080 -> AnalysisResult("HTTP proxy")
                else -> AnalysisResult("unknown", tr,
                    "pvdata.host but port/transport not in official table")
            }
        }
        return AnalysisResult("unknown", tr,
            "unknown domain: need provider profile or config content")
    }

    fun classifyConfigText(text: String): AnalysisResult {
        val t = text.trim()
        val low = t.lowercase()
        val schemes = listOf(
            "vless://" to "VLESS", "vmess://" to "VMess", "trojan://" to "Trojan",
            "ss://" to "Shadowsocks", "hysteria2://" to "Hysteria2",
            "hy2://" to "Hysteria2",
            // No TUIC (Saeid: not supported): tuic:// stays
            // "unknown" instead of being classified.
            "socks://" to "SOCKS", "socks5://" to "SOCKS5"
        )
        for ((scheme, name) in schemes)
            if (low.startsWith(scheme)) return AnalysisResult(name)
        if ("[interface]" in low && "[peer]" in low)
            return AnalysisResult("WireGuard")
        if ("client" in low && "dev tun" in low && "remote " in low) {
            val proto = when {
                "proto tcp" in low -> "tcp"
                "proto udp" in low -> "udp"
                else -> ""
            }
            return AnalysisResult("OpenVPN", proto, "from .ovpn content")
        }
        return AnalysisResult("unknown", "", "no known signature; do not guess")
    }
}
