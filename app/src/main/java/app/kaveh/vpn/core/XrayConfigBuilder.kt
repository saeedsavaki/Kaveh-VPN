package app.kaveh.vpn.core

/**
 * Builds a standard Xray-core JSON config (no non-standard/old custom
 * formats like vnext — core dropped those). TUN inbound is provided by
 * the VpnService fd passed to CoreController.startLoop.
 */
object XrayConfigBuilder {

    private fun esc(s: String): String =
        s.replace("\\", "\\\\").replace("\"", "\\\"")

    fun build(config: ServerConfig, socksPort: Int = 10808,
              fragment: Boolean = false, mux: Boolean = false,
              iranDirect: Boolean = true): String {
        val outbound = outboundJson(config, mux)
        val routing = if (iranDirect) """
            "routing": {"domainStrategy": "IPIfNonMatch", "rules": [
              {"type": "field", "domain": ["geosite:category-ir"], "outboundTag": "direct"},
              {"type": "field", "ip": ["geoip:ir", "geoip:private"], "outboundTag": "direct"}
            ]},
        """.trimIndent() else ""
        val fragmentOut = if (fragment) """,
            {"tag": "fragment", "protocol": "freedom",
             "settings": {"fragment": {"packets": "tlshello",
               "length": "10-20", "interval": "10-20"}}}
        """.trimIndent() else ""
        return """
        {
          "log": {"loglevel": "warning"},
          "inbounds": [
            {"tag": "socks", "port": $socksPort, "listen": "127.0.0.1",
             "protocol": "socks", "settings": {"udp": true}},
            {"tag": "tun", "protocol": "tun",
             "settings": {"name": "kaveh-tun", "MTU": 1500}}
          ],
          $routing
          "outbounds": [
            $outbound,
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "block", "protocol": "blackhole"}$fragmentOut
          ]
        }
        """.trimIndent()
    }

    private fun streamSettings(c: ServerConfig): String {
        val p = c.params
        val net = p["type"] ?: p["net"] ?: "tcp"
        val security = p["security"] ?: if (p["tls"] == "tls") "tls" else "none"
        val sni = p["sni"] ?: p["host"] ?: c.host
        val parts = mutableListOf(""""network": "${esc(net)}"""")
        if (security == "tls" || security == "reality") {
            parts += """"security": "$security""""
            if (security == "tls") {
                parts += """"tlsSettings": {"serverName": "${esc(sni)}",
                    "allowInsecure": ${p["allowInsecure"] == "1"}}"""
            } else {
                parts += """"realitySettings": {"serverName": "${esc(sni)}",
                    "publicKey": "${esc(p["pbk"] ?: "")}",
                    "shortId": "${esc(p["sid"] ?: "")}",
                    "fingerprint": "${esc(p["fp"] ?: "chrome")}"}"""
            }
        }
        when (net) {
            "ws" -> parts += """"wsSettings": {"path": "${esc(p["path"] ?: "/")}",
                "headers": {"Host": "${esc(p["host"] ?: c.host)}"}}"""
            "grpc" -> parts += """"grpcSettings":
                {"serviceName": "${esc(p["serviceName"] ?: "")}"}"""
            "xhttp" -> parts += """"xhttpSettings":
                {"path": "${esc(p["path"] ?: "/")}", "host": "${esc(p["host"] ?: c.host)}"}"""
        }
        return "{${parts.joinToString(",")}}"
    }

    private fun outboundJson(c: ServerConfig, mux: Boolean): String {
        val p = c.params
        val muxJson = if (mux) """, "mux": {"enabled": true, "concurrency": 8}""" else ""
        return when (c.protocol) {
            Protocol.VLESS -> """{"tag": "proxy", "protocol": "vless",
                "settings": {"vnext": [{"address": "${esc(c.host)}", "port": ${c.port},
                  "users": [{"id": "${esc(p["userinfo"] ?: "")}",
                    "encryption": "${esc(p["encryption"] ?: "none")}",
                    "flow": "${esc(p["flow"] ?: "")}"}]}]},
                "streamSettings": ${streamSettings(c)}$muxJson}"""
            Protocol.VMESS -> """{"tag": "proxy", "protocol": "vmess",
                "settings": {"vnext": [{"address": "${esc(c.host)}", "port": ${c.port},
                  "users": [{"id": "${esc(p["id"] ?: "")}",
                    "alterId": ${p["aid"]?.toIntOrNull() ?: 0},
                    "security": "${esc(p["scy"] ?: "auto")}"}]}]},
                "streamSettings": ${streamSettings(c)}$muxJson}"""
            Protocol.TROJAN -> """{"tag": "proxy", "protocol": "trojan",
                "settings": {"servers": [{"address": "${esc(c.host)}", "port": ${c.port},
                  "password": "${esc(p["userinfo"] ?: "")}"}]},
                "streamSettings": ${streamSettings(c)}$muxJson}"""
            Protocol.SHADOWSOCKS -> """{"tag": "proxy", "protocol": "shadowsocks",
                "settings": {"servers": [{"address": "${esc(c.host)}", "port": ${c.port},
                  "method": "${esc(p["method"] ?: "aes-256-gcm")}",
                  "password": "${esc(p["password"] ?: "")}"}]}$muxJson}"""
            Protocol.SOCKS -> """{"tag": "proxy", "protocol": "socks",
                "settings": {"servers": [{"address": "${esc(c.host)}", "port": ${c.port}}]}}"""
            Protocol.HTTP -> """{"tag": "proxy", "protocol": "http",
                "settings": {"servers": [{"address": "${esc(c.host)}", "port": ${c.port}}]}}"""
            Protocol.HYSTERIA2 -> """{"tag": "proxy", "protocol": "hysteria2",
                "settings": {"servers": [{"address": "${esc(c.host)}", "port": ${c.port},
                  "password": "${esc(p["userinfo"] ?: "")}"}]},
                "streamSettings": ${streamSettings(c)}}"""
            Protocol.WIREGUARD, Protocol.AMNEZIAWG -> {
                val reserved = p["reserved"]?.split(',')
                    ?.mapNotNull { it.trim().toIntOrNull() } ?: emptyList()
                val reservedJson = if (reserved.size == 3)
                    """, "reserved": [${reserved.joinToString(",")}]""" else ""
                // AmneziaWG obfuscation params when present (jc/jmin/...)
                val amn = listOf("jc", "jmin", "jmax", "s1", "s2",
                    "h1", "h2", "h3", "h4").mapNotNull { k ->
                    val v = Regex("(?i)$k\\s*=\\s*(\\d+)")
                        .find(p["amnezia"] ?: "")?.groupValues?.get(1)
                        ?: Regex("(?im)^\\s*$k\\s*=\\s*(\\d+)")
                            .find(c.raw)?.groupValues?.get(1)
                    if (v != null) "\"$k\": $v" else null
                }
                val amnJson = if (amn.isEmpty()) ""
                    else ", " + amn.joinToString(",")
                """{"tag": "proxy",
                "protocol": "wireguard",
                "settings": {"secretKey": "${esc(p["privateKey"] ?: "")}",
                  "address": ["${esc(p["address"]?.substringBefore(',') ?: "172.16.0.2/32")}"],
                  "peers": [{"publicKey": "${esc(p["publicKey"] ?: "")}",
                    "endpoint": "${esc(c.host)}:${c.port}",
                    "allowedIPs": ["0.0.0.0/0", "::/0"]}],
                  "mtu": 1280$reservedJson$amnJson}}"""
            }
            else -> """{"tag": "proxy", "protocol": "freedom"}"""
        }
    }
}
