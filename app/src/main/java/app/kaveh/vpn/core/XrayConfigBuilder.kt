package app.kaveh.vpn.core

/**
 * Builds a standard Xray-core JSON config (no non-standard/old custom
 * formats like vnext — core dropped those). TUN inbound is provided by
 * the VpnService fd passed to CoreController.startLoop.
 */
object XrayConfigBuilder {

    private fun esc(s: String): String =
        s.replace("\\", "\\\\").replace("\"", "\\\"")

    /** Blank param = absent. VMess links routinely carry
     *  "net":""/"sni":""/"scy":"" — emitting them verbatim gave
     *  Xray "network":"" and the core refused the config. */
    private fun Map<String, String>.nb(key: String): String? =
        this[key]?.trim()?.takeIf { it.isNotEmpty() }

    fun build(config: ServerConfig, socksPort: Int = 10808,
              fragment: Boolean = false, mux: Boolean = false,
              iranDirect: Boolean = true, noise: Boolean = false,
              sharing: Boolean = false,
              dnsServer: String = "1.1.1.1",
              chain: ServerConfig? = null): String {
        // Proxy chain: main outbound dials through the chain
        // outbound (dialerProxy). Fragment, if on, applies to the
        // chain hop instead of the main one.
        val outbound = outboundJson(config, mux,
            dialerTag = when {
                chain != null -> "chain"
                fragment || noise -> "fragment"
                else -> null
            })
        val chainOut = if (chain != null) ",\n            " +
            outboundJson(chain, mux,
                dialerTag = if (fragment || noise) "fragment"
                    else null)
                .replaceFirst("\"tag\": \"proxy\"",
                    "\"tag\": \"chain\"")
            else ""
        val routing = if (iranDirect) """
            "routing": {"domainStrategy": "IPIfNonMatch", "rules": [
              {"type": "field", "domain": ["geosite:category-ir"], "outboundTag": "direct"},
              {"type": "field", "ip": ["geoip:ir", "geoip:private"], "outboundTag": "direct"}
            ]},
        """.trimIndent() else ""
        // Fragment + noise live on a freedom outbound that the proxy
        // outbound dials through (sockopt dialerProxy). Without the
        // dialerProxy link the fragment outbound is dead weight and
        // fragmenting silently does nothing (audit bug 2026-12-20).
        val noiseJson = if (noise)
            """, "noises": [{"type": "rand", "packet": "10-20",
               "delay": "10-20"}]""" else ""
        val fragmentOut = if (fragment || noise) """,
            {"tag": "fragment", "protocol": "freedom",
             "settings": {"fragment": {"packets": "tlshello",
               "length": "10-20", "interval": "10-20"}$noiseJson}}
        """.trimIndent() else ""
        return """
        {
          "log": {"loglevel": "warning"},
          "dns": {"servers": ["${esc(
              if (IpValidation.isValidIp(dnsServer.trim()))
                  dnsServer.trim() else "1.1.1.1")}", "localhost"]},
          "inbounds": [
            {"tag": "socks", "port": $socksPort,
             "listen": "${if (sharing) "0.0.0.0" else "127.0.0.1"}",
             "protocol": "socks", "settings": {"udp": true}},
            {"tag": "tun", "protocol": "tun",
             "settings": {"name": "kaveh-tun", "MTU": 1500}}
          ],
          $routing
          "outbounds": [
            $outbound,
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "block", "protocol": "blackhole"}$fragmentOut$chainOut
          ]
        }
        """.trimIndent()
    }

    private fun streamSettings(c: ServerConfig,
                               dialerTag: String? = null): String {
        val p = c.params
        val net = (p.nb("type") ?: p.nb("net") ?: "tcp").lowercase()
        // Hysteria2 is always TLS (QUIC); links rarely say security=tls.
        val security = p.nb("security")?.lowercase() ?: when {
            p.nb("tls") == "tls" -> "tls"
            c.protocol == Protocol.HYSTERIA2 -> "tls"
            else -> "none"
        }
        val sni = p.nb("sni") ?: p.nb("host") ?: c.host
        val parts = mutableListOf(""""network": "${esc(net)}"""")
        if (security == "tls" || security == "reality") {
            parts += """"security": "$security""""
            if (security == "tls") {
                parts += """"tlsSettings": {"serverName": "${esc(sni)}",
                    "allowInsecure": ${p["allowInsecure"] == "1" ||
                        p["insecure"] == "1"},
                    "alpn": [${if (c.protocol == Protocol.HYSTERIA2)
                        "\"h3\"" else "\"h2\", \"http/1.1\""}]}}"""
            } else {
                parts += """"realitySettings": {"serverName": "${esc(sni)}",
                    "publicKey": "${esc(p.nb("pbk") ?: "")}",
                    "shortId": "${esc(p.nb("sid") ?: "")}",
                    "fingerprint": "${esc(p.nb("fp") ?: "chrome")}"}"""
            }
        }
        when (net) {
            "ws" -> parts += """"wsSettings": {"path": "${esc(p.nb("path") ?: "/")}",
                "headers": {"Host": "${esc(p.nb("host") ?: c.host)}"}}"""
            "grpc" -> parts += """"grpcSettings":
                {"serviceName": "${esc(p.nb("serviceName") ?: "")}"}"""
            "xhttp" -> parts += """"xhttpSettings":
                {"path": "${esc(p.nb("path") ?: "/")}", "host": "${esc(p.nb("host") ?: c.host)}"}"""
        }
        if (dialerTag != null)
            parts += """"sockopt": {"dialerProxy": "$dialerTag"}"""
        return "{${parts.joinToString(",")}}"
    }

    /** SOCKS/HTTP credentials: userinfo in link or manual fields. */
    private fun authUsersJson(c: ServerConfig): String {
        val p = c.params
        val user = p["username"] ?: p["userinfo"]
            ?.substringBefore(':') ?: ""
        val pass = p["password"] ?: p["userinfo"]
            ?.substringAfter(':', "") ?: ""
        if (user.isBlank()) return ""
        return """, "users": [{"user": "${esc(user)}",
            "pass": "${esc(pass)}"}]"""
    }

    private fun dialerJson(c: ServerConfig, dialerTag: String?): String =
        if (dialerTag == null) ""
        else ", \"streamSettings\": " + streamSettings(c, dialerTag)

    private fun outboundJson(c: ServerConfig, mux: Boolean,
                             dialerTag: String? = null): String {
        val p = c.params
        val muxJson = if (mux) """, "mux": {"enabled": true, "concurrency": 8}""" else ""
        return when (c.protocol) {
            Protocol.VLESS -> """{"tag": "proxy", "protocol": "vless",
                "settings": {"vnext": [{"address": "${esc(c.host)}", "port": ${c.port},
                  "users": [{"id": "${esc(p["userinfo"] ?: "")}",
                    "encryption": "${esc(p.nb("encryption") ?: "none")}"${
                        if (p["flow"].isNullOrBlank()) ""
                        else ", \"flow\": \"${esc(p["flow"]!!)}\""}}}]}]},
                "streamSettings": ${streamSettings(c, dialerTag)}$muxJson}"""
            Protocol.VMESS -> """{"tag": "proxy", "protocol": "vmess",
                "settings": {"vnext": [{"address": "${esc(c.host)}", "port": ${c.port},
                  "users": [{"id": "${esc(p["id"] ?: "")}",
                    "alterId": ${p["aid"]?.toIntOrNull() ?: 0},
                    "security": "${esc(p.nb("scy") ?: "auto")}"}]}]},
                "streamSettings": ${streamSettings(c, dialerTag)}$muxJson}"""
            Protocol.TROJAN -> """{"tag": "proxy", "protocol": "trojan",
                "settings": {"servers": [{"address": "${esc(c.host)}", "port": ${c.port},
                  "password": "${esc(p["userinfo"] ?: "")}"}]},
                "streamSettings": ${streamSettings(c, dialerTag)}$muxJson}"""
            Protocol.SHADOWSOCKS -> """{"tag": "proxy", "protocol": "shadowsocks",
                "settings": {"servers": [{"address": "${esc(c.host)}", "port": ${c.port},
                  "method": "${esc(p.nb("method") ?: "aes-256-gcm")}",
                  "password": "${esc(p["password"] ?: "")}"}]}$muxJson${
                    if (dialerTag != null)
                        ", \"streamSettings\": " +
                        streamSettings(c, dialerTag) else ""}}"""
            Protocol.SOCKS -> """{"tag": "proxy", "protocol": "socks",
                "settings": {"servers": [{"address": "${esc(c.host)}",
                  "port": ${c.port}${authUsersJson(c)}}]}${dialerJson(c, dialerTag)}}"""
            Protocol.HTTP -> """{"tag": "proxy", "protocol": "http",
                "settings": {"servers": [{"address": "${esc(c.host)}",
                  "port": ${c.port}${authUsersJson(c)}}]}${dialerJson(c, dialerTag)}}"""
            Protocol.HYSTERIA2 -> """{"tag": "proxy", "protocol": "hysteria2",
                "settings": {"servers": [{"address": "${esc(c.host)}", "port": ${c.port},
                  "password": "${esc(p["userinfo"] ?: "")}"}]},
                "streamSettings": ${streamSettings(c, dialerTag)}}"""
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
                // wireguard:// links carry the private key as
                // userinfo; .conf imports use privateKey. Query
                // keys may be publickey/presharedkey (lowercase).
                val secretKey = p.nb("privateKey") ?: p.nb("userinfo") ?: ""
                val peerKey = p.nb("publicKey") ?: p.nb("publickey") ?: ""
                val psk = p.nb("presharedKey") ?: p.nb("presharedkey")
                val pskJson = if (psk != null)
                    ", \"preSharedKey\": \"${esc(psk)}\"" else ""
                val endpoint = if (':' in c.host)
                    "[${c.host}]:${c.port}" else "${c.host}:${c.port}"
                """{"tag": "proxy",
                "protocol": "wireguard",
                "settings": {"secretKey": "${esc(secretKey)}",
                  "address": ["${esc(p.nb("address")?.substringBefore(',')?.trim() ?: "172.16.0.2/32")}"],
                  "peers": [{"publicKey": "${esc(peerKey)}"$pskJson,
                    "endpoint": "${esc(endpoint)}",
                    "allowedIPs": ["0.0.0.0/0", "::/0"]}],
                  "mtu": ${p.nb("mtu")?.toIntOrNull()
                      ?.takeIf { it in 576..9000 } ?: 1280}$reservedJson$amnJson}}"""
            }
            else -> """{"tag": "proxy", "protocol": "freedom"}"""
        }
    }
}
