package app.kaveh.vpn.core

/**
 * Builds a standard Xray-core JSON config (no non-standard/old custom
 * formats like vnext — core dropped those). TUN inbound is provided by
 * the VpnService fd passed to CoreController.startLoop.
 */
object XrayConfigBuilder {

    /** JSON string escape. Control characters must be escaped
     *  too: a raw newline/0x01 in a password or name made the
     *  whole config invalid JSON and the core refused to load. */
    private fun esc(s: String): String = buildString(s.length) {
        for (c in s) when (c) {
            '\\' -> append("\\\\")
            '"' -> append("\\\"")
            '\n' -> append("\\n")
            '\r' -> append("\\r")
            '\t' -> append("\\t")
            else -> if (c < ' ')
                append("\\u%04x".format(c.code)) else append(c)
        }
    }

    /** True only for a syntactically plausible JSON object
     *  (balanced braces/brackets outside strings). Used before
     *  embedding a link's raw xhttp `extra` value verbatim. */
    private fun isJsonObject(raw: String): Boolean {
        val t = raw.trim()
        if (!t.startsWith("{") || !t.endsWith("}")) return false
        var depth = 0; var inStr = false; var escaped = false
        for (c in t) {
            when {
                escaped -> escaped = false
                inStr && c == '\\' -> escaped = true
                c == '"' -> inStr = !inStr
                inStr -> Unit
                c == '{' || c == '[' -> depth++
                c == '}' || c == ']' -> {
                    depth--; if (depth < 0) return false
                }
                c < ' ' -> return false
            }
        }
        return depth == 0 && !inStr
    }

    /** Blank param = absent. VMess links routinely carry
     *  "net":""/"sni":""/"scy":"" — emitting them verbatim gave
     *  Xray "network":"" and the core refused the config. */
    private fun Map<String, String>.nb(key: String): String? =
        this[key]?.trim()?.takeIf { it.isNotEmpty() }

    /** Validate a Hysteria2 mport spec ("20000-50000", "443,8443",
     *  mixed) into the udphop remotePorts string, or null when it
     *  is absent/invalid (a bad spec must not break the whole
     *  config load; the plain port still connects). */
    internal fun portHopSpec(mport: String?): String? {
        val raw = mport?.trim()?.takeIf { it.isNotEmpty() }
            ?: return null
        val parts = raw.split(',').map { it.trim() }
            .filter { it.isNotEmpty() }
        if (parts.isEmpty() || parts.size > 16) return null
        for (part in parts) {
            val bounds = part.split('-')
            if (bounds.size > 2) return null
            val lo = bounds[0].toIntOrNull() ?: return null
            val hi = bounds.getOrNull(1)?.toIntOrNull() ?: lo
            if (lo !in 1..65535 || hi !in 1..65535 || hi < lo)
                return null
        }
        return parts.joinToString(",")
    }

    /** Hop interval seconds: link value clamped to the core's
     *  minimum (5), Hysteria2's own default (30) otherwise. */
    internal fun hopInterval(raw: String?): String {
        val v = raw?.trim()?.toIntOrNull() ?: return "30"
        return v.coerceIn(5, 3600).toString()
    }

    fun build(config: ServerConfig, socksPort: Int = 10808,
              fragment: Boolean = false, mux: Boolean = false,
              iranDirect: Boolean = true, noise: Boolean = false,
              sharing: Boolean = false,
              sharingUser: String = "", sharingPass: String = "",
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
            outboundJson(chain, mux, allowRelay = false,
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
        // Connection sharing exposes the SOCKS inbound on the
        // LAN. With geoip:private routed direct, an unauthenticated
        // 0.0.0.0 SOCKS also gave every LAN device direct access
        // to the phone's local network. Sharing therefore only
        // binds 0.0.0.0 when credentials are supplied and required
        // (auth=password + accounts); without them it fails closed
        // to loopback, which the on-device speed test relies on.
        // Callers must pass sharingUser/sharingPass to enable it.
        val shareOnLan = sharing && sharingUser.isNotBlank() &&
            sharingPass.isNotBlank()
        val shareAuthJson = if (shareOnLan)
            ", \"auth\": \"password\", \"accounts\": " +
                "[{\"user\": \"${esc(sharingUser)}\", " +
                "\"pass\": \"${esc(sharingPass)}\"}]"
            else ""
        // Sniffing lets geosite routing match the real destination
        // domain (TLS SNI / HTTP Host / QUIC) instead of only the
        // IP the app resolved; without it category-ir rarely hit.
        val sniffingJson = "{\"enabled\": true, " +
            "\"destOverride\": [\"http\", \"tls\", \"quic\"]}"
        // No "localhost" DNS fallback: it resolved through the
        // system resolver outside the tunnel (DNS leak) whenever
        // the configured server was slow to answer.
        return """
        {
          "log": {"loglevel": "warning"},
          "dns": {"servers": ["${esc(
              if (IpValidation.isValidIp(dnsServer.trim()))
                  dnsServer.trim() else "1.1.1.1")}"]},
          "inbounds": [
            {"tag": "socks", "port": $socksPort,
             "listen": "${if (shareOnLan) "0.0.0.0" else "127.0.0.1"}",
             "protocol": "socks",
             "settings": {"udp": true$shareAuthJson},
             "sniffing": $sniffingJson},
            {"tag": "tun", "protocol": "tun",
             "settings": {"name": "kaveh-tun", "MTU": 1500},
             "sniffing": $sniffingJson}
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
                               dialerTag: String? = null,
                               forceNet: String? = null): String {
        val p = c.params
        // VMess JSON: net is the transport, type is the header
        // camouflage. URL-style links: type is the transport.
        val rawNet = (forceNet ?: if (c.protocol == Protocol.VMESS)
            p.nb("net") ?: p.nb("type") ?: "tcp"
            else p.nb("type") ?: p.nb("net") ?: "tcp").lowercase()
        val net = when (rawNet) {
            "websocket" -> "ws"
            "splithttp" -> "xhttp"
            // VMess net=http/h2 was the old HTTP/2 transport,
            // which this core no longer has; nearest working
            // shape is tcp (+ http header camouflage below when
            // the link's type says so).
            "http", "h2", "none", "" -> "tcp"
            else -> rawNet
        }
        val headerType = (p.nb("headerType")
            ?: if (c.protocol == Protocol.VMESS &&
                p.nb("net") != null) p.nb("type") else null)
            ?.lowercase()
        // Hysteria2 is always TLS (QUIC) and Trojan is TLS by
        // design; links rarely say security=tls. Defaulting
        // Trojan to none sent plaintext to a TLS server and
        // every plain trojan:// link failed (live-tested
        // 2026-12-21 against Xray 26.11.9).
        val security = p.nb("security")?.lowercase() ?: when {
            p.nb("tls") == "tls" -> "tls"
            c.protocol == Protocol.HYSTERIA2 -> "tls"
            c.protocol == Protocol.TROJAN -> "tls"
            else -> "none"
        }
        val sni = p.nb("sni") ?: p.nb("host") ?: c.host
        val parts = mutableListOf(""""network": "${esc(net)}"""")
        if (security == "tls" || security == "reality") {
            parts += """"security": "$security""""
            if (security == "tls") {
                // Core 26.x REMOVED allowInsecure: emitting true
                // makes the whole config fail to load (verified
                // against Xray 26.11.9, 2026-12-21). Pin instead
                // when the link carries pinSHA256; otherwise the
                // certificate is verified normally.
                val pin = p.nb("pinSHA256") ?: p.nb("pinsha256")
                val pinJson = if (pin != null)
                    """"pinnedPeerCertSha256": "${esc(pin)}", """
                    else ""
                // ALPN: respect the link; WS/httpupgrade cannot
                // ride h2 (server picks h2, upgrade dies - live
                // verified 2026-12-21), gRPC needs h2, Hy2 is h3.
                val alpnList = p.nb("alpn")?.split(',')
                    ?.map { it.trim() }?.filter { it.isNotEmpty() }
                    ?: when {
                        c.protocol == Protocol.HYSTERIA2 ->
                            listOf("h3")
                        net == "ws" || net == "httpupgrade" ->
                            listOf("http/1.1")
                        net == "grpc" -> listOf("h2")
                        else -> listOf("h2", "http/1.1")
                    }
                val alpnJson = alpnList.joinToString(",") {
                    "\"${esc(it)}\"" }
                // uTLS fingerprint from the link (fp=); servers
                // that fingerprint the ClientHello reject the
                // core default. insecure=1 cannot be honoured:
                // allowInsecure was removed from this core (above),
                // so the param is kept but never emitted.
                val fpJson = p.nb("fp")?.let {
                    ", \"fingerprint\": \"${esc(it)}\"" } ?: ""
                parts += """"tlsSettings": {"serverName": "${esc(sni)}",
                    $pinJson"alpn": [$alpnJson]$fpJson}"""
            } else {
                // pbk/sid and the long publicKey/shortId spellings
                // both occur in links; spx is spiderX.
                val spxJson = p.nb("spx")?.let {
                    ", \"spiderX\": \"${esc(it)}\"" } ?: ""
                parts += """"realitySettings": {"serverName": "${esc(sni)}",
                    "publicKey": "${esc(p.nb("pbk") ?: p.nb("publicKey") ?: "")}",
                    "shortId": "${esc(p.nb("sid") ?: p.nb("shortId") ?: "")}",
                    "fingerprint": "${esc(p.nb("fp") ?: "chrome")}"$spxJson}"""
            }
        }
        when (net) {
            "ws" -> parts += """"wsSettings": {"path": "${esc(p.nb("path") ?: "/")}",
                "headers": {"Host": "${esc(p.nb("host") ?: c.host)}"}}"""
            "grpc" -> {
                val authorityJson = p.nb("authority")?.let {
                    ", \"authority\": \"${esc(it)}\"" } ?: ""
                val multiJson = if (p.nb("multiMode")
                        ?.lowercase() in listOf("true", "1") ||
                    p.nb("mode")?.lowercase() == "multi")
                    ", \"multiMode\": true" else ""
                // VMess gRPC carries the service name in path.
                parts += """"grpcSettings":
                    {"serviceName": "${esc(p.nb("serviceName") ?: p.nb("path") ?: "")}"$authorityJson$multiJson}"""
            }
            "xhttp" -> {
                // extra is a raw JSON object in the link; embed
                // verbatim only if it really is one, otherwise a
                // malformed value would break the whole config.
                val extraJson = p.nb("extra")
                    ?.takeIf { isJsonObject(it) }
                    ?.let { ", \"extra\": ${it.trim()}" } ?: ""
                parts += """"xhttpSettings":
                    {"path": "${esc(p.nb("path") ?: "/")}", "host": "${esc(p.nb("host") ?: c.host)}"${p.nb("mode")?.let { ", \"mode\": \"${esc(it)}\"" } ?: ""}$extraJson}"""
            }
            "httpupgrade" -> parts += """"httpupgradeSettings":
                {"path": "${esc(p.nb("path") ?: "/")}", "host": "${esc(p.nb("host") ?: c.host)}"}"""
            "tcp" -> if (headerType != null && headerType != "none") {
                val requestJson = if (headerType == "http")
                    ", \"request\": {\"path\": " +
                        "[\"${esc(p.nb("path") ?: "/")}\"], " +
                        "\"headers\": {\"Host\": " +
                        "[\"${esc(p.nb("host") ?: c.host)}\"]}}"
                    else ""
                parts += "\"tcpSettings\": {\"header\": " +
                    "{\"type\": \"${esc(headerType)}\"$requestJson}}"
            }
        }
        if (c.protocol == Protocol.HYSTERIA2) {
            parts += """"hysteriaSettings": {"version": 2,
                "auth": "${esc(p.nb("userinfo") ?: p.nb("password") ?: "")}"}"""
            // Salamander obfuscation and port-hopping live in
            // finalmask.udp, NOT in hysteriaSettings. The bundled
            // core carries transport/internet/finalmask/udphop
            // (verified in AAR strings 2026-12-21) and desktop
            // Xray 26.11.9 loads salamander+udphop together.
            // Mask order: first = innermost (salamander wraps the
            // payload), udphop last = socket end (it rewrites the
            // destination port per interval, which is exactly
            // Hysteria2 mport hopping; the server side redirects
            // the range to its listen port). UDP traffic itself
            // cannot be live-tested on the build VM (UDP sockets
            // blocked), so this is config-load verified only.
            val masks = mutableListOf<String>()
            if (p.nb("obfs")?.lowercase() == "salamander" &&
                !p.nb("obfs-password").isNullOrBlank())
                masks += "{\"type\": \"salamander\", \"settings\": " +
                    "{\"password\": " +
                    "\"${esc(p.nb("obfs-password")!!)}\"}}"
            portHopSpec(p.nb("mport"))?.let { ports ->
                val interval = hopInterval(
                    p.nb("hop-interval") ?: p.nb("hopInterval"))
                masks += "{\"type\": \"udphop\", \"settings\": " +
                    "{\"mode\": \"intervalremote\", " +
                    "\"interval\": \"$interval\", " +
                    "\"remotePorts\": \"$ports\"}}"
            }
            if (masks.isNotEmpty())
                parts += "\"finalmask\": {\"udp\": [" +
                    masks.joinToString(",") + "]}"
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

    /** Stream settings for SOCKS/HTTP outbounds: needed for the
     *  chain/fragment dialer AND for TLS (https:// proxy links
     *  carry security=tls; without streamSettings they connected
     *  in plaintext). */
    private fun dialerJson(c: ServerConfig, dialerTag: String?): String {
        val security = c.params.nb("security")?.lowercase()
        return if (dialerTag == null &&
            security != "tls" && security != "reality") ""
        else ", \"streamSettings\": " + streamSettings(c, dialerTag)
    }

    private fun outboundJson(c: ServerConfig, mux: Boolean,
                             dialerTag: String? = null,
                             allowRelay: Boolean = true): String {
        val p = c.params
        val muxJson = if (mux) """, "mux": {"enabled": true, "concurrency": 8}""" else ""
        return when (c.protocol) {
            Protocol.VLESS -> """{"tag": "proxy", "protocol": "vless",
                "settings": {"vnext": [{"address": "${esc(c.host)}", "port": ${c.port},
                  "users": [{"id": "${esc(p.nb("userinfo") ?: p.nb("id") ?: "")}",
                    "encryption": "${esc(p.nb("encryption") ?: "none")}"${
                        if (p["flow"].isNullOrBlank()) ""
                        else ", \"flow\": \"${esc(p["flow"]!!)}\""}}]}]},
                "streamSettings": ${streamSettings(c, dialerTag)}$muxJson}"""
            Protocol.VMESS -> """{"tag": "proxy", "protocol": "vmess",
                "settings": {"vnext": [{"address": "${esc(c.host)}", "port": ${c.port},
                  "users": [{"id": "${esc(p["id"] ?: "")}",
                    "alterId": ${p["aid"]?.toIntOrNull() ?: 0},
                    "security": "${esc(p.nb("scy") ?: "auto")}"}]}]},
                "streamSettings": ${streamSettings(c, dialerTag)}$muxJson}"""
            Protocol.TROJAN -> """{"tag": "proxy", "protocol": "trojan",
                "settings": {"servers": [{"address": "${esc(c.host)}", "port": ${c.port},
                  "password": "${esc(p.nb("userinfo") ?: p.nb("password") ?: "")}"}]},
                "streamSettings": ${streamSettings(c, dialerTag)}$muxJson}"""
            // SIP003 plugin: mapped onto core transports / the
            // obfs-tls loopback relay by SsPlugin (interop
            // verified 2026-12-21). Unsupported plugins throw so
            // connect/test fail honestly instead of dialing the
            // server without the plugin it requires.
            Protocol.SHADOWSOCKS -> {
                val plan = SsPlugin.plan(c)
                if (plan is SsPlugin.Plan.Unsupported)
                    throw IllegalArgumentException(plan.reasonFa)
                if (plan is SsPlugin.Plan.RelayTls && !allowRelay)
                    throw IllegalArgumentException(
                        "سرور زنجیره با پلاگین obfs-tls " +
                            "پشتیبانی نمی‌شه؛ زنجیره رو عوض کن.")
                val relay = plan is SsPlugin.Plan.RelayTls
                val address = if (relay) "127.0.0.1" else c.host
                val port = if (relay) SsPlugin.RELAY_PORT
                    else c.port
                val effectiveMux = mux ||
                    (plan as? SsPlugin.Plan.Native)?.forceMux == true
                val ssMuxJson = if (effectiveMux)
                    """, "mux": {"enabled": true, "concurrency": 8}"""
                    else ""
                val streamJson = when {
                    plan is SsPlugin.Plan.Native ->
                        ", \"streamSettings\": " + streamSettings(
                            c.copy(params = p + plan.overrides),
                            dialerTag)
                    dialerTag != null ->
                        ", \"streamSettings\": " +
                            streamSettings(c, dialerTag)
                    else -> ""
                }
                """{"tag": "proxy", "protocol": "shadowsocks",
                "settings": {"servers": [{"address": "${esc(address)}", "port": $port,
                  "method": "${esc(p.nb("method") ?: "aes-256-gcm")}",
                  "password": "${esc(p["password"] ?: "")}"}]}$ssMuxJson$streamJson}"""
            }
            Protocol.SOCKS -> """{"tag": "proxy", "protocol": "socks",
                "settings": {"servers": [{"address": "${esc(c.host)}",
                  "port": ${c.port}${authUsersJson(c)}}]}${dialerJson(c, dialerTag)}}"""
            Protocol.HTTP -> """{"tag": "proxy", "protocol": "http",
                "settings": {"servers": [{"address": "${esc(c.host)}",
                  "port": ${c.port}${authUsersJson(c)}}]}${dialerJson(c, dialerTag)}}"""
            // Xray core has no "hysteria2" outbound (unknown config
            // id, verified 26.11.9 + app AAR strings): Hysteria2 is
            // protocol "hysteria" version 2 with hysteriaSettings
            // auth and network "hysteria". The old shape made every
            // Hy2 test/connect fail at config load.
            Protocol.HYSTERIA2 -> """{"tag": "proxy", "protocol": "hysteria",
                "settings": {"version": 2, "address": "${esc(c.host)}",
                  "port": ${c.port}},
                "streamSettings": ${streamSettings(c, dialerTag,
                    forceNet = "hysteria")}}"""
            Protocol.WIREGUARD, Protocol.AMNEZIAWG -> {
                val reserved = p["reserved"]?.split(',')
                    ?.mapNotNull { it.trim().toIntOrNull() } ?: emptyList()
                val reservedJson = if (reserved.size == 3)
                    """, "reserved": [${reserved.joinToString(",")}]""" else ""
                // AmneziaWG has its own engine now; this branch
                // only runs for plain WireGuard (or a stale chain
                // config). jc/jmin/... are NOT emitted: Xray's
                // wireguard outbound ignores them, so emitting
                // them only pretended obfuscation was active.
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
                // Bare addresses need a host prefix or the core
                // rejects them: /32 for IPv4, /128 for IPv6.
                val addrs = p.nb("address")?.split(',')
                    ?.map { it.trim() }?.filter { it.isNotEmpty() }
                    ?.map {
                        if ('/' in it) it
                        else it + if (':' in it) "/128" else "/32"
                    }
                    ?.ifEmpty { null } ?: listOf("172.16.0.2/32")
                val addrJson = addrs.joinToString(",") {
                    "\"${esc(it)}\"" }
                // Respect the config's AllowedIPs (split-tunnel
                // setups); only default to full-tunnel when absent.
                // .conf imports store it as allowedIps, links as
                // allowedIPs.
                val allowed = (p.nb("allowedIPs")
                    ?: p.nb("allowedIps"))?.split(',')
                    ?.map { it.trim() }?.filter { it.isNotEmpty() }
                    ?.ifEmpty { null }
                    ?: listOf("0.0.0.0/0", "::/0")
                val allowedJson = allowed.joinToString(",") {
                    "\"${esc(it)}\"" }
                val keepAlive = p.nb("persistentKeepalive")
                    ?.toIntOrNull()?.takeIf { it in 0..3600 }
                val keepJson = if (keepAlive != null)
                    ", \"keepAlive\": $keepAlive" else ""
                """{"tag": "proxy",
                "protocol": "wireguard",
                "settings": {"secretKey": "${esc(secretKey)}",
                  "address": [$addrJson],
                  "peers": [{"publicKey": "${esc(peerKey)}"$pskJson,
                    "endpoint": "${esc(endpoint)}"$keepJson,
                    "allowedIPs": [$allowedJson]}],
                  "mtu": ${p.nb("mtu")?.toIntOrNull()
                      ?.takeIf { it in 576..9000 } ?: 1280}$reservedJson}}"""
            }
            else -> """{"tag": "proxy", "protocol": "freedom"}"""
        }
    }
}
