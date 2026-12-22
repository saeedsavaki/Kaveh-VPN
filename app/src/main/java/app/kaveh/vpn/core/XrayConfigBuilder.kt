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

    /** First name of a comma-separated host list. */
    internal fun firstHost(raw: String?): String? =
        raw?.split(',')?.firstOrNull()?.trim()
            ?.takeIf { it.isNotEmpty() }

    /** Bandwidth value from a link ("100", "100mbps",
     *  "100 Mbps") as plain Mbps number, or null. */
    internal fun mbps(raw: String?): String? {
        val v = raw?.trim()?.lowercase()
            ?.removeSuffix("mbps")?.trim()?.toDoubleOrNull()
            ?: return null
        if (v <= 0 || v > 100000) return null
        return if (v == v.toLong().toDouble())
            v.toLong().toString() else v.toString()
    }

    /** DNS upstream servers for the core DNS module.
     *  Architecture (same as Exclave/Tunnelix/ZedSecure,
     *  reimplemented): apps' DNS packets from the TUN are
     *  answered by the core itself (dns-out), and the core
     *  asks upstream through the proxy outbound over a
     *  TCP-based transport (DoH for well-known resolvers,
     *  tcp:// otherwise — Exclave's default remote DNS is
     *  tcp://1.1.1.1, Tunnelix/ZedSecure default to DoH).
     *  The old shape relayed the raw UDP DNS packet through
     *  the proxy: a Shadowsocks server with UDP relay
     *  disabled (common) silently dropped every DNS query,
     *  so the tunnel showed "connected" with no internet.
     *  Verified locally 2026-12-22 with Xray 26.11.9 + a
     *  TCP-only SS server: raw-UDP shape times out,
     *  dns-out + tcp:// upstream through SS answers.
     *  Plain IP stays as second server (UDP fallback for
     *  servers that do relay UDP). */
    internal fun dnsUpstreams(dnsServer: String): List<String> {
        val ip = dnsServer.trim()
            .takeIf { IpValidation.isValidIp(it) } ?: "1.1.1.1"
        val primary = if (ip in DOH_IPS)
            "https://$ip/dns-query"
        else if (':' in ip) "tcp://[$ip]" else "tcp://$ip"
        return listOf(primary, ip)
    }

    private val DOH_IPS = setOf(
        "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4",
        "9.9.9.9", "94.140.14.14")

    private fun dnsJson(dnsServer: String, ipv6: Boolean): String {
        val servers = dnsUpstreams(dnsServer)
            .joinToString(",") { "\"${esc(it)}\"" }
        // queryStrategy UseIPv4 while IPv6 is off: AAAA
        // answers only add happy-eyeballs timeouts on a
        // v4-only tunnel (Tunnelix/ZedSecure do the same).
        return "{\"servers\": [$servers], " +
            "\"tag\": \"dns-module\", \"queryStrategy\": " +
            "\"${if (ipv6) "UseIP" else "UseIPv4"}\"}"
    }

    /** Fragment/noise only make sense on a TLS ClientHello
     *  over TCP (Tunnelix gates it the same way). Dialing a
     *  plain Shadowsocks/WireGuard/Hysteria2 outbound through
     *  the fragment freedom outbound did nothing useful and
     *  put UDP relay at risk. */
    internal fun fragmentApplies(c: ServerConfig): Boolean {
        if (c.protocol == Protocol.HYSTERIA2 ||
            c.protocol == Protocol.WIREGUARD ||
            c.protocol == Protocol.AMNEZIAWG) return false
        val plan = SsPlugin.plan(c)
        if (plan is SsPlugin.Plan.Native) {
            // Plugin transport decides: ws+tls yes, plain
            // ws/obfs-http no.
            return plan.overrides["security"] == "tls"
        }
        if (plan is SsPlugin.Plan.RelayTls) return false
        val sec = c.params.nb("security")?.lowercase()
            ?: if (c.params.nb("tls") == "tls") "tls"
            else if (c.protocol == Protocol.TROJAN) "tls"
            else "none"
        return sec == "tls" || sec == "reality"
    }

    /** Mux (mux.cool) only where the server side speaks it:
     *  never over plain Shadowsocks (a non-Xray SS server
     *  drops mux streams — Tunnelix excludes SS too), never
     *  with VLESS flow, Hysteria2 or xhttp. SS plugin mux
     *  (v2ray-plugin mux=1) is forced separately because
     *  the plugin server expects it. */
    internal fun muxApplies(c: ServerConfig): Boolean {
        if (c.protocol == Protocol.SHADOWSOCKS ||
            c.protocol == Protocol.HYSTERIA2 ||
            c.protocol == Protocol.WIREGUARD ||
            c.protocol == Protocol.AMNEZIAWG) return false
        if (!c.params["flow"].isNullOrBlank()) return false
        val net = (c.params.nb("type") ?: c.params.nb("net")
            ?: "tcp").lowercase()
        return net != "xhttp" && net != "splithttp"
    }

    fun build(config: ServerConfig, socksPort: Int = 10808,
              fragment: Boolean = false, mux: Boolean = false,
              iranDirect: Boolean = true, noise: Boolean = false,
              sharing: Boolean = false,
              sharingUser: String = "", sharingPass: String = "",
              dnsServer: String = "1.1.1.1",
              chain: ServerConfig? = null,
              ipv6: Boolean = false): String {
        // Proxy chain: main outbound dials through the chain
        // outbound (dialerProxy). Fragment, if it applies,
        // goes on the outermost hop that speaks TLS.
        val fragMain = (fragment || noise) &&
            fragmentApplies(config)
        val fragChain = (fragment || noise) &&
            chain != null && fragmentApplies(chain)
        val outbound = outboundJson(config, mux,
            dialerTag = when {
                chain != null -> "chain"
                fragMain -> "fragment"
                else -> null
            })
        val chainOut = if (chain != null) ",\n            " +
            outboundJson(chain, mux, allowRelay = false,
                dialerTag = if (fragChain) "fragment" else null)
                .replaceFirst("\"tag\": \"proxy\"",
                    "\"tag\": \"chain\"")
            else ""
        val fragmentOut = if (fragMain || fragChain) """,
            {"tag": "fragment", "protocol": "freedom",
             "settings": {"fragment": {"packets": "tlshello",
               "length": "10-20", "interval": "10-20"}${
               if (noise) """, "noises": [{"type": "rand",
                 "packet": "10-20", "delay": "10-20"}]"""
               else ""}}}
        """.trimIndent() else ""
        // Routing order matters:
        // 1. DNS-module upstream queries -> proxy (never
        //    direct = no DNS leak, never dns-out = no loop).
        // 2. App DNS packets from the TUN (any dst :53) ->
        //    dns-out, answered by the core. Inbound-scoped
        //    like Tunnelix so the module's own upstream
        //    query cannot match it.
        // 3. IPv6 blackhole while IPv6 is off: the TUN
        //    always captures ::/0 (no leak outside), the
        //    core blocks it here (Tunnelix behaviour).
        // 4. Iran-direct geo rules.
        val rules = mutableListOf(
            "{\"type\": \"field\", \"inboundTag\": " +
                "[\"dns-module\"], \"outboundTag\": \"proxy\"}",
            "{\"type\": \"field\", \"inboundTag\": " +
                "[\"tun\", \"socks\"], \"port\": \"53\", " +
                "\"outboundTag\": \"dns-out\"}",
        )
        if (!ipv6) rules += "{\"type\": \"field\", " +
            "\"ip\": [\"::/0\"], \"outboundTag\": \"block\"}"
        if (iranDirect) {
            rules += "{\"type\": \"field\", \"domain\": " +
                "[\"geosite:category-ir\"], " +
                "\"outboundTag\": \"direct\"}"
            rules += "{\"type\": \"field\", \"ip\": " +
                "[\"geoip:ir\", \"geoip:private\"], " +
                "\"outboundTag\": \"direct\"}"
        }
        val routing = "\"routing\": {\"domainStrategy\": " +
            "\"IPIfNonMatch\", \"rules\": [" +
            rules.joinToString(",") + "]},"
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
          "dns": ${dnsJson(dnsServer, ipv6)},
          "inbounds": [
            {"tag": "socks", "port": $socksPort,
             "listen": "${if (shareOnLan) "0.0.0.0" else "127.0.0.1"}",
             "protocol": "socks",
             "settings": {"udp": true$shareAuthJson},
             "sniffing": $sniffingJson},
            {"tag": "tun", "protocol": "tun",
             "settings": {"name": "kaveh-tun", "mtu": 1500},
             "sniffing": $sniffingJson}
          ],
          $routing
          "outbounds": [
            $outbound,
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "block", "protocol": "blackhole"},
            {"tag": "dns-out", "protocol": "dns"}$fragmentOut$chainOut
          ]
        }
        """.trimIndent()
    }

    /**
     * Real-delay test config: the SAME outbound, fragment,
     * mux, chain and DNS architecture as connect, but no
     * TUN/SOCKS inbounds (Tunnelix buildSingle shape).
     * The old test passed the full connect config, so a
     * test while connected fought the live core for the
     * SOCKS port and carried a TUN inbound with no fd.
     * No geo routing either: a test must not fail because
     * geo assets are stale, and the test URL is not an
     * Iran-direct destination. DNS still resolves through
     * the proxy exactly like connect (dns-module rule).
     */
    fun buildForTest(config: ServerConfig,
                     fragment: Boolean = false,
                     mux: Boolean = false,
                     noise: Boolean = false,
                     dnsServer: String = "1.1.1.1",
                     chain: ServerConfig? = null,
                     ipv6: Boolean = false): String {
        val fragMain = (fragment || noise) &&
            fragmentApplies(config)
        val fragChain = (fragment || noise) &&
            chain != null && fragmentApplies(chain)
        val outbound = outboundJson(config, mux,
            dialerTag = when {
                chain != null -> "chain"
                fragMain -> "fragment"
                else -> null
            })
        val chainOut = if (chain != null) ",\n            " +
            outboundJson(chain, mux, allowRelay = false,
                dialerTag = if (fragChain) "fragment" else null)
                .replaceFirst("\"tag\": \"proxy\"",
                    "\"tag\": \"chain\"")
            else ""
        val fragmentOut = if (fragMain || fragChain) """,
            {"tag": "fragment", "protocol": "freedom",
             "settings": {"fragment": {"packets": "tlshello",
               "length": "10-20", "interval": "10-20"}${
               if (noise) """, "noises": [{"type": "rand",
                 "packet": "10-20", "delay": "10-20"}]"""
               else ""}}}
        """.trimIndent() else ""
        return """
        {
          "log": {"loglevel": "warning", "access": "none"},
          "dns": ${dnsJson(dnsServer, ipv6)},
          "routing": {"domainStrategy": "IPIfNonMatch",
            "rules": [
              {"type": "field", "inboundTag": ["dns-module"],
               "outboundTag": "proxy"}
            ]},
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
                // pinSHA256 (Hysteria2 spelling) and pcs (Xray
                // share-link spelling) both carry SHA-256 pins,
                // often colon-separated/uppercase or a comma
                // list. The core wants lowercase hex and refuses
                // to start on anything else, so normalize and
                // drop malformed pins instead of breaking the
                // whole config load.
                val pins = (p.nb("pinSHA256") ?: p.nb("pinsha256")
                    ?: p.nb("pcs"))?.split(',')
                    ?.map { it.replace(":", "").replace(" ", "")
                        .trim().lowercase() }
                    ?.filter { it.matches(Regex("[0-9a-f]{64}")) }
                    .orEmpty()
                val pinJson = if (pins.isNotEmpty())
                    """"pinnedPeerCertSha256": """ +
                        """"${pins.joinToString(",")}", """
                    else ""
                // vcn: verify the cert against this name instead
                // of the SNI (CDN/fronting setups); ech: ECH
                // config list from the link. Both are the other
                // half of the allowInsecure replacement in core
                // 26.x; dropping them silently broke such links.
                val vcnJson = p.nb("vcn")?.let {
                    """"verifyPeerCertByName": "${esc(it)}", """
                } ?: ""
                val echJson = (p.nb("ech")
                    ?: p.nb("echConfigList"))?.let {
                    """"echConfigList": "${esc(it)}", """
                } ?: ""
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
                    $pinJson$vcnJson$echJson"alpn": [$alpnJson]$fpJson}"""
            } else {
                // pbk/sid and the long publicKey/shortId spellings
                // both occur in links; spx is spiderX.
                val spxJson = p.nb("spx")?.let {
                    ", \"spiderX\": \"${esc(it)}\"" } ?: ""
                // pqv = ML-DSA-65 verify key (post-quantum
                // REALITY); dropping it fails verification on
                // servers that require it.
                val pqvJson = (p.nb("pqv")
                    ?: p.nb("mldsa65Verify"))?.let {
                    ", \"mldsa65Verify\": \"${esc(it)}\"" } ?: ""
                parts += """"realitySettings": {"serverName": "${esc(sni)}",
                    "publicKey": "${esc(p.nb("pbk") ?: p.nb("publicKey") ?: "")}",
                    "shortId": "${esc(p.nb("sid") ?: p.nb("shortId") ?: "")}",
                    "fingerprint": "${esc(p.nb("fp") ?: "chrome")}"$spxJson$pqvJson}"""
            }
        }
        when (net) {
            // host may be a comma list (CDN fronting); the
            // Host header takes the first name only.
            "ws" -> parts += """"wsSettings": {"path": "${esc(p.nb("path") ?: "/")}",
                "headers": {"Host": "${esc(firstHost(p.nb("host")) ?: c.host)}"}}"""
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
                val dlJson = p.nb("downloadSettings")
                    ?.takeIf { isJsonObject(it) }
                    ?.let { ", \"downloadSettings\": ${it.trim()}" }
                    ?: ""
                parts += """"xhttpSettings":
                    {"path": "${esc(p.nb("path") ?: "/")}", "host": "${esc(firstHost(p.nb("host")) ?: c.host)}"${p.nb("mode")?.let { ", \"mode\": \"${esc(it)}\"" } ?: ""}$extraJson$dlJson}"""
            }
            "httpupgrade" -> parts += """"httpupgradeSettings":
                {"path": "${esc(p.nb("path") ?: "/")}", "host": "${esc(firstHost(p.nb("host")) ?: c.host)}"}"""
            // mKCP: seed + header camouflage are wire-visible;
            // emitting network=kcp without kcpSettings made
            // every seeded/obfuscated mKCP config fail.
            "kcp" -> {
                val seedJson = p.nb("seed")?.let {
                    ", \"seed\": \"${esc(it)}\"" } ?: ""
                val hdr = headerType?.takeIf { it != "none" }
                    ?: "none"
                parts += "\"kcpSettings\": {\"header\": " +
                    "{\"type\": \"${esc(hdr)}\"}$seedJson}"
            }
            // Legacy QUIC transport: security/key/headerType
            // are part of the handshake, not decoration.
            "quic" -> {
                val qsec = p.nb("quicSecurity") ?: "none"
                val qkey = p.nb("key") ?: ""
                val hdr = headerType?.takeIf { it != "none" }
                    ?: "none"
                parts += "\"quicSettings\": {\"security\": " +
                    "\"${esc(qsec)}\", \"key\": " +
                    "\"${esc(qkey)}\", \"header\": " +
                    "{\"type\": \"${esc(hdr)}\"}}"
            }
            "tcp" -> if (headerType != null && headerType != "none") {
                val requestJson = if (headerType == "http")
                    ", \"request\": {\"path\": " +
                        "[\"${esc(p.nb("path") ?: "/")}\"], " +
                        "\"headers\": {\"Host\": " +
                        "[\"${esc(firstHost(p.nb("host")) ?: c.host)}\"]}}"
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
            // Declared bandwidth (up/down, upmbps/downmbps in
            // links) switches QUIC congestion to Brutal at
            // that rate: the whole point of Hysteria2 on
            // lossy/throttled links. Dropping it left the
            // default congestion control and much lower speed.
            val brutalUp = mbps(p.nb("up") ?: p.nb("upmbps"))
            val brutalDown = mbps(p.nb("down")
                ?: p.nb("downmbps"))
            val quicJson = if (brutalUp != null ||
                    brutalDown != null) {
                val fields = mutableListOf(
                    "\"congestion\": \"brutal\"")
                brutalUp?.let {
                    fields += "\"brutalUp\": \"$it mbps\"" }
                brutalDown?.let {
                    fields += "\"brutalDown\": \"$it mbps\"" }
                "\"quicParams\": {" +
                    fields.joinToString(",") + "}"
            } else null
            val fmParts = mutableListOf<String>()
            if (masks.isNotEmpty()) fmParts += "\"udp\": [" +
                masks.joinToString(",") + "]"
            quicJson?.let { fmParts += it }
            if (fmParts.isNotEmpty())
                parts += "\"finalmask\": {" +
                    fmParts.joinToString(",") + "}"
        } else {
            // fm = finalmask JSON from the share link
            // (TCP/UDP camouflage layers). Embed verbatim
            // only when it really is a JSON object.
            p.nb("fm")?.takeIf { isJsonObject(it) }?.let {
                parts += "\"finalmask\": ${it.trim()}"
            }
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
        // packetEncoding=xudp/packetaddr from the link decides
        // how UDP is carried; dropping it changed UDP
        // behaviour (games/QUIC) vs every reference client.
        val pktEnc = p.nb("packetEncoding")?.lowercase()
            ?.takeIf { it == "xudp" || it == "packetaddr" }
        val pktJson = if (pktEnc != null)
            ", \"packetEncoding\": \"$pktEnc\"" else ""
        val muxJson = if (mux && muxApplies(c))
            """, "mux": {"enabled": true, "concurrency": 8}"""
            else ""
        return when (c.protocol) {
            Protocol.VLESS -> """{"tag": "proxy", "protocol": "vless",
                "settings": {"vnext": [{"address": "${esc(c.host)}", "port": ${c.port},
                  "users": [{"id": "${esc(p.nb("userinfo") ?: p.nb("id") ?: "")}",
                    "encryption": "${esc(p.nb("encryption") ?: "none")}"${
                        if (p["flow"].isNullOrBlank()) ""
                        else ", \"flow\": \"${esc(p["flow"]!!)}\""}}]}]$pktJson},
                "streamSettings": ${streamSettings(c, dialerTag)}$muxJson}"""
            Protocol.VMESS -> """{"tag": "proxy", "protocol": "vmess",
                "settings": {"vnext": [{"address": "${esc(c.host)}", "port": ${c.port},
                  "users": [{"id": "${esc(p["id"] ?: "")}",
                    "alterId": ${p["aid"]?.toIntOrNull() ?: 0},
                    "security": "${esc(p.nb("scy") ?: "auto")}"}]}]$pktJson},
                "streamSettings": ${streamSettings(c, dialerTag)}$muxJson}"""
            Protocol.TROJAN -> """{"tag": "proxy", "protocol": "trojan",
                "settings": {"servers": [{"address": "${esc(c.host)}", "port": ${c.port},
                  "password": "${esc(p.nb("userinfo") ?: p.nb("password") ?: "")}"${
                        if (p["flow"].isNullOrBlank()) ""
                        else ", \"flow\": \"${esc(p["flow"]!!)}\""}}]$pktJson},
                "streamSettings": ${streamSettings(c, dialerTag)}$muxJson}"""
            // SIP003 plugin: mapped onto core transports / the
            // obfs-tls loopback relay by SsPlugin (interop
            // verified 2026-12-21). Unsupported plugins throw so
            // connect/test fail honestly instead of dialing the
            // server without the plugin it requires.
            Protocol.SHADOWSOCKS -> {
                // Legacy cipher / empty password / bad 2022
                // key: fail here with a Persian reason instead
                // of the core refusing the whole config with a
                // raw English error (that prints the key).
                SsCheck.reasonFa(c)?.let {
                    throw IllegalArgumentException(it) }
                val plan = SsPlugin.plan(c)
                if (plan is SsPlugin.Plan.RelayTls && !allowRelay)
                    throw IllegalArgumentException(
                        "سرور زنجیره با پلاگین obfs-tls " +
                            "پشتیبانی نمی‌شه؛ زنجیره رو عوض کن.")
                val relay = plan is SsPlugin.Plan.RelayTls
                val address = if (relay) "127.0.0.1" else c.host
                val port = if (relay) SsPlugin.RELAY_PORT
                    else c.port
                // User mux setting must NOT turn mux.cool on
                // over plain SS (non-Xray SS servers drop it);
                // only a v2ray-plugin that asks for mux gets it.
                val effectiveMux =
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
                  "method": "${esc(SsCheck.canonicalMethod(
                      p.nb("method")))}",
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
