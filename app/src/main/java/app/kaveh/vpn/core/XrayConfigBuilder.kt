package app.kaveh.vpn.core

import app.kaveh.vpn.core.masque.MasqueAutoLeg
import app.kaveh.vpn.core.masque.MasqueConfig
import app.kaveh.vpn.core.masque.MasqueVHttp
import app.kaveh.vpn.core.masque.MasqueXray

/**
 * Builds a standard Xray-core JSON config (no non-standard/old custom
 * formats like vnext — core dropped those). TUN inbound is provided by
 * the VpnService fd passed to CoreController.startLoop.
 */
object XrayConfigBuilder {

    /** Process-lifetime learned MASQUE auto leg (h3 first,
     *  h2 fallback; winner remembered). Test and connect
     *  record successes here so both walk the same leg. */
    val masqueAutoLeg = MasqueAutoLeg()

    /** MASQUE node params -> MasqueConfig (one shape for
     *  wizard nodes and pasted masque:// links). */
    internal fun masqueConfigFrom(c: ServerConfig): MasqueConfig {
        val p = c.params
        val addrs = p.nb("address")?.split(',')
            ?.map { it.trim() }?.filter { it.isNotEmpty() }
            .orEmpty()
        val v4 = addrs.firstOrNull { ':' !in it }
            ?: throw IllegalArgumentException(
                "آدرس داخلی MASQUE تو کانفیگ نیست؛ وصل نمی‌شه.")
        val v6 = addrs.firstOrNull { ':' in it }
        fun cidr(a: String) = if ('/' in a) a
            else a + if (':' in a) "/128" else "/32"
        return MasqueConfig(
            host = c.host, port = c.port,
            privateKeyDerB64 = p.nb("privateKey")
                ?: p.nb("userinfo") ?: "",
            serverPublicKeyDerB64 = p.nb("publicKey")
                ?: p.nb("publickey") ?: "",
            addressV4 = cidr(v4),
            addressV6 = v6?.let { cidr(it) },
            vhttp = when (p.nb("vhttp")?.lowercase()) {
                "h3" -> MasqueVHttp.H3
                "h2" -> MasqueVHttp.H2
                else -> MasqueVHttp.AUTO
            },
            sni = p.nb("sni"),
            disableSni = p.nb("disable_sni")?.lowercase()
                in setOf("1", "true", "yes"),
            mtu = p.nb("mtu")?.toIntOrNull() ?: 1280,
            idleTimeoutSec = MasqueConfig.parseDurationSec(
                p.nb("idle_timeout") ?: p.nb("idleTimeout")),
            keepAliveSec = MasqueConfig.parseDurationSec(
                p.nb("keep_alive") ?: p.nb("keepAlive")),
            dns = p.nb("dns")?.split(',', ';', ' ')
                ?.map { it.trim() }
                ?.filter { IpValidation.isValidIp(it) }
                ?.ifEmpty { null }
                ?: listOf("1.1.1.1", "2606:4700:4700::1111"),
            profile = p.nb("profile") ?: "cloudflare",
            path = p.nb("masque_path")
                ?: MasqueConfig.CONNECT_IP_PATH,
            authority = p.nb("masque_authority")
                ?: MasqueConfig.DEFAULT_AUTHORITY,
        )
    }

    /** Concrete leg for a MASQUE config: explicit leg wins,
     *  explicit vhttp next, auto = learned leg or h3. */
    internal fun masqueLegFor(c: ServerConfig,
                              leg: MasqueVHttp?): MasqueVHttp =
        leg?.takeIf { it != MasqueVHttp.AUTO }
            ?: when (masqueConfigFrom(c).vhttp) {
                MasqueVHttp.H3 -> MasqueVHttp.H3
                MasqueVHttp.H2 -> MasqueVHttp.H2
                MasqueVHttp.AUTO -> masqueAutoLeg.order(
                    MasqueVHttp.AUTO).first()
            }

    /** ServerConfig -> chain node (MASQUE/UNKNOWN have no
     *  ChainProtocol twin; they map to UNKNOWN so validation
     *  rejects them in a chain with a Persian reason). */
    internal fun ServerConfig.toChainNode(): ChainNode =
        ChainNode(
            id = key,
            protocol = runCatching {
                ChainProtocol.valueOf(protocol.name)
            }.getOrDefault(ChainProtocol.UNKNOWN),
            host = host, port = port,
            label = displayLocation,
            fragmentApplies = fragmentApplies(this),
            ssRelayTls = SsPlugin.plan(this)
                is SsPlugin.Plan.RelayTls,
            // Effective transport so ProxyChain can fail
            // closed on kcp/quic-over-chain; an SS plugin's
            // native transport overrides the raw params.
            transport = (SsPlugin.plan(this)
                as? SsPlugin.Plan.Native)
                ?.overrides?.get("type") ?: effectiveNet(this))

    /** Validate + wire a (possibly multi-hop) chain.
     *  Fail-closed: an invalid chain throws in Persian
     *  instead of silently dialing direct past the hops. */
    private fun chainWiring(
        config: ServerConfig, chain: List<ServerConfig>,
        fragment: Boolean, noise: Boolean, mux: Boolean,
    ): Pair<Wiring, (String) -> List<String>> {
        val pc = ProxyChain(chain.map { it.toChainNode() })
        if (chain.isNotEmpty()) {
            if (config.protocol == Protocol.MASQUE ||
                config.protocol == Protocol.WIREGUARD ||
                config.protocol == Protocol.AMNEZIAWG)
                throw IllegalArgumentException(
                    "MASQUE/WireGuard با زنجیره کار نمی‌کنه؛ زنجیره رو خاموش کن یا سرور دیگه‌ای انتخاب کن.")
            pc.validate(config.toChainNode()).requireValid()
        }
        val wiring = pc.wiring(config.toChainNode(),
            fragment || noise)
        return wiring to { mainJson: String ->
            val hopJsons = chain.mapIndexed { i, hop ->
                outboundJson(hop, mux, allowRelay = false,
                    dialerTag = wiring.hops[i].dialerTag)
            }
            ProxyChainJson.assembleOutbounds(
                mainJson, hopJsons, wiring)
        }
    }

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

    /**
     * Parse a link-supplied JSON object (xhttp extra /
     * downloadSettings, fm finalmask) with a real JSON
     * parser and re-serialize it canonically, or null when
     * it is not valid JSON. The old balanced-braces check
     * embedded {"a":}, {'a':1}, {"a":1,} verbatim and the
     * core then refused the WHOLE config; now an invalid
     * value is dropped and a valid one is emitted in a
     * form guaranteed to load.
     */
    internal fun canonicalJsonObject(raw: String?): String? {
        val obj = raw?.trim()?.takeIf { it.isNotEmpty() }
            ?.let { MiniJson.parseObject(it) } ?: return null
        return MiniJson.stringify(obj)
    }

    /** Blank param = absent. VMess links routinely carry
     *  "net":""/"sni":""/"scy":"" — emitting them verbatim gave
     *  Xray "network":"" and the core refused the config.
     *  Password/path are exempt from trimming: leading or
     *  trailing spaces there are significant and trimming
     *  silently changed the credential / route. */
    private fun Map<String, String>.nb(key: String): String? =
        if (key == "password" || key == "path" ||
            key == "obfs-password")
            this[key]?.takeIf { it.isNotEmpty() }
        else this[key]?.trim()?.takeIf { it.isNotEmpty() }

    /** Credential exactly as supplied (Trojan/Hysteria2
     *  passwords ride in userinfo and may legitimately start
     *  or end with a space; nb() trimming silently changed
     *  the password and auth failed). */
    private fun Map<String, String>.credential(): String? =
        this["userinfo"]?.takeIf { it.isNotEmpty() }
            ?: this["password"]?.takeIf { it.isNotEmpty() }
            ?: this["id"]?.trim()?.takeIf { it.isNotEmpty() }

    /** Effective transport name (VMess: net first, because
     *  its type is header camouflage; others: type first). */
    internal fun effectiveNet(c: ServerConfig): String {
        val raw = (if (c.protocol == Protocol.VMESS)
            c.params.nb("net") ?: c.params.nb("type") ?: "tcp"
            else c.params.nb("type") ?: c.params.nb("net")
                ?: "tcp").lowercase()
        return when (raw) {
            "websocket" -> "ws"
            "splithttp" -> "xhttp"
            "mkcp" -> "kcp"
            "gun" -> "grpc"
            "raw", "http", "h2", "none", "" -> "tcp"
            else -> raw
        }
    }

    /** Effective stream security, or null when the link did
     *  not say (defaults differ per protocol). */
    private fun explicitSecurity(c: ServerConfig): String? =
        c.params.nb("security")?.lowercase()
            ?: c.params.nb("tls")?.lowercase()?.let {
                if (it == "tls" || it == "true") "tls"
                else if (it == "none" || it == "false") "none"
                else it
            }

    /**
     * Flow that may actually be emitted. XTLS flow only
     * works over tcp/xhttp with TLS/Reality; over ws/grpc/
     * kcp/quic or with explicit security=none the core
     * rejects the whole config. Drop the incompatible flow
     * uniformly (the config may still connect without it)
     * instead of failing the load. Absent security keeps
     * the flow (legacy links rely on the server default).
     */
    internal fun effectiveFlow(c: ServerConfig): String? {
        val flow = c.params.nb("flow")?.lowercase() ?: return null
        // Unknown flow value made the core refuse the whole
        // config; dropping it may still connect.
        if (flow !in setOf("xtls-rprx-vision",
                "xtls-rprx-vision-udp443")) return null
        val net = effectiveNet(c)
        if (net !in setOf("tcp", "xhttp")) return null
        if (explicitSecurity(c) == "none") return null
        return flow
    }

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
        // "30", "30s", "1m", "1m30s", range "10-30" (first).
        val s = raw?.trim()?.lowercase()?.substringBefore('-')
            ?.takeIf { it.isNotEmpty() } ?: return "30"
        // Long + clamp at every step: "9999999999h" threw
        // NumberFormat from toInt(), and "1000000h" overflowed
        // Int and wrapped to a small/negative interval.
        val plain = s.toLongOrNull()
        val v = plain ?: run {
            var total = 0L; var rest = s
            val re = Regex("(\\d+)\\s*([smh])")
            var matched = false
            for (m in re.findAll(s)) {
                matched = true
                val n = m.groupValues[1].toLongOrNull()
                    ?: return@run null
                total = (total + n.coerceAtMost(3600L) *
                    when (m.groupValues[2]) {
                        "h" -> 3600L; "m" -> 60L; else -> 1L })
                    .coerceAtMost(3600L)
                rest = rest.replace(m.value, "")
            }
            if (matched && rest.isBlank()) total else null
        } ?: return "30"
        return v.coerceIn(5L, 3600L).toString()
    }

    /** uTLS fingerprint the core knows, or null. A garbage
     *  fp= value (or a certificate pin pasted into fp) was
     *  emitted verbatim and could refuse the whole config
     *  load; dropping it keeps the core default. */
    internal fun knownFingerprint(raw: String?): String? =
        raw?.trim()?.lowercase()?.takeIf {
            it in setOf("chrome", "firefox", "safari", "ios",
                "android", "edge", "360", "qq", "random",
                "randomized", "chrome_pq", "chrome_psk",
                "chrome_psk_shuffle", "chrome_pq_psk") }

    /** First name of a comma-separated host list. */
    internal fun firstHost(raw: String?): String? =
        raw?.split(',')?.firstOrNull()?.trim()
            ?.takeIf { it.isNotEmpty() }

    /** SNI form of a host value: first of a comma list, with
     *  any :port and IPv6 brackets stripped — a ClientHello
     *  server_name of "example.com:443" or "[::1]" is invalid
     *  and TLS verification fails against it. */
    internal fun sniHost(raw: String?): String? {
        var h = firstHost(raw) ?: return null
        if (h.startsWith("[")) {
            val close = h.indexOf(']')
            if (close > 0) h = h.substring(1, close)
        } else if (h.count { it == ':' } == 1 &&
            h.substringAfter(':').all { it.isDigit() }) {
            h = h.substringBefore(':')
        }
        return h.takeIf { it.isNotEmpty() }
    }

    /** WS/xhttp/httpupgrade path must start with '/'. */
    internal fun slashPath(raw: String?): String {
        val p = raw?.takeIf { it.isNotEmpty() } ?: return "/"
        return if (p.startsWith("/")) p else "/$p"
    }

    /**
     * ALPN list for a transport, honouring the link only
     * where the transport can actually ride it. A link that
     * says alpn=h2,http/1.1 on ws/httpupgrade used to be
     * emitted verbatim: the server picked h2 and the upgrade
     * died (live-verified 2026-12-21). gRPC is h2-only,
     * Hysteria2/QUIC h3-only, xhttp may ride h3, plain TCP
     * TLS must not offer h3. Unknown/empty after filtering
     * falls back to the transport default.
     */
    internal fun alpnFor(net: String, protocol: Protocol,
                         rawAlpn: String?): List<String> {
        val (allowed, default) = when {
            protocol == Protocol.HYSTERIA2 || net == "hysteria" ->
                listOf("h3") to listOf("h3")
            net == "ws" || net == "httpupgrade" ->
                listOf("http/1.1") to listOf("http/1.1")
            net == "grpc" -> listOf("h2") to listOf("h2")
            net == "xhttp" ->
                listOf("h2", "http/1.1", "h3") to
                    listOf("h2", "http/1.1")
            net == "quic" -> listOf("h3") to listOf("h3")
            // HTTPS proxy speaks HTTP/1.1 CONNECT; offering
            // h2 let the proxy pick it and CONNECT died.
            protocol == Protocol.HTTP ->
                listOf("http/1.1") to listOf("http/1.1")
            else -> listOf("h2", "http/1.1") to
                listOf("h2", "http/1.1")
        }
        val fromLink = rawAlpn?.split(',')
            ?.map { it.trim().lowercase() }
            ?.filter { it in allowed }
            ?.distinct().orEmpty()
        return fromLink.ifEmpty { default }
    }

    /** Bandwidth value from a link ("100", "100mbps",
     *  "100 Mbps") as plain Mbps number, or null. */
    internal fun mbps(raw: String?): String? {
        val s = raw?.trim()?.lowercase()?.replace(" ", "")
            ?: return null
        val mult = when {
            s.endsWith("gbps") -> 1000.0
            s.endsWith("mbps") -> 1.0
            s.endsWith("kbps") -> 0.001
            s.endsWith("bps") -> 0.000001
            else -> 1.0
        }
        val num = s.removeSuffix("gbps").removeSuffix("mbps")
            .removeSuffix("kbps").removeSuffix("bps")
            .toDoubleOrNull() ?: return null
        val v = num * mult
        // "NaN".toDoubleOrNull() is NaN, which passed both
        // range checks and emitted "NaN mbps" to the core.
        if (!v.isFinite() || v <= 0 || v > 100000) return null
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
    internal fun dnsUpstreams(dnsServer: String,
                              dohOnly: Boolean = false):
            List<String> =
        // Resolver group (LxBox DNS-group behaviour,
        // reimplemented): every resolver the user listed
        // contributes its DoH/TCP primary + plain fallback,
        // in the user's order; Xray falls through the list
        // when one resolver is dead or filtered.
        DnsGroup.parse(dnsServer).flatMap { ip ->
            // dohOnly: upstream rides direct (WG split), so
            // plaintext DNS would leak every domain to the
            // ISP. Encrypted DoH only, no plain fallback.
            if (dohOnly) {
                if (ip in DOH_IPS)
                    listOf("https://$ip/dns-query")
                else {
                    // Bug 30: substitution was silent.
                    AppLog.add("DNS مستقیم فقط DoH می‌ره؛ " +
                        "$ip DoH نداره، به‌جاش " +
                        "1.1.1.1 (Cloudflare) استفاده شد")
                    listOf("https://1.1.1.1/dns-query")
                }
            } else {
                val primary = if (ip in DOH_IPS)
                    "https://$ip/dns-query"
                else if (':' in ip) "tcp://[$ip]"
                else "tcp://$ip"
                listOf(primary, ip)
            }
        }.distinct()

    private val DOH_IPS = setOf(
        "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4",
        "9.9.9.9", "94.140.14.14")

    /** WireGuard config DNS servers (valid IPs only, in
     *  order). Xray's wireguard outbound has no DNS field,
     *  so the .conf/link DNS used to be dropped entirely and
     *  the global pref silently replaced it. */
    internal fun wgDnsServers(c: ServerConfig): List<String> {
        if (c.protocol != Protocol.WIREGUARD &&
            c.protocol != Protocol.AMNEZIAWG &&
            c.protocol != Protocol.MASQUE) return emptyList()
        val raw = c.params["dns"].orEmpty()
            .split(',', ';', ' ', '\t')
            .map { it.trim() }.filter { it.isNotEmpty() }
        val valid = raw.filter { IpValidation.isValidIp(it) }
        if (valid.size != raw.size)
            AppLog.add("DNS نامعتبر تو کانفیگ رد شد: " +
                (raw - valid.toSet()).joinToString(","))
        return valid.distinct()
    }

    /** WireGuard MTU from the config, when sane. */
    internal fun wgMtu(c: ServerConfig): Int? =
        if (c.protocol == Protocol.WIREGUARD ||
            c.protocol == Protocol.AMNEZIAWG ||
            c.protocol == Protocol.MASQUE)
            c.params["mtu"]?.trim()?.toIntOrNull()
                ?.takeIf { it in 576..9000 }
        else null

    /** Split-tunnel WireGuard AllowedIPs, or null when
     *  full-tunnel/absent. Routing everything to a WG peer
     *  whose AllowedIPs is 10.0.0.0/8 blackholed the rest
     *  of the internet instead of going direct. */
    internal fun wgSplitAllowed(c: ServerConfig):
            List<String>? {
        if (c.protocol != Protocol.WIREGUARD) return null
        val allowed = (c.params.nb("allowedIPs")
            ?: c.params.nb("allowedIps"))?.split(',')
            ?.map { it.trim() }?.filter { it.isNotEmpty() }
            ?.map {
                if ('/' in it) it
                else it + if (':' in it) "/128" else "/32"
            }?.ifEmpty { null } ?: return null
        val fullV4 = "0.0.0.0/0" in allowed
        val fullV6 = "::/0" in allowed
        return if (fullV4 && fullV6) null else allowed
    }

    /** Address family a full-family WG config does NOT
     *  carry, as the CIDR that must be blocked, or null.
     *  AllowedIPs=0.0.0.0/0 with IPv6 on: the TUN captures
     *  ::/0, the WG-split proxy rule matches only v4, and
     *  v6 fell through to the split direct tail — a plain
     *  IPv6 leak outside the tunnel (and the mirror image
     *  for ::/0-only). A partial entry of the other family
     *  is explicit split intent and is left alone; only a
     *  wholly absent family is blocked. */
    internal fun wgAbsentFamilyBlock(c: ServerConfig):
            String? {
        // Bug 29: interface-address family mismatch.
        // MASQUE without a v6 address, or WG whose
        // Address lacks a family AllowedIPs carries:
        // that family blackholed inside the peer. Block
        // it explicitly + dnsQueryStrategy follows.
        if (c.protocol == Protocol.MASQUE) {
            val addrs = c.params.nb("address")?.split(',')
                ?.map { it.trim() }.orEmpty()
            if (addrs.none { ':' in it }) return "::/0"
            if (addrs.none { ':' !in it && it.isNotEmpty() })
                return "0.0.0.0/0"
            return null
        }
        if (c.protocol == Protocol.WIREGUARD) {
            val addrs = c.params.nb("address")?.split(',')
                ?.map { it.trim() }
                ?.filter { it.isNotEmpty() }.orEmpty()
            val allowedAll = (c.params.nb("allowedIPs")
                ?: c.params.nb("allowedIps"))?.split(',')
                ?.map { it.trim() }
                ?.filter { it.isNotEmpty() }
                ?: listOf("0.0.0.0/0", "::/0")
            val addrV4 = addrs.any { ':' !in it }
            val addrV6 = addrs.any { ':' in it }
            val allowV4 = allowedAll.any { ':' !in it }
            val allowV6 = allowedAll.any { ':' in it }
            if (allowV6 && !addrV6 && addrV4) return "::/0"
            if (allowV4 && !addrV4 && addrV6)
                return "0.0.0.0/0"
        }
        val allowed = wgSplitAllowed(c) ?: return null
        val hasV4 = allowed.any { ':' !in it }
        val hasV6 = allowed.any { ':' in it }
        // Full-family entry in any spelling ("0.0.0.0/00",
        // "0:0:0:0:0:0:0:0/0"), not just the canonical one.
        fun isFull(entry: String, v6: Boolean): Boolean {
            if ((':' in entry) != v6) return false
            val addr = entry.substringBefore('/')
            val prefix = entry.substringAfter('/', "")
                .toIntOrNull() ?: return false
            return prefix == 0 &&
                addr.all { it == '0' || it == '.' || it == ':' }
        }
        return when {
            allowed.any { isFull(it, false) } && !hasV6 ->
                "::/0"
            allowed.any { isFull(it, true) } && !hasV4 ->
                "0.0.0.0/0"
            else -> null
        }
    }

    /** DNS query strategy matching the families the tunnel
     *  can actually carry: a blocked absent family must not
     *  be handed to apps/health as AAAA/A answers they then
     *  dial into the blackhole. */
    internal fun dnsQueryStrategy(c: ServerConfig,
                                  ipv6: Boolean): String =
        when (wgAbsentFamilyBlock(c)) {
            "::/0" -> "UseIPv4"
            "0.0.0.0/0" -> "UseIPv6"
            else -> if (ipv6) "UseIP" else "UseIPv4"
        }

    /** Safety routing rules shared by build/buildForTest,
     *  in order: app DNS (port 53) to dns-out, IPv6-off
     *  blackhole, udp-mode block, WG-split proxy rule, and
     *  the absent-family block. Geo/Happ/split-direct rules
     *  are NOT here: build adds them after, buildForTest
     *  deliberately has no geo (stale assets must not fail
     *  a test) and no direct tail. [dnsInboundTags] is
     *  null in the test config (no inbounds exist to scope
     *  to; the port-53 rule then matches any inbound). */
    internal fun safetyRules(c: ServerConfig,
                             ipv6: Boolean,
                             dnsInboundTags: List<String>?):
            List<String> {
        val rules = mutableListOf<String>()
        rules += "{\"type\": \"field\", " +
            (dnsInboundTags?.let {
                "\"inboundTag\": [" +
                    it.joinToString(", ") { t -> "\"$t\"" } +
                    "], " } ?: "") +
            "\"port\": \"53\", \"outboundTag\": \"dns-out\"}"
        // Private DNS strict DoT (bug 21): tun :853 ->
        // proxy BEFORE geo/private-direct, so strict
        // resolver traffic cannot leak direct or ride
        // the LAN-direct rule to a local resolver.
        // Same inbound scope as port 53: tun-only left
        // proxyMode/sharing SOCKS DoT to fall into the
        // direct tail (DNS leak).
        if (dnsInboundTags != null)
            rules += "{\"type\": \"field\", " +
                "\"inboundTag\": [" +
                dnsInboundTags.joinToString(", ") {
                    "\"$it\"" } + "], " +
                "\"network\": \"tcp\", " +
                "\"port\": \"853\", " +
                "\"outboundTag\": \"proxy\"}"
        // IPv6-off block BEFORE the WG split rule: a v6
        // AllowedIPs entry must not tunnel v6 while off.
        if (!ipv6) rules += "{\"type\": \"field\", " +
            "\"ip\": [\"::/0\"], \"outboundTag\": \"block\"}"
        // udp:false / network=tcp configs: non-DNS UDP is
        // blocked, never blackholed through the proxy.
        udpModeRule(c)?.let { rules += it }
        val wgSplit = wgSplitAllowed(c)
        if (wgSplit != null) {
            val ips = wgSplit.joinToString(",") {
                "\"${esc(it)}\"" }
            rules += "{\"type\": \"field\", " +
                "\"ip\": [$ips], " +
                "\"outboundTag\": \"proxy\"}"
        }
        // Absent-family block BEFORE Happ/geo/direct tail:
        // nothing downstream may resurrect the family the
        // WG peer does not carry into a direct route.
        wgAbsentFamilyBlock(c)?.let { cidr ->
            rules += "{\"type\": \"field\", " +
                "\"ip\": [\"$cidr\"], " +
                "\"outboundTag\": \"block\"}"
        }
        return rules
    }

    private val socksRandom = java.security.SecureRandom()

    /** Random per-build SOCKS password for inbounds nobody
     *  is meant to log into (loopback 10808 with sharing
     *  off, health 10809 when the caller supplied none):
     *  auth is always on, the credential simply is not
     *  shared with anyone. Internal users ride 10809 with
     *  the service's health pass, never 10808. */
    internal fun randomSocksPass(): String {
        val chars = "abcdefghjkmnpqrstuvwxyz23456789"
        return (1..24).map {
            chars[socksRandom.nextInt(chars.length)]
        }.joinToString("")
    }

    private fun ipv4InCidr(ip: String, cidr: String): Boolean {
        val parts = cidr.split('/')
        if (parts.size != 2 || ':' in parts[0]) return false
        fun toLong(a: String): Long? {
            val o = a.split('.')
            if (o.size != 4) return null
            var v = 0L
            for (x in o) {
                val n = x.toIntOrNull() ?: return null
                if (n !in 0..255) return null
                v = (v shl 8) or n.toLong()
            }
            return v
        }
        val ipV = toLong(ip) ?: return false
        val netV = toLong(parts[0]) ?: return false
        val prefix = parts[1].toIntOrNull() ?: return false
        if (prefix !in 0..32) return false
        val mask = if (prefix == 0) 0L
            else (0xffffffffL shl (32 - prefix)) and 0xffffffffL
        return ipV and mask == netV and mask
    }

    private fun dnsJson(dnsServer: String, ipv6: Boolean,
                        extraServers: List<String> = emptyList(),
                        iranDirect: Boolean = false,
                        happ: HappCompiled? = null,
                        dohOnly: Boolean = false,
                        queryStrategy: String? = null):
            String {
        // Iranian domains resolve DIRECT via DoH (not the
        // proxy upstream, not the ISP resolver): the answer
        // is the local CDN address and the query does not
        // leak to the proxy. Tagged dns-ir for routing.
        val iran = if (iranDirect)
            "{\"address\": \"https://1.1.1.1/dns-query\", " +
                "\"domains\": [\"geosite:category-ir\"], " +
                "\"skipFallback\": true, \"tag\": \"dns-ir\"},"
            else ""
        // Happ split-DNS first (domestic scoped to
        // DirectSites, remote via proxy); user upstream
        // stays as fallback.
        val happServers = happ?.dnsServersJson.orEmpty()
            .joinToString("") { "$it," }
        val servers = iran + happServers +
            (dnsUpstreams(dnsServer, dohOnly) +
                extraServers.flatMap {
                    dnsUpstreams(it, dohOnly) })
            .distinct()
            .joinToString(",") { "\"${esc(it)}\"" }
        // queryStrategy UseIPv4 while IPv6 is off: AAAA
        // answers only add happy-eyeballs timeouts on a
        // v4-only tunnel (Tunnelix/ZedSecure do the same).
        val hosts = happ?.dnsHostsJson?.let {
            ", \"hosts\": $it" } ?: ""
        return "{\"servers\": [$servers], " +
            "\"tag\": \"dns-module\", \"queryStrategy\": " +
            "\"${queryStrategy
                ?: if (ipv6) "UseIP" else "UseIPv4"}\"$hosts}"
    }

    /** Fragment/noise only make sense on a TLS ClientHello
     *  over TCP (Tunnelix gates it the same way). Dialing a
     *  plain Shadowsocks/WireGuard/Hysteria2 outbound through
     *  the fragment freedom outbound did nothing useful and
     *  put UDP relay at risk. */
    internal fun fragmentApplies(c: ServerConfig): Boolean {
        if (c.protocol == Protocol.HYSTERIA2 ||
            c.protocol == Protocol.WIREGUARD ||
            c.protocol == Protocol.AMNEZIAWG ||
            // MASQUE cannot dial through the fragment
            // freedom outbound (same as WireGuard).
            c.protocol == Protocol.MASQUE) return false
        val plan = SsPlugin.plan(c)
        if (plan is SsPlugin.Plan.Native) {
            // Plugin transport decides: ws+tls yes, plain
            // ws/obfs-http no.
            return plan.overrides["security"] == "tls"
        }
        if (plan is SsPlugin.Plan.RelayTls) return false
        // UDP transports have no TCP ClientHello to fragment:
        // kcp/quic/hysteria, and xhttp when it may ride h3
        // (QUIC) — fragmenting those only broke the dial.
        val net = effectiveNet(c)
        if (net in setOf("kcp", "quic", "hysteria")) return false
        if (net == "xhttp" &&
            c.params.nb("alpn")?.split(',')
                ?.any { it.trim().lowercase() == "h3" } == true)
            return false
        val sec = c.params.nb("security")?.lowercase()
            ?: if (c.params.nb("tls")?.lowercase()
                    in setOf("tls", "true")) "tls"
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
            c.protocol == Protocol.AMNEZIAWG ||
            // mux.cool is Xray-only framing; a public
            // SOCKS/HTTP server does not speak it.
            c.protocol == Protocol.SOCKS ||
            // Mux is unsupported on the MASQUE outbound.
            c.protocol == Protocol.MASQUE ||
            c.protocol == Protocol.HTTP) return false
        if (effectiveFlow(c) != null) return false
        // mux.cool over grpc/kcp/quic/hysteria/xhttp: the
        // transport already multiplexes (or is UDP), and
        // servers reject mux streams there.
        return effectiveNet(c) !in setOf(
            "xhttp", "grpc", "kcp", "quic", "hysteria")
    }

    internal fun ipv6InCidr(ip: String,
            cidr: String): Boolean {
        val parts = cidr.split('/')
        if (parts.size != 2 || ':' !in parts[0])
            return false
        val prefix = parts[1].toIntOrNull() ?: return false
        if (prefix !in 0..128) return false
        fun bytes(a: String): ByteArray? = try {
            val b = java.net.InetAddress.getByName(a)
                .address
            if (b.size == 16) b else null
        } catch (e: Exception) { null }
        val ipB = bytes(ip) ?: return false
        val netB = bytes(parts[0]) ?: return false
        var bits = prefix
        for (i in 0 until 16) {
            if (bits <= 0) break
            val take = minOf(8, bits)
            val mask = (0xff shl (8 - take)) and 0xff
            if ((ipB[i].toInt() and mask) !=
                (netB[i].toInt() and mask)) return false
            bits -= take
        }
        return true
    }

    /** Outbound the core DNS module's upstream queries ride.
     *  Split WG: a DNS upstream outside AllowedIPs cannot
     *  ride the peer (dropped there); split semantics send
     *  it direct instead of blackholing all DNS. Shared by
     *  build/buildForTest so test DNS walks the connect path. */
    internal fun dnsModuleTag(config: ServerConfig,
                              dnsServer: String): String {
        val wgSplit = wgSplitAllowed(config)
            ?: return "proxy"
        // Validate ALL upstreams (bug 30): first inside
        // AllowedIPs + second outside meant the fallback
        // resolver was dropped by the peer. Any outside
        // (v4) upstream -> whole module direct-DoH.
        val upstreams = wgDnsServers(config)
            .ifEmpty { DnsGroup.parse(dnsServer) }
        val anyOutside = upstreams.any { ip ->
            if (':' in ip)
                wgSplit.none { ipv6InCidr(ip, it) }
            else wgSplit.none { ipv4InCidr(ip, it) } }
        return if (anyOutside) "direct" else "proxy"
    }

    /** Private/LAN CIDRs (explicit, no geo dependency). */
    internal val PRIVATE_CIDRS = listOf(
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
        "169.254.0.0/16", "100.64.0.0/10", "127.0.0.0/8",
        "fc00::/7", "fe80::/10", "::1/128")

    /** udp:false / udp-only routing block, shared by
     *  build/buildForTest: a udp-only config's TCP is
     *  blocked at connect, so the test config must block
     *  it too instead of measuring a TCP path connect
     *  will never allow. Port 53 stays open for DNS. */
    internal fun udpModeRule(config: ServerConfig): String? =
        when (config.params.nb("udp")?.lowercase()) {
            "false" -> "{\"type\": \"field\", " +
                "\"network\": \"udp\", " +
                "\"port\": \"0-52,54-65535\", " +
                "\"outboundTag\": \"block\"}"
            "udp-only" -> "{\"type\": \"field\", " +
                "\"network\": \"tcp\", " +
                "\"port\": \"0-52,54-65535\", " +
                "\"outboundTag\": \"block\"}"
            else -> null
        }

    fun build(config: ServerConfig, socksPort: Int = 10808,
              fragment: Boolean = false, mux: Boolean = false,
              iranDirect: Boolean = true, noise: Boolean = false,
              sharing: Boolean = false,
              sharingUser: String = "", sharingPass: String = "",
              dnsServer: String = "1.1.1.1",
              chain: List<ServerConfig> = emptyList(),
              ipv6: Boolean = false,
              proxyMode: Boolean = false,
              masqueLeg: MasqueVHttp? = null,
              happ: HappCompiled? = null,
              healthUser: String = "",
              healthPass: String = ""): String {
        // Proxy chain: main outbound dials through the chain
        // outbound (dialerProxy). Fragment, if it applies,
        // goes on the outermost hop that speaks TLS.
        // Happ profile owns geo routing when active; the
        // built-in Iran-direct rules would fight it.
        val iranDirectEff = iranDirect && happ == null
        val (wiring, assemble) = chainWiring(config, chain,
            fragment, noise, mux)
        // Connect JSON is built BEFORE the service relay
        // starts, so it must name the fixed relay port the
        // service will bind (startExact waits for it). Reading
        // the test-relay registry here pointed the live core
        // at a test relay that stopped when its test ended.
        val outbound = outboundJson(config, mux,
            masqueLeg = masqueLeg,
            relayPort = SsPlugin.RELAY_PORT,
            dialerTag = wiring.mainDialerTag)
        val chainOut = assemble(outbound).drop(1)
            .joinToString("") { ",\n            " + it }
        val fragmentOut = if (wiring.fragment.emitted) """,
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
        val wgSplit = wgSplitAllowed(config)
        val dnsUpstreamTag = dnsModuleTag(config, dnsServer)
        val rules = mutableListOf<String>()
        if (iranDirectEff) rules +=
            "{\"type\": \"field\", \"inboundTag\": " +
                "[\"dns-ir\"], \"outboundTag\": \"direct\"}"
        rules += "{\"type\": \"field\", \"inboundTag\": " +
            "[\"dns-module\"], \"outboundTag\": " +
            "\"$dnsUpstreamTag\"}"
        // Happ split-DNS pinning with the dns rules.
        happ?.let { rules += it.dnsRoutingRulesJson }
        // Safety rules (shared with buildForTest): DNS53,
        // IPv6-off block, udp-mode, WG-split proxy,
        // absent-family block.
        rules += safetyRules(config, ipv6,
            if (proxyMode) listOf("socks")
            else listOf("tun", "socks"))
        // Health = outbound health: it proves the proxy
        // outbound itself, bypassing geo/Happ/split-direct,
        // but NOT the safety rules above — a health probe
        // into a blocked family (IPv6 off, WG absent
        // family) must fail like real traffic would, not
        // ride straight to proxy and report a tunnel the
        // user cannot use. DNS strategy already avoids
        // handing it blocked-family answers.
        rules += "{\"type\": \"field\", \"inboundTag\": " +
            "[\"health\"], \"outboundTag\": \"proxy\"}"
        // Bug 26: sharing SOCKS must never reach private
        // LAN (WG-split direct tail / Happ / geo direct
        // made the home network reachable from LAN
        // devices with sharing creds). Block before all
        // direct rules.
        if (sharing) rules +=
            "{\"type\": \"field\", \"inboundTag\": " +
            "[\"socks\"], \"ip\": [" +
            PRIVATE_CIDRS.joinToString(",") {
                "\"$it\"" } +
            "], \"outboundTag\": \"block\"}"
        // Bug 25: private/LAN direct from TUN is
        // unconditional (was iran-direct-only, so Happ /
        // iran-off sent LAN into the proxy). Explicit
        // CIDRs, no geo dependency. WG-split proxy rule
        // above still wins for split-included ranges.
        // Claude review vc372: full-tunnel WireGuard
        // (AllowedIPs 0.0.0.0/0,::/0 or absent) promises
        // private ranges to the peer — LAN behind the
        // server must ride the tunnel, not leak direct
        // to the local network. Iran-direct keeps its
        // previous behaviour (explicit user choice).
        val wgFull = config.protocol ==
            Protocol.WIREGUARD && wgSplit == null
        if (!proxyMode && (!wgFull || iranDirectEff)) rules +=
            "{\"type\": \"field\", \"inboundTag\": " +
            "[\"tun\"], \"ip\": [" +
            PRIVATE_CIDRS.joinToString(",") {
                "\"$it\"" } +
            "], \"outboundTag\": \"direct\"}"
        // Happ rules after safety + WG-split proxy rule,
        // before the WG-split direct tail; there the tail
        // owns unmatched traffic, so drop Happ catch-all.
        happ?.let { h ->
            val hr = if (wgSplit != null &&
                h.rulesJson.isNotEmpty() &&
                h.rulesJson.last().contains(
                    "\"network\":\"tcp,udp\""))
                h.rulesJson.dropLast(1) else h.rulesJson
            rules += hr
        }
        if (iranDirectEff) {
            rules += "{\"type\": \"field\", \"domain\": " +
                "[\"geosite:category-ir\"], " +
                "\"outboundTag\": \"direct\"}"
            rules += "{\"type\": \"field\", \"ip\": " +
                "[\"geoip:ir\"], " +
                "\"outboundTag\": \"direct\"}"
        }
        if (wgSplit != null)
            rules += "{\"type\": \"field\", " +
                "\"network\": \"tcp,udp\", " +
                "\"outboundTag\": \"direct\"}"
        val routing = "\"routing\": {\"domainStrategy\": " +
            "\"${happ?.domainStrategy ?: "IPIfNonMatch"}\", " +
            "\"rules\": [" +
            rules.joinToString(",") + "]},"
        // Connection sharing exposes the SOCKS inbound on the
        // LAN. With geoip:private routed direct, an unauthenticated
        // 0.0.0.0 SOCKS also gave every LAN device direct access
        // to the phone's local network. Sharing therefore only
        // binds 0.0.0.0 when credentials are supplied and required
        // (auth=password + accounts); without them it fails closed
        // to loopback. Callers must pass sharingUser/sharingPass
        // to enable it.
        // The loopback shape is authenticated too: an open
        // 127.0.0.1:10808 let ANY app on the phone ride the
        // tunnel (and dodge per-app routing). With sharing
        // off nobody needs 10808 — internal checks use the
        // health inbound 10809 — so the builder mints a
        // random per-connect password it shares with no one.
        // No service edit needed: sharing UI reads the prefs
        // password only while sharing is on, which is exactly
        // the shareOnLan case that keeps those credentials.
        val shareOnLan = sharing && sharingUser.isNotBlank() &&
            sharingPass.isNotBlank()
        // Bug 27: proxy mode loopback SOCKS had a random
        // unknown password — unusable in other apps.
        // With caller creds it uses them (shown in
        // Settings); listen stays loopback unless sharing.
        val usableLoopback = proxyMode &&
            sharingUser.isNotBlank() &&
            sharingPass.isNotBlank()
        val socksUser = if (shareOnLan || usableLoopback)
            sharingUser else "kaveh-local"
        val socksPass = if (shareOnLan || usableLoopback)
            sharingPass else randomSocksPass()
        val shareAuthJson =
            ", \"auth\": \"password\", \"accounts\": " +
                "[{\"user\": \"${esc(socksUser)}\", " +
                "\"pass\": \"${esc(socksPass)}\"}]"
        // Health inbound likewise never unauthenticated:
        // caller-supplied per-connect pass normally, random
        // unknown pass when the caller supplied none.
        val healthUserEff = healthUser.takeIf {
            it.isNotBlank() } ?: "kaveh-health"
        val healthPassEff = healthPass.takeIf {
            it.isNotBlank() } ?: randomSocksPass()
        // WireGuard DNS/MTU: the config's own DNS (when it
        // carries valid IPs) becomes the core DNS upstream —
        // Xray's wireguard outbound has no DNS field, so this
        // is the only place it can live — and a WG MTU below
        // the TUN's 1400 lowers the TUN MTU to match, instead
        // of handing the outbound packets it must fragment.
        // Sniffing lets geosite routing match the real destination
        // domain (TLS SNI / HTTP Host / QUIC) instead of only the
        // IP the app resolved; without it category-ir rarely hit.
        // routeOnly: the sniffed domain decides ROUTING only;
        // the destination IP the app resolved is kept. Without
        // it the core rewrote the destination to the sniffed
        // domain and re-resolved it, which broke IP-pinned /
        // CDN-fronted connections and added a DNS round-trip.
        val sniffingJson = "{\"enabled\": true, " +
            "\"destOverride\": [\"http\", \"tls\", \"quic\"], " +
            "\"routeOnly\": true}"
        // No "localhost" DNS fallback: it resolved through the
        // system resolver outside the tunnel (DNS leak) whenever
        // the configured server was slow to answer.
        // Build gate (LxBox-style, see BuildGate): structural
        // reference errors fail here in Persian, not inside
        // the core at connect time.
        return BuildGate.requireValid("""
        {
          "log": {"loglevel": "warning", "access": "none"},
          "dns": ${dnsJson(
              wgDnsServers(config).firstOrNull() ?: dnsServer,
              ipv6, wgDnsServers(config).drop(1),
              iranDirectEff, happ,
              dohOnly = dnsUpstreamTag == "direct",
              queryStrategy = dnsQueryStrategy(
                  config, ipv6))},
          "inbounds": [
            {"tag": "socks", "port": $socksPort,
             "listen": "${if (shareOnLan) "0.0.0.0" else "127.0.0.1"}",
             "protocol": "socks",
             "settings": {"udp": true$shareAuthJson},
             "sniffing": $sniffingJson},
            {"tag": "health", "port": 10809,
             "listen": "127.0.0.1", "protocol": "socks",
             "settings": {"udp": false, "auth": "password",
              "accounts": [{"user": "${esc(healthUserEff)}",
                "pass": "${esc(healthPassEff)}"}]}}${if (proxyMode) "" else """,
            {"tag": "tun", "protocol": "tun",
             "settings": {"name": "kaveh-tun",
               "mtu": ${wgMtu(config)?.let { minOf(1400, it) }
                   ?: if (config.protocol ==
                       Protocol.WIREGUARD ||
                       config.protocol == Protocol.MASQUE)
                       1280 else 1400}},
             "sniffing": $sniffingJson}"""}
          ],
          $routing
          "outbounds": [
            $outbound,
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "block", "protocol": "blackhole"},
            {"tag": "dns-out", "protocol": "dns"}$fragmentOut$chainOut
          ]
        }
        """.trimIndent())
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
     * Iran-direct destination (geo exclusion is deliberate
     * and documented, not drift). The safety rules ARE
     * shared with connect via safetyRules (DNS53,
     * IPv6-off, udp-mode, WG-split, absent-family block):
     * a test must not measure a path connect would block.
     * DNS still resolves through the proxy exactly like
     * connect (dns-module rule).
     */
    fun buildForTest(config: ServerConfig,
                     fragment: Boolean = false,
                     mux: Boolean = false,
                     noise: Boolean = false,
                     dnsServer: String = "1.1.1.1",
                     chain: List<ServerConfig> = emptyList(),
                     ipv6: Boolean = false,
                     masqueLeg: MasqueVHttp? = null): String {
        // Same chain wiring as connect.
        val (wiring, assemble) = chainWiring(config, chain,
            fragment, noise, mux)
        val outbound = outboundJson(config, mux,
            masqueLeg = masqueLeg,
            dialerTag = wiring.mainDialerTag)
        val chainOut = assemble(outbound).drop(1)
            .joinToString("") { ",\n            " + it }
        val fragmentOut = if (wiring.fragment.emitted) """,
            {"tag": "fragment", "protocol": "freedom",
             "settings": {"fragment": {"packets": "tlshello",
               "length": "10-20", "interval": "10-20"}${
               if (noise) """, "noises": [{"type": "rand",
                 "packet": "10-20", "delay": "10-20"}]"""
               else ""}}}
        """.trimIndent() else ""
        return BuildGate.requireValid("""
        {
          "log": {"loglevel": "warning", "access": "none"},
          "dns": ${dnsJson(
              wgDnsServers(config).firstOrNull() ?: dnsServer,
              ipv6, wgDnsServers(config).drop(1),
              dohOnly = dnsModuleTag(config, dnsServer) ==
                  "direct",
              queryStrategy = dnsQueryStrategy(
                  config, ipv6))},
          "routing": {"domainStrategy": "IPIfNonMatch",
            "rules": [
              {"type": "field", "inboundTag": ["dns-module"],
               "outboundTag": "${dnsModuleTag(config, dnsServer)}"},
              ${safetyRules(config, ipv6, null)
                  .joinToString(",\n              ")}
            ]},
          "outbounds": [
            $outbound,
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "block", "protocol": "blackhole"},
            {"tag": "dns-out", "protocol": "dns"}$fragmentOut$chainOut
          ]
        }
        """.trimIndent())
    }

    /** Single-hop compatibility overloads (old callers). */
    fun build(config: ServerConfig, socksPort: Int = 10808,
              fragment: Boolean = false, mux: Boolean = false,
              iranDirect: Boolean = true, noise: Boolean = false,
              sharing: Boolean = false,
              sharingUser: String = "", sharingPass: String = "",
              dnsServer: String = "1.1.1.1",
              chain: ServerConfig?,
              ipv6: Boolean = false,
              proxyMode: Boolean = false,
              masqueLeg: MasqueVHttp? = null,
              happ: HappCompiled? = null): String =
        build(config, socksPort, fragment, mux, iranDirect,
            noise, sharing, sharingUser, sharingPass, dnsServer,
            listOfNotNull(chain), ipv6, proxyMode, masqueLeg,
            happ)

    fun buildForTest(config: ServerConfig,
                     fragment: Boolean = false,
                     mux: Boolean = false,
                     noise: Boolean = false,
                     dnsServer: String = "1.1.1.1",
                     chain: ServerConfig?,
                     ipv6: Boolean = false,
                     masqueLeg: MasqueVHttp? = null): String =
        buildForTest(config, fragment, mux, noise, dnsServer,
            listOfNotNull(chain), ipv6, masqueLeg)

    /** Inject sockopt.dialerProxy into an XHTTP
     *  downloadSettings/extra JSON object (recursing into
     *  a nested downloadSettings), replacing any dialer
     *  the link itself named — a link-supplied
     *  dialerProxy:"direct" would bypass the chain. */
    internal fun injectDownloadDialer(json: String,
                                      dialerTag: String?):
            String {
        val parsed = MiniJson.parseObject(json) ?: return json
        fun inject(obj: Map<String, Any?>): Map<String, Any?> {
            val out = LinkedHashMap(obj)
            val nested = out["downloadSettings"]
            if (nested is Map<*, *>) {
                @Suppress("UNCHECKED_CAST")
                out["downloadSettings"] = inject(
                    nested as Map<String, Any?>)
            }
            if (dialerTag != null) {
                val sockopt = (out["sockopt"] as? Map<*, *>)
                    ?.entries?.associate {
                        it.key.toString() to it.value }
                    ?.let { LinkedHashMap(it) }
                    ?: LinkedHashMap()
                sockopt["dialerProxy"] = dialerTag
                out["sockopt"] = sockopt
            } else {
                // No chain: a link-named dialerProxy refers
                // to an outbound that does not exist here
                // (or "direct"); strip it.
                val sockopt = (out["sockopt"] as? Map<*, *>)
                    ?.entries?.associate {
                        it.key.toString() to it.value }
                    ?.let { LinkedHashMap(it) }
                if (sockopt != null) {
                    sockopt.remove("dialerProxy")
                    if (sockopt.isEmpty()) out.remove("sockopt")
                    else out["sockopt"] = sockopt
                }
            }
            return out
        }
        return MiniJson.stringify(inject(parsed))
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
            "mkcp" -> "kcp"
            "gun" -> "grpc"
            // Core 26 renamed tcp to raw in share links; the
            // bundled core accepts tcp + tcpSettings header
            // camouflage, which the "tcp" branch below emits.
            "raw" -> "tcp"
            // VMess net=http/h2 was the old HTTP/2 transport,
            // which this core no longer has; nearest working
            // shape is tcp (+ http header camouflage below when
            // the link's type says so).
            "http", "h2", "none", "" -> "tcp"
            "tcp", "ws", "grpc", "xhttp", "httpupgrade",
            "kcp", "quic", "hysteria" -> rawNet
            // Unknown transport emitted verbatim made the core
            // refuse the WHOLE config with a raw English error;
            // fail honestly in Persian instead (test + connect
            // share this builder, so both agree).
            else -> throw IllegalArgumentException(
                "ترنسپورت «$rawNet» این کانفیگ رو هسته Xray " +
                    "نمی‌شناسه؛ این سرور وصل نمی‌شه.")
        }
        // Header camouflage must never be the transport name
        // itself: Clash/sing-box VMess carry network in both
        // net and type, and reading type as header emitted
        // tcpSettings header {"type":"tcp"} / {"type":"h2"},
        // which the core refuses.
        val headerType = (p.nb("headerType")
            ?: if (c.protocol == Protocol.VMESS &&
                (p.nb("net") != null ||
                    p.nb("type")?.lowercase() == "http"))
                p.nb("type") else null)
            ?.lowercase()
            ?.takeIf { it != rawNet && it != net &&
                it !in setOf("tcp", "ws", "grpc", "xhttp",
                    "httpupgrade", "kcp", "quic", "hysteria",
                    "h2", "websocket", "splithttp", "raw") }
        // Hysteria2 is ALWAYS TLS (QUIC) and Trojan is TLS by
        // design; links rarely say security=tls. Defaulting
        // Trojan to none sent plaintext to a TLS server and
        // every plain trojan:// link failed (live-tested
        // 2026-12-21 against Xray 26.11.9). A Hy2 link saying
        // security=none/reality is simply wrong — QUIC has no
        // plaintext mode — so TLS wins there. An UNKNOWN
        // security value used to fall through as "none" and
        // dial plaintext at a TLS server; fail honestly in
        // Persian instead (test + connect share this builder).
        val rawSecurity = p.nb("security")?.lowercase()
        if (rawSecurity != null &&
            rawSecurity !in setOf("none", "tls", "reality"))
            throw IllegalArgumentException(
                "security «$rawSecurity» این کانفیگ رو هسته " +
                    "Xray نمی‌شناسه؛ این سرور وصل نمی‌شه.")
        val tlsParam = p.nb("tls")?.lowercase()
        if (rawSecurity == null && tlsParam != null &&
            tlsParam !in setOf("tls", "true", "none", "false"))
            throw IllegalArgumentException(
                "security «$tlsParam» این کانفیگ رو هسته " +
                    "Xray نمی‌شناسه؛ این سرور وصل نمی‌شه.")
        val security = when {
            c.protocol == Protocol.HYSTERIA2 -> "tls"
            rawSecurity != null -> rawSecurity
            tlsParam == "tls" || tlsParam == "true" -> "tls"
            c.protocol == Protocol.TROJAN -> "tls"
            else -> "none"
        }
        // Invalid combinations the core rejects with a raw
        // English load error; fail honestly in Persian.
        // (Incompatible flow is dropped in effectiveFlow.)
        if (security == "reality" &&
            net !in setOf("tcp", "xhttp", "grpc"))
            throw IllegalArgumentException(
                "REALITY با ترنسپورت $net کار نمی‌کنه؛ " +
                    "این کانفیگ نامعتبره و وصل نمی‌شه.")
        // QUIC transport was removed from core 26; emitting
        // it killed the whole config load with raw English.
        if (net == "quic")
            throw IllegalArgumentException(
                "ترنسپورت QUIC تو هسته جدید Xray حذف شده؛ " +
                    "این کانفیگ وصل نمی‌شه.")
        if (net == "quic" && security == "none" &&
            (p.nb("quicSecurity")?.lowercase()
                .let { it == null || it == "none" }))
            throw IllegalArgumentException(
                "ترنسپورت QUIC بدون رمزنگاری (security=none) " +
                    "نامعتبره؛ این سرور وصل نمی‌شه.")
        if (headerType != null && headerType != "none") {
            val allowed = when (net) {
                "tcp" -> setOf("http")
                "kcp", "quic" -> setOf(
                    "srtp", "utp", "wechat-video", "dtls",
                    "wireguard")
                else -> emptySet()
            }
            if (headerType !in allowed && net in
                setOf("tcp", "kcp", "quic"))
                throw IllegalArgumentException(
                    "headerType «$headerType» روی ترنسپورت " +
                        "$net نامعتبره؛ این سرور وصل نمی‌شه.")
        }
        // SNI/host may be a comma list (CDN fronting); a TLS
        // ClientHello carries exactly one server name, with
        // no :port or brackets. peer/serverName are SNI
        // aliases in other clients' links.
        // After DoH pinning c.host is the pinned IP; SNI/
        // Host must stay the original hostname or cert
        // verification / CDN routing breaks.
        val effectiveHost = p.nb("originalHost") ?: c.host
        val sni = sniHost(p.nb("sni"))
            ?: sniHost(p.nb("peer"))
            ?: sniHost(p.nb("serverName"))
            ?: sniHost(p.nb("host"))
            ?: sniHost(effectiveHost) ?: effectiveHost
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
                val pinRaw = p.nb("pinSHA256")
                    ?: p.nb("pinsha256") ?: p.nb("pcs")
                val pins = pinRaw?.split(',')
                    ?.map { ConfigParser.pinToHex(it) }
                    ?.filter { it.matches(Regex("[0-9a-f]{64}")) }
                    .orEmpty()
                if (pinRaw != null && pins.isEmpty())
                    throw IllegalArgumentException(
                        "پین گواهی (pinSHA256) این کانفیگ " +
                            "معتبر نیست؛ وصل نمی‌شه.")
                if (p.nb("insecure")?.lowercase() in
                        setOf("1", "true", "yes") &&
                    pins.isEmpty() && p.nb("vcn") == null)
                    // Not a hard reject: many links carry
                    // insecure=1 habitually with a VALID
                    // cert and work. But never silent: if
                    // the cert is self-signed this is why
                    // it dies, and the log must say so.
                    AppLog.add("این کانفیگ insecure=1 داره " +
                        "ولی هسته جدید بدون بررسی گواهی " +
                        "وصل نمی‌شه و پین هم نداره؛ گواهی " +
                        "سرور بررسی می‌شه")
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
                // ALPN per transport (see alpnFor): the link's
                // list is filtered to what this transport can
                // ride instead of emitted verbatim.
                val alpnList = alpnFor(net, c.protocol,
                    p.nb("alpn"))
                val alpnJson = alpnList.joinToString(",") {
                    "\"${esc(it)}\"" }
                // uTLS fingerprint from the link (fp=); servers
                // that fingerprint the ClientHello reject the
                // core default. insecure=1 cannot be honoured:
                // allowInsecure was removed from this core (above),
                // so the param is kept but never emitted.
                val fpJson = knownFingerprint(p.nb("fp"))?.let {
                    ", \"fingerprint\": \"${esc(it)}\"" } ?: ""
                // disable_sni (bug 31): honour only with a
                // pin/vcn to verify against; otherwise the
                // cert name check has nothing to bind to.
                val disableSni = p.nb("disable_sni")
                    ?.lowercase() in setOf("1", "true", "yes")
                if (disableSni && pins.isEmpty() &&
                    p.nb("vcn") == null)
                    throw IllegalArgumentException(
                        "این کانفیگ disable_sni داره ولی " +
                            "پین گواهی نداره؛ کاوه نمی‌تونه " +
                            "امن وصل شه.")
                val sniOut = if (disableSni) "" else sni
                parts += """"tlsSettings": {"serverName": "${esc(sniOut)}",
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
                val pbk = p.nb("pbk") ?: p.nb("publicKey")
                if (pbk.isNullOrBlank())
                    throw IllegalArgumentException(
                        "کلید عمومی REALITY (pbk) تو کانفیگ نیست؛ " +
                            "کانفیگ ناقصه و وصل نمی‌شه.")
                // pbk is a base64url X25519 key; sid is hex
                // (<= 8 bytes). Garbage here made the core
                // refuse the whole config in English.
                if (!pbk.matches(Regex(
                        "[A-Za-z0-9_\\-+/]+={0,2}")) ||
                    pbk.length > 64)
                    throw IllegalArgumentException(
                        "کلید عمومی REALITY (pbk) این کانفیگ " +
                            "معتبر نیست؛ وصل نمی‌شه.")
                val sid = p.nb("sid") ?: p.nb("shortId") ?: ""
                if (sid.isNotEmpty() &&
                    (!sid.matches(Regex("[0-9a-fA-F]+")) ||
                        sid.length > 16 || sid.length % 2 != 0))
                    throw IllegalArgumentException(
                        "shortId (sid) REALITY این کانفیگ معتبر " +
                            "نیست؛ وصل نمی‌شه.")
                parts += """"realitySettings": {"serverName": "${esc(sni)}",
                    "publicKey": "${esc(pbk)}",
                    "shortId": "${esc(sid.lowercase())}",
                    "fingerprint": "${esc(knownFingerprint(p.nb("fp")) ?: "chrome")}"$spxJson$pqvJson}"""
            }
        }
        when (net) {
            // host may be a comma list (CDN fronting); the
            // Host header takes the first name only.
            "ws" -> {
                // Custom headers from structured imports
                // (sing-box transport.headers) ride along;
                // Host always wins over a stale copy.
                val extraHeaders = MiniJson.parseObject(
                    p.nb("headersJson") ?: "")
                    ?.entries?.mapNotNull { (k, v) ->
                        if (k.equals("host", true)) null
                        else ConfigParser.scalarString(v)
                            .takeIf { it.isNotEmpty() }
                            ?.let { k to it } }
                    ?.toMap().orEmpty()
                val headers = linkedMapOf(
                    "Host" to (firstHost(p.nb("host")) ?: effectiveHost))
                headers.putAll(extraHeaders)
                val headersJson = MiniJson.stringify(headers)
                val earlyJson = p.nb("maxEarlyData")
                    ?.toIntOrNull()?.takeIf { it >= 0 }?.let {
                        ", \"maxEarlyData\": $it" } ?: ""
                val earlyNameJson =
                    p.nb("earlyDataHeaderName")?.let {
                        ", \"earlyDataHeaderName\": " +
                            "\"${esc(it)}\"" } ?: ""
                parts += """"wsSettings": {"path": "${esc(slashPath(p.nb("path")))}",
                    "headers": $headersJson$earlyJson$earlyNameJson}"""
            }
            "grpc" -> {
                // Authority falls back to the host header
                // value; serviceName never carries the
                // leading '/' of a path-style spelling.
                val authorityJson = (firstHost(p.nb("authority"))
                    ?: firstHost(p.nb("host")))?.let {
                    ", \"authority\": \"${esc(it)}\"" } ?: ""
                val multiJson = if (p.nb("multiMode")
                        ?.lowercase() in listOf("true", "1") ||
                    p.nb("mode")?.lowercase() == "multi")
                    ", \"multiMode\": true" else ""
                // VMess gRPC carries the service name in path.
                val serviceName = (p.nb("serviceName")
                    ?: p.nb("path") ?: "").trimStart('/')
                parts += """"grpcSettings":
                    {"serviceName": "${esc(serviceName)}"$authorityJson$multiJson}"""
            }
            "xhttp" -> {
                // extra is a raw JSON object in the link; embed
                // verbatim only if it really is one, otherwise a
                // malformed value would break the whole config.
                // The download stream does NOT inherit the
                // main sockopt in core 26: without injecting
                // dialerProxy into downloadSettings (and any
                // nested in extra), downloads dialed direct
                // with the real IP past chain/fragment.
                if (p.nb("downloadSettings") != null &&
                    canonicalJsonObject(
                        p.nb("downloadSettings")) == null)
                    throw IllegalArgumentException(
                        "downloadSettings کانفیگ XHTTP " +
                            "معتبر نیست؛ وصل نمی‌شه.")
                if (p.nb("extra") != null &&
                    canonicalJsonObject(p.nb("extra")) == null)
                    throw IllegalArgumentException(
                        "extra کانفیگ XHTTP معتبر نیست؛ وصل نمی‌شه.")
                val extraJson = canonicalJsonObject(p.nb("extra"))
                    ?.let { ", \"extra\": " +
                        injectDownloadDialer(it, dialerTag) }
                    ?: ""
                val dlJson =
                    canonicalJsonObject(p.nb("downloadSettings"))
                        ?.let { ", \"downloadSettings\": " +
                            injectDownloadDialer(it, dialerTag) }
                        ?: ""
                // Invalid mode refused the whole config load;
                // dropping it falls back to the core default.
                val xhttpMode = p.nb("mode")?.lowercase()
                    ?.takeIf { it in setOf("auto", "packet-up",
                        "stream-up", "stream-one") }
                parts += """"xhttpSettings":
                    {"path": "${esc(slashPath(p.nb("path")))}", "host": "${esc(firstHost(p.nb("host")) ?: effectiveHost)}"${xhttpMode?.let { ", \"mode\": \"${esc(it)}\"" } ?: ""}$extraJson$dlJson}"""
            }
            "httpupgrade" -> {
                val huHeaders = p.nb("headersJson")?.let {
                    MiniJson.parseObject(it) }
                val huJson = if (!huHeaders.isNullOrEmpty())
                    ", \"headers\": " + MiniJson.stringify(huHeaders)
                    else ""
                parts += """"httpupgradeSettings":
                {"path": "${esc(slashPath(p.nb("path")))}", "host": "${esc(firstHost(p.nb("host")) ?: effectiveHost)}"$huJson}"""
            }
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
                        "[\"${esc(slashPath(p.nb("path")))}\"], " +
                        "\"headers\": {\"Host\": " +
                        "[\"${esc(firstHost(p.nb("host")) ?: c.host)}\"]}}"
                    else ""
                parts += "\"tcpSettings\": {\"header\": " +
                    "{\"type\": \"${esc(headerType)}\"$requestJson}}"
            }
        }
        if (c.protocol == Protocol.HYSTERIA2) {
            parts += """"hysteriaSettings": {"version": 2,
                "auth": "${esc(p.credential() ?: "")}"}"""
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
            val obfsMode = p.nb("obfs")?.lowercase()
            if (obfsMode != null && obfsMode != "salamander")
                throw IllegalArgumentException(
                    "obfs هیستریا «$obfsMode» پشتیبانی نمی‌شه؛ " +
                        "این سرور وصل نمی‌شه.")
            if (obfsMode == "salamander" &&
                p.nb("obfs-password").isNullOrBlank())
                throw IllegalArgumentException(
                    "پسورد obfs هیستریا تو کانفیگ نیست؛ " +
                        "کانفیگ ناقصه و وصل نمی‌شه.")
            if (obfsMode == "salamander")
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
            // fm (finalmask JSON) on a Hy2 link used to be
            // dropped entirely. Merge it with the masks we
            // build from obfs/mport/bandwidth; a malformed fm
            // is a Persian error, not a silent drop.
            val fmRaw = p.nb("fm")
            val fmObj = if (fmRaw == null) null
                else MiniJson.parseObject(fmRaw)
                    ?: throw IllegalArgumentException(
                        "fm (finalmask) این کانفیگ هیستریا " +
                            "JSON معتبر نیست؛ وصل نمی‌شه.")
            if (fmObj == null) {
                val fmParts = mutableListOf<String>()
                if (masks.isNotEmpty()) fmParts += "\"udp\": [" +
                    masks.joinToString(",") + "]"
                quicJson?.let { fmParts += it }
                if (fmParts.isNotEmpty())
                    parts += "\"finalmask\": {" +
                        fmParts.joinToString(",") + "}"
            } else {
                val merged = LinkedHashMap(fmObj)
                val fmUdp = (merged["udp"] as? List<*>)
                    ?.toMutableList() ?: mutableListOf()
                val fmTypes = fmUdp.mapNotNull {
                    (it as? Map<*, *>)?.get("type")
                        ?.toString() }.toSet()
                for (mask in masks) {
                    val obj = MiniJson.parseObject(mask)
                        ?: continue
                    if (obj["type"]?.toString() !in fmTypes)
                        fmUdp += obj
                }
                if (fmUdp.isNotEmpty()) merged["udp"] = fmUdp
                if (quicJson != null) {
                    val brutal = MiniJson.parseObject(
                        "{$quicJson}")?.get("quicParams")
                        as? Map<*, *>
                    val fmQuic = LinkedHashMap<String, Any?>()
                    (merged["quicParams"] as? Map<*, *>)
                        ?.forEach { (k, v) ->
                            fmQuic[k.toString()] = v }
                    brutal?.forEach { (k, v) ->
                        fmQuic[k.toString()] = v }
                    merged["quicParams"] = fmQuic
                }
                parts += "\"finalmask\": " +
                    MiniJson.stringify(merged)
            }
        } else {
            // fm = finalmask JSON from the share link
            // (TCP/UDP camouflage layers). Embed verbatim
            // only when it really is a JSON object.
            if (p.nb("fm") != null &&
                canonicalJsonObject(p.nb("fm")) == null)
                throw IllegalArgumentException(
                    "fm (finalmask) این کانفیگ معتبر نیست؛ وصل نمی‌شه.")
            canonicalJsonObject(p.nb("fm"))?.let {
                parts += "\"finalmask\": $it"
            }
        }
        if (dialerTag != null)
            parts += """"sockopt": {"dialerProxy": "$dialerTag"}"""
        return "{${parts.joinToString(",")}}"
    }

    internal fun isUuid(s: String): Boolean =
        Regex("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-" +
            "[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$").matches(s.trim())

    /** VLESS encryption: "none" or mlkem768x25519plus shape. */
    internal fun isValidVlessEncryption(s: String): Boolean {
        val v = s.trim()
        if (v == "none") return true
        // mlkem768x25519plus.<mode>.<...>.<key> (base64url)
        val parts = v.split('.')
        return parts.size >= 4 &&
            parts[0] == "mlkem768x25519plus" &&
            parts.all { it.isNotBlank() } &&
            parts.last().length >= 40 &&
            parts.last().all { it.isLetterOrDigit() || it in "-_=" }
    }

    /** SOCKS/HTTP credentials: userinfo in link or manual fields. */
    private fun authUsersJson(c: ServerConfig): String {
        val p = c.params
        val user = p["username"] ?: p["userinfo"]
            ?.substringBefore(':') ?: ""
        val pass = p["password"] ?: p["userinfo"]
            ?.substringAfter(':', "") ?: ""
        if (user.isEmpty() && pass.isNotEmpty())
            throw IllegalArgumentException(
                "پسورد بدون نام کاربری برای SOCKS/HTTP " +
                    "معنا نداره؛ کانفیگ ناقصه و وصل نمی‌شه.")
        if (user.isEmpty()) return ""
        if (user.toByteArray(Charsets.UTF_8).size > 255 ||
            pass.toByteArray(Charsets.UTF_8).size > 255)
            throw IllegalArgumentException(
                "نام کاربری/رمز SOCKS/HTTP طولانی‌تر از ۲۵۵ بایته؛ وصل نمی‌شه.")
        // Username with NO password (bug 31): silently
        // dialing no-auth hid a broken credential pair.
        if (pass.isEmpty()) throw IllegalArgumentException(
            "یوزر SOCKS/HTTP بدون پسورده؛ کانفیگ ناقصه " +
                "و وصل نمی‌شه.")
        return """, "users": [{"user": "${esc(user)}",
            "pass": "${esc(pass)}"}]"""
    }

    /** Stream settings for SOCKS/HTTP outbounds: needed for the
     *  chain/fragment dialer AND for TLS (https:// proxy links
     *  carry security=tls; without streamSettings they connected
     *  in plaintext). */
    private fun dialerJson(c: ServerConfig, dialerTag: String?): String {
        val security = c.params.nb("security")?.lowercase()
        // ws/httpupgrade/grpc/xhttp params on a SOCKS/HTTP
        // config used to be dropped (plain TCP dial at a
        // websocket endpoint) when no security was set.
        val net = (c.params.nb("type") ?: c.params.nb("net"))
            ?.lowercase()
        val hasTransport = net != null &&
            net !in setOf("tcp", "raw", "none", "")
        return if (dialerTag == null && !hasTransport &&
            (security == null || security == "none")) ""
        else ", \"streamSettings\": " + streamSettings(c, dialerTag)
    }

    private fun outboundJson(c: ServerConfig, mux: Boolean,
                             dialerTag: String? = null,
                             allowRelay: Boolean = true,
                             relayPort: Int? = null,
                             masqueLeg: MasqueVHttp? = null): String {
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
        // Per-config chain (sing-box detour / Clash
        // dialer-proxy) and other explicitly-unsupported
        // structured features: reject in Persian instead of
        // silently dialing direct / without the feature.
        p.nb("unsupportedReasonFa")?.let {
            throw IllegalArgumentException(it) }
        if (p.nb("detour") != null ||
            p.nb("dialerProxy") != null)
            throw IllegalArgumentException(
                "این کانفیگ زنجیره داخلی (detour/dialer-proxy) " +
                    "داره که کاوه پشتیبانی نمی‌کنه؛ برای جلوگیری " +
                    "از اتصال مستقیم بی‌صدا وصل نمی‌شه.")
        if (c.protocol == Protocol.SOCKS &&
            p.nb("socksVersion")?.lowercase()
                .let { it != null && it != "5" })
            throw IllegalArgumentException(
                "SOCKS نسخه ${p.nb("socksVersion")} پشتیبانی " +
                    "نمی‌شه (فقط SOCKS5)؛ این سرور وصل نمی‌شه.")
        val flowJson = effectiveFlow(c)?.let {
            ", \"flow\": \"${esc(it)}\"" } ?: ""
        // Empty credential = broken config, not a dead server:
        // the core refused the whole config load behind a raw
        // English error. Persian reason, same for test/connect.
        when (c.protocol) {
            Protocol.VLESS -> {
                val id = p.nb("userinfo") ?: p.nb("password")
                    ?: p.nb("id")
                if (id.isNullOrBlank())
                    throw IllegalArgumentException(
                        "رمز/شناسه این کانفیگ خالیه؛ کانفیگ " +
                            "ناقصه و وصل نمی‌شه.")
                if (!isUuid(id))
                    throw IllegalArgumentException(
                        "شناسه VLESS این کانفیگ UUID معتبر نیست؛ وصل نمی‌شه.")
                val enc = p.nb("encryption") ?: "none"
                if (!isValidVlessEncryption(enc))
                    throw IllegalArgumentException(
                        "encryption کانفیگ VLESS معتبر نیست؛ وصل نمی‌شه.")
            }
            Protocol.TROJAN, Protocol.HYSTERIA2 ->
                if (p.credential().isNullOrEmpty())
                    throw IllegalArgumentException(
                        "رمز/شناسه این کانفیگ خالیه؛ کانفیگ " +
                            "ناقصه و وصل نمی‌شه.")
            Protocol.VMESS -> {
                if (p.nb("id").isNullOrBlank())
                    throw IllegalArgumentException(
                        "شناسه VMess تو کانفیگ نیست؛ کانفیگ " +
                            "ناقصه و وصل نمی‌شه.")
                if (!isUuid(p.nb("id")!!))
                    throw IllegalArgumentException(
                        "شناسه VMess این کانفیگ UUID معتبر نیست؛ وصل نمی‌شه.")
            }
            Protocol.WIREGUARD, Protocol.AMNEZIAWG -> {
                if ((p.nb("privateKey") ?: p.nb("userinfo"))
                        .isNullOrBlank() ||
                    (p.nb("publicKey") ?: p.nb("publickey"))
                        .isNullOrBlank())
                    throw IllegalArgumentException(
                        "کلید WireGuard تو کانفیگ کامل نیست؛ " +
                            "کانفیگ ناقصه و وصل نمی‌شه.")
                // Xray's wireguard outbound cannot dial through
                // a chain/fragment proxy; silently dialing
                // direct leaked the real IP past the chain.
                if (dialerTag != null)
                    throw IllegalArgumentException(
                        "WireGuard با زنجیره/فرگمنت کار نمی‌کنه؛ " +
                            "زنجیره رو خاموش کن.")
            }
            Protocol.MASQUE -> {
                if ((p.nb("privateKey") ?: p.nb("userinfo"))
                        .isNullOrBlank() ||
                    (p.nb("publicKey") ?: p.nb("publickey"))
                        .isNullOrBlank())
                    throw IllegalArgumentException(
                        "کلید MASQUE تو کانفیگ کامل نیست؛ " +
                            "کانفیگ ناقصه و وصل نمی‌شه.")
                if (dialerTag != null)
                    throw IllegalArgumentException(
                        "MASQUE با زنجیره/فرگمنت کار نمی‌کنه؛ " +
                            "زنجیره رو خاموش کن.")
            }
            else -> Unit
        }
        return when (c.protocol) {
            Protocol.VLESS -> """{"tag": "proxy", "protocol": "vless",
                "settings": {"vnext": [{"address": "${esc(c.host)}", "port": ${c.port},
                  "users": [{"id": "${esc(p.nb("userinfo") ?: p.nb("id") ?: p.nb("password") ?: "")}",
                    "encryption": "${esc(p.nb("encryption") ?: "none")}"$flowJson}]}]$pktJson},
                "streamSettings": ${streamSettings(c, dialerTag)}$muxJson}"""
            Protocol.VMESS -> {
                // aid: 0..65535 (negative/huge made the core
                // refuse the config); scy: known cipher,
                // case-normalised (AUTO -> auto).
                val aidRaw = p.nb("aid")
                val aid = if (aidRaw == null) 0
                    else aidRaw.toIntOrNull()
                        ?.takeIf { it in 0..65535 }
                        ?: throw IllegalArgumentException(
                            "alterId (aid) VMess این کانفیگ " +
                                "معتبر نیست؛ وصل نمی‌شه.")
                val scy = (p.nb("scy") ?: "auto").lowercase()
                if (scy !in setOf("auto", "aes-128-gcm",
                        "chacha20-poly1305", "none", "zero"))
                    throw IllegalArgumentException(
                        "روش رمز VMess (scy) «$scy» رو هسته " +
                            "نمی‌شناسه؛ این سرور وصل نمی‌شه.")
                """{"tag": "proxy", "protocol": "vmess",
                "settings": {"vnext": [{"address": "${esc(c.host)}", "port": ${c.port},
                  "users": [{"id": "${esc(p["id"] ?: "")}",
                    "alterId": $aid,
                    "security": "${esc(scy)}"}]}]$pktJson},
                "streamSettings": ${streamSettings(c, dialerTag)}$muxJson}"""
            }
            Protocol.TROJAN -> """{"tag": "proxy", "protocol": "trojan",
                "settings": {"servers": [{"address": "${esc(c.host)}", "port": ${c.port},
                  "password": "${esc(p.credential() ?: "")}"$flowJson}]$pktJson},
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
                // The obfs-tls relay dials the server itself;
                // putting dialerProxy on the loopback outbound
                // would send the relay connection through the
                // chain while the relay's own dial goes direct
                // (leak + wrong path). Reject explicitly.
                if (relay && dialerTag != null)
                    throw IllegalArgumentException(
                        "Shadowsocks با پلاگین obfs-tls با " +
                            "زنجیره/فرگمنت کار نمی‌کنه؛ زنجیره رو " +
                            "خاموش کن.")
                val address = if (relay) "127.0.0.1" else c.host
                // No global activeRelayPort fallback: it
                // could point this config's credentials at
                // another server's relay.
                val port = if (relay)
                    relayPort ?: SsPlugin.relayPortFor(
                        c.host, c.port,
                        (plan as SsPlugin.Plan.RelayTls)
                            .obfsHost)
                        ?: throw IllegalStateException(
                            "رله obfs-tls این سرور آماده " +
                                "نیست؛ دوباره تلاش کن.")
                    else c.port
                // User mux setting must NOT turn mux.cool on
                // over plain SS (non-Xray SS servers drop it);
                // only a v2ray-plugin that asks for mux gets it.
                val effectiveMux =
                    (plan as? SsPlugin.Plan.Native)?.forceMux == true
                val ssMuxJson = if (effectiveMux)
                    """, "mux": {"enabled": true, "concurrency": 8}"""
                    else ""
                // Plain SS with stream params (type/security/
                // host/path/fm/…) needs streamSettings even
                // without a chain; dropping them dialed plain
                // TCP at a ws/TLS endpoint.
                val hasStreamParams = listOf(
                    "type", "net", "security", "tls", "host",
                    "path", "fm", "sni", "alpn", "fp",
                    "headerType", "serviceName", "authority",
                    "mode", "extra", "pinSHA256", "pcs",
                    "headersJson", "maxEarlyData")
                    .any { p.nb(it) != null }
                val streamJson = when {
                    plan is SsPlugin.Plan.Native ->
                        ", \"streamSettings\": " + streamSettings(
                            c.copy(params = p + plan.overrides),
                            dialerTag)
                    relay -> ""
                    dialerTag != null || hasStreamParams ->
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
            // WARP MASQUE via the core's native masque
            // outbound (MasqueXray): h3 = QUIC, h2 = TCP,
            // selected by ALPN; auto leg resolved by
            // masqueLegFor (learned winner, else h3).
            Protocol.MASQUE -> MasqueXray.outboundJson(
                masqueConfigFrom(c),
                masqueLegFor(c, masqueLeg), tag = "proxy")
            Protocol.AMNEZIAWG -> throw IllegalArgumentException(
                "AmneziaWG موتور خودش رو داره و با Xray " +
                    "ساخته نمی‌شه؛ از این مسیر وصل نمی‌شه.")
            Protocol.WIREGUARD -> {
                // Reserved: exactly 3 bytes, as "1,2,3",
                // "[1,2,3]" or base64 of 3 bytes. Anything
                // else (2/4 values, >255, garbage) used to be
                // silently dropped or emitted invalid.
                val reservedRaw = p.nb("reserved")
                val reserved: List<Int> = if (reservedRaw == null)
                    emptyList()
                else {
                    val cleaned = reservedRaw.trim()
                        .removeSurrounding("[", "]")
                    val parts = cleaned.split(',')
                        .map { it.trim() }
                        .filter { it.isNotEmpty() }
                    val numeric = parts.map {
                        it.toIntOrNull() }
                    when {
                        parts.size == 3 &&
                            numeric.all { it != null &&
                                it in 0..255 } ->
                            numeric.filterNotNull()
                        else -> {
                            val decoded = try {
                                val norm = cleaned
                                    .replace('-', '+')
                                    .replace('_', '/')
                                java.util.Base64.getDecoder()
                                    .decode(norm + "=".repeat(
                                        (4 - norm.length % 4) % 4))
                            } catch (e: Exception) { null }
                            if (decoded != null &&
                                decoded.size == 3)
                                decoded.map { it.toInt() and 0xff }
                            else throw IllegalArgumentException(
                                "reserved وایرفارد این کانفیگ " +
                                    "معتبر نیست (باید ۳ بایت " +
                                    "باشه)؛ وصل نمی‌شه.")
                        }
                    }
                }
                // WARP node built by an old version without
                // client_id reserved bytes handshakes but
                // passes no data (vc262: every WARP server
                // silent). Fail loudly toward regeneration;
                // new nodes carry reserved by default.
                if (c.isWarpGenerated && reserved.size != 3)
                    throw IllegalArgumentException(
                        "این سرور WARP قدیمیه و client_id " +
                            "نداره؛ بدون اون ترافیک رد " +
                            "نمی‌شه. از بخش WARP دوباره " +
                            "سرور بساز.")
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
                // Canonicalise keys: import accepts URL-safe /
                // unpadded base64, Xray expects standard
                // padded. Invalid key = clear Persian error,
                // not a core English failure.
                fun canonWgKey(raw: String, what: String): String {
                    val norm = raw.trim().replace('-', '+')
                        .replace('_', '/')
                    val padded = norm +
                        "=".repeat((4 - norm.length % 4) % 4)
                    val bytes = runCatching {
                        java.util.Base64.getDecoder()
                            .decode(padded) }.getOrNull()
                    if (bytes == null || bytes.size != 32)
                        throw IllegalArgumentException(
                            "کلید $what وایرگارد تو کانفیگ " +
                                "معتبر نیست")
                    return java.util.Base64.getEncoder()
                        .encodeToString(bytes)
                }
                val secretKey = canonWgKey(
                    p.nb("privateKey") ?: p.nb("userinfo") ?: "",
                    "خصوصی")
                val peerKey = canonWgKey(
                    p.nb("publicKey") ?: p.nb("publickey") ?: "",
                    "عمومی سرور")
                val psk = (p.nb("presharedKey")
                    ?: p.nb("presharedkey"))
                    ?.let { canonWgKey(it, "مشترک") }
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
                    ?.ifEmpty { null }
                    ?: throw IllegalArgumentException(
                        "آدرس داخلی وایرگارد (Address) تو " +
                            "کانفیگ نیست؛ بدون اون هندشیک " +
                            "می‌شه ولی ترافیک رد نمی‌شه")
                val addrJson = addrs.joinToString(",") {
                    "\"${esc(it)}\"" }
                // Respect the config's AllowedIPs (split-tunnel
                // setups); only default to full-tunnel when absent.
                // .conf imports store it as allowedIps, links as
                // allowedIPs.
                val allowed = (p.nb("allowedIPs")
                    ?: p.nb("allowedIps"))?.split(',')
                    ?.map { it.trim() }?.filter { it.isNotEmpty() }
                    ?.map {
                        // Bare IP in AllowedIPs needs its
                        // host prefix or the core rejects it.
                        if ('/' in it) it
                        else it + if (':' in it) "/128"
                            else "/32"
                    }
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
                  "mtu": ${wgMtu(c) ?: 1280}$reservedJson}}"""
            }
            // Never freedom: an unknown/other-engine protocol
            // reaching the Xray builder used to become a
            // direct outbound — traffic left the phone
            // unproxied while the UI said connected.
            else -> throw IllegalArgumentException(
                "پروتکل ${c.protocol.label} با هسته Xray " +
                    "ساخته نمی‌شه؛ این سرور از این مسیر وصل " +
                    "نمی‌شه.")
        }
    }
}
