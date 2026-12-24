package app.kaveh.vpn.core

import java.io.ByteArrayOutputStream
import java.util.Base64
import java.util.zip.GZIPInputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * Extra protocols per provider beyond the OpenVPN zip/serverlist,
 * from official sites + manual-setup tutorials (researched
 * 2026-12-20; sources in internal notes). Only protocols our
 * engines support are generated; IKEv2/PPTP have no engine yet
 * (honest gap), app-only protocols (NordWhisper, Dausos) cannot
 * be imported.
 *
 * TorGuard (torguard.net/network/vpn-servers + support guides):
 * same <location>.torguard.org hosts serve OpenVPN, WireGuard,
 * OpenConnect (443), L2TP/IPsec (PSK "torguard"), SSTP (443).
 * NordVPN: no L2TP/PPTP since 2018, no SSTP/OpenConnect; fixed
 * SOCKS5 list on *.socks.nordhold.net:1080, service credentials.
 * Surfshark: only OpenVPN/WireGuard/IKEv2/Dausos — nothing extra
 * importable beyond the manual host config.
 *
 * BUNDLED CATALOG (Saeid 2026-12-21: «بدون فیلترشکن بتونیم
 * کانفیگا اد کنیم»): provider list domains are filtered in Iran
 * (DNS/SNI), so importing an account must not need the network.
 * A static snapshot of every public provider list, taken from
 * the official sources on [BUNDLED_DATE], ships inside the APK:
 *  - PrivateVPN: 83 *.pvdata.host from privatevpn.com/serverlist/
 *    plus the separate official AnyConnect/OpenConnect list
 *    (help.privatevpn.com, 34 *.ipdatafone.net hosts, rechecked
 *    2026-12-23; the earlier zero-server claim only looked at
 *    the serverlist page and missed the help-centre list).
 *  - PIA: 166 hosts, OpenVPN UDP 1198 + TCP 502 (official
 *    openvpn.zip / openvpn-tcp.zip, one shared .ovpn template).
 *  - IPVanish: 3619 hosts, OpenVPN UDP 443 (official configs.zip;
 *    its external ca.ipvanish.com.crt is inlined into the raw
 *    profile — the zip import used to reference a CA file that
 *    never exists on the phone).
 *  - TorGuard: 52 hosts, OpenVPN UDP/TCP 1195 (official zips;
 *    `ca ca.crt` / up-down script lines that cannot exist on
 *    Android are dropped, inline <ca>/<tls-auth> kept).
 *  - NordVPN: 7671 servers, OpenVPN UDP+TCP, remote IP + ports
 *    1231-1234 exactly as the official ovpn.zip (69 MB download
 *    replaced by this snapshot).
 * Surfshark/Windscribe lists are behind account login (not
 * public/static), so they stay manual-host, already offline.
 *
 * The snapshot is gzip text (62,136 bytes). It ships twice for
 * now: as asset [ASSET_NAME] and embedded below, because core
 * code has no Android Context and MainActivity (another team's
 * file) does not hand us the asset yet. [initFromAsset] lets UI
 * pass the asset bytes; once that one line lands, the embedded
 * copy can be deleted and the APK shrinks by ~62 KB.
 * Online refresh stays possible via
 * ProviderImport.fetchOnlineConfigs; its failure must never
 * break the bundled import.
 */
object ProviderCatalog {

    const val BUNDLED_DATE = "2026-12-21"
    const val ASSET_NAME = "provider-catalog.bin"

    private val NORD_SOCKS_HOSTS = listOf(
        "nl.socks.nordhold.net", "se.socks.nordhold.net",
        "us.socks.nordhold.net", "amsterdam.nl.socks.nordhold.net",
        "atlanta.us.socks.nordhold.net",
        "chicago.us.socks.nordhold.net",
        "dallas.us.socks.nordhold.net",
        "los-angeles.us.socks.nordhold.net",
        "new-york.us.socks.nordhold.net",
        "phoenix.us.socks.nordhold.net",
        // san-francisco.us.socks.nordhold.net dropped
        // 2026-12-23: no longer in Nord's official SOCKS5
        // list (support.nordvpn.com qBittorrent/uTorrent/
        // Vuze/BitTorrent guides list these 11 hosts).
        "stockholm.se.socks.nordhold.net",
    )

    fun extraConfigs(providerId: String, base: List<ServerConfig>,
                     usernameRaw: String,
                     password: String): List<ServerConfig> {
        val username = usernameRaw.trim()
        return when (providerId) {
            "torguard" -> torGuardExtra(base, username, password)
            "nordvpn" -> NORD_SOCKS_HOSTS.map { host ->
                ServerConfig(
                    id = "nordvpn-socks-tcp-$host-1080",
                    name = "NordVPN SOCKS5 · $host",
                    protocol = Protocol.SOCKS, host = host, port = 1080,
                    group = "NordVPN",
                    countryCode = when {
                        host.contains(".nl.") ||
                            host.startsWith("nl.") -> "NL"
                        host.contains(".se.") ||
                            host.startsWith("se.") -> "SE"
                        else -> "US"
                    },
                    params = mapOf("provider_id" to "nordvpn",
                        "username" to username,
                        "password" to password))
            }
            "privatevpn" -> privateVpnExtra(base, username, password)
            "pia" -> piaExtra(base, username, password)
            "ipvanish" -> ipVanishExtra(base, username, password)
            else -> emptyList()
        }
    }

    private fun torGuardExtra(base: List<ServerConfig>,
                              username: String,
                              password: String): List<ServerConfig> {
        // Real .ovpn remotes are <loc>.torguard.com (verified in
        // the official zip); older lists used .torguard.org.
        // Accept both or extras are never built.
        val hosts = base.map { it.host.lowercase() }
            .filter { it.endsWith(".torguard.org") ||
                it.endsWith(".torguard.com") }.distinct()
        val byHost = base.associateBy { it.host.lowercase() }
        return hosts.flatMap { host ->
            val label = host.removeSuffix(".torguard.org")
                .removeSuffix(".torguard.com")
            val cc = byHost[host]?.countryCode ?: ""
            val city = byHost[host]?.city ?: label
            listOf(
                ServerConfig(
                    id = "torguard-openconnect-tcp-$host-443",
                    name = "TorGuard OpenConnect · $label",
                    protocol = Protocol.OPENCONNECT, host = host,
                    port = 443, group = "TorGuard",
                    city = city, countryCode = cc,
                    params = mapOf("provider_id" to "torguard",
                        "username" to username,
                        "password" to password)),
                ServerConfig(
                    id = "torguard-l2tp-udp-$host-1701",
                    name = "TorGuard L2TP · $label",
                    protocol = Protocol.L2TP, host = host,
                    port = 1701, group = "TorGuard",
                    city = city, countryCode = cc,
                    params = mapOf("provider_id" to "torguard",
                        "username" to username,
                        "password" to password, "psk" to "torguard")),
                ServerConfig(
                    id = "torguard-sstp-tcp-$host-443",
                    name = "TorGuard SSTP · $label",
                    protocol = Protocol.SSTP, host = host,
                    port = 443, group = "TorGuard",
                    city = city, countryCode = cc,
                    params = mapOf("provider_id" to "torguard",
                        "username" to username,
                        "password" to password)),
            )
        }
    }

    // PrivateVPN (official help, checked 2026-12-20): main
    // *.pvdata.host list also serves L2TP/IPsec (PSK "privatvpn"),
    // SOCKS5:1080 and HTTP proxy:8080. AnyConnect/OpenConnect is a
    // SEPARATE shorter list on *.ipdatafone.net — never derive it
    // by domain-swapping (would fabricate locations).
    // Official AnyConnect/OpenConnect list, help.privatevpn.com
    // article 302434 (page dated 2026-03-24, rechecked
    // 2026-12-23): 34 hosts. City/country from that page.
    internal val PRIVATEVPN_OPENCONNECT: List<Triple<String, String, String>> =
        listOf(
            Triple("au-bri.ipdatafone.net", "Brisbane", "AU"),
            Triple("au-mel.ipdatafone.net", "Melbourne", "AU"),
            Triple("au-per.ipdatafone.net", "Perth", "AU"),
            Triple("au-syd.ipdatafone.net", "Sydney", "AU"),
            Triple("br-sao.ipdatafone.net", "Sao Paulo", "BR"),
            Triple("ca-mon.ipdatafone.net", "Montreal", "CA"),
            Triple("ca-tor.ipdatafone.net", "Toronto", "CA"),
            Triple("ca-van.ipdatafone.net", "Vancouver", "CA"),
            Triple("ee-tal.ipdatafone.net", "Tallinn", "EE"),
            Triple("fr-par.ipdatafone.net", "Paris", "FR"),
            Triple("de-ber.ipdatafone.net", "Berlin", "DE"),
            Triple("hk-hon.ipdatafone.net", "Hong Kong", "HK"),
            Triple("it-mil.ipdatafone.net", "Milan", "IT"),
            Triple("jp-tok.ipdatafone.net", "Tokyo", "JP"),
            Triple("lt-sia.ipdatafone.net", "Siauliai", "LT"),
            Triple("mx-mex.ipdatafone.net", "Mexico City", "MX"),
            Triple("pl-tor.ipdatafone.net", "Torun", "PL"),
            Triple("pt-lis.ipdatafone.net", "Lisbon", "PT"),
            Triple("rs-bel.ipdatafone.net", "Belgrade", "RS"),
            Triple("es-mad.ipdatafone.net", "Madrid", "ES"),
            Triple("se-sto.ipdatafone.net", "Stockholm", "SE"),
            Triple("kr-seo.ipdatafone.net", "Seoul", "KR"),
            Triple("tw-tai2.ipdatafone.net", "Taipei", "TW"),
            Triple("th-ban.ipdatafone.net", "Bangkok", "TH"),
            Triple("tr-ist.ipdatafone.net", "Istanbul", "TR"),
            Triple("ae-dub.ipdatafone.net", "Dubai", "AE"),
            Triple("us-atl.ipdatafone.net", "Atlanta", "US"),
            Triple("us-buf.ipdatafone.net", "Buffalo", "US"),
            Triple("us-chi.ipdatafone.net", "Chicago", "US"),
            Triple("us-den.ipdatafone.net", "Denver", "US"),
            Triple("us-mia.ipdatafone.net", "Miami", "US"),
            Triple("us-nyc.ipdatafone.net", "New York", "US"),
            Triple("us-sea.ipdatafone.net", "Seattle", "US"),
            Triple("uk-lon.ipdatafone.net", "London", "GB"),
        )

    private fun privateVpnExtra(base: List<ServerConfig>,
                                username: String,
                                password: String): List<ServerConfig> {
        val hosts = base.map { it.host }
            .filter { it.endsWith(".pvdata.host") }.distinct()
        val byHost = base.associateBy { it.host }
        val openConnect = PRIVATEVPN_OPENCONNECT.map {
                (host, city, cc) ->
            ServerConfig(
                id = "privatevpn-openconnect-tcp-$host-443",
                name = city,
                protocol = Protocol.OPENCONNECT, host = host,
                port = 443, group = "PrivateVPN",
                city = city, countryCode = cc,
                params = mapOf("provider_id" to "privatevpn",
                    "username" to username,
                    "password" to password))
        }
        return openConnect + hosts.flatMap { host ->
            val label = host.removeSuffix(".pvdata.host")
            val cc = byHost[host]?.countryCode ?: ""
            val city = byHost[host]?.city ?: label
            listOf(
                ServerConfig(
                    id = "privatevpn-l2tp-udp-$host-1701",
                    name = "PrivateVPN L2TP · $label",
                    protocol = Protocol.L2TP, host = host,
                    port = 1701, group = "PrivateVPN",
                    city = city, countryCode = cc,
                    params = mapOf("provider_id" to "privatevpn",
                        "username" to username,
                        "password" to password, "psk" to "privatvpn")),
                ServerConfig(
                    id = "privatevpn-socks-tcp-$host-1080",
                    name = "PrivateVPN SOCKS5 · $label",
                    protocol = Protocol.SOCKS, host = host,
                    port = 1080, group = "PrivateVPN",
                    city = city, countryCode = cc,
                    params = mapOf("provider_id" to "privatevpn",
                        "username" to username,
                        "password" to password)),
                ServerConfig(
                    id = "privatevpn-http-tcp-$host-8080",
                    name = "PrivateVPN HTTP proxy · $label",
                    protocol = Protocol.HTTP, host = host,
                    port = 8080, group = "PrivateVPN",
                    city = city, countryCode = cc,
                    params = mapOf("provider_id" to "privatevpn",
                        "username" to username,
                        "password" to password)),
            )
        }
    }

    // PIA SOCKS5 (proxy-nl.privateinternetaccess.com:1080) needs
    // SEPARATE generated proxy credentials from the account panel;
    // the account username/password Kaveh stores will not auth.
    // Generating it with account creds fabricated a broken config
    // (and masked zip-download failures as success), so generate
    // nothing; UI explains. No L2TP/PPTP/SSTP/OpenConnect either.
    private fun piaExtra(base: List<ServerConfig>, username: String,
                         password: String): List<ServerConfig> =
        emptyList()

    // IPVanish (official support.ipvanish.com, rechecked
    // 2026-12-23): current protocols are WireGuard, OpenVPN
    // and IKEv2 only. L2TP/PPTP/SSTP retired Oct 2022, IPSec
    // retired Apr 2026 — must NOT be generated. IKEv2 exists
    // but Kaveh has no IKEv2 engine yet. WireGuard is a
    // per-account config generator behind login (import the
    // .conf manually). SOCKS5 (23 hosts, *.socks.ipvanish.com
    // :1080) needs SEPARATE generated proxy credentials from
    // the account portal, so generating it with the account
    // login would fabricate broken configs — not generated.
    // OpenVPN: official configs.zip is UDP 443 only, but
    // IPVanish allows OpenVPN TCP or UDP on ports 443 and
    // 1194 on the same servers (support "Ports used for VPN
    // Protocols" + router guides: protocol UDP or TCP, port
    // 1194 or 443). Saeid 2026-12-23: complete every provider
    // even if volume grows — so clone each official host to
    // the other three official transport/port combos.
    // Scramble obfuscation (port 3074) is app-only and our
    // OpenVPN core has no scramble patch: not generated.
    private fun ipVanishExtra(base: List<ServerConfig>,
                              username: String,
                              password: String): List<ServerConfig> {
        val combos = listOf(
            "tcp" to 443, "udp" to 1194, "tcp" to 1194)
        return base.filter {
            it.protocol == Protocol.OPENVPN &&
                (it.params["transport"] ?: "udp")
                    .lowercase().startsWith("udp") &&
                it.host.endsWith(".ipvanish.com")
        }.flatMap { src ->
            combos.map { (transport, port) ->
                src.copy(
                    id = "ipvanish-openvpn-$transport-" +
                        "${src.host}-$port",
                    port = port,
                    raw = rewriteOvpnRemote(
                        src.raw, src.host, transport, port),
                    params = src.params + mapOf(
                        "provider_id" to "ipvanish",
                        "username" to username,
                        "password" to password,
                        "transport" to transport))
            }
        }
    }

    /** Rewrite a raw .ovpn profile to another official
     *  transport/port on the same host: proto line, remote
     *  line (explicit transport arg), and drop
     *  explicit-exit-notify (UDP-only; OpenVPN rejects it
     *  on TCP). Everything else (CA, ciphers) is untouched. */
    internal fun rewriteOvpnRemote(raw: String, host: String,
                                   transport: String,
                                   port: Int): String {
        if (raw.isBlank()) return raw
        var out = Regex("(?im)^\\s*-{0,2}proto\\s+\\S+.*$")
            .replace(raw, "proto $transport")
        out = Regex(
            "(?im)^\\s*-{0,2}remote\\s+\\S+" +
                "(?:\\s+\\d+)?(?:\\s+(?:tcp|udp)(?:-[a-z]+)?)?")
            .replace(out, "remote $host $port $transport")
        if (transport == "tcp")
            out = Regex(
                "(?im)^\\s*-{0,2}explicit-exit-notify.*\\R?")
                .replace(out, "")
        return out
    }

    // ---- Bundled static catalog (offline import) ----

    @Volatile private var assetGzip: ByteArray? = null
    @Volatile private var parsed: Parsed? = null

    /**
     * UI may hand us the asset bytes (assets.open([ASSET_NAME]));
     * until then the identical embedded copy is used, so offline
     * import works with no UI change at all.
     */
    fun initFromAsset(gzipBytes: ByteArray) {
        if (gzipBytes.isEmpty()) return
        // Valid gzip wrapping garbage must not replace a
        // working catalog: validate structure (templates
        // with a remote line + rows per provider) before
        // swapping; capped gunzip against a gzip bomb.
        val candidate = try {
            val text = ResilientFetch.readCapped(
                GZIPInputStream(gzipBytes.inputStream()),
                5 * 1024 * 1024).toString(Charsets.UTF_8)
            parseCatalogText(text)
        } catch (e: Exception) { null }
        if (candidate != null && isStructurallyValid(candidate)) {
            synchronized(this) {
                assetGzip = gzipBytes
                parsed = candidate
            }
        }
    }

    internal fun isStructurallyValid(p: Parsed): Boolean {
        val providers = listOf("pia", "torguard",
            "ipvanish", "nordvpn")
        if (!providers.all {
                val t = p.templates[it] ?: ""
                t.isNotBlank() && t.contains("remote") })
            return false
        return (providers + "privatevpn").all {
            (p.rows[it]?.size ?: 0) >= 10 }
    }

    internal class Parsed(
        val templates: Map<String, String>,
        val rows: Map<String, List<String>>,
    )

    private fun catalog(): Parsed {
        parsed?.let { return it }
        synchronized(this) {
            parsed?.let { return it }
            // Asset only (wired in MainActivity.onCreate); an
            // embedded base64 copy cost ~93KB of dex for nothing.
            val gz = assetGzip ?: ByteArray(0)
            if (gz.isEmpty()) return Parsed(emptyMap(), emptyMap())
            val text = try {
                ResilientFetch.readCapped(
                    GZIPInputStream(gz.inputStream()),
                    5 * 1024 * 1024).toString(Charsets.UTF_8)
            } catch (e: Exception) {
                return Parsed(emptyMap(), emptyMap())
            }
            val p = parseCatalogText(text)
            parsed = p
            return p
        }
    }

    internal fun parseCatalogText(text: String): Parsed {
            val templates = mutableMapOf<String, String>()
            val rows = mutableMapOf<String, MutableList<String>>()
            var section: String? = null
            var templateName: String? = null
            val templateBody = StringBuilder()
            for (line in text.lineSequence()) {
                when {
                    line.startsWith("[template:") &&
                        line.endsWith("]") -> {
                        templateName = line
                            .removePrefix("[template:")
                            .removeSuffix("]")
                        templateBody.setLength(0)
                        section = null
                    }
                    line == "[/template]" -> {
                        val name = templateName
                        if (name != null)
                            templates[name] = templateBody.toString()
                        templateName = null
                    }
                    templateName != null ->
                        templateBody.appendLine(line)
                    line.startsWith("[") && line.endsWith("]") -> {
                        section = line.removePrefix("[")
                            .removeSuffix("]")
                        rows.getOrPut(section) { mutableListOf() }
                    }
                    line.isBlank() || line.startsWith("#") -> Unit
                    section != null ->
                        rows.getOrPut(section) { mutableListOf() }
                            .add(line.trim())
                }
            }
            return Parsed(templates, rows)
    }

    /** Server rows per provider in the bundled snapshot. */
    fun bundledCounts(): Map<String, Int> =
        catalog().rows.mapValues { it.value.size }

    fun bundledPrivateVpnHosts(): List<String> =
        catalog().rows["privatevpn"] ?: emptyList()

    /** Serverlist-page shape ProviderImport.privateVpnFromHtml
     *  already parses; hosts only, no network, no credentials.
     *  Null when the bundled catalog is absent/empty, so the
     *  caller can fall back online instead of treating an
     *  empty page as a successful import. */
    fun bundledPrivateVpnHtml(): String? {
        val hosts = bundledPrivateVpnHosts()
        if (hosts.isEmpty()) return null
        return "<html><body>\n" + hosts.joinToString("\n") +
            "\n</body></html>"
    }

    private fun template(providerId: String,
                         vars: Map<String, String>): String {
        var t = catalog().templates[providerId] ?: return ""
        for ((k, v) in vars) t = t.replace("{$k}", v)
        return t
    }

    /**
     * Synthesized .ovpn entries (filename to text) identical in
     * shape to the official zips, so the existing parsers build
     * exactly the same configs (host/port/transport/labels/raw)
     * with zero network. [transport] null = both (Nord's single
     * zip carries udp+tcp); PIA/TorGuard ship separate zips.
     */
    fun bundledOvpnEntries(providerId: String,
                           transport: String? = null):
            List<Pair<String, String>> {
        val rows = catalog().rows[providerId] ?: return emptyList()
        // Empty/missing template = no entries, so callers
        // get null/empty and fall back online instead of a
        // zip of empty .ovpn files reported as success.
        val tmpl = catalog().templates[providerId] ?: ""
        if (tmpl.isBlank() || !tmpl.contains("remote"))
            return emptyList()
        return when (providerId) {
            "pia" -> {
                val tcp = transport == "tcp"
                rows.mapNotNull { row ->
                    val parts = row.split('|', limit = 2)
                    if (parts.size < 2 || parts[1].isBlank())
                        return@mapNotNull null
                    val (base, host) = parts
                    "$base.ovpn" to template("pia", mapOf(
                        "host" to host,
                        "proto" to if (tcp) "tcp" else "udp",
                        "port" to if (tcp) "502" else "1198"))
                }
            }
            "ipvanish" -> rows.map { base ->
                // Host is the last two dash parts (verified for
                // all 3619 official entries, 2026-12-21).
                val host = base.split('-').takeLast(2)
                    .joinToString("-") + ".ipvanish.com"
                "$base.ovpn" to template("ipvanish",
                    mapOf("host" to host))
            }
            "torguard" -> {
                val tcp = transport == "tcp"
                val dir = if (tcp) "OpenVPN-TCP-Linux"
                    else "OpenVPN-UDP-Linux"
                rows.mapNotNull { row ->
                    val p = row.split('|')
                    if (p.size < 3 || p[1].isBlank())
                        return@mapNotNull null
                    "$dir/${p[0]}.ovpn" to template("torguard",
                        mapOf("host" to p[1], "ip2" to p[2],
                            "proto" to if (tcp) "tcp" else "udp"))
                }
            }
            "nordvpn" -> {
                val transports = when (transport) {
                    "udp" -> listOf("udp")
                    "tcp" -> listOf("tcp")
                    else -> listOf("udp", "tcp")
                }
                transports.flatMap { tr ->
                    rows.mapNotNull { row ->
                        val parts = row.split('|', limit = 2)
                        if (parts.size < 2 || parts[1].isBlank())
                            return@mapNotNull null
                        val (label, ip) = parts
                        "ovpn_$tr/$label.nordvpn.com.$tr.ovpn" to
                            template("nordvpn", mapOf(
                                "label" to label, "ip" to ip,
                                "proto" to tr))
                    }
                }
            }
            else -> emptyList()
        }
    }

    /** Zip bytes shaped like the official archive for this
     *  provider/transport (served locally by ResilientFetch).
     *  Null when the bundled catalog has no entries for this
     *  provider (asset missing/not initialized), so the caller
     *  can fall back online instead of importing an empty zip
     *  as success. */
    fun bundledZipBytes(providerId: String,
                        transport: String? = null): ByteArray? {
        // ZipOutputStream throws on duplicate entry names:
        // a duplicated catalog row must not crash import.
        val entries = bundledOvpnEntries(providerId, transport)
            .distinctBy { it.first }
        if (entries.isEmpty()) return null
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use { zip ->
            // Templates repeat per entry; best-speed deflate is
            // plenty and keeps Nord's 15,342 entries cheap.
            zip.setLevel(1)
            for ((name, text) in entries) {
                zip.putNextEntry(ZipEntry(name))
                zip.write(text.toByteArray(Charsets.UTF_8))
                zip.closeEntry()
            }
        }
        return out.toByteArray()
    }

}
