package app.kaveh.vpn.core

/**
 * Engine routing (phase 2).
 * - Xray family: real Xray core (libv2ray).
 * - OpenVPN: lightweight Kotlin engine adapted from
 *   Tunnelix 2.3.1 (GPL-3.0-or-later, Wolfix; see
 *   THIRD_PARTY_NOTICES.md), no native library.
 *   NOT live-tested yet (no device run); never claim it connects
 *   until tested on Saeid's phone with a real config.
 * - SSTP: pure-Kotlin MS-SSTP + PPP/MS-CHAPv2/MPPE (core/ppp),
 *   unit-tested against a fake SSTP server. Not live-tested yet.
 * - L2TP/IPsec: pure-Kotlin IKEv1-PSK + NAT-T + ESP + L2TP + PPP
 *   (core/ppp). Not live-tested yet.
 * - OpenConnect family (nc/gp/pulse/f5): pure-Kotlin engines
 *   written from scratch (core/openconnect), no native library.
 *   Unit-tested against fake gateways. Not live-tested yet.
 * No engine fakes a connection: failures surface as errors.
 */
enum class EngineKind { XRAY, SSTP, L2TP, OPENVPN, OPENCONNECT, AMNEZIAWG, NONE }

object EngineRouter {
    fun engineFor(p: Protocol): EngineKind = when (p) {
        Protocol.VLESS, Protocol.VMESS, Protocol.TROJAN,
        Protocol.SHADOWSOCKS, Protocol.HYSTERIA2, Protocol.WIREGUARD,
        // MASQUE data plane is the Xray core's native masque
        // outbound (h3/h2); no separate engine.
        Protocol.MASQUE,
        Protocol.SOCKS, Protocol.HTTP -> EngineKind.XRAY
        // Xray core ignores Amnezia params (verified against
        // official docs + AAR): AmneziaWG runs on our own
        // pure-Kotlin engine (core/wg), plain WireGuard stays
        // on Xray where it already worked.
        Protocol.AMNEZIAWG -> EngineKind.AMNEZIAWG
        Protocol.SSTP -> EngineKind.SSTP
        Protocol.L2TP -> EngineKind.L2TP
        Protocol.OPENVPN -> EngineKind.OPENVPN
        Protocol.OPENCONNECT -> EngineKind.OPENCONNECT
        Protocol.UNKNOWN -> EngineKind.NONE
    }

    fun isImplemented(kind: EngineKind): Boolean =
        kind != EngineKind.NONE

    fun notImplementedMessageFa(kind: EngineKind): String =
        "پروتکل این کانفیگ شناخته نشد؛ اتصال ممکن نیست."
}

/** Stub interface for engines without an obtainable Android library. */
interface SeparateEngine {
    val kind: EngineKind
    suspend fun connect(config: ServerConfig, username: String,
                        password: String): Result<Unit>
    suspend fun disconnect()
}

class NotYetImplementedEngine(override val kind: EngineKind) :
        SeparateEngine {
    override suspend fun connect(config: ServerConfig, username: String,
                                 password: String): Result<Unit> =
        Result.failure(NotImplementedError(
            EngineRouter.notImplementedMessageFa(kind)))
    override suspend fun disconnect() {}
}

/** Build the .ovpn profile text handed to the OpenVPN3 core.
 *  Credentials go inline via <auth-user-pass> when present.
 *
 *  A raw .ovpn is untrusted input (downloaded/shared files):
 *  directives that execute scripts/binaries, open a management
 *  socket, include other files, or write to the filesystem are
 *  stripped before the profile reaches the core. Host/username/
 *  password are newline-sanitized so a crafted value cannot
 *  inject extra directives into the generated profile. */
object OpenVpnProfile {

    /** Directives that must never survive into the core. */
    private val dangerousDirectives = setOf(
        // script / binary execution
        "script-security", "up", "down", "route-up",
        "route-pre-down", "ipchange", "plugin", "tls-verify",
        "auth-user-pass-verify", "client-connect",
        "client-disconnect", "learn-address", "up-restart",
        // management interface / external control
        "management", "management-client", "management-query-passwords",
        "management-hold", "management-signal", "management-forget-disconnect",
        // file inclusion (could pull in anything above)
        "config",
        // filesystem writes / process control
        "log", "log-append", "status", "writepid", "chroot",
        "cd", "tmp-dir", "daemon", "setenv", "dev-node", "mknod",
        "user", "group", "engine", "pkcs11-providers",
    )

    /** Directives whose file-argument form is stripped. */
    private val fileDirectives = setOf(
        "ca", "cert", "key", "dh", "tls-auth", "tls-crypt",
        "tls-crypt-v2", "secret", "pkcs12", "crl-verify",
        "extra-certs", "http-proxy-user-pass",
    )

    fun build(config: ServerConfig): String {
        val user = sanitizeCredential(config.params["username"] ?: "")
        val pass = sanitizeCredential(config.params["password"] ?: "")
        // Credentials count when EITHER side is present: a
        // password-only account (empty username, token as
        // password) used to lose its password entirely.
        val hasCredentials = user.isNotBlank() || pass.isNotBlank()
        // Remote detection by regex: "remote\thost", leading
        // spaces and "--remote host" are all real .ovpn shapes
        // the old contains("remote ") missed, so a raw profile
        // was thrown away and a generated one used instead.
        val hasRemote = Regex(
            "(?im)^\\s*-{0,2}remote\\s+\\S+")
            .containsMatchIn(config.raw)
        // External ca/cert/key/tls-auth/tls-crypt files
        // cannot be read: sanitizing them away silently
        // dropped CA verification / client-cert auth /
        // static-key wrapping and connected anyway. Abort
        // unless the same material is inline. (The profile
        // parser enforces the same rule; this catches it
        // before the sanitizer strips the evidence.)
        if (hasRemote) checkExternalFiles(config.raw)
        val base = if (hasRemote)
            sanitizeProfile(config.raw,
                stripAuthBlock = hasCredentials)
        else buildString {
            appendLine("client")
            appendLine("dev tun")
            val transport = (config.params["transport"] ?: "udp")
                .lowercase().let { if (it == "tcp") "tcp" else "udp" }
            appendLine("proto $transport")
            // remote host port [proto]: explicit transport arg so
            // TCP profiles cannot silently fall back to UDP.
            // Host is whitespace/control stripped: a crafted host
            // must not smuggle extra args or whole directives.
            appendLine("remote ${sanitizeHost(config.host)} " +
                "${config.port}" +
                if (transport == "tcp") " tcp" else "")
            appendLine("resolv-retry infinite")
            appendLine("nobind")
            appendLine("persist-key")
            appendLine("persist-tun")
            appendLine("remote-cert-tls server")
            // Full tunnel: without redirect-gateway a server
            // that does not push it leaves the default route
            // outside the tunnel (connected, but traffic
            // leaks / nothing is routed). def1 keeps the
            // original default gateway reachable for the
            // server route itself.
            // ipv6 flag: without it the v6 default route stays
            // outside and IPv6 leaks direct (or blackholes
            // inconsistently) on dual-stack networks.
            appendLine("redirect-gateway def1 ipv6")
            // No `auth SHA256` pin: we do not know the
            // server's HMAC algorithm, and pinning SHA256
            // broke every SHA1 server after a passing
            // handshake test. The core negotiates/defaults
            // it like the reference clients do.
            // Negotiate, don't pin: provider servers still on CBC
            // (no NCP push) must not fail after a passing handshake
            // test. data-ciphers is the OpenVPN 2.5+/3 list; the
            // legacy cipher line stays as fallback for old cores.
            // CHACHA20-POLY1305 first: on phones without AES
            // acceleration it is much faster/cooler than
            // AES-GCM (official OpenVPN Connect default list
            // includes it; "?" = skip if the core lacks it).
            appendLine("data-ciphers " +
                "CHACHA20-POLY1305?:AES-256-GCM:AES-128-GCM:" +
                "AES-256-CBC:AES-128-CBC")
            // Fallback is for pre-NCP servers, which are the
            // CBC generation: a GCM fallback (plus the old
            // `cipher AES-256-GCM` pin) made exactly those
            // servers fail. No cipher pin; fallback matches
            // the CBC family already in the list above.
            appendLine("data-ciphers-fallback AES-256-CBC")
            appendLine("allow-compression asym")
            // UDP: tell the server on exit so its session
            // slot frees immediately (provider session
            // limits otherwise block the next connect).
            if (transport == "udp")
                appendLine("explicit-exit-notify 1")
            appendLine("verb 3")
        }
        // Inline CA from params (provider-generated configs):
        // OpenVPN will not even start without a CA. Lines that
        // could close the <ca> block early are dropped.
        val caLines = config.params["ca"]?.trim().orEmpty()
            .lineSequence()
            .map { it.trim() }
            // Only PEM armour/base64 lines survive; anything
            // else (directives, closing tags) is dropped.
            .filter {
                it.contains("BEGIN CERTIFICATE") ||
                    it.contains("END CERTIFICATE") ||
                    it.matches(Regex("[A-Za-z0-9+/=]+"))
            }
            .toList()
        // Keep only the PEM block itself when markers exist, so
        // nothing else rides inside <ca>...</ca>.
        val begin = caLines.indexOfFirst {
            it.contains("BEGIN CERTIFICATE") }
        val end = caLines.indexOfLast {
            it.contains("END CERTIFICATE") }
        val ca = if (begin >= 0 && end > begin)
            caLines.subList(begin, end + 1).joinToString("\n")
            else caLines.joinToString("\n").trim()
                .takeIf { it.isNotEmpty() }
                // Bare base64 CA (no PEM armour): wrap it,
                // or the engine's BEGIN CERTIFICATE check
                // rejects a config that does carry a CA.
                ?.let { "-----BEGIN CERTIFICATE-----\n$it\n" +
                    "-----END CERTIFICATE-----" }
                ?: ""
        var withCa = if (ca.isNotEmpty() &&
                !base.contains("BEGIN CERTIFICATE"))
            base.trimEnd() + "\n<ca>\n$ca\n</ca>\n" else base
        // Provider tls-auth static key (Surfshark/Windscribe
        // manual configs): without it the server silently
        // drops the handshake. Hex lines only, key-direction 1.
        val tlsAuth = config.params["tls_auth"].orEmpty()
            .lineSequence().map { it.trim() }
            .filter { it.contains("OpenVPN Static key") ||
                it.matches(Regex("[0-9a-fA-F]{32}")) }
            .joinToString("\n")
        if (tlsAuth.contains("BEGIN OpenVPN Static key") &&
                !withCa.contains("tls-auth"))
            withCa = withCa.trimEnd() +
                "\nkey-direction 1\n<tls-auth>\n$tlsAuth\n" +
                "</tls-auth>\n"
        // Provider-pinned HMAC (SHA512 for Surfshark/
        // Windscribe): whitelist only, never raw params.
        val ovpnAuth = config.params["ovpn_auth"]
            ?.uppercase()?.takeIf {
                it in listOf("SHA1", "SHA256", "SHA512", "MD5") }
        if (ovpnAuth != null &&
                !Regex("(?im)^\\s*-{0,2}auth\\s")
                    .containsMatchIn(withCa))
            withCa = withCa.trimEnd() + "\nauth $ovpnAuth\n"
        // Raw profiles: same full-tunnel guarantee as the
        // generated profile. Append redirect-gateway only
        // when the profile neither sets it nor explicitly
        // opts out of pushed routes (route-nopull = the
        // profile's own split-tunnel intent, respected).
        // pull-filter ignore/reject redirect-gateway is
        // the profile's split intent too: appending our
        // own redirect-gateway would defeat it.
        val pullFilters = app.kaveh.vpn.core.openvpn
            .TunnelixOvpnProfile.pullFiltersOf(withCa)
        val pullRejectsRedirect = app.kaveh.vpn.core
            .openvpn.TunnelixOvpnProfile.pullFilterDecision(
                pullFilters,
                "redirect-gateway def1 ipv6") != "accept"
        var withRoutes = if (pullRejectsRedirect ||
            Regex("(?im)^\\s*-{0,2}(redirect-gateway|route-nopull)\\b")
                .containsMatchIn(withCa)) withCa
            else withCa.trimEnd() +
                "\nredirect-gateway def1 ipv6\n"
        // Dead-peer detection + connect timeout, only when
        // the profile does not set its own: without ping/
        // ping-restart a silently dead UDP tunnel looked
        // connected forever.
        fun appendIfAbsent(directive: String, line: String) {
            if (!Regex("(?im)^\\s*-{0,2}" + directive +
                    "(?![-A-Za-z0-9_])")
                    .containsMatchIn(withRoutes))
                withRoutes = withRoutes.trimEnd() + "\n" + line + "\n"
        }
        appendIfAbsent("ping", "ping 10")
        appendIfAbsent("ping-restart", "ping-restart 60")
        appendIfAbsent("connect-timeout", "connect-timeout 30")
        appendIfAbsent("allow-compression",
            "allow-compression asym")
        // Raw profile with a CA but no remote-cert-tls would
        // accept any CA-signed cert (another client's) as the
        // server. Pin it unless the legacy ns-cert-type is set.
        if (!Regex("(?im)^\\s*-{0,2}ns-cert-type\\b")
                .containsMatchIn(withRoutes))
            appendIfAbsent("remote-cert-tls",
                "remote-cert-tls server")
        // DNS fallback: a server that pushes no DNS left the
        // system resolver outside the tunnel (DNS leak).
        // Only when the profile sets no dhcp-option DNS of
        // its own; pushed DNS still wins at runtime.
        if (!Regex("(?im)^\\s*-{0,2}dhcp-option\\s+DNS\\b")
                .containsMatchIn(withRoutes) &&
            app.kaveh.vpn.core.openvpn.TunnelixOvpnProfile
                .pullFilterDecision(pullFilters,
                    "dhcp-option DNS 1.1.1.1") == "accept")
            withRoutes = withRoutes.trimEnd() +
                "\ndhcp-option DNS 1.1.1.1\n" +
                "dhcp-option DNS 8.8.8.8\n"
        withRoutes = fixCipherFamily(withRoutes)
        if (!hasCredentials) return withRoutes
        // Drop any auth-user-pass directive (bare or file-arg)
        // and any pre-existing inline block, so exactly one
        // <auth-user-pass> block — ours — reaches the core.
        val cleaned = sanitizeProfile(withRoutes,
            stripAuthBlock = true)
        // Password-only: the username line stays empty, the
        // password line carries the credential (the shape
        // the core expects for such accounts).
        return cleaned.trimEnd() +
            "\n<auth-user-pass>\n$user\n$pass\n</auth-user-pass>\n"
    }

    /** Throws when a raw profile references an external
     *  ca/cert/key/tls-auth/tls-crypt/pkcs12 file without
     *  the same material inline. */
    internal fun checkExternalFiles(raw: String) {
        val inlineTags = Regex("(?im)^\\s*<([A-Za-z0-9_-]+)>\\s*$")
            .findAll(raw)
            .map { it.groupValues[1].lowercase() }.toSet()
        var inlineBlock: String? = null
        for (line in raw.lineSequence()) {
            val trimmed = line.trim()
            if (inlineBlock != null && inlineBlock != "connection") {
                if (trimmed.equals("</$inlineBlock>", true))
                    inlineBlock = null
                continue
            }
            val openTag = Regex("^<([A-Za-z0-9_-]+)>$")
                .matchEntire(trimmed)?.groupValues?.get(1)
                ?.lowercase()
            if (openTag != null) { inlineBlock = openTag; continue }
            if (trimmed.startsWith("</")) {
                if (inlineBlock == "connection") inlineBlock = null
                continue
            }
            if (trimmed.isEmpty() || trimmed.startsWith("#") ||
                trimmed.startsWith(";")) continue
            val tokens = trimmed.split(Regex("\\s+"))
            val directive = tokens[0].trimStart('-')
                .trim('"', '\'').lowercase()
            val arg = tokens.getOrNull(1)
                ?.trim('"', '\'')
            if (directive in setOf("ca", "cert", "key",
                    "tls-auth", "tls-crypt", "pkcs12") &&
                arg != null && arg != "[inline]" &&
                directive !in inlineTags)
                throw IllegalArgumentException(
                    "$directive refers to an external file " +
                        "($arg) – paste it inline as <$directive>")
        }
    }

    /**
     * data-ciphers / fallback / cipher must agree: a fallback
     * or legacy cipher pin outside the negotiated list makes
     * pre-NCP servers fail after a passing handshake. Rewrite
     * the fallback to a same-list CBC entry (the pre-NCP
     * generation) or drop an out-of-list cipher pin.
     * Inline blocks are left untouched.
     */
    internal fun fixCipherFamily(profile: String): String {
        var dataCiphers: List<String>? = null
        var inline: String? = null
        for (line in profile.lineSequence()) {
            val t = line.trim()
            val open = Regex("^<([A-Za-z0-9_-]+)>$")
                .matchEntire(t)?.groupValues?.get(1)?.lowercase()
            if (inline != null) {
                if (t.equals("</$inline>", true)) inline = null
                continue
            }
            if (open != null) { inline = open; continue }
            val tokens = t.split(Regex("\\s+"))
            if (tokens[0].trimStart('-')
                    .equals("data-ciphers", true) &&
                tokens.size > 1)
                dataCiphers = tokens[1].split(':')
                    .map { it.trim().trimEnd('?').uppercase() }
                    .filter { it.isNotEmpty() }
        }
        val list = dataCiphers?.takeIf { it.isNotEmpty() }
            ?: return profile
        val fallback = list.lastOrNull { it.endsWith("-CBC") }
            ?: list.first()
        val out = mutableListOf<String>()
        inline = null
        for (line in profile.lineSequence()) {
            val t = line.trim()
            val open = Regex("^<([A-Za-z0-9_-]+)>$")
                .matchEntire(t)?.groupValues?.get(1)?.lowercase()
            if (inline != null) {
                out += line
                if (t.equals("</$inline>", true)) inline = null
                continue
            }
            if (open != null) { inline = open; out += line; continue }
            val tokens = t.split(Regex("\\s+"))
            val directive = tokens[0].trimStart('-').lowercase()
            val value = tokens.getOrNull(1)?.uppercase()
            when {
                directive == "data-ciphers-fallback" &&
                    value != null && value !in list ->
                    out += "data-ciphers-fallback $fallback"
                directive == "cipher" && value != null &&
                    value !in list -> continue
                else -> out += line
            }
        }
        return out.joinToString("\n")
    }

    /** No CR/LF/control chars: credentials are single lines
     *  inside <auth-user-pass>; an embedded newline would let
     *  the value break out and inject directives. Spaces kept
     *  (passwords may contain them). A credential that IS the
     *  closing tag (or contains it) would close the block
     *  early and turn the following line into a directive,
     *  so that exact sequence is defused too. */
    internal fun sanitizeCredential(v: String): String =
        v.filter { it >= ' ' && it != '\u007f' }
            .replace(Regex("(?i)</auth-user-pass>"),
                "< /auth-user-pass>")

    /** Hostname / IP literal only: whitespace/control removal
     *  alone let a crafted host like "--management" or
     *  "a/b@c" ride into the remote line as extra tokens. */
    internal fun sanitizeHost(v: String): String =
        v.filter { it.isLetterOrDigit() || it in "._:-" }
            .trimStart('-')

    /**
     * Strip dangerous directives from a raw profile, including
     * inside <connection> blocks. Inline PEM/key blocks are
     * passed through untouched (their base64 lines are not
     * directives). `auth-user-pass <file>` is always stripped
     * (file read); a bare `auth-user-pass` is kept unless
     * [stripAuthBlock] (we are about to append our own block,
     * in which case existing inline blocks go too).
     */
    internal fun sanitizeProfile(raw: String,
                                 stripAuthBlock: Boolean): String {
        val out = mutableListOf<String>()
        var inlineBlock: String? = null // tag name, e.g. "ca"
        var droppingAuthBlock = false
        for (line in raw.lineSequence()) {
            val trimmed = line.trim()
            if (droppingAuthBlock) {
                if (trimmed.equals("</auth-user-pass>",
                        ignoreCase = true)) droppingAuthBlock = false
                continue
            }
            if (inlineBlock != null && inlineBlock != "connection") {
                out += line
                if (trimmed.equals("</$inlineBlock>",
                        ignoreCase = true)) inlineBlock = null
                continue
            }
            val openTag = Regex("^<([A-Za-z0-9_-]+)>$")
                .matchEntire(trimmed)?.groupValues?.get(1)
                ?.lowercase()
            if (openTag != null) {
                if (openTag == "auth-user-pass" && stripAuthBlock) {
                    droppingAuthBlock = true
                    continue
                }
                inlineBlock = openTag
                out += line
                continue
            }
            if (trimmed.startsWith("</")) {
                if (inlineBlock == "connection") inlineBlock = null
                out += line
                continue
            }
            // Directive name: first token, optional leading dashes,
            // comments (# / ;) are not directives.
            if (trimmed.isEmpty() || trimmed.startsWith("#") ||
                trimmed.startsWith(";")) {
                out += line
                continue
            }
            val tokens = trimmed.split(Regex("\\s+"))
            val directive = tokens[0].trimStart('-')
                .trim('"', '\'').lowercase()
            val arg = tokens.getOrNull(1)?.lowercase()
                ?.trim('"', '\'')
            when {
                directive in dangerousDirectives -> continue
                // Every management-* variant (query-proxy,
                // external-key/cert, up-down, ...) opens the
                // same external-control surface; listing them
                // one by one missed the newer ones.
                directive.startsWith("management") -> continue
                directive in setOf("providers", "pkcs11-id",
                    "cryptoapicert", "auth-token",
                    "auth-gen-token") -> continue
                // Upstream proxy directives in an untrusted
                // profile would reroute the transport through
                // an attacker-chosen proxy (credentials and
                // all). The app's own proxy setting is the
                // only proxy; profile ones are stripped.
                directive in setOf("http-proxy", "socks-proxy",
                    "proxy", "http-proxy-option",
                    "http-proxy-user-pass") -> continue
                // remote-cert-tls client/none (or anything but
                // server) would accept any CA-signed cert as
                // the server. Force server; build() then sees
                // the directive present and does not re-append.
                directive == "remote-cert-tls" && arg != "server" ->
                    out += "remote-cert-tls server"
                directive == "ns-cert-type" && arg != "server" ->
                    out += "remote-cert-tls server"
                // Compression oracle (VORACLE): never compress
                // outbound. "asym" (decompress-only, matching
                // the core compressionMode) is the safe pin:
                // "no" made compression-pushing provider
                // servers disconnect the client.
                directive == "compress" ||
                    directive == "comp-lzo" -> continue
                directive == "allow-compression" &&
                    arg != "asym" -> out += "allow-compression asym"
                // reneg-sec 0 disables key renegotiation
                // forever; cap it back to the default hour.
                directive == "reneg-sec" &&
                    (arg?.toLongOrNull()?.let { it <= 0 } != false) ->
                    out += "reneg-sec 3600"
                // verb above 3 dumps key material-adjacent
                // detail into logs; cap it.
                directive == "verb" &&
                    (arg?.toIntOrNull()?.let { it > 3 || it < 0 } != false) ->
                    out += "verb 3"
                // No-encryption / no-auth profiles are refused
                // by omission: core negotiates real values.
                directive == "auth" && arg == "none" -> continue
                directive == "cipher" && arg == "none" -> continue
                directive == "data-ciphers-fallback" &&
                    arg == "none" -> continue
                directive == "data-ciphers" && arg != null -> {
                    val kept = tokens[1].split(':')
                        .filter { it.isNotBlank() &&
                            !it.equals("none", true) &&
                            !it.equals("none?", true) }
                    if (kept.isNotEmpty())
                        out += "data-ciphers " +
                            kept.joinToString(":")
                }
                // Existing redirect-gateway without the ipv6
                // flag leaks v6; add it unless explicitly
                // opted out with !ipv6.
                directive == "redirect-gateway" &&
                    tokens.none { it.equals("ipv6", true) ||
                        it.equals("!ipv6", true) } ->
                    out += trimmed + " ipv6"
                // File-arg forms read arbitrary paths from an
                // untrusted profile (ca /path, key /path,
                // tls-auth /path...). Inline <ca>/<key> blocks
                // are the supported shape; a file reference
                // either fails or reads something it shouldn't.
                directive in fileDirectives &&
                    tokens.size > 1 -> continue
                directive == "auth-user-pass" &&
                    (stripAuthBlock || tokens.size > 1) -> continue
                else -> out += line
            }
        }
        // An unclosed inline block would swallow every
        // directive build() appends after the profile
        // (redirect-gateway, ping, our auth block) into the
        // block. Close it explicitly.
        if (inlineBlock != null && !droppingAuthBlock)
            out += "</$inlineBlock>"
        return out.joinToString("\n")
    }
}

/**
 * Which credential goes into which OpenConnect auth-form
 * field. Pure logic, separated from the JNI callback so it
 * is unit-testable.
 *
 * Rules: IGNORE-flagged fields are never filled; the first
 * ordinary text field gets the username, the first ordinary
 * password field the password, a token field the OTP. A
 * field that names itself OTP/token/secondary/passcode gets
 * the OTP, and so does a SECOND password field (the
 * AnyConnect secondary-password shape) — the old callback
 * filled only the first field of each kind, so an OTP
 * prompted as a second password field was never entered and
 * every 2FA login failed. Credentials are never sprayed
 * into additional fields beyond those.
 */
object OpenConnectAuthForm {
    // OpenConnect auth form-opt types / flags.
    const val TYPE_TEXT = 1
    const val TYPE_SELECT = 3
    const val TYPE_PASSWORD = 2
    const val TYPE_TOKEN = 5
    const val FLAG_IGNORE = 0x0001L

    data class Opt(
        val type: Int,
        val name: String?,
        val label: String?,
        val flags: Long,
        val choices: List<String> = emptyList(),
    )

    // Strong OTP names always win. Weak names (challenge /
    // second / token / verification) only count when the
    // field does not call itself a password: "Challenge
    // password" and "Password (second factor)" are password
    // fields and used to receive the OTP instead.
    private val otpStrong = Regex(
        "(?i)otp|2fa|mfa|passcode|one[- ]?time")
    private val otpWeak = Regex(
        "(?i)token|secondary|second|verification|challenge")

    /** Assignment per opt (null = leave the field as-is). */
    fun fill(opts: List<Opt>, username: String,
             password: String, otp: String,
             authGroup: String = ""): List<String?> {
        var filledUser = false
        var filledPass = false
        var filledOtp = false
        return opts.map { opt ->
            if (opt.flags and FLAG_IGNORE != 0L) return@map null
            val fieldText =
                (opt.name ?: "") + " " + (opt.label ?: "")
            // OTP-shaped regardless of whether an OTP is
            // configured: with a blank OTP such a field used
            // to fall through and receive the username (text)
            // or password — credentials sprayed into a token
            // prompt. It now stays empty.
            val isOtpField = opt.type == TYPE_TOKEN ||
                otpStrong.containsMatchIn(fieldText) ||
                (otpWeak.containsMatchIn(fieldText) &&
                    !fieldText.contains(
                        "password", ignoreCase = true))
            when {
                isOtpField -> {
                    if (otp.isNotBlank() && !filledOtp) {
                        filledOtp = true; otp
                    } else null
                }
                opt.type == TYPE_SELECT -> {
                    // Only an explicitly configured group that
                    // the gateway actually offers overrides the
                    // gateway's own default selection. Returning
                    // the first choice unconditionally clobbered
                    // a gateway-selected non-first default.
                    val wanted = authGroup.trim()
                    if (wanted.isEmpty()) null
                    else opt.choices.firstOrNull {
                        it.equals(wanted, true) }
                }
                opt.type == TYPE_TEXT && !filledUser -> {
                    filledUser = true; username
                }
                opt.type == TYPE_PASSWORD && !filledPass -> {
                    filledPass = true; password
                }
                // Secondary password field = OTP prompt.
                opt.type == TYPE_PASSWORD && filledPass &&
                    otp.isNotBlank() && !filledOtp -> {
                    filledOtp = true; otp
                }
                else -> null
            }
        }
    }
}

/**
 * Loop guard for OpenConnect auth forms. Gateways
 * re-present the form (with [error] set) after a failed
 * login; blindly refilling the same credentials loops
 * obtainCookie() forever and can lock the account.
 * Multi-step forms (user -> password -> OTP) have
 * different signatures and pass; the same signature
 * twice, an error banner, or more than [MAX_FORMS]
 * submissions fail explicitly.
 */
class OpenConnectAuthGuard {
    private var submissions = 0
    private val seenSignatures = mutableSetOf<String>()

    /** True = fill and submit; false = abort auth. */
    fun allow(error: String?, signature: String): Boolean {
        if (!error.isNullOrBlank() && submissions > 0)
            return false
        if (signature in seenSignatures) return false
        if (submissions >= MAX_FORMS) return false
        seenSignatures += signature
        submissions++
        return true
    }

    companion object { const val MAX_FORMS = 4 }
}

/**
 * OpenConnect gateway host validation before it is
 * interpolated into a URL. A config host like
 * "gateway.example@evil.example" or "host/path" parses
 * to a different authority whose (valid) certificate
 * passes, and the auth form then auto-submits the
 * password+OTP to the wrong host. Only a hostname, an
 * IPv4 literal, or an IPv6 literal (bare or bracketed)
 * is accepted.
 */
object OpenConnectHost {
    private val hostname = Regex(
        "^[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?" +
            "(\\.[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?)*$")
    private val ipv6 = Regex("^[0-9A-Fa-f:.]+$")

    fun isValid(host: String): Boolean {
        val h = host.trim()
        if (h.isEmpty() || h.length > 253) return false
        if (h.any { it.isWhitespace() || it in "@/?#\\%" })
            return false
        val bare = if (h.startsWith("[") && h.endsWith("]"))
            h.substring(1, h.length - 1) else h
        if (':' in bare)
            return bare.contains(':') && ipv6.matches(bare)
        return hostname.matches(bare)
    }
}

/**
 * Masking for raw Xray core messages (onEmitStatus / startLoop
 * errors) before they reach AppLog. AppLog.sanitize already
 * covers several shapes, but core errors echo secrets in forms
 * it missed: "invalid key: <24-char SS2022 key>" variants,
 * secretKey/privateKey fields, bare UUIDs and short base64
 * keys under its 40-char blob threshold. Mask first, log after;
 * the Persian user-facing error never carries the raw text.
 */
object CoreLogMask {
    fun mask(message: String): String {
        var out = message
        // key-ish fields, quoted or bare, any separator.
        out = out.replace(
            Regex("(?i)\\b(privateKey|secretKey|preSharedKey|" +
                "presharedKey|password|passwd|psk|token|secret|" +
                "uuid|key)\\s*[:=]\\s*(\"[^\"]*\"|'[^']*'|\\S+)"),
            "$1=•••")
        out = out.replace(
            Regex("(?i)\\b(invalid|bad|wrong) key\\b\\s*[:=]?\\s*\\S+"),
            "$1 key •••")
        // Bare UUIDs.
        out = out.replace(
            Regex("(?i)\\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-" +
                "[0-9a-f]{4}-[0-9a-f]{12}\\b"), "•••")
        // Credentials inside links.
        out = out.replace(
            Regex("([a-z][a-z0-9+.-]*://)[^/@\\s]+@"), "$1•••@")
        // Base64 key material: SS2022 aes-128 key is 24 chars
        // ending in ==, WireGuard keys 44 ending in =. A plain
        // English word that long is rare in core logs; losing
        // it is the safe trade.
        out = out.replace(
            Regex("[A-Za-z0-9+/]{20,}={0,2}"), "•••")
        // Long hex blobs.
        out = out.replace(Regex("(?i)\\b[0-9a-f]{32,}\\b"), "•••")
        return out
    }
}

/**
 * Pure TUN route planning shared by the Xray/WireGuard,
 * AmneziaWG and OpenConnect paths in KavehVpnService, so the
 * per-family decisions are unit-testable without Android.
 * Routes are "ip/prefix" strings. Invalid AllowedIPs entries
 * throw (explicit config error) instead of being silently
 * dropped into a leak.
 */
object TunRoutePlan {

    data class Plan(
        val routes: List<String>,
        /** A v6 route exists but the tunnel may have no v6
         *  address yet: caller must add a local v6 address
         *  BEFORE installing routes, and fail if a route
         *  cannot be installed. */
        val hasV6Route: Boolean,
        val hasV4Route: Boolean,
    )

    /** Validate + normalize CIDR entries (bare IP = host
     *  route). Throws IllegalArgumentException naming the
     *  first invalid entry. */
    fun validateEntries(entries: List<String>,
                        field: String): List<String> =
        entries.map { entry ->
            val e = entry.trim()
            val parts = e.split('/')
            val ip = parts.getOrNull(0)?.trim().orEmpty()
            val is6 = ':' in ip
            val prefix = if (parts.size == 2)
                parts[1].trim().toIntOrNull()
                else if (parts.size == 1)
                    if (is6) 128 else 32 else null
            val parsed = if (prefix == null) null
                else if (is6) Cidr.parse6("$ip/$prefix")
                    ?.let { Cidr.format6(it.first, it.second) }
                else Cidr.parse("$ip/$prefix")
                    ?.let { Cidr.format(it.first, it.second) }
            parsed ?: throw IllegalArgumentException(
                "$field نامعتبره: $entry")
        }

    /** Host routes (/32, /128) for DNS servers, valid IPs
     *  only: in a split tunnel the DNS server must still be
     *  reached through the TUN or queries leak direct. */
    fun dnsRoutes(dns: List<String>): List<String> =
        dns.map { it.trim() }.filter { it.isNotEmpty() }
            .mapNotNull { ip ->
                val is6 = ':' in ip
                val ok = if (is6) Cidr.parse6("$ip/128") != null
                    else Cidr.parse("$ip/32") != null
                if (ok) ip + if (is6) "/128" else "/32" else null
            }

    /** One concrete PPP (L2TP/SSTP) TUN shape to try, in
     *  order. There is deliberately NO IPv6 field: when
     *  IPv6CP never came up, the reference PPP shape has
     *  no IPv6 address and no IPv6 route, and it must NOT
     *  call Builder.allowFamily(AF_INET6). Per the
     *  VpnService.Builder contract, a family that is not
     *  configured is blocked, while allowFamily lets that
     *  family's traffic bypass the VPN on the underlying
     *  network — i.e. allowFamily here would LEAK IPv6,
     *  not capture it. (vc242 got this backwards.) */
    data class PppTunVariant(
        val name: String,
        val addresses: List<Pair<String, Int>>,
        val routes: List<String>,
        val dns: List<String>,
        /** null = negotiated/cfg MTU; 0 = do not call
         *  setMtu at all (system default rung). */
        val mtu: Int? = null,
        /** Non-null only on the synthetic-NAT rung: the
         *  TUN carries a synthetic address and packets
         *  are NAT-rewritten to/from this IPCP local
         *  address (core/ppp/PppNat). */
        val natLocalIp: String? = null,
    )

    /**
     * PPP TUN shapes, reference pattern first.
     *
     * Live A17 2026-12-23 (v0.4): IPCP up
     * (local=10.35.13.6 remote=10.35.13.1
     * dns=10.35.53.1,10.35.53.2) then EVERY attempt died
     * in establish() with "Cannot set address". The old
     * shape also carried a synthetic fd00:1::1/126
     * address plus ::/0 route copied from the Xray TUN;
     * no reference PPP client does that when IPv6CP is
     * down, and that synthetic address is the prime
     * suspect for the rejection. vc242 then made it
     * worse on the last rungs by treating
     * allowFamily(AF_INET6) as IPv6 capture; it is the
     * opposite (underlying-network bypass = leak).
     *
     * Rungs (diagnostic ladder kept, no rung leaks IPv6
     * because no rung configures or allows the family):
     *  1. reference: local/32, 0.0.0.0/0, negotiated DNS
     *     (public fallback only when the server gave
     *     none), no IPv6 anything — Tunnelix pattern.
     *  2. prefix24: local/24 (PPP pool subnet) instead.
     *  3. single-dns: local/32, first DNS server only.
     *  4. prefix24-single-dns: both changes together.
     *
     * vc262 A17 log: IPCP healthy again (10.35.13.4 and
     * 10.239.37.172) and the reference shape still died
     * with "Cannot set address". That string comes only
     * from AOSP's native jniSetAddresses() (SIOCSIFADDR/
     * SIOCSIFNETMASK on the new tun) — routes/DNS/split
     * are applied after it and cannot produce it, and the
     * reference shape is exactly what Tunnelix
     * establishes with (local/32 + 0.0.0.0/0 + negotiated
     * DNS). So the IPCP address itself is being rejected
     * by Android/kernel state on that phone, and varying
     * prefix/DNS/MTU around the same address cannot fix
     * it. Last rung is therefore synthetic-nat: TUN
     * address 172.19.0.5/30 (the /30 shape the Xray and
     * kill-switch TUNs already establish with on the
     * same phone, next block so it never duplicates
     * their 172.19.0.1) plus 1:1 NAT to the IPCP address
     * in the packet pump (PppNat). Reference stays
     * first: NAT is only the fallback that guarantees a
     * TUN when the system refuses the assigned address.
     * Throws on a local address that is not a valid
     * IPv4 host address.
     */
    fun pppVariants(localIp: String, dns1: String?,
                    dns2: String?): List<PppTunVariant> {
        val local = localIp.trim()
        require(Cidr.parse("$local/32") != null &&
            local != "0.0.0.0") {
            "آدرس محلی PPP نامعتبره: $localIp" }
        // Loopback/multicast/broadcast local addresses can
        // never be set on a TUN ("Cannot set address");
        // name that instead of burning every rung.
        val firstOctet = local.substringBefore('.')
            .toIntOrNull() ?: -1
        require(firstOctet !in 224..255 &&
            firstOctet != 127 &&
            local != "255.255.255.255") {
            "آدرس محلی PPP قابل ست روی TUN نیست: $localIp" }
        val providerDns = listOfNotNull(dns1, dns2)
            .map { it.trim() }
            .filter { it.isNotEmpty() && it != "0.0.0.0" &&
                Cidr.parse("$it/32") != null }
            .distinct()
        val dns = providerDns.ifEmpty {
            listOf("1.1.1.1", "8.8.8.8") }
        val singleDns = dns.take(1)
        return listOf(
            PppTunVariant(
                name = "reference",
                addresses = listOf(local to 32),
                routes = listOf("0.0.0.0/0"),
                dns = dns),
            // Same reference shape again: rung 2 runs after
            // the held old TUN is closed, so a duplicate-
            // address rejection on rung 1 gets a clean
            // retry of the CORRECT shape before any
            // diagnostic variation.
            PppTunVariant(
                name = "reference-retry",
                addresses = listOf(local to 32),
                routes = listOf("0.0.0.0/0"),
                dns = dns),
            // def1 split routes instead of 0.0.0.0/0: some
            // OEM netd builds reject a /0 route next to a
            // /32 address.
            PppTunVariant(
                name = "def1",
                addresses = listOf(local to 32),
                routes = listOf("0.0.0.0/1",
                    "128.0.0.0/1"),
                dns = dns),
            PppTunVariant(
                name = "prefix24",
                addresses = listOf(local to 24),
                routes = listOf("0.0.0.0/0"),
                dns = dns),
            PppTunVariant(
                name = "single-dns",
                addresses = listOf(local to 32),
                routes = listOf("0.0.0.0/0"),
                dns = singleDns),
            PppTunVariant(
                name = "prefix24-single-dns",
                addresses = listOf(local to 24),
                routes = listOf("0.0.0.0/0"),
                dns = singleDns),
            // No setMtu call: isolates an MTU the OEM
            // build refuses from the address itself.
            PppTunVariant(
                name = "mtu-default",
                addresses = listOf(local to 32),
                routes = listOf("0.0.0.0/0"),
                dns = singleDns,
                mtu = 0),
            // Last resort (vc262): the system refuses the
            // IPCP address itself on the TUN. Synthetic
            // /30 address + 1:1 NAT to the IPCP address
            // in the pump (PppNat); negotiated DNS and
            // the default route stay exactly as negotiated.
            PppTunVariant(
                name = "synthetic-nat",
                addresses = listOf("172.19.0.5" to 30),
                routes = listOf("0.0.0.0/0"),
                dns = dns,
                natLocalIp = local),
        )
    }

    /**
     * Xray/WireGuard AllowedIPs -> TUN routes, decided per
     * address family:
     * - absent (empty): full tunnel both families.
     * - family present: exactly its entries.
     * - family absent while the other is FULL (0.0.0.0/0 or
     *   ::/0): capture the absent family too (full-tunnel
     *   intent; otherwise it leaks direct).
     * - family absent while the other is split: leave it
     *   direct (split intent; capturing it blackholed the
     *   whole other family).
     * The virtual DNS 172.19.0.2/32 is always routed.
     */
    fun wgXray(allowed: List<String>): Plan {
        if (allowed.isEmpty()) return Plan(
            listOf("0.0.0.0/0", "::/0", "172.19.0.2/32"),
            hasV6Route = true, hasV4Route = true)
        val entries = validateEntries(allowed, "AllowedIPs")
        val v4 = entries.filter { ':' !in it }
        val v6 = entries.filter { ':' in it }
        val routes = entries.toMutableList()
        // Full-family detection includes the def1 /1 pair:
        // 0.0.0.0/1+128.0.0.0/1 is a full v4 tunnel and must
        // capture v6 exactly like 0.0.0.0/0 (it leaked before).
        if (v4.isEmpty() && isFullV6(v6)) routes += "0.0.0.0/0"
        if (v6.isEmpty() && isFullV4(v4)) routes += "::/0"
        routes += "172.19.0.2/32"
        return Plan(routes.distinct(),
            hasV6Route = routes.any { ':' in it },
            hasV4Route = routes.any { ':' !in it })
    }

    /**
     * AmneziaWG AllowedIPs -> TUN routes: the same
     * per-family split rule as [wgXray]. A split family
     * leaves the absent family direct (capturing it with a
     * /0 blackholed the whole other family — the peer has
     * no AllowedIPs for it and drops everything); a FULL
     * family (default or def1 /1 pair) captures the absent
     * family so it cannot leak; absent AllowedIPs is a
     * full tunnel both families. DNS host routes are added
     * so split-tunnel DNS stays inside.
     */
    fun amnezia(allowed: List<Pair<String, Int>>,
                dns: List<String>): Plan {
        val entries = validateEntries(
            allowed.map { "${it.first}/${it.second}" },
            "AllowedIPs")
        if (entries.isEmpty()) {
            val routes = (listOf("0.0.0.0/0", "::/0") +
                dnsRoutes(dns)).distinct()
            return Plan(routes,
                hasV6Route = true, hasV4Route = true)
        }
        val v4 = entries.filter { ':' !in it }
        val v6 = entries.filter { ':' in it }
        val routes = entries.toMutableList()
        if (v4.isEmpty() && isFullV6(v6)) routes += "0.0.0.0/0"
        if (v6.isEmpty() && isFullV4(v4)) routes += "::/0"
        routes += dnsRoutes(dns)
        return Plan(routes.distinct(),
            hasV6Route = routes.any { ':' in it },
            hasV4Route = routes.any { ':' !in it })
    }

    /** Carve [exc] out of one family's includes. Empty
     *  includes -> no routes (Cidr.subtract's empty-means-
     *  full-tunnel shape must never leak in here). */
    private fun carveFamily(familyInc: List<String>,
                            exc: List<String>,
                            v6: Boolean): List<String> {
        if (familyInc.isEmpty()) return emptyList()
        return Cidr.subtract(familyInc, exc)
            .filter { (':' in it) == v6 }
    }

    private fun isFullV4(v4Inc: List<String>): Boolean =
        "0.0.0.0/0" in v4Inc ||
            ("0.0.0.0/1" in v4Inc && "128.0.0.0/1" in v4Inc)

    private fun isFullV6(v6Inc: List<String>): Boolean =
        "::/0" in v6Inc ||
            ("::/1" in v6Inc && "8000::/1" in v6Inc)

    /** Valid excludes only: dropping an unparseable
     *  exclude sends that network through the tunnel
     *  (fail-closed), while dropping an unparseable
     *  INCLUDE leaks it direct — includes therefore throw
     *  via validateEntries, excludes are filtered. */
    private fun validExcludes(excludes: List<String>):
            List<String> =
        excludes.map { it.trim() }.filter { it.isNotEmpty() }
            .mapNotNull {
                runCatching {
                    validateEntries(listOf(it), "exclude")
                        .first()
                }.getOrNull()
            }

    /**
     * OpenConnect split includes/excludes -> TUN routes.
     * - No includes: full tunnel both families, excludes
     *   carved out (an exclude of ::/0 really leaves v6
     *   direct; it is never resurrected).
     * - Full v4 (0.0.0.0/0 or the def1 /1 pair) with no
     *   v6 includes: v6 captured and carved the same way.
     *   Full v6 with no v4 includes: mirror image.
     * - Split includes: carved as given, per family — a
     *   v6-only split does NOT capture all IPv4.
     * - Invalid include entries throw (explicit error):
     *   silently dropping one routed that network direct
     *   while the UI showed connected.
     * - DNS host routes added so split DNS does not leak.
     */
    fun openConnect(includes: List<String>,
                    excludes: List<String>,
                    dns: List<String>): Plan {
        val inc = validateEntries(
            includes.map { it.trim() }
                .filter { it.isNotEmpty() },
            "مسیر OpenConnect")
        val exc = validExcludes(excludes)
        var v4Inc = inc.filter { ':' !in it }
        var v6Inc = inc.filter { ':' in it }
        if (inc.isEmpty()) {
            v4Inc = listOf("0.0.0.0/0")
            v6Inc = listOf("::/0")
        } else {
            if (v6Inc.isEmpty() && isFullV4(v4Inc))
                v6Inc = listOf("::/0")
            if (v4Inc.isEmpty() && isFullV6(v6Inc))
                v4Inc = listOf("0.0.0.0/0")
        }
        val routes = (carveFamily(v4Inc, exc, v6 = false) +
            carveFamily(v6Inc, exc, v6 = true))
            .toMutableList()
        // DNS host routes must not resurrect a no-route
        // tunnel: exclude-all (or split includes fully
        // carved away) previously produced a DNS-only TUN
        // and the service's empty-route guard never fired.
        if (routes.isEmpty())
            throw IllegalStateException(
                "سرور OpenConnect هیچ مسیری نداد؛ " +
                    "تونل بدون مسیر ساخته نمی‌شه")
        routes += dnsRoutes(dns)
        val distinct = routes.distinct()
        return Plan(distinct,
            hasV6Route = distinct.any { ':' in it },
            hasV4Route = distinct.any { ':' !in it })
    }

    /**
     * OpenVPN tun_builder routes -> TUN routes. The core
     * (OpenVPN3) reports exactly what the server pushed:
     * reroute-gw becomes 0.0.0.0/1 + 128.0.0.0/1 (def1) or
     * 0.0.0.0/0, route-nopull split profiles report only
     * their split routes, and exclude_route carries the
     * server's carve-outs (route ... net_gateway).
     * - Excludes are carved out of includes per family
     *   (Cidr.subtract; Builder.excludeRoute needs API 33,
     *   minSdk is 26).
     * - A FULL family (default covered) with the other
     *   family absent captures the absent family too:
     *   a v4-only OpenVPN server on a dual-stack phone
     *   otherwise leaks every IPv6 packet direct. The
     *   captured family is carved by its excludes, never
     *   buried under a raw default added afterwards.
     * - A family the core explicitly disallows
     *   (block-ipv6 / block-ipv4 push) is captured the
     *   same way: "blocked" on Android means routed into
     *   the TUN and dropped by the peer, not left direct.
     * - Split includes (no default covered) stay split:
     *   the profile's own intent is respected.
     * - DNS host routes are added last so pushed DNS is
     *   reached through the TUN even in a split profile
     *   (Samsung ignores DNS servers outside the VPN
     *   range; a split DNS query leaking direct is the
     *   classic OpenVPN DNS leak).
     * Invalid include entries throw: a silently dropped
     * route is a leak, not a fallback. Invalid excludes
     * are dropped (fail-closed: that network rides the
     * tunnel instead of going direct).
     */
    fun openVpn(includes: List<String>,
                excludes: List<String>,
                dns: List<String>,
                allowV4: Boolean = true,
                allowV6: Boolean = true): Plan {
        val inc = validateEntries(
            includes.map { it.trim() }.filter { it.isNotEmpty() },
            "مسیر OpenVPN")
        val exc = validExcludes(excludes)
        val v4Inc = inc.filter { ':' !in it }
        val v6Inc = inc.filter { ':' in it }
        val v4Full = isFullV4(v4Inc)
        val v6Full = isFullV6(v6Inc)
        fun carve(familyInc: List<String>, v6: Boolean):
                List<String> = carveFamily(familyInc, exc, v6)
        val routes = mutableListOf<String>()
        routes += carve(v4Inc, v6 = false)
        routes += carve(v6Inc, v6 = true)
        // Capture the absent / disallowed family when the
        // other family is full-tunnel, or when the core
        // explicitly blocks this family.
        if (v6Inc.isEmpty() && (v4Full || !allowV6))
            routes += carve(listOf("::/0"), v6 = true)
        if (v4Inc.isEmpty() && (v6Full || !allowV4))
            routes += carve(listOf("0.0.0.0/0"), v6 = false)
        // Same no-route guard as openConnect: route-nopull
        // with no profile routes, or excludes carving away
        // every include, must fail explicitly instead of
        // building a DNS-only TUN that routes nothing.
        if (routes.isEmpty())
            throw IllegalStateException(
                "سرور OpenVPN هیچ مسیری نداد؛ " +
                    "تونل بدون مسیر ساخته نمی‌شه")
        routes += dnsRoutes(dns)
        val distinct = routes.distinct()
        return Plan(distinct,
            hasV6Route = distinct.any { ':' in it },
            hasV4Route = distinct.any { ':' !in it })
    }
}

/**
 * Pure collector for the OpenVPN3 tun_builder_* callbacks,
 * separated from the JNI client so the TUN shape is
 * unit-testable without Android. The service feeds every
 * callback here; tun_builder_establish then builds the
 * VpnService.Builder from this state (addresses, routes
 * via [TunRoutePlan.openVpn], DNS, search domains, MTU)
 * and applies the per-app split tunnel like every other
 * engine — the library service this replaces built the
 * TUN itself with no allowed/disallowed-packages surface,
 * which is why split tunnel silently did not apply to
 * OpenVPN.
 *
 * State resets on tun_builder_new: the old library never
 * cleared routes/DNS between reconnects, so a server that
 * pushed different routes on reconnect kept the stale
 * ones installed.
 */
class OpenVpnTunState {
    val addresses = mutableListOf<Pair<String, Int>>()
    val routes = mutableListOf<String>()
    val excludes = mutableListOf<String>()
    val dns = mutableListOf<String>()
    val searchDomains = mutableListOf<String>()
    var mtu: Int = 1500; private set
    var sessionName: String? = null; private set
    var remoteAddress: String? = null; private set
    var allowV4: Boolean = true; private set
    var allowV6: Boolean = true; private set
    /** Layer 2 (TAP) is not supported on Android TUN. */
    var layer: Int = 3; private set

    fun reset() {
        addresses.clear(); routes.clear(); excludes.clear()
        dns.clear(); searchDomains.clear()
        mtu = 1500; sessionName = null; remoteAddress = null
        allowV4 = true; allowV6 = true; layer = 3
    }

    fun setLayer(layer: Int): Boolean {
        this.layer = layer
        return layer == 3
    }

    fun setRemoteAddress(address: String) {
        remoteAddress = address
        // Library behaviour kept: a fresh remote resets MTU
        // to the Ethernet default until set_mtu says else.
        mtu = 1500
    }

    fun addAddress(address: String, prefix: Int) {
        val entry = address to prefix
        if (entry !in addresses) addresses += entry
    }

    fun rerouteGw(ipv4: Boolean, ipv6: Boolean,
                  flags: Long): Boolean {
        // EmulateExcludeRoutes (0x10000): the core will
        // report the carve-outs through exclude_route
        // instead of asking for the default routes here
        // (ics-openvpn / OpenVPN Connect behaviour).
        if (flags and EMULATE_EXCLUDE_ROUTES != 0L)
            return true
        if (ipv4) {
            // def1 shape, like redirect-gateway def1: two
            // /1 routes leave the original default gateway
            // reachable for the server route itself.
            if ("0.0.0.0/1" !in routes) routes += "0.0.0.0/1"
            if ("128.0.0.0/1" !in routes)
                routes += "128.0.0.0/1"
        }
        if (ipv6 && "::/0" !in routes) routes += "::/0"
        return true
    }

    fun addRoute(address: String, prefix: Int): Boolean {
        // "remote_host" is the core's placeholder for the
        // server itself; the transport socket is protect()ed
        // instead of routed. Return true (ignored, like the
        // reference clients): false reads as TUN setup
        // failure to the core.
        if (address == "remote_host") return true
        val entry = "$address/$prefix"
        if (entry !in routes) routes += entry
        return true
    }

    fun excludeRoute(address: String, prefix: Int): Boolean {
        if (address == "remote_host") return true
        val entry = "$address/$prefix"
        if (entry !in excludes) excludes += entry
        return true
    }

    fun addDnsServer(address: String) {
        if (address.isNotBlank() && address !in dns)
            dns += address
    }

    fun addSearchDomain(domain: String) {
        if (domain.isNotBlank() && domain !in searchDomains)
            searchDomains += domain
    }

    fun setMtu(mtu: Int) {
        if (mtu in 576..9000) this.mtu = mtu
    }

    fun setSessionName(name: String) { sessionName = name }

    /** af: AF_INET=2, AF_INET6=10 (Linux/Android values
     *  the core passes). A disallowed family is captured
     *  and dropped, never left direct (block-ipv6). */
    fun setAllowFamily(af: Int, allow: Boolean): Boolean {
        when (af) {
            2 -> allowV4 = allow
            10 -> allowV6 = allow
            else -> return false
        }
        return true
    }

    fun plan(): TunRoutePlan.Plan = TunRoutePlan.openVpn(
        routes, excludes,
        dns.ifEmpty { listOf("1.1.1.1") },
        allowV4, allowV6)

    companion object {
        const val EMULATE_EXCLUDE_ROUTES = 0x10000L
    }
}
