package app.kaveh.vpn.core

/**
 * Engine routing (phase 2).
 * - Xray family: real Xray core (libv2ray).
 * - OpenVPN: real OpenVPN3 core via io.github.tim06:openvpn 1.1.3
 *   (Maven Central AAR, libovpn3.so arm64 7,195,280 bytes; API
 *   inspected from the AAR). Wired in service/OpenVpnEngine.kt.
 *   NOT live-tested yet (no device run); never claim it connects
 *   until tested on Saeid's phone with a real config.
 * - SSTP: pure-Kotlin MS-SSTP + PPP/MS-CHAPv2/MPPE (core/ppp),
 *   unit-tested against a fake SSTP server. Not live-tested yet.
 * - L2TP/IPsec: pure-Kotlin IKEv1-PSK + NAT-T + ESP + L2TP + PPP
 *   (core/ppp). Not live-tested yet.
 * - OpenConnect: native libopenconnect.so 9.21 built from source
 *   with NDK r26d + OpenSSL 3.5.4 (jniLibs), upstream JNI bindings.
 *   Not live-tested yet.
 * No engine fakes a connection: failures surface as errors.
 */
enum class EngineKind { XRAY, SSTP, L2TP, OPENVPN, OPENCONNECT, AMNEZIAWG, NONE }

object EngineRouter {
    fun engineFor(p: Protocol): EngineKind = when (p) {
        Protocol.VLESS, Protocol.VMESS, Protocol.TROJAN,
        Protocol.SHADOWSOCKS, Protocol.HYSTERIA2, Protocol.WIREGUARD,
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

    fun build(config: ServerConfig): String {
        val user = sanitizeCredential(config.params["username"] ?: "")
        val pass = sanitizeCredential(config.params["password"] ?: "")
        val base = if (config.raw.contains("remote "))
            sanitizeProfile(config.raw,
                stripAuthBlock = user.isNotBlank())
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
            appendLine("auth SHA256")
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
            appendLine("data-ciphers-fallback AES-256-GCM")
            appendLine("cipher AES-256-GCM")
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
        val withCa = if (ca.isNotEmpty() &&
                !base.contains("BEGIN CERTIFICATE"))
            base.trimEnd() + "\n<ca>\n$ca\n</ca>\n" else base
        if (user.isBlank()) return withCa
        // Drop any auth-user-pass directive (bare or file-arg)
        // and any pre-existing inline block, so exactly one
        // <auth-user-pass> block — ours — reaches the core.
        val cleaned = sanitizeProfile(withCa, stripAuthBlock = true)
        return cleaned.trimEnd() +
            "\n<auth-user-pass>\n$user\n$pass\n</auth-user-pass>\n"
    }

    /** No CR/LF/control chars: credentials are single lines
     *  inside <auth-user-pass>; an embedded newline would let
     *  the value break out and inject directives. Spaces kept
     *  (passwords may contain them). */
    internal fun sanitizeCredential(v: String): String =
        v.filter { it >= ' ' && it != '\u007f' }

    internal fun sanitizeHost(v: String): String =
        v.filter { it > ' ' && it != '\u007f' }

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
            val directive = tokens[0].trimStart('-').lowercase()
            when {
                directive in dangerousDirectives -> continue
                directive == "auth-user-pass" &&
                    (stripAuthBlock || tokens.size > 1) -> continue
                else -> out += line
            }
        }
        return out.joinToString("\n")
    }
}
