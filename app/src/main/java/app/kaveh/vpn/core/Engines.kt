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
enum class EngineKind { XRAY, SSTP, L2TP, OPENVPN, OPENCONNECT, NONE }

object EngineRouter {
    fun engineFor(p: Protocol): EngineKind = when (p) {
        Protocol.VLESS, Protocol.VMESS, Protocol.TROJAN,
        Protocol.SHADOWSOCKS, Protocol.HYSTERIA2, Protocol.WIREGUARD,
        Protocol.AMNEZIAWG, Protocol.SOCKS, Protocol.HTTP -> EngineKind.XRAY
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
 *  Credentials go inline via <auth-user-pass> when present. */
object OpenVpnProfile {
    fun build(config: ServerConfig): String {
        val user = config.params["username"] ?: ""
        val pass = config.params["password"] ?: ""
        val base = if (config.raw.contains("remote ")) config.raw
        else buildString {
            appendLine("client")
            appendLine("dev tun")
            val transport = (config.params["transport"] ?: "udp")
                .lowercase()
            appendLine("proto $transport")
            // remote host port [proto]: explicit transport arg so
            // TCP profiles cannot silently fall back to UDP.
            appendLine("remote ${config.host} ${config.port}" +
                if (transport == "tcp") " tcp" else "")
            appendLine("resolv-retry infinite")
            appendLine("nobind")
            appendLine("persist-key")
            appendLine("persist-tun")
            appendLine("remote-cert-tls server")
            appendLine("auth SHA256")
            appendLine("cipher AES-256-GCM")
            appendLine("verb 3")
        }
        if (user.isBlank()) return base
        val cleaned = base.lineSequence()
            .filter { !it.trim().startsWith("auth-user-pass") }
            .joinToString("\n")
        return cleaned.trimEnd() +
            "\n<auth-user-pass>\n$user\n$pass\n</auth-user-pass>\n"
    }
}
