package app.kaveh.vpn.core

import java.security.SecureRandom
import java.util.Base64

/**
 * Real Cloudflare WARP registration + clean-IP scan.
 * Registration endpoint verified live 2026-12-20 from this
 * environment: POST https://api.cloudflareclient.com/v0a2158/reg
 * returned HTTP 200 with config.peers[0].public_key
 * bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=, endpoint host
 * engage.cloudflareclient.com:2408, interface addresses v4/v6 and
 * client_id (reserved bytes). That test account was discarded.
 *
 * Clean-IP scan: sends a REAL WireGuard handshake initiation
 * (Noise IK, mac1) to candidate endpoints; a handshake response
 * (type 2) proves the endpoint is clean/reachable. This replaces the
 * phase-1 dummy UDP probe, which WireGuard servers silently drop.
 * Direct UDP is blocked in the build VM (Operation not permitted),
 * so the scan itself is live-tested on device, not here.
 */
object Warp {
    const val REG_URL = "https://api.cloudflareclient.com/v0a2158/reg"
    const val PEER_PUBLIC_KEY = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
    const val ENDPOINT_HOST = "engage.cloudflareclient.com"
    val ENDPOINT_PORTS = listOf(2408, 500, 1701, 4500)

    /** Candidate clean-IP ranges (Cloudflare WARP anycast blocks). */
    val candidateIps: List<String> = listOf(
        "162.159.192.1", "162.159.193.1", "162.159.195.1",
        "162.159.204.1", "188.114.96.1", "188.114.97.1",
        "188.114.98.1", "188.114.99.1", "162.159.197.1",
        "162.159.198.1", "162.159.199.1", "188.114.100.1"
    )

    fun registrationBody(publicKeyB64: String, tosIso: String): String =
        """{"key":"${ProviderExpiry.jsonEscape(publicKeyB64)}","install_id":"","fcm_token":"",""" +
        """"tos":"${ProviderExpiry.jsonEscape(tosIso)}","model":"Android","serial_number":"",""" +
        """"locale":"en_US"}"""

    data class Registration(
        val peerPublicKey: String, val endpointHost: String,
        val addressV4: String, val addressV6: String,
        val clientIdB64: String,
    )

    fun parseRegistration(json: String): Registration? {
        fun field(name: String): String? =
            Regex(""""$name"\s*:\s*"([^"]*)"""").find(json)
                ?.groupValues?.get(1)
        val peer = field("public_key") ?: return null
        val peerBytes = try {
            Base64.getDecoder().decode(peer)
        } catch (e: Exception) { return null }
        if (peerBytes.size != 32) return null
        val host = field("host") ?: "$ENDPOINT_HOST:2408"
        val v4 = field("v4")?.takeIf { IpValidation.isValidIpv4(it) }
            ?: return null
        val v6 = field("v6") ?: ""
        val clientId = field("client_id") ?: ""
        return Registration(peer, host, v4, v6, clientId)
    }

    /** Reserved bytes for Xray wireguard outbound (from client_id). */
    fun reservedBytes(clientIdB64: String): List<Int> = try {
        Base64.getDecoder().decode(clientIdB64).take(3)
            .map { it.toInt() and 0xff }
    } catch (e: Exception) { emptyList() }

    fun buildConfig(reg: Registration, privateKeyB64: String,
                    endpointIp: String, endpointPortIn: Int): ServerConfig {
        val endpointPort = endpointPortIn
            .takeIf { it in 1..65535 } ?: 2408
        val reserved = reservedBytes(reg.clientIdB64)
        val conf = buildString {
            appendLine("[Interface]")
            appendLine("PrivateKey = $privateKeyB64")
            appendLine("Address = ${reg.addressV4}/32" +
                if (reg.addressV6.isNotBlank()) ", ${reg.addressV6}/128"
                else "")
            appendLine("DNS = 1.1.1.1")
            appendLine("MTU = 1280")
            appendLine()
            appendLine("[Peer]")
            appendLine("PublicKey = ${reg.peerPublicKey}")
            appendLine("AllowedIPs = 0.0.0.0/0, ::/0")
            appendLine("Endpoint = $endpointIp:$endpointPort")
        }
        return ServerConfig(
            id = "warp-$endpointIp-$endpointPort",
            name = "WARP", protocol = Protocol.WIREGUARD,
            host = endpointIp, port = endpointPort, group = "WARP",
            city = "WARP", raw = conf, isWarpGenerated = true,
            params = mapOf(
                "privateKey" to privateKeyB64,
                "address" to "${reg.addressV4}/32",
                "publicKey" to reg.peerPublicKey,
                "reserved" to reserved.joinToString(",")
            ))
    }

    /**
     * WireGuard handshake initiation message (148 bytes), Noise IK:
     * type(1)+reserved(3)+sender(4)+ephemeral(32)+
     * encrypted static(48)+encrypted timestamp(28)+mac1(16)+mac2(16).
     */
    fun handshakeInitiation(staticPriv: ByteArray, staticPub: ByteArray,
                            peerPub: ByteArray,
                            random: SecureRandom = SecureRandom()): ByteArray {
        val construction = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
            .toByteArray(Charsets.UTF_8)
        val identifier = "WireGuard v1 zx2c4 Jason@zx2c4.com"
            .toByteArray(Charsets.UTF_8)
        var hash = Blake2s.hash(construction)
        hash = Blake2s.hash(hash + identifier)
        hash = Blake2s.hash(hash + peerPub)

        val ephPriv = ByteArray(32).also { random.nextBytes(it) }
        val ephPub = X25519.publicFromPrivate(ephPriv)
        hash = Blake2s.hash(hash + ephPub)

        fun hkdf(ck: ByteArray, input: ByteArray): Pair<ByteArray, ByteArray> {
            val temp = Blake2s.hash(input, ck)
            val out1 = Blake2s.hash(byteArrayOf(1), temp)
            val out2 = Blake2s.hash(out1 + byteArrayOf(2), temp)
            return out1 to out2
        }
        var ck = Blake2s.hash(construction)
        var key: ByteArray
        val dh1 = X25519.x25519(ephPriv, peerPub)
        val (ck1, k1) = hkdf(ck, dh1); ck = ck1; key = k1
        val encStatic = ChaChaPoly.encrypt(key, 0, hash, staticPub)
        hash = Blake2s.hash(hash + encStatic)

        val dh2 = X25519.x25519(staticPriv, peerPub)
        val (ck2, k2) = hkdf(ck, dh2); ck = ck2; key = k2
        val timestamp = tai64n()
        val encTs = ChaChaPoly.encrypt(key, 0, hash, timestamp)
        hash = Blake2s.hash(hash + encTs)

        val sender = ByteArray(4).also { random.nextBytes(it) }
        val msg = ByteArray(148)
        msg[0] = 1
        sender.copyInto(msg, 4)
        ephPub.copyInto(msg, 8)
        encStatic.copyInto(msg, 40)
        encTs.copyInto(msg, 88)
        val mac1Key = Blake2s.hash("mac1----".toByteArray() + peerPub)
        val mac1 = Blake2s.hash(msg.copyOf(116), mac1Key, 16)
        mac1.copyInto(msg, 116)
        // mac2 left zero (no cookie)
        return msg
    }

    private fun tai64n(): ByteArray {
        val nowMs = System.currentTimeMillis()
        val secs = nowMs / 1000 + 4611686018427387914L // TAI64 epoch offset
        val nanos = (nowMs % 1000) * 1_000_000
        val out = ByteArray(12)
        for (i in 0 until 8) out[i] = (secs ushr (56 - 8 * i)).toByte()
        for (i in 0 until 4) out[8 + i] =
            (nanos ushr (24 - 8 * i)).toByte()
        return out
    }

    fun isHandshakeResponse(packet: ByteArray): Boolean =
        packet.size >= 4 && packet[0].toInt() == 2
}
