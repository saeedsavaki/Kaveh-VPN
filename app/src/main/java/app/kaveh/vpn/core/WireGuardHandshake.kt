package app.kaveh.vpn.core

import app.kaveh.vpn.core.wg.WgInitiator
import java.security.SecureRandom

/**
 * Thin facade over the connect engine's Noise-IK initiator
 * (core/wg/WgNoise.kt). Kept for existing callers/tests; the
 * packet bytes come from the same builder connect uses.
 */
object WireGuardHandshake {
    fun handshakeInitiation(staticPriv: ByteArray, staticPub: ByteArray,
                            peerPub: ByteArray,
                            presharedKey: ByteArray = ByteArray(32),
                            random: SecureRandom = SecureRandom()):
            ByteArray =
        WgInitiator(staticPriv, staticPub, peerPub, presharedKey,
            random).buildInitiation()

    fun isHandshakeResponse(packet: ByteArray): Boolean =
        packet.size >= 4 && packet[0].toInt() == 2
}
