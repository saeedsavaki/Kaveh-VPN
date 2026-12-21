package app.kaveh.vpn.core.wg

import app.kaveh.vpn.core.Blake2s
import app.kaveh.vpn.core.ChaChaPoly
import app.kaveh.vpn.core.X25519
import java.security.SecureRandom

/**
 * WireGuard Noise_IKpsk2 initiator, written from the WireGuard
 * protocol specification (wireguard.com/protocol). One builder
 * for the ping probe and the real connect path — the L2TP lesson
 * of 2026-12-21: test and connect must share the packet builder
 * or "test alive / connect dead" comes back.
 *
 * Message layouts (spec):
 *  initiation 148: type(4) sender(4) ephemeral(32)
 *    enc-static(48) enc-timestamp(28) mac1(16) mac2(16)
 *  response 92: type(4) sender(4) receiver(4) ephemeral(32)
 *    enc-empty(16) mac1(16) mac2(16)
 *  cookie 64: type(4) receiver(4) nonce(24) enc-cookie(32)
 *  transport: type(4) receiver(4) counter(8) enc-packet+tag
 */
class WgInitiator(
    private val staticPriv: ByteArray,
    private val staticPub: ByteArray,
    private val peerPub: ByteArray,
    private val presharedKey: ByteArray = ByteArray(32),
    private val random: SecureRandom = SecureRandom(),
) {
    val senderIndex: ByteArray = ByteArray(4).also {
        random.nextBytes(it) }
    private var chainingKey = ByteArray(0)
    private var hash = ByteArray(0)
    private var ephemeralPriv = ByteArray(0)
    private var lastInitiation: ByteArray? = null
    private var cookie: ByteArray? = null
    private var responseConsumed = false
    /** Cookie survives initiator replacement across retries. */
    fun exportCookie(): ByteArray? = cookie
    fun importCookie(c: ByteArray?) { cookie = c }

    private fun kdf(ck: ByteArray, input: ByteArray, n: Int):
            List<ByteArray> {
        val temp = Blake2s.hash(input, ck)
        val out = mutableListOf<ByteArray>()
        var prev = ByteArray(0)
        for (i in 1..n) {
            prev = Blake2s.hash(prev + byteArrayOf(i.toByte()), temp)
            out.add(prev)
        }
        return out
    }

    /** Build the 148-byte initiation (plain WireGuard form; the
     *  Amnezia transform is applied by the caller). Each call is
     *  a fresh ephemeral, as the spec requires per attempt. */
    fun buildInitiation(headerMagic: Long = 1): ByteArray {
        val construction = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
            .toByteArray(Charsets.UTF_8)
        val identifier = "WireGuard v1 zx2c4 Jason@zx2c4.com"
            .toByteArray(Charsets.UTF_8)
        var h = Blake2s.hash(construction)
        h = Blake2s.hash(h + identifier)
        h = Blake2s.hash(h + peerPub)
        var ck = Blake2s.hash(construction)

        ephemeralPriv = ByteArray(32).also { random.nextBytes(it) }
        val ephemeralPub = X25519.publicFromPrivate(ephemeralPriv)
        h = Blake2s.hash(h + ephemeralPub)

        var key: ByteArray
        kdf(ck, X25519.x25519(ephemeralPriv, peerPub), 2).let {
            ck = it[0]; key = it[1] }
        val encStatic = ChaChaPoly.encrypt(key, 0, h, staticPub)
        h = Blake2s.hash(h + encStatic)

        kdf(ck, X25519.x25519(staticPriv, peerPub), 2).let {
            ck = it[0] }
        // psk2 mixing: C,T,K = KDF3(C, preshared); H = Hash(H||T)
        val psk = if (presharedKey.size == 32) presharedKey
            else ByteArray(32)
        kdf(ck, psk, 3).let { ck = it[0]; h = Blake2s.hash(h + it[1])
            key = it[2] }
        val encTs = ChaChaPoly.encrypt(key, 0, h, tai64n())
        h = Blake2s.hash(h + encTs)

        chainingKey = ck
        hash = h
        val msg = ByteArray(148)
        // AmneziaWG: the H1 magic replaces the type field BEFORE
        // mac1/mac2 are computed (receiver checks MAC over the
        // message carrying the magic, it does not restore type 1).
        for (i in 0 until 4)
            msg[i] = (headerMagic ushr (8 * i)).toByte()
        senderIndex.copyInto(msg, 4)
        ephemeralPub.copyInto(msg, 8)
        encStatic.copyInto(msg, 40)
        encTs.copyInto(msg, 88)
        val mac1Key = Blake2s.hash("mac1----".toByteArray() + peerPub)
        Blake2s.hash(msg.copyOf(116), mac1Key, 16).copyInto(msg, 116)
        cookie?.let { c ->
            Blake2s.hash(msg.copyOf(132), c, 16).copyInto(msg, 132) }
        lastInitiation = msg
        return msg
    }

    /**
     * Process a 92-byte response. Returns transport keys on
     * success, null if the packet is not a valid response to our
     * initiation (wrong receiver, bad mac1, bad AEAD).
     */
    fun processResponse(resp: ByteArray): WgTransportKeys? {
        // One initiation, one response: a duplicate/replayed
        // response must not reset transport keys + counters
        // (same send key, counter back to 0 = keystream reuse).
        if (responseConsumed) return null
        // First 4 bytes may carry the Amnezia H2 magic instead
        // of type 2; caller validated the range, MAC covers them.
        if (resp.size != 92) return null
        if (!resp.copyOfRange(8, 12).contentEquals(senderIndex))
            return null
        val mac1Key = Blake2s.hash("mac1----".toByteArray() + staticPub)
        val expectedMac1 = Blake2s.hash(resp.copyOf(60), mac1Key, 16)
        if (!expectedMac1.contentEquals(resp.copyOfRange(60, 76)))
            return null
        val peerEphemeral = resp.copyOfRange(12, 44)
        var h = Blake2s.hash(hash + peerEphemeral)
        var ck = chainingKey
        var key: ByteArray
        kdf(ck, X25519.x25519(ephemeralPriv, peerEphemeral), 2).let {
            ck = it[0]; key = it[1] }
        kdf(ck, X25519.x25519(staticPriv, peerEphemeral), 2).let {
            ck = it[0]; key = it[1] }
        val psk = if (presharedKey.size == 32) presharedKey
            else ByteArray(32)
        kdf(ck, psk, 3).let { ck = it[0]; h = Blake2s.hash(h + it[1])
            key = it[2] }
        val empty = ChaChaPoly.decrypt(
            key, 0, h, resp.copyOfRange(44, 60)) ?: return null
        if (empty.isNotEmpty()) return null
        responseConsumed = true
        val keys = kdf(ck, ByteArray(0), 2)
        return WgTransportKeys(
            sendKey = keys[0], receiveKey = keys[1],
            peerIndex = resp.copyOfRange(4, 8),
            ourIndex = senderIndex)
    }

    /**
     * Process a 64-byte cookie reply (server under load). Stores
     * the cookie so the next initiation carries a valid mac2.
     * Returns true if it was a valid cookie for us.
     */
    fun processCookieReply(pkt: ByteArray): Boolean {
        if (pkt.size != 64) return false // H3 magic may replace type 3
        if (!pkt.copyOfRange(4, 8).contentEquals(senderIndex))
            return false
        val initiation = lastInitiation ?: return false
        val cookieKey = Blake2s.hash("cookie--".toByteArray() + peerPub)
        val mac1 = initiation.copyOfRange(116, 132)
        val plain = ChaChaPoly.xDecrypt(
            cookieKey, pkt.copyOfRange(8, 32), mac1,
            pkt.copyOfRange(32, 64)) ?: return false
        if (plain.size != 16) return false
        cookie = plain
        return true
    }

    private fun tai64n(): ByteArray {
        val nowMs = System.currentTimeMillis()
        val secs = nowMs / 1000 + 4611686018427387914L
        val nanos = (nowMs % 1000) * 1_000_000
        val out = ByteArray(12)
        for (i in 0 until 8) out[i] = (secs ushr (56 - 8 * i)).toByte()
        for (i in 0 until 4) out[8 + i] =
            (nanos ushr (24 - 8 * i)).toByte()
        return out
    }
}

class WgTransportKeys(
    val sendKey: ByteArray,
    val receiveKey: ByteArray,
    val peerIndex: ByteArray,
    val ourIndex: ByteArray,
)

/**
 * Transport data messages: counter nonce, plaintext padded to a
 * multiple of 16, replay window (2048) on receive.
 */
class WgTransport(private val keys: WgTransportKeys) {
    private var sendCounter = 0L
    private var receiveMax = -1L
    private val replayWindow = BooleanArray(2048)

    @Synchronized
    fun encryptPacket(ipPacket: ByteArray, headerMagic: Long = 4,
                      extraPadding: Int = 0,
                      headroom: Int = 0): ByteArray {
        val paddedSize = (ipPacket.size + 15) / 16 * 16 +
            extraPadding.coerceAtLeast(0)
        val plain = ByteArray(paddedSize)
        ipPacket.copyInto(plain)
        val counter = sendCounter++
        val cipher = ChaChaPoly.encrypt(
            keys.sendKey, counter, ByteArray(0), plain)
        // headroom lets the caller put the Amnezia S4 prefix in
        // the same array instead of concatenating (one copy less
        // per packet on the hot path).
        val out = ByteArray(headroom + 16 + cipher.size)
        for (i in 0 until 4)
            out[headroom + i] =
                (headerMagic ushr (8 * i)).toByte()
        keys.peerIndex.copyInto(out, headroom + 4)
        for (i in 0 until 8)
            out[headroom + 8 + i] =
                (counter ushr (8 * i)).toByte()
        cipher.copyInto(out, headroom + 16)
        return out
    }

    /** Decrypt a transport packet; null = drop (replay, bad tag,
     *  not addressed to us). Empty plaintext = keepalive. */
    @Synchronized
    fun decryptPacket(pkt: ByteArray, offset: Int = 0): ByteArray? {
        val size = pkt.size - offset
        if (size < 32) return null // H4 magic may replace type 4
        if (!pkt.copyOfRange(offset + 4, offset + 8)
                .contentEquals(keys.ourIndex))
            return null
        var counter = 0L
        for (i in 0 until 8)
            counter = counter or
                ((pkt[offset + 8 + i].toLong() and 0xff) shl (8 * i))
        if (counter < 0) return null
        if (!checkReplay(counter)) return null
        val plain = ChaChaPoly.decrypt(
            keys.receiveKey, counter, ByteArray(0),
            pkt.copyOfRange(offset + 16, pkt.size)) ?: return null
        markReplay(counter)
        if (plain.isEmpty() || plain.all { it == 0.toByte() })
            return ByteArray(0) // keepalive (incl. CPA-padded)
        // Strip padding: IP total length decides the real end.
        val version = (plain[0].toInt() ushr 4) and 0xf
        val ipLen = when (version) {
            4 -> if (plain.size >= 4)
                ((plain[2].toInt() and 0xff) shl 8) or
                    (plain[3].toInt() and 0xff) else plain.size
            6 -> if (plain.size >= 6)
                40 + (((plain[4].toInt() and 0xff) shl 8) or
                    (plain[5].toInt() and 0xff)) else plain.size
            else -> return null
        }
        if (ipLen < 20 || ipLen > plain.size) return null
        return plain.copyOf(ipLen)
    }

    private fun checkReplay(counter: Long): Boolean {
        if (counter > receiveMax) return true
        val diff = receiveMax - counter
        if (diff >= 2048) return false
        return !replayWindow[(counter % 2048).toInt()]
    }

    private fun markReplay(counter: Long) {
        if (counter > receiveMax) {
            // Clear slots for counters skipped over.
            val from = maxOf(receiveMax + 1, counter - 2047)
            for (c in from until counter)
                replayWindow[(c % 2048).toInt()] = false
            receiveMax = counter
        }
        replayWindow[(counter % 2048).toInt()] = true
    }
}
