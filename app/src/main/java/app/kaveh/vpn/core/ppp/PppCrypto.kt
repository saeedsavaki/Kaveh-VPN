package app.kaveh.vpn.core.ppp

import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * PPP authentication/encryption primitives, pure Kotlin/JCA so they run
 * identically on Android and in JVM unit tests:
 *  - MD4 (RFC 1320) — needed for NT password hash; not in JCA by default.
 *  - MS-CHAPv2 (RFC 2759): NT response + authenticator response verify.
 *  - MPPE key derivation (RFC 3079) + RC4 session keys (RFC 3078).
 * Verified against RFC 3079 section 3.5 sample derivations in tests.
 */
object Md4 {
    fun digest(input: ByteArray): ByteArray {
        var a = 0x67452301.toInt()
        var b = 0xefcdab89.toInt()
        var c = 0x98badcfe.toInt()
        var d = 0x10325476.toInt()
        val msg = input + byteArrayOf(0x80.toByte()) +
            ByteArray((56 - (input.size + 1) % 64 + 64) % 64) +
            ByteArray(8).also {
                val bits = input.size.toLong() * 8
                for (i in 0..7) it[i] = (bits shr (8 * i)).toByte()
            }
        fun f(x: Int, y: Int, z: Int) = (x and y) or (x.inv() and z)
        fun g(x: Int, y: Int, z: Int) = (x and y) or (x and z) or (y and z)
        fun h(x: Int, y: Int, z: Int) = x xor y xor z
        fun rot(v: Int, s: Int) = (v shl s) or (v ushr (32 - s))
        for (off in msg.indices step 64) {
            val x = IntArray(16) { i ->
                val j = off + i * 4
                (msg[j].toInt() and 0xff) or ((msg[j + 1].toInt() and 0xff) shl 8) or
                    ((msg[j + 2].toInt() and 0xff) shl 16) or
                    ((msg[j + 3].toInt() and 0xff) shl 24)
            }
            var (aa, bb, cc, dd) = listOf(a, b, c, d)
            val s1 = intArrayOf(3, 7, 11, 19)
            for (i in 0..15) {
                val s = s1[i % 4]
                when (i % 4) {
                    0 -> aa = rot(aa + f(bb, cc, dd) + x[i], s)
                    1 -> dd = rot(dd + f(aa, bb, cc) + x[i], s)
                    2 -> cc = rot(cc + f(dd, aa, bb) + x[i], s)
                    else -> bb = rot(bb + f(cc, dd, aa) + x[i], s)
                }
            }
            val s2 = intArrayOf(3, 5, 9, 13)
            val order2 = intArrayOf(0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15)
            for (i in 0..15) {
                val s = s2[i % 4]
                val k = order2[i]
                when (i % 4) {
                    0 -> aa = rot(aa + g(bb, cc, dd) + x[k] + 0x5a827999, s)
                    1 -> dd = rot(dd + g(aa, bb, cc) + x[k] + 0x5a827999, s)
                    2 -> cc = rot(cc + g(dd, aa, bb) + x[k] + 0x5a827999, s)
                    else -> bb = rot(bb + g(cc, dd, aa) + x[k] + 0x5a827999, s)
                }
            }
            val s3 = intArrayOf(3, 9, 11, 15)
            val order3 = intArrayOf(0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15)
            for (i in 0..15) {
                val s = s3[i % 4]
                val k = order3[i]
                when (i % 4) {
                    0 -> aa = rot(aa + h(bb, cc, dd) + x[k] + 0x6ed9eba1, s)
                    1 -> dd = rot(dd + h(aa, bb, cc) + x[k] + 0x6ed9eba1, s)
                    2 -> cc = rot(cc + h(dd, aa, bb) + x[k] + 0x6ed9eba1, s)
                    else -> bb = rot(bb + h(cc, dd, aa) + x[k] + 0x6ed9eba1, s)
                }
            }
            a += aa; b += bb; c += cc; d += dd
        }
        val out = ByteArray(16)
        intArrayOf(a, b, c, d).forEachIndexed { i, v ->
            for (j in 0..3) out[i * 4 + j] = (v shr (8 * j)).toByte()
        }
        return out
    }
}

object Rc4 {
    fun crypt(key: ByteArray, data: ByteArray): ByteArray {
        require(key.isNotEmpty()) { "RC4 key must not be empty" }
        val s = IntArray(256) { it }
        var j = 0
        for (i in 0..255) {
            j = (j + s[i] + (key[i % key.size].toInt() and 0xff)) and 0xff
            val t = s[i]; s[i] = s[j]; s[j] = t
        }
        var a = 0; var b = 0
        val out = ByteArray(data.size)
        for (n in data.indices) {
            a = (a + 1) and 0xff
            b = (b + s[a]) and 0xff
            val t = s[a]; s[a] = s[b]; s[b] = t
            out[n] = (data[n].toInt() xor s[(s[a] + s[b]) and 0xff]).toByte()
        }
        return out
    }
}

object MsChapV2 {
    fun ntPasswordHash(password: String): ByteArray =
        Md4.digest(password.toByteArray(Charsets.UTF_16LE))

    fun passwordHashHash(password: String): ByteArray =
        Md4.digest(ntPasswordHash(password))

    /** RFC 2759 ChallengeHash: SHA1(peer|auth|username)[0..8] */
    fun challengeHash(peerChallenge: ByteArray, authChallenge: ByteArray,
                      username: String): ByteArray {
        val md = MessageDigest.getInstance("SHA-1")
        md.update(peerChallenge); md.update(authChallenge)
        md.update(username.toByteArray(Charsets.UTF_8))
        return md.digest().copyOf(8)
    }

    private fun desEncrypt(key7: ByteArray, block8: ByteArray): ByteArray {
        // Expand 7-byte key to 8 bytes with parity bits (RFC 2759).
        // Mask to unsigned first: Kotlin Byte.toInt() sign-extends,
        // which corrupts the shifts for bytes >= 0x80.
        val b = IntArray(7) { key7[it].toInt() and 0xff }
        val k = ByteArray(8)
        k[0] = b[0].toByte()
        k[1] = ((b[0] shl 7) or (b[1] ushr 1)).toByte()
        k[2] = ((b[1] shl 6) or (b[2] ushr 2)).toByte()
        k[3] = ((b[2] shl 5) or (b[3] ushr 3)).toByte()
        k[4] = ((b[3] shl 4) or (b[4] ushr 4)).toByte()
        k[5] = ((b[4] shl 3) or (b[5] ushr 5)).toByte()
        k[6] = ((b[5] shl 2) or (b[6] ushr 6)).toByte()
        k[7] = (b[6] shl 1).toByte()
        for (i in k.indices) {
            var v = k[i].toInt() and 0xfe
            var bits = 0
            for (bit in 1..7) if (v and (1 shl bit) != 0) bits++
            if (bits % 2 == 0) v = v or 1
            k[i] = v.toByte()
        }
        val cipher = Cipher.getInstance("DES/ECB/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(k, "DES"))
        return cipher.doFinal(block8)
    }

    /** RFC 2759 GenerateNTResponse (24 bytes). */
    fun ntResponse(authChallenge: ByteArray, peerChallenge: ByteArray,
                   username: String, password: String): ByteArray {
        val challenge = challengeHash(peerChallenge, authChallenge, username)
        val hash = ntPasswordHash(password) + ByteArray(5)
        val out = ByteArray(24)
        for (i in 0..2) {
            val enc = desEncrypt(hash.copyOfRange(i * 7, i * 7 + 7), challenge)
            enc.copyInto(out, i * 8)
        }
        return out
    }

    /** RFC 2759 GenerateAuthenticatorResponse: "S=<40 hex>" value. */
    fun authenticatorResponse(password: String, ntResponse: ByteArray,
                              peerChallenge: ByteArray,
                              authChallenge: ByteArray,
                              username: String): String {
        val magic1 = byteArrayOf(
            0x4D, 0x61, 0x67, 0x69, 0x63, 0x20, 0x73, 0x65, 0x72, 0x76, 0x65,
            0x72, 0x20, 0x74, 0x6F, 0x20, 0x63, 0x6C, 0x69, 0x65, 0x6E, 0x74,
            0x20, 0x73, 0x69, 0x67, 0x6E, 0x69, 0x6E, 0x67, 0x20, 0x63, 0x6F,
            0x6E, 0x73, 0x74, 0x61, 0x6E, 0x74)
        val magic2 = byteArrayOf(
            0x50, 0x61, 0x64, 0x20, 0x74, 0x6F, 0x20, 0x6D, 0x61, 0x6B, 0x65,
            0x20, 0x69, 0x74, 0x20, 0x64, 0x6F, 0x20, 0x6D, 0x6F, 0x72, 0x65,
            0x20, 0x74, 0x68, 0x61, 0x6E, 0x20, 0x6F, 0x6E, 0x65, 0x20, 0x69,
            0x74, 0x65, 0x72, 0x61, 0x74, 0x69, 0x6F, 0x6E)
        val md = MessageDigest.getInstance("SHA-1")
        md.update(passwordHashHash(password)); md.update(ntResponse)
        md.update(magic1)
        val digest = md.digest()
        val challenge = challengeHash(peerChallenge, authChallenge, username)
        val md2 = MessageDigest.getInstance("SHA-1")
        md2.update(digest); md2.update(challenge); md2.update(magic2)
        return md2.digest().joinToString("") { "%02X".format(it) }
    }
}

/** MPPE master/session keys from MS-CHAPv2 (RFC 3079 section 3). */
class MppeKeys(password: String, ntResponse: ByteArray) {
    private val masterKey: ByteArray
    /** 16-byte master send key (client). Also half of SSTP HLAK. */
    val masterSendKey: ByteArray
    /** 16-byte master receive key (client). Also half of SSTP HLAK. */
    val masterReceiveKey: ByteArray

    init {
        val md = MessageDigest.getInstance("SHA-1")
        md.update(MsChapV2.passwordHashHash(password))
        md.update(ntResponse)
        md.update("This is the MPPE Master Key".toByteArray(Charsets.US_ASCII))
        masterKey = md.digest().copyOf(16)
        // RFC 3079 3.3 calls GetAsymmetricStartKey(master, send, 16,
        // TRUE, TRUE) / (master, receive, 16, FALSE, TRUE); the sample
        // derivations in 3.5 pin down which magic string each uses:
        // send -> Magic3, receive -> Magic2 (verified in unit tests).
        masterSendKey = asymmetricStartKey(MAGIC3, 16)
        masterReceiveKey = asymmetricStartKey(MAGIC2, 16)
    }

    private fun asymmetricStartKey(magic: ByteArray, len: Int): ByteArray {
        val md = MessageDigest.getInstance("SHA-1")
        md.update(masterKey)
        md.update(ByteArray(40))
        md.update(magic)
        md.update(ByteArray(40) { 0xf2.toByte() })
        return md.digest().copyOf(len)
    }

    /** SSTP HLAK (client) = MasterSendKey | MasterReceiveKey. */
    fun hlak(): ByteArray = masterSendKey + masterReceiveKey

    /** Initial transient session key for a direction/key length. */
    fun initialSessionKey(send: Boolean, keyBits: Int): ByteArray {
        val master = if (send) masterSendKey else masterReceiveKey
        val len = if (keyBits == 128) 16 else 8
        return rekey(master.copyOf(len), master.copyOf(len), keyBits)
    }

    companion object {
        private val MAGIC2 = ("On the client side, this is the send key; " +
            "on the server side, it is the receive key.")
            .toByteArray(Charsets.US_ASCII)
        private val MAGIC3 = ("On the client side, this is the receive key; " +
            "on the server side, it is the send key.")
            .toByteArray(Charsets.US_ASCII)

        /** RFC 3078/3079 GetNewKeyFromSHA + strength reduction. */
        fun rekey(initialKey: ByteArray, currentKey: ByteArray,
                  keyBits: Int): ByteArray {
            val len = initialKey.size
            val md = MessageDigest.getInstance("SHA-1")
            md.update(initialKey)
            md.update(ByteArray(40))
            md.update(currentKey)
            md.update(ByteArray(40) { 0xf2.toByte() })
            val out = md.digest().copyOf(len)
            when (keyBits) {
                40 -> { out[0] = 0xd1.toByte(); out[1] = 0x26; out[2] = 0x9e.toByte() }
                56 -> out[0] = 0xd1.toByte()
            }
            return out
        }
    }
}

/**
 * One MPPE direction (RFC 3078). Stateless mode rekeys every packet;
 * stateful rekeys every 256 packets. Coherency count is 12-bit and
 * wraps; the key schedule keeps advancing across wraps, so we track
 * the absolute packet index.
 */
class MppeDirection(
    private val initialKey: ByteArray,
    private val keyBits: Int,
    private val stateless: Boolean,
) {
    private var currentKey: ByteArray = initialKey.copyOf()
    private var packetsDone: Long = 0 // packets already processed

    private fun advanceOne() {
        packetsDone++
        if (stateless || packetsDone % 256L == 0L) {
            currentKey = MppeKeys.rekey(initialKey, currentKey, keyBits)
        }
    }

    /** Encrypt PPP payload (protocol field + data). Returns 2-byte MPPE
     *  header + ciphertext. */
    fun encrypt(payload: ByteArray): ByteArray {
        val count = (packetsDone and 0xfff).toInt()
        val flushed = stateless || packetsDone % 256L == 0L
        val header = (if (flushed) 0x8000 else 0) or 0x1000 or count
        val cipher = Rc4.crypt(currentKey, payload)
        advanceOne()
        return byteArrayOf((header shr 8).toByte(), header.toByte()) + cipher
    }

    /** Decrypt MPPE payload (after the 0x00FD protocol field). */
    fun decrypt(frame: ByteArray): ByteArray? {
        if (frame.size < 3) return null
        val header = ((frame[0].toInt() and 0xff) shl 8) or
            (frame[1].toInt() and 0xff)
        val encrypted = header and 0x1000 != 0
        val count = header and 0x0fff
        if (!encrypted) return frame.copyOfRange(2, frame.size)
        // Duplicate/replayed packet: drop WITHOUT advancing the
        // key schedule (advancing ~4095 steps desyncs the session).
        if (packetsDone > 0 &&
            count == ((packetsDone - 1) and 0xfff).toInt())
            return null
        // Skip lost packets: advance key schedule to this count.
        var guard = 0
        while ((packetsDone and 0xfff).toInt() != count) {
            if (++guard > 4095) return null
            advanceOne()
        }
        val plain = Rc4.crypt(currentKey, frame.copyOfRange(2, frame.size))
        advanceOne()
        return plain
    }
}

object SstpCryptoBinding {
    private val SEED = "SSTP inner method derived CMK"
        .toByteArray(Charsets.US_ASCII)

    /** CMK = first 32 bytes of PRF+(HLAK, seed, 32), HMAC-SHA256,
     *  LEN as little-endian uint16 (MS-SSTP 3.2.5.2.4). */
    fun cmk(hlak: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(hlak, "HmacSHA256"))
        val lenLe = byteArrayOf(32, 0)
        // T1 = HMAC(HLAK, S | LEN | 0x01) — 32 bytes is enough.
        mac.update(SEED); mac.update(lenLe); mac.update(1)
        return mac.doFinal().copyOf(32)
    }

    /** Compound MAC = HMAC-SHA256(CMK, whole 112-byte Call Connected
     *  message with Compound MAC + Padding fields zeroed). */
    fun compoundMac(hlak: ByteArray, callConnected112: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(cmk(hlak), "HmacSHA256"))
        return mac.doFinal(callConnected112)
    }
}
