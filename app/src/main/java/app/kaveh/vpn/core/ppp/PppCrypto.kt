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
        val out = ByteArray(data.size)
        cryptInto(key, data, 0, data.size,
            IntArray(256), out, 0)
        return out
    }

    /** [crypt] into a caller-owned output at [outOff],
     *  reusing [scratch] (256 ints) as the S-box instead of
     *  allocating one per packet. The scratch is fully
     *  reinitialized here, so reuse across keys/packets is
     *  exact; the caller must serialize use of one scratch
     *  (MppeDirection encrypt/decrypt are @Synchronized). */
    internal fun cryptInto(key: ByteArray, data: ByteArray,
                           dataOff: Int, dataLen: Int,
                           scratch: IntArray,
                           out: ByteArray, outOff: Int) {
        require(key.isNotEmpty()) { "RC4 key must not be empty" }
        require(scratch.size >= 256) { "RC4 scratch too small" }
        val s = scratch
        for (i in 0..255) s[i] = i
        var j = 0
        for (i in 0..255) {
            j = (j + s[i] + (key[i % key.size].toInt() and 0xff)) and 0xff
            val t = s[i]; s[i] = s[j]; s[j] = t
        }
        var a = 0; var b = 0
        for (n in 0 until dataLen) {
            a = (a + 1) and 0xff
            b = (b + s[a]) and 0xff
            val t = s[a]; s[a] = s[b]; s[b] = t
            out[outOff + n] = (data[dataOff + n].toInt() xor
                s[(s[a] + s[b]) and 0xff]).toByte()
        }
    }
}

/** RC4 with persistent state across packets (MPPE
 *  stateful mode, RFC 3078: the RC4 state is NOT reset
 *  per packet; only a rekey/flush reinitializes it). */
class Rc4State(key: ByteArray) {
    private val s = IntArray(256) { it }
    private var a = 0
    private var b = 0

    init {
        require(key.isNotEmpty()) { "RC4 key must not be empty" }
        var j = 0
        for (i in 0..255) {
            j = (j + s[i] + (key[i % key.size].toInt()
                and 0xff)) and 0xff
            val t = s[i]; s[i] = s[j]; s[j] = t
        }
    }

    fun crypt(data: ByteArray): ByteArray {
        val out = ByteArray(data.size)
        cryptInto(data, 0, data.size, out, 0)
        return out
    }

    /** [crypt] from a slice into a caller-owned output:
     *  no input copy, no output allocation. */
    internal fun cryptInto(data: ByteArray, dataOff: Int,
                           dataLen: Int, out: ByteArray,
                           outOff: Int) {
        for (n in 0 until dataLen) {
            a = (a + 1) and 0xff
            b = (b + s[a]) and 0xff
            val t = s[a]; s[a] = s[b]; s[b] = t
            out[outOff + n] = (data[dataOff + n].toInt() xor
                s[(s[a] + s[b]) and 0xff]).toByte()
        }
    }
}

object MsChapV2 {
    fun ntPasswordHash(password: String): ByteArray =
        Md4.digest(password.toByteArray(Charsets.UTF_16LE))

    fun passwordHashHash(password: String): ByteArray =
        Md4.digest(ntPasswordHash(password))

    /** Username as it enters the MS-CHAPv2 hashes: RFC 2759
     *  hashes the bare user name, WITHOUT the DOMAIN\ prefix.
     *  The full DOMAIN\user still goes in the Response name
     *  field; hashing it whole made every domain login fail
     *  with a wrong NT response. */
    internal fun hashUsername(username: String): String =
        username.substringAfterLast('\\')

    /** RFC 2759 ChallengeHash: SHA1(peer|auth|username)[0..8],
     *  username without any DOMAIN\ prefix. */
    fun challengeHash(peerChallenge: ByteArray, authChallenge: ByteArray,
                      username: String): ByteArray {
        val md = MessageDigest.getInstance("SHA-1")
        md.update(peerChallenge); md.update(authChallenge)
        md.update(hashUsername(username).toByteArray(Charsets.UTF_8))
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
        // We are the CLIENT. RFC 3079 GetAsymmetricStartKey:
        // IsSend+!IsServer -> Magic2, !IsSend+!IsServer ->
        // Magic3 (the magic strings say so themselves:
        // Magic2 = "client side send", Magic3 = "client side
        // receive"). The RFC 3.3/3.5 sample calls pass
        // IsServer=TRUE, so its "SendStartKey" (8b7cdc14...)
        // is the SERVER's send key = our RECEIVE key. This
        // code used to copy the sample's assignment verbatim,
        // swapping both MPPE directions and the SSTP HLAK
        // halves: a real server decrypts our MPPE with the
        // Magic2 key and verifies crypto binding against
        // clientSend|clientReceive, so both failed.
        masterSendKey = asymmetricStartKey(MAGIC2, 16)
        masterReceiveKey = asymmetricStartKey(MAGIC3, 16)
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
    /** Stateful mode only: RC4 state persists across
     *  packets until the next flush/rekey. Resetting it
     *  per packet (the old code) both blackholed stateful
     *  peers after packet 1 and reused the same keystream
     *  under the same key for up to 256 packets. */
    private var rc4State: Rc4State? = null
    /** Reused stateless-RC4 S-box. Safe: encrypt/decrypt
     *  are @Synchronized on this direction, and a direction
     *  only ever runs one way. */
    private val rc4Scratch = IntArray(256)
    /** Stateful decrypt desync after packet loss: drop
     *  until the next flushed (A-bit) packet resyncs. */
    private var statefulDesynced = false
    /** CCP Reset-Request received: next packet flushes
     *  (RFC 3078 8.2) — RC4 re-inits with the CURRENT
     *  session key, coherency count keeps advancing.
     *  Resetting to the initial key/count (old code)
     *  replayed keystream and the peer dropped all. */
    private var pendingFlush = false

    @Synchronized
    fun flushForReset() {
        pendingFlush = true
        rc4State = null
    }

    private fun advanceOne() {
        packetsDone++
        if (stateless || packetsDone % 256L == 0L) {
            currentKey = MppeKeys.rekey(initialKey, currentKey, keyBits)
        }
    }

    /** Encrypt PPP payload (protocol field + data). Returns 2-byte MPPE
     *  header + ciphertext. Synchronized: TUN pump and control
     *  threads can both send; two racing encrypts would reuse
     *  a coherency count (and RC4 key) for two packets. */
    @Synchronized
    fun encrypt(payload: ByteArray): ByteArray {
        val count = (packetsDone and 0xfff).toInt()
        val flushed = stateless ||
            packetsDone % 256L == 0L || pendingFlush
        pendingFlush = false
        val header = (if (flushed) 0x8000 else 0) or 0x1000 or count
        // One allocation: header + ciphertext in place.
        val out = ByteArray(2 + payload.size)
        out[0] = (header shr 8).toByte()
        out[1] = header.toByte()
        if (stateless) {
            Rc4.cryptInto(currentKey, payload, 0,
                payload.size, rc4Scratch, out, 2)
        } else {
            if (flushed || rc4State == null)
                rc4State = Rc4State(currentKey)
            rc4State!!.cryptInto(payload, 0, payload.size,
                out, 2)
        }
        advanceOne()
        return out
    }

    /** Decrypt MPPE payload (after the 0x00FD protocol field). */
    @Synchronized
    fun decrypt(frame: ByteArray): ByteArray? {
        if (frame.size < 3) return null
        val header = ((frame[0].toInt() and 0xff) shl 8) or
            (frame[1].toInt() and 0xff)
        val encrypted = header and 0x1000 != 0
        val count = header and 0x0fff
        // Sequence validation FIRST, for encrypted and clear
        // (C=0) packets alike: the coherency count advances on
        // EVERY MPPE packet the peer sends, encrypted or not.
        // A count behind the expected one is a duplicate/replay
        // (however old): drop it WITHOUT advancing the key
        // schedule — the old code only recognised the single
        // previous count, so an older duplicate made the skip
        // loop advance ~4090 steps and desynced the session
        // permanently. Forward jumps are packet loss: skip the
        // key schedule ahead to this count (bounded to half the
        // 12-bit space; beyond that old-vs-lost is ambiguous).
        val flushedBit = header and 0x8000 != 0
        val expected = (packetsDone and 0xfff).toInt()
        val forward = (count - expected) and 0xfff
        if (forward > 0x7ff) return null
        // Any forward jump in stateful mode desyncs the
        // RC4 state, whatever the C bit of THIS packet:
        // loss followed by a clear (C=0) packet used to
        // leave statefulDesynced unset, so the next
        // encrypted packet decrypted with a stale RC4
        // state and garbage was delivered as plaintext.
        // The clear packet itself is still deliverable
        // (its payload needs no keystream); only the
        // encrypted stream is desynced until a flush.
        if (!stateless && forward > 0 && !flushedBit)
            statefulDesynced = true
        if (!stateless && encrypted && !flushedBit &&
            (forward > 0 || statefulDesynced)) {
            // Packet loss in stateful mode: the RC4 state
            // can never resync mid-cycle. Drop this and
            // every following packet until a flushed
            // (A-bit) packet arrives; advance the key
            // schedule past this packet so the flush
            // boundary math stays aligned.
            statefulDesynced = true
            repeat(forward + 1) { advanceOne() }
            return null
        }
        repeat(forward) { advanceOne() }
        if (!encrypted) {
            // C=0: payload is clear, but the packet still
            // consumed a coherency count (and a rekey step in
            // stateless mode) on the sender. Advance ours too,
            // or every following packet is off by one rekey.
            // Stateful flush boundary on a clear packet: the
            // sender reinitialized RC4 with the new key and
            // consumed no keystream, so mirror that state.
            if (!stateless && flushedBit) {
                rc4State = Rc4State(currentKey)
                statefulDesynced = false
            }
            advanceOne()
            return frame.copyOfRange(2, frame.size)
        }
        val plain = ByteArray(frame.size - 2)
        if (stateless) {
            Rc4.cryptInto(currentKey, frame, 2,
                frame.size - 2, rc4Scratch, plain, 0)
        } else {
            // A flushed packet (or the first) reinitializes
            // RC4 with the current key and resyncs after
            // loss; otherwise the state continues.
            if (flushedBit || rc4State == null ||
                statefulDesynced) {
                rc4State = Rc4State(currentKey)
                statefulDesynced = false
            }
            rc4State!!.cryptInto(frame, 2,
                frame.size - 2, plain, 0)
        }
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
