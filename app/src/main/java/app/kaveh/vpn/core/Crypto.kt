package app.kaveh.vpn.core

import java.math.BigInteger
import java.security.SecureRandom

/**
 * Pure-Kotlin crypto needed for WARP/WireGuard on minSdk 26
 * (platform X25519 KeyAgreement needs API 33).
 * X25519: RFC 7748 Montgomery ladder over BigInteger — not constant
 * time; acceptable here because keys are generated on-device and used
 * for WARP registration/handshake probes, but noted honestly.
 * BLAKE2s: RFC 7693, needed for WireGuard mac1/hash.
 */
object X25519 {
    private val P: BigInteger = BigInteger.TWO.pow(255)
        .subtract(BigInteger.valueOf(19))
    private val A24 = BigInteger.valueOf(121665)

    private fun decodeLE(b: ByteArray): BigInteger {
        val rev = b.reversedArray()
        return BigInteger(1, rev)
    }

    private fun encodeLE(n: BigInteger): ByteArray {
        val out = ByteArray(32)
        var v = n
        for (i in 0 until 32) {
            out[i] = (v and BigInteger.valueOf(0xff)).toByte()
            v = v.shiftRight(8)
        }
        return out
    }

    private fun clamp(k: ByteArray): ByteArray {
        val c = k.copyOf()
        c[0] = (c[0].toInt() and 248).toByte()
        c[31] = (c[31].toInt() and 63).toByte()
        c[31] = (c[31].toInt() or 64).toByte()
        return c
    }

    /** X25519(scalar, u) per RFC 7748 section 5. */
    fun x25519(scalar: ByteArray, u: ByteArray): ByteArray {
        require(scalar.size == 32 && u.size == 32) {
            "X25519 scalar/u must be 32 bytes" }
        val k = decodeLE(clamp(scalar))
        val x1 = decodeLE(u.copyOf().also {
            it[31] = (it[31].toInt() and 0x7f).toByte()
        }).mod(P)
        var x2 = BigInteger.ONE
        var z2 = BigInteger.ZERO
        var x3 = x1
        var z3 = BigInteger.ONE
        var swap = 0
        for (t in 254 downTo 0) {
            val kt = if (k.testBit(t)) 1 else 0
            swap = swap xor kt
            if (swap == 1) {
                var tmp = x2; x2 = x3; x3 = tmp
                tmp = z2; z2 = z3; z3 = tmp
            }
            swap = kt
            val a = (x2 + z2).mod(P)
            val aa = a.multiply(a).mod(P)
            val b = (x2 - z2).mod(P)
            val bb = b.multiply(b).mod(P)
            val e = (aa - bb).mod(P)
            val c = (x3 + z3).mod(P)
            val d = (x3 - z3).mod(P)
            val da = d.multiply(a).mod(P)
            val cb = c.multiply(b).mod(P)
            x3 = (da + cb).mod(P).let { it.multiply(it).mod(P) }
            z3 = x1.multiply((da - cb).mod(P).let {
                it.multiply(it).mod(P) }).mod(P)
            x2 = aa.multiply(bb).mod(P)
            z2 = e.multiply(aa.add(A24.multiply(e))).mod(P)
        }
        if (swap == 1) {
            var tmp = x2; x2 = x3; x3 = tmp
            tmp = z2; z2 = z3; z3 = tmp
        }
        val result = x2.multiply(z2.modPow(P.subtract(BigInteger.TWO), P))
            .mod(P)
        val out = encodeLE(result)
        // Contributory check (RFC 7748 section 6.1): a
        // small-order peer public key forces an all-zero
        // shared secret that anyone can predict. Reject it
        // here, at the primitive, so no caller can forget;
        // WgNoise.dh() maps this to its null-reject path.
        // (publicFromPrivate uses the base point, whose
        // output is never zero for a clamped scalar.)
        require(out.any { it != 0.toByte() }) {
            "X25519 all-zero shared secret (small-order peer key)" }
        return out
    }

    fun generateKeyPair(random: SecureRandom = SecureRandom()):
            Pair<ByteArray, ByteArray> {
        val priv = ByteArray(32).also { random.nextBytes(it) }
        val base = ByteArray(32).also { it[0] = 9 }
        return priv to x25519(priv, base)
    }

    fun publicFromPrivate(priv: ByteArray): ByteArray {
        val base = ByteArray(32).also { it[0] = 9 }
        return x25519(priv, base)
    }
}

object Blake2s {
    private val IV = intArrayOf(
        0x6A09E667, 0xBB67AE85.toInt(), 0x3C6EF372, 0xA54FF53A.toInt(),
        0x510E527F, 0x9B05688C.toInt(), 0x1F83D9AB, 0x5BE0CD19)
    private val SIGMA = arrayOf(
        intArrayOf(0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15),
        intArrayOf(14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3),
        intArrayOf(11,8,12,0,5,2,15,13,10,14,3,6,7,1,9,4),
        intArrayOf(7,9,3,1,13,12,11,14,2,6,5,10,4,0,15,8),
        intArrayOf(9,0,5,7,2,4,10,15,14,1,11,12,6,8,3,13),
        intArrayOf(2,12,6,10,0,11,8,3,4,13,7,5,15,14,1,9),
        intArrayOf(12,5,1,15,14,13,4,10,0,7,6,3,9,2,8,11),
        intArrayOf(13,11,7,14,12,1,3,9,5,0,15,4,8,6,2,10),
        intArrayOf(6,15,14,9,11,3,0,8,12,2,13,7,1,4,10,5),
        intArrayOf(10,2,8,4,7,6,1,5,15,11,9,14,3,12,13,0))

    fun hash(data: ByteArray, key: ByteArray = ByteArray(0),
             outLen: Int = 32): ByteArray {
        val h = IV.copyOf()
        h[0] = h[0] xor 0x01010000 xor (key.size shl 8) xor outLen
        val blocks = mutableListOf<ByteArray>()
        if (key.isNotEmpty()) blocks += key.copyOf(64)
        var off = 0
        if (data.isEmpty() && key.isEmpty()) blocks += ByteArray(64)
        while (off < data.size) {
            val take = minOf(64, data.size - off)
            // last block handling: keep final <=64 chunk as last block
            if (data.size - off <= 64) {
                blocks += data.copyOfRange(off, data.size).copyOf(64)
                off = data.size
            } else {
                blocks += data.copyOfRange(off, off + take)
                off += take
            }
        }
        var counter = 0L
        blocks.forEachIndexed { i, block ->
            val isLast = i == blocks.lastIndex
            val blockLen = when {
                isLast && data.isNotEmpty() ->
                    if (data.size % 64 == 0) 64 else data.size % 64
                isLast -> 0
                else -> 64
            }
            counter += if (i == 0 && key.isNotEmpty()) 64 else blockLen
            compress(h, block, counter, isLast)
        }
        val out = ByteArray(32)
        for (i in 0 until 8) {
            out[i * 4] = h[i].toByte()
            out[i * 4 + 1] = (h[i] ushr 8).toByte()
            out[i * 4 + 2] = (h[i] ushr 16).toByte()
            out[i * 4 + 3] = (h[i] ushr 24).toByte()
        }
        return out.copyOf(outLen)
    }

    private fun compress(h: IntArray, block: ByteArray, counter: Long,
                         last: Boolean) {
        val m = IntArray(16) { i ->
            (block[i * 4].toInt() and 0xff) or
                ((block[i * 4 + 1].toInt() and 0xff) shl 8) or
                ((block[i * 4 + 2].toInt() and 0xff) shl 16) or
                ((block[i * 4 + 3].toInt() and 0xff) shl 24)
        }
        val v = IntArray(16)
        for (i in 0 until 8) { v[i] = h[i]; v[i + 8] = IV[i] }
        v[12] = v[12] xor (counter and 0xffffffffL).toInt()
        v[13] = v[13] xor (counter ushr 32).toInt()
        if (last) v[14] = v[14].inv()
        fun rotr(x: Int, n: Int) = (x ushr n) or (x shl (32 - n))
        fun g(a: Int, b: Int, c: Int, d: Int, x: Int, y: Int) {
            v[a] = v[a] + v[b] + x; v[d] = rotr(v[d] xor v[a], 16)
            v[c] = v[c] + v[d];     v[b] = rotr(v[b] xor v[c], 12)
            v[a] = v[a] + v[b] + y; v[d] = rotr(v[d] xor v[a], 8)
            v[c] = v[c] + v[d];     v[b] = rotr(v[b] xor v[c], 7)
        }
        for (round in 0 until 10) {
            val s = SIGMA[round]
            g(0,4,8,12,m[s[0]],m[s[1]]); g(1,5,9,13,m[s[2]],m[s[3]])
            g(2,6,10,14,m[s[4]],m[s[5]]); g(3,7,11,15,m[s[6]],m[s[7]])
            g(0,5,10,15,m[s[8]],m[s[9]]); g(1,6,11,12,m[s[10]],m[s[11]])
            g(2,7,8,13,m[s[12]],m[s[13]]); g(3,4,9,14,m[s[14]],m[s[15]])
        }
        for (i in 0 until 8) h[i] = h[i] xor v[i] xor v[i + 8]
    }
}

/**
 * ChaCha20-Poly1305 AEAD (WireGuard Noise), pure Kotlin.
 * JCA "ChaCha20-Poly1305" Cipher needs API 28; minSdk is 26, so
 * the platform cipher crashed WARP/WG probes on Android 8/8.1.
 * RFC 8439; verified against the RFC test vector in unit tests.
 */
object ChaChaPoly {
    // Platform ChaCha20-Poly1305 (API 28+, BoringSSL-backed on
    // Android) is far faster and lighter on battery than the
    // pure-Kotlin path below, which stays as the API 26/27
    // fallback. Detected once; Cipher is not thread-safe, so
    // one instance per thread, re-initialised per packet.
    private val platformCipher: ThreadLocal<javax.crypto.Cipher?> =
        ThreadLocal()
    @Volatile private var platformChecked = false
    @Volatile private var platformAvailable = false

    private fun cipherOrNull(): javax.crypto.Cipher? {
        if (!platformChecked) {
            platformAvailable = try {
                javax.crypto.Cipher.getInstance("ChaCha20-Poly1305")
                true
            } catch (e: Exception) { false }
            platformChecked = true
        }
        if (!platformAvailable) return null
        var c = platformCipher.get()
        if (c == null) {
            c = try {
                javax.crypto.Cipher.getInstance("ChaCha20-Poly1305")
            } catch (e: Exception) { null }
            platformCipher.set(c)
        }
        return c
    }

    private fun platformCrypt(encrypt: Boolean, key: ByteArray,
                              nonce: ByteArray, aad: ByteArray,
                              data: ByteArray): ByteArray? {
        val cipher = cipherOrNull() ?: return null
        return try {
            cipher.init(
                if (encrypt) javax.crypto.Cipher.ENCRYPT_MODE
                else javax.crypto.Cipher.DECRYPT_MODE,
                javax.crypto.spec.SecretKeySpec(key, "ChaCha20"),
                javax.crypto.spec.IvParameterSpec(nonce))
            if (aad.isNotEmpty()) cipher.updateAAD(aad)
            cipher.doFinal(data)
        } catch (e: Exception) {
            // Tag mismatch on decrypt must stay null; any other
            // platform failure falls back to the pure path by
            // rethrowing as a marker the caller distinguishes.
            if (!encrypt &&
                e is javax.crypto.AEADBadTagException)
                throw e
            null
        }
    }

    fun encrypt(key: ByteArray, nonceCounter: Long, aad: ByteArray,
                plain: ByteArray): ByteArray {
        require(key.size == 32) { "ChaChaPoly key must be 32 bytes" }
        val nonce = ByteArray(12)
        for (i in 0 until 8) nonce[4 + i] =
            (nonceCounter ushr (8 * i)).toByte()
        platformCrypt(true, key, nonce, aad, plain)?.let { return it }
        val polyKey = chachaBlock(key, nonce, 0).copyOf(32)
        val cipher = chachaXor(key, nonce, 1, plain)
        val macData = aad + pad16(aad.size) + cipher +
            pad16(cipher.size) + le64(aad.size.toLong()) +
            le64(cipher.size.toLong())
        return cipher + poly1305Mac(polyKey, macData)
    }

    /** Raw ChaCha20 keystream XOR (AmneziaWG header protection). */
    fun keystream(key: ByteArray, nonce12: ByteArray,
                  data: ByteArray): ByteArray {
        require(key.size == 32 && nonce12.size == 12)
        return chachaXor(key, nonce12, 0, data)
    }

    /** AEAD decrypt; null on tag mismatch (never partial data). */
    fun decrypt(key: ByteArray, nonceCounter: Long, aad: ByteArray,
                cipherAndTag: ByteArray): ByteArray? {
        require(key.size == 32) { "ChaChaPoly key must be 32 bytes" }
        if (cipherAndTag.size < 16) return null
        val nonce = ByteArray(12)
        for (i in 0 until 8) nonce[4 + i] =
            (nonceCounter ushr (8 * i)).toByte()
        return decryptWithNonce(key, nonce, aad, cipherAndTag)
    }

    /** XChaCha20-Poly1305 decrypt (24-byte nonce); WireGuard
     *  cookie replies use it. Null on tag mismatch. */
    fun xDecrypt(key: ByteArray, nonce24: ByteArray, aad: ByteArray,
                 cipherAndTag: ByteArray): ByteArray? {
        require(key.size == 32 && nonce24.size == 24)
        if (cipherAndTag.size < 16) return null
        val subKey = hChaCha20(key, nonce24.copyOf(16))
        val nonce = ByteArray(12)
        nonce24.copyOfRange(16, 24).copyInto(nonce, 4)
        return decryptWithNonce(subKey, nonce, aad, cipherAndTag)
    }

    private fun decryptWithNonce(key: ByteArray, nonce: ByteArray,
                                 aad: ByteArray,
                                 cipherAndTag: ByteArray): ByteArray? {
        try {
            platformCrypt(false, key, nonce, aad, cipherAndTag)
                ?.let { return it }
        } catch (e: javax.crypto.AEADBadTagException) {
            return null
        }
        val cipher = cipherAndTag.copyOf(cipherAndTag.size - 16)
        val tag = cipherAndTag.copyOfRange(
            cipherAndTag.size - 16, cipherAndTag.size)
        val polyKey = chachaBlock(key, nonce, 0).copyOf(32)
        val macData = aad + pad16(aad.size) + cipher +
            pad16(cipher.size) + le64(aad.size.toLong()) +
            le64(cipher.size.toLong())
        val expected = poly1305Mac(polyKey, macData)
        var diff = 0
        for (i in 0 until 16)
            diff = diff or (expected[i].toInt() xor tag[i].toInt())
        if (diff != 0) return null
        return chachaXor(key, nonce, 1, cipher)
    }

    /** HChaCha20 (draft-arciszewski-xchacha): ChaCha core without
     *  the final add, outputs state words 0-3 and 12-15. */
    internal fun hChaCha20(key: ByteArray, nonce16: ByteArray):
            ByteArray {
        val consts = "expand 32-byte k".toByteArray(Charsets.US_ASCII)
        val st = IntArray(16)
        for (i in 0 until 4) st[i] = le32(consts, i * 4)
        for (i in 0 until 8) st[4 + i] = le32(key, i * 4)
        for (i in 0 until 4) st[12 + i] = le32(nonce16, i * 4)
        fun rot(v: Int, n: Int) = (v shl n) or (v ushr (32 - n))
        fun qr(a: Int, b: Int, c: Int, d: Int) {
            st[a] += st[b]; st[d] = rot(st[d] xor st[a], 16)
            st[c] += st[d]; st[b] = rot(st[b] xor st[c], 12)
            st[a] += st[b]; st[d] = rot(st[d] xor st[a], 8)
            st[c] += st[d]; st[b] = rot(st[b] xor st[c], 7)
        }
        repeat(10) {
            qr(0, 4, 8, 12); qr(1, 5, 9, 13)
            qr(2, 6, 10, 14); qr(3, 7, 11, 15)
            qr(0, 5, 10, 15); qr(1, 6, 11, 12)
            qr(2, 7, 8, 13); qr(3, 4, 9, 14)
        }
        val out = ByteArray(32)
        val words = intArrayOf(0, 1, 2, 3, 12, 13, 14, 15)
        for ((j, w) in words.withIndex())
            for (i in 0 until 4)
                out[j * 4 + i] = (st[w] ushr (8 * i)).toByte()
        return out
    }

    private fun pad16(n: Int): ByteArray =
        if (n % 16 == 0) ByteArray(0) else ByteArray(16 - n % 16)

    private fun le64(v: Long): ByteArray =
        ByteArray(8) { (v ushr (8 * it)).toByte() }

    private fun le32(b: ByteArray, off: Int): Int =
        (b[off].toInt() and 0xff) or
            ((b[off + 1].toInt() and 0xff) shl 8) or
            ((b[off + 2].toInt() and 0xff) shl 16) or
            ((b[off + 3].toInt() and 0xff) shl 24)

    private fun chachaBlock(key: ByteArray, nonce: ByteArray,
                            counter: Int): ByteArray {
        val consts = "expand 32-byte k".toByteArray(Charsets.US_ASCII)
        val st = IntArray(16)
        for (i in 0 until 4) st[i] = le32(consts, i * 4)
        for (i in 0 until 8) st[4 + i] = le32(key, i * 4)
        st[12] = counter
        for (i in 0 until 3) st[13 + i] = le32(nonce, i * 4)
        val w = st.copyOf()
        fun rot(v: Int, n: Int) = (v shl n) or (v ushr (32 - n))
        fun qr(a: Int, b: Int, c: Int, d: Int) {
            w[a] += w[b]; w[d] = rot(w[d] xor w[a], 16)
            w[c] += w[d]; w[b] = rot(w[b] xor w[c], 12)
            w[a] += w[b]; w[d] = rot(w[d] xor w[a], 8)
            w[c] += w[d]; w[b] = rot(w[b] xor w[c], 7)
        }
        repeat(10) {
            qr(0, 4, 8, 12); qr(1, 5, 9, 13)
            qr(2, 6, 10, 14); qr(3, 7, 11, 15)
            qr(0, 5, 10, 15); qr(1, 6, 11, 12)
            qr(2, 7, 8, 13); qr(3, 4, 9, 14)
        }
        val out = ByteArray(64)
        for (i in 0 until 16) {
            val v = w[i] + st[i]
            for (j in 0 until 4) out[i * 4 + j] =
                (v ushr (8 * j)).toByte()
        }
        return out
    }

    private fun chachaXor(key: ByteArray, nonce: ByteArray,
                          startCounter: Int,
                          data: ByteArray): ByteArray {
        val out = ByteArray(data.size)
        var counter = startCounter
        var off = 0
        while (off < data.size) {
            val block = chachaBlock(key, nonce, counter++)
            val take = minOf(64, data.size - off)
            for (i in 0 until take)
                out[off + i] = (data[off + i].toInt() xor
                    block[i].toInt()).toByte()
            off += take
        }
        return out
    }

    /**
     * Poly1305 one-time MAC (RFC 8439 section 2.5), 26-bit limb
     * arithmetic. The BigInteger version below cost ~80 modular
     * multiplications per 1280-byte packet and was the AmneziaWG
     * engine's main software bottleneck on the fallback path;
     * it stays as the test reference.
     */
    internal fun poly1305Mac(key: ByteArray, msg: ByteArray): ByteArray {
        require(key.size == 32)
        fun load32(b: ByteArray, off: Int): Long =
            (b[off].toLong() and 0xff) or
                ((b[off + 1].toLong() and 0xff) shl 8) or
                ((b[off + 2].toLong() and 0xff) shl 16) or
                ((b[off + 3].toLong() and 0xff) shl 24)
        // r clamped, split into 26-bit limbs.
        val t0 = load32(key, 0); val t1 = load32(key, 4)
        val t2 = load32(key, 8); val t3 = load32(key, 12)
        val r0 = t0 and 0x3ffffff
        val r1 = ((t0 ushr 26) or (t1 shl 6)) and 0x3ffff03
        val r2 = ((t1 ushr 20) or (t2 shl 12)) and 0x3ffc0ff
        val r3 = ((t2 ushr 14) or (t3 shl 18)) and 0x3f03fff
        val r4 = (t3 ushr 8) and 0x00fffff
        val s1 = r1 * 5; val s2 = r2 * 5
        val s3 = r3 * 5; val s4 = r4 * 5
        var h0 = 0L; var h1 = 0L; var h2 = 0L
        var h3 = 0L; var h4 = 0L
        var off = 0
        val block = ByteArray(16)
        while (off < msg.size) {
            val take = minOf(16, msg.size - off)
            block.fill(0)
            msg.copyInto(block, 0, off, off + take)
            // Append the 1 byte after the block (2^(8*take)).
            val hibit = if (take == 16) (1L shl 24) else {
                block[take] = 1
                0L
            }
            h0 += load32(block, 0) and 0x3ffffff
            h1 += ((load32(block, 0) ushr 26) or
                (load32(block, 4) shl 6)) and 0x3ffffff
            h2 += ((load32(block, 4) ushr 20) or
                (load32(block, 8) shl 12)) and 0x3ffffff
            h3 += ((load32(block, 8) ushr 14) or
                (load32(block, 12) shl 18)) and 0x3ffffff
            h4 += (load32(block, 12) ushr 8) or hibit
            // h *= r (mod 2^130 - 5)
            val d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1
            var d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2
            var d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3
            var d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4
            var d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0
            var c = d0 ushr 26
            h0 = d0 and 0x3ffffff
            d1 += c; c = d1 ushr 26; h1 = d1 and 0x3ffffff
            d2 += c; c = d2 ushr 26; h2 = d2 and 0x3ffffff
            d3 += c; c = d3 ushr 26; h3 = d3 and 0x3ffffff
            d4 += c; c = d4 ushr 26; h4 = d4 and 0x3ffffff
            h0 += c * 5; c = h0 ushr 26; h0 = h0 and 0x3ffffff
            h1 += c
            off += take
        }
        // Full carry propagation.
        var c = h1 ushr 26; h1 = h1 and 0x3ffffff
        h2 += c; c = h2 ushr 26; h2 = h2 and 0x3ffffff
        h3 += c; c = h3 ushr 26; h3 = h3 and 0x3ffffff
        h4 += c; c = h4 ushr 26; h4 = h4 and 0x3ffffff
        h0 += c * 5; c = h0 ushr 26; h0 = h0 and 0x3ffffff
        h1 += c
        // Compute h + -p, select h if h < p else h - p.
        var g0 = h0 + 5; c = g0 ushr 26; g0 = g0 and 0x3ffffff
        var g1 = h1 + c; c = g1 ushr 26; g1 = g1 and 0x3ffffff
        var g2 = h2 + c; c = g2 ushr 26; g2 = g2 and 0x3ffffff
        var g3 = h3 + c; c = g3 ushr 26; g3 = g3 and 0x3ffffff
        val g4 = h4 + c - (1L shl 26)
        // mask = 0 if h < p (g4 negative), all-ones otherwise.
        val mask = (g4 ushr 63) - 1  // -1 if g4>=0, 0 if g4<0
        val nmask = mask.inv()
        h0 = (h0 and nmask) or (g0 and mask)
        h1 = (h1 and nmask) or (g1 and mask)
        h2 = (h2 and nmask) or (g2 and mask)
        h3 = (h3 and nmask) or (g3 and mask)
        h4 = (h4 and nmask) or ((g4 + (1L shl 26)) and mask)
        // Serialize h mod 2^128, add s (key[16..32]).
        val f0 = h0 or (h1 shl 26)
        val f1 = (h1 ushr 6) or (h2 shl 20)
        val f2 = (h2 ushr 12) or (h3 shl 14)
        val f3 = (h3 ushr 18) or (h4 shl 8)
        var acc = (f0 and 0xffffffff) + load32(key, 16)
        val out = ByteArray(16)
        fun store(idx: Int, v: Long) {
            for (i in 0 until 4)
                out[idx + i] = (v ushr (8 * i)).toByte()
        }
        store(0, acc); acc = (acc ushr 32) +
            (f1 and 0xffffffff) + load32(key, 20)
        store(4, acc); acc = (acc ushr 32) +
            (f2 and 0xffffffff) + load32(key, 24)
        store(8, acc); acc = (acc ushr 32) +
            (f3 and 0xffffffff) + load32(key, 28)
        store(12, acc)
        return out
    }

    /** BigInteger reference, kept for cross-checking in tests. */
    internal fun poly1305MacReference(key: ByteArray,
                                      msg: ByteArray): ByteArray {
        require(key.size == 32)
        val p = java.math.BigInteger.ONE.shiftLeft(130)
            .subtract(java.math.BigInteger.valueOf(5))
        fun leNum(b: ByteArray, off: Int, len: Int):
                java.math.BigInteger {
            var v = java.math.BigInteger.ZERO
            for (i in len - 1 downTo 0)
                v = v.shiftLeft(8).or(java.math.BigInteger.valueOf(
                    (b[off + i].toInt() and 0xff).toLong()))
            return v
        }
        var r = leNum(key, 0, 16)
        // clamp r
        r = r.and(java.math.BigInteger("0ffffffc0ffffffc0ffffffc0fffffff", 16))
        val s = leNum(key, 16, 16)
        var acc = java.math.BigInteger.ZERO
        var off = 0
        while (off < msg.size) {
            val take = minOf(16, msg.size - off)
            val n = leNum(msg, off, take)
                .add(java.math.BigInteger.ONE.shiftLeft(8 * take))
            acc = acc.add(n).multiply(r).mod(p)
            off += take
        }
        val tag = acc.add(s)
        val out = ByteArray(16)
        var v = tag
        for (i in 0 until 16) {
            out[i] = v.and(java.math.BigInteger.valueOf(0xff)).toByte()
            v = v.shiftRight(8)
        }
        return out
    }
}
