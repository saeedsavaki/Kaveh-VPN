package app.kaveh.vpn.core

import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * AES-256-GCM box for credentials at rest (config file, provider
 * accounts). Pure JCA so the crypto is unit-tested on the JVM;
 * the key itself lives in the Android Keystore (service layer),
 * never in a file. Format: "KAVEH1:" + base64(iv || ciphertext).
 * Legacy plaintext (pre-encryption installs) is detected by the
 * missing prefix and migrated on next write.
 */
object SecureBox {
    const val PREFIX = "KAVEH1:"
    private const val IV_BYTES = 12
    private const val TAG_BITS = 128

    fun isEncrypted(text: String): Boolean = text.startsWith(PREFIX)

    fun encrypt(plain: ByteArray, key: ByteArray,
                random: SecureRandom = SecureRandom()): String {
        require(key.size == 32) { "SecureBox key must be 32 bytes" }
        val iv = ByteArray(IV_BYTES).also { random.nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE,
            SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_BITS, iv))
        val ct = cipher.doFinal(plain)
        return PREFIX + Base64.getEncoder().encodeToString(iv + ct)
    }

    /** Null on wrong key / tampered / malformed input. */
    fun decrypt(text: String, key: ByteArray): ByteArray? {
        if (!isEncrypted(text) || key.size != 32) return null
        return try {
            val raw = Base64.getDecoder()
                .decode(text.removePrefix(PREFIX).trim())
            if (raw.size <= IV_BYTES) return null
            val iv = raw.copyOf(IV_BYTES)
            val ct = raw.copyOfRange(IV_BYTES, raw.size)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE,
                SecretKeySpec(key, "AES"),
                GCMParameterSpec(TAG_BITS, iv))
            cipher.doFinal(ct)
        } catch (e: Exception) { null }
    }

    fun encryptText(plain: String, key: ByteArray): String =
        encrypt(plain.toByteArray(Charsets.UTF_8), key)

    /** Decrypt, or return legacy plaintext unchanged; null only
     *  when the value claims to be encrypted but cannot be read
     *  (key lost/tampered) — caller must not silently use it. */
    fun decryptTextOrLegacy(text: String, key: ByteArray): String? =
        if (!isEncrypted(text)) text
        else decrypt(text, key)?.toString(Charsets.UTF_8)
}
