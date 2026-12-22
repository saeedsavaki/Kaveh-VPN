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
 *
 * AAD context binding: new ciphertexts are bound to a store
 * context (e.g. [CONFIGS_CONTEXT]) so a blob copied from one
 * store into another does not decrypt there. Decrypt falls
 * back to the pre-AAD legacy form (no AAD) so existing
 * ciphertexts keep working; they gain AAD on next write.
 */
object SecureBox {
    const val PREFIX = "KAVEH1:"
    const val DEFAULT_CONTEXT = "kaveh-generic-v1"
    const val CONFIGS_CONTEXT = "kaveh-configs-v1"
    private const val IV_BYTES = 12
    private const val TAG_BITS = 128

    fun isEncrypted(text: String): Boolean = text.startsWith(PREFIX)

    fun encrypt(plain: ByteArray, key: ByteArray,
                random: SecureRandom = SecureRandom(),
                context: String = DEFAULT_CONTEXT): String {
        require(key.size == 32) { "SecureBox key must be 32 bytes" }
        val iv = ByteArray(IV_BYTES).also { random.nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE,
            SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_BITS, iv))
        if (context.isNotEmpty())
            cipher.updateAAD(context.toByteArray(Charsets.UTF_8))
        val ct = cipher.doFinal(plain)
        return PREFIX + Base64.getEncoder().encodeToString(iv + ct)
    }

    /** Null on wrong key/context / tampered / malformed input.
     *  Tries [context] AAD first, then legacy no-AAD. */
    fun decrypt(text: String, key: ByteArray,
                context: String = DEFAULT_CONTEXT): ByteArray? {
        if (!isEncrypted(text) || key.size != 32) return null
        val raw = try {
            Base64.getDecoder()
                .decode(text.removePrefix(PREFIX).trim())
        } catch (e: Exception) { return null }
        if (raw.size <= IV_BYTES) return null
        val iv = raw.copyOf(IV_BYTES)
        val ct = raw.copyOfRange(IV_BYTES, raw.size)
        fun attempt(aad: String?): ByteArray? = try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE,
                SecretKeySpec(key, "AES"),
                GCMParameterSpec(TAG_BITS, iv))
            if (!aad.isNullOrEmpty())
                cipher.updateAAD(aad.toByteArray(Charsets.UTF_8))
            cipher.doFinal(ct)
        } catch (e: Exception) { null }
        return attempt(context) ?: attempt(null)
    }

    fun encryptText(plain: String, key: ByteArray,
                    context: String = DEFAULT_CONTEXT): String =
        encrypt(plain.toByteArray(Charsets.UTF_8), key,
            context = context)

    /** Decrypt, or return legacy plaintext unchanged; null only
     *  when the value claims to be encrypted but cannot be read
     *  (key lost/tampered) — caller must not silently use it. */
    fun decryptTextOrLegacy(text: String, key: ByteArray,
                            context: String = DEFAULT_CONTEXT):
            String? =
        if (!isEncrypted(text)) text
        else decrypt(text, key, context)?.toString(Charsets.UTF_8)
}
