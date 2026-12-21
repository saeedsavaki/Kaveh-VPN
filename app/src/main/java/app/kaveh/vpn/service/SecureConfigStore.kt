package app.kaveh.vpn.service

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import app.kaveh.vpn.core.ConfigStore
import app.kaveh.vpn.core.SecureBox
import app.kaveh.vpn.core.ServerConfig
import java.io.File
import java.security.KeyStore
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

/**
 * Configs + provider accounts at rest, AES-256-GCM encrypted
 * with a non-exportable Android-Keystore key, same KAVEH1 wire
 * format as core SecureBox (whose crypto is JVM-unit-tested).
 * Legacy plaintext is read once and rewritten encrypted on the
 * next save. If the keystore key is lost (e.g. lock-screen
 * reset invalidating keys), encrypted data is unreadable and
 * readConfigs returns empty rather than crashing.
 */
object SecureConfigStore {
    private const val ALIAS = "kaveh-data-key"
    private const val IV_BYTES = 12

    private fun keystoreKey(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getEntry(ALIAS, null) as? KeyStore.SecretKeyEntry)
            ?.let { return it.secretKey }
        val gen = KeyGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        gen.init(KeyGenParameterSpec.Builder(
            ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or
                KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build())
        return gen.generateKey()
    }

    /** Encrypt text to KAVEH1 format via the keystore key. */
    fun encryptText(plain: String): String {
        val cipher = javax.crypto.Cipher
            .getInstance("AES/GCM/NoPadding")
        cipher.init(javax.crypto.Cipher.ENCRYPT_MODE, keystoreKey())
        val iv = cipher.iv
        val ct = cipher.doFinal(plain.toByteArray(Charsets.UTF_8))
        return SecureBox.PREFIX + java.util.Base64.getEncoder()
            .encodeToString(iv + ct)
    }

    /** Decrypt KAVEH1 text; legacy plaintext passes through;
     *  null = encrypted but unreadable (key lost/tampered). */
    fun decryptText(text: String): String? {
        if (!SecureBox.isEncrypted(text)) return text
        return try {
            val raw = java.util.Base64.getDecoder()
                .decode(text.removePrefix(SecureBox.PREFIX).trim())
            if (raw.size <= IV_BYTES) return null
            val cipher = javax.crypto.Cipher
                .getInstance("AES/GCM/NoPadding")
            cipher.init(javax.crypto.Cipher.DECRYPT_MODE, keystoreKey(),
                javax.crypto.spec.GCMParameterSpec(
                    128, raw.copyOf(IV_BYTES)))
            cipher.doFinal(raw.copyOfRange(IV_BYTES, raw.size))
                .toString(Charsets.UTF_8)
        } catch (e: Exception) { null }
    }

    fun readConfigs(context: Context): List<ServerConfig> = try {
        val file = File(context.filesDir, "configs.txt")
        if (!file.exists()) emptyList()
        else {
            val plain = decryptText(file.readText())
            if (plain == null) emptyList()
            else ConfigStore.unpackFromStorage(plain)
        }
    } catch (e: Exception) { emptyList() }

    fun writeConfigs(context: Context, configs: List<ServerConfig>) {
        val file = File(context.filesDir, "configs.txt")
        val tmp = File(context.filesDir, "configs.txt.tmp")
        tmp.writeText(encryptText(
                ConfigStore.packForStorage(configs)))
        if (!tmp.renameTo(file)) {
            file.writeText(tmp.readText())
            tmp.delete()
        }
    }
}
