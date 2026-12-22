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
 * New ciphertexts carry AAD context binding (configs store
 * vs generic prefs blobs); pre-AAD ciphertexts still decrypt
 * via the legacy fallback and gain AAD on next write.
 * Legacy plaintext is read once and rewritten encrypted.
 * If the keystore key is lost (e.g. lock-screen reset
 * invalidating keys), encrypted data is unreadable and
 * readConfigs returns empty rather than crashing — the
 * unreadable file is quarantined (capped, pruned), never
 * silently overwritten.
 */
object SecureConfigStore {
    private const val ALIAS = "kaveh-data-key"
    private const val IV_BYTES = 12
    private const val MAX_QUARANTINE_FILES = 3

    /** Hard cap for the encrypted config file. A legit store
     *  (gzip-packed, Nord capped) is a few MB; anything past
     *  this is corrupt/tampered and must not be readText()ed
     *  whole into memory (OOM on startup). */
    const val MAX_CONFIG_FILE_BYTES = 64L * 1024 * 1024

    private val keyLock = Any()
    private val storeLock = Any()

    /**
     * Keystore key, optionally creating it. Synchronized
     * with recheck inside the lock: two threads racing the
     * first encrypt used to both generate, and the second
     * generation overwrote the first key — everything
     * encrypted with it became unreadable. Decrypt NEVER
     * creates: a missing key there means the old key is
     * gone, and minting a fresh one only masks that (and
     * a later encrypt would then use the new key while
     * old data stays lost).
     */
    private fun keystoreKey(create: Boolean): SecretKey? =
        synchronized(keyLock) {
            val ks = KeyStore.getInstance("AndroidKeyStore")
                .apply { load(null) }
            (ks.getEntry(ALIAS, null)
                as? KeyStore.SecretKeyEntry)
                ?.let { return@synchronized it.secretKey }
            if (!create) return@synchronized null
            val gen = KeyGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_AES,
                "AndroidKeyStore")
            gen.init(KeyGenParameterSpec.Builder(
                ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or
                    KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(
                    KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build())
            gen.generateKey()
        }

    /** Encrypt text to KAVEH1 format via the keystore key,
     *  AAD-bound to [context]. */
    fun encryptText(plain: String,
                    context: String =
                        SecureBox.DEFAULT_CONTEXT): String {
        val cipher = javax.crypto.Cipher
            .getInstance("AES/GCM/NoPadding")
        cipher.init(javax.crypto.Cipher.ENCRYPT_MODE,
            keystoreKey(create = true)
                ?: throw IllegalStateException(
                    "keystore key unavailable"))
        if (context.isNotEmpty())
            cipher.updateAAD(
                context.toByteArray(Charsets.UTF_8))
        val iv = cipher.iv
        val ct = cipher.doFinal(plain.toByteArray(Charsets.UTF_8))
        return SecureBox.PREFIX + java.util.Base64.getEncoder()
            .encodeToString(iv + ct)
    }

    private fun decryptOnce(text: String,
                            context: String): String? {
        val raw = try {
            java.util.Base64.getDecoder()
                .decode(text.removePrefix(SecureBox.PREFIX)
                    .trim())
        } catch (e: Exception) { return null }
        if (raw.size <= IV_BYTES) return null
        val key = try {
            keystoreKey(create = false)
        } catch (e: Exception) { null } ?: return null
        fun attempt(aad: String?): String? = try {
            val cipher = javax.crypto.Cipher
                .getInstance("AES/GCM/NoPadding")
            cipher.init(javax.crypto.Cipher.DECRYPT_MODE, key,
                javax.crypto.spec.GCMParameterSpec(
                    128, raw.copyOf(IV_BYTES)))
            if (!aad.isNullOrEmpty())
                cipher.updateAAD(
                    aad.toByteArray(Charsets.UTF_8))
            cipher.doFinal(
                raw.copyOfRange(IV_BYTES, raw.size))
                .toString(Charsets.UTF_8)
        } catch (e: Exception) { null }
        // Requested context, then legacy pre-AAD. The
        // generic-context caller additionally accepts the
        // configs context: MainActivity.loadConfigs reads
        // configs.txt through decryptText() with no context
        // (follow-up: pass CONFIGS_CONTEXT / readConfigs
        // there and this compat path can go).
        return attempt(context)
            ?: if (context == SecureBox.DEFAULT_CONTEXT)
                attempt(SecureBox.CONFIGS_CONTEXT) else null
            ?: attempt(null)
    }

    /** Decrypt KAVEH1 text; legacy plaintext passes through;
     *  null = encrypted but unreadable (key lost/tampered).
     *  Transient keystore failures are retried briefly
     *  before declaring the data unreadable. */
    fun decryptText(text: String,
                    context: String =
                        SecureBox.DEFAULT_CONTEXT): String? {
        if (!SecureBox.isEncrypted(text)) return text
        repeat(3) { attempt ->
            decryptOnce(text, context)?.let { return it }
            if (attempt < 2) try {
                Thread.sleep(50)
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                return null
            }
        }
        return null
    }

    /** Move a corrupt/unreadable store aside instead of
     *  letting the next save overwrite recoverable data.
     *  Capped + pruned (an unbounded pile of plaintext
     *  quarantine copies was its own leak); a legacy
     *  plaintext store is encrypted into quarantine and
     *  the plaintext deleted. */
    private fun quarantine(file: File) {
        try {
            val dir = file.parentFile ?: return
            val dest = File(dir,
                "configs.txt.corrupt-" +
                    System.currentTimeMillis())
            var moved = false
            if (file.length() in 1..MAX_CONFIG_FILE_BYTES) {
                try {
                    val text = file.readText()
                    if (!SecureBox.isEncrypted(text)) {
                        // Legacy plaintext credentials must
                        // not pile up in cleartext copies.
                        dest.writeText(encryptText(text,
                            SecureBox.CONFIGS_CONTEXT))
                        file.delete()
                        moved = true
                    }
                } catch (e: Exception) { /* rename below */ }
            }
            if (!moved) {
                if (file.renameTo(dest)) moved = true
                else if (file.copyTo(dest, true).exists()) {
                    file.delete(); moved = true
                }
            }
            // Prune to the newest few.
            dir.listFiles { f ->
                f.name.startsWith("configs.txt.corrupt-")
            }?.sortedByDescending { it.lastModified() }
                ?.drop(MAX_QUARANTINE_FILES)
                ?.forEach { it.delete() }
        } catch (e: Exception) { }
    }

    fun readConfigs(context: Context): List<ServerConfig> =
        synchronized(storeLock) { readConfigsLocked(context) }

    private fun readConfigsLocked(
            context: Context): List<ServerConfig> {
        val file = File(context.filesDir, "configs.txt")
        if (!file.exists()) return emptyList()
        if (file.length() > MAX_CONFIG_FILE_BYTES) {
            quarantine(file); return emptyList()
        }
        return try {
            val rawText = file.readText()
            val plain = decryptText(rawText,
                SecureBox.CONFIGS_CONTEXT)
            if (plain == null) {
                quarantine(file); emptyList()
            } else {
                val configs =
                    ConfigStore.unpackFromStorage(plain)
                if (!SecureBox.isEncrypted(rawText)) {
                    // Legacy plaintext: migrate to encrypted
                    // now, not whenever the next save
                    // happens to land.
                    try {
                        writeConfigsLocked(context, configs)
                    } catch (e: Exception) { }
                }
                configs
            }
        } catch (e: Exception) {
            quarantine(file); emptyList()
        }
    }

    /**
     * Atomic read-modify-write under the store lock.
     * Callers doing readConfigs()+writeConfigs() as two
     * calls still race each other (UI save queue vs
     * RankingWorker); this is the race-free path and
     * those callers should migrate to it.
     */
    fun updateConfigs(context: Context,
                      transform: (List<ServerConfig>) ->
                          List<ServerConfig>):
            List<ServerConfig> = synchronized(storeLock) {
        val next = transform(readConfigsLocked(context))
        writeConfigsLocked(context, next)
        next
    }

    // Same lock as reads: sharing one tmp file / renaming
    // over a store another thread is reading could hand
    // back a half-written mix.
    fun writeConfigs(context: Context,
                     configs: List<ServerConfig>) =
        synchronized(storeLock) {
            writeConfigsLocked(context, configs)
        }

    private fun writeConfigsLocked(
            context: Context, configs: List<ServerConfig>) {
        val file = File(context.filesDir, "configs.txt")
        // Never overwrite an unreadable store in place:
        // quarantine it first so the data stays
        // recoverable (one-way loss on key trouble).
        if (file.exists() &&
            file.length() in 1..MAX_CONFIG_FILE_BYTES) {
            val existing = try { file.readText() }
                catch (e: Exception) { null }
            if (existing != null &&
                SecureBox.isEncrypted(existing) &&
                decryptText(existing,
                    SecureBox.CONFIGS_CONTEXT) == null)
                quarantine(file)
        }
        val tmp = File(context.filesDir, "configs.txt.tmp")
        val text = encryptText(
            ConfigStore.packForStorage(configs),
            SecureBox.CONFIGS_CONTEXT)
        // Write + fsync before rename: a crash/power loss
        // must not leave a renamed-but-empty config store
        // (which reads back as "user deleted everything").
        java.io.FileOutputStream(tmp).use { out ->
            out.write(text.toByteArray(Charsets.UTF_8))
            out.flush(); out.fd.sync()
        }
        if (!tmp.renameTo(file)) {
            // Never truncate the healthy store in place:
            // write a second tmp and rename over it.
            val tmp2 = File(context.filesDir, "configs.txt.tmp2")
            tmp.copyTo(tmp2, overwrite = true)
            java.io.FileOutputStream(tmp2, true).use {
                it.fd.sync() }
            if (!tmp2.renameTo(file)) {
                tmp.delete(); tmp2.delete()
                throw java.io.IOException(
                    "config store rename failed")
            }
            tmp.delete()
        }
        // Directory fsync so the rename itself survives
        // power loss.
        try {
            java.io.FileInputStream(context.filesDir).use {
                it.fd.sync() }
        } catch (e: Exception) { }
    }
}
