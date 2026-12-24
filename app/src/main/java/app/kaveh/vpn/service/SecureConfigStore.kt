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
 *
 * Recovery (Claude review 2026-12-24): every write keeps
 * the previous readable store as configs.txt.bak; a failed
 * read first tries .bak + quarantine copies and restores
 * the first that decrypts. If nothing recovers,
 * [lastReadError] carries a clear Persian message for the
 * UI banner and [tryRecover] is the manual retry button.
 * Quarantine dedupes identical content so repeated failed
 * reads cannot prune the original copy away.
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

    /** Persian, user-facing: set when a read returned empty
     *  because the store was unreadable and auto-recovery
     *  failed; cleared on any successful read/recovery. */
    @Volatile var lastReadError: String? = null
        private set

    const val READ_ERROR_FA =
        "کانفیگ‌ها خونده نشدن (فایل رمزنگاری‌شده باز نشد)؛ " +
            "نسخه خراب نگه داشته شده و پاک نشده" 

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
            // Dedupe: the same unreadable bytes quarantined
            // again (every failed read / save attempt) used
            // to pile copies until pruning deleted the
            // ORIGINAL. Identical copy already kept -> just
            // drop the duplicate main file.
            if (file.length() in 1..MAX_CONFIG_FILE_BYTES) {
                val hash = sha256Hex(file.readBytes())
                val dup = dir.listFiles { f ->
                    f.name.startsWith("configs.txt.corrupt-")
                }?.any { f ->
                    f.length() == file.length() &&
                        runCatching {
                            sha256Hex(f.readBytes()) == hash
                        }.getOrDefault(false)
                } == true
                if (dup) {
                    // Touch kept copy (bug 36): prune is
                    // by mtime, the original looked oldest
                    // and got pruned first.
                    dir.listFiles { f ->
                        f.name.startsWith(
                            "configs.txt.corrupt-")
                    }?.filter { f ->
                        f.length() == file.length() &&
                            runCatching {
                                sha256Hex(f.readBytes()) ==
                                    hash }
                                .getOrDefault(false)
                    }?.forEach {
                        it.setLastModified(
                            System.currentTimeMillis()) }
                    file.delete(); return
                }
            }
            val dest = File(dir,
                "configs.txt.corrupt-" +
                    System.currentTimeMillis() + "-" +
                    System.nanoTime())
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
                else if (file.length() <=
                        MAX_CONFIG_FILE_BYTES &&
                    file.copyTo(dest, true).exists()) {
                    // Oversized: rename-only, never copy
                    // a giant file (bug 35).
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

    private fun sha256Hex(bytes: ByteArray): String =
        java.security.MessageDigest.getInstance("SHA-256")
            .digest(bytes)
            .joinToString("") { "%02x".format(it) }

    /** Recovery candidates in try order: .bak (previous
     *  readable store) then quarantine copies, newest
     *  first. */
    private fun recoveryFiles(context: Context): List<File> {
        val bak = File(context.filesDir, "configs.txt.bak")
        val quarantined = context.filesDir.listFiles { f ->
            f.name.startsWith("configs.txt.corrupt-")
        }?.sortedByDescending { it.lastModified() }
            ?: emptyList()
        return (listOf(bak) + quarantined)
            .filter { it.exists() &&
                it.length() in 1..MAX_CONFIG_FILE_BYTES }
    }

    fun hasRecoveryData(context: Context): Boolean =
        recoveryFiles(context).isNotEmpty()

    /** First candidate that decrypts+parses, via the pure
     *  picker so the order/fallback logic is unit-tested. */
    private fun recoverFromCandidates(
            context: Context): List<ServerConfig>? {
        val texts = recoveryFiles(context).map { f ->
            runCatching { f.readText() }.getOrNull() }
        val plain = ConfigRecoveryPolicy.firstRecoverable(
            texts, { decryptText(it,
                SecureBox.CONFIGS_CONTEXT) }) { p ->
            if (ConfigRecoveryPolicy.isCorruptPlain(p) {
                    val r = ConfigStore
                        .deserializeAllWithReport(it)
                    r.configs.size to r.badLines })
                -1
            else ConfigStore.unpackFromStorage(p).size
        } ?: return null
        return runCatching {
            ConfigStore.unpackFromStorage(plain)
        }.getOrNull()
    }

    /** Manual recovery (UI button): retry .bak/quarantine
     *  now (keystore may work again). Restores the store
     *  file only when the current one is missing/unreadable;
     *  a readable current store is never overwritten — the
     *  caller merges. Null = still unrecoverable. */
    fun tryRecover(context: Context):
            List<ServerConfig>? = synchronized(storeLock) {
        val file = File(context.filesDir, "configs.txt")
        val currentPlain = if (file.exists() &&
            file.length() in 1..MAX_CONFIG_FILE_BYTES)
            runCatching { file.readText() }.getOrNull()
                ?.let { decryptText(it,
                    SecureBox.CONFIGS_CONTEXT) } else null
        // A KAVEHGZ1: prefix alone is not readable: a
        // corrupt gzip/base64 payload must fall through
        // to recovery, not no-op as "current readable".
        val currentReadable = currentPlain != null &&
            runCatching {
                ConfigStore.unpackFromStorage(currentPlain)
            }.isSuccess &&
            !ConfigRecoveryPolicy.isCorruptPlain(
                currentPlain) {
                val r = ConfigStore
                    .deserializeAllWithReport(it)
                r.configs.size to r.badLines }
        // Bug 37: readable current store -> recovery is a
        // no-op. Merging an older .bak resurrected
        // configs the user had deleted.
        if (currentReadable) {
            lastReadError = null
            return@synchronized null
        }
        val recovered = recoverFromCandidates(context)
            ?: run {
                lastReadError = READ_ERROR_FA
                return@synchronized null
            }
        writeConfigsLocked(context, recovered)
        lastReadError = null
        recovered
    }

    fun readConfigs(context: Context): List<ServerConfig> =
        synchronized(storeLock) { readConfigsLocked(context) }

    private fun readConfigsLocked(
            context: Context): List<ServerConfig> {
        val file = File(context.filesDir, "configs.txt")
        if (!file.exists()) return emptyList()
        if (file.length() > MAX_CONFIG_FILE_BYTES) {
            quarantine(file)
            return autoRecoverLocked(context)
        }
        return try {
            val rawText = file.readText()
            val plain = decryptText(rawText,
                SecureBox.CONFIGS_CONTEXT)
            if (plain == null) {
                quarantine(file)
                autoRecoverLocked(context)
            } else if (ConfigRecoveryPolicy
                    .isCorruptPlain(plain) {
                        val r = ConfigStore
                            .deserializeAllWithReport(it)
                        r.configs.size to r.badLines }) {
                // Empty/garbage file (bug 33): was read as
                // "user deleted everything" and the next
                // save destroyed .bak too. Quarantine +
                // recover instead.
                quarantine(file)
                autoRecoverLocked(context)
            } else {
                val configs =
                    ConfigStore.unpackFromStorage(plain)
                lastReadError = null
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
            quarantine(file)
            autoRecoverLocked(context)
        }
    }

    /** Main store unreadable (already quarantined): restore
     *  from .bak/quarantine if any copy decrypts, else
     *  surface [lastReadError] instead of a silent empty
     *  list. Caller holds storeLock. */
    private fun autoRecoverLocked(
            context: Context): List<ServerConfig> {
        val recovered = recoverFromCandidates(context)
        if (recovered != null) {
            runCatching {
                writeConfigsLocked(context, recovered) }
            lastReadError = null
            return recovered
        }
        lastReadError = READ_ERROR_FA
        return emptyList()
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
        // Bug 35: oversized existing store was rename-
        // overwritten with no quarantine.
        if (file.exists() &&
            file.length() > MAX_CONFIG_FILE_BYTES)
            quarantine(file)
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
        // Keep the previous READABLE store as .bak before
        // overwriting: recovery source if the new write or
        // the keystore later fails. Encrypted as-is.
        if (file.exists() &&
            file.length() in 1..MAX_CONFIG_FILE_BYTES) {
            val existing = runCatching { file.readText() }
                .getOrNull()
            val existingPlain = existing?.let {
                decryptText(it, SecureBox.CONFIGS_CONTEXT) }
            // Bug 33: never let an empty/garbage existing
            // store overwrite a usable .bak.
            val bakUsable = File(context.filesDir,
                "configs.txt.bak").let { bak ->
                bak.exists() && bak.length() in
                    1..MAX_CONFIG_FILE_BYTES &&
                    runCatching { bak.readText() }
                        .getOrNull()?.let {
                            decryptText(it,
                                SecureBox.CONFIGS_CONTEXT)
                        }?.let { p ->
                            !ConfigRecoveryPolicy
                                .isCorruptPlain(p) { t ->
                                    val r = ConfigStore
                                        .deserializeAllWithReport(t)
                                    r.configs.size to
                                        r.badLines } &&
                            runCatching {
                                ConfigStore
                                    .unpackFromStorage(p)
                                    .isNotEmpty() }
                                .getOrDefault(false)
                        } == true }
            val existingWorthBak = existingPlain != null &&
                !ConfigRecoveryPolicy.isCorruptPlain(
                    existingPlain) { t ->
                    val r = ConfigStore
                        .deserializeAllWithReport(t)
                    r.configs.size to r.badLines } &&
                (runCatching {
                    ConfigStore.unpackFromStorage(
                        existingPlain).isNotEmpty() }
                    .getOrDefault(false) || !bakUsable)
            if (existing != null && existingWorthBak) {
                runCatching {
                    val bakTmp = File(context.filesDir,
                        "configs.txt.bak.tmp")
                    java.io.FileOutputStream(bakTmp).use {
                        out ->
                        out.write(existing
                            .toByteArray(Charsets.UTF_8))
                        out.flush(); out.fd.sync()
                    }
                    val bak = File(context.filesDir,
                        "configs.txt.bak")
                    if (!bakTmp.renameTo(bak)) {
                        bakTmp.copyTo(bak, overwrite = true)
                        bakTmp.delete()
                    }
                }
            }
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

/** Recovery-candidate picker: first text that decrypts
 *  wins, unreadable/missing candidates are skipped, never
 *  guessed. Pure, tested. */
internal object ConfigRecoveryPolicy {
    /** First candidate that decrypts AND parses to a
     *  non-empty store wins (bug 34: first decryptable
     *  could be garbage/empty and shadowed a good older
     *  copy). Valid-empty is only a fallback. */
    fun firstRecoverable(texts: List<String?>,
            decrypt: (String) -> String?,
            parseCount: (String) -> Int = { 1 }): String? {
        var validEmpty: String? = null
        for (t in texts) {
            if (t.isNullOrBlank()) continue
            val plain = decrypt(t) ?: continue
            if (plain.isBlank()) continue
            val n = runCatching { parseCount(plain) }
                .getOrDefault(-1)
            if (n > 0) return plain
            if (n == 0 && validEmpty == null)
                validEmpty = plain
        }
        return validEmpty
    }

    /** Store plaintext health (bug 33): blank or
     *  non-blank-but-unparseable is corrupt, NOT a legit
     *  empty store (legit empty is KAVEHGZ1-packed). */
    fun isCorruptPlain(plain: String,
            parse: (String) -> Pair<Int, Int>): Boolean {
        if (plain.isBlank()) return true
        if (plain.startsWith("KAVEHGZ1:")) return false
        val (configs, bad) = parse(plain)
        return configs == 0 && bad > 0
    }
}
