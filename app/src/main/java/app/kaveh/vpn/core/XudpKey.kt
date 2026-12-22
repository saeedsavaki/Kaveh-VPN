package app.kaveh.vpn.core

import java.security.SecureRandom
import java.util.Base64

/**
 * XUDP base key for AndroidLibXrayLite `initCoreEnv(envPath, key)`.
 *
 * BUG FIXED 2026-12-20 (Saeid live test): the second argument is NOT a
 * files directory — it is the XUDP encryption base key, stored by the
 * core in env `xray.xudp.basekey`. We passed filesDir.absolutePath,
 * so every Xray start/test died with:
 *   core: failed to reload environment settings > common/xudp:
 *   xray.xudp.basekey: invalid value (BaseKey must be 32 bytes):
 *   /data/user/0/app.kaveh.vpn/files len 0
 * Xray decodes the value with base64 RawURLEncoding and requires
 * exactly 32 decoded bytes (43 chars, no padding).
 */
object XudpKey {
    const val KEY_BYTES = 32

    fun generate(random: SecureRandom = SecureRandom()): String {
        val bytes = ByteArray(KEY_BYTES).also { random.nextBytes(it) }
        return Base64.getUrlEncoder().withoutPadding()
            .encodeToString(bytes)
    }

    /** True only for a RawURL-base64 string decoding to 32
     *  bytes: exactly 43 chars, URL alphabet, NO padding —
     *  the core's RawURLEncoding rejects '=' padding, so a
     *  padded stored key used to pass here and then kill
     *  every core start. */
    fun isValid(key: String?): Boolean {
        val k = key?.trim() ?: return false
        if (k.length != 43 ||
            k.any { it !in
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" })
            return false
        return try {
            Base64.getUrlDecoder().decode(k).size == KEY_BYTES
        } catch (e: Exception) { false }
    }

    /** Keep a stored key if valid (padding stripped, so the
     *  same key survives), otherwise generate a fresh one. */
    fun ensure(stored: String?,
               random: SecureRandom = SecureRandom()): String {
        val normalized = stored?.trim()?.trimEnd('=')
        return if (isValid(normalized)) normalized!!
            else generate(random)
    }
}
