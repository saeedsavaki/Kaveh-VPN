package app.kaveh.vpn.core

import java.io.File
import java.security.MessageDigest

/**
 * FDeghy full geo (geoip.dat + geosite.dat) — bundled compressed in
 * the APK as assets, auto-updatable from GitHub releases of
 * FDeghy/Iran-v2ray-rules (the maintained fork; Chocolate4U is
 * inactive). Downloads are verified against the release .sha256sum
 * files before replacing anything; on any failure the bundled/cached
 * files stay in use.
 */
object GeoUpdater {
    const val REPO = "FDeghy/Iran-v2ray-rules"
    /** Bundled geo release tag shipped in this APK's assets. */
    const val BUNDLED_TAG = "202612201021"
    val FILES = listOf("geoip.dat", "geosite.dat")

    data class UpdateResult(
        val updated: Boolean,
        val tag: String?,
        val messageFa: String,
    )

    /** Parse tag_name from GitHub releases/latest JSON. Pure, tested. */
    fun parseLatestTag(json: String): String? =
        Regex(""""tag_name"\s*:\s*"([^"]+)"""")
            .find(json)?.groupValues?.get(1)

    /** Extract expected sha256 hex from a .sha256sum file body. */
    fun parseSha256Sum(body: String): String? =
        Regex("""\b([0-9a-fA-F]{64})\b""").find(body)?.groupValues?.get(1)
            ?.lowercase()

    fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString("") { "%02x".format(it) }

    fun downloadUrl(tag: String, file: String): String =
        "https://github.com/$REPO/releases/download/$tag/$file"

    /**
     * Check for a newer geo release and install it into [geoDir].
     * Blocking; call from IO dispatcher. [currentTag] is the tag of
     * the geo files currently in [geoDir] (or BUNDLED_TAG).
     */
    fun checkAndUpdate(geoDir: File, currentTag: String): UpdateResult {
        return try {
            // ResilientFetch: capped body, redirect credential
            // rules, DoH fallback on filtered networks.
            val api = ResilientFetch.request("GET",
                "https://api.github.com/repos/$REPO/releases/latest",
                mapOf("Accept" to "application/vnd.github+json"),
                timeoutMs = 15_000)
            val json = if (api.ok) api.text() ?: "" else ""
            val tag = parseLatestTag(json)
                ?.takeIf { Regex("^[A-Za-z0-9._-]{1,64}$").matches(it) }
                ?: return UpdateResult(false, null,
                    "نسخه جئو پیدا نشد؛ همون قبلی موند")
            val newer = (tag.toLongOrNull() ?: 0) >
                (currentTag.toLongOrNull() ?: 0) ||
                (tag.toLongOrNull() == null && tag > currentTag)
            if (!newer) {
                return UpdateResult(false, tag,
                    "جئو به‌روزه ($tag)")
            }
            geoDir.mkdirs()
            // Download + verify both files before replacing either.
            val downloaded = mutableMapOf<String, ByteArray>()
            for (file in FILES) {
                val data = download(downloadUrl(tag, file))
                val sumBody = String(
                    download(downloadUrl(tag, "$file.sha256sum")),
                    Charsets.UTF_8)
                val expected = parseSha256Sum(sumBody)
                if (expected == null || sha256Hex(data) != expected) {
                    return UpdateResult(false, currentTag,
                        "چک‌سام جئوی جدید درست نبود؛ قبلی موند")
                }
                downloaded[file] = data
            }
            for ((file, data) in downloaded) {
                val tmp = File(geoDir, "$file.tmp")
                tmp.writeBytes(data)
                val dest = File(geoDir, file)
                if (!tmp.renameTo(dest)) {
                    dest.writeBytes(data)
                    tmp.delete()
                }
            }
            File(geoDir, "tag.txt").writeText(tag)
            UpdateResult(true, tag, "جئو آپدیت شد به $tag")
        } catch (e: Exception) {
            UpdateResult(false, currentTag,
                "آپدیت جئو نشد (${e.javaClass.simpleName})؛ قبلی موند")
        }
    }

    private fun download(url: String): ByteArray {
        val r = ResilientFetch.fetch(url, timeoutMs = 60_000)
        if (!r.ok) throw IllegalStateException(
            "geo download HTTP ${r.httpCode}")
        return r.bytes ?: throw IllegalStateException("geo empty")
    }

    /** Tag of geo files in [geoDir], or bundled tag if none. */
    fun installedTag(geoDir: File): String = try {
        val tagFile = File(geoDir, "tag.txt")
        if (tagFile.exists()) tagFile.readText().trim()
            .ifBlank { BUNDLED_TAG }
        else BUNDLED_TAG
    } catch (e: Exception) { BUNDLED_TAG }
}
