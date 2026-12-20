package app.kaveh.vpn.core

import java.io.File
import java.net.HttpURLConnection
import java.net.URL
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
            val api = URL(
                "https://api.github.com/repos/$REPO/releases/latest")
            val conn = api.openConnection() as HttpURLConnection
            conn.connectTimeout = 15_000
            conn.readTimeout = 15_000
            conn.setRequestProperty("User-Agent", "Kaveh")
            conn.setRequestProperty("Accept",
                "application/vnd.github+json")
            val json = conn.inputStream.bufferedReader().readText()
            val tag = parseLatestTag(json)
                ?: return UpdateResult(false, null,
                    "نسخه جئو پیدا نشد؛ همون قبلی موند")
            if (tag <= currentTag) {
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
        val conn = URL(url).openConnection() as HttpURLConnection
        conn.connectTimeout = 20_000
        conn.readTimeout = 60_000
        conn.setRequestProperty("User-Agent", "Kaveh")
        conn.instanceFollowRedirects = true
        return conn.inputStream.use { it.readBytes() }
    }

    /** Tag of geo files in [geoDir], or bundled tag if none. */
    fun installedTag(geoDir: File): String {
        val tagFile = File(geoDir, "tag.txt")
        return if (tagFile.exists()) tagFile.readText().trim()
            .ifBlank { BUNDLED_TAG }
        else BUNDLED_TAG
    }
}
