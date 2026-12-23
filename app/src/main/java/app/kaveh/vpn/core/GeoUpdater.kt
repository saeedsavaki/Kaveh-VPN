package app.kaveh.vpn.core

import java.io.File
import java.security.MessageDigest

/**
 * FDeghy geo (geoip.dat + geosite.dat), auto-updatable from
 * GitHub releases of FDeghy/Iran-v2ray-rules (the maintained
 * fork; Chocolate4U is inactive). The APK bundles the FULL
 * [BUNDLED_TAG] release databases, deflate-compressed inside
 * the APK (Saeid 2026-12-22: full geo, compressed, not the
 * Iran-only slim cut). An update downloads the FULL upstream
 * files, sha256-verified against the release
 * .sha256sum files before replacing anything; on any failure
 * the bundled/cached files stay in use.
 */
object GeoUpdater {
    const val REPO = "FDeghy/Iran-v2ray-rules"
    /** Upstream release the bundled full geo came from. */
    const val BUNDLED_TAG = "202612201021"
    val FILES = listOf("geoip.dat", "geosite.dat")
    /** Exact sizes of the bundled full geo files, same order
     *  as [FILES]. XrayEnv uses them to tell a leftover slim
     *  install (same tag, smaller files) from the full one. */
    val BUNDLED_SIZES = listOf(16_996_510L, 13_249_397L)

    data class UpdateResult(
        val updated: Boolean,
        val tag: String?,
        val messageFa: String,
    )

    /** Parse tag_name from GitHub releases/latest JSON. Pure, tested. */
    fun parseLatestTag(json: String): String? =
        Regex(""""tag_name"\s*:\s*"([^"]+)"""")
            .find(json)?.groupValues?.get(1)

    /** Extract expected sha256 hex from a .sha256sum body,
     *  bound to [fileName] when the body names a file: a
     *  swapped geosite sum must not verify geoip. A bare
     *  hash with no filename anywhere is still accepted
     *  (the URL was already file-specific). */
    fun parseSha256Sum(body: String,
                       fileName: String? = null): String? {
        var bare: String? = null
        var sawNamed = false
        for (line in body.lineSequence()) {
            val m = Regex(
                """^\s*([0-9a-fA-F]{64})(?:\s+\*?(\S+))?\s*$""")
                .find(line.trim()) ?: continue
            val name = m.groupValues.getOrNull(2)
                ?.substringAfterLast('/')
            if (name.isNullOrEmpty()) {
                if (bare == null) bare =
                    m.groupValues[1].lowercase()
            } else {
                sawNamed = true
                if (fileName == null || name == fileName)
                    return m.groupValues[1].lowercase()
            }
        }
        return if (sawNamed && fileName != null) null else bare
    }

    /** Per-file geo cap (bundled files are ~17/13 MB). */
    const val MAX_GEO_FILE_BYTES = 32 * 1024 * 1024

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
    // One update at a time: auto-update at startup and the
    // Settings toggle used to race on the same tmp files.
    // Shared with XrayEnv.ensureGeo: updater and bundled
    // extraction write the same tmp files, so they must
    // hold the SAME lock, not one each.
    val geoLock = Any()
    private val updateLock = geoLock

    fun checkAndUpdate(geoDir: File, currentTag: String):
            UpdateResult = synchronized(updateLock) {
        try {
            // ResilientFetch: capped body, redirect credential
            // rules, DoH fallback on filtered networks.
            val api = ResilientFetch.request("GET",
                "https://api.github.com/repos/$REPO/releases/latest",
                mapOf("Accept" to "application/vnd.github+json"),
                timeoutMs = 15_000)
            val json = if (api.ok) api.text() ?: "" else ""
            val tag = parseLatestTag(json)
                ?.takeIf { Regex("^[A-Za-z0-9._-]{1,64}$").matches(it) }
                ?: return@synchronized UpdateResult(false, null,
                    "نسخه جئو پیدا نشد؛ همون قبلی موند")
            // Never downgrade, whatever the caller believed
            // the current tag was: trust the newer of the
            // caller's value and what is on disk.
            val onDisk = installedTag(geoDir)
            val effectiveCurrent =
                if (compareTags(onDisk, currentTag) > 0) onDisk
                else currentTag
            val cmp = compareTags(tag, effectiveCurrent)
            if (cmp < 0) {
                return@synchronized UpdateResult(false,
                    effectiveCurrent,
                    "جئوی نصب‌شده جدیدتره؛ دانگرید نمی‌شه")
            }
            // Missing/empty geo file with an up-to-date tag
            // must be repaired by re-downloading the same
            // release, not reported as "up to date" forever.
            // Truncated-but-nonempty file with a current
            // tag used to stay broken forever: the sizes
            // sidecar must match the files on disk, and a
            // leftover install journal means a crash
            // mid-install (mixed pair) -> repair.
            val sizes = try {
                File(geoDir, "sizes.txt").readText().trim()
                    .split(',').map { it.trim().toLong() }
            } catch (e: Exception) { emptyList() }
            val filesOk = !File(geoDir, "install.journal")
                    .exists() &&
                sizes.size == FILES.size &&
                FILES.indices.all {
                    val f = File(geoDir, FILES[it])
                    f.isFile && f.length() > 0 &&
                        f.length() == sizes[it] }
            if (cmp == 0 && filesOk) {
                return@synchronized UpdateResult(false, tag,
                    "جئو به‌روزه ($tag)")
            }
            geoDir.mkdirs()
            // Download + verify both files before replacing either.
            val downloaded = mutableMapOf<String, ByteArray>()
            for (file in FILES) {
                val data = download(downloadUrl(tag, file),
                    MAX_GEO_FILE_BYTES)
                if (data.isEmpty() ||
                    data.size > MAX_GEO_FILE_BYTES) {
                    return@synchronized UpdateResult(false,
                        effectiveCurrent,
                        "فایل جئوی جدید اندازه درستی نداشت؛ قبلی موند")
                }
                val sumBody = String(
                    download(downloadUrl(tag, "$file.sha256sum"),
                        65_536),
                    Charsets.UTF_8)
                val expected = parseSha256Sum(sumBody, file)
                if (expected == null || sha256Hex(data) != expected) {
                    return@synchronized UpdateResult(false,
                        effectiveCurrent,
                        "چک‌سام جئوی جدید درست نبود؛ قبلی موند")
                }
                downloaded[file] = data
            }
            installAtomically(geoDir, downloaded, tag)
            UpdateResult(true, tag,
                if (cmp == 0) "فایل جئوی گمشده تعمیر شد ($tag)"
                else "جئو آپدیت شد به $tag")
        } catch (e: Exception) {
            UpdateResult(false, currentTag,
                "آپدیت جئو نشد (${e.javaClass.simpleName})؛ قبلی موند")
        }
    }

    /** Segment-wise compare: numeric runs compare as
     *  numbers (2026.9 < 2026.10, v9 < v10), a leading
     *  v is ignored; plain lexical compare got those
     *  backwards and could downgrade. */
    internal fun compareTags(a: String, b: String): Int {
        fun parts(t: String) = Regex("\\d+|\\D+")
            .findAll(t.trim().removePrefix("v")
                .removePrefix("V"))
            .map { it.value }.toList()
        val pa = parts(a); val pb = parts(b)
        for (i in 0 until maxOf(pa.size, pb.size)) {
            val x = pa.getOrNull(i) ?: return -1
            val y = pb.getOrNull(i) ?: return 1
            val xn = x.toLongOrNull(); val yn = y.toLongOrNull()
            val c = if (xn != null && yn != null)
                xn.compareTo(yn) else x.compareTo(y)
            if (c != 0) return c
        }
        return 0
    }

    /**
     * Replace geo files + sizes sidecar + tag as one unit:
     * write tmp files, move current files to .bak, rename tmps
     * in, write the tag last; any failure restores the backups
     * so a crash mid-install never leaves a mixed pair with a
     * new tag. The sizes.txt sidecar MUST move with the files:
     * XrayEnv trusts a downloaded update only when the sidecar
     * matches the files on disk, so leaving the old sizes
     * behind made the next start silently revert the
     * downloaded geo to the bundled one.
     */
    internal fun installAtomically(geoDir: File,
            downloaded: Map<String, ByteArray>, tag: String) {
        val sizes = FILES.joinToString(",") {
            (downloaded[it]?.size ?: 0).toString() }
        val all = downloaded + ("sizes.txt" to
            sizes.toByteArray(Charsets.UTF_8))
        fun writeSynced(f: File, data: ByteArray) {
            java.io.FileOutputStream(f).use { out ->
                out.write(data); out.flush(); out.fd.sync() }
        }
        fun syncDir() {
            try {
                java.io.FileInputStream(geoDir).use {
                    it.fd.sync() }
            } catch (e: Exception) { }
        }
        val tmps = all.map { (file, data) ->
            val tmp = File(geoDir, "$file.tmp")
            writeSynced(tmp, data)
            check(tmp.length() == data.size.toLong()) {
                "geo tmp write short" }
            file to tmp
        }
        // Journal before the first rename, removed after
        // the tag lands: a crash mid-install is detected
        // (and repaired) instead of trusting a mixed pair.
        val journal = File(geoDir, "install.journal")
        writeSynced(journal,
            "$tag\n$sizes".toByteArray(Charsets.UTF_8))
        syncDir()
        val backups = mutableListOf<Pair<File, File>>()
        try {
            for ((file, tmp) in tmps) {
                val dest = File(geoDir, file)
                if (dest.exists()) {
                    val bak = File(geoDir, "$file.bak")
                    bak.delete()
                    check(dest.renameTo(bak)) { "geo backup" }
                    backups += dest to bak
                }
                if (!tmp.renameTo(dest)) {
                    // Same-dir rename should not fail; fall
                    // back to copy+verify, still before tag.
                    writeSynced(dest, tmp.readBytes())
                    check(dest.length() == tmp.length()) {
                        "geo copy short" }
                    tmp.delete()
                }
            }
            val tagTmp = File(geoDir, "tag.txt.tmp")
            writeSynced(tagTmp, tag.toByteArray(Charsets.UTF_8))
            val tagFile = File(geoDir, "tag.txt")
            if (!tagTmp.renameTo(tagFile)) {
                writeSynced(tagFile,
                    tag.toByteArray(Charsets.UTF_8))
                tagTmp.delete()
            }
            backups.forEach { it.second.delete() }
            journal.delete()
            syncDir()
        } catch (e: Exception) {
            // Roll back to the previous pair.
            for ((dest, bak) in backups) {
                dest.delete(); bak.renameTo(dest)
            }
            tmps.forEach { it.second.delete() }
            journal.delete()
            syncDir()
            throw e
        }
    }

    private fun download(url: String,
                         maxBytes: Int): ByteArray {
        val r = ResilientFetch.fetch(url, timeoutMs = 60_000,
            maxBytes = maxBytes)
        if (!r.ok) throw IllegalStateException(
            "geo download HTTP ${r.httpCode}")
        return r.bytes ?: throw IllegalStateException("geo empty")
    }

    /** Tag of geo files in [geoDir], or bundled tag if none
     *  or the tag file is corrupt. */
    fun installedTag(geoDir: File): String = try {
        val tagFile = File(geoDir, "tag.txt")
        if (tagFile.exists()) tagFile.readText().trim()
            .takeIf { Regex("^[A-Za-z0-9._-]{1,64}$")
                .matches(it) } ?: BUNDLED_TAG
        else BUNDLED_TAG
    } catch (e: Exception) { BUNDLED_TAG }
}
