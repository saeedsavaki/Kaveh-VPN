package app.kaveh.vpn.service

import android.content.Context
import app.kaveh.vpn.core.AppLog
import app.kaveh.vpn.core.GeoUpdater
import app.kaveh.vpn.core.XudpKey
import libv2ray.Libv2ray
import java.io.File

/**
 * Single place that initialises the Xray core environment.
 * initCoreEnv(envPath, key): envPath = geo/cert asset dir,
 * key = XUDP base key (32 bytes, RawURL base64) — NOT a path.
 * The key is generated once and persisted in filesDir so the XUDP
 * global ID stays stable across sessions.
 */
object XrayEnv {

    @Volatile private var lastLoggedGeo: String? = null

    /** Extract bundled geo if needed; a newer downloaded update wins.
     *
     *  Integrity: tag.txt is written ONLY after every file was
     *  extracted completely and verified non-empty, together with
     *  a sizes sidecar. Previously the tag was written even when
     *  extraction failed halfway, and a truncated-but-non-empty
     *  file passed the length>0 check forever after — routing
     *  then silently ran on corrupt geo. A missing tag, a size
     *  mismatch against the sidecar, or an empty file now forces
     *  re-extraction. (GeoUpdater.installedTag defaults to the
     *  bundled tag when tag.txt is absent, so read it directly.) */
    // Synchronized: startIntent, the service and test probes
    // call this concurrently; two extractions interleaving
    // tmp/rename/tag writes could leave a tag claiming files
    // the other thread had half-replaced.
    fun ensureGeo(context: Context): File =
        synchronized(GeoUpdater.geoLock) { ensureGeoLocked(context) }

    private fun ensureGeoLocked(context: Context): File {
        val dir = File(context.filesDir, "geo").apply { mkdirs() }
        val tagFile = File(dir, "tag.txt")
        val sizesFile = File(dir, "sizes.txt")
        val tag = try {
            if (tagFile.exists()) tagFile.readText().trim()
                .ifBlank { null } else null
        } catch (e: Exception) { null }
        val sizes = try {
            if (sizesFile.exists()) sizesFile.readText().trim()
                .split(',').mapNotNull { it.trim().toLongOrNull() }
            else emptyList()
        } catch (e: Exception) { emptyList() }
        val filesOk = GeoUpdater.FILES.all { File(dir, it).length() > 0 }
        val sizesOk = sizes.size == GeoUpdater.FILES.size &&
            GeoUpdater.FILES.indices.all {
                File(dir, GeoUpdater.FILES[it]).length() == sizes[it]
            }
        if (filesOk && tag != null && tag >= GeoUpdater.BUNDLED_TAG) {
            // A newer downloaded update was sha256-verified by
            // GeoUpdater before install; trust it and record its
            // sizes so later truncation is caught. A bundled-tag
            // install without matching sizes is unverified (e.g.
            // written by the old code) and re-extracts once below.
            // Same tag but NOT the bundled full sizes = leftover
            // slim geo from versionCode 142; re-extract the full
            // bundled geo instead of keeping the slim files.
            if (sizesOk && (tag > GeoUpdater.BUNDLED_TAG ||
                    sizes == GeoUpdater.BUNDLED_SIZES)) return dir
            if (tag > GeoUpdater.BUNDLED_TAG &&
                !sizesFile.exists()) {
                // First run after a verified update with no
                // sidecar yet: record sizes once. A PRESENT
                // sidecar that mismatches means truncation:
                // fall through and re-extract the bundled
                // geo instead of blessing the corrupt file.
                writeSizes(dir, sizesFile)
                return dir
            }
        }
        var allOk = true
        for (name in GeoUpdater.FILES) {
            try {
                val tmp = File(dir, "$name.tmp")
                val copied = context.assets.open(name).use { input ->
                    tmp.outputStream().use { input.copyTo(it) }
                }
                val dest = File(dir, name)
                if (!tmp.renameTo(dest)) {
                    tmp.copyTo(dest, overwrite = true)
                    tmp.delete()
                }
                if (copied <= 0 || dest.length() != copied)
                    allOk = false
            } catch (e: Exception) { allOk = false }
        }
        if (allOk) {
            try {
                tagFile.writeText(GeoUpdater.BUNDLED_TAG)
                writeSizes(dir, sizesFile)
            } catch (e: Exception) { /* retry next start */ }
        } else {
            // Do not leave a tag claiming these files are good;
            // the next start must retry extraction.
            try { tagFile.delete() } catch (e: Exception) { }
            try { sizesFile.delete() } catch (e: Exception) { }
        }
        return dir
    }

    private fun writeSizes(dir: File, sizesFile: File) {
        try {
            // Atomic via tmp+rename: a crash mid-write must not
            // leave a truncated sidecar that geoOk then trusts.
            val tmp = File(dir, "sizes.txt.tmp")
            tmp.writeText(GeoUpdater.FILES.joinToString(",") {
                File(dir, it).length().toString()
            })
            if (!tmp.renameTo(sizesFile)) {
                tmp.copyTo(sizesFile, overwrite = true)
                tmp.delete()
            }
        } catch (e: Exception) { }
    }

    fun xudpBaseKey(context: Context): String {
        val file = File(context.filesDir, "xudp_basekey.txt")
        val stored = try {
            if (file.exists()) file.readText().trim() else null
        } catch (e: Exception) { null }
        val key = XudpKey.ensure(stored)
        if (key != stored) {
            try { file.writeText(key) } catch (e: Exception) { }
        }
        return key
    }

    /** True when every geo file the routing rules reference
     *  is present and non-empty. Iran-direct rules with a
     *  missing/corrupt geo file make the core refuse the
     *  whole config; callers drop those rules (and log it)
     *  instead of failing the connect. */
    fun geoOk(context: Context): Boolean {
        val dir = File(context.filesDir, "geo")
        // Size-checked against the sidecar ensureGeo wrote:
        // length>0 alone trusted a truncated geo file forever
        // and the core then refused the whole config. No
        // sidecar = unverified = not ok (ensureGeo runs first
        // on the connect path and writes it).
        val sizes = try {
            val f = File(dir, "sizes.txt")
            if (f.exists()) f.readText().trim().split(',')
                .mapNotNull { it.trim().toLongOrNull() }
            else emptyList()
        } catch (e: Exception) { emptyList() }
        if (sizes.size != GeoUpdater.FILES.size) return false
        return GeoUpdater.FILES.indices.all {
            val len = File(dir, GeoUpdater.FILES[it]).length()
            len > 0 && len == sizes[it]
        }
    }

    /** Call before measureOutboundDelay / startLoop, every time.
     *  Synchronized: test-all calls this from parallel probes;
     *  concurrent initCoreEnv/geo extraction raced. */
    @Synchronized
    fun init(context: Context) {
        val geoDir = ensureGeo(context)
        Libv2ray.initCoreEnv(geoDir.absolutePath, xudpBaseKey(context))
        // Diagnostic line for the in-app log: geo state is a
        // classic silent connect killer, make it visible.
        // Once per distinct state: init runs per test probe.
        val sizes = GeoUpdater.FILES.joinToString(", ") {
            "$it=${File(geoDir, it).length() / 1024}KB"
        }
        if (sizes != lastLoggedGeo) {
            lastLoggedGeo = sizes
            AppLog.add("هسته Xray آماده شد؛ geo: $sizes")
        }
    }
}
