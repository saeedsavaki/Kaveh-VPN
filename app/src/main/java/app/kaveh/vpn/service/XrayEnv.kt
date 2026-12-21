package app.kaveh.vpn.service

import android.content.Context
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

    /** Extract bundled geo if needed; a newer downloaded update wins. */
    fun ensureGeo(context: Context): File {
        val dir = File(context.filesDir, "geo").apply { mkdirs() }
        val installed = GeoUpdater.installedTag(dir)
        val haveFiles = GeoUpdater.FILES.all { File(dir, it).length() > 0 }
        if (haveFiles && installed >= GeoUpdater.BUNDLED_TAG) return dir
        for (name in GeoUpdater.FILES) {
            try {
                val tmp = File(dir, "$name.tmp")
                context.assets.open(name).use { input ->
                    tmp.outputStream().use { input.copyTo(it) }
                }
                if (!tmp.renameTo(File(dir, name))) {
                    tmp.copyTo(File(dir, name), overwrite = true)
                    tmp.delete()
                }
            } catch (e: Exception) { /* core reports missing geo */ }
        }
        File(dir, "tag.txt").writeText(GeoUpdater.BUNDLED_TAG)
        return dir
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

    /** Call before measureOutboundDelay / startLoop, every time.
     *  Synchronized: test-all calls this from 8 parallel probes;
     *  concurrent initCoreEnv/geo extraction raced. */
    @Synchronized
    fun init(context: Context) {
        val geoDir = ensureGeo(context)
        Libv2ray.initCoreEnv(geoDir.absolutePath, xudpBaseKey(context))
    }
}
