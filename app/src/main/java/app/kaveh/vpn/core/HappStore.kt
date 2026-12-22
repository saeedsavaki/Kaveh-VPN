package app.kaveh.vpn.core

import android.content.Context
import java.io.File
import java.security.MessageDigest

/**
 * Happ routing profile storage: one profile per subscription
 * group in the "kaveh" prefs (same place as other settings).
 * No HWID is ever created or sent; a profile only arrives via
 * subscription header/body or a pasted happ:// link.
 */
object HappStore {
    private fun key(group: String): String {
        val hash = MessageDigest.getInstance("SHA-256")
            .digest(group.toByteArray(Charsets.UTF_8))
            .take(6).joinToString("") { "%02x".format(it) }
        return "happ_routing_$hash"
    }

    /** Apply a parsed result for [group]. Returns a short
     *  Persian status for the log/UI, or null when nothing
     *  changed. Invalid keeps the previous profile. */
    fun apply(context: Context, group: String,
              result: HappResult,
              routingEnable: Boolean? = null): String? {
        val prefs = context.getSharedPreferences(
            "kaveh", Context.MODE_PRIVATE)
        val k = key(group)
        return when (result) {
            is HappResult.Profile -> {
                val enable = routingEnable
                    ?: (result.action == HappAction.ON_ADD)
                prefs.edit()
                    .putString(k, HappRouting.toJson(
                        result.profile))
                    .putBoolean(k + "_on", enable)
                    .putString(k + "_name",
                        result.profile.name)
                    .apply()
                if (enable)
                    "مسیریابی Happ «${result.profile.name}» فعال شد"
                else
                    "مسیریابی Happ «${result.profile.name}» ذخیره شد (خاموشه)"
            }
            is HappResult.Off -> {
                prefs.edit().putBoolean(k + "_on", false)
                    .apply()
                "مسیریابی Happ خاموش شد"
            }
            is HappResult.RemoteUrl -> {
                AppLog.add("پروفایل Happ لینک راه دوره؛ " +
                    "خودکار دانلود نمی‌شه")
                null
            }
            is HappResult.Invalid -> {
                AppLog.add("پروفایل Happ نامعتبر بود؛ " +
                    "مسیریابی قبلی موند")
                null
            }
        }
    }

    fun profileName(context: Context, group: String): String? =
        context.getSharedPreferences("kaveh",
            Context.MODE_PRIVATE)
            .getString(key(group) + "_name", null)

    fun isEnabled(context: Context, group: String): Boolean =
        context.getSharedPreferences("kaveh",
            Context.MODE_PRIVATE)
            .getBoolean(key(group) + "_on", false)

    fun setEnabled(context: Context, group: String,
                   on: Boolean) {
        context.getSharedPreferences("kaveh",
            Context.MODE_PRIVATE).edit()
            .putBoolean(key(group) + "_on", on).apply()
    }

    // Category allowlists derived from the geo files the
    // core will actually load (filesDir/geo, where XrayEnv
    // extracts/updates them), cached by size+mtime so the
    // ~30 MB of .dat files are scanned once per geo version,
    // not per connect. Without allowlists a custom/unknown
    // geosite:/geoip: category (e.g. from a profile whose
    // Geoipurl/Geositeurl Kaveh never fetches) reached the
    // core and it refused the WHOLE config.
    @Volatile private var geoCacheKey: String? = null
    @Volatile private var geoCache:
        Pair<Set<String>, Set<String>>? = null

    private fun geoAllowlists(context: Context):
            Pair<Set<String>, Set<String>> {
        val dir = File(context.filesDir, "geo")
        val geoip = File(dir, "geoip.dat")
        val geosite = File(dir, "geosite.dat")
        val cacheKey = listOf(geoip, geosite).joinToString("|") {
            "${it.length()}:${it.lastModified()}" }
        geoCache?.let {
            if (geoCacheKey == cacheKey) return it }
        // Unreadable/malformed geo -> EMPTY allowlists, so
        // compile() drops every geo entry with a warning
        // instead of passing an unknown category to the
        // core. Non-geo rules still apply.
        fun categories(f: File): Set<String> = try {
            if (f.isFile && f.length() in 1..64_000_000)
                HappRouting.geoCategories(f.readBytes())
                    ?: emptySet()
            else emptySet()
        } catch (e: Exception) { emptySet() }
        val result = categories(geosite) to categories(geoip)
        geoCacheKey = cacheKey
        geoCache = result
        return result
    }

    /** Compiled profile for [group], or null when absent/off.
     *  allowDirectCatchAll stays false: GlobalProxy=false
     *  never silently turns unmatched traffic direct. */
    fun compiled(context: Context, group: String,
                 geoAvailable: Boolean): HappCompiled? {
        val prefs = context.getSharedPreferences(
            "kaveh", Context.MODE_PRIVATE)
        val k = key(group)
        if (!prefs.getBoolean(k + "_on", false)) return null
        val json = prefs.getString(k, null) ?: return null
        val parsed = HappRouting.parseJson(json)
        val profile = (parsed as? HappResult.Profile)
            ?.profile ?: return null
        val (knownGeosite, knownGeoip) =
            if (geoAvailable) geoAllowlists(context)
            else emptySet<String>() to emptySet()
        return HappRouting.compile(profile,
            HappCompileOptions(
                geoAvailable = geoAvailable,
                knownGeosite = knownGeosite,
                knownGeoip = knownGeoip))
    }
}
