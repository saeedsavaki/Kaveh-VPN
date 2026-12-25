package app.kaveh.vpn

import android.app.Activity
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.*
import androidx.compose.animation.core.*
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.kaveh.vpn.core.*
import app.kaveh.vpn.core.masque.MasqueVHttp
import app.kaveh.vpn.service.KavehVpnService
import app.kaveh.vpn.service.XrayEnv
import app.kaveh.vpn.service.OpenVpnEngine
import android.hardware.Sensor
import android.hardware.SensorEvent
import android.hardware.SensorEventListener
import android.hardware.SensorManager
import androidx.compose.foundation.Canvas
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.input.nestedscroll.NestedScrollConnection
import androidx.compose.ui.input.nestedscroll.NestedScrollSource
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.clipPath
import androidx.compose.ui.graphics.drawscope.rotate
import java.io.File
import java.util.Base64
import java.util.zip.ZipInputStream
import app.kaveh.vpn.service.VpnState
import app.kaveh.vpn.service.RankingWorker
import app.kaveh.vpn.service.AutoConnectService
import app.kaveh.vpn.service.ConfigStoreLock
import app.kaveh.vpn.service.mergeStoredTestFields
import app.kaveh.vpn.service.SecureConfigStore
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.telephony.TelephonyManager
import libv2ray.Libv2ray
import kotlinx.coroutines.*
import java.net.HttpURLConnection
import java.net.URL

private val Navy = Color(0xFF0A1128)
// Saeid 2026-12-23: less glass, more readability. Cards and
// buttons are near-opaque navy now (93%/95%); the Derafsh
// flag behind them is a faint backdrop, not something the
// text has to fight with.
private val NavyCard = Color(0xEE16264D) // card: barely glass
private val NavyBar = Color(0xF20D1730) // bar / inner buttons
// One fill for everything INSIDE a card (chips, inner
// buttons, pills, text fields): same near-opaque navy
// everywhere, so text stays readable over the flag.
private val GlassInner = NavyBar

/** Uniform glass colours for every text field. */
@Composable
private fun glassFieldColors() = OutlinedTextFieldDefaults.colors(
    focusedContainerColor = GlassInner,
    unfocusedContainerColor = GlassInner,
    disabledContainerColor = GlassInner,
    focusedTextColor = Cream, unfocusedTextColor = Cream,
    disabledTextColor = Muted,
    focusedLabelColor = Gold, unfocusedLabelColor = Muted,
    disabledLabelColor = Muted,
    cursorColor = Gold,
    focusedBorderColor = Gold,
    unfocusedBorderColor = Muted.copy(alpha = 0.6f),
    disabledBorderColor = Muted.copy(alpha = 0.4f))

/**
 * Boolean pref as fresh state: re-reads on key change and
 * follows external writes (the anti-filter auto-test flips
 * "fragment" in prefs directly; the Fragment switch used to
 * keep showing its stale remembered value).
 */
@Composable
private fun rememberPrefBoolean(
    prefs: android.content.SharedPreferences, key: String,
    default: Boolean = false): MutableState<Boolean> {
    val state = remember(key) {
        mutableStateOf(prefs.getBoolean(key, default)) }
    DisposableEffect(prefs, key) {
        val listener = android.content.SharedPreferences
            .OnSharedPreferenceChangeListener { sp, changed ->
                if (changed == key || changed == null)
                    state.value = sp.getBoolean(key, default)
            }
        prefs.registerOnSharedPreferenceChangeListener(listener)
        state.value = prefs.getBoolean(key, default)
        onDispose {
            prefs.unregisterOnSharedPreferenceChangeListener(listener)
        }
    }
    return state
}

@Composable
private fun rememberPrefFloat(
    prefs: android.content.SharedPreferences, key: String,
    default: Float): MutableState<Float> {
    val state = remember(key) {
        mutableStateOf(prefs.getFloat(key, default)) }
    DisposableEffect(prefs, key) {
        val listener = android.content.SharedPreferences
            .OnSharedPreferenceChangeListener { sp, changed ->
                if (changed == key || changed == null)
                    state.value = sp.getFloat(key, default)
            }
        prefs.registerOnSharedPreferenceChangeListener(listener)
        state.value = prefs.getFloat(key, default)
        onDispose {
            prefs.unregisterOnSharedPreferenceChangeListener(listener)
        }
    }
    return state
}

/**
 * Flag height that fits a short screen whole: width-derived
 * height capped by screen height, leaving room for the
 * hanging ribbons (~0.15 of flag height below the frame),
 * the wave amplitude and the neon halo stroke. Pure, tested.
 */
internal fun flagHeightPx(w: Float, h: Float): Float {
    if (!w.isFinite() || !h.isFinite() || w <= 0f || h <= 0f)
        return 0f
    val halo = w * 0.034f
    return minOf(w * 0.94f / 1.45f, (h - halo) / 1.18f)
        .coerceAtLeast(0f).takeIf { it.isFinite() } ?: 0f
}

/** Total vertical extent incl. ribbons/wave/halo. */
internal fun flagExtentPx(w: Float, h: Float): Float =
    flagHeightPx(w, h) * 1.18f + w * 0.034f

/**
 * Parallax shift after one consumed scroll delta (dp).
 * Incremental + clamped at the shift itself: the old code
 * clamped the accumulated scroll at ±720dp, so after a long
 * scroll the flag sat pinned through a dead zone of reverse
 * scrolling before it moved again. Same direction/magnitude
 * as before (0.05 of scroll, ±36dp), responds immediately
 * in both directions. Pure, tested.
 */
internal fun flagShiftAfterScroll(currentShiftDp: Float,
                                  consumedYDp: Float): Float {
    if (!currentShiftDp.isFinite() || !consumedYDp.isFinite())
        return 0f
    return (currentShiftDp + consumedYDp * 0.05f)
        .coerceIn(-36f, 36f)
}

/** Shake sensitivity from prefs, sanitized: a corrupt
 *  NaN/out-of-range float crashed the Slider. Pure, tested. */
internal fun sanitizeShakeSensitivity(v: Float): Float =
    if (v.isFinite()) v.coerceIn(1.2f, 3.0f) else 1.8f

/** Saveable key for a server filter chip. */
internal fun serverFilterKey(f: ServerFilter): String = when (f) {
    ServerFilter.All -> "ALL"
    ServerFilter.OpenVpnUdp -> "OVPN_UDP"
    ServerFilter.OpenVpnTcp -> "OVPN_TCP"
    ServerFilter.XrayFamily -> "XRAY"
    is ServerFilter.ByProtocol -> "P:" + f.protocol.name
}

/** "ALL" = the All chip (default). Null for junk keys:
 *  ServerFilters.resolve then defaults to All. */
internal fun serverFilterFromKey(key: String): ServerFilter? =
    when {
        key == "ALL" -> ServerFilter.All
        key == "OVPN_UDP" -> ServerFilter.OpenVpnUdp
        key == "OVPN_TCP" -> ServerFilter.OpenVpnTcp
        key == "XRAY" -> ServerFilter.XrayFamily
        key.startsWith("P:") -> Protocol.entries
            .firstOrNull { it.name == key.removePrefix("P:") }
            ?.let { ServerFilter.ByProtocol(it) }
        else -> null
    }

/**
 * A single http(s) URL with a path or query is a subscription,
 * even with userinfo (https://user:pass@host/sub?token=… used
 * to become one fake HTTP-proxy config, path/token dropped).
 * A bare host[:port] with userinfo and no path/query stays an
 * HTTP proxy link. Same rule for paste, clipboard and QR.
 */
internal fun looksLikeSubscriptionUrl(text: String): Boolean {
    val t = text.trim()
    if (t.isEmpty() || t.any { it.isWhitespace() }) return false
    val uri = runCatching { java.net.URI(t) }.getOrNull()
        ?: return false
    if (uri.scheme?.lowercase() !in setOf("http", "https"))
        return false
    if (uri.host.isNullOrBlank()) return false
    val path = uri.path.orEmpty()
    // http://user:pass@host:8080#MyProxy is an HTTP proxy
    // LINK: with userinfo and no path/query the fragment is
    // the config name, not a subscription token.
    if (!uri.userInfo.isNullOrBlank() &&
        (path.isBlank() || path == "/") && uri.query.isNullOrBlank())
        return false
    // A fragment can carry the subscription token too
    // (https://host/#token): that is a subscription, and the
    // fragment is stripped before the actual request.
    return (path.isNotBlank() && path != "/") ||
        !uri.query.isNullOrBlank() ||
        !uri.fragment.isNullOrBlank()
}

/** Test URL must be a real http(s) URL with a host. */
internal fun isValidTestUrl(text: String): Boolean {
    val t = text.trim()
    if (t.isEmpty() || t.any { it.isWhitespace() }) return false
    val uri = runCatching { java.net.URI(t) }.getOrNull()
        ?: return false
    return uri.scheme?.lowercase() in setOf("http", "https") &&
        !uri.host.isNullOrBlank()
}

internal const val MAX_IMPORT_FILE_BYTES = 5 * 1024 * 1024

/** Read an import file with a hard size cap; null = too big
 *  (an unbounded readText could OOM on a picked video/zip). */
internal fun readCappedText(input: java.io.InputStream,
                            maxBytes: Int = MAX_IMPORT_FILE_BYTES):
        String? {
    val out = java.io.ByteArrayOutputStream()
    val buf = ByteArray(8192)
    var total = 0
    while (true) {
        val n = input.read(buf)
        if (n < 0) break
        total += n
        if (total > maxBytes) return null
        out.write(buf, 0, n)
    }
    return out.toString(Charsets.UTF_8.name())
}

/** Picker initial ticks: ONLY already-tested-successful
 *  candidates. Untested ones start unticked — ticking
 *  thousands of untested provider servers by default added
 *  them all sight unseen. */
internal fun initiallyChecked(candidates: List<ServerConfig>):
        Set<String> = candidates
    .filter { it.pingMs != null &&
        it.params["test_error"] == null }
    .map { it.key }.toSet()

/** Clipboard text with itemCount/try-catch/size guards.
 *  Null = empty, unreadable, or over the paste cap. */
internal const val MAX_PASTE_CHARS = 5 * 1024 * 1024

/** Paste text kept in saved-instance-state only up to this
 *  size: rememberSaveable with the old 200k cap put ~400KB
 *  (UTF-16) into the saved-state bundle and risked
 *  TransactionTooLargeException on rotation/backgrounding.
 *  Longer pastes live in memory only. Pure, tested. */
internal const val MAX_SAVEABLE_PASTE_CHARS = 16_384
internal fun saveablePasteText(text: String): String =
    if (text.length <= MAX_SAVEABLE_PASTE_CHARS) text else ""

internal fun readClipboardText(context: Context): String? = try {
    val cm = context.getSystemService(ClipboardManager::class.java)
    val clip = cm?.primaryClip
    if (clip == null || clip.itemCount == 0) null
    else clip.getItemAt(0)?.coerceToText(context)?.toString()
        ?.takeIf { it.length <= MAX_PASTE_CHARS }
} catch (e: Exception) { null }

/** Copy to clipboard with a size cap + try-catch: the
 *  clipboard transaction limit (~1 MB) used to crash backup
 *  copy for large provider imports. Returns false = not
 *  copied (too big or clipboard refused). */
internal fun copyToClipboard(context: Context, label: String,
                             text: String): Boolean {
    if (text.length > 900_000) return false
    return try {
        val cm = context.getSystemService(
            ClipboardManager::class.java) ?: return false
        val clip = android.content.ClipData
            .newPlainText(label, text)
        // Backup/log copies can carry credentials; keep
        // Android 13+ clipboard preview from showing them.
        if (android.os.Build.VERSION.SDK_INT >= 33)
            clip.description.extras =
                android.os.PersistableBundle().apply {
                    putBoolean("android.content.extra" +
                        ".IS_SENSITIVE", true) }
        cm.setPrimaryClip(clip)
        true
    } catch (e: Exception) { false }
}

/**
 * Parse a manual server field: bare host, host:port,
 * [IPv6]:port, or a pasted URL (scheme/path/query stripped).
 * Returns host to port-or-null, or null when unusable.
 */
internal fun parseManualHostPort(raw: String):
        Pair<String, Int?>? {
    var t = raw.trim()
    if (t.isEmpty() || t.any { it.isWhitespace() }) return null
    if ("://" in t) {
        val uri = runCatching { java.net.URI(t) }.getOrNull()
            ?: return null
        val host = uri.host ?: return null
        return host to uri.port.takeIf { it > 0 }
    }
    t = t.substringBefore('/').substringBefore('?')
        .substringBefore('#')
    if (t.startsWith("[")) {
        val close = t.indexOf(']')
        if (close < 0) return null
        val host = t.substring(1, close)
        val rest = t.substring(close + 1)
        val port = when {
            rest.isEmpty() -> null
            rest.startsWith(":") ->
                rest.drop(1).toIntOrNull() ?: return null
            else -> return null
        }
        return if (IpValidation.isValidIpv6(host))
            host to port else null
    }
    val colons = t.count { it == ':' }
    return when {
        colons == 0 -> t to null
        colons == 1 -> {
            val host = t.substringBefore(':')
            val port = t.substringAfter(':').toIntOrNull()
                ?: return null
            if (host.isBlank()) null else host to port
        }
        // Bare IPv6 without brackets: whole thing is the host.
        else -> if (IpValidation.isValidIpv6(t)) t to null
            else null
    }
}

/** Host sanity for manual add: IP literal or dotted hostname. */
internal fun isValidManualHost(host: String): Boolean =
    IpValidation.isValidIp(host) ||
        Regex("^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?" +
            "(\\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$")
            .matches(host) ||
        Regex("^[A-Za-z0-9][A-Za-z0-9-]*$").matches(host)

/** After a picker test: success ticks, a real failure
 *  unticks, an infra failure leaves the tick alone (the
 *  server was never actually tested). */
internal fun checkedAfterResult(checked: Set<String>, id: String,
                                r: HandshakeResult): Set<String> =
    when {
        r.ok -> checked + id
        r.infraError -> checked
        else -> checked - id
    }

/** Short English card error for a picker failure. */
internal fun candidateTestError(detail: String): String =
    TestResultMerge.shortError(detail)

/**
 * Duplicate config ids crash LazyColumn (duplicate keys).
 * Dedupe on load/save keeping the NEWEST copy per id: highest
 * last_tested_ms wins, ties keep the later occurrence (append
 * order = newer import). First-occurrence id order is kept.
 * Pure, tested.
 */
internal fun dedupeConfigsKeepNewest(
        configs: List<ServerConfig>): List<ServerConfig> {
    if (configs.size < 2) return configs
    val best = LinkedHashMap<Pair<String, String>, ServerConfig>()
    for (cfg in configs) {
        val prev = best[cfg.id to cfg.group]
        if (prev == null) {
            best[cfg.id to cfg.group] = cfg
        } else {
            val prevAt = prev.params["last_tested_ms"]
                ?.toLongOrNull() ?: 0L
            val cfgAt = cfg.params["last_tested_ms"]
                ?.toLongOrNull() ?: 0L
            if (cfgAt >= prevAt) best[cfg.id to cfg.group] = cfg
        }
    }
    return if (best.size == configs.size) configs
        else best.values.toList()
}

/** Paste/clipboard cap with an explicit truncated flag: the
 *  old silent take(200_000) imported half a config list with
 *  no word to the user. Pure, tested. */
internal const val MAX_PASTE_FIELD_CHARS = 200_000
internal fun capPasteText(text: String,
        cap: Int = MAX_PASTE_FIELD_CHARS): Pair<String, Boolean> =
    if (text.length <= cap) text to false
    else text.take(cap) to true

/** Manual OpenConnect params: the gateway family MUST be
 *  stored (ocProtocol) or GP/Pulse/F5 servers were dialed as
 *  AnyConnect and never connected. Group/OTP ride along only
 *  when typed. Pure, tested. */
internal val OC_PROTOCOLS = listOf("nc", "gp", "pulse", "f5")
internal fun manualOcParams(ocProtocol: String, authGroup: String,
                            otp: String): Map<String, String> {
    val proto = ocProtocol.trim().lowercase()
        .takeIf { it in OC_PROTOCOLS } ?: "nc"
    val out = mutableMapOf("ocProtocol" to proto)
    authGroup.trim().takeIf { it.isNotEmpty() }
        ?.let { out["authGroup"] = it }
    otp.trim().takeIf { it.isNotEmpty() }
        ?.let { out["otp"] = it }
    return out
}

/** Settings keys that only take effect at the next connect:
 *  toggling them while connected/connecting must say so
 *  instead of silently doing nothing. Pure, tested. */
/** Kill-switch-off release (bug 7): only a held blackhole
 *  in IDLE may be released by the toggle; mid-switch
 *  CONNECTING (held from previous) must not be cancelled. */
/** Installed versionName, single source (bug 38:
 *  hardcoded v0.3/0.4 strings drifted from gradle). */
internal fun installedVersionName(
        context: android.content.Context): String =
    runCatching {
        context.packageManager.getPackageInfo(
            context.packageName, 0).versionName
    }.getOrNull()?.takeIf { it.isNotBlank() } ?: "?"

internal fun killSwitchReleaseShouldStop(
        phaseName: String, held: Boolean,
        connected: Boolean): Boolean =
    phaseName == "IDLE" && held && !connected

internal fun toggleNeedsReconnect(key: String): Boolean =
    key in setOf("split_tunnel", "proxy_mode",
        "connection_sharing", "fragment", "mux", "noise",
        "iran_direct", "ipv6", "antifilter_auto")

/**
 * Bounded gate for native Xray delay probes. The native call
 * blocks and ignores coroutine cancellation, so:
 *  - it runs on a dedicated bounded dispatcher (8 threads),
 *    never the unbounded IO pool;
 *  - the permit is acquired and released INSIDE the native
 *    task, so a caller timeout cannot release it while the
 *    native call is still running;
 *  - the caller still gets its timeout honoured (await is
 *    cancellable, the task itself is not cancelled).
 * [block] builds its JSON after the permit is held, so queued
 * probes do not each pin a built config in memory.
 */
internal object XrayProbeGate {
    const val MAX_CONCURRENT = 8
    private val dispatcher = java.util.concurrent.Executors
        .newFixedThreadPool(MAX_CONCURRENT) { r ->
            Thread(r, "kaveh-xray-probe").apply { isDaemon = true }
        }.asCoroutineDispatcher()
    private val permits =
        kotlinx.coroutines.sync.Semaphore(MAX_CONCURRENT)
    private val scope = CoroutineScope(dispatcher + SupervisorJob())

    /** -1 on timeout/failure; [timeoutMs] bounds the caller,
     *  the permit stays held until [block] actually returns. */
    suspend fun measure(timeoutMs: Long,
                        block: () -> Long): Long {
        if (timeoutMs <= 0) return -1L
        val enqueuedAt = System.currentTimeMillis()
        // Result, never throw inside async: a builder error
        // must not poison the gate scope for later probes.
        val deferred = scope.async {
            permits.acquire()
            try {
                if (System.currentTimeMillis() - enqueuedAt >
                    timeoutMs) Result.success(-1L)
                else Result.success(block())
            } catch (e: IllegalArgumentException) {
                Result.failure(e)
            } catch (e: Exception) {
                Result.success(-1L)
            } finally {
                permits.release()
            }
        }
        val result = try {
            withTimeoutOrNull(timeoutMs) { deferred.await() }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            null
        } ?: return -1L
        // Persian builder reason reaches the card.
        result.exceptionOrNull()?.let { throw it }
        return result.getOrDefault(-1L)
    }
}
private val Gold = Color(0xFFD4AF37)
private val Cream = Color(0xFFE8D9A8)
private val Muted = Color(0xFF9AA7C7)

/**
 * Animated Derafsh Kaviani flag background (Saeid 2026-12-22:
 * «پرچم کاویانی کامل به کادر دورش انیمیشنی بره پشتش»).
 * The WHOLE flag, frame included, sits inside the screen
 * (inset on every side, wave amplitude smaller than the
 * inset so nothing ever clips) BEHIND the translucent glass
 * cards. Saeid's flag rules (2026-12-20): large purple
 * field, only a thin red border, four large yellow oval
 * petals diagonally with a clear gap from the centre
 * flower, exactly four yellow circles between them. One cheap Canvas, 9s wave cycle;
 * no live blur (RenderEffect over the whole screen costs
 * GPU/battery). Saeid 2026-12-23: the flag is a FAINT
 * backdrop now (alphas halved) and cards are near-opaque,
 * so text stays readable; the flag shows in the gaps.
 */
@Composable
private fun DerafshFlagBackground(
    // Shift is a State read ONLY inside the draw phase:
    // reading it in composition recomposed the whole page
    // on every parallax frame.
    shiftDp: State<Float>,
    resumed: Boolean = true,
) {
    // Wave capped at ~8fps with real-time phase: a 9s
    // gentle wave does not need a 60/120Hz redraw of the
    // whole canvas (battery). Stops while not resumed.
    val phaseState = remember { mutableFloatStateOf(0f) }
    LaunchedEffect(resumed) {
        if (!resumed) return@LaunchedEffect
        var last = System.currentTimeMillis()
        while (true) {
            delay(125)
            val now = System.currentTimeMillis()
            phaseState.floatValue =
                (phaseState.floatValue +
                    (2 * Math.PI).toFloat() *
                        (now - last).toFloat() / 9000f) %
                    (2 * Math.PI).toFloat()
            last = now
        }
    }
    Canvas(Modifier.fillMaxSize()) {
        drawRect(Color(0xFF0A1128))
        val phase = phaseState.floatValue
        val shiftPx = shiftDp.value.dp.toPx()
        val w = size.width; val h = size.height
        // Flag bounds (Saeid 2026-12-22): NOT a separate
        // panel in the empty gap («نگفتم بزار تو پنل گفتم
        // بزار پشت اینا شیشه‌ای اون پشت»). The complete
        // flag, real ~1.45:1 aspect, frame and ribbons
        // included, sits BEHIND the glass sections: emblem
        // behind the Location card, lower frame behind the
        // Ping card, ribbons ending above the gold button
        // so nothing is cropped or swallowed. The glass
        // (NavyCard alpha) lets it show through the cards.
        // Short screen: cap height by the screen (ribbons +
        // halo included) and shrink width with it, so the
        // whole flag is never clipped top or bottom.
        val flagH = flagHeightPx(w, h)
        // Zero/degenerate size: background only, no NaN wave
        // math (division by flagW = 0).
        if (flagH <= 0f || !flagH.isFinite()) return@Canvas
        val flagW = flagH * 1.45f
        val left = (w - flagW) / 2f; val right = left + flagW
        // Keep the usual centre on a tall screen; on a short
        // one move up just enough for the ribbons, and clamp
        // parallax shift to the real slack so scrolling can
        // never push the flag out of frame either.
        val haloHalf = w * 0.034f / 2f
        val topExt = flagH * 0.512f + haloHalf
        val bottomExt = flagH * 0.65f + haloHalf
        val cy0 = (h * 0.50f).coerceIn(topExt,
            maxOf(topExt, h - bottomExt))
        val cyFlag = cy0 + shiftPx.coerceIn(
            topExt - cy0, maxOf(topExt, h - bottomExt) - cy0)
        val top = cyFlag - flagH / 2f
        val bottom = cyFlag + flagH / 2f
        val amp = flagH * 0.012f // gentle wave, frame stays in
        fun wave(x: Float): Float = kotlin.math.sin(
            ((x - left) / (right - left) * 2.2f * Math.PI + phase)
                .toDouble()).toFloat() * amp
        // Cloth outline: wavy top/bottom, sides join them.
        val cloth = Path()
        cloth.moveTo(left, top + wave(left))
        var x = left
        while (x <= right) {
            cloth.lineTo(x, top + wave(x)); x += w / 32f
        }
        cloth.lineTo(right, bottom + wave(right))
        x = right
        while (x >= left) {
            cloth.lineTo(x, bottom + wave(x)); x -= w / 32f
        }
        cloth.close()
        drawPath(cloth, Color(0xFF4C1D95).copy(alpha = 0.50f))
        // Moving light/shade folds inside the cloth only.
        clipPath(cloth) {
            var fx = left
            while (fx < right) {
                val shade = kotlin.math.sin(
                    ((fx - left) / (right - left) * 4.4f * Math.PI +
                        phase).toDouble()).toFloat()
                drawRect(
                    if (shade > 0) Color.White.copy(alpha = shade * 0.03f)
                    else Color.Black.copy(alpha = -shade * 0.08f),
                    topLeft = Offset(fx, top - amp),
                    size = Size(w / 32f + 1f, bottom - top + amp * 2))
                fx += w / 32f
            }
        }
        // Emblem, Saeid's exact rules (2026-12-20): large
        // purple field, ONLY a thin red border around it,
        // four LARGE yellow oval petals diagonally with a
        // clear gap from the centre flower, exactly four
        // yellow circles between the petals.
        val cx = w / 2f; val cy = cyFlag
        // Petal tips reach ~0.33*flagH from centre, like the
        // shield reference; emblem never touches the frame.
        val r = flagH * 0.24f
        val gold = Color(0xFFFFD23F).copy(alpha = 0.50f)
        // Soft neon glow behind the emblem (one radial disc,
        // no blur pass: battery-safe).
        drawCircle(
            Brush.radialGradient(listOf(
                Color(0xFFFFC61A).copy(alpha = 0.08f),
                Color.Transparent)),
            radius = r * 1.55f, center = Offset(cx, cy))
        for (angle in listOf(45f, 135f, 225f, 315f)) {
            rotate(angle, Offset(cx, cy)) {
                // Inner tip at 0.40r: clear gap from flower.
                drawOval(gold,
                    topLeft = Offset(cx + r * 0.40f, cy - r * 0.21f),
                    size = Size(r * 0.98f, r * 0.40f))
            }
        }
        for ((dx, dy) in listOf(0f to -1f, 0f to 1f, -1f to 0f, 1f to 0f))
            drawCircle(gold, r * 0.135f,
                Offset(cx + dx * r * 0.70f, cy + dy * r * 0.70f))
        // Centre flower: small ring of petals + centre disc.
        for (i in 0 until 12) {
            rotate(i * 30f, Offset(cx, cy)) {
                drawOval(gold,
                    topLeft = Offset(cx + r * 0.10f, cy - r * 0.055f),
                    size = Size(r * 0.17f, r * 0.11f))
            }
        }
        drawCircle(gold, r * 0.09f, Offset(cx, cy))
        // Border like the shield flag: turquoise outer line,
        // thin red inner line, both following the wave.
        // Neon glow: wide faint turquoise halo under the line.
        drawPath(cloth, Color(0xFF22D3EE).copy(alpha = 0.15f),
            style = Stroke(width = w * 0.034f))
        // Gold outer line, then turquoise, like the shield.
        drawPath(cloth, Color(0xFFD4AF37).copy(alpha = 0.55f),
            style = Stroke(width = w * 0.020f))
        drawPath(cloth, Color(0xFF22D3EE).copy(alpha = 0.50f),
            style = Stroke(width = w * 0.013f))
        val bin = w * 0.016f
        val innerB = Path()
        innerB.moveTo(left + bin, top + bin + wave(left + bin))
        var bx = left + bin
        while (bx <= right - bin) {
            innerB.lineTo(bx, top + bin + wave(bx)); bx += w / 32f
        }
        innerB.lineTo(right - bin, bottom - bin + wave(right - bin))
        bx = right - bin
        while (bx >= left + bin) {
            innerB.lineTo(bx, bottom - bin + wave(bx)); bx -= w / 32f
        }
        innerB.close()
        drawPath(innerB, Color(0xFFB91C1C).copy(alpha = 0.50f),
            style = Stroke(width = w * 0.006f))
        // Three hanging ribbons under the flag (purple,
        // turquoise, red), swaying with the same phase.
        // Ribbons hang from under the flag centre, fully
        // below the frame so no button can swallow them.
        val sway = kotlin.math.sin(phase.toDouble()).toFloat() * w * 0.010f
        val ribbons = listOf(
            Color(0xFFB91C1C) to -w * 0.055f,
            Color(0xFF14B8C4) to -w * 0.018f,
            Color(0xFF5B21B6) to w * 0.019f)
        for ((color, off) in ribbons) {
            val rx = cx + off
            val ry = bottom + wave(rx) - flagH * 0.01f
            val len = flagH * 0.16f
            val ribbon = Path()
            ribbon.moveTo(rx, ry)
            ribbon.quadraticBezierTo(
                rx - w * 0.045f + sway, ry + len * 0.55f,
                rx - w * 0.020f + sway, ry + len)
            ribbon.quadraticBezierTo(
                rx + w * 0.030f + sway, ry + len * 0.55f,
                rx + w * 0.037f, ry)
            ribbon.close()
            drawPath(ribbon, color.copy(alpha = 0.50f))
            drawPath(ribbon, Color(0xFFD4AF37).copy(alpha = 0.40f),
                style = Stroke(width = w * 0.003f))
        }
    }
}
private val Green = Color(0xFF4ADE80)

/** App language (Saeid): Persian / English switch in Settings.
 *  Lang.t(fa, en) picks by current language; layout direction
 *  follows it at the root. */
object Lang {
    var fa by mutableStateOf(true)
    fun t(faText: String, enText: String): String =
        if (fa) faText else enText
}

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Offline provider catalog + VPN Gate snapshot from assets,
        // so account import works with no other VPN (Iran filtering
        // blocks the providers' own list domains).
        // NOTE: asset names must not end in .gz — AGP strips and
        // decompresses those, so assets.open(name.gz) would fail
        // silently and offline import would be empty on device.
        try {
            ProviderCatalog.initFromAsset(
                assets.open(ProviderCatalog.ASSET_NAME).readBytes())
        } catch (e: Exception) {
            AppLog.add("کاتالوگ داخلی لود نشد: " +
                CoreLogMask.mask(e.message ?: ""))
        }
        try {
            VpnGate.initFromAsset(
                assets.open(VpnGate.ASSET_NAME).readBytes())
        } catch (e: Exception) {
            AppLog.add("اسنپ‌شات VPN Gate لود نشد: " +
                CoreLogMask.mask(e.message ?: ""))
        }
        VpnState.appContext = applicationContext
        // Foreground-service notification (with the stop
        // button) needs POST_NOTIFICATIONS on Android 13+.
        // Ask ONCE ever: re-requesting on every launch after
        // a denial nagged the user each open.
        val prefs = getSharedPreferences("kaveh", MODE_PRIVATE)
        if (android.os.Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(
                android.Manifest.permission.POST_NOTIFICATIONS) !=
                android.content.pm.PackageManager.PERMISSION_GRANTED &&
            !prefs.getBoolean("notif_perm_asked", false)) {
            prefs.edit().putBoolean("notif_perm_asked", true)
                .apply()
            requestPermissions(arrayOf(
                android.Manifest.permission.POST_NOTIFICATIONS), 7)
        }
        setContent { KavehApp() }
    }
}

private enum class Tab { HOME, SERVERS, LOG, SETTINGS }
private enum class Screen { MAIN, ADD, MANUAL, PROVIDER, VPNGATE, QR, WARP, SUBS }

@Composable
fun KavehApp() {
    val context = LocalContext.current
    val prefs = remember { context.getSharedPreferences("kaveh", Context.MODE_PRIVATE) }
    Lang.fa = prefs.getString("language", "fa") != "en"
    var tab by rememberSaveable { mutableStateOf(Tab.HOME) }
    var screen by rememberSaveable { mutableStateOf(Screen.MAIN) }
    // Async initial load: decrypt+gunzip+parse of a big
    // store (provider thousands) on the main thread froze
    // cold start / ANR'd. Loading overlay below blocks
    // interaction until the real list lands, so no save
    // can overwrite the store with the empty placeholder.
    var configs by remember {
        mutableStateOf<List<ServerConfig>>(emptyList()) }
    var configsLoaded by remember { mutableStateOf(false) }
    // Config-store read failure (2026-12-24): clear Persian
    // banner + recovery button instead of a silent empty
    // list. Set from SecureConfigStore after load.
    var storeError by remember { mutableStateOf<String?>(null) }
    var history by remember {
        mutableStateOf<List<HistoryPoint>>(emptyList()) }
    val scope = rememberCoroutineScope()
    LaunchedEffect(Unit) {
        val loaded = withContext(Dispatchers.IO) {
            loadConfigs(context, prefs) to loadHistory(context)
        }
        configs = loaded.first
        history = loaded.second
        storeError = SecureConfigStore.lastReadError
        configsLoaded = true
    }
    // Serializes history writes in submission order: parallel
    // IO launches could land an older snapshot after a newer
    // one and silently drop the newest points.
    val historyMutex = remember {
        kotlinx.coroutines.sync.Mutex() }
    // One batch history write per sweep, on IO: the old
    // per-config recordHistory rewrote the file dozens of
    // times on the main thread after every test-all.
    fun recordHistoryBatch(fresh: List<ServerConfig>) {
        val now = System.currentTimeMillis()
        val points = fresh
            .filter { it.pingMs != null &&
                it.params["test_error"] == null }
            .map { HistoryPoint(now, it.pingMs, it.speedMbps,
                it.city.ifBlank { it.name }) }
        if (points.isEmpty()) return
        history = History.appendBatch(history, points, now)
        val snapshot = history
        scope.launch {
            historyMutex.lock()
            try {
                withContext(Dispatchers.IO) {
                    saveHistory(context, snapshot) }
            } finally {
                historyMutex.unlock()
            }
        }
    }
    var selectedId by remember { mutableStateOf(prefs.getString("selected", null)) }
    var connected by remember { mutableStateOf(VpnState.connected) }
    var connecting by remember { mutableStateOf(false) }
    var statusMsg by remember { mutableStateOf("") }
    // A status/error belongs to ONE screen (Saeid screenshot
    // 2026-12-21: an old L2TP connect error sat on top of the
    // Add sub-page). Connection errors are owned by MAIN and
    // never render on Add or its sub-screens; each sub-screen
    // only shows notes it raised itself.
    var statusScreen by remember { mutableStateOf(Screen.MAIN) }
    fun setStatus(msg: String, owner: Screen) {
        // Mask at this funnel too: status text often carries
        // a raw engine/provider error, which can echo
        // passwords/tokens/UUIDs into the UI and the log.
        val clean = VpnState.maskedError(msg)
        statusMsg = clean; statusScreen = owner
        if (clean.isNotBlank() &&
            !clean.startsWith("در حال تست") &&
            !clean.contains("/96") &&
            !Regex("\\d+/\\d+").containsMatchIn(clean))
            AppLog.add(clean)
    }
    fun statusFor(owner: Screen): String =
        if (statusScreen == owner) statusMsg else ""
    // Leaving MAIN also clears the message, so a stale connect
    // error does not greet the user again on return.
    LaunchedEffect(screen) {
        if (screen != Screen.MAIN) statusMsg = ""
    }
    var leak by remember {
        mutableStateOf(LeakCheckResult(null, emptyList(), null, false))
    }
    // Traffic info per subscription section: one global
    // value showed the last-imported sub's quota for every
    // sub. Keyed by section group.
    var subInfos by remember {
        mutableStateOf<Map<String, SubscriptionInfo>>(emptyMap()) }
    // Bumped after sub delete/refresh so the management
    // screen re-reads the registry.
    var subsVersion by remember { mutableIntStateOf(0) }
    // Per-subscription import generation: a newer import
    // (or a delete) bumps it, so an older in-flight fetch
    // can never overwrite the newer result or resurrect a
    // deleted subscription.
    val subGenerations = remember { mutableMapOf<String, Int>() }
    fun nextSubGeneration(group: String): Int =
        synchronized(subGenerations) {
            val next = (subGenerations[group] ?: 0) + 1
            subGenerations[group] = next; next }
    fun subGenerationCurrent(group: String, gen: Int): Boolean =
        synchronized(subGenerations) {
            subGenerations[group] == gen }
    var deadIds by remember { mutableStateOf<Set<String>>(emptySet()) }
    val selected = configs.firstOrNull {
        it.matchesRef(selectedId) }
    // Legacy bare-id selection: lock it to the composite
    // key of the copy it currently matches, so adding the
    // same server in another section cannot steal the
    // selection (matchesRef would keep matching by id).
    LaunchedEffect(configsLoaded, selectedId, selected?.key) {
        if (configsLoaded && selected != null &&
            selectedId != selected.key) {
            selectedId = selected.key
            prefs.edit().putString("selected", selected.key)
                .apply()
        }
    }
    // Subscription registry (every sub its own entry):
    // encrypted blob, seeded once from the legacy single
    // URL so an existing sub keeps auto-updating.
    // Null = stored but unreadable: callers must not
    // rewrite over it (that would forget every other sub).
    fun readSubscriptionRegistry():
            List<app.kaveh.vpn.core.SubscriptionRegistry.Entry>? {
        val raw = prefs.getString("subscription_registry", null)
        if (!raw.isNullOrBlank()) {
            val plain = SecureConfigStore.decryptText(raw)
            if (plain != null)
                return app.kaveh.vpn.core.SubscriptionRegistry
                    .decode(plain)
            AppLog.add("رجيستری اشتراک‌ها خونده نشد")
            return null
        }
        val legacyRaw = prefs.getString("subscription_url", null)
            ?: return emptyList()
        val legacy = SecureConfigStore.decryptText(legacyRaw)
            ?.takeIf { it.isNotBlank() } ?: return emptyList()
        return listOf(app.kaveh.vpn.core.SubscriptionRegistry
            .Entry(SubscriptionSource.groupName(legacy), legacy,
                prefs.getLong("subscription_updated_ms", 0)))
    }
    fun writeSubscriptionRegistry(
            entries: List<app.kaveh.vpn.core
                .SubscriptionRegistry.Entry>) {
        try {
            prefs.edit().putString("subscription_registry",
                SecureConfigStore.encryptText(
                    app.kaveh.vpn.core.SubscriptionRegistry
                        .encode(entries))).apply()
        } catch (e: Exception) {
            AppLog.add("رمزنگاری رجيستری اشتراک‌ها نشد؛ ذخیره نشد")
        }
    }
    var prevConfigGroups by remember {
        mutableStateOf<Set<String>?>(null) }
    var prevSstpHosts by remember {
        mutableStateOf<Set<String>?>(null) }
    LaunchedEffect(configsLoaded) {
        if (configsLoaded && prevConfigGroups == null)
            prevConfigGroups = configs.map { it.group }.toSet()
        if (configsLoaded && prevSstpHosts == null)
            prevSstpHosts = configs
                .filter { it.protocol == Protocol.SSTP }
                .map { it.host.lowercase() }.toSet()
    }

    // Single sequential save queue: one consumer writes in
    // submission order (rapid launch+mutex could reorder),
    // coalescing to the newest pending list, and a write
    // failure is shown to the user instead of swallowed.
    val saveQueue = remember {
        kotlinx.coroutines.channels.Channel<List<ServerConfig>>(
            kotlinx.coroutines.channels.Channel.UNLIMITED) }
    LaunchedEffect(Unit) {
        withContext(Dispatchers.IO) {
            for (first in saveQueue) {
                var list = first
                while (true) {
                    val newer = saveQueue.tryReceive()
                        .getOrNull() ?: break
                    list = newer
                }
                try {
                    // Encrypted at rest (Keystore AES-GCM):
                    // provider passwords/private keys inside.
                    // Under the shared store lock, merging
                    // newer stored test fields by id, so a
                    // RankingWorker write landing meanwhile
                    // is neither lost nor loses this save.
                    ConfigStoreLock.withLock {
                        val stored = SecureConfigStore
                            .readConfigs(context)
                        SecureConfigStore.writeConfigs(context,
                            mergeStoredTestFields(list, stored))
                    }
                } catch (e: Exception) {
                    AppLog.add("ذخیره کانفیگ نشد: " +
                        CoreLogMask.mask(e.message ?: ""))
                    withContext(Dispatchers.Main) {
                        setStatus("ذخیره کانفیگ‌ها نشد؛ " +
                            "حافظه گوشی رو چک کن", Screen.MAIN)
                    }
                }
            }
        }
    }
    fun save(listIn: List<ServerConfig>) {
        // Never save over the store before the initial load
        // lands: a session-end/auto-update racing the load
        // used to overwrite every config with the empty
        // placeholder (or only the refreshed sub).
        if (!configsLoaded) {
            AppLog.add("ذخیره قبل از بارگذاری کانفیگ‌ها رد شد")
            return
        }
        // Duplicate ids crash LazyColumn keys; newest wins.
        val list = dedupeConfigsKeepNewest(listIn)
        configs = list
        // A section deleted this session loses its
        // subscription entry too: auto-update must not
        // resurrect a subscription the user deleted.
        val newGroups = list.map { it.group }.toSet()
        val prevGroups = prevConfigGroups
        prevConfigGroups = newGroups
        if (prevGroups != null) {
            val removed = prevGroups - newGroups
            if (removed.isNotEmpty()) {
                val entries = readSubscriptionRegistry()
                if (entries != null) {
                    val pruned = app.kaveh.vpn.core
                        .SubscriptionRegistry
                        .pruneRemoved(entries, removed,
                            newGroups)
                    if (pruned.size != entries.size)
                        writeSubscriptionRegistry(pruned)
                }
                if (subInfos.keys.any { it in removed })
                    subInfos = subInfos.filterKeys {
                        it !in removed }
                // Bug 44: Happ profile dies with its group.
                removed.forEach {
                    HappStore.remove(context, it) }
            }
        }
        // VPN Gate SSTP cert pin: deleting the server must
        // clear its TOFU pin, else a rotated cert is
        // rejected forever and re-adding never re-trusts
        // (Claude 2026-12-24). Only hosts no longer present.
        val newSstpHosts = list
            .filter { it.protocol == Protocol.SSTP }
            .map { it.host.lowercase() }.toSet()
        val prevHosts = prevSstpHosts
        prevSstpHosts = newSstpHosts
        if (prevHosts != null) {
            val gone = prevHosts - newSstpHosts
            if (gone.isNotEmpty()) {
                val ed = prefs.edit()
                gone.forEach {
                    ed.remove("sstp_gate_pin_" + it) }
                ed.apply()
                AppLog.add("پین گواهی SSTP برای " +
                    "${gone.size} سرور حذف‌شده پاک شد")
            }
        }
        // Prune stale references: a deleted selected/dead id
        // must not linger and resurrect in the UI.
        val ids = list.map { it.key }.toSet()
        if (deadIds.any { it !in ids })
            deadIds = deadIds intersect ids
        if (selectedId != null &&
            list.none { it.matchesRef(selectedId) }) {
            selectedId = null
            prefs.edit().remove("selected").apply()
        }
        saveQueue.trySend(list)
        // Bug 37: a successful save clears the stale
        // store-error banner snapshot.
        if (storeError != null &&
            SecureConfigStore.lastReadError == null)
            storeError = null
    }
    fun addConfigs(newOnes: List<ServerConfig>,
                   replaceGroup: String? = null,
                   origin: Screen = Screen.MAIN) {
        if (newOnes.isEmpty()) {
            setStatus("کانفیگی پیدا نشد", origin); return }
        // Subscription re-import replaces exactly its OWN
        // group (SubscriptionSource.replace, unit tested):
        // servers that sub removed must not linger, and no
        // other subscription/source is touched. Empty fresh
        // list returned above, so a failed fetch never wipes.
        // Merge by id+group: re-importing with another
        // account yields the same ids with NEW credentials —
        // the new copy wins (stats preserved).
        val result = if (replaceGroup == null)
            ConfigMerge.merge(configs, newOnes)
            else SubscriptionSource.replace(
                configs, newOnes, replaceGroup,
                aliases = setOfNotNull(
                    // Same sub under its pre-canonical
                    // group spelling: migrate, don't dup.
                    readSubscriptionRegistry()
                        ?.firstOrNull { it.group == replaceGroup }
                        ?.let { SubscriptionSource
                            .legacyGroupName(it.url) }
                        ?.takeIf { it != replaceGroup }))
        save(result.configs)
        // Bug 41: refreshed group configs are fresh;
        // stale dead marks on them must go.
        if (replaceGroup != null) {
            val freshKeys = result.configs
                .filter { it.group == replaceGroup }
                .map { it.key }.toSet()
            if (deadIds.any { it in freshKeys })
                deadIds = deadIds - freshKeys
        }
        setStatus(when {
            result.added > 0 && result.updated > 0 ->
                "${result.added} کانفیگ اضافه شد، " +
                    "${result.updated} کانفیگ به‌روز شد"
            result.added > 0 -> "${result.added} کانفیگ اضافه شد"
            result.updated > 0 ->
                "${result.updated} کانفیگ به‌روز شد " +
                    "(یوزر/پسورد جدید اعمال شد)"
            else -> "همه کانفیگ‌ها از قبل بودن؛ تغییری نکرد"
        }, origin)
        // Refresh from the sub manager stays there (its
        // status line shows the result); imports from
        // elsewhere land on Servers as before.
        if (origin == Screen.SUBS) subsVersion++
        else { screen = Screen.MAIN; tab = Tab.SERVERS }
    }

    /** WARP wizard add: merge in place (deterministic ids),
     *  optionally replace a whole section (WARP GENERATOR
     *  scan), stay on the wizard unless [goServers]. */
    fun addWarpConfigs(newOnes: List<ServerConfig>,
                       replaceGroup: String?,
                       goServers: Boolean) {
        if (newOnes.isEmpty()) return
        val base = if (replaceGroup == null) configs
            else configs.filter { it.group != replaceGroup }
        val result = ConfigMerge.merge(base, newOnes)
        save(result.configs)
        if (goServers) {
            screen = Screen.MAIN; tab = Tab.SERVERS
        }
    }

    // Subscription URL carries a token: stored encrypted,
    // legacy plaintext still readable once and re-saved
    // encrypted on the next successful import.
    fun saveSubscriptionUrl(url: String) {
        val now = System.currentTimeMillis()
        // One entry per subscription: importing a second
        // sub must not forget the first one's URL.
        readSubscriptionRegistry()?.let { entries ->
            writeSubscriptionRegistry(
                app.kaveh.vpn.core.SubscriptionRegistry.upsert(
                    entries, url, now))
        }
        try {
            // Legacy single-URL keys kept for downgrade.
            prefs.edit().putString("subscription_url",
                SecureConfigStore.encryptText(url.trim()))
                .putLong("subscription_updated_ms", now).apply()
        } catch (e: Exception) {
            AppLog.add("رمزنگاری لینک اشتراک نشد؛ ذخیره نشد")
        }
    }
    // Real traffic counters -> per-config usage on session end.
    val configsState = rememberUpdatedState(configs)
    val autoSubRunning = remember {
        java.util.concurrent.atomic.AtomicBoolean(false) }
    val autoSubPending = remember {
        java.util.concurrent.atomic.AtomicBoolean(false) }
    /**
     * Auto-update check: every due subscription refreshes,
     * each replacing exactly its own section. Fetches run
     * at most 4 parallel; applying stays sequential so
     * saves never race. Attempts are recorded BEFORE
     * fetching (registry backoff), so a failing sub is not
     * refetched on every launch. Deleted/superseded while
     * fetching = discarded, never resurrected.
     */
    suspend fun checkAutoSubscriptions() {
        if (!prefs.getBoolean("auto_sub", false)) return
        // Wait for the config load: refreshing into the
        // empty placeholder would replace the whole store
        // with only this sub's configs.
        while (!configsLoaded) delay(200)
        val entries = readSubscriptionRegistry() ?: return
        val due = app.kaveh.vpn.core.SubscriptionRegistry
            .due(entries, System.currentTimeMillis(),
                prefs.getInt("auto_sub_interval_h", 6)
                    .coerceIn(1, 168) * 3600_000L)
        if (due.isEmpty()) return
        writeSubscriptionRegistry(
            app.kaveh.vpn.core.SubscriptionRegistry
                .markAttempt(entries,
                    due.map { it.group }.toSet(),
                    System.currentTimeMillis()))
        val gate = kotlinx.coroutines.sync.Semaphore(4)
        val fetched = coroutineScope {
            due.map { entry ->
                async(Dispatchers.IO) {
                    gate.acquire()
                    try {
                        val gen = nextSubGeneration(entry.group)
                        // One bad sub must not kill the
                        // whole check for the others.
                        val pair = try {
                            val f = fetchSubscription(entry.url)
                            val group =
                                subscriptionGroupName(entry.url)
                            // Parse on IO too, not Main.
                            f to f.body?.let {
                                ConfigParser
                                    .parseSubscription(it, group) }
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: Exception) {
                            AppLog.add("آپدیت خودکار یه اشتراک نشد: " +
                                CoreLogMask.mask(
                                    e.message ?: ""))
                            SubFetch(null, null) to null
                        }
                        Triple(entry, gen, pair)
                    } finally { gate.release() }
                }
            }.awaitAll()
        }
        var current = configsState.value
        val initialRef = current
        for ((entry, gen, pair) in fetched) {
            val (f, fresh) = pair
            if (fresh.isNullOrEmpty()) continue
            if (!subGenerationCurrent(entry.group, gen)) continue
            // Deleted while fetching: do not resurrect.
            if (readSubscriptionRegistry()?.none {
                    it.group == entry.group } == true) continue
            val group = subscriptionGroupName(entry.url)
            SubscriptionInfoParser.parse(f.header)
                ?.let { subInfos = subInfos + (group to it) }
            applyHappFromSubscription(context, f.body,
                f.routing, f.routingEnable, group)
                ?.let { AppLog.add(CoreLogMask.mask(it)) }
            // Latest list (user edits during the fetch
            // included); fall back to our running list only
            // if no recomposition reflected the previous
            // sub's save yet.
            val latest = configsState.value
            val base = if (latest === initialRef &&
                current !== initialRef) current else latest
            val replaced = SubscriptionSource.replace(
                base, fresh, group,
                aliases = setOfNotNull(
                    SubscriptionSource.legacyGroupName(entry.url)
                        .takeIf { it != group })).configs
            save(replaced)
            current = replaced
            saveSubscriptionUrl(entry.url)
        }
        subsVersion++
    }
    /** Trigger a check now (launch, toggle turned on,
     *  interval changed). One run at a time; a trigger
     *  during a run queues exactly one more pass. */
    fun triggerAutoSubCheck() {
        if (!autoSubRunning.compareAndSet(false, true)) {
            autoSubPending.set(true); return }
        scope.launch {
            try {
                do {
                    autoSubPending.set(false)
                    try {
                        checkAutoSubscriptions()
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Exception) {
                        AppLog.add("چک آپدیت خودکار نشد: " +
                            CoreLogMask.mask(e.message ?: ""))
                    }
                } while (autoSubPending.get())
            } finally { autoSubRunning.set(false) }
        }
    }
    // Automatic expiry (Saeid: automatic or absent): at
    // startup check every provider's ACTIVE account (where
    // the service allows it and the last check is stale),
    // and switch to a healthy spare by itself when the
    // active one is finished. No manual "finished" button.
    LaunchedEffect(Unit) {
        // Bug 39: wait for the initial config load; the
        // empty placeholder made applyToConfigs/save race
        // and status/prefs were written against nothing.
        while (!configsLoaded) delay(200)
        withContext(Dispatchers.IO) {
            try {
                val raw = prefs.getString(
                    "provider_accounts", "") ?: ""
                if (raw.isBlank()) return@withContext
                val plain = SecureConfigStore.decryptText(raw)
                    ?: return@withContext // corrupt: never rewrite
                var accounts = ProviderAccounts
                    .deserializeAll(plain)
                var active = ProviderAccounts.decodeActive(
                    prefs.getString(
                        "provider_accounts_active", null))
                var dirty = false
                val now = System.currentTimeMillis()
                for (provider in Providers.all) {
                    var acc = accounts.firstOrNull {
                        it.id == active[provider.id] &&
                            it.providerId == provider.id }
                        ?: continue
                    if (!acc.isExpired(now) &&
                        ProviderExpiry.canFetch(
                            provider.id, acc) &&
                        now - acc.expiryCheckedMs > 86_400_000L) {
                        val info = ProviderExpiry.fetch(acc)
                        if (info.found || info.authenticated ||
                            info.refused) {
                            accounts = ProviderAccounts
                                .applyExpiry(accounts, acc.id,
                                    info.expiryMs, info.plan,
                                    "service",
                                    System.currentTimeMillis(),
                                    info.refused,
                                    authenticated =
                                        info.authenticated ||
                                            info.found)
                            dirty = true
                            acc = accounts.first { it.id == acc.id }
                        }
                    }
                    val (nextActive, spare) = ProviderAccounts
                        .autoSwitchIfActiveDead(accounts, active,
                            provider.id)
                    if (spare != null) {
                        active = nextActive; dirty = true
                        val (nextConfigs, changed) =
                            ProviderAccounts.applyToConfigs(
                                configsState.value,
                                provider.displayName, spare)
                        withContext(Dispatchers.Main) {
                            if (changed > 0) save(nextConfigs)
                            setStatus("اکانت ${provider.displayName} " +
                                "تموم شده بود؛ خودکار سوییچ شد رو " +
                                "${spare.label} و $changed کانفیگ " +
                                "به‌روز شد", Screen.MAIN)
                        }
                    }
                }
                if (dirty) {
                    prefs.edit()
                        .putString("provider_accounts",
                            SecureConfigStore.encryptText(
                                ProviderAccounts
                                    .serializeAll(accounts)))
                        .putString("provider_accounts_active",
                            ProviderAccounts.encodeActive(active))
                        .apply()
                }
            } catch (e: Exception) {
                AppLog.add("چک انقضای اکانت‌ها نشد: " +
                    CoreLogMask.mask(e.message ?: ""))
            }
        }
    }
    DisposableEffect(Unit) {
        val cb: (String, Long, Double) -> Unit =
            { configId, bytes, avgMbps ->
                val updated = configsState.value.map {
                    if (it.matchesRef(configId))
                        UsageStats.recordSession(
                            it, bytes, avgMbps)
                    else it
                }
                save(updated)
            }
        VpnState.onSessionEnd = cb
        onDispose {
            // Dead composition must not keep receiving
            // session-end (usage save into a cancelled
            // queue was silently lost).
            if (VpnState.onSessionEnd === cb)
                VpnState.onSessionEnd = null
        }
    }
    LaunchedEffect(Unit) {
        RankingWorker.schedule(context,
            prefs.getBoolean("auto_ranking", false))
        // Auto-connect watcher: restart on launch when the
        // pref is on (process death / reboot used to leave
        // the switch on with no watcher running).
        if (prefs.getBoolean("auto_connect_apps", false) &&
            !AutoConnectService.start(context))
            setStatus("اتصال خودکار شروع نشد؛ " +
                "یه بار خاموش و روشنش کن", Screen.MAIN)
        triggerAutoSubCheck()
        if (prefs.getBoolean("auto_geo", false)) {
            val result = withContext(Dispatchers.IO) {
                val dir = java.io.File(context.filesDir, "geo")
                GeoUpdater.checkAndUpdate(dir,
                    GeoUpdater.installedTag(dir))
            }
            if (result.updated) setStatus(result.messageFa, Screen.MAIN)
        }
    }
    // Keep UI in sync with the service (connect success/failure).
    // Poll fast only while resumed; a backgrounded activity must
    // not wake every 500ms forever (battery).
    var uiResumed by remember { mutableStateOf(true) }
    val lifecycleOwner = context as? androidx.lifecycle.LifecycleOwner
    DisposableEffect(lifecycleOwner) {
        if (lifecycleOwner == null) return@DisposableEffect onDispose { }
        val observer = androidx.lifecycle.LifecycleEventObserver {
                _, event ->
            uiResumed = event ==
                androidx.lifecycle.Lifecycle.Event.ON_RESUME ||
                (uiResumed && event !=
                    androidx.lifecycle.Lifecycle.Event.ON_PAUSE)
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }
    LaunchedEffect(Unit) {
        var wasConnected = VpnState.connected
        while (true) {
            delay(if (uiResumed) 500 else 5000)
            if (connected != VpnState.connected) {
                connected = VpnState.connected
                // Success must clear the in-progress line: the
                // screenshot showed green Connected above a
                // stale «در حال اتصال L2TP…» forever.
                if (connected && statusScreen == Screen.MAIN &&
                    (statusMsg.startsWith("در حال اتصال") ||
                     statusMsg.startsWith("در حال تست MASQUE") ||
                     statusMsg.startsWith("صبر کن تست قبلی")))
                    statusMsg = ""
            }
            // Tunnel dropped on its own: mock GPS must not stay.
            if (wasConnected && !VpnState.connected)
                clearLocationSpoof(context)
            wasConnected = VpnState.connected
            val isConnecting =
                VpnState.phase == app.kaveh.vpn.service.VpnPhase.CONNECTING
            if (connecting != isConnecting) connecting = isConnecting
            VpnState.lastError?.let {
                // Show once, then clear: a stale error used to
                // overwrite every newer status message forever.
                // Owned by MAIN: never shown on Add sub-screens.
                setStatus(it, Screen.MAIN)
                VpnState.clearError()
            }
        }
    }
    // Game mode: live ping every 2s while connected (throttled,
    // only in game mode — low-power rule). No mid-game switching.
    var livePing by remember { mutableStateOf<Long?>(null) }
    // Pref-backed STATE, not a one-off prefs read frozen in
    // composition: toggling in Settings must take effect.
    val gameMode by rememberPrefBoolean(prefs, "game_mode")
    // Resumed only (it used to probe every 2s in the
    // background/screen-off forever) and resolved by the
    // CONNECTED config, not the selected card: selecting
    // another card used to measure that server direct while
    // the tunnel ran a different one.
    LaunchedEffect(connected, gameMode, uiResumed,
            VpnState.connectedConfigId) {
        livePing = null
        val connectedCfg = configs.firstOrNull {
            it.key == VpnState.connectedConfigId }
        if (!connected || !gameMode || !uiResumed ||
            connectedCfg == null) return@LaunchedEffect
        // Full-connect protocols must never be "pinged" here:
        // their test is a real login, and logging in every 2s
        // would hammer the account. No live number for them.
        if (TestPlan.isFullConnect(connectedCfg.protocol))
            return@LaunchedEffect
        while (true) {
            // Xray: real HTTPS delay through the ACTIVE core
            // (ZedSecure active-health pattern). The old
            // handshake probe fell back to a plain TCP
            // connect for SS/VLESS/etc. — the symbolic ping
            // Saeid called out. Non-Xray keeps its probe.
            val ms = withContext(Dispatchers.IO) {
                if (RealDelay.isRealDelayProtocol(
                        connectedCfg.protocol))
                    VpnState.measureActiveDelay(
                        prefs.getString("test_url",
                            "https://www.gstatic.com/generate_204")
                            ?: "https://www.gstatic.com/generate_204")
                else {
                    // AmneziaWG/OpenVPN: measure through the
                    // live TUN (MLM Game Booster real-ping
                    // pattern). Re-probing the connected
                    // AmneziaWG peer from a second socket
                    // makes the server roam its endpoint to
                    // the probe socket and breaks the tunnel;
                    // OpenVPN hard-resets every 2s churn
                    // server sessions. The app itself is in
                    // these tunnels, so a plain HTTPS fetch
                    // IS tunnel traffic. No answer = no number.
                    val t0 = System.nanoTime()
                    try {
                        val url = java.net.URL(
                            prefs.getString("test_url",
                                "https://www.gstatic.com/generate_204")
                                ?: "https://www.gstatic.com/generate_204")
                        val conn = url.openConnection(
                            java.net.Proxy.NO_PROXY)
                            as java.net.HttpURLConnection
                        conn.connectTimeout = 2000
                        conn.readTimeout = 2000
                        conn.instanceFollowRedirects = false
                        val code = conn.responseCode
                        conn.disconnect()
                        if (code in 200..399)
                            (System.nanoTime() - t0) / 1_000_000
                        else null
                    } catch (e: Exception) { null }
                }
            }
            // A failed probe clears the number: a stale live
            // ping must not sit there looking current.
            livePing = ms
            delay(2000)
        }
    }

    var connectToken by remember { mutableStateOf(0) }
    var pendingConnect by remember { mutableStateOf<ServerConfig?>(null) }
    // Survives rotation while the VPN permission dialog is
    // up: the object is re-resolved from configs by id.
    var pendingConnectId by rememberSaveable {
        mutableStateOf<String?>(null) }
    /** One real-delay measurement through the core, same
     *  outbound as connect (buildForTest). Blocking native
     *  call bounded by [timeoutMs]; -1 on timeout/failure.
     *  [masqueLeg] pins the MASQUE h3/h2 leg. */
    suspend fun measureXrayDelayOnce(cfg: ServerConfig,
                                 timeoutMs: Long,
                                 url: String,
                                 masqueLeg: MasqueVHttp? = null):
            Long =
        // Bounded dispatcher + permit held inside the native
        // task until it returns (XrayProbeGate): the caller
        // timeout is honoured without releasing the probe
        // slot while native code still runs. JSON/chain
        // decrypt/geo build inside the gate, off main.
        XrayProbeGate.measure(timeoutMs) {
            XrayEnv.init(context)
            Libv2ray.measureOutboundDelay(
                XrayConfigBuilder.buildForTest(cfg,
                    fragment = prefs.getBoolean(
                        "fragment", false) ||
                        prefs.getBoolean(
                            "antifilter_auto", false),
                    mux = prefs.getBoolean("mux", false),
                    noise = prefs.getBoolean("noise", false),
                    dnsServer = prefs.getString(
                        "dns_server", "1.1.1.1") ?: "1.1.1.1",
                    chain = KavehVpnService.loadChainConfigs(
                        context, prefs, cfg.key, cfg.protocol),
                    ipv6 = prefs.getBoolean("ipv6", false),
                    masqueLeg = masqueLeg),
                url)
        }

    suspend fun measureXrayDelay(cfg: ServerConfig,
                                 timeoutMs: Long,
                                 url: String,
                                 masqueLeg: MasqueVHttp? = null):
            Long {
        // Bug 28: test pins DoH like connect does (same
        // cache), iterating IPs until one answers, so
        // test/connect stop diverging under poisoned DNS.
        if (prefs.getBoolean("doh_pin", false) &&
            EngineRouter.engineFor(cfg.protocol) ==
                EngineKind.XRAY &&
            !DohPin.isIpLiteral(cfg.host)) {
            val ips = withContext(Dispatchers.IO) {
                DohPin.resolve(cfg.host) }
            if (ips.isNotEmpty()) {
                var last = -1L
                for (ip in ips.take(3)) {
                    last = measureXrayDelayOnce(
                        DohPin.pinned(cfg, ip),
                        timeoutMs, url, masqueLeg)
                    if (last > 0) return last
                }
                return last
            }
        }
        return measureXrayDelayOnce(
            cfg, timeoutMs, url, masqueLeg)
    }

    fun masqueVhttp(cfg: ServerConfig): MasqueVHttp =
        when (cfg.params["vhttp"]?.lowercase()) {
            "h3" -> MasqueVHttp.H3
            "h2" -> MasqueVHttp.H2
            else -> MasqueVHttp.AUTO
        }

    fun doStartConnectLeg(cfg: ServerConfig,
                          masqueLeg: MasqueVHttp?) {
        VpnState.clearError()
        if (prefs.getBoolean("location_spoof", false))
            applyLocationSpoof(context, cfg)
        if (cfg.protocol == Protocol.OPENVPN) {
            // OpenVPN runs in KavehVpnService like every
            // engine now (split tunnel applies); its START
            // handling tears the old tunnel down first, so
            // no separate STOP intent is sent before it.
            // startIntent for OpenVPN builds no Xray JSON/geo,
            // so this stays cheap on the caller thread.
            OpenVpnEngine.connect(context, cfg) { msg ->
                setStatus(msg, Screen.MAIN) }
            setStatus("در حال اتصال OpenVPN…", Screen.MAIN)
        } else {
            OpenVpnEngine.disconnect()
            // Geo extraction, chain decrypt and Xray JSON
            // build are file/crypto work: IO dispatcher, not
            // the main thread. Token guard: a disconnect or
            // newer connect meanwhile cancels this start.
            val token = connectToken
            setStatus("در حال اتصال ${cfg.protocol.label}…",
                Screen.MAIN)
            scope.launch {
                val intent = try {
                    withContext(Dispatchers.IO) {
                        KavehVpnService.startIntent(
                            context, cfg, masqueLeg)
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    // Builder validation (SS cipher/plugin/
                    // chain): Persian reason, never a crash.
                    if (token == connectToken)
                        setStatus(e.message
                            ?: "این کانفیگ وصل نمی‌شه",
                            Screen.MAIN)
                    return@launch
                }
                if (token != connectToken) return@launch
                if (!KavehVpnService.startServiceCompat(
                        context, intent))
                    setStatus("سرویس VPN شروع نشد؛ " +
                        "اپ رو باز نگه دار و دوباره تلاش کن",
                        Screen.MAIN)
            }
        }
        val leakToken = connectToken
        val leakKey = cfg.key
        scope.launch {
            // Leak check only makes sense once the tunnel is up;
            // running it on a failed connect gave misleading results.
            val deadline = System.currentTimeMillis() + 20_000
            while (!VpnState.connected &&
                System.currentTimeMillis() < deadline) delay(500)
            if (VpnState.connected &&
                VpnState.connectedConfigId == leakKey &&
                leakToken == connectToken) {
                val result = runLeakCheck(context,
                    EngineRouter.engineFor(cfg.protocol),
                    iranDirectOrSplit =
                        prefs.getBoolean("iran_direct", true) ||
                        prefs.getBoolean("split_tunnel", false) ||
                        !prefs.getStringSet("split_packages",
                            emptySet()).isNullOrEmpty())
                // Recheck the SAME connection after the
                // fetch: disconnected/switched meanwhile =
                // discard, never show the old tunnel's IP
                // as the new one's verdict.
                if (VpnState.connected &&
                    VpnState.connectedConfigId == leakKey &&
                    leakToken == connectToken)
                    leak = result
            }
        }
    }

    fun doStartConnect(cfg: ServerConfig) {
        // MASQUE auto: h3 with a 3s budget, then h2; the
        // winning leg is learned for the process and pinned
        // for this connect. Same outbound/probe as ping, so
        // test and connect walk one path. Skipped while a
        // tunnel is up (probe would ride the old tunnel);
        // the builder then uses the learned leg.
        if (cfg.protocol == Protocol.MASQUE &&
            masqueVhttp(cfg) == MasqueVHttp.AUTO &&
            !VpnState.connected) {
            val token = connectToken
            setStatus("در حال تست MASQUE…", Screen.MAIN)
            scope.launch {
                var winner: MasqueVHttp? = null
                try {
                    // After a process restart the learned
                    // leg is only in prefs: restore it so
                    // the probe tries the winner first.
                    if (XrayConfigBuilder.masqueAutoLeg
                            .learnedLeg() == null) {
                        prefs.getString("masque_leg", null)
                            ?.let { name ->
                                runCatching {
                                    MasqueVHttp.valueOf(name) }
                                    .getOrNull()?.let {
                                        XrayConfigBuilder
                                            .masqueAutoLeg
                                            .recordSuccess(it) }
                            }
                    }
                    for (leg in XrayConfigBuilder
                            .masqueAutoLeg.order(
                                MasqueVHttp.AUTO)) {
                        if (token != connectToken)
                            return@launch
                        val budget =
                            if (leg == MasqueVHttp.H3)
                                app.kaveh.vpn.core.masque
                                    .MasqueXray.AUTO_H3_BUDGET_MS
                            else 8_000L
                        val ms = withContext(Dispatchers.IO) {
                            measureXrayDelay(cfg, budget,
                                WarpApi.PROBE_URL, leg) }
                        if (ms > 0) {
                            winner = leg
                            XrayConfigBuilder.masqueAutoLeg
                                .recordSuccess(leg)
                            // Tile / auto-connect / always-on
                            // need it after a process restart.
                            prefs.edit().putString("masque_leg",
                                leg.name).apply()
                            AppLog.add("MASQUE auto: پای " +
                                "${leg.name.lowercase()} " +
                                "جواب داد (${ms}ms)")
                            break
                        }
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    AppLog.add("تست MASQUE نشد: " +
                        CoreLogMask.mask(
                            e.message ?: e.javaClass.simpleName))
                }
                if (token != connectToken) return@launch
                if (winner == null) AppLog.add(
                    "MASQUE auto: هیچ پایی به پروب جواب " +
                    "نداد؛ با h2 وصل می‌شم")
                doStartConnectLeg(cfg,
                    winner ?: MasqueVHttp.H2)
            }
            return
        }
        doStartConnectLeg(cfg, null)
    }

    fun startConnect(cfgIn: ServerConfig) {
        val token = ++connectToken
        // DoH pinning (ovpn-pin pattern, code-only): resolve the
        // server host via DoH and connect to the pinned IP, so
        // poisoned DNS cannot redirect/block by name. SNI keeps
        // the original hostname.
        // Pinning replaces the hostname with an IP: only safe for
        // Xray (SNI preserved). SSTP/OpenConnect/OpenVPN verify
        // the cert against the hostname and would break.
        if (prefs.getBoolean("doh_pin", false) &&
            EngineRouter.engineFor(cfgIn.protocol) ==
                EngineKind.XRAY &&
            !DohPin.isIpLiteral(cfgIn.host)) {
            setStatus("در حال گرفتن آدرس واقعی سرور با DoH…", Screen.MAIN)
            scope.launch {
                val ip = withContext(Dispatchers.IO) {
                    val ips = DohPin.resolve(cfgIn.host)
                    // TCP protocols: skip dead first IPs.
                    val udp = cfgIn.protocol in setOf(
                        Protocol.HYSTERIA2, Protocol.WIREGUARD,
                        Protocol.MASQUE)
                    if (udp) ips.firstOrNull()
                    else DohPin.firstReachable(
                        ips, cfgIn.port) }
                // User may have cancelled/switched meanwhile:
                // a stale DoH answer must not resurrect connect.
                if (token != connectToken) return@launch
                if (ip != null) {
                    setStatus("آدرس سرور پین شد: $ip", Screen.MAIN)
                    doStartConnect(DohPin.pinned(cfgIn, ip))
                } else {
                    setStatus("DoH جواب نداد؛ با اسم سرور وصل می‌شم", Screen.MAIN)
                    doStartConnect(cfgIn)
                }
            }
            return
        }
        doStartConnect(cfgIn)
    }

    val vpnPermission = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()) { result ->
        val cfg = pendingConnect ?: configs.firstOrNull {
            it.matchesRef(pendingConnectId) }
        pendingConnect = null; pendingConnectId = null
        if (result.resultCode == Activity.RESULT_OK && cfg != null) {
            startConnect(cfg)
        } else setStatus("اجازه VPN داده نشد", Screen.MAIN)
    }
    fun importSubscription(urlIn: String,
                           origin: Screen = Screen.ADD) {
        val url = urlIn.trim()
        if (url.isEmpty()) return
        val group = subscriptionGroupName(url)
        val gen = nextSubGeneration(group)
        val wasRegistered = readSubscriptionRegistry()
            ?.any { it.group == group } == true
        scope.launch {
            // Fetch AND parse on IO: parsing a big
            // subscription on Main froze the UI.
            val (fetched, fresh) = try {
                withContext(Dispatchers.IO) {
                    val f = fetchSubscription(url)
                    f to f.body?.let {
                        ConfigParser.parseSubscription(it, group) }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                AppLog.add("گرفتن اشتراک نشد: " +
                    CoreLogMask.mask(e.message ?: ""))
                setStatus("سابسکریپشن نیومد؛ لینک یا اینترنت رو " +
                    "چک کن (ممکنه تموم شده باشه)", origin)
                if (origin == Screen.SUBS) subsVersion++
                return@launch
            }
            // A newer import/delete superseded this one:
            // the older fetch must not overwrite it.
            if (!subGenerationCurrent(group, gen)) return@launch
            // Deleted while fetching (same guard as
            // auto-update): do not resurrect it.
            if (wasRegistered &&
                readSubscriptionRegistry()?.none {
                    it.group == group } == true) {
                setStatus("اشتراک وسط به‌روزرسانی پاک شد؛ " +
                    "دوباره اضافه‌ش نکردم", origin)
                return@launch
            }
            if (fresh.isNullOrEmpty()) {
                // Failed/empty: the previously saved good URL
                // and its configs stay exactly as they were.
                // Status lands on the screen that asked
                // (SUBS refresh error is visible there).
                setStatus("سابسکریپشن نیومد؛ لینک یا اینترنت رو " +
                    "چک کن (ممکنه تموم شده باشه)", origin)
                if (origin == Screen.SUBS) subsVersion++
            } else {
                // Save the URL only after a successful fetch,
                // so auto-update never chases a dead link the
                // user merely tried once.
                saveSubscriptionUrl(url)
                SubscriptionInfoParser.parse(fetched.header)?.let {
                    subInfos = subInfos + (group to it) }
                applyHappFromSubscription(context, fetched.body,
                    fetched.routing, fetched.routingEnable, group)
                    ?.let { AppLog.add(CoreLogMask.mask(it)) }
                addConfigs(fresh, replaceGroup = group,
                    origin = origin)
            }
        }
    }
    fun importPasted(text: String, group: String,
                     origin: Screen = Screen.ADD) {
        if (text.length > MAX_PASTE_CHARS) {
            setStatus("متن خیلی بزرگه؛ کانفیگ باید زیر " +
                "${MAX_PASTE_CHARS / 1024 / 1024} مگ باشه",
                Screen.ADD)
            return
        }
        val t = text.trim()
        if (t.lowercase().startsWith("happ://routing/")) {
            val msg = HappStore.apply(context,
                "My Subscription",
                HappRouting.parseLink(t))
            setStatus(msg ?: "پروفایل Happ معتبر نبود",
                Screen.ADD)
        }
        else if (looksLikeSubscriptionUrl(t))
            importSubscription(t, origin)
        else scope.launch {
            // Parse off main: a multi-MB paste/file froze
            // the UI (ANR) while parseMany chewed it.
            val parsed = withContext(Dispatchers.IO) {
                ConfigParser.parseMany(text, group) }
            addConfigs(parsed, origin = origin)
        }
    }

    val qrLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()) { result ->
        val text = result.data?.getStringExtra(QrScanActivity.EXTRA_QR_TEXT)
        if (result.resultCode == Activity.RESULT_OK && !text.isNullOrBlank()) {
            // Same subscription detection as paste: a QR holding
            // a subscription URL is a subscription, not one
            // fake proxy config. Plain configs land in the one
            // Manual section, like every user-added config.
            importPasted(text, "Manual")
        } else setStatus("اسکن QR انجام نشد", Screen.ADD)
    }

    // Connect-test generation/flags live here so disconnect
    // and manual selection can invalidate a running sweep.
    var testGeneration by remember { mutableStateOf(0) }
    var connectTestRunning by remember { mutableStateOf(false) }
    // ANY section sweep (not only connect-best): a plain
    // Test All used to be uncancellable and kept logging
    // into accounts while the user manually connected.
    var sweepRunning by remember { mutableStateOf(false) }
    var testingLabel by remember { mutableStateOf<String?>(null) }
    /** The running connect-best/section sweep job, so a
     *  manual connect can JOIN its in-flight logins instead
     *  of racing them (same account, second login). */
    var connectSweepJob by remember { mutableStateOf<Job?>(null) }
    var connectTestProgress by remember { mutableStateOf("") }
    fun invalidateConnectTest() {
        testGeneration++
        connectTestRunning = false
        sweepRunning = false
        testingLabel = null
        connectTestProgress = ""
        // Cancel the job too (generation alone let probes
        // run to timeout); the reference stays until its
        // finally so a manual full-connect can join the
        // in-flight logins instead of racing them.
        connectSweepJob?.cancel()
    }
    fun cancelConnectTest() {
        // Generation bump discards in-flight results; logins
        // already started finish under the login gate, their
        // answers are simply never used.
        invalidateConnectTest()
        setStatus("تست بخش‌ها لغو شد", Screen.MAIN)
    }
    var lastConnectTapId by remember { mutableStateOf<String?>(null) }
    var lastConnectTapMs by remember { mutableStateOf(0L) }
    /** Card tap = SELECT only (Saeid 2026-12-23): never
     *  auto-connect, never switch a live tunnel. Connecting
     *  happens only from the connect button (selected
     *  server) or the gold best-server button. A manual pick
     *  during a best-server sweep cancels the sweep so it
     *  cannot override the pick afterwards. */
    fun selectOnly(cfg: ServerConfig) {
        // A manual pick cancels any pending connect
        // (DoH-pin / MASQUE leg / deferred join) so it
        // cannot fire afterwards and override the pick.
        connectToken++
        if (sweepRunning) invalidateConnectTest()
        selectedId = cfg.key
        prefs.edit().putString("selected", cfg.key).apply()
    }
    fun connectTo(cfg: ServerConfig, deferred: Boolean = false) {
        // Double-tap guard: the same card tapped twice in
        // quick succession must not restart the connect.
        val tapNow = System.currentTimeMillis()
        if (!deferred && lastConnectTapId == cfg.id &&
            tapNow - lastConnectTapMs < 800) return
        lastConnectTapId = cfg.id; lastConnectTapMs = tapNow
        // Manual selection during a connect-test sweep
        // cancels the sweep: it must not reconnect to its
        // own winner afterwards. For a full-connect config,
        // JOIN the sweep's in-flight logins first: starting
        // our login while a test login to the same account
        // is still running can kick/fail both.
        val sweep = connectSweepJob
        if (sweepRunning) invalidateConnectTest()
        if (!deferred && sweep != null && sweep.isActive &&
                TestPlan.isFullConnect(cfg.protocol)) {
            setStatus("صبر کن تست قبلی تموم شه، بعد وصل می‌شم…",
                Screen.MAIN)
            val token = connectToken
            scope.launch {
                sweep.cancel()
                sweep.join()
                // A disconnect/newer connect meanwhile wins.
                if (token == connectToken)
                    connectTo(cfg, deferred = true)
            }
            return
        }
        // Idempotent: pressing connect again for the same config
        // while connecting/connected does nothing (was: restart
        // race, stuck with VPN icon but no tunnel).
        if ((connecting || connected) &&
            VpnState.connectedConfigId == cfg.key) return
        if (connecting &&
            VpnState.connectingConfigId == cfg.key) return
        selectedId = cfg.key
        prefs.edit().putString("selected", cfg.key).apply()
        // SS plugin + cipher/password validation up front:
        // a legacy cipher otherwise killed the whole core
        // config load behind a raw English error.
        SsCheck.reasonFa(cfg)?.let { reason ->
            setStatus(reason, Screen.MAIN)
            return
        }
        val engine = EngineRouter.engineFor(cfg.protocol)
        if (!EngineRouter.isImplemented(engine)) {
            setStatus(EngineRouter.notImplementedMessageFa(engine),
                Screen.MAIN)
            return
        }
        pendingConnect = cfg
        pendingConnectId = cfg.key
        val proxyMode = prefs.getBoolean("proxy_mode", false) &&
            EngineRouter.engineFor(cfg.protocol) == EngineKind.XRAY
        val prepare = if (proxyMode) null
            else VpnService.prepare(context)
        if (prepare != null) vpnPermission.launch(prepare)
        else {
            pendingConnect = null; pendingConnectId = null
            startConnect(cfg)
        }
    }
    fun disconnect() {
        connectToken++ // cancel pending DoH-pin connect
        // Disconnect during any sweep cancels it: the
        // sweep must not reconnect right after.
        if (sweepRunning) invalidateConnectTest()
        pendingConnect = null; pendingConnectId = null
        lastConnectTapId = null
        leak = LeakCheckResult(null, emptyList(), null, false)
        clearLocationSpoof(context)
        OpenVpnEngine.disconnect()
        KavehVpnService.startServiceCompat(context,
            Intent(context, KavehVpnService::class.java)
                .setAction(KavehVpnService.ACTION_STOP))
        connected = false; connecting = false
        setStatus("قطع شد", Screen.MAIN)
    }

    /** Delete one subscription: its configs (canonical +
     *  legacy group spelling) and its registry entry.
     *  Loose/other-source configs are never touched. */
    fun deleteSubscription(
            entry: app.kaveh.vpn.core.SubscriptionRegistry.Entry) {
        val groups = setOf(entry.group,
            SubscriptionSource.legacyGroupName(entry.url))
        // Invalidate any in-flight import/auto fetch.
        nextSubGeneration(entry.group)
        if (configs.any { it.group in groups &&
                (it.key == VpnState.connectedConfigId ||
                    it.key == VpnState.connectingConfigId) })
            disconnect()
        val before = configs.size
        save(configs.filter { it.group !in groups })
        readSubscriptionRegistry()?.let { entries ->
            writeSubscriptionRegistry(
                app.kaveh.vpn.core.SubscriptionRegistry
                    .pruneRemoved(entries, groups,
                        configs.map { it.group }.toSet())) }
        subInfos = subInfos - entry.group
        groups.forEach { HappStore.remove(context, it) }
        subsVersion++
        setStatus("اشتراک و ${before - configs.count {
            it.group !in groups }} کانفیگش پاک شد",
            Screen.SUBS)
    }

    // Shake-to-switch: OFF by default, two gentle shakes,
    // resumed/screen-on only, immediate switch, no vibration,
    // no undo. Low power: only enabled+connected+resumed.
    val shakeEnabled by rememberPrefBoolean(prefs, "shake_switch")
    val shakeSensitivity by rememberPrefFloat(
        prefs, "shake_sensitivity", 1.8f)
    // Latest values without re-registering the listener (and
    // resetting the detector) on every configs change.
    val shakeConfigs by rememberUpdatedState(configs)
    val shakeSelectedId by rememberUpdatedState(selectedId)
    val shakeResumed by rememberUpdatedState(uiResumed)
    val latestConnectTo by rememberUpdatedState<
        (ServerConfig) -> Unit>({ connectTo(it) })
    DisposableEffect(shakeEnabled, connected, uiResumed,
            shakeSensitivity) {
        // Gate on the real resumed lifecycle, not a hardcoded
        // screen-on=true: the listener used to run in the
        // background/screen-off and its connect crashed on a
        // background startService. onDispose unregisters on
        // pause (effect restarts with uiResumed=false).
        if (!ShakeSwitch.listenerShouldRun(
                shakeEnabled, connected, uiResumed)) {
            onDispose { }
        } else {
            val sm = context.getSystemService(SensorManager::class.java)
            val pm = context.getSystemService(
                android.os.PowerManager::class.java)
            val detector = ShakeSwitch.Detector(
                sanitizeShakeSensitivity(shakeSensitivity))
            val listener = object : SensorEventListener {
                override fun onSensorChanged(e: SensorEvent) {
                    val screenOn = shakeResumed &&
                        (pm?.isInteractive ?: true)
                    if (!screenOn) return
                    val g = kotlin.math.sqrt(
                        e.values[0] * e.values[0] +
                        e.values[1] * e.values[1] +
                        e.values[2] * e.values[2]) / 9.81f
                    if (detector.onSample(
                            System.currentTimeMillis(), g,
                            screenOn)) {
                        // Only a FRESH tested ping: switching
                        // to a server whose ping is days old
                        // is switching blind.
                        val next = shakeConfigs
                            .filter { it.key != shakeSelectedId &&
                                it.key != VpnState.connectedConfigId &&
                                it.pingMs != null &&
                                TestResultMerge.isFresh(it,
                                    System.currentTimeMillis()) }
                            .minByOrNull { it.pingMs!! }
                        if (next != null) {
                            setStatus("تکون خوردی؛ سوییچ به ${next.displayLocation}",
                                Screen.MAIN)
                            latestConnectTo(next)
                        }
                    }
                }
                override fun onAccuracyChanged(s: Sensor?, a: Int) {}
            }
            sm?.getDefaultSensor(Sensor.TYPE_ACCELEROMETER)?.let {
                sm.registerListener(listener, it,
                    SensorManager.SENSOR_DELAY_UI)
            }
            onDispose { sm?.unregisterListener(listener) }
        }
    }

    /**
     * Level-1 test for one config. Xray family (incl.
     * SOCKS/HTTP/WireGuard, which ride the core) uses a
     * real HTTPS request through the core outbound
     * (measureOutboundDelay): ms only when real traffic
     * crossed the proxy, never a symbolic ping. Other
     * protocols use their protocol handshake probe.
     */
    suspend fun testOneConfigInner(
        cfg: ServerConfig,
        timeoutMs: Int,
        udpRetry: Boolean,
        testUrl: String? = null,
    ): HandshakeResult =
        withContext(Dispatchers.IO) {
            // Per-protocol test engines (Saeid screenshot: OpenVPN
            // configs were failed by Xray core-init and 208 configs
            // marked dead). ONLY the Xray family touches the core.
            when {
                RealDelay.isRealDelayProtocol(cfg.protocol) &&
                    VpnState.connected &&
                    configs.firstOrNull {
                        it.key == VpnState.connectedConfigId }
                        ?.let { EngineRouter.engineFor(it.protocol) !=
                            EngineKind.XRAY } == true ->
                    HandshakeResult(false, null,
                        "اول VPN فعلی رو قطع کن؛ تست Xray از داخل " +
                            "تونل دیگه‌ای رد می‌شه و عددش واقعی نیست",
                        infraError = true)
                RealDelay.isRealDelayProtocol(cfg.protocol) -> {
                    // obfs-tls plugin: relay must listen while
                    // the core measures through it (same as
                    // connect, or test/connect diverge).
                    val relay = (SsPlugin.plan(cfg)
                        as? SsPlugin.Plan.RelayTls)?.let {
                        // Protect like the connect relay: a
                        // test while another tunnel is up must
                        // dial direct, not through that tunnel.
                        SsObfsTlsRelay(cfg.host, cfg.port,
                            it.obfsHost,
                            protect = { sock ->
                                HandshakeTester.protectTcp
                                    ?.invoke(sock) })
                            .also { r -> r.start() } }
                    try {
                        val url = testUrl ?: prefs.getString(
                            "test_url",
                            "https://www.gstatic.com/generate_204")
                            ?: "https://www.gstatic.com/generate_204"
                        // Caller timeout is a hard cap too:
                        // it used to be ignored for Xray
                        // unless a testUrl was passed.
                        val effective = minOf(
                            RealDelay.effectiveRealTimeoutMs(
                                prefs.getInt(
                                    "ping_timeout_ms", 4000)),
                            timeoutMs.toLong()
                                .coerceAtLeast(1_000L))
                        // MASQUE auto walks h3 (3s budget)
                        // then h2 and learns the winner;
                        // explicit h3/h2 never falls back.
                        // Same outbound as connect.
                        val legs = if (cfg.protocol ==
                                Protocol.MASQUE)
                            XrayConfigBuilder.masqueAutoLeg
                                .order(masqueVhttp(cfg))
                            else listOf<MasqueVHttp?>(null)
                        var delayMs = -1L
                        var wonLeg: MasqueVHttp? = null
                        val legsStart =
                            System.currentTimeMillis()
                        for ((legIdx, leg) in
                                legs.withIndex()) {
                            // Budget by ATTEMPT ORDER, not
                            // leg identity: when the learned
                            // h2 goes first it used to get
                            // effective-3000 (1s) while the
                            // fallback h3 got 3s — the
                            // previous winner had the least
                            // chance. First attempt gets up
                            // to 3s, the rest gets whatever
                            // of the caller budget remains.
                            val elapsed =
                                System.currentTimeMillis() -
                                    legsStart
                            val budget = when {
                                legs.size == 1 -> effective
                                legIdx == 0 -> minOf(
                                    app.kaveh.vpn.core.masque
                                        .MasqueXray
                                        .AUTO_H3_BUDGET_MS,
                                    maxOf(effective, 3_000L))
                                else -> (maxOf(effective,
                                        3_000L) - elapsed)
                                    .coerceIn(1_000L, 30_000L)
                            }
                            delayMs = measureXrayDelay(
                                cfg, budget, url, leg)
                            if (delayMs > 0) {
                                wonLeg = leg
                                if (leg != null)
                                    XrayConfigBuilder
                                        .masqueAutoLeg
                                        .recordSuccess(leg)
                                break
                            }
                        }
                        if (delayMs > 0) HandshakeResult(true,
                            delayMs,
                            "تأخیر واقعی از داخل هسته (HTTPS)" +
                                (wonLeg?.let {
                                    " — MASQUE " +
                                        it.name.lowercase()
                                } ?: ""))
                        else HandshakeResult(false, null,
                            "ترافیک واقعی از این سرور رد نشد")
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Exception) {
                        if (e is IllegalArgumentException)
                            return@withContext HandshakeResult(
                                false, null,
                                e.message ?: "کانفیگ پشتیبانی نمی‌شه")
                        // Core init failure is OUR bug/infra, never
                        // the server's fault: do not mark dead.
                        HandshakeResult(false, null,
                            "هسته Xray شروع نشد: " +
                                (e.message ?: e.javaClass.simpleName),
                            infraError = true)
                    } finally {
                        relay?.stop()
                    }
                }
                else -> {
                    // UDP probes can lose one packet on mobile
                    // networks; one retry before declaring dead
                    // (single-config test). In test-all the
                    // phase-2 requeue IS the retry, so no outer
                    // retry there: measured, the old outer retry
                    // cost ~9s per 83-config sweep for +0.1pp
                    // detection (dead UDP held a slot 8s).
                    val first = HandshakeTester.test(cfg, timeoutMs)
                    // L2TP/SSTP are full-connect logins now:
                    // never auto-retry them (second login).
                    val udpBased = cfg.protocol in setOf(
                        Protocol.AMNEZIAWG) ||
                        (cfg.protocol == Protocol.OPENVPN &&
                            cfg.params["transport"] != "tcp")
                    if (!first.ok && udpBased && udpRetry)
                        HandshakeTester.test(cfg, timeoutMs) else first
                }
            }
        }

    // Short English card error (Saeid): Timeout/Rejected/Failed.
    suspend fun testOneConfig(
        cfg: ServerConfig,
        timeoutMs: Int = prefs.getInt("ping_timeout_ms", 4000),
        udpRetry: Boolean = true,
        testUrl: String? = null,
    ): HandshakeResult {
        // Global probe cap + separate full-connect login cap
        // across every sweep/picker/single test at once.
        // Login permit first, so queued logins do not hold
        // global slots while waiting.
        val loginPermit = if (TestPlan.isFullConnect(cfg.protocol))
            TestPlan.loginSemaphore else null
        loginPermit?.acquire()
        try {
            TestPlan.globalTestSemaphore.acquire()
            try {
                return testOneConfigInner(cfg, timeoutMs,
                    udpRetry, testUrl)
            } finally {
                TestPlan.globalTestSemaphore.release()
            }
        } finally {
            loginPermit?.release()
        }
    }

    fun shortTestError(detail: String): String =
        TestResultMerge.shortError(detail)

    /**
     * Single-card test, shared by Home and Servers (was two
     * duplicated copies). Merges only test fields onto the
     * CURRENT config; infra failure never marks it dead;
     * full-connect protocols record FULL_CONNECTION.
     */
    fun testOneAndReport(cfg: ServerConfig) {
        scope.launch {
            val r = try {
                testOneConfig(cfg)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                HandshakeResult(false, null,
                    "تست انجام نشد: ${e.message ?: ""}",
                    infraError = true)
            }
            if (r.ok && cfg.key in deadIds)
                deadIds = deadIds - cfg.key
            if (!r.infraError) {
                save(configs.map {
                    // Credentials rotated mid-test: the
                    // verdict belongs to the old dial
                    // identity, not the new config.
                    if (it.key == cfg.key &&
                        RankingMerge.dialIdentitySame(it, cfg))
                        TestResultMerge.apply(it, r) else it })
                if (r.ok) recordHistoryBatch(listOf(
                    TestResultMerge.apply(cfg, r)))
            }
            setStatus(when {
                r.ok -> "${cfg.displayLocation}: " +
                    (r.ms?.let { PingLabel.format(it,
                        TestResultMerge.levelFor(cfg)) + " " }
                    ?: "زنده ") +
                    "(${r.detail})"
                r.infraError ->
                    "تست انجام نشد (${r.detail})؛ سرور مرده حساب نشد"
                else -> {
                    val d = Diagnostics.diagnose(
                        Diagnostics.classifyError(r.detail))
                    "${d.messageFa} ${d.fixFa}"
                }
            }, Screen.MAIN)
        }
    }
    // Connect flow (Saeid: «بخش اتصال هم بخشا رو تست کنه»):
    // pressing connect tests every section first, then connects
    // to the best fresh answer. Live progress + tap to cancel.
    // (testGeneration/connectTestRunning declared above, next
    // to connectTo/disconnect which invalidate the sweep.)
    // Per-section test buttons (Saeid): each source section tests
    // exactly the cards under it. No global test-all button.
    fun testSubset(subset: List<ServerConfig>, label: String?,
                   thenConnectBest: Boolean = false) {
        if (subset.isEmpty()) {
            setStatus("اول کانفیگ اضافه کن", Screen.MAIN); return }
        // Generation: a newer test run supersedes an older one;
        // stale results must never overwrite fresh ones.
        val generation = ++testGeneration
        // Superseded sweep stops probing now, not at its
        // next timeout (login race with the new sweep).
        connectSweepJob?.cancel()
        sweepRunning = true
        testingLabel = label
        if (thenConnectBest) {
            connectTestRunning = true
            connectTestProgress = "0/${subset.size}"
        } else {
            // A plain section test superseding a connect
            // sweep owns the flag now: clear it.
            connectTestRunning = false
            connectTestProgress = ""
        }
        setStatus(if (thenConnectBest)
            "در حال تست همه بخش‌ها برای اتصال…"
            else if (label == null) "در حال تست همه کانفیگ‌ها…"
            else "در حال تست سرورهای $label…", Screen.MAIN)
        lateinit var sweepOuterJob: Job
        sweepOuterJob = scope.launch {
            val infraIds = java.util.Collections
                .synchronizedSet(mutableSetOf<String>())
            val freshOkIds = java.util.Collections
                .synchronizedSet(mutableSetOf<String>())
            // Results are HandshakeResults, merged onto the
            // CURRENT configs at display/save time: a config
            // deleted or edited mid-sweep is never resurrected
            // or overwritten by a stale snapshot copy.
            val results = java.util.concurrent
                .ConcurrentHashMap<String, HandshakeResult>()
            val testedCount = java.util.concurrent.atomic
                .AtomicInteger(0)
            val bestPing = java.util.concurrent.atomic
                .AtomicLong(Long.MAX_VALUE)
            val bestPingLevel = java.util.concurrent.atomic
                .AtomicReference(TestLevel.HANDSHAKE)
            val lastUiMs = java.util.concurrent.atomic
                .AtomicLong(0)
            val stopEarly = java.util.concurrent.atomic
                .AtomicBoolean(false)
            val discarded = java.util.concurrent.atomic
                .AtomicBoolean(false)
            val sweepStartMs = System.currentTimeMillis()
            val testedSnap =
                java.util.concurrent.ConcurrentHashMap<
                    String, ServerConfig>()
            fun mergeCurrent(list: List<ServerConfig>) =
                list.map { cfg -> results[cfg.key]?.let { r ->
                    val snap = testedSnap[cfg.key]
                    if (snap != null &&
                        RankingMerge.dialIdentitySame(
                            cfg, snap))
                        TestResultMerge.apply(cfg, r)
                    else cfg } ?: cfg }
            suspend fun recordResult(cfg: ServerConfig,
                                     r: HandshakeResult) {
                if (discarded.get() ||
                    generation != testGeneration) return
                results[cfg.key] = r
                testedSnap[cfg.key] = cfg
                if (r.infraError) infraIds += cfg.key
                val n = testedCount.incrementAndGet()
                if (r.ok) {
                    // Alive-without-ms is a fresh success
                    // too: it can win best when nothing
                    // numbered answered.
                    freshOkIds += cfg.key
                    r.ms?.let { ms ->
                        if (ms < bestPing.get()) {
                            bestPing.set(ms)
                            bestPingLevel.set(
                                TestResultMerge.levelFor(cfg))
                        } }
                }
                if (TestPlan.shouldEarlyStop(n,
                        bestPing.get()
                            .takeIf { it != Long.MAX_VALUE },
                        thenConnectBest) ||
                    // Hard deadline regardless of a fresh
                    // answer: with none in hand the sweep
                    // used to run every probe to completion
                    // before connecting (or giving up).
                    (thenConnectBest &&
                        System.currentTimeMillis() -
                            sweepStartMs >=
                            TestPlan.CONNECT_BUDGET_MS))
                    stopEarly.set(true)
                // Progressive display, throttled, in memory
                // only: persisting per result would rewrite
                // the encrypted config file dozens of times.
                val now = System.currentTimeMillis()
                val prev = lastUiMs.get()
                if (now - prev > 150 &&
                    lastUiMs.compareAndSet(prev, now) &&
                    generation == testGeneration) {
                    withContext(Dispatchers.Main) {
                        if (generation == testGeneration &&
                            !discarded.get()) {
                            configs = mergeCurrent(configs)
                            if (thenConnectBest)
                                connectTestProgress =
                                    "$n/${subset.size}" +
                                    (bestPing.get().takeIf {
                                        it != Long.MAX_VALUE }
                                        ?.let { " — بهترین تا حالا " +
                                            PingLabel.format(it,
                                                bestPingLevel.get()) }
                                        ?: "")
                            setStatus("در حال تست… " +
                                "$n/${subset.size} — نتیجه هر " +
                                "سرور همون لحظه روی کارتش میاد",
                                Screen.MAIN)
                        }
                    }
                }
            }
            try {
                // Independent hard-deadline timer: fires at
                // the budget even when NO result has landed
                // (all probes hanging / no fresh answer yet),
                // which the old fresh-answer-gated check
                // missed and let the sweep run unbounded.
                val budgetTimer = if (thenConnectBest) async {
                    delay(TestPlan.CONNECT_BUDGET_MS)
                    stopEarly.set(true)
                } else null
                val (t1, t2) = TestPlan.phaseTimeouts(
                    prefs.getInt("ping_timeout_ms", 4000))
                val (xrayAll, otherSubset) = subset.partition {
                    RealDelay.isRealDelayProtocol(it.protocol) }
                // Xray pipeline: history-first order; for
                // connect-best a capped shortlist so the real
                // stage spends the budget on likely winners.
                val xraySubset = if (thenConnectBest)
                    TestPlan.connectShortlist(xrayAll)
                else TestPlan.orderForTest(xrayAll)
                val ordered = TestPlan.orderForTest(otherSubset)
                val unresolved = java.util.concurrent.atomic
                    .AtomicInteger(ordered.size)
                val xrayJob = async(Dispatchers.IO) {
                    if (xraySubset.isNotEmpty()) {
                        // Refresh chainInUse BEFORE the filter
                        // stage: it was only set inside the real
                        // probe / service onCreate, so a fresh
                        // process with a chain configured ran
                        // the direct TCP filter and marked
                        // chain-only servers dead.
                        try {
                            KavehVpnService.loadChainConfigs(
                                context, prefs, "")
                        } catch (e: IllegalArgumentException) {
                            // Invalid chain: every Xray test
                            // would fail the same way; surface
                            // it once, mark none dead.
                            xraySubset.forEach { cfg ->
                                recordResult(cfg, HandshakeResult(
                                    false, null,
                                    e.message ?: "زنجیره نامعتبره",
                                    infraError = true)) }
                            return@async
                        }
                        val pingPref = prefs.getInt(
                            "ping_timeout_ms", 4000)
                        RealDelay.runSweep(
                            configs = xraySubset,
                            filterProbe = {
                                RealDelay.tcpFilter(it,
                                    RealDelay
                                        .effectiveFilterTimeoutMs(
                                            pingPref)) },
                            realProbe = { testOneConfig(it) },
                            shouldStop = {
                                stopEarly.get() ||
                                    generation != testGeneration },
                            userTimeoutMs = pingPref,
                            // Outer budgets include semaphore
                            // queue + core init; the measured
                            // call itself stays user-bounded.
                            filterProbeTimeoutMs = RealDelay
                                .effectiveFilterTimeoutMs(
                                    pingPref) + 1_000L,
                            realProbeTimeoutMs = RealDelay
                                .effectiveRealTimeoutMs(
                                    pingPref) + 2_000L,
                            onResult = { cfg, r ->
                                kotlinx.coroutines.runBlocking {
                                    recordResult(cfg, r) }
                            })
                    }
                }
                val queue = kotlinx.coroutines.channels.Channel<
                    Pair<ServerConfig, Int>>(
                    kotlinx.coroutines.channels.Channel.UNLIMITED)
                ordered.forEach { queue.trySend(it to 1) }
                // Xray-only section (the common subscription):
                // no non-Xray work ever decrements unresolved,
                // so without this the workers wait on the
                // queue forever and results never save.
                if (ordered.isEmpty()) queue.close()
                val workers = List(TestPlan.PARALLELISM) {
                    async(Dispatchers.IO) {
                        for ((cfg, phase) in queue) {
                            if (generation != testGeneration ||
                                stopEarly.get()) {
                                queue.close(); break }
                            val fullConnect =
                                TestPlan.isFullConnect(cfg.protocol)
                            val r = try {
                                testOneConfig(cfg,
                                    if (fullConnect)
                                        TestPlan
                                            .FULL_CONNECT_TIMEOUT_MS
                                    else if (phase == 1) t1 else t2,
                                    udpRetry = false)
                            } catch (e: CancellationException) {
                                throw e
                            } catch (e: Exception) {
                                HandshakeResult(false, null,
                                    "تست انجام نشد",
                                    infraError = true)
                            }
                            if (!r.ok && !r.infraError &&
                                phase == 1 && !fullConnect &&
                                !stopEarly.get() &&
                                generation == testGeneration) {
                                queue.trySend(cfg to 2); continue }
                            recordResult(cfg, r)
                            if (stopEarly.get()) {
                                queue.close(); break }
                            if (unresolved.decrementAndGet() == 0)
                                queue.close()
                        }
                    }
                }
                val sweepJob = async {
                    workers.awaitAll()
                    xrayJob.await()
                }
                // Decision point: hard deadline / early stop /
                // superseded. Cancel AND JOIN before any
                // connectTo(best): cancelling alone did not
                // stop in-flight full-connect logins, and
                // connecting while a test login to the same
                // account was still running could kick both.
                // Probes are timeout-bounded, so the join is
                // bounded by the longest in-flight probe.
                while (!sweepJob.isCompleted) {
                    if ((thenConnectBest && stopEarly.get()) ||
                        generation != testGeneration) {
                        discarded.set(true)
                        sweepJob.cancel()
                        break
                    }
                    delay(100)
                }
                if (!sweepJob.isCompleted) {
                    discarded.set(true)
                    sweepJob.cancel()
                }
                withContext(NonCancellable) { sweepJob.join() }
                budgetTimer?.cancel()
                if (generation != testGeneration)
                    return@launch
                // Merge onto current configs only: deleted
                // configs stay deleted, other sections and
                // untested configs keep their results.
                val merged = mergeCurrent(configs)
                val tested = merged.filter { results.containsKey(it.key) }
                save(merged)
                // History: fresh successes only, one batch
                // IO write; infra failures never recorded.
                recordHistoryBatch(tested.filter {
                    it.key in freshOkIds })
                // Dead ids accumulate across section tests;
                // a config that answered fresh or only hit
                // infra trouble leaves the dead set.
                deadIds = (deadIds +
                    DeadCleanup.deadConfigs(tested, infraIds)
                        .map { it.key }) - freshOkIds - infraIds
                val best = TestPlan.pickFreshBest(
                    tested, freshOkIds, selectedId)
                setStatus(if (best != null)
                    "بهترین: ${best.displayLocation} — " +
                        (PingLabel.format(best)?.let { "$it " }
                            ?: "زنده ") +
                        "(${HandshakeTester.testLabelFa(best)})"
                    else "هیچ سروری جواب نداد", Screen.MAIN)
                if (thenConnectBest && best != null &&
                    generation == testGeneration) {
                    // The winner connect is not a double-tap
                    // and not a manual cancellation.
                    lastConnectTapId = null
                    connectTestRunning = false
                    sweepRunning = false
                    testingLabel = null
                    connectTestProgress = ""
                    connectSweepJob = null
                    connectTo(best)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                if (generation == testGeneration)
                    setStatus("تست انجام نشد: ${e.message ?: ""}",
                        Screen.MAIN)
            } finally {
                // Only the generation that owns the flag
                // resets it; a superseded sweep must not
                // clear a newer sweep's running state.
                if (generation == testGeneration) {
                    connectTestRunning = false
                    sweepRunning = false
                    testingLabel = null
                    connectTestProgress = ""
                }
                if (connectSweepJob === sweepOuterJob)
                    connectSweepJob = null
            }
        }
        connectSweepJob = sweepOuterJob
    }
    fun testAll(thenConnectBest: Boolean, group: String? = null) {
        // Section name is the normalized SOURCE: filtering
        // by raw group missed legacy spellings
        // ("PrivateVPN L2TP", Clipboard, blank) entirely.
        val subset = if (group == null) configs
            else configs.filter {
                ServerSections.sourceOf(it) == group }
        testSubset(subset, group, thenConnectBest)
    }
    /** Section Test All tap: same section again = cancel,
     *  another section = supersede with its own sweep. */
    fun onTestSection(list: List<ServerConfig>, label: String) {
        if (sweepRunning && testingLabel == label)
            cancelConnectTest()
        else testSubset(list, label)
    }

    MaterialTheme(colorScheme = darkColorScheme(
        background = Navy, surface = NavyCard, primary = Gold,
        onBackground = Cream, onSurface = Cream)) {
        // System back navigates inside the app first (Saeid bug:
        // back used to exit the app from every sub-screen).
        BackHandler(enabled = screen != Screen.MAIN ||
            tab != Tab.HOME) {
            when (screen) {
                Screen.MANUAL, Screen.PROVIDER, Screen.VPNGATE,
                Screen.WARP ->
                    screen = Screen.ADD
                Screen.ADD, Screen.QR, Screen.SUBS ->
                    screen = Screen.MAIN
                Screen.MAIN -> tab = Tab.HOME
            }
        }
        // Flag parallax (Saeid): flag sits behind every
        // section on every screen and drifts gently with
        // scroll, clamped so it never clips out of frame.
        // onPostScroll (consumed only): pre-scroll also fired
        // for scroll the list never took, so the flag drifted
        // at the top/bottom edges. Clamp is in dp, so the
        // drift is the same on every density.
        var flagShiftTargetDp by remember { mutableFloatStateOf(0f) }
        val density = LocalDensity.current
        val flagNested = remember(density) {
            object : NestedScrollConnection {
                override fun onPostScroll(consumed: Offset,
                        available: Offset,
                        source: NestedScrollSource): Offset {
                    flagShiftTargetDp = flagShiftAfterScroll(
                        flagShiftTargetDp,
                        consumed.y / density.density)
                    return Offset.Zero
                }
            }
        }
        // State object passed down unread: reading .value
        // here recomposed the whole page every frame.
        val flagShiftDp = animateFloatAsState(
            flagShiftTargetDp,
            tween(180), label = "flagParallax")
        androidx.compose.runtime.CompositionLocalProvider(
            androidx.compose.ui.platform.LocalLayoutDirection provides
                if (Lang.fa) androidx.compose.ui.unit.LayoutDirection.Rtl
                else androidx.compose.ui.unit.LayoutDirection.Ltr) {
        Surface(Modifier.fillMaxSize(), color = Navy) {
          Box(Modifier.fillMaxSize().nestedScroll(flagNested)) {
            DerafshFlagBackground(flagShiftDp,
                resumed = uiResumed)
            Column(Modifier.fillMaxSize()) {
                Box(Modifier.weight(1f)) {
                  AnimatedContent(
                    targetState = screen to tab,
                    transitionSpec = {
                        (fadeIn(tween(220)) +
                            slideInHorizontally(tween(220)) { it / 12 })
                            .togetherWith(fadeOut(tween(160)))
                    }, label = "screenSwitch") { (scr, tb) ->
                    when (scr) {
                        Screen.ADD -> AddScreen(
                            statusMsg = statusFor(Screen.ADD),
                            onBack = { screen = Screen.MAIN },
                            onPaste = { text ->
                                importPasted(text, "Manual")
                            },
                            onClipboard = {
                                val text = readClipboardText(context)
                                if (text.isNullOrBlank())
                                    setStatus("کلیپ‌بورد خالیه یا " +
                                        "خیلی بزرگه", Screen.ADD)
                                else importPasted(text, "Manual")
                            },
                            onSubscription = { url ->
                                importSubscription(url.trim())
                            },
                            onManual = { screen = Screen.MANUAL },
                            onWarp = { screen = Screen.WARP },
                            onProvider = { screen = Screen.PROVIDER },
                            onVpnGate = { screen = Screen.VPNGATE },
                            onQr = {
                                qrLauncher.launch(Intent(context,
                                    QrScanActivity::class.java)) },
                            onFile = { text ->
                                // A file holding one subscription
                                // URL gets the same detection.
                                importPasted(text, "Manual")
                            },
                            onNote = { setStatus(it, Screen.ADD) }
                        )
                        Screen.MANUAL -> ManualScreen(
                            onBack = { screen = Screen.ADD },
                            onAdd = { cfg -> addConfigs(listOf(cfg)) })
                        Screen.PROVIDER -> ProviderScreen(
                            statusMsg = statusFor(Screen.PROVIDER),
                            prefs = prefs,
                            onTestOne = { cfg ->
                                testOneConfig(cfg, udpRetry = false) },
                            onBack = { screen = Screen.ADD },
                            onAdd = { list -> addConfigs(list) },
                            onNote = { setStatus(it, Screen.PROVIDER) },
                            isConnected = connected || connecting,
                            onApplyAccount = { group, account ->
                                val (next, changed) =
                                    ProviderAccounts.applyToConfigs(
                                        configs, group, account)
                                if (changed > 0) save(next)
                                changed
                            })
                        Screen.VPNGATE -> VpnGateScreen(
                            statusMsg = statusFor(Screen.VPNGATE),
                            onTestOne = { cfg ->
                                testOneConfig(cfg, udpRetry = false) },
                            onBack = { screen = Screen.ADD },
                            onAdd = { list -> addConfigs(list) },
                            onNote = { setStatus(it, Screen.VPNGATE) })
                        Screen.WARP -> WarpScreen(
                            statusMsg = statusFor(Screen.WARP),
                            prefs = prefs,
                            isConnectedOrConnecting =
                                connected || connecting,
                            onBack = { screen = Screen.ADD },
                            onAddNodes = { list, replace,
                                    goServers ->
                                addWarpConfigs(list, replace,
                                    goServers) },
                            onConnect = { cfg ->
                                screen = Screen.MAIN
                                tab = Tab.HOME
                                connectTo(cfg) },
                            onTestOne = { cfg, timeoutMs, url ->
                                testOneConfig(cfg,
                                    timeoutMs = timeoutMs,
                                    udpRetry = false,
                                    testUrl = url) },
                            onNote = { setStatus(it,
                                Screen.WARP) })
                        Screen.SUBS -> {
                            val entries = remember(subsVersion) {
                                readSubscriptionRegistry()
                                    ?: emptyList() }
                            SubsScreen(
                                statusMsg = statusFor(
                                    Screen.SUBS),
                                entries = entries,
                                counts = configs
                                    .groupingBy { it.group }
                                    .eachCount(),
                                subInfos = subInfos,
                                autoUpdate = prefs.getBoolean(
                                    "auto_sub", false),
                                intervalH = prefs.getInt(
                                    "auto_sub_interval_h", 6),
                                onBack = {
                                    screen = Screen.MAIN },
                                onToggleAuto = { on ->
                                    prefs.edit().putBoolean(
                                        "auto_sub", on).apply()
                                    subsVersion++
                                    // Turning it on checks now,
                                    // not next launch.
                                    if (on) triggerAutoSubCheck() },
                                onInterval = { h ->
                                    prefs.edit().putInt(
                                        "auto_sub_interval_h", h)
                                        .apply()
                                    subsVersion++
                                    if (prefs.getBoolean(
                                            "auto_sub", false))
                                        triggerAutoSubCheck() },
                                onRefresh = { entry ->
                                    // Stay on SUBS; result and
                                    // error show there.
                                    importSubscription(
                                        entry.url, Screen.SUBS) },
                                onDelete = { entry ->
                                    deleteSubscription(entry) },
                                onCopy = { entry ->
                                    val ok = copyToClipboard(
                                        context,
                                        "kaveh-subscription",
                                        entry.url)
                                    setStatus(if (ok)
                                        "لینک اشتراک کپی شد"
                                        else "کپی نشد",
                                        Screen.SUBS) })
                        }
                        Screen.QR -> Box(Modifier.fillMaxSize())
                        Screen.MAIN -> when (tb) {
                            Tab.HOME -> HomeScreen(
                                connected = connected,
                                selected = if (connected)
                                    configs.firstOrNull {
                                        it.key == VpnState.connectedConfigId }
                                        ?: selected
                                else selected,
                                connecting = connecting,
                                connectTesting = connectTestRunning,
                                connectTestProgress = connectTestProgress,
                                leak = leak,
                                subInfo = run {
                                    val g = if (connected)
                                        configs.firstOrNull {
                                            it.key ==
                                                VpnState
                                                    .connectedConfigId }
                                            ?.group
                                        else selected?.group
                                    // Bug 45: exact group
                                    // only; the single-sub
                                    // fallback showed another
                                    // sub's quota on Home.
                                    g?.let { subInfos[it] }
                                },
                                statusMsg = statusFor(Screen.MAIN),
                                livePing = livePing,
                                configs = configs,
                                onSelect = { cfg -> selectOnly(cfg) },
                                onTestOne = { cfg ->
                                    testOneAndReport(cfg) },
                                onAddAmnezia = { cfg ->
                                    // Copy, never replace: the
                                    // original WireGuard config
                                    // stays; random Amnezia
                                    // params only work if the
                                    // server has the same ones.
                                    val copy =
                                        Amnezia.copyAsAmnezia(cfg)
                                    save(configs + copy)
                                    setStatus("کپی Amnezia ساخته شد؛ " +
                                        "اصلش موند. سرور باید همین " +
                                        "پارامترها رو داشته باشه",
                                        Screen.MAIN) },
                                onDelete = { cfg ->
                                    if (cfg.key == VpnState.connectedConfigId ||
                                        cfg.key == VpnState.connectingConfigId)
                                        disconnect()
                                    save(configs.filter { !(it.id == cfg.id && it.group == cfg.group) }) },
                                onToggle = {
                                    // Saeid 2026-12-23: the
                                    // connect button connects to
                                    // the SELECTED server, not
                                    // auto-best. Best stays on
                                    // its own gold button.
                                    when {
                                        connected || connecting ->
                                            disconnect()
                                        connectTestRunning ->
                                            cancelConnectTest()
                                        configs.isEmpty() ->
                                            screen = Screen.ADD
                                        selected != null ->
                                            connectTo(selected)
                                        else -> setStatus(
                                            "یه سرور انتخاب کن",
                                            Screen.MAIN)
                                    }
                                },
                                onTestGroup = { list, label -> onTestSection(list, label) },
                                testingLabel = testingLabel,
                                selectedKey = selected?.key,
                                onBest = {
                                    if (connectTestRunning)
                                        cancelConnectTest()
                                    else testAll(thenConnectBest = true)
                                },
                                )
                            Tab.SERVERS -> ServersScreen(
                                configs = configs, selectedId = selected?.key,
                                onAdd = { screen = Screen.ADD },
                                onSelect = { cfg -> selectOnly(cfg) },
                                onTestGroup = { list, label -> onTestSection(list, label) },
                                testingLabel = testingLabel,
                                onTestOne = { cfg ->
                                    testOneAndReport(cfg) },
                                onAddAmnezia = { cfg ->
                                    val copy =
                                        Amnezia.copyAsAmnezia(cfg)
                                    save(configs + copy)
                                    setStatus("کپی Amnezia ساخته شد؛ " +
                                        "اصلش موند. سرور باید همین " +
                                        "پارامترها رو داشته باشه",
                                        Screen.MAIN)
                                },
                                onDelete = { cfg ->
                                    // Deleting the live config must
                                    // disconnect it, not leave a
                                    // tunnel to a deleted profile.
                                    if (cfg.key == VpnState.connectedConfigId ||
                                        cfg.key == VpnState.connectingConfigId)
                                        disconnect()
                                    save(configs.filter { !(it.id == cfg.id && it.group == cfg.group) }) },
                                onDeleteGroup = { ids ->
                                    // Only the SHOWN section
                                    // (current chip + search):
                                    // hidden protocols of the
                                    // same source stay.
                                    if (VpnState.connectedConfigId in ids ||
                                        VpnState.connectingConfigId in ids)
                                        disconnect()
                                    save(configs.filter {
                                        it.key !in ids })
                                    setStatus("${ids.size} کانفیگ این بخش پاک شد",
                                        Screen.MAIN) },
                                deadIds = deadIds,
                                onDeleteDead = {
                                    // Capture count first: save()
                                    // prunes deadIds against the
                                    // remaining configs, so the
                                    // status used to say 0 deleted.
                                    val deadCount = deadIds.size
                                    if (VpnState.connectedConfigId in deadIds ||
                                        VpnState.connectingConfigId in deadIds)
                                        disconnect()
                                    save(configs.filter { it.key !in deadIds })
                                    setStatus("$deadCount کانفیگ مرده پاک شد",
                                        Screen.MAIN)
                                    deadIds = emptySet() },
                                onDedupe = {
                                    val (kept, removed) =
                                        ConfigTools.dedupe(configs)
                                    if (removed > 0) save(kept)
                                    setStatus(if (removed > 0)
                                        "$removed کانفیگ تکراری پاک شد"
                                        else "کانفیگ تکراری نیست",
                                        Screen.MAIN)
                                },
                                onExport = {
                                    scope.launch {
                                        val (text, links, comments) =
                                            withContext(
                                                Dispatchers.IO) {
                                                ConfigTools
                                                    .exportText(configs)
                                            }
                                        val copied = copyToClipboard(
                                            context, "kaveh-configs",
                                            text)
                                        setStatus(if (!copied)
                                            "خروجی خیلی بزرگه و تو " +
                                                "کلیپ‌بورد جا نمی‌شه"
                                            else "$links کانفیگ کپی شد" +
                                            if (comments > 0)
                                                " ($comments بدون لینک، " +
                                                "فقط اسم/آدرس؛ پسورد کپی نشد)"
                                            else "", Screen.MAIN)
                                    }
                                },
                                onManageSubs = {
                                    screen = Screen.SUBS },
                                statusMsg = statusFor(Screen.MAIN))
                            Tab.LOG -> LogScreen(
                                onRestartService = {
                                    val cfg = configs.firstOrNull {
                                        it.key == VpnState
                                            .connectedConfigId }
                                    if (!VpnState.connected ||
                                        cfg == null) {
                                        setStatus(
                                            "VPN وصله نیست؛ " +
                                            "چیزی ری‌استارت نشد",
                                            Screen.MAIN)
                                    } else {
                                        AppLog.add("ری‌استارت سرویس")
                                        disconnect()
                                        val token = connectToken
                                        scope.launch {
                                            val deadline =
                                                System
                                                    .currentTimeMillis() +
                                                    5_000
                                            while (VpnState.phase !=
                                                    app.kaveh.vpn
                                                        .service
                                                        .VpnPhase.IDLE &&
                                                System
                                                    .currentTimeMillis() <
                                                    deadline)
                                                delay(100)
                                            if (token !=
                                                    connectToken)
                                                return@launch
                                            if (VpnState.phase !=
                                                    app.kaveh.vpn
                                                        .service
                                                        .VpnPhase.IDLE) {
                                                setStatus(
                                                    "سرویس هنوز " +
                                                    "قطع نشده؛ " +
                                                    "ری‌استارت نشد",
                                                    Screen.MAIN)
                                                return@launch
                                            }
                                            lastConnectTapId = null
                                            connectTo(cfg)
                                        }
                                        setStatus(
                                            "در حال ری‌استارت سرویس…",
                                            Screen.MAIN)
                                    }
                                },
                                onStatus = { setStatus(it, Screen.MAIN) })
                            Tab.SETTINGS -> SettingsScreen(
                                statusMsg = statusFor(Screen.MAIN),
                                prefs = prefs,
                                selectedConfig = selected,
                                configs = configs,
                                onImportConfigs = { list, bad ->
                                    addConfigs(list)
                                    if (bad > 0) setStatus(
                                        "${list.size} کانفیگ بازیابی شد؛ " +
                                        "$bad خط خراب رد شد",
                                        Screen.MAIN)
                                },
                                onStatus = { setStatus(it, Screen.MAIN) },
                                )
                        }
                    }
                  }
                }
                if (screen == Screen.MAIN &&
                    storeError != null) {
                    Column(Modifier.fillMaxWidth()
                        .background(NavyCard)
                        .padding(horizontal = 16.dp,
                            vertical = 10.dp)) {
                        Text(storeError!!, color = Gold,
                            fontSize = 13.sp)
                        Button(onClick = {
                            scope.launch {
                                val recovered = withContext(
                                    Dispatchers.IO) {
                                    SecureConfigStore
                                        .tryRecover(context) }
                                if (recovered != null) {
                                    val merged =
                                        dedupeConfigsKeepNewest(
                                            recovered + configs)
                                    configs = merged
                                    save(merged)
                                    storeError = null
                                    setStatus(
                                        "${recovered.size} " +
                                            "کانفیگ بازیابی شد",
                                        Screen.MAIN)
                                } else setStatus(
                                    "بازیابی نشد؛ نسخه خراب " +
                                        "هنوز نگه داشته شده",
                                    Screen.MAIN)
                            }
                        }, colors = ButtonDefaults
                            .buttonColors(
                                containerColor = Gold,
                                contentColor = Navy)) {
                            Text("تلاش برای بازیابی",
                                fontWeight = FontWeight.Bold)
                        }
                    }
                }
                if (screen == Screen.MAIN) BottomBar(tab) { tab = it }
            }
            if (!configsLoaded) {
                Box(Modifier.fillMaxSize().background(Navy)
                    .clickable(
                        interactionSource = remember {
                            androidx.compose.foundation
                                .interaction
                                .MutableInteractionSource() },
                        indication = null) {},
                    contentAlignment = Alignment.Center) {
                    Text("در حال بارگذاری کانفیگ‌ها…",
                        color = Cream, fontSize = 16.sp)
                }
            }
          }
        }
        }
    }
}

private fun loadConfigs(context: Context,
                        prefs: android.content.SharedPreferences):
        List<ServerConfig> {
    // Unified store path (2026-12-24): SecureConfigStore
    // quarantines unreadable data, auto-recovers from
    // .bak/quarantine, and sets lastReadError for the UI
    // banner instead of the old silent empty list.
    val file = File(context.filesDir, "configs.txt")
    if (file.exists()) {
        if (file.length() >
                SecureConfigStore.MAX_CONFIG_FILE_BYTES)
            AppLog.add("فایل کانفیگ بیش از حد بزرگه " +
                "(${file.length() / 1024 / 1024} MB)")
        return dedupeConfigsKeepNewest(
            SecureConfigStore.readConfigs(context))
    }
    // Main file gone but recovery data kept: do NOT run
    // the phase-1 migration over it; surface the error.
    if (SecureConfigStore.hasRecoveryData(context)) {
        val recovered = SecureConfigStore.tryRecover(context)
        if (recovered != null)
            return dedupeConfigsKeepNewest(recovered)
        AppLog.add(SecureConfigStore.READ_ERROR_FA)
        return emptyList()
    }
    if (prefs.getBoolean("raw_configs_migrated", false))
        return emptyList()
    val raw = try {
        prefs.getStringSet("raw_configs", emptySet())
            ?: emptySet()
    } catch (e: Exception) { emptySet() }
    if (raw.isEmpty()) {
        prefs.edit().putBoolean("raw_configs_migrated", true)
            .apply()
        return emptyList()
    }
    var bad = 0
    val migrated = raw.mapNotNull { entry ->
        val group = entry.substringBefore('\t', "Manual")
        ConfigParser.parseAny(entry.substringAfter('\t'), group)
            .also { if (it == null) bad++ }
    }
    val migratedDeduped = dedupeConfigsKeepNewest(migrated)
    if (migratedDeduped.isEmpty()) {
        // All entries corrupt: keep raw_configs untouched
        // (not silently deleted), flag not set.
        AppLog.add("مهاجرت کانفیگ‌های قدیمی نشد؛ " +
            "$bad ورودی خراب بود و دست نخورد")
        return emptyList()
    }
    return try {
        SecureConfigStore.writeConfigs(context, migratedDeduped)
        // Clear + flag only AFTER the new store is written;
        // corrupt entries are reported, not hidden.
        prefs.edit().remove("raw_configs")
            .putBoolean("raw_configs_migrated", true).apply()
        if (bad > 0) AppLog.add(
            "مهاجرت کانفیگ: ${migratedDeduped.size} تا اومد، " +
                "$bad ورودی خراب رد شد")
        migratedDeduped
    } catch (e: Exception) {
        AppLog.add("ذخیره مهاجرت کانفیگ نشد: " +
            CoreLogMask.mask(e.message ?: ""))
        migratedDeduped
    }
}

private fun loadHistory(context: Context): List<HistoryPoint> = try {
    val f = File(context.filesDir, "history.txt")
    if (f.exists() && f.length() <= 2 * 1024 * 1024)
        History.deserialize(f.readText()) else emptyList()
} catch (e: Exception) { emptyList() }

private fun saveHistory(context: Context, points: List<HistoryPoint>) {
    try {
        val dest = File(context.filesDir, "history.txt")
        val tmp = File(context.filesDir, "history.txt.tmp")
        // Write + fsync before rename, so a crash/power loss
        // cannot leave a renamed-but-empty history file.
        java.io.FileOutputStream(tmp).use { out ->
            out.write(History.serialize(points)
                .toByteArray(Charsets.UTF_8))
            out.flush(); out.fd.sync()
        }
        if (!tmp.renameTo(dest)) {
            dest.writeText(tmp.readText()); tmp.delete()
        }
    } catch (e: Exception) { }
}

private data class SubFetch(
    val body: ByteArray?, val header: String?,
    val routing: String? = null,
    val routingEnable: String? = null)

/** Apply a Happ profile from subscription header (wins) or
 *  body line. No HWID headers are ever sent. Returns a
 *  Persian status or null. */
private fun applyHappFromSubscription(
    context: Context, body: ByteArray?,
    routing: String?, routingEnable: String?,
    group: String = "My Subscription",
): String? {
    val enable = HappRouting.parseRoutingEnable(routingEnable)
    if (!routing.isNullOrBlank())
        return HappStore.apply(context, group,
            HappRouting.parseHeaderValue(routing), enable)
    if (enable == false)
        return HappStore.apply(context, group,
            HappResult.Off, false)
    val text = body?.let {
        val raw = String(it, Charsets.UTF_8)
        // Base64-wrapped bodies: decode once for the
        // happ:// line search.
        if (raw.contains("happ://") ||
            raw.contains("#routing:")) raw
        else try {
            String(java.util.Base64.getMimeDecoder()
                .decode(raw.trim()), Charsets.UTF_8)
        } catch (e: Exception) { raw }
    } ?: return null
    val found = HappRouting.extractFromBody(text)
        ?: return null
    return HappStore.apply(context, group,
        found, enable)
}

/** Each subscription gets its OWN section (Saeid
 *  2026-12-23); identity lives in core SubscriptionSource
 *  (host + SHA-256 tag of the exact URL) so it is unit
 *  tested: two subs never merge or delete each other. */
private fun subscriptionGroupName(url: String): String =
    SubscriptionSource.groupName(url)

private fun fetchSubscription(url: String): SubFetch {
    // Fragment may carry the token for US, but it is never
    // sent to the server.
    val cleanUrl = url.substringBefore('#')
    // ONE path: ResilientFetch (validated+PINNED direct,
    // then DoH-IP on filtered networks, SSRF guard on
    // every redirect hop, headers returned). The old
    // direct HttpURLConnection followed redirects into
    // the LAN unchecked and the resilient fallback lost
    // the Happ routing / userinfo headers, leaving a
    // stale Happ profile on filtered networks.
    // A user-supplied http:// subscription (common from
    // panels) gets the raw cleartext fallback for exactly
    // that user-chosen URL; https->http downgrade is
    // refused inside ResilientFetch.
    val r = ResilientFetch.fetchOnline(cleanUrl,
        timeoutMs = 15000,
        allowCleartextIpFallback =
            cleanUrl.startsWith("http://", ignoreCase = true),
        maxBytes = 16_000_000)
    if (!r.ok || r.bytes == null) {
        AppLog.add("اشتراک نیومد: " + r.messageFa())
        return SubFetch(null,
            r.headers["subscription-userinfo"],
            r.headers["routing"],
            r.headers["routing-enable"])
    }
    // A 200 HTML block page parses to zero configs; the
    // caller keeps the old group (never wipes on empty).
    return SubFetch(r.bytes,
        r.headers["subscription-userinfo"],
        r.headers["routing"],
        r.headers["routing-enable"])
}

/**
 * Post-connect IP/DNS leak check: exit IP fetched THROUGH
 * the tunnel, DNS servers of the VPN network, country of
 * the exit IP. Live A17 failure 2026-12-24, two versions:
 * the old single ipify fetch via HttpURLConnection SOCKS
 * 10808 resolved the host locally outside the tunnel
 * (filtered DNS), sent no auth to the sharing-protected
 * inbound, and swallowed the exception — silent null.
 * Now: Xray family (incl. WireGuard/MASQUE) uses the
 * health-inbound 10809 remote-DNS path the traffic check
 * proves; every other engine binds the socket to the VPN
 * network explicitly. Never a direct fetch: showing the
 * Iranian IP as "leak" would be a false alarm. Every
 * failure lands in AppLog with host + exact reason.
 */
private suspend fun runLeakCheck(context: Context,
    engine: EngineKind,
    iranDirectOrSplit: Boolean = false): LeakCheckResult =
    withContext(Dispatchers.IO) {
        delay(1500)
        val cm = context.getSystemService(
            ConnectivityManager::class.java)
        fun vpnNetwork(): android.net.Network? =
            try {
                cm.allNetworks.firstOrNull { net ->
                    cm.getNetworkCapabilities(net)
                        ?.hasTransport(
                            NetworkCapabilities
                                .TRANSPORT_VPN) == true }
            } catch (e: Exception) { null }
        val dnsServers = try {
            vpnNetwork()?.let { net ->
                cm.getLinkProperties(net)?.dnsServers
                    ?.map { it.hostAddress ?: "" }
                    ?.filter { it.isNotBlank() }
            } ?: emptyList()
        } catch (e: Exception) { emptyList() }
        val fetch: (String, Int) -> LeakCheck.FetchResult =
            { url, timeoutMs ->
                if (engine == EngineKind.XRAY) {
                    val (body, err) =
                        VpnState.fetchActiveText(url, timeoutMs)
                    LeakCheck.FetchResult(body, err)
                } else {
                    fetchViaVpnNetwork(::vpnNetwork, url,
                        timeoutMs)
                }
            }
        val outcome = LeakCheck.run(fetch,
            log = { AppLog.add(it) })
        LeakCheckResult(outcome.ip, dnsServers,
            outcome.countryCode?.let { it == "IR" },
            checked = true,
            iranDirectOrSplit = iranDirectOrSplit)
    }

/** HTTPS GET with the socket bound to the VPN network
 *  (AWG/SSTP/L2TP/OpenVPN/OpenConnect TUNs: own app is
 *  allowed in, transport sockets are protect()ed).
 *  Hostname resolved BY the VPN network, never locally.
 *  No VPN network = explicit error, never direct. */
private fun fetchViaVpnNetwork(
        vpnNetwork: () -> android.net.Network?,
        url: String, timeoutMs: Int): LeakCheck.FetchResult {
    val net = vpnNetwork() ?: return LeakCheck.FetchResult(
        null, "شبکه VPN پیدا نشد")
    var stage = "dns"
    var raw: java.net.Socket? = null
    return try {
        val u = URL(url)
        val host = u.host
        val port = if (u.port > 0) u.port else 443
        val path = (u.path.ifEmpty { "/" }) +
            (u.query?.let { "?$it" } ?: "")
        val deadline = System.currentTimeMillis() + timeoutMs
        fun remaining(): Int = (deadline -
            System.currentTimeMillis()).coerceIn(1L, timeoutMs.toLong()).toInt()
        val addr = if (LeakCheck.isValidIp(host))
            java.net.InetAddress.getByName(host)
            else net.getAllByName(host).firstOrNull()
                ?: throw java.io.IOException("dns empty")
        stage = "connect"
        val sock0 = java.net.Socket()
        raw = sock0
        net.bindSocket(sock0)
        sock0.connect(java.net.InetSocketAddress(addr, port),
            remaining())
        stage = "tls"
        val ssl = (javax.net.ssl.SSLSocketFactory
            .getDefault() as javax.net.ssl.SSLSocketFactory)
            .createSocket(sock0, host, port, true)
            as javax.net.ssl.SSLSocket
        val params = ssl.sslParameters
        params.endpointIdentificationAlgorithm = "HTTPS"
        if (host.any { it.isLetter() })
            params.serverNames =
                listOf(javax.net.ssl.SNIHostName(host))
        ssl.sslParameters = params
        ssl.soTimeout = remaining()
        ssl.startHandshake()
        stage = "http"
        ssl.getOutputStream().write(
            ("GET $path HTTP/1.1\r\nHost: $host\r\n" +
                "User-Agent: Kaveh\r\n" +
                "Connection: close\r\n\r\n")
                .toByteArray(Charsets.UTF_8))
        ssl.getOutputStream().flush()
        val (code, body) = LeakCheck.readHttpResponse(
            java.io.BufferedInputStream(
                ssl.getInputStream())) {
            ssl.soTimeout = remaining() }
        if (code != null && code in 200..299 && body != null)
            LeakCheck.FetchResult(body, null)
        else LeakCheck.FetchResult(null,
            "http: HTTP " + (code?.toString() ?: "نامشخص"))
    } catch (e: java.net.SocketTimeoutException) {
        LeakCheck.FetchResult(null,
            "timeout:$stage " + (e.message ?: ""))
    } catch (e: Exception) {
        LeakCheck.FetchResult(null,
            "io:$stage " +
                (e.message ?: e.javaClass.simpleName))
    } finally {
        try { raw?.close() } catch (e: Exception) { }
    }
}

@Composable
private fun BottomBar(tab: Tab, onTab: (Tab) -> Unit) {
    // Saeid 2026-12-23: tab order was visually reversed in
    // RTL and labels must be English. Force LTR here only:
    // left-to-right Home / Servers / Log / Settings.
    androidx.compose.runtime.CompositionLocalProvider(
        androidx.compose.ui.platform.LocalLayoutDirection provides
            androidx.compose.ui.unit.LayoutDirection.Ltr) {
    Row(Modifier.fillMaxWidth().background(NavyBar).padding(vertical = 14.dp),
        horizontalArrangement = Arrangement.SpaceAround) {
        listOf(Tab.HOME to "Home",
            Tab.SERVERS to "Servers",
            Tab.LOG to "Log",
            Tab.SETTINGS to "Settings").forEach { (t, label) ->
            Text(label, fontSize = 16.sp,
                fontWeight = if (tab == t) FontWeight.Bold else FontWeight.Normal,
                color = if (tab == t) Cream else Muted,
                modifier = Modifier.clickable { onTab(t) }.padding(8.dp))
        }
    }
    }
}

@Composable
private fun HomeScreen(connected: Boolean, selected: ServerConfig?,
                       connecting: Boolean = false,
                       connectTesting: Boolean = false,
                       connectTestProgress: String = "",
                       leak: LeakCheckResult,
                       subInfo: SubscriptionInfo?, statusMsg: String,
                       livePing: Long? = null,
                       configs: List<ServerConfig> = emptyList(),
                       onSelect: (ServerConfig) -> Unit = {},
                       onTestOne: (ServerConfig) -> Unit = {},
                       onAddAmnezia: (ServerConfig) -> Unit = {},
                       onDelete: (ServerConfig) -> Unit = {},
                       onTestGroup: (List<ServerConfig>, String) -> Unit = { _, _ -> },
                       testingLabel: String? = null,
                       // Real selection for card highlight:
                       // [selected] shows the CONNECTED
                       // config while connected, but tapping
                       // another card must still visibly
                       // select it (without switching).
                       selectedKey: String? = selected?.key,
                       onToggle: () -> Unit, onBest: () -> Unit) {
    // LazyColumn for the whole page: the server list lives under
    // the Location/Ping/Speed boxes (Saeid asked for it here too,
    // not only in the Servers tab) and provider imports can hold
    // thousands of configs, so cards must compose lazily.
    var homeFilterKey by rememberSaveable { mutableStateOf("") }
    val homeFilter = ServerFilters.resolve(
        configs, serverFilterFromKey(homeFilterKey))
    // A chip whose protocol vanished falls back to the
    // largest; forget the stale key so re-adding that
    // protocol later does not yank the filter back.
    LaunchedEffect(homeFilter, configs.isNotEmpty()) {
        val requested = serverFilterFromKey(homeFilterKey)
        if (configs.isNotEmpty() && homeFilter != null &&
            requested != null && requested != homeFilter)
            homeFilterKey = serverFilterKey(homeFilter)
    }
    var homeSearch by rememberSaveable { mutableStateOf("") }
    var homeSortByPing by rememberSaveable { mutableStateOf(false) }
    // Remembered: recomputing options/counts/sections on
    // every recomposition rescanned thousands of configs.
    val homeOptions = remember(configs) {
        ServerFilters.options(configs) }
    val homeCounts = remember(configs, homeOptions) {
        ServerFilters.counts(configs, homeOptions) }
    val homeSections = remember(configs, homeFilter,
            homeSearch, homeSortByPing) {
        ServerSections.sections(configs, homeFilter,
            homeSearch, homeSortByPing) }
    val homeListState = androidx.compose.foundation.lazy
        .rememberLazyListState()
    val homeScope = rememberCoroutineScope()
    LazyColumn(state = homeListState,
        modifier = Modifier.fillMaxSize().padding(horizontal = 24.dp),
        horizontalAlignment = Alignment.CenterHorizontally) {
      item {
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Spacer(Modifier.height(24.dp))
        // Derafsh emblem IS the connect button: dim off, glowing
        // gold on. A bold ring around it (Saeid) so a new user
        // sees it is the connect button; ring colour = state.
        val derafshAlpha by animateFloatAsState(
            if (connected) 1f else 0.5f, tween(450), label = "derafshAlpha")
        val derafshScale by animateFloatAsState(
            if (connected) 1.02f else 1f,
            spring(dampingRatio = Spring.DampingRatioNoBouncy),
            label = "derafshScale")
        // Gentle pulse only while connecting; stops when done,
        // so no continuous CPU/battery cost.
        val pulse = if (connecting || connectTesting) {
            val t = rememberInfiniteTransition(label = "pulse")
            t.animateFloat(1f, 1.02f,
                infiniteRepeatable(tween(1100),
                    RepeatMode.Reverse), label = "pulseScale").value
        } else 1f
        // Rotating ring while connecting/testing (Saeid);
        // stops and turns solid gold with a glow when connected.
        val ringAngle = if (connecting || connectTesting) {
            val t = rememberInfiniteTransition(label = "ringSpin")
            t.animateFloat(0f, 360f,
                infiniteRepeatable(tween(1100,
                    easing = LinearEasing), RepeatMode.Restart),
                label = "ringAngle").value
        } else 0f
        val glowAlpha by animateFloatAsState(
            if (connected) 0.55f else 0f, tween(600),
            label = "derafshGlow")
        // Whole 258dp circle (ring + halo) is the button, not
        // just the inner disc: taps on the ring/glow connect.
        Box(contentAlignment = Alignment.Center,
            modifier = Modifier.size(258.dp).clip(CircleShape)
                .clickable { onToggle() }) {
          if (glowAlpha > 0f) {
            Canvas(Modifier.size(258.dp)) {
                // Halo must be visible OUTSIDE the 238dp disc:
                // alpha holds through the disc edge and only
                // fades in the outer ring (the old linear
                // gradient was already ~transparent there).
                drawCircle(
                    Brush.radialGradient(
                        0f to Color(0xFFFFC61A)
                            .copy(alpha = glowAlpha),
                        0.88f to Color(0xFFFFC61A)
                            .copy(alpha = glowAlpha),
                        1f to Color.Transparent),
                    radius = size.minDimension / 2f)
                drawCircle(
                    Color(0xFFFFC61A).copy(alpha = glowAlpha),
                    radius = size.minDimension / 2f - 3.dp.toPx(),
                    style = Stroke(width = 6.dp.toPx()))
            }
          }
          if (connecting || connectTesting) {
            Canvas(Modifier.size(250.dp)) {
                val stroke = 6.dp.toPx()
                drawArc(
                    color = Color(0xFFFFC61A),
                    startAngle = ringAngle, sweepAngle = 100f,
                    useCenter = false,
                    topLeft = Offset(stroke / 2, stroke / 2),
                    size = Size(size.width - stroke,
                        size.height - stroke),
                    style = Stroke(width = stroke,
                        cap = androidx.compose.ui.graphics
                            .StrokeCap.Round))
                drawArc(
                    color = Color(0xFFFFC61A).copy(alpha = 0.35f),
                    startAngle = ringAngle + 180f, sweepAngle = 60f,
                    useCenter = false,
                    topLeft = Offset(stroke / 2, stroke / 2),
                    size = Size(size.width - stroke,
                        size.height - stroke),
                    style = Stroke(width = stroke,
                        cap = androidx.compose.ui.graphics
                            .StrokeCap.Round))
            }
          }
        Box(contentAlignment = Alignment.Center,
            modifier = Modifier.size(238.dp).scale(pulse)
                .clip(CircleShape)
                .border(5.dp,
                    when {
                        connected -> Gold
                        connecting || connectTesting ->
                            Gold.copy(alpha = 0.55f)
                        else -> Cream.copy(alpha = 0.75f)
                    }, CircleShape)
                .background(Brush.radialGradient(
                    if (connected) listOf(Color(0xFF6B5510), Navy)
                    else listOf(NavyCard, Navy)))) {
            Image(painterResource(R.drawable.derafsh), contentDescription = "Connect",
                modifier = Modifier.size(178.dp).scale(derafshScale)
                    .clip(CircleShape).alpha(derafshAlpha))
        }
        }
        Spacer(Modifier.height(16.dp))
        // Two squares side by side directly under the Derafsh
        // connect button (Saeid): live download / upload speed
        // of this app (the tunnel traffic runs under our uid).
        var downBps by remember { mutableStateOf(0L) }
        var upBps by remember { mutableStateOf(0L) }
        LaunchedEffect(connected) {
            if (!connected) { downBps = 0; upBps = 0; return@LaunchedEffect }
            val uid = android.os.Process.myUid()
            var lastRx = android.net.TrafficStats.getUidRxBytes(uid)
            var lastTx = android.net.TrafficStats.getUidTxBytes(uid)
            var lastAt = System.currentTimeMillis()
            while (true) {
                delay(1000)
                val rx = android.net.TrafficStats.getUidRxBytes(uid)
                val tx = android.net.TrafficStats.getUidTxBytes(uid)
                val now = System.currentTimeMillis()
                val dt = (now - lastAt).coerceAtLeast(1)
                if (rx >= 0 && lastRx >= 0)
                    downBps = (rx - lastRx).coerceAtLeast(0) * 1000 / dt
                if (tx >= 0 && lastTx >= 0)
                    upBps = (tx - lastTx).coerceAtLeast(0) * 1000 / dt
                lastRx = rx; lastTx = tx; lastAt = now
            }
        }
        fun fmtSpeed(bps: Long): String = when {
            bps >= 1024 * 1024 -> "%.1f MB/s".format(bps / 1048576.0)
            bps >= 1024 -> "%.0f KB/s".format(bps / 1024.0)
            else -> "$bps B/s"
        }
        Row(Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            listOf(Lang.t("دانلود", "Download") to downBps,
                   Lang.t("آپلود", "Upload") to upBps).forEach { (label, bps) ->
                Column(Modifier.weight(1f).aspectRatio(1.6f)
                    .clip(RoundedCornerShape(18.dp)).background(NavyCard)
                    .border(1.dp, Gold.copy(alpha = 0.6f),
                        RoundedCornerShape(18.dp))
                    .padding(14.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.Center) {
                    Text(label, color = Muted, fontSize = 13.sp)
                    Spacer(Modifier.height(6.dp))
                    Text(fmtSpeed(bps), color = Gold, fontSize = 19.sp,
                        fontWeight = FontWeight.Bold)
                }
            }
        }
        Spacer(Modifier.height(16.dp))
        Text(when {
                connected -> "Connected"
                connectTesting -> "در حال تست بخش‌ها… " +
                    "$connectTestProgress (برای لغو دوباره بزن)"
                connecting -> "در حال اتصال… (برای لغو دوباره بزن)"
                else -> "Disconnected"
            },
            color = if (connected) Green
                else if (connecting || connectTesting) Gold
                else Muted,
            fontSize = 22.sp, fontWeight = FontWeight.Bold)
        Spacer(Modifier.height(24.dp))
        InfoBox(Lang.t("موقعیت", "Location")) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                if (selected?.countryCode == "IR") {
                    Image(painterResource(R.drawable.flag_ir),
                        contentDescription = "Iran",
                        modifier = Modifier.size(36.dp))
                    Spacer(Modifier.width(10.dp))
                } else if (!selected?.countryCode.isNullOrBlank()) {
                    Text(Flags.emoji(selected!!.countryCode),
                        fontSize = 20.sp)
                    Spacer(Modifier.width(10.dp))
                }
                Text(selected?.displayLocation ?: "—",
                    color = Cream, fontSize = 17.sp, fontWeight = FontWeight.Bold)
            }
        }
        InfoBox(Lang.t("پینگ", "Ping")) {
            // Same honesty as the card badge: only a fresh
            // success is gold/live; a stale number is muted
            // and labelled old, an error is the short error.
            when (val badge = selected?.let {
                    ServerCardBadge.state(it) }) {
                is ServerCardBadge.State.Live -> Text(
                    badge.pingMs?.let { "\u2066" +
                        PingLabel.format(it,
                            selected.testLevel) + "\u2069" }
                        ?: "زنده",
                    color = Gold, fontSize = 18.sp,
                    fontWeight = FontWeight.Bold)
                is ServerCardBadge.State.StalePing -> Text(
                    (badge.pingMs?.let { "\u2066" +
                        PingLabel.format(it,
                            selected.testLevel) + "\u2069" }
                        ?: "—") + " (قدیمی)",
                    color = Muted, fontSize = 18.sp,
                    fontWeight = FontWeight.Bold)
                is ServerCardBadge.State.Error -> Text(
                    badge.shortError, color = Color(0xFFF87171),
                    fontSize = 18.sp, fontWeight = FontWeight.Bold)
                else -> Text("—", color = Gold, fontSize = 18.sp,
                    fontWeight = FontWeight.Bold)
            }
            if (selected != null)
                Text(selected.displayProtocolLabel,
                    color = Muted, fontSize = 12.sp)
        }
        Spacer(Modifier.height(16.dp))
        Button(onClick = onBest,
            colors = ButtonDefaults.buttonColors(containerColor = Gold,
                contentColor = Navy),
            modifier = Modifier.fillMaxWidth().height(52.dp)) {
            Text(if (connectTesting)
                    "در حال تست بخش‌ها… $connectTestProgress — لغو"
                 else Lang.t("اتصال به بهترین سرور", "Connect to best server"),
                fontWeight = FontWeight.Bold, fontSize = 16.sp)
        }
        run {
            Spacer(Modifier.height(16.dp))
            Text(leak.summaryFa(), color = Muted, fontSize = 13.sp)
            livePing?.let {
                Text("پینگ زنده (حالت بازی): " +
                        PingLabel.format(it,
                            TestLevel.FULL_CONNECTION),
                    color = Muted, fontSize = 13.sp)
            }
            subInfo?.let { info ->
                val now = System.currentTimeMillis() / 1000
                Text("حجم باقی‌مانده اشتراک: ${info.remainingPercent().toInt()}٪" +
                    if (info.daysLeft(now) != Long.MAX_VALUE)
                        " — ${info.daysLeft(now)} روز" else "",
                    color = if (info.needsWarning(now)) Color(0xFFF87171) else Muted,
                    fontSize = 13.sp)
            }
        }
        if (statusMsg.isNotBlank()) {
            Spacer(Modifier.height(12.dp))
            Text(statusMsg, color = Muted, fontSize = 13.sp)
        }
        }
      }
      if (configs.isNotEmpty()) {
        item {
            Spacer(Modifier.height(20.dp))
            Row(Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.Start) {
                Text(Lang.t("سرورها", "Servers"), color = Cream, fontSize = 18.sp,
                    fontWeight = FontWeight.Bold)
            }
            Spacer(Modifier.height(8.dp))
            ServerSearchField(homeSearch) { homeSearch = it }
            Spacer(Modifier.height(8.dp))
            // Same sectioning as the Servers tab (Saeid asked for
            // it here too): protocol filter chips on top, then
            // configs grouped by subscription/provider below.
            Row(Modifier.horizontalScroll(rememberScrollState())) {
                homeOptions.forEach { p ->
                    val label = "${p.label} (${homeCounts[p] ?: 0})"
                    val active = homeFilter == p
                    Text(label, color = if (active) Navy else Muted,
                        fontSize = 14.sp,
                        modifier = Modifier.padding(end = 8.dp)
                            .clip(RoundedCornerShape(14.dp))
                            .background(if (active) Gold else NavyCard)
                            .clickable { homeFilterKey = serverFilterKey(p) }
                            .padding(horizontal = 14.dp, vertical = 8.dp))
                }
            }
            Spacer(Modifier.height(8.dp))
            Row(Modifier.horizontalScroll(rememberScrollState())) {
                Text("مرتب: کمترین پینگ",
                    color = if (homeSortByPing) Navy else Muted,
                    fontSize = 13.sp,
                    modifier = Modifier.padding(end = 8.dp)
                        .clip(RoundedCornerShape(14.dp))
                        .background(if (homeSortByPing) Gold else NavyCard)
                        .clickable { homeSortByPing = !homeSortByPing }
                        .padding(horizontal = 12.dp, vertical = 7.dp))
                Text("سرور انتخاب‌شده", color = Muted, fontSize = 13.sp,
                    modifier = Modifier.padding(end = 8.dp)
                        .clip(RoundedCornerShape(14.dp))
                        .background(NavyCard)
                        .clickable {
                            // item 0 = header, item 1 = servers block
                            var idx = 2; var target = -1
                            for (section in homeSections) {
                                idx++
                                for (c in section.configs) {
                                    if (c.key == selectedKey) target = idx
                                    idx++
                                }
                            }
                            if (target >= 0) homeScope.launch {
                                homeListState.animateScrollToItem(target) }
                        }.padding(horizontal = 12.dp, vertical = 7.dp))
            }
        }
        // All section first (Saeid 2026-12-24), then one
        // section per source; chips filter, not sections.
        homeSections.forEach { section ->
            val group = section.name
            val list = section.configs
            item(key = "home-group-$group") {
                SectionHeader(group, list.size,
                    onTestAll = { onTestGroup(list, group) },
                    isTesting = testingLabel == group)
            }
            items(list, key = { "home-" + group + "|" +
                it.group + "|" + it.id }) { cfg ->
                ConfigCard(cfg, cfg.key == selectedKey, onSelect,
                    onTestOne, onAddAmnezia, onDelete)
            }
        }
        item { Spacer(Modifier.height(24.dp)) }
      }
    }
}

@Composable
private fun InfoBox(label: String, content: @Composable () -> Unit) {
    Column(Modifier.fillMaxWidth().padding(vertical = 6.dp)
        .clip(RoundedCornerShape(18.dp)).background(NavyCard)
        .border(1.dp, Gold.copy(alpha = 0.6f), RoundedCornerShape(18.dp))
        .padding(16.dp)) {
        Text(label, color = Muted, fontSize = 12.sp)
        Spacer(Modifier.height(6.dp))
        content()
    }
}

@Composable
private fun ServersScreen(configs: List<ServerConfig>, selectedId: String?,
                          onAdd: () -> Unit, onSelect: (ServerConfig) -> Unit,
                          onTestOne: (ServerConfig) -> Unit,
                             onAddAmnezia: (ServerConfig) -> Unit,
                          onDelete: (ServerConfig) -> Unit,
                          onDeleteGroup: (Set<String>) -> Unit,
                          onTestGroup: (List<ServerConfig>, String) -> Unit = { _, _ -> },
                          testingLabel: String? = null,
                             deadIds: Set<String> = emptySet(),
                          onDeleteDead: () -> Unit = {},
                          onDedupe: () -> Unit = {},
                          onExport: () -> Unit = {},
                          onManageSubs: () -> Unit = {},
                          statusMsg: String) {
    var confirmDeleteGroup by remember {
        mutableStateOf<Pair<String, Set<String>>?>(null) }
    var confirmDeleteDead by remember { mutableStateOf(false) }
    var filterKey by rememberSaveable { mutableStateOf("") }
    val filter = ServerFilters.resolve(
        configs, serverFilterFromKey(filterKey))
    LaunchedEffect(filter, configs.isNotEmpty()) {
        val requested = serverFilterFromKey(filterKey)
        if (configs.isNotEmpty() && filter != null &&
            requested != null && requested != filter)
            filterKey = serverFilterKey(filter)
    }
    var search by rememberSaveable { mutableStateOf("") }
    var sortByPing by rememberSaveable { mutableStateOf(false) }
    val listState = androidx.compose.foundation.lazy
        .rememberLazyListState()
    val uiScope = rememberCoroutineScope()
    // OpenVPN UDP/TCP are separate chips: their ping tests differ.
    // Remembered options/counts/sections (see Home).
    val protocols = remember(configs) {
        ServerFilters.options(configs) }
    val chipCounts = remember(configs, protocols) {
        ServerFilters.counts(configs, protocols) }
    val sections = remember(configs, filter, search,
            sortByPing) {
        ServerSections.sections(configs, filter, search,
            sortByPing) }
    Column(Modifier.fillMaxSize().padding(20.dp)) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween) {
            Text(Lang.t("سرورها", "Servers"), color = Cream, fontSize = 28.sp,
                fontWeight = FontWeight.Bold)
            Button(onClick = onAdd,
                colors = ButtonDefaults.buttonColors(containerColor = Gold,
                    contentColor = Navy)) { Text("+ Add", fontWeight = FontWeight.Bold) }
        }
        Spacer(Modifier.height(12.dp))
        Row(Modifier.horizontalScroll(rememberScrollState())) {
            protocols.forEach { p ->
                val label = "${p.label} (${chipCounts[p] ?: 0})"
                val active = filter == p
                Text(label, color = if (active) Navy else Muted, fontSize = 14.sp,
                    modifier = Modifier.padding(end = 8.dp)
                        .clip(RoundedCornerShape(14.dp))
                        .background(if (active) Gold else NavyCard)
                        .clickable { filterKey = serverFilterKey(p) }
                        .padding(horizontal = 14.dp, vertical = 8.dp))
            }
        }
        Spacer(Modifier.height(12.dp))
        ServerSearchField(search) { search = it }
        Spacer(Modifier.height(8.dp))
        Row(Modifier.horizontalScroll(rememberScrollState())) {
            listOf("مدیریت اشتراک‌ها" to onManageSubs,
                   "حذف تکراری‌ها" to onDedupe,
                   "خروجی کلیپ‌بورد" to onExport).forEach { (label, act) ->
                Text(label, color = Muted, fontSize = 13.sp,
                    modifier = Modifier.padding(end = 8.dp)
                        .clip(RoundedCornerShape(14.dp))
                        .background(NavyCard).clickable { act() }
                        .padding(horizontal = 12.dp, vertical = 7.dp))
            }
            Text("مرتب: کمترین پینگ",
                color = if (sortByPing) Navy else Muted, fontSize = 13.sp,
                modifier = Modifier.padding(end = 8.dp)
                    .clip(RoundedCornerShape(14.dp))
                    .background(if (sortByPing) Gold else NavyCard)
                    .clickable { sortByPing = !sortByPing }
                    .padding(horizontal = 12.dp, vertical = 7.dp))
            Text("سرور انتخاب‌شده", color = Muted, fontSize = 13.sp,
                modifier = Modifier.padding(end = 8.dp)
                    .clip(RoundedCornerShape(14.dp))
                    .background(NavyCard)
                    .clickable {
                        var idx = 0; var target = -1
                        for (section in sections) {
                            idx++ // section header
                            for (c in section.configs) {
                                if (c.key == selectedId) target = idx
                                idx++
                            }
                        }
                        if (target >= 0) uiScope.launch {
                            listState.animateScrollToItem(target) }
                    }.padding(horizontal = 12.dp, vertical = 7.dp))
        }
        Spacer(Modifier.height(12.dp))
        // Chips are filters only; All section first, then
        // sections by source (Saeid 2026-12-24).
        if (deadIds.isNotEmpty()) {
            Spacer(Modifier.height(8.dp))
            Row(Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp))
                .background(Color(0xEE3A1626)).padding(14.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween) {
                Text("${deadIds.size} کانفیگ مرده پیدا شد",
                    color = Color(0xFFF87171), fontSize = 14.sp,
                    fontWeight = FontWeight.Bold)
                Text("پاک کردن همه مرده‌ها", color = Color(0xFFF87171),
                    fontSize = 13.sp,
                    modifier = Modifier.clickable { confirmDeleteDead = true }
                        .padding(6.dp))
            }
        }
        if (statusMsg.isNotBlank()) {
            Spacer(Modifier.height(8.dp))
            Text(statusMsg, color = Muted, fontSize = 13.sp)
        }
        Spacer(Modifier.height(8.dp))
        if (configs.isEmpty()) {
            Text("هنوز کانفیگی نیست. + Add رو بزن.", color = Muted)
        }
        // All section holds every search match, so no
        // sections = nothing matched the search.
        if (configs.isNotEmpty() && sections.isEmpty()) {
            Text("چیزی پیدا نشد؛ فیلتر یا جستجو رو عوض کن.",
                color = Muted)
        }
        LazyColumn(state = listState) {
            sections.forEach { section ->
                val group = section.name
                val list = section.configs
                item(key = "servers-group-$group") {
                    SectionHeader(group, list.size,
                        onTestAll = { onTestGroup(list, group) },
                        isTesting = testingLabel == group,
                        onDeleteAll = if (group == "All") null
                            else ({
                            confirmDeleteGroup =
                                group to list.map { it.key }.toSet() }))
                }
                items(list, key = { group + "|" + it.group +
                    "|" + it.id }) { cfg ->
                    ConfigCard(cfg, cfg.key == selectedId, onSelect, onTestOne,
                        onAddAmnezia, onDelete)
                }
            }
        }
    }
    if (confirmDeleteDead) {
        AlertDialog(containerColor = Navy,
            onDismissRequest = { confirmDeleteDead = false },
            title = { Text("پاک کردن کانفیگ‌های مرده؟") },
            text = { Text("${deadIds.size} کانفیگی که تو تست جواب ندادن " +
                "پاک می‌شن. این کار برگشت نداره.") },
            confirmButton = {
                TextButton(onClick = {
                    onDeleteDead(); confirmDeleteDead = false }) {
                    Text("پاک کن", color = Color(0xFFF87171)) }
            },
            dismissButton = {
                TextButton(onClick = { confirmDeleteDead = false }) {
                    Text("نه") }
            })
    }
    confirmDeleteGroup?.let { (group, ids) ->
        AlertDialog(containerColor = Navy,
            onDismissRequest = { confirmDeleteGroup = null },
            title = { Text("پاک کردن کانفیگ‌های این بخش؟") },
            text = { Text("${ids.size} کانفیگ نشون‌داده‌شده بخش «$group» پاک می‌شن. " +
                "پروتکل‌های دیگه همین منبع و بقیه بخش‌ها دست نمی‌خورن. این کار برگشت نداره.") },
            confirmButton = {
                TextButton(onClick = {
                    onDeleteGroup(ids); confirmDeleteGroup = null }) {
                    Text("پاک کن", color = Color(0xFFF87171)) }
            },
            dismissButton = {
                TextButton(onClick = { confirmDeleteGroup = null }) {
                    Text("نه") }
            })
    }
}

/**
 * ONE section header for Home and Servers (Saeid
 * 2026-12-23): one level, by source/subscription, and
 * exactly one test-all button per section — this is the
 * only place that button exists in the UI.
 */
@Composable
private fun SectionHeader(group: String, count: Int,
                          onTestAll: () -> Unit,
                          onDeleteAll: (() -> Unit)? = null,
                          isTesting: Boolean = false) {
    Row(Modifier.fillMaxWidth().padding(vertical = 8.dp)
        .clip(RoundedCornerShape(14.dp)).background(NavyCard)
        .border(1.dp, Gold.copy(alpha = 0.35f),
            RoundedCornerShape(14.dp))
        .padding(horizontal = 14.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically) {
        Text("$group  ($count)", color = Gold,
            fontWeight = FontWeight.Bold, fontSize = 15.sp,
            maxLines = 1, overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f))
        Text(if (isTesting) "⚡️ در حال تست… لغو"
            else "⚡️ Test All",
            color = Gold, fontSize = 13.sp,
            fontWeight = FontWeight.Bold,
            modifier = Modifier.clip(RoundedCornerShape(10.dp))
                .background(GlassInner)
                .border(1.dp, Gold.copy(alpha = 0.5f),
                    RoundedCornerShape(10.dp))
                .clickable { onTestAll() }
                .padding(horizontal = 10.dp, vertical = 5.dp))
        if (onDeleteAll != null) {
            Spacer(Modifier.width(6.dp))
            Text("پاک کردن همه", color = Color(0xFFF87171),
                fontSize = 13.sp,
                modifier = Modifier.clickable { onDeleteAll() }
                    .padding(6.dp))
        }
    }
}

/** Mini golden Derafsh: four diagonal petals, four circles
 *  between them, centre flower — Kaveh's own live mark. */
@Composable
private fun MiniDerafsh(sizeDp: Int = 18) {
    Canvas(Modifier.size(sizeDp.dp)) {
        val cx = size.width / 2f; val cy = size.height / 2f
        val r = size.minDimension / 2f
        val gold = Color(0xFFFFD23F)
        for (angle in listOf(45f, 135f, 225f, 315f)) {
            rotate(angle, Offset(cx, cy)) {
                drawOval(gold,
                    topLeft = Offset(cx + r * 0.34f, cy - r * 0.20f),
                    size = Size(r * 0.62f, r * 0.40f))
            }
        }
        for ((dx, dy) in listOf(0f to -1f, 0f to 1f,
                -1f to 0f, 1f to 0f))
            drawCircle(gold, r * 0.13f,
                Offset(cx + dx * r * 0.66f, cy + dy * r * 0.66f))
        drawCircle(gold, r * 0.20f, Offset(cx, cy))
        drawCircle(Color(0xFF0D1730), r * 0.09f, Offset(cx, cy))
    }
}

/**
 * Live badge (Saeid 2026-12-23): golden Derafsh + glowing
 * dot + «زنده» + the real measured ping. Distinctly
 * Kaveh — no green tick. Only a fresh successful test
 * earns it (ServerCardBadge); stale ping stays a muted
 * number, error stays short red English, untested shows
 * no number.
 */
@Composable
private fun LiveBadge(cfg: ServerConfig) {
    // Re-evaluate at freshness expiry: a card left on
    // screen must stop claiming «زنده» after 30 minutes
    // even if nothing else recomposes it.
    var nowMs by remember(cfg.key,
            cfg.params["last_tested_ms"]) {
        mutableStateOf(System.currentTimeMillis()) }
    LaunchedEffect(cfg.key, cfg.params["last_tested_ms"]) {
        val remaining = ServerCardBadge.freshRemainingMs(
            cfg, System.currentTimeMillis())
        if (remaining > 0) {
            delay(remaining + 1_000)
            nowMs = System.currentTimeMillis()
        }
    }
    when (val state = ServerCardBadge.state(cfg, nowMs)) {
        is ServerCardBadge.State.Live -> Row(
            Modifier.clip(RoundedCornerShape(10.dp))
                .background(GlassInner)
                .border(1.dp, Gold.copy(alpha = 0.65f),
                    RoundedCornerShape(10.dp))
                .padding(horizontal = 10.dp, vertical = 5.dp),
            verticalAlignment = Alignment.CenterVertically) {
            MiniDerafsh(18)
            Spacer(Modifier.width(6.dp))
            // Glowing dot: soft halo + bright core.
            Box(Modifier.size(12.dp),
                contentAlignment = Alignment.Center) {
                Box(Modifier.size(12.dp).clip(CircleShape)
                    .background(Gold.copy(alpha = 0.30f)))
                Box(Modifier.size(6.dp).clip(CircleShape)
                    .background(Color(0xFFFFE27A)))
            }
            Spacer(Modifier.width(6.dp))
            Text("زنده", color = Gold, fontSize = 13.sp,
                fontWeight = FontWeight.Bold)
            // Number only when a real RTT was measured.
            state.pingMs?.let { ping ->
                Spacer(Modifier.width(8.dp))
                Text(PingLabel.format(ping, cfg.testLevel),
                    color = Cream,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Bold)
            }
        }
        is ServerCardBadge.State.StalePing ->
            Pill(state.pingMs?.let {
                    PingLabel.format(it, cfg.testLevel) }
                ?: "— ms",
                Muted)
        is ServerCardBadge.State.Error ->
            Pill(state.shortError, Color(0xFFF87171))
        ServerCardBadge.State.Untested -> Pill("— ms", Muted)
    }
}

@Composable
private fun ConfigCard(cfg: ServerConfig, selected: Boolean,
                       onSelect: (ServerConfig) -> Unit,
                       onTestOne: (ServerConfig) -> Unit,
                       onAddAmnezia: (ServerConfig) -> Unit,
                       onDelete: (ServerConfig) -> Unit,
                       ) {
    // Keyed by config: a reused card slot must never carry
    // an open menu/delete dialog onto another server.
    var menu by remember(cfg.key) { mutableStateOf(false) }
    var confirmDelete by remember(cfg.key) {
        mutableStateOf(false) }
    Column(Modifier.fillMaxWidth().padding(vertical = 6.dp)
        .clip(RoundedCornerShape(18.dp)).background(NavyCard)
        .border(1.dp, if (selected) Gold
            else Gold.copy(alpha = 0.35f),
            RoundedCornerShape(18.dp))
        // Tap = select only, never auto-connect (Saeid
        // 2026-12-23); connect is the connect/best button.
        .clickable { onSelect(cfg) }.padding(16.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            if (cfg.countryCode == "IR") {
                Image(painterResource(R.drawable.flag_ir),
                    contentDescription = null, modifier = Modifier.size(34.dp))
                Spacer(Modifier.width(10.dp))
            } else if (cfg.countryCode.isNotBlank()) {
                Text(Flags.emoji(cfg.countryCode), fontSize = 26.sp)
                Spacer(Modifier.width(10.dp))
            }
            Column(Modifier.weight(1f)) {
                Text(cfg.displayLocation, color = Cream, fontSize = 18.sp,
                    fontWeight = FontWeight.Bold, maxLines = 1,
                    overflow = TextOverflow.Ellipsis)
                Text(cfg.displayProtocolLabel,
                    color = Muted, fontSize = 13.sp, maxLines = 1,
                    overflow = TextOverflow.Ellipsis)
            }
            Text("⋮", color = Muted, fontSize = 22.sp,
                modifier = Modifier.clickable { menu = !menu }.padding(8.dp))
        }
        Spacer(Modifier.height(8.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            // Live badge / stale ping / short red error /
            // untested (ServerCardBadge): the number is
            // only ever a real measured ping. Ping only —
            // no speed test anywhere (Saeid 2026-12-22).
            LiveBadge(cfg)
            if (selected) {
                Spacer(Modifier.width(8.dp))
                Text("انتخاب‌شده", color = Gold, fontSize = 12.sp,
                    fontWeight = FontWeight.Bold)
            }
            Spacer(Modifier.weight(1f))
            Text("تست", color = Gold, fontSize = 14.sp,
                modifier = Modifier.clickable { onTestOne(cfg) }.padding(6.dp))
        }
        if (menu) {
            Spacer(Modifier.height(8.dp))
            if (cfg.protocol == Protocol.WIREGUARD) {
                MenuRow("Add Amnezia") { onAddAmnezia(cfg); menu = false }
            }
            MenuRow("Select") { onSelect(cfg); menu = false }
            MenuRow("Delete") { confirmDelete = true; menu = false }
        }
    }
    if (confirmDelete) {
        AlertDialog(containerColor = Navy,
            onDismissRequest = { confirmDelete = false },
            title = { Text("پاک کردن این سرور؟") },
            text = { Text("«${cfg.displayLocation}» پاک می‌شه. " +
                "این کار برگشت نداره.") },
            confirmButton = {
                TextButton(onClick = {
                    onDelete(cfg); confirmDelete = false }) {
                    Text("پاک کن", color = Color(0xFFF87171)) }
            },
            dismissButton = {
                TextButton(onClick = { confirmDelete = false }) {
                    Text("نه") }
            })
    }
}

@Composable
private fun ServerSearchField(query: String, onChange: (String) -> Unit) {
    OutlinedTextField(query, onChange, singleLine = true,
        label = { Text("جستجو — اسم، شهر، کشور، پروتکل") },
        colors = glassFieldColors(),
        modifier = Modifier.fillMaxWidth())
}

@Composable
private fun Pill(text: String, color: Color) {
    Text(text, color = color, fontSize = 13.sp, fontWeight = FontWeight.Bold,
        modifier = Modifier.clip(RoundedCornerShape(10.dp))
            .background(GlassInner)
            .padding(horizontal = 10.dp, vertical = 5.dp))
}

@Composable
private fun MenuRow(text: String, onClick: () -> Unit) {
    Text(text, color = Cream, fontSize = 15.sp,
        modifier = Modifier.fillMaxWidth().clickable { onClick() }
            .padding(vertical = 10.dp))
}

@Composable
private fun AddScreen(statusMsg: String = "",
                      onBack: () -> Unit, onPaste: (String) -> Unit,
                      onClipboard: () -> Unit,
                      onSubscription: (String) -> Unit,
                      onManual: () -> Unit, onProvider: () -> Unit,
                      onWarp: () -> Unit = {},
                      onVpnGate: () -> Unit,
                      onQr: () -> Unit, onFile: (String) -> Unit,
                      onNote: (String) -> Unit = {}) {
    // NOT saveable: pasted configs and subscription URLs
    // carry tokens/passwords, and rememberSaveable wrote
    // them into the saved-instance-state bundle (persisted
    // by the system, readable after process death). Losing
    // the field on rotation is the right trade.
    var subUrl by remember { mutableStateOf("") }
    var subUrlTruncated by remember { mutableStateOf(false) }
    var showSub by rememberSaveable { mutableStateOf(false) }
    val context = LocalContext.current
    // Several files at once (Tunnelix 2.3.1 imports multiple
    // .conf files in one pick); each file imports separately
    // so a multi-block .conf, links and an .ovpn never merge
    // into one blob. A lone WireGuard .conf without a
    // "# Name =" takes the file name, like the official app.
    val fileScope = rememberCoroutineScope()
    val filePicker = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenMultipleDocuments()) { uris ->
      fileScope.launch(Dispatchers.IO) {
        var noted = false
        for (uri in uris) {
            var text: String? = ""
            try {
                context.contentResolver.openInputStream(uri)
                    ?.use { text = readCappedText(it) }
            } catch (e: Exception) { text = "" }
            val fileText = text
            when {
                fileText == null -> if (!noted) {
                    noted = true
                    withContext(Dispatchers.Main) {
                        onNote("فایل خیلی بزرگه؛ کانفیگ باید زیر " +
                            "${MAX_IMPORT_FILE_BYTES / 1024 / 1024} مگ باشه") }
                }
                fileText.isBlank() -> if (!noted) {
                    noted = true
                    withContext(Dispatchers.Main) {
                        onNote("فایل خونده نشد یا خالیه") }
                }
                else -> {
                    var body = fileText
                    if (body.contains("[Interface]",
                            ignoreCase = true) &&
                        !Regex("(?im)^\\s*#\\s*Name\\s*=")
                            .containsMatchIn(body)) {
                        val displayName = try {
                            context.contentResolver.query(uri,
                                arrayOf(android.provider
                                    .OpenableColumns.DISPLAY_NAME),
                                null, null, null)?.use { c ->
                                if (c.moveToFirst())
                                    c.getString(0) else null }
                        } catch (e: Exception) { null }
                        val base = displayName
                            ?.substringBeforeLast('.')
                            ?.replace(Regex("[\\r\\n#]"), " ")
                            ?.trim().orEmpty()
                        if (base.isNotEmpty())
                            body = "# Name = $base\n" + body
                    }
                    withContext(Dispatchers.Main) {
                        onFile(body) }
                }
            }
        }
      }
    }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())
        .padding(20.dp)) {
        ScreenTitle("Add Config", onBack)
        StatusLine(statusMsg)
        // ALL options stay; never drop one when adding another.
        // Saeid 2026-12-24: «پیست مستقیم از کلیپ بورد
        // بگیره مثل بقیه کلاینتا» — tapping Paste reads
        // the clipboard and adds directly (config vs
        // subscription detected in importPasted). No
        // field, no second Add tap. The old flow only
        // filled a field (empty on his A17 screenshot)
        // and waited.
        AddRow("Paste link") { onClipboard() }
        AddRow("Scan QR") { onQr() }
        AddRow("Subscription URL") { showSub = !showSub }
        if (showSub) {
            OutlinedTextField(subUrl, { input ->
                // Cap 8192 (registry limit) with a visible
                // warning, never silent truncation: a cut
                // token would fetch the wrong subscription.
                if (input.length > 8192) {
                    subUrl = input.take(8192)
                    if (!subUrlTruncated) {
                        subUrlTruncated = true
                        onNote("لینک خیلی طولانیه؛ فقط " +
                            "8192 حرف اولش نگه داشته شد، " +
                            "ممکنه ناقص باشه")
                    }
                } else {
                    subUrl = input
                    subUrlTruncated = false
                }
            },
                label = { Text("https://…") }, singleLine = true,
                colors = glassFieldColors(),
                modifier = Modifier.fillMaxWidth())
            Button(onClick = { onSubscription(subUrl) },
                modifier = Modifier.fillMaxWidth()) { Text("Fetch subscription") }
        }
        AddRow("Import file (.ovpn / .conf)") { filePicker.launch(arrayOf("*/*")) }
        AddRow("Manual: L2TP / SSTP / OpenVPN") { onManual() }
        AddRow("Free VPN Gate servers") { onVpnGate() }
        AddRow("Username / Password VPN") { onProvider() }
        AddRow("WARP (Cloudflare)") { onWarp() }
    }
}

@Composable
private fun AddRow(text: String, onClick: () -> Unit) {
    Text(text, color = Cream, fontSize = 17.sp, fontWeight = FontWeight.SemiBold,
        modifier = Modifier.fillMaxWidth().padding(vertical = 6.dp)
            .clip(RoundedCornerShape(18.dp)).background(NavyCard)
            .clickable { onClick() }.padding(20.dp))
}


/**
 * Subscription management (Saeid 2026-12-24:
 * «بخشی مدیریت سابا هم نزاشتی تا حالا»). Lists every
 * registered subscription with config count, last
 * update and traffic/expiry when known; refresh,
 * delete (configs + registry entry, loose configs
 * untouched), copy URL, auto-update toggle + interval.
 */
@Composable
private fun SubsScreen(
        statusMsg: String,
        entries: List<app.kaveh.vpn.core
            .SubscriptionRegistry.Entry>,
        counts: Map<String, Int>,
        subInfos: Map<String, SubscriptionInfo>,
        autoUpdate: Boolean, intervalH: Int,
        onBack: () -> Unit,
        onToggleAuto: (Boolean) -> Unit,
        onInterval: (Int) -> Unit,
        onRefresh: (app.kaveh.vpn.core
            .SubscriptionRegistry.Entry) -> Unit,
        onDelete: (app.kaveh.vpn.core
            .SubscriptionRegistry.Entry) -> Unit,
        onCopy: (app.kaveh.vpn.core
            .SubscriptionRegistry.Entry) -> Unit) {
    var confirmDelete by remember {
        mutableStateOf<app.kaveh.vpn.core
            .SubscriptionRegistry.Entry?>(null) }
    Column(Modifier.fillMaxSize()
        .verticalScroll(rememberScrollState())
        .padding(20.dp)) {
        ScreenTitle("مدیریت اشتراک‌ها", onBack)
        StatusLine(statusMsg)
        Row(Modifier.fillMaxWidth()
            .clip(RoundedCornerShape(18.dp))
            .background(NavyCard).padding(16.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween) {
            Text("آپدیت خودکار اشتراک‌ها", color = Cream,
                fontSize = 15.sp)
            Switch(checked = autoUpdate,
                onCheckedChange = onToggleAuto)
        }
        Spacer(Modifier.height(8.dp))
        Row(Modifier.horizontalScroll(rememberScrollState())) {
            listOf(1, 6, 12, 24).forEach { h ->
                val active = intervalH == h
                Text("هر $h ساعت",
                    color = if (active) Navy else Muted,
                    fontSize = 13.sp,
                    modifier = Modifier.padding(end = 8.dp)
                        .clip(RoundedCornerShape(14.dp))
                        .background(if (active) Gold
                            else NavyCard)
                        .clickable { onInterval(h) }
                        .padding(horizontal = 12.dp,
                            vertical = 7.dp))
            }
        }
        Spacer(Modifier.height(16.dp))
        if (entries.isEmpty())
            Text("هنوز اشتراکی اضافه نشده", color = Muted)
        entries.forEach { entry ->
            val host = entry.group
                .removePrefix("Subscription · ")
                .substringBeforeLast(" · ")
            // Canonical + legacy spelling: configs not
            // yet migrated still count for this sub.
            val legacyGroup = SubscriptionSource
                .legacyGroupName(entry.url)
            val count = (counts[entry.group] ?: 0) +
                if (legacyGroup != entry.group)
                    counts[legacyGroup] ?: 0 else 0
            val updated = if (entry.updatedMs > 0)
                java.text.SimpleDateFormat("MM/dd HH:mm",
                    java.util.Locale.US).format(
                    java.util.Date(entry.updatedMs))
                else "نامشخص"
            val info = subInfos[entry.group]
            Column(Modifier.fillMaxWidth().padding(vertical = 6.dp)
                .clip(RoundedCornerShape(18.dp))
                .background(NavyCard)
                .border(1.dp, Gold.copy(alpha = 0.35f),
                    RoundedCornerShape(18.dp))
                .padding(16.dp)) {
                Text(host, color = Gold, fontSize = 16.sp,
                    fontWeight = FontWeight.Bold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis)
                Text("$count کانفیگ — آخرین آپدیت: $updated",
                    color = Muted, fontSize = 13.sp)
                if (info != null) {
                    val gb = { b: Long ->
                        "%.1f".format(b / 1e9) }
                    val days = info.daysLeft(
                        System.currentTimeMillis() / 1000)
                    Text("ترافیک: ${gb(info.usedBytes)} از " +
                        "${gb(info.totalBytes)} گیگ" +
                        if (days != Long.MAX_VALUE)
                            " — $days روز مونده" else "",
                        color = Muted, fontSize = 13.sp)
                }
                Spacer(Modifier.height(10.dp))
                Row {
                    listOf(
                        "به‌روزرسانی" to { onRefresh(entry) },
                        "کپی لینک" to { onCopy(entry) },
                        "حذف" to { confirmDelete = entry },
                    ).forEach { (label, act) ->
                        Text(label,
                            color = if (label == "حذف")
                                Color(0xFFF87171) else Gold,
                            fontSize = 13.sp,
                            fontWeight = FontWeight.Bold,
                            modifier = Modifier
                                .padding(end = 8.dp)
                                .clip(RoundedCornerShape(10.dp))
                                .background(GlassInner)
                                .border(1.dp,
                                    Gold.copy(alpha = 0.5f),
                                    RoundedCornerShape(10.dp))
                                .clickable { act() }
                                .padding(horizontal = 12.dp,
                                    vertical = 7.dp))
                    }
                }
            }
        }
    }
    confirmDelete?.let { entry ->
        AlertDialog(containerColor = Navy,
            onDismissRequest = { confirmDelete = null },
            title = { Text("حذف اشتراک؟") },
            text = { Text("این اشتراک و کانفیگ‌هاش پاک " +
                "می‌شن. کانفیگ‌های تکی و بقیه اشتراک‌ها " +
                "دست نمی‌خورن.") },
            confirmButton = {
                TextButton(onClick = {
                    onDelete(entry); confirmDelete = null }) {
                    Text("پاک کن",
                        color = Color(0xFFF87171)) }
            },
            dismissButton = {
                TextButton(onClick = {
                    confirmDelete = null }) {
                    Text("نه") }
            })
    }
}

@Composable
private fun ScreenTitle(title: String, onBack: () -> Unit) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Text("←", color = Gold, fontSize = 24.sp,
            modifier = Modifier.clickable { onBack() }.padding(8.dp))
        Text(title, color = Cream, fontSize = 26.sp, fontWeight = FontWeight.Bold)
    }
    Spacer(Modifier.height(16.dp))
}

/** Error/status line for the owning screen only (see
 *  setStatus/statusFor): a sub-screen renders notes it raised
 *  itself, never a stale connection error from MAIN. */
@Composable
private fun StatusLine(statusMsg: String) {
    if (statusMsg.isNotBlank()) {
        Text(statusMsg, color = Gold, fontSize = 13.sp,
            modifier = Modifier.fillMaxWidth()
                .clip(RoundedCornerShape(12.dp))
                .background(NavyCard).padding(12.dp))
        Spacer(Modifier.height(12.dp))
    }
}

// ---------------------------------------------------------------------
// WARP wizard (LxBox behaviour, GPL-3.0; THIRD_PARTY_NOTICES.md):
// Auto (Get WARP: register both transports, 10+10 candidates,
// first answering wins, trace probe), Manual/Advanced for
// WireGuard+Amnezia and MASQUE, and Make experiment scan into
// the WARP GENERATOR section. Accounts are cached encrypted
// (SecureConfigStore, prefs keys warp_account/masque_account);
// nodes land in the WARP section like any other source.
// ---------------------------------------------------------------------

private fun warpPoolText(context: Context): String = try {
    context.assets.open("warp_endpoints.json")
        .bufferedReader().use { it.readText() }
} catch (e: Exception) { "" }

/** Global IPv6 on a non-tunnel interface (endpoint v6 gate). */
private fun warpDeviceHasGlobalV6(context: Context): Boolean =
    try {
        val cm = context.getSystemService(
            ConnectivityManager::class.java)
        cm.allNetworks.any { net ->
            val caps = cm.getNetworkCapabilities(net)
            caps != null && !caps.hasTransport(
                NetworkCapabilities.TRANSPORT_VPN) &&
                (cm.getLinkProperties(net)?.linkAddresses
                    ?.any { la ->
                        val a = la.address
                        a is java.net.Inet6Address &&
                            !a.isLinkLocalAddress &&
                            !a.isLoopbackAddress &&
                            (a.address[0].toInt() and 0xe0) == 0x20
                    } == true)
        }
    } catch (e: Exception) { false }

/** Another app's VPN is up (our own state is checked by caller). */
private fun warpOtherVpnUp(context: Context): Boolean = try {
    val cm = context.getSystemService(
        ConnectivityManager::class.java)
    cm.allNetworks.any { net ->
        cm.getNetworkCapabilities(net)?.hasTransport(
            NetworkCapabilities.TRANSPORT_VPN) == true }
} catch (e: Exception) { false }

@Composable
private fun WarpScreen(
    statusMsg: String = "",
    prefs: android.content.SharedPreferences,
    isConnectedOrConnecting: Boolean,
    onBack: () -> Unit,
    onAddNodes: (List<ServerConfig>, String?, Boolean) -> Unit,
    onConnect: (ServerConfig) -> Unit,
    onTestOne: suspend (ServerConfig, Int, String?) ->
        HandshakeResult,
    onNote: (String) -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val poolText = remember { warpPoolText(context) }
    val pool = remember(poolText) {
        WarpEndpointPool.parse(poolText)
            ?: WarpEndpointPool.FALLBACK }
    val allowV6 = remember { warpDeviceHasGlobalV6(context) }

    // Encrypted account cache. Decrypt failure blocks persist
    // (never silently overwrite an unreadable cache); an
    // explicit re-register is the way out.
    var wgAccount by remember { mutableStateOf<WarpAccount?>(null) }
    var mqAccount by remember {
        mutableStateOf<MasqueAccount?>(null) }
    var wgLoadFailed by remember { mutableStateOf(false) }
    var mqLoadFailed by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) {
        withContext(Dispatchers.IO) {
            val rawWg = prefs.getString("warp_account", "") ?: ""
            val plainWg = if (rawWg.isBlank()) ""
                else SecureConfigStore.decryptText(rawWg)
            wgLoadFailed = rawWg.isNotBlank() && plainWg == null
            wgAccount = WarpAccount.fromJson(plainWg)
            val rawMq = prefs.getString("masque_account", "")
                ?: ""
            val plainMq = if (rawMq.isBlank()) ""
                else SecureConfigStore.decryptText(rawMq)
            mqLoadFailed = rawMq.isNotBlank() && plainMq == null
            mqAccount = MasqueAccount.fromJson(plainMq)
            if (wgLoadFailed || mqLoadFailed) withContext(
                Dispatchers.Main) {
                onNote("حساب ذخیره‌شده WARP خونده نشد " +
                    "(رمزگشایی نشد)؛ روش نوشته نمی‌شه. " +
                    "برای ساخت حساب تازه Re-register رو بزن.")
            }
        }
    }
    fun persistWg(acc: WarpAccount, force: Boolean = false) {
        if (wgLoadFailed && !force) return
        try {
            prefs.edit().putString("warp_account",
                SecureConfigStore.encryptText(acc.toJson()))
                .apply()
            wgAccount = acc; wgLoadFailed = false
        } catch (e: Exception) {
            onNote("رمزنگاری حساب WARP نشد؛ ذخیره نشد")
        }
    }
    fun persistMq(acc: MasqueAccount, force: Boolean = false) {
        if (mqLoadFailed && !force) return
        try {
            prefs.edit().putString("masque_account",
                SecureConfigStore.encryptText(acc.toJson()))
                .apply()
            mqAccount = acc; mqLoadFailed = false
        } catch (e: Exception) {
            onNote("رمزنگاری حساب MASQUE نشد؛ ذخیره نشد")
        }
    }

    // Registration honours the cache rules: reuse unless
    // re-register, or (WG) a fresh license on a free account.
    suspend fun ensureWgAccount(license: String?,
                                reRegister: Boolean):
            WarpAccount = withContext(Dispatchers.IO) {
        // Load synchronously if the async load has not
        // finished; never register over a saved account.
        val cached = wgAccount ?: run {
            val raw = prefs.getString("warp_account", "") ?: ""
            val plain = if (raw.isBlank()) ""
                else SecureConfigStore.decryptText(raw)
            WarpAccount.fromJson(plain)
        }
        val lic = license?.trim()?.takeIf { it.isNotEmpty() }
        if (cached != null && !reRegister &&
            !(lic != null && !cached.warpPlus &&
                lic != cached.license)) {
            if (!cached.warpEnabled) {
                val ok = WarpClient(hosts = pool.apiHosts)
                    .enableWarp(cached.deviceId, cached.token)
                if (ok) {
                    val fixed = cached.copy(warpEnabled = true)
                    withContext(Dispatchers.Main) {
                        persistWg(fixed) }
                    return@withContext fixed
                }
            }
            return@withContext cached
        }
        val result = WarpClient(hosts = pool.apiHosts)
            .registerWarp(lic)
        withContext(Dispatchers.Main) {
            persistWg(result.account, force = reRegister) }
        result.account
    }
    suspend fun ensureMqAccount(reRegister: Boolean):
            MasqueAccount = withContext(Dispatchers.IO) {
        val cached = mqAccount ?: run {
            val raw = prefs.getString("masque_account", "")
                ?: ""
            val plain = if (raw.isBlank()) ""
                else SecureConfigStore.decryptText(raw)
            MasqueAccount.fromJson(plain)
        }
        if (cached != null && !reRegister) {
            if (!cached.warpEnabled) {
                val ok = WarpClient(hosts = pool.apiHosts)
                    .enableWarp(cached.deviceId, cached.token)
                if (ok) {
                    val fixed = cached.copy(warpEnabled = true)
                    withContext(Dispatchers.Main) {
                        persistMq(fixed) }
                    return@withContext fixed
                }
            }
            return@withContext cached
        }
        val result = WarpClient(hosts = pool.apiHosts)
            .registerMasque()
        withContext(Dispatchers.Main) {
            persistMq(result.account, force = reRegister) }
        result.account
    }

    var tab by rememberSaveable { mutableStateOf("auto") }
    var busy by remember { mutableStateOf(false) }
    var progress by remember {
        mutableStateOf<List<String>>(emptyList()) }
    fun logProgress(line: String) {
        progress = progress + line
        AppLog.add("WARP: " + CoreLogMask.mask(line))
    }

    // ---- Auto state ----
    var autoWinners by remember {
        mutableStateOf<List<ServerConfig>>(emptyList()) }
    var autoSummary by remember { mutableStateOf("") }
    var autoDone by remember { mutableStateOf(false) }

    suspend fun runAuto(onlyMissing: Boolean) {
        if (busy) return
        // VPN gate: probing through a tunnel makes every
        // candidate look silent (or alive through the wrong
        // path). Nothing is added when gated.
        if (isConnectedOrConnecting) {
            onNote("اول VPN رو قطع کن تا سرورهای WARP " +
                "تست بشن"); return
        }
        if (warpOtherVpnUp(context)) {
            onNote("یه VPN دیگه روی گوشی روشنه؛ اول " +
                "قطعش کن تا تست WARP واقعی باشه"); return
        }
        busy = true
        if (!onlyMissing) {
            progress = emptyList(); autoWinners = emptyList()
            autoSummary = ""; autoDone = false
        }
        try {
            val wantWg = !onlyMissing || autoWinners.none {
                it.protocol == Protocol.AMNEZIAWG }
            val wantMq = !onlyMissing || autoWinners.none {
                it.protocol == Protocol.MASQUE }
            var wgAcc: WarpAccount? = null
            var mqAcc: MasqueAccount? = null
            if (wantWg) {
                logProgress(if (wgAccount != null)
                    "حساب WireGuard ذخیره‌شده استفاده می‌شه"
                    else "در حال ثبت حساب WireGuard…")
                wgAcc = try { ensureWgAccount(null, false) }
                catch (e: Exception) {
                    logProgress("ثبت WireGuard نشد: " +
                        (e.message ?: "خطای شبکه")); null }
            }
            if (wantMq) {
                logProgress(if (mqAccount != null)
                    "حساب MASQUE ذخیره‌شده استفاده می‌شه"
                    else "در حال ثبت حساب MASQUE…")
                mqAcc = try { ensureMqAccount(false) }
                catch (e: Exception) {
                    logProgress("ثبت MASQUE نشد: " +
                        (e.message ?: "خطای شبکه")); null }
            }
            if (wgAcc == null && mqAcc == null &&
                (wantWg || wantMq)) {
                autoSummary = "ثبت حساب WARP نشد؛ " +
                    "اینترنت رو چک کن و دوباره تلاش کن"
                autoDone = true; return
            }
            logProgress("در حال تست کاندیدها…")
            val wgCands = if (wgAcc != null) autoCandidates(
                pool, masque = false, count = 10,
                allowV6 = allowV6) else emptyList()
            val mqCands = if (mqAcc != null) autoCandidates(
                pool, masque = true, count = 10,
                allowV6 = allowV6) else emptyList()
            var wgWinner: ServerConfig? = null
            var mqWinner: ServerConfig? = null
            var wgSilent = 0; var mqSilent = 0
            // Round by round: at most one candidate per
            // account at a time (shared key), both
            // transports side by side; first answering wins.
            for (i in 0 until maxOf(wgCands.size,
                    mqCands.size)) {
                if ((wgAcc == null || wgWinner != null) &&
                    (mqAcc == null || mqWinner != null)) break
                val jobs = mutableListOf<
                    Deferred<Pair<String, ServerConfig?>>>()
                if (wgAcc != null && wgWinner == null &&
                    i < wgCands.size) {
                    val cand = wgCands[i]
                    jobs += scope.async(Dispatchers.IO) {
                        val node = try {
                            warpNodeForCandidate(cand, wgAcc,
                                null, keepalive = 25,
                                auto = true)
                        } catch (e: Exception) { null }
                        if (node == null)
                            return@async "wg" to null
                        val r = onTestOne(node,
                            WarpApi.AUTO_PROBE_TIMEOUT_MS,
                            WarpApi.PROBE_URL)
                        if (r.ok) {
                            logProgress("AWG: کاندید " +
                                "${i + 1} جواب داد " +
                                (r.ms?.let { "(" + PingLabel.format(it,
                                    TestLevel.FULL_CONNECTION) + ")" }
                                ?: "(زنده)"))
                            "wg" to node.copy(
                                pingMs = r.ms,
                                testLevel =
                                    TestLevel.FULL_CONNECTION)
                        } else { wgSilent++; "wg" to null }
                    }
                }
                if (mqAcc != null && mqWinner == null &&
                    i < mqCands.size) {
                    val cand = mqCands[i]
                    jobs += scope.async(Dispatchers.IO) {
                        val node = try {
                            warpNodeForCandidate(cand, null,
                                mqAcc, auto = true)
                        } catch (e: Exception) { null }
                        if (node == null)
                            return@async "mq" to null
                        val r = onTestOne(node,
                            WarpApi.AUTO_PROBE_TIMEOUT_MS,
                            WarpApi.PROBE_URL)
                        if (r.ok) {
                            logProgress("MASQUE: کاندید " +
                                "${i + 1} جواب داد " +
                                (r.ms?.let { "(" + PingLabel.format(it,
                                    TestLevel.FULL_CONNECTION) + ")" }
                                ?: "(زنده)"))
                            "mq" to node.copy(
                                pingMs = r.ms,
                                testLevel =
                                    TestLevel.FULL_CONNECTION)
                        } else { mqSilent++; "mq" to null }
                    }
                }
                for ((kind, node) in jobs.awaitAll()) {
                    if (node == null) continue
                    if (kind == "wg") wgWinner = node
                    else mqWinner = node
                }
            }
            val fresh = listOfNotNull(wgWinner, mqWinner)
            if (fresh.isNotEmpty()) {
                logProgress("در حال افزودن سرورها…")
                onAddNodes(fresh, null, false)
                autoWinners = (autoWinners + fresh)
                    .distinctBy { it.id }
            }
            autoSummary = when {
                autoWinners.size >= 2 ->
                    "هر دو سرور WARP آماده‌ان"
                autoWinners.size == 1 ->
                    "یه سرور WARP آماده‌ست؛ اون یکی " +
                    "جواب نداد (AWG ساکت: $wgSilent، " +
                    "MASQUE ساکت: $mqSilent)"
                else -> "ثبت شد ولی هیچ سروری جواب نداد؛ " +
                    "دوباره تلاش کن"
            }
            autoDone = true
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            autoSummary = "WARP نشد: " +
                (e.message ?: e.javaClass.simpleName)
            autoDone = true
        } finally {
            busy = false
        }
    }

    // ---- Manual WG state ----
    var manualTransport by rememberSaveable {
        mutableStateOf("wg") }
    var obfuscate by rememberSaveable { mutableStateOf(false) }
    // Licence key: never in saved-instance-state.
    var license by remember { mutableStateOf("") }
    var wgEndpoint by rememberSaveable {
        mutableStateOf(pool.wgRecommendedEndpoint) }
    var wgEndpointTouched by rememberSaveable {
        mutableStateOf(false) }
    var keepaliveText by rememberSaveable {
        mutableStateOf("25") }
    var masqIp by rememberSaveable { mutableStateOf("quic") }
    var masqDomain by rememberSaveable {
        mutableStateOf(randomFromPool(pool.wgSniPool,
            kotlin.random.Random.Default)
            ?: "www.google.com") }
    var masqBrowser by rememberSaveable {
        mutableStateOf("chrome") }
    var jcText by rememberSaveable { mutableStateOf("4") }
    var jminText by rememberSaveable { mutableStateOf("40") }
    var jmaxText by rememberSaveable { mutableStateOf("70") }
    var wgReRegister by rememberSaveable {
        mutableStateOf(false) }

    // ---- Manual MASQUE state ----
    var mqVhttp by rememberSaveable { mutableStateOf("auto") }
    var mqHost by rememberSaveable { mutableStateOf("") }
    var mqPortText by rememberSaveable {
        mutableStateOf("443") }
    var mqSni by rememberSaveable {
        mutableStateOf(randomFromPool(pool.masqueSniPool,
            kotlin.random.Random.Default)
            ?: pool.masqueRecommendedSni) }
    var mqIdleMin by rememberSaveable { mutableStateOf("") }
    var mqKeepSec by rememberSaveable { mutableStateOf("") }
    var mqReRegister by rememberSaveable {
        mutableStateOf(false) }

    // ---- Experiment state ----
    var showExperiment by rememberSaveable {
        mutableStateOf(false) }
    var expCount by rememberSaveable { mutableStateOf("20") }
    var expPoolJson by remember { mutableStateOf(poolText) }

    fun registerManualWg() {
        if (busy) return
        val userEndpoint = if (wgEndpointTouched)
            wgEndpoint.trim() else null
        if (userEndpoint != null &&
            !isValidEndpoint(userEndpoint)) {
            onNote("Endpoint باید به شکل host:port باشه")
            return
        }
        busy = true
        scope.launch {
            try {
                val acc = ensureWgAccount(
                    license.ifBlank { null }, wgReRegister)
                val endpoint = resolveWgEndpoint(
                    userEndpoint, obfuscate, acc.endpoint,
                    pool, allowV6,
                    kotlin.random.Random.Default)
                val awg = if (obfuscate) WarpAwgParams(
                    jc = jcText.toIntOrNull() ?: 4,
                    jmin = jminText.toIntOrNull() ?: 40,
                    jmax = jmaxText.toIntOrNull() ?: 70,
                    ip = masqIp,
                    id = if (masqIp == "stun") ""
                        else masqDomain.ifBlank {
                            "www.google.com" },
                    ib = masqBrowser) else null
                // Cache the obfuscation choice on the
                // account, like LxBox.
                if (acc.awg != awg)
                    persistWg(acc.copy(awg = awg,
                        endpoint = endpoint),
                        force = wgReRegister)
                val node = warpWgNode(acc, endpoint,
                    awg = awg,
                    keepalive = keepaliveText
                        .toIntOrNull() ?: 0)
                onAddNodes(listOf(node), null, true)
                onNote(if (acc.warpPlus)
                    "سرور WARP+ اضافه شد"
                    else "سرور WARP اضافه شد")
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                onNote("ثبت WARP نشد: " +
                    (e.message ?: e.javaClass.simpleName))
            } finally { busy = false }
        }
    }

    fun registerManualMq() {
        if (busy) return
        val port = mqPortText.trim().toIntOrNull()
        if (mqPortText.isNotBlank() &&
            (port == null || port !in 1..65535)) {
            onNote("پورت MASQUE معتبر نیست"); return
        }
        busy = true
        scope.launch {
            try {
                val acc = ensureMqAccount(mqReRegister)
                val idle = mqIdleMin.trim().toIntOrNull()
                    ?.takeIf { it > 0 }?.let { "${it}m" }
                    ?: ""
                val keep = if (mqVhttp == "h2") ""
                    else mqKeepSec.trim().toIntOrNull()
                        ?.takeIf { it > 0 }
                        ?.let { "${it}s" } ?: ""
                if (acc.sni != mqSni.trim() ||
                    acc.idleTimeout != idle ||
                    acc.keepAlive != keep)
                    persistMq(acc.copy(sni = mqSni.trim(),
                        idleTimeout = idle, keepAlive = keep),
                        force = mqReRegister)
                val node = warpMasqueNode(acc,
                    host = mqHost.trim().ifBlank { null },
                    port = port,
                    sni = mqSni.trim(),
                    vhttp = mqVhttp,
                    idleTimeout = idle, keepAlive = keep)
                onAddNodes(listOf(node), null, true)
                onNote("سرور MASQUE اضافه شد")
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                onNote("ثبت MASQUE نشد: " +
                    (e.message ?: e.javaClass.simpleName))
            } finally { busy = false }
        }
    }

    fun makeExperiment() {
        if (busy) return
        val count = expCount.trim().toIntOrNull()
            ?.coerceIn(1, 200) ?: 20
        val expPool = WarpEndpointPool.parse(expPoolJson)
        if (expPool == null) {
            onNote("JSON پول خرابه؛ چیزی ساخته نشد")
            return
        }
        busy = true
        scope.launch {
            try {
                var wgAcc: WarpAccount? = null
                var mqAcc: MasqueAccount? = null
                var note = ""
                try {
                    wgAcc = ensureWgAccount(null, false)
                } catch (e: Exception) {
                    note = "WireGuard در دسترس نیست؛ " }
                try {
                    mqAcc = ensureMqAccount(false)
                } catch (e: Exception) {
                    note += "MASQUE (h3/h2) در دسترس " +
                        "نیست؛ فقط WireGuard ساخته شد. " }
                if (wgAcc == null && mqAcc == null) {
                    onNote("ثبت حساب WARP نشد؛ " +
                        "چیزی ساخته نشد"); return@launch
                }
                val cands = scanCandidates(expPool, count,
                    hasWgAccount = wgAcc != null,
                    hasMasqueAccount = mqAcc != null,
                    allowV6 = allowV6)
                val nodes = cands.mapNotNull { cand ->
                    try {
                        warpNodeForCandidate(cand, wgAcc,
                            mqAcc,
                            keepalive = expPool.wgKeepalive)
                    } catch (e: Exception) { null }
                }
                if (nodes.isEmpty()) {
                    onNote("کاندیدی ساخته نشد؛ پول رو چک کن")
                    return@launch
                }
                onAddNodes(nodes, "WARP GENERATOR", true)
                onNote(note + "${nodes.size} سرور WARP " +
                    "ساخته شد؛ با Test All بخش " +
                    "WARP GENERATOR زنده‌ها رو پیدا کن")
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                onNote("ساخت اسکن نشد: " +
                    (e.message ?: e.javaClass.simpleName))
            } finally { busy = false }
        }
    }

    Column(Modifier.fillMaxSize()
        .verticalScroll(rememberScrollState())
        .padding(20.dp)) {
        ScreenTitle("WARP (Cloudflare)", onBack)
        StatusLine(statusMsg)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            listOf("auto" to "Auto",
                "manual" to "Manual")
                .forEach { (key, label) ->
                    val active = tab == key
                    Text(label,
                        color = if (active) Navy else Cream,
                        fontWeight = FontWeight.Bold,
                        modifier = Modifier
                            .clip(RoundedCornerShape(12.dp))
                            .background(
                                if (active) Gold else GlassInner)
                            .clickable(enabled = !busy) {
                                tab = key }
                            .padding(horizontal = 16.dp,
                                vertical = 9.dp))
                }
        }
        Spacer(Modifier.height(14.dp))

        if (tab == "auto") {
            Text("یه سرور WARP آماده با یه دکمه: " +
                "حساب ثبت می‌شه، ۱۰ کاندید WireGuard " +
                "مبهم‌سازی‌شده و ۱۰ کاندید MASQUE تست " +
                "می‌شن و اولین جواب‌دهنده هر کدوم " +
                "می‌مونه.",
                color = Muted, fontSize = 14.sp)
            Spacer(Modifier.height(12.dp))
            Button(onClick = { scope.launch {
                    runAuto(onlyMissing = false) } },
                enabled = !busy,
                modifier = Modifier.fillMaxWidth()) {
                Text(if (busy) "در حال انجام…"
                    else "Get WARP")
            }
            if (progress.isNotEmpty()) {
                Spacer(Modifier.height(12.dp))
                Column(Modifier.fillMaxWidth()
                    .clip(RoundedCornerShape(16.dp))
                    .background(NavyCard).padding(14.dp)) {
                    progress.forEach { line ->
                        Text(line, color = Cream,
                            fontSize = 13.sp)
                    }
                }
            }
            if (autoSummary.isNotBlank()) {
                Spacer(Modifier.height(10.dp))
                Text(autoSummary, color = Gold,
                    fontSize = 14.sp)
            }
            autoWinners.forEach { node ->
                Spacer(Modifier.height(8.dp))
                Row(Modifier.fillMaxWidth()
                    .clip(RoundedCornerShape(16.dp))
                    .background(NavyCard).padding(14.dp),
                    verticalAlignment =
                        Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(node.name, color = Cream,
                            fontSize = 15.sp,
                            fontWeight = FontWeight.Bold)
                        Text(node.displayProtocolLabel +
                            (PingLabel.format(node)?.let { " — $it" }
                                ?: ""),
                            color = Muted, fontSize = 12.sp)
                    }
                    Button(onClick = { onConnect(node) },
                        enabled = !busy) { Text("Connect") }
                }
            }
            if (autoDone && autoWinners.size < 2 && !busy) {
                Spacer(Modifier.height(10.dp))
                Button(onClick = { scope.launch {
                        runAuto(onlyMissing = true) } },
                    modifier = Modifier.fillMaxWidth()) {
                    Text("Try again")
                }
            }
        } else {
            Row(horizontalArrangement =
                    Arrangement.spacedBy(8.dp)) {
                listOf("wg" to "WireGuard",
                    "masque" to "MASQUE")
                    .forEach { (key, label) ->
                        val active = manualTransport == key
                        Text(label,
                            color = if (active) Navy else Cream,
                            fontWeight = FontWeight.Bold,
                            modifier = Modifier
                                .clip(RoundedCornerShape(12.dp))
                                .background(if (active) Gold
                                    else GlassInner)
                                .clickable(enabled = !busy) {
                                    manualTransport = key }
                                .padding(horizontal = 16.dp,
                                    vertical = 9.dp))
                    }
            }
            Spacer(Modifier.height(10.dp))
            AddRow("Make experiment (اسکن endpoint)") {
                showExperiment = !showExperiment }
            if (showExperiment) {
                Column(Modifier.fillMaxWidth()
                    .clip(RoundedCornerShape(16.dp))
                    .background(NavyCard).padding(14.dp)) {
                    Text("تعداد سرور رندوم (۱ تا ۲۰۰) " +
                        "تو بخش WARP GENERATOR ساخته " +
                        "می‌شه؛ تستش با خودته.",
                        color = Muted, fontSize = 13.sp)
                    Spacer(Modifier.height(8.dp))
                    OutlinedTextField(expCount,
                        { expCount = it.take(3) },
                        label = { Text("تعداد نود") },
                        singleLine = true, enabled = !busy,
                        colors = glassFieldColors(),
                        modifier = Modifier.fillMaxWidth())
                    Spacer(Modifier.height(8.dp))
                    OutlinedTextField(expPoolJson,
                        { expPoolJson = it.take(60_000) },
                        label = { Text("JSON پول endpoint") },
                        enabled = !busy,
                        colors = glassFieldColors(),
                        modifier = Modifier.fillMaxWidth()
                            .height(140.dp))
                    Spacer(Modifier.height(8.dp))
                    Row(horizontalArrangement =
                            Arrangement.spacedBy(8.dp)) {
                        Button(onClick = { makeExperiment() },
                            enabled = !busy) {
                            Text("Make experiment") }
                        Button(onClick = {
                                expPoolJson = poolText },
                            enabled = !busy) { Text("Reset") }
                    }
                }
                Spacer(Modifier.height(10.dp))
            }

            if (manualTransport == "wg") {
                Row(Modifier.fillMaxWidth(),
                    verticalAlignment =
                        Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("مبهم‌سازی Amnezia",
                            color = Cream, fontSize = 15.sp)
                        Text("پکت فریب + junk قبل از " +
                            "هندشیک؛ endpoint رندوم",
                            color = Muted, fontSize = 12.sp)
                    }
                    Switch(checked = obfuscate,
                        enabled = !busy,
                        onCheckedChange = { on ->
                            obfuscate = on
                            if (on && !wgEndpointTouched) {
                                randomWgEndpoint(pool,
                                    allowV6,
                                    kotlin.random.Random
                                        .Default)?.let {
                                    wgEndpoint = it
                                    wgEndpointTouched = true }
                            }
                            if (!on) {
                                wgEndpoint = pool
                                    .wgRecommendedEndpoint
                                wgEndpointTouched = false
                                masqIp = "quic"
                                masqBrowser = "chrome"
                                jcText = "4"; jminText = "40"
                                jmaxText = "70"
                                masqDomain = randomFromPool(
                                    pool.wgSniPool,
                                    kotlin.random.Random
                                        .Default)
                                    ?: "www.google.com"
                            }
                        })
                }
                Spacer(Modifier.height(10.dp))
                Text("پیشرفته", color = Cream,
                    fontSize = 16.sp,
                    fontWeight = FontWeight.Bold)
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(license,
                    { license = it.take(200) },
                    label = { Text(
                        "کلید لایسنس WARP+ (خالی = رایگان)") },
                    singleLine = true, enabled = !busy,
                    colors = glassFieldColors(),
                    modifier = Modifier.fillMaxWidth())
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(wgEndpoint,
                    { wgEndpoint = it.take(200)
                        wgEndpointTouched = true },
                    label = { Text("Endpoint (host:port)") },
                    singleLine = true, enabled = !busy,
                    colors = glassFieldColors(),
                    modifier = Modifier.fillMaxWidth())
                if (pool.wgEndpointsPreset.isNotEmpty()) {
                    Spacer(Modifier.height(6.dp))
                    Row(Modifier.horizontalScroll(
                            rememberScrollState()),
                        horizontalArrangement =
                            Arrangement.spacedBy(6.dp)) {
                        pool.wgEndpointsPreset.forEach { ep ->
                            Text(ep + if (ep == pool
                                    .wgRecommendedEndpoint)
                                " (recommended)" else "",
                                color = Cream, fontSize = 12.sp,
                                modifier = Modifier
                                    .clip(RoundedCornerShape(
                                        10.dp))
                                    .background(GlassInner)
                                    .clickable(enabled = !busy) {
                                        wgEndpoint = ep
                                        wgEndpointTouched = true }
                                    .padding(horizontal = 10.dp,
                                        vertical = 6.dp))
                        }
                    }
                }
                if (obfuscate) {
                    Spacer(Modifier.height(6.dp))
                    Button(onClick = {
                        randomWgEndpoint(pool, allowV6,
                            kotlin.random.Random.Default)
                            ?.let { wgEndpoint = it
                                wgEndpointTouched = true }
                    }, enabled = !busy) {
                        Text("🎲 endpoint رندوم") }
                }
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(keepaliveText,
                    { keepaliveText = it.take(5) },
                    label = { Text(
                        "Persistent keepalive (ثانیه)") },
                    singleLine = true, enabled = !busy,
                    colors = glassFieldColors(),
                    modifier = Modifier.fillMaxWidth())
                if (obfuscate) {
                    Spacer(Modifier.height(12.dp))
                    Text("پکت فریب (masquerade)",
                        color = Cream, fontSize = 15.sp,
                        fontWeight = FontWeight.Bold)
                    Spacer(Modifier.height(6.dp))
                    Row(horizontalArrangement =
                            Arrangement.spacedBy(6.dp)) {
                        listOf("quic", "dns", "stun", "sip")
                            .forEach { ip ->
                                val active = masqIp == ip
                                Text(ip,
                                    color = if (active) Navy
                                        else Cream,
                                    fontWeight =
                                        FontWeight.Bold,
                                    modifier = Modifier
                                        .clip(RoundedCornerShape(
                                            10.dp))
                                        .background(
                                            if (active) Gold
                                            else GlassInner)
                                        .clickable(
                                            enabled = !busy) {
                                            masqIp = ip }
                                        .padding(
                                            horizontal = 14.dp,
                                            vertical = 7.dp))
                            }
                    }
                    if (masqIp != "stun") {
                        Spacer(Modifier.height(8.dp))
                        OutlinedTextField(masqDomain,
                            { masqDomain = it.take(200) },
                            label = { Text("دامنه فریب (id)") },
                            singleLine = true,
                            enabled = !busy,
                            colors = glassFieldColors(),
                            modifier = Modifier.fillMaxWidth())
                        Spacer(Modifier.height(6.dp))
                        Button(onClick = {
                            randomFromPool(pool.wgSniPool,
                                kotlin.random.Random.Default)
                                ?.let { masqDomain = it }
                        }, enabled = !busy) {
                            Text("🎲 دامنه رندوم") }
                    }
                    if (masqIp == "quic") {
                        Spacer(Modifier.height(8.dp))
                        Row(horizontalArrangement =
                                Arrangement.spacedBy(6.dp)) {
                            listOf("chrome", "firefox",
                                "curl").forEach { ib ->
                                val active = masqBrowser == ib
                                Text(ib,
                                    color = if (active) Navy
                                        else Cream,
                                    fontWeight =
                                        FontWeight.Bold,
                                    modifier = Modifier
                                        .clip(RoundedCornerShape(
                                            10.dp))
                                        .background(
                                            if (active) Gold
                                            else GlassInner)
                                        .clickable(
                                            enabled = !busy) {
                                            masqBrowser = ib }
                                        .padding(
                                            horizontal = 14.dp,
                                            vertical = 7.dp))
                            }
                        }
                    }
                    Spacer(Modifier.height(10.dp))
                    Row(horizontalArrangement =
                            Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(jcText,
                            { jcText = it.take(4) },
                            label = { Text("Jc") },
                            singleLine = true,
                            enabled = !busy,
                            colors = glassFieldColors(),
                            modifier = Modifier.weight(1f))
                        OutlinedTextField(jminText,
                            { jminText = it.take(5) },
                            label = { Text("Jmin") },
                            singleLine = true,
                            enabled = !busy,
                            colors = glassFieldColors(),
                            modifier = Modifier.weight(1f))
                        OutlinedTextField(jmaxText,
                            { jmaxText = it.take(5) },
                            label = { Text("Jmax") },
                            singleLine = true,
                            enabled = !busy,
                            colors = glassFieldColors(),
                            modifier = Modifier.weight(1f))
                    }
                }
                Spacer(Modifier.height(10.dp))
                Row(Modifier.fillMaxWidth(),
                    verticalAlignment =
                        Alignment.CenterVertically) {
                    Text("Re-register (حساب تازه)",
                        color = Cream, fontSize = 15.sp,
                        modifier = Modifier.weight(1f))
                    Switch(checked = wgReRegister,
                        enabled = !busy,
                        onCheckedChange = {
                            wgReRegister = it })
                }
                Spacer(Modifier.height(12.dp))
                Button(onClick = { registerManualWg() },
                    enabled = !busy,
                    modifier = Modifier.fillMaxWidth()) {
                    Text(if (busy) "در حال ثبت…"
                        else "Register") }
            } else {
                Text("Transport", color = Cream,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Bold)
                Spacer(Modifier.height(6.dp))
                Row(horizontalArrangement =
                        Arrangement.spacedBy(6.dp)) {
                    listOf("auto" to "Auto (h3 → h2)",
                        "h3" to "HTTP/3 (QUIC)",
                        "h2" to "HTTP/2 (TCP)")
                        .forEach { (key, label) ->
                            val active = mqVhttp == key
                            Text(label,
                                color = if (active) Navy
                                    else Cream,
                                fontWeight = FontWeight.Bold,
                                fontSize = 13.sp,
                                modifier = Modifier
                                    .clip(RoundedCornerShape(
                                        10.dp))
                                    .background(
                                        if (active) Gold
                                        else GlassInner)
                                    .clickable(enabled = !busy) {
                                        mqVhttp = key
                                        mqPortText = (if (key ==
                                                "h3")
                                            pool.masqueH3Ports
                                            else pool.masqueH2Ports)
                                            .firstOrNull()
                                            ?.toString() ?: "443"
                                    }
                                    .padding(horizontal = 12.dp,
                                        vertical = 7.dp))
                        }
                }
                Spacer(Modifier.height(10.dp))
                OutlinedTextField(mqHost,
                    { mqHost = it.take(100) },
                    label = { Text("Endpoint IP " +
                        "(خالی = سرور ثبت: " +
                        (mqAccount?.server
                            ?: pool.masqueRecommendedHost) +
                        ")") },
                    singleLine = true, enabled = !busy,
                    colors = glassFieldColors(),
                    modifier = Modifier.fillMaxWidth())
                if (pool.masqueHostsPreset.isNotEmpty()) {
                    Spacer(Modifier.height(6.dp))
                    Row(Modifier.horizontalScroll(
                            rememberScrollState()),
                        horizontalArrangement =
                            Arrangement.spacedBy(6.dp)) {
                        (pool.masqueHostsPreset +
                            if (mqVhttp == "h3")
                                pool.masqueH3HostsExtra
                            else emptyList())
                            .distinct().forEach { host ->
                            Text(host + if (host == pool
                                    .masqueRecommendedHost)
                                " (recommended)" else "",
                                color = Cream, fontSize = 12.sp,
                                modifier = Modifier
                                    .clip(RoundedCornerShape(
                                        10.dp))
                                    .background(GlassInner)
                                    .clickable(enabled = !busy) {
                                        mqHost = host }
                                    .padding(horizontal = 10.dp,
                                        vertical = 6.dp))
                        }
                    }
                }
                Spacer(Modifier.height(6.dp))
                Button(onClick = {
                    val rnd = kotlin.random.Random.Default
                    randomMasqueHost(pool, mqVhttp, rnd)
                        ?.let { mqHost = it }
                    mqPortText = randomMasquePort(pool,
                        mqVhttp, rnd).toString()
                }, enabled = !busy) {
                    Text("🎲 endpoint رندوم") }
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(mqPortText,
                    { mqPortText = it.take(6) },
                    label = { Text("Port") },
                    singleLine = true, enabled = !busy,
                    colors = glassFieldColors(),
                    modifier = Modifier.fillMaxWidth())
                Spacer(Modifier.height(6.dp))
                Row(Modifier.horizontalScroll(
                        rememberScrollState()),
                    horizontalArrangement =
                        Arrangement.spacedBy(6.dp)) {
                    (if (mqVhttp == "h3") pool.masqueH3Ports
                        else pool.masqueH2Ports)
                        .forEach { port ->
                        Text(port.toString(), color = Cream,
                            fontSize = 12.sp,
                            modifier = Modifier
                                .clip(RoundedCornerShape(10.dp))
                                .background(GlassInner)
                                .clickable(enabled = !busy) {
                                    mqPortText =
                                        port.toString() }
                                .padding(horizontal = 10.dp,
                                    vertical = 6.dp))
                    }
                }
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(mqSni,
                    { mqSni = it.take(200) },
                    label = { Text(
                        "SNI (خالی = پیش‌فرض هسته)") },
                    singleLine = true, enabled = !busy,
                    colors = glassFieldColors(),
                    modifier = Modifier.fillMaxWidth())
                if (pool.masqueSniPool.isNotEmpty()) {
                    Spacer(Modifier.height(6.dp))
                    Row(Modifier.horizontalScroll(
                            rememberScrollState()),
                        horizontalArrangement =
                            Arrangement.spacedBy(6.dp)) {
                        pool.masqueSniPool.forEach { sni ->
                            Text(sni + if (sni == pool
                                    .masqueRecommendedSni)
                                " (recommended)" else "",
                                color = Cream, fontSize = 12.sp,
                                modifier = Modifier
                                    .clip(RoundedCornerShape(
                                        10.dp))
                                    .background(GlassInner)
                                    .clickable(enabled = !busy) {
                                        mqSni = sni }
                                    .padding(horizontal = 10.dp,
                                        vertical = 6.dp))
                        }
                    }
                }
                Spacer(Modifier.height(6.dp))
                Button(onClick = {
                    randomFromPool(pool.masqueSniPool,
                        kotlin.random.Random.Default)
                        ?.let { mqSni = it }
                }, enabled = !busy) { Text("🎲 SNI رندوم") }
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement =
                        Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(mqIdleMin,
                        { mqIdleMin = it.take(5) },
                        label = { Text(
                            "Idle timeout (دقیقه)") },
                        singleLine = true, enabled = !busy,
                        colors = glassFieldColors(),
                        modifier = Modifier.weight(1f))
                    OutlinedTextField(mqKeepSec,
                        { mqKeepSec = it.take(5) },
                        label = { Text(
                            "Keep-alive (ثانیه)") },
                        singleLine = true,
                        enabled = !busy && mqVhttp != "h2",
                        colors = glassFieldColors(),
                        modifier = Modifier.weight(1f))
                }
                Spacer(Modifier.height(10.dp))
                Row(Modifier.fillMaxWidth(),
                    verticalAlignment =
                        Alignment.CenterVertically) {
                    Text("Re-register (حساب تازه)",
                        color = Cream, fontSize = 15.sp,
                        modifier = Modifier.weight(1f))
                    Switch(checked = mqReRegister,
                        enabled = !busy,
                        onCheckedChange = {
                            mqReRegister = it })
                }
                Spacer(Modifier.height(12.dp))
                Button(onClick = { registerManualMq() },
                    enabled = !busy,
                    modifier = Modifier.fillMaxWidth()) {
                    Text(if (busy) "در حال ثبت…"
                        else "Register") }
            }
        }
        Spacer(Modifier.height(16.dp))
        Text("با استفاده از WARP شرایط کلادفلر رو " +
            "قبول می‌کنی: cloudflare.com/application/terms",
            color = Muted, fontSize = 12.sp,
            modifier = Modifier.clickable {
                try {
                    context.startActivity(Intent(
                        Intent.ACTION_VIEW,
                        android.net.Uri.parse(
                            "https://www.cloudflare.com/" +
                                "application/terms/")))
                } catch (e: Exception) { }
            })
    }
}

@Composable
private fun ManualScreen(onBack: () -> Unit, onAdd: (ServerConfig) -> Unit) {
    // No WireGuard tab: WireGuard configs come from pasted
    // links / imported .conf files (Saeid, 2026-12-21).
    val protocols = listOf("SSTP", "L2TP", "OpenVPN", "OpenConnect",
        "SOCKS", "HTTP")
    var proto by rememberSaveable { mutableStateOf("SSTP") }
    var transport by rememberSaveable { mutableStateOf("udp") }
    // OpenConnect gateway family: without storing ocProtocol
    // every manual config dialed as AnyConnect (nc), so
    // GlobalProtect/Pulse/F5 servers never connected.
    var ocProtocol by rememberSaveable { mutableStateOf("nc") }
    var authGroup by remember { mutableStateOf("") }
    var otp by remember { mutableStateOf("") }
    var server by remember { mutableStateOf("") }
    var username by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var psk by remember { mutableStateOf("") }
    var name by remember { mutableStateOf("") }
    var manualError by remember { mutableStateOf("") }
    var pskWarned by remember { mutableStateOf(false) }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())
        .padding(20.dp)) {
        ScreenTitle("Manual", onBack)
        // One horizontal scroll row; next chip partly visible at the edge.
        Row(Modifier.horizontalScroll(rememberScrollState())) {
            protocols.forEach { p ->
                val active = proto == p
                Text(p, color = if (active) Navy else Muted, fontSize = 15.sp,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.padding(end = 8.dp)
                        .clip(RoundedCornerShape(14.dp))
                        .background(if (active) Gold else NavyCard)
                        .clickable { proto = p }
                        .padding(horizontal = 18.dp, vertical = 10.dp))
            }
        }
        if (proto == "OpenVPN") {
            Spacer(Modifier.height(12.dp))
            Row {
                listOf("udp" to "UDP", "tcp" to "TCP").forEach { (v, label) ->
                    val active = transport == v
                    Text(label, color = if (active) Navy else Muted,
                        fontWeight = FontWeight.Bold,
                        modifier = Modifier.padding(end = 8.dp)
                            .clip(RoundedCornerShape(12.dp))
                            .background(if (active) Gold else NavyCard)
                            .clickable { transport = v }
                            .padding(horizontal = 18.dp, vertical = 8.dp))
                }
            }
        }
        if (proto == "OpenConnect") {
            Spacer(Modifier.height(12.dp))
            Row(Modifier.horizontalScroll(rememberScrollState())) {
                listOf("nc" to "AnyConnect", "gp" to "GlobalProtect",
                        "pulse" to "Pulse", "f5" to "F5")
                    .forEach { (v, label) ->
                    val active = ocProtocol == v
                    Text(label, color = if (active) Navy else Muted,
                        fontWeight = FontWeight.Bold,
                        modifier = Modifier.padding(end = 8.dp)
                            .clip(RoundedCornerShape(12.dp))
                            .background(if (active) Gold else NavyCard)
                            .clickable { ocProtocol = v }
                            .padding(horizontal = 14.dp,
                                vertical = 8.dp))
                }
            }
        }
        Spacer(Modifier.height(16.dp))
        Field("Server", server) { server = it }
        Field("Username", username) { username = it }
        Field("Password", password, isPassword = true,
            visibilityKey = "manual-$proto") { password = it }
        if (proto == "L2TP")
            Field("IPsec pre-shared key (PSK)", psk,
                isPassword = true,
                visibilityKey = "manual-psk") {
                psk = it; pskWarned = false }
        if (proto == "OpenConnect") {
            Field("Group (optional)", authGroup) { authGroup = it }
            Field("OTP / 2FA code (optional)", otp,
                isPassword = true,
                visibilityKey = "manual-oc-otp") { otp = it }
        }
        Field("Name (optional)", name) { name = it }
        if (manualError.isNotBlank())
            Text(manualError, color = Color(0xFFF87171), fontSize = 13.sp)
        Spacer(Modifier.height(16.dp))
        Button(onClick = {
            // Host may be bare, host:port, [IPv6]:port or a
            // pasted URL; fields are trimmed (username/host),
            // password kept as typed.
            val parsed = parseManualHostPort(server)
            val host = parsed?.first ?: ""
            val port = parsed?.second ?: when (proto) {
                    "SSTP", "OpenConnect" -> 443
                    "L2TP" -> 1701
                    "OpenVPN" -> 1194
                    "SOCKS" -> 1080
                    "HTTP" -> 8080
                    else -> 443
                }
            val protocol = when (proto) {
                "SSTP" -> Protocol.SSTP; "L2TP" -> Protocol.L2TP
                "OpenVPN" -> Protocol.OPENVPN
                "OpenConnect" -> Protocol.OPENCONNECT
                "SOCKS" -> Protocol.SOCKS; "HTTP" -> Protocol.HTTP
                else -> Protocol.UNKNOWN
            }
            val user = username.trim()
            manualError = when {
                parsed == null || !isValidManualHost(host) ->
                    "آدرس سرور رو درست بزن " +
                        "(مثل vpn.example.com یا [::1]:443)"
                port !in 1..65535 -> "پورت باید بین 1 تا 65535 باشه"
                protocol == Protocol.UNKNOWN ->
                    "پروتکل رو انتخاب کن"
                // Manual OpenVPN has no CA certificate and
                // could never connect; say so at Add time
                // instead of creating a dead card.
                proto == "OpenVPN" ->
                    "OpenVPN دستی گواهی CA نداره و وصل نمی‌شه؛ " +
                        "فایل .ovpn کامل رو از Import file اد کن"
                proto in listOf("SSTP", "L2TP", "OpenConnect") &&
                    user.isBlank() -> "یوزرنیم رو بزن"
                // Empty PSK warning: first tap warns, second
                // tap adds anyway (some servers really have
                // no PSK, but most L2TP needs one).
                proto == "L2TP" && psk.isBlank() && !pskWarned -> {
                    pskWarned = true
                    "PSK خالیه؛ بیشتر سرورای L2TP PSK می‌خوان. " +
                        "اگه مطمئنی دوباره Add رو بزن"
                }
                else -> ""
            }
            if (manualError.isBlank()) {
                val transportForId = when (protocol) {
                    Protocol.OPENVPN -> transport
                    Protocol.L2TP -> "udp"
                    // Same host, different gateway family =
                    // different config.
                    Protocol.OPENCONNECT -> ocProtocol
                    else -> "tcp"
                }
                onAdd(ServerConfig(
                    // Structured id: protocol/transport/host/
                    // port (+username, so two accounts on the
                    // same server stay distinct).
                    id = "manual-${protocol.name.lowercase()}-" +
                        "$transportForId-$host-$port-" +
                        user.ifBlank { "anon" },
                    name = name.trim().ifBlank { host },
                    protocol = protocol,
                    host = host, port = port, group = "Manual",
                    params = mapOf("username" to user,
                        "password" to password,
                        "psk" to psk,
                        "transport" to transportForId) +
                        if (protocol == Protocol.OPENCONNECT)
                            manualOcParams(ocProtocol,
                                authGroup, otp)
                        else emptyMap()))
            }
        }, modifier = Modifier.fillMaxWidth().height(52.dp),
            colors = ButtonDefaults.buttonColors(containerColor = Gold,
                contentColor = Navy)) {
            Text("Add", fontWeight = FontWeight.Bold)
        }
    }
}

@Composable
private fun Field(label: String, value: String,
                  isPassword: Boolean = false,
                  enabled: Boolean = true,
                  singleLine: Boolean = true,
                  minLines: Int = 1,
                  // Password visibility is keyed (provider /
                  // protocol): switching provider must not
                  // keep the previous password shown.
                  visibilityKey: String = label,
                  onChange: (String) -> Unit) {
    var visible by remember(visibilityKey) {
        mutableStateOf(false) }
    OutlinedTextField(value, onChange, label = { Text(label) },
        enabled = enabled, colors = glassFieldColors(),
        singleLine = singleLine, minLines = minLines,
        // Passwords masked by default with show/hide toggle
        // (Saeid screenshot: password was plain text).
        visualTransformation = if (isPassword && !visible)
            androidx.compose.ui.text.input.PasswordVisualTransformation()
            else androidx.compose.ui.text.input.VisualTransformation.None,
        keyboardOptions = androidx.compose.foundation.text.KeyboardOptions(
            keyboardType = if (isPassword)
                androidx.compose.ui.text.input.KeyboardType.Password
                else androidx.compose.ui.text.input.KeyboardType.Text),
        trailingIcon = if (isPassword) {
            {
                Text(if (visible) "🙈" else "👁", fontSize = 18.sp,
                    modifier = Modifier.clickable { visible = !visible }
                        .padding(8.dp))
            }
        } else null,
        modifier = Modifier.fillMaxWidth().padding(vertical = 5.dp))
}

private fun expiryTextFa(acc: ProviderAccount): String {
    if (acc.expiryMs <= 0) return "تاریخ انقضا: نامشخص"
    val date = java.text.SimpleDateFormat("yyyy-MM-dd",
        java.util.Locale.US).format(java.util.Date(acc.expiryMs))
    val days = acc.remainingDays(System.currentTimeMillis()) ?: 0
    val src = if (acc.expirySource == "manual") "دستی" else "از سرویس"
    val plan = if (acc.plan.isNotBlank()) " — ${acc.plan}" else ""
    return if (days < 0) "انقضا: $date (تموم شده، $src)$plan"
        else "انقضا: $date — $days روز مونده ($src)$plan"
}

@Composable
private fun ProviderScreen(statusMsg: String = "",
                           prefs: android.content.SharedPreferences,
                           onTestOne: suspend (ServerConfig) ->
                               HandshakeResult = {
                               HandshakeResult(false, null, "") },
                           onBack: () -> Unit,
                           onAdd: (List<ServerConfig>) -> Unit,
                           onNote: (String) -> Unit,
                           isConnected: Boolean = false,
                           onApplyAccount: (String, ProviderAccount) -> Int) {
    // Multi-account roster: several accounts per provider, one
    // active; switching rewrites credentials on imported configs
    // instead of re-importing the whole list.
    // Decrypt failure must NEVER silently empty + overwrite
    // the roster: loadFailed blocks every persist below and
    // the stored ciphertext stays untouched.
    val accountsLoad = remember {
        val raw = prefs.getString("provider_accounts", "") ?: ""
        val plain = if (raw.isBlank()) "" else
            SecureConfigStore.decryptText(raw)
        plain to (raw.isNotBlank() && plain == null)
    }
    val accountsLoadFailed = accountsLoad.second
    var accounts by remember { mutableStateOf(
        ProviderAccounts.deserializeAll(accountsLoad.first ?: "")) }
    LaunchedEffect(Unit) {
        if (accountsLoadFailed) onNote(
            "اکانت‌های ذخیره‌شده خونده نشدن (رمزگشایی نشد)؛ " +
            "برای اینکه پاک نشن، ذخیره‌ی اکانت موقتاً بسته‌ست")
    }
    var activeAccounts by remember { mutableStateOf(
        ProviderAccounts.decodeActive(
            prefs.getString("provider_accounts_active", null))) }
    fun persistAccounts() {
        if (accountsLoadFailed) {
            onNote("اکانت ذخیره نشد؛ لیست قبلی خونده نشده و " +
                "نباید روش نوشته بشه")
            return
        }
        val encrypted = try {
            SecureConfigStore.encryptText(
                ProviderAccounts.serializeAll(accounts))
        } catch (e: Exception) {
            // Never fall back to plaintext, and never write
            // the active map pointing at an unsaved account.
            onNote("رمزنگاری اکانت نشد؛ ذخیره نشد")
            return
        }
        prefs.edit()
            .putString("provider_accounts", encrypted)
            .putString("provider_accounts_active",
                ProviderAccounts.encodeActive(activeAccounts))
            .apply()
    }
    fun saveAccount(providerId: String, user: String, pass: String,
                    token: String = "",
                    activate: Boolean = false): ProviderAccount? {
        val (next, nextActive) = ProviderAccounts.upsert(
            accounts, activeAccounts, providerId, "",
            user.trim(), pass,
            System.currentTimeMillis(), token.trim(),
            activate = activate)
        accounts = next; activeAccounts = nextActive; persistAccounts()
        return next.firstOrNull {
            it.providerId == providerId && it.username == user.trim() }
    }
    var selectedId by rememberSaveable { mutableStateOf(
        (Providers.enabled().firstOrNull()
            ?: Providers.all.first()).id) }
    val selected = Providers.all.firstOrNull { it.id == selectedId }
        ?: Providers.all.first()
    var busy by remember { mutableStateOf(false) }
    var candidates by remember {
        mutableStateOf<List<ServerConfig>>(emptyList()) }
    fun selectProvider(p: ProviderProfile) {
        if (busy || p.id == selected.id) return
        selectedId = p.id
        // Another provider's fetched list must never sit
        // under this provider's name/credentials.
        candidates = emptyList()
    }
    // Protocol selection per provider (Saeid: may want only one
    // protocol imported, not all together). Default: all on.
    // Persisted per provider in prefs.
    var protoSel by remember(selected.id) {
        mutableStateOf(ProviderProtocolSelection.decode(
            prefs.getString("provider_protocols_${selected.id}", null),
            selected.id))
    }
    fun toggleProto(choice: ProviderProtocolChoice) {
        protoSel = if (choice in protoSel) protoSel - choice
            else protoSel + choice
        prefs.edit().putString(
            "provider_protocols_${selected.id}",
            ProviderProtocolSelection.encode(protoSel)).apply()
    }
    // Autofill from the active account (Saeid: «خودش یوزر
    // پسورد تکمیل کنه هر بار نزنم»), computed SYNCHRONOUSLY
    // keyed by provider+active account: the old
    // LaunchedEffect autofill leaked the previous provider's
    // credentials for one frame. Fallback is a HEALTHY
    // account only — never an expired/refused one.
    val autofillAcc = run {
        val now = System.currentTimeMillis()
        val activeAcc = accounts.firstOrNull {
            it.id == activeAccounts[selected.id] &&
                it.providerId == selected.id }
        when {
            activeAcc != null && !activeAcc.isExpired(now) ->
                activeAcc
            else -> accounts.firstOrNull {
                it.providerId == selected.id &&
                    !it.isExpired(now) }
        }
    }
    val autofillKey = selected.id + "|" +
        (activeAccounts[selected.id] ?: "")
    var username by remember(autofillKey) {
        mutableStateOf(autofillAcc?.username ?: "") }
    var password by remember(autofillKey) {
        mutableStateOf(autofillAcc?.password ?: "") }
    var nordToken by remember(autofillKey) {
        mutableStateOf(autofillAcc?.accessToken ?: "") }
    var surfHost by remember(selected.id) { mutableStateOf("") }
    var expiryBusy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    // Real expiry from the provider (Saeid: «تاریخ انقضا هم بگیر
    // از سرویس»); where impossible, honest note + manual entry.
    // Suspend core so the entry loop below can await each
    // provider in turn: the old fire-and-forget version set
    // expiryBusy and returned, so every provider after the
    // first was silently skipped on entry. Sequential also
    // keeps accounts/activeAccounts updates race-free.
    suspend fun refreshExpiryNow(acc: ProviderAccount) {
        if (expiryBusy) return
        if (!ProviderExpiry.canFetch(acc.providerId, acc)) {
            onNote(ProviderExpiry.impossibleNoteFa(acc.providerId))
            return
        }
        expiryBusy = true
        try {
            val info = withContext(Dispatchers.IO) {
                ProviderExpiry.fetch(acc) }
            // Record only a definitive answer. A network
            // failure used to stamp expiryCheckedMs/source=
            // "service", blocking retry for a day and lying
            // about where the (absent) date came from.
            var switchNote = ""
            if (info.found || info.authenticated || info.refused) {
                accounts = ProviderAccounts.applyExpiry(accounts,
                    acc.id, info.expiryMs, info.plan, "service",
                    System.currentTimeMillis(), info.refused,
                    authenticated = info.authenticated || info.found)
                // Automatic switch to a healthy spare when
                // the active account just proved finished.
                val provider = Providers.all
                    .firstOrNull { it.id == acc.providerId }
                val (nextActive, spare) = ProviderAccounts
                    .autoSwitchIfActiveDead(accounts,
                        activeAccounts, acc.providerId)
                if (spare != null && provider != null) {
                    activeAccounts = nextActive
                    val changed = onApplyAccount(
                        provider.displayName, spare)
                    switchNote = "اکانت ${provider.displayName} " +
                        "تموم شده بود؛ خودکار سوییچ شد رو " +
                        "${spare.label} و $changed کانفیگ " +
                        "به‌روز شد" +
                        if (isConnected)
                            "؛ برای اعمال روی اتصال فعلی قطع و وصل کن"
                        else ""
                }
                persistAccounts()
            }
            onNote(switchNote.ifBlank { when {
                info.found -> "تاریخ انقضا از سرویس گرفته شد: " +
                    (accounts.firstOrNull { it.id == acc.id }
                        ?.let { expiryTextFa(it) } ?: "")
                info.noteFa.isNotBlank() -> info.noteFa
                else -> "تاریخ انقضا گرفته نشد"
            } })
        } finally {
            expiryBusy = false
        }
    }
    // Expiry is automatic or absent (Saeid): on entry check
    // EVERY provider's active account (stale ones only, where
    // the service allows it) and auto-switch to a healthy
    // spare. Spare credentials are never sent anywhere.
    LaunchedEffect(Unit) {
        if (accountsLoadFailed) return@LaunchedEffect
        for (provider in Providers.all) {
            val acc = accounts.firstOrNull {
                it.id == activeAccounts[provider.id] &&
                    it.providerId == provider.id } ?: continue
            val now = System.currentTimeMillis()
            when {
                acc.isExpired(now) -> {
                    val (nextActive, spare) = ProviderAccounts
                        .autoSwitchIfActiveDead(accounts,
                            activeAccounts, provider.id, now)
                    if (spare != null) {
                        activeAccounts = nextActive
                        persistAccounts()
                        val changed = onApplyAccount(
                            provider.displayName, spare)
                        onNote("اکانت ${provider.displayName} " +
                            "تموم شده بود؛ خودکار سوییچ شد رو " +
                            "${spare.label} و $changed کانفیگ " +
                            "به‌روز شد")
                    }
                }
                ProviderExpiry.canFetch(provider.id, acc) &&
                    now - acc.expiryCheckedMs > 86_400_000L ->
                    refreshExpiryNow(acc)
            }
        }
    }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())
        .padding(20.dp)) {
        ScreenTitle("Username / Password VPN", onBack)
        StatusLine(statusMsg)
        Text("سرویس رو انتخاب کن و پروتکل‌هایی که می‌خوای رو تیک بزن؛ " +
            "فقط همونا میان.",
            color = Muted, fontSize = 14.sp)
        Text("لیست سرورا داخل خود اپه (کاتالوگ 2026-12-21)؛ " +
            "برای اد کردن فیلترشکن دیگه لازم نیست و " +
            "ایمپورت آفلاینه و یوزر/پسوردت برای ایمپورت جایی فرستاده نمی‌شه. " +
            "فقط تاریخ انقضای اکانت فعال، اگه سرویس اجازه بده، " +
            "خودکار از خود provider گرفته می‌شه؛ برای بقیه‌ی " +
            "سرویس‌ها انقضا از سرویس گرفته نمی‌شه.",
            color = Gold, fontSize = 13.sp)
        Spacer(Modifier.height(12.dp))
        Providers.all.forEach { p ->
            val active = selected.id == p.id
            Column(Modifier.fillMaxWidth().padding(vertical = 5.dp)
                .clip(RoundedCornerShape(16.dp)).background(NavyCard)
                .border(1.dp, if (active) Gold else Color.Transparent,
                    RoundedCornerShape(16.dp))
                .clickable(enabled = !busy) { selectProvider(p) }
                .padding(16.dp)) {
                Text(p.displayName, color = Cream,
                    fontWeight = FontWeight.Bold, fontSize = 16.sp)
                Text(p.credentialKind.labelFa, color = Gold, fontSize = 13.sp)
            }
        }
        val myAccounts = accounts.filter { it.providerId == selected.id }
        if (myAccounts.isNotEmpty()) {
            Spacer(Modifier.height(12.dp))
            Text("اکانت‌های ${selected.displayName}",
                color = Cream, fontWeight = FontWeight.Bold, fontSize = 15.sp)
            Text("چند اکانت می‌تونی نگه داری؛ اکانت فعال که " +
                "تموم بشه خودش می‌ره رو بعدی، بدون آوردن " +
                "دوباره‌ی سرورا. دستی هم می‌تونی سوییچ کنی.",
                color = Muted, fontSize = 13.sp)
            myAccounts.forEach { acc ->
                val isActive = activeAccounts[selected.id] == acc.id
                Row(Modifier.fillMaxWidth().padding(vertical = 4.dp)
                    .clip(RoundedCornerShape(14.dp)).background(NavyCard)
                    .border(1.dp, if (isActive) Gold else Color.Transparent,
                        RoundedCornerShape(14.dp)).padding(12.dp),
                    verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(acc.label, color = Cream, fontSize = 14.sp,
                            fontWeight = FontWeight.Bold)
                        Text(when {
                                acc.isExpired(System.currentTimeMillis()) ->
                                    "تموم شده / رد شده"
                                isActive -> "اکانت فعال"
                                else -> "ذخیره، آماده‌ی سوییچ"
                            }, color = if (acc.isExpired(
                                    System.currentTimeMillis())) Gold
                                else Muted, fontSize = 12.sp)
                        if (acc.expiryMs > 0 &&
                                acc.expirySource == "service")
                            Text(expiryTextFa(acc), color = Muted,
                                fontSize = 12.sp)
                    }
                    if (!isActive) TextButton(enabled = !busy, onClick = {
                        activeAccounts = activeAccounts +
                            (selected.id to acc.id)
                        accounts = ProviderAccounts.markHealth(
                            accounts, acc.id, "")
                        persistAccounts()
                        val changed = onApplyAccount(
                            selected.displayName, acc)
                        onNote((if (changed > 0)
                            "سوییچ شد رو ${acc.label}؛ " +
                                "$changed کانفیگ به‌روز شد"
                            else "سوییچ شد رو ${acc.label}؛ " +
                                "کانفیگی از این سرویس هنوز نیست") +
                            if (isConnected)
                                "؛ برای اعمال روی اتصال فعلی " +
                                    "قطع و وصل کن" else "")
                    }) { Text("سوییچ", color = Gold) }
                    TextButton(enabled = !busy, onClick = {
                        val wasActive =
                            activeAccounts[selected.id] == acc.id
                        val (next, nextActive) =
                            ProviderAccounts.remove(
                                accounts, activeAccounts, acc.id)
                        accounts = next; activeAccounts = nextActive
                        persistAccounts()
                        // Deleting the active account must switch
                        // imported configs to the spare that took
                        // over, not leave deleted credentials in.
                        if (wasActive) {
                            val spare = next.firstOrNull {
                                it.id == nextActive[selected.id] }
                            if (spare != null) {
                                val changed = onApplyAccount(
                                    selected.displayName, spare)
                                onNote("اکانت فعال حذف شد؛ سوییچ شد " +
                                    "رو ${spare.label} و $changed " +
                                    "کانفیگ به‌روز شد")
                            } else {
                                onNote("اکانت فعال حذف شد؛ اکانت " +
                                    "دیگه‌ای نیست و کانفیگا هنوز " +
                                    "یوزر/پسورد قبلی رو دارن")
                            }
                        }
                    }) { Text("حذف", color = Muted) }
                }
            }
        }
        Spacer(Modifier.height(12.dp))
        Text("پروتکل‌ها — ${selected.displayName}",
            color = Cream, fontWeight = FontWeight.Bold, fontSize = 15.sp)
        ProviderProtocolSelection.choicesFor(selected.id)
            .forEach { choice ->
                Row(Modifier.fillMaxWidth()
                    .clickable(enabled = !busy) { toggleProto(choice) }
                    .padding(vertical = 2.dp),
                    verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = choice in protoSel,
                        enabled = !busy,
                        onCheckedChange = { toggleProto(choice) },
                        colors = CheckboxDefaults.colors(
                            checkedColor = Gold,
                            uncheckedColor = Muted,
                            checkmarkColor = Navy))
                    Text(ProviderProtocolSelection.labelFor(
                            selected.id, choice),
                        color = Cream, fontSize = 15.sp)
                }
            }
        Text(if (protoSel.isEmpty())
                "هیچ پروتکلی انتخاب نشده؛ حداقل یکی رو تیک بزن."
            else "${protoSel.size} پروتکل انتخاب شده: " +
                protoSel.joinToString("، ") {
                    ProviderProtocolSelection.labelFor(selected.id, it) },
            color = if (protoSel.isEmpty()) Gold else Muted,
            fontSize = 13.sp)
        Spacer(Modifier.height(12.dp))
        Field(selected.credentialKind.labelEn + " — username", username,
            enabled = !busy) { username = it }
        Field("Password", password, isPassword = true,
            enabled = !busy,
            visibilityKey = "provider-${selected.id}") {
            password = it }
        if (selected.id == "surfshark" ||
            selected.id == "windscribe") {
            Text(if (selected.id == "surfshark")
                    "هاست رو خالی بذار تا همه سرورای Surfshark " +
                        "با هم بیان؛ یا یه هاست دستی بزن، مثل " +
                        "at-vie.prod.surfshark.com"
                else "لیست سرورای Windscribe پشت لاگین حسابه؛ هاست " +
                    "رو از صفحه‌ی ساخت کانفیگ OpenVPN بردار، مثل " +
                    "fra-123.windscribe.com و یوزر/پسورد همون صفحه " +
                    "رو بزن (نه پسورد حساب)",
                color = Muted, fontSize = 13.sp)
            Field("Server host", surfHost, enabled = !busy) { surfHost = it }
        }
        if (selected.id == "pia") {
            Text("SOCKS5 پیا یوزر/پسورد جدا و ساخته‌شده از پنل " +
                "حساب می‌خواد، نه یوزر/پسورد حساب؛ برای همین " +
                "خودکار ساخته نمی‌شه تا کانفیگ خراب تحویل نگیری.",
                color = Muted, fontSize = 13.sp)
        }
        if (selected.id == "nordvpn") {
            Text("برای گرفتن تاریخ انقضا از Nord، توکن دسترسی " +
                "Nord Account لازمه (با یوزر/پسورد سرویس نمی‌شه).",
                color = Muted, fontSize = 13.sp)
            Field("Nord access token (اختیاری)", nordToken,
                isPassword = true, enabled = !busy,
                visibilityKey = "provider-nord-token") {
                nordToken = it }
        }
        Spacer(Modifier.height(12.dp))
        Button(onClick = {
            if (protoSel.isEmpty()) {
                onNote("حداقل یه پروتکل رو تیک بزن"); return@Button
            }
            if (username.isBlank() || password.isBlank()) {
                onNote("یوزر و پسورد رو بزن"); return@Button
            }
            busy = true
            // Capture everything at tap time: a late answer
            // must be saved/shown under THIS provider and
            // THESE credentials, never whatever is on screen
            // when the network finally replies.
            val wanted = protoSel
            val providerId = selected.id
            val providerName = selected.displayName
            val user = username.trim(); val pass = password
            val token = nordToken.trim(); val host = surfHost.trim()
            // Save the account even if the import then fails:
            // retyping credentials after a network error was
            // the old behaviour. Not activated yet — that
            // happens on success, with the configs.
            saveAccount(providerId, user, pass, token)
            scope.launch {
                val (fetched, errorFa) = withContext(Dispatchers.IO) {
                    fetchProviderConfigs(providerId, user, pass, host)
                }
                val result = ProviderProtocolSelection
                    .filter(fetched, wanted)
                busy = false
                if (result.isEmpty())
                    onNote(errorFa.ifBlank {
                        if (fetched.isEmpty())
                            "لیست سرور $providerName نیومد؛ " +
                                "اینترنت یا هاست رو چک کن"
                        else "برای پروتکل‌های انتخاب‌شده سروری " +
                            "پیدا نشد" } +
                        " (اکانت ذخیره شد)")
                else {
                    // This account becomes active and existing
                    // configs switch to it, so the configs
                    // being added and the active account agree.
                    val acc = saveAccount(providerId, user, pass,
                        token, activate = true)
                    if (acc != null) onApplyAccount(
                        providerName, acc)
                    // Partial import (one list of two failed)
                    // is shown, not hidden behind success.
                    if (errorFa.isNotBlank()) onNote(
                        "بخشی از لیست نیومد: $errorFa")
                    if (selected.id == providerId)
                        candidates = result
                }
            }
        }, enabled = !busy,
            modifier = Modifier.fillMaxWidth().height(52.dp),
            colors = ButtonDefaults.buttonColors(containerColor = Gold,
                contentColor = Navy)) {
            Text(if (busy) "در حال آوردن سرورا…"
                else "سرورای انتخاب‌شده رو بیار",
                fontWeight = FontWeight.Bold)
        }
        Spacer(Modifier.height(8.dp))
        OutlinedButton(enabled = !busy, onClick = {
            if (username.isBlank() || password.isBlank())
                onNote("یوزر و پسورد رو بزن")
            else {
                val acc = saveAccount(selected.id, username,
                    password, nordToken)
                onNote("اکانت ذخیره شد؛ بعداً می‌تونی روش سوییچ کنی")
            }
        }, modifier = Modifier.fillMaxWidth().height(48.dp)) {
            Text("فقط ذخیره‌ی اکانت (بدون آوردن سرور)", color = Cream)
        }
        if (candidates.isNotEmpty())
            CandidatePicker(candidates, onTestOne, onAdd)
    }
}

/**
 * Real bulk fetch: public lists/zips only, credentials applied.
 * Returns configs + a precise Persian error (blocked vs HTTP vs
 * empty list) so a filtered direct connection is diagnosable.
 */
private fun fetchProviderConfigs(providerId: String, username: String,
                                 password: String,
                                 surfHost: String):
        Pair<List<ServerConfig>, String> {
    return try {
        when (providerId) {
            "privatevpn" -> {
                val r = ResilientFetch.fetch(
                    "https://privatevpn.com/serverlist/")
                val html = (if (r.ok) r.text() else null)
                    ?: return emptyList<ServerConfig>() to
                        r.messageFa().ifBlank {
                            "لیست PrivateVPN نیومد (جواب ${r.httpCode})" }
                val base = ProviderImport.privateVpnFromHtml(
                    html, username, password)
                ProviderImport.withExtras(base,
                    ProviderImport.extraProtocolConfigs(
                        "privatevpn", base, username, password),
                    "لیست سرور PrivateVPN خونده نشد")            }
            "surfshark" -> {
                // Blank host = bulk import from Surfshark's
                // official OpenVPN bundle; a typed host keeps
                // the single-server manual path.
                if (surfHost.isBlank()) {
                    val urls = ProviderImport.zipUrls["surfshark"]
                        ?: emptyList()
                    var lastError = ""
                    val configs = urls.flatMap { url ->
                        val (entries, err) =
                            downloadZipOvpnEntries(url)
                        if (err.isNotBlank()) lastError = err
                        ProviderImport.fromOvpnEntries(
                            "surfshark", "Surfshark", entries,
                            username, password)
                    }
                    if (configs.isEmpty())
                        emptyList<ServerConfig>() to
                            lastError.ifBlank {
                                "لیست سرور Surfshark نیومد؛ " +
                                    "اینترنت رو چک کن" }
                    else configs to lastError
                } else {
                    val cfgs = ProviderImport.surfsharkManual(
                        surfHost, username, password)
                    if (cfgs.isEmpty())
                        emptyList<ServerConfig>() to
                            "هاست Surfshark درست نیست؛ مثل " +
                                "at-vie.prod.surfshark.com بزن"
                    else cfgs to ""
                }
            }
            "windscribe" -> {
                val cfgs = ProviderImport.windscribeManual(
                    surfHost, username, password)
                if (cfgs.isEmpty()) emptyList<ServerConfig>() to
                    "هاست Windscribe درست نیست؛ مثل " +
                        "fra-123.windscribe.com بزن"
                else cfgs to ""
            }
            else -> {
                val urls = ProviderImport.zipUrls[providerId]
                    ?: return emptyList<ServerConfig>() to
                        "برای این سرویس لیست عمومی نداریم"
                val group = Providers.all
                    .firstOrNull { it.id == providerId }?.displayName
                    ?: return emptyList<ServerConfig>() to
                        "سرویس شناخته نشد"

                var lastError = ""
                val configs = urls.flatMap { url ->
                    val (entries, err) = downloadZipOvpnEntries(url)
                    if (err.isNotBlank()) lastError = err
                    ProviderImport.fromOvpnEntries(providerId, group,
                        entries, username, password)
                }
                // Extra protocols beyond OpenVPN zip (L2TP/SSTP/
                // SOCKS/etc.) from the provider catalog. If the
                // zip failed, extras (Nord's fixed SOCKS list)
                // must not fake a successful import. A partial
                // failure (UDP zip ok, TCP zip failed) keeps
                // its error visible next to the configs.
                val extra = ProviderImport.extraProtocolConfigs(
                    providerId, configs, username, password)
                ProviderImport.withExtras(configs, extra,
                    lastError.ifBlank {
                        "لیست سرور نیومد؛ اینترنت رو چک کن" },
                    partialError = if (configs.isNotEmpty())
                        lastError else "")            }
        }
    } catch (e: Exception) {
        emptyList<ServerConfig>() to
            "آوردن سرورا نشد: ${e.message ?: e.javaClass.simpleName}"
    }
}

private fun httpGetText(url: String): String? {
    val r = ResilientFetch.fetch(url, timeoutMs = 30000)
    return if (r.ok) r.text() else null
}

private fun downloadZipOvpnEntries(url: String):
        Pair<List<Pair<String, String>>, String> {
    val out = mutableListOf<Pair<String, String>>()
    val r = ResilientFetch.fetch(url, timeoutMs = 60000)
    // Non-2xx bodies are returned too; parsing an error page as a
    // zip silently produced zero configs with no error.
    if (!r.ok) return out to r.messageFa().ifBlank {
        "دانلود لیست نشد (جواب ${r.httpCode})" }
    val bytes = r.bytes ?: return out to r.messageFa()
    // Capped streaming extraction (zip-bomb safe). Entry
    // cap is Nord-sized: 20000 truncated its full list.
    out += ProviderImport.ovpnEntriesFromZip(bytes)
        .filter { !it.first.contains("_2.6.") }
    return out to ""
}


/** Round-robin by protocol so the 100 cap never hides a
 *  whole protocol (PrivateVPN OpenConnect sat at index 332
 *  behind OpenVPN/SOCKS/HTTP and was invisible). Pure. */
internal fun interleaveByProtocol(
        list: List<ServerConfig>): List<ServerConfig> {
    val groups = list.groupBy { it.protocol }
        .values.map { ArrayDeque(it) }
    val out = mutableListOf<ServerConfig>()
    while (out.size < list.size) {
        for (g in groups) if (g.isNotEmpty())
            out += g.removeFirst()
    }
    return out
}

/**
 * Pre-add picker (Saeid): test ping first, see the list with
 * results, then choose which servers to add — one by one via
 * checkboxes, the tested-alive ones, or all of them.
 */
@Composable
private fun CandidatePicker(
    candidates: List<ServerConfig>,
    onTestOne: suspend (ServerConfig) -> HandshakeResult,
    onAdd: (List<ServerConfig>) -> Unit,
) {
    // State keyed by the candidate SET (id+host+credentials),
    // not list identity/order: changing VPN Gate sort (same
    // servers, new order) keeps test results and ticks, while
    // a genuinely new list/account resets them.
    val stateKey = remember(candidates) {
        candidates.map {
            it.id + "|" + it.host + "|" + it.port + "|" +
                (it.params["username"] ?: "") + "|" +
                (it.params["password"] ?: "").hashCode()
        }.toSet()
    }
    // Search + paging: candidates past the first 100 used
    // to be unreachable (no search/filter/paging), so
    // "all" was not all for providers with thousands.
    var pickerSearch by remember(stateKey) {
        mutableStateOf("") }
    var pickerLimit by remember(stateKey) {
        mutableStateOf(100) }
    val filtered = remember(candidates, pickerSearch) {
        val q = pickerSearch.trim().lowercase()
        val all = interleaveByProtocol(
            dedupeConfigsKeepNewest(candidates))
        if (q.isEmpty()) all else all.filter {
            q in it.name.lowercase() ||
                q in it.host.lowercase() ||
                q in it.city.lowercase() ||
                q in it.countryCode.lowercase() ||
                q in it.protocol.label.lowercase() }
    }
    val shown = filtered.take(pickerLimit)
    // Ticks only ever cover SHOWN candidates: adding is
    // limited to seen/tested servers, never thousands of
    // untested provider configs sight unseen.
    var checked by remember(stateKey) {
        mutableStateOf(initiallyChecked(shown)) }
    var results by remember(stateKey) {
        mutableStateOf<Map<String, HandshakeResult>>(emptyMap()) }
    var testing by remember(stateKey) { mutableStateOf(false) }
    var testedCount by remember(stateKey) { mutableStateOf(0) }
    // Jobs are NOT keyed by stateKey: keying them reset the
    // reference on a tab/list change while the old batch kept
    // running and wrote its results into the new list's
    // state. Unkeyed + cancel-on-key-change below.
    var testJob by remember { mutableStateOf<Job?>(null) }
    var singleJob by remember { mutableStateOf<Job?>(null) }
    // Single-test lock: one card test at a time, and never
    // while the batch test is running.
    var singleTestingId by remember(stateKey) {
        mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()
    DisposableEffect(stateKey) {
        onDispose {
            testJob?.cancel(); testJob = null
            singleJob?.cancel(); singleJob = null
        }
    }
    fun withPing(cfg: ServerConfig): ServerConfig {
        val r = results[cfg.key] ?: return cfg
        return TestResultMerge.apply(cfg, r)
    }
    suspend fun runOne(cfg: ServerConfig): HandshakeResult =
        try {
            onTestOne(cfg)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            HandshakeResult(false, null, "تست انجام نشد",
                infraError = true)
        }
    Column(Modifier.fillMaxWidth().padding(vertical = 8.dp)
        .clip(RoundedCornerShape(16.dp)).background(NavyCard)
        .padding(16.dp)) {
        Text("${candidates.size} سرور پیدا شد. اول تست پینگ بزن، " +
            "بعد هرکدوم رو خواستی تیک بزن و اضافه کن.",
            color = Cream, fontSize = 14.sp)
        if (filtered.size > shown.size)
            Text("برای تست و انتخاب، ${shown.size} تای اول " +
                "نشون داده می‌شن و فقط همینا قابل اضافه‌کردنن؛ " +
                "بقیه‌ی ${filtered.size - shown.size} تای " +
                "تست‌نشده خودکار اضافه نمی‌شن. با جستجو یا " +
                "«بیشتر نشون بده» به بقیه هم می‌رسی.",
                color = Muted, fontSize = 12.sp)
        Spacer(Modifier.height(8.dp))
        OutlinedTextField(pickerSearch,
            { pickerSearch = it; pickerLimit = 100 },
            label = { Text("جستجو (شهر/کشور/آدرس)") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth())
        Spacer(Modifier.height(10.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Box(Modifier.clip(RoundedCornerShape(12.dp))
                .background(Gold).clickable {
                    if (testing) {
                        // Tap again = cancel the batch test.
                        // testing stays true until the batch
                        // JOINS its in-flight probes (finally
                        // below), so the flag never claims
                        // idle while logins still run.
                        testJob?.cancel()
                        return@clickable
                    }
                    // A previous batch (list changed under it)
                    // may still be joining: do not stack a
                    // second batch on top of its probes.
                    if (singleTestingId != null ||
                        testJob?.isActive == true ||
                        singleJob?.isActive == true)
                        return@clickable
                    testing = true; testedCount = 0
                    lateinit var job: Job
                    job = scope.launch {
                        var children: List<Job> = emptyList()
                        try {
                            val sem = kotlinx.coroutines.sync
                                .Semaphore(8)
                            // Separate, tighter cap for
                            // full-connect logins.
                            val loginSem = kotlinx.coroutines
                                .sync.Semaphore(
                                    TestPlan
                                        .FULL_CONNECT_PARALLELISM)
                            children = shown.map { cfg ->
                                async(Dispatchers.IO) {
                                    val login =
                                        TestPlan.isFullConnect(
                                            cfg.protocol)
                                    if (login) loginSem.acquire()
                                    try {
                                        sem.acquire()
                                        try {
                                            val r = runOne(cfg)
                                            withContext(
                                                Dispatchers.Main) {
                                                results = results +
                                                    (cfg.key to r)
                                                testedCount++
                                                checked =
                                                    checkedAfterResult(
                                                        checked,
                                                        cfg.key, r)
                                            }
                                        } finally {
                                            sem.release()
                                        }
                                    } finally {
                                        if (login) loginSem.release()
                                    }
                                }
                            }
                            children.joinAll()
                        } catch (e: CancellationException) {
                            // Cancelled by user; results so
                            // far stay visible/ticked.
                        } finally {
                            // JOIN in-flight probes before
                            // resetting testing: awaitAll
                            // throws on cancel while blocking
                            // native/login probes keep running,
                            // and the flag used to claim idle
                            // (a new batch could stack on top).
                            withContext(NonCancellable) {
                                children.forEach { it.join() }
                            }
                            // Only the owning job resets the
                            // flags: a cancelled old batch must
                            // not clear a newer batch's state.
                            if (testJob === job) {
                                testing = false
                                testJob = null
                            }
                        }
                    }
                    testJob = job
                }.padding(horizontal = 14.dp, vertical = 10.dp)) {
                Text(if (testing)
                        "در حال تست… $testedCount/${shown.size} — لغو"
                    else "تست پینگ همه",
                    color = Navy, fontWeight = FontWeight.Bold,
                    fontSize = 13.sp)
            }
            Box(Modifier.clip(RoundedCornerShape(12.dp))
                .background(GlassInner).clickable(enabled = !testing) {
                    val picked = shown
                        .filter { it.key in checked }
                        .map { withPing(it) }
                    if (picked.isNotEmpty()) onAdd(picked)
                }.padding(horizontal = 14.dp, vertical = 10.dp)) {
                Text("افزودن انتخاب‌شده‌ها " +
                    "(${shown.count { it.key in checked }})",
                    color = Cream, fontSize = 13.sp)
            }
        }
        Spacer(Modifier.height(8.dp))
        val testedOk = shown.filter { results[it.key]?.ok == true }
        Box(Modifier.clip(RoundedCornerShape(12.dp))
            .background(GlassInner)
            .clickable(enabled = !testing &&
                testedOk.isNotEmpty()) {
                onAdd(testedOk.map { withPing(it) })
            }.padding(horizontal = 14.dp, vertical = 10.dp)) {
            Text("افزودن تست‌شده‌های موفق (${testedOk.size})",
                color = Cream, fontSize = 13.sp)
        }
        Spacer(Modifier.height(10.dp))
        // Select-all/none for shown (bug 46).
        Row(horizontalArrangement =
                Arrangement.spacedBy(8.dp)) {
            Box(Modifier.clip(RoundedCornerShape(12.dp))
                .background(GlassInner).clickable {
                    checked = checked +
                        shown.map { it.key }
                }.padding(horizontal = 14.dp,
                    vertical = 8.dp)) {
                Text("انتخاب همه (${shown.size})",
                    color = Cream, fontSize = 13.sp)
            }
            Box(Modifier.clip(RoundedCornerShape(12.dp))
                .background(GlassInner).clickable {
                    checked = checked -
                        shown.map { it.key }.toSet()
                }.padding(horizontal = 14.dp,
                    vertical = 8.dp)) {
                Text("هیچ‌کدوم", color = Cream,
                    fontSize = 13.sp)
            }
        }
        Spacer(Modifier.height(8.dp))
        // LazyColumn (bug 46): up to 100 rows were all
        // composed in a plain Column.
        LazyColumn(Modifier.heightIn(max = 480.dp)) {
        items(shown, key = { it.key }) { cfg ->
            val r = results[cfg.key]
            Row(Modifier.fillMaxWidth().padding(vertical = 3.dp),
                verticalAlignment = Alignment.CenterVertically) {
                Checkbox(checked = cfg.key in checked,
                    onCheckedChange = { on ->
                        checked = if (on) checked + cfg.key
                            else checked - cfg.key },
                    colors = CheckboxDefaults.colors(
                        checkedColor = Gold, uncheckedColor = Muted,
                        checkmarkColor = Navy))
                Column(Modifier.weight(1f)) {
                    Text(cfg.displayLocation, color = Cream,
                        fontSize = 14.sp)
                    val gateParts = listOfNotNull(
                        cfg.params["gate_speed"]?.takeIf { it != "0" }
                            ?.let { "Speed $it Mbps" },
                        cfg.params["gate_ping"]?.takeIf { it.isNotBlank() }
                            ?.let { "Ping $it" },
                        cfg.params["gate_score"]?.takeIf { it != "0" }
                            ?.let { "Score $it" },
                        cfg.params["gate_users"]?.takeIf { it != "0" }
                            ?.let { "Users $it" },
                        cfg.params["gate_sessions"]?.takeIf { it != "0" }
                            ?.let { "Sessions $it" })
                    if (gateParts.isNotEmpty())
                        Text("VPN Gate: " + gateParts.joinToString(" • "),
                            color = Muted, fontSize = 11.sp)
                    Text(cfg.displayProtocolLabel + " — " + when {
                            r == null -> "تست نشده"
                            r.ok -> r.ms?.let { PingLabel.format(it,
                                TestResultMerge.levelFor(cfg)) }
                            ?: "زنده"
                            r.infraError -> "تست نشد"
                            else -> "جواب نداد" },
                        color = if (r?.ok == true) Gold else Muted,
                        fontSize = 12.sp)
                }
                TextButton(
                    enabled = !testing && singleTestingId == null &&
                        testJob?.isActive != true,
                    onClick = {
                        singleTestingId = cfg.key
                        lateinit var job: Job
                        job = scope.launch {
                            try {
                                val res = runOne(cfg)
                                results = results + (cfg.key to res)
                                checked = checkedAfterResult(
                                    checked, cfg.key, res)
                            } finally {
                                if (singleJob === job) {
                                    singleTestingId = null
                                    singleJob = null
                                }
                            }
                        }
                        singleJob = job
                    }) {
                    Text(if (singleTestingId == cfg.key)
                            "در حال تست…" else "تست",
                        color = Gold, fontSize = 13.sp) }
            }
        }
        }
        if (filtered.size > shown.size) {
            Spacer(Modifier.height(10.dp))
            Box(Modifier.clip(RoundedCornerShape(12.dp))
                .background(GlassInner).clickable {
                    pickerLimit += 100
                }.padding(horizontal = 14.dp, vertical = 10.dp)) {
                Text("بیشتر نشون بده " +
                    "(${filtered.size - shown.size} تای دیگه)",
                    color = Cream, fontSize = 13.sp)
            }
        }
    }
}

@Composable
private fun VpnGateScreen(statusMsg: String = "",
                          onTestOne: suspend (ServerConfig) ->
                              HandshakeResult = {
                              HandshakeResult(false, null, "") },
                          onBack: () -> Unit,
                          onAdd: (List<ServerConfig>) -> Unit,
                          onNote: (String) -> Unit) {
    // Order is Saeid's: SSTP, L2TP, OpenVPN UDP, OpenVPN TCP.
    val order = VpnGate.ORDER
    var selected by rememberSaveable { mutableStateOf(order.first()) }
    var sort by rememberSaveable { mutableStateOf(VpnGate.Sort.PING) }
    var busy by remember { mutableStateOf(false) }
    var rows by remember { mutableStateOf<List<VpnGate.Row>>(emptyList()) }
    var source by remember { mutableStateOf("") }
    val scope = rememberCoroutineScope()
    fun load() {
        if (busy) return
        busy = true
        scope.launch {
            try {
                val (fresh, src) = withContext(Dispatchers.IO) {
                    val (csv, sourceLabel) = VpnGate.fetchCsv()
                    VpnGate.parseCsv(csv) to sourceLabel
                }
                rows = fresh; source = src
                if (VpnGate.jpCount(fresh) == 0)
                    onNote("لیست VPN Gate نیومد؛ دوباره تلاش کن")
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                // Fetch/parse failure must not crash or leave
                // busy stuck true with a dead refresh button.
                onNote("لیست VPN Gate نیومد: " +
                    CoreLogMask.mask(
                        e.message ?: e.javaClass.simpleName))
            } finally {
                busy = false
            }
        }
    }
    // Fresh list on every entry (Saeid): servers churn daily.
    LaunchedEffect(Unit) { load() }
    val candidates = remember(rows, selected, sort) {
        try {
            VpnGate.configsFor(rows, selected, sort = sort)
        } catch (e: Exception) {
            emptyList()
        }
    }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())
        .padding(20.dp)) {
        ScreenTitle("Free VPN Gate servers", onBack)
        StatusLine(statusMsg)
        Row(Modifier.horizontalScroll(rememberScrollState())) {
            order.forEach { proto ->
                val active = selected == proto
                Text(proto, color = if (active) Navy else Muted,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.padding(end = 8.dp)
                        .clip(RoundedCornerShape(14.dp))
                        .background(if (active) Gold else NavyCard)
                        .clickable { selected = proto }
                        .padding(horizontal = 16.dp, vertical = 9.dp))
            }
        }
        Spacer(Modifier.height(10.dp))
        // Tunnelix-style sorting by VPN Gate's reported
        // numbers; the live ping test below is this phone's.
        Row(Modifier.horizontalScroll(rememberScrollState())) {
            VpnGate.Sort.values().forEach { opt ->
                val active = sort == opt
                Text(opt.label, color = if (active) Navy else Muted,
                    fontSize = 13.sp,
                    modifier = Modifier.padding(end = 8.dp)
                        .clip(RoundedCornerShape(14.dp))
                        .background(if (active) Gold else NavyCard)
                        .clickable { sort = opt }
                        .padding(horizontal = 14.dp, vertical = 7.dp))
            }
        }
        Spacer(Modifier.height(16.dp))
        Text("سرورای رایگان VPN Gate با یوزر/پسورد عمومی vpn. " +
            "هر بار که بیای اینجا لیست تازه گرفته می‌شه.",
            color = Muted, fontSize = 13.sp)
        if (selected == "SSTP")
            Text("⚠ هویت سرورهای SSTP این لیست بررسی نمی‌شود " +
                "(گواهی self-signed)؛ ممکنه وسط راه کسی خودش " +
                "رو جای سرور بذاره. اثر انگشت هر سرور دفعه " +
                "اول پین می‌شه و اگه عوض بشه اتصال رد می‌شه.",
                color = Gold, fontSize = 13.sp)
        if (source.startsWith("snapshot"))
            Text("لیست آنلاین نیومد؛ اینا از اسنپ‌شات داخلی " +
                "${source.removePrefix("snapshot-")} هستن و " +
                "ممکنه بعضیاشون کهنه باشن.",
                color = Gold, fontSize = 13.sp)
        Spacer(Modifier.height(12.dp))
        Button(onClick = { load() }, enabled = !busy,
            modifier = Modifier.fillMaxWidth().height(48.dp),
            colors = ButtonDefaults.buttonColors(containerColor = Gold,
                contentColor = Navy)) {
            Text(if (busy) "در حال گرفتن لیست تازه…"
                else "لیست تازه بگیر",
                fontWeight = FontWeight.Bold)
        }
        if (candidates.isNotEmpty())
            CandidatePicker(candidates, onTestOne, onAdd)
        else if (!busy && rows.isNotEmpty())
            Text("برای $selected فعلاً سروری نیست؛ " +
                "یه پروتکل دیگه رو بزن.",
                color = Gold, fontSize = 13.sp,
                modifier = Modifier.padding(top = 12.dp))
    }
}


/** Remove mock GPS providers (disconnect / toggle off / drop). */
private fun clearLocationSpoof(context: Context) {
    try {
        val lm = context.getSystemService(
            android.location.LocationManager::class.java) ?: return
        for (provider in listOf(
            android.location.LocationManager.GPS_PROVIDER,
            android.location.LocationManager.NETWORK_PROVIDER)) {
            try { lm.setTestProviderEnabled(provider, false) }
            catch (e: Exception) { }
            try { lm.removeTestProvider(provider) }
            catch (e: Exception) { }
        }
    } catch (e: Exception) { }
}

private fun applyLocationSpoof(context: Context, cfg: ServerConfig) {
    // Mock-location spoof to the server country capital. Needs
    // Kaveh selected as mock-location app in Developer options;
    // fails silently (honest: setting row explains this).
    val (lat, lon) = LocationSpoof.forConfig(cfg) ?: return
    try {
        val lm = context.getSystemService(
            android.location.LocationManager::class.java) ?: return
        for (provider in listOf(
            android.location.LocationManager.GPS_PROVIDER,
            android.location.LocationManager.NETWORK_PROVIDER)) {
            try {
                lm.addTestProvider(provider, false, false, false,
                    false, true, true, true, 0, 5)
            } catch (e: Exception) { }
            try { lm.setTestProviderEnabled(provider, true) }
            catch (e: Exception) { }
            val loc = android.location.Location(provider).apply {
                latitude = lat; longitude = lon; altitude = 10.0
                accuracy = 10f
                time = System.currentTimeMillis()
                elapsedRealtimeNanos =
                    android.os.SystemClock.elapsedRealtimeNanos()
            }
            try { lm.setTestProviderLocation(provider, loc) }
            catch (e: Exception) { }
        }
    } catch (e: Exception) { }
}

@Composable
private fun LogScreen(onRestartService: () -> Unit = {},
                      onStatus: (String) -> Unit = {}) {
    val logContext = LocalContext.current
    var logTick by remember { mutableStateOf(0) }
    // Auto-refresh while the Log tab is open so a connect
    // attempt's lines appear without tapping refresh.
    LaunchedEffect(Unit) {
        while (true) { delay(2_000); logTick++ }
    }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())
        .padding(20.dp)) {
        Text("Log", color = Cream, fontSize = 22.sp,
            fontWeight = FontWeight.Bold)
        Spacer(Modifier.height(12.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Box(Modifier.clip(RoundedCornerShape(12.dp))
                .background(Gold)
                .clickable { onRestartService() }
                .padding(horizontal = 16.dp, vertical = 10.dp)) {
                Text("ری‌استارت سرویس", color = Navy,
                    fontWeight = FontWeight.Bold, fontSize = 14.sp)
            }
            Box(Modifier.clip(RoundedCornerShape(12.dp))
                .background(GlassInner)
                .clickable { logTick++ }
                .padding(horizontal = 16.dp, vertical = 10.dp)) {
                Text("تازه‌سازی لاگ", color = Cream, fontSize = 14.sp)
            }
        }
        Spacer(Modifier.height(12.dp))
        val lines = remember(logTick) { AppLog.all() }
        Column(Modifier.fillMaxWidth()
            .clip(RoundedCornerShape(16.dp)).background(NavyCard)
            .padding(16.dp)) {
            if (lines.isEmpty()) {
                Text("لاگی نیست.", color = Muted, fontSize = 13.sp)
            } else {
                Text(lines.takeLast(120).joinToString("\n"),
                    color = Muted, fontSize = 12.sp,
                    fontFamily = androidx.compose.ui.text.font
                        .FontFamily.Monospace)
            }
        }
        Spacer(Modifier.height(12.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Box(Modifier.clip(RoundedCornerShape(12.dp))
                .background(GlassInner)
                .clickable {
                    val copied = copyToClipboard(
                        logContext, "kaveh-log",
                        AppLog.all().joinToString("\n"))
                    onStatus(if (copied) "لاگ کپی شد"
                        else "لاگ خیلی بزرگه؛ کپی نشد")
                }.padding(horizontal = 16.dp, vertical = 10.dp)) {
                Text("کپی لاگ", color = Cream, fontSize = 14.sp)
            }
            Box(Modifier.clip(RoundedCornerShape(12.dp))
                .background(GlassInner)
                .clickable { AppLog.clear(); logTick++ }
                .padding(horizontal = 16.dp, vertical = 10.dp)) {
                Text("پاک کردن لاگ", color = Cream, fontSize = 14.sp)
            }
        }
    }
}

@Composable
private fun SettingsScreen(statusMsg: String = "",
                           prefs: android.content.SharedPreferences,
                           selectedConfig: ServerConfig? = null,
                           onStatus: (String) -> Unit = {},
                           configs: List<ServerConfig> = emptyList(),
                           onImportConfigs:
                               (List<ServerConfig>, Int) -> Unit =
                               { _, _ -> },
                           ) {
    val settingsContext = LocalContext.current
    val settingsScope = rememberCoroutineScope()
    var geoStatus by remember { mutableStateOf("") }
    // Double-tap guard for update check.
    var updateBusy by remember { mutableStateOf(false) }
    // Uniform rows, no yellow highlights.
    val toggles = listOf(
        "antifilter_auto" to "Anti-filter profile: Auto",
        "split_tunnel" to "Split tunnel",
        "iran_direct" to "Routing: Iran direct",
        "fragment" to "Fragment",
        "mux" to "Mux",
        "noise" to "Noise",
        "ipv6" to "IPv6",
        "proxy_mode" to "Proxy mode",
        "kill_switch" to "Kill switch",
        "game_mode" to "Game mode",
        "auto_geo" to "Auto update geo",
        "auto_sub" to "Auto update subscription",
        "auto_ranking" to "Background auto-ranking",
        "connection_sharing" to "Connection sharing",
        "doh_pin" to "پین کردن آدرس سرور با DoH",
        "location_spoof" to "جعل لوکیشن GPS روی کشور سرور " +
            "(نیاز به انتخاب Kaveh به‌عنوان اپ لوکیشن ساختگی)",
    )
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())
        .padding(20.dp)) {
        Text(Lang.t("تنظیمات", "Settings"), color = Cream, fontSize = 28.sp,
            fontWeight = FontWeight.Bold)
        Spacer(Modifier.height(16.dp))
        StatusLine(statusMsg)
        // Row 1: Anti-filter. Row 2: Auto-connect apps (experimental).
        // Then the rest, in mockup order (settings6.png).
        val orderedToggles = toggles
        Text("Anti-filter", color = Gold, fontSize = 15.sp,
            fontWeight = FontWeight.Bold,
            modifier = Modifier.padding(top = 18.dp, bottom = 4.dp))
        orderedToggles.take(1).forEach { (key, label) ->
            SettingToggle(prefs, key, label)
        }
        Text("Connection", color = Gold, fontSize = 15.sp,
            fontWeight = FontWeight.Bold,
            modifier = Modifier.padding(top = 18.dp, bottom = 4.dp))
        AutoConnectAppsRow(prefs)
        // Grouped toggles (Saeid: settings were mixed up):
        // connection / routing / automation / privacy.
        val toggleGroups = mapOf(
            "split_tunnel" to "Routing",
            "game_mode" to "Automation",
            "connection_sharing" to "Sharing & Privacy")
        orderedToggles.drop(1).forEach { (key, label) ->
            toggleGroups[key]?.let { g ->
                Text(g, color = Gold, fontSize = 15.sp,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.padding(top = 18.dp,
                        bottom = 4.dp))
            }
            var value by rememberPrefBoolean(
                prefs, key, key == "iran_direct")
            Row(Modifier.fillMaxWidth().padding(vertical = 5.dp)
                .clip(RoundedCornerShape(16.dp)).background(NavyCard)
                .padding(horizontal = 16.dp, vertical = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween) {
                Text(label, color = Cream, fontSize = 16.sp,
                    modifier = Modifier.weight(1f))
                Switch(checked = value, onCheckedChange = {
                    value = it
                    prefs.edit().putBoolean(key, it).apply()
                    if (key == "auto_ranking")
                        RankingWorker.schedule(settingsContext, it)
                    if (key == "location_spoof" && !it)
                        clearLocationSpoof(settingsContext)
                    // Split/proxy are read at connect time:
                    // toggling while connected/connecting used
                    // to silently do nothing. Say so.
                    if (toggleNeedsReconnect(key) &&
                        VpnState.phase !=
                            app.kaveh.vpn.service.VpnPhase.IDLE)
                        onStatus("این تغییر از اتصال بعدی " +
                            "اعمال می‌شه؛ یه بار قطع و وصل کن")
                    // Turning kill switch off releases a held
                    // blackhole immediately — ONLY when one is
                    // actually held. It used to send STOP
                    // whenever not connected, cancelling a
                    // CONNECTING attempt the user still wanted.
                    if (key == "kill_switch" && !it &&
                        killSwitchReleaseShouldStop(
                            VpnState.phase.name,
                            VpnState.killSwitchHeld,
                            VpnState.connected))
                        KavehVpnService.startServiceCompat(
                            settingsContext,
                            Intent(settingsContext,
                                KavehVpnService::class.java)
                                .setAction(
                                    KavehVpnService.ACTION_STOP))
                    if (key == "auto_geo" && it) {
                        settingsScope.launch {
                            geoStatus = withContext(Dispatchers.IO) {
                                val dir = java.io.File(
                                    settingsContext.filesDir, "geo")
                                GeoUpdater.checkAndUpdate(dir,
                                    GeoUpdater.installedTag(dir))
                                    .messageFa
                            }
                        }
                    }
                })
            }
        }

        Text("اپ", color = Gold, fontSize = 15.sp,
            fontWeight = FontWeight.Bold,
            modifier = Modifier.padding(top = 18.dp, bottom = 4.dp))
        // Add-to-panel guide (Device Controls / Quick Settings).
        // Samsung One UI steps verified on device later, not claimed.
        Column(Modifier.fillMaxWidth().padding(vertical = 5.dp)
            .clip(RoundedCornerShape(16.dp)).background(NavyCard)
            .padding(16.dp)) {
            Text("افزودن به پنل", color = Cream,
                fontSize = 16.sp, fontWeight = FontWeight.Bold)
            Spacer(Modifier.height(6.dp))
            Text("پنل سریع رو پایین بکش، ویرایش (مداد) رو بزن و کاشی " +
                "Kaveh رو اضافه کن. تو Device Controls هم از تنظیمات " +
                "پنل، Kaveh رو فعال کن. مراحل دقیق سامسونگ روی گوشی " +
                "تست می‌شه.", color = Muted, fontSize = 13.sp)
            Spacer(Modifier.height(10.dp))
            val ctx2 = androidx.compose.ui.platform.LocalContext.current
            Box(Modifier.clip(RoundedCornerShape(12.dp)).background(Gold)
                .clickable {
                    try {
                        if (android.os.Build.VERSION.SDK_INT >= 33) {
                            val sbm = ctx2.getSystemService(
                                android.app.StatusBarManager::class.java)
                            sbm.requestAddTileService(
                                android.content.ComponentName(ctx2,
                                    app.kaveh.vpn.service.KavehTileService::class.java),
                                "Kaveh",
                                android.graphics.drawable.Icon.createWithResource(
                                    ctx2, R.drawable.derafsh),
                                { it.run() }, {})
                        }
                    } catch (e: Exception) { }
                }.padding(horizontal = 18.dp, vertical = 10.dp)) {
                Text("افزودن کاشی به پنل", color = Navy,
                    fontWeight = FontWeight.Bold, fontSize = 14.sp)
            }
        }

        // Size-neutral extras: ping timeout, proxy chain, backup,
        // update check (pure code, no native libs).
        var pingTimeout by remember { mutableStateOf(
            prefs.getInt("ping_timeout_ms", 4000)) }
        var chainIds by remember { mutableStateOf(
            ChainCodec.decode(
                prefs.getString("chain_config_id", ""))) }
        var backupText by remember { mutableStateOf("") }
        var updateStatus by remember { mutableStateOf("") }
        var pendingUpdateSession by remember {
            mutableStateOf<app.kaveh.vpn.update
                .DeltaAndroid.UpdateSession?>(null) }
        var pendingUpdateApk by remember {
            mutableStateOf<String?>(null) }
        Column(Modifier.fillMaxWidth().padding(vertical = 5.dp)
            .clip(RoundedCornerShape(16.dp)).background(NavyCard)
            .padding(16.dp)) {
            Text("تایم‌اوت تست پینگ", color = Cream, fontSize = 16.sp,
                fontWeight = FontWeight.Bold)
            Row(Modifier.padding(top = 8.dp)) {
                listOf(2000, 4000, 8000, 15000).forEach { ms ->
                    val active = pingTimeout == ms
                    Text("${ms / 1000} ثانیه",
                        color = if (active) Navy else Muted,
                        fontWeight = FontWeight.Bold, fontSize = 13.sp,
                        modifier = Modifier.padding(end = 8.dp)
                            .clip(RoundedCornerShape(12.dp))
                            .background(if (active) Gold else GlassInner)
                            .clickable {
                                pingTimeout = ms
                                prefs.edit().putInt(
                                    "ping_timeout_ms", ms).apply()
                            }.padding(horizontal = 12.dp,
                                vertical = 8.dp))
                }
            }
            Spacer(Modifier.height(14.dp))
            Text("زنجیره‌ی پروکسی", color = Cream,
                fontSize = 16.sp, fontWeight = FontWeight.Bold)
            Text("کانفیگ اصلی از داخل اینا وصل می‌شه، " +
                "به ترتیب شماره (تا ۴ پرش، فقط Xray). " +
                "دوباره بزن تا برداشته بشه.",
                color = Muted, fontSize = 13.sp)
            // All Xray configs (no arbitrary 30 cap), never
            // the selected config itself: a chain through
            // itself is a loop.
            val chainCandidates = configs.filter {
                // Same gate the builder enforces
                // (ProxyChain.isCandidate): Hysteria2 /
                // kcp / quic / obfs-relay hops used to be
                // offered here and then every test/connect
                // died in validation.
                with(XrayConfigBuilder) {
                    ProxyChain.isCandidate(
                        it.toChainNode(),
                        selectedConfig?.key ?: "")
                } }
            Text(if (chainIds.isEmpty()) "زنجیره: خاموش"
                else "زنجیره: " + chainIds.mapIndexed { i, id ->
                    "${i + 1}. " + (configs.firstOrNull {
                        it.matchesRef(id) }
                        ?.displayLocation ?: id)
                }.joinToString(" ← "),
                color = Gold, fontSize = 13.sp)
            androidx.compose.foundation.lazy.LazyRow(
                Modifier.padding(top = 6.dp)) {
                item {
                    Text("خاموش",
                        color = if (chainIds.isEmpty()) Navy
                        else Muted, fontWeight = FontWeight.Bold,
                        fontSize = 13.sp,
                        modifier = Modifier.padding(end = 8.dp)
                            .clip(RoundedCornerShape(12.dp))
                            .background(
                                if (chainIds.isEmpty()) Gold
                                else GlassInner)
                            .clickable {
                                chainIds = emptyList()
                                prefs.edit()
                                    .remove("chain_config_id")
                                    .apply()
                                RealDelay.chainInUse = false
                            }.padding(horizontal = 12.dp,
                                vertical = 8.dp))
                }
                items(chainCandidates, key = { it.group + "|" + it.id }) { c ->
                    val pos = chainIds.indexOf(c.key)
                    val active = pos >= 0
                    Text((if (active) "${pos + 1}. " else "") +
                        c.displayLocation + " " +
                        c.displayProtocolLabel,
                        color = if (active) Navy else Muted,
                        fontSize = 13.sp,
                        modifier = Modifier.padding(end = 8.dp)
                            .clip(RoundedCornerShape(12.dp))
                            .background(if (active) Gold
                                else GlassInner)
                            .clickable {
                                chainIds = ChainSelection.toggle(
                                    chainIds, c.key,
                                    ProxyChain.MAX_HOPS)
                                prefs.edit().putString(
                                    "chain_config_id",
                                    ChainCodec.encode(chainIds))
                                    .apply()
                                RealDelay.chainInUse =
                                    chainIds.isNotEmpty()
                            }.padding(horizontal = 12.dp,
                                vertical = 8.dp))
                }
            }
            if (selectedConfig?.key in chainIds)
                Text("زنجیره روی خود سرور انتخاب‌شده‌ست و " +
                    "اتصال با خطا متوقف می‌شه؛ از زنجیره " +
                    "حذفش کن یا سرور دیگه‌ای انتخاب کن",
                    color = Gold, fontSize = 12.sp)
            // Happ routing profiles (subscription/paste),
            // one row per stored profile with its real group.
            val happProfiles = remember {
                HappStore.profiles(settingsContext) }
            if (happProfiles.isNotEmpty()) {
                Spacer(Modifier.height(14.dp))
                Text("مسیریابی Happ", color = Cream,
                    fontSize = 16.sp,
                    fontWeight = FontWeight.Bold)
                for (hp in happProfiles) {
                    var happOn by remember(hp.group) {
                        mutableStateOf(hp.enabled) }
                    Text("پروفایل «${hp.name}» — ${hp.group}",
                        color = Muted, fontSize = 13.sp)
                    Text(if (happOn) "روشنه" else "خاموشه",
                        color = if (happOn) Navy else Muted,
                        fontWeight = FontWeight.Bold,
                        fontSize = 13.sp,
                        modifier = Modifier.padding(top = 6.dp)
                            .clip(RoundedCornerShape(12.dp))
                            .background(if (happOn) Gold
                                else GlassInner)
                            .clickable {
                                happOn = !happOn
                                HappStore.setEnabled(
                                    settingsContext,
                                    hp.group, happOn)
                            }.padding(horizontal = 12.dp,
                                vertical = 8.dp))
                }
            }
            Spacer(Modifier.height(14.dp))
            Text("بکاپ کانفیگ‌ها", color = Cream, fontSize = 16.sp,
                fontWeight = FontWeight.Bold)
            Text("بکاپ شامل یوزر/پسورد کانفیگ‌هاست؛ جایی نفرستش " +
                "که امن نیست.",
                color = Muted, fontSize = 13.sp)
            Row(Modifier.padding(top = 8.dp)) {
                Box(Modifier.clip(RoundedCornerShape(12.dp))
                    .background(Gold).clickable {
                        // Serialize on IO (thousands of configs
                        // on the main thread froze the UI) and
                        // respect the clipboard size limit.
                        settingsScope.launch {
                            val text = withContext(
                                Dispatchers.IO) {
                                ConfigStore.serializeAll(configs) }
                            val copied = copyToClipboard(
                                settingsContext, "kaveh-backup",
                                text)
                            onStatus(if (copied)
                                "بکاپ ${configs.size} کانفیگ کپی شد"
                                else "بکاپ خیلی بزرگه و تو " +
                                    "کلیپ‌بورد جا نمی‌شه " +
                                    "(${text.length / 1024} KB)")
                        }
                    }.padding(horizontal = 16.dp, vertical = 10.dp)) {
                    Text("کپی بکاپ", color = Navy,
                        fontWeight = FontWeight.Bold, fontSize = 14.sp)
                }
                Spacer(Modifier.width(10.dp))
                Box(Modifier.clip(RoundedCornerShape(12.dp))
                    .background(GlassInner).clickable {
                        if (backupText.length > MAX_PASTE_CHARS) {
                            onStatus("متن بکاپ خیلی بزرگه")
                            return@clickable
                        }
                        settingsScope.launch {
                            val report = withContext(
                                Dispatchers.IO) {
                                ConfigStore
                                    .deserializeAllWithReport(
                                        backupText) }
                            if (report.configs.isEmpty())
                                onStatus("بکاپ معتبر نیست" +
                                    if (report.badLines > 0)
                                        " (${report.badLines} خط خراب)"
                                    else "")
                            else onImportConfigs(report.configs,
                                report.badLines)
                        }
                    }.padding(horizontal = 16.dp, vertical = 10.dp)) {
                    Text("بازیابی از متن زیر", color = Cream,
                        fontWeight = FontWeight.Bold, fontSize = 14.sp)
                }
            }
            // Backup is one config per line: the field must
            // accept/show multiple lines, not collapse them.
            Field("متن بکاپ برای بازیابی", backupText,
                singleLine = false, minLines = 4) {
                backupText = it.take(MAX_PASTE_CHARS) }
            Spacer(Modifier.height(14.dp))
            Text("چک آپدیت", color = Cream, fontSize = 16.sp,
                fontWeight = FontWeight.Bold)
            Text(updateStatus.ifBlank {
                "نسخه‌ی فعلی ${installedVersionName(settingsContext)}" },
                color = Muted, fontSize = 13.sp)
            Box(Modifier.padding(top = 8.dp)
                .clip(RoundedCornerShape(12.dp)).background(Gold)
                .clickable(enabled = !updateBusy) {
                    // Bug 42: retained APK + permission now
                    // granted -> install directly.
                    val retainedApk = pendingUpdateApk
                    val retainedSession = pendingUpdateSession
                    if (retainedApk != null &&
                        retainedSession != null &&
                        app.kaveh.vpn.update.DeltaAndroid
                            .canInstall(settingsContext)) {
                        val ok = app.kaveh.vpn.update
                            .DeltaAndroid.install(
                                settingsContext,
                                java.io.File(retainedApk),
                                retainedSession)
                        updateStatus = if (ok)
                            "نصب شروع شد؛ تأییدش کن"
                        else "نصب شروع نشد؛ فایل آپدیت " +
                            "معتبر نیست، دوباره چک کن"
                        if (!ok) {
                            pendingUpdateApk = null
                            pendingUpdateSession = null
                        }
                        return@clickable
                    }
                    // Confirm step: download only on the
                    // second tap, size already shown.
                    if (retainedSession != null &&
                        retainedApk == null) {
                        updateBusy = true
                        settingsScope.launch {
                          try {
                            val dl = app.kaveh.vpn.update
                                .DeltaAndroid.download(
                                    settingsContext,
                                    retainedSession)
                                { _, msg ->
                                    updateStatus = msg }
                            when (dl) {
                                is app.kaveh.vpn.update
                                    .DeltaAndroid
                                    .DownloadResult.Ready -> {
                                    pendingUpdateApk =
                                        dl.apkFile.absolutePath
                                    if (app.kaveh.vpn.update
                                            .DeltaAndroid
                                            .canInstall(
                                                settingsContext)) {
                                        val ok = app.kaveh
                                            .vpn.update
                                            .DeltaAndroid
                                            .install(
                                                settingsContext,
                                                dl.apkFile,
                                                retainedSession)
                                        updateStatus = if (ok)
                                            dl.messageFa +
                                                "؛ نصب شروع شد"
                                        else "نصب شروع نشد؛ " +
                                            "دوباره تلاش کن"
                                    } else {
                                        updateStatus =
                                            "دانلود تموم شد؛ " +
                                            "اجازه‌ی نصب رو " +
                                            "بده و برگرد، " +
                                            "بعد همین دکمه رو بزن"
                                        app.kaveh.vpn.update
                                            .DeltaAndroid
                                            .openInstallPermissionSettings(
                                                settingsContext)
                                    }
                                }
                                is app.kaveh.vpn.update
                                    .DeltaAndroid
                                    .DownloadResult.Failed ->
                                    updateStatus = dl.messageFa
                            }
                          } finally { updateBusy = false }
                        }
                        return@clickable
                    }
                    updateStatus = "در حال چک…"
                    updateBusy = true
                    settingsScope.launch {
                      try {
                        val check = app.kaveh.vpn.update
                            .DeltaAndroid.check(
                                settingsContext) { msg ->
                                updateStatus = msg }
                        when (check) {
                            is app.kaveh.vpn.update
                                .DeltaAndroid.CheckResult
                                .Available -> {
                                pendingUpdateSession =
                                    check.session
                                pendingUpdateApk = null
                                updateStatus =
                                    check.session.messageFa +
                                    " — برای دانلود و نصب " +
                                    "دوباره همین دکمه رو بزن"
                            }
                            else -> {
                                updateStatus = withContext(
                                    Dispatchers.IO) {
                                    val r = ResilientFetch.fetch(
                                        UpdateCheck.LATEST_URL)
                                    val rel = r.text()?.let {
                                        UpdateCheck
                                            .parseLatest(it) }
                                    when {
                                        rel == null ->
                                            "چک آپدیت نشد؛ اینترنت رو چک کن"
                                        UpdateCheck.isNewer(
                                            rel.tag,
                                            installedVersionName(
                                                settingsContext)) ->
                                            "نسخه‌ی جدید ${rel.tag} اومده: " +
                                                rel.url
                                        else ->
                                            "همین نسخه آخریشه " +
                                                "(${rel.tag})"
                                    }
                                }
                            }
                        }
                      } finally {
                        updateBusy = false
                      }
                    }
                }.padding(horizontal = 16.dp, vertical = 10.dp)) {
                Text(when {
                        pendingUpdateApk != null ->
                            "نصب آپدیت"
                        pendingUpdateSession != null ->
                            "دانلود و نصب"
                        else -> "چک کن" },
                    color = Navy,
                    fontWeight = FontWeight.Bold, fontSize = 14.sp)
            }
        }
        Text("Network", color = Gold, fontSize = 15.sp,
            fontWeight = FontWeight.Bold,
            modifier = Modifier.padding(top = 18.dp, bottom = 4.dp))
        // DNS + Test URL are real editable settings now (they were
        // dead rows); About shows version; Language is honest.
        var dnsText by remember { mutableStateOf(
            prefs.getString("dns_server", "1.1.1.1") ?: "1.1.1.1") }
        var testUrlText by remember { mutableStateOf(
            prefs.getString("test_url",
                "https://www.gstatic.com/generate_204")
                ?: "https://www.gstatic.com/generate_204") }
        Column(Modifier.fillMaxWidth().padding(vertical = 5.dp)
            .clip(RoundedCornerShape(16.dp)).background(NavyCard)
            .padding(16.dp)) {
            Text("DNS", color = Cream, fontSize = 16.sp)
            Field("DNS server", dnsText) { v ->
                dnsText = v
                // Only a complete valid resolver list is
                // saved; saving mid-typing text crashed
                // addDnsServer later. Up to four resolvers,
                // tried in order (LxBox DNS-group behaviour).
                if (DnsGroup.isValid(v)) prefs.edit()
                    .putString("dns_server",
                        DnsGroup.normalize(v)).apply()
            }
            if (!DnsGroup.isValid(dnsText))
                Text("DNS معتبر نیست؛ ذخیره نشد " +
                    "(مثل 1.1.1.1, 1.0.0.1)",
                    color = Gold, fontSize = 12.sp)
            Text("Test URL", color = Cream, fontSize = 16.sp)
            Field("Test URL", testUrlText) { v ->
                testUrlText = v
                // Real http(s) URL with a host only; "http…"
                // garbage used to be saved and broke every
                // real-delay test silently.
                if (isValidTestUrl(v)) prefs.edit()
                    .putString("test_url", v.trim()).apply()
            }
            if (!isValidTestUrl(testUrlText))
                Text("Test URL معتبر نیست؛ ذخیره نشد " +
                    "(مثل https://www.gstatic.com/generate_204)",
                    color = Gold, fontSize = 12.sp)
        }
        SplitAppsRow(prefs)
        Text("App", color = Gold, fontSize = 15.sp,
            fontWeight = FontWeight.Bold,
            modifier = Modifier.padding(top = 18.dp, bottom = 4.dp))
        Column(Modifier.fillMaxWidth().padding(vertical = 5.dp)
            .clip(RoundedCornerShape(16.dp)).background(NavyCard)
            .padding(16.dp)) {
            var shakeSens by remember { mutableStateOf(
                sanitizeShakeSensitivity(
                    prefs.getFloat("shake_sensitivity", 1.8f))) }
            Row(Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement =
                    Arrangement.SpaceBetween) {
                Text("Shake to switch", color = Cream,
                    fontSize = 16.sp,
                    modifier = Modifier.weight(1f))
                var shakeOn by rememberPrefBoolean(
                    prefs, "shake_switch")
                Switch(checked = shakeOn, onCheckedChange = {
                    shakeOn = it
                    prefs.edit().putBoolean(
                        "shake_switch", it).apply()
                })
            }
            Spacer(Modifier.height(10.dp))
            Text("Shake sensitivity",
                color = Cream, fontSize = 16.sp)
            Text("Two gentle shakes in a row switch the " +
                "server. Lower means more sensitive.",
                color = Muted, fontSize = 13.sp)
            androidx.compose.material3.Slider(
                value = shakeSens,
                onValueChange = { shakeSens = it
                    prefs.edit().putFloat("shake_sensitivity", it)
                        .apply() },
                valueRange = 1.2f..3.0f, steps = 17)
            Text("%.1f g".format(shakeSens), color = Gold,
                fontSize = 13.sp)
            Spacer(Modifier.height(14.dp))
            Text(Lang.t("زبان", "Language"), color = Cream,
                fontSize = 16.sp)
            Spacer(Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf(true to "فارسی", false to "English")
                    .forEach { (isFa, label) ->
                        val active = Lang.fa == isFa
                        Text(label,
                            color = if (active) Navy else Cream,
                            fontWeight = FontWeight.Bold,
                            modifier = Modifier
                                .clip(RoundedCornerShape(12.dp))
                                .background(if (active) Gold else GlassInner)
                                .clickable {
                                    Lang.fa = isFa
                                    prefs.edit().putString("language",
                                        if (isFa) "fa" else "en").apply()
                                }
                                .padding(horizontal = 18.dp,
                                    vertical = 9.dp))
                    }
            }
            Spacer(Modifier.height(8.dp))
            var aboutOpen by remember { mutableStateOf(false) }
            Text(Lang.t("درباره کاوه", "About Kaveh") +
                if (aboutOpen) " ▾" else " ▸",
                color = Cream, fontSize = 16.sp,
                fontWeight = FontWeight.Bold,
                modifier = Modifier.clickable {
                    aboutOpen = !aboutOpen })
            if (!aboutOpen)
                Text("Kaveh v" + installedVersionName(settingsContext),
                    color = Muted, fontSize = 13.sp)
            if (aboutOpen) {
                Spacer(Modifier.height(8.dp))
                Text(Lang.t(
                    "کاوه یه برنامه VPN برای اندرویده. " +
                    "سرور آماده نداره؛ سرور رو خودت اضافه می‌کنی: " +
                    "با لینک، اشتراک، کد QR، فایل، یوزر و پسورد " +
                    "شرکت‌های VPN، یا سرورهای رایگان VPN Gate " +
                    "که فقط ژاپنن.\n\n" +
                    "پروتکل‌ها: VLESS و VMess و Trojan و " +
                    "Shadowsocks و Hysteria2 و WireGuard و " +
                    "AmneziaWG و WARP MASQUE و SOCKS و HTTP " +
                    "با هسته Xray، به‌علاوه OpenVPN و SSTP " +
                    "و L2TP و OpenConnect.\n\n" +
                    "دکمه اتصال به همون سروری وصل می‌شه که " +
                    "خودت انتخاب کردی. دکمه طلایی «اتصال به " +
                    "بهترین سرور» همه بخش‌ها رو تست می‌کنه و " +
                    "به بهترین سروری که جواب داده وصل می‌شه. " +
                    "روی هر کارت " +
                    "هم می‌تونی جدا تست بزنی؛ سروری که جواب " +
                    "نده خطاش روش نوشته می‌شه.\n\n" +
                    "امکانات: ضدفیلتر خودکار، جدا کردن اپ‌ها " +
                    "از VPN، مستقیم رفتن سایت‌های ایرانی، " +
                    "قطع اضطراری اینترنت وقتی VPN می‌فته، " +
                    "اشتراک اتصال با پروکسی، و لاگ داخل برنامه " +
                    "برای پیدا کردن علت وصل نشدن.\n\n" +
                    "کانفیگ‌ها رمزگذاری‌شده روی خود گوشی " +
                    "ذخیره می‌شن و جایی فرستاده نمی‌شن. " +
                    "برنامه متن‌بازه و رایگانه.\n\n" +
                    "WARP کلادفلر (WireGuard مبهم‌سازی‌شده " +
                    "و MASQUE روی h3/h2) از بخش Add ساخته " +
                    "می‌شه. رفتار WARP و مهندسی DNS " +
                    "چندسروره، انتخاب چسبنده بهترین سرور " +
                    "و چک کانفیگ قبل از اتصال از LxBox " +
                    "(سازنده Leadaxe، GPL-3.0) گرفته و در " +
                    "کد خود کاوه نوشته شده.\n\n" +
                    "موتور OpenVPN از Tunnelix 2.3.1 گرفته و " +
                    "برای کاوه تغییر داده شده؛ سازنده‌اش Wolfix " +
                    "است و لایسنسش GPL-3.0-or-later است. " +
                    "متن " +
                    "کامل لایسنس و اعتبارها توی فایل‌های برنامه هست.",
                    "Kaveh is a VPN app for Android. It has " +
                    "no ready servers; you add your own: by " +
                    "link, subscription, QR code, file, VPN " +
                    "provider username and password, or the " +
                    "free VPN Gate servers (Japan only).\n\n" +
                    "Protocols: VLESS, VMess, Trojan, " +
                    "Shadowsocks, Hysteria2, WireGuard, " +
                    "AmneziaWG, WARP MASQUE, SOCKS and HTTP " +
                    "on the Xray core, plus OpenVPN, SSTP, " +
                    "L2TP and OpenConnect.\n\n" +
                    "The connect button connects to the " +
                    "server you selected. The gold best-server " +
                    "button tests every section and connects " +
                    "to the best server that answered. " +
                    "You can also test any card on " +
                    "its own; a server that does not answer " +
                    "shows its error on the card.\n\n" +
                    "Features: automatic anti-filter, " +
                    "per-app split tunnel, Iranian sites " +
                    "going direct, kill switch, connection " +
                    "sharing by proxy, and an in-app log to " +
                    "find why a connection failed.\n\n" +
                    "Configs are stored encrypted on your " +
                    "phone and are never sent anywhere. " +
                    "The app is open source and free.\n\n" +
                    "Cloudflare WARP (obfuscated WireGuard " +
                    "and MASQUE over h3/h2) is built from " +
                    "the Add tab. WARP behaviour and the " +
                    "multi-resolver DNS, sticky best-server " +
                    "selection and pre-connect config check " +
                    "follow LxBox engineering (by Leadaxe, " +
                    "GPL-3.0), reimplemented in Kaveh's own " +
                    "code.\n\n" +
                    "The OpenVPN engine is adapted from " +
                    "Tunnelix 2.3.1 by Wolfix under " +
                    "GPL-3.0-or-later; the full licence " +
                    "and attribution ship with the app."),
                    color = Muted, fontSize = 13.sp)
            }
            // Decrypt failure returns an empty password
            // and sharing/proxy fails closed in the
            // service -- never claim it is on then.
            if (prefs.getBoolean("proxy_mode", false)) {
                Spacer(Modifier.height(8.dp))
                val pw = KavehVpnService
                    .sharingPassword(prefs)
                Text(if (pw.isEmpty())
                        "رمز خوانده نشد، حالت پروکسی خاموش است"
                    else "حالت پروکسی روشنه: SOCKS5 روی " +
                        "127.0.0.1:10808 با یوزر kaveh و پسورد " +
                        pw + " — تو اپ دیگه همینو بزن.",
                    color = Gold, fontSize = 13.sp)
            }
            if (prefs.getBoolean("connection_sharing", false)) {
                Spacer(Modifier.height(8.dp))
                val pw = KavehVpnService
                    .sharingPassword(prefs)
                Text(if (pw.isEmpty())
                        "رمز خوانده نشد، اشتراک خاموش است"
                    else "اشتراک اتصال روشنه: پروکسی SOCKS5 " +
                        "آی‌پی گوشی:10808 با یوزر kaveh و پسورد " +
                        pw + " — بدون پسورد کسی وصل نمی‌شه.",
                    color = Gold, fontSize = 13.sp)
            }
        }
        Spacer(Modifier.height(12.dp))
        if (geoStatus.isNotBlank()) {
            Text(geoStatus, color = Muted, fontSize = 13.sp)
            Spacer(Modifier.height(8.dp))
        }
        Text("Kaveh v" + installedVersionName(settingsContext) + " — Xray + OpenVPN + SSTP + L2TP + " +
            "OpenConnect، جئوی کامل FDeghy فشرده تو APK",
            color = Muted, fontSize = 12.sp)
    }
}

@Composable
private fun SettingToggle(prefs: android.content.SharedPreferences,
                          key: String, label: String) {
    var value by rememberPrefBoolean(prefs, key, key == "iran_direct")
    Row(Modifier.fillMaxWidth().padding(vertical = 5.dp)
        .clip(RoundedCornerShape(16.dp)).background(NavyCard)
        .padding(horizontal = 16.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween) {
        Text(label, color = Cream, fontSize = 16.sp,
            modifier = Modifier.weight(1f))
        Switch(checked = value, onCheckedChange = {
            value = it
            prefs.edit().putBoolean(key, it).apply()
        })
    }
}

/**
 * Launcher apps, loaded lazily on IO only when a picker is
 * expanded. Both Settings pickers used to query
 * PackageManager + loadLabel for every launcher app on the
 * main thread during first composition, even collapsed.
 * Null = not loaded yet.
 */
@Composable
private fun rememberLauncherApps(expanded: Boolean):
        List<Pair<String, String>>? {
    val context = LocalContext.current
    var apps by remember {
        mutableStateOf<List<Pair<String, String>>?>(null) }
    LaunchedEffect(expanded) {
        if (!expanded || apps != null) return@LaunchedEffect
        val loaded = withContext(Dispatchers.IO) {
            try {
                // All user apps (QUERY_ALL_PACKAGES), not
                // only launcher apps: a non-launcher app
                // must be selectable for split tunnel too.
                // System apps that were never updated are
                // noise and stay out.
                val pm = context.packageManager
                pm.getInstalledApplications(0)
                    .filter { app ->
                        app.packageName != context.packageName &&
                            (app.flags and
                                android.content.pm
                                    .ApplicationInfo
                                    .FLAG_SYSTEM == 0 ||
                                app.flags and
                                android.content.pm
                                    .ApplicationInfo
                                    .FLAG_UPDATED_SYSTEM_APP != 0)
                    }
                    .map { it.packageName to
                        it.loadLabel(pm).toString() }
                    .distinctBy { it.first }
                    .sortedBy { it.second.lowercase() }
            } catch (e: Exception) { emptyList() }
        }
        // Failed/empty load is not cached forever: next
        // expand retries.
        if (loaded.isNotEmpty()) apps = loaded
    }
    return apps
}

/** Split-tunnel app picker: chosen apps bypass the VPN. */
@Composable
private fun SplitAppsRow(prefs: android.content.SharedPreferences) {
    val context = LocalContext.current
    var expanded by remember { mutableStateOf(false) }
    var selected by remember {
        mutableStateOf(prefs.getStringSet("split_packages",
            emptySet())?.toSet() ?: emptySet()) }
    val apps = rememberLauncherApps(expanded)
    Column(Modifier.fillMaxWidth().padding(vertical = 5.dp)
        .clip(RoundedCornerShape(16.dp)).background(NavyCard)
        .padding(16.dp)) {
        Text("برنامه‌های خارج از VPN (Split tunnel)",
            color = Cream, fontSize = 16.sp,
            modifier = Modifier.fillMaxWidth()
                .clickable { expanded = !expanded })
        Text("${selected.size} برنامه انتخاب شده؛ Split tunnel رو " +
            "روشن کن تا اینا مستقیم وصل شن. تغییر لیست " +
            "موقع اتصال از اتصال بعدی اعمال می‌شه.",
            color = Muted, fontSize = 12.sp)
        if (expanded) {
            if (apps == null)
                Text("در حال آوردن لیست برنامه‌ها…",
                    color = Muted, fontSize = 12.sp)
            Column(Modifier.heightIn(max = 320.dp)
                .verticalScroll(rememberScrollState())) {
                apps.orEmpty().forEach { (pkg, label) ->
                    Row(Modifier.fillMaxWidth()
                        .clickable {
                            selected = if (pkg in selected)
                                selected - pkg else selected + pkg
                            prefs.edit().putStringSet(
                                "split_packages", selected).apply()
                            warnSplitChangeWhileConnected(context)
                        }.padding(vertical = 6.dp),
                        verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(checked = pkg in selected,
                            onCheckedChange = { checked ->
                                selected = if (checked) selected + pkg
                                    else selected - pkg
                                prefs.edit().putStringSet(
                                    "split_packages", selected).apply()
                                warnSplitChangeWhileConnected(
                                    context)
                            })
                        Column {
                            Text(label, color = Cream,
                                fontSize = 15.sp)
                            Text(pkg, color = Muted,
                                fontSize = 11.sp)
                        }
                    }
                }
            }
        }
    }
}

/** Split list is read at TUN establish; changing it while
 *  connected silently did nothing (deselect = the app kept
 *  bypassing direct). Say so explicitly. */
private fun warnSplitChangeWhileConnected(
    context: android.content.Context) {
    if (app.kaveh.vpn.service.VpnState.phase ==
        app.kaveh.vpn.service.VpnPhase.CONNECTED)
        android.widget.Toast.makeText(context,
            "تغییر Split از اتصال بعدی اعمال می‌شه؛ " +
                "یه بار قطع و وصل کن",
            android.widget.Toast.LENGTH_LONG).show()
}

@Composable
private fun AutoConnectAppsRow(prefs: android.content.SharedPreferences) {
    // Experimental (Saeid: «تستی بزار»). Off by default.
    val context = LocalContext.current
    var enabled by remember {
        mutableStateOf(prefs.getBoolean("auto_connect_apps", false)) }
    var expanded by remember { mutableStateOf(false) }
    var selected by remember {
        mutableStateOf(prefs.getStringSet("auto_connect_packages",
            emptySet())?.toSet() ?: emptySet()) }
    val apps = rememberLauncherApps(expanded)
    Column(Modifier.fillMaxWidth().padding(vertical = 5.dp)
        .clip(RoundedCornerShape(16.dp)).background(NavyCard)
        .padding(horizontal = 16.dp, vertical = 8.dp)) {
        Row(Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween) {
            Column(Modifier.weight(1f).clickable { expanded = !expanded }) {
                Text("Auto-connect apps (تستی)", color = Cream,
                    fontSize = 16.sp)
                Text("برنامه‌های انتخابی رو باز کنی خودش وصل می‌شه، " +
                    "ببندی بعد چند ثانیه قطع می‌کنه. نیاز به اجازه " +
                    "Usage Access داره تا بفهمه کدوم برنامه جلوئه. " +
                    "بعد از ریبوت خودش شروع می‌شه؛ اگه گوشی نذاشت، " +
                    "بعد از ریبوت یک بار اپ را باز کن. " +
                    "⚠ اگه Always-on VPN تو تنظیمات گوشی " +
                    "روشنه، با این گزینه نجنگ: سیستم بعد از " +
                    "قطع خودکار دوباره وصل می‌کنه؛ یکی رو " +
                    "خاموش کن.",
                    color = Muted, fontSize = 12.sp)
            }
            Switch(checked = enabled, onCheckedChange = { on ->
                enabled = on
                prefs.edit().putBoolean("auto_connect_apps", on).apply()
                if (on) {
                    if (!app.kaveh.vpn.service.AutoConnectService
                            .hasUsageAccess(context)) {
                        try {
                            context.startActivity(Intent(
                                android.provider.Settings
                                    .ACTION_USAGE_ACCESS_SETTINGS)
                                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                        } catch (e: Exception) { }
                    }
                    // Foreground-service start, ISE-safe.
                    AutoConnectService.start(context)
                } else {
                    AutoConnectService.stop(context)
                }
            })
        }
        if (expanded) {
            Spacer(Modifier.height(8.dp))
            Text("برنامه‌ها رو انتخاب کن (${selected.size} انتخاب شده):",
                color = Muted, fontSize = 13.sp)
            if (apps == null)
                Text("در حال آوردن لیست برنامه‌ها…",
                    color = Muted, fontSize = 12.sp)
            Column(Modifier.heightIn(max = 320.dp)
                .verticalScroll(rememberScrollState())) {
                apps.orEmpty().forEach { (pkg, label) ->
                    Row(Modifier.fillMaxWidth()
                        .clickable {
                            selected = if (pkg in selected)
                                selected - pkg else selected + pkg
                            prefs.edit().putStringSet(
                                "auto_connect_packages", selected).apply()
                        }.padding(vertical = 6.dp),
                        verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(checked = pkg in selected,
                            onCheckedChange = { checked ->
                                selected = if (checked) selected + pkg
                                    else selected - pkg
                                prefs.edit().putStringSet(
                                    "auto_connect_packages", selected)
                                    .apply()
                            })
                        Text(label, color = Cream, fontSize = 15.sp)
                    }
                }
            }
        }
    }
}
