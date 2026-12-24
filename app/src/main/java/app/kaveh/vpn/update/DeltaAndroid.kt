package app.kaveh.vpn.update

import android.content.Context
import android.content.Intent
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.core.content.FileProvider
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL
import java.util.Locale
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext

/**
 * Android layer for the delta in-app update. All trust/decision
 * logic lives in [DeltaUpdateLogic] (pure Kotlin, unit-tested);
 * this file only supplies Android facts (installed versionCode /
 * variant / APK hash / signer hash), downloads bytes over
 * HttpURLConnection, assembles in cacheDir, and hands a fully
 * verified APK to the system installer UI. No silent install.
 *
 * UI flow (Settings):
 *   val check = DeltaAndroid.check(context) { msg -> show(msg) }
 *   when (check) {
 *     is DeltaAndroid.CheckResult.Available -> show check.session
 *         .messageFa + a download button; on tap:
 *         val dl = DeltaAndroid.download(context, check.session)
 *             { percent, msg -> progressBar(percent); show(msg) }
 *         if (dl is DeltaAndroid.DownloadResult.Ready) {
 *             if (DeltaAndroid.canInstall(context))
 *                 DeltaAndroid.install(context, dl.apkFile)
 *             else DeltaAndroid.openInstallPermissionSettings(context)
 *             // after returning from settings, call install() again
 *         }
 *     is DeltaAndroid.CheckResult.NoUpdate -> show(check.messageFa)
 *     is DeltaAndroid.CheckResult.Failed   -> show(check.messageFa)
 *   }
 * Progress/status callbacks run on the main thread. Downloads do
 * not need VpnService.protect(): this runs outside the tunnel /
 * before connecting (if the VPN happens to be on, the download
 * simply goes through the tunnel and still works).
 */
object DeltaAndroid {

    /**
     * ECDSA P-256 public key (X.509 DER, base64) that signs
     * update-manifest.json. The private key lives ONLY outside
     * the repo (~/workspace/kaveh-signing/manifest-key.pem) and
     * must never ship in the app. Rotating it means shipping an
     * app update with the new pin first.
     */
    const val PINNED_MANIFEST_PUBLIC_KEY =
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEfl3PTVpgDoD5w25g/hO0m7d2nSyc2pSENreRmPCT8B/HRMQKsPp+cdWa8E+8CQkSvZmybZJtKiBYblVLBLlB7g=="

    // Same endpoint as UpdateCheck (core/Extras.kt): /releases,
    // not /releases/latest, because Kaveh ships prereleases and
    // latest excludes them. Manifest/signature asset URLs are
    // read from the API response of each release.
    const val RELEASES_API_URL =
        "https://api.github.com/repos/saeedsavaki/Kaveh-VPN/releases?per_page=30"
    const val MANIFEST_ASSET = "update-manifest.json"
    // Accepted signature asset names (first match wins).
    val SIGNATURE_ASSETS = listOf(
        "update-manifest.json.sig", "update-manifest.sig")

    private const val MAX_API_BYTES = 8L * 1024 * 1024
    private const val MAX_MANIFEST_BYTES = 1024L * 1024
    // Scan every release the API page returns: capping
    // at 5 hid a valid manifest behind newer releases
    // without one (and vice versa).
    private const val MAX_CANDIDATE_RELEASES = 30
    private const val PREFS = "delta_update"
    private const val KEY_HIGHEST_SEEN = "highest_seen_vc"
    internal const val MAX_VC_JUMP = 10_000L

    /** Clamp a stored highest-seen into
     *  [installed, installed+MAX_VC_JUMP] (bug 43). */
    internal fun clampHighestSeen(stored: Long,
            installedVc: Long): Long =
        // Beyond the jump cap = poisoned/corrupt: reset
        // to installed so legit updates flow again.
        if (stored > installedVc + MAX_VC_JUMP)
            installedVc
        else stored.coerceAtLeast(installedVc)
    private val downloadInFlight =
        java.util.concurrent.atomic.AtomicBoolean(false)
    private val DOWNLOAD_HOSTS = DeltaUpdateLogic.DEFAULT_ALLOWED_HOSTS +
        "api.github.com"

    /** A verified update offer; pass back to [download]. */
    class UpdateSession internal constructor(
        internal val plan: UpdatePlan,
        internal val installed: InstalledApp,
        val versionName: String,
        val versionCode: Long,
        /** Bytes the user will actually download (delta or full). */
        val downloadBytes: Long,
        val isDelta: Boolean,
    ) {
        val messageFa: String
            get() = "نسخه جدید هست: $versionName" +
                " — حجم دانلود: ${formatMb(downloadBytes)}"
    }

    sealed interface CheckResult {
        data class Available(val session: UpdateSession) : CheckResult
        data class NoUpdate(val messageFa: String) : CheckResult
        data class Failed(val messageFa: String) : CheckResult
    }

    sealed interface DownloadResult {
        /** Verified APK in cacheDir, ready for [install]. */
        data class Ready(val apkFile: File, val messageFa: String) :
            DownloadResult
        data class Failed(val messageFa: String) : DownloadResult
    }

    /**
     * Fetch the signed manifest from the newest GitHub releases
     * that carry one, verify it against the pinned key, and
     * decide delta/full/none via [DeltaUpdateLogic.plan]. Among
     * several releases carrying a manifest, the highest signed
     * versionCode wins (a hotfix re-release of an old line must
     * not hide the real newest).
     */
    suspend fun check(
        context: Context,
        onStatus: (messageFa: String) -> Unit = {},
    ): CheckResult = withContext(Dispatchers.IO) {
        try {
            status(onStatus, "در حال بررسی نسخه جدید…")
            val installed = installedFacts(context)
                ?: return@withContext CheckResult.Failed(
                    "اطلاعات نسخه فعلی خوانده نشد")
            val apiJson = fetchBytes(RELEASES_API_URL, MAX_API_BYTES)
                ?: return@withContext CheckResult.Failed(
                    "اتصال به سرور آپدیت برقرار نشد؛ اینترنت را بررسی کن")
            val candidates = manifestAssetUrls(apiJson)
            if (candidates.isEmpty()) {
                // No release carries a manifest yet (pre-delta
                // releases): nothing to offer, not an error.
                return@withContext CheckResult.NoUpdate(
                    "نسخه جدیدی برای دانلود درون برنامه نیست")
            }
            val prefs = context.getSharedPreferences(
                PREFS, Context.MODE_PRIVATE)
            // Bug 43: cap/clamp highest-seen so one
            // poisoned huge vc cannot block all future
            // updates forever.
            val highestSeen = clampHighestSeen(
                prefs.getLong(KEY_HIGHEST_SEEN, 0L),
                installed.versionCode)
            var best: UpdateSession? = null
            var sawNoUpdate = false
            for ((manifestUrl, sigUrl) in
                candidates.take(MAX_CANDIDATE_RELEASES)) {
                currentCoroutineContext().ensureActive()
                val manifestBytes = fetchBytes(
                    manifestUrl, MAX_MANIFEST_BYTES) ?: continue
                val sigBytes = fetchBytes(sigUrl, MAX_MANIFEST_BYTES)
                    ?: continue
                val plan = DeltaUpdateLogic.plan(
                    manifestBytes,
                    String(sigBytes, Charsets.UTF_8),
                    PINNED_MANIFEST_PUBLIC_KEY,
                    installed,
                    System.currentTimeMillis() / 1000,
                    highestSeenVersionCode = highestSeen,
                )
                when (plan) {
                    is UpdatePlan.UseDelta -> {
                        val s = UpdateSession(
                            plan, installed, plan.manifest.versionName,
                            plan.manifest.versionCode,
                            plan.delta.artifact.sizeBytes, isDelta = true)
                        if (best == null ||
                            s.versionCode > best.versionCode) best = s
                    }
                    is UpdatePlan.UseFull -> {
                        val s = UpdateSession(
                            plan, installed, plan.manifest.versionName,
                            plan.manifest.versionCode,
                            plan.full.sizeBytes, isDelta = false)
                        if (best == null ||
                            s.versionCode > best.versionCode) best = s
                    }
                    UpdatePlan.NoUpdate -> sawNoUpdate = true
                    // Bad signature / malformed / wrong signer:
                    // ignore that release; another may be valid.
                    is UpdatePlan.Reject -> Unit
                }
            }
            if (best != null &&
                best.versionCode > highestSeen &&
                best.versionCode <=
                    installed.versionCode + MAX_VC_JUMP) {
                // Persist highest ever offered: a later
                // lower offer is a rollback, not an update.
                prefs.edit().putLong(KEY_HIGHEST_SEEN,
                    best.versionCode).apply()
            }
            when {
                best != null -> CheckResult.Available(best)
                sawNoUpdate -> CheckResult.NoUpdate(
                    "همین نسخه فعلی آخرین نسخه است")
                else -> CheckResult.Failed(
                    "فایل آپدیت معتبر پیدا نشد؛ بعداً دوباره تلاش کن")
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            CheckResult.Failed("بررسی آپدیت انجام نشد؛ دوباره تلاش کن")
        }
    }

    /**
     * Download the artifact chosen in [check] (delta if offered,
     * with automatic fallback to the full APK on any delta
     * failure), assemble + verify it, and return the verified
     * APK file. [onProgress] gets 0..100 and a Persian message,
     * on the main thread.
     */
    suspend fun download(
        context: Context,
        session: UpdateSession,
        onProgress: (percent: Int, messageFa: String) -> Unit = { _, _ -> },
    ): DownloadResult = withContext(Dispatchers.IO) {
        // Single-flight: concurrent downloads shared one
        // candidate file and corrupted each other.
        if (!downloadInFlight.compareAndSet(false, true))
            return@withContext DownloadResult.Failed(
                "دانلود آپدیت در حال انجام است")
        try {
        val dir = File(context.cacheDir, "update").apply { mkdirs() }
        val candidate = File(dir, "kaveh-update.apk")
        try {
            when (val plan = session.plan) {
                is UpdatePlan.UseDelta -> {
                    val ok = tryDelta(
                        context, session, plan, dir, candidate, onProgress)
                    if (ok) return@withContext ready(candidate)
                    // Any delta failure -> full APK, same signed
                    // manifest. This is the only legal fallback.
                    candidate.delete()
                    progress(onProgress, 0,
                        "دانلود سبک نشد؛ نسخه کامل دانلود می‌شود…")
                    val full = DeltaUpdateLogic
                        .fallbackAfterDeltaFailure(plan)
                    if (tryFull(context, session, full, candidate,
                            onProgress)) {
                        ready(candidate)
                    } else {
                        candidate.delete()
                        DownloadResult.Failed(
                            "دانلود آپدیت کامل نشد؛ دوباره تلاش کن")
                    }
                }
                is UpdatePlan.UseFull -> {
                    if (tryFull(context, session, plan, candidate,
                            onProgress)) {
                        ready(candidate)
                    } else {
                        candidate.delete()
                        DownloadResult.Failed(
                            "دانلود آپدیت کامل نشد؛ دوباره تلاش کن")
                    }
                }
                else -> DownloadResult.Failed("آپدیتی برای دانلود نیست")
            }
        } catch (e: CancellationException) {
            candidate.delete()
            throw e
        } catch (e: Exception) {
            candidate.delete()
            DownloadResult.Failed("دانلود آپدیت انجام نشد؛ دوباره تلاش کن")
        }
        } finally {
            downloadInFlight.set(false)
        }
    }

    private fun ready(candidate: File) = DownloadResult.Ready(
        candidate, "دانلود تمام شد؛ برای نصب تأیید کن")

    /** True if the user already allowed installs from Kaveh. */
    fun canInstall(context: Context): Boolean =
        context.packageManager.canRequestPackageInstalls()

    /** Send the user to the "install from this source" setting. */
    fun openInstallPermissionSettings(context: Context) {
        val intent = Intent(
            Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
            Uri.parse("package:" + context.packageName),
        ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        context.startActivity(intent)
    }

    /**
     * Open the system installer for a verified APK from
     * [download]. Returns false (and opens nothing) if install
     * permission is missing — call
     * [openInstallPermissionSettings] first in that case. The
     * user confirms in the system UI; there is no silent path.
     */
    fun install(context: Context, apkFile: File): Boolean {
        if (!canInstall(context) || !apkFile.isFile) return false
        // Re-verify at install time (the file may have
        // been swapped since download): archive must be
        // this package, newer than installed, same signer.
        val installed = installedFacts(context) ?: return false
        val (signer, pkg, vc) = archiveFacts(context, apkFile)
            ?: return false
        if (pkg != installed.packageName ||
            vc <= installed.versionCode ||
            !Hashing.hashesEqual(signer,
                installed.signerSha256Hex)) return false
        val uri = FileProvider.getUriForFile(
            context, context.packageName + ".fileprovider", apkFile)
        val intent = Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(uri, "application/vnd.android.package-archive")
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        context.startActivity(intent)
        return true
    }

    /** Install with full re-verification against the
     *  signed manifest session (hash + signer + package
     *  + exact versionCode) immediately before opening
     *  the installer. Prefer this overload. */
    fun install(context: Context, apkFile: File,
                session: UpdateSession): Boolean {
        val expected = when (val plan = session.plan) {
            is UpdatePlan.UseDelta -> plan.fullFallback
            is UpdatePlan.UseFull -> plan.full
            else -> return false
        }
        if (!gate(context, session, apkFile, expected))
            return false
        return install(context, apkFile)
    }

    // ------------------------------------------------------------
    // Delta / full paths
    // ------------------------------------------------------------

    private suspend fun tryDelta(
        context: Context,
        session: UpdateSession,
        plan: UpdatePlan.UseDelta,
        dir: File,
        candidate: File,
        onProgress: (Int, String) -> Unit,
    ): Boolean {
        val deltaFile = File(dir, "kaveh-update.kvdl")
        try {
            progress(onProgress, 0, "در حال دانلود نسخه جدید…")
            if (!downloadToFile(plan.delta.artifact, deltaFile) { pct ->
                    progress(onProgress, pct, "در حال دانلود نسخه جدید…")
                }) return false
            if (!Hashing.artifactMatches(deltaFile, plan.delta.artifact))
                return false
            progress(onProgress, 100, "در حال آماده‌سازی نصب…")
            val sourceDir = File(
                context.applicationInfo.sourceDir)
            val assembled = FileByteSource(sourceDir).use { source ->
                deltaFile.inputStream().buffered().use { deltaIn ->
                    FileOutputStream(candidate).buffered().use { out ->
                        DeltaAssembler.assemble(
                            source,
                            session.installed.apkSha256Hex,
                            deltaIn, out,
                            plan.fullFallback.sha256Hex,
                        )
                    }
                }
            }
            if (assembled !is AssembleResult.Ok) return false
            return gate(context, session, candidate, plan.fullFallback)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            return false
        } finally {
            deltaFile.delete()
        }
    }

    private suspend fun tryFull(
        context: Context,
        session: UpdateSession,
        plan: UpdatePlan.UseFull,
        candidate: File,
        onProgress: (Int, String) -> Unit,
    ): Boolean {
        return try {
            progress(onProgress, 0, "در حال دانلود نسخه جدید…")
            if (!downloadToFile(plan.full, candidate) { pct ->
                    progress(onProgress, pct, "در حال دانلود نسخه جدید…")
                }) return false
            progress(onProgress, 100, "در حال آماده‌سازی نصب…")
            gate(context, session, candidate, plan.full)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            false
        }
    }

    /** Final gate: size+hash vs signed manifest AND signer match. */
    private fun gate(
        context: Context,
        session: UpdateSession,
        candidate: File,
        expectedFull: Artifact,
    ): Boolean {
        val (signer, pkg, vc) =
            archiveFacts(context, candidate) ?: return false
        return DeltaUpdateLogic.candidateReadyToInstall(
            candidate, expectedFull, signer, session.installed,
            candidatePackageName = pkg,
            candidateVersionCode = vc,
            manifestVersionCode = session.versionCode)
    }

    /** (signerSha256, packageName, versionCode) of an
     *  APK file, or null when unreadable. */
    private fun archiveFacts(context: Context, apk: File):
            Triple<String, String, Long>? {
        val info = try {
            context.packageManager.getPackageArchiveInfo(
                apk.absolutePath, signingFlags())
        } catch (e: Exception) { null } ?: return null
        val signer = signerSha256(info) ?: return null
        val pkg = info.packageName ?: return null
        val vc = if (Build.VERSION.SDK_INT >= 28)
            info.longVersionCode
        else @Suppress("DEPRECATION") info.versionCode.toLong()
        return Triple(signer, pkg, vc)
    }

    // ------------------------------------------------------------
    // Installed-app facts
    // ------------------------------------------------------------

    private fun installedFacts(context: Context): InstalledApp? {
        val pm = context.packageManager
        val pkg = context.packageName
        val info = try {
            pm.getPackageInfo(pkg, signingFlags())
        } catch (e: Exception) {
            return null
        }
        val versionCode = if (Build.VERSION.SDK_INT >= 28) {
            info.longVersionCode
        } else {
            @Suppress("DEPRECATION") info.versionCode.toLong()
        }
        // Kaveh versionCode = base * 10 + abiCode
        // (0 = universal, 1 = armeabi-v7a, 2 = arm64-v8a).
        val variant = when ((versionCode % 10).toInt()) {
            1 -> "armeabi-v7a"
            2 -> "arm64-v8a"
            else -> "universal"
        }
        val signer = signerSha256(info) ?: return null
        val sourceDir = context.applicationInfo.sourceDir ?: return null
        val apkHash = try {
            Hashing.sha256Hex(File(sourceDir))
        } catch (e: Exception) {
            return null
        }
        return InstalledApp(pkg, versionCode, variant, apkHash, signer)
    }

    private fun signingFlags(): Int =
        if (Build.VERSION.SDK_INT >= 28) {
            PackageManager.GET_SIGNING_CERTIFICATES
        } else {
            @Suppress("DEPRECATION") PackageManager.GET_SIGNATURES
        }

    private fun signerSha256(info: PackageInfo): String? {
        val cert: ByteArray = if (Build.VERSION.SDK_INT >= 28) {
            info.signingInfo?.apkContentsSigners
                ?.firstOrNull()?.toByteArray()
        } else {
            @Suppress("DEPRECATION")
            info.signatures?.firstOrNull()?.toByteArray()
        } ?: return null
        return Hashing.sha256Hex(cert)
    }

    private fun archiveSignerSha256(
        context: Context, apk: File,
    ): String? {
        val info = try {
            context.packageManager.getPackageArchiveInfo(
                apk.absolutePath, signingFlags())
        } catch (e: Exception) {
            null
        } ?: return null
        return signerSha256(info)
    }

    // ------------------------------------------------------------
    // GitHub releases API -> manifest/signature asset URLs
    // ------------------------------------------------------------

    /** (manifestUrl, signatureUrl) per non-draft release that
     *  carries both assets, in API order (newest created first). */
    internal fun manifestAssetUrls(apiJson: ByteArray):
        List<Pair<String, String>> {
        val parsed = MiniJsonParser.parse(
            String(apiJson, Charsets.UTF_8)) as? List<*> ?: return emptyList()
        val out = mutableListOf<Pair<String, String>>()
        for (item in parsed) {
            val release = item as? Map<*, *> ?: continue
            if (release["draft"] == true) continue
            val assets = release["assets"] as? List<*> ?: continue
            var manifestUrl: String? = null
            var sigUrl: String? = null
            for (assetItem in assets) {
                val asset = assetItem as? Map<*, *> ?: continue
                val name = asset["name"] as? String ?: continue
                val url = asset["browser_download_url"] as? String
                    ?: continue
                if (name == MANIFEST_ASSET) manifestUrl = url
                if (sigUrl == null && name in SIGNATURE_ASSETS) sigUrl = url
            }
            if (manifestUrl != null && sigUrl != null) {
                out.add(manifestUrl to sigUrl)
            }
        }
        return out
    }

    // ------------------------------------------------------------
    // HTTP (HttpURLConnection, manual redirects, host allow-list)
    // ------------------------------------------------------------

    private suspend fun fetchBytes(url: String, maxBytes: Long): ByteArray? {
        return try {
            openFollowingRedirects(url)?.use { input ->
                val out = java.io.ByteArrayOutputStream()
                val buf = ByteArray(64 * 1024)
                var total = 0L
                while (true) {
                    currentCoroutineContext().ensureActive()
                    val n = input.read(buf)
                    if (n < 0) break
                    total += n
                    if (total > maxBytes) return null
                    out.write(buf, 0, n)
                }
                out.toByteArray()
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            null
        }
    }

    /** Download exactly [Artifact.sizeBytes]; abort on overrun.
     *  Hash is verified by the caller (artifactMatches / gate). */
    private suspend fun downloadToFile(
        artifact: Artifact,
        dest: File,
        onPercent: suspend (Int) -> Unit,
    ): Boolean {
        var lastPercent = -1
        return try {
            val input = openFollowingRedirects(artifact.url)
                ?: return false
            input.use { stream ->
                FileOutputStream(dest).buffered().use { out ->
                    val buf = ByteArray(64 * 1024)
                    var total = 0L
                    while (true) {
                        currentCoroutineContext().ensureActive()
                        val n = stream.read(buf)
                        if (n < 0) break
                        total += n
                        if (total > artifact.sizeBytes) return false
                        out.write(buf, 0, n)
                        val pct = if (artifact.sizeBytes > 0) {
                            (total * 100 / artifact.sizeBytes).toInt()
                        } else 0
                        if (pct != lastPercent) {
                            lastPercent = pct
                            onPercent(pct)
                        }
                    }
                    total == artifact.sizeBytes
                }
            }
        } catch (e: CancellationException) {
            dest.delete()
            throw e
        } catch (e: Exception) {
            dest.delete()
            false
        }
    }

    /**
     * GET with manual redirect following (max 5 hops); every hop
     * must stay https on an allow-listed GitHub host, so a
     * redirect can never bounce the download elsewhere.
     */
    private fun openFollowingRedirects(url: String): InputStream? {
        var current = url
        repeat(6) {
            val host = DeltaUpdateLogic.httpsHostOf(current)
                ?: return null
            if (host !in DOWNLOAD_HOSTS) return null
            val conn = URL(current).openConnection() as HttpURLConnection
            conn.instanceFollowRedirects = false
            conn.connectTimeout = 15_000
            conn.readTimeout = 30_000
            conn.setRequestProperty("User-Agent", "Kaveh-Android")
            conn.setRequestProperty(
                "Accept", "application/vnd.github+json")
            when (conn.responseCode) {
                in 200..299 -> return conn.inputStream
                in 301..308 -> {
                    val location = conn.getHeaderField("Location")
                    conn.disconnect()
                    if (location.isNullOrBlank()) return null
                    current = URL(URL(current), location).toString()
                }
                else -> {
                    conn.disconnect()
                    return null
                }
            }
        }
        return null
    }

    // ------------------------------------------------------------
    // Small helpers
    // ------------------------------------------------------------

    private suspend fun status(
        onStatus: (String) -> Unit, messageFa: String,
    ) {
        withContext(Dispatchers.Main) { onStatus(messageFa) }
    }

    private suspend fun progress(
        onProgress: (Int, String) -> Unit,
        percent: Int,
        messageFa: String,
    ) {
        withContext(Dispatchers.Main) {
            onProgress(percent.coerceIn(0, 100), messageFa)
        }
    }

    internal fun formatMb(bytes: Long): String =
        String.format(Locale.US, "%.1f مگابایت", bytes / 1_000_000.0)
}
