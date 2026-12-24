package app.kaveh.vpn.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.Context
import android.content.Intent
import android.os.IBinder
import app.kaveh.vpn.MainActivity
import app.kaveh.vpn.R
import app.kaveh.vpn.core.AppLog
import app.kaveh.vpn.core.BestPicker
import app.kaveh.vpn.core.CoreLogMask
import app.kaveh.vpn.core.EngineRouter
import app.kaveh.vpn.core.Protocol
import app.kaveh.vpn.core.ServerConfig
import app.kaveh.vpn.core.TestResultMerge
import kotlin.concurrent.thread

/**
 * Best config for auto-connect: only a FRESH proven ping
 * (TestResultMerge.isFresh, 30 min) may win. A days-old ping
 * auto-connecting to a now-dead server was the old behaviour.
 * Pure, tested.
 */
internal fun freshBestForAutoConnect(
        configs: List<ServerConfig>, nowMs: Long): ServerConfig? =
    BestPicker.pickBest(configs.filter {
        TestResultMerge.isFresh(it, nowMs) })

/**
 * Auto-connect per app (EXPERIMENTAL, Saeid: «تستی بزار»).
 * Off by default. Needs Usage Access permission (explained in UI).
 * Foreground service with a visible notification: as a plain
 * background service Android killed the watcher, and its
 * background startService calls crashed with
 * IllegalStateException. Low power: polls UsageEvents every
 * 2s ONLY while enabled, reacts only on foreground-app
 * switch. Chosen app foreground -> connect best fresh config;
 * leaving -> disconnect after 5s (only if this service
 * connected it, and only once it actually reached CONNECTED).
 * NOT live-tested yet.
 */
class AutoConnectService : Service() {
    private val running =
        java.util.concurrent.atomic.AtomicBoolean(false)
    /** True only after our pending connect reached CONNECTED;
     *  set optimistically at start it made the watcher
     *  disconnect (or claim) tunnels it never established. */
    private val connectedByUs =
        java.util.concurrent.atomic.AtomicBoolean(false)
    @Volatile private var worker: Thread? = null
    @Volatile private var connectedConfigId: String? = null
    @Volatile private var pendingConfigId: String? = null
    @Volatile private var pendingSinceMs: Long = 0
    private var leaveAtMs: Long = 0
    @Volatile private var loopStartId: Int = 0

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int,
                                startId: Int): Int {
        // Foreground first, inside the startForegroundService
        // window; without it the system kills the watcher.
        try {
            val notification = buildNotification()
            if (android.os.Build.VERSION.SDK_INT >= 34) {
                startForeground(NOTIF_ID, notification,
                    android.content.pm.ServiceInfo
                        .FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            } else {
                startForeground(NOTIF_ID, notification)
            }
        } catch (e: Exception) {
            AppLog.add("اتصال خودکار شروع نشد: " +
                CoreLogMask.mask(
                    e.message ?: e.javaClass.simpleName))
            stopSelf(startId)
            return START_NOT_STICKY
        }
        // Record newest startId even on duplicate start:
        // otherwise loop exit stopSelf(oldId) is ignored
        // by Android and the FGS lingers with no loop.
        loopStartId = startId
        if (!running.compareAndSet(false, true))
            return START_STICKY
        worker = thread(name = "kaveh-autoconnect",
            isDaemon = true) { loop() }
        return START_STICKY
    }

    private fun buildNotification(): Notification {
        val nm = getSystemService(NotificationManager::class.java)
        nm?.createNotificationChannel(
            NotificationChannel(CHANNEL, "Kaveh auto-connect",
                NotificationManager.IMPORTANCE_LOW))
        return Notification.Builder(this, CHANNEL)
            .setContentTitle("Kaveh")
            .setContentText("اتصال خودکار فعاله")
            .setContentIntent(PendingIntent.getActivity(
                this, 3,
                Intent(this, MainActivity::class.java)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or
                        Intent.FLAG_ACTIVITY_CLEAR_TOP),
                PendingIntent.FLAG_IMMUTABLE))
            .setOngoing(true)
            .setSmallIcon(R.drawable.derafsh)
            .build()
    }

    override fun onDestroy() {
        running.set(false)
        worker?.interrupt()
        // Don't leave our tunnel up with no service watching
        // it; never kill a tunnel the user started manually.
        val ours = connectedConfigId ?: pendingConfigId
        if (ours != null &&
            (connectedByUs.get() || pendingConfigId != null) &&
            (VpnState.connectedConfigId == ours ||
                VpnState.connectingConfigId == ours))
            disconnect()
        super.onDestroy()
    }

    /** Promote pending -> connectedByUs once CONNECTED, or
     *  clear it when the attempt clearly failed/was replaced,
     *  so a later manual tunnel is never claimed as ours. */
    private fun reconcilePending(now: Long) {
        val pending = pendingConfigId ?: return
        when {
            VpnState.connected &&
                    VpnState.connectedConfigId == pending -> {
                connectedByUs.set(true)
                connectedConfigId = pending
                pendingConfigId = null
            }
            VpnState.connected &&
                    VpnState.connectedConfigId != pending ->
                pendingConfigId = null // manual tunnel won
            VpnState.phase == VpnPhase.IDLE &&
                    now - pendingSinceMs > 10_000 -> {
                // Attempt failed (error/blackhole/idle):
                // reset so leaving an app later does not
                // disconnect something else.
                pendingConfigId = null
                connectedByUs.set(false)
                connectedConfigId = null
            }
        }
    }

    private fun loop() {
        val usm = getSystemService(UsageStatsManager::class.java)
        var lastPkg: String? = null
        var lastCheck = System.currentTimeMillis() - 60_000
        while (running.get()) {
            try {
                val prefs = getSharedPreferences("kaveh", MODE_PRIVATE)
                if (!prefs.getBoolean("auto_connect_apps", false)) break
                val selected = prefs.getStringSet(
                    "auto_connect_packages", emptySet()) ?: emptySet()
                val now = System.currentTimeMillis()
                reconcilePending(now)
                // Screen off: no foreground app can appear;
                // polling UsageStats every 2s all night is
                // pure battery. Sleep longer, still honour
                // the leave-disconnect below via lastCheck
                // staying put (events accumulate).
                val pm = getSystemService(
                    android.os.PowerManager::class.java)
                if (pm != null && !pm.isInteractive) {
                    // Leave-disconnect must still fire
                    // screen-off (bug 2: sleep+continue
                    // skipped it all night, tunnel stayed).
                    checkLeaveDisconnect(now)
                    Thread.sleep(15_000)
                    continue
                }
                val events = usm.queryEvents(lastCheck, now)
                lastCheck = now
                val event = UsageEvents.Event()
                var foreground: String? = null
                while (events.hasNextEvent()) {
                    events.getNextEvent(event)
                    if (event.eventType ==
                        UsageEvents.Event.ACTIVITY_RESUMED) {
                        foreground = event.packageName
                    }
                }
                if (foreground != null && foreground != lastPkg) {
                    lastPkg = foreground
                    onForeground(foreground, selected)
                }
                checkLeaveDisconnect(now)
                Thread.sleep(2000)
            } catch (e: InterruptedException) {
                break
            } catch (e: Exception) {
                try { Thread.sleep(5000) }
                catch (ie: InterruptedException) { break }
            }
        }
        running.set(false)
        // Toggled back on while this loop was exiting:
        // the duplicate start was swallowed above, so
        // restart the watcher instead of stopping.
        val prefs2 = getSharedPreferences("kaveh",
            MODE_PRIVATE)
        if (prefs2.getBoolean("auto_connect_apps", false) &&
            running.compareAndSet(false, true)) {
            worker = thread(name = "kaveh-autoconnect",
                isDaemon = true) { loop() }
            return
        }
        try { stopForeground(STOP_FOREGROUND_REMOVE) }
        catch (e: Exception) { }
        // Only stop if no newer start arrived (bug 3).
        stopSelf(loopStartId)
    }

    private fun checkLeaveDisconnect(now: Long) {
        if (leaveAtMs in 1..now &&
            (connectedByUs.get() ||
                pendingConfigId != null)) {
            val ours = connectedConfigId
                ?: pendingConfigId
            if (ours != null &&
                (VpnState.connectedConfigId == ours ||
                    VpnState.connectingConfigId == ours))
                disconnect()
            else {
                connectedByUs.set(false)
                connectedConfigId = null
                pendingConfigId = null
            }
            leaveAtMs = 0
        }
    }

    private fun onForeground(pkg: String, selected: Set<String>) {
        if (pkg == packageName) return
        if (pkg in selected) {
            leaveAtMs = 0
            // Never fight a connection already in progress
            // (manual or ours): connecting state counts too.
            if (!VpnState.connected &&
                VpnState.connectingConfigId == null &&
                VpnState.phase != VpnPhase.CONNECTING &&
                pendingConfigId == null)
                connectBest()
        } else if (connectedByUs.get() ||
                pendingConfigId != null) {
            // Disconnect a few seconds after leaving the
            // chosen app (pending counts: a connect still in
            // flight must not land and stay after leaving).
            leaveAtMs = System.currentTimeMillis() + 5000
        }
    }

    private fun connectBest() {
        val configs = try {
            SecureConfigStore.readConfigs(this)
        } catch (e: Exception) { return }
            .filter { EngineRouter.isImplemented(
                EngineRouter.engineFor(it.protocol)) }
        // Only a config with a FRESH proven ping: a stale
        // best auto-connected to a possibly dead server.
        val best = freshBestForAutoConnect(
            configs, System.currentTimeMillis()) ?: run {
            AppLog.add("اتصال خودکار: پینگ تازه‌ای نیست؛ " +
                "وصل نشدم")
            return
        }
        // Without VPN permission a background service cannot
        // establish a tunnel; don't pretend it connected.
        if (android.net.VpnService.prepare(this) != null) return
        // Pending, not connectedByUs: only a real CONNECTED
        // (reconcilePending) makes the tunnel ours.
        pendingConfigId = best.key
        pendingSinceMs = System.currentTimeMillis()
        try {
            val started = if (best.protocol == Protocol.OPENVPN) {
                // OpenVPN runs in KavehVpnService like every
                // engine; START tears the old tunnel down.
                // startIntent for OpenVPN builds no Xray JSON;
                // the compat start is background-safe.
                OpenVpnEngine.disconnect()
                KavehVpnService.startServiceCompat(this,
                    KavehVpnService.startIntent(this, best))
            } else {
                OpenVpnEngine.disconnect()
                // startIntent builds geo/JSON/decrypts chain:
                // this runs on the watcher thread, never main.
                KavehVpnService.startServiceCompat(this,
                    KavehVpnService.startIntent(this, best))
            }
            if (!started) {
                pendingConfigId = null
                connectedByUs.set(false)
                connectedConfigId = null
                VpnState.setError(
                    "اتصال خودکار شروع نشد؛ اپ رو باز کن")
            }
        } catch (e: Exception) {
            // Builder validation (SS cipher/plugin/chain) or a
            // background-start refusal: honest failure, reset
            // ownership, never a crashed watcher thread.
            pendingConfigId = null
            connectedByUs.set(false)
            connectedConfigId = null
            VpnState.setError(e.message
                ?: "این کانفیگ وصل نمی‌شه")
        }
    }

    private fun disconnect() {
        OpenVpnEngine.disconnect()
        KavehVpnService.startServiceCompat(this,
            Intent(this, KavehVpnService::class.java)
                .setAction(KavehVpnService.ACTION_STOP))
        connectedByUs.set(false)
        connectedConfigId = null
        pendingConfigId = null
    }

    companion object {
        private const val CHANNEL = "kaveh_autoconnect"
        private const val NOTIF_ID = 2

        /**
         * Background-safe start (foreground service). Catches
         * the IllegalStateException a background start used
         * to crash with; returns false so the caller can say
         * so instead of pretending the watcher runs.
         */
        fun start(context: Context): Boolean {
            return try {
                val intent = Intent(context,
                    AutoConnectService::class.java)
                if (android.os.Build.VERSION.SDK_INT >= 26)
                    context.startForegroundService(intent)
                else context.startService(intent)
                true
            } catch (e: Exception) {
                AppLog.add("اتصال خودکار شروع نشد: " +
                    CoreLogMask.mask(
                        e.message ?: e.javaClass.simpleName))
                false
            }
        }

        fun stop(context: Context) {
            try {
                context.stopService(Intent(context,
                    AutoConnectService::class.java))
            } catch (e: Exception) { }
        }

        fun hasUsageAccess(context: Context): Boolean {
            val usm = context.getSystemService(UsageStatsManager::class.java)
            val now = System.currentTimeMillis()
            val stats = usm.queryUsageStats(
                UsageStatsManager.INTERVAL_DAILY, now - 60_000, now)
            return !stats.isNullOrEmpty()
        }
    }
}
