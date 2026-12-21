package app.kaveh.vpn.service

import android.app.Service
import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.Context
import android.content.Intent
import android.os.IBinder
import app.kaveh.vpn.core.BestPicker
import app.kaveh.vpn.core.EngineRouter
import app.kaveh.vpn.core.Protocol
import kotlin.concurrent.thread

/**
 * Auto-connect per app (EXPERIMENTAL, Saeid: «تستی بزار»).
 * Off by default. Needs Usage Access permission (explained in UI).
 * Low power: polls UsageEvents every 2s ONLY while enabled, reacts
 * only on foreground-app switch. Chosen app foreground -> connect
 * best config; leaving -> disconnect after 5s (only if this service
 * connected it). NOT live-tested yet.
 */
class AutoConnectService : Service() {
    @Volatile private var running = false
    private var connectedByUs = false
    private var connectedConfigId: String? = null
    private var leaveAtMs: Long = 0

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int,
                                startId: Int): Int {
        if (running) return START_STICKY
        running = true
        thread(name = "kaveh-autoconnect", isDaemon = true) { loop() }
        return START_STICKY
    }

    override fun onDestroy() {
        running = false
        // Don't leave our tunnel up with no service watching it;
        // never kill a tunnel the user started manually.
        if (connectedByUs && connectedConfigId != null &&
            (VpnState.connectedConfigId == connectedConfigId ||
                VpnState.connectingConfigId == connectedConfigId))
            disconnect()
        super.onDestroy()
    }

    private fun loop() {
        val usm = getSystemService(UsageStatsManager::class.java)
        var lastPkg: String? = null
        var lastCheck = System.currentTimeMillis() - 60_000
        while (running) {
            try {
                val prefs = getSharedPreferences("kaveh", MODE_PRIVATE)
                if (!prefs.getBoolean("auto_connect_apps", false)) break
                val selected = prefs.getStringSet(
                    "auto_connect_packages", emptySet()) ?: emptySet()
                val now = System.currentTimeMillis()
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
                if (leaveAtMs in 1..now && connectedByUs) {
                    if (VpnState.connectedConfigId ==
                            connectedConfigId ||
                        VpnState.connectingConfigId ==
                            connectedConfigId)
                        disconnect()
                    else connectedByUs = false
                    leaveAtMs = 0
                }
                Thread.sleep(2000)
            } catch (e: InterruptedException) {
                break
            } catch (e: Exception) {
                Thread.sleep(5000)
            }
        }
        running = false
        stopSelf()
    }

    private fun onForeground(pkg: String, selected: Set<String>) {
        if (pkg == packageName) return
        if (pkg in selected) {
            leaveAtMs = 0
            if (!VpnState.connected) connectBest()
        } else if (connectedByUs) {
            // Disconnect a few seconds after leaving the chosen app.
            leaveAtMs = System.currentTimeMillis() + 5000
        }
    }

    private fun connectBest() {
        val configs = try {
            SecureConfigStore.readConfigs(this)
        } catch (e: Exception) { return }
            .filter { EngineRouter.isImplemented(
                EngineRouter.engineFor(it.protocol)) }
        val best = BestPicker.pickBest(configs)
            ?: configs.firstOrNull() ?: return
        // Without VPN permission a background service cannot
        // establish a tunnel; don't pretend it connected.
        if (android.net.VpnService.prepare(this) != null) return
        connectedByUs = true
        connectedConfigId = best.id
        if (best.protocol == Protocol.OPENVPN) {
            OpenVpnEngine.connect(this, best) { }
        } else {
            startService(KavehVpnService.startIntent(this, best))
        }
    }

    private fun disconnect() {
        OpenVpnEngine.disconnect()
        startService(Intent(this, KavehVpnService::class.java)
            .setAction(KavehVpnService.ACTION_STOP))
        connectedByUs = false
        connectedConfigId = null
    }

    companion object {
        fun hasUsageAccess(context: Context): Boolean {
            val usm = context.getSystemService(UsageStatsManager::class.java)
            val now = System.currentTimeMillis()
            val stats = usm.queryUsageStats(
                UsageStatsManager.INTERVAL_DAILY, now - 60_000, now)
            return !stats.isNullOrEmpty()
        }
    }
}
