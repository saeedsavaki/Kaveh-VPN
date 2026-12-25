package app.kaveh.vpn.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.net.TrafficStats
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.os.Process
import app.kaveh.vpn.core.AppLog
import app.kaveh.vpn.core.CoreLogMask
import app.kaveh.vpn.core.EngineKind
import app.kaveh.vpn.core.EngineRouter
import app.kaveh.vpn.core.GeoUpdater
import app.kaveh.vpn.core.OpenConnectHost
import app.kaveh.vpn.core.OpenVpnProfile
import app.kaveh.vpn.core.OpenVpnTunState
import app.kaveh.vpn.core.Protocol
import app.kaveh.vpn.core.ServerConfig
import app.kaveh.vpn.core.SsObfsTlsRelay
import app.kaveh.vpn.core.SsPlugin
import app.kaveh.vpn.core.TunRoutePlan
import app.kaveh.vpn.core.XrayConfigBuilder
import app.kaveh.vpn.core.masque.MasqueVHttp
import app.kaveh.vpn.core.ppp.L2tpClient
import app.kaveh.vpn.core.ppp.PppIpConfig
import app.kaveh.vpn.core.ppp.PppNat
import app.kaveh.vpn.core.ppp.SstpClient
import app.kaveh.vpn.core.wg.AmneziaWgClient
import app.kaveh.vpn.core.wg.WgIpConfig
import libv2ray.CoreCallbackHandler
import libv2ray.CoreController
import libv2ray.Libv2ray
import app.kaveh.vpn.core.openconnect.OcCallbacks
import app.kaveh.vpn.core.openconnect.OcCredentials
import app.kaveh.vpn.core.openconnect.OcEngine
import app.kaveh.vpn.core.openconnect.OcEngines
import app.kaveh.vpn.core.openconnect.OcIpConfig
import java.io.File

/**
 * Kill-switch hold decision, ONE rule for every failure path
 * (watchdog, invalid config, engine death, auth failure):
 * hold the blackhole only when this session actually reached
 * CONNECTED or a blackhole is already held from a switch away
 * from a connected tunnel. A first-ever connect that fails
 * (auth rejected, timeout, bad config) must release the phone,
 * never blackhole a never-connected device; and a failure
 * after a connected session must never fall back to direct.
 * Pure, tested.
 */
internal object KillSwitchPolicy {
    fun shouldHold(killSwitchOn: Boolean, wasConnected: Boolean,
                   blackholeHeld: Boolean): Boolean =
        killSwitchOn && (wasConnected || blackholeHeld)
}

/** Private DNS strict mode (bug 21): mode=hostname with a
 *  specifier. DoT :853 then bypasses the TUN DNS answer;
 *  the builder routes tun :853 to proxy and the service
 *  warns. Pure, tested. */
internal object PrivateDnsPolicy {
    fun isStrict(mode: String?, specifier: String?): Boolean =
        mode == "hostname" && !specifier.isNullOrBlank()
}

/** Health verdict (bug 22): an IP-literal URL succeeding
 *  proves the outbound, NOT DNS. A hostname URL must
 *  succeed for a green verdict, else broken DNS was
 *  masked by the 1.1.1.1 trace URL. Pure, tested. */
internal object HealthVerdictPolicy {
    fun isIpLiteralHost(host: String): Boolean =
        host.matches(Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")) ||
            ':' in host
    fun verdictOk(results: List<Pair<String, Boolean>>):
            Boolean = results.any { (host, ok) ->
        ok && !isIpLiteralHost(host) }
}

/** Proxy mode runs the Xray core with NO TUN: the fd handed to
 *  the core is always 0, never a held blackhole/TUN fd (the
 *  core reading the blackhole competed with the drain thread
 *  and routed proxy traffic into a drop-everything TUN).
 *  Pure, tested. */
internal object ProxyModePolicy {
    fun tunFdForCore(proxyMode: Boolean, heldFd: Int?): Int =
        if (proxyMode) 0 else (heldFd ?: 0)
    fun effectiveProxyMode(proxyPref: Boolean,
                           isXrayEngine: Boolean): Boolean =
        proxyPref && isXrayEngine
}

/** DNS fallback must be decided BEFORE the route plan is
 *  built: adding 1.1.1.1 to the Builder after the plan
 *  (the old WG/OpenVPN shape) gave the fallback server no
 *  host route, so in a split tunnel its queries leaked
 *  direct. Invalid entries are dropped here too: a list
 *  of only-invalid DNS used to plan zero DNS routes and
 *  then fall back unrouted. Pure, tested. */
internal object DnsFallbackPolicy {
    fun effective(dns: List<String>): List<String> =
        dns.map { it.trim() }
            .filter { TunRoutePlan.dnsRoutes(listOf(it))
                .isNotEmpty() }
            .distinct()
            .ifEmpty { listOf("1.1.1.1") }
}

/** TUN pump poll-revents classification (Linux values,
 *  inlined so it is unit-testable): POLLNVAL means the fd
 *  was closed under the pump (TUN replaced/removed) and
 *  the pump must reopen the current TUN, never fail the
 *  session; POLLERR/POLLHUP without POLLIN is likewise a
 *  dead/replaced fd, not readable data. Pure, tested. */
internal object TunPumpPolicy {
    const val POLLIN = 0x0001
    const val POLLERR = 0x0008
    const val POLLHUP = 0x0010
    const val POLLNVAL = 0x0020
    fun isReplacedOrDead(revents: Int): Boolean =
        revents and POLLNVAL != 0 ||
            (revents and (POLLERR or POLLHUP) != 0 &&
                revents and POLLIN == 0)
}

/** Underlying-network change policy (bug 4). Pure, tested.
 *  Score prefers validated, then non-cellular. A still-valid
 *  old network is kept unless the candidate scores higher
 *  (no churn on signal-strength capability updates); a lost
 *  or unvalidated old network switches to the best present.
 *  Only L2TP/SSTP auto-reconnect: their outer socket cannot
 *  survive an IP change and neither engine reconnects
 *  itself. Xray/WG/AWG dial per connection or roam (UDP),
 *  OpenConnect nc reconnects in its run loop, OpenVPN
 *  restarts via its own failure funnel; force-reconnecting
 *  those on every network flap would loop and drain
 *  battery. A minimum interval caps flap reconnects. */
internal object NetworkChangePolicy {
    const val MIN_RECONNECT_INTERVAL_MS = 15_000L
    fun score(validated: Boolean, cellular: Boolean): Int =
        (if (validated) 2 else 0) + (if (cellular) 0 else 1)
    fun shouldSwitch(oldPresent: Boolean, oldValidated: Boolean,
                     oldScore: Int, bestScore: Int,
                     sameNetwork: Boolean): Boolean = when {
        sameNetwork -> false
        !oldPresent -> true
        !oldValidated -> true
        else -> bestScore > oldScore
    }
    fun shouldReconnect(kind: EngineKind?, connected: Boolean,
                        proxyMode: Boolean, nowMs: Long,
                        lastReconnectMs: Long): Boolean =
        connected && !proxyMode &&
            (kind == EngineKind.L2TP || kind == EngineKind.SSTP) &&
            nowMs - lastReconnectMs >= MIN_RECONNECT_INTERVAL_MS
    /** Ms until a rate-limited reconnect may run (0 = now).
     *  Claude review 2026-12-24: onNetworkPick used to stamp
     *  underlying=best BEFORE this check, so a flap inside
     *  the interval dropped the reconnect forever. */
    fun reconnectWaitMs(nowMs: Long,
                        lastReconnectMs: Long): Long =
        if (lastReconnectMs <= 0L) 0L
        else (lastReconnectMs + MIN_RECONNECT_INTERVAL_MS -
            nowMs).coerceAtLeast(0L)
    /** Defer the whole network pick (retry after the wait)
     *  only when a reconnect WOULD run but for the rate
     *  limit. Other engines must not have their underlying
     *  update delayed. Pure. */
    fun shouldDeferPick(firstPick: Boolean, connected: Boolean,
                        kind: EngineKind?, proxyMode: Boolean,
                        waitMs: Long): Boolean =
        !firstPick && connected && !proxyMode && waitMs > 0 &&
            (kind == EngineKind.L2TP || kind == EngineKind.SSTP)
    const val MAX_CONSECUTIVE_NET_RECONNECTS = 3
    /** Engine died while connected (maybe before the 2s
     *  network debounce fired, clearing lastStart): schedule
     *  a delayed CHECK; it reconnects only if a network
     *  change is actually observed, so auth failures with
     *  no network change never loop. Pure. */
    fun shouldCheckNetReconnect(kind: EngineKind?,
            wasConnected: Boolean, proxyMode: Boolean,
            consecutive: Int): Boolean =
        wasConnected && !proxyMode &&
            (kind == EngineKind.L2TP || kind == EngineKind.SSTP) &&
            consecutive < MAX_CONSECUTIVE_NET_RECONNECTS
    /** Did the underlying network change around the failure?
     *  Event up to 10s before the failure (engine died from
     *  it) or any time after (callback lagged the engine),
     *  session network gone, or a different network picked. */
    fun networkChangedAround(lastNetEventMs: Long,
            failAtMs: Long, sessionNetPresent: Boolean,
            sessionNetKnown: Boolean,
            underlyingChanged: Boolean): Boolean =
        (lastNetEventMs > 0 &&
            lastNetEventMs >= failAtMs - 10_000L) ||
            (sessionNetKnown && !sessionNetPresent) ||
            underlyingChanged
}

/** Always-on VPN (Claude review 2026-12-24): Android starts
 *  the service itself with action android.net.VpnService
 *  (boot / always-on toggle). The old else-branch stopped
 *  the tunnel, and with lockdown ("block connections
 *  without VPN") the phone stayed offline. Full fix:
 *  reconnect the last connected config (identity only in
 *  prefs; secrets stay in the encrypted store); if none,
 *  fail safe with a clear notification — lockdown itself
 *  is system-enforced and only the user/system can lift
 *  it, so we must never pretend stopping releases it. */
internal object AlwaysOnPolicy {
    enum class Decision { RECONNECT, FAIL_SAFE, KEEP }
    fun decide(action: String?, phase: VpnPhase,
               hasConfig: Boolean): Decision = when {
        action != null &&
            action != android.net.VpnService.SERVICE_INTERFACE ->
            Decision.KEEP
        phase == VpnPhase.CONNECTED ||
            phase == VpnPhase.CONNECTING -> Decision.KEEP
        hasConfig -> Decision.RECONNECT
        else -> Decision.FAIL_SAFE
    }
    fun isAlwaysOnAction(action: String?): Boolean =
        action == null ||
            action == android.net.VpnService.SERVICE_INTERFACE
    /** Wait-for-network cap after reboot / network loss:
     *  data can take a while to come up; one check at 2.5s
     *  used to give up forever (Claude 2026-12-24). */
    const val NET_WAIT_CAP_MS = 60_000L
    const val NET_WAIT_STEP_MS = 3_000L
    fun shouldWaitForNetwork(netsEmpty: Boolean,
            waitedMs: Long): Boolean =
        netsEmpty && waitedMs < NET_WAIT_CAP_MS
    /** Key-lifetime expiry (IKE/GP): reconnect instead of
     *  blackholing under a dead SA. Marker in the reason. */
    fun isKeyExpiry(reason: String): Boolean =
        reason.contains("پایان عمر کلید")
}

/** Foreground notification text by phase: it used to say
 *  "Connected" during the whole CONNECTING window. Pure. */
internal object VpnNotificationText {
    fun forPhase(phase: VpnPhase, killSwitchHeld: Boolean): String =
        when {
            killSwitchHeld && phase != VpnPhase.CONNECTED ->
                "Kill switch — traffic blocked"
            phase == VpnPhase.CONNECTED -> "Connected"
            phase == VpnPhase.CONNECTING -> "Connecting…"
            else -> "Kaveh"
        }
}

/**
 * One VpnService for ALL engines, OpenVPN included:
 * - Xray family: libv2ray core reads the TUN fd directly.
 * - SSTP / L2TP-IPsec: pure-Kotlin PPP engines (core/ppp); this
 *   service pumps IP packets between TUN and the PPP session.
 * - OpenConnect family (nc/gp/pulse/f5): pure-Kotlin engines
 *   written from scratch (core/openconnect), no native lib;
 *   this service establishes the TUN from OcIpConfig.
 * - OpenVPN: lightweight Kotlin engine adapted from
 *   Tunnelix 2.3.1 (GPL-3.0-or-later; THIRD_PARTY_NOTICES.md),
 *   no libovpn3.so. This service establishes the TUN, so
 *   per-app split tunnel applies like every other engine.
 *
 * Traffic counters: exact PPP packet bytes for SSTP/L2TP; UID
 * TrafficStats delta for Xray (core owns the TUN).
 * Session end is reported via VpnState.onSessionEnd so the UI can
 * record per-config usage. NOT live-tested on a device yet.
 */
class KavehVpnService : VpnService() {

    // @Volatile: engine fields are written on the command /
    // engine threads and read cross-thread (traffic check,
    // sessionBytes, stopTunnel, closeEnginesLocked).
    @Volatile private var tunFd: ParcelFileDescriptor? = null
    @Volatile private var controller: CoreController? = null
    @Volatile private var sstp: SstpClient? = null
    @Volatile private var l2tp: L2tpClient? = null
    @Volatile private var amnezia: AmneziaWgClient? = null
    @Volatile private var ssRelay: SsObfsTlsRelay? = null
    @Volatile private var openConnect: OcEngine? = null
    @Volatile private var openVpn:
        app.kaveh.vpn.core.openvpn.TunnelixOpenVpnClient? = null
    @Volatile private var running = false
    // Generation counter: every start/stop bumps it; stale engine
    // threads from a cancelled attempt must not flip state back
    // (Saeid: second connect press stuck, VPN icon up, not
    // actually connected).
    @Volatile private var generation = 0
    /** Guards tunFd install, write and close as one
     *  unit: writeToTun used to grab the fd, then stopTunnel
     *  closed it (and the fd number could be reused) before
     *  the write landed. */
    private val tunLock = Any()
    @Volatile private var killSwitchHeld = false
        set(value) {
            field = value
            // UI (kill-switch toggle) must know a blackhole is
            // held before it may send ACTION_STOP for it.
            VpnState.killSwitchHeld = value
        }
    /** This session reached CONNECTED at least once. The
     *  kill-switch funnel keys on this, not on "a TUN exists":
     *  a TUN can be up during a first-ever CONNECTING attempt
     *  that then fails auth, and that must release. */
    @Volatile private var sessionReachedConnected = false
    /** Switch away from a connected/held tunnel: the new
     *  session has not reached CONNECTED yet, but a failure
     *  must still hold the blackhole (vc362 bug 1: Xray
     *  installTun cleared killSwitchHeld before startup()
     *  marked connected, so a failed switch leaked direct).
     *  Cleared only by markConnected / manual stop. */
    @Volatile private var heldFromPrevious = false
    /** Current session is proxy-mode (no TUN by the user's
     *  choice): a failure must never build a route-all
     *  blackhole TUN the user never asked for. */
    @Volatile private var sessionProxyMode = false
    /** Generation whose traffic check already started:
     *  repeated startup() callbacks spawned parallel
     *  checkTraffic threads racing setTraffic. */
    @Volatile private var trafficCheckGen = -1
    /** Bumped on every TUN install; the TUN pump watches it
     *  and reopens the new fd after a renegotiation instead
     *  of reading the replaced (closed) one forever. */
    @Volatile private var tunInstallSeq = 0
    /** Serializes START/STOP/BLACKHOLE handling off the main
     *  thread: engine teardown (native stopLoop, socket
     *  closes) and TUN establish must never block the UI, and
     *  a STOP followed fast by a START must run in order. */
    private val commandExecutor =
        java.util.concurrent.Executors.newSingleThreadExecutor { r ->
            Thread(r, "kaveh-vpn-commands").apply { isDaemon = true }
        }
    /** Command sequence: stopSelf must not kill the service
     *  when a newer START is already queued behind a STOP /
     *  failure (disconnect-then-fast-connect race). */
    private val latestCommandSeq =
        java.util.concurrent.atomic.AtomicInteger(0)
    @Volatile private var sessionCommandSeq = 0
    // Underlying (non-VPN) networks for setUnderlyingNetworks
    // + L2TP/SSTP reconnect on network change (bug 4).
    private val nets = java.util.concurrent.ConcurrentHashMap<
        android.net.Network, android.net.NetworkCapabilities>()
    @Volatile private var underlying: android.net.Network? = null
    /** Copy of the live START intent for auto-reconnect.
     *  Cleared on stop/failure so credentials in extras are
     *  not retained past the session. */
    @Volatile private var lastStart: Intent? = null
    @Volatile private var lastAutoReconnectMs = 0L
    /** Last network-callback event + the network the live
     *  session connected on: failSession uses both to tell
     *  a network-caused death from an auth failure. */
    @Volatile private var lastNetEventMs = 0L
    @Volatile private var sessionNetwork:
        android.net.Network? = null
    @Volatile private var consecutiveNetReconnects = 0
    /** Invalidates a pending network-reconnect check when
     *  the user starts/stops manually. */
    private val netReconnectToken =
        java.util.concurrent.atomic.AtomicInteger(0)
    /** This session was started by Android always-on: a
     *  failure must alert, lockdown may keep blocking. */
    @Volatile private var alwaysOnSession = false
    private val netHandler =
        android.os.Handler(android.os.Looper.getMainLooper())
    private val pickNetwork = Runnable { onNetworkPick() }
    private val netCallback =
        object : android.net.ConnectivityManager.NetworkCallback() {
            override fun onAvailable(n: android.net.Network) { kick() }
            override fun onCapabilitiesChanged(
                    n: android.net.Network,
                    c: android.net.NetworkCapabilities) {
                val v = android.net.NetworkCapabilities
                    .NET_CAPABILITY_VALIDATED
                val old = nets.put(n, c)
                // Signal-strength updates must not reset debounce.
                if (old == null ||
                    old.hasCapability(v) != c.hasCapability(v)) kick()
            }
            override fun onLost(n: android.net.Network) {
                nets.remove(n)
                kick()
            }
        }
    private fun kick() {
        lastNetEventMs = System.currentTimeMillis()
        netHandler.removeCallbacks(pickNetwork)
        netHandler.postDelayed(pickNetwork, 2_000)
    }

    private fun stopSelfIfLatest(seq: Int) {
        if (latestCommandSeq.get() == seq) stopSelf()
    }
    private var sessionConfigId: String? = null
    private var sessionStartMs = 0L
    private var uidRxStart = 0L
    private var uidTxStart = 0L

    override fun onStartCommand(intent: Intent?, flags: Int,
                                startId: Int): Int {
        // Foreground immediately, whatever the action: callers
        // use startForegroundService (background-safe), and a
        // STOP sent to a not-yet-running service must still
        // call startForeground inside the system window or the
        // process is killed for not starting in time. The real
        // work (engine teardown/establish, geo, JSON already
        // built by the caller on IO) runs on the command
        // executor, never on the main thread.
        VpnState.appContext = applicationContext
        try {
            startForeground(NOTIF_ID, buildNotification())
        } catch (e: Exception) {
            AppLog.add("نوتیفیکیشن سرویس شروع نشد: " +
                CoreLogMask.mask(
                    e.message ?: e.javaClass.simpleName))
        }
        val action = intent?.action
        val seq = latestCommandSeq.incrementAndGet()
        // Manual start/stop supersedes any pending
        // network-reconnect check from a dead session.
        if (!AlwaysOnPolicy.isAlwaysOnAction(action)) {
            netReconnectToken.incrementAndGet()
            // Manual start/stop ends any always-on session:
            // a later manual failure must not alert as
            // always-on (Claude 2026-12-24).
            alwaysOnSession = false
        }
        try {
            commandExecutor.execute {
                when {
                    // Android always-on start (or null-intent
                    // system restart): reconnect last config,
                    // never the old stop-and-blackhole.
                    AlwaysOnPolicy.isAlwaysOnAction(action) ->
                        handleAlwaysOn(seq)
                    action == ACTION_START ->
                        handleStart(intent!!, seq)
                    // Kill-switch blackhole handed over from an
                    // engine whose TUN we do not own: hold a
                    // route-everything TUN that drops packets
                    // until the user stops or reconnects.
                    action == ACTION_BLACKHOLE ->
                        startBlackhole(seq)
                    // STOP, null (system restart with no intent)
                    // and unknown actions: stop immediately
                    // instead of lingering foreground.
                    else -> { stopTunnel(); stopSelfIfLatest(seq) }
                }
            }
        } catch (e: Exception) {
            // Executor shut down (service being destroyed):
            // fall back to handling STOP inline rather than
            // leaving a tunnel up with no owner.
            if (action != ACTION_START &&
                !AlwaysOnPolicy.isAlwaysOnAction(action)) {
                stopTunnel(); stopSelfIfLatest(seq)
            }
        }
        return START_NOT_STICKY
    }

    /** Always-on entry: reconnect the last connected config
     *  (fallback: the selected one). Identity only was
     *  persisted; the config itself comes from the encrypted
     *  store. No config -> clear Persian alert + stop; with
     *  lockdown on, Android keeps blocking until the user
     *  connects or turns lockdown off, and the alert says
     *  exactly that instead of silently blackholing. */
    private fun handleAlwaysOn(seq: Int,
            waitStartMs: Long = System.currentTimeMillis()) {
        // After reboot the network may not be up yet:
        // wait (capped) instead of failing once forever.
        if (!hasUnderlyingNetwork() &&
            VpnState.phase == VpnPhase.IDLE &&
            AlwaysOnPolicy.shouldWaitForNetwork(true,
                System.currentTimeMillis() - waitStartMs)) {
            AppLog.add("Always-on: شبکه هنوز بالا نیومده؛ " +
                "صبر می‌کنم")
            netHandler.postDelayed({
                if (seq == latestCommandSeq.get()) try {
                    commandExecutor.execute {
                        handleAlwaysOn(seq, waitStartMs) }
                } catch (_: Exception) { }
            }, AlwaysOnPolicy.NET_WAIT_STEP_MS)
            return
        }
        val prefs = getSharedPreferences("kaveh",
            Context.MODE_PRIVATE)
        val ref = prefs.getString(
            "last_connected_config", null)
            ?: prefs.getString("selected", null)
        val cfg = ref?.let { r ->
            runCatching {
                SecureConfigStore.readConfigs(this)
                    .firstOrNull { it.matchesRef(r) }
            }.getOrNull() }
        when (AlwaysOnPolicy.decide(
                android.net.VpnService.SERVICE_INTERFACE,
                VpnState.phase, cfg != null)) {
            AlwaysOnPolicy.Decision.KEEP -> {
                AppLog.add("Always-on: اتصال فعلی سر جاشه")
                return
            }
            AlwaysOnPolicy.Decision.FAIL_SAFE -> alwaysOnFailSafe(
                seq, "Always-on روشنه ولی کانفیگ قبلی " +
                    "پیدا نشد؛ کاوه رو باز کن و دستی وصل شو. " +
                    "اگه «مسدود کردن اتصال بدون VPN» روشنه، " +
                    "تا وصل نشی اینترنت گوشی بسته می‌مونه")
            AlwaysOnPolicy.Decision.RECONNECT -> {
                alwaysOnSession = true
                AppLog.add("Always-on: وصل شدن دوباره به " +
                    "آخرین کانفیگ")
                // startIntent can throw for an invalid
                // stored config (chain/WG rules): crash
                // here left lockdown blocking everything
                // with no alert (Claude 2026-12-24).
                try {
                    handleStart(startIntent(this, cfg!!), seq)
                } catch (e: Exception) {
                    alwaysOnFailSafe(seq,
                        "Always-on: کانفیگ قبلی معتبر نیست (" +
                        CoreLogMask.mask(e.message
                            ?: e.javaClass.simpleName) +
                        ")؛ کاوه رو باز کن و دستی وصل شو. " +
                        "اگه «مسدود کردن اتصال بدون VPN» " +
                        "روشنه، تا وصل نشی اینترنت گوشی " +
                        "بسته می‌مونه")
                }
            }
        }
    }

    /** Callback map, or synchronous active-network check
     *  (callback can lag service start after reboot). */
    private fun hasUnderlyingNetwork(): Boolean {
        if (nets.isNotEmpty()) return true
        return runCatching {
            val cm = getSystemService(
                android.net.ConnectivityManager::class.java)
            val n = cm.activeNetwork ?: return false
            val c = cm.getNetworkCapabilities(n)
                ?: return false
            c.hasCapability(android.net.NetworkCapabilities
                .NET_CAPABILITY_INTERNET) &&
                c.hasCapability(android.net.NetworkCapabilities
                    .NET_CAPABILITY_NOT_VPN)
        }.getOrDefault(false)
    }

    private fun alwaysOnFailSafe(seq: Int, msg: String) {
        alwaysOnSession = false
        AppLog.add(msg)
        VpnState.setError(msg)
        postAlertNotification(msg)
        stopTunnel(); stopSelfIfLatest(seq)
    }

    /** Standalone alert (not the foreground notification):
     *  survives the service stopping, e.g. always-on with
     *  no config or a failed always-on reconnect under
     *  lockdown. */
    private fun postAlertNotification(text: String) {
        try {
            val nm = getSystemService(
                NotificationManager::class.java) ?: return
            // Separate HIGH channel: the foreground
            // channel is LOW and createNotificationChannel
            // never upgrades an existing channel, so
            // lockdown alerts were silent (bug 4).
            nm.createNotificationChannel(NotificationChannel(
                ALERT_CHANNEL, "Kaveh alerts",
                NotificationManager.IMPORTANCE_HIGH))
            nm.notify(ALERT_NOTIF_ID,
                Notification.Builder(this, ALERT_CHANNEL)
                    .setContentTitle("Kaveh")
                    .setContentText(text)
                    .setStyle(Notification.BigTextStyle()
                        .bigText(text))
                    .setContentIntent(
                        android.app.PendingIntent.getActivity(
                            this, 3,
                            Intent(this,
                                app.kaveh.vpn.MainActivity::class.java)
                                .addFlags(
                                    Intent.FLAG_ACTIVITY_NEW_TASK or
                                        Intent.FLAG_ACTIVITY_CLEAR_TOP),
                            android.app.PendingIntent
                                .FLAG_IMMUTABLE))
                    .setAutoCancel(true)
                    .setSmallIcon(
                        app.kaveh.vpn.R.drawable.derafsh)
                    .build())
        } catch (e: Exception) { }
    }

    /** Private DNS strict warning (bug 21): DoT :853 is
     *  routed to proxy by the builder, but the user should
     *  know their strict resolver now rides the tunnel
     *  (and may be slow/blocked at the exit). */
    private fun warnPrivateDnsStrict() {
        try {
            val mode = android.provider.Settings.Global
                .getString(contentResolver,
                    "private_dns_mode")
            val spec = android.provider.Settings.Global
                .getString(contentResolver,
                    "private_dns_specifier")
            if (PrivateDnsPolicy.isStrict(mode, spec))
                AppLog.add("Private DNS گوشی روی حالت " +
                    "سخت‌گیرانه‌ست ($spec)؛ کوئری‌های " +
                    "DoT از داخل تونل می‌رن. اگه DNS " +
                    "کند شد Private DNS رو خاموش/خودکار کن")
        } catch (e: Exception) { }
    }

    private fun handleStart(intent: Intent, seq: Int) {
        sessionCommandSeq = seq
        synchronized(this) {
                // Switching servers/engines: tear the old tunnel down
                // first (audit bug: old controller/TUN leaked and the
                // new core fought it for the TUN fd).
                // Idempotent: same config already connecting/
                // connected -> ignore the extra press instead of
                // tearing down and racing a restart.
                val reqId = intent.getStringExtra(EXTRA_CONFIG_ID)
                if (reqId != null && reqId == sessionConfigId &&
                    (VpnState.phase == VpnPhase.CONNECTING ||
                     VpnState.phase == VpnPhase.CONNECTED)) {
                    return
                }
                val protocolName =
                    intent.getStringExtra(EXTRA_PROTOCOL)
                val protocol = protocolName?.let {
                    runCatching { Protocol.valueOf(it) }
                        .getOrNull() }
                // Proxy mode (Xray only) has no TUN at all: a
                // held blackhole/TUN from the previous session
                // must be closed, never handed to the core and
                // never kept draining against it.
                val proxyMode = ProxyModePolicy.effectiveProxyMode(
                    intent.getBooleanExtra(EXTRA_PROXY_MODE,
                        getSharedPreferences("kaveh",
                            Context.MODE_PRIVATE)
                            .getBoolean("proxy_mode", false)),
                    protocol != null &&
                        EngineRouter.engineFor(protocol) ==
                            EngineKind.XRAY)
                // Kill-switch handover: switching away from a
                // CONNECTED tunnel (or an already-held
                // blackhole) must not open a direct-traffic
                // window while the new engine handshakes. A
                // merely-CONNECTING first attempt holds nothing.
                val holdBlackhole = !proxyMode &&
                    KillSwitchPolicy.shouldHold(
                        killSwitchOn(),
                        wasConnected = sessionReachedConnected ||
                            VpnState.phase == VpnPhase.CONNECTED,
                        blackholeHeld = killSwitchHeld)
                stopTunnel(keepTun = holdBlackhole)
                lastStart = Intent(intent)
                val gen = ++generation
                sessionReachedConnected = false
                heldFromPrevious = holdBlackhole
                sessionProxyMode = proxyMode
                if (holdBlackhole) {
                    killSwitchHeld = true
                    if (!establishBlackholeLocked(gen)) {
                        // Result was ignored: the kept old
                        // TUN (split routes!) stayed while
                        // the UI claimed blocked. Keep the
                        // held flag so any failure re-holds,
                        // and say so loudly.
                        AppLog.add("Kill switch: سیاه‌چاله " +
                            "حین سوییچ ساخته نشد؛ اگه اتصال " +
                            "جدید هم نشه ترافیک بسته می‌مونه")
                        postAlertNotification(
                            "Kill switch: بستن ترافیک حین " +
                            "سوییچ سرور نشد؛ اگه اتصال جدید " +
                            "برقرار نشه ترافیک بسته می‌مونه")
                    }
                }
                VpnState.clearError()
                VpnState.setConnecting(reqId)
                updateNotification()
                if (protocol == null) {
                    // Invalid/missing protocol extra: fail now
                    // through the funnel (a held blackhole from
                    // the previous session stays held; a
                    // first-ever attempt releases), not as a
                    // 35s watchdog zombie.
                    failSession(gen,
                        "پروتکل کانفیگ نامعتبره؛ اتصال لغو شد",
                        wasConnected = false)
                    return
                }
                sessionConfigId = intent.getStringExtra(EXTRA_CONFIG_ID)
                sessionStartMs = System.currentTimeMillis()
                uidRxStart = TrafficStats.getUidRxBytes(Process.myUid())
                uidTxStart = TrafficStats.getUidTxBytes(Process.myUid())
                // Watchdog: connecting longer than 35s = stuck
                // (OpenVPN gets 90s: connect-timeout is 30s per
                // remote and a profile may carry several, so a
                // slow-but-progressing OpenVPN connect must not
                // be killed at 35s like the other engines).
                // Same funnel as every failure: hold only if
                // connected before / blackhole held.
                val watchdogMs =
                    if (protocol == Protocol.OPENVPN) 90_000L
                    else 35_000L
                Thread {
                    Thread.sleep(watchdogMs)
                    if (gen == generation &&
                        VpnState.phase == VpnPhase.CONNECTING) {
                        failSession(gen,
                            "اتصال طول کشید و لغو شد؛ دوباره تلاش کن",
                            wasConnected = false)
                    }
                }.apply { isDaemon = true; start() }
                when (EngineRouter.engineFor(protocol)) {
                    EngineKind.XRAY -> {
                        // obfs-tls Shadowsocks: loopback relay
                        // must listen before the core dials it.
                        // The bind wait (up to 16s for the fixed
                        // port) runs OFF the service lock and
                        // the single command thread (bug 3):
                        // STOP queued behind it used to wait
                        // the whole bind. Generation + cancelled
                        // check stop a stale relay/core start.
                        val relayHost = intent
                            .getStringExtra(EXTRA_SS_RELAY_HOST)
                        val xrayJson =
                            intent.getStringExtra(EXTRA_XRAY_JSON)
                        if (xrayJson.isNullOrBlank()) {
                            failSession(gen,
                                "کانفیگ هسته ساخته نشد؛ اتصال لغو شد",
                                wasConnected = false)
                        } else if (relayHost.isNullOrBlank()) {
                            startXray(intent, xrayJson, gen)
                        } else {
                            val relay = SsObfsTlsRelay(
                                relayHost,
                                intent.getIntExtra(
                                    EXTRA_SS_RELAY_PORT, 443),
                                intent.getStringExtra(
                                    EXTRA_SS_RELAY_OBFS_HOST)
                                    ?: relayHost,
                                protect = { sock ->
                                    protect(sock) })
                            ssRelay = relay
                            Thread {
                                val err = try {
                                    relay.startExact(waitMs = 16_000,
                                        cancelled = {
                                            gen != generation })
                                    null
                                } catch (e: Exception) { e }
                                synchronized(this@KavehVpnService) {
                                    if (gen != generation) {
                                        relay.stop()
                                        if (ssRelay === relay)
                                            ssRelay = null
                                    } else if (err != null) {
                                        failSession(gen,
                                            "رله obfs شروع نشد: " +
                                                (err.message ?: err
                                                    .javaClass.simpleName),
                                            wasConnected =
                                                sessionReachedConnected)
                                    } else {
                                        startXray(intent, xrayJson, gen)
                                    }
                                }
                            }.apply {
                                isDaemon = true
                                name = "kaveh-ss-relay-bind"
                                start()
                            }
                        }
                    }
                    EngineKind.SSTP -> startSstp(intent, gen)
                    EngineKind.L2TP -> startL2tp(intent, gen)
                    EngineKind.OPENCONNECT ->
                        startOpenConnect(intent, gen)
                    EngineKind.OPENVPN ->
                        startOpenVpn(intent, gen)
                    EngineKind.AMNEZIAWG ->
                        startAmnezia(intent, gen)
                    else -> failSession(gen,
                        "موتور پشتیبانی نمی‌شه",
                        wasConnected = false)
                }
        }
    }

    /** Mark the session connected (single place so the
     *  kill-switch funnel and the notification stay
     *  truthful). The generation check is INSIDE the
     *  service lock, like the Xray startup path: a stale
     *  PPP/AWG/OpenConnect/OpenVPN callback that raced a
     *  stop/switch must not flip the new session to
     *  CONNECTED. Returns false when [gen] is stale. */
    private fun markConnected(gen: Int): Boolean =
        synchronized(this) {
            if (gen != generation) false
            else {
                sessionReachedConnected = true
                heldFromPrevious = false
                killSwitchHeld = false
                sessionNetwork = underlying
                consecutiveNetReconnects = 0
                // Identity only for always-on reconnect;
                // secrets stay in the encrypted store.
                sessionConfigId?.let { id ->
                    getSharedPreferences("kaveh",
                        Context.MODE_PRIVATE).edit()
                        .putString("last_connected_config", id)
                        .apply() }
                if (!sessionProxyMode) underlying?.let {
                    runCatching {
                        setUnderlyingNetworks(arrayOf(it)) } }
                VpnState.setConnected(true, sessionConfigId)
                updateNotification()
                true
            }
        }

    /** Debounced underlying-network pick (bug 4). Runs on
     *  the main handler; reconnect work is queued on the
     *  command executor so STOP/START order is preserved.
     *  Kill switch: handleStart holds the blackhole during
     *  the reconnect when it is on; with it off, the TUN is
     *  down during reconnect and traffic goes direct —
     *  that is the user's kill-switch choice, logged. */
    private fun onNetworkPick() {
        fun capsScore(c: android.net.NetworkCapabilities) =
            NetworkChangePolicy.score(
                c.hasCapability(android.net.NetworkCapabilities
                    .NET_CAPABILITY_VALIDATED),
                c.hasTransport(android.net.NetworkCapabilities
                    .TRANSPORT_CELLULAR))
        // No network at all: keep the old one and wait.
        val best = nets.entries.maxByOrNull { capsScore(it.value) }
            ?: return
        val old = underlying
        val oldCaps = old?.let { nets[it] }
        val oldValidated = oldCaps?.hasCapability(
            android.net.NetworkCapabilities
                .NET_CAPABILITY_VALIDATED) == true
        if (!NetworkChangePolicy.shouldSwitch(
                oldPresent = oldCaps != null,
                oldValidated = oldValidated,
                oldScore = oldCaps?.let { capsScore(it) } ?: -1,
                bestScore = capsScore(best.value),
                sameNetwork = old == best.key)) return
        val firstPick = old == null
        val intent = lastStart
        val kind = intent?.getStringExtra(EXTRA_PROTOCOL)
            ?.let { runCatching { Protocol.valueOf(it) }.getOrNull() }
            ?.let { EngineRouter.engineFor(it) }
        val now = System.currentTimeMillis()
        // Rate-limit deferral BEFORE stamping underlying
        // (Claude 2026-12-24): stamping first made the retry
        // see sameNetwork and drop the reconnect forever.
        // kick() during the wait re-arms the 2s debounce and
        // this recomputes; no loop, wait only shrinks.
        val wait = NetworkChangePolicy.reconnectWaitMs(
            now, lastAutoReconnectMs)
        if (NetworkChangePolicy.shouldDeferPick(firstPick,
                VpnState.phase == VpnPhase.CONNECTED, kind,
                sessionProxyMode, wait)) {
            netHandler.removeCallbacks(pickNetwork)
            netHandler.postDelayed(pickNetwork, wait)
            return
        }
        underlying = best.key
        if (VpnState.phase != VpnPhase.CONNECTED) return
        // First pick AFTER connected (callback lagged
        // markConnected, underlying was null there) must
        // still call setUnderlyingNetworks (bug 8); only
        // the reconnect logic is skipped for a first pick.
        if (!sessionProxyMode) runCatching {
            setUnderlyingNetworks(arrayOf(best.key)) }
        if (firstPick) return
        if (intent == null) return
        if (!NetworkChangePolicy.shouldReconnect(
                kind, connected = true,
                proxyMode = sessionProxyMode, nowMs = now,
                lastReconnectMs = lastAutoReconnectMs)) return
        lastAutoReconnectMs = now
        val gen = generation
        try {
            commandExecutor.execute {
                synchronized(this) {
                    if (gen != generation ||
                        VpnState.phase != VpnPhase.CONNECTED)
                        return@execute
                    AppLog.add("شبکه عوض شد؛ اتصال دوباره" +
                        if (killSwitchOn()) ""
                        else " (kill switch خاموشه؛ حین وصل" +
                            " دوباره ترافیک مستقیم می‌ره)")
                    // Bypass handleStart's same-config
                    // idempotent return.
                    sessionConfigId = null
                }
                handleStart(Intent(intent), sessionCommandSeq)
            }
        } catch (_: Exception) { /* executor shutting down */ }
    }

    private fun updateNotification() {
        try {
            getSystemService(NotificationManager::class.java)
                ?.notify(NOTIF_ID, buildNotification())
        } catch (e: Exception) { }
    }

    // ---------- geo (FDeghy, bundled + auto-update) ----------
    /**
     * Ensure filesDir/geo holds the newest geo we have: a downloaded
     * update (tag.txt newer than bundled) wins; otherwise extract the
     * bundled FDeghy assets. Fixes the old extract-if-missing logic
     * that would have kept stale geo forever.
     */
    fun ensureGeo(): File = XrayEnv.ensureGeo(this)

    // ---------- Xray ----------
    private fun startXray(intent: Intent, xrayJson: String,
                          gen: Int) {
        val protocol = intent.getStringExtra(EXTRA_PROTOCOL)
            ?: "" 
        val prefs = getSharedPreferences("kaveh", Context.MODE_PRIVATE)
        // Same read that built the JSON (intent extra), never a
        // second pref read that can disagree with the JSON.
        val proxyMode = intent.getBooleanExtra(EXTRA_PROXY_MODE,
            prefs.getBoolean("proxy_mode", false))
        // Activate THIS core's health pass only now that
        // it is really starting (bug 24).
        intent.getStringExtra(EXTRA_HEALTH_PASS)?.let {
            VpnState.activateHealthPass(it) }
        warnPrivateDnsStrict()
        try {
            XrayEnv.init(this)
        } catch (e: Exception) {
            failSession(gen, "هسته Xray شروع نشد: " +
                (e.message ?: e.javaClass.simpleName),
                wasConnected = false)
            return
        }
        if (proxyMode) {
            // No TUN in proxy mode, period: close any held
            // TUN/blackhole so its drain cannot compete with
            // the core and no route captures traffic.
            killSwitchHeld = false
            closeTunLocked()
        }
        if (!proxyMode) {
            // TUN shape: 172.19.0.1/30 client, virtual DNS
            // 172.19.0.2 inside the TUN subnet answered by the
            // core itself (dns-out), own app excluded so core
            // sockets cannot loop (libv2ray has no protect()).
            // WireGuard AllowedIPs decides routes PER FAMILY
            // (TunRoutePlan.wgXray): split entries route only
            // themselves, a full family captures the absent
            // family, a split family leaves the absent family
            // direct. Invalid AllowedIPs is an explicit error,
            // never a silently dropped route. Addresses go in
            // before routes and any address/route failure is
            // fatal and explicit, not a silent leak.
            val wgAllowed = intent.getStringExtra(
                EXTRA_WG_ALLOWED)?.split(',')
                ?.map { it.trim() }
                ?.filter { it.isNotEmpty() }.orEmpty()
            val plan = try {
                if (protocol == "WIREGUARD")
                    TunRoutePlan.wgXray(wgAllowed)
                else TunRoutePlan.wgXray(emptyList())
            } catch (e: IllegalArgumentException) {
                failSession(gen, e.message
                    ?: "AllowedIPs نامعتبره",
                    wasConnected = false)
                return
            }
            val wgMtu = intent.getIntExtra(EXTRA_WG_MTU, 0)
            val fd = try {
                val builder = Builder()
                    .setSession("Kaveh")
                    .setMtu(if (protocol == "WIREGUARD" ||
                            protocol == "MASQUE")
                        (if (wgMtu in 576..1500) wgMtu else 1280)
                        else 1400)
                    .addAddress("172.19.0.1", 30)
                    .addDisallowedApplication(packageName)
                if (plan.hasV6Route)
                    builder.addAddress("fd00:1::1", 126)
                for (route in plan.routes) {
                    val parts = route.split("/")
                    builder.addRoute(parts[0], parts[1].toInt())
                }
                builder.addDnsServer("172.19.0.2")
                if (android.os.Build.VERSION.SDK_INT >= 29)
                    runCatching { builder.setMetered(false) }
                applySplitTunnel(builder)
                builder.establish()
            } catch (e: Exception) {
                VpnState.setError("TUN ساخته نشد: " +
                    (e.message ?: e.javaClass.simpleName))
                null
            }
            if (fd == null) {
                // No zombie foreground service without a TUN;
                // funnel decides hold vs release.
                failSession(gen, VpnState.lastError
                    ?: "اجازه VPN نیست یا VPN دیگه‌ای فعاله",
                    wasConnected = false)
                return
            }
            if (!installTun(gen, fd)) {
                try { fd.close() } catch (e: Exception) { }
                return
            }
        }
        val ctrl = Libv2ray.newCoreController(object : CoreCallbackHandler {
            // startLoop does NOT block: upstream returns as
            // soon as the instance starts (live A17 log
            // 2026-12-23: Started -> returned -> old code
            // treated return as death and killed every Xray
            // connect). startup() is the "core is up" signal.
            // It is NOT proof traffic
            // passes (Shadowsocks dials lazily): the traffic
            // check below separates "core up" from "internet
            // works" so the next failure is diagnosable.
            override fun startup(): Long {
                synchronized(this@KavehVpnService) {
                    if (gen == generation &&
                        controller != null) {
                        markConnected(gen)
                        checkTraffic(gen, prefs)
                    }
                }
                return 0
            }
            override fun shutdown(): Long = 0
            override fun onEmitStatus(code: Long, message: String?): Long {
                // Was discarded: core status lines are the
                // first diagnostic when a connect fails.
                if (!message.isNullOrBlank() && gen == generation)
                    // Masked: core status can echo keys/UUIDs.
                    AppLog.add("هسته: " +
                        CoreLogMask.mask(message))
                return 0
            }
        })
        controller = ctrl
        VpnState.activeController = ctrl
        running = true
        // Core owns a dup of the TUN fd (detachFd hands the
        // number to the core, which closes it on stopLoop):
        // closing our PFD can never let the number be reused
        // under a still-running core.
        val fd = if (proxyMode) 0 else try {
            tunFd?.dup()?.detachFd()
                ?: throw IllegalStateException("TUN نیست")
        } catch (e: Exception) {
            // Never hand the core our own fd: it closes it
            // on stopLoop and we would close the same
            // number again (fd-reuse corruption).
            failSession(gen,
                "کپی TUN برای هسته نشد؛ اتصال لغو شد",
                wasConnected = false)
            return
        }
        AppLog.add("شروع هسته Xray؛ TUN fd=$fd" +
            if (proxyMode) " (حالت پروکسی)" else "")
        // startLoop is NON-BLOCKING upstream: it returns once
        // the instance is started. Returning is success, NOT
        // death (that misreading killed every Xray connect
        // on the A17). Synchronous under the service lock so
        // a disconnect can never race a leaked core start.
        try {
            ctrl.startLoop(xrayJson, fd)
        } catch (e: Exception) {
            if (gen != generation) return
            val wasConnected = sessionReachedConnected
            AppLog.add("خطای هسته: " + CoreLogMask.mask(
                e.message ?: e.javaClass.simpleName))
            failSession(gen, mapCoreError(e), wasConnected)
        }
    }

    /**
     * Post-connect traffic check (ZedSecure active-health
     * pattern): a real HTTPS request through the running
     * core via controller.measureDelay, with one fallback
     * URL. Separates "core started" from "traffic passes":
     * Shadowsocks with a wrong password/method or a blocked
     * server starts fine and only fails here. Result goes
     * to VpnState + AppLog; the tunnel is left up so the
     * user sees the honest state and can read the log.
     */
    /** Test URLs: user setting first, then an IP-literal
     *  URL, then hostname fallbacks. The IP literal
     *  (1.1.1.1/cdn-cgi/trace) separates "proxy exit
     *  dead" from "DNS inside the tunnel dead": SS
     *  without UDP relay and MASQUE exits failed every
     *  hostname URL while the exit itself answered, and
     *  the log could not tell the two apart. */
    private fun trafficTestUrls(
            prefs: android.content.SharedPreferences):
            List<String> = listOf(
        prefs.getString("test_url",
            "https://www.gstatic.com/generate_204")
            ?: "https://www.gstatic.com/generate_204",
        "https://1.1.1.1/cdn-cgi/trace",
        "https://www.google.com/generate_204",
        "https://cp.cloudflare.com/generate_204",
    ).distinct()

    private fun checkTraffic(gen: Int,
                             prefs: android.content.SharedPreferences) {
        if (controller == null) return
        synchronized(this) {
            if (trafficCheckGen == gen) return
            trafficCheckGen = gen
        }
        Thread {
            // Overall cap: retries + per-probe timeouts
            // must not stretch past ~60s of "checking".
            val capDeadline = System.currentTimeMillis() +
                TRAFFIC_CHECK_CAP_MS
            // Retry: one shot 0ms after start false-negatives
            // on slow servers; success clears the error.
            // Intermediate failures log the exact stage but
            // do NOT raise the final error: live 2026-12-23
            // the first failure already showed "internet
            // does not pass" and the user disconnected
            // before the retry that might have passed.
            for (attempt in 0..3) {
                if (attempt > 0) {
                    try { Thread.sleep(
                        longArrayOf(0, 5_000, 10_000, 30_000)
                            [attempt]) }
                    catch (e: Exception) { }
                }
                if (gen != generation) return@Thread
                val last = attempt == 3 ||
                    System.currentTimeMillis() +
                        TRAFFIC_CHECK_MIN_RETRY_MS >=
                        capDeadline
                if (checkTrafficOnce(gen, prefs,
                        finalAttempt = last))
                    return@Thread
                if (last) return@Thread
            }
        }.apply { isDaemon = true; start() }
    }

    /** Persian reason for a health-probe stage: what
     *  exactly did not answer, no generic guessing. */
    private fun probeStageFa(stage: String,
                             detail: String?): String {
        val d = detail?.let { CoreLogMask.mask(it) }
        return when {
            stage == "no-core" ->
                "هسته فعال نیست"
            stage.startsWith("timeout:health-inbound") ||
                stage.startsWith("io:health-inbound") ->
                "پروکسی داخلی هسته جواب نداد" +
                    (d?.let { " ($it)" } ?: "")
            stage.contains("socks-auth") ->
                "ورود به پروکسی داخلی هسته رد شد" +
                    (d?.let { " ($it)" } ?: "")
            stage.startsWith("timeout:socks-connect") ->
                "هسته نتونست از داخل این سرور به سایت تست " +
                    "وصل بشه و تایم‌اوت خورد؛ سرور جواب " +
                    "نمی‌ده، فیلتره یا مشخصاتش درسته نیست"
            stage.startsWith("io:socks-connect") ->
                "هسته نتونست از داخل این سرور به سایت تست " +
                    "وصل بشه" + (d?.let { " ($it)" } ?: "") +
                    "؛ سرور اتصال رو رد کرد یا مشخصاتش " +
                    "درسته نیست"
            stage.startsWith("timeout:tls") ->
                "اتصال از داخل سرور برقرار شد ولی TLS سایت " +
                    "تست کامل نشد و تایم‌اوت خورد"
            stage.startsWith("io:tls") ->
                "اتصال از داخل سرور برقرار شد ولی TLS سایت " +
                    "تست کامل نشد" +
                    (d?.let { " ($it)" } ?: "")
            stage == "http" ->
                "سایت تست از داخل تونل جواب داد ولی " +
                    (d ?: "HTTP نامشخص") + " برگردوند"
            stage.startsWith("timeout:http") ->
                "سایت تست از داخل تونل جواب نداد و " +
                    "تایم‌اوت خورد"
            else -> "ترافیک رد نشد (مرحله: $stage" +
                (d?.let { "، $it" } ?: "") + ")"
        }
    }

    private fun checkTrafficOnce(gen: Int,
            prefs: android.content.SharedPreferences,
            finalAttempt: Boolean): Boolean {
        run {
            val urls = trafficTestUrls(prefs)
            var lastReason: String? = null
            var ipOnlyOk = false
            for (url in urls) {
                if (gen != generation) return true
                val probe = VpnState
                    .measureActiveDelayDetailed(url)
                if (gen != generation) return true
                val ms = probe.ms ?: -1L
                if (ms > 0 && HealthVerdictPolicy
                        .isIpLiteralHost(
                            java.net.URL(url).host)) {
                    // IP answered but no hostname has yet:
                    // DNS may still be dead (bug 22). Keep
                    // probing hostname URLs.
                    ipOnlyOk = true
                    AppLog.add("چک ترافیک: آی‌پی مستقیم " +
                        "جواب داد ولی هنوز اسم دامنه‌ای " +
                        "جواب نداده؛ DNS مشکوکه")
                    continue
                }
                if (ms > 0) {
                    // Gen check + state write atomic: a
                    // check-then-set race let a stale probe
                    // clear/set the NEW session's error.
                    synchronized(this@KavehVpnService) {
                        if (gen != generation) return true
                        VpnState.setTraffic(true, ms, null)
                        VpnState.clearError()
                    }
                    // Health inbound routes straight
                    // to the proxy outbound: this proves
                    // the OUTBOUND answered, not that
                    // TUN/DNS/geo/split all work.
                    AppLog.add("چک ترافیک: خروجی پروکسی " +
                        "جواب داد (${ms}ms)")
                    return true
                }
                lastReason = probeStageFa(probe.stage,
                    probe.detail)
                AppLog.add("چک ترافیک: " +
                    "${java.net.URL(url).host} " +
                    "stage=${probe.stage}" +
                    (probe.detail?.let { " " +
                        CoreLogMask.mask(it) } ?: ""))
            }
            val reason = if (ipOnlyOk)
                "آی‌پی مستقیم جواب می‌ده ولی اسم دامنه " +
                    "حل نمی‌شه؛ DNS تونل خرابه"
                else lastReason ?: "نامشخص"
            synchronized(this@KavehVpnService) {
                if (gen != generation) return true
                VpnState.setTraffic(false, null, reason)
                if (finalAttempt)
                    VpnState.setError("وصل شد ولی اینترنت از " +
                        "تونل رد نمی‌شه؛ $reason")
            }
            if (finalAttempt) {
                AppLog.add("چک ترافیک: هسته بالا اومد ولی " +
                    "ترافیک رد نشد؛ $reason")
            } else {
                AppLog.add("چک ترافیک: هنوز ترافیک رد " +
                    "نشده؛ $reason؛ دوباره چک می‌کنم")
            }
            return false
        }
    }

    /** Same honest traffic check for PPP engines (L2TP/
     *  SSTP): IPCP up is not proof traffic passes. The
     *  request is NOT protect()ed, so it rides the TUN.
     *  Live 2026-12-23: L2TP showed Connected while no
     *  traffic passed and nothing said so. */
    private fun checkPppTraffic(gen: Int, label: String) {
        Thread {
            val capDeadline = System.currentTimeMillis() +
                TRAFFIC_CHECK_CAP_MS
            for (attempt in 0..3) {
                if (gen != generation) return@Thread
                val last = attempt == 3 ||
                    System.currentTimeMillis() +
                        TRAFFIC_CHECK_MIN_RETRY_MS >=
                        capDeadline
                if (checkPppTrafficOnce(gen, label,
                        if (last) 3 else attempt))
                    return@Thread
                if (last) return@Thread
                try { Thread.sleep(
                    longArrayOf(600, 5_000, 10_000, 30_000)
                        [attempt]) } catch (e: Exception) { }
            }
        }.apply { isDaemon = true; start() }
    }

    private fun checkPppTrafficOnce(gen: Int, label: String,
            attempt: Int): Boolean {
        run {
            try { Thread.sleep(600) } catch (e: Exception) { }
            val prefs = getSharedPreferences("kaveh",
                Context.MODE_PRIVATE)
            val urls = trafficTestUrls(prefs)
            var lastError: String? = null
            var ipOnlyOk = false
            for (url in urls) {
                if (gen != generation) return true
                try {
                    val t0 = System.currentTimeMillis()
                    val conn = java.net.URL(url)
                        .openConnection() as
                        java.net.HttpURLConnection
                    conn.connectTimeout = 12_000
                    conn.readTimeout = 12_000
                    conn.instanceFollowRedirects = false
                    val code = conn.responseCode
                    conn.disconnect()
                    if (gen != generation) return true
                    if ((code == 204 || (code in 200..299 &&
                        !url.contains("generate_204"))) &&
                        HealthVerdictPolicy.isIpLiteralHost(
                            java.net.URL(url).host)) {
                        ipOnlyOk = true
                        AppLog.add("چک ترافیک $label: آی‌پی " +
                            "جواب داد ولی اسم دامنه نه؛ " +
                            "DNS مشکوکه")
                        continue
                    }
                    if (code == 204 || (code in 200..299 &&
                        !url.contains("generate_204"))) {
                        val ms = System.currentTimeMillis() - t0
                        synchronized(this@KavehVpnService) {
                            if (gen != generation)
                                return true
                            VpnState.setTraffic(true, ms, null)
                            VpnState.clearError()
                        }
                        AppLog.add("چک ترافیک $label: اینترنت " +
                            "از داخل تونل رد شد (${ms}ms)")
                        return true
                    }
                    lastError = "HTTP $code"
                    AppLog.add("چک ترافیک $label: " +
                        "${java.net.URL(url).host} " +
                        "stage=http HTTP $code")
                } catch (e: Exception) {
                    lastError = e.message
                        ?: e.javaClass.simpleName
                    AppLog.add("چک ترافیک $label: " +
                        "${java.net.URL(url).host} " +
                        "stage=" + when (e) {
                            is java.net.UnknownHostException ->
                                "dns"
                            is java.net.SocketTimeoutException ->
                                "timeout"
                            is javax.net.ssl.SSLException ->
                                "tls"
                            else -> "io"
                        } + " " + CoreLogMask.mask(
                            lastError ?: ""))
                }
            }
            if (gen != generation) return true
            AppLog.add("چک ترافیک $label diag: " +
                "tunRead=$tunReadPackets " +
                "tunWrite=$tunWritePackets " +
                (l2tp?.dataStats() ?: sstp?.dataStats()
                    ?: "no ppp client"))
            val reason = if (ipOnlyOk)
                "آی‌پی مستقیم جواب می‌ده ولی اسم دامنه " +
                    "حل نمی‌شه؛ DNS تونل خرابه"
                else lastError?.let {
                    CoreLogMask.mask(it) } ?: "نامشخص"
            synchronized(this@KavehVpnService) {
                if (gen != generation) return true
                VpnState.setTraffic(false, null, reason)
                if (attempt >= 3)
                    VpnState.setError("وصل شد ولی اینترنت از " +
                        "تونل رد نمی‌شه؛ $reason")
            }
            if (attempt >= 3) {
                AppLog.add("چک ترافیک $label: وصل شد ولی " +
                    "ترافیک رد نشد ($reason)")
            } else {
                AppLog.add("چک ترافیک $label: هنوز ترافیک " +
                    "رد نشده ($reason)؛ دوباره چک می‌کنم")
            }
            return false
        }
    }

    /** Persian, secret-free version of a core start error. */
    private fun mapCoreError(e: Exception): String {
        val m = (e.message ?: "").lowercase()
        return when {
            "unknown cipher" in m ->
                "روش رمز این کانفیگ رو هسته قبول نمی‌کنه"
            "invalid key" in m || "bad key" in m ->
                "کلید/پسورد این کانفیگ درست نیست"
            "password is not specified" in m ->
                "پسورد این کانفیگ خالیه"
            "geoip" in m || "geosite" in m ->
                "فایل geo هسته مشکل داره؛ دوباره تلاش کن"
            "address already in use" in m ->
                "پورت پروکسی داخلی اشغاله؛ اپ رو ببند و باز کن"
            "permission" in m || "operation not permitted" in m ->
                "هسته اجازه ساخت تونل نگرفت"
            else -> "هسته Xray شروع نشد؛ جزئیات تو لاگه"
        }
    }

    /** Per-app split tunnel parity for every engine: the
     *  bypass list used to apply only to Xray/AmneziaWG, so
     *  SSTP/L2TP/OpenConnect silently routed bypassed apps
     *  through the tunnel anyway. */
    private fun applySplitTunnel(builder: Builder) {
        val prefs = getSharedPreferences("kaveh",
            Context.MODE_PRIVATE)
        if (!prefs.getBoolean("split_tunnel", false)) return
        val bypass = prefs.getStringSet("split_packages",
            emptySet()) ?: emptySet()
        for (pkg in bypass)
            if (pkg != packageName)
                runCatching {
                    builder.addDisallowedApplication(pkg) }
    }

    // ---------- PPP engines (SSTP / L2TP) ----------
    /*
     * Establish the PPP TUN (see establishPppTun below). through the fallback ladder in
     * [TunRoutePlan.pppVariants]. Live A17 2026-12-23:
     * IPCP up, then establish() threw "Cannot set address"
     * on every L2TP attempt while the Xray TUN shape
     * established fine on the same phone. One shape, one
     * opaque system exception, dead tunnel — so each rung
     * is the reference PPP shape (local/32, default route,
     * negotiated DNS, no synthetic IPv6 address/route and
     * NO allowFamily(AF_INET6) — that call would let IPv6
     * bypass the VPN, the opposite of capturing it; an
     * unconfigured family is blocked). Later rungs vary
     * prefix/DNS count for diagnosis and the log records
     * which rung the system accepted. No rung leaks IPv6.
     *
     * First rung keeps the seamless handover (a held
     * kill-switch TUN stays until the new interface is
     * up). If it fails AND an old TUN is still held, the
     * old TUN is closed before the next rung: a duplicate
     * local address on the still-open old interface is one
     * of the suspects, and a dead PPP tunnel is worse than
     * the milliseconds-wide handover gap.
     */
    /** Synthetic-NAT state for the current PPP session
     *  (last TUN rung only): TUN address <-> IPCP local
     *  address, valid only for [pppNatGen]. A new
     *  generation can never inherit a stale NAT pair. */
    @Volatile private var pppNatGen = -1
    @Volatile private var pppNatLocalIp: String? = null
    @Volatile private var pppNatSyntheticIp: String? = null

    private fun pppOutbound(gen: Int,
                            packet: ByteArray): ByteArray {
        val local = pppNatLocalIp
        val synthetic = pppNatSyntheticIp
        return if (gen == pppNatGen && local != null &&
                synthetic != null)
            PppNat.rewriteOutbound(packet, synthetic, local)
        else packet
    }

    private fun pppInbound(gen: Int,
                           packet: ByteArray): ByteArray {
        val local = pppNatLocalIp
        val synthetic = pppNatSyntheticIp
        return if (gen == pppNatGen && local != null &&
                synthetic != null)
            PppNat.rewriteInbound(packet, local, synthetic)
        else packet
    }

    private fun sameSubnet(a: String, b: String,
                           prefix: Int): Boolean {
        fun bits(ip: String): Long? {
            val parts = ip.split('.')
            if (parts.size != 4) return null
            var value = 0L
            for (part in parts) {
                val octet = part.toIntOrNull()
                    ?.takeIf { it in 0..255 } ?: return null
                value = (value shl 8) or octet.toLong()
            }
            return value
        }
        val av = bits(a) ?: return false
        val bv = bits(b) ?: return false
        if (prefix <= 0) return true
        val mask = (0xffffffffL shl (32 - prefix)) and
            0xffffffffL
        return (av and mask) == (bv and mask)
    }

    private fun establishPppTun(cfg: PppIpConfig, gen: Int):
            ParcelFileDescriptor? {
        pppNatGen = -1
        pppNatLocalIp = null
        pppNatSyntheticIp = null
        // Diagnostic for the next A17 log: is the IPCP
        // address already assigned to another interface,
        // or inside an underlying interface's subnet?
        // Interface names/prefixes only, no other IPs.
        runCatching {
            val hits = mutableListOf<String>()
            val ifaces = java.net.NetworkInterface
                .getNetworkInterfaces()
            while (ifaces.hasMoreElements()) {
                val iface = ifaces.nextElement()
                for (addr in iface.interfaceAddresses) {
                    val host = addr.address.hostAddress
                        ?: continue
                    if (host == cfg.localIp)
                        hits += "${iface.name}=local"
                    else if (':' !in host &&
                            addr.networkPrefixLength in 0..30 &&
                            sameSubnet(host, cfg.localIp,
                                addr.networkPrefixLength
                                    .toInt()))
                        hits += "${iface.name}/" +
                            addr.networkPrefixLength
                }
            }
            val held = synchronized(tunLock) {
                tunFd != null }
            AppLog.add("PPP TUN diagnostic: " +
                "heldTun=$held local=${cfg.localIp} " +
                "overlap=" +
                hits.ifEmpty { listOf("none") })
        }
        val variants = TunRoutePlan.pppVariants(
            cfg.localIp, cfg.dns1, cfg.dns2)
        var lastError: Exception? = null
        for ((index, variant) in variants.withIndex()) {
            if (index > 0) {
                val heldOld = synchronized(tunLock) {
                    tunFd != null }
                if (heldOld) {
                    AppLog.add("PPP TUN: بستن TUN قبلی قبل " +
                        "از تلاش بعدی (آدرس تکراری روی " +
                        "اینترفیس قبلی ممکنه علت رد باشه)")
                    closeTunLocked()
                    killSwitchHeld = false
                    // netd teardown is async: establishing
                    // instantly can still see the old
                    // interface's address and fail with
                    // "Cannot set address".
                    try { Thread.sleep(300) }
                    catch (e: Exception) { }
                }
            }
            var stage = "builder"
            try {
                val builder = Builder()
                    .setSession("Kaveh")
                stage = "setMtu"
                if (variant.mtu != 0)
                    builder.setMtu((variant.mtu ?: cfg.mtu)
                        .coerceIn(576, 1280))
                stage = "addAddress"
                for ((ip, prefix) in variant.addresses)
                    builder.addAddress(ip, prefix)
                stage = "addRoute"
                for (route in variant.routes) {
                    val parts = route.split("/")
                    builder.addRoute(parts[0],
                        parts[1].toInt())
                }
                stage = "addDnsServer"
                var dnsOk = 0
                for (server in variant.dns)
                    if (runCatching {
                            builder.addDnsServer(server)
                        }.isSuccess) dnsOk++
                if (dnsOk == 0) builder.addDnsServer("1.1.1.1")
                stage = "splitTunnel"
                applySplitTunnel(builder)
                // Tunnelix/Xray parity: the VPN network
                // itself is not metered.
                if (android.os.Build.VERSION.SDK_INT >= 29)
                    runCatching { builder.setMetered(false) }
                stage = "establish"
                // Outer sockets are protect()ed individually,
                // so the app itself stays in the tunnel for
                // leak checks / speed tests.
                val fd = builder.establish()
                if (fd != null) {
                    if (variant.natLocalIp != null) {
                        pppNatGen = gen
                        pppNatLocalIp = variant.natLocalIp
                        pppNatSyntheticIp =
                            variant.addresses.first().first
                        AppLog.add("PPP TUN: آدرس IPCP روی " +
                            "TUN رد شد؛ آدرس مصنوعی " +
                            "${pppNatSyntheticIp} با NAT به " +
                            "${variant.natLocalIp} فعال شد")
                    }
                    AppLog.add("PPP TUN ساخته شد " +
                        "(variant=${variant.name} " +
                        "addr=${variant.addresses} " +
                        "dns=${variant.dns.size} " +
                        "routes=${variant.routes.size} " +
                        "mtu=${cfg.mtu.coerceIn(576, 1280)})")
                    return fd
                }
                lastError = IllegalStateException(
                    "establish null برگردوند")
                AppLog.add("PPP TUN variant=${variant.name} " +
                    "ساخته نشد: اجازه VPN نیست یا VPN " +
                    "دیگه‌ای فعاله")
            } catch (e: Exception) {
                lastError = e
                AppLog.add("PPP TUN variant=${variant.name} " +
                    "stage=$stage " +
                    "رد شد: " + e.javaClass.simpleName +
                    ": " + CoreLogMask.mask(
                        e.message ?: "") +
                    " addr=${variant.addresses} " +
                    "dns=${variant.dns} " +
                    "routes=${variant.routes}")
            }
        }
        throw IllegalStateException(
            "همه شکل‌های TUN رد شدن؛ آخرین خطا: " +
                (lastError?.message
                    ?: lastError?.javaClass?.simpleName
                    ?: "نامشخص"))
    }

    /** Pump TUN -> engine. Engine -> TUN is writeToTun.
     *  Watches [tunInstallSeq]: when a renegotiation installs
     *  a replacement TUN (installTun closes the old fd), the
     *  pump reopens the NEW fd instead of dying on / reading
     *  the replaced one. (fd, seq) are read atomically under
     *  [tunLock]: reading them separately could pair the OLD
     *  fd with the NEW seq, so the seq check never fired and
     *  the pump polled a closed fd forever. POLLNVAL (fd
     *  closed under us) is a replacement signal, not a dead
     *  tunnel: reopen, never failSession for it. */
    private fun startTunPump(gen: Int, send: (ByteArray) -> Unit) {
        if (gen != generation) return
        running = true
        Thread {
            val buf = ByteArray(32767)
            while (running && gen == generation) {
                val (fd, seq) = synchronized(tunLock) {
                    tunFd to tunInstallSeq }
                if (fd == null) break
                // Os.read directly: a FileInputStream over
                // the TUN fd is never closed here, and its
                // cleaner/finalizer could later close the
                // fd NUMBER after reuse by a new TUN.
                // Android VpnService TUN fd is NON-BLOCKING:
                // read() returns 0 when the queue is empty
                // (ToyVpn pattern). The old `n <= 0 break`
                // killed this reader on the first idle read
                // — connected, TUN up, zero outbound traffic
                // for every startTunPump engine (L2TP/SSTP/
                // AWG/OpenVPN/OpenConnect; Xray core reads
                // its own fd, which is why WARP worked).
                // Poll with timeout: idle costs no CPU and
                // generation/install changes are rechecked.
                // Once readable, DRAIN until EAGAIN/0 before
                // polling again: one packet per poll added a
                // syscall round-trip (and up to a scheduler
                // quantum) per packet under load.
                val waitFor = android.system.StructPollfd()
                waitFor.fd = fd.fileDescriptor
                waitFor.events =
                    android.system.OsConstants.POLLIN.toShort()
                var firstLogged = false
                var tunEof = false
                try {
                    while (running && gen == generation &&
                            seq == tunInstallSeq && !tunEof) {
                        val ready = try {
                            android.system.Os.poll(
                                arrayOf(waitFor), 500)
                        } catch (e: Exception) {
                            if (seq != tunInstallSeq ||
                                gen != generation || !running)
                                break
                            Thread.sleep(10); continue
                        }
                        if (ready == 0) continue
                        val rev = waitFor.revents.toInt()
                        // POLLNVAL/POLLERR/POLLHUP with no
                        // readable data: fd replaced/closed
                        // under us. Break to the outer loop,
                        // which reopens the current TUN (or
                        // exits if none / generation moved).
                        if (TunPumpPolicy
                                .isReplacedOrDead(rev)) break
                        // Drain loop.
                        while (running && gen == generation &&
                                seq == tunInstallSeq) {
                            val n = try {
                                android.system.Os.read(
                                    fd.fileDescriptor, buf,
                                    0, buf.size)
                            } catch (e: Exception) {
                                // EAGAIN = queue drained.
                                if (seq == tunInstallSeq &&
                                    gen == generation &&
                                    running &&
                                    (e.message?.contains(
                                        "EAGAIN") == true))
                                    break
                                throw e
                            }
                            if (n < 0) { tunEof = true; break }
                            if (n == 0) break // drained
                            if (!firstLogged) {
                                firstLogged = true
                                AppLog.add("TUN: اولین بسته " +
                                    "خروجی خونده شد ($n بایت)")
                            }
                            tunReadPackets++
                            try {
                                send(buf.copyOf(n))
                            } catch (e: Exception) {
                                // One transient send failure
                                // drops this packet only;
                                // killing the tunnel for it
                                // was the bug. Logged once
                                // per generation: a dead
                                // peer otherwise floods the
                                // log per packet.
                                if (gen != generation ||
                                    !running) throw e
                                if (sendDropLogGen != gen) {
                                    sendDropLogGen = gen
                                    AppLog.add(
                                        "send packet dropped: " +
                                        (e.message
                                            ?: e.javaClass
                                                .simpleName))
                                }
                            }
                        }
                    }
                } catch (e: Exception) {
                    if (seq != tunInstallSeq &&
                        gen == generation && running)
                        continue // replaced TUN: reopen new fd
                    // Send/read failure while still current =
                    // dead tunnel; surface it via the funnel
                    // instead of a silent blackhole.
                    if (gen == generation && running) {
                        failSession(gen, "تونل قطع شد: " +
                            (e.message
                                ?: e.javaClass.simpleName),
                            wasConnected =
                                sessionReachedConnected)
                    }
                    break
                }
                if (seq == tunInstallSeq) break
                // TUN was replaced under us: loop and pump
                // the new fd.
            }
        }.apply { isDaemon = true; start() }
    }

    // Data-path counters: next A17 log must prove where
    // packets die (TUN read vs engine vs TUN write).
    @Volatile private var tunReadPackets = 0L
    @Volatile private var tunWritePackets = 0L
    @Volatile private var tunWriteErrorGen = -1
    /** Generation whose first dropped send was logged. */
    @Volatile private var sendDropLogGen = -1

    /** Install [fd] as the current TUN under [tunLock], only
     *  if [gen] is still current. Returns false when stale
     *  (caller closes the fd). A replaced TUN is closed here,
     *  under the same lock as writes, so its fd cannot leak
     *  or be written to after reuse; [tunInstallSeq] tells
     *  the pump to reopen the new fd. Installing a real TUN
     *  clears the kill-switch-held flag (the blackhole is
     *  gone); installing the blackhole itself passes
     *  [isBlackhole] so the flag survives. O_NONBLOCK is set
     *  ONCE here (the TUN fd is non-blocking by default;
     *  writeToTun used to toggle it with two fcntl syscalls
     *  per packet and briefly flipped the pump's fd mode). */
    private fun installTun(gen: Int,
                           fd: ParcelFileDescriptor,
                           isBlackhole: Boolean = false): Boolean =
        synchronized(tunLock) {
            if (gen != generation) false
            else {
                val old = tunFd
                tunFd = fd
                tunInstallSeq++
                // NOT clearing killSwitchHeld here: a real
                // TUN installed before the engine proves
                // CONNECTED (Xray startup callback) must
                // keep the held verdict until markConnected,
                // or a failed switch leaks direct (bug 1).
                runCatching {
                    val pfd = fd.fileDescriptor
                    val flags = android.system.Os.fcntlInt(
                        pfd,
                        android.system.OsConstants.F_GETFL, 0)
                    if (flags and android.system.OsConstants
                            .O_NONBLOCK == 0)
                        android.system.Os.fcntlInt(pfd,
                            android.system.OsConstants.F_SETFL,
                            flags or android.system
                                .OsConstants.O_NONBLOCK)
                }
                if (old != null && old !== fd)
                    try { old.close() } catch (e: Exception) { }
                true
            }
        }

    @Volatile private var tunOversizeGen = -1
    private fun writeToTun(gen: Int, packet: ByteArray) {
        if (packet.size > 1500 && tunOversizeGen != gen) {
            tunOversizeGen = gen
            AppLog.add("بسته ورودی بزرگ‌تر از MTU تونل اومد " +
                "(${packet.size} بایت)؛ ممکنه بعضی سایت‌ها " +
                "باز نشن")
        }
        // Check-and-write under tunLock (no write can land
        // on a closed/reused fd), and the write itself is
        // NON-BLOCKING (set once in installTun): a full TUN
        // buffer drops the packet like a real interface
        // queue instead of blocking the engine thread here
        // while holding tunLock and hanging disconnect.
        synchronized(tunLock) {
            if (gen != generation) return
            val fd = tunFd ?: return
            try {
                val written = android.system.Os.write(
                    fd.fileDescriptor, packet, 0, packet.size)
                if (written == packet.size) {
                    tunWritePackets++
                } else if (tunWriteErrorGen != gen) {
                    // Partial TUN write: the remainder must
                    // NOT be written as a second packet
                    // (that would inject a truncated IP
                    // packet); drop it and say so once.
                    tunWriteErrorGen = gen
                    AppLog.add("TUN write partial: " +
                        "$written/${packet.size} bytes, " +
                        "packet dropped")
                }
            } catch (e: Exception) {
                // EAGAIN = queue full: drop, never block.
                val eagain = (e as?
                    android.system.ErrnoException)?.errno ==
                    android.system.OsConstants.EAGAIN ||
                    e.message?.contains("EAGAIN") == true
                if (!eagain && tunWriteErrorGen != gen) {
                    tunWriteErrorGen = gen
                    AppLog.add("TUN write failed: " +
                        CoreLogMask.mask(e.message
                            ?: e.javaClass.simpleName))
                }
            }
        }
    }

    private fun startSstp(intent: Intent, gen: Int) {
        val host = intent.getStringExtra(EXTRA_HOST)
            ?.takeIf { it.isNotBlank() }
            ?: run {
                invalidPath(gen, "آدرس سرور تو کانفیگ نیست؛ " +
                    "اتصال لغو شد")
                return
            }
        if (!OpenConnectHost.isValid(host)) {
            invalidPath(gen, "آدرس سرور SSTP " +
                "نامعتبره؛ اتصال لغو شد")
            return
        }
        val port = intent.getIntExtra(EXTRA_PORT, 443)
        val user = intent.getStringExtra(EXTRA_USERNAME) ?: ""
        val pass = intent.getStringExtra(EXTRA_PASSWORD) ?: ""
        Thread {
            var client: SstpClient? = null
            try {
                val c = SstpClient(
                    host = host, port = port,
                    username = user, password = pass,
                    protect = { sock -> protect(sock) },
                    // TOFU pin store for VPN Gate self-signed
                    // relay certs (fingerprint only, no secret).
                    certPinFor = { h ->
                        getSharedPreferences("kaveh",
                            Context.MODE_PRIVATE)
                            .getString("sstp_gate_pin_" +
                                h.lowercase(), null) },
                    onCertPin = { h, fp ->
                        getSharedPreferences("kaveh",
                            Context.MODE_PRIVATE).edit()
                            .putString("sstp_gate_pin_" +
                                h.lowercase(), fp).apply() },
                    log = {
                        if (gen == generation) {
                            VpnState.setLog(it)
                            AppLog.add(CoreLogMask.mask(it))
                        }
                    },
                    onIpConfig = { cfg ->
                        // Generation check: a cancelled/switched
                        // attempt must not establish a zombie TUN
                        // or flip state for the new session.
                        if (gen != generation)
                            throw IllegalStateException("cancelled")
                        val fd = try {
                            establishPppTun(cfg, gen)
                        } catch (e: Exception) {
                            throw IllegalStateException(
                                "TUN ساخته نشد: " +
                                    (e.message
                                        ?: e.javaClass.simpleName))
                        }
                        if (fd == null) throw IllegalStateException(
                            "TUN ساخته نشد؛ اجازه VPN نیست یا " +
                                "VPN دیگه‌ای فعاله")
                        if (!installTun(gen, fd)) {
                            try { fd.close() } catch (e: Exception) { }
                            throw IllegalStateException("cancelled")
                        }
                        if (!markConnected(gen))
                            throw IllegalStateException("cancelled")
                    },
                    onIpPacket = { pkt ->
                        writeToTun(gen,
                            pppInbound(gen, pkt)) },
                    onClosed = { reason ->
                        if (gen == generation)
                            failSession(gen, reason,
                                wasConnected =
                                    sessionReachedConnected)
                    },
                )
                client = c
                if (!installEngine(gen, c) { sstp = it }) { c.close(); return@Thread }
                c.connect()
                if (gen != generation) { c.close(); return@Thread }
                startTunPump(gen) { pkt ->
                    c.sendIpPacket(pppOutbound(gen, pkt)) }
                checkPppTraffic(gen, "SSTP")
                c.runLoop()
            } catch (e: Exception) {
                if (gen != generation) {
                    try { client?.close() } catch (ignored: Exception) { }
                    return@Thread
                }
                val wasConnected = sessionReachedConnected
                val msg = "SSTP " +
                    (if (wasConnected) "قطع شد: " else "وصل نشد: ") +
                    (e.message ?: e.javaClass.simpleName)
                failSession(gen, msg, wasConnected)
            }
        }.start()
    }

    private fun startL2tp(intent: Intent, gen: Int) {
        val host = intent.getStringExtra(EXTRA_HOST)
            ?.takeIf { it.isNotBlank() }
            ?: run {
                invalidPath(gen, "آدرس سرور تو کانفیگ نیست؛ " +
                    "اتصال لغو شد")
                return
            }
        val user = intent.getStringExtra(EXTRA_USERNAME) ?: ""
        val pass = intent.getStringExtra(EXTRA_PASSWORD) ?: ""
        val psk = intent.getStringExtra(EXTRA_PSK) ?: ""
        Thread {
            var client: L2tpClient? = null
            try {
                val c = L2tpClient(
                    host = host, username = user, password = pass,
                    psk = psk,
                    protect = { sock -> protect(sock) },
                    // Also persist to the in-app log: L2tpClient
                    // emits safe stage diagnostics (payload
                    // types/lengths, no secrets) that must survive
                    // for the next device test. setLog alone only
                    // keeps the last line.
                    log = {
                        if (gen == generation) {
                            VpnState.setLog(it)
                            AppLog.add(CoreLogMask.mask(it))
                        }
                    },
                    onIpConfig = { cfg ->
                        if (gen != generation)
                            throw IllegalStateException("cancelled")
                        val fd = try {
                            establishPppTun(cfg, gen)
                        } catch (e: Exception) {
                            throw IllegalStateException(
                                "TUN ساخته نشد: " +
                                    (e.message
                                        ?: e.javaClass.simpleName))
                        }
                        if (fd == null) throw IllegalStateException(
                            "TUN ساخته نشد؛ اجازه VPN نیست یا " +
                                "VPN دیگه‌ای فعاله")
                        if (!installTun(gen, fd)) {
                            try { fd.close() } catch (e: Exception) { }
                            throw IllegalStateException("cancelled")
                        }
                        if (!markConnected(gen))
                            throw IllegalStateException("cancelled")
                    },
                    onIpPacket = { pkt ->
                        writeToTun(gen,
                            pppInbound(gen, pkt)) },
                    onClosed = { reason ->
                        if (gen == generation)
                            failSession(gen, reason,
                                wasConnected =
                                    sessionReachedConnected)
                    },
                )
                client = c
                if (!installEngine(gen, c) { l2tp = it }) { c.close(); return@Thread }
                c.connect()
                if (gen != generation) { c.close(); return@Thread }
                startTunPump(gen) { pkt ->
                    c.sendIpPacket(pppOutbound(gen, pkt)) }
                checkPppTraffic(gen, "L2TP")
                c.runLoop()
            } catch (e: Exception) {
                if (gen != generation) {
                    try { client?.close() } catch (ignored: Exception) { }
                    return@Thread
                }
                val wasConnected = sessionReachedConnected
                val msg = "L2TP " +
                    (if (wasConnected) "قطع شد: " else "وصل نشد: ") +
                    (e.message ?: e.javaClass.simpleName)
                failSession(gen, msg, wasConnected)
            }
        }.start()
    }

    // ---------- AmneziaWG (pure Kotlin, core/wg) ----------
    private fun establishWgTun(cfg: WgIpConfig):
            ParcelFileDescriptor? {
        val builder = Builder()
            .setSession("Kaveh")
            .setMtu(cfg.mtu.coerceIn(576, 1380))
        // Addresses first, every failure explicit: a silently
        // skipped address/route is a leak, not a fallback.
        if (cfg.addresses.isEmpty())
            throw IllegalStateException(
                "Address تو کانفیگ AmneziaWG نیست")
        for ((ip, prefix) in cfg.addresses)
            builder.addAddress(ip, prefix)
        // Route plan: AllowedIPs + family capture + DNS host
        // routes (split-tunnel DNS must not leak direct).
        // Fallback DNS decided BEFORE the plan so 1.1.1.1
        // gets its host route too (split leak otherwise).
        val effectiveDns = DnsFallbackPolicy.effective(cfg.dns)
        val plan = TunRoutePlan.amnezia(cfg.allowedIps,
            effectiveDns)
        // ::/0 (or any v6 route) without a v6 address: add a
        // local v6 address BEFORE the routes; addRoute("::",0)
        // with no v6 address fails and v6 leaked direct.
        if (plan.hasV6Route &&
            cfg.addresses.none { ':' in it.first })
            builder.addAddress("fd00:1::1", 126)
        if (plan.hasV4Route &&
            cfg.addresses.none { ':' !in it.first })
            builder.addAddress("172.19.0.1", 30)
        for (route in plan.routes) {
            val parts = route.split("/")
            // Throws on failure: caller reports TUN failure
            // instead of running with a partial route set.
            builder.addRoute(parts[0], parts[1].toInt())
        }
        for (server in effectiveDns)
            builder.addDnsServer(server)
        applySplitTunnel(builder)
        // Outer UDP socket is protect()ed, app stays in TUN so
        // leak/speed tests measure through the tunnel.
        return builder.establish()
    }

    private fun startAmnezia(intent: Intent, gen: Int) {
        val configId = intent.getStringExtra(EXTRA_CONFIG_ID)
        if (configId.isNullOrBlank()) {
            invalidPath(gen, "کانفیگ AmneziaWG مشخص نیست؛ " +
                "اتصال لغو شد")
            return
        }
        Thread {
            var client: AmneziaWgClient? = null
            try {
                val cfg = SecureConfigStore.readConfigs(this)
                    .firstOrNull { it.matchesRef(configId) }
                    ?: throw IllegalStateException(
                        "کانفیگ AmneziaWG پیدا نشد")
                val c = AmneziaWgClient(
                    config = cfg,
                    protect = { sock -> protect(sock) },
                    log = {
                        if (gen == generation) {
                            VpnState.setLog(it)
                            AppLog.add(CoreLogMask.mask(it))
                        }
                    },
                    onIpConfig = { ipCfg ->
                        if (gen != generation)
                            throw IllegalStateException("cancelled")
                        val fd = try {
                            establishWgTun(ipCfg)
                        } catch (e: Exception) {
                            throw IllegalStateException(
                                "TUN ساخته نشد: " +
                                    (e.message
                                        ?: e.javaClass.simpleName))
                        }
                        if (fd == null) throw IllegalStateException(
                            "TUN ساخته نشد؛ اجازه VPN نیست یا " +
                                "VPN دیگه‌ای فعاله")
                        if (!installTun(gen, fd)) {
                            try { fd.close() } catch (e: Exception) { }
                            throw IllegalStateException("cancelled")
                        }
                        if (!markConnected(gen))
                            throw IllegalStateException("cancelled")
                    },
                    onIpPacket = { pkt -> writeToTun(gen, pkt) },
                    onClosed = { reason ->
                        if (gen == generation)
                            failSession(gen, reason,
                                wasConnected =
                                    sessionReachedConnected)
                    },
                )
                client = c
                if (!installEngine(gen, c) { amnezia = it }) { c.close(); return@Thread }
                c.connect()
                if (gen != generation) { c.close(); return@Thread }
                startTunPump(gen) { pkt -> c.sendIpPacket(pkt) }
                c.runLoop()
            } catch (e: Exception) {
                if (gen != generation) {
                    try { client?.close() }
                    catch (ignored: Exception) { }
                    return@Thread
                }
                val wasConnected = sessionReachedConnected
                val msg = "AmneziaWG " +
                    (if (wasConnected) "قطع شد: " else "وصل نشد: ") +
                    (e.message ?: e.javaClass.simpleName)
                failSession(gen, msg, wasConnected)
            }
        }.start()
    }

    // ---------- OpenVPN (OpenVPN3 core, our TUN) ----------
    /**
     * OpenVPN on the lightweight Kotlin engine adapted from
     * Tunnelix 2.3.1 (GPL-3.0-or-later, Wolfix; see
     * THIRD_PARTY_NOTICES.md). No libovpn3.so: the engine
     * negotiates, then THIS service establishes the TUN, so
     * per-app split tunnel applies exactly like every other
     * engine. Transport sockets are protect()ed, so our own
     * app stays in the TUN without looping the engine.
     */
    private fun establishOpenVpnTun(
        info: app.kaveh.vpn.core.openvpn.TunnelixNegotiatedInfo,
    ): ParcelFileDescriptor? {
        val state = OpenVpnTunState()
        info.localIPv4?.hostAddress?.let {
            state.addAddress(it, info.localIPv4Prefix) }
        info.localIPv6?.hostAddress?.let {
            state.addAddress(it, info.localIPv6Prefix) }
        if (info.redirectGatewayV4) state.rerouteGw(true, false, 0)
        if (info.redirectGatewayV6) state.rerouteGw(false, true, 0)
        for (route in info.routes) {
            val parts = route.split("/")
            if (parts.size == 2)
                state.addRoute(parts[0], parts[1].toIntOrNull() ?: continue)
        }
        for (route in info.excludedRoutes) {
            val parts = route.split("/")
            if (parts.size == 2)
                state.excludeRoute(parts[0], parts[1].toIntOrNull() ?: continue)
        }
        info.dnsServers.forEach { it.hostAddress?.let(state::addDnsServer) }
        info.searchDomains.forEach(state::addSearchDomain)
        state.setMtu(info.mtu)
        if (info.blockIpv6) state.setAllowFamily(10, false)
        // Fallback DNS BEFORE the plan (like OpenConnect):
        // state.plan() only falls back when dns is empty, so
        // an all-invalid pushed DNS list planned no host
        // route and the Builder fallback below leaked direct
        // in a split tunnel.
        val effectiveDns = DnsFallbackPolicy.effective(state.dns)
        state.dns.clear(); state.dns.addAll(effectiveDns)
        val plan = state.plan()
        val builder = Builder()
            .setSession("Kaveh")
            .setMtu(state.mtu.coerceIn(576, 9000))
        if (state.addresses.isEmpty())
            throw IllegalStateException("سرور OpenVPN آدرس IP نداد")
        var hasV4Address = false
        var hasV6Address = false
        for ((ip, prefix) in state.addresses) {
            builder.addAddress(ip, prefix)
            if (':' in ip) hasV6Address = true else hasV4Address = true
        }
        if (plan.hasV6Route && !hasV6Address)
            builder.addAddress("fd00:1::1", 126)
        if (plan.hasV4Route && !hasV4Address)
            builder.addAddress("172.19.0.1", 30)
        for (route in plan.routes) {
            val parts = route.split("/")
            builder.addRoute(parts[0], parts[1].toInt())
        }
        for (server in state.dns)
            builder.addDnsServer(server)
        for (domain in state.searchDomains)
            runCatching { builder.addSearchDomain(domain) }
        if (android.os.Build.VERSION.SDK_INT >= 29)
            runCatching { builder.setMetered(false) }
        applySplitTunnel(builder)
        val pfd = builder.establish()
            ?: throw IllegalStateException(
                "اجازه VPN نیست یا VPN دیگه‌ای فعاله")
        AppLog.add("OpenVPN TUN ساخته شد؛ مسیرها=${plan.routes.size} " +
            "DNS=${state.dns.size} MTU=${state.mtu}")
        return pfd
    }

    private fun startOpenVpn(intent: Intent, gen: Int) {
        val configId = intent.getStringExtra(EXTRA_CONFIG_ID)
        if (configId.isNullOrBlank()) {
            invalidPath(gen, "کانفیگ OpenVPN مشخص نیست؛ اتصال لغو شد")
            return
        }
        Thread {
            var client:
                app.kaveh.vpn.core.openvpn.TunnelixOpenVpnClient? = null
            val everConnected =
                java.util.concurrent.atomic.AtomicBoolean(false)
            try {
                val cfg = SecureConfigStore.readConfigs(this)
                    .firstOrNull { it.matchesRef(configId) }
                    ?: throw IllegalStateException("کانفیگ OpenVPN پیدا نشد")
                val profileText = OpenVpnProfile.build(cfg)
                if (!profileText.contains("BEGIN CERTIFICATE"))
                    throw IllegalStateException(
                        "OpenVPN وصل نمی‌شه: این کانفیگ گواهی CA نداره؛ " +
                            "فایل .ovpn کامل سرویس رو اد کن")
                val profile = try {
                    app.kaveh.vpn.core.openvpn.TunnelixOvpnProfile
                        .parse(profileText)
                } catch (e: IllegalArgumentException) {
                    throw IllegalStateException(
                        "پروفایل OpenVPN قبول نشد: " +
                            (e.message ?: "نامشخص"))
                }
                profile.warnings.forEach {
                    AppLog.add("OpenVPN: ${CoreLogMask.mask(it)}") }
                val prefs = getSharedPreferences("kaveh", Context.MODE_PRIVATE)
                // DoH pinning for the OpenVPN remote too (same
                // setting as Xray): poisoned DNS must not steer
                // the handshake. SNI/cert name stay the host.
                app.kaveh.vpn.core.openvpn.TunnelixHostResolver.hook =
                    if (prefs.getBoolean("doh_pin", false)) {
                        { host, _ ->
                            app.kaveh.vpn.core.ResilientFetch
                                .resolveViaDoh(host)
                                .mapNotNull {
                                    runCatching {
                                        java.net.InetAddress.getByName(it)
                                    }.getOrNull() }
                                .ifEmpty {
                                    java.net.InetAddress
                                        .getAllByName(host).toList()
                                }
                        }
                    } else null
                val c = app.kaveh.vpn.core.openvpn.TunnelixOpenVpnClient(
                    profile,
                    app.kaveh.vpn.core.openvpn.TunnelixVpnConfig(
                        host = cfg.host, port = cfg.port,
                        username = cfg.params["username"] ?: "",
                        password = cfg.params["password"] ?: "",
                        verifyCert = true,
                        otp = cfg.params["otp"] ?: "",
                        ipv4 = true, ipv6 = true,
                        mtu = 9000,
                    ),
                    object : app.kaveh.vpn.core.openvpn.TunnelixVpnLogger {
                        override fun log(level: Char, msg: String) {
                            if (gen == generation)
                                AppLog.add("OpenVPN: " +
                                    CoreLogMask.mask(msg))
                        }
                    },
                    protector = object :
                        app.kaveh.vpn.core.openvpn.TunnelixSocketProtector {
                        override fun protect(sock: java.net.Socket) =
                            this@KavehVpnService.protect(sock)
                        override fun protect(sock: java.net.DatagramSocket) =
                            this@KavehVpnService.protect(sock)
                    },
                )
                client = c
                if (!installEngine(gen, c) { openVpn = it }) { c.disconnect(); return@Thread }
                c.packetSink = { buf, off, len ->
                    writeToTun(gen, buf.copyOfRange(off, off + len)) }
                c.onClosed = { reason, _ ->
                    if (gen == generation)
                        failSession(gen,
                            "OpenVPN قطع شد: ${CoreLogMask.mask(reason)}",
                            wasConnected =
                                sessionReachedConnected)
                }
                AppLog.add("شروع OpenVPN به " +
                    AppLog.maskHost(cfg.host) + ":${cfg.port}")
                // Blocking negotiation (auth retries included).
                val info = c.connect()
                if (gen != generation) { c.disconnect(); return@Thread }
                val fd = try {
                    establishOpenVpnTun(info)
                } catch (e: Exception) {
                    throw IllegalStateException(
                        "TUN OpenVPN ساخته نشد: " +
                            (e.message ?: e.javaClass.simpleName))
                } ?: throw IllegalStateException(
                    "TUN OpenVPN ساخته نشد؛ اجازه VPN نیست یا VPN دیگه‌ای فعاله")
                if (!installTun(gen, fd)) {
                    try { fd.close() } catch (e: Exception) { }
                    c.disconnect(); return@Thread
                }
                running = true
                if (!markConnected(gen)) {
                    c.disconnect(); return@Thread
                }
                everConnected.set(true)
                startTunPump(gen) { pkt ->
                    c.sendIpPacket(pkt, 0, pkt.size) }
                checkPppTraffic(gen, "OpenVPN")
            } catch (e: Exception) {
                if (gen != generation) {
                    try { client?.disconnect() } catch (ignored: Exception) { }
                    return@Thread
                }
                val wasConnected = everConnected.get()
                val raw = e.message ?: "OpenVPN وصل نشد"
                val reason = when {
                    raw.contains("authentication failed", true) ||
                        raw.contains("AUTH_FAILED", true) ->
                        "لاگین OpenVPN رد شد؛ نام کاربری یا رمز درست نیست"
                    raw.contains("certificate", true) ||
                        raw.contains("PKIX", true) ->
                        "گواهی سرور OpenVPN تأیید نشد"
                    else -> raw
                }
                failSession(gen, reason, wasConnected)
            } finally {
                // Only clear on failure: after a successful
                // connect this thread returns while the
                // client lives on, and closeEnginesLocked
                // needs the reference to disconnect it.
                if (!everConnected.get() && openVpn === client)
                    openVpn = null
            }
        }.start()
    }

    // ---------- OpenConnect family (pure Kotlin) ----------
    private fun startOpenConnect(intent: Intent, gen: Int) {
        val host = intent.getStringExtra(EXTRA_HOST)
            ?.takeIf { it.isNotBlank() }
            ?: run {
                invalidPath(gen, "آدرس سرور تو کانفیگ نیست؛ " +
                    "اتصال لغو شد")
                return
            }
        if (!OpenConnectHost.isValid(host)) {
            invalidPath(gen, "آدرس سرور OpenConnect " +
                "نامعتبره؛ اتصال لغو شد")
            return
        }
        val port = intent.getIntExtra(EXTRA_PORT, 443)
        val user = intent.getStringExtra(EXTRA_USERNAME) ?: ""
        val pass = intent.getStringExtra(EXTRA_PASSWORD) ?: ""
        val otp = intent.getStringExtra(EXTRA_OTP) ?: ""
        val authGroup = intent.getStringExtra(EXTRA_AUTH_GROUP)
            ?: ""
        val ocProtocol = intent.getStringExtra(
            EXTRA_OC_PROTOCOL) ?: ""
        if (OcEngines.normalize(ocProtocol) == null) {
            invalidPath(gen, "پروتکل OpenConnect تو کانفیگ " +
                "شناخته نشد: $ocProtocol")
            return
        }
        Thread {
            var engine: OcEngine? = null
            try {
                val creds = OcCredentials(user, pass, otp,
                    authGroup)
                val cb = object : OcCallbacks {
                    override fun protectSocket(
                        socket: java.net.Socket): Boolean =
                        protect(socket)
                    override fun protectDatagram(
                        socket: java.net.DatagramSocket):
                        Boolean = protect(socket)
                    override fun log(message: String) {
                        if (gen == generation) {
                            VpnState.setLog(
                                CoreLogMask.mask(message))
                            AppLog.add(
                                CoreLogMask.mask(message))
                        }
                    }
                    override fun onIpConfig(
                        cfg: OcIpConfig) {
                        if (gen != generation)
                            throw IllegalStateException(
                                "cancelled")
                        val fd = establishOpenConnectTun(cfg)
                            ?: throw IllegalStateException(
                                "TUN ساخته نشد؛ اجازه VPN " +
                                    "نیست یا VPN دیگه‌ای فعاله")
                        if (!installTun(gen, fd)) {
                            try { fd.close() }
                            catch (e: Exception) { }
                            throw IllegalStateException(
                                "cancelled")
                        }
                        if (!markConnected(gen))
                            throw IllegalStateException(
                                "cancelled")
                        checkPppTraffic(gen, "OpenConnect")
                    }
                    override fun onIpPacket(
                        packet: ByteArray) =
                        writeToTun(gen, packet)
                    override fun onClosed(reason: String) {
                        if (gen == generation)
                            failSession(gen, reason,
                                wasConnected =
                                    sessionReachedConnected)
                    }
                }
                val c = OcEngines.create(ocProtocol, host,
                    port, creds, cb)
                engine = c
                if (!installEngine(gen, c) {
                        openConnect = it }) {
                    c.close(); return@Thread
                }
                c.connect()
                if (gen != generation) {
                    c.close(); return@Thread
                }
                startTunPump(gen) { pkt ->
                    c.sendIpPacket(pkt) }
                c.runLoop()
            } catch (e: Exception) {
                if (gen != generation) {
                    try { engine?.close() }
                    catch (ignored: Exception) { }
                    return@Thread
                }
                val wasConnected = sessionReachedConnected
                val msg = "OpenConnect " +
                    (if (wasConnected) "قطع شد: "
                        else "وصل نشد: ") +
                    (e.message ?: e.javaClass.simpleName)
                failSession(gen, msg, wasConnected)
            } finally {
                if (openConnect === engine) openConnect = null
            }
        }.start()
    }

    /** TUN from the gateway's OcIpConfig: same route/DNS/
     *  split-tunnel semantics the native engine had. */
    private fun establishOpenConnectTun(cfg: OcIpConfig):
            ParcelFileDescriptor? {
        val builder = Builder()
            .setSession("Kaveh")
            .setMtu(if (cfg.mtu in 576..1500) cfg.mtu
                else 1400)
        var hasV4Address = false
        var hasV6Address = false
        cfg.addr?.let { addr ->
            builder.addAddress(addr,
                netmaskToPrefix(cfg.netmask))
            hasV4Address = true
        }
        cfg.addr6?.let { addr6 ->
            val prefix = cfg.netmask6?.let { m ->
                if ('/' in m)
                    m.substringAfter('/').toIntOrNull()
                else if (':' in m) {
                    // Address-form mask ffff:..: count bits.
                    m.split(':').sumOf { part ->
                        Integer.bitCount(
                            part.toIntOrNull(16) ?: 0) }
                } else m.toIntOrNull()
            } ?: 128
            builder.addAddress(addr6,
                prefix.coerceIn(0, 128))
            hasV6Address = true
        }
        val includes = cfg.splitIncludes
            .filter { it.isNotBlank() }
        val excludes = cfg.splitExcludes
            .filter { it.isNotBlank() }
        val dns = cfg.dns.filter { it.isNotBlank() }
        val validDns = dns.filter { d ->
            if (':' in d)
                d.all { c -> c.isDigit() || c == ':' ||
                    c == '.' || c in 'a'..'f' ||
                    c in 'A'..'F' } && d.count { it == ':' } >= 2
            else d.split('.').let { o ->
                o.size == 4 && o.all {
                    it.isNotEmpty() &&
                        it.all { c -> c.isDigit() } &&
                        (it.toIntOrNull() ?: 256) in 0..255 } }
        }
        val plan = TunRoutePlan.openConnect(includes,
            excludes, validDns.ifEmpty { listOf("1.1.1.1") })
        if (plan.routes.isEmpty())
            throw IllegalStateException(
                "سرور OpenConnect هیچ مسیری نداد؛ " +
                    "تونل بدون مسیر ساخته نمی‌شه")
        if (plan.hasV6Route && !hasV6Address)
            builder.addAddress("fd00:1::1", 126)
        if (plan.hasV4Route && !hasV4Address)
            builder.addAddress("172.19.0.1", 30)
        for (route in plan.routes) {
            val parts = route.split("/")
            if (parts.size != 2)
                throw IllegalStateException(
                    "مسیر OpenConnect نامعتبره: $route")
            builder.addRoute(parts[0], parts[1].toInt())
        }
        cfg.splitDns.forEach { dom ->
            runCatching { builder.addSearchDomain(dom) } }
        if (!cfg.proxyPac.isNullOrBlank())
            AppLog.add("OpenConnect: سرور PAC فرستاد که " +
                "روی اندروید اعمال نمی‌شه")
        cfg.domain?.takeIf { it.isNotBlank() }?.let { dom ->
            dom.split(',').map { it.trim() }
                .filter { it.isNotEmpty() }
                .forEach {
                    runCatching {
                        builder.addSearchDomain(it) } }
        }
        applySplitTunnel(builder)
        var dnsOk = 0
        for (server in dns)
            if (runCatching { builder.addDnsServer(server) }
                    .isSuccess) dnsOk++
        if (dnsOk == 0) builder.addDnsServer("1.1.1.1")
        return builder.establish()
    }

    private fun netmaskToPrefix(netmask: String?): Int {
        if (netmask.isNullOrBlank()) return 32
        return netmask.split(".").sumOf {
            Integer.bitCount(it.toIntOrNull() ?: 0)
        }
    }

    // ---------- stop / counters ----------
    private fun sessionBytes(): Long {
        val pppBytes = (sstp?.let { it.bytesIn + it.bytesOut } ?: 0) +
            (l2tp?.let { it.bytesIn + it.bytesOut } ?: 0) +
            (amnezia?.let { it.bytesIn + it.bytesOut } ?: 0)
        if (pppBytes > 0) return pppBytes
        val rx = TrafficStats.getUidRxBytes(Process.myUid()) - uidRxStart
        val tx = TrafficStats.getUidTxBytes(Process.myUid()) - uidTxStart
        return (rx.coerceAtLeast(0) + tx.coerceAtLeast(0))
    }

    /** Invalid start path (missing host/config/protocol):
     *  stop immediately with the reason instead of sitting
     *  foreground+CONNECTING until the 35s watchdog. */
    private fun invalidPath(gen: Int, message: String) {
        // Same funnel as every failure: an invalid config
        // after a connected session keeps the blackhole held;
        // a first-ever invalid attempt releases the phone.
        failSession(gen, message, wasConnected = false)
    }

    private fun killSwitchOn(): Boolean =
        getSharedPreferences("kaveh", Context.MODE_PRIVATE)
            .getBoolean("kill_switch", false)

    private fun recordSessionEndLocked() {
        if (sessionConfigId == null) return
        val bytes = sessionBytes()
        val durationMs =
            (System.currentTimeMillis() - sessionStartMs)
                .coerceAtLeast(1)
        val avgMbps = bytes * 8.0 / (durationMs / 1000.0) / 1e6
        VpnState.onSessionEnd?.invoke(
            sessionConfigId!!, bytes, avgMbps)
    }

    /** Atomic engine install vs stopTunnel/switch
     *  (both @Synchronized): a stale engine thread must
     *  not assign its field after teardown saw null, or
     *  overwrite a newer same-protocol engine and leave
     *  it unreachable (zombie tunnel after disconnect). */
    private fun <T> installEngine(gen: Int, c: T,
            set: (T) -> Unit): Boolean =
        synchronized(this) {
            if (gen != generation) false
            else { set(c); true }
        }

    private fun closeEnginesLocked() {
        try { controller?.stopLoop() } catch (e: Exception) { }
        controller = null
        VpnState.activeController = null
        try { sstp?.close() } catch (e: Exception) { }
        sstp = null
        try { l2tp?.close() } catch (e: Exception) { }
        l2tp = null
        try { amnezia?.close() } catch (e: Exception) { }
        amnezia = null
        try { ssRelay?.stop() } catch (e: Exception) { }
        ssRelay = null
        try { openConnect?.close() } catch (e: Exception) { }
        openConnect = null
        try { openVpn?.disconnect() } catch (e: Exception) { }
        openVpn = null
    }

    private fun closeTunLocked() {
        synchronized(tunLock) {
            try { tunFd?.close() } catch (e: Exception) { }
            tunFd = null
            // Signal removal to the pump like a replacement:
            // without the bump it kept polling the closed fd
            // (POLLNVAL) with a still-matching seq.
            tunInstallSeq++
        }
    }

    /**
     * THE failure funnel: every failure path (watchdog,
     * invalid config/protocol, engine death, auth failure,
     * relay/TUN failure) ends here so kill-switch behaviour
     * is identical everywhere. Hold the blackhole only per
     * [KillSwitchPolicy]: session reached CONNECTED or a
     * blackhole is already held. Otherwise full stop and
     * release — a never-connected phone is never blackholed,
     * and a connected session never leaks direct.
     * The blackhole is ALWAYS a fresh route-everything TUN:
     * keeping the dying session's TUN (the old shape) kept
     * its split routes, so everything outside the split
     * went direct while the UI said traffic was blocked.
     */
    private fun failSession(gen: Int, reason: String,
            wasConnected: Boolean) {
        synchronized(this) {
            if (gen != generation) return
            // Capture BEFORE the funnel clears lastStart: an
            // L2TP/SSTP engine can die from a network loss
            // before the 2s debounce pick runs, and clearing
            // lastStart used to kill auto-reconnect with it
            // (Claude 2026-12-24). The delayed check below
            // reconnects only if a network change is real.
            val failIntent = lastStart?.let { Intent(it) }
            val failKind = failIntent
                ?.getStringExtra(EXTRA_PROTOCOL)
                ?.let { runCatching { Protocol.valueOf(it) }
                    .getOrNull() }
                ?.let { EngineRouter.engineFor(it) }
            val keyExpiry = AlwaysOnPolicy.isKeyExpiry(reason)
            val checkNet = failIntent != null &&
                (NetworkChangePolicy.shouldCheckNetReconnect(
                    failKind,
                    wasConnected || sessionReachedConnected,
                    sessionProxyMode,
                    consecutiveNetReconnects) ||
                    // IKE/GP key lifetime: reconnect with a
                    // fresh SA instead of dying (minimum
                    // fix; not full IKE SA rekey).
                    (keyExpiry &&
                        (wasConnected ||
                            sessionReachedConnected) &&
                        !sessionProxyMode &&
                        consecutiveNetReconnects <
                            NetworkChangePolicy
                                .MAX_CONSECUTIVE_NET_RECONNECTS))
            val failAtMs = System.currentTimeMillis()
            val failSessionNet = sessionNetwork
            val failSeq = sessionCommandSeq
            // setError masks at the funnel (CoreLogMask +
            // AppLog.sanitize): raw engine errors never reach
            // the UI or the log unmasked.
            if (VpnState.lastError !=
                    VpnState.maskedError(reason))
                VpnState.setError(reason)
            if (!sessionProxyMode &&
                KillSwitchPolicy.shouldHold(killSwitchOn(),
                    wasConnected || sessionReachedConnected,
                    killSwitchHeld || heldFromPrevious)) {
                if (sessionReachedConnected)
                    recordSessionEndLocked()
                sessionConfigId = null
                lastStart = null
                sessionReachedConnected = false
                // Invalidate engine threads/callbacks first.
                generation++
                val holdGen = generation
                closeEnginesLocked()
                running = false
                // Set before establishing: the drain thread
                // checks it immediately.
                killSwitchHeld = true
                // Always the full blackhole (route-all both
                // families), never the kept split TUN.
                // establish() replaces the old interface and
                // installTun closes its fd, so there is no
                // direct-traffic window and no flap loop: on
                // failure the branch below releases exactly
                // once instead of retrying.
                val held = establishBlackholeLocked(holdGen)
                if (held) {
                    VpnState.setConnected(false)
                    AppLog.add("Kill switch: تونل قطع شد ولی " +
                        "ترافیک بسته موند؛ برای آزاد شدن قطع " +
                        "کن یا دوباره وصل شو")
                    startForeground(NOTIF_ID, buildNotification())
                    if (checkNet) scheduleNetReconnectCheck(
                        failIntent!!, failAtMs, failSessionNet,
                        failSeq, force = keyExpiry)
                    else if (alwaysOnSession)
                        postAlertNotification(
                            "اتصال Always-on برقرار نشد؛ " +
                                "کاوه رو باز کن و دستی وصل شو")
                    return
                }
                AppLog.add("Kill switch: TUN سیاه‌چاله ساخته " +
                    "نشد؛ ترافیک آزاد شد")
                killSwitchHeld = false
                stopTunnel()
                if (checkNet) {
                    startForeground(NOTIF_ID,
                        buildNotification())
                    scheduleNetReconnectCheck(failIntent!!,
                        failAtMs, failSessionNet, failSeq,
                        force = keyExpiry)
                } else {
                    if (alwaysOnSession)
                        postAlertNotification(
                            "اتصال Always-on برقرار نشد؛ " +
                                "اگه «مسدود کردن اتصال بدون " +
                                "VPN» روشنه اینترنت بسته " +
                                "می‌مونه تا دستی وصل شی")
                    stopSelfIfLatest(sessionCommandSeq)
                }
                return
            }
            stopTunnel(gen)
            if (checkNet) {
                // Keep the service (foreground) alive for the
                // delayed check; it stopSelfs if no network
                // change turns out to have happened.
                startForeground(NOTIF_ID, buildNotification())
                scheduleNetReconnectCheck(failIntent!!,
                    failAtMs, failSessionNet, failSeq,
                    force = keyExpiry)
            } else {
                if (alwaysOnSession)
                    postAlertNotification(
                        "اتصال Always-on برقرار نشد؛ اگه " +
                            "«مسدود کردن اتصال بدون VPN» " +
                            "روشنه اینترنت بسته می‌مونه تا " +
                            "دستی وصل شی")
                stopSelfIfLatest(sessionCommandSeq)
            }
        }
    }

    /** Delayed network-change reconnect check after an
     *  L2TP/SSTP death. Waits out the debounce + rate limit,
     *  then reconnects ONCE if the network really changed
     *  around the failure; otherwise releases the service
     *  (unless kill-switch blackhole is held). Manual
     *  start/stop bumps the token and cancels this. */
    private fun scheduleNetReconnectCheck(intent: Intent,
            failAtMs: Long,
            failSessionNet: android.net.Network?,
            seq: Int, force: Boolean = false,
            waitStartMs: Long = System.currentTimeMillis()) {
        val token = netReconnectToken.get()
        val wait = NetworkChangePolicy.reconnectWaitMs(
            System.currentTimeMillis(), lastAutoReconnectMs)
        val delay = maxOf(2_500L, wait)
        netHandler.postDelayed({
            if (token != netReconnectToken.get()) return@postDelayed
            // No network up yet (data slow after WiFi loss):
            // keep waiting, capped, instead of one failed
            // chance (Claude 2026-12-24).
            if (AlwaysOnPolicy.shouldWaitForNetwork(
                    !hasUnderlyingNetwork(),
                    System.currentTimeMillis() - waitStartMs) &&
                VpnState.phase == VpnPhase.IDLE) {
                AppLog.add("شبکه هنوز بالا نیومده؛ برای " +
                    "اتصال دوباره صبر می‌کنم")
                scheduleNetReconnectCheck(intent, failAtMs,
                    failSessionNet, seq, force, waitStartMs)
                return@postDelayed
            }
            val changed = NetworkChangePolicy
                .networkChangedAround(
                    lastNetEventMs, failAtMs,
                    sessionNetPresent = failSessionNet != null &&
                        nets.containsKey(failSessionNet),
                    sessionNetKnown = failSessionNet != null,
                    underlyingChanged = underlying != null &&
                        failSessionNet != null &&
                        underlying != failSessionNet)
            if ((!changed && !force) ||
                VpnState.phase == VpnPhase.CONNECTED ||
                VpnState.phase == VpnPhase.CONNECTING) {
                if (!killSwitchHeld &&
                    VpnState.phase == VpnPhase.IDLE) {
                    if (alwaysOnSession && !changed && !force)
                        postAlertNotification(
                            "اتصال Always-on برقرار نشد؛ " +
                                "کاوه رو باز کن و دستی وصل شو")
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelfIfLatest(seq)
                }
                return@postDelayed
            }
            consecutiveNetReconnects++
            lastAutoReconnectMs = System.currentTimeMillis()
            AppLog.add((if (force)
                "پایان عمر کلید؛ اتصال دوباره با کلید تازه"
                else "شبکه عوض شد؛ اتصال دوباره") +
                if (killSwitchOn()) ""
                else " (kill switch خاموشه؛ حین وصل دوباره " +
                    "ترافیک مستقیم می‌ره)")
            try {
                commandExecutor.execute {
                    if (token != netReconnectToken.get())
                        return@execute
                    synchronized(this) {
                        sessionConfigId = null }
                    handleStart(Intent(intent), seq)
                }
            } catch (_: Exception) { }
        }, delay)
    }

    /** Drain-and-drop the installed blackhole TUN so
     *  sender buffers do not pile up. Caller holds the
     *  service lock. */
    private fun drainTunLocked(gen: Int) {
        val fd = synchronized(tunLock) { tunFd } ?: return
        Thread {
            // Os.read directly (see startTunPump: no
            // FileInputStream finalizer closing a reused
            // fd number).
            val buf = ByteArray(32767)
            // Same non-blocking TUN: 0 = empty queue, not
            // EOF. Breaking here stopped draining and let
            // sender buffers pile up behind the blackhole.
            val waitFor = android.system.StructPollfd()
            waitFor.fd = fd.fileDescriptor
            waitFor.events =
                android.system.OsConstants.POLLIN.toShort()
            try {
                while (killSwitchHeld && gen == generation) {
                    val ready = try {
                        android.system.Os.poll(
                            arrayOf(waitFor), 500)
                    } catch (e: Exception) {
                        Thread.sleep(10); continue
                    }
                    if (ready == 0) continue
                    if (TunPumpPolicy.isReplacedOrDead(
                            waitFor.revents.toInt())) break
                    val n = try {
                        android.system.Os.read(
                            fd.fileDescriptor, buf,
                            0, buf.size)
                    } catch (e: Exception) {
                        if (killSwitchHeld &&
                            gen == generation &&
                            e.message?.contains("EAGAIN") == true) {
                            Thread.sleep(2); continue
                        }
                        throw e
                    }
                    if (n < 0) break
                    if (n == 0) Thread.sleep(2)
                }
            } catch (e: Exception) { }
        }.apply { isDaemon = true; start() }
    }

    /** Route-everything TUN that drops packets. Caller holds
     *  the service lock; [gen] must be the current generation. */
    private fun establishBlackholeLocked(gen: Int): Boolean {
        val fd = try {
            val builder = Builder()
                .setSession("Kaveh")
                .setMtu(1400)
                .addAddress("172.19.0.1", 30)
                .addAddress("fd00:1::1", 126)
                .addRoute("0.0.0.0", 0)
                .addRoute("::", 0)
                .addDnsServer("1.1.1.1")
                // Own app excluded so probes/update checks are
                // not drained; split-bypass apps must NOT go
                // direct while kill switch claims blocked.
                .addDisallowedApplication(packageName)
            builder.establish()
        } catch (e: Exception) {
            AppLog.add("Kill switch TUN ساخته نشد: " +
                CoreLogMask.mask(
                    e.message ?: e.javaClass.simpleName))
            null
        } ?: return false
        // installTun closes the replaced TUN under tunLock.
        if (!installTun(gen, fd, isBlackhole = true)) {
            try { fd.close() } catch (e: Exception) { }
            return false
        }
        drainTunLocked(gen)
        return true
    }

    /** ACTION_BLACKHOLE entry (OpenVPN library tunnel died
     *  with kill switch on): hold traffic in our blackhole. */
    private fun startBlackhole(seq: Int) {
        synchronized(this) {
            // Same policy as the failure funnel: only a
            // session that was connected (or an already-held
            // blackhole) may hold traffic. A stray blackhole
            // request on a never-connected phone releases.
            if (sessionProxyMode ||
                !KillSwitchPolicy.shouldHold(killSwitchOn(),
                    sessionReachedConnected ||
                        VpnState.phase == VpnPhase.CONNECTED,
                    killSwitchHeld)) {
                stopTunnel(); stopSelfIfLatest(seq); return
            }
            if (sessionReachedConnected)
                recordSessionEndLocked()
            sessionConfigId = null
            sessionReachedConnected = false
            generation++
            val gen = generation
            closeEnginesLocked()
            running = false
            killSwitchHeld = true
            startForeground(NOTIF_ID, buildNotification())
            if (establishBlackholeLocked(gen)) {
                VpnState.setConnected(false)
                AppLog.add("Kill switch: ترافیک بسته موند")
            } else {
                killSwitchHeld = false
                stopTunnel(); stopSelfIfLatest(seq)
            }
        }
    }

    @Synchronized
    private fun stopTunnel(expectedGen: Int? = null,
                           keepTun: Boolean = false) {
        // A stale thread that checked gen, then lost a race with
        // a fast switch, must not kill the NEW tunnel.
        if (expectedGen != null && expectedGen != generation)
            return
        generation++
        val wasRunning = running || controller != null ||
            sstp != null || l2tp != null || openConnect != null ||
            openVpn != null ||
            amnezia != null || ssRelay != null ||
            killSwitchHeld
        running = false
        if (!keepTun) {
            killSwitchHeld = false
            heldFromPrevious = false
        }
        if (wasRunning && sessionReachedConnected)
            recordSessionEndLocked()
        sessionConfigId = null
        lastStart = null
        sessionReachedConnected = false
        if (!keepTun) {
            // Close the TUN fd FIRST (under tunLock, same
            // lock as writeToTun): a blocked TUN write/read
            // must not hang engine teardown or disconnect.
            // Callers run this off the main thread (command
            // executor / engine threads).
            closeTunLocked()
        }
        closeEnginesLocked()
        if (!keepTun)
            stopForeground(STOP_FOREGROUND_REMOVE)
        VpnState.setConnected(false)
    }

    override fun onRevoke() {
        // System revoked the VPN (another VPN took over):
        // release everything AND stop the service, never
        // linger foreground with no tunnel.
        stopTunnel(); stopSelf(); super.onRevoke()
    }
    override fun onCreate() {
        super.onCreate()
        VpnState.appContext = applicationContext
        // Underlying-network tracking (bug 4): explicit
        // NOT_VPN so our own tunnel never counts as the
        // underlying network. Callback only fires on
        // changes; debounce in kick(). Unregistered in
        // onDestroy. Service only lives while VPN/kill
        // switch is up, so idle battery cost is nil.
        runCatching {
            getSystemService(android.net.ConnectivityManager::class.java)
                .registerNetworkCallback(
                    android.net.NetworkRequest.Builder()
                        .addCapability(android.net.NetworkCapabilities
                            .NET_CAPABILITY_INTERNET)
                        .addCapability(android.net.NetworkCapabilities
                            .NET_CAPABILITY_NOT_VPN)
                        .build(),
                    netCallback, netHandler)
        }
        // Probe sockets bypass our tunnel, same as connect.
        app.kaveh.vpn.core.HandshakeTester.protectTcp = { protect(it) }
        app.kaveh.vpn.core.HandshakeTester.protectUdp = { protect(it) }
        app.kaveh.vpn.core.RealDelay.chainInUse =
            !getSharedPreferences("kaveh", Context.MODE_PRIVATE)
                .getString("chain_config_id", "").isNullOrBlank()
    }

    override fun onDestroy() {
        // Invalidate every delayed check (net-reconnect,
        // always-on wait, network pick): they used to fire
        // after destroy and resurrect/stop a new instance
        // (bug 9).
        netReconnectToken.incrementAndGet()
        latestCommandSeq.incrementAndGet()
        netHandler.removeCallbacksAndMessages(null)
        runCatching {
            getSystemService(android.net.ConnectivityManager::class.java)
                .unregisterNetworkCallback(netCallback)
        }
        netHandler.removeCallbacks(pickNetwork)
        nets.clear()
        app.kaveh.vpn.core.HandshakeTester.protectTcp = null
        app.kaveh.vpn.core.HandshakeTester.protectUdp = null
        stopTunnel()
        commandExecutor.shutdown()
        super.onDestroy()
    }

    private fun buildNotification(
            text: String = VpnNotificationText.forPhase(
                VpnState.phase, killSwitchHeld)): Notification {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL, "Kaveh VPN",
                NotificationManager.IMPORTANCE_LOW))
        return Notification.Builder(this, CHANNEL)
            .setContentTitle("Kaveh")
            .setContentText(text)
            // Tapping the notification opens the app (it had
            // no contentIntent and did nothing).
            .setContentIntent(
                android.app.PendingIntent.getActivity(
                    this, 1,
                    Intent(this, app.kaveh.vpn.MainActivity::class.java)
                        .addFlags(
                            Intent.FLAG_ACTIVITY_NEW_TASK or
                                Intent.FLAG_ACTIVITY_CLEAR_TOP),
                    android.app.PendingIntent.FLAG_IMMUTABLE))
            .setOngoing(true)
            .addAction(Notification.Action.Builder(
                android.graphics.drawable.Icon.createWithResource(
                    this, app.kaveh.vpn.R.drawable.derafsh),
                "قطع اتصال",
                android.app.PendingIntent.getService(
                    this, 2,
                    Intent(this, KavehVpnService::class.java)
                        .setAction(ACTION_STOP),
                    android.app.PendingIntent.FLAG_IMMUTABLE))
                .build())
            .setSmallIcon(app.kaveh.vpn.R.drawable.derafsh)
            .build()
    }

    companion object {
        const val ACTION_START = "app.kaveh.vpn.START"
        const val ACTION_STOP = "app.kaveh.vpn.STOP"
        const val ACTION_BLACKHOLE = "app.kaveh.vpn.BLACKHOLE"
        const val EXTRA_XRAY_JSON = "xray_json"
        const val EXTRA_PROTOCOL = "protocol"
        const val EXTRA_CONFIG_ID = "config_id"
        const val EXTRA_HOST = "host"
        const val EXTRA_PORT = "port"
        const val EXTRA_USERNAME = "username"
        const val EXTRA_PASSWORD = "password"
        const val EXTRA_PSK = "psk"
        const val EXTRA_OTP = "otp"
        const val EXTRA_AUTH_GROUP = "auth_group"
        const val EXTRA_OC_PROTOCOL = "oc_protocol"
        const val EXTRA_WG_ALLOWED = "wg_allowed"
        const val EXTRA_WG_MTU = "wg_mtu"
        const val EXTRA_PROXY_MODE = "proxy_mode"
        const val EXTRA_HEALTH_PASS = "health_pass"
        const val EXTRA_SS_RELAY_HOST = "ss_relay_host"
        const val EXTRA_SS_RELAY_PORT = "ss_relay_port"
        const val EXTRA_SS_RELAY_OBFS_HOST = "ss_relay_obfs_host"
        /** Overall traffic-check cap (~60s) and the
         *  minimum window a further retry needs. */
        private const val TRAFFIC_CHECK_CAP_MS = 90_000L
        private const val TRAFFIC_CHECK_MIN_RETRY_MS =
            15_000L
        private const val CHANNEL = "kaveh_vpn"
        private const val ALERT_CHANNEL = "kaveh_alerts"
        private const val NOTIF_ID = 1
        // 2 was AutoConnectService's foreground id: alerts
        // overwrote it (Claude 2026-12-24). 3 is unused.
        private const val ALERT_NOTIF_ID = 3
        private val sharingPwLock = Any()

        /**
         * Background-safe service start: startForegroundService
         * (the service calls startForeground immediately for
         * every action, STOP included), catching the
         * IllegalStateException background starts used to crash
         * with (shake/tile/auto-connect while backgrounded).
         * Returns false instead of crashing; caller surfaces it.
         */
        fun startServiceCompat(context: Context,
                               intent: Intent): Boolean {
            return try {
                if (android.os.Build.VERSION.SDK_INT >= 26)
                    context.startForegroundService(intent)
                else context.startService(intent)
                true
            } catch (e: Exception) {
                AppLog.add("سرویس VPN شروع نشد: " +
                    CoreLogMask.mask(
                        e.message ?: e.javaClass.simpleName))
                false
            }
        }

        fun startIntent(context: Context, config: ServerConfig,
                        masqueLeg: MasqueVHttp? = null): Intent =
            Intent(context, KavehVpnService::class.java).apply {
                action = ACTION_START
                putExtra(EXTRA_PROTOCOL, config.protocol.name)
                putExtra(EXTRA_CONFIG_ID, config.key)
                putExtra(EXTRA_HOST, config.host)
                putExtra(EXTRA_PORT, config.port)
                putExtra(EXTRA_USERNAME,
                    config.params["username"] ?: "")
                putExtra(EXTRA_PASSWORD,
                    config.params["password"] ?: "")
                putExtra(EXTRA_PSK, config.params["psk"] ?: "")
                putExtra(EXTRA_OTP, config.params["otp"] ?: "")
                putExtra(EXTRA_AUTH_GROUP,
                    config.params["authGroup"]
                        ?: config.params["group"] ?: "")
                putExtra(EXTRA_OC_PROTOCOL,
                    config.params["ocProtocol"] ?: "")
                // .conf imports store allowedIps, links
                // allowedIPs; reading only one silently
                // captured 0.0.0.0/0 for split-tunnel .conf
                // configs and blackholed direct traffic.
                putExtra(EXTRA_WG_ALLOWED,
                    config.params["allowedIPs"]
                        ?: config.params["allowedIps"] ?: "")
                putExtra(EXTRA_WG_MTU,
                    config.params["mtu"]?.toIntOrNull() ?: 0)
                (SsPlugin.plan(config)
                    as? SsPlugin.Plan.RelayTls)?.let { relay ->
                    putExtra(EXTRA_SS_RELAY_HOST, config.host)
                    putExtra(EXTRA_SS_RELAY_PORT, config.port)
                    putExtra(EXTRA_SS_RELAY_OBFS_HOST,
                        relay.obfsHost)
                }
                if (EngineRouter.engineFor(config.protocol) ==
                    EngineKind.XRAY) {
                    // Settings toggles actually reach the core now
                    // (audit bug: fragment/mux/iran-direct/noise/
                    // sharing/DNS were dead switches).
                    val prefs = context.getSharedPreferences(
                        "kaveh", Context.MODE_PRIVATE)
                    val auto = app.kaveh.vpn.core.XrayConfigBuilder
                        .masqueAutoLeg
                    if (auto.learnedLeg() == null) {
                        prefs.getString("masque_leg", null)?.let { name ->
                            runCatching { app.kaveh.vpn.core.masque
                                .MasqueVHttp.valueOf(name) }
                                .getOrNull()?.let { auto.recordSuccess(it) }
                        }
                    }
                    val antiAuto = prefs.getBoolean(
                        "antifilter_auto", false)
                    // Geo-gated Iran-direct: rules referencing
                    // a missing/corrupt geo file make the core
                    // refuse the whole config. Extract first,
                    // then only emit the rules if geo is whole.
                    XrayEnv.ensureGeo(context)
                    val geoOk = XrayEnv.geoOk(context)
                    val iranDirect = prefs.getBoolean(
                        "iran_direct", true) && geoOk
                    if (prefs.getBoolean("iran_direct", true) &&
                        !geoOk)
                        AppLog.add("فایل geo کامل نیست؛ " +
                            "مستقیم ایران این بار خاموشه")
                    val fragment = prefs.getBoolean(
                        "fragment", false) || antiAuto
                    val mux = prefs.getBoolean("mux", false)
                    // Safe diagnostic line: protocol, masked
                    // host, SS method/plugin shape, effective
                    // fragment/mux. No password/UUID/address.
                    AppLog.add(buildString {
                        append("اتصال ${config.protocol.label} به ")
                        append(AppLog.maskHost(config.host))
                        append(":${config.port}")
                        if (config.protocol ==
                            Protocol.SHADOWSOCKS) {
                            append(" روش=" + app.kaveh.vpn.core
                                .SsCheck.canonicalMethod(
                                    config.params["method"]))
                            append(" پلاگین=" + when (
                                SsPlugin.plan(config)) {
                                is SsPlugin.Plan.None -> "نداره"
                                is SsPlugin.Plan.Native -> "داخلی"
                                is SsPlugin.Plan.RelayTls ->
                                    "obfs-tls"
                                is SsPlugin.Plan.Unsupported ->
                                    "پشتیبانی‌نشده"
                            })
                        }
                        append(" fragment=" +
                            (fragment && XrayConfigBuilder
                                .fragmentApplies(config)))
                        append(" mux=" + (mux &&
                            XrayConfigBuilder.muxApplies(config)))
                        append(" noise=" +
                            (prefs.getBoolean("noise", false) &&
                                XrayConfigBuilder
                                    .fragmentApplies(config)))
                        append(" chain=" +
                            !prefs.getString("chain_config_id", "")
                                .isNullOrBlank())
                        append(" ipv6=" + prefs.getBoolean(
                            "ipv6", false))
                    })
                    putExtra(EXTRA_PROXY_MODE, prefs.getBoolean(
                        "proxy_mode", false))
                    val healthPass = VpnState.mintHealthPass()
                    putExtra(EXTRA_HEALTH_PASS, healthPass)
                    putExtra(EXTRA_XRAY_JSON, XrayConfigBuilder.build(
                        config,
                        fragment = fragment,
                        mux = mux,
                        iranDirect = iranDirect,
                        noise = prefs.getBoolean("noise", false),
                        sharing = prefs.getBoolean(
                            "connection_sharing", false),
                        sharingUser = "kaveh",
                        // Only generate/store the sharing
                        // password when sharing is actually on.
                        sharingPass = if (prefs.getBoolean(
                                "connection_sharing", false) ||
                            prefs.getBoolean(
                                "proxy_mode", false))
                            sharingPassword(prefs) else "",
                        dnsServer = prefs.getString(
                            "dns_server", "1.1.1.1") ?: "1.1.1.1",
                        chain = loadChainConfigs(context, prefs,
                            config.key, config.protocol),
                        ipv6 = prefs.getBoolean("ipv6", false),
                        proxyMode = prefs.getBoolean(
                            "proxy_mode", false),
                        masqueLeg = masqueLeg,
                        happ = app.kaveh.vpn.core.HappStore
                            .compiled(context, config.group,
                                geoOk),
                        // Health inbound is internal-only:
                        // random per-connect password so no
                        // other app can ride 10809 straight
                        // to the proxy outbound.
                        healthUser = "kaveh-health",
                        healthPass = healthPass))
                }
            }

        /** LAN sharing proxy password: generated once, shown
         *  in Settings. Never empty while sharing is on. */
        fun sharingPassword(
            prefs: android.content.SharedPreferences): String =
            // Concurrent first calls (startIntent IO +
            // Settings composition) generated different
            // passwords; stored was last apply(), shown
            // could differ from the Xray JSON one.
            synchronized(sharingPwLock) {
            // Encrypted at rest like every other secret
            // (was plaintext in prefs). Legacy plaintext
            // is migrated once and removed.
            val enc = prefs.getString(
                "sharing_password_enc", null)
            val decrypted = enc?.let {
                SecureConfigStore.decryptText(
                    it, "sharing-password") }
            if (enc != null && decrypted == null) {
                // Decrypt failure is not "missing": never
                // silently overwrite (breaks paired LAN
                // devices). Empty = sharing fails closed.
                AppLog.add("رمز اشتراک‌گذاری خونده نشد؛" +
                    " اشتراک‌گذاری بسته موند")
                return@synchronized ""
            }
            var pw = decrypted ?: ""
            if (pw.length < 10) {
                val legacy = prefs.getString(
                    "sharing_password", "") ?: ""
                pw = if (legacy.length >= 10) legacy else {
                    val chars =
                        "abcdefghjkmnpqrstuvwxyz23456789"
                    val rnd = java.security.SecureRandom()
                    (1..12).map {
                        chars[rnd.nextInt(chars.length)]
                    }.joinToString("")
                }
                prefs.edit()
                    .putString("sharing_password_enc",
                        SecureConfigStore.encryptText(
                            pw, "sharing-password"))
                    .remove("sharing_password")
                    .apply()
            }
            pw
            }

        /** Shared with the real-delay test so test and
         *  connect walk the same chain path. Multi-hop:
         *  ordered ids in the same chain_config_id pref
         *  (ChainCodec; a legacy single id still reads as
         *  a one-hop chain). */
        fun loadChainConfigs(
            context: Context,
            prefs: android.content.SharedPreferences,
            mainId: String,
            mainProtocol: Protocol? = null
        ): List<ServerConfig> {
            val ids = app.kaveh.vpn.core.ChainCodec.decode(
                prefs.getString("chain_config_id", ""))
            if (ids.isEmpty()) {
                app.kaveh.vpn.core.RealDelay.chainInUse = false
                return emptyList()
            }
            // A configured chain that is deleted/invalid, or
            // a WireGuard/MASQUE main (core cannot dial it
            // through a chain), must STOP with a Persian
            // reason — never silently dial direct.
            if (mainProtocol == Protocol.WIREGUARD ||
                mainProtocol == Protocol.MASQUE)
                throw IllegalArgumentException(
                    "WireGuard/MASQUE با زنجیره کار نمی‌کنه؛ زنجیره رو خاموش کن یا سرور دیگه‌ای انتخاب کن.")
            if (mainId in ids || ids.any {
                    it == mainId.substringAfterLast('~') &&
                        '~' in mainId })
                throw IllegalArgumentException(
                    "سرور اصلی توی زنجیره‌ست؛ از زنجیره برش دار.")
            val all = SecureConfigStore.readConfigs(context)
            val chain = ids.map { id ->
                all.firstOrNull { it.matchesRef(id) }
                    ?: throw IllegalArgumentException(
                        "یه سرور زنجیره پیدا نشد (پاک شده؟)؛ زنجیره رو خاموش کن یا دوباره انتخابش کن.")
            }
            chain.forEach { hop ->
                if (EngineRouter.engineFor(hop.protocol) !=
                        EngineKind.XRAY ||
                    hop.protocol == Protocol.WIREGUARD ||
                    hop.protocol == Protocol.MASQUE)
                    throw IllegalArgumentException(
                        "سرور زنجیره با این پروتکل کار نمی‌کنه؛ زنجیره رو عوض کن.")
            }
            app.kaveh.vpn.core.RealDelay.chainInUse = true
            return chain
        }

        /** Legacy single-hop view (first hop). */
        fun loadChainConfig(
            context: Context,
            prefs: android.content.SharedPreferences,
            mainId: String,
            mainProtocol: Protocol? = null): ServerConfig? =
            loadChainConfigs(context, prefs, mainId,
                mainProtocol).firstOrNull()
    }
}

enum class VpnPhase { IDLE, CONNECTING, CONNECTED }

object VpnState {
    @Volatile var phase: VpnPhase = VpnPhase.IDLE; private set
    val connected: Boolean get() = phase == VpnPhase.CONNECTED
    @Volatile var connectingConfigId: String? = null; private set
    /** Kill-switch blackhole currently held (set by the
     *  service only). The Settings toggle may send
     *  ACTION_STOP for it only while this is true. */
    @Volatile var killSwitchHeld: Boolean = false
        set(value) {
            val changed = field != value
            field = value
            // Blackhole release while phase stays IDLE
            // produced no setConnected transition, so
            // widget/tile kept showing Kill switch (bug 6).
            if (changed) pushUiState()
        }
    /** App context for widget/tile/controls pushes on state
     *  transitions; set by the service and MainActivity. */
    @Volatile var appContext: Context? = null

    /** Push the new phase to widget + QS tile + device
     *  controls. They used to keep showing the stale state
     *  until the system happened to re-query them. */
    private fun pushUiState() {
        val ctx = appContext ?: return
        try { VpnUiPush.push(ctx) } catch (e: Exception) { }
    }

    @Synchronized
    fun setConnecting(configId: String?) {
        AppLog.add("در حال اتصال…")
        val changed = phase != VpnPhase.CONNECTING
        phase = VpnPhase.CONNECTING
        connectingConfigId = configId
        // Stale connected id from the previous session must not
        // make connectTo() ignore taps for that config.
        connectedConfigId = null
        if (changed) pushUiState()
    }
    @Volatile var connectedConfigId: String? = null; private set
    @Volatile var lastError: String? = null; private set
    @Volatile var lastLog: String? = null; private set
    /** (configId, sessionBytes, avgMbps) — set by the UI. */
    @Volatile var onSessionEnd: ((String, Long, Double) -> Unit)? = null

    @Synchronized
    fun setConnected(v: Boolean, configId: String? = null) {
        if (connected != v)
            AppLog.add(if (v) "وصل شد" else "قطع شد")
        val newPhase = if (v) VpnPhase.CONNECTED else VpnPhase.IDLE
        val changed = phase != newPhase
        phase = newPhase
        connectedConfigId = if (v) configId else null
        if (!v) connectingConfigId = null
        if (v) lastError = null
        if (!v) { trafficOk = null; trafficMs = null;
            trafficError = null }
        if (changed) pushUiState()
    }

    /** The one masking funnel for errors/logs: engine errors
     *  can echo passwords, PSKs, UUIDs and keys. CoreLogMask
     *  (core-shaped secrets) + AppLog.sanitize (generic
     *  key=value / link credentials) both run before anything
     *  is stored for the UI or the log screen. */
    fun maskedError(e: String): String =
        AppLog.sanitize(CoreLogMask.mask(e))

    fun setError(e: String) {
        val clean = maskedError(e)
        lastError = clean
        AppLog.add("خطا: $clean")
    }
    fun clearError() { lastError = null }
    fun setLog(s: String) { lastLog = maskedError(s) }

    /** Post-connect traffic check result: null = not checked
     *  yet, true = real HTTPS crossed the tunnel. */
    @Volatile var trafficOk: Boolean? = null; private set
    @Volatile var trafficMs: Long? = null; private set
    @Volatile var trafficError: String? = null; private set

    @Synchronized
    fun setTraffic(ok: Boolean, ms: Long?, error: String?) {
        trafficOk = ok; trafficMs = ms; trafficError = error
    }

    /** Running Xray controller, for real-delay probes of the
     *  active connection (game-mode live ping). Set/cleared
     *  by the service only. */
    @Volatile var activeController: CoreController? = null
    @Volatile private var healthPass: String = ""
    /** Mint WITHOUT activating (bug 24): building a
     *  startIntent while a live core runs used to rotate
     *  the pass, breaking the live core's health auth.
     *  The pass rides the intent extra and is activated
     *  only when that core actually starts. */
    fun mintHealthPass(): String {
        val chars = "abcdefghjkmnpqrstuvwxyz23456789"
        val rnd = java.security.SecureRandom()
        return (1..16).map {
            chars[rnd.nextInt(chars.length)]
        }.joinToString("")
    }
    fun activateHealthPass(pass: String) {
        if (pass.isNotBlank()) healthPass = pass
    }
    internal fun healthPassForTest(): String = healthPass

    /** Outcome of one health probe, with the exact stage
     *  that failed. Live A17 2026-12-23: MASQUE:4443 and a
     *  Shadowsocks server both logged only "جواب نداد" +
     *  a generic guess (server/password/method/filtering),
     *  while WARP h2 answered in 1443ms through the same
     *  probe — the probe path works, the error detail was
     *  being swallowed. [stage] is one of: no-core,
     *  health-inbound, socks-auth, socks-connect (the core
     *  could not open the connection through the proxy
     *  outbound: server dead/blocked/wrong credentials),
     *  tls (outbound connected, TLS to the test site did
     *  not finish), http (test site answered non-204),
     *  timeout:<stage>, io:<stage>. */
    data class DelayProbe(
        val ms: Long?,
        val stage: String,
        val detail: String?,
    )

    fun measureActiveDelay(url: String): Long? =
        measureActiveDelayDetailed(url).ms

    /** One HTTPS GET through the ACTIVE core, with the
     *  exact stage that failed. Shared by the traffic
     *  check and the exit-IP leak check: test and leak
     *  walk the same proven path. */
    data class ActiveHttp(
        val code: Int?, val body: String?,
        val stage: String, val detail: String?,
    )

    /** Fetch [url] through the health inbound (10809,
     *  manual SOCKS5 with remote DNS + per-connect auth).
     *  This is the ONLY correct Xray leak-check route:
     *  our own app is disallowed from the TUN, and
     *  HttpURLConnection+Proxy SOCKS resolves the host
     *  locally outside the tunnel (filtered DNS in Iran)
     *  and sends no auth to the sharing-protected 10808
     *  inbound — that pair produced «آی‌پی عمومی پیدا
     *  نشد» on the A17 for two versions. Blocking. */
    fun fetchActiveText(url: String, timeoutMs: Int):
            Pair<String?, String?> {
        if (activeController == null)
            return null to "هسته فعال نیست"
        val r = activeHttpGet(url, timeoutMs.toLong())
        return if (r.code != null && r.code in 200..299 &&
                r.body != null) r.body to null
            else null to ("${r.stage}" +
                (r.detail?.let { ": $it" } ?: ""))
    }

    /** Real HTTPS delay through the ACTIVE core.
     *  Blocking; call off the main thread. Probes the
     *  dedicated loopback health inbound (10809, routed
     *  straight to proxy): sharing auth, split-WG direct
     *  tail and iran-direct can never fake or block the
     *  result. */
    fun measureActiveDelayDetailed(url: String): DelayProbe {
        if (activeController == null)
            return DelayProbe(null, "no-core", null)
        val t0 = System.currentTimeMillis()
        // 15s total budget: slow SS/MASQUE exits from Iran
        // blew the old 6s per-read cap and read as
        // "no traffic".
        val r = activeHttpGet(url, 15_000)
        val code = r.code
        return if (code == 204 || (code != null &&
                code in 200..299 &&
                !url.contains("generate_204")))
            DelayProbe(System.currentTimeMillis() - t0,
                "ok", null)
        else if (code != null)
            DelayProbe(null, "http", "HTTP $code")
        else DelayProbe(null, r.stage, r.detail)
    }

    private fun activeHttpGet(url: String,
            budgetMs: Long): ActiveHttp {
        var stage = "health-inbound"
        var raw: java.net.Socket? = null
        return try {
            val u = java.net.URL(url)
            val host = u.host
            val port = if (u.port > 0) u.port
                else if (u.protocol == "https") 443 else 80
            val path = (u.path.ifEmpty { "/" }) +
                (u.query?.let { "?$it" } ?: "")
            val deadline = System.currentTimeMillis() +
                budgetMs
            fun remaining(): Int = (deadline -
                System.currentTimeMillis())
                .coerceIn(1, 12_000).toInt()
            val sock0 = java.net.Socket()
            raw = sock0
            sock0.connect(java.net.InetSocketAddress(
                "127.0.0.1", 10809), remaining())
            sock0.soTimeout = remaining()
            val out = sock0.getOutputStream()
            val inp = java.io.BufferedInputStream(
                sock0.getInputStream())
            fun readN(n: Int): ByteArray {
                val b = ByteArray(n); var got = 0
                while (got < n) {
                    sock0.soTimeout = remaining()
                    val r = inp.read(b, got, n - got)
                    if (r < 0) throw java.io.EOFException(
                        "eof@$stage")
                    got += r
                }
                return b
            }
            stage = "socks-auth"
            // SOCKS5 greeting: user/pass when we have one.
            val pass = healthPass
            if (pass.isNotEmpty()) {
                out.write(byteArrayOf(5, 1, 2)); out.flush()
                val g = readN(2)
                if (g[0].toInt() != 5 || g[1].toInt() != 2)
                    throw java.io.IOException("socks auth")
                val user = "kaveh-health".toByteArray()
                val pw = pass.toByteArray()
                out.write(byteArrayOf(1, user.size.toByte()))
                out.write(user)
                out.write(byteArrayOf(pw.size.toByte()))
                out.write(pw); out.flush()
                val a = readN(2)
                if (a[1].toInt() != 0)
                    throw java.io.IOException("socks auth fail")
            } else {
                out.write(byteArrayOf(5, 1, 0)); out.flush()
                readN(2)
            }
            stage = "socks-connect"
            // ATYP=domain: the CORE resolves the host
            // inside the tunnel (remote DNS). Local
            // resolution is the filtered-DNS failure.
            val hostBytes = host.toByteArray(Charsets.UTF_8)
            out.write(byteArrayOf(5, 1, 0, 3,
                hostBytes.size.toByte()))
            out.write(hostBytes)
            out.write(byteArrayOf((port ushr 8).toByte(),
                port.toByte()))
            out.flush()
            val head = readN(4)
            if (head[1].toInt() != 0)
                throw java.io.IOException(
                    "socks reply " + (head[1].toInt() and 0xff))
            when (head[3].toInt()) {
                1 -> readN(4)
                3 -> readN(readN(1)[0].toInt() and 0xff)
                4 -> readN(16)
                else -> throw java.io.IOException("socks atyp")
            }
            readN(2)
            stage = "tls"
            val sock: java.net.Socket =
                if (u.protocol == "https") {
                    val ssl = (javax.net.ssl.SSLSocketFactory
                        .getDefault() as
                        javax.net.ssl.SSLSocketFactory)
                        .createSocket(sock0, host, port, true)
                        as javax.net.ssl.SSLSocket
                    val params = ssl.sslParameters
                    params.endpointIdentificationAlgorithm =
                        "HTTPS"
                    if (host.any { it.isLetter() })
                        params.serverNames = listOf(
                            javax.net.ssl.SNIHostName(host))
                    ssl.sslParameters = params
                    ssl.soTimeout = remaining()
                    ssl.startHandshake()
                    ssl
                } else sock0
            stage = "http"
            val req = "GET $path HTTP/1.1\r\n" +
                "Host: $host\r\n" +
                "User-Agent: Kaveh\r\n" +
                "Connection: close\r\n\r\n"
            sock.getOutputStream().write(
                req.toByteArray(Charsets.UTF_8))
            sock.getOutputStream().flush()
            val sin = java.io.BufferedInputStream(
                sock.getInputStream())
            val parsed = app.kaveh.vpn.core.LeakCheck.readHttpResponse(sin) {
                sock.soTimeout = remaining() }
            ActiveHttp(parsed.first, parsed.second,
                "ok", null)
        } catch (e: java.net.SocketTimeoutException) {
            ActiveHttp(null, null, "timeout:$stage",
                e.message ?: "timeout")
        } catch (e: Exception) {
            ActiveHttp(null, null, "io:$stage",
                (e.message ?: e.javaClass.simpleName))
        } finally {
            try { raw?.close() } catch (e: Exception) { }
        }
    }
}
