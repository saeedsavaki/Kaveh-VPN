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
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.kaveh.vpn.core.*
import app.kaveh.vpn.service.KavehVpnService
import app.kaveh.vpn.service.XrayEnv
import app.kaveh.vpn.service.OpenVpnEngine
import android.hardware.Sensor
import android.hardware.SensorEvent
import android.hardware.SensorEventListener
import android.hardware.SensorManager
import androidx.compose.foundation.Canvas
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.Stroke
import java.io.File
import java.util.Base64
import java.util.zip.ZipInputStream
import app.kaveh.vpn.service.VpnState
import app.kaveh.vpn.service.RankingWorker
import app.kaveh.vpn.service.SecureConfigStore
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.telephony.TelephonyManager
import libv2ray.Libv2ray
import kotlinx.coroutines.*
import java.net.HttpURLConnection
import java.net.URL

private val Navy = Color(0xFF0A1128)
private val NavyCard = Color(0xFF16264D)
private val NavyBar = Color(0xFF0D1730)
private val Gold = Color(0xFFD4AF37)
private val Cream = Color(0xFFE8D9A8)
private val Muted = Color(0xFF9AA7C7)
private val Green = Color(0xFF4ADE80)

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
            AppLog.add("کاتالوگ داخلی لود نشد: ${e.message}")
        }
        try {
            VpnGate.initFromAsset(
                assets.open(VpnGate.ASSET_NAME).readBytes())
        } catch (e: Exception) {
            AppLog.add("اسنپ‌شات VPN Gate لود نشد: ${e.message}")
        }
        setContent { KavehApp() }
    }
}

private enum class Tab { HOME, SERVERS, SETTINGS }
private enum class Screen { MAIN, ADD, MANUAL, PROVIDER, VPNGATE, CHART, QR }

@Composable
fun KavehApp() {
    val context = LocalContext.current
    val prefs = remember { context.getSharedPreferences("kaveh", Context.MODE_PRIVATE) }
    var tab by remember { mutableStateOf(Tab.HOME) }
    var screen by remember { mutableStateOf(Screen.MAIN) }
    var configs by remember {
        mutableStateOf(loadConfigs(context, prefs))
    }
    var history by remember { mutableStateOf(loadHistory(context)) }
    fun recordHistory(cfg: ServerConfig) {
        if (cfg.pingMs == null && cfg.speedMbps == null) return
        history = History.prune(history + HistoryPoint(
            System.currentTimeMillis(), cfg.pingMs, cfg.speedMbps,
            cfg.city.ifBlank { cfg.name }), System.currentTimeMillis())
        saveHistory(context, history)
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
        statusMsg = msg; statusScreen = owner
        if (msg.isNotBlank()) AppLog.add(msg)
    }
    fun statusFor(owner: Screen): String =
        if (statusScreen == owner) statusMsg else ""
    // Leaving MAIN also clears the message, so a stale connect
    // error does not greet the user again on return.
    LaunchedEffect(screen) {
        if (screen != Screen.MAIN) statusMsg = ""
    }
    var mode by remember {
        mutableStateOf(
            if (prefs.getBoolean("advanced", false)) UiMode.ADVANCED else UiMode.SIMPLE)
    }
    var leak by remember {
        mutableStateOf(LeakCheckResult(null, emptyList(), null, false))
    }
    var subInfo by remember { mutableStateOf<SubscriptionInfo?>(null) }
    var deadIds by remember { mutableStateOf<Set<String>>(emptySet()) }
    val scope = rememberCoroutineScope()
    val selected = configs.firstOrNull { it.id == selectedId } ?: configs.firstOrNull()

    val saveMutex = remember { kotlinx.coroutines.sync.Mutex() }
    fun save(list: List<ServerConfig>) {
        configs = list
        // File store: holds thousands of provider configs + all fields.
        // Mutex: rapid saves must not write out of order (audit bug).
        scope.launch(Dispatchers.IO) {
            saveMutex.lock()
            try {
                // Encrypted at rest (Keystore AES-GCM): the file
                // holds provider passwords/private keys.
                SecureConfigStore.writeConfigs(context, list)
            } catch (e: Exception) { } finally { saveMutex.unlock() }
        }
    }
    fun addConfigs(newOnes: List<ServerConfig>) {
        if (newOnes.isEmpty()) { setStatus("کانفیگی پیدا نشد", screen); return }
        // Merge by id: re-importing a provider with another
        // account yields the same ids with NEW credentials — the
        // new copy wins (stats preserved). Old dedupe-by-id
        // silently kept the old account's credentials.
        val result = ConfigMerge.merge(configs, newOnes)
        save(result.configs)
        setStatus(when {
            result.added > 0 && result.updated > 0 ->
                "${result.added} کانفیگ اضافه شد، " +
                    "${result.updated} کانفیگ به‌روز شد"
            result.added > 0 -> "${result.added} کانفیگ اضافه شد"
            else -> "${result.updated} کانفیگ به‌روز شد " +
                "(یوزر/پسورد جدید اعمال شد)"
        }, Screen.MAIN)
        screen = Screen.MAIN; tab = Tab.SERVERS
    }

    // Real traffic counters -> per-config usage on session end.
    val configsState = rememberUpdatedState(configs)
    LaunchedEffect(Unit) {
        VpnState.onSessionEnd = { configId, bytes, avgMbps ->
            val updated = configsState.value.map {
                if (it.id == configId)
                    UsageStats.recordSession(it, bytes, avgMbps)
                else it
            }
            save(updated)
        }
        RankingWorker.schedule(context,
            prefs.getBoolean("auto_ranking", false))
        if (prefs.getBoolean("auto_sub", false)) {
            val subUrl = prefs.getString("subscription_url", null)
            val lastSub = prefs.getLong("subscription_updated_ms", 0)
            if (!subUrl.isNullOrBlank() &&
                System.currentTimeMillis() - lastSub > 6 * 3600_000L) {
                val (body, header) = withContext(Dispatchers.IO) {
                    fetchSubscription(subUrl)
                }
                if (body != null) {
                    subInfo = SubscriptionInfoParser.parse(header)
                    val fresh = ConfigParser.parseSubscription(
                        body, "My Subscription")
                    if (fresh.isNotEmpty()) {
                        val others = configsState.value
                            .filter { it.group != "My Subscription" }
                        // distinctBy/merge: duplicate ids in the
                        // subscription body crashed LazyColumn keys.
                        save(ConfigMerge.merge(others, fresh).configs)
                        prefs.edit().putLong(
                            "subscription_updated_ms",
                            System.currentTimeMillis()).apply()
                    }
                }
            }
        }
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
            if (connected != VpnState.connected)
                connected = VpnState.connected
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
    val gameMode = prefs.getBoolean("game_mode", false)
    LaunchedEffect(connected, gameMode, selected?.id) {
        livePing = null
        if (!connected || !gameMode || selected == null) return@LaunchedEffect
        // Full-connect protocols must never be "pinged" here:
        // their test is a real login, and logging in every 2s
        // would hammer the account. No live number for them.
        if (TestPlan.isFullConnect(selected.protocol))
            return@LaunchedEffect
        while (true) {
            // Xray: real HTTPS delay through the ACTIVE core
            // (ZedSecure active-health pattern). The old
            // handshake probe fell back to a plain TCP
            // connect for SS/VLESS/etc. — the symbolic ping
            // Saeid called out. Non-Xray keeps its probe.
            val ms = withContext(Dispatchers.IO) {
                if (RealDelay.isRealDelayProtocol(
                        selected.protocol))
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
            if (ms != null) livePing = ms
            delay(2000)
        }
    }

    var pendingConnect by remember { mutableStateOf<ServerConfig?>(null) }
    fun doStartConnect(cfg: ServerConfig) {
        VpnState.clearError()
        if (prefs.getBoolean("location_spoof", false))
            applyLocationSpoof(context, cfg)
        if (cfg.protocol == Protocol.OPENVPN) {
            // Stop the Xray/PPP service so two tunnels never fight.
            context.startService(Intent(context, KavehVpnService::class.java)
                .setAction(KavehVpnService.ACTION_STOP))
            OpenVpnEngine.connect(context, cfg) { msg ->
                setStatus(msg, Screen.MAIN) }
            setStatus("در حال اتصال OpenVPN…", Screen.MAIN)
        } else {
            OpenVpnEngine.disconnect()
            try {
                context.startService(
                    KavehVpnService.startIntent(context, cfg))
            } catch (e: IllegalArgumentException) {
                // Builder validation (SS cipher/plugin/chain):
                // Persian reason, never a crash.
                setStatus(e.message ?: "این کانفیگ وصل نمی‌شه",
                    Screen.MAIN)
                return
            }
            setStatus("در حال اتصال ${cfg.protocol.label}…", Screen.MAIN)
        }
        scope.launch {
            // Leak check only makes sense once the tunnel is up;
            // running it on a failed connect gave misleading results.
            val deadline = System.currentTimeMillis() + 20_000
            while (!VpnState.connected &&
                System.currentTimeMillis() < deadline) delay(500)
            if (VpnState.connected &&
                VpnState.connectedConfigId == cfg.id)
                leak = runLeakCheck(context,
                    EngineRouter.engineFor(cfg.protocol) ==
                        EngineKind.XRAY)
        }
    }

    var connectToken by remember { mutableStateOf(0) }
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
                    ResilientFetch.resolveViaDoh(cfgIn.host)
                        .firstOrNull() }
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
        val cfg = pendingConnect
        if (result.resultCode == Activity.RESULT_OK && cfg != null) {
            startConnect(cfg)
        } else setStatus("اجازه VPN داده نشد", Screen.MAIN)
    }
    val qrLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()) { result ->
        val text = result.data?.getStringExtra(QrScanActivity.EXTRA_QR_TEXT)
        if (result.resultCode == Activity.RESULT_OK && !text.isNullOrBlank()) {
            addConfigs(ConfigParser.parseMany(text, "QR"))
        } else setStatus("اسکن QR انجام نشد", Screen.ADD)
    }

    fun connectTo(cfg: ServerConfig) {
        // Idempotent: pressing connect again for the same config
        // while connecting/connected does nothing (was: restart
        // race, stuck with VPN icon but no tunnel).
        if ((connecting || connected) &&
            VpnState.connectedConfigId == cfg.id) return
        if (connecting &&
            VpnState.connectingConfigId == cfg.id) return
        selectedId = cfg.id
        prefs.edit().putString("selected", cfg.id).apply()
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
        val prepare = VpnService.prepare(context)
        if (prepare != null) vpnPermission.launch(prepare)
        else startConnect(cfg)
    }
    fun disconnect() {
        connectToken++ // cancel pending DoH-pin connect
        clearLocationSpoof(context)
        OpenVpnEngine.disconnect()
        context.startService(Intent(context, KavehVpnService::class.java)
            .setAction(KavehVpnService.ACTION_STOP))
        connected = false; connecting = false
        setStatus("قطع شد", Screen.MAIN)
    }

    // Shake-to-switch: OFF by default, two strong shakes, screen-on
    // only (listener lives with composition), immediate switch,
    // no vibration, no undo. Low power: only enabled+connected.
    val shakeEnabled = prefs.getBoolean("shake_switch", false)
    DisposableEffect(shakeEnabled, connected, configs) {
        if (!ShakeSwitch.listenerShouldRun(shakeEnabled, connected, true)) {
            onDispose { }
        } else {
            val sm = context.getSystemService(SensorManager::class.java)
            val detector = ShakeSwitch.Detector()
            val listener = object : SensorEventListener {
                override fun onSensorChanged(e: SensorEvent) {
                    val g = kotlin.math.sqrt(
                        e.values[0] * e.values[0] +
                        e.values[1] * e.values[1] +
                        e.values[2] * e.values[2]) / 9.81f
                    if (detector.onSample(System.currentTimeMillis(), g,
                            true)) {
                        val next = configs
                            .filter { it.id != selectedId && it.pingMs != null }
                            .minByOrNull { it.pingMs!! }
                        if (next != null) {
                            setStatus("تکون خوردی؛ سوییچ به ${next.displayLocation}",
                                Screen.MAIN)
                            connectTo(next)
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
    suspend fun testOneConfig(
        cfg: ServerConfig,
        timeoutMs: Int = prefs.getInt("ping_timeout_ms", 4000),
        udpRetry: Boolean = true,
    ): HandshakeResult =
        withContext(Dispatchers.IO) {
            // Per-protocol test engines (Saeid screenshot: OpenVPN
            // configs were failed by Xray core-init and 208 configs
            // marked dead). ONLY the Xray family touches the core.
            when {
                RealDelay.isRealDelayProtocol(cfg.protocol) -> {
                    // obfs-tls plugin: relay must listen while
                    // the core measures through it (same as
                    // connect, or test/connect diverge).
                    val relay = (SsPlugin.plan(cfg)
                        as? SsPlugin.Plan.RelayTls)?.let {
                        SsObfsTlsRelay(cfg.host, cfg.port,
                            it.obfsHost).also { r -> r.start() } }
                    try {
                        XrayEnv.init(context)
                        // Bound the native call (8s, ZedSecure
                        // real-delay timeout): a hung
                        // measureDelay must not hold its slot.
                        // Cancellation cannot kill the native
                        // call, but it frees the slot; the
                        // stray IO thread ends on its own (the
                        // library itself stops after ~12s).
                        val delayMs = withTimeoutOrNull(
                            RealDelay.REAL_TIMEOUT_MS) {
                            Libv2ray.measureOutboundDelay(
                                // Same outbound/fragment/mux/
                                // chain/DNS as connect, no TUN
                                // or SOCKS inbound to fight the
                                // live core (buildForTest).
                                XrayConfigBuilder.buildForTest(cfg,
                                    fragment = prefs.getBoolean(
                                        "fragment", false) ||
                                        prefs.getBoolean(
                                            "antifilter_auto", false),
                                    mux = prefs.getBoolean(
                                        "mux", false),
                                    noise = prefs.getBoolean(
                                        "noise", false),
                                    dnsServer = prefs.getString(
                                        "dns_server", "1.1.1.1")
                                        ?: "1.1.1.1",
                                    chain = if (cfg.protocol ==
                                            Protocol.WIREGUARD) null
                                        else KavehVpnService
                                            .loadChainConfig(
                                                context, prefs,
                                                cfg.id),
                                    ipv6 = prefs.getBoolean(
                                        "ipv6", false)),
                                prefs.getString("test_url",
                                    "https://www.gstatic.com/generate_204")
                                    ?: "https://www.gstatic.com/generate_204")
                        } ?: -1L
                        if (delayMs > 0) HandshakeResult(true, delayMs,
                            "تأخیر واقعی از داخل هسته (HTTPS)")
                        else HandshakeResult(false, null,
                            "ترافیک واقعی از این سرور رد نشد")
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

    var fullTestRunning by remember { mutableStateOf(false) }
    /**
     * Level-2 full test (sequential, one tunnel at a time): real
     * connection, then HTTPS latency + download speed through the
     * tunnel. Numbers only from the real fetch; failure = no numbers.
     */
    fun fullTest(cfg: ServerConfig) {
        if (fullTestRunning) {
            setStatus("تست کامل قبلی هنوز داره اجرا می‌شه", Screen.MAIN)
            return
        }
        fullTestRunning = true
        val wasConnected = VpnState.connected
        setStatus("تست اتصال کامل ${cfg.displayLocation}…", Screen.MAIN)
        scope.launch {
            try {
                connectTo(cfg)
                val deadline = System.currentTimeMillis() + 25_000
                while (!VpnState.connected &&
                    System.currentTimeMillis() < deadline) delay(500)
                if (!VpnState.connected ||
                    VpnState.connectedConfigId != cfg.id) {
                    setStatus("اتصال کامل برقرار نشد؛ عددی ثبت نشد. " +
                        (VpnState.lastError ?: ""), Screen.MAIN)
                    if (!wasConnected) disconnect()
                    return@launch
                }
                val (pingMs, speedMbps) = withContext(Dispatchers.IO) {
                    // The Xray TUN excludes our own app
                    // (addDisallowedApplication), so a plain
                    // openConnection would measure the DIRECT line,
                    // not the tunnel. Route the measurement through
                    // the core's local SOCKS inbound (10808) for
                    // Xray-family configs. PPP/OpenConnect keep the
                    // app inside the TUN with protect()ed outer
                    // sockets, so plain connections already ride
                    // the tunnel there.
                    val proxy = if (EngineRouter.engineFor(cfg.protocol) ==
                        EngineKind.XRAY)
                        java.net.Proxy(java.net.Proxy.Type.SOCKS,
                            java.net.InetSocketAddress("127.0.0.1", 10808))
                    else java.net.Proxy.NO_PROXY
                    // Latency: HTTPS 204 through tunnel.
                    val t0 = System.nanoTime()
                    val c1 = URL(prefs.getString("test_url",
                        "https://www.gstatic.com/generate_204")
                        ?: "https://www.gstatic.com/generate_204")
                        .openConnection(proxy) as HttpURLConnection
                    c1.connectTimeout = 10000; c1.readTimeout = 10000
                    ResilientFetch.readCapped(c1.inputStream, 65536)
                    val ping = (System.nanoTime() - t0) / 1_000_000
                    // Speed: 5 MB download through tunnel.
                    val t1 = System.nanoTime()
                    val c2 = URL(
                        "https://speed.cloudflare.com/__down?bytes=5000000")
                        .openConnection(proxy) as HttpURLConnection
                    c2.connectTimeout = 10000; c2.readTimeout = 30000
                    val bytes = ResilientFetch.readCapped(
                        c2.inputStream, 16 * 1024 * 1024).size
                    val secs = (System.nanoTime() - t1) / 1e9
                    ping to (bytes * 8.0 / secs / 1e6)
                }
                val updated = configs.map {
                    if (it.id == cfg.id) it.copy(
                        pingMs = pingMs, speedMbps = speedMbps,
                        testLevel = TestLevel.FULL_CONNECTION)
                    else it
                }
                save(updated)
                updated.firstOrNull { it.id == cfg.id }
                    ?.let { recordHistory(it) }
                setStatus("اتصال کامل: $pingMs ms — " +
                    "${"%.1f".format(speedMbps)} Mbps", Screen.MAIN)
            } catch (e: Exception) {
                setStatus("تست کامل نشد: " +
                    (e.message ?: e.javaClass.simpleName), Screen.MAIN)
            } finally {
                fullTestRunning = false
                // A test must not leave a tunnel running behind the
                // user's back (audit bug).
                if (!wasConnected) disconnect()
            }
        }
    }

    var testGeneration by remember { mutableStateOf(0) }
    // Per-section test buttons (Saeid): each source section tests
    // exactly the cards under it. No global test-all button.
    fun testSubset(subset: List<ServerConfig>, label: String?,
                   thenConnectBest: Boolean = false) {
        if (subset.isEmpty()) {
            setStatus("اول کانفیگ اضافه کن", Screen.MAIN); return }
        // Generation: a newer test run supersedes an older one;
        // stale results must never overwrite fresh ones.
        val generation = ++testGeneration
        setStatus(if (label == null) "در حال تست همه کانفیگ‌ها…"
            else "در حال تست سرورهای $label…", Screen.MAIN)
        scope.launch {
            val infraIds = java.util.Collections
                .synchronizedSet(mutableSetOf<String>())
            // Two-phase pipelined sweep (TestPlan, measured
            // 2026-12-21): history order, short first phase,
            // failures requeued at the BACK for a longer second
            // phase (that requeue is also the UDP packet-loss
            // retry), 12 parallel, results shown as they land.
            val (t1, t2) = TestPlan.phaseTimeouts(
                prefs.getInt("ping_timeout_ms", 4000))
            // Xray family: two-stage real-delay sweep
            // (RealDelay: cheap TCP filter, then real HTTPS
            // through the core, capped). Non-Xray keeps the
            // measured two-phase handshake sweep untouched.
            val (xraySubset, otherSubset) = subset.partition {
                RealDelay.isRealDelayProtocol(it.protocol) }
            val ordered = TestPlan.orderForTest(otherSubset)
            val results = java.util.concurrent
                .ConcurrentHashMap<String, ServerConfig>()
            val unresolved = java.util.concurrent.atomic
                .AtomicInteger(ordered.size)
            val testedCount = java.util.concurrent.atomic
                .AtomicInteger(0)
            val bestPing = java.util.concurrent.atomic
                .AtomicLong(Long.MAX_VALUE)
            val lastUiMs = java.util.concurrent.atomic
                .AtomicLong(0)
            val stopEarly = java.util.concurrent.atomic
                .AtomicBoolean(false)
            suspend fun recordResult(cfg: ServerConfig,
                                     r: HandshakeResult) {
                results[cfg.id] = when {
                    r.ok -> cfg.copy(pingMs = r.ms,
                        testLevel = if (TestPlan
                                .isFullConnect(cfg.protocol))
                            TestLevel.FULL_CONNECTION
                        else TestLevel.HANDSHAKE)
                    // Infra failure / beyond cap: keep
                    // previous result, never dead.
                    r.infraError -> {
                        infraIds += cfg.id; cfg }
                    else -> cfg.copy(pingMs = null,
                        testLevel = TestLevel.NONE)
                }
                val n = testedCount.incrementAndGet()
                if (r.ok && r.ms != null)
                    bestPing.updateAndGet { minOf(it, r.ms) }
                if (TestPlan.shouldEarlyStop(n,
                        bestPing.get()
                            .takeIf { it != Long.MAX_VALUE },
                        thenConnectBest))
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
                        if (generation == testGeneration)
                            configs = configs.map {
                                results[it.id] ?: it }
                    }
                }
            }
            val xrayJob = async(Dispatchers.IO) {
                if (xraySubset.isNotEmpty())
                    RealDelay.runSweep(
                        configs = xraySubset,
                        filterProbe = { RealDelay.tcpFilter(it) },
                        realProbe = { testOneConfig(it) },
                        shouldStop = {
                            stopEarly.get() ||
                                generation != testGeneration },
                        onResult = { cfg, r ->
                            // recordResult suspends for UI;
                            // bridge from the sweep callback.
                            kotlinx.coroutines.runBlocking {
                                recordResult(cfg, r) }
                        })
            }
            val queue = kotlinx.coroutines.channels.Channel<
                Pair<ServerConfig, Int>>(
                kotlinx.coroutines.channels.Channel.UNLIMITED)
            ordered.forEach { queue.trySend(it to 1) }
            val workers = List(TestPlan.PARALLELISM) {
                async(Dispatchers.IO) {
                    for ((cfg, phase) in queue) {
                        if (generation != testGeneration ||
                            stopEarly.get()) {
                            queue.close(); break }
                        val fullConnect =
                            TestPlan.isFullConnect(cfg.protocol)
                        val r = testOneConfig(cfg,
                            if (fullConnect)
                                TestPlan.FULL_CONNECT_TIMEOUT_MS
                            else if (phase == 1) t1 else t2,
                            udpRetry = false)
                        // No phase-2 requeue for full-connect
                        // (L2TP/SSTP): that would log in again.
                        if (!r.ok && !r.infraError && phase == 1 &&
                            !fullConnect) {
                            queue.trySend(cfg to 2); continue }
                        recordResult(cfg, r)
                        if (stopEarly.get()) {
                            queue.close(); break }
                        if (unresolved.decrementAndGet() == 0)
                            queue.close()
                    }
                }
            }
            workers.awaitAll()
            xrayJob.await()
            if (generation != testGeneration) return@launch
            // Merge back: a section test must not drop other
            // sections' configs or their previous results.
            // Untested configs (early stop) keep theirs too.
            val tested = subset.mapNotNull { results[it.id] }
            save(configs.map { results[it.id] ?: it })
            tested.forEach { recordHistory(it) }
            deadIds = DeadCleanup.deadConfigs(tested, infraIds)
                .map { it.id }.toSet()
            val best = BestPicker.pickBest(tested)
            setStatus(if (best != null)
                "بهترین: ${best.displayLocation} — ${best.pingMs} ms " +
                    "(${HandshakeTester.testLabelFa(best)})"
                else "هیچ سروری جواب نداد", Screen.MAIN)
            if (thenConnectBest && best != null) connectTo(best)
        }
    }
    fun testAll(thenConnectBest: Boolean, group: String? = null) {
        val subset = if (group == null) configs
            else configs.filter { it.group == group }
        testSubset(subset, group, thenConnectBest)
    }

    MaterialTheme(colorScheme = darkColorScheme(
        background = Navy, surface = NavyCard, primary = Gold,
        onBackground = Cream, onSurface = Cream)) {
        // System back navigates inside the app first (Saeid bug:
        // back used to exit the app from every sub-screen).
        BackHandler(enabled = screen != Screen.MAIN ||
            tab != Tab.HOME) {
            when (screen) {
                Screen.MANUAL, Screen.PROVIDER, Screen.VPNGATE ->
                    screen = Screen.ADD
                Screen.ADD, Screen.CHART, Screen.QR ->
                    screen = Screen.MAIN
                Screen.MAIN -> tab = Tab.HOME
            }
        }
        Surface(Modifier.fillMaxSize(), color = Navy) {
            Column(Modifier.fillMaxSize()) {
                Box(Modifier.weight(1f)) {
                    when (screen) {
                        Screen.ADD -> AddScreen(
                            statusMsg = statusFor(Screen.ADD),
                            onBack = { screen = Screen.MAIN },
                            onPaste = { text ->
                                addConfigs(ConfigParser.parseMany(text))
                            },
                            onClipboard = {
                                val cm = context.getSystemService(
                                    ClipboardManager::class.java)
                                val text = cm.primaryClip
                                    ?.getItemAt(0)?.text?.toString() ?: ""
                                addConfigs(ConfigParser.parseMany(
                                    text, "Clipboard"))
                            },
                            onSubscription = { url ->
                                prefs.edit().putString(
                                    "subscription_url", url.trim()).apply()
                                scope.launch {
                                    val (body, header) = withContext(Dispatchers.IO) {
                                        fetchSubscription(url.trim())
                                    }
                                    if (body == null) {
                                        setStatus("سابسکریپشن نیومد؛ " +
                                            "لینک یا اینترنت رو چک کن " +
                                            "(ممکنه تموم شده باشه)",
                                            Screen.ADD)
                                    } else {
                                        subInfo = SubscriptionInfoParser
                                            .parse(header)
                                        addConfigs(ConfigParser
                                            .parseSubscription(body,
                                                "My Subscription"))
                                    }
                                }
                            },
                            onManual = { screen = Screen.MANUAL },
                            onProvider = { screen = Screen.PROVIDER },
                            onVpnGate = { screen = Screen.VPNGATE },
                            onQr = {
                                qrLauncher.launch(Intent(context,
                                    QrScanActivity::class.java)) },
                            onFile = { text ->
                                addConfigs(ConfigParser.parseMany(
                                    text, "Manual"))
                            }
                        )
                        Screen.MANUAL -> ManualScreen(
                            onBack = { screen = Screen.ADD },
                            onAdd = { cfg -> addConfigs(listOf(cfg)) })
                        Screen.PROVIDER -> ProviderScreen(
                            statusMsg = statusFor(Screen.PROVIDER),
                            prefs = prefs,
                            onBack = { screen = Screen.ADD },
                            onAdd = { list -> addConfigs(list) },
                            onNote = { setStatus(it, Screen.PROVIDER) },
                            onApplyAccount = { group, account ->
                                val (next, changed) =
                                    ProviderAccounts.applyToConfigs(
                                        configs, group, account)
                                if (changed > 0) save(next)
                                changed
                            })
                        Screen.VPNGATE -> VpnGateScreen(
                            statusMsg = statusFor(Screen.VPNGATE),
                            onBack = { screen = Screen.ADD },
                            onAdd = { list -> addConfigs(list) },
                            onNote = { setStatus(it, Screen.VPNGATE) })
                        Screen.CHART -> ChartScreen(
                            history = history,
                            onBack = { screen = Screen.MAIN })
                        Screen.QR -> ChartScreen(
                            history = history,
                            onBack = { screen = Screen.MAIN })
                        Screen.MAIN -> when (tab) {
                            Tab.HOME -> HomeScreen(
                                connected = connected, selected = selected, connecting = connecting,
                                mode = mode, leak = leak, subInfo = subInfo,
                                statusMsg = statusFor(Screen.MAIN),
                                livePing = livePing,
                                configs = configs,
                                onSelect = { cfg -> connectTo(cfg) },
                                onTestFull = { cfg -> fullTest(cfg) },
                                onTestOne = { cfg ->
                                    scope.launch {
                                        val r = testOneConfig(cfg)
                                        save(configs.map {
                                            if (it.id == cfg.id && r.ok) it.copy(
                                                pingMs = r.ms,
                                                testLevel = TestLevel.HANDSHAKE)
                                            else it })
                                        setStatus(if (r.ok)
                                            "${cfg.displayLocation}: ${r.ms} ms (${r.detail})"
                                            else {
                                                val d = Diagnostics.diagnose(
                                                    FailureKind.SERVER_NOT_ANSWERING)
                                                "${d.messageFa} ${d.fixFa}"
                                            }, Screen.MAIN)
                                    }
                                },
                                onAddAmnezia = { cfg ->
                                    val updated =
                                        Amnezia.applyToConfig(cfg)
                                    save(configs.map {
                                        if (it.id == cfg.id) updated else it })
                                    setStatus("Amnezia اضافه شد؛ " +
                                        "اتصالش باید تست زنده بشه",
                                        Screen.MAIN) },
                                onDelete = { cfg ->
                                    if (cfg.id == VpnState.connectedConfigId ||
                                        cfg.id == VpnState.connectingConfigId)
                                        disconnect()
                                    save(configs.filter { it.id != cfg.id }) },
                                onToggle = {
                                    if (connected || connecting) disconnect()
                                    else if (selected != null) connectTo(selected)
                                    else { screen = Screen.ADD }
                                },
                                onTestGroup = { list, label -> testSubset(list, label) },
                                onBest = { testAll(thenConnectBest = true) },
                                onSpeedTap = { screen = Screen.CHART },
                                onModeChange = {
                                    mode = it
                                    prefs.edit().putBoolean("advanced",
                                        it == UiMode.ADVANCED).apply()
                                })
                            Tab.SERVERS -> ServersScreen(
                                configs = configs, selectedId = selected?.id,
                                onAdd = { screen = Screen.ADD },
                                onSelect = { cfg -> connectTo(cfg) },
                                onTestGroup = { list, label -> testSubset(list, label) },
                                onTestFull = { cfg -> fullTest(cfg) },
                                onTestOne = { cfg ->
                                    scope.launch {
                                        val r = testOneConfig(cfg)
                                        save(configs.map {
                                            if (it.id == cfg.id && r.ok) it.copy(
                                                pingMs = r.ms,
                                                testLevel = TestLevel.HANDSHAKE)
                                            else it })
                                        setStatus(if (r.ok)
                                            "${cfg.displayLocation}: ${r.ms} ms (${r.detail})"
                                            else {
                                                val d = Diagnostics.diagnose(
                                                    FailureKind.SERVER_NOT_ANSWERING)
                                                "${d.messageFa} ${d.fixFa}"
                                            }, Screen.MAIN)
                                    }
                                },
                                onAddAmnezia = { cfg ->
                                    val updated =
                                        Amnezia.applyToConfig(cfg)
                                    save(configs.map {
                                        if (it.id == cfg.id) updated else it })
                                    setStatus("Amnezia اضافه شد؛ " +
                                        "اتصالش باید تست زنده بشه",
                                        Screen.MAIN)
                                },
                                onDelete = { cfg ->
                                    // Deleting the live config must
                                    // disconnect it, not leave a
                                    // tunnel to a deleted profile.
                                    if (cfg.id == VpnState.connectedConfigId ||
                                        cfg.id == VpnState.connectingConfigId)
                                        disconnect()
                                    save(configs.filter { it.id != cfg.id }) },
                                onDeleteGroup = { group ->
                                    if (configs.any {
                                            ServerSections.sourceOf(it) == group &&
                                            (it.id == VpnState.connectedConfigId ||
                                                it.id == VpnState.connectingConfigId) })
                                        disconnect()
                                    save(configs.filter {
                                        ServerSections.sourceOf(it) != group })
                                    setStatus("همه کانفیگ‌های بخش $group پاک شد",
                                        Screen.MAIN) },
                                deadIds = deadIds,
                                onDeleteDead = {
                                    if (VpnState.connectedConfigId in deadIds ||
                                        VpnState.connectingConfigId in deadIds)
                                        disconnect()
                                    save(configs.filter { it.id !in deadIds })
                                    setStatus("${deadIds.size} کانفیگ مرده پاک شد",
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
                                    val (text, links, comments) =
                                        ConfigTools.exportText(configs)
                                    val cm = context.getSystemService(
                                        Context.CLIPBOARD_SERVICE)
                                        as android.content
                                            .ClipboardManager
                                    cm.setPrimaryClip(android.content
                                        .ClipData.newPlainText(
                                            "kaveh-configs", text))
                                    setStatus("$links کانفیگ کپی شد" +
                                        if (comments > 0)
                                            " ($comments بدون لینک، " +
                                            "فقط اسم/آدرس؛ پسورد کپی نشد)"
                                        else "", Screen.MAIN)
                                },
                                statusMsg = statusFor(Screen.MAIN))
                            Tab.SETTINGS -> SettingsScreen(
                                statusMsg = statusFor(Screen.MAIN),
                                prefs = prefs, mode = mode,
                                selectedConfig = selected,
                                configs = configs,
                                onImportConfigs = { addConfigs(it) },
                                onRestartService = {
                                    val cfg = selected
                                    if (!VpnState.connected ||
                                        cfg == null) {
                                        setStatus(
                                            "VPN وصله نیست؛ " +
                                            "چیزی ری‌استارت نشد",
                                            Screen.MAIN)
                                    } else {
                                        AppLog.add("ری‌استارت سرویس")
                                        disconnect()
                                        scope.launch {
                                            kotlinx.coroutines
                                                .delay(800)
                                            connectTo(cfg)
                                        }
                                        setStatus(
                                            "در حال ری‌استارت سرویس…",
                                            Screen.MAIN)
                                    }
                                },
                                onStatus = { setStatus(it, Screen.MAIN) },
                                onModeChange = {
                                    mode = it
                                    prefs.edit().putBoolean("advanced",
                                        it == UiMode.ADVANCED).apply()
                                })
                        }
                    }
                }
                if (screen == Screen.MAIN) BottomBar(tab) { tab = it }
            }
        }
    }
}

private fun loadConfigs(context: Context,
                        prefs: android.content.SharedPreferences):
        List<ServerConfig> {
    // A corrupt/unreadable store must not crash startup.
    try {
        val list = SecureConfigStore.readConfigs(context)
        if (list.isNotEmpty()) return list
    } catch (e: Exception) { /* fall through to migration */ }
    return try {
        // Phase-1 migration: group + raw in SharedPreferences.
        val raw = prefs.getStringSet("raw_configs", emptySet())
            ?: emptySet()
        raw.mapNotNull { entry ->
            val group = entry.substringBefore('\t', "Manual")
            ConfigParser.parseAny(entry.substringAfter('\t'), group)
        }.distinctBy { it.id }
    } catch (e: Exception) { emptyList() }
}

private fun loadHistory(context: Context): List<HistoryPoint> = try {
    val f = File(context.filesDir, "history.txt")
    if (f.exists()) History.deserialize(f.readText()) else emptyList()
} catch (e: Exception) { emptyList() }

private fun saveHistory(context: Context, points: List<HistoryPoint>) {
    try {
        File(context.filesDir, "history.txt")
            .writeText(History.serialize(points))
    } catch (e: Exception) { }
}

private fun fetchSubscription(url: String): Pair<String?, String?> {
    try {
        val conn = URL(url).openConnection() as HttpURLConnection
        conn.connectTimeout = 10000; conn.readTimeout = 10000
        conn.setRequestProperty("User-Agent", "Kaveh/0.2")
        val header = conn.getHeaderField("subscription-userinfo")
        if (conn.responseCode in 200..299) {
            return ResilientFetch.readCapped(
                conn.inputStream, ResilientFetch.MAX_BYTES)
                .toString(Charsets.UTF_8) to header
        }
    } catch (e: Exception) { /* fall through to resilient */ }
    // Filtered network: DoH resolution + direct-IP TLS.
    val r = ResilientFetch.fetch(url, timeoutMs = 15000)
    return (if (r.ok) r.text() else null) to null
}

/**
 * Post-connect IP/DNS leak check: public IP echo through the tunnel,
 * DNS servers of the active (VPN) network from LinkProperties, and
 * country lookup for the exit IP. Any step failing = honest null,
 * never a guessed "no leak".
 */
private suspend fun runLeakCheck(context: Context,
    viaSocks: Boolean): LeakCheckResult =
    withContext(Dispatchers.IO) {
        try {
            delay(3000)
            // Xray TUN excludes our own app: a plain fetch would
            // show the DIRECT ip and cry leak falsely. Go through
            // the core SOCKS inbound like fullTest does.
            val proxy = if (viaSocks)
                java.net.Proxy(java.net.Proxy.Type.SOCKS,
                    java.net.InetSocketAddress("127.0.0.1", 10808))
                else java.net.Proxy.NO_PROXY
            val conn = URL("https://api.ipify.org")
                .openConnection(proxy) as HttpURLConnection
            conn.connectTimeout = 8000; conn.readTimeout = 8000
            val ip = conn.inputStream.bufferedReader().readText().trim()
            // DNS servers actually in use on the active network.
            val dnsServers = try {
                val cm = context.getSystemService(
                    ConnectivityManager::class.java)
                val network = cm.activeNetwork
                cm.getLinkProperties(network)?.dnsServers
                    ?.map { it.hostAddress ?: "" }
                    ?.filter { it.isNotBlank() } ?: emptyList()
            } catch (e: Exception) { emptyList() }
            // Exit-IP country (Iranian exit while VPN on = leak).
            val iranian = try {
                val c2 = URL("https://ipwho.is/$ip")
                    .openConnection(proxy) as HttpURLConnection
                c2.connectTimeout = 8000; c2.readTimeout = 8000
                val body = c2.inputStream.bufferedReader().readText()
                val cc = Regex(""""country_code"\s*:\s*"([A-Z]{2})"""")
                    .find(body)?.groupValues?.get(1)
                cc?.let { it == "IR" }
            } catch (e: Exception) { null }
            LeakCheckResult(ip, dnsServers, iranian, checked = true)
        } catch (e: Exception) {
            LeakCheckResult(null, emptyList(), null, checked = true)
        }
    }

/**
 * Operator anti-filter auto-test: detect operator, then measure the
 * selected Xray config with fragment off vs the operator preset's
 * fragment on (real HTTPS measureDelay through the outbound).
 * Keeps and saves whichever is faster on THIS network right now.
 */
private fun runAntiFilterAutoTest(
    context: Context,
    prefs: android.content.SharedPreferences,
    cfg: ServerConfig,
): String {
    val cm = context.getSystemService(ConnectivityManager::class.java)
    val caps = cm.getNetworkCapabilities(cm.activeNetwork)
    val isWifi = caps?.hasTransport(
        NetworkCapabilities.TRANSPORT_WIFI) == true
    val tm = context.getSystemService(TelephonyManager::class.java)
    val operator = OperatorProfiles.detect(tm.networkOperatorName, isWifi)
    val preset = OperatorProfiles.forOperator(operator)
    val relay = (SsPlugin.plan(cfg)
        as? SsPlugin.Plan.RelayTls)?.let {
        SsObfsTlsRelay(cfg.host, cfg.port, it.obfsHost)
            .also { r -> r.start() } }
    return try {
        XrayEnv.init(context)
        val url = "https://www.gstatic.com/generate_204"
        val plain = Libv2ray.measureOutboundDelay(
            XrayConfigBuilder.build(cfg, fragment = false), url)
        val fragmented = Libv2ray.measureOutboundDelay(
            XrayConfigBuilder.build(cfg, fragment = true), url)
        val useFragment = when {
            fragmented > 0 && plain <= 0 -> true
            fragmented > 0 && plain > 0 -> fragmented < plain
            else -> false
        }
        prefs.edit()
            .putBoolean("fragment", useFragment)
            .putString("antifilter_operator", operator.name)
            .apply()
        "اپراتور: ${operator.labelFa} — بدون فرگمنت: " +
            (if (plain > 0) "$plain ms" else "جواب نداد") +
            "، با فرگمنت: " +
            (if (fragmented > 0) "$fragmented ms" else "جواب نداد") +
            " → فرگمنت " + if (useFragment) "روشن موند" else "خاموش موند"
    } catch (e: Exception) {
        "تست ضدفیلتر نشد: ${e.message ?: e.javaClass.simpleName}"
    } finally {
        relay?.stop()
    }
}

@Composable
private fun BottomBar(tab: Tab, onTab: (Tab) -> Unit) {
    Row(Modifier.fillMaxWidth().background(NavyBar).padding(vertical = 14.dp),
        horizontalArrangement = Arrangement.SpaceAround) {
        listOf(Tab.HOME to "Home", Tab.SERVERS to "Servers",
            Tab.SETTINGS to "Settings").forEach { (t, label) ->
            Text(label, fontSize = 16.sp,
                fontWeight = if (tab == t) FontWeight.Bold else FontWeight.Normal,
                color = if (tab == t) Cream else Muted,
                modifier = Modifier.clickable { onTab(t) }.padding(8.dp))
        }
    }
}

@Composable
private fun HomeScreen(connected: Boolean, selected: ServerConfig?,
                       connecting: Boolean = false,
                       mode: UiMode, leak: LeakCheckResult,
                       subInfo: SubscriptionInfo?, statusMsg: String,
                       livePing: Long? = null,
                       configs: List<ServerConfig> = emptyList(),
                       onSelect: (ServerConfig) -> Unit = {},
                       onTestOne: (ServerConfig) -> Unit = {},
                       onTestFull: (ServerConfig) -> Unit = {},
                       onAddAmnezia: (ServerConfig) -> Unit = {},
                       onDelete: (ServerConfig) -> Unit = {},
                       onTestGroup: (List<ServerConfig>, String) -> Unit = { _, _ -> },
                       onToggle: () -> Unit, onBest: () -> Unit,
                       onSpeedTap: () -> Unit = {},
                       onModeChange: (UiMode) -> Unit) {
    // LazyColumn for the whole page: the server list lives under
    // the Location/Ping/Speed boxes (Saeid asked for it here too,
    // not only in the Servers tab) and provider imports can hold
    // thousands of configs, so cards must compose lazily.
    var homeFilter by remember {
        mutableStateOf<ServerFilter>(ServerFilter.All) }
    var homeSearch by remember { mutableStateOf("") }
    var homeSortByPing by remember { mutableStateOf(false) }
    val homeListState = androidx.compose.foundation.lazy
        .rememberLazyListState()
    val homeScope = rememberCoroutineScope()
    LazyColumn(state = homeListState,
        modifier = Modifier.fillMaxSize().padding(horizontal = 24.dp),
        horizontalAlignment = Alignment.CenterHorizontally) {
      item {
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
            Text(if (mode == UiMode.SIMPLE) "ساده" else "پیشرفته",
                color = Muted, fontSize = 13.sp,
                modifier = Modifier.clip(RoundedCornerShape(12.dp))
                    .background(NavyCard).clickable {
                        onModeChange(if (mode == UiMode.SIMPLE)
                            UiMode.ADVANCED else UiMode.SIMPLE)
                    }.padding(horizontal = 12.dp, vertical = 6.dp))
        }
        Spacer(Modifier.height(24.dp))
        // Derafsh emblem IS the connect button: dim off, glowing
        // gold on. A bold ring around it (Saeid) so a new user
        // sees it is the connect button; ring colour = state.
        Box(contentAlignment = Alignment.Center,
            modifier = Modifier.size(238.dp).clip(CircleShape)
                .border(5.dp,
                    when {
                        connected -> Gold
                        connecting -> Gold.copy(alpha = 0.55f)
                        else -> Cream.copy(alpha = 0.75f)
                    }, CircleShape)
                .background(Brush.radialGradient(
                    if (connected) listOf(Color(0xFF6B5510), Navy)
                    else listOf(NavyCard, Navy)))
                .clickable { onToggle() }) {
            Image(painterResource(R.drawable.derafsh), contentDescription = "Connect",
                modifier = Modifier.size(178.dp).clip(CircleShape)
                    .alpha(if (connected) 1f else 0.5f))
        }
        Spacer(Modifier.height(16.dp))
        Text(when {
                connected -> "Connected"
                connecting -> "در حال اتصال… (برای لغو دوباره بزن)"
                else -> "Disconnected"
            },
            color = if (connected) Green else if (connecting) Gold
                else Muted,
            fontSize = 22.sp, fontWeight = FontWeight.Bold)
        Spacer(Modifier.height(24.dp))
        InfoBox("Location") {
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
        InfoBox("Ping") {
            Text(selected?.pingMs?.let { "$it ms" } ?: "—",
                color = Gold, fontSize = 18.sp, fontWeight = FontWeight.Bold)
            if (selected != null && selected.pingMs != null)
                Text(selected.displayProtocolLabel,
                    color = Muted, fontSize = 12.sp)
        }
        // Tap Speed box -> speed chart (Saeid: no separate tab).
        Box(Modifier.clickable { onSpeedTap() }) {
            InfoBox("Speed") {
                Text(selected?.speedMbps?.let { "${it.toInt()} Mbps" } ?: "—",
                    color = Green, fontSize = 18.sp,
                    fontWeight = FontWeight.Bold)
                Text("نمودار سرعت ‹", color = Muted, fontSize = 12.sp)
            }
        }
        Spacer(Modifier.height(16.dp))
        Button(onClick = onBest,
            colors = ButtonDefaults.buttonColors(containerColor = Gold,
                contentColor = Navy),
            modifier = Modifier.fillMaxWidth().height(52.dp)) {
            Text("اتصال به بهترین سرور", fontWeight = FontWeight.Bold, fontSize = 16.sp)
        }
        if (mode == UiMode.ADVANCED) {
            Spacer(Modifier.height(16.dp))
            Text(leak.summaryFa(), color = Muted, fontSize = 13.sp)
            livePing?.let {
                Text("پینگ زنده (حالت بازی): $it ms",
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
                Text("Servers", color = Cream, fontSize = 18.sp,
                    fontWeight = FontWeight.Bold)
            }
            Spacer(Modifier.height(8.dp))
            ServerSearchField(homeSearch) { homeSearch = it }
            Spacer(Modifier.height(8.dp))
            // Same sectioning as the Servers tab (Saeid asked for
            // it here too): protocol filter chips on top, then
            // configs grouped by subscription/provider below.
            Row(Modifier.horizontalScroll(rememberScrollState())) {
                ServerFilters.options(configs).forEach { p ->
                    val label = "${p.label} (${ServerFilters.count(configs, p)})"
                    val active = homeFilter == p
                    Text(label, color = if (active) Navy else Muted,
                        fontSize = 14.sp,
                        modifier = Modifier.padding(end = 8.dp)
                            .clip(RoundedCornerShape(14.dp))
                            .background(if (active) Gold else NavyCard)
                            .clickable { homeFilter = p }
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
                            for (section in ServerSections.sections(
                                    configs, homeFilter, homeSearch,
                                    homeSortByPing)) {
                                idx++
                                for (c in section.configs) {
                                    if (c.id == selected?.id) target = idx
                                    idx++
                                }
                            }
                            if (target >= 0) homeScope.launch {
                                homeListState.animateScrollToItem(target) }
                        }.padding(horizontal = 12.dp, vertical = 7.dp))
            }
        }
        // One section level, by source only (Saeid 2026-12-22):
        // chips filter, they are not sections.
        ServerSections.sections(configs, homeFilter, homeSearch,
            homeSortByPing).forEach { section ->
            val group = section.name
            val list = section.configs
            item(key = "home-group-$group") {
                Row(Modifier.fillMaxWidth().padding(vertical = 8.dp)
                    .clip(RoundedCornerShape(14.dp)).background(NavyCard)
                    .padding(horizontal = 14.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically) {
                    Text("$group  (${list.size})", color = Gold,
                        fontWeight = FontWeight.Bold, fontSize = 15.sp)
                    Spacer(Modifier.weight(1f))
                    Text("⚡️ Test All", color = Gold, fontSize = 13.sp,
                        fontWeight = FontWeight.Bold,
                        modifier = Modifier.clip(RoundedCornerShape(10.dp))
                            .background(Color(0xFF0D1730))
                            .clickable { onTestGroup(list, group) }
                            .padding(horizontal = 10.dp, vertical = 5.dp))
                }
            }
            items(list, key = { "home-" + it.id }) { cfg ->
                ConfigCard(cfg, cfg.id == selected?.id, onSelect,
                    onTestOne, onAddAmnezia, onDelete, onTestFull)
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
                          onTestFull: (ServerConfig) -> Unit = {},
                          onAddAmnezia: (ServerConfig) -> Unit,
                          onDelete: (ServerConfig) -> Unit,
                          onDeleteGroup: (String) -> Unit,
                          onTestGroup: (List<ServerConfig>, String) -> Unit = { _, _ -> },
                             deadIds: Set<String> = emptySet(),
                          onDeleteDead: () -> Unit = {},
                          onDedupe: () -> Unit = {},
                          onExport: () -> Unit = {},
                          statusMsg: String) {
    var confirmDeleteGroup by remember { mutableStateOf<String?>(null) }
    var confirmDeleteDead by remember { mutableStateOf(false) }
    var filter by remember {
        mutableStateOf<ServerFilter>(ServerFilter.All) }
    var search by remember { mutableStateOf("") }
    var sortByPing by remember { mutableStateOf(false) }
    val listState = androidx.compose.foundation.lazy
        .rememberLazyListState()
    val uiScope = rememberCoroutineScope()
    // OpenVPN UDP/TCP are separate chips: their ping tests differ.
    val protocols = ServerFilters.options(configs)
    Column(Modifier.fillMaxSize().padding(20.dp)) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween) {
            Text("Servers", color = Cream, fontSize = 28.sp,
                fontWeight = FontWeight.Bold)
            Button(onClick = onAdd,
                colors = ButtonDefaults.buttonColors(containerColor = Gold,
                    contentColor = Navy)) { Text("+ Add", fontWeight = FontWeight.Bold) }
        }
        Spacer(Modifier.height(12.dp))
        Row(Modifier.horizontalScroll(rememberScrollState())) {
            protocols.forEach { p ->
                val label = "${p.label} (${ServerFilters.count(configs, p)})"
                val active = filter == p
                Text(label, color = if (active) Navy else Muted, fontSize = 14.sp,
                    modifier = Modifier.padding(end = 8.dp)
                        .clip(RoundedCornerShape(14.dp))
                        .background(if (active) Gold else NavyCard)
                        .clickable { filter = p }
                        .padding(horizontal = 14.dp, vertical = 8.dp))
            }
        }
        Spacer(Modifier.height(12.dp))
        ServerSearchField(search) { search = it }
        Spacer(Modifier.height(8.dp))
        Row(Modifier.horizontalScroll(rememberScrollState())) {
            listOf("حذف تکراری‌ها" to onDedupe,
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
                        for (section in ServerSections.sections(
                                configs, filter, search, sortByPing)) {
                            idx++ // section header
                            for (c in section.configs) {
                                if (c.id == selectedId) target = idx
                                idx++
                            }
                        }
                        if (target >= 0) uiScope.launch {
                            listState.animateScrollToItem(target) }
                    }.padding(horizontal = 12.dp, vertical = 7.dp))
        }
        Spacer(Modifier.height(12.dp))
        // Chips are filters only; sections below are by source
        // (Saeid 2026-12-22). No "All"/protocol header row.
        if (deadIds.isNotEmpty()) {
            Spacer(Modifier.height(8.dp))
            Row(Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp))
                .background(Color(0xFF3A1626)).padding(14.dp),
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
        val shown = ServerSearch.apply(
            ServerFilters.apply(configs, filter), search)
        if (configs.isNotEmpty() && shown.isEmpty()) {
            Text("چیزی پیدا نشد؛ فیلتر یا جستجو رو عوض کن.",
                color = Muted)
        }
        LazyColumn(state = listState) {
            ServerSections.sections(configs, filter, search,
                    sortByPing).forEach { section ->
                val group = section.name
                val list = section.configs
                item {
                    Row(Modifier.fillMaxWidth().padding(vertical = 8.dp)
                        .clip(RoundedCornerShape(14.dp)).background(NavyCard)
                        .padding(horizontal = 14.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween) {
                        Text("$group  (${list.size})", color = Gold,
                            fontWeight = FontWeight.Bold, fontSize = 16.sp)
                        Text("⚡️ Test All", color = Gold, fontSize = 13.sp,
                            fontWeight = FontWeight.Bold,
                            modifier = Modifier.clip(RoundedCornerShape(10.dp))
                                .background(Color(0xFF0D1730))
                                .clickable { onTestGroup(list, group) }
                                .padding(horizontal = 10.dp, vertical = 5.dp))
                        Text("پاک کردن همه", color = Color(0xFFF87171),
                            fontSize = 13.sp,
                            modifier = Modifier.clickable {
                                confirmDeleteGroup = group }
                                .padding(6.dp))
                    }
                }
                items(list, key = { it.id }) { cfg ->
                    ConfigCard(cfg, cfg.id == selectedId, onSelect, onTestOne,
                        onAddAmnezia, onDelete, onTestFull)
                }
            }
        }
    }
    if (confirmDeleteDead) {
        AlertDialog(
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
    confirmDeleteGroup?.let { group ->
        AlertDialog(
            onDismissRequest = { confirmDeleteGroup = null },
            title = { Text("پاک کردن همه کانفیگ‌های این بخش؟") },
            text = { Text("همه کانفیگ‌های بخش «$group» پاک می‌شن. " +
                "بقیه بخش‌ها دست نمی‌خورن. این کار برگشت نداره.") },
            confirmButton = {
                TextButton(onClick = {
                    onDeleteGroup(group); confirmDeleteGroup = null }) {
                    Text("پاک کن", color = Color(0xFFF87171)) }
            },
            dismissButton = {
                TextButton(onClick = { confirmDeleteGroup = null }) {
                    Text("نه") }
            })
    }
}

@Composable
private fun ConfigCard(cfg: ServerConfig, selected: Boolean,
                       onSelect: (ServerConfig) -> Unit,
                       onTestOne: (ServerConfig) -> Unit,
                       onAddAmnezia: (ServerConfig) -> Unit,
                       onDelete: (ServerConfig) -> Unit,
                       onTestFull: (ServerConfig) -> Unit = {}) {
    var menu by remember { mutableStateOf(false) }
    Column(Modifier.fillMaxWidth().padding(vertical = 6.dp)
        .clip(RoundedCornerShape(18.dp)).background(NavyCard)
        .border(1.dp, if (selected) Gold else Color.Transparent,
            RoundedCornerShape(18.dp))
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
                    fontWeight = FontWeight.Bold)
                Text(cfg.displayProtocolLabel,
                    color = Muted, fontSize = 13.sp)
            }
            Text("⋮", color = Muted, fontSize = 22.sp,
                modifier = Modifier.clickable { menu = !menu }.padding(8.dp))
        }
        Spacer(Modifier.height(8.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            Pill(cfg.pingMs?.let { "$it ms" } ?: "— ms", Gold)
            Spacer(Modifier.width(8.dp))
            // One real ping + one real speed (Saeid 2026-12-22:
            // «یه پینگ، یه تست سرعت واقعی»). Speed is measured
            // through the tunnel by the full test; until then an
            // honest dash, no symbolic label.
            if (cfg.speedMbps != null)
                Pill("${cfg.speedMbps.toInt()} Mbps", Green)
            else Pill("— Mbps", Muted)
            // No extra "پینگ" pill (Saeid 2026-12-22): the ms
            // number IS the delay; speed pill shows full test.
            Spacer(Modifier.weight(1f))
            Text("تست", color = Gold, fontSize = 14.sp,
                modifier = Modifier.clickable { onTestOne(cfg) }.padding(6.dp))
        }
        Spacer(Modifier.height(6.dp))
        Text("مصرف: ${UsageStats.formatBytes(cfg.usedBytes)}" +
            "  •  میانگین سرعت: " +
            (cfg.avgSpeedMbps?.let { "${it.toInt()} Mbps" } ?: "—"),
            color = Muted, fontSize = 12.sp)
        if (menu) {
            Spacer(Modifier.height(8.dp))
            if (cfg.protocol == Protocol.WIREGUARD) {
                MenuRow("Add Amnezia") { onAddAmnezia(cfg); menu = false }
            }
            MenuRow("تست اتصال کامل (سرعت واقعی)") {
                onTestFull(cfg); menu = false }
            MenuRow("Connect") { onSelect(cfg); menu = false }
            MenuRow("Delete") { onDelete(cfg); menu = false }
        }
    }
}

@Composable
private fun ServerSearchField(query: String, onChange: (String) -> Unit) {
    OutlinedTextField(query, onChange, singleLine = true,
        label = { Text("جستجو — اسم، شهر، کشور، پروتکل") },
        modifier = Modifier.fillMaxWidth())
}

@Composable
private fun Pill(text: String, color: Color) {
    Text(text, color = color, fontSize = 13.sp, fontWeight = FontWeight.Bold,
        modifier = Modifier.clip(RoundedCornerShape(10.dp))
            .background(Color(0xFF0D1730))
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
                      onVpnGate: () -> Unit,
                      onQr: () -> Unit, onFile: (String) -> Unit) {
    var pasteText by remember { mutableStateOf("") }
    var subUrl by remember { mutableStateOf("") }
    var showPaste by remember { mutableStateOf(false) }
    var showSub by remember { mutableStateOf(false) }
    val context = LocalContext.current
    val filePicker = rememberLauncherForActivityResult(
        ActivityResultContracts.GetContent()) { uri ->
        if (uri != null) {
            val text = try {
                context.contentResolver.openInputStream(uri)
                    ?.bufferedReader()?.readText() ?: ""
            } catch (e: Exception) { "" }
            onFile(text)
        }
    }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())
        .padding(20.dp)) {
        ScreenTitle("Add Config", onBack)
        StatusLine(statusMsg)
        // ALL options stay; never drop one when adding another.
        AddRow("Paste link") { showPaste = !showPaste }
        if (showPaste) {
            OutlinedTextField(pasteText, { pasteText = it },
                label = { Text("vless:// …") },
                modifier = Modifier.fillMaxWidth())
            Button(onClick = { onPaste(pasteText) },
                modifier = Modifier.fillMaxWidth()) { Text("Add") }
        }
        AddRow("Scan QR") { onQr() }
        AddRow("Subscription URL") { showSub = !showSub }
        if (showSub) {
            OutlinedTextField(subUrl, { subUrl = it },
                label = { Text("https://…") },
                modifier = Modifier.fillMaxWidth())
            Button(onClick = { onSubscription(subUrl) },
                modifier = Modifier.fillMaxWidth()) { Text("Fetch subscription") }
        }
        AddRow("Import file (.ovpn / .conf)") { filePicker.launch("*/*") }
        AddRow("Manual: L2TP / SSTP / OpenVPN") { onManual() }
        AddRow("From clipboard") { onClipboard() }
        AddRow("Free VPN Gate servers") { onVpnGate() }
        AddRow("Username / Password VPN") { onProvider() }
    }
}

@Composable
private fun AddRow(text: String, onClick: () -> Unit) {
    Text(text, color = Cream, fontSize = 17.sp, fontWeight = FontWeight.SemiBold,
        modifier = Modifier.fillMaxWidth().padding(vertical = 6.dp)
            .clip(RoundedCornerShape(18.dp)).background(NavyCard)
            .clickable { onClick() }.padding(20.dp))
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

@Composable
private fun ManualScreen(onBack: () -> Unit, onAdd: (ServerConfig) -> Unit) {
    // No WireGuard tab: WireGuard configs come from pasted
    // links / imported .conf files (Saeid, 2026-12-21).
    val protocols = listOf("SSTP", "L2TP", "OpenVPN", "OpenConnect",
        "SOCKS", "HTTP")
    var proto by remember { mutableStateOf("SSTP") }
    var transport by remember { mutableStateOf("udp") }
    var server by remember { mutableStateOf("") }
    var username by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var psk by remember { mutableStateOf("") }
    var name by remember { mutableStateOf("") }
    var manualError by remember { mutableStateOf("") }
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
        Spacer(Modifier.height(16.dp))
        Field("Server", server) { server = it }
        Field("Username", username) { username = it }
        Field("Password", password, isPassword = true) { password = it }
        if (proto == "L2TP")
            Field("IPsec pre-shared key (PSK)", psk, isPassword = true) { psk = it }
        Field("Name (optional)", name) { name = it }
        if (manualError.isNotBlank())
            Text(manualError, color = Color(0xFFF87171), fontSize = 13.sp)
        Spacer(Modifier.height(16.dp))
        Button(onClick = {
            val host = server.substringBefore(':').trim()
            val port = server.substringAfter(':', "").toIntOrNull()
                ?: when (proto) {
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
            // Validate instead of silently saving a broken profile
            // (audit: L2TP had no PSK field at all).
            manualError = when {
                host.isBlank() || host.any { it.isWhitespace() } ->
                    "آدرس سرور رو درست بزن"
                port !in 1..65535 -> "پورت باید بین ۱ تا ۶۵۵۳۵ باشه"
                protocol == Protocol.UNKNOWN ->
                    "پروتکل رو انتخاب کن"
                proto in listOf("SSTP", "L2TP", "OpenConnect") &&
                    username.isBlank() -> "یوزرنیم رو بزن"
                else -> ""
            }
            if (manualError.isBlank()) onAdd(ServerConfig(
                id = (proto + host + port + username).hashCode()
                    .toString(),
                name = name.ifBlank { host }, protocol = protocol,
                host = host, port = port, group = "Manual",
                params = mapOf("username" to username,
                    "password" to password,
                    "psk" to psk,
                    "transport" to transport)))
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
                  onChange: (String) -> Unit) {
    var visible by remember { mutableStateOf(false) }
    OutlinedTextField(value, onChange, label = { Text(label) },
        singleLine = true,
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
                           onBack: () -> Unit,
                           onAdd: (List<ServerConfig>) -> Unit,
                           onNote: (String) -> Unit,
                           onApplyAccount: (String, ProviderAccount) -> Int) {
    // Multi-account roster: several accounts per provider, one
    // active; switching rewrites credentials on imported configs
    // instead of re-importing the whole list.
    var accounts by remember { mutableStateOf(
        ProviderAccounts.deserializeAll(
            SecureConfigStore.decryptText(
                prefs.getString("provider_accounts", "") ?: "")
                ?: "")) }
    var activeAccounts by remember { mutableStateOf(
        ProviderAccounts.decodeActive(
            prefs.getString("provider_accounts_active", null))) }
    fun persistAccounts() {
        prefs.edit()
            .putString("provider_accounts",
                try {
                    SecureConfigStore.encryptText(
                        ProviderAccounts.serializeAll(accounts))
                } catch (e: Exception) {
                    // Never fall back to plaintext passwords.
                    onNote("رمزنگاری اکانت نشد؛ ذخیره نشد")
                    prefs.getString("provider_accounts", "")
                        ?: ""
                })
            .putString("provider_accounts_active",
                ProviderAccounts.encodeActive(activeAccounts))
            .apply()
    }
    fun saveAccount(providerId: String, user: String, pass: String,
                    token: String = ""): ProviderAccount? {
        val (next, nextActive) = ProviderAccounts.upsert(
            accounts, activeAccounts, providerId, "", user, pass,
            System.currentTimeMillis(), token)
        accounts = next; activeAccounts = nextActive; persistAccounts()
        return next.firstOrNull {
            it.providerId == providerId && it.username == user.trim() }
    }
    var selected by remember { mutableStateOf(
        Providers.enabled().firstOrNull() ?: Providers.all.first()) }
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
    var username by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var surfHost by remember { mutableStateOf("") }
    var nordToken by remember { mutableStateOf("") }
    var manualExpiry by remember { mutableStateOf("") }
    var expiryBusy by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    // Real expiry from the provider (Saeid: «تاریخ انقضا هم بگیر
    // از سرویس»); where impossible, honest note + manual entry.
    fun refreshExpiry(acc: ProviderAccount) {
        if (!ProviderExpiry.canFetch(acc.providerId, acc)) {
            onNote(ProviderExpiry.impossibleNoteFa(acc.providerId))
            return
        }
        expiryBusy = true
        scope.launch {
            val info = withContext(Dispatchers.IO) {
                ProviderExpiry.fetch(acc) }
            expiryBusy = false
            accounts = ProviderAccounts.applyExpiry(accounts, acc.id,
                info.expiryMs, info.plan, "service",
                System.currentTimeMillis(), info.refused,
                authenticated = info.authenticated || info.found)
            persistAccounts()
            onNote(when {
                info.found -> "تاریخ انقضا از سرویس گرفته شد: " +
                    (accounts.firstOrNull { it.id == acc.id }
                        ?.let { expiryTextFa(it) } ?: "")
                info.noteFa.isNotBlank() -> info.noteFa
                else -> "تاریخ انقضا گرفته نشد"
            })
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
            "ایمپورت آفلاینه و یوزر/پسوردت برای ایمپورت جایی فرستاده نمی‌شه؛ فقط وقتی خودت دکمه‌ی چک انقضا رو بزنی به خود provider می‌ره.",
            color = Gold, fontSize = 13.sp)
        Spacer(Modifier.height(12.dp))
        Providers.all.forEach { p ->
            val active = selected.id == p.id
            Column(Modifier.fillMaxWidth().padding(vertical = 5.dp)
                .clip(RoundedCornerShape(16.dp)).background(NavyCard)
                .border(1.dp, if (active) Gold else Color.Transparent,
                    RoundedCornerShape(16.dp))
                .clickable { selected = p }.padding(16.dp)) {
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
            Text("چند اکانت می‌تونی نگه داری؛ هرکدوم تموم شد، " +
                "با «سوییچ» برو رو بعدی، بدون آوردن دوباره‌ی سرورا.",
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
                        Text(expiryTextFa(acc), color = Muted,
                            fontSize = 12.sp)
                    }
                    TextButton(onClick = { refreshExpiry(acc) }) {
                        Text(if (expiryBusy) "…" else "انقضا",
                            color = Gold) }
                    if (!isActive) TextButton(onClick = {
                        activeAccounts = activeAccounts +
                            (selected.id to acc.id)
                        accounts = ProviderAccounts.markHealth(
                            accounts, acc.id, "")
                        persistAccounts()
                        val changed = onApplyAccount(
                            selected.displayName, acc)
                        onNote(if (changed > 0)
                            "سوییچ شد رو ${acc.label}؛ " +
                                "$changed کانفیگ به‌روز شد"
                            else "سوییچ شد رو ${acc.label}؛ " +
                                "کانفیگی از این سرویس هنوز نیست")
                    }) { Text("سوییچ", color = Gold) }
                    if (acc.health != "refused") TextButton(onClick = {
                        accounts = ProviderAccounts.markHealth(
                            accounts, acc.id, "refused")
                        persistAccounts()
                        val spare = ProviderAccounts.spares(
                            accounts, activeAccounts, selected.id)
                            .firstOrNull()
                        onNote(if (spare != null)
                            "علامت خورد تموم شده؛ اکانت بعدی " +
                                "${spare.label} آماده‌ی سوییچه"
                            else "علامت خورد تموم شده")
                    }) { Text("تموم شد", color = Muted) }
                    TextButton(onClick = {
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
        if (myAccounts.isNotEmpty()) {
            if (myAccounts.firstOrNull()?.let {
                    !ProviderExpiry.canFetch(selected.id, it)
                } == true) {
                Text(ProviderExpiry.impossibleNoteFa(selected.id),
                    color = Muted, fontSize = 12.sp)
            }
            Field("تاریخ انقضای دستی اکانت فعال (2027-01-31)",
                manualExpiry) { manualExpiry = it }
            OutlinedButton(onClick = {
                val ms = ProviderExpiry.parseDateMs(manualExpiry)
                val target = myAccounts.firstOrNull {
                    it.id == activeAccounts[selected.id] }
                    ?: myAccounts.firstOrNull()
                if (ms <= 0 || target == null)
                    onNote("تاریخ رو مثل 2027-01-31 بزن")
                else {
                    accounts = ProviderAccounts.applyExpiry(
                        accounts, target.id, ms, "", "manual",
                        System.currentTimeMillis())
                    persistAccounts()
                    onNote("تاریخ انقضای دستی ذخیره شد: " +
                        (accounts.firstOrNull { it.id == target.id }
                            ?.let { expiryTextFa(it) } ?: ""))
                }
            }, modifier = Modifier.fillMaxWidth().height(44.dp)) {
                Text("ذخیره‌ی تاریخ انقضای دستی", color = Cream)
            }
        }
        Spacer(Modifier.height(12.dp))
        Text("پروتکل‌ها — ${selected.displayName}",
            color = Cream, fontWeight = FontWeight.Bold, fontSize = 15.sp)
        ProviderProtocolSelection.choicesFor(selected.id)
            .forEach { choice ->
                Row(Modifier.fillMaxWidth()
                    .clickable { toggleProto(choice) }
                    .padding(vertical = 2.dp),
                    verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = choice in protoSel,
                        onCheckedChange = { toggleProto(choice) },
                        colors = CheckboxDefaults.colors(
                            checkedColor = Gold,
                            uncheckedColor = Muted,
                            checkmarkColor = Navy))
                    Text(choice.label, color = Cream, fontSize = 15.sp)
                }
            }
        Text(if (protoSel.isEmpty())
                "هیچ پروتکلی انتخاب نشده؛ حداقل یکی رو تیک بزن."
            else "${protoSel.size} پروتکل انتخاب شده: " +
                protoSel.joinToString("، ") { it.label },
            color = if (protoSel.isEmpty()) Gold else Muted,
            fontSize = 13.sp)
        Spacer(Modifier.height(12.dp))
        Field(selected.credentialKind.labelEn + " — username", username) {
            username = it }
        Field("Password", password, isPassword = true) { password = it }
        if (selected.id == "surfshark" ||
            selected.id == "windscribe") {
            Text(if (selected.id == "surfshark")
                    "لیست سرورای Surfshark پشت لاگین حسابه و عمومی " +
                        "نیست؛ هاست رو دستی بزن، مثل " +
                        "at-vie.prod.surfshark.com"
                else "لیست سرورای Windscribe پشت لاگین حسابه؛ هاست " +
                    "رو از صفحه‌ی ساخت کانفیگ OpenVPN بردار، مثل " +
                    "fra-123.windscribe.com و یوزر/پسورد همون صفحه " +
                    "رو بزن (نه پسورد حساب)",
                color = Muted, fontSize = 13.sp)
            Field("Server host", surfHost) { surfHost = it }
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
                isPassword = true) { nordToken = it }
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
            val wanted = protoSel
            scope.launch {
                val (fetched, errorFa) = withContext(Dispatchers.IO) {
                    fetchProviderConfigs(selected.id, username, password,
                        surfHost)
                }
                val result = ProviderProtocolSelection
                    .filter(fetched, wanted)
                busy = false
                if (result.isEmpty())
                    onNote(errorFa.ifBlank {
                        if (fetched.isEmpty())
                            "لیست سرور ${selected.displayName} نیومد؛ " +
                                "اینترنت یا هاست رو چک کن"
                        else "برای پروتکل‌های انتخاب‌شده سروری " +
                            "پیدا نشد" })
                else {
                    // Remember this account for later switching,
                    // then fetch its real expiry from the service.
                    val acc = saveAccount(selected.id, username,
                        password, nordToken)
                    onAdd(result)
                }
            }
        }, modifier = Modifier.fillMaxWidth().height(52.dp),
            colors = ButtonDefaults.buttonColors(containerColor = Gold,
                contentColor = Navy)) {
            Text(if (busy) "در حال آوردن سرورا…"
                else "سرورای انتخاب‌شده رو بیار",
                fontWeight = FontWeight.Bold)
        }
        Spacer(Modifier.height(8.dp))
        OutlinedButton(onClick = {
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
                val cfg = ProviderImport.surfsharkManual(
                    surfHost, username, password)
                if (cfg == null) emptyList<ServerConfig>() to
                    "هاست Surfshark درست نیست؛ مثل " +
                        "at-vie.prod.surfshark.com بزن"
                else listOf(cfg) to ""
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
                // must not fake a successful import.
                val extra = ProviderImport.extraProtocolConfigs(
                    providerId, configs, username, password)
                ProviderImport.withExtras(configs, extra,
                    lastError.ifBlank {
                        "لیست سرور نیومد؛ اینترنت رو چک کن" })            }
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
    // Capped streaming extraction (zip-bomb safe): per-entry
    // 32MB, total 128MB, max 20000 entries.
    out += ProviderImport.ovpnEntriesFromZip(bytes)
        .filter { !it.first.contains("_2.6.") }
        .take(20000)
    return out to ""
}


@Composable
private fun VpnGateScreen(statusMsg: String = "",
                          onBack: () -> Unit,
                          onAdd: (List<ServerConfig>) -> Unit,
                          onNote: (String) -> Unit) {
    // Order is Saeid's: SSTP, L2TP, OpenVPN UDP, OpenVPN TCP.
    val order = VpnGate.ORDER
    var selected by remember { mutableStateOf(order.first()) }
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    Column(Modifier.fillMaxSize().padding(20.dp)) {
        ScreenTitle("Free VPN Gate servers", onBack)
        StatusLine(statusMsg)
        Row(Modifier.horizontalScroll(rememberScrollState())) {
            order.forEach { p ->
                val active = selected == p
                Text(p, color = if (active) Navy else Muted,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.padding(end = 8.dp)
                        .clip(RoundedCornerShape(14.dp))
                        .background(if (active) Gold else NavyCard)
                        .clickable { selected = p }
                        .padding(horizontal = 16.dp, vertical = 9.dp))
            }
        }
        Spacer(Modifier.height(16.dp))
        Text("سرورای رایگان VPN Gate با یوزر/پسورد عمومی vpn. " +
            "پینگ و سرعت فقط بعد از تست واقعی نشون داده می‌شه.",
            color = Muted, fontSize = 13.sp)
        Spacer(Modifier.height(20.dp))
        Button(onClick = {
            if (busy) return@Button
            busy = true
            val proto = selected
            scope.launch {
                val (configs, source) = withContext(Dispatchers.IO) {
                    // Online mirrors first (bounded budget), bundled
                    // snapshot last — never an empty dead end.
                    val (csv, src) = VpnGate.fetchCsv()
                    VpnGate.configsFor(VpnGate.parseCsv(csv), proto) to src
                }
                busy = false
                if (configs.isEmpty())
                    onNote("لیست VPN Gate نیومد؛ دوباره تلاش کن")
                else {
                    if (source.startsWith("snapshot"))
                        onNote("لیست آنلاین نیومد؛ از اسنپ‌شات داخلی " +
                            "${source.removePrefix("snapshot-")} استفاده شد، " +
                            "ممکنه بعضی سروراش کهنه باشن")
                    onAdd(configs)
                }
            }
        }, modifier = Modifier.fillMaxWidth().height(52.dp),
            colors = ButtonDefaults.buttonColors(containerColor = Gold,
                contentColor = Navy)) {
            Text(if (busy) "در حال گرفتن لیست…" else "Fetch servers",
                fontWeight = FontWeight.Bold)
        }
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
private fun SettingsScreen(statusMsg: String = "",
                           prefs: android.content.SharedPreferences,
                           mode: UiMode, onModeChange: (UiMode) -> Unit,
                           selectedConfig: ServerConfig? = null,
                           onStatus: (String) -> Unit = {},
                           configs: List<ServerConfig> = emptyList(),
                           onImportConfigs: (List<ServerConfig>) -> Unit =
                               {},
                           onRestartService: () -> Unit = {}) {
    val settingsContext = LocalContext.current
    val settingsScope = rememberCoroutineScope()
    var geoStatus by remember { mutableStateOf("") }
    var antiFilterStatus by remember { mutableStateOf("") }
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
        "auto_geo" to "Auto update geo",
        "auto_sub" to "Auto update subscription",
        "kill_switch" to "Kill switch",
        "game_mode" to "Game mode (قفل روی کم‌پینگ‌ترین)",
        "connection_sharing" to "Connection sharing (پروکسی SOCKS5)",
        "auto_ranking" to "Background auto-ranking (تست دوره‌ای)",
        "shake_switch" to "Shake to switch (دو تکون قوی، پیش‌فرض خاموش)",
        "doh_pin" to "پین کردن آدرس سرور با DoH (ضد DNS مسموم)",
        "location_spoof" to "جعل لوکیشن GPS روی کشور سرور " +
            "(نیاز به انتخاب Kaveh به‌عنوان اپ لوکیشن ساختگی)",
    )
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())
        .padding(20.dp)) {
        Text("Settings", color = Cream, fontSize = 28.sp,
            fontWeight = FontWeight.Bold)
        Spacer(Modifier.height(16.dp))
        StatusLine(statusMsg)
        Row(Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp))
            .background(NavyCard).padding(16.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween) {
            Text("حالت ساده / پیشرفته", color = Cream, fontSize = 16.sp)
            Switch(checked = mode == UiMode.ADVANCED, onCheckedChange = {
                onModeChange(if (it) UiMode.ADVANCED else UiMode.SIMPLE) })
        }
        // Row 1: Anti-filter. Row 2: Auto-connect apps (experimental).
        // Then the rest, in mockup order (settings6.png).
        val orderedToggles = toggles
        orderedToggles.take(1).forEach { (key, label) ->
            SettingToggle(prefs, key, label)
        }
        // Operator anti-filter auto-test on the current network:
        // tries fragment on/off via Xray measureDelay on the selected
        // Xray config, keeps the faster setting, saves it.
        Column(Modifier.fillMaxWidth().padding(vertical = 5.dp)
            .clip(RoundedCornerShape(16.dp)).background(NavyCard)
            .padding(16.dp)) {
            Text("تست خودکار ضدفیلتر روی شبکه فعلی", color = Cream,
                fontSize = 16.sp, fontWeight = FontWeight.Bold)
            Spacer(Modifier.height(6.dp))
            Text(antiFilterStatus.ifBlank {
                "اپراتورت رو تشخیص می‌ده و فرگمنت روشن/خاموش رو روی " +
                "کانفیگ انتخابی تست می‌کنه؛ هرکدوم سریع‌تر بود همون " +
                "می‌مونه."
            }, color = Muted, fontSize = 13.sp)
            Spacer(Modifier.height(10.dp))
            Box(Modifier.clip(RoundedCornerShape(12.dp)).background(Gold)
                .clickable {
                    val cfg = selectedConfig
                    if (cfg == null ||
                        EngineRouter.engineFor(cfg.protocol) !=
                            EngineKind.XRAY) {
                        antiFilterStatus =
                            "اول یه کانفیگ Xray انتخاب کن تا تست بشه"
                    } else {
                        antiFilterStatus = "در حال تست…"
                        settingsScope.launch {
                            antiFilterStatus = withContext(Dispatchers.IO) {
                                runAntiFilterAutoTest(settingsContext,
                                    prefs, cfg)
                            }
                        }
                    }
                }.padding(horizontal = 18.dp, vertical = 10.dp)) {
                Text("شروع تست خودکار", color = Navy,
                    fontWeight = FontWeight.Bold, fontSize = 14.sp)
            }
        }
        AutoConnectAppsRow(prefs)
        orderedToggles.drop(1).forEach { (key, label) ->
            var value by remember {
                mutableStateOf(prefs.getBoolean(key, key == "iran_direct")) }
            Row(Modifier.fillMaxWidth().padding(vertical = 5.dp)
                .clip(RoundedCornerShape(16.dp)).background(NavyCard)
                .padding(horizontal = 16.dp, vertical = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween) {
                Text(label, color = Cream, fontSize = 16.sp)
                Switch(checked = value, onCheckedChange = {
                    value = it
                    prefs.edit().putBoolean(key, it).apply()
                    if (key == "auto_ranking")
                        RankingWorker.schedule(settingsContext, it)
                    if (key == "location_spoof" && !it)
                        clearLocationSpoof(settingsContext)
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

        // Add-to-panel guide (Device Controls / Quick Settings).
        // Samsung One UI steps verified on device later, not claimed.
        Column(Modifier.fillMaxWidth().padding(vertical = 5.dp)
            .clip(RoundedCornerShape(16.dp)).background(NavyCard)
            .padding(16.dp)) {
            Text("افزودن به پنل (Add to panel)", color = Cream,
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
        var chainId by remember { mutableStateOf(
            prefs.getString("chain_config_id", "") ?: "") }
        var backupText by remember { mutableStateOf("") }
        var updateStatus by remember { mutableStateOf("") }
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
                            .background(if (active) Gold else Navy)
                            .clickable {
                                pingTimeout = ms
                                prefs.edit().putInt(
                                    "ping_timeout_ms", ms).apply()
                            }.padding(horizontal = 12.dp,
                                vertical = 8.dp))
                }
            }
            Spacer(Modifier.height(14.dp))
            Text("زنجیره‌ی پروکسی (Proxy chain)", color = Cream,
                fontSize = 16.sp, fontWeight = FontWeight.Bold)
            Text("کانفیگ اصلی از داخل این کانفیگ وصل می‌شه " +
                "(فقط Xray). هیچ‌کدوم = خاموش.",
                color = Muted, fontSize = 13.sp)
            val chainCandidates = configs.filter {
                EngineRouter.engineFor(it.protocol) ==
                    EngineKind.XRAY }.take(30)
            Text(if (chainId.isBlank()) "زنجیره: خاموش"
                else "زنجیره: " + (configs.firstOrNull {
                    it.id == chainId }?.displayLocation ?: chainId),
                color = Gold, fontSize = 13.sp)
            Row(Modifier.horizontalScroll(rememberScrollState())
                .padding(top = 6.dp)) {
                Text("خاموش", color = if (chainId.isBlank()) Navy
                    else Muted, fontWeight = FontWeight.Bold,
                    fontSize = 13.sp,
                    modifier = Modifier.padding(end = 8.dp)
                        .clip(RoundedCornerShape(12.dp))
                        .background(if (chainId.isBlank()) Gold
                            else Navy)
                        .clickable {
                            chainId = ""
                            prefs.edit().remove("chain_config_id")
                                .apply()
                        }.padding(horizontal = 12.dp,
                            vertical = 8.dp))
                chainCandidates.forEach { c ->
                    val active = chainId == c.id
                    Text(c.displayLocation + " " +
                        c.displayProtocolLabel,
                        color = if (active) Navy else Muted,
                        fontSize = 13.sp,
                        modifier = Modifier.padding(end = 8.dp)
                            .clip(RoundedCornerShape(12.dp))
                            .background(if (active) Gold else Navy)
                            .clickable {
                                chainId = c.id
                                prefs.edit().putString(
                                    "chain_config_id", c.id).apply()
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
                        val cm = settingsContext.getSystemService(
                            ClipboardManager::class.java)
                        cm.setPrimaryClip(android.content.ClipData
                            .newPlainText("kaveh-backup",
                                ConfigStore.serializeAll(configs)))
                        onStatus("بکاپ ${configs.size} کانفیگ " +
                            "کپی شد")
                    }.padding(horizontal = 16.dp, vertical = 10.dp)) {
                    Text("کپی بکاپ", color = Navy,
                        fontWeight = FontWeight.Bold, fontSize = 14.sp)
                }
                Spacer(Modifier.width(10.dp))
                Box(Modifier.clip(RoundedCornerShape(12.dp))
                    .background(Navy).clickable {
                        val restored = ConfigStore.deserializeAll(
                            backupText)
                        if (restored.isEmpty())
                            onStatus("بکاپ معتبر نیست")
                        else onImportConfigs(restored)
                    }.padding(horizontal = 16.dp, vertical = 10.dp)) {
                    Text("بازیابی از متن زیر", color = Cream,
                        fontWeight = FontWeight.Bold, fontSize = 14.sp)
                }
            }
            Field("متن بکاپ برای بازیابی", backupText) {
                backupText = it }
            Spacer(Modifier.height(14.dp))
            Text("چک آپدیت", color = Cream, fontSize = 16.sp,
                fontWeight = FontWeight.Bold)
            Text(updateStatus.ifBlank {
                "نسخه‌ی فعلی ${UpdateCheck.CURRENT}" },
                color = Muted, fontSize = 13.sp)
            Box(Modifier.padding(top = 8.dp)
                .clip(RoundedCornerShape(12.dp)).background(Gold)
                .clickable {
                    updateStatus = "در حال چک…"
                    settingsScope.launch {
                        updateStatus = withContext(Dispatchers.IO) {
                            val r = ResilientFetch.fetch(
                                UpdateCheck.LATEST_URL)
                            val rel = r.text()?.let {
                                UpdateCheck.parseLatest(it) }
                            when {
                                rel == null ->
                                    "چک آپدیت نشد؛ اینترنت رو چک کن"
                                UpdateCheck.isNewer(rel.tag) ->
                                    "نسخه‌ی جدید ${rel.tag} اومده: " +
                                        rel.url
                                else -> "همین نسخه آخریشه " +
                                    "(${rel.tag})"
                            }
                        }
                    }
                }.padding(horizontal = 16.dp, vertical = 10.dp)) {
                Text("چک کن", color = Navy,
                    fontWeight = FontWeight.Bold, fontSize = 14.sp)
            }
        }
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
                // Only a complete valid IP is saved; saving
                // mid-typing text crashed addDnsServer later.
                if (IpValidation.isValidIp(v.trim())) prefs.edit()
                    .putString("dns_server", v.trim()).apply()
            }
            if (dnsText.isNotBlank() &&
                !IpValidation.isValidIp(dnsText.trim()))
                Text("DNS معتبر نیست؛ ذخیره نشد (مثل 1.1.1.1)",
                    color = Gold, fontSize = 12.sp)
            Text("Test URL", color = Cream, fontSize = 16.sp)
            Field("Test URL", testUrlText) { v ->
                testUrlText = v
                if (v.startsWith("http")) prefs.edit()
                    .putString("test_url", v.trim()).apply()
            }
        }
        SplitAppsRow(prefs)
        // Restart service + in-app log (approved features).
        // Log lines are sanitized in AppLog; no credentials.
        var logTick by remember { mutableStateOf(0) }
        Column(Modifier.fillMaxWidth().padding(vertical = 5.dp)
            .clip(RoundedCornerShape(16.dp)).background(NavyCard)
            .padding(16.dp)) {
            Text("سرویس و لاگ", color = Cream, fontSize = 16.sp,
                fontWeight = FontWeight.Bold)
            Spacer(Modifier.height(10.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Box(Modifier.clip(RoundedCornerShape(12.dp))
                    .background(Gold)
                    .clickable { onRestartService() }
                    .padding(horizontal = 16.dp, vertical = 10.dp)) {
                    Text("ری‌استارت سرویس", color = Navy,
                        fontWeight = FontWeight.Bold, fontSize = 14.sp)
                }
                Box(Modifier.clip(RoundedCornerShape(12.dp))
                    .background(Navy)
                    .clickable { logTick++ }
                    .padding(horizontal = 16.dp, vertical = 10.dp)) {
                    Text("تازه‌سازی لاگ", color = Cream, fontSize = 14.sp)
                }
            }
            Spacer(Modifier.height(10.dp))
            val lines = remember(logTick) { AppLog.all() }
            if (lines.isEmpty()) {
                Text("لاگی نیست.", color = Muted, fontSize = 13.sp)
            } else {
                Text(lines.takeLast(60).joinToString("\n"),
                    color = Muted, fontSize = 12.sp,
                    fontFamily = androidx.compose.ui.text.font
                        .FontFamily.Monospace)
            }
            Spacer(Modifier.height(10.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Box(Modifier.clip(RoundedCornerShape(12.dp))
                    .background(Navy)
                    .clickable {
                        val cm = settingsContext.getSystemService(
                            android.content.Context.CLIPBOARD_SERVICE)
                            as android.content.ClipboardManager
                        cm.setPrimaryClip(android.content.ClipData
                            .newPlainText("kaveh-log",
                                AppLog.all().joinToString("\n")))
                        onStatus("لاگ کپی شد")
                    }.padding(horizontal = 16.dp, vertical = 10.dp)) {
                    Text("کپی لاگ", color = Cream, fontSize = 14.sp)
                }
                Box(Modifier.clip(RoundedCornerShape(12.dp))
                    .background(Navy)
                    .clickable { AppLog.clear(); logTick++ }
                    .padding(horizontal = 16.dp, vertical = 10.dp)) {
                    Text("پاک کردن لاگ", color = Cream, fontSize = 14.sp)
                }
            }
        }
        Column(Modifier.fillMaxWidth().padding(vertical = 5.dp)
            .clip(RoundedCornerShape(16.dp)).background(NavyCard)
            .padding(16.dp)) {
            Text("Language", color = Cream, fontSize = 16.sp)
            Text("فعلاً فارسی/انگلیسی ترکیبیه؛ انتخاب زبان جدا بعداً.",
                color = Muted, fontSize = 13.sp)
            Spacer(Modifier.height(8.dp))
            Text("About", color = Cream, fontSize = 16.sp)
            Text("Kaveh v0.2 beta — کلاینت VPN اندروید، " +
                "متن‌باز. Xray + OpenVPN + SSTP + L2TP + OpenConnect.",
                color = Muted, fontSize = 13.sp)
            if (prefs.getBoolean("connection_sharing", false)) {
                Spacer(Modifier.height(8.dp))
                Text("اشتراک اتصال روشنه: پروکسی SOCKS5 " +
                    "آی‌پی گوشی:10808 با یوزر kaveh و پسورد " +
                    KavehVpnService.sharingPassword(prefs) +
                    " — بدون پسورد کسی وصل نمی‌شه.",
                    color = Gold, fontSize = 13.sp)
            }
        }
        Spacer(Modifier.height(12.dp))
        if (geoStatus.isNotBlank()) {
            Text(geoStatus, color = Muted, fontSize = 13.sp)
            Spacer(Modifier.height(8.dp))
        }
        Text("Kaveh v0.2 beta — Xray + OpenVPN + SSTP + L2TP + " +
            "OpenConnect، جئوی کامل FDeghy فشرده تو APK",
            color = Muted, fontSize = 12.sp)
    }
}

@Composable
private fun ChartScreen(history: List<HistoryPoint>, onBack: () -> Unit) {
    // Approved sample: ~/workspace/kaveh-ui/chart.png
    // Entry: tap Speed box on Home. No separate tab.
    val dayStart = remember {
        val cal = java.util.Calendar.getInstance()
        cal.set(java.util.Calendar.HOUR_OF_DAY, 0)
        cal.set(java.util.Calendar.MINUTE, 0)
        cal.set(java.util.Calendar.SECOND, 0)
        cal.set(java.util.Calendar.MILLISECOND, 0)
        cal.timeInMillis
    }
    val today = History.today(history, dayStart)
    val windows = History.bestWorstWindow(today, dayStart)
    val fastest = History.fastestCity(today)
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())
        .padding(20.dp)) {
        ScreenTitle("Speed chart", onBack)
        Text("Today", color = Muted, fontSize = 16.sp)
        Spacer(Modifier.height(16.dp))
        if (today.size < 2) {
            Text("هنوز داده‌ای نیست. اول چند تا تست بزن تا نمودار " +
                "از تستای خودت ساخته بشه؛ عدد الکی نمی‌کشیم.",
                color = Muted, fontSize = 14.sp)
        } else {
            Box(Modifier.fillMaxWidth().height(300.dp)
                .clip(RoundedCornerShape(18.dp)).background(NavyCard)
                .padding(16.dp)) {
                Canvas(Modifier.fillMaxSize()) {
                    val maxSpeed = maxOf(100.0,
                        today.mapNotNull { it.speedMbps }.maxOrNull() ?: 0.0)
                    val maxPing = maxOf(100.0,
                        today.mapNotNull { it.pingMs?.toDouble() }
                            .maxOrNull() ?: 0.0)
                    fun x(ms: Long) = ((ms - dayStart) / 86400000f) * size.width
                    // gridlines 0/25/50/75/100
                    for (i in 0..4) {
                        val y = size.height * i / 4
                        drawLine(Muted.copy(alpha = 0.25f),
                            Offset(0f, y), Offset(size.width, y), 1f)
                    }
                    fun line(points: List<Pair<Float, Float>>, color: Color) {
                        if (points.size < 2) return
                        val path = Path()
                        path.moveTo(points[0].first, points[0].second)
                        points.drop(1).forEach { path.lineTo(it.first, it.second) }
                        drawPath(path, color, style = Stroke(width = 4f))
                        points.forEach { drawCircle(color, 6f, it.let {
                            Offset(it.first, it.second) }) }
                    }
                    line(today.filter { it.speedMbps != null }.map {
                        x(it.epochMs) to
                            (size.height * (1 - it.speedMbps!! / maxSpeed))
                                .toFloat()
                    }, Green)
                    line(today.filter { it.pingMs != null }.map {
                        x(it.epochMs) to
                            (size.height * (1 - it.pingMs!! / maxPing))
                                .toFloat()
                    }, Color(0xFFF59E0B))
                }
                Row(Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween) {
                    Text("Speed Mbps", color = Green,
                        fontWeight = FontWeight.Bold, fontSize = 14.sp)
                    Text("Ping ms", color = Color(0xFFF59E0B),
                        fontWeight = FontWeight.Bold, fontSize = 14.sp)
                }
            }
            Row(Modifier.fillMaxWidth().padding(top = 6.dp),
                horizontalArrangement = Arrangement.SpaceBetween) {
                listOf("00:00", "06:00", "12:00", "18:00", "24:00")
                    .forEach { Text(it, color = Muted, fontSize = 12.sp) }
            }
            Spacer(Modifier.height(16.dp))
            Column(Modifier.fillMaxWidth()
                .clip(RoundedCornerShape(18.dp)).background(NavyCard)
                .padding(16.dp)) {
                if (windows != null) {
                    Text("Best: %02d:00-%02d:00".format(
                        windows.first.first, windows.first.last),
                        color = Cream, fontWeight = FontWeight.Bold,
                        fontSize = 16.sp)
                    Text("Worst: %02d:00-%02d:00".format(
                        windows.second.first, windows.second.last),
                        color = Cream, fontWeight = FontWeight.Bold,
                        fontSize = 16.sp)
                }
                if (fastest != null) {
                    Text("$fastest fastest today", color = Muted,
                        fontSize = 15.sp)
                }
            }
        }
    }
}


@Composable
private fun SettingToggle(prefs: android.content.SharedPreferences,
                          key: String, label: String) {
    var value by remember {
        mutableStateOf(prefs.getBoolean(key, key == "iran_direct")) }
    Row(Modifier.fillMaxWidth().padding(vertical = 5.dp)
        .clip(RoundedCornerShape(16.dp)).background(NavyCard)
        .padding(horizontal = 16.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween) {
        Text(label, color = Cream, fontSize = 16.sp)
        Switch(checked = value, onCheckedChange = {
            value = it
            prefs.edit().putBoolean(key, it).apply()
        })
    }
}

/** Split-tunnel app picker: chosen apps bypass the VPN. */
@Composable
private fun SplitAppsRow(prefs: android.content.SharedPreferences) {
    val context = LocalContext.current
    var expanded by remember { mutableStateOf(false) }
    var selected by remember {
        mutableStateOf(prefs.getStringSet("split_packages",
            emptySet())?.toSet() ?: emptySet()) }
    val apps = remember {
        try {
            val intent = Intent(Intent.ACTION_MAIN)
                .addCategory(Intent.CATEGORY_LAUNCHER)
            context.packageManager.queryIntentActivities(intent, 0)
                .map { it.activityInfo.packageName to
                    it.loadLabel(context.packageManager).toString() }
                .distinctBy { it.first }
                .filter { it.first != context.packageName }
                .sortedBy { it.second.lowercase() }
        } catch (e: Exception) { emptyList() }
    }
    Column(Modifier.fillMaxWidth().padding(vertical = 5.dp)
        .clip(RoundedCornerShape(16.dp)).background(NavyCard)
        .padding(16.dp)) {
        Text("برنامه‌های خارج از VPN (Split tunnel)",
            color = Cream, fontSize = 16.sp,
            modifier = Modifier.fillMaxWidth()
                .clickable { expanded = !expanded })
        Text("${selected.size} برنامه انتخاب شده؛ Split tunnel رو " +
            "روشن کن تا اینا مستقیم وصل شن.",
            color = Muted, fontSize = 12.sp)
        if (expanded) {
            Column(Modifier.heightIn(max = 320.dp)
                .verticalScroll(rememberScrollState())) {
                apps.forEach { (pkg, label) ->
                    Row(Modifier.fillMaxWidth()
                        .clickable {
                            selected = if (pkg in selected)
                                selected - pkg else selected + pkg
                            prefs.edit().putStringSet(
                                "split_packages", selected).apply()
                        }.padding(vertical = 6.dp),
                        verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(checked = pkg in selected,
                            onCheckedChange = { checked ->
                                selected = if (checked) selected + pkg
                                    else selected - pkg
                                prefs.edit().putStringSet(
                                    "split_packages", selected).apply()
                            })
                        Text(label, color = Cream, fontSize = 15.sp)
                    }
                }
            }
        }
    }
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
    val apps = remember {
        try {
            val intent = Intent(Intent.ACTION_MAIN)
                .addCategory(Intent.CATEGORY_LAUNCHER)
            context.packageManager.queryIntentActivities(intent, 0)
                .map { it.activityInfo.packageName to
                    it.loadLabel(context.packageManager).toString() }
                .distinctBy { it.first }
                .filter { it.first != context.packageName }
                .sortedBy { it.second.lowercase() }
        } catch (e: Exception) { emptyList() }
    }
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
                    "Usage Access داره تا بفهمه کدوم برنامه جلوئه.",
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
                    context.startService(Intent(context,
                        app.kaveh.vpn.service.AutoConnectService::class.java))
                } else {
                    context.stopService(Intent(context,
                        app.kaveh.vpn.service.AutoConnectService::class.java))
                }
            })
        }
        if (expanded) {
            Spacer(Modifier.height(8.dp))
            Text("برنامه‌ها رو انتخاب کن (${selected.size} انتخاب شده):",
                color = Muted, fontSize = 13.sp)
            Column(Modifier.heightIn(max = 320.dp)
                .verticalScroll(rememberScrollState())) {
                apps.forEach { (pkg, label) ->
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
