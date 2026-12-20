package app.kaveh.vpn

import android.app.Activity
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import androidx.activity.ComponentActivity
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
        setContent { KavehApp() }
    }
}

private enum class Tab { HOME, SERVERS, SETTINGS }
private enum class Screen { MAIN, ADD, MANUAL, PROVIDER, VPNGATE, WARP, CHART, QR }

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
    var statusMsg by remember { mutableStateOf("") }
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

    fun save(list: List<ServerConfig>) {
        configs = list
        // File store: holds thousands of provider configs + all fields.
        scope.launch(Dispatchers.IO) {
            try {
                File(context.filesDir, "configs.txt")
                    .writeText(ConfigStore.serializeAll(list))
            } catch (e: Exception) { }
        }
    }
    fun addConfigs(newOnes: List<ServerConfig>) {
        if (newOnes.isEmpty()) { statusMsg = "کانفیگی پیدا نشد"; return }
        save(configs + newOnes)
        statusMsg = "${newOnes.size} کانفیگ اضافه شد"
        screen = Screen.MAIN; tab = Tab.SERVERS
    }

    // Real traffic counters -> per-config usage on session end.
    LaunchedEffect(Unit) {
        VpnState.onSessionEnd = { configId, bytes, avgMbps ->
            val updated = configs.map {
                if (it.id == configId)
                    UsageStats.recordSession(it, bytes, avgMbps)
                else it
            }
            save(updated)
        }
        RankingWorker.schedule(context,
            prefs.getBoolean("auto_ranking", false))
        if (prefs.getBoolean("auto_geo", false)) {
            val result = withContext(Dispatchers.IO) {
                val dir = java.io.File(context.filesDir, "geo")
                GeoUpdater.checkAndUpdate(dir,
                    GeoUpdater.installedTag(dir))
            }
            if (result.updated) statusMsg = result.messageFa
        }
    }
    // Keep UI in sync with the service (connect success/failure).
    LaunchedEffect(Unit) {
        while (true) {
            delay(2000)
            if (connected != VpnState.connected)
                connected = VpnState.connected
            VpnState.lastError?.let {
                if (statusMsg != it) statusMsg = it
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
        while (true) {
            val r = withContext(Dispatchers.IO) {
                HandshakeTester.test(selected, timeoutMs = 2000)
            }
            if (r.ok) livePing = r.ms
            delay(2000)
        }
    }

    var pendingConnect by remember { mutableStateOf<ServerConfig?>(null) }
    fun startConnect(cfg: ServerConfig) {
        if (cfg.protocol == Protocol.OPENVPN) {
            OpenVpnEngine.connect(context, cfg) { msg -> statusMsg = msg }
            statusMsg = "در حال اتصال OpenVPN…"
        } else {
            context.startService(KavehVpnService.startIntent(context, cfg))
            statusMsg = "در حال اتصال ${cfg.protocol.label}…"
        }
        scope.launch { leak = runLeakCheck(context) }
    }
    val vpnPermission = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()) { result ->
        val cfg = pendingConnect
        if (result.resultCode == Activity.RESULT_OK && cfg != null) {
            startConnect(cfg)
        } else statusMsg = "اجازه VPN داده نشد"
    }
    val qrLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()) { result ->
        val text = result.data?.getStringExtra(QrScanActivity.EXTRA_QR_TEXT)
        if (result.resultCode == Activity.RESULT_OK && !text.isNullOrBlank()) {
            val sub = ConfigParser.parseSubscription(text, "QR")
            addConfigs(if (sub.isNotEmpty()) sub
                else listOfNotNull(ConfigParser.parseAny(text, "QR")))
        } else statusMsg = "اسکن QR انجام نشد"
    }

    fun connectTo(cfg: ServerConfig) {
        selectedId = cfg.id
        prefs.edit().putString("selected", cfg.id).apply()
        val engine = EngineRouter.engineFor(cfg.protocol)
        if (!EngineRouter.isImplemented(engine)) {
            statusMsg = EngineRouter.notImplementedMessageFa(engine)
            return
        }
        pendingConnect = cfg
        val prepare = VpnService.prepare(context)
        if (prepare != null) vpnPermission.launch(prepare)
        else startConnect(cfg)
    }
    fun disconnect() {
        OpenVpnEngine.disconnect()
        context.startService(Intent(context, KavehVpnService::class.java)
            .setAction(KavehVpnService.ACTION_STOP))
        connected = false; statusMsg = "قطع شد"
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
                            statusMsg = "تکون خوردی؛ سوییچ به ${next.displayLocation}"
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
     * Level-1 test for one config. Xray family uses the core's real
     * HTTPS measureDelay (Exclave-style, through the outbound);
     * other protocols use their protocol handshake probe.
     */
    suspend fun testOneConfig(cfg: ServerConfig): HandshakeResult =
        withContext(Dispatchers.IO) {
            if (EngineRouter.engineFor(cfg.protocol) == EngineKind.XRAY) {
                try {
                    val geoDir = java.io.File(context.filesDir, "geo")
                    Libv2ray.initCoreEnv(geoDir.absolutePath,
                        context.filesDir.absolutePath)
                    val start = System.nanoTime()
                    val delayMs = Libv2ray.measureOutboundDelay(
                        XrayConfigBuilder.build(cfg),
                        "https://www.gstatic.com/generate_204")
                    if (delayMs > 0) return@withContext HandshakeResult(
                        true, delayMs, "Xray HTTPS measureDelay")
                    HandshakeResult(false, null,
                        "Xray measureDelay جواب نداد")
                } catch (e: Exception) {
                    // Core unavailable (e.g. geo missing): fall back
                    // to handshake probe, labelled as such.
                    HandshakeTester.test(cfg)
                }
            } else HandshakeTester.test(cfg)
        }

    var fullTestRunning by remember { mutableStateOf(false) }
    /**
     * Level-2 full test (sequential, one tunnel at a time): real
     * connection, then HTTPS latency + download speed through the
     * tunnel. Numbers only from the real fetch; failure = no numbers.
     */
    fun fullTest(cfg: ServerConfig) {
        if (fullTestRunning) {
            statusMsg = "تست کامل قبلی هنوز داره اجرا می‌شه"
            return
        }
        fullTestRunning = true
        statusMsg = "تست اتصال کامل ${cfg.displayLocation}…"
        scope.launch {
            try {
                connectTo(cfg)
                val deadline = System.currentTimeMillis() + 25_000
                while (!VpnState.connected &&
                    System.currentTimeMillis() < deadline) delay(500)
                if (!VpnState.connected) {
                    statusMsg = "اتصال کامل برقرار نشد؛ عددی ثبت نشد. " +
                        (VpnState.lastError ?: "")
                    return@launch
                }
                val (pingMs, speedMbps) = withContext(Dispatchers.IO) {
                    // Latency: HTTPS 204 through tunnel.
                    val t0 = System.nanoTime()
                    val c1 = URL("https://www.gstatic.com/generate_204")
                        .openConnection() as HttpURLConnection
                    c1.connectTimeout = 10000; c1.readTimeout = 10000
                    c1.inputStream.readBytes()
                    val ping = (System.nanoTime() - t0) / 1_000_000
                    // Speed: 5 MB download through tunnel.
                    val t1 = System.nanoTime()
                    val c2 = URL(
                        "https://speed.cloudflare.com/__down?bytes=5000000")
                        .openConnection() as HttpURLConnection
                    c2.connectTimeout = 10000; c2.readTimeout = 30000
                    val bytes = c2.inputStream.readBytes().size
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
                statusMsg = "اتصال کامل: $pingMs ms — " +
                    "${"%.1f".format(speedMbps)} Mbps"
            } catch (e: Exception) {
                statusMsg = "تست کامل نشد: " +
                    (e.message ?: e.javaClass.simpleName)
            } finally {
                fullTestRunning = false
            }
        }
    }

    fun testAll(thenConnectBest: Boolean) {
        if (configs.isEmpty()) { statusMsg = "اول کانفیگ اضافه کن"; return }
        statusMsg = "در حال تست هندشیک همه کانفیگ‌ها…"
        scope.launch {
            val tested = withContext(Dispatchers.IO) {
                configs.map { cfg ->
                    async {
                        val r = testOneConfig(cfg)
                        if (r.ok) cfg.copy(pingMs = r.ms,
                            testLevel = TestLevel.HANDSHAKE)
                        else cfg.copy(pingMs = null, testLevel = TestLevel.NONE)
                    }
                }.awaitAll()
            }
            save(tested)
            tested.forEach { recordHistory(it) }
            deadIds = DeadCleanup.deadConfigs(tested).map { it.id }.toSet()
            val best = BestPicker.pickBest(tested)
            statusMsg = if (best != null)
                "بهترین: ${best.displayLocation} — ${best.pingMs} ms (هندشیک)"
            else "هیچ سروری جواب نداد"
            if (thenConnectBest && best != null) connectTo(best)
        }
    }

    MaterialTheme(colorScheme = darkColorScheme(
        background = Navy, surface = NavyCard, primary = Gold,
        onBackground = Cream, onSurface = Cream)) {
        Surface(Modifier.fillMaxSize(), color = Navy) {
            Column(Modifier.fillMaxSize()) {
                Box(Modifier.weight(1f)) {
                    when (screen) {
                        Screen.ADD -> AddScreen(
                            onBack = { screen = Screen.MAIN },
                            onPaste = { text ->
                                addConfigs(listOfNotNull(
                                    ConfigParser.parseAny(text)))
                            },
                            onClipboard = {
                                val cm = context.getSystemService(
                                    ClipboardManager::class.java)
                                val text = cm.primaryClip
                                    ?.getItemAt(0)?.text?.toString() ?: ""
                                val sub = ConfigParser.parseSubscription(
                                    text, "Clipboard")
                                addConfigs(if (sub.isNotEmpty()) sub
                                    else listOfNotNull(ConfigParser.parseAny(text)))
                            },
                            onSubscription = { url ->
                                scope.launch {
                                    val (body, header) = withContext(Dispatchers.IO) {
                                        fetchSubscription(url)
                                    }
                                    subInfo = SubscriptionInfoParser.parse(header)
                                    addConfigs(ConfigParser.parseSubscription(
                                        body ?: "", "My Subscription"))
                                }
                            },
                            onManual = { screen = Screen.MANUAL },
                            onProvider = { screen = Screen.PROVIDER },
                            onVpnGate = { screen = Screen.VPNGATE },
                            onWarp = { screen = Screen.WARP },
                            onQr = {
                                qrLauncher.launch(Intent(context,
                                    QrScanActivity::class.java)) },
                            onFile = { text ->
                                addConfigs(listOfNotNull(
                                    ConfigParser.parseAny(text, "Manual")))
                            }
                        )
                        Screen.MANUAL -> ManualScreen(
                            onBack = { screen = Screen.ADD },
                            onAdd = { cfg -> addConfigs(listOf(cfg)) })
                        Screen.PROVIDER -> ProviderScreen(
                            onBack = { screen = Screen.ADD },
                            onAdd = { list -> addConfigs(list) },
                            onNote = { statusMsg = it })
                        Screen.VPNGATE -> VpnGateScreen(
                            onBack = { screen = Screen.ADD },
                            onAdd = { list -> addConfigs(list) },
                            onNote = { statusMsg = it })
                        Screen.CHART -> ChartScreen(
                            history = history,
                            onBack = { screen = Screen.MAIN })
                        Screen.QR -> ChartScreen(
                            history = history,
                            onBack = { screen = Screen.MAIN })
                        Screen.WARP -> WarpScreen(
                            onBack = { screen = Screen.ADD },
                            onAdd = { cfg -> addConfigs(listOf(cfg)) },
                            onNote = { statusMsg = it })
                        Screen.MAIN -> when (tab) {
                            Tab.HOME -> HomeScreen(
                                connected = connected, selected = selected,
                                mode = mode, leak = leak, subInfo = subInfo,
                                statusMsg = statusMsg,
                                livePing = livePing,
                                onToggle = {
                                    if (connected) disconnect()
                                    else if (selected != null) connectTo(selected)
                                    else { screen = Screen.ADD }
                                },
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
                                onTestAll = { testAll(false) },
                                onTestFull = { cfg -> fullTest(cfg) },
                                onTestOne = { cfg ->
                                    scope.launch {
                                        val r = testOneConfig(cfg)
                                        save(configs.map {
                                            if (it.id == cfg.id && r.ok) it.copy(
                                                pingMs = r.ms,
                                                testLevel = TestLevel.HANDSHAKE)
                                            else it })
                                        statusMsg = if (r.ok)
                                            "${cfg.displayLocation}: ${r.ms} ms (${r.detail})"
                                        else {
                                            val d = Diagnostics.diagnose(
                                                FailureKind.SERVER_NOT_ANSWERING)
                                            "${d.messageFa} ${d.fixFa}"
                                        }
                                    }
                                },
                                onAddAmnezia = { cfg ->
                                    val updated = Amnezia.applyToConfig(
                                        cfg, cfg.isWarpGenerated)
                                    save(configs.map {
                                        if (it.id == cfg.id) updated else it })
                                    statusMsg =
                                        "Amnezia اضافه شد؛ اتصالش باید تست زنده بشه"
                                },
                                onDelete = { cfg ->
                                    save(configs.filter { it.id != cfg.id }) },
                                onDeleteGroup = { group ->
                                    save(configs.filter { it.group != group })
                                    statusMsg = "همه کانفیگ‌های بخش $group پاک شد" },
                                deadIds = deadIds,
                                onDeleteDead = {
                                    save(configs.filter { it.id !in deadIds })
                                    statusMsg = "${deadIds.size} کانفیگ مرده پاک شد"
                                    deadIds = emptySet() },
                                statusMsg = statusMsg)
                            Tab.SETTINGS -> SettingsScreen(
                                prefs = prefs, mode = mode,
                                selectedConfig = selected,
                                onStatus = { statusMsg = it },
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
    val file = File(context.filesDir, "configs.txt")
    if (file.exists()) {
        val list = ConfigStore.deserializeAll(file.readText())
        if (list.isNotEmpty()) return list
    }
    // Phase-1 migration: group + raw in SharedPreferences.
    val raw = prefs.getStringSet("raw_configs", emptySet()) ?: emptySet()
    return raw.mapNotNull { entry ->
        val group = entry.substringBefore('\t', "Manual")
        ConfigParser.parseAny(entry.substringAfter('\t'), group)
    }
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
    return try {
        val conn = URL(url).openConnection() as HttpURLConnection
        conn.connectTimeout = 10000; conn.readTimeout = 10000
        conn.setRequestProperty("User-Agent", "Kaveh/0.1")
        val header = conn.getHeaderField("subscription-userinfo")
        val body = conn.inputStream.bufferedReader().readText()
        body to header
    } catch (e: Exception) { null to null }
}

/**
 * Post-connect IP/DNS leak check: public IP echo through the tunnel,
 * DNS servers of the active (VPN) network from LinkProperties, and
 * country lookup for the exit IP. Any step failing = honest null,
 * never a guessed "no leak".
 */
private suspend fun runLeakCheck(context: Context): LeakCheckResult =
    withContext(Dispatchers.IO) {
        try {
            delay(3000)
            val conn = URL("https://api.ipify.org").openConnection()
                as HttpURLConnection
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
                val c2 = URL("https://ipwho.is/$ip").openConnection()
                    as HttpURLConnection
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
    return try {
        val geoDir = java.io.File(context.filesDir, "geo")
        Libv2ray.initCoreEnv(geoDir.absolutePath,
            context.filesDir.absolutePath)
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
                       mode: UiMode, leak: LeakCheckResult,
                       subInfo: SubscriptionInfo?, statusMsg: String,
                       livePing: Long? = null,
                       onToggle: () -> Unit, onBest: () -> Unit,
                       onSpeedTap: () -> Unit = {},
                       onModeChange: (UiMode) -> Unit) {
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())
        .padding(24.dp), horizontalAlignment = Alignment.CenterHorizontally) {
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
        // Derafsh emblem IS the connect button: dim off, glowing gold on.
        Box(contentAlignment = Alignment.Center,
            modifier = Modifier.size(220.dp).clip(CircleShape)
                .background(Brush.radialGradient(
                    if (connected) listOf(Color(0xFF6B5510), Navy)
                    else listOf(NavyCard, Navy)))
                .clickable { onToggle() }) {
            Image(painterResource(R.drawable.derafsh), contentDescription = "Connect",
                modifier = Modifier.size(170.dp)
                    .alpha(if (connected) 1f else 0.45f))
        }
        Spacer(Modifier.height(16.dp))
        Text(if (connected) "Connected" else "Disconnected",
            color = if (connected) Green else Muted,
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
                        fontSize = 28.sp)
                    Spacer(Modifier.width(10.dp))
                }
                Text(selected?.displayLocation ?: "—",
                    color = Cream, fontSize = 22.sp, fontWeight = FontWeight.Bold)
            }
        }
        InfoBox("Ping") {
            Text(selected?.pingMs?.let { "$it ms" } ?: "—",
                color = Gold, fontSize = 24.sp, fontWeight = FontWeight.Bold)
            if (selected?.testLevel == TestLevel.HANDSHAKE)
                Text("هندشیک", color = Muted, fontSize = 12.sp)
            if (selected?.testLevel == TestLevel.FULL_CONNECTION)
                Text("اتصال کامل", color = Green, fontSize = 12.sp)
        }
        // Tap Speed box -> speed chart (Saeid: no separate tab).
        Box(Modifier.clickable { onSpeedTap() }) {
            InfoBox("Speed") {
                Text(selected?.speedMbps?.let { "${it.toInt()} Mbps" } ?: "—",
                    color = Green, fontSize = 24.sp,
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

@Composable
private fun InfoBox(label: String, content: @Composable () -> Unit) {
    Column(Modifier.fillMaxWidth().padding(vertical = 6.dp)
        .clip(RoundedCornerShape(18.dp)).background(NavyCard)
        .border(1.dp, Gold.copy(alpha = 0.6f), RoundedCornerShape(18.dp))
        .padding(16.dp)) {
        Text(label, color = Muted, fontSize = 14.sp)
        Spacer(Modifier.height(6.dp))
        content()
    }
}

@Composable
private fun ServersScreen(configs: List<ServerConfig>, selectedId: String?,
                          onAdd: () -> Unit, onSelect: (ServerConfig) -> Unit,
                          onTestAll: () -> Unit, onTestOne: (ServerConfig) -> Unit,
                          onTestFull: (ServerConfig) -> Unit = {},
                          onAddAmnezia: (ServerConfig) -> Unit,
                          onDelete: (ServerConfig) -> Unit,
                          onDeleteGroup: (String) -> Unit,
                          deadIds: Set<String> = emptySet(),
                          onDeleteDead: () -> Unit = {},
                          statusMsg: String) {
    var confirmDeleteGroup by remember { mutableStateOf<String?>(null) }
    var confirmDeleteDead by remember { mutableStateOf(false) }
    var filter by remember { mutableStateOf<Protocol?>(null) }
    val protocols = listOf(null) + Protocol.values()
        .filter { p -> configs.any { it.protocol == p } }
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
                val label = p?.label ?: "All"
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
        Button(onClick = onTestAll, modifier = Modifier.fillMaxWidth(),
            colors = ButtonDefaults.buttonColors(containerColor = NavyCard,
                contentColor = Cream)) {
            Text("Test all — تست هندشیک همه")
        }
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
        LazyColumn {
            val shown = configs.filter { filter == null || it.protocol == filter }
            shown.groupBy { it.group }.forEach { (group, list) ->
                item {
                    Row(Modifier.fillMaxWidth().padding(vertical = 8.dp)
                        .clip(RoundedCornerShape(14.dp)).background(NavyCard)
                        .padding(horizontal = 14.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween) {
                        Text("$group  (${list.size})", color = Gold,
                            fontWeight = FontWeight.Bold, fontSize = 16.sp)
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
                Text(cfg.protocol.label +
                    if (cfg.isWarpGenerated) " — WARP" else "",
                    color = Muted, fontSize = 13.sp)
            }
            Text("⋮", color = Muted, fontSize = 22.sp,
                modifier = Modifier.clickable { menu = !menu }.padding(8.dp))
        }
        Spacer(Modifier.height(8.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            Pill(cfg.pingMs?.let { "$it ms" } ?: "— ms", Gold)
            Spacer(Modifier.width(8.dp))
            Pill(cfg.speedMbps?.let { "${it.toInt()} Mbps" } ?: "— Mbps", Green)
            Spacer(Modifier.width(8.dp))
            when (cfg.testLevel) {
                TestLevel.HANDSHAKE -> Pill("هندشیک", Muted)
                TestLevel.FULL_CONNECTION -> Pill("اتصال کامل", Green)
                TestLevel.NONE -> {}
            }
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
            if (cfg.protocol == Protocol.WIREGUARD || cfg.isWarpGenerated) {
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
private fun AddScreen(onBack: () -> Unit, onPaste: (String) -> Unit,
                      onClipboard: () -> Unit,
                      onSubscription: (String) -> Unit,
                      onManual: () -> Unit, onProvider: () -> Unit,
                      onVpnGate: () -> Unit, onWarp: () -> Unit,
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

@Composable
private fun ScreenTitle(title: String, onBack: () -> Unit) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Text("←", color = Gold, fontSize = 24.sp,
            modifier = Modifier.clickable { onBack() }.padding(8.dp))
        Text(title, color = Cream, fontSize = 26.sp, fontWeight = FontWeight.Bold)
    }
    Spacer(Modifier.height(16.dp))
}

@Composable
private fun ManualScreen(onBack: () -> Unit, onAdd: (ServerConfig) -> Unit) {
    val protocols = listOf("SSTP", "L2TP", "OpenVPN", "OpenConnect",
        "SOCKS", "HTTP", "WireGuard")
    var proto by remember { mutableStateOf("SSTP") }
    var transport by remember { mutableStateOf("udp") }
    var server by remember { mutableStateOf("") }
    var username by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var code2fa by remember { mutableStateOf("") }
    var name by remember { mutableStateOf("") }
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
        Field("Password", password) { password = it }
        Field("2FA code (if needed)", code2fa) { code2fa = it }
        Field("Name (optional)", name) { name = it }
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
                    else -> 51820
                }
            val protocol = when (proto) {
                "SSTP" -> Protocol.SSTP; "L2TP" -> Protocol.L2TP
                "OpenVPN" -> Protocol.OPENVPN
                "OpenConnect" -> Protocol.OPENCONNECT
                "SOCKS" -> Protocol.SOCKS; "HTTP" -> Protocol.HTTP
                else -> Protocol.WIREGUARD
            }
            if (host.isNotBlank()) onAdd(ServerConfig(
                id = (proto + host + port).hashCode().toString(),
                name = name.ifBlank { host }, protocol = protocol,
                host = host, port = port, group = "Manual",
                params = mapOf("username" to username,
                    "password" to password,
                    "transport" to transport)))
        }, modifier = Modifier.fillMaxWidth().height(52.dp),
            colors = ButtonDefaults.buttonColors(containerColor = Gold,
                contentColor = Navy)) {
            Text("Add", fontWeight = FontWeight.Bold)
        }
    }
}

@Composable
private fun Field(label: String, value: String, onChange: (String) -> Unit) {
    OutlinedTextField(value, onChange, label = { Text(label) },
        singleLine = true, modifier = Modifier.fillMaxWidth().padding(vertical = 5.dp))
}

@Composable
private fun ProviderScreen(onBack: () -> Unit,
                           onAdd: (List<ServerConfig>) -> Unit,
                           onNote: (String) -> Unit) {
    var selected by remember { mutableStateOf(Providers.enabled().first()) }
    var username by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var code2fa by remember { mutableStateOf("") }
    var surfHost by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())
        .padding(20.dp)) {
        ScreenTitle("Username / Password VPN", onBack)
        Text("سرویس رو انتخاب کن؛ همه سروراش با هم میان، دونه‌دونه نه.",
            color = Muted, fontSize = 14.sp)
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
        Spacer(Modifier.height(12.dp))
        Field(selected.credentialKind.labelEn + " — username", username) {
            username = it }
        Field("Password", password) { password = it }
        Field("2FA code (if needed)", code2fa) { code2fa = it }
        if (selected.id == "surfshark") {
            Text("لیست سرورای Surfshark پشت لاگین حسابه و عمومی نیست؛ " +
                "هاست رو دستی بزن، مثل at-vie.prod.surfshark.com",
                color = Muted, fontSize = 13.sp)
            Field("Server host", surfHost) { surfHost = it }
        }
        Spacer(Modifier.height(12.dp))
        Button(onClick = {
            if (username.isBlank() || password.isBlank()) {
                onNote("یوزر و پسورد رو بزن"); return@Button
            }
            busy = true
            scope.launch {
                val result = withContext(Dispatchers.IO) {
                    fetchProviderConfigs(selected.id, username, password,
                        surfHost)
                }
                busy = false
                if (result.isEmpty())
                    onNote("لیست سرور ${selected.displayName} نیومد؛ " +
                        "اینترنت یا هاست رو چک کن")
                else onAdd(result)
            }
        }, modifier = Modifier.fillMaxWidth().height(52.dp),
            colors = ButtonDefaults.buttonColors(containerColor = Gold,
                contentColor = Navy)) {
            Text(if (busy) "در حال آوردن سرورا…" else "همه سرورا رو بیار",
                fontWeight = FontWeight.Bold)
        }
    }
}

/** Real bulk fetch: public lists/zips only, credentials applied. */
private fun fetchProviderConfigs(providerId: String, username: String,
                                 password: String,
                                 surfHost: String): List<ServerConfig> {
    return try {
        when (providerId) {
            "privatevpn" -> {
                val html = httpGetText("https://privatevpn.com/serverlist/")
                    ?: return emptyList()
                ProviderImport.privateVpnFromHtml(html, username, password)
            }
            "surfshark" -> listOfNotNull(
                ProviderImport.surfsharkManual(surfHost, username, password))
            else -> {
                val urls = ProviderImport.zipUrls[providerId]
                    ?: return emptyList()
                val group = Providers.all.first { it.id == providerId }
                    .displayName
                urls.flatMap { url ->
                    val entries = downloadZipOvpnEntries(url)
                    ProviderImport.fromOvpnEntries(providerId, group,
                        entries, username, password)
                }
            }
        }
    } catch (e: Exception) { emptyList() }
}

private fun httpGetText(url: String): String? = try {
    val conn = URL(url).openConnection() as HttpURLConnection
    conn.connectTimeout = 15000; conn.readTimeout = 30000
    conn.setRequestProperty("User-Agent", "Kaveh/0.2")
    conn.inputStream.bufferedReader().readText()
} catch (e: Exception) { null }

private fun downloadZipOvpnEntries(url: String):
        List<Pair<String, String>> {
    val out = mutableListOf<Pair<String, String>>()
    val conn = URL(url).openConnection() as HttpURLConnection
    conn.connectTimeout = 15000; conn.readTimeout = 120000
    conn.setRequestProperty("User-Agent", "Kaveh/0.2")
    ZipInputStream(conn.inputStream).use { zip ->
        var entry = zip.nextEntry
        while (entry != null) {
            if (entry.name.endsWith(".ovpn", true) &&
                !entry.name.contains("_2.6.")) {
                out += entry.name to zip.readBytes()
                    .toString(Charsets.UTF_8)
            }
            entry = zip.nextEntry
        }
    }
    return out
}


@Composable
private fun VpnGateScreen(onBack: () -> Unit,
                          onAdd: (List<ServerConfig>) -> Unit,
                          onNote: (String) -> Unit) {
    // Order is Saeid's: SSTP, L2TP, OpenVPN UDP, OpenVPN TCP.
    val order = VpnGate.ORDER
    var selected by remember { mutableStateOf(order.first()) }
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    Column(Modifier.fillMaxSize().padding(20.dp)) {
        ScreenTitle("Free VPN Gate servers", onBack)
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
            "پینگ و سرعت نمایشی از خود لیسته؛ تست واقعی با دکمه تست.",
            color = Muted, fontSize = 13.sp)
        Spacer(Modifier.height(20.dp))
        Button(onClick = {
            busy = true
            scope.launch {
                val configs = withContext(Dispatchers.IO) {
                    // HTTPS first; HTTP fallback (verified: HTTPS can
                    // return empty reply, HTTP serves the CSV).
                    val csv = httpGetText(VpnGate.HTTPS_URL)
                        ?: httpGetText(VpnGate.HTTP_URL)
                    if (csv == null) emptyList()
                    else VpnGate.configsFor(VpnGate.parseCsv(csv), selected)
                }
                busy = false
                if (configs.isEmpty())
                    onNote("لیست VPN Gate نیومد؛ دوباره تلاش کن")
                else onAdd(configs)
            }
        }, modifier = Modifier.fillMaxWidth().height(52.dp),
            colors = ButtonDefaults.buttonColors(containerColor = Gold,
                contentColor = Navy)) {
            Text(if (busy) "در حال گرفتن لیست…" else "Fetch servers",
                fontWeight = FontWeight.Bold)
        }
    }
}


@Composable
private fun WarpScreen(onBack: () -> Unit, onAdd: (ServerConfig) -> Unit,
                       onNote: (String) -> Unit) {
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    Column(Modifier.fillMaxSize().padding(20.dp)) {
        ScreenTitle("WARP", onBack)
        Text("Free Cloudflare WARP", color = Cream, fontSize = 18.sp,
            fontWeight = FontWeight.Bold)
        Spacer(Modifier.height(8.dp))
        Text("اول آی‌پی تمیز با هندشیک واقعی وایرگارد اسکن می‌شه، " +
            "بعد حساب WARP ساخته و کانفیگ آماده می‌شه؛ رندوم وصل " +
            "نمی‌شیم. روی کانفیگ ساخته‌شده Add Amnezia هم هست.",
            color = Muted, fontSize = 14.sp)
        Spacer(Modifier.height(20.dp))
        Button(onClick = {
            busy = true
            scope.launch {
                val result = withContext(Dispatchers.IO) {
                    registerWarpWithCleanIp()
                }
                busy = false
                if (result != null) onAdd(result)
                else onNote("WARP ساخته نشد؛ آی‌پی تمیز پیدا نشد یا " +
                    "ثبت کلودفلر جواب نداد. دوباره تلاش کن")
            }
        }, modifier = Modifier.fillMaxWidth().height(52.dp),
            colors = ButtonDefaults.buttonColors(containerColor = Gold,
                contentColor = Navy)) {
            Text(if (busy) "در حال اسکن و ساخت…" else
                "اسکن آی‌پی تمیز و ساخت کانفیگ",
                fontWeight = FontWeight.Bold)
        }
    }
}

/** Clean-IP scan (real WG handshake) + real Cloudflare registration. */
private fun registerWarpWithCleanIp(): ServerConfig? {
    val (priv, pub) = X25519.generateKeyPair()
    val privB64 = Base64.getEncoder().encodeToString(priv)
    val pubB64 = Base64.getEncoder().encodeToString(pub)
    val peerPub = Base64.getDecoder().decode(Warp.PEER_PUBLIC_KEY)
    // Scan candidates in parallel with real handshake initiations.
    val best = Warp.candidateIps.map { ip ->
        ip to warpHandshakeProbe(ip, 2408, priv, pub, peerPub)
    }.filter { it.second != null }
        .minByOrNull { it.second!! }
    val endpointIp = best?.first ?: return null
    val tos = java.time.Instant.now().toString()
    val conn = URL(Warp.REG_URL).openConnection() as HttpURLConnection
    conn.requestMethod = "POST"
    conn.connectTimeout = 15000; conn.readTimeout = 15000
    conn.doOutput = true
    conn.setRequestProperty("Content-Type", "application/json")
    conn.setRequestProperty("User-Agent", "okhttp/3.12.1")
    conn.outputStream.use {
        it.write(Warp.registrationBody(pubB64, tos)
            .toByteArray(Charsets.UTF_8))
    }
    if (conn.responseCode !in 200..299) return null
    val json = conn.inputStream.bufferedReader().readText()
    val reg = Warp.parseRegistration(json) ?: return null
    val cfg = Warp.buildConfig(reg, privB64, endpointIp, 2408)
    return cfg.copy(pingMs = best.second,
        testLevel = TestLevel.HANDSHAKE)
}

private fun warpHandshakeProbe(ip: String, port: Int, priv: ByteArray,
                               pub: ByteArray, peerPub: ByteArray): Long? {
    val start = System.nanoTime()
    return try {
        java.net.DatagramSocket().use { sock ->
            sock.soTimeout = 2500
            val addr = java.net.InetAddress.getByName(ip)
            val pkt = Warp.handshakeInitiation(priv, pub, peerPub)
            sock.send(java.net.DatagramPacket(pkt, pkt.size, addr, port))
            val buf = ByteArray(2048)
            val resp = java.net.DatagramPacket(buf, buf.size)
            sock.receive(resp)
            if (Warp.isHandshakeResponse(buf.copyOf(resp.length)))
                (System.nanoTime() - start) / 1_000_000 else null
        }
    } catch (e: Exception) { null }
}


@Composable
private fun SettingsScreen(prefs: android.content.SharedPreferences,
                           mode: UiMode, onModeChange: (UiMode) -> Unit,
                           selectedConfig: ServerConfig? = null,
                           onStatus: (String) -> Unit = {}) {
    val settingsContext = LocalContext.current
    val settingsScope = rememberCoroutineScope()
    var geoStatus by remember { mutableStateOf("") }
    var antiFilterStatus by remember { mutableStateOf("") }
    // Uniform rows, no yellow highlights. NO WARP row here (it is in Add).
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
    )
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())
        .padding(20.dp)) {
        Text("Settings", color = Cream, fontSize = 28.sp,
            fontWeight = FontWeight.Bold)
        Spacer(Modifier.height(16.dp))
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
        listOf("DNS", "Test URL", "Language", "About").forEach { label ->
            Text(label, color = Cream, fontSize = 16.sp,
                modifier = Modifier.fillMaxWidth().padding(vertical = 5.dp)
                    .clip(RoundedCornerShape(16.dp)).background(NavyCard)
                    .padding(16.dp))
        }
        Spacer(Modifier.height(12.dp))
        if (geoStatus.isNotBlank()) {
            Text(geoStatus, color = Muted, fontSize = 13.sp)
            Spacer(Modifier.height(8.dp))
        }
        Text("Kaveh v0.1 beta — Xray + OpenVPN + SSTP + L2TP + " +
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
