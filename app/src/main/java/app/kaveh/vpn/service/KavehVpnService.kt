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
import app.kaveh.vpn.core.EngineKind
import app.kaveh.vpn.core.EngineRouter
import app.kaveh.vpn.core.GeoUpdater
import app.kaveh.vpn.core.Protocol
import app.kaveh.vpn.core.ServerConfig
import app.kaveh.vpn.core.SsObfsTlsRelay
import app.kaveh.vpn.core.SsPlugin
import app.kaveh.vpn.core.XrayConfigBuilder
import app.kaveh.vpn.core.ppp.L2tpClient
import app.kaveh.vpn.core.ppp.PppIpConfig
import app.kaveh.vpn.core.ppp.SstpClient
import app.kaveh.vpn.core.wg.AmneziaWgClient
import app.kaveh.vpn.core.wg.WgIpConfig
import libv2ray.CoreCallbackHandler
import libv2ray.CoreController
import libv2ray.Libv2ray
import org.infradead.libopenconnect.LibOpenConnect
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream

/**
 * One VpnService for all engines except OpenVPN (its library ships
 * its own service):
 * - Xray family: libv2ray core reads the TUN fd directly.
 * - SSTP / L2TP-IPsec: pure-Kotlin PPP engines (core/ppp); this
 *   service pumps IP packets between TUN and the PPP session.
 * - OpenConnect: native libopenconnect.so (built from source, NDK)
 *   with upstream JNI; onSetupTun establishes the TUN.
 *
 * Traffic counters: exact PPP packet bytes for SSTP/L2TP; UID
 * TrafficStats delta for Xray/OpenConnect (core owns the TUN).
 * Session end is reported via VpnState.onSessionEnd so the UI can
 * record per-config usage. NOT live-tested on a device yet.
 */
class KavehVpnService : VpnService() {

    private var tunFd: ParcelFileDescriptor? = null
    private var controller: CoreController? = null
    private var sstp: SstpClient? = null
    private var l2tp: L2tpClient? = null
    private var amnezia: AmneziaWgClient? = null
    private var ssRelay: SsObfsTlsRelay? = null
    private var openConnect: LibOpenConnect? = null
    @Volatile private var running = false
    // Generation counter: every start/stop bumps it; stale engine
    // threads from a cancelled attempt must not flip state back
    // (Saeid: second connect press stuck, VPN icon up, not
    // actually connected).
    @Volatile private var generation = 0
    private var sessionConfigId: String? = null
    private var sessionStartMs = 0L
    private var uidRxStart = 0L
    private var uidTxStart = 0L

    override fun onStartCommand(intent: Intent?, flags: Int,
                                startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> { stopTunnel(); stopSelf() }
            null -> { stopTunnel(); stopSelf() }
            ACTION_START -> {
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
                    return START_NOT_STICKY
                }
                stopTunnel()
                val gen = ++generation
                VpnState.clearError()
                VpnState.setConnecting(reqId)
                val protocol = intent.getStringExtra(EXTRA_PROTOCOL)
                    ?.let { runCatching { Protocol.valueOf(it) }.getOrNull() }
                    ?: Protocol.VLESS
                sessionConfigId = intent.getStringExtra(EXTRA_CONFIG_ID)
                sessionStartMs = System.currentTimeMillis()
                uidRxStart = TrafficStats.getUidRxBytes(Process.myUid())
                uidTxStart = TrafficStats.getUidTxBytes(Process.myUid())
                startForeground(NOTIF_ID, buildNotification())
                // Watchdog: connecting longer than 35s = stuck.
                // Roll back TUN/core, report honestly, no zombie
                // VPN icon with no tunnel behind it.
                Thread {
                    Thread.sleep(35000)
                    if (gen == generation &&
                        VpnState.phase == VpnPhase.CONNECTING) {
                        VpnState.setError(
                            "اتصال طول کشید و لغو شد؛ دوباره تلاش کن")
                        stopTunnel()
                        stopSelf()
                    }
                }.start()
                when (EngineRouter.engineFor(protocol)) {
                    EngineKind.XRAY -> {
                        // obfs-tls Shadowsocks: loopback relay
                        // must listen before the core dials it.
                        val relayHost = intent
                            .getStringExtra(EXTRA_SS_RELAY_HOST)
                        if (!relayHost.isNullOrBlank()) {
                            val relay = SsObfsTlsRelay(
                                relayHost,
                                intent.getIntExtra(
                                    EXTRA_SS_RELAY_PORT, 443),
                                intent.getStringExtra(
                                    EXTRA_SS_RELAY_OBFS_HOST)
                                    ?: relayHost,
                                protect = { sock ->
                                    protect(sock) })
                            try {
                                relay.start()
                                ssRelay = relay
                            } catch (e: Exception) {
                                VpnState.setError(
                                    "رله obfs شروع نشد: " +
                                        (e.message
                                            ?: e.javaClass
                                                .simpleName))
                            }
                        }
                        if (VpnState.lastError == null)
                            intent.getStringExtra(EXTRA_XRAY_JSON)
                                ?.let { startXray(intent, it, gen) }
                        else { stopTunnel(gen); stopSelf() }
                    }
                    EngineKind.SSTP -> startSstp(intent, gen)
                    EngineKind.L2TP -> startL2tp(intent, gen)
                    EngineKind.OPENCONNECT ->
                        startOpenConnect(intent, gen)
                    EngineKind.AMNEZIAWG ->
                        startAmnezia(intent, gen)
                    else -> VpnState.setError("موتور پشتیبانی نمی‌شه")
                }
            }
        }
        return START_NOT_STICKY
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
        val proxyMode = prefs.getBoolean("proxy_mode", false)
        try {
            XrayEnv.init(this)
        } catch (e: Exception) {
            VpnState.setError("هسته Xray شروع نشد: " +
                (e.message ?: e.javaClass.simpleName))
            if (gen == generation) { stopTunnel(gen); stopSelf() }
            return
        }
        if (!proxyMode) {
            // TUN shape reimplemented from the rivals'
            // engineering (Exclave/Tunnelix/ZedSecure):
            // 172.19.0.1/30 client, virtual DNS 172.19.0.2
            // inside the TUN subnet answered by the core
            // itself (dns-out), IPv6 ALWAYS captured into
            // the TUN (proxied when the IPv6 setting is on,
            // blackholed by a core routing rule when off —
            // never leaked outside), MTU 1500, own app
            // excluded so core sockets cannot loop (the
            // libv2ray callback has no protect() hook).
            // WireGuard: AllowedIPs is BOTH the cryptokey
            // routing table and the TUN route set (official
            // WG app / WG Tunnel). Capturing 0.0.0.0/0 for a
            // split-tunnel WG config blackholed everything
            // outside AllowedIPs instead of letting it go
            // direct. MTU follows the config (WG default
            // 1280), not a blanket 1500.
            val wgAllowed = intent.getStringExtra(
                EXTRA_WG_ALLOWED)?.split(',')
                ?.map { it.trim() }
                ?.filter { it.isNotEmpty() }.orEmpty()
            val wgSplit = protocol == "WIREGUARD" &&
                wgAllowed.isNotEmpty() &&
                wgAllowed.none { it == "0.0.0.0/0" } &&
                wgAllowed.none { it == "::/0" }
            val wgMtu = intent.getIntExtra(EXTRA_WG_MTU, 0)
            val builder = Builder()
                .setSession("Kaveh")
                .setMtu(if (protocol == "WIREGUARD")
                    (if (wgMtu in 576..1500) wgMtu else 1280)
                    else 1500)
                .addAddress("172.19.0.1", 30)
                .addDisallowedApplication(packageName)
            if (wgSplit) {
                for (route in wgAllowed) {
                    val parts = route.split("/")
                    if (parts.size == 2) runCatching {
                        builder.addRoute(parts[0],
                            parts[1].toInt()) }
                }
                // Virtual DNS must stay reachable.
                runCatching { builder.addRoute("172.19.0.2", 32) }
            } else {
                builder.addRoute("0.0.0.0", 0)
            }
            runCatching { builder.addDnsServer("172.19.0.2") }
            runCatching {
                builder.addAddress("fd00:1::1", 126)
                if (!wgSplit) builder.addRoute("::", 0)
            }
            if (android.os.Build.VERSION.SDK_INT >= 29)
                runCatching { builder.setMetered(false) }
            // Split tunnel: chosen apps bypass the VPN entirely.
            if (prefs.getBoolean("split_tunnel", false)) {
                val bypass = prefs.getStringSet("split_packages",
                    emptySet()) ?: emptySet()
                for (pkg in bypass) {
                    if (pkg != packageName)
                        runCatching { builder.addDisallowedApplication(pkg) }
                }
            }
            tunFd = try { builder.establish() } catch (e: Exception) {
                VpnState.setError("TUN ساخته نشد: " +
                    (e.message ?: e.javaClass.simpleName))
                null
            }
            if (tunFd == null) {
                VpnState.setError(VpnState.lastError
                    ?: "اجازه VPN نیست یا VPN دیگه‌ای فعاله")
                // No zombie foreground service without a TUN.
                if (gen == generation) { stopTunnel(gen); stopSelf() }
                return
            }
        }
        val ctrl = Libv2ray.newCoreController(object : CoreCallbackHandler {
            // startLoop BLOCKS for the life of the core; the old
            // code set connected=true only after it returned, i.e.
            // never while running — UI showed disconnected, second
            // press restarted and got stuck. startup() is the real
            // "core is up" signal. It is NOT proof traffic
            // passes (Shadowsocks dials lazily): the traffic
            // check below separates "core up" from "internet
            // works" so the next failure is diagnosable.
            override fun startup(): Long {
                if (gen == generation) {
                    VpnState.setConnected(true, sessionConfigId)
                    checkTraffic(gen, prefs)
                }
                return 0
            }
            override fun shutdown(): Long = 0
            override fun onEmitStatus(code: Long, message: String?): Long {
                // Was discarded: core status lines are the
                // first diagnostic when a connect fails.
                if (!message.isNullOrBlank() && gen == generation)
                    AppLog.add("هسته: $message")
                return 0
            }
        })
        controller = ctrl
        VpnState.activeController = ctrl
        running = true
        val fd = tunFd?.fd ?: 0
        AppLog.add("شروع هسته Xray؛ TUN fd=$fd" +
            if (proxyMode) " (حالت پروکسی)" else "")
        Thread {
            try {
                ctrl.startLoop(xrayJson, fd)
                // startLoop returned: core stopped (normal stop or
                // it died). Only report if still current generation
                // and we thought we were connected/connecting.
                if (gen == generation &&
                    VpnState.phase != VpnPhase.IDLE) {
                    if (VpnState.phase == VpnPhase.CONNECTING)
                        VpnState.setError(
                            "هسته Xray قبل از اتصال کامل متوقف شد")
                    if (prefs.getBoolean("kill_switch", false) &&
                        VpnState.phase == VpnPhase.CONNECTED) {
                        // Keep TUN blackhole, don't leak.
                        running = false
                        if (gen == generation) controller = null
                        VpnState.setConnected(false)
                    } else {
                        stopTunnel(gen)
                        stopSelf()
                    }
                }
            } catch (e: Exception) {
                if (gen != generation) return@Thread
                // Raw core errors are English and can echo
                // the SS 2022 key; log sanitized, show Persian.
                AppLog.add("خطای هسته: " +
                    (e.message ?: e.javaClass.simpleName))
                VpnState.setError(mapCoreError(e))
                VpnState.setConnected(false)
                // Kill switch: keep the TUN up (blackhole) instead of
                // leaking traffic outside a dead tunnel.
                if (!prefs.getBoolean("kill_switch", false)) {
                    stopTunnel(gen)
                } else {
                    running = false
                    if (gen == generation) controller = null
                }
            }
        }.start()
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
    private fun checkTraffic(gen: Int,
                             prefs: android.content.SharedPreferences) {
        val ctrl = controller ?: return
        Thread {
            val urls = listOf(
                prefs.getString("test_url",
                    "https://www.gstatic.com/generate_204")
                    ?: "https://www.gstatic.com/generate_204",
                "https://www.google.com/generate_204",
            ).distinct()
            var lastError: String? = null
            for (url in urls) {
                if (gen != generation) return@Thread
                try {
                    val ms = ctrl.measureDelay(url)
                    if (gen != generation) return@Thread
                    if (ms > 0) {
                        VpnState.setTraffic(true, ms, null)
                        AppLog.add("چک ترافیک: اینترنت از داخل " +
                            "تونل رد شد (${ms}ms)")
                        return@Thread
                    }
                    lastError = "جواب نداد"
                } catch (e: Exception) {
                    lastError = e.message
                        ?: e.javaClass.simpleName
                }
            }
            if (gen != generation) return@Thread
            VpnState.setTraffic(false, null, lastError)
            AppLog.add("چک ترافیک: هسته بالا اومد ولی ترافیک " +
                "رد نشد (${lastError ?: "نامشخص"})؛ سرور/پسورد/" +
                "روش رمز یا فیلترینگ رو چک کن")
            VpnState.setError("وصل شد ولی اینترنت از تونل رد " +
                "نمی‌شه؛ لاگ رو ببین")
        }.apply { isDaemon = true; start() }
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
    private fun establishPppTun(cfg: PppIpConfig): ParcelFileDescriptor? {
        val builder = Builder()
            .setSession("Kaveh")
            .setMtu(cfg.mtu.coerceIn(576, 1500))
            .addAddress(cfg.localIp, 32)
            .addRoute("0.0.0.0", 0)
        listOfNotNull(cfg.dns1, cfg.dns2).filter { it.isNotBlank() }
            .ifEmpty { listOf("1.1.1.1") }
            .forEach { runCatching { builder.addDnsServer(it) } }
        applySplitTunnel(builder)
        // Outer sockets are protect()ed individually, so the app
        // itself stays in the tunnel for leak checks / speed tests.
        return builder.establish()
    }

    /** Pump TUN -> PPP. PPP -> TUN happens in onIpPacket. */
    private fun startTunPump(gen: Int, send: (ByteArray) -> Unit) {
        val fd = tunFd ?: return
        if (gen != generation) return
        running = true
        Thread {
            val input = FileInputStream(fd.fileDescriptor)
            val buf = ByteArray(32767)
            try {
                while (running && gen == generation) {
                    val n = input.read(buf)
                    if (n <= 0) break
                    send(buf.copyOf(n))
                }
            } catch (e: Exception) {
                // Send failure while still current = dead
                // tunnel; surface it instead of silent blackhole.
                if (gen == generation && running) {
                    VpnState.setError(
                        "تونل قطع شد: " +
                        (e.message ?: e.javaClass.simpleName))
                    stopTunnel(gen)
                    stopSelf()
                }
            }
        }.start()
    }

    @Volatile private var tunOut: FileOutputStream? = null
    @Volatile private var tunOutGen: Int = -1

    private fun writeToTun(gen: Int, packet: ByteArray) {
        if (gen != generation) return
        val fd = tunFd ?: return
        try {
            if (tunOutGen != gen || tunOut == null) {
                tunOut = FileOutputStream(fd.fileDescriptor)
                tunOutGen = gen
            }
            synchronized(this) { tunOut?.write(packet) }
        } catch (e: Exception) { }
    }

    private fun startSstp(intent: Intent, gen: Int) {
        val host = intent.getStringExtra(EXTRA_HOST) ?: return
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
                    log = { if (gen == generation) VpnState.setLog(it) },
                    onIpConfig = { cfg ->
                        // Generation check: a cancelled/switched
                        // attempt must not establish a zombie TUN
                        // or flip state for the new session.
                        if (gen != generation)
                            throw IllegalStateException("cancelled")
                        val fd = try {
                            establishPppTun(cfg)
                        } catch (e: Exception) {
                            throw IllegalStateException(
                                "TUN ساخته نشد: " +
                                    (e.message
                                        ?: e.javaClass.simpleName))
                        }
                        if (fd == null) throw IllegalStateException(
                            "TUN ساخته نشد؛ اجازه VPN نیست یا " +
                                "VPN دیگه‌ای فعاله")
                        if (gen != generation) {
                            try { fd.close() } catch (e: Exception) { }
                            throw IllegalStateException("cancelled")
                        }
                        tunFd = fd
                        VpnState.setConnected(true, sessionConfigId)
                    },
                    onIpPacket = { pkt -> writeToTun(gen, pkt) },
                    onClosed = { reason ->
                        if (gen == generation) {
                            VpnState.setError(reason)
                            stopTunnel(gen)
                        }
                    },
                )
                client = c
                if (gen != generation) { c.close(); return@Thread }
                sstp = c
                c.connect()
                if (gen != generation) { c.close(); return@Thread }
                startTunPump(gen) { pkt -> c.sendIpPacket(pkt) }
                c.runLoop()
            } catch (e: Exception) {
                if (gen != generation) {
                    try { client?.close() } catch (ignored: Exception) { }
                    return@Thread
                }
                VpnState.setError(
                    "SSTP وصل نشد: ${e.message ?: e.javaClass.simpleName}")
                stopTunnel()
                stopSelf()
            }
        }.start()
    }

    private fun startL2tp(intent: Intent, gen: Int) {
        val host = intent.getStringExtra(EXTRA_HOST) ?: return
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
                            AppLog.add(it)
                        }
                    },
                    onIpConfig = { cfg ->
                        if (gen != generation)
                            throw IllegalStateException("cancelled")
                        val fd = try {
                            establishPppTun(cfg)
                        } catch (e: Exception) {
                            throw IllegalStateException(
                                "TUN ساخته نشد: " +
                                    (e.message
                                        ?: e.javaClass.simpleName))
                        }
                        if (fd == null) throw IllegalStateException(
                            "TUN ساخته نشد؛ اجازه VPN نیست یا " +
                                "VPN دیگه‌ای فعاله")
                        if (gen != generation) {
                            try { fd.close() } catch (e: Exception) { }
                            throw IllegalStateException("cancelled")
                        }
                        tunFd = fd
                        VpnState.setConnected(true, sessionConfigId)
                    },
                    onIpPacket = { pkt -> writeToTun(gen, pkt) },
                    onClosed = { reason ->
                        if (gen == generation) {
                            VpnState.setError(reason)
                            stopTunnel(gen)
                        }
                    },
                )
                client = c
                if (gen != generation) { c.close(); return@Thread }
                l2tp = c
                c.connect()
                if (gen != generation) { c.close(); return@Thread }
                startTunPump(gen) { pkt -> c.sendIpPacket(pkt) }
                c.runLoop()
            } catch (e: Exception) {
                if (gen != generation) {
                    try { client?.close() } catch (ignored: Exception) { }
                    return@Thread
                }
                VpnState.setError(
                    "L2TP وصل نشد: ${e.message ?: e.javaClass.simpleName}")
                stopTunnel()
                stopSelf()
            }
        }.start()
    }

    // ---------- AmneziaWG (pure Kotlin, core/wg) ----------
    private fun establishWgTun(cfg: WgIpConfig):
            ParcelFileDescriptor? {
        val prefs = getSharedPreferences("kaveh", Context.MODE_PRIVATE)
        val builder = Builder()
            .setSession("Kaveh")
            .setMtu(cfg.mtu.coerceIn(576, 1500))
        var anyAddress = false
        var anyRoute = false
        for ((ip, prefix) in cfg.addresses)
            runCatching { builder.addAddress(ip, prefix) }
                .onSuccess { anyAddress = true }
        for ((ip, prefix) in cfg.allowedIps)
            runCatching { builder.addRoute(ip, prefix) }
                .onSuccess { anyRoute = true }
        cfg.dns.ifEmpty { listOf("1.1.1.1") }.forEach {
            runCatching { builder.addDnsServer(it) } }
        // Split tunnel parity with Xray path.
        if (prefs.getBoolean("split_tunnel", false)) {
            val bypass = prefs.getStringSet("split_packages",
                emptySet()) ?: emptySet()
            for (pkg in bypass)
                if (pkg != packageName)
                    runCatching {
                        builder.addDisallowedApplication(pkg) }
        }
        // Outer UDP socket is protect()ed, app stays in TUN so
        // leak/speed tests measure through the tunnel.
        return builder.establish()
    }

    private fun startAmnezia(intent: Intent, gen: Int) {
        val configId = intent.getStringExtra(EXTRA_CONFIG_ID)
        Thread {
            var client: AmneziaWgClient? = null
            try {
                val cfg = SecureConfigStore.readConfigs(this)
                    .firstOrNull { it.id == configId }
                    ?: throw IllegalStateException(
                        "کانفیگ AmneziaWG پیدا نشد")
                val c = AmneziaWgClient(
                    config = cfg,
                    protect = { sock -> protect(sock) },
                    log = { if (gen == generation)
                        VpnState.setLog(it) },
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
                        if (gen != generation) {
                            try { fd.close() } catch (e: Exception) { }
                            throw IllegalStateException("cancelled")
                        }
                        tunFd = fd
                        VpnState.setConnected(true, sessionConfigId)
                    },
                    onIpPacket = { pkt -> writeToTun(gen, pkt) },
                    onClosed = { reason ->
                        if (gen == generation) {
                            VpnState.setError(reason)
                            stopTunnel(gen)
                        }
                    },
                )
                client = c
                if (gen != generation) { c.close(); return@Thread }
                amnezia = c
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
                VpnState.setError(
                    "AmneziaWG وصل نشد: " +
                        (e.message ?: e.javaClass.simpleName))
                stopTunnel()
                stopSelf()
            }
        }.start()
    }

    // ---------- OpenConnect (native) ----------
    private fun startOpenConnect(intent: Intent, gen: Int) {
        val host = intent.getStringExtra(EXTRA_HOST) ?: return
        val port = intent.getIntExtra(EXTRA_PORT, 443)
        val user = intent.getStringExtra(EXTRA_USERNAME) ?: ""
        val pass = intent.getStringExtra(EXTRA_PASSWORD) ?: ""
        val otp = intent.getStringExtra(EXTRA_OTP) ?: ""
        val authGroup = intent.getStringExtra(EXTRA_AUTH_GROUP)
            ?: ""
        val ocProtocol = intent.getStringExtra(
            EXTRA_OC_PROTOCOL) ?: ""
        Thread {
            var oc: LibOpenConnect? = null
            try {
                System.loadLibrary("openconnect")
                // CA bundle: OpenSSL default paths don't exist on
                // Android; ship Mozilla cacert.pem in assets.
                val caFile = File(filesDir, "cacert.pem")
                if (!caFile.exists() || caFile.length() == 0L) {
                    assets.open("cacert.pem").use { input ->
                        caFile.outputStream().use { input.copyTo(it) }
                    }
                }
                // The full-auth test needs the same bundle.
                app.kaveh.vpn.core.HandshakeTester
                    .openConnectCaFile = caFile.absolutePath
                val conn = object : LibOpenConnect("Kaveh") {
                    override fun onProcessAuthForm(
                        authForm: AuthForm): Int {
                        // Fill only the FIRST field of each kind:
                        // spraying credentials into every text/
                        // password field leaks them to group/
                        // challenge prompts.
                        var filledText = false
                        var filledPass = false
                        var filledToken = false
                        for (opt in authForm.opts) {
                            when (opt.type) {
                                OC_FORM_OPT_TEXT -> if (!filledText) {
                                    opt.value = user; filledText = true }
                                OC_FORM_OPT_PASSWORD ->
                                    if (!filledPass) {
                                        opt.value = pass
                                        filledPass = true }
                                OC_FORM_OPT_TOKEN -> if (!filledToken) {
                                    opt.value = otp
                                    filledToken = true }
                            }
                        }
                        // Auth group (gateway realm) selection:
                        // servers with several groups reject
                        // logins that never pick one. The
                        // config may carry authGroup/group.
                        val groupOpt = authForm.authgroupOpt
                        if (groupOpt != null &&
                            authGroup.isNotBlank()) {
                            val idx = groupOpt.choices
                                .indexOfFirst {
                                    it.name == authGroup ||
                                        it.label == authGroup }
                            if (idx >= 0)
                                authForm.authgroupSelection = idx
                        }
                        return OC_FORM_RESULT_OK
                    }
                    override fun onProgress(level: Int, msg: String?) {
                        if (gen == generation && level <= PRG_INFO &&
                            msg != null)
                            VpnState.setLog(msg)
                    }
                    // Upstream default accepts ANY cert (returns 0).
                    // We reject unless CA verification already passed:
                    // this callback only fires on verification failure.
                    override fun onValidatePeerCert(msg: String?): Int {
                        if (gen == generation) VpnState.setError(
                            "گواهی سرور OpenConnect تأیید نشد: $msg")
                        return -1
                    }
                    override fun onProtectSocket(fd: Int) {
                        protect(fd)
                    }
                    override fun onSetupTun() {
                        if (gen != generation) return
                        val info = ipInfo ?: return
                        try {
                            val builder = Builder()
                                .setSession("Kaveh")
                                .setMtu(if (info.MTU in 576..1500) info.MTU
                                    else 1400)
                            info.addr?.let { addr ->
                                val prefix =
                                    netmaskToPrefix(info.netmask)
                                builder.addAddress(addr, prefix)
                            }
                            info.addr6?.let { addr6 ->
                                runCatching {
                                    builder.addAddress(addr6,
                                        info.netmask6
                                            ?.substringAfter('/')
                                            ?.toIntOrNull() ?: 128)
                                }
                            }
                            // Split excludes were ignored: ranges
                            // the gateway said must stay OUTSIDE
                            // (LAN, local services) were routed
                            // into the tunnel and broke. Carve
                            // them out of the include set (pure
                            // CIDR subtraction, works pre-API33;
                            // reference: OpenConnect Android /
                            // vpnc-script route handling).
                            val includes = info.splitIncludes
                                ?.filterNotNull()
                                ?.filter { it.isNotBlank() }
                                .orEmpty()
                            val excludes = info.splitExcludes
                                ?.filterNotNull()
                                ?.filter { it.isNotBlank() }
                                .orEmpty()
                            val routes = app.kaveh.vpn.core.Cidr
                                .subtract(includes, excludes)
                            for (route in routes) {
                                val parts = route.split("/")
                                if (parts.size == 2) runCatching {
                                    builder.addRoute(parts[0],
                                        parts[1].toInt())
                                }
                            }
                            if (includes.isEmpty() &&
                                info.addr6 != null) runCatching {
                                builder.addRoute("::", 0) }
                            // Search domain from the gateway:
                            // dropping it broke intranet names.
                            info.domain?.takeIf {
                                it.isNotBlank() }?.let { dom ->
                                dom.split(',').map { it.trim() }
                                    .filter { it.isNotEmpty() }
                                    .forEach {
                                        runCatching {
                                            builder
                                                .addSearchDomain(it)
                                        }
                                    }
                            }
                            applySplitTunnel(builder)
                            val dns = info.DNS?.filterNotNull()
                                ?.filter { it.isNotBlank() }
                            if (dns.isNullOrEmpty())
                                runCatching {
                                    builder.addDnsServer("1.1.1.1") }
                            else dns.forEach {
                                runCatching { builder.addDnsServer(it) }
                            }
                            val pfd = builder.establish()
                            if (pfd == null) {
                                if (gen == generation) {
                                    VpnState.setError(
                                        "TUN ساخته نشد؛ اجازه VPN " +
                                            "نیست یا VPN دیگه‌ای فعاله")
                                    cancel()
                                }
                                return
                            }
                            if (gen != generation) {
                                try { pfd.close() }
                                catch (e: Exception) { }
                                return
                            }
                            tunFd = pfd
                            setupTunFD(pfd.detachFd())
                            VpnState.setConnected(true, sessionConfigId)
                        } catch (e: Exception) {
                            if (gen == generation) {
                                VpnState.setError(
                                    "TUN ساخته نشد: " +
                                        (e.message
                                            ?: e.javaClass.simpleName))
                                try { cancel() }
                                catch (ignored: Exception) { }
                            }
                        }
                    }
                }
                oc = conn
                if (gen != generation) return@Thread
                openConnect = conn
                conn.setCAFile(caFile.absolutePath)
                // Gateway family (anyconnect default, gp,
                // pulse, f5, nc): the config may carry it;
                // without setProtocol a GlobalProtect gateway
                // gets AnyConnect auth and fails.
                if (ocProtocol.isNotBlank())
                    conn.setProtocol(ocProtocol)
                val urlHost = if (host.contains(':') &&
                    !host.startsWith("[")) "[$host]" else host
                val url = if (port == 443) "https://$urlHost"
                    else "https://$urlHost:$port"
                var rc = conn.parseURL(url)
                if (rc != 0) throw IllegalStateException("parseURL rc=$rc")
                rc = conn.obtainCookie()
                if (rc != 0) throw IllegalStateException(
                    "احراز هویت OpenConnect نشد (rc=$rc)")
                if (gen != generation) return@Thread
                rc = conn.makeCSTPConnection()
                if (rc != 0) throw IllegalStateException(
                    "اتصال CSTP نشد (rc=$rc)")
                // DPD 30s = AnyConnect default dead-peer
                // detection (60 left a dead tunnel looking
                // alive for a minute). Reconnect timeout
                // 300s = openconnect CLI default; 30s gave
                // up during a normal Wi-Fi/mobile handover.
                conn.setupDTLS(30)
                if (gen == generation) running = true
                rc = conn.mainloop(300, 10)
                if (gen == generation && running) {
                    VpnState.setError("OpenConnect قطع شد (rc=$rc)")
                    stopTunnel()
                    stopSelf()
                }
            } catch (e: Exception) {
                if (gen == generation) {
                    VpnState.setError(
                        "OpenConnect وصل نشد: " +
                        (e.message ?: e.javaClass.simpleName))
                    stopTunnel()
                    stopSelf()
                }
            } finally {
                // Destroy ONLY this attempt's instance; the old
                // finally destroyed whatever openConnect pointed
                // at, i.e. the NEW session after a switch.
                try { oc?.destroy() } catch (e: Exception) { }
                if (openConnect === oc) openConnect = null
            }
        }.start()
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

    @Synchronized
    private fun stopTunnel(expectedGen: Int? = null) {
        // A stale thread that checked gen, then lost a race with
        // a fast switch, must not kill the NEW tunnel.
        if (expectedGen != null && expectedGen != generation)
            return
        generation++
        val wasRunning = running || controller != null ||
            sstp != null || l2tp != null || openConnect != null ||
            amnezia != null || ssRelay != null
        running = false
        if (wasRunning && sessionConfigId != null) {
            val bytes = sessionBytes()
            val durationMs =
                (System.currentTimeMillis() - sessionStartMs)
                    .coerceAtLeast(1)
            val avgMbps = bytes * 8.0 / (durationMs / 1000.0) / 1e6
            VpnState.onSessionEnd?.invoke(
                sessionConfigId!!, bytes, avgMbps)
        }
        sessionConfigId = null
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
        try { openConnect?.cancel() } catch (e: Exception) { }
        openConnect = null
        tunOut = null; tunOutGen = -1
        try { tunFd?.close() } catch (e: Exception) { }
        tunFd = null
        VpnState.setConnected(false)
        stopForeground(STOP_FOREGROUND_REMOVE)
    }

    override fun onRevoke() { stopTunnel(); super.onRevoke() }
    override fun onCreate() {
        super.onCreate()
        // Probe sockets bypass our tunnel, same as connect.
        app.kaveh.vpn.core.HandshakeTester.protectTcp = { protect(it) }
        app.kaveh.vpn.core.HandshakeTester.protectUdp = { protect(it) }
        app.kaveh.vpn.core.HandshakeTester.protectFd = { protect(it) }
        val ca = java.io.File(filesDir, "cacert.pem")
        if (ca.exists() && ca.length() > 0)
            app.kaveh.vpn.core.HandshakeTester
                .openConnectCaFile = ca.absolutePath
    }

    override fun onDestroy() {
        app.kaveh.vpn.core.HandshakeTester.protectTcp = null
        app.kaveh.vpn.core.HandshakeTester.protectUdp = null
        app.kaveh.vpn.core.HandshakeTester.protectFd = null
        stopTunnel(); super.onDestroy()
    }

    private fun buildNotification(): Notification {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL, "Kaveh VPN",
                NotificationManager.IMPORTANCE_LOW))
        return Notification.Builder(this, CHANNEL)
            .setContentTitle("Kaveh")
            .setContentText("Connected")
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
        const val EXTRA_SS_RELAY_HOST = "ss_relay_host"
        const val EXTRA_SS_RELAY_PORT = "ss_relay_port"
        const val EXTRA_SS_RELAY_OBFS_HOST = "ss_relay_obfs_host"
        private const val CHANNEL = "kaveh_vpn"
        private const val NOTIF_ID = 1

        fun startIntent(context: Context, config: ServerConfig): Intent =
            Intent(context, KavehVpnService::class.java).apply {
                action = ACTION_START
                putExtra(EXTRA_PROTOCOL, config.protocol.name)
                putExtra(EXTRA_CONFIG_ID, config.id)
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
                putExtra(EXTRA_WG_ALLOWED,
                    config.params["allowedIPs"] ?: "")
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
                        append(" ipv6=" + prefs.getBoolean(
                            "ipv6", false))
                    })
                    putExtra(EXTRA_XRAY_JSON, XrayConfigBuilder.build(
                        config,
                        fragment = fragment,
                        mux = mux,
                        iranDirect = iranDirect,
                        noise = prefs.getBoolean("noise", false),
                        sharing = prefs.getBoolean(
                            "connection_sharing", false),
                        sharingUser = "kaveh",
                        sharingPass = sharingPassword(prefs),
                        dnsServer = prefs.getString(
                            "dns_server", "1.1.1.1") ?: "1.1.1.1",
                        chain = if (config.protocol ==
                                Protocol.WIREGUARD) null
                            else loadChainConfig(context, prefs,
                                config.id),
                        ipv6 = prefs.getBoolean("ipv6", false)))
                }
            }

        /** LAN sharing proxy password: generated once, shown
         *  in Settings. Never empty while sharing is on. */
        fun sharingPassword(
            prefs: android.content.SharedPreferences): String {
            var pw = prefs.getString("sharing_password", "")
                ?: ""
            if (pw.length < 10) {
                val chars = "abcdefghjkmnpqrstuvwxyz23456789"
                val rnd = java.security.SecureRandom()
                pw = (1..12).map {
                    chars[rnd.nextInt(chars.length)]
                }.joinToString("")
                prefs.edit().putString("sharing_password", pw)
                    .apply()
            }
            return pw
        }

        /** Shared with the real-delay test so test and
         *  connect walk the same chain path. */
        fun loadChainConfig(
            context: Context,
            prefs: android.content.SharedPreferences,
            mainId: String): ServerConfig? {
            val chainId = prefs.getString("chain_config_id", "")
                ?: return null
            if (chainId.isBlank() || chainId == mainId) return null
            return try {
                SecureConfigStore.readConfigs(context)
                    .firstOrNull { it.id == chainId }
                    // Stale chain (e.g. later turned into
                    // AmneziaWG) must not silently become a
                    // direct/freedom outbound.
                    ?.takeIf {
                        EngineRouter.engineFor(it.protocol) ==
                            EngineKind.XRAY &&
                        it.protocol != Protocol.WIREGUARD }
            } catch (e: Exception) { null }
        }
    }
}

enum class VpnPhase { IDLE, CONNECTING, CONNECTED }

object VpnState {
    @Volatile var phase: VpnPhase = VpnPhase.IDLE; private set
    val connected: Boolean get() = phase == VpnPhase.CONNECTED
    @Volatile var connectingConfigId: String? = null; private set

    @Synchronized
    fun setConnecting(configId: String?) {
        AppLog.add("در حال اتصال…")
        phase = VpnPhase.CONNECTING
        connectingConfigId = configId
        // Stale connected id from the previous session must not
        // make connectTo() ignore taps for that config.
        connectedConfigId = null
    }
    @Volatile var connectedConfigId: String? = null; private set
    @Volatile var lastError: String? = null; private set
    @Volatile var lastLog: String? = null; private set
    /** (configId, sessionBytes, avgMbps) — set by the UI. */
    @Volatile var onSessionEnd: ((String, Long, Double) -> Unit)? = null

    @Synchronized
    fun setConnected(v: Boolean, configId: String? = null) {
        AppLog.add(if (v) "وصل شد" else "قطع شد")
        phase = if (v) VpnPhase.CONNECTED else VpnPhase.IDLE
        connectedConfigId = if (v) configId else null
        if (!v) connectingConfigId = null
        if (v) lastError = null
        if (!v) { trafficOk = null; trafficMs = null }
    }
    fun setError(e: String) { lastError = e; AppLog.add("خطا: $e") }
    fun clearError() { lastError = null }
    fun setLog(s: String) { lastLog = s }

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

    /** Real HTTPS delay through the ACTIVE core, or null.
     *  Blocking; call off the main thread. */
    fun measureActiveDelay(url: String): Long? = try {
        activeController?.measureDelay(url)?.takeIf { it > 0 }
    } catch (e: Exception) { null }
}
