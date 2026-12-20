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
import app.kaveh.vpn.core.EngineKind
import app.kaveh.vpn.core.EngineRouter
import app.kaveh.vpn.core.GeoUpdater
import app.kaveh.vpn.core.Protocol
import app.kaveh.vpn.core.ServerConfig
import app.kaveh.vpn.core.XrayConfigBuilder
import app.kaveh.vpn.core.ppp.L2tpClient
import app.kaveh.vpn.core.ppp.PppIpConfig
import app.kaveh.vpn.core.ppp.SstpClient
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
    private var openConnect: LibOpenConnect? = null
    @Volatile private var running = false
    private var sessionConfigId: String? = null
    private var sessionStartMs = 0L
    private var uidRxStart = 0L
    private var uidTxStart = 0L

    override fun onStartCommand(intent: Intent?, flags: Int,
                                startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> { stopTunnel(); stopSelf() }
            ACTION_START -> {
                val protocol = intent.getStringExtra(EXTRA_PROTOCOL)
                    ?.let { runCatching { Protocol.valueOf(it) }.getOrNull() }
                    ?: Protocol.VLESS
                sessionConfigId = intent.getStringExtra(EXTRA_CONFIG_ID)
                sessionStartMs = System.currentTimeMillis()
                uidRxStart = TrafficStats.getUidRxBytes(Process.myUid())
                uidTxStart = TrafficStats.getUidTxBytes(Process.myUid())
                startForeground(NOTIF_ID, buildNotification())
                when (EngineRouter.engineFor(protocol)) {
                    EngineKind.XRAY ->
                        intent.getStringExtra(EXTRA_XRAY_JSON)
                            ?.let { startXray(it) }
                    EngineKind.SSTP -> startSstp(intent)
                    EngineKind.L2TP -> startL2tp(intent)
                    EngineKind.OPENCONNECT -> startOpenConnect(intent)
                    else -> VpnState.setError("موتور پشتیبانی نمی‌شه")
                }
            }
        }
        return START_STICKY
    }

    // ---------- geo (FDeghy, bundled + auto-update) ----------
    /**
     * Ensure filesDir/geo holds the newest geo we have: a downloaded
     * update (tag.txt newer than bundled) wins; otherwise extract the
     * bundled FDeghy assets. Fixes the old extract-if-missing logic
     * that would have kept stale geo forever.
     */
    fun ensureGeo(): File {
        val dir = File(filesDir, "geo").apply { mkdirs() }
        val installed = GeoUpdater.installedTag(dir)
        val haveFiles = GeoUpdater.FILES.all {
            File(dir, it).length() > 0
        }
        if (haveFiles && installed >= GeoUpdater.BUNDLED_TAG) return dir
        for (name in GeoUpdater.FILES) {
            try {
                assets.open(name).use { input ->
                    File(dir, name).outputStream().use { input.copyTo(it) }
                }
            } catch (e: Exception) { /* core reports missing geo */ }
        }
        File(dir, "tag.txt").writeText(GeoUpdater.BUNDLED_TAG)
        return dir
    }

    // ---------- Xray ----------
    private fun startXray(xrayJson: String) {
        val assetDir = ensureGeo()
        Libv2ray.initCoreEnv(assetDir.absolutePath, filesDir.absolutePath)
        val builder = Builder()
            .setSession("Kaveh")
            .setMtu(1500)
            .addAddress("172.19.0.1", 30)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("1.1.1.1")
            .addDisallowedApplication(packageName)
        tunFd = builder.establish()
        val ctrl = Libv2ray.newCoreController(object : CoreCallbackHandler {
            override fun startup(): Long = 0
            override fun shutdown(): Long = 0
            override fun onEmitStatus(code: Long, message: String?): Long = 0
        })
        controller = ctrl
        running = true
        Thread {
            try {
                ctrl.startLoop(xrayJson, tunFd?.fd ?: 0)
                VpnState.setConnected(true, sessionConfigId)
            } catch (e: Exception) {
                VpnState.setError(e.message ?: e.javaClass.simpleName)
                VpnState.setConnected(false)
            }
        }.start()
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
        // Outer sockets are protect()ed individually, so the app
        // itself stays in the tunnel for leak checks / speed tests.
        return builder.establish()
    }

    /** Pump TUN -> PPP. PPP -> TUN happens in onIpPacket. */
    private fun startTunPump(send: (ByteArray) -> Unit) {
        val fd = tunFd ?: return
        running = true
        Thread {
            val input = FileInputStream(fd.fileDescriptor)
            val buf = ByteArray(32767)
            try {
                while (running) {
                    val n = input.read(buf)
                    if (n <= 0) break
                    send(buf.copyOf(n))
                }
            } catch (e: Exception) { /* tunnel closed */ }
        }.start()
    }

    private fun writeToTun(packet: ByteArray) {
        val fd = tunFd ?: return
        try {
            FileOutputStream(fd.fileDescriptor).write(packet)
        } catch (e: Exception) { }
    }

    private fun startSstp(intent: Intent) {
        val host = intent.getStringExtra(EXTRA_HOST) ?: return
        val port = intent.getIntExtra(EXTRA_PORT, 443)
        val user = intent.getStringExtra(EXTRA_USERNAME) ?: ""
        val pass = intent.getStringExtra(EXTRA_PASSWORD) ?: ""
        Thread {
            try {
                val client = SstpClient(
                    host = host, port = port,
                    username = user, password = pass,
                    protect = { sock -> protect(sock) },
                    log = { VpnState.setLog(it) },
                    onIpConfig = { cfg ->
                        tunFd = establishPppTun(cfg)
                        VpnState.setConnected(true, sessionConfigId)
                    },
                    onIpPacket = { pkt -> writeToTun(pkt) },
                    onClosed = { reason ->
                        VpnState.setError(reason)
                        stopTunnel()
                    },
                )
                sstp = client
                client.connect()
                startTunPump { pkt -> client.sendIpPacket(pkt) }
                client.runLoop()
            } catch (e: Exception) {
                VpnState.setError(
                    "SSTP وصل نشد: ${e.message ?: e.javaClass.simpleName}")
                VpnState.setConnected(false)
            }
        }.start()
    }

    private fun startL2tp(intent: Intent) {
        val host = intent.getStringExtra(EXTRA_HOST) ?: return
        val user = intent.getStringExtra(EXTRA_USERNAME) ?: ""
        val pass = intent.getStringExtra(EXTRA_PASSWORD) ?: ""
        val psk = intent.getStringExtra(EXTRA_PSK) ?: ""
        Thread {
            try {
                val client = L2tpClient(
                    host = host, username = user, password = pass,
                    psk = psk,
                    protect = { sock -> protect(sock) },
                    log = { VpnState.setLog(it) },
                    onIpConfig = { cfg ->
                        tunFd = establishPppTun(cfg)
                        VpnState.setConnected(true, sessionConfigId)
                    },
                    onIpPacket = { pkt -> writeToTun(pkt) },
                    onClosed = { reason ->
                        VpnState.setError(reason)
                        stopTunnel()
                    },
                )
                l2tp = client
                client.connect()
                startTunPump { pkt -> client.sendIpPacket(pkt) }
                client.runLoop()
            } catch (e: Exception) {
                VpnState.setError(
                    "L2TP وصل نشد: ${e.message ?: e.javaClass.simpleName}")
                VpnState.setConnected(false)
            }
        }.start()
    }

    // ---------- OpenConnect (native) ----------
    private fun startOpenConnect(intent: Intent) {
        val host = intent.getStringExtra(EXTRA_HOST) ?: return
        val port = intent.getIntExtra(EXTRA_PORT, 443)
        val user = intent.getStringExtra(EXTRA_USERNAME) ?: ""
        val pass = intent.getStringExtra(EXTRA_PASSWORD) ?: ""
        val otp = intent.getStringExtra(EXTRA_OTP) ?: ""
        Thread {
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
                val oc = object : LibOpenConnect("Kaveh") {
                    override fun onProcessAuthForm(
                        authForm: AuthForm): Int {
                        for (opt in authForm.opts) {
                            when (opt.type) {
                                OC_FORM_OPT_TEXT -> opt.value = user
                                OC_FORM_OPT_PASSWORD -> opt.value = pass
                                OC_FORM_OPT_TOKEN -> opt.value = otp
                            }
                        }
                        return OC_FORM_RESULT_OK
                    }
                    override fun onProgress(level: Int, msg: String?) {
                        if (level <= PRG_INFO && msg != null)
                            VpnState.setLog(msg)
                    }
                    // Upstream default accepts ANY cert (returns 0).
                    // We reject unless CA verification already passed:
                    // this callback only fires on verification failure.
                    override fun onValidatePeerCert(msg: String?): Int {
                        VpnState.setError(
                            "گواهی سرور OpenConnect تأیید نشد: $msg")
                        return -1
                    }
                    override fun onProtectSocket(fd: Int) {
                        protect(fd)
                    }
                    override fun onSetupTun() {
                        val info = ipInfo ?: return
                        val builder = Builder()
                            .setSession("Kaveh")
                            .setMtu(if (info.MTU > 0) info.MTU else 1400)
                        info.addr?.let { addr ->
                            val prefix = netmaskToPrefix(info.netmask)
                            builder.addAddress(addr, prefix)
                        }
                        if (info.splitIncludes.isNullOrEmpty()) {
                            builder.addRoute("0.0.0.0", 0)
                        } else {
                            for (route in info.splitIncludes) {
                                val parts = route.split("/")
                                if (parts.size == 2) runCatching {
                                    builder.addRoute(parts[0],
                                        parts[1].toInt())
                                }
                            }
                        }
                        val dns = info.DNS?.filterNotNull()?.filter { it.isNotBlank() }
                        if (dns.isNullOrEmpty()) builder.addDnsServer("1.1.1.1")
                        else dns.forEach {
                            runCatching { builder.addDnsServer(it) }
                        }
                        val pfd = builder.establish()
                        if (pfd != null) {
                            tunFd = pfd
                            setupTunFD(pfd.detachFd())
                            VpnState.setConnected(true, sessionConfigId)
                        }
                    }
                }
                openConnect = oc
                oc.setCAFile(caFile.absolutePath)
                val url = if (port == 443) "https://$host"
                    else "https://$host:$port"
                var rc = oc.parseURL(url)
                if (rc != 0) throw IllegalStateException("parseURL rc=$rc")
                rc = oc.obtainCookie()
                if (rc != 0) throw IllegalStateException(
                    "احراز هویت OpenConnect نشد (rc=$rc)")
                rc = oc.makeCSTPConnection()
                if (rc != 0) throw IllegalStateException(
                    "اتصال CSTP نشد (rc=$rc)")
                oc.setupDTLS(60)
                running = true
                rc = oc.mainloop(30, 10)
                if (running) VpnState.setError(
                    "OpenConnect قطع شد (rc=$rc)")
            } catch (e: Exception) {
                VpnState.setError(
                    "OpenConnect وصل نشد: " +
                    (e.message ?: e.javaClass.simpleName))
                VpnState.setConnected(false)
            } finally {
                try { openConnect?.destroy() } catch (e: Exception) { }
                openConnect = null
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
            (l2tp?.let { it.bytesIn + it.bytesOut } ?: 0)
        if (pppBytes > 0) return pppBytes
        val rx = TrafficStats.getUidRxBytes(Process.myUid()) - uidRxStart
        val tx = TrafficStats.getUidTxBytes(Process.myUid()) - uidTxStart
        return (rx.coerceAtLeast(0) + tx.coerceAtLeast(0))
    }

    @Synchronized
    private fun stopTunnel() {
        val wasRunning = running || controller != null ||
            sstp != null || l2tp != null || openConnect != null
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
        try { sstp?.close() } catch (e: Exception) { }
        sstp = null
        try { l2tp?.close() } catch (e: Exception) { }
        l2tp = null
        try { openConnect?.cancel() } catch (e: Exception) { }
        try { tunFd?.close() } catch (e: Exception) { }
        tunFd = null
        VpnState.setConnected(false)
        stopForeground(STOP_FOREGROUND_REMOVE)
    }

    override fun onRevoke() { stopTunnel(); super.onRevoke() }
    override fun onDestroy() { stopTunnel(); super.onDestroy() }

    private fun buildNotification(): Notification {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL, "Kaveh VPN",
                NotificationManager.IMPORTANCE_LOW))
        return Notification.Builder(this, CHANNEL)
            .setContentTitle("Kaveh")
            .setContentText("Connected")
            .setSmallIcon(android.R.drawable.stat_sys_warning)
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
                if (EngineRouter.engineFor(config.protocol) ==
                    EngineKind.XRAY) {
                    putExtra(EXTRA_XRAY_JSON,
                        XrayConfigBuilder.build(config))
                }
            }
    }
}

object VpnState {
    @Volatile var connected: Boolean = false; private set
    @Volatile var connectedConfigId: String? = null; private set
    @Volatile var lastError: String? = null; private set
    @Volatile var lastLog: String? = null; private set
    /** (configId, sessionBytes, avgMbps) — set by the UI. */
    @Volatile var onSessionEnd: ((String, Long, Double) -> Unit)? = null

    fun setConnected(v: Boolean, configId: String? = null) {
        connected = v
        connectedConfigId = if (v) configId else null
        if (v) lastError = null
    }
    fun setError(e: String) { lastError = e }
    fun setLog(s: String) { lastLog = s }
}
