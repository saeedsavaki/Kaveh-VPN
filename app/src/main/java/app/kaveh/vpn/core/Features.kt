package app.kaveh.vpn.core

/**
 * Six differentiating features (Saeid: «همش اضافه کن», 2026-12-20).
 * Pure logic here is unit-tested; anything needing a live tunnel is
 * marked clearly and wired in the service layer later.
 */

// 1) Auto-connect to best config (user taps connect) ---------------------
// NOTE: NO auto-failover/auto server-switch on disconnect — Saeid
// removed it («رو مخ کاربره»). Kept: auto-connect to best on tap,
// background ranking, shake-to-switch.

object BestPicker {
    /** Fastest healthy config: full-connection results outrank handshake
     *  estimates; among same level, higher speed then lower ping wins. */
    fun pickBest(configs: List<ServerConfig>): ServerConfig? =
        configs.filter { (it.pingMs ?: -1) >= 0 }
            .sortedWith(
                compareByDescending<ServerConfig> { it.testLevel.ordinal }
                    .thenByDescending {
                        it.speedMbps?.takeIf { v -> v.isFinite() }
                            ?: 0.0 }
                    .thenBy { it.pingMs ?: Long.MAX_VALUE }
            ).firstOrNull()

}

// 2) Per-operator anti-filter profiles -----------------------------------

enum class Operator(val labelFa: String) {
    IRANCELL("ایرانسل"), MCI("همراه اول"), HOME_WIFI("وای‌فای خونه"), UNKNOWN("نامشخص")
}

data class AntiFilterPreset(
    val operator: Operator,
    val fragmentEnabled: Boolean,
    val fragmentLength: String,
    val fragmentInterval: String,
    val noiseEnabled: Boolean,
    val noisePackets: String,
    val noteFa: String,
)

object OperatorProfiles {
    // Starting presets only. Real values must be auto-tested on the
    // user's current network (phase 2 live test); do not present these
    // as proven per-operator values.
    val presets: List<AntiFilterPreset> = listOf(
        AntiFilterPreset(Operator.IRANCELL, true, "10-20", "10-20", true, "rand:5-10",
            "پیش‌فرض شروع؛ روی شبکه خودت تست خودکار می‌شه"),
        AntiFilterPreset(Operator.MCI, true, "20-40", "10-20", true, "rand:3-8",
            "پیش‌فرض شروع؛ روی شبکه خودت تست خودکار می‌شه"),
        AntiFilterPreset(Operator.HOME_WIFI, false, "-", "-", false, "-",
            "معمولاً فرگمنت لازم نیست؛ تست خودکار مشخص می‌کنه"),
        AntiFilterPreset(Operator.UNKNOWN, true, "10-30", "10-20", false, "-",
            "اپراتور معلوم نیست؛ تست خودکار مشخص می‌کنه"),
    )

    fun forOperator(op: Operator): AntiFilterPreset =
        presets.first { it.operator == op }

    /** Detect operator from SIM operator name / network type string. */
    fun detect(operatorName: String?, isWifi: Boolean): Operator {
        if (isWifi) return Operator.HOME_WIFI
        val n = (operatorName ?: "").lowercase()
        return when {
            "irancell" in n || "mtn" in n || "ایرانسل" in n -> Operator.IRANCELL
            "mci" in n || "hamrah" in n || "همراه" in n -> Operator.MCI
            else -> Operator.UNKNOWN
        }
    }
}

// 3) Subscription traffic remaining + expiry -----------------------------

data class SubscriptionInfo(
    val uploadBytes: Long, val downloadBytes: Long,
    val totalBytes: Long, val expireEpochSec: Long,
) {
    val usedBytes: Long get() = uploadBytes + downloadBytes
    val remainingBytes: Long get() =
        if (totalBytes <= 0) Long.MAX_VALUE else (totalBytes - usedBytes).coerceAtLeast(0)
    fun remainingPercent(): Double =
        if (totalBytes <= 0) 100.0 else remainingBytes * 100.0 / totalBytes
    fun daysLeft(nowEpochSec: Long): Long =
        if (expireEpochSec <= 0) Long.MAX_VALUE
        else (expireEpochSec - nowEpochSec) / 86400
    /** Warning before it ends: <10% traffic or <3 days left. */
    fun needsWarning(nowEpochSec: Long): Boolean =
        (totalBytes > 0 && remainingPercent() < 10.0) ||
            (expireEpochSec > 0 && daysLeft(nowEpochSec) < 3)
}

object SubscriptionInfoParser {
    /** Parse `subscription-userinfo: upload=..; download=..; total=..; expire=..` */
    fun parse(header: String?): SubscriptionInfo? {
        if (header.isNullOrBlank()) return null
        val map = header.split(';').mapNotNull {
            val kv = it.trim().split('=', limit = 2)
            if (kv.size == 2) kv[0].trim() to kv[1].trim().toLongOrNull() else null
        }.toMap()
        if (map.isEmpty()) return null
        return SubscriptionInfo(
            uploadBytes = (map["upload"] ?: 0).coerceAtLeast(0),
            downloadBytes = (map["download"] ?: 0).coerceAtLeast(0),
            totalBytes = (map["total"] ?: 0).coerceAtLeast(0),
            expireEpochSec = (map["expire"] ?: 0).coerceAtLeast(0)
        )
    }
}

// 4) Plain-Persian connection diagnostics --------------------------------

enum class FailureKind {
    SERVER_NOT_ANSWERING, UDP_BLOCKED, CONFIG_EXPIRED,
    AUTH_FAILED, DNS_FAILED, UNKNOWN
}

data class Diagnosis(val kind: FailureKind, val messageFa: String,
                     val fixFa: String)

object Diagnostics {
    fun diagnose(kind: FailureKind): Diagnosis = when (kind) {
        FailureKind.SERVER_NOT_ANSWERING -> Diagnosis(kind,
            "سرور جواب نمی‌ده؛ یا خاموشه یا آی‌پی‌ش فیلتر شده.",
            "یه سرور دیگه انتخاب کن یا «اتصال به بهترین» رو بزن.")
        FailureKind.UDP_BLOCKED -> Diagnosis(kind,
            "اینترنتت UDP رو بسته؛ این پروتکل روی UDP کار می‌کنه.",
            "پروتکل TCP رو امتحان کن (مثل OpenVPN TCP یا VLESS) یا فرگمنت رو روشن کن.")
        FailureKind.CONFIG_EXPIRED -> Diagnosis(kind,
            "اشتراک یا کانفیگت تموم شده.",
            "اشتراک رو آپدیت کن یا کانفیگ جدید بگیر.")
        FailureKind.AUTH_FAILED -> Diagnosis(kind,
            "یوزر یا پسورد قبول نشد.",
            "یوزر/پسورد رو چک کن؛ بعضی سرویس‌ها یوزر سرویس جدا دارن، نه ایمیل حساب.")
        FailureKind.DNS_FAILED -> Diagnosis(kind,
            "اسم سرور پیدا نشد؛ DNS جواب نمی‌ده.",
            "DNS رو تو تنظیمات عوض کن یا دوباره تلاش کن.")
        FailureKind.UNKNOWN -> Diagnosis(kind,
            "علت دقیق معلوم نیست؛ حدس نمی‌زنیم.",
            "تست کانفیگ رو بزن تا معلوم بشه سرور زنده‌ست یا نه.")
    }

    /** Map a raw error string to a kind. Unknown stays unknown. */
    fun classifyError(error: String): FailureKind {
        val e = error.lowercase()
        return when {
            "expired" in e || "quota" in e -> FailureKind.CONFIG_EXPIRED
            "auth" in e || "password" in e || "401" in e || "403" in e ->
                FailureKind.AUTH_FAILED
            "unknownhost" in e || "dns" in e || "resolve" in e ->
                FailureKind.DNS_FAILED
            "udp" in e && ("block" in e || "timeout" in e) ->
                FailureKind.UDP_BLOCKED
            "timeout" in e || "unreachable" in e || "refused" in e ->
                FailureKind.SERVER_NOT_ANSWERING
            else -> FailureKind.UNKNOWN
        }
    }
}

// 5) Post-connect IP/DNS leak check --------------------------------------

data class LeakCheckResult(
    val publicIp: String?, val dnsServers: List<String>,
    val ipLooksIranian: Boolean?, val checked: Boolean,
) {
    fun summaryFa(): String {
        val dns = if (dnsServers.isNotEmpty())
            " — DNS: ${dnsServers.joinToString(", ")}" else ""
        return when {
            !checked -> "تست نشت هنوز انجام نشده"
            publicIp == null -> "آی‌پی عمومی پیدا نشد؛ تست کامل نشد$dns"
            ipLooksIranian == true ->
                "هشدار: آی‌پی هنوز ایرانیه ($publicIp)؛ نشت داری$dns"
            ipLooksIranian == null ->
                "آی‌پی: $publicIp — کشورش معلوم نشد$dns"
            else -> "آی‌پی: $publicIp — نشت دیده نشد$dns"
        }
    }
}

// 6) Simple / Advanced mode ----------------------------------------------

enum class UiMode { SIMPLE, ADVANCED }

// 7) Per-config usage stats ---------------------------------------------

object UsageStats {
    /** Record a finished session: add traffic, update running average
     *  real speed. Pure logic, unit-tested; engine counters feed this
     *  in phase 2. */
    fun recordSession(cfg: ServerConfig, sessionBytes: Long,
                      sessionAvgMbps: Double?): ServerConfig {
        val cleanAvg = sessionAvgMbps
            ?.takeIf { it.isFinite() && it >= 0 }
        val newAvg = when {
            cleanAvg == null -> cfg.avgSpeedMbps
            cfg.avgSpeedMbps == null -> cleanAvg
            else -> (cfg.avgSpeedMbps * cfg.sessions + cleanAvg) /
                (cfg.sessions + 1)
        }
        return cfg.copy(
            usedBytes = cfg.usedBytes + sessionBytes.coerceAtLeast(0),
            avgSpeedMbps = newAvg,
            sessions = cfg.sessions + 1)
    }

    fun formatBytes(bytes: Long): String = when {
        bytes >= 1_000_000_000 -> "%.1f GB".format(bytes / 1e9)
        bytes >= 1_000_000 -> "%.1f MB".format(bytes / 1e6)
        bytes >= 1_000 -> "%.1f KB".format(bytes / 1e3)
        else -> "$bytes B"
    }
}

// 8) Dead-config cleanup --------------------------------------------------

object DeadCleanup {
    /** Dead = tested (level set by a test run) and no answer.
     *  Callers pass only configs that went through Test-all. */
    fun deadConfigs(tested: List<ServerConfig>,
                    excludeIds: Set<String> = emptySet()):
            List<ServerConfig> =
        // excludeIds: infra-error configs (our core failed, not
        // the server) must never be offered for deletion.
        tested.filter { it.pingMs == null && it.id !in excludeIds }
}

// 9) Game mode -------------------------------------------------------------
// Lock to lowest stable ping server, live ping display
// (UI polls handshake/measureDelay in phase 2).

object GameMode {
    /** Lowest ping with stability preference: full-connection tested
     *  first, then lowest ping. */
    fun pickStable(configs: List<ServerConfig>): ServerConfig? =
        configs.filter { it.pingMs != null }
            .sortedWith(
                compareByDescending<ServerConfig> { it.testLevel.ordinal }
                    .thenBy { it.pingMs ?: Long.MAX_VALUE })
            .firstOrNull()
}

// 10) Connection sharing ---------------------------------------------------
// Share phone VPN to other devices. Honest Android rootless limits:
// a normal app CANNOT route hotspot clients through its VpnService
// (hotspot traffic bypasses the VPN; fixing that needs root / system
// privileges). What rootless sharing CAN do: run a local SOCKS/HTTP
// proxy on the phone (Xray socks inbound already in generated config)
// and let other devices on the same Wi-Fi/hotspot use phone-IP:port
// as proxy. That is proxy sharing, not full hotspot VPN routing.

data class SharingInfo(val proxyHost: String, val socksPort: Int,
                       val noteFa: String)

object ConnectionSharing {
    fun info(phoneIp: String, socksPort: Int = 10808): SharingInfo =
        SharingInfo(phoneIp, socksPort,
            "دستگاه دیگه رو به وای‌فای/هات‌اسپات گوشی وصل کن و پروکسی " +
            "$phoneIp:$socksPort (SOCKS5) رو روش ست کن. بدون روت، " +
            "هات‌اسپات مستقیم از VPN رد نمی‌شه؛ این اشتراک پروکسیه.")
}

// 11) Background auto-ranking ---------------------------------------------
// Periodic background re-test so ranking/best stays fresh.
// Phase 1: scheduling logic + interval setting; WorkManager job is
// phase 2 (needs dependency + battery-optimization handling).

object AutoRanking {
    const val DEFAULT_INTERVAL_HOURS = 6
    fun shouldRun(lastRunEpochSec: Long, nowEpochSec: Long,
                  intervalHours: Int = DEFAULT_INTERVAL_HOURS): Boolean =
        nowEpochSec - lastRunEpochSec >= intervalHours * 3600L
}

// 12) Power efficiency ------------------------------------------------------
// - Background auto-ranking: hours apart, Wi-Fi only.
// - Exponential reconnect backoff (no tight retry loops).
// - Iran-direct routing + split tunnel: unnecessary traffic bypasses
//   the tunnel (less CPU/radio work).
// - Minimal keepalives/wakeups; UI ping/speed updates throttled.
// - No userspace gVisor-style packet stack: Xray TUN via VpnService fd.
// Battery/CPU/RAM numbers are NOT claimed until measured on device.

object PowerEfficiency {
    const val AUTO_RANKING_INTERVAL_HOURS = 6
    const val AUTO_RANKING_WIFI_ONLY = true
    const val UI_PING_UPDATE_INTERVAL_MS = 2000L
    const val MAX_BACKOFF_MS = 60_000L

    /** Exponential backoff: 1s, 2s, 4s, ... capped at 60s. */
    fun reconnectDelayMs(attempt: Int): Long {
        val shift = attempt.coerceIn(0, 6)
        return minOf(1000L shl shift, MAX_BACKOFF_MS)
    }

    fun autoRankingAllowed(isWifi: Boolean, lastRunEpochSec: Long,
                           nowEpochSec: Long): Boolean =
        (!AUTO_RANKING_WIFI_ONLY || isWifi) &&
            AutoRanking.shouldRun(lastRunEpochSec, nowEpochSec,
                AUTO_RANKING_INTERVAL_HOURS)
}

// 13) Shake-to-switch -------------------------------------------------------
// Safeguards (Saeid approved): OFF by default (Settings toggle),
// triggers only on TWO strong shakes in a row, screen-on only,
// switches immediately to next best server (NO vibration, NO undo
// window — Saeid correction). Accelerometer listener low-power:
// enabled AND connected AND screen on (wiring phase 2).

object ShakeSwitch {
    const val DEFAULT_ENABLED = false
    const val STRONG_SHAKE_G = 2.7f          // acceleration magnitude in g
    const val SHAKE_WINDOW_MS = 1500L        // two shakes within this

    /** Pure detector: feed (timestampMs, gForce, screenOn) samples. */
    class Detector {
        private var firstShakeAt: Long? = null
        private var dipped = false
        /** Returns true exactly when second strong shake lands.
         *  Requires a dip below threshold between shakes, so one
         *  long shake (many strong samples) cannot count as two. */
        fun onSample(nowMs: Long, gForce: Float, screenOn: Boolean): Boolean {
            if (!screenOn) return false
            if (gForce < STRONG_SHAKE_G) {
                if (firstShakeAt != null) dipped = true
                return false
            }
            val first = firstShakeAt
            return if (first != null && dipped &&
                nowMs - first <= SHAKE_WINDOW_MS &&
                nowMs - first > 250) {
                firstShakeAt = null; dipped = false; true
            } else if (first == null ||
                nowMs - first > SHAKE_WINDOW_MS) {
                firstShakeAt = nowMs; dipped = false; false
            } else false
        }
    }

    fun listenerShouldRun(enabled: Boolean, connected: Boolean,
                          screenOn: Boolean): Boolean =
        enabled && connected && screenOn
}

/** Strict IP-literal validation (no DNS lookup). Used for the
 *  DNS setting: a half-typed value must never be saved, because
 *  VpnService.Builder.addDnsServer throws on invalid input. */
object IpValidation {
    fun isValidIp(s: String): Boolean = isValidIpv4(s) || isValidIpv6(s)

    fun isValidIpv4(s: String): Boolean {
        val parts = s.split('.')
        if (parts.size != 4) return false
        return parts.all { part ->
            part.isNotEmpty() && part.length <= 3 &&
                part.all { it.isDigit() } &&
                (part.length == 1 || part[0] != '0') &&
                (part.toIntOrNull() ?: 999) in 0..255
        }
    }

    fun isValidIpv6(s: String): Boolean {
        if (':' !in s) return false
        if (s.count { it == ':' } > 7) return false
        val halves = s.split("::")
        if (halves.size > 2) return false
        fun groups(part: String): List<String> =
            if (part.isEmpty()) emptyList() else part.split(':')
        val all = groups(halves[0]) +
            (if (halves.size == 2) groups(halves[1]) else emptyList())
        if (halves.size == 1 && all.size != 8 &&
            !(all.size == 7 && isValidIpv4(all.last()))) return false
        if (all.size > 8) return false
        return all.withIndex().all { (i, g) ->
            if (i == all.lastIndex && '.' in g) isValidIpv4(g)
            else g.isNotEmpty() && g.length <= 4 &&
                g.all { it in '0'..'9' || it in 'a'..'f' ||
                    it in 'A'..'F' }
        }
    }
}

/** Background-ranking merge rule: the worker has no Xray core, so
 *  for the Xray family its "test" is a plain TCP connect — that
 *  must never overwrite a real Xray/full-connection ping, and a
 *  failed probe must not erase a full-connection result. */
object RankingMerge {
    private val XRAY_FAMILY = setOf(
        Protocol.VLESS, Protocol.VMESS, Protocol.TROJAN,
        Protocol.SHADOWSOCKS, Protocol.HYSTERIA2)

    fun isXrayFamily(p: Protocol): Boolean = p in XRAY_FAMILY

    fun merge(cfg: ServerConfig, r: HandshakeResult): ServerConfig =
        when {
            cfg.protocol in XRAY_FAMILY -> cfg
            r.infraError -> cfg
            r.ok -> cfg.copy(pingMs = r.ms,
                testLevel = TestLevel.HANDSHAKE)
            cfg.testLevel == TestLevel.FULL_CONNECTION -> cfg
            else -> cfg.copy(pingMs = null,
                testLevel = TestLevel.NONE)
        }
}
