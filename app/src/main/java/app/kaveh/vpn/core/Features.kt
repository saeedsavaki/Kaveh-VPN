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
    /**
     * A result that proves real traffic crossed the server:
     * a FULL_CONNECTION login (SSTP/OpenConnect) or a
     * real-delay HTTPS measurement through the Xray core
     * (recorded as HANDSHAKE, but it IS a full request).
     * The old ranking sorted by testLevel first, so an SSTP
     * full-login time of 4000ms always beat a VLESS
     * real-delay of 120ms — the "best" server was simply
     * whichever protocol had the grander label. Proven
     * results now compare by ms directly; a bare handshake
     * estimate (L2TP IKE gate, OpenVPN/WG probe — no login,
     * no traffic) still ranks below every proven result,
     * because its small ms proves much less.
     */
    fun isProven(c: ServerConfig): Boolean =
        c.testLevel == TestLevel.FULL_CONNECTION ||
            (c.testLevel == TestLevel.HANDSHAKE &&
                RealDelay.isRealDelayProtocol(c.protocol))

    /** Shared best-first ordering (BestPicker + GameMode). */
    val bestFirst: Comparator<ServerConfig> =
        // Numeric (honest RTT) before alive-without-number,
        // always: an unnumbered verdict proves life, not
        // speed, so it only wins when nothing numbered
        // answered — even against a proven-but-unnumbered
        // result. Within each tier, proven before bare
        // handshake, then fastest.
        compareBy<ServerConfig> { it.pingMs == null }
            .thenByDescending { isProven(it) }
            .thenBy { it.pingMs ?: Long.MAX_VALUE }

    /** Fastest healthy config by the ordering above. */
    fun pickBest(configs: List<ServerConfig>): ServerConfig? =
        configs.filter { ((it.pingMs ?: -1) >= 0 ||
                it.alive == true) &&
                it.params["test_error"] == null }
            .sortedWith(bestFirst).firstOrNull()

    /** Sticky tolerance (engineering reference: LxBox
     *  urltest "fastest" tolerance, default 50ms;
     *  reimplemented here, LxBox is GPL-3.0). */
    const val STICKY_TOLERANCE_MS = 50L

    /**
     * Fastest, but sticky: the currently selected config
     * keeps the win when it answered healthy, is in the
     * same proof tier as the fastest, and is no more than
     * [STICKY_TOLERANCE_MS] slower. Without this, every
     * connect-best sweep could hop to a server 5ms faster
     * on paper and a different exit IP in practice, which
     * breaks sessions for no real gain. A dead, unproven-
     * vs-proven, or clearly slower current config never
     * sticks. This is selection at tap time only — no
     * auto-switch while connected (Saeid removed that).
     */
    fun pickBestSticky(configs: List<ServerConfig>,
                       currentId: String?): ServerConfig? {
        val best = pickBest(configs) ?: return null
        if (currentId == null || best.matchesRef(currentId))
            return best
        val current = configs.firstOrNull {
            it.matchesRef(currentId) &&
                ((it.pingMs ?: -1) >= 0 || it.alive == true) &&
                it.params["test_error"] == null
        } ?: return best
        // Unnumbered current never sticks over a numbered
        // best (numeric ranks first); two unnumbered keep
        // the current one.
        if (current.pingMs == null)
            return if (best.pingMs == null) current else best
        return if (isProven(current) == isProven(best) &&
            (current.pingMs ?: Long.MAX_VALUE) <=
                (best.pingMs ?: 0L) + STICKY_TOLERANCE_MS)
            current else best
    }
}

/**
 * DNS resolver group (engineering reference: LxBox DNS
 * groups / Shield DNS, reimplemented for the Xray DNS
 * module; LxBox is GPL-3.0). The user may list up to four
 * resolver IPs; Xray tries them in order, so one dead or
 * filtered resolver no longer kills name resolution for
 * the whole tunnel. Only resolvers the user typed are
 * used — no silent extra provider is added, because that
 * would send queries somewhere the user never chose.
 */
object DnsGroup {
    const val MAX_SERVERS = 4

    /** Valid resolver IPs from a free-form pref value
     *  ("1.1.1.1, 1.0.0.1"), de-duplicated, capped.
     *  Empty/garbage falls back to 1.1.1.1 so a bad pref
     *  can never leave the tunnel without DNS. */
    fun parse(raw: String?): List<String> {
        val ips = raw.orEmpty()
            .split(',', ';', ' ', '\t', '\n')
            .map { it.trim() }
            .filter { IpValidation.isValidIp(it) }
            .distinct()
            .take(MAX_SERVERS)
        return ips.ifEmpty { listOf("1.1.1.1") }
    }

    /** Settings-field validation: every typed entry must be
     *  a complete IP (a half-typed list is never saved),
     *  at most [MAX_SERVERS] of them. */
    fun isValid(raw: String): Boolean {
        val parts = raw.split(',', ';', ' ', '\t', '\n')
            .map { it.trim() }.filter { it.isNotEmpty() }
        return parts.isNotEmpty() &&
            parts.size <= MAX_SERVERS &&
            parts.all { IpValidation.isValidIp(it) }
    }

    /** Canonical stored form. */
    fun normalize(raw: String): String =
        parse(raw).joinToString(", ")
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
    /** Parse `subscription-userinfo: upload=..; download=..; total=..; expire=..`
     *  Panels vary: keys arrive capitalised, values as floats
     *  ("1073741824.0"), and expire sometimes in milliseconds
     *  (13 digits) instead of seconds — that read as expiry
     *  in year 58000, so the low-traffic/expiry warning
     *  never fired. All-unparseable = null, not a zero info
     *  that looks like an empty subscription. */
    fun parse(header: String?): SubscriptionInfo? {
        if (header.isNullOrBlank()) return null
        val map = header.split(';').mapNotNull {
            val kv = it.trim().split('=', limit = 2)
            if (kv.size != 2) return@mapNotNull null
            val value = kv[1].trim().toDoubleOrNull()
                ?.takeIf { v -> v.isFinite() } ?: return@mapNotNull null
            kv[0].trim().lowercase() to value.toLong()
        }.toMap()
        if (map.keys.none {
                it in setOf("upload", "download", "total",
                    "expire") }) return null
        val expireRaw = (map["expire"] ?: 0).coerceAtLeast(0)
        return SubscriptionInfo(
            uploadBytes = (map["upload"] ?: 0).coerceAtLeast(0),
            downloadBytes = (map["download"] ?: 0).coerceAtLeast(0),
            totalBytes = (map["total"] ?: 0).coerceAtLeast(0),
            expireEpochSec = if (expireRaw > 100_000_000_000L)
                expireRaw / 1000 else expireRaw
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

    // Host:port / IP literals are stripped before code
    // matching: "1.2.403.4", "host:14030" and port 4030
    // used to classify as AUTH_FAILED via the bare "403"
    // substring. Codes/keywords then match on word
    // boundaries only ("author" is not auth).
    private val IP_OR_HOSTPORT = Regex(
        """\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b""" +
            """|\b[\w.-]+:\d+\b""")
    private val EXPIRED_RE = Regex(
        """\b(expired|expiry|quota)\b""")
    private val AUTH_RE = Regex(
        """\b(auth|authentication|unauthorized|forbidden""" +
            """|password|401|403)\b""")
    private val DNS_RE = Regex(
        """\b(unknownhost|unknown host|dns|resolve""" +
            """|resolution)\b""")
    private val UDP_RE = Regex("""\budp\b""")
    private val TIMEOUT_RE = Regex(
        """\b(timeout|timed out|unreachable|refused)\b""")

    /** Map a raw error string to a kind. Unknown stays unknown. */
    fun classifyError(error: String): FailureKind {
        val e = IP_OR_HOSTPORT.replace(error.lowercase(), " ")
        return when {
            EXPIRED_RE.containsMatchIn(e) ->
                FailureKind.CONFIG_EXPIRED
            AUTH_RE.containsMatchIn(e) -> FailureKind.AUTH_FAILED
            DNS_RE.containsMatchIn(e) -> FailureKind.DNS_FAILED
            UDP_RE.containsMatchIn(e) &&
                (TIMEOUT_RE.containsMatchIn(e) ||
                    "block" in e) -> FailureKind.UDP_BLOCKED
            TIMEOUT_RE.containsMatchIn(e) ->
                FailureKind.SERVER_NOT_ANSWERING
            else -> FailureKind.UNKNOWN
        }
    }
}

// 5) Post-connect IP/DNS leak check --------------------------------------

data class LeakCheckResult(
    val publicIp: String?, val dnsServers: List<String>,
    val ipLooksIranian: Boolean?, val checked: Boolean,
    /** Iran-direct / split tunnel on: an Iranian exit IP
     *  can be the chosen routing, not a leak. */
    val iranDirectOrSplit: Boolean = false,
) {
    fun summaryFa(): String {
        // Honest scope: this checks the EXIT IP only. DNS
        // servers of the VPN network are listed, but no
        // DNS-leak query was run — never claim it was.
        val dns = if (dnsServers.isNotEmpty())
            " — DNS شبکه: ${dnsServers.joinToString(", ")}"
            else ""
        return when {
            !checked -> "تست آی‌پی خروجی هنوز انجام نشده"
            publicIp == null ->
                "آی‌پی خروجی پیدا نشد؛ دلیلش توی Log هست$dns"
            ipLooksIranian == true && iranDirectOrSplit ->
                "آی‌پی خروجی ایرانیه ($publicIp)؛ " +
                    "ایران‌دایرکت/اسپلیت روشنه، ممکنه عادی باشه$dns"
            ipLooksIranian == true ->
                "هشدار: آی‌پی خروجی هنوز ایرانیه " +
                    "($publicIp)؛ نشت داری$dns"
            ipLooksIranian == null ->
                "آی‌پی خروجی: $publicIp — کشورش معلوم نشد$dns"
            else -> "آی‌پی خروجی: $publicIp — ایرانی نیست " +
                "(DNS جدا تست نشده)$dns"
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
        // Alive-without-number is NOT dead: its gate
        // answered, it just has no honest RTT number.
        tested.filter { it.pingMs == null &&
            it.alive != true &&
            it.key !in excludeIds && it.id !in excludeIds }
}

// 9) Game mode -------------------------------------------------------------
// Lock to lowest stable ping server, live ping display
// (UI polls handshake/measureDelay in phase 2).

object GameMode {
    /** Lowest ping with stability preference: proven results
     *  (real-delay HTTPS / full login, compared by ms
     *  directly) before bare handshake estimates. */
    fun pickStable(configs: List<ServerConfig>): ServerConfig? =
        BestPicker.pickBest(configs)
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
    const val STRONG_SHAKE_G = 1.8f          // gentle shake, two in a row (Saeid)
    const val SHAKE_WINDOW_MS = 2000L        // two gentle shakes within this

    /** Pure detector: feed (timestampMs, gForce, screenOn) samples. */
    class Detector(private val thresholdG: Float = STRONG_SHAKE_G) {
        private var firstShakeAt: Long? = null
        private var dipStartMs: Long? = null
        private var dipped = false
        private var refractoryUntilMs = 0L
        /** Returns true exactly when second strong shake lands.
         *  Bug 11: one LONG shake oscillates above/below
         *  threshold many times and counted as two. Now the
         *  dip must be a sustained quiet (>=150ms below
         *  threshold) and after firing a 1s refractory
         *  swallows the tail of the same motion. */
        fun onSample(nowMs: Long, gForce: Float, screenOn: Boolean): Boolean {
            if (!screenOn) return false
            if (nowMs < refractoryUntilMs) {
                if (gForce < thresholdG) {
                    if (dipStartMs == null) dipStartMs = nowMs
                } else dipStartMs = null
                return false
            }
            if (gForce < thresholdG) {
                if (firstShakeAt != null) {
                    if (dipStartMs == null) dipStartMs = nowMs
                    if (nowMs - dipStartMs!! >= 150) dipped = true
                }
                return false
            }
            // Quiet duration counts up to this strong
            // sample too (sparse sensor samples).
            if (dipStartMs != null &&
                nowMs - dipStartMs!! >= 150) dipped = true
            dipStartMs = null
            val first = firstShakeAt
            return if (first != null && dipped &&
                nowMs - first <= SHAKE_WINDOW_MS &&
                nowMs - first > 250) {
                firstShakeAt = null; dipped = false
                refractoryUntilMs = nowMs + 1_000
                true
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
        // With "::" the explicit groups must leave room for
        // at least one compressed zero group (an IPv4 tail
        // counts as two): "1:2::3:4:5:6:7:8" is 9 groups and
        // was accepted, then handed to the core as a DNS
        // upstream it refuses.
        val effective = all.size +
            if (all.lastOrNull()?.contains('.') == true) 1 else 0
        if (halves.size == 2 && effective > 7) return false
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

    /** Dial-identity equality (bug 32): a ranking
     *  result measured with old credentials must not
     *  land on a rotated config. Test fields excluded. */
    fun dialIdentitySame(a: ServerConfig,
                         b: ServerConfig): Boolean {
        if (a.protocol != b.protocol || a.host != b.host ||
            a.port != b.port) return false
        val ignore = setOf("test_error", "last_tested_ms",
            "pingms", "ping_ms")
        fun norm(c: ServerConfig) = c.params
            .filterKeys { it.lowercase() !in ignore }
        return norm(a) == norm(b)
    }

    fun merge(cfg: ServerConfig, r: HandshakeResult,
              nowMs: Long = System.currentTimeMillis()):
            ServerConfig = when {
            cfg.protocol in XRAY_FAMILY -> cfg
            r.infraError -> cfg
            r.ok -> cfg.copy(pingMs = r.ms, alive = true,
                params = cfg.params - "test_error" +
                    ("last_tested_ms" to nowMs.toString()),
                testLevel = TestLevel.HANDSHAKE)
            // A failed probe must not erase a full-connection
            // result, but the card error still updates.
            cfg.testLevel == TestLevel.FULL_CONNECTION -> cfg.copy(
                params = cfg.params +
                    ("test_error" to
                        TestResultMerge.shortError(r.detail)) +
                    ("last_tested_ms" to nowMs.toString()))
            else -> cfg.copy(pingMs = null, alive = false,
                params = cfg.params +
                    ("test_error" to
                        TestResultMerge.shortError(r.detail)) +
                    ("last_tested_ms" to nowMs.toString()),
                testLevel = TestLevel.NONE)
        }
}

/**
 * Merge ONE test result onto the CURRENT config: only the
 * test fields (ping / level / test_error / last_tested_ms)
 * change, every other field (credentials, name, group, raw,
 * usage) stays exactly as it is now. A config deleted while
 * its test was running is never resurrected because callers
 * map over the current list. An infra failure (our core, not
 * the server) changes nothing and never marks the config
 * dead. Full-connect protocols (SSTP/OpenConnect login)
 * record FULL_CONNECTION, everything else HANDSHAKE.
 */
/**
 * Ping number label (Saeid 2026-12-25): every shown
 * number carries its test kind, by testLevel — «۶۰۰ms ·
 * واقعی» for a full test (real traffic through the
 * tunnel: Xray HTTPS, WARP Auto), «۸۰ms · دست‌دهی» for a
 * handshake-only probe. The number itself stays.
 */
object PingLabel {
    fun kindFa(level: TestLevel): String = when (level) {
        TestLevel.FULL_CONNECTION -> "واقعی"
        TestLevel.HANDSHAKE -> "دست‌دهی"
        TestLevel.NONE -> ""
    }

    fun format(ms: Long, level: TestLevel): String =
        kindFa(level).let {
            if (it.isEmpty()) "$ms ms" else "$ms ms · $it" }

    fun format(c: ServerConfig): String? =
        c.pingMs?.takeIf { it > 0 }
            ?.let { format(it, c.testLevel) }
}

object TestResultMerge {
    /** Level a successful test of [c] records: real
     *  traffic (Xray real-delay, WARP Auto, full-connect
     *  login) is FULL_CONNECTION = «واقعی»; a gate probe
     *  is HANDSHAKE = «دست‌دهی». */
    fun levelFor(c: ServerConfig): TestLevel =
        if (TestPlan.isFullConnect(c.protocol) ||
            RealDelay.isRealDelayProtocol(c.protocol))
            TestLevel.FULL_CONNECTION
        else TestLevel.HANDSHAKE

    fun shortError(detail: String): String = when {
        detail.contains("timed out", true) ||
            detail.contains("timeout", true) ||
            detail.contains("جواب نداد") ||
            detail.contains("رد نشد") ||
            detail.contains("not responding", true) -> "Timeout"
        detail.contains("reject", true) ||
            detail.contains("auth", true) ||
            detail.contains("refused", true) ||
            detail.contains("قبول نکرد") ||
            detail.contains("اتصال را رد کرد") ||
            detail.contains("گواهی") ||
            detail.contains("cert", true) -> "Rejected"
        else -> "Failed"
    }

    fun apply(current: ServerConfig, r: HandshakeResult,
              nowMs: Long = System.currentTimeMillis()):
            ServerConfig = when {
        r.infraError -> current
        r.ok -> current.copy(pingMs = r.ms, alive = true,
            params = current.params - "test_error" +
                ("last_tested_ms" to nowMs.toString()),
            testLevel = levelFor(current))
        else -> current.copy(pingMs = null, alive = false,
            params = current.params +
                ("test_error" to shortError(r.detail)) +
                ("last_tested_ms" to nowMs.toString()),
            testLevel = TestLevel.NONE)
    }

    /** Fresh = tested successfully within [maxAgeMs]. */
    fun isFresh(c: ServerConfig, nowMs: Long,
                maxAgeMs: Long = 30 * 60_000L): Boolean {
        if ((c.pingMs == null && c.alive != true) ||
            c.params["test_error"] != null)
            return false
        val at = c.params["last_tested_ms"]?.toLongOrNull()
            ?: return false
        return nowMs - at in 0..maxAgeMs
    }
}
