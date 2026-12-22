package app.kaveh.vpn.core

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.supervisorScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withTimeoutOrNull
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Real-delay test plan for Xray-family configs (Saeid
 * 2026-12-22: «پینگ واقعیت کلا الکیه عملا نمادینه»).
 *
 * Pattern reimplemented from the rivals' test engineering
 * (all GPL-3.0/AGPL-3.0, behaviour only, no code copied;
 * compared 2026-12-22, best per section):
 * - Tunnelix "smart": TCP filter for all (48 parallel),
 *   then real delay for answered only, fastest first,
 *   cap 300 + every UDP server. Adopted as the sweep
 *   shape: it is the only one that bounds work on huge
 *   lists before spending real requests.
 * - PattNG (v2rayNG fork): inline TCP precheck (1s,
 *   skipped for Hy2/WG/h3) then measureOutboundDelay,
 *   concurrency 16. Same filter idea, but no sort/cap;
 *   1s is tight on Iranian 4G, so the filter timeout
 *   follows ZedSecure's 2.5s precheck instead.
 * - MLM: real-delay concurrency capped at 3 (concurrent
 *   handshakes read as DPI-suspicious and inflate each
 *   other's numbers), 10s timeout, honest "Timeout"
 *   state, ping and delay kept as separate concepts.
 *   3 is too slow for an 83-config section; 16 risks the
 *   throttling MLM documents. Real parallelism = 8.
 * - ZedSecure: 8s real-delay timeout, retry on quick
 *   failure. Timeout adopted; no retry (the filter stage
 *   already removed the dead, a retry doubles cost).
 * The filter time is NEVER shown as ping: ms exists only
 * when real traffic crossed the proxy. A config that
 * fails the filter, or is beyond the cap, gets no
 * invented number.
 *
 * Cost (estimate, labelled as such): filter = one TCP
 * SYN/RST per config (~100 bytes, 32 parallel, 2.5s worst
 * case per dead config); real stage = one TLS+HTTPS 204
 * through the proxy per surviving config (a few KB, 8
 * parallel, 8s worst case). Dead configs never reach the
 * expensive stage.
 */
object RealDelay {

    const val FILTER_TIMEOUT_MS = 2500
    const val FILTER_PARALLELISM = 32
    const val REAL_TIMEOUT_MS = 8000L
    const val REAL_PARALLELISM = 8
    const val REAL_CAP = 300

    /**
     * The user's ping-timeout setting, honoured by the real
     * stage. It used to be ignored for the whole Xray family
     * (fixed 8s): a user who picked 2s waited 8s per dead
     * server, and 15s still cut slow-but-alive servers at 8s.
     * Null/invalid keeps the 8s default; the value is clamped
     * to a sane probe budget. Callers pass the pref through
     * runSweep(userTimeoutMs = …) and/or bound their native
     * measureOutboundDelay call with this value.
     */
    fun effectiveRealTimeoutMs(userTimeoutMs: Int?): Long =
        userTimeoutMs?.takeIf { it > 0 }
            ?.toLong()?.coerceIn(1_000L, 30_000L)
            ?: REAL_TIMEOUT_MS

    /** Filter budget: never longer than the user's timeout
     *  (a 2s setting must not spend 2.5s just filtering). */
    fun effectiveFilterTimeoutMs(userTimeoutMs: Int?): Int =
        minOf(FILTER_TIMEOUT_MS,
            effectiveRealTimeoutMs(userTimeoutMs).toInt())

    /** Protocols whose connect path is the Xray core and
     *  which can therefore be real-delay tested through it.
     *  AmneziaWG has its own engine and keeps its handshake
     *  probe; plain WireGuard rides Xray. */
    fun isRealDelayProtocol(p: Protocol): Boolean = p in setOf(
        Protocol.VLESS, Protocol.VMESS, Protocol.TROJAN,
        Protocol.SHADOWSOCKS, Protocol.HYSTERIA2,
        Protocol.SOCKS, Protocol.HTTP, Protocol.WIREGUARD,
        // MASQUE rides the core too: same outbound as
        // connect, auto leg fallback in the UI test path.
        Protocol.MASQUE)

    /** UDP transports have no TCP listener to filter on:
     *  Hysteria2/WireGuard protocols, kcp/quic transports. */
    /** True while a proxy chain is configured (set by the
     *  service when it loads the chain / reads prefs). With
     *  a chain, connect dials the main server THROUGH the
     *  chain hop, so a direct TCP filter to the main server
     *  can fail (blocked direct path — often why the chain
     *  exists) while connect works: test said dead, connect
     *  alive. Skip the filter; the real stage walks the
     *  same chain path as connect. */
    @Volatile var chainInUse: Boolean = false

    fun needsTcpFilter(c: ServerConfig): Boolean {
        if (chainInUse) return false
        if (!isRealDelayProtocol(c.protocol)) return false
        if (c.protocol == Protocol.HYSTERIA2 ||
            c.protocol == Protocol.WIREGUARD) return false
        // MASQUE h3 is QUIC/UDP and h2/auto may land on it:
        // a TCP filter can fail a live h3 node.
        if (c.protocol == Protocol.MASQUE) return false
        // VMess: net is the transport, type is header
        // camouflage — reading type first filtered kcp
        // VMess on TCP (and skipped tcp VMess with an
        // http header).
        // Blank net/type is absent, not a transport: it
        // used to block the fallback and TCP-filter a UDP
        // config the builder dials over UDP.
        fun nb(v: String?) = v?.trim()?.takeIf { it.isNotEmpty() }
        val net = ((if (c.protocol == Protocol.VMESS)
            nb(c.params["net"]) ?: nb(c.params["type"])
            else nb(c.params["type"]) ?: nb(c.params["net"]))
            ?: "tcp").lowercase()
            .let { when (it) {
                "splithttp" -> "xhttp"
                "mkcp" -> "kcp"
                "gun" -> "grpc"
                else -> it } }
        if (net in setOf("kcp", "quic", "hysteria"))
            return false
        // xhttp that may ride h3 is QUIC/UDP; a TCP filter
        // can fail it while the real (h3) connect works.
        if (net == "xhttp" &&
            c.params["alpn"]?.split(',')
                ?.any { it.trim().lowercase() == "h3" } == true)
            return false
        return true
    }

    data class Selection(
        /** Configs that go to the real stage, in order. */
        val real: List<ServerConfig>,
        /** Answered the filter but beyond the cap: keep
         *  their previous result, never mark dead, no ms. */
        val cappedOut: List<ServerConfig>,
    )

    /**
     * Pick the real-stage set from filter results.
     * [answered] pairs a config with its filter ms, or null
     * filter ms for no-filter (UDP) configs, which always
     * go to the real stage and do not count against the cap
     * (Tunnelix: fastest 300 answered + every UDP server).
     */
    fun selectForRealStage(
        answered: List<Pair<ServerConfig, Long?>>,
        cap: Int = REAL_CAP,
    ): Selection {
        val udp = answered.filter { it.second == null }
            .map { it.first }
        val tcp = answered.filter { it.second != null }
            .sortedBy { it.second }
        val cappedTcp = tcp.take(cap).map { it.first }
        // Interleave UDP through the real stage instead of
        // appending it after the whole TCP cap: with 300
        // TCP survivors every Hy2/WG config waited for all
        // of them (and a connect-best sweep could stop
        // before ever reaching a UDP server). UDP item j
        // sits at position (j+1)/(udp+1) of the merged
        // list; TCP order (fastest first) is preserved.
        val real = mutableListOf<ServerConfig>()
        var ti = 0; var ui = 0
        while (ti < cappedTcp.size || ui < udp.size) {
            val udpPos = (ui + 1.0) * (cappedTcp.size + 1.0) /
                (udp.size + 1.0)
            if (ui < udp.size &&
                (ti >= cappedTcp.size || udpPos < ti)) {
                real += udp[ui]; ui++
            } else {
                real += cappedTcp[ti]; ti++
            }
        }
        return Selection(
            real = real,
            cappedOut = tcp.drop(cap).map { it.first },
        )
    }

    /**
     * Cheap reachability filter: one TCP connect to the
     * server endpoint. Returns connect ms (ordering only,
     * never displayed) or null when unreachable. Uses the
     * same protect hook as other probes so a test while
     * connected measures the direct path, like connect.
     */
    fun tcpFilter(c: ServerConfig,
                  timeoutMs: Int = FILTER_TIMEOUT_MS): Long? {
        val start = System.nanoTime()
        val budget = timeoutMs.coerceAtLeast(100)
        return try {
            // Resolve through the deadline-bounded cache:
            // InetSocketAddress(host, …) resolved inside
            // connect() with no DNS deadline, so one stuck
            // resolver parked a filter slot (and, via
            // runProbe's join, the sweep) far past the budget.
            // Try every resolved address like the core
            // does: first-IP-only marked CDN servers dead
            // when only the first record was blocked.
            val addrs = HandshakeTester.resolveCachedAll(
                c.host, budgetMs = minOf(budget / 2, 2_000))
            var lastError: Exception? = null
            for ((index, addr) in addrs.withIndex()) {
                val elapsedMs =
                    (System.nanoTime() - start) / 1_000_000
                val remaining = (budget - elapsedMs).toInt()
                if (remaining <= 0) break
                // Per-address share: the first (blocked) CDN
                // IP must not eat the whole budget and starve
                // the second address.
                val share = maxOf(250,
                    remaining / (addrs.size - index))
                try {
                    Socket().use { sock ->
                        HandshakeTester.protectTcp?.invoke(sock)
                        sock.connect(
                            InetSocketAddress(addr, c.port),
                            minOf(remaining, share))
                    }
                    return (System.nanoTime() - start) /
                        1_000_000
                } catch (e: Exception) { lastError = e }
            }
            if (lastError != null) throw lastError
            null
        } catch (e: Exception) { null }
    }

    /**
     * Two-stage sweep over Xray-family [configs].
     * [filterProbe] returns filter ms or null (unreachable);
     * [realProbe] runs the real core delay test.
     * [onResult] fires for every config exactly once:
     * filter failures as a failed result with no ms,
     * capped-out configs as infraError (keep previous,
     * never dead), real results as measured.
     * [shouldStop] is polled between items (early stop for
     * connect-best); configs not reached get no callback.
     */
    private class ProbeOutcome<T>(
        val value: T?, val timedOut: Boolean,
        val failed: Boolean)

    /**
     * Run one probe; an exception becomes a failed outcome
     * for THAT config instead of killing the whole sweep
     * (awaitAll used to propagate the first probe's throw
     * and every other result was lost). On timeout the
     * probe is cancelled AND joined before returning, so
     * the caller's semaphore permit is held until the work
     * actually ends — a native delay call that ignores
     * cancellation must not free its slot while still
     * running, or parallelism silently exceeds the cap.
     */
    private suspend fun <T> runProbe(
        timeoutMs: Long?,
        probe: suspend () -> T,
    ): ProbeOutcome<T> = supervisorScope {
        val deferred = async(Dispatchers.IO) { probe() }
        try {
            if (timeoutMs == null)
                ProbeOutcome(deferred.await(), false, false)
            else {
                val v = withTimeoutOrNull(timeoutMs) {
                    deferred.await() }
                if (v != null || deferred.isCompleted)
                    ProbeOutcome(v, false, false)
                else {
                    deferred.cancel()
                    // Join WITHOUT releasing the caller's
                    // semaphore early: native measure calls
                    // are bounded by the core (~12s), and
                    // freeing the slot while it still runs
                    // silently exceeds the parallelism cap.
                    deferred.join()
                    ProbeOutcome<T>(null, true, false)
                }
            }
        } catch (e: CancellationException) {
            deferred.cancel()
            throw e
        } catch (e: Exception) {
            ProbeOutcome<T>(null, false, true)
        }
    }

    suspend fun runSweep(
        configs: List<ServerConfig>,
        filterProbe: suspend (ServerConfig) -> Long?,
        realProbe: suspend (ServerConfig) -> HandshakeResult,
        shouldStop: () -> Boolean = { false },
        userTimeoutMs: Int? = null,
        // Outer probe budgets when the probe itself includes
        // queueing/setup outside the measured call (the UI
        // real probe waits on the global test semaphore and
        // inits the core before its own user-timeout-bounded
        // measure). Without the grace a config that merely
        // queued was reported dead without being measured.
        filterProbeTimeoutMs: Long? = null,
        realProbeTimeoutMs: Long? = null,
        onResult: (ServerConfig, HandshakeResult) -> Unit,
    ) = coroutineScope {
        val realTimeoutMs = realProbeTimeoutMs
            ?: effectiveRealTimeoutMs(userTimeoutMs)
        val filterTimeoutMs = filterProbeTimeoutMs
            ?: effectiveFilterTimeoutMs(userTimeoutMs).toLong()
        val filterSem = Semaphore(FILTER_PARALLELISM)
        val answered = configs.map { cfg ->
            async(Dispatchers.IO) {
                if (shouldStop()) return@async null
                if (!needsTcpFilter(cfg)) {
                    return@async cfg to null
                }
                // shouldStop is re-checked INSIDE the permit,
                // right before the probe: with 32/8 permits and
                // hundreds queued, a stop that landed while
                // this item waited for its slot used to be
                // ignored and the probe ran anyway (the sweep
                // kept dialing long after connect-best had its
                // winner / the user cancelled).
                val outcome = filterSem.withPermit {
                    if (shouldStop()) null
                    else runProbe(
                        if (userTimeoutMs == null &&
                            filterProbeTimeoutMs == null) null
                        else filterTimeoutMs) { filterProbe(cfg) }
                }
                val ms = outcome?.value
                if (ms == null) {
                    // Stopped while queued (or stop landed
                    // during the probe): no callback, the
                    // config keeps its previous result — it was
                    // never tested, so it must not read as dead.
                    // A probe exception still reports: that
                    // config WAS tested and failed.
                    if (shouldStop() &&
                        outcome?.failed != true)
                        return@async null
                    onResult(cfg, HandshakeResult(false, null,
                        if (outcome?.failed == true)
                            "تست این سرور خطا داد"
                        else "سرور به اتصال TCP جواب نداد"))
                    null
                } else cfg to ms
            }
        }.awaitAll().filterNotNull()
        if (shouldStop()) return@coroutineScope
        val selection = selectForRealStage(answered)
        for (cfg in selection.cappedOut) {
            onResult(cfg, HandshakeResult(false, null,
                "تست واقعی به سقف $REAL_CAP سرور رسید؛ " +
                    "این سرور تست نشد",
                infraError = true))
        }
        val realSem = Semaphore(REAL_PARALLELISM)
        selection.real.map { cfg ->
            async(Dispatchers.IO) {
                if (shouldStop()) return@async
                val outcome = realSem.withPermit {
                    if (shouldStop()) null
                    else runProbe(
                        if (userTimeoutMs == null &&
                            realProbeTimeoutMs == null) null
                        else realTimeoutMs) { realProbe(cfg) }
                }
                val r = when {
                    outcome == null -> null
                    outcome.failed -> HandshakeResult(
                        false, null, "تست این سرور خطا داد")
                    outcome.timedOut -> HandshakeResult(
                        false, null,
                        "ترافیک واقعی از این سرور رد نشد")
                    else -> outcome.value
                }
                if (r != null) onResult(cfg, r)
            }
        }.awaitAll()
        Unit
    }
}
