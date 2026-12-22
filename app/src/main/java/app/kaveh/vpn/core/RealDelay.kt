package app.kaveh.vpn.core

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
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

    /** Protocols whose connect path is the Xray core and
     *  which can therefore be real-delay tested through it.
     *  AmneziaWG has its own engine and keeps its handshake
     *  probe; plain WireGuard rides Xray. */
    fun isRealDelayProtocol(p: Protocol): Boolean = p in setOf(
        Protocol.VLESS, Protocol.VMESS, Protocol.TROJAN,
        Protocol.SHADOWSOCKS, Protocol.HYSTERIA2,
        Protocol.SOCKS, Protocol.HTTP, Protocol.WIREGUARD)

    /** UDP transports have no TCP listener to filter on:
     *  Hysteria2/WireGuard protocols, kcp/quic transports. */
    fun needsTcpFilter(c: ServerConfig): Boolean {
        if (!isRealDelayProtocol(c.protocol)) return false
        if (c.protocol == Protocol.HYSTERIA2 ||
            c.protocol == Protocol.WIREGUARD) return false
        val net = (c.params["type"] ?: c.params["net"] ?: "tcp")
            .trim().lowercase()
        return net !in setOf("kcp", "quic", "hysteria")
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
        return Selection(
            real = tcp.take(cap).map { it.first } + udp,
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
        return try {
            Socket().use { sock ->
                HandshakeTester.protectTcp?.invoke(sock)
                sock.connect(
                    InetSocketAddress(c.host, c.port), timeoutMs)
            }
            (System.nanoTime() - start) / 1_000_000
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
    suspend fun runSweep(
        configs: List<ServerConfig>,
        filterProbe: suspend (ServerConfig) -> Long?,
        realProbe: suspend (ServerConfig) -> HandshakeResult,
        shouldStop: () -> Boolean = { false },
        onResult: (ServerConfig, HandshakeResult) -> Unit,
    ) = coroutineScope {
        val filterSem = Semaphore(FILTER_PARALLELISM)
        val answered = configs.map { cfg ->
            async(Dispatchers.IO) {
                if (shouldStop()) return@async null
                if (!needsTcpFilter(cfg)) {
                    return@async cfg to null
                }
                val ms = filterSem.withPermit { filterProbe(cfg) }
                if (ms == null) {
                    onResult(cfg, HandshakeResult(false, null,
                        "سرور به اتصال TCP جواب نداد"))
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
                val r = realSem.withPermit { realProbe(cfg) }
                onResult(cfg, r)
            }
        }.awaitAll()
        Unit
    }
}
