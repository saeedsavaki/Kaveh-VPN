package app.kaveh.vpn.core

/**
 * Test-all scheduling plan (measured 2026-12-21, sim + loopback
 * lab, 83 configs / 30% alive): the old single 4s pass with a
 * full UDP retry took ~33s and the best server was known only
 * at ~12s; this plan (history order + short first phase with
 * failures requeued at the back for a longer second phase,
 * 12 parallel) took ~18-19s with the best known at ~3s and
 * the same detection. Pure logic so it is unit-testable.
 */
object TestPlan {
    /** Parallel probes in test-all. 8 -> 12 measured -31%
     *  makespan; 16+ gains less per socket and risks radio/CPU
     *  contention with Xray measureDelay, untested on device. */
    const val PARALLELISM = 12

    /** Full-connect tests (L2TP/SSTP) log in with real
     *  credentials: at most 4 at a time (enforced by a gate in
     *  HandshakeTester too), one attempt only — the phase-2
     *  requeue would be a second login against the same
     *  account, which is exactly the lockout pattern to avoid.
     *  Their budget is a real connect budget, not a ping one. */
    const val FULL_CONNECT_PARALLELISM = 4
    const val FULL_CONNECT_TIMEOUT_MS = 9_000

    // Ping never logs in (Saeid): L2TP = IKE gate,
    // SSTP = Call Connect gate, OpenConnect = TLS/HTTP
    // gate. No protocol's ping is a full-connect login
    // anymore; full auth happens only on connect.
    fun isFullConnect(p: Protocol): Boolean = false

    /** Phase timeouts from the user's ping-timeout setting:
     *  short first pass, longer second pass for failures only.
     *  Default 4000 -> 1500 + 3000. A dead server costs
     *  4.5s of slot time instead of 4s (TCP) / 8s (UDP with
     *  the old outer retry); a slow-but-alive server still
     *  gets a 3s window in phase 2. */
    fun phaseTimeouts(prefMs: Int): Pair<Int, Int> {
        val pref = prefMs.coerceIn(1000, 30000)
        return (pref * 3 / 8) to (pref * 3 / 4)
    }

    /** Test previously-responsive configs first (fastest known
     *  ping first), the rest after: the likely-best server is
     *  found in the first seconds instead of whenever list
     *  order reaches it. Measured t-best 12.8s -> 3.3s at zero
     *  extra packets. Stable for equal keys. */
    fun orderForTest(configs: List<ServerConfig>): List<ServerConfig> =
        configs.sortedWith(
            compareBy<ServerConfig> {
                when {
                    it.pingMs != null -> 0
                    it.alive == true -> 1
                    it.params["test_error"] == null -> 2
                    else -> 3 // known dead last
                } }
                .thenBy { it.pingMs ?: Long.MAX_VALUE })

    /** Connect-best early stop: once enough configs are tested
     *  and a good ping is in hand, connecting now beats waiting
     *  for the full sweep. Sim (history order): stop at ~1.2s,
     *  mean regret 8ms vs the true best, P(regret > 50ms) 7%.
     *  Only for thenConnectBest; a plain test-all always
     *  completes so dead-cleanup sees every config. */
    fun shouldEarlyStop(testedCount: Int, bestPingMs: Long?,
                        thenConnectBest: Boolean): Boolean =
        thenConnectBest && testedCount >= 10 &&
            bestPingMs != null && bestPingMs <= 350

    /** Connect-best winner must come from THIS sweep's fresh
     *  answers only. Infra-failed configs keep their old ping
     *  in the list (never marked dead), but an old number must
     *  not win the connect over a server that just answered. */
    /** Connect time budget: with any fresh answer in hand,
     *  waiting past this for a maybe-better server is the
     *  slowness Saeid called out. Plain section tests are
     *  unaffected (they always complete). */
    const val CONNECT_BUDGET_MS = 6_000L
    fun connectBudgetHit(elapsedMs: Long, freshOk: Int,
                         thenConnectBest: Boolean): Boolean =
        thenConnectBest &&
            elapsedMs >= CONNECT_BUDGET_MS

    fun pickFreshBest(tested: List<ServerConfig>,
                      freshOkIds: Set<String>,
                      currentId: String? = null):
            ServerConfig? =
        // Sticky within tolerance: the selected server
        // keeps the win over a barely-faster fresh answer
        // (LxBox urltest tolerance, see BestPicker).
        // Key ONLY, never bare id: a stale same-id copy in
        // another group must not win on this sweep's fresh
        // answer for its twin.
        BestPicker.pickBestSticky(
            tested.filter { it.key in freshOkIds }, currentId)

    /** Global cap across every concurrent sweep/picker/single
     *  test: section test (12) + Xray real stage (8) + picker
     *  (8) used to stack to ~50 simultaneous probes. */
    val globalTestSemaphore =
        kotlinx.coroutines.sync.Semaphore(16)

    /** Full-connect logins (SSTP/OpenConnect) across ALL
     *  sweeps/pickers at once, not per screen. */
    val loginSemaphore =
        kotlinx.coroutines.sync.Semaphore(FULL_CONNECT_PARALLELISM)

    /** Connect-best Xray real-stage shortlist: history-first,
     *  capped so the 6s budget is spent on likely winners
     *  instead of queueing hundreds of real-delay probes.
     *  Plain section tests still test everything. */
    const val CONNECT_XRAY_CAP = 120
    fun connectShortlist(configs: List<ServerConfig>):
            List<ServerConfig> =
        orderForTest(configs).take(CONNECT_XRAY_CAP)
}
