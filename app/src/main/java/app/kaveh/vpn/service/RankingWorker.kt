package app.kaveh.vpn.service

import android.content.Context
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import app.kaveh.vpn.core.HandshakeTester
import app.kaveh.vpn.core.ServerConfig
import app.kaveh.vpn.core.RankingMerge
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.withContext
import java.util.concurrent.TimeUnit

/**
 * One in-process lock for every config-store read-modify-write
 * (UI save queue in MainActivity + this worker). The store's
 * own write is synchronized, but that only serialized the
 * writes themselves: RankingWorker re-read, merged and wrote
 * while a UI save landed in between, and the worker's stale
 * snapshot silently lost the user's just-added configs (and
 * vice versa for ping results). Both writers now hold this
 * lock across read-merge-write and merge by id. A
 * transactional update API inside SecureConfigStore would be
 * the cleaner home; that file is another partition's.
 */
object ConfigStoreLock {
    private val lock = Any()
    fun <T> withLock(block: () -> T): T = synchronized(lock) { block() }
}

/**
 * Merge for a UI save against the currently stored list: the
 * UI list is authoritative for membership (adds/deletes/
 * edits), but a stored copy with a NEWER test timestamp
 * (RankingWorker landed while the UI held a stale snapshot)
 * keeps its test fields instead of being overwritten by the
 * stale ping. Pure, tested.
 */
internal fun mergeStoredTestFields(
        ui: List<ServerConfig>,
        stored: List<ServerConfig>): List<ServerConfig> {
    if (stored.isEmpty() || ui.isEmpty()) return ui
    val byId = stored.associateBy { it.key }
    return ui.map { cfg ->
        val s = byId[cfg.key] ?: return@map cfg
        val storedAt = s.params["last_tested_ms"]
            ?.toLongOrNull() ?: 0L
        val uiAt = cfg.params["last_tested_ms"]
            ?.toLongOrNull() ?: 0L
        if (storedAt <= uiAt) cfg
        else cfg.copy(
            pingMs = s.pingMs,
            alive = s.alive,
            testLevel = s.testLevel,
            params = cfg.params +
                listOfNotNull(
                    s.params["last_tested_ms"]
                        ?.let { "last_tested_ms" to it },
                    s.params["test_error"]
                        ?.let { "test_error" to it })
                    .toMap() -
                if (s.params["test_error"] == null)
                    setOf("test_error") else emptySet())
    }
}

/**
 * Background auto-ranking: every 6 hours, Wi-Fi/unmetered only,
 * battery not low (low-power priority). Re-tests configs with the
 * level-1 handshake test and persists ping results so "best server"
 * is ready without waiting. Never connects a tunnel, never switches
 * a live connection (no auto-failover — Saeid removed it).
 */
class RankingWorker(context: Context, params: WorkerParameters) :
    CoroutineWorker(context, params) {

    override suspend fun doWork(): Result = withContext(Dispatchers.IO) {
        try {
            val configs = SecureConfigStore
                .readConfigs(applicationContext)
            if (configs.isEmpty()) return@withContext Result.success()
            // Cap work per run for battery: test at most 200 configs,
            // previously-responsive ones first. Xray-family configs
            // are skipped: without the core their probe is a plain
            // TCP connect, which must not overwrite a real Xray
            // ping (or erase it with null on failure).
            // L2TP skipped via isFullConnect=false but
            // RealDelay set? No: L2TP IKE gate is cheap;
            // SSTP/OpenConnect ping gates send NO login
            // anymore, so background ranking them cannot
            // lock the account. SOCKS/HTTP/WireGuard ride Xray
            // real-delay in the UI (RealDelay set), so the
            // fallback probe here must not overwrite their
            // real number either.
            fun isConnectedAmnezia(c:
                    app.kaveh.vpn.core.ServerConfig) =
                c.protocol ==
                    app.kaveh.vpn.core.Protocol.AMNEZIAWG &&
                    VpnState.connected &&
                    VpnState.connectedConfigId == c.key
            val toTest = configs
                .filter {
                    !app.kaveh.vpn.core.RealDelay
                        .isRealDelayProtocol(it.protocol) &&
                    !app.kaveh.vpn.core.TestPlan
                        .isFullConnect(it.protocol) &&
                    // Probing the CONNECTED AmneziaWG peer
                    // from a second socket roams the server's
                    // endpoint to the probe and breaks the
                    // live tunnel.
                    !isConnectedAmnezia(it) }
                // Rotation: oldest-tested first (never tested
                // = 0), so the 200/run budget walks the whole
                // list instead of re-testing the same first
                // 200 forever.
                .sortedBy {
                    it.params["last_tested_ms"]?.toLongOrNull()
                        ?: 0L }
                .take(200)
            val sem = kotlinx.coroutines.sync.Semaphore(8)
            val results = toTest.map { cfg ->
                async {
                    sem.acquire()
                    try {
                        // Re-check right before probing: the
                        // user may have connected this Amnezia
                        // peer while the run was in flight.
                        if (isConnectedAmnezia(cfg))
                            cfg.key to (cfg to app.kaveh.vpn
                                .core.HandshakeResult(false,
                                    null, "connected",
                                    infraError = true))
                        else {
                            // Global probe cap shared with UI.
                            app.kaveh.vpn.core.TestPlan
                                .globalTestSemaphore.acquire()
                            try {
                                cfg.key to (cfg to
                                    HandshakeTester.test(
                                        cfg, timeoutMs = 3000))
                            } finally {
                                app.kaveh.vpn.core.TestPlan
                                    .globalTestSemaphore.release()
                            }
                        }
                    } finally { sem.release() }
                }
            }.awaitAll().toMap()
            // Re-read + merge + write atomically under the
            // shared store lock: a UI save landing between
            // the re-read and the write used to be lost
            // wholesale (added configs vanished). Merge ONLY
            // the test fields onto the current config — a
            // stale snapshot copy must not overwrite
            // credentials edited meanwhile.
            ConfigStoreLock.withLock {
                val current = SecureConfigStore
                    .readConfigs(applicationContext)
                // User deleted everything during the run:
                // write nothing, never resurrect the snapshot.
                if (current.isNotEmpty()) {
                    val merged = current.map { cfg ->
                        results[cfg.key]?.let { (snap, r) ->
                            // Bug 32: credentials rotated
                            // mid-run -> stale ping must
                            // not land on the new config.
                            if (RankingMerge
                                    .dialIdentitySame(
                                        snap, cfg))
                                RankingMerge.merge(cfg, r)
                            else cfg } ?: cfg }
                    SecureConfigStore.writeConfigs(
                        applicationContext, merged)
                }
            }
            Result.success()
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            Result.retry()
        }
    }

    companion object {
        private const val WORK_NAME = "kaveh-auto-ranking"

        fun schedule(context: Context, enabled: Boolean) {
            val wm = WorkManager.getInstance(context)
            if (!enabled) {
                wm.cancelUniqueWork(WORK_NAME)
                return
            }
            val constraints = Constraints.Builder()
                .setRequiredNetworkType(NetworkType.UNMETERED)
                .setRequiresBatteryNotLow(true)
                .build()
            val request = PeriodicWorkRequestBuilder<RankingWorker>(
                6, TimeUnit.HOURS)
                .setConstraints(constraints)
                .build()
            wm.enqueueUniquePeriodicWork(
                WORK_NAME, ExistingPeriodicWorkPolicy.KEEP, request)
        }
    }
}
