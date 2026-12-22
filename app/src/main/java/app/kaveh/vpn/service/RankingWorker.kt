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
import app.kaveh.vpn.core.RankingMerge
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.withContext
import java.util.concurrent.TimeUnit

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
            // L2TP/SSTP/OpenConnect skipped too: their test
            // is a full login; background logins every 6h
            // risk lockout. SOCKS/HTTP/WireGuard ride Xray
            // real-delay in the UI (RealDelay set), so the
            // fallback probe here must not overwrite their
            // real number either.
            val toTest = configs
                .filter {
                    !app.kaveh.vpn.core.RealDelay
                        .isRealDelayProtocol(it.protocol) &&
                    !app.kaveh.vpn.core.TestPlan
                        .isFullConnect(it.protocol) }
                .sortedByDescending { it.pingMs != null }
                .take(200)
            val sem = kotlinx.coroutines.sync.Semaphore(8)
            val tested = toTest.map { cfg ->
                async {
                    sem.acquire()
                    try {
                    val r = HandshakeTester.test(cfg, timeoutMs = 3000)
                    RankingMerge.merge(cfg, r)
                    } finally { sem.release() }
                }
            }.awaitAll()
            val byId = tested.associateBy { it.id }
            // Re-read before writing so configs the user deleted or
            // added during the run are not resurrected/lost.
            val current = SecureConfigStore
                .readConfigs(applicationContext)
                .ifEmpty { configs }
            val merged = current.map { byId[it.id] ?: it }
            SecureConfigStore.writeConfigs(applicationContext, merged)
            Result.success()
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
