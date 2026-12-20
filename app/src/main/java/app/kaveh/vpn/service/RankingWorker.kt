package app.kaveh.vpn.service

import android.content.Context
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import app.kaveh.vpn.core.ConfigStore
import app.kaveh.vpn.core.HandshakeTester
import app.kaveh.vpn.core.TestLevel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.withContext
import java.io.File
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
            val file = File(applicationContext.filesDir, "configs.txt")
            if (!file.exists()) return@withContext Result.success()
            val configs = ConfigStore.deserializeAll(file.readText())
            if (configs.isEmpty()) return@withContext Result.success()
            // Cap work per run for battery: test at most 200 configs,
            // previously-responsive ones first.
            val toTest = configs.sortedByDescending { it.pingMs != null }
                .take(200)
            val tested = toTest.map { cfg ->
                async {
                    val r = HandshakeTester.test(cfg, timeoutMs = 3000)
                    if (r.ok) cfg.copy(pingMs = r.ms,
                        testLevel = TestLevel.HANDSHAKE)
                    else cfg.copy(pingMs = null,
                        testLevel = TestLevel.NONE)
                }
            }.awaitAll()
            val byId = tested.associateBy { it.id }
            val merged = configs.map { byId[it.id] ?: it }
            file.writeText(ConfigStore.serializeAll(merged))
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
