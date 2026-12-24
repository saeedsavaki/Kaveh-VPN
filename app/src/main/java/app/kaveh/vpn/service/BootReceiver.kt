package app.kaveh.vpn.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import androidx.work.CoroutineWorker
import androidx.work.ExistingWorkPolicy
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.OutOfQuotaPolicy
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import app.kaveh.vpn.MainActivity
import app.kaveh.vpn.R
import app.kaveh.vpn.core.AppLog

/** Pure boot decision, tested. */
internal object BootPolicy {
    fun shouldStart(action: String?, autoConnectOn: Boolean):
            Boolean = autoConnectOn &&
        (action == Intent.ACTION_BOOT_COMPLETED ||
            action == "android.intent.action.QUICKBOOT_POWERON" ||
            action == "com.htc.intent.action.QUICKBOOT_POWERON")
}

/**
 * Auto-connect watcher after reboot (Claude 2026-12-24):
 * it used to restart only when the app was opened.
 * Android 12+/14 restricts FGS starts from the
 * background (specialUse included), so: try the direct
 * start, and if the system refuses, enqueue expedited
 * work to retry; if that still cannot start it, post a
 * clear Persian notification instead of silently leaving
 * the switch on with no watcher. A17 test needed: FGS
 * from boot is OEM/Android-version dependent.
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val prefs = context.getSharedPreferences(
            "kaveh", Context.MODE_PRIVATE)
        if (!BootPolicy.shouldStart(intent.action,
                prefs.getBoolean("auto_connect_apps", false)))
            return
        if (AutoConnectService.start(context)) {
            AppLog.add("اتصال خودکار بعد از ریبوت شروع شد")
            return
        }
        AppLog.add("اتصال خودکار از بوت مستقیم شروع نشد؛ " +
            "با WorkManager دوباره تلاش می‌کنم")
        val req = OneTimeWorkRequestBuilder<
            AutoConnectBootWorker>()
            .setExpedited(
                OutOfQuotaPolicy
                    .RUN_AS_NON_EXPEDITED_WORK_REQUEST)
            .build()
        WorkManager.getInstance(context)
            .enqueueUniqueWork("kaveh-autoconnect-boot",
                ExistingWorkPolicy.REPLACE, req)
    }
}

class AutoConnectBootWorker(context: Context,
        params: WorkerParameters) :
        CoroutineWorker(context, params) {
    override suspend fun doWork(): Result {
        val prefs = applicationContext
            .getSharedPreferences("kaveh",
                Context.MODE_PRIVATE)
        if (!prefs.getBoolean("auto_connect_apps", false))
            return Result.success()
        if (AutoConnectService.start(applicationContext)) {
            AppLog.add("اتصال خودکار بعد از ریبوت شروع شد")
            return Result.success()
        }
        // System still refuses FGS from background: say so.
        val text = "اتصال خودکار بعد از ریبوت شروع نشد؛ " +
            "بعد از ریبوت یک بار اپ را باز کن"
        AppLog.add(text)
        try {
            val nm = applicationContext.getSystemService(
                NotificationManager::class.java)
            nm?.createNotificationChannel(NotificationChannel(
                "kaveh_alerts", "Kaveh alerts",
                NotificationManager.IMPORTANCE_HIGH))
            // Id 4: 3 is the service ALERT id (bug 5).
            nm?.notify(4, Notification.Builder(
                applicationContext, "kaveh_alerts")
                .setContentTitle("Kaveh")
                .setContentText(text)
                .setStyle(Notification.BigTextStyle()
                    .bigText(text))
                .setContentIntent(PendingIntent.getActivity(
                    applicationContext, 3,
                    Intent(applicationContext,
                        MainActivity::class.java)
                        .addFlags(
                            Intent.FLAG_ACTIVITY_NEW_TASK or
                                Intent.FLAG_ACTIVITY_CLEAR_TOP),
                    PendingIntent.FLAG_IMMUTABLE))
                .setAutoCancel(true)
                .setSmallIcon(R.drawable.derafsh)
                .build())
        } catch (_: Exception) { }
        return Result.success()
    }
}
