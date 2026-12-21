package app.kaveh.vpn.service

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.widget.RemoteViews
import app.kaveh.vpn.MainActivity
import app.kaveh.vpn.R

/** Quick Settings tile (Derafsh). Toggles by opening the app for the
 *  VPN permission flow; direct toggle needs a saved config (phase 2). */
class KavehTileService : TileService() {
    override fun onStartListening() {
        super.onStartListening()
        qsTile?.apply {
            state = if (VpnState.connected) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
            label = "Kaveh"
            updateTile()
        }
    }

    override fun onClick() {
        super.onClick()
        if (VpnState.connected ||
            VpnState.phase == VpnPhase.CONNECTING) {
            // Tile actually toggles off; connecting needs the app
            // (config choice + VPN permission flow).
            OpenVpnEngine.disconnect()
            startService(Intent(this, KavehVpnService::class.java)
                .setAction(KavehVpnService.ACTION_STOP))
            qsTile?.apply { state = Tile.STATE_INACTIVE; updateTile() }
            return
        }
        val intent = Intent(this, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        // PendingIntent overload is API 34+; minSdk is 26, calling
        // it unconditionally crashed the tile on older Android.
        if (android.os.Build.VERSION.SDK_INT >= 34) {
            val pending = PendingIntent.getActivity(
                this, 0, intent, PendingIntent.FLAG_IMMUTABLE)
            startActivityAndCollapse(pending)
        } else {
            @Suppress("DEPRECATION")
            startActivityAndCollapse(intent)
        }
    }
}

/** Home-screen widget, resizable 1x1 to 4x2 (mockup: 4 sizes). */
class KavehWidgetProvider : AppWidgetProvider() {
    override fun onUpdate(context: Context, manager: AppWidgetManager,
                          ids: IntArray) {
        for (id in ids) {
            val views = RemoteViews(context.packageName, R.layout.widget_kaveh)
            views.setTextViewText(R.id.widget_status,
                if (VpnState.connected) "Connected" else "Kaveh")
            val intent = Intent(context, MainActivity::class.java)
            val pending = PendingIntent.getActivity(
                context, id, intent, PendingIntent.FLAG_IMMUTABLE)
            views.setOnClickPendingIntent(R.id.widget_emblem, pending)
            manager.updateAppWidget(id, views)
        }
    }
}
