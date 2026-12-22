package app.kaveh.vpn.service

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.graphics.drawable.Icon
import android.widget.RemoteViews
import app.kaveh.vpn.MainActivity
import app.kaveh.vpn.R

/**
 * Push VPN state to the home-screen widget, QS tile and
 * device-controls entry on every VpnState transition. They
 * used to show stale state until the system re-queried them
 * (widget said "Kaveh" while connected, tile stayed lit
 * after disconnect). Every push is best-effort: a missing
 * widget/tile must never break a connect.
 */
object VpnUiPush {
    fun push(context: Context) {
        val ctx = context.applicationContext
        // Widget: broadcast an update for our provider ids.
        try {
            val manager = AppWidgetManager.getInstance(ctx)
            val ids = manager.getAppWidgetIds(
                ComponentName(ctx, KavehWidgetProvider::class.java))
            if (ids.isNotEmpty()) {
                ctx.sendBroadcast(
                    Intent(ctx, KavehWidgetProvider::class.java)
                        .setAction(
                            AppWidgetManager.ACTION_APPWIDGET_UPDATE)
                        .putExtra(
                            AppWidgetManager.EXTRA_APPWIDGET_IDS,
                            ids))
            }
        } catch (e: Exception) { }
        // QS tile: ask the system to rebind it so
        // onStartListening re-reads VpnState.
        try {
            TileService.requestListeningState(ctx,
                ComponentName(ctx, KavehTileService::class.java))
        } catch (e: Exception) { }
        // Device Controls entry (API 30+).
        try {
            if (android.os.Build.VERSION.SDK_INT >= 30) {
                // requestUpdate is not in the compile SDK
                // stubs here; call it reflectively.
                android.service.controls.ControlsProviderService::class.java
                    .getMethod("requestUpdate",
                        android.content.Context::class.java,
                        ComponentName::class.java)
                    .invoke(null, ctx, ComponentName(ctx,
                        KavehControlsService::class.java))
            }
        } catch (e: Exception) { }
    }

    /** Widget status line for the current phase. Pure. */
    fun widgetStatus(phase: VpnPhase,
                     killSwitchHeld: Boolean): String = when {
        phase == VpnPhase.CONNECTED -> "Connected"
        phase == VpnPhase.CONNECTING -> "Connecting…"
        killSwitchHeld -> "Kill switch"
        else -> "Kaveh"
    }
}

/** Quick Settings tile (Derafsh). Toggles off directly;
 *  connecting needs the app (config choice + VPN permission). */
class KavehTileService : TileService() {
    override fun onStartListening() {
        super.onStartListening()
        qsTile?.apply {
            state = if (VpnState.connected) Tile.STATE_ACTIVE
                else Tile.STATE_INACTIVE
            label = "Kaveh"
            if (android.os.Build.VERSION.SDK_INT >= 29) {
                subtitle = when {
                    VpnState.connected -> "Connected"
                    VpnState.phase == VpnPhase.CONNECTING ->
                        "Connecting…"
                    VpnState.killSwitchHeld -> "Kill switch"
                    else -> "Off"
                }
            }
            icon = Icon.createWithResource(
                this@KavehTileService, R.drawable.ic_tile_derafsh)
            updateTile()
        }
    }

    override fun onClick() {
        super.onClick()
        if (VpnState.connected ||
            VpnState.phase == VpnPhase.CONNECTING ||
            VpnState.killSwitchHeld) {
            // Tile actually toggles off (incl. releasing a
            // held kill-switch blackhole); connecting needs
            // the app. Background-safe start: a plain
            // startService from the tile could throw
            // IllegalStateException on Android 12+.
            OpenVpnEngine.disconnect()
            KavehVpnService.startServiceCompat(this,
                Intent(this, KavehVpnService::class.java)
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
                VpnUiPush.widgetStatus(VpnState.phase,
                    VpnState.killSwitchHeld))
            val intent = Intent(context, MainActivity::class.java)
            val pending = PendingIntent.getActivity(
                context, id, intent, PendingIntent.FLAG_IMMUTABLE)
            views.setOnClickPendingIntent(R.id.widget_emblem, pending)
            manager.updateAppWidget(id, views)
        }
    }
}
