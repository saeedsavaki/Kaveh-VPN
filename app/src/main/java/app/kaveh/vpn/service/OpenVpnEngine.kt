package app.kaveh.vpn.service

import android.content.Context
import android.content.Intent
import app.kaveh.vpn.core.ServerConfig

/**
 * OpenVPN entry point. The engine itself lives in
 * [KavehVpnService] (lightweight Kotlin engine adapted
 * from Tunnelix 2.3.1, GPL-3.0-or-later; the service
 * establishes the TUN), so the
 * per-app split tunnel applies to OpenVPN like every
 * other engine. This object is only the thin facade the
 * UI / tile / auto-connect call: connect and disconnect
 * are intents to the one VpnService, exactly like the
 * other protocols — no second library service, no second
 * TUN owner, no split-tunnel exception.
 * */
object OpenVpnEngine {

    fun connect(context: Context, config: ServerConfig,
                onState: (String) -> Unit) {
        try {
            val started = KavehVpnService
                .startServiceCompat(context,
                    KavehVpnService.startIntent(
                        context, config))
            if (!started) {
                VpnState.setError(
                    "OpenVPN شروع نشد: سیستم اجازه شروع" +
                        " سرویس در پس‌زمینه نداد")
                VpnState.setConnected(false)
                onState("OpenVPN شروع نشد")
                return
            }
            onState("در حال اتصال OpenVPN…")
        } catch (e: Exception) {
            VpnState.setError("OpenVPN شروع نشد: " +
                (e.message ?: e.javaClass.simpleName))
            VpnState.setConnected(false)
            onState("OpenVPN شروع نشد")
        }
    }

    fun disconnect() {
        // No-op by design: OpenVPN is stopped by the same
        // ACTION_STOP intent every caller already sends to
        // KavehVpnService right after this call (UI, tile,
        // auto-connect). Sending another STOP here would
        // race the ACTION_START that follows when switching
        // from OpenVPN to another protocol.
    }

    /** Explicit stop for callers that do not send ACTION_STOP
     *  themselves. */
    fun stop(context: Context) {
        KavehVpnService.startServiceCompat(context,
            Intent(context, KavehVpnService::class.java)
                .setAction(KavehVpnService.ACTION_STOP))
    }
}
