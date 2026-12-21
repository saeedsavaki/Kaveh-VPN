package app.kaveh.vpn.service

import android.content.Context
import app.kaveh.vpn.core.OpenVpnProfile
import app.kaveh.vpn.core.ServerConfig
import com.tim.basevpn.state.ConnectionState
import com.tim.openvpn.configuration.OpenVPNConfig
import com.tim.openvpn.connection.OpenVPNConnection

/**
 * Real OpenVPN engine (OpenVPN3 native core, io.github.tim06:openvpn
 * 1.1.3). Its own VpnService (com.tim.openvpn.service.OpenVPNService)
 * is declared by the library manifest. NOT live-tested yet — needs a
 * real config on Saeid's phone. State callbacks update VpnState.
 *
 * Generation guard: every connect/disconnect bumps it; callbacks
 * from a superseded connection (e.g. a stale DISCONNECTED arriving
 * after a switch) must not flip the new session's state. Connect
 * sets the CONNECTING phase immediately so the home toggle shows
 * "connecting" and a second tap cancels instead of restarting.
 */
object OpenVpnEngine {
    private var connection: OpenVPNConnection? = null
    @Volatile private var generation = 0

    fun connect(context: Context, config: ServerConfig,
                onState: (String) -> Unit) {
        disconnect()
        val gen = ++generation
        VpnState.clearError()
        VpnState.setConnecting(config.id)
        // The library enum has no AUTH_FAILED state (verified
        // against the AAR: READYFORCONNECT/CONNECTED/CONNECTING/
        // DISCONNECTED/DISCONNECTING/PERMISSION_NOT_GRANTED/IDLE);
        // an auth failure surfaces as DISCONNECTED before ever
        // reaching CONNECTED. Track that so it becomes an error
        // instead of CONNECTING forever / a silent "قطع شد".
        var everConnected = false
        val conn = OpenVPNConnection(context.applicationContext) { state ->
            if (gen != generation) return@OpenVPNConnection
            when (state) {
                ConnectionState.CONNECTED -> {
                    everConnected = true
                    VpnState.setConnected(true, config.id)
                    onState("OpenVPN وصل شد")
                }
                ConnectionState.DISCONNECTED -> {
                    connection = null
                    if (!everConnected) {
                        val msg = "OpenVPN وصل نشد؛ ممکنه نام " +
                            "کاربری یا رمز اشتباه باشه یا سرور " +
                            "اتصال را رد کرده باشه"
                        VpnState.setError(msg)
                        VpnState.setConnected(false)
                        onState(msg)
                    } else {
                        VpnState.setConnected(false)
                        onState("OpenVPN قطع شد")
                    }
                }
                ConnectionState.IDLE -> {
                    // IDLE also fires right at start; only a drop
                    // from CONNECTED counts as disconnected, else
                    // CONNECTING would be cancelled instantly.
                    if (VpnState.phase == VpnPhase.CONNECTED) {
                        connection = null
                        VpnState.setConnected(false)
                        onState("OpenVPN قطع شد")
                    }
                }
                ConnectionState.PERMISSION_NOT_GRANTED -> {
                    connection = null
                    VpnState.setError("اجازه VPN داده نشد")
                    VpnState.setConnected(false)
                    onState("اجازه VPN داده نشد")
                }
                else -> {
                    if (VpnState.phase != VpnPhase.CONNECTED)
                        VpnState.setConnecting(config.id)
                    onState("OpenVPN: $state")
                }
            }
        }
        connection = conn
        val profile = OpenVpnProfile.build(config)
        if (!profile.contains("BEGIN CERTIFICATE")) {
            // OpenVPN cannot start without a CA; say so plainly
            // instead of a cryptic core error. Manual/provider
            // configs need the provider's .ovpn file (with CA).
            // Drop the never-started connection and invalidate
            // its callbacks so a late state change cannot flip
            // the UI back to CONNECTING.
            connection = null
            generation++
            VpnState.setError("OpenVPN وصل نمی‌شه: این کانفیگ " +
                "گواهی CA نداره؛ فایل .ovpn کامل سرویس رو اد کن")
            VpnState.setConnected(false)
            onState("کانفیگ OpenVPN گواهی CA نداره")
            return
        }
        try {
            conn.start(OpenVPNConfig(
                name = config.name, host = config.host, port = config.port,
                type = config.params["transport"] ?: "udp",
                configuration = profile))
        } catch (e: Exception) {
            if (gen == generation) {
                connection = null
                generation++
                VpnState.setError("OpenVPN شروع نشد: " +
                    (e.message ?: e.javaClass.simpleName))
                VpnState.setConnected(false)
                onState("OpenVPN شروع نشد")
            }
        }
    }

    fun disconnect() {
        generation++
        try { connection?.stop() } catch (e: Exception) { }
        connection = null
        // Only clear state we own: an OpenVPN session. If another
        // engine is connecting/connected, leave its phase alone
        // (doStartConnect disconnects us before starting Xray,
        // whose service then sets CONNECTING itself).
        if (VpnState.phase == VpnPhase.CONNECTING ||
            VpnState.phase == VpnPhase.CONNECTED) {
            // Heuristic: clearing here is safe because callers
            // either stop everything or start another engine
            // immediately after, which sets its own phase.
            VpnState.setConnected(false)
        }
    }
}
