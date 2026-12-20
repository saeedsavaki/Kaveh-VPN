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
 */
object OpenVpnEngine {
    private var connection: OpenVPNConnection? = null

    fun connect(context: Context, config: ServerConfig,
                onState: (String) -> Unit) {
        disconnect()
        val conn = OpenVPNConnection(context.applicationContext) { state ->
            when (state) {
                ConnectionState.CONNECTED -> {
                    VpnState.setConnected(true); onState("OpenVPN وصل شد")
                }
                ConnectionState.DISCONNECTED, ConnectionState.IDLE -> {
                    VpnState.setConnected(false); onState("OpenVPN قطع شد")
                }
                ConnectionState.PERMISSION_NOT_GRANTED ->
                    onState("اجازه VPN داده نشد")
                else -> onState("OpenVPN: $state")
            }
        }
        connection = conn
        val profile = OpenVpnProfile.build(config)
        conn.start(OpenVPNConfig(
            name = config.name, host = config.host, port = config.port,
            type = config.params["transport"] ?: "udp",
            configuration = profile))
    }

    fun disconnect() {
        try { connection?.stop() } catch (e: Exception) { }
        connection = null
    }
}
