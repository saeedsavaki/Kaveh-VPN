package app.kaveh.vpn.core.openconnect

/**
 * Pure-Kotlin OpenConnect-family engines, written from scratch
 * for Kaveh (replaces native libopenconnect):
 *  - "" / "anyconnect" / "nc": Cisco AnyConnect + ocserv,
 *    CSTP over TLS + hand-written legacy DTLS (opportunistic,
 *    CSTP fallback).
 *  - "gp": Palo Alto GlobalProtect, ESP-in-UDP with TLS
 *    tunnel fallback.
 *  - "pulse": Ivanti/Pulse Connect Secure, IF-T/TLS.
 *  - "f5": F5 BIG-IP APM, PPP/HDLC over TLS.
 * Unknown families are an explicit error, never silently
 * treated as AnyConnect.
 */
object OcEngines {
    fun normalize(protocol: String): String? =
        when (protocol.trim().lowercase()) {
            "", "anyconnect", "nc", "cisco", "ocserv" -> "nc"
            "gp", "globalprotect", "global-protect" -> "gp"
            "pulse", "ivanti", "juniper" -> "pulse"
            "f5", "bigip", "big-ip" -> "f5"
            else -> null
        }

    fun create(protocol: String, host: String, port: Int,
               creds: OcCredentials,
               cb: OcCallbacks): OcEngine =
        when (normalize(protocol)) {
            "nc" -> NcEngine(host, port, creds, cb)
            "gp" -> GpEngine(host, port, creds, cb)
            "pulse" -> PulseEngine(host, port, creds, cb)
            "f5" -> F5Engine(host, port, creds, cb)
            else -> throw OcException(
                "پروتکل OpenConnect تو کانفیگ شناخته نشد: " +
                    protocol)
        }
}
