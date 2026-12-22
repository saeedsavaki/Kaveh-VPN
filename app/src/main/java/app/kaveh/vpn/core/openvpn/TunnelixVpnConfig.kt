/*
 * Adapted from Tunnelix 2.3.1 by Wolfix (Wolfix-code/Tunnelix),
 * Copyright (C) 2026 Wolfix.
 *
 * This file is part of Kaveh. It is free software under the
 * GNU General Public License, version 3 or (at your option)
 * any later version. See THIRD_PARTY_NOTICES.md and the
 * bundled GPL-3.0 text for the full licence and attribution.
 *
 * Modifications for Kaveh are marked in the code where the
 * behaviour differs from Tunnelix 2.3.1.
 */

package app.kaveh.vpn.core.openvpn

enum class TunnelixSslVersion(val label: String, val javaNames: List<String>) {
    AUTO("Auto (TLS 1.2 / 1.3)", listOf("TLSv1.3", "TLSv1.2")),
    TLS10("TLS 1.0", listOf("TLSv1")),
    TLS11("TLS 1.1", listOf("TLSv1.1")),
    TLS12("TLS 1.2", listOf("TLSv1.2")),
    TLS13("TLS 1.3", listOf("TLSv1.3"));
}

enum class TunnelixAuthMethod(val label: String) {
    AUTO("Auto (MS-CHAPv2 / PAP / CHAP)"), MSCHAPV2("MS-CHAPv2"), PAP("PAP"), CHAP_MD5("CHAP-MD5")
}

data class TunnelixVpnConfig(
    val host: String,
    val port: Int = 443,
    val username: String = "vpn",
    val password: String = "vpn",
    val sniEnabled: Boolean = false,
    val sniList: List<String> = emptyList(),
    // Secure default: verify the server against the profile CA.
    // The service already passed true explicitly; trust-all is
    // now only reachable by an explicit verifyCert = false.
    val verifyCert: Boolean = true,
    /** Server IP known from the VPN Gate list – used when DNS for [host] fails or is poisoned (e.g. Iranian DNS). */
    val fallbackIp: String = "",
    val sslVersion: TunnelixSslVersion = TunnelixSslVersion.AUTO,
    val authMethod: TunnelixAuthMethod = TunnelixAuthMethod.AUTO,
    val proxyEnabled: Boolean = false,
    val proxyHost: String = "",
    val proxyPort: Int = 8080,
    val proxyUser: String = "",
    val proxyPass: String = "",
    val mru: Int = 1500,
    val mtu: Int = 1500,
    val ipv4: Boolean = true,
    val ipv6: Boolean = false,
    val customDnsEnabled: Boolean = false,
    val dnsServers: List<String> = emptyList(),
    val connectTimeoutMs: Int = 15000,
    /** L2TP/IPsec pre-shared key (VPN Gate: "vpn"). */
    val l2tpPsk: String = "vpn",
    /** Kaveh: one-time code for OpenVPN static-challenge. */
    val otp: String = "",
) {
    /** The list of SNI values to try in order. `null` means "use the server host name". */
    fun sniCandidates(): List<String?> =
        if (sniEnabled && sniList.isNotEmpty()) sniList else listOf(null)
}

interface TunnelixVpnLogger {
    fun log(level: Char, msg: String)
    fun i(m: String) = log('I', m)
    fun w(m: String) = log('W', m)
    fun e(m: String) = log('E', m)
    fun d(m: String) = log('D', m)
}

/** Parses "host:port", "http://host:port/", "[v6]:port", markdown-ish leftovers, etc. */
object TunnelixAddressParser {
    fun parse(input: String, defaultPort: Int = 443): Pair<String, Int>? {
        var s = input.trim().trim('*', '[', ']', '(', ')', '<', '>', '"', '\'', ' ')
        // markdown link "[text](url)" -> take text part
        Regex("^\\[?([^\\]]+)\\]\\(.*\\)$").find(input.trim().trim('*'))?.let { s = it.groupValues[1].trim('*', ' ') }
        s = s.replace(Regex("^[a-zA-Z][a-zA-Z0-9+.-]*://"), "")
        s = s.substringBefore('/').substringBefore('?').substringBefore('#')
        if (s.contains('@')) s = s.substringAfterLast('@')
        if (s.isEmpty()) return null
        if (s.startsWith("[")) { // [ipv6]:port
            val end = s.indexOf(']')
            if (end < 0) return null
            val h = s.substring(1, end)
            val p = s.substring(end + 1).removePrefix(":").toIntOrNull() ?: defaultPort
            return if (p in 1..65535) h to p else null
        }
        val colons = s.count { it == ':' }
        if (colons == 1) {
            val h = s.substringBefore(':'); val p = s.substringAfter(':').toIntOrNull() ?: return null
            if (h.isEmpty() || p !in 1..65535) return null
            return h to p
        }
        return s to defaultPort // hostname, IPv4 or bare IPv6
    }
}
