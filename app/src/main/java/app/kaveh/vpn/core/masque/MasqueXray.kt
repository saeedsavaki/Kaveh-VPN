/*
 * Copyright (C) 2026 Saeid (Kaveh VPN)
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 */
package app.kaveh.vpn.core.masque

/**
 * HTTP/3 (and HTTP/2) MASQUE/WARP through the Xray core Kaveh
 * already ships (AndroidLibXrayLite v26.12.11, `libv2ray.aar`).
 *
 * Why not a hand-written QUIC stack: the bundled core already
 * contains a native MASQUE CONNECT-IP outbound with a Cloudflare
 * WARP profile — verified 2026-12-22 by inspecting the shipped
 * `libgojni.so` (strings include `masque`, `cloudflareaccess.com`,
 * "listening UDP for MASQUE over HTTP/3", "MASQUE requires
 * \"security\": \"tls\"", "invalid WARP private key") and against
 * the Project X docs (xtls.github.io config/transports/masque and
 * document/level-2/warp). So HTTP/3 costs zero extra engine bytes;
 * this file only builds the outbound JSON the core consumes.
 *
 * HTTP version is selected by `tlsSettings.alpn` exactly as the
 * core documents: ALPN containing `h2` but not `h3` => HTTP/2 over
 * TCP; otherwise HTTP/3 over QUIC (IP packets as QUIC DATAGRAMs).
 * Explicit H3 therefore fails loudly when UDP/QUIC is blocked —
 * it is never silently downgraded to H2. `AUTO` is an app-level
 * policy (see [MasqueAutoLeg]): try H3 first with a short budget,
 * fall back to H2, remember the winning leg for the process
 * lifetime. Ping/test and real connect must both go through
 * [outboundJson] with the same leg so they share one path.
 *
 * WARP profile notes (Project X docs):
 * - With `masqueSettings.warp` set, the core defaults the
 *   CONNECT-IP host to `cloudflareaccess.com` and path to `/`,
 *   and tunnel addresses come from `warp.address` (WARP does not
 *   assign addresses in-tunnel).
 * - `warp.privateKey` is the enrolled ECDSA P-256 key (base64
 *   SEC1 or PKCS#8 DER, or PEM); the core mints a self-signed
 *   client certificate from it for mTLS.
 * - `warp.publicKey` pins the endpoint certificate's SPKI, so
 *   `serverName` (SNI) is free to be the camouflage name from the
 *   node. Never also set `pinnedPeerCertSha256` or
 *   `verifyPeerCertByName`: the core then ignores `publicKey`.
 * - REALITY is unsupported for MASQUE; security is always `tls`.
 * - Mux is unsupported on the MASQUE outbound; do not add it.
 * - H3 QUIC Initial packets are fixed at 1350 bytes in the core,
 *   so a path MTU below that cannot connect over H3 (H2 still can).
 */
object MasqueXray {

    /** Short H3 probe budget for AUTO before falling back to H2. */
    const val AUTO_H3_BUDGET_MS = 3_000L

    /**
     * Build the Xray outbound JSON for one concrete leg.
     * [leg] must be [MasqueVHttp.H3] or [MasqueVHttp.H2];
     * [MasqueVHttp.AUTO] is resolved by [MasqueAutoLeg] first.
     */
    fun outboundJson(
        cfg: MasqueConfig,
        leg: MasqueVHttp,
        tag: String = "warp-masque",
    ): String {
        cfg.validate()
        require(leg != MasqueVHttp.AUTO) {
            "MASQUE: leg باید h3 یا h2 باشد، auto اول حل شود" }
        // The bundled core's masqueSettings has no field
        // for idle timeout, keep-alive, CONNECT-IP path or
        // :authority (checked against the core docs/strings
        // notes at the top of this file: with warp set it
        // defaults host to cloudflareaccess.com and path
        // to "/"). These used to be dropped silently, so a
        // config asking for idle_timeout=60s or a custom
        // path connected with different behaviour than it
        // declared. Accept exactly the values that match
        // what the core will actually do (null = unset,
        // the documented defaults 300s/30s, and the
        // path/authority defaults on either spelling);
        // reject anything else loudly instead of
        // pretending it was applied.
        require(cfg.idleTimeoutSec == null ||
            cfg.idleTimeoutSec == 300) {
            "MASQUE: idle_timeout=${cfg.idleTimeoutSec}s " +
                "پشتیبانی نمی‌شه (هسته فقط پیش‌فرض 300s رو داره)" }
        require(cfg.keepAliveSec == null ||
            cfg.keepAliveSec == 30) {
            "MASQUE: keep_alive=${cfg.keepAliveSec}s " +
                "پشتیبانی نمی‌شه (هسته فقط پیش‌فرض 30s رو داره)" }
        require(cfg.path == MasqueConfig.CONNECT_IP_PATH ||
            cfg.path == "/") {
            "MASQUE: path سفارشی (${cfg.path}) پشتیبانی نمی‌شه" }
        require(cfg.authority ==
            MasqueConfig.DEFAULT_AUTHORITY ||
            cfg.authority == "cloudflareaccess.com") {
            "MASQUE: authority سفارشی (${cfg.authority}) " +
                "پشتیبانی نمی‌شه" }
        val alpn = if (leg == MasqueVHttp.H3) "h3" else "h2"
        val addresses = buildList {
            add(cfg.addressV4.trim())
            cfg.addressV6?.trim()?.takeIf { it.isNotEmpty() }
                ?.let { add(it) }
        }
        val dns = cfg.dns.map { it.trim() }.filter { it.isNotEmpty() }
            .ifEmpty { listOf("1.1.1.1", "2606:4700:4700::1111") }
        // No "mtu" in settings: the core's documented
        // masque outbound settings are address/port/
        // remoteDNS only (Project X docs; v2rayNG emits
        // exactly those). The undocumented field we used
        // to emit was at best ignored; the TUN MTU is
        // where cfg.mtu belongs (XrayConfigBuilder).
        val sni = cfg.effectiveSni()
        return buildString {
            append("{\"tag\":\"").append(esc(tag)).append("\",")
            append("\"protocol\":\"masque\",")
            append("\"settings\":{")
            append("\"address\":\"").append(esc(cfg.host.trim()))
                .append("\",")
            append("\"port\":").append(cfg.port).append(',')
            append("\"remoteDNS\":[")
            append(dns.joinToString(",") { "\"${esc(it)}\"" })
            append("]},")
            append("\"streamSettings\":{")
            // Kaveh's builder convention; the core accepts
            // "network" (docs also show the newer "method").
            append("\"network\":\"masque\",")
            append("\"security\":\"tls\",")
            append("\"masqueSettings\":{\"warp\":{")
            append("\"privateKey\":\"")
                .append(esc(cfg.privateKeyDerB64.trim())).append("\",")
            append("\"publicKey\":\"")
                .append(esc(cfg.serverPublicKeyDerB64.trim()))
                .append("\",")
            append("\"address\":[")
            append(addresses.joinToString(",") { "\"${esc(it)}\"" })
            append("]}},")
            append("\"tlsSettings\":{")
            if (!sni.isNullOrBlank()) {
                append("\"serverName\":\"").append(esc(sni.trim()))
                    .append("\",")
            }
            append("\"alpn\":[\"").append(alpn).append("\"]")
            append("}}}")
        }
    }

    private fun esc(s: String): String = buildString(s.length + 8) {
        for (c in s) when (c) {
            '"' -> append("\\\"")
            '\\' -> append("\\\\")
            '\n' -> append("\\n")
            '\r' -> append("\\r")
            '\t' -> append("\\t")
            else -> if (c.code < 0x20)
                append("\\u%04x".format(c.code)) else append(c)
        }
    }
}

/**
 * App-level `vhttp=auto` policy: H3 first (short budget), H2 as
 * fallback, winning leg remembered for the process lifetime.
 * Explicit H3/H2 never fall back — a blocked QUIC path must show
 * as a failed H3 test, not a fake H3 success over TCP.
 */
class MasqueAutoLeg {
    @Volatile
    private var learned: MasqueVHttp? = null

    /** Legs to try, in order, for [vhttp]. */
    fun order(vhttp: MasqueVHttp): List<MasqueVHttp> = when (vhttp) {
        MasqueVHttp.H3 -> listOf(MasqueVHttp.H3)
        MasqueVHttp.H2 -> listOf(MasqueVHttp.H2)
        MasqueVHttp.AUTO -> when (learned) {
            MasqueVHttp.H2 ->
                listOf(MasqueVHttp.H2, MasqueVHttp.H3)
            else -> listOf(MasqueVHttp.H3, MasqueVHttp.H2)
        }
    }

    fun recordSuccess(leg: MasqueVHttp) {
        if (leg != MasqueVHttp.AUTO) learned = leg
    }

    /** Forget the learned leg (e.g. network changed). */
    fun reset() {
        learned = null
    }

    fun learnedLeg(): MasqueVHttp? = learned
}
