/*
 * Copyright (C) 2026 Saeid (Kaveh VPN)
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */
package app.kaveh.vpn.core.masque

import org.junit.Test

private var passed = 0
private fun check(name: String, cond: Boolean) {
    if (!cond) throw AssertionError("FAIL: $name")
    passed++
    println("ok - $name")
}

class MasqueXrayTest {
    @Test fun masqueXrayChecks() {
    val cfg = MasqueConfig(
        host = "162.159.198.2",
        port = 443,
        privateKeyDerB64 = "MHcCAQEEIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8goAoGCCqGSM49AwEHoUQDQgAEAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4/QA==",
        serverPublicKeyDerB64 = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4/QA==",
        addressV4 = "172.16.0.2/32",
        addressV6 = "2606:4700:110:8a36::2/128",
        vhttp = MasqueVHttp.AUTO,
    )

    val h3 = MasqueXray.outboundJson(cfg, MasqueVHttp.H3)
    check("h3 protocol", h3.contains("\"protocol\":\"masque\""))
    check("h3 network", h3.contains("\"network\":\"masque\""))
    check("h3 security tls", h3.contains("\"security\":\"tls\""))
    check("h3 alpn only h3", h3.contains("\"alpn\":[\"h3\"]"))
    check("h3 no h2 alpn", !h3.contains("\"h2\""))
    check("warp privateKey", h3.contains(
        "\"privateKey\":\"MHcCAQEEIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8goAoGCCqGSM49AwEHoUQDQgAEAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4/QA==\""))
    check("warp publicKey pin", h3.contains(
        "\"publicKey\":\"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4/QA==\""))
    check("warp addresses", h3.contains(
        "\"address\":[\"172.16.0.2/32\"," +
            "\"2606:4700:110:8a36::2/128\"]"))
    check("endpoint", h3.contains(
        "\"address\":\"162.159.198.2\",\"port\":443"))
    check("sni default", h3.contains(
        "\"serverName\":\"www.cloudflare.com\""))
    check("no pin override", !h3.contains("pinnedPeerCertSha256") &&
        !h3.contains("verifyPeerCertByName"))
    check("no mux", !h3.contains("mux"))
    check("no reality", !h3.contains("reality"))

    val h2 = MasqueXray.outboundJson(cfg, MasqueVHttp.H2)
    check("h2 alpn only h2", h2.contains("\"alpn\":[\"h2\"]"))
    check("h2 no h3 alpn", !h2.contains("\"h3\""))

    // AUTO must be resolved before building; never silently pick.
    val autoThrew = try {
        MasqueXray.outboundJson(cfg, MasqueVHttp.AUTO); false
    } catch (e: IllegalArgumentException) { true }
    check("auto leg rejected by builder", autoThrew)

    // disableSni omits serverName entirely.
    val noSni = MasqueXray.outboundJson(
        cfg.copy(disableSni = true), MasqueVHttp.H3)
    check("disableSni omits serverName",
        !noSni.contains("serverName"))

    // vc262: no undocumented "mtu" in outbound settings
    // (core docs/v2rayNG: address/port/remoteDNS only);
    // cfg.mtu shapes the TUN, not this JSON.
    val lowMtu = MasqueXray.outboundJson(
        cfg.copy(mtu = 576), MasqueVHttp.H3)
    check("no mtu field in masque settings",
        !lowMtu.contains("\"mtu\""))

    // Auto policy: h3 first, h2 fallback, learned leg first,
    // explicit modes never fall back.
    val auto = MasqueAutoLeg()
    check("auto order h3,h2", auto.order(MasqueVHttp.AUTO) ==
        listOf(MasqueVHttp.H3, MasqueVHttp.H2))
    check("explicit h3 single", auto.order(MasqueVHttp.H3) ==
        listOf(MasqueVHttp.H3))
    check("explicit h2 single", auto.order(MasqueVHttp.H2) ==
        listOf(MasqueVHttp.H2))
    auto.recordSuccess(MasqueVHttp.H2)
    check("learned h2 first", auto.order(MasqueVHttp.AUTO) ==
        listOf(MasqueVHttp.H2, MasqueVHttp.H3))
    auto.reset()
    check("reset relearns h3 first",
        auto.order(MasqueVHttp.AUTO).first() == MasqueVHttp.H3)

    println("MasqueXrayTest: $passed checks passed")
    }
}
