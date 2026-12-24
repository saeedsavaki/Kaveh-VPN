package app.kaveh.vpn.core

/*
 * Unit tests for Warp.kt (registration, pool, candidates,
 * node builders). Plain check() helpers under one JUnit
 * entry point; fake transport, no network.
 */

import org.junit.Test
import java.io.File
import java.security.SecureRandom
import java.time.Instant
import java.util.Base64
import kotlin.random.Random

private var passed = 0

private fun check(name: String, cond: Boolean) {
    if (!cond) throw AssertionError("FAIL: $name")
    passed++
    println("ok - $name")
}

private fun <T> checkEq(name: String, expected: T, actual: T) {
    if (expected != actual) {
        throw AssertionError(
            "FAIL: $name expected=<$expected> actual=<$actual>")
    }
    passed++
    println("ok - $name")
}

// ---------------------------------------------------------------------
// Fake transport
// ---------------------------------------------------------------------

private class FakeTransport(
    private val script: (
        host: String, method: String, path: String,
        headers: Map<String, String>, body: String,
        split: Boolean,
    ) -> WarpTransportResult,
) : WarpTransport {
    val calls = mutableListOf<String>()

    override fun request(
        host: String, method: String, path: String,
        headers: Map<String, String>, body: String, split: Boolean,
    ): WarpTransportResult {
        calls += "$method $host$path split=$split"
        return script(host, method, path, headers, body, split)
    }
}

private fun http(host: String, split: Boolean, status: Int,
                 body: String) = WarpTransportResult.Http(
    status, body,
    WarpRegAttempt(host, split, emptyList(), "1.2.3.4", status))

private fun netErr(host: String, split: Boolean, stage: WarpStage,
                   tcp: Boolean) = WarpTransportResult.NetError(
    stage, "boom", tcp,
    WarpRegAttempt(
        host, split,
        listOf(WarpStageResult(stage, 5, "boom")), "1.2.3.4"))

private val REG_BODY = """
{"id":"dev-1","token":"tok-1",
 "account":{"id":"acc-1","warp_plus":false},
 "config":{"client_id":"AAEC",
  "peers":[{"public_key":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
    "endpoint":{"v4":"162.159.192.1:2408",
                "host":"engage.cloudflareclient.com:2408"}}],
  "interface":{"addresses":{"v4":"172.16.0.2",
                            "v6":"2606:4700:110:1::2"}}}}
""".trimIndent()

private fun clientWith(t: WarpTransport) = WarpClient(
    transport = t,
    secureRandom = SecureRandom(byteArrayOf(1, 2, 3)),
    clock = { Instant.parse("2026-12-22T19:00:00Z") })

// ---------------------------------------------------------------------

class WarpTest {
    @Test fun warpStagingChecks() {
    testAccountJson()
    testReservedAndHelpers()
    testRegisterWarp()
    testHostFallbackRules()
    testLicense()
    testMasqueEnroll()
    testMasqueKeys()
    testTlsSplit()
    testRelay()
    testPool()
    testCandidates()
    testNodes()
    println("ALL $passed CHECKS PASSED")
    }
}

private fun testAccountJson() {
    val acc = WarpAccount(
        privKey = "priv", peerPub = "peer", clientV4 = "172.16.0.2",
        clientV6 = "2606::2", clientId = "AAEC", accountId = "a",
        deviceId = "d", token = "t",
        endpoint = "162.159.192.1:2408", createdAt = "2026-12-22",
        license = "LIC", warpPlus = true, awg = WarpAwgParams(id = "x.io"))
    checkEq("wg account json roundtrip", acc,
        WarpAccount.fromJson(acc.toJson()))
    check("wg account json snake_case",
        "\"priv_key\"" in acc.toJson() && "\"warp_plus\":true" in acc.toJson())
    checkEq("wg account garbage -> null", null,
        WarpAccount.fromJson("not json"))
    checkEq("wg account missing priv -> null", null,
        WarpAccount.fromJson("""{"peer_pub":"p","client_v4":"1.2.3.4"}"""))
    check("redacted masks secrets",
        "priv" !in acc.redacted().privKey &&
            acc.redacted().peerPub == "peer")

    val mq = MasqueAccount(
        privKeyDer = "pd", serverPubDer = "sd",
        clientV4 = "172.16.0.2", server = "162.159.198.2", port = 443,
        deviceId = "d", token = "t", sni = "www.cloudflare.com",
        idleTimeout = "5m", keepAlive = "30s")
    checkEq("masque account json roundtrip", mq,
        MasqueAccount.fromJson(mq.toJson()))
    check("masque cache has no vhttp", "vhttp" !in mq.toJson())
    checkEq("masque legacy network ignored", mq,
        MasqueAccount.fromJson(
            mq.toJson().dropLast(1) + ""","network":"h2"}"""))
    checkEq("masque garbage -> null", null, MasqueAccount.fromJson("{}"))
}

private fun testReservedAndHelpers() {
    checkEq("reserved base64", listOf(0, 1, 2), parseReserved("AAEC"))
    checkEq("reserved csv", listOf(12, 34, 56), parseReserved("12,34,56"))
    checkEq("reserved bad len", null, parseReserved("AAE="))
    checkEq("reserved empty", null, parseReserved(""))
    checkEq("ensureCidr v4", "172.16.0.2/32", ensureCidr("172.16.0.2"))
    checkEq("ensureCidr v6", "2606::2/128", ensureCidr("2606::2"))
    checkEq("ensureCidr passthrough", "172.16.0.2/32",
        ensureCidr("172.16.0.2/32"))
    checkEq("pem normalize", "QUJD",
        normalizePemKey("-----BEGIN PUBLIC KEY-----\nQU\nJD\n" +
            "-----END PUBLIC KEY-----"))
    checkEq("endpoint :0 strip", "162.159.198.1" to null,
        splitEndpointSuffix("162.159.198.1:0"))
    checkEq("endpoint v6 bracket", "2606::1" to 2408,
        splitEndpointSuffix("[2606::1]:2408"))
    check("valid endpoint host", isValidEndpoint("engage.example.com:2408"))
    check("valid endpoint v6", isValidEndpoint("[2606::1]:443"))
    check("invalid endpoint no port", !isValidEndpoint("example.com"))
    check("invalid endpoint port range", !isValidEndpoint("a.com:70000"))
}

private fun testRegisterWarp() {
    var seenHeaders: Map<String, String> = emptyMap()
    var seenBody = ""
    var enableBody = ""
    val t = FakeTransport { host, method, _, headers, body, split ->
        if (method == "POST") {
            seenHeaders = headers; seenBody = body
        } else enableBody = body
        http(host, split, 200,
            if (method == "PATCH")
                "{\"warp_enabled\":true}" else REG_BODY)
    }
    val res = clientWith(t).registerWarp()
    checkEq("register first host + enable", 2, t.calls.size)
    check("enable patch path",
        t.calls[1].startsWith("PATCH") &&
            "/v0a2158/reg/dev-1" in t.calls[1])
    check("enable patch body",
        "\"warp_enabled\":true" in enableBody)
    check("account warpEnabled", res.account.warpEnabled)
    check("register path v0a2158",
        "/v0a2158/reg" in t.calls[0] &&
            "api.devices.cloudflare.com" in t.calls[0])
    checkEq("cf client version header", "a-7.21-0721",
        seenHeaders["CF-Client-Version"])
    checkEq("user agent header", "okhttp/3.12.1",
        seenHeaders["User-Agent"])
    val body = MiniJson.parseObject(seenBody)!!
    checkEq("reg body model", "PC", body["model"])
    checkEq("reg body type", "Android", body["type"])
    checkEq("reg body tos", "2026-12-22T19:00:00.000Z", body["tos"])
    val pub = Base64.getDecoder().decode(body["key"] as String)
    checkEq("reg key 32 bytes", 32, pub.size)
    checkEq("account peer", "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=", res.account.peerPub)
    checkEq("account v4", "172.16.0.2", res.account.clientV4)
    checkEq("account endpoint from host field",
        "engage.cloudflareclient.com:2408", res.account.endpoint)
    checkEq("account reserved", listOf(0, 1, 2), res.account.reserved())
    check("not bypassed", !res.bypassedRestriction)
    // Private key matches the public key that was sent.
    val priv = Base64.getDecoder().decode(res.account.privKey)
    check("priv/pub pair matches",
        X25519.publicFromPrivate(priv).contentEquals(pub))

    // Bad response: missing config -> WarpException, no node.
    val bad = FakeTransport { host, _, _, _, _, split ->
        http(host, split, 200, """{"id":"d","token":"t"}""")
    }
    val e = runCatching { clientWith(bad).registerWarp() }
        .exceptionOrNull()
    check("bad response throws", e is WarpException)
}

private fun testHostFallbackRules() {
    // Network error on host 1 -> host 2.
    val t1 = FakeTransport { host, _, _, _, _, split ->
        if ("devices" in host) netErr(host, split, WarpStage.TCP, false)
        else http(host, split, 200, REG_BODY)
    }
    clientWith(t1).registerWarp()
    checkEq("tcp fail falls to next host", 3, t1.calls.size)

    // HTTP error is final: no next host.
    val t2 = FakeTransport { host, _, _, _, _, split ->
        http(host, split, 500, "err")
    }
    val e2 = runCatching { clientWith(t2).registerWarp() }
        .exceptionOrNull()
    check("http 500 throws", e2 is WarpException)
    checkEq("http response is final", 1, t2.calls.size)
    check("error hints api version",
        "API version" in (e2?.message ?: ""))

    // TCP ok + TLS fail on both -> split round, same order.
    val t3 = FakeTransport { host, _, _, _, _, split ->
        if (split) http(host, split, 200, REG_BODY)
        else netErr(host, split, WarpStage.TLS, tcp = true)
    }
    val r3 = clientWith(t3).registerWarp()
    checkEq("split round after tls fails", 4, t3.calls.size)
    check("split on first eligible host",
        "devices" in t3.calls[2] && "split=true" in t3.calls[2])
    check("bypassed flag", r3.bypassedRestriction)

    // DNS fail is NOT split-eligible.
    val t4 = FakeTransport { host, _, _, _, _, split ->
        netErr(host, split, WarpStage.DNS, tcp = false)
    }
    val e4 = runCatching { clientWith(t4).registerWarp() }
        .exceptionOrNull()
    check("all dns fail throws", e4 is WarpException)
    checkEq("no split round for dns", 2, t4.calls.size)
    check("attempts carried", (e4 as WarpException).attempts.size == 2)
    check("user message shape",
        e4.attempts[0].userMessage()
            .startsWith("https://api.devices.cloudflare.com — DNS:"))
}

private fun testLicense() {
    // License success on pinned host with bearer.
    var licCall = ""
    var licAuth: String? = null
    val t = FakeTransport { host, method, path, headers, _, split ->
        if (method == "PATCH" && path.endsWith("/account")) {
            licCall = "$method $host$path split=$split"
            licAuth = headers["Authorization"]
            http(host, split, 200, """{"warp_plus":true}""")
        } else if (method == "PATCH") {
            http(host, split, 200, """{"warp_enabled":true}""")
        } else http(host, split, 200, REG_BODY)
    }
    val r = clientWith(t).registerWarp(license = "LIC-KEY")
    check("warp plus bound", r.account.warpPlus)
    checkEq("license kept", "LIC-KEY", r.account.license)
    check("license path", "/v0a2158/reg/dev-1/account" in licCall)
    checkEq("license bearer", "Bearer tok-1", licAuth)

    // License failure keeps free account + license string.
    val t2 = FakeTransport { host, method, _, _, _, split ->
        if (method == "PATCH") http(host, split, 403, "no")
        else http(host, split, 200, REG_BODY)
    }
    val r2 = clientWith(t2).registerWarp(license = "LIC-KEY")
    check("license fail -> free", !r2.account.warpPlus)
    checkEq("license fail keeps string", "LIC-KEY", r2.account.license)

    // account.warp_plus nested form.
    val t3 = FakeTransport { host, method, _, _, _, split ->
        if (method == "PATCH") {
            http(host, split, 200, """{"account":{"warp_plus":true}}""")
        } else http(host, split, 200, REG_BODY)
    }
    check("nested warp_plus",
        clientWith(t3).registerWarp("L").account.warpPlus)
}

private fun testMasqueEnroll() {
    val serverKeys = MasqueKeys.generate(SecureRandom(byteArrayOf(9)))
    val pem = "-----BEGIN PUBLIC KEY-----\n" +
        serverKeys.pubKeyDerB64.chunked(24).joinToString("\n") +
        "\n-----END PUBLIC KEY-----"
    val enrollBody = MiniJson.stringify(mapOf<String, Any?>(
        "config" to mapOf<String, Any?>(
            "peers" to listOf(mapOf<String, Any?>(
                "public_key" to pem,
                "endpoint" to mapOf<String, Any?>(
                    "v4" to "162.159.198.1:0",
                    "ports" to listOf(443)))),
            "interface" to mapOf<String, Any?>(
                "addresses" to mapOf<String, Any?>(
                    "v4" to "172.16.0.2", "v6" to "2606::2")))))
    var patchBody = ""
    val t = FakeTransport { host, method, path, _, body, split ->
        if (method == "PATCH" &&
            "warp_enabled" in body) {
            check("masque enable path",
                path == "/v0a2158/reg/dev-1")
            http(host, split, 200,
                "{\"warp_enabled\":true}")
        } else if (method == "PATCH") {
            patchBody = body
            check("enroll path", path == "/v0a2158/reg/dev-1")
            http(host, split, 200, enrollBody)
        } else {
            // Stage-1 key must be a real X25519 public key:
            // 32 bytes, and not all zero.
            val key = MiniJson.parseObject(body)!!["key"] as String
            val raw = Base64.getDecoder().decode(key)
            check("throwaway key 32b", raw.size == 32 &&
                raw.any { it != 0.toByte() })
            http(host, split, 200, REG_BODY)
        }
    }
    val r = clientWith(t).registerMasque()
    val pb = MiniJson.parseObject(patchBody)!!
    checkEq("enroll key_type", "secp256r1", pb["key_type"])
    checkEq("enroll tunnel_type", "masque", pb["tunnel_type"])
    check("enroll key is spki",
        MasqueKeys.parseServerPublicKey(pb["key"] as String) != null)
    checkEq("server pub pem normalized", serverKeys.pubKeyDerB64,
        r.account.serverPubDer)
    checkEq("server host :0 stripped", "162.159.198.1", r.account.server)
    checkEq("server port from ports[0]", 443, r.account.port)
    checkEq("masque device id", "dev-1", r.account.deviceId)
    check("masque warpEnabled", r.account.warpEnabled)

    // Enroll HTTP failure throws.
    val t2 = FakeTransport { host, method, _, _, _, split ->
        if (method == "PATCH") http(host, split, 401, "no")
        else http(host, split, 200, REG_BODY)
    }
    check("enroll failure throws",
        runCatching { clientWith(t2).registerMasque() }
            .exceptionOrNull() is WarpException)
}

private fun testMasqueKeys() {
    val keys = MasqueKeys.generate(SecureRandom(byteArrayOf(7, 7)))
    val pub = MasqueKeys.parseServerPublicKey(keys.pubKeyDerB64)
    check("spki parses", pub != null)
    checkEq("spki roundtrip", keys.pubKeyDerB64,
        Base64.getEncoder().encodeToString(pub!!.encoded))
    // Manual SPKI assembly equals platform encoding.
    checkEq("manual spki == encoded", keys.pubKeyDerB64,
        Base64.getEncoder().encodeToString(MasqueKeys.spkiDer(pub)))
    val sec1 = Base64.getDecoder().decode(keys.privKeyDerB64)
    check("sec1 sequence tag", sec1[0].toInt() == 0x30)
    // SEC1 contains the 65-byte uncompressed point at the tail.
    val point = MasqueKeys.uncompressedPoint(pub)
    checkEq("point 65 bytes", 65, point.size)
    check("sec1 ends with point",
        sec1.copyOfRange(sec1.size - 65, sec1.size)
            .contentEquals(point))
    // OID prime256v1 present in both.
    val oidBytes = byteArrayOf(
        0x06, 0x08, 0x2a, 0x86.toByte(), 0x48, 0xce.toByte(),
        0x3d, 0x03, 0x01, 0x07)
    fun contains(hay: ByteArray, needle: ByteArray): Boolean =
        (0..hay.size - needle.size).any { i ->
            hay.copyOfRange(i, i + needle.size).contentEquals(needle)
        }
    check("sec1 has prime256v1 oid", contains(sec1, oidBytes))
    check("spki has prime256v1 oid",
        contains(Base64.getDecoder().decode(keys.pubKeyDerB64), oidBytes))
}

private fun clientHelloRecord(sni: String): ByteArray {
    val name = sni.toByteArray(Charsets.US_ASCII)
    val ext = byteArrayOf(0, 0) + // type server_name
        byteArrayOf(0, (name.size + 5).toByte()) +
        byteArrayOf(0, (name.size + 3).toByte()) +
        byteArrayOf(0) +
        byteArrayOf(0, name.size.toByte()) + name
    val body = byteArrayOf(0x01, 0, 0, 0) + // type + len placeholder
        byteArrayOf(0x03, 0x03) + ByteArray(32) { 0x11 } +
        byteArrayOf(0) + // session id len
        byteArrayOf(0, 2, 0x13, 0x01) + // cipher suites
        byteArrayOf(1, 0) + // compression
        byteArrayOf(0, ext.size.toByte()) + ext
    body[1] = ((body.size - 4) shr 16).toByte()
    body[2] = ((body.size - 4) shr 8).toByte()
    body[3] = (body.size - 4).toByte()
    return byteArrayOf(0x16, 0x03, 0x01,
        (body.size shr 8).toByte(), body.size.toByte()) + body
}

private fun testTlsSplit() {
    val record = clientHelloRecord("api.cloudflareclient.com")
    val body = record.copyOfRange(5, record.size)
    val range = TlsRecordSplit.sniRange(body)
    check("sni range found", range != null)
    checkEq("sni text", "api.cloudflareclient.com",
        String(body, range!!.first, range.last - range.first + 1,
            Charsets.US_ASCII))
    val cut = TlsRecordSplit.splitPoint(body)
    check("cut inside sni", cut > range.first && cut <= range.last)
    val (a, b) = TlsRecordSplit.splitRecord(record)!!
    check("both records handshake",
        a[0].toInt() == 0x16 && b[0].toInt() == 0x16)
    val joined = a.copyOfRange(5, a.size) + b.copyOfRange(5, b.size)
    check("split bodies rejoin", joined.contentEquals(body))
    // No SNI -> cut after first byte.
    val noSni = byteArrayOf(0x01) + ByteArray(60) { 0 }
    checkEq("fallback cut", 1, TlsRecordSplit.splitPoint(noSni))
    checkEq("too short", -1,
        TlsRecordSplit.splitPoint(byteArrayOf(0x01)))
    checkEq("non-handshake not split", null,
        TlsRecordSplit.splitRecord(
            byteArrayOf(0x17, 3, 3, 0, 4, 1, 2, 3, 4)))
}

private fun testRelay() {
    // Stream-level relay test. A real loopback-socket test
    // cannot run in the staging sandbox (its TCP policy
    // intercepts loopback connections); on device the relay
    // is plain 127.0.0.1 sockets. The split/write logic
    // under test here is the exact code the relay runs.
    val record = clientHelloRecord("api.devices.cloudflare.com")
    val tail = "PINGTAIL".toByteArray()
    val input = java.io.ByteArrayInputStream(record + tail)
    val out = java.io.ByteArrayOutputStream()
    check("relay first record written",
        TlsRecordSplit.writeSplitFirstRecord(input, out))
    // Remainder passes through untouched (pump loop body).
    out.write(input.readBytes())
    val received = out.toByteArray()
    check("relay sent extra record header",
        received.size == record.size + 5 + tail.size)
    val len1 = ((received[3].toInt() and 0xff) shl 8) or
        (received[4].toInt() and 0xff)
    check("relay first record handshake", received[0].toInt() == 0x16)
    check("relay second record handshake",
        received[5 + len1].toInt() == 0x16)
    val len2 = ((received[5 + len1 + 3].toInt() and 0xff) shl 8) or
        (received[5 + len1 + 4].toInt() and 0xff)
    val joined = received.copyOfRange(5, 5 + len1) +
        received.copyOfRange(10 + len1, 10 + len1 + len2)
    check("relay bodies rejoin",
        joined.contentEquals(record.copyOfRange(5, record.size)))
    checkEq("relay tail untouched", "PINGTAIL",
        String(received.copyOfRange(
            received.size - tail.size, received.size)))
    // Cut lands inside the SNI.
    val body = record.copyOfRange(5, record.size)
    val range = TlsRecordSplit.sniRange(body)!!
    check("relay cut inside sni",
        len1 > range.first && len1 <= range.last)
    // EOF before a full record -> false, nothing written.
    val out2 = java.io.ByteArrayOutputStream()
    check("relay eof false", !TlsRecordSplit.writeSplitFirstRecord(
        java.io.ByteArrayInputStream(byteArrayOf(0x16, 3)), out2))
    checkEq("relay eof writes nothing", 0, out2.size())
}

private fun testPool() {
    val asset = listOf(
        "app/src/main/assets/warp_endpoints.json",
        "src/main/assets/warp_endpoints.json",
        System.getProperty("warp.asset",
            "src/assets/warp_endpoints.json"))
        .map { File(it) }.first { it.exists() }
    val pool = WarpEndpointPool.parse(asset.readText())
    check("asset pool parses", pool != null)
    pool!!
    checkEq("pool api hosts", WarpApi.DEFAULT_HOSTS, pool.apiHosts)
    checkEq("pool wg cidr count", 12, pool.wgV4Cidr.size)
    checkEq("pool wg ports", listOf(2408, 500, 1701, 4500), pool.wgPorts)
    checkEq("pool extra ports count", 50, pool.wgPortsExtra.size)
    checkEq("pool keepalive", 25, pool.wgKeepalive)
    checkEq("pool masque h3 hosts", 4, pool.masqueH3Hosts.size)
    checkEq("pool quick start wg", "162.159.192.1:2408",
        pool.wgQuickStart?.endpoint)
    checkEq("pool quick start masque", "162.159.198.2",
        pool.masqueQuickStart?.host)

    // Regional overlay replaces sni pools, keeps the rest.
    val ru = WarpEndpointPool.parse(asset.readText(), region = "ru")!!
    check("loc.ru sni overlay", "yandex.ru" in ru.wgSniPool)
    checkEq("loc.ru keeps cidr", pool.wgV4Cidr, ru.wgV4Cidr)
    val unknown = WarpEndpointPool.parse(
        asset.readText(), region = "xx")!!
    checkEq("unknown region = root", pool.wgSniPool, unknown.wgSniPool)
    checkEq("garbage pool null", null, WarpEndpointPool.parse("{nope"))

    // randomIpInCidr stays inside, both families.
    val rnd = Random(42)
    repeat(200) {
        val ip = randomIpInCidr("188.114.96.0/22", rnd)
        check("random v4 in cidr", ipInCidr(ip, "188.114.96.0/22"))
    }
    passed -= 199 // count the loop as one check in the summary
    repeat(50) {
        val ip = randomIpInCidr("2606:4700:d0::/64", rnd)
        check("random v6 in cidr", ipInCidr(ip, "2606:4700:d0::/64"))
    }
    passed -= 49
    check("bad cidr throws", runCatching {
        randomIpInCidr("999.0.0.0/24", rnd) }.isFailure)

    // h2 random host never lands on excludes; h3 only known.
    repeat(200) {
        val h = randomMasqueHost(pool, "h2", rnd)!!
        check("h2 host not excluded", h !in pool.masqueH2Exclude)
    }
    passed -= 199
    repeat(50) {
        val h = randomMasqueHost(pool, "h3", rnd)!!
        check("h3 host known", h in pool.masqueH3Hosts)
    }
    passed -= 49
    // v6 endpoint only when allowed.
    repeat(50) {
        val ep = randomWgEndpoint(pool, allowV6 = false, rnd)!!
        check("wg endpoint v4 without allowV6", !ep.startsWith("["))
    }
    passed -= 49

    // Endpoint resolution priority.
    checkEq("user endpoint wins", "1.2.3.4:9",
        resolveWgEndpoint("1.2.3.4:9", true,
            "engage.cloudflareclient.com:2408", pool, false, rnd))
    checkEq("cached endpoint next", "5.6.7.8:2408",
        resolveWgEndpoint(null, false, "5.6.7.8:2408",
            pool, false, rnd))
    checkEq("default endpoint last", WarpApi.DEFAULT_WG_ENDPOINT,
        resolveWgEndpoint(null, false, null, null, false, rnd))
    val obf = resolveWgEndpoint(null, true, null, pool, false, rnd)
    check("obfuscated endpoint random from pool",
        isValidEndpoint(obf) &&
            obf != WarpApi.DEFAULT_WG_ENDPOINT)
}

private fun testCandidates() {
    val pool = WarpEndpointPool.parse(listOf(
        "app/src/main/assets/warp_endpoints.json",
        "src/main/assets/warp_endpoints.json")
        .map { File(it) }.first { it.exists() }
        .readText())!!
    val rnd = Random(1234)

    val awg = autoCandidates(pool, masque = false, random = rnd)
    checkEq("auto awg 10 candidates", 10, awg.size)
    checkEq("auto awg candidate1 endpoint", "162.159.192.1:2408",
        awg[0].endpoint)
    checkEq("auto awg candidate1 domain", "www.microsoft.com",
        awg[0].domain)
    checkEq("auto awg dedupe", 10, awg.map { it.identity }.distinct().size)
    check("auto awg preset",
        awg.all { it.jc == 4 && it.jmin == 40 && it.jmax == 70 &&
            it.masqueradeIp == "quic" && it.masqueradeIb == "chrome" })

    val mq = autoCandidates(pool, masque = true, random = rnd)
    checkEq("auto masque 10 candidates", 10, mq.size)
    checkEq("auto masque candidate1", "162.159.198.2:443", mq[0].endpoint)
    checkEq("auto masque candidate1 sni", "www.microsoft.com", mq[0].domain)
    checkEq("auto masque dedupe", 10,
        mq.map { it.identity }.distinct().size)
    check("auto masque hosts sane", mq.all {
        it.protocol != ScanProtocol.MASQUE_H3 ||
            it.host in pool.masqueH3Hosts })

    // No pool: only candidate 1, hardcoded.
    checkEq("auto no pool single", 1,
        autoCandidates(null, masque = false, random = rnd).size)
    checkEq("auto no pool masque single", 1,
        autoCandidates(null, masque = true, random = rnd).size)

    // Monte-Carlo scan: all protocols appear over a big draw,
    // decoy weighting includes dns/stun, tags shaped right.
    val scan = scanCandidates(
        pool, 300, hasWgAccount = true, hasMasqueAccount = true,
        random = Random(99))
    checkEq("scan count", 300, scan.size)
    check("scan has awg", scan.any { it.protocol == ScanProtocol.AWG })
    check("scan has h3",
        scan.any { it.protocol == ScanProtocol.MASQUE_H3 })
    check("scan has h2",
        scan.any { it.protocol == ScanProtocol.MASQUE_H2 })
    val decoys = scan.filter { it.protocol == ScanProtocol.AWG }
        .map { it.masqueradeIp }.toSet()
    check("scan decoys weighted set",
        decoys.all { it in setOf("quic", "dns", "stun") } &&
            "quic" in decoys)
    check("scan tag awg", scan.first {
        it.protocol == ScanProtocol.AWG }.scanTag
        .startsWith("🔥⛈️ WARP AWG ("))
    check("scan tag masque", scan.first {
        it.protocol == ScanProtocol.MASQUE_H3 }.scanTag
        .startsWith("🔥🎭 WARP MASQUE (h3: "))
    checkEq("scan no accounts empty", 0, scanCandidates(
        pool, 20, hasWgAccount = false, hasMasqueAccount = false,
        random = rnd).size)
}

private fun testNodes() {
    val acc = WarpAccount(
        privKey = Base64.getEncoder()
            .encodeToString(ByteArray(32) { 1 }),
        peerPub = Base64.getEncoder()
            .encodeToString(ByteArray(32) { 2 }),
        clientV4 = "172.16.0.2",
        clientV6 = "2606:4700:110:1::2", clientId = "AAEC")
    val node = warpWgNode(acc, "162.159.192.1:2408")
    checkEq("wg node protocol", Protocol.WIREGUARD, node.protocol)
    checkEq("wg node group", "WARP", node.group)
    check("wg node warp flag", node.isWarpGenerated)
    checkEq("wg node host", "162.159.192.1", node.host)
    checkEq("wg node port", 2408, node.port)
    checkEq("wg node mtu", "1280", node.params["mtu"])
    checkEq("wg node keepalive", "25", node.params["persistentKeepalive"])
    checkEq("wg node address", "172.16.0.2/32,2606:4700:110:1::2/128",
        node.params["address"])
    checkEq("wg node allowed", "0.0.0.0/0,::/0",
        node.params["allowedIPs"])
    // vc262: reserved by DEFAULT — without client_id
    // Cloudflare handshakes but passes no data.
    checkEq("wg node reserved by default", "0,1,2",
        node.params["reserved"])
    checkEq("wg node raw empty", "", node.raw)
    checkEq("wg node name", "🔥☁️ WARP", node.name)

    val withReserved = warpWgNode(
        acc, "162.159.192.1:2408", includeReserved = true)
    checkEq("wg node reserved opt-in", "0,1,2",
        withReserved.params["reserved"])

    val noKeep = warpWgNode(acc, "162.159.192.1:2408", keepalive = 0)
    check("keepalive 0 omitted",
        "persistentKeepalive" !in noKeep.params)

    val awgNode = warpWgNode(
        acc.copy(warpPlus = true), "188.114.96.5:500",
        awg = WarpAwgParams(id = "www.microsoft.com"))
    checkEq("awg node protocol", Protocol.AMNEZIAWG, awgNode.protocol)
    checkEq("awg node name", "🔥⛈️ WARP+ (AWG 1.5)", awgNode.name)
    check("awg param string",
        awgNode.params["amnezia"]!!.contains("Jc = 4") &&
            awgNode.params["amnezia"]!!.contains("S1 = 0") &&
            awgNode.params["amnezia"]!!.contains("H4 = 4"))
    checkEq("awg masquerade ip", "quic", awgNode.params["ip"])
    checkEq("awg masquerade id", "www.microsoft.com",
        awgNode.params["id"])
    checkEq("awg masquerade ib", "chrome", awgNode.params["ib"])
    checkEq("awg node reserved by default", "0,1,2",
        awgNode.params["reserved"])
    check("awg node carries generated I1",
        awgNode.params["amnezia"]!!.contains("I1 = <b 0x"))
    // Deterministic id: same endpoint -> same id (merge in place).
    checkEq("node id deterministic", node.id,
        warpWgNode(acc, "162.159.192.1:2408").id)

    val mqAcc = MasqueAccount(
        privKeyDer = "pd", serverPubDer = "sd",
        clientV4 = "172.16.0.2", clientV6 = "2606::2",
        server = "162.159.198.1", port = 443)
    val mqNode = warpMasqueNode(
        mqAcc, sni = "www.cloudflare.com",
        idleTimeout = "5m", keepAlive = "30s")
    checkEq("masque node group", "WARP", mqNode.group)
    check("masque node warp flag", mqNode.isWarpGenerated)
    checkEq("masque node host default", "162.159.198.1", mqNode.host)
    checkEq("masque node vhttp auto", "auto", mqNode.params["vhttp"])
    checkEq("masque node profile", "cloudflare",
        mqNode.params["profile"])
    checkEq("masque node mtu", "1280", mqNode.params["mtu"])
    checkEq("masque node sni", "www.cloudflare.com",
        mqNode.params["sni"])
    checkEq("masque node idle", "5m", mqNode.params["idle_timeout"])
    checkEq("masque node keepalive", "30s", mqNode.params["keep_alive"])
    checkEq("masque node address", "172.16.0.2/32,2606::2/128",
        mqNode.params["address"])
    checkEq("masque node name", "🔥🎭 WARP (MASQUE)", mqNode.name)
    checkEq("masque node protocol", Protocol.MASQUE,
        mqNode.protocol)
    // Override does not mutate the account.
    val overridden = warpMasqueNode(mqAcc, host = "162.159.199.2",
        port = 8443, sni = "")
    checkEq("masque override host", "162.159.199.2", overridden.host)
    checkEq("masque override port", 8443, overridden.port)
    check("masque empty sni omitted", "sni" !in overridden.params)
    checkEq("account server unchanged", "162.159.198.1", mqAcc.server)

    // Candidate -> node wiring.
    val cand = ScanCandidate(
        ScanProtocol.AWG, "162.159.193.7", 1701, "www.bing.com",
        masqueradeIp = "dns")
    val scanNode = warpNodeForCandidate(cand, acc, mqAcc)!!
    checkEq("scan node group", "WARP GENERATOR", scanNode.group)
    checkEq("scan node tag", "🔥⛈️ WARP AWG (dns www.bing.com)",
        scanNode.name)
    checkEq("scan node decoy", "dns", scanNode.params["ip"])
    check("scan node ib omitted for dns", "ib" !in scanNode.params)
    val mqCand = ScanCandidate(
        ScanProtocol.MASQUE_H2, "162.159.198.9", 443, "www.google.com")
    val mqScanNode = warpNodeForCandidate(mqCand, acc, mqAcc)!!
    checkEq("scan masque vhttp pinned", "h2",
        mqScanNode.params["vhttp"])
    val mqAutoNode = warpNodeForCandidate(
        mqCand, acc, mqAcc, auto = true)!!
    checkEq("auto masque vhttp auto", "auto",
        mqAutoNode.params["vhttp"])
    checkEq("auto node group", "WARP", mqAutoNode.group)
    checkEq("candidate without account null", null,
        warpNodeForCandidate(cand, null, mqAcc))
}
