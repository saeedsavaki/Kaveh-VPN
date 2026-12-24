package app.kaveh.vpn.core.wg

import app.kaveh.vpn.core.Protocol
import org.junit.Test
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Unit tests for WarpMasquerade. Plain hard checks under
 * one JUnit entry point.
 *
 * The QUIC checks are independent of the generator: the test
 * parses the wire packet, removes header protection and
 * decrypts the AEAD payload itself, and pins the Initial key
 * derivation to the RFC 9001 Appendix A.1 vector.
 */

private var checks = 0

private fun check(cond: Boolean, what: String) {
    checks++
    if (!cond) throw AssertionError("FAIL: $what")
}

private fun checkThrows(what: String, block: () -> Unit) {
    checks++
    try {
        block()
    } catch (e: IllegalArgumentException) {
        return
    }
    throw AssertionError("FAIL (no throw): $what")
}

private fun ByteArray.hex(): String =
    joinToString("") { "%02x".format(it.toInt() and 0xff) }

private fun hexBytes(hex: String): ByteArray =
    ByteArray(hex.length / 2) {
        hex.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

/** Render a CPS template the way AwgParams.renderCps does. */
private fun renderCps(template: String, random: SecureRandom): ByteArray {
    val out = java.io.ByteArrayOutputStream()
    var i = 0
    while (i < template.length) {
        check(template[i] == '<', "CPS literal outside tag at $i")
        val end = template.indexOf('>', i)
        check(end > i, "CPS unclosed tag")
        val tag = template.substring(i + 1, end).trim()
        i = end + 1
        when {
            tag.startsWith("b ") -> out.write(
                hexBytes(tag.substring(2).trim().removePrefix("0x")))
            tag.startsWith("rc ") -> repeat(
                tag.substring(3).trim().toInt()) {
                out.write('a'.code + random.nextInt(26)) }
            tag.startsWith("rd ") -> repeat(
                tag.substring(3).trim().toInt()) {
                out.write('0'.code + random.nextInt(10)) }
            tag.startsWith("r ") -> out.write(ByteArray(
                tag.substring(2).trim().toInt())
                .also { random.nextBytes(it) })
            else -> throw AssertionError("unknown CPS tag: $tag")
        }
    }
    return out.toByteArray()
}

/** Parse + unprotect + decrypt a QUIC Initial; returns the
 *  plaintext (CRYPTO frame + padding). */
private fun decryptQuicInitial(pkt: ByteArray): ByteArray {
    check(pkt.size >= 1200, "QUIC Initial at least 1200 bytes")
    check(pkt[0].toInt() and 0xc0 == 0xc0, "long header + fixed bit")
    check(pkt.copyOfRange(1, 5).contentEquals(
        byteArrayOf(0, 0, 0, 1)), "QUIC v1")
    var pos = 5
    val dcidLen = pkt[pos++].toInt() and 0xff
    val dcid = pkt.copyOfRange(pos, pos + dcidLen); pos += dcidLen
    val scidLen = pkt[pos++].toInt() and 0xff
    pos += scidLen
    check(pkt[pos].toInt() == 0, "token length 0"); pos++
    // Length varint (2-byte form from the generator).
    val length = ((pkt[pos].toInt() and 0x3f) shl 8) or
        (pkt[pos + 1].toInt() and 0xff)
    pos += 2
    val pnOffset = pos
    val keys = WarpMasquerade.initialKeys(dcid)
    // Header protection removal.
    val sample = pkt.copyOfRange(pnOffset + 4, pnOffset + 20)
    val hp = Cipher.getInstance("AES/ECB/NoPadding")
    hp.init(Cipher.ENCRYPT_MODE, SecretKeySpec(keys.hp, "AES"))
    val mask = hp.doFinal(sample)
    val header = pkt.copyOf(pnOffset + 4)
    header[0] = (header[0].toInt() xor
        (mask[0].toInt() and 0x0f)).toByte()
    val pnLen = (header[0].toInt() and 0x03) + 1
    check(pnLen == 4, "packet number length 4")
    for (i in 0 until pnLen)
        header[pnOffset + i] = (header[pnOffset + i].toInt() xor
            mask[1 + i].toInt()).toByte()
    check(header.copyOfRange(pnOffset, pnOffset + pnLen)
        .all { it.toInt() == 0 }, "packet number 0")
    check(length == pnLen + (pkt.size - pnOffset - pnLen),
        "length field covers pn + ciphertext")
    val nonce = keys.iv.copyOf()
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.DECRYPT_MODE,
        SecretKeySpec(keys.key, "AES"),
        GCMParameterSpec(128, nonce))
    cipher.updateAAD(header)
    return cipher.doFinal(
        pkt.copyOfRange(pnOffset + pnLen, pkt.size))
}

private fun testQuic() {
    // RFC 9001 Appendix A.1 known-answer vector.
    val keys = WarpMasquerade.initialKeys(
        hexBytes("8394c8f03e515708"))
    check(keys.key.hex() == "1f369613dd76d5467730efcbe3b1a22d",
        "RFC9001 client key")
    check(keys.iv.hex() == "fa044b2f42a3fd3b46fb255c",
        "RFC9001 client iv")
    check(keys.hp.hex() == "9f50449e04a0e810283a1e9933adedd2",
        "RFC9001 client hp")

    val random = SecureRandom()
    for (profile in BrowserProfile.entries) {
        val params = WarpMasqueradeParams(
            ip = MasqueradeProtocol.QUIC,
            id = "www.microsoft.com", ib = profile)
        val pkt = WarpMasquerade.buildI1Packet(params, random)
        check(pkt.size == 1200, "$profile Initial exactly 1200")
        val plain = decryptQuicInitial(pkt)
        check(plain[0].toInt() == 0x06, "$profile CRYPTO frame")
        check(plain[1].toInt() == 0, "$profile CRYPTO offset 0")
        val cryptoLen = ((plain[2].toInt() and 0x3f) shl 8) or
            (plain[3].toInt() and 0xff)
        val hello = plain.copyOfRange(4, 4 + cryptoLen)
        check(hello[0].toInt() == 1, "$profile ClientHello type")
        val helloLen = ((hello[1].toInt() and 0xff) shl 16) or
            ((hello[2].toInt() and 0xff) shl 8) or
            (hello[3].toInt() and 0xff)
        check(helloLen == hello.size - 4,
            "$profile ClientHello length")
        val helloText = String(hello, Charsets.ISO_8859_1)
        check("www.microsoft.com" in helloText,
            "$profile SNI on the wire")
        check("\u0002h3" in helloText, "$profile ALPN h3")
        check(plain.copyOfRange(4 + cryptoLen, plain.size)
            .all { it.toInt() == 0 }, "$profile padding zeros")
        // CPS form renders back to a same-size valid packet.
        val cps = WarpMasquerade.buildI1(params, random)
        check(',' !in cps && ';' !in cps, "$profile CPS separators")
        val rendered = renderCps(cps, random)
        check(rendered.size == 1200, "$profile CPS render size")
        decryptQuicInitial(rendered)
    }
    // Fresh generation differs (new DCID/random/key shares).
    val a = WarpMasquerade.buildI1Packet(WarpMasqueradeParams(), random)
    val b = WarpMasquerade.buildI1Packet(WarpMasqueradeParams(), random)
    check(!a.contentEquals(b), "QUIC decoys differ per generation")
    // Blank domain falls back to the spec default.
    val plain = decryptQuicInitial(WarpMasquerade.buildI1Packet(
        WarpMasqueradeParams(id = ""), random))
    check("www.google.com" in String(plain, Charsets.ISO_8859_1),
        "default SNI www.google.com")
}

private fun testDns() {
    val random = SecureRandom()
    val params = WarpMasqueradeParams(
        ip = MasqueradeProtocol.DNS, id = "www.bing.com")
    val cps = WarpMasquerade.buildI1(params, random)
    check(cps.startsWith("<r 2>"), "DNS txid is a random tag")
    val pkt = renderCps(cps, random)
    check(pkt[2].toInt() == 0x01 && pkt[3].toInt() == 0x00,
        "DNS RD query flags")
    check(pkt[5].toInt() == 1 && pkt[11].toInt() == 1,
        "DNS QDCOUNT=1 ARCOUNT=1 (OPT)")
    // QNAME labels.
    var pos = 12
    val labels = mutableListOf<String>()
    while (pkt[pos].toInt() != 0) {
        val len = pkt[pos].toInt() and 0xff
        labels += String(pkt, pos + 1, len, Charsets.US_ASCII)
        pos += 1 + len
    }
    check(labels.joinToString(".") == "www.bing.com", "DNS QNAME")
    pos++
    check(pkt[pos + 1].toInt() == 1 && pkt[pos + 3].toInt() == 1,
        "DNS QTYPE A QCLASS IN")
    // OPT record tail: root, type 41, udp 1232.
    val opt = pkt.copyOfRange(pos + 4, pkt.size)
    check(opt.size == 11 && opt[0].toInt() == 0 &&
        opt[2].toInt() == 41, "DNS EDNS0 OPT")
}

private fun testStun() {
    val random = SecureRandom()
    val params = WarpMasqueradeParams(
        ip = MasqueradeProtocol.STUN, id = "ignored.example.com")
    check(params.effectiveDomain == "", "STUN domain not on wire")
    val cps = WarpMasquerade.buildI1(params, random)
    check("<r 12>" in cps, "STUN transaction id random tag")
    val pkt = renderCps(cps, random)
    check(pkt[0].toInt() == 0 && pkt[1].toInt() == 1,
        "STUN Binding Request type")
    val length = ((pkt[2].toInt() and 0xff) shl 8) or
        (pkt[3].toInt() and 0xff)
    check(length == pkt.size - 20, "STUN length field")
    check(pkt.copyOfRange(4, 8).hex() == "2112a442",
        "STUN magic cookie")
    check("ignored" !in String(pkt, Charsets.ISO_8859_1),
        "STUN carries no domain")
}

private fun testSip() {
    val random = SecureRandom()
    val params = WarpMasqueradeParams(
        ip = MasqueradeProtocol.SIP, id = "sip.example.org")
    val cps = WarpMasquerade.buildI1(params, random)
    check("<rc " in cps && "<rd " in cps,
        "SIP branch/call-id/session random tags")
    val pkt = renderCps(cps, random)
    val text = String(pkt, Charsets.US_ASCII)
    check(text.startsWith("INVITE sip:1002@sip.example.org SIP/2.0\r\n"),
        "SIP request line")
    check("branch=z9hG4bK" in text, "SIP Via branch")
    check("CSeq: 1 INVITE" in text, "SIP CSeq")
    val declared = Regex("Content-Length: (\\d+)")
        .find(text)!!.groupValues[1].toInt()
    val body = text.substringAfter("\r\n\r\n")
    check(declared == body.length,
        "SIP Content-Length matches SDP body ($declared vs ${body.length})")
    check(body.startsWith("v=0\r\no=- "), "SDP body")
    // Re-render keeps Content-Length correct.
    val again = String(renderCps(cps, random), Charsets.US_ASCII)
    check(Regex("Content-Length: (\\d+)").find(again)!!
        .groupValues[1].toInt() ==
        again.substringAfter("\r\n\r\n").length,
        "SIP Content-Length stable across renders")
}

private fun testReservedAndParams() {
    val clientId = Base64.getEncoder()
        .encodeToString(byteArrayOf(12, 34, 56))
    check(WarpMasquerade.parseReserved(clientId) == "12,34,56",
        "reserved from base64 client_id")
    check(WarpMasquerade.parseReserved("12,34,56") == "12,34,56",
        "reserved decimal passthrough")
    check(WarpMasquerade.parseReserved("[12, 34, 56]") == "12,34,56",
        "reserved bracket form")
    check(WarpMasquerade.parseReserved("") == null, "reserved blank")
    check(WarpMasquerade.parseReserved(null) == null, "reserved null")
    checkThrows("reserved 2 bytes") {
        WarpMasquerade.parseReserved(
            Base64.getEncoder().encodeToString(byteArrayOf(1, 2))) }
    checkThrows("reserved garbage") {
        WarpMasquerade.parseReserved("!!not-base64!!") }
    checkThrows("jc too large") {
        WarpMasquerade.buildI1(WarpMasqueradeParams(jc = 129)) }
    checkThrows("jmax below jmin") {
        WarpMasquerade.buildI1(
            WarpMasqueradeParams(jmin = 70, jmax = 40)) }
    checkThrows("bad domain") {
        WarpMasquerade.buildI1(
            WarpMasqueradeParams(id = "not a domain")) }
    check(WarpMasqueradeParams(id = "WWW.Google.COM.")
        .effectiveDomain == "www.google.com", "domain normalized")
    check(MasqueradeProtocol.parse("DNS") ==
        MasqueradeProtocol.DNS, "ip parse")
    check(MasqueradeProtocol.parse("bogus") ==
        MasqueradeProtocol.QUIC, "ip parse fallback quic")
    check(BrowserProfile.parse("firefox") ==
        BrowserProfile.FIREFOX, "ib parse")
}

private fun testNode() {
    val random = SecureRandom()
    val priv = Base64.getEncoder()
        .encodeToString(ByteArray(32) { 1 })
    val pub = Base64.getEncoder()
        .encodeToString(ByteArray(32) { 2 })
    val clientId = Base64.getEncoder()
        .encodeToString(byteArrayOf(12, 34, 56))

    val node = WarpMasquerade.buildAwgWarpNode(
        privateKey = priv, peerPublicKey = pub,
        addressV4 = "172.16.0.2",
        addressV6 = "2606:4700:110:abcd::2",
        endpointHost = "162.159.192.1", endpointPort = 2408,
        reservedClientId = clientId,
        random = random)
    check(node.protocol == Protocol.AMNEZIAWG, "node protocol")
    check(node.group == "WARP" && node.isWarpGenerated,
        "node group/flag")
    check(node.name == "🔥⛈️ WARP (AWG 1.5)", "node name")
    check(node.raw.isEmpty(), "node raw empty")
    check(node.params["address"] ==
        "172.16.0.2/32,2606:4700:110:abcd::2/128", "node address")
    check(node.params["allowedIPs"] == "0.0.0.0/0,::/0",
        "node allowedIPs")
    check(node.params["mtu"] == "1280", "node mtu")
    check(node.params["persistentKeepalive"] == "25",
        "node keepalive")
    check(node.params["reserved"] == "12,34,56",
        "reserved written by default (vc262)")
    check(node.params["masqueradeIp"] == "quic" &&
        node.params["masqueradeId"] == "www.google.com" &&
        node.params["masqueradeIb"] == "chrome",
        "masquerade source kept for re-roll")

    // The amnezia string must parse the way AwgParams reads it:
    // values end at ',' or ';'.
    val amnezia = node.params["amnezia"]!!
    fun rawValue(key: String): String? =
        Regex("(?i)(?:^|[;,])\\s*$key\\s*=\\s*([^;,]+)")
            .find(amnezia)?.groupValues?.get(1)?.trim()
    check(rawValue("Jc") == "4" && rawValue("Jmin") == "40" &&
        rawValue("Jmax") == "70", "preset jc/jmin/jmax")
    check(rawValue("S1") == "0" && rawValue("S2") == "0" &&
        rawValue("S3") == "0" && rawValue("S4") == "0",
        "preset s1..s4 = 0")
    check(rawValue("H1") == "1" && rawValue("H2") == "2" &&
        rawValue("H3") == "3" && rawValue("H4") == "4",
        "preset h1..h4 = 1..4")
    val i1 = rawValue("I1")!!
    check(renderCps(i1, random).size == 1200,
        "node I1 renders to QUIC Initial")

    // Opt-in reserved.
    val withReserved = WarpMasquerade.buildAwgWarpNode(
        privateKey = priv, peerPublicKey = pub,
        addressV4 = "172.16.0.2/32",
        endpointHost = "162.159.192.1", endpointPort = 500,
        reservedClientId = clientId, includeReserved = true,
        warpPlus = true, random = random)
    check(withReserved.params["reserved"] == "12,34,56",
        "reserved written on opt-in")
    check(withReserved.name == "🔥⛈️ WARP+ (AWG 1.5)",
        "WARP+ node name")
    checkThrows("includeReserved without client_id") {
        WarpMasquerade.buildAwgWarpNode(
            privateKey = priv, peerPublicKey = pub,
            addressV4 = "172.16.0.2",
            endpointHost = "162.159.192.1", endpointPort = 2408,
            includeReserved = true) }

    // STUN node: no domain, no browser profile stored.
    val stunNode = WarpMasquerade.buildAwgWarpNode(
        privateKey = priv, peerPublicKey = pub,
        addressV4 = "172.16.0.2",
        endpointHost = "188.114.96.1", endpointPort = 4500,
        masquerade = WarpMasqueradeParams(
            ip = MasqueradeProtocol.STUN, id = "www.google.com"),
        reservedClientId = clientId,
        random = random)
    check("masqueradeId" !in stunNode.params &&
        "masqueradeIb" !in stunNode.params,
        "stun node stores no id/ib")

    checkThrows("bad private key") {
        WarpMasquerade.buildAwgWarpNode(
            privateKey = "AAAA", peerPublicKey = pub,
            addressV4 = "172.16.0.2",
            endpointHost = "162.159.192.1", endpointPort = 2408) }
    checkThrows("bad port") {
        WarpMasquerade.buildAwgWarpNode(
            privateKey = priv, peerPublicKey = pub,
            addressV4 = "172.16.0.2",
            endpointHost = "162.159.192.1", endpointPort = 0) }
    checkThrows("bad address") {
        WarpMasquerade.buildAwgWarpNode(
            privateKey = priv, peerPublicKey = pub,
            addressV4 = "999.1.1.1",
            endpointHost = "162.159.192.1", endpointPort = 2408) }
}

/** vc372 (Claude patch): the secp256r1 key_share decoy must
 *  be a real curve point, not random bytes. */
private fun testP256Point() {
    val p = java.math.BigInteger(
        "ffffffff00000001000000000000000000000000" +
            "ffffffffffffffffffffffff", 16)
    val b = java.math.BigInteger(
        "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0" +
            "cc53b0f63bce3c3e27d2604b", 16)
    fun onCurve(point: ByteArray): Boolean {
        if (point.size != 65 || point[0].toInt() != 4)
            return false
        val x = java.math.BigInteger(
            1, point.copyOfRange(1, 33))
        val y = java.math.BigInteger(
            1, point.copyOfRange(33, 65))
        if (x >= p || y >= p) return false
        // y^2 = x^3 - 3x + b (mod p)
        val lhs = y.multiply(y).mod(p)
        val rhs = x.multiply(x).multiply(x)
            .subtract(x.multiply(java.math.BigInteger.valueOf(3)))
            .add(b).mod(p)
        return lhs == rhs
    }
    // 100 points: covers the 33-byte sign-byte case (~half of
    // coordinates) and short coordinates statistically.
    repeat(100) {
        val point = WarpMasquerade.p256Point()
        check(point.size == 65, "p256 point 65 bytes")
        check(onCurve(point), "p256 point on curve")
    }
    // On the wire: Chrome/Firefox ClientHellos carry group
    // 0x0017 with a 65-byte share; that share must be on-curve.
    val random = SecureRandom()
    for (profile in listOf(
        BrowserProfile.CHROME, BrowserProfile.FIREFOX)) {
        val pkt = WarpMasquerade.buildI1Packet(
            WarpMasqueradeParams(
                ip = MasqueradeProtocol.QUIC, ib = profile),
            random)
        val plain = decryptQuicInitial(pkt)
        var found = false
        for (i in 0 until plain.size - 70) {
            if (plain[i].toInt() == 0 &&
                plain[i + 1].toInt() == 0x17 &&
                plain[i + 2].toInt() == 0 &&
                plain[i + 3].toInt() == 65 &&
                onCurve(plain.copyOfRange(i + 4, i + 69))) {
                found = true; break
            }
        }
        check(found, "$profile wire p256 share on curve")
    }
}

class WarpMasqueradeTest {
    @Test fun masqueradeChecks() {
        testP256Point()
        testQuic()
        testDns()
        testStun()
        testSip()
        testReservedAndParams()
        testNode()
        println("WarpMasqueradeTest: all $checks checks passed")
    }
}
