package app.kaveh.vpn.core.wg

/*
 * WARP Amnezia masquerade for Kaveh. Behavioural
 * specification derived from the LxBox app (Leadaxe,
 * commit 4217d478decc76df5551b7fc1236ee0848f0f0c8),
 * licensed under the GNU General Public License v3.0.
 * Independent Kotlin implementation from that
 * specification; distributed under GPL-3.0, same as
 * the rest of Kaveh. See THIRD_PARTY_NOTICES.md.
 */

import app.kaveh.vpn.core.Protocol
import app.kaveh.vpn.core.ServerConfig
import java.io.ByteArrayOutputStream
import java.net.IDN
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Amnezia masquerade for a WARP WireGuard node.
 *
 * Reference behaviour: lxbox-warp-spec.md section 2.4. The app
 * side only carries masquerade keys ip/id/ib (WireSock style);
 * the core turns them into the CPS signature packet I1. Kaveh's
 * own AmneziaWG engine already accepts an explicit I1 (AwgParams
 * iPackets, rendered by renderCps and sent before the junk train
 * in AmneziaWgClient.sendHandshakeLocked), so this file is that
 * missing core step: ip/id/ib -> CPS I1, plus the WARP preset
 * and the AWG-WARP ServerConfig builder.
 *
 * Preset invariant (do not break): S1=S2=S3=S4=0 and
 * H1..H4=1,2,3,4, so initiation/response/transport packets are
 * bit-for-bit plain WireGuard and Cloudflare accepts them. The
 * only obfuscation on the wire is the I1 decoy packet and the
 * Jc junk train before the handshake.
 *
 * I1 is generated once per node creation and stored as a CPS
 * template in params["amnezia"]. For dns/stun/sip the template
 * keeps <r>/<rc>/<rd> tags so ids still change on every
 * handshake; a QUIC Initial is AEAD-protected, so its bytes are
 * necessarily baked (a fresh node re-roll makes a fresh one).
 * The decoy is dropped by the WARP endpoint; it exists for DPI
 * classification only and carries no secret.
 */

/** Masquerade decoy protocol, spec key `ip`. */
enum class MasqueradeProtocol(val wireName: String) {
    QUIC("quic"), DNS("dns"), STUN("stun"), SIP("sip");

    companion object {
        fun parse(raw: String?): MasqueradeProtocol =
            entries.firstOrNull {
                it.wireName.equals(raw?.trim(), ignoreCase = true)
            } ?: QUIC
    }
}

/** Browser fingerprint for the QUIC ClientHello, spec key `ib`.
 *  Only meaningful with ip=quic. */
enum class BrowserProfile(val wireName: String) {
    CHROME("chrome"), FIREFOX("firefox"), CURL("curl");

    companion object {
        fun parse(raw: String?): BrowserProfile =
            entries.firstOrNull {
                it.wireName.equals(raw?.trim(), ignoreCase = true)
            } ?: CHROME
    }
}

/**
 * Masquerade parameters as the wizard/scan layer carries them.
 * Defaults are the section 2.4 preset. [id] is the decoy domain:
 * blank means [DEFAULT_DOMAIN] (except stun, where the domain
 * never goes on the wire and is not stored). [ib] only applies
 * to quic.
 */
data class WarpMasqueradeParams(
    val ip: MasqueradeProtocol = MasqueradeProtocol.QUIC,
    val id: String = "",
    val ib: BrowserProfile = BrowserProfile.CHROME,
    val jc: Int = 4,
    val jmin: Int = 40,
    val jmax: Int = 70,
) {
    /** Domain that actually goes on the wire ("" for stun). */
    val effectiveDomain: String
        get() = if (ip == MasqueradeProtocol.STUN) ""
            else normalizeDomain(id)

    fun validate() {
        // Same bounds AwgParams enforces on the engine side, so
        // a node built here can never be refused at connect.
        require(jc in 0..128) { "Jc باید بین ۰ تا ۱۲۸ باشه" }
        require(jmin in 0..1280) { "Jmin باید بین ۰ تا ۱۲۸۰ باشه" }
        require(jmax in 0..1280) { "Jmax باید بین ۰ تا ۱۲۸۰ باشه" }
        require(jc == 0 || jmax >= jmin) {
            "Jmax نباید از Jmin کمتر باشه" }
        require(jc == 0 || jmax > 0) {
            "با Jc، مقدار Jmax باید بیشتر از صفر باشه" }
        // Force domain validation now, not at first handshake.
        effectiveDomain
    }

    companion object {
        const val DEFAULT_DOMAIN = "www.google.com"

        /** Lowercase ASCII domain, or the default when blank.
         *  Throws on anything that is not a plain host name:
         *  the value lands in SNI/QNAME/SIP headers verbatim. */
        fun normalizeDomain(raw: String?): String {
            val trimmed = raw?.trim()?.trimEnd('.').orEmpty()
            if (trimmed.isEmpty()) return DEFAULT_DOMAIN
            val ascii = try {
                IDN.toASCII(trimmed)
            } catch (e: Exception) {
                throw IllegalArgumentException(
                    "دامنه فریب معتبر نیست: $raw")
            }.lowercase()
            val labels = ascii.split('.')
            require(ascii.length <= 253 && labels.size >= 2 &&
                labels.all { label ->
                    label.length in 1..63 &&
                        label.all { it.isLetterOrDigit() || it == '-' } &&
                        !label.startsWith('-') &&
                        !label.endsWith('-')
                }) { "دامنه فریب معتبر نیست: $raw" }
            return ascii
        }
    }
}

object WarpMasquerade {

    // ---------- CPS generation ----------

    /** One piece of a decoy packet: baked bytes, or a CPS
     *  random tag the engine re-rolls on every handshake. */
    private sealed interface Segment {
        class Literal(val bytes: ByteArray) : Segment
        class RandomBytes(val count: Int) : Segment
        class RandomLetters(val count: Int) : Segment
        class RandomDigits(val count: Int) : Segment
    }

    /**
     * CPS template for I1, in the exact tag grammar AwgParams
     * accepts (<b 0x..>, <r n>, <rc n>, <rd n>). No literal text
     * outside tags, and no ',' or ';' anywhere, so the template
     * survives params["amnezia"] parsing (values there end at
     * the first ',' or ';').
     */
    fun buildI1(
        params: WarpMasqueradeParams = WarpMasqueradeParams(),
        random: SecureRandom = SecureRandom(),
    ): String {
        params.validate()
        return segments(params, random).joinToString("") { seg ->
            when (seg) {
                is Segment.Literal ->
                    if (seg.bytes.isEmpty()) ""
                    else "<b 0x${seg.bytes.toHex()}>"
                is Segment.RandomBytes -> "<r ${seg.count}>"
                is Segment.RandomLetters -> "<rc ${seg.count}>"
                is Segment.RandomDigits -> "<rd ${seg.count}>"
            }
        }
    }

    /**
     * One rendered decoy packet (random tags filled in). This
     * is what the engine puts on the wire; exposed for tests
     * and for a future probe that wants the bytes directly.
     */
    fun buildI1Packet(
        params: WarpMasqueradeParams = WarpMasqueradeParams(),
        random: SecureRandom = SecureRandom(),
    ): ByteArray {
        params.validate()
        val out = ByteArrayOutputStream()
        for (seg in segments(params, random)) when (seg) {
            is Segment.Literal -> out.write(seg.bytes)
            is Segment.RandomBytes -> out.write(
                ByteArray(seg.count).also { random.nextBytes(it) })
            is Segment.RandomLetters -> repeat(seg.count) {
                out.write(LETTERS[random.nextInt(LETTERS.length)].code)
            }
            is Segment.RandomDigits -> repeat(seg.count) {
                out.write('0'.code + random.nextInt(10))
            }
        }
        return out.toByteArray()
    }

    private fun segments(
        params: WarpMasqueradeParams,
        random: SecureRandom,
    ): List<Segment> = when (params.ip) {
        MasqueradeProtocol.QUIC -> listOf(Segment.Literal(
            quicInitial(params.effectiveDomain, params.ib, random)))
        MasqueradeProtocol.DNS ->
            dnsQuery(params.effectiveDomain)
        MasqueradeProtocol.STUN -> stunBinding(random)
        MasqueradeProtocol.SIP -> sipInvite(params.effectiveDomain)
    }

    // ---------- preset / node ----------

    /**
     * The params["amnezia"] string for the preset: junk train
     * from [params], S1..S4=0, H1..H4=1..4 (plain-WG wire
     * shape, see file header), and the generated I1.
     */
    fun amneziaParamsString(
        params: WarpMasqueradeParams,
        i1: String,
    ): String {
        params.validate()
        require(i1.isNotBlank() && ',' !in i1 && ';' !in i1) {
            "قالب I1 معتبر نیست" }
        return listOf(
            "Jc = ${params.jc}",
            "Jmin = ${params.jmin}",
            "Jmax = ${params.jmax}",
            "S1 = 0", "S2 = 0", "S3 = 0", "S4 = 0",
            "H1 = 1", "H2 = 2", "H3 = 3", "H4 = 4",
            "I1 = $i1",
        ).joinToString("; ")
    }

    /**
     * client_id (base64 of exactly 3 bytes, as the Cloudflare
     * registration response carries it) -> "a,b,c" reserved
     * form. Also accepts an already-decimal "a,b,c". Blank in,
     * null out; anything else present-but-invalid throws, the
     * same fail-loud rule as the Xray reserved parser.
     */
    fun parseReserved(clientId: String?): String? {
        val raw = clientId?.trim().orEmpty()
        if (raw.isEmpty()) return null
        val cleaned = raw.removeSurrounding("[", "]")
        val parts = cleaned.split(',').map { it.trim() }
            .filter { it.isNotEmpty() }
        val numeric = parts.map { it.toIntOrNull() }
        if (parts.size == 3 &&
            numeric.all { it != null && it in 0..255 })
            return numeric.filterNotNull().joinToString(",")
        val decoded = try {
            val norm = cleaned.replace('-', '+').replace('_', '/')
            Base64.getDecoder().decode(
                norm + "=".repeat((4 - norm.length % 4) % 4))
        } catch (e: Exception) {
            null
        }
        if (decoded != null && decoded.size == 3)
            return decoded.joinToString(",") {
                (it.toInt() and 0xff).toString() }
        throw IllegalArgumentException(
            "client_id وارپ معتبر نیست (باید ۳ بایت باشه)")
    }

    /**
     * Build the AWG-WARP node. [addressV4]/[addressV6] are the
     * interface addresses from registration, with or without a
     * CIDR suffix; they are stored as /32 and /128. MTU 1280,
     * keepalive 25 and allowedIPs 0.0.0.0/0,::/0 are the spec
     * defaults; no DNS in the node (the service falls back to
     * 1.1.1.1 for the TUN).
     *
     * Reserved bytes ARE written by default: Cloudflare
     * routes WARP by the client_id header bytes, and
     * without them the handshake completes but no data
     * passes (A17 vc262: every WARP AWG candidate
     * silent). AmneziaWgClient sends them via
     * AwgParams.headerMagic. [includeReserved]=false is
     * the deliberate opt-out (tests/experiments only).
     * The ip/id/ib source is kept in params so the decoy can
     * be re-rolled on the cached account without re-registering.
     */
    fun buildAwgWarpNode(
        privateKey: String,
        peerPublicKey: String,
        addressV4: String,
        endpointHost: String,
        endpointPort: Int,
        addressV6: String? = null,
        masquerade: WarpMasqueradeParams = WarpMasqueradeParams(),
        reservedClientId: String? = null,
        includeReserved: Boolean = true,
        keepaliveSec: Int = 25,
        mtu: Int = 1280,
        warpPlus: Boolean = false,
        id: String? = null,
        name: String? = null,
        group: String = "WARP",
        random: SecureRandom = SecureRandom(),
    ): ServerConfig {
        masquerade.validate()
        requireWgKey(privateKey, "کلید خصوصی")
        requireWgKey(peerPublicKey, "کلید عمومی سرور")
        require(endpointHost.isNotBlank()) {
            "آدرس سرور وارپ خالیه" }
        require(endpointPort in 1..65535) {
            "پورت سرور وارپ معتبر نیست: $endpointPort" }
        require(keepaliveSec in 0..3600) {
            "keepalive باید بین ۰ تا ۳۶۰۰ ثانیه باشه" }
        require(mtu in 576..1380) { "MTU معتبر نیست: $mtu" }
        val v4 = normalizeAddress(addressV4, isV6 = false)
        val v6 = addressV6?.takeIf { it.isNotBlank() }
            ?.let { normalizeAddress(it, isV6 = true) }
        val reserved = if (includeReserved) {
            parseReserved(reservedClientId) ?: throw
                IllegalArgumentException(
                    "برای reserved، client_id لازم است")
        } else null

        val i1 = buildI1(masquerade, random)
        val params = linkedMapOf(
            "privateKey" to privateKey.trim(),
            "publicKey" to peerPublicKey.trim(),
            "address" to listOfNotNull(v4, v6).joinToString(","),
            "allowedIPs" to "0.0.0.0/0,::/0",
            "mtu" to mtu.toString(),
            "amnezia" to amneziaParamsString(masquerade, i1),
            "masqueradeIp" to masquerade.ip.wireName,
        )
        // Spec 2.4: domain is not written for stun, browser
        // profile only with quic.
        if (masquerade.ip != MasqueradeProtocol.STUN)
            params["masqueradeId"] = masquerade.effectiveDomain
        if (masquerade.ip == MasqueradeProtocol.QUIC)
            params["masqueradeIb"] = masquerade.ib.wireName
        if (keepaliveSec > 0)
            params["persistentKeepalive"] = keepaliveSec.toString()
        if (reserved != null) params["reserved"] = reserved

        return ServerConfig(
            id = id ?: "warp-awg-" + endpointHost
                .replace(Regex("[^A-Za-z0-9]+"), "-")
                .trim('-') + "-" + endpointPort,
            name = name ?: if (warpPlus)
                "🔥⛈️ WARP+ (AWG 1.5)" else "🔥⛈️ WARP (AWG 1.5)",
            protocol = Protocol.AMNEZIAWG,
            host = endpointHost.trim(),
            port = endpointPort,
            group = group,
            raw = "",
            params = params,
            isWarpGenerated = true,
        )
    }

    private fun requireWgKey(raw: String, what: String) {
        val decoded = try {
            val norm = raw.trim().replace('-', '+').replace('_', '/')
            Base64.getDecoder().decode(
                norm + "=".repeat((4 - norm.length % 4) % 4))
        } catch (e: Exception) {
            null
        }
        require(decoded != null && decoded.size == 32) {
            "$what وارپ معتبر نیست (باید ۳۲ بایت base64 باشه)" }
    }

    private fun normalizeAddress(raw: String, isV6: Boolean): String {
        val bare = raw.trim().substringBefore('/').trim()
        require(bare.isNotEmpty()) { "آدرس اینترفیس وارپ خالیه" }
        if (isV6) {
            require(':' in bare && bare.all {
                it.isDigit() || it == ':' ||
                    it in 'a'..'f' || it in 'A'..'F' || it == '.'
            }) { "آدرس IPv6 وارپ معتبر نیست: $raw" }
            return "$bare/128"
        }
        val octets = bare.split('.')
        require(octets.size == 4 && octets.all {
            it.toIntOrNull() in 0..255
        }) { "آدرس IPv4 وارپ معتبر نیست: $raw" }
        return "$bare/32"
    }

    // ---------- DNS decoy ----------

    /** Plain DNS A query with an EDNS0 OPT record, the shape a
     *  stub resolver sends. Transaction id is a CPS random tag,
     *  re-rolled per handshake. */
    private fun dnsQuery(domain: String): List<Segment> {
        val body = ByteArrayOutputStream()
        body.u16(0x0100) // RD set, standard query
        body.u16(1); body.u16(0); body.u16(0); body.u16(1)
        for (label in domain.split('.')) {
            body.write(label.length)
            body.write(label.toByteArray(Charsets.US_ASCII))
        }
        body.write(0)
        body.u16(1) // QTYPE A
        body.u16(1) // QCLASS IN
        // EDNS0 OPT: root name, type 41, UDP size 1232,
        // extended-rcode/version/flags with DO bit set.
        body.write(0)
        body.u16(41); body.u16(1232)
        body.u32(0x00008000L); body.u16(0)
        return listOf(
            Segment.RandomBytes(2),
            Segment.Literal(body.toByteArray()))
    }

    // ---------- STUN decoy ----------

    /** STUN Binding Request (RFC 5389) with ICE-flavoured
     *  attributes. Transaction id and ICE tie-breaker are CPS
     *  random tags. No MESSAGE-INTEGRITY/FINGERPRINT: without
     *  credentials they would be wrong, and a fingerprint over
     *  a re-rolled transaction id cannot stay correct. */
    private fun stunBinding(random: SecureRandom): List<Segment> {
        val priority = byteArrayOf(
            0x00, 0x24, 0x00, 0x04, // PRIORITY, length 4
            0x6e, 0x00, 0x01, 0xff.toByte())
        val iceControllingHead = byteArrayOf(
            0x80.toByte(), 0x29, 0x00, 0x08) // ICE-CONTROLLING, 8
        val attrLen = priority.size + iceControllingHead.size + 8
        val head = ByteArrayOutputStream()
        head.u16(0x0001) // Binding Request
        head.u16(attrLen)
        head.u32(0x2112A442L) // magic cookie
        return listOf(
            Segment.Literal(head.toByteArray()),
            Segment.RandomBytes(12), // transaction id
            Segment.Literal(priority + iceControllingHead),
            Segment.RandomBytes(8), // ICE tie-breaker
        )
    }

    // ---------- SIP decoy ----------

    /** SIP INVITE with a small SDP body. Branch, Call-ID and
     *  tag are CPS random tags; digit counts are fixed so the
     *  baked Content-Length stays correct on every render. */
    private fun sipInvite(domain: String): List<Segment> {
        val sdpHead = "v=0\r\no=- "
        val sdpTail = " IN IP4 192.168.1.10\r\n" +
            "s=-\r\n" +
            "c=IN IP4 192.168.1.10\r\n" +
            "t=0 0\r\n" +
            "m=audio 7078 RTP/AVP 0 8 101\r\n" +
            "a=rtpmap:101 telephone-event/8000\r\n" +
            "a=sendrecv\r\n"
        // Session id (10 digits) + space + version (5 digits)
        // sit between sdpHead and sdpTail.
        val contentLength = sdpHead.length + 10 + 1 + 5 +
            sdpTail.length
        fun lit(s: String) =
            Segment.Literal(s.toByteArray(Charsets.US_ASCII))
        return listOf(
            lit("INVITE sip:1002@$domain SIP/2.0\r\n" +
                "Via: SIP/2.0/UDP 192.168.1.10:5060" +
                ";branch=z9hG4bK"),
            Segment.RandomLetters(10),
            lit("\r\n" +
                "Max-Forwards: 70\r\n" +
                "From: <sip:1001@$domain>;tag="),
            Segment.RandomLetters(8),
            lit("\r\n" +
                "To: <sip:1002@$domain>\r\n" +
                "Call-ID: "),
            Segment.RandomLetters(16),
            lit("@192.168.1.10\r\n" +
                "CSeq: 1 INVITE\r\n" +
                "Contact: <sip:1001@192.168.1.10:5060>\r\n" +
                "User-Agent: Softphone/1.0\r\n" +
                "Content-Type: application/sdp\r\n" +
                "Content-Length: $contentLength\r\n" +
                "\r\n" + sdpHead),
            Segment.RandomDigits(10),
            lit(" "),
            Segment.RandomDigits(5),
            lit(sdpTail),
        )
    }

    // ---------- QUIC Initial decoy ----------

    /**
     * A real QUIC v1 Initial packet (RFC 9000/9001): long
     * header, CRYPTO frame carrying a TLS 1.3 ClientHello with
     * SNI=[domain] and ALPN h3, PADDING to the 1200-byte client
     * Initial floor, AES-128-GCM packet protection and header
     * protection with the Initial keys derived from the DCID.
     * A DPI that derives those keys (they are public by design)
     * decrypts a well-formed browser-shaped ClientHello; the
     * WARP endpoint just drops the packet. Profile differences
     * are the ClientHello shape (ciphers/groups/key shares/
     * extensions/GREASE/transport parameters), not a claim of
     * a byte-exact current browser fingerprint.
     */
    private fun quicInitial(
        domain: String,
        profile: BrowserProfile,
        random: SecureRandom,
    ): ByteArray {
        val spec = profileSpec(profile)
        val dcid = ByteArray(8).also { random.nextBytes(it) }
        val scid = ByteArray(spec.scidLen)
            .also { random.nextBytes(it) }
        val clientHello = clientHello(domain, spec, scid, random)

        // CRYPTO frame: type 0x06, offset 0, length, payload.
        val frame = ByteArrayOutputStream()
        frame.write(0x06)
        frame.varint(0)
        frame.varint(clientHello.size.toLong())
        frame.write(clientHello)

        val pnLen = 4
        val headerLen = 1 + 4 + 1 + dcid.size + 1 + scid.size +
            1 + 2 // token length varint + length varint (2 bytes)
        // Plaintext so the whole datagram is exactly 1200
        // bytes when the ClientHello fits, longer if it does
        // not (never truncate the hello to fit the floor).
        val plainLen = maxOf(
            frame.size(),
            1200 - headerLen - pnLen - 16)
        val plain = ByteArray(plainLen)
        frame.toByteArray().copyInto(plain) // rest = PADDING

        val lengthField = pnLen + plainLen + 16 // + AEAD tag
        val header = ByteArrayOutputStream()
        header.write(0xC0 or (pnLen - 1)) // long, fixed, Initial
        header.u32(1) // QUIC v1
        header.write(dcid.size); header.write(dcid)
        header.write(scid.size); header.write(scid)
        header.varint(0) // no token
        header.varint2(lengthField.toLong())
        val pn = ByteArray(pnLen) // packet number 0
        val aad = header.toByteArray() + pn

        val keys = initialKeys(dcid)
        val nonce = keys.iv.copyOf()
        // nonce = iv XOR packet number (0 here, kept explicit).
        for (i in pn.indices)
            nonce[nonce.size - pnLen + i] =
                (nonce[nonce.size - pnLen + i].toInt() xor
                    pn[i].toInt()).toByte()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            Cipher.ENCRYPT_MODE,
            SecretKeySpec(keys.key, "AES"),
            GCMParameterSpec(128, nonce))
        cipher.updateAAD(aad)
        val ciphertext = cipher.doFinal(plain)

        // Header protection: mask from AES-ECB over the sample
        // starting 4 bytes after the packet-number field.
        val sample = ciphertext.copyOfRange(4 - pnLen, 4 - pnLen + 16)
        val hpCipher = Cipher.getInstance("AES/ECB/NoPadding")
        hpCipher.init(
            Cipher.ENCRYPT_MODE, SecretKeySpec(keys.hp, "AES"))
        val mask = hpCipher.doFinal(sample)
        val protectedHeader = header.toByteArray()
        protectedHeader[0] = (protectedHeader[0].toInt() xor
            (mask[0].toInt() and 0x0f)).toByte()
        val protectedPn = ByteArray(pnLen) { i ->
            (pn[i].toInt() xor mask[1 + i].toInt()).toByte() }
        return protectedHeader + protectedPn + ciphertext
    }

    internal class InitialKeys(
        val key: ByteArray, val iv: ByteArray, val hp: ByteArray)

    /** RFC 9001 section 5.2 Initial key derivation. Verified
     *  against the Appendix A.1 vector in the unit test. */
    internal fun initialKeys(dcid: ByteArray): InitialKeys {
        val salt = hexBytes("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
        val initialSecret = hmacSha256(salt, dcid)
        val clientSecret = hkdfExpandLabel(
            initialSecret, "client in", 32)
        return InitialKeys(
            hkdfExpandLabel(clientSecret, "quic key", 16),
            hkdfExpandLabel(clientSecret, "quic iv", 12),
            hkdfExpandLabel(clientSecret, "quic hp", 16))
    }

    private fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    /** TLS 1.3 HKDF-Expand-Label with empty context, as QUIC
     *  Initial derivation uses it. */
    private fun hkdfExpandLabel(
        secret: ByteArray, label: String, length: Int,
    ): ByteArray {
        val fullLabel = "tls13 $label".toByteArray(Charsets.US_ASCII)
        val info = ByteArrayOutputStream()
        info.u16(length)
        info.write(fullLabel.size); info.write(fullLabel)
        info.write(0) // empty context
        val infoBytes = info.toByteArray()
        val out = ByteArrayOutputStream()
        var block = ByteArray(0)
        var counter = 1
        while (out.size() < length) {
            block = hmacSha256(
                secret, block + infoBytes + byteArrayOf(counter.toByte()))
            out.write(block)
            counter++
        }
        return out.toByteArray().copyOf(length)
    }

    private class ProfileSpec(
        val ciphers: List<Int>,
        val groups: List<Int>,
        val keyShareGroups: List<Int>,
        val sigAlgs: List<Int>,
        val grease: Boolean,
        val scidLen: Int,
        val ecPointFormats: Boolean,
        val transportParams: List<Pair<Int, ByteArray>>,
        val extensionOrder: List<String>,
    )

    private fun profileSpec(profile: BrowserProfile): ProfileSpec {
        fun varintBytes(v: Long): ByteArray =
            ByteArrayOutputStream().also { it.varint(v) }.toByteArray()
        fun tp(vararg pairs: Pair<Int, Long>) =
            pairs.map { it.first to varintBytes(it.second) }
        return when (profile) {
            BrowserProfile.CHROME -> ProfileSpec(
                ciphers = listOf(0x1301, 0x1302, 0x1303),
                groups = listOf(0x001d, 0x0017, 0x0018),
                keyShareGroups = listOf(0x001d, 0x0017),
                sigAlgs = listOf(
                    0x0403, 0x0804, 0x0401, 0x0503,
                    0x0805, 0x0501, 0x0806, 0x0601),
                grease = true, scidLen = 0, ecPointFormats = false,
                transportParams = tp(
                    0x01 to 30000,      // max_idle_timeout
                    0x03 to 1472,       // max_udp_payload_size
                    0x04 to 15728640,   // initial_max_data
                    0x05 to 6291456,    // stream_data_bidi_local
                    0x06 to 6291456,    // stream_data_bidi_remote
                    0x07 to 6291456,    // stream_data_uni
                    0x08 to 100,        // streams_bidi
                    0x09 to 100,        // streams_uni
                    0x0a to 3,          // ack_delay_exponent
                    0x0b to 25,         // max_ack_delay
                    0x0e to 2),         // active_connection_id_limit
                // Chrome permutes extension order per connection;
                // clientHello() shuffles when grease is on.
                extensionOrder = listOf(
                    "sni", "versions", "groups", "keyshare",
                    "sigalgs", "alpn", "pskmodes", "quictp"),
            )
            BrowserProfile.FIREFOX -> ProfileSpec(
                ciphers = listOf(0x1301, 0x1303, 0x1302),
                groups = listOf(
                    0x001d, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101),
                keyShareGroups = listOf(0x001d, 0x0017),
                sigAlgs = listOf(
                    0x0403, 0x0503, 0x0603, 0x0804, 0x0805,
                    0x0806, 0x0401, 0x0501, 0x0601),
                grease = false, scidLen = 8, ecPointFormats = true,
                transportParams = tp(
                    0x01 to 30000,
                    0x03 to 65527,
                    0x04 to 10485760,
                    0x05 to 1048576,
                    0x06 to 1048576,
                    0x07 to 1048576,
                    0x08 to 100,
                    0x09 to 100,
                    0x0a to 3,
                    0x0b to 25,
                    0x0e to 2),
                extensionOrder = listOf(
                    "sni", "alpn", "versions", "groups",
                    "keyshare", "sigalgs", "ecpf", "pskmodes",
                    "quictp"),
            )
            BrowserProfile.CURL -> ProfileSpec(
                // curl over ngtcp2/OpenSSL shape.
                ciphers = listOf(0x1302, 0x1301, 0x1303),
                groups = listOf(
                    0x001d, 0x0017, 0x001e, 0x0019, 0x0018),
                keyShareGroups = listOf(0x001d),
                sigAlgs = listOf(
                    0x0403, 0x0804, 0x0401, 0x0503,
                    0x0805, 0x0501, 0x0806, 0x0601),
                grease = false, scidLen = 8, ecPointFormats = true,
                transportParams = tp(
                    0x01 to 0,
                    0x03 to 65527,
                    0x04 to 1048576,
                    0x05 to 1048576,
                    0x06 to 1048576,
                    0x07 to 1048576,
                    0x08 to 100,
                    0x09 to 100,
                    0x0a to 3,
                    0x0b to 25,
                    0x0e to 2),
                extensionOrder = listOf(
                    "sni", "ecpf", "groups", "sigalgs", "alpn",
                    "versions", "pskmodes", "keyshare", "quictp"),
            )
        }
    }

    /**
     * Real secp256r1 point, uncompressed (0x04 || X || Y),
     * for the key_share decoy. Random bytes are almost never
     * on the curve, which a DPI box that validates key shares
     * can tell apart from a real browser. (Fix from Claude's
     * patch, vc372; internal so tests can prove on-curve.)
     */
    internal fun p256Point(): ByteArray {
        val gen = java.security.KeyPairGenerator.getInstance("EC")
        gen.initialize(
            java.security.spec.ECGenParameterSpec("secp256r1"))
        val w = (gen.generateKeyPair().public
            as java.security.interfaces.ECPublicKey).w
        fun fixed(v: java.math.BigInteger): ByteArray {
            // toByteArray is two's-complement: a coordinate
            // with the top bit set comes back 33 bytes with a
            // leading 0x00 sign byte, a short one fewer than
            // 32. Keeping the low 32 bytes right-aligned
            // handles both.
            val b = v.toByteArray()
            val out = ByteArray(32)
            val n = minOf(b.size, 32)
            b.copyInto(out, 32 - n, b.size - n)
            return out
        }
        return byteArrayOf(4) + fixed(w.affineX) + fixed(w.affineY)
    }

    private fun clientHello(
        domain: String,
        spec: ProfileSpec,
        scid: ByteArray,
        random: SecureRandom,
    ): ByteArray {
        fun greaseValue(): Int {
            val b = 0x0a + 0x10 * random.nextInt(16)
            return (b shl 8) or b
        }
        fun extension(type: Int, body: ByteArray): ByteArray {
            val out = ByteArrayOutputStream()
            out.u16(type); out.u16(body.size); out.write(body)
            return out.toByteArray()
        }
        fun u16List(values: List<Int>): ByteArray {
            val out = ByteArrayOutputStream()
            out.u16(values.size * 2)
            values.forEach { out.u16(it) }
            return out.toByteArray()
        }

        val extensions = linkedMapOf<String, ByteArray>()
        // server_name
        run {
            val name = domain.toByteArray(Charsets.US_ASCII)
            val entry = ByteArrayOutputStream()
            entry.write(0); entry.u16(name.size); entry.write(name)
            val body = ByteArrayOutputStream()
            body.u16(entry.size()); body.write(entry.toByteArray())
            extensions["sni"] = extension(0, body.toByteArray())
        }
        // supported_versions: TLS 1.3 only (QUIC), GREASE first
        // for Chrome.
        run {
            val versions = (if (spec.grease)
                listOf(greaseValue()) else emptyList()) + 0x0304
            val body = ByteArrayOutputStream()
            body.write(versions.size * 2)
            versions.forEach { body.u16(it) }
            extensions["versions"] = extension(43, body.toByteArray())
        }
        // supported_groups
        extensions["groups"] = extension(10, u16List(
            (if (spec.grease) listOf(greaseValue())
                else emptyList()) + spec.groups))
        // key_share
        run {
            val shares = ByteArrayOutputStream()
            if (spec.grease) {
                shares.u16(greaseValue()); shares.u16(1)
                shares.write(0)
            }
            for (group in spec.keyShareGroups) {
                val keyLen = when (group) {
                    0x001d -> 32 // X25519
                    0x0017 -> 65 // secp256r1 uncompressed point
                    else -> 32
                }
                // secp256r1 needs a real curve point; random
                // bytes are not on the curve. If the platform
                // EC provider ever fails, fall back to the old
                // random shape instead of killing the decoy
                // (and with it the MASQUE node build).
                val key = if (group == 0x0017)
                    runCatching { p256Point() }.getOrElse {
                        ByteArray(keyLen)
                            .also { random.nextBytes(it) }
                            .also { it[0] = 0x04 }
                    }
                else ByteArray(keyLen)
                    .also { random.nextBytes(it) }
                shares.u16(group); shares.u16(keyLen)
                shares.write(key)
            }
            val body = ByteArrayOutputStream()
            body.u16(shares.size()); body.write(shares.toByteArray())
            extensions["keyshare"] = extension(51, body.toByteArray())
        }
        extensions["sigalgs"] =
            extension(13, u16List(spec.sigAlgs))
        // ALPN: h3 only on QUIC.
        run {
            val body = ByteArrayOutputStream()
            body.u16(3); body.write(2)
            body.write("h3".toByteArray(Charsets.US_ASCII))
            extensions["alpn"] = extension(16, body.toByteArray())
        }
        if (spec.ecPointFormats)
            extensions["ecpf"] = extension(
                11, byteArrayOf(1, 0)) // uncompressed only
        // psk_key_exchange_modes: psk_dhe_ke
        extensions["pskmodes"] = extension(45, byteArrayOf(1, 1))
        // quic_transport_parameters, including the mandatory
        // initial_source_connection_id echoing our SCID.
        run {
            val body = ByteArrayOutputStream()
            for ((id, value) in spec.transportParams) {
                body.varint(id.toLong())
                body.varint(value.size.toLong())
                body.write(value)
            }
            body.varint(0x0f)
            body.varint(scid.size.toLong())
            body.write(scid)
            extensions["quictp"] = extension(57, body.toByteArray())
        }

        val ordered = spec.extensionOrder
            .mapNotNull { extensions[it] }.toMutableList()
        if (spec.grease) {
            // Chrome also sends GREASE extensions and permutes
            // the whole list per connection.
            ordered.add(extension(greaseValue(), ByteArray(0)))
            java.util.Collections.shuffle(ordered, random)
        }
        val extBytes = ByteArrayOutputStream()
        ordered.forEach { extBytes.write(it) }

        val body = ByteArrayOutputStream()
        body.u16(0x0303) // legacy_version
        body.write(ByteArray(32).also { random.nextBytes(it) })
        body.write(0) // legacy_session_id: empty for QUIC
        body.u16(spec.ciphers.size * 2)
        spec.ciphers.forEach { body.u16(it) }
        body.write(1); body.write(0) // compression: null only
        body.u16(extBytes.size()); body.write(extBytes.toByteArray())

        val hello = ByteArrayOutputStream()
        hello.write(1) // ClientHello
        hello.u24(body.size())
        hello.write(body.toByteArray())
        return hello.toByteArray()
    }

    // ---------- byte helpers ----------

    private const val LETTERS =
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"

    private fun ByteArray.toHex(): String =
        joinToString("") { "%02x".format(it.toInt() and 0xff) }

    private fun hexBytes(hex: String): ByteArray =
        ByteArray(hex.length / 2) {
            hex.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

    private fun ByteArrayOutputStream.u16(v: Int) {
        write((v ushr 8) and 0xff); write(v and 0xff)
    }

    private fun ByteArrayOutputStream.u24(v: Int) {
        write((v ushr 16) and 0xff)
        write((v ushr 8) and 0xff); write(v and 0xff)
    }

    private fun ByteArrayOutputStream.u32(v: Long) {
        for (s in 24 downTo 0 step 8)
            write(((v ushr s) and 0xff).toInt())
    }

    /** QUIC variable-length integer, shortest form. */
    private fun ByteArrayOutputStream.varint(v: Long) {
        when {
            v < 64 -> write(v.toInt())
            v < 16384 -> u16((0x4000 or v.toInt()))
            v < 1073741824 -> u32(0x80000000L or v)
            else -> {
                write(0xc0 or ((v ushr 56) and 0x3f).toInt())
                for (s in 48 downTo 0 step 8)
                    write(((v ushr s) and 0xff).toInt())
            }
        }
    }

    /** Varint forced to the 2-byte form (header Length field,
     *  so header length is known before padding is sized). */
    private fun ByteArrayOutputStream.varint2(v: Long) {
        require(v < 16384) { "طول پکت QUIC بزرگ‌تر از حد است" }
        u16(0x4000 or v.toInt())
    }
}
