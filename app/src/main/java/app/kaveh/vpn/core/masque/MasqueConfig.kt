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

import app.kaveh.vpn.core.Cidr
import java.net.URI
import java.util.Base64

/** Transport selector from the node (`vhttp` in the LxBox node URI). */
enum class MasqueVHttp { AUTO, H3, H2 }

/**
 * One MASQUE (Cloudflare WARP) node, as emitted by registration:
 * see lxbox-warp-spec.md section 3. Keys are base64 DER exactly as
 * registered: [privateKeyDerB64] is SEC1 ECPrivateKey (a PKCS#8
 * blob is also accepted), [serverPublicKeyDerB64] is the pinned
 * SPKI of the server ECDSA key.
 */
data class MasqueConfig(
    val host: String,
    val port: Int = 443,
    val privateKeyDerB64: String,
    val serverPublicKeyDerB64: String,
    /** Client tunnel addresses, CIDR form ("172.16.0.2/32"). */
    val addressV4: String,
    val addressV6: String? = null,
    val vhttp: MasqueVHttp = MasqueVHttp.AUTO,
    /** TLS SNI; null = profile default, ignored if [disableSni]. */
    val sni: String? = null,
    val disableSni: Boolean = false,
    val mtu: Int = 1280,
    /** Dead-peer timeout; null/0 disables. Default matches the
     *  core default quoted in the spec (5m). */
    val idleTimeoutSec: Int? = 300,
    /** h2 PING / h3 keep-alive period; null/0 disables. */
    val keepAliveSec: Int? = 30,
    val dns: List<String> = listOf("1.1.1.1", "2606:4700:4700::1111"),
    val profile: String = PROFILE_CLOUDFLARE,
    /** CONNECT-IP request path (RFC 9484 template, full tunnel). */
    val path: String = CONNECT_IP_PATH,
    /** :authority pseudo-header. Cloudflare's MASQUE endpoint
     *  expects its service name here, independent of the SNI. */
    val authority: String = DEFAULT_AUTHORITY,
) {
    fun effectiveSni(): String? = when {
        disableSni -> null
        !sni.isNullOrBlank() -> sni.trim()
        else -> DEFAULT_SNI
    }

    /** Address parse errors surface here, pre-connect.
     *  Family and prefix are checked for real: the old
     *  parseCidr accepted "999.1.1.1/32", an IPv6 address
     *  in the v4 slot (and vice versa), and /0 — a tunnel
     *  "address" that is the whole internet. */
    fun validateAddresses() {
        val (ip4, prefix4) = parseCidr(addressV4, 32)
        require(':' !in ip4 && isUnicastV4(ip4) &&
            prefix4 in 1..32) {
            "MASQUE: آدرس IPv4 نامعتبره: $addressV4" }
        if (!addressV6.isNullOrBlank()) {
            val (ip6, prefix6) = parseCidr(addressV6, 128)
            require(':' in ip6 && prefix6 in 1..128 &&
                Cidr.parse6("$ip6/128")?.let { (addr, _) ->
                    addr.signum() != 0 &&
                        addr != java.math.BigInteger.ONE &&
                        // not multicast ff00::/8, not
                        // link-local fe80::/10
                        addr.shiftRight(120).toInt() != 0xff &&
                        addr.shiftRight(118).toInt() != 0x3fa
                } == true) {
                "MASQUE: آدرس IPv6 نامعتبره: $addressV6" }
        }
    }

    fun validate() {
        require(host.isNotBlank() &&
            host.none { it.isWhitespace() || it.code < 0x20 ||
                it == '/' || it == '@' }) {
            "MASQUE: آدرس سرور نامعتبره" }
        require(port in 1..65535) { "MASQUE: پورت نامعتبره" }
        require(profile == PROFILE_CLOUDFLARE) {
            "MASQUE: فقط پروفایل cloudflare پشتیبانی می‌شه" }
        // Keys must be real DER, not just non-blank: a
        // truncated/garbage key used to sail through to
        // the core, which then failed opaquely (or, for
        // the SPKI pin, pinned nothing meaningful).
        require(isValidPrivateKeyDer(privateKeyDerB64)) {
            "MASQUE: کلید خصوصی تو کانفیگ خرابه " +
                "(DER معتبر نیست)" }
        require(isValidSpkiDer(serverPublicKeyDerB64)) {
            "MASQUE: کلید عمومی سرور (پین) تو کانفیگ " +
                "خرابه (SPKI معتبر نیست)" }
        validateAddresses()
    }

    companion object {
        const val PROFILE_CLOUDFLARE = "cloudflare"
        const val DEFAULT_SNI = "www.cloudflare.com"
        const val DEFAULT_AUTHORITY =
            "consumer-masque.cloudflareclient.com"
        const val CONNECT_IP_PATH = "/.well-known/masque/ip/*/*/"

        internal fun parseCidr(s: String, maxPrefix: Int):
                Pair<String, Int> {
            val t = s.trim()
            val slash = t.lastIndexOf('/')
            val ip = if (slash >= 0) t.substring(0, slash) else t
            val prefixText = if (slash >= 0)
                t.substring(slash + 1) else null
            val prefix = if (prefixText != null) {
                // Digits only: "+32"/"-0" are not prefixes.
                if (prefixText.isEmpty() ||
                    !prefixText.all { it in '0'..'9' })
                    throw IllegalArgumentException(
                        "MASQUE: آدرس نامعتبره: $s")
                prefixText.toIntOrNull()
                    ?: throw IllegalArgumentException(
                        "MASQUE: آدرس نامعتبره: $s")
            } else maxPrefix
            require(ip.isNotBlank() && prefix in 0..maxPrefix) {
                "MASQUE: آدرس نامعتبره: $s" }
            return ip to prefix
        }

        /** Strict unicast IPv4: four decimal octets (no
         *  signs, no leading zeros), not 0/8, loopback,
         *  link-local, multicast or reserved. Private
         *  ranges are fine — WARP assigns 172.16.0.2. */
        internal fun isUnicastV4(ip: String): Boolean {
            val parts = ip.trim().split('.')
            if (parts.size != 4) return false
            val octets = parts.map { p ->
                if (p.isEmpty() || p.length > 3 ||
                    (p.length > 1 && p[0] == '0') ||
                    !p.all { it in '0'..'9' }) return false
                p.toInt().also { if (it > 255) return false }
            }
            val first = octets[0]
            return first != 0 && first != 127 && first < 224 &&
                !(first == 169 && octets[1] == 254)
        }

        // ---- DER key validation (P-256 only) ----
        // OID contents: id-ecPublicKey 1.2.840.10045.2.1,
        // prime256v1 1.2.840.10045.3.1.7.
        private val OID_EC = byteArrayOf(
            0x2a, 0x86.toByte(), 0x48, 0xce.toByte(), 0x3d,
            0x02, 0x01)
        private val OID_P256 = byteArrayOf(
            0x2a, 0x86.toByte(), 0x48, 0xce.toByte(), 0x3d,
            0x03, 0x01, 0x07)

        /** Decode base64 (standard or URL-safe, PEM armour
         *  tolerated — the core accepts PEM private keys),
         *  or null. */
        private fun decodeKeyB64(text: String): ByteArray? {
            val stripped = text
                .replace(Regex("-----BEGIN [^-]+-----"), "")
                .replace(Regex("-----END [^-]+-----"), "")
                .filter { !it.isWhitespace() }
            if (stripped.isEmpty()) return null
            val normalized = stripped.replace('-', '+')
                .replace('_', '/')
            val padded = normalized + "=".repeat(
                (4 - normalized.length % 4) % 4)
            return try {
                Base64.getDecoder().decode(padded)
            } catch (e: Exception) {
                null
            }
        }

        /** One DER TLV at [off]: (tag, content, nextOff) or
         *  null. Definite lengths only, minimal long form. */
        private fun derTlv(der: ByteArray, off: Int):
                Triple<Int, ByteArray, Int>? {
            if (off + 2 > der.size) return null
            val tag = der[off].toInt() and 0xff
            var p = off + 1
            val firstLen = der[p++].toInt() and 0xff
            val len: Int = when {
                firstLen < 0x80 -> firstLen
                firstLen == 0x81 -> {
                    if (p >= der.size) return null
                    val v = der[p++].toInt() and 0xff
                    if (v < 0x80) return null // non-minimal
                    v
                }
                firstLen == 0x82 -> {
                    if (p + 2 > der.size) return null
                    val v = ((der[p].toInt() and 0xff) shl 8) or
                        (der[p + 1].toInt() and 0xff)
                    p += 2
                    if (v < 0x100) return null // non-minimal
                    v
                }
                else -> return null // indefinite / huge
            }
            if (len < 0 || p + len > der.size) return null
            return Triple(tag,
                der.copyOfRange(p, p + len), p + len)
        }

        /** Children of a DER SEQUENCE content, exact
         *  consumption, or null. */
        private fun derChildren(content: ByteArray):
                List<Pair<Int, ByteArray>>? {
            val out = mutableListOf<Pair<Int, ByteArray>>()
            var p = 0
            while (p < content.size) {
                val (tag, body, next) = derTlv(content, p)
                    ?: return null
                out += tag to body
                p = next
            }
            return out
        }

        private fun isEcAlgId(content: ByteArray): Boolean {
            val children = derChildren(content) ?: return false
            return children.size == 2 &&
                children[0].first == 0x06 &&
                children[0].second.contentEquals(OID_EC) &&
                children[1].first == 0x06 &&
                children[1].second.contentEquals(OID_P256)
        }

        private fun isUncompressedPointBitString(
            content: ByteArray,
        ): Boolean = content.size == 66 &&
            content[0].toInt() == 0 &&
            content[1].toInt() == 0x04

        /** SEC1 ECPrivateKey content check. */
        private fun isSec1(content: ByteArray): Boolean {
            val c = derChildren(content) ?: return false
            if (c.size < 2 || c.size > 4) return false
            if (c[0].first != 0x02 ||
                !c[0].second.contentEquals(byteArrayOf(1)))
                return false
            if (c[1].first != 0x04 || c[1].second.size != 32)
                return false
            var i = 2
            if (i < c.size && c[i].first == 0xa0) {
                val inner = derChildren(c[i].second)
                    ?: return false
                if (inner.size != 1 || inner[0].first != 0x06 ||
                    !inner[0].second.contentEquals(OID_P256))
                    return false
                i++
            }
            if (i < c.size && c[i].first == 0xa1) {
                val inner = derChildren(c[i].second)
                    ?: return false
                if (inner.size != 1 || inner[0].first != 0x03 ||
                    !isUncompressedPointBitString(inner[0].second))
                    return false
                i++
            }
            return i == c.size
        }

        /** Private key: SEC1 ECPrivateKey or PKCS#8 wrapping
         *  one, P-256. */
        internal fun isValidPrivateKeyDer(b64: String): Boolean {
            val der = decodeKeyB64(b64) ?: return false
            val (tag, content, next) = derTlv(der, 0)
                ?: return false
            if (tag != 0x30 || next != der.size) return false
            if (isSec1(content)) return true
            // PKCS#8: SEQ { INT 0, algId, OCTET STRING sec1 }
            val c = derChildren(content) ?: return false
            if (c.size != 3) return false
            if (c[0].first != 0x02 ||
                !c[0].second.contentEquals(byteArrayOf(0)))
                return false
            if (c[1].first != 0x30 || !isEcAlgId(c[1].second))
                return false
            if (c[2].first != 0x04) return false
            val (innerTag, innerContent, innerNext) =
                derTlv(c[2].second, 0) ?: return false
            return innerTag == 0x30 &&
                innerNext == c[2].second.size &&
                isSec1(innerContent)
        }

        /** Server pin: SPKI SEQ { algId(ec,p256),
         *  BIT STRING uncompressed point }. */
        internal fun isValidSpkiDer(b64: String): Boolean {
            val der = decodeKeyB64(b64) ?: return false
            val (tag, content, next) = derTlv(der, 0)
                ?: return false
            if (tag != 0x30 || next != der.size) return false
            val c = derChildren(content) ?: return false
            return c.size == 2 &&
                c[0].first == 0x30 && isEcAlgId(c[0].second) &&
                c[1].first == 0x03 &&
                isUncompressedPointBitString(c[1].second)
        }

        /** Go-duration subset used by the node URI: "300s", "5m",
         *  "1h30m", plain seconds. Negative/empty -> null (off). */
        fun parseDurationSec(s: String?): Int? {
            if (s.isNullOrBlank()) return null
            val t = s.trim().lowercase()
            if (t.startsWith("-")) return null
            t.toIntOrNull()?.let { return it.takeIf { v -> v > 0 } }
            var total = 0L
            var i = 0
            while (i < t.length) {
                var j = i
                while (j < t.length &&
                    (t[j].isDigit() || t[j] == '.')) j++
                if (j == i) return null
                val num = t.substring(i, j).toDoubleOrNull()
                    ?: return null
                val unit = when {
                    t.startsWith("ms", j) -> { j += 2; 0.001 }
                    j < t.length && t[j] == 's' -> { j++; 1.0 }
                    j < t.length && t[j] == 'm' -> { j++; 60.0 }
                    j < t.length && t[j] == 'h' -> { j++; 3600.0 }
                    else -> return null
                }
                total += (num * unit).toLong()
                i = j
            }
            return total.toInt().takeIf { it > 0 }
        }

        /**
         * Parse `masque://<priv>@<host>:<port>?publickey=..&
         * address=<v4/32[,v6/128]>&profile=cloudflare&
         * vhttp=auto|h3|h2&mtu=1280[&sni=..][&idle_timeout=5m]
         * [&keep_alive=30s]#tag` (spec section 3.3).
         * A link without vhttp defaults to h3, as in LxBox.
         */
        fun parseUri(raw: String): MasqueConfig {
            val uri = URI(raw.trim())
            require(uri.scheme?.lowercase() == "masque") {
                "MASQUE: لینک masque نیست" }
            val priv = uri.rawUserInfo?.let { dec(it) }
                ?: throw IllegalArgumentException(
                    "MASQUE: کلید خصوصی تو لینک نیست")
            val host = uri.host ?: throw IllegalArgumentException(
                "MASQUE: آدرس سرور تو لینک نیست")
            val q = LinkedHashMap<String, String>()
            uri.rawQuery?.split('&')?.forEach { part ->
                if (part.isEmpty()) return@forEach
                val eq = part.indexOf('=')
                if (eq < 0) q[dec(part).lowercase()] = ""
                else q[dec(part.substring(0, eq)).lowercase()] =
                    dec(part.substring(eq + 1))
            }
            val addrs = (q["address"] ?: throw IllegalArgumentException(
                "MASQUE: address تو لینک نیست"))
                .split(',').map { it.trim() }.filter { it.isNotEmpty() }
            val v4 = addrs.firstOrNull { !it.contains(':') }
                ?: throw IllegalArgumentException(
                    "MASQUE: آدرس IPv4 تو لینک نیست")
            val v6 = addrs.firstOrNull { it.contains(':') }
            val cfg = MasqueConfig(
                host = host,
                port = if (uri.port > 0) uri.port else 443,
                privateKeyDerB64 = priv,
                serverPublicKeyDerB64 = q["publickey"]
                    ?: q["public_key"]
                    ?: throw IllegalArgumentException(
                        "MASQUE: publickey تو لینک نیست"),
                addressV4 = v4,
                addressV6 = v6,
                vhttp = when (q["vhttp"]?.lowercase()) {
                    null, "" -> MasqueVHttp.H3
                    "h3" -> MasqueVHttp.H3
                    "h2" -> MasqueVHttp.H2
                    "auto" -> MasqueVHttp.AUTO
                    else -> throw IllegalArgumentException(
                        "MASQUE: vhttp نامعتبره: ${q["vhttp"]}")
                },
                sni = q["sni"]?.takeIf { it.isNotBlank() },
            // Bug 31: dns= was dropped.
            dns = q["dns"]?.split(',', ';', ' ')
                ?.map { it.trim() }
                ?.filter { it.isNotEmpty() }
                ?.takeIf { it.isNotEmpty() }
                ?: listOf("1.1.1.1",
                    "2606:4700:4700::1111"),
                disableSni = q["disable_sni"] in
                    setOf("1", "true", "yes"),
                mtu = q["mtu"]?.toIntOrNull() ?: 1280,
                idleTimeoutSec = if ("idle_timeout" in q)
                    parseDurationSec(q["idle_timeout"]) else 300,
                keepAliveSec = if ("keep_alive" in q)
                    parseDurationSec(q["keep_alive"]) else 30,
                profile = q["profile"] ?: PROFILE_CLOUDFLARE,
                // Captured, not silently dropped: the
                // builder rejects non-default path/authority
                // loudly (the core has no field for them).
                path = q["path"]?.takeIf { it.isNotBlank() }
                    ?: CONNECT_IP_PATH,
                authority = q["authority"]
                    ?.takeIf { it.isNotBlank() }
                    ?: DEFAULT_AUTHORITY,
            )
            cfg.validate()
            return cfg
        }

        /**
         * Percent-decode ONLY. URLDecoder also turns '+'
         * into a space (form encoding), which corrupts
         * base64 keys containing a literal '+' — the
         * private key in userinfo and publickey in the
         * query both carry standard base64. A malformed
         * % escape is a bad link, rejected loudly instead
         * of passed through half-decoded.
         */
        internal fun dec(s: String): String {
            val bytes = java.io.ByteArrayOutputStream(s.length)
            var i = 0
            while (i < s.length) {
                val c = s[i]
                if (c == '%') {
                    require(i + 2 < s.length) {
                        "MASQUE: لینک خرابه (٪ ناقص)" }
                    val hi = Character.digit(s[i + 1], 16)
                    val lo = Character.digit(s[i + 2], 16)
                    require(hi >= 0 && lo >= 0) {
                        "MASQUE: لینک خرابه (٪ نامعتبر)" }
                    bytes.write((hi shl 4) or lo)
                    i += 3
                } else {
                    bytes.write(
                        c.toString().toByteArray(Charsets.UTF_8))
                    i++
                }
            }
            return bytes.toString(Charsets.UTF_8.name())
        }
    }
}
