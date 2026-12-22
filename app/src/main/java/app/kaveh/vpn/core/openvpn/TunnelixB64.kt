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

/** Minimal Base64 (java.util.Base64 needs API 26, android.util.Base64 is not available in the JVM core). */
object TunnelixB64 {
    private const val STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    private const val URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    private val REV = IntArray(128) { -1 }.also { r ->
        for (i in STD.indices) r[STD[i].code] = i
        r['-'.code] = 62; r['_'.code] = 63
    }

    fun encode(b: ByteArray, url: Boolean = false, pad: Boolean = true): String {
        val a = if (url) URL else STD
        val sb = StringBuilder((b.size + 2) / 3 * 4)
        var i = 0
        while (i + 2 < b.size) {
            val n = (b[i].toInt() and 255 shl 16) or (b[i + 1].toInt() and 255 shl 8) or (b[i + 2].toInt() and 255)
            sb.append(a[n shr 18 and 63]).append(a[n shr 12 and 63]).append(a[n shr 6 and 63]).append(a[n and 63]); i += 3
        }
        val rem = b.size - i
        if (rem == 1) {
            val n = b[i].toInt() and 255 shl 16
            sb.append(a[n shr 18 and 63]).append(a[n shr 12 and 63]); if (pad) sb.append("==")
        } else if (rem == 2) {
            val n = (b[i].toInt() and 255 shl 16) or (b[i + 1].toInt() and 255 shl 8)
            sb.append(a[n shr 18 and 63]).append(a[n shr 12 and 63]).append(a[n shr 6 and 63]); if (pad) sb.append('=')
        }
        return sb.toString()
    }

    /** Decodes standard or URL-safe Base64, padding optional. Throws IllegalArgumentException on bad input. */
    fun decode(s: String): ByteArray {
        val t = s.trimEnd('=')
        if (t.length % 4 == 1) throw IllegalArgumentException("bad base64 length")
        val out = java.io.ByteArrayOutputStream(t.length * 3 / 4)
        var acc = 0; var bits = 0
        for (c in t) {
            val v = if (c.code < 128) REV[c.code] else -1
            if (v < 0) throw IllegalArgumentException("bad base64 char")
            acc = (acc shl 6) or v; bits += 6
            if (bits >= 8) { bits -= 8; out.write(acc shr bits and 255) }
        }
        return out.toByteArray()
    }
}
