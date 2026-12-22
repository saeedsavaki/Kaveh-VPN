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

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.security.KeyFactory
import java.security.KeyStore
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.PKCS8EncodedKeySpec
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/** PEM helpers for OpenVPN profiles (inline <ca>, <cert>, <key>). */
object TunnelixPem {
    fun blocks(pem: String, type: String? = null): List<Pair<String, ByteArray>> {
        val out = ArrayList<Pair<String, ByteArray>>()
        val re = Regex("-----BEGIN ([A-Z0-9 ]+)-----([\\s\\S]*?)-----END \\1-----")
        for (m in re.findAll(pem)) {
            val t = m.groupValues[1]
            if (type != null && t != type) continue
            val body = m.groupValues[2].lines().map { it.trim() }.filter { it.isNotEmpty() && !it.contains(':') }.joinToString("")
            out += t to TunnelixB64.decode(body)
        }
        return out
    }

    fun certificates(pem: String): List<X509Certificate> {
        val cf = CertificateFactory.getInstance("X.509")
        return blocks(pem, "CERTIFICATE").map { cf.generateCertificate(ByteArrayInputStream(it.second)) as X509Certificate }
    }

    fun privateKey(pem: String): PrivateKey {
        val (type, der) = blocks(pem).firstOrNull { it.first.endsWith("PRIVATE KEY") } ?: throw IllegalArgumentException("No private key in <key>")
        val pkcs8 = when (type) {
            "PRIVATE KEY" -> der
            "RSA PRIVATE KEY" -> wrapPkcs8(byteArrayOf(0x06, 0x09, 0x2A, 0x86.toByte(), 0x48, 0x86.toByte(), 0xF7.toByte(), 0x0D, 0x01, 0x01, 0x01) + byteArrayOf(0x05, 0x00), der)
            "EC PRIVATE KEY" -> {
                val curve = ecCurveOid(der) ?: throw IllegalArgumentException("EC key without curve parameters")
                wrapPkcs8(byteArrayOf(0x06, 0x07, 0x2A, 0x86.toByte(), 0x48, 0xCE.toByte(), 0x3D, 0x02, 0x01) + curve, der)
            }
            else -> throw IllegalArgumentException("Unsupported key type '$type' (encrypted keys are not supported)")
        }
        for (alg in listOf("RSA", "EC", "Ed25519")) {
            try { return KeyFactory.getInstance(alg).generatePrivate(PKCS8EncodedKeySpec(pkcs8)) } catch (_: Exception) {}
        }
        throw IllegalArgumentException("Cannot read the private key")
    }

    /**
     * remote-cert-tls server EKU rule: no EKU extension means
     * valid for every purpose; an EKU list must contain
     * serverAuth (1.3.6.1.5.5.7.3.1) or anyExtendedKeyUsage
     * (2.5.29.37.0). A CA-signed *client* certificate
     * (clientAuth only) is not a server identity.
     */
    internal fun serverAuthEkuOk(eku: List<String>?): Boolean =
        eku == null || "1.3.6.1.5.5.7.3.1" in eku || "2.5.29.37.0" in eku

    /** SSL context for an OpenVPN control channel: optional client certificate + CA check (or trust-all). */
    fun sslContext(ca: String?, cert: String?, key: String?, verify: Boolean, log: TunnelixVpnLogger?,
                   remoteCertTlsServer: Boolean = true,
                   verifyX509Name: String? = null,
                   verifyX509Type: String? = null): SSLContext {
        val ctx = SSLContext.getInstance("TLS")
        val kms = if (cert != null && key != null) {
            val chain = certificates(cert)
            if (chain.isEmpty()) throw IllegalArgumentException("<cert> contains no certificate")
            val ks = KeyStore.getInstance(KeyStore.getDefaultType()); ks.load(null, null)
            ks.setKeyEntry("client", privateKey(key), CharArray(0), chain.toTypedArray())
            val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()); kmf.init(ks, CharArray(0))
            kmf.keyManagers
        } else null
        val cas = ca?.let { runCatching { certificates(it) }.getOrDefault(emptyList()) } ?: emptyList()
        // Kaveh: verify=true with no usable CA is an error, never
        // a silent trust-all fallback.
        if (verify && cas.isEmpty())
            throw IllegalArgumentException("OpenVPN: profile has no usable CA certificate")
        // Leaf identity checks (EKU + verify-x509-name) apply in
        // BOTH branches: an explicit verify=false skips chain
        // validation, it must not silently drop the profile's
        // remote-cert-tls server / name pinning as well.
        fun checkLeaf(chain: Array<out X509Certificate>?) {
            val leaf = chain?.firstOrNull()
                ?: throw java.security.cert.CertificateException("empty server chain")
            if (remoteCertTlsServer && !serverAuthEkuOk(leaf.extendedKeyUsage))
                throw java.security.cert.CertificateException(
                    "server certificate lacks serverAuth EKU")
            if (!verifyX509Name.isNullOrBlank()) {
                val cn = leaf.subjectX500Principal.name
                    .split(',').map { it.trim() }
                    .firstOrNull { it.startsWith("CN=", true) }
                    ?.substring(3)?.trim()
                val sans = leaf.subjectAlternativeNames
                    ?.mapNotNull { it.getOrNull(1)?.toString() }
                    ?: emptyList()
                val ok = when (verifyX509Type?.lowercase()) {
                    "subject" -> leaf.subjectX500Principal.name
                        .equals(verifyX509Name, true)
                    "name-prefix" -> cn?.startsWith(
                        verifyX509Name, true) == true
                    else -> cn.equals(verifyX509Name, true) ||
                        sans.any { it.equals(verifyX509Name, true) }
                }
                if (!ok) throw java.security.cert.CertificateException(
                    "server certificate name does not match verify-x509-name")
            }
        }
        val tms: Array<TrustManager> = if (verify) {
            val ts = KeyStore.getInstance(KeyStore.getDefaultType()); ts.load(null, null)
            cas.forEachIndexed { i, c -> ts.setCertificateEntry("ca$i", c) }
            val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()); tmf.init(ts)
            val delegates = tmf.trustManagers.filterIsInstance<X509TrustManager>()
            if (delegates.isEmpty()) throw IllegalArgumentException("OpenVPN: no X509 trust manager")
            arrayOf(object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) =
                    delegates.forEach { it.checkClientTrusted(chain, authType) }
                override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                    delegates.forEach { it.checkServerTrusted(chain, authType) }
                    checkLeaf(chain)
                }
                override fun getAcceptedIssuers(): Array<X509Certificate> =
                    delegates.flatMap { it.acceptedIssuers.toList() }.toTypedArray()
            })
        } else {
            arrayOf(object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
                override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) =
                    checkLeaf(chain)
                override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
            })
        }
        ctx.init(kms, tms, SecureRandom())
        return ctx
    }

    private fun derLen(n: Int): ByteArray = when {
        n < 0x80 -> byteArrayOf(n.toByte())
        n < 0x100 -> byteArrayOf(0x81.toByte(), n.toByte())
        n < 0x10000 -> byteArrayOf(0x82.toByte(), (n ushr 8).toByte(), n.toByte())
        else -> byteArrayOf(0x83.toByte(), (n ushr 16).toByte(), (n ushr 8).toByte(), n.toByte())
    }
    private fun tlv(tag: Int, v: ByteArray) = byteArrayOf(tag.toByte()) + derLen(v.size) + v

    private fun wrapPkcs8(algBody: ByteArray, keyDer: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(byteArrayOf(0x02, 0x01, 0x00))
        out.write(tlv(0x30, algBody))
        out.write(tlv(0x04, keyDer))
        return tlv(0x30, out.toByteArray())
    }

    /** Finds the namedCurve OID inside an SEC1 ECPrivateKey ([0] parameters). */
    private fun ecCurveOid(der: ByteArray): ByteArray? {
        var i = 0
        while (i < der.size - 2) {
            if ((der[i].toInt() and 0xFF) == 0xA0 && der[i + 2].toInt() == 0x06) {
                val l = der[i + 3].toInt() and 0xFF
                if (i + 4 + l <= der.size) return der.copyOfRange(i + 2, i + 4 + l)
            }
            i++
        }
        return null
    }
}
