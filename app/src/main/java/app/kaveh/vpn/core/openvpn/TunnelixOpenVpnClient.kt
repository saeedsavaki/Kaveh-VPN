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

import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.IOException
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.TreeMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLEngineResult
import javax.net.ssl.SSLException

/**
 * Built-in OpenVPN 2.x client (TLS mode, `dev tun`): UDP or TCP transport (TCP optionally through an HTTP proxy),
 * reliable control channel with optional tls-auth / tls-crypt, TLS via SSLEngine, key-method 2, PUSH_REQUEST,
 * data channel AES-CBC+HMAC / AES-GCM / ChaCha20-Poly1305 (P_DATA_V1 and V2 with peer-id), pings,
 * compression framing (no compression is ever sent) and key renegotiation.
 */
class TunnelixOpenVpnClient(
    private val profile: TunnelixOvpnProfile,
    private val cfg: TunnelixVpnConfig,
    private val log: TunnelixVpnLogger,
    private val protector: TunnelixSocketProtector = TunnelixSocketProtector.NONE,
    private val platform: String = "android",
) : TunnelixIpTunnel {
    @Volatile override var packetSink: ((ByteArray, Int, Int) -> Unit)? = null
    @Volatile override var onClosed: ((String, Boolean) -> Unit)? = null
    @Volatile override var socketProtected = true; private set
    override val rxBytes = AtomicLong()
    override val txBytes = AtomicLong()
    private val closed = AtomicBoolean(false)
    override val isClosed get() = closed.get()
    @Volatile private var session: Session? = null
    /** v1.5.1: VPN Gate profiles have "#auth-user-pass" commented out, yet many servers reject an empty login and accept
     *  vpn / vpn – so the login is always sent when there is one; on AUTH_FAILED the other choice is tried once. */
    @Volatile var sendCredentials: Boolean = profile.authUserPass || cfg.username.isNotEmpty() || cfg.password.isNotEmpty()

    override fun connect(): TunnelixNegotiatedInfo {
        var last: Exception? = null
        // AUTH_FAILED budget across ALL remotes: at most two
        // credential submissions. The second is only the
        // with/without-login toggle (profiles without
        // auth-user-pass, VPN Gate shape) or one transient
        // retry (auth-user-pass profiles; VPN Gate answers
        // AUTH_FAILED while busy / holding an old session).
        // The old loop retried the same credentials up to
        // 5x per remote — account-lockout fuel.
        var authFailures = 0
        var credentialSubmissions = 0
        // An OTP is single-use: one submission total across
        // every remote/timeout/retry, or it burns.
        val otpSingleUse = profile.staticChallenge &&
            cfg.otp.isNotBlank()
        var toggled = false
        remotes@ for (r in profile.remotes) {
            var attempt = 1
            while (true) {
                if (closed.get()) throw IOException("Cancelled")
                if (authFailures >= MAX_AUTH_SUBMISSIONS) break@remotes
                // Once AUTH_FAILED has been seen, cap actual
                // credential submissions too: a toggle attempt
                // that times out still submitted. Plain
                // multi-remote failover (no AUTH_FAILED yet)
                // is not capped.
                if (sendCredentials && authFailures > 0 &&
                    credentialSubmissions >= MAX_AUTH_SUBMISSIONS)
                    break@remotes
                if (otpSingleUse && credentialSubmissions >= 1)
                    break@remotes
                val s = Session(r)
                session = s
                try {
                    val info = s.run()
                    // Counted only once credentials actually
                    // went on the wire (Session event): a
                    // DNS/TCP/hard-reset failure before
                    // key-method-2 never submitted anything,
                    // and counting it burned the single-use
                    // OTP / auth budget for the next remote.
                    if (s.credentialsSent) credentialSubmissions++
                    return info
                } catch (e: Exception) {
                    if (s.credentialsSent) credentialSubmissions++
                    last = e
                    s.close(e.message ?: "failed", true, quiet = true)
                    val authFail = (e.message ?: "")
                        .startsWith("OpenVPN authentication failed")
                    if (!authFail) {
                        if (profile.remotes.size > 1)
                            log.w("OpenVPN: $r failed: ${e.message}")
                        break
                    }
                    authFailures++
                    val retry = authRetryAllowed(
                        authFailures, profile.authUserPass, toggled)
                    if (!retry || closed.get()) break@remotes
                    // Toggle with/without credentials when the
                    // other auth mode exists: no auth-user-pass
                    // in the profile (Tunnelix VPN Gate shape),
                    // OR a client cert is present. Kaveh's
                    // profile builder inlines the Gate vpn/vpn
                    // login as <auth-user-pass>, which flipped
                    // authUserPass to true and silently killed
                    // the toggle — SoftEther only does X.509
                    // cert auth when username/password are
                    // EMPTY, so a Gate relay rejecting the
                    // password login never got the cert attempt
                    // Tunnelix would have made.
                    val toggle = authToggleAllowed(
                        profile.authUserPass,
                        profile.hasClientCert, toggled)
                    val wait = if (toggle) {
                        toggled = true
                        sendCredentials = !sendCredentials
                        1500L
                    } else 4000L
                    log.w("OpenVPN: the server rejected the login – retrying in ${"%.1f".format(java.util.Locale.US, wait / 1000.0)} s" +
                        if (!toggle) " (transient retry)"
                        else if (sendCredentials) " (with username / password)"
                        else " (without username / password, certificate auth)")
                    try { Thread.sleep(wait) }
                    catch (_: InterruptedException) {
                        throw IOException("Cancelled") }
                    attempt++
                }
            }
        }
        closed.set(true)
        var msg = last?.message ?: "OpenVPN connection failed"
        if (msg.startsWith("OpenVPN authentication failed") && !profile.authUserPass)
            msg = "OpenVPN: the server kept rejecting the login (AUTH_FAILED) – it may be full or still holding an earlier session; try again in a minute or pick another server"
        throw IOException(msg, last)
    }

    override fun disconnect() {
        if (closed.getAndSet(true)) { session?.close("Disconnected by user", false); return }
        session?.close("Disconnected by user", false)
    }

    override fun sendIpPacket(buf: ByteArray, off: Int, len: Int) { session?.sendData(buf, off, len) }

    companion object {
        const val P_HARD_RESET_SERVER_V1 = 2; const val P_SOFT_RESET = 3; const val P_CONTROL = 4; const val P_ACK = 5
        const val P_DATA_V1 = 6; const val P_HARD_RESET_CLIENT_V2 = 7; const val P_HARD_RESET_SERVER_V2 = 8; const val P_DATA_V2 = 9
        /** OCC magic + OCC_EXIT (6): OpenVPN explicit-exit-notify. */
        private val OCC_EXIT = byteArrayOf(0x28, 0x7f, 0x34, 0x6b, 0xd4.toByte(), 0xef.toByte(), 0x7a, 0x81.toByte(), 0x2d, 0x56, 0xb8.toByte(), 0xd3.toByte(), 0xaf.toByte(), 0xc5.toByte(), 0x45, 0x9c.toByte(), 6)
        private val PING = byteArrayOf(0x2a, 0x18, 0x7b, 0xf3.toByte(), 0x64, 0x1e, 0xb4.toByte(), 0xcb.toByte(), 0x07, 0xed.toByte(), 0x2d, 0x0a, 0x98.toByte(), 0x1f, 0xc7.toByte(), 0x48)
        private val rnd = SecureRandom()

        /** Hard cap on AUTH_FAILED credential submissions. */
        internal const val MAX_AUTH_SUBMISSIONS = 2

        /**
         * One pushed route/route-ipv6 option -> (entry,
         * excluded, error). OpenVPN route.c: "default"
         * in any slot means unspecified -- network=
         * default is invalid, netmask=default is /32,
         * gateway=default is the VPN gateway (tunnel
         * route, not excluded), metric=default is 0.
         * route-ipv6 has no netmask slot (prefix
         * [gateway] [metric]): a second arg of
         * "default"/net_gateway/an IPv6 gateway is a
         * /128 host route; a bare numeric second arg
         * stays a prefix extension. Pushed addresses
         * must be IP literals (a hostname would leak
         * via system DNS or an attacker-chosen route).
         */
        internal fun pushedRoute(a: List<String>,
                                 v6: Boolean):
                Triple<String?, Boolean, String?> {
            val host = a.getOrNull(1)
            if (host == null || host == "remote_host")
                return Triple(null, false, null)
            if (host == "default") return Triple(null, false,
                "OpenVPN: server pushed an invalid route " +
                    "'default'")
            val addr = host.substringBefore('/')
            val literalOk = if (v6) isIpv6Literal(addr)
                else isIpv4Literal(addr)
            if (!literalOk) return Triple(null, false,
                "OpenVPN: server pushed a non-IP route " +
                    "'$host'")
            val mask = a.getOrNull(2)
            val gw = if (!v6) a.getOrNull(3)
                else if (!host.contains('/') &&
                    mask?.toIntOrNull()
                        ?.let { it in 0..128 } == true)
                    a.getOrNull(3)
                else mask
            val excluded = gw == "net_gateway"
            if (host.contains('/')) {
                val pfx = host.substringAfter('/')
                    .toIntOrNull()
                val max = if (v6) 128 else 32
                if (pfx == null || pfx !in 0..max)
                    return Triple(null, false,
                        "OpenVPN: server pushed an invalid " +
                            "route '$host'")
                return Triple(host, excluded, null)
            }
            if (mask != null && mask != "default") {
                val p = if (v6) {
                    if (mask == "net_gateway" ||
                        mask.contains(':')) 128
                    else mask.toIntOrNull()
                        ?.takeIf { it in 0..128 }
                } else {
                    if (!mask.contains('.'))
                        mask.toIntOrNull()
                            ?.takeIf { it in 0..32 }
                    else {
                        val bits = mask.split('.')
                            .map { it.toIntOrNull() }
                        if (bits.size != 4 ||
                            bits.any { it == null ||
                                it !in 0..255 }) null
                        else {
                            val v = bits.fold(0L) { acc, b ->
                                (acc shl 8) or
                                    b!!.toLong() }
                            val inv = v.inv() and
                                0xFFFFFFFFL
                            if (inv and (inv + 1) != 0L) null
                            else java.lang.Long
                                .bitCount(v)
                        }
                    }
                }
                if (p == null) return Triple(null, false,
                    "OpenVPN: server pushed an invalid " +
                        "route mask '$mask'")
                return Triple("$host/$p", excluded, null)
            }
            return Triple("$host/${if (v6) 128 else 32}",
                excluded, null)
        }

        /**
         * After [authFailures] AUTH_FAILED answers, may we
         * submit credentials once more? Only below the cap,
         * and the toggle variant only once.
         */
        internal fun authRetryAllowed(authFailures: Int,
                                      authUserPass: Boolean,
                                      toggled: Boolean): Boolean =
            authFailures < MAX_AUTH_SUBMISSIONS &&
                (authUserPass || !toggled)

        /** May the AUTH_FAILED retry flip credentials
         *  on/off instead of resending the same login?
         *  Yes once, when the other mode can authenticate:
         *  profile without auth-user-pass (credentials came
         *  from the app, Tunnelix Gate shape) or a client
         *  certificate is present (SoftEther cert auth
         *  requires empty username/password). */
        internal fun authToggleAllowed(
            authUserPass: Boolean,
            hasClientCert: Boolean,
            toggled: Boolean): Boolean =
            !toggled && (!authUserPass || hasClientCert)

        /**
         * Structural + session validation of a hard-reset
         * reply for [probe]: server opcode, non-zero server
         * session id different from ours, ack array fits,
         * and when acks are present they must ack our
         * packet 0 and carry our session id as the remote
         * session. ackCount=0 replies (some SoftEther
         * builds) are accepted on structure alone — the
         * connected UDP socket already pins the source.
         */
        internal fun probeReplyOk(p: ByteArray,
                                  ourSid: ByteArray): Boolean {
            if (p.size < 14) return false
            val op = (p[0].toInt() and 0xFF) ushr 3
            if (op != P_HARD_RESET_SERVER_V2 &&
                op != P_HARD_RESET_SERVER_V1) return false
            if (p[0].toInt() and 7 != 0) return false
            val sid = p.copyOfRange(1, 9)
            if (sid.all { it.toInt() == 0 }) return false
            if (sid.contentEquals(ourSid)) return false
            val n = p[9].toInt() and 0xFF
            if (n == 0) return true
            if (p.size < 10 + n * 4 + 8 + 4) return false
            var acksOurs = false
            for (i in 0 until n) {
                val o = 10 + i * 4
                val ack = ((p[o].toInt() and 0xFF) shl 24) or
                    ((p[o + 1].toInt() and 0xFF) shl 16) or
                    ((p[o + 2].toInt() and 0xFF) shl 8) or
                    (p[o + 3].toInt() and 0xFF)
                if (ack == 0) acksOurs = true
            }
            if (!acksOurs) return false
            val remoteSid = p.copyOfRange(10 + n * 4, 18 + n * 4)
            return remoteSid.contentEquals(ourSid)
        }

        fun ciphersAvailable(): List<String> = TunnelixOvpnProfile.SUPPORTED_CIPHERS.filter { c ->
            if (c != "CHACHA20-POLY1305") true else runCatching { Cipher.getInstance("ChaCha20-Poly1305") }.isSuccess
        }

        /**
         * Liveness check without downloading a profile: sends P_CONTROL_HARD_RESET_CLIENT_V2 and waits for the server's
         * reset reply. Returns the round-trip time in ms; throws when nothing answers. [profile] adds tls-auth/tls-crypt.
         */
        fun probe(host: String, port: Int, tcp: Boolean, timeoutMs: Int = 5000, profile: TunnelixOvpnProfile? = null,
                  protector: TunnelixSocketProtector = TunnelixSocketProtector.NONE): Int {
            val wrap = profile?.let { TlsWrapper.of(it) }
            val sid = ByteArray(8).also { rnd.nextBytes(it) }
            val plain = byteArrayOf((P_HARD_RESET_CLIENT_V2 shl 3).toByte()) + sid + byteArrayOf(0, 0, 0, 0, 0)
            val pkt = wrap?.wrap(plain) ?: plain
            val addr = TunnelixHostResolver.resolve(host, "ovpn").let { a -> a.firstOrNull { it is Inet4Address } ?: a.first() }
            val t0 = System.nanoTime()
            fun check(r: ByteArray): Int {
                // tls-auth/tls-crypt unwrap failure is a failed
                // probe, never a fallback to parsing the raw
                // (unauthenticated) bytes. Empty/short replies
                // are failures, not p[0] crashes.
                val p = if (wrap != null) wrap.unwrap(r)
                    ?: throw IOException(
                        "Reply failed tls-auth/tls-crypt unwrap")
                    else r
                if (!probeReplyOk(p, sid))
                    throw IOException("Unexpected reply")
                return ((System.nanoTime() - t0) / 1_000_000).toInt().coerceAtLeast(1)
            }
            if (tcp) {
                Socket().use { s ->
                    s.soTimeout = timeoutMs
                    // Fail closed: an unprotected probe socket
                    // would route through the live VPN (false
                    // positive) or leak the probe direct.
                    if (!protector.protect(s))
                        throw IOException(
                            "Could not protect the probe socket")
                    s.connect(InetSocketAddress(addr, port), timeoutMs)
                    s.getOutputStream().write(byteArrayOf((pkt.size ushr 8).toByte(), pkt.size.toByte()) + pkt)
                    val inp = DataInputStream(s.getInputStream())
                    val n = inp.readUnsignedShort()
                    val r = ByteArray(n); inp.readFully(r)
                    return check(r)
                }
            }
            DatagramSocket().use { s ->
                if (!protector.protect(s))
                    throw IOException(
                        "Could not protect the probe socket")
                // Connected socket: the OS drops datagrams from
                // any other source — an unconnected socket
                // accepted a hard-reset-looking packet from
                // anyone as proof the server is alive.
                s.connect(addr, port)
                val buf = ByteArray(2048)
                val deadline = System.currentTimeMillis() +
                    timeoutMs
                // Fresh session id per attempt, timed from
                // ITS send: reusing one packet meant a
                // reply to attempt 1 arriving after the
                // retransmit was timed from attempt 2
                // (fake-low RTT) or from attempt 1
                // (inflated). Invalid replies keep the
                // wait going instead of failing the probe.
                var attempt = 0
                while (System.currentTimeMillis() < deadline &&
                    attempt < 3) {
                    attempt++
                    val attemptSid = ByteArray(8)
                        .also { rnd.nextBytes(it) }
                    val attemptPlain = byteArrayOf(
                        (P_HARD_RESET_CLIENT_V2 shl 3)
                            .toByte()) + attemptSid +
                        byteArrayOf(0, 0, 0, 0, 0)
                    val attemptPkt = wrap?.wrap(attemptPlain)
                        ?: attemptPlain
                    val sentAt = System.nanoTime()
                    s.send(DatagramPacket(attemptPkt,
                        attemptPkt.size))
                    val attemptDeadline =
                        System.currentTimeMillis() +
                            maxOf(500L,
                                (deadline -
                                    System.currentTimeMillis()) /
                                    (4 - attempt))
                    while (System.currentTimeMillis() <
                        attemptDeadline) {
                        s.soTimeout = maxOf(1L,
                            attemptDeadline -
                                System.currentTimeMillis())
                            .toInt()
                        try {
                            val dp = DatagramPacket(buf,
                                buf.size)
                            s.receive(dp)
                            val r = buf.copyOf(dp.length)
                            val pp = if (wrap != null)
                                wrap.unwrap(r) ?: continue
                                else r
                            if (probeReplyOk(pp, attemptSid))
                                return ((System.nanoTime() -
                                    sentAt) / 1_000_000)
                                    .toInt().coerceAtLeast(1)
                        } catch (_: java.net
                            .SocketTimeoutException) {
                            break
                        } catch (_: java.net
                            .PortUnreachableException) {
                            break
                        }
                    }
                }
            }
            throw IOException("No answer")
        }

        /** Advertised tun-mtu ceiling: we offer link-mtu 1559 /
         *  tun-mtu 1500 in key-method 2, so a pushed jumbo
         *  tun-mtu is clamped to that link budget and to the
         *  user cap, whichever is smaller. */
        internal fun negotiatedMtu(cfgMtu: Int, tunMtu: Int): Int =
            minOf(cfgMtu, tunMtu, 1500).coerceIn(576, 1500)

        /**
         * Client-initiated renegotiation delay. reneg-sec 0
         * disables it (null; the packet-id threshold in
         * timers still forces a rekey before nonce reuse).
         * Small values are floored: reneg-sec <100 used to
         * renegotiate every ~60 s forever.
         */
        internal fun renegDelayMs(renegSec: Int): Long? =
            if (renegSec <= 0) null
            else (maxOf(renegSec, 300) - 100) * 1000L

        /** Control-channel reliable window: packet ids more
         *  than 64 ahead of recvNext (or far behind it) are
         *  dropped, bounding recvBuf/toAck against a peer
         *  spraying future ids. */
        internal const val CTL_WINDOW = 64
        internal enum class CtlPid { NEW, DUPLICATE, DROP }
        internal fun ctlPidAction(mpid: Int, recvNext: Int,
                                  buffered: Boolean): CtlPid = when {
            mpid < 0 -> CtlPid.DROP
            mpid > recvNext + CTL_WINDOW -> CtlPid.DROP
            mpid < recvNext - CTL_WINDOW -> CtlPid.DROP
            buffered || mpid < recvNext -> CtlPid.DUPLICATE
            else -> CtlPid.NEW
        }

        /** TLS 1.0 PRF (P_MD5 xor P_SHA1) used by OpenVPN's key-method 2 key expansion. */
        fun prf(secret: ByteArray, label: String, seed: ByteArray, len: Int): ByteArray {
            val half = (secret.size + 1) / 2
            val s1 = secret.copyOfRange(0, half); val s2 = secret.copyOfRange(secret.size - half, secret.size)
            val ls = label.toByteArray(Charsets.US_ASCII) + seed
            val a = pHash("HmacMD5", s1, ls, len); val b = pHash("HmacSHA1", s2, ls, len)
            return ByteArray(len) { (a[it].toInt() xor b[it].toInt()).toByte() }
        }

        private fun pHash(alg: String, secret: ByteArray, seed: ByteArray, len: Int): ByteArray {
            val mac = Mac.getInstance(alg); mac.init(SecretKeySpec(secret, alg))
            val out = ByteArrayOutputStream()
            var a = seed
            while (out.size() < len) {
                a = mac.doFinal(a)
                mac.update(a); mac.update(seed); out.write(mac.doFinal())
            }
            return out.toByteArray().copyOf(len)
        }

        internal fun hmacAlg(auth: String) = when (auth.uppercase()) {
            "MD5" -> "HmacMD5"; "SHA256" -> "HmacSHA256"; "SHA384" -> "HmacSHA384"; "SHA512" -> "HmacSHA512"; else -> "HmacSHA1"
        }
        internal fun hmacLen(auth: String) = when (auth.uppercase()) {
            "MD5" -> 16; "SHA256" -> 32; "SHA384" -> 48; "SHA512" -> 64; else -> 20
        }
    }

    // =============================================================== control-channel wrapping (tls-auth / tls-crypt)

    internal class TlsWrapper private constructor(
        private val crypt: Boolean, private val alg: String, private val hlen: Int,
        private val outHmac: ByteArray, private val inHmac: ByteArray, private val outKey: ByteArray?, private val inKey: ByteArray?,
    ) {
        private var pid = 0
        // Inbound anti-replay window over packet-id:
        // tls-auth/crypt promise it, but pid/timestamp
        // were read and never checked, so a captured
        // control packet could be replayed to reset the
        // session. Retransmits get fresh pids (wrap is
        // called per send), so a window is safe.
        private var inPidHighest = 0L
        private var inPidBitmap = 0L
        @Synchronized private fun pidAcceptable(
                inPid: Long): Boolean {
            if (inPid <= 0) return false
            if (inPid > inPidHighest) {
                val shift = inPid - inPidHighest
                inPidBitmap = if (shift >= 64) 1L
                    else (inPidBitmap shl shift.toInt()) or 1L
                inPidHighest = inPid
                return true
            }
            val back = inPidHighest - inPid
            if (back >= 64) return false
            val bit = 1L shl back.toInt()
            if (inPidBitmap and bit != 0L) return false
            inPidBitmap = inPidBitmap or bit
            return true
        }
        private fun pidOf(pt: ByteArray): Long =
            ((pt[0].toLong() and 0xff) shl 24) or
                ((pt[1].toLong() and 0xff) shl 16) or
                ((pt[2].toLong() and 0xff) shl 8) or
                (pt[3].toLong() and 0xff)
        private fun mac(key: ByteArray, vararg parts: ByteArray): ByteArray {
            val m = Mac.getInstance(alg); m.init(SecretKeySpec(key, alg)); parts.forEach { m.update(it) }; return m.doFinal()
        }
        private fun ctr(key: ByteArray, iv: ByteArray, data: ByteArray): ByteArray {
            val c = Cipher.getInstance("AES/CTR/NoPadding"); c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv.copyOf(16)))
            return c.doFinal(data)
        }

        @Synchronized fun wrap(p: ByteArray): ByteArray {
            val hdr = p.copyOfRange(0, 9); val rest = p.copyOfRange(9, p.size)
            pid++
            val t = (System.currentTimeMillis() / 1000).toInt()
            val pt = byteArrayOf((pid ushr 24).toByte(), (pid ushr 16).toByte(), (pid ushr 8).toByte(), pid.toByte(),
                (t ushr 24).toByte(), (t ushr 16).toByte(), (t ushr 8).toByte(), t.toByte())
            return if (!crypt) {
                val h = mac(outHmac, pt, hdr, rest)
                hdr + h + pt + rest
            } else {
                val tag = mac(outHmac, hdr, pt, rest)
                hdr + pt + tag + ctr(outKey!!, tag, rest)
            }
        }

        fun unwrap(p: ByteArray): ByteArray? {
            try {
                if (p.size < 9 + 8 + hlen) return null
                val hdr = p.copyOfRange(0, 9)
                return if (!crypt) {
                    val h = p.copyOfRange(9, 9 + hlen); val pt = p.copyOfRange(9 + hlen, 17 + hlen); val rest = p.copyOfRange(17 + hlen, p.size)
                    if (!MessageDigest.isEqual(h, mac(inHmac, pt, hdr, rest))) null
                    else if (!pidAcceptable(pidOf(pt))) null
                    else hdr + rest
                } else {
                    val pt = p.copyOfRange(9, 17); val tag = p.copyOfRange(17, 49); val ct = p.copyOfRange(49, p.size)
                    val rest = ctr(inKey!!, tag, ct)
                    if (!MessageDigest.isEqual(tag, mac(inHmac, hdr, pt, rest))) null
                    else if (!pidAcceptable(pidOf(pt))) null
                    else hdr + rest
                }
            } catch (_: Exception) { return null }
        }

        companion object {
            fun of(pr: TunnelixOvpnProfile): TlsWrapper? {
                pr.tlsCrypt?.let { k ->
                    // client = KEY_DIRECTION_INVERSE: send with key[1], receive with key[0]
                    return TlsWrapper(true, "HmacSHA256", 32, k.copyOfRange(192, 224), k.copyOfRange(64, 96), k.copyOfRange(128, 160), k.copyOfRange(0, 32))
                }
                val k = pr.tlsAuth ?: return null
                val alg = hmacAlg(pr.auth); val hl = hmacLen(pr.auth)
                val (o, i) = when (pr.keyDirection) { 1 -> 192 to 64; 0 -> 64 to 192; else -> 64 to 64 }
                return TlsWrapper(false, alg, hl, k.copyOfRange(o, o + hl), k.copyOfRange(i, i + hl), null, null)
            }
        }
    }

    // =============================================================== TLS over the control channel

    private class TlsPump(val engine: SSLEngine) {
        private var netIn: ByteBuffer = ByteBuffer.allocate(engine.session.packetBufferSize * 2)
        private var appIn: ByteBuffer = ByteBuffer.allocate(engine.session.applicationBufferSize + 64)
        private val pendingApp = ArrayDeque<ByteBuffer>()
        val netOut = ByteArrayOutputStream()
        val plain = ByteArrayOutputStream()
        var handshakeDone = false

        fun start() { engine.beginHandshake(); pump() }
        fun feed(b: ByteArray) {
            // Unbounded netIn/plain = authenticated-server
            // memory DoS (endless incomplete TLS record /
            // control text without NUL).
            if (netIn.position() + b.size > 256 * 1024 ||
                plain.size() > 256 * 1024)
                throw SSLException(
                    "TLS control buffer too large")
            if (netIn.remaining() < b.size) {
                val n = ByteBuffer.allocate(netIn.position() + b.size + engine.session.packetBufferSize)
                netIn.flip(); n.put(netIn); netIn = n
            }
            netIn.put(b); pump()
        }
        fun write(b: ByteArray) { pendingApp.addLast(ByteBuffer.wrap(b)); pump() }

        private fun pump() {
            var guard = 0
            while (guard++ < 1000) {
                val hs = engine.handshakeStatus
                val progress = when {
                    hs == SSLEngineResult.HandshakeStatus.NEED_TASK -> { while (true) { val t = engine.delegatedTask ?: break; t.run() }; true }
                    hs == SSLEngineResult.HandshakeStatus.NEED_WRAP -> { wrap(ByteBuffer.allocate(0)); true }
                    hs == SSLEngineResult.HandshakeStatus.NEED_UNWRAP -> unwrap()
                    hs == SSLEngineResult.HandshakeStatus.NOT_HANDSHAKING || hs == SSLEngineResult.HandshakeStatus.FINISHED -> {
                        var p = false
                        if (pendingApp.isNotEmpty()) {
                            val b = pendingApp.first(); wrap(b); if (!b.hasRemaining()) pendingApp.removeFirst(); p = true
                        }
                        if (netIn.position() > 0 && unwrap()) p = true
                        p
                    }
                    else -> unwrap() // NEED_UNWRAP_AGAIN (Java 9+)
                }
                if (!progress) break
            }
        }

        private fun wrap(src: ByteBuffer) {
            val out = ByteBuffer.allocate(engine.session.packetBufferSize + 256)
            val r = engine.wrap(src, out)
            if (r.handshakeStatus == SSLEngineResult.HandshakeStatus.FINISHED) handshakeDone = true
            out.flip(); netOut.write(out.array(), 0, out.limit())
            if (r.status == SSLEngineResult.Status.CLOSED) throw SSLException("TLS session closed")
        }

        private fun unwrap(): Boolean {
            if (netIn.position() == 0) return false
            netIn.flip()
            val r = try { engine.unwrap(netIn, appIn) } finally { netIn.compact() }
            when (r.status) {
                SSLEngineResult.Status.BUFFER_UNDERFLOW -> return false
                SSLEngineResult.Status.BUFFER_OVERFLOW -> {
                    val n = ByteBuffer.allocate(appIn.capacity() * 2); appIn.flip(); n.put(appIn); appIn = n; return true
                }
                SSLEngineResult.Status.CLOSED -> throw SSLException("TLS closed by the server")
                else -> {}
            }
            if (r.handshakeStatus == SSLEngineResult.HandshakeStatus.FINISHED) handshakeDone = true
            if (appIn.position() > 0) { appIn.flip(); plain.write(appIn.array(), 0, appIn.limit()); appIn.clear() }
            return r.bytesConsumed() > 0 || r.bytesProduced() > 0
        }
    }

    // =============================================================== data channel keys

    /**
     * Sliding anti-replay window over the 32-bit data-channel
     * packet id (OpenVPN replay-window). Checked only AFTER
     * MAC/tag verification, so a forged packet cannot burn a
     * legitimate packet's id.
     */
    internal class ReplayWindow(private val size: Int = 1024) {
        private var highest = -1L
        private val bits = LongArray((size + 63) / 64)
        @Synchronized fun checkAndMark(pid: Long): Boolean {
            if (pid < 0 || pid > 0xFFFFFFFFL) return false
            if (pid > highest) {
                val shift = pid - highest
                if (highest < 0 || shift >= size) bits.fill(0)
                else {
                    // shift bitmap left by `shift` (bit i = highest-i)
                    val words = (shift / 64).toInt()
                    val rem = (shift % 64).toInt()
                    for (i in bits.lastIndex downTo 0) {
                        var v = 0L
                        val src = i - words
                        if (src >= 0) {
                            v = bits[src] shl rem
                            if (rem != 0 && src > 0)
                                v = v or (bits[src - 1] ushr (64 - rem))
                        }
                        bits[i] = v
                    }
                }
                highest = pid
                bits[0] = bits[0] or 1L
                return true
            }
            val diff = (highest - pid).toInt()
            if (diff >= size) return false
            val word = diff / 64; val bit = 1L shl (diff % 64)
            if (bits[word] and bit != 0L) return false
            bits[word] = bits[word] or bit
            return true
        }
    }

    internal class DataKey(val keyId: Int, val cipherName: String, auth: String, kb: ByteArray, @Volatile var peerId: Int) {
        val aead = cipherName.endsWith("GCM") || cipherName == "CHACHA20-POLY1305"
        private val chacha = cipherName == "CHACHA20-POLY1305"
        private val keyLen = when { chacha -> 32; cipherName.startsWith("AES-128") -> 16; cipherName.startsWith("AES-192") -> 24; else -> 32 }
        private val hAlg = hmacAlg(auth); private val hLen = hmacLen(auth)
        private val encKey = SecretKeySpec(kb.copyOfRange(0, keyLen), if (chacha) "ChaCha20" else "AES")
        private val decKey = SecretKeySpec(kb.copyOfRange(128, 128 + keyLen), if (chacha) "ChaCha20" else "AES")
        private val encIv = kb.copyOfRange(64, 72); private val decIv = kb.copyOfRange(192, 200)
        private val encMac: Mac? = if (aead) null else Mac.getInstance(hAlg).also { it.init(SecretKeySpec(kb.copyOfRange(64, 64 + hLen), hAlg)) }
        private val decMac: Mac? = if (aead) null else Mac.getInstance(hAlg).also { it.init(SecretKeySpec(kb.copyOfRange(192, 192 + hLen), hAlg)) }
        private val trans = if (chacha) "ChaCha20-Poly1305" else if (aead) "AES/GCM/NoPadding" else "AES/CBC/PKCS5Padding"
        private val enc: Cipher = Cipher.getInstance(trans)
        private val dec: Cipher = Cipher.getInstance(trans)
        private var pid = 0L
        val createdAt = System.currentTimeMillis()
        private val replay = ReplayWindow()
        /** Outgoing packet id so far (reneg threshold check). */
        @Synchronized fun txPid(): Long = pid

        private fun header(): ByteArray = if (peerId >= 0) byteArrayOf(((P_DATA_V2 shl 3) or keyId).toByte(), (peerId ushr 16).toByte(), (peerId ushr 8).toByte(), peerId.toByte())
            else byteArrayOf(((P_DATA_V1 shl 3) or keyId).toByte())

        /**
         * Null when the 32-bit packet id is exhausted: wrapping
         * would reuse the AEAD nonce (pid||iv) under the same
         * key. Callers must renegotiate / fail, never send.
         * timers() starts renegotiation far below this.
         */
        @Synchronized fun encrypt(data: ByteArray, off: Int, len: Int): ByteArray? {
            if (pid >= 0xFFFFFFFFL) return null
            val p = ++pid
            val pidB = byteArrayOf((p ushr 24).toByte(), (p ushr 16).toByte(), (p ushr 8).toByte(), p.toByte())
            val hdr = header()
            if (aead) {
                val nonce = pidB + encIv
                if (chacha) enc.init(Cipher.ENCRYPT_MODE, encKey, IvParameterSpec(nonce)) else enc.init(Cipher.ENCRYPT_MODE, encKey, GCMParameterSpec(128, nonce))
                if (peerId >= 0) enc.updateAAD(hdr)
                enc.updateAAD(pidB)
                val ctTag = enc.doFinal(data, off, len)
                val ctLen = ctTag.size - 16
                val out = ByteArray(hdr.size + 4 + ctTag.size)
                System.arraycopy(hdr, 0, out, 0, hdr.size); System.arraycopy(pidB, 0, out, hdr.size, 4)
                System.arraycopy(ctTag, ctLen, out, hdr.size + 4, 16)
                System.arraycopy(ctTag, 0, out, hdr.size + 20, ctLen)
                return out
            }
            val iv = ByteArray(16).also { rnd.nextBytes(it) }
            enc.init(Cipher.ENCRYPT_MODE, encKey, IvParameterSpec(iv))
            val pt = ByteArray(4 + len); System.arraycopy(pidB, 0, pt, 0, 4); System.arraycopy(data, off, pt, 4, len)
            val ct = enc.doFinal(pt)
            encMac!!.update(iv); encMac.update(ct)
            val h = encMac.doFinal()
            return hdr + h + iv + ct
        }

        /** Returns the plaintext payload (without packet-id) or null when authentication fails. */
        @Synchronized fun decrypt(p: ByteArray, len: Int): ByteArray? = try {
            val op = (p[0].toInt() and 0xFF) ushr 3
            val h = if (op == P_DATA_V2) 4 else 1
            if (aead) {
                if (len < h + 20) null else {
                    val nonce = p.copyOfRange(h, h + 4) + decIv
                    if (chacha) dec.init(Cipher.DECRYPT_MODE, decKey, IvParameterSpec(nonce)) else dec.init(Cipher.DECRYPT_MODE, decKey, GCMParameterSpec(128, nonce))
                    if (op == P_DATA_V2) dec.updateAAD(p, 0, 4)
                    dec.updateAAD(p, h, 4)
                    val ctLen = len - h - 20
                    val buf = ByteArray(ctLen + 16)
                    System.arraycopy(p, h + 20, buf, 0, ctLen); System.arraycopy(p, h + 4, buf, ctLen, 16)
                    val pt = dec.doFinal(buf) // tag verified here
                    val rpid = ((p[h].toInt() and 0xFF).toLong() shl 24) or
                        ((p[h + 1].toInt() and 0xFF).toLong() shl 16) or
                        ((p[h + 2].toInt() and 0xFF).toLong() shl 8) or
                        (p[h + 3].toInt() and 0xFF).toLong()
                    if (!replay.checkAndMark(rpid)) null else pt
                }
            } else {
                if (len < h + hLen + 16 + 16) null else {
                    decMac!!.update(p, h + hLen, len - h - hLen)
                    val mac = decMac.doFinal()
                    var diff = 0
                    for (i in 0 until hLen) diff = diff or (mac[i].toInt() xor p[h + i].toInt())
                    if (diff != 0) null else {
                        dec.init(Cipher.DECRYPT_MODE, decKey, IvParameterSpec(p, h + hLen, 16))
                        val pt = dec.doFinal(p, h + hLen + 16, len - h - hLen - 16)
                        if (pt.size < 4) null else {
                            // MAC already verified above; only now
                            // may the packet id enter the window.
                            val rpid = ((pt[0].toInt() and 0xFF).toLong() shl 24) or
                                ((pt[1].toInt() and 0xFF).toLong() shl 16) or
                                ((pt[2].toInt() and 0xFF).toLong() shl 8) or
                                (pt[3].toInt() and 0xFF).toLong()
                            if (!replay.checkAndMark(rpid)) null
                            else pt.copyOfRange(4, pt.size)
                        }
                    }
                }
            }
        } catch (_: Exception) { null }
    }

    // =============================================================== one connection attempt to one remote

    private inner class Session(val remote: TunnelixOvpnRemote) {
        private val exec: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor { r -> Thread(r, "ovpn-ctl").apply { isDaemon = true } }
        private val done = AtomicBoolean(false)
        private val ready = CountDownLatch(1)
        @Volatile private var established = false
        @Volatile private var failure: String? = null
        /** True once the initial key-method-2 carrying
         *  credentials was written to the control channel.
         *  connect() counts a credential submission (OTP /
         *  auth cap) from this event, never before run(). */
        @Volatile var credentialsSent = false
            private set
        private var udp: DatagramSocket? = null
        private var tcp: Socket? = null
        private var tcpOut: OutputStream? = null
        private val writeLock = Any()
        private var serverAddr: InetAddress? = null
        private val wrapper = TlsWrapper.of(profile)
        private val localSid = ByteArray(8).also { rnd.nextBytes(it) }
        private var remoteSid: ByteArray? = null
        private val keys = HashMap<Int, KeyState>()
        private var nextKeyId = 1
        @Volatile private var current: DataKey? = null
        @Volatile private var previous: DataKey? = null
        private var cipher = (profile.dataCiphers.firstOrNull { it in ciphersAvailable() } ?: profile.cipher)
        /** Effective HMAC auth: profile value, replaced by a
         *  validated PUSH_REPLY auth (CBC data channel). */
        private var auth = profile.auth
        /** Ciphers this session may use: the profile's explicit
         *  data-ciphers list when restricted, else everything
         *  supported (NCP negotiation as before). */
        private fun advertisedCiphers(): List<String> {
            if (profile.dataCiphersRestricted)
                return profile.dataCiphers
                    .filter { it in ciphersAvailable() }
            // Default advertisement is AEAD-only: offering
            // CBC let a server downgrade a GCM profile to
            // AES-128-CBC. CBC is offered only when the
            // profile itself asks for it.
            val profileWantsCbc =
                profile.cipher.endsWith("CBC") ||
                    profile.dataCiphers.any {
                        it.endsWith("CBC") }
            return (profile.dataCiphers + ciphersAvailable())
                .distinct()
                .filter { it in ciphersAvailable() }
                .filter { profileWantsCbc ||
                    !it.endsWith("CBC") }
        }
        @Volatile private var compression: String? = profile.compression
        private var peerId = -1
        private var pingSec = profile.pingSec?.let { if (it == 0) 0 else it.coerceIn(1, 120) } ?: 10
        private var pingRestartSec = profile.pingRestartSec?.let { if (it == 0) 0 else it.coerceIn(10, 600) } ?: 60
        private var renegSec = profile.renegSec?.coerceIn(0, 86400) ?: 3600 // 0 = disabled, honoured
        @Volatile private var lastRx = System.currentTimeMillis()
        @Volatile private var lastTx = System.currentTimeMillis()
        private var pushParts = ArrayList<String>()
        private var pushTries = 0
        private var info: TunnelixNegotiatedInfo? = null
        private var tlsDesc = ""
        private var renegAt = 0L
        private var warnedComp = false
        private var keyHandshakeStart = 0L

        private inner class Out(val op: Int, val payload: ByteArray) { var sentAt = 0L; var tries = 0; var timeout = 2000L }

        private inner class KeyState(val id: Int) {
            var sendPid = 0
            val unacked = TreeMap<Int, Out>()
            /** P_CONTROL payloads waiting for the previous
             *  one to be acked (see sendCtl: SoftEther
             *  drops out-of-order control packets). */
            val ctlQueue = ArrayDeque<ByteArray>()
            var recvNext = 0
            val recvBuf = TreeMap<Int, Pair<Int, ByteArray>>()
            val toAck = ArrayList<Int>()
            var tls: TlsPump? = null
            var ourResetAcked = false
            var peerResetSeen = false
            var keySent = false
            var keyDone = false
            var keyBlock: ByteArray? = null
            val preMaster = ByteArray(48).also { rnd.nextBytes(it) }
            val cr1 = ByteArray(32).also { rnd.nextBytes(it) }
            val cr2 = ByteArray(32).also { rnd.nextBytes(it) }
            var plainPos = 0
            val started = System.currentTimeMillis()
        }

        fun run(): TunnelixNegotiatedInfo {
            log.i("OpenVPN: connecting to $remote (cipher ${profile.dataCiphers.joinToString("/").ifEmpty { profile.cipher }}, auth ${profile.auth}${if (profile.tlsCrypt != null) ", tls-crypt" else if (profile.tlsAuth != null) ", tls-auth" else ""})")
            openTransport()
            Thread(::readLoop, "ovpn-rx").apply { isDaemon = true }.start()
            exec.execute { safe {
                val ks = KeyState(0); keys[0] = ks
                sendCtl(ks, P_HARD_RESET_CLIENT_V2, ByteArray(0))
                keyHandshakeStart = System.currentTimeMillis()
            } }
            exec.scheduleWithFixedDelay({ safe { timers() } }, 300, 300, TimeUnit.MILLISECONDS)
            exec.schedule({ if (!established && !done.get()) fail(
                if (remoteSid == null)
                    "No answer from the OpenVPN server at $remote"
                else "OpenVPN negotiation timed out " +
                    "(stage: " + negotiationStage() + ")") },
                (if (remote.tcp) cfg.connectTimeoutMs + 25000 else 30000).toLong(), TimeUnit.MILLISECONDS)
            exec.schedule({ if (remoteSid == null && !done.get()) fail("No answer from the OpenVPN server at $remote") }, 12, TimeUnit.SECONDS)
            ready.await()
            if (!established) throw IOException(failure ?: "Cancelled")
            return info!!
        }

        // ------------------------------------------------------------ transport

        private fun openTransport() {
            val timeout = cfg.connectTimeoutMs
            if (remote.tcp) {
                val s = Socket(); tcp = s
                s.tcpNoDelay = true; s.soTimeout = timeout; s.keepAlive = true
                // Fail closed BEFORE connect: an unprotected
                // transport socket routes through the TUN it is
                // supposed to carry (loop) or leaks direct.
                socketProtected = try { protector.protect(s) }
                    catch (e: Exception) { false }
                if (!socketProtected) {
                    try { s.close() } catch (_: Exception) {}
                    throw IOException(
                        "Could not protect the OpenVPN socket from VPN routing")
                }
                if (cfg.proxyEnabled && cfg.proxyHost.isNotBlank()) {
                    val pa = resolve(cfg.proxyHost)
                    log.i("OpenVPN: connecting through HTTP proxy ${cfg.proxyHost}:${cfg.proxyPort}")
                    s.connect(InetSocketAddress(pa, cfg.proxyPort), timeout)
                    serverAddr = pa
                    httpConnect(s)
                } else {
                    val a = resolve(remote.host); serverAddr = a
                    s.connect(InetSocketAddress(a, remote.port), timeout)
                }
                s.soTimeout = 0
                tcpOut = s.getOutputStream()
                log.d("OpenVPN: TCP connected ${s.localSocketAddress} -> ${s.remoteSocketAddress}")
            } else {
                if (cfg.proxyEnabled && cfg.proxyHost.isNotBlank()) log.w("OpenVPN over UDP cannot use the HTTP proxy – connecting directly")
                val a = resolve(remote.host); serverAddr = a
                // a fresh local port per attempt: SoftEther binds a UDP session to address:port and ignores the exit notice
                val s = DatagramSocket(); udp = s
                socketProtected = try { protector.protect(s) }
                    catch (e: Exception) { false }
                if (!socketProtected) {
                    try { s.close() } catch (_: Exception) {}
                    throw IOException(
                        "Could not protect the OpenVPN socket from VPN routing")
                }
                s.connect(a, remote.port)
                s.receiveBufferSize = 1 shl 20; s.sendBufferSize = 1 shl 20
                log.d("OpenVPN: UDP socket ${s.localSocketAddress} -> ${a.hostAddress}:${remote.port}")
            }
        }

        private fun resolve(h: String): InetAddress {
            val all = TunnelixHostResolver.resolve(h, "ovpn")
            return all.firstOrNull { it is Inet4Address } ?: all.first()
        }

        private fun httpConnect(s: Socket) {
            // Host goes raw into the CONNECT request line:
            // a profile host with spaces/CTL would inject
            // extra request lines into the proxy request.
            require(remote.host.none {
                it.isWhitespace() || it.code < 0x20 ||
                    it.code == 0x7f }) { "bad remote host" }
            val target = (if (remote.host.contains(':')) "[${remote.host}]" else remote.host) + ":${remote.port}"
            val sb = StringBuilder("CONNECT $target HTTP/1.1\r\nHost: $target\r\nUser-Agent: Tunnelix\r\n")
            if (cfg.proxyUser.isNotEmpty()) sb.append("Proxy-Authorization: Basic ").append(base64("${cfg.proxyUser}:${cfg.proxyPass}".toByteArray())).append("\r\n")
            sb.append("\r\n")
            s.getOutputStream().write(sb.toString().toByteArray(Charsets.ISO_8859_1))
            val ins = s.getInputStream(); val head = StringBuilder(); var st = 0
            while (st < 4 && head.length < 16384) {
                val c = ins.read(); if (c < 0) throw IOException("Proxy closed the connection")
                head.append(c.toChar())
                st = when { c == 13 && (st == 0 || st == 2) -> st + 1; c == 10 && (st == 1 || st == 3) -> st + 1; else -> 0 }
            }
            val status = head.lineSequence().first()
            if (!Regex("^HTTP/\\d(\\.\\d)? 200").containsMatchIn(status)) throw IOException("Proxy refused CONNECT: $status")
        }

        private fun sendRaw(p: ByteArray) {
            try {
                if (udp != null) udp!!.send(DatagramPacket(p, p.size))
                else synchronized(writeLock) {
                    val o = tcpOut ?: return
                    val f = ByteArray(p.size + 2); f[0] = (p.size ushr 8).toByte(); f[1] = p.size.toByte()
                    System.arraycopy(p, 0, f, 2, p.size); o.write(f); o.flush()
                }
                lastTx = System.currentTimeMillis()
            } catch (e: IOException) {
                if (!done.get()) exec.execute { fail("Send failed: ${e.message}") }
            }
        }

        private fun readLoop() {
            try {
                if (udp != null) {
                    val buf = ByteArray(65536)
                    val dp = DatagramPacket(buf, buf.size)
                    while (!done.get()) {
                        dp.setData(buf); udp!!.receive(dp)
                        onPacket(buf, dp.length)
                    }
                } else {
                    val inp = DataInputStream(BufferedInputStream(tcp!!.getInputStream(), 65536))
                    val buf = ByteArray(65536)
                    while (!done.get()) {
                        val n = inp.readUnsignedShort()
                        inp.readFully(buf, 0, n)
                        onPacket(buf, n)
                    }
                }
            } catch (e: Exception) {
                if (!done.get()) exec.execute { fail("Connection lost: ${e.message ?: e.javaClass.simpleName}") }
            }
        }

        private fun onPacket(buf: ByteArray, n: Int) {
            if (n < 1) return
            val op = (buf[0].toInt() and 0xFF) ushr 3
            // lastRx (ping-restart) is updated only after
            // authentication: data MAC/tag+replay in onData,
            // tls-auth/tls-crypt unwrap + session/window check
            // in onControl. Spoofed garbage used to reset the
            // dead-peer timer forever.
            if (op == P_DATA_V1 || op == P_DATA_V2) { onData(buf, n); return }
            val copy = buf.copyOf(n)
            exec.execute { safe { onControl(copy) } }
        }

        // ------------------------------------------------------------ data channel

        private fun onData(buf: ByteArray, n: Int) {
            val kid = buf[0].toInt() and 7
            val k = current?.takeIf { it.keyId == kid } ?: previous?.takeIf { it.keyId == kid } ?: return
            var pt = k.decrypt(buf, n) ?: return
            lastRx = System.currentTimeMillis() // authenticated
            pt = uncompress(pt) ?: return
            if (pt.size == 16 && pt.contentEquals(PING)) return
            if (!established || pt.isEmpty()) return
            rxBytes.addAndGet(pt.size.toLong())
            try { packetSink?.invoke(pt, 0, pt.size) } catch (e: Exception) { log.w("Tunnel write error: ${e.message}") }
        }

        private fun uncompress(p: ByteArray): ByteArray? {
            val c = compression ?: return p
            if (p.isEmpty()) return p
            val b0 = p[0].toInt() and 0xFF
            when (c) {
                "lzo" -> return when (b0) { 0xFA -> p.copyOfRange(1, p.size); else -> compressedDrop(b0) }
                "stub-v2", "lz4-v2" -> return if (b0 == 0x50) { if (p.size > 1 && p[1].toInt() == 0) p.copyOfRange(2, p.size) else compressedDrop(b0) } else p
                else -> return when (b0) {
                    0xFB -> if (p.size == 1) ByteArray(0) else byteArrayOf(p[p.size - 1]) + p.copyOfRange(1, p.size - 1)
                    0xFA -> p.copyOfRange(1, p.size)
                    0x66, 0x69 -> compressedDrop(b0)
                    else -> p
                }
            }
        }

        private fun compressedDrop(b: Int): ByteArray? {
            if (!warnedComp) { warnedComp = true; log.w("OpenVPN: the server sent a compressed packet (0x%02x) – compression is not supported; set 'compress' off on the server".format(b)) }
            return null
        }

        private fun frame(b: ByteArray, off: Int, len: Int): Triple<ByteArray, Int, Int> {
            return when (compression) {
                null -> Triple(b, off, len)
                "lzo" -> Triple(byteArrayOf(0xFA.toByte()) + b.copyOfRange(off, off + len), 0, len + 1)
                "stub-v2", "lz4-v2" -> if (len > 0 && b[off].toInt() == 0x50) Triple(byteArrayOf(0x50, 0) + b.copyOfRange(off, off + len), 0, len + 2) else Triple(b, off, len)
                else -> {
                    if (len == 0) return Triple(byteArrayOf(0xFB.toByte()), 0, 1)
                    val o = ByteArray(len + 1); o[0] = 0xFB.toByte()
                    System.arraycopy(b, off + 1, o, 1, len - 1); o[len] = b[off]
                    Triple(o, 0, len + 1)
                }
            }
        }

        fun sendData(buf: ByteArray, off: Int, len: Int) {
            if (!established || done.get() || len <= 0) return
            val ver = (buf[off].toInt() ushr 4) and 0xF
            if ((ver == 4 && info?.localIPv4 == null) || (ver == 6 && info?.localIPv6 == null)) return
            val k = current ?: return
            TunnelixMss.clamp(buf, off, len, info!!.mtu)
            val (b, o, l) = frame(buf, off, len)
            val pkt = k.encrypt(b, o, l)
            if (pkt == null) {
                // Packet-id exhausted and renegotiation did not
                // land in time: fail closed, never reuse a nonce.
                exec.execute { fail(
                    "OpenVPN data-channel packet id exhausted") }
                return
            }
            sendRaw(pkt)
            txBytes.addAndGet(len.toLong())
        }

        /** UDP has no "connection closed" – tell the server we're leaving (servers that support it free the session). */
        private fun sendExitNotify() {
            try {
                val k = current ?: return
                if (udp == null) return
                val (b, o, l) = frame(OCC_EXIT, 0, OCC_EXIT.size)
                repeat(2) { k.encrypt(b, o, l)?.let { sendRaw(it) } }
            } catch (_: Exception) {}
        }

        private fun sendPing() {
            val k = current ?: return
            val (b, o, l) = frame(PING, 0, PING.size)
            k.encrypt(b, o, l)?.let { sendRaw(it) }
        }

        // ------------------------------------------------------------ control channel

        private fun u32(b: ByteArray, o: Int) = ((b[o].toInt() and 0xFF) shl 24) or ((b[o + 1].toInt() and 0xFF) shl 16) or ((b[o + 2].toInt() and 0xFF) shl 8) or (b[o + 3].toInt() and 0xFF)
        private fun be32(v: Int) = byteArrayOf((v ushr 24).toByte(), (v ushr 16).toByte(), (v ushr 8).toByte(), v.toByte())

        private fun buildCtl(ks: KeyState, op: Int, pid: Int?, payload: ByteArray): ByteArray {
            val out = ByteArrayOutputStream()
            out.write((op shl 3) or ks.id)
            out.write(localSid)
            val acks = ArrayList<Int>()
            while (ks.toAck.isNotEmpty() && acks.size < 8) acks += ks.toAck.removeAt(0)
            out.write(acks.size)
            for (a in acks) out.write(be32(a))
            if (acks.isNotEmpty()) out.write(remoteSid ?: ByteArray(8))
            if (pid != null) out.write(be32(pid))
            out.write(payload)
            val p = out.toByteArray()
            return wrapper?.wrap(p) ?: p
        }

        /** Send one reliable control packet. P_CONTROL is
         *  serialized window=1 per key state: SoftEther's
         *  OpenVPN clone has NO reorder buffer — it
         *  processes a control packet only when its packet
         *  id is greater than every id seen before
         *  (MaxRecvPacketId) and silently drops the rest,
         *  while still acking them. On lossy/reordering UDP
         *  (Iran -> JP Gate relays) a later TLS chunk
         *  overtaking an earlier one therefore deleted the
         *  earlier chunk forever: acked, never delivered,
         *  TLS/key-method stalled until negotiation
         *  timeout even though the hard-reset ping and TLS
         *  start looked fine. Real OpenVPN servers reorder
         *  correctly; window=1 costs one RTT per 1100-byte
         *  chunk during handshake/reneg only and is safe
         *  for both. Resets are not queued (they start a
         *  key state, nothing precedes them). */
        private fun sendCtl(ks: KeyState, op: Int, payload: ByteArray) {
            if (op == P_CONTROL &&
                ks.unacked.values.any { it.op == P_CONTROL }) {
                ks.ctlQueue.addLast(payload)
                return
            }
            sendCtlNow(ks, op, payload)
        }

        private fun sendCtlNow(ks: KeyState, op: Int,
                               payload: ByteArray) {
            val pid = ks.sendPid++
            val o = Out(op, payload)
            ks.unacked[pid] = o
            o.sentAt = System.currentTimeMillis(); o.tries = 1
            sendRaw(buildCtl(ks, op, pid, payload))
        }

        /** Release the next queued P_CONTROL once the
         *  in-flight one was acked. Called after every ack
         *  batch and from timers() as a deadlock guard. */
        private fun flushCtlQueue(ks: KeyState) {
            if (ks.ctlQueue.isEmpty()) return
            if (ks.unacked.values.any { it.op == P_CONTROL })
                return
            sendCtlNow(ks, P_CONTROL, ks.ctlQueue.removeFirst())
        }

        private fun flushAcks(ks: KeyState) {
            while (ks.toAck.isNotEmpty()) sendRaw(buildCtl(ks, P_ACK, null, ByteArray(0)))
        }

        private fun sendTls(ks: KeyState) {
            val t = ks.tls ?: return
            if (t.netOut.size() == 0) return
            val data = t.netOut.toByteArray(); t.netOut.reset()
            var o = 0
            val max = if (remote.tcp) 1300 else 1100
            while (o < data.size) {
                val n = minOf(max, data.size - o)
                sendCtl(ks, P_CONTROL, data.copyOfRange(o, o + n)); o += n
            }
        }

        private fun onControl(raw: ByteArray) {
            if (done.get()) return
            val p = (if (wrapper != null) wrapper.unwrap(raw) else raw) ?: return
            if (p.size < 10) return
            val op = (p[0].toInt() and 0xFF) ushr 3
            val kid = p[0].toInt() and 7
            val sid = p.copyOfRange(1, 9)
            if (remoteSid == null) {
                if (op != P_HARD_RESET_SERVER_V2 && op != P_HARD_RESET_SERVER_V1) return
                // Same validation as probe: a spoofed
                // hard-reset must not lock remoteSid and
                // make the real server's packets mismatch.
                if (!probeReplyOk(p, localSid)) return
                remoteSid = sid
                log.i("OpenVPN: server answered (${System.currentTimeMillis() - keyHandshakeStart} ms); starting TLS")
            } else if (!sid.contentEquals(remoteSid!!)) return
            var o = 9
            val n = p[o++].toInt() and 0xFF
            if (p.size < o + n * 4 + (if (n > 0) 8 else 0)) return
            val acks = IntArray(n) { u32(p, o + it * 4) }; o += n * 4
            if (n > 0) {
                // Ack section carries the session id it acks:
                // it must be ours, not just any packet with our
                // server's sid copied into the header.
                if (!p.copyOfRange(o, o + 8).contentEquals(localSid))
                    return
                o += 8
            }
            var ks = keys[kid]
            if (ks == null && op == P_SOFT_RESET) {
                log.i("OpenVPN: server started key renegotiation (key $kid)")
                ks = KeyState(kid); keys[kid] = ks
                sendCtl(ks, P_SOFT_RESET, ByteArray(0))
            }
            if (ks == null) return
            var ackedNew = false
            for (a in acks) {
                if (ks.unacked.remove(a) != null) ackedNew = true
                if (a == 0) { ks.ourResetAcked = true }
            }
            if (n == 0 && (op == P_HARD_RESET_SERVER_V2 ||
                    op == P_HARD_RESET_SERVER_V1 ||
                    op == P_SOFT_RESET)) {
                // SoftEther (VPN Gate) answers the reset
                // with ackCount=0 and never ACKs our reset
                // packet id. probeReplyOk accepts that, so
                // ping said alive while maybeStartTls
                // waited forever for ourResetAcked and
                // negotiation timed out. The peer reset IS
                // the answer to ours: mark it acked and
                // stop retransmitting it (retransmits can
                // reset the server session mid-TLS).
                ks.ourResetAcked = true
                ks.unacked.remove(0)
                log.i("OpenVPN: peer reset ackCount=0 " +
                    "(SoftEther); our reset treated as acked")
            }
            // Acks above may have retired the in-flight
            // P_CONTROL: release the next queued chunk now,
            // before any early return below can strand it.
            flushCtlQueue(ks)
            if (op == P_ACK) {
                // Only an ack that retires something new proves
                // liveness; a replayed ack must not reset
                // ping-restart.
                if (ackedNew) lastRx = System.currentTimeMillis()
                maybeStartTls(ks); return
            }
            if (p.size < o + 4) return
            val mpid = u32(p, o); o += 4
            val payload = p.copyOfRange(o, p.size)
            // Bounded reliable window + duplicate handling:
            // far-future ids are dropped (recvBuf/toAck were
            // unbounded), duplicates are re-acked but neither
            // re-buffered nor counted as liveness.
            when (ctlPidAction(mpid, ks.recvNext,
                    ks.recvBuf.containsKey(mpid))) {
                CtlPid.DROP -> return
                CtlPid.DUPLICATE -> {
                    if (mpid !in ks.toAck) ks.toAck += mpid
                    flushAcks(ks)
                    return
                }
                CtlPid.NEW -> Unit
            }
            lastRx = System.currentTimeMillis() // unwrap+sid+window ok
            if (mpid !in ks.toAck) ks.toAck += mpid
            ks.recvBuf[mpid] = op to payload
            while (true) {
                val e = ks.recvBuf.remove(ks.recvNext) ?: break
                ks.recvNext++
                handleOrdered(ks, e.first, e.second)
                if (done.get()) return
            }
            maybeStartTls(ks)
            flushAcks(ks)
        }

        private fun handleOrdered(ks: KeyState, op: Int, payload: ByteArray) {
            when (op) {
                P_HARD_RESET_SERVER_V2, P_HARD_RESET_SERVER_V1, P_SOFT_RESET -> ks.peerResetSeen = true
                P_CONTROL -> {
                    val t = ks.tls ?: return
                    t.feed(payload)
                    afterTls(ks)
                }
            }
        }

        /** Which negotiation stage stalled, for the timeout
         *  log: reset/TLS/key/PUSH. */
        private fun negotiationStage(): String {
            val ks = keys[0] ?: return "no-key-state"
            val stage = when {
                !ks.peerResetSeen -> "waiting-peer-reset"
                !ks.ourResetAcked -> "waiting-reset-ack"
                ks.tls == null -> "tls-not-started"
                !ks.keySent -> "tls-handshake"
                !ks.keyDone -> "key-method"
                pushParts.isEmpty() -> "waiting-push"
                else -> "after-push"
            }
            // Control-channel state at the stall: unacked
            // packet ids + queued chunks + next expected
            // server id distinguish "server never acked"
            // from "server acked, then went silent in IPC"
            // (SoftEther sends nothing on non-auth IPC
            // failure) in the next device log.
            return stage + ", unacked=" +
                ks.unacked.keys.joinToString("/") +
                ", queued=" + ks.ctlQueue.size +
                ", recvNext=" + ks.recvNext +
                ", pushTries=" + pushTries
        }

        private fun maybeStartTls(ks: KeyState) {
            if (ks.tls != null || !ks.ourResetAcked || !ks.peerResetSeen) return
            log.i("OpenVPN: starting TLS (key ${ks.id})")
            val ctx = TunnelixPem.sslContext(profile.ca, profile.cert, profile.key, cfg.verifyCert,
                if (ks.id == 0) log else null, profile.remoteCertTlsServer,
                profile.verifyX509Name, profile.verifyX509Type)
            // Kaveh: SNI = cover name when configured, else the
            // remote host name (OpenVPN Connect behaviour); IP
            // remotes get no SNI.
            val sni = when {
                cfg.sniEnabled -> cfg.sniList.firstOrNull { it.isNotBlank() }
                !isIpLiteral(remote.host) -> remote.host
                else -> null
            }
            val e = if (sni != null) ctx.createSSLEngine(sni, remote.port) else ctx.createSSLEngine()
            e.useClientMode = true
            val supported = e.supportedProtocols.toSet()
            var wanted = cfg.sslVersion.javaNames.filter { it in supported }
            if (profile.tlsVersionMin == "1.2") wanted = wanted.filter { it != "TLSv1" && it != "TLSv1.1" }
            if (profile.tlsVersionMin == "1.3") wanted = wanted.filter { it == "TLSv1.3" }
            if (wanted.isNotEmpty()) e.enabledProtocols = wanted.toTypedArray()
            if (sni != null && !isIpLiteral(sni)) { val prm = e.sslParameters; prm.serverNames = listOf(SNIHostName(sni)); e.sslParameters = prm }
            val t = TlsPump(e)
            ks.tls = t
            t.start()
            sendTls(ks)
        }

        private fun afterTls(ks: KeyState) {
            val t = ks.tls ?: return
            sendTls(ks)
            if (t.handshakeDone && !ks.keySent) {
                ks.keySent = true
                if (ks.id == 0) {
                    tlsDesc = "${t.engine.session.protocol} ${t.engine.session.cipherSuite}"
                    log.i("OpenVPN: TLS established ($tlsDesc)")
                }
                t.write(keyMethod2(ks))
                sendTls(ks)
                // Initial credentials are on the wire now
                // (renegotiation ks.id>0 replays password
                // only, never the OTP, and is not a new
                // submission for the connect() budget).
                if (ks.id == 0 && sendCredentials)
                    credentialsSent = true
            }
            val buf = t.plain.toByteArray()
            var pos = ks.plainPos
            if (!ks.keyDone) {
                // server key-method-2: 4 zero bytes, method 2, random1[32], random2[32], options string
                if (buf.size - pos < 71) return
                if (buf[pos + 4].toInt() != 2) { fail("OpenVPN: unexpected key method ${buf[pos + 4]}"); return }
                val olen = ((buf[pos + 69].toInt() and 0xFF) shl 8) or (buf[pos + 70].toInt() and 0xFF)
                if (buf.size - pos < 71 + olen) return
                val sr1 = buf.copyOfRange(pos + 5, pos + 37); val sr2 = buf.copyOfRange(pos + 37, pos + 69)
                val opts = String(buf, pos + 71, maxOf(0, olen - 1), Charsets.UTF_8)
                pos += 71 + olen
                // tolerate optional empty user/pass strings
                ks.plainPos = pos
                val master = prf(ks.preMaster, "OpenVPN master secret", ks.cr1 + sr1, 48)
                ks.keyBlock = prf(master, "OpenVPN key expansion", ks.cr2 + sr2 + localSid + remoteSid!!, 256)
                ks.keyDone = true
                if (ks.id == 0) {
                    log.d("OpenVPN: server options: $opts")
                    sendPushRequest()
                } else activateKey(ks)
            }
            // control messages (NUL-terminated text)
            while (true) {
                var end = -1
                for (i in pos until buf.size) if (buf[i].toInt() == 0) { end = i; break }
                if (end < 0) break
                val msg = String(buf, pos, end - pos, Charsets.UTF_8)
                pos = end + 1
                ks.plainPos = pos
                if (msg.isNotEmpty()) onMessage(msg)
                if (done.get()) return
            }
            if (pos > 65536) { // compact
                val rest = buf.copyOfRange(pos, buf.size); t.plain.reset(); t.plain.write(rest); ks.plainPos = 0
            }
        }

        private fun keyMethod2(ks: KeyState): ByteArray {
            val o = ByteArrayOutputStream()
            fun str(s: String?) {
                if (s == null) { o.write(0); o.write(0); return }
                val b = s.toByteArray(Charsets.UTF_8)
                o.write((b.size + 1) ushr 8); o.write(b.size + 1); o.write(b); o.write(0)
            }
            o.write(ByteArray(4)); o.write(2)
            o.write(ks.preMaster); o.write(ks.cr1); o.write(ks.cr2)
            val keysize = when { cipher.startsWith("AES-128") -> 128; cipher.startsWith("AES-192") -> 192; else -> 256 }
            // cipher/auth/keysize ALWAYS in the options
            // string: SoftEther's clone reads the data
            // cipher only from here (it ignores IV_CIPHERS)
            // and falls back to AES-128-CBC when absent, so
            // an AEAD profile silently negotiated a CBC
            // data channel the client never used. Real
            // OpenVPN treats this as the fallback cipher
            // under NCP, which is exactly our cipher.
            str("V4,dev-type tun,link-mtu 1559,tun-mtu 1500,proto ${if (remote.tcp) "TCPv4_CLIENT" else "UDPv4"},cipher $cipher,auth $auth,keysize $keysize,key-method 2,tls-client")
            if (sendCredentials) {
                val pass = profile.inlinePass ?: cfg.password
                // Kaveh: static-challenge SCRV1 password+OTP shape.
                // Renegotiation (ks.id > 0) must not replay
                // the single-use OTP; password only.
                val wirePass = if (ks.id == 0 &&
                    profile.staticChallenge && cfg.otp.isNotBlank())
                    "SCRV1:" + TunnelixB64.encode(pass.toByteArray(Charsets.UTF_8)) +
                        ":" + TunnelixB64.encode(cfg.otp.toByteArray(Charsets.UTF_8))
                    else pass
                str(profile.inlineUser ?: cfg.username); str(wirePass)
            } else { str(null); str(null) }
            val ciphers = advertisedCiphers()
            str("IV_VER=2.6.12\nIV_PLAT=$platform\nIV_PROTO=2\nIV_NCP=2\nIV_CIPHERS=${ciphers.joinToString(":")}\nIV_MTU=1600\nIV_TCPNL=1\n" +
                (if (profile.compression != null) "IV_LZO_STUB=1\nIV_COMP_STUB=1\nIV_COMP_STUBv2=1\n" else "") + "IV_GUI_VER=Kaveh\n")
            return o.toByteArray()
        }

        private fun sendPushRequest() {
            if (established || done.get()) return
            val ks = keys[0] ?: return
            // A PUSH_REQUEST already in flight (unacked or
            // queued behind window=1) is enough: stacking a
            // fresh one every 2 s only queues stale copies
            // that flush one RTT apart after the answer.
            // Re-check in 2 s without burning a try; the
            // reliable layer retransmits the in-flight one.
            if (pushTries > 0 &&
                (ks.ctlQueue.isNotEmpty() ||
                    ks.unacked.values.any {
                        it.op == P_CONTROL })) {
                exec.schedule({ safe {
                    if (!established && pushParts.isEmpty())
                        sendPushRequest() } },
                    2, TimeUnit.SECONDS)
                return
            }
            if (pushTries++ > 20) { fail("OpenVPN: the server did not send its configuration (PUSH_REPLY)"); return }
            ks.tls?.write("PUSH_REQUEST".toByteArray() + byteArrayOf(0))
            sendTls(ks)
            exec.schedule({ safe { if (!established && pushParts.isEmpty()) sendPushRequest() } }, 2, TimeUnit.SECONDS)
        }

        private fun onMessage(msg: String) {
            when {
                msg.startsWith("PUSH_REPLY") -> {
                    val body = msg.removePrefix("PUSH_REPLY").trimStart(',')
                    val parts = body.split(',').map { it.trim() }.filter { it.isNotEmpty() }
                    pushParts.addAll(parts)
                    val cont = parts.firstOrNull { it.startsWith("push-continuation") }?.substringAfter(' ')?.trim()
                    if (cont == "2") return
                    if (!established) applyPush()
                }
                msg.startsWith("AUTH_FAILED") -> {
                    val r = msg.removePrefix("AUTH_FAILED").trimStart(',', ' ')
                    log.w("OpenVPN: the server answered AUTH_FAILED" + (if (r.isNotEmpty()) ": $r" else ""))
                    close("OpenVPN authentication failed" + (if (r.isNotEmpty()) ": $r" else " (check the username/password)"), true, quiet = true)
                }
                msg.startsWith("RESTART") -> fail("The OpenVPN server asked to reconnect (${msg.removePrefix("RESTART").trimStart(',')})")
                msg.startsWith("HALT") -> fail("The OpenVPN server shut the session down (${msg.removePrefix("HALT").trimStart(',')})")
                msg.startsWith("AUTH_PENDING") || msg.startsWith("INFO") -> log.i("OpenVPN: $msg")
                else -> log.d("OpenVPN: control message '$msg'")
            }
        }

        private fun applyPush() {
            var ip4: String? = null; var mask: String? = null; var peer: String? = null; var topology = "net30"
            var ip6: String? = null; var gw: String? = null
            val dns = ArrayList<String>()
            // Kaveh: pushed/profile routing + search domains.
            val routes = ArrayList<String>()
            val excludedRoutes = ArrayList<String>()
            val searchDomains = ArrayList<String>()
            var redirectV4 = profile.redirectGatewayV4
            var redirectV6 = profile.redirectGatewayV6
            var blockIpv6 = profile.blockIpv6
            if (!profile.routeNopull) {
                routes += profile.routes
                excludedRoutes += profile.excludedRoutes
            } else {
                routes += profile.routes
                excludedRoutes += profile.excludedRoutes
                redirectV4 = profile.redirectGatewayV4
                redirectV6 = profile.redirectGatewayV6
            }
            searchDomains += profile.dhcpSearchDomains
            fun prefixOf(mask: String?): Int? {
                if (mask == null) return null
                if (!mask.contains('.')) return mask.toIntOrNull()?.takeIf { it in 0..32 }
                val bits = mask.split('.').map { it.toIntOrNull() ?: return null }
                if (bits.size != 4 || bits.any { it !in 0..255 }) return null
                val v = bits.fold(0L) { acc, b -> (acc shl 8) or b.toLong() }
                val inv = v.inv() and 0xFFFFFFFFL
                if (inv and (inv + 1) != 0L) return null
                return java.lang.Long.bitCount(v)
            }
            var pushError: String? = null
            var pushedAuth: String? = null
            // Pushed addresses must be IP literals: a hostname
            // here went to getByName() (system-DNS leak /
            // attacker-chosen resolution) or into the route
            // plan. Invalid route = fail clean, never drop it
            // silently (that network would leak direct).
            var tunMtu = profile.tunMtu ?: 1500
            for (o in pushParts) {
                // pull-filter (profile intent): ignore =
                // skip pushed option, reject = fail clean.
                when (TunnelixOvpnProfile.pullFilterDecision(
                        profile.pullFilters, o)) {
                    "ignore" -> {
                        log.w("OpenVPN: pull-filter ignored " +
                            "pushed '${o.substringBefore(' ')}'")
                        continue
                    }
                    "reject" -> {
                        pushError = "OpenVPN: server pushed " +
                            "'${o.substringBefore(' ')}' " +
                            "rejected by pull-filter"
                        continue
                    }
                }
                val a = o.split(Regex("\\s+"))
                when (a[0]) {
                    "ifconfig" -> { ip4 = a.getOrNull(1); peer = a.getOrNull(2) }
                    "ifconfig-ipv6" -> ip6 = a.getOrNull(1)
                    "topology" -> topology = a.getOrNull(1) ?: topology
                    "route-gateway" -> gw = a.getOrNull(1)
                    // route-nopull: pushed dhcp-option is
                    // ignored too (bug 16); profile DNS
                    // still applies below.
                    "dhcp-option" -> if (profile.routeNopull)
                        log.w("OpenVPN: route-nopull, pushed dhcp-option ignored")
                    else when (a.getOrNull(1)?.uppercase()) {
                        "DNS", "DNS6" -> if (a.size > 2) {
                            if (isIpLiteral(a[2])) dns += a[2]
                            else log.w("OpenVPN: pushed DNS '${a[2]}' is not an IP literal – ignored")
                        }
                        "DOMAIN", "DOMAIN-SEARCH" -> if (a.size > 2) searchDomains += a[2]
                        else -> log.w("OpenVPN: dhcp-option ${a.getOrNull(1)} ignored")
                    }
                    "route", "route-ipv6" ->
                        if (!profile.routeNopull) {
                            val (entry, excluded, err) =
                                pushedRoute(a,
                                    a[0] == "route-ipv6")
                            if (err != null) pushError = err
                            else entry?.let {
                                if (excluded)
                                    excludedRoutes += it
                                else routes += it }
                        }
                    "redirect-gateway" -> if (!profile.routeNopull) {
                        redirectV4 = true
                        if (a.any { x -> x == "ipv6" }) redirectV6 = true
                    }
                    "block-ipv6" -> blockIpv6 = true
                    // 0 disables client-initiated renegotiation
                    // (honoured; packet-id threshold still forces
                    // a rekey). Small values floored in
                    // renegDelayMs so they cannot reneg-loop.
                    "reneg-sec" -> a.getOrNull(1)?.toIntOrNull()
                        ?.takeIf { it >= 0 }
                        ?.let { renegSec = it.coerceAtMost(86400) }
                    "peer-id" -> peerId = a.getOrNull(1)?.toIntOrNull()
                        ?.takeIf { it in 0..0xFFFFFF } ?: -1
                    "cipher" -> a.getOrNull(1)?.uppercase()?.let {
                        val c = if (it == "CHACHA20POLY1305")
                            "CHACHA20-POLY1305" else it
                        when {
                            c !in ciphersAvailable() -> pushError =
                                "OpenVPN: server pushed unsupported cipher $c"
                            c !in advertisedCiphers() -> pushError =
                                "OpenVPN: server pushed cipher $c outside the profile's data-ciphers"
                            else -> cipher = c
                        }
                    }
                    "auth" -> a.getOrNull(1)?.uppercase()
                        ?.let { pushedAuth = it }
                    "keepalive" -> {
                        pingSec = a.getOrNull(1)?.toIntOrNull()?.let { if (it == 0) 0 else it.coerceIn(1, 120) } ?: pingSec
                        pingRestartSec = a.getOrNull(2)?.toIntOrNull()?.let { if (it == 0) 0 else it.coerceIn(10, 600) } ?: pingRestartSec
                    }
                    "ping" -> pingSec = a.getOrNull(1)?.toIntOrNull()?.let { if (it == 0) 0 else it.coerceIn(1, 120) } ?: pingSec
                    "ping-restart" -> pingRestartSec = a.getOrNull(1)?.toIntOrNull()?.let { if (it == 0) 0 else it.coerceIn(10, 600) } ?: pingRestartSec
                    "tun-mtu" -> tunMtu = a.getOrNull(1)?.toIntOrNull() ?: tunMtu
                    "comp-lzo" -> compression = "lzo"
                    "compress" -> compression = a.getOrNull(1)?.lowercase() ?: "stub"
                }
            }
            if (topology == "subnet") { mask = peer; peer = gw }
            if (pushError != null) { fail(pushError!!); return }
            // Pushed auth: unsupported digest (or auth none on a
            // CBC channel, i.e. no MAC) fails clean instead of
            // bringing up a tunnel whose data channel can never
            // authenticate. auth none with AEAD is legitimate.
            if (pushedAuth != null) {
                val authRank = mapOf("MD5" to 1, "SHA1" to 2,
                    "SHA224" to 3, "SHA256" to 4,
                    "SHA384" to 5, "SHA512" to 6)
                when {
                    // No downgrade below the profile's auth.
                    pushedAuth in TunnelixOvpnProfile.SUPPORTED_AUTH &&
                        (authRank[pushedAuth] ?: 0) <
                        (authRank[profile.auth] ?: 0) -> {
                        fail("OpenVPN: server pushed weaker " +
                            "auth $pushedAuth than profile " +
                            profile.auth)
                        return
                    }
                    pushedAuth in TunnelixOvpnProfile.SUPPORTED_AUTH ->
                        auth = pushedAuth!!
                    pushedAuth == "NONE" &&
                        !cipher.endsWith("CBC") -> Unit
                    else -> {
                        fail("OpenVPN: server pushed unsupported auth $pushedAuth")
                        return
                    }
                }
            }
            if (ip4 == null && ip6 == null) { fail("OpenVPN: the server assigned no IP address (PUSH_REPLY had no ifconfig)"); return }
            if (cipher !in ciphersAvailable()) { fail("OpenVPN: unsupported data cipher $cipher"); return }
            val ks = keys[0]!!
            val k = DataKey(0, cipher, auth, ks.keyBlock!!, peerId)
            current = k
            // Literal-only: getByName on a pushed hostname
            // would resolve it through system DNS.
            val v4 = if (cfg.ipv4 || ip6 == null)
                ip4?.takeIf { isIpv4Literal(it) }
                    ?.let { InetAddress.getByName(it) as Inet4Address }
                else null
            val v6 = if (cfg.ipv6)
                ip6?.substringBefore('/')
                    ?.takeIf { isIpv6Literal(it) }
                    ?.let { InetAddress.getByName(it) as Inet6Address }
                else null
            if (v4 == null && v6 == null) { fail("OpenVPN: no usable IP address (IPv4=${cfg.ipv4}, IPv6=${cfg.ipv6})"); return }
            if (cfg.ipv6 && ip6 == null) log.w("IPv6 is not available on this server; continuing with IPv4 only")
            val dnsList = ArrayList<InetAddress>()
            if (cfg.customDnsEnabled) cfg.dnsServers.map { it.trim() }.filter { isIpLiteral(it) }.forEach { runCatching { dnsList += InetAddress.getByName(it) } }
            if (dnsList.isEmpty()) dns.filter { isIpLiteral(it) }
                .forEach { dnsList += InetAddress.getByName(it) }
            if (dnsList.isEmpty()) profile.dhcpDns
                .filter { isIpLiteral(it) }
                .forEach { dnsList += InetAddress.getByName(it) }
            if (dnsList.isEmpty()) { log.w("Server provided no DNS; falling back to 1.1.1.1 / 8.8.8.8"); dnsList += InetAddress.getByName("1.1.1.1"); dnsList += InetAddress.getByName("8.8.8.8") }
            // Clamp to the link budget we advertised
            // (tun-mtu 1500) and the user cap: the old
            // min(max(cfg,tun),tun) was just tun, so a pushed
            // jumbo MTU (9000) fragmented every outer packet.
            val mtu = negotiatedMtu(cfg.mtu, tunMtu)
            val v4Prefix = when {
                topology == "subnet" -> prefixOf(mask) ?: 32
                topology == "net30" -> 30
                else -> 32
            }
            val v6Prefix = ip6?.substringAfter('/', "")?.toIntOrNull()
                ?.takeIf { it in 0..128 } ?: 128
            info = TunnelixNegotiatedInfo(
                localIPv4 = v4,
                remoteIPv4 = peer?.takeIf { isIpv4Literal(it) }
                    ?.let { InetAddress.getByName(it) as Inet4Address },
                localIPv6 = v6, dnsServers = dnsList, mtu = mtu, serverAddress = serverAddr, sni = null,
                tlsProtocol = "OpenVPN ${if (remote.tcp) "TCP" else "UDP"}", cipherSuite = cipher,
                auth = if (profile.authUserPass) "certificate + password" else if (profile.hasClientCert) "certificate" else "TLS",
                localIPv4Prefix = v4Prefix, localIPv6Prefix = v6Prefix,
                routes = routes.distinct(), excludedRoutes = excludedRoutes.distinct(),
                searchDomains = searchDomains.distinct(),
                redirectGatewayV4 = redirectV4, redirectGatewayV6 = redirectV6,
                blockIpv6 = blockIpv6,
            )
            log.i("OpenVPN: configured – ip ${ip4 ?: "-"}${if (ip6 != null) " / $ip6" else ""}, cipher $cipher${if (cipher.endsWith("CBC")) "+" + auth else ""}, " +
                "peer-id $peerId, ping $pingSec/$pingRestartSec s${if (compression != null) ", compression framing '$compression'" else ""}")
            established = true
            lastRx = System.currentTimeMillis()
            renegAt = renegDelayMs(renegSec)
                ?.let { System.currentTimeMillis() + it } ?: 0
            log.i("Tunnel is up. MTU=$mtu DNS=${dnsList.joinToString { it.hostAddress ?: "" }}")
            ready.countDown()
        }

        private fun activateKey(ks: KeyState) {
            val k = DataKey(ks.id, cipher, auth, ks.keyBlock!!, peerId)
            previous = current; current = k
            renegAt = renegDelayMs(renegSec)
                ?.let { System.currentTimeMillis() + it } ?: 0
            log.i("OpenVPN: new data-channel key ${ks.id} active")
            // forget key states older than the previous one
            keys.keys.filter { it != ks.id && it != previous?.keyId }.forEach { keys.remove(it) }
        }

        private fun timers() {
            if (done.get()) return
            val now = System.currentTimeMillis()
            val stale = ArrayList<Int>()
            for (ks in keys.values.toList()) {
                for ((pid, o) in ks.unacked.entries.toList()) {
                    if (now - o.sentAt < o.timeout) continue
                    if (o.tries >= 10) {
                        when {
                            !established -> {
                                fail(if (remoteSid == null)
                                    "No answer from the OpenVPN server at $remote"
                                    else "OpenVPN control channel timed out")
                                return
                            }
                            ks.id == current?.keyId -> {
                                fail("OpenVPN control channel timed out")
                                return
                            }
                            // Stale old-key state: drop it and keep
                            // going. Returning here (the old code)
                            // blocked ping / ping-restart / reneg
                            // on every tick, forever.
                            else -> if (ks.id !in stale) stale += ks.id
                        }
                        continue
                    }
                    o.tries++; o.sentAt = now; o.timeout = minOf(o.timeout * 2, 8000)
                    sendRaw(buildCtl(ks, o.op, pid, o.payload))
                }
                // Deadlock guard for window=1: a server that
                // delays acks until it sees more control data
                // must not strand the queue forever. After 3
                // retransmits of the in-flight chunk (~14 s)
                // send the next one anyway; the retransmit
                // cap above still fails a truly dead channel.
                if (ks.ctlQueue.isNotEmpty() &&
                    ks.unacked.values.none {
                        it.op == P_CONTROL && it.tries < 3 })
                    sendCtlNow(ks, P_CONTROL,
                        ks.ctlQueue.removeFirst())
                else flushCtlQueue(ks)
                if (ks.id != 0 && !ks.keyDone && now - ks.started > 60000) {
                    log.w("OpenVPN: renegotiation of key ${ks.id} timed out")
                    if (ks.id !in stale) stale += ks.id
                }
            }
            for (id in stale) {
                if (id == current?.keyId) continue
                log.w("OpenVPN: dropping stale key state $id")
                keys.remove(id)
            }
            if (!established) return
            if (pingSec > 0 && now - lastTx >= pingSec * 1000L) sendPing()
            if (pingRestartSec > 0 && now - lastRx > pingRestartSec * 1000L) { fail("Server is not responding (no data for ${(now - lastRx) / 1000}s)"); return }
            // ping-restart 0 (Nord) + half-open TCP used to
            // hang forever; absolute silence cap still ends
            // a dead session honestly.
            if (pingRestartSec == 0 && now - lastRx > 600_000L) { fail("Server is not responding (no data for ${(now - lastRx) / 1000}s)"); return }
            previous?.let { if (now - (current?.createdAt ?: now) > 60000) previous = null }
            // Packet-id exhaustion forces renegotiation even
            // when reneg-sec is 0 / far away: wrapping the
            // 32-bit id would reuse the AEAD nonce.
            val pidDue = (current?.txPid() ?: 0L) >=
                0xFFFFFFFFL - 16_000_000L
            if ((pidDue || renegAt in 1..now) && keys.size <= 2) {
                val kid = (1..7).firstOrNull {
                    it !in keys && it != current?.keyId &&
                        it != previous?.keyId }
                if (kid == null) {
                    renegAt = now + 5000 // retry, do not lose reneg
                    return
                }
                renegAt = 0
                nextKeyId = if (kid >= 7) 1 else kid + 1
                log.i("OpenVPN: renegotiating data-channel keys (key $kid)" +
                    if (pidDue) " – packet-id threshold" else "")
                val ks = KeyState(kid); keys[kid] = ks
                sendCtl(ks, P_SOFT_RESET, ByteArray(0))
            }
        }

        private inline fun safe(block: () -> Unit) {
            try { block() } catch (e: Exception) { fail("OpenVPN: ${e.javaClass.simpleName}: ${e.message}") }
        }

        private fun fail(reason: String) = close(reason, true)

        fun close(reason: String, error: Boolean, quiet: Boolean = false) {
            if (established && !done.get()) sendExitNotify()
            if (!done.compareAndSet(false, true)) return
            if (error) { failure = reason; if (!quiet) log.e(reason) } else log.i(reason)
            try { udp?.close() } catch (_: Exception) {}
            try { tcp?.close() } catch (_: Exception) {}
            exec.shutdownNow()
            val was = established
            ready.countDown()
            if (was) { closed.set(true); try { onClosed?.invoke(reason, error) } catch (_: Exception) {} }
        }
    }
}
