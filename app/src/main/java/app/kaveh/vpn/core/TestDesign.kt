package app.kaveh.vpn.core

import app.kaveh.vpn.core.ppp.L2tpClient
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.security.SecureRandom
import java.util.Base64
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Per-protocol config tests (Saeid 2026-12-20: «هر بخشی باید تست
 * مختص به خودش داشته باشه»). Root rule after the 2026-12-21
 * test-alive/connect-dead failures («همه پروتکلا مشکل داره»):
 * a probe must walk the SAME path connect walks — same packet
 * bytes (shared builders where the engine is ours), same host
 * resolution, same ports in the same order, same obfuscation —
 * and must VALIDATE the reply as that protocol's reply (cookie /
 * opcode / receiver index / status), never "any bytes came back".
 * A probe that cannot check credentials says so in its detail
 * instead of claiming a full handshake.
 *
 *   VLESS/VMess/Trojan/SS/Hysteria2 : Xray core measureDelay
 *       (real outbound + HTTPS fetch) — handled in UI layer because
 *       it needs the native core; label "تست Xray (HTTPS)".
 *   WireGuard/AmneziaWG : real Noise-IK initiation incl. PSK
 *       mixing, reserved bytes and Amnezia junk/magic/prefix;
 *       handshake response with matching receiver index required.
 *   OpenVPN UDP/TCP : control-channel hard-reset, server
 *       hard-reset opcode required (any-UDP/any-TCP is not proof).
 *   SSTP : cheap gate ONLY, like L2TP (Saeid: ping must not
 *       log in): TCP + TLS + HTTP + Call Connect Ack via the
 *       real connect engine, then disconnect. No PPP, no
 *       credentials, no account hammering; the detail says
 *       login was not tested.
 *   L2TP/IPsec : cheap IKE msg1 gate ONLY, timed (Saeid:
 *       «وقتی اکانتا رو میاری تو صفحه چه نیازی به لاگین
 *       داری؟»). No login in ping, ever; full login only on
 *       connect. The gate uses connect's exact msg1 bytes and
 *       validates cookie/exchange/SA-or-Notify, so it cannot
 *       say alive for a random UDP answer. It does NOT prove
 *       PSK/username/password — the detail says «پینگ L2TP».
 *       Full-connect tests (OpenConnect) run at most 4
 *       at a time and are never retried by the sweep.
 *   OpenConnect : FULL auth via the real native engine
 *       (obtainCookie, no TUN), same form filling as connect,
 *       at most 4 at a time, never retried. Only when the
 *       native lib/CA bundle is unavailable does it fall back
 *       to the stage-1 HTTPS probe: that result is level
 *       HANDSHAKE (never FULL) and the detail says auth was
 *       not tested.
 *   SOCKS5/HTTP : in the UI these ride Xray real-delay
 *       (measureDelay through the outbound, credentials and
 *       all). The probes here are the fallback path and also
 *       authenticate for real: RFC1929 + CONNECT for SOCKS5,
 *       Proxy-Authorization CONNECT (TLS-wrapped for https://
 *       proxies) for HTTP. 407 after sending credentials is
 *       an auth failure, never "alive".
 * Level-2 (full tunnel + speed) stays separate.
 */
/** Structured card error: Timeout / Rejected / Failed.
 *  Callers must use this instead of parsing [HandshakeResult.detail]. */
enum class TestErrorKind { Timeout, Rejected, Failed }

// TestLevel (Config.kt): HANDSHAKE = server answered,
 // credentials NOT verified; FULL_CONNECTION = real login.

/** Classify a failure detail when the probe did not set
 *  [HandshakeResult.errorKind] explicitly. */
internal fun classifyTestError(detail: String): TestErrorKind =
    when {
        detail.contains("timed out", true) ||
            detail.contains("timeout", true) ||
            detail.contains("جواب نداد") ||
            detail.contains("جواب نمی") ||
            detail.contains("رد نشد") ||
            detail.contains("not responding", true) ||
            detail.contains("طول کشید") ->
            TestErrorKind.Timeout
        detail.contains("reject", true) ||
            detail.contains("auth", true) ||
            detail.contains("refused", true) ||
            detail.contains("قبول نکرد") ||
            detail.contains("رد شد") ||
            detail.contains("گواهی") ->
            TestErrorKind.Rejected
        else -> TestErrorKind.Failed
    }

data class HandshakeResult(val ok: Boolean, val ms: Long?,
                           val detail: String,
                           /** True when OUR test infra failed (core
                            * init etc.), not the server: must never
                            * mark the config dead. */
                           val infraError: Boolean = false,
                           val errorKind: TestErrorKind? =
                               if (ok) null
                               else classifyTestError(detail),
                           val level: TestLevel =
                               TestLevel.HANDSHAKE,
                           /** Server answered. [ms] is set ONLY
                            * when it is one validated round
                            * trip timed from send (IKE/WG/
                            * OpenVPN-UDP) or real traffic
                            * through the core; a multi-RTT
                            * gate (SSTP/OpenConnect/SOCKS)
                            * returns ok+alive with ms=null
                            * instead of presenting its total
                            * elapsed time as a ping number. */
                           val alive: Boolean = ok) {
    init {
        require(ms == null || ms > 0) {
            "ping ms must be a real positive RTT" }
        require(!ok || alive) { "ok implies alive" }
    }
    companion object {
        /** Alive, honestly unnumbered. */
        fun aliveNoMs(detail: String,
                      level: TestLevel =
                          TestLevel.HANDSHAKE) =
            HandshakeResult(true, null, detail,
                level = level, alive = true)
    }
}

object HandshakeTester {

    /** Set by KavehVpnService while our tunnel is up: probe
     *  sockets must bypass the tunnel (like connect sockets do),
     *  otherwise a test while connected measures through the
     *  current server and can say alive while direct connect
     *  would fail. Null when no tunnel: direct anyway. */
    @Volatile var protectTcp: ((Socket) -> Boolean)? = null
    @Volatile var protectUdp: ((DatagramSocket) -> Boolean)? = null

    /** Full-connect tests log in with real credentials: cap
     *  parallelism at 4 whatever the sweep width is, so a
     *  section test cannot hammer one account with a dozen
     *  simultaneous logins (lockout / session-limit risk). */
    private val fullConnectGate =
        java.util.concurrent.Semaphore(4)

    /** Acquire a login slot with a deadline and cancellation
     *  checks before AND after acquiring. The old blocking
     *  acquire() could park a sweep thread forever behind
     *  stuck logins and ignored cancellation entirely.
     *  False = not acquired (timeout/cancelled): the server
     *  was never tested, so callers report infraError. */
    internal fun acquireFullConnectGate(
        timeoutMs: Int): Boolean {
        if (Thread.currentThread().isInterrupted) return false
        val acquired = try {
            fullConnectGate.tryAcquire(
                timeoutMs.toLong().coerceIn(1, 20_000),
                java.util.concurrent.TimeUnit.MILLISECONDS)
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            false
        }
        if (acquired &&
            Thread.currentThread().isInterrupted) {
            fullConnectGate.release()
            return false
        }
        return acquired
    }

    internal fun releaseFullConnectGate() {
        fullConnectGate.release()
    }

    // ---- DNS: deadline + short cache ----
    // InetAddress.getAllByName has no timeout: one stuck
    // resolver could park a probe (and its sweep slot)
    // indefinitely, and every section test re-resolved the
    // same hosts. Successful answers are cached briefly;
    // a miss runs on a daemon worker under a deadline.
    private class DnsEntry(val addr: InetAddress,
                           val expiresAtMs: Long)
    private val dnsCache =
        java.util.concurrent.ConcurrentHashMap<String, DnsEntry>()
    internal const val DNS_CACHE_TTL_MS = 120_000L

    /** Test hook: replace the real resolver. */
    @Volatile internal var dnsResolverOverride:
        ((String, Boolean) -> InetAddress)? = null

    internal fun clearDnsCacheForTest() = dnsCache.clear()

    internal fun resolveCached(host: String, budgetMs: Int,
                               ipv4Only: Boolean = false):
            InetAddress {
        // IP literals need no resolver at all — but a
        // numeric-looking non-IP (999.999.999.999) must
        // fail here, not park in getByName DNS outside
        // the deadline.
        if (host.matches(Regex("[0-9.]+"))) {
            val octets = host.split('.')
            if (octets.size != 4 || octets.any {
                    it.toIntOrNull()?.let { n -> n !in 0..255 }
                        ?: true })
                throw IllegalStateException(
                    "آدرس IP نامعتبره: $host")
            return InetAddress.getByName(host)
        }
        if (':' in host) {
            val bare = host.removeSurrounding("[", "]")
            if (!bare.all { it.isDigit() || it == ':' ||
                    it == '.' || it in 'a'..'f' ||
                    it in 'A'..'F' })
                throw IllegalStateException(
                    "آدرس IP نامعتبره: $host")
            return InetAddress.getByName(bare)
        }
        val key = host.lowercase() + "|" + ipv4Only
        val now = System.currentTimeMillis()
        dnsCache[key]?.let {
            if (it.expiresAtMs > now) return it.addr
        }
        val call = runBlockingWithTimeout(
            timeoutMs = budgetMs.toLong().coerceIn(100, 5_000),
            graceMs = 1,
        ) {
            val addr = dnsResolverOverride?.invoke(host, ipv4Only)
                ?: if (ipv4Only) L2tpClient.resolveIpv4Only(host)
                else L2tpClient.resolveIpv4First(host)
            dnsCache[key] = DnsEntry(addr,
                System.currentTimeMillis() + DNS_CACHE_TTL_MS)
            addr
        }
        return call.value ?: throw IllegalStateException(
            "Timeout")
    }

    /** All resolved addresses (deadline-bounded), for
     *  probes that should try each like the core does. */
    internal fun resolveCachedAll(host: String,
                                  budgetMs: Int):
            List<InetAddress> {
        if (host.matches(Regex("[0-9.]+")) || ':' in host)
            return listOf(resolveCached(host, budgetMs))
        val call = runBlockingWithTimeout(
            timeoutMs = budgetMs.toLong().coerceIn(100, 5_000),
            graceMs = 1,
        ) {
            InetAddress.getAllByName(host).toList()
                .ifEmpty { throw IllegalStateException(
                    "DNS جواب نداد") }
        }
        return call.value ?: throw IllegalStateException(
            "Timeout")
    }

    // Ping is a cheap gate, NOT a login, for every
    // protocol (Saeid: «وقتی اکانتا رو میاری تو صفحه چه
    // نیازی به لاگین داری؟»): L2TP IKE gate, SSTP Call
    // Connect gate, OpenConnect TLS/HTTP gate. Full
    // login only on connect.
    fun isFullConnectProtocol(p: Protocol): Boolean = false

    /** Full-connect budget: the sweep's short phase timeouts
     *  (1.5s/3s) cannot contain DH + auth + IPCP. */
    internal fun fullConnectTimeoutMs(timeoutMs: Int): Int =
        maxOf(timeoutMs, 12_000).coerceAtMost(20_000)

    /** Persian label; OpenVPN UDP/TCP tests differ, label so. */
    fun testLabelFa(c: ServerConfig): String =
        if (c.protocol == Protocol.OPENVPN)
            if (c.params["transport"] == "tcp")
                "پینگ OpenVPN TCP" else "پینگ OpenVPN UDP"
        else testLabelFa(c.protocol)

    fun testLabelFa(p: Protocol): String = when (p) {
        Protocol.VLESS, Protocol.VMESS, Protocol.TROJAN,
        Protocol.SHADOWSOCKS, Protocol.HYSTERIA2 ->
            "پینگ Xray"
        Protocol.WIREGUARD -> "پینگ WireGuard"
        Protocol.AMNEZIAWG -> "پینگ AmneziaWG"
        Protocol.OPENVPN -> "پینگ OpenVPN"
        Protocol.SSTP -> "پینگ SSTP"
        Protocol.L2TP -> "پینگ L2TP"
        Protocol.OPENCONNECT -> "پینگ OpenConnect"
        Protocol.SOCKS -> "پینگ SOCKS5"
        Protocol.HTTP -> "پینگ HTTP"
        Protocol.MASQUE -> "پینگ MASQUE"
        Protocol.UNKNOWN -> "تست نامشخص"
    }

    fun test(config: ServerConfig, timeoutMs: Int = 4000):
            HandshakeResult = when (config.protocol) {
        Protocol.L2TP -> l2tpPing(config, timeoutMs)
        Protocol.OPENVPN -> openVpnProbe(config, timeoutMs)
        Protocol.SSTP -> sstpPing(config, timeoutMs)
        Protocol.OPENCONNECT -> openConnectPing(config,
            timeoutMs)
        Protocol.WIREGUARD, Protocol.AMNEZIAWG ->
            wireGuardProbe(config, timeoutMs)
        Protocol.SOCKS -> socks5Probe(config, timeoutMs)
        Protocol.HTTP -> httpConnectProbe(config, timeoutMs)
        // Xray family is tested via core measureDelay in the UI
        // layer; reaching here means core was unavailable, so say
        // exactly that instead of faking a handshake number.
        Protocol.VLESS, Protocol.VMESS, Protocol.TROJAN,
        Protocol.SHADOWSOCKS, Protocol.HYSTERIA2,
        Protocol.MASQUE ->
            // Core unavailable: a raw TCP connect is NOT a
            // verdict (Hy2 is UDP-only; a camouflage TCP
            // listener proves nothing). infraError keeps
            // the previous result instead of faking one.
            HandshakeResult(false, null,
                "هسته Xray برای تست در دسترس نیست؛ " +
                    "سرور تست نشد",
                infraError = true,
                errorKind = TestErrorKind.Failed)
        Protocol.UNKNOWN -> HandshakeResult(false, null,
            "پروتکل شناخته نشد")
    }

    // ---- WireGuard / AmneziaWG: same builder as connect ----
    // The probe builds its initiation with WgInitiator and
    // AwgParams — literally the connect engine's code — and
    // validates the response cryptographically (mac1 + AEAD
    // empty payload via processResponse). The old probe built
    // its own packet and replaced the H1 magic AFTER mac1 was
    // computed, so an Amnezia server dropped it: test said
    // dead, or worse, disagreed with connect.
    fun wireGuardProbe(config: ServerConfig, timeoutMs: Int):
            HandshakeResult {
        val start = System.nanoTime()
        return try {
            val peerPub = b64(config.params["publicKey"]
                ?: config.params["publickey"])
            if (peerPub.size != 32) return HandshakeResult(false, null,
                "کلید عمومی WireGuard تو کانفیگ نیست")
            val priv = b64(config.params["privateKey"]
                ?: config.params["userinfo"])
            // No private key = broken config, not a dead server.
            // Generating a random static key (old behaviour)
            // guaranteed the server dropped us and the config
            // was marked dead. infraError: never mark dead.
            if (priv.size != 32) return HandshakeResult(false, null,
                "کلید خصوصی WireGuard تو کانفیگ نیست؛ کانفیگ ناقصه",
                infraError = true)
            val staticPriv = priv
            val staticPub = X25519.publicFromPrivate(priv)
            // Same PSK sources as connect (AmneziaWgClient):
            // params, then the raw .conf PresharedKey line.
            // Probing without a PSK the connect path uses
            // guarantees a drop and a false "dead".
            val rawPsk = (config.params["presharedKey"]
                ?: config.params["presharedkey"])
                ?.takeIf { it.isNotBlank() }
                ?: Regex("(?im)^\\s*PresharedKey\\s*=\\s*(\\S+)")
                    .find(config.raw)?.groupValues?.get(1)
            val psk = b64(rawPsk)
            // A present-but-malformed PSK silently treated as
            // zero (old behaviour) also guarantees a drop and a
            // false "dead". It is a config error, not a verdict
            // on the server.
            if (!rawPsk.isNullOrBlank() && psk.size != 32)
                return HandshakeResult(false, null,
                    "کلید اشتراکی WireGuard تو کانفیگ خرابه؛ " +
                        "کانفیگ ناقصه",
                    infraError = true)
            val awg = app.kaveh.vpn.core.wg.AwgParams
                .fromConfig(config)
            // Connect refuses invalid Amnezia params; the
            // probe must not walk a path connect never will
            // (test-alive / connect-dead in reverse).
            awg.validate()?.let {
                return HandshakeResult(false, null, it,
                    infraError = true)
            }
            val random = SecureRandom()
            // Fresh initiation (new ephemeral, new sender
            // index, new magic/prefix) for EVERY attempt:
            // resending the identical initiation makes the
            // server treat attempt 2 as a replay of a
            // handshake it may already have answered, and
            // the response then validates against stale
            // state. Junk/iPackets go out once, before the
            // first initiation only (udpExchange contract).
            var currentInitiator:
                app.kaveh.vpn.core.wg.WgInitiator? = null
            fun buildAttempt(): ByteArray {
                val initiator = app.kaveh.vpn.core.wg.WgInitiator(
                    staticPriv, staticPub, peerPub,
                    if (psk.size == 32) psk else ByteArray(32),
                    random)
                currentInitiator = initiator
                // Reserved bytes (WARP-style) live in the
                // type field, so they must be set before
                // mac1 — same rule as the Amnezia H1 magic.
                // Same headerMagic() the connect path uses:
                // reserved applies whenever H1 is the
                // standard type, including AWG-WARP nodes
                // with junk/I-packets (the old isPlainWireGuard
                // gate silently skipped reserved for those,
                // so probe and connect diverged).
                val headerMagic =
                    awg.headerMagic(awg.h1, 1, random)
                val msg = initiator.buildInitiation(headerMagic)
                val prefix = awg.prefix(awg.s1, random)
                awg.applyHeaderProtection(prefix, msg, msg.size)
                return prefix + msg
            }
            // Budget floor: sweep phase-1 gives 1.5s, but
            // junk/I-packets + handshake from Iran on a
            // lossy UDP path needs a real window; a 750ms
            // attempt window declared live AWG dead.
            val budgetMs = timeoutMs.coerceIn(4_000, 10_000)
            val addr = resolveCached(config.host,
                budgetMs = minOf(budgetMs / 2, 2_000))
            val rttMs = udpExchangeTimed(addr, config.port,
                budgetMs,
                attempts = 3,
                beforeSend = { sock ->
                    for (tpl in awg.iPackets) {
                        val pkt = awg.renderCps(tpl, random)
                        if (pkt.isNotEmpty()) sock.send(
                            DatagramPacket(pkt, pkt.size,
                                addr, config.port))
                    }
                    val jmin = awg.jmin
                    val jmax = maxOf(jmin, awg.jmax)
                    repeat(awg.jc) {
                        val size = if (jmax > jmin)
                            jmin + random.nextInt(jmax - jmin + 1)
                            else jmin
                        if (size > 0) {
                            val junk = ByteArray(size).also {
                                random.nextBytes(it) }
                            sock.send(DatagramPacket(junk, junk.size,
                                addr, config.port))
                        }
                    }
                },
                packetForAttempt = { buildAttempt() },
                validate = { resp ->
                    currentInitiator?.let {
                        isAwgResponse(resp, it, awg)
                    } == true
                })
            if (rttMs != null) HandshakeResult(true,
                // One validated handshake round trip timed
                // from its send: DNS/junk/lost attempts are
                // not ping (elapsed-from-start inflated it,
                // and a retransmit reply could fake it low).
                rttMs.coerceAtLeast(1),
                "پینگ ${if (awg.isPlainWireGuard) "WireGuard"
                    else "AmneziaWG"} جواب داد")
            else HandshakeResult(false, null,
                "پینگ WireGuard جواب نداد")
        } catch (e: Exception) {
            HandshakeResult(false, null,
                "پینگ WireGuard جواب نداد")
        }
    }

    private fun isAwgResponse(
        resp: ByteArray,
        initiator: app.kaveh.vpn.core.wg.WgInitiator,
        awg: app.kaveh.vpn.core.wg.AwgParams): Boolean {
        fun magicOf(body: ByteArray): Long {
            var magic = 0L
            for (i in 0 until 4)
                magic = magic or
                    ((body[i].toLong() and 0xff) shl (8 * i))
            return magic
        }
        // Handshake response (92 bytes after the S2 prefix).
        if (resp.size >= awg.s2 + 92) {
            val body = resp.copyOfRange(awg.s2, awg.s2 + 92)
            awg.applyHeaderProtection(resp.copyOf(awg.s2), body, 92)
            if (awg.magicMatches(magicOf(body), awg.h2, 2) &&
                initiator.processResponse(body) != null)
                return true
        }
        // Cookie reply (64 bytes after the S3 prefix): the
        // server is alive but under load and asking for mac2.
        // A cryptographically valid cookie for our initiation
        // (receiver index + AEAD under the cookie key, checked
        // by processCookieReply) proves liveness just as a
        // handshake response does; counting it dead was wrong.
        if (resp.size >= awg.s3 + 64) {
            val body = resp.copyOfRange(awg.s3, awg.s3 + 64)
            awg.applyHeaderProtection(resp.copyOf(awg.s3), body, 64)
            if (awg.magicMatches(magicOf(body), awg.h3, 3) &&
                initiator.processCookieReply(body))
                return true
        }
        return false
    }

    /** WG key decode with the same normalisation import
     *  accepts (ConfigParser.isWgKey): url-safe alphabet
     *  and missing padding. The strict decoder rejected
     *  keys import had accepted, so the probe reported a
     *  missing/broken key for a connectable config. */
    internal fun b64(s: String?): ByteArray = try {
        val norm = s?.trim().orEmpty()
            .replace('-', '+').replace('_', '/')
        if (norm.isEmpty()) ByteArray(0)
        else Base64.getDecoder().decode(
            norm + "=".repeat((4 - norm.length % 4) % 4))
    } catch (e: Exception) { ByteArray(0) }

    // ---- OpenVPN ----
    fun openVpnUdpProbe(host: String, port: Int, timeoutMs: Int):
            HandshakeResult {
        val start = System.nanoTime()
        return try {
            val addr = resolveCached(host,
                budgetMs = minOf(timeoutMs / 2, 2_000))
            var ourSession = ByteArray(8)
            val rttMs = udpExchangeTimed(addr, port,
                timeoutMs.coerceIn(3_000, 10_000), attempts = 3,
                packetForAttempt = {
                    val pkt = openVpnHardReset()
                    ourSession = pkt.copyOfRange(1, 9)
                    pkt
                },
                validate = { isOpenVpnServerReply(it, ourSession) })
            if (rttMs != null) HandshakeResult(true,
                rttMs.coerceAtLeast(1),
                "پینگ OpenVPN UDP جواب داد")
            else HandshakeResult(false, null,
                "سرور OpenVPN جواب نداد")
        } catch (e: Exception) {
            HandshakeResult(false, null,
                "OpenVPN UDP جواب نداد")
        }
    }

    fun openVpnTcpProbe(host: String, port: Int, timeoutMs: Int):
            HandshakeResult {
        val start = System.nanoTime()
        val deadline = deadlineFrom(timeoutMs)
        return try {
            val addr = resolveCached(host,
                budgetMs = minOf(timeoutMs / 2, 2_000))
            Socket().use { sock ->
                protectTcp?.invoke(sock)
                sock.soTimeout = remainingMs(deadline)
                sock.connect(InetSocketAddress(addr, port),
                    remainingMs(deadline))
                val pkt = openVpnHardReset()
                val ourSession = pkt.copyOfRange(1, 9)
                val framed = byteArrayOf(
                    (pkt.size shr 8).toByte(), pkt.size.toByte()) + pkt
                sock.outputStream.write(framed)
                sock.outputStream.flush()
                // Read the 2-byte length prefix, then the packet;
                // any-TCP-bytes (portal page, middlebox banner)
                // must not count as an OpenVPN handshake. Every
                // read re-arms soTimeout from the ONE deadline.
                val inp = sock.inputStream
                sock.soTimeout = remainingMs(deadline)
                val hi = inp.read()
                sock.soTimeout = remainingMs(deadline)
                val lo = inp.read()
                if (hi < 0 || lo < 0) return HandshakeResult(false,
                    null, "OpenVPN TCP جواب نداد")
                val len = (hi shl 8) or lo
                if (len < 14 || len > 65535) return HandshakeResult(
                    false, null, "جواب OpenVPN TCP نبود")
                val buf = ByteArray(len)
                var read = 0
                while (read < len) {
                    sock.soTimeout = remainingMs(deadline)
                    val n = inp.read(buf, read, len - read)
                    if (n < 0) break
                    read += n
                }
                if (read == len &&
                    isOpenVpnServerReply(buf, ourSession))
                    // TCP connect + reply is 2 RTTs; its
                    // elapsed time is not a ping number.
                    HandshakeResult.aliveNoMs(
                        "پینگ OpenVPN TCP جواب داد")
                else HandshakeResult(false, null,
                    "جواب OpenVPN TCP نبود")
            }
        } catch (e: Exception) {
            HandshakeResult(false, null,
                "OpenVPN TCP جواب نداد")
        }
    }

    /**
     * Server hard-reset validation, beyond the opcode:
     * opcode 2 (V1) or 8 (V2) in top 5 bits, key-id 0, a
     * non-zero server session id different from ours, and a
     * well-formed ack array (count + 4-byte ack ids + 8-byte
     * remote session id fits the packet; when acks are present
     * one must ack our packet id 0). A random UDP/TCP payload
     * starting with the right opcode byte is not proof.
     */
    internal fun isOpenVpnServerReply(
        pkt: ByteArray,
        ourSessionId: ByteArray? = null): Boolean {
        if (pkt.size < 14) return false
        val opcode = (pkt[0].toInt() and 0xff) shr 3
        if (opcode != 2 && opcode != 8) return false
        if (pkt[0].toInt() and 0x07 != 0) return false // key id
        val session = pkt.copyOfRange(1, 9)
        if (session.all { it == 0.toByte() }) return false
        if (ourSessionId != null &&
            session.contentEquals(ourSessionId)) return false
        val ackCount = pkt[9].toInt() and 0xff
        // Ack ids (4 each) + remote session id (8, present
        // only when ackCount > 0) + packet id (4) must fit.
        // Requiring the remote-session bytes unconditionally
        // rejected a valid 14-byte ackCount=0 hard reset.
        val minSize = if (ackCount == 0) 14
            else 10 + ackCount * 4 + 8 + 4
        if (pkt.size < minSize) return false
        if (ackCount > 0) {
            var acksOurs = false
            for (i in 0 until ackCount) {
                val off = 10 + i * 4
                val ackId = ((pkt[off].toInt() and 0xff) shl 24) or
                    ((pkt[off + 1].toInt() and 0xff) shl 16) or
                    ((pkt[off + 2].toInt() and 0xff) shl 8) or
                    (pkt[off + 3].toInt() and 0xff)
                if (ackId == 0) acksOurs = true
            }
            if (!acksOurs) return false
        }
        return true
    }

    private fun openVpnHardReset(): ByteArray {
        val pkt = ByteArray(14)
        SecureRandom().nextBytes(pkt)
        pkt[0] = (7 shl 3).toByte() // P_CONTROL_HARD_RESET_CLIENT_V2
        for (i in 9..13) pkt[i] = 0
        return pkt
    }

    // ---- SSTP: ping gate only, NO login ----
    /** TCP + TLS + HTTP + Call Connect Ack via the real
     *  SstpClient engine, then disconnect. Credentials are
     *  never sent in a ping (same rule as L2TP); a server
     *  that answers Call Connect is alive, login is only
     *  proven on connect. No login gate, no credential
     *  requirement. */
    fun sstpPing(config: ServerConfig,
                 timeoutMs: Int): HandshakeResult {
        val port = if (config.port == 0) 443 else config.port
        // Budget floor: TCP+TLS+HTTP+CallConnect is 3-4
        // RTTs; sweep phase-1's 1.5s from Iran declared
        // live SSTP servers dead (A17: no SSTP ping at
        // all). Same floor family as the other gates.
        val budgetMs = timeoutMs.coerceIn(6_000, 12_000)
        val deadline = deadlineFrom(budgetMs)
        val addrs = try {
            resolveCachedAll(config.host,
                budgetMs = minOf(budgetMs / 3, 2_000))
        } catch (e: Exception) {
            return HandshakeResult(false, null,
                "DNS: " + (e.message
                    ?: "آدرس سرور SSTP پیدا نشد"))
        }
        // Stage log kept: the failure detail must say
        // WHICH stage died (TCP/TLS-cert/HTTP/Call
        // Connect), not a generic "no answer".
        val stages = mutableListOf<String>()
        val client = app.kaveh.vpn.core.ppp.SstpClient(
            host = config.host,
            port = port,
            username = "", password = "",
            protect = { sock -> protectTcp?.invoke(sock) },
            connectAddresses = addrs,
            log = { stages += it },
            onIpConfig = { },
            onIpPacket = { },
            onClosed = { },
        )
        return try {
            // probe() returns the Call Connect Request->Ack
            // round trip: one validated pair on the connect
            // path, a real ping number (the multi-RTT total
            // is never presented as ping).
            val rttMs = client.probe(remainingMs(deadline))
            HandshakeResult(true, rttMs.coerceAtLeast(1),
                "پینگ SSTP جواب داد؛ ورود به حساب در پینگ تست نشد")
        } catch (e: Exception) {
            val stage = when {
                e is javax.net.ssl.SSLHandshakeException ||
                    e is java.security.cert
                        .CertificateException ->
                    "TLS/cert"
                stages.any { "Call Connect" in it } ->
                    "CallConnect"
                stages.any { "HTTP response" in it } ->
                    "HTTP"
                stages.any { "TLS up" in it } -> "HTTP"
                else -> "TCP/TLS"
            }
            HandshakeResult(false, null,
                "$stage: " + (e.message
                    ?: "سرور SSTP جواب نداد"))
        } finally {
            try { client.close() } catch (ignored: Exception) { }
        }
    }

    /** Back-compat name; this is the ping gate above and
     *  does NOT log in anymore. */
    fun sstpFullConnect(config: ServerConfig,
                        timeoutMs: Int): HandshakeResult =
        sstpPing(config, timeoutMs)

    // ---- OpenConnect: ping gate only, NO login ----
    /** Family first-request shapes for the ping gate: the
     *  EXACT first step connect walks for that family
     *  (method, path, headers, user-agent, body), stopping
     *  before any credential is sent. The old shapes were
     *  invented approximations — GP pinged GET login.esp
     *  (connect POSTs prelogin.esp), Pulse pinged
     *  welcome.cgi (connect does an IF-T/TLS upgrade on /),
     *  F5 pinged /my.policy (connect GETs / and follows
     *  redirects), nc omitted X-Transcend-Version/X-Pad and
     *  used a different user-agent — so gateways that
     *  connect fine answered the ping with a web page or a
     *  redirect the gate then rejected (A17 vc262: no
     *  OpenConnect ping at all). Ping = connect's first
     *  step, or it proves nothing. */
    internal fun ocPingShapes(family: String,
                              host: String, port: Int):
            List<OcPingShape> = when (family) {
        "gp" -> {
            // GpEngine order: portal prelogin first, direct
            // gateway prelogin as fallback. Empty form body,
            // same query (host-id is a fresh UUID in connect;
            // a fixed probe id is fine, it carries no account).
            val q = "?kerberos-support=yes&tmp=tmp" +
                "&clientVer=4100&host-id=kaveh-ping" +
                "&clientos=Windows" +
                "&os-version=Microsoft%20Windows%2011%20Pro%20%2C%2064-bit" +
                "&ipv6-support=yes&default-browser=0"
            val markers = listOf("prelogin-response",
                "globalprotect", "prelogin")
            listOf(
                OcPingShape("POST",
                    "/global-protect/prelogin.esp$q", "",
                    markers, userAgent = "PAN GlobalProtect",
                    contentType =
                        "application/x-www-form-urlencoded"),
                OcPingShape("POST",
                    "/ssl-vpn/prelogin.esp$q", "",
                    markers, userAgent = "PAN GlobalProtect",
                    contentType =
                        "application/x-www-form-urlencoded"))
        }
        "pulse" -> listOf(OcPingShape("GET", "/", null,
            listOf("if-t/tls", "dana", "pulse", "ivanti"),
            userAgent = "Pulse-Secure/22.2.1.1295",
            headers = listOf(
                "Content-Type" to "EAP",
                "Upgrade" to "IF-T/TLS 1.0",
                "Connection" to "Upgrade",
                "Content-Length" to "0")))
        "f5" -> listOf(OcPingShape("GET", "/", null,
            listOf("my.policy", "big-ip", "f5",
                "auth_form", "mrhsession"),
            userAgent = "Mozilla/5.0 (Linux; Android 13) " +
                "AppleWebKit/537.36 (KHTML, like Gecko) " +
                "Chrome/120.0 Mobile Safari/537.36"))
        else -> {
            val body = "<?xml version=\"1.0\" " +
                "encoding=\"UTF-8\"?>" +
                "<config-auth client=\"vpn\" type=\"init\" " +
                "aggregate-auth-version=\"2\">" +
                "<version who=\"vpn\">v5.01</version>" +
                "<device-id>linux-64</device-id>" +
                "<group-access>https://$host" +
                (if (port == 443) "" else ":$port") +
                "/</group-access></config-auth>"
            // NcEngine.authHeaders, byte for byte incl. X-Pad.
            val padLen = (64 - ((body.length + 320) % 64)) % 64
            listOf(OcPingShape("POST", "/", body,
                listOf("config-auth", "aggregate-auth"),
                userAgent = "Open AnyConnect VPN Agent v5.01",
                contentType = "application/xml; charset=utf-8",
                headers = listOf(
                    "X-Transcend-Version" to "1",
                    "X-Aggregate-Auth" to "1",
                    "X-AnyConnect-Platform" to "linux-64",
                    "X-Pad" to "0".repeat(maxOf(padLen, 1)))))
        }
    }

    /** First shape only (back-compat for tests/callers). */
    internal fun ocPingRequest(family: String,
                               host: String, port: Int):
            OcPingShape = ocPingShapes(family, host, port)
                .first()

    internal data class OcPingShape(
        val method: String, val path: String,
        val body: String?, val markers: List<String>,
        val userAgent: String = "AnyConnect",
        val contentType: String? = null,
        val headers: List<Pair<String, String>> =
            emptyList())

    /** A ping-gate HTTP answer counts only when the
     *  status is a gateway-ish answer AND (a family
     *  marker is present OR the status is an auth/
     *  upgrade answer a plain web root would not give
     *  to this request). 101 is the Pulse IF-T/TLS
     *  upgrade accept. A random HTTPS site answering 200
     *  with no marker is not proof. Redirects are
     *  followed by the caller (connect follows them too)
     *  and judged at the final answer. */
    internal fun ocPingAccepted(status: Int?,
                                headAndBody: String,
                                markers: List<String>):
            Boolean {
        if (status == null) return false
        if (status == 101) return true
        val text = headAndBody.lowercase()
        if (markers.any { it in text }) return true
        return status in setOf(401, 403, 407)
    }

    /** Redirect target for the ping gate: same-host
     *  https only, exactly the NcEngine rule (credentials
     *  never follow a downgrade; the ping sends none, but
     *  the verdict must match connect's path). Returns
     *  the path to request next, or null to stop. */
    internal fun ocPingRedirectPath(status: Int?,
                                    location: String?,
                                    host: String,
                                    port: Int): String? {
        if (status !in setOf(301, 302, 303, 307, 308))
            return null
        val loc = location?.trim().orEmpty()
        if (loc.isEmpty()) return null
        if (loc.startsWith("/")) return loc
        val uri = try { java.net.URI(loc) }
            catch (e: Exception) { return null }
        if (!uri.scheme.equals("https", true)) return null
        if (!uri.host.equals(host, true)) return null
        val uriPort = if (uri.port == -1) 443 else uri.port
        if (uriPort != port) return null
        val path = uri.rawPath?.takeIf { it.isNotEmpty() }
            ?: "/"
        return if (uri.rawQuery != null)
            "$path?${uri.rawQuery}" else path
    }

    /** TLS (hostname-verified, same as connect) + the
     *  family first request, no login. Tries every
     *  resolved address and every family shape (GP
     *  portal then gateway) inside one budget; follows
     *  same-host redirects like connect; failure detail
     *  names the stage (DNS/TCP-TLS/HTTP). The returned
     *  ms is the validated request->answer round trip. */
    fun openConnectPing(config: ServerConfig,
                        timeoutMs: Int): HandshakeResult {
        val port = if (config.port == 0) 443 else config.port
        val family = app.kaveh.vpn.core.openconnect
            .OcEngines.normalize(config.params["ocProtocol"]
                ?: "") ?: return HandshakeResult(false, null,
                "پروتکل OpenConnect تو کانفیگ شناخته نشد",
                infraError = true)
        if (!OpenConnectHost.isValid(config.host))
            return HandshakeResult(false, null,
                "آدرس سرور OpenConnect نامعتبره")
        val budgetMs = timeoutMs.coerceIn(6_000, 12_000)
        val deadline = deadlineFrom(budgetMs)
        val addrs = try {
            resolveCachedAll(config.host,
                budgetMs = minOf(budgetMs / 3, 2_000))
        } catch (e: Exception) {
            return HandshakeResult(false, null,
                "DNS: آدرس سرور OpenConnect پیدا نشد")
        }
        val shapes = ocPingShapes(family, config.host, port)
        var lastDetail = "TCP/TLS: OpenConnect جواب نداد"
        for ((i, addr) in addrs.withIndex()) {
            for (shape in shapes) {
                val left = remainingMs(deadline)
                if (left <= 200) break
                val share = maxOf(2_000,
                    left / maxOf(1, (addrs.size - i) *
                        shapes.size))
                val attemptDeadline =
                    System.currentTimeMillis() +
                        minOf(left, share)
                try {
                    val (answer, rttMs) = ocPingOnce(
                        config.host, port, addr, shape,
                        attemptDeadline)
                    val status = httpStatusCode(
                        answer.lineSequence()
                            .firstOrNull() ?: "")
                    if (ocPingAccepted(status, answer,
                            shape.markers))
                        return HandshakeResult(true,
                            rttMs.coerceAtLeast(1),
                            "پینگ OpenConnect جواب داد؛ ورود " +
                                "به حساب در پینگ تست نشد")
                    lastDetail = "HTTP: جواب OpenConnect " +
                        "نبود (${status ?: "نامشخص"})"
                } catch (e: Exception) {
                    lastDetail = when {
                        e is javax.net.ssl
                            .SSLHandshakeException ->
                            "TLS/cert: گواهی سرور " +
                                "OpenConnect تأیید نشد"
                        else -> "TCP/TLS: OpenConnect " +
                            "جواب نداد"
                    }
                    if (e is javax.net.ssl
                            .SSLHandshakeException)
                        return HandshakeResult(false, null,
                            lastDetail)
                }
            }
        }
        return HandshakeResult(false, null, lastDetail)
    }

    /** One ping attempt on one address: TLS + request,
     *  following same-host redirects (max 3, like
     *  NcEngine) on fresh connections to the SAME
     *  resolved address. Returns head+bounded body of
     *  the final answer and its request->answer RTT.
     *  The body read is bounded by Content-Length /
     *  chunked framing / 16KB and by the attempt
     *  deadline; a keep-alive gateway that sent a
     *  complete small answer is judged on that answer,
     *  never discarded for not reaching an arbitrary
     *  byte count (the old >512-byte rule hung until
     *  timeout and threw the valid answer away). */
    private fun ocPingOnce(host: String, port: Int,
                           addr: InetAddress,
                           shape: OcPingShape,
                           attemptDeadline: Long):
            Pair<String, Long> {
        var path = shape.path
        var method = shape.method
        var body = shape.body
        var redirects = 0
        while (true) {
            val left = remainingMs(attemptDeadline)
            val answer = tlsSocket(host, port, left, addr)
                .use { sock ->
                    val safeHost = host.filter { it > ' ' }
                    val hostHeader = if (port == 443)
                        safeHost else "$safeHost:$port"
                    val bodyBytes = body
                        ?.toByteArray(Charsets.UTF_8)
                    val req = buildString {
                        append("$method $path HTTP/1.1\r\n")
                        append("Host: $hostHeader\r\n")
                        append("User-Agent: " +
                            "${shape.userAgent}\r\n")
                        append("Accept: */*\r\n")
                        append("Accept-Encoding: identity\r\n")
                        for ((k, v) in shape.headers)
                            append("$k: $v\r\n")
                        if (shape.contentType != null &&
                            shape.headers.none {
                                it.first.equals(
                                    "Content-Type", true) })
                            append("Content-Type: " +
                                "${shape.contentType}\r\n")
                        if (bodyBytes != null &&
                            shape.headers.none {
                                it.first.equals(
                                    "Content-Length", true) })
                            append("Content-Length: " +
                                "${bodyBytes.size}\r\n")
                        if (shape.headers.none {
                                it.first.equals(
                                    "Connection", true) })
                            append("Connection: close\r\n")
                        append("\r\n")
                    }
                    val sentAt = System.nanoTime()
                    sock.outputStream.write(
                        req.toByteArray(Charsets.US_ASCII))
                    if (bodyBytes != null)
                        sock.outputStream.write(bodyBytes)
                    sock.outputStream.flush()
                    val (text, firstByteAt) =
                        readHttpAnswer(sock, attemptDeadline)
                    // RTT = request -> first answer byte.
                    // The body is still read (marker/status
                    // judgement needs it) but its transfer
                    // time is not ping: a gateway trickling
                    // a 16KB page used to report seconds.
                    val rtt = ((firstByteAt
                        ?: System.nanoTime()) - sentAt) /
                        1_000_000
                    text to rtt
                }
            val head = answer.first
                .substringBefore("\r\n\r\n")
            val status = httpStatusCode(
                head.lineSequence().firstOrNull() ?: "")
            val location = head.lineSequence().drop(1)
                .firstOrNull {
                    it.startsWith("Location:", true) }
                ?.substringAfter(':')?.trim()
            val next = if (redirects < 3)
                ocPingRedirectPath(status, location,
                    host, port) else null
            if (next == null) return answer
            redirects++
            path = next
            if (status == 303 ||
                ((status == 301 || status == 302) &&
                    method == "POST")) {
                method = "GET"; body = null
            }
        }
    }

    /** Read one HTTP answer: head to CRLFCRLF, then the
     *  body per Content-Length / chunked / close, capped
     *  at 16KB total and by [attemptDeadline]. A timeout
     *  AFTER a complete head returns what arrived (the
     *  marker/status judgement runs on it) instead of
     *  discarding a valid gateway answer. Returns the
     *  answer text and the nanoTime of its FIRST byte
     *  (null when nothing arrived) so ping RTT excludes
     *  the body read. */
    internal fun readHttpAnswer(sock: Socket,
                                attemptDeadline: Long):
            Pair<String, Long?> {
        val inp = java.io.BufferedInputStream(
            sock.inputStream)
        val buf = java.io.ByteArrayOutputStream()
        var firstByteAt: Long? = null
        fun readByte(): Int {
            sock.soTimeout = remainingMs(attemptDeadline)
            val b = inp.read()
            if (b >= 0 && firstByteAt == null)
                firstByteAt = System.nanoTime()
            return b
        }
        fun result(): Pair<String, Long?> =
            buf.toString(Charsets.ISO_8859_1.name()) to
                firstByteAt
        // Head.
        var matched = 0
        val end = byteArrayOf(13, 10, 13, 10)
        try {
            while (buf.size() < 16_384) {
                val b = readByte()
                if (b < 0) break
                buf.write(b)
                matched = if (b.toByte() == end[matched])
                    matched + 1
                else if (b == 13) 1 else 0
                if (matched == 4) break
            }
        } catch (e: java.net.SocketTimeoutException) {
            if (buf.size() == 0) throw e
            return result()
        }
        val headText = buf.toString(Charsets.ISO_8859_1.name())
        if (!headText.contains("\r\n\r\n")) return result()
        val headers = headText.substringBefore("\r\n\r\n")
            .lineSequence().drop(1).mapNotNull { line ->
                val c = line.indexOf(':')
                if (c <= 0) null else line.substring(0, c)
                    .trim().lowercase() to
                    line.substring(c + 1).trim()
            }.toMap()
        val status = httpStatusCode(
            headText.lineSequence().firstOrNull() ?: "")
        if (status == 101 || status == 204 ||
            status == 304) return result()
        try {
            when {
                headers["transfer-encoding"]
                    ?.contains("chunked", true) == true -> {
                    while (buf.size() < 16_384) {
                        // Chunk size line.
                        val line = StringBuilder()
                        while (true) {
                            val b = readByte()
                            if (b < 0) return result()
                            if (b == 10) break
                            if (b != 13) line.append(
                                b.toChar())
                        }
                        val size = line.toString()
                            .substringBefore(';').trim()
                            .toIntOrNull(16) ?: break
                        if (size == 0) break
                        var leftChunk = size
                        while (leftChunk > 0 &&
                            buf.size() < 16_384) {
                            sock.soTimeout =
                                remainingMs(attemptDeadline)
                            val chunk = ByteArray(
                                minOf(leftChunk, 4096))
                            val n = inp.read(chunk)
                            if (n < 0) return result()
                            buf.write(chunk, 0, n)
                            leftChunk -= n
                        }
                        // Trailing CRLF after the chunk.
                        readByte(); readByte()
                    }
                }
                headers["content-length"] != null -> {
                    var leftBody = headers["content-length"]
                        ?.toIntOrNull() ?: 0
                    while (leftBody > 0 &&
                        buf.size() < 16_384) {
                        sock.soTimeout =
                            remainingMs(attemptDeadline)
                        val chunk = ByteArray(
                            minOf(leftBody, 4096))
                        val n = inp.read(chunk)
                        if (n < 0) break
                        buf.write(chunk, 0, n)
                        leftBody -= n
                    }
                }
                else -> {
                    // Close-delimited: read to EOF/cap.
                    while (buf.size() < 16_384) {
                        sock.soTimeout =
                            remainingMs(attemptDeadline)
                        val chunk = ByteArray(4096)
                        val n = inp.read(chunk)
                        if (n < 0) break
                        buf.write(chunk, 0, n)
                    }
                }
            }
        } catch (e: java.net.SocketTimeoutException) {
            // Complete head already in hand: judge it.
        }
        return result()
    }

    /** Back-compat host/port probe (nc family shape). */
    fun openConnectProbe(host: String, port: Int,
                         timeoutMs: Int): HandshakeResult =
        openConnectPing(ServerConfig(
            id = "probe", name = host,
            protocol = Protocol.OPENCONNECT,
            host = host, port = port), timeoutMs)

    /** OpenVPN test entry: a profile with tls-auth/tls-crypt
     *  (or a static key) drops unauthenticated hard-resets by
     *  design, so the probe would report a healthy server
     *  dead. Say so honestly (infraError: never mark dead)
     *  instead of a fake verdict. Without a static key the
     *  validated hard-reset proves the control channel
     *  answers; credentials are NOT tested (the OpenVPN3
     *  library only connects with a TUN), and the detail
     *  says that. */
    fun openVpnProbe(config: ServerConfig,
                     timeoutMs: Int): HandshakeResult {
        // Test = connect: a config with no CA can never
        // connect (Surfshark/Windscribe manual hosts), so
        // the test must not call it alive first.
        val profileText = try {
            OpenVpnProfile.build(config)
        } catch (e: Exception) { config.raw }
        if (!profileText.contains("BEGIN CERTIFICATE"))
            return HandshakeResult(false, null,
                "این کانفیگ OpenVPN گواهی CA نداره و وصل نمی‌شه؛ " +
                    "فایل .ovpn کامل سرویس رو اد کن",
                infraError = true)
        val profile = try {
            app.kaveh.vpn.core.openvpn.TunnelixOvpnProfile
                .parse(profileText)
        } catch (e: IllegalArgumentException) {
            return HandshakeResult(false, null,
                "پروفایل OpenVPN قبول نشد: ${e.message}",
                infraError = true)
        }
        // Tunnelix-engine probe: hard-reset WITH tls-auth/
        // tls-crypt wrapping when the profile carries it,
        // so static-key servers are tested, not excused.
        val protector = object :
            app.kaveh.vpn.core.openvpn.TunnelixSocketProtector {
            override fun protect(sock: java.net.Socket): Boolean {
                return protectTcp?.invoke(sock) ?: true
            }
            override fun protect(
                sock: java.net.DatagramSocket): Boolean {
                return protectUdp?.invoke(sock) ?: true
            }
        }
        val deadline = deadlineFrom(timeoutMs)
        var last: HandshakeResult? = null
        for ((index, remote) in profile.remotes.withIndex()) {
            val remaining = deadline - System.currentTimeMillis()
            if (remaining <= 0) break
            val budget = openVpnRemoteBudgetMs(remaining,
                profile.remotes.size - index)
            try {
                val ms = app.kaveh.vpn.core.openvpn
                    .TunnelixOpenVpnClient.probe(
                        remote.host, remote.port, remote.tcp,
                        budget.coerceAtLeast(200), profile, protector)
                return if (remote.tcp)
                    HandshakeResult.aliveNoMs(
                        "OpenVPN جواب داد؛ ورود به حساب در تست بررسی نشد")
                else HandshakeResult(true,
                    ms.toLong().coerceAtLeast(1),
                    "OpenVPN جواب داد؛ ورود به حساب در تست بررسی نشد")
            } catch (e: Exception) {
                last = HandshakeResult(false, null,
                    "سرور OpenVPN جواب نداد")
            }
        }
        return last ?: HandshakeResult(false, null,
            "سرور OpenVPN جواب نداد")
    }

    /** Per-remote slice of the overall OpenVPN budget. */
    internal fun openVpnRemoteBudgetMs(remainingMs: Long,
                                       remotesLeft: Int): Int =
        (remainingMs / remotesLeft.coerceAtLeast(1))
            .coerceIn(1, Int.MAX_VALUE.toLong()).toInt()

    /** All remotes of an OpenVPN profile, in order:
     *  (host, port, transport). Falls back to the config's
     *  host/port/transport for generated profiles. */
    internal fun openVpnRemotes(config: ServerConfig):
            List<Triple<String, Int, String>> {
        val defaultTransport =
            if (config.params["transport"] == "tcp") "tcp"
            else "udp"
        val found = Regex(
            "(?im)^\\s*remote\\s+(\\S+)(?:\\s+(\\d+))?" +
                "(?:\\s+(tcp|udp)(?:-[a-z]+)?)?")
            .findAll(config.raw).map { m ->
                val host = m.groupValues[1]
                    .removeSurrounding("[", "]")
                val port = m.groupValues[2].toIntOrNull()
                    ?.takeIf { it in 1..65535 } ?: 1194
                val transport = m.groupValues[3]
                    .ifBlank { defaultTransport }.lowercase()
                Triple(host, port, transport)
            }.toList()
        return found.ifEmpty {
            listOf(Triple(config.host, config.port,
                defaultTransport)) }
    }

    // ---- OpenConnect: full auth (pure-Kotlin engine) ----
    // Same engine + authenticate() path as connect (house
    // same-path rule): nc cookie, gp login+getconfig, pulse
    // auth+config, f5 auth+config. No tunnel/TUN is built.
    fun openConnectFullAuth(config: ServerConfig,
                            timeoutMs: Int): HandshakeResult {
        val user = config.params["username"] ?: ""
        val pass = config.params["password"] ?: ""
        val port = if (config.port == 0) 443 else config.port
        if (user.isBlank() || pass.isBlank())
            return HandshakeResult(false, null,
                "نام کاربری یا رمز OpenConnect تو کانفیگ نیست؛ " +
                    "کانفیگ ناقصه", infraError = true)
        val ocProtocol = config.params["ocProtocol"] ?: ""
        if (app.kaveh.vpn.core.openconnect.OcEngines
                .normalize(ocProtocol) == null)
            return HandshakeResult(false, null,
                "پروتکل OpenConnect تو کانفیگ شناخته نشد: " +
                    ocProtocol, infraError = true)
        if (!OpenConnectHost.isValid(config.host))
            return HandshakeResult(false, null,
                "آدرس سرور OpenConnect نامعتبره")
        if (!acquireFullConnectGate(
                fullConnectTimeoutMs(timeoutMs))) {
            return HandshakeResult(false, null,
                "صف تست ورود شلوغ بود؛ سرور تست نشد",
                infraError = true,
                errorKind = TestErrorKind.Failed)
        }
        val start = System.nanoTime()
        var engine: app.kaveh.vpn.core.openconnect
            .OcEngine? = null
        val cleanedUp =
            java.util.concurrent.atomic.AtomicBoolean(false)
        fun cleanupOnce() {
            if (cleanedUp.compareAndSet(false, true)) {
                try { engine?.close() }
                catch (ignored: Exception) { }
                releaseFullConnectGate()
            }
        }
        var workerStarted = false
        return try {
            val otp = config.params["otp"] ?: ""
            val authGroup = config.params["authGroup"]
                ?: config.params["group"] ?: ""
            val cb = object : app.kaveh.vpn.core.openconnect
                .OcCallbacks {
                override fun protectSocket(
                    socket: Socket): Boolean {
                    // While another tunnel is up the auth
                    // socket must bypass it, like connect.
return protectTcp?.invoke(socket) ?: true
                }
                override fun protectDatagram(
                    socket: DatagramSocket): Boolean {
return protectUdp?.invoke(socket) ?: true
                }
                override fun log(message: String) { }
                override fun onIpConfig(
                    cfg: app.kaveh.vpn.core.openconnect
                        .OcIpConfig) { }
                override fun onIpPacket(
                    packet: ByteArray) { }
                override fun onClosed(reason: String) { }
            }
            val c = app.kaveh.vpn.core.openconnect.OcEngines
                .create(ocProtocol, config.host, port,
                    app.kaveh.vpn.core.openconnect
                        .OcCredentials(user, pass, otp,
                            authGroup), cb)
            engine = c
            workerStarted = true
            val budget = fullConnectTimeoutMs(timeoutMs)
            val call = runBlockingWithTimeout(
                timeoutMs = budget.toLong(),
                graceMs = 2_000,
                onTimeout = { c.close() },
                workerFinally = { cleanupOnce() },
            ) {
                c.authenticate(budget)
                true
            }
            when {
                call.timedOut -> HandshakeResult(false, null,
                    "Timeout",
                    errorKind = TestErrorKind.Timeout,
                    level = TestLevel.FULL_CONNECTION)
                call.value == true -> HandshakeResult
                    .aliveNoMs(
                    "ورود OpenConnect موفق بود (احراز هویت " +
                        "واقعی، بدون ساخت تونل)",
                    level = TestLevel.FULL_CONNECTION)
                else -> HandshakeResult(false, null,
                    "ورود OpenConnect رد شد؛ نام کاربری/رمز " +
                        "یا گروه ورود رو چک کن",
                    errorKind = TestErrorKind.Rejected,
                    level = TestLevel.FULL_CONNECTION)
            }
        } catch (e: app.kaveh.vpn.core.openconnect
                .OcCertException) {
            HandshakeResult(false, null,
                "گواهی سرور OpenConnect تأیید نشد",
                errorKind = TestErrorKind.Rejected,
                level = TestLevel.FULL_CONNECTION)
        } catch (e: app.kaveh.vpn.core.openconnect
                .OcAuthException) {
            HandshakeResult(false, null,
                e.message ?: "ورود OpenConnect رد شد",
                errorKind = TestErrorKind.Rejected,
                level = TestLevel.FULL_CONNECTION)
        } catch (e: Exception) {
            HandshakeResult(false, null,
                "تست OpenConnect نشد: " +
                    (e.message ?: e.javaClass.simpleName),
                level = TestLevel.FULL_CONNECTION)
        } finally {
            if (!workerStarted) cleanupOnce()
        }
    }

    internal class TimeoutCall<T>(
        val completed: Boolean,
        val timedOut: Boolean,
        val value: T?,
    )

    /**
     * Run [block] on a daemon worker, waiting at most
     * [timeoutMs]. On timeout [onTimeout] fires (e.g. a
     * native cancel) and the worker gets [graceMs] more to
     * unwind; if it still has not finished the call is
     * abandoned — [workerFinally] runs whenever the worker
     * eventually exits, so resources it owns are released
     * then, not leaked and not double-freed.
     */
    internal fun <T> runBlockingWithTimeout(
        timeoutMs: Long,
        graceMs: Long,
        onTimeout: () -> Unit = {},
        workerFinally: () -> Unit = {},
        block: () -> T,
    ): TimeoutCall<T> {
        val result =
            java.util.concurrent.atomic.AtomicReference<T?>()
        val failure =
            java.util.concurrent.atomic
                .AtomicReference<Throwable?>()
        val worker = Thread {
            try {
                result.set(block())
            } catch (t: Throwable) {
                failure.set(t)
            } finally {
                workerFinally()
            }
        }
        worker.isDaemon = true
        worker.name = "kaveh-blocking-call"
        try {
            worker.start()
        } catch (t: Throwable) {
            workerFinally()
            throw t
        }
        worker.join(timeoutMs.coerceAtLeast(1))
        var timedOut = false
        if (worker.isAlive) {
            timedOut = true
            try { onTimeout() } catch (ignored: Exception) { }
            worker.join(graceMs.coerceAtLeast(1))
        }
        val completed = !worker.isAlive
        if (completed) failure.get()?.let { throw it }
        return TimeoutCall(completed, timedOut,
            if (completed) result.get() else null)
    }

    private fun tlsSocket(host: String, port: Int, timeoutMs: Int,
                          resolved: InetAddress? = null):
            SSLSocket {
        val factory = SSLSocketFactory.getDefault()
        val sock = factory.createSocket() as SSLSocket
        try {
            protectTcp?.invoke(sock)
            // One overall budget for connect + handshake: each
            // stage gets only what is left of timeoutMs.
            val deadline = deadlineFrom(timeoutMs)
            sock.soTimeout = remainingMs(deadline)
            sock.connect(
                if (resolved != null)
                    InetSocketAddress(resolved, port)
                else InetSocketAddress(host, port),
                remainingMs(deadline))
            // Hostname verification exactly like connect: without
            // endpointIdentificationAlgorithm any valid cert for
            // any name passed, so a MITM tested "alive".
            // SNI only for DNS names (SNIHostName rejects IPs);
            // verification still checks IP SANs for literals.
            val params = sock.sslParameters
            params.endpointIdentificationAlgorithm = "HTTPS"
            if (!host.matches(Regex("[0-9.]+")) && ':' !in host) {
                try {
                    params.serverNames = listOf(SNIHostName(host))
                } catch (e: IllegalArgumentException) { }
            }
            sock.sslParameters = params
            sock.soTimeout = remainingMs(deadline)
            sock.startHandshake()
        } catch (e: Exception) {
            // Caller only gets the socket on success; a failed
            // connect/handshake must not leak the fd.
            try { sock.close() } catch (ignored: Exception) { }
            throw e
        }
        return sock
    }

    /** Status code from an HTTP status line, or null. Parses
     *  the code token; " 200" appearing anywhere in the line
     *  (reason phrase, garbage) is not a 200. */
    internal fun httpStatusCode(statusLine: String): Int? {
        val parts = statusLine.trim().split(Regex("\\s+"))
        if (parts.size < 2 || !parts[0].startsWith("HTTP/"))
            return null
        return parts[1].toIntOrNull()
    }

    /** Milliseconds left until [deadlineMs] (epoch), at least 1
     *  so soTimeout/connect never become infinite (0). TCP
     *  probes budget against ONE overall deadline: a peer
     *  trickling one byte per read must not stretch a 4s probe
     *  into minutes (per-read soTimeout reset on every byte). */
    private fun remainingMs(deadlineMs: Long): Int =
        (deadlineMs - System.currentTimeMillis())
            .coerceIn(1, Int.MAX_VALUE.toLong()).toInt()

    private fun deadlineFrom(timeoutMs: Int): Long =
        System.currentTimeMillis() + timeoutMs

    private fun readStatusLine(sock: Socket,
                               deadlineMs: Long): String {
        val sb = StringBuilder()
        val inp = sock.inputStream
        while (sb.length < 512) {
            sock.soTimeout = remainingMs(deadlineMs)
            val b = inp.read()
            if (b < 0 || b == '\n'.code) break
            if (b != '\r'.code) sb.append(b.toChar())
        }
        return sb.toString().trim()
    }

    // ---- L2TP/IPsec: cheap IKE gate ping only ----
    /**
     * IKE msg1 gate (connect's exact bytes) on UDP 500, then
     * 4500+marker. Returns null when an SA reply proves
     * reachability, or the honest failure result. This is
     * the whole L2TP ping: no login, ever. Full login only
     * happens on connect. */
    /** L2TP ping (Saeid): cheap IKE msg1 gate only, timed.
     *  No login, no account hammering; full login happens
     *  only when connecting to the chosen server. */
    fun l2tpPing(config: ServerConfig,
                 timeoutMs: Int): HandshakeResult =
        ikeReachabilityGate(config.host, timeoutMs)

    /** Retransmits inside one port's budget: one lost UDP
     *  packet must not declare a live server dead (connect
     *  retransmits msg1 for seconds). */
    internal fun l2tpPingAttempts(portBudgetMs: Int): Int =
        if (portBudgetMs >= 1_200) 3 else 2

    /** Median of ping samples (even count: lower middle,
     *  never an average that invents a value). */
    internal fun medianMs(samples: List<Long>): Long {
        val sorted = samples.sorted()
        return sorted[(sorted.size - 1) / 2]
    }

    private fun ikeReachabilityGate(host: String,
                                    timeoutMs: Int = 4_000):
            HandshakeResult {
        // ONE deadline for DNS + both ports: budgets used
        // to stack to 1.5x the caller's timeout.
        val deadline = deadlineFrom(timeoutMs)
        val addr = try {
            resolveCached(host,
                budgetMs = minOf(remainingMs(deadline) / 2,
                    2_000),
                ipv4Only = true)
        } catch (e: IllegalStateException) {
            return HandshakeResult(false, null,
                e.message ?: "آدرس سرور L2TP پیدا نشد")
        } catch (e: Exception) {
            return HandshakeResult(false, null,
                "آدرس سرور L2TP پیدا نشد")
        }
        for (port in listOf(500, 4500)) {
            // Fresh cookie per attempt, only that attempt's
            // reply counts (IkePingProbe): retransmitting one
            // fixed packet while timing from the last send
            // let a late reply to attempt 1 pose as a few-ms
            // RTT (Saeid's A17 log 2026-12-23: Miami 3 ms
            // from Iran).
            val probe = IkePingProbe(port)
            // Per-port budget from the caller's timeout: a
            // fixed 600ms gate declared slow-but-alive
            // servers dead while connect (2.5s waits) worked.
            val portsLeft = if (port == 500) 2 else 1
            val portBudgetMs = (remainingMs(deadline) /
                portsLeft).coerceIn(1, 2_500)
            val rttMs = udpExchangeTimed(addr, port,
                portBudgetMs,
                attempts = l2tpPingAttempts(portBudgetMs),
                packetForAttempt = { probe.packetForAttempt() },
                validate = { probe.validate(it) })
            if (probe.notify != null) return HandshakeResult(false,
                null, L2tpClient.IkeRefusedException(probe.notify!!)
                    .message ?: "سرور L2TP اتصال را رد کرد")
            if (rttMs != null) {
                // Multi-sample: up to 2 extra msg1 samples
                // on the SAME port inside the remaining
                // budget, median reported. One sample from
                // a far server is noise (loss/jitter); extra
                // samples are bounded by ~3x the first RTT
                // each and by the overall deadline, so Test
                // All does not slow down materially. Still
                // msg1 only, fresh cookie per sample, no
                // login. DNS time and a failed UDP-500 wait
                // before a 4500 success are not ping.
                val samples = mutableListOf(rttMs)
                while (samples.size < 3) {
                    val left = remainingMs(deadline)
                    val budget = minOf(left.toLong(),
                        maxOf(500L, rttMs * 3)).toInt()
                    if (budget < 200) break
                    val extra = udpExchangeTimed(addr, port,
                        budget, attempts = 1,
                        packetForAttempt = {
                            probe.packetForAttempt() },
                        validate = { probe.validate(it) })
                        ?: break
                    // A Notify refusal also ends the
                    // exchange (validate returns true for
                    // it): it is NOT an SA round trip and
                    // must never enter the median as a
                    // ping sample.
                    if (probe.notify != null) break
                    samples += extra
                }
                return HandshakeResult(true,
                    medianMs(samples).coerceAtLeast(1), "پینگ L2TP")
            }
        }
        return HandshakeResult(false, null,
            "Timeout")
    }

    internal enum class IkeVerdict { SA, NOTIFY, IGNORE }

    /** A msg1 reply counts only if it carries our initiator
     *  cookie, is main-mode (exchange 2), and its first payload
     *  is SA (accepted) or Notify (refused). */
    internal fun ikeMsg1Verdict(resp: ByteArray,
                                ckyI: ByteArray): IkeVerdict {
        if (resp.size < 28) return IkeVerdict.IGNORE
        if (!resp.copyOf(8).contentEquals(ckyI))
            return IkeVerdict.IGNORE
        if ((resp[18].toInt() and 0xff) != 2)
            return IkeVerdict.IGNORE
        return when (resp[16].toInt() and 0xff) {
            1 -> if (L2tpClient.isValidMsg2Sa(resp))
                    IkeVerdict.SA else IkeVerdict.IGNORE
            // Only ERROR notifies (<16384) are a refusal; status
            // notifies (INITIAL-CONTACT, DPD, ...) are ignored
            // and the probe keeps waiting for the SA reply.
            11 -> if (L2tpClient.errorNotifyTypeOf(resp) != null)
                IkeVerdict.NOTIFY else IkeVerdict.IGNORE
            else -> IkeVerdict.IGNORE
        }
    }

    /**
     * One port's IKE ping attempts. EVERY attempt gets a
     * fresh initiator cookie — same [L2tpClient
     * .buildMainModeMsg1] bytes connect sends, only the
     * cookie differs — and [validate] accepts only a reply
     * carrying the CURRENT attempt's cookie. The old gate
     * built one packet/cookie and retransmitted it while
     * [udpExchangeTimed] timed from the LAST send, so a
     * reply to attempt 1 arriving just after a retransmit
     * was accepted with a fake few-ms RTT (Saeid's A17 log
     * 2026-12-23: «بهترین: Miami — 3 ms (پینگ L2TP)» from
     * Iran, impossible). A late reply to an earlier attempt
     * is now ignored and the wait continues for the current
     * attempt's own reply, so the measured RTT is that
     * attempt's real round trip. Still msg1 only, no login.
     */
    internal class IkePingProbe(private val port: Int) {
        var notify: Int? = null
            private set
        private var currentCky: ByteArray = ByteArray(0)

        fun packetForAttempt(): ByteArray {
            var cky: ByteArray
            do {
                cky = ByteArray(8).also {
                    SecureRandom().nextBytes(it) }
            } while (cky.contentEquals(currentCky))
            currentCky = cky
            val msg1 = L2tpClient.buildMainModeMsg1(cky).first
            return if (port == 4500) ByteArray(4) + msg1
                else msg1
        }

        fun validate(resp: ByteArray): Boolean {
            val body = if (port == 4500 && resp.size > 4 &&
                resp.copyOf(4).all { it == 0.toByte() })
                resp.copyOfRange(4, resp.size) else resp
            return when (HandshakeTester.ikeMsg1Verdict(
                    body, currentCky)) {
                HandshakeTester.IkeVerdict.SA -> true
                HandshakeTester.IkeVerdict.NOTIFY -> {
                    notify = L2tpClient.errorNotifyTypeOf(body)
                    true // refusal is final
                }
                HandshakeTester.IkeVerdict.IGNORE -> false
            }
        }
    }

    /** Kept for tests/callers: the exact bytes connect sends. */
    internal fun ikeSaInitPacket(): ByteArray {
        val ckyI = ByteArray(8).also { SecureRandom().nextBytes(it) }
        return L2tpClient.buildMainModeMsg1(ckyI).first
    }

    /**
     * Why the plain SOCKS/HTTP fallback probe cannot judge
     * this config, or null when it can. Connect dials these
     * through Xray streamSettings, so a ws/grpc/xhttp/...
     * transport or a TLS layer the probe does not speak
     * made the probe verdict meaningless: it dialed plain
     * TCP at a websocket/TLS endpoint and marked a live
     * server dead (or a plain listener alive). Such configs
     * return infraError — never a verdict — and the Xray
     * real-delay path remains their test.
     */
    internal fun fallbackProbeBlockReason(
            config: ServerConfig): String? {
        fun nb(k: String) = config.params[k]?.trim()
            ?.takeIf { it.isNotEmpty() }
        val net = (nb("type") ?: nb("net"))?.lowercase()
            ?.let { when (it) {
                "websocket" -> "ws"
                "splithttp" -> "xhttp"
                "gun" -> "grpc"
                "mkcp" -> "kcp"
                else -> it } }
        // Builder maps raw/http/h2/none to plain tcp.
        if (net != null && net !in setOf(
                "tcp", "raw", "http", "h2", "none"))
            return "ترنسپورت «$net» این کانفیگ با تست ساده " +
                "قابل سنجش نیست؛ سرور تست نشد"
        val security = nb("security")?.lowercase()
            ?: nb("tls")?.lowercase()?.let {
                if (it == "tls" || it == "true") "tls"
                else if (it == "none" || it == "false")
                    "none" else it }
        if (config.protocol == Protocol.SOCKS) {
            if (security != null && security != "none")
                return "SOCKS با TLS/ترنسپورت خاص با تست " +
                    "ساده قابل سنجش نیست؛ سرور تست نشد"
            val version = nb("socksVersion")?.lowercase()
            if (version != null && version != "5")
                return "SOCKS نسخه $version با تست ساده " +
                    "قابل سنجش نیست؛ سرور تست نشد"
        }
        if (config.protocol == Protocol.HTTP) {
            if (security != null && security != "none" &&
                security != "tls")
                return "پروکسی HTTP با امنیت «$security» با " +
                    "تست ساده قابل سنجش نیست؛ سرور تست نشد"
            if (security == "tls") {
                // The probe does wrap TLS, but with SNI =
                // config.host and full verification. A
                // different SNI/Host, insecure, a pin or
                // ECH changes what connect sends.
                val sni = nb("sni")
                val hostParam = nb("host")
                    ?.split(',')?.firstOrNull()?.trim()
                if ((sni != null &&
                        !sni.equals(config.host, true)) ||
                    (hostParam != null &&
                        !hostParam.equals(config.host, true)) ||
                    nb("insecure")?.lowercase() in
                        setOf("1", "true", "yes") ||
                    nb("pinSHA256") != null ||
                    nb("ech") != null || nb("fp") != null)
                    return "پروکسی HTTPS با SNI/گواهی خاص " +
                        "با تست ساده قابل سنجش نیست؛ " +
                        "سرور تست نشد"
            }
        }
        return null
    }

    // ---- SOCKS5: real auth + CONNECT (fallback path; the
    // UI normally real-delay tests SOCKS through Xray) ----
    fun socks5Probe(config: ServerConfig, timeoutMs: Int):
            HandshakeResult {
        fallbackProbeBlockReason(config)?.let {
            return HandshakeResult(false, null, it,
                infraError = true) }
        val start = System.nanoTime()
        val deadline = deadlineFrom(
            timeoutMs.coerceIn(1000, 8000))
        val user = config.params["username"]
            ?: config.params["userinfo"]
                ?.substringBefore(':') ?: ""
        val pass = config.params["password"]
            ?: config.params["userinfo"]
                ?.substringAfter(':', "") ?: ""
        return try {
            val addr = resolveCached(config.host,
                budgetMs = minOf(timeoutMs / 2, 2_000))
            Socket().use { sock ->
                protectTcp?.invoke(sock)
                sock.soTimeout = remainingMs(deadline)
                sock.connect(InetSocketAddress(addr,
                    config.port), remainingMs(deadline))
                // Offer no-auth + user/pass like the Xray
                // socks outbound; the server picks.
                sock.outputStream.write(byteArrayOf(5, 2, 0, 2))
                sock.outputStream.flush()
                val resp = readFully(sock, 2, deadline)
                if (resp == null || resp[0].toInt() != 5)
                    return HandshakeResult(false, null,
                        "SOCKS5 جواب درست نداد")
                when (resp[1].toInt() and 0xff) {
                    2 -> {
                        // RFC1929 auth with the real
                        // credentials: one attempt only.
                        if (user.isBlank())
                            return HandshakeResult(false, null,
                                "SOCKS5 احراز هویت می‌خواد ولی " +
                                    "نام کاربری تو کانفیگ نیست",
                                infraError = true)
                        val u = user.toByteArray(
                            Charsets.UTF_8)
                        val pw = pass.toByteArray(
                            Charsets.UTF_8)
                        if (u.size > 255 || pw.size > 255)
                            return HandshakeResult(false, null,
                                "نام کاربری/رمز SOCKS5 زیادی " +
                                    "بلنده", infraError = true)
                        sock.outputStream.write(
                            byteArrayOf(1, u.size.toByte()) + u +
                                byteArrayOf(pw.size.toByte()) +
                                pw)
                        sock.outputStream.flush()
                        val auth = readFully(sock, 2, deadline)
                        if (auth == null ||
                            auth[1].toInt() != 0)
                            return HandshakeResult(false, null,
                                "ورود SOCKS5 رد شد؛ نام " +
                                    "کاربری یا رمز اشتباهه")
                        socksConnect(sock, deadline, start,
                            "ورود SOCKS5 و اتصال واقعی موفق بود")
                    }
                    0 -> socksConnect(sock, deadline, start,
                        "SOCKS5 اتصال واقعی برقرار کرد")
                    else -> HandshakeResult(false, null,
                        "SOCKS5 روش احراز هویت قابل قبول ندارد")
                }
            }
        } catch (e: Exception) {
            HandshakeResult(false, null,
                "SOCKS5 جواب نداد")
        }
    }

    /** SOCKS5 CONNECT to a real target + full reply parse
     *  (bound address length depends on ATYP; leaving it
     *  unread was fine for closing, but a truncated reply
     *  must not count as success). */
    private fun socksConnect(sock: Socket, deadline: Long,
                             start: Long,
                             okDetail: String):
            HandshakeResult {
        // IP-literal target (1.1.1.1:443): a domain target
        // made the verdict depend on the proxy's DNS,
        // which many SS/SOCKS servers do not relay.
        val req = byteArrayOf(5, 1, 0, 1, 1, 1, 1, 1,
            0x01, 0xbb.toByte()) // 443
        sock.outputStream.write(req)
        sock.outputStream.flush()
        val head = readFully(sock, 4, deadline)
            ?: return HandshakeResult(false, null,
                "SOCKS5 اتصال را رد کرد")
        if (head[0].toInt() != 5 || head[1].toInt() != 0)
            return HandshakeResult(false, null,
                "SOCKS5 اتصال را رد کرد " +
                    "(کد ${head[1].toInt() and 0xff})")
        val addrLen = when (head[3].toInt() and 0xff) {
            1 -> 4
            4 -> 16
            3 -> (readFully(sock, 1, deadline)
                ?.get(0)?.toInt()?.and(0xff))
                ?: return HandshakeResult(false, null,
                    "جواب SOCKS5 ناقص بود")
            else -> return HandshakeResult(false, null,
                "جواب SOCKS5 ناقص بود")
        }
        if (readFully(sock, addrLen + 2, deadline) == null)
            return HandshakeResult(false, null,
                "جواب SOCKS5 ناقص بود")
        return HandshakeResult.aliveNoMs(okDetail)
    }

    private fun readFully(sock: Socket, n: Int,
                          deadlineMs: Long): ByteArray? {
        val buf = ByteArray(n)
        var read = 0
        while (read < n) {
            sock.soTimeout = remainingMs(deadlineMs)
            val r = sock.inputStream.read(buf, read, n - read)
            if (r < 0) return null
            read += r
        }
        return buf
    }

    // ---- HTTP proxy: real CONNECT with credentials ----
    fun httpConnectProbe(config: ServerConfig, timeoutMs: Int):
            HandshakeResult {
        fallbackProbeBlockReason(config)?.let {
            return HandshakeResult(false, null, it,
                infraError = true) }
        val start = System.nanoTime()
        val deadline = deadlineFrom(
            timeoutMs.coerceIn(1000, 8000))
        val user = config.params["username"]
            ?: config.params["userinfo"]
                ?.substringBefore(':') ?: ""
        val pass = config.params["password"]
            ?: config.params["userinfo"]
                ?.substringAfter(':', "") ?: ""
        return try {
            // https:// proxy links are HTTP-over-TLS; the
            // connect path wraps TLS (streamSettings), so the
            // probe must too, with hostname verification.
            val addr = resolveCached(config.host,
                budgetMs = minOf(timeoutMs / 2, 2_000))
            val sock: Socket =
                if (config.params["security"]
                        ?.lowercase() == "tls")
                    tlsSocket(config.host, config.port,
                        remainingMs(deadline), addr)
                else Socket().also {
                    protectTcp?.invoke(it)
                    it.soTimeout = remainingMs(deadline)
                    it.connect(InetSocketAddress(addr,
                        config.port), remainingMs(deadline))
                }
            sock.use {
                val authHeader = if (user.isNotBlank()) {
                    val token = Base64.getEncoder()
                        .encodeToString(
                            "$user:$pass".toByteArray(
                                Charsets.UTF_8))
                    "Proxy-Authorization: Basic $token\r\n"
                } else ""
                val req = "CONNECT 1.1.1.1:443 " +
                    "HTTP/1.1\r\n" +
                    "Host: 1.1.1.1:443\r\n" +
                    authHeader + "\r\n"
                it.outputStream.write(req.toByteArray())
                it.outputStream.flush()
                val status = readStatusLine(it, deadline)
                when (httpStatusCode(status)) {
                    200 -> HandshakeResult.aliveNoMs(
                        if (user.isNotBlank())
                            "ورود پروکسی HTTP و اتصال واقعی " +
                                "موفق بود"
                        else "پروکسی HTTP اتصال واقعی " +
                            "برقرار کرد")
                    // 407 after sending credentials = wrong
                    // credentials, never "alive". Without
                    // credentials in the config it only
                    // proves the proxy answers.
                    407 -> if (user.isNotBlank())
                        HandshakeResult(false, null,
                            "ورود پروکسی HTTP رد شد؛ نام " +
                                "کاربری یا رمز اشتباهه")
                    else HandshakeResult(false, null,
                        "پروکسی HTTP احراز هویت می‌خواد ولی " +
                            "نام کاربری تو کانفیگ نیست",
                        infraError = true)
                    else -> HandshakeResult(false, null,
                        "پروکسی HTTP اتصال را رد کرد")
                }
            }
        } catch (e: Exception) {
            HandshakeResult(false, null,
                "HTTP پروکسی جواب نداد")
        }
    }

    // ---- shared UDP exchange ----
    /**
     * Connected-socket UDP probe: kernel filters replies to the
     * exact server address/port (connect does the same), one
     * retransmit inside the budget, and only a reply [validate]
     * accepts counts. Invalid replies keep the wait going until
     * the attempt window ends instead of ending the probe.
     */
    private fun udpExchange(addr: InetAddress, port: Int,
                            timeoutMs: Int, attempts: Int,
                            beforeSend: (DatagramSocket) -> Unit = {},
                            packetForAttempt: (Int) -> ByteArray,
                            validate: (ByteArray) -> Boolean): Boolean =
        udpExchangeTimed(addr, port, timeoutMs, attempts,
            beforeSend, packetForAttempt, validate) != null

    /** Like [udpExchange] but returns the round-trip time
     *  of the SUCCESSFUL attempt (its send -> validated
     *  reply), or null. Time spent on earlier lost attempts
     *  is not part of the ping number — which is only honest
     *  if each attempt's packet is uniquely identifiable and
     *  [validate] binds the reply to the CURRENT attempt
     *  (WireGuard: fresh initiator; OpenVPN: fresh session
     *  id; IKE: fresh cookie via [IkePingProbe]). As a
     *  guard for any caller that retransmits identical
     *  bytes, an identical packet is timed from its FIRST
     *  send (Karn's algorithm): a reply to the first send
     *  arriving after a retransmit can then never report
     *  an RTT smaller than the real round trip. */
    internal fun udpExchangeTimed(addr: InetAddress, port: Int,
                            timeoutMs: Int, attempts: Int,
                            beforeSend: (DatagramSocket) -> Unit = {},
                            packetForAttempt: (Int) -> ByteArray,
                            validate: (ByteArray) -> Boolean): Long? {
        if (timeoutMs <= 0) return null
        val deadline = System.currentTimeMillis() + timeoutMs
        DatagramSocket().use { sock ->
            if (protectUdp?.invoke(sock) == false) return null
            sock.connect(addr, port)
            var prevPacket: ByteArray? = null
            var firstSentNs = 0L
            for (attempt in 0 until attempts) {
                val remaining = deadline - System.currentTimeMillis()
                if (remaining <= 0) break
                // Junk/iPackets only before the FIRST attempt:
                // repeating them on retransmit is noise the
                // peer never asked for twice.
                if (attempt == 0) beforeSend(sock)
                val sendPacket = packetForAttempt(attempt)
                if (prevPacket == null ||
                    !sendPacket.contentEquals(prevPacket)) {
                    firstSentNs = System.nanoTime()
                    prevPacket = sendPacket
                }
                sock.send(DatagramPacket(sendPacket, sendPacket.size,
                    addr, port))
                val windowEnd = System.currentTimeMillis() +
                    remaining / (attempts - attempt)
                while (System.currentTimeMillis() < windowEnd) {
                    sock.soTimeout = maxOf(1,
                        (windowEnd - System.currentTimeMillis())
                            .toInt())
                    val buf = ByteArray(2048)
                    val resp = DatagramPacket(buf, buf.size)
                    try {
                        sock.receive(resp)
                    } catch (e: Exception) {
                        break // timeout or ICMP unreachable
                    }
                    if (validate(buf.copyOf(resp.length)))
                        return ((System.nanoTime() -
                            firstSentNs) / 1_000_000)
                            .coerceAtLeast(1)
                }
            }
        }
        return null
    }

    fun tcpConnect(host: String, port: Int, timeoutMs: Int):
            HandshakeResult {
        val start = System.nanoTime()
        return try {
            val addr = resolveCached(host,
                budgetMs = minOf(timeoutMs / 2, 2_000))
            val t0 = System.nanoTime()
            Socket().use {
                protectTcp?.invoke(it)
                it.connect(InetSocketAddress(addr, port), timeoutMs)
            }
            // Single SYN/SYN-ACK round trip, timed from
            // connect (DNS excluded): an honest RTT.
            HandshakeResult(true,
                ((System.nanoTime() - t0) / 1_000_000)
                    .coerceAtLeast(1), "پینگ جواب داد")
        } catch (e: Exception) {
            HandshakeResult(false, null, "سرور جواب نداد")
        }
    }

    fun tlsHandshake(host: String, port: Int, timeoutMs: Int):
            HandshakeResult {
        val start = System.nanoTime()
        return try {
            tlsSocket(host, port, timeoutMs).use { }
            HandshakeResult.aliveNoMs("پینگ جواب داد")
        } catch (e: Exception) {
            val answered = e is javax.net.ssl.SSLException
            if (answered) HandshakeResult.aliveNoMs(
                "TLS answered")
            else HandshakeResult(false, null, e.javaClass.simpleName)
        }
    }
}
