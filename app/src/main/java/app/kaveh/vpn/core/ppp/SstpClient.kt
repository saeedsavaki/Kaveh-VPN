package app.kaveh.vpn.core.ppp

import java.io.BufferedInputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.Socket
import java.security.MessageDigest
import java.util.UUID
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * SSTP client (MS-SSTP): HTTPS handshake, Call Connect Request/Ack,
 * PPP session inside data packets, Call Connected with crypto binding
 * (SHA-256) after PPP authentication.
 *
 * Blocking I/O on the caller's thread; [connect] returns after IPCP is
 * up (or throws), then [runLoop] pumps packets until close. The TUN
 * side is wired by the VpnService via [onIpConfig]/[onIpPacket] and
 * [sendIpPacket].
 *
 * NOT live-tested against a real SSTP server yet (no device/server in
 * the build environment); protocol logic is unit-tested against a
 * fake SSTP+PPP server over a plain socket.
 */
class SstpClient(
    private val host: String,
    private val port: Int = 443,
    private val username: String,
    private val password: String,
    /**
     * Protect the outer socket from the VPN tunnel
     * (VpnService.protect). The result is honoured
     * fail-closed: a Boolean false aborts the connect.
     *
     * Type note: this is (Socket) -> Any? rather than
     * (Socket) -> Boolean because existing callers pass
     * both shapes — KavehVpnService passes
     * { sock -> protect(sock) } (Boolean, previously
     * discarded by the Unit type: fail-open), while the
     * ping path in TestDesign passes a Unit lambda
     * through HandshakeTester.protectTcp, which is
     * ((Socket) -> Unit)?. A Boolean-typed parameter
     * would not compile against the Unit lambda, and a
     * secondary-constructor overload is ambiguous for
     * the Boolean lambda. Any? accepts both and the
     * check below aborts exactly on `false`; Unit/null
     * (no VpnService, ping path) proceeds as before.
     * When protectTcp becomes Boolean-typed, this can
     * narrow to (Socket) -> Boolean.
     */
    private val protect: (Socket) -> Any? = { true },
    /**
     * Test hook: in-memory streams instead of a TLS socket (the
     * build VM blocks Java TCP even on loopback). Null = real TLS.
     */
    private val streamFactory:
        (() -> Pair<java.io.InputStream, java.io.OutputStream>)? = null,
    /** Pre-resolved address (ping path resolves DNS under
     *  its own deadline/cache); SNI and Host header still
     *  use [host]. Null = resolve inside connect. */
    private val connectAddress: java.net.InetAddress? = null,
    /** All resolved addresses to try in order (ping path);
     *  connect passes null and resolves the host itself.
     *  A DDNS Gate host can resolve to several IPs and the
     *  first may be dead/filtered while another answers —
     *  trying only the first declared live servers dead. */
    private val connectAddresses:
        List<java.net.InetAddress> = emptyList(),
    /** Total budget for completing ONE SSTP packet once its
     *  first byte arrived (anti-trickle). */
    private val packetDeadlineMs: Long = 10_000,
    private val log: (String) -> Unit = {},
    /** TOFU pin for VPN Gate self-signed relay certs
     *  (Claude review 2026-12-24): the random-CN cert cannot
     *  be hostname-verified, so the first-seen SHA-256
     *  fingerprint is pinned per host and a later CHANGE is
     *  rejected (MITM or relay re-key; user re-adds the
     *  server to re-pin). Null pin = first sight. The ping
     *  path passes no store and never pins. */
    private val certPinFor: (String) -> String? = { null },
    private val onCertPin: (String, String) -> Unit = { _, _ -> },
    private val onIpConfig: (PppIpConfig) -> Unit = {},
    private val onIpPacket: (ByteArray) -> Unit = {},
    private val onClosed: (String) -> Unit = {},
) {
    @Volatile var closed = false; private set
    /** Exactly one close wins, from any thread. */
    private val closeOnce =
        java.util.concurrent.atomic.AtomicBoolean(false)
    /** Absolute connect deadline (epoch ms), set at the very
     *  start of connect(); 0 once IPCP is up. Every stage
     *  (TLS, HTTP, Call Connect, PPP negotiation) draws from
     *  this ONE budget instead of each getting a fresh
     *  timeoutMs. */
    @Volatile private var connectDeadlineMs = 0L

    private fun remainingConnectMs(): Int {
        val deadline = connectDeadlineMs
        if (deadline == 0L) return Int.MAX_VALUE
        val left = deadline - System.currentTimeMillis()
        if (left <= 0) throw IllegalStateException(
            when {
                !::ppp.isInitialized ->
                    "SSTP کامل نشد؛ سرور در مرحله شروع " +
                        "اتصال (TLS/HTTP) جواب نداد"
                !ppp.isLcpDone ->
                    "SSTP کامل نشد؛ سرور در مرحله شروع " +
                        "PPP (LCP) جواب نداد"
                !ppp.isAuthenticated ->
                    "SSTP کامل نشد؛ سرور در مرحله احراز " +
                        "هویت جواب نداد"
                else ->
                    "احراز هویت SSTP شد ولی سرور آی‌پی " +
                        "نداد؛ IPCP جواب نداد"
            })
        return left.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
    }
    @Volatile private var closeReason: String? = null
    @Volatile private var lastReceiveMs = 0L
    /** Bytes of the current SSTP packet already read; a read
     *  timeout with a partial packet means the stream is
     *  desynced/dead, not merely idle. */
    private var partialPacketBytes = 0
    /** Epoch ms by which the packet currently being read
     *  must complete; 0 while waiting for its first byte
     *  (idle silence is governed by echo/dead-peer logic,
     *  not by the per-packet budget). */
    private var packetDeadlineAtMs = 0L
    @Volatile private var socket: Socket? = null
    /** Guards socket/stream registration vs close(): a
     *  cancel landing mid-TLS must not leave a live socket
     *  registered after close() already ran. */
    private val stateLock = Any()
    private val notifiedOnce =
        java.util.concurrent.atomic.AtomicBoolean(false)
    /** close() in progress/done: the PPP session's own
     *  onClosed (fired by ppp.close() inside close()) must
     *  not win notifyClosedOnce with a generic reason over
     *  the real one (Call Abort / loop error / user stop). */
    private val closeStarted =
        java.util.concurrent.atomic.AtomicBoolean(false)
    private var oversizedLogged = false

    private fun notifyClosedOnce(reason: String) {
        if (notifiedOnce.compareAndSet(false, true))
            onClosed(reason)
    }
    private var input: InputStream? = null
    private var output: OutputStream? = null
    private val writeLock =
        java.util.concurrent.locks.ReentrantLock()
    @Volatile private var callEstablished = false
    private var nonce: ByteArray? = null
    private var certHash: ByteArray = ByteArray(32)
    private var certEncoded: ByteArray? = null
    private var hashProtocol: Int = 0x02 // SHA-256
    lateinit var ppp: PppSession; private set
    fun dataStats(): String =
        if (::ppp.isInitialized) ppp.dataStats()
        else "ppp not started"
    @Volatile var bytesIn = 0L; private set
    @Volatile var bytesOut = 0L; private set

    /** Connect + negotiate until IPCP up. Throws on failure.
     *  Every throw path closes the socket/streams (no fd leak),
     *  and closing before IPCP is a failure, never a success. */
    fun connect(timeoutMs: Int = 30_000) {
        // Bug 17: Gate self-signed TOFU is only safe with
        // the PUBLIC vpn/vpn pair. Private credentials to
        // an unverifiable *.opengw.net host = MITM steals
        // the MS-CHAPv2 exchange on first connect.
        if (!gateCredsAllowed(host, username, password))
            throw IllegalStateException(
                "این سرور VPN Gate گواهی قابل بررسی نداره؛ " +
                "فقط با یوزر/پسورد عمومی vpn وصل می‌شه. " +
                "پسورد خصوصی رو بهش نمی‌فرستم")
        try {
            connectInternal(timeoutMs)
        } catch (e: Exception) {
            // Backup close: if a racing close() consumed the
            // closeOnce before the socket was registered,
            // closeSocketOnly() is a no-op and the socket
            // would leak (and keep the peer session alive).
            // close() also closes the PPP session.
            val sock = socket
            close()
            try { sock?.close() } catch (ignored: Exception) { }
            try { socket?.close() } catch (ignored: Exception) { }
            throw e
        }
    }

    /** Ping path: TCP + TLS + HTTP + Call Connect, then
     *  disconnect. NO PPP, NO login — like the L2TP IKE
     *  gate, a ping must not hammer the account with
     *  credentials. Throws on failure; always closes.
     *  Returns the Call Connect Request->Ack round trip
     *  in ms: one validated request/response pair on the
     *  exact connect path, so the card can show a real
     *  ping number instead of a bare "alive". */
    fun probe(timeoutMs: Int = 4_000): Long {
        try {
            val rttMs = establishSstp(timeoutMs)
            log("SSTP probe ok (Call Connect Ack, no login)")
            return rttMs
        } finally {
            val sock = socket
            closeSocketOnly()
            try { sock?.close() } catch (ignored: Exception) { }
        }
    }

    /** TCP/TLS + HTTP + Call Connect Request/Ack, shared by
     *  connect() and the no-login probe() — ping and
     *  connect walk this exact path, so a ping verdict can
     *  never disagree with connect about TCP/TLS/HTTP/Call
     *  Connect. Registers the socket BEFORE the TLS
     *  handshake so a cancel mid-handshake can close it and
     *  unblock the reader. Returns the Call Connect RTT. */
    private fun establishSstp(timeoutMs: Int): Long {
        if (closed) throw IllegalStateException(
            "SSTP قبل از شروع بسته شده")
        // Deadline from the START: TLS + HTTP + Call Connect
        // used to consume unbounded multiples of timeoutMs
        // before the PPP pump even created its deadline.
        connectDeadlineMs =
            System.currentTimeMillis() + timeoutMs
        log("SSTP connecting to $host:$port")
        if (streamFactory != null) {
            val (inp, out) = streamFactory.invoke()
            synchronized(stateLock) {
                if (closed) {
                    try { inp.close() } catch (e: Exception) { }
                    try { out.close() } catch (e: Exception) { }
                    throw IllegalStateException(
                        "SSTP وسط شروع بسته شد")
                }
                input = BufferedInputStream(inp)
                output = out
            }
        } else {
            val sock = tlsSocketAny(remainingConnectMs())
            // tlsSocket registered the socket before the
            // handshake; if close() raced us, it already
            // closed the socket and we must not proceed.
            if (closed) {
                try { sock.close() } catch (e: Exception) { }
                throw IllegalStateException(
                    "SSTP وسط شروع بسته شد")
            }
            sock.soTimeout = remainingConnectMs()
            input = BufferedInputStream(sock.getInputStream())
            output = sock.getOutputStream()
        }

        httpHandshake()
        if (closed) throw IllegalStateException(
            "SSTP وسط شروع بسته شد")
        val sentAt = System.nanoTime()
        sendCallConnectRequest()
        readCallConnectAck()
        if (closed) throw IllegalStateException(
            "SSTP وسط شروع بسته شد")
        return ((System.nanoTime() - sentAt) / 1_000_000)
            .coerceAtLeast(1)
    }

    private fun connectInternal(timeoutMs: Int) {
        establishSstp(timeoutMs)

        ppp = PppSession(
            transport = object : PppTransport {
                override fun sendPppFrame(frame: ByteArray) =
                    // FF03 address/control prefix: accepted by all
                    // SSTP servers (ACFC only permits omission).
                    sendDataPacket(byteArrayOf(0xff.toByte(), 0x03) + frame)
            },
            username = username,
            password = password,
            wantMppe = true,
            // SSTP crypto binding needs MS-CHAPv2's HLAK:
            // PAP/CHAP-MD5/no-auth are refused explicitly.
            requireMsChapV2 = true,
            log = log,
            onAuthenticated = { hlak -> sendCallConnected(hlak) },
            onIpConfig = onIpConfig,
            onIpPacket = { pkt -> bytesIn += pkt.size; onIpPacket(pkt) },
            onClosed = { reason ->
                // Peer/PPP-initiated close notifies with its
                // reason; a close() we initiated (which calls
                // ppp.close()) keeps its own reason / silence.
                if (!closeStarted.get()) {
                    val fa = sstpReasonFa(reason)
                    closeReason = fa; close()
                    notifyClosedOnce(fa)
                }
            },
        )
        ppp.start()
        // Short read timeout during negotiation so PPP
        // retransmit tick() runs: one lost LCP/IPCP packet
        // must not hang the connect until the deadline.
        socket?.soTimeout = 1_000
        // Pump until IPCP up (then caller runs runLoop),
        // inside the SAME deadline set at connect start.
        while (ppp.ipConfig == null && !closed) {
            remainingConnectMs() // throws past the deadline
            try {
                pumpOne()
            } catch (e: java.net.SocketTimeoutException) {
                if (partialPacketBytes > 0) throw
                    IllegalStateException(
                        "سرور SSTP وسط پکت قطع شد")
                ppp.tick()
            }
        }
        if (ppp.ipConfig == null) throw IllegalStateException(
            closeReason ?: "SSTP قبل از کامل شدن قطع شد")
        connectDeadlineMs = 0L
        lastReceiveMs = System.currentTimeMillis()
        // Finite timeout so runLoop can send Echo-Requests and
        // detect a dead peer instead of blocking forever.
        socket?.soTimeout = READ_TIMEOUT_MS
    }

    /** Blocking pump after connect(); returns when closed.
     *  Dead-peer detection: finite read timeout, an SSTP
     *  Echo-Request after [ECHO_AFTER_IDLE_MS] of silence, and
     *  close+onClosed when nothing valid arrives for
     *  [DEAD_AFTER_MS]. (Stream-factory test mode has no socket
     *  timeout, so reads there simply block as before.) */
    /** PPP close reasons mapped to honest Persian (wrong
     *  password must say so, not leak raw English). */
    private fun sstpReasonFa(reason: String): String = when {
        reason.contains("authentication failed", true) ->
            "لاگین SSTP رد شد؛ نام کاربری یا رمز درست نیست"
        reason.contains("not supported", true) ->
            "سرور SSTP روش احراز هویتی می‌خواد که کاوه " +
                "پشتیبانی نمی‌کنه"
        reason.contains("authenticator", true) ->
            "احراز هویت SSTP کامل نشد؛ پاسخ سرور درست نبود"
        reason.contains("terminated", true) ->
            "سرور SSTP نشست PPP را قطع کرد"
        else -> reason
    }

    fun runLoop() {
        if (lastReceiveMs == 0L)
            lastReceiveMs = System.currentTimeMillis()
        var lastEchoMs = 0L
        try {
            while (!closed) {
                try {
                    pumpOne()
                } catch (e: java.net.SocketTimeoutException) {
                    if (closed) break
                    if (partialPacketBytes > 0) throw
                        IllegalStateException(
                            "سرور SSTP وسط پکت قطع شد")
                    // Retransmit a still-unacked CCP request
                    // even after IPCP is up (see PppSession
                    // .tick); settled stages no-op.
                    if (::ppp.isInitialized) ppp.tick()
                    val now = System.currentTimeMillis()
                    val silentMs = now - lastReceiveMs
                    if (silentMs >= DEAD_AFTER_MS) throw
                        IllegalStateException(
                            "سرور SSTP جواب نمی‌ده؛ اتصال قطع شد")
                    if (silentMs >= ECHO_AFTER_IDLE_MS &&
                        now - lastEchoMs >= ECHO_AFTER_IDLE_MS) {
                        // SSTP Echo + PPP LCP Echo: some servers
                        // (SoftEther/VPN Gate) abort the call
                        // after ~10s of client silence.
                        sendControlMessage(0x0008, ByteArray(0))
                        if (::ppp.isInitialized)
                            ppp.sendEchoRequest()
                        lastEchoMs = now
                    }
                }
            }
        } catch (e: Exception) {
            if (!closed) {
                log("SSTP loop ended: ${e.message}")
                close()
                notifyClosedOnce(
                    e.message ?: "اتصال SSTP قطع شد")
            }
        }
    }

    fun sendIpPacket(packet: ByteArray) {
        if (closed || !::ppp.isInitialized) return
        bytesOut += packet.size
        ppp.sendIpPacket(packet)
    }

    fun close() {
        // SOCKET FIRST, always. The old order sent Call
        // Disconnect first, which needs writeLock: if another
        // thread was blocked writing to a dead peer (holding
        // the lock), close() deadlocked behind it and the
        // socket — the one thing that would unblock the
        // writer and the reader — was never closed. Closing
        // the TLS socket is itself the disconnect signal.
        // Best-effort Call Disconnect ONLY when the write
        // lock is immediately free (some gateways hold the
        // call/IP until timeout otherwise, so an instant
        // reconnect can be rejected as already logged in);
        // if a writer is blocked, skip it and close the
        // socket, which is what unblocks that writer.
        if (!closeStarted.compareAndSet(false, true)) {
            closeSocketOnly(); return
        }
        if (callEstablished && !closed &&
            writeLock.tryLock()) {
            try {
                val out = output
                if (out != null && !closed) {
                    val msg = byteArrayOf(
                        0x10, 0x01, 0x00, 0x08,
                        0x00, 0x06, 0x00, 0x00)
                    out.write(msg); out.flush()
                }
            } catch (e: Exception) {
            } finally { writeLock.unlock() }
        }
        closeSocketOnly()
        // PPP session closed too (state + timers), AFTER the
        // socket: its LCP Terminate write then drops on the
        // closed check in writeRaw instead of blocking
        // behind a writer stuck on a dead peer. The socket
        // close is itself the disconnect signal.
        try { if (::ppp.isInitialized) ppp.close() }
        catch (e: Exception) { }
    }

    /** Close socket/streams, socket before anything else;
     *  used on connect-failure paths too. Idempotent and
     *  safe from any thread, including while another thread
     *  is blocked in read or write. */
    private fun closeSocketOnly() {
        val sock: Socket?
        val inp: InputStream?
        val out: OutputStream?
        synchronized(stateLock) {
            if (!closeOnce.compareAndSet(false, true)) return
            closed = true
            sock = socket; inp = input; out = output
            socket = null; input = null; output = null
        }
        try { sock?.close() } catch (e: Exception) { }
        try { inp?.close() } catch (e: Exception) { }
        try { out?.close() } catch (e: Exception) { }
    }

    // ---------- TLS ----------
    /** TLS to the first address that answers, sharing the
     *  one connect deadline. Each failed address is logged
     *  with its stage so the next A17 log says whether DNS,
     *  TCP, TLS/cert or HTTP/Call-Connect failed. */
    private fun tlsSocketAny(timeoutMs: Int): Socket {
        val addrs = connectAddresses.ifEmpty {
            listOfNotNull(connectAddress) }
        if (addrs.size <= 1) return tlsSocket(timeoutMs)
        var last: Exception? = null
        for ((i, addr) in addrs.withIndex()) {
            if (closed) throw IllegalStateException(
                "SSTP وسط شروع بسته شد")
            val left = remainingConnectMs()
            // Per-address share so a dead first IP cannot
            // eat the whole budget.
            val share = maxOf(1_500,
                left / (addrs.size - i))
            try {
                return tlsSocket(minOf(left, share), addr)
            } catch (e: Exception) {
                last = e
                log("SSTP address ${i + 1}/${addrs.size} " +
                    "failed: ${e.javaClass.simpleName}: " +
                    "${e.message}")
                // Cert failure is host-wide, not per-IP:
                // retrying other IPs only repeats it.
                if (e is javax.net.ssl.SSLHandshakeException ||
                    e is java.security.cert.CertificateException)
                    throw e
            }
        }
        throw last ?: IllegalStateException(
            "سرور SSTP جواب نداد")
    }

    private fun tlsSocket(timeoutMs: Int,
                          addr: java.net.InetAddress? =
                              connectAddress): Socket {
        // VPN Gate (*.opengw.net): ~75% of relays present a
        // self-signed 1024-bit cert with a RANDOM CN
        // (SoftEther forum, by design against censorship
        // fingerprinting); the rest share a *.opengw.net
        // wildcard. Platform trust + HTTPS hostname
        // verification therefore rejected almost every Gate
        // SSTP server before Call Connect — ping and connect
        // both dead (A17 vc262: no SSTP ping at all).
        // Tunnelix ships verifyCert OFF by default with the
        // note "Keep off for VPN Gate servers". Kaveh keeps
        // full verification for every other host and accepts
        // a self-signed leaf ONLY for opengw.net (public
        // relays, public vpn/vpn credentials; the SSTP
        // crypto binding still ties the call to this cert).
        val factory = if (isVpnGateHost(host))
            vpnGateSslContext().socketFactory
        else SSLSocketFactory.getDefault()
        val sock = factory.createSocket() as SSLSocket
        // Register BEFORE connect/handshake, atomically with
        // the closed check: a cancel during the handshake
        // then closes this exact socket (unblocking the
        // handshake), and a cancel that already ran makes us
        // abort instead of registering a live socket behind
        // close()'s back.
        synchronized(stateLock) {
            if (closed) {
                try { sock.close() } catch (e: Exception) { }
                throw IllegalStateException(
                    "SSTP قبل از شروع بسته شده")
            }
            socket = sock
        }
        try {
            return tlsSocketConnected(sock, timeoutMs, addr)
        } catch (e: Exception) {
            try { sock.close() } catch (ignored: Exception) { }
            throw e
        }
    }

    private fun tlsSocketConnected(sock: SSLSocket,
                                   timeoutMs: Int,
                                   addr: java.net.InetAddress? =
                                       connectAddress): Socket {
        // Protect BEFORE connecting: protecting after the TLS
        // handshake is too late, the connection already went
        // through whatever tunnel was up. Fail closed on a
        // false result: an unprotected outer socket loops
        // into the TUN.
        if (protect(sock) == false) {
            try { sock.close() } catch (e: Exception) { }
            throw IllegalStateException(
                "سوکت SSTP از تونل جدا نشد؛ اتصال لغو شد")
        }
        // Bound connect AND handshake by the caller's budget:
        // soTimeout was only set after the handshake, so a
        // server that accepted TCP then went silent hung the
        // connect (and the full-connect test) forever.
        // Exactly the remaining connect budget: coercing up
        // to a 1s floor could overrun the caller's deadline.
        sock.soTimeout = timeoutMs.coerceAtLeast(1)
        // Small PPP packets over TLS/TCP: Nagle + delayed ACK
        // added up to ~200ms of needless latency.
        runCatching { sock.tcpNoDelay = true }
        log("SSTP TCP connecting to " +
            "${addr?.hostAddress ?: host}:$port")
        sock.connect(
            if (addr != null)
                java.net.InetSocketAddress(addr, port)
            else java.net.InetSocketAddress(host, port),
            timeoutMs.coerceAtLeast(1))
        // Hostname verification is mandatory: without
        // endpointIdentificationAlgorithm the handshake only
        // checks the chain, so any valid cert for any name
        // (MITM with a cert for its own domain) was accepted.
        // SNI is only for DNS names — SNIHostName rejects IP
        // literals; verification still checks IP SANs for them.
        // VPN Gate exception (see tlsSocket): the relay cert
        // CN is a random string, so hostname verification
        // can never pass, and sending SNI *.opengw.net only
        // fingerprints the connection for a censor (Tunnelix
        // hides Gate SNI for the same reason). No endpoint
        // identification and no SNI for opengw.net only.
        val params = sock.sslParameters
        if (isVpnGateHost(host)) {
            params.endpointIdentificationAlgorithm = null
            params.serverNames = emptyList()
        } else {
            params.endpointIdentificationAlgorithm = "HTTPS"
            if (!host.matches(Regex("[0-9.]+")) && ':' !in host) {
                try {
                    params.serverNames = listOf(
                        javax.net.ssl.SNIHostName(host))
                } catch (e: IllegalArgumentException) {
                    log("SSTP: invalid SNI host name, skipping SNI")
                }
            }
        }
        sock.sslParameters = params
        // Re-arm with what's actually left: TCP connect may
        // have consumed most of the budget, and the old
        // soTimeout would give the handshake a second full
        // budget on top.
        // Cap by THIS address's share too: re-arming to
        // the whole connect budget let a silent first IP
        // eat every other address's window.
        sock.soTimeout = minOf(remainingConnectMs(),
            timeoutMs.coerceAtLeast(1))
        sock.startHandshake()
        // Certificate hash for crypto binding. Stored as
        // SHA-256; the SHA-1 variant is derived in
        // sendCallConnected from the raw cert kept here.
        val cert = sock.session.peerCertificates.firstOrNull()
        if (cert != null) {
            certEncoded = cert.encoded
            certHash = MessageDigest.getInstance("SHA-256")
                .digest(cert.encoded)
        }
        log("SSTP TLS up: ${sock.session.protocol} " +
            sock.session.cipherSuite)
        return sock
    }

    // ---------- HTTP ----------
    private fun httpHandshake() {
        val uuid = "{" + UUID.randomUUID().toString().uppercase() + "}"
        val request = buildString {
            append("SSTP_DUPLEX_POST ")
            append("/sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/ HTTP/1.1\r\n")
            // Host WITH port: virtual-hosted / non-443 SSTP
            // gateways route on it; omitting the port sent
            // them to the wrong vhost.
            val hostHeader = host.filter { it > ' ' }
                .let { if (':' in it && !it.startsWith("["))
                    "[$it]" else it }
            append("Host: $hostHeader:$port\r\n")
            append("Content-Length: 18446744073709551615\r\n")
            append("SSTPCORRELATIONID: $uuid\r\n")
            append("\r\n")
        }
        writeRaw(request.toByteArray(Charsets.US_ASCII))
        // Read status line + headers.
        val header = readHttpHeader()
        val statusLine = header.lineSequence().firstOrNull() ?: ""
        log("SSTP HTTP response: $statusLine")
        if (httpStatusCode(statusLine) != 200) {
            throw IllegalStateException(
                "سرور SSTP شروع اتصال را رد کرد ($statusLine)")
        }
    }

    private fun readHttpHeader(): String {
        val buf = StringBuilder()
        var last4 = ""
        val inp = input!!
        while (true) {
            // One deadline for the whole header: a peer
            // trickling one byte per read must not stretch
            // the connect past its budget.
            // NB: not `socket?.soTimeout = remaining...()` —
            // a safe-call assignment does not evaluate the
            // RHS when socket is null, which would skip the
            // deadline check entirely.
            val leftMs = remainingConnectMs()
            socket?.soTimeout = leftMs
            val b = inp.read()
            if (b < 0) throw IllegalStateException(
                "سرور SSTP وسط شروع اتصال قطع کرد")
            buf.append(b.toChar())
            last4 = (last4 + b.toChar()).takeLast(4)
            if (last4 == "\r\n\r\n") break
            // Oversized header is an ERROR, not a truncated
            // success: the old loop silently returned at
            // 16KB and the remaining header bytes were then
            // parsed as SSTP packets (stream desync).
            if (buf.length > MAX_HTTP_HEADER_BYTES)
                throw IllegalStateException(
                    "جواب شروع SSTP زیادی بزرگه؛ سرور درست جواب نداد")
        }
        return buf.toString()
    }

    // ---------- SSTP control ----------
    private fun sendCallConnectRequest() {
        // Attribute: Encapsulated Protocol ID (0x01), value PPP=0x0001.
        val attr = byteArrayOf(0x00, 0x01, 0x00, 0x06, 0x00, 0x01)
        sendControlMessage(0x0001, attr)
    }

    private fun readCallConnectAck() {
        val (type, attrs) = readControlMessage()
        when (type) {
            0x0002 -> { // Call Connect Ack
                // Crypto Binding Request attribute (0x04):
                // reserved(3) + hash-protocol bitmask(1) +
                // nonce(32). The bitmask is value[3], NOT
                // value[2] — reading [2] (a reserved zero)
                // silently defaulted every server to SHA-256
                // and broke SHA-1-only gateways.
                val bindings = attrs.filter { it.first == 0x04 }
                val binding = bindings.singleOrNull()?.second
                // Exactly one binding attribute, exactly
                // 36 bytes (reserved3 + bitmask + nonce32):
                // a longer value means the nonce slice is
                // not where the server put it.
                if (binding == null || binding.size != 36) {
                    throw IllegalStateException(
                        "سرور SSTP اطلاعات crypto binding " +
                            "نفرستاد؛ اتصال قطع شد")
                }
                hashProtocol = hashProtocolFromBitmask(binding)
                nonce = binding.copyOfRange(4, 36)
                log("SSTP Call Connect Ack (hash protocol $hashProtocol)")
            }
            0x0003 -> throw IllegalStateException(
                "سرور SSTP اتصال را قبول نکرد")
            0x0005 -> throw IllegalStateException("سرور SSTP اتصال را قبول نکرد")
            else -> throw IllegalStateException(
                "سرور SSTP در مرحله شروع اتصال جواب " +
                    "نامربوط داد (نوع پیام $type)؛ اتصال قطع شد")
        }
    }

    private fun sendCallConnected(hlak: ByteArray) {
        // Crypto Binding attribute (0x03), total message 112 bytes:
        // header(4) + msg type(2) + attr count(2) + attr header(4) +
        // reserved(3) + hash protocol(1) + nonce(32) + cert hash(32) +
        // compound MAC(32) = 112. For SHA-1 the MAC is 20 bytes and
        // the rest is padding; we always offer SHA-256 when allowed.
        val msg = ByteArray(112)
        msg[0] = 0x10 // version 1.0
        msg[1] = 0x01 // control bit
        msg[2] = (112 shr 8).toByte(); msg[3] = 112.toByte()
        msg[4] = 0x00; msg[5] = 0x04 // Call Connected
        msg[6] = 0x00; msg[7] = 0x01 // one attribute
        msg[8] = 0x00; msg[9] = 0x03 // Crypto Binding attribute
        val attrLen = 112 - 8
        msg[10] = (attrLen shr 8).toByte(); msg[11] = attrLen.toByte()
        // bytes 12..14 reserved, 15 = hash protocol chosen
        msg[15] = hashProtocol.toByte()
        (nonce ?: ByteArray(32)).copyInto(msg, 16)
        // Cert hash must match the negotiated hash protocol:
        // SHA-1 binding carries the 20-byte SHA-1 cert hash
        // (rest padding), not the SHA-256 one.
        val bindingCertHash = if (hashProtocol == 0x02)
            certHash
        else certEncoded?.let {
            MessageDigest.getInstance("SHA-1").digest(it)
        } ?: certHash.copyOf(20)
        bindingCertHash.copyInto(msg, 48)
        // Compound MAC over the 112 bytes with MAC+padding zeroed.
        val mac = if (hashProtocol == 0x02) {
            SstpCryptoBinding.compoundMac(hlak, msg)
        } else {
            // SHA-1 variant: CMK via PRF+ with HMAC-SHA1, MAC 20 bytes.
            compoundMacSha1(hlak, msg)
        }
        mac.copyInto(msg, 80)
        // A write dropped by a racing close() must not mark
        // the call established (close() would then try a
        // Call Disconnect on a call that never connected,
        // and IPCP would proceed on a dead socket).
        if (!writeRaw(msg)) throw IllegalStateException(
            "اتصال SSTP قبل از کامل شدن بسته شد")
        callEstablished = true
        log("SSTP Call Connected sent (crypto binding)")
    }

    private fun compoundMacSha1(hlak: ByteArray,
                                msg112: ByteArray): ByteArray {
        val seed = "SSTP inner method derived CMK"
            .toByteArray(Charsets.US_ASCII)
        val mac = javax.crypto.Mac.getInstance("HmacSHA1")
        mac.init(javax.crypto.spec.SecretKeySpec(hlak, "HmacSHA1"))
        // PRF+ 32 bytes: T1(20) | T2(20), LEN little-endian 32.
        mac.update(seed); mac.update(byteArrayOf(32, 0)); mac.update(1)
        val t1 = mac.doFinal()
        mac.update(t1); mac.update(seed)
        mac.update(byteArrayOf(32, 0)); mac.update(2)
        val t2 = mac.doFinal()
        val cmk = (t1 + t2).copyOf(32)
        val mac2 = javax.crypto.Mac.getInstance("HmacSHA1")
        mac2.init(javax.crypto.spec.SecretKeySpec(cmk, "HmacSHA1"))
        return mac2.doFinal(msg112)
    }

    private fun sendControlMessage(type: Int, attrs: ByteArray) {
        val attrCount = if (attrs.isEmpty()) 0 else 1
        val total = 4 + 2 + 2 + attrs.size
        val msg = ByteArray(total)
        msg[0] = 0x10
        msg[1] = 0x01
        msg[2] = (total shr 8).toByte(); msg[3] = total.toByte()
        msg[4] = (type shr 8).toByte(); msg[5] = type.toByte()
        msg[6] = (attrCount shr 8).toByte(); msg[7] = attrCount.toByte()
        attrs.copyInto(msg, 8)
        writeRaw(msg)
    }

    private fun sendDataPacket(pppFrame: ByteArray) {
        // SSTP length is 12 bits: a frame past 4091 bytes
        // wrapped the length field and desynced the
        // stream. PPP frames are <= MRU + overhead; drop
        // anything larger instead of corrupting the call.
        if (pppFrame.size > 4091) {
            if (!oversizedLogged) {
                oversizedLogged = true
                log("SSTP: oversized PPP frame dropped " +
                    "(${pppFrame.size})")
            }
            return
        }
        val total = 4 + pppFrame.size
        val msg = ByteArray(total)
        msg[0] = 0x10
        msg[1] = 0x00 // data packet
        msg[2] = (total shr 8).toByte(); msg[3] = total.toByte()
        pppFrame.copyInto(msg, 4)
        writeRaw(msg)
    }

    /** Read one SSTP packet; dispatch data to PPP, handle control. */
    private fun pumpOne() {
        partialPacketBytes = 0
        packetDeadlineAtMs = 0L
        // During negotiation cap each read at 1s so the PPP
        // retransmit tick() in the caller keeps running;
        // the connect deadline still bounds the total.
        // After IPCP (deadline cleared) the cap is the
        // normal 5s read timeout: a 1s cap there woke the
        // pump 5x as often for echo/dead-peer checks that
        // run on 5s/90s cadences anyway.
        val capMs = if (connectDeadlineMs != 0L) 1_000
            else READ_TIMEOUT_MS
        val header = readFully(4, capMs = capMs)
        val isControl = header[1].toInt() and 0x01 != 0
        val length = ((header[2].toInt() and 0x0f) shl 8) or
            (header[3].toInt() and 0xff)
        if (length < 4 ||
            header[0].toInt() and 0xff != 0x10) {
            // Malformed/desynced stream: SSTP has no resync
            // markers, so dropping 4 bytes and parsing the
            // payload as the next header blackholes until
            // the 90s dead-peer timer. Fail fast instead;
            // the outer layer reconnects.
            throw IllegalStateException(
                "سرور SSTP داده خراب فرستاد؛ اتصال قطع شد")
        }
        val body = readFully(length - 4, capMs = capMs)
        partialPacketBytes = 0
        packetDeadlineAtMs = 0L
        // Only a well-formed packet proves the peer alive:
        // malformed/empty packets used to refresh
        // lastReceiveMs, so a garbage-spewing dead peer
        // never tripped dead-peer detection.
        if (!isControl) {
            if (body.size < 2) return
            lastReceiveMs = System.currentTimeMillis()
            ppp.onFrame(body)
            return
        }
        if (body.size < 4) return
        lastReceiveMs = System.currentTimeMillis()
        val type = ((body[0].toInt() and 0xff) shl 8) or
            (body[1].toInt() and 0xff)
        when (type) {
            0x0005 -> { // Call Abort
                closeReason = "سرور SSTP اتصال را قطع کرد"
                close(); notifyClosedOnce(closeReason!!)
            }
            0x0006 -> { // Call Disconnect
                try { sendControlMessage(0x0007, ByteArray(0)) }
                catch (e: Exception) { }
                closeReason = "سرور SSTP اتصال را بست"
                close(); notifyClosedOnce(closeReason!!)
            }
            0x0007 -> {
                closeReason = "سرور SSTP بستن اتصال را تأیید کرد"
                close(); notifyClosedOnce(closeReason!!)
            }
            0x0008 -> { // Echo Request -> Echo Response, else the
                // server may drop an apparently-dead client.
                try { sendControlMessage(0x0009, ByteArray(0)) }
                catch (e: Exception) { }
            }
            0x0009 -> { /* Echo Response: peer alive (timestamp
                already updated above) */ }
            else -> log("SSTP control message $type ignored")
        }
    }

    private fun readControlMessage(): Pair<Int, List<Pair<Int, ByteArray>>> {
        // Drop malformed (length < 4) packets and read the
        // next one instead of crashing on a negative body
        // size. Bounded so a garbage stream cannot loop
        // forever inside the connect deadline.
        var dropped = 0
        while (true) {
            partialPacketBytes = 0
            packetDeadlineAtMs = 0L
            val header = readFully(4)
            val length = ((header[2].toInt() and 0x0f) shl 8) or
                (header[3].toInt() and 0xff)
            if (length < 4 ||
                header[0].toInt() and 0xff != 0x10) {
                log("SSTP control packet with length " +
                    "$length dropped")
                if (++dropped > 8) throw IllegalStateException(
                    "سرور SSTP جواب درستی نداد؛ اتصال قطع شد")
                continue
            }
            // A DATA packet here (before Call Connect Ack)
            // is not a control message: its PPP payload used
            // to be parsed as type/attributes. Drop it like
            // the other malformed shapes, bounded.
            if (header[1].toInt() and 0x01 == 0) {
                readFully(length - 4)
                partialPacketBytes = 0
                packetDeadlineAtMs = 0L
                log("SSTP data packet before Call Connect " +
                    "Ack dropped")
                if (++dropped > 8) throw IllegalStateException(
                    "سرور SSTP جواب درستی نداد؛ اتصال قطع شد")
                continue
            }
            val body = readFully(length - 4)
            partialPacketBytes = 0
            packetDeadlineAtMs = 0L
            return parseControlBody(body)
        }
    }

    private fun readFully(n: Int, capMs: Int? = null): ByteArray {
        val buf = ByteArray(n)
        var read = 0
        val inp = input!!
        while (read < n) {
            // Per-packet TOTAL deadline once the packet has
            // started (first byte read): a peer trickling
            // one byte per read-timeout must not stretch a
            // single packet forever after connect, when the
            // connect deadline no longer applies. Idle time
            // before the first byte is not charged here.
            var budgetMs = capMs ?: READ_TIMEOUT_MS
            if (connectDeadlineMs != 0L) {
                budgetMs = minOf(budgetMs, remainingConnectMs())
            }
            if (partialPacketBytes > 0 &&
                packetDeadlineAtMs != 0L) {
                val left = packetDeadlineAtMs -
                    System.currentTimeMillis()
                if (left <= 0) throw IllegalStateException(
                    "سرور SSTP پکت رو کامل نفرستاد؛ اتصال قطع شد")
                budgetMs = minOf(budgetMs.toLong(), left)
                    .toInt().coerceAtLeast(1)
            }
            socket?.soTimeout = budgetMs.coerceAtLeast(1)
            val r = try {
                inp.read(buf, read, n - read)
            } catch (e: java.net.SocketTimeoutException) {
                // A timeout BEFORE the first byte of a packet
                // is idle: propagate so the caller can tick /
                // echo / dead-peer-check. A timeout MID-packet
                // (partialPacketBytes > 0) is just a slow TLS
                // record split: the partial bytes live in this
                // frame's buffer, so throwing here discarded
                // them and killed a healthy connection whose
                // packet merely arrived in two chunks >1s
                // apart. Retry until the per-packet deadline
                // (checked at the top of the loop) expires.
                if (partialPacketBytes == 0) throw e
                continue
            }
            if (r < 0) throw IllegalStateException(
                if (connectDeadlineMs != 0L)
                    "سرور SSTP وسط شروع اتصال قطع کرد"
                else "سرور SSTP اتصال را بست")
            if (partialPacketBytes == 0) {
                packetDeadlineAtMs =
                    System.currentTimeMillis() + packetDeadlineMs
            }
            read += r
            partialPacketBytes += r
        }
        return buf
    }

    /** True only when the bytes were actually written;
     *  false when a racing close() dropped them. */
    private fun writeRaw(data: ByteArray): Boolean {
        if (closed) return false // racing close(): drop
        writeLock.lock()
        try {
            if (closed) return false
            val out = output ?: throw IllegalStateException(
                "اتصال SSTP برقرار نیست")
            out.write(data)
            out.flush()
            return true
        } finally { writeLock.unlock() }
    }

    /** SSL context for VPN Gate relays: platform trust
     *  first (the *.opengw.net wildcard relays verify
     *  normally), self-signed leaf accepted only as the
     *  fallback. A CA-issued cert for some other name is
     *  NOT accepted by the fallback: subject must equal
     *  issuer, which a public-CA leaf never satisfies. */
    private fun vpnGateSslContext():
            javax.net.ssl.SSLContext {
        val tmf = javax.net.ssl.TrustManagerFactory
            .getInstance(javax.net.ssl.TrustManagerFactory
                .getDefaultAlgorithm())
        tmf.init(null as java.security.KeyStore?)
        val platform = tmf.trustManagers
            .filterIsInstance<javax.net.ssl.X509TrustManager>()
            .firstOrNull()
        val tm = object : javax.net.ssl.X509TrustManager {
            override fun checkClientTrusted(
                chain: Array<out java.security.cert
                    .X509Certificate>?, authType: String?) {
                platform?.checkClientTrusted(chain, authType)
            }
            override fun checkServerTrusted(
                chain: Array<out java.security.cert
                    .X509Certificate>?, authType: String?) {
                val leaf = chain?.firstOrNull()
                    ?: throw java.security.cert
                        .CertificateException("no certificate")
                try {
                    platform?.checkServerTrusted(
                        chain, authType)
                    // Platform trust alone is not identity:
                    // endpoint identification is off for Gate
                    // hosts, so a CA cert for SOME OTHER name
                    // would pass. Require the cert to actually
                    // name this host (the shared *.opengw.net
                    // wildcard does; a MITM's own-domain cert
                    // does not).
                    if (!certNameMatches(certNames(leaf), host))
                        throw java.security.cert
                            .CertificateException(
                                "certificate name does not " +
                                    "match $host")
                    return
                } catch (e: java.security.cert
                        .CertificateException) {
                    // Self-signed fallback, hardened
                    // 2026-12-24: single-cert chain, subject
                    // == issuer AND the signature really
                    // verifies with the leaf's own key (a
                    // forged subject==issuer string pair with
                    // a bad signature used to pass), then the
                    // TOFU pin decides.
                    if ((chain?.size ?: 0) != 1 ||
                        !gateSelfSignedAcceptable(
                            leaf.subjectX500Principal.name,
                            leaf.issuerX500Principal.name) ||
                        !runCatching {
                            leaf.verify(leaf.publicKey); true
                        }.getOrDefault(false))
                        throw e
                    val fp = MessageDigest
                        .getInstance("SHA-256")
                        .digest(leaf.encoded)
                        .joinToString("") { "%02x".format(it) }
                    when (gatePinDecision(
                            certPinFor(host), fp)) {
                        GatePinDecision.ACCEPT_NEW -> {
                            onCertPin(host, fp)
                            log("SSTP: هویت این سرور بررسی " +
                                "نمی‌شود (گواهی self-signed " +
                                "VPN Gate)؛ اثر انگشتش برای " +
                                "دفعه بعد پین شد")
                        }
                        GatePinDecision.ACCEPT_MATCH ->
                            log("SSTP: هویت این سرور بررسی " +
                                "نمی‌شود (گواهی self-signed " +
                                "VPN Gate)؛ اثر انگشت با پین " +
                                "قبلی یکی بود")
                        GatePinDecision.REJECT_CHANGED ->
                            throw java.security.cert
                                .CertificateException(
                                    "VPN Gate certificate " +
                                        "changed for $host " +
                                        "(pinned fingerprint " +
                                        "mismatch); refusing")
                    }
                }
            }
            override fun getAcceptedIssuers():
                    Array<java.security.cert.X509Certificate> =
                platform?.acceptedIssuers ?: emptyArray()
        }
        return javax.net.ssl.SSLContext.getInstance("TLS")
            .apply { init(null, arrayOf(tm), null) }
    }

    companion object {
        private const val READ_TIMEOUT_MS = 5_000

        /** VPN Gate relay DDNS host (public relays only). */
        /** Only public creds may ride the Gate
         *  self-signed fallback. Pure, tested. */
        internal fun gateCredsAllowed(host: String,
                user: String, pass: String): Boolean =
            !isVpnGateHost(host) ||
                (user == "vpn" && pass == "vpn")

        internal fun isVpnGateHost(host: String): Boolean {
            val h = host.trim().lowercase().trimEnd('.')
            return h == "opengw.net" ||
                h.endsWith(".opengw.net")
        }

        /** Self-signed leaf test for the Gate fallback:
         *  subject == issuer and non-blank. Validity dates
         *  are not checked: volunteer relays run years-old
         *  generated certs and Tunnelix accepts them; the
         *  credentials sent to a Gate relay are the public
         *  vpn/vpn pair, never a private account. */
        internal fun gateSelfSignedAcceptable(
            subject: String?, issuer: String?): Boolean =
            !subject.isNullOrBlank() && subject == issuer

        enum class GatePinDecision {
            ACCEPT_NEW, ACCEPT_MATCH, REJECT_CHANGED }

        /** TOFU decision for a Gate self-signed cert. Pure. */
        internal fun gatePinDecision(
                pinned: String?,
                presented: String): GatePinDecision = when {
            pinned.isNullOrBlank() ->
                GatePinDecision.ACCEPT_NEW
            pinned.equals(presented, ignoreCase = true) ->
                GatePinDecision.ACCEPT_MATCH
            else -> GatePinDecision.REJECT_CHANGED
        }

        /** DNS names a cert claims: SAN dNSNames + CN. */
        internal fun certNames(
                leaf: java.security.cert.X509Certificate):
                List<String> {
            val names = mutableListOf<String>()
            runCatching {
                leaf.subjectAlternativeNames?.forEach { entry ->
                    // type 2 = dNSName
                    if (entry.size >= 2 && entry[0] == 2)
                        (entry[1] as? String)?.let {
                            names += it }
                }
            }
            Regex("CN=([^,]+)")
                .find(leaf.subjectX500Principal.name)
                ?.groupValues?.get(1)?.trim()
                ?.let { names += it }
            return names
        }

        /** Exact or single-label wildcard name match. Pure. */
        internal fun certNameMatches(
                names: List<String>, host: String): Boolean {
            val h = host.trim().lowercase().trimEnd('.')
            return names.any { raw ->
                val n = raw.trim().lowercase().trimEnd('.')
                when {
                    n == h -> true
                    n.startsWith("*.") -> {
                        val suffix = n.substring(1) // .opengw.net
                        h.endsWith(suffix) &&
                            h.removeSuffix(suffix)
                                .let { it.isNotEmpty() &&
                                    '.' !in it }
                    }
                    else -> false
                }
            }
        }
        internal const val MAX_HTTP_HEADER_BYTES = 16_384
        private const val ECHO_AFTER_IDLE_MS = 5_000L
        private const val DEAD_AFTER_MS = 90_000L

        /** Hash protocol from a Crypto Binding Request
         *  attribute value: reserved(3) + bitmask(1) +
         *  nonce(32); bit 0x01 = SHA-1, 0x02 = SHA-256,
         *  SHA-256 preferred. No valid bit is an explicit
         *  error, never a silent default. */
        internal fun hashProtocolFromBitmask(
            value: ByteArray): Int {
            if (value.size < 4) throw IllegalStateException(
                "سرور SSTP بیت هش معتبر نفرستاد؛ اتصال قطع شد")
            val bitmask = value[3].toInt() and 0xff
            return when {
                bitmask and 0x02 != 0 -> 0x02
                bitmask and 0x01 != 0 -> 0x01
                else -> throw IllegalStateException(
                    "سرور SSTP بیت هش معتبر نفرستاد " +
                        "(bitmask=$bitmask)؛ اتصال قطع شد")
            }
        }

        /** Parse a control-message body strictly: exactly
         *  [attrCount] well-formed attributes consuming the
         *  whole body. The old parser silently skipped a
         *  malformed attribute (return@repeat at the same
         *  offset) and accepted the partial list, so a
         *  truncated Crypto Binding Request could be read
         *  as a valid one with a shifted nonce. */
        internal fun parseControlBody(
            body: ByteArray): Pair<Int, List<Pair<Int, ByteArray>>> {
            if (body.size < 4)
                throw IllegalStateException(
                "پیام کنترلی SSTP کوتاه و خراب بود؛ اتصال قطع شد")
            val type = ((body[0].toInt() and 0xff) shl 8) or
                (body[1].toInt() and 0xff)
            val attrCount = ((body[2].toInt() and 0xff) shl 8) or
                (body[3].toInt() and 0xff)
            val attrs = mutableListOf<Pair<Int, ByteArray>>()
            var off = 4
            repeat(attrCount) {
                if (off + 4 > body.size)
                    throw IllegalStateException(
                        "پیام کنترلی SSTP ناقص بود؛ اتصال قطع شد")
                val attrId = ((body[off].toInt() and 0xff) shl 8) or
                    (body[off + 1].toInt() and 0xff)
                val attrLen = ((body[off + 2].toInt() and 0xff) shl 8) or
                    (body[off + 3].toInt() and 0xff)
                if (attrLen < 4 || off + attrLen > body.size)
                    throw IllegalStateException(
                        "طول بخش پیام کنترلی SSTP نامعتبر بود؛ " +
                            "اتصال قطع شد")
                attrs += attrId to
                    body.copyOfRange(off + 4, off + attrLen)
                off += attrLen
            }
            if (off != body.size)
                throw IllegalStateException(
                    "پیام کنترلی SSTP داده اضافه داشت؛ اتصال قطع شد")
            return type to attrs
        }

        /** Status code from an HTTP status line, or null.
         *  Parses the code token; a body/header merely
         *  containing " 200" somewhere is not a 200. */
        internal fun httpStatusCode(statusLine: String): Int? {
            val parts = statusLine.trim().split(Regex("\\s+"))
            if (parts.size < 2 || !parts[0].startsWith("HTTP/"))
                return null
            return parts[1].toIntOrNull()
        }
    }
}
