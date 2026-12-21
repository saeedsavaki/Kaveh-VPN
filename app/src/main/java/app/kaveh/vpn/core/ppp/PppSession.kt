package app.kaveh.vpn.core.ppp

import java.security.SecureRandom

/**
 * Transport-agnostic PPP client session (RFC 1661) for SSTP and
 * L2TP/IPsec: LCP -> MS-CHAPv2/PAP/CHAP auth -> CCP/MPPE -> IPCP.
 * The transport delivers whole PPP frames (protocol field + payload,
 * with or without FF03 address/control) and sends what we emit.
 *
 * This is a real protocol implementation, unit-tested against a fake
 * PPP server in JVM tests. It is NOT yet live-tested against a real
 * SSTP/L2TP server on a device — do not claim otherwise.
 */
data class PppIpConfig(
    val localIp: String,
    val remoteIp: String,
    val dns1: String?,
    val dns2: String?,
    val mtu: Int,
)

interface PppTransport {
    /** Send one PPP frame: 2-byte protocol + payload. */
    fun sendPppFrame(frame: ByteArray)
}

class PppSession(
    private val transport: PppTransport,
    private val username: String,
    private val password: String,
    private val wantMppe: Boolean = true,
    private val log: (String) -> Unit = {},
    /** Called synchronously after PPP auth succeeds (SSTP sends its
     *  Call Connected crypto-binding message here, before IPCP). */
    private val onAuthenticated: (hlak: ByteArray) -> Unit = {},
    private val onIpConfig: (PppIpConfig) -> Unit = {},
    private val onIpPacket: (ByteArray) -> Unit = {},
    private val onClosed: (String) -> Unit = {},
) {
    companion object {
        const val PROTO_IP = 0x0021
        const val PROTO_IPCP = 0x8021
        const val PROTO_LCP = 0xc021
        const val PROTO_PAP = 0xc023
        const val PROTO_CHAP = 0xc223
        const val PROTO_CCP = 0x80fd
        const val PROTO_MPPE = 0x00fd
    }

    private val random = SecureRandom()
    private val magic = random.nextInt()
    private var nextId = 1
    @Volatile var closed = false; private set
    @Volatile var ipConfig: PppIpConfig? = null; private set

    // LCP state
    private var ourLcpAcked = false
    private var peerLcpAcked = false
    private var lcpOptions = mutableListOf<ByteArray>() // our request options
    private var peerMru = 1500
    private var authProtocol: Int? = null // PROTO_CHAP or PROTO_PAP
    private var authAlgorithm = 0x81 // MS-CHAPv2

    // Auth state
    private var authenticated = false
    /** What the peer's (acked) LCP Configure-Request said about
     *  auth: true = PAP/CHAP required, false = explicitly no auth
     *  option, null = peer LCP request not seen/acked yet. IPCP
     *  and IP data are gated on [authSatisfied]: a peer (or MITM)
     *  must not get a TUN/IP config by jumping straight to IPCP
     *  before authentication, and "no auth" only counts when the
     *  peer actually said so in an acked LCP request. */
    private var authRequiredByPeer: Boolean? = null
    private var papRequestSent = false
    private var chapResponseSent = false
    private var droppedEarlyIpLogged = false
    private var mppeKeys: MppeKeys? = null
    private var peerChallenge: ByteArray? = null
    private var authChallenge: ByteArray? = null
    private var ntResponse: ByteArray? = null

    // CCP/MPPE state
    private var ccpDone = false
    private var mppeSend: MppeDirection? = null
    private var mppeReceive: MppeDirection? = null
    private var mppeKeyBits = 128
    private var mppeStateless = true
    private var ourCcpAcked = false
    private var peerCcpAcked = false

    // IPCP state
    private var ourIpcpAcked = false
    private var peerIpcpAcked = false
    private var localIp = "0.0.0.0"
    private var remoteIp = "0.0.0.0"
    private var dns1: String? = null
    private var dns2: String? = null
    private var ipcpStarted = false
    // Configure Nak/Reject loops from a hostile/broken peer must
    // terminate, not spin resending forever (battery/DoS).
    private var lcpConfigureRounds = 0
    private var ipcpConfigureRounds = 0
    private var ccpConfigureRounds = 0

    fun start() {
        lcpOptions = mutableListOf(
            option(1, u16(1500)),                       // MRU
            option(5, u32(magic)),                      // Magic-Number
            option(7, ByteArray(0)),                    // PFC
            option(8, ByteArray(0)),                    // ACFC
        )
        sendLcpRequest()
    }

    fun close(reason: String = "closed") {
        if (closed) return
        closed = true
        try {
            sendControl(PROTO_LCP, 5, nextId(), byteArrayOf()) // Terminate-Request
        } catch (e: Exception) { }
        onClosed(reason)
    }

    /** Send an IP packet from the TUN interface. */
    fun sendIpPacket(packet: ByteArray) {
        if (closed || ipConfig == null) return
        val payload = u16(PROTO_IP) + packet
        val send = mppeSend
        if (send != null) {
            transport.sendPppFrame(u16(PROTO_MPPE) + send.encrypt(payload))
        } else {
            transport.sendPppFrame(payload)
        }
    }

    /** Feed one received PPP frame (with or without FF03 prefix). */
    fun onFrame(raw: ByteArray) {
        if (closed) return
        var frame = raw
        if (frame.size >= 2 && frame[0] == 0xff.toByte() &&
            frame[1] == 0x03.toByte()) frame = frame.copyOfRange(2, frame.size)
        if (frame.size < 2) return
        var proto = u16At(frame, 0)
        var payload = frame.copyOfRange(2, frame.size)
        // Protocol-field compression: odd first byte = 1-byte protocol.
        if (frame[0].toInt() and 1 == 1) {
            proto = frame[0].toInt() and 0xff
            payload = frame.copyOfRange(1, frame.size)
        }
        when (proto) {
            PROTO_LCP -> handleLcp(payload)
            PROTO_PAP -> handlePap(payload)
            PROTO_CHAP -> handleChap(payload)
            PROTO_CCP -> handleCcp(payload)
            PROTO_IPCP -> handleIpcp(payload)
            PROTO_MPPE -> {
                val recv = mppeReceive
                if (recv == null) { log("MPPE frame before CCP done"); return }
                val plain = recv.decrypt(payload) ?: run {
                    log("MPPE decrypt failed"); return
                }
                if (plain.size >= 2) {
                    val innerProto = u16At(plain, 0)
                    val inner = plain.copyOfRange(2, plain.size)
                    if (innerProto == PROTO_IP) deliverIpPacket(inner)
                    else onFrame(plain) // control inside MPPE (rare)
                }
            }
            PROTO_IP -> deliverIpPacket(payload)
            else -> {
                // Protocol-Reject for anything we don't speak (IPv6CP etc.)
                if (ourLcpAcked || peerLcpAcked) {
                    val rejected = u16(proto) + payload.copyOf(
                        minOf(payload.size, 100))
                    sendControl(PROTO_LCP, 8, nextId(), rejected)
                }
            }
        }
    }

    /** Auth gate for IPCP/IP: authenticated, or the peer's acked
     *  LCP request explicitly carried no auth option and LCP is
     *  fully up. Anything else (auth pending, LCP not done, peer
     *  never spoke LCP) does not pass. */
    private fun authSatisfied(): Boolean =
        authenticated || (authRequiredByPeer == false &&
            ourLcpAcked && peerLcpAcked)

    /** IP data only flows once IPCP is up (TUN exists). Frames
     *  arriving before that — pre-auth injection included — are
     *  dropped, never delivered to the TUN side. */
    private fun deliverIpPacket(packet: ByteArray) {
        if (ipConfig == null) {
            if (!droppedEarlyIpLogged) {
                droppedEarlyIpLogged = true
                log("IP packet before IPCP up dropped")
            }
            return
        }
        onIpPacket(packet)
    }

    // ---------- LCP ----------
    private fun sendLcpRequest() {
        val opts = lcpOptions.fold(ByteArray(0)) { a, b -> a + b }
        sendControl(PROTO_LCP, 1, nextId(), opts)
    }

    private fun handleLcp(p: ByteArray) {
        if (p.size < 4) return
        val code = p[0].toInt() and 0xff
        val id = p[1].toInt() and 0xff
        val len = minOf(u16At(p, 2), p.size)
        val data = p.copyOfRange(4, len)
        when (code) {
            1 -> { // Configure-Request from peer
                val (ack, nak, reject) = evaluatePeerLcpOptions(data)
                when {
                    reject.isNotEmpty() ->
                        sendControl(PROTO_LCP, 4, id, reject)
                    nak.isNotEmpty() ->
                        sendControl(PROTO_LCP, 3, id, nak)
                    else -> {
                        sendControl(PROTO_LCP, 2, id, data)
                        peerLcpAcked = true
                        maybeStartAuth()
                    }
                }
            }
            2 -> { ourLcpAcked = true; maybeStartAuth() } // Ack
            3 -> { // Nak: adopt suggested MRU, resend
                if (++lcpConfigureRounds > 10) {
                    failAuth("LCP negotiation loop"); return
                }
                for ((type, value) in parseOptions(data)) {
                    if (type == 1 && value.size == 2) {
                        val mru = u16At(value, 0)
                        lcpOptions = lcpOptions.map {
                            if ((it[0].toInt() and 0xff) == 1)
                                option(1, u16(mru)) else it
                        }.toMutableList()
                    }
                }
                sendLcpRequest()
            }
            4 -> { // Reject: drop those options, resend
                if (++lcpConfigureRounds > 10) {
                    failAuth("LCP negotiation loop"); return
                }
                val rejectedTypes = parseOptions(data).map { it.first }.toSet()
                lcpOptions = lcpOptions.filter {
                    (it[0].toInt() and 0xff) !in rejectedTypes
                }.toMutableList()
                sendLcpRequest()
            }
            5 -> { // Terminate-Request
                sendControl(PROTO_LCP, 6, id, ByteArray(0))
                if (!closed) { closed = true; onClosed("peer terminated PPP") }
            }
            9 -> sendControl(PROTO_LCP, 10, id, u32(magic)) // Echo-Reply
            8 -> { // Protocol-Reject: if CCP rejected, proceed without MPPE
                if (data.size >= 2 && u16At(data, 0) == PROTO_CCP && !ccpDone) {
                    log("WARNING: CCP protocol-rejected by peer; " +
                        "PPP traffic will be PLAINTEXT inside " +
                        "the tunnel")
                    ccpDone = true
                    maybeStartIpcp()
                }
            }
        }
    }

    private fun evaluatePeerLcpOptions(data: ByteArray):
            Triple<ByteArray, ByteArray, ByteArray> {
        var nak = ByteArray(0)
        var reject = ByteArray(0)
        var acceptedAuth = false
        for ((type, value) in parseOptions(data)) {
            when (type) {
                1 -> if (value.size == 2) peerMru = u16At(value, 0)
                3 -> { // Authentication-Protocol
                    if (value.size >= 2) {
                        val proto = u16At(value, 0)
                        when {
                            proto == PROTO_CHAP && value.size >= 3 &&
                                (value[2].toInt() and 0xff) == 0x81 -> {
                                authProtocol = PROTO_CHAP; authAlgorithm = 0x81
                                acceptedAuth = true
                            }
                            proto == PROTO_CHAP && value.size >= 3 &&
                                (value[2].toInt() and 0xff) == 0x05 -> {
                                authProtocol = PROTO_CHAP; authAlgorithm = 0x05
                                acceptedAuth = true
                            }
                            proto == PROTO_PAP -> {
                                authProtocol = PROTO_PAP
                                acceptedAuth = true
                            }
                            else -> nak += option(3, u16(PROTO_CHAP) +
                                byteArrayOf(0x81.toByte()))
                        }
                    }
                }
                5, 7, 8 -> { } // magic, PFC, ACFC: accept
                else -> reject += option(type, value)
            }
        }
        // Only meaningful once this request is acked (peerLcpAcked
        // gates its use); a Nak/Reject round overwrites it with
        // the resubmitted request's terms before any ack.
        // Downgrade guard: once the peer required auth, a later
        // LCP renegotiation dropping the auth option must not
        // turn this into a no-auth session.
        if (authRequiredByPeer == true && !acceptedAuth &&
            !authenticated) {
            log("LCP renegotiation dropping auth ignored")
        } else {
            authRequiredByPeer = acceptedAuth
            if (!acceptedAuth) authProtocol = null
        }
        return Triple(data, nak, reject)
    }

    private fun maybeStartAuth() {
        if (!ourLcpAcked || !peerLcpAcked || authenticated) return
        when (authProtocol) {
            null -> { // no auth requested
                authenticated = true
                onAuthenticated(ByteArray(32))
                maybeStartCcp()
            }
            PROTO_PAP -> {
                val user = username.toByteArray(Charsets.UTF_8)
                val pass = password.toByteArray(Charsets.UTF_8)
                if (user.size > 255 || pass.size > 255) {
                    failAuth("PAP username/password too long")
                    return
                }
                val payload = byteArrayOf(user.size.toByte()) + user +
                    byteArrayOf(pass.size.toByte()) + pass
                papRequestSent = true
                sendControl(PROTO_PAP, 1, nextId(), payload)
            }
            PROTO_CHAP -> { /* wait for Challenge */ }
        }
    }

    // ---------- Auth ----------
    private fun handlePap(p: ByteArray) {
        if (p.size < 4) return
        // Unsolicited PAP Ack/Nak (we never sent credentials, or
        // auth already settled) must not authenticate anyone.
        if (!papRequestSent || authenticated) {
            log("Unsolicited PAP message ignored")
            return
        }
        when (p[0].toInt() and 0xff) {
            2 -> authSucceeded(null) // Ack
            3 -> failAuth("PAP authentication failed")
        }
    }

    private fun handleChap(p: ByteArray) {
        if (p.size < 5) return
        val code = p[0].toInt() and 0xff
        val id = p[1].toInt() and 0xff
        val len = minOf(u16At(p, 2), p.size)
        when (code) {
            1 -> { // Challenge
                val valueSize = p[4].toInt() and 0xff
                val challenge = p.copyOfRange(5, minOf(5 + valueSize, len))
                authChallenge = challenge
                if (authAlgorithm == 0x81) {
                    val peer = ByteArray(16).also { random.nextBytes(it) }
                    peerChallenge = peer
                    val response = MsChapV2.ntResponse(
                        challenge, peer, username, password)
                    ntResponse = response
                    val value = peer + ByteArray(8) + response +
                        byteArrayOf(0)
                    val name = username.toByteArray(Charsets.UTF_8)
                    val payload = byteArrayOf(value.size.toByte()) + value + name
                    chapResponseSent = true
                    sendControl(PROTO_CHAP, 2, id, payload)
                } else { // CHAP-MD5
                    val md = java.security.MessageDigest.getInstance("MD5")
                    md.update(id.toByte())
                    md.update(password.toByteArray(Charsets.UTF_8))
                    md.update(challenge)
                    val value = md.digest()
                    val name = username.toByteArray(Charsets.UTF_8)
                    val payload = byteArrayOf(value.size.toByte()) + value + name
                    chapResponseSent = true
                    sendControl(PROTO_CHAP, 2, id, payload)
                }
            }
            3 -> { // Success
                // Unsolicited Success (no challenge we answered)
                // authenticates nobody; ignore it outright.
                if (!chapResponseSent || authenticated) {
                    log("Unsolicited CHAP Success ignored")
                    return
                }
                if (authAlgorithm == 0x81) {
                    val msg = String(p, 4, len - 4, Charsets.UTF_8)
                    val sValue = Regex("S=([0-9A-Fa-f]{40})")
                        .find(msg)?.groupValues?.get(1)
                    val peer = peerChallenge; val auth = authChallenge
                    val nt = ntResponse
                    // S= verification is mandatory: accepting a
                    // bare Success lets a MITM fake the server.
                    if (sValue == null || peer == null ||
                        auth == null || nt == null) {
                        failAuth("MS-CHAPv2 success without " +
                            "authenticator response")
                        return
                    }
                    val expected = MsChapV2.authenticatorResponse(
                        password, nt, peer, auth, username)
                    if (!expected.equals(sValue, ignoreCase = true)) {
                        failAuth("MS-CHAPv2 authenticator response " +
                            "mismatch (possible MITM)")
                        return
                    }
                    val keys = nt?.let { MppeKeys(password, it) }
                    mppeKeys = keys
                    authSucceeded(keys?.hlak())
                } else authSucceeded(null)
            }
            4 -> if (chapResponseSent && !authenticated)
                failAuth("CHAP authentication failed (wrong username/password?)")
                else log("Unsolicited CHAP Failure ignored")
        }
    }

    private fun authSucceeded(hlak: ByteArray?) {
        if (authenticated) return
        authenticated = true
        log("PPP authentication succeeded")
        onAuthenticated(hlak ?: ByteArray(32))
        maybeStartCcp()
    }

    private fun failAuth(reason: String) {
        log(reason)
        if (!closed) { closed = true; onClosed(reason) }
    }

    // ---------- CCP / MPPE ----------
    private fun maybeStartCcp() {
        if (!authenticated || ccpDone) return
        if (!wantMppe || mppeKeys == null) {
            ccpDone = true
            maybeStartIpcp()
            return
        }
        // MPPE option 18: stateless (H) + 128-bit (S) = 0x01000040
        val bits = byteArrayOf(0x01, 0, 0, 0x40)
        sendControl(PROTO_CCP, 1, nextId(), option(18, bits))
    }

    private fun handleCcp(p: ByteArray) {
        if (p.size < 4) return
        if (!authSatisfied()) {
            log("CCP before authentication dropped")
            return
        }
        val code = p[0].toInt() and 0xff
        val id = p[1].toInt() and 0xff
        val len = minOf(u16At(p, 2), p.size)
        val data = p.copyOfRange(4, len)
        when (code) {
            1 -> { // peer Configure-Request
                var ack = false
                for ((type, value) in parseOptions(data)) {
                    if (type == 18 && value.size == 4) {
                        val bits = value
                        val stateless = bits[0].toInt() and 0x01 != 0
                        val keyBits = when {
                            bits[3].toInt() and 0x40 != 0 -> 128
                            bits[3].toInt() and 0x80 != 0 -> 56
                            bits[3].toInt() and 0x20 != 0 -> 40
                            else -> 0
                        }
                        if (keyBits > 0 && mppeKeys != null) {
                            mppeKeyBits = keyBits
                            mppeStateless = stateless
                            ack = true
                            if (keyBits < 128) log(
                                "WARNING: peer negotiated weak " +
                                    "MPPE-$keyBits (downgrade from " +
                                    "128-bit); continuing")
                        }
                    }
                }
                if (ack) {
                    sendControl(PROTO_CCP, 2, id, data)
                    peerCcpAcked = true
                    // We will receive MPPE from now on. Set once:
                    // a repeated Configure-Request must not reset
                    // the coherency count / key schedule.
                    if (mppeReceive == null) mppeReceive =
                        MppeDirection(
                            mppeKeys!!.initialSessionKey(
                                false, mppeKeyBits),
                            mppeKeyBits, mppeStateless)
                    checkCcpDone()
                } else {
                    sendControl(PROTO_CCP, 4, id, data) // Reject
                    if (!ccpDone) { ccpDone = true; maybeStartIpcp() }
                }
            }
            2 -> { // our request Acked: we may send MPPE now
                ourCcpAcked = true
                if (mppeKeys != null && mppeSend == null) {
                    mppeSend = MppeDirection(
                        mppeKeys!!.initialSessionKey(true, mppeKeyBits),
                        mppeKeyBits, mppeStateless)
                }
                checkCcpDone()
            }
            3 -> { // Nak: adopt suggested bits and resend
                if (++ccpConfigureRounds > 5) {
                    ccpDone = true; maybeStartIpcp(); return
                }
                for ((type, value) in parseOptions(data)) {
                    if (type == 18 && value.size == 4) {
                        mppeStateless = value[0].toInt() and 0x01 != 0
                        mppeKeyBits = when {
                            value[3].toInt() and 0x40 != 0 -> 128
                            value[3].toInt() and 0x80 != 0 -> 56
                            value[3].toInt() and 0x20 != 0 -> 40
                            else -> 128
                        }
                        if (mppeKeyBits < 128) log(
                            "WARNING: peer Nak'd MPPE down to " +
                                "$mppeKeyBits-bit (weak); continuing")
                        sendControl(PROTO_CCP, 1, nextId(),
                            option(18, value))
                        return
                    }
                }
                ccpDone = true; maybeStartIpcp()
            }
            4 -> { // Reject: no MPPE
                log("WARNING: CCP/MPPE rejected by peer; PPP " +
                    "traffic will be PLAINTEXT inside the tunnel")
                mppeSend = null; mppeReceive = null
                ccpDone = true
                maybeStartIpcp()
            }
        }
    }

    private fun checkCcpDone() {
        if (ccpDone) return
        // Done when both directions negotiated, or peer never sends its
        // own CCP request but acked ours (common with SoftEther): IPCP
        // can start; if peer CCP arrives later we still handle it.
        if (ourCcpAcked) {
            ccpDone = true
            maybeStartIpcp()
        }
    }

    // ---------- IPCP ----------
    private fun maybeStartIpcp() {
        if (!authenticated || !ccpDone || ipcpStarted) return
        ipcpStarted = true
        sendIpcpRequest()
    }

    private fun sendIpcpRequest() {
        var opts = option(3, ipBytes(localIp))
        opts += option(129, ipBytes(dns1 ?: "0.0.0.0"))
        opts += option(131, ipBytes(dns2 ?: "0.0.0.0"))
        sendControl(PROTO_IPCP, 1, nextId(), opts)
    }

    private fun handleIpcp(p: ByteArray) {
        if (p.size < 4) return
        if (!authSatisfied()) {
            // IPCP before auth (or before LCP proved auth is not
            // required): never assign an IP / build a TUN for an
            // unauthenticated peer.
            log("IPCP before authentication dropped")
            return
        }
        if (!ccpDone) { // peer skipped CCP and went straight to IPCP
            ccpDone = true
            maybeStartIpcp()
        }
        val code = p[0].toInt() and 0xff
        val id = p[1].toInt() and 0xff
        val len = minOf(u16At(p, 2), p.size)
        val data = p.copyOfRange(4, len)
        when (code) {
            1 -> { // peer request: ack its IP, reject unknown options
                var reject = ByteArray(0)
                for ((type, value) in parseOptions(data)) {
                    when (type) {
                        3 -> if (value.size == 4) remoteIp = ipString(value)
                        129, 131 -> { }
                        else -> reject += option(type, value)
                    }
                }
                if (reject.isNotEmpty()) sendControl(PROTO_IPCP, 4, id, reject)
                else {
                    sendControl(PROTO_IPCP, 2, id, data)
                    peerIpcpAcked = true
                    checkIpConfig()
                }
            }
            2 -> { ourIpcpAcked = true; checkIpConfig() }
            3 -> { // Nak: adopt assigned IP/DNS
                if (++ipcpConfigureRounds > 10) {
                    failAuth("IPCP negotiation loop"); return
                }
                for ((type, value) in parseOptions(data)) {
                    if (value.size != 4) continue
                    when (type) {
                        3 -> localIp = ipString(value)
                        129 -> dns1 = ipString(value)
                        131 -> dns2 = ipString(value)
                    }
                }
                sendIpcpRequest()
            }
            4 -> { // Reject: drop DNS options if rejected, retry IP only
                if (++ipcpConfigureRounds > 10) {
                    failAuth("IPCP negotiation loop"); return
                }
                val rejected = parseOptions(data).map { it.first }.toSet()
                if (129 in rejected) dns1 = null
                if (131 in rejected) dns2 = null
                if (3 in rejected) { failAuth("IPCP IP option rejected"); return }
                // Resend without rejected DNS options.
                var opts = option(3, ipBytes(localIp))
                if (dns1 != null || 129 !in rejected)
                    opts += option(129, ipBytes(dns1 ?: "0.0.0.0"))
                if (dns2 != null || 131 !in rejected)
                    opts += option(131, ipBytes(dns2 ?: "0.0.0.0"))
                sendControl(PROTO_IPCP, 1, nextId(), opts)
            }
        }
    }

    private fun checkIpConfig() {
        if (ipConfig != null) return
        if (!authSatisfied()) return
        if (ourIpcpAcked && localIp != "0.0.0.0") {
            val cfg = PppIpConfig(
                localIp = localIp,
                remoteIp = remoteIp,
                dns1 = dns1?.takeIf { it != "0.0.0.0" },
                dns2 = dns2?.takeIf { it != "0.0.0.0" },
                mtu = peerMru.coerceIn(576, 1500),
            )
            ipConfig = cfg
            log("IPCP up: local=${cfg.localIp} remote=${cfg.remoteIp} " +
                "dns=${cfg.dns1},${cfg.dns2}")
            onIpConfig(cfg)
        }
    }

    // ---------- helpers ----------
    private fun nextId(): Int { nextId = (nextId + 1) and 0xff; return nextId }

    private fun sendControl(proto: Int, code: Int, id: Int, data: ByteArray) {
        val len = 4 + data.size
        val frame = u16(proto) + byteArrayOf(code.toByte(), id.toByte()) +
            u16(len) + data
        transport.sendPppFrame(frame)
    }

    private fun option(type: Int, value: ByteArray): ByteArray =
        byteArrayOf(type.toByte(), (value.size + 2).toByte()) + value

    private fun parseOptions(data: ByteArray): List<Pair<Int, ByteArray>> {
        val out = mutableListOf<Pair<Int, ByteArray>>()
        var i = 0
        while (i + 2 <= data.size) {
            val type = data[i].toInt() and 0xff
            val len = data[i + 1].toInt() and 0xff
            if (len < 2 || i + len > data.size) break
            out += type to data.copyOfRange(i + 2, i + len)
            i += len
        }
        return out
    }

    private fun u16(v: Int) = byteArrayOf((v shr 8).toByte(), v.toByte())
    private fun u32(v: Int) = byteArrayOf(
        (v shr 24).toByte(), (v shr 16).toByte(), (v shr 8).toByte(),
        v.toByte())
    private fun u16At(b: ByteArray, off: Int) =
        ((b[off].toInt() and 0xff) shl 8) or (b[off + 1].toInt() and 0xff)

    private fun ipBytes(ip: String): ByteArray =
        ip.split('.').map { it.toIntOrNull()?.toByte() ?: 0 }.toByteArray()
            .let { if (it.size == 4) it else ByteArray(4) }

    private fun ipString(b: ByteArray): String =
        b.joinToString(".") { (it.toInt() and 0xff).toString() }
}
