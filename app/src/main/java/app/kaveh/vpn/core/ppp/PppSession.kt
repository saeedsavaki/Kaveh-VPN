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
    /** SSTP crypto binding needs the MS-CHAPv2 HLAK: PAP,
     *  CHAP-MD5 and no-auth cannot produce one, so an SSTP
     *  session must refuse them explicitly instead of
     *  building a zero-HLAK Call Connected. L2TP (IPsec
     *  already authenticates the tunnel) leaves this false
     *  and keeps accepting PAP/CHAP-MD5/no-auth. */
    private val requireMsChapV2: Boolean = false,
    /** L2TP: if the peer neither answers CCP nor starts
     *  IPCP within this long, start IPCP anyway (CCP
     *  retransmits continue; a late Ack still installs
     *  MPPE send). 0 = wait for CCP settlement (SSTP). */
    private val ccpStartIpcpAfterMs: Long = 0,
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
        private const val MAX_MPPE_NESTING = 2
        /** MRU we advertise and the TUN MTU cap: the service
         *  builds the PPP TUN with MTU at most 1280, so
         *  advertising 1500 let the peer send 1500-byte IP
         *  packets that then died on the TUN write. */
        // 1200, not 1280: L2TP/ESP/UDP/IP overhead on top
        // of a 1280 packet fragments on 1280-1350 MTU
        // paths (mobile/DS-Lite) and fragment-dropping
        // NATs then blackhole large packets while small
        // pings pass. 1200+overhead fits a 1280 path.
        const val MRU = 1200

        /** Largest inbound PPP frame accepted: MRU plus
         *  framing overhead (FF03, protocol field, MPPE
         *  header, control header), with headroom for the
         *  pre-negotiation default MRU of 1500 a peer may
         *  still be using during LCP. Anything larger is
         *  dropped, never answered: a ~60KB LCP frame used
         *  to be echoed back in a Configure-Reject whose
         *  length wrapped the ESP/UDP length fields and
         *  killed the L2TP session. */
        const val MAX_INBOUND_FRAME = 1500 + 128

        /** Cap on control-packet data we emit (Reject
         *  echoes included): the u16 length field and the
         *  transports below must never see a wrap. */
        const val MAX_CONTROL_DATA = 1024

        /** Strict unicast IPv4 for IPCP-assigned
         *  addresses/DNS: not 0/8, loopback, link-local,
         *  multicast, reserved or broadcast. Private
         *  ranges are the normal PPP assignment. */
        internal fun isUnicastIpv4(ip: String): Boolean {
            val parts = ip.split('.')
            if (parts.size != 4) return false
            val octets = parts.map { part ->
                if (part.isEmpty() || part.length > 3 ||
                    (part.length > 1 && part[0] == '0') ||
                    !part.all { it in '0'..'9' })
                    return false
                part.toInt().also { if (it > 255) return false }
            }
            val first = octets[0]
            return first != 0 && first != 127 && first < 224 &&
                !(first == 169 && octets[1] == 254)
        }

        /**
         * IPv4-fragment [packet] to at most [limit] bytes
         * per fragment (peer MRU smaller than our TUN MTU).
         * DF set or malformed header: returned as-is (the
         * peer drops it; TCP MSS from the TUN MTU normally
         * prevents this shape anyway).
         */
        fun fragmentIpv4(packet: ByteArray,
                         limit: Int): List<ByteArray> {
            if (packet.size <= limit) return listOf(packet)
            if (packet.size < 20) return listOf(packet)
            val ihl = (packet[0].toInt() and 0x0f) * 4
            if (ihl < 20 || ihl > packet.size)
                return listOf(packet)
            val flagsOff = ((packet[6].toInt() and 0xff)
                shl 8) or (packet[7].toInt() and 0xff)
            if (flagsOff and 0x4000 != 0) // DF
                return listOf(packet)
            if (flagsOff and 0x1fff != 0) // already fragment
                return listOf(packet)
            val maxData = (limit - ihl) and 7.inv()
            if (maxData <= 0) return listOf(packet)
            val out = mutableListOf<ByteArray>()
            var offset = ihl
            while (offset < packet.size) {
                val chunk = minOf(maxData,
                    packet.size - offset)
                val last = offset + chunk >= packet.size
                val frag = ByteArray(ihl + chunk)
                packet.copyInto(frag, 0, 0, ihl)
                packet.copyInto(frag, ihl, offset,
                    offset + chunk)
                val total = ihl + chunk
                frag[2] = (total shr 8).toByte()
                frag[3] = total.toByte()
                val fragOff = (offset - ihl) / 8
                val flags = (if (last) 0 else 0x2000) or
                    fragOff
                frag[6] = (flags shr 8).toByte()
                frag[7] = flags.toByte()
                frag[10] = 0; frag[11] = 0
                var sum = 0
                var i = 0
                while (i < ihl) {
                    sum += ((frag[i].toInt() and 0xff) shl 8) or
                        (frag[i + 1].toInt() and 0xff)
                    i += 2
                }
                while (sum shr 16 != 0)
                    sum = (sum and 0xffff) + (sum shr 16)
                val csum = sum.inv() and 0xffff
                frag[10] = (csum shr 8).toByte()
                frag[11] = csum.toByte()
                out += frag
                offset += chunk
            }
            return out
        }
    }

    private val random = SecureRandom()
    private var magic = random.nextInt()
    private var nextId = 1
    @Volatile var closed = false; private set
    @Volatile var ipConfig: PppIpConfig? = null; private set
    /** Exactly one terminal transition (close / failAuth /
     *  peer Terminate) wins, from any thread, and onClosed
     *  fires exactly once. The old check-then-set on
     *  [closed] let two racing threads both run the close
     *  path and both notify. */
    private val closeOnce =
        java.util.concurrent.atomic.AtomicBoolean(false)
    private val notifiedOnce =
        java.util.concurrent.atomic.AtomicBoolean(false)
    private val authNotifiedOnce =
        java.util.concurrent.atomic.AtomicBoolean(false)

    private fun notifyClosedOnce(reason: String) {
        if (notifiedOnce.compareAndSet(false, true))
            onClosed(reason)
    }

    // LCP state
    private var ourLcpAcked = false
    private var peerLcpAcked = false
    private var lcpOptions = mutableListOf<ByteArray>() // our request options
    private var peerMru = 1500
    /** MRU the peer Acked for OUR receive direction when
     *  it differed from (below) the MRU we advertised;
     *  informational bound, inbound oversize is dropped
     *  by MAX_INBOUND_FRAME regardless. */
    private var ackedReceiveMru = MRU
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
    private var droppedPlaintextLogged = false
    private var mppeKeys: MppeKeys? = null
    private var peerChallenge: ByteArray? = null
    private var authChallenge: ByteArray? = null
    private var ntResponse: ByteArray? = null

    // CCP/MPPE state. Send and receive negotiate
    // INDEPENDENTLY (our Configure-Request governs what we
    // send, the peer's governs what we receive): one shared
    // bits/stateless pair let the peer's request silently
    // reprogram our send direction (and vice versa).
    private var ccpDone = false
    private var ccpRequestSent = false
    private var ccpRequestSentMs = 0L
    // Data-path diagnostic counters (2026-12-24 A17:
    // L2TP connected, zero traffic, log could not say
    // where packets died). First packet each way logged.
    @Volatile var ipOutPackets = 0L; private set
    @Volatile var ipInPackets = 0L; private set
    @Volatile var mppeOutPackets = 0L; private set
    @Volatile var mppeInPackets = 0L; private set
    fun dataStats(): String =
        "ppp ipOut=$ipOutPackets ipIn=$ipInPackets " +
            "mppeOut=$mppeOutPackets mppeIn=$mppeInPackets " +
            "mppeSend=${mppeSend != null} " +
            "mppeRecv=${mppeReceive != null} " +
            "ccpDone=$ccpDone ourCcpAcked=$ourCcpAcked " +
            "peerCcpAcked=$peerCcpAcked"
    val isAuthenticated: Boolean get() = authenticated
    /** LCP fully up both ways (deadline messages must name
     *  the stage actually reached, not always auth). */
    val isLcpDone: Boolean
        get() = ourLcpAcked && peerLcpAcked
    private var ccpRetransmits = 0
    // Volatile: written on the pump thread (late CCP Ack
    // after IPCP-up is a supported path), read on the TUN
    // pump thread — without it the TUN thread could keep
    // sending plaintext after the peer expects MPPE.
    @Volatile private var mppeSend: MppeDirection? = null
    @Volatile private var mppeReceive: MppeDirection? = null
    private var mppeSendKeyBits = 128
    private var mppeSendStateless = true
    private var mppeReceiveKeyBits = 128
    private var mppeReceiveStateless = true
    private var ourCcpAcked = false
    private var peerCcpAcked = false
    /** Send-direction CCP is settled (Acked, Rejected, or
     *  given up): late Ack/Nak/Reject are ignored. Distinct
     *  from ccpDone, which IPCP can force while our CCP
     *  request is still legitimately outstanding. */
    private var ccpSendSettled = false
    private var droppedNonIpv4Logged = false
    private var droppedOversizedLogged = false

    // IPCP state
    private var ourIpcpAcked = false
    private var ourIpcpAckedMs = 0L
    private var lastCcpResetRequestMs = 0L
    private var peerIpcpAcked = false
    private var localIp = "0.0.0.0"
    private var remoteIp = "0.0.0.0"
    private var dns1: String? = null
    private var dns2: String? = null
    private var ipcpStarted = false
    // DNS options the peer Configure-Rejected: permanent for
    // this session. The old code only omitted them from the
    // immediate retry, so the next Nak round re-offered them
    // and the negotiation looped until the round cap.
    private var dns1Rejected = false
    private var dns2Rejected = false
    // Configure Nak/Reject loops from a hostile/broken peer must
    // terminate, not spin resending forever (battery/DoS).
    private var lcpConfigureRounds = 0
    // Retransmit state: PPP has no timers of its own here, and
    // one lost LCP/PAP/CCP/IPCP packet on UDP (L2TP) used to
    // hang the whole connect until the outer deadline. The
    // transport pump calls tick(); pending request frames are
    // resent verbatim every 2s until their stage completes.
    // PER STAGE, not one shared slot: CCP and IPCP can both
    // be outstanding (peer jumps to IPCP before acking CCP),
    // and the single slot let the IPCP request evict the CCP
    // request, which then was never retransmitted.
    private class Pending(val frame: ByteArray, var sentMs: Long)
    private val pending = LinkedHashMap<String, Pending>()
    // Identifier of our latest Configure/Auth request per
    // protocol. Ack/Nak/Reject (and PAP Ack/Nak, CHAP
    // Success/Failure) are only honoured when the ID matches
    // the request they claim to answer; a stale or forged
    // Ack must not mark a stage complete.
    private var lastLcpRequestId = -1
    private var lastPapRequestId = -1
    private var lastCcpRequestId = -1
    private var lastIpcpRequestId = -1
    private var chapChallengeId = -1
    private var distinctChapChallenges = 0
    // Cache of the last CHAP challenge we answered and the
    // exact response payload sent. A retransmitted challenge
    // (our response was lost) gets the IDENTICAL response
    // back — same peer challenge — instead of a fresh one
    // the server's state machine may reject as a new attempt.
    private var cachedChapChallenge: ByteArray? = null
    private var cachedChapResponse: ByteArray? = null
    private var unsupportedAuthSeen = false
    private var ipcpConfigureRounds = 0
    private var ccpConfigureRounds = 0

    fun start() {
        lcpOptions = mutableListOf(
            option(1, u16(MRU)),                        // MRU
            option(5, u32(magic)),                      // Magic-Number
            option(7, ByteArray(0)),                    // PFC
            option(8, ByteArray(0)),                    // ACFC
        )
        sendLcpRequest()
    }

    /** Resend the pending configure/auth request if its stage
     *  has not completed within 2s. Called by the transport
     *  pump loops (SSTP/L2TP connect + runLoop). */
    fun tick(nowMs: Long = System.currentTimeMillis()) {
        if (closed) return
        // Not gated on ipConfig: IPCP can come up while our
        // CCP request is still unacked (peer jumped to IPCP,
        // Ack lost). The peer then expects MPPE from us while
        // we send plaintext; only retransmitting the CCP
        // request (below, per-stage) recovers the Ack. The
        // other stages read as settled once IPCP is up, so
        // their pending entries are dropped, not resent.
        // Every outstanding stage retransmits on its own
        // schedule; completed stages are dropped.
        // Server that only Acks our IPCP request and never
        // sends its own: after a grace period declare IPCP
        // up on our Ack alone instead of hanging to the
        // outer deadline. Remote IP stays 0.0.0.0 (TUN only
        // needs the local address).
        if (ourIpcpAcked && !peerIpcpAcked && ipConfig == null &&
            ourIpcpAckedMs > 0 && nowMs - ourIpcpAckedMs >= 3_000) {
            peerIpcpAcked = true
            checkIpConfig()
        }
        if (ccpStartIpcpAfterMs > 0 && !ccpDone &&
            ccpRequestSent && authenticated &&
            nowMs - ccpRequestSentMs >= ccpStartIpcpAfterMs) {
            log("CCP unanswered after " +
                "${ccpStartIpcpAfterMs}ms; starting IPCP " +
                "while CCP retransmits continue")
            ccpDone = true
            maybeStartIpcp()
        }
        for ((stage, entry) in pending.entries.toList()) {
            val stillPending = when (stage) {
                // Once auth completed, LCP is settled even if
                // our Configure-Ack was lost (CHAP only needs
                // the peer's Ack): resending Configure-Request
                // forever reads as renegotiation and kills the
                // session (one lost UDP packet on L2TP).
                "lcp" -> !ourLcpAcked && !authenticated &&
                    ipConfig == null
                "pap" -> !authenticated
                // Not gated on ccpDone: a peer that jumps to
                // IPCP forces ccpDone=true while our CCP
                // request may still be unacked (its Ack was
                // lost) and still needs retransmission.
                // Definitive CCP failure paths clear the
                // pending entry explicitly.
                // Capped: a peer that simply ignores CCP
                // (never Acks/Rejects, jumps to IPCP) used
                // to get a retransmit every 2s for the life
                // of the session. After ~30s settle for
                // plaintext-inside-tunnel and stop waking
                // the radio.
                "ccp" -> !ourCcpAcked &&
                    ccpRetransmits < 15
                "ipcp" -> !ourIpcpAcked
                else -> false
            }
            if (!stillPending) { pending.remove(stage); continue }
            if (nowMs - entry.sentMs >= 2_000) {
                if (stage == "ccp") {
                    ccpRetransmits++
                    if (ccpRetransmits >= 15 &&
                        !ourCcpAcked) {
                        log("CCP unanswered after 15 " +
                            "retransmits; settling without " +
                            "MPPE send")
                        ccpSendSettled = true
                        ccpDone = true
                        pending.remove("ccp")
                        maybeStartIpcp()
                        continue
                    }
                }
                entry.sentMs = nowMs
                try { transport.sendPppFrame(entry.frame) }
                catch (e: Exception) { }
            }
        }
    }

    /** LCP Echo-Request keepalive (server may abort a silent
     *  PPP session even while SSTP echo is answered). */
    fun sendEchoRequest() {
        if (closed || ipConfig == null) return
        sendControl(PROTO_LCP, 9, nextId(), u32(magic))
    }

    fun close(reason: String = "اتصال PPP بسته شد") {
        if (!closeOnce.compareAndSet(false, true)) return
        closed = true
        try {
            sendControl(PROTO_LCP, 5, nextId(), byteArrayOf()) // Terminate-Request
        } catch (e: Exception) { }
        notifyClosedOnce(reason)
    }

    /** Send an IP packet from the TUN interface. */
    fun sendIpPacket(packet: ByteArray) {
        if (closed || ipConfig == null) return
        // IPCP negotiated IPv4 only. A non-IPv4 packet from
        // the TUN (IPv6 while the TUN has no v6 config, or
        // garbage) must be dropped, never labelled PROTO_IP
        // and shipped to the peer as if it were IPv4.
        if (packet.isEmpty() ||
            (packet[0].toInt() ushr 4) != 4) {
            if (!droppedNonIpv4Logged) {
                droppedNonIpv4Logged = true
                log("non-IPv4 packet from TUN dropped " +
                    "(version=${if (packet.isEmpty()) -1
                        else packet[0].toInt() ushr 4})")
            }
            return
        }
        val limit = peerMru.coerceIn(576, 1500)
        val packets = if (packet.size > limit)
            fragmentIpv4(packet, limit) else listOf(packet)
        for (pkt in packets) {
            val payload = u16(PROTO_IP) + pkt
            val send = mppeSend
            if (ipOutPackets == 0L) log(
                "first IP packet out (${pkt.size}B, " +
                    "mppe=${send != null})")
            ipOutPackets++
            if (send != null) {
                mppeOutPackets++
                transport.sendPppFrame(
                    u16(PROTO_MPPE) + send.encrypt(payload))
            } else {
                transport.sendPppFrame(payload)
            }
        }
    }

    /** Feed one received PPP frame (with or without FF03 prefix). */
    fun onFrame(raw: ByteArray) = onFrame(raw, depth = 0)

    private fun onFrame(raw: ByteArray, depth: Int) {
        if (closed) return
        if (raw.size > MAX_INBOUND_FRAME) {
            // Once per session: a peer flooding oversized
            // frames otherwise floods the log per packet.
            if (!droppedOversizedLogged) {
                droppedOversizedLogged = true
                log("oversized PPP frame dropped " +
                    "(${raw.size} > $MAX_INBOUND_FRAME)")
            }
            return
        }
        // MPPE-inside-MPPE recursion is bounded: a peer
        // nesting encrypted frames inside encrypted frames
        // must not stack-overflow the pump thread. Legit
        // traffic nests at most once (control inside MPPE).
        if (depth > MAX_MPPE_NESTING) {
            log("MPPE nesting too deep, frame dropped")
            return
        }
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
                    log("MPPE decrypt failed")
                    // Ask peer to reset its send state
                    // (CCP Reset-Request), rate-limited.
                    val now = System.currentTimeMillis()
                    if (now - lastCcpResetRequestMs >= 5_000) {
                        lastCcpResetRequestMs = now
                        sendControl(PROTO_CCP, 14, nextId(),
                            ByteArray(0))
                    }
                    return
                }
                mppeInPackets++
                if (plain.size >= 2) {
                    val innerProto = u16At(plain, 0)
                    val inner = plain.copyOfRange(2, plain.size)
                    if (innerProto == PROTO_IP) deliverIpPacket(inner)
                    else onFrame(plain, depth + 1) // control in MPPE
                }
            }
            PROTO_IP -> {
                // Once receive-MPPE is Acked, data must arrive
                // encrypted; plaintext IP is a downgrade /
                // injection and is dropped, not delivered.
                if (mppeReceive != null) {
                    if (!droppedPlaintextLogged) {
                        droppedPlaintextLogged = true
                        log("plaintext IP after MPPE negotiated " +
                            "dropped")
                    }
                } else deliverIpPacket(payload)
            }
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
        if (packet.isEmpty() ||
            (packet[0].toInt() ushr 4) != 4) {
            if (!droppedNonIpv4Logged) {
                droppedNonIpv4Logged = true
                log("non-IPv4 packet from peer dropped")
            }
            return
        }
        if (ipInPackets == 0L) log(
            "first IP packet in (${packet.size}B)")
        ipInPackets++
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
        val declaredLen = u16At(p, 2)
        // Declared length < 4 is a malformed packet: drop it.
        // minOf() alone made copyOfRange(4, 2) crash the pump.
        if (declaredLen < 4) {
            log("LCP packet with length $declaredLen dropped")
            return
        }
        val len = minOf(declaredLen, p.size)
        val data = p.copyOfRange(4, len)
        // Ack/Nak/Reject must answer OUR latest request:
        // a stale/forged ID must not complete or mutate
        // the negotiation.
        if (code in 2..4 && id != lastLcpRequestId) {
            log("LCP reply with wrong ID ignored")
            return
        }
        // Late Ack/Nak/Reject after our request was already
        // Acked must not mutate the settled negotiation
        // (a delayed Nak resending LCP mid-auth, etc.).
        if (code in 3..4 && ourLcpAcked) {
            log("late LCP Nak/Reject after Ack ignored")
            return
        }
        when (code) {
            1 -> { // Configure-Request from peer
                if (ipConfig != null) {
                    // Peer is restarting PPP (expects full
                    // LCP->auth->IPCP). Acking here while
                    // keeping authenticated/ipConfig state
                    // left a dead tunnel that looked
                    // connected: server waited for auth we
                    // never sent. Close so the outer layer
                    // reconnects cleanly.
                    log("LCP renegotiation after IPCP up; " +
                        "closing session for reconnect")
                    if (closeOnce.compareAndSet(false, true)) {
                        closed = true
                        notifyClosedOnce(
                            "سرور نشست PPP را از اول شروع کرد " +
                                "(مذاکره دوباره LCP)؛ اتصال قطع " +
                                "شد تا دوباره وصل بشه")
                    }
                    return
                }
                val eval = evaluatePeerLcpOptions(data)
                if (eval.malformed) {
                    log("LCP Configure-Request with malformed " +
                        "options dropped")
                    return
                }
                when {
                    eval.reject.isNotEmpty() ->
                        sendControl(PROTO_LCP, 4, id, eval.reject)
                    eval.nak.isNotEmpty() ->
                        sendControl(PROTO_LCP, 3, id, eval.nak)
                    else -> {
                        // Apply negotiated terms ONLY now that
                        // this exact request is being Acked.
                        // Applying peerMru/authProtocol during
                        // evaluation let a Nak/Reject round
                        // (never agreed) reprogram the session.
                        eval.peerMru?.let { peerMru = it }
                        authProtocol = eval.authProtocol
                        authAlgorithm = eval.authAlgorithm
                        authRequiredByPeer =
                            eval.authProtocol != null
                        if (eval.authProtocol != null)
                            unsupportedAuthSeen = false
                        sendControl(PROTO_LCP, 2, id, data)
                        peerLcpAcked = true
                        maybeStartAuth()
                    }
                }
            }
            2 -> { // Ack (duplicate Ack is a no-op)
                if (!ourLcpAcked) {
                    // Compare the Ack against what we asked
                    // for. An exact echo is the norm; a
                    // non-echo Ack is adopted EXPLICITLY,
                    // never silently assumed: an Acked MRU
                    // below ours caps what the peer may send
                    // us, an Acked MRU above ours does not
                    // raise our receive limit, and options
                    // we never requested (auth above all)
                    // confer nothing — auth terms come only
                    // from the peer's own Configure-Request.
                    // A malformed Ack completes nothing;
                    // tick() retransmits our request.
                    val ackOptions = parseOptionsChecked(data)
                    if (ackOptions == null) {
                        log("LCP Ack with malformed options " +
                            "ignored")
                        return
                    }
                    val requested = lcpOptions.map {
                        it[0].toInt() and 0xff }.toSet()
                    for ((type, value) in ackOptions) {
                        when {
                            type == 1 && value.size == 2 -> {
                                val ackedMru = u16At(value, 0)
                                if (ackedMru in 576 until MRU)
                                    ackedReceiveMru = ackedMru
                                else if (ackedMru != MRU)
                                    log("LCP Ack MRU $ackedMru " +
                                        "not adopted (ours $MRU)")
                            }
                            type in requested -> Unit
                            else -> log("LCP Ack option $type " +
                                "was not requested; ignored")
                        }
                    }
                    ourLcpAcked = true; maybeStartAuth()
                }
            }
            3 -> { // Nak: adopt suggested MRU, resend
                val nakOptions = parseOptionsChecked(data)
                if (nakOptions == null) {
                    log("LCP Nak with malformed options dropped")
                    return
                }
                if (++lcpConfigureRounds > 10) {
                    failAuth("مذاکره LCP با سرور به نتیجه نرسید؛ " +
                        "سرور تنظیمات PPP را قبول نکرد"); return
                }
                for ((type, value) in nakOptions) {
                    if (type == 1 && value.size == 2) {
                        // Only a sane MRU: adopting 0 / 65535
                        // verbatim made every later request
                        // carry a nonsense MRU the peer then
                        // Nak'd again until the round cap.
                        val mru = u16At(value, 0)
                            .coerceIn(576, MRU)
                        lcpOptions = lcpOptions.map {
                            if ((it[0].toInt() and 0xff) == 1)
                                option(1, u16(mru)) else it
                        }.toMutableList()
                    }
                }
                sendLcpRequest()
            }
            4 -> { // Reject: drop those options, resend
                val rejectOptions = parseOptionsChecked(data)
                if (rejectOptions == null) {
                    log("LCP Reject with malformed options dropped")
                    return
                }
                if (++lcpConfigureRounds > 10) {
                    failAuth("مذاکره LCP با سرور به نتیجه نرسید؛ " +
                        "سرور تنظیمات PPP را قبول نکرد"); return
                }
                val rejectedTypes = rejectOptions.map { it.first }.toSet()
                lcpOptions = lcpOptions.filter {
                    (it[0].toInt() and 0xff) !in rejectedTypes
                }.toMutableList()
                sendLcpRequest()
            }
            5 -> { // Terminate-Request
                sendControl(PROTO_LCP, 6, id, ByteArray(0))
                if (closeOnce.compareAndSet(false, true)) {
                    closed = true
                    notifyClosedOnce("سرور نشست PPP را قطع کرد")
                }
            }
            9 -> sendControl(PROTO_LCP, 10, id, u32(magic)) // Echo-Reply
            8 -> { // Protocol-Reject: if CCP rejected, proceed without MPPE
                // Only honour it when we actually sent a CCP
                // request after authentication. An unsolicited
                // pre-auth reject used to permanently disable
                // MPPE (silent plaintext downgrade).
                if (data.size >= 2 && u16At(data, 0) == PROTO_CCP &&
                    !ccpDone && ccpRequestSent && authSatisfied()) {
                    log("WARNING: CCP protocol-rejected by peer; " +
                        "PPP traffic will be PLAINTEXT inside " +
                        "the tunnel")
                    ccpDone = true
                    ccpSendSettled = true
                    pending.remove("ccp")
                    maybeStartIpcp()
                }
            }
        }
    }

    /** Candidate terms from a peer Configure-Request. Nothing
     *  here is applied to session state until the request is
     *  actually Acked (see handleLcp). */
    private class PeerLcpEval(
        val nak: ByteArray,
        val reject: ByteArray,
        val peerMru: Int?,
        val authProtocol: Int?,
        val authAlgorithm: Int,
        val malformed: Boolean = false,
    )

    private fun evaluatePeerLcpOptions(data: ByteArray): PeerLcpEval {
        var nak = ByteArray(0)
        var reject = ByteArray(0)
        var candidateMru: Int? = null
        var candidateAuth: Int? = null
        var candidateAlgorithm = 0x81
        var authOptionSeen = false
        fun nakTowardMsChapV2() {
            // EAP / PAP-under-SSTP / CHAP-MD5-under-SSTP etc.:
            // Nak toward MS-CHAPv2. If the peer then drops auth
            // entirely instead of accepting CHAP, that is NOT a
            // no-auth server — the latch makes maybeStartAuth
            // fail honestly instead of building a zero-HLAK
            // session. The latch is a security state, set on
            // sight and cleared only by an Acked request that
            // carries an accepted auth protocol.
            unsupportedAuthSeen = true
            nak += option(3, u16(PROTO_CHAP) +
                byteArrayOf(0x81.toByte()))
        }
        val options = parseOptionsChecked(data)
            ?: return PeerLcpEval(ByteArray(0), ByteArray(0),
                null, null, 0x81, malformed = true)
        val seenTypes = mutableSetOf<Int>()
        for ((type, value) in options) {
            // Duplicate option type: which copy governs is
            // undefined (we applied the last, the peer may
            // honour the first — e.g. two auth options, PAP
            // then MS-CHAPv2). Reject the duplicates so the
            // peer resends exactly one of each.
            if (!seenTypes.add(type)) {
                reject += option(type, value)
                continue
            }
            when (type) {
                1 -> { // MRU
                    if (value.size != 2) {
                        reject += option(type, value)
                    } else {
                        val mru = u16At(value, 0)
                        if (mru in 576..16384) candidateMru = mru
                        else nak += option(1, u16(MRU))
                    }
                }
                3 -> { // Authentication-Protocol
                    authOptionSeen = true
                    val proto = if (value.size >= 2)
                        u16At(value, 0) else -1
                    when {
                        // Malformed auth option (truncated, or
                        // CHAP without its algorithm byte, or
                        // PAP with trailing garbage): Reject
                        // it, never Ack it. The old code Acked
                        // the request echoing the broken option
                        // and then waited for a challenge that
                        // could never be interpreted.
                        value.size < 2 ||
                            (proto == PROTO_CHAP &&
                                value.size != 3) ||
                            (proto == PROTO_PAP &&
                                value.size != 2) -> {
                            unsupportedAuthSeen = true
                            reject += option(type, value)
                        }
                        proto == PROTO_CHAP &&
                            (value[2].toInt() and 0xff) == 0x81 -> {
                            candidateAuth = PROTO_CHAP
                            candidateAlgorithm = 0x81
                        }
                        proto == PROTO_CHAP &&
                            (value[2].toInt() and 0xff) == 0x05 -> {
                            if (requireMsChapV2) nakTowardMsChapV2()
                            else {
                                candidateAuth = PROTO_CHAP
                                candidateAlgorithm = 0x05
                            }
                        }
                        proto == PROTO_PAP -> {
                            if (requireMsChapV2) nakTowardMsChapV2()
                            else candidateAuth = PROTO_PAP
                        }
                        else -> nakTowardMsChapV2()
                    }
                }
                5 -> when {
                    value.size != 4 ->
                        reject += option(type, value)
                    // Loopback detection (RFC 1661): peer
                    // magic == ours means our own request
                    // came back; Nak with a fresh magic.
                    value.contentEquals(u32(magic)) -> {
                        magic = random.nextInt()
                        nak += option(5, u32(magic))
                    }
                }
                7, 8 -> if (value.isNotEmpty())
                    reject += option(type, value)
                else -> reject += option(type, value)
            }
        }
        // Downgrade guard: once the peer required auth (Acked),
        // a renegotiation dropping the auth option must not be
        // Acked into a no-auth session — Nak it back toward
        // the auth protocol already in force.
        if (authRequiredByPeer == true && !authOptionSeen &&
            nak.isEmpty() && reject.isEmpty()) {
            log("LCP renegotiation dropping auth Nak'd")
            nak += option(3, u16(authProtocol ?: PROTO_CHAP) +
                if (authProtocol == PROTO_CHAP)
                    byteArrayOf(authAlgorithm.toByte())
                else ByteArray(0))
        }
        return PeerLcpEval(nak, reject, candidateMru,
            candidateAuth, candidateAlgorithm)
    }

    private fun maybeStartAuth() {
        if (!ourLcpAcked || !peerLcpAcked || authenticated) return
        // SSTP accepts MS-CHAPv2 only (crypto binding needs
        // its HLAK). PAP / CHAP-MD5 were already Nak'd in LCP
        // evaluation; no-auth reaches here directly. All
        // three fail with an explicit Persian reason instead
        // of a zero-HLAK session the server then aborts
        // opaquely. L2TP never sets requireMsChapV2.
        if (requireMsChapV2 &&
            !(authProtocol == PROTO_CHAP &&
                authAlgorithm == 0x81)) {
            failAuth("سرور SSTP احراز هویت MS-CHAPv2 نمی‌خواد " +
                "(PAP یا CHAP-MD5 یا بدون احراز هویت پیشنهاد " +
                "داد) و کاوه برای SSTP فقط MS-CHAPv2 قبول می‌کنه")
            return
        }
        when (authProtocol) {
            null -> { // no auth requested
                if (unsupportedAuthSeen) {
                    failAuth("سرور روش احراز هویتی می‌خواد که " +
                        "کاوه پشتیبانی نمی‌کنه (مثل EAP)")
                    return
                }
                authenticated = true
                if (authNotifiedOnce.compareAndSet(false, true))
                    onAuthenticated(ByteArray(32))
                maybeStartCcp()
            }
            PROTO_PAP -> {
                if (papRequestSent) return // tick() retransmits
                val user = username.toByteArray(Charsets.UTF_8)
                val pass = password.toByteArray(Charsets.UTF_8)
                if (user.size > 255 || pass.size > 255) {
                    failAuth("نام کاربری یا رمز PAP زیادی بلنده")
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
        if (u16At(p, 2) < 4) {
            log("PAP packet with bad length dropped")
            return
        }
        // Unsolicited PAP Ack/Nak (we never sent credentials, or
        // auth already settled) must not authenticate anyone.
        if (!papRequestSent || authenticated) {
            log("Unsolicited PAP message ignored")
            return
        }
        if ((p[1].toInt() and 0xff) != lastPapRequestId) {
            log("PAP reply with wrong ID ignored")
            return
        }
        when (p[0].toInt() and 0xff) {
            2 -> authSucceeded(null) // Ack
            3 -> failAuth("لاگین PAP رد شد؛ نام کاربری یا رمز درست نیست")
        }
    }

    private fun handleChap(p: ByteArray) {
        if (p.size < 4) return
        val code = p[0].toInt() and 0xff
        val id = p[1].toInt() and 0xff
        val declaredLen = u16At(p, 2)
        if (declaredLen < 4) {
            log("CHAP packet with length $declaredLen dropped")
            return
        }
        val len = minOf(declaredLen, p.size)
        // Challenge/Response carry a value-size byte at [4];
        // Success/Failure may be exactly 4 bytes (no message).
        if (code == 1 && len < 5) {
            log("short CHAP Challenge dropped")
            return
        }
        when (code) {
            1 -> { // Challenge
                val valueSize = p[4].toInt() and 0xff
                if (5 + valueSize > len) {
                    log("Truncated CHAP Challenge ignored")
                    return
                }
                val challenge = p.copyOfRange(5, 5 + valueSize)
                // Retransmitted challenge (our response was
                // lost): resend the IDENTICAL cached response
                // (same peer challenge), never a fresh one.
                // Exact id+challenge match only, and only
                // before authentication completed.
                val cached = cachedChapResponse
                if (!authenticated && cached != null &&
                    id == chapChallengeId &&
                    cachedChapChallenge?.contentEquals(challenge)
                        == true) {
                    sendControl(PROTO_CHAP, 2, id, cached)
                    return
                }
                // Only answer a challenge we negotiated: an
                // unsolicited MS-CHAPv2 challenge harvests a
                // crackable response. A legitimate challenge
                // that raced ahead of LCP is retransmitted by
                // the server, so dropping this one is safe.
                if (authProtocol != PROTO_CHAP || !peerLcpAcked ||
                    authenticated) {
                    log("Unsolicited CHAP Challenge ignored")
                    return
                }
                if (authAlgorithm == 0x81 && valueSize != 16) {
                    // RFC 2759 authenticator challenge is
                    // exactly 16 octets; hashing a longer
                    // value whole produces an NT response the
                    // server (hashing its 16) always rejects.
                    log("MS-CHAPv2 challenge with size " +
                        "$valueSize ignored")
                    return
                }
                // Cap distinct challenges: unlimited fresh
                // challenges harvest crackable responses.
                if (++distinctChapChallenges > 3) {
                    failAuth("سرور بارها چالش ورود فرستاد؛" +
                        " اتصال متوقف شد")
                    return
                }
                authChallenge = challenge
                chapChallengeId = id
                cachedChapChallenge = challenge.copyOf()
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
                    cachedChapResponse = payload.copyOf()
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
                    cachedChapResponse = payload.copyOf()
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
                if (id != chapChallengeId) {
                    log("CHAP Success with wrong ID ignored")
                    return
                }
                if (authAlgorithm == 0x81) {
                    val msg = String(p, 4, len - 4, Charsets.UTF_8)
                    val sValue = Regex("S=([0-9A-Fa-f]{40})(?![0-9A-Fa-f])")
                        .find(msg)?.groupValues?.get(1)
                    val peer = peerChallenge; val auth = authChallenge
                    val nt = ntResponse
                    // S= verification is mandatory: accepting a
                    // bare Success lets a MITM fake the server.
                    if (sValue == null || peer == null ||
                        auth == null || nt == null) {
                        failAuth("احراز هویت MS-CHAPv2 کامل " +
                            "نشد؛ پاسخ تأیید سرور نیومد")
                        return
                    }
                    val expected = MsChapV2.authenticatorResponse(
                        password, nt, peer, auth, username)
                    if (!expected.equals(sValue, ignoreCase = true)) {
                        failAuth("پاسخ تأیید سرور در احراز " +
                            "هویت MS-CHAPv2 درست نبود؛ اتصال " +
                            "قطع شد")
                        return
                    }
                    val keys = nt?.let { MppeKeys(password, it) }
                    mppeKeys = keys
                    authSucceeded(keys?.hlak())
                } else authSucceeded(null)
            }
            4 -> if (chapResponseSent && !authenticated &&
                    id == chapChallengeId)
                failAuth("لاگین CHAP رد شد؛ نام کاربری یا رمز درست نیست")
                else log("Unsolicited CHAP Failure ignored")
        }
    }

    private fun authSucceeded(hlak: ByteArray?) {
        if (authenticated || closed) return
        authenticated = true
        log("PPP authentication succeeded")
        // onAuthenticated exactly once (SSTP sends Call
        // Connected from it; a duplicate would desync the
        // control channel).
        if (authNotifiedOnce.compareAndSet(false, true))
            onAuthenticated(hlak ?: ByteArray(32))
        maybeStartCcp()
    }

    private fun failAuth(reason: String) {
        log(reason)
        if (closeOnce.compareAndSet(false, true)) {
            closed = true
            notifyClosedOnce(reason)
        }
    }

    // ---------- CCP / MPPE ----------
    private fun maybeStartCcp() {
        if (!authenticated || ccpDone) return
        if (!wantMppe || mppeKeys == null) {
            ccpDone = true
            maybeStartIpcp()
            return
        }
        // MPPE option 18: stateless (H) + 128-bit (S) = 0x01000040.
        // This request governs our SEND direction only.
        val bits = byteArrayOf(0x01, 0, 0, 0x40)
        ccpRequestSent = true
        ccpRequestSentMs = System.currentTimeMillis()
        log("CCP Configure-Request sent (MPPE-128 stateless)")
        sendControl(PROTO_CCP, 1, nextId(), option(18, bits))
    }

    /** Parse an MPPE option value into (keyBits, stateless),
     *  or null when it carries no usable strength bit. */
    private fun parseMppeOption(value: ByteArray):
            Pair<Int, Boolean>? {
        if (value.size != 4) return null
        // RFC 3078 supported-bits: H (stateless) is the only
        // bit allowed in the first three octets; the last
        // octet carries exactly ONE of M(0x80)=56 / S(0x40)
        // =128 / L(0x20)=40. The D bit (0x10, obsolete,
        // SHOULD NOT be accepted), the C bit (0x01, MPPC
        // compression — accepting it would desync, we do not
        // compress) and every reserved bit must be zero, and
        // two strength bits at once is ambiguous (we picked
        // the strongest, the peer may run the weakest).
        if (value[0].toInt() and 0xfe != 0 ||
            value[1].toInt() != 0 || value[2].toInt() != 0)
            return null
        val strength = value[3].toInt() and 0xe0
        if (value[3].toInt() and 0x1f != 0) return null
        val keyBits = when (strength) {
            0x40 -> 128
            0x80 -> 56
            0x20 -> 40
            else -> return null
        }
        // Stateless (H bit) and stateful are both implemented
        // in MppeDirection (stateful rekeys every 256
        // packets), so either is acceptable per direction.
        return keyBits to (value[0].toInt() and 0x01 != 0)
    }

    private fun handleCcp(p: ByteArray) {
        if (p.size < 4) return
        if (!authSatisfied()) {
            log("CCP before authentication dropped")
            return
        }
        val code = p[0].toInt() and 0xff
        val id = p[1].toInt() and 0xff
        val declaredLen = u16At(p, 2)
        if (declaredLen < 4) {
            log("CCP packet with length $declaredLen dropped")
            return
        }
        val len = minOf(declaredLen, p.size)
        val data = p.copyOfRange(4, len)
        if (code in 2..4 && id != lastCcpRequestId) {
            log("CCP reply with wrong ID ignored")
            return
        }
        // Late Ack/Nak/Reject guard: once our CCP request is
        // Acked (or CCP settled without MPPE), a delayed or
        // retransmitted reply must not reprogram/null the
        // send direction or restart negotiation.
        if (code in 2..4 && ccpSendSettled) {
            log("late CCP reply after settlement ignored")
            return
        }
        when (code) {
            1 -> { // peer Configure-Request: governs RECEIVE
                log("peer CCP Configure-Request received " +
                    "(wantMppe=$wantMppe)")
                if (!wantMppe) {
                    log("peer CCP rejected (MPPE off)")
                    // L2TP: IPsec already encrypts; we never
                    // send MPPE. Acking the peer's CCP would
                    // make it expect MPPE from us while we
                    // send plaintext IP it then drops
                    // ("connected, no internet"). Reject the
                    // whole request: peer continues plaintext
                    // or closes honestly.
                    sendControl(PROTO_CCP, 4, id, data)
                    return
                }
                val requestOptions = parseOptionsChecked(data)
                if (requestOptions == null) {
                    log("CCP Configure-Request with malformed " +
                        "options dropped")
                    return
                }
                var reject = ByteArray(0)
                var nak: ByteArray? = null
                var mppeOption: ByteArray? = null
                for ((type, value) in requestOptions) {
                    when {
                        type == 18 && mppeOption == null ->
                            mppeOption = value
                        // Unknown (or duplicate) CCP option:
                        // Configure-Reject exactly those, per
                        // RFC 1962. The old code Rejected the
                        // whole request AND settled for
                        // plaintext, so one extra option from
                        // the peer silently killed MPPE.
                        else -> reject += option(type, value)
                    }
                }
                val parsed = mppeOption?.let { parseMppeOption(it) }
                if (mppeOption != null && parsed == null) {
                    // MPPE option with no usable strength:
                    // Nak toward stateless 128-bit.
                    nak = option(18, byteArrayOf(0x01, 0, 0, 0x40))
                }
                when {
                    reject.isNotEmpty() ->
                        sendControl(PROTO_CCP, 4, id, reject)
                    nak != null ->
                        sendControl(PROTO_CCP, 3, id, nak)
                    parsed != null && mppeKeys != null -> {
                        val (keyBits, stateless) = parsed
                        if (peerCcpAcked) {
                            // Retransmit of the settled request:
                            // re-Ack identical terms only. A
                            // different proposal mid-session
                            // would desync the receive key
                            // schedule; ignore it.
                            if (keyBits == mppeReceiveKeyBits &&
                                stateless == mppeReceiveStateless)
                                sendControl(PROTO_CCP, 2, id, data)
                            else log("CCP renegotiation with " +
                                "different MPPE terms ignored")
                            return
                        }
                        mppeReceiveKeyBits = keyBits
                        mppeReceiveStateless = stateless
                        if (keyBits < 128) log(
                            "WARNING: peer negotiated weak " +
                                "MPPE-$keyBits receive (downgrade " +
                                "from 128-bit); continuing")
                        sendControl(PROTO_CCP, 2, id, data)
                        peerCcpAcked = true
                        // Receive MPPE from now on. Set once:
                        // a repeated Configure-Request must
                        // not reset coherency/key schedule.
                        if (mppeReceive == null) mppeReceive =
                            MppeDirection(
                                mppeKeys!!.initialSessionKey(
                                    false, mppeReceiveKeyBits),
                                mppeReceiveKeyBits,
                                mppeReceiveStateless)
                        checkCcpDone()
                    }
                    else -> {
                        // No MPPE option (or no keys): peer
                        // does not want MPPE receive. Reject
                        // the request as-is; do not settle
                        // the whole CCP stage on its say-so
                        // while our own request is pending.
                        sendControl(PROTO_CCP, 4, id, data)
                    }
                }
            }
            2 -> { // our request Acked: we may send MPPE now.
                // Read the Acked options: they are the terms
                // the peer confirmed for our SEND direction.
                // An Ack carrying no valid MPPE option confirms
                // nothing: settling on the 128/stateless
                // defaults encrypted with terms the peer never
                // agreed to. Drop it; tick() retransmits our
                // CCP request and a well-formed Ack can land.
                val ackOptions = parseOptionsChecked(data)
                val acked = ackOptions
                    ?.filter { it.first == 18 }
                    ?.singleOrNull()
                    ?.let { parseMppeOption(it.second) }
                if (acked == null ||
                    ackOptions.any { it.first != 18 }) {
                    log("CCP Ack without a valid MPPE option " +
                        "ignored")
                    return
                }
                mppeSendKeyBits = acked.first
                mppeSendStateless = acked.second
                ourCcpAcked = true
                ccpSendSettled = true
                if (mppeKeys != null && mppeSend == null) {
                    mppeSend = MppeDirection(
                        mppeKeys!!.initialSessionKey(
                            true, mppeSendKeyBits),
                        mppeSendKeyBits, mppeSendStateless)
                }
                checkCcpDone()
            }
            3 -> { // Nak: adopt suggested SEND bits, resend.
                // Receive terms are untouched by this Nak.
                val nakOptions = parseOptionsChecked(data)
                if (nakOptions == null) {
                    log("CCP Nak with malformed options dropped")
                    return
                }
                if (++ccpConfigureRounds > 5) {
                    pending.remove("ccp")
                    ccpSendSettled = true
                    ccpDone = true; maybeStartIpcp(); return
                }
                for ((type, value) in nakOptions) {
                    if (type == 18) {
                        val parsed = parseMppeOption(value)
                        if (parsed != null) {
                            mppeSendStateless = parsed.second
                            mppeSendKeyBits = parsed.first
                            if (mppeSendKeyBits < 128) log(
                                "WARNING: peer Nak'd MPPE send " +
                                    "down to $mppeSendKeyBits-bit " +
                                    "(weak); continuing")
                            sendControl(PROTO_CCP, 1, nextId(),
                                option(18, value))
                            return
                        }
                    }
                }
                pending.remove("ccp")
                ccpSendSettled = true
                ccpDone = true; maybeStartIpcp()
            }
            4 -> { // Reject of OUR request: no MPPE send.
                // Receive direction, if already negotiated,
                // stays: nulling it would make every peer
                // MPPE packet undecryptable.
                log("WARNING: CCP/MPPE send rejected by peer; " +
                    "outgoing PPP traffic will be PLAINTEXT " +
                    "inside the tunnel")
                mppeSend = null
                pending.remove("ccp")
                ccpSendSettled = true
                ccpDone = true
                maybeStartIpcp()
            }
            5 -> { // Terminate-Request: Ack and settle CCP.
                // Ignoring it left MPPE state running against
                // a peer that had torn compression down —
                // every following packet desynced. Settle
                // for plaintext-inside-the-outer-tunnel (the
                // same end state as a CCP Reject), loudly.
                sendControl(PROTO_CCP, 6, id, ByteArray(0))
                log("WARNING: peer terminated CCP; MPPE off, " +
                    "PPP traffic will be PLAINTEXT inside " +
                    "the tunnel")
                mppeSend = null
                mppeReceive = null
                peerCcpAcked = false
                ourCcpAcked = false
                pending.remove("ccp")
                ccpSendSettled = true
                ccpDone = true
                maybeStartIpcp()
            }
            14 -> { // Reset-Request (RFC 3078 8.2): flush
                // our SEND direction — RC4 re-inits with
                // the current session key on the next
                // packet (A bit), count keeps advancing.
                // Resetting to initial key/count replayed
                // keystream and looped desync forever.
                mppeSend?.flushForReset()
                sendControl(PROTO_CCP, 15, id, data)
            }
            15 -> { // Reset-Ack: peer will flush its send
                // direction; our receive side resyncs on
                // the flushed packet itself. No reset.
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
        // Rejected DNS options are never re-offered, in any
        // later round (permanent flags, not just the retry
        // immediately after the Reject).
        if (!dns1Rejected)
            opts += option(129, ipBytes(dns1 ?: "0.0.0.0"))
        if (!dns2Rejected)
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
        val code = p[0].toInt() and 0xff
        val id = p[1].toInt() and 0xff
        val declaredLen = u16At(p, 2)
        if (declaredLen < 4) {
            log("IPCP packet with length $declaredLen dropped")
            return
        }
        if (!ccpDone) { // peer skipped CCP and went straight to IPCP
            ccpDone = true
            maybeStartIpcp()
        }
        val len = minOf(declaredLen, p.size)
        val data = p.copyOfRange(4, len)
        if (code in 2..4 && id != lastIpcpRequestId) {
            log("IPCP reply with wrong ID ignored")
            return
        }
        // Late Nak/Reject after our IPCP request was Acked
        // must not reassign the IP under a live TUN.
        if (code in 3..4 && ourIpcpAcked) {
            log("late IPCP Nak/Reject after Ack ignored")
            return
        }
        val options = parseOptionsChecked(data)
        if (options == null) {
            log("IPCP packet with malformed options dropped")
            return
        }
        when (code) {
            5 -> { // Terminate-Request: Ack, then close.
                // Ignoring it left a TUN up for an IPCP the
                // peer had already torn down.
                sendControl(PROTO_IPCP, 6, id, ByteArray(0))
                if (closeOnce.compareAndSet(false, true)) {
                    closed = true
                    notifyClosedOnce(
                        "سرور مرحله آی‌پی (IPCP) را قطع کرد؛ " +
                            "اتصال بسته شد")
                }
            }
            1 -> { // peer request: ack its IP, reject unknown options
                var reject = ByteArray(0)
                var candidateRemote: String? = null
                val seenTypes = mutableSetOf<Int>()
                for ((type, value) in options) {
                    // Duplicate option (two IPs, two DNS):
                    // Reject the extra copies instead of
                    // Acking a request whose meaning is
                    // ambiguous between the two sides.
                    if (!seenTypes.add(type)) {
                        reject += option(type, value)
                        continue
                    }
                    when (type) {
                        3 -> if (value.size == 4)
                            candidateRemote = ipString(value)
                            else reject += option(type, value)
                        129, 131 -> if (value.size != 4)
                            reject += option(type, value)
                        else -> reject += option(type, value)
                    }
                }
                if (reject.isNotEmpty()) sendControl(PROTO_IPCP, 4, id, reject)
                else if (candidateRemote == null ||
                    !isUnicastIpv4(candidateRemote)) {
                    // No usable IP, or a non-unicast one
                    // (broadcast/loopback/multicast as the
                    // peer address would poison TUN routes):
                    // Peer request without a usable IP:
                    // Nak asking it to choose one instead of
                    // Acking and leaving remoteIp=0.0.0.0.
                    sendControl(PROTO_IPCP, 3, id,
                        option(3, ipBytes("0.0.0.0")))
                } else {
                    // Apply only on Ack, like LCP terms.
                    candidateRemote?.let { remoteIp = it }
                    sendControl(PROTO_IPCP, 2, id, data)
                    peerIpcpAcked = true
                    checkIpConfig()
                }
            }
            2 -> { // Ack: READ the Acked options.
                if (ourIpcpAcked) return // duplicate Ack
                var ackedIp: String? = null
                for ((type, value) in options) {
                    if (value.size != 4) continue
                    when (type) {
                        3 -> ackedIp = ipString(value)
                        // DNS must be unicast: a broadcast/
                        // loopback/multicast "DNS server"
                        // assigned by Ack used to go straight
                        // into the TUN config.
                        129 -> if (!dns1Rejected)
                            dns1 = ipString(value)
                                .takeIf { isUnicastIpv4(it) }
                        131 -> if (!dns2Rejected)
                            dns2 = ipString(value)
                                .takeIf { isUnicastIpv4(it) }
                    }
                }
                if (ackedIp != null) {
                    // Adopt an Acked IP different from the
                    // one we requested only explicitly and
                    // only if it is a usable unicast
                    // address; a non-unicast Ack is a
                    // definitive failure, not a TUN config.
                    if (!isUnicastIpv4(ackedIp)) {
                        failAuth(if (ackedIp == "0.0.0.0")
                            "سرور به نشست PPP آی‌پی نداد " +
                                "(IPCP با 0.0.0.0 تأیید شد)"
                        else "سرور به نشست PPP آی‌پی " +
                            "نامعتبر داد ($ackedIp)")
                        return
                    }
                    if (ackedIp != localIp)
                        log("IPCP Ack IP $ackedIp differs " +
                            "from requested $localIp; adopting")
                    localIp = ackedIp
                }
                // An Ack confirming 0.0.0.0 (or no IP at all
                // while we still have none) is a definitive
                // failure NOW, not a hang until the outer
                // connect deadline: the peer has spoken and
                // assigned nothing.
                if (localIp == "0.0.0.0") {
                    failAuth("سرور به نشست PPP آی‌پی نداد " +
                        "(IPCP با 0.0.0.0 تأیید شد)")
                    return
                }
                ourIpcpAcked = true
                ourIpcpAckedMs = System.currentTimeMillis()
                checkIpConfig()
            }
            3 -> { // Nak: adopt assigned IP/DNS
                if (++ipcpConfigureRounds > 10) {
                    failAuth("سرور در مرحله آی‌پی (IPCP) به نتیجه " +
                        "نرسید؛ آی‌پی داده نشد"); return
                }
                for ((type, value) in options) {
                    if (value.size != 4) continue
                    when (type) {
                        // A Nak suggesting 0.0.0.0 assigns
                        // nothing; adopting it re-offers 0.0.0.0
                        // and loops until the round cap. Keep
                        // the previous value (same for DNS:
                        // 0.0.0.0 DNS in the next request is
                        // how we ASK, not an assignment).
                        3 -> ipString(value)
                            .takeIf { isUnicastIpv4(it) }
                            ?.let { localIp = it }
                        129 -> if (!dns1Rejected)
                            dns1 = ipString(value)
                                .takeIf { isUnicastIpv4(it) }
                        131 -> if (!dns2Rejected)
                            dns2 = ipString(value)
                                .takeIf { isUnicastIpv4(it) }
                    }
                }
                sendIpcpRequest()
            }
            4 -> { // Reject: drop DNS options if rejected, retry IP only
                if (++ipcpConfigureRounds > 10) {
                    failAuth("سرور در مرحله آی‌پی (IPCP) به نتیجه " +
                        "نرسید؛ آی‌پی داده نشد"); return
                }
                val rejected = options.map { it.first }.toSet()
                // Permanent for the session: later Nak rounds
                // must not re-offer rejected DNS options.
                if (129 in rejected) { dns1 = null; dns1Rejected = true }
                if (131 in rejected) { dns2 = null; dns2Rejected = true }
                if (3 in rejected) {
                    failAuth("سرور آی‌پی درخواستی را در " +
                        "مرحله IPCP رد کرد؛ آی‌پی داده نشد")
                    return
                }
                sendIpcpRequest()
            }
        }
    }

    private fun checkIpConfig() {
        if (ipConfig != null) return
        if (!authSatisfied()) return
        // BOTH directions must be acked: our request Acked
        // AND the peer's own IPCP request received and Acked
        // by us. Declaring IPCP up on our Ack alone built a
        // TUN while the peer had not finished its side (and
        // remoteIp was still 0.0.0.0); the peer retransmits
        // its request until we Ack it, so waiting is safe.
        if (ourIpcpAcked && peerIpcpAcked &&
            localIp != "0.0.0.0") {
            val cfg = PppIpConfig(
                localIp = localIp,
                remoteIp = remoteIp,
                dns1 = dns1?.takeIf { it != "0.0.0.0" },
                dns2 = dns2?.takeIf { it != "0.0.0.0" },
                // TUN MTU is our advertised MRU so inbound
                // packets the peer legitimately sends (up
                // to MRU) always fit the TUN. Outbound
                // packets larger than the peer's MRU are
                // IPv4-fragmented in sendIpPacket instead
                // of dying on a shrunken TUN.
                mtu = minOf(MRU, peerMru.coerceIn(576, MRU)),
            )
            ipConfig = cfg
            log("IPCP up: local=${cfg.localIp} remote=${cfg.remoteIp} " +
                "dns=${cfg.dns1},${cfg.dns2}")
            onIpConfig(cfg)
        }
    }

    // ---------- helpers ----------
    private fun nextId(): Int { nextId = (nextId + 1) and 0xff; return nextId }

    private fun sendControl(proto: Int, code: Int, id: Int,
                            rawData: ByteArray) {
        // Cap emitted control data (Reject echoes of peer
        // options above all): an uncapped echo of a huge
        // peer frame wrapped the u16 PPP length and the
        // ESP/UDP length below it. Truncation at the cap
        // may cut an option; the peer drops a malformed
        // Reject, which beats a dead session.
        val data = if (rawData.size > MAX_CONTROL_DATA)
            rawData.copyOf(MAX_CONTROL_DATA) else rawData
        val len = 4 + data.size
        val frame = u16(proto) + byteArrayOf(code.toByte(), id.toByte()) +
            u16(len) + data
        // Configure/auth requests are retransmitted by tick()
        // until acked; everything else is fire-and-forget.
        val stage = when {
            proto == PROTO_LCP && code == 1 -> "lcp"
            proto == PROTO_PAP && code == 1 -> "pap"
            proto == PROTO_CCP && code == 1 -> "ccp"
            proto == PROTO_IPCP && code == 1 -> "ipcp"
            else -> null
        }
        if (stage != null) {
            // One pending slot PER STAGE (CCP and IPCP can be
            // outstanding at once), and the request ID is
            // remembered so only its own Ack/Nak/Reject is
            // honoured. Retransmission resends the frame
            // verbatim, ID included.
            pending[stage] = Pending(frame,
                System.currentTimeMillis())
            when (stage) {
                "lcp" -> lastLcpRequestId = id
                "pap" -> lastPapRequestId = id
                "ccp" -> lastCcpRequestId = id
                "ipcp" -> lastIpcpRequestId = id
            }
        }
        transport.sendPppFrame(frame)
    }

    private fun option(type: Int, value: ByteArray): ByteArray =
        byteArrayOf(type.toByte(), (value.size + 2).toByte()) + value

    /** Strict option parse: null when the option chain is
     *  malformed (truncated header, length < 2, length past
     *  the packet). A lenient parse silently stops at the
     *  bad option, and the handlers then Acked the
     *  Configure-Request echoing bytes neither side agreed
     *  on — a malformed request must be dropped, not Acked. */
    private fun parseOptionsChecked(
        data: ByteArray): List<Pair<Int, ByteArray>>? {
        val out = mutableListOf<Pair<Int, ByteArray>>()
        var i = 0
        while (i < data.size) {
            if (i + 2 > data.size) return null
            val type = data[i].toInt() and 0xff
            val len = data[i + 1].toInt() and 0xff
            if (len < 2 || i + len > data.size) return null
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
