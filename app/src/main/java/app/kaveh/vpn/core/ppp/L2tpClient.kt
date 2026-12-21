package app.kaveh.vpn.core.ppp

import java.math.BigInteger
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * L2TP/IPsec client in pure Kotlin: IKEv1 main mode with pre-shared
 * key (RFC 2409), NAT-T (RFC 3947), quick mode, ESP transport mode
 * (AES-CBC or 3DES-CBC + HMAC-SHA1-96), L2TP (RFC 2661) and the
 * shared PPP session. This is the only rootless way to do L2TP on
 * Android (kernel IPsec/PPP devices are not available to apps).
 *
 * NOT live-tested against a real L2TP/IPsec server yet; IKE/ESP/L2TP
 * logic is unit-tested against a fake server in JVM tests.
 */
class L2tpClient(
    private val host: String,
    private val username: String,
    private val password: String,
    private val psk: String,
    private val protect: (DatagramSocket) -> Unit = {},
    private val log: (String) -> Unit = {},
    private val onIpConfig: (PppIpConfig) -> Unit = {},
    private val onIpPacket: (ByteArray) -> Unit = {},
    private val onClosed: (String) -> Unit = {},
) {
    @Volatile var closed = false; private set
    @Volatile var bytesIn = 0L; private set
    @Volatile var bytesOut = 0L; private set
    lateinit var ppp: PppSession; private set

    private val random = SecureRandom()
    private var socket: DatagramSocket? = null
    private lateinit var serverAddr: InetAddress
    private var serverPort = 500
    private var floated = false // NAT-T: UDP 4500 encapsulation
    private lateinit var localAddr: InetAddress
    private var localPort = 500

    // IKE state
    private val ckyI = ByteArray(8).also { random.nextBytes(it) }
    private var ckyR = ByteArray(8)
    private var encrAlg = 7 // AES-CBC
    private var keyLenBits = 256
    private var hashAlg = 2 // SHA1
    private var dhGroup = 14
    private var skeyid = ByteArray(0)
    private var skeyidD = ByteArray(0)
    private var skeyidA = ByteArray(0)
    private var ikeKey = ByteArray(0)
    private var iv = ByteArray(16)
    private var phase1Iv = ByteArray(16)
    private var saBodyI = ByteArray(0)

    // ESP state
    private var espOutSpi = 0
    private var espInSpi = 0
    private var espOutKey = ByteArray(0)
    private var espOutAuthKey = ByteArray(0)
    private var espInKey = ByteArray(0)
    private var espInAuthKey = ByteArray(0)
    private var espTransform = 12 // AES
    private var espSeq = 0
    private var espInLastSeq = 0L
    private val sendLock = Any()

    // L2TP state
    private var ourTunnelId = 1 + random.nextInt(60000)
    private var peerTunnelId = 0
    private var ourSessionId = 1 + random.nextInt(60000)
    private var peerSessionId = 0
    private var l2tpNs = 0
    private var l2tpNr = 0

    fun connect(timeoutMs: Int = 30_000) {
        serverAddr = InetAddress.getByName(host)
        val sock = DatagramSocket()
        socket = sock
        protect(sock)
        sock.connect(serverAddr, 500)
        localAddr = sock.localAddress
        localPort = sock.localPort
        sock.soTimeout = 5_000
        val deadline = System.currentTimeMillis() + timeoutMs

        phase1(deadline)
        quickMode(deadline)
        l2tpControl(deadline)

        ppp = PppSession(
            transport = object : PppTransport {
                override fun sendPppFrame(frame: ByteArray) =
                    sendL2tpData(byteArrayOf(0xff.toByte(), 0x03) + frame)
            },
            username = username,
            password = password,
            wantMppe = true,
            log = log,
            onAuthenticated = { },
            onIpConfig = onIpConfig,
            onIpPacket = { pkt -> bytesIn += pkt.size; onIpPacket(pkt) },
            onClosed = { reason -> close(); onClosed(reason) },
        )
        ppp.start()
        sock.soTimeout = 1_000
        while (ppp.ipConfig == null && !closed) {
            if (System.currentTimeMillis() > deadline)
                throw IllegalStateException(
                    "L2TP/PPP negotiation timed out (auth or IPCP)")
            pumpOne()
        }
        sock.soTimeout = 20_000
    }

    fun runLoop() {
        var lastKeepalive = System.currentTimeMillis()
        try {
            while (!closed) {
                // pumpOne swallows socket timeouts, so keepalive
                // is checked here on a 10s pump cadence (the old
                // catch-based keepalive could never fire).
                pumpOne(10_000)
                if (floated && !closed &&
                    System.currentTimeMillis() - lastKeepalive >= 20_000) {
                    try { sendRaw(byteArrayOf(0xff.toByte())) }
                    catch (e: Exception) { }
                    lastKeepalive = System.currentTimeMillis()
                }
            }
        } catch (e: Exception) {
            if (!closed) {
                log("L2TP loop ended: ${e.message}")
                close()
                onClosed(e.message ?: "L2TP connection lost")
            }
        }
    }

    fun sendIpPacket(packet: ByteArray) {
        if (closed || !::ppp.isInitialized) return
        bytesOut += packet.size
        ppp.sendIpPacket(packet)
    }

    fun close() {
        if (closed) return
        closed = true
        try {
            // StopCCN (best effort)
            sendL2tpControl(4, listOf(avp(9, u16(ourTunnelId))))
        } catch (e: Exception) { }
        try { socket?.close() } catch (e: Exception) { }
    }

    // ================= IKE phase 1 =================
    private fun phase1(deadline: Long) {
        // Message 1: SA proposal + NAT-T vendor IDs
        val transforms = listOf(
            phase1Transform(1, 7, 256, 14),  // AES-256 group14
            phase1Transform(2, 7, 128, 14),  // AES-128 group14
            phase1Transform(3, 7, 256, 2),   // AES-256 group2
            phase1Transform(4, 5, 0, 2),     // 3DES group2
        )
        val proposal = byteArrayOf(1, 1, 0, transforms.size.toByte()) +
            chain(3, transforms)
        val saBody = u32(1) + u32(1) +
            payload(0, proposal) // proposal as nested payload
        saBodyI = saBody
        val vidNatT = hexToBytes("4a131c81070358455c5728f20e95452f")
        val vidNatTDraft = hexToBytes("cd60464335df21f87cfdb2fc68b6a448")
        val msg1 = ikeHeader(nextPayload = 1, exchange = 2, flags = 0,
            msgId = 0) +
            payload(13, saBody) +
            payload(13, vidNatT) +
            payload(0, vidNatTDraft)
        val resp2 = exchange(msg1, deadline, "IKE main mode msg1")
        parseHeader(resp2)
        val payloads2 = parsePayloads(resp2)
        val sa2 = payloads2.firstOrNull { it.type == 1 }
            ?: throw IllegalStateException("IKE: no SA in response " +
                "(server may not support L2TP/IPsec PSK)")
        parseChosenPhase1(sa2.body)
        log("IKE phase1 proposal chosen: encr=$encrAlg " +
            "keyLen=$keyLenBits group=$dhGroup")

        // DH
        val prime = dhPrime(dhGroup)
        val priv = BigInteger(256, random).mod(prime)
        val pub = BigInteger.valueOf(2).modPow(priv, prime)
        val pubBytes = pad(pub.toByteArray(), primeLen(dhGroup))
        val ni = ByteArray(32).also { random.nextBytes(it) }

        // Message 3: KE + Ni + NAT-D x2
        val natDRemote = natDHash(serverAddr, 500)
        val natDLocal = natDHash(localAddr, localPort)
        val msg3 = ikeHeader(nextPayload = 4, exchange = 2, flags = 0,
            msgId = 0) +
            payload(10, pubBytes) +
            payload(20, ni) +
            payload(20, natDRemote) +
            payload(0, natDLocal)
        val resp4 = exchange(msg3, deadline, "IKE main mode msg3")
        val payloads4 = parsePayloads(resp4)
        val keR = payloads4.firstOrNull { it.type == 4 }?.body
            ?: throw IllegalStateException("IKE: no KE in msg4")
        val nr = payloads4.firstOrNull { it.type == 10 }?.body
            ?: throw IllegalStateException("IKE: no nonce in msg4")
        val natDs = payloads4.filter { it.type == 20 }.map { it.body }

        // NAT detection: if server's NAT-D set doesn't contain the
        // hashes we expect, a NAT is in the path -> float to 4500.
        val expectLocal = natDHash(localAddr, localPort)
        val expectRemote = natDHash(serverAddr, 500)
        val natDetected = natDs.isNotEmpty() &&
            (natDs.none { it.contentEquals(expectLocal) } ||
                natDs.none { it.contentEquals(expectRemote) })
        if (natDetected) {
            floated = true
            serverPort = 4500
            socket!!.disconnect()
            socket!!.connect(serverAddr, 4500)
            log("NAT detected; floated to UDP 4500 (NAT-T)")
        }

        val shared = BigInteger(1, keR).modPow(priv, prime)
        val gxy = pad(shared.toByteArray(), primeLen(dhGroup))

        skeyid = prf(psk.toByteArray(Charsets.UTF_8), ni + nr)
        skeyidD = prf(skeyid, gxy + ckyI + ckyR + byteArrayOf(0))
        skeyidA = prf(skeyid, skeyidD + gxy + ckyI + ckyR + byteArrayOf(1))
        val skeyidE = prf(skeyid, skeyidA + gxy + ckyI + ckyR +
            byteArrayOf(2))
        ikeKey = expandKey(skeyidE, keyLenBits / 8)
        iv = hash(pubBytes + keR).copyOf(blockSize())

        // Message 5: IDii + HASH_I (encrypted)
        val idBody = byteArrayOf(1, 0, 0, 0) + localAddr.address
        val hashI = prf(skeyid, pubBytes + keR + ckyI + ckyR + saBodyI +
            idBody)
        val plain5 = payload(8, idBody) +
            payload(0, hashI)
        val msg5 = ikeHeader(nextPayload = 5, exchange = 2, flags = 1,
            msgId = 0) + encryptIke(plain5)
        val resp6 = exchange(msg5, deadline, "IKE main mode msg5")
        val plain6 = decryptIke(resp6)
        val payloads6 = parsePayloadChain(plain6, firstType(resp6))
        val idR = payloads6.firstOrNull { it.type == 5 }?.body
            ?: throw IllegalStateException(
                "IKE: no ID in msg6 (wrong pre-shared key?)")
        val hashR = payloads6.firstOrNull { it.type == 8 }?.body
            ?: throw IllegalStateException("IKE: no HASH_R in msg6")
        val expectedHashR = prf(skeyid, keR + pubBytes + ckyR + ckyI +
            saBodyI + idR)
        if (!hashR.contentEquals(expectedHashR)) {
            throw IllegalStateException(
                "IKE HASH_R mismatch (wrong pre-shared key?)")
        }
        phase1Iv = iv.copyOf()
        log("IKE phase 1 complete (PSK authenticated)")
    }

    private fun phase1Transform(num: Int, encr: Int, keyBits: Int,
                                group: Int): ByteArray {
        var attrs = attr(1, encr) + attr(2, 2) + attr(3, 1) +
            attr(4, group) + attr(11, 1) + attrVar(12, u32(86400))
        if (keyBits > 0) attrs += attr(14, keyBits)
        return byteArrayOf(num.toByte(), 1, 0, 0) + attrs
    }

    private fun parseChosenPhase1(saBody: ByteArray) {
        // SA body: DOI(4) Situation(4) Proposal payload...
        var off = 8
        if (saBody.size < off + 4) return
        val propLen = u16At(saBody, off + 2)
        val propBody = saBody.copyOfRange(off + 4,
            minOf(off + propLen, saBody.size))
        // Proposal body: num, proto, spiSize, numTransforms, [SPI], transforms
        var tOff = 4 + (propBody.getOrNull(2)?.toInt()?.and(0xff) ?: 0)
        while (tOff + 4 <= propBody.size) {
            val tLen = u16At(propBody, tOff + 2)
            if (tLen < 8 || tOff + tLen > propBody.size) break
            val tBody = propBody.copyOfRange(tOff + 4, tOff + tLen)
            // Transform body: num, id, reserved(2), attrs
            var aOff = 4
            while (aOff + 4 <= tBody.size) {
                val typeRaw = u16At(tBody, aOff)
                val type = typeRaw and 0x7fff
                if (typeRaw and 0x8000 != 0) {
                    val value = u16At(tBody, aOff + 2)
                    when (type) {
                        1 -> encrAlg = value
                        2 -> hashAlg = value
                        4 -> dhGroup = value
                        14 -> keyLenBits = value
                    }
                    aOff += 4
                } else {
                    val len = u16At(tBody, aOff + 2)
                    aOff += 4 + len
                }
            }
            tOff += tLen
        }
        if (encrAlg == 5) keyLenBits = 192 // 3DES
        if (encrAlg == 7 && keyLenBits == 0) keyLenBits = 128
    }

    // ================= Quick mode =================
    private fun quickMode(deadline: Long) {
        espInSpi = random.nextInt()
        val msgId = random.nextInt()
        val ni = ByteArray(32).also { random.nextBytes(it) }
        val encapMode = if (floated) 4 else 2 // UDP-transport / transport
        val transforms = listOf(
            espTransform(1, 12, 256, encapMode), // AES-256
            espTransform(2, 3, 0, encapMode),    // 3DES
        )
        val proposalBody = byteArrayOf(1, 3, 4, transforms.size.toByte()) +
            u32(espInSpi) + chain(3, transforms)
        val saBody = u32(1) + u32(1) + payload(0, proposalBody)
        val idCi = byteArrayOf(1, 17, 0x06, 0xa5.toByte()) +
            localAddr.address // proto UDP, port 1701
        val idCr = byteArrayOf(1, 17, 0x06, 0xa5.toByte()) +
            serverAddr.address
        val rest = payload(10, saBody) +
            payload(5, ni) +
            payload(5, idCi) +
            payload(0, idCr)
        val hash1 = prf(skeyidA, u32(msgId) + rest)
        val plain1 = payload(1, hash1) + rest
        iv = hash(phase1Iv + u32(msgId)).copyOf(blockSize())
        val msg1 = ikeHeader(nextPayload = 8, exchange = 32, flags = 1,
            msgId = msgId) + encryptIke(plain1)
        val resp2 = exchange(msg1, deadline, "IKE quick mode msg1")
        val plain2 = decryptIke(resp2)
        val payloads = parsePayloadChain(plain2, firstType(resp2))
        val sa2 = payloads.firstOrNull { it.type == 1 }
            ?: throw IllegalStateException("IKE quick mode: no SA")
        val nr = payloads.firstOrNull { it.type == 10 }?.body
            ?: throw IllegalStateException("IKE quick mode: no nonce")
        parseChosenEsp(sa2.body)
        log("ESP SA chosen: transform=$espTransform outSpi=$espOutSpi")

        // Verify HASH(2)
        val hash2 = payloads.firstOrNull { it.type == 8 }?.body
        val rest2 = plain2.copyOfRange(4 + (hash2?.size ?: 0), plain2.size)
        val expected2 = prf(skeyidA, u32(msgId) + ni + rest2)
        if (hash2 == null || !hash2.contentEquals(expected2)) {
            throw IllegalStateException("IKE quick mode HASH(2) mismatch")
        }

        // Message 3: HASH(3)
        val hash3 = prf(skeyidA, byteArrayOf(0) + u32(msgId) + ni + nr)
        val plain3 = payload(0, hash3)
        val msg3 = ikeHeader(nextPayload = 8, exchange = 32, flags = 1,
            msgId = msgId) + encryptIke(plain3)
        sendIke(msg3)

        // ESP key material per direction (SPI of that SA).
        val keyLen = if (espTransform == 12) 32 else 24
        val authLen = 20
        val outMat = keymat(espOutSpi, ni, nr, keyLen + authLen)
        val inMat = keymat(espInSpi, ni, nr, keyLen + authLen)
        espOutKey = outMat.copyOf(keyLen)
        espOutAuthKey = outMat.copyOfRange(keyLen, keyLen + authLen)
        espInKey = inMat.copyOf(keyLen)
        espInAuthKey = inMat.copyOfRange(keyLen, keyLen + authLen)
        log("IKE quick mode complete; ESP transport up")
    }

    private fun espTransform(num: Int, transformId: Int, keyBits: Int,
                             encapMode: Int): ByteArray {
        var attrs = attr(1, 1) + attrVar(2, u32(3600)) +
            attr(4, encapMode) + attr(5, 2) // auth HMAC-SHA1
        if (keyBits > 0) attrs += attr(6, keyBits)
        return byteArrayOf(num.toByte(), transformId.toByte(), 0, 0) +
            attrs
    }

    private fun parseChosenEsp(saBody: ByteArray) {
        var off = 8
        if (saBody.size < off + 4) return
        val propLen = u16At(saBody, off + 2)
        val propBody = saBody.copyOfRange(off + 4,
            minOf(off + propLen, saBody.size))
        val spiSize = propBody.getOrNull(2)?.toInt()?.and(0xff) ?: 0
        if (spiSize == 4 && propBody.size >= 8) {
            espOutSpi = u32At(propBody, 4)
        }
        var tOff = 4 + spiSize
        while (tOff + 4 <= propBody.size) {
            val tLen = u16At(propBody, tOff + 2)
            if (tLen < 8 || tOff + tLen > propBody.size) break
            espTransform = propBody[tOff + 5].toInt() and 0xff
            tOff += tLen
        }
    }

    private fun keymat(spi: Int, ni: ByteArray, nr: ByteArray,
                       len: Int): ByteArray {
        var out = prf(skeyidD, byteArrayOf(3) + u32(spi) + ni + nr)
        while (out.size < len) {
            out += prf(skeyidD, out.copyOfRange(out.size - 20, out.size) +
                byteArrayOf(3) + u32(spi) + ni + nr)
        }
        return out.copyOf(len)
    }

    // ================= ESP =================
    private fun espEncrypt(udpPayload: ByteArray): ByteArray {
        // Transport mode: encrypt UDP header + payload.
        val udpHeader = u16(1701) + u16(1701) +
            u16(udpPayload.size + 8) + u16(0)
        val plain = udpHeader + udpPayload
        val block = if (espTransform == 12) 16 else 8
        val padLen = (block - (plain.size + 2) % block) % block
        val padded = plain + ByteArray(padLen) { (it + 1).toByte() } +
            byteArrayOf(padLen.toByte(), 17)
        val espIv = ByteArray(block).also { random.nextBytes(it) }
        val cipher = Cipher.getInstance(
            if (espTransform == 12) "AES/CBC/NoPadding"
            else "DESede/CBC/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE,
            SecretKeySpec(espOutKey,
                if (espTransform == 12) "AES" else "DESede"),
            IvParameterSpec(espIv))
        val encrypted = cipher.doFinal(padded)
        espSeq++
        val header = u32(espOutSpi) + u32(espSeq) + espIv
        val mac = Mac.getInstance("HmacSHA1")
        mac.init(SecretKeySpec(espOutAuthKey, "HmacSHA1"))
        val icv = mac.doFinal(header + encrypted).copyOf(12)
        return header + encrypted + icv
    }

    private fun espDecrypt(packet: ByteArray): ByteArray? {
        if (packet.size < 8 + 8 + 12) return null
        val spi = u32At(packet, 0)
        if (spi != espInSpi) return null
        // Anti-replay: sequence must strictly increase.
        val seq = u32At(packet, 4).toLong() and 0xffffffffL
        if (seq <= espInLastSeq) return null
        val block = if (espTransform == 12) 16 else 8
        val mac = Mac.getInstance("HmacSHA1")
        mac.init(SecretKeySpec(espInAuthKey, "HmacSHA1"))
        val expected = mac.doFinal(
            packet.copyOfRange(0, packet.size - 12)).copyOf(12)
        val actual = packet.copyOfRange(packet.size - 12, packet.size)
        if (!MessageDigest.isEqual(expected, actual)) {
            log("ESP ICV mismatch; dropping packet")
            return null
        }
        val espIv = packet.copyOfRange(8, 8 + block)
        val encrypted = packet.copyOfRange(8 + block, packet.size - 12)
        val cipher = Cipher.getInstance(
            if (espTransform == 12) "AES/CBC/NoPadding"
            else "DESede/CBC/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE,
            SecretKeySpec(espInKey,
                if (espTransform == 12) "AES" else "DESede"),
            IvParameterSpec(espIv))
        val plain = try { cipher.doFinal(encrypted) }
            catch (e: Exception) { return null }
        if (plain.size < 10) return null
        val padLen = plain[plain.size - 2].toInt() and 0xff
        val nextHeader = plain[plain.size - 1].toInt() and 0xff
        if (nextHeader != 17 || padLen + 2 > plain.size) return null
        val udp = plain.copyOfRange(0, plain.size - 2 - padLen)
        if (udp.size < 8) return null
        espInLastSeq = seq
        return udp.copyOfRange(8, udp.size) // L2TP packet
    }

    // ================= L2TP =================
    private fun l2tpControl(deadline: Long) {
        // SCCRQ
        var resp = l2tpExchange(1, listOf(
            avp(2, byteArrayOf(1, 0)),              // protocol version
            avp(3, u32(3)),                          // framing caps
            avp(7, "Kaveh".toByteArray()),           // host name
            avp(8, "Kaveh".toByteArray()),           // vendor
            avp(9, u16(ourTunnelId)),                // assigned tunnel id
            avp(10, u16(8)),                         // receive window
        ), deadline, expectMsg = 2)
        peerTunnelId = avpU16(resp, 9)
            ?: throw IllegalStateException("L2TP: no tunnel id in SCCRP")
        log("L2TP tunnel up: peer tunnel $peerTunnelId")
        sendL2tpControl(3, emptyList()) // SCCCN
        // ICRQ
        resp = l2tpExchange(10, listOf(
            avp(14, u16(ourSessionId)),
            avp(15, u32(1)),
        ), deadline, expectMsg = 11)
        peerSessionId = avpU16(resp, 14)
            ?: throw IllegalStateException("L2TP: no session id in ICRP")
        sendL2tpControl(12, listOf(avp(24, u32(100_000_000)))) // ICCN
        log("L2TP session up: peer session $peerSessionId")
    }

    private fun l2tpExchange(msgType: Int, avps: List<ByteArray>,
                             deadline: Long,
                             expectMsg: Int): List<Pair<Int, ByteArray>> {
        var attempts = 0
        while (System.currentTimeMillis() < deadline) {
            sendL2tpControl(msgType, avps)
            attempts++
            val waitUntil = System.currentTimeMillis() + 2_000
            while (System.currentTimeMillis() < waitUntil) {
                val pkt = receiveEsp(500) ?: continue
                val parsed = parseL2tp(pkt) ?: continue
                if (!parsed.control) continue
                l2tpNr = (parsed.ns + 1) and 0xffff
                val type = avpU16(parsed.avps, 0)
                if (type == expectMsg) {
                    sendL2tpAck()
                    return parsed.avps
                }
                if (type == 4) throw IllegalStateException(
                    "L2TP tunnel refused by server (StopCCN)")
            }
            if (attempts >= 5) break
        }
        throw IllegalStateException(
            "L2TP control timeout waiting for message $expectMsg")
    }

    private data class L2tpPacket(
        val control: Boolean, val ns: Int,
        val avps: List<Pair<Int, ByteArray>>, val data: ByteArray,
    )

    private fun parseL2tp(pkt: ByteArray): L2tpPacket? {
        if (pkt.size < 6) return null
        val flags = u16At(pkt, 0)
        val control = flags and 0x8000 != 0
        val hasLength = flags and 0x4000 != 0
        val hasSeq = flags and 0x0800 != 0
        var off = 2
        if (hasLength) off += 2
        off += 4 // tunnel + session
        if (off > pkt.size) return null
        var ns = 0
        if (hasSeq) {
            if (pkt.size < off + 4) return null
            ns = u16At(pkt, off)
            off += 4
        }
        if (!control) {
            return L2tpPacket(false, ns, emptyList(),
                pkt.copyOfRange(off, pkt.size))
        }
        val avps = mutableListOf<Pair<Int, ByteArray>>()
        while (off + 6 <= pkt.size) {
            val len = u16At(pkt, off) and 0x03ff
            if (len < 6 || off + len > pkt.size) break
            val type = u16At(pkt, off + 4)
            avps += type to pkt.copyOfRange(off + 6, off + len)
            off += len
        }
        return L2tpPacket(true, ns, avps, ByteArray(0))
    }

    private fun sendL2tpControl(msgType: Int, avps: List<ByteArray>) {
        val body = avp(0, u16(msgType)) +
            avps.fold(ByteArray(0)) { a, b -> a + b }
        val total = 12 + body.size
        val pkt = u16(0xc802) + u16(total) + u16(peerTunnelId) +
            u16(peerSessionId) + u16(l2tpNs) + u16(l2tpNr) + body
        l2tpNs = (l2tpNs + 1) and 0xffff
        sendEsp(pkt)
    }

    private fun sendL2tpAck() {
        val pkt = u16(0xc802) + u16(12) + u16(peerTunnelId) +
            u16(peerSessionId) + u16(l2tpNs) + u16(l2tpNr)
        sendEsp(pkt)
    }

    private fun sendL2tpData(pppFrame: ByteArray) {
        val pkt = u16(0x0002) + u16(peerTunnelId) +
            u16(peerSessionId) + pppFrame
        sendEsp(pkt)
    }

    private fun avp(type: Int, value: ByteArray): ByteArray {
        val len = 6 + value.size
        val mandatory = if (type in listOf(0, 2, 9, 14)) 0x8000 else 0
        return u16(mandatory or len) + u16(0) + u16(type) + value
    }

    private fun avpValue(avps: List<Pair<Int, ByteArray>>,
                         type: Int): ByteArray? =
        avps.firstOrNull { it.first == type }?.second

    private fun avpU16(avps: List<Pair<Int, ByteArray>>,
                       type: Int): Int? =
        avpValue(avps, type)?.takeIf { it.size >= 2 }
            ?.let { u16At(it, 0) }

    // ================= packet pump =================
    private fun pumpOne(timeoutMs: Int = 20_000) {
        val pkt = receiveEsp(timeoutMs) ?: return
        val parsed = parseL2tp(pkt) ?: return
        if (parsed.control) {
            l2tpNr = (parsed.ns + 1) and 0xffff
            val type = avpU16(parsed.avps, 0)
            if (type == 4 || type == 14) { // StopCCN / CDN
                close()
                onClosed("L2TP disconnected by server")
            } else if (parsed.avps.isNotEmpty()) {
                sendL2tpAck()
            }
        } else {
            ppp.onFrame(parsed.data)
        }
    }

    private fun sendEsp(l2tpPacket: ByteArray) {
        synchronized(sendLock) {
            sendRaw(espEncrypt(l2tpPacket))
        }
    }

    private fun sendRaw(data: ByteArray) {
        val sock = socket ?: return
        sock.send(DatagramPacket(data, data.size, serverAddr, serverPort))
    }

    private fun sendIke(msg: ByteArray) {
        // Patch total length into the ISAKMP header.
        val len = msg.size
        msg[24] = (len shr 24).toByte(); msg[25] = (len shr 16).toByte()
        msg[26] = (len shr 8).toByte(); msg[27] = len.toByte()
        if (floated) sendRaw(ByteArray(4) + msg) else sendRaw(msg)
    }

    private fun receiveEsp(timeoutMs: Int): ByteArray? {
        val sock = socket ?: return null
        val oldTimeout = sock.soTimeout
        sock.soTimeout = timeoutMs
        try {
            val buf = ByteArray(65535)
            val pkt = DatagramPacket(buf, buf.size)
            sock.receive(pkt)
            val data = buf.copyOf(pkt.length)
            if (data.size == 1 && data[0] == 0xff.toByte()) return null
            // IKE packet (non-ESP marker or phase1 retransmit): ignore
            // during data phase except informational deletes.
            if (data.size >= 4 && data.copyOf(4).all { it == 0.toByte() }) {
                return null
            }
            return espDecrypt(data)
        } catch (e: java.net.SocketTimeoutException) {
            return null
        } finally {
            try { sock.soTimeout = oldTimeout }
            catch (e: Exception) { }
        }
    }

    /** Send IKE message, wait for response with retransmits. */
    private fun exchange(msg: ByteArray, deadline: Long,
                         what: String): ByteArray {
        var attempts = 0
        while (System.currentTimeMillis() < deadline) {
            sendIke(msg)
            attempts++
            val waitUntil = System.currentTimeMillis() + 3_000
            while (System.currentTimeMillis() < waitUntil) {
                val resp = receiveIke(500) ?: continue
                return resp
            }
            if (attempts >= 5) break
        }
        throw IllegalStateException(
            "$what: no response from server (UDP 500/4500 blocked, " +
                "or server is not L2TP/IPsec)")
    }

    private fun receiveIke(timeoutMs: Int): ByteArray? {
        val sock = socket ?: return null
        val oldTimeout = sock.soTimeout
        sock.soTimeout = timeoutMs
        try {
            val buf = ByteArray(65535)
            val pkt = DatagramPacket(buf, buf.size)
            sock.receive(pkt)
            var data = buf.copyOf(pkt.length)
            if (data.size == 1 && data[0] == 0xff.toByte()) return null
            if (data.size >= 4 &&
                data.copyOf(4).all { it == 0.toByte() }) {
                data = data.copyOfRange(4, data.size)
            }
            if (data.size < 28) return null
            // Must carry our initiator cookie.
            if (!data.copyOf(8).contentEquals(ckyI)) return null
            return data
        } catch (e: java.net.SocketTimeoutException) {
            return null
        } finally {
            try { sock.soTimeout = oldTimeout }
            catch (e: Exception) { }
        }
    }

    // ================= IKE helpers =================
    private data class IkePayload(val type: Int, val body: ByteArray)

    private fun ikeHeader(nextPayload: Int, exchange: Int, flags: Int,
                          msgId: Int): ByteArray =
        ckyI + ckyR + byteArrayOf(nextPayload.toByte(), 0x10,
            flags.toByte(), 0) + u32(msgId) + u32(0) // length patched later

    private fun parseHeader(msg: ByteArray) {
        if (msg.size >= 16) ckyR = msg.copyOfRange(8, 16)
    }

    private fun firstType(msg: ByteArray): Int =
        msg[16].toInt() and 0xff

    private fun parsePayloads(msg: ByteArray): List<IkePayload> =
        parsePayloadChain(msg.copyOfRange(28, msg.size), firstType(msg))

    private fun parsePayloadChain(data: ByteArray,
                                  first: Int): List<IkePayload> {
        val out = mutableListOf<IkePayload>()
        var type = first
        var off = 0
        while (type != 0 && off + 4 <= data.size) {
            val next = data[off].toInt() and 0xff
            val len = u16At(data, off + 2)
            if (len < 4 || off + len > data.size) break
            out += IkePayload(type, data.copyOfRange(off + 4, off + len))
            type = next
            off += len
        }
        return out
    }

    /** Build a generic payload; [nextType] is the type of the
     *  FOLLOWING payload in the chain (0 = last). */
    private fun payload(nextType: Int, body: ByteArray): ByteArray {
        val len = 4 + body.size
        return byteArrayOf(nextType.toByte(), 0) + u16(len) + body
    }

    /** Chain nested payloads (transforms) with correct next pointers. */
    private fun chain(type: Int, bodies: List<ByteArray>): ByteArray {
        var out = ByteArray(0)
        bodies.forEachIndexed { i, body ->
            out += payload(if (i == bodies.lastIndex) 0 else type, body)
        }
        return out
    }

    private fun encryptIke(plain: ByteArray): ByteArray {
        val block = blockSize()
        val padLen = (block - plain.size % block) % block
        val padded = plain + ByteArray(padLen)
        val cipher = ikeCipher(Cipher.ENCRYPT_MODE, iv)
        val encrypted = cipher.doFinal(padded)
        iv = encrypted.copyOfRange(encrypted.size - block, encrypted.size)
        return encrypted
    }

    private fun decryptIke(msg: ByteArray): ByteArray {
        val encrypted = msg.copyOfRange(28, msg.size)
        val block = blockSize()
        val cipher = ikeCipher(Cipher.DECRYPT_MODE, iv)
        val plain = cipher.doFinal(encrypted)
        iv = encrypted.copyOfRange(encrypted.size - block, encrypted.size)
        return plain
    }

    private fun ikeCipher(mode: Int, ivBytes: ByteArray): Cipher {
        val (alg, keyAlg) = if (encrAlg == 5)
            "DESede/CBC/NoPadding" to "DESede"
        else "AES/CBC/NoPadding" to "AES"
        val cipher = Cipher.getInstance(alg)
        cipher.init(mode, SecretKeySpec(ikeKey, keyAlg),
            IvParameterSpec(ivBytes.copyOf(blockSize())))
        return cipher
    }

    private fun blockSize() = if (encrAlg == 5) 8 else 16

    private fun expandKey(skeyidE: ByteArray, len: Int): ByteArray {
        if (len <= skeyidE.size) return skeyidE.copyOf(len)
        var out = prf(skeyidE, byteArrayOf(0))
        while (out.size < len) {
            out += prf(skeyidE, out.copyOfRange(out.size - 20, out.size))
        }
        return out.copyOf(len)
    }

    private fun prf(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA1")
        mac.init(SecretKeySpec(key, "HmacSHA1"))
        return mac.doFinal(data)
    }

    private fun hash(data: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-1").digest(data)

    private fun natDHash(addr: InetAddress, port: Int): ByteArray =
        hash(ckyI + ckyR + addr.address + u16(port))

    private fun dhPrime(group: Int): BigInteger = BigInteger(
        if (group == 14) DH14 else DH2, 16)

    private fun primeLen(group: Int) = if (group == 14) 256 else 128

    private fun pad(bytes: ByteArray, len: Int): ByteArray {
        val stripped = bytes.dropWhile { it == 0.toByte() }.toByteArray()
        return if (stripped.size >= len) stripped.copyOfRange(
            stripped.size - len, stripped.size)
        else ByteArray(len - stripped.size) + stripped
    }

    private fun attr(type: Int, value: Int): ByteArray =
        u16(0x8000 or type) + u16(value)

    private fun attrVar(type: Int, value: ByteArray): ByteArray =
        u16(type) + u16(value.size) + value

    private fun u16(v: Int) = byteArrayOf((v shr 8).toByte(), v.toByte())
    private fun u32(v: Int) = byteArrayOf(
        (v shr 24).toByte(), (v shr 16).toByte(), (v shr 8).toByte(),
        v.toByte())
    private fun u16At(b: ByteArray, off: Int) =
        ((b[off].toInt() and 0xff) shl 8) or (b[off + 1].toInt() and 0xff)
    private fun u32At(b: ByteArray, off: Int) =
        ((b[off].toInt() and 0xff) shl 24) or
            ((b[off + 1].toInt() and 0xff) shl 16) or
            ((b[off + 2].toInt() and 0xff) shl 8) or
            (b[off + 3].toInt() and 0xff)

    private fun hexToBytes(hex: String): ByteArray =
        ByteArray(hex.length / 2) {
            hex.substring(it * 2, it * 2 + 2).toInt(16).toByte()
        }

    companion object {
        // RFC 3526 group 14 (2048-bit MODP), exact prime
        private const val DH14 =
            "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74" +
            "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437" +
            "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
            "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05" +
            "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB" +
            "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
            "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718" +
            "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF"
        // RFC 2409 group 2 (1024-bit MODP), exact prime
        private const val DH2 =
            "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74" +
            "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437" +
            "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
            "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF"
    }
}
