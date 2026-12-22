package app.kaveh.vpn

import app.kaveh.vpn.core.HandshakeTester
import app.kaveh.vpn.core.Protocol
import app.kaveh.vpn.core.TestPlan
import app.kaveh.vpn.core.ppp.L2tpClient
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * L2TP/IPsec quick-mode regressions (2026-12-22, Saeid on A17:
 * PrivateVPN sk-bra ping 118ms alive, connect failed with the
 * generic "سرور L2TP جواب درستی نداد").
 *
 * Root cause: HASH(2) was verified over the decrypted QM2
 * plaintext INCLUDING CBC zero padding; the server hashes the
 * unpadded payloads (RFC 2409), so verification failed on every
 * real connect. These tests simulate a server QM2 exactly as
 * RFC 2409/3947 build it (HASH, SA, Nr, IDci, IDcr, NAT-OA x2,
 * zero-padded to the cipher block) and pin the fix.
 */
class L2tpQuickModeTest {

    private fun payload(next: Int, body: ByteArray): ByteArray {
        val len = 4 + body.size
        return byteArrayOf(next.toByte(), 0,
            (len shr 8).toByte(), len.toByte()) + body
    }

    private fun u32(v: Int) = byteArrayOf(
        (v shr 24).toByte(), (v shr 16).toByte(),
        (v shr 8).toByte(), v.toByte())

    private fun prf(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA1")
        mac.init(SecretKeySpec(key, "HmacSHA1"))
        return mac.doFinal(data)
    }

    /** Server QM2 plaintext, padded to [block] like CBC does. */
    private fun simulatedQm2(block: Int, withNatOa: Boolean):
            Triple<ByteArray, ByteArray, Int> {
        val skeyidA = ByteArray(20) { it.toByte() }
        val msgId = 0x11223344
        val ni = ByteArray(32) { 7 }
        val nr = ByteArray(32) { 9 }
        // SA: DOI=1, situation=1, proposal ESP spi + AES transform
        // Realistic chosen transform: life type/duration,
        // encap UDP-transport, auth HMAC-SHA1, key 256.
        val transform = byteArrayOf(1, 12, 0, 0) +
            byteArrayOf(0x80.toByte(), 1, 0, 1) +
            byteArrayOf(0, 2, 0, 4, 0, 0, 0x0e, 0x10) +
            byteArrayOf(0x80.toByte(), 4, 0, 4) +
            byteArrayOf(0x80.toByte(), 5, 0, 2) +
            byteArrayOf(0x80.toByte(), 6, 0x01, 0)
        val proposal = byteArrayOf(1, 3, 4, 1) +
            u32(0x0badf00d) + payload(0, transform)
        val saBody = u32(1) + u32(1) + payload(0, proposal)
        val idCi = byteArrayOf(1, 17, 0x06, 0xa5.toByte(),
            10, 0, 0, 2)
        val idCr = byteArrayOf(1, 17, 0x06, 0xa5.toByte(),
            1, 2, 3, 4)
        var rest = payload(10, saBody) + payload(5, nr) +
            payload(5, idCi)
        rest += if (withNatOa) {
            val oaI = byteArrayOf(1, 0, 0, 0, 10, 0, 0, 2)
            val oaR = byteArrayOf(1, 0, 0, 0, 1, 2, 3, 4)
            payload(21, idCr) + payload(21, oaI) + payload(0, oaR)
        } else payload(0, idCr)
        val hash2 = prf(skeyidA, u32(msgId) + ni + rest)
        val plain = payload(1, hash2) + rest
        val pad = (block - plain.size % block) % block
        assertTrue("test must exercise padding", pad > 0)
        return Triple(skeyidA, plain + ByteArray(pad), msgId)
    }

    @Test fun hash2VerifiesWithAesPaddingAndNatOa() {
        val (skeyidA, padded, msgId) = simulatedQm2(16, true)
        val ni = ByteArray(32) { 7 }
        assertTrue(L2tpClient.quickModeHash2Valid(
            skeyidA, msgId, ni, padded, firstType = 8))
    }

    @Test fun hash2VerifiesWith3desPaddingNoNatOa() {
        val (skeyidA, padded, msgId) = simulatedQm2(8, false)
        val ni = ByteArray(32) { 7 }
        assertTrue(L2tpClient.quickModeHash2Valid(
            skeyidA, msgId, ni, padded, firstType = 8))
    }

    @Test fun hash2RejectsTamperedAndWrongNi() {
        val (skeyidA, padded, msgId) = simulatedQm2(16, true)
        val ni = ByteArray(32) { 7 }
        val tampered = padded.copyOf()
        tampered[40] = (tampered[40].toInt() xor 1).toByte()
        assertFalse(L2tpClient.quickModeHash2Valid(
            skeyidA, msgId, ni, tampered, firstType = 8))
        assertFalse(L2tpClient.quickModeHash2Valid(
            skeyidA, msgId, ByteArray(32) { 8 }, padded,
            firstType = 8))
        assertFalse(L2tpClient.quickModeHash2Valid(
            skeyidA, msgId, ni, padded, firstType = 1))
    }

    @Test fun trimPaddingUsesPayloadChainLength() {
        val (_, padded, _) = simulatedQm2(16, true)
        val trimmed = L2tpClient.trimIkePadding(padded, 8)
        assertTrue(trimmed.size < padded.size)
        assertEquals(trimmed.size,
            L2tpClient.payloadChainLength(padded, 8))
        // Malformed chain: returned untouched, caller reports.
        val bad = byteArrayOf(0, 0, 0, 3) + ByteArray(12)
        assertEquals(null, L2tpClient.payloadChainLength(bad, 8))
        assertTrue(L2tpClient.trimIkePadding(bad, 8)
            .contentEquals(bad))
    }

    @Test fun qm1IdPayloadsChainNatOaWhenFloated() {
        val idCi = byteArrayOf(1, 17, 0x06, 0xa5.toByte(),
            10, 0, 0, 2)
        val idCr = byteArrayOf(1, 17, 0x06, 0xa5.toByte(),
            1, 2, 3, 4)
        val oaI = byteArrayOf(1, 0, 0, 0, 10, 0, 0, 2)
        val oaR = byteArrayOf(1, 0, 0, 0, 1, 2, 3, 4)
        // Walk the chain the way a server parser would.
        fun chainTypes(bytes: ByteArray, first: Int): List<Int> {
            val out = mutableListOf<Int>()
            var type = first
            var off = 0
            while (type != 0) {
                out += type
                val len = ((bytes[off + 2].toInt() and 0xff)
                    shl 8) or (bytes[off + 3].toInt() and 0xff)
                type = bytes[off].toInt() and 0xff
                off += len
            }
            assertEquals(bytes.size, off)
            return out
        }
        assertEquals(listOf(5, 5, 21, 21), chainTypes(
            L2tpClient.quickModeIdPayloads(idCi, idCr, oaI, oaR), 5))
        assertEquals(listOf(5, 5), chainTypes(
            L2tpClient.quickModeIdPayloads(idCi, idCr, null, null), 5))
    }

    @Test fun zlbAckDoesNotAdvanceNr() {
        // Real message Ns=0 -> Nr=1; ZLB with Ns=1 (next to send)
        // must keep Nr=1, not claim Ns=1 already received.
        assertEquals(1, L2tpClient.l2tpNrAfter(0, 0, false))
        assertEquals(1, L2tpClient.l2tpNrAfter(1, 1, true))
        assertEquals(2, L2tpClient.l2tpNrAfter(1, 1, false))
        assertEquals(0, L2tpClient.l2tpNrAfter(0xffff, 0xffff, false))
    }

    @Test fun quickModeRetransmitDetection() {
        val ckyI = ByteArray(8) { 3 }
        val ike = ByteArray(60)
        ckyI.copyInto(ike, 0)
        ike[16] = 8; ike[17] = 0x10; ike[18] = 32; ike[19] = 1
        u32(0x11223344).copyInto(ike, 20)
        assertTrue(L2tpClient.isQuickModeRetransmit(
            ike, 0x11223344, ckyI))
        assertFalse(L2tpClient.isQuickModeRetransmit(
            ike, 0x55667788, ckyI))
        ike[18] = 2 // main mode retransmit: not QM
        assertFalse(L2tpClient.isQuickModeRetransmit(
            ike, 0x11223344, ckyI))
        assertFalse(L2tpClient.isQuickModeRetransmit(
            ByteArray(10), 0x11223344, ckyI))
    }

    @Test fun msg1OffersLegacyTransformsNatTAndDpdVids() {
        val (pkt, _) = L2tpClient.buildMainModeMsg1(ByteArray(8) { 1 })
        // Walk top-level payloads: SA then 5 vendor IDs (4 NAT-T flavours + DPD).
        val types = mutableListOf<Int>()
        var type = pkt[16].toInt() and 0xff
        var off = 28
        while (type != 0) {
            types += type
            val len = ((pkt[off + 2].toInt() and 0xff) shl 8) or
                (pkt[off + 3].toInt() and 0xff)
            type = pkt[off].toInt() and 0xff
            off += len
        }
        assertEquals(listOf(1, 13, 13, 13, 13, 13), types)
        assertEquals(pkt.size, off)
        // 8 transforms in the proposal (byte: num,proto,spiSize,n)
        val saLen = ((pkt[30].toInt() and 0xff) shl 8) or
            (pkt[31].toInt() and 0xff)
        assertTrue(saLen > 100)
    }

    @Test fun hash2VerifiesWithSha256Prf() {
        // Same simulated QM2 but HASH(2) under HMAC-SHA256
        // (phase-1 hash alg 4): chosen hash must be honoured.
        val skeyidA = ByteArray(32) { it.toByte() }
        val msgId = 0x01020304
        val ni = ByteArray(32) { 7 }
        val nr = ByteArray(32) { 9 }
        val rest = payload(5, nr) +
            payload(0, byteArrayOf(1, 17, 6, 0xa5.toByte(),
                1, 2, 3, 4))
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(skeyidA, "HmacSHA256"))
        val hash2 = mac.doFinal(u32(msgId) + ni + rest)
        val plain = payload(1, hash2) + rest
        val pad = (16 - plain.size % 16) % 16
        assertTrue(pad > 0)
        assertTrue(L2tpClient.quickModeHash2Valid(
            skeyidA, msgId, ni, plain + ByteArray(pad),
            firstType = 8, hashAlg = 4))
        assertFalse(L2tpClient.quickModeHash2Valid(
            skeyidA, msgId, ni, plain + ByteArray(pad),
            firstType = 8, hashAlg = 2))
    }

    @Test fun fullConnectTestPolicy() {
        assertFalse(TestPlan.isFullConnect(Protocol.L2TP)) // ping = IKE gate, no login (Saeid)
        assertFalse(TestPlan.isFullConnect(Protocol.SSTP)) // ping = TLS gate, no login
        assertFalse(TestPlan.isFullConnect(Protocol.WIREGUARD))
        assertEquals(4, TestPlan.FULL_CONNECT_PARALLELISM)
        assertEquals(12_000, HandshakeTester
            .fullConnectTimeoutMs(1_500))
        assertEquals(20_000, HandshakeTester
            .fullConnectTimeoutMs(60_000))
        assertEquals("پینگ L2TP",
            HandshakeTester.testLabelFa(Protocol.L2TP))
        assertEquals("پینگ SSTP",
            HandshakeTester.testLabelFa(Protocol.SSTP))
    }

    @Test fun espSizeValidWithSha256Icv() {
        // AES + ICV16: min 8+16+16+16=56
        assertTrue(L2tpClient.isEspPacketSizeValid(56, 12, 16))
        assertFalse(L2tpClient.isEspPacketSizeValid(52, 12, 16))
        assertTrue(L2tpClient.isEspPacketSizeValid(52, 12, 12))
    }
}
