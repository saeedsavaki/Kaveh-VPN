package app.kaveh.vpn.update

import java.io.ByteArrayOutputStream
import java.io.File
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import java.util.Random
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Unit tests for the pure delta-update logic (DeltaUpdate.kt),
 * moved from ~/workspace/kaveh-yptun-selective/yptun-delta/test/
 * (standalone runner there; JUnit here). DeltaEncoder.kt next to
 * this file is a test-only copy of the release-side encoder --
 * it is NOT shipped in the APK.
 */
private fun check(name: String, cond: Boolean, extra: String = "") {
    assertTrue("$name  $extra", cond)
}

private fun hex(byte: Int) = "%02x".format(byte).repeat(32)

private fun manifestJson(
    versionCode: Long = 162,
    deltaFrom: Long = 152,
    deltaFromHash: String = hex(0xAA),
    deltaSize: Long = 3_000_000,
    fullSize: Long = 25_000_000,
    fullUrl: String = "https://github.com/saeedsavaki/Kaveh-VPN/releases/download/v0.3-beta/kaveh-arm64.apk",
    deltaUrl: String = "https://github.com/saeedsavaki/Kaveh-VPN/releases/download/v0.3-beta/kaveh-arm64-from152.kvdl",
    signer: String = hex(0xBB),
    pkg: String = "app.kaveh.vpn",
    expiresAt: Long = 1_802_592_000,
    variant: String = "arm64-v8a",
): String = """
{
  "schema": 1,
  "package": "$pkg",
  "versionCode": $versionCode,
  "versionName": "0.3-beta",
  "expiresAt": $expiresAt,
  "signerSha256": "$signer",
  "variants": {
    "$variant": {
      "full": {"url": "$fullUrl", "size": $fullSize, "sha256": "${hex(0xCC)}"},
      "deltas": [
        {"fromVersionCode": $deltaFrom, "fromSha256": "$deltaFromHash",
         "url": "$deltaUrl", "size": $deltaSize, "sha256": "${hex(0xDD)}"}
      ]
    }
  }
}
""".trimIndent()

private val installed = InstalledApp(
    packageName = "app.kaveh.vpn",
    versionCode = 152,
    variant = "arm64-v8a",
    apkSha256Hex = hex(0xAA),
    signerSha256Hex = hex(0xBB),
)

private fun decide(json: String, inst: InstalledApp = installed,
                   now: Long = 1_800_000_000L): UpdatePlan {
    val m = DeltaUpdateLogic.parseManifest(json.toByteArray())
        ?: return UpdatePlan.Reject(RejectReason.MALFORMED_MANIFEST, "parse")
    return DeltaUpdateLogic.decide(m, inst, now)
}

/** Synthetic APK-like ZIP: big "native lib" + "geo" entries that
 *  stay identical, small "dex" entry that changes, plus padding
 *  shift so entry offsets move between versions. */
private fun fakeApk(dexSeed: Int, extraPad: Int): ByteArray {
    val rnd = Random(42)
    val lib = ByteArray(2_000_000).also { rnd.nextBytes(it) }
    val geo = ByteArray(800_000).also { rnd.nextBytes(it) }
    val dexRnd = Random(dexSeed.toLong())
    val dex = ByteArray(300_000).also { dexRnd.nextBytes(it) }
    val out = ByteArrayOutputStream()
    ZipOutputStream(out).use { zip ->
        fun entry(name: String, data: ByteArray) {
            zip.putNextEntry(ZipEntry(name)); zip.write(data); zip.closeEntry()
        }
        entry("lib/arm64-v8a/libgojni.so", lib)
        entry("assets/geoip.dat", geo)
        if (extraPad > 0) entry("assets/pad.bin", ByteArray(extraPad) { 7 })
        entry("classes.dex", dex)
        entry("AndroidManifest.xml", ByteArray(5_000) { 3 })
    }
    return out.toByteArray()
}

class DeltaUpdateTest {
    @Test fun deltaUpdateLogic() {
    // ---- manifest signature ----
    val kpg = KeyPairGenerator.getInstance("EC")
    kpg.initialize(ECGenParameterSpec("secp256r1"))
    val kp = kpg.generateKeyPair()
    val pubB64 = Base64.getEncoder().encodeToString(kp.public.encoded)
    fun sign(bytes: ByteArray): String {
        val s = Signature.getInstance("SHA256withECDSA")
        s.initSign(kp.private); s.update(bytes)
        return Base64.getEncoder().encodeToString(s.sign())
    }
    val goodJson = manifestJson().toByteArray()
    val goodSig = sign(goodJson)

    val plan = DeltaUpdateLogic.plan(
        goodJson, goodSig, pubB64, installed, 1_800_000_000L)
    check("signed manifest + matching delta -> UseDelta",
        plan is UpdatePlan.UseDelta, "$plan")

    val tampered = manifestJson(versionCode = 999).toByteArray()
    val tamperPlan = DeltaUpdateLogic.plan(
        tampered, goodSig, pubB64, installed, 1_800_000_000L)
    check("tampered manifest -> Reject(BAD_SIGNATURE)",
        tamperPlan is UpdatePlan.Reject &&
            tamperPlan.reason == RejectReason.BAD_SIGNATURE, "$tamperPlan")

    val otherKp = kpg.generateKeyPair()
    val wrongKeyPlan = DeltaUpdateLogic.plan(
        goodJson, goodSig,
        Base64.getEncoder().encodeToString(otherKp.public.encoded),
        installed, 1_800_000_000L)
    check("wrong pinned key -> Reject(BAD_SIGNATURE)",
        wrongKeyPlan is UpdatePlan.Reject &&
            wrongKeyPlan.reason == RejectReason.BAD_SIGNATURE)

    check("garbage signature -> verify false",
        !ManifestSignature.verify(goodJson, "!!!not-base64!!!", pubB64))

    // ---- decision logic ----
    check("delta from other version -> UseFull",
        decide(manifestJson(deltaFrom = 142)) is UpdatePlan.UseFull)
    check("delta from other APK hash -> UseFull",
        decide(manifestJson(deltaFromHash = hex(0x99))) is UpdatePlan.UseFull)
    check("delta too big (>=70% of full) -> UseFull",
        decide(manifestJson(deltaSize = 20_000_000)) is UpdatePlan.UseFull)
    check("same versionCode -> NoUpdate",
        decide(manifestJson(versionCode = 152)) is UpdatePlan.NoUpdate)
    check("older versionCode (rollback) -> NoUpdate",
        decide(manifestJson(versionCode = 100)) is UpdatePlan.NoUpdate)
    check("wrong package -> Reject",
        (decide(manifestJson(pkg = "evil.app")) as? UpdatePlan.Reject)
            ?.reason == RejectReason.WRONG_PACKAGE)
    check("expired manifest -> Reject",
        (decide(manifestJson(expiresAt = 1000)) as? UpdatePlan.Reject)
            ?.reason == RejectReason.EXPIRED)
    check("signer mismatch in manifest -> Reject",
        (decide(manifestJson(signer = hex(0xEE))) as? UpdatePlan.Reject)
            ?.reason == RejectReason.SIGNER_MISMATCH)
    check("http (not https) full URL -> Reject",
        (decide(manifestJson(
            fullUrl = "http://github.com/x.apk")) as? UpdatePlan.Reject)
            ?.reason == RejectReason.BAD_URL)
    check("non-allowlisted host -> Reject",
        (decide(manifestJson(
            fullUrl = "https://evil.example.com/x.apk")) as? UpdatePlan.Reject)
            ?.reason == RejectReason.BAD_URL)
    check("bad delta URL -> falls back to UseFull, not Reject",
        decide(manifestJson(
            deltaUrl = "https://evil.example.com/x.kvdl")) is UpdatePlan.UseFull)
    check("unknown variant, no universal -> Reject(NO_VARIANT)",
        (decide(manifestJson(variant = "armeabi-v7a")) as? UpdatePlan.Reject)
            ?.reason == RejectReason.NO_VARIANT)
    check("universal variant serves arm64 install -> plan ok",
        decide(manifestJson(variant = "universal")) is UpdatePlan.UseDelta)
    check("malformed JSON -> parse null",
        DeltaUpdateLogic.parseManifest("{oops".toByteArray()) == null)
    check("allowDelta=false -> UseFull", run {
        val m = DeltaUpdateLogic.parseManifest(goodJson)!!
        DeltaUpdateLogic.decide(m, installed, 1_800_000_000L,
            allowDelta = false) is UpdatePlan.UseFull
    })

    // ---- fallback ----
    val useDelta = plan as UpdatePlan.UseDelta
    val fallback = DeltaUpdateLogic.fallbackAfterDeltaFailure(useDelta)
    check("fallback after delta failure -> UseFull with same manifest",
        fallback.manifest == useDelta.manifest &&
            fallback.full == useDelta.fullFallback)

    // ---- hashing ----
    check("sha256 of empty input known value",
        Hashing.sha256Hex(ByteArray(0)) ==
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    check("hashesEqual case-insensitive",
        Hashing.hashesEqual(hex(0xAB), hex(0xAB).uppercase()))
    check("hashesEqual rejects malformed",
        !Hashing.hashesEqual("zz", hex(0xAB)))

    // ---- encoder + assembler roundtrip on synthetic APKs ----
    val oldApk = fakeApk(dexSeed = 1, extraPad = 0)
    val newApk = fakeApk(dexSeed = 2, extraPad = 13_579)
    val delta = DeltaEncoder.encode(oldApk, newApk)
    val rebuilt = assembleToBytes(oldApk, delta, Hashing.sha256Hex(newApk))
    check("roundtrip: assembled == new APK byte-for-byte",
        rebuilt != null && rebuilt.contentEquals(newApk))
    println("INFO  synthetic APK old=${oldApk.size} new=${newApk.size} " +
        "delta=${delta.size} ratio=${"%.1f".format(delta.size * 100.0 / newApk.size)}%")
    check("delta smaller than full on synthetic APK",
        delta.size < newApk.size / 2, "delta=${delta.size} full=${newApk.size}")

    val identical = DeltaEncoder.encode(oldApk, oldApk)
    check("identical files -> tiny delta, roundtrips",
        identical.size < 10_000 &&
            assembleToBytes(oldApk, identical,
                Hashing.sha256Hex(oldApk))?.contentEquals(oldApk) == true,
        "delta=${identical.size}")

    val smallOld = "hello kaveh".toByteArray()
    val smallNew = "hello kaveh v2, delta update!".toByteArray()
    check("tiny files roundtrip (no window match)",
        assembleToBytes(smallOld, DeltaEncoder.encode(smallOld, smallNew),
            Hashing.sha256Hex(smallNew))?.contentEquals(smallNew) == true)

    // ---- assembler rejection paths ----
    check("wrong expected target hash -> fail",
        assembleToBytes(oldApk, delta, hex(0x01)) == null)
    check("delta applied to wrong source -> fail",
        assembleToBytes(newApk, delta, Hashing.sha256Hex(newApk)) == null)
    val corrupted = delta.copyOf().also { it[it.size / 2] =
        (it[it.size / 2].toInt() xor 0xFF).toByte() }
    check("corrupted delta byte -> fail (hash gate)",
        assembleToBytes(oldApk, corrupted, Hashing.sha256Hex(newApk)) == null)
    check("truncated delta -> fail",
        assembleToBytes(oldApk, delta.copyOf(delta.size / 3),
            Hashing.sha256Hex(newApk)) == null)
    check("garbage delta -> fail",
        assembleToBytes(oldApk, ByteArray(100) { 9 },
            Hashing.sha256Hex(newApk)) == null)

    // Hand-crafted hostile delta: COPY far out of bounds.
    val hostile = run {
        val payload = ByteArrayOutputStream()
        fun uv(v: Long) {
            var x = v
            while (true) {
                val bits = (x and 0x7F).toInt(); x = x ushr 7
                if (x == 0L) { payload.write(bits); return }
                payload.write(bits or 0x80)
            }
        }
        uv(1_000_000) // targetSize
        payload.write(ByteArray(32) { 0xCC.toByte() }) // target hash
        // source hash = real old hash so we reach the op check
        val srcHash = Hashing.sha256Hex(oldApk)
        payload.write(srcHash.chunked(2).map { it.toInt(16).toByte() }
            .toByteArray())
        uv(1) // opCount
        payload.write(DeltaFormat.OP_COPY); uv(999_999_999); uv(1_000_000)
        val out = ByteArrayOutputStream()
        out.write(DeltaFormat.MAGIC); out.write(DeltaFormat.VERSION); out.write(0)
        out.write(payload.toByteArray())
        out.toByteArray()
    }
    check("hostile COPY out of bounds -> fail",
        assembleToBytes(oldApk, hostile, hex(0xCC)) == null)

    // ---- final install gate ----
    val tmp = File.createTempFile("kaveh-candidate", ".apk")
    try {
        tmp.writeBytes(newApk)
        val expected = Artifact(
            "https://github.com/x.apk", newApk.size.toLong(),
            Hashing.sha256Hex(newApk))
        check("candidate gate: right hash + right signer -> ready",
            DeltaUpdateLogic.candidateReadyToInstall(
                tmp, expected, hex(0xBB), installed))
        check("candidate gate: wrong signer -> NOT ready",
            !DeltaUpdateLogic.candidateReadyToInstall(
                tmp, expected, hex(0xEE), installed))
        tmp.writeBytes(oldApk)
        check("candidate gate: wrong APK bytes -> NOT ready",
            !DeltaUpdateLogic.candidateReadyToInstall(
                tmp, expected, hex(0xBB), installed))
    } finally {
        tmp.delete()
    }

    }
}
