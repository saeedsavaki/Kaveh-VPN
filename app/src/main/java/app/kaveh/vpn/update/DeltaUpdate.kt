package app.kaveh.vpn.update

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.io.RandomAccessFile
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import java.util.zip.InflaterInputStream

/**
 * Delta (patch) in-app update — pure decision/validation/assembly
 * logic. NO Android imports on purpose: everything here runs and
 * is unit-tested on a plain JVM; the Android layer only supplies
 * facts (installed versionCode / variant / APK hash / signer
 * hash), downloads bytes, and hands a *verified* APK to the
 * system installer UI. No silent-install path exists by design.
 *
 * Trust model (any layer failing = stop / fall back to full):
 *  1. Manifest carries a detached ECDSA P-256 signature verified
 *     against a public key pinned in the app, BEFORE its content
 *     is trusted.
 *  2. Manifest schema-validated: package, monotonic versionCode
 *     (anti-rollback), https + allow-listed host, SHA-256 format,
 *     size caps.
 *  3. Delta chosen only if built from the exact installed APK
 *     bytes (fromSha256 == hash of applicationInfo.sourceDir)
 *     and meaningfully smaller than full; else full APK.
 *  4. Downloaded artifact must match manifest size + SHA-256.
 *  5. Assembled APK must match manifest target size + SHA-256
 *     (byte-identical to release APK; v2/v3 signature untouched).
 *  6. Candidate signer-cert SHA-256 must equal installed signer
 *     (checked before the installer is even opened).
 *  7. Install = system installer UI, user confirms
 *     (REQUEST_INSTALL_PACKAGES + unknown-sources consent).
 */

data class Artifact(val url: String, val sizeBytes: Long, val sha256Hex: String)

data class DeltaArtifact(
    val fromVersionCode: Long,
    val fromSha256Hex: String,
    val artifact: Artifact,
)

data class VariantArtifacts(val full: Artifact, val deltas: List<DeltaArtifact>)

data class UpdateManifest(
    val schema: Int,
    val packageName: String,
    val versionCode: Long,
    val versionName: String,
    /** Epoch seconds after which manifest is ignored.
     *  Required and future: 0/missing is rejected (a
     *  signed manifest must not be replayable forever). */
    val expiresAtEpochSec: Long,
    /** Expected signer-cert SHA-256 hex, or "" if not pinned. */
    val signerSha256Hex: String,
    /** Keys: "arm64-v8a", "armeabi-v7a", "universal". */
    val variants: Map<String, VariantArtifacts>,
)

data class InstalledApp(
    val packageName: String,
    val versionCode: Long,
    /** "arm64-v8a" / "armeabi-v7a" / "universal" (Kaveh: versionCode % 10). */
    val variant: String,
    /** SHA-256 of installed base APK file (sourceDir), hex. */
    val apkSha256Hex: String,
    /** SHA-256 of installed signing certificate, hex. */
    val signerSha256Hex: String,
)

enum class RejectReason {
    BAD_SIGNATURE, MALFORMED_MANIFEST, WRONG_PACKAGE, EXPIRED,
    NO_VARIANT, BAD_URL, BAD_HASH, BAD_SIZE, SIGNER_MISMATCH,
}

sealed interface UpdatePlan {
    data object NoUpdate : UpdatePlan
    data class UseDelta(
        val manifest: UpdateManifest,
        val delta: DeltaArtifact,
        val fullFallback: Artifact,
    ) : UpdatePlan
    data class UseFull(
        val manifest: UpdateManifest,
        val full: Artifact,
    ) : UpdatePlan
    data class Reject(val reason: RejectReason, val detail: String) : UpdatePlan
}

object Hashing {
    fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).toHex()

    fun sha256Hex(input: InputStream): String {
        val md = MessageDigest.getInstance("SHA-256")
        val buf = ByteArray(64 * 1024)
        while (true) {
            val n = input.read(buf)
            if (n < 0) break
            if (n > 0) md.update(buf, 0, n)
        }
        return md.digest().toHex()
    }

    fun sha256Hex(file: File): String =
        file.inputStream().buffered().use { sha256Hex(it) }

    fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }

    fun isSha256Hex(s: String): Boolean =
        s.length == 64 && s.all {
            it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F'
        }

    fun hashesEqual(a: String, b: String): Boolean {
        if (!isSha256Hex(a) || !isSha256Hex(b)) return false
        return MessageDigest.isEqual(
            a.lowercase().toByteArray(Charsets.US_ASCII),
            b.lowercase().toByteArray(Charsets.US_ASCII),
        )
    }

    fun artifactMatches(file: File, expected: Artifact): Boolean =
        file.isFile && file.length() == expected.sizeBytes &&
            hashesEqual(sha256Hex(file), expected.sha256Hex)
}

object ManifestSignature {
    /**
     * Verify detached ECDSA P-256 signature over exact manifest
     * bytes. P-256 (not Ed25519: Android exposes Ed25519 only
     * from API 33; Kaveh minSdk is 26). Signature = DER, base64,
     * as from `openssl dgst -sha256 -sign key.pem`. Public key =
     * X.509 SubjectPublicKeyInfo DER, base64; pin it in the app.
     */
    fun verify(
        manifestBytes: ByteArray,
        signatureBase64: String,
        publicKeyDerBase64: String,
    ): Boolean = try {
        val keyBytes = Base64.getDecoder().decode(publicKeyDerBase64)
        val key = KeyFactory.getInstance("EC")
            .generatePublic(X509EncodedKeySpec(keyBytes))
        val sig = Signature.getInstance("SHA256withECDSA")
        sig.initVerify(key)
        sig.update(manifestBytes)
        sig.verify(Base64.getDecoder().decode(signatureBase64.trim()))
    } catch (e: Exception) {
        false
    }
}

object DeltaUpdateLogic {
    const val SUPPORTED_SCHEMA = 1
    const val MAX_APK_BYTES: Long = 512L * 1024 * 1024
    const val MAX_DELTA_BYTES: Long = 512L * 1024 * 1024
    /** Delta must be <= this fraction of full, else take full. */
    const val DEFAULT_MAX_DELTA_RATIO = 0.70
    const val MAX_MANIFEST_LIFETIME_SEC: Long =
        366L * 24 * 3600

    val DEFAULT_ALLOWED_HOSTS = setOf(
        "github.com", "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
    )

    fun plan(
        manifestBytes: ByteArray,
        signatureBase64: String,
        pinnedPublicKeyDerBase64: String,
        installed: InstalledApp,
        nowEpochSec: Long,
        allowDelta: Boolean = true,
        maxDeltaRatio: Double = DEFAULT_MAX_DELTA_RATIO,
        allowedHosts: Set<String> = DEFAULT_ALLOWED_HOSTS,
        highestSeenVersionCode: Long = installed.versionCode,
    ): UpdatePlan {
        if (!ManifestSignature.verify(
                manifestBytes, signatureBase64, pinnedPublicKeyDerBase64)
        ) return UpdatePlan.Reject(RejectReason.BAD_SIGNATURE,
            "manifest signature does not verify against pinned key")
        val manifest = parseManifest(manifestBytes)
            ?: return UpdatePlan.Reject(RejectReason.MALFORMED_MANIFEST,
                "manifest JSON/schema invalid")
        return decide(manifest, installed, nowEpochSec,
            allowDelta, maxDeltaRatio, allowedHosts,
            highestSeenVersionCode)
    }

    fun decide(
        manifest: UpdateManifest,
        installed: InstalledApp,
        nowEpochSec: Long,
        allowDelta: Boolean = true,
        maxDeltaRatio: Double = DEFAULT_MAX_DELTA_RATIO,
        allowedHosts: Set<String> = DEFAULT_ALLOWED_HOSTS,
        highestSeenVersionCode: Long = installed.versionCode,
    ): UpdatePlan {
        if (manifest.schema != SUPPORTED_SCHEMA)
            return reject(RejectReason.MALFORMED_MANIFEST,
                "schema ${manifest.schema}")
        if (manifest.packageName != installed.packageName)
            return reject(RejectReason.WRONG_PACKAGE, manifest.packageName)
        if (manifest.expiresAtEpochSec <= nowEpochSec)
            return reject(RejectReason.EXPIRED,
                "manifest expired or has no expiry")
        if (manifest.expiresAtEpochSec >
                nowEpochSec + MAX_MANIFEST_LIFETIME_SEC)
            return reject(RejectReason.EXPIRED,
                "manifest expiry too far in future")
        if (manifest.signerSha256Hex.isNotEmpty()) {
            if (!Hashing.isSha256Hex(manifest.signerSha256Hex))
                return reject(RejectReason.BAD_HASH, "signer hash malformed")
            if (!Hashing.hashesEqual(
                    manifest.signerSha256Hex, installed.signerSha256Hex))
                return reject(RejectReason.SIGNER_MISMATCH,
                    "manifest signer != installed signer")
        }
        // Anti-rollback: strictly greater than installed
        // AND not older than the highest version ever
        // seen offered (persisted by the Android layer):
        // showing 300 then offering 250 is a rollback
        // even though 250 > installed.
        // Per-ABI versionCodes: base*10+abiCode. Manifest
        // carries one vc; compare BASES so armv7/universal
        // installs are not rejected against the arm64 vc.
        if (manifest.versionCode / 10 <=
                installed.versionCode / 10)
            return UpdatePlan.NoUpdate
        if (manifest.versionCode / 10 <
                highestSeenVersionCode / 10)
            return reject(RejectReason.MALFORMED_MANIFEST,
                "versionCode below highest seen")

        val variant = manifest.variants[installed.variant]
            ?: manifest.variants["universal"]?.takeIf {
                installed.variant != "universal"
            }
            ?: return reject(RejectReason.NO_VARIANT,
                "no artifacts for variant ${installed.variant}")

        validateArtifact(variant.full, MAX_APK_BYTES, allowedHosts)
            ?.let { return it }

        if (allowDelta) {
            val candidate = variant.deltas.firstOrNull { d ->
                d.fromVersionCode == installed.versionCode &&
                    Hashing.hashesEqual(d.fromSha256Hex, installed.apkSha256Hex)
            }
            if (candidate != null &&
                validateArtifact(candidate.artifact,
                    MAX_DELTA_BYTES, allowedHosts) == null &&
                candidate.artifact.sizeBytes <
                    variant.full.sizeBytes * maxDeltaRatio
            ) return UpdatePlan.UseDelta(manifest, candidate, variant.full)
            // Malformed/oversized/non-matching delta: not an
            // error, fall through to the full APK.
        }
        return UpdatePlan.UseFull(manifest, variant.full)
    }

    /** Only legal step after any delta failure: full APK, same manifest. */
    fun fallbackAfterDeltaFailure(
        plan: UpdatePlan.UseDelta,
    ): UpdatePlan.UseFull = UpdatePlan.UseFull(plan.manifest, plan.fullFallback)

    /**
     * Final gate before opening the system installer: candidate
     * matches manifest size+hash AND installed signer.
     * [candidateSignerSha256Hex] comes from PackageManager
     * (getPackageArchiveInfo + GET_SIGNING_CERTIFICATES).
     */
    fun candidateReadyToInstall(
        candidateApk: File,
        expectedFull: Artifact,
        candidateSignerSha256Hex: String,
        installed: InstalledApp,
        candidatePackageName: String? = null,
        candidateVersionCode: Long = -1,
        manifestVersionCode: Long = -1,
    ): Boolean =
        Hashing.artifactMatches(candidateApk, expectedFull) &&
            Hashing.hashesEqual(candidateSignerSha256Hex,
                installed.signerSha256Hex) &&
            // Archive identity must bind to the manifest:
            // same package, exact manifest versionCode,
            // and newer than installed. (Null/-1 = caller
            // could not read archive info: fail closed
            // only when the caller supplied the fields;
            // DeltaAndroid always does.)
            (candidatePackageName == null ||
                candidatePackageName == installed.packageName) &&
            (candidateVersionCode < 0 ||
                (candidateVersionCode >
                    installed.versionCode &&
                    (manifestVersionCode < 0 ||
                        candidateVersionCode / 10 ==
                            manifestVersionCode / 10)))

    private fun reject(r: RejectReason, d: String) = UpdatePlan.Reject(r, d)

    private fun validateArtifact(
        a: Artifact, maxBytes: Long, allowedHosts: Set<String>,
    ): UpdatePlan.Reject? {
        if (!Hashing.isSha256Hex(a.sha256Hex))
            return reject(RejectReason.BAD_HASH, "artifact hash malformed")
        if (a.sizeBytes <= 0 || a.sizeBytes > maxBytes)
            return reject(RejectReason.BAD_SIZE, "size ${a.sizeBytes}")
        val host = httpsHostOf(a.url)
            ?: return reject(RejectReason.BAD_URL, "not an https URL: ${a.url}")
        if (host !in allowedHosts)
            return reject(RejectReason.BAD_URL, "host not allowed: $host")
        return null
    }

    internal fun httpsHostOf(url: String): String? {
        if (!url.startsWith("https://")) return null
        val authority = url.removePrefix("https://")
            .substringBefore('/').substringBefore('?')
            .substringBefore('#')
        if (authority.isEmpty() || '@' in authority ||
            '\\' in authority || '%' in authority) return null
        val hostPort = authority.split(':')
        if (hostPort.size > 2) return null
        // Non-443 port on an allow-listed host is a
        // different service; reject it.
        if (hostPort.size == 2) {
            val port = hostPort[1].toIntOrNull() ?: return null
            if (port != 443) return null
        }
        val host = hostPort[0].lowercase()
        if (host.isEmpty() || '.' !in host ||
            host.startsWith('.') || host.endsWith('.') ||
            !host.all { it in 'a'..'z' || it in '0'..'9' ||
                it == '.' || it == '-' } ||
            host.split('.').any { it.isEmpty() ||
                it.startsWith('-') || it.endsWith('-') })
            return null
        return host
    }

    fun parseManifest(bytes: ByteArray): UpdateManifest? {
        val root = MiniJsonParser.parse(String(bytes, Charsets.UTF_8))
            as? Map<*, *> ?: return null
        fun str(m: Map<*, *>, k: String) = m[k] as? String
        fun num(m: Map<*, *>, k: String): Long? = when (val v = m[k]) {
            is Long -> v
            is Double -> if (v % 1.0 == 0.0) v.toLong() else null
            else -> null
        }
        fun artifact(m: Map<*, *>?): Artifact? {
            if (m == null) return null
            return Artifact(
                str(m, "url") ?: return null,
                num(m, "size") ?: return null,
                str(m, "sha256") ?: return null,
            )
        }
        val variantsRaw = root["variants"] as? Map<*, *> ?: return null
        val variants = mutableMapOf<String, VariantArtifacts>()
        for ((k, v) in variantsRaw) {
            val name = k as? String ?: return null
            val vm = v as? Map<*, *> ?: return null
            val full = artifact(vm["full"] as? Map<*, *>) ?: return null
            val deltasRaw = when (val d = vm["deltas"]) {
                null -> emptyList<Any?>()
                is List<*> -> d
                else -> return null
            }
            val deltas = deltasRaw.map { item ->
                val dm = item as? Map<*, *> ?: return null
                DeltaArtifact(
                    num(dm, "fromVersionCode") ?: return null,
                    str(dm, "fromSha256") ?: return null,
                    artifact(dm) ?: return null,
                )
            }
            variants[name] = VariantArtifacts(full, deltas)
        }
        if (variants.isEmpty()) return null
        val schemaNum = num(root, "schema") ?: return null
        if (schemaNum !in 1..1000) return null
        val versionCode = num(root, "versionCode")
            ?: return null
        if (versionCode <= 0) return null
        return UpdateManifest(
            schema = schemaNum.toInt(),
            packageName = str(root, "package") ?: return null,
            versionCode = versionCode,
            versionName = str(root, "versionName") ?: "",
            expiresAtEpochSec = num(root, "expiresAt") ?: 0L,
            signerSha256Hex = str(root, "signerSha256") ?: "",
            variants = variants,
        )
    }
}

/** Minimal strict JSON parser (objects/arrays/strings/
 *  numbers/bool/null). Depth-capped; malformed input
 *  (trailing commas, duplicate keys, bad numbers,
 *  unescaped controls, lone surrogates) is rejected
 *  instead of being half-parsed into a manifest. */
internal object MiniJsonParser {
    private object Invalid
    private const val MAX_DEPTH = 64

    fun parse(text: String): Any? {
        if (text.length > 8 * 1024 * 1024) return null
        val p = Cursor(text)
        val v = p.value(0)
        if (v === Invalid) return null
        p.ws()
        return if (p.atEnd()) v else null
    }

    private class Cursor(val s: String) {
        var i = 0
        fun atEnd() = i >= s.length
        fun ws() { while (i < s.length && s[i] in " \t\r\n") i++ }

        fun value(depth: Int): Any? {
            if (depth > MAX_DEPTH) return Invalid
            ws()
            if (atEnd()) return Invalid
            return when (s[i]) {
                '{' -> obj(depth)
                '[' -> arr(depth)
                '"' -> string() ?: Invalid
                't' -> literal("true", true)
                'f' -> literal("false", false)
                'n' -> literal("null", null)
                else -> number()
            }
        }

        private fun literal(word: String, v: Any?): Any? {
            if (!s.startsWith(word, i)) return Invalid
            val after = i + word.length
            if (after < s.length &&
                (s[after].isLetterOrDigit() || s[after] == '_'))
                return Invalid
            i = after; return v
        }

        private fun obj(depth: Int): Any? {
            i++
            val map = LinkedHashMap<String, Any?>()
            ws()
            if (!atEnd() && s[i] == '}') { i++; return map }
            while (true) {
                ws()
                val key = string() ?: return Invalid
                if (key in map) return Invalid // duplicate
                ws()
                if (atEnd() || s[i] != ':') return Invalid
                i++
                val v = value(depth + 1)
                if (v === Invalid) return Invalid
                map[key] = v
                ws()
                if (atEnd()) return Invalid
                when (s[i]) {
                    ',' -> i++
                    '}' -> { i++; return map }
                    else -> return Invalid
                }
            }
        }

        private fun arr(depth: Int): Any? {
            i++
            val list = mutableListOf<Any?>()
            ws()
            if (!atEnd() && s[i] == ']') { i++; return list }
            while (true) {
                val v = value(depth + 1)
                if (v === Invalid) return Invalid
                list.add(v)
                ws()
                if (atEnd()) return Invalid
                when (s[i]) {
                    ',' -> i++
                    ']' -> { i++; return list }
                    else -> return Invalid
                }
            }
        }

        private fun string(): String? {
            if (atEnd() || s[i] != '"') return null
            i++
            val sb = StringBuilder()
            while (i < s.length) {
                val c = s[i++]
                when {
                    c == '"' -> return sb.toString()
                    c < ' ' -> return null
                    c == '\\' -> {
                        if (i >= s.length) return null
                        when (val e = s[i++]) {
                            '"', '\\', '/' -> sb.append(e)
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                val cp = hex4() ?: return null
                                when {
                                    cp in 0xD800..0xDBFF -> {
                                        // High surrogate needs
                                        // its low half.
                                        if (i + 1 >= s.length ||
                                            s[i] != '\\' ||
                                            s[i + 1] != 'u')
                                            return null
                                        i += 2
                                        val lo = hex4()
                                            ?: return null
                                        if (lo !in 0xDC00..0xDFFF)
                                            return null
                                        sb.append(cp.toChar())
                                        sb.append(lo.toChar())
                                    }
                                    cp in 0xDC00..0xDFFF ->
                                        return null
                                    else -> sb.append(cp.toChar())
                                }
                            }
                            else -> return null
                        }
                    }
                    else -> sb.append(c)
                }
            }
            return null
        }

        private fun hex4(): Int? {
            if (i + 4 > s.length) return null
            val hex = s.substring(i, i + 4)
            if (!hex.all { it in '0'..'9' ||
                    it in 'a'..'f' || it in 'A'..'F' })
                return null
            i += 4
            return hex.toInt(16)
        }

        private fun number(): Any? {
            val start = i
            if (i < s.length && s[i] == '-') i++
            if (i >= s.length) return Invalid
            // int part: 0 | [1-9][0-9]*
            when {
                s[i] == '0' -> i++
                s[i] in '1'..'9' -> while (i < s.length &&
                    s[i].isDigit()) i++
                else -> return Invalid
            }
            var isDouble = false
            if (i < s.length && s[i] == '.') {
                isDouble = true; i++
                if (i >= s.length || !s[i].isDigit())
                    return Invalid
                while (i < s.length && s[i].isDigit()) i++
            }
            if (i < s.length && s[i] in "eE") {
                isDouble = true; i++
                if (i < s.length && s[i] in "+-") i++
                if (i >= s.length || !s[i].isDigit())
                    return Invalid
                while (i < s.length && s[i].isDigit()) i++
            }
            val raw = s.substring(start, i)
            return if (isDouble) raw.toDoubleOrNull()
                ?.takeIf { it.isFinite() } ?: Invalid
            else raw.toLongOrNull() ?: Invalid
        }
    }
}

// ----------------------------------------------------------------
// Delta format "KVDL" v1 + assembler (runs on-device).
// Why not bsdiff: bsdiff patches are bzip2-compressed and neither
// Android nor the JVM ships a bzip2 decoder — that means a heavy
// dependency or native code. An APK is a ZIP whose big entries
// (native libs, geo data) usually do not change between
// releases, so copy/insert segments capture nearly all the
// saving with ~zero added size. Output is SHA-256-verified
// byte-for-byte before anything installs.
//
//   magic "KVDL" | version u8=1 | flags u8 (bit0: payload deflated)
//   payload (maybe deflated):
//     targetSize uvarint | targetSha256 32B | sourceSha256 32B
//     opCount uvarint
//     ops: 0=COPY(uvarint offset, uvarint length)
//          1=INSERT(uvarint length, literal bytes)
// ----------------------------------------------------------------

object DeltaFormat {
    val MAGIC = byteArrayOf(
        'K'.code.toByte(), 'V'.code.toByte(),
        'D'.code.toByte(), 'L'.code.toByte())
    const val VERSION = 1
    const val FLAG_DEFLATED = 1
    const val OP_COPY = 0
    const val OP_INSERT = 1
    const val MAX_OPS = 1_000_000L
}

interface ByteSource {
    val size: Long
    fun readAt(offset: Long, buf: ByteArray, off: Int, len: Int): Boolean
}

class FileByteSource(file: File) : ByteSource, AutoCloseable {
    private val raf = RandomAccessFile(file, "r")
    override val size: Long = raf.length()
    override fun readAt(offset: Long, buf: ByteArray, off: Int, len: Int): Boolean {
        if (offset < 0 || len < 0 || offset > size - len)
            return false
        raf.seek(offset)
        raf.readFully(buf, off, len)
        return true
    }
    override fun close() = raf.close()
}

class ByteArrayByteSource(private val bytes: ByteArray) : ByteSource {
    override val size: Long = bytes.size.toLong()
    override fun readAt(offset: Long, buf: ByteArray, off: Int, len: Int): Boolean {
        if (offset < 0 || len < 0 || offset > size - len)
            return false
        System.arraycopy(bytes, offset.toInt(), buf, off, len)
        return true
    }
}

sealed interface AssembleResult {
    data class Ok(val bytesWritten: Long, val sha256Hex: String) : AssembleResult
    data class Failed(val reason: String) : AssembleResult
}

object DeltaAssembler {
    /**
     * Assemble target = apply(delta, source), streaming to [out].
     * On any failure the caller deletes partial output and falls
     * back to the full APK. [expectedTargetSha256Hex] (from the
     * signed manifest) must match the delta header and the result.
     */
    fun assemble(
        source: ByteSource,
        sourceSha256Hex: String,
        delta: InputStream,
        out: OutputStream,
        expectedTargetSha256Hex: String,
        maxTargetBytes: Long = DeltaUpdateLogic.MAX_APK_BYTES,
    ): AssembleResult {
        return try {
            val header = ByteArray(6)
            if (!readFully(delta, header)) return fail("truncated header")
            if (!header.copyOfRange(0, 4).contentEquals(DeltaFormat.MAGIC))
                return fail("bad magic")
            if (header[4].toInt() != DeltaFormat.VERSION)
                return fail("unsupported delta version ${header[4]}")
            if (header[5].toInt() and
                    DeltaFormat.FLAG_DEFLATED.inv() != 0)
                return fail("unknown delta flags")
            val deflated = header[5].toInt() and DeltaFormat.FLAG_DEFLATED != 0
            val payload: InputStream =
                if (deflated) InflaterInputStream(delta) else delta
            val reader = Reader(payload)

            val targetSize = reader.uvarint() ?: return fail("bad targetSize")
            if (targetSize <= 0 || targetSize > maxTargetBytes)
                return fail("targetSize out of range: $targetSize")
            val targetHash = reader.bytes(32) ?: return fail("truncated")
            val sourceHash = reader.bytes(32) ?: return fail("truncated")
            if (!Hashing.hashesEqual(
                    with(Hashing) { targetHash.toHex() }, expectedTargetSha256Hex))
                return fail("delta target hash != manifest hash")
            if (!Hashing.hashesEqual(
                    with(Hashing) { sourceHash.toHex() }, sourceSha256Hex))
                return fail("delta source hash != installed APK hash")
            val opCount = reader.uvarint() ?: return fail("bad opCount")
            if (opCount < 0 || opCount > DeltaFormat.MAX_OPS)
                return fail("opCount out of range: $opCount")

            val md = MessageDigest.getInstance("SHA-256")
            val buf = ByteArray(64 * 1024)
            var written = 0L
            var op = 0L
            while (op < opCount) {
                val tag = payload.read()
                if (tag < 0) return fail("truncated ops")
                when (tag) {
                    DeltaFormat.OP_COPY -> {
                        val offset = reader.uvarint()
                            ?: return fail("bad COPY offset")
                        val length = reader.uvarint()
                            ?: return fail("bad COPY length")
                        if (length < 0 || offset < 0 ||
                            length > source.size - offset)
                            return fail("COPY out of bounds")
                        if (length > targetSize - written)
                            return fail("output exceeds targetSize")
                        var remaining = length
                        var pos = offset
                        while (remaining > 0) {
                            val chunk = minOf(remaining, buf.size.toLong()).toInt()
                            if (!source.readAt(pos, buf, 0, chunk))
                                return fail("source read failed")
                            out.write(buf, 0, chunk)
                            md.update(buf, 0, chunk)
                            pos += chunk; remaining -= chunk; written += chunk
                        }
                    }
                    DeltaFormat.OP_INSERT -> {
                        val length = reader.uvarint()
                            ?: return fail("bad INSERT length")
                        if (length < 0 ||
                            length > targetSize - written)
                            return fail("INSERT exceeds targetSize")
                        var remaining = length
                        while (remaining > 0) {
                            val chunk = minOf(remaining, buf.size.toLong()).toInt()
                            if (!readFully(payload, buf, chunk))
                                return fail("truncated INSERT")
                            out.write(buf, 0, chunk)
                            md.update(buf, 0, chunk)
                            remaining -= chunk; written += chunk
                        }
                    }
                    else -> return fail("unknown op tag $tag")
                }
                op++
            }
            out.flush()
            if (written != targetSize)
                return fail("size mismatch: $written != $targetSize")
            val actual = with(Hashing) { md.digest().toHex() }
            if (!Hashing.hashesEqual(actual, expectedTargetSha256Hex))
                return fail("assembled APK hash mismatch")
            AssembleResult.Ok(written, actual)
        } catch (e: Exception) {
            fail("exception: ${e.javaClass.simpleName}: ${e.message}")
        }
    }

    private fun fail(reason: String) = AssembleResult.Failed(reason)

    private fun readFully(
        input: InputStream, buf: ByteArray, len: Int = buf.size,
    ): Boolean {
        var got = 0
        while (got < len) {
            val n = input.read(buf, got, len - got)
            if (n < 0) return false
            got += n
        }
        return true
    }

    private class Reader(private val input: InputStream) {
        fun uvarint(): Long? {
            var result = 0L
            var shift = 0
            while (true) {
                val b = input.read()
                if (b < 0) return null
                val bits = b and 0x7F
                // 10th byte may carry only bit 63; more
                // would wrap negative / overflow silently.
                if (shift == 63 && bits > 1) return null
                if (shift > 63) return null
                result = result or (bits.toLong() shl shift)
                if (b and 0x80 == 0)
                    return if (result < 0) null else result
                shift += 7
            }
        }
        fun bytes(n: Int): ByteArray? {
            val buf = ByteArray(n)
            var got = 0
            while (got < n) {
                val r = input.read(buf, got, n - got)
                if (r < 0) return null
                got += r
            }
            return buf
        }
    }
}

/** In-memory convenience for tests / release tool. */
fun assembleToBytes(
    source: ByteArray, delta: ByteArray, expectedTargetSha256Hex: String,
): ByteArray? {
    val out = ByteArrayOutputStream()
    val result = DeltaAssembler.assemble(
        ByteArrayByteSource(source), Hashing.sha256Hex(source),
        ByteArrayInputStream(delta), out, expectedTargetSha256Hex)
    return if (result is AssembleResult.Ok) out.toByteArray() else null
}
