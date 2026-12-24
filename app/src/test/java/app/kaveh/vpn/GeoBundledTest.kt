package app.kaveh.vpn

import app.kaveh.vpn.core.GeoUpdater
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * Full bundled geo (2026-12-22, versionCode 152): Saeid asked
 * for the previous FULL geo databases back, deflate-compressed
 * inside the APK — not the Iran-only slim cut of 142. These
 * tests parse the actual bundled assets (protobuf
 * GeoIPList/GeoSiteList) and prove all categories are present
 * with real data, the exact bundled sizes match
 * GeoUpdater.BUNDLED_SIZES (XrayEnv relies on them to replace
 * a leftover slim install), and a GeoUpdater download installs
 * its sizes sidecar so XrayEnv does not revert it.
 */
class GeoBundledTest {

    private fun asset(name: String): ByteArray {
        for (base in listOf("app/src/main/assets/",
                "src/main/assets/")) {
            val f = File(base + name)
            if (f.exists()) return f.readBytes()
        }
        // Geo files are gitignored (large, FDeghy
        // release): absent in a fresh clone = skipped,
        // not red. README build section says where.
        org.junit.Assume.assumeTrue(
            "geo asset not in clone: $name", false)
        error("unreachable")
    }

    /** Minimal protobuf field walk: (field, varintOrBytes). */
    private fun fields(buf: ByteArray): List<Pair<Int, Any>> {
        val out = mutableListOf<Pair<Int, Any>>()
        var i = 0
        fun varint(): Long {
            var r = 0L; var shift = 0
            while (true) {
                val b = buf[i++].toInt() and 0xff
                r = r or ((b and 0x7f).toLong() shl shift)
                if (b and 0x80 == 0) return r
                shift += 7
            }
        }
        while (i < buf.size) {
            val tag = varint()
            when ((tag and 7).toInt()) {
                0 -> out += (tag shr 3).toInt() to varint()
                2 -> {
                    val n = varint().toInt()
                    out += (tag shr 3).toInt() to
                        buf.copyOfRange(i, i + n)
                    i += n
                }
                else -> error("wire type ${tag and 7}")
            }
        }
        return out
    }

    /** All category codes + items of the wanted categories
     *  only. Streams the protobuf without copying unwanted
     *  entries — the full files hold ~1M items and copying
     *  them all OOMs the 512MB test executor. */
    private fun categories(name: String, want: Set<String>):
            Pair<Set<String>, Map<String, List<ByteArray>>> {
        val buf = asset(name)
        val codes = mutableSetOf<String>()
        val kept = mutableMapOf<String, List<ByteArray>>()
        var i = 0
        fun varint(): Long {
            var r = 0L; var shift = 0
            while (true) {
                val b = buf[i++].toInt() and 0xff
                r = r or ((b and 0x7f).toLong() shl shift)
                if (b and 0x80 == 0) return r
                shift += 7
            }
        }
        while (i < buf.size) {
            assertEquals(0x0aL, varint()) // field 1, bytes
            val entryLen = varint().toInt()
            val entryEnd = i + entryLen
            // Category code is the entry's field 1 (string).
            assertEquals(0x0aL, varint())
            val codeLen = varint().toInt()
            val code = String(buf, i, codeLen, Charsets.UTF_8)
            i += codeLen
            codes += code
            if (code in want) {
                val items = mutableListOf<ByteArray>()
                while (i < entryEnd) {
                    val tag = varint()
                    if ((tag and 7).toInt() == 2) {
                        val n = varint().toInt()
                        if ((tag shr 3).toInt() == 2)
                            items += buf.copyOfRange(i, i + n)
                        i += n
                    } else varint()
                }
                kept[code] = items
            }
            i = entryEnd
        }
        return codes to kept
    }

    private fun cidrs(items: List<ByteArray>):
            List<Pair<ByteArray, Int>> = items.map { item ->
        var ip = ByteArray(0); var prefix = 0
        for ((f, v) in fields(item)) {
            if (f == 1) ip = v as ByteArray
            else if (f == 2) prefix = (v as Long).toInt()
        }
        ip to prefix
    }

    private fun containsV4(cidrs: List<Pair<ByteArray, Int>>,
            a: Int, b: Int, c: Int, d: Int): Boolean {
        val addr = (a.toLong() shl 24) or (b.toLong() shl 16) or
            (c.toLong() shl 8) or d.toLong()
        return cidrs.any { (ip, prefix) ->
            if (ip.size != 4) false else {
                val net = ip.fold(0L) { acc, byte ->
                    (acc shl 8) or (byte.toLong() and 0xff) }
                val mask = if (prefix == 0) 0L
                    else (0xffffffffL shl (32 - prefix)) and
                        0xffffffffL
                addr and mask == net and mask
            }
        }
    }

    @Test fun bundledGeoipIsFull() {
        val (codes, kept) = categories("geoip.dat",
            setOf("IR", "PRIVATE"))
        // Full FDeghy 202612201021: 282 categories, not the
        // 2-category slim cut.
        assertTrue("categories ${codes.size}", codes.size > 200)
        assertTrue("US" in codes && "CN" in codes &&
            "GOOGLE" in codes)
        val ir = cidrs(kept.getValue("IR"))
        val priv = cidrs(kept.getValue("PRIVATE"))
        assertTrue("IR CIDRs ${ir.size}", ir.size > 2000)
        assertTrue("PRIVATE CIDRs ${priv.size}", priv.size >= 20)
        // Iran-direct hits Iranian space, misses foreign DNS.
        assertTrue(containsV4(ir, 5, 160, 1, 1))
        assertTrue(containsV4(ir, 2, 188, 1, 1))
        assertFalse(containsV4(ir, 8, 8, 8, 8))
        assertFalse(containsV4(ir, 192, 168, 1, 1))
        // Private hits LAN/loopback/CGNAT, misses public.
        assertTrue(containsV4(priv, 192, 168, 1, 1))
        assertTrue(containsV4(priv, 10, 1, 2, 3))
        assertTrue(containsV4(priv, 172, 16, 5, 5))
        assertTrue(containsV4(priv, 127, 0, 0, 1))
        assertTrue(containsV4(priv, 100, 64, 1, 1))
        assertFalse(containsV4(priv, 8, 8, 8, 8))
        assertFalse(containsV4(priv, 5, 160, 1, 1))
    }

    @Test fun bundledGeositeIsFull() {
        val (codes, kept) = categories("geosite.dat",
            setOf("CATEGORY-IR"))
        // Full FDeghy 202612201021: 1571 categories, not the
        // 1-category slim cut.
        assertTrue("categories ${codes.size}", codes.size > 1000)
        assertTrue("GOOGLE" in codes && "CN" in codes)
        val domains = kept.getValue("CATEGORY-IR").map { item ->
            var type = -1; var value = ""
            for ((f, v) in fields(item)) {
                if (f == 1) type = (v as Long).toInt()
                else if (f == 2) value = String(v as ByteArray,
                    Charsets.UTF_8)
            }
            type to value
        }
        assertTrue("domains ${domains.size}",
            domains.size > 50_000)
        assertTrue(domains.all { it.first == 2 })
        val values = domains.map { it.second }.toSet()
        assertTrue("digikala.com" in values)
        assertTrue("aparat.com" in values)
        assertTrue("ir" in values)
    }

    @Test fun bundledGeoSizesMatchUpdaterConstants() {
        // XrayEnv tells a leftover slim install (same tag,
        // smaller files) from the full bundled geo by these
        // exact sizes; drift here breaks that replacement.
        assertEquals(GeoUpdater.BUNDLED_SIZES[0],
            asset("geoip.dat").size.toLong())
        assertEquals(GeoUpdater.BUNDLED_SIZES[1],
            asset("geosite.dat").size.toLong())
    }

    @Test fun downloadInstallsSizesSidecar() {
        // GeoUpdater downloads the FULL files; XrayEnv only
        // trusts them when sizes.txt matches, so the install
        // must write the sidecar with the new sizes or the
        // download is silently reverted to the bundled geo.
        val dir = Files.createTempDirectory("geo").toFile()
        try {
            File(dir, "geoip.dat").writeBytes(ByteArray(10))
            File(dir, "geosite.dat").writeBytes(ByteArray(20))
            File(dir, "sizes.txt").writeText("10,20")
            File(dir, "tag.txt").writeText(GeoUpdater.BUNDLED_TAG)
            val fullIp = ByteArray(123_456)
            val fullSite = ByteArray(65_432)
            GeoUpdater.installAtomically(dir, mapOf(
                "geoip.dat" to fullIp,
                "geosite.dat" to fullSite), "209901010000")
            assertEquals(123_456L,
                File(dir, "geoip.dat").length())
            assertEquals(65_432L,
                File(dir, "geosite.dat").length())
            assertEquals("123456,65432",
                File(dir, "sizes.txt").readText().trim())
            assertEquals("209901010000",
                File(dir, "tag.txt").readText().trim())
            assertFalse(File(dir, "geoip.dat.bak").exists())
            assertFalse(File(dir, "sizes.txt.bak").exists())
        } finally {
            dir.deleteRecursively()
        }
    }
}
