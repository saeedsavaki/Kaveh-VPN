package app.kaveh.vpn

import app.kaveh.vpn.core.AppLog
import app.kaveh.vpn.core.ConfigTools
import app.kaveh.vpn.core.Protocol
import app.kaveh.vpn.core.ServerConfig
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ConfigToolsTest {
    private fun cfg(id: String, host: String, ping: Long?,
                    p: Protocol = Protocol.L2TP,
                    raw: String = "",
                    params: Map<String, String> = emptyMap()) =
        ServerConfig(id = id, name = id, protocol = p, host = host,
            port = 500, pingMs = ping, raw = raw, params = params)

    @Test fun dedupeKeepsBestPing() {
        val list = listOf(
            cfg("a", "x.example", 500),
            cfg("b", "x.example", 200),
            cfg("c", "y.example", null),
            cfg("d", "x.example", null))
        val (kept, removed) = ConfigTools.dedupe(list)
        assertEquals(2, removed)
        assertEquals(listOf("b", "c"), kept.map { it.id })
    }

    @Test fun dedupeRespectsUsernameAndTransport() {
        val list = listOf(
            cfg("a", "x.example", 100,
                params = mapOf("username" to "u1")),
            cfg("b", "x.example", 100,
                params = mapOf("username" to "u2")),
            cfg("c", "x.example", 100, p = Protocol.OPENVPN,
                params = mapOf("transport" to "udp")),
            cfg("d", "x.example", 100, p = Protocol.OPENVPN,
                params = mapOf("transport" to "tcp")))
        assertEquals(0, ConfigTools.dedupe(list).second)
    }

    @Test fun sortByPingNullsLast() {
        val list = listOf(cfg("a", "h", null), cfg("b", "h", 300),
            cfg("c", "h", 100))
        assertEquals(listOf("c", "b", "a"),
            ConfigTools.sortByPing(list).map { it.id })
    }

    @Test fun exportNeverIncludesPasswordsOrRawLinks() {
        val list = listOf(
            cfg("link", "h", 1,
                raw = "vless://123e4567-e89b-12d3-a456-426614174000@h:443#x"),
            cfg("manual", "srv.example", 1,
                params = mapOf("username" to "u",
                    "password" to "s3cret")))
        val (text, exported, redacted) =
            ConfigTools.exportText(list)
        assertEquals(2, exported); assertEquals(2, redacted)
        // Name/protocol/host/port only: no raw link, no UUID,
        // no password, no username.
        assertFalse(text.contains("vless://"))
        assertFalse(text.contains("secret-uuid"))
        assertFalse(text.contains("s3cret"))
        assertTrue(text.contains("h:500"))
        assertTrue(text.contains("srv.example:500"))
    }

    @Test fun dedupeKeepsDifferentCredentials() {
        val list = listOf(
            cfg("a", "x.example", 100, p = Protocol.VLESS,
                raw = "vless://123e4567-e89b-12d3-a456-426614174000@x.example:500#a",
                params = mapOf("userinfo" to "123e4567-e89b-12d3-a456-426614174000")),
            cfg("b", "x.example", 100, p = Protocol.VLESS,
                raw = "vless://123e4567-e89b-12d3-a456-426614174001@x.example:500#b",
                params = mapOf("userinfo" to "uuid-2")),
            cfg("c", "x.example", 100,
                params = mapOf("username" to "u",
                    "password" to "p1")),
            cfg("d", "x.example", 100,
                params = mapOf("username" to "u",
                    "password" to "p2")))
        // Same host/port, different uuid/password: not duplicates.
        assertEquals(0, ConfigTools.dedupe(list).second)
        // Truly identical credential material still dedupes.
        val dup = listOf(list[0], list[0].copy(id = "a2"))
        assertEquals(1, ConfigTools.dedupe(dup).second)
    }

    @Test fun logSanitizesSecrets() {
        AppLog.clear()
        AppLog.add("connect failed password=hunter2 " +
            "vless://123e4567-e89b-12d3-a456-426614174000@h:443")
        val line = AppLog.all().single()
        assertFalse(line.contains("hunter2"))
        assertFalse(line.contains("123e4567"))
        AppLog.clear()
        assertTrue(AppLog.all().isEmpty())
    }
}
