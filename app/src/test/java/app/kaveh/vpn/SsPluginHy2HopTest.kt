package app.kaveh.vpn

import app.kaveh.vpn.core.ConfigParser
import app.kaveh.vpn.core.ConfigStore
import app.kaveh.vpn.core.Protocol
import app.kaveh.vpn.core.ProviderImport
import app.kaveh.vpn.core.ServerConfig
import app.kaveh.vpn.core.SsObfsTlsRelay
import app.kaveh.vpn.core.SsPlugin
import app.kaveh.vpn.core.XrayConfigBuilder
import org.junit.Assert.*
import org.junit.Test
import java.net.ServerSocket
import java.net.Socket
import kotlin.concurrent.thread

/**
 * SS plugin + Hy2 port-hopping + Nord storage cap/gzip.
 * Interop shapes were verified live 2026-12-21 (sing-box plugin
 * client vs Xray inbounds; python obfs-tls server vs sing-box);
 * these tests pin the generated config + relay framing.
 */
class SsPluginHy2HopTest {

    private fun ss(plugin: String) = ServerConfig(
        id = "t", name = "t", protocol = Protocol.SHADOWSOCKS,
        host = "1.2.3.4", port = 8388, group = "g",
        params = mapOf("method" to "aes-256-gcm",
            "password" to "pw", "plugin" to plugin))

    @Test fun v2rayPluginWebsocketTlsMapsToWs() {
        val json = XrayConfigBuilder.build(ss(
            "v2ray-plugin;tls;host=cdn.example.com;path=/ws"))
        assertTrue(json.contains("\"network\": \"ws\""))
        assertTrue(json.contains("\"security\": \"tls\""))
        assertTrue(json.contains("cdn.example.com"))
        assertTrue(json.contains("\"path\": \"/ws\""))
        assertTrue(json.contains("\"address\": \"1.2.3.4\""))
    }

    @Test fun v2rayPluginMuxForcesMux() {
        val json = XrayConfigBuilder.build(ss(
            "v2ray-plugin;mode=websocket;host=h.example;path=/;mux=1"))
        assertTrue(json.contains("\"mux\": {\"enabled\": true"))
        val noMux = XrayConfigBuilder.build(ss(
            "v2ray-plugin;mode=websocket;host=h.example;path=/;mux=0"))
        assertFalse(noMux.contains("\"mux\""))
    }

    @Test fun obfsHttpMapsToTcpHeader() {
        val json = XrayConfigBuilder.build(ss(
            "obfs-local;obfs=http;obfs-host=www.bing.com"))
        assertTrue(json.contains("\"network\": \"tcp\""))
        assertTrue(json.contains("\"headerType\"") ||
            json.contains("\"header\": {\"type\": \"http\""))
        assertTrue(json.contains("www.bing.com"))
    }

    @Test fun obfsTlsPointsAtRelay() {
        val cfg = ss("obfs-local;obfs=tls;obfs-host=www.bing.com")
        assertTrue(SsPlugin.plan(cfg) is SsPlugin.Plan.RelayTls)
        val json = XrayConfigBuilder.build(cfg)
        assertTrue(json.contains("\"address\": \"127.0.0.1\""))
        assertTrue(json.contains(
            "\"port\": ${SsPlugin.RELAY_PORT}"))
    }

    @Test fun unsupportedPluginThrowsHonestly() {
        for (plugin in listOf("shadow-tls;host=x;password=y",
                "kcptun;mode=fast", "v2ray-plugin;mode=quic")) {
            assertNotNull(SsPlugin.unsupportedReason(ss(plugin)))
            try {
                XrayConfigBuilder.build(ss(plugin))
                fail("expected throw for $plugin")
            } catch (e: IllegalArgumentException) {
                assertTrue(e.message!!.contains("پشتیبانی نمی‌شه"))
            }
        }
    }

    @Test fun pluginEscapesParse() {
        val p = SsPlugin.parse(
            "v2ray-plugin;host=a\\;b.example;path=/x\\=y;tls")!!
        assertEquals("a;b.example", p.opts["host"])
        assertEquals("/x=y", p.opts["path"])
        assertTrue("tls" in p.flags)
    }

    @Test fun ssLinkWithPluginParsesAndBuilds() {
        val link = "ss://YWVzLTI1Ni1nY206cHc@1.2.3.4:8388" +
            "?plugin=v2ray-plugin%3Btls%3Bhost%3Dcdn.example.com" +
            "%3Bpath%3D%2Fws#test"
        val cfg = ConfigParser.parseLink(link, "g")!!
        assertEquals(Protocol.SHADOWSOCKS, cfg.protocol)
        val json = XrayConfigBuilder.build(cfg)
        assertTrue(json.contains("\"network\": \"ws\""))
    }

    private fun hy2(params: Map<String, String>) = ServerConfig(
        id = "t", name = "t", protocol = Protocol.HYSTERIA2,
        host = "1.2.3.4", port = 443, group = "g",
        params = mapOf("userinfo" to "pw") + params)

    @Test fun hy2MportEmitsUdpHopMask() {
        val json = XrayConfigBuilder.build(
            hy2(mapOf("mport" to "20000-50000")))
        assertTrue(json.contains("\"type\": \"udphop\""))
        assertTrue(json.contains(
            "\"remotePorts\": \"20000-50000\""))
        assertTrue(json.contains("\"interval\": \"30\""))
    }

    @Test fun hy2SalamanderAndHopCoexistInOrder() {
        val json = XrayConfigBuilder.build(hy2(mapOf(
            "mport" to "443,8443-8500", "hop-interval" to "10",
            "obfs" to "salamander", "obfs-password" to "obfspw")))
        val sal = json.indexOf("salamander")
        val hop = json.indexOf("udphop")
        assertTrue(sal in 0 until hop)
        assertTrue(json.contains(
            "\"remotePorts\": \"443,8443-8500\""))
        assertTrue(json.contains("\"interval\": \"10\""))
    }

    @Test fun hy2BadMportIgnoredNotFatal() {
        for (bad in listOf("abc", "99999", "500-100", "1-2-3",
                "0", "")) {
            val json = XrayConfigBuilder.build(
                hy2(mapOf("mport" to bad)))
            assertFalse("mport=$bad", json.contains("udphop"))
        }
        assertEquals("5", XrayConfigBuilder.hopInterval("1"))
        assertEquals("30", XrayConfigBuilder.hopInterval(null))
    }

    @Test fun hy2LinkHopSpecBuildsMask() {
        val cfg = ConfigParser.parseLink(
            "hysteria2://pw@1.2.3.4:443,20000-50000?sni=x.example#t",
            "g")!!
        assertEquals("443,20000-50000", cfg.params["mport"])
        assertTrue(XrayConfigBuilder.build(cfg)
            .contains("\"remotePorts\": \"443,20000-50000\""))
    }

    /** Relay framing vs a fake obfs-tls server implementing the
     *  server side (validated against sing-box's real client).
     *  Piped streams: this VM intercepts Java loopback TCP. */
    @Test fun obfsTlsRelayRoundTrip() {
        val clientToRelay = java.io.PipedOutputStream()
        val relayIn = java.io.PipedInputStream(clientToRelay, 65536)
        val relayToClient = java.io.PipedOutputStream()
        val clientIn = java.io.PipedInputStream(relayToClient, 65536)
        val relayToServer = java.io.PipedOutputStream()
        val serverIn = java.io.PipedInputStream(relayToServer, 65536)
        val serverToRelay = java.io.PipedOutputStream()
        val relayUpIn = java.io.PipedInputStream(serverToRelay, 65536)
        val received = mutableListOf<Byte>()
        val serverThread = thread {
            val input = serverIn
            val out = serverToRelay
            val head = ByteArray(5)
            readFully(input, head)
            assertEquals(22, head[0].toInt())
            val len = ((head[3].toInt() and 0xff) shl 8) or
                (head[4].toInt() and 0xff)
            val hello = ByteArray(len)
            readFully(input, hello)
            var p = 4 + 2 + 32
            val sid = hello[p].toInt() and 0xff; p += 1 + sid
            val cs = ((hello[p].toInt() and 0xff) shl 8) or
                (hello[p + 1].toInt() and 0xff); p += 2 + cs
            p += 1 + (hello[p].toInt() and 0xff)
            val extLen = ((hello[p].toInt() and 0xff) shl 8) or
                (hello[p + 1].toInt() and 0xff); p += 2
            val end = p + extLen
            var payload = ByteArray(0)
            var sni = ""
            while (p + 4 <= end) {
                val et = ((hello[p].toInt() and 0xff) shl 8) or
                    (hello[p + 1].toInt() and 0xff)
                val el = ((hello[p + 2].toInt() and 0xff) shl 8) or
                    (hello[p + 3].toInt() and 0xff)
                p += 4
                if (et == 0x0023) payload = hello.copyOfRange(p, p + el)
                if (et == 0x0000) sni = String(
                    hello.copyOfRange(p + 5, p + el))
                p += el
            }
            assertEquals("www.bing.com", sni)
            synchronized(received) { received += payload.toList() }
            out.write(ByteArray(102))
            fun record(data: ByteArray) {
                out.write(byteArrayOf(0x17, 0x03, 0x03,
                    (data.size ushr 8).toByte(), data.size.toByte()))
                out.write(data); out.flush()
            }
            record("hello-back".toByteArray())
            val h2 = ByteArray(5); readFully(input, h2)
            assertEquals(0x17, h2[0].toInt())
            val l2 = ((h2[3].toInt() and 0xff) shl 8) or
                (h2[4].toInt() and 0xff)
            val body = ByteArray(l2); readFully(input, body)
            synchronized(received) { received += body.toList() }
            record(String(body).uppercase().toByteArray())
        }
        val relay = SsObfsTlsRelay("127.0.0.1", 443, "www.bing.com")
        val pumpThread = thread {
            relay.pump(relayIn, relayToClient,
                relayUpIn, relayToServer)
        }
        clientToRelay.write("first-chunk".toByteArray())
        clientToRelay.flush()
        val back = ByteArray(10); readFully(clientIn, back)
        assertEquals("hello-back", String(back))
        clientToRelay.write("second".toByteArray())
        clientToRelay.flush()
        val back2 = ByteArray(6); readFully(clientIn, back2)
        assertEquals("SECOND", String(back2))
        clientToRelay.close()
        serverThread.join(5000)
        pumpThread.join(5000)
        assertEquals("first-chunksecond",
            String(synchronized(received) {
                received.toByteArray() }))
    }

    private fun readFully(input: java.io.InputStream,
                          buf: ByteArray) {
        var got = 0
        while (got < buf.size) {
            val n = input.read(buf, got, buf.size - got)
            if (n < 0) throw java.io.EOFException()
            got += n
        }
    }

    private fun List<Byte>.toByteArray() =
        ByteArray(size) { this[it] }

    @Test fun nordCapPerCountryTransport() {
        val configs = mutableListOf<ServerConfig>()
        for (cc in listOf("DE", "US")) for (tr in listOf("udp", "tcp"))
            for (i in 1..200) configs += ServerConfig(
                id = "$cc-$tr-$i", name = "n",
                protocol = Protocol.OPENVPN,
                host = "${cc.lowercase()}$i.nordvpn.com",
                port = 1194, group = "NordVPN", countryCode = cc,
                params = mapOf("transport" to tr))
        val capped = ProviderImport.capPerCountry(configs, 15)
        assertEquals(2 * 2 * 15, capped.size)
        // Evenly sampled, not just the first 15 ids.
        val deUdp = capped.filter {
            it.countryCode == "DE" &&
                it.params["transport"] == "udp" }
        assertTrue(deUdp.any { it.host == "de1.nordvpn.com" })
        assertTrue(deUdp.any {
            it.host.removePrefix("de")
                .removeSuffix(".nordvpn.com").toInt() > 150 })
    }

    @Test fun storageGzipRoundTripAndLegacy() {
        val raw = "<ca>\n" + "A".repeat(1700) + "\n</ca>\n" +
            "remote de1.nordvpn.com 1194\n"
        val configs = (1..500).map { i ->
            ServerConfig(id = "id$i", name = "de$i",
                protocol = Protocol.OPENVPN,
                host = "de$i.nordvpn.com", port = 1194,
                group = "NordVPN", countryCode = "DE", raw = raw,
                params = mapOf("transport" to "udp",
                    "username" to "u", "password" to "p"))
        }
        val packed = ConfigStore.packForStorage(configs)
        val plain = ConfigStore.serializeAll(configs)
        assertTrue("packed ${packed.length} vs plain " +
            "${plain.length}", packed.length < plain.length / 5)
        val restored = ConfigStore.unpackFromStorage(packed)
        assertEquals(configs.size, restored.size)
        assertEquals(configs[42].host, restored[42].host)
        assertEquals(raw, restored[42].raw)
        // Legacy uncompressed store still readable.
        assertEquals(configs.size,
            ConfigStore.unpackFromStorage(plain).size)
    }
}

class Poly1305LimbTest {
    @Test fun limbMatchesBigIntegerReference() {
        val rnd = java.security.SecureRandom()
        for (len in listOf(0, 1, 15, 16, 17, 31, 32, 63, 64,
                100, 255, 1280, 4097)) {
            repeat(20) {
                val key = ByteArray(32).also { rnd.nextBytes(it) }
                val msg = ByteArray(len).also { rnd.nextBytes(it) }
                assertArrayEquals("len=$len",
                    app.kaveh.vpn.core.ChaChaPoly
                        .poly1305MacReference(key, msg),
                    app.kaveh.vpn.core.ChaChaPoly
                        .poly1305Mac(key, msg))
            }
        }
    }

    @Test fun chaChaPolyRoundTripAndTamper() {
        val rnd = java.security.SecureRandom()
        val key = ByteArray(32).also { rnd.nextBytes(it) }
        for (len in listOf(0, 1, 64, 1280)) {
            val plain = ByteArray(len).also { rnd.nextBytes(it) }
            val ct = app.kaveh.vpn.core.ChaChaPoly.encrypt(
                key, 42, ByteArray(0), plain)
            assertArrayEquals(plain,
                app.kaveh.vpn.core.ChaChaPoly.decrypt(
                    key, 42, ByteArray(0), ct))
            if (ct.isNotEmpty()) {
                val bad = ct.copyOf()
                bad[bad.size - 1] =
                    (bad[bad.size - 1].toInt() xor 1).toByte()
                assertNull(app.kaveh.vpn.core.ChaChaPoly.decrypt(
                    key, 42, ByteArray(0), bad))
            }
        }
    }
}
