package app.kaveh.vpn

import app.kaveh.vpn.core.ConfigParser
import app.kaveh.vpn.core.XrayConfigBuilder
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

/** Builder output must be valid JSON for every protocol.
 *  Regression: VLESS/Hy2 templates carried an extra brace and
 *  the core refused the whole config (found 2026-12-21 by
 *  feeding builder output to desktop Xray 26.11.9). */
class BuilderJsonValidTest {
    private fun assertValidJson(json: String, label: String) {
        val stack = ArrayDeque<Char>()
        var inStr = false
        var esc = false
        for (ch in json) {
            if (inStr) {
                if (esc) esc = false
                else if (ch == '\\') esc = true
                else if (ch == '"') inStr = false
                continue
            }
            when (ch) {
                '"' -> inStr = true
                '{', '[' -> stack.addLast(ch)
                '}' -> assertTrue("$label: stray }",
                    stack.removeLastOrNull() == '{')
                ']' -> assertTrue("$label: stray ]",
                    stack.removeLastOrNull() == '[')
            }
        }
        assertTrue("$label: unbalanced", stack.isEmpty() && !inStr)
        assertTrue("$label: empty array element",
            !json.contains(",]") && !json.contains(",}"))
    }

    @Test fun allProtocolsValidJson() {
        val uuid = "11111111-2222-3333-4444-555555555555"
        val links = listOf(
            "vless://$uuid@127.0.0.1:10001?encryption=none&type=tcp#t",
            "vless://$uuid@127.0.0.1:10001?encryption=none&flow=xtls-rprx-vision&security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=ab12&sni=example.com&type=tcp#t",
            "vmess://$uuid@127.0.0.1:10002?type=tcp#t",
            "trojan://pass123@127.0.0.1:10003?security=none&type=tcp#t",
            "ss://" + Base64.getUrlEncoder().withoutPadding()
                .encodeToString("aes-256-gcm:pass123".toByteArray()) +
                "@127.0.0.1:10004#t",
            "hysteria2://pass123@127.0.0.1:10005?sni=localhost#t",
            "hysteria2://pass123@127.0.0.1:10005?sni=localhost&obfs=salamander&obfs-password=obfspass#t",
            "socks5://user:pass@127.0.0.1:1080#t",
            "https://user:pass@127.0.0.1:8443#t",
            "wireguard://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" +
                "@127.0.0.1:10006?publickey=" +
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" +
                "&address=172.16.0.2/32#t",
        )
        for (link in links) {
            val cfg = ConfigParser.parseLink(link)
                ?: error("parse failed: $link")
            assertValidJson(XrayConfigBuilder.build(cfg), link)
            assertValidJson(XrayConfigBuilder.build(cfg,
                fragment = true, mux = true, noise = true,
                sharing = true, sharingUser = "kaveh",
                sharingPass = "secret123456"), "$link opts")
        }
    }
}
