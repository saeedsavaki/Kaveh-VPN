package app.kaveh.vpn.core

import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * In-app connection/error log (Saeid approved the feature).
 * Ring buffer, newest last. Credentials are stripped before
 * anything is stored: passwords, PSKs, tokens and UUIDs in
 * links must never appear in the log screen or a copied log.
 */
object AppLog {
    private const val MAX = 200
    /** Per-entry cap: one huge core error / profile dump must
     *  not bloat the ring or a copied log. */
    const val MAX_ENTRY_CHARS = 2048
    private val entries = ArrayDeque<String>()
    private val fmt = SimpleDateFormat("HH:mm:ss", Locale.US)

    @Synchronized
    fun add(message: String) {
        val clean = sanitize(CoreLogMask.mask(message)).trim().let {
            if (it.length > MAX_ENTRY_CHARS)
                it.take(MAX_ENTRY_CHARS) + "…" else it }
        if (clean.isEmpty()) return
        entries.addLast("${fmt.format(Date())}  $clean")
        while (entries.size > MAX) entries.removeFirst()
    }

    @Synchronized
    fun all(): List<String> = entries.toList()

    @Synchronized
    fun clear() = entries.clear()

    /** Mask a server host for diagnostic logs: enough to tell
     *  two servers apart, never the full address. IPv4 keeps
     *  the first octet, a domain keeps its first label's first
     *  two chars + TLD, IPv6 keeps the first group. */
    fun maskHost(host: String): String {
        val h = host.trim().trim('[', ']')
        if (h.isEmpty()) return "؟"
        if (h.count { it == ':' } >= 2)
            return h.substringBefore(':') + ":•••"
        val parts = h.split('.')
        if (parts.size == 4 && parts.all {
                it.toIntOrNull() in 0..255 })
            // First octet only: first+last narrowed a
            // server to 256 candidates.
            return parts[0] + ".•••.•••.•••"
        if (parts.size >= 2)
            return parts[0].take(2) + "•••." + parts.last()
        return h.take(2) + "•••"
    }

    fun sanitize(s: String): String {
        var out = s
        // PEM private-key blocks, whole block.
        out = out.replace(
            Regex("(?s)-----BEGIN [^-]*PRIVATE KEY-----.*?" +
                "-----END [^-]*PRIVATE KEY-----"), "•••")
        // Xray core error messages echo the Shadowsocks 2022
        // key verbatim ("invalid key: <key>"); a 24-char
        // aes-128 key is under the long-blob threshold below
        // and would leak into the log screen / copied log.
        out = out.replace(
            Regex("(?i)(invalid key\\s*[:=]\\s*)\\S+"), "$1•••")
        // Authorization / Cookie headers to end of line:
        // Digest carries username=/response= params after
        // the scheme, cookies carry many pairs; eating only
        // the first token leaked the rest.
        out = out.replace(
            Regex("(?i)(authorization|proxy-authorization|" +
                "cookie|set-cookie)\\s*[:=].*"), "$1=•••")
        out = out.replace(
            Regex("(?i)\\b(basic|bearer|digest)\\s+" +
                "[A-Za-z0-9+/=_-]{4,}"), "$1 •••")
        // Secret keys, incl. JSON-quoted keys/values
        // ("password":"x", "apiKey": "x") and pass/pwd/
        // api-key/private-key spellings. Longest first so
        // "password" is not eaten as "pass".
        val keys = "password|passwd|passphrase|pass|pwd|psk|" +
            "access[_-]?token|refresh[_-]?token|id[_-]?token|" +
            "auth[_-]?token|token|secret[_-]?key|secret|" +
            "api[_-]?key|apikey|x-api-key|private[_-]?key|" +
            "preshared[_-]?key|client[_-]?secret|otp|uuid|" +
            "username|user|cnonce|response|auth|credential|" +
            "credentials"
        // Quoted secret values (may contain spaces).
        out = out.replace(
            Regex("(?i)\"?\\b($keys)\\b\"?\\s*[:=]\\s*" +
                "(\"[^\"]*\"|'[^']*')"),
            "$1=•••")
        // Bare UUIDs anywhere.
        out = out.replace(
            Regex("(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-" +
                "[0-9a-f]{4}-[0-9a-f]{12}"), "•••")
        // Unquoted password-like values: redact to end of
        // line (may contain spaces; guessing the end risks
        // leaking the tail).
        out = out.replace(
            Regex("(?i)\"?\\b(password|passwd|passphrase|" +
                "pass|pwd|psk|secret|private[_-]?key)\\b\"?" +
                "\\s*[:=]\\s*.+"), "$1=•••")
        // key=value / key: value secrets and usernames.
        out = out.replace(
            Regex("(?i)\"?\\b($keys)\\b\"?\\s*[:=]\\s*\\S+"),
            "$1=•••")
        // credentials inside links: scheme://user:pass@host
        out = out.replace(
            Regex("([a-z][a-z0-9+.-]*://)[^/@\\s]+@"), "$1•••@")
        // long hex/base64 blobs (keys)
        out = out.replace(Regex("[A-Za-z0-9+/=_-]{40,}"), "•••")
        return out
    }

}
