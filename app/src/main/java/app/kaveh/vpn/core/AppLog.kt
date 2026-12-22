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
    private val entries = ArrayDeque<String>()
    private val fmt = SimpleDateFormat("HH:mm:ss", Locale.US)

    @Synchronized
    fun add(message: String) {
        val clean = sanitize(message).trim()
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
            return parts[0] + ".•••.•••." + parts[3]
        if (parts.size >= 2)
            return parts[0].take(2) + "•••." + parts.last()
        return h.take(2) + "•••"
    }

    fun sanitize(s: String): String {
        var out = s
        // Xray core error messages echo the Shadowsocks 2022
        // key verbatim ("invalid key: <key>"); a 24-char
        // aes-128 key is under the long-blob threshold below
        // and would leak into the log screen / copied log.
        out = out.replace(
            Regex("(?i)(invalid key\\s*[:=]\\s*)\\S+"), "$1•••")
        // Authorization header, any scheme (Basic creds are
        // short base64, under the long-blob threshold below).
        out = out.replace(
            Regex("(?i)(authorization\\s*[:=]\\s*)" +
                "(?:basic|bearer|token)?\\s*\\S+"), "$1•••")
        out = out.replace(
            Regex("(?i)\\b(basic|bearer)\\s+[A-Za-z0-9+/=_-]{4,}"),
            "$1 •••")
        // Quoted secret values (may contain spaces).
        out = out.replace(
            Regex("(?i)(password|passwd|psk|token|secret|otp|uuid|" +
                "username|user)\\s*[:=]\\s*(\"[^\"]*\"|'[^']*')"),
            "$1=•••")
        // Unquoted password-like values: redact to end of line.
        // A password may contain spaces, and guessing where it
        // ends risks leaking the tail; losing the rest of the
        // log line is the safe trade.
        out = out.replace(
            Regex("(?i)(password|passwd|psk|secret)\\s*[:=]\\s*.+"),
            "$1=•••")
        // key=value / key: value secrets and usernames.
        out = out.replace(
            Regex("(?i)(password|passwd|psk|token|secret|otp|uuid|" +
                "username|user)\\s*[:=]\\s*\\S+"), "$1=•••")
        // credentials inside links: scheme://user:pass@host and
        // scheme://uuid@host
        out = out.replace(
            Regex("([a-z][a-z0-9+.-]*://)[^/@\\s]+@"), "$1•••@")
        // long hex/base64 blobs (keys)
        out = out.replace(Regex("[A-Za-z0-9+/=_-]{40,}"), "•••")
        return out
    }
}
