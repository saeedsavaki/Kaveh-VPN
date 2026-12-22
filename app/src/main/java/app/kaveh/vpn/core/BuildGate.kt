package app.kaveh.vpn.core

/**
 * Pre-start validation of the generated Xray JSON
 * (engineering reference: LxBox's config build gate,
 * reimplemented in Kaveh's own code; LxBox is GPL-3.0,
 * see THIRD_PARTY_NOTICES.md).
 *
 * A generated config with a duplicate tag, a rule pointing
 * at an outbound that does not exist, or a dialerProxy
 * naming a missing/self outbound used to reach the core
 * and die there with an English core error at connect
 * time. The gate catches that shape before start and
 * reports it in plain Persian. It validates structure and
 * references only; protocol semantics stay with the
 * builder's own checks and the core.
 */
object BuildGate {

    /** All structural problems found, empty = valid. */
    fun validate(json: String): List<String> {
        val root = MiniJson.parseObject(json)
            ?: return listOf("کانفیگ ساخته‌شده JSON معتبر نیست")
        val errors = mutableListOf<String>()

        fun maps(v: Any?): List<Map<String, Any?>> =
            (v as? List<*>)?.mapNotNull {
                @Suppress("UNCHECKED_CAST")
                it as? Map<String, Any?>
            } ?: emptyList()

        val outbounds = maps(root["outbounds"])
        if (outbounds.isEmpty())
            errors += "کانفیگ هیچ خروجی‌ای ندارد"
        val outboundTags = mutableListOf<String>()
        for (o in outbounds) {
            val tag = (o["tag"] as? String)?.takeIf {
                it.isNotBlank() }
            if (tag == null) {
                errors += "یک خروجی بدون اسم (tag) هست"
                continue
            }
            if (tag in outboundTags)
                errors += "اسم خروجی تکراری است: $tag"
            outboundTags += tag
            if ((o["protocol"] as? String).isNullOrBlank())
                errors += "خروجی $tag پروتکل ندارد"
        }
        val outboundSet = outboundTags.toSet()

        val inboundTags = mutableSetOf<String>()
        for (i in maps(root["inbounds"])) {
            val tag = (i["tag"] as? String)?.takeIf {
                it.isNotBlank() } ?: continue
            if (!inboundTags.add(tag))
                errors += "اسم ورودی تکراری است: $tag"
        }

        // DNS server tags are legal inboundTag references in
        // routing rules (dns-module / dns-ir upstream rules).
        val dns = root["dns"] as? Map<*, *>
        val dnsTags = mutableSetOf<String>()
        (dns?.get("tag") as? String)?.let { dnsTags += it }
        val dnsServers = dns?.get("servers") as? List<*>
        if (dns != null && dnsServers.isNullOrEmpty())
            errors += "بخش DNS هیچ سروری ندارد"
        for (s in dnsServers.orEmpty()) {
            when (s) {
                is String -> if (s.isBlank())
                    errors += "سرور DNS خالی هست"
                is Map<*, *> -> {
                    (s["tag"] as? String)?.let { dnsTags += it }
                    if ((s["address"] as? String).isNullOrBlank())
                        errors += "سرور DNS بدون آدرس هست"
                }
                else -> errors += "سرور DNS شکل معتبر ندارد"
            }
        }

        val routing = root["routing"] as? Map<*, *>
        val balancerTags = mutableSetOf<String>()
        for (b in maps(routing?.get("balancers"))) {
            val tag = (b["tag"] as? String)?.takeIf {
                it.isNotBlank() } ?: continue
            if (!balancerTags.add(tag))
                errors += "اسم بالانسر تکراری است: $tag"
            val selectors = (b["selector"] as? List<*>)
                ?.mapNotNull { it as? String }.orEmpty()
            if (selectors.isEmpty() ||
                selectors.none { sel ->
                    outboundSet.any { it.startsWith(sel) } })
                errors += "بالانسر $tag به هیچ خروجی‌ای نمی‌رسد"
            (b["fallbackTag"] as? String)?.let { fb ->
                if (fb !in outboundSet)
                    errors += "خروجی پشتیبان بالانسر $tag نیست: $fb"
            }
        }

        for (r in maps(routing?.get("rules"))) {
            (r["outboundTag"] as? String)?.let { t ->
                if (t !in outboundSet)
                    errors += "قانون مسیریابی به خروجی ناموجود می‌رود: $t"
            }
            (r["balancerTag"] as? String)?.let { t ->
                if (t !in balancerTags)
                    errors += "قانون مسیریابی به بالانسر ناموجود می‌رود: $t"
            }
            for (t in (r["inboundTag"] as? List<*>)
                ?.mapNotNull { it as? String }.orEmpty()) {
                if (t !in inboundTags && t !in dnsTags)
                    errors += "قانون مسیریابی ورودی ناموجود دارد: $t"
            }
        }

        // dialerProxy anywhere inside an outbound (incl.
        // xhttp downloadSettings) must name another existing
        // outbound; a self-dial or missing hop is a loop /
        // dead connect the core only reports at dial time.
        fun walkDialers(v: Any?, owner: String) {
            when (v) {
                is Map<*, *> -> for ((k, value) in v) {
                    if (k == "dialerProxy") {
                        // A non-string/blank dialerProxy used
                        // to pass the gate untouched and die
                        // inside the core; direct/block/dns-out
                        // exist as outbounds but dialing through
                        // them bypasses the chain (or blackholes
                        // the traffic) instead of chaining.
                        if (value !is String ||
                            value.isBlank())
                            errors += "خروجی $owner dialerProxy معتبر ندارد"
                        else if (value == owner)
                            errors += "خروجی $owner از خودش رد می‌شود"
                        else if (value in setOf("direct",
                                "block", "dns-out"))
                            errors += "خروجی $owner از «$value» رد می‌شود؛ زنجیره دور زده می‌شود"
                        else if (value !in outboundSet)
                            errors += "خروجی $owner به هاپ ناموجود وصل است: $value"
                    } else walkDialers(value, owner)
                }
                is List<*> -> v.forEach { walkDialers(it, owner) }
            }
        }
        for (o in outbounds) {
            val tag = o["tag"] as? String ?: continue
            walkDialers(o, tag)
        }
        return errors.distinct()
    }

    /** The JSON unchanged when valid; Persian error otherwise. */
    fun requireValid(json: String): String {
        val errors = validate(json)
        if (errors.isNotEmpty())
            throw IllegalArgumentException(errors.first())
        return json
    }
}
