package com.beyondhttps.mobile

import java.net.URI

object UrlExtractor {
    private val candidatePattern = Regex(
        """(?i)(?:https?://|www\.)[^\s<>"']+|(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}(?:/[^\s<>"']*)?"""
    )

    fun extract(text: String, maxLinks: Int = 10): List<String> {
        if (text.length > 20_000) return emptyList()
        val found = linkedSetOf<String>()
        candidatePattern.findAll(text).forEach { match ->
            if (found.size >= maxLinks) return@forEach
            if (match.range.first > 0 && text[match.range.first - 1] == '@') return@forEach
            val candidate = match.value.trimEnd('.', ',', ';', ':', '!', '?', ')', ']', '}')
            val normalized = if (candidate.startsWith("www.", ignoreCase = true)) {
                "https://$candidate"
            } else if (!candidate.startsWith("http://", true) && !candidate.startsWith("https://", true)) {
                "https://$candidate"
            } else candidate
            try {
                val uri = URI(normalized)
                if (uri.scheme in setOf("http", "https") && !uri.host.isNullOrBlank() && uri.userInfo == null) {
                    found += uri.toASCIIString()
                }
            } catch (_: Exception) {
                // Ignore malformed candidates and continue to the next URL.
            }
        }
        return found.toList()
    }

    fun withoutQueryValues(url: String): String {
        val noFragment = url.substringBefore('#')
        val queryIndex = noFragment.indexOf('?')
        if (queryIndex < 0) return noFragment
        val prefix = noFragment.substring(0, queryIndex)
        val query = noFragment.substring(queryIndex + 1)
        if (query.isEmpty()) return prefix
        val safeQuery = query.split('&')
            .filter { it.isNotEmpty() }
            .joinToString("&") { it.substringBefore('=') + "=" }
        return if (safeQuery.isEmpty()) prefix else "$prefix?$safeQuery"
    }

    private val shortenerHosts = setOf(
        "bit.ly", "tinyurl.com", "t.co", "is.gd", "buff.ly", "ow.ly", "cutt.ly", "qr.me", "qrco.de", "rebrand.ly", "tiny.cc",
        "rzp.io", "forms.gle", "linktr.ee"
    )

    fun isShortenedUrl(url: String): Boolean {
        return try {
            val host = URI(url).host?.lowercase() ?: return false
            shortenerHosts.any { host == it || host.endsWith(".$it") }
        } catch (_: Exception) {
            false
        }
    }
}
