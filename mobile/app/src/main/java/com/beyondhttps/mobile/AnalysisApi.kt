package com.beyondhttps.mobile

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

data class AnalysisOptions(
    val urlscan: Boolean      = false,
    val safeBrowsing: Boolean = false,
    val domainAge: Boolean    = false,
    val urlvet: Boolean       = false,
    val groq: Boolean         = true,   // on by default — Groq is free and fast
)

data class RiskSignal(val code: String, val summary: String, val points: Int)
data class AnalysisSource(val name: String, val status: String, val detail: String?)
data class LinkAssessment(
    val verdict: String,
    val riskScore: Int,
    val confidence: String,
    val signals: List<RiskSignal>,
    val sources: List<AnalysisSource>,
    val recommendation: String,
    val aiExplanation: String?,
    val checkedAt: String,
)

object AnalysisApi {
    // Local backend — same machine as the Chrome extension.
    // Change to https://beyond-https.vercel.app for a deployed backend.
    private const val API_BASE_URL = "http://10.0.2.2:8000"

    suspend fun analyze(url: String, options: AnalysisOptions): LinkAssessment =
        withContext(Dispatchers.IO) {
            val connection = (URL("$API_BASE_URL/v1/analyze-link").openConnection() as HttpURLConnection).apply {
                requestMethod  = "POST"
                connectTimeout = 15_000
                readTimeout    = 45_000
                doOutput       = true
                useCaches      = false
                setRequestProperty("Accept",       "application/json")
                setRequestProperty("Content-Type", "application/json; charset=utf-8")
            }
            try {
                val body = JSONObject()
                    .put("url",                       url)
                    .put("include_urlscan",           options.urlscan)
                    .put("include_google_safe_browsing", options.safeBrowsing)
                    .put("include_domain_age",        options.domainAge)
                    .put("include_urlvet",            options.urlvet)
                    .put("include_groq_explanation",  options.groq)
                connection.outputStream.use { it.write(body.toString().toByteArray(Charsets.UTF_8)) }

                val status       = connection.responseCode
                val responseText = (if (status in 200..299) connection.inputStream else connection.errorStream)
                    ?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
                val json = try { JSONObject(responseText) } catch (_: Exception) { JSONObject() }

                if (status !in 200..299) {
                    val detail = json.optString("detail").ifBlank { "Analysis service returned HTTP $status." }
                    throw IllegalStateException(detail)
                }
                json.toAssessment()
            } finally {
                connection.disconnect()
            }
        }

    private fun JSONObject.toAssessment(): LinkAssessment {
        val signals = (optJSONArray("signals") ?: JSONArray()).let { arr ->
            (0 until arr.length()).mapNotNull { i ->
                arr.optJSONObject(i)?.let {
                    RiskSignal(it.optString("code"), it.optString("summary"), it.optInt("points"))
                }
            }
        }
        val sources = (optJSONArray("sources") ?: JSONArray()).let { arr ->
            (0 until arr.length()).mapNotNull { i ->
                arr.optJSONObject(i)?.let {
                    AnalysisSource(it.optString("name"), it.optString("status"),
                        it.optString("detail").takeUnless(String::isBlank))
                }
            }
        }
        return LinkAssessment(
            verdict       = optString("verdict",        "unknown"),
            riskScore     = optInt("risk_score"),
            confidence    = optString("confidence",     "low"),
            signals       = signals,
            sources       = sources,
            recommendation = optString("recommendation", "No recommendation was returned."),
            aiExplanation = optString("ai_explanation").takeUnless(String::isBlank),
            checkedAt     = optString("checked_at"),
        )
    }
}
