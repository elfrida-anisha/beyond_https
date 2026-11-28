package com.beyondhttps.mobile

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject

data class SavedCheck(val url: String, val verdict: String, val riskScore: Int, val checkedAt: Long)

object LocalHistory {
    private const val PREFS = "beyond_https_local_history"
    private const val KEY_ITEMS = "items"
    private const val LIMIT = 30

    fun read(context: Context): List<SavedCheck> {
        val raw = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(KEY_ITEMS, "[]") ?: "[]"
        return try {
            val array = JSONArray(raw)
            (0 until array.length()).mapNotNull { index ->
                array.optJSONObject(index)?.let {
                    SavedCheck(it.optString("url"), it.optString("verdict"), it.optInt("score"), it.optLong("time"))
                }
            }
        } catch (_: Exception) {
            emptyList()
        }
    }

    fun add(context: Context, url: String, assessment: LinkAssessment): List<SavedCheck> {
        val entry = SavedCheck(UrlExtractor.withoutQueryValues(url), assessment.verdict, assessment.riskScore, System.currentTimeMillis())
        val updated = (listOf(entry) + read(context).filterNot { it.url == entry.url }).take(LIMIT)
        val array = JSONArray()
        updated.forEach { item ->
            array.put(JSONObject().put("url", item.url).put("verdict", item.verdict).put("score", item.riskScore).put("time", item.checkedAt))
        }
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putString(KEY_ITEMS, array.toString()).apply()
        return updated
    }

    fun clear(context: Context) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().remove(KEY_ITEMS).apply()
    }
}
