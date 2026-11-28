package com.beyondhttps.mobile

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.launch

// ── Palette (matches Chrome extension) ──────────────────────────────────────
private val BgDark      = Color(0xFF08090D)
private val Surface1    = Color(0xFF0F1218)
private val Surface2    = Color(0xFF161B25)
private val Accent      = Color(0xFF00FFB2)
private val AccentDim   = Color(0x2200FFB2)
private val TextPri     = Color(0xFFF8FAFC)
private val TextSec     = Color(0xFF8B9BB4)
private val Red         = Color(0xFFF43F5E)
private val RedDim      = Color(0x33F43F5E)
private val Amber       = Color(0xFFFBBF24)
private val AmberDim    = Color(0x33FBBF24)
private val Blue        = Color(0xFF38BDF8)
private val BlueDim     = Color(0x1A38BDF8)
private val Border      = Color(0x1AFFFFFF)

private fun verdictColor(v: String) = when (v.lowercase()) {
    "high"    -> Red;  "caution" -> Amber;  "low" -> Accent;  else -> TextSec
}
private fun verdictBg(v: String) = when (v.lowercase()) {
    "high"    -> RedDim;  "caution" -> AmberDim;  "low" -> AccentDim;  else -> Surface2
}
private fun verdictLabel(v: String) = when (v.lowercase()) {
    "high"    -> "⚠  HIGH RISK";  "caution" -> "●  CAUTION";  "low" -> "✓  SAFE";  else -> "UNKNOWN"
}

// ── Scoring text signals ─────────────────────────────────────────────────────
/** Rough on-device message risk from text rule hits: each rule = +20 pts, capped at 80 */
private fun textRiskScore(signals: List<MessageSignal>): Int = (signals.size * 20).coerceAtMost(80)
private fun textVerdict(score: Int): String = when {
    score >= 60 -> "high";  score >= 30 -> "caution";  else -> "low"
}

// ── Activity ─────────────────────────────────────────────────────────────────
class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent { BeyondHttpsApp(intent) }
    }

    // Called when app is already running and receives a share intent
    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        // Recompose with the new intent so LaunchedEffect sees fresh text
        setContent { BeyondHttpsApp(intent) }
    }
}

// ── Root screen ───────────────────────────────────────────────────────────────
@Composable
private fun BeyondHttpsApp(incoming: Intent?) {
    val context    = LocalContext.current
    val clipboard  = LocalClipboardManager.current
    val scope      = rememberCoroutineScope()

    // Seed from share intent — read once at composition entry
    val sharedIn   = remember(incoming) { sharedText(incoming).take(20_000) }

    var message    by remember(sharedIn) { mutableStateOf(sharedIn) }
    var groq       by remember { mutableStateOf(true) }
    var urlscan    by remember { mutableStateOf(false) }
    var safeBrowse by remember { mutableStateOf(false) }
    var domainAge  by remember { mutableStateOf(false) }
    var includeQ   by remember { mutableStateOf(false) }

    var linkResult by remember { mutableStateOf<LinkAssessment?>(null) }
    var saved      by remember { mutableStateOf(false) }
    var loading    by remember { mutableStateOf(false) }
    var error      by remember { mutableStateOf<String?>(null) }
    var history    by remember { mutableStateOf(LocalHistory.read(context)) }

    // Derived state
    val links        = remember(message) { UrlExtractor.extract(message) }
    val textSignals  = remember(message) { MessageRules.inspect(message) }
    val hasShortened = remember(links)   { links.any { UrlExtractor.isShortenedUrl(it) } }
    val textScore    = remember(textSignals) { textRiskScore(textSignals) }
    val textVerdict  = remember(textScore)   { textVerdict(textScore) }

    // Auto-scan: when text arrives via share AND has a URL, immediately scan first link
    LaunchedEffect(sharedIn) {
        if (sharedIn.isBlank()) return@LaunchedEffect
        val firstLink = UrlExtractor.extract(sharedIn).firstOrNull() ?: return@LaunchedEffect
        val url = if (includeQ) firstLink else UrlExtractor.withoutQueryValues(firstLink)
        loading = true; error = null; linkResult = null; saved = false
        try {
            linkResult = AnalysisApi.analyze(url, AnalysisOptions(urlscan, safeBrowse, domainAge, false, groq))
        } catch (e: Exception) {
            error = e.message ?: "Could not reach the analysis service."
        } finally { loading = false }
    }

    fun scanLink(url: String) {
        val target = if (includeQ) url else UrlExtractor.withoutQueryValues(url)
        loading = true; error = null; linkResult = null; saved = false
        scope.launch {
            try {
                linkResult = AnalysisApi.analyze(target, AnalysisOptions(urlscan, safeBrowse, domainAge, false, groq))
            } catch (e: Exception) {
                error = e.message ?: "Could not reach the analysis service."
            } finally { loading = false }
        }
    }

    // ── Layout ────────────────────────────────────────────────────────────────
    Box(Modifier.fillMaxSize().background(BgDark)) {
        Column(
            Modifier.fillMaxSize().verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 20.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {

            // ── Header ──────────────────────────────────────────────────────
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Box(
                    Modifier.size(44.dp).clip(RoundedCornerShape(12.dp))
                        .background(AccentDim).border(1.dp, Accent.copy(0.4f), RoundedCornerShape(12.dp)),
                    contentAlignment = Alignment.Center
                ) {
                    Text("B", color = Accent, fontSize = 22.sp, fontWeight = FontWeight.Black, fontFamily = FontFamily.Monospace)
                }
                Column {
                    Text("BEYOND HTTPS", color = Accent, fontSize = 11.sp, fontWeight = FontWeight.ExtraBold,
                        letterSpacing = 0.1.sp, fontFamily = FontFamily.Monospace)
                    Text("Phishing & threat scanner", color = TextSec, fontSize = 13.sp)
                }
            }

            // ── Message box ─────────────────────────────────────────────────
            DarkCard {
                Text("MESSAGE", color = TextSec, fontSize = 10.sp, fontWeight = FontWeight.ExtraBold,
                    letterSpacing = 0.1.sp, fontFamily = FontFamily.Monospace)
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = message,
                    onValueChange = {
                        message = it.take(20_000)
                        linkResult = null; error = null; saved = false
                    },
                    modifier = Modifier.fillMaxWidth(),
                    placeholder = { Text("Paste message, link, or share from any app…", color = TextSec, fontSize = 13.sp) },
                    minLines = 3, maxLines = 8,
                    colors = outlinedFieldColors(),
                    shape = RoundedCornerShape(10.dp),
                )
                Spacer(Modifier.height(8.dp))
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                    ChipBtn("Paste") {
                        val clip = clipboard.getText()?.text ?: ""
                        if (clip.isNotBlank()) { message = clip.take(20_000); linkResult = null; error = null; saved = false }
                    }
                }
            }

            // ── Text-only risk summary (even without links) ──────────────────
            if (textSignals.isNotEmpty()) {
                val vc = verdictColor(textVerdict)
                val vb = verdictBg(textVerdict)
                DarkCard(borderColor = vc.copy(0.45f)) {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Text("MESSAGE RISK", color = TextSec, fontSize = 10.sp, fontWeight = FontWeight.ExtraBold,
                            letterSpacing = 0.1.sp, fontFamily = FontFamily.Monospace)
                        Box(Modifier.clip(RoundedCornerShape(6.dp)).background(vb).padding(horizontal = 10.dp, vertical = 4.dp)) {
                            Text(verdictLabel(textVerdict), color = vc, fontSize = 11.sp,
                                fontWeight = FontWeight.ExtraBold, fontFamily = FontFamily.Monospace)
                        }
                    }
                    Spacer(Modifier.height(10.dp))
                    // Score bar
                    ScoreBar(textScore, vc)
                    Spacer(Modifier.height(12.dp))
                    textSignals.forEach { sig ->
                        Row(
                            Modifier.fillMaxWidth().padding(vertical = 2.dp)
                                .clip(RoundedCornerShape(7.dp)).background(Surface2)
                                .padding(horizontal = 10.dp, vertical = 8.dp),
                            horizontalArrangement = Arrangement.spacedBy(10.dp), verticalAlignment = Alignment.Top
                        ) {
                            Text("▸", color = Amber, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                            Column(Modifier.weight(1f)) {
                                Text(sig.title, color = TextPri, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                                Text(sig.explanation, color = TextSec, fontSize = 12.sp, lineHeight = 17.sp)
                            }
                        }
                        Spacer(Modifier.height(4.dp))
                    }
                    Text("These patterns can appear in real messages too — they are clues, not proof.",
                        color = TextSec, fontSize = 11.sp)
                }
            } else if (message.isNotBlank() && links.isEmpty()) {
                DarkCard {
                    Text("✓  No suspicious wording patterns found.", color = Accent, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                    Text("That does not prove the message is safe.", color = TextSec, fontSize = 12.sp)
                }
            }

            // ── Shortened link banner ────────────────────────────────────────
            if (hasShortened) {
                DarkCard(borderColor = Amber.copy(0.4f)) {
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp), verticalAlignment = Alignment.Top) {
                        Text("🔍", fontSize = 18.sp)
                        Column {
                            Text("Shortened link detected", color = Amber, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                            Text("The true destination is hidden — scanner will follow the redirect.",
                                color = TextSec, fontSize = 12.sp)
                        }
                    }
                }
            }

            // ── Link scanner ─────────────────────────────────────────────────
            if (links.isNotEmpty()) {
                DarkCard {
                    Text("LINKS  (${links.size} found)", color = TextSec, fontSize = 10.sp,
                        fontWeight = FontWeight.ExtraBold, letterSpacing = 0.1.sp, fontFamily = FontFamily.Monospace)
                    Spacer(Modifier.height(8.dp))

                    // One tap-to-scan button per link — no checkbox selection needed
                    links.forEach { link ->
                        Row(
                            Modifier.fillMaxWidth().padding(vertical = 3.dp)
                                .clip(RoundedCornerShape(9.dp)).background(Surface2)
                                .border(1.dp, Border, RoundedCornerShape(9.dp))
                                .padding(horizontal = 12.dp, vertical = 10.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(link, color = TextSec, fontSize = 11.sp, maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f).padding(end = 8.dp),
                                fontFamily = FontFamily.Monospace)
                            ChipBtn("Scan") { scanLink(link) }
                        }
                    }

                    // Options
                    Spacer(Modifier.height(10.dp))
                    Text("OPTIONS", color = TextSec, fontSize = 10.sp, fontWeight = FontWeight.ExtraBold,
                        letterSpacing = 0.1.sp, fontFamily = FontFamily.Monospace)
                    Spacer(Modifier.height(6.dp))
                    ToggleRow("AI explanation (Groq)", groq)         { groq = it }
                    ToggleRow("URLScan.io reports",   urlscan)       { urlscan = it }
                    ToggleRow("Google Safe Browsing", safeBrowse)    { safeBrowse = it }
                    ToggleRow("Domain age (RDAP)",    domainAge)     { domainAge = it }
                    ToggleRow("Include URL query values", includeQ)  { includeQ = it }
                }
            }

            // ── Loading ──────────────────────────────────────────────────────
            if (loading) {
                Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                    Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        CircularProgressIndicator(color = Accent, modifier = Modifier.size(32.dp))
                        Text("Scanning…", color = TextSec, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                    }
                }
            }

            // ── Error ────────────────────────────────────────────────────────
            error?.let {
                DarkCard(borderColor = Red.copy(0.4f)) {
                    Text("ERROR", color = Red, fontSize = 10.sp, fontWeight = FontWeight.ExtraBold,
                        letterSpacing = 0.1.sp, fontFamily = FontFamily.Monospace)
                    Spacer(Modifier.height(4.dp))
                    Text(it, color = TextPri, fontSize = 13.sp)
                    Spacer(Modifier.height(6.dp))
                    Text("Is the backend running? Check AnalysisApi.kt for the server URL.",
                        color = TextSec, fontSize = 11.sp)
                }
            }

            // ── Link assessment result ────────────────────────────────────────
            linkResult?.let { r ->
                val vc = verdictColor(r.verdict)
                val vb = verdictBg(r.verdict)
                DarkCard(borderColor = vc.copy(0.5f)) {
                    // Header row
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically) {
                        Box(Modifier.clip(RoundedCornerShape(6.dp)).background(vb).padding(horizontal = 10.dp, vertical = 4.dp)) {
                            Text(verdictLabel(r.verdict), color = vc, fontSize = 12.sp,
                                fontWeight = FontWeight.ExtraBold, fontFamily = FontFamily.Monospace)
                        }
                        Text("${r.riskScore}/100", color = vc, fontSize = 24.sp,
                            fontWeight = FontWeight.Black, fontFamily = FontFamily.Monospace)
                    }
                    Spacer(Modifier.height(10.dp))
                    ScoreBar(r.riskScore, vc)
                    Spacer(Modifier.height(6.dp))
                    Text(r.confidence.uppercase() + " CONFIDENCE", color = TextSec, fontSize = 10.sp,
                        fontFamily = FontFamily.Monospace, fontWeight = FontWeight.ExtraBold, letterSpacing = 0.08.sp)
                    Spacer(Modifier.height(8.dp))
                    Text(r.recommendation, color = TextPri, fontSize = 13.sp, lineHeight = 20.sp)

                    // Signals
                    if (r.signals.isNotEmpty()) {
                        Spacer(Modifier.height(12.dp))
                        Text("SIGNALS", color = TextSec, fontSize = 10.sp, fontWeight = FontWeight.ExtraBold,
                            letterSpacing = 0.1.sp, fontFamily = FontFamily.Monospace)
                        Spacer(Modifier.height(6.dp))
                        r.signals.forEach { sig ->
                            Row(
                                Modifier.fillMaxWidth().padding(vertical = 2.dp)
                                    .clip(RoundedCornerShape(7.dp)).background(Surface2)
                                    .padding(horizontal = 10.dp, vertical = 7.dp),
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Text(sig.summary, color = TextPri, fontSize = 12.sp, modifier = Modifier.weight(1f))
                                Text(if (sig.points > 0) "+${sig.points}" else "${sig.points}",
                                    color = if (sig.points > 0) Amber else Accent, fontSize = 12.sp,
                                    fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
                            }
                        }
                    }

                    // AI explanation
                    if (!r.aiExplanation.isNullOrBlank()) {
                        Spacer(Modifier.height(12.dp))
                        Box(
                            Modifier.fillMaxWidth().clip(RoundedCornerShape(9.dp))
                                .background(BlueDim).border(1.dp, Blue.copy(0.3f), RoundedCornerShape(9.dp))
                                .padding(12.dp)
                        ) {
                            Column(verticalArrangement = Arrangement.spacedBy(5.dp)) {
                                Text("AI SUMMARY", color = Blue, fontSize = 10.sp, fontWeight = FontWeight.ExtraBold,
                                    letterSpacing = 0.08.sp, fontFamily = FontFamily.Monospace)
                                Text(r.aiExplanation, color = TextPri, fontSize = 13.sp, lineHeight = 20.sp)
                            }
                        }
                    }

                    // Sources
                    if (r.sources.isNotEmpty()) {
                        Spacer(Modifier.height(10.dp))
                        Text("CHECKS", color = TextSec, fontSize = 10.sp, fontWeight = FontWeight.ExtraBold,
                            letterSpacing = 0.1.sp, fontFamily = FontFamily.Monospace)
                        Spacer(Modifier.height(4.dp))
                        r.sources.forEach { src ->
                            Text("${src.name}: ${src.status}${src.detail?.let { " — $it" } ?: ""}",
                                color = TextSec, fontSize = 11.sp, lineHeight = 16.sp)
                        }
                    }

                    Spacer(Modifier.height(12.dp))
                    OutlinedButton(
                        onClick = { history = LocalHistory.add(context, linkResult!!.recommendation, r); saved = true },
                        enabled = !saved, modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(9.dp),
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = if (saved) Accent else TextSec),
                        border = androidx.compose.foundation.BorderStroke(1.dp, if (saved) Accent.copy(0.4f) else Border)
                    ) {
                        Text(if (saved) "✓  Saved to device" else "Save result", fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                    }
                }
            }

            // ── History ───────────────────────────────────────────────────────
            if (history.isNotEmpty()) {
                DarkCard {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically) {
                        Text("RECENT CHECKS", color = TextSec, fontSize = 10.sp, fontWeight = FontWeight.ExtraBold,
                            letterSpacing = 0.1.sp, fontFamily = FontFamily.Monospace)
                        ChipBtn("Clear") { LocalHistory.clear(context); history = emptyList() }
                    }
                    Spacer(Modifier.height(8.dp))
                    history.forEach { item ->
                        val hc = verdictColor(item.verdict)
                        Row(Modifier.fillMaxWidth().padding(vertical = 3.dp),
                            horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                            Box(Modifier.size(8.dp).clip(CircleShape).background(hc))
                            Text(item.url, color = TextSec, fontSize = 11.sp, maxLines = 1,
                                overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f),
                                fontFamily = FontFamily.Monospace)
                            Text("${item.riskScore}", color = hc, fontSize = 11.sp,
                                fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
                        }
                    }
                }
            }

            Spacer(Modifier.height(16.dp))
            Text(
                "Beyond HTTPS does not read your messages or contacts.\nOnly the URL you scan is sent to the analysis service.",
                color = TextSec, fontSize = 11.sp, lineHeight = 16.sp
            )
        }
    }
}

// ── Shared components ─────────────────────────────────────────────────────────
@Composable
private fun ScoreBar(score: Int, color: Color) {
    Box(Modifier.fillMaxWidth().height(5.dp).clip(RoundedCornerShape(99.dp)).background(Surface2)) {
        Box(Modifier.fillMaxWidth(score / 100f).fillMaxHeight().clip(RoundedCornerShape(99.dp)).background(color))
    }
}

@Composable
private fun DarkCard(borderColor: Color = Border, content: @Composable ColumnScope.() -> Unit) {
    Box(
        Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp))
            .background(Surface1).border(1.dp, borderColor, RoundedCornerShape(14.dp)).padding(16.dp)
    ) { Column(content = content) }
}

@Composable
private fun ChipBtn(label: String, onClick: () -> Unit) {
    Box(
        Modifier.clip(RoundedCornerShape(7.dp)).background(Surface2)
            .border(1.dp, Border, RoundedCornerShape(7.dp))
            .clickable(onClick = onClick).padding(horizontal = 12.dp, vertical = 6.dp)
    ) { Text(label, color = Accent, fontSize = 12.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace) }
}

@Composable
private fun ToggleRow(label: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(
        Modifier.fillMaxWidth().clickable { onChange(!checked) }.padding(vertical = 2.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Switch(checked = checked, onCheckedChange = onChange,
            modifier = Modifier.height(24.dp),
            colors = SwitchDefaults.colors(checkedThumbColor = BgDark, checkedTrackColor = Accent,
                uncheckedThumbColor = TextSec, uncheckedTrackColor = Surface2))
        Text(label, color = if (checked) TextPri else TextSec, fontSize = 13.sp)
    }
}

@Composable
private fun outlinedFieldColors() = OutlinedTextFieldDefaults.colors(
    focusedTextColor       = TextPri,  unfocusedTextColor    = TextPri,
    focusedBorderColor     = Accent.copy(0.5f), unfocusedBorderColor = Border,
    cursorColor            = Accent,
    focusedContainerColor  = Surface2, unfocusedContainerColor = Surface2,
)

private fun sharedText(intent: Intent?): String = when (intent?.action) {
    Intent.ACTION_SEND         -> intent.getCharSequenceExtra(Intent.EXTRA_TEXT)?.toString().orEmpty()
    Intent.ACTION_PROCESS_TEXT -> intent.getCharSequenceExtra(Intent.EXTRA_PROCESS_TEXT)?.toString().orEmpty()
    else                       -> ""
}
