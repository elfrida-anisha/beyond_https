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

// ── Palette ─────────────────────────────────────────────────────────────────
private val BgDark       = Color(0xFF08090D)
private val Surface1     = Color(0xFF0F1218)
private val Surface2     = Color(0xFF161B25)
private val Accent       = Color(0xFF00FFB2)
private val AccentDim    = Color(0x2200FFB2)
private val TextPrimary  = Color(0xFFF8FAFC)
private val TextSecond   = Color(0xFF8B9BB4)
private val Red          = Color(0xFFF43F5E)
private val RedDim       = Color(0x33F43F5E)
private val Amber        = Color(0xFFFBBF24)
private val AmberDim     = Color(0x33FBBF24)
private val Border       = Color(0x1AFFFFFF)

// ── Verdict helpers ──────────────────────────────────────────────────────────
private fun verdictColor(verdict: String) = when (verdict.lowercase()) {
    "high"    -> Red
    "caution" -> Amber
    "low"     -> Accent
    else      -> Color(0xFF64748B)
}
private fun verdictBg(verdict: String) = when (verdict.lowercase()) {
    "high"    -> RedDim
    "caution" -> AmberDim
    "low"     -> AccentDim
    else      -> Color(0x1A64748B)
}
private fun verdictLabel(verdict: String) = when (verdict.lowercase()) {
    "high"    -> "⚠ HIGH RISK"
    "caution" -> "● CAUTION"
    "low"     -> "✓ SAFE"
    else      -> "UNKNOWN"
}

// ── Activity ─────────────────────────────────────────────────────────────────
class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent { BeyondHttpsApp(intent) }
    }
    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        setContent { BeyondHttpsApp(intent) }
    }
}

// ── Root composable ───────────────────────────────────────────────────────────
@Composable
private fun BeyondHttpsApp(incoming: Intent?) {
    val context        = LocalContext.current
    val clipboard      = LocalClipboardManager.current
    val scope          = rememberCoroutineScope()

    val initialText    = remember { sharedText(incoming).take(20_000) }
    var message        by remember { mutableStateOf(initialText) }
    var selectedUrl    by remember { mutableStateOf("") }
    var includeQuery   by remember { mutableStateOf(false) }
    var urlscan        by remember { mutableStateOf(false) }
    var safeBrowsing   by remember { mutableStateOf(false) }
    var domainAge      by remember { mutableStateOf(false) }
    var urlvet         by remember { mutableStateOf(false) }
    var groq           by remember { mutableStateOf(false) }
    var assessment     by remember { mutableStateOf<LinkAssessment?>(null) }
    var saved          by remember { mutableStateOf(false) }
    var loading        by remember { mutableStateOf(false) }
    var error          by remember { mutableStateOf<String?>(null) }
    var history        by remember { mutableStateOf(LocalHistory.read(context)) }

    val links          = remember(message) { UrlExtractor.extract(message) }
    val textSignals    = remember(message) { MessageRules.inspect(message) }
    val hasShortened   = remember(links)   { links.any { UrlExtractor.isShortenedUrl(it) } }

    // Auto-select first link and auto-analyze when shared from another app
    LaunchedEffect(initialText) {
        if (initialText.isNotBlank() && links.isNotEmpty()) {
            selectedUrl = links.first()
            val url = UrlExtractor.withoutQueryValues(selectedUrl)
            loading = true; error = null
            try {
                assessment = AnalysisApi.analyze(url, AnalysisOptions(urlscan, safeBrowsing, domainAge, urlvet, groq))
            } catch (e: Exception) {
                error = e.message ?: "Could not reach the analysis service."
            } finally { loading = false }
        }
    }

    fun analyze() {
        if (selectedUrl.isBlank()) return
        val url = if (includeQuery) selectedUrl else UrlExtractor.withoutQueryValues(selectedUrl)
        loading = true; error = null; assessment = null; saved = false
        scope.launch {
            try {
                assessment = AnalysisApi.analyze(url, AnalysisOptions(urlscan, safeBrowsing, domainAge, urlvet, groq))
            } catch (e: Exception) {
                error = e.message ?: "Could not reach the analysis service."
            } finally { loading = false }
        }
    }

    // ── UI ────────────────────────────────────────────────────────────────────
    Box(
        Modifier
            .fillMaxSize()
            .background(BgDark)
    ) {
        Column(
            Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 20.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            // Header
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Box(
                    Modifier
                        .size(42.dp)
                        .clip(RoundedCornerShape(12.dp))
                        .background(AccentDim)
                        .border(1.dp, Accent.copy(alpha = 0.4f), RoundedCornerShape(12.dp)),
                    contentAlignment = Alignment.Center
                ) {
                    Text("B", color = Accent, fontSize = 20.sp, fontWeight = FontWeight.Black, fontFamily = FontFamily.Monospace)
                }
                Column {
                    Text("BEYOND HTTPS", color = Accent, fontSize = 11.sp, fontWeight = FontWeight.ExtraBold,
                        letterSpacing = 0.1.sp, fontFamily = FontFamily.Monospace)
                    Text("Phishing & threat scanner", color = TextSecond, fontSize = 13.sp)
                }
            }

            // Message input
            DarkCard {
                Text("MESSAGE", color = TextSecond, fontSize = 10.sp, fontWeight = FontWeight.ExtraBold,
                    letterSpacing = 0.1.sp, fontFamily = FontFamily.Monospace)
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = message,
                    onValueChange = { message = it.take(20_000); selectedUrl = ""; assessment = null; error = null; saved = false },
                    modifier = Modifier.fillMaxWidth(),
                    placeholder = { Text("Paste a suspicious message, link or email…", color = TextSecond, fontSize = 13.sp) },
                    minLines = 3,
                    maxLines = 8,
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedTextColor = TextPrimary,
                        unfocusedTextColor = TextPrimary,
                        focusedBorderColor = Accent.copy(alpha = 0.5f),
                        unfocusedBorderColor = Border,
                        cursorColor = Accent,
                        focusedContainerColor = Surface2,
                        unfocusedContainerColor = Surface2,
                    ),
                    shape = RoundedCornerShape(10.dp),
                )
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.End, modifier = Modifier.fillMaxWidth()) {
                    SmallChipButton("Paste clipboard") {
                        val clip = clipboard.getText()?.text ?: ""
                        if (clip.isNotBlank()) { message = clip.take(20_000); selectedUrl = ""; assessment = null; error = null; saved = false }
                    }
                }
            }

            // Shortened link banner
            if (hasShortened) {
                DarkCard(borderColor = Amber.copy(alpha = 0.4f)) {
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp), verticalAlignment = Alignment.Top) {
                        Text("🔍", fontSize = 18.sp)
                        Column {
                            Text("Shortened link detected", color = Amber, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                            Text("The true destination is hidden. The scanner will follow the redirect.", color = TextSecond, fontSize = 12.sp)
                        }
                    }
                }
            }

            // Text signals
            if (textSignals.isNotEmpty()) {
                DarkCard(borderColor = Amber.copy(alpha = 0.35f)) {
                    Text("WORDING FLAGS", color = Amber, fontSize = 10.sp, fontWeight = FontWeight.ExtraBold,
                        letterSpacing = 0.1.sp, fontFamily = FontFamily.Monospace)
                    Spacer(Modifier.height(8.dp))
                    textSignals.forEach { signal ->
                        Row(Modifier.padding(vertical = 3.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text("▸", color = Amber, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                            Column {
                                Text(signal.title, color = TextPrimary, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                                Text(signal.explanation, color = TextSecond, fontSize = 12.sp)
                            }
                        }
                    }
                    Spacer(Modifier.height(6.dp))
                    Text("These patterns can appear in legitimate messages too.", color = TextSecond, fontSize = 11.sp)
                }
            }

            // Links section
            if (links.isNotEmpty()) {
                DarkCard {
                    Text("LINKS FOUND (${links.size})", color = TextSecond, fontSize = 10.sp,
                        fontWeight = FontWeight.ExtraBold, letterSpacing = 0.1.sp, fontFamily = FontFamily.Monospace)
                    Spacer(Modifier.height(8.dp))
                    links.forEach { link ->
                        val selected = selectedUrl == link
                        Row(
                            Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(8.dp))
                                .background(if (selected) AccentDim else Color.Transparent)
                                .border(1.dp, if (selected) Accent.copy(0.4f) else Border, RoundedCornerShape(8.dp))
                                .clickable { selectedUrl = link; assessment = null; error = null }
                                .padding(horizontal = 10.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Box(
                                Modifier
                                    .size(16.dp)
                                    .clip(CircleShape)
                                    .background(if (selected) Accent else Surface2)
                                    .border(1.5.dp, if (selected) Accent else Border, CircleShape)
                            )
                            Text(link, color = if (selected) Accent else TextSecond, fontSize = 12.sp,
                                maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f),
                                fontFamily = FontFamily.Monospace)
                        }
                        Spacer(Modifier.height(4.dp))
                    }

                    // Options
                    Spacer(Modifier.height(4.dp))
                    Text("SCAN OPTIONS", color = TextSecond, fontSize = 10.sp, fontWeight = FontWeight.ExtraBold,
                        letterSpacing = 0.1.sp, fontFamily = FontFamily.Monospace)
                    Spacer(Modifier.height(6.dp))
                    ToggleRow("Include URL query values", includeQuery) { includeQuery = it }
                    ToggleRow("URLScan.io reports", urlscan) { urlscan = it }
                    ToggleRow("Google Safe Browsing", safeBrowsing) { safeBrowsing = it }
                    ToggleRow("Domain age (RDAP)", domainAge) { domainAge = it }
                    ToggleRow("AI explanation (Groq)", groq) { groq = it }
                    Spacer(Modifier.height(10.dp))

                    // Analyze button
                    Button(
                        onClick = { analyze() },
                        enabled = selectedUrl.isNotBlank() && !loading,
                        modifier = Modifier.fillMaxWidth().height(48.dp),
                        shape = RoundedCornerShape(10.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = Accent, contentColor = BgDark,
                            disabledContainerColor = Surface2, disabledContentColor = TextSecond)
                    ) {
                        Text(
                            if (loading) "Scanning…" else "▶  Scan selected link",
                            fontWeight = FontWeight.ExtraBold, fontSize = 14.sp, fontFamily = FontFamily.Monospace
                        )
                    }
                }
            } else if (message.isNotBlank()) {
                DarkCard {
                    Text("No links found in this message.", color = TextSecond, fontSize = 13.sp)
                    Text("On-device wording checks above still apply.", color = TextSecond, fontSize = 12.sp)
                }
            }

            // Loading
            if (loading) {
                Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                    CircularProgressIndicator(color = Accent, modifier = Modifier.size(32.dp))
                }
            }

            // Error
            error?.let {
                DarkCard(borderColor = Red.copy(0.4f)) {
                    Text("ERROR", color = Red, fontSize = 10.sp, fontWeight = FontWeight.ExtraBold,
                        letterSpacing = 0.1.sp, fontFamily = FontFamily.Monospace)
                    Spacer(Modifier.height(4.dp))
                    Text(it, color = TextPrimary, fontSize = 13.sp)
                }
            }

            // Assessment result
            assessment?.let { result ->
                val vc = verdictColor(result.verdict)
                val vb = verdictBg(result.verdict)
                DarkCard(borderColor = vc.copy(0.5f)) {
                    // Verdict badge
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Box(
                            Modifier.clip(RoundedCornerShape(6.dp)).background(vb).padding(horizontal = 10.dp, vertical = 4.dp)
                        ) {
                            Text(verdictLabel(result.verdict), color = vc, fontSize = 12.sp,
                                fontWeight = FontWeight.ExtraBold, fontFamily = FontFamily.Monospace)
                        }
                        Text("${result.riskScore}/100", color = vc, fontSize = 22.sp,
                            fontWeight = FontWeight.Black, fontFamily = FontFamily.Monospace)
                    }

                    // Score bar
                    Spacer(Modifier.height(10.dp))
                    Box(
                        Modifier.fillMaxWidth().height(5.dp).clip(RoundedCornerShape(99.dp)).background(Surface2)
                    ) {
                        Box(
                            Modifier.fillMaxWidth(result.riskScore / 100f).fillMaxHeight()
                                .clip(RoundedCornerShape(99.dp)).background(vc)
                        )
                    }

                    Spacer(Modifier.height(10.dp))
                    Text(result.confidence.uppercase() + " CONFIDENCE", color = TextSecond, fontSize = 10.sp,
                        fontFamily = FontFamily.Monospace, fontWeight = FontWeight.ExtraBold, letterSpacing = 0.08.sp)
                    Spacer(Modifier.height(6.dp))
                    Text(result.recommendation, color = TextPrimary, fontSize = 13.sp, lineHeight = 20.sp)

                    // Signals
                    if (result.signals.isNotEmpty()) {
                        Spacer(Modifier.height(12.dp))
                        Text("SIGNALS", color = TextSecond, fontSize = 10.sp, fontWeight = FontWeight.ExtraBold,
                            letterSpacing = 0.1.sp, fontFamily = FontFamily.Monospace)
                        Spacer(Modifier.height(6.dp))
                        result.signals.forEach { sig ->
                            Row(
                                Modifier.fillMaxWidth().padding(vertical = 2.dp)
                                    .clip(RoundedCornerShape(7.dp)).background(Surface2)
                                    .padding(horizontal = 10.dp, vertical = 7.dp),
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Text(sig.summary, color = TextPrimary, fontSize = 12.sp, modifier = Modifier.weight(1f))
                                Text(if (sig.points > 0) "+${sig.points}" else "${sig.points}",
                                    color = if (sig.points > 0) Amber else Accent,
                                    fontSize = 12.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
                            }
                        }
                    }

                    // AI explanation
                    if (!result.aiExplanation.isNullOrBlank()) {
                        Spacer(Modifier.height(12.dp))
                        Box(
                            Modifier.fillMaxWidth().clip(RoundedCornerShape(9.dp))
                                .background(Color(0x1238BDF8)).border(1.dp, Color(0x3838BDF8), RoundedCornerShape(9.dp))
                                .padding(12.dp)
                        ) {
                            Column(verticalArrangement = Arrangement.spacedBy(5.dp)) {
                                Text("AI SUMMARY", color = Color(0xFF38BDF8), fontSize = 10.sp,
                                    fontWeight = FontWeight.ExtraBold, letterSpacing = 0.08.sp, fontFamily = FontFamily.Monospace)
                                Text(result.aiExplanation, color = TextPrimary, fontSize = 13.sp, lineHeight = 20.sp)
                            }
                        }
                    }

                    // Save button
                    Spacer(Modifier.height(12.dp))
                    OutlinedButton(
                        onClick = { history = LocalHistory.add(context, selectedUrl, result); saved = true },
                        enabled = !saved,
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(9.dp),
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = if (saved) Accent else TextSecond),
                        border = androidx.compose.foundation.BorderStroke(1.dp, if (saved) Accent.copy(0.4f) else Border)
                    ) {
                        Text(if (saved) "✓  Saved to device" else "Save result", fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                    }
                }
            }

            // History
            if (history.isNotEmpty()) {
                DarkCard {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Text("RECENT CHECKS", color = TextSecond, fontSize = 10.sp, fontWeight = FontWeight.ExtraBold,
                            letterSpacing = 0.1.sp, fontFamily = FontFamily.Monospace)
                        SmallChipButton("Clear") { LocalHistory.clear(context); history = emptyList() }
                    }
                    Spacer(Modifier.height(8.dp))
                    history.forEach { item ->
                        val hc = verdictColor(item.verdict)
                        Row(Modifier.fillMaxWidth().padding(vertical = 3.dp), horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                            Box(Modifier.size(8.dp).clip(CircleShape).background(hc))
                            Text(item.url, color = TextSecond, fontSize = 11.sp, maxLines = 1,
                                overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f), fontFamily = FontFamily.Monospace)
                            Text("${item.riskScore}", color = hc, fontSize = 11.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
                        }
                    }
                }
            }

            Spacer(Modifier.height(16.dp))
            Text(
                "Beyond HTTPS does not read your messages, inbox, or contacts. Only the URL you select is sent to the scanner.",
                color = TextSecond, fontSize = 11.sp, lineHeight = 16.sp
            )
        }
    }
}

// ── Reusable components ───────────────────────────────────────────────────────
@Composable
private fun DarkCard(
    borderColor: Color = Border,
    content: @Composable ColumnScope.() -> Unit
) {
    Box(
        Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .background(Surface1)
            .border(1.dp, borderColor, RoundedCornerShape(14.dp))
            .padding(16.dp)
    ) {
        Column(content = content)
    }
}

@Composable
private fun SmallChipButton(label: String, onClick: () -> Unit) {
    Box(
        Modifier
            .clip(RoundedCornerShape(7.dp))
            .background(Surface2)
            .border(1.dp, Border, RoundedCornerShape(7.dp))
            .clickable(onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 6.dp)
    ) {
        Text(label, color = TextSecond, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
    }
}

@Composable
private fun ToggleRow(label: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(
        Modifier.fillMaxWidth().clickable { onChange(!checked) }.padding(vertical = 2.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Switch(
            checked = checked,
            onCheckedChange = onChange,
            modifier = Modifier.height(24.dp),
            colors = SwitchDefaults.colors(checkedThumbColor = BgDark, checkedTrackColor = Accent,
                uncheckedThumbColor = TextSecond, uncheckedTrackColor = Surface2)
        )
        Text(label, color = TextSecond, fontSize = 13.sp)
    }
}

private fun sharedText(intent: Intent?): String = when (intent?.action) {
    Intent.ACTION_SEND         -> intent.getCharSequenceExtra(Intent.EXTRA_TEXT)?.toString().orEmpty()
    Intent.ACTION_PROCESS_TEXT -> intent.getCharSequenceExtra(Intent.EXTRA_PROCESS_TEXT)?.toString().orEmpty()
    else                       -> ""
}
