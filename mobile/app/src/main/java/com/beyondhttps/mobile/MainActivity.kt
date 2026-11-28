package com.beyondhttps.mobile

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch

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

@Composable
private fun BeyondHttpsApp(incoming: Intent?) {
    val context = androidx.compose.ui.platform.LocalContext.current
    val clipboardManager = androidx.compose.ui.platform.LocalClipboardManager.current
    val scope = rememberCoroutineScope()
    var message by remember { mutableStateOf(sharedText(incoming).take(20_000)) }
    var selectedUrl by remember { mutableStateOf("") }
    var includeQueryValues by remember { mutableStateOf(false) }
    var urlscan by remember { mutableStateOf(false) }
    var safeBrowsing by remember { mutableStateOf(false) }
    var domainAge by remember { mutableStateOf(false) }
    var urlvet by remember { mutableStateOf(false) }
    var groq by remember { mutableStateOf(false) }
    var assessment by remember { mutableStateOf<LinkAssessment?>(null) }
    var saved by remember { mutableStateOf(false) }
    var loading by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    var history by remember { mutableStateOf(LocalHistory.read(context)) }
    val links = remember(message) { UrlExtractor.extract(message) }
    val textSignals = remember(message) { MessageRules.inspect(message) }
    val hasShortenedLink = remember(links) { links.any { UrlExtractor.isShortenedUrl(it) } }

    MaterialTheme {
        Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
            Column(
                Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(20.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text("Beyond HTTPS", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
                Text("Check a message and its links before you respond. This app only sees text you share or paste here.")

                OutlinedTextField(
                    value = message,
                    onValueChange = { message = it.take(20_000); selectedUrl = ""; assessment = null; error = null; saved = false },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("Paste a suspicious message or email") },
                    minLines = 5,
                    maxLines = 10,
                )
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Text("Checked on device. Text is never sent to the service.", style = MaterialTheme.typography.bodySmall)
                    OutlinedButton(onClick = {
                        val clip = clipboardManager.getText()?.text ?: ""
                        if (clip.isNotBlank()) {
                            message = clip.take(20_000)
                            selectedUrl = ""
                            assessment = null
                            error = null
                            saved = false
                        }
                    }) {
                        Text("Paste clipboard")
                    }
                }

                if (hasShortenedLink) {
                    Card(Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(12.dp)) {
                            Text("🔍 Shortened link detected", fontWeight = FontWeight.Bold)
                            Text("The true destination is masked behind a redirect service. The scanner will inspect the target origin.", style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }

                if (textSignals.isNotEmpty()) {
                    Card(Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text("Wording to review", fontWeight = FontWeight.Bold)
                            textSignals.forEach { signal ->
                                Text("• ${signal.title}: ${signal.explanation}")
                            }
                            Text("These clues can appear in legitimate messages too; they are not proof of fraud.", style = MaterialTheme.typography.bodySmall)
                        }
                    }
                } else if (message.isNotBlank()) {
                    Text("No common pressure or payment patterns found. That does not prove the message is safe.", style = MaterialTheme.typography.bodySmall)
                }

                if (links.isNotEmpty()) {
                    Text("Links found (${links.size})", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                    links.forEach { link ->
                        Row(Modifier.fillMaxWidth().clickable { selectedUrl = link; assessment = null; error = null }.padding(vertical = 4.dp), verticalAlignment = Alignment.CenterVertically) {
                            Checkbox(checked = selectedUrl == link, onCheckedChange = { checked -> selectedUrl = if (checked) link else ""; assessment = null; error = null })
                            Text(link, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(checked = includeQueryValues, onCheckedChange = { includeQueryValues = it })
                        Text("Include URL query values", style = MaterialTheme.typography.bodySmall)
                    }
                    Text("Off by default: query values can contain tracking IDs or private tokens. The selected link is sent to the Beyond HTTPS analysis service when you scan.", style = MaterialTheme.typography.bodySmall)
                    Text("Optional provider checks", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                    OptionRow("URLScan", urlscan) { urlscan = it }
                    OptionRow("Google Safe Browsing", safeBrowsing) { safeBrowsing = it }
                    OptionRow("Domain age", domainAge) { domainAge = it }
                    OptionRow("URLVet", urlvet) { urlvet = it }
                    OptionRow("AI explanation (Groq)", groq) { groq = it }
                    Button(
                        onClick = {
                            val url = if (includeQueryValues) selectedUrl else UrlExtractor.withoutQueryValues(selectedUrl)
                            loading = true; error = null; assessment = null; saved = false
                            scope.launch {
                                try {
                                    assessment = AnalysisApi.analyze(url, AnalysisOptions(urlscan, safeBrowsing, domainAge, urlvet, groq))
                                } catch (e: Exception) {
                                    error = e.message ?: "Could not reach the analysis service."
                                } finally { loading = false }
                            }
                        }, enabled = selectedUrl.isNotBlank() && !loading, modifier = Modifier.fillMaxWidth(),
                    ) { Text(if (loading) "Checking link…" else "Check selected link") }
                } else if (message.isNotBlank()) {
                    Text("No links found. You can still review the on-device wording clues above.")
                }

                error?.let { Text("Check unavailable: $it", color = MaterialTheme.colorScheme.error) }
                if (loading) CircularProgressIndicator()
                assessment?.let { result ->
                    Card(Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text("Link assessment", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                            Text("${result.verdict.uppercase()} · risk ${result.riskScore}/100 · confidence ${result.confidence}")
                            Text(result.recommendation)
                            if (result.signals.isNotEmpty()) {
                                Text("Evidence", fontWeight = FontWeight.SemiBold)
                                result.signals.forEach { Text("• ${it.summary} (+${it.points})") }
                            }
                            if (!result.aiExplanation.isNullOrBlank()) Text(result.aiExplanation)
                            if (result.sources.isNotEmpty()) {
                                Text("Checks", fontWeight = FontWeight.SemiBold)
                                result.sources.forEach { Text("• ${it.name}: ${it.status}${it.detail?.let { detail -> " — $detail" } ?: ""}", style = MaterialTheme.typography.bodySmall) }
                            }
                            Text("A low-risk result is not a guarantee. Don’t enter passwords, payment details, or one-time codes if you are unsure.", style = MaterialTheme.typography.bodySmall)
                            OutlinedButton(onClick = { history = LocalHistory.add(context, selectedUrl, result); saved = true }, enabled = !saved) {
                                Text(if (saved) "Saved on this device" else "Save link result to device history")
                            }
                        }
                    }
                }

                Spacer(Modifier.height(8.dp))
                Text("Recent checks", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                if (history.isEmpty()) Text("No saved checks. Results are only kept if you choose Save.")
                history.forEach { item ->
                    Text("${item.verdict.uppercase()} · ${item.url} · risk ${item.riskScore}", style = MaterialTheme.typography.bodySmall)
                }
                if (history.isNotEmpty()) OutlinedButton(onClick = { LocalHistory.clear(context); history = emptyList() }) { Text("Clear history") }
                Text("Sharing from WhatsApp, Gmail, or SMS provides only the content you explicitly select. Beyond HTTPS does not read your inbox or conversations.", style = MaterialTheme.typography.bodySmall)
            }
        }
    }
}

@Composable
private fun OptionRow(label: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Checkbox(checked = checked, onCheckedChange = onChange)
        Text(label)
    }
}

private fun sharedText(intent: Intent?): String = when (intent?.action) {
    Intent.ACTION_SEND -> intent.getCharSequenceExtra(Intent.EXTRA_TEXT)?.toString().orEmpty()
    Intent.ACTION_PROCESS_TEXT -> intent.getCharSequenceExtra(Intent.EXTRA_PROCESS_TEXT)?.toString().orEmpty()
    else -> ""
}
