package asiern.keychain

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.systemBarsPadding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

private val LightColors = lightColorScheme(
    primary = Color(0xFF3F55A0),
    onPrimary = Color.White,
    primaryContainer = Color(0xFFE0E6FF),
    onPrimaryContainer = Color(0xFF192A5E),
    secondary = Color(0xFF376A5D),
    background = Color(0xFFF5F6FA),
    surface = Color.White,
    surfaceVariant = Color(0xFFEAEDF5),
    onSurfaceVariant = Color(0xFF454958)
)

private val DarkColors = darkColorScheme(
    primary = Color(0xFFB9C5FF),
    onPrimary = Color(0xFF23356B),
    primaryContainer = Color(0xFF354882),
    onPrimaryContainer = Color(0xFFE0E6FF),
    secondary = Color(0xFFA0D5C2),
    background = Color(0xFF111319),
    surface = Color(0xFF1C1E26),
    surfaceVariant = Color(0xFF30333E),
    onSurfaceVariant = Color(0xFFC5C6D3)
)

@Composable
internal fun KeychainTheme(content: @Composable () -> Unit) {
    MaterialTheme(colorScheme = if (isSystemInDarkTheme()) DarkColors else LightColors, content = content)
}

@Composable
internal fun KeychainScreen(
    state: String,
    result: String,
    error: String?,
    info: String?,
    trace: String,
    mode: SecurityMode,
    busy: Boolean,
    onMode: (SecurityMode) -> Unit,
    onAction: (String) -> Unit
) {
    Surface(modifier = Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
        Box(modifier = Modifier.systemBarsPadding(), contentAlignment = Alignment.TopCenter) {
            Column(
                modifier = Modifier.widthIn(max = 600.dp).fillMaxWidth()
                    .verticalScroll(rememberScrollState()).padding(horizontal = 20.dp, vertical = 24.dp),
                verticalArrangement = Arrangement.spacedBy(16.dp)
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    Text(
                        "ROGUELOCK", color = MaterialTheme.colorScheme.primary,
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = FontWeight.Bold, letterSpacing = 1.8.sp
                    )
                    Text("Keychain", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
                    Text("Your lock, within reach.", style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                LockHero(state, result, busy, onAction)
                if (error != null) ErrorBanner(error)
                ActionRow(busy, onAction)
                SecurityCard(mode, busy, onMode)
                if (info != null) InfoCard(info)
                TraceCard(trace)
            }
        }
    }
}

@Composable
private fun LockHero(state: String, result: String, busy: Boolean, onAction: (String) -> Unit) {
    val unlocked = state == "unlocked"
    val toggle = if (unlocked) "lock" else "unlock"
    val tint = if (unlocked) MaterialTheme.colorScheme.secondary else MaterialTheme.colorScheme.primary
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(28.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
    ) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(horizontal = 24.dp, vertical = 28.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Box(
                modifier = Modifier.size(132.dp)
                    .clip(CircleShape)
                    .background(tint.copy(alpha = 0.09f))
                    .border(1.dp, tint.copy(alpha = 0.22f), CircleShape)
                    .clickable(enabled = !busy, role = Role.Button, onClickLabel = toggle) { onAction(toggle) }
                    .semantics { contentDescription = if (unlocked) "Lock" else "Unlock" }
                    .testTag("toggle"),
                contentAlignment = Alignment.Center
            ) {
                LockGlyph(unlocked = unlocked, color = tint, cutoutColor = MaterialTheme.colorScheme.surface,
                    modifier = Modifier.size(54.dp))
                if (busy) {
                    CircularProgressIndicator(
                        modifier = Modifier.fillMaxSize().padding(5.dp),
                        color = tint, strokeWidth = 3.dp
                    )
                }
            }
            Text(
                when { busy -> "Connecting to lock"; state == "unknown" -> "Status unknown"; unlocked -> "Unlocked"; else -> "Locked" },
                style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.SemiBold,
                textAlign = TextAlign.Center
            )
            Text(
                when { busy -> "Please wait while the request completes"; state == "unknown" -> "Get info or tap to unlock"; unlocked -> "Tap the lock to secure it"; else -> "Tap the lock to open it" },
                style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center
            )
            Text(
                result, modifier = Modifier.testTag("result")
                    .background(MaterialTheme.colorScheme.surfaceVariant, RoundedCornerShape(50))
                    .padding(horizontal = 12.dp, vertical = 6.dp),
                style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center
            )
        }
    }
}

@Composable
private fun LockGlyph(unlocked: Boolean, color: Color, cutoutColor: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier) {
        val stroke = size.width * 0.09f
        val x = size.width
        val y = size.height
        drawArc(
            color = color, startAngle = if (unlocked) 188f else 180f,
            sweepAngle = if (unlocked) 210f else 180f, useCenter = false,
            topLeft = Offset(x * 0.25f, y * 0.08f), size = Size(x * 0.5f, y * 0.54f),
            style = Stroke(width = stroke, cap = StrokeCap.Round)
        )
        drawRoundRect(
            color = color, topLeft = Offset(x * 0.16f, y * 0.47f),
            size = Size(x * 0.68f, y * 0.45f), cornerRadius = CornerRadius(x * 0.1f)
        )
        drawLine(
            color = cutoutColor, start = Offset(x * 0.5f, y * 0.63f),
            end = Offset(x * 0.5f, y * 0.75f), strokeWidth = stroke * 0.8f, cap = StrokeCap.Round
        )
    }
}

@Composable
private fun ErrorBanner(error: String) {
    Surface(
        shape = RoundedCornerShape(18.dp), color = MaterialTheme.colorScheme.errorContainer,
        contentColor = MaterialTheme.colorScheme.onErrorContainer
    ) {
        Column(modifier = Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
            Text("Couldn't complete request", style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.Bold)
            Text(error, style = MaterialTheme.typography.bodyMedium)
        }
    }
}

@Composable
private fun ActionRow(busy: Boolean, onAction: (String) -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text("QUICK ACTIONS", style = MaterialTheme.typography.labelSmall, letterSpacing = 1.2.sp,
            color = MaterialTheme.colorScheme.onSurfaceVariant, fontWeight = FontWeight.Bold)
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            listOf("unlock", "lock", "info").forEach { action ->
                Button(
                    onClick = { onAction(action) }, enabled = !busy,
                    modifier = Modifier.weight(1f).heightIn(min = 52.dp).testTag(action),
                    shape = RoundedCornerShape(16.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.surface,
                        contentColor = MaterialTheme.colorScheme.primary,
                        disabledContainerColor = MaterialTheme.colorScheme.surfaceVariant
                    ),
                    contentPadding = androidx.compose.foundation.layout.PaddingValues(horizontal = 4.dp)
                ) {
                    Text(action.replaceFirstChar { it.uppercase() }, style = MaterialTheme.typography.labelLarge,
                        textAlign = TextAlign.Center)
                }
            }
        }
    }
}

@Composable
private fun SecurityCard(mode: SecurityMode, busy: Boolean, onMode: (SecurityMode) -> Unit) {
    Card(
        modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(24.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
    ) {
        Column(modifier = Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text("Channel security", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
            Text("Choose how this app connects to the lock.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Column(modifier = Modifier.fillMaxWidth().selectableGroup()) {
                SecurityMode.entries.forEach { option ->
                    Row(
                        modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp).selectable(
                            selected = option == mode, enabled = !busy, role = Role.RadioButton,
                            onClick = { onMode(option) }
                        ),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        RadioButton(selected = option == mode, onClick = null, enabled = !busy)
                        Text(option.label, style = MaterialTheme.typography.bodyMedium,
                            fontWeight = if (option == mode) FontWeight.SemiBold else FontWeight.Normal)
                    }
                }
            }
            Text(
                when (mode) {
                    SecurityMode.PLAINTEXT -> "No encryption. Use only for testing."
                    SecurityMode.AEAD -> "Authenticated encryption with the device pre-shared key."
                    SecurityMode.DTLS -> "DTLS is specified but not implemented."
                },
                modifier = Modifier.fillMaxWidth()
                    .background(MaterialTheme.colorScheme.surfaceVariant, RoundedCornerShape(12.dp)).padding(12.dp),
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

@Composable
private fun InfoCard(info: String) {
    Card(
        modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(24.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
    ) {
        Column(modifier = Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Lock info", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
            Text(info, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
private fun TraceCard(trace: String) {
    var expanded by rememberSaveable { mutableStateOf(false) }
    val clipboard = LocalClipboardManager.current
    val count = remember(trace) { trace.lineSequence().count { it.isNotEmpty() } }
    Card(
        modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(24.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
    ) {
        Column(modifier = Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)
                    .clickable(role = Role.Button, onClickLabel = if (expanded) "Collapse trace" else "Expand trace") {
                        expanded = !expanded
                    },
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("Protocol trace", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                    Text(if (count == 0) "No messages yet" else "$count messages",
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                Text(if (expanded) "Hide" else "Show", color = MaterialTheme.colorScheme.primary,
                    style = MaterialTheme.typography.labelLarge)
            }
            if (expanded) {
                Text("Trace data may contain sensitive information.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                TextButton(onClick = { clipboard.setText(AnnotatedString(trace)) }, enabled = trace.isNotEmpty()) {
                    Text("Copy trace")
                }
                if (trace.isNotEmpty()) {
                    SelectionContainer {
                        Text(
                            trace, modifier = Modifier.fillMaxWidth()
                                .background(MaterialTheme.colorScheme.surfaceVariant, RoundedCornerShape(12.dp)).padding(12.dp),
                            fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall
                        )
                    }
                }
            }
        }
    }
}
