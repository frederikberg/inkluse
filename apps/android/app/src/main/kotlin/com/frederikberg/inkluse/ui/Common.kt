package com.frederikberg.inkluse.ui

import android.app.Activity
import android.content.Context
import android.content.ContextWrapper
import android.os.Build
import android.view.WindowManager
import androidx.compose.foundation.ScrollState
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import com.frederikberg.inkluse.kit.status.PhoneStates

@Composable
fun InkluseTheme(content: @Composable () -> Unit) {
    val dark = isSystemInDarkTheme()
    val context = LocalContext.current
    val colors =
        when {
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.S ->
                if (dark) {
                    dynamicDarkColorScheme(
                        context,
                    )
                } else {
                    dynamicLightColorScheme(context)
                }
            dark -> darkColorScheme()
            else -> lightColorScheme()
        }
    MaterialTheme(colorScheme = colors, content = content)
}

/** A screen's frame: its title, then its content in one scrolling column. */
@Composable
fun ScreenFrame(
    title: String,
    tag: String,
    /** Pinned under the scrolling content, so the action that matters is on screen however long the text. */
    bottom: (@Composable () -> Unit)? = null,
    scroll: ScrollState = rememberScrollState(),
    content: @Composable ColumnScope.() -> Unit,
) {
    Scaffold(
        bottomBar = {
            if (bottom != null) {
                Box(Modifier.navigationBarsPadding().padding(horizontal = 24.dp, vertical = 12.dp)) { bottom() }
            }
        },
    ) { padding ->
        Column(
            modifier =
                Modifier
                    .fillMaxSize()
                    .padding(padding)
                    .verticalScroll(scroll)
                    .padding(horizontal = 24.dp, vertical = 24.dp)
                    .testTag(tag),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            Text(title, style = MaterialTheme.typography.headlineMedium)
            content()
        }
    }
}

/** The one sentence saying what went wrong; nothing when nothing did. */
@Composable
fun ErrorLine(message: String?) {
    if (message == null) return
    Text(
        message,
        color = MaterialTheme.colorScheme.error,
        style = MaterialTheme.typography.bodyLarge,
        modifier = Modifier.testTag(CommonTags.ERROR),
    )
}

/** A key shown for copying, in a typeface where every character can be told apart. */
@Composable
fun KeyText(
    key: String,
    tag: String,
) {
    Text(
        key,
        fontFamily = FontFamily.Monospace,
        style = MaterialTheme.typography.bodyLarge,
        modifier = Modifier.fillMaxWidth().testTag(tag),
    )
}

@Composable
fun PrimaryButton(
    text: String,
    tag: String,
    enabled: Boolean = true,
    onClick: () -> Unit,
) {
    Button(onClick = onClick, enabled = enabled, modifier = Modifier.fillMaxWidth().testTag(tag)) { Text(text) }
}

@Composable
fun SecondaryButton(
    text: String,
    tag: String,
    enabled: Boolean = true,
    onClick: () -> Unit,
) {
    OutlinedButton(onClick = onClick, enabled = enabled, modifier = Modifier.fillMaxWidth().testTag(tag)) { Text(text) }
}

object CommonTags {
    const val ERROR = "error"
    const val DIAGNOSTIC_DESTINATION = "diagnostic-destination"
}

/** Said under every *Share diagnostic*: where the person sends what they share (spec/phone-states.json). */
@Composable
fun DiagnosticDestination() {
    Text(
        PhoneStates.table.diagnosticDestination,
        style = MaterialTheme.typography.bodyMedium,
        modifier = Modifier.testTag(CommonTags.DIAGNOSTIC_DESTINATION),
    )
}

/** A label with its switch at the end of the row; a tap on either moves the switch. */
@Composable
fun SwitchRow(
    label: String,
    checked: Boolean,
    tag: String,
    onChange: (Boolean) -> Unit,
) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
        modifier =
            Modifier
                .fillMaxWidth()
                .toggleable(value = checked, role = Role.Switch, onValueChange = onChange)
                .testTag(tag),
    ) {
        Text(label, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f))
        Switch(checked = checked, onCheckedChange = null)
    }
}

/** Keeps the display on while [on] holds and this is composed; clears the flag when either ends. */
@Composable
fun KeepScreenOn(on: Boolean) {
    val activity = LocalContext.current.findActivity()
    DisposableEffect(activity, on) {
        if (on) activity?.window?.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        onDispose { if (on) activity?.window?.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON) }
    }
}

/** Keeps what is on screen out of screenshots and the app switcher while a key is shown. */
@Composable
fun SecureWhileShown() {
    val activity = LocalContext.current.findActivity()
    DisposableEffect(activity) {
        activity?.window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        onDispose { activity?.window?.clearFlags(WindowManager.LayoutParams.FLAG_SECURE) }
    }
}

fun Context.findActivity(): Activity? {
    var context: Context? = this
    while (context is ContextWrapper) {
        if (context is Activity) return context
        context = context.baseContext
    }
    return null
}
