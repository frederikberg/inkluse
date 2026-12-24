package com.frederikberg.inkluse.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import com.frederikberg.inkluse.kit.status.HelpLines

/** The button that opens [HelpScreen]. */
const val HELP_LABEL = "Things to know"

object HelpTags {
    const val SCREEN = "help"
    const val LINES = "help-lines"
    const val ABOUT = "help-about"
    const val BACK = "help-back"
}

/** What a person is better off knowing, one line each, and the way on to the licence and source. */
@Composable
fun HelpScreen(
    onAbout: () -> Unit,
    onBack: () -> Unit,
) {
    Scaffold { padding ->
        LazyColumn(
            contentPadding = PaddingValues(24.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
            modifier = Modifier.fillMaxSize().padding(padding).testTag(HelpTags.SCREEN),
        ) {
            item { Text(HELP_LABEL, style = MaterialTheme.typography.headlineMedium) }
            items(HelpLines.lines) { line ->
                Text(line, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.testTag(HelpTags.LINES))
                HorizontalDivider()
            }
            item { SecondaryButton(ABOUT_LABEL, HelpTags.ABOUT, onClick = onAbout) }
            item { TextButton(onClick = onBack, modifier = Modifier.testTag(HelpTags.BACK)) { Text("Back") } }
        }
    }
}
