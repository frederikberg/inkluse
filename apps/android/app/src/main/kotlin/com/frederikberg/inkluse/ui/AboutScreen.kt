package com.frederikberg.inkluse.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import com.frederikberg.inkluse.kit.update.Releases

/** The button that opens [AboutScreen], wherever it is. */
const val ABOUT_LABEL = "Licence and source"

object AboutTags {
    const val SCREEN = "about"
    const val SOURCE = "about-source"
    const val BACK = "about-back"
    const val LICENCE = "about-licence"
}

/**
 * The licence this app is under, where its source is, and the notices of the third-party code it
 * contains, in the order of [notices] (one paragraph each, as the generated notices file holds them).
 */
@Composable
fun AboutScreen(
    version: String,
    notices: List<String>,
    onOpenSource: () -> Unit,
    onBack: () -> Unit,
) {
    Scaffold { padding ->
        LazyColumn(
            contentPadding = PaddingValues(24.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
            modifier = Modifier.fillMaxSize().padding(padding).testTag(AboutTags.SCREEN),
        ) {
            item { Text(ABOUT_LABEL, style = MaterialTheme.typography.headlineMedium) }
            item {
                Text(
                    "Inkluse for Android $version is free software under the GNU Affero General Public License, " +
                        "version 3 only (AGPL-3.0-only). Its source, and the licence's text, are at ${Releases.SOURCE}.",
                    style = MaterialTheme.typography.bodyLarge,
                    modifier = Modifier.testTag(AboutTags.LICENCE),
                )
            }
            item { SecondaryButton("Open the source", AboutTags.SOURCE, onClick = onOpenSource) }
            item { TextButton(onClick = onBack, modifier = Modifier.testTag(AboutTags.BACK)) { Text("Back") } }
            item { Text("Third-party notices", style = MaterialTheme.typography.titleMedium) }
            items(notices) { paragraph ->
                Text(paragraph, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
            }
        }
    }
}

/** The generated notices file packaged with the app, split into its paragraphs. */
fun noticeParagraphs(
    text: String,
): List<String> = text.split(Regex("""\n\s*\n""")).map(String::trim).filter(String::isNotEmpty)
