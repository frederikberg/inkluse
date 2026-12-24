package com.frederikberg.inkluse.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.frederikberg.inkluse.kit.engine.DeviceInfo
import com.frederikberg.inkluse.kit.setup.DeviceAnswer
import com.frederikberg.inkluse.kit.setup.Review
import com.frederikberg.inkluse.kit.setup.Setup
import com.frederikberg.inkluse.kit.setup.SetupStep
import com.frederikberg.inkluse.kit.setup.SetupView
import com.frederikberg.inkluse.kit.status.Words

object ArchiveTags {
    const val SCREEN = "archive"
    const val CREATE = "archive-create"
    const val CREATE_ANOTHER = "archive-create-another"
    const val CONFIRM_ANOTHER = "archive-confirm-another"
    const val HAVE_KEY = "archive-have-key"
    const val PASTE_EXISTING = "archive-paste-existing"
    const val KEY = "archive-key"
    const val COPY = "archive-copy"
    const val PASTE_BACK = "archive-paste-back"
    const val BACK = "archive-back"
    const val REVIEW_LINE = "archive-review-line"
    const val ENROL = "archive-enrol"
    const val RETRY = "archive-retry"
    const val INVITE = "archive-invite"
    const val SLOW = "archive-slow"

    fun answer(
        device: String,
        answer: DeviceAnswer,
    ) = "archive-answer-$device-${answer.name.lowercase()}"
}

class ArchiveCallbacks(
    val onCreate: () -> Unit,
    val onHaveKey: () -> Unit,
    val onPasteExisting: () -> Unit,
    val onCopy: (String) -> Unit,
    val onPasteBack: () -> Unit,
    val onBack: () -> Unit,
    val onAnswer: (String, DeviceAnswer) -> Unit,
    val onEnrol: () -> Unit,
    val onRetry: () -> Unit,
    val onInvite: (String) -> Unit = {},
)

/** Which archive, its key, and what enrolment builds on: setup steps two to five. */
@Composable
fun ArchiveScreen(
    view: SetupView,
    words: Words,
    callbacks: ArchiveCallbacks,
) {
    // With several devices to answer for, the button that adds this phone would end up below them.
    val review = view.review
    val bottom: (@Composable () -> Unit)? =
        if (view.step == SetupStep.REVIEW && review != null) {
            {
                PrimaryButton(
                    if (review.archive.exists) "Add this phone" else "Create the archive",
                    ArchiveTags.ENROL,
                    enabled = review.complete && !view.busy,
                    onClick = callbacks.onEnrol,
                )
            }
        } else {
            null
        }
    ScreenFrame("Archive", ArchiveTags.SCREEN, bottom) {
        when (view.step) {
            SetupStep.NEW_ARCHIVE_KEY -> NewKey(view, callbacks)
            SetupStep.EXISTING_ARCHIVE_KEY -> ExistingKey(view, callbacks)
            SetupStep.REVIEW -> ReviewPart(view, words, callbacks)
            else -> Choice(view, words, callbacks)
        }
        ErrorLine(view.error)
        if (view.busy) {
            val slow = slowStep(view)
            if (slow == null) {
                CircularProgressIndicator()
            } else {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    CircularProgressIndicator(modifier = Modifier.size(20.dp), strokeWidth = 2.dp)
                    Text(
                        slow,
                        style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.testTag(ArchiveTags.SLOW),
                    )
                }
            }
        }
    }
}

/** What to say beside the spinner while the review is signed: that step takes the longest of setup. */
private fun slowStep(view: SetupView): String? {
    val review = view.review ?: return null
    if (view.step != SetupStep.REVIEW) return null
    return if (review.archive.exists) Setup.ADDING_PHONE else Setup.CREATING_ARCHIVE
}

@Composable
private fun Choice(
    view: SetupView,
    words: Words,
    callbacks: ArchiveCallbacks,
) {
    val archives = view.archives
    var confirm by rememberSaveable { mutableStateOf(false) }
    when {
        archives == null ->
            if (!view.busy) SecondaryButton("Try again", ArchiveTags.RETRY, onClick = callbacks.onRetry)
        archives.isEmpty() -> {
            Text("There is no archive for this sign-in yet.", style = MaterialTheme.typography.bodyLarge)
            InviteField(view, callbacks.onInvite)
            PrimaryButton(
                "Create a new archive",
                ArchiveTags.CREATE,
                enabled = !view.busy,
                onClick = callbacks.onCreate,
            )
            SecondaryButton(
                "I have an archive key",
                ArchiveTags.HAVE_KEY,
                enabled = !view.busy,
                onClick = callbacks.onHaveKey,
            )
        }
        else -> {
            val lead =
                if (archives.size == 1) {
                    archives[0].createdAtMs?.let {
                        "You have an archive from ${words.date(
                            it,
                        )}. Paste its archive key."
                    }
                        ?: "You have an archive. Paste its archive key."
                } else {
                    "You have ${archives.size} archives. Paste the archive key of the one this phone belongs to."
                }
            Text(lead, style = MaterialTheme.typography.bodyLarge)
            PrimaryButton(
                "Paste the archive key",
                ArchiveTags.PASTE_EXISTING,
                enabled = !view.busy,
                onClick = callbacks.onPasteExisting,
            )
            SecondaryButton(
                "Create another archive",
                ArchiveTags.CREATE_ANOTHER,
                enabled = !view.busy,
            ) { confirm = true }
        }
    }
    if (confirm) {
        AlertDialog(
            onDismissRequest = { confirm = false },
            title = { Text("Create a second archive?") },
            text = {
                Text(
                    "This makes a second, separate archive with its own key. The archive you have stays as it is, " +
                        "and this phone will no longer add to it.",
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    confirm = false
                    callbacks.onCreate()
                }, modifier = Modifier.testTag(ArchiveTags.CONFIRM_ANOTHER)) { Text("Create a second archive") }
            },
            dismissButton = { TextButton(onClick = { confirm = false }) { Text("Cancel") } },
        )
    }
}

@Composable
private fun NewKey(
    view: SetupView,
    callbacks: ArchiveCallbacks,
) {
    val key = view.newArchiveKey ?: return
    SecureWhileShown()
    Text(
        "This is your archive key. Save it in your password manager as a new item: a new phone needs it.",
        style = MaterialTheme.typography.bodyLarge,
    )
    KeyText(key, ArchiveTags.KEY)
    SecondaryButton("Copy", ArchiveTags.COPY) { callbacks.onCopy(key) }
    Text("Then paste it back from your password manager.", style = MaterialTheme.typography.bodyLarge)
    PrimaryButton("Paste it back", ArchiveTags.PASTE_BACK, enabled = !view.busy, onClick = callbacks.onPasteBack)
    TextButton(onClick = callbacks.onBack, modifier = Modifier.testTag(ArchiveTags.BACK)) { Text("Back") }
}

@Composable
private fun ExistingKey(
    view: SetupView,
    callbacks: ArchiveCallbacks,
) {
    Text(
        "Copy the archive key in your password manager, then paste it here.",
        style = MaterialTheme.typography.bodyLarge,
    )
    PrimaryButton(
        "Paste the archive key",
        ArchiveTags.PASTE_EXISTING,
        enabled = !view.busy,
        onClick = callbacks.onPasteExisting,
    )
    TextButton(onClick = callbacks.onBack, modifier = Modifier.testTag(ArchiveTags.BACK)) { Text("Back") }
}

@Composable
private fun ReviewPart(
    view: SetupView,
    words: Words,
    callbacks: ArchiveCallbacks,
) {
    val review = view.review
    if (review == null) {
        if (!view.busy) SecondaryButton("Try again", ArchiveTags.RETRY, onClick = callbacks.onRetry)
        return
    }
    Text(
        reviewLine(review),
        style = MaterialTheme.typography.bodyLarge,
        modifier = Modifier.testTag(ArchiveTags.REVIEW_LINE),
    )
    // A new archive is created at *Create the archive*: the invite code typed at the choice is used, and
    // the field comes back here only when the server refused it.
    if (!review.archive.exists && view.inviteRefused) InviteField(view, callbacks.onInvite)
    if (review.others.isNotEmpty()) {
        Text("Is each of these devices still in use?", style = MaterialTheme.typography.titleMedium)
    }
    for ((device, answer) in review.others) OtherDevice(device, answer, words, callbacks.onAnswer)
    if (!review.complete) {
        Text("Answer for each device to continue.", style = MaterialTheme.typography.bodyMedium)
    }
    TextButton(onClick = callbacks.onBack, modifier = Modifier.testTag(ArchiveTags.BACK)) { Text("Back") }
}

/**
 * The vault's invite code, which a sign-in that is not the vault's operator needs to create an
 * archive. The field holds what is typed and hands every change on.
 */
@Composable
private fun InviteField(
    view: SetupView,
    onInvite: (String) -> Unit,
) {
    var text by rememberSaveable(view.step) { mutableStateOf(view.invite) }
    // The field outlives a restart of the app's process, setup's memory of it does not: hand it on again.
    LaunchedEffect(Unit) { if (text != view.invite) onInvite(text) }
    OutlinedTextField(
        value = text,
        onValueChange = {
            text = it
            onInvite(it)
        },
        label = { Text("Invite code") },
        supportingText = {
            Text(
                "Not the server's operator? Type the invite code the operator gave you.",
            )
        },
        singleLine = true,
        enabled = !view.busy,
        keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, keyboardType = KeyboardType.Ascii),
        modifier = Modifier.fillMaxWidth().testTag(ArchiveTags.INVITE),
    )
}

/** "This archive has 2 other devices", or that a new archive will be made. */
fun reviewLine(review: Review): String =
    if (review.archive.exists) {
        if (review.others.isEmpty()) {
            "This archive has no other devices."
        } else {
            "This archive has " + Words.plural(review.others.size.toLong(), "other device") + "."
        }
    } else {
        "A new archive will be created on the server, with this phone as its first device."
    }

@Composable
private fun OtherDevice(
    device: DeviceInfo,
    answer: DeviceAnswer?,
    words: Words,
    onAnswer: (String, DeviceAnswer) -> Unit,
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            val last = device.lastCheckpointAtMs?.let { "last archived ${words.ago(it)}" } ?: "never archived"
            val name = device.software ?: "Device ${device.id.take(8)}"
            Text("$name, $last", style = MaterialTheme.typography.bodyMedium)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                for ((choice, label) in ANSWERS) {
                    FilterChip(
                        selected = answer == choice,
                        onClick = { onAnswer(device.id, choice) },
                        label = { Text(label) },
                        modifier = Modifier.testTag(ArchiveTags.answer(device.id, choice)),
                    )
                }
            }
            if (answer == DeviceAnswer.LOST) {
                Text(
                    "Its records after its last full signature stop counting, and the archive gets a new key. " +
                        "Copy the new read key to your computer afterwards.",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        }
    }
}

private val ANSWERS =
    listOf(
        DeviceAnswer.STILL_IN_USE to "Still in use",
        DeviceAnswer.NOT_IN_USE to "Not in use any more",
        DeviceAnswer.LOST to "Lost or stolen",
    )
