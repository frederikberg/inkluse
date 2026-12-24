package com.frederikberg.inkluse.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.relocation.BringIntoViewRequester
import androidx.compose.foundation.relocation.bringIntoViewRequester
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.frederikberg.inkluse.kit.setup.SetupView
import com.frederikberg.inkluse.kit.status.LiveLine
import com.frederikberg.inkluse.kit.status.PhoneStates
import com.frederikberg.inkluse.kit.status.StatusAction

object SignalTags {
    const val SCREEN = "signal"
    const val CHOOSE_FOLDER = "signal-choose-folder"
    const val PASTE_RECOVERY_KEY = "signal-paste-recovery-key"
    const val LIVE = "signal-live"
    const val START_IMPORT = "signal-start-import"
    const val SHARE_DIAGNOSTIC = "signal-share-diagnostic"
    const val CHECK_AGAIN = "signal-check-again"
    const val SKIP_DISAPPEARING = "signal-skip-disappearing"
    const val SETTINGS_NEXT = "signal-settings-next"
    const val RECOVERY_KEY_STORED = "signal-recovery-key-stored"
    const val FIRST_LOOK_HEAD = "signal-first-look-head"
}

class SignalCallbacks(
    val onChooseFolder: () -> Unit,
    val onPasteRecoveryKey: () -> Unit,
    val onStartImport: () -> Unit,
    val onShareDiagnostic: (String) -> Unit,
    val onCheckAgain: () -> Unit,
    val onSkipDisappearing: (Boolean) -> Unit = {},
)

/**
 * Signal's own steps in its order, then the folder, the recovery key and the live line. Until a check
 * gives the first look, another recovery key can be pasted: a key that turns out wrong (an older one
 * from the password manager) is replaced here, without leaving setup.
 */
@Composable
fun SignalScreen(
    view: SetupView,
    live: LiveLine,
    callbacks: SignalCallbacks,
    /** Android may pause this app: *Start import* then opens its settings page, which the screen says first. */
    settingsOpenNext: Boolean = false,
) {
    val bottom: (@Composable () -> Unit)? =
        if (view.folderChosen && view.recoveryKeyStored && live is LiveLine.FirstLook) {
            {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (settingsOpenNext) {
                        Text(
                            SETTINGS_NEXT,
                            style = MaterialTheme.typography.bodyMedium,
                            modifier = Modifier.testTag(SignalTags.SETTINGS_NEXT),
                        )
                    }
                    PrimaryButton("Start import", SignalTags.START_IMPORT, onClick = callbacks.onStartImport)
                }
            }
        } else {
            null
        }
    // A failed check is said at the end of the steps; on a small display that is below the fold, so the
    // screen scrolls to it. The first look brings itself into view, from its headline down.
    val scroll = rememberScrollState()
    val scrollToEnd = view.folderChosen && view.recoveryKeyStored && live is LiveLine.Failed
    LaunchedEffect(scrollToEnd) {
        if (scrollToEnd) snapshotFlow { scroll.maxValue }.collect { scroll.animateScrollTo(it) }
    }
    ScreenFrame("Signal", SignalTags.SCREEN, bottom, scroll) {
        STEPS.forEachIndexed { index, step ->
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("${index + 1}.", style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.Bold)
                Text(step, style = MaterialTheme.typography.bodyLarge)
            }
        }
        if (view.folderChosen) {
            Text("Folder chosen.", style = MaterialTheme.typography.bodyMedium)
            SecondaryButton("Choose another folder", SignalTags.CHOOSE_FOLDER, onClick = callbacks.onChooseFolder)
        } else {
            PrimaryButton("Choose the same folder here", SignalTags.CHOOSE_FOLDER, onClick = callbacks.onChooseFolder)
        }
        if (view.recoveryKeyStored) {
            // Said only while it is true: a check that failed has not accepted the key.
            when (live) {
                is LiveLine.Waiting -> StoredKey(KEY_STORED_UNCHECKED)
                is LiveLine.FirstLook -> StoredKey(KEY_STORED)
                is LiveLine.Failed -> Unit
            }
            if (live !is LiveLine.FirstLook) {
                SecondaryButton(
                    "Paste Signal's recovery key again",
                    SignalTags.PASTE_RECOVERY_KEY,
                    enabled = !view.busy,
                    onClick = callbacks.onPasteRecoveryKey,
                )
            }
        } else {
            PrimaryButton(
                "Paste Signal's recovery key",
                SignalTags.PASTE_RECOVERY_KEY,
                enabled = !view.busy,
                onClick = callbacks.onPasteRecoveryKey,
            )
        }
        ErrorLine(view.error)
        if (view.folderChosen && view.recoveryKeyStored) Live(live, view.skipDisappearing, callbacks)
    }
}

@Composable
private fun Live(
    live: LiveLine,
    skipDisappearing: Boolean,
    callbacks: SignalCallbacks,
) {
    when (live) {
        is LiveLine.Waiting ->
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
                modifier = Modifier.testTag(SignalTags.LIVE),
            ) {
                CircularProgressIndicator(modifier = Modifier.size(20.dp), strokeWidth = 2.dp)
                Text(live.text, style = MaterialTheme.typography.bodyLarge)
            }
        is LiveLine.FirstLook -> {
            // Appended under the finished steps, the first look can start below the fold: once it is laid
            // out the screen scrolls to its headline, or shows all of it when it fits.
            val requester = remember { BringIntoViewRequester() }
            var placed by remember { mutableStateOf(false) }
            LaunchedEffect(placed) { if (placed) requester.bringIntoView() }
            Column(
                verticalArrangement = Arrangement.spacedBy(14.dp),
                modifier = Modifier.bringIntoViewRequester(requester).onGloballyPositioned { placed = true },
            ) {
                Text(
                    "Here is what Signal's backup holds. Nothing has been uploaded yet.",
                    style = MaterialTheme.typography.titleMedium,
                    modifier = Modifier.testTag(SignalTags.FIRST_LOOK_HEAD),
                )
                for (line in live.lines) {
                    Text(line, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.testTag(SignalTags.LIVE))
                }
                if (live.disappearingChats > 0) {
                    SwitchRow(
                        "Skip disappearing messages",
                        skipDisappearing,
                        SignalTags.SKIP_DISAPPEARING,
                        callbacks.onSkipDisappearing,
                    )
                    val kept =
                        if (skipDisappearing) {
                            "They stay out of the archive."
                        } else {
                            "They are kept, marked as disappearing."
                        }
                    Text(kept, style = MaterialTheme.typography.bodyMedium)
                }
                Text(
                    "Put the phone on the charger with Inkluse open; the screen stays on. It may take hours.",
                    style = MaterialTheme.typography.bodyMedium,
                )
            }
        }
        is LiveLine.Failed -> {
            ErrorLine(live.text)
            live.diagnostic?.let { diagnostic ->
                SecondaryButton(
                    PhoneStates.table.label(StatusAction.SHARE_DIAGNOSTIC),
                    SignalTags.SHARE_DIAGNOSTIC,
                ) { callbacks.onShareDiagnostic(diagnostic) }
                DiagnosticDestination()
            }
            SecondaryButton("Check again", SignalTags.CHECK_AGAIN, onClick = callbacks.onCheckAgain)
        }
    }
}

@Composable
private fun StoredKey(text: String) {
    Text(text, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.testTag(SignalTags.RECOVERY_KEY_STORED))
}

private const val KEY_STORED = "Signal's recovery key is stored."
private const val KEY_STORED_UNCHECKED = "$KEY_STORED It is checked once Signal's backup is complete."

/** Said under *Start import* while it opens Android's settings page of this app. */
const val SETTINGS_NEXT =
    "Android's settings open next: turn off Pause app activity if unused, then come back to Inkluse."

private val STEPS =
    listOf(
        "In Signal: Settings → Backups → On-Device Backups. If Signal warns that \"Optimize Signal Storage\" is on: " +
            "media it has offloaded will not be in the backup.",
        "Choose any folder for Signal's backups, then choose the same one here.",
        "Signal shows its recovery key and asks for it again: copy it, save " +
            "it in your password manager, enter it in Signal. " +
            "Already using Signal's backups? The key is under Settings → Backups → View recovery key.",
        "Tap Back Up Now and stay in Signal until it says the backup is done.",
        "Come back and paste the recovery key here.",
    )
