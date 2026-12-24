package com.frederikberg.inkluse.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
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
) {
    val bottom: (@Composable () -> Unit)? =
        if (view.folderChosen && view.recoveryKeyStored && live is LiveLine.FirstLook) {
            { PrimaryButton("Start import", SignalTags.START_IMPORT, onClick = callbacks.onStartImport) }
        } else {
            null
        }
    // A failed check is said at the end of the steps; on a small display that is below the fold, so
    // the screen scrolls to it, and to the paste button above it.
    val scroll = rememberScrollState()
    val failed = live is LiveLine.Failed && view.folderChosen && view.recoveryKeyStored
    LaunchedEffect(failed) {
        if (failed) snapshotFlow { scroll.maxValue }.collect { scroll.animateScrollTo(it) }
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
            Text("Signal's recovery key is stored.", style = MaterialTheme.typography.bodyMedium)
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
                Text(
                    if (skipDisappearing) "They stay out of the archive." else "They are kept, marked as disappearing.",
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
