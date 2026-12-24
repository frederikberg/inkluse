package com.frederikberg.inkluse.ui

import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import com.frederikberg.inkluse.kit.engine.RunMode
import com.frederikberg.inkluse.kit.run.ProgressLines
import com.frederikberg.inkluse.kit.run.RunState
import com.frederikberg.inkluse.kit.run.SchedulePolicy
import com.frederikberg.inkluse.kit.status.PhoneStates
import com.frederikberg.inkluse.kit.status.StatusAction
import com.frederikberg.inkluse.kit.status.StatusView

object ImportTags {
    const val SCREEN = "import"
    const val PROGRESS = "import-progress"
    const val ARCHIVED = "import-archived"
    const val LAST_RUN = "import-last-run"
    const val WAITING = "import-waiting"
    const val STORAGE = "import-storage"
    const val SIGN_IN_ENDS = "import-sign-in-ends"
    const val LEFT_OUT = "import-left-out"
    const val TODO = "import-todo"
    const val NOTE = "import-note"
    const val MOBILE_DATA = "import-mobile-data"
    const val KEYS = "import-keys"
    const val HELP = "import-help"
    const val PHASE = "import-phase"
    const val SENT = "import-sent"
    const val TIME_LEFT = "import-time-left"

    fun action(action: StatusAction) = "import-action-${action.name.lowercase()}"

    fun note(state: String) = "$NOTE-$state"
}

class ImportCallbacks(
    val onAction: (StatusAction) -> Unit,
    val onMobileData: (Boolean) -> Unit,
    val onKeys: () -> Unit,
    val onHelp: () -> Unit = {},
)

/**
 * Progress while an import runs, with the display kept on for as long as this screen shows it;
 * otherwise the status lines and the shown state's sentence with its buttons. The app's own states
 * (notifications off, a pause Android may impose, a sign-in in its last week) follow in both cases.
 */
@Composable
fun ImportScreen(
    run: RunState,
    status: StatusView,
    mobileData: Boolean,
    callbacks: ImportCallbacks,
) {
    KeepScreenOn(SchedulePolicy.keepScreenOn(importScreenShown = true, state = run))
    ScreenFrame("Inkluse", ImportTags.SCREEN) {
        if (run is RunState.Running && run.mode is RunMode.Import) {
            Progress(run)
        } else {
            Text(
                status.archivedUpTo,
                style = MaterialTheme.typography.bodyLarge,
                modifier = Modifier.testTag(ImportTags.ARCHIVED),
            )
            Text(
                status.lastRun,
                style = MaterialTheme.typography.bodyLarge,
                modifier = Modifier.testTag(ImportTags.LAST_RUN),
            )
            Text(
                status.waiting,
                style = MaterialTheme.typography.bodyLarge,
                modifier = Modifier.testTag(ImportTags.WAITING),
            )
            for ((line, tag) in listOf(
                status.storage to ImportTags.STORAGE,
                status.signInEnds to ImportTags.SIGN_IN_ENDS,
                status.leftOut to ImportTags.LEFT_OUT,
            )) {
                line?.let { Text(it, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.testTag(tag)) }
            }
            status.todo?.let {
                Text(it, style = MaterialTheme.typography.titleMedium, modifier = Modifier.testTag(ImportTags.TODO))
            }
            for (action in status.actions) {
                PrimaryButton(label(action), ImportTags.action(action)) { callbacks.onAction(action) }
                if (action == StatusAction.SHARE_DIAGNOSTIC) DiagnosticDestination()
            }
        }
        for (note in status.notes) {
            Text(
                note.sentence,
                style = MaterialTheme.typography.titleMedium,
                modifier = Modifier.testTag(ImportTags.note(note.state)),
            )
            for (action in note.actions) {
                SecondaryButton(label(action), ImportTags.action(action)) { callbacks.onAction(action) }
            }
        }
        HorizontalDivider()
        SwitchRow("Send media on mobile data", mobileData, ImportTags.MOBILE_DATA, callbacks.onMobileData)
        SecondaryButton("Keys", ImportTags.KEYS, onClick = callbacks.onKeys)
        TextButton(onClick = callbacks.onHelp, modifier = Modifier.testTag(ImportTags.HELP)) { Text(HELP_LABEL) }
    }
}

@Composable
private fun Progress(run: RunState.Running) {
    Text(
        "Archiving your Signal history. Keep Inkluse open on the charger; the screen stays on. It may take hours.",
        style = MaterialTheme.typography.bodyLarge,
    )
    Text(
        ProgressLines.phase(run.phase),
        style = MaterialTheme.typography.titleMedium,
        modifier = Modifier.testTag(ImportTags.PHASE),
    )
    if (run.total > 0) {
        LinearProgressIndicator(
            progress = { run.done.toFloat() / run.total },
            modifier = Modifier.fillMaxWidth().testTag(ImportTags.PROGRESS),
        )
    } else {
        LinearProgressIndicator(modifier = Modifier.fillMaxWidth().testTag(ImportTags.PROGRESS))
    }
    ProgressLines.sent(run)?.let {
        Text(it, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.testTag(ImportTags.SENT))
    }
    ProgressLines.timeLeft(run, System.currentTimeMillis())?.let {
        Text(it, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.testTag(ImportTags.TIME_LEFT))
    }
}

private fun label(action: StatusAction): String = PhoneStates.table.label(action)
