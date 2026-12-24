package com.frederikberg.inkluse.ui

import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag

object SetUpAgainTags {
    const val TROUBLE = "trouble"
    const val TRY_AGAIN = "trouble-try-again"
    const val SET_UP_AGAIN = "trouble-set-up-again"
    const val CONFIRM = "set-up-again-confirm"
    const val CANCEL = "set-up-again-cancel"
}

/** What *Set up this phone again* does, said before it does it. */
const val SET_UP_AGAIN_TEXT =
    "This phone gets a new device key and is added to the archive again: you paste the archive key " +
        "from your password manager, then Inkluse imports Signal's backup again. What it had not yet " +
        "uploaded is discarded; the sign-in and Signal's recovery key stay."

/** Asks before *Set up this phone again*; [onConfirm] only after the person said yes. */
@Composable
fun SetUpAgainDialog(
    onConfirm: () -> Unit,
    onDismiss: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Set up this phone again?") },
        text = { Text(SET_UP_AGAIN_TEXT) },
        confirmButton = {
            TextButton(onClick = onConfirm, modifier = Modifier.testTag(SetUpAgainTags.CONFIRM)) {
                Text("Set up again")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss, modifier = Modifier.testTag(SetUpAgainTags.CANCEL)) { Text("Cancel") }
        },
    )
}

/**
 * What this phone keeps for Inkluse is there but cannot be read: nothing was erased. The person can try
 * again (a phone just restarted reads its keys once unlocked) or set the phone up again.
 */
@Composable
fun TroubleScreen(
    onTryAgain: () -> Unit,
    onSetUpAgain: () -> Unit,
) {
    var confirm by rememberSaveable { mutableStateOf(false) }
    ScreenFrame("Inkluse", SetUpAgainTags.TROUBLE) {
        Text(TROUBLE_TEXT, style = MaterialTheme.typography.bodyLarge)
        PrimaryButton("Try again", SetUpAgainTags.TRY_AGAIN, onClick = onTryAgain)
        SecondaryButton("Set up this phone again", SetUpAgainTags.SET_UP_AGAIN) { confirm = true }
    }
    if (confirm) {
        SetUpAgainDialog(
            onConfirm = {
                confirm = false
                onSetUpAgain()
            },
            onDismiss = { confirm = false },
        )
    }
}

const val TROUBLE_TEXT =
    "Inkluse cannot read what it keeps on this phone. Nothing was erased. If the phone was just " +
        "restarted, unlock it and tap Try again. If that does not help, set this phone up again with " +
        "the archive key from your password manager."
