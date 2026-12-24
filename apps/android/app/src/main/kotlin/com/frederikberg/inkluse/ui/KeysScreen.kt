package com.frederikberg.inkluse.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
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
import androidx.compose.ui.unit.dp
import com.frederikberg.inkluse.kit.engine.DeviceInfo
import com.frederikberg.inkluse.kit.engine.OtherDeviceAction
import com.frederikberg.inkluse.kit.keys.Keys
import com.frederikberg.inkluse.kit.keys.KeysView
import com.frederikberg.inkluse.kit.keys.OwnerAct
import com.frederikberg.inkluse.kit.status.PhoneStates
import com.frederikberg.inkluse.kit.status.StatusAction
import com.frederikberg.inkluse.kit.status.Words

object KeysTags {
    const val SCREEN = "keys"
    const val REVEAL = "keys-reveal"
    const val READ_KEY = "keys-read-key"
    const val COPY = "keys-copy"
    const val HIDE = "keys-hide"
    const val RECOVERY_KEY = "keys-recovery-key"
    const val FOLDER = "keys-folder"
    const val DONE = "keys-done"
    const val BACK = "keys-back"
    const val CLOSE_DEVICES = "keys-close-devices"
    const val CONFIRM_REVOKE = "keys-confirm-revoke"
    const val CONFIRM_NOT_IN_USE = "keys-confirm-not-in-use"
    const val NEW_KEY_WAITS = "keys-new-key-waits"
    const val ABOUT = "keys-about"

    fun act(act: OwnerAct) = "keys-act-${act.name.lowercase()}"

    fun retire(
        device: String,
        action: OtherDeviceAction,
    ) = "keys-retire-$device-${action.name.lowercase()}"
}

/** What the Keys screen shows beyond the kit's view: the revealed read key, held only while shown. */
data class KeysState(
    val view: KeysView,
    val revealedReadKey: String?,
    /** Set when the phone has no screen lock, so showing the key asked for nothing. */
    val noScreenLock: Boolean,
    val thisDevice: String?,
    /** A run is active: acts that start a new key generation wait for it. */
    val newKeyWaits: Boolean = false,
)

class KeysCallbacks(
    val onReveal: () -> Unit,
    val onCopy: (String) -> Unit,
    val onHide: () -> Unit,
    /** The archive key is read from the clipboard for the act. */
    val onAct: (OwnerAct) -> Unit,
    val onRetire: (String, OtherDeviceAction) -> Unit,
    val onCloseDevices: () -> Unit,
    val onRecoveryKey: () -> Unit,
    val onBack: () -> Unit,
    /** Opens the system's folder picker for Signal's backup folder. */
    val onChooseFolder: () -> Unit = {},
    val onAbout: () -> Unit = {},
)

@Composable
fun KeysScreen(
    state: KeysState,
    words: Words,
    callbacks: KeysCallbacks,
) {
    val view = state.view
    ScreenFrame("Keys", KeysTags.SCREEN) {
        Text("Read key for your computer", style = MaterialTheme.typography.titleMedium)
        val readKey = state.revealedReadKey
        if (readKey == null) {
            PrimaryButton("Show the read key", KeysTags.REVEAL, onClick = callbacks.onReveal)
        } else {
            SecureWhileShown()
            if (state.noScreenLock) {
                Text(
                    "This phone has no screen lock, so anyone holding it can copy this key.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.error,
                )
            }
            KeyText(readKey, KeysTags.READ_KEY)
            SecondaryButton("Copy", KeysTags.COPY) { callbacks.onCopy(readKey) }
            TextButton(onClick = callbacks.onHide, modifier = Modifier.testTag(KeysTags.HIDE)) { Text("Hide") }
        }
        HorizontalDivider()
        Text(
            "These ask for the archive key: copy it in your password manager first.",
            style = MaterialTheme.typography.bodyMedium,
        )
        SecondaryButton(
            "New read key",
            KeysTags.act(OwnerAct.NEW_READ_KEY),
            enabled = !view.busy && !state.newKeyWaits,
        ) {
            callbacks.onAct(OwnerAct.NEW_READ_KEY)
        }
        if (state.newKeyWaits) {
            Text(
                Keys.NEW_KEY_WAITS,
                style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier.testTag(KeysTags.NEW_KEY_WAITS),
            )
        }
        SecondaryButton(
            "Devices",
            KeysTags.act(OwnerAct.DEVICES),
            enabled = !view.busy,
        ) { callbacks.onAct(OwnerAct.DEVICES) }
        SecondaryButton("Archive was rotated", KeysTags.act(OwnerAct.ARCHIVE_ROTATED), enabled = !view.busy) {
            callbacks.onAct(OwnerAct.ARCHIVE_ROTATED)
        }
        view.devices?.let { archive ->
            for (device in archive.devices) {
                Device(device, device.id == state.thisDevice, words, state.newKeyWaits, callbacks.onRetire)
            }
            TextButton(
                onClick = callbacks.onCloseDevices,
                modifier = Modifier.testTag(KeysTags.CLOSE_DEVICES),
            ) { Text("Close") }
        }
        HorizontalDivider()
        SecondaryButton(
            "Signal's recovery key changed",
            KeysTags.RECOVERY_KEY,
            enabled = !view.busy,
            onClick = callbacks.onRecoveryKey,
        )
        SecondaryButton(
            PhoneStates.table.label(StatusAction.CHOOSE_FOLDER),
            KeysTags.FOLDER,
            onClick = callbacks.onChooseFolder,
        )
        view.done?.let {
            Text(
                it,
                style = MaterialTheme.typography.bodyLarge,
                modifier = Modifier.testTag(KeysTags.DONE),
            )
        }
        ErrorLine(view.error)
        if (view.busy) CircularProgressIndicator()
        TextButton(onClick = callbacks.onAbout, modifier = Modifier.testTag(KeysTags.ABOUT)) { Text(ABOUT_LABEL) }
        TextButton(onClick = callbacks.onBack, modifier = Modifier.testTag(KeysTags.BACK)) { Text("Back") }
    }
}

@Composable
private fun Device(
    device: DeviceInfo,
    isThis: Boolean,
    words: Words,
    newKeyWaits: Boolean,
    onRetire: (String, OtherDeviceAction) -> Unit,
) {
    var confirmRevoke by rememberSaveable { mutableStateOf(false) }
    var confirmNotInUse by rememberSaveable { mutableStateOf(false) }
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            val last = device.lastCheckpointAtMs?.let { "last archived ${words.ago(it)}" } ?: "never archived"
            val name = if (isThis) "This phone" else device.software ?: "Device ${device.id.take(8)}"
            val state =
                when {
                    device.revoked -> ", revoked"
                    !device.watched -> ", not in use"
                    else -> ""
                }
            Text("$name, $last$state", style = MaterialTheme.typography.bodyMedium)
            if (!isThis && !device.revoked) {
                if (device.watched) {
                    TextButton(
                        onClick = { confirmNotInUse = true },
                        modifier = Modifier.testTag(KeysTags.retire(device.id, OtherDeviceAction.STOP_WATCHING)),
                    ) { Text("Not in use any more") }
                }
                TextButton(
                    onClick = { confirmRevoke = true },
                    enabled = !newKeyWaits,
                    modifier = Modifier.testTag(KeysTags.retire(device.id, OtherDeviceAction.REVOKE)),
                ) { Text("Lost or stolen") }
            }
            if (confirmNotInUse) {
                AlertDialog(
                    onDismissRequest = { confirmNotInUse = false },
                    title = { Text("Not in use any more?") },
                    text = {
                        Text(
                            "Inkluse stops watching this device: its health no longer counts, it stays in " +
                                "the archive and everything it wrote stays valid. Use this when it is not " +
                                "used any more.",
                        )
                    },
                    confirmButton = {
                        TextButton(
                            onClick = {
                                confirmNotInUse = false
                                onRetire(device.id, OtherDeviceAction.STOP_WATCHING)
                            },
                            modifier = Modifier.testTag(KeysTags.CONFIRM_NOT_IN_USE),
                        ) { Text("Stop watching it") }
                    },
                    dismissButton = { TextButton(onClick = { confirmNotInUse = false }) { Text("Cancel") } },
                )
            }
            if (confirmRevoke) {
                AlertDialog(
                    onDismissRequest = { confirmRevoke = false },
                    title = { Text("Lost or stolen?") },
                    text = {
                        Text(
                            "Its records after its last full signature stop " +
                                "counting, and the archive gets a new key. " +
                                "This cannot be undone.",
                        )
                    },
                    confirmButton = {
                        TextButton(
                            onClick = {
                                confirmRevoke = false
                                onRetire(device.id, OtherDeviceAction.REVOKE)
                            },
                            modifier = Modifier.testTag(KeysTags.CONFIRM_REVOKE),
                        ) { Text("Revoke this device") }
                    },
                    dismissButton = { TextButton(onClick = { confirmRevoke = false }) { Text("Cancel") } },
                )
            }
        }
    }
}
