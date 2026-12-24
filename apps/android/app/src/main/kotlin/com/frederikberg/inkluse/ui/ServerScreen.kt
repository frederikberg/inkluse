package com.frederikberg.inkluse.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.frederikberg.inkluse.kit.auth.SignInStatus

object ServerTags {
    const val SCREEN = "server"
    const val ADDRESS = "server-address"
    const val SIGN_IN = "server-sign-in"
    const val STATUS = "server-status"
    const val ABOUT = "server-about"
}

data class ServerState(
    val address: String,
    val status: SignInStatus,
    /** A stored sign-in was refused, so the screen says so instead of reading as a first start. */
    val ended: Boolean,
    val fixtureMode: Boolean,
) {
    val busy: Boolean get() =
        status is SignInStatus.Working ||
            status is SignInStatus.Exchanging ||
            status is SignInStatus.WaitingForBrowser
}

@Composable
fun ServerScreen(
    state: ServerState,
    onAddress: (String) -> Unit,
    onSignIn: () -> Unit,
    onCancel: () -> Unit,
    onAbout: () -> Unit = {},
) {
    ScreenFrame("Inkluse", ServerTags.SCREEN) {
        Text(
            "Inkluse keeps an encrypted archive of your Signal history on a server you choose. " +
                "Type its address and sign in.",
            style = MaterialTheme.typography.bodyLarge,
        )
        if (state.ended) ErrorLine("This phone was signed out. Sign in again.")
        OutlinedTextField(
            value = state.address,
            onValueChange = onAddress,
            label = { Text("Server") },
            placeholder = { Text("inkluse.example.org") },
            singleLine = true,
            enabled = !state.busy,
            keyboardOptions =
                KeyboardOptions(
                    keyboardType = KeyboardType.Uri,
                    imeAction = ImeAction.Go,
                    autoCorrectEnabled = false,
                ),
            keyboardActions = KeyboardActions(onGo = { if (state.address.isNotBlank() && !state.busy) onSignIn() }),
            modifier = Modifier.fillMaxWidth().testTag(ServerTags.ADDRESS),
        )
        PrimaryButton(
            "Sign in",
            ServerTags.SIGN_IN,
            enabled = state.address.isNotBlank() && !state.busy,
            onClick = onSignIn,
        )
        when (val status = state.status) {
            SignInStatus.Idle -> Unit
            SignInStatus.Working -> Progress("Asking the server how to sign in…", null)
            SignInStatus.WaitingForBrowser -> Progress("Finish signing in in the browser.", onCancel)
            SignInStatus.Exchanging -> Progress("Signing in…", null)
            is SignInStatus.Failed -> ErrorLine(status.message)
        }
        if (state.fixtureMode) {
            Text(
                "Fixture mode: invented data, no server.",
                style = MaterialTheme.typography.labelSmall,
            )
        }
        TextButton(onClick = onAbout, modifier = Modifier.testTag(ServerTags.ABOUT)) { Text(ABOUT_LABEL) }
    }
}

@Composable
private fun Progress(
    label: String,
    onCancel: (() -> Unit)?,
) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
        modifier = Modifier.testTag(ServerTags.STATUS),
    ) {
        CircularProgressIndicator(modifier = Modifier.size(20.dp), strokeWidth = 2.dp)
        Text(label, style = MaterialTheme.typography.bodyMedium)
        if (onCancel != null) TextButton(onClick = onCancel) { Text("Cancel") }
    }
}
