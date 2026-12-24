package com.frederikberg.inkluse.ui

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.frederikberg.inkluse.AppGraph
import com.frederikberg.inkluse.BuildConfig
import com.frederikberg.inkluse.kit.auth.SignInState
import com.frederikberg.inkluse.kit.keys.OwnerAct
import com.frederikberg.inkluse.kit.run.RunState
import com.frederikberg.inkluse.kit.setup.Screen
import com.frederikberg.inkluse.kit.setup.Screens
import com.frederikberg.inkluse.kit.setup.SetupStep
import com.frederikberg.inkluse.kit.setup.SetupView
import com.frederikberg.inkluse.kit.setup.SignalChecks
import com.frederikberg.inkluse.kit.status.LiveLine
import com.frederikberg.inkluse.kit.status.StatusAction
import com.frederikberg.inkluse.kit.status.StatusLines
import com.frederikberg.inkluse.kit.update.Releases
import com.frederikberg.inkluse.platform.AuthResult
import com.frederikberg.inkluse.platform.SecretClipboard
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import timber.log.Timber

/** What only the activity can do for the screens. */
interface Platform {
    fun openBrowser(url: String)

    /** Opens the system folder picker; the choice arrives through the graph. */
    fun pickFolder()

    fun authenticate(
        title: String,
        done: (AuthResult) -> Unit,
    )

    fun share(text: String)

    /** Opens the system's page that exempts this app from being paused when unused. */
    fun keepRunning()

    /** Opens the system's notification settings of this app. */
    fun notificationSettings()
}

/** Picks the screen from the sign-in and the setup step, and wires each to the graph. */
@Composable
fun AppRoot(
    graph: AppGraph,
    platform: Platform,
    clipboard: SecretClipboard,
) {
    val signIn by graph.signIn.state.collectAsState()
    val setupView by graph.setup.view.collectAsState()
    var keysOpen by rememberSaveable { mutableStateOf(false) }
    val screen = Screens.current(signIn is SignInState.SignedIn, setupView.step, keysOpen)
    val scope = graph.appScope
    val words = remember { graph.words() }

    DisposableEffect(screen) {
        Timber.i("screen %s, setup step %s", screen, setupView.step)
        graph.visibleScreen.value = screen
        onDispose { graph.visibleScreen.value = null }
    }

    /** Reads the clipboard for a secret paste; an empty one is said, never passed on. */
    fun pasted(show: (String) -> Unit): String? =
        clipboard.paste() ?: null.also { show(EMPTY_CLIPBOARD) }

    // Asked at sign-in, so that the reminder of an unfinished setup can be shown from the first step on.
    val context = LocalContext.current
    val notifications = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { }
    val signedIn = signIn is SignInState.SignedIn
    LaunchedEffect(signedIn) {
        val needed =
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) !=
                PackageManager.PERMISSION_GRANTED
        // Once: a person who said no is not asked again at the next launch (the import screen says it).
        if (signedIn && needed && setupView.step != SetupStep.DONE && !graph.preferences.notificationsAsked) {
            graph.preferences.notificationsAsked = true
            notifications.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    // Both are declared before either screen returns early, so opening one keeps the other's state.
    var helpOpen by rememberSaveable { mutableStateOf(false) }
    var aboutOpen by rememberSaveable { mutableStateOf(false) }
    if (aboutOpen) {
        BackHandler { aboutOpen = false }
        val notices = remember { noticeParagraphs(graph.notices()) }
        AboutScreen(
            BuildConfig.VERSION_NAME,
            notices,
            onOpenSource = { platform.openBrowser(Releases.SOURCE) },
            onBack = { aboutOpen = false },
        )
        return
    }

    if (helpOpen) {
        BackHandler { helpOpen = false }
        HelpScreen(onAbout = { aboutOpen = true }, onBack = { helpOpen = false })
        return
    }

    var confirmSetUpAgain by rememberSaveable { mutableStateOf(false) }
    if (confirmSetUpAgain) {
        SetUpAgainDialog(
            onConfirm = {
                confirmSetUpAgain = false
                scope.launch { graph.setUpAgain() }
            },
            onDismiss = { confirmSetUpAgain = false },
        )
    }

    val runsUnreadable by graph.runs.unreadable.collectAsState()
    if (setupView.unreadable || runsUnreadable) {
        TroubleScreen(onTryAgain = graph::openedByScreen, onSetUpAgain = { scope.launch { graph.setUpAgain() } })
        return
    }

    when (screen) {
        Screen.SERVER -> {
            val status by graph.signIn.status.collectAsState()
            var address by rememberSaveable { mutableStateOf(graph.signIn.lastVaultUrl.orEmpty()) }
            ServerScreen(
                ServerState(address, status, (signIn as? SignInState.SignedOut)?.ended == true, graph.fixtureMode),
                onAddress = { address = it },
                onSignIn = { scope.launch { graph.signIn.begin(address)?.let(platform::openBrowser) } },
                onCancel = graph.signIn::cancel,
                onAbout = { aboutOpen = true },
            )
        }
        Screen.ARCHIVE ->
            ArchiveScreen(
                setupView,
                words,
                ArchiveCallbacks(
                    onCreate = { scope.launch { graph.setup.createArchive() } },
                    onHaveKey = graph.setup::haveArchiveKey,
                    onPasteExisting = {
                        pasted(graph.setup::showError)?.let { text ->
                            scope.launch {
                                graph.setup.pasteExisting(text)
                                if (graph.setup.view.value.error == null) clipboard.clear()
                            }
                        }
                    },
                    onCopy = {
                        clipboard.copySecret(SecretClipboard.ARCHIVE_KEY_LABEL, it)
                        graph.setup.dismissError()
                    },
                    onPasteBack = { scope.launch { pasteBack(graph, clipboard) } },
                    onBack = { scope.launch { graph.setup.backToArchives() } },
                    onAnswer = graph.setup::answer,
                    onEnrol = { scope.launch { graph.setup.enrol() } },
                    onInvite = graph.setup::invite,
                    onRetry = {
                        scope.launch {
                            if (setupView.step == SetupStep.REVIEW) graph.setup.review() else graph.setup.loadArchives()
                        }
                    },
                ),
            )
        Screen.SIGNAL -> SignalRoute(graph, platform, clipboard, setupView, ::pasted)
        Screen.IMPORT -> {
            val run by graph.runs.state.collectAsState()
            val status by graph.runs.status.collectAsState()
            val mobileData by graph.preferences.mobileDataFlow.collectAsState()
            val facts by graph.phone.collectAsState()
            val last = (run as? RunState.Finished)?.outcome
            val view = StatusLines.of(status, last, words, facts)
            ImportScreen(
                run,
                view,
                mobileData,
                ImportCallbacks(
                    onAction = { action ->
                        when (action) {
                            StatusAction.ARCHIVE_NOW, StatusAction.CONTINUE_IMPORT ->
                                graph.startImport(
                                    pastBreaker = false,
                                )
                            StatusAction.IMPORT_ANYWAY -> graph.startImport(pastBreaker = true)
                            StatusAction.SHARE_DIAGNOSTIC -> view.diagnostic?.let(platform::share)
                            StatusAction.PASTE_ARCHIVE_KEY -> {
                                keysOpen = true
                                pasted(graph.keys::showError)?.let { text ->
                                    scope.launch {
                                        graph.keys.act(OwnerAct.ARCHIVE_ROTATED, text)
                                        if (graph.keys.view.value.error == null) clipboard.clear()
                                    }
                                }
                            }
                            StatusAction.PASTE_RECOVERY_KEY -> {
                                keysOpen = true
                                pasted(graph.setup::showError)?.let { text ->
                                    scope.launch {
                                        graph.setup.recoveryKey(text)
                                        if (graph.setup.view.value.error == null) clipboard.clear()
                                    }
                                }
                            }
                            StatusAction.CHOOSE_FOLDER -> platform.pickFolder()
                            StatusAction.SIGN_IN -> signInAgain(graph, platform, signedOut = view.state == "signed_out")
                            StatusAction.SET_UP_AGAIN -> confirmSetUpAgain = true
                            StatusAction.TURN_ON_NOTIFICATIONS -> platform.notificationSettings()
                            StatusAction.KEEP_RUNNING -> platform.keepRunning()
                        }
                    },
                    onMobileData = { graph.preferences.mobileData = it },
                    onKeys = { keysOpen = true },
                    onHelp = { helpOpen = true },
                ),
            )
        }
        Screen.KEYS -> {
            BackHandler { keysOpen = false }
            KeysRoute(
                graph,
                platform,
                clipboard,
                setupView.error,
                ::pasted,
                onBack = { keysOpen = false },
                onAbout = { aboutOpen = true },
            )
        }
    }
}

/**
 * *Sign in again*. A sign-in the vault ended goes back to the server screen; one that still works is
 * kept while the browser signs in anew, and replaced only once the new one is stored.
 */
private fun signInAgain(
    graph: AppGraph,
    platform: Platform,
    signedOut: Boolean,
) {
    val vault = graph.signIn.lastVaultUrl
    if (signedOut || vault == null) {
        graph.signIn.signOut()
        return
    }
    graph.appScope.launch { graph.signIn.begin(vault)?.let(platform::openBrowser) }
}

/**
 * The paste-back of a new archive key from the clipboard: a copy this app made is refused, so the key
 * that passes is one that went through the password manager. The debug build's walk calls this too.
 */
suspend fun pasteBack(
    graph: AppGraph,
    clipboard: SecretClipboard,
) {
    val pasted = clipboard.pasteBack(SecretClipboard.ARCHIVE_KEY_LABEL)
    if (pasted == null) {
        graph.setup.showError(EMPTY_CLIPBOARD)
        return
    }
    graph.setup.pasteBack(pasted.text, pasted.ownCopy)
    if (graph.setup.view.value.error == null) clipboard.clear()
}

private const val EMPTY_CLIPBOARD = "The clipboard is empty. Copy the key first, then tap here again."

@Composable
private fun SignalRoute(
    graph: AppGraph,
    platform: Platform,
    clipboard: SecretClipboard,
    view: SetupView,
    pasted: ((String) -> Unit) -> String?,
) {
    val run by graph.runs.state.collectAsState()
    val facts by graph.phone.collectAsState()
    val words = remember { graph.words() }
    val ready = view.folderChosen && view.recoveryKeyStored
    // The check runs while this screen shows and Signal is not done; it stops at the first look or at a
    // failure, and starts again when the folder or the recovery key changes, or on *Check again*.
    var checkAgain by remember { mutableIntStateOf(0) }
    LaunchedEffect(ready, view.signalInputs, checkAgain) {
        while (ready && isActive) {
            val outcome = graph.check()
            if (outcome != null && !SignalChecks.again(outcome)) break
            delay(CHECK_EVERY_MS)
        }
    }
    SignalScreen(
        view,
        LiveLine.of(run, words),
        SignalCallbacks(
            onChooseFolder = platform::pickFolder,
            onPasteRecoveryKey = {
                pasted(graph.setup::showError)?.let { text ->
                    graph.appScope.launch {
                        graph.setup.recoveryKey(text)
                        if (graph.setup.view.value.error == null) clipboard.clear()
                    }
                }
            },
            onStartImport = {
                graph.startImport()
                // The end of setup: the nightly runs go on only while Android does not pause the app.
                if (graph.phone.value.mayBePaused) platform.keepRunning()
            },
            onShareDiagnostic = platform::share,
            onCheckAgain = { checkAgain++ },
            onSkipDisappearing = graph.setup::skipDisappearing,
        ),
        settingsOpenNext = facts.mayBePaused,
    )
}

@Composable
private fun KeysRoute(
    graph: AppGraph,
    platform: Platform,
    clipboard: SecretClipboard,
    setupError: String?,
    pasted: ((String) -> Unit) -> String?,
    onBack: () -> Unit,
    onAbout: () -> Unit,
) {
    val view by graph.keys.view.collectAsState()
    val run by graph.runs.state.collectAsState()
    var revealed by remember { mutableStateOf<String?>(null) }
    // Leaving the screen by any way (Back, the gesture, another screen taking over, the app going to
    // the background) closes the device list and forgets the archive key pasted for it.
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    DisposableEffect(lifecycle) {
        val observer =
            LifecycleEventObserver { _, event ->
                if (event == Lifecycle.Event.ON_STOP) {
                    revealed = null
                    graph.keys.leave()
                }
            }
        lifecycle.addObserver(observer)
        onDispose {
            lifecycle.removeObserver(observer)
            graph.keys.leave()
        }
    }
    var noLock by remember { mutableStateOf(false) }
    val words = remember { graph.words() }
    val scope = graph.appScope
    KeysScreen(
        KeysState(
            view.copy(error = view.error ?: setupError),
            revealed,
            noLock,
            graph.keys.deviceId(),
            newKeyWaits = run is RunState.Running,
        ),
        words,
        KeysCallbacks(
            onReveal = {
                platform.authenticate("Show the read key") { result ->
                    when (result) {
                        AuthResult.PASSED -> revealed = graph.keys.readKey()
                        AuthResult.NO_LOCK -> {
                            noLock = true
                            revealed = graph.keys.readKey()
                        }
                        AuthResult.FAILED -> Unit
                    }
                }
            },
            onCopy = {
                clipboard.copySecret(SecretClipboard.READ_KEY_LABEL, it)
                graph.keys.dismissError()
                graph.setup.dismissError()
            },
            onHide = { revealed = null },
            onAct = { act ->
                pasted(graph.keys::showError)?.let { text ->
                    scope.launch {
                        graph.keys.act(act, text)
                        if (graph.keys.view.value.error == null) clipboard.clear()
                    }
                }
            },
            onRetire = { device, action -> scope.launch { graph.keys.retire(device, action) } },
            onCloseDevices = graph.keys::closeDevices,
            onRecoveryKey = {
                pasted(graph.setup::showError)?.let { text ->
                    scope.launch {
                        graph.setup.recoveryKey(text)
                        if (graph.setup.view.value.error == null) clipboard.clear()
                    }
                }
            },
            onBack = {
                revealed = null
                graph.setup.dismissError()
                onBack()
            },
            onChooseFolder = platform::pickFolder,
            onAbout = onAbout,
        ),
    )
}

private const val CHECK_EVERY_MS = 15_000L
