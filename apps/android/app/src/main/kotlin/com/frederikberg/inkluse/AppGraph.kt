package com.frederikberg.inkluse

import android.app.Activity
import android.content.Context
import android.net.ConnectivityManager
import android.os.Build
import androidx.core.app.NotificationManagerCompat
import com.frederikberg.inkluse.kit.auth.AuthConfigClient
import com.frederikberg.inkluse.kit.auth.OidcClient
import com.frederikberg.inkluse.kit.auth.SignIn
import com.frederikberg.inkluse.kit.auth.SignInState
import com.frederikberg.inkluse.kit.engine.Engine
import com.frederikberg.inkluse.kit.engine.FakeEngine
import com.frederikberg.inkluse.kit.engine.RunMode
import com.frederikberg.inkluse.kit.engine.RunOutcome
import com.frederikberg.inkluse.kit.keys.Keys
import com.frederikberg.inkluse.kit.run.RunState
import com.frederikberg.inkluse.kit.run.Runs
import com.frederikberg.inkluse.kit.run.SchedulePolicy
import com.frederikberg.inkluse.kit.setup.FileSetupRecordStore
import com.frederikberg.inkluse.kit.setup.Screen
import com.frederikberg.inkluse.kit.setup.SealedSecretStore
import com.frederikberg.inkluse.kit.setup.Setup
import com.frederikberg.inkluse.kit.setup.SetupStep
import com.frederikberg.inkluse.kit.status.Notices
import com.frederikberg.inkluse.kit.status.PhoneFacts
import com.frederikberg.inkluse.kit.status.Words
import com.frederikberg.inkluse.kit.update.Releases
import com.frederikberg.inkluse.platform.AndroidKeystoreKeys
import com.frederikberg.inkluse.platform.AppPause
import com.frederikberg.inkluse.platform.DocumentTreeSource
import com.frederikberg.inkluse.platform.LibraryEngine
import com.frederikberg.inkluse.work.Scheduling
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import timber.log.Timber
import java.io.File
import java.lang.ref.WeakReference
import java.time.ZoneId

/**
 * Everything the app is built from, by constructor, with no injection framework. Fixture mode keeps
 * its files apart from the live ones and plays the [FakeEngine]; otherwise the import library runs,
 * through [LibraryEngine]. A debug build may wrap the engine and the folder source ([DebugHooks]).
 */
class AppGraph(
    context: Context,
    val fixtureMode: Boolean,
) {
    private val app = context.applicationContext
    val appScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    private val root = File(app.noBackupFilesDir, if (fixtureMode) "fixture" else "live")
    private val keyPrefix = if (fixtureMode) "inkluse.fixture" else "inkluse"
    val stateDir: String = File(root, "engine").apply { mkdirs() }.path

    val secrets = SealedSecretStore(File(root, "secrets")) { item -> AndroidKeystoreKeys.forItem(item, keyPrefix) }
    val records = FileSetupRecordStore(File(root, "setup.json"))
    val preferences = Preferences(app, if (fixtureMode) "fixture" else "live")

    val engine: Engine =
        if (fixtureMode) {
            FakeEngine(
                FixtureMode.script(),
            )
        } else {
            DebugHooks.engine(LibraryEngine(deviceName = Build.MODEL))
        }

    val http = OkHttpClient()
    val signIn =
        SignIn(appScope, secrets, AuthConfigClient(http, SignIn.REDIRECT_URI), OidcClient(http), fixture = fixtureMode)

    private val vaultUrl = { (signIn.state.value as? SignInState.SignedIn)?.vaultUrl }

    val setup =
        Setup(
            engine = engine,
            secrets = secrets,
            records = records,
            tokens = signIn.tokenProvider,
            vaultUrl = vaultUrl,
            stateDir = stateDir,
            io = Dispatchers.IO,
            runActive = ::runActive,
            forgetDevice = { runs.forgetDevice() },
        )

    val runs =
        Runs(
            engine = engine,
            stateDir = stateDir,
            software = "Inkluse for Android ${BuildConfig.VERSION_NAME}",
            secrets = secrets,
            folder = { records.read()?.folder },
            sourceFor = { tree -> DocumentTreeSource.of(app.contentResolver, tree)?.let(DebugHooks::source) },
            tokens = signIn.tokenProvider,
            mediaAllowed = ::meteredOk,
        )

    val keys = Keys(engine, secrets, records, signIn.tokenProvider, vaultUrl, stateDir, Dispatchers.IO, ::runActive)

    private fun runActive(): Boolean = runs.state.value is RunState.Running

    val scheduling = Scheduling(app)

    fun words() = Words(ZoneId.systemDefault(), System::currentTimeMillis)

    private val _phone = MutableStateFlow(PhoneFacts())

    /**
     * What the status screen and the notifications tell beside the library's status: this app's
     * storage, the sign-in's end, whether notifications are off, whether Android may pause the app.
     * Read again by [refreshPhone].
     */
    val phone: StateFlow<PhoneFacts> = _phone.asStateFlow()

    /** Reads the facts of [phone] again; blocks for the system's answer on hibernation. */
    fun refreshPhone() {
        _phone.value =
            PhoneFacts(
                storageBytes = File(stateDir).walkTopDown().filter { it.isFile }.sumOf { it.length() },
                signInEndsAtMs = signIn.endsAtMs(),
                notificationsOff = !NotificationManagerCompat.from(app).areNotificationsEnabled(),
                mayBePaused = AppPause.mayBePaused(app),
            )
    }

    /**
     * The run's `meteredOk`: the library sends media only when it is set, and cannot see the network
     * itself. Set on a network that is not metered, and on any network when the person allows mobile
     * data.
     */
    fun meteredOk(): Boolean =
        preferences.mobileData || app.getSystemService(ConnectivityManager::class.java)?.isActiveNetworkMetered == false

    /** The third-party notices packaged with the app (tooling/third_party_notices.py writes them). */
    fun notices(): String = app.assets.open(NOTICES).use { it.readBytes().decodeToString() }

    /** The screen on display right now, null while none is; for the debug server. */
    val visibleScreen = MutableStateFlow<Screen?>(null)

    /** The activity on display, for the debug server to read its window flags. */
    @Volatile var visibleActivity: WeakReference<Activity>? = null

    /**
     * The releases feed the weekly update check reads; null in a build that was not installed from a
     * release, which does not look. A debug build's end-to-end test points it at a stand-in.
     */
    @Volatile var releasesUrl: String? = if (BuildConfig.CHECKS_RELEASES) Releases.LATEST else null

    private companion object {
        const val NOTICES = "third-party-notices.txt"
    }

    init {
        // A job may have started this process, on a locked phone: nothing missing is acted on here.
        setup.start(byScreen = false)
        appScope.launch(Dispatchers.IO) { refreshPhone() }
        signIn.restore()
        appScope.launch {
            signIn.state.collect { if (it is SignInState.SignedIn) setup.signedIn() }
        }
        // Each completed setup step plans the reminder of an unfinished setup anew; Start import ends it.
        appScope.launch(Dispatchers.IO) {
            setup.view
                .map { it.step to it.signalInputs }
                .distinctUntilChanged()
                .collect { afterRun() }
        }
        if (releasesUrl != null) scheduling.scheduleUpdateCheck()
    }

    /** The person opened the app (or tapped *Try again*): setup compares what is stored and acts on it. */
    fun openedByScreen() {
        setup.start(byScreen = true)
        runs.refreshStatus()
        if (signIn.state.value is SignInState.SignedIn) appScope.launch { setup.signedIn() }
    }

    /** *Set up this phone again*, after the person confirmed it. */
    suspend fun setUpAgain() {
        setup.startOver()
        runs.refreshStatus()
    }

    /** The check on the Signal screen: scans and uploads nothing. */
    suspend fun check(): RunOutcome? =
        withContext(Dispatchers.IO) { runs.run(RunMode.Check).also { refreshPhone() } }.also { outcome ->
            Timber.i("check: %s, %s, %s", outcome?.result, outcome?.reason, outcome?.report?.javaClass?.simpleName)
            afterRun()
        }

    /** *Start import*, *Continue import* and *Import anyway*: the first import's job, and the nightly job behind it. */
    fun startImport(pastBreaker: Boolean = false) {
        if (setup.record.step != SetupStep.DONE) setup.finish()
        scheduling.startImport(pastBreaker)
        scheduling.scheduleNightly()
        appScope.launch(Dispatchers.IO) { afterRun() }
    }

    /**
     * The app came to the front: what it reads from the system is read again, the notices follow,
     * the nightly job is in place (Android drops jobs of an app it paused), and an import starts when
     * the shown state says so (spec/phone-states.json `on_open`).
     */
    fun cameToFront() {
        appScope.launch(Dispatchers.IO) {
            refreshPhone()
            runs.refreshStatus()
            afterRun()
            if (setup.record.step != SetupStep.DONE) return@launch
            scheduling.scheduleNightly()
            val last = (runs.state.value as? RunState.Finished)?.outcome
            if (SchedulePolicy.runsOnOpen(runs.status.value, last, runs.state.value)) {
                scheduling.startImport(pastBreaker = false)
            }
        }
    }

    /**
     * After every run, every completed setup step and whenever the app comes to the front: the notices
     * follow the latest status, and a setup left before *Start import* is reminded of.
     */
    fun afterRun() {
        val now = System.currentTimeMillis()
        scheduling.schedule(Notices.plan(runs.status.value, now, words(), facts(), preferences::given), now)
    }

    /** [phone] with when the newest setup step was completed, while setup is not through. */
    fun facts(): PhoneFacts {
        val record = runCatching { records.read() }.getOrNull()
        return phone.value.copy(setupStepAtMs = record?.takeIf { it.step != SetupStep.DONE }?.stepAtMs)
    }
}
