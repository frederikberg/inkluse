package com.frederikberg.inkluse.debug

import android.app.Application
import android.content.ClipData
import android.content.ClipboardManager
import android.content.pm.ApplicationInfo
import android.os.Handler
import android.os.Looper
import android.view.WindowManager
import androidx.work.WorkInfo
import androidx.work.WorkManager
import com.frederikberg.inkluse.AppGraph
import com.frederikberg.inkluse.kit.auth.OidcTokens
import com.frederikberg.inkluse.kit.auth.SignInState
import com.frederikberg.inkluse.kit.engine.Breaker
import com.frederikberg.inkluse.kit.engine.DeviceInfo
import com.frederikberg.inkluse.kit.engine.Engine
import com.frederikberg.inkluse.kit.engine.FakeEngine
import com.frederikberg.inkluse.kit.engine.FakeScript
import com.frederikberg.inkluse.kit.engine.RunReport
import com.frederikberg.inkluse.kit.engine.Source
import com.frederikberg.inkluse.kit.run.RunState
import com.frederikberg.inkluse.kit.setup.DeviceAnswer
import com.frederikberg.inkluse.kit.status.NoticeKind
import com.frederikberg.inkluse.kit.status.Notices
import com.frederikberg.inkluse.kit.status.StatusLines
import com.frederikberg.inkluse.platform.SecretClipboard
import com.frederikberg.inkluse.ui.pasteBack
import com.frederikberg.inkluse.ui.reviewLine
import com.frederikberg.inkluse.work.Scheduling
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import timber.log.Timber
import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/** Starts the in-memory log and the debug server; called by name from the main source set. */
object DebugInstaller {
    const val PORT = 8766

    /** The archive key of the archive the `existing` script seeds; invented. */
    const val EXISTING_KEY = "inkluse-archive-key-1-fake-0123456789abcdef01234567"

    /** An invented recovery key of Signal's shape. */
    const val RECOVERY_KEY = FakeEngine.SAMPLE_RECOVERY_KEY

    private const val DAY_MS = 86_400_000L

    private var server: DebugServer? = null

    /** Every run this process finished, oldest first, as the walk reads them back. */
    private val history = java.util.concurrent.CopyOnWriteArrayList<JsonObject>()
    private val logs = RingBufferLogTree()
    private var planted = false

    @JvmStatic
    @Synchronized
    fun install(
        app: Application,
        graph: AppGraph,
    ) {
        if (app.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE == 0) return
        if (!planted) {
            Timber.plant(logs)
            Timber.plant(Timber.DebugTree())
            planted = true
        }
        graph.appScope.launch {
            graph.runs.state.collect { run -> if (run is RunState.Finished) history += runOf(run) }
        }
        server?.stop()
        server =
            DebugServer({ stateOf(app, graph) }, { route, params -> act(app, graph, route, params) }, logs, PORT).also {
                it.start()
                Timber.i("debug server on 127.0.0.1:%d", PORT)
            }
    }

    /** The library's engine with the end-to-end test's seams; see [TestSeams]. */
    @JvmStatic
    fun engine(engine: Engine): Engine = TestSeams.engine(engine)

    @JvmStatic
    fun source(source: Source): Source = TestSeams.source(source)

    private fun stateOf(
        app: Application,
        graph: AppGraph,
    ): JsonObject {
        val view = graph.setup.view.value
        val run = graph.runs.state.value
        val words = graph.words()
        val local = graph.runs.status.value
        val facts = graph.phone.value
        val status = StatusLines.of(local, (run as? RunState.Finished)?.outcome, words, facts)
        val flags =
            onMain {
                graph.visibleActivity
                    ?.get()
                    ?.window
                    ?.attributes
                    ?.flags
            }
        return buildJsonObject {
            put("fixtureMode", graph.fixtureMode)
            put("meteredOk", graph.meteredOk())
            put("mobileData", graph.preferences.mobileData)
            put("mayBePaused", facts.mayBePaused)
            put("notificationsOff", facts.notificationsOff)
            put("signedIn", graph.signIn.state.value is SignInState.SignedIn)
            put(
                "signInStatus",
                graph.signIn.status.value
                    .toString(),
            )
            put("screen", graph.visibleScreen.value?.name)
            put("keepScreenOn", flags?.let { it and WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON != 0 })
            put("secure", flags?.let { it and WindowManager.LayoutParams.FLAG_SECURE != 0 })
            put(
                "setup",
                buildJsonObject {
                    put("step", view.step.name)
                    put("busy", view.busy)
                    put("error", view.error)
                    put("archives", view.archives?.size)
                    put("archiveKeyShown", view.newArchiveKey != null)
                    put("review", view.review?.let { reviewLine(it) })
                    put(
                        "others",
                        JsonArray(
                            view.review
                                ?.others
                                .orEmpty()
                                .map { JsonPrimitive(it.first.id) },
                        ),
                    )
                    put("folderChosen", view.folderChosen)
                    put("recoveryKeyStored", view.recoveryKeyStored)
                    put("unreadable", view.unreadable)
                    put("invite", view.invite)
                    put("skipDisappearing", view.skipDisappearing)
                    put("deviceId", graph.keys.deviceId())
                    put(
                        "stateFiles",
                        JsonArray(
                            File(graph.stateDir)
                                .list()
                                .orEmpty()
                                .sorted()
                                .map { JsonPrimitive(it) },
                        ),
                    )
                },
            )
            put("run", runOf(run))
            put(
                "status",
                buildJsonObject {
                    put("archivedUpTo", status.archivedUpTo)
                    put("lastRun", status.lastRun)
                    put("waiting", status.waiting)
                    put("storage", status.storage)
                    put("signInEnds", status.signInEnds)
                    put("leftOut", status.leftOut)
                    put("state", status.state)
                    put("todo", status.todo)
                    put("diagnostic", status.diagnostic != null)
                    put(
                        "notes",
                        JsonArray(
                            status.notes.map { note ->
                                buildJsonObject {
                                    put("state", note.state)
                                    put("sentence", note.sentence)
                                    put("actions", JsonArray(note.actions.map { JsonPrimitive(it.name) }))
                                }
                            },
                        ),
                    )
                    put("lastResult", local.lastResult?.name)
                    put("reason", local.reason?.name)
                    put("needsYou", local.notify.needsYou?.name)
                    put("archiveFull", local.archiveFull?.code)
                    put("sourceStale", local.notify.sourceStale.name)
                    put("framesLeftOut", local.framesLeftOut)
                    put("waitingMessages", local.waiting.messages)
                    put("waitingMediaBytes", local.waiting.mediaBytes)
                    put("waitingForSignal", local.waiting.forSignal)
                    put("actions", JsonArray(status.actions.map { JsonPrimitive(it.name) }))
                },
            )
            put(
                "notices",
                JsonArray(
                    Notices
                        .plan(
                            local,
                            System.currentTimeMillis(),
                            words,
                            graph.facts(),
                            graph.preferences::given,
                        ).map {
                            buildJsonObject {
                                put("kind", it.kind.name)
                                put("state", it.state)
                                put("atMs", it.atMs)
                                put("repeatMs", it.repeatMs)
                                put("title", it.title)
                                put("text", it.text)
                            }
                        },
                ),
            )
            put("work", workOf(app))
            put("releasesUrl", graph.releasesUrl)
            put("announcedRelease", graph.preferences.announcedRelease)
            put("runs", JsonArray(history.toList()))
            put(
                "hold",
                buildJsonObject {
                    put("holding", TestSeams.holding)
                    put("attachmentsOpened", TestSeams.attachmentsOpened)
                },
            )
        }
    }

    private fun runOf(run: RunState): JsonObject =
        when (run) {
            RunState.Idle -> buildJsonObject { put("state", "idle") }
            is RunState.Running ->
                buildJsonObject {
                    put("state", "running")
                    put("mode", run.mode.toString())
                    put("phase", run.phase.name)
                    put("done", run.done)
                    put("total", run.total)
                }
            is RunState.Finished ->
                buildJsonObject {
                    put("state", "finished")
                    put("atMs", run.atMs)
                    put("mode", run.mode.toString())
                    put("result", run.outcome.result.name)
                    put("reason", run.outcome.reason?.name)
                    put("report", reportOf(run.outcome.report) ?: JsonNull)
                    put("diagnostic", run.outcome.diagnostic != null)
                }
        }

    private fun reportOf(report: RunReport?): JsonObject? =
        when (report) {
            null -> null
            is RunReport.FirstLook ->
                buildJsonObject {
                    put("kind", "FirstLook")
                    put("messages", report.messages)
                    put("chats", report.chats)
                    put("attachments", report.attachments)
                    put("signalVersion", report.signalVersion)
                }
            is RunReport.Imported ->
                buildJsonObject {
                    put("kind", "Imported")
                    put("newMessages", report.newMessages)
                    put("changedMessages", report.changedMessages)
                    put("mediaUploaded", report.mediaUploaded)
                    put("mediaWaitingForSignal", report.mediaWaitingForSignal)
                    put("bytesSent", report.bytesSent)
                    put("framesRefused", report.framesRefused)
                    put("mediaRefused", report.mediaRefused)
                }
        }

    /** Each unique job the app schedules, with its WorkManager state and id (JobScheduler's extras name it). */
    private fun workOf(app: Application): JsonObject {
        val work = WorkManager.getInstance(app)
        val names =
            listOf(Scheduling.FIRST_IMPORT, Scheduling.NIGHTLY, Scheduling.CONTINUATION, Scheduling.UPDATE_CHECK) +
                NoticeKind.entries.map(Scheduling::noticeName)
        return JsonObject(
            names.associateWith { name ->
                val infos =
                    runCatching {
                        work
                            .getWorkInfosForUniqueWork(
                                name,
                            ).get(5, TimeUnit.SECONDS)
                    }.getOrNull().orEmpty()
                infos.lastOrNull()?.let { info: WorkInfo ->
                    buildJsonObject {
                        put("id", info.id.toString())
                        put("state", info.state.name)
                        put("runAttempts", info.runAttemptCount)
                        put("constraints", info.constraints.toString())
                    }
                } ?: JsonNull
            },
        )
    }

    private fun act(
        app: Application,
        graph: AppGraph,
        route: String,
        params: Map<String, String>,
    ): JsonObject {
        val setup = graph.setup
        when (route) {
            "/action/sign-in" -> runBlocking { graph.signIn.begin(params["address"] ?: "inkluse.example.org") }
            "/action/sign-out" -> graph.signIn.signOut()
            "/action/invite" -> setup.invite(params["code"].orEmpty())
            "/action/create" -> runBlocking { setup.createArchive() }
            "/action/skip-disappearing" -> setup.skipDisappearing(param(params, "on") == "TRUE")
            "/action/have-key" -> setup.haveArchiveKey()
            "/action/paste-back" ->
                runBlocking {
                    setup.pasteBack(
                        params["key"] ?: setup.view.value.newArchiveKey
                            .orEmpty(),
                        ownCopy = false,
                    )
                }
            // The archive key screen's Copy, and its paste-back from whatever the clipboard holds then.
            "/action/copy-archive-key" ->
                onMain {
                    SecretClipboard(app).copySecret(
                        SecretClipboard.ARCHIVE_KEY_LABEL,
                        setup.view.value.newArchiveKey ?: throw IllegalArgumentException("no key shown"),
                    )
                }
            "/action/paste-back-clipboard" -> runBlocking { pasteBack(graph, SecretClipboard(app)) }
            // A second writer, as a password manager is: the text under its own label.
            "/fixture/clipboard" ->
                onMain {
                    val clipboard = app.getSystemService(ClipboardManager::class.java)
                    clipboard.setPrimaryClip(
                        ClipData.newPlainText(
                            "Password manager",
                            params["text"] ?: throw IllegalArgumentException("text"),
                        ),
                    )
                }
            // What the library keeps for a device as a writer, and its memory of the device list.
            "/fixture/state-files" ->
                File(graph.stateDir).let { dir ->
                    File(dir, "writer").mkdirs()
                    for (name in listOf("writer/outbox", "index.db", "import.json", "memory.json")) {
                        File(dir, name).writeText("{}")
                    }
                }
            "/action/paste-existing" -> runBlocking { setup.pasteExisting(params["key"] ?: EXISTING_KEY) }
            "/action/answer" ->
                setup.answer(
                    params["device"] ?: throw IllegalArgumentException("device"),
                    DeviceAnswer.valueOf(params["answer"] ?: throw IllegalArgumentException("answer")),
                )
            "/action/enrol" -> runBlocking { setup.enrol() }
            "/action/folder" -> setup.folderChosen(FixtureDocumentsProvider.treeUri(app).toString())
            "/action/recovery-key" -> runBlocking { setup.recoveryKey(params["key"] ?: RECOVERY_KEY) }
            "/action/check" -> runBlocking { graph.check() }
            "/action/start-import" -> graph.startImport(pastBreaker = params["past_breaker"] == "true")
            "/action/mobile-data" -> graph.preferences.mobileData = param(params, "on") == "TRUE"
            "/action/nightly-now" -> graph.scheduling.scheduleNightly(firstRunNow = true)
            "/action/set-up-again" -> runBlocking { graph.setUpAgain() }
            // What coming to the front does: the system's answers read again, notices planned, a run on open.
            "/action/came-to-front" -> graph.cameToFront()
            "/action/refresh-phone" -> graph.refreshPhone()
            "/fixture/sign-in-token" ->
                graph.signIn.adopt(
                    params["vault"] ?: throw IllegalArgumentException("vault"),
                    OidcTokens(
                        accessToken = params["token"] ?: throw IllegalArgumentException("token"),
                        issuer = "test",
                        clientId = "test",
                    ),
                    params["sign_in_days"]?.toInt(),
                )
            "/fixture/archive-key" -> TestSeams.archiveKey = params["key"]?.ifEmpty { null }
            // A stand-in for the releases feed, looked at once now; a debug build looks at none by itself.
            "/fixture/releases" -> {
                graph.releasesUrl = params["url"] ?: throw IllegalArgumentException("url")
                graph.scheduling.scheduleUpdateCheck(firstRunNow = true)
            }
            "/fixture/hold-media" -> TestSeams.hold(param(params, "after").toInt())
            "/fixture/release-media" -> TestSeams.release()
            "/action/cancel" -> graph.runs.cancel()
            "/fixture/folder" ->
                FixtureDocumentsProvider.write(
                    app,
                    FixtureDocumentsProvider.Shape.valueOf(param(params, "shape")),
                )
            "/fixture/script" -> fake(graph).reset(script(param(params, "scenario"), params["devices"]?.toInt() ?: 1))
            "/fixture/patch" -> fake(graph).script = patch(fake(graph).script, params)
            "/fixture/revoke-self" ->
                fake(graph).revoke(
                    graph.records.read()?.anchor ?: throw IllegalArgumentException("no archive yet"),
                    graph.keys.deviceId() ?: throw IllegalArgumentException("no device yet"),
                )
            "/fixture/rotate-elsewhere" ->
                fake(graph).rotateElsewhere(
                    graph.records.read()?.anchor ?: throw IllegalArgumentException("no archive yet"),
                )
            else -> throw IllegalArgumentException("no route $route")
        }
        return stateOf(app, graph)
    }

    private fun param(
        params: Map<String, String>,
        name: String,
    ) = params[name]?.uppercase()?.replace('-', '_') ?: throw IllegalArgumentException(name)

    private fun fake(graph: AppGraph): FakeEngine =
        graph.engine as? FakeEngine ?: throw IllegalArgumentException("not in fixture mode")

    /**
     * The fake's starting points: no archive yet, or one this sign-in already has with [devices] other
     * phones in it.
     */
    private fun script(
        scenario: String,
        devices: Int,
    ): FakeScript {
        val now = System.currentTimeMillis()
        return when (scenario) {
            "FRESH" -> FakeScript()
            "EXISTING" ->
                FakeScript(
                    existingArchive =
                        FakeScript.ExistingArchive(
                            archiveKey = EXISTING_KEY,
                            createdAtMs = now - 30L * DAY_MS,
                            devices =
                                (0 until devices).map { n ->
                                    DeviceInfo(
                                        id = "%02x".format(0x0f + n).repeat(16),
                                        software =
                                            if (n % 2 ==
                                                0
                                            ) {
                                                "Inkluse for iPhone 0.1.0"
                                            } else {
                                                "Inkluse for Android 0.1.0"
                                            },
                                        enrolledAtMs = now - (30L - n) * DAY_MS,
                                        watched = true,
                                        revoked = false,
                                        lastCheckpointAtMs = now - (3L + n) * DAY_MS,
                                        lastSealAtMs = now - (3L + n) * DAY_MS,
                                        recordsAfterLastSeal = 212L + n,
                                    )
                                },
                        ),
                )
            else -> throw IllegalArgumentException("unknown scenario $scenario")
        }
    }

    /** Changes how the next runs behave, keeping the fake vault as it is. */
    private fun patch(
        script: FakeScript,
        params: Map<String, String>,
    ): FakeScript {
        var next = script
        params["folder"]?.let { next = next.copy(folder = FakeScript.Folder.valueOf(it.uppercase().replace('-', '_'))) }
        params["steps"]?.let { next = next.copy(importSteps = it.toInt()) }
        params["step_ms"]?.let { next = next.copy(stepMs = it.toLong()) }
        // The breaker counts the archived messages: those of the backup the first look describes.
        params["breaker"]?.let {
            next = next.copy(breaker = if (it == "on") Breaker(next.firstLook.messages, 5_812) else null)
        }
        params["media_waiting"]?.let { next = next.copy(mediaWaitingAfterImport = it == "on") }
        params["unreachable"]?.let { next = next.copy(vaultUnreachable = it == "on") }
        params["recovery_key_wrong"]?.let { next = next.copy(recoveryKeyWrong = it == "on") }
        params["read_failure"]?.let { next = next.copy(readFailure = it.ifEmpty { null }) }
        params["left_out"]?.let { next = next.copy(framesLeftOut = it.toLongOrNull() ?: 0) }
        params["vault_refused"]?.let { next = next.copy(vaultRefusesMedia = it == "on") }
        params["budget_too_short"]?.let { next = next.copy(budgetTooShort = it == "on") }
        params["storage_failed"]?.let { next = next.copy(storageFailed = it == "on") }
        params["archive_full"]?.let { next = next.copy(archiveFull = it.ifEmpty { null }) }
        params["invite_required"]?.let { next = next.copy(inviteRequired = it.ifEmpty { null }) }
        params["setup_reminder_ms"]?.let { next = next.copy(setupReminderAfterMs = it.toLong()) }
        return next
    }

    /** Runs [block] on the main thread and waits for it; window state may only be read there. */
    private fun <T> onMain(block: () -> T): T? {
        var result: T? = null
        val done = CountDownLatch(1)
        Handler(Looper.getMainLooper()).post {
            result = runCatching(block).getOrNull()
            done.countDown()
        }
        done.await(2, TimeUnit.SECONDS)
        return result
    }
}
