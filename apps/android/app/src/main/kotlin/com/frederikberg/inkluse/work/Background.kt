package com.frederikberg.inkluse.work

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.net.toUri
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.ForegroundInfo
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequest
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import androidx.work.workDataOf
import com.frederikberg.inkluse.AppGraph
import com.frederikberg.inkluse.BuildConfig
import com.frederikberg.inkluse.InkluseApp
import com.frederikberg.inkluse.MainActivity
import com.frederikberg.inkluse.R
import com.frederikberg.inkluse.kit.engine.RunMode
import com.frederikberg.inkluse.kit.engine.RunOutcome
import com.frederikberg.inkluse.kit.run.ProgressPosts
import com.frederikberg.inkluse.kit.run.RunState
import com.frederikberg.inkluse.kit.run.SchedulePolicy
import com.frederikberg.inkluse.kit.status.Given
import com.frederikberg.inkluse.kit.status.Notice
import com.frederikberg.inkluse.kit.status.NoticeKind
import com.frederikberg.inkluse.kit.update.Releases
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import timber.log.Timber
import java.util.concurrent.TimeUnit

/** The three kinds of import job. */
enum class ImportKind {
    /** Started from the import screen; runs as a data-sync foreground service. */
    FIRST,

    /** The periodic job: unmetered network, charging. */
    NIGHTLY,

    /** One more nightly-style run when the last left work behind. */
    CONTINUATION,
}

/** What the app hands WorkManager; every decision about when and how long is [SchedulePolicy]'s. */
class Scheduling(
    private val context: Context,
) {
    private val work get() = WorkManager.getInstance(context)

    private val backgroundConstraints =
        Constraints
            .Builder()
            .setRequiredNetworkType(NetworkType.UNMETERED)
            .setRequiresCharging(true)
            .build()

    /** The import the person started on the import screen; a second tap while it runs changes nothing. */
    fun startImport(pastBreaker: Boolean) {
        val request =
            OneTimeWorkRequestBuilder<ImportWorker>()
                .setInputData(
                    workDataOf(
                        ImportWorker.KIND to ImportKind.FIRST.name,
                        ImportWorker.PAST_BREAKER to pastBreaker,
                    ),
                ).setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
                .build()
        work.enqueueUniqueWork(FIRST_IMPORT, ExistingWorkPolicy.KEEP, request)
    }

    /**
     * The nightly job, kept as it is when already scheduled. Its first run comes
     * [SchedulePolicy.NIGHTLY_FIRST_DELAY_HOURS] later, so it never starts beside the first import;
     * [firstRunNow] schedules it anew with its first run due at once, for the end-to-end test.
     */
    fun scheduleNightly(firstRunNow: Boolean = false) {
        val request =
            PeriodicWorkRequestBuilder<ImportWorker>(SchedulePolicy.NIGHTLY_INTERVAL_HOURS, TimeUnit.HOURS)
                .setInputData(workDataOf(ImportWorker.KIND to ImportKind.NIGHTLY.name))
                .setConstraints(backgroundConstraints)
                .setInitialDelay(if (firstRunNow) 0 else SchedulePolicy.NIGHTLY_FIRST_DELAY_HOURS, TimeUnit.HOURS)
                .build()
        val policy =
            if (firstRunNow) ExistingPeriodicWorkPolicy.CANCEL_AND_REENQUEUE else ExistingPeriodicWorkPolicy.KEEP
        work.enqueueUniquePeriodicWork(NIGHTLY, policy, request)
    }

    /**
     * The weekly look at the releases feed, on any network, kept as it is when already scheduled;
     * [firstRunNow] schedules it anew with its first look due at once, for the end-to-end test.
     */
    fun scheduleUpdateCheck(firstRunNow: Boolean = false) {
        val request =
            PeriodicWorkRequestBuilder<UpdateWorker>(UPDATE_EVERY_DAYS, TimeUnit.DAYS)
                .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
                .build()
        val policy =
            if (firstRunNow) ExistingPeriodicWorkPolicy.CANCEL_AND_REENQUEUE else ExistingPeriodicWorkPolicy.KEEP
        work.enqueueUniquePeriodicWork(UPDATE_CHECK, policy, request)
    }

    fun scheduleContinuation() {
        val request =
            OneTimeWorkRequestBuilder<ImportWorker>()
                .setInputData(workDataOf(ImportWorker.KIND to ImportKind.CONTINUATION.name))
                .setConstraints(backgroundConstraints)
                .build()
        work.enqueueUniqueWork(CONTINUATION, ExistingWorkPolicy.REPLACE, request)
    }

    /**
     * Replaces every scheduled notice with [notices]; a kind not among them is cancelled. A notice
     * that repeats is a periodic job, so it comes again while no run replans it (a phone where
     * Inkluse no longer runs is exactly when the repeat matters).
     */
    fun schedule(
        notices: List<Notice>,
        nowMs: Long,
    ) {
        for (kind in NoticeKind.entries) {
            val notice = notices.firstOrNull { it.kind == kind }
            if (notice == null) {
                work.cancelUniqueWork(noticeName(kind))
                continue
            }
            val delay = (notice.atMs - nowMs).coerceAtLeast(0)
            val data =
                workDataOf(
                    NoticeWorker.KIND to kind.name,
                    NoticeWorker.STATE to notice.state,
                    NoticeWorker.TITLE to notice.title,
                    NoticeWorker.TEXT to notice.text,
                )
            if (notice.repeatMs >= PeriodicWorkRequest.MIN_PERIODIC_INTERVAL_MILLIS) {
                val request =
                    PeriodicWorkRequestBuilder<NoticeWorker>(notice.repeatMs, TimeUnit.MILLISECONDS)
                        .setInitialDelay(delay, TimeUnit.MILLISECONDS)
                        .setInputData(data)
                        .build()
                work.enqueueUniquePeriodicWork(
                    noticeName(kind),
                    ExistingPeriodicWorkPolicy.CANCEL_AND_REENQUEUE,
                    request,
                )
            } else {
                val request =
                    OneTimeWorkRequestBuilder<NoticeWorker>()
                        .setInitialDelay(delay, TimeUnit.MILLISECONDS)
                        .setInputData(data)
                        .build()
                work.enqueueUniqueWork(noticeName(kind), ExistingWorkPolicy.REPLACE, request)
            }
        }
    }

    companion object {
        const val FIRST_IMPORT = "first-import"
        const val NIGHTLY = "nightly"
        const val CONTINUATION = "continuation"
        const val UPDATE_CHECK = "update-check"
        private const val UPDATE_EVERY_DAYS = 7L

        fun noticeName(kind: NoticeKind) = "notice-${kind.name.lowercase()}"

        const val CHANNEL_IMPORT = "import"
        const val CHANNEL_STATUS = "status"
        const val CHANNEL_UPDATES = "updates"

        fun createChannels(context: Context) {
            val manager = context.getSystemService(NotificationManager::class.java)
            manager.createNotificationChannel(
                NotificationChannel(CHANNEL_IMPORT, "Import in progress", NotificationManager.IMPORTANCE_LOW),
            )
            manager.createNotificationChannel(
                NotificationChannel(CHANNEL_STATUS, "When Inkluse needs you", NotificationManager.IMPORTANCE_DEFAULT),
            )
            manager.createNotificationChannel(
                NotificationChannel(CHANNEL_UPDATES, "New versions", NotificationManager.IMPORTANCE_DEFAULT),
            )
        }

        fun openApp(context: Context): PendingIntent =
            PendingIntent.getActivity(
                context,
                0,
                Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
                PendingIntent.FLAG_IMMUTABLE,
            )
    }
}

/**
 * One import run as a job. The first import promotes itself to a foreground service before it
 * starts; when Android refuses the service it runs as a background job with the nightly budget
 * instead ([SchedulePolicy.firstImport]). A stopped job (the system's limit, a lost constraint) ends
 * the run, which closes with a checkpoint and continues next time. After the run the notices are
 * rescheduled from the library's status, and a background run that left work enqueues one
 * continuation.
 */
class ImportWorker(
    context: Context,
    params: WorkerParameters,
) : CoroutineWorker(context, params) {
    override suspend fun doWork(): Result {
        val graph = (applicationContext as InkluseApp).currentGraph()
        val kind = ImportKind.valueOf(inputData.getString(KIND) ?: ImportKind.NIGHTLY.name)
        val meteredOk = graph.meteredOk()
        val inForeground = kind == ImportKind.FIRST && promoted()
        val mode =
            when (kind) {
                ImportKind.FIRST ->
                    SchedulePolicy.firstImport(meteredOk, inputData.getBoolean(PAST_BREAKER, false), inForeground)
                ImportKind.NIGHTLY, ImportKind.CONTINUATION -> SchedulePolicy.nightly(meteredOk)
            }.copy(skipDisappearing = runCatching { graph.setup.record.skipDisappearing }.getOrDefault(false))
        val outcome = run(graph, mode, inForeground)
        Timber.i("import job %s: %s, %s, %s", kind, outcome?.result, outcome?.reason, outcome?.report)
        outcome ?: return Result.success()
        graph.refreshPhone()
        graph.afterRun()
        if (!inForeground && SchedulePolicy.continues(outcome, graph.runs.status.value)) {
            graph.scheduling.scheduleContinuation()
        }
        return Result.success()
    }

    /**
     * Makes the job a data-sync foreground service. Android refuses it for a job restarted while the
     * app is in the background (Android 12 and later) and once the day's six hours of data sync are
     * used up (Android 15 and later).
     */
    private suspend fun promoted(): Boolean =
        try {
            setForeground(progressInfo(null))
            true
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            // ForegroundServiceStartNotAllowedException and its kin; none names anything of the person's.
            Timber.w(e, "the first import's foreground service was refused")
            false
        }

    /** The blocking run on an I/O thread; a stopped job ends it and still waits for its close. */
    private suspend fun run(
        graph: AppGraph,
        mode: RunMode,
        inForeground: Boolean,
    ): RunOutcome? =
        coroutineScope {
            val progress =
                launch {
                    if (!inForeground) return@launch
                    val posts = ProgressPosts()
                    graph.runs.state.collect { state ->
                        if (state is RunState.Running && posts.due(System.currentTimeMillis(), shown(state))) {
                            notifyProgress(state)
                        }
                    }
                }
            val stopper =
                launch {
                    try {
                        awaitCancellation()
                    } finally {
                        // The system ended the job: the time it granted is over.
                        if (isStopped) graph.runs.expire()
                    }
                }
            val outcome = withContext(NonCancellable + Dispatchers.IO) { graph.runs.run(mode) }
            stopper.cancel()
            progress.cancel()
            outcome
        }

    private fun notifyProgress(state: RunState.Running) {
        val manager = NotificationManagerCompat.from(applicationContext)
        if (!manager.areNotificationsEnabled()) return
        try {
            manager.notify(PROGRESS_ID, progressNotification(state))
        } catch (_: SecurityException) {
            // Notifications were turned off between the check and the post.
        }
    }

    private fun progressInfo(state: RunState.Running?): ForegroundInfo {
        val notification = progressNotification(state)
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            ForegroundInfo(PROGRESS_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC)
        } else {
            ForegroundInfo(PROGRESS_ID, notification)
        }
    }

    private fun progressNotification(state: RunState.Running?) =
        NotificationCompat
            .Builder(applicationContext, Scheduling.CHANNEL_IMPORT)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle("Archiving your Signal history")
            .setContentText("Keep Inkluse open on the charger until it is done.")
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(Scheduling.openApp(applicationContext))
            .apply {
                val shown = state?.let { shown(it) } ?: INDETERMINATE
                if (shown != INDETERMINATE) setProgress(PROGRESS_MAX, shown, false) else setProgress(0, 0, true)
            }.build()

    /** The bar's value for [state], or [INDETERMINATE] while the run knows no total. */
    private fun shown(state: RunState.Running): Int =
        if (state.total > 0) (state.done * PROGRESS_MAX / state.total).toInt() else INDETERMINATE

    companion object {
        const val KIND = "kind"
        const val PAST_BREAKER = "past_breaker"
        private const val PROGRESS_ID = 1
        private const val PROGRESS_MAX = 1000
        private const val INDETERMINATE = -1
    }
}

/**
 * Posts one status notification when its time has come, and records it as given once the system
 * took it; one that could not be shown stays due and goes out when the app next plans its notices.
 */
class NoticeWorker(
    context: Context,
    params: WorkerParameters,
) : CoroutineWorker(context, params) {
    override suspend fun doWork(): Result {
        val kind = NoticeKind.valueOf(inputData.getString(KIND) ?: return Result.failure())
        val manager = NotificationManagerCompat.from(applicationContext)
        if (!manager.areNotificationsEnabled()) return Result.success()
        val notification =
            NotificationCompat
                .Builder(applicationContext, Scheduling.CHANNEL_STATUS)
                .setSmallIcon(R.drawable.ic_notification)
                .setContentTitle(inputData.getString(TITLE))
                .setContentText(inputData.getString(TEXT))
                .setStyle(NotificationCompat.BigTextStyle().bigText(inputData.getString(TEXT)))
                .setContentIntent(Scheduling.openApp(applicationContext))
                .setAutoCancel(true)
                .build()
        try {
            manager.notify(NOTICE_ID_BASE + kind.ordinal, notification)
        } catch (_: SecurityException) {
            // Notifications were turned off between the check and the post.
            return Result.success()
        }
        val state = inputData.getString(STATE) ?: return Result.success()
        (applicationContext as InkluseApp).currentGraph().preferences.setGiven(
            kind,
            Given(state, System.currentTimeMillis()),
        )
        return Result.success()
    }

    companion object {
        const val KIND = "kind"
        const val STATE = "state"
        const val TITLE = "title"
        const val TEXT = "text"
        private const val NOTICE_ID_BASE = 100
    }
}

/**
 * The weekly look at the releases feed: when it names a version newer than this build, the owner is
 * told once, with a notification that opens the release page. A feed that cannot be read is no
 * notification and no error; one that could not be shown (notifications off) is shown next time.
 */
class UpdateWorker(
    context: Context,
    params: WorkerParameters,
) : CoroutineWorker(context, params) {
    override suspend fun doWork(): Result {
        val graph = (applicationContext as InkluseApp).currentGraph()
        val url = graph.releasesUrl ?: return Result.success()
        val tag = withContext(Dispatchers.IO) { Releases.latest(graph.http, url) }
        if (!Releases.announce(
                tag,
                BuildConfig.VERSION_NAME,
                graph.preferences.announcedRelease,
            )
        ) {
            return Result.success()
        }
        tag ?: return Result.success()
        val manager = NotificationManagerCompat.from(applicationContext)
        if (!manager.areNotificationsEnabled()) return Result.success()
        val page =
            PendingIntent.getActivity(
                applicationContext,
                0,
                Intent(Intent.ACTION_VIEW, (Releases.PAGE + tag).toUri()),
                PendingIntent.FLAG_IMMUTABLE,
            )
        val text = "Inkluse ${Releases.version(tag)} is out. Tap to open its release page and install it."
        val notification =
            NotificationCompat
                .Builder(applicationContext, Scheduling.CHANNEL_UPDATES)
                .setSmallIcon(R.drawable.ic_notification)
                .setContentTitle("A new version of Inkluse")
                .setContentText(text)
                .setStyle(NotificationCompat.BigTextStyle().bigText(text))
                .setContentIntent(page)
                .setAutoCancel(true)
                .build()
        try {
            manager.notify(UPDATE_ID, notification)
        } catch (_: SecurityException) {
            return Result.success()
        }
        graph.preferences.announcedRelease = tag
        return Result.success()
    }

    private companion object {
        const val UPDATE_ID = 200
    }
}
