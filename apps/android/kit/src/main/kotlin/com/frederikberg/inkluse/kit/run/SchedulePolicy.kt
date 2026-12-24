package com.frederikberg.inkluse.kit.run

import com.frederikberg.inkluse.kit.engine.LocalStatus
import com.frederikberg.inkluse.kit.engine.RunMode
import com.frederikberg.inkluse.kit.engine.RunOutcome
import com.frederikberg.inkluse.kit.engine.RunReason
import com.frederikberg.inkluse.kit.engine.RunResult
import com.frederikberg.inkluse.kit.status.PhoneStates
import com.frederikberg.inkluse.kit.status.StatusLines

/**
 * When runs happen and how long they may take. The platform schedules; this decides.
 *
 * - The nightly run is a periodic job on an unmetered network while charging. Android ends a
 *   background job after ten minutes, so its budget leaves a minute for the closing checkpoint. The
 *   library keeps its seal reserve inside the budget, so most of the nine minutes is import.
 * - The first import is a job promoted to a data-sync foreground service, started from the import
 *   screen. Android 15 allows such a service six hours in 24, so its budget stops ten minutes short.
 */
object SchedulePolicy {
    const val NIGHTLY_INTERVAL_HOURS = 24L
    const val NIGHTLY_BUDGET_SECONDS = 9 * 60L
    const val FOREGROUND_BUDGET_SECONDS = 6 * 3600L - 10 * 60L

    /** The nightly job's first run comes one interval after it is scheduled, never beside the first import. */
    const val NIGHTLY_FIRST_DELAY_HOURS = NIGHTLY_INTERVAL_HOURS

    fun nightly(meteredOk: Boolean) = RunMode.Import(meteredOk, NIGHTLY_BUDGET_SECONDS, pastBreaker = false)

    fun foreground(
        meteredOk: Boolean,
        pastBreaker: Boolean,
    ) = RunMode.Import(meteredOk, FOREGROUND_BUDGET_SECONDS, pastBreaker)

    /**
     * Whether a finished background run left work it could do with more time: it ran out of budget, or
     * media other than what waits for Signal is still to be sent. A run that needs the person never
     * continues by itself, and neither does one whose budget gets it nowhere.
     */
    fun continues(
        outcome: RunOutcome,
        status: LocalStatus,
    ): Boolean =
        when {
            outcome.result == RunResult.FAILED || outcome.result == RunResult.WAITING -> false
            outcome.reason == RunReason.BUDGET_TOO_SHORT -> false
            outcome.result == RunResult.UNFINISHED -> true
            else -> status.waiting.messages > 0 || status.waiting.mediaBytes > status.waiting.forSignal
        }

    /**
     * Whether opening the app starts an import: the state the status screen shows says so
     * (spec/phone-states.json `on_open`), and no run is active.
     */
    fun runsOnOpen(
        status: LocalStatus,
        last: RunOutcome?,
        state: RunState,
        table: PhoneStates = PhoneStates.table,
    ): Boolean = state !is RunState.Running && table[StatusLines.shown(status, last)].onOpen

    /**
     * The first import's run. Android may refuse its foreground service (a job restarted from the
     * background, the day's six hours of data sync used up); without the service the job is an
     * ordinary background job, which Android ends at ten minutes, so it gets the nightly budget and
     * continues as the nightly job does.
     */
    fun firstImport(
        meteredOk: Boolean,
        pastBreaker: Boolean,
        serviceStarted: Boolean,
    ) = if (serviceStarted) foreground(meteredOk, pastBreaker) else nightly(meteredOk).copy(pastBreaker = pastBreaker)

    /** The import screen keeps the display on exactly while it is shown and an import runs. */
    fun keepScreenOn(
        importScreenShown: Boolean,
        state: RunState,
    ): Boolean = importScreenShown && state is RunState.Running && state.mode is RunMode.Import
}
