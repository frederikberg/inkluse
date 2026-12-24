package com.frederikberg.inkluse.kit.status

import com.frederikberg.inkluse.kit.engine.RunMode
import com.frederikberg.inkluse.kit.engine.RunReason
import com.frederikberg.inkluse.kit.engine.RunReport
import com.frederikberg.inkluse.kit.engine.RunResult
import com.frederikberg.inkluse.kit.run.RunState

/** The live line under the Signal steps: what the check found so far. */
sealed interface LiveLine {
    data class Waiting(
        val text: String,
    ) : LiveLine

    /** A complete snapshot was found; *Start import* is offered. */
    data class FirstLook(
        val lines: List<String>,
        /** Chats with disappearing messages on; above 0 the screen offers to skip them. */
        val disappearingChats: Long = 0,
    ) : LiveLine

    data class Failed(
        val text: String,
        val diagnostic: String?,
    ) : LiveLine

    companion object {
        fun of(
            state: RunState,
            words: Words,
        ): LiveLine {
            val finished = state as? RunState.Finished
            if (finished == null || finished.mode !is RunMode.Check) return Waiting(FIRST_BACKUP)
            val outcome = finished.outcome
            val look = outcome.report as? RunReport.FirstLook
            return when {
                outcome.result != RunResult.FAILED && look != null ->
                    FirstLook(
                        StatusLines.firstLook(look, words),
                        look.disappearingChats,
                    )
                outcome.reason == RunReason.SIGNAL_STILL_WRITING -> Waiting(STILL_WRITING)
                outcome.result == RunResult.WAITING -> Waiting(FIRST_BACKUP)
                // A recovery key that does not open the backup is the person's slip, not a fault to report.
                else ->
                    Failed(
                        failure(outcome.reason),
                        outcome.diagnostic.takeUnless { outcome.reason == RunReason.WRONG_SIGNAL_KEY },
                    )
            }
        }

        /**
         * The table's sentence for a check that failed on the folder or the key, whose way out is on
         * the Signal screen; any other failure reads as an unreadable backup, with its diagnostic.
         */
        private fun failure(reason: RunReason?): String {
            val key = reason?.takeIf { it in SAID_ON_SIGNAL_SCREEN } ?: RunReason.UNREADABLE_BACKUP
            return PhoneStates.table[key.name.lowercase()].sentence.orEmpty()
        }

        private val SAID_ON_SIGNAL_SCREEN =
            setOf(RunReason.CANNOT_READ_FOLDER, RunReason.FOLDER_ACCESS_LOST, RunReason.WRONG_SIGNAL_KEY)

        const val FIRST_BACKUP = "Waiting for Signal's first backup…"
        const val STILL_WRITING = "Signal is still writing its backup…"
    }
}
