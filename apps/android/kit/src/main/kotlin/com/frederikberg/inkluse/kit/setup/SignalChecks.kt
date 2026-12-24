package com.frederikberg.inkluse.kit.setup

import com.frederikberg.inkluse.kit.engine.RunOutcome
import com.frederikberg.inkluse.kit.engine.RunReason
import com.frederikberg.inkluse.kit.engine.RunResult

/** When the Signal step checks Signal's folder again on its own. */
object SignalChecks {
    /**
     * Again after [outcome] while Signal has not finished its backup, or after a failure that passes by
     * itself. A first look, or a failure only the person can end (a wrong key, a folder that cannot be
     * read), stops the checks until the folder or the recovery key changes or the person asks again.
     */
    fun again(outcome: RunOutcome): Boolean = outcome.result == RunResult.WAITING || outcome.reason in PASSING

    private val PASSING =
        setOf(RunReason.VAULT_UNREACHABLE, RunReason.SOURCE_CHANGED, RunReason.CANNOT_READ_WHILE_LOCKED)
}
