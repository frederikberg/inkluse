package com.frederikberg.inkluse.kit.status

import com.frederikberg.inkluse.kit.engine.LocalStatus
import com.frederikberg.inkluse.kit.engine.SourceStale

/** The notifications this app posts; each kind replaces its own earlier one. */
enum class NoticeKind {
    SOURCE_STALE,
    NOT_RUNNING,
    NEEDS_YOU,
    SIGN_IN_ENDING,
    MAY_BE_PAUSED,
    SETUP_UNFINISHED,
}

/**
 * One local notification of the table's [state]: due at [atMs] (a past time is due now), and again
 * every [repeatMs] while it stands; 0 posts it once.
 */
data class Notice(
    val kind: NoticeKind,
    val state: String,
    val atMs: Long,
    val repeatMs: Long,
    val title: String,
    val text: String,
)

/** When a notification of a state was last given: the system took it at [atMs]. */
data class Given(
    val state: String,
    val atMs: Long,
)

/**
 * The notifications to schedule, from the times the library's judge reports, the app's own states
 * and the table's words. The app replaces every earlier one with these and decides nothing of its
 * own. A notification counts as given only once the system took it ([given]): one that could not
 * be shown is due again at once, the next time the plan is made.
 */
object Notices {
    fun plan(
        status: LocalStatus,
        nowMs: Long,
        words: Words,
        facts: PhoneFacts = PhoneFacts(),
        given: (NoticeKind) -> Given? = { null },
        table: PhoneStates = PhoneStates.table,
    ): List<Notice> {
        val fill = Placeholders(status, words, facts, dated = true)
        val repeat = status.notify.repeatEveryMs

        // [from] is when the state began; null when that is not known, so it stands since it was
        // last given, or from now.
        fun notice(
            kind: NoticeKind,
            key: String,
            from: Long?,
        ): Notice? {
            val state = table[key]
            val title = state.title ?: return null
            val before = given(kind)?.takeIf { it.state == key }
            val first = from ?: before?.atMs ?: nowMs
            val last = before?.takeIf { it.atMs >= first }
            val due =
                when {
                    last == null -> first
                    repeat > 0 -> last.atMs + repeat
                    else -> return null
                }
            return Notice(kind, key, due, repeat, fill(title), fill(state.body.orEmpty()))
        }
        val notify = status.notify
        return listOfNotNull(
            notify.sourceStaleAtMs?.let {
                val key = if (notify.sourceStale == SourceStale.NO_NEW_BACKUP) "no_new_backup" else "import_behind"
                notice(NoticeKind.SOURCE_STALE, key, it)
            },
            notify.notRunningAtMs?.let { notice(NoticeKind.NOT_RUNNING, "not_running", it) },
            notify.needsYou?.let { notice(NoticeKind.NEEDS_YOU, it.name.lowercase(), notify.needsYouAtMs) },
            facts.signInEndsAtMs?.let {
                notice(NoticeKind.SIGN_IN_ENDING, "sign_in_ending", StatusLines.signInWarningAt(it))
            },
            if (facts.mayBePaused) notice(NoticeKind.MAY_BE_PAUSED, "may_be_paused", null) else null,
            facts.setupStepAtMs?.let {
                notice(NoticeKind.SETUP_UNFINISHED, "setup_unfinished", it + notify.setupReminderAfterMs)
            },
        )
    }
}
