package com.frederikberg.inkluse.kit.status

import com.frederikberg.inkluse.kit.engine.ClockLevel
import com.frederikberg.inkluse.kit.engine.LocalStatus
import com.frederikberg.inkluse.kit.engine.RunOutcome
import com.frederikberg.inkluse.kit.engine.RunReason
import com.frederikberg.inkluse.kit.engine.RunReport
import com.frederikberg.inkluse.kit.engine.RunResult
import com.frederikberg.inkluse.kit.engine.SourceStale
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale

/** A button a state can offer, one per key of the table's `buttons`; the screen maps each to its action. */
enum class StatusAction {
    ARCHIVE_NOW,
    CONTINUE_IMPORT,
    IMPORT_ANYWAY,
    SHARE_DIAGNOSTIC,
    PASTE_ARCHIVE_KEY,
    PASTE_RECOVERY_KEY,
    CHOOSE_FOLDER,
    SIGN_IN,
    SET_UP_AGAIN,
    TURN_ON_NOTIFICATIONS,
    KEEP_RUNNING,
}

/** A state the app knows of itself, shown below the status's state with its own sentence and buttons. */
data class StatusNote(
    val state: String,
    val sentence: String,
    val actions: List<StatusAction>,
)

/**
 * What the status screen says: the lines of the two clocks, what waits, what this phone keeps, when
 * the sign-in ends, what the last run left out, the shown [state] of spec/phone-states with its
 * sentence and buttons, and the app's own states below it. A line whose fact is unknown is null and
 * not shown.
 */
data class StatusView(
    val archivedUpTo: String,
    val lastRun: String,
    val waiting: String,
    val storage: String?,
    val signInEnds: String?,
    val leftOut: String?,
    val state: String,
    val todo: String?,
    val actions: List<StatusAction>,
    val notes: List<StatusNote> = emptyList(),
    /** What *Share diagnostic* shares; the button is offered only when there is one. */
    val diagnostic: String? = null,
)

/** What the app knows beside the library's status. */
data class PhoneFacts(
    /** Bytes the app keeps on this phone (its index and what waits to be sent). */
    val storageBytes: Long? = null,
    /** When the sign-in ends, as far as the vault states the sign-in's lifetime. */
    val signInEndsAtMs: Long? = null,
    /** The system will not show this app's notifications. */
    val notificationsOff: Boolean = false,
    /** Android may pause this app when it is not opened for months: it is not exempt. */
    val mayBePaused: Boolean = false,
    /** While setup is not through: when the person completed its newest step; null before the first. */
    val setupStepAtMs: Long? = null,
)

/** Words for times and sizes, in the phone's zone, in English. */
class Words(
    private val zone: ZoneId,
    private val now: () -> Long,
) {
    private val time = DateTimeFormatter.ofPattern("HH:mm", Locale.ENGLISH)
    private val weekday = DateTimeFormatter.ofPattern("EEEE", Locale.ENGLISH)
    private val date = DateTimeFormatter.ofPattern("d MMM", Locale.ENGLISH)
    private val dateYear = DateTimeFormatter.ofPattern("d MMM yyyy", Locale.ENGLISH)

    fun nowMs(): Long = now()

    /** "today 03:52", "yesterday 03:52", "Tuesday 03:31", "14 Dec 03:31". */
    fun at(ms: Long): String {
        val moment = Instant.ofEpochMilli(ms).atZone(zone)
        return "${day(ms)} ${moment.format(time)}"
    }

    /** "today", "yesterday", "Tuesday" within the past week, else a date. */
    fun day(ms: Long): String {
        val moment = Instant.ofEpochMilli(ms).atZone(zone)
        val today = Instant.ofEpochMilli(now()).atZone(zone).toLocalDate()
        val days = today.toEpochDay() - moment.toLocalDate().toEpochDay()
        return when {
            days == 0L -> "today"
            days == 1L -> "yesterday"
            days in 2..6 -> moment.format(weekday)
            moment.year == today.year -> moment.format(date)
            else -> moment.format(dateYear)
        }
    }

    /** "today", "yesterday", "3 days ago". */
    fun ago(ms: Long): String {
        val today = Instant.ofEpochMilli(now()).atZone(zone).toLocalDate()
        val days =
            today.toEpochDay() -
                Instant
                    .ofEpochMilli(ms)
                    .atZone(zone)
                    .toLocalDate()
                    .toEpochDay()
        return when {
            days <= 0L -> "today"
            days == 1L -> "yesterday"
            else -> "$days days ago"
        }
    }

    /**
     * "1 Nov to 3 Dec" when both lie in this year, otherwise both with their year:
     * "12 Mar 2016 to 22 Dec 2026".
     */
    fun span(
        fromMs: Long,
        toMs: Long,
    ): String {
        val year = Instant.ofEpochMilli(now()).atZone(zone).year
        val thisYear = listOf(fromMs, toMs).all { Instant.ofEpochMilli(it).atZone(zone).year == year }
        val format = if (thisYear) date else dateYear
        return "${Instant.ofEpochMilli(fromMs).atZone(zone).format(format)} to " +
            Instant.ofEpochMilli(toMs).atZone(zone).format(format)
    }

    /** "22 Dec" or "22 Dec 2025". */
    fun date(ms: Long): String {
        val moment = Instant.ofEpochMilli(ms).atZone(zone)
        val today = Instant.ofEpochMilli(now()).atZone(zone).toLocalDate()
        return moment.format(if (moment.year == today.year) date else dateYear)
    }

    companion object {
        /** "312 MB", "31.2 GB": decimal units, as phones show storage. */
        fun bytes(count: Long): String {
            val units = listOf("bytes", "KB", "MB", "GB", "TB")
            var value = count.toDouble()
            var unit = 0
            while (value >= 1000 && unit < units.lastIndex) {
                value /= 1000
                unit++
            }
            return when {
                unit == 0 -> "$count bytes"
                value >= 100 -> "%.0f %s".format(Locale.ENGLISH, value, units[unit])
                else -> "%.1f %s".format(Locale.ENGLISH, value, units[unit])
            }
        }

        /** "412,318". */
        fun count(n: Long): String = "%,d".format(Locale.ENGLISH, n)

        fun plural(
            n: Long,
            one: String,
            many: String = one + "s",
        ) = "${count(n)} ${if (n == 1L) one else many}"
    }
}

/** The status screen's text from the library's status and the last outcome this app saw. */
object StatusLines {
    /** How long before the sign-in's end the screen and a notification ask to sign in again. */
    const val SIGN_IN_WARNING_DAYS = 7L

    fun of(
        status: LocalStatus,
        last: RunOutcome?,
        words: Words,
        facts: PhoneFacts = PhoneFacts(),
        table: PhoneStates = PhoneStates.table,
    ): StatusView {
        val archived =
            status.sourceClockMs?.let { "Archived up to: ${words.at(it)} (Signal's backup)" }
                ?: "Archived up to: nothing yet"
        val lastRun =
            status.phoneClockMs?.let { "Last run: ${words.at(it)}, ${resultWord(status.lastResult, status.reason)}" }
                ?: "Last run: none yet"
        val forSignal = status.waiting.forSignal
        val waiting =
            "Waiting: ${Words.plural(status.waiting.messages, "message")}, " +
                "${Words.bytes(status.waiting.mediaBytes)} of media" +
                if (forSignal > 0) " (${Words.bytes(forSignal)} until Signal finishes)" else ""
        val storage = facts.storageBytes?.let { "Storage used on this phone: ${Words.bytes(it)}" }
        val signInEnds = facts.signInEndsAtMs?.let { "Sign-in ends around ${words.date(it)}" }
        val leftOut =
            status.framesLeftOut.takeIf { it > 0 }?.let {
                "Left out: ${Words.plural(it, "item")} this version could not read"
            }
        val diagnostic = status.diagnostic ?: last?.diagnostic
        val shown = table[shown(status, last)]
        val fill = Placeholders(status, words, facts)
        val notes =
            appStates(facts, words).map { key ->
                val note = table[key]
                StatusNote(key, fill(note.sentence.orEmpty()), note.buttons)
            }
        return StatusView(
            archived,
            lastRun,
            waiting,
            storage,
            signInEnds,
            leftOut,
            shown.key,
            shown.sentence?.let(fill::invoke),
            shown.buttons.filter { it != StatusAction.SHARE_DIAGNOSTIC || diagnostic != null },
            notes,
            diagnostic,
        )
    }

    /**
     * The key of the state the screen shows (spec/phone-states.md): the needs-you reason, the
     * reason, a reason this process saw that the library does not keep (a run refused before it
     * reached the library), a stale phone clock, Signal not making backups, or ok.
     */
    fun shown(
        status: LocalStatus,
        last: RunOutcome?,
    ): String {
        val reason = status.notify.needsYou ?: status.reason ?: last?.reason
        return when {
            reason != null -> reason.name.lowercase()
            status.phoneClockLevel.stale() -> "not_running"
            status.sourceClockLevel.stale() && status.notify.sourceStale == SourceStale.NO_NEW_BACKUP -> "no_new_backup"
            else -> "ok"
        }
    }

    /** The app's own states that stand now, in the order the screen shows them. */
    fun appStates(
        facts: PhoneFacts,
        words: Words,
    ): List<String> =
        listOfNotNull(
            "notifications_off".takeIf { facts.notificationsOff },
            "may_be_paused".takeIf { facts.mayBePaused },
            facts.signInEndsAtMs
                ?.takeIf { words.nowMs() >= signInWarningAt(it) }
                ?.let { "sign_in_ending" },
        )

    fun signInWarningAt(endsAtMs: Long) = endsAtMs - SIGN_IN_WARNING_DAYS * DAY_MS

    private fun ClockLevel?.stale() = this != null && this != ClockLevel.FRESH

    /** The words both phones use for how a run ended: stopped (by the person), not finished (out of time), failed. */
    private fun resultWord(
        result: RunResult?,
        reason: RunReason?,
    ): String =
        when (result) {
            RunResult.OK -> "ok"
            RunResult.OK_MEDIA_WAITING -> "ok, media waiting"
            RunResult.WAITING -> "waiting for Signal"
            RunResult.UNFINISHED -> if (reason == RunReason.CANCELLED) "stopped" else "not finished"
            RunResult.FAILED -> "failed"
            null -> "none"
        }

    private const val DAY_MS = 86_400_000L

    /**
     * The first-look sentence of a check, in the shape the Signal screen shows it, ending with the
     * archive's room at the vault against the attachments when the vault states a quota.
     */
    fun firstLook(
        look: RunReport.FirstLook,
        words: Words,
        table: PhoneStates = PhoneStates.table,
    ): List<String> =
        listOfNotNull(
            "${Words.plural(look.messages, "message")} in ${Words.plural(look.chats, "chat")}" +
                if (look.firstMessageAtMs != null && look.lastMessageAtMs != null) {
                    ", ${words.span(look.firstMessageAtMs, look.lastMessageAtMs)}."
                } else {
                    "."
                },
            "${Words.plural(look.attachments, "attachment")}, ${Words.bytes(look.mediaBytes)}" +
                if (look.attachmentsNotOnPhone > 0) {
                    "; ${Words.count(
                        look.attachmentsNotOnPhone,
                    )} are not on this phone (never downloaded, or offloaded by Signal)."
                } else {
                    "."
                },
            "Signal's backup uses ${Words.bytes(look.signalBackupBytes)} on this phone.",
            if (look.disappearingChats > 0) {
                "Disappearing messages: ${Words.plural(look.disappearingChats, "chat")}, " +
                    "${Words.plural(look.disappearingMessages, "message")}."
            } else {
                null
            },
            look.signalVersion?.let { "Written by Signal $it." } ?: "Signal did not state its version.",
            look.archiveRoom?.let { room ->
                val left = (room.quotaBytes - room.usedBytes).coerceAtLeast(0)
                table.firstLook
                    .getValue(if (left < look.mediaBytes) "room_short" else "room")
                    .replace("{room_left}", Words.bytes(left))
                    .replace("{attachment_bytes}", Words.bytes(look.mediaBytes))
            },
        )
}

/** Fills the table's placeholders from the status and the app's facts (spec/phone-states.md). */
class Placeholders(
    private val status: LocalStatus,
    private val words: Words,
    private val facts: PhoneFacts,
    /**
     * Days are named by their date, not by "today" or a weekday: a notification's text is fixed when
     * it is planned and read later, possibly days later.
     */
    private val dated: Boolean = false,
) {
    private fun day(ms: Long) = if (dated) words.date(ms) else words.day(ms)

    operator fun invoke(text: String): String =
        PLACEHOLDER.replace(text) { match ->
            when (val name = match.groupValues[1]) {
                "phone_day" -> status.phoneClockMs?.let(::day) ?: "the first run"
                "source_day" -> status.sourceClockMs?.let(::day) ?: "the first run"
                "ends" -> facts.signInEndsAtMs?.let(words::date) ?: "soon"
                "changed" -> Words.count(status.breaker?.changed ?: 0)
                "known" -> Words.count(status.breaker?.known ?: 0)
                "items" -> Words.plural(status.framesLeftOut, "item")
                "room" ->
                    status.archiveFull
                        ?.room
                        ?.let {
                            " (${Words.bytes(it.usedBytes)} of ${Words.bytes(it.quotaBytes)})"
                        }.orEmpty()
                else -> error("spec/phone-states.json names an unknown placeholder {$name}")
            }
        }

    private companion object {
        val PLACEHOLDER = Regex("""\{([a-z_]+)\}""")
    }
}
