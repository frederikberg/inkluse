package com.frederikberg.inkluse.kit.status

import com.frederikberg.inkluse.kit.engine.ArchiveFull
import com.frederikberg.inkluse.kit.engine.ArchiveRoom
import com.frederikberg.inkluse.kit.engine.Breaker
import com.frederikberg.inkluse.kit.engine.ClockLevel
import com.frederikberg.inkluse.kit.engine.FakeScript
import com.frederikberg.inkluse.kit.engine.LocalStatus
import com.frederikberg.inkluse.kit.engine.NotifyTimes
import com.frederikberg.inkluse.kit.engine.RunMode
import com.frederikberg.inkluse.kit.engine.RunOutcome
import com.frederikberg.inkluse.kit.engine.RunReason
import com.frederikberg.inkluse.kit.engine.RunResult
import com.frederikberg.inkluse.kit.engine.SourceStale
import com.frederikberg.inkluse.kit.engine.Waiting
import com.frederikberg.inkluse.kit.run.RunState
import com.frederikberg.inkluse.kit.run.SchedulePolicy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.time.ZoneOffset

class StatusTest {
    private val now = 1_766_400_000_000L
    private val day = 86_400_000L
    private val repeat = 3 * day
    private val words = Words(ZoneOffset.UTC) { now }
    private val table = PhoneStates.table
    private val room = ArchiveRoom(12_400_000_000, 50_000_000_000)
    private val status =
        LocalStatus(
            now - day,
            now - day,
            RunResult.OK,
            null,
            Waiting(0, 0, 0),
            null,
            NotifyTimes(null, null, null, repeatEveryMs = repeat),
            phoneClockLevel = ClockLevel.FRESH,
            sourceClockLevel = ClockLevel.FRESH,
        )

    /** The status of a run that ended for [reason], as the library reports it. */
    private fun ended(
        reason: RunReason?,
        result: RunResult = RunResult.FAILED,
    ): LocalStatus {
        val needsYou = reason?.takeIf { table[it.name.lowercase()].notify == NotifyRule.NEEDS_YOU }
        return status.copy(
            lastResult = result,
            reason = reason,
            breaker = if (reason == RunReason.BREAKER) Breaker(41_200, 5_812) else null,
            archiveFull = if (reason == RunReason.ARCHIVE_FULL) ArchiveFull("quota_exceeded", room) else null,
            framesLeftOut = if (reason == RunReason.FRAMES_LEFT_OUT) 3 else 0,
            diagnostic = "inkluse-diagnostic-1: step: frame rule",
            notify = status.notify.copy(needsYou = needsYou, needsYouAtMs = needsYou?.let { now - day }),
        )
    }

    @Test
    fun `the kit renders spec phone-states as it stands in the repository`() {
        val spec =
            generateSequence(File("").absoluteFile) { it.parentFile }
                .map { File(it, "spec/phone-states.json") }
                .first { it.isFile }
        val parsed = PhoneStates.parse(spec.readText())
        assertEquals(parsed.states, table.states)
        assertEquals(parsed.diagnosticDestination, table.diagnosticDestination)
        assertEquals(parsed.firstLook, table.firstLook)
    }

    @Test
    fun `every reason a run ends with shows its state, its sentence and its buttons`() {
        for (reason in RunReason.entries) {
            val key = reason.name.lowercase()
            val state = table[key]
            val view = StatusLines.of(ended(reason), null, words)

            assertEquals(key, view.state)
            assertEquals("$key: the buttons of the table", state.buttons, view.actions)
            assertEquals("$key has a sentence exactly when the table does", state.sentence != null, view.todo != null)
            assertFalse("$key: every placeholder is filled: ${view.todo}", view.todo.orEmpty().contains('{'))
        }
        val breaker = StatusLines.of(ended(RunReason.BREAKER), null, words).todo!!
        assertTrue(breaker, breaker.startsWith("5,812 of 41,200 archived messages"))
        val leftOut = StatusLines.of(ended(RunReason.FRAMES_LEFT_OUT), null, words).todo!!
        assertTrue(leftOut, leftOut.startsWith("3 items of Signal's backup"))
    }

    @Test
    fun `a full archive says the server's numbers when it gave them, and notifies`() {
        val full = ended(RunReason.ARCHIVE_FULL)
        val view = StatusLines.of(full, null, words)
        assertEquals(listOf(StatusAction.CONTINUE_IMPORT), view.actions)
        assertTrue(view.todo!!, view.todo.startsWith("The archive is full at the Inkluse server (12.4 GB of 50.0 GB)."))
        val notice = Notices.plan(full, now, words).single { it.kind == NoticeKind.NEEDS_YOU }
        assertEquals("The archive is full", notice.title)
        assertTrue(notice.text, notice.text.contains("for this archive (12.4 GB of 50.0 GB)."))

        val disk = full.copy(archiveFull = ArchiveFull("storage_full", null))
        val said = StatusLines.of(disk, null, words).todo!!
        assertTrue(
            "no numbers without the server's: $said",
            said.startsWith("The archive is full at the Inkluse server."),
        )
    }

    @Test
    fun `the first look sets the archive's room against the attachments`() {
        val look = FakeScript.SAMPLE_FIRST_LOOK
        assertTrue(StatusLines.firstLook(look, words).none { it.contains("room") })
        val roomy = StatusLines.firstLook(look.copy(archiveRoom = ArchiveRoom(1_000_000_000, 50_000_000_000)), words)
        assertEquals("The archive has room for 49.0 GB more at the server; the attachments take 31.2 GB.", roomy.last())
        val tight =
            StatusLines
                .firstLook(
                    look.copy(archiveRoom = ArchiveRoom(40_000_000_000, 50_000_000_000)),
                    words,
                ).last()
        assertTrue(
            tight,
            tight.startsWith("The archive has room for 10.0 GB more at the server, less than the 31.2 GB"),
        )
    }

    @Test
    fun `a setup left unfinished is reminded of after its newest step, again while it stands`() {
        val after = 86_400_000L
        val fresh = status.copy(notify = status.notify.copy(setupReminderAfterMs = after))
        val step = now - 2 * day
        val notice =
            Notices.plan(fresh, now, words, PhoneFacts(setupStepAtMs = step)).single {
                it.kind ==
                    NoticeKind.SETUP_UNFINISHED
            }
        assertEquals(step + after, notice.atMs)
        assertEquals(repeat, notice.repeatMs)
        assertEquals(table["setup_unfinished"].title to table["setup_unfinished"].body, notice.title to notice.text)

        val given = { kind: NoticeKind ->
            Given("setup_unfinished", step + after).takeIf {
                kind ==
                    NoticeKind.SETUP_UNFINISHED
            }
        }
        assertEquals(
            "given, it repeats",
            step + after + repeat,
            Notices.plan(fresh, now, words, PhoneFacts(setupStepAtMs = step), given).single().atMs,
        )
        assertEquals(
            "a later step plans it anew from that step",
            now + after,
            Notices.plan(fresh, now, words, PhoneFacts(setupStepAtMs = now), given).single().atMs,
        )
        assertTrue("setup through: no reminder", Notices.plan(fresh, now, words, PhoneFacts()).isEmpty())
    }

    @Test
    fun `a status that is ok but days old offers a run and says since when`() {
        val old = status.copy(phoneClockMs = now - 5 * day, phoneClockLevel = ClockLevel.ALARM)
        val view = StatusLines.of(old, null, words)

        assertEquals("not_running", view.state)
        assertTrue(view.todo!!, view.todo.startsWith("Inkluse has not archived since ${words.day(now - 5 * day)}."))
        assertEquals(listOf(StatusAction.ARCHIVE_NOW), view.actions)
        assertTrue("opening the app archives", SchedulePolicy.runsOnOpen(old, null, RunState.Idle))

        val fresh = StatusLines.of(status, null, words)
        assertEquals("ok", fresh.state)
        assertNull(fresh.todo)
        assertEquals("a run can be started from a healthy status too", listOf(StatusAction.ARCHIVE_NOW), fresh.actions)
    }

    @Test
    fun `Signal not making backups is said when the phone runs and the backup it reads is old`() {
        val old = status.copy(sourceClockMs = now - 4 * day, sourceClockLevel = ClockLevel.ALARM)
        assertEquals("no_new_backup", StatusLines.of(old, null, words).state)
        val behind = old.copy(notify = old.notify.copy(sourceStale = SourceStale.IMPORT_BEHIND))
        assertEquals("the import being behind is not blamed on Signal", "ok", StatusLines.of(behind, null, words).state)
    }

    @Test
    fun `a run that could not reach the server can be started again`() {
        val view = StatusLines.of(ended(RunReason.VAULT_UNREACHABLE), null, words)
        assertEquals(listOf(StatusAction.CONTINUE_IMPORT), view.actions)
        assertTrue(SchedulePolicy.runsOnOpen(ended(RunReason.VAULT_UNREACHABLE), null, RunState.Idle))
    }

    @Test
    fun `an unreadable backup offers its diagnostic after the app was ended`() {
        // The nightly run failed and the process is gone: the status is all the app has.
        val view = StatusLines.of(ended(RunReason.UNREADABLE_BACKUP), null, words)

        assertEquals(listOf(StatusAction.SHARE_DIAGNOSTIC), view.actions)
        assertEquals("inkluse-diagnostic-1: step: frame rule", view.diagnostic)
        val none = StatusLines.of(ended(RunReason.UNREADABLE_BACKUP).copy(diagnostic = null), null, words)
        assertTrue("no button that shares nothing", none.actions.isEmpty())
    }

    @Test
    fun `a run that fails on the phone itself is said, with a way on`() {
        val storage = StatusLines.of(ended(RunReason.STORAGE_FAILED), null, words)
        assertEquals(listOf(StatusAction.CONTINUE_IMPORT, StatusAction.SHARE_DIAGNOSTIC), storage.actions)
        val folder = StatusLines.of(ended(RunReason.FOLDER_ACCESS_LOST), null, words)
        assertEquals("a withdrawn permission is not taken for a locked phone", "folder_access_lost", folder.state)
        assertEquals(listOf(StatusAction.CHOOSE_FOLDER), folder.actions)
    }

    @Test
    fun `the app's own states are said below and never take the status's buttons away`() {
        val facts =
            PhoneFacts(signInEndsAtMs = now + 3 * day, notificationsOff = true, mayBePaused = true)
        val view = StatusLines.of(ended(RunReason.CANCELLED, RunResult.UNFINISHED), null, words, facts)

        assertEquals(listOf(StatusAction.CONTINUE_IMPORT), view.actions)
        assertEquals(listOf("notifications_off", "may_be_paused", "sign_in_ending"), view.notes.map { it.state })
        assertEquals(listOf(StatusAction.TURN_ON_NOTIFICATIONS), view.notes[0].actions)
        assertEquals(listOf(StatusAction.KEEP_RUNNING), view.notes[1].actions)
        assertTrue(view.notes[2].sentence, view.notes[2].sentence.contains(words.date(now + 3 * day)))

        val later = StatusLines.of(status, null, words, PhoneFacts(signInEndsAtMs = now + 30 * day))
        assertTrue("the sign-in is asked for only in its last week", later.notes.isEmpty())
    }

    @Test
    fun `a fact the app does not know is no line at all`() {
        val view = StatusLines.of(status, null, words)
        assertNull(view.storage)
        assertNull(view.signInEnds)
        assertNull(view.leftOut)

        val known =
            StatusLines.of(
                status,
                null,
                words,
                PhoneFacts(
                    storageBytes = 312_000_000,
                    signInEndsAtMs =
                        now + 30 * day,
                ),
            )
        assertTrue(known.storage!!.contains("312 MB"))
        assertNotNull(known.signInEnds)
    }

    @Test
    fun `left-out messages are said while the status counts some`() {
        assertNull(StatusLines.of(status, null, words).leftOut)
        assertEquals(
            "what is left out are items of Signal's backup, not only messages",
            "Left out: 3 items this version could not read",
            StatusLines.of(status.copy(framesLeftOut = 3), null, words).leftOut,
        )
    }

    @Test
    fun `a state that needs the person notifies from when it began and again while it stands`() {
        val wrongKey = ended(RunReason.WRONG_SIGNAL_KEY)
        val first = Notices.plan(wrongKey, now, words).single { it.kind == NoticeKind.NEEDS_YOU }
        val state = table["wrong_signal_key"]
        assertEquals(now - day, first.atMs)
        assertEquals(repeat, first.repeatMs)
        assertEquals(state.title to state.body, first.title to first.text)

        val givenAt = now - day + 60_000
        val given = { kind: NoticeKind -> Given("wrong_signal_key", givenAt).takeIf { kind == NoticeKind.NEEDS_YOU } }
        assertEquals(
            "given once, it repeats every three days",
            givenAt + repeat,
            Notices.plan(wrongKey, now, words, given = given).single { it.kind == NoticeKind.NEEDS_YOU }.atMs,
        )
        val other = ended(RunReason.SIGNED_OUT)
        assertEquals(
            "another state is due at once, whatever was given before",
            now - day,
            Notices.plan(other, now, words, given = given).single { it.kind == NoticeKind.NEEDS_YOU }.atMs,
        )
    }

    @Test
    fun `stale clocks notify from their alarm time and again while they stay stale`() {
        val stale =
            status.copy(
                notify = status.notify.copy(notRunningAtMs = now - day, sourceStaleAtMs = now - 2 * day),
            )
        val plan = Notices.plan(stale, now, words)
        val notRunning = plan.single { it.kind == NoticeKind.NOT_RUNNING }
        assertEquals(now - day, notRunning.atMs)
        assertEquals(table["not_running"].title, notRunning.title)
        val noBackup = plan.single { it.kind == NoticeKind.SOURCE_STALE }
        assertEquals(table["no_new_backup"].title, noBackup.title)
        assertFalse(noBackup.text, noBackup.text.contains('{'))

        val given = { kind: NoticeKind -> Given("not_running", now - 1).takeIf { kind == NoticeKind.NOT_RUNNING } }
        assertEquals(
            now - 1 + repeat,
            Notices.plan(stale, now, words, given = given).single { it.kind == NoticeKind.NOT_RUNNING }.atMs,
        )
        val behind = stale.copy(notify = stale.notify.copy(sourceStale = SourceStale.IMPORT_BEHIND))
        assertEquals(
            table["import_behind"].title,
            Notices.plan(behind, now, words).single { it.kind == NoticeKind.SOURCE_STALE }.title,
        )
    }

    @Test
    fun `the app's own states notify by the table`() {
        val end = now + 30 * day
        val plan = Notices.plan(status, now, words, PhoneFacts(signInEndsAtMs = end, mayBePaused = true))
        assertEquals(end - 7 * day, plan.single { it.kind == NoticeKind.SIGN_IN_ENDING }.atMs)
        val paused = plan.single { it.kind == NoticeKind.MAY_BE_PAUSED }
        assertEquals("due at once", now, paused.atMs)
        assertEquals(table["may_be_paused"].title, paused.title)
        assertTrue(Notices.plan(status, now, words).none { it.kind == NoticeKind.SIGN_IN_ENDING })

        val given = { kind: NoticeKind ->
            Given(
                "may_be_paused",
                now - day,
            ).takeIf { kind == NoticeKind.MAY_BE_PAUSED }
        }
        assertEquals(
            now - day + repeat,
            Notices.plan(status, now, words, PhoneFacts(mayBePaused = true), given).single().atMs,
        )
    }

    @Test
    fun `a notification planned for later names the day by its date`() {
        val later = status.copy(phoneClockMs = now, notify = status.notify.copy(notRunningAtMs = now + 3 * day))
        val notice = Notices.plan(later, now, words).single { it.kind == NoticeKind.NOT_RUNNING }
        assertFalse(notice.text, notice.text.contains("today"))
        assertTrue(notice.text, notice.text.contains(words.date(now)))
    }

    @Test
    fun `a recovery key that does not open the backup offers no diagnostic to share`() {
        fun live(reason: RunReason) =
            LiveLine.of(
                RunState.Finished(
                    RunMode.Check,
                    RunOutcome(RunResult.FAILED, reason, null, "inkluse-diagnostic-1"),
                    now,
                ),
                words,
            ) as LiveLine.Failed
        assertNull(live(RunReason.WRONG_SIGNAL_KEY).diagnostic)
        assertNotNull(live(RunReason.UNREADABLE_BACKUP).diagnostic)
    }

    @Test
    fun `the last run tells a stopped run from one that ran out of time and from a failed one`() {
        fun lastRun(
            result: RunResult,
            reason: RunReason?,
        ) = StatusLines.of(status.copy(lastResult = result, reason = reason), null, words).lastRun
        val ended =
            setOf(
                lastRun(RunResult.UNFINISHED, RunReason.CANCELLED),
                lastRun(RunResult.UNFINISHED, RunReason.BUDGET_SPENT),
                lastRun(RunResult.FAILED, RunReason.VAULT_UNREACHABLE),
            )
        assertEquals(3, ended.size)
    }

    @Test
    fun `the first look's span gives both ends in one form`() {
        // now is 22 Dec 2025, UTC.
        val nov1 = 1_761_955_200_000L
        val dec3 = 1_764_720_000_000L
        assertEquals("1 Nov to 3 Dec", words.span(nov1, dec3))
        val mar12of2016 = 1_457_740_800_000L
        assertEquals("12 Mar 2016 to 3 Dec 2025", words.span(mar12of2016, dec3))
    }
}
