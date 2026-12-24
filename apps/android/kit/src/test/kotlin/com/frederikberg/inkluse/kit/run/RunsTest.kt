package com.frederikberg.inkluse.kit.run

import com.frederikberg.inkluse.kit.auth.SecretStoreException
import com.frederikberg.inkluse.kit.engine.Breaker
import com.frederikberg.inkluse.kit.engine.DeviceKeys
import com.frederikberg.inkluse.kit.engine.Engine
import com.frederikberg.inkluse.kit.engine.EngineErrorKind
import com.frederikberg.inkluse.kit.engine.EngineException
import com.frederikberg.inkluse.kit.engine.FakeEngine
import com.frederikberg.inkluse.kit.engine.FakeScript
import com.frederikberg.inkluse.kit.engine.Importer
import com.frederikberg.inkluse.kit.engine.LocalStatus
import com.frederikberg.inkluse.kit.engine.RunMode
import com.frederikberg.inkluse.kit.engine.RunPhase
import com.frederikberg.inkluse.kit.engine.RunReason
import com.frederikberg.inkluse.kit.engine.RunResult
import com.frederikberg.inkluse.kit.engine.Source
import com.frederikberg.inkluse.kit.engine.SourceEntry
import com.frederikberg.inkluse.kit.setup.DeviceKeysCodec
import com.frederikberg.inkluse.kit.setup.InMemorySecretStore
import com.frederikberg.inkluse.kit.setup.SecretItem
import com.frederikberg.inkluse.kit.setup.SecretStore
import com.frederikberg.inkluse.kit.status.NoticeKind
import com.frederikberg.inkluse.kit.status.Notices
import com.frederikberg.inkluse.kit.status.StatusAction
import com.frederikberg.inkluse.kit.status.StatusLines
import com.frederikberg.inkluse.kit.status.Words
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.ZoneOffset
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

class RunsTest {
    private val now = 1_766_400_000_000L

    /** A folder holding one snapshot, complete or still being written. */
    private class Folder(
        var complete: Boolean,
    ) : Source {
        override fun list(dir: String): List<SourceEntry> =
            when (dir) {
                "" -> listOf(SourceEntry("SignalBackups", 0, true))
                "SignalBackups" ->
                    listOf(
                        SourceEntry("files", 0, true),
                        SourceEntry("signal-backup-2026-12-21-03-30-00-tmp", 0, true),
                        SourceEntry("signal-backup-2026-12-22-03-30-00", 0, true),
                    )
                else ->
                    listOf(SourceEntry("main", 10, false)) +
                        if (complete) listOf(SourceEntry("files", 1, false)) else emptyList()
            }

        override fun open(path: String): Int = throw UnsupportedOperationException()
    }

    private fun runs(
        engine: Engine,
        folder: Source,
    ): Runs {
        val secrets = InMemorySecretStore()
        secrets.write(SecretItem.READ_KEY, (FakeEngine.READ_KEY_PREFIX + "x-g1").toByteArray())
        secrets.write(SecretItem.DEVICE, DeviceKeysCodec.encode(DeviceKeys(ByteArray(32), "d")))
        secrets.write(SecretItem.SIGNAL_BACKUP_KEY, ByteArray(32))
        return Runs(engine, "/state", "Inkluse for Android test", secrets, { "tree" }, { folder }, { "token" }, { now })
    }

    @Test
    fun `the check waits while Signal writes and finds the first look once the manifest is there`() {
        val folder = Folder(complete = false)
        val runs = runs(FakeEngine(sleep = {}), folder)

        assertEquals(RunReason.SIGNAL_STILL_WRITING, runs.run(RunMode.Check)?.reason)
        folder.complete = true
        val outcome = runs.run(RunMode.Check)!!

        assertEquals(RunResult.OK, outcome.result)
        assertTrue(outcome.report is com.frederikberg.inkluse.kit.engine.RunReport.FirstLook)
        assertNull("a check moves no clock", runs.status.value.phoneClockMs)
    }

    @Test
    fun `the screen is kept on exactly while the shown import screen has an import running`() {
        val step = CountDownLatch(1)
        val release = CountDownLatch(1)
        val engine =
            FakeEngine(FakeScript(folder = FakeScript.Folder.COMPLETE, importSteps = 2), sleep = {
                step.countDown()
                release.await(5, TimeUnit.SECONDS)
            })
        val runs = runs(engine, Folder(complete = true))
        assertFalse(SchedulePolicy.keepScreenOn(true, runs.state.value))

        val worker = thread { runs.run(SchedulePolicy.foreground(meteredOk = false, pastBreaker = false)) }
        assertTrue(step.await(5, TimeUnit.SECONDS))
        assertTrue(SchedulePolicy.keepScreenOn(importScreenShown = true, state = runs.state.value))
        assertFalse(SchedulePolicy.keepScreenOn(importScreenShown = false, state = runs.state.value))
        assertEquals("a second run while one runs does not happen", null, runs.run(RunMode.Check))

        release.countDown()
        worker.join(5_000)
        assertFalse(SchedulePolicy.keepScreenOn(true, runs.state.value))
    }

    @Test
    fun `a check never keeps the screen on`() {
        val step = CountDownLatch(1)
        val release = CountDownLatch(1)
        val engine =
            FakeEngine(FakeScript(folder = FakeScript.Folder.COMPLETE), sleep = { release.await(5, TimeUnit.SECONDS) })
        val runs = runs(engine, Folder(complete = true))
        val seen = mutableListOf<Boolean>()
        val watcher =
            thread {
                step.countDown()
                repeat(50) {
                    seen += SchedulePolicy.keepScreenOn(true, runs.state.value)
                    Thread.sleep(1)
                }
            }
        step.await()
        runs.run(RunMode.Check)
        release.countDown()
        watcher.join()
        assertTrue(seen.none { it })
    }

    @Test
    fun `a cancelled import continues by itself, a tripped breaker waits for the person`() {
        val engine = FakeEngine(FakeScript(folder = FakeScript.Folder.COMPLETE, importSteps = 4), sleep = {})
        val runs = runs(engine, Folder(complete = true))
        var cancelRuns: Runs? = null
        val cancelling =
            FakeEngine(
                FakeScript(folder = FakeScript.Folder.COMPLETE, importSteps = 4),
                sleep = { cancelRuns?.cancel() },
            )
        cancelRuns = runs(cancelling, Folder(complete = true))
        val interrupted = cancelRuns.run(SchedulePolicy.nightly(meteredOk = false))!!
        assertEquals(RunResult.UNFINISHED to RunReason.CANCELLED, interrupted.result to interrupted.reason)
        assertTrue(SchedulePolicy.continues(interrupted, cancelRuns.status.value))
        assertEquals(
            listOf(
                StatusAction.CONTINUE_IMPORT,
            ),
            StatusLines
                .of(
                    cancelRuns.status.value,
                    interrupted,
                    Words(ZoneOffset.UTC) {
                        now
                    },
                ).actions,
        )

        engine.script = engine.script.copy(breaker = Breaker(412_318, 5_812))
        val first = runs.run(SchedulePolicy.nightly(meteredOk = false))!!
        assertEquals(
            "a breaker compares with what is archived: nothing on the first import",
            RunResult.OK,
            first.result,
        )
        val tripped = runs.run(SchedulePolicy.nightly(meteredOk = false))!!
        assertEquals(RunReason.BREAKER, tripped.reason)
        assertFalse(SchedulePolicy.continues(tripped, runs.status.value))
        val words = Words(ZoneOffset.UTC) { now }
        val view = StatusLines.of(runs.status.value, tripped, words)
        assertTrue(StatusAction.IMPORT_ANYWAY in view.actions)
        assertTrue(
            Notices
                .plan(
                    runs.status.value,
                    now,
                    words,
                ).any { it.kind == NoticeKind.NEEDS_YOU && it.state == "breaker" },
        )

        val past = runs.run(SchedulePolicy.foreground(meteredOk = false, pastBreaker = true))!!
        assertEquals(RunResult.OK, past.result)
        assertNull(runs.status.value.breaker)
    }

    @Test
    fun `a read key of an earlier generation writes nothing and asks for the archive key`() {
        val key = FakeEngine.ARCHIVE_KEY_PREFIX + "0123456789abcdef01234567"
        val engine =
            FakeEngine(
                FakeScript(
                    folder = FakeScript.Folder.COMPLETE,
                    existingArchive = FakeScript.ExistingArchive(key, 0, generation = 1),
                ),
                sleep = {},
            )
        engine.rotateElsewhere(engine.parseArchiveKey(key).anchor)
        val secrets = InMemorySecretStore()
        secrets.write(
            SecretItem.READ_KEY,
            (FakeEngine.READ_KEY_PREFIX + engine.parseArchiveKey(key).anchor + "-g1").toByteArray(),
        )
        secrets.write(SecretItem.DEVICE, DeviceKeysCodec.encode(DeviceKeys(ByteArray(32), "d")))
        secrets.write(SecretItem.SIGNAL_BACKUP_KEY, ByteArray(32))
        val stale =
            Runs(
                engine,
                "/other",
                "Inkluse for Android test",
                secrets,
                { "tree" },
                { Folder(true) },
                { "token" },
                { now },
            )

        val outcome = stale.run(SchedulePolicy.nightly(false))!!

        assertEquals(RunReason.ROTATED_ELSEWHERE, outcome.reason)
        val view = StatusLines.of(stale.status.value, outcome, Words(ZoneOffset.UTC) { now })
        assertEquals(listOf(StatusAction.PASTE_ARCHIVE_KEY), view.actions)
    }

    @Test
    fun `background runs that get nowhere stop continuing by themselves and opening the app goes on`() {
        val engine = FakeEngine(FakeScript(folder = FakeScript.Folder.COMPLETE, budgetTooShort = true), sleep = {})
        val runs = runs(engine, Folder(complete = true))
        val stalled = runs.run(SchedulePolicy.nightly(meteredOk = false))!!
        assertEquals(RunResult.UNFINISHED to RunReason.BUDGET_TOO_SHORT, stalled.result to stalled.reason)
        assertFalse(SchedulePolicy.continues(stalled, runs.status.value))
        assertTrue(SchedulePolicy.runsOnOpen(runs.status.value, stalled, RunState.Idle))

        // A state only the person can end does not start a run on open; a run already going is not doubled.
        val stopped = runs.status.value
        val wrongKey = stopped.copy(notify = stopped.notify.copy(needsYou = RunReason.WRONG_SIGNAL_KEY))
        assertFalse(SchedulePolicy.runsOnOpen(wrongKey, null, RunState.Idle))
        val going = RunState.Running(SchedulePolicy.nightly(false), RunPhase.TEXT, 1, 2, 0, 0)
        assertFalse(SchedulePolicy.runsOnOpen(runs.status.value, stalled, going))
    }

    @Test
    fun `an import that loses its media allowance midway goes on without media`() {
        var allowed = true
        val engine =
            FakeEngine(FakeScript(folder = FakeScript.Folder.COMPLETE, importSteps = 6), sleep = { allowed = false })
        val modes = mutableListOf<RunMode>()
        val watching =
            object : Engine by engine {
                override fun importer(
                    stateDir: String,
                    software: String,
                ): Importer {
                    val inner = engine.importer(stateDir, software)
                    return object : Importer by inner {
                        override fun run(
                            keys: com.frederikberg.inkluse.kit.engine.RunKeys,
                            source: Source,
                            tokens: com.frederikberg.inkluse.kit.engine.TokenProvider,
                            listener: com.frederikberg.inkluse.kit.engine.RunListener,
                            mode: RunMode,
                        ) = inner.run(keys, source, tokens, listener, mode).also { modes += mode }
                    }
                }
            }
        val secrets = InMemorySecretStore()
        secrets.write(SecretItem.READ_KEY, (FakeEngine.READ_KEY_PREFIX + "x-g1").toByteArray())
        secrets.write(SecretItem.DEVICE, DeviceKeysCodec.encode(DeviceKeys(ByteArray(32), "d")))
        secrets.write(SecretItem.SIGNAL_BACKUP_KEY, ByteArray(32))
        var clock = now
        val runs =
            Runs(watching, "/state", "test", secrets, { "tree" }, { Folder(true) }, { "token" }, {
                clock += 2_000
                clock
            }, mediaAllowed = { allowed })

        runs.run(SchedulePolicy.foreground(meteredOk = true, pastBreaker = false))

        assertEquals(
            "the run with media was ended and run again without",
            listOf(true, false),
            modes.map { (it as RunMode.Import).meteredOk },
        )
    }

    @Test
    fun `a first import Android refuses its service runs as a background job and continues like one`() {
        val served = SchedulePolicy.firstImport(meteredOk = false, pastBreaker = true, serviceStarted = true)
        assertEquals(SchedulePolicy.FOREGROUND_BUDGET_SECONDS, served.budgetSeconds)
        val refused = SchedulePolicy.firstImport(meteredOk = false, pastBreaker = true, serviceStarted = false)
        assertEquals(
            "ten minutes at most without the service",
            SchedulePolicy.NIGHTLY_BUDGET_SECONDS,
            refused.budgetSeconds,
        )
        assertTrue("the person's Import anyway still holds", refused.pastBreaker)
    }

    @Test
    fun `a cancel with no run in progress reaches no later run`() {
        val engine = FakeEngine(FakeScript(folder = FakeScript.Folder.COMPLETE, importSteps = 2), sleep = {})
        val runs = runs(engine, Folder(complete = true))

        runs.cancel()
        runs.expire()

        assertEquals(RunResult.OK, runs.run(SchedulePolicy.nightly(meteredOk = false))?.result)
    }

    @Test
    fun `the seal reserve takes at most half of a budget the app passes`() {
        // The library keeps this reserve off every budget for its closing seal; what is left is
        // all a run has before it must stop.
        val config =
            generateSequence(java.io.File("").absoluteFile) { it.parentFile }
                .map { java.io.File(it, "config/import.json5") }
                .first { it.isFile }
                .readText()
        val reserve = Regex("""seal_reserve_seconds:\s*(\d+)""").find(config)!!.groupValues[1].toLong()
        for (budget in listOf(SchedulePolicy.nightly(false), SchedulePolicy.foreground(false, false))) {
            val seconds = budget.budgetSeconds!!
            assertTrue("$seconds s against a reserve of $reserve s", seconds >= 2 * reserve)
        }
    }

    @Test
    fun `status files the library cannot read are said, not a crash at every start`() {
        val fake = FakeEngine(sleep = {})
        val broken =
            object : Engine by fake {
                override fun importer(
                    stateDir: String,
                    software: String,
                ): Importer {
                    val inner = fake.importer(stateDir, software)
                    return object : Importer by inner {
                        override fun status(nowMs: Long): LocalStatus =
                            throw EngineException(EngineErrorKind.STORAGE, "import.json: expected value")
                    }
                }
            }

        val runs = runs(broken, Folder(true))

        assertTrue(runs.unreadable.value)
        assertNull(runs.status.value.lastResult)
    }

    @Test
    fun `a run whose keys cannot be read now is no run`() {
        val secrets = InMemorySecretStore()
        secrets.write(SecretItem.READ_KEY, (FakeEngine.READ_KEY_PREFIX + "x-g1").toByteArray())
        val locked =
            object : SecretStore by secrets {
                override fun read(item: SecretItem): ByteArray? = throw SecretStoreException("locked")
            }
        val engine = FakeEngine(sleep = {})
        val runs =
            Runs(
                engine,
                "/state",
                "Inkluse for Android test",
                locked,
                { "tree" },
                { Folder(true) },
                { "token" },
                { now },
            )

        assertNull(runs.run(RunMode.Check))
        assertEquals(RunState.Idle, runs.state.value)
    }

    @Test
    fun `an import this app does not start is remembered by the library and notifies`() {
        val engine = FakeEngine(FakeScript(folder = FakeScript.Folder.COMPLETE))
        val secrets = InMemorySecretStore()
        secrets.write(SecretItem.READ_KEY, (FakeEngine.READ_KEY_PREFIX + "x-g1").toByteArray())
        secrets.write(SecretItem.DEVICE, DeviceKeysCodec.encode(DeviceKeys(ByteArray(32), "d")))
        secrets.write(SecretItem.SIGNAL_BACKUP_KEY, ByteArray(32))
        val runs = Runs(engine, "/state", "test", secrets, { null }, { Folder(true) }, { "token" }, { now })

        assertEquals(RunReason.CANNOT_READ_FOLDER, runs.run(SchedulePolicy.nightly(meteredOk = false))?.reason)
        val again = Runs(engine, "/state", "test", secrets, { null }, { Folder(true) }, { "token" }, { now })
        assertEquals(
            "the status keeps it after the app was ended",
            RunReason.CANNOT_READ_FOLDER,
            again.status.value.reason,
        )
        assertEquals(RunReason.CANNOT_READ_FOLDER, again.status.value.notify.needsYou)
        assertEquals("cannot_read_folder", StatusLines.shown(again.status.value, null))

        val fresh = FakeEngine(FakeScript(folder = FakeScript.Folder.COMPLETE))
        Runs(fresh, "/other", "test", secrets, { null }, { Folder(true) }, { "token" }, { now }).run(RunMode.Check)
        assertNull("a check is never remembered", fresh.importer("/other", "test").status(now).reason)
    }

    @Test
    fun `forgetting the device waits for a run and clears the status`() {
        val engine = FakeEngine(FakeScript(folder = FakeScript.Folder.COMPLETE, importSteps = 1, stepMs = 0))
        val runs = runs(engine, Folder(true))
        runs.run(SchedulePolicy.nightly(meteredOk = true))
        assertEquals(RunResult.OK, runs.status.value.lastResult)

        assertTrue(runs.forgetDevice())
        assertNull(runs.status.value.lastResult)
    }
}
