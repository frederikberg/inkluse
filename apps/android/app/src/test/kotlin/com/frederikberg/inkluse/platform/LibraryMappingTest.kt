package com.frederikberg.inkluse.platform

import com.frederikberg.inkluse.kit.engine.EngineErrorKind
import com.frederikberg.inkluse.kit.engine.EngineException
import com.frederikberg.inkluse.kit.engine.FolderAccessWithdrawn
import com.frederikberg.inkluse.kit.engine.RunMode
import com.frederikberg.inkluse.kit.engine.RunReport
import com.frederikberg.inkluse.mobile.ArchiveDevice
import com.frederikberg.inkluse.mobile.ArchiveFull
import com.frederikberg.inkluse.mobile.ArchiveRoom
import com.frederikberg.inkluse.mobile.ArchiveState
import com.frederikberg.inkluse.mobile.Breaker
import com.frederikberg.inkluse.mobile.ClockLevel
import com.frederikberg.inkluse.mobile.FirstLook
import com.frederikberg.inkluse.mobile.LocalStatus
import com.frederikberg.inkluse.mobile.MobileException
import com.frederikberg.inkluse.mobile.NotifyTimes
import com.frederikberg.inkluse.mobile.RunPhase
import com.frederikberg.inkluse.mobile.RunReason
import com.frederikberg.inkluse.mobile.RunResult
import com.frederikberg.inkluse.mobile.SourceException
import com.frederikberg.inkluse.mobile.SourceStale
import com.frederikberg.inkluse.mobile.Waiting
import com.frederikberg.inkluse.platform.LibraryEngine.Mapping
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.FileNotFoundException
import java.io.IOException
import java.time.Duration
import java.time.Instant
import com.frederikberg.inkluse.mobile.RunReport as LibRunReport

/** The adapter's conversions on the generated types alone; nothing here loads the native library. */
class LibraryMappingTest {
    private val at = Instant.ofEpochMilli(1_766_000_000_123)

    /** A swapped pair in the mapping compiles, so each value is checked to land on its own name. */
    @Test
    fun everyLibraryStateLandsOnTheAppStateOfTheSameName() {
        for (r in RunReason.entries) assertEquals(r.name, Mapping.reason(r).name)
        for (r in com.frederikberg.inkluse.kit.engine.RunReason.entries) {
            assertEquals("the app's reasons cross back as the same", r.name, Mapping.libReason(r).name)
        }
        for (r in RunResult.entries) assertEquals(r.name, Mapping.result(r).name)
        for (p in RunPhase.entries) assertEquals(p.name, Mapping.phase(p).name)
        for (s in SourceStale.entries) assertEquals(s.name, Mapping.sourceStale(s).name)
        for (l in ClockLevel.entries) assertEquals(l.name, Mapping.level(l).name)
    }

    @Test
    fun aCheckWithAFirstLookIsAFirstLookAndAnyOtherReportIsAnImport() {
        val look =
            FirstLook(
                messages = 412_318u,
                chats = 214u,
                firstMessageAt = at,
                lastMessageAt = null,
                attachments = 18_204u,
                attachmentBytes = 31_200_000_000u,
                attachmentsNotOnPhone = 97u,
                signalBackupBytes = 31_000_000_000u,
                disappearingChats = 12u,
                disappearingMessages = 4_010u,
                archiveRoom = ArchiveRoom(usedBytes = 12_400_000_000u, quotaBytes = 53_687_091_200u),
            )
        val checked = Mapping.report(report(firstLook = look, signalVersion = "8.41.0.2075"))
        checked as RunReport.FirstLook
        assertEquals(412_318L, checked.messages)
        assertEquals(31_200_000_000L, checked.mediaBytes)
        assertEquals(at.toEpochMilli(), checked.firstMessageAtMs)
        assertNull(checked.lastMessageAtMs)
        assertEquals("8.41.0.2075", checked.signalVersion)
        assertEquals(12_400_000_000L to 53_687_091_200L, checked.archiveRoom?.let { it.usedBytes to it.quotaBytes })

        val imported = Mapping.report(report(firstLook = null, signalVersion = null))
        imported as RunReport.Imported
        assertEquals(5L to 3L, imported.newMessages to imported.changedMessages)
        assertEquals(2L, imported.mediaWaitingForSignal)
        assertEquals(4L to 6L, imported.framesRefused to imported.mediaRefused)
    }

    @Test
    fun sizesPastTheSignedRangeAndTimesSurviveTheCrossing() {
        val big = 5_000_000_000uL
        val status =
            Mapping.status(
                LocalStatus(
                    phoneClock = at,
                    sourceClock = null,
                    lastResult = RunResult.OK_MEDIA_WAITING,
                    reason = RunReason.SIGNAL_STILL_WRITING,
                    waiting = Waiting(messages = 0u, mediaBytes = big, mediaBytesForSignal = big),
                    breaker = Breaker(known = 41_200u, changed = 5_812u),
                    framesLeftOut = 4u,
                    diagnostic = "inkluse-diagnostic-1",
                    phoneClockLevel = ClockLevel.ALARM,
                    sourceClockLevel = null,
                    archiveFull = ArchiveFull(code = "storage_full", room = null),
                    notify =
                        NotifyTimes(
                            sourceStaleAt = null,
                            sourceStale = SourceStale.IMPORT_BEHIND,
                            notRunningAt = at,
                            needsYou = RunReason.BREAKER,
                            needsYouAt = at,
                            repeatEvery = Duration.ofHours(72),
                            setupReminderAfter = Duration.ofHours(24),
                        ),
                ),
            )
        assertEquals(at.toEpochMilli(), status.phoneClockMs)
        assertEquals(5_000_000_000L, status.waiting.mediaBytes)
        assertEquals(5_812L, status.breaker?.changed)
        assertEquals("BREAKER", status.notify.needsYou?.name)
        assertEquals(4L, status.framesLeftOut)
        assertEquals("inkluse-diagnostic-1", status.diagnostic)
        assertEquals("ALARM", status.phoneClockLevel?.name)
        assertNull(status.sourceClockLevel)
        assertEquals(at.toEpochMilli(), status.notify.needsYouAtMs)
        assertEquals(72 * 3_600_000L, status.notify.repeatEveryMs)
        assertEquals(24 * 3_600_000L, status.notify.setupReminderAfterMs)
        assertEquals("storage_full", status.archiveFull?.code)
        assertNull(status.archiveFull?.room)

        val device =
            ArchiveDevice(
                id = "0f".repeat(16),
                software = null,
                enrolledAt = at,
                watched = false,
                revoked = true,
                lastCheckpointAt = null,
                lastSealAt = at,
                recordsAfterLastSeal = null,
            )
        val state =
            Mapping.state(
                ArchiveState(exists = true, directoryVersion = 7u, generation = 2u, devices = listOf(device)),
            )
        val mapped = state.devices.single()
        assertTrue(mapped.revoked && !mapped.watched)
        assertNull(mapped.software)
        assertNull(mapped.recordsAfterLastSeal)
        assertEquals(7L to 2L, state.directoryVersion to state.generation)
    }

    @Test
    fun aBudgetIsHandedOverInSecondsAndNoBudgetStaysNone() {
        val budgeted = Mapping.mode(RunMode.Import(meteredOk = false, budgetSeconds = 540, pastBreaker = true))
        assertEquals(
            com.frederikberg.inkluse.mobile.RunMode
                .Import(meteredOk = false, budgetSeconds = 540u, pastBreaker = true, skipDisappearing = false),
            budgeted,
        )
        val open = Mapping.mode(RunMode.Import(meteredOk = true, budgetSeconds = null, pastBreaker = false))
        assertNull((open as com.frederikberg.inkluse.mobile.RunMode.Import).budgetSeconds)
    }

    @Test
    fun aBusyImporterIsToldApartFromADefectAndTheSignInsFailureReachesTheLibraryAsItsKind() {
        assertEquals(EngineErrorKind.BUSY, Mapping.error(MobileException.Busy()).kind)
        assertEquals(EngineErrorKind.STORAGE, Mapping.error(MobileException.Storage("PermissionDenied")).kind)
        assertEquals(EngineErrorKind.OTHER, Mapping.error(MobileException.Internal("x")).kind)
        assertEquals(EngineErrorKind.NETWORK, Mapping.error(MobileException.Unavailable("x")).kind)
        assertEquals(EngineErrorKind.INVALID_ADDRESS, Mapping.error(MobileException.InvalidAddress("http")).kind)

        assertTrue(
            Mapping.tokenFailure(
                EngineException(EngineErrorKind.SIGNED_OUT, "Signed out."),
            ) is MobileException.SignedOut,
        )
        assertTrue(
            Mapping.tokenFailure(EngineException(EngineErrorKind.NETWORK, "offline")) is MobileException.Unavailable,
        )
    }

    /** The folder's failures cross as kinds: whatever the platform's message named stays behind. */
    @Test
    fun aFolderFailureCrossesAsItsKindAlone() {
        val path = "SignalBackups/signal-backup-2026-12-22-03-30-00/main"
        val missing = Mapping.sourceFailure(FileNotFoundException(path))
        val denied = Mapping.sourceFailure(SecurityException(path))
        val broken = Mapping.sourceFailure(IOException(path))
        val withdrawn = Mapping.sourceFailure(FolderAccessWithdrawn())
        assertTrue(missing is SourceException.NotFound)
        assertTrue("a refusal for now is not a withdrawn permission", denied is SourceException.AccessDenied)
        assertTrue(broken is SourceException.Io)
        assertTrue(withdrawn is SourceException.AccessWithdrawn)
        for (e in listOf(missing, denied, broken, withdrawn)) assertTrue(e.message?.contains("SignalBackups") != true)
    }

    private fun report(
        firstLook: FirstLook?,
        signalVersion: String?,
    ) = LibRunReport(
        snapshotWrittenAt = at,
        signalVersion = signalVersion,
        messagesNew = 5u,
        messagesChanged = 3u,
        mediaUploaded = 1u,
        bytesSent = 20_000u,
        mediaNotOnPhone = 1u,
        mediaWaitingForSignal = 2u,
        mediaMissing = 0u,
        mediaDamaged = 0u,
        mediaRefused = 6u,
        framesRefused = 4u,
        unknownFieldKinds = 0u,
        accountChanged = false,
        breaker = null,
        firstLook = firstLook,
    )
}
