package com.frederikberg.inkluse.platform

import com.frederikberg.inkluse.kit.engine.ArchiveFull
import com.frederikberg.inkluse.kit.engine.ArchiveKeyInfo
import com.frederikberg.inkluse.kit.engine.ArchiveRoom
import com.frederikberg.inkluse.kit.engine.ArchiveState
import com.frederikberg.inkluse.kit.engine.ArchiveSummary
import com.frederikberg.inkluse.kit.engine.Breaker
import com.frederikberg.inkluse.kit.engine.ClockLevel
import com.frederikberg.inkluse.kit.engine.DeviceInfo
import com.frederikberg.inkluse.kit.engine.DeviceKeys
import com.frederikberg.inkluse.kit.engine.Engine
import com.frederikberg.inkluse.kit.engine.EngineErrorKind
import com.frederikberg.inkluse.kit.engine.EngineException
import com.frederikberg.inkluse.kit.engine.EnrolRequest
import com.frederikberg.inkluse.kit.engine.Enrolled
import com.frederikberg.inkluse.kit.engine.FolderAccessWithdrawn
import com.frederikberg.inkluse.kit.engine.Importer
import com.frederikberg.inkluse.kit.engine.LocalStatus
import com.frederikberg.inkluse.kit.engine.NotifyTimes
import com.frederikberg.inkluse.kit.engine.OtherDeviceAction
import com.frederikberg.inkluse.kit.engine.RunKeys
import com.frederikberg.inkluse.kit.engine.RunListener
import com.frederikberg.inkluse.kit.engine.RunMode
import com.frederikberg.inkluse.kit.engine.RunOutcome
import com.frederikberg.inkluse.kit.engine.RunPhase
import com.frederikberg.inkluse.kit.engine.RunReason
import com.frederikberg.inkluse.kit.engine.RunReport
import com.frederikberg.inkluse.kit.engine.RunResult
import com.frederikberg.inkluse.kit.engine.Source
import com.frederikberg.inkluse.kit.engine.SourceStale
import com.frederikberg.inkluse.kit.engine.TokenProvider
import com.frederikberg.inkluse.kit.engine.Waiting
import java.io.FileNotFoundException
import java.io.IOException
import java.time.Instant
import com.frederikberg.inkluse.mobile.ArchiveRoom as LibArchiveRoom
import com.frederikberg.inkluse.mobile.ArchiveState as LibArchiveState
import com.frederikberg.inkluse.mobile.ClockLevel as LibClockLevel
import com.frederikberg.inkluse.mobile.EnrolRequest as LibEnrolRequest
import com.frederikberg.inkluse.mobile.Importer as LibImporter
import com.frederikberg.inkluse.mobile.LocalStatus as LibLocalStatus
import com.frederikberg.inkluse.mobile.MobileException as LibMobileException
import com.frederikberg.inkluse.mobile.OtherDevice as LibOtherDevice
import com.frederikberg.inkluse.mobile.OtherDeviceAction as LibOtherDeviceAction
import com.frederikberg.inkluse.mobile.RunKeys as LibRunKeys
import com.frederikberg.inkluse.mobile.RunListener as LibRunListener
import com.frederikberg.inkluse.mobile.RunMode as LibRunMode
import com.frederikberg.inkluse.mobile.RunOutcome as LibRunOutcome
import com.frederikberg.inkluse.mobile.RunPhase as LibRunPhase
import com.frederikberg.inkluse.mobile.RunReason as LibRunReason
import com.frederikberg.inkluse.mobile.RunReport as LibRunReport
import com.frederikberg.inkluse.mobile.RunResult as LibRunResult
import com.frederikberg.inkluse.mobile.Source as LibSource
import com.frederikberg.inkluse.mobile.SourceEntry as LibSourceEntry
import com.frederikberg.inkluse.mobile.SourceException as LibSourceException
import com.frederikberg.inkluse.mobile.SourceStale as LibSourceStale
import com.frederikberg.inkluse.mobile.TokenProvider as LibTokenProvider
import com.frederikberg.inkluse.mobile.enrol as libEnrol
import com.frederikberg.inkluse.mobile.issueReadKey as libIssueReadKey
import com.frederikberg.inkluse.mobile.look as libLook
import com.frederikberg.inkluse.mobile.myArchives as libMyArchives
import com.frederikberg.inkluse.mobile.newArchiveKey as libNewArchiveKey
import com.frederikberg.inkluse.mobile.newDevice as libNewDevice
import com.frederikberg.inkluse.mobile.parseArchiveKey as libParseArchiveKey
import com.frederikberg.inkluse.mobile.retire as libRetire
import com.frederikberg.inkluse.mobile.rotate as libRotate
import com.frederikberg.inkluse.mobile.sameArchiveKey as libSameArchiveKey
import com.frederikberg.inkluse.mobile.signalBackupKey as libSignalBackupKey

/**
 * The [Engine] on the import library, through its generated Kotlin bindings. It converts and adds
 * nothing: unsigned numbers become [Long], times epoch milliseconds, the library's errors
 * [EngineException]s, and the app's sign-in and folder are handed to the library as its callbacks.
 * [deviceName] is the phone's model name, which the vault lists the sign-in under.
 */
class LibraryEngine(
    private val deviceName: String,
) : Engine {
    override fun newArchiveKey(): String = call { libNewArchiveKey() }

    override fun parseArchiveKey(text: String): ArchiveKeyInfo =
        call {
            ArchiveKeyInfo(
                libParseArchiveKey(text).anchor,
            )
        }

    override fun sameArchiveKey(
        a: String,
        b: String,
    ): Boolean = call { libSameArchiveKey(a, b) }

    override fun signalBackupKey(recoveryKeyText: String): ByteArray = call { libSignalBackupKey(recoveryKeyText) }

    override fun newDevice(): DeviceKeys = call { libNewDevice().let { DeviceKeys(it.deviceSecret, it.deviceId) } }

    override fun myArchives(
        vaultUrl: String,
        tokens: TokenProvider,
    ): List<ArchiveSummary> =
        call {
            libMyArchives(vaultUrl, tokens(tokens)).map {
                ArchiveSummary(it.anchor, it.role, it.createdAt?.toEpochMilli())
            }
        }

    override fun look(
        vaultUrl: String,
        archiveKey: String,
        tokens: TokenProvider,
    ): ArchiveState = call { Mapping.state(libLook(vaultUrl, archiveKey, tokens(tokens))) }

    override fun enrol(
        request: EnrolRequest,
        tokens: TokenProvider,
    ): Enrolled =
        call {
            val enrolled =
                libEnrol(
                    LibEnrolRequest(
                        vaultUrl = request.vaultUrl,
                        archiveKey = request.archiveKey,
                        deviceSecret = request.deviceSecret,
                        stateDir = request.stateDir,
                        others = request.others.map { LibOtherDevice(it.device, Mapping.action(it.action)) },
                        inviteCode = request.inviteCode,
                    ),
                    tokens(tokens),
                )
            Enrolled(
                enrolled.readKey,
                enrolled.deviceId,
                enrolled.directoryVersion.toLong(),
                enrolled.generation.toLong(),
            )
        }

    override fun issueReadKey(
        vaultUrl: String,
        archiveKey: String,
        stateDir: String,
        tokens: TokenProvider,
    ): String = call { libIssueReadKey(vaultUrl, archiveKey, stateDir, tokens(tokens)) }

    override fun rotate(
        vaultUrl: String,
        archiveKey: String,
        stateDir: String,
        tokens: TokenProvider,
    ): String = call { libRotate(vaultUrl, archiveKey, stateDir, tokens(tokens)) }

    override fun retire(
        vaultUrl: String,
        archiveKey: String,
        stateDir: String,
        device: String,
        action: OtherDeviceAction,
        tokens: TokenProvider,
    ): ArchiveState =
        call {
            Mapping.state(libRetire(vaultUrl, archiveKey, stateDir, device, Mapping.action(action), tokens(tokens)))
        }

    override fun importer(
        stateDir: String,
        software: String,
    ): Importer = LibraryImporter(call { LibImporter(stateDir, software) })

    private inner class LibraryImporter(
        private val inner: LibImporter,
    ) : Importer {
        override fun run(
            keys: RunKeys,
            source: Source,
            tokens: TokenProvider,
            listener: RunListener,
            mode: RunMode,
        ): RunOutcome =
            call {
                Mapping.outcome(
                    inner.run(
                        LibRunKeys(keys.readKey, keys.deviceSecret, keys.signalBackupKey),
                        SourceCallback(source),
                        tokens(tokens),
                        ListenerCallback(listener),
                        Mapping.mode(mode),
                    ),
                )
            }

        override fun cancel() = inner.cancel()

        override fun expire() = inner.expire()

        override fun status(nowMs: Long): LocalStatus =
            call {
                Mapping.status(
                    inner.status(Instant.ofEpochMilli(nowMs)),
                )
            }

        override fun rememberFailure(
            reason: RunReason,
            detail: String,
        ) = call { inner.rememberFailure(Mapping.libReason(reason), detail) }

        override fun forgetDevice() = call { inner.forgetDevice() }
    }

    private fun tokens(app: TokenProvider): LibTokenProvider = TokenCallback(app, deviceName)

    /** The app's sign-in as the library asks it; a failed sign-in crosses as the library's error. */
    private class TokenCallback(
        private val app: TokenProvider,
        private val deviceName: String,
    ) : LibTokenProvider {
        override fun token(forceRefresh: Boolean): String =
            try {
                app.token(forceRefresh)
            } catch (e: EngineException) {
                throw Mapping.tokenFailure(e)
            }

        override fun deviceName(): String = deviceName
    }

    private class ListenerCallback(
        private val app: RunListener,
    ) : LibRunListener {
        override fun progress(
            phase: LibRunPhase,
            done: ULong,
            total: ULong,
            bytesSent: ULong,
            bytesTotal: ULong,
        ) = app.progress(Mapping.phase(phase), done.toLong(), total.toLong(), bytesSent.toLong(), bytesTotal.toLong())
    }

    /** Signal's folder as the library reads it. Only the kind of a failure crosses, never a path. */
    private class SourceCallback(
        private val app: Source,
    ) : LibSource {
        override fun list(dir: String): List<LibSourceEntry> =
            guarded { app.list(dir).map { LibSourceEntry(it.name, it.size.toULong(), it.isDir) } }

        override fun openFd(path: String): Int = guarded { app.open(path) }

        private fun <T> guarded(block: () -> T): T =
            try {
                block()
            } catch (e: Exception) {
                throw Mapping.sourceFailure(e)
            }
    }

    private fun <T> call(block: () -> T): T =
        try {
            block()
        } catch (e: LibMobileException) {
            throw Mapping.error(e)
        }

    /** The conversions, apart so that they are tested on the JVM without the native library. */
    internal object Mapping {
        fun error(e: LibMobileException): EngineException {
            val kind =
                when (e) {
                    is LibMobileException.InvalidKey -> EngineErrorKind.KEY_INVALID
                    is LibMobileException.InvalidAddress -> EngineErrorKind.INVALID_ADDRESS
                    is LibMobileException.InvalidRecoveryKey -> EngineErrorKind.RECOVERY_KEY_INVALID
                    is LibMobileException.SignedOut -> EngineErrorKind.SIGNED_OUT
                    is LibMobileException.Unavailable -> EngineErrorKind.NETWORK
                    is LibMobileException.Refused -> EngineErrorKind.VAULT_REFUSED
                    is LibMobileException.RotatedElsewhere -> EngineErrorKind.ROTATED_ELSEWHERE
                    is LibMobileException.Storage -> EngineErrorKind.STORAGE
                    is LibMobileException.Busy -> EngineErrorKind.BUSY
                    is LibMobileException.Internal -> EngineErrorKind.OTHER
                }
            val detail =
                when (e) {
                    is LibMobileException.InvalidKey -> e.detail
                    is LibMobileException.InvalidAddress -> e.detail
                    is LibMobileException.InvalidRecoveryKey -> e.detail
                    is LibMobileException.Unavailable -> e.detail
                    is LibMobileException.Refused -> e.detail
                    is LibMobileException.Storage -> e.detail
                    is LibMobileException.Internal -> e.detail
                    else -> null
                }
            return EngineException(kind, detail ?: kind.name)
        }

        /** What the library is told when the app's sign-in fails: signed out, unreachable, or a defect. */
        fun tokenFailure(e: EngineException): LibMobileException =
            when (e.kind) {
                EngineErrorKind.SIGNED_OUT -> LibMobileException.SignedOut()
                EngineErrorKind.NETWORK -> LibMobileException.Unavailable(e.message.orEmpty())
                else -> LibMobileException.Internal(e.message.orEmpty())
            }

        fun sourceFailure(e: Exception): LibSourceException =
            when (e) {
                is FileNotFoundException -> LibSourceException.NotFound()
                is FolderAccessWithdrawn -> LibSourceException.AccessWithdrawn()
                is SecurityException -> LibSourceException.AccessDenied()
                is IOException -> LibSourceException.Io()
                else -> LibSourceException.Io()
            }

        fun action(a: OtherDeviceAction): LibOtherDeviceAction =
            when (a) {
                OtherDeviceAction.STOP_WATCHING -> LibOtherDeviceAction.STOP_WATCHING
                OtherDeviceAction.REVOKE -> LibOtherDeviceAction.REVOKE
            }

        fun mode(m: RunMode): LibRunMode =
            when (m) {
                RunMode.Check -> LibRunMode.Check
                is RunMode.Import ->
                    LibRunMode.Import(
                        meteredOk = m.meteredOk,
                        budgetSeconds = m.budgetSeconds?.let { it.coerceIn(0, UInt.MAX_VALUE.toLong()).toUInt() },
                        pastBreaker = m.pastBreaker,
                        skipDisappearing = m.skipDisappearing,
                    )
            }

        fun state(s: LibArchiveState): ArchiveState =
            ArchiveState(
                exists = s.exists,
                directoryVersion = s.directoryVersion.toLong(),
                generation = s.generation.toLong(),
                devices =
                    s.devices.map {
                        DeviceInfo(
                            id = it.id,
                            software = it.software,
                            enrolledAtMs = it.enrolledAt.toEpochMilli(),
                            watched = it.watched,
                            revoked = it.revoked,
                            lastCheckpointAtMs = it.lastCheckpointAt?.toEpochMilli(),
                            lastSealAtMs = it.lastSealAt?.toEpochMilli(),
                            recordsAfterLastSeal = it.recordsAfterLastSeal?.toLong(),
                        )
                    },
            )

        fun phase(p: LibRunPhase): RunPhase =
            when (p) {
                LibRunPhase.RESUME -> RunPhase.RESUME
                LibRunPhase.LEARN -> RunPhase.LEARN
                LibRunPhase.PICK -> RunPhase.PICK
                LibRunPhase.AUTHENTICATE -> RunPhase.AUTHENTICATE
                LibRunPhase.SCAN -> RunPhase.SCAN
                LibRunPhase.TEXT -> RunPhase.TEXT
                LibRunPhase.MEDIA -> RunPhase.MEDIA
                LibRunPhase.CLOSE -> RunPhase.CLOSE
            }

        fun result(r: LibRunResult): RunResult =
            when (r) {
                LibRunResult.OK -> RunResult.OK
                LibRunResult.OK_MEDIA_WAITING -> RunResult.OK_MEDIA_WAITING
                LibRunResult.WAITING -> RunResult.WAITING
                LibRunResult.UNFINISHED -> RunResult.UNFINISHED
                LibRunResult.FAILED -> RunResult.FAILED
            }

        fun reason(r: LibRunReason): RunReason =
            when (r) {
                LibRunReason.NO_BACKUP -> RunReason.NO_BACKUP
                LibRunReason.SIGNAL_STILL_WRITING -> RunReason.SIGNAL_STILL_WRITING
                LibRunReason.METERED_NETWORK -> RunReason.METERED_NETWORK
                LibRunReason.CANCELLED -> RunReason.CANCELLED
                LibRunReason.BUDGET_SPENT -> RunReason.BUDGET_SPENT
                LibRunReason.BREAKER -> RunReason.BREAKER
                LibRunReason.ROTATED_ELSEWHERE -> RunReason.ROTATED_ELSEWHERE
                LibRunReason.REVOKED -> RunReason.REVOKED
                LibRunReason.CANNOT_READ_FOLDER -> RunReason.CANNOT_READ_FOLDER
                LibRunReason.CANNOT_READ_WHILE_LOCKED -> RunReason.CANNOT_READ_WHILE_LOCKED
                LibRunReason.WRONG_SIGNAL_KEY -> RunReason.WRONG_SIGNAL_KEY
                LibRunReason.SIGNED_OUT -> RunReason.SIGNED_OUT
                LibRunReason.VAULT_UNREACHABLE -> RunReason.VAULT_UNREACHABLE
                LibRunReason.VAULT_REFUSED -> RunReason.VAULT_REFUSED
                LibRunReason.SOURCE_CHANGED -> RunReason.SOURCE_CHANGED
                LibRunReason.UNREADABLE_BACKUP -> RunReason.UNREADABLE_BACKUP
                LibRunReason.FRAMES_LEFT_OUT -> RunReason.FRAMES_LEFT_OUT
                LibRunReason.BUDGET_TOO_SHORT -> RunReason.BUDGET_TOO_SHORT
                LibRunReason.STORAGE_FAILED -> RunReason.STORAGE_FAILED
                LibRunReason.INVALID_KEY -> RunReason.INVALID_KEY
                LibRunReason.FOLDER_ACCESS_LOST -> RunReason.FOLDER_ACCESS_LOST
                LibRunReason.ARCHIVE_FULL -> RunReason.ARCHIVE_FULL
            }

        /** The app's reason for a run it did not start, as the library remembers it. */
        fun libReason(r: RunReason): LibRunReason = LibRunReason.entries.first { reason(it) == r }

        fun room(r: LibArchiveRoom): ArchiveRoom = ArchiveRoom(r.usedBytes.toLong(), r.quotaBytes.toLong())

        fun level(l: LibClockLevel): ClockLevel =
            when (l) {
                LibClockLevel.FRESH -> ClockLevel.FRESH
                LibClockLevel.WARNING -> ClockLevel.WARNING
                LibClockLevel.ALARM -> ClockLevel.ALARM
            }

        fun sourceStale(s: LibSourceStale): SourceStale =
            when (s) {
                LibSourceStale.NO_NEW_BACKUP -> SourceStale.NO_NEW_BACKUP
                LibSourceStale.IMPORT_BEHIND -> SourceStale.IMPORT_BEHIND
            }

        /** A report with a first look is a check's; any other is what an import read and wrote. */
        fun report(r: LibRunReport): RunReport {
            val look = r.firstLook
            if (look != null) {
                return RunReport.FirstLook(
                    messages = look.messages.toLong(),
                    chats = look.chats.toLong(),
                    firstMessageAtMs = look.firstMessageAt?.toEpochMilli(),
                    lastMessageAtMs = look.lastMessageAt?.toEpochMilli(),
                    attachments = look.attachments.toLong(),
                    mediaBytes = look.attachmentBytes.toLong(),
                    attachmentsNotOnPhone = look.attachmentsNotOnPhone.toLong(),
                    signalBackupBytes = look.signalBackupBytes.toLong(),
                    disappearingChats = look.disappearingChats.toLong(),
                    disappearingMessages = look.disappearingMessages.toLong(),
                    signalVersion = r.signalVersion,
                    archiveRoom = look.archiveRoom?.let(::room),
                )
            }
            return RunReport.Imported(
                newMessages = r.messagesNew.toLong(),
                changedMessages = r.messagesChanged.toLong(),
                mediaUploaded = r.mediaUploaded.toLong(),
                bytesSent = r.bytesSent.toLong(),
                mediaNotOnPhone = r.mediaNotOnPhone.toLong(),
                mediaWaitingForSignal = r.mediaWaitingForSignal.toLong(),
                mediaMissing = r.mediaMissing.toLong(),
                mediaDamaged = r.mediaDamaged.toLong(),
                unknownFieldKinds = r.unknownFieldKinds.toLong(),
                accountChanged = r.accountChanged,
                framesRefused = r.framesRefused.toLong(),
                mediaRefused = r.mediaRefused.toLong(),
            )
        }

        fun outcome(o: LibRunOutcome): RunOutcome =
            RunOutcome(result(o.result), o.reason?.let(::reason), report(o.report), o.diagnostic)

        fun status(s: LibLocalStatus): LocalStatus =
            LocalStatus(
                phoneClockMs = s.phoneClock?.toEpochMilli(),
                sourceClockMs = s.sourceClock?.toEpochMilli(),
                lastResult = s.lastResult?.let(::result),
                reason = s.reason?.let(::reason),
                waiting =
                    Waiting(
                        s.waiting.messages.toLong(),
                        s.waiting.mediaBytes.toLong(),
                        s.waiting.mediaBytesForSignal.toLong(),
                    ),
                breaker = s.breaker?.let { Breaker(it.known.toLong(), it.changed.toLong()) },
                notify =
                    NotifyTimes(
                        sourceStaleAtMs = s.notify.sourceStaleAt?.toEpochMilli(),
                        notRunningAtMs = s.notify.notRunningAt?.toEpochMilli(),
                        needsYou = s.notify.needsYou?.let(::reason),
                        sourceStale = sourceStale(s.notify.sourceStale),
                        needsYouAtMs = s.notify.needsYouAt?.toEpochMilli(),
                        repeatEveryMs = s.notify.repeatEvery.toMillis(),
                        setupReminderAfterMs = s.notify.setupReminderAfter.toMillis(),
                    ),
                framesLeftOut = s.framesLeftOut.toLong(),
                diagnostic = s.diagnostic,
                phoneClockLevel = s.phoneClockLevel?.let(::level),
                sourceClockLevel = s.sourceClockLevel?.let(::level),
                archiveFull = s.archiveFull?.let { ArchiveFull(it.code, it.room?.let(::room)) },
            )
    }
}
