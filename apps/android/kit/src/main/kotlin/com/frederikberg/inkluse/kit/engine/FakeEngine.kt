package com.frederikberg.inkluse.kit.engine

import java.io.File
import java.security.SecureRandom

/**
 * An [Engine] that plays a script instead of reading Signal's backup and talking to a vault. It keeps a
 * small vault of its own in memory (archives, device lists, key generations), so setup, rotation and
 * revocation behave as they would against a real one, and plays every state a run can end in. Tests
 * and fixture mode use it; nothing in it is cryptography: its keys are labelled random text.
 *
 * [script] can be replaced at any time; the next call reads the new one.
 */
class FakeEngine(
    @Volatile var script: FakeScript = FakeScript(),
    private val clock: () -> Long = System::currentTimeMillis,
    private val sleep: (Long) -> Unit = Thread::sleep,
) : Engine {
    private val random = SecureRandom()
    private val lock = Any()
    private val archives = HashMap<String, FakeArchive>()
    private val importers = HashMap<String, FakeImporter>()

    /** Every call that changed the vault, in order, for tests. */
    val writes: MutableList<String> = java.util.Collections.synchronizedList(mutableListOf())

    init {
        reset(script)
    }

    /** One archive in the fake vault, as tests and the debug server see it. */
    data class FakeArchive(
        val anchor: String,
        val createdAtMs: Long,
        var directoryVersion: Long,
        var generation: Long,
        val devices: MutableList<DeviceInfo>,
    )

    fun archive(anchor: String): FakeArchive? =
        synchronized(lock) {
            archives[anchor]?.let { it.copy(devices = it.devices.toMutableList()) }
        }

    /** Empties the fake vault and every runner's status, and plays [script] from now on. */
    fun reset(script: FakeScript) =
        synchronized(lock) {
            archives.clear()
            importers.clear()
            writes.clear()
            this.script = script
            script.existingArchive?.let { seed(it) }
        }

    /** A new key generation started on another device: read keys of earlier generations stop writing. */
    fun rotateElsewhere(anchor: String) =
        synchronized(lock) {
            val archive = archives[anchor] ?: return@synchronized
            archive.generation += 1
            archive.directoryVersion += 1
            writes += "rotate-elsewhere"
        }

    /** Another device marked [device] lost: it is revoked and the archive gets a new key generation. */
    fun revoke(
        anchor: String,
        device: String,
    ) = synchronized(lock) {
        val archive = archives[anchor] ?: return@synchronized
        val index = archive.devices.indexOfFirst { it.id == device }
        if (index < 0) return@synchronized
        archive.devices[index] = archive.devices[index].copy(watched = false, revoked = true)
        archive.generation += 1
        archive.directoryVersion += 1
        writes += "revoke $device"
    }

    private fun seed(existing: FakeScript.ExistingArchive) {
        val anchor = anchorOf(existing.archiveKey)
        archives[anchor] =
            FakeArchive(
                anchor = anchor,
                createdAtMs = existing.createdAtMs,
                directoryVersion = existing.directoryVersion,
                generation = existing.generation,
                devices = existing.devices.toMutableList(),
            )
    }

    override fun newArchiveKey(): String = ARCHIVE_KEY_PREFIX + hex(12)

    override fun parseArchiveKey(text: String): ArchiveKeyInfo {
        val trimmed = text.trim()
        if (!trimmed.startsWith(ARCHIVE_KEY_PREFIX) || trimmed.length != ARCHIVE_KEY_PREFIX.length + 24) {
            throw EngineException(EngineErrorKind.KEY_INVALID, "This is not an archive key.")
        }
        return ArchiveKeyInfo(anchorOf(trimmed))
    }

    override fun sameArchiveKey(
        a: String,
        b: String,
    ): Boolean = a.trim() == b.trim()

    override fun signalBackupKey(recoveryKeyText: String): ByteArray {
        val letters = recoveryKeyText.filter { it.isLetterOrDigit() }
        if (letters.length != RECOVERY_KEY_LENGTH) {
            throw EngineException(
                EngineErrorKind.RECOVERY_KEY_INVALID,
                "Signal's recovery key has 64 letters and digits.",
            )
        }
        return letters.lowercase().toByteArray().copyOf(32)
    }

    override fun newDevice(): DeviceKeys {
        val secret = ByteArray(32).also(random::nextBytes)
        return DeviceKeys(secret, deviceIdOf(secret))
    }

    override fun myArchives(
        vaultUrl: String,
        tokens: TokenProvider,
    ): List<ArchiveSummary> {
        network(tokens)
        return synchronized(lock) { archives.values.map { ArchiveSummary(it.anchor, "admin", it.createdAtMs) } }
    }

    override fun look(
        vaultUrl: String,
        archiveKey: String,
        tokens: TokenProvider,
    ): ArchiveState {
        val anchor = parseArchiveKey(archiveKey).anchor
        network(tokens)
        return synchronized(lock) { stateOf(archives[anchor]) }
    }

    override fun enrol(
        request: EnrolRequest,
        tokens: TokenProvider,
    ): Enrolled {
        val anchor = parseArchiveKey(request.archiveKey).anchor
        network(tokens)
        val deviceId = deviceIdOf(request.deviceSecret)
        return synchronized(lock) {
            val archive =
                archives.getOrPut(anchor) {
                    val invite = script.inviteRequired
                    if (invite != null && request.inviteCode?.trim() != invite) {
                        throw EngineException(
                            EngineErrorKind.VAULT_REFUSED,
                            "vault answered 403 invite_invalid: an invite code is needed",
                        )
                    }
                    writes += "create"
                    FakeArchive(anchor, clock(), directoryVersion = 0, generation = 1, devices = mutableListOf())
                }
            var changed = false
            for (other in request.others) {
                val index = archive.devices.indexOfFirst { it.id == other.device }
                if (index < 0) continue
                when (other.action) {
                    OtherDeviceAction.STOP_WATCHING ->
                        if (archive.devices[index].watched) {
                            archive.devices[index] = archive.devices[index].copy(watched = false)
                            changed = true
                        }
                    OtherDeviceAction.REVOKE -> {
                        archive.devices[index] = archive.devices[index].copy(watched = false, revoked = true)
                        archive.generation += 1
                        changed = true
                    }
                }
            }
            if (archive.devices.none { it.id == deviceId }) {
                archive.devices +=
                    DeviceInfo(deviceId, software, clock(), watched = true, revoked = false, null, null, 0)
                changed = true
            }
            if (changed) {
                archive.directoryVersion += 1
                writes += "enrol $deviceId"
            }
            Enrolled(readKeyFor(archive), deviceId, archive.directoryVersion, archive.generation)
        }
    }

    override fun issueReadKey(
        vaultUrl: String,
        archiveKey: String,
        stateDir: String,
        tokens: TokenProvider,
    ): String {
        val anchor = parseArchiveKey(archiveKey).anchor
        network(tokens)
        return synchronized(lock) { readKeyFor(archives[anchor] ?: throw notFound()) }
    }

    override fun rotate(
        vaultUrl: String,
        archiveKey: String,
        stateDir: String,
        tokens: TokenProvider,
    ): String {
        val anchor = parseArchiveKey(archiveKey).anchor
        network(tokens)
        return synchronized(lock) {
            val archive = archives[anchor] ?: throw notFound()
            archive.generation += 1
            archive.directoryVersion += 1
            writes += "rotate"
            readKeyFor(archive)
        }
    }

    override fun retire(
        vaultUrl: String,
        archiveKey: String,
        stateDir: String,
        device: String,
        action: OtherDeviceAction,
        tokens: TokenProvider,
    ): ArchiveState {
        val anchor = parseArchiveKey(archiveKey).anchor
        network(tokens)
        return synchronized(lock) {
            val archive = archives[anchor] ?: throw notFound()
            val index = archive.devices.indexOfFirst { it.id == device }
            if (index >= 0) {
                when (action) {
                    OtherDeviceAction.STOP_WATCHING ->
                        archive.devices[index] =
                            archive.devices[index].copy(watched = false)
                    OtherDeviceAction.REVOKE -> {
                        archive.devices[index] = archive.devices[index].copy(watched = false, revoked = true)
                        archive.generation += 1
                    }
                }
                archive.directoryVersion += 1
                writes += "retire $device $action"
            }
            stateOf(archive)
        }
    }

    /** What the last [importer] call named; the fake's enrolments list the device with it. */
    @Volatile private var software = "Inkluse"

    override fun importer(
        stateDir: String,
        software: String,
    ): Importer =
        synchronized(lock) {
            this.software = software
            importers.getOrPut(stateDir) { FakeImporter(File(stateDir)) }
        }

    private fun stateOf(archive: FakeArchive?): ArchiveState =
        if (archive == null) {
            ArchiveState(exists = false, directoryVersion = 0, generation = 0, devices = emptyList())
        } else {
            ArchiveState(true, archive.directoryVersion, archive.generation, archive.devices.toList())
        }

    private fun network(tokens: TokenProvider) {
        if (script.vaultUnreachable) throw EngineException(EngineErrorKind.NETWORK, "The vault could not be reached.")
        tokens.token(forceRefresh = false)
    }

    private fun notFound() = EngineException(EngineErrorKind.VAULT_REFUSED, "The vault holds no archive for this key.")

    private fun readKeyFor(archive: FakeArchive) = "$READ_KEY_PREFIX${archive.anchor}-g${archive.generation}"

    private fun deviceIdOf(secret: ByteArray) = secret.copyOf(16).joinToString("") { "%02x".format(it) }

    private fun hex(bytes: Int) = ByteArray(bytes).also(random::nextBytes).joinToString("") { "%02x".format(it) }

    private inner class FakeImporter(
        private val stateDir: File,
    ) : Importer {
        @Volatile private var cancelled = false

        @Volatile private var status = NOTHING_YET

        override fun run(
            keys: RunKeys,
            source: Source,
            tokens: TokenProvider,
            listener: RunListener,
            mode: RunMode,
        ): RunOutcome {
            // As the library does: a cancel with no run in progress ends a run that starts at once.
            synchronized(this) {
                cancelled = heldAt?.let { clock() - it <= CANCEL_HOLD_MS } == true
                heldAt = null
                running = true
                mediaLeft = null
            }
            try {
                val outcome = play(keys, source, tokens, listener, mode)
                record(outcome, mode)
                return outcome
            } finally {
                synchronized(this) { running = false }
            }
        }

        private var running = false
        private var heldAt: Long? = null

        override fun cancel() =
            synchronized(this) {
                if (running) cancelled = true else heldAt = clock()
            }

        override fun expire() = cancel()

        /** The stored status with each clock judged at [nowMs], as the library's judge does. */
        override fun status(nowMs: Long): LocalStatus =
            status.copy(
                phoneClockLevel = status.phoneClockMs?.let { level(nowMs - it) },
                sourceClockLevel = status.sourceClockMs?.let { level(nowMs - it) },
                notify =
                    status.notify.copy(
                        repeatEveryMs = STALE_AFTER_MS,
                        setupReminderAfterMs = script.setupReminderAfterMs,
                    ),
            )

        override fun rememberFailure(
            reason: RunReason,
            detail: String,
        ) = synchronized(this) {
            if (running) throw EngineException(EngineErrorKind.BUSY, "A run is in progress.")
            record(RunOutcome(RunResult.FAILED, reason, null, "app: $detail"), RunMode.Check, remembered = true)
        }

        /** As the library does: everything of the state directory but the memory of the device list goes. */
        override fun forgetDevice() =
            synchronized(this) {
                if (running) throw EngineException(EngineErrorKind.BUSY, "A run is in progress.")
                stateDir.listFiles()?.filter { it.name != MEMORY }?.forEach { it.deleteRecursively() }
                status = NOTHING_YET
            }

        private fun level(ageMs: Long) =
            when {
                ageMs >= STALE_AFTER_MS -> ClockLevel.ALARM
                ageMs >= WARN_AFTER_MS -> ClockLevel.WARNING
                else -> ClockLevel.FRESH
            }

        private fun play(
            keys: RunKeys,
            source: Source,
            tokens: TokenProvider,
            listener: RunListener,
            mode: RunMode,
        ): RunOutcome {
            val script = script
            listener.progress(RunPhase.PICK, 0, 1, 0, 0)
            val picked =
                try {
                    pick(script, source) ?: return failed(RunReason.CANNOT_READ_FOLDER, diagnostic = "step: folder")
                } catch (_: FolderAccessWithdrawn) {
                    return failed(RunReason.FOLDER_ACCESS_LOST, diagnostic = null)
                }
            when (picked) {
                Picked.NONE -> return waiting(RunReason.NO_BACKUP)
                Picked.WRITING -> return waiting(RunReason.SIGNAL_STILL_WRITING)
                Picked.COMPLETE -> Unit
            }
            if (script.recoveryKeyWrong) return failed(RunReason.WRONG_SIGNAL_KEY, diagnostic = "step: key")
            if (script.storageFailed) return failed(RunReason.STORAGE_FAILED, diagnostic = "step: state directory")
            if (mode is RunMode.Check) {
                return RunOutcome(RunResult.OK, null, script.firstLook.copy(archiveRoom = script.room), null)
            }
            script.readFailure?.let { return failed(RunReason.UNREADABLE_BACKUP, diagnostic = it) }
            mode as RunMode.Import
            if (script.vaultUnreachable) return failed(RunReason.VAULT_UNREACHABLE, diagnostic = null)
            runCatching { tokens.token(forceRefresh = false) }.onFailure { return failed(RunReason.SIGNED_OUT, null) }
            val generation = keys.readKey.substringAfterLast("-g").toLongOrNull()
            val anchor = keys.readKey.removePrefix(READ_KEY_PREFIX).substringBeforeLast("-g")
            val current = synchronized(lock) { archives[anchor]?.generation }
            val selfId = deviceIdOf(keys.deviceSecret)
            val self = synchronized(lock) { archives[anchor]?.devices?.firstOrNull { it.id == selfId } }
            if (self?.revoked == true) return failed(RunReason.REVOKED, diagnostic = null)
            if (current != null && generation != null && generation < current) {
                return failed(RunReason.ROTATED_ELSEWHERE, diagnostic = null)
            }
            script.archiveFull?.let { return failed(RunReason.ARCHIVE_FULL, diagnostic = null) }
            if (script.budgetTooShort) {
                mediaLeft = if (mediaSent) NIGHT_MEDIA_BYTES else mediaOnPhone(script.firstLook)
                return RunOutcome(
                    RunResult.UNFINISHED,
                    RunReason.BUDGET_TOO_SHORT,
                    RunReport.Imported(0, 0, 0, 0),
                    null,
                )
            }
            val steps = script.importSteps
            val breaker = script.breaker
            // What this run has to send: the media on the phone, or once that went up a night's.
            val media = if (mediaSent) NIGHT_MEDIA_BYTES else mediaOnPhone(script.firstLook)
            val perStep = media / maxOf(steps, 1)
            for (step in 0 until steps) {
                if (cancelled) return interrupted(step * perStep, media)
                val phase = if (step < steps / 2) RunPhase.TEXT else RunPhase.MEDIA
                listener.progress(phase, step.toLong(), steps.toLong(), step * perStep, steps * perStep)
                // A breaker compares with what is archived, so it trips only once something is.
                val archived = status.sourceClockMs != null
                if (breaker != null && !mode.pastBreaker && phase == RunPhase.MEDIA && archived) {
                    return RunOutcome(
                        RunResult.FAILED,
                        RunReason.BREAKER,
                        null,
                        "breaker: changed ${breaker.changed} of ${breaker.known}",
                    )
                }
                sleep(script.stepMs)
            }
            listener.progress(RunPhase.CLOSE, steps.toLong(), steps.toLong(), steps * perStep, steps * perStep)
            val report =
                RunReport.Imported(
                    script.firstLook.messages,
                    0,
                    script.firstLook.attachments,
                    steps * perStep,
                    framesRefused = script.framesLeftOut,
                    mediaRefused = if (script.vaultRefusesMedia) 1 else 0,
                )
            mediaLeft =
                when {
                    script.mediaWaitingAfterImport -> media
                    script.vaultRefusesMedia -> REFUSED_FILE_BYTES
                    else -> 0
                }
            if (!script.mediaWaitingAfterImport) mediaSent = true
            return when {
                script.vaultRefusesMedia ->
                    RunOutcome(
                        RunResult.OK_MEDIA_WAITING,
                        RunReason.VAULT_REFUSED,
                        report,
                        null,
                    )
                script.mediaWaitingAfterImport -> RunOutcome(RunResult.OK_MEDIA_WAITING, null, report, null)
                script.framesLeftOut > 0 ->
                    RunOutcome(RunResult.OK, RunReason.FRAMES_LEFT_OUT, report, "frames: unresolved reference")
                else -> RunOutcome(RunResult.OK, null, report, null)
            }
        }

        private fun pick(
            script: FakeScript,
            source: Source,
        ): Picked? =
            when (script.folder) {
                FakeScript.Folder.FROM_SOURCE -> fromSource(source)
                FakeScript.Folder.EMPTY -> Picked.NONE
                FakeScript.Folder.WRITING -> Picked.WRITING
                FakeScript.Folder.COMPLETE -> Picked.COMPLETE
                FakeScript.Folder.UNREADABLE -> null
                FakeScript.Folder.WITHDRAWN -> throw FolderAccessWithdrawn()
            }

        /** Reads the folder's shape the way the real reader decides readiness: snapshot folders and their manifest. */
        private fun fromSource(source: Source): Picked? {
            val top =
                try {
                    source.list("")
                } catch (e: FolderAccessWithdrawn) {
                    throw e
                } catch (_: Exception) {
                    return null
                }
            if (top.none { it.isDir && it.name == SIGNAL_FOLDER }) return Picked.NONE
            val snapshots =
                runCatching { source.list(SIGNAL_FOLDER) }
                    .getOrNull()
                    ?.filter { it.isDir && SNAPSHOT_NAME.matches(it.name) }
                    ?.sortedBy { it.name }
                    ?: return null
            val newest = snapshots.lastOrNull() ?: return Picked.NONE
            val inside = runCatching { source.list("$SIGNAL_FOLDER/${newest.name}") }.getOrNull() ?: return null
            return if (inside.any { !it.isDir && it.name == "files" }) Picked.COMPLETE else Picked.WRITING
        }

        private fun waiting(reason: RunReason) = RunOutcome(RunResult.WAITING, reason, null, null)

        private fun failed(
            reason: RunReason,
            diagnostic: String?,
        ) = RunOutcome(RunResult.FAILED, reason, null, diagnostic)

        private fun interrupted(
            sent: Long,
            media: Long,
        ) = RunOutcome(
            RunResult.UNFINISHED,
            RunReason.CANCELLED,
            RunReport.Imported(0, 0, 0, sent),
            null,
        ).also { mediaLeft = media - sent }

        /** An import sent the media on the phone; later imports send a night's. */
        @Volatile private var mediaSent = false

        /** The media the run in progress leaves waiting; null keeps what waited, unless none ever went up. */
        @Volatile private var mediaLeft: Long? = null

        private fun record(
            outcome: RunOutcome,
            mode: RunMode,
            /** A run the app did not start: said as a failed import that moved no clock. */
            remembered: Boolean = false,
        ) {
            val now = clock()
            // Only a run that read the backup through archived it; an unfinished one moves no source clock.
            val imported = mode is RunMode.Import && outcome.result in CLEAN
            val readThrough = (outcome.report as? RunReport.Imported)?.takeIf { outcome.result != RunResult.UNFINISHED }
            val framesLeftOut = readThrough?.framesRefused ?: status.framesLeftOut
            val lastResult = if (mode is RunMode.Import || remembered) outcome.result else status.lastResult
            val sourceClock = if (imported) now - SOURCE_AGE_MS else status.sourceClockMs
            val phoneClock = if (mode is RunMode.Import) now else status.phoneClockMs
            val needsYou =
                outcome.reason?.takeIf { it in NEEDS_YOU }
                    ?: RunReason.FRAMES_LEFT_OUT.takeIf { framesLeftOut > 0 }
            val left = mediaLeft
            val waitingBytes =
                when {
                    left != null -> left
                    mode is RunMode.Import && !mediaSent -> mediaOnPhone(script.firstLook)
                    else -> status.waiting.mediaBytes
                }
            // Until an import archived something, every message of the backup waits.
            val waitingMessages =
                when {
                    mode !is RunMode.Import -> status.waiting.messages
                    sourceClock == null -> script.firstLook.messages
                    else -> 0
                }
            status =
                LocalStatus(
                    phoneClockMs = phoneClock,
                    sourceClockMs = sourceClock,
                    lastResult = lastResult,
                    reason = if (mode is RunMode.Import || remembered) outcome.reason else status.reason,
                    waiting =
                        Waiting(
                            waitingMessages,
                            waitingBytes,
                            if (outcome.result ==
                                RunResult.OK_MEDIA_WAITING
                            ) {
                                waitingBytes
                            } else {
                                0
                            },
                        ),
                    breaker =
                        if (outcome.reason == RunReason.BREAKER) {
                            script.breaker?.let { Breaker(it.known, it.changed) }
                        } else {
                            null
                        },
                    notify =
                        NotifyTimes(
                            sourceStaleAtMs = sourceClock?.plus(STALE_AFTER_MS),
                            notRunningAtMs = phoneClock?.plus(STALE_AFTER_MS),
                            needsYou = needsYou,
                            sourceStale =
                                if (lastResult == RunResult.UNFINISHED || lastResult == RunResult.FAILED) {
                                    SourceStale.IMPORT_BEHIND
                                } else {
                                    SourceStale.NO_NEW_BACKUP
                                },
                            needsYouAtMs =
                                when (needsYou) {
                                    null -> null
                                    status.notify.needsYou -> status.notify.needsYouAtMs ?: now
                                    else -> now
                                },
                            repeatEveryMs = STALE_AFTER_MS,
                        ),
                    framesLeftOut = framesLeftOut,
                    archiveFull =
                        script.archiveFull
                            ?.takeIf { outcome.reason == RunReason.ARCHIVE_FULL }
                            // A quota that is exceeded is used up to its last byte.
                            ?.let { code -> ArchiveFull(code, script.room?.takeIf { code == QUOTA_EXCEEDED }?.full()) },
                    diagnostic =
                        when {
                            outcome.diagnostic != null -> outcome.diagnostic
                            outcome.result in CLEAN && framesLeftOut == 0L -> null
                            else -> status.diagnostic
                        },
                )
        }
    }

    private enum class Picked { NONE, WRITING, COMPLETE }

    companion object {
        const val ARCHIVE_KEY_PREFIX = "inkluse-archive-key-1-fake-"
        const val READ_KEY_PREFIX = "inkluse-read-key-1-fake-"
        const val SIGNAL_FOLDER = "SignalBackups"

        /** An invented recovery key as Signal shows it: 64 letters and digits in groups of four. */
        const val SAMPLE_RECOVERY_KEY =
            "abcd 1234 efgh 5678 ijkl 9012 mnop 3456 qrst 7890 uvwx 1234 yzab 5678 cdef 9012"
        private const val RECOVERY_KEY_LENGTH = 64
        private const val STALE_AFTER_MS = 72 * 3_600_000L
        private const val WARN_AFTER_MS = 48 * 3_600_000L
        private const val CANCEL_HOLD_MS = 10_000L
        private const val SOURCE_AGE_MS = 3_600_000L

        /** What the library's status names as due at once; the fake plays the same. */
        private val NEEDS_YOU =
            setOf(
                RunReason.BREAKER,
                RunReason.ROTATED_ELSEWHERE,
                RunReason.REVOKED,
                RunReason.CANNOT_READ_FOLDER,
                RunReason.WRONG_SIGNAL_KEY,
                RunReason.SIGNED_OUT,
                RunReason.UNREADABLE_BACKUP,
                RunReason.VAULT_REFUSED,
                RunReason.FRAMES_LEFT_OUT,
                RunReason.BUDGET_TOO_SHORT,
                RunReason.STORAGE_FAILED,
                RunReason.INVALID_KEY,
                RunReason.FOLDER_ACCESS_LOST,
                RunReason.ARCHIVE_FULL,
            )

        const val QUOTA_EXCEEDED = "quota_exceeded"

        private fun ArchiveRoom.full() = copy(usedBytes = quotaBytes)

        /** The new media of a later night. */
        const val NIGHT_MEDIA_BYTES = 312_000_000L

        /** The file the vault refuses when a script says so. */
        const val REFUSED_FILE_BYTES = 48_000_000L

        /** What an attachment not on the phone takes on average: Signal offloads large ones first. */
        private const val NOT_ON_PHONE_AVERAGE_BYTES = 6_000_000L

        /** The attachments the phone holds, which is what an import sends. */
        fun mediaOnPhone(look: RunReport.FirstLook): Long =
            maxOf(0, look.mediaBytes - look.attachmentsNotOnPhone * NOT_ON_PHONE_AVERAGE_BYTES)

        private const val MEMORY = "memory.json"

        private val NOTHING_YET =
            LocalStatus(null, null, null, null, Waiting(0, 0, 0), null, NotifyTimes(null, null, null))

        /** Results that, with nothing left out, end the kept diagnostic, as the library's do. */
        private val CLEAN = setOf(RunResult.OK, RunResult.OK_MEDIA_WAITING)
        private val SNAPSHOT_NAME = Regex("""signal-backup-\d{4}-\d{2}-\d{2}-\d{2}-\d{2}-\d{2}""")

        private fun anchorOf(archiveKey: String) = archiveKey.trim().removePrefix(ARCHIVE_KEY_PREFIX)
    }
}

/** What a [FakeEngine] plays. */
data class FakeScript(
    /** An archive the sign-in already belongs to, or null for none. */
    val existingArchive: ExistingArchive? = null,
    val folder: Folder = Folder.FROM_SOURCE,
    val firstLook: RunReport.FirstLook = SAMPLE_FIRST_LOOK,
    /** Steps of an import; each reports progress, sends its share of the media and takes [stepMs]. */
    val importSteps: Int = 20,
    val stepMs: Long = 250,
    /** Trips the breaker at the media phase once something is archived, unless the run is past it. */
    val breaker: Breaker? = null,
    val mediaWaitingAfterImport: Boolean = false,
    val vaultUnreachable: Boolean = false,
    val recoveryKeyWrong: Boolean = false,
    /** A read rule failed; the text is the diagnostic. */
    val readFailure: String? = null,
    /** Messages an import leaves out as refused by the reader; above 0 the import ends FRAMES_LEFT_OUT. */
    val framesLeftOut: Long = 0,
    /** The vault refuses a file of each import: it ends with media waiting, VAULT_REFUSED. */
    val vaultRefusesMedia: Boolean = false,
    /** Each import ends as background runs that get no further do: UNFINISHED, BUDGET_TOO_SHORT. */
    val budgetTooShort: Boolean = false,
    /** Each run fails writing its files on this phone: FAILED, STORAGE_FAILED. */
    val storageFailed: Boolean = false,
    /** The vault's code each import ends with as ARCHIVE_FULL (`quota_exceeded`, `storage_full`); null for none. */
    val archiveFull: String? = null,
    /** The archive's room the vault states: in the first look, and with a full quota; null for no quota. */
    val room: ArchiveRoom? = ArchiveRoom(12_400_000_000, 50_000_000_000),
    /** The invite code a new archive needs; null when the sign-in creates one without. */
    val inviteRequired: String? = null,
    /** How long after the newest setup step the status says a setup left unfinished is reminded of. */
    val setupReminderAfterMs: Long = 24 * 3_600_000L,
) {
    enum class Folder {
        /** Decide from the folder's shape through the [Source]. */
        FROM_SOURCE,
        EMPTY,
        WRITING,
        COMPLETE,
        UNREADABLE,

        /** The permission to the folder was withdrawn. */
        WITHDRAWN,
    }

    data class ExistingArchive(
        val archiveKey: String,
        val createdAtMs: Long,
        val directoryVersion: Long = 7,
        val generation: Long = 2,
        val devices: List<DeviceInfo> = emptyList(),
    )

    companion object {
        val SAMPLE_FIRST_LOOK =
            RunReport.FirstLook(
                messages = 412_318,
                chats = 214,
                firstMessageAtMs = 1_457_913_600_000,
                lastMessageAtMs = 0,
                attachments = 18_204,
                mediaBytes = 31_200_000_000,
                attachmentsNotOnPhone = 97,
                signalBackupBytes = 31_000_000_000,
                disappearingChats = 12,
                disappearingMessages = 4_010,
                signalVersion = null,
            )
    }
}
