package com.frederikberg.inkluse.kit.run

import com.frederikberg.inkluse.kit.auth.SecretStoreException
import com.frederikberg.inkluse.kit.engine.Engine
import com.frederikberg.inkluse.kit.engine.EngineErrorKind
import com.frederikberg.inkluse.kit.engine.EngineException
import com.frederikberg.inkluse.kit.engine.Importer
import com.frederikberg.inkluse.kit.engine.LocalStatus
import com.frederikberg.inkluse.kit.engine.NotifyTimes
import com.frederikberg.inkluse.kit.engine.RunKeys
import com.frederikberg.inkluse.kit.engine.RunMode
import com.frederikberg.inkluse.kit.engine.RunOutcome
import com.frederikberg.inkluse.kit.engine.RunPhase
import com.frederikberg.inkluse.kit.engine.RunReason
import com.frederikberg.inkluse.kit.engine.RunResult
import com.frederikberg.inkluse.kit.engine.Source
import com.frederikberg.inkluse.kit.engine.TokenProvider
import com.frederikberg.inkluse.kit.engine.Waiting
import com.frederikberg.inkluse.kit.setup.DeviceKeysCodec
import com.frederikberg.inkluse.kit.setup.SecretItem
import com.frederikberg.inkluse.kit.setup.SecretStore
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/** Where the one run of this app stands. */
sealed interface RunState {
    data object Idle : RunState

    data class Running(
        val mode: RunMode,
        val phase: RunPhase,
        val done: Long,
        val total: Long,
        val bytesSent: Long,
        val bytesTotal: Long,
        /** When the media phase began and what had been sent by then; null before it. */
        val mediaStartedAtMs: Long? = null,
        val mediaStartBytes: Long = 0,
    ) : RunState

    data class Finished(
        val mode: RunMode,
        val outcome: RunOutcome,
        val atMs: Long,
    ) : RunState
}

/**
 * Runs the import library, one run at a time, for whichever caller asks: the check on the Signal
 * screen, the first import's foreground job, the nightly job. The run's keys are read from the
 * [SecretStore] for the run only; [sourceFor] opens Signal's folder from the stored document tree.
 * [mediaAllowed] says whether media may go up on the network the phone is on now: an import that
 * started with media allowed and loses it (the phone left Wi-Fi, mobile data was switched off) is
 * ended and run again without media. An import this app does not start because of what it found
 * itself (no recovery key, no folder) is remembered by the library, which says and notifies it as
 * after a run that failed so.
 */
class Runs(
    engine: Engine,
    stateDir: String,
    software: String,
    private val secrets: SecretStore,
    private val folder: () -> String?,
    private val sourceFor: (String) -> Source?,
    private val tokens: TokenProvider,
    private val clock: () -> Long = System::currentTimeMillis,
    private val mediaAllowed: () -> Boolean = { true },
) {
    private val importer: Importer = engine.importer(stateDir, software)
    private val lock = Any()
    private var running = false

    private val _state = MutableStateFlow<RunState>(RunState.Idle)
    val state: StateFlow<RunState> = _state.asStateFlow()

    private val _unreadable = MutableStateFlow(false)

    /** Set while the library cannot read its own status files; the status then shows nothing known. */
    val unreadable: StateFlow<Boolean> = _unreadable.asStateFlow()

    private val _status = MutableStateFlow(readStatus() ?: NOTHING_KNOWN)

    /** The library's local status, read again after every run and on [refreshStatus]. */
    val status: StateFlow<LocalStatus> = _status.asStateFlow()

    fun refreshStatus() {
        readStatus()?.let { _status.value = it }
    }

    private fun readStatus(): LocalStatus? =
        try {
            importer.status(clock()).also { _unreadable.value = false }
        } catch (e: EngineException) {
            _unreadable.value = true
            null
        }

    /**
     * One run, blocking. Null when no run happened: another run is in progress, or this phone's keys
     * are not there (setup is not through) or cannot be read right now (a locked phone). A missing
     * folder or recovery key ends in a failed outcome without calling the library, and so does a call
     * the library refused outright, with the refusal as its diagnostic.
     */
    fun run(mode: RunMode): RunOutcome? {
        synchronized(lock) {
            if (running) return null
            running = true
        }
        try {
            _state.value = RunState.Running(mode, RunPhase.RESUME, 0, 0, 0, 0)
            val outcome = runOnce(mode) ?: return null
            refreshStatus()
            _state.value = RunState.Finished(mode, outcome, clock())
            return outcome
        } finally {
            if (_state.value is RunState.Running) _state.value = RunState.Idle
            synchronized(lock) { running = false }
        }
    }

    /**
     * Forgets what the library kept for this phone's device (writer, index, run state), keeping its
     * memory of the device list; false while a run is in progress.
     */
    fun forgetDevice(): Boolean {
        synchronized(lock) {
            if (running) return false
            running = true
        }
        try {
            importer.forgetDevice()
            refreshStatus()
            return true
        } catch (e: EngineException) {
            if (e.kind == EngineErrorKind.BUSY) return false
            throw e
        } finally {
            synchronized(lock) { running = false }
        }
    }

    /** Ends the run in progress, as the person's act; with none in progress it does nothing. */
    fun cancel() =
        synchronized(lock) {
            if (running) importer.cancel()
        }

    /** Ends the run in progress because the system ended the time it granted; with none it does nothing. */
    fun expire() =
        synchronized(lock) {
            if (running) importer.expire()
        }

    private fun runOnce(mode: RunMode): RunOutcome? {
        val (readKey, device, stored) =
            try {
                Triple(
                    secrets.read(SecretItem.READ_KEY)?.decodeToString(),
                    DeviceKeysCodec.decode(secrets.read(SecretItem.DEVICE)),
                    secrets.read(SecretItem.SIGNAL_BACKUP_KEY),
                )
            } catch (e: SecretStoreException) {
                return null
            }
        if (readKey == null || device == null) {
            stored?.fill(0)
            return null
        }
        val backupKey = stored ?: return refused(mode, RunReason.WRONG_SIGNAL_KEY, "no Signal backup key on this phone")
        val tree = folder() ?: return refused(mode, RunReason.CANNOT_READ_FOLDER, "no folder chosen")
        val source =
            sourceFor(tree) ?: return refused(mode, RunReason.CANNOT_READ_FOLDER, "the folder cannot be opened")
        return try {
            importWatching(RunKeys(readKey, device.deviceSecret, backupKey), source, mode)
        } catch (e: EngineException) {
            when (e.kind) {
                EngineErrorKind.BUSY -> null
                EngineErrorKind.SIGNED_OUT -> failed(RunReason.SIGNED_OUT)
                EngineErrorKind.NETWORK -> failed(RunReason.VAULT_UNREACHABLE)
                EngineErrorKind.ROTATED_ELSEWHERE -> failed(RunReason.ROTATED_ELSEWHERE)
                EngineErrorKind.VAULT_REFUSED -> failed(RunReason.VAULT_REFUSED, e.message)
                else -> failed(null, e.message)
            }
        } finally {
            backupKey.fill(0)
        }
    }

    /** One library run; one that lost its media allowance midway is run again without media. */
    private fun importWatching(
        keys: RunKeys,
        source: Source,
        mode: RunMode,
    ): RunOutcome {
        var current = mode
        while (true) {
            val watch = MediaWatch(current)
            var mediaStart: Pair<Long, Long>? = null
            val outcome =
                importer.run(
                    keys,
                    source,
                    tokens,
                    { phase, done, total, sent, bytesTotal ->
                        if (phase == RunPhase.MEDIA && mediaStart == null) mediaStart = clock() to sent
                        _state.value =
                            RunState.Running(
                                mode,
                                phase,
                                done,
                                total,
                                sent,
                                bytesTotal,
                                mediaStart?.first,
                                mediaStart?.second ?: 0,
                            )
                        watch.look()
                    },
                    current,
                )
            if (!watch.withdrawn) return outcome
            current = (current as RunMode.Import).copy(meteredOk = false)
        }
    }

    /** Ends an import whose media was allowed when the network stops allowing it. */
    private inner class MediaWatch(
        private val mode: RunMode,
    ) {
        @Volatile var withdrawn = false
        private var lookedAt: Long? = null

        fun look() {
            if (withdrawn || mode !is RunMode.Import || !mode.meteredOk) return
            val now = clock()
            if (lookedAt?.let { now - it < LOOK_EVERY_MS } == true) return
            lookedAt = now
            if (!mediaAllowed()) {
                withdrawn = true
                importer.cancel()
            }
        }
    }

    private companion object {
        const val LOOK_EVERY_MS = 1_000L

        val NOTHING_KNOWN =
            LocalStatus(null, null, null, null, Waiting(0, 0, 0), null, NotifyTimes(null, null, null))
    }

    /** A run this app does not start: the library remembers an import's, so it lasts and notifies. */
    private fun refused(
        mode: RunMode,
        reason: RunReason,
        detail: String,
    ): RunOutcome {
        if (mode is RunMode.Import) {
            try {
                importer.rememberFailure(reason, detail)
            } catch (_: EngineException) {
                // Busy or its files cannot be written: the outcome still says it in this process.
            }
        }
        return failed(reason, detail)
    }

    private fun failed(
        reason: RunReason?,
        diagnostic: String? = null,
    ) = RunOutcome(RunResult.FAILED, reason, null, diagnostic)
}
