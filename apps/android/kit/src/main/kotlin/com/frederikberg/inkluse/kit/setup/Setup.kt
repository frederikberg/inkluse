package com.frederikberg.inkluse.kit.setup

import com.frederikberg.inkluse.kit.auth.SecretStoreException
import com.frederikberg.inkluse.kit.engine.ArchiveState
import com.frederikberg.inkluse.kit.engine.ArchiveSummary
import com.frederikberg.inkluse.kit.engine.DeviceInfo
import com.frederikberg.inkluse.kit.engine.DeviceKeys
import com.frederikberg.inkluse.kit.engine.Engine
import com.frederikberg.inkluse.kit.engine.EngineErrorKind
import com.frederikberg.inkluse.kit.engine.EngineException
import com.frederikberg.inkluse.kit.engine.EnrolRequest
import com.frederikberg.inkluse.kit.engine.OtherDevice
import com.frederikberg.inkluse.kit.engine.OtherDeviceAction
import com.frederikberg.inkluse.kit.engine.TokenProvider
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.withContext

/** What the setup screens draw. */
data class SetupView(
    val step: SetupStep,
    val busy: Boolean = false,
    /** One sentence saying what went wrong and what to do; null when nothing did. */
    val error: String? = null,
    /** [SetupStep.ARCHIVE]: the archives this sign-in belongs to; null until asked. */
    val archives: List<ArchiveSummary>? = null,
    /** [SetupStep.NEW_ARCHIVE_KEY]: the key to save. */
    val newArchiveKey: String? = null,
    /** [SetupStep.REVIEW]: what enrolment builds on. */
    val review: Review? = null,
    /** [SetupStep.SIGNAL]: whether the folder is chosen and the recovery key stored. */
    val folderChosen: Boolean = false,
    val recoveryKeyStored: Boolean = false,
    /** Changes whenever the folder or the recovery key does, so the check starts again for the new one. */
    val signalInputs: Int = 0,
    /**
     * What this phone keeps for setup (its keys, its setup record) is there but cannot be read. Nothing
     * was erased; the person can try again or set the phone up again.
     */
    val unreadable: Boolean = false,
    /** The invite code typed for a new archive, as the field shows it. */
    val invite: String = "",
    /** The first look's switch: imports leave out disappearing messages. */
    val skipDisappearing: Boolean = false,
    /** The server refused the invite code at enrolment: the review shows the field to correct it. */
    val inviteRefused: Boolean = false,
)

data class Review(
    val archive: ArchiveState,
    /** Devices other than this one that need an answer, each with the answer given so far. */
    val others: List<Pair<DeviceInfo, DeviceAnswer?>>,
) {
    val complete: Boolean get() = others.all { it.second != null }
}

/**
 * Setup on the phone as a sequence of repeatable steps: which archive, this device's keys, the archive
 * key (made and pasted back, or pasted), enrolment, storing the read key and erasing the archive key,
 * then Signal's folder and recovery key. The step reached is in the [SetupRecordStore]; the keys are in
 * the [SecretStore]. Ending the app anywhere continues at that step with the same keys.
 *
 * A key or record that is there but cannot be read is never taken for a missing one: nothing is
 * erased for it, and the view says [SetupView.unreadable] until a read succeeds or the person sets the
 * phone up again.
 */
class Setup(
    private val engine: Engine,
    private val secrets: SecretStore,
    private val records: SetupRecordStore,
    private val tokens: TokenProvider,
    private val vaultUrl: () -> String?,
    private val stateDir: String,
    private val io: CoroutineDispatcher,
    /** Whether an import or check is running in this process; starting over waits for it. */
    private val runActive: () -> Boolean,
    /**
     * The library's forgetting of this phone's device (`Importer::forget_device`): its writer, index
     * and run state go, its memory of the device list stays. False while a run is in progress.
     */
    private val forgetDevice: () -> Boolean,
    private val clock: () -> Long = System::currentTimeMillis,
) {
    private val _view = MutableStateFlow(SetupView(SetupStep.SIGN_IN))
    val view: StateFlow<SetupView> = _view.asStateFlow()

    private var signalInputs = 0

    val record: SetupRecord get() = records.read() ?: SetupRecord()

    /**
     * Compares what the app holds and starts from it. Keys and state together are normal; a phone
     * already enrolled erases an archive key left over from enrolment. Only with [byScreen], in a
     * process the person opened, is anything missing acted on: a device key without state (the app was
     * installed again) keeps the old device id for enrolment to stop watching, wipes the old items and
     * starts over; state without the keys it needs is wiped and starts over. A process a job started
     * (the nightly run, often on a locked phone) never wipes. Anything that is there but cannot be read
     * wipes nothing and is said instead.
     */
    fun start(byScreen: Boolean) {
        val record =
            try {
                reconcile(byScreen)
            } catch (e: SecretStoreException) {
                null
            } catch (e: SetupRecordException) {
                null
            }
        if (record == null) {
            _view.value = SetupView(step = _view.value.step, unreadable = true)
            return
        }
        show(record)
    }

    private fun reconcile(byScreen: Boolean): SetupRecord {
        val held = records.read()
        val device = DeviceKeysCodec.decode(secrets.read(SecretItem.DEVICE))
        if (held != null && (held.step == SetupStep.SIGNAL || held.step == SetupStep.DONE)) {
            secrets.delete(SecretItem.ARCHIVE_KEY_INTERIM)
            secrets.delete(SecretItem.INVITE_CODE)
        }
        if (!byScreen) return held ?: SetupRecord()
        val record =
            when {
                held == null && device != null -> {
                    wipeKeys()
                    SetupRecord(oldDeviceId = device.deviceId)
                }
                held != null && !keysPresentFor(held) -> {
                    wipeKeys()
                    SetupRecord()
                }
                else -> held ?: SetupRecord()
            }
        records.write(record)
        return record
    }

    /** The sign-in is in place: continue setup where it stands. */
    suspend fun signedIn() {
        val record = record
        if (record.step == SetupStep.SIGN_IN) save(record.copy(step = SetupStep.ARCHIVE, stepAtMs = clock()))
        if (this.record.step == SetupStep.ARCHIVE) loadArchives()
    }

    suspend fun loadArchives() =
        work {
            val found = engine.myArchives(vault(), tokens)
            _view.update { it.copy(archives = found) }
        }

    /** The invite code field, as typed; kept with the archive key once *Create a new archive* is tapped. */
    fun invite(text: String) = _view.update { it.copy(invite = text) }

    /**
     * Make a new archive: its key is created and kept as the interim item until enrolment, and so is
     * the invite code typed for it, which a sign-in that is not the vault's operator needs. A key
     * kept from an earlier visit to the key step (the person went back) is shown again: the one
     * already saved in the password manager stays the archive's key.
     */
    suspend fun createArchive() =
        work {
            keepInvite(emptyClears = true)
            ensureDevice()
            val key =
                interimKey() ?: engine.newArchiveKey().also {
                    secrets.write(SecretItem.ARCHIVE_KEY_INTERIM, it.toByteArray())
                }
            save(record.copy(step = SetupStep.NEW_ARCHIVE_KEY, anchor = engine.parseArchiveKey(key).anchor))
        }

    /** The person has an archive key and pastes it. */
    fun haveArchiveKey() = guarded { save(record.copy(step = SetupStep.EXISTING_ARCHIVE_KEY, anchor = null)) }

    /**
     * Back from a key step to the choice of archive. The interim key is erased, except the key of an
     * archive that does not exist yet: the person has seen it and may have saved it, so creating the
     * archive again shows the same one.
     */
    suspend fun backToArchives() {
        guarded {
            if (!keepsNewKey()) secrets.delete(SecretItem.ARCHIVE_KEY_INTERIM)
            secrets.delete(SecretItem.INVITE_CODE)
            save(record.copy(step = SetupStep.ARCHIVE, anchor = null, answers = emptyMap()))
        }
        loadArchives()
    }

    /**
     * Only a paste that equals the shown key continues; anything else creates nothing. [ownCopy] is set
     * when the clipboard still holds the copy this screen made: pasting that proves nothing about the
     * saved one, so it is refused too.
     */
    suspend fun pasteBack(
        text: String,
        ownCopy: Boolean,
    ) = work {
        if (ownCopy) {
            fail(OWN_COPY)
            return@work
        }
        val key = interimKey() ?: return@work restart()
        if (!engine.sameArchiveKey(key, text)) {
            fail(
                "This is not the key shown above. Copy it again, save it in " +
                    "your password manager, and paste it from there.",
            )
            return@work
        }
        save(record.copy(step = SetupStep.REVIEW))
        review()
    }

    /** Whether the interim key is a new archive's, not yet created at the server: what Back keeps. */
    private fun keepsNewKey(): Boolean {
        val view = _view.value
        return when (record.step) {
            SetupStep.NEW_ARCHIVE_KEY -> true
            SetupStep.REVIEW -> view.review?.archive?.exists == false
            else -> false
        }
    }

    /** The key of an existing archive: it must belong to an archive of this sign-in when it has any. */
    suspend fun pasteExisting(text: String) =
        work {
            val info =
                try {
                    engine.parseArchiveKey(text)
                } catch (e: EngineException) {
                    if (e.kind != EngineErrorKind.KEY_INVALID) throw e
                    fail("This is not an archive key. Paste the archive key from your password manager.")
                    return@work
                }
            val archives = _view.value.archives ?: engine.myArchives(vault(), tokens)
            if (archives.isNotEmpty() && archives.none { it.anchor == info.anchor }) {
                fail("This key belongs to another archive.")
                return@work
            }
            ensureDevice()
            secrets.write(SecretItem.ARCHIVE_KEY_INTERIM, text.trim().toByteArray())
            save(record.copy(step = SetupStep.REVIEW, anchor = info.anchor))
            review()
        }

    /** Reads what the vault holds for the archive, for the review before signing. */
    suspend fun review() =
        work {
            val key = interimKey() ?: return@work restart()
            val state = engine.look(vault(), key, tokens)
            val invite = if (state.exists) null else secrets.read(SecretItem.INVITE_CODE)?.decodeToString()
            _view.update { it.copy(review = reviewOf(state, record), invite = invite ?: it.invite) }
        }

    fun answer(
        device: String,
        answer: DeviceAnswer,
    ) = guarded {
        val record = record.copy(answers = this.record.answers + (device to answer))
        records.write(record)
        _view.update { view -> view.copy(review = view.review?.let { reviewOf(it.archive, record) }) }
    }

    /**
     * Signs this device in, stores the read key, records the step and only then erases the archive key:
     * ended anywhere in between, the next start finds the step before with its keys, or the enrolled
     * step with a leftover archive key that it erases.
     */
    suspend fun enrol() =
        work {
            val key = interimKey() ?: return@work restart()
            val review = _view.value.review ?: return@work
            if (!review.complete) return@work
            val device = ensureDevice()
            if (!review.archive.exists) keepInvite(emptyClears = false)
            val invite = secrets.read(SecretItem.INVITE_CODE)?.decodeToString()
            val others =
                review.others.mapNotNull { (info, answer) ->
                    when (answer) {
                        DeviceAnswer.NOT_IN_USE -> OtherDevice(info.id, OtherDeviceAction.STOP_WATCHING)
                        DeviceAnswer.LOST -> OtherDevice(info.id, OtherDeviceAction.REVOKE)
                        DeviceAnswer.STILL_IN_USE, null -> null
                    }
                } + listOfNotNull(oldDevice(review.archive)?.let { OtherDevice(it, OtherDeviceAction.STOP_WATCHING) })
            val enrolled =
                engine.enrol(EnrolRequest(vault(), key, device.deviceSecret, stateDir, others, invite), tokens)
            secrets.write(SecretItem.READ_KEY, enrolled.readKey.toByteArray())
            save(
                record.copy(
                    step = SetupStep.SIGNAL,
                    deviceId = enrolled.deviceId,
                    oldDeviceId = null,
                    answers = emptyMap(),
                    stepAtMs = clock(),
                ),
            )
            secrets.delete(SecretItem.ARCHIVE_KEY_INTERIM)
            secrets.delete(SecretItem.INVITE_CODE)
            _view.update { it.copy(invite = "") }
        }

    /** The document tree the person picked as Signal's backup folder. */
    fun folderChosen(tree: String) =
        guarded {
            signalInputs++
            save(record.copy(folder = tree, stepAtMs = clock()))
        }

    /** Signal's recovery key, pasted: turned into the backup key, which is stored; the text is not kept. */
    suspend fun recoveryKey(text: String) =
        work {
            val key =
                try {
                    engine.signalBackupKey(text)
                } catch (e: EngineException) {
                    if (e.kind != EngineErrorKind.RECOVERY_KEY_INVALID) throw e
                    fail("This is not Signal's recovery key. Copy it in Signal and paste it again.")
                    return@work
                }
            try {
                secrets.write(SecretItem.SIGNAL_BACKUP_KEY, key)
            } finally {
                key.fill(0)
            }
            signalInputs++
            save(record.copy(stepAtMs = clock()))
        }

    /** The first look's switch; every later import follows it. */
    fun skipDisappearing(skip: Boolean) = guarded { save(record.copy(skipDisappearing = skip)) }

    /**
     * *Set up this phone again* (after a revocation, or when its keys cannot be read): this device's
     * keys are erased, and with them what the import library kept for this device as a writer, its
     * outbox and its index; the library's memory of the device list stays, so the new device cannot be
     * shown an older list than this phone already verified. Setup starts again at the choice of
     * archive as a new device, and enrolment stops watching the old one without asking. The sign-in,
     * Signal's folder and its key stay (the key only if it can still be read). Refused while a run is
     * active.
     */
    suspend fun startOver() {
        if (runActive()) {
            fail(EngineMessages.BUSY)
            return
        }
        try {
            if (!withContext(io) { forgetDevice() }) {
                fail(EngineMessages.BUSY)
                return
            }
        } catch (e: EngineException) {
            fail(EngineMessages.of(e))
            return
        }
        guarded {
            val held = runCatching { records.read() }.getOrNull()
            val erased =
                listOf(SecretItem.DEVICE, SecretItem.READ_KEY, SecretItem.ARCHIVE_KEY_INTERIM, SecretItem.INVITE_CODE)
            for (item in erased) {
                secrets.delete(item)
            }
            try {
                secrets.read(SecretItem.SIGNAL_BACKUP_KEY)?.fill(0)
            } catch (e: SecretStoreException) {
                secrets.delete(SecretItem.SIGNAL_BACKUP_KEY)
            }
            save(
                SetupRecord(
                    step = SetupStep.ARCHIVE,
                    oldDeviceId = held?.deviceId,
                    folder = held?.folder,
                    stepAtMs = clock(),
                    skipDisappearing = held?.skipDisappearing ?: false,
                ),
            )
        }
        loadArchives()
    }

    /** The typed invite code, kept for enrolment; an empty field keeps none when [emptyClears]. */
    private fun keepInvite(emptyClears: Boolean) {
        val typed = _view.value.invite.trim()
        if (typed.isEmpty()) {
            if (emptyClears) secrets.delete(SecretItem.INVITE_CODE)
        } else {
            secrets.write(SecretItem.INVITE_CODE, typed.toByteArray())
        }
    }

    /** The first import was started: setup is through. */
    fun finish() = guarded { save(record.copy(step = SetupStep.DONE)) }

    fun dismissError() = _view.update { it.copy(error = null) }

    /** Shows a sentence the screen found to say, such as an empty clipboard. */
    fun showError(message: String) = fail(message)

    /** For calls the screen makes outside [work]: a store that fails is said, not thrown. */
    private fun guarded(block: () -> Unit) {
        try {
            block()
        } catch (e: SecretStoreException) {
            fail(STORE_FAILED)
        } catch (e: SetupRecordException) {
            fail(STORE_FAILED)
        }
    }

    private fun reviewOf(
        state: ArchiveState,
        record: SetupRecord,
    ): Review {
        val self = DeviceKeysCodec.decode(secrets.read(SecretItem.DEVICE))?.deviceId
        val others =
            state.devices
                .filter { it.id != self && it.id != record.oldDeviceId && it.watched && !it.revoked }
                .map { it to record.answers[it.id] }
        return Review(state, others)
    }

    private fun oldDevice(state: ArchiveState): String? =
        record.oldDeviceId?.takeIf { old -> state.devices.any { it.id == old && it.watched } }

    private fun ensureDevice(): DeviceKeys {
        DeviceKeysCodec.decode(secrets.read(SecretItem.DEVICE))?.let { return it }
        val keys = engine.newDevice()
        secrets.write(SecretItem.DEVICE, DeviceKeysCodec.encode(keys))
        return keys
    }

    private fun interimKey(): String? = secrets.read(SecretItem.ARCHIVE_KEY_INTERIM)?.decodeToString()

    /** The interim key is gone (the platform dropped it): back to the choice of archive. */
    private fun restart() {
        save(record.copy(step = SetupStep.ARCHIVE, anchor = null))
        fail("The archive key on this phone is gone. Start this step again.")
    }

    private fun keysPresentFor(record: SetupRecord): Boolean {
        fun has(item: SecretItem) = secrets.read(item) != null
        return when (record.step) {
            SetupStep.SIGN_IN, SetupStep.ARCHIVE, SetupStep.EXISTING_ARCHIVE_KEY -> true
            SetupStep.NEW_ARCHIVE_KEY, SetupStep.REVIEW -> has(SecretItem.DEVICE) && has(SecretItem.ARCHIVE_KEY_INTERIM)
            SetupStep.SIGNAL, SetupStep.DONE -> has(SecretItem.DEVICE) && has(SecretItem.READ_KEY)
        }
    }

    private fun wipeKeys() {
        for (item in SecretItem.entries) if (item != SecretItem.SIGN_IN) secrets.delete(item)
    }

    private fun vault(): String = vaultUrl() ?: throw EngineException(EngineErrorKind.SIGNED_OUT, "Signed out.")

    private fun save(record: SetupRecord) {
        records.write(record)
        show(record)
    }

    private fun show(record: SetupRecord) {
        val (shownKey, recoveryKeyStored) =
            try {
                (if (record.step == SetupStep.NEW_ARCHIVE_KEY) interimKey() else null) to
                    (secrets.read(SecretItem.SIGNAL_BACKUP_KEY)?.also { it.fill(0) } != null)
            } catch (e: SecretStoreException) {
                _view.update { SetupView(step = record.step, unreadable = true) }
                return
            }
        _view.update { view ->
            SetupView(
                step = record.step,
                archives = view.archives,
                newArchiveKey = shownKey,
                review = if (record.step == SetupStep.REVIEW) view.review else null,
                folderChosen = record.folder != null,
                recoveryKeyStored = recoveryKeyStored,
                signalInputs = signalInputs,
                invite = view.invite,
                skipDisappearing = record.skipDisappearing,
                inviteRefused = view.inviteRefused && record.step == SetupStep.REVIEW,
            )
        }
    }

    private fun fail(message: String) = _view.update { it.copy(error = message) }

    private suspend fun work(block: suspend () -> Unit) {
        _view.update { it.copy(busy = true, error = null) }
        try {
            withContext(io) { block() }
        } catch (e: CancellationException) {
            throw e
        } catch (e: EngineException) {
            _view.update { it.copy(error = EngineMessages.of(e), inviteRefused = EngineMessages.refusesInvite(e)) }
        } catch (e: SecretStoreException) {
            fail(STORE_FAILED)
        } catch (e: SetupRecordException) {
            fail(STORE_FAILED)
        } finally {
            _view.update { it.copy(busy = false) }
        }
    }

    companion object {
        /** Said beside the spinner while enrolment signs: the slow step of setup. */
        const val CREATING_ARCHIVE = "Creating the archive. This takes a moment…"
        const val ADDING_PHONE = "Adding this phone. This takes a moment…"

        const val OWN_COPY =
            "That is still the copy made on this screen. Save the key in your password manager, " +
                "then copy it from there and paste it here."

        const val STORE_FAILED =
            "Inkluse could not use the keys it keeps on this phone. Unlock the phone and try again."
    }
}

/** What the person is told for a failed engine call. */
object EngineMessages {
    fun of(e: EngineException): String =
        when (e.kind) {
            EngineErrorKind.NETWORK -> "The server could not be reached. Check the connection and try again."
            EngineErrorKind.SIGNED_OUT -> "Your sign-in has ended. Sign in again."
            EngineErrorKind.KEY_INVALID -> "This is not an archive key."
            EngineErrorKind.RECOVERY_KEY_INVALID -> "This is not Signal's recovery key."
            EngineErrorKind.ROTATED_ELSEWHERE ->
                "The archive got a new key on another device. " +
                    "Paste the archive key to continue."
            EngineErrorKind.BUSY -> BUSY
            EngineErrorKind.INVALID_ADDRESS -> "Inkluse talks to its server over https only."
            EngineErrorKind.STORAGE ->
                "Inkluse cannot write its files on this phone. Free some storage and try again."
            EngineErrorKind.VAULT_REFUSED ->
                if (refusesInvite(e)) {
                    INVITE
                } else {
                    e.message
                        ?: "Something went wrong. Try again."
                }
            EngineErrorKind.OTHER -> e.message ?: "Something went wrong. Try again."
        }

    const val BUSY = "An import is running. Try again when it is done."

    /** The vault refused for want of a valid invite code. */
    fun refusesInvite(e: EngineException): Boolean =
        e.kind == EngineErrorKind.VAULT_REFUSED && e.message.orEmpty().contains(INVITE_REFUSED)

    /** The vault's code for a missing or unknown invite (spec/api): a new archive needs one. */
    const val INVITE_REFUSED = "invite_invalid"

    const val INVITE =
        "This server creates an archive for this sign-in only with an invite code from its operator. " +
            "Enter the code you were given, then tap Create the archive."
}
