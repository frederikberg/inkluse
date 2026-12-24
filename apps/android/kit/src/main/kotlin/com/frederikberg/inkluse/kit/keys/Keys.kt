package com.frederikberg.inkluse.kit.keys

import com.frederikberg.inkluse.kit.auth.SecretStoreException
import com.frederikberg.inkluse.kit.engine.ArchiveState
import com.frederikberg.inkluse.kit.engine.Engine
import com.frederikberg.inkluse.kit.engine.EngineErrorKind
import com.frederikberg.inkluse.kit.engine.EngineException
import com.frederikberg.inkluse.kit.engine.OtherDeviceAction
import com.frederikberg.inkluse.kit.engine.TokenProvider
import com.frederikberg.inkluse.kit.setup.DeviceKeysCodec
import com.frederikberg.inkluse.kit.setup.EngineMessages
import com.frederikberg.inkluse.kit.setup.SecretItem
import com.frederikberg.inkluse.kit.setup.SecretStore
import com.frederikberg.inkluse.kit.setup.Setup.Companion.STORE_FAILED
import com.frederikberg.inkluse.kit.setup.SetupRecordException
import com.frederikberg.inkluse.kit.setup.SetupRecordStore
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.withContext

/** The owner acts that ask for the archive key again. */
enum class OwnerAct {
    /** The archive got a new key generation elsewhere: fetch a read key for it. */
    ARCHIVE_ROTATED,

    /** Start a new key generation; the old read key keeps reading what was written before. */
    NEW_READ_KEY,

    /** See the device list and answer for the other devices. */
    DEVICES,
}

data class KeysView(
    val busy: Boolean = false,
    val error: String? = null,
    /** One sentence saying what the last act did. */
    val done: String? = null,
    /** The device list, while [OwnerAct.DEVICES] is open. */
    val devices: ArchiveState? = null,
    /** The act in progress, while [busy] is for one. */
    val acting: OwnerAct? = null,
)

/**
 * The Keys screen's acts. Each pasted archive key is used for that act only and must be the key of
 * this phone's archive; the read key it yields replaces the stored one. The key pasted for the device
 * list is held until the screen is left ([leave]). Acts that start a new key generation wait while a
 * run is active, which would otherwise end as rotated elsewhere.
 */
class Keys(
    private val engine: Engine,
    private val secrets: SecretStore,
    private val records: SetupRecordStore,
    private val tokens: TokenProvider,
    private val vaultUrl: () -> String?,
    private val stateDir: String,
    private val io: CoroutineDispatcher,
    /** Whether an import or check is running in this process. */
    private val runActive: () -> Boolean,
) {
    private val _view = MutableStateFlow(KeysView())
    val view: StateFlow<KeysView> = _view.asStateFlow()

    /** The archive key pasted for the devices list, held only while that list is open. */
    private var devicesKey: String? = null

    /** The stored read key, for the screen to show after device authentication; null, and said, when it cannot be read. */
    fun readKey(): String? =
        try {
            secrets.read(SecretItem.READ_KEY)?.decodeToString()
        } catch (e: SecretStoreException) {
            showError(STORE_FAILED)
            null
        }

    /** Whether [act] waits for the run in progress. */
    fun waitsForRun(act: OwnerAct): Boolean = act == OwnerAct.NEW_READ_KEY && runActive()

    suspend fun act(
        act: OwnerAct,
        archiveKey: String,
    ) = work(act) {
        if (waitsForRun(act)) {
            _view.update { it.copy(error = NEW_KEY_WAITS) }
            return@work
        }
        val key = archiveKey.trim()
        if (!belongsHere(key)) return@work
        when (act) {
            OwnerAct.ARCHIVE_ROTATED -> {
                secrets.write(SecretItem.READ_KEY, engine.issueReadKey(vault(), key, stateDir, tokens).toByteArray())
                _view.update { it.copy(done = "Inkluse has the archive's current key and continues at the next run.") }
            }
            OwnerAct.NEW_READ_KEY -> {
                secrets.write(SecretItem.READ_KEY, engine.rotate(vault(), key, stateDir, tokens).toByteArray())
                _view.update {
                    it.copy(
                        done =
                            "A new read key was made. Copy it to your computer; the " +
                                "old one reads only what came before.",
                    )
                }
            }
            OwnerAct.DEVICES -> {
                devicesKey = key
                _view.update { it.copy(devices = engine.look(vault(), key, tokens)) }
            }
        }
    }

    /** An answer for another device in the open devices list; "still in use" signs nothing. */
    suspend fun retire(
        device: String,
        action: OtherDeviceAction,
    ) = work {
        val key = devicesKey ?: return@work
        if (action == OtherDeviceAction.REVOKE && runActive()) {
            _view.update { it.copy(error = NEW_KEY_WAITS) }
            return@work
        }
        _view.update { it.copy(devices = engine.retire(vault(), key, stateDir, device, action, tokens)) }
        if (action == OtherDeviceAction.REVOKE) {
            secrets.write(SecretItem.READ_KEY, engine.issueReadKey(vault(), key, stateDir, tokens).toByteArray())
            _view.update {
                it.copy(
                    done =
                        "The device was revoked and the archive has a new key. " +
                            "Copy the new read key to your computer.",
                )
            }
        }
    }

    fun closeDevices() {
        devicesKey = null
        _view.update { it.copy(devices = null) }
    }

    /** The screen was left, by whatever way: the device list closes and its archive key is forgotten. */
    fun leave() {
        devicesKey = null
        _view.update { KeysView() }
    }

    /** This device's id, to tell it apart in the devices list; null when it cannot be read. */
    fun deviceId(): String? =
        try {
            DeviceKeysCodec.decode(secrets.read(SecretItem.DEVICE))?.deviceId
        } catch (e: SecretStoreException) {
            null
        }

    /** Shows a sentence the screen found to say, such as an empty clipboard. */
    fun showError(message: String) = _view.update { it.copy(error = message, done = null) }

    fun dismissError() = _view.update { it.copy(error = null) }

    private fun belongsHere(key: String): Boolean {
        val anchor =
            try {
                engine.parseArchiveKey(key).anchor
            } catch (e: EngineException) {
                if (e.kind != EngineErrorKind.KEY_INVALID) throw e
                _view.update {
                    it.copy(
                        error = "This is not an archive key. Paste the archive key from your password manager.",
                    )
                }
                return false
            }
        if (anchor != records.read()?.anchor) {
            _view.update { it.copy(error = "This key belongs to another archive.") }
            return false
        }
        return true
    }

    private fun vault(): String = vaultUrl() ?: throw EngineException(EngineErrorKind.SIGNED_OUT, "Signed out.")

    private suspend fun work(
        acting: OwnerAct? = null,
        block: suspend () -> Unit,
    ) {
        _view.update { it.copy(busy = true, error = null, done = null, acting = acting) }
        try {
            withContext(io) { block() }
        } catch (e: CancellationException) {
            throw e
        } catch (e: EngineException) {
            _view.update { it.copy(error = EngineMessages.of(e)) }
        } catch (e: SecretStoreException) {
            _view.update { it.copy(error = STORE_FAILED) }
        } catch (e: SetupRecordException) {
            _view.update { it.copy(error = STORE_FAILED) }
        } finally {
            _view.update { it.copy(busy = false, acting = null) }
        }
    }

    companion object {
        const val NEW_KEY_WAITS = "An import is running. This is offered again once it has finished."

        /** Said beside the spinner while the new read key is made: signing it is the slow step. */
        const val MAKING_NEW_KEY = "Making a new read key. This takes a moment…"
    }
}
