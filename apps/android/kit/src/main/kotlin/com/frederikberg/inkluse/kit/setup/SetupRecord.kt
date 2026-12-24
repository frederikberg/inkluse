package com.frederikberg.inkluse.kit.setup

import com.frederikberg.inkluse.kit.auth.SecretStoreException
import com.frederikberg.inkluse.kit.engine.DeviceKeys
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.Base64

/** The steps of setup, in order. Each can be repeated; ending the app continues at the one reached. */
@Serializable
enum class SetupStep {
    SIGN_IN,

    /** Which archive: the archives of this sign-in, or a new one. */
    ARCHIVE,

    /** A new archive key is shown and must be pasted back. */
    NEW_ARCHIVE_KEY,

    /** The person pastes the key of an existing archive. */
    EXISTING_ARCHIVE_KEY,

    /** What enrolment builds on, and the answers for other devices. */
    REVIEW,

    /** Signal's folder and recovery key, then the first check. */
    SIGNAL,

    DONE,
}

/** The answer for a device in the list other than this one. */
@Serializable
enum class DeviceAnswer {
    STILL_IN_USE,
    NOT_IN_USE,
    LOST,
}

/** What setup has reached, kept in clear: it holds no secret. */
@Serializable
data class SetupRecord(
    val step: SetupStep = SetupStep.SIGN_IN,
    /** The archive being created or joined. */
    val anchor: String? = null,
    val deviceId: String? = null,
    /** A device id this app had before it was installed again; enrolment stops watching it without asking. */
    val oldDeviceId: String? = null,
    val answers: Map<String, DeviceAnswer> = emptyMap(),
    /** The document tree of Signal's backup folder. */
    val folder: String? = null,
    /** When the person completed the newest setup step (sign-in, archive, folder, recovery key). */
    val stepAtMs: Long? = null,
    /** Imports leave out messages of chats with disappearing messages on, instead of keeping them. */
    val skipDisappearing: Boolean = false,
)

interface SetupRecordStore {
    fun read(): SetupRecord?

    fun write(record: SetupRecord)

    fun clear()
}

class InMemorySetupRecordStore(
    @Volatile private var record: SetupRecord? = null,
) : SetupRecordStore {
    override fun read() = record

    override fun write(record: SetupRecord) {
        this.record = record
    }

    override fun clear() {
        record = null
    }
}

/**
 * One JSON file, replaced whole through a rename. A missing file reads as no record; a file that
 * exists and cannot be read or decoded throws [SetupRecordException], and so does a failed write.
 * Fields a later version adds take their defaults, and fields this version does not know are skipped.
 */
class FileSetupRecordStore(
    private val file: File,
) : SetupRecordStore {
    private val json = Json { ignoreUnknownKeys = true }

    @Synchronized
    override fun read(): SetupRecord? {
        if (!file.exists()) return null
        return try {
            json.decodeFromString(SetupRecord.serializer(), file.readText())
        } catch (e: Exception) {
            throw SetupRecordException("${file.name} could not be read: ${e.javaClass.simpleName}", e)
        }
    }

    @Synchronized
    override fun write(record: SetupRecord) {
        try {
            file.absoluteFile.parentFile?.mkdirs()
            val temporary = File(file.absolutePath + ".tmp")
            temporary.writeText(json.encodeToString(SetupRecord.serializer(), record))
            Files.move(
                temporary.toPath(),
                file.toPath(),
                StandardCopyOption.REPLACE_EXISTING,
                StandardCopyOption.ATOMIC_MOVE,
            )
        } catch (e: IOException) {
            throw SetupRecordException("${file.name} could not be written: ${e.javaClass.simpleName}", e)
        }
    }

    @Synchronized
    override fun clear() {
        file.delete()
    }
}

/** The setup record exists but could not be read, or could not be written. */
class SetupRecordException(
    message: String,
    cause: Throwable? = null,
) : Exception(message, cause)

/** This device's keys as the [SecretItem.DEVICE] item holds them. */
internal object DeviceKeysCodec {
    @Serializable
    private class Stored(
        val id: String,
        val secret: String,
    )

    private val json = Json { ignoreUnknownKeys = true }

    fun encode(keys: DeviceKeys): ByteArray =
        json
            .encodeToString(
                Stored.serializer(),
                Stored(keys.deviceId, Base64.getEncoder().encodeToString(keys.deviceSecret)),
            ).toByteArray()

    /** Null when there is no item; an item that does not decode throws [SecretStoreException]. */
    fun decode(bytes: ByteArray?): DeviceKeys? {
        bytes ?: return null
        return try {
            val stored = json.decodeFromString(Stored.serializer(), bytes.decodeToString())
            DeviceKeys(Base64.getDecoder().decode(stored.secret), stored.id)
        } catch (e: Exception) {
            throw SecretStoreException("the device key could not be decoded: ${e.javaClass.simpleName}", e)
        }
    }
}
