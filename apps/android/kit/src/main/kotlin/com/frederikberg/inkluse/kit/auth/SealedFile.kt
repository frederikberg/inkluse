package com.frederikberg.inkluse.kit.auth

import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * One file sealed with AES-GCM under a key the platform guards (on Android, a non-exportable key in
 * the AndroidKeyStore, so the file is useless off the device or to another app). The file is
 * `iv ‖ ciphertext+tag`.
 *
 * Only a file that does not exist reads as absent. A file that exists and cannot be opened (the
 * keystore refuses for the moment, as it does for an unlocked-only key on a locked phone; the file
 * was altered or truncated; its key is gone) throws [SecretStoreException]: the caller must not take
 * it for a missing item.
 */
class SealedFile(
    private val file: File,
    /** Called on every use; the platform hands back the same key each time. */
    private val key: () -> SecretKey,
) {
    fun read(): ByteArray? {
        if (!file.exists()) return null
        return guarded("read") {
            val sealed = file.readBytes()
            if (sealed.size <= IV_BYTES) throw SecretStoreException("${file.name} is too short to be sealed")
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(TAG_BITS, sealed, 0, IV_BYTES))
            cipher.doFinal(sealed, IV_BYTES, sealed.size - IV_BYTES)
        }
    }

    fun write(plain: ByteArray): Unit =
        guarded("write") {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            // The keystore insists on choosing the IV itself, so it is read back rather than supplied.
            cipher.init(Cipher.ENCRYPT_MODE, key())
            val sealed = cipher.iv + cipher.doFinal(plain)
            file.absoluteFile.parentFile?.mkdirs()
            // Replaced whole through a rename, so a crash mid-write cannot leave half a file behind.
            val temporary = File(file.absolutePath + ".tmp")
            temporary.writeBytes(sealed)
            Files.move(
                temporary.toPath(),
                file.toPath(),
                StandardCopyOption.REPLACE_EXISTING,
                StandardCopyOption.ATOMIC_MOVE,
            )
        }

    fun delete() {
        file.delete()
    }

    /** Any failure of the platform or the file, as the one exception callers handle. */
    private fun <T> guarded(
        what: String,
        block: () -> T,
    ): T =
        try {
            block()
        } catch (e: SecretStoreException) {
            throw e
        } catch (e: Exception) {
            // The keystore throws unchecked ProviderExceptions beside the checked security and I/O ones.
            throw SecretStoreException("could not $what ${file.name}: ${e.javaClass.simpleName}", e)
        }

    private companion object {
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val IV_BYTES = 12
        const val TAG_BITS = 128
    }
}

/** A stored secret exists but could not be read, or could not be written. */
class SecretStoreException(
    message: String,
    cause: Throwable? = null,
) : Exception(message, cause)
