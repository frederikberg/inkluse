package com.frederikberg.inkluse.kit.setup

import com.frederikberg.inkluse.kit.auth.SealedFile
import com.frederikberg.inkluse.kit.auth.SecretStoreException
import java.io.File
import javax.crypto.SecretKey

/** The secrets the app keeps, each in a place of its own so one can be erased without the others. */
enum class SecretItem(
    val fileName: String,
) {
    /** The sign-in's token set. */
    SIGN_IN("sign-in"),

    /** This device's signing keys and id. */
    DEVICE("device"),

    /** The archive key, only between its creation (or paste) and the confirmed enrolment. */
    ARCHIVE_KEY_INTERIM("archive-key"),
    READ_KEY("read-key"),

    /** Signal's backup key, derived from its recovery key. */
    SIGNAL_BACKUP_KEY("signal-backup-key"),

    /** The vault's invite code for a new archive, only until enrolment created it. */
    INVITE_CODE("invite-code"),
}

/**
 * Where secrets survive a restart. [read] answers null only for an item that is not there; one that is
 * there and cannot be read throws [SecretStoreException], so nobody takes a refused read for a missing
 * key and erases the rest.
 */
interface SecretStore {
    fun read(item: SecretItem): ByteArray?

    /** Returns normally only once the item is durable; throws [SecretStoreException] when it cannot be. */
    fun write(
        item: SecretItem,
        bytes: ByteArray,
    )

    fun delete(item: SecretItem)
}

/**
 * One [SealedFile] per item under [dir]. [keyFor] hands out the platform key that seals an item: the
 * interim archive key can be sealed under a key usable only while the phone is unlocked, everything
 * else under one the nightly run can use on a locked phone.
 */
class SealedSecretStore(
    private val dir: File,
    private val keyFor: (SecretItem) -> SecretKey,
) : SecretStore {
    private fun sealed(item: SecretItem) = SealedFile(File(dir, "${item.fileName}.sealed")) { keyFor(item) }

    @Synchronized
    override fun read(item: SecretItem): ByteArray? = sealed(item).read()

    @Synchronized
    override fun write(
        item: SecretItem,
        bytes: ByteArray,
    ) = sealed(item).write(bytes)

    @Synchronized
    override fun delete(item: SecretItem) = sealed(item).delete()
}

class InMemorySecretStore : SecretStore {
    private val items = HashMap<SecretItem, ByteArray>()

    @Synchronized
    override fun read(item: SecretItem): ByteArray? = items[item]?.copyOf()

    @Synchronized
    override fun write(
        item: SecretItem,
        bytes: ByteArray,
    ) {
        items[item] = bytes.copyOf()
    }

    @Synchronized
    override fun delete(item: SecretItem) {
        items.remove(item)
    }

    @Synchronized
    fun has(item: SecretItem): Boolean = item in items
}
