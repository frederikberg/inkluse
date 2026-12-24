package com.frederikberg.inkluse.platform

import android.os.ParcelFileDescriptor
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.frederikberg.inkluse.debug.FixtureDocumentsProvider
import com.frederikberg.inkluse.kit.auth.SecretStoreException
import com.frederikberg.inkluse.kit.engine.Source
import com.frederikberg.inkluse.kit.engine.SourceEntry
import com.frederikberg.inkluse.kit.setup.SealedSecretStore
import com.frederikberg.inkluse.kit.setup.SecretItem
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.io.FileInputStream
import java.io.FileNotFoundException

/** The document-tree source against the documents provider of the invented Signal folder. */
@RunWith(AndroidJUnit4::class)
class DocumentTreeSourceTest {
    private val context = ApplicationProvider.getApplicationContext<android.app.Application>()

    private fun source(shape: FixtureDocumentsProvider.Shape): Source {
        FixtureDocumentsProvider.write(context, shape)
        val tree = FixtureDocumentsProvider.treeUri(context).toString()
        return DocumentTreeSource.of(context.contentResolver, tree) ?: error("not a tree address")
    }

    @Test
    fun listsTheFolderAndItsSnapshotsByDocumentQueries() {
        val source = source(FixtureDocumentsProvider.Shape.COMPLETE)

        assertEquals(listOf(SourceEntry("SignalBackups", 0, true)), source.list(""))
        val backups = source.list("SignalBackups").map { it.name to it.isDir }
        assertEquals(listOf("files" to true, FixtureDocumentsProvider.SNAPSHOT to true), backups)
        val snapshot = source.list("SignalBackups/${FixtureDocumentsProvider.SNAPSHOT}").associateBy { it.name }
        assertEquals(setOf("files", "main", "metadata"), snapshot.keys)
        assertEquals(4096L, snapshot.getValue("main").size)
        assertEquals(false, snapshot.getValue("main").isDir)
    }

    @Test
    fun opensAFileAsADetachedReadOnlyDescriptorThatReadsAndSeeks() {
        val source = source(FixtureDocumentsProvider.Shape.COMPLETE)

        // A path never listed is found through the listings of its parents.
        val fd = source.open("SignalBackups/${FixtureDocumentsProvider.SNAPSHOT}/main")
        ParcelFileDescriptor.adoptFd(fd).use { descriptor ->
            FileInputStream(descriptor.fileDescriptor).use { input ->
                val channel = input.channel
                assertEquals(4096L, channel.size())
                channel.position(4000)
                val tail = ByteArray(96)
                assertEquals(96, input.read(tail))
                assertArrayEquals(ByteArray(96) { ((4000 + it) % 251).toByte() }, tail)
            }
            try {
                java.io.FileOutputStream(descriptor.fileDescriptor).write(1)
                fail("the descriptor accepted a write")
            } catch (_: java.io.IOException) {
                // Read-only, as the folder must stay.
            }
        }
    }

    @Test
    fun aSnapshotStillBeingWrittenHasNoManifestAndAMissingEntryFailsWithoutNamingIt() {
        val source = source(FixtureDocumentsProvider.Shape.WRITING)
        val names = source.list("SignalBackups/${FixtureDocumentsProvider.SNAPSHOT}").map { it.name }
        assertTrue("files" !in names)
        try {
            source.open("SignalBackups/${FixtureDocumentsProvider.SNAPSHOT}/files")
            fail("a missing manifest opened")
        } catch (e: FileNotFoundException) {
            assertTrue("the error names no path", e.message?.contains("SignalBackups") != true)
        }
    }

    @Test
    fun anEmptyFolderListsNothing() {
        assertEquals(emptyList<SourceEntry>(), source(FixtureDocumentsProvider.Shape.EMPTY).list(""))
    }

    /**
     * The real Keystore: a sealed item reads back, a deleted one is absent, and a file that does not
     * open is unreadable, never absent.
     */
    @Test
    fun keystoreSealedItemsReadBackAndAnUnreadableOneIsNotAbsent() {
        val dir = File(context.cacheDir, "sealed-test").apply { deleteRecursively() }
        val store = SealedSecretStore(dir) { AndroidKeystoreKeys.forItem(it, "inkluse.test") }
        store.write(SecretItem.READ_KEY, "read".toByteArray())
        store.write(SecretItem.ARCHIVE_KEY_INTERIM, "archive".toByteArray())

        assertEquals("read", store.read(SecretItem.READ_KEY)?.decodeToString())
        assertEquals("archive", store.read(SecretItem.ARCHIVE_KEY_INTERIM)?.decodeToString())
        assertTrue("sealed, not plain", !File(dir, "read-key.sealed").readText(Charsets.ISO_8859_1).contains("read"))

        File(dir, "read-key.sealed").writeBytes(ByteArray(40) { 3 })
        assertThrows(SecretStoreException::class.java) { store.read(SecretItem.READ_KEY) }
        store.delete(SecretItem.ARCHIVE_KEY_INTERIM)
        assertNull(store.read(SecretItem.ARCHIVE_KEY_INTERIM))
        dir.deleteRecursively()
    }
}
