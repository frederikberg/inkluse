package com.frederikberg.inkluse.platform

import android.content.ContentResolver
import android.net.Uri
import android.provider.DocumentsContract
import android.provider.DocumentsContract.Document
import com.frederikberg.inkluse.kit.engine.FolderAccessWithdrawn
import com.frederikberg.inkluse.kit.engine.Source
import com.frederikberg.inkluse.kit.engine.SourceEntry
import java.io.FileNotFoundException

/**
 * Signal's backup folder as the document tree the person picked: listed by document queries, files
 * handed over as detached read-only descriptors the import library reads and seeks through and then
 * closes. Paths are relative to the picked folder. Errors name what failed, never a path or a name
 * from the phone. A refusal while the persisted permission to the tree is gone is
 * [FolderAccessWithdrawn], told apart from a file the phone refuses for now.
 */
class DocumentTreeSource(
    private val resolver: ContentResolver,
    private val tree: Uri,
) : Source {
    private val ids = HashMap<String, Child>()

    private class Child(
        val documentId: String,
        val isDir: Boolean,
    )

    override fun list(dir: String): List<SourceEntry> = withdrawnAsSuch { listed(dir) }

    override fun open(path: String): Int = withdrawnAsSuch { opened(path) }

    private fun <T> withdrawnAsSuch(block: () -> T): T =
        try {
            block()
        } catch (e: SecurityException) {
            val held = resolver.persistedUriPermissions.any { it.uri == tree && it.isReadPermission }
            if (held || e is FolderAccessWithdrawn) throw e
            throw FolderAccessWithdrawn()
        }

    private fun listed(dir: String): List<SourceEntry> {
        val parent = resolve(dir)
        if (!parent.isDir) throw FileNotFoundException("not a folder")
        val children = DocumentsContract.buildChildDocumentsUriUsingTree(tree, parent.documentId)
        val entries = mutableListOf<SourceEntry>()
        val cursor =
            resolver.query(
                children,
                arrayOf(
                    Document.COLUMN_DOCUMENT_ID,
                    Document.COLUMN_DISPLAY_NAME,
                    Document.COLUMN_SIZE,
                    Document.COLUMN_MIME_TYPE,
                ),
                null,
                null,
                null,
            ) ?: throw FileNotFoundException("folder cannot be listed")
        cursor.use {
            while (it.moveToNext()) {
                val id = it.getString(0)
                val name = it.getString(1) ?: continue
                val isDir = it.getString(3) == Document.MIME_TYPE_DIR
                val size = if (it.isNull(2)) 0 else it.getLong(2)
                synchronized(ids) { ids[join(dir, name)] = Child(id, isDir) }
                entries += SourceEntry(name, size, isDir)
            }
        }
        return entries
    }

    private fun opened(path: String): Int {
        val child = resolve(path)
        if (child.isDir) throw FileNotFoundException("a folder, not a file")
        val document = DocumentsContract.buildDocumentUriUsingTree(tree, child.documentId)
        val descriptor =
            resolver.openFileDescriptor(document, "r") ?: throw FileNotFoundException("file cannot be opened")
        return descriptor.detachFd()
    }

    /** The document behind [path], looked up segment by segment through listings already made or made now. */
    private fun resolve(path: String): Child {
        val clean = path.trim('/')
        if (clean.isEmpty()) return Child(DocumentsContract.getTreeDocumentId(tree), isDir = true)
        synchronized(ids) { ids[clean] }?.let { return it }
        val parent = clean.substringBeforeLast('/', missingDelimiterValue = "")
        listed(parent)
        return synchronized(ids) { ids[clean] } ?: throw FileNotFoundException("no such entry")
    }

    private fun join(
        dir: String,
        name: String,
    ) = dir.trim('/').let { if (it.isEmpty()) name else "$it/$name" }

    companion object {
        /** The source for a stored tree address; null when it is not one. */
        fun of(
            resolver: ContentResolver,
            tree: String,
        ): Source? {
            val uri = runCatching { Uri.parse(tree) }.getOrNull() ?: return null
            if (!DocumentsContract.isTreeUri(uri)) return null
            return DocumentTreeSource(resolver, uri)
        }
    }
}
