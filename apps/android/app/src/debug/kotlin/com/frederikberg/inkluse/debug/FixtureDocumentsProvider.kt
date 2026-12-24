package com.frederikberg.inkluse.debug

import android.content.Context
import android.database.Cursor
import android.database.MatrixCursor
import android.net.Uri
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import android.provider.DocumentsContract
import android.provider.DocumentsContract.Document
import android.provider.DocumentsContract.Root
import android.provider.DocumentsProvider
import java.io.File
import java.io.FileNotFoundException

/**
 * A document tree over a folder of invented files, standing in for the folder Signal writes its
 * backups into: the same queries and descriptors the app meets on a phone, with a shape the debug
 * server and the instrumented tests choose. Document ids are paths relative to the folder; the root
 * is [ROOT_ID].
 */
class FixtureDocumentsProvider : DocumentsProvider() {
    override fun onCreate(): Boolean = true

    private fun base(): File = folder(context!!)

    override fun queryRoots(projection: Array<out String>?): Cursor =
        MatrixCursor(projection ?: ROOT_COLUMNS).apply {
            newRow()
                .add(Root.COLUMN_ROOT_ID, ROOT_ID)
                .add(Root.COLUMN_DOCUMENT_ID, ROOT_ID)
                .add(Root.COLUMN_TITLE, "Invented Signal folder")
                .add(Root.COLUMN_FLAGS, Root.FLAG_SUPPORTS_IS_CHILD)
        }

    override fun queryDocument(
        documentId: String,
        projection: Array<out String>?,
    ): Cursor = MatrixCursor(projection ?: DOCUMENT_COLUMNS).apply { row(this, documentId, fileOf(documentId)) }

    override fun queryChildDocuments(
        parentDocumentId: String,
        projection: Array<out String>?,
        sortOrder: String?,
    ): Cursor {
        val parent = fileOf(parentDocumentId)
        return MatrixCursor(projection ?: DOCUMENT_COLUMNS).apply {
            parent.listFiles()?.sortedBy { it.name }?.forEach { child -> row(this, idOf(child), child) }
        }
    }

    override fun openDocument(
        documentId: String,
        mode: String,
        signal: CancellationSignal?,
    ): ParcelFileDescriptor {
        if (mode != "r") throw FileNotFoundException("read-only")
        val file = fileOf(documentId)
        if (!file.isFile) throw FileNotFoundException("not a file")
        return ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY)
    }

    override fun isChildDocument(
        parentDocumentId: String,
        documentId: String,
    ): Boolean = parentDocumentId == ROOT_ID || documentId.startsWith("$parentDocumentId/")

    private fun row(
        cursor: MatrixCursor,
        id: String,
        file: File,
    ) {
        if (!file.exists()) throw FileNotFoundException("no such document")
        cursor
            .newRow()
            .add(Document.COLUMN_DOCUMENT_ID, id)
            .add(Document.COLUMN_DISPLAY_NAME, if (id == ROOT_ID) "Invented Signal folder" else file.name)
            .add(Document.COLUMN_SIZE, if (file.isFile) file.length() else null)
            .add(
                Document.COLUMN_MIME_TYPE,
                if (file.isDirectory) Document.MIME_TYPE_DIR else "application/octet-stream",
            ).add(Document.COLUMN_FLAGS, 0)
            .add(Document.COLUMN_LAST_MODIFIED, file.lastModified())
    }

    private fun fileOf(id: String): File {
        val base = base()
        if (id == ROOT_ID) return base
        val file = File(base, id).canonicalFile
        if (!file.path.startsWith(
                base.canonicalPath + File.separator,
            )
        ) {
            throw FileNotFoundException("outside the folder")
        }
        return file
    }

    private fun idOf(file: File): String = file.canonicalFile.relativeTo(base().canonicalFile).path

    /** The shapes a Signal backup folder can be in, as far as reading it is concerned. */
    enum class Shape {
        /** Nothing written by Signal yet. */
        EMPTY,

        /** A snapshot without its manifest: Signal is still writing. */
        WRITING,

        /** A snapshot with its manifest and one attachment. */
        COMPLETE,
    }

    companion object {
        const val AUTHORITY_SUFFIX = ".fixturedocuments"
        const val ROOT_ID = "root"
        const val SNAPSHOT = "signal-backup-2026-12-22-03-30-00"

        private val ROOT_COLUMNS =
            arrayOf(Root.COLUMN_ROOT_ID, Root.COLUMN_DOCUMENT_ID, Root.COLUMN_TITLE, Root.COLUMN_FLAGS)
        private val DOCUMENT_COLUMNS =
            arrayOf(
                Document.COLUMN_DOCUMENT_ID,
                Document.COLUMN_DISPLAY_NAME,
                Document.COLUMN_SIZE,
                Document.COLUMN_MIME_TYPE,
                Document.COLUMN_FLAGS,
                Document.COLUMN_LAST_MODIFIED,
            )

        fun folder(context: Context) = File(context.filesDir, "fixture-signal-folder")

        fun treeUri(context: Context): Uri =
            DocumentsContract.buildTreeDocumentUri(
                context.packageName + AUTHORITY_SUFFIX,
                ROOT_ID,
            )

        /** Writes the folder in [shape]; every byte is invented. */
        fun write(
            context: Context,
            shape: Shape,
        ) {
            val base = folder(context)
            base.deleteRecursively()
            base.mkdirs()
            if (shape == Shape.EMPTY) return
            val backups = File(base, "SignalBackups").apply { mkdirs() }
            val snapshot = File(backups, SNAPSHOT).apply { mkdirs() }
            File(snapshot, "main").writeBytes(ByteArray(4096) { (it % 251).toByte() })
            File(snapshot, "metadata").writeBytes(ByteArray(64) { 1 })
            if (shape == Shape.COMPLETE) {
                val name = "ab" + "0".repeat(62)
                File(backups, "files/ab").mkdirs()
                File(backups, "files/ab/$name").writeBytes(ByteArray(2048) { 7 })
                File(snapshot, "files").writeText(name)
            }
        }
    }
}
