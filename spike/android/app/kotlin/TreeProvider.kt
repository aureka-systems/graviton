package space.aureka.graviton.spike

import android.content.Context
import android.net.Uri
import android.provider.DocumentsContract
import android.provider.DocumentsContract.Document
import space.aureka.graviton.probe.FileProvider
import space.aureka.graviton.probe.SourceFile

/** Lists a folder picked by the user and opens its files for the Rust core. */
class TreeProvider(context: Context, private val tree: Uri) : FileProvider {
    private val resolver = context.contentResolver
    private val ids = mutableMapOf<String, String>()

    override fun files(): List<SourceFile> {
        val out = mutableListOf<SourceFile>()
        walk(DocumentsContract.getTreeDocumentId(tree), "", out)
        return out
    }

    private fun walk(parent: String, prefix: String, out: MutableList<SourceFile>) {
        val children = DocumentsContract.buildChildDocumentsUriUsingTree(tree, parent)
        val columns = arrayOf(
            Document.COLUMN_DOCUMENT_ID, Document.COLUMN_DISPLAY_NAME, Document.COLUMN_MIME_TYPE,
            Document.COLUMN_SIZE, Document.COLUMN_LAST_MODIFIED,
        )
        val folders = mutableListOf<Pair<String, String>>()
        resolver.query(children, columns, null, null, null)?.use { c ->
            while (c.moveToNext()) {
                val path = prefix + c.getString(1)
                if (c.getString(2) == Document.MIME_TYPE_DIR) {
                    folders += c.getString(0) to "$path/"
                } else {
                    ids[path] = c.getString(0)
                    out += SourceFile(path, c.getLong(3).toULong(), c.getLong(4))
                }
            }
        }
        folders.forEach { (id, path) -> walk(id, path, out) }
    }

    override fun open(path: String): Int = runCatching {
        val uri = DocumentsContract.buildDocumentUriUsingTree(tree, ids.getValue(path))
        resolver.openFileDescriptor(uri, "r")!!.detachFd()
    }.getOrDefault(-1)
}
