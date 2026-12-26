package space.aureka.graviton.spike

import android.content.Context
import android.net.Uri
import android.os.Process
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Log
import androidx.work.Worker
import androidx.work.WorkerParameters
import space.aureka.graviton.probe.backupProvider
import space.aureka.graviton.probe.remoteNode
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Runs a backup without any activity or web view. The process may have been
 * started by WorkManager only for this job.
 */
class BackupWorker(context: Context, params: WorkerParameters) : Worker(context, params) {
    override fun doWork(): Result {
        val dir = File(applicationContext.filesDir, "backup").apply { mkdirs() }
        note(applicationContext, "worker start, pid ${Process.myPid()}, UI created: ${MainActivity.created}")
        note(applicationContext, "keystore: " + attempt { keystoreRoundtrip() })
        val tree = File(dir, "tree.txt").takeIf { it.exists() }?.readText()
        val ok = if (tree == null) {
            note(applicationContext, "no folder picked"); true
        } else {
            val result = runCatching {
                backupProvider(dir.path, TreeProvider(applicationContext, Uri.parse(tree)))
            }
            note(applicationContext, "backup: " + result.getOrElse { "FAILED $it" })
            result.isSuccess
        }
        inputData.getString("node")?.let { node ->
            note(applicationContext, "node: " + attempt {
                remoteNode(node.substringBefore('@'), node.substringAfter('@'), 4u)
            })
        }
        note(applicationContext, "worker end")
        return if (ok) Result.success() else Result.retry()
    }

    private fun attempt(f: () -> String) = runCatching(f).getOrElse { "FAILED $it" }

    /** Wraps a 32-byte secret with a non-exportable Android Keystore key. */
    private fun keystoreRoundtrip(): String {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val alias = "graviton-spike"
        val key = store.getKey(alias, null) as SecretKey? ?: KeyGenerator
            .getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
            .apply {
                init(
                    KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                        .setKeySize(256)
                        .build()
                )
            }.generateKey()
        val secret = ByteArray(32) { it.toByte() }
        val seal = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key) }
        val sealed = seal.doFinal(secret)
        val open = Cipher.getInstance("AES/GCM/NoPadding")
            .apply { init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, seal.iv)) }
        check(open.doFinal(sealed).contentEquals(secret))
        return "secret wrapped and opened, key exportable: ${key.encoded != null}"
    }

    companion object {
        private fun logFile(context: Context) = File(context.filesDir, "worker.log")

        fun note(context: Context, line: String) {
            Log.i("GravitonSpike", line)
            logFile(context).appendText("${java.time.LocalTime.now().withNano(0)} $line\n")
        }

        fun readLog(context: Context) = logFile(context).takeIf { it.exists() }?.readText() ?: "empty"
    }
}
