package space.aureka.graviton.spike

import android.app.Activity
import android.content.Intent
import android.net.Uri
import androidx.activity.result.ActivityResult
import androidx.work.Constraints
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.workDataOf
import app.tauri.annotation.ActivityCallback
import app.tauri.annotation.Command
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import space.aureka.graviton.probe.restoreHashes
import java.io.File
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

@TauriPlugin
class GravitonPlugin(private val activity: Activity) : Plugin(activity) {
    private val dir get() = File(activity.filesDir, "backup").apply { mkdirs() }

    private fun Invoke.reply(text: String) = resolve(JSObject().put("value", text))

    @Command
    fun pickFolder(invoke: Invoke) {
        startActivityForResult(invoke, Intent(Intent.ACTION_OPEN_DOCUMENT_TREE), "folderPicked")
    }

    @ActivityCallback
    fun folderPicked(invoke: Invoke, result: ActivityResult) {
        val uri: Uri = result.data?.data ?: return invoke.reject("no folder picked")
        // Keeps the grant across process restarts and reboots.
        activity.contentResolver.takePersistableUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION)
        File(dir, "tree.txt").writeText(uri.toString())
        invoke.reply("Picked $uri")
    }

    @Command
    fun startBackup(invoke: Invoke) {
        val work = WorkManager.getInstance(activity)
        // "key@ip:port" of a node started with `probe serve`, optional
        val node = File(dir, "node.txt").takeIf { it.exists() }?.readText()?.trim()
        val data = workDataOf("node" to node)
        work.enqueueUniqueWork(
            "backup-now", ExistingWorkPolicy.REPLACE,
            OneTimeWorkRequestBuilder<BackupWorker>().setInputData(data).build(),
        )
        val wifi = Constraints.Builder().setRequiredNetworkType(NetworkType.UNMETERED).build()
        work.enqueueUniquePeriodicWork(
            "backup-periodic", ExistingPeriodicWorkPolicy.UPDATE,
            PeriodicWorkRequestBuilder<BackupWorker>(1, TimeUnit.HOURS)
                .setInitialDelay(1, TimeUnit.HOURS)
                .setConstraints(wifi).setInputData(data).build(),
        )
        invoke.reply("Backup scheduled: once now, then hourly on Wi-Fi.")
    }

    @Command
    fun verify(invoke: Invoke) = background(invoke) {
        val restored = restoreHashes(dir.path)
        val tree = File(dir, "tree.txt").readText()
        val expected = TreeProvider(activity, Uri.parse(tree)).files()
        val missing = expected.map { it.path }.toSet() - restored.keys
        check(missing.isEmpty()) { "missing after restore: $missing" }
        "${restored.size} files restored, none of the ${expected.size} source files missing"
    }

    @Command
    fun log(invoke: Invoke) = invoke.reply(BackupWorker.readLog(activity))

    private fun background(invoke: Invoke, f: () -> String) {
        thread { runCatching(f).fold({ invoke.reply(it) }, { invoke.reject(it.toString()) }) }
    }
}
