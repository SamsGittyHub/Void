package app.void

import android.app.Application
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import java.io.File
import java.util.concurrent.Executors
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Where launch has got to. */
sealed class LaunchPhase {
    data object Opening : LaunchPhase()
    class Ready(val state: AppState) : LaunchPhase()
    class Failed(val message: String) : LaunchPhase()
}

/**
 * Owns the engine for the life of the process.
 *
 * It used to live in `MainActivity`, created in a `remember` and closed in
 * `onDestroy` — so rotating the screen destroyed the engine and, before
 * persistence, generated a new identity every time. Here it survives any
 * number of activities.
 *
 * The Kotlin mirror of iOS's `AppStateBox`: it opens the engine, and opens it
 * again after the duress PIN (empty) or a restored recovery file (D-047).
 */
class VoidApplication : Application() {
    /** Main-thread scope for the app's lifetime; engine work hops to [engineDispatcher]. */
    val appScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    /** The one thread every engine call runs on. */
    val engineDispatcher = Executors.newSingleThreadExecutor { runnable ->
        Thread(runnable, "void-core").apply { isDaemon = true }
    }.asCoroutineDispatcher()

    /** The Tor client, kept across every engine this process opens (see [TorBox]). */
    val torBox = TorBox()

    lateinit var prefs: VoidPrefs
        private set

    var phase by mutableStateOf<LaunchPhase>(LaunchPhase.Opening)
        private set

    override fun onCreate() {
        super.onCreate()
        // Load the native library now, so a failure shows at launch rather
        // than on the first screen that touches the core.
        VoidCore.recordSize()
        prefs = VoidPrefs(this)
        Notifier.install(this)
        open(lockAtLaunch = true)
    }

    private fun dataDir() = File(noBackupFilesDir, "data")

    /**
     * Release this device's key and open its engine, off the main thread:
     * opening derives and checks keys, and the Keystore call can take a moment.
     */
    private fun open(lockAtLaunch: Boolean = false) {
        phase = LaunchPhase.Opening
        appScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    val opened = KeyVault.openOrCreate(this@VoidApplication)
                    // noBackupFilesDir: app-private and never in a backup (FR-STOR-05).
                    val engine = Engine.open(dataDir(), opened.kek, opened.backing, System.currentTimeMillis())
                    Triple(engine, opened.backing, engine.fingerprintWords)
                }
            }
            phase = result.fold(
                onSuccess = { (engine, backing, words) -> LaunchPhase.Ready(makeState(engine, backing, words, lockAtLaunch)) },
                onFailure = { error ->
                    LaunchPhase.Failed(
                        if (error is VoidException && error.status == VoidStatus.LOCKED) {
                            // Never papered over by making a new identity: that
                            // would silently replace the user's, and every
                            // contact would see a stranger.
                            "This phone's key no longer opens Void's data. Nothing has been changed or replaced."
                        } else {
                            "Void couldn't open its data on this phone."
                        },
                    )
                },
            )
        }
    }

    private fun makeState(engine: Engine, backing: VaultBacking, words: String, lockAtLaunch: Boolean): AppState {
        val state = AppState(
            context = this,
            engine = engine,
            backing = backing,
            fingerprintWords = words,
            scope = appScope,
            engineDispatcher = engineDispatcher,
            torBox = torBox,
            prefs = prefs,
            lockAtLaunch = lockAtLaunch,
        )
        // The duress PIN starts Void again, empty (D-017).
        state.onDuress = { open() }
        state.onRestore = { archive, passphrase -> restore(archive, passphrase) }
        return state
    }

    /**
     * Replace this phone's fresh Void with one restored from a recovery file
     * (D-047). Returns why it failed, or null. A wrong passphrase leaves the
     * fresh Void as it was, and it opens again.
     *
     * The fresh Void's engine is stopped first, not freed: a circuit it was
     * still opening may yet return into it, and it writes nothing once it has
     * stopped ticking.
     */
    suspend fun restore(archive: ByteArray, passphrase: String): String? {
        val current = (phase as? LaunchPhase.Ready)?.state ?: return "Void isn't ready yet."
        current.shutDown()
        phase = LaunchPhase.Opening
        val result = withContext(Dispatchers.IO) {
            runCatching {
                val opened = KeyVault.openOrCreate(this@VoidApplication)
                val engine = Engine.restore(
                    dataDir(), opened.kek, opened.backing, archive, passphrase, System.currentTimeMillis(),
                )
                Triple(engine, opened.backing, engine.fingerprintWords)
            }
        }
        return result.fold(
            onSuccess = { (engine, backing, words) ->
                phase = LaunchPhase.Ready(makeState(engine, backing, words, lockAtLaunch = false))
                null
            },
            onFailure = { error ->
                open()
                when {
                    error is VoidException && error.status == VoidStatus.FAILED ->
                        "This Void has already been used, so it can't be replaced by a restored one."
                    error is VoidException -> error.message
                    else -> "Void couldn't restore that file."
                }
            },
        )
    }
}
