package space.aureka.graviton.spike

import android.os.Bundle

class MainActivity : TauriActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        created = true
        super.onCreate(savedInstanceState)
    }

    companion object {
        /** Stays false in a process that WorkManager started without UI. */
        @Volatile var created = false
    }
}
