package app.void

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/**
 * Decline, from the incoming-call notification: hangs up without opening
 * Void, as Decline on a phone call does.
 */
class CallActionReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != ACTION_DECLINE) return
        val app = context.applicationContext as? VoidApplication ?: return
        Notifier.clearCall(context)
        (app.phase as? LaunchPhase.Ready)?.state?.declineIncoming()
    }

    companion object {
        const val ACTION_DECLINE = "app.void.DECLINE"
    }
}
