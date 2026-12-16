package app.void

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.media.AudioAttributes
import android.media.AudioManager
import android.media.Ringtone
import android.media.RingtoneManager
import android.os.VibrationEffect
import android.os.Vibrator
import androidx.core.content.ContextCompat
import app.voidmessenger.R

/**
 * Telling the user something arrived when they are not looking at it: a
 * message, a call, a call they missed — the Kotlin mirror of
 * `ios/Void/Notifications.swift`.
 *
 * ## Local, and what that means
 *
 * Every notification here is made on this phone, by Void, from something it
 * has already received and decrypted. None goes through Google: there is no
 * push server, and no token anyone holds. The cost is when they can arrive:
 * only while Void is running — open, or in the background until Android stops
 * it. A message sent while Void isn't running shows up when it is next opened.
 * The settings screen says so.
 *
 * ## What one says
 *
 * A notification can be read on the lock screen by anyone holding the phone,
 * so what it says is the user's choice (FR-NOTIF-06), least revealing first,
 * and by default only that something arrived. Which conversation it is about
 * is attached only when the notification already names who it is from.
 */
object Notifier {
    const val EXTRA_CONVERSATION = "app.void.conversation"

    private const val MESSAGES = "void-messages"
    private const val CALLS = "void-incoming-calls"

    /** CallService's ongoing notification is 1. */
    private const val CALL_NOTIFICATION = 2
    private var nextId = 100

    fun install(context: Context) {
        val manager = context.getSystemService(NotificationManager::class.java) ?: return
        manager.createNotificationChannel(
            NotificationChannel(MESSAGES, "Messages", NotificationManager.IMPORTANCE_HIGH).apply {
                description = "A message arrived while Void was running but not on screen."
                lockscreenVisibility = Notification.VISIBILITY_PRIVATE
            },
        )
        manager.createNotificationChannel(
            NotificationChannel(CALLS, "Incoming calls", NotificationManager.IMPORTANCE_HIGH).apply {
                description = "Someone is calling, or called while you were away."
                lockscreenVisibility = Notification.VISIBILITY_PRIVATE
            },
        )
    }

    /** Whether Android lets Void show notifications at all. */
    fun isAllowed(context: Context): Boolean {
        val granted = ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) ==
            PackageManager.PERMISSION_GRANTED || android.os.Build.VERSION.SDK_INT < 33
        val manager = context.getSystemService(NotificationManager::class.java)
        return granted && manager?.areNotificationsEnabled() == true
    }

    fun message(context: Context, content: NotificationContent, from: String, conversation: String, text: String) {
        val (title, body) = when (content) {
            NotificationContent.GENERIC -> null to "Message received"
            NotificationContent.SENDER_NAME -> from to "New message"
            NotificationContent.PREVIEW -> from to (if (text.isEmpty()) "Sent you something" else text.take(140))
        }
        post(context, MESSAGES, content, title, body, conversation, nextId++)
    }

    fun incomingCall(context: Context, content: NotificationContent, from: String, conversation: String, video: Boolean) {
        val kind = if (video) "video call" else "call"
        val title = if (content == NotificationContent.GENERIC) null else from
        post(context, CALLS, content, title, "Incoming Void $kind", conversation, CALL_NOTIFICATION)
    }

    fun missedCall(context: Context, content: NotificationContent, from: String, conversation: String) {
        val title = if (content == NotificationContent.GENERIC) null else from
        post(context, CALLS, content, title, "Missed call", conversation, nextId++)
    }

    /** The call was answered, declined, or ended: its notification goes. */
    fun clearCall(context: Context) {
        context.getSystemService(NotificationManager::class.java)?.cancel(CALL_NOTIFICATION)
    }

    /** Everything Void has shown — after the duress PIN, nothing may stay on the lock screen. */
    fun clearAll(context: Context) {
        context.getSystemService(NotificationManager::class.java)?.cancelAll()
    }

    private fun post(
        context: Context,
        channel: String,
        content: NotificationContent,
        title: String?,
        body: String,
        conversation: String,
        id: Int,
    ) {
        if (!isAllowed(context)) return
        val intent = Intent(context, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP)
        if (content != NotificationContent.GENERIC) intent.putExtra(EXTRA_CONVERSATION, conversation)
        val open = PendingIntent.getActivity(
            context,
            id,
            intent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val builder = Notification.Builder(context, channel)
            .setSmallIcon(R.drawable.ic_stat_void)
            .setContentText(body)
            .setContentIntent(open)
            .setAutoCancel(true)
            .setCategory(if (channel == CALLS) Notification.CATEGORY_CALL else Notification.CATEGORY_MESSAGE)
            // On a locked screen whose owner hides sensitive content, only "Void".
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            .setPublicVersion(
                Notification.Builder(context, channel)
                    .setSmallIcon(R.drawable.ic_stat_void)
                    .setContentText(if (channel == CALLS) "Void call" else "Message received")
                    .build(),
            )
        if (title != null) builder.setContentTitle(title)
        runCatching { context.getSystemService(NotificationManager::class.java)?.notify(id, builder.build()) }
    }
}

/**
 * The ring and buzz of an incoming call while Void is open, until it is
 * answered, declined, or gone. Quiet when the phone is set to silent, as a
 * ringtone is; the buzz still comes on vibrate.
 */
class Ringer(private val context: Context) {
    private var tone: Ringtone? = null
    private var buzzing = false

    fun start() {
        if (tone != null || buzzing) return
        val audio = context.getSystemService(AudioManager::class.java)
        val mode = audio?.ringerMode ?: AudioManager.RINGER_MODE_NORMAL
        if (mode == AudioManager.RINGER_MODE_NORMAL) {
            tone = runCatching {
                RingtoneManager.getRingtone(context, RingtoneManager.getDefaultUri(RingtoneManager.TYPE_RINGTONE))
            }.getOrNull()?.apply {
                audioAttributes = AudioAttributes.Builder()
                    .setUsage(AudioAttributes.USAGE_NOTIFICATION_RINGTONE)
                    .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                    .build()
                isLooping = true
                runCatching { play() }
            }
        }
        if (mode != AudioManager.RINGER_MODE_SILENT) {
            val vibrator = context.getSystemService(Vibrator::class.java)
            if (vibrator?.hasVibrator() == true) {
                runCatching {
                    vibrator.vibrate(VibrationEffect.createWaveform(longArrayOf(0, 700, 1800), 1))
                    buzzing = true
                }
            }
        }
    }

    fun stop() {
        tone?.let { runCatching { it.stop() } }
        tone = null
        if (buzzing) {
            runCatching { context.getSystemService(Vibrator::class.java)?.cancel() }
            buzzing = false
        }
    }
}
