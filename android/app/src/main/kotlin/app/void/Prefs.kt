package app.void

import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue

/**
 * Light, dark, or whatever the system is set to: the user's choice. Only a
 * display preference — nothing about the user's contacts or messages.
 */
enum class Appearance(val key: String, val label: String) {
    SYSTEM("system", "System"),
    LIGHT("light", "Light"),
    DARK("dark", "Dark"),
}

/** What a notification says, least revealing first (FR-NOTIF-06). */
enum class NotificationContent(val key: String, val label: String) {
    GENERIC("generic", "Only that something arrived"),
    SENDER_NAME("senderName", "Who it's from"),
    PREVIEW("preview", "Who it's from, and the message"),
}

/** When Void locks again after the user leaves it (D-047). */
enum class RelockAfter(val seconds: Int, val label: String) {
    IMMEDIATELY(0, "Immediately"),
    ONE_MINUTE(60, "After 1 minute"),
    FIVE_MINUTES(300, "After 5 minutes"),
    FIFTEEN_MINUTES(900, "After 15 minutes"),
    ONE_HOUR(3600, "After 1 hour"),

    /** Only when Void starts. */
    LAUNCH_ONLY(-1, "Only when Void starts");

    /** Whether leaving Void for [awaySeconds] locks it. */
    fun locks(awaySeconds: Double): Boolean = this != LAUNCH_ONLY && awaySeconds >= seconds

    companion object {
        val DEFAULT = FIVE_MINUTES

        fun from(seconds: Int): RelockAfter = entries.firstOrNull { it.seconds == seconds } ?: DEFAULT
    }
}

/**
 * The few settings that live outside the engine's encrypted database, the
 * Kotlin counterpart of the iOS app's `UserDefaults` keys: how Void looks,
 * what a notification says, and when it locks again. None of them says
 * anything about who the user talks to. Kept in the app's private storage,
 * which is excluded from every backup (FR-STOR-05).
 */
class VoidPrefs(context: Context) {
    private val prefs = context.getSharedPreferences("void-settings", Context.MODE_PRIVATE)

    var appearance by mutableStateOf(
        Appearance.entries.firstOrNull { it.key == prefs.getString(APPEARANCE, null) } ?: Appearance.SYSTEM,
    )
        private set

    var notificationContent by mutableStateOf(
        NotificationContent.entries.firstOrNull { it.key == prefs.getString(NOTIFICATION_CONTENT, null) }
            ?: NotificationContent.GENERIC,
    )
        private set

    var relockAfter by mutableStateOf(
        if (prefs.contains(RELOCK_AFTER)) RelockAfter.from(prefs.getInt(RELOCK_AFTER, 0)) else RelockAfter.DEFAULT,
    )
        private set

    /** D-052: keep running in the background, for messages and calls with the phone locked. */
    var stayConnected by mutableStateOf(prefs.getBoolean(STAY_CONNECTED, true))
        private set

    fun updateStayConnected(value: Boolean) {
        stayConnected = value
        prefs.edit().putBoolean(STAY_CONNECTED, value).apply()
    }

    /** Whether Void has asked for permission to notify, so it asks only once. */
    var askedForNotifications: Boolean
        get() = prefs.getBoolean(ASKED_NOTIFICATIONS, false)
        set(value) = prefs.edit().putBoolean(ASKED_NOTIFICATIONS, value).apply()

    fun updateAppearance(value: Appearance) {
        appearance = value
        prefs.edit().putString(APPEARANCE, value.key).apply()
    }

    fun updateNotificationContent(value: NotificationContent) {
        notificationContent = value
        prefs.edit().putString(NOTIFICATION_CONTENT, value.key).apply()
    }

    fun updateRelockAfter(value: RelockAfter) {
        relockAfter = value
        prefs.edit().putInt(RELOCK_AFTER, value.seconds).apply()
    }

    /** After the duress PIN (D-017): nothing left that says how Void was set up. */
    fun clearAfterDuress() {
        prefs.edit().remove(RELOCK_AFTER).apply()
        relockAfter = RelockAfter.DEFAULT
    }

    private companion object {
        const val APPEARANCE = "appearance"
        const val NOTIFICATION_CONTENT = "notificationContent"
        const val RELOCK_AFTER = "relockAfter"
        const val ASKED_NOTIFICATIONS = "askedForNotifications"
        const val STAY_CONNECTED = "stayConnected"
    }
}
