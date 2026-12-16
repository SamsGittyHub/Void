package app.void

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import app.voidmessenger.R

/**
 * Keeps Void running, and connected, while it is not on screen (D-052): so a
 * message is notified and a call rings when the phone is locked.
 *
 * Android has no equivalent of the relay waking an iPhone through Apple that
 * Void would use — Google's push service is the only one, and Void does not
 * use it — so Void stays running instead, as a foreground service, which
 * Android lets an app do only while it shows a notification. That
 * notification is kept as quiet as Android allows and says nothing about
 * anyone. A partial wake lock keeps the engine's once-a-second schedule going
 * with the screen off.
 *
 * If Android stops Void anyway, it starts this service again when it can,
 * which opens Void's data and reconnects: nothing needs the user.
 *
 * The cost is battery, which the settings screen says, with a switch.
 */
class StayConnectedService : Service() {
    private var wakeLock: PowerManager.WakeLock? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val app = application as VoidApplication
        if (!app.prefs.stayConnected) {
            stopSelf()
            return START_NOT_STICKY
        }
        val manager = getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(
            NotificationChannel(CHANNEL, "Staying connected", NotificationManager.IMPORTANCE_MIN).apply {
                description = "Shown while Void runs in the background, so messages and calls reach you."
                setShowBadge(false)
                lockscreenVisibility = Notification.VISIBILITY_SECRET
            },
        )
        val open = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE,
        )
        val notification = Notification.Builder(this, CHANNEL)
            .setContentTitle("Void is connected")
            .setContentText("Ready for messages and calls")
            .setSmallIcon(R.drawable.ic_stat_void)
            .setContentIntent(open)
            .setOngoing(true)
            .setVisibility(Notification.VISIBILITY_SECRET)
            .build()
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
        if (wakeLock == null) {
            wakeLock = getSystemService(PowerManager::class.java)
                ?.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "void:connected")
                ?.apply {
                    setReferenceCounted(false)
                    acquire()
                }
        }
        return START_STICKY
    }

    override fun onDestroy() {
        wakeLock?.let { if (it.isHeld) it.release() }
        wakeLock = null
        super.onDestroy()
    }

    companion object {
        private const val CHANNEL = "void-connected"

        /** CallService's is 1, the incoming call's 2. */
        private const val NOTIFICATION_ID = 3

        /** Start it, from the foreground: Android refuses a start from the background. */
        fun start(context: Context) {
            runCatching { context.startForegroundService(Intent(context, StayConnectedService::class.java)) }
        }

        fun stop(context: Context) {
            context.stopService(Intent(context, StayConnectedService::class.java))
        }

        /** Whether Android may still stop Void to save battery. */
        fun batteryRestricted(context: Context): Boolean {
            val power = context.getSystemService(PowerManager::class.java) ?: return false
            return !power.isIgnoringBatteryOptimizations(context.packageName)
        }
    }
}
