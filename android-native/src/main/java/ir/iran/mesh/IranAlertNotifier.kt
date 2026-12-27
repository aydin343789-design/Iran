package ir.iran.mesh

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.media.AudioAttributes
import android.media.RingtoneManager
import android.os.Build
import android.os.PowerManager
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import java.util.concurrent.ConcurrentHashMap

/**
 * Native Android high-priority notification engine for offline mesh arrivals
 * and long-range official announcements.
 * Supports wake-screen WakeLock, route badges (BLE / Wi-Fi Direct / DTN /
 * Multi-Hop / MQTT / Nostr), vibration patterns, and event deduplication.
 */
object IranAlertNotifier {
    const val CHANNEL_DIRECT = "iran_direct_messages"
    const val CHANNEL_OFFLINE_MESH = "iran_offline_mesh_alerts"
    const val CHANNEL_LONG_RANGE = "iran_long_range_broadcast"

    const val EXTRA_CHAT_ID = "iran_chat_id"
    const val EXTRA_ROUTE = "iran_route"
    const val EXTRA_PRIORITY = "iran_priority"
    const val ACTION_OPEN_CHAT = "ir.iran.mesh.OPEN_CHAT"
    const val ACTION_DISMISS_ALERT = "ir.iran.mesh.DISMISS_ALERT"

    private const val MAX_SEEN_IDS = 500
    private val seenEventIds = ConcurrentHashMap<String, Long>()

    fun ensureChannels(context: Context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val nm = context.getSystemService(NotificationManager::class.java) ?: return

        val soundUri = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_NOTIFICATION)
        val audioAttrs = AudioAttributes.Builder()
            .setUsage(AudioAttributes.USAGE_NOTIFICATION_COMMUNICATION_INSTANT)
            .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
            .build()

        val directChannel = NotificationChannel(
            CHANNEL_DIRECT,
            "پیام‌های مستقیم ایران",
            NotificationManager.IMPORTANCE_HIGH
        ).apply {
            description = "اعلان دریافت پیام رمزنگاری‌شده از مخاطبین و گروه‌ها"
            enableVibration(true)
            vibrationPattern = longArrayOf(0, 120, 60, 120)
            setSound(soundUri, audioAttrs)
            lockscreenVisibility = NotificationCompat.VISIBILITY_PRIVATE
        }

        val meshChannel = NotificationChannel(
            CHANNEL_OFFLINE_MESH,
            "دریافت آفلاین شبکه مش",
            NotificationManager.IMPORTANCE_HIGH
        ).apply {
            description = "اعلان پیام‌های تحویل‌شده از طریق BLE، Wi-Fi Direct یا DTN"
            enableVibration(true)
            vibrationPattern = longArrayOf(0, 180, 90, 180, 90, 180)
            setSound(soundUri, audioAttrs)
            lockscreenVisibility = NotificationCompat.VISIBILITY_PRIVATE
        }

        val longRangeChannel = NotificationChannel(
            CHANNEL_LONG_RANGE,
            "اعلان‌های اضطراری و دوربرد ایران",
            NotificationManager.IMPORTANCE_HIGH
        ).apply {
            description = "هشدارها و اطلاعیه‌های رسمی دوربرد دریافت‌شده از رله‌ها و شبکه مش"
            enableVibration(true)
            vibrationPattern = longArrayOf(0, 300, 120, 300, 120, 450)
            enableLights(true)
            setSound(RingtoneManager.getDefaultUri(RingtoneManager.TYPE_NOTIFICATION), audioAttrs)
            setBypassDnd(true)
            lockscreenVisibility = NotificationCompat.VISIBILITY_PUBLIC
        }

        nm.createNotificationChannel(directChannel)
        nm.createNotificationChannel(meshChannel)
        nm.createNotificationChannel(longRangeChannel)
    }

    fun isPermissionGranted(context: Context): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return true
        return ContextCompat.checkSelfPermission(
            context,
            android.Manifest.permission.POST_NOTIFICATIONS
        ) == PackageManager.PERMISSION_GRANTED
    }

    fun showIncomingAlert(
        context: Context,
        title: String,
        body: String,
        chatId: String?,
        route: String = "mesh",
        priority: String = "normal",
        eventId: String? = null
    ): Boolean {
        ensureChannels(context)
        if (!isPermissionGranted(context)) return false
        if (!eventId.isNullOrBlank() && !claimEvent(eventId)) return false

        val isHigh = priority == "high" || priority == "urgent"
        val isMesh = route == "ble-gatt" || route == "wifi-direct" || route == "dtn" || route == "mesh"
        val channelId = when {
            isHigh -> CHANNEL_LONG_RANGE
            isMesh -> CHANNEL_OFFLINE_MESH
            else -> CHANNEL_DIRECT
        }

        val routeBadge = when (route) {
            "ble-gatt" -> "BLE آفلاین"
            "wifi-direct" -> "Wi-Fi Direct"
            "dtn" -> "DTN ذخیره و ارسال"
            "multi-hop" -> "چندمرحله‌ای مش"
            "mqtt" -> "رله MQTT"
            "nostr" -> "رله Nostr"
            "worker" -> "ورکر"
            else -> "شبکه مش"
        }

        val notifId = ((chatId ?: eventId ?: title).hashCode() and 0x7fffffff).coerceAtLeast(10_000)

        val launchIntent = context.packageManager.getLaunchIntentForPackage(context.packageName)?.apply {
            action = ACTION_OPEN_CHAT
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            putExtra(EXTRA_CHAT_ID, chatId ?: "")
            putExtra(EXTRA_ROUTE, route)
            putExtra(EXTRA_PRIORITY, priority)
        }
        val contentIntent = launchIntent?.let {
            PendingIntent.getActivity(
                context,
                notifId,
                it,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
        }

        val builder = NotificationCompat.Builder(context, channelId)
            .setSmallIcon(android.R.drawable.ic_dialog_info)
            .setContentTitle(title)
            .setContentText(body)
            .setSubText(routeBadge)
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setAutoCancel(true)
            .setCategory(if (isHigh) NotificationCompat.CATEGORY_ALARM else NotificationCompat.CATEGORY_MESSAGE)
            .setPriority(if (isHigh) NotificationCompat.PRIORITY_MAX else NotificationCompat.PRIORITY_HIGH)
            .setVisibility(
                if (isHigh) NotificationCompat.VISIBILITY_PUBLIC
                else NotificationCompat.VISIBILITY_PRIVATE
            )
            .setWhen(System.currentTimeMillis())

        if (contentIntent != null) {
            builder.setContentIntent(contentIntent)
            builder.addAction(android.R.drawable.ic_menu_view, "مشاهده", contentIntent)
        }

        if (isHigh) {
            briefWakeScreen(context)
        }

        val nm = context.getSystemService(NotificationManager::class.java) ?: return false
        nm.notify(notifId, builder.build())
        return true
    }

    fun clearChatNotifications(context: Context, chatId: String) {
        val nm = context.getSystemService(NotificationManager::class.java) ?: return
        val notifId = (chatId.hashCode() and 0x7fffffff).coerceAtLeast(10_000)
        nm.cancel(notifId)
    }

    private fun claimEvent(eventId: String): Boolean {
        val now = System.currentTimeMillis()
        if (seenEventIds.size > MAX_SEEN_IDS) {
            val cutoff = now - 6 * 60 * 60 * 1000L
            seenEventIds.entries.removeIf { it.value < cutoff }
        }
        return seenEventIds.putIfAbsent(eventId, now) == null
    }

    @Suppress("DEPRECATION")
    private fun briefWakeScreen(context: Context) {
        runCatching {
            val pm = context.getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return
            val lock = pm.newWakeLock(
                PowerManager.PARTIAL_WAKE_LOCK or PowerManager.ACQUIRE_CAUSES_WAKEUP,
                "iran:long_range_alert"
            )
            lock.acquire(4_000L)
        }
    }
}
