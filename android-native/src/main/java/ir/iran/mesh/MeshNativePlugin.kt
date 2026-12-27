package ir.iran.mesh

import android.content.Context
import android.content.Intent
import android.os.Build
import android.util.Base64

/**
 * Typed JavaScript bridge adapter for Capacitor / Android WebView.
 * Exposes native BLE GATT, Wi-Fi Direct, Keystore sealing, and Foreground
 * Service controls to src/core/native.ts.
 */
object MeshNativePlugin {
    interface Listener {
        fun onEvent(eventName: String, jsonPayload: String)
    }

    @Volatile private var listener: Listener? = null

    fun attachListener(target: Listener?) {
        listener = target
    }

    fun startMeshService(context: Context, nodeIdHex: String) {
        context.getSharedPreferences("iran_mesh_prefs", Context.MODE_PRIVATE)
            .edit()
            .putBoolean("background_enabled", true)
            .putString("node_id", nodeIdHex.take(8))
            .apply()
        val intent = Intent(context, MeshForegroundService::class.java).apply {
            action = MeshForegroundService.ACTION_START
            putExtra("nodeId", nodeIdHex.take(8))
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            context.startForegroundService(intent)
        } else {
            context.startService(intent)
        }
    }

    fun stopMeshService(context: Context) {
        context.getSharedPreferences("iran_mesh_prefs", Context.MODE_PRIVATE)
            .edit()
            .putBoolean("background_enabled", false)
            .apply()
        val intent = Intent(context, MeshForegroundService::class.java).apply {
            action = MeshForegroundService.ACTION_STOP
        }
        context.startService(intent)
    }

    fun flushOutbox(context: Context) {
        val intent = Intent(context, MeshForegroundService::class.java).apply {
            action = MeshForegroundService.ACTION_FLUSH_OUTBOX
        }
        context.startService(intent)
    }

    fun checkNotificationPermission(context: Context): Boolean =
        IranAlertNotifier.isPermissionGranted(context)

    fun showNotification(
        context: Context,
        title: String,
        body: String,
        chatId: String? = null,
        route: String = "mesh",
        priority: String = "normal",
        eventId: String? = null
    ): Boolean = IranAlertNotifier.showIncomingAlert(context, title, body, chatId, route, priority, eventId)

    fun clearNotifications(context: Context, chatId: String) {
        IranAlertNotifier.clearChatNotifications(context, chatId)
    }

    fun getOfflineStatusJson(context: Context): String {
        val db = MeshDatabase(context)
        return try {
            val outbox = db.getPendingOutboxCount()
            val dtn = db.getDtnCount()
            val alerts = db.listUnseenAlerts(100).size
            val notifOk = IranAlertNotifier.isPermissionGranted(context)
            """{"pendingOutbox":$outbox,"dtnBundles":$dtn,"missedAlerts":$alerts,"notificationsGranted":$notifOk}"""
        } finally {
            db.close()
        }
    }

    fun sealPrivateKey(plaintextBase64: String): String =
        KeystoreCryptoVault.sealSecret(Base64.decode(plaintextBase64, Base64.NO_WRAP))

    fun unsealPrivateKey(sealedBase64: String): String =
        Base64.encodeToString(KeystoreCryptoVault.unsealSecret(sealedBase64), Base64.NO_WRAP)

    internal fun emitPeerEvent(medium: String, nodeId: String, address: String, rssi: Int, connected: Boolean) {
        listener?.onEvent(
            "meshPeer",
            """{"medium":"$medium","nodeId":"${escape(nodeId)}","address":"${escape(address)}","rssi":$rssi,"connected":$connected}"""
        )
    }

    internal fun emitPacketEvent(medium: String, from: String, bytes: ByteArray) {
        val b64 = Base64.encodeToString(bytes, Base64.NO_WRAP)
        listener?.onEvent("meshPacket", """{"medium":"$medium","from":"${escape(from)}","dataB64":"$b64"}""")
    }

    internal fun emitGroupEvent(formed: Boolean, isOwner: Boolean, ownerIp: String?) {
        val ip = ownerIp?.let { "\"${escape(it)}\"" } ?: "null"
        listener?.onEvent("wifiDirectGroup", """{"formed":$formed,"isOwner":$isOwner,"ownerIp":$ip}""")
    }

    internal fun emitTransferProgress(transferId: String, received: Long, total: Long) {
        listener?.onEvent("transferProgress", """{"id":"${escape(transferId)}","received":$received,"total":$total}""")
    }

    internal fun emitErrorEvent(medium: String, code: String, message: String) {
        listener?.onEvent("meshError", """{"medium":"$medium","code":"${escape(code)}","message":"${escape(message)}"}""")
    }

    private fun escape(s: String): String =
        s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", " ")
}
