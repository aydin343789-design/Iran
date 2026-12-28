package ir.iran.mesh

import android.app.*
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.BatteryManager
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat

/**
 * Persistent Foreground Service coordinating BLE + Wi-Fi Direct mesh engines,
 * Doze/screen-off recovery, adaptive battery-saving scan duty cycling, and
 * SQLite store-and-forward queue flushing.
 */
class MeshForegroundService : Service() {
    companion object {
        const val CHANNEL_ID = "iran_mesh_service"
        const val NOTIFICATION_ID = 4100
        const val ACTION_START = "ir.iran.mesh.START"
        const val ACTION_STOP = "ir.iran.mesh.STOP"
        const val ACTION_FLUSH_OUTBOX = "ir.iran.mesh.FLUSH_OUTBOX"

        @Volatile internal var activeInstance: MeshForegroundService? = null
    }

    private lateinit var db: MeshDatabase
    private var router: IranMeshRouter? = null
    private var bleEngine: BleMeshEngine? = null
    private var wifiDirectEngine: WifiDirectMeshEngine? = null
    @Volatile private var groupOwnerIp: String? = null

    private val screenReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            when (intent.action) {
                Intent.ACTION_SCREEN_OFF -> bleEngine?.setLowPowerMode(true)
                Intent.ACTION_SCREEN_ON -> {
                    bleEngine?.setLowPowerMode(false)
                    wifiDirectEngine?.discoverPeers()
                    db.pruneExpired()
                    flushPendingOutbox()
                }
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        activeInstance = this
        db = MeshDatabase(this)
        createChannel()
        IranAlertNotifier.ensureChannels(this)
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_OFF)
            addAction(Intent.ACTION_SCREEN_ON)
        }
        registerReceiver(screenReceiver, filter)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopEngines()
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_FLUSH_OUTBOX -> {
                flushPendingOutbox()
                return START_STICKY
            }
        }

        val nodeId = intent?.getStringExtra("nodeId") ?: "00000000"
        if (router == null) router = IranMeshRouter(db, nodeId)
        startForeground(NOTIFICATION_ID, buildNotification("شبکه مش آفلاین ایران فعال است"))
        startEngines(nodeId)
        return START_STICKY
    }

    private fun startEngines(nodeId: String) {
        if (bleEngine == null) {
            bleEngine = BleMeshEngine(
                context = this,
                localNodeIdHex = nodeId,
                onPeerDiscovered = { peerId, addr, rssi ->
                    MeshNativePlugin.emitPeerEvent("ble-gatt", peerId, addr, rssi, false)
                },
                onPeerState = { addr, connected ->
                    MeshNativePlugin.emitPeerEvent("ble-gatt", "", addr, 0, connected)
                    updateNotification("اتصالات BLE: ${bleEngine?.connectedPeerCount() ?: 0} · صف: ${db.getPendingOutboxCount()}")
                    if (connected) flushPendingOutbox()
                },
                onPacketReceived = { from, bytes ->
                    handleIncomingMeshPayload("ble-gatt", from, bytes)
                },
                onError = { code, msg ->
                    MeshNativePlugin.emitErrorEvent("ble-gatt", code, msg)
                }
            )
            bleEngine?.start(backgroundLowPower = isLowBattery())
        }

        if (wifiDirectEngine == null) {
            wifiDirectEngine = WifiDirectMeshEngine(
                context = this,
                onPeersChanged = { peers ->
                    peers.forEach { p ->
                        MeshNativePlugin.emitPeerEvent("wifi-direct", p.deviceName ?: "", p.deviceAddress, 0, false)
                    }
                },
                onGroupState = { formed, isOwner, ownerIp ->
                    groupOwnerIp = ownerIp
                    MeshNativePlugin.emitGroupEvent(formed, isOwner, ownerIp)
                    if (formed) flushPendingOutbox()
                },
                onPacketReceived = { fromIp, bytes ->
                    handleIncomingMeshPayload("wifi-direct", fromIp, bytes)
                },
                onTransferProgress = { id, received, total ->
                    db.updateTransferOffset(id, "receive", total, received, "")
                    MeshNativePlugin.emitTransferProgress(id, received, total)
                },
                onError = { code, msg ->
                    MeshNativePlugin.emitErrorEvent("wifi-direct", code, msg)
                }
            )
            wifiDirectEngine?.start()
        }
    }

    private fun handleIncomingMeshPayload(medium: String, from: String, bytes: ByteArray) {
        val parsed = router?.parseIncoming(bytes)
        if (parsed != null) {
            val (packet, isForMe, shouldForward) = parsed

            // Check if this payload is a delivery receipt ACK destined for us
            val textPreview = runCatching { String(packet.payload, Charsets.UTF_8) }.getOrNull()
            if (isForMe && textPreview != null && textPreview.startsWith("{\"v\":1,\"type\":\"ack\"")) {
                val pktMatch = Regex("\"packetId\":\"([a-fA-F0-9]+)\"").find(textPreview)?.groupValues?.getOrNull(1)
                val originMatch = Regex("\"originNodeId\":\"([a-fA-F0-9]+)\"").find(textPreview)?.groupValues?.getOrNull(1)
                val rcptMatch = Regex("\"recipientNodeId\":\"([a-fA-F0-9]+)\"").find(textPreview)?.groupValues?.getOrNull(1)
                if (pktMatch != null && originMatch != null && rcptMatch != null) {
                    db.recordDeliveryReceipt(pktMatch, originMatch, rcptMatch, medium)
                    MeshNativePlugin.emitPacketEvent(medium, from, packet.payload)
                    return
                }
            }

            if (isForMe) {
                MeshNativePlugin.emitPacketEvent(medium, from, packet.payload)
                val isUrgent = packet.priority >= IranMeshRouter.PRIORITY_LONG_RANGE
                val eventId = "$medium:${packet.senderIdHex}:${packet.packetIdHex}"
                val title = if (isUrgent) "اعلان دوربرد اضطراری ایران" else "پیام آفلاین جدید در ایران"
                val body = "بستهٔ رمزنگاری‌شده از مسیر ${if (medium == "wifi-direct") "Wi-Fi Direct" else "BLE"} دریافت شد."
                db.recordMissedAlert(eventId, "", title, body, medium, if (isUrgent) "high" else "normal")
                IranAlertNotifier.showIncomingAlert(
                    context = this,
                    title = title,
                    body = body,
                    chatId = null,
                    route = medium,
                    priority = if (isUrgent) "high" else "normal",
                    eventId = eventId
                )

                // Send delivery receipt ACK back across the mesh when requested
                if (packet.wantAck && !packet.senderIdHex.equals(router?.normalizedNodeIdHex, ignoreCase = true)) {
                    val ackFrame = router?.buildAckReceiptFrame(packet, medium)
                    if (ackFrame != null) {
                        groupOwnerIp?.let { ip -> wifiDirectEngine?.sendEncryptedMessage(ip, ackFrame) {} }
                        bleEngine?.broadcastEncrypted(ackFrame, (packet.packetIdHex + "ack").hashCode())
                    }
                }
            }

            // Re-broadcast multi-hop frame if hopLimit > 0
            if (shouldForward) {
                val serialized = router?.serialize(packet) ?: return
                groupOwnerIp?.let { ip ->
                    if (ip != from) wifiDirectEngine?.sendEncryptedMessage(ip, serialized) {}
                }
                bleEngine?.broadcastEncrypted(serialized, packet.packetIdHex.hashCode())
            }
            return
        }

        // Raw non-wrapped encrypted packet fallback
        MeshNativePlugin.emitPacketEvent(medium, from, bytes)
    }

    private fun flushPendingOutbox() {
        val rows = db.listPendingOutbox(20)
        if (rows.isEmpty()) return
        val hasWifi = !groupOwnerIp.isNullOrBlank()
        val hasBle = (bleEngine?.connectedPeerCount() ?: 0) > 0
        if (!hasWifi && !hasBle) return

        for (row in rows) {
            val raw = runCatching { android.util.Base64.decode(row.wireCipher, android.util.Base64.NO_WRAP) }.getOrNull()
            if (raw == null) {
                db.markOutboxRetry(row.id, "invalid_base64")
                continue
            }
            val chosen = router?.chooseMedium(raw.size, hasWifi, hasBle) ?: IranMeshRouter.ChosenMedium.DTN_OUTBOX
            when (chosen) {
                IranMeshRouter.ChosenMedium.WIFI_DIRECT -> {
                    val ip = groupOwnerIp ?: continue
                    wifiDirectEngine?.sendEncryptedMessage(ip, raw) { ok ->
                        if (ok) db.markOutboxDelivered(row.id)
                        else db.markOutboxRetry(row.id, "wifi_direct_send_failed")
                    }
                }
                IranMeshRouter.ChosenMedium.BLE_GATT -> {
                    val sent = bleEngine?.broadcastEncrypted(raw, row.id.hashCode()) ?: false
                    if (sent) db.markOutboxDelivered(row.id)
                    else db.markOutboxRetry(row.id, "ble_send_failed")
                }
                IranMeshRouter.ChosenMedium.DTN_OUTBOX -> { /* keep queued */ }
            }
        }
    }

    private fun stopEngines() {
        bleEngine?.stop()
        bleEngine = null
        wifiDirectEngine?.stop()
        wifiDirectEngine = null
        groupOwnerIp = null
    }

    private fun isLowBattery(): Boolean {
        val bm = getSystemService(Context.BATTERY_SERVICE) as BatteryManager
        val level = bm.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY)
        return level in 1..20
    }

    private fun createChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val ch = NotificationChannel(CHANNEL_ID, "شبکه مش آفلاین ایران", NotificationManager.IMPORTANCE_LOW)
            getSystemService(NotificationManager::class.java).createNotificationChannel(ch)
        }
    }

    private fun buildNotification(text: String): Notification =
        NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("پیام‌رسان ایران")
            .setContentText(text)
            .setSmallIcon(android.R.drawable.stat_sys_data_bluetooth)
            .setOngoing(true)
            .build()

    private fun updateNotification(text: String) {
        getSystemService(NotificationManager::class.java).notify(NOTIFICATION_ID, buildNotification(text))
    }

    internal fun sendBleDirect(address: String, msgId: Int, payload: ByteArray, resumeFromSeq: Int): Boolean {
        val engine = bleEngine ?: return false
        return if (address.isBlank() || address == "*") {
            engine.broadcastEncrypted(payload, msgId)
        } else {
            engine.sendEncrypted(address, msgId, payload, resumeFromSeq)
        }
    }

    internal fun sendWifiDirectFileDirect(
        targetIp: String,
        transferId: String,
        payload: ByteArray,
        resumeOffset: Long,
        onResult: (Boolean) -> Unit
    ): Boolean {
        val engine = wifiDirectEngine ?: return false
        val ip = targetIp.ifBlank { groupOwnerIp ?: "" }
        if (ip.isBlank()) return false
        db.updateTransferOffset(transferId, "send", payload.size.toLong(), resumeOffset, "")
        engine.sendEncryptedFile(ip, transferId, payload, resumeOffset) { ok ->
            if (ok) {
                db.updateTransferOffset(transferId, "send", payload.size.toLong(), payload.size.toLong(), "")
            }
            onResult(ok)
        }
        return true
    }

    internal fun sendWifiDirectMessageDirect(targetIp: String, payload: ByteArray, onResult: (Boolean) -> Unit): Boolean {
        val engine = wifiDirectEngine ?: return false
        val ip = targetIp.ifBlank { groupOwnerIp ?: "" }
        if (ip.isBlank()) return false
        engine.sendEncryptedMessage(ip, payload, onResult)
        return true
    }

    internal fun currentGroupOwnerIp(): String? = groupOwnerIp

    internal fun queueOutboxOffline(id: String, mailboxTag: String, wireCipherB64: String, priority: Int = 1) {
        db.enqueueOutbox(id, mailboxTag, wireCipherB64, priority)
    }

    override fun onDestroy() {
        if (activeInstance === this) activeInstance = null
        stopEngines()
        runCatching { unregisterReceiver(screenReceiver) }
        db.close()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null
}

class MeshBootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action == Intent.ACTION_BOOT_COMPLETED || intent.action == Intent.ACTION_MY_PACKAGE_REPLACED) {
            val prefs = context.getSharedPreferences("iran_mesh_prefs", Context.MODE_PRIVATE)
            if (prefs.getBoolean("background_enabled", false)) {
                val nodeId = prefs.getString("node_id", "00000000") ?: "00000000"
                val svc = Intent(context, MeshForegroundService::class.java).apply {
                    action = MeshForegroundService.ACTION_START
                    putExtra("nodeId", nodeId)
                }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    context.startForegroundService(svc)
                } else {
                    context.startService(svc)
                }
            }
        }
    }
}
