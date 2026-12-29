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
 * Doze/screen-off recovery, automatic ephemeral ID/beacon rotation, replay protection,
 * authenticated ACK verification, and encrypted SQLite store-and-forward flushing.
 *
 * Privacy guarantee:
 *   - ZERO MAC addresses, device names, peer IPs, or RSSI values are ever emitted or persisted.
 *   - Raw unverified/unencrypted fallback payloads are DROPPED instead of passed to WebView.
 *   - Unsigned/forged ACKs are silently rejected.
 */
class MeshForegroundService : Service() {
    companion object {
        const val PREFS_NAME = "pasargad_mesh_prefs"
        const val KEY_BACKGROUND_ENABLED = "background_enabled"

        const val CHANNEL_ID = "iran_mesh_service"
        const val NOTIFICATION_ID = 4100
        const val ACTION_START = "ir.iran.mesh.START"
        const val ACTION_STOP = "ir.iran.mesh.STOP"
        const val ACTION_FLUSH_OUTBOX = "ir.iran.mesh.FLUSH_OUTBOX"
        const val ACTION_ROTATE_ID = "ir.iran.mesh.ROTATE_ID"

        @Volatile internal var activeInstance: MeshForegroundService? = null
    }

    private lateinit var db: MeshDatabase
    private var router: IranMeshRouter? = null
    private var bleEngine: BleMeshEngine? = null
    private var wifiDirectEngine: WifiDirectMeshEngine? = null
    @Volatile private var groupOwnerToken: String? = null

    private val screenReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            when (intent.action) {
                Intent.ACTION_SCREEN_OFF -> {
                    bleEngine?.setLowPowerMode(true)
                }
                Intent.ACTION_SCREEN_ON -> {
                    // Rotate ephemeral identifiers on wake to prevent passive correlation
                    router?.rotateEphemeralId()
                    bleEngine?.rotateBeacon()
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
            ACTION_ROTATE_ID -> {
                rotateEphemeralIdentity()
                return START_STICKY
            }
        }

        // Always start with an ephemeral rotating routing ID (optional seed only kept in RAM)
        val sessionSeed = intent?.getStringExtra("sessionSeed")
        if (router == null) router = IranMeshRouter(db, sessionSeed)
        startForeground(NOTIFICATION_ID, buildNotification("شبکه مش آفلاین پاسارگاد فعال است"))
        startEngines()
        return START_STICKY
    }

    private fun startEngines() {
        if (bleEngine == null) {
            bleEngine = BleMeshEngine(
                context = this,
                onPeerDiscovered = { peerToken ->
                    MeshNativePlugin.emitPeerEvent("ble-gatt", peerToken, false)
                },
                onPeerState = { peerToken, connected ->
                    MeshNativePlugin.emitPeerEvent("ble-gatt", peerToken, connected)
                    updateNotification("اتصالات BLE: ${bleEngine?.connectedPeerCount() ?: 0} · صف: ${db.getPendingOutboxCount()}")
                    if (connected) flushPendingOutbox()
                },
                onPacketReceived = { fromPeerToken, bytes ->
                    handleIncomingMeshPayload("ble-gatt", fromPeerToken, bytes)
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
                onPeersChanged = { peerTokens ->
                    peerTokens.forEach { token ->
                        MeshNativePlugin.emitPeerEvent("wifi-direct", token, false)
                    }
                },
                onGroupState = { formed, isOwner, ownerToken ->
                    groupOwnerToken = ownerToken
                    MeshNativePlugin.emitGroupEvent(formed, isOwner, ownerToken)
                    if (formed) flushPendingOutbox()
                },
                onPacketReceived = { fromPeerToken, bytes ->
                    handleIncomingMeshPayload("wifi-direct", fromPeerToken, bytes)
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

    private fun handleIncomingMeshPayload(medium: String, fromPeerToken: String, bytes: ByteArray) {
        val currentRouter = router ?: return
        val parsed = currentRouter.parseIncoming(bytes) ?: run {
            // Security invariant: DROP unframed, oversized, corrupt, or replayed packets
            return
        }
        val (packet, isForMe, shouldForward) = parsed

        // 1. Check if payload is an authenticated ACK receipt (v2 HMAC-SHA256 + nonce + freshness)
        val preview = runCatching {
            if (packet.payload.size <= 1024) String(packet.payload, Charsets.UTF_8) else null
        }.getOrNull()
        if (preview != null && preview.contains("\"type\":\"ack\"")) {
            if (!isForMe) {
                if (shouldForward) forwardOpaquePacket(currentRouter, packet, fromPeerToken)
                return
            }
            val verifiedAck = currentRouter.verifyAckReceiptPayload(packet.payload)
            if (verifiedAck == null) {
                // Unsigned, stale, replayed, or forged ACK — drop immediately
                MeshNativePlugin.emitErrorEvent(medium, "INVALID_ACK", "Dropped unverified delivery ACK")
                return
            }
            db.recordDeliveryReceipt(
                packetId = verifiedAck.packetId,
                originTag = verifiedAck.originTag,
                recipientTag = verifiedAck.recipientTag,
                medium = verifiedAck.medium,
                authTag = verifiedAck.authTag,
                ackNonce = verifiedAck.ackNonce
            )
            MeshNativePlugin.emitPacketEvent(medium, fromPeerToken, packet.payload)
            return
        }

        // 2. Enforce end-to-end encrypted envelope requirement (reject plaintext fallbacks)
        if (!currentRouter.isEncryptedEnvelope(packet.payload)) {
            MeshNativePlugin.emitErrorEvent(medium, "UNENCRYPTED_DROP", "Dropped unencrypted packet payload")
            return
        }

        if (isForMe) {
            MeshNativePlugin.emitPacketEvent(medium, fromPeerToken, packet.payload)
            val isUrgent = packet.priority >= IranMeshRouter.PRIORITY_LONG_RANGE
            val eventId = "$medium:${packet.senderTagHex}:${packet.packetIdHex}"
            val title = if (isUrgent) "اعلان دوربرد اضطراری پاسارگاد" else "پیام آفلاین جدید در پاسارگاد"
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

            // Send cryptographically authenticated ACK receipt back toward sender
            if (packet.wantAck && !packet.senderTagHex.equals(currentRouter.ephemeralNodeIdHex, ignoreCase = true)) {
                val ackFrame = currentRouter.buildAckReceiptFrame(packet, medium)
                groupOwnerToken?.let { token -> wifiDirectEngine?.sendEncryptedMessageByToken(token, ackFrame) {} }
                bleEngine?.broadcastEncrypted(ackFrame, (packet.packetIdHex + "ack").hashCode())
            }
        }

        // 3. Forward strictly opaque encrypted bytes if hopLimit > 0
        if (shouldForward) {
            forwardOpaquePacket(currentRouter, packet, fromPeerToken)
        }
    }

    private fun forwardOpaquePacket(currentRouter: IranMeshRouter, packet: IranMeshRouter.RoutedPacket, fromPeerToken: String) {
        val serialized = runCatching { currentRouter.serialize(packet) }.getOrNull() ?: return
        groupOwnerToken?.let { token ->
            if (token != fromPeerToken) {
                wifiDirectEngine?.sendEncryptedMessageByToken(token, serialized) {}
            }
        }
        bleEngine?.broadcastEncrypted(serialized, packet.packetIdHex.hashCode())
    }

    private fun flushPendingOutbox() {
        val currentRouter = router ?: return
        val rows = db.listPendingOutbox(20)
        if (rows.isEmpty()) return
        val hasWifi = !groupOwnerToken.isNullOrBlank()
        val hasBle = (bleEngine?.connectedPeerCount() ?: 0) > 0
        if (!hasWifi && !hasBle) return

        for (row in rows) {
            val raw = runCatching { android.util.Base64.decode(row.wireCipher, android.util.Base64.NO_WRAP) }.getOrNull()
            if (raw == null) {
                db.markOutboxRetry(row.id, "invalid_base64")
                continue
            }
            val chosen = currentRouter.chooseMedium(raw.size, hasWifi, hasBle)
            when (chosen) {
                IranMeshRouter.ChosenMedium.WIFI_DIRECT -> {
                    wifiDirectEngine?.sendEncryptedMessageByToken(groupOwnerToken, raw) { ok ->
                        if (ok) db.markOutboxSentAwaitingAck(row.id, "wifi-direct")
                        else db.markOutboxRetry(row.id, "wfd_send_failed")
                    }
                }
                IranMeshRouter.ChosenMedium.BLE_GATT -> {
                    val sent = bleEngine?.broadcastEncrypted(raw, row.id.hashCode()) ?: false
                    if (sent) db.markOutboxSentAwaitingAck(row.id, "ble-gatt")
                    else db.markOutboxRetry(row.id, "ble_send_failed")
                }
                IranMeshRouter.ChosenMedium.DTN_OUTBOX -> { /* keep queued until link returns */ }
            }
        }
    }

    private fun stopEngines() {
        bleEngine?.stop()
        bleEngine = null
        wifiDirectEngine?.stop()
        wifiDirectEngine = null
        groupOwnerToken = null
    }

    private fun isLowBattery(): Boolean {
        val bm = getSystemService(Context.BATTERY_SERVICE) as BatteryManager
        val level = bm.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY)
        return level in 1..20
    }

    private fun createChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val ch = NotificationChannel(CHANNEL_ID, "شبکه مش آفلاین پاسارگاد", NotificationManager.IMPORTANCE_LOW)
            getSystemService(NotificationManager::class.java).createNotificationChannel(ch)
        }
    }

    private fun buildNotification(text: String): Notification =
        NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("پیام‌رسان پاسارگاد")
            .setContentText(text)
            .setSmallIcon(android.R.drawable.stat_sys_data_bluetooth)
            .setOngoing(true)
            .build()

    private fun updateNotification(text: String) {
        getSystemService(NotificationManager::class.java).notify(NOTIFICATION_ID, buildNotification(text))
    }

    internal fun rotateEphemeralIdentity(): String {
        bleEngine?.rotateBeacon()
        return router?.rotateEphemeralId() ?: KeystoreCryptoVault.generateEphemeralNodeIdHex()
    }

    internal fun currentEphemeralId(): String =
        router?.ephemeralNodeIdHex ?: KeystoreCryptoVault.generateEphemeralNodeIdHex()

    internal fun sendBleDirect(peerToken: String, msgId: Int, payload: ByteArray, resumeFromSeq: Int): Boolean {
        val engine = bleEngine ?: return false
        return if (peerToken.isBlank() || peerToken == "*") {
            engine.broadcastEncrypted(payload, msgId)
        } else {
            engine.sendEncryptedByToken(peerToken, msgId, payload, resumeFromSeq)
        }
    }

    internal fun sendWifiDirectFileDirect(
        peerToken: String?,
        transferId: String,
        payload: ByteArray,
        resumeOffset: Long,
        onResult: (Boolean) -> Unit
    ): Boolean {
        val engine = wifiDirectEngine ?: return false
        val target = peerToken?.takeIf { it.isNotBlank() } ?: groupOwnerToken
        if (target.isNullOrBlank()) return false
        db.updateTransferOffset(transferId, "send", payload.size.toLong(), resumeOffset, "")
        engine.sendEncryptedFileByToken(target, transferId, payload, resumeOffset) { ok ->
            if (ok) {
                db.updateTransferOffset(transferId, "send", payload.size.toLong(), payload.size.toLong(), "")
            }
            onResult(ok)
        }
        return true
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
