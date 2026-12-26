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
    }

    private lateinit var db: MeshDatabase
    private var bleEngine: BleMeshEngine? = null
    private var wifiDirectEngine: WifiDirectMeshEngine? = null

    private val screenReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            when (intent.action) {
                Intent.ACTION_SCREEN_OFF -> bleEngine?.setLowPowerMode(true)
                Intent.ACTION_SCREEN_ON -> {
                    bleEngine?.setLowPowerMode(false)
                    wifiDirectEngine?.discoverPeers()
                    db.pruneExpired()
                }
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        db = MeshDatabase(this)
        createChannel()
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_OFF)
            addAction(Intent.ACTION_SCREEN_ON)
        }
        registerReceiver(screenReceiver, filter)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopEngines()
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return START_NOT_STICKY
        }

        val nodeId = intent?.getStringExtra("nodeId") ?: "00000000"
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
                    updateNotification("اتصالات BLE: ${bleEngine?.connectedPeerCount() ?: 0}")
                },
                onPacketReceived = { from, bytes ->
                    MeshNativePlugin.emitPacketEvent("ble-gatt", from, bytes)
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
                    MeshNativePlugin.emitGroupEvent(formed, isOwner, ownerIp)
                },
                onPacketReceived = { fromIp, bytes ->
                    MeshNativePlugin.emitPacketEvent("wifi-direct", fromIp, bytes)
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

    private fun stopEngines() {
        bleEngine?.stop()
        bleEngine = null
        wifiDirectEngine?.stop()
        wifiDirectEngine = null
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

    override fun onDestroy() {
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
