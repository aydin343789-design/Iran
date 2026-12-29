package ir.iran.mesh

import android.Manifest
import android.os.Build
import com.getcapacitor.JSObject
import com.getcapacitor.PermissionState
import com.getcapacitor.Plugin
import com.getcapacitor.PluginCall
import com.getcapacitor.PluginMethod
import com.getcapacitor.annotation.CapacitorPlugin
import com.getcapacitor.annotation.Permission
import com.getcapacitor.annotation.PermissionCallback
import org.json.JSONObject

/**
 * Real Capacitor plugin bridge exposing MeshNativePlugin to src/core/native.ts
 * under window.Capacitor.Plugins.IranMesh (1:1 aligned contract, zero MAC/RSSI leaks).
 */
@CapacitorPlugin(
    name = "IranMesh",
    permissions = [
        Permission(alias = "notifications", strings = [Manifest.permission.POST_NOTIFICATIONS]),
        Permission(
            alias = "bluetooth",
            strings = [
                Manifest.permission.BLUETOOTH_SCAN,
                Manifest.permission.BLUETOOTH_CONNECT,
                Manifest.permission.BLUETOOTH_ADVERTISE
            ]
        ),
        Permission(
            alias = "wifiDirect",
            strings = [Manifest.permission.NEARBY_WIFI_DEVICES, Manifest.permission.ACCESS_FINE_LOCATION]
        ),
        Permission(
            alias = "location",
            strings = [Manifest.permission.ACCESS_FINE_LOCATION]
        )
    ]
)
class IranMeshCapacitorPlugin : Plugin() {

    override fun load() {
        super.load()
        MeshNativePlugin.attachListener(object : MeshNativePlugin.Listener {
            override fun onEvent(eventName: String, jsonPayload: String) {
                val obj = runCatching {
                    JSObject.fromJSONObject(JSONObject(jsonPayload))
                }.getOrElse { JSObject() }
                notifyListeners(eventName, obj)
            }
        })
    }

    override fun handleOnDestroy() {
        MeshNativePlugin.attachListener(null)
        super.handleOnDestroy()
    }

    @PluginMethod
    fun getInfo(call: PluginCall) {
        val pkg = context.packageManager.getPackageInfo(context.packageName, 0)
        val out = JSObject().apply {
            put("packageName", context.packageName)
            put("versionName", pkg.versionName ?: "1.0.0")
            put("versionCode", if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) pkg.longVersionCode else 1L)
            put("sdk", Build.VERSION.SDK_INT)
        }
        call.resolve(out)
    }

    @PluginMethod
    fun getProtocolInfo(call: PluginCall) {
        val json = MeshNativePlugin.getProtocolInfoJson()
        call.resolve(JSObject.fromJSONObject(JSONObject(json)))
    }

    @PluginMethod
    fun rotateEphemeralId(call: PluginCall) {
        val nextId = MeshNativePlugin.rotateEphemeralId()
        call.resolve(JSObject().put("ephemeralId", nextId))
    }

    @PluginMethod
    fun startMeshService(call: PluginCall) {
        val sessionSeed = call.getString("sessionSeed")
        MeshNativePlugin.startMeshService(context, sessionSeed)
        call.resolve(JSObject().put("running", true))
    }

    @PluginMethod
    fun stopMeshService(call: PluginCall) {
        MeshNativePlugin.stopMeshService(context)
        call.resolve(JSObject().put("running", false))
    }

    @PluginMethod
    fun flushOutbox(call: PluginCall) {
        MeshNativePlugin.flushOutbox(context)
        call.resolve()
    }

    @PluginMethod
    fun checkNotificationPermission(call: PluginCall) {
        val granted = MeshNativePlugin.checkNotificationPermission(context)
        call.resolve(JSObject().put("granted", granted))
    }

    @PluginMethod
    fun requestNotificationPermission(call: PluginCall) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            call.resolve(JSObject().put("granted", true))
            return
        }
        requestPermissionForAlias("notifications", call, "notificationsCallback")
    }

    @PermissionCallback
    private fun notificationsCallback(call: PluginCall) {
        val granted = getPermissionState("notifications") == PermissionState.GRANTED
        call.resolve(JSObject().put("granted", granted))
    }

    @PluginMethod
    fun checkRadioPermissions(call: PluginCall) {
        val btGranted = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            getPermissionState("bluetooth") == PermissionState.GRANTED
        } else {
            getPermissionState("location") == PermissionState.GRANTED
        }
        val wifiGranted = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            getPermissionState("wifiDirect") == PermissionState.GRANTED
        } else {
            getPermissionState("location") == PermissionState.GRANTED
        }
        val notifGranted = MeshNativePlugin.checkNotificationPermission(context)
        val fgGranted = true
        call.resolve(
            JSObject()
                .put("bluetooth", btGranted)
                .put("wifiDirect", wifiGranted)
                .put("notifications", notifGranted)
                .put("foregroundService", fgGranted)
                .put("sdk", Build.VERSION.SDK_INT)
        )
    }

    @PluginMethod
    fun requestBluetoothPermissions(call: PluginCall) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            requestPermissionForAlias("bluetooth", call, "bluetoothCallback")
        } else {
            requestPermissionForAlias("location", call, "bluetoothCallback")
        }
    }

    @PermissionCallback
    private fun bluetoothCallback(call: PluginCall) {
        val granted = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            getPermissionState("bluetooth") == PermissionState.GRANTED
        } else {
            getPermissionState("location") == PermissionState.GRANTED
        }
        call.resolve(JSObject().put("granted", granted))
    }

    @PluginMethod
    fun requestWifiDirectPermissions(call: PluginCall) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            requestPermissionForAlias("wifiDirect", call, "wifiDirectCallback")
        } else {
            requestPermissionForAlias("location", call, "wifiDirectCallback")
        }
    }

    @PermissionCallback
    private fun wifiDirectCallback(call: PluginCall) {
        val granted = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            getPermissionState("wifiDirect") == PermissionState.GRANTED
        } else {
            getPermissionState("location") == PermissionState.GRANTED
        }
        call.resolve(JSObject().put("granted", granted))
    }

    @PluginMethod
    fun getPendingOutboxCount(call: PluginCall) {
        val db = MeshDatabase(context)
        val count = try {
            db.getPendingOutboxCount()
        } finally {
            db.close()
        }
        call.resolve(JSObject().put("count", count))
    }

    @PluginMethod
    fun showNotification(call: PluginCall) {
        val title = call.getString("title") ?: "پیام جدید در پاسارگاد"
        val body = call.getString("body") ?: ""
        val chatId = call.getString("chatId")
        val route = call.getString("route") ?: "mesh"
        val priority = call.getString("priority") ?: "normal"
        val eventId = call.getString("eventId")
        val shown = MeshNativePlugin.showNotification(context, title, body, chatId, route, priority, eventId)
        call.resolve(JSObject().put("shown", shown))
    }

    @PluginMethod
    fun clearNotifications(call: PluginCall) {
        val chatId = call.getString("chatId") ?: ""
        MeshNativePlugin.clearNotifications(context, chatId)
        call.resolve()
    }

    @PluginMethod
    fun getOfflineStatus(call: PluginCall) {
        val json = MeshNativePlugin.getOfflineStatusJson(context)
        call.resolve(JSObject.fromJSONObject(JSONObject(json)))
    }

    @PluginMethod
    fun sealPrivateKey(call: PluginCall) {
        val plaintext = call.getString("plaintextBase64")
            ?: return call.reject("plaintextBase64 is required")
        val sealed = MeshNativePlugin.sealPrivateKey(plaintext)
        call.resolve(JSObject().put("sealedBase64", sealed))
    }

    @PluginMethod
    fun unsealPrivateKey(call: PluginCall) {
        val sealed = call.getString("sealedBase64")
            ?: return call.reject("sealedBase64 is required")
        val plain = MeshNativePlugin.unsealPrivateKey(sealed)
        call.resolve(JSObject().put("plaintextBase64", plain))
    }

    @PluginMethod
    fun startKeepAlive(call: PluginCall) {
        MeshNativePlugin.startMeshService(context, null)
        call.resolve(JSObject().put("running", true))
    }

    @PluginMethod
    fun stopKeepAlive(call: PluginCall) {
        MeshNativePlugin.stopMeshService(context)
        call.resolve(JSObject().put("running", false))
    }

    @PluginMethod
    fun sendBleEncrypted(call: PluginCall) {
        val peerToken = call.getString("peerToken") ?: "*"
        val msgId = call.getInt("msgId") ?: (System.currentTimeMillis() and 0x7fffffff).toInt()
        val dataB64 = call.getString("dataB64")
            ?: return call.reject("dataB64 is required")
        val resumeFromSeq = call.getInt("resumeFromSeq") ?: 0
        val (sentLive, queued) = MeshNativePlugin.sendBleEncrypted(context, peerToken, msgId, dataB64, resumeFromSeq)
        call.resolve(JSObject().put("ok", sentLive || queued).put("sentLive", sentLive).put("queued", queued))
    }

    @PluginMethod
    fun sendWifiDirectFile(call: PluginCall) {
        val peerToken = call.getString("peerToken") ?: ""
        val transferId = call.getString("transferId") ?: "wfd-${System.currentTimeMillis()}"
        val dataB64 = call.getString("dataB64")
            ?: return call.reject("dataB64 is required")
        val resumeOffset = call.getLong("resumeOffset") ?: 0L
        MeshNativePlugin.sendWifiDirectFile(context, peerToken, transferId, dataB64, resumeOffset) { ok, queued ->
            call.resolve(JSObject().put("ok", ok || queued).put("sentLive", ok).put("queued", queued))
        }
    }

    @PluginMethod
    fun requestBatteryExemption(call: PluginCall) {
        val ignoring = MeshNativePlugin.requestBatteryExemption(context, activity)
        call.resolve(JSObject().put("ignoring", ignoring))
    }

    @PluginMethod
    fun moveToBackground(call: PluginCall) {
        MeshNativePlugin.moveToBackground(activity)
        call.resolve()
    }

    @PluginMethod
    fun request(call: PluginCall) {
        val url = call.getString("url") ?: return call.reject("url is required")
        val method = call.getString("method") ?: "GET"
        val headers = call.getObject("headers")
        val body = call.getString("body")
        val timeoutMs = call.getInt("timeoutMs") ?: 15000
        val responseType = call.getString("responseType") ?: "text"
        Thread {
            runCatching {
                MeshNativePlugin.httpRequest(url, method, headers, body, timeoutMs, responseType)
            }.onSuccess { result ->
                call.resolve(JSObject.fromJSONObject(result))
            }.onFailure { err ->
                call.reject(err.message ?: "request_failed")
            }
        }.start()
    }

    @PluginMethod
    fun saveFile(call: PluginCall) {
        val fileName = call.getString("fileName") ?: "pasargad-file"
        val mimeType = call.getString("mimeType") ?: "application/octet-stream"
        val base64 = call.getString("base64") ?: return call.reject("base64 is required")
        val openAfter = call.getBoolean("open") ?: false
        runCatching {
            MeshNativePlugin.saveFile(context, fileName, mimeType, base64, openAfter)
        }.onSuccess { (path, uri, mime) ->
            call.resolve(JSObject().put("path", path).put("uri", uri).put("mimeType", mime))
        }.onFailure { err ->
            call.reject(err.message ?: "save_failed")
        }
    }

    @PluginMethod
    fun downloadFile(call: PluginCall) {
        val id = call.getString("id") ?: "dl-${System.currentTimeMillis()}"
        val requests = call.getArray("requests") ?: return call.reject("requests is required")
        val fileName = call.getString("fileName") ?: "pasargad-download"
        val mimeType = call.getString("mimeType")
        MeshNativePlugin.downloadFile(context, id, requests, fileName, mimeType) { saved, err ->
            if (saved != null) {
                call.resolve(JSObject().put("path", saved.first).put("uri", saved.second).put("mimeType", saved.third))
            } else {
                call.reject(err ?: "download_failed")
            }
        }
    }

    @PluginMethod
    fun openFile(call: PluginCall) {
        val uri = call.getString("uri") ?: return call.reject("uri is required")
        val mimeType = call.getString("mimeType")
        MeshNativePlugin.openFile(context, uri, mimeType)
        call.resolve()
    }
}
