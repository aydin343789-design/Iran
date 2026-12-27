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
 * under window.Capacitor.Plugins.IranMesh.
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
        )
    ]
)
class IranMeshCapacitorPlugin : Plugin() {

    override fun load() {
        super.load()
        MeshNativePlugin.attachListener(object : MeshNativePlugin.Listener {
            override fun onEvent(eventName: String, jsonPayload: String) {
                val obj = runCatching {
                    val parsed = JSONObject(jsonPayload)
                    JSObject.fromJSONObject(parsed)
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
    fun startMeshService(call: PluginCall) {
        val nodeId = call.getString("nodeId") ?: "00000001"
        MeshNativePlugin.startMeshService(context, nodeId)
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
    fun showNotification(call: PluginCall) {
        val title = call.getString("title") ?: "پیام جدید در ایران"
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
        val nodeId = context.getSharedPreferences("iran_mesh_prefs", android.content.Context.MODE_PRIVATE)
            .getString("node_id", "00000001") ?: "00000001"
        MeshNativePlugin.startMeshService(context, nodeId)
        call.resolve(JSObject().put("running", true))
    }

    @PluginMethod
    fun stopKeepAlive(call: PluginCall) {
        MeshNativePlugin.stopMeshService(context)
        call.resolve(JSObject().put("running", false))
    }
}
