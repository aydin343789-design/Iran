package ir.iran.mesh

import android.app.Activity
import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.os.PowerManager
import android.provider.MediaStore
import android.provider.Settings
import android.util.Base64
import androidx.core.content.FileProvider
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.Executors

/**
 * Typed JavaScript bridge adapter for Capacitor / Android WebView.
 * Exposes native BLE GATT, Wi-Fi Direct, Keystore sealing, Foreground Service,
 * Downloads/FileProvider, native HTTP, and battery exemption controls to src/core/native.ts.
 */
object MeshNativePlugin {
    interface Listener {
        fun onEvent(eventName: String, jsonPayload: String)
    }

    @Volatile private var listener: Listener? = null
    private val io = Executors.newCachedThreadPool()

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

    /** Sends an encrypted payload directly over BLE GATT; falls back honestly to SQLite outbox if offline. */
    fun sendBleEncrypted(
        context: Context,
        address: String,
        msgId: Int,
        dataB64: String,
        resumeFromSeq: Int = 0
    ): Pair<Boolean, Boolean> {
        val bytes = Base64.decode(dataB64, Base64.NO_WRAP)
        val svc = MeshForegroundService.activeInstance
        val sentLive = svc?.sendBleDirect(address, msgId, bytes, resumeFromSeq) ?: false
        if (sentLive) return true to false

        // Queue in persistent SQLite Store-and-Forward outbox so it flushes when a peer connects
        val db = MeshDatabase(context)
        try {
            db.enqueueOutbox(
                id = "ble-${msgId}-${System.currentTimeMillis()}",
                mailboxTag = address.ifBlank { "broadcast" },
                wireCipher = dataB64,
                priority = 1
            )
        } finally {
            db.close()
        }
        return false to true
    }

    /** Sends an encrypted file over Wi-Fi Direct with chunk-level resume and progress events. */
    fun sendWifiDirectFile(
        context: Context,
        targetIp: String,
        transferId: String,
        dataB64: String,
        resumeOffset: Long = 0L,
        onComplete: (ok: Boolean, queued: Boolean) -> Unit
    ) {
        val bytes = Base64.decode(dataB64, Base64.NO_WRAP)
        val svc = MeshForegroundService.activeInstance
        val started = svc?.sendWifiDirectFileDirect(targetIp, transferId, bytes, resumeOffset) { ok ->
            onComplete(ok, false)
        } ?: false

        if (!started) {
            val db = MeshDatabase(context)
            try {
                db.updateTransferOffset(transferId, "send", bytes.size.toLong(), resumeOffset, "")
                db.enqueueOutbox(
                    id = "wfd-$transferId",
                    mailboxTag = targetIp.ifBlank { "group" },
                    wireCipher = dataB64,
                    priority = 1
                )
            } finally {
                db.close()
            }
            onComplete(false, true)
        }
    }

    fun requestBatteryExemption(context: Context, activity: Activity?): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M) return true
        val pm = context.getSystemService(Context.POWER_SERVICE) as PowerManager
        if (pm.isIgnoringBatteryOptimizations(context.packageName)) return true
        if (activity != null) {
            runCatching {
                val intent = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
                    data = Uri.parse("package:${context.packageName}")
                }
                activity.startActivity(intent)
            }
        }
        return false
    }

    fun moveToBackground(activity: Activity?) {
        activity?.moveTaskToBack(true)
    }

    fun sanitizeFileName(raw: String): String {
        val cleaned = raw
            .replace(Regex("""[\\/:*?"<>|\u0000-\u001f]+"""), "_")
            .replace("..", "_")
            .trim()
            .take(120)
        return cleaned.ifBlank { "iran-file-${System.currentTimeMillis()}" }
    }

    fun saveFile(
        context: Context,
        fileName: String,
        mimeType: String,
        base64: String,
        openAfterSave: Boolean = false
    ): Triple<String, String?, String> {
        val safeName = sanitizeFileName(fileName)
        val safeMime = mimeType.ifBlank { "application/octet-stream" }
        val bytes = Base64.decode(base64, Base64.NO_WRAP)

        val savedUri: Uri
        val savedPath: String
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val values = ContentValues().apply {
                put(MediaStore.Downloads.DISPLAY_NAME, safeName)
                put(MediaStore.Downloads.MIME_TYPE, safeMime)
                put(MediaStore.Downloads.RELATIVE_PATH, "${Environment.DIRECTORY_DOWNLOADS}/Iran")
                put(MediaStore.Downloads.IS_PENDING, 1)
            }
            val resolver = context.contentResolver
            savedUri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
                ?: throw IllegalStateException("Cannot create Downloads entry")
            resolver.openOutputStream(savedUri)?.use { it.write(bytes) }
            values.clear()
            values.put(MediaStore.Downloads.IS_PENDING, 0)
            resolver.update(savedUri, values, null, null)
            savedPath = "${Environment.DIRECTORY_DOWNLOADS}/Iran/$safeName"
        } else {
            val dir = File(context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS), "Iran")
            if (!dir.exists()) dir.mkdirs()
            val outFile = File(dir, safeName)
            val baseCanonical = dir.canonicalPath + File.separator
            if (!outFile.canonicalPath.startsWith(baseCanonical)) {
                throw SecurityException("Invalid file name")
            }
            FileOutputStream(outFile).use { it.write(bytes) }
            savedUri = FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", outFile)
            savedPath = outFile.absolutePath
        }

        if (openAfterSave) {
            openFile(context, savedUri.toString(), safeMime)
        }
        return Triple(savedPath, savedUri.toString(), safeMime)
    }

    fun openFile(context: Context, uriString: String, mimeType: String?) {
        val uri = Uri.parse(uriString)
        val scheme = uri.scheme?.lowercase() ?: ""
        if (scheme != "content" && scheme != "file") return
        val intent = Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(uri, mimeType?.ifBlank { "*/*" } ?: "*/*")
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        runCatching { context.startActivity(intent) }
    }

    fun httpRequest(
        urlStr: String,
        method: String,
        headersObj: JSONObject?,
        body: String?,
        timeoutMs: Int,
        responseType: String
    ): JSONObject {
        val parsed = URL(urlStr)
        val scheme = parsed.protocol.lowercase()
        if (scheme != "https" && scheme != "http") {
            throw SecurityException("Only HTTP/HTTPS URLs are permitted")
        }
        val conn = (parsed.openConnection() as HttpURLConnection).apply {
            requestMethod = method.uppercase()
            connectTimeout = timeoutMs.coerceIn(2_000, 60_000)
            readTimeout = timeoutMs.coerceIn(2_000, 90_000)
            instanceFollowRedirects = true
            if (headersObj != null) {
                val keys = headersObj.keys()
                while (keys.hasNext()) {
                    val k = keys.next()
                    setRequestProperty(k, headersObj.optString(k, ""))
                }
            }
            if (body != null && requestMethod !in listOf("GET", "HEAD")) {
                doOutput = true
                outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
            }
        }
        val status = conn.responseCode
        val stream = if (status in 200..399) conn.inputStream else (conn.errorStream ?: conn.inputStream)
        val out = ByteArrayOutputStream()
        stream?.use { inp ->
            val buf = ByteArray(8192)
            var total = 0
            while (true) {
                val n = inp.read(buf)
                if (n <= 0) break
                total += n
                if (total > 24 * 1024 * 1024) break
                out.write(buf, 0, n)
            }
        }
        val raw = out.toByteArray()
        val respHeaders = JSONObject()
        conn.headerFields?.forEach { (k, v) ->
            if (k != null && !v.isNullOrEmpty()) {
                respHeaders.put(k.lowercase(), v.joinToString(", "))
            }
        }
        val data = if (responseType == "base64") {
            Base64.encodeToString(raw, Base64.NO_WRAP)
        } else {
            String(raw, Charsets.UTF_8)
        }
        conn.disconnect()
        return JSONObject().apply {
            put("status", status)
            put("headers", respHeaders)
            put("data", data)
        }
    }

    fun downloadFile(
        context: Context,
        id: String,
        requests: JSONArray,
        fileName: String,
        mimeType: String?,
        onDone: (Triple<String, String?, String>?, String?) -> Unit
    ) {
        io.execute {
            var lastErr: String? = "download_failed"
            for (i in 0 until requests.length()) {
                val src = requests.optJSONObject(i) ?: continue
                val urlStr = src.optString("url", "")
                if (!urlStr.startsWith("https://") && !urlStr.startsWith("http://")) continue
                val okResult = runCatching {
                    val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
                        requestMethod = src.optString("method", "GET").uppercase()
                        connectTimeout = 15_000
                        readTimeout = 60_000
                        val h = src.optJSONObject("headers")
                        if (h != null) {
                            val keys = h.keys()
                            while (keys.hasNext()) {
                                val k = keys.next()
                                setRequestProperty(k, h.optString(k, ""))
                            }
                        }
                    }
                    val len = conn.contentLengthLong
                    val buf = ByteArray(16 * 1024)
                    val out = ByteArrayOutputStream()
                    var got = 0L
                    conn.inputStream.use { inp ->
                        while (true) {
                            val n = inp.read(buf)
                            if (n <= 0) break
                            got += n
                            if (got > 64L * 1024 * 1024) throw IllegalStateException("file_too_large")
                            out.write(buf, 0, n)
                            if (len > 0) {
                                emitDownloadProgress(id, ((got * 100) / len).toInt().coerceIn(0, 100))
                            }
                        }
                    }
                    val resolvedMime = mimeType?.ifBlank { conn.contentType ?: "application/octet-stream" }
                        ?: conn.contentType ?: "application/octet-stream"
                    conn.disconnect()
                    val b64 = Base64.encodeToString(out.toByteArray(), Base64.NO_WRAP)
                    emitDownloadProgress(id, 100)
                    saveFile(context, fileName, resolvedMime, b64, openAfterSave = false)
                }
                if (okResult.isSuccess) {
                    onDone(okResult.getOrNull(), null)
                    return@execute
                } else {
                    lastErr = okResult.exceptionOrNull()?.message ?: "download_failed"
                }
            }
            onDone(null, lastErr)
        }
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

    internal fun emitDownloadProgress(id: String, percent: Int) {
        listener?.onEvent("downloadProgress", """{"id":"${escape(id)}","percent":$percent}""")
    }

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
