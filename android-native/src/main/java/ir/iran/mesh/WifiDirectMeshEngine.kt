package ir.iran.mesh

import android.annotation.SuppressLint
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.wifi.p2p.*
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.MessageDigest
import java.util.concurrent.Executors

/**
 * Native Android Wi-Fi Direct (Wi-Fi P2P) high-throughput mesh engine.
 * Forms routerless peer groups without internet, transfers encrypted messages
 * and large files with chunk-level resume offsets and SHA-256 verification.
 * Pairs with BleMeshEngine: BLE handles low-power discovery, Wi-Fi Direct
 * handles high-speed bulk payloads.
 */
@SuppressLint("MissingPermission")
class WifiDirectMeshEngine(
    private val context: Context,
    private val onPeersChanged: (List<WifiP2pDevice>) -> Unit,
    private val onGroupState: (formed: Boolean, isGroupOwner: Boolean, ownerAddress: String?) -> Unit,
    private val onPacketReceived: (fromIp: String, payload: ByteArray) -> Unit,
    private val onTransferProgress: (transferId: String, receivedBytes: Long, totalBytes: Long) -> Unit,
    private val onError: (code: String, message: String) -> Unit
) {
    companion object {
        const val GROUP_PORT = 41999
        const val CHUNK_SIZE = 64 * 1024
        const val FRAME_MESSAGE = 1
        const val FRAME_FILE_CHUNK = 2
    }

    private val p2pManager = context.getSystemService(Context.WIFI_P2P_SERVICE) as WifiP2pManager
    private var channel: WifiP2pManager.Channel? = null
    private val io = Executors.newCachedThreadPool()
    private var serverSocket: ServerSocket? = null
    @Volatile private var running = false
    @Volatile private var groupOwnerIp: String? = null

    private val receiver = object : BroadcastReceiver() {
        override fun onReceive(ctx: Context, intent: Intent) {
            when (intent.action) {
                WifiP2pManager.WIFI_P2P_PEERS_CHANGED_ACTION -> {
                    p2pManager.requestPeers(channel) { peers ->
                        onPeersChanged(peers.deviceList.toList())
                    }
                }
                WifiP2pManager.WIFI_P2P_CONNECTION_CHANGED_ACTION -> {
                    p2pManager.requestConnectionInfo(channel) { info ->
                        if (info.groupFormed) {
                            groupOwnerIp = info.groupOwnerAddress?.hostAddress
                            onGroupState(true, info.isGroupOwner, groupOwnerIp)
                            if (info.isGroupOwner) startGroupServer()
                        } else {
                            groupOwnerIp = null
                            onGroupState(false, false, null)
                        }
                    }
                }
            }
        }
    }

    fun start() {
        if (running) return
        running = true
        channel = p2pManager.initialize(context, context.mainLooper, null)
        val filter = IntentFilter().apply {
            addAction(WifiP2pManager.WIFI_P2P_STATE_CHANGED_ACTION)
            addAction(WifiP2pManager.WIFI_P2P_PEERS_CHANGED_ACTION)
            addAction(WifiP2pManager.WIFI_P2P_CONNECTION_CHANGED_ACTION)
            addAction(WifiP2pManager.WIFI_P2P_THIS_DEVICE_CHANGED_ACTION)
        }
        context.registerReceiver(receiver, filter)
        discoverPeers()
    }

    fun discoverPeers() {
        val ch = channel ?: return
        p2pManager.discoverPeers(ch, object : WifiP2pManager.ActionListener {
            override fun onSuccess() {}
            override fun onFailure(reason: Int) {
                onError("WIFI_P2P_DISCOVER_FAILED", "Wi-Fi Direct discovery failed: code=$reason")
            }
        })
    }

    fun connectToPeer(deviceAddress: String) {
        val ch = channel ?: return
        val config = WifiP2pConfig().apply { this.deviceAddress = deviceAddress }
        p2pManager.connect(ch, config, object : WifiP2pManager.ActionListener {
            override fun onSuccess() {}
            override fun onFailure(reason: Int) {
                onError("WIFI_P2P_CONNECT_FAILED", "Wi-Fi Direct connect failed: code=$reason")
            }
        })
    }

    private fun startGroupServer() {
        if (serverSocket != null) return
        io.execute {
            runCatching {
                serverSocket = ServerSocket(GROUP_PORT)
                while (running && serverSocket?.isClosed == false) {
                    val client = serverSocket!!.accept()
                    io.execute { handleIncomingSocket(client) }
                }
            }.onFailure { err ->
                onError("WIFI_P2P_SERVER_ERROR", err.message ?: "server_error")
            }
        }
    }

    private fun handleIncomingSocket(socket: Socket) {
        socket.use { sock ->
            val input = DataInputStream(sock.getInputStream())
            val frameType = input.readByte().toInt()
            if (frameType == FRAME_MESSAGE) {
                val len = input.readInt()
                if (len in 1..(4 * 1024 * 1024)) {
                    val bytes = ByteArray(len)
                    input.readFully(bytes)
                    onPacketReceived(sock.inetAddress.hostAddress ?: "", bytes)
                }
            } else if (frameType == FRAME_FILE_CHUNK) {
                val transferId = input.readUTF()
                val offset = input.readLong()
                val totalSize = input.readLong()
                val expectedSha = input.readUTF()
                val len = input.readInt()
                if (len in 1..CHUNK_SIZE && totalSize in 1..(500L * 1024 * 1024)) {
                    val bytes = ByteArray(len)
                    input.readFully(bytes)
                    onTransferProgress(transferId, offset + len, totalSize)
                    val packet = "$transferId:$offset:$totalSize:$expectedSha".toByteArray() + byteArrayOf(0) + bytes
                    onPacketReceived(sock.inetAddress.hostAddress ?: "", packet)
                }
            }
        }
    }

    fun sendEncryptedMessage(targetIp: String, payload: ByteArray, onResult: (Boolean) -> Unit) {
        io.execute {
            val ok = runCatching {
                Socket().use { socket ->
                    socket.connect(InetSocketAddress(targetIp, GROUP_PORT), 6_000)
                    val out = DataOutputStream(socket.getOutputStream())
                    out.writeByte(FRAME_MESSAGE)
                    out.writeInt(payload.size)
                    out.write(payload)
                    out.flush()
                }
                true
            }.getOrDefault(false)
            onResult(ok)
        }
    }

    /** Sends an encrypted file starting from resumeOffset (supports disconnect/resume). */
    fun sendEncryptedFile(
        targetIp: String,
        transferId: String,
        encryptedFileBytes: ByteArray,
        resumeOffset: Long = 0L,
        onResult: (Boolean) -> Unit
    ) {
        io.execute {
            val sha = MessageDigest.getInstance("SHA-256")
                .digest(encryptedFileBytes)
                .joinToString("") { "%02x".format(it) }
            val total = encryptedFileBytes.size.toLong()
            var offset = resumeOffset.coerceIn(0L, total)
            var ok = true
            while (offset < total && running) {
                val end = minOf(total, offset + CHUNK_SIZE).toInt()
                val slice = encryptedFileBytes.copyOfRange(offset.toInt(), end)
                val sent = runCatching {
                    Socket().use { socket ->
                        socket.connect(InetSocketAddress(targetIp, GROUP_PORT), 6_000)
                        val out = DataOutputStream(socket.getOutputStream())
                        out.writeByte(FRAME_FILE_CHUNK)
                        out.writeUTF(transferId)
                        out.writeLong(offset)
                        out.writeLong(total)
                        out.writeUTF(sha)
                        out.writeInt(slice.size)
                        out.write(slice)
                        out.flush()
                    }
                    true
                }.getOrDefault(false)
                if (!sent) {
                    ok = false
                    break
                }
                offset += slice.size
                onTransferProgress(transferId, offset, total)
            }
            onResult(ok)
        }
    }

    fun stop() {
        running = false
        runCatching { serverSocket?.close() }
        serverSocket = null
        runCatching { context.unregisterReceiver(receiver) }
        runCatching { p2pManager.removeGroup(channel, null) }
    }
}
