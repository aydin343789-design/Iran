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
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors

/**
 * Privacy-hardened native Android Wi-Fi Direct (Wi-Fi P2P) mesh engine.
 * Security hardening:
 *   - Keeps Wi-Fi P2P MAC addresses, device names, and raw IPs strictly in RAM.
 *   - Emits ONLY opaque rotating peerToken handles upward to the service & JS bridge.
 *   - Validates frame sizes, SHA-256 integrity on file chunks, and socket timeouts.
 */
@SuppressLint("MissingPermission")
class WifiDirectMeshEngine(
    private val context: Context,
    private val onPeersChanged: (List<String>) -> Unit, // Opaque peerTokens only — NO deviceName/MAC
    private val onGroupState: (formed: Boolean, isGroupOwner: Boolean, ownerToken: String?) -> Unit,
    private val onPacketReceived: (fromPeerToken: String, payload: ByteArray) -> Unit,
    private val onTransferProgress: (transferId: String, receivedBytes: Long, totalBytes: Long) -> Unit,
    private val onError: (code: String, message: String) -> Unit
) {
    companion object {
        const val GROUP_PORT = 41999
        const val CHUNK_SIZE = 64 * 1024
        const val MAX_MESSAGE_BYTES = 4 * 1024 * 1024
        const val MAX_FILE_BYTES = 500L * 1024 * 1024
        const val SOCKET_TIMEOUT_MS = 10_000
        const val FRAME_MESSAGE = 1
        const val FRAME_FILE_CHUNK = 2
    }

    private val p2pManager = context.getSystemService(Context.WIFI_P2P_SERVICE) as WifiP2pManager
    private var channel: WifiP2pManager.Channel? = null
    private val io = Executors.newCachedThreadPool()
    private var serverSocket: ServerSocket? = null

    // Strictly RAM-only handle mappings: MAC addresses and peer IPs never leave this engine
    private val addrToToken = ConcurrentHashMap<String, String>()
    private val tokenToAddr = ConcurrentHashMap<String, String>()
    private val ipToToken = ConcurrentHashMap<String, String>()
    private val tokenToIp = ConcurrentHashMap<String, String>()

    @Volatile private var running = false
    @Volatile private var groupOwnerIp: String? = null
    @Volatile private var groupOwnerToken: String? = null

    private fun tokenForDeviceAddress(addr: String): String {
        addrToToken[addr]?.let { return it }
        val fresh = KeystoreCryptoVault.generateOpaquePeerToken("wfd")
        val existing = addrToToken.putIfAbsent(addr, fresh)
        val chosen = existing ?: fresh
        tokenToAddr[chosen] = addr
        return chosen
    }

    private fun tokenForIp(ip: String): String {
        ipToToken[ip]?.let { return it }
        val fresh = KeystoreCryptoVault.generateOpaquePeerToken("wip")
        val existing = ipToToken.putIfAbsent(ip, fresh)
        val chosen = existing ?: fresh
        tokenToIp[chosen] = ip
        return chosen
    }

    private val receiver = object : BroadcastReceiver() {
        override fun onReceive(ctx: Context, intent: Intent) {
            when (intent.action) {
                WifiP2pManager.WIFI_P2P_PEERS_CHANGED_ACTION -> {
                    p2pManager.requestPeers(channel) { peers ->
                        val tokens = peers.deviceList.map { tokenForDeviceAddress(it.deviceAddress) }
                        onPeersChanged(tokens)
                    }
                }
                WifiP2pManager.WIFI_P2P_CONNECTION_CHANGED_ACTION -> {
                    p2pManager.requestConnectionInfo(channel) { info ->
                        if (info.groupFormed) {
                            val ip = info.groupOwnerAddress?.hostAddress
                            groupOwnerIp = ip
                            groupOwnerToken = ip?.let { tokenForIp(it) }
                            onGroupState(true, info.isGroupOwner, groupOwnerToken)
                            if (info.isGroupOwner) startGroupServer()
                        } else {
                            groupOwnerIp = null
                            groupOwnerToken = null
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

    fun connectByToken(peerToken: String) {
        val realAddress = tokenToAddr[peerToken] ?: run {
            onError("WIFI_P2P_UNKNOWN_TOKEN", "Unknown Wi-Fi Direct peer token")
            return
        }
        val ch = channel ?: return
        val config = WifiP2pConfig().apply { this.deviceAddress = realAddress }
        p2pManager.connect(ch, config, object : WifiP2pManager.ActionListener {
            override fun onSuccess() {}
            override fun onFailure(reason: Int) {
                onError("WIFI_P2P_CONNECT_FAILED", "Wi-Fi Direct connect failed: code=$reason")
            }
        })
    }

    private fun resolveTargetIp(peerToken: String?): String? {
        if (!peerToken.isNullOrBlank()) {
            tokenToIp[peerToken]?.let { return it }
        }
        return groupOwnerIp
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
            }.onFailure {
                onError("WIFI_P2P_SERVER_ERROR", "Wi-Fi Direct socket server stopped")
            }
        }
    }

    private fun handleIncomingSocket(socket: Socket) {
        socket.use { sock ->
            sock.soTimeout = SOCKET_TIMEOUT_MS
            val fromIp = sock.inetAddress?.hostAddress ?: return
            val fromToken = tokenForIp(fromIp)
            val input = DataInputStream(sock.getInputStream())
            val frameType = input.readByte().toInt()
            if (frameType == FRAME_MESSAGE) {
                val len = input.readInt()
                if (len in 1..MAX_MESSAGE_BYTES) {
                    val bytes = ByteArray(len)
                    input.readFully(bytes)
                    onPacketReceived(fromToken, bytes)
                }
            } else if (frameType == FRAME_FILE_CHUNK) {
                val transferId = input.readUTF()
                val offset = input.readLong()
                val totalSize = input.readLong()
                val expectedSha = input.readUTF()
                val len = input.readInt()
                val validMeta = transferId.length in 1..64 &&
                    expectedSha.length == 64 &&
                    offset >= 0L &&
                    len in 1..CHUNK_SIZE &&
                    totalSize in 1..MAX_FILE_BYTES &&
                    offset + len <= totalSize
                if (validMeta) {
                    val bytes = ByteArray(len)
                    input.readFully(bytes)
                    val chunkSha = MessageDigest.getInstance("SHA-256")
                        .digest(bytes)
                        .joinToString("") { "%02x".format(it) }
                    val declaredChunkSha = input.readUTF()
                    if (declaredChunkSha.equals(chunkSha, ignoreCase = true)) {
                        onTransferProgress(transferId, offset + len, totalSize)
                        val metaHeader = "$transferId:$offset:$totalSize:$expectedSha".toByteArray(Charsets.UTF_8)
                        onPacketReceived(fromToken, metaHeader + byteArrayOf(0) + bytes)
                    } else {
                        onError("WIFI_P2P_CHUNK_CORRUPT", "Chunk SHA-256 mismatch")
                    }
                }
            }
        }
    }

    fun sendEncryptedMessageByToken(peerToken: String?, payload: ByteArray, onResult: (Boolean) -> Unit) {
        val targetIp = resolveTargetIp(peerToken)
        if (targetIp.isNullOrBlank() || payload.isEmpty() || payload.size > MAX_MESSAGE_BYTES) {
            onResult(false)
            return
        }
        io.execute {
            val ok = runCatching {
                Socket().use { socket ->
                    socket.soTimeout = SOCKET_TIMEOUT_MS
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

    /** Sends an encrypted file with per-chunk SHA-256 integrity verification and resume offset. */
    fun sendEncryptedFileByToken(
        peerToken: String?,
        transferId: String,
        encryptedFileBytes: ByteArray,
        resumeOffset: Long = 0L,
        onResult: (Boolean) -> Unit
    ) {
        val targetIp = resolveTargetIp(peerToken)
        if (targetIp.isNullOrBlank() || encryptedFileBytes.isEmpty() || encryptedFileBytes.size.toLong() > MAX_FILE_BYTES) {
            onResult(false)
            return
        }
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
                val chunkSha = MessageDigest.getInstance("SHA-256")
                    .digest(slice)
                    .joinToString("") { "%02x".format(it) }
                val sent = runCatching {
                    Socket().use { socket ->
                        socket.soTimeout = SOCKET_TIMEOUT_MS
                        socket.connect(InetSocketAddress(targetIp, GROUP_PORT), 6_000)
                        val out = DataOutputStream(socket.getOutputStream())
                        out.writeByte(FRAME_FILE_CHUNK)
                        out.writeUTF(transferId.take(64))
                        out.writeLong(offset)
                        out.writeLong(total)
                        out.writeUTF(sha)
                        out.writeInt(slice.size)
                        out.write(slice)
                        out.writeUTF(chunkSha)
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

    fun currentGroupOwnerToken(): String? = groupOwnerToken

    fun stop() {
        running = false
        groupOwnerIp = null
        groupOwnerToken = null
        addrToToken.clear()
        tokenToAddr.clear()
        ipToToken.clear()
        tokenToIp.clear()
        runCatching { serverSocket?.close() }
        serverSocket = null
        runCatching { context.unregisterReceiver(receiver) }
        runCatching { p2pManager.removeGroup(channel, null) }
    }
}
