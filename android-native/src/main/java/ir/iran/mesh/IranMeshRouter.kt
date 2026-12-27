package ir.iran.mesh

import java.nio.ByteBuffer
import java.security.MessageDigest

/**
 * Native Kotlin multi-hop router & automatic transport selector for Iran Mesh.
 * Mirrors src/core/meshRouter.ts:
 *   - Hop-limit decrementing (max 7) with SQLite dedup cache
 *   - Automatic medium choice: BLE GATT for discovery/small frames,
 *     Wi-Fi Direct for high-throughput/large files (>4 KB),
 *     DTN SQLite outbox for offline store-and-forward
 *   - Priority support for long-range emergency/official broadcasts
 */
class IranMeshRouter(
    private val db: MeshDatabase,
    private val localNodeIdHex: String,
    private val defaultHopLimit: Int = DEFAULT_HOP_LIMIT
) {
    companion object {
        const val DEFAULT_HOP_LIMIT = 5
        const val MAX_HOP_LIMIT = 7
        const val WIFI_DIRECT_THRESHOLD_BYTES = 4 * 1024
        const val PRIORITY_BULK = 1
        const val PRIORITY_DIRECT = 2
        const val PRIORITY_LONG_RANGE = 3
    }

    enum class ChosenMedium {
        WIFI_DIRECT,
        BLE_GATT,
        DTN_OUTBOX
    }

    data class RoutedPacket(
        val senderIdHex: String,
        val packetIdHex: String,
        val hopLimit: Int,
        val priority: Int,
        val payload: ByteArray
    )

    fun chooseMedium(
        payloadSizeBytes: Int,
        hasWifiDirectPeer: Boolean,
        hasBlePeer: Boolean
    ): ChosenMedium = when {
        hasWifiDirectPeer && (payloadSizeBytes > WIFI_DIRECT_THRESHOLD_BYTES || !hasBlePeer) ->
            ChosenMedium.WIFI_DIRECT
        hasBlePeer && payloadSizeBytes <= 64 * 1024 ->
            ChosenMedium.BLE_GATT
        hasWifiDirectPeer ->
            ChosenMedium.WIFI_DIRECT
        else ->
            ChosenMedium.DTN_OUTBOX
    }

    /** Encodes a compact routed frame: [1B version|priority][4B senderId][4B packetId][1B hopLimit][payload]. */
    fun wrapPacket(payload: ByteArray, priority: Int = PRIORITY_DIRECT, hopLimit: Int = defaultHopLimit): RoutedPacket {
        val safeHop = hopLimit.coerceIn(1, MAX_HOP_LIMIT)
        val safePrio = priority.coerceIn(PRIORITY_BULK, PRIORITY_LONG_RANGE)
        val digest = MessageDigest.getInstance("SHA-256").digest(
            "${System.nanoTime()}:$localNodeIdHex:${payload.size}".toByteArray()
        )
        val packetIdHex = digest.take(4).joinToString("") { "%02x".format(it) }
        return RoutedPacket(localNodeIdHex.take(8), packetIdHex, safeHop, safePrio, payload)
    }

    fun serialize(packet: RoutedPacket): ByteArray {
        val buf = ByteBuffer.allocate(10 + packet.payload.size)
        val meta = ((1 and 0x0f) shl 4) or (packet.priority and 0x0f)
        buf.put(meta.toByte())
        buf.put(hexToBytes4(packet.senderIdHex))
        buf.put(hexToBytes4(packet.packetIdHex))
        buf.put(packet.hopLimit.coerceIn(0, MAX_HOP_LIMIT).toByte())
        buf.put(packet.payload)
        return buf.array()
    }

    fun parseAndShouldForward(raw: ByteArray): Pair<RoutedPacket, Boolean>? {
        if (raw.size < 11) return null
        val buf = ByteBuffer.wrap(raw)
        val meta = buf.get().toInt() and 0xff
        val version = (meta shr 4) and 0x0f
        if (version != 1) return null
        val priority = meta and 0x0f
        val sender = ByteArray(4).also { buf.get(it) }.joinToString("") { "%02x".format(it) }
        val packetId = ByteArray(4).also { buf.get(it) }.joinToString("") { "%02x".format(it) }
        val hop = buf.get().toInt() and 0xff
        val payload = ByteArray(raw.size - 10).also { buf.get(it) }

        val dedupKey = "hop:$sender:$packetId"
        if (!db.markSeenIfNew(dedupKey)) return null

        val shouldForward = hop > 0 && !sender.equals(localNodeIdHex.take(8), ignoreCase = true)
        val next = RoutedPacket(sender, packetId, (hop - 1).coerceAtLeast(0), priority, payload)
        return next to shouldForward
    }

    fun enqueueOffline(
        packet: RoutedPacket,
        mailboxTag: String,
        wireCipherB64: String,
        ttlMs: Long = 7L * 24 * 60 * 60 * 1000L
    ) {
        db.enqueueOutbox(
            id = "${packet.senderIdHex}:${packet.packetIdHex}",
            mailboxTag = mailboxTag,
            wireCipher = wireCipherB64,
            priority = packet.priority,
            policy = if (packet.priority >= PRIORITY_LONG_RANGE) "keep-until-ack" else "ttl-expire",
            ttlMs = ttlMs
        )
    }

    private fun hexToBytes4(hex: String): ByteArray {
        val clean = hex.lowercase().filter { it in '0'..'9' || it in 'a'..'f' }.padEnd(8, '0').take(8)
        return ByteArray(4) { i -> clean.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
    }
}
