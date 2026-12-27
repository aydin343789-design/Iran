package ir.iran.mesh

import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * Native Kotlin multi-hop router & automatic transport selector for Iran Mesh.
 * Wire-compatible BYTE-FOR-BYTE with src/core/meshRouter.ts (16-byte Meshtastic-aligned header):
 *   [0..3]  destinationId (uint32, 0xFFFFFFFF = broadcast)
 *   [4..7]  senderId      (uint32 short node address derived from SHA-256(Ed25519 pubkey))
 *   [8..11] packetId      (uint32 unique packet identifier)
 *   [12]    flags: bits 0..2 = hopLimit (0..7), bit 3 = wantAck,
 *                  bit 4 = viaRelay, bits 5..7 = hopStart (0..7)
 *   [13]    channelHash   (1-byte XOR hash)
 *   [14]    nextHop       (last byte of preferred next hop, 0 = flood)
 *   [15]    relayNode     (last byte of most recent relaying node)
 */
class IranMeshRouter(
    private val db: MeshDatabase,
    localNodeIdHex: String,
    private val defaultHopLimit: Int = DEFAULT_HOP_LIMIT
) {
    companion object {
        const val HEADER_BYTES = 16
        const val BROADCAST_ADDR: Long = 0xffffffffL
        const val DEFAULT_HOP_LIMIT = 5
        const val MAX_HOP_LIMIT = 7
        const val WIFI_DIRECT_THRESHOLD_BYTES = 4 * 1024
        const val PRIORITY_BULK = 1
        const val PRIORITY_DIRECT = 2
        const val PRIORITY_LONG_RANGE = 3
        private val rng = SecureRandom()

        /** Deterministic 8-hex node ID matching src/core/meshRouter.ts deriveNodeIdHex(). */
        fun deriveNodeIdHex(ed25519PublicBytes: ByteArray): String {
            val digest = MessageDigest.getInstance("SHA-256").digest(ed25519PublicBytes)
            var addr = ByteBuffer.wrap(digest, 0, 4).int.toLong() and 0xffffffffL
            if (addr == 0L || addr == BROADCAST_ADDR) {
                addr = (ByteBuffer.wrap(digest, 4, 4).int.toLong() and 0xffffffffL).let {
                    if (it == 0L) 1L else if (it == BROADCAST_ADDR) BROADCAST_ADDR - 1L else it
                }
            }
            return "%08x".format(addr)
        }
    }

    val normalizedNodeIdHex: String = normalizeNodeId(localNodeIdHex)
    private val myAddrByte: Int = (normalizedNodeIdHex.takeLast(2).toIntOrNull(16) ?: 0) and 0xff

    enum class ChosenMedium {
        WIFI_DIRECT,
        BLE_GATT,
        DTN_OUTBOX
    }

    data class RoutedPacket(
        val destinationIdHex: String,
        val senderIdHex: String,
        val packetIdHex: String,
        val hopLimit: Int,
        val hopStart: Int,
        val wantAck: Boolean,
        val viaRelay: Boolean,
        val channelHash: Int,
        val nextHop: Int,
        val relayNode: Int,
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

    fun wrapPacket(
        payload: ByteArray,
        destinationIdHex: String = "ffffffff",
        priority: Int = PRIORITY_DIRECT,
        hopLimit: Int = defaultHopLimit,
        wantAck: Boolean = true,
        channelHash: Int = 0
    ): RoutedPacket {
        val safeHop = hopLimit.coerceIn(1, MAX_HOP_LIMIT)
        val packetIdBytes = ByteArray(4).also { rng.nextBytes(it) }
        val packetIdHex = packetIdBytes.joinToString("") { "%02x".format(it) }
        // Pre-mark self packet so returning floods are suppressed
        db.markSeenIfNew("hop:$normalizedNodeIdHex:$packetIdHex")
        return RoutedPacket(
            destinationIdHex = normalizeNodeId(destinationIdHex),
            senderIdHex = normalizedNodeIdHex,
            packetIdHex = packetIdHex,
            hopLimit = safeHop,
            hopStart = safeHop,
            wantAck = wantAck,
            viaRelay = false,
            channelHash = channelHash and 0xff,
            nextHop = 0,
            relayNode = myAddrByte,
            priority = priority.coerceIn(PRIORITY_BULK, PRIORITY_LONG_RANGE),
            payload = payload
        )
    }

    fun serialize(packet: RoutedPacket): ByteArray {
        val buf = ByteBuffer.allocate(HEADER_BYTES + packet.payload.size)
        buf.put(hexToBytes4(packet.destinationIdHex))
        buf.put(hexToBytes4(packet.senderIdHex))
        buf.put(hexToBytes4(packet.packetIdHex))
        val flags = (packet.hopLimit.coerceIn(0, MAX_HOP_LIMIT) and 0x07) or
            (if (packet.wantAck) 0x08 else 0) or
            (if (packet.viaRelay) 0x10 else 0) or
            ((packet.hopStart.coerceIn(0, MAX_HOP_LIMIT) and 0x07) shl 5)
        buf.put(flags.toByte())
        buf.put((packet.channelHash and 0xff).toByte())
        buf.put((packet.nextHop and 0xff).toByte())
        buf.put((packet.relayNode and 0xff).toByte())
        buf.put(packet.payload)
        return buf.array()
    }

    /**
     * Parses a 16-byte Meshtastic-aligned packet frame and returns:
     *   - updated packet (hopLimit decremented, viaRelay=true, relayNode=this node)
     *   - isForMe (true when addressed to us or broadcast)
     *   - shouldForward (true when hopLimit > 0 and not solely for us)
     */
    fun parseIncoming(raw: ByteArray): Triple<RoutedPacket, Boolean, Boolean>? {
        if (raw.size <= HEADER_BYTES) return null
        val buf = ByteBuffer.wrap(raw)
        val dest = ByteArray(4).also { buf.get(it) }.joinToString("") { "%02x".format(it) }
        val sender = ByteArray(4).also { buf.get(it) }.joinToString("") { "%02x".format(it) }
        val packetId = ByteArray(4).also { buf.get(it) }.joinToString("") { "%02x".format(it) }
        val flags = buf.get().toInt() and 0xff
        val hopLimit = flags and 0x07
        val wantAck = (flags and 0x08) != 0
        val viaRelay = (flags and 0x10) != 0
        val hopStart = (flags ushr 5) and 0x07
        val channelHash = buf.get().toInt() and 0xff
        val nextHop = buf.get().toInt() and 0xff
        val relayNode = buf.get().toInt() and 0xff
        val payload = ByteArray(raw.size - HEADER_BYTES).also { buf.get(it) }

        val dedupKey = "hop:$sender:$packetId"
        if (!db.markSeenIfNew(dedupKey)) return null

        val isBroadcast = dest.equals("ffffffff", ignoreCase = true)
        val isForMe = isBroadcast || dest.equals(normalizedNodeIdHex, ignoreCase = true)
        val shouldForward = hopLimit > 0 && !sender.equals(normalizedNodeIdHex, ignoreCase = true) && !dest.equals(normalizedNodeIdHex, ignoreCase = true)

        val next = RoutedPacket(
            destinationIdHex = dest,
            senderIdHex = sender,
            packetIdHex = packetId,
            hopLimit = (hopLimit - 1).coerceAtLeast(0),
            hopStart = hopStart,
            wantAck = wantAck,
            viaRelay = true || viaRelay,
            channelHash = channelHash,
            nextHop = nextHop,
            relayNode = myAddrByte,
            priority = if (isBroadcast) PRIORITY_LONG_RANGE else PRIORITY_DIRECT,
            payload = payload
        )
        return Triple(next, isForMe, shouldForward)
    }

    /** Backwards-compatible helper returning (nextPacket, shouldForward). */
    fun parseAndShouldForward(raw: ByteArray): Pair<RoutedPacket, Boolean>? {
        val parsed = parseIncoming(raw) ?: return null
        return parsed.first to parsed.third
    }

    /** Builds a lightweight routed ACK receipt frame back toward origin sender. */
    fun buildAckReceiptFrame(received: RoutedPacket, medium: String): ByteArray {
        val ackJson = """{"v":1,"type":"ack","packetId":"${received.packetIdHex}","originNodeId":"${received.senderIdHex}","recipientNodeId":"$normalizedNodeIdHex","medium":"$medium","ackedAt":${System.currentTimeMillis()}}"""
        val ackPacket = wrapPacket(
            payload = ackJson.toByteArray(Charsets.UTF_8),
            destinationIdHex = received.senderIdHex,
            priority = PRIORITY_DIRECT,
            hopLimit = MAX_HOP_LIMIT,
            wantAck = false,
            channelHash = received.channelHash
        )
        return serialize(ackPacket)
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

    private fun normalizeNodeId(hex: String): String {
        val clean = hex.lowercase().filter { it in '0'..'9' || it in 'a'..'f' }
        return if (clean.length >= 8) clean.take(8) else clean.padStart(8, '0')
    }

    private fun hexToBytes4(hex: String): ByteArray {
        val clean = normalizeNodeId(hex)
        return ByteArray(4) { i -> clean.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
    }
}
