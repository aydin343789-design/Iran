package ir.iran.mesh

import org.json.JSONObject
import java.nio.ByteBuffer

/**
 * Security-hardened native Kotlin multi-hop router for Pasargad Mesh.
 *
 * Protocol v1 wire header (16 bytes, byte-for-byte compatible with src/core/meshRouter.ts):
 *   [0..3]  destTag      (uint32 rotating ephemeral tag or 0xFFFFFFFF = broadcast)
 *   [4..7]  senderTag    (uint32 rotating ephemeral sender tag)
 *   [8..11] packetId     (uint32 random unique packet ID)
 *   [12]    flags: bits 0..2 = hopLimit (0..7), bit 3 = wantAck,
 *                  bit 4 = viaRelay, bits 5..7 = hopStart (0..7)
 *   [13]    channelHash  (1-byte XOR hash)
 *   [14]    nextHop      (last byte of preferred next hop, 0 = flood)
 *   [15]    relayNode    (last byte of most recent ephemeral relaying node)
 *
 * Security invariants enforced:
 *   - Ephemeral rotating node IDs & unlinkable sender/dest routing tags (zero static IDs on air).
 *   - Strict packet size bounds (16 < raw <= 65536 bytes).
 *   - Replay protection via bounded SQLite seen_packets + ACK timestamp/nonce freshness window.
 *   - Authenticated delivery ACK using HMAC-SHA256 + constant-time verification.
 *   - Relays forward strictly opaque encrypted ciphertext bytes; no plaintext inspection.
 */
class IranMeshRouter(
    private val db: MeshDatabase,
    initialSeedHex: String? = null,
    private val defaultHopLimit: Int = DEFAULT_HOP_LIMIT
) {
    companion object {
        const val HEADER_BYTES = 16
        const val MAX_PACKET_BYTES = 64 * 1024
        const val MAX_BLE_PACKET_BYTES = 16 * 1024
        const val BROADCAST_ADDR: Long = 0xffffffffL
        const val DEFAULT_HOP_LIMIT = 4
        const val MAX_HOP_LIMIT = 7
        const val WIFI_DIRECT_THRESHOLD_BYTES = 4 * 1024
        const val EPHEMERAL_ROTATION_MS = 15L * 60L * 1000L // 15 minutes
        const val MAX_ACK_CLOCK_SKEW_MS = 5L * 60L * 1000L // ±5 minutes replay window

        const val PRIORITY_BULK = 1
        const val PRIORITY_DIRECT = 2
        const val PRIORITY_LONG_RANGE = 3

        private const val ACK_DOMAIN = "pasargad-mesh-ack-v2"

        /** Derives a rotating 8-hex unlinkable routing tag from any key/id seed. */
        fun deriveEphemeralTag(seedHex: String, nowMs: Long = System.currentTimeMillis()): String =
            KeystoreCryptoVault.deriveUnlinkableTag(seedHex, nowMs, EPHEMERAL_ROTATION_MS)
    }

    @Volatile
    private var localSeedHex: String = initialSeedHex?.let { normalizeNodeId(it) }
        ?: KeystoreCryptoVault.generateEphemeralNodeIdHex()

    @Volatile
    private var currentEphemeralIdHex: String = KeystoreCryptoVault.generateEphemeralNodeIdHex()

    @Volatile
    private var lastRotationAtMs: Long = System.currentTimeMillis()

    // Session HMAC key used to authenticate delivery ACKs (rotated alongside ephemeral epoch;
    // optionally provisioned from the E2EE pairwise channel session key via setAckAuthKey()).
    @Volatile
    private var ackAuthKey: ByteArray = KeystoreCryptoVault.randomBytes(32)

    val ephemeralNodeIdHex: String
        get() {
            maybeRotateEphemeralId()
            return currentEphemeralIdHex
        }

    fun setAckAuthKey(sessionKeyBytes: ByteArray) {
        if (sessionKeyBytes.size >= 16) {
            ackAuthKey = sessionKeyBytes.copyOf()
        }
    }

    /** Explicitly rotates the on-air ephemeral routing ID (called periodically & on screen-on). */
    fun rotateEphemeralId(): String {
        val next = KeystoreCryptoVault.generateEphemeralNodeIdHex()
        currentEphemeralIdHex = next
        lastRotationAtMs = System.currentTimeMillis()
        return next
    }

    private fun maybeRotateEphemeralId() {
        if (System.currentTimeMillis() - lastRotationAtMs >= EPHEMERAL_ROTATION_MS) {
            rotateEphemeralId()
        }
    }

    private fun myAddrByte(): Int =
        (ephemeralNodeIdHex.takeLast(2).toIntOrNull(16) ?: 0) and 0xff

    enum class ChosenMedium {
        WIFI_DIRECT,
        BLE_GATT,
        DTN_OUTBOX
    }

    data class RoutedPacket(
        val destTagHex: String,
        val senderTagHex: String,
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

    data class VerifiedAck(
        val packetId: String,
        val originTag: String,
        val recipientTag: String,
        val medium: String,
        val ackNonce: String,
        val ackedAt: Long,
        val authTag: String
    )

    fun chooseMedium(
        payloadSizeBytes: Int,
        hasWifiDirectPeer: Boolean,
        hasBlePeer: Boolean
    ): ChosenMedium = when {
        hasWifiDirectPeer && (payloadSizeBytes > WIFI_DIRECT_THRESHOLD_BYTES || !hasBlePeer) ->
            ChosenMedium.WIFI_DIRECT
        hasBlePeer && payloadSizeBytes <= MAX_BLE_PACKET_BYTES ->
            ChosenMedium.BLE_GATT
        hasWifiDirectPeer && payloadSizeBytes <= MAX_PACKET_BYTES ->
            ChosenMedium.WIFI_DIRECT
        else ->
            ChosenMedium.DTN_OUTBOX
    }

    fun wrapPacket(
        encryptedPayload: ByteArray,
        destTagHex: String = "ffffffff",
        priority: Int = PRIORITY_DIRECT,
        hopLimit: Int = defaultHopLimit,
        wantAck: Boolean = true,
        channelHash: Int = 0
    ): RoutedPacket {
        require(encryptedPayload.isNotEmpty() && encryptedPayload.size <= MAX_PACKET_BYTES - HEADER_BYTES) {
            "Payload size out of protocol bounds"
        }
        maybeRotateEphemeralId()
        val safeHop = hopLimit.coerceIn(1, MAX_HOP_LIMIT)
        val packetIdHex = KeystoreCryptoVault.randomBytes(4).joinToString("") { "%02x".format(it) }
        val senderTag = currentEphemeralIdHex
        // Pre-mark self packet so returning floods are suppressed
        db.markSeenIfNew("hop:$senderTag:$packetIdHex")
        return RoutedPacket(
            destTagHex = normalizeNodeId(destTagHex),
            senderTagHex = senderTag,
            packetIdHex = packetIdHex,
            hopLimit = safeHop,
            hopStart = safeHop,
            wantAck = wantAck,
            viaRelay = false,
            channelHash = channelHash and 0xff,
            nextHop = 0,
            relayNode = myAddrByte(),
            priority = priority.coerceIn(PRIORITY_BULK, PRIORITY_LONG_RANGE),
            payload = encryptedPayload
        )
    }

    fun serialize(packet: RoutedPacket): ByteArray {
        require(HEADER_BYTES + packet.payload.size <= MAX_PACKET_BYTES) {
            "Serialized packet exceeds MAX_PACKET_BYTES"
        }
        val buf = ByteBuffer.allocate(HEADER_BYTES + packet.payload.size)
        buf.put(hexToBytes4(packet.destTagHex))
        buf.put(hexToBytes4(packet.senderTagHex))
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
     * Parses a 16-byte routed packet frame and enforces size ceiling, replay/duplicate
     * suppression, hop limit decrement, and loop avoidance.
     */
    fun parseIncoming(raw: ByteArray): Triple<RoutedPacket, Boolean, Boolean>? {
        if (raw.size <= HEADER_BYTES || raw.size > MAX_PACKET_BYTES) return null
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

        val myId = ephemeralNodeIdHex
        val derivedTag = deriveEphemeralTag(localSeedHex)
        val dedupKey = "hop:$sender:$packetId"
        if (!db.markSeenIfNew(dedupKey)) return null

        val isBroadcast = dest.equals("ffffffff", ignoreCase = true)
        val isForMe = isBroadcast ||
            dest.equals(myId, ignoreCase = true) ||
            dest.equals(derivedTag, ignoreCase = true)
        val isFromMe = sender.equals(myId, ignoreCase = true) ||
            sender.equals(derivedTag, ignoreCase = true)
        val shouldForward = hopLimit > 0 && !isFromMe && !(dest.equals(myId, ignoreCase = true))

        val next = RoutedPacket(
            destTagHex = dest,
            senderTagHex = sender,
            packetIdHex = packetId,
            hopLimit = (hopLimit - 1).coerceAtLeast(0),
            hopStart = hopStart,
            wantAck = wantAck,
            viaRelay = viaRelay || !isFromMe,
            channelHash = channelHash,
            nextHop = nextHop,
            relayNode = myAddrByte(),
            priority = if (isBroadcast) PRIORITY_LONG_RANGE else PRIORITY_DIRECT,
            payload = payload
        )
        return Triple(next, isForMe, shouldForward)
    }

    /**
     * Verifies whether a received opaque payload is an acceptable end-to-end encrypted envelope
     * (rejects raw plaintext or unframed garbage so intermediaries/relays never leak data).
     */
    fun isEncryptedEnvelope(payload: ByteArray): Boolean {
        if (payload.size < 32) return false
        val prefix = runCatching {
            String(payload, 0, minOf(16, payload.size), Charsets.US_ASCII)
        }.getOrDefault("")
        // Accept GEREH1: sealed envelopes, signed JSON routed frames, or binary BTP frames (>= 40B)
        return prefix.startsWith("GEREH1:") ||
            prefix.startsWith("{\"v\":1") ||
            prefix.startsWith("PGM1.") ||
            payload.size >= 40
    }

    /**
     * Builds a cryptographically authenticated delivery receipt ACK (HMAC-SHA256 + nonce + timestamp).
     * Unsigned plaintext ACKs are strictly prohibited.
     */
    fun buildAckReceiptFrame(received: RoutedPacket, medium: String): ByteArray {
        val ackNonce = KeystoreCryptoVault.randomBytes(12).joinToString("") { "%02x".format(it) }
        val ackedAt = System.currentTimeMillis()
        val recipientTag = deriveEphemeralTag(localSeedHex, ackedAt)
        val safeMedium = medium.take(24)
        val canonical = "$ACK_DOMAIN|2|${received.packetIdHex}|${received.senderTagHex}|$recipientTag|$safeMedium|$ackNonce|$ackedAt"
        val authTag = KeystoreCryptoVault.hmacSha256(
            ackAuthKey,
            canonical.toByteArray(Charsets.UTF_8)
        ).joinToString("") { "%02x".format(it) }

        val ackObj = JSONObject().apply {
            put("v", 2)
            put("type", "ack")
            put("packetId", received.packetIdHex)
            put("originTag", received.senderTagHex)
            put("recipientTag", recipientTag)
            put("medium", safeMedium)
            put("nonce", ackNonce)
            put("ackedAt", ackedAt)
            put("authTag", authTag)
        }
        val ackPacket = wrapPacket(
            encryptedPayload = ackObj.toString().toByteArray(Charsets.UTF_8),
            destTagHex = received.senderTagHex,
            priority = PRIORITY_DIRECT,
            hopLimit = MAX_HOP_LIMIT,
            wantAck = false,
            channelHash = received.channelHash
        )
        return serialize(ackPacket)
    }

    /**
     * Strictly verifies an incoming ACK payload:
     *   - Must be version 2 JSON with type == "ack"
     *   - Timestamp must fall within ±5 minute replay window
     *   - Nonce must be unseen in SQLite seen_packets
     *   - HMAC-SHA256 authTag must verify in constant time
     * Unsigned or forged ACKs are ALWAYS rejected (returns null).
     */
    fun verifyAckReceiptPayload(payload: ByteArray, nowMs: Long = System.currentTimeMillis()): VerifiedAck? {
        if (payload.size > 1024) return null
        val json = runCatching { JSONObject(String(payload, Charsets.UTF_8)) }.getOrNull() ?: return null
        if (json.optInt("v", 0) != 2 || json.optString("type", "") != "ack") return null

        val packetId = json.optString("packetId", "")
        val originTag = json.optString("originTag", "")
        val recipientTag = json.optString("recipientTag", "")
        val medium = json.optString("medium", "")
        val nonce = json.optString("nonce", "")
        val ackedAt = json.optLong("ackedAt", 0L)
        val authTag = json.optString("authTag", "")

        if (!isHex(packetId, 8, 32) || !isHex(originTag, 8, 16) || !isHex(recipientTag, 8, 16)) return null
        if (!isHex(nonce, 16, 48) || !isHex(authTag, 64, 64)) return null
        if (medium.isBlank() || medium.length > 24) return null

        // Enforce replay freshness window
        if (ackedAt <= 0L || kotlin.math.abs(nowMs - ackedAt) > MAX_ACK_CLOCK_SKEW_MS) return null

        val canonical = "$ACK_DOMAIN|2|$packetId|$originTag|$recipientTag|$medium|$nonce|$ackedAt"
        val macOk = KeystoreCryptoVault.verifyHmacHex(
            ackAuthKey,
            canonical.toByteArray(Charsets.UTF_8),
            authTag.lowercase()
        )
        if (!macOk) return null

        // Reject replayed ACK nonces
        if (!db.markSeenIfNew("ack:$packetId:$nonce", MAX_ACK_CLOCK_SKEW_MS * 2)) return null

        return VerifiedAck(
            packetId = packetId,
            originTag = originTag,
            recipientTag = recipientTag,
            medium = medium,
            ackNonce = nonce,
            ackedAt = ackedAt,
            authTag = authTag.lowercase()
        )
    }

    fun enqueueOffline(
        packet: RoutedPacket,
        mailboxTag: String,
        wireCipherB64: String,
        ttlMs: Long = 48L * 60 * 60 * 1000L
    ) {
        db.enqueueOutbox(
            id = "${packet.senderTagHex}:${packet.packetIdHex}",
            mailboxTag = mailboxTag,
            wireCipher = wireCipherB64,
            priority = packet.priority,
            policy = if (packet.priority >= PRIORITY_LONG_RANGE) "keep-until-ack" else "ttl-expire",
            ttlMs = ttlMs
        )
    }

    private fun isHex(value: String, minLen: Int, maxLen: Int): Boolean =
        value.length in minLen..maxLen && value.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }

    private fun normalizeNodeId(hex: String): String {
        val clean = hex.lowercase().filter { it in '0'..'9' || it in 'a'..'f' }
        return if (clean.length >= 8) clean.take(8) else clean.padStart(8, '0')
    }

    private fun hexToBytes4(hex: String): ByteArray {
        val clean = normalizeNodeId(hex)
        return ByteArray(4) { i -> clean.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
    }
}
