package ir.iran.mesh

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper

/**
 * Minimal, encrypted persistent Android SQLite database (WAL mode, v4).
 * Security hardening:
 *   - All identifying metadata (chatId, alert title/body, DTN manifest, receipt tags)
 *     is sealed at rest with hardware-backed Android Keystore AES-256-GCM (KS1: prefix).
 *   - mailbox_tag stores ONLY one-way hashed opaque tags — NEVER raw MAC addresses or IPs.
 *   - delivery_receipts require verified auth_tag + replay nonce.
 *   - seen_packets enforces bounded replay protection with periodic TTL pruning.
 */
class MeshDatabase(context: Context) : SQLiteOpenHelper(context, DB_NAME, null, DB_VERSION) {

    companion object {
        const val DB_NAME = "iran_mesh_store_v2.db"
        const val DB_VERSION = 4
        private const val MAX_RETRY_BACKOFF_MS = 30L * 60L * 1000L // 30 minutes
        private const val MAX_SEEN_ROWS = 4096
        private const val ALERT_RETENTION_MS = 7L * 24 * 60 * 60 * 1000L // Minimal 7-day retention
    }

    data class OutboxRow(
        val id: String,
        val mailboxTag: String,
        val wireCipher: String,
        val priority: Int,
        val retryCount: Int
    )

    data class DtnBundleRow(
        val id: String,
        val version: Int,
        val service: String,
        val recipientTag: String,
        val priority: Int,
        val sizeBytes: Int,
        val expiresAt: Long,
        val manifestJson: String,
        val payloadBlob: ByteArray
    )

    data class MissedAlertRow(
        val eventId: String,
        val chatId: String,
        val title: String,
        val body: String,
        val route: String,
        val priority: String,
        val createdAt: Long
    )

    data class DeliveryReceiptRow(
        val packetId: String,
        val originTag: String,
        val recipientTag: String,
        val medium: String,
        val authTag: String,
        val ackNonce: String,
        val ackedAt: Long
    )

    override fun onConfigure(db: SQLiteDatabase) {
        super.onConfigure(db)
        db.enableWriteAheadLogging()
    }

    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL("""
            CREATE TABLE IF NOT EXISTS dtn_bundles (
                id TEXT PRIMARY KEY,
                version INTEGER NOT NULL,
                service TEXT NOT NULL,
                recipient_tag TEXT NOT NULL,
                priority INTEGER NOT NULL,
                size_bytes INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                manifest_sealed TEXT NOT NULL,
                payload_blob BLOB NOT NULL
            )
        """)
        db.execSQL("CREATE INDEX IF NOT EXISTS idx_dtn_exp ON dtn_bundles(expires_at)")
        db.execSQL("CREATE INDEX IF NOT EXISTS idx_dtn_recipient ON dtn_bundles(recipient_tag)")

        db.execSQL("""
            CREATE TABLE IF NOT EXISTS outbox_queue (
                id TEXT PRIMARY KEY,
                mailbox_tag TEXT NOT NULL,
                wire_cipher TEXT NOT NULL,
                priority INTEGER NOT NULL,
                policy TEXT NOT NULL,
                status TEXT NOT NULL,
                retry_count INTEGER NOT NULL DEFAULT 0,
                next_retry_at INTEGER NOT NULL,
                last_error_code TEXT,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL
            )
        """)
        db.execSQL("CREATE INDEX IF NOT EXISTS idx_outbox_status_retry ON outbox_queue(status, next_retry_at, priority)")

        db.execSQL("""
            CREATE TABLE IF NOT EXISTS transfer_checkpoints (
                transfer_id TEXT PRIMARY KEY,
                direction TEXT NOT NULL,
                total_bytes INTEGER NOT NULL,
                confirmed_offset INTEGER NOT NULL DEFAULT 0,
                expected_sha256 TEXT NOT NULL,
                status TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            )
        """)

        db.execSQL("""
            CREATE TABLE IF NOT EXISTS seen_packets (
                dedup_key TEXT PRIMARY KEY,
                expires_at INTEGER NOT NULL
            )
        """)
        db.execSQL("CREATE INDEX IF NOT EXISTS idx_seen_exp ON seen_packets(expires_at)")

        createMissedAlertsTable(db)
        createDeliveryReceiptsTable(db)
    }

    private fun createMissedAlertsTable(db: SQLiteDatabase) {
        db.execSQL("""
            CREATE TABLE IF NOT EXISTS missed_alerts (
                event_id_hash TEXT PRIMARY KEY,
                chat_id_sealed TEXT NOT NULL,
                title_sealed TEXT NOT NULL,
                body_sealed TEXT NOT NULL,
                route TEXT NOT NULL,
                priority TEXT NOT NULL,
                seen INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL
            )
        """)
        db.execSQL("CREATE INDEX IF NOT EXISTS idx_alerts_seen ON missed_alerts(seen, created_at)")
    }

    private fun createDeliveryReceiptsTable(db: SQLiteDatabase) {
        db.execSQL("""
            CREATE TABLE IF NOT EXISTS delivery_receipts (
                packet_id_hash TEXT PRIMARY KEY,
                origin_tag_sealed TEXT NOT NULL,
                recipient_tag_sealed TEXT NOT NULL,
                medium TEXT NOT NULL,
                auth_tag TEXT NOT NULL,
                ack_nonce TEXT NOT NULL,
                acked_at INTEGER NOT NULL
            )
        """)
        db.execSQL("CREATE INDEX IF NOT EXISTS idx_receipts_acked ON delivery_receipts(acked_at)")
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
        if (oldVersion < 4) {
            // Drop legacy plaintext metadata tables to prevent residual device-identifying traces
            db.execSQL("DROP TABLE IF EXISTS missed_alerts")
            db.execSQL("DROP TABLE IF EXISTS delivery_receipts")
            db.execSQL("DROP TABLE IF EXISTS dtn_bundles")
            db.execSQL("DROP TABLE IF EXISTS outbox_queue")
            onCreate(db)
        }
    }

    /**
     * Records a packet replay/dedup key ONLY if unseen or expired.
     * Stores only a SHA-256 hash of the key so sender/packet IDs are not stored in plaintext.
     */
    fun markSeenIfNew(dedupKey: String, ttlMs: Long = 3_600_000L): Boolean {
        val now = System.currentTimeMillis()
        val keyHash = KeystoreCryptoVault.hashOpaqueTag("seen:$dedupKey", 32)
        val cursor = readableDatabase.rawQuery(
            "SELECT expires_at FROM seen_packets WHERE dedup_key = ?",
            arrayOf(keyHash)
        )
        val alreadySeen = cursor.use { it.moveToFirst() && it.getLong(0) > now }
        if (alreadySeen) return false
        val cv = ContentValues().apply {
            put("dedup_key", keyHash)
            put("expires_at", now + ttlMs)
        }
        writableDatabase.insertWithOnConflict("seen_packets", null, cv, SQLiteDatabase.CONFLICT_REPLACE)

        // Bound table growth to avoid unbounded metadata retention
        val countCursor = readableDatabase.rawQuery("SELECT COUNT(*) FROM seen_packets", null)
        val count = countCursor.use { if (it.moveToFirst()) it.getInt(0) else 0 }
        if (count > MAX_SEEN_ROWS) {
            writableDatabase.delete("seen_packets", "expires_at <= ?", arrayOf(now.toString()))
        }
        return true
    }

    // -------------------------------------------------------------------------
    // Minimal Encrypted Store-and-Forward Outbox Queue
    // -------------------------------------------------------------------------
    fun enqueueOutbox(
        id: String,
        mailboxTag: String,
        wireCipher: String,
        priority: Int = 1,
        policy: String = "ttl-expire",
        ttlMs: Long = 48L * 60 * 60 * 1000L
    ) {
        val now = System.currentTimeMillis()
        // Always hash mailboxTag so raw MAC/IP/static IDs can NEVER land in SQLite
        val opaqueTag = KeystoreCryptoVault.hashOpaqueTag("mb:$mailboxTag", 16)
        val idHash = KeystoreCryptoVault.hashOpaqueTag("ob:$id", 24)
        val cv = ContentValues().apply {
            put("id", idHash)
            put("mailbox_tag", opaqueTag)
            put("wire_cipher", KeystoreCryptoVault.sealText(wireCipher))
            put("priority", priority)
            put("policy", policy)
            put("status", "queued")
            put("retry_count", 0)
            put("next_retry_at", now)
            put("created_at", now)
            put("expires_at", now + ttlMs)
        }
        writableDatabase.insertWithOnConflict("outbox_queue", null, cv, SQLiteDatabase.CONFLICT_IGNORE)
    }

    fun listPendingOutbox(limit: Int = 40): List<OutboxRow> {
        val now = System.currentTimeMillis()
        val rows = mutableListOf<OutboxRow>()
        val cursor = readableDatabase.rawQuery(
            "SELECT id, mailbox_tag, wire_cipher, priority, retry_count FROM outbox_queue WHERE status IN ('queued', 'awaiting_ack') AND expires_at > ? AND next_retry_at <= ? ORDER BY priority DESC, created_at ASC LIMIT ?",
            arrayOf(now.toString(), now.toString(), limit.toString())
        )
        cursor.use {
            while (it.moveToNext()) {
                val cipher = KeystoreCryptoVault.unsealText(it.getString(2))
                if (cipher.isEmpty()) continue
                rows.add(
                    OutboxRow(
                        id = it.getString(0),
                        mailboxTag = it.getString(1),
                        wireCipher = cipher,
                        priority = it.getInt(3),
                        retryCount = it.getInt(4)
                    )
                )
            }
        }
        return rows
    }

    /**
     * Marks an outbox row as transmitted over BLE/Wi-Fi Direct while waiting for
     * a cryptographically verified end-to-end signed ACK receipt.
     * NEVER deletes the row or marks it delivered on radio send success alone.
     */
    fun markOutboxSentAwaitingAck(id: String, medium: String) {
        val cursor = readableDatabase.rawQuery(
            "SELECT retry_count FROM outbox_queue WHERE id = ?",
            arrayOf(id)
        )
        val currentRetries = cursor.use { if (it.moveToFirst()) it.getInt(0) else 0 }
        val nextRetries = currentRetries + 1
        val delayMs = (15_000L * (1L shl nextRetries.coerceAtMost(7))).coerceAtMost(MAX_RETRY_BACKOFF_MS)
        val safeMedium = medium.replace(Regex("[^a-zA-Z0-9_\\-]"), "_").take(24)
        val cv = ContentValues().apply {
            put("status", "awaiting_ack")
            put("retry_count", nextRetries)
            put("next_retry_at", System.currentTimeMillis() + delayMs)
            put("last_error_code", "awaiting_ack_$safeMedium")
        }
        writableDatabase.update("outbox_queue", cv, "id = ?", arrayOf(id))
    }

    fun markOutboxDelivered(idOrHash: String) {
        // Call ONLY after verifying an end-to-end signed delivery receipt.
        writableDatabase.delete("outbox_queue", "id = ?", arrayOf(idOrHash))
        val hashed = KeystoreCryptoVault.hashOpaqueTag("ob:$idOrHash", 24)
        writableDatabase.delete("outbox_queue", "id = ?", arrayOf(hashed))
    }

    fun markOutboxRetry(id: String, errorCode: String) {
        val cursor = readableDatabase.rawQuery(
            "SELECT retry_count FROM outbox_queue WHERE id = ?",
            arrayOf(id)
        )
        val currentRetries = cursor.use { if (it.moveToFirst()) it.getInt(0) else 0 }
        val nextRetries = currentRetries + 1
        val delayMs = (5_000L * (1L shl nextRetries.coerceAtMost(9))).coerceAtMost(MAX_RETRY_BACKOFF_MS)
        // Store only short sanitized error codes — never raw peer strings or stack traces
        val safeCode = errorCode.replace(Regex("[^a-zA-Z0-9_\\-]"), "_").take(32)
        val cv = ContentValues().apply {
            put("retry_count", nextRetries)
            put("next_retry_at", System.currentTimeMillis() + delayMs)
            put("last_error_code", safeCode)
        }
        writableDatabase.update("outbox_queue", cv, "id = ?", arrayOf(id))
    }

    // -------------------------------------------------------------------------
    // Authenticated Delivery Receipts (Encrypted Metadata + Auth Tag)
    // -------------------------------------------------------------------------
    fun recordDeliveryReceipt(
        packetId: String,
        originTag: String,
        recipientTag: String,
        medium: String,
        authTag: String,
        ackNonce: String
    ) {
        val now = System.currentTimeMillis()
        val pktHash = KeystoreCryptoVault.hashOpaqueTag("pkt:$packetId", 24)
        val cv = ContentValues().apply {
            put("packet_id_hash", pktHash)
            put("origin_tag_sealed", KeystoreCryptoVault.sealText(originTag))
            put("recipient_tag_sealed", KeystoreCryptoVault.sealText(recipientTag))
            put("medium", medium.take(24))
            put("auth_tag", authTag.take(128))
            put("ack_nonce", ackNonce.take(64))
            put("acked_at", now)
        }
        writableDatabase.beginTransaction()
        try {
            writableDatabase.insertWithOnConflict("delivery_receipts", null, cv, SQLiteDatabase.CONFLICT_REPLACE)
            val obHashScoped = KeystoreCryptoVault.hashOpaqueTag("ob:$originTag:$packetId", 24)
            val obHashPlain = KeystoreCryptoVault.hashOpaqueTag("ob:$packetId", 24)
            writableDatabase.delete("outbox_queue", "id = ? OR id = ?", arrayOf(obHashScoped, obHashPlain))
            writableDatabase.setTransactionSuccessful()
        } finally {
            writableDatabase.endTransaction()
        }
    }

    fun getDeliveryReceipt(packetId: String): DeliveryReceiptRow? {
        val pktHash = KeystoreCryptoVault.hashOpaqueTag("pkt:$packetId", 24)
        val cursor = readableDatabase.rawQuery(
            "SELECT packet_id_hash, origin_tag_sealed, recipient_tag_sealed, medium, auth_tag, ack_nonce, acked_at FROM delivery_receipts WHERE packet_id_hash = ?",
            arrayOf(pktHash)
        )
        return cursor.use {
            if (it.moveToFirst()) {
                DeliveryReceiptRow(
                    packetId = it.getString(0),
                    originTag = KeystoreCryptoVault.unsealText(it.getString(1)),
                    recipientTag = KeystoreCryptoVault.unsealText(it.getString(2)),
                    medium = it.getString(3),
                    authTag = it.getString(4),
                    ackNonce = it.getString(5),
                    ackedAt = it.getLong(6)
                )
            } else null
        }
    }

    // -------------------------------------------------------------------------
    // DTN Bundle Storage (Sealed Manifest + Opaque Recipient Tag)
    // -------------------------------------------------------------------------
    fun saveDtnBundle(bundle: DtnBundleRow) {
        val opaqueRecipient = KeystoreCryptoVault.hashOpaqueTag("rcpt:${bundle.recipientTag}", 16)
        val cv = ContentValues().apply {
            put("id", bundle.id)
            put("version", bundle.version)
            put("service", bundle.service.take(32))
            put("recipient_tag", opaqueRecipient)
            put("priority", bundle.priority)
            put("size_bytes", bundle.sizeBytes)
            put("expires_at", bundle.expiresAt)
            put("manifest_sealed", KeystoreCryptoVault.sealText(bundle.manifestJson))
            put("payload_blob", bundle.payloadBlob)
        }
        writableDatabase.insertWithOnConflict("dtn_bundles", null, cv, SQLiteDatabase.CONFLICT_REPLACE)
    }

    fun getDtnBundle(id: String): DtnBundleRow? {
        val now = System.currentTimeMillis()
        val cursor = readableDatabase.rawQuery(
            "SELECT id, version, service, recipient_tag, priority, size_bytes, expires_at, manifest_sealed, payload_blob FROM dtn_bundles WHERE id = ? AND expires_at > ?",
            arrayOf(id, now.toString())
        )
        return cursor.use {
            if (it.moveToFirst()) {
                DtnBundleRow(
                    id = it.getString(0),
                    version = it.getInt(1),
                    service = it.getString(2),
                    recipientTag = it.getString(3),
                    priority = it.getInt(4),
                    sizeBytes = it.getInt(5),
                    expiresAt = it.getLong(6),
                    manifestJson = KeystoreCryptoVault.unsealText(it.getString(7)),
                    payloadBlob = it.getBlob(8)
                )
            } else null
        }
    }

    fun listDtnManifestIds(limit: Int = 200): List<String> {
        val now = System.currentTimeMillis()
        val out = mutableListOf<String>()
        val cursor = readableDatabase.rawQuery(
            "SELECT id FROM dtn_bundles WHERE expires_at > ? ORDER BY priority DESC, expires_at DESC LIMIT ?",
            arrayOf(now.toString(), limit.toString())
        )
        cursor.use {
            while (it.moveToNext()) out.add(it.getString(0))
        }
        return out
    }

    // -------------------------------------------------------------------------
    // Sealed Missed Offline Alerts (Zero Plaintext Content at Rest)
    // -------------------------------------------------------------------------
    fun recordMissedAlert(
        eventId: String,
        chatId: String,
        title: String,
        body: String,
        route: String,
        priority: String
    ) {
        val eventHash = KeystoreCryptoVault.hashOpaqueTag("ev:$eventId", 24)
        val cv = ContentValues().apply {
            put("event_id_hash", eventHash)
            put("chat_id_sealed", KeystoreCryptoVault.sealText(chatId))
            put("title_sealed", KeystoreCryptoVault.sealText(title))
            put("body_sealed", KeystoreCryptoVault.sealText(body))
            put("route", route.take(24))
            put("priority", priority.take(16))
            put("seen", 0)
            put("created_at", System.currentTimeMillis())
        }
        writableDatabase.insertWithOnConflict("missed_alerts", null, cv, SQLiteDatabase.CONFLICT_IGNORE)
    }

    fun listUnseenAlerts(limit: Int = 50): List<MissedAlertRow> {
        val rows = mutableListOf<MissedAlertRow>()
        val cursor = readableDatabase.rawQuery(
            "SELECT event_id_hash, chat_id_sealed, title_sealed, body_sealed, route, priority, created_at FROM missed_alerts WHERE seen = 0 ORDER BY created_at DESC LIMIT ?",
            arrayOf(limit.toString())
        )
        cursor.use {
            while (it.moveToNext()) {
                rows.add(
                    MissedAlertRow(
                        eventId = it.getString(0),
                        chatId = KeystoreCryptoVault.unsealText(it.getString(1)),
                        title = KeystoreCryptoVault.unsealText(it.getString(2)),
                        body = KeystoreCryptoVault.unsealText(it.getString(3)),
                        route = it.getString(4),
                        priority = it.getString(5),
                        createdAt = it.getLong(6)
                    )
                )
            }
        }
        return rows
    }

    fun markAllAlertsSeen() {
        val cv = ContentValues().apply { put("seen", 1) }
        writableDatabase.update("missed_alerts", cv, "seen = 0", null)
    }

    fun getPendingOutboxCount(): Int {
        val now = System.currentTimeMillis()
        val cursor = readableDatabase.rawQuery(
            "SELECT COUNT(*) FROM outbox_queue WHERE status IN ('queued', 'awaiting_ack') AND expires_at > ?",
            arrayOf(now.toString())
        )
        return cursor.use { if (it.moveToFirst()) it.getInt(0) else 0 }
    }

    fun getDtnCount(): Int {
        val now = System.currentTimeMillis()
        val cursor = readableDatabase.rawQuery(
            "SELECT COUNT(*) FROM dtn_bundles WHERE expires_at > ?",
            arrayOf(now.toString())
        )
        return cursor.use { if (it.moveToFirst()) it.getInt(0) else 0 }
    }

    fun updateTransferOffset(transferId: String, direction: String, totalBytes: Long, offset: Long, sha256: String) {
        val cv = ContentValues().apply {
            put("transfer_id", KeystoreCryptoVault.hashOpaqueTag("tx:$transferId", 24))
            put("direction", direction.take(12))
            put("total_bytes", totalBytes)
            put("confirmed_offset", offset)
            put("expected_sha256", sha256.take(64))
            put("status", if (offset >= totalBytes) "completed" else "active")
            put("updated_at", System.currentTimeMillis())
        }
        writableDatabase.insertWithOnConflict("transfer_checkpoints", null, cv, SQLiteDatabase.CONFLICT_REPLACE)
    }

    fun getTransferOffset(transferId: String): Long {
        val txHash = KeystoreCryptoVault.hashOpaqueTag("tx:$transferId", 24)
        val cursor = readableDatabase.rawQuery(
            "SELECT confirmed_offset FROM transfer_checkpoints WHERE transfer_id = ?",
            arrayOf(txHash)
        )
        return cursor.use { if (it.moveToFirst()) it.getLong(0) else 0L }
    }

    fun pruneExpired(): Int {
        val now = System.currentTimeMillis()
        var removed = 0
        removed += writableDatabase.delete("dtn_bundles", "expires_at <= ?", arrayOf(now.toString()))
        removed += writableDatabase.delete("outbox_queue", "expires_at <= ?", arrayOf(now.toString()))
        removed += writableDatabase.delete("seen_packets", "expires_at <= ?", arrayOf(now.toString()))
        val oldAlertsCutoff = now - ALERT_RETENTION_MS
        removed += writableDatabase.delete("missed_alerts", "created_at <= ?", arrayOf(oldAlertsCutoff.toString()))
        removed += writableDatabase.delete("delivery_receipts", "acked_at <= ?", arrayOf(oldAlertsCutoff.toString()))
        removed += writableDatabase.delete("transfer_checkpoints", "updated_at <= ?", arrayOf(oldAlertsCutoff.toString()))
        return removed
    }
}
