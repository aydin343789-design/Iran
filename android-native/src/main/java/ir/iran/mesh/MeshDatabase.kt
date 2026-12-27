package ir.iran.mesh

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper

/**
 * Persistent Android SQLite database (WAL mode, v3) for Store-and-Forward DTN bundles,
 * exponential-backoff outbound queue, delivery receipts, resumable file transfer
 * checkpoints, missed offline alerts, and duplicate suppression cache.
 */
class MeshDatabase(context: Context) : SQLiteOpenHelper(context, DB_NAME, null, DB_VERSION) {

    companion object {
        const val DB_NAME = "iran_mesh_store_v1.db"
        const val DB_VERSION = 3
        private const val MAX_RETRY_BACKOFF_MS = 30L * 60L * 1000L // 30 minutes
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
        val originNodeId: String,
        val recipientNodeId: String,
        val medium: String,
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
                manifest_json TEXT NOT NULL,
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
                last_error TEXT,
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

        createMissedAlertsTable(db)
        createDeliveryReceiptsTable(db)
    }

    private fun createMissedAlertsTable(db: SQLiteDatabase) {
        db.execSQL("""
            CREATE TABLE IF NOT EXISTS missed_alerts (
                event_id TEXT PRIMARY KEY,
                chat_id TEXT NOT NULL,
                title TEXT NOT NULL,
                body TEXT NOT NULL,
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
                packet_id TEXT PRIMARY KEY,
                origin_node_id TEXT NOT NULL,
                recipient_node_id TEXT NOT NULL,
                medium TEXT NOT NULL,
                acked_at INTEGER NOT NULL
            )
        """)
        db.execSQL("CREATE INDEX IF NOT EXISTS idx_receipts_origin ON delivery_receipts(origin_node_id, acked_at)")
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
        if (oldVersion < 2) {
            createMissedAlertsTable(db)
        }
        if (oldVersion < 3) {
            createDeliveryReceiptsTable(db)
            db.execSQL("CREATE INDEX IF NOT EXISTS idx_dtn_recipient ON dtn_bundles(recipient_tag)")
            db.execSQL("CREATE INDEX IF NOT EXISTS idx_outbox_status_retry ON outbox_queue(status, next_retry_at, priority)")
        }
    }

    fun markSeenIfNew(dedupKey: String, ttlMs: Long = 3_600_000L): Boolean {
        val now = System.currentTimeMillis()
        val cursor = readableDatabase.rawQuery(
            "SELECT expires_at FROM seen_packets WHERE dedup_key = ?",
            arrayOf(dedupKey)
        )
        val alreadySeen = cursor.use { it.moveToFirst() && it.getLong(0) > now }
        if (alreadySeen) return false
        val cv = ContentValues().apply {
            put("dedup_key", dedupKey)
            put("expires_at", now + ttlMs)
        }
        writableDatabase.insertWithOnConflict("seen_packets", null, cv, SQLiteDatabase.CONFLICT_REPLACE)
        return true
    }

    // -------------------------------------------------------------------------
    // Store-and-Forward Outbox Queue with Exponential Backoff & ACK Pruning
    // -------------------------------------------------------------------------
    fun enqueueOutbox(
        id: String,
        mailboxTag: String,
        wireCipher: String,
        priority: Int = 1,
        policy: String = "keep-until-ack",
        ttlMs: Long = 7L * 24 * 60 * 60 * 1000
    ) {
        val now = System.currentTimeMillis()
        val cv = ContentValues().apply {
            put("id", id)
            put("mailbox_tag", mailboxTag)
            put("wire_cipher", wireCipher)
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
            "SELECT id, mailbox_tag, wire_cipher, priority, retry_count FROM outbox_queue WHERE status = 'queued' AND next_retry_at <= ? ORDER BY priority DESC, created_at ASC LIMIT ?",
            arrayOf(now.toString(), limit.toString())
        )
        cursor.use {
            while (it.moveToNext()) {
                rows.add(
                    OutboxRow(
                        id = it.getString(0),
                        mailboxTag = it.getString(1),
                        wireCipher = it.getString(2),
                        priority = it.getInt(3),
                        retryCount = it.getInt(4)
                    )
                )
            }
        }
        return rows
    }

    fun markOutboxDelivered(id: String) {
        val cv = ContentValues().apply {
            put("status", "delivered")
            put("last_error", null as String?)
        }
        writableDatabase.update("outbox_queue", cv, "id = ?", arrayOf(id))
    }

    fun markOutboxRetry(id: String, error: String) {
        val cursor = readableDatabase.rawQuery(
            "SELECT retry_count FROM outbox_queue WHERE id = ?",
            arrayOf(id)
        )
        val currentRetries = cursor.use { if (it.moveToFirst()) it.getInt(0) else 0 }
        val nextRetries = currentRetries + 1
        val delayMs = (5_000L * (1L shl nextRetries.coerceAtMost(9))).coerceAtMost(MAX_RETRY_BACKOFF_MS)
        val cv = ContentValues().apply {
            put("retry_count", nextRetries)
            put("next_retry_at", System.currentTimeMillis() + delayMs)
            put("last_error", error.take(160))
        }
        writableDatabase.update("outbox_queue", cv, "id = ?", arrayOf(id))
    }

    fun recordDeliveryReceipt(packetId: String, originNodeId: String, recipientNodeId: String, medium: String) {
        val now = System.currentTimeMillis()
        val cv = ContentValues().apply {
            put("packet_id", packetId)
            put("origin_node_id", originNodeId)
            put("recipient_node_id", recipientNodeId)
            put("medium", medium)
            put("acked_at", now)
        }
        writableDatabase.beginTransaction()
        try {
            writableDatabase.insertWithOnConflict("delivery_receipts", null, cv, SQLiteDatabase.CONFLICT_REPLACE)
            val delivered = ContentValues().apply { put("status", "delivered") }
            writableDatabase.update("outbox_queue", delivered, "id = ? OR id LIKE ?", arrayOf(packetId, "%:$packetId"))
            writableDatabase.setTransactionSuccessful()
        } finally {
            writableDatabase.endTransaction()
        }
    }

    fun getDeliveryReceipt(packetId: String): DeliveryReceiptRow? {
        val cursor = readableDatabase.rawQuery(
            "SELECT packet_id, origin_node_id, recipient_node_id, medium, acked_at FROM delivery_receipts WHERE packet_id = ?",
            arrayOf(packetId)
        )
        return cursor.use {
            if (it.moveToFirst()) {
                DeliveryReceiptRow(it.getString(0), it.getString(1), it.getString(2), it.getString(3), it.getLong(4))
            } else null
        }
    }

    // -------------------------------------------------------------------------
    // DTN Bundle Storage (Serval Rhizome-style Store-and-Forward)
    // -------------------------------------------------------------------------
    fun saveDtnBundle(bundle: DtnBundleRow) {
        val cv = ContentValues().apply {
            put("id", bundle.id)
            put("version", bundle.version)
            put("service", bundle.service)
            put("recipient_tag", bundle.recipientTag)
            put("priority", bundle.priority)
            put("size_bytes", bundle.sizeBytes)
            put("expires_at", bundle.expiresAt)
            put("manifest_json", bundle.manifestJson)
            put("payload_blob", bundle.payloadBlob)
        }
        writableDatabase.insertWithOnConflict("dtn_bundles", null, cv, SQLiteDatabase.CONFLICT_REPLACE)
    }

    fun getDtnBundle(id: String): DtnBundleRow? {
        val now = System.currentTimeMillis()
        val cursor = readableDatabase.rawQuery(
            "SELECT id, version, service, recipient_tag, priority, size_bytes, expires_at, manifest_json, payload_blob FROM dtn_bundles WHERE id = ? AND expires_at > ?",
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
                    manifestJson = it.getString(7),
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

    fun recordMissedAlert(
        eventId: String,
        chatId: String,
        title: String,
        body: String,
        route: String,
        priority: String
    ) {
        val cv = ContentValues().apply {
            put("event_id", eventId)
            put("chat_id", chatId)
            put("title", title)
            put("body", body)
            put("route", route)
            put("priority", priority)
            put("seen", 0)
            put("created_at", System.currentTimeMillis())
        }
        writableDatabase.insertWithOnConflict("missed_alerts", null, cv, SQLiteDatabase.CONFLICT_IGNORE)
    }

    fun listUnseenAlerts(limit: Int = 50): List<MissedAlertRow> {
        val rows = mutableListOf<MissedAlertRow>()
        val cursor = readableDatabase.rawQuery(
            "SELECT event_id, chat_id, title, body, route, priority, created_at FROM missed_alerts WHERE seen = 0 ORDER BY created_at DESC LIMIT ?",
            arrayOf(limit.toString())
        )
        cursor.use {
            while (it.moveToNext()) {
                rows.add(
                    MissedAlertRow(
                        eventId = it.getString(0),
                        chatId = it.getString(1),
                        title = it.getString(2),
                        body = it.getString(3),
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
        val cursor = readableDatabase.rawQuery("SELECT COUNT(*) FROM outbox_queue WHERE status = 'queued'", null)
        return cursor.use { if (it.moveToFirst()) it.getInt(0) else 0 }
    }

    fun getDtnCount(): Int {
        val now = System.currentTimeMillis()
        val cursor = readableDatabase.rawQuery("SELECT COUNT(*) FROM dtn_bundles WHERE expires_at > ?", arrayOf(now.toString()))
        return cursor.use { if (it.moveToFirst()) it.getInt(0) else 0 }
    }

    fun updateTransferOffset(transferId: String, direction: String, totalBytes: Long, offset: Long, sha256: String) {
        val cv = ContentValues().apply {
            put("transfer_id", transferId)
            put("direction", direction)
            put("total_bytes", totalBytes)
            put("confirmed_offset", offset)
            put("expected_sha256", sha256)
            put("status", if (offset >= totalBytes) "completed" else "active")
            put("updated_at", System.currentTimeMillis())
        }
        writableDatabase.insertWithOnConflict("transfer_checkpoints", null, cv, SQLiteDatabase.CONFLICT_REPLACE)
    }

    fun getTransferOffset(transferId: String): Long {
        val cursor = readableDatabase.rawQuery(
            "SELECT confirmed_offset FROM transfer_checkpoints WHERE transfer_id = ?",
            arrayOf(transferId)
        )
        return cursor.use { if (it.moveToFirst()) it.getLong(0) else 0L }
    }

    fun pruneExpired(): Int {
        val now = System.currentTimeMillis()
        var removed = 0
        removed += writableDatabase.delete("dtn_bundles", "expires_at <= ?", arrayOf(now.toString()))
        removed += writableDatabase.delete(
            "outbox_queue",
            "policy = 'ttl-expire' AND expires_at <= ? AND status != 'delivered'",
            arrayOf(now.toString())
        )
        removed += writableDatabase.delete("seen_packets", "expires_at <= ?", arrayOf(now.toString()))
        val oldAlertsCutoff = now - 30L * 24 * 60 * 60 * 1000L
        removed += writableDatabase.delete("missed_alerts", "seen = 1 AND created_at <= ?", arrayOf(oldAlertsCutoff.toString()))
        removed += writableDatabase.delete("delivery_receipts", "acked_at <= ?", arrayOf(oldAlertsCutoff.toString()))
        return removed
    }
}
