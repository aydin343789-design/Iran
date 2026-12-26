package ir.iran.mesh

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper

/**
 * Persistent Android SQLite database for Store-and-Forward DTN bundles,
 * undelivered outbound queue, resumable file transfer chunks, and dedup cache.
 * Survives app kills, background eviction, and full phone reboots.
 */
class MeshDatabase(context: Context) : SQLiteOpenHelper(context, DB_NAME, null, DB_VERSION) {

    companion object {
        const val DB_NAME = "iran_mesh_store_v1.db"
        const val DB_VERSION = 1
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
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
        // Additive schema migrations go here without wiping undelivered queue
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
        return removed
    }
}
