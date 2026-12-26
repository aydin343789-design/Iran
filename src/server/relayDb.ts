/**
 * Persistent SQLite storage for the Iran Blind Mesh / DTN / Nostr relay server.
 * Uses Node.js built-in node:sqlite (DatabaseSync) with WAL mode and 100%
 * parameterized prepared statements. Stores ZERO plaintext — only opaque
 * ciphertext envelopes, Ed25519-signed DTN bundles, dedup keys, and counters.
 */
import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import path from 'node:path';
import { ed25519 } from '@noble/curves/ed25519.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { base64UrlToBytes, bytesToHex, utf8ToBytes } from '../core/encoding.ts';

export interface PersistedRelayBundle {
  id: string;
  version: number;
  service: 'meshms' | 'channel' | 'social' | 'asset';
  senderSid: string;
  recipientTag: string;
  size: number;
  priority: number;
  createdAt: number;
  expiresAt: number;
  manifestJson: string;
  payloadB64: string;
}

export interface PersistedBlindEnvelope {
  id: string;
  topic: string;
  wire: string;
  sizeBytes: number;
  ts: number;
  expiresAt: number;
}

export interface RelayMetrics {
  packetsForwarded: number;
  duplicatesSuppressed: number;
  nostrEventsRelayed: number;
  bundlesRejected: number;
}

const VALID_SERVICES = new Set(['meshms', 'channel', 'social', 'asset']);
export const RELAY_MAX_DTN_BUNDLES = 600;
export const RELAY_MAX_DTN_BYTES = 256 * 1024;
export const RELAY_MAX_TOTAL_BYTES = 64 * 1024 * 1024; // 64 MiB server cap
export const RELAY_MAX_TTL_MS = 31 * 24 * 60 * 60 * 1000;
export const RELAY_MAILBOX_MAX_PER_TOPIC = 80;
export const RELAY_ENVELOPE_TTL_MS = 48 * 60 * 60 * 1000;
export const RELAY_MAX_WIRE_BYTES = 64 * 1024;

function resolveSafeDbPath(baseDir: string, requested?: string): string {
  const safeBase = path.resolve(baseDir);
  if (!requested) return path.join(safeBase, 'iran-relay.sqlite');
  const candidate = path.resolve(safeBase, requested);
  if (!candidate.startsWith(safeBase + path.sep)) {
    throw new Error('RELAY_DB_PATH must stay inside the data directory.');
  }
  return candidate;
}

function canonicalManifestInput(m: {
  id: string;
  version: number;
  service: string;
  senderSid: string;
  recipientTag: string;
  size: number;
  hash: string;
  priority: number;
  createdAt: number;
  expiresAt: number;
  pk: string;
}): Uint8Array {
  return utf8ToBytes(
    JSON.stringify([
      'pasargad-rhizome-v1',
      m.id,
      m.version,
      m.service,
      m.senderSid,
      m.recipientTag,
      m.size,
      m.hash,
      m.priority,
      m.createdAt,
      m.expiresAt,
      m.pk,
    ])
  );
}

/** Server-side cryptographic verification for incoming DTN bundles (prevents relay poisoning). */
export function verifyRelayBundle(
  bundle: PersistedRelayBundle,
  now = Date.now()
): { ok: true; priority: number; createdAt: number } | { ok: false; reason: string } {
  if (!bundle || typeof bundle.id !== 'string' || !/^[a-f0-9]{64}$/.test(bundle.id)) {
    return { ok: false, reason: 'INVALID_BID' };
  }
  if (!Number.isSafeInteger(bundle.version) || bundle.version < 1) {
    return { ok: false, reason: 'INVALID_VERSION' };
  }
  if (!VALID_SERVICES.has(bundle.service)) {
    return { ok: false, reason: 'INVALID_SERVICE' };
  }
  if (!Number.isSafeInteger(bundle.size) || bundle.size < 0 || bundle.size > RELAY_MAX_DTN_BYTES) {
    return { ok: false, reason: 'SIZE_OUT_OF_RANGE' };
  }
  if (!Number.isSafeInteger(bundle.expiresAt) || bundle.expiresAt <= now) {
    return { ok: false, reason: 'EXPIRED' };
  }
  if (bundle.expiresAt > now + RELAY_MAX_TTL_MS + 60_000) {
    return { ok: false, reason: 'TTL_TOO_LONG' };
  }
  if (typeof bundle.manifestJson !== 'string' || bundle.manifestJson.length > 4096) {
    return { ok: false, reason: 'INVALID_MANIFEST' };
  }
  if (typeof bundle.payloadB64 !== 'string' || bundle.payloadB64.length > RELAY_MAX_DTN_BYTES * 2) {
    return { ok: false, reason: 'INVALID_PAYLOAD' };
  }

  let manifest: {
    id: string;
    version: number;
    service: string;
    senderSid: string;
    recipientTag: string;
    size: number;
    hash: string;
    priority: number;
    createdAt: number;
    expiresAt: number;
    pk: string;
    sig: string;
  };
  try {
    manifest = JSON.parse(bundle.manifestJson);
  } catch {
    return { ok: false, reason: 'MALFORMED_MANIFEST' };
  }

  if (
    manifest.id !== bundle.id ||
    manifest.version !== bundle.version ||
    manifest.service !== bundle.service ||
    manifest.size !== bundle.size ||
    manifest.expiresAt !== bundle.expiresAt
  ) {
    return { ok: false, reason: 'MANIFEST_MISMATCH' };
  }

  let payloadBytes: Uint8Array;
  try {
    payloadBytes = base64UrlToBytes(bundle.payloadB64);
  } catch {
    return { ok: false, reason: 'BAD_PAYLOAD_ENCODING' };
  }
  if (payloadBytes.length !== manifest.size) {
    return { ok: false, reason: 'PAYLOAD_SIZE_MISMATCH' };
  }
  const actualHash = bytesToHex(sha256(payloadBytes));
  if (actualHash !== manifest.hash) {
    return { ok: false, reason: 'PAYLOAD_HASH_MISMATCH' };
  }

  try {
    const valid = ed25519.verify(
      base64UrlToBytes(manifest.sig),
      canonicalManifestInput(manifest),
      base64UrlToBytes(manifest.pk)
    );
    if (!valid) return { ok: false, reason: 'INVALID_SIGNATURE' };
  } catch {
    return { ok: false, reason: 'INVALID_SIGNATURE' };
  }

  const priority = Number.isSafeInteger(manifest.priority) ? Math.max(0, Math.min(3, manifest.priority)) : 1;
  const createdAt = Number.isSafeInteger(manifest.createdAt) ? manifest.createdAt : now;
  return { ok: true, priority, createdAt };
}

export class PersistentRelayDb {
  readonly dbPath: string;
  private db: DatabaseSync;

  constructor(options?: { dataDir?: string; dbFileName?: string }) {
    const dataDir = path.resolve(options?.dataDir || path.join(process.cwd(), 'data'));
    fs.mkdirSync(dataDir, { recursive: true });
    this.dbPath = resolveSafeDbPath(dataDir, options?.dbFileName);
    this.db = new DatabaseSync(this.dbPath);
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec('PRAGMA synchronous = NORMAL;');
    this.initSchema();
  }

  private initSchema() {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS dtn_bundles (
        id TEXT PRIMARY KEY,
        version INTEGER NOT NULL,
        service TEXT NOT NULL,
        sender_sid TEXT NOT NULL,
        recipient_tag TEXT NOT NULL,
        size INTEGER NOT NULL,
        priority INTEGER NOT NULL DEFAULT 1,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        manifest_json TEXT NOT NULL,
        payload_b64 TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_dtn_expires ON dtn_bundles(expires_at);
      CREATE INDEX IF NOT EXISTS idx_dtn_recipient ON dtn_bundles(recipient_tag);

      CREATE TABLE IF NOT EXISTS blind_envelopes (
        id TEXT PRIMARY KEY,
        topic TEXT NOT NULL,
        wire TEXT NOT NULL,
        size_bytes INTEGER NOT NULL,
        ts INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_env_topic_ts ON blind_envelopes(topic, ts);
      CREATE INDEX IF NOT EXISTS idx_env_expires ON blind_envelopes(expires_at);

      CREATE TABLE IF NOT EXISTS seen_packets (
        dedup_key TEXT PRIMARY KEY,
        expires_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_seen_expires ON seen_packets(expires_at);

      CREATE TABLE IF NOT EXISTS relay_metrics (
        name TEXT PRIMARY KEY,
        value INTEGER NOT NULL DEFAULT 0
      );
    `);

    const seedMetric = this.db.prepare(
      'INSERT OR IGNORE INTO relay_metrics (name, value) VALUES (?, 0)'
    );
    for (const name of ['packets_forwarded', 'duplicates_suppressed', 'nostr_events_relayed', 'bundles_rejected']) {
      seedMetric.run(name);
    }
  }

  incrementMetric(name: 'packets_forwarded' | 'duplicates_suppressed' | 'nostr_events_relayed' | 'bundles_rejected', by = 1) {
    this.db.prepare('UPDATE relay_metrics SET value = value + ? WHERE name = ?').run(by, name);
  }

  getMetrics(): RelayMetrics {
    const rows = this.db.prepare('SELECT name, value FROM relay_metrics').all() as Array<{ name: string; value: number }>;
    const map = new Map(rows.map((r) => [r.name, Number(r.value || 0)]));
    return {
      packetsForwarded: map.get('packets_forwarded') || 0,
      duplicatesSuppressed: map.get('duplicates_suppressed') || 0,
      nostrEventsRelayed: map.get('nostr_events_relayed') || 0,
      bundlesRejected: map.get('bundles_rejected') || 0,
    };
  }

  /** Atomic duplicate check + mark. Returns true if ALREADY seen (duplicate). */
  checkAndMarkSeen(dedupKey: string, ttlMs = 10 * 60 * 1000, now = Date.now()): boolean {
    const cleanKey = dedupKey.slice(0, 128);
    const existing = this.db
      .prepare('SELECT expires_at FROM seen_packets WHERE dedup_key = ?')
      .get(cleanKey) as { expires_at: number } | undefined;
    if (existing && existing.expires_at > now) {
      return true;
    }
    this.db
      .prepare('INSERT OR REPLACE INTO seen_packets (dedup_key, expires_at) VALUES (?, ?)')
      .run(cleanKey, now + ttlMs);
    return false;
  }

  putBlindEnvelope(topic: string, id: string, wire: string, now = Date.now()): { stored: boolean; duplicate: boolean } {
    const cleanTopic = topic.slice(0, 128);
    const cleanId = id.slice(0, 64);
    const sizeBytes = utf8ToBytes(wire).length;
    if (!cleanTopic || !cleanId || !wire || sizeBytes > RELAY_MAX_WIRE_BYTES) {
      return { stored: false, duplicate: false };
    }
    if (this.checkAndMarkSeen(`pub:${cleanId}`, RELAY_ENVELOPE_TTL_MS, now)) {
      this.incrementMetric('duplicates_suppressed');
      return { stored: false, duplicate: true };
    }
    this.db
      .prepare(
        'INSERT OR REPLACE INTO blind_envelopes (id, topic, wire, size_bytes, ts, expires_at) VALUES (?, ?, ?, ?, ?, ?)'
      )
      .run(cleanId, cleanTopic, wire, sizeBytes, now, now + RELAY_ENVELOPE_TTL_MS);

    // Trim topic overflow (keep newest N)
    this.db
      .prepare(
        `DELETE FROM blind_envelopes
         WHERE topic = ? AND id NOT IN (
           SELECT id FROM blind_envelopes WHERE topic = ? ORDER BY ts DESC LIMIT ?
         )`
      )
      .run(cleanTopic, cleanTopic, RELAY_MAILBOX_MAX_PER_TOPIC);

    this.incrementMetric('packets_forwarded');
    return { stored: true, duplicate: false };
  }

  getEnvelopesForTopic(topic: string, now = Date.now()): PersistedBlindEnvelope[] {
    const rows = this.db
      .prepare(
        `SELECT id, topic, wire, size_bytes AS sizeBytes, ts, expires_at AS expiresAt
         FROM blind_envelopes
         WHERE topic = ? AND expires_at > ?
         ORDER BY ts ASC
         LIMIT ?`
      )
      .all(topic.slice(0, 128), now, RELAY_MAILBOX_MAX_PER_TOPIC) as unknown as PersistedBlindEnvelope[];
    return rows;
  }

  putDtnBundle(bundle: PersistedRelayBundle, now = Date.now()): { accepted: boolean; reason?: string } {
    const check = verifyRelayBundle(bundle, now);
    if (!check.ok) {
      this.incrementMetric('bundles_rejected');
      return { accepted: false, reason: check.reason };
    }

    const existing = this.db
      .prepare('SELECT version, expires_at FROM dtn_bundles WHERE id = ?')
      .get(bundle.id) as { version: number; expires_at: number } | undefined;
    if (existing && existing.expires_at > now && existing.version >= bundle.version) {
      return { accepted: false, reason: 'STALE_OR_DUPLICATE_VERSION' };
    }

    this.prune(now);

    // Enforce global count and byte caps (evict lowest priority, then earliest expiry)
    let countRow = this.db.prepare('SELECT COUNT(*) AS cnt, COALESCE(SUM(size), 0) AS total FROM dtn_bundles').get() as {
      cnt: number;
      total: number;
    };
    while (
      !existing &&
      (countRow.cnt >= RELAY_MAX_DTN_BUNDLES || countRow.total + bundle.size > RELAY_MAX_TOTAL_BYTES)
    ) {
      const victim = this.db
        .prepare('SELECT id, size FROM dtn_bundles ORDER BY priority ASC, expires_at ASC LIMIT 1')
        .get() as { id: string; size: number } | undefined;
      if (!victim) break;
      this.db.prepare('DELETE FROM dtn_bundles WHERE id = ?').run(victim.id);
      countRow = { cnt: countRow.cnt - 1, total: Math.max(0, countRow.total - victim.size) };
    }

    this.db
      .prepare(
        `INSERT OR REPLACE INTO dtn_bundles
         (id, version, service, sender_sid, recipient_tag, size, priority, created_at, expires_at, manifest_json, payload_b64)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        bundle.id,
        bundle.version,
        bundle.service,
        String(bundle.senderSid || '').slice(0, 64),
        String(bundle.recipientTag || '*').slice(0, 128),
        bundle.size,
        check.priority,
        check.createdAt,
        bundle.expiresAt,
        bundle.manifestJson,
        bundle.payloadB64
      );
    this.incrementMetric('packets_forwarded');
    return { accepted: true };
  }

  getDtnBundle(id: string, now = Date.now()): PersistedRelayBundle | undefined {
    if (!/^[a-f0-9]{64}$/.test(id)) return undefined;
    const row = this.db
      .prepare(
        `SELECT id, version, service, sender_sid AS senderSid, recipient_tag AS recipientTag,
                size, priority, created_at AS createdAt, expires_at AS expiresAt,
                manifest_json AS manifestJson, payload_b64 AS payloadB64
         FROM dtn_bundles
         WHERE id = ? AND expires_at > ?`
      )
      .get(id, now) as unknown as PersistedRelayBundle | undefined;
    return row;
  }

  listDtnInventory(now = Date.now()): Array<{ id: string; version: number; service: string; size: number; expiresAt: number; priority: number }> {
    this.prune(now);
    return this.db
      .prepare(
        `SELECT id, version, service, size, expires_at AS expiresAt, priority
         FROM dtn_bundles
         WHERE expires_at > ?
         ORDER BY priority DESC, created_at DESC
         LIMIT ?`
      )
      .all(now, RELAY_MAX_DTN_BUNDLES) as Array<{
      id: string;
      version: number;
      service: string;
      size: number;
      expiresAt: number;
      priority: number;
    }>;
  }

  prune(now = Date.now()): { expiredBundles: number; expiredEnvelopes: number; expiredSeen: number } {
    const b = this.db.prepare('DELETE FROM dtn_bundles WHERE expires_at <= ?').run(now);
    const e = this.db.prepare('DELETE FROM blind_envelopes WHERE expires_at <= ?').run(now);
    const s = this.db.prepare('DELETE FROM seen_packets WHERE expires_at <= ?').run(now);
    return {
      expiredBundles: Number(b.changes || 0),
      expiredEnvelopes: Number(e.changes || 0),
      expiredSeen: Number(s.changes || 0),
    };
  }

  getStats(now = Date.now()) {
    const dtn = this.db
      .prepare('SELECT COUNT(*) AS cnt, COALESCE(SUM(size), 0) AS bytes FROM dtn_bundles WHERE expires_at > ?')
      .get(now) as { cnt: number; bytes: number };
    const env = this.db
      .prepare('SELECT COUNT(*) AS cnt, COUNT(DISTINCT topic) AS topics FROM blind_envelopes WHERE expires_at > ?')
      .get(now) as { cnt: number; topics: number };
    const seen = this.db
      .prepare('SELECT COUNT(*) AS cnt FROM seen_packets WHERE expires_at > ?')
      .get(now) as { cnt: number };
    return {
      persistent: true,
      engine: 'sqlite-wal',
      activeDtnBundles: Number(dtn.cnt || 0),
      dtnStorageBytes: Number(dtn.bytes || 0),
      persistedEnvelopes: Number(env.cnt || 0),
      blindTopics: Number(env.topics || 0),
      seenCacheEntries: Number(seen.cnt || 0),
      ...this.getMetrics(),
    };
  }

  close() {
    this.db.close();
  }
}
