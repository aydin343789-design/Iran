/**
 * Persistent SQLite storage for the Iran Blind Mesh / DTN / Nostr relay server.
 * Uses Node.js built-in node:sqlite (DatabaseSync) with WAL mode and 100%
 * parameterized prepared statements. Stores ZERO plaintext — only opaque
 * ciphertext envelopes, Ed25519-signed DTN bundles, dedup keys, and counters.
 */
import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { ed25519 } from '@noble/curves/ed25519.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { base64UrlToBytes, bytesToHex, utf8ToBytes } from '../core/encoding.ts';
import {
  CHANNEL_ID_RE,
  validateUsernameFormat,
  verifyChannelSubscription,
  verifyUsernameClaim,
  type SignedChannelSubscription,
  type SignedUsernameClaim,
} from '../core/usernameRegistry.ts';
import { verifyDeliveryReceipt, type MeshDeliveryReceipt, type MeshMedium } from '../core/meshRouter.ts';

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

      CREATE TABLE IF NOT EXISTS username_claims (
        username TEXT PRIMARY KEY,
        pubkey TEXT UNIQUE NOT NULL,
        created_at INTEGER NOT NULL,
        sig TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS channel_subscribers (
        channel_id TEXT NOT NULL,
        pubkey TEXT NOT NULL,
        active INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        sig TEXT NOT NULL,
        PRIMARY KEY (channel_id, pubkey)
      );
      CREATE INDEX IF NOT EXISTS idx_chsub_channel_active ON channel_subscribers(channel_id, active);

      CREATE TABLE IF NOT EXISTS personal_relays (
        node_id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        region TEXT NOT NULL DEFAULT 'me',
        created_at INTEGER NOT NULL,
        built_in INTEGER NOT NULL DEFAULT 0,
        owner_token_hash TEXT
      );

      CREATE TABLE IF NOT EXISTS delivery_acks (
        packet_id TEXT PRIMARY KEY,
        sender_id TEXT NOT NULL,
        recipient_id TEXT NOT NULL,
        recipient_pubkey TEXT NOT NULL DEFAULT '',
        hop_count INTEGER NOT NULL DEFAULT 1,
        medium TEXT NOT NULL,
        acked_at INTEGER NOT NULL,
        sig TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_ack_sender ON delivery_acks(sender_id, acked_at);
    `);

    // Safe migration for pre-existing databases created before owner_token_hash / recipient_pubkey existed
    try {
      const cols = this.db.prepare('PRAGMA table_info(personal_relays)').all() as Array<{ name: string }>;
      if (!cols.some((c) => c.name === 'owner_token_hash')) {
        this.db.exec('ALTER TABLE personal_relays ADD COLUMN owner_token_hash TEXT');
      }
      const ackCols = this.db.prepare('PRAGMA table_info(delivery_acks)').all() as Array<{ name: string }>;
      if (!ackCols.some((c) => c.name === 'recipient_pubkey')) {
        this.db.exec("ALTER TABLE delivery_acks ADD COLUMN recipient_pubkey TEXT NOT NULL DEFAULT ''");
      }
    } catch { /* ignore if table just created */ }

    const seedMetric = this.db.prepare(
      'INSERT OR IGNORE INTO relay_metrics (name, value) VALUES (?, 0)'
    );
    for (const name of ['packets_forwarded', 'duplicates_suppressed', 'nostr_events_relayed', 'bundles_rejected']) {
      seedMetric.run(name);
    }

    const seedRelay = this.db.prepare(
      'INSERT OR IGNORE INTO personal_relays (node_id, name, region, created_at, built_in) VALUES (?, ?, ?, ?, 1)'
    );
    const now = Date.now();
    const builtInRelays: Array<[string, string, string]> = [
      ['iran-tehran', 'رله شخصی تهران (اصلی)', 'me'],
      ['iran-mashhad', 'رله شخصی مشهد (شرق)', 'me'],
      ['iran-isfahan', 'رله شخصی اصفهان (مرکز)', 'me'],
      ['iran-shiraz', 'رله شخصی شیراز (جنوب)', 'me'],
      ['iran-tabriz', 'رله شخصی تبریز (شمال‌غرب)', 'me'],
      ['iran-ahvaz', 'رله شخصی اهواز (جنوب‌غرب)', 'me'],
      ['iran-rasht', 'رله شخصی رشت (شمال)', 'me'],
      ['iran-karaj', 'رله شخصی کرج (البرز)', 'me'],
      ['iran-yazd', 'رله شخصی یزد (فلات مرکزی)', 'me'],
      ['iran-kerman', 'رله شخصی کرمان (جنوب‌شرق)', 'me'],
      ['iran-bandar', 'رله شخصی بندرعباس (خلیج فارس)', 'me'],
      ['iran-kermanshah', 'رله شخصی کرمانشاه (غرب)', 'me'],
    ];
    for (const [id, name, region] of builtInRelays) {
      seedRelay.run(id, name, region, now);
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

  prune(now = Date.now()): { expiredBundles: number; expiredEnvelopes: number; expiredSeen: number; expiredAcks: number } {
    const b = this.db.prepare('DELETE FROM dtn_bundles WHERE expires_at <= ?').run(now);
    const e = this.db.prepare('DELETE FROM blind_envelopes WHERE expires_at <= ?').run(now);
    const s = this.db.prepare('DELETE FROM seen_packets WHERE expires_at <= ?').run(now);
    const a = this.db.prepare('DELETE FROM delivery_acks WHERE acked_at <= ?').run(now - 30 * 24 * 60 * 60 * 1000);
    return {
      expiredBundles: Number(b.changes || 0),
      expiredEnvelopes: Number(e.changes || 0),
      expiredSeen: Number(s.changes || 0),
      expiredAcks: Number(a.changes || 0),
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

  // -------------------------------------------------------------------------
  // Globally Unique Username Registry (Ed25519-signed, zero private info)
  // -------------------------------------------------------------------------
  lookupUsername(rawUsername: string): { username: string; ed25519Public: string; createdAt: number } | null {
    const fmt = validateUsernameFormat(rawUsername);
    if (!fmt.ok) return null;
    const row = this.db
      .prepare('SELECT username, pubkey AS ed25519Public, created_at AS createdAt FROM username_claims WHERE username = ?')
      .get(fmt.username) as { username: string; ed25519Public: string; createdAt: number } | undefined;
    return row || null;
  }

  lookupUsernameByPubkey(pubkey: string): { username: string; ed25519Public: string; createdAt: number } | null {
    const row = this.db
      .prepare('SELECT username, pubkey AS ed25519Public, created_at AS createdAt FROM username_claims WHERE pubkey = ?')
      .get(pubkey) as { username: string; ed25519Public: string; createdAt: number } | undefined;
    return row || null;
  }

  claimUsername(claim: SignedUsernameClaim):
    | { ok: true; username: string; ed25519Public: string; createdAt: number }
    | { ok: false; code: 'INVALID_CLAIM' | 'USERNAME_TAKEN' | 'STALE_CLAIM'; error: string } {
    const fmt = validateUsernameFormat(claim?.username || '');
    if (!fmt.ok) return { ok: false, code: 'INVALID_CLAIM', error: fmt.error };
    if (!verifyUsernameClaim(claim)) {
      return { ok: false, code: 'INVALID_CLAIM', error: 'امضای دیجیتال شناسه نامعتبر است.' };
    }
    const existingByName = this.db
      .prepare('SELECT username, pubkey, created_at AS createdAt FROM username_claims WHERE username = ?')
      .get(fmt.username) as { username: string; pubkey: string; createdAt: number } | undefined;
    if (existingByName && existingByName.pubkey !== claim.ed25519Public) {
      return { ok: false, code: 'USERNAME_TAKEN', error: 'این شناسه کاربری قبلاً توسط شخص دیگری ثبت شده است.' };
    }
    const existingByPub = this.db
      .prepare('SELECT username, created_at AS createdAt FROM username_claims WHERE pubkey = ?')
      .get(claim.ed25519Public) as { username: string; createdAt: number } | undefined;
    if (existingByPub && existingByPub.createdAt > claim.createdAt) {
      return { ok: false, code: 'STALE_CLAIM', error: 'درخواست قدیمی‌تر از شناسه فعلی است.' };
    }
    this.db.exec('BEGIN IMMEDIATE');
    try {
      if (existingByPub && existingByPub.username !== fmt.username) {
        this.db.prepare('DELETE FROM username_claims WHERE pubkey = ?').run(claim.ed25519Public);
      }
      this.db
        .prepare('INSERT OR REPLACE INTO username_claims (username, pubkey, created_at, sig) VALUES (?, ?, ?, ?)')
        .run(fmt.username, claim.ed25519Public, claim.createdAt, claim.sig);
      this.db.exec('COMMIT');
      return { ok: true, username: fmt.username, ed25519Public: claim.ed25519Public, createdAt: claim.createdAt };
    } catch {
      try { this.db.exec('ROLLBACK'); } catch { /* noop */ }
      return { ok: false, code: 'USERNAME_TAKEN', error: 'این شناسه کاربری قبلاً ثبت شده است.' };
    }
  }

  // -------------------------------------------------------------------------
  // Real Deduplicated Channel Subscriber Counts (Ed25519-signed)
  // -------------------------------------------------------------------------
  recordChannelSubscription(sub: SignedChannelSubscription):
    | { ok: true; count: number; channelId: string }
    | { ok: false; code: 'INVALID_SUB' | 'STALE_SUB'; error: string } {
    if (!verifyChannelSubscription(sub)) {
      return { ok: false, code: 'INVALID_SUB', error: 'امضای اشتراک کانال نامعتبر است.' };
    }
    const existing = this.db
      .prepare('SELECT updated_at AS updatedAt FROM channel_subscribers WHERE channel_id = ? AND pubkey = ?')
      .get(sub.channelId, sub.ed25519Public) as { updatedAt: number } | undefined;
    if (existing && existing.updatedAt > sub.createdAt) {
      return { ok: false, code: 'STALE_SUB', error: 'رویداد اشتراک قدیمی است.' };
    }
    this.db
      .prepare(
        `INSERT OR REPLACE INTO channel_subscribers (channel_id, pubkey, active, updated_at, sig)
         VALUES (?, ?, ?, ?, ?)`
      )
      .run(sub.channelId, sub.ed25519Public, sub.active ? 1 : 0, sub.createdAt, sub.sig);
    return { ok: true, channelId: sub.channelId, count: this.getChannelSubscriberCount(sub.channelId) };
  }

  getChannelSubscriberCount(channelId: string): number {
    if (!CHANNEL_ID_RE.test(channelId)) return 0;
    const row = this.db
      .prepare('SELECT COUNT(*) AS cnt FROM channel_subscribers WHERE channel_id = ? AND active = 1')
      .get(channelId) as { cnt: number };
    return Number(row?.cnt || 0);
  }

  /** Privacy-safe: returns only the deduplicated subscriber count — never exposes member pubkeys. */
  getChannelSubscribers(channelId: string): { count: number } {
    if (!CHANNEL_ID_RE.test(channelId)) return { count: 0 };
    return { count: this.getChannelSubscriberCount(channelId) };
  }

  // -------------------------------------------------------------------------
  // Real Persistent Personal Blind Relay Nodes (HTTP Push/Pull + WS fan-out)
  // -------------------------------------------------------------------------
  listPersonalRelays(): Array<{
    nodeId: string;
    name: string;
    region: string;
    createdAt: number;
    builtIn: boolean;
    storedCount: number;
  }> {
    const rows = this.db
      .prepare(
        `SELECT r.node_id AS nodeId, r.name, r.region, r.created_at AS createdAt, r.built_in AS builtIn,
                (SELECT COUNT(*) FROM blind_envelopes e WHERE e.topic LIKE ('pr:' || r.node_id || ':%')) AS storedCount
         FROM personal_relays r
         ORDER BY r.built_in DESC, r.created_at DESC`
      )
      .all() as Array<{ nodeId: string; name: string; region: string; createdAt: number; builtIn: number; storedCount: number }>;
    return rows.map((r) => ({
      nodeId: r.nodeId,
      name: r.name,
      region: r.region,
      createdAt: r.createdAt,
      builtIn: Boolean(r.builtIn),
      storedCount: Number(r.storedCount || 0),
    }));
  }

  getPersonalRelay(nodeId: string): { nodeId: string; name: string; region: string; createdAt: number; builtIn: boolean; storedCount: number } | null {
    if (!/^[a-z0-9-]{3,48}$/.test(nodeId)) return null;
    const row = this.db
      .prepare(
        `SELECT r.node_id AS nodeId, r.name, r.region, r.created_at AS createdAt, r.built_in AS builtIn,
                (SELECT COUNT(*) FROM blind_envelopes e WHERE e.topic LIKE ('pr:' || r.node_id || ':%')) AS storedCount
         FROM personal_relays r WHERE r.node_id = ?`
      )
      .get(nodeId) as { nodeId: string; name: string; region: string; createdAt: number; builtIn: number; storedCount: number } | undefined;
    if (!row) return null;
    return {
      nodeId: row.nodeId,
      name: row.name,
      region: row.region,
      createdAt: row.createdAt,
      builtIn: Boolean(row.builtIn),
      storedCount: Number(row.storedCount || 0),
    };
  }

  createPersonalRelay(params: { name: string; region?: string; nodeId?: string }): {
    ok: true;
    relay: {
      nodeId: string;
      name: string;
      region: string;
      createdAt: number;
      builtIn: boolean;
      storedCount: number;
    };
    ownerToken: string;
  } | { ok: false; error: string } {
    const customCountRow = this.db
      .prepare('SELECT COUNT(*) AS cnt FROM personal_relays WHERE built_in = 0')
      .get() as { cnt: number };
    if (Number(customCountRow?.cnt || 0) >= 200) {
      return { ok: false, error: 'سقف مجاز رله‌های شخصی (۲۰۰ عدد) پر شده است.' };
    }
    const cleanName = String(params.name || '').trim().slice(0, 64) || 'رله شخصی';
    const allowedRegions = new Set(['me', 'eu', 'asia', 'us', 'global']);
    const region = allowedRegions.has(String(params.region || 'me')) ? String(params.region) : 'me';
    const requested = String(params.nodeId || '').toLowerCase().replace(/[^a-z0-9-]/g, '').slice(0, 32);
    const rand = crypto.randomBytes(6).toString('hex');
    const nodeId = requested && requested.length >= 4 ? `p-${requested}-${rand.slice(0, 6)}` : `p-${rand}`;
    const ownerToken = crypto.randomBytes(24).toString('base64url');
    const ownerTokenHash = crypto.createHash('sha256').update(ownerToken).digest('hex');
    const createdAt = Date.now();
    this.db
      .prepare(
        'INSERT INTO personal_relays (node_id, name, region, created_at, built_in, owner_token_hash) VALUES (?, ?, ?, ?, 0, ?)'
      )
      .run(nodeId, cleanName, region, createdAt, ownerTokenHash);
    return {
      ok: true,
      relay: { nodeId, name: cleanName, region, createdAt, builtIn: false, storedCount: 0 },
      ownerToken,
    };
  }

  deletePersonalRelay(nodeId: string, providedToken?: string, allowAdminOverride = false):
    | { ok: true }
    | { ok: false; code: 'NOT_FOUND' | 'BUILT_IN' | 'UNAUTHORIZED' } {
    if (!/^[a-z0-9-]{3,48}$/.test(nodeId)) return { ok: false, code: 'NOT_FOUND' };
    const row = this.db
      .prepare('SELECT built_in AS builtIn, owner_token_hash AS ownerTokenHash FROM personal_relays WHERE node_id = ?')
      .get(nodeId) as { builtIn: number; ownerTokenHash: string | null } | undefined;
    if (!row) return { ok: false, code: 'NOT_FOUND' };
    if (row.builtIn) return { ok: false, code: 'BUILT_IN' };

    if (!allowAdminOverride) {
      if (!row.ownerTokenHash || !providedToken) {
        return { ok: false, code: 'UNAUTHORIZED' };
      }
      const presentedHash = crypto.createHash('sha256').update(providedToken).digest('hex');
      const a = Buffer.from(row.ownerTokenHash, 'hex');
      const b = Buffer.from(presentedHash, 'hex');
      if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
        return { ok: false, code: 'UNAUTHORIZED' };
      }
    }

    this.db.prepare('DELETE FROM personal_relays WHERE node_id = ?').run(nodeId);
    this.db.prepare('DELETE FROM blind_envelopes WHERE topic LIKE ?').run(`pr:${nodeId}:%`);
    return { ok: true };
  }

  // -------------------------------------------------------------------------
  // Persistent End-to-End Delivery Receipts (Store-and-Forward ACK cache)
  // -------------------------------------------------------------------------
  recordDeliveryAck(receipt: MeshDeliveryReceipt): { ok: true } | { ok: false; reason: string } {
    if (!receipt || typeof receipt !== 'object') {
      return { ok: false, reason: 'BAD_ACK_FORMAT' };
    }
    if (!/^[a-f0-9]{6,64}$/i.test(String(receipt.packetId || ''))) {
      return { ok: false, reason: 'INVALID_PACKET_ID' };
    }
    if (
      !/^[a-f0-9]{6,32}$/i.test(String(receipt.originNodeId || '')) ||
      !/^[a-f0-9]{6,32}$/i.test(String(receipt.recipientNodeId || ''))
    ) {
      return { ok: false, reason: 'INVALID_NODE_ID' };
    }
    const allowedMedia = new Set<MeshMedium>([
      'wifi-direct', 'lan', 'webrtc-btp', 'ble-gatt', 'ws-relay', 'nostr', 'mqtt', 'broadcast',
    ]);
    if (!allowedMedia.has(receipt.medium)) {
      return { ok: false, reason: 'INVALID_MEDIUM' };
    }
    const verified = verifyDeliveryReceipt(receipt);
    if (!verified.ok) {
      this.incrementMetric('bundles_rejected');
      return verified;
    }
    this.db
      .prepare(
        `INSERT OR IGNORE INTO delivery_acks
          (packet_id, sender_id, recipient_id, recipient_pubkey, hop_count, medium, acked_at, sig)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        receipt.packetId.toLowerCase(),
        receipt.originNodeId.toLowerCase(),
        receipt.recipientNodeId.toLowerCase(),
        receipt.recipientPubKey,
        Math.max(1, Math.min(12, Math.floor(receipt.hopsTaken || 1))),
        receipt.medium,
        Number.isFinite(receipt.ackedAt) ? Math.floor(receipt.ackedAt) : Date.now(),
        receipt.signature
      );
    return { ok: true };
  }

  getDeliveryAck(packetId: string): MeshDeliveryReceipt | null {
    if (!/^[a-f0-9]{6,64}$/i.test(packetId)) return null;
    const row = this.db
      .prepare(
        `SELECT packet_id AS packetId, sender_id AS originNodeId, recipient_id AS recipientNodeId,
                recipient_pubkey AS recipientPubKey, hop_count AS hopsTaken, medium,
                acked_at AS ackedAt, sig AS signature
         FROM delivery_acks WHERE packet_id = ?`
      )
      .get(packetId.toLowerCase()) as
      | {
          packetId: string;
          originNodeId: string;
          recipientNodeId: string;
          recipientPubKey: string;
          hopsTaken: number;
          medium: MeshMedium;
          ackedAt: number;
          signature: string;
        }
      | undefined;
    if (!row) return null;
    return {
      v: 1,
      type: 'ack',
      ...row,
    };
  }

  close() {
    this.db.close();
  }
}
