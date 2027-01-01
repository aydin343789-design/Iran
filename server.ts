import 'dotenv/config';
import express, { type Request, type Response } from 'express';
import http from 'http';
import path from 'path';
import fs from 'fs';
import crypto from 'node:crypto';
import { Readable } from 'node:stream';
import { fileURLToPath } from 'url';
import { WebSocketServer, WebSocket } from 'ws';
import { GoogleGenAI } from '@google/genai';
import {
  cleanStoredTelegramText,
  fetchTelegramPublicChannel,
  probeTelegramPublicRoutes,
  TELEGRAM_CHANNEL_ID_RE,
  type PublicTelegramPost,
} from './src/server/telegramPublic.ts';
import { BOT_BASE, METHOD_RE, TOKEN_RE } from './src/server/botRelay.ts';
import {
  PersistentRelayDb,
  verifyCloudAuthSig,
  type PersistedRelayBundle,
} from './src/server/relayDb.ts';
import {
  extractBearerToken,
  fetchAllowedInstagramMedia,
  fetchInstagramConversations,
  fetchInstagramMediaFeed,
  fetchInstagramProfile,
  fetchInstagramPublicPostEmbed,
  fetchInstagramRssFeed,
  fetchInstagramStories,
  fetchSafePublicMedia,
  isAllowedInstagramMediaUrl,
  sendInstagramDirectMessage,
} from './src/server/instagramBridge.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PORT = Number(process.env.PORT || 3000);
const isProd = process.env.NODE_ENV === 'production';

// ---------------------------------------------------------------------------
// Real in-memory Connect channel cache (no DB crash when Postgres is absent)
// ---------------------------------------------------------------------------
interface StoredConnectChannel {
  id: string;
  username: string;
  title: string;
  description?: string;
  status: 'active' | 'paused' | 'error';
  avatarUrl?: string;
  subscribers?: number;
  route?: string;
  postCount: number;
  lastSyncAt?: number;
  lastError?: string;
  createdAt: number;
  updatedAt: number;
}

const connectChannels = new Map<string, StoredConnectChannel>();
const connectPosts = new Map<string, PublicTelegramPost[]>();

function sanitizeUsername(raw: string): string | null {
  const clean = raw.trim().replace(/^@/, '').toLowerCase();
  return TELEGRAM_CHANNEL_ID_RE.test(clean) ? clean : null;
}

function connectChannelIdFor(username: string): string {
  return `tg_${username.toLowerCase()}`;
}

function originOf(req: Request): string {
  const proto = String(req.headers['x-forwarded-proto'] || req.protocol || 'http').split(',')[0].trim();
  const host = String(req.headers['x-forwarded-host'] || req.headers.host || `localhost:${PORT}`).split(',')[0].trim();
  return `${proto}://${host}`;
}

async function syncConnectChannel(usernameInput: string) {
  const username = sanitizeUsername(usernameInput);
  if (!username) throw new Error('شناسهٔ کانال عمومی نامعتبر است.');
  const id = connectChannelIdFor(username);
  const data = await fetchTelegramPublicChannel(username);
  const now = Date.now();
  const existing = connectChannels.get(id);
  const posts: PublicTelegramPost[] = data.posts.map((p) => ({
    ...p,
    channelId: id,
    externalId: String(p.externalId || p.id),
    id: String(p.id || p.externalId),
    text: cleanStoredTelegramText(p.text || '').slice(0, 12_000),
    caption: cleanStoredTelegramText(p.caption || '').slice(0, 4_000),
  }));
  connectPosts.set(id, posts);
  const record: StoredConnectChannel = {
    id,
    username,
    title: data.title && data.title !== '‎' ? data.title : existing?.title || `@${username}`,
    status: 'active',
    avatarUrl: data.avatarUrl || existing?.avatarUrl,
    subscribers: data.subscribers ?? existing?.subscribers,
    route: data.route,
    postCount: posts.length,
    lastSyncAt: now,
    createdAt: existing?.createdAt || now,
    updatedAt: now,
  };
  connectChannels.set(id, record);
  return { data, record, imported: posts.length };
}

// ---------------------------------------------------------------------------
// Persistent SQLite Blind Mesh / DTN / Nostr Relay Server (/ws/mesh)
// Zero plaintext stored — relays only opaque ciphertext envelopes, Ed25519-
// signed DTN manifests, Meshtastic-header packets (with hopLimit), and NIP-01
// events. Survives server restarts via SQLite WAL mode.
// ---------------------------------------------------------------------------
interface MeshClient {
  socket: WebSocket;
  nodeId: string;
  topics: Set<string>;
  connectedAt: number;
  windowStart: number;
  windowCount: number;
}

const relayDb = new PersistentRelayDb({
  dbFileName: process.env.RELAY_DB_FILE || 'iran-relay.sqlite',
});
const meshClients = new Set<MeshClient>();
const SEEN_TTL_MS = 10 * 60 * 1000;
const WS_RATE_WINDOW_MS = 10_000;
const WS_RATE_MAX_FRAMES = 120;

function checkAdminAuth(req: Request): boolean {
  const configured = process.env.RELAY_ADMIN_TOKEN?.trim();
  if (!configured) return false;
  const presented = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '').trim();
  if (!presented) return false;
  const a = Buffer.from(configured, 'utf8');
  const b = Buffer.from(presented, 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function allowClientFrame(client: MeshClient): boolean {
  const now = Date.now();
  if (now - client.windowStart > WS_RATE_WINDOW_MS) {
    client.windowStart = now;
    client.windowCount = 0;
  }
  client.windowCount += 1;
  return client.windowCount <= WS_RATE_MAX_FRAMES;
}

const CYRUS_MEDIA_ROOT = path.resolve(process.cwd(), 'data', 'cyrus-media');
fs.mkdirSync(CYRUS_MEDIA_ROOT, { recursive: true });

function safeCyrusAssetDir(assetId: string): string | null {
  if (!/^[a-f0-9]{64}$/.test(assetId)) return null;
  const candidate = path.resolve(CYRUS_MEDIA_ROOT, assetId);
  if (!candidate.startsWith(CYRUS_MEDIA_ROOT + path.sep)) return null;
  return candidate;
}

function pruneRelayCaches() {
  try {
    const pruned = relayDb.prune();
    for (const assetId of pruned.expiredCyrusMediaIds || []) {
      const dir = safeCyrusAssetDir(assetId);
      if (dir) fs.rmSync(dir, { recursive: true, force: true });
    }
  } catch {
    // ignore transient sqlite lock errors
  }
}
setInterval(pruneRelayCaches, 60_000).unref();

function safeSend(ws: WebSocket, obj: unknown) {
  if (ws.readyState === WebSocket.OPEN) {
    try {
      ws.send(JSON.stringify(obj));
    } catch {
      // ignore send errors on closing socket
    }
  }
}

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '6mb' }));

  // Basic CORS for local API routes
  app.use('/api', (_req, res, next) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Range, Authorization');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, HEAD, OPTIONS');
    res.setHeader('Cache-Control', 'no-store');
    next();
  });

  app.options('/api/*', (_req, res) => {
    res.status(204).end();
  });

  // Health & live persistent mesh relay stats
  const healthHandler = (_req: Request, res: Response) => {
    res.json({
      ok: true,
      app: 'ایران',
      version: '3.0.0-iran-mesh-sqlite',
      persistentRelay: true,
      storageEngine: 'sqlite-wal',
      push: false,
      transports: ['ble-gatt', 'wifi-direct-native', 'webrtc-btp', 'ws-blind-relay', 'dtn-rhizome', 'mqtt-ws', 'nostr-nip01'],
      geminiConfigured: Boolean(process.env.GEMINI_API_KEY),
    });
  };
  app.get('/api/health', healthHandler);
  app.get('/api/v1/health', healthHandler);

  app.get('/api/v1/mesh/stats', (_req, res) => {
    pruneRelayCaches();
    const dbStats = relayDb.getStats();
    res.json({
      ok: true,
      connectedPeers: meshClients.size,
      ...dbStats,
    });
  });

  // Safe diagnostics endpoint — strictly zero plaintext, keys, or topic contents
  app.get('/api/v1/mesh/diagnostics', (_req, res) => {
    pruneRelayCaches();
    const dbStats = relayDb.getStats();
    const inventory = relayDb.listDtnInventory().slice(0, 30).map((b) => ({
      idPrefix: b.id.slice(0, 12),
      version: b.version,
      service: b.service,
      size: b.size,
      priority: b.priority,
      expiresAt: b.expiresAt,
    }));
    res.json({
      ok: true,
      connectedPeers: meshClients.size,
      peerNodeIds: [...meshClients].map((c) => c.nodeId ? `${c.nodeId.slice(0, 8)}` : 'anon').slice(0, 40),
      ...dbStats,
      dtnSummary: inventory,
    });
  });

  // Admin-only relay maintenance (requires configured RELAY_ADMIN_TOKEN)
  app.post('/api/v1/mesh/prune', (req, res) => {
    if (!checkAdminAuth(req)) {
      return res.status(401).json({ ok: false, error: 'unauthorized' });
    }
    const removed = relayDb.prune();
    res.json({ ok: true, removed, stats: relayDb.getStats() });
  });

  // -------------------------------------------------------------------------
  // Real Working Personal Blind Relays (SQLite WAL + live /ws/mesh fan-out)
  // Zero plaintext stored — strict per-node mailbox isolation + owner token auth.
  // -------------------------------------------------------------------------
  const relayCreateRate = new Map<string, { windowStart: number; count: number }>();
  const allowRelayCreate = (ip: string): boolean => {
    const now = Date.now();
    const cur = relayCreateRate.get(ip);
    if (!cur || now - cur.windowStart > 60_000) {
      relayCreateRate.set(ip, { windowStart: now, count: 1 });
      return true;
    }
    if (cur.count >= 10) return false;
    cur.count += 1;
    return true;
  };

  app.get('/api/v1/relay/personal', (_req, res) => {
    const relays = relayDb.listPersonalRelays().map((r) => ({
      ...r,
      endpoint: `/api/v1/relay/node/${r.nodeId}`,
      healthUrl: `/api/v1/relay/node/${r.nodeId}/health`,
    }));
    res.json({ ok: true, count: relays.length, relays });
  });

  app.post('/api/v1/relay/personal/create', (req, res) => {
    const ip = String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || 'unknown').split(',')[0].trim();
    if (!allowRelayCreate(ip)) {
      return res.status(429).json({ ok: false, error: 'درخواست‌های زیاد؛ یک دقیقه صبر کنید.' });
    }
    const name = String(req.body?.name || '').trim();
    const region = String(req.body?.region || 'me').trim();
    const nodeId = typeof req.body?.nodeId === 'string' ? req.body.nodeId : undefined;
    if (!name || name.length < 2) {
      return res.status(400).json({ ok: false, error: 'نام رله شخصی را وارد کنید.' });
    }
    const created = relayDb.createPersonalRelay({ name, region, nodeId });
    if (!created.ok) {
      return res.status(429).json({ ok: false, error: created.error });
    }
    res.status(201).json({
      ok: true,
      relay: {
        ...created.relay,
        endpoint: `/api/v1/relay/node/${created.relay.nodeId}`,
        healthUrl: `/api/v1/relay/node/${created.relay.nodeId}/health`,
      },
      // Returned once at creation time — server stores only SHA-256 hash.
      ownerToken: created.ownerToken,
    });
  });

  app.get('/api/v1/relay/node/:nodeId/health', (req, res) => {
    const nodeId = String(req.params.nodeId || '');
    const node = relayDb.getPersonalRelay(nodeId);
    if (!node) return res.status(404).json({ ok: false, error: 'relay_not_found' });
    res.json({
      ok: true,
      nodeId: node.nodeId,
      name: node.name,
      region: node.region,
      storedCount: node.storedCount,
      peers: meshClients.size,
      ts: Date.now(),
    });
  });

  app.get('/api/v1/relay/node/:nodeId', (req, res) => {
    const nodeId = String(req.params.nodeId || '');
    const node = relayDb.getPersonalRelay(nodeId);
    if (!node) return res.status(404).json({ ok: false, error: 'relay_not_found' });
    const mailboxTag = String(req.query.mailboxTag || '').slice(0, 128);
    if (!mailboxTag) {
      return res.json({ ok: true, nodeId: node.nodeId, name: node.name, storedCount: node.storedCount, envelopes: [] });
    }
    if (!/^[a-zA-Z0-9_:./-]+$/.test(mailboxTag)) {
      return res.status(400).json({ ok: false, error: 'invalid_mailbox_tag' });
    }
    // Strict per-node mailbox isolation: never read envelopes belonging to other relay nodes.
    const scopedTopic = `pr:${nodeId}:${mailboxTag}`;
    const envelopes = relayDb.getEnvelopesForTopic(scopedTopic).map((env) => ({
      ...env,
      id: env.id.startsWith(`${nodeId}:`) ? env.id.slice(nodeId.length + 1) : env.id,
      topic: mailboxTag,
    }));
    res.json({ ok: true, nodeId: node.nodeId, envelopes });
  });

  app.post('/api/v1/relay/node/:nodeId', (req, res) => {
    const nodeId = String(req.params.nodeId || '');
    const node = relayDb.getPersonalRelay(nodeId);
    if (!node) return res.status(404).json({ ok: false, error: 'relay_not_found' });
    const action = String(req.body?.action || 'put');
    if (action === 'ping') {
      return res.json({ ok: true, nodeId: node.nodeId, storedCount: node.storedCount, ts: Date.now() });
    }
    const id = String(req.body?.id || '').slice(0, 64);
    const mailboxTag = String(req.body?.mailboxTag || req.body?.topic || '').slice(0, 128);
    const wire = String(req.body?.wire || '');
    if (!id || !/^[a-zA-Z0-9_.:-]+$/.test(id) || !mailboxTag || !wire || !/^[a-zA-Z0-9_:./-]+$/.test(mailboxTag)) {
      return res.status(400).json({ ok: false, error: 'invalid_envelope' });
    }
    if (wire.length > 64 * 1024) {
      return res.status(413).json({ ok: false, error: 'envelope_too_large' });
    }
    const scopedTopic = `pr:${nodeId}:${mailboxTag}`;
    const storedScoped = relayDb.putBlindEnvelope(scopedTopic, `${nodeId}:${id}`, wire);
    if (storedScoped.stored && !storedScoped.duplicate) {
      relayDb.incrementMetric('packets_forwarded');
      for (const peer of meshClients) {
        if (peer.topics.has(scopedTopic)) {
          safeSend(peer.socket, { op: 'envelope', topic: scopedTopic, id, wire, relayedBy: nodeId });
        }
      }
    }
    res.json({ ok: true, nodeId, stored: storedScoped.stored, duplicate: storedScoped.duplicate });
  });

  app.delete('/api/v1/relay/node/:nodeId', (req, res) => {
    const nodeId = String(req.params.nodeId || '');
    const authHeader = String(req.headers.authorization || '');
    const bearer = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    const ownerToken = String(req.headers['x-relay-token'] || bearer || '').trim();
    const isAdmin = checkAdminAuth(req);
    const result = relayDb.deletePersonalRelay(nodeId, ownerToken, isAdmin);
    if (!result.ok) {
      const status = result.code === 'NOT_FOUND' ? 404 : result.code === 'UNAUTHORIZED' ? 403 : 400;
      return res.status(status).json({ ok: false, error: result.code });
    }
    res.json({ ok: true, nodeId });
  });

  app.post('/api/v1/relay/ack', (req, res) => {
    const body = req.body as Record<string, unknown> | null;
    if (!body || typeof body !== 'object') {
      return res.status(400).json({ ok: false, error: 'invalid_ack' });
    }
    const result = relayDb.recordDeliveryAck({
      v: 1,
      type: 'ack',
      packetId: String(body.packetId || ''),
      originNodeId: String(body.originNodeId || ''),
      recipientNodeId: String(body.recipientNodeId || ''),
      recipientPubKey: String(body.recipientPubKey || ''),
      hopsTaken: Number(body.hopsTaken || 1),
      medium: String(body.medium || 'ble-gatt') as 'wifi-direct' | 'lan' | 'webrtc-btp' | 'ble-gatt' | 'ws-relay' | 'nostr' | 'mqtt' | 'broadcast',
      ackedAt: Number(body.ackedAt || 0),
      signature: String(body.signature || ''),
    });
    if (!result.ok) {
      return res.status(400).json({ ok: false, error: result.reason });
    }
    res.json({ ok: true, packetId: String(body.packetId).toLowerCase() });
  });

  app.get('/api/v1/relay/ack/:packetId', (req, res) => {
    const ack = relayDb.getDeliveryAck(String(req.params.packetId || ''));
    if (!ack) return res.status(404).json({ ok: false, error: 'ack_not_found' });
    res.json({ ok: true, ack });
  });

  // -------------------------------------------------------------------------
  // Globally Unique Username Registry (zero private info stored/returned)
  // -------------------------------------------------------------------------
  app.get('/api/v1/usernames/check', (req, res) => {
    const raw = String(req.query.u || '');
    const pk = String(req.query.pk || '');
    const normalized = raw.trim().replace(/^@+/, '').toLowerCase();
    if (!/^[a-z0-9._]{3,24}$/.test(normalized) || normalized.startsWith('.') || normalized.endsWith('.') || normalized.includes('..')) {
      return res.status(400).json({ ok: false, available: false, username: normalized, error: 'فرمت شناسه کاربری نامعتبر است.' });
    }
    const existing = relayDb.lookupUsername(normalized);
    if (!existing) {
      return res.json({ ok: true, available: true, username: normalized });
    }
    const ownedByMe = Boolean(pk && existing.ed25519Public === pk);
    return res.json({
      ok: true,
      available: ownedByMe,
      ownedByMe,
      username: existing.username,
    });
  });

  app.get('/api/v1/usernames/lookup', (req, res) => {
    const raw = String(req.query.u || '');
    const found = relayDb.lookupUsername(raw);
    if (!found) return res.status(404).json({ ok: false, error: 'شناسه پیدا نشد.' });
    res.json({ ok: true, username: found.username, ed25519Public: found.ed25519Public, createdAt: found.createdAt });
  });

  app.post('/api/v1/usernames/claim', (req, res) => {
    const body = req.body as { username?: string; ed25519Public?: string; createdAt?: number; sig?: string } | null;
    if (!body || typeof body !== 'object') {
      return res.status(400).json({ ok: false, code: 'INVALID_CLAIM', error: 'درخواست نامعتبر است.' });
    }
    const result = relayDb.claimUsername({
      username: String(body.username || '').trim().replace(/^@+/, '').toLowerCase(),
      ed25519Public: String(body.ed25519Public || ''),
      createdAt: Number(body.createdAt),
      sig: String(body.sig || ''),
    });
    if (!result.ok) {
      const status = result.code === 'USERNAME_TAKEN' ? 409 : 400;
      return res.status(status).json(result);
    }
    for (const peer of meshClients) {
      safeSend(peer.socket, {
        op: 'username_claimed',
        username: result.username,
        ed25519Public: result.ed25519Public,
        createdAt: result.createdAt,
      });
    }
    return res.json(result);
  });

  // -------------------------------------------------------------------------
  // Real Deduplicated Channel Subscriber Counts (Ed25519-signed)
  // -------------------------------------------------------------------------
  app.get('/api/v1/channels/:channelId/subscribers', (req, res) => {
    const channelId = String(req.params.channelId || '');
    if (!/^[A-Za-z0-9_-]{3,64}$/.test(channelId)) {
      return res.status(400).json({ ok: false, error: 'شناسه کانال نامعتبر است.' });
    }
    // Privacy safeguard: expose only the aggregate count, never individual subscriber keys.
    const { count } = relayDb.getChannelSubscribers(channelId);
    res.json({ ok: true, channelId, count });
  });

  app.post('/api/v1/channels/:channelId/subscribers', (req, res) => {
    const channelId = String(req.params.channelId || '');
    const body = req.body as { ed25519Public?: string; active?: boolean; createdAt?: number; sig?: string } | null;
    if (!/^[A-Za-z0-9_-]{3,64}$/.test(channelId) || !body) {
      return res.status(400).json({ ok: false, error: 'درخواست نامعتبر است.' });
    }
    const result = relayDb.recordChannelSubscription({
      channelId,
      ed25519Public: String(body.ed25519Public || ''),
      active: Boolean(body.active),
      createdAt: Number(body.createdAt),
      sig: String(body.sig || ''),
    });
    if (!result.ok) return res.status(400).json(result);
    for (const peer of meshClients) {
      // Broadcast only the aggregate count — never leak subscriber identity keys.
      safeSend(peer.socket, {
        op: 'channel_sub',
        channelId,
        count: result.count,
      });
    }
    return res.json(result);
  });

  // Pasar-Guard 1.9.0-membership compatible privacy-preserving counter routes
  app.get('/api/v1/channel/count', (req, res) => {
    const ids = String(req.query.ids || '').split(',').filter(Boolean);
    if (!ids.length || ids.length > 50 || !ids.every((t) => /^[A-Za-z0-9_-]{32}$/.test(t))) {
      return res.status(400).json({ ok: false, error: 'bad_targets' });
    }
    res.json({ ok: true, counts: relayDb.getMembershipCounts(ids) });
  });

  for (const op of ['subscribe', 'unsubscribe'] as const) {
    app.post(`/api/v1/channel/${op}`, (req, res) => {
      const body = req.body as { pub?: string; ts?: number; sig?: string; targets?: string[] } | null;
      if (!body) return res.status(400).json({ ok: false, error: 'bad_request' });
      const result = relayDb.recordMembershipOp({
        op,
        pub: String(body.pub || ''),
        ts: Number(body.ts),
        sig: String(body.sig || ''),
        targets: Array.isArray(body.targets) ? body.targets : [],
      });
      if (!result.ok) return res.status(result.status).json({ ok: false, error: result.error });
      return res.json(result);
    });
  }

  // -------------------------------------------------------------------------
  // Public Iranstagram (Cyrus) Feed & Encrypted Media Cache
  // Strictly scoped to public Iranstagram profiles, reels, 24h stories,
  // follows, likes, and comments. Never stores or exposes private DMs/chats.
  // -------------------------------------------------------------------------
  app.get('/api/v1/cyrus/feed', (req, res) => {
    const since = Number(req.query.since || 0);
    const limit = Math.max(1, Math.min(400, Number(req.query.limit || 250)));
    const events = relayDb.listCyrusEvents({ since, limit });
    res.json({
      ok: true,
      serverTime: Date.now(),
      events: events.map((ev) => ({ id: ev.id, wire: ev.wire, createdAt: ev.createdAt, eventType: ev.eventType })),
    });
  });

  app.post('/api/v1/cyrus/events', (req, res) => {
    const wire = String((req.body as { wire?: unknown })?.wire || '');
    const result = relayDb.putCyrusEvent(wire);
    if (!result.ok) {
      return res.status(400).json({ ok: false, error: result.reason });
    }
    if (!result.duplicate) {
      for (const peer of meshClients) {
        safeSend(peer.socket, {
          op: 'cyrus_event',
          id: result.id,
          wire,
          eventType: result.eventType,
        });
      }
    }
    return res.json({ ok: true, id: result.id, duplicate: result.duplicate, eventType: result.eventType });
  });

  app.post('/api/v1/cyrus/media/init', (req, res) => {
    const body = (req.body || {}) as {
      pub?: string;
      ts?: number;
      sig?: string;
      id?: string;
      mime?: string;
      size?: number;
      total?: number;
      ttlMs?: number;
    };
    const pub = String(body.pub || '');
    const ts = Number(body.ts || 0);
    const sig = String(body.sig || '');
    if (!verifyCloudAuthSig(pub, ts, sig)) {
      return res.status(401).json({ ok: false, error: 'INVALID_AUTH' });
    }
    const assetId = String(body.id || '');
    const dir = safeCyrusAssetDir(assetId);
    if (!dir) return res.status(400).json({ ok: false, error: 'INVALID_ASSET_ID' });

    const init = relayDb.initCyrusMedia({
      assetId,
      ownerPub: pub,
      mime: String(body.mime || 'application/octet-stream'),
      totalSize: Number(body.size || 0),
      totalChunks: Number(body.total || 0),
      ttlMs: Number(body.ttlMs || 0) || undefined,
    });
    if (!init.ok) {
      return res.status(400).json({ ok: false, error: init.reason });
    }
    try {
      fs.mkdirSync(dir, { recursive: true });
    } catch {
      return res.status(500).json({ ok: false, error: 'STORAGE_ERROR' });
    }
    return res.json({ ok: true, id: assetId });
  });

  app.put(
    '/api/v1/cyrus/media/:assetId/:index',
    express.raw({ type: ['application/octet-stream', '*/*'], limit: '256kb' }),
    (req, res) => {
      const assetId = String(req.params.assetId || '');
      const index = Number(req.params.index);
      const dir = safeCyrusAssetDir(assetId);
      if (!dir || !Number.isSafeInteger(index) || index < 0 || index >= 512) {
        return res.status(400).json({ ok: false, error: 'INVALID_CHUNK' });
      }
      const pub = String(req.query.pub || '');
      const ts = Number(req.query.ts || 0);
      const sig = String(req.query.sig || '');
      if (!verifyCloudAuthSig(pub, ts, sig)) {
        return res.status(401).json({ ok: false, error: 'INVALID_AUTH' });
      }
      const meta = relayDb.getCyrusMediaMeta(assetId);
      if (!meta) return res.status(404).json({ ok: false, error: 'NOT_FOUND' });
      if (meta.ownerPub !== pub) return res.status(403).json({ ok: false, error: 'FORBIDDEN' });
      if (index >= meta.total) return res.status(400).json({ ok: false, error: 'INDEX_OUT_OF_RANGE' });

      const bodyBuf = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
      if (!bodyBuf.length || bodyBuf.length > 256 * 1024) {
        return res.status(400).json({ ok: false, error: 'BAD_CHUNK_SIZE' });
      }
      try {
        fs.mkdirSync(dir, { recursive: true });
        fs.writeFileSync(path.join(dir, `c_${index}`), bodyBuf);
        return res.json({ ok: true, index, bytes: bodyBuf.length });
      } catch {
        return res.status(500).json({ ok: false, error: 'WRITE_FAILED' });
      }
    }
  );

  app.get('/api/v1/cyrus/media/:assetId/meta', (req, res) => {
    const assetId = String(req.params.assetId || '');
    const meta = relayDb.getCyrusMediaMeta(assetId);
    if (!meta) return res.status(404).json({ ok: false, error: 'NOT_FOUND' });
    const dir = safeCyrusAssetDir(assetId);
    let uploaded = 0;
    if (dir && fs.existsSync(dir)) {
      for (let i = 0; i < meta.total; i += 1) {
        if (fs.existsSync(path.join(dir, `c_${i}`))) uploaded += 1;
      }
    }
    const ready = uploaded >= meta.total;
    return res.json({ ok: true, id: meta.id, mime: meta.mime, size: meta.size, total: meta.total, uploaded, ready });
  });

  app.get('/api/v1/cyrus/media/:assetId/:index', (req, res) => {
    const assetId = String(req.params.assetId || '');
    const index = Number(req.params.index);
    const dir = safeCyrusAssetDir(assetId);
    if (!dir || !Number.isSafeInteger(index) || index < 0 || index >= 512) {
      return res.status(400).json({ ok: false, error: 'INVALID_CHUNK' });
    }
    const meta = relayDb.getCyrusMediaMeta(assetId);
    if (!meta || index >= meta.total) return res.status(404).json({ ok: false, error: 'NOT_FOUND' });
    const chunkPath = path.resolve(dir, `c_${index}`);
    if (!fs.existsSync(chunkPath)) return res.status(404).json({ ok: false, error: 'CHUNK_MISSING' });
    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader('Cache-Control', 'public, max-age=86400');
    res.setHeader('Accept-Ranges', 'bytes');
    return res.sendFile(chunkPath);
  });

  // Connect status
  app.get('/api/v1/connect/status', (_req, res) => {
    res.json({
      ok: true,
      status: {
        enabled: true,
        source: 'telegram-public-fallback',
        message: 'دریافت مستقیم از صفحات عمومی تلگرام و آینهٔ Google Translate — بدون فیلترشکن',
      },
    });
  });

  // Probe public Telegram routes
  app.get('/api/v1/connect/routes', async (req, res) => {
    const username = String(req.query.username || 'telegram');
    const routes = await probeTelegramPublicRoutes(username);
    const safeChannel = username.trim().replace(/^@/, '').toLowerCase() || 'telegram';
    res.json({ ok: true, channel: safeChannel, routes });
  });

  // Mirror public Telegram channel
  app.get('/api/v1/connect/mirror', async (req, res) => {
    try {
      const username = sanitizeUsername(String(req.query.username || ''));
      if (!username) return res.status(400).json({ ok: false, error: 'bad_channel', message: 'شناسهٔ کانال عمومی نامعتبر است.' });
      const data = await fetchTelegramPublicChannel(username);
      const posts = data.posts.map((p) => ({
        ...p,
        channelId: `tg_${username}`,
        externalId: String(p.externalId || p.id),
        id: String(p.id || p.externalId),
      }));
      res.json({
        ok: true,
        title: data.title,
        subscribers: data.subscribers,
        avatarUrl: data.avatarUrl,
        route: data.route,
        posts,
      });
    } catch (err) {
      res.status(502).json({ ok: false, error: 'mirror_failed', message: String((err as Error)?.message || err).slice(0, 160) });
    }
  });

  // Discover proxy configs from public Telegram channel
  app.get('/api/v1/connect/configs', async (req, res) => {
    try {
      const username = sanitizeUsername(String(req.query.channel || ''));
      if (!username) return res.status(400).json({ ok: false, error: 'bad_channel' });
      const data = await fetchTelegramPublicChannel(username);
      const links: Array<{ raw: string; source: string; publishedAt: number }> = [];
      const seen = new Set<string>();
      for (const post of data.posts) {
        const matches = `${post.text || ''}\n${post.caption || ''}`.match(/(?:vless|vmess|trojan|ss):\/\/[^\s<>"'`\\]+/gi) || [];
        for (let raw of matches) {
          raw = raw.replace(/[),;]+$/g, '');
          if (!seen.has(raw)) {
            seen.add(raw);
            links.push({ raw: raw.slice(0, 4096), source: `@${username}`, publishedAt: post.publishedAt });
          }
          if (links.length >= 60) break;
        }
        if (links.length >= 60) break;
      }
      res.json({ ok: true, channel: username, route: data.route, links });
    } catch (err) {
      res.status(502).json({ ok: false, error: 'configs_fetch_failed', message: String((err as Error)?.message || err).slice(0, 160) });
    }
  });

  // List & add channels
  app.get('/api/v1/connect/channels', (req, res) => {
    const limit = Math.min(200, Math.max(1, Number(req.query.limit || 50)));
    const origin = originOf(req);
    const channels = [...connectChannels.values()]
      .sort((a, b) => b.updatedAt - a.updatedAt)
      .slice(0, limit)
      .map((row) => ({
        ...row,
        avatarUrl: row.avatarUrl || `${origin}/api/v1/connect/avatar/${encodeURIComponent(row.username)}`,
      }));
    res.json({ ok: true, channels });
  });

  app.post('/api/v1/connect/channels', async (req, res) => {
    try {
      const username = sanitizeUsername(String(req.body?.username || ''));
      if (!username) return res.status(400).json({ ok: false, error: 'add_failed', message: 'شناسهٔ کانال عمومی نامعتبر است.' });
      const id = connectChannelIdFor(username);
      const now = Date.now();
      if (!connectChannels.has(id)) {
        connectChannels.set(id, {
          id,
          username,
          title: `@${username}`,
          status: 'active',
          postCount: 0,
          createdAt: now,
          updatedAt: now,
        });
      }
      let row = connectChannels.get(id)!;
      if (!row.lastSyncAt) {
        try {
          const synced = await syncConnectChannel(username);
          row = synced.record;
        } catch (err) {
          row = { ...row, status: 'error', lastError: String((err as Error)?.message || err).slice(0, 200) };
          connectChannels.set(id, row);
        }
      }
      const origin = originOf(req);
      res.json({
        ok: true,
        channel: {
          ...row,
          avatarUrl: row.avatarUrl || `${origin}/api/v1/connect/avatar/${encodeURIComponent(row.username)}`,
        },
      });
    } catch (err) {
      res.status(400).json({ ok: false, error: 'add_failed', message: String((err as Error)?.message || err) });
    }
  });

  app.get('/api/v1/connect/channels/:channelId/posts', async (req, res) => {
    const channelId = decodeURIComponent(String(req.params.channelId || ''));
    if (!/^tg_[a-z0-9][a-z0-9_-]{3,63}$/i.test(channelId)) {
      return res.status(400).json({ ok: false, error: 'bad_channel' });
    }
    const before = Number(req.query.before || 0) || undefined;
    const limit = Math.min(100, Math.max(1, Number(req.query.limit || 30)));
    let posts = connectPosts.get(channelId) || [];
    let ch = connectChannels.get(channelId);
    if (posts.length === 0 && !before) {
      try {
        const synced = await syncConnectChannel(channelId.replace(/^tg_/i, ''));
        posts = connectPosts.get(channelId) || [];
        ch = synced.record;
      } catch {
        // leave empty
      }
    }
    const filtered = before ? posts.filter((p) => p.publishedAt < before) : posts;
    const slice = filtered.slice(0, limit);
    const origin = originOf(req);
    res.json({
      ok: true,
      subscribers: ch?.subscribers,
      route: ch?.route,
      title: ch?.title,
      avatarUrl: ch?.avatarUrl || (ch ? `${origin}/api/v1/connect/avatar/${encodeURIComponent(ch.username)}` : undefined),
      posts: slice,
      nextBefore: slice.length >= limit ? slice[slice.length - 1]?.publishedAt : undefined,
    });
  });

  app.post('/api/v1/connect/channels/:channelId/sync', async (req, res) => {
    const channelId = decodeURIComponent(String(req.params.channelId || ''));
    if (!/^tg_[a-z0-9][a-z0-9_-]{3,63}$/i.test(channelId)) {
      return res.status(400).json({ ok: false, error: 'bad_channel' });
    }
    const username = channelId.replace(/^tg_/i, '');
    try {
      const { data, imported } = await syncConnectChannel(username);
      res.json({
        ok: true,
        imported,
        route: data.route,
        title: data.title,
        subscribers: data.subscribers,
        avatarUrl: data.avatarUrl || `${originOf(req)}/api/v1/connect/avatar/${encodeURIComponent(username)}`,
      });
    } catch (err) {
      res.status(502).json({ ok: false, error: 'connect_sync_failed', message: String((err as Error)?.message || err).slice(0, 200) });
    }
  });

  // Public Telegram CDN media proxy allowlist
  const isAllowedMedia = (target: string) =>
    /^https:\/\/(?:cdn\d*\.telesco\.pe|t\.me\/i\/userpic)\//i.test(target);

  // In-memory Telegram avatar cache (avoids hammering upstream on every chat render)
  const avatarCache = new Map<string, { buf: Buffer; type: string; expiresAt: number }>();
  const AVATAR_CACHE_TTL_MS = 60 * 60 * 1000; // 1 hour
  const MAX_AVATAR_BYTES = 2 * 1024 * 1024;
  const AVATAR_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36';

  async function tryFetchAvatarImage(target: string): Promise<{ buf: Buffer; type: string } | null> {
    if (!isAllowedMedia(target)) return null;
    try {
      const upstream = await fetch(target, {
        headers: { 'User-Agent': AVATAR_UA, Accept: 'image/avif,image/webp,image/apng,image/*,*/*;q=0.8' },
        redirect: 'follow',
        cache: 'no-store',
        signal: AbortSignal.timeout(9000),
      });
      if (!upstream.ok) return null;
      const type = (upstream.headers.get('content-type') || '').split(';')[0].trim().toLowerCase();
      if (!type.startsWith('image/')) return null;
      const finalUrl = upstream.url || '';
      if (finalUrl && /telegram\.org\/img\/t_logo/i.test(finalUrl)) return null;
      const buf = Buffer.from(await upstream.arrayBuffer());
      // Ignore empty or tiny 1x1 transparent GIF/PNG placeholders
      if (buf.length < 256 || buf.length > MAX_AVATAR_BYTES) return null;
      return { buf, type };
    } catch {
      return null;
    }
  }

  // Public Telegram avatar proxy (cached URL -> scraped channel page -> direct t.me userpic)
  app.get('/api/v1/connect/avatar/:username', async (req, res) => {
    const username = String(req.params.username || '').trim().toLowerCase();
    if (!/^[a-z0-9_]{4,64}$/.test(username)) return res.status(400).end();

    const cachedImg = avatarCache.get(username);
    if (cachedImg && cachedImg.expiresAt > Date.now()) {
      res.setHeader('Content-Type', cachedImg.type);
      res.setHeader('Access-Control-Allow-Origin', '*');
      res.setHeader('Cache-Control', 'public, max-age=86400');
      return res.status(200).send(cachedImg.buf);
    }

    const candidates: string[] = [];
    const storedChannel = connectChannels.get(connectChannelIdFor(username));
    if (storedChannel?.avatarUrl && isAllowedMedia(storedChannel.avatarUrl)) {
      candidates.push(storedChannel.avatarUrl);
    }
    candidates.push(
      `https://t.me/i/userpic/320/${encodeURIComponent(username)}.jpg`,
      `https://t.me/i/userpic/320/${encodeURIComponent(username)}`,
      `https://t.me/i/userpic/160/${encodeURIComponent(username)}.jpg`,
    );

    for (const target of candidates) {
      const hit = await tryFetchAvatarImage(target);
      if (hit) {
        if (avatarCache.size > 300) avatarCache.clear();
        avatarCache.set(username, { ...hit, expiresAt: Date.now() + AVATAR_CACHE_TTL_MS });
        res.setHeader('Content-Type', hit.type);
        res.setHeader('Access-Control-Allow-Origin', '*');
        res.setHeader('Cache-Control', 'public, max-age=86400');
        return res.status(200).send(hit.buf);
      }
    }

    // Fallback: scrape real avatar URL from t.me/s/<username> (handles cdn*.telesco.pe avatars)
    try {
      const mirrored = await fetchTelegramPublicChannel(username);
      if (mirrored.avatarUrl && isAllowedMedia(mirrored.avatarUrl)) {
        const hit = await tryFetchAvatarImage(mirrored.avatarUrl);
        if (hit) {
          if (storedChannel) {
            connectChannels.set(storedChannel.id, { ...storedChannel, avatarUrl: mirrored.avatarUrl });
          }
          avatarCache.set(username, { ...hit, expiresAt: Date.now() + AVATAR_CACHE_TTL_MS });
          res.setHeader('Content-Type', hit.type);
          res.setHeader('Access-Control-Allow-Origin', '*');
          res.setHeader('Cache-Control', 'public, max-age=86400');
          return res.status(200).send(hit.buf);
        }
      }
    } catch {
      // fall through to 404
    }

    return res.status(404).end();
  });

  app.get('/api/v1/connect/media', async (req, res) => {
    const target = String(req.query.url || '');
    if (!isAllowedMedia(target)) return res.status(403).json({ error: 'media_origin_not_allowed' });
    const headers: Record<string, string> = {
      'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0.0.0 Safari/537.36',
    };
    if (req.headers.range) headers.Range = String(req.headers.range);
    try {
      const upstream = await fetch(target, { headers, redirect: 'follow', cache: 'no-store', signal: AbortSignal.timeout(25_000) });
      if (!upstream.ok && upstream.status !== 206) return res.status(upstream.status).end();
      for (const h of ['content-type', 'content-length', 'content-range', 'etag']) {
        const val = upstream.headers.get(h);
        if (val) res.setHeader(h, val);
      }
      res.setHeader('Accept-Ranges', 'bytes');
      res.setHeader('Cache-Control', 'public, max-age=86400');
      res.status(upstream.status);
      if (upstream.body) {
        const stream = Readable.fromWeb(upstream.body as unknown as Parameters<typeof Readable.fromWeb>[0]);
        stream.on('error', () => { if (!res.writableEnded) res.end(); });
        stream.pipe(res);
      } else {
        res.end();
      }
    } catch {
      if (!res.headersSent) res.status(502).end();
      else res.end();
    }
  });

  // Public Telegram file stream via TelegramRSS
  app.get('/api/v1/connect/file', async (req, res) => {
    const channel = String(req.query.channel || '');
    const id = String(req.query.id || '');
    if (!/^[A-Za-z0-9_]{4,64}$/.test(channel) || !/^\d{1,12}$/.test(id)) {
      return res.status(400).json({ ok: false, error: 'bad_request' });
    }
    try {
      const upstream = await fetch(`https://tg.i-c-a.su/media/${channel}/${id}`, {
        cache: 'no-store',
        signal: AbortSignal.timeout(120_000),
      });
      if (!upstream.ok || !upstream.body) {
        return res.status(upstream.status === 429 ? 429 : 502).json({ ok: false, error: 'file_unavailable' });
      }
      const name = String(req.query.name || `${channel}-${id}`).replace(/[\\/:*?"<>|\u0000-\u001f]+/g, '_').slice(-150);
      res.setHeader('Content-Type', upstream.headers.get('content-type') || 'application/octet-stream');
      res.setHeader('Content-Disposition', `attachment; filename="file"; filename*=UTF-8''${encodeURIComponent(name)}`);
      const buf = Buffer.from(await upstream.arrayBuffer());
      res.status(200).send(buf);
    } catch {
      res.status(502).json({ ok: false, error: 'file_unavailable' });
    }
  });

  // Bot API stateless relays
  app.post('/api/v1/bot/call', async (req, res) => {
    const body = req.body as { platform?: string; token?: string; method?: string; params?: Record<string, unknown> } | null;
    const base = BOT_BASE[String(body?.platform)];
    if (!body || !base || !TOKEN_RE.test(String(body.token)) || !METHOD_RE.test(String(body.method))) {
      return res.status(400).json({ ok: false, error: 'bad_request' });
    }
    try {
      const upstream = await fetch(`${base}${body.token}/${body.method}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body.params || {}),
        signal: AbortSignal.timeout(14_000),
      });
      res.setHeader('Content-Type', upstream.headers.get('content-type') || 'application/json');
      res.status(upstream.status).send(Buffer.from(await upstream.arrayBuffer()));
    } catch {
      res.status(502).json({ ok: false, error: 'upstream_failed', message: 'سرور رله به API این پیام‌رسان وصل نشد.' });
    }
  });

  app.post('/api/v1/bot/file', async (req, res) => {
    const FILE_BASE: Record<string, string> = {
      telegram: 'https://api.telegram.org/file/bot',
      bale: 'https://tapi.bale.ai/file/bot',
    };
    const body = req.body as { platform?: string; token?: string; file_path?: string } | null;
    const base = FILE_BASE[String(body?.platform)];
    const filePath = String(body?.file_path || '');
    if (!base || !TOKEN_RE.test(String(body?.token)) || !/^[A-Za-z0-9_\-./]{1,300}$/.test(filePath) || filePath.includes('..')) {
      return res.status(400).json({ ok: false, error: 'bad_request' });
    }
    try {
      const upstream = await fetch(`${base}${body!.token}/${filePath}`, { signal: AbortSignal.timeout(45_000) });
      if (!upstream.ok) return res.status(upstream.status).end();
      res.setHeader('Content-Type', upstream.headers.get('content-type') || 'application/octet-stream');
      res.status(200).send(Buffer.from(await upstream.arrayBuffer()));
    } catch {
      res.status(502).json({ ok: false, error: 'upstream_failed' });
    }
  });

  // -------------------------------------------------------------------------
  // Real Official Meta Instagram Graph API Bridge (stateless, zero token storage)
  // -------------------------------------------------------------------------
  const MAX_IG_MEDIA_BYTES = 25 * 1024 * 1024;

  app.get('/api/v1/instagram/profile', async (req, res) => {
    const token = extractBearerToken(req.headers.authorization);
    if (!token) return res.status(401).json({ ok: false, error: 'missing_token', message: 'توکن معتبر Instagram Graph API ارسال نشده است.' });
    const result = await fetchInstagramProfile(token);
    if (!result.ok) return res.status(result.status).json(result);
    res.json({ ok: true, profile: result.data });
  });

  app.get('/api/v1/instagram/media-feed', async (req, res) => {
    const token = extractBearerToken(req.headers.authorization);
    if (!token) return res.status(401).json({ ok: false, error: 'missing_token', message: 'توکن معتبر ارسال نشده است.' });
    const limit = Number(req.query.limit || 20);
    const result = await fetchInstagramMediaFeed(token, Number.isFinite(limit) ? limit : 20);
    if (!result.ok) return res.status(result.status).json(result);
    res.json({ ok: true, items: Array.isArray(result.data.data) ? result.data.data : [] });
  });

  app.get('/api/v1/instagram/stories', async (req, res) => {
    const token = extractBearerToken(req.headers.authorization);
    if (!token) return res.status(401).json({ ok: false, error: 'missing_token', message: 'توکن معتبر ارسال نشده است.' });
    const userId = String(req.query.userId || '');
    const result = await fetchInstagramStories(token, userId);
    if (!result.ok) return res.status(result.status).json(result);
    res.json({ ok: true, items: Array.isArray(result.data.data) ? result.data.data : [] });
  });

  app.get('/api/v1/instagram/conversations', async (req, res) => {
    const token = extractBearerToken(req.headers.authorization);
    if (!token) return res.status(401).json({ ok: false, error: 'missing_token', message: 'توکن معتبر ارسال نشده است.' });
    const result = await fetchInstagramConversations(token, 15);
    if (!result.ok) return res.status(result.status).json(result);
    res.json({ ok: true, conversations: Array.isArray(result.data.data) ? result.data.data : [] });
  });

  app.post('/api/v1/instagram/messages/send', async (req, res) => {
    const token = extractBearerToken(req.headers.authorization);
    if (!token) return res.status(401).json({ ok: false, error: 'missing_token', message: 'توکن معتبر ارسال نشده است.' });
    const body = req.body as { recipientId?: string; text?: string } | null;
    const result = await sendInstagramDirectMessage(token, String(body?.recipientId || ''), String(body?.text || ''));
    if (!result.ok) return res.status(result.status).json(result);
    res.json({ ok: true });
  });

  app.get('/api/v1/instagram/media', async (req, res) => {
    const target = String(req.query.url || '');
    if (!isAllowedInstagramMediaUrl(target)) {
      return res.status(403).json({ ok: false, error: 'media_origin_not_allowed' });
    }
    try {
      const upstream = await fetchAllowedInstagramMedia(
        target,
        req.headers.range ? String(req.headers.range) : undefined
      );
      if (!upstream || (!upstream.ok && upstream.status !== 206)) {
        return res.status(upstream?.status || 502).end();
      }
      const declaredLen = Number(upstream.headers.get('content-length') || 0);
      if (declaredLen > MAX_IG_MEDIA_BYTES) {
        return res.status(413).json({ ok: false, error: 'media_too_large' });
      }
      for (const h of ['content-type', 'content-length', 'content-range', 'etag']) {
        const val = upstream.headers.get(h);
        if (val) res.setHeader(h, val);
      }
      res.setHeader('Accept-Ranges', 'bytes');
      res.setHeader('Cache-Control', 'private, max-age=600');
      res.status(upstream.status);
      if (upstream.body) {
        const stream = Readable.fromWeb(upstream.body as unknown as Parameters<typeof Readable.fromWeb>[0]);
        stream.on('error', () => { if (!res.writableEnded) res.end(); });
        stream.pipe(res);
      } else {
        res.end();
      }
    } catch {
      if (!res.headersSent) res.status(502).end();
      else res.end();
    }
  });

  app.get('/api/v1/instagram/rss-feed', async (req, res) => {
    const url = String(req.query.url || '').trim();
    if (!url || url.length > 1024) {
      return res.status(400).json({ ok: false, error: 'missing_url', message: 'آدرس فید RSS یا JSON وارد نشده است.' });
    }
    const result = await fetchInstagramRssFeed(url);
    if (!result.ok) return res.status(result.status).json(result);
    res.setHeader('Cache-Control', 'private, max-age=120');
    res.json({ ok: true, feedTitle: result.feedTitle, items: result.items });
  });

  // Single public Instagram post/reel lookup via embed HTML (ported from Pasar-Guard 3936949)
  app.get('/api/v1/instagram/public/post', async (req, res) => {
    const target = String(req.query.url || req.query.code || '').trim();
    if (!target || target.length > 512) {
      return res.status(400).json({ ok: false, error: 'invalid_post', message: 'لینک پست یا ریل اینستاگرام معتبر نیست.' });
    }
    const result = await fetchInstagramPublicPostEmbed(target);
    if (!result.ok) return res.status(result.status).json(result);
    res.setHeader('Cache-Control', 'private, max-age=300');
    res.json({ ok: true, fetchedAt: Date.now(), post: result.post });
  });

  // SSRF-safe proxy for RSS / Atom / JSON Feed images & videos so they play without a VPN
  app.get('/api/v1/instagram/rss-media', async (req, res) => {
    const target = String(req.query.url || '').trim();
    if (!target || target.length > 2048) {
      return res.status(400).json({ ok: false, error: 'missing_url' });
    }
    const result = await fetchSafePublicMedia(target, req.headers.range ? String(req.headers.range) : undefined);
    if ('errorStatus' in result) {
      return res.status(result.errorStatus).json({ ok: false, error: result.errorCode });
    }
    const { upstream, contentType } = result;
    const declaredLen = Number(upstream.headers.get('content-length') || 0);
    if (declaredLen > MAX_IG_MEDIA_BYTES) {
      return res.status(413).json({ ok: false, error: 'media_too_large' });
    }
    res.setHeader('Content-Type', contentType);
    for (const h of ['content-length', 'content-range', 'etag']) {
      const val = upstream.headers.get(h);
      if (val) res.setHeader(h, val);
    }
    res.setHeader('Accept-Ranges', 'bytes');
    res.setHeader('Cache-Control', 'private, max-age=600');
    res.status(upstream.status);
    if (upstream.body) {
      const stream = Readable.fromWeb(upstream.body as unknown as Parameters<typeof Readable.fromWeb>[0]);
      stream.on('error', () => { if (!res.writableEnded) res.end(); });
      stream.pipe(res);
    } else {
      res.end();
    }
  });

  // Shared server-side Gemini clients (never exposed to the browser)
  const getGeminiKey = () => process.env.GEMINI_API_KEY?.trim() || '';
  const sharedAi = () => {
    const key = getGeminiKey();
    if (!key) return null;
    return new GoogleGenAI({
      apiKey: key,
      httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
    });
  };
  const sharedAudioAi = () => {
    const key = getGeminiKey();
    if (!key) return null;
    return new GoogleGenAI({
      apiKey: key,
      apiVersion: 'v1beta',
      httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
    });
  };

  // AI chat endpoint (OpenRouter user key OR server-side GEMINI_API_KEY via Interactions API)
  app.post('/api/v1/ai/chat', async (req, res) => {
    const body = req.body as { model?: string; messages?: Array<{ role: string; content: string }> } | null;
    const clientKey = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '').trim();
    const openRouterKey = clientKey || process.env.OPENROUTER_API_KEY?.trim();

    if (!body || !Array.isArray(body.messages) || body.messages.length > 40) {
      return res.status(400).json({ error: { message: 'bad_request' } });
    }

    if (openRouterKey) {
      let model = String(body.model || 'openrouter/free');
      if (!clientKey && model !== 'openrouter/free' && !model.endsWith(':free')) model = 'openrouter/free';
      try {
        const upstream = await fetch('https://openrouter.ai/api/v1/chat/completions', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${openRouterKey}`, 'X-Title': 'Iran' },
          body: JSON.stringify({ model, messages: body.messages, max_tokens: 1500 }),
          signal: AbortSignal.timeout(60_000),
        });
        res.setHeader('Content-Type', upstream.headers.get('content-type') || 'application/json');
        return res.status(upstream.status).send(Buffer.from(await upstream.arrayBuffer()));
      } catch {
        return res.status(502).json({ error: { message: 'سرور به OpenRouter وصل نشد.' } });
      }
    }

    const ai = sharedAi();
    if (!ai) {
      return res.status(401).json({ error: { message: 'کلید هوش مصنوعی روی سرور تنظیم نشده است.' } });
    }

    try {
      const systemMsg = body.messages.find((m) => m.role === 'system')?.content || '';
      const convo = body.messages
        .filter((m) => m.role !== 'system')
        .map((m) => `${m.role === 'user' ? 'کاربر' : 'دستیار'}: ${m.content}`)
        .join('\n\n');
      const interaction = await ai.interactions.create({
        model: 'gemini-helium',
        input: convo || 'سلام',
        ...(systemMsg ? { system_instruction: systemMsg } : {}),
        store: false,
      });
      const text = interaction.output_text || '';
      return res.json({
        model: 'gemini-helium',
        choices: [{ message: { role: 'assistant', content: text } }],
      });
    } catch (err) {
      console.error('Gemini proxy error:', err);
      return res.status(502).json({ error: { message: 'خطا در دریافت پاسخ از سرویس هوشمند.' } });
    }
  });

  // -------------------------------------------------------------------------
  // Admin Creator Studio server-side AI proxy routes (zero keys sent to UI)
  // -------------------------------------------------------------------------
  app.get('/api/v1/studio/status', (_req, res) => {
    const gemini = Boolean(getGeminiKey());
    const groq = Boolean(process.env.GROQ_API_KEY?.trim());
    const openrouter = Boolean(process.env.OPENROUTER_API_KEY?.trim());
    res.json({
      ok: true,
      providers: { gemini, groq, openrouter },
      mediaModels: {
        tts: gemini,
        localVideoMixer: true,
        localImagePoster: true,
      },
    });
  });

  app.post('/api/v1/studio/script', async (req, res) => {
    const body = req.body as {
      provider?: 'gemini' | 'groq' | 'openrouter';
      task?: 'storyboard' | 'caption' | 'narration';
      prompt?: string;
      aspect?: string;
      slideCount?: number;
    } | null;

    const prompt = String(body?.prompt || '').trim().slice(0, 2000);
    if (!prompt) {
      return res.status(400).json({ ok: false, error: 'موضوع یا توضیح را وارد کنید.' });
    }

    const provider = body?.provider === 'groq' || body?.provider === 'openrouter' ? body.provider : 'gemini';
    const task = body?.task === 'caption' || body?.task === 'narration' ? body.task : 'storyboard';
    const slideCount = Math.min(6, Math.max(2, Number(body?.slideCount || 4)));

    const systemPrompt =
      task === 'caption'
        ? 'تو نویسندهٔ حرفه‌ای شبکه‌های اجتماعی فارسی هستی. فقط یک کپشن جذاب و کوتاه فارسی به همراه ۴ تا ۶ هشتگ مرتبط خروجی بده. بدون توضیحات اضافه.'
        : task === 'narration'
          ? 'تو گوینده و نویسندهٔ نریشن ویدئو به زبان فارسی هستی. فقط متن گویندگی روان، طبیعی و آمادهٔ خواندن (حداکثر ۶۵ کلمه) را خروجی بده. بدون عنوان یا توضیح اضافه.'
          : `تو کارگردان ریلز فارسی هستی. دقیقاً ${slideCount} اسلاید کوتاه و جذاب برای ویدئوی ${body?.aspect || '9:16'} طراحی کن. خروجی را فقط به شکل JSON معتبر با ساختار {"scenes":[{"title":"تیتر کوتاه حداکثر ۶ کلمه","subtitle":"زیرتیتر حداکثر ۱۴ کلمه","durationSec":4,"template":"sunset|ocean|emerald|royal|minimal"}]} برگردان.`;

    try {
      if (provider === 'groq') {
        const groqKey = process.env.GROQ_API_KEY?.trim();
        if (!groqKey) {
          return res.status(503).json({
            ok: false,
            error: 'کلید GROQ_API_KEY روی سرور تنظیم نشده است. آن را در تنظیمات محیطی سرور (Secrets / .env) قرار دهید.',
          });
        }
        const upstream = await fetch('https://api.groq.com/openai/v1/chat/completions', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${groqKey}` },
          body: JSON.stringify({
            model: 'llama-3.3-70b-versatile',
            messages: [
              { role: 'system', content: systemPrompt },
              { role: 'user', content: prompt },
            ],
            temperature: 0.7,
            max_tokens: 900,
          }),
          signal: AbortSignal.timeout(40_000),
        });
        const data = await upstream.json().catch(() => null) as { choices?: Array<{ message?: { content?: string } }>; error?: { message?: string } } | null;
        if (!upstream.ok) {
          return res.status(upstream.status).json({
            ok: false,
            error: data?.error?.message || `خطا از سرور Groq (${upstream.status}).`,
          });
        }
        const text = data?.choices?.[0]?.message?.content?.trim() || '';
        return res.json({ ok: true, provider: 'groq', model: 'llama-3.3-70b-versatile', task, text });
      }

      if (provider === 'openrouter') {
        const openRouterKey = process.env.OPENROUTER_API_KEY?.trim();
        if (!openRouterKey) {
          return res.status(503).json({
            ok: false,
            error: 'کلید OPENROUTER_API_KEY روی سرور تنظیم نشده است. آن را در تنظیمات محیطی سرور قرار دهید.',
          });
        }
        const upstream = await fetch('https://openrouter.ai/api/v1/chat/completions', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${openRouterKey}`, 'X-Title': 'Iran Studio' },
          body: JSON.stringify({
            model: 'openrouter/free',
            messages: [
              { role: 'system', content: systemPrompt },
              { role: 'user', content: prompt },
            ],
            max_tokens: 900,
          }),
          signal: AbortSignal.timeout(45_000),
        });
        const data = await upstream.json().catch(() => null) as { choices?: Array<{ message?: { content?: string } }>; error?: { message?: string } } | null;
        if (!upstream.ok) {
          return res.status(upstream.status).json({
            ok: false,
            error: data?.error?.message || `خطا از سرور OpenRouter (${upstream.status}).`,
          });
        }
        const text = data?.choices?.[0]?.message?.content?.trim() || '';
        return res.json({ ok: true, provider: 'openrouter', model: 'openrouter/free', task, text });
      }

      // Default: Google AI / Gemini via Interactions API (gemini-helium)
      const ai = sharedAi();
      if (!ai) {
        return res.status(503).json({
          ok: false,
          error: 'کلید GEMINI_API_KEY روی سرور تنظیم نشده است. آن را در پنل Secrets سرور قرار دهید.',
        });
      }
      const interaction = await ai.interactions.create({
        model: 'gemini-helium',
        input: prompt,
        system_instruction: systemPrompt,
        ...(task === 'storyboard'
          ? {
              response_format: {
                type: 'text',
                mime_type: 'application/json',
                schema: {
                  type: 'object',
                  properties: {
                    scenes: {
                      type: 'array',
                      items: {
                        type: 'object',
                        properties: {
                          title: { type: 'string' },
                          subtitle: { type: 'string' },
                          durationSec: { type: 'number' },
                          template: { type: 'string' },
                        },
                        required: ['title', 'subtitle', 'durationSec', 'template'],
                      },
                    },
                  },
                  required: ['scenes'],
                },
              },
            }
          : {}),
        store: false,
      });
      const text = interaction.output_text?.trim() || '';
      return res.json({ ok: true, provider: 'gemini', model: 'gemini-helium', task, text });
    } catch (err) {
      console.error('Studio script error:', err);
      return res.status(502).json({ ok: false, error: 'خطا در ارتباط با سرویس هوش مصنوعی.' });
    }
  });

  app.post('/api/v1/studio/tts', async (req, res) => {
    const body = req.body as { text?: string; voice?: string; style?: string } | null;
    const text = String(body?.text || '').trim().slice(0, 1200);
    if (!text) {
      return res.status(400).json({ ok: false, error: 'متن گویندگی را وارد کنید.' });
    }
    const audioAi = sharedAudioAi();
    if (!audioAi) {
      return res.status(503).json({
        ok: false,
        error: 'کلید GEMINI_API_KEY روی سرور برای تولید صدا تنظیم نشده است.',
      });
    }
    const allowedVoices = new Set(['Kore', 'Puck', 'Charon', 'Fenrir', 'Zephyr']);
    const voice = allowedVoices.has(String(body?.voice || '')) ? String(body?.voice) : 'Kore';
    const style = String(body?.style || 'Clear, warm Persian narrator').slice(0, 140);

    try {
      const interaction = await audioAi.interactions.create({
        model: 'gemini-3.8-flash-lite-tts',
        input: [
          {
            type: 'text',
            text,
            annotations: [{ type: 'speech_metadata', style }],
          },
        ],
        response_format: { type: 'audio' },
        generation_config: {
          speech_config: [{ language: 'fa-IR', voice }],
        },
        store: false,
      });
      const audio = interaction.output_audio;
      if (!audio?.data) {
        return res.status(502).json({ ok: false, error: 'خروجی صوتی از سرویس دریافت نشد.' });
      }
      return res.json({
        ok: true,
        model: 'gemini-3.8-flash-lite-tts',
        mimeType: audio.mime_type || 'audio/wav',
        audioBase64: audio.data,
      });
    } catch (err) {
      console.error('Studio TTS error:', err);
      return res.status(502).json({ ok: false, error: 'تولید صدای گوینده انجام نشد. سهمیه یا کلید سرور را بررسی کنید.' });
    }
  });

  // Vite middleware in dev, static dist in production
  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true, hmr: false },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    if (fs.existsSync(distDir)) {
      app.use(express.static(distDir));
      app.get('*', (_req, res) => {
        res.sendFile(path.join(distDir, 'index.html'));
      });
    }
  }

  // Create HTTP server + attach WebSocket Blind Mesh / DTN / Nostr relay on /ws/mesh
  const server = http.createServer(app);
  const wss = new WebSocketServer({ server, path: '/ws/mesh' });

  wss.on('connection', (socket) => {
    const nowInit = Date.now();
    const client: MeshClient = {
      socket,
      nodeId: '',
      topics: new Set(),
      connectedAt: nowInit,
      windowStart: nowInit,
      windowCount: 0,
    };
    meshClients.add(client);

    // Send live welcome stats from persistent SQLite store
    const initialStats = relayDb.getStats();
    safeSend(socket, {
      op: 'welcome',
      peers: meshClients.size,
      dtnBundles: initialStats.activeDtnBundles,
      persistent: true,
    });

    socket.on('message', (raw) => {
      if (!allowClientFrame(client)) {
        safeSend(socket, { op: 'error', code: 'RATE_LIMITED' });
        return;
      }
      try {
        const text = typeof raw === 'string' ? raw : raw.toString('utf8');
        if (text.length > 512 * 1024) return;
        const msg = JSON.parse(text) as Record<string, unknown>;
        const op = String(msg.op || '');

        if (op === 'hello') {
          const nid = String(msg.nodeId || '').replace(/[^a-f0-9]/gi, '').slice(0, 32);
          if (nid) client.nodeId = nid;
          return;
        }

        if (op === 'sub') {
          const topic = String(msg.topic || '').slice(0, 128);
          if (!topic || !/^[a-zA-Z0-9_:./-]+$/.test(topic)) return;
          client.topics.add(topic);
          // Flush any persisted opaque blind envelopes for this mailbox tag
          const queued = relayDb.getEnvelopesForTopic(topic);
          for (const entry of queued) {
            safeSend(socket, { op: 'envelope', topic, id: entry.id, wire: entry.wire });
          }
          return;
        }

        if (op === 'pub') {
          const topic = String(msg.topic || '').slice(0, 128);
          const id = String(msg.id || '').slice(0, 64);
          const wire = String(msg.wire || '');
          if (!topic || !id || !wire) return;
          const result = relayDb.putBlindEnvelope(topic, id, wire);
          if (result.duplicate || !result.stored) return;
          for (const peer of meshClients) {
            if (peer !== client && peer.topics.has(topic)) {
              safeSend(peer.socket, { op: 'envelope', topic, id, wire });
            }
          }
          return;
        }

        // Meshtastic-style multi-hop routed packet relay (hop limit + persistent duplicate cache)
        if (op === 'mesh_packet') {
          const senderId = String(msg.senderId || '').slice(0, 32);
          const packetId = String(msg.packetId || '').slice(0, 32);
          const hopLimit = Number(msg.hopLimit || 0);
          if (!senderId || !packetId || !Number.isFinite(hopLimit)) return;
          const key = `mesh:${senderId}:${packetId}`;
          if (relayDb.checkAndMarkSeen(key, SEEN_TTL_MS)) {
            relayDb.incrementMetric('duplicates_suppressed');
            return;
          }
          if (hopLimit <= 0) return;
          const safeHop = Math.min(7, Math.max(0, Math.floor(hopLimit) - 1));
          const next = { ...msg, hopLimit: safeHop, relayedBy: 'iran-ws-relay' };
          relayDb.incrementMetric('packets_forwarded');
          for (const peer of meshClients) {
            if (peer !== client) safeSend(peer.socket, next);
          }
          return;
        }

        // Serval Rhizome-style persistent DTN bundle manifest advertisement & storage
        if (op === 'dtn_offer') {
          pruneRelayCaches();
          const summaries = relayDb.listDtnInventory();
          safeSend(socket, { op: 'dtn_inventory', items: summaries });
          return;
        }

        if (op === 'dtn_put') {
          const bundle = msg.bundle as PersistedRelayBundle | undefined;
          if (!bundle) return;
          const res = relayDb.putDtnBundle(bundle);
          if (!res.accepted) {
            safeSend(socket, { op: 'dtn_ack', id: bundle.id, accepted: false, reason: res.reason });
            return;
          }
          safeSend(socket, { op: 'dtn_ack', id: bundle.id, accepted: true });
          for (const peer of meshClients) {
            if (peer !== client) {
              safeSend(peer.socket, {
                op: 'dtn_inventory',
                items: [{
                  id: bundle.id,
                  version: bundle.version,
                  service: bundle.service,
                  size: bundle.size,
                  expiresAt: bundle.expiresAt,
                }],
              });
            }
          }
          return;
        }

        if (op === 'dtn_get') {
          const id = String(msg.id || '');
          const bundle = relayDb.getDtnBundle(id);
          if (bundle) {
            safeSend(socket, { op: 'dtn_bundle', bundle });
          }
          return;
        }

        // Nostr-compatible ephemeral event fan-out (with persistent duplicate cache)
        if (op === 'nostr_event') {
          const ev = msg.event as { id?: string; kind?: number } | undefined;
          if (!ev || typeof ev.id !== 'string' || !/^[a-f0-9]{64}$/.test(ev.id)) return;
          if (relayDb.checkAndMarkSeen(`nostr:${ev.id}`, SEEN_TTL_MS)) {
            relayDb.incrementMetric('duplicates_suppressed');
            return;
          }
          relayDb.incrementMetric('nostr_events_relayed');
          for (const peer of meshClients) {
            if (peer !== client) safeSend(peer.socket, { op: 'nostr_event', event: ev });
          }
        }
      } catch {
        // Ignore malformed frames
      }
    });

    socket.on('close', () => {
      meshClients.delete(client);
    });
  });

  const shutdown = () => {
    try { relayDb.close(); } catch { /* noop */ }
  };
  process.once('SIGINT', shutdown);
  process.once('SIGTERM', shutdown);

  server.listen(PORT, '0.0.0.0', () => {
    console.log(`Iran Mesh server listening on http://0.0.0.0:${PORT} (SQLite WAL: ${relayDb.dbPath})`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
