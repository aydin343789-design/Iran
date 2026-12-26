import 'dotenv/config';
import express, { type Request, type Response } from 'express';
import http from 'http';
import path from 'path';
import fs from 'fs';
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
// Real-time Blind Mesh / DTN / Nostr Ephemeral Relay Server (/ws/mesh)
// Zero plaintext stored — relays only opaque ciphertext envelopes, signed
// DTN manifests, Meshtastic-header packets (with hopLimit), and NIP-01 events.
// ---------------------------------------------------------------------------
interface BlindRelayBundle {
  id: string;
  version: number;
  service: string;
  senderSid: string;
  recipientTag: string;
  size: number;
  expiresAt: number;
  manifestJson: string;
  payloadB64: string;
}

interface MeshClient {
  socket: WebSocket;
  nodeId: string;
  topics: Set<string>;
  connectedAt: number;
}

const meshClients = new Set<MeshClient>();
const dtnBundles = new Map<string, BlindRelayBundle>();
const seenPacketIds = new Map<string, number>(); // key -> expiresAt
const blindMailboxQueue = new Map<string, Array<{ id: string; wire: string; ts: number }>>();

let relayPacketsForwarded = 0;
let relayDuplicatesSuppressed = 0;
let relayNostrEventsRelayed = 0;

const MAX_DTN_BUNDLES = 400;
const MAX_DTN_PAYLOAD_BYTES = 256 * 1024;
const SEEN_TTL_MS = 5 * 60 * 1000;
const MAILBOX_MAX_PER_TOPIC = 50;

function pruneRelayCaches() {
  const now = Date.now();
  for (const [k, exp] of seenPacketIds) {
    if (exp <= now) seenPacketIds.delete(k);
  }
  for (const [id, b] of dtnBundles) {
    if (b.expiresAt <= now) dtnBundles.delete(id);
  }
  for (const [topic, list] of blindMailboxQueue) {
    const kept = list.filter((item) => now - item.ts < 24 * 60 * 60 * 1000).slice(-MAILBOX_MAX_PER_TOPIC);
    if (kept.length === 0) blindMailboxQueue.delete(topic);
    else blindMailboxQueue.set(topic, kept);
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

  // Health & live mesh relay stats
  const healthHandler = (_req: Request, res: Response) => {
    res.json({
      ok: true,
      version: '2.0.0-pasargad-mesh-pro',
      push: false,
      transports: ['mqtt-ws', 'nostr-nip01', 'webrtc-btp', 'ws-blind-relay', 'dtn-rhizome'],
      geminiConfigured: Boolean(process.env.GEMINI_API_KEY),
    });
  };
  app.get('/api/health', healthHandler);
  app.get('/api/v1/health', healthHandler);

  app.get('/api/v1/mesh/stats', (_req, res) => {
    pruneRelayCaches();
    res.json({
      ok: true,
      connectedPeers: meshClients.size,
      activeDtnBundles: dtnBundles.size,
      blindTopics: blindMailboxQueue.size,
      packetsForwarded: relayPacketsForwarded,
      duplicatesSuppressed: relayDuplicatesSuppressed,
      nostrEventsRelayed: relayNostrEventsRelayed,
    });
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

  // Public Telegram avatar proxy
  app.get('/api/v1/connect/avatar/:username', async (req, res) => {
    const username = String(req.params.username || '').trim();
    if (!/^[A-Za-z0-9_]{4,64}$/.test(username)) return res.status(400).end();
    const candidates = [
      `https://t.me/i/userpic/320/${encodeURIComponent(username)}.jpg`,
      `https://t.me/i/userpic/320/${encodeURIComponent(username)}`,
    ];
    for (const target of candidates) {
      try {
        const upstream = await fetch(target, {
          headers: { 'User-Agent': 'Mozilla/5.0' },
          redirect: 'follow',
          cache: 'no-store',
          signal: AbortSignal.timeout(9000),
        });
        const type = upstream.headers.get('content-type') || '';
        if (!upstream.ok || !type.startsWith('image/')) continue;
        res.setHeader('Content-Type', type);
        res.setHeader('Cache-Control', 'public, max-age=86400');
        const buf = Buffer.from(await upstream.arrayBuffer());
        return res.status(200).send(buf);
      } catch {
        // try next
      }
    }
    return res.status(404).end();
  });

  // Public Telegram CDN media proxy
  const isAllowedMedia = (target: string) =>
    /^https:\/\/(?:cdn\d*\.telesco\.pe|t\.me\/i\/userpic)\//i.test(target);

  app.get('/api/v1/connect/media', async (req, res) => {
    const target = String(req.query.url || '');
    if (!isAllowedMedia(target)) return res.status(403).json({ error: 'media_origin_not_allowed' });
    const headers: Record<string, string> = {
      'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124.0.0.0 Safari/537.36',
    };
    if (req.headers.range) headers.Range = String(req.headers.range);
    try {
      const upstream = await fetch(target, { headers, redirect: 'follow', cache: 'no-store', signal: AbortSignal.timeout(25_000) });
      if (!upstream.ok && upstream.status !== 206) return res.status(upstream.status).end();
      for (const h of ['content-type', 'content-length', 'content-range', 'accept-ranges', 'etag']) {
        const val = upstream.headers.get(h);
        if (val) res.setHeader(h, val);
      }
      res.setHeader('Cache-Control', 'public, max-age=86400');
      const buf = Buffer.from(await upstream.arrayBuffer());
      res.status(upstream.status).send(buf);
    } catch {
      res.status(502).end();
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

  // AI chat endpoint (OpenRouter user key OR server-side GEMINI_API_KEY via @google/genai)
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
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${openRouterKey}`, 'X-Title': 'Pasargad' },
          body: JSON.stringify({ model, messages: body.messages, max_tokens: 1500 }),
          signal: AbortSignal.timeout(60_000),
        });
        res.setHeader('Content-Type', upstream.headers.get('content-type') || 'application/json');
        return res.status(upstream.status).send(Buffer.from(await upstream.arrayBuffer()));
      } catch {
        return res.status(502).json({ error: { message: 'سرور به OpenRouter وصل نشد.' } });
      }
    }

    const geminiKey = process.env.GEMINI_API_KEY?.trim();
    if (!geminiKey) {
      return res.status(401).json({ error: { message: 'کلید OpenRouter تنظیم نشده است. آن را در تنظیمات → ربات‌ها وارد کنید.' } });
    }

    try {
      const ai = new GoogleGenAI({ apiKey: geminiKey });
      const systemMsg = body.messages.find((m) => m.role === 'system')?.content || '';
      const convo = body.messages
        .filter((m) => m.role !== 'system')
        .map((m) => `${m.role === 'user' ? 'کاربر' : 'دستیار'}: ${m.content}`)
        .join('\n\n');
      const response = await ai.models.generateContent({
        model: 'gemini-2.5-flash',
        contents: convo || 'سلام',
        config: systemMsg ? { systemInstruction: systemMsg } : undefined,
      });
      const text = response.text || '';
      return res.json({
        choices: [{ message: { role: 'assistant', content: text } }],
      });
    } catch (err) {
      console.error('Gemini proxy error:', err);
      return res.status(502).json({ error: { message: 'خطا در دریافت پاسخ از سرویس هوشمند.' } });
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
    const client: MeshClient = {
      socket,
      nodeId: '',
      topics: new Set(),
      connectedAt: Date.now(),
    };
    meshClients.add(client);

    // Send live welcome stats
    safeSend(socket, {
      op: 'welcome',
      peers: meshClients.size,
      dtnBundles: dtnBundles.size,
    });

    socket.on('message', (raw) => {
      try {
        const text = typeof raw === 'string' ? raw : raw.toString('utf8');
        if (text.length > 512 * 1024) return;
        const msg = JSON.parse(text) as Record<string, unknown>;
        const op = String(msg.op || '');

        if (op === 'hello') {
          const nid = String(msg.nodeId || '').slice(0, 32);
          if (nid) client.nodeId = nid;
          return;
        }

        if (op === 'sub') {
          const topic = String(msg.topic || '').slice(0, 128);
          if (!topic) return;
          client.topics.add(topic);
          // Flush any queued opaque blind envelopes for this mailbox tag
          const queued = blindMailboxQueue.get(topic);
          if (queued && queued.length > 0) {
            for (const entry of queued) {
              safeSend(socket, { op: 'envelope', topic, id: entry.id, wire: entry.wire });
            }
          }
          return;
        }

        if (op === 'pub') {
          const topic = String(msg.topic || '').slice(0, 128);
          const id = String(msg.id || '').slice(0, 64);
          const wire = String(msg.wire || '');
          if (!topic || !id || !wire) return;
          const dedupKey = `pub:${id}`;
          if (seenPacketIds.has(dedupKey)) {
            relayDuplicatesSuppressed += 1;
            return;
          }
          seenPacketIds.set(dedupKey, Date.now() + SEEN_TTL_MS);
          const list = blindMailboxQueue.get(topic) || [];
          list.push({ id, wire, ts: Date.now() });
          blindMailboxQueue.set(topic, list.slice(-MAILBOX_MAX_PER_TOPIC));
          relayPacketsForwarded += 1;
          for (const peer of meshClients) {
            if (peer !== client && peer.topics.has(topic)) {
              safeSend(peer.socket, { op: 'envelope', topic, id, wire });
            }
          }
          return;
        }

        // Meshtastic-style multi-hop routed packet relay (with hop limit + duplicate cache)
        if (op === 'mesh_packet') {
          const senderId = String(msg.senderId || '').slice(0, 32);
          const packetId = String(msg.packetId || '').slice(0, 32);
          const hopLimit = Number(msg.hopLimit || 0);
          if (!senderId || !packetId) return;
          const key = `mesh:${senderId}:${packetId}`;
          if (seenPacketIds.has(key)) {
            relayDuplicatesSuppressed += 1;
            return;
          }
          seenPacketIds.set(key, Date.now() + SEEN_TTL_MS);
          if (hopLimit <= 0) return;
          const next = { ...msg, hopLimit: hopLimit - 1, relayedBy: 'pasargad-ws-relay' };
          relayPacketsForwarded += 1;
          for (const peer of meshClients) {
            if (peer !== client) safeSend(peer.socket, next);
          }
          return;
        }

        // Serval Rhizome-style DTN bundle manifest advertisement & storage
        if (op === 'dtn_offer') {
          pruneRelayCaches();
          const summaries = [...dtnBundles.values()].map((b) => ({
            id: b.id,
            version: b.version,
            service: b.service,
            size: b.size,
            expiresAt: b.expiresAt,
          }));
          safeSend(socket, { op: 'dtn_inventory', items: summaries });
          return;
        }

        if (op === 'dtn_put') {
          const bundle = msg.bundle as BlindRelayBundle | undefined;
          if (!bundle || typeof bundle.id !== 'string' || !/^[a-f0-9]{64}$/i.test(bundle.id)) return;
          if (!Number.isSafeInteger(bundle.version) || bundle.version < 1) return;
          if (!Number.isSafeInteger(bundle.size) || bundle.size > MAX_DTN_PAYLOAD_BYTES) return;
          if (!Number.isSafeInteger(bundle.expiresAt) || bundle.expiresAt <= Date.now()) return;
          const existing = dtnBundles.get(bundle.id);
          // Version-monotonic rule from Serval Rhizome
          if (existing && existing.version >= bundle.version) return;
          if (dtnBundles.size >= MAX_DTN_BUNDLES && !existing) {
            const oldest = [...dtnBundles.values()].sort((a, b) => a.expiresAt - b.expiresAt)[0];
            if (oldest) dtnBundles.delete(oldest.id);
          }
          dtnBundles.set(bundle.id, bundle);
          relayPacketsForwarded += 1;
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
          const bundle = dtnBundles.get(id);
          if (bundle && bundle.expiresAt > Date.now()) {
            safeSend(socket, { op: 'dtn_bundle', bundle });
          }
          return;
        }

        // Nostr-compatible ephemeral event fan-out (Zemzeme / bitchat style)
        if (op === 'nostr_event') {
          const ev = msg.event as { id?: string; kind?: number } | undefined;
          if (!ev || typeof ev.id !== 'string' || !/^[a-f0-9]{64}$/.test(ev.id)) return;
          const dedupKey = `nostr:${ev.id}`;
          if (seenPacketIds.has(dedupKey)) {
            relayDuplicatesSuppressed += 1;
            return;
          }
          seenPacketIds.set(dedupKey, Date.now() + SEEN_TTL_MS);
          relayNostrEventsRelayed += 1;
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

  server.listen(PORT, '0.0.0.0', () => {
    console.log(`Pasargad Mesh Pro server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
