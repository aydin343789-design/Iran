import { useEffect, useState } from 'react';
import {
  BookmarkPlus, Camera, Copy, ExternalLink, Film, Grid2X2, LogOut,
  MessageCircle, Play, Radio, RefreshCw, Rss, Send, ShieldCheck, Trash2, X,
} from 'lucide-react';
import {
  igLoadConversations, igLoadFeed, igLoadProfile, igLoadRssFeed, igLoadStories,
  igLoadTelegramMirrorFeed, igSendMessage, resolveBridgeMediaUrl, sanitizeExternalLink,
  type IgConversation, type IgMediaItem, type IgProfile, type IgStoryItem,
} from '../core/instagramBridge';
import { toFaDigits } from '../core/encoding';
import { useBackLayer } from '../core/backStack';

type BridgeMode = 'telegram' | 'rss' | 'meta';
type MetaTab = 'feed' | 'stories' | 'dm';
type FeedView = 'grid' | 'reels';

interface SavedBridgeSource {
  id: string;
  kind: 'telegram' | 'rss';
  value: string;
  label: string;
}

const SAVED_SOURCES_KEY = 'pasargad_ig_bridge_sources_v1';
const QUICK_CHANNELS = ['telegram', 'durov', 'varzesh3', 'bbcpersian'];

function loadSavedSources(): SavedBridgeSource[] {
  try {
    const raw = localStorage.getItem(SAVED_SOURCES_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw) as unknown;
    if (!Array.isArray(parsed)) return [];
    return parsed
      .filter((item): item is SavedBridgeSource => {
        if (!item || typeof item !== 'object') return false;
        const s = item as Record<string, unknown>;
        if (s.kind !== 'telegram' && s.kind !== 'rss') return false;
        if (typeof s.id !== 'string' || typeof s.value !== 'string' || typeof s.label !== 'string') return false;
        if (s.kind === 'rss' && !/^https:\/\//i.test(s.value)) return false;
        if (s.kind === 'telegram' && !/^[A-Za-z0-9_]{4,64}$/.test(s.value)) return false;
        return true;
      })
      .slice(0, 16);
  } catch {
    return [];
  }
}

function saveSources(list: SavedBridgeSource[]): void {
  try {
    localStorage.setItem(SAVED_SOURCES_KEY, JSON.stringify(list.slice(0, 16)));
  } catch {
    // Ignore storage quota errors
  }
}

function extractTelegramHandle(raw: string): string {
  return raw
    .trim()
    .replace(/^https?:\/\/(?:t\.me|telegram\.me)\/(?:s\/)?/i, '')
    .replace(/^@/, '')
    .replace(/\/.*$/, '');
}

export function InstagramBridgeSheet({
  onClose,
  notify,
}: {
  onClose: () => void;
  notify: (msg: string) => void;
}) {
  useBackLayer(true, onClose);

  const [mode, setMode] = useState<BridgeMode>('telegram');
  const [feedView, setFeedView] = useState<FeedView>('grid');
  const [savedSources, setSavedSources] = useState<SavedBridgeSource[]>(() => loadSavedSources());
  const [activeLightbox, setActiveLightbox] = useState<{ item: IgMediaItem; source: BridgeMode } | null>(null);
  const [lightboxError, setLightboxError] = useState(false);

  // Mode 1: Telegram Public Channel -> Instagram-style Feed (No token, No VPN)
  const [tgInput, setTgInput] = useState('');
  const [tgTitle, setTgTitle] = useState('');
  const [tgUsername, setTgUsername] = useState('');
  const [tgItems, setTgItems] = useState<IgMediaItem[]>([]);
  const [tgLoading, setTgLoading] = useState(false);
  const [tgError, setTgError] = useState('');

  // Mode 2: Public RSS / Atom / JSON Feed Bridge (No token, No VPN)
  const [rssInput, setRssInput] = useState('');
  const [rssTitle, setRssTitle] = useState('');
  const [rssActiveUrl, setRssActiveUrl] = useState('');
  const [rssItems, setRssItems] = useState<IgMediaItem[]>([]);
  const [rssLoading, setRssLoading] = useState(false);
  const [rssError, setRssError] = useState('');

  // Mode 3: Official Meta Graph API v21.0 — token strictly in React RAM only
  const [tokenInput, setTokenInput] = useState('');
  const [token, setToken] = useState('');
  const [profile, setProfile] = useState<IgProfile | null>(null);
  const [metaFeed, setMetaFeed] = useState<IgMediaItem[]>([]);
  const [stories, setStories] = useState<IgStoryItem[]>([]);
  const [conversations, setConversations] = useState<IgConversation[]>([]);
  const [metaTab, setMetaTab] = useState<MetaTab>('feed');
  const [metaLoading, setMetaLoading] = useState(false);
  const [metaError, setMetaError] = useState('');
  const [dmError, setDmError] = useState('');
  const [storiesError, setStoriesError] = useState('');
  const [replyText, setReplyText] = useState<Record<string, string>>({});
  const [sendingTo, setSendingTo] = useState<string | null>(null);

  useEffect(() => {
    saveSources(savedSources);
  }, [savedSources]);

  const upsertSavedSource = (kind: 'telegram' | 'rss', value: string, label: string) => {
    setSavedSources((prev) => {
      const exists = prev.find((s) => s.kind === kind && s.value.toLowerCase() === value.toLowerCase());
      if (exists) {
        return prev.map((s) => (s.id === exists.id ? { ...s, label: label || s.label } : s));
      }
      const next: SavedBridgeSource = {
        id: `${kind}:${value.toLowerCase()}`,
        kind,
        value,
        label: label.slice(0, 48) || value,
      };
      return [next, ...prev].slice(0, 16);
    });
    notify('منبع در میان‌برهای سریع ذخیره شد.');
  };

  const removeSavedSource = (id: string) => {
    setSavedSources((prev) => prev.filter((s) => s.id !== id));
  };

  const loadTelegramFeed = async (rawHandle?: string) => {
    const raw = (rawHandle ?? tgInput).trim();
    if (/instagram\.com/i.test(raw)) {
      setTgError('لینک مستقیم اینستاگرام بدون لاگین توسط Meta بسته است؛ برای پیج اینستاگرام از تب «فید RSS / JSON» (لینک RSSHub/RSS.app) یا «Meta رسمی» استفاده کنید، یا آینهٔ تلگرامی پیج را اینجا وارد کنید.');
      return;
    }
    const handle = extractTelegramHandle(raw);
    if (!/^[A-Za-z0-9_]{4,64}$/.test(handle)) {
      setTgError('شناسه کانال عمومی تلگرام معتبر نیست (مثال: @telegram).');
      return;
    }
    setTgLoading(true);
    setTgError('');
    const res = await igLoadTelegramMirrorFeed(handle);
    setTgLoading(false);
    if (!res.ok) {
      setTgError(res.error);
      return;
    }
    setTgUsername(res.username);
    setTgTitle(res.title);
    setTgItems(res.items);
    setTgInput(`@${res.username}`);
  };

  // Auto-load a live public feed on first open so users immediately verify video/photo streaming works
  useEffect(() => {
    const initialTg = savedSources.find((s) => s.kind === 'telegram')?.value || 'telegram';
    void loadTelegramFeed(initialTg);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const loadRssBridge = async (rawUrl?: string) => {
    const target = (rawUrl ?? rssInput).trim();
    if (!/^https:\/\/\S+/i.test(target)) {
      setRssError('لطفاً آدرس معتبر https:// برای فید RSS / Atom / JSON وارد کنید.');
      return;
    }
    setRssLoading(true);
    setRssError('');
    const res = await igLoadRssFeed(target);
    setRssLoading(false);
    if (!res.ok) {
      setRssError(res.error);
      return;
    }
    setRssActiveUrl(target);
    setRssTitle(res.title);
    setRssItems(res.items);
    setRssInput(target);
  };

  const loadAllMeta = async (activeToken: string) => {
    setMetaLoading(true);
    setMetaError('');
    setDmError('');
    setStoriesError('');
    const profRes = await igLoadProfile(activeToken);
    if (!profRes.ok) {
      setMetaError(profRes.error);
      setMetaLoading(false);
      return;
    }
    const me = profRes.data.profile;
    setProfile(me);
    setToken(activeToken);

    const [feedRes, storyRes, dmRes] = await Promise.all([
      igLoadFeed(activeToken, 20),
      igLoadStories(activeToken, me.id),
      igLoadConversations(activeToken),
    ]);

    if (feedRes.ok) setMetaFeed(feedRes.data.items);
    else setMetaError(feedRes.error);

    if (storyRes.ok) setStories(storyRes.data.items);
    else setStoriesError(storyRes.error);

    if (dmRes.ok) setConversations(dmRes.data.conversations);
    else setDmError(dmRes.error);

    setMetaLoading(false);
  };

  const handleMetaConnect = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = tokenInput.trim();
    if (cleaned.length < 24) {
      setMetaError('لطفاً توکن رسمی معتبر Instagram Graph API را وارد کنید.');
      return;
    }
    await loadAllMeta(cleaned);
    setTokenInput('');
  };

  const handleMetaDisconnect = () => {
    setToken('');
    setTokenInput('');
    setProfile(null);
    setMetaFeed([]);
    setStories([]);
    setConversations([]);
    setMetaError('');
    setDmError('');
    setStoriesError('');
    notify('اتصال Meta قطع و توکن از حافظه موقت پاک شد.');
  };

  const handleSendReply = async (convId: string, recipientId: string) => {
    const text = (replyText[convId] || '').trim();
    if (!text || !token) return;
    setSendingTo(convId);
    const res = await igSendMessage(token, recipientId, text);
    setSendingTo(null);
    if (!res.ok) {
      notify(res.error);
      return;
    }
    setReplyText((prev) => ({ ...prev, [convId]: '' }));
    notify('پیام دایرکت از طریق API رسمی ارسال شد.');
    const refreshed = await igLoadConversations(token);
    if (refreshed.ok) setConversations(refreshed.data.conversations);
  };

  const copySafeLink = async (raw?: string) => {
    const safe = sanitizeExternalLink(raw);
    if (!safe) return;
    try {
      await navigator.clipboard.writeText(safe);
      notify('لینک پست کپی شد.');
    } catch {
      notify('کپی لینک ممکن نشد.');
    }
  };

  const renderMediaCards = (items: IgMediaItem[], source: BridgeMode, emptyText: string) => {
    if (items.length === 0) {
      return (
        <div className="text-center text-xs py-10 rounded-xl border border-dashed" style={{ color: 'var(--tg-text-secondary)', borderColor: 'var(--tg-border)' }}>
          {emptyText}
        </div>
      );
    }

    const filtered = feedView === 'reels'
      ? items.filter((i) => i.media_type === 'VIDEO' || i.media_product_type === 'REELS')
      : items;

    if (filtered.length === 0) {
      return (
        <div className="text-center text-xs py-8 rounded-xl border border-dashed" style={{ color: 'var(--tg-text-secondary)', borderColor: 'var(--tg-border)' }}>
          در این منبع فعلاً ویدئو/ریلزی یافت نشد. روی «شبکه پست‌ها» بزنید تا همه پست‌ها دیده شوند.
        </div>
      );
    }

    return (
      <div className={feedView === 'reels' ? 'grid grid-cols-2 sm:grid-cols-3 gap-2.5' : 'grid grid-cols-1 sm:grid-cols-2 gap-3'}>
        {filtered.map((item) => {
          const isVideo = item.media_type === 'VIDEO';
          const src = resolveBridgeMediaUrl(item.media_url, source);
          const poster = resolveBridgeMediaUrl(item.thumbnail_url, source);
          const safeLink = sanitizeExternalLink(item.permalink);

          return (
            <article
              key={item.id}
              className="rounded-xl border overflow-hidden flex flex-col"
              style={{ borderColor: 'var(--tg-border)', backgroundColor: 'var(--tg-code-bg)' }}
            >
              <button
                type="button"
                onClick={() => { setLightboxError(false); setActiveLightbox({ item, source }); }}
                className={`relative w-full bg-black flex items-center justify-center overflow-hidden cursor-pointer ${feedView === 'reels' ? 'aspect-[9/16]' : 'aspect-[4/5]'}`}
              >
                {isVideo && poster ? (
                  <img src={poster} alt="" loading="lazy" decoding="async" className="w-full h-full object-cover" />
                ) : isVideo && src ? (
                  <video src={src} preload="metadata" muted playsInline className="w-full h-full object-cover" />
                ) : src ? (
                  <img src={src} alt="" loading="lazy" decoding="async" className="w-full h-full object-cover" />
                ) : poster ? (
                  <img src={poster} alt="" loading="lazy" decoding="async" className="w-full h-full object-cover" />
                ) : (
                  <Film size={28} className="text-zinc-500" />
                )}
                {isVideo && (
                  <div className="absolute inset-0 bg-black/25 flex items-center justify-center">
                    <span className="w-10 h-10 rounded-full bg-black/65 border border-white/25 flex items-center justify-center text-white">
                      <Play size={18} className="mr-0.5" fill="currentColor" />
                    </span>
                  </div>
                )}
                {(item.media_product_type === 'REELS' || isVideo) && (
                  <span className="absolute top-2 left-2 px-2 py-0.5 rounded bg-black/70 text-white text-[10px] font-bold">
                    REEL
                  </span>
                )}
              </button>
              <div className="p-2.5 space-y-1.5 text-xs flex-1 flex flex-col justify-between">
                <p className="line-clamp-2 leading-relaxed">{item.caption || 'بدون کپشن'}</p>
                <div className="flex items-center justify-between gap-2 text-[11px]" style={{ color: 'var(--tg-text-secondary)' }}>
                  <span className="truncate">
                    {item.like_count !== undefined ? `♥ ${toFaDigits(item.like_count)}` : ''}
                    {item.comments_count !== undefined ? ` · 💬 ${toFaDigits(item.comments_count)}` : ''}
                    {item.like_count === undefined && item.timestamp
                      ? new Date(item.timestamp).toLocaleDateString('fa-IR')
                      : ''}
                  </span>
                  {safeLink && (
                    <div className="flex items-center gap-1.5 shrink-0">
                      <button
                        type="button"
                        onClick={() => void copySafeLink(safeLink)}
                        className="p-1 rounded hover:bg-[var(--tg-bg-hover)] cursor-pointer"
                        title="کپی لینک"
                      >
                        <Copy size={12} />
                      </button>
                      <a
                        href={safeLink}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex items-center gap-1 hover:underline"
                      >
                        منبع <ExternalLink size={11} />
                      </a>
                    </div>
                  )}
                </div>
              </div>
            </article>
          );
        })}
      </div>
    );
  };

  const savedForMode = mode === 'meta' ? [] : savedSources.filter((s) => s.kind === mode);

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-3 sm:p-5"
      style={{ backgroundColor: 'rgba(0,0,0,0.68)' }}
      onClick={onClose}
    >
      <div
        className="w-full max-w-2xl max-h-[90dvh] rounded-2xl border overflow-hidden flex flex-col"
        style={{ backgroundColor: 'var(--tg-bg)', borderColor: 'var(--tg-border)', color: 'var(--tg-text)' }}
        onClick={(e) => e.stopPropagation()}
        dir="rtl"
      >
        {/* Header */}
        <div
          className="px-4 py-3 border-b flex items-center justify-between gap-2"
          style={{ borderColor: 'var(--tg-border)' }}
        >
          <div className="flex items-center gap-2.5 min-w-0">
            <div
              className="w-9 h-9 rounded-xl flex items-center justify-center shrink-0"
              style={{ background: 'linear-gradient(135deg, #f58529, #dd2a7b, #8134af)' }}
            >
              <Camera size={18} color="#fff" />
            </div>
            <div className="min-w-0">
              <div className="font-bold text-sm truncate">پل واقعی اینستاگرام و رسانه‌ها (بدون فیلترشکن)</div>
              <div className="text-[11px] truncate" style={{ color: 'var(--tg-text-secondary)' }}>
                {mode === 'telegram' && (tgUsername ? `آینهٔ زندهٔ @${tgUsername}` : 'کانال عمومی تلگرام در نمای ریلز و گرید — بدون توکن')}
                {mode === 'rss' && (rssTitle || 'اتصال پیج عمومی با فید RSS / Atom / JSON — بدون توکن')}
                {mode === 'meta' && (profile ? `متصل به @${profile.username}` : 'اتصال رسمی Meta Graph API v21.0 (توکن موقت در RAM)')}
              </div>
            </div>
          </div>
          <div className="flex items-center gap-1">
            {mode === 'meta' && token && (
              <>
                <button
                  type="button"
                  onClick={() => void loadAllMeta(token)}
                  disabled={metaLoading}
                  className="p-2 rounded-lg hover:bg-[var(--tg-bg-hover)] cursor-pointer"
                  title="به‌روزرسانی"
                >
                  <RefreshCw size={16} className={metaLoading ? 'animate-spin' : ''} />
                </button>
                <button
                  type="button"
                  onClick={handleMetaDisconnect}
                  className="p-2 rounded-lg hover:bg-[var(--tg-bg-hover)] cursor-pointer text-rose-500"
                  title="قطع اتصال و پاک‌کردن توکن"
                >
                  <LogOut size={16} />
                </button>
              </>
            )}
            <button type="button" onClick={onClose} className="p-2 rounded-lg hover:bg-[var(--tg-bg-hover)] cursor-pointer">
              <X size={18} />
            </button>
          </div>
        </div>

        {/* 3 Real Bridge Modes Switcher */}
        <div className="px-4 pt-3 pb-2 border-b flex flex-wrap items-center justify-between gap-2" style={{ borderColor: 'var(--tg-border)' }}>
          <div className="flex items-center gap-1 p-1 rounded-xl" style={{ backgroundColor: 'var(--tg-search-bg)' }}>
            <button
              type="button"
              onClick={() => setMode('telegram')}
              className={`px-2.5 py-1.5 rounded-lg text-[11px] font-bold flex items-center gap-1.5 cursor-pointer transition-colors ${mode === 'telegram' ? 'bg-[var(--tg-bg)] shadow-sm' : ''}`}
            >
              <Radio size={13} />
              آینه تلگرام
            </button>
            <button
              type="button"
              onClick={() => setMode('rss')}
              className={`px-2.5 py-1.5 rounded-lg text-[11px] font-bold flex items-center gap-1.5 cursor-pointer transition-colors ${mode === 'rss' ? 'bg-[var(--tg-bg)] shadow-sm' : ''}`}
            >
              <Rss size={13} />
              فید RSS / JSON
            </button>
            <button
              type="button"
              onClick={() => setMode('meta')}
              className={`px-2.5 py-1.5 rounded-lg text-[11px] font-bold flex items-center gap-1.5 cursor-pointer transition-colors ${mode === 'meta' ? 'bg-[var(--tg-bg)] shadow-sm' : ''}`}
            >
              <ShieldCheck size={13} />
              Meta رسمی
            </button>
          </div>

          {(mode !== 'meta' || profile) && (
            <div className="flex items-center gap-1 p-1 rounded-xl" style={{ backgroundColor: 'var(--tg-search-bg)' }}>
              <button
                type="button"
                onClick={() => setFeedView('grid')}
                className={`px-2 py-1 rounded-lg text-[11px] font-bold flex items-center gap-1 cursor-pointer ${feedView === 'grid' ? 'bg-[var(--tg-bg)] shadow-sm' : ''}`}
              >
                <Grid2X2 size={12} /> گرید
              </button>
              <button
                type="button"
                onClick={() => setFeedView('reels')}
                className={`px-2 py-1 rounded-lg text-[11px] font-bold flex items-center gap-1 cursor-pointer ${feedView === 'reels' ? 'bg-[var(--tg-bg)] shadow-sm' : ''}`}
              >
                <Film size={12} /> ریلز
              </button>
            </div>
          )}
        </div>

        {/* Body */}
        <div className="flex-1 overflow-y-auto p-4 space-y-4">
          {/* Saved shortcuts for Telegram / RSS modes */}
          {savedForMode.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5">
              {savedForMode.map((s) => (
                <div
                  key={s.id}
                  className="inline-flex items-center gap-1 rounded-lg border pl-1 pr-2.5 py-1 text-[11px]"
                  style={{ borderColor: 'var(--tg-border)', backgroundColor: 'var(--tg-code-bg)' }}
                >
                  <button
                    type="button"
                    onClick={() => {
                      if (s.kind === 'telegram') void loadTelegramFeed(s.value);
                      else void loadRssBridge(s.value);
                    }}
                    className="font-semibold hover:opacity-80 cursor-pointer truncate max-w-[160px]"
                    dir={s.kind === 'telegram' ? 'ltr' : 'auto'}
                  >
                    {s.kind === 'telegram' ? `@${s.value}` : s.label}
                  </button>
                  <button
                    type="button"
                    onClick={() => removeSavedSource(s.id)}
                    className="p-0.5 rounded hover:bg-[var(--tg-bg-hover)] text-rose-500 cursor-pointer"
                    title="حذف میان‌بر"
                  >
                    <Trash2 size={11} />
                  </button>
                </div>
              ))}
            </div>
          )}

          {/* MODE 1: Public Telegram Channel -> Instagram Grid/Reels Mirror */}
          {mode === 'telegram' && (
            <div className="space-y-3.5">
              <div className="rounded-xl p-3 text-xs border leading-relaxed space-y-1" style={{ backgroundColor: 'var(--tg-code-bg)', borderColor: 'var(--tg-border)' }}>
                <div className="font-bold" style={{ color: 'var(--tg-green)' }}>
                  آینهٔ فوری بدون فیلترشکن و بدون نیاز به توکن
                </div>
                <p className="text-[11px]" style={{ color: 'var(--tg-text-secondary)' }}>
                  هر کانال عمومی تلگرام (که پست‌ها یا ریلزهای پیج را بازنشر می‌کند) را اینجا وارد کنید تا از سرور پل بدون فیلترشکن در نمای شبیه اینستاگرام و ریلز پخش شود.
                </p>
              </div>

              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  void loadTelegramFeed();
                }}
                className="flex flex-wrap gap-2"
              >
                <input
                  type="text"
                  value={tgInput}
                  onChange={(e) => setTgInput(e.target.value)}
                  placeholder="@channel_username یا لینک t.me"
                  dir="ltr"
                  className="flex-1 min-w-[200px] px-3.5 py-2 rounded-xl border text-xs font-mono"
                  style={{ backgroundColor: 'var(--tg-search-bg)', borderColor: 'var(--tg-border)', color: 'var(--tg-text)' }}
                />
                <button
                  type="submit"
                  disabled={tgLoading}
                  className="px-4 py-2 rounded-xl text-xs font-bold text-white cursor-pointer disabled:opacity-60"
                  style={{ background: 'linear-gradient(90deg, #dd2a7b, #8134af)' }}
                >
                  {tgLoading ? 'در حال دریافت...' : 'باز کردن فید'}
                </button>
                {tgUsername && (
                  <button
                    type="button"
                    onClick={() => upsertSavedSource('telegram', tgUsername, tgTitle || `@${tgUsername}`)}
                    className="p-2 rounded-xl border cursor-pointer hover:bg-[var(--tg-bg-hover)]"
                    style={{ borderColor: 'var(--tg-border)' }}
                    title="ذخیره میان‌بر"
                  >
                    <BookmarkPlus size={16} />
                  </button>
                )}
              </form>

              <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                <span style={{ color: 'var(--tg-text-secondary)' }}>کانال‌های تست زنده:</span>
                {QUICK_CHANNELS.map((ch) => (
                  <button
                    key={ch}
                    type="button"
                    onClick={() => void loadTelegramFeed(ch)}
                    className={`px-2 py-0.5 rounded-lg border cursor-pointer transition-colors ${tgUsername === ch ? 'border-pink-500 text-pink-500 font-bold' : 'hover:bg-[var(--tg-bg-hover)]'}`}
                    style={{ borderColor: tgUsername === ch ? undefined : 'var(--tg-border)' }}
                    dir="ltr"
                  >
                    @{ch}
                  </button>
                ))}
              </div>

              {tgError && <div className="text-xs text-rose-500 font-medium">{tgError}</div>}

              {tgUsername && (
                <div className="flex items-center justify-between text-xs px-1">
                  <span className="font-bold">{tgTitle} <span className="opacity-60" dir="ltr">(@{tgUsername})</span></span>
                  <span className="text-[11px]" style={{ color: 'var(--tg-text-secondary)' }}>
                    {toFaDigits(tgItems.length)} پست واقعی
                  </span>
                </div>
              )}

              {renderMediaCards(tgItems, 'telegram', 'شناسه یک کانال عمومی را وارد کنید تا پست‌ها و ویدئوهای آن بدون فیلترشکن نمایش داده شوند.')}
            </div>
          )}

          {/* MODE 2: Public RSS / Atom / JSON Feed Bridge */}
          {mode === 'rss' && (
            <div className="space-y-3.5">
              <div className="rounded-xl p-3 text-xs border leading-relaxed space-y-1.5" style={{ backgroundColor: 'var(--tg-code-bg)', borderColor: 'var(--tg-border)' }}>
                <div className="font-bold" style={{ color: 'var(--tg-green)' }}>
                  پل عمومی اینستاگرام بدون توکن Meta (RSS / Atom / JSON Feed)
                </div>
                <p className="text-[11px]" style={{ color: 'var(--tg-text-secondary)' }}>
                  اینستاگرام دسترسی مستقیم بدون لاگین به پیج‌ها را می‌بندد؛ اما اگر فید عمومی پیج خود را با سرویس‌هایی مثل <b>RSSHub</b>، <b>RSS.app</b> یا <b>FetchRSS</b> بسازید، لینک <code>https://</code> آن اینجا بدون فیلترشکن و بدون توکن Meta بارگذاری می‌شود.
                </p>
              </div>

              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  void loadRssBridge();
                }}
                className="flex flex-wrap gap-2"
              >
                <input
                  type="url"
                  value={rssInput}
                  onChange={(e) => setRssInput(e.target.value)}
                  placeholder="https://rss.app/feeds/....xml یا feed.json"
                  dir="ltr"
                  className="flex-1 min-w-[200px] px-3.5 py-2 rounded-xl border text-xs font-mono"
                  style={{ backgroundColor: 'var(--tg-search-bg)', borderColor: 'var(--tg-border)', color: 'var(--tg-text)' }}
                />
                <button
                  type="submit"
                  disabled={rssLoading}
                  className="px-4 py-2 rounded-xl text-xs font-bold text-white cursor-pointer disabled:opacity-60"
                  style={{ background: 'linear-gradient(90deg, #f58529, #dd2a7b)' }}
                >
                  {rssLoading ? 'در حال دریافت...' : 'اتصال فید'}
                </button>
                {rssActiveUrl && (
                  <button
                    type="button"
                    onClick={() => upsertSavedSource('rss', rssActiveUrl, rssTitle || 'فید عمومی')}
                    className="p-2 rounded-xl border cursor-pointer hover:bg-[var(--tg-bg-hover)]"
                    style={{ borderColor: 'var(--tg-border)' }}
                    title="ذخیره میان‌بر"
                  >
                    <BookmarkPlus size={16} />
                  </button>
                )}
              </form>

              {rssError && <div className="text-xs text-rose-500 font-medium">{rssError}</div>}

              {rssTitle && (
                <div className="flex items-center justify-between text-xs px-1">
                  <span className="font-bold truncate">{rssTitle}</span>
                  <span className="text-[11px] shrink-0" style={{ color: 'var(--tg-text-secondary)' }}>
                    {toFaDigits(rssItems.length)} مورد
                  </span>
                </div>
              )}

              {renderMediaCards(rssItems, 'rss', 'لینک HTTPS یک فید عمومی RSS، Atom یا JSON Feed را وارد کنید تا تصاویر و ریلزها در همین پنجره بارگذاری شوند.')}
            </div>
          )}

          {/* MODE 3: Official Meta Graph API v21.0 */}
          {mode === 'meta' && (
            !profile ? (
              <div className="space-y-4">
                <div className="rounded-xl p-3.5 text-xs leading-relaxed border space-y-2" style={{ backgroundColor: 'var(--tg-code-bg)', borderColor: 'var(--tg-border)' }}>
                  <div className="flex items-center gap-1.5 font-bold" style={{ color: 'var(--tg-green)' }}>
                    <ShieldCheck size={15} />
                    اتصال رسمی و امن حساب شخصی Business / Creator
                  </div>
                  <p style={{ color: 'var(--tg-text-secondary)' }}>
                    تمام درخواست‌ها و استریم ویدئو/استوری از سرور پل عبور می‌کند تا در ایران بدون فیلترشکن باز شود. توکن فقط در حافظه موقت همین نشست می‌ماند و روی دیسک یا سرور ذخیره نمی‌شود.
                  </p>
                  <div className="pt-1 flex flex-wrap gap-2">
                    <a
                      href="https://developers.facebook.com/apps/"
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-[11px] font-bold text-white hover:opacity-90"
                      style={{ background: 'linear-gradient(90deg, #dd2a7b, #8134af)' }}
                    >
                      دریافت توکن Meta <ExternalLink size={12} />
                    </a>
                    <a
                      href="https://developers.facebook.com/docs/instagram-platform/instagram-api-with-instagram-login/get-started"
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-[11px] font-bold border hover:opacity-85"
                      style={{ borderColor: 'var(--tg-border)', backgroundColor: 'var(--tg-bg)', color: 'var(--tg-text)' }}
                    >
                      راهنمای رسمی <ExternalLink size={12} />
                    </a>
                  </div>
                </div>

                <form onSubmit={(e) => void handleMetaConnect(e)} className="space-y-3">
                  <label className="block text-xs font-bold">توکن دسترسی اینستاگرام (User Access Token)</label>
                  <input
                    type="password"
                    value={tokenInput}
                    onChange={(e) => setTokenInput(e.target.value)}
                    placeholder="IGAA..."
                    dir="ltr"
                    className="w-full px-3.5 py-2.5 rounded-xl border text-xs font-mono"
                    style={{ backgroundColor: 'var(--tg-search-bg)', borderColor: 'var(--tg-border)', color: 'var(--tg-text)' }}
                  />
                  {metaError && <div className="text-xs text-rose-500 font-medium">{metaError}</div>}
                  <button
                    type="submit"
                    disabled={metaLoading}
                    className="w-full py-2.5 rounded-xl text-sm font-bold text-white cursor-pointer disabled:opacity-60"
                    style={{ background: 'linear-gradient(90deg, #dd2a7b, #8134af)' }}
                  >
                    {metaLoading ? 'در حال اتصال به graph.instagram.com...' : 'اتصال واقعی به اینستاگرام'}
                  </button>
                </form>
              </div>
            ) : (
              <>
                <div className="flex flex-wrap items-center justify-between gap-3 p-3 rounded-xl border" style={{ backgroundColor: 'var(--tg-code-bg)', borderColor: 'var(--tg-border)' }}>
                  <div className="flex items-center gap-3 min-w-0">
                    {profile.profile_picture_url ? (
                      <img src={resolveBridgeMediaUrl(profile.profile_picture_url, 'meta')} alt="" className="w-11 h-11 rounded-full object-cover" />
                    ) : (
                      <div className="w-11 h-11 rounded-full flex items-center justify-center bg-pink-600/20 text-pink-500 font-bold">
                        {profile.username.slice(0, 1).toUpperCase()}
                      </div>
                    )}
                    <div className="min-w-0">
                      <div className="font-bold text-sm truncate" dir="ltr">@{profile.username}</div>
                      <div className="text-[11px]" style={{ color: 'var(--tg-text-secondary)' }}>
                        {profile.account_type || 'PERSONAL'} · {toFaDigits(profile.media_count || metaFeed.length)} پست
                      </div>
                    </div>
                  </div>
                  <div className="flex items-center gap-1 p-1 rounded-lg" style={{ backgroundColor: 'var(--tg-search-bg)' }}>
                    <button
                      type="button"
                      onClick={() => setMetaTab('feed')}
                      className={`px-2.5 py-1.5 rounded-md text-xs font-bold cursor-pointer ${metaTab === 'feed' ? 'bg-[var(--tg-bg)] shadow-sm' : ''}`}
                    >
                      ریلز و پست
                    </button>
                    <button
                      type="button"
                      onClick={() => setMetaTab('stories')}
                      className={`px-2.5 py-1.5 rounded-md text-xs font-bold cursor-pointer ${metaTab === 'stories' ? 'bg-[var(--tg-bg)] shadow-sm' : ''}`}
                    >
                      استوری ({toFaDigits(stories.length)})
                    </button>
                    <button
                      type="button"
                      onClick={() => setMetaTab('dm')}
                      className={`px-2.5 py-1.5 rounded-md text-xs font-bold cursor-pointer ${metaTab === 'dm' ? 'bg-[var(--tg-bg)] shadow-sm' : ''}`}
                    >
                      دایرکت
                    </button>
                  </div>
                </div>

                {metaError && <div className="text-xs text-rose-500">{metaError}</div>}

                {metaTab === 'feed' && renderMediaCards(metaFeed, 'meta', 'پستی از این حساب برگردانده نشد.')}

                {metaTab === 'stories' && (
                  <div className="space-y-3">
                    {storiesError && (
                      <div className="text-xs px-3 py-2 rounded-xl border text-amber-600" style={{ borderColor: 'var(--tg-border)' }}>
                        {storiesError}
                      </div>
                    )}
                    <div className="grid grid-cols-2 sm:grid-cols-3 gap-3">
                      {stories.length === 0 && !storiesError && (
                        <div className="col-span-full text-center text-xs py-8" style={{ color: 'var(--tg-text-secondary)' }}>
                          در ۲۴ ساعت گذشته استوری فعالی روی این حساب وجود ندارد.
                        </div>
                      )}
                      {stories.map((st) => (
                        <div key={st.id} className="rounded-xl overflow-hidden border bg-black aspect-[9/16]" style={{ borderColor: 'var(--tg-border)' }}>
                          {st.media_type === 'VIDEO' && st.media_url ? (
                            <video src={resolveBridgeMediaUrl(st.media_url, 'meta')} controls playsInline className="w-full h-full object-cover" />
                          ) : st.media_url ? (
                            <img src={resolveBridgeMediaUrl(st.media_url, 'meta')} alt="" className="w-full h-full object-cover" />
                          ) : null}
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {metaTab === 'dm' && (
                  <div className="space-y-3">
                    {dmError && (
                      <div className="text-xs px-3 py-2 rounded-xl border text-amber-600" style={{ borderColor: 'var(--tg-border)' }}>
                        {dmError}
                        <div className="mt-1 opacity-80">نکته: دسترسی به دایرکت نیازمند حساب Creator/Business و مجوز <code>instagram_manage_messages</code> است.</div>
                      </div>
                    )}
                    {conversations.length === 0 && !dmError && (
                      <div className="text-center text-xs py-8" style={{ color: 'var(--tg-text-secondary)' }}>
                        گفت‌وگوی دایرکتی یافت نشد.
                      </div>
                    )}
                    {conversations.map((conv) => {
                      const peer = conv.participants?.data?.find((p) => p.id !== profile.id);
                      const msgs = [...(conv.messages?.data || [])].reverse();
                      return (
                        <div key={conv.id} className="rounded-xl border p-3 space-y-2.5" style={{ borderColor: 'var(--tg-border)', backgroundColor: 'var(--tg-code-bg)' }}>
                          <div className="flex items-center justify-between text-xs font-bold">
                            <span className="inline-flex items-center gap-1.5" dir="ltr">
                              <MessageCircle size={14} /> @{peer?.username || peer?.id || 'user'}
                            </span>
                          </div>
                          <div className="space-y-1.5 max-h-48 overflow-y-auto">
                            {msgs.map((m) => {
                              const mine = m.from?.id === profile.id;
                              return (
                                <div key={m.id} className={`flex ${mine ? 'justify-start' : 'justify-end'}`}>
                                  <div
                                    className="max-w-[82%] px-3 py-1.5 rounded-xl text-xs"
                                    style={{
                                      backgroundColor: mine ? 'var(--tg-accent)' : 'var(--tg-search-bg)',
                                      color: mine ? '#fff' : 'var(--tg-text)',
                                    }}
                                  >
                                    {m.message || 'پیام رسانه‌ای'}
                                  </div>
                                </div>
                              );
                            })}
                          </div>
                          {peer?.id && (
                            <div className="flex items-center gap-2 pt-1">
                              <input
                                type="text"
                                value={replyText[conv.id] || ''}
                                onChange={(e) => setReplyText((prev) => ({ ...prev, [conv.id]: e.target.value }))}
                                placeholder="پاسخ مستقیم در دایرکت..."
                                className="flex-1 px-3 py-1.5 rounded-lg border text-xs"
                                style={{ backgroundColor: 'var(--tg-bg)', borderColor: 'var(--tg-border)', color: 'var(--tg-text)' }}
                                onKeyDown={(e) => {
                                  if (e.key === 'Enter') void handleSendReply(conv.id, peer.id);
                                }}
                              />
                              <button
                                type="button"
                                disabled={sendingTo === conv.id}
                                onClick={() => void handleSendReply(conv.id, peer.id)}
                                className="p-2 rounded-lg text-white cursor-pointer disabled:opacity-50"
                                style={{ backgroundColor: 'var(--tg-accent)' }}
                              >
                                <Send size={14} />
                              </button>
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}
              </>
            )
          )}
        </div>
      </div>

      {/* In-app Media Lightbox */}
      {activeLightbox && (
        <div
          className="fixed inset-0 z-[60] bg-black/85 flex items-center justify-center p-4"
          onClick={(e) => {
            e.stopPropagation();
            setActiveLightbox(null);
          }}
        >
          <div
            className="w-full max-w-lg rounded-2xl overflow-hidden border bg-zinc-950 text-white"
            style={{ borderColor: 'rgba(255,255,255,0.14)' }}
            onClick={(e) => e.stopPropagation()}
            dir="rtl"
          >
            <div className="relative bg-black flex items-center justify-center max-h-[65dvh] min-h-[200px]">
              {!lightboxError && activeLightbox.item.media_type === 'VIDEO' && resolveBridgeMediaUrl(activeLightbox.item.media_url, activeLightbox.source) ? (
                <video
                  src={resolveBridgeMediaUrl(activeLightbox.item.media_url, activeLightbox.source)}
                  poster={resolveBridgeMediaUrl(activeLightbox.item.thumbnail_url, activeLightbox.source) || undefined}
                  controls
                  autoPlay
                  playsInline
                  preload="metadata"
                  onError={() => setLightboxError(true)}
                  className="max-h-[65dvh] w-full object-contain"
                />
              ) : !lightboxError && resolveBridgeMediaUrl(activeLightbox.item.media_url || activeLightbox.item.thumbnail_url, activeLightbox.source) ? (
                <img
                  src={resolveBridgeMediaUrl(activeLightbox.item.media_url || activeLightbox.item.thumbnail_url, activeLightbox.source)}
                  alt=""
                  onError={() => setLightboxError(true)}
                  className="max-h-[65dvh] w-full object-contain"
                />
              ) : (
                <div className="py-16 text-zinc-300 text-xs flex flex-col items-center gap-2.5">
                  <span>پخش این رسانه ناموفق بود.</span>
                  <button
                    type="button"
                    onClick={() => setLightboxError(false)}
                    className="px-3 py-1.5 rounded-lg bg-white/15 hover:bg-white/20 text-white cursor-pointer"
                  >
                    تلاش دوباره
                  </button>
                </div>
              )}
              <button
                type="button"
                onClick={() => setActiveLightbox(null)}
                className="absolute top-3 left-3 w-8 h-8 rounded-full bg-black/70 text-white flex items-center justify-center cursor-pointer"
              >
                <X size={16} />
              </button>
            </div>
            <div className="p-3.5 space-y-2 text-xs">
              <p className="leading-relaxed whitespace-pre-wrap max-h-28 overflow-y-auto">
                {activeLightbox.item.caption || 'بدون کپشن'}
              </p>
              <div className="flex items-center justify-between pt-1">
                <button
                  type="button"
                  onClick={() => void copySafeLink(activeLightbox.item.permalink)}
                  className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-white/10 hover:bg-white/15 cursor-pointer"
                >
                  <Copy size={12} /> کپی لینک
                </button>
                {sanitizeExternalLink(activeLightbox.item.permalink) && (
                  <a
                    href={sanitizeExternalLink(activeLightbox.item.permalink)}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-pink-600 hover:bg-pink-500 text-white font-bold"
                  >
                    باز کردن لینک اصلی <ExternalLink size={12} />
                  </a>
                )}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
