import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Clapperboard,
  Download,
  Image as ImageIcon,
  Layers,
  LoaderCircle,
  Mic,
  MicOff,
  Music,
  Pause,
  Play,
  Plus,
  Send,
  ShieldCheck,
  Sparkles,
  Trash2,
  Type,
  Upload,
  Volume2,
  VolumeX,
  Wand2,
} from 'lucide-react';
import { toFaDigits } from '../core/encoding';
import {
  createSlideId,
  drawStudioFrame,
  exportStudioImage,
  findSlideAtTime,
  parseStoryboardJson,
  renderStudioVideo,
  STUDIO_DIMENSIONS,
  STUDIO_FILTERS,
  STUDIO_TEMPLATES,
  totalTimelineDuration,
  type StudioAspect,
  type StudioAudioMix,
  type StudioColorSettings,
  type StudioSlide,
  type StudioTemplate,
} from '../core/mediaStudio';

type StudioTab = 'visual' | 'audio' | 'ai' | 'export';
type AiProvider = 'gemini' | 'groq' | 'openrouter';

interface StudioStatus {
  providers: { gemini: boolean; groq: boolean; openrouter: boolean };
  mediaModels: { tts: boolean; localVideoMixer: boolean; localImagePoster: boolean };
}

interface CreatorStudioPanelProps {
  isAdmin: boolean;
  notify: (message: string) => void;
  onPublishToOfficialChannel?: (payload: { caption: string; blob: Blob; mimeType: string; fileName: string }) => Promise<void>;
  onOpenReels?: () => void;
}

const DEFAULT_SLIDES: StudioSlide[] = [
  {
    id: 'welcome-1',
    kind: 'template',
    template: 'ocean',
    title: 'پیام‌رسان ایران',
    subtitle: 'ارتباط رمزنگاری‌شده، آفلاین و پایدار بدون نیاز به سرور مرکزی',
    textColor: '#ffffff',
    textPosition: 'center',
    fontSize: 48,
    durationSec: 4,
  },
  {
    id: 'welcome-2',
    kind: 'template',
    template: 'emerald',
    title: 'شبکه مش و اعلان دوربرد',
    subtitle: 'بلوتوث BLE، وای‌فای دایرکت و تحویل ذخیره‌و‌ارسال (DTN)',
    textColor: '#ffffff',
    textPosition: 'center',
    fontSize: 44,
    durationSec: 4,
  },
];

const DEFAULT_COLOR: StudioColorSettings = {
  filter: 'natural',
  brightness: 100,
  contrast: 100,
  saturation: 100,
};

const DEFAULT_AUDIO: StudioAudioMix = {
  musicVolume: 0.45,
  musicMuted: false,
  voiceVolume: 0.95,
  voiceMuted: false,
  videoVolume: 0.8,
  videoMuted: false,
};

export const CreatorStudioPanel: React.FC<CreatorStudioPanelProps> = ({
  isAdmin,
  notify,
  onPublishToOfficialChannel,
  onOpenReels,
}) => {
  const [tab, setTab] = useState<StudioTab>('visual');
  const [aspect, setAspect] = useState<StudioAspect>('9:16');
  const [slides, setSlides] = useState<StudioSlide[]>(DEFAULT_SLIDES);
  const [selectedId, setSelectedId] = useState<string>(DEFAULT_SLIDES[0].id);
  const [color, setColor] = useState<StudioColorSettings>(DEFAULT_COLOR);
  const [audioMix, setAudioMix] = useState<StudioAudioMix>(DEFAULT_AUDIO);
  const [watermark, setWatermark] = useState(true);

  // Playback preview
  const [playing, setPlaying] = useState(false);
  const [playhead, setPlayhead] = useState(0);
  const previewCanvasRef = useRef<HTMLCanvasElement | null>(null);
  const mediaCacheRef = useRef<Map<string, HTMLImageElement | HTMLVideoElement>>(new Map());
  const rafRef = useRef<number>(0);

  // Voice recording
  const [recording, setRecording] = useState(false);
  const mediaRecorderRef = useRef<MediaRecorder | null>(null);
  const recChunksRef = useRef<BlobPart[]>([]);

  // AI State (server-side proxy only — zero API key input fields)
  const [studioStatus, setStudioStatus] = useState<StudioStatus | null>(null);
  const [aiProvider, setAiProvider] = useState<AiProvider>('gemini');
  const [aiPrompt, setAiPrompt] = useState('');
  const [aiBusy, setAiBusy] = useState(false);
  const [aiCaption, setAiCaption] = useState('');
  const [aiNarration, setAiNarration] = useState('');
  const [ttsVoice, setTtsVoice] = useState<'Kore' | 'Puck' | 'Charon' | 'Fenrir' | 'Zephyr'>('Kore');

  // Export State
  const [exporting, setExporting] = useState(false);
  const [exportProgress, setExportProgress] = useState(0);
  const [lastExportUrl, setLastExportUrl] = useState<string>('');
  const [lastExportBlob, setLastExportBlob] = useState<{ blob: Blob; mimeType: string; name: string } | null>(null);
  const [publishing, setPublishing] = useState(false);
  const abortExportRef = useRef<AbortController | null>(null);

  const totalSec = totalTimelineDuration(slides);
  const selectedSlide = slides.find((s) => s.id === selectedId) || slides[0];

  // Fetch server-side AI provider availability (booleans only, never keys)
  useEffect(() => {
    let active = true;
    fetch('/api/v1/studio/status', { cache: 'no-store' })
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => {
        if (!active || !data?.ok) return;
        setStudioStatus(data);
        if (!data.providers.gemini && data.providers.groq) setAiProvider('groq');
        else if (!data.providers.gemini && data.providers.openrouter) setAiProvider('openrouter');
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, []);

  // Preload media objects for live canvas preview
  const ensureMediaElement = useCallback((slide: StudioSlide) => {
    if (!slide.src) return null;
    const cached = mediaCacheRef.current.get(slide.src);
    if (cached) return cached;
    if (slide.kind === 'image') {
      const img = new Image();
      img.crossOrigin = 'anonymous';
      img.onload = () => renderFrameAt(playhead);
      img.src = slide.src;
      mediaCacheRef.current.set(slide.src, img);
      return img;
    }
    if (slide.kind === 'video') {
      const vid = document.createElement('video');
      vid.crossOrigin = 'anonymous';
      vid.muted = true;
      vid.playsInline = true;
      vid.onloadeddata = () => renderFrameAt(playhead);
      vid.src = slide.src;
      mediaCacheRef.current.set(slide.src, vid);
      return vid;
    }
    return null;
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [playhead]);

  const renderFrameAt = useCallback((timeSec: number) => {
    const canvas = previewCanvasRef.current;
    if (!canvas) return;
    const dims = STUDIO_DIMENSIONS[aspect];
    // Keep preview snappy at max 540px wide
    const scale = Math.min(1, 540 / dims.width);
    const w = Math.round(dims.width * scale);
    const h = Math.round(dims.height * scale);
    if (canvas.width !== w || canvas.height !== h) {
      canvas.width = w;
      canvas.height = h;
    }
    const ctx = canvas.getContext('2d');
    if (!ctx) return;
    const info = findSlideAtTime(slides, timeSec);
    if (!info) return;
    const mediaEl = ensureMediaElement(info.slide);
    if (mediaEl instanceof HTMLVideoElement && !playing && Math.abs(mediaEl.currentTime - info.localTime) > 0.25) {
      try { mediaEl.currentTime = Math.min(info.localTime, mediaEl.duration || info.localTime); } catch { /* noop */ }
    }
    drawStudioFrame(ctx, w, h, info.slide, color, {
      watermark,
      mediaElement: mediaEl,
      progress: info.progress,
    });
  }, [aspect, color, ensureMediaElement, playing, slides, watermark]);

  useEffect(() => {
    renderFrameAt(playhead);
  }, [renderFrameAt, playhead]);

  // Playback loop
  useEffect(() => {
    if (!playing) {
      cancelAnimationFrame(rafRef.current);
      return;
    }
    const music = audioMix.musicUrl && !audioMix.musicMuted ? new Audio(audioMix.musicUrl) : null;
    const voice = audioMix.voiceUrl && !audioMix.voiceMuted ? new Audio(audioMix.voiceUrl) : null;
    if (music) {
      music.volume = audioMix.musicVolume;
      music.loop = true;
      music.currentTime = playhead;
      void music.play().catch(() => {});
    }
    if (voice) {
      voice.volume = audioMix.voiceVolume;
      voice.currentTime = playhead;
      void voice.play().catch(() => {});
    }
    const startWall = performance.now();
    const startPos = playhead;
    const tick = () => {
      const next = startPos + (performance.now() - startWall) / 1000;
      if (next >= totalSec) {
        setPlayhead(0);
        setPlaying(false);
        return;
      }
      setPlayhead(next);
      rafRef.current = requestAnimationFrame(tick);
    };
    rafRef.current = requestAnimationFrame(tick);
    return () => {
      cancelAnimationFrame(rafRef.current);
      music?.pause();
      voice?.pause();
    };
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [playing, totalSec]);

  const updateSlide = (id: string, patch: Partial<StudioSlide>) => {
    setSlides((prev) => prev.map((s) => (s.id === id ? { ...s, ...patch } : s)));
  };

  const addTemplateSlide = (template: StudioTemplate = 'royal') => {
    const tpl = STUDIO_TEMPLATES[template];
    const next: StudioSlide = {
      id: createSlideId(),
      kind: 'template',
      template,
      title: 'تیتر اسلاید جدید',
      subtitle: 'متن کوتاه و اثرگذار خود را اینجا بنویسید',
      textColor: tpl.defaultText,
      textPosition: 'center',
      fontSize: 44,
      durationSec: 4,
    };
    setSlides((prev) => [...prev, next]);
    setSelectedId(next.id);
  };

  const handleUploadVisual = (event: React.ChangeEvent<HTMLInputElement>) => {
    const files = Array.from(event.target.files || []);
    event.target.value = '';
    if (!files.length) return;
    const created: StudioSlide[] = [];
    for (const file of files) {
      const url = URL.createObjectURL(file);
      const isVideo = file.type.startsWith('video/');
      created.push({
        id: createSlideId(),
        kind: isVideo ? 'video' : 'image',
        src: url,
        template: 'ocean',
        title: '',
        subtitle: '',
        textColor: '#ffffff',
        textPosition: 'bottom',
        fontSize: 38,
        durationSec: isVideo ? 6 : 4,
      });
    }
    setSlides((prev) => [...prev, ...created]);
    setSelectedId(created[0].id);
    notify(`${toFaDigits(created.length)} رسانه به تایم‌لاین اضافه شد.`);
  };

  const handleUploadAudio = (event: React.ChangeEvent<HTMLInputElement>, target: 'music' | 'voice') => {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) return;
    const url = URL.createObjectURL(file);
    if (target === 'music') {
      setAudioMix((prev) => ({ ...prev, musicUrl: url, musicName: file.name, musicMuted: false }));
      notify('موسیقی پس‌زمینه بارگذاری شد.');
    } else {
      setAudioMix((prev) => ({ ...prev, voiceUrl: url, voiceName: file.name, voiceMuted: false }));
      notify('فایل صداگذاری بارگذاری شد.');
    }
  };

  const toggleMicRecording = async () => {
    if (recording) {
      mediaRecorderRef.current?.stop();
      setRecording(false);
      return;
    }
    try {
      const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
      recChunksRef.current = [];
      const rec = new MediaRecorder(stream);
      rec.ondataavailable = (ev) => {
        if (ev.data.size > 0) recChunksRef.current.push(ev.data);
      };
      rec.onstop = () => {
        stream.getTracks().forEach((t) => t.stop());
        const blob = new Blob(recChunksRef.current, { type: rec.mimeType || 'audio/webm' });
        const url = URL.createObjectURL(blob);
        setAudioMix((prev) => ({ ...prev, voiceUrl: url, voiceName: 'صدای ضبط‌شده میکروفون', voiceMuted: false }));
        notify('صدای میکروفون روی خط گویندگی ذخیره شد.');
      };
      mediaRecorderRef.current = rec;
      rec.start();
      setRecording(true);
    } catch {
      notify('دسترسی به میکروفون داده نشد.');
    }
  };

  const handleRemoveSlide = (id: string) => {
    setSlides((prev) => {
      if (prev.length <= 1) return prev;
      const next = prev.filter((s) => s.id !== id);
      if (selectedId === id) setSelectedId(next[0].id);
      return next;
    });
  };

  // -------------------- AI Actions (Server-Side Proxy) --------------------

  const runAiTask = async (task: 'storyboard' | 'caption' | 'narration') => {
    const prompt = aiPrompt.trim();
    if (!prompt) {
      notify('لطفاً موضوع یا ایدهٔ محتوا را بنویسید.');
      return;
    }
    setAiBusy(true);
    try {
      const res = await fetch('/api/v1/studio/script', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ provider: aiProvider, task, prompt, aspect, slideCount: 4 }),
      });
      const data = await res.json().catch(() => null) as { ok?: boolean; text?: string; error?: string; model?: string } | null;
      if (!res.ok || !data?.ok || !data.text) {
        notify(data?.error || 'دریافت پاسخ هوش مصنوعی ناموفق بود.');
        return;
      }
      if (task === 'caption') {
        setAiCaption(data.text);
        notify('کپشن و هشتگ آماده شد.');
      } else if (task === 'narration') {
        setAiNarration(data.text);
        notify('متن گویندگی آماده شد.');
      } else {
        const scenes = parseStoryboardJson(data.text);
        if (!scenes.length) {
          notify('قالب سناریو قابل خواندن نبود.');
          return;
        }
        const generated: StudioSlide[] = scenes.map((scene) => ({
          id: createSlideId(),
          kind: 'template',
          template: scene.template,
          title: scene.title,
          subtitle: scene.subtitle,
          textColor: STUDIO_TEMPLATES[scene.template].defaultText,
          textPosition: 'center',
          fontSize: 44,
          durationSec: scene.durationSec,
        }));
        setSlides(generated);
        setSelectedId(generated[0].id);
        setPlayhead(0);
        notify(`${toFaDigits(generated.length)} اسلاید هوشمند ساخته شد.`);
      }
    } catch {
      notify('ارتباط با سرور هوش مصنوعی برقرار نشد.');
    } finally {
      setAiBusy(false);
    }
  };

  const runTtsNarration = async () => {
    const text = (aiNarration || aiPrompt).trim();
    if (!text) {
      notify('متن گویندگی را وارد کنید.');
      return;
    }
    setAiBusy(true);
    try {
      const res = await fetch('/api/v1/studio/tts', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ text, voice: ttsVoice }),
      });
      const data = await res.json().catch(() => null) as { ok?: boolean; audioBase64?: string; mimeType?: string; error?: string } | null;
      if (!res.ok || !data?.ok || !data.audioBase64) {
        notify(data?.error || 'تولید صدای گوینده انجام نشد.');
        return;
      }
      const binary = atob(data.audioBase64);
      const bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
      const blob = new Blob([bytes], { type: data.mimeType || 'audio/wav' });
      const url = URL.createObjectURL(blob);
      setAudioMix((prev) => ({
        ...prev,
        voiceUrl: url,
        voiceName: `گوینده هوش مصنوعی (${ttsVoice})`,
        voiceMuted: false,
      }));
      notify('صدای گوینده فارسی ساخته شد و روی خط صدا قرار گرفت.');
    } catch {
      notify('خطا در دریافت صدای گوینده.');
    } finally {
      setAiBusy(false);
    }
  };

  // -------------------- Export & Publish --------------------

  const triggerDownload = (url: string, fileName: string) => {
    const a = document.createElement('a');
    a.href = url;
    a.download = fileName;
    document.body.appendChild(a);
    a.click();
    a.remove();
  };

  const handleExportImage = async (mimeType: 'image/png' | 'image/jpeg') => {
    if (!selectedSlide) return;
    setExporting(true);
    try {
      const { blob, dataUrl } = await exportStudioImage(selectedSlide, aspect, color, { watermark, mimeType });
      const ext = mimeType === 'image/png' ? 'png' : 'jpg';
      const name = `iran-studio-${Date.now()}.${ext}`;
      setLastExportUrl(dataUrl);
      setLastExportBlob({ blob, mimeType, name });
      triggerDownload(dataUrl, name);
      notify('تصویر با کیفیت اصلی ذخیره شد.');
    } catch (e) {
      notify((e as Error).message || 'خروجی تصویر ناموفق بود.');
    } finally {
      setExporting(false);
    }
  };

  const handleExportVideo = async () => {
    setPlaying(false);
    setExporting(true);
    setExportProgress(0);
    const controller = new AbortController();
    abortExportRef.current = controller;
    try {
      const result = await renderStudioVideo({
        slides,
        aspect,
        color,
        audioMix,
        watermark,
        onProgress: setExportProgress,
        signal: controller.signal,
      });
      const ext = result.mimeType.includes('mp4') ? 'mp4' : 'webm';
      const name = `iran-reel-${Date.now()}.${ext}`;
      const url = URL.createObjectURL(result.blob);
      setLastExportUrl(url);
      setLastExportBlob({ blob: result.blob, mimeType: result.mimeType, name });
      triggerDownload(url, name);
      notify('ویدئو با میکس صدا و تصویر آماده و ذخیره شد.');
    } catch (e) {
      notify((e as Error).message || 'ساخت ویدئو ناموفق بود.');
    } finally {
      setExporting(false);
      abortExportRef.current = null;
    }
  };

  const handlePublishOfficial = async () => {
    if (!onPublishToOfficialChannel || !lastExportBlob) return;
    setPublishing(true);
    try {
      await onPublishToOfficialChannel({
        caption: aiCaption.trim() || selectedSlide?.title || 'پست جدید استودیو ایران',
        blob: lastExportBlob.blob,
        mimeType: lastExportBlob.mimeType,
        fileName: lastExportBlob.name,
      });
      notify('محتوا به کانال رسمی ایران ارسال شد.');
    } catch (e) {
      notify((e as Error).message || 'ارسال به کانال انجام نشد.');
    } finally {
      setPublishing(false);
    }
  };

  const tabBtn = (id: StudioTab, label: string, icon: React.ReactNode) => (
    <button
      type="button"
      onClick={() => setTab(id)}
      className="flex-1 min-w-0 py-2.5 px-2 rounded-xl text-[11px] font-bold inline-flex items-center justify-center gap-1.5 cursor-pointer transition-colors"
      style={{
        backgroundColor: tab === id ? 'var(--tg-accent)' : 'transparent',
        color: tab === id ? '#fff' : 'var(--tg-text-secondary)',
      }}
    >
      {icon}
      <span className="truncate">{label}</span>
    </button>
  );

  return (
    <div
      className="flex-1 min-h-0 flex flex-col overflow-y-auto md:overflow-hidden pb-20 md:pb-0"
      style={{ backgroundColor: 'var(--tg-bg)', color: 'var(--tg-text)' }}
      dir="rtl"
    >
      {/* Top Studio Header */}
      <div
        className="px-4 py-3 border-b flex flex-wrap items-center justify-between gap-2 shrink-0"
        style={{ borderColor: 'var(--tg-border)', backgroundColor: 'var(--tg-modal-bg)' }}
      >
        <div className="flex items-center gap-2.5 min-w-0">
          <div
            className="w-9 h-9 rounded-xl flex items-center justify-center text-white shrink-0"
            style={{ background: 'linear-gradient(135deg,#0ea5e9,#2563eb)' }}
          >
            <Clapperboard size={19} />
          </div>
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <h1 className="text-sm font-extrabold truncate">استودیو ادیتور ایران</h1>
              {isAdmin && (
                <span className="inline-flex items-center gap-1 text-[10px] font-bold px-2 py-0.5 rounded-full bg-emerald-500/15 text-emerald-600">
                  <ShieldCheck size={11} /> ادمین
                </span>
              )}
            </div>
            <p className="text-[11px]" style={{ color: 'var(--tg-text-secondary)' }}>
              ساخت ویدئو و تصویر آفلاین · میکس صدا و تصویر · دستیار هوش مصنوعی سروری
            </p>
          </div>
        </div>

        <div className="flex items-center gap-1.5">
          {(Object.keys(STUDIO_DIMENSIONS) as StudioAspect[]).map((asp) => (
            <button
              key={asp}
              type="button"
              onClick={() => setAspect(asp)}
              className="px-2.5 py-1.5 rounded-lg text-[11px] font-semibold cursor-pointer border transition-colors"
              style={{
                borderColor: aspect === asp ? 'var(--tg-accent)' : 'var(--tg-border)',
                backgroundColor: aspect === asp ? 'color-mix(in srgb, var(--tg-accent) 14%, transparent)' : 'transparent',
                color: aspect === asp ? 'var(--tg-accent)' : 'var(--tg-text-secondary)',
              }}
            >
              {STUDIO_DIMENSIONS[asp].label}
            </button>
          ))}
        </div>
      </div>

      {/* Main Split Workspace */}
      <div className="flex-1 min-h-0 flex flex-col md:flex-row">
        {/* Preview Stage & Timeline */}
        <div className="flex-1 min-w-0 flex flex-col items-center justify-between p-4 gap-3 md:overflow-y-auto">
          <div className="w-full flex-1 min-h-[260px] flex items-center justify-center">
            <canvas
              ref={previewCanvasRef}
              className="rounded-2xl shadow-2xl border max-h-[54vh] max-w-full object-contain bg-slate-900"
              style={{ borderColor: 'var(--tg-border)' }}
            />
          </div>

          {/* Playback controls */}
          <div className="w-full max-w-xl flex items-center gap-3 px-3 py-2 rounded-2xl border" style={{ backgroundColor: 'var(--tg-modal-bg)', borderColor: 'var(--tg-border)' }}>
            <button
              type="button"
              onClick={() => setPlaying((p) => !p)}
              aria-label={playing ? 'توقف پیش‌نمایش' : 'پخش پیش‌نمایش'}
              className="w-9 h-9 rounded-full flex items-center justify-center text-white shrink-0 cursor-pointer"
              style={{ backgroundColor: 'var(--tg-accent)' }}
            >
              {playing ? <Pause size={16} /> : <Play size={16} />}
            </button>
            <input
              type="range"
              min={0}
              max={totalSec}
              step={0.1}
              value={Math.min(playhead, totalSec)}
              onChange={(e) => {
                setPlaying(false);
                setPlayhead(Number(e.target.value));
              }}
              aria-label="زمان‌بندی ویدئو"
              className="flex-1 accent-sky-500"
            />
            <span className="text-[11px] font-mono tabular-nums shrink-0" style={{ color: 'var(--tg-text-secondary)' }}>
              {toFaDigits(playhead.toFixed(1))} / {toFaDigits(totalSec.toFixed(0))} ث
            </span>
          </div>

          {/* Slide Timeline Strip */}
          <div className="w-full max-w-2xl flex items-center gap-2 overflow-x-auto pb-1">
            {slides.map((s, idx) => {
              const active = s.id === selectedSlide?.id;
              return (
                <button
                  key={s.id}
                  type="button"
                  onClick={() => {
                    setSelectedId(s.id);
                    const startAt = slides.slice(0, idx).reduce((sum, item) => sum + item.durationSec, 0);
                    setPlayhead(startAt + 0.1);
                  }}
                  className="relative shrink-0 w-24 h-16 rounded-xl border p-1.5 flex flex-col justify-between text-right cursor-pointer transition-all"
                  style={{
                    borderColor: active ? 'var(--tg-accent)' : 'var(--tg-border)',
                    borderWidth: active ? 2 : 1,
                    background:
                      s.kind === 'template'
                        ? `linear-gradient(135deg, ${STUDIO_TEMPLATES[s.template].grad[0]}, ${STUDIO_TEMPLATES[s.template].grad[1]})`
                        : 'var(--tg-code-bg)',
                    color: s.kind === 'template' && s.template !== 'minimal' ? '#fff' : 'var(--tg-text)',
                  }}
                >
                  <span className="text-[9px] font-bold opacity-80">
                    {s.kind === 'video' ? 'ویدئو' : s.kind === 'image' ? 'عکس' : `اسلاید ${toFaDigits(idx + 1)}`}
                  </span>
                  <span className="text-[10px] font-bold truncate">{s.title || 'بدون متن'}</span>
                  <span className="text-[9px] opacity-80">{toFaDigits(s.durationSec)} ث</span>
                </button>
              );
            })}
            <button
              type="button"
              onClick={() => addTemplateSlide('ocean')}
              className="shrink-0 w-16 h-16 rounded-xl border border-dashed flex flex-col items-center justify-center gap-1 text-[10px] font-semibold cursor-pointer hover:bg-[var(--tg-bg-hover)]"
              style={{ borderColor: 'var(--tg-border)', color: 'var(--tg-text-secondary)' }}
            >
              <Plus size={16} /> جدید
            </button>
          </div>
        </div>

        {/* Right Controls Inspector */}
        <aside
          className="w-full md:w-[370px] shrink-0 border-t md:border-t-0 md:border-r flex flex-col"
          style={{ borderColor: 'var(--tg-border)', backgroundColor: 'var(--tg-modal-bg)' }}
        >
          <div className="p-2 border-b flex items-center gap-1" style={{ borderColor: 'var(--tg-border)' }}>
            {tabBtn('visual', 'رسانه و متن', <Layers size={14} />)}
            {tabBtn('audio', 'میکس صدا', <Music size={14} />)}
            {tabBtn('ai', 'هوش مصنوعی', <Sparkles size={14} />)}
            {tabBtn('export', 'خروجی', <Download size={14} />)}
          </div>

          <div className="flex-1 overflow-y-auto p-4 space-y-4">
            {tab === 'visual' && selectedSlide && (
              <>
                <div className="grid grid-cols-2 gap-2">
                  <label className="px-3 py-2.5 rounded-xl border text-xs font-bold flex items-center justify-center gap-1.5 cursor-pointer hover:bg-[var(--tg-bg-hover)]" style={{ borderColor: 'var(--tg-border)' }}>
                    <Upload size={15} /> افزودن عکس / ویدئو
                    <input type="file" accept="image/*,video/*" multiple hidden onChange={handleUploadVisual} />
                  </label>
                  <button
                    type="button"
                    onClick={() => addTemplateSlide('sunset')}
                    className="px-3 py-2.5 rounded-xl border text-xs font-bold flex items-center justify-center gap-1.5 cursor-pointer hover:bg-[var(--tg-bg-hover)]"
                    style={{ borderColor: 'var(--tg-border)' }}
                  >
                    <Type size={15} /> اسلاید متنی
                  </button>
                </div>

                {selectedSlide.kind === 'template' && (
                  <div className="space-y-1.5">
                    <span className="text-[11px] font-bold" style={{ color: 'var(--tg-text-secondary)' }}>قالب پس‌زمینه</span>
                    <div className="grid grid-cols-5 gap-1.5">
                      {(Object.keys(STUDIO_TEMPLATES) as StudioTemplate[]).map((key) => {
                        const tpl = STUDIO_TEMPLATES[key];
                        return (
                          <button
                            key={key}
                            type="button"
                            title={tpl.label}
                            onClick={() => updateSlide(selectedSlide.id, { template: key, textColor: tpl.defaultText })}
                            className="h-9 rounded-lg border-2 cursor-pointer"
                            style={{
                              background: `linear-gradient(135deg, ${tpl.grad[0]}, ${tpl.grad[1]}, ${tpl.grad[2]})`,
                              borderColor: selectedSlide.template === key ? 'var(--tg-accent)' : 'transparent',
                            }}
                          />
                        );
                      })}
                    </div>
                  </div>
                )}

                <div className="space-y-2">
                  <label className="block text-[11px] font-bold" style={{ color: 'var(--tg-text-secondary)' }}>
                    تیتر روی تصویر / ویدئو
                    <input
                      value={selectedSlide.title}
                      onChange={(e) => updateSlide(selectedSlide.id, { title: e.target.value })}
                      placeholder="تیتر کوتاه فارسی…"
                      className="mt-1 w-full px-3 py-2 rounded-xl border text-xs bg-transparent outline-none"
                      style={{ borderColor: 'var(--tg-border)', color: 'var(--tg-text)' }}
                    />
                  </label>
                  <label className="block text-[11px] font-bold" style={{ color: 'var(--tg-text-secondary)' }}>
                    زیرتیتر
                    <textarea
                      rows={2}
                      value={selectedSlide.subtitle}
                      onChange={(e) => updateSlide(selectedSlide.id, { subtitle: e.target.value })}
                      placeholder="توضیح تکمیلی…"
                      className="mt-1 w-full px-3 py-2 rounded-xl border text-xs bg-transparent outline-none resize-none"
                      style={{ borderColor: 'var(--tg-border)', color: 'var(--tg-text)' }}
                    />
                  </label>
                </div>

                <div className="grid grid-cols-2 gap-2.5 text-[11px]">
                  <label className="block font-bold" style={{ color: 'var(--tg-text-secondary)' }}>
                    مدت نمایش ({toFaDigits(selectedSlide.durationSec)} ثانیه)
                    <input
                      type="range"
                      min={2}
                      max={15}
                      step={1}
                      value={selectedSlide.durationSec}
                      onChange={(e) => updateSlide(selectedSlide.id, { durationSec: Number(e.target.value) })}
                      className="mt-1 w-full accent-sky-500"
                    />
                  </label>
                  <label className="block font-bold" style={{ color: 'var(--tg-text-secondary)' }}>
                    اندازه متن ({toFaDigits(selectedSlide.fontSize)})
                    <input
                      type="range"
                      min={26}
                      max={72}
                      step={2}
                      value={selectedSlide.fontSize}
                      onChange={(e) => updateSlide(selectedSlide.id, { fontSize: Number(e.target.value) })}
                      className="mt-1 w-full accent-sky-500"
                    />
                  </label>
                </div>

                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-1">
                    {(['top', 'center', 'bottom'] as const).map((pos) => (
                      <button
                        key={pos}
                        type="button"
                        onClick={() => updateSlide(selectedSlide.id, { textPosition: pos })}
                        className="px-2.5 py-1.5 rounded-lg text-[10.5px] font-semibold border cursor-pointer"
                        style={{
                          borderColor: selectedSlide.textPosition === pos ? 'var(--tg-accent)' : 'var(--tg-border)',
                          color: selectedSlide.textPosition === pos ? 'var(--tg-accent)' : 'var(--tg-text-secondary)',
                        }}
                      >
                        {pos === 'top' ? 'بالا' : pos === 'center' ? 'وسط' : 'پایین'}
                      </button>
                    ))}
                  </div>
                  <label className="inline-flex items-center gap-1.5 text-[11px] font-semibold cursor-pointer">
                    <input type="checkbox" checked={watermark} onChange={(e) => setWatermark(e.target.checked)} />
                    واترمارک ایران
                  </label>
                </div>

                <div className="space-y-1.5 pt-2 border-t" style={{ borderColor: 'var(--tg-border)' }}>
                  <span className="text-[11px] font-bold" style={{ color: 'var(--tg-text-secondary)' }}>فیلتر رنگ</span>
                  <div className="grid grid-cols-3 gap-1.5">
                    {STUDIO_FILTERS.map((f) => (
                      <button
                        key={f.id}
                        type="button"
                        onClick={() => setColor((prev) => ({ ...prev, filter: f.id }))}
                        className="py-1.5 rounded-lg text-[11px] font-semibold border cursor-pointer"
                        style={{
                          borderColor: color.filter === f.id ? 'var(--tg-accent)' : 'var(--tg-border)',
                          backgroundColor: color.filter === f.id ? 'color-mix(in srgb, var(--tg-accent) 12%, transparent)' : 'transparent',
                        }}
                      >
                        {f.label}
                      </button>
                    ))}
                  </div>
                  <div className="grid grid-cols-3 gap-2 pt-1 text-[10px]">
                    <label>روشنایی {toFaDigits(color.brightness)}%
                      <input type="range" min={60} max={140} value={color.brightness} onChange={(e) => setColor((p) => ({ ...p, brightness: Number(e.target.value) }))} className="w-full accent-sky-500" />
                    </label>
                    <label>کنتراست {toFaDigits(color.contrast)}%
                      <input type="range" min={60} max={140} value={color.contrast} onChange={(e) => setColor((p) => ({ ...p, contrast: Number(e.target.value) }))} className="w-full accent-sky-500" />
                    </label>
                    <label>اشباع {toFaDigits(color.saturation)}%
                      <input type="range" min={0} max={180} value={color.saturation} onChange={(e) => setColor((p) => ({ ...p, saturation: Number(e.target.value) }))} className="w-full accent-sky-500" />
                    </label>
                  </div>
                </div>

                {slides.length > 1 && (
                  <button
                    type="button"
                    onClick={() => handleRemoveSlide(selectedSlide.id)}
                    className="w-full py-2 rounded-xl border text-xs font-bold text-rose-500 flex items-center justify-center gap-1.5 cursor-pointer hover:bg-rose-500/10"
                    style={{ borderColor: 'var(--tg-border)' }}
                  >
                    <Trash2 size={14} /> حذف این اسلاید
                  </button>
                )}
              </>
            )}

            {tab === 'audio' && (
              <div className="space-y-4">
                {/* Background Music */}
                <div className="p-3 rounded-2xl border space-y-2" style={{ borderColor: 'var(--tg-border)' }}>
                  <div className="flex items-center justify-between">
                    <b className="text-xs flex items-center gap-1.5"><Music size={14} /> موسیقی پس‌زمینه</b>
                    <button
                      type="button"
                      onClick={() => setAudioMix((p) => ({ ...p, musicMuted: !p.musicMuted }))}
                      className="pas-icon"
                      aria-label="قطع یا وصل موسیقی"
                    >
                      {audioMix.musicMuted ? <VolumeX size={15} /> : <Volume2 size={15} />}
                    </button>
                  </div>
                  <label className="w-full py-2 px-3 rounded-xl border text-xs font-semibold flex items-center justify-center gap-1.5 cursor-pointer hover:bg-[var(--tg-bg-hover)]" style={{ borderColor: 'var(--tg-border)' }}>
                    <Upload size={14} /> {audioMix.musicName ? audioMix.musicName : 'انتخاب فایل صوتی (MP3 / WAV)'}
                    <input type="file" accept="audio/*" hidden onChange={(e) => handleUploadAudio(e, 'music')} />
                  </label>
                  <label className="block text-[10.5px]" style={{ color: 'var(--tg-text-secondary)' }}>
                    بلندی صدا: {toFaDigits(Math.round(audioMix.musicVolume * 100))}%
                    <input
                      type="range"
                      min={0}
                      max={1}
                      step={0.05}
                      value={audioMix.musicVolume}
                      onChange={(e) => setAudioMix((p) => ({ ...p, musicVolume: Number(e.target.value) }))}
                      className="w-full accent-sky-500 mt-1"
                    />
                  </label>
                </div>

                {/* Voiceover / Microphone */}
                <div className="p-3 rounded-2xl border space-y-2" style={{ borderColor: 'var(--tg-border)' }}>
                  <div className="flex items-center justify-between">
                    <b className="text-xs flex items-center gap-1.5"><Mic size={14} /> گویندگی / صدای میکروفون</b>
                    <button
                      type="button"
                      onClick={() => setAudioMix((p) => ({ ...p, voiceMuted: !p.voiceMuted }))}
                      className="pas-icon"
                      aria-label="قطع یا وصل گویندگی"
                    >
                      {audioMix.voiceMuted ? <VolumeX size={15} /> : <Volume2 size={15} />}
                    </button>
                  </div>
                  <div className="grid grid-cols-2 gap-2">
                    <button
                      type="button"
                      onClick={() => void toggleMicRecording()}
                      className="py-2 px-3 rounded-xl text-xs font-bold text-white flex items-center justify-center gap-1.5 cursor-pointer"
                      style={{ backgroundColor: recording ? '#e11d48' : 'var(--tg-accent)' }}
                    >
                      {recording ? <><MicOff size={14} /> توقف ضبط</> : <><Mic size={14} /> ضبط صدا</>}
                    </button>
                    <label className="py-2 px-3 rounded-xl border text-xs font-semibold flex items-center justify-center gap-1.5 cursor-pointer hover:bg-[var(--tg-bg-hover)]" style={{ borderColor: 'var(--tg-border)' }}>
                      <Upload size={14} /> فایل صدا
                      <input type="file" accept="audio/*" hidden onChange={(e) => handleUploadAudio(e, 'voice')} />
                    </label>
                  </div>
                  {audioMix.voiceName && (
                    <div className="text-[10.5px] truncate" style={{ color: 'var(--tg-green)' }}>
                      فعال: {audioMix.voiceName}
                    </div>
                  )}
                  <label className="block text-[10.5px]" style={{ color: 'var(--tg-text-secondary)' }}>
                    بلندی صدا: {toFaDigits(Math.round(audioMix.voiceVolume * 100))}%
                    <input
                      type="range"
                      min={0}
                      max={1}
                      step={0.05}
                      value={audioMix.voiceVolume}
                      onChange={(e) => setAudioMix((p) => ({ ...p, voiceVolume: Number(e.target.value) }))}
                      className="w-full accent-sky-500 mt-1"
                    />
                  </label>
                </div>

                {/* Original Video Audio */}
                <div className="p-3 rounded-2xl border space-y-2" style={{ borderColor: 'var(--tg-border)' }}>
                  <div className="flex items-center justify-between">
                    <b className="text-xs">صدای اصلی کلیپ ویدئو</b>
                    <button
                      type="button"
                      onClick={() => setAudioMix((p) => ({ ...p, videoMuted: !p.videoMuted }))}
                      className="pas-icon"
                    >
                      {audioMix.videoMuted ? <VolumeX size={15} /> : <Volume2 size={15} />}
                    </button>
                  </div>
                  <input
                    type="range"
                    min={0}
                    max={1}
                    step={0.05}
                    value={audioMix.videoVolume}
                    onChange={(e) => setAudioMix((p) => ({ ...p, videoVolume: Number(e.target.value) }))}
                    className="w-full accent-sky-500"
                  />
                </div>
              </div>
            )}

            {tab === 'ai' && (
              <div className="space-y-3">
                <div className="p-2.5 rounded-xl border text-[10.5px] leading-relaxed" style={{ borderColor: 'var(--tg-border)', backgroundColor: 'var(--tg-code-bg)' }}>
                  کلیدهای هوش مصنوعی (Google AI / Gemini، Groq، OpenRouter) برای امنیت فقط روی سرور تنظیم می‌شوند و هیچ کلیدی در مرورگر ذخیره یا درخواست نمی‌شود.
                </div>

                <div className="grid grid-cols-3 gap-1.5">
                  {([
                    { id: 'gemini', label: 'Gemini', ok: Boolean(studioStatus?.providers.gemini) },
                    { id: 'groq', label: 'Groq', ok: Boolean(studioStatus?.providers.groq) },
                    { id: 'openrouter', label: 'OpenRouter', ok: Boolean(studioStatus?.providers.openrouter) },
                  ] as const).map((p) => (
                    <button
                      key={p.id}
                      type="button"
                      onClick={() => setAiProvider(p.id)}
                      className="py-2 px-2 rounded-xl border text-[11px] font-bold flex flex-col items-center gap-0.5 cursor-pointer"
                      style={{
                        borderColor: aiProvider === p.id ? 'var(--tg-accent)' : 'var(--tg-border)',
                        backgroundColor: aiProvider === p.id ? 'color-mix(in srgb, var(--tg-accent) 12%, transparent)' : 'transparent',
                      }}
                    >
                      <span>{p.label}</span>
                      <span className="text-[9px]" style={{ color: p.ok ? 'var(--tg-green)' : 'var(--tg-text-muted)' }}>
                        {p.ok ? 'متصل روی سرور' : 'تنظیم‌نشده'}
                      </span>
                    </button>
                  ))}
                </div>

                <textarea
                  rows={3}
                  value={aiPrompt}
                  onChange={(e) => setAiPrompt(e.target.value)}
                  placeholder="مثال: یک ریلز ۴ اسلایدی دربارهٔ نحوهٔ اتصال آفلاین پیام‌رسان ایران با بلوتوث بساز…"
                  className="w-full px-3 py-2 rounded-xl border text-xs bg-transparent outline-none resize-none"
                  style={{ borderColor: 'var(--tg-border)', color: 'var(--tg-text)' }}
                />

                <div className="grid grid-cols-2 gap-2">
                  <button
                    type="button"
                    disabled={aiBusy}
                    onClick={() => void runAiTask('storyboard')}
                    className="py-2.5 rounded-xl text-xs font-bold text-white flex items-center justify-center gap-1.5 cursor-pointer disabled:opacity-50"
                    style={{ backgroundColor: 'var(--tg-accent)' }}
                  >
                    {aiBusy ? <LoaderCircle size={14} className="animate-spin" /> : <Wand2 size={14} />}
                    ساخت اسلایدها
                  </button>
                  <button
                    type="button"
                    disabled={aiBusy}
                    onClick={() => void runAiTask('caption')}
                    className="py-2.5 rounded-xl border text-xs font-bold flex items-center justify-center gap-1.5 cursor-pointer disabled:opacity-50"
                    style={{ borderColor: 'var(--tg-border)' }}
                  >
                    کپشن و هشتگ
                  </button>
                </div>

                <button
                  type="button"
                  disabled={aiBusy}
                  onClick={() => void runAiTask('narration')}
                  className="w-full py-2 rounded-xl border text-xs font-bold flex items-center justify-center gap-1.5 cursor-pointer disabled:opacity-50"
                  style={{ borderColor: 'var(--tg-border)' }}
                >
                  نگارش متن گویندگی (نریشن)
                </button>

                {/* Gemini TTS Voiceover */}
                <div className="p-3 rounded-2xl border space-y-2" style={{ borderColor: 'var(--tg-border)' }}>
                  <b className="text-xs block">تولید صدای گوینده فارسی (Gemini TTS)</b>
                  <textarea
                    rows={2}
                    value={aiNarration}
                    onChange={(e) => setAiNarration(e.target.value)}
                    placeholder="متن خوانش برای تبدیل به صدا…"
                    className="w-full px-2.5 py-2 rounded-xl border text-xs bg-transparent outline-none resize-none"
                    style={{ borderColor: 'var(--tg-border)', color: 'var(--tg-text)' }}
                  />
                  <div className="flex items-center gap-2">
                    <select
                      value={ttsVoice}
                      onChange={(e) => setTtsVoice(e.target.value as typeof ttsVoice)}
                      aria-label="انتخاب صدا"
                      className="px-2.5 py-2 rounded-xl border text-xs bg-transparent outline-none"
                      style={{ borderColor: 'var(--tg-border)', color: 'var(--tg-text)' }}
                    >
                      <option value="Kore">Kore</option>
                      <option value="Puck">Puck</option>
                      <option value="Charon">Charon</option>
                      <option value="Fenrir">Fenrir</option>
                      <option value="Zephyr">Zephyr</option>
                    </select>
                    <button
                      type="button"
                      disabled={aiBusy}
                      onClick={() => void runTtsNarration()}
                      className="flex-1 py-2 rounded-xl text-xs font-bold text-white cursor-pointer disabled:opacity-50"
                      style={{ backgroundColor: 'var(--tg-accent)' }}
                    >
                      ساخت صدا و افزودن به میکس
                    </button>
                  </div>
                </div>

                {aiCaption && (
                  <div className="p-3 rounded-2xl border space-y-1.5" style={{ borderColor: 'var(--tg-border)' }}>
                    <b className="text-[11px]">کپشن تولیدشده</b>
                    <textarea
                      rows={3}
                      value={aiCaption}
                      onChange={(e) => setAiCaption(e.target.value)}
                      className="w-full px-2 py-1.5 rounded-lg border text-xs bg-transparent outline-none"
                      style={{ borderColor: 'var(--tg-border)' }}
                    />
                  </div>
                )}
              </div>
            )}

            {tab === 'export' && (
              <div className="space-y-3">
                <div className="p-3 rounded-2xl border text-xs leading-relaxed" style={{ borderColor: 'var(--tg-border)', backgroundColor: 'var(--tg-code-bg)' }}>
                  رندر ویدئو و تصویر کاملاً روی دستگاه شما انجام می‌شود و در حالت آفلاین هم کار می‌کند.
                </div>

                <button
                  type="button"
                  disabled={exporting}
                  onClick={() => void handleExportVideo()}
                  className="w-full py-3 rounded-xl text-xs font-extrabold text-white flex items-center justify-center gap-2 cursor-pointer disabled:opacity-50"
                  style={{ background: 'linear-gradient(135deg,#0ea5e9,#2563eb)' }}
                >
                  {exporting ? <LoaderCircle size={16} className="animate-spin" /> : <Clapperboard size={16} />}
                  {exporting ? `در حال رندر و میکس… ${toFaDigits(exportProgress)}%` : `خروجی ویدئو (${toFaDigits(totalSec)} ثانیه)`}
                </button>

                {exporting && (
                  <button
                    type="button"
                    onClick={() => abortExportRef.current?.abort()}
                    className="w-full py-2 rounded-xl border text-xs font-bold text-rose-500 cursor-pointer"
                    style={{ borderColor: 'var(--tg-border)' }}
                  >
                    لغو رندر
                  </button>
                )}

                <div className="grid grid-cols-2 gap-2">
                  <button
                    type="button"
                    disabled={exporting}
                    onClick={() => void handleExportImage('image/png')}
                    className="py-2.5 rounded-xl border text-xs font-bold flex items-center justify-center gap-1.5 cursor-pointer hover:bg-[var(--tg-bg-hover)]"
                    style={{ borderColor: 'var(--tg-border)' }}
                  >
                    <ImageIcon size={14} /> پوستر PNG
                  </button>
                  <button
                    type="button"
                    disabled={exporting}
                    onClick={() => void handleExportImage('image/jpeg')}
                    className="py-2.5 rounded-xl border text-xs font-bold flex items-center justify-center gap-1.5 cursor-pointer hover:bg-[var(--tg-bg-hover)]"
                    style={{ borderColor: 'var(--tg-border)' }}
                  >
                    <ImageIcon size={14} /> پوستر JPG
                  </button>
                </div>

                {lastExportUrl && lastExportBlob && (
                  <div className="p-3 rounded-2xl border space-y-2.5" style={{ borderColor: 'var(--tg-border)' }}>
                    <b className="text-xs block">آخرین خروجی آماده</b>
                    {lastExportBlob.mimeType.startsWith('video/') ? (
                      <video src={lastExportUrl} controls className="w-full rounded-xl max-h-48 bg-black" />
                    ) : (
                      <img src={lastExportUrl} alt="خروجی استودیو" className="w-full rounded-xl max-h-48 object-contain" />
                    )}
                    <button
                      type="button"
                      onClick={() => triggerDownload(lastExportUrl, lastExportBlob.name)}
                      className="w-full py-2 rounded-xl border text-xs font-bold flex items-center justify-center gap-1.5 cursor-pointer"
                      style={{ borderColor: 'var(--tg-border)' }}
                    >
                      <Download size={14} /> دانلود مجدد
                    </button>
                    {isAdmin && onPublishToOfficialChannel && (
                      <button
                        type="button"
                        disabled={publishing}
                        onClick={() => void handlePublishOfficial()}
                        className="w-full py-2.5 rounded-xl text-xs font-bold text-white flex items-center justify-center gap-1.5 cursor-pointer disabled:opacity-50"
                        style={{ backgroundColor: 'var(--tg-green)' }}
                      >
                        <Send size={14} /> {publishing ? 'در حال ارسال…' : 'انتشار در کانال رسمی ایران'}
                      </button>
                    )}
                  </div>
                )}

                {onOpenReels && (
                  <button
                    type="button"
                    onClick={onOpenReels}
                    className="w-full py-2.5 rounded-xl border text-xs font-bold cursor-pointer hover:bg-[var(--tg-bg-hover)]"
                    style={{ borderColor: 'var(--tg-border)' }}
                  >
                    باز کردن ایران‌ستاگرام برای انتشار ریلز
                  </button>
                )}
              </div>
            )}
          </div>
        </aside>
      </div>
    </div>
  );
};
