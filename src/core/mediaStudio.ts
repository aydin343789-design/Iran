/**
 * Offline-capable browser Media Studio engine:
 *   - Multi-slide timeline (images, videos, or procedural Persian poster templates)
 *   - Real Canvas frame renderer with filters, RTL Persian typography & watermark
 *   - Web Audio API mixer (original video audio + background music + voiceover)
 *   - Real-time MediaRecorder export to WebM (or MP4 where browser supports it)
 *   - PNG/JPEG poster image export
 */

export type StudioAspect = '9:16' | '1:1' | '16:9';
export type StudioFilter = 'natural' | 'cinematic' | 'bw' | 'warm' | 'cool' | 'vivid';
export type StudioTemplate = 'sunset' | 'ocean' | 'emerald' | 'royal' | 'minimal';
export type StudioTextPos = 'top' | 'center' | 'bottom';

export interface StudioSlide {
  id: string;
  kind: 'template' | 'image' | 'video';
  src?: string;
  template: StudioTemplate;
  title: string;
  subtitle: string;
  textColor: string;
  textPosition: StudioTextPos;
  fontSize: number;
  durationSec: number;
}

export interface StudioColorSettings {
  filter: StudioFilter;
  brightness: number; // 50..150
  contrast: number; // 50..150
  saturation: number; // 0..200
}

export interface StudioAudioMix {
  musicUrl?: string;
  musicName?: string;
  musicVolume: number; // 0..1
  musicMuted: boolean;
  voiceUrl?: string;
  voiceName?: string;
  voiceVolume: number; // 0..1
  voiceMuted: boolean;
  videoVolume: number; // 0..1
  videoMuted: boolean;
}

export const STUDIO_DIMENSIONS: Record<StudioAspect, { width: number; height: number; label: string }> = {
  '9:16': { width: 720, height: 1280, label: 'ریلز (9:16)' },
  '1:1': { width: 1080, height: 1080, label: 'مربع (1:1)' },
  '16:9': { width: 1280, height: 720, label: 'افقی (16:9)' },
};

export const STUDIO_FILTERS: Array<{ id: StudioFilter; label: string; css: string }> = [
  { id: 'natural', label: 'طبیعی', css: '' },
  { id: 'cinematic', label: 'سینمایی', css: 'contrast(1.12) saturate(0.88) sepia(0.12)' },
  { id: 'bw', label: 'سیاه‌وسفید', css: 'grayscale(1) contrast(1.15)' },
  { id: 'warm', label: 'گرم', css: 'sepia(0.22) saturate(1.22) brightness(1.03)' },
  { id: 'cool', label: 'سرد', css: 'hue-rotate(16deg) saturate(1.08) brightness(0.98)' },
  { id: 'vivid', label: 'پویا', css: 'saturate(1.42) contrast(1.08)' },
];

export const STUDIO_TEMPLATES: Record<StudioTemplate, { label: string; grad: [string, string, string]; defaultText: string }> = {
  ocean: { label: 'سپهر لاجوردی', grad: ['#0f172a', '#1d4ed8', '#0891b2'], defaultText: '#ffffff' },
  sunset: { label: 'طلوع پارسی', grad: ['#450a0a', '#c2410c', '#f59e0b'], defaultText: '#ffffff' },
  emerald: { label: 'سبز زمردی', grad: ['#064e3b', '#059669', '#10b981'], defaultText: '#ffffff' },
  royal: { label: 'شب کهکشانی', grad: ['#1e1b4b', '#4c1d95', '#0f766e'], defaultText: '#ffffff' },
  minimal: { label: 'مینیمال سفید', grad: ['#ffffff', '#f1f5f9', '#e2e8f0'], defaultText: '#0f172a' },
};

export function buildCssFilter(color: StudioColorSettings): string {
  const preset = STUDIO_FILTERS.find((f) => f.id === color.filter)?.css || '';
  const parts = [
    preset,
    `brightness(${Math.max(0.4, Math.min(1.8, color.brightness / 100)).toFixed(2)})`,
    `contrast(${Math.max(0.4, Math.min(1.8, color.contrast / 100)).toFixed(2)})`,
    `saturate(${Math.max(0, Math.min(2.2, color.saturation / 100)).toFixed(2)})`,
  ].filter(Boolean);
  return parts.join(' ');
}

export function totalTimelineDuration(slides: StudioSlide[]): number {
  return slides.reduce((sum, s) => sum + Math.max(1, Math.min(60, Number(s.durationSec) || 4)), 0);
}

export function findSlideAtTime(slides: StudioSlide[], timeSec: number): { slide: StudioSlide; index: number; localTime: number; progress: number } | null {
  if (!slides.length) return null;
  let elapsed = 0;
  for (let i = 0; i < slides.length; i += 1) {
    const dur = Math.max(1, Math.min(60, Number(slides[i].durationSec) || 4));
    if (timeSec < elapsed + dur || i === slides.length - 1) {
      const localTime = Math.max(0, Math.min(dur, timeSec - elapsed));
      return { slide: slides[i], index: i, localTime, progress: Math.min(1, localTime / dur) };
    }
    elapsed += dur;
  }
  const last = slides[slides.length - 1];
  return { slide: last, index: slides.length - 1, localTime: last.durationSec, progress: 1 };
}

function wrapTextLines(ctx: CanvasRenderingContext2D, text: string, maxWidth: number): string[] {
  const paragraphs = text.split('\n');
  const lines: string[] = [];
  for (const para of paragraphs) {
    const words = para.trim().split(/\s+/).filter(Boolean);
    if (!words.length) continue;
    let current = words[0];
    for (let i = 1; i < words.length; i += 1) {
      const candidate = `${current} ${words[i]}`;
      if (ctx.measureText(candidate).width <= maxWidth) {
        current = candidate;
      } else {
        lines.push(current);
        current = words[i];
      }
    }
    lines.push(current);
  }
  return lines;
}

function drawCover(
  ctx: CanvasRenderingContext2D,
  source: HTMLImageElement | HTMLVideoElement,
  srcW: number,
  srcH: number,
  width: number,
  height: number,
  zoom = 1
) {
  if (!srcW || !srcH) return;
  const scale = Math.max(width / srcW, height / srcH) * zoom;
  const drawW = srcW * scale;
  const drawH = srcH * scale;
  const dx = (width - drawW) / 2;
  const dy = (height - drawH) / 2;
  ctx.drawImage(source, dx, dy, drawW, drawH);
}

/** Draws a single composited studio frame onto the given 2D canvas context. */
export function drawStudioFrame(
  ctx: CanvasRenderingContext2D,
  width: number,
  height: number,
  slide: StudioSlide,
  color: StudioColorSettings,
  options: {
    watermark?: boolean;
    mediaElement?: HTMLImageElement | HTMLVideoElement | null;
    progress?: number;
  } = {}
) {
  ctx.save();
  ctx.clearRect(0, 0, width, height);

  // 1. Background visual with CSS filter applied
  ctx.filter = buildCssFilter(color);
  const el = options.mediaElement;
  const zoom = 1 + (options.progress || 0) * 0.04;

  if (el instanceof HTMLImageElement && el.complete && el.naturalWidth > 0) {
    drawCover(ctx, el, el.naturalWidth, el.naturalHeight, width, height, zoom);
  } else if (el instanceof HTMLVideoElement && el.readyState >= 2 && el.videoWidth > 0) {
    drawCover(ctx, el, el.videoWidth, el.videoHeight, width, height, 1);
  } else {
    const tpl = STUDIO_TEMPLATES[slide.template] || STUDIO_TEMPLATES.ocean;
    const grad = ctx.createLinearGradient(0, 0, width, height);
    grad.addColorStop(0, tpl.grad[0]);
    grad.addColorStop(0.55, tpl.grad[1]);
    grad.addColorStop(1, tpl.grad[2]);
    ctx.fillStyle = grad;
    ctx.fillRect(0, 0, width, height);

    // Subtle geometric accent rings for polished poster look
    ctx.globalAlpha = 0.12;
    ctx.fillStyle = slide.template === 'minimal' ? '#2563eb' : '#ffffff';
    ctx.beginPath();
    ctx.arc(width * 0.18, height * 0.2, Math.min(width, height) * 0.28, 0, Math.PI * 2);
    ctx.fill();
    ctx.beginPath();
    ctx.arc(width * 0.86, height * 0.82, Math.min(width, height) * 0.34, 0, Math.PI * 2);
    ctx.fill();
    ctx.globalAlpha = 1;
  }
  ctx.filter = 'none';

  // 2. Soft dark scrim for readability on photo/video backgrounds
  const hasText = Boolean(slide.title.trim() || slide.subtitle.trim());
  if (hasText && slide.kind !== 'template') {
    const scrimGrad = ctx.createLinearGradient(0, height * 0.45, 0, height);
    scrimGrad.addColorStop(0, 'rgba(0,0,0,0.0)');
    scrimGrad.addColorStop(1, 'rgba(0,0,0,0.68)');
    ctx.fillStyle = scrimGrad;
    ctx.fillRect(0, 0, width, height);
  }

  // 3. RTL Persian title & subtitle overlay
  if (hasText) {
    ctx.direction = 'rtl';
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';

    const scaleFactor = Math.min(width, height) / 720;
    const titleSize = Math.round(Math.max(24, slide.fontSize) * scaleFactor);
    const subSize = Math.round(titleSize * 0.56);
    const maxW = width * 0.84;

    ctx.font = `800 ${titleSize}px Vazirmatn, Tahoma, sans-serif`;
    const titleLines = slide.title.trim() ? wrapTextLines(ctx, slide.title.trim(), maxW) : [];

    ctx.font = `500 ${subSize}px Vazirmatn, Tahoma, sans-serif`;
    const subLines = slide.subtitle.trim() ? wrapTextLines(ctx, slide.subtitle.trim(), maxW) : [];

    const titleLH = titleSize * 1.38;
    const subLH = subSize * 1.5;
    const gap = titleLines.length && subLines.length ? titleSize * 0.35 : 0;
    const blockH = titleLines.length * titleLH + gap + subLines.length * subLH;

    const anchorY =
      slide.textPosition === 'top'
        ? height * 0.22
        : slide.textPosition === 'bottom'
          ? height * 0.78
          : height * 0.5;
    let y = anchorY - blockH / 2;

    if (slide.textColor.toLowerCase() !== '#0f172a') {
      ctx.shadowColor = 'rgba(0,0,0,0.45)';
      ctx.shadowBlur = 14;
      ctx.shadowOffsetY = 3;
    }

    ctx.fillStyle = slide.textColor || '#ffffff';
    ctx.font = `800 ${titleSize}px Vazirmatn, Tahoma, sans-serif`;
    for (const line of titleLines) {
      ctx.fillText(line, width / 2, y + titleLH / 2, maxW);
      y += titleLH;
    }
    y += gap;
    ctx.globalAlpha = 0.92;
    ctx.font = `500 ${subSize}px Vazirmatn, Tahoma, sans-serif`;
    for (const line of subLines) {
      ctx.fillText(line, width / 2, y + subLH / 2, maxW);
      y += subLH;
    }
    ctx.globalAlpha = 1;
    ctx.shadowBlur = 0;
  }

  // 4. Optional subtle brand watermark
  if (options.watermark) {
    const pad = Math.round(Math.min(width, height) * 0.045);
    const pillH = Math.round(Math.min(width, height) * 0.055);
    ctx.font = `700 ${Math.round(pillH * 0.48)}px Vazirmatn, Tahoma, sans-serif`;
    const label = 'ایران';
    const textW = ctx.measureText(label).width;
    const pillW = textW + pillH * 0.9;
    const x = width - pad - pillW;
    const y = pad;

    ctx.fillStyle = 'rgba(15, 23, 42, 0.55)';
    ctx.beginPath();
    ctx.roundRect(x, y, pillW, pillH, pillH / 2);
    ctx.fill();

    ctx.fillStyle = '#ffffff';
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.direction = 'rtl';
    ctx.fillText(label, x + pillW / 2, y + pillH / 2 + 1);
  }

  ctx.restore();
}

function loadImage(src: string): Promise<HTMLImageElement> {
  return new Promise((resolve, reject) => {
    const img = new Image();
    img.crossOrigin = 'anonymous';
    img.onload = () => resolve(img);
    img.onerror = () => reject(new Error('image_load_failed'));
    img.src = src;
  });
}

function loadVideo(src: string): Promise<HTMLVideoElement> {
  return new Promise((resolve, reject) => {
    const video = document.createElement('video');
    video.crossOrigin = 'anonymous';
    video.playsInline = true;
    video.muted = false;
    video.preload = 'auto';
    video.onloadeddata = () => resolve(video);
    video.onerror = () => reject(new Error('video_load_failed'));
    video.src = src;
  });
}

export async function exportStudioImage(
  slide: StudioSlide,
  aspect: StudioAspect,
  color: StudioColorSettings,
  options: { watermark?: boolean; mimeType?: 'image/png' | 'image/jpeg' } = {}
): Promise<{ blob: Blob; dataUrl: string }> {
  const { width, height } = STUDIO_DIMENSIONS[aspect];
  const canvas = document.createElement('canvas');
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext('2d');
  if (!ctx) throw new Error('Canvas در این مرورگر در دسترس نیست.');

  let mediaEl: HTMLImageElement | HTMLVideoElement | null = null;
  if (slide.kind === 'image' && slide.src) {
    mediaEl = await loadImage(slide.src).catch(() => null);
  } else if (slide.kind === 'video' && slide.src) {
    const v = await loadVideo(slide.src).catch(() => null);
    if (v) {
      v.currentTime = Math.min(0.2, v.duration || 0);
      await new Promise((r) => {
        v.onseeked = () => r(null);
        window.setTimeout(() => r(null), 500);
      });
      mediaEl = v;
    }
  }

  drawStudioFrame(ctx, width, height, slide, color, {
    watermark: options.watermark,
    mediaElement: mediaEl,
    progress: 0.25,
  });

  const mimeType = options.mimeType || 'image/png';
  const dataUrl = canvas.toDataURL(mimeType, mimeType === 'image/jpeg' ? 0.92 : undefined);
  const blob = await new Promise<Blob>((resolve, reject) => {
    canvas.toBlob(
      (b) => (b ? resolve(b) : reject(new Error('خروجی تصویر ساخته نشد.'))),
      mimeType,
      mimeType === 'image/jpeg' ? 0.92 : undefined
    );
  });
  return { blob, dataUrl };
}

function pickRecorderMimeType(): string {
  if (typeof MediaRecorder === 'undefined') return '';
  const candidates = [
    'video/webm;codecs=vp9,opus',
    'video/webm;codecs=vp8,opus',
    'video/webm',
    'video/mp4',
  ];
  return candidates.find((m) => MediaRecorder.isTypeSupported(m)) || '';
}

/**
 * Renders the full multi-slide timeline + mixed audio tracks (video audio,
 * background music, voiceover) into a real downloadable/publishable video Blob.
 */
export async function renderStudioVideo(params: {
  slides: StudioSlide[];
  aspect: StudioAspect;
  color: StudioColorSettings;
  audioMix: StudioAudioMix;
  watermark?: boolean;
  onProgress?: (percent: number) => void;
  signal?: AbortSignal;
}): Promise<{ blob: Blob; mimeType: string; durationSec: number }> {
  if (typeof MediaRecorder === 'undefined') {
    throw new Error('مرورگر شما از ضبط و خروجی ویدئو (MediaRecorder) پشتیبانی نمی‌کند.');
  }
  if (!params.slides.length) {
    throw new Error('حداقل یک اسلاید به تایم‌لاین اضافه کنید.');
  }

  const { width, height } = STUDIO_DIMENSIONS[params.aspect];
  const totalSec = totalTimelineDuration(params.slides);
  const canvas = document.createElement('canvas');
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext('2d');
  if (!ctx) throw new Error('Canvas در این مرورگر در دسترس نیست.');

  // Preload media elements for smooth playback during render
  const loadedImages = new Map<string, HTMLImageElement>();
  const loadedVideos = new Map<string, HTMLVideoElement>();
  for (const slide of params.slides) {
    if (slide.kind === 'image' && slide.src && !loadedImages.has(slide.id)) {
      const img = await loadImage(slide.src).catch(() => null);
      if (img) loadedImages.set(slide.id, img);
    } else if (slide.kind === 'video' && slide.src && !loadedVideos.has(slide.id)) {
      const vid = await loadVideo(slide.src).catch(() => null);
      if (vid) loadedVideos.set(slide.id, vid);
    }
  }

  // Build Web Audio mixer graph
  const AudioCtx = window.AudioContext || (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
  const audioCtx = AudioCtx ? new AudioCtx() : null;
  const dest = audioCtx?.createMediaStreamDestination() || null;

  const musicEl = params.audioMix.musicUrl ? new Audio(params.audioMix.musicUrl) : null;
  const voiceEl = params.audioMix.voiceUrl ? new Audio(params.audioMix.voiceUrl) : null;

  if (audioCtx && dest) {
    if (audioCtx.state === 'suspended') await audioCtx.resume().catch(() => {});
    if (musicEl && !params.audioMix.musicMuted && params.audioMix.musicVolume > 0) {
      musicEl.crossOrigin = 'anonymous';
      musicEl.loop = true;
      const src = audioCtx.createMediaElementSource(musicEl);
      const gain = audioCtx.createGain();
      gain.gain.value = params.audioMix.musicVolume;
      src.connect(gain);
      gain.connect(dest);
    }
    if (voiceEl && !params.audioMix.voiceMuted && params.audioMix.voiceVolume > 0) {
      voiceEl.crossOrigin = 'anonymous';
      const src = audioCtx.createMediaElementSource(voiceEl);
      const gain = audioCtx.createGain();
      gain.gain.value = params.audioMix.voiceVolume;
      src.connect(gain);
      gain.connect(dest);
    }
    for (const vid of loadedVideos.values()) {
      vid.muted = params.audioMix.videoMuted || params.audioMix.videoVolume <= 0;
      if (!vid.muted) {
        try {
          const src = audioCtx.createMediaElementSource(vid);
          const gain = audioCtx.createGain();
          gain.gain.value = params.audioMix.videoVolume;
          src.connect(gain);
          gain.connect(dest);
        } catch {
          // Video track has no audio or CORS restricted
        }
      }
    }
  }

  const canvasStream = canvas.captureStream(30);
  const tracks = [
    ...canvasStream.getVideoTracks(),
    ...(dest ? dest.stream.getAudioTracks() : []),
  ];
  const combinedStream = new MediaStream(tracks);
  const mimeType = pickRecorderMimeType();
  const recorder = new MediaRecorder(
    combinedStream,
    mimeType ? { mimeType, videoBitsPerSecond: 2_800_000 } : { videoBitsPerSecond: 2_800_000 }
  );

  const chunks: BlobPart[] = [];
  recorder.ondataavailable = (ev) => {
    if (ev.data && ev.data.size > 0) chunks.push(ev.data);
  };

  const cleanup = () => {
    musicEl?.pause();
    voiceEl?.pause();
    for (const v of loadedVideos.values()) v.pause();
    canvasStream.getTracks().forEach((t) => t.stop());
    void audioCtx?.close().catch(() => {});
  };

  return new Promise((resolve, reject) => {
    let activeVideoId: string | null = null;
    let rafId = 0;
    const startedAt = performance.now();

    const abortHandler = () => {
      cancelAnimationFrame(rafId);
      if (recorder.state !== 'inactive') recorder.stop();
      cleanup();
      reject(new Error('خروجی ویدئو لغو شد.'));
    };
    params.signal?.addEventListener('abort', abortHandler, { once: true });

    recorder.onerror = () => {
      cancelAnimationFrame(rafId);
      cleanup();
      reject(new Error('خطا در ضبط خروجی ویدئو.'));
    };

    recorder.onstop = () => {
      params.signal?.removeEventListener('abort', abortHandler);
      cleanup();
      const finalMime = recorder.mimeType || mimeType || 'video/webm';
      resolve({
        blob: new Blob(chunks, { type: finalMime }),
        mimeType: finalMime,
        durationSec: totalSec,
      });
    };

    recorder.start(200);
    if (musicEl && !params.audioMix.musicMuted) void musicEl.play().catch(() => {});
    if (voiceEl && !params.audioMix.voiceMuted) void voiceEl.play().catch(() => {});

    const tick = () => {
      if (params.signal?.aborted) return;
      const elapsedSec = (performance.now() - startedAt) / 1000;
      const pct = Math.min(100, Math.round((elapsedSec / totalSec) * 100));
      params.onProgress?.(pct);

      if (elapsedSec >= totalSec) {
        if (recorder.state !== 'inactive') recorder.stop();
        return;
      }

      const info = findSlideAtTime(params.slides, elapsedSec);
      if (info) {
        if (info.slide.kind === 'video') {
          const vid = loadedVideos.get(info.slide.id);
          if (vid && activeVideoId !== info.slide.id) {
            if (activeVideoId) loadedVideos.get(activeVideoId)?.pause();
            activeVideoId = info.slide.id;
            vid.currentTime = 0;
            void vid.play().catch(() => {});
          }
          drawStudioFrame(ctx, width, height, info.slide, params.color, {
            watermark: params.watermark,
            mediaElement: vid || null,
            progress: info.progress,
          });
        } else {
          if (activeVideoId) {
            loadedVideos.get(activeVideoId)?.pause();
            activeVideoId = null;
          }
          drawStudioFrame(ctx, width, height, info.slide, params.color, {
            watermark: params.watermark,
            mediaElement: loadedImages.get(info.slide.id) || null,
            progress: info.progress,
          });
        }
      }
      rafId = requestAnimationFrame(tick);
    };

    rafId = requestAnimationFrame(tick);
  });
}

export function createSlideId(): string {
  return `sld-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
}

export function parseStoryboardJson(raw: string): Array<{ title: string; subtitle: string; durationSec: number; template: StudioTemplate }> {
  const cleaned = raw.trim().replace(/^```(?:json)?/i, '').replace(/```$/, '').trim();
  const parsed = JSON.parse(cleaned) as { scenes?: Array<Record<string, unknown>> };
  const scenes = Array.isArray(parsed?.scenes) ? parsed.scenes : [];
  const validTemplates = new Set<StudioTemplate>(['sunset', 'ocean', 'emerald', 'royal', 'minimal']);
  return scenes
    .map((s) => {
      const rawTpl = String(s.template || 'ocean').toLowerCase() as StudioTemplate;
      return {
        title: String(s.title || '').trim().slice(0, 80),
        subtitle: String(s.subtitle || '').trim().slice(0, 160),
        durationSec: Math.min(15, Math.max(2, Number(s.durationSec) || 4)),
        template: validTemplates.has(rawTpl) ? rawTpl : 'ocean',
      };
    })
    .filter((s) => s.title || s.subtitle);
}
