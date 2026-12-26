/** System notifications and message sounds (real Web Audio chime + Web Notification + Service Worker). */
import { nativeBridge } from './native';

const ICON = '/images/icon-192.png';
const SOUND = '/sounds/pasargad-ding.wav';
const SEEN_KEY = 'iran_notification_events_v1';
const MAX_SEEN = 800;
let nativeGranted: boolean | null = null;
let soundElement: HTMLAudioElement | null = null;
let audioCtx: AudioContext | null = null;

/** Atomically claims an event id on this device. Returns false for repeats. */
export function claimNotificationEvent(eventId: string) {
  if (!eventId.trim()) return true;
  try {
    const current = JSON.parse(localStorage.getItem(SEEN_KEY) || '[]') as unknown;
    const seen = Array.isArray(current) ? current.filter((value): value is string => typeof value === 'string') : [];
    if (seen.includes(eventId)) return false;
    localStorage.setItem(SEEN_KEY, JSON.stringify([...seen, eventId].slice(-MAX_SEEN)));
  } catch { /* notification dedup must never block the app */ }
  return true;
}

export function notificationsAllowed() {
  if (nativeBridge()) return nativeGranted !== false;
  return typeof Notification !== 'undefined' && Notification.permission === 'granted';
}

export async function requestNotificationPermission() {
  const bridge = nativeBridge();
  if (bridge) {
    const result = await bridge.requestNotificationPermission().catch(() => ({ granted: false }));
    nativeGranted = result.granted;
    return result.granted;
  }
  if (typeof Notification === 'undefined') return false;
  if (Notification.permission === 'granted') return true;
  if (Notification.permission === 'denied') return false;
  try { return (await Notification.requestPermission()) === 'granted'; } catch { return false; }
}

/** Synthesizes a gentle dual-tone chime via Web Audio API when no audio file exists. */
function playSynthChime() {
  try {
    const Ctx = window.AudioContext || (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
    if (!Ctx) return;
    audioCtx = audioCtx || new Ctx();
    if (audioCtx.state === 'suspended') void audioCtx.resume().catch(() => {});
    const now = audioCtx.currentTime;
    const osc = audioCtx.createOscillator();
    const gain = audioCtx.createGain();
    osc.type = 'sine';
    osc.frequency.setValueAtTime(660, now);
    osc.frequency.exponentialRampToValueAtTime(880, now + 0.11);
    gain.gain.setValueAtTime(0.001, now);
    gain.gain.exponentialRampToValueAtTime(0.09, now + 0.02);
    gain.gain.exponentialRampToValueAtTime(0.001, now + 0.24);
    osc.connect(gain);
    gain.connect(audioCtx.destination);
    osc.start(now);
    osc.stop(now + 0.25);
  } catch { /* audio unavailable */ }
}

/** Short chime used while the app is open (falls back to Web Audio API chime). */
export function playMessageSound() {
  try {
    soundElement = soundElement || new Audio(SOUND);
    soundElement.currentTime = 0;
    const p = soundElement.play();
    if (p) {
      p.catch(() => playSynthChime());
    }
  } catch {
    playSynthChime();
  }
}

export async function showSystemNotification(
  title: string,
  body: string,
  options: { tag?: string; chatId?: string; onClickChat?: string; eventId?: string } = {}
) {
  if (!notificationsAllowed()) return false;
  if (options.eventId && !claimNotificationEvent(options.eventId)) return false;
  const bridge = nativeBridge();
  if (bridge) {
    const result = await bridge
      .showNotification({ title, body, chatId: options.onClickChat || options.chatId || options.tag })
      .catch(() => ({ shown: false }));
    return result.shown;
  }
  try {
    if ('serviceWorker' in navigator && navigator.serviceWorker.controller) {
      const registration = await navigator.serviceWorker.ready;
      await registration.showNotification(title, {
        body,
        icon: ICON,
        badge: ICON,
        tag: options.tag,
        dir: 'rtl',
        lang: 'fa',
        data: { chatId: options.onClickChat },
        vibrate: [80, 40, 80],
      } as NotificationOptions);
      return true;
    }
    const notification = new Notification(title, {
      body,
      icon: ICON,
      dir: 'rtl',
      lang: 'fa',
      tag: options.tag,
    } as NotificationOptions);
    notification.onclick = () => {
      window.focus();
      notification.close();
    };
    return true;
  } catch {
    return false;
  }
}

export async function setAppBadge(count: number) {
  try {
    const nav = navigator as Navigator & {
      setAppBadge?: (n?: number) => Promise<void>;
      clearAppBadge?: () => Promise<void>;
    };
    if (count > 0) await nav.setAppBadge?.(count);
    else await nav.clearAppBadge?.();
  } catch { /* unsupported */ }
}
