/** One place that announces every new incoming message: contacts, groups, bots, DTN, mesh, and AI chat. */
import { useEffect, useRef, type RefObject } from 'react';
import {
  claimNotificationEvent,
  playMessageSound,
  setAppBadge,
  showSystemNotification,
} from './notifications';
import { toFaDigits } from './encoding';
import type { ChatMessage, GerehAppState } from './types';

const DAY = 24 * 60 * 60 * 1000;

function preview(message: ChatMessage) {
  if (message.text?.trim()) return message.text.trim().slice(0, 140);
  const kind = message.media?.mediaSubtype || message.media?.kind;
  if (kind === 'photo' || kind === 'image') return 'تصویر جدید';
  if (kind === 'video' || kind === 'roundvideo') return 'ویدئوی جدید';
  if (kind === 'voice' || kind === 'audio') return 'پیام صوتی جدید';
  return message.media ? `فایل: ${message.media.name || 'پیوست'}` : 'پیام جدید';
}

export interface IncomingAlertBanner {
  chatId: string;
  title: string;
  senderName: string;
  previewText: string;
  transport?: string;
}

export function useIncomingAlerts(
  state: GerehAppState | null,
  enabled: boolean,
  activeChatId: RefObject<string | null>,
  appHidden: RefObject<boolean>,
  onBanner?: (alert: IncomingAlertBanner) => void
) {
  const seen = useRef<Set<string> | null>(null);
  const owner = useRef<string | null>(null);
  const startedAt = useRef(0);
  const onBannerRef = useRef(onBanner);
  useEffect(() => {
    onBannerRef.current = onBanner;
  });

  const totalUnread = state
    ? state.chats.reduce((sum, c) => sum + (c.muted ? 0 : c.unreadCount || 0), 0)
    : 0;

  // Sync unread counter to browser tab title + OS app badge
  useEffect(() => {
    if (!enabled || !state) return;
    void setAppBadge(totalUnread);
    document.title =
      totalUnread > 0
        ? `(${toFaDigits(totalUnread)}) ایران — پیام جدید`
        : 'ایران — پیام‌رسان رمزنگاری‌شده و شبکهٔ مش آفلاین';
  }, [totalUnread, enabled, Boolean(state)]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    if (!enabled || !state?.identity) return;
    if (!seen.current || owner.current !== state.identity.id) {
      owner.current = state.identity.id;
      seen.current = new Set(Object.values(state.messages).flat().map((m) => m.id));
      startedAt.current = Date.now();
      return;
    }
    const known = seen.current;
    const fresh = new Map<string, ChatMessage[]>();
    for (const [chatId, list] of Object.entries(state.messages)) {
      const isChannel = state.chats.some((c) => c.id === chatId && c.kind === 'channel');
      for (const message of list) {
        if (known.has(message.id)) continue;
        known.add(message.id);
        if (message.outgoing || message.isSystem) continue;
        if (
          message.id.startsWith('bot-welcome') ||
          message.id.startsWith('bot-reply-') ||
          message.id.startsWith('ai-welcome')
        )
          continue;
        if (message.timestamp < (isChannel ? startedAt.current - 10 * 60_000 : Date.now() - DAY)) continue;
        fresh.set(chatId, [...(fresh.get(chatId) || []), message]);
      }
    }
    if (!fresh.size || state.settings.notifications === false) return;
    const hidden = document.visibilityState === 'hidden' || Boolean(appHidden.current);

    for (const [chatId, list] of fresh) {
      const chat = state.chats.find((c) => c.id === chatId);
      if (!chat || chat.muted || chat.connectChannelId) continue;
      const last = list[list.length - 1];
      if (!claimNotificationEvent(`msg:${last.id}`)) continue;

      const textPreview = state.settings.notificationPreview
        ? `${chat.kind === 'group' ? `${last.senderName}: ` : ''}${preview(last)}${list.length > 1 ? ` (+${toFaDigits(list.length - 1)})` : ''}`
        : 'پیام رمزنگاری‌شده جدید دریافت شد';

      // Always send in-app banner + sound when user isn't currently looking at that chat
      if (activeChatId.current !== chatId || hidden) {
        playMessageSound();
        onBannerRef.current?.({
          chatId,
          title: state.settings.notificationPreview ? chat.title : 'ایران',
          senderName: last.senderName,
          previewText: textPreview,
          transport: last.transport,
        });
      }

      // System OS notification when hidden OR user enabled system notifications
      if (hidden && state.settings.systemNotifications !== false) {
        void showSystemNotification(
          state.settings.notificationPreview ? `${chat.title} · ایران` : 'ایران',
          textPreview,
          { tag: chatId, onClickChat: chatId }
        );
      }
    }
  }, [state?.messages, state?.identity?.id, enabled]); // eslint-disable-line react-hooks/exhaustive-deps
}
