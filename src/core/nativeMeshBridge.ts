/**
 * Native BLE & Wi-Fi Direct Bridge connecting:
 *   Android IranMesh Capacitor Plugin (BLE GATT + Wi-Fi Direct + Foreground Service)
 *     <--> MeshStorage (IndexedDB opaque envelope/receipt store)
 *     <--> PersistentDtnManager (keep-until-ack persistent outbox)
 *     <--> Ed25519-signed MeshDeliveryReceipt verification
 *
 * Security & correctness invariants:
 *   - Radio-level BLE/Wi-Fi Direct send success NEVER marks an outbox item `delivered`.
 *     Items remain `retrying` / awaiting ACK until a cryptographically verified
 *     end-to-end signed MeshDeliveryReceipt arrives from the intended recipient.
 *   - Only opaque RAM-only peerToken/ownerToken handles are tracked (zero MAC, IP, RSSI, or device names).
 *   - Forged, expired, or replayed ACK receipts are rejected and never clear the outbox.
 */
import { bytesToUtf8, utf8ToBytes } from './encoding';
import { verifyDeliveryReceipt, type MeshDeliveryReceipt } from './meshRouter';
import { makeMeshItem, type MeshStorage } from './meshStorage';
import { base64ToBytes, nativeBridge, onNative, type NativeEventData } from './native';
import type { PersistentDtnManager } from './persistentDtn';
import { recordRouteLog, type RouteChannel } from './routeLog';
import type { TransportMode } from './types';

const WIFI_DIRECT_PREFER_BYTES = 1400;

function bytesToBase64(bytes: Uint8Array): string {
  if (typeof btoa === 'function') {
    let bin = '';
    for (let i = 0; i < bytes.length; i += 1) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }
  return Buffer.from(bytes).toString('base64');
}

function mediumToRoute(medium?: 'ble-gatt' | 'wifi-direct'): RouteChannel {
  return medium === 'wifi-direct' ? 'wifi-lan' : 'bluetooth';
}

export interface NativeMeshBridgeOptions {
  dtnManager: PersistentDtnManager;
  getStorage?: () => MeshStorage | null | undefined;
  onIncomingWire: (wire: string, transport: TransportMode, medium: 'ble-gatt' | 'wifi-direct') => void;
  onVerifiedDeliveryAck: (packetId: string, medium: 'ble-gatt' | 'wifi-direct') => void;
  onStatusChange?: (status: NativeMeshBridgeSnapshot) => void;
  /** Optional override for unit/integration tests in Node. */
  radioAdapter?: NativeRadioAdapter | null;
}

export interface NativeRadioAdapter {
  sendBleEncrypted(options: {
    peerToken: string;
    msgId: number;
    dataB64: string;
    resumeFromSeq?: number;
  }): Promise<{ ok: boolean; sentLive?: boolean; queued?: boolean }>;
  sendWifiDirectFile(options: {
    peerToken: string;
    transferId: string;
    dataB64: string;
    resumeOffset?: number;
  }): Promise<{ ok: boolean; sentLive?: boolean; queued?: boolean }>;
}

export interface NativeMeshBridgeSnapshot {
  available: boolean;
  blePeerCount: number;
  wifiPeerCount: number;
  wifiGroupFormed: boolean;
  wifiIsOwner: boolean;
  lastErrorCode: string | null;
}

export interface EnqueueSendParams {
  envelopeId: string;
  mailboxTag: string;
  wirePacket: string;
  priority?: 0 | 1 | 2 | 3;
}

export interface EnqueueSendResult {
  queuedInDtn: boolean;
  storedInMesh: boolean;
  sentRadio: boolean;
  delivered: false; // Always false until an E2EE signed ACK is verified
  route: RouteChannel;
}

export class NativeMeshBridge {
  private readonly dtn: PersistentDtnManager;
  private readonly getStorage?: () => MeshStorage | null | undefined;
  private readonly onIncomingWire: NativeMeshBridgeOptions['onIncomingWire'];
  private readonly onVerifiedDeliveryAck: NativeMeshBridgeOptions['onVerifiedDeliveryAck'];
  private readonly onStatusChange?: NativeMeshBridgeOptions['onStatusChange'];
  private readonly customAdapter?: NativeRadioAdapter | null;

  private readonly blePeers = new Set<string>();
  private readonly wifiPeers = new Set<string>();
  private readonly seenAckNonces = new Set<string>();
  private unsubs: Array<() => void> = [];
  private wifiGroupFormed = false;
  private wifiIsOwner = false;
  private wifiOwnerToken: string | null = null;
  private lastErrorCode: string | null = null;
  private flushing = false;
  private started = false;

  constructor(options: NativeMeshBridgeOptions) {
    this.dtn = options.dtnManager;
    this.getStorage = options.getStorage;
    this.onIncomingWire = options.onIncomingWire;
    this.onVerifiedDeliveryAck = options.onVerifiedDeliveryAck;
    this.onStatusChange = options.onStatusChange;
    this.customAdapter = options.radioAdapter;
  }

  private getAdapter(): NativeRadioAdapter | null {
    if (this.customAdapter !== undefined) return this.customAdapter;
    return nativeBridge();
  }

  private emitStatus() {
    this.onStatusChange?.(this.getSnapshot());
  }

  getSnapshot(): NativeMeshBridgeSnapshot {
    return {
      available: Boolean(this.getAdapter()),
      blePeerCount: this.blePeers.size,
      wifiPeerCount: this.wifiPeers.size,
      wifiGroupFormed: this.wifiGroupFormed,
      wifiIsOwner: this.wifiIsOwner,
      lastErrorCode: this.lastErrorCode,
    };
  }

  start(): void {
    if (this.started) return;
    this.started = true;
    if (!nativeBridge()) {
      this.emitStatus();
      return;
    }

    this.unsubs = [
      onNative('meshPeer', (ev) => this.handlePeerEvent(ev)),
      onNative('wifiDirectGroup', (ev) => this.handleGroupEvent(ev)),
      onNative('meshPacket', (ev) => { void this.handlePacketEvent(ev); }),
      onNative('transferProgress', (ev) => this.handleTransferProgress(ev)),
      onNative('meshError', (ev) => {
        this.lastErrorCode = ev.code || 'RADIO_ERROR';
        this.emitStatus();
      }),
    ];
    this.emitStatus();
  }

  stop(): void {
    for (const unsub of this.unsubs) {
      try { unsub(); } catch { /* ignore */ }
    }
    this.unsubs = [];
    this.started = false;
  }

  /** Exposed for testability and native event forwarding. */
  handlePeerEvent(ev: NativeEventData): void {
    if (!ev.peerToken) return;
    const isWifi = ev.medium === 'wifi-direct';
    const set = isWifi ? this.wifiPeers : this.blePeers;
    if (ev.connected) {
      set.add(ev.peerToken);
      void this.flushDueOutbox();
    } else if (isWifi) {
      // Discovered Wi-Fi Direct peer (group may form next)
      set.add(ev.peerToken);
    } else {
      set.delete(ev.peerToken);
    }
    this.emitStatus();
  }

  /** Exposed for testability and native event forwarding. */
  handleGroupEvent(ev: NativeEventData): void {
    this.wifiGroupFormed = Boolean(ev.formed);
    this.wifiIsOwner = Boolean(ev.isOwner);
    this.wifiOwnerToken = ev.formed && ev.ownerToken ? ev.ownerToken : null;
    if (this.wifiGroupFormed) {
      void this.flushDueOutbox();
    }
    this.emitStatus();
  }

  private handleTransferProgress(ev: NativeEventData): void {
    if (!ev.id || !Number.isFinite(ev.received) || !Number.isFinite(ev.total) || !ev.total) return;
    const cp = this.dtn.getTransfer(ev.id);
    if (!cp) return;
    const completedChunks = Math.floor((ev.received! / cp.totalBytes) * cp.totalChunks);
    for (let i = 0; i < Math.min(completedChunks, cp.totalChunks); i += 1) {
      this.dtn.markChunkComplete(ev.id, i);
    }
  }

  /**
   * Handles incoming encrypted frames or signed ACK receipts from native BLE / Wi-Fi Direct.
   * ONLY a cryptographically valid Ed25519 MeshDeliveryReceipt marks an outbox item `delivered`.
   */
  async handlePacketEvent(ev: NativeEventData, now = Date.now()): Promise<{ accepted: boolean; kind: 'ack' | 'wire' | 'dropped' }> {
    if (!ev.dataB64) return { accepted: false, kind: 'dropped' };
    const medium: 'ble-gatt' | 'wifi-direct' = ev.medium === 'wifi-direct' ? 'wifi-direct' : 'ble-gatt';
    const route = mediumToRoute(medium);

    let text: string;
    try {
      const bytes = this.decodeB64(ev.dataB64);
      text = bytesToUtf8(bytes);
    } catch {
      return { accepted: false, kind: 'dropped' };
    }

    // 1. Check for end-to-end signed ACK receipt first
    if (text.includes('"type":"ack"') || text.includes('"type": "ack"')) {
      let parsed: unknown;
      try { parsed = JSON.parse(text); } catch { return { accepted: false, kind: 'dropped' }; }
      const receipt = parsed as MeshDeliveryReceipt;
      const check = verifyDeliveryReceipt(receipt, undefined, undefined, {
        seenAckNonces: this.seenAckNonces,
        now,
      });
      if (!check.ok) {
        recordRouteLog({
          direction: 'receive',
          route,
          outcome: 'rejected',
          envelopeId: typeof receipt?.packetId === 'string' ? receipt.packetId : '',
          payloadKind: 'ack',
          sizeBytes: text.length,
          detail: `ACK رد شد: ${check.reason}`,
        });
        return { accepted: false, kind: 'dropped' };
      }

      // Authenticated end-to-end ACK verified -> safe to mark DTN outbox delivered
      this.dtn.markOutboxAttempt(receipt.packetId, route, true, undefined, now);
      recordRouteLog({
        direction: 'receive',
        route,
        outcome: 'delivered',
        envelopeId: receipt.packetId,
        payloadKind: 'ack',
        sizeBytes: text.length,
        cipher: 'Ed25519 ACK',
        detail: `تأییدیه امضاشده انتهابه‌انتها (${medium})`,
      });
      this.onVerifiedDeliveryAck(receipt.packetId, medium);
      return { accepted: true, kind: 'ack' };
    }

    // 2. Store encrypted envelope inside MeshStorage (best-effort in browser/APK)
    const storage = this.getStorage?.();
    if (storage && typeof Blob !== 'undefined') {
      try {
        const item = await makeMeshItem('envelope', new Blob([text]));
        await storage.put(item);
      } catch {
        // Non-fatal if IDB is unavailable
      }
    }

    recordRouteLog({
      direction: 'receive',
      route,
      outcome: 'relayed',
      envelopeId: '',
      payloadKind: 'text',
      sizeBytes: text.length,
      cipher: 'E2EE Native Radio',
      detail: medium === 'wifi-direct' ? 'دریافت از Wi-Fi Direct بومی' : 'دریافت از BLE بومی',
    });
    this.onIncomingWire(text, 'mesh', medium);
    return { accepted: true, kind: 'wire' };
  }

  private decodeB64(b64: string): Uint8Array {
    if (typeof atob === 'function') {
      return base64ToBytes(b64);
    }
    return new Uint8Array(Buffer.from(b64, 'base64'));
  }

  /**
   * Queues an encrypted envelope in PersistentDtnManager (`keep-until-ack`) and MeshStorage,
   * then attempts immediate native BLE / Wi-Fi Direct transmission.
   *
   * NEVER marks the outbox entry as `delivered` on radio send success.
   */
  async enqueueAndSend(params: EnqueueSendParams): Promise<EnqueueSendResult> {
    const wireBytes = utf8ToBytes(params.wirePacket);
    this.dtn.enqueueOutbox({
      envelopeId: params.envelopeId,
      mailboxTag: params.mailboxTag,
      wire: params.wirePacket,
      priority: params.priority ?? 1,
      policy: 'keep-until-ack',
    });

    let storedInMesh = false;
    const storage = this.getStorage?.();
    if (storage && typeof Blob !== 'undefined') {
      try {
        const item = await makeMeshItem('envelope', new Blob([params.wirePacket]));
        await storage.put(item);
        storedInMesh = true;
      } catch {
        storedInMesh = false;
      }
    }

    const preferWifi = this.wifiGroupFormed && Boolean(this.wifiOwnerToken) &&
      (wireBytes.length >= WIFI_DIRECT_PREFER_BYTES || this.blePeers.size === 0);
    const route: RouteChannel = preferWifi ? 'wifi-lan' : 'bluetooth';

    const sentRadio = await this.transmitRaw(params.envelopeId, wireBytes, preferWifi);
    if (sentRadio) {
      // CRITICAL: radio TX success != end-to-end delivery. Wait for verified signed ACK!
      this.dtn.markOutboxAttempt(params.envelopeId, route, false, 'awaiting_e2ee_ack');
      recordRouteLog({
        direction: 'send',
        route,
        outcome: 'relayed',
        envelopeId: params.envelopeId,
        payloadKind: 'text',
        sizeBytes: wireBytes.length,
        cipher: 'E2EE Native Radio',
        detail: 'ارسال رادیویی موفق — در انتظار ACK امضاشده انتهابه‌انتها',
      });
    } else {
      recordRouteLog({
        direction: 'send',
        route: 'dtn',
        outcome: 'queued',
        envelopeId: params.envelopeId,
        payloadKind: 'text',
        sizeBytes: wireBytes.length,
        cipher: 'E2EE DTN',
        detail: 'در صف پایدار DTN منتظر همتای BLE یا Wi-Fi Direct',
      });
    }

    return {
      queuedInDtn: true,
      storedInMesh,
      sentRadio,
      delivered: false,
      route,
    };
  }

  /** Sends a cryptographically signed Ed25519 delivery ACK back across connected native radios. */
  async sendSignedAck(receipt: MeshDeliveryReceipt): Promise<boolean> {
    const adapter = this.getAdapter();
    if (!adapter) return false;
    const raw = utf8ToBytes(JSON.stringify(receipt));
    const dataB64 = bytesToBase64(raw);
    let sent = false;

    if (this.wifiGroupFormed && this.wifiOwnerToken) {
      try {
        const res = await adapter.sendWifiDirectFile({
          peerToken: this.wifiOwnerToken,
          transferId: `ack-${receipt.packetId}-${Date.now()}`,
          dataB64,
        });
        if (res.sentLive) sent = true;
      } catch {
        // Fallback to BLE below
      }
    }

    if (this.blePeers.size > 0 || !sent) {
      try {
        const msgId = Math.abs(this.hashCode(`ack:${receipt.packetId}`)) || 1;
        const res = await adapter.sendBleEncrypted({
          peerToken: '*',
          msgId,
          dataB64,
        });
        if (res.sentLive) sent = true;
      } catch {
        // Ignore if radio temporarily unavailable
      }
    }
    return sent;
  }

  /** Retries due persistent DTN outbox messages whenever BLE or Wi-Fi Direct links are up. */
  async flushDueOutbox(): Promise<number> {
    const adapter = this.getAdapter();
    if (!adapter || this.flushing) return 0;
    const hasLink = this.blePeers.size > 0 || (this.wifiGroupFormed && Boolean(this.wifiOwnerToken));
    if (!hasLink) return 0;

    this.flushing = true;
    let transmitted = 0;
    try {
      const due = this.dtn.getDueOutbox();
      for (const rec of due) {
        const bytes = utf8ToBytes(rec.wire);
        const preferWifi = this.wifiGroupFormed && Boolean(this.wifiOwnerToken) &&
          (bytes.length >= WIFI_DIRECT_PREFER_BYTES || this.blePeers.size === 0);
        const route: RouteChannel = preferWifi ? 'wifi-lan' : 'bluetooth';
        const ok = await this.transmitRaw(rec.envelopeId, bytes, preferWifi);
        // Never pass delivered=true here — wait strictly for verified signed ACK!
        this.dtn.markOutboxAttempt(
          rec.envelopeId,
          route,
          false,
          ok ? 'awaiting_e2ee_ack' : 'radio_send_failed'
        );
        if (ok) transmitted += 1;
      }
    } finally {
      this.flushing = false;
    }
    return transmitted;
  }

  private async transmitRaw(envelopeId: string, bytes: Uint8Array, preferWifi: boolean): Promise<boolean> {
    const adapter = this.getAdapter();
    if (!adapter) return false;
    const dataB64 = bytesToBase64(bytes);

    if (preferWifi && this.wifiOwnerToken) {
      try {
        const res = await adapter.sendWifiDirectFile({
          peerToken: this.wifiOwnerToken,
          transferId: `env-${envelopeId}`,
          dataB64,
        });
        if (res.sentLive) return true;
      } catch {
        // Fallback to BLE if Wi-Fi Direct fails
      }
    }

    if (this.blePeers.size > 0) {
      try {
        const msgId = Math.abs(this.hashCode(envelopeId)) || 1;
        const res = await adapter.sendBleEncrypted({
          peerToken: '*',
          msgId,
          dataB64,
        });
        return Boolean(res.sentLive);
      } catch {
        return false;
      }
    }

    return false;
  }

  private hashCode(input: string): number {
    let h = 2166136261;
    for (let i = 0; i < input.length; i += 1) {
      h ^= input.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    return h | 0;
  }
}
