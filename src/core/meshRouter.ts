/**
 * Meshtastic-inspired Flooding Mesh Routing Header, Duplicate Suppression,
 * NodeDB, and Multi-Hop Traceroute Engine.
 * Reference: Meshtastic MeshPacket 16-byte cleartext header specification.
 *
 * Header layout (16 bytes):
 *   [0..3]  destinationId (uint32, 0xFFFFFFFF = broadcast)
 *   [4..7]  senderId      (uint32 short node address)
 *   [8..11] packetId      (uint32 unique packet identifier)
 *   [12]    flags: bits 0..2 = hopLimit (0..7), bit 3 = wantAck,
 *                  bit 4 = viaRelay, bits 5..7 = hopStart (0..7)
 *   [13]    channelHash   (1-byte XOR hash of channel name/key)
 *   [14]    nextHop       (last byte of preferred next-hop node ID, 0 = flood)
 *   [15]    relayNode     (last byte of most recent relaying node ID)
 */
import { bytesToHex, concatBytes, randomBytes, utf8ToBytes } from './encoding';

export const MESH_HEADER_BYTES = 16;
export const MESH_BROADCAST_ADDR = 0xffffffff;
export const MESH_MAX_HOP_LIMIT = 7; // 3-bit protocol ceiling matching Meshtastic
export const MESH_DEFAULT_HOP_LIMIT = 3;

export type MeshMedium = 'webrtc-btp' | 'ws-relay' | 'nostr' | 'mqtt' | 'broadcast';

export interface MeshPacketHeader {
  destinationId: number;
  senderId: number;
  packetId: number;
  hopLimit: number; // 0..7
  hopStart: number; // 0..7
  wantAck: boolean;
  viaRelay: boolean;
  channelHash: number; // 0..255
  nextHop: number; // 0..255
  relayNode: number; // 0..255
}

export interface MeshNodeEntry {
  nodeId: string; // 8 hex chars
  shortAddr: number;
  displayName?: string;
  medium: MeshMedium;
  lastHopDistance: number;
  lastSeenAt: number;
  packetsSeen: number;
  lastRttMs?: number;
}

export interface TracerouteHop {
  nodeId: string;
  medium: MeshMedium;
  ts: number;
  rttMs?: number;
}

export interface TracerouteResult {
  requestId: string;
  targetId: string;
  startedAt: number;
  completedAt?: number;
  forwardPath: TracerouteHop[];
  reversePath: TracerouteHop[];
}

export function nodeIdToUint32(idHex: string): number {
  const clean = idHex.replace(/[^a-f0-9]/gi, '').padEnd(8, '0').slice(0, 8);
  return parseInt(clean, 16) >>> 0;
}

export function uint32ToNodeId(addr: number): string {
  return (addr >>> 0).toString(16).padStart(8, '0');
}

/** 1-byte XOR channel hash matching Meshtastic channelHash convention. */
export function computeChannelHash(channelName: string, keyBytes?: Uint8Array): number {
  const name = utf8ToBytes(channelName);
  let hash = 0;
  for (const b of name) hash ^= b;
  if (keyBytes) {
    for (const b of keyBytes) hash ^= b;
  }
  return hash & 0xff;
}

export function encodeMeshHeader(h: MeshPacketHeader): Uint8Array {
  const out = new Uint8Array(MESH_HEADER_BYTES);
  const view = new DataView(out.buffer);
  view.setUint32(0, h.destinationId >>> 0, false);
  view.setUint32(4, h.senderId >>> 0, false);
  view.setUint32(8, h.packetId >>> 0, false);

  const hopLimit = Math.max(0, Math.min(MESH_MAX_HOP_LIMIT, h.hopLimit));
  const hopStart = Math.max(0, Math.min(MESH_MAX_HOP_LIMIT, h.hopStart));
  const flags =
    (hopLimit & 0x07) |
    (h.wantAck ? 0x08 : 0) |
    (h.viaRelay ? 0x10 : 0) |
    ((hopStart & 0x07) << 5);

  out[12] = flags;
  out[13] = h.channelHash & 0xff;
  out[14] = h.nextHop & 0xff;
  out[15] = h.relayNode & 0xff;
  return out;
}

export function decodeMeshHeader(bytes: Uint8Array): MeshPacketHeader | null {
  if (bytes.length < MESH_HEADER_BYTES) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const flags = bytes[12];
  return {
    destinationId: view.getUint32(0, false),
    senderId: view.getUint32(4, false),
    packetId: view.getUint32(8, false),
    hopLimit: flags & 0x07,
    wantAck: (flags & 0x08) !== 0,
    viaRelay: (flags & 0x10) !== 0,
    hopStart: (flags >>> 5) & 0x07,
    channelHash: bytes[13],
    nextHop: bytes[14],
    relayNode: bytes[15],
  };
}

export function createPacketId(): number {
  const b = randomBytes(4);
  return new DataView(b.buffer).getUint32(0, false);
}

export function packMeshPacket(header: MeshPacketHeader, payload: Uint8Array): Uint8Array {
  return concatBytes(encodeMeshHeader(header), payload);
}

export function unpackMeshPacket(frame: Uint8Array): { header: MeshPacketHeader; payload: Uint8Array } | null {
  const header = decodeMeshHeader(frame);
  if (!header) return null;
  return { header, payload: frame.subarray(MESH_HEADER_BYTES) };
}

export interface RouteDecision {
  action: 'drop_duplicate' | 'deliver_only' | 'deliver_and_forward' | 'forward_only';
  updatedHeader?: MeshPacketHeader;
  hopsTaken: number;
}

/**
 * Meshtastic-style Flooding Router with bounded duplicate suppression cache,
 * NodeDB tracking, and multi-hop traceroute records.
 */
export class MeshFloodRouter {
  readonly myAddr: number;
  readonly myNodeId: string;
  private seen = new Map<string, number>(); // "sender:packetId" -> expiresAt
  private nodes = new Map<string, MeshNodeEntry>();
  private traces = new Map<string, TracerouteResult>();
  private maxSeen: number;
  private seenTtlMs: number;

  forwardedCount = 0;
  duplicatesSuppressed = 0;
  deliveredCount = 0;

  constructor(myNodeIdHex: string, options?: { maxSeen?: number; seenTtlMs?: number }) {
    this.myAddr = nodeIdToUint32(myNodeIdHex);
    this.myNodeId = uint32ToNodeId(this.myAddr);
    this.maxSeen = options?.maxSeen ?? 2048;
    this.seenTtlMs = options?.seenTtlMs ?? 10 * 60 * 1000;
  }

  private dedupKey(senderId: number, packetId: number): string {
    return `${uint32ToNodeId(senderId)}:${packetId >>> 0}`;
  }

  private pruneSeen(now: number) {
    for (const [k, exp] of this.seen) {
      if (exp <= now) this.seen.delete(k);
    }
    while (this.seen.size > this.maxSeen) {
      const oldest = this.seen.keys().next().value;
      if (!oldest) break;
      this.seen.delete(oldest);
    }
  }

  /** Creates a new outgoing packet header originating from this node. */
  createHeader(params?: {
    destinationId?: number;
    hopLimit?: number;
    wantAck?: boolean;
    channelHash?: number;
  }): MeshPacketHeader {
    const hop = Math.max(0, Math.min(MESH_MAX_HOP_LIMIT, params?.hopLimit ?? MESH_DEFAULT_HOP_LIMIT));
    const packetId = createPacketId();
    // Pre-mark our own packet so echoes returning via flood are suppressed
    this.seen.set(this.dedupKey(this.myAddr, packetId), Date.now() + this.seenTtlMs);
    return {
      destinationId: params?.destinationId ?? MESH_BROADCAST_ADDR,
      senderId: this.myAddr,
      packetId,
      hopLimit: hop,
      hopStart: hop,
      wantAck: Boolean(params?.wantAck),
      viaRelay: false,
      channelHash: params?.channelHash ?? computeChannelHash('pasargad-mesh'),
      nextHop: 0,
      relayNode: this.myAddr & 0xff,
    };
  }

  /** Evaluates an incoming packet header and returns whether to deliver/forward/drop. */
  processIncoming(
    header: MeshPacketHeader,
    medium: MeshMedium,
    senderDisplayName?: string,
    now = Date.now()
  ): RouteDecision {
    this.pruneSeen(now);
    const key = this.dedupKey(header.senderId, header.packetId);
    if (this.seen.has(key)) {
      this.duplicatesSuppressed += 1;
      return { action: 'drop_duplicate', hopsTaken: Math.max(0, header.hopStart - header.hopLimit) };
    }
    this.seen.set(key, now + this.seenTtlMs);

    const hopsTaken = Math.max(0, header.hopStart - header.hopLimit);
    const senderHex = uint32ToNodeId(header.senderId);
    if (header.senderId !== this.myAddr) {
      const existing = this.nodes.get(senderHex);
      this.nodes.set(senderHex, {
        nodeId: senderHex,
        shortAddr: header.senderId,
        displayName: senderDisplayName || existing?.displayName,
        medium,
        lastHopDistance: hopsTaken,
        lastSeenAt: now,
        packetsSeen: (existing?.packetsSeen || 0) + 1,
        lastRttMs: existing?.lastRttMs,
      });
    }

    const isForMe = header.destinationId === this.myAddr || header.destinationId === MESH_BROADCAST_ADDR;
    const canForward = header.hopLimit > 0 && header.destinationId !== this.myAddr;

    if (isForMe) this.deliveredCount += 1;

    if (canForward) {
      this.forwardedCount += 1;
      const updatedHeader: MeshPacketHeader = {
        ...header,
        hopLimit: header.hopLimit - 1,
        viaRelay: true,
        relayNode: this.myAddr & 0xff,
      };
      return {
        action: isForMe ? 'deliver_and_forward' : 'forward_only',
        updatedHeader,
        hopsTaken,
      };
    }

    return {
      action: isForMe ? 'deliver_only' : 'drop_duplicate',
      hopsTaken,
    };
  }

  recordTracerouteStart(targetId: string): TracerouteResult {
    const requestId = bytesToHex(randomBytes(6));
    const entry: TracerouteResult = {
      requestId,
      targetId,
      startedAt: Date.now(),
      forwardPath: [{ nodeId: this.myNodeId, medium: 'broadcast', ts: Date.now() }],
      reversePath: [],
    };
    this.traces.set(requestId, entry);
    return entry;
  }

  recordTracerouteReply(params: {
    requestId: string;
    fromNodeId: string;
    medium: MeshMedium;
    forwardPath: TracerouteHop[];
    reversePath: TracerouteHop[];
  }): TracerouteResult | null {
    const existing = this.traces.get(params.requestId);
    const now = Date.now();
    const rttMs = existing ? Math.max(1, now - existing.startedAt) : undefined;
    const result: TracerouteResult = {
      requestId: params.requestId,
      targetId: params.fromNodeId,
      startedAt: existing?.startedAt ?? now,
      completedAt: now,
      forwardPath: params.forwardPath,
      reversePath: [
        ...params.reversePath,
        { nodeId: this.myNodeId, medium: params.medium, ts: now, rttMs },
      ],
    };
    this.traces.set(params.requestId, result);
    const node = this.nodes.get(params.fromNodeId);
    if (node && rttMs !== undefined) {
      node.lastRttMs = rttMs;
    }
    return result;
  }

  getNodes(): MeshNodeEntry[] {
    return [...this.nodes.values()].sort((a, b) => b.lastSeenAt - a.lastSeenAt);
  }

  getTraces(): TracerouteResult[] {
    return [...this.traces.values()].sort((a, b) => (b.completedAt || b.startedAt) - (a.completedAt || a.startedAt)).slice(0, 12);
  }

  getStats() {
    return {
      myNodeId: this.myNodeId,
      knownNodes: this.nodes.size,
      seenCacheSize: this.seen.size,
      forwardedCount: this.forwardedCount,
      duplicatesSuppressed: this.duplicatesSuppressed,
      deliveredCount: this.deliveredCount,
    };
  }
}
