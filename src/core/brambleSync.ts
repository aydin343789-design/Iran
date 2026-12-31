/**
 * Briar-inspired Bramble Sync Protocol (BSP) Anti-Entropy Reconciliation Engine.
 * Reference: Briar Project — Bramble Sync Protocol (protocols/BSP.md).
 *
 * Exchanges compact SHA-256 record-ID inventories between two peers over any
 * transport (BTP stream, BLE GATT, Wi-Fi Direct, WS relay) so each peer only
 * transmits missing encrypted records and never wastes bandwidth on duplicates.
 *
 * Message flow:
 *   1. Peer A sends BSP_OFFER (groupId, recordIds[])
 *   2. Peer B replies BSP_REQUEST (only missing recordIds[])
 *   3. Peer A sends BSP_RECORDS (requested opaque encrypted payloads)
 *   4. Peer B verifies SHA-256 digest of each payload, stores valid ones,
 *      and replies BSP_ACK (acceptedIds[]) so Peer A stops re-offering them.
 */
import { sha256 } from '@noble/hashes/sha2.js';
import { base64UrlToBytes, bytesToBase64Url, bytesToHex, concatBytes, utf8ToBytes } from './encoding';

export const BSP_VERSION = 1;
export const BSP_MAX_BATCH = 64;
export const BSP_MAX_RECORD_BYTES = 128 * 1024;

export interface BspRecord {
  id: string; // SHA-256 hex digest of groupId + "\0" + payload bytes (first 32 hex chars = 128-bit ID)
  groupId: string;
  createdAt: number;
  payloadB64: string; // opaque encrypted bytes
}

export interface BspOfferMessage {
  v: 1;
  op: 'bsp_offer';
  groupId: string;
  ids: string[];
}

export interface BspRequestMessage {
  v: 1;
  op: 'bsp_request';
  groupId: string;
  ids: string[];
}

export interface BspRecordsMessage {
  v: 1;
  op: 'bsp_records';
  groupId: string;
  records: BspRecord[];
}

export interface BspAckMessage {
  v: 1;
  op: 'bsp_ack';
  groupId: string;
  ids: string[];
}

export type BspWireMessage =
  | BspOfferMessage
  | BspRequestMessage
  | BspRecordsMessage
  | BspAckMessage;

export interface BspSyncStats {
  storedRecords: number;
  acceptedFromPeers: number;
  rejectedCorrupt: number;
  skippedAlreadyHave: number;
  skippedAlreadyAcked: number;
}

/** Deterministic 128-bit content-addressed record ID bound to its sync group. */
export function computeBspRecordId(groupId: string, payloadBytes: Uint8Array): string {
  const prefix = utf8ToBytes(`${groupId}\0`);
  return bytesToHex(sha256(concatBytes(prefix, payloadBytes)), 16);
}

export function createBspRecord(
  groupId: string,
  payloadBytes: Uint8Array,
  createdAt = Date.now()
): BspRecord {
  if (payloadBytes.length > BSP_MAX_RECORD_BYTES) {
    throw new Error(`BSP record exceeds ${BSP_MAX_RECORD_BYTES} bytes`);
  }
  return {
    id: computeBspRecordId(groupId, payloadBytes),
    groupId,
    createdAt,
    payloadB64: bytesToBase64Url(payloadBytes),
  };
}

export function verifyBspRecord(record: BspRecord): boolean {
  if (!record || !record.id || !record.groupId || typeof record.payloadB64 !== 'string') {
    return false;
  }
  try {
    const bytes = base64UrlToBytes(record.payloadB64);
    if (bytes.length > BSP_MAX_RECORD_BYTES) return false;
    return computeBspRecordId(record.groupId, bytes) === record.id;
  } catch {
    return false;
  }
}

/**
 * Stateful per-node Bramble Sync engine tracking local records and per-peer ACK sets.
 */
export class BrambleSyncEngine {
  private records = new Map<string, BspRecord>();
  private peerAcked = new Map<string, Set<string>>(); // peerId -> Set<recordId>
  private maxRecords: number;

  private acceptedFromPeers = 0;
  private rejectedCorrupt = 0;
  private skippedAlreadyHave = 0;
  private skippedAlreadyAcked = 0;

  constructor(maxRecords = 1024) {
    this.maxRecords = maxRecords;
  }

  private getAckSet(peerId: string): Set<string> {
    let set = this.peerAcked.get(peerId);
    if (!set) {
      set = new Set<string>();
      this.peerAcked.set(peerId, set);
    }
    return set;
  }

  addLocalRecord(groupId: string, payloadBytes: Uint8Array, createdAt = Date.now()): BspRecord {
    const rec = createBspRecord(groupId, payloadBytes, createdAt);
    this.storeVerified(rec);
    return rec;
  }

  private storeVerified(record: BspRecord): void {
    if (!this.records.has(record.id) && this.records.size >= this.maxRecords) {
      const oldest = this.records.keys().next().value;
      if (oldest) this.records.delete(oldest);
    }
    this.records.set(record.id, record);
  }

  hasRecord(recordId: string): boolean {
    return this.records.has(recordId);
  }

  getRecord(recordId: string): BspRecord | undefined {
    return this.records.get(recordId);
  }

  listGroupRecords(groupId: string): BspRecord[] {
    return [...this.records.values()]
      .filter((r) => r.groupId === groupId)
      .sort((a, b) => a.createdAt - b.createdAt);
  }

  /** Step 1: Build an OFFER listing IDs this peer holds that peerId hasn't ACKed yet. */
  buildOffer(peerId: string, groupId: string, limit = BSP_MAX_BATCH): BspOfferMessage {
    const acked = this.getAckSet(peerId);
    const ids: string[] = [];
    for (const rec of this.records.values()) {
      if (rec.groupId !== groupId) continue;
      if (acked.has(rec.id)) {
        this.skippedAlreadyAcked += 1;
        continue;
      }
      ids.push(rec.id);
      if (ids.length >= Math.min(limit, BSP_MAX_BATCH)) break;
    }
    return { v: BSP_VERSION, op: 'bsp_offer', groupId, ids };
  }

  /** Step 2: Process incoming OFFER and request ONLY missing record IDs. */
  handleOffer(offer: BspOfferMessage): BspRequestMessage | null {
    if (offer.v !== BSP_VERSION || offer.op !== 'bsp_offer' || !Array.isArray(offer.ids)) {
      return null;
    }
    const missing: string[] = [];
    for (const id of offer.ids.slice(0, BSP_MAX_BATCH)) {
      if (typeof id !== 'string' || !/^[a-f0-9]{32}$/.test(id)) continue;
      if (this.records.has(id)) {
        this.skippedAlreadyHave += 1;
        continue;
      }
      missing.push(id);
    }
    return { v: BSP_VERSION, op: 'bsp_request', groupId: offer.groupId, ids: missing };
  }

  /** Step 3: Respond to REQUEST with the matching encrypted records. */
  handleRequest(req: BspRequestMessage): BspRecordsMessage | null {
    if (req.v !== BSP_VERSION || req.op !== 'bsp_request' || !Array.isArray(req.ids)) {
      return null;
    }
    const records: BspRecord[] = [];
    for (const id of req.ids.slice(0, BSP_MAX_BATCH)) {
      const rec = this.records.get(id);
      if (rec && rec.groupId === req.groupId) {
        records.push(rec);
      }
    }
    return { v: BSP_VERSION, op: 'bsp_records', groupId: req.groupId, records };
  }

  /** Step 4: Verify SHA-256 digests of incoming records, store valid ones, emit ACK. */
  handleRecords(
    peerId: string,
    msg: BspRecordsMessage
  ): { ack: BspAckMessage; accepted: BspRecord[] } | null {
    if (msg.v !== BSP_VERSION || msg.op !== 'bsp_records' || !Array.isArray(msg.records)) {
      return null;
    }
    const acked = this.getAckSet(peerId);
    const ackIds: string[] = [];
    const accepted: BspRecord[] = [];

    for (const rec of msg.records.slice(0, BSP_MAX_BATCH)) {
      if (rec.groupId !== msg.groupId || !verifyBspRecord(rec)) {
        this.rejectedCorrupt += 1;
        continue;
      }
      if (!this.records.has(rec.id)) {
        this.storeVerified(rec);
        this.acceptedFromPeers += 1;
        accepted.push(rec);
      } else {
        this.skippedAlreadyHave += 1;
      }
      acked.add(rec.id);
      ackIds.push(rec.id);
    }

    return {
      ack: { v: BSP_VERSION, op: 'bsp_ack', groupId: msg.groupId, ids: ackIds },
      accepted,
    };
  }

  /** Step 5: Record peer ACKs so confirmed records are never re-offered. */
  handleAck(peerId: string, ack: BspAckMessage): number {
    if (ack.v !== BSP_VERSION || ack.op !== 'bsp_ack' || !Array.isArray(ack.ids)) return 0;
    const acked = this.getAckSet(peerId);
    let newlyMarked = 0;
    for (const id of ack.ids.slice(0, BSP_MAX_BATCH)) {
      if (typeof id !== 'string') continue;
      if (!acked.has(id)) {
        acked.add(id);
        newlyMarked += 1;
      }
    }
    return newlyMarked;
  }

  getStats(): BspSyncStats {
    return {
      storedRecords: this.records.size,
      acceptedFromPeers: this.acceptedFromPeers,
      rejectedCorrupt: this.rejectedCorrupt,
      skippedAlreadyHave: this.skippedAlreadyHave,
      skippedAlreadyAcked: this.skippedAlreadyAcked,
    };
  }
}
