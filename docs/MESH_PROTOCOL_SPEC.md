# Pasargad Offline Mesh Protocol & Native Android Specification (v2 Hardened)

This document defines the exact wire contract, security invariants, storage model, radio lifecycle, and TypeScript ↔ Kotlin bridge shared between:

- Web/App layer: `src/core/meshRouter.ts`, `src/core/meshStorage.ts`, `src/core/native.ts`, `src/components/MeshPanel.tsx`
- Android Native module: `android-native/src/main/java/ir/iran/mesh/*`

---

## 1. Packet Format & Size Limits

Every routed frame over BLE GATT or Wi-Fi Direct begins with a fixed **16-byte header** (byte-for-byte compatible between TypeScript `encodeMeshHeader` / `decodeMeshHeader` and Kotlin `IranMeshRouter.serialize` / `parseIncoming`):

| Offset | Size | Field | Description |
| :--- | :---: | :--- | :--- |
| `0..3` | 4 B | `destTag` | Rotating ephemeral 32-bit tag (`0xFFFFFFFF` = broadcast) |
| `4..7` | 4 B | `senderTag` | Rotating ephemeral 32-bit sender tag (never static device ID) |
| `8..11` | 4 B | `packetId` | CSPRNG unique 32-bit packet identifier |
| `12` | 1 B | `flags` | bits `0..2`: `hopLimit` (0..7); bit `3`: `wantAck`; bit `4`: `viaRelay`; bits `5..7`: `hopStart` (0..7) |
| `13` | 1 B | `channelHash` | 1-byte XOR hash of channel/namespace |
| `14` | 1 B | `nextHop` | Last byte of preferred next hop (`0` = flood) |
| `15` | 1 B | `relayNode` | Last byte of most recent ephemeral relaying node |

### Size Ceilings

- **BLE GATT chunk frame (`BleMeshEngine`):** `8 B` chunk header (`msgId:4B | seq:2B | total:2B`) + max `172 B` payload = **`180 B` MTU-safe chunk**.
- **BLE assembled packet ceiling:** `MAX_BLE_PACKET_BYTES = 16 KiB` (hard reassembly cap `MAX_ASSEMBLED_BYTES = 64 KiB`, `MAX_TOTAL_CHUNKS` enforced).
- **Routed packet ceiling (`IranMeshRouter` / `meshRouter.ts`):** `MAX_PACKET_BYTES = 64 KiB`.
- **Wi-Fi Direct socket frame (`WifiDirectMeshEngine`):**
  - `FRAME_MESSAGE (1)`: max `4 MiB`.
  - `FRAME_FILE_CHUNK (2)`: `64 KiB` chunks with per-chunk SHA-256 verification; max file size `500 MiB`.
- **Constant-bucket wire padding (`padMeshPayload`):** `[256, 512, 1024, 2048, 4096]` byte buckets (then multiples of `1024 B`) hiding plaintext length.

---

## 2. Encryption & Validation

- **End-to-End Encryption (E2EE):** Payloads carry sealed `GEREH1:` envelopes (X25519 + Double Ratchet + AEAD) or Ed25519-signed `RoutedMeshFrame` objects.
- **No plaintext fallback on native radio:** `MeshForegroundService.handleIncomingMeshPayload()` calls `IranMeshRouter.isEncryptedEnvelope()` and drops unframed, undersized (`< 32 B`), or unencrypted payloads instead of passing them upward to WebView.
- **Intermediary opacity:** Relay nodes verify header bounds, duplicate cache, loop trace, and (on JSON routed frames) Ed25519 signature over immutable core fields. Relays NEVER decrypt or inspect message contents.
- **At-rest local encryption (`MeshDatabase` v4):**
  - All identifying metadata (`missed_alerts.{chat_id,title,body}`, `dtn_bundles.manifest_json`, `outbox_queue.wire_cipher`, `delivery_receipts.{origin_tag,recipient_tag}`) is encrypted with **Android Keystore AES-256-GCM** (`KS1:` prefix).
  - `mailbox_tag`, `event_id_hash`, `packet_id_hash`, `dedup_key`, and `transfer_id` store **one-way SHA-256 truncated digests** — never raw MAC addresses, IPs, or device names.
  - `android:allowBackup="false"`, `android:fullBackupContent="false"`, and `res/xml/data_extraction_rules.xml` exclude all databases, prefs, and files from cloud backup and device transfer.

---

## 3. TTL & Hop Limit

- `MESH_DEFAULT_HOP_LIMIT = 4`, `MESH_MAX_HOP_LIMIT = 7` (3-bit protocol ceiling).
- Each forwarding node decrements `hopLimit` by 1, sets `viaRelay = true`, and replaces `relayNode` with its current ephemeral byte.
- When `hopLimit == 0` and packet is not addressed to the node (`destTag` ≠ local ephemeral ID/tag and ≠ broadcast), the packet is dropped (`HOP_LIMIT_EXHAUSTED`).
- `RoutedMeshFrame` includes `ttlExpiresAt`; expired frames are dropped (`TTL_EXPIRED`).
- Loop detection drops any frame whose `hopTrace` already contains the receiving node (`LOOP_DETECTED`).

---

## 4. Queue, Retry & Deduplication

- **Deduplication (`seen_packets`):**
  - Bounded cache (`maxSeen = 2048` in JS, `MAX_SEEN_ROWS = 4096` hashed rows in SQLite).
  - Keys are hashed via `SHA-256("seen:hop:<senderTag>:<packetId>")` with TTL pruning (`1h` default in SQLite, `10m` in RAM router).
- **Store-and-Forward Outbox (`outbox_queue`):**
  - Encrypted payloads queued when no live peer is connected.
  - **Exponential backoff:** `min(30 min, 5 s * 2^retryCount)` with sanitized short error codes only.
  - **Retention / Data Minimization:** Delivered items are deleted immediately; expired items and alerts/receipts/checkpoints older than 7 days are pruned on wake (`ACTION_SCREEN_ON`) and via `pruneExpired()`.
- **DTN Bundles (`dtn_bundles`):** Maximum lifetime `31 days` (`48 h` default); sealed manifest + opaque recipient tag.

---

## 5. Authenticated Delivery Acknowledgment (ACK)

- **Android Native v2 ACK (`IranMeshRouter.buildAckReceiptFrame` / `verifyAckReceiptPayload`):**
  - Canonical signed string: `pasargad-mesh-ack-v2|2|<packetId>|<originTag>|<recipientTag>|<medium>|<nonce>|<ackedAt>`.
  - Authenticated with **HMAC-SHA256** (`authTag`, 64 hex chars) and verified in **constant time** (`MessageDigest.isEqual`).
  - **Replay protection:** `ackedAt` must be within `±5 minutes` (`MAX_ACK_CLOCK_SKEW_MS`), and `ack:<packetId>:<nonce>` must be unseen in SQLite `seen_packets`.
  - Unsigned, stale, replayed, or forged ACKs are silently dropped and emit `INVALID_ACK`.
- **TypeScript E2EE ACK (`MeshDeliveryReceipt`):**
  - Ed25519-signed by the final recipient (`recipientPubKey` verified to match `recipientNodeId`), now including a random 12-byte `nonce` and `±5 minute` freshness window check (`options.seenAckNonces`, `options.maxSkewMs`).

---

## 6. Disconnect & Reconnect Behavior

- **BLE GATT:**
  - Tracks up to `6` simultaneous peers (`MAX_SIMULTANEOUS_PEERS`) keyed strictly by RAM-only opaque `peerToken`.
  - On disconnect: removes `activeGatts[token]`, closes GATT cleanly, emits `{ medium: "ble-gatt", peerToken, connected: false }`, and schedules exponential-backoff reconnect (`2s, 4s, 8s, 16s, 32s, 60s`, max 6 attempts). After exhaustion, forgets the token-to-address mapping.
  - Stale incomplete reassembly buffers (`> 90s`) are evicted automatically.
- **Wi-Fi Direct:**
  - Socket connect/read timeout `10 s` (`SOCKET_TIMEOUT_MS`).
  - On transfer interruption: confirmed byte offset is stored in `transfer_checkpoints` (hashed `transfer_id`) so transfers resume from `resumeOffset` with per-chunk SHA-256 verification.
- **Automatic Transport Failover (`chooseMedium`):**
  - Prefers Wi-Fi Direct for payloads `> 4 KiB` or when BLE is absent; BLE for small payloads (`≤ 16 KiB`); otherwise queues in encrypted SQLite outbox until a peer connects.

---

## 7. Screen-Off & Reboot Service Behavior

- **Screen Off (`ACTION_SCREEN_OFF`):** `BleMeshEngine` switches scanning and advertising to `LOW_POWER` duty cycle to preserve battery.
- **Screen On (`ACTION_SCREEN_ON`):**
  1. Rotates ephemeral routing ID (`router.rotateEphemeralId()`).
  2. Rotates advertised 4-byte BLE beacon (`bleEngine.rotateBeacon()`).
  3. Restores `BALANCED` BLE scan/advertise mode.
  4. Triggers Wi-Fi Direct peer discovery, `db.pruneExpired()`, and `flushPendingOutbox()`.
- **Periodic Beacon Rotation:** Even while running continuously, BLE beacon rotates every `15 minutes` (`BEACON_ROTATION_INTERVAL_MS`).
- **Device Reboot / Update (`MeshBootReceiver`):**
  - Triggered by `BOOT_COMPLETED` / `MY_PACKAGE_REPLACED` ONLY if `background_enabled == true`.
  - Launches `MeshForegroundService` with `START_STICKY` and a **fresh ephemeral session ID** (never loads a static `node_id` from SharedPreferences).
- **Foreground Service Types:** `connectedDevice|dataSync` with `android:stopWithTask="false"`.

---

## 8. Privacy & Security Audit Matrix (Applied)

| Issue in Legacy Module | Hardened Pasargad Implementation |
| :--- | :--- |
| Static device identifier | Rotating 15-min ephemeral IDs & BLE beacons (`KeystoreCryptoVault.generateEphemeralNodeIdHex`) |
| Broadcast / log MAC & device name | `setIncludeDeviceName(false)`; MAC/name/IP stay strictly in RAM; only opaque `peerToken` crosses bridge |
| Per-device RSSI logging | Removed from `BleMeshEngine`, `MeshNativePlugin`, `native.ts`, `MeshNodeEntry`, and reports |
| Static source/destination IDs | Rotating unlinkable epoch `senderTag` / `destTag` (`deriveUnlinkableTag` / `deriveEphemeralRoutingTag`) |
| Plaintext metadata in SQLite | `MeshDatabase` v4 seals alerts/manifests/receipts/outbox with Keystore AES-256-GCM and hashes tags |
| Unsigned plaintext JSON ACK | HMAC-SHA256 authenticated v2 ACK (Kotlin) & Ed25519 + nonce ACK (TS); unsigned ACKs dropped |
| Replay attacks | `seen_packets` hashed dedup + `±5 min` timestamp window + random nonce |
| Unencrypted relay / raw fallback | `MeshForegroundService` drops unencrypted raw fallbacks; relays forward opaque ciphertext only |

---

## 9. Unified TypeScript ↔ Kotlin Contract

Plugin name: `window.Capacitor.Plugins.IranMesh` (`IranMeshCapacitorPlugin.kt` ↔ `src/core/native.ts`).

Methods implemented 1:1 on both sides:
`getInfo`, `getProtocolInfo`, `rotateEphemeralId`, `checkNotificationPermission`, `requestNotificationPermission`, `showNotification`, `clearNotifications`, `getOfflineStatus`, `flushOutbox`, `startKeepAlive`, `stopKeepAlive`, `startMeshService`, `stopMeshService`, `sendBleEncrypted` (`peerToken`), `sendWifiDirectFile` (`peerToken`), `sealPrivateKey`, `unsealPrivateKey`, `requestBatteryExemption`, `moveToBackground`, `request`, `saveFile`, `downloadFile`, `openFile`.

Events emitted 1:1:
`meshPeer` (`{ medium, peerToken, connected }`), `meshPacket` (`{ medium, fromToken, dataB64 }`), `wifiDirectGroup` (`{ formed, isOwner, ownerToken }`), `transferProgress` (`{ id, received, total }`), `downloadProgress` (`{ id, percent }`), `meshError` (`{ medium, code, message }`).

---

## 10. Verification Note

- TypeScript build, lint, cryptographic unit tests (`runAllSecurityTests`), and the simulated 3-phone script (`npx tsx scripts/test-three-phone-mesh.ts`) verify the protocol logic and contract alignment.
- **Physical Android APK compilation and real 3-phone BLE / Wi-Fi Direct radio tests** require Android Studio (Gradle + Android SDK 35 + physical devices with Bluetooth/Wi-Fi P2P) and cannot execute inside a headless web container.
