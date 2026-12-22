# ClipRoom Mobile App Bridge Protocol (v3)

This document defines the wire contract implemented by **ClipRoom Desktop (v0.7.0+)** so a standalone native mobile app (Android / iOS / Flutter / React Native) can discover, join, reconnect, and stream files with a desktop host with zero cloud servers.

## 1. Discovery Channels

### A. QR Deep Link (`cliproom://`)
Scanning the **Mobile App QR** in a desktop room yields a URI:

```text
cliproom://join?v=2&host=<primaryIp>&port=8765&room=<roomId>&pin=<6charPin>[&alt=<secondaryIp>][&ssid=<softApSsid>&pass=<softApPass>]
```

- Try `host:port` first (LAN IP when available).
- If unreachable and `alt` is present (or `ssid`/`pass` are provided), join the Wi-Fi Direct Soft-AP `ssid` with `pass` and connect to `alt:port` (typically `192.168.137.1:8765` or `192.168.49.1:8765`).

### B. Same-Wi-Fi UDP Discovery (Port `8766`)
- Host broadcasts every `1.5s` to `255.255.255.255:8766` and its directed subnet broadcast (`ip | !mask`).
- Mobile client can also send active probe `CLIPROOM_SCAN` to UDP `8766` for an immediate unicast reply.
- Packet format (UTF-8 pipe-delimited):
  ```text
  CLIPROOM_ROOM|<roomId>|<nonce>|<lanIp>|<burstFlag:0|1>|<staticFlag:0|1>|<customSsid>
  ```

### C. BLE Manufacturer Beacon (16 Bytes)
- Company ID: `0x4352` (`"CR"`), 16-byte payload:
  - Bytes `0..2`: Magic `[0x43, 0x52]`
  - Byte `2`: Flags (`bit 0` = Wi-Fi burst active, `bit 1` = custom static Wi-Fi, `bit 2` = LAN IPv4 present)
  - Bytes `3..5`: `roomId` (2 bytes -> 4 uppercase hex chars)
  - Bytes `5..7`: `nonce` (2 bytes -> 4 uppercase hex chars)
  - Bytes `7..11`: Host LAN IPv4 octets (`[a, b, c, d]`, or `0.0.0.0` if none)
  - Bytes `11..16`: Reserved (`0x00`)

## 2. HTTP Probe (`GET /api/room-info`)

Before opening a WebSocket, the mobile app can probe `http://<host>:8765/api/room-info` (also aliased at `/api/health`):

```json
{
  "app": "ClipRoom",
  "version": "0.7.0",
  "protocolVersion": 3,
  "peerCount": 1,
  "maxPeers": 32,
  "latestSeq": 4,
  "wsPort": 8765,
  "udpDiscoveryPort": 8766,
  "requiresPin": true
}
```

## 3. WebSocket Session (`ws://<host>:8765`)

### Handshake & Reconnect Catch-Up (Protocol v3 Challenge-Response)
1. Immediately on WebSocket open, the hub sends `AUTH_CHALLENGE`:
```json
{
  "type": "AUTH_CHALLENGE",
  "nonce": "<64-char hex random nonce>",
  "protocolVersion": 3
}
```
2. Client replies with `AUTH_JOIN` containing `authProof = hex(SHA-256("cliproom:auth:v3:" + nonce + ":" + pin.toUpperCase()))` (plaintext `roomCode` is rejected):
```json
{
  "type": "AUTH_JOIN",
  "authProof": "<64-char lowercase hex SHA-256>",
  "displayName": "Pixel 9",
  "client": "mobile",
  "protocolVersion": 3,
  "sinceSeq": 0
}
```
3. On success, the hub replies with `AUTH_OK` including a per-room 16-byte random hex `roomSalt`:
```json
{
  "type": "AUTH_OK",
  "peerId": "3a9f10c2",
  "protocolVersion": 3,
  "roomSalt": "<32-char hex per-room salt>",
  "latestSeq": 4,
  "capabilities": {
    "resume": true,
    "multiFile": true,
    "challengeAuth": true,
    "encryptedFiles": true,
    "maxChunkBytes": 131072,
    "maxFileBytes": 68719476736
  }
}
```

- Pass your last seen `seq` in `sinceSeq` when reconnecting after a network drop to receive only missed `HISTORY` items.
- Reply to `{"type": "PING", "sentAtEpochMs": <ms>}` immediately with `{"type": "PONG", "sentAtEpochMs": <ms>}` to keep latency accurate.

### End-to-End Encryption (Text & File Chunks)
- Room key: `PBKDF2-SHA256("cliproom:e2ee:" + pin.toUpperCase(), salt="cliproom-salt-v3:" + roomSalt, iterations=100000, keyLen=256)` with AES-256-GCM (`iv` = 12 random bytes).
- Text messages use Base64 `iv` and `ct` (`enc: true`).

### Streaming Binary File Transfer
1. Send `FILE_OFFER` (`fileId` = 32 lowercase hex chars, `targetId`: `"ALL"` or peerId, `fileName`, `fileSize`, `wireSize`, `encrypted`: true/false, `sha256`: `""`). When `encrypted` is `true`, `wireSize = fileSize + numChunks * 28` (12-byte IV + 16-byte GCM tag per chunk).
2. Stream binary WebSocket frames: `[16 raw bytes of fileId][12B IV + AES-GCM ciphertext + 16B tag]` (or raw chunk when `encrypted` is `false` for browser guests).
3. Send `FILE_DONE` (`fileId`, `targetId`, `sha256` hex digest of plaintext).
4. Receiver decrypts, verifies plaintext SHA-256, and replies with `FILE_ACK` (`fileId`, `targetId`: senderId, `ok`: true/false).
