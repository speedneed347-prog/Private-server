# PrivateLink Signaling Server

A minimal Node.js WebSocket signaling server for a direct WebRTC P2P Android app.

## What this server does

- Authenticates a device using proof of possession of its Ed25519 private key.
- Derives a 12-digit Contact ID from the public key.
- Keeps an in-memory online directory while devices are connected.
- Routes call invitations, accept/reject/cancel/hangup, SDP and ICE signaling messages.

## What this server does NOT do

- It does not relay audio or video.
- It does not relay chat or file data.
- It does not store messages or files.
- It does not use TURN, SFU, MCU or media relay.
- It does not persist user accounts.

WebRTC media and DataChannel traffic must be sent directly between peers. STUN may be configured by the Android client for address discovery. Do not configure TURN.

## Important account design

The 12-digit Contact ID is deterministically derived from the user's Ed25519 public key:

`ContactID = (unsigned_integer(SHA256(publicKeyDER)) mod 1,000,000,000,000)`, zero-padded to 12 digits.

The Android client MUST implement this exact derivation and sign the server challenge using the corresponding Ed25519 private key.

This avoids needing a persistent account database for basic identity ownership verification. A 12-digit namespace has a theoretical collision possibility. The server detects collisions between simultaneously online users only. For a large-scale production system, consider a longer public ID (for example 16–20 digits) or a persistent collision registry.

The private key / secret is never sent to this server.

## Local run

Requires Node.js 20 or newer.

```bash
npm install
npm start
```

HTTP health check:

```text
http://localhost:10000/health
```

WebSocket endpoint:

```text
ws://localhost:10000
```

On Render, use the secure `wss://` URL provided by Render.

## Deploy on Render using GitHub

1. Create a new GitHub repository, for example `privatelink-signaling`.
2. Upload the contents of this ZIP to the repository root.
3. Push/commit the files to GitHub.
4. Open Render and choose **New → Web Service**.
5. Connect the GitHub repository.
6. Set:
   - Runtime: Node
   - Build Command: `npm install`
   - Start Command: `npm start`
7. Deploy.
8. Open the Render service URL and check `/health`.
9. Your WebSocket URL will be `wss://YOUR-SERVICE.onrender.com`.

Do not add a TURN URL. Do not add media relay services.

## Optional environment variables

- `PORT`: Render supplies this automatically. Local default is 10000.
- `MAX_CONNECTIONS_PER_IP`: default 20.
- `ALLOWED_ORIGINS`: optional comma-separated origin allowlist. For native Android WebSocket clients, Origin may be absent. Leave unset unless you understand your client behavior.

## WebSocket protocol

All messages are JSON objects.

### 1. Authentication

Client sends:

```json
{
  "type": "auth_start",
  "userId": "847291635102",
  "publicKey": "BASE64_DER_SPKI_ED25519_PUBLIC_KEY"
}
```

Server replies:

```json
{
  "type": "auth_challenge",
  "challenge": "BASE64_32_RANDOM_BYTES"
}
```

Client signs the decoded challenge bytes using its Ed25519 private key, then sends:

```json
{
  "type": "auth_proof",
  "signature": "BASE64_ED25519_SIGNATURE"
}
```

Server replies:

```json
{
  "type": "auth_ok",
  "userId": "847291635102",
  "online": true
}
```

### 2. Presence lookup

```json
{ "type": "lookup", "userId": "592817364105" }
```

Response:

```json
{ "type": "lookup_result", "userId": "592817364105", "online": true }
```

### 3. Start a call

```json
{
  "type": "call_invite",
  "to": "592817364105",
  "callId": "random-unique-call-id-123",
  "mode": "video"
}
```

The callee receives:

```json
{
  "type": "incoming_call",
  "callId": "random-unique-call-id-123",
  "from": "847291635102",
  "mode": "video",
  "callerPublicKey": "BASE64_DER_SPKI_ED25519_PUBLIC_KEY"
}
```

Caller receives `call_ringing` or `call_unavailable`.

### 4. Accept / reject / cancel / hang up

```json
{
  "type": "call_accept",
  "to": "847291635102",
  "callId": "random-unique-call-id-123"
}
```

Replace `call_accept` with `call_reject`, `call_cancel`, or `hangup` as appropriate.

### 5. SDP and ICE

Offer:

```json
{
  "type": "sdp_offer",
  "to": "592817364105",
  "callId": "random-unique-call-id-123",
  "description": {
    "type": "offer",
    "sdp": "..."
  }
}
```

Answer uses `"type": "sdp_answer"` and description type `"answer"`.

ICE:

```json
{
  "type": "ice_candidate",
  "to": "592817364105",
  "callId": "random-unique-call-id-123",
  "candidate": {
    "candidate": "...",
    "sdpMid": "0",
    "sdpMLineIndex": 0
  }
}
```

The server forwards signaling messages only. It never handles media.

## Server limitations and production notes

- The online directory is in memory. A Render restart clears online state; users reconnect and authenticate.
- Offline push notifications are not implemented here. A WebSocket server cannot reliably wake an Android app that the OS has terminated.
- No TURN means some NAT/firewall combinations will fail to connect. The application must show a direct-connection failure rather than relay.
- This is a signaling component, not a complete account database or a complete Android app.
- Add TLS by using Render's HTTPS/WSS endpoint.
- Add monitoring, rate limits and operational review before public production use.
