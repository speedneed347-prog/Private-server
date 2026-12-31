# PrivateLink Render Signaling Server

A Render-ready Node.js WebSocket signaling service with persistent PostgreSQL storage.

## Important architecture notes

- Contact IDs and public keys are stored in PostgreSQL, not process memory.
- Online/presence state is intentionally in memory and is rebuilt when devices reconnect.
- Android devices must persist their own identity, private key, public key, contact list, accepted relationships, and pending UI state in Room.
- On every WebSocket reconnect, authenticate and request `sync_request`; apply the returned `sync_snapshot` transactionally to Room.
- The server cannot scan offline phones. Phones reconnect and push/authenticate their own state.
- Do not store private keys on this server.
- This starter uses a bearer session token for reconnect. For production, add a signed nonce challenge using the registered device public key before accepting authentication. Do not treat a Contact ID alone as proof of identity.

## Deploy to Render

1. Create a persistent PostgreSQL database with your PostgreSQL provider.
2. Create a new Render Web Service from this ZIP's Git repository, or upload/extract the project into a GitHub repository.
3. Runtime: Node. Build command: `npm install`. Start command: `npm start`.
4. Add environment variables:
   - `DATABASE_URL`: PostgreSQL connection string
   - `PGSSL=true` if your database provider requires TLS
   - `SERVER_SESSION_SECRET`: at least 32 random characters
   - `NODE_ENV=production`
5. Deploy. Check `https://YOUR-SERVICE.onrender.com/health`.
6. WebSocket endpoint: `wss://YOUR-SERVICE.onrender.com/ws`.

`render.yaml` is included as a Blueprint starter. It expects you to provide `DATABASE_URL`; it does not create a database automatically.

## WebSocket protocol (JSON)

Every message is one JSON object. The server replies with `{ "type": "...", ... }`.

### Register a new user
Client:
```json
{"type":"register","displayName":"Alice","publicKey":"BASE64_PUBLIC_KEY","keyAlgorithm":"Ed25519","deviceId":"stable-installation-id"}
```
Server:
```json
{"type":"registered","contactId":"123456789012","token":"...","serverTime":1730000000000}
```
Save the token securely (Android Keystore-backed encrypted storage). Never save a private key in the token.

### Reconnect/authenticate
Client:
```json
{"type":"authenticate","token":"TOKEN_FROM_REGISTER","deviceId":"stable-installation-id"}
```
Server replies `authenticated`, then `sync_snapshot`.

### Lookup
```json
{"type":"lookup_contact","contactId":"123456789012"}
```

### Contact request / acceptance
```json
{"type":"contact_request","toContactId":"123456789012"}
{"type":"contact_response","fromContactId":"123456789012","action":"accept"}
```
`action` can be `accept`, `reject`, or `block`.

### Communication permission request
```json
{"type":"communication_request","toContactId":"123456789012","kind":"audio"}
```
`kind`: `chat`, `audio`, `video`, `media`. The two-minute expiry applies only while pending; an accepted request remains valid until the client sends `hangup` or the app's session policy closes it.

Receiver:
```json
{"type":"communication_response","requestId":"SERVER_UUID","action":"accept"}
```
`action`: `accept` or `reject`.

### WebRTC signaling (only after accepted request)
```json
{"type":"signal","toContactId":"123456789012","requestId":"SERVER_UUID","signalType":"offer","payload":{"sdp":"..."}}
```
`signalType`: `offer`, `answer`, `ice`, `hangup`. ICE payload shape is defined by the Android WebRTC client.

### Keepalive and synchronization
```json
{"type":"heartbeat"}
{"type":"sync_request"}
```
The server sends `sync_snapshot` after successful authentication and on explicit sync request.

### Presence and incoming events
- `presence`
- `incoming_contact_request`
- `contact_response_result`
- `incoming_communication_request`
- `communication_response_result`
- `signal`
- `error`

## Client implementation requirements

1. Generate key pairs on device. Private key never leaves device.
2. Persist Room entities before/while sending requests; use WorkManager to retry sync after network returns.
3. Authenticate on every reconnect; exponential backoff with jitter.
4. Do not assume an online indicator means a peer-to-peer connection exists.
5. A public-key exchange is not itself a WebRTC connection. Use SDP offer/answer and ICE candidate exchange after the receiver accepts.
6. This service is signaling only. Media/data should use WebRTC. Direct P2P may fail behind some NATs; without a TURN relay, some networks will not connect.
7. Verify the peer's public key/fingerprint out-of-band or through a trusted identity flow to prevent key substitution.

## Security and production limitations

This is an integration starter, not a fully audited production identity service. The reconnect token currently authenticates possession of the token; the TODO in `handleMessage` describes the required signed challenge hardening. Registration currently creates a new Contact ID; account recovery / multi-device linking should be designed with signed device authorization rather than allowing a client to claim an ID. Add rate limiting, request quotas, abuse controls, structured logging without secrets, database backups, and automated tests before public release.
