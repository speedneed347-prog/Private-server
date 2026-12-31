import http from "node:http";
import crypto from "node:crypto";
import { WebSocketServer, WebSocket } from "ws";

const PORT = Number(process.env.PORT || 10000);
const HOST = "0.0.0.0";
const MAX_PAYLOAD = 64 * 1024;
const AUTH_TIMEOUT_MS = 10_000;
const HEARTBEAT_MS = 25_000;
const MAX_CONNECTIONS_PER_IP = Number(process.env.MAX_CONNECTIONS_PER_IP || 20);
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || "")
  .split(",").map(x => x.trim()).filter(Boolean);

// Online-only directory. No accounts, messages, media, or files are persisted.
const online = new Map();          // userId -> WebSocket
const pendingChallenges = new WeakMap();
const ipConnections = new Map();
const activeCalls = new Map();     // callId -> { a, b, createdAt }

function json(res, status, body) {
  res.writeHead(status, { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" });
  res.end(JSON.stringify(body));
}

function getIp(req) {
  const forwarded = req.headers["x-forwarded-for"];
  if (typeof forwarded === "string" && forwarded.length) return forwarded.split(",")[0].trim();
  return req.socket.remoteAddress || "unknown";
}

function deriveUserId(publicKeyDerBase64) {
  const der = Buffer.from(publicKeyDerBase64, "base64");
  if (!der.length || der.length > 256) throw new Error("Invalid public key");
  const digest = crypto.createHash("sha256").update(der).digest();
  const value = BigInt("0x" + digest.toString("hex")) % 1_000_000_000_000n;
  return value.toString().padStart(12, "0");
}

function safeSend(ws, obj) {
  if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(obj));
}

function isObject(x) {
  return x !== null && typeof x === "object" && !Array.isArray(x);
}

function validId(id) {
  return typeof id === "string" && /^\d{12}$/.test(id);
}

function fail(ws, code, message) {
  safeSend(ws, { type: "error", code, message });
}

function verifySignature(publicKeyDerBase64, challengeBase64, signatureBase64) {
  try {
    const publicKey = crypto.createPublicKey({
      key: Buffer.from(publicKeyDerBase64, "base64"),
      format: "der",
      type: "spki"
    });
    return crypto.verify(
      null,
      Buffer.from(challengeBase64, "base64"),
      publicKey,
      Buffer.from(signatureBase64, "base64")
    );
  } catch {
    return false;
  }
}

function removeSocket(ws) {
  if (ws.userId && online.get(ws.userId) === ws) online.delete(ws.userId);
  for (const [callId, call] of activeCalls.entries()) {
    if (call.a === ws.userId || call.b === ws.userId) {
      const otherId = call.a === ws.userId ? call.b : call.a;
      const other = online.get(otherId);
      if (other) safeSend(other, { type: "peer_disconnected", callId, peerId: ws.userId });
      activeCalls.delete(callId);
    }
  }
  const ip = ws.clientIp;
  if (ip) {
    const n = (ipConnections.get(ip) || 1) - 1;
    if (n <= 0) ipConnections.delete(ip);
    else ipConnections.set(ip, n);
  }
}

function checkCallParticipant(ws, callId, to) {
  const call = activeCalls.get(callId);
  if (!call) return false;
  return (call.a === ws.userId && call.b === to) || (call.b === ws.userId && call.a === to);
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
  if (req.method === "GET" && url.pathname === "/") {
    return json(res, 200, {
      service: "PrivateLink Signaling Server",
      status: "ok",
      purpose: "WebRTC signaling only",
      mediaRelay: false,
      chatRelay: false,
      fileRelay: false
    });
  }
  if (req.method === "GET" && url.pathname === "/health") {
    return json(res, 200, { status: "healthy", online: online.size, activeCalls: activeCalls.size });
  }
  return json(res, 404, { error: "not_found" });
});

const wss = new WebSocketServer({
  noServer: true,
  maxPayload: MAX_PAYLOAD,
  perMessageDeflate: false
});

server.on("upgrade", (req, socket, head) => {
  const origin = req.headers.origin;
  if (ALLOWED_ORIGINS.length && origin && !ALLOWED_ORIGINS.includes(origin)) {
    socket.write("HTTP/1.1 403 Forbidden\r\n\r\n");
    socket.destroy();
    return;
  }

  const ip = getIp(req);
  const count = ipConnections.get(ip) || 0;
  if (count >= MAX_CONNECTIONS_PER_IP) {
    socket.write("HTTP/1.1 429 Too Many Requests\r\n\r\n");
    socket.destroy();
    return;
  }

  ipConnections.set(ip, count + 1);
  wss.handleUpgrade(req, socket, head, ws => {
    ws.clientIp = ip;
    wss.emit("connection", ws, req);
  });
});

wss.on("connection", ws => {
  ws.isAlive = true;
  ws.authenticated = false;

  const authTimer = setTimeout(() => {
    if (!ws.authenticated) {
      fail(ws, "AUTH_TIMEOUT", "Authentication was not completed in time.");
      ws.close(4001, "authentication timeout");
    }
  }, AUTH_TIMEOUT_MS);

  ws.on("pong", () => { ws.isAlive = true; });

  ws.on("message", raw => {
    let msg;
    try {
      msg = JSON.parse(raw.toString("utf8"));
    } catch {
      fail(ws, "BAD_JSON", "Message must be valid JSON.");
      return;
    }
    if (!isObject(msg) || typeof msg.type !== "string") {
      fail(ws, "BAD_MESSAGE", "Invalid message structure.");
      return;
    }

    // Public-key challenge authentication.
    if (!ws.authenticated) {
      if (msg.type === "auth_start") {
        if (typeof msg.publicKey !== "string") {
          fail(ws, "BAD_PUBLIC_KEY", "A base64 DER SPKI public key is required.");
          return;
        }
        let expectedId;
        try { expectedId = deriveUserId(msg.publicKey); }
        catch {
          fail(ws, "BAD_PUBLIC_KEY", "Public key is invalid.");
          return;
        }
        if (msg.userId !== expectedId) {
          fail(ws, "ID_KEY_MISMATCH", "Contact ID does not match the public key.");
          return;
        }
        const challenge = crypto.randomBytes(32).toString("base64");
        pendingChallenges.set(ws, { challenge, publicKey: msg.publicKey, userId: expectedId });
        safeSend(ws, { type: "auth_challenge", challenge });
        return;
      }

      if (msg.type === "auth_proof") {
        const pending = pendingChallenges.get(ws);
        if (!pending || typeof msg.signature !== "string") {
          fail(ws, "AUTH_REQUIRED", "Start authentication first.");
          return;
        }
        const ok = verifySignature(pending.publicKey, pending.challenge, msg.signature);
        if (!ok) {
          fail(ws, "AUTH_FAILED", "Identity signature verification failed.");
          ws.close(4003, "authentication failed");
          return;
        }
        const previous = online.get(pending.userId);
        if (previous && previous !== ws) {
          safeSend(previous, { type: "session_replaced", message: "This account connected from another session." });
          previous.close(4002, "session replaced");
        }
        ws.userId = pending.userId;
        ws.publicKey = pending.publicKey;
        ws.authenticated = true;
        online.set(ws.userId, ws);
        clearTimeout(authTimer);
        safeSend(ws, { type: "auth_ok", userId: ws.userId, online: true });
        return;
      }

      fail(ws, "AUTH_REQUIRED", "Authenticate before sending other messages.");
      return;
    }

    // Presence lookup only. No persistent directory is maintained.
    if (msg.type === "lookup") {
      if (!validId(msg.userId)) return fail(ws, "BAD_ID", "A 12-digit Contact ID is required.");
      safeSend(ws, { type: "lookup_result", userId: msg.userId, online: online.has(msg.userId) });
      return;
    }

    if (msg.type === "call_invite") {
      if (!validId(msg.to) || msg.to === ws.userId) return fail(ws, "BAD_RECIPIENT", "Invalid recipient.");
      const peer = online.get(msg.to);
      if (!peer) {
        safeSend(ws, { type: "call_unavailable", to: msg.to, reason: "offline" });
        return;
      }
      if (typeof msg.callId !== "string" || !/^[a-zA-Z0-9_-]{8,80}$/.test(msg.callId)) {
        return fail(ws, "BAD_CALL_ID", "Invalid call ID.");
      }
      if (activeCalls.has(msg.callId)) return fail(ws, "CALL_EXISTS", "Call ID already exists.");
      activeCalls.set(msg.callId, { a: ws.userId, b: msg.to, createdAt: Date.now() });
      safeSend(peer, {
        type: "incoming_call",
        callId: msg.callId,
        from: ws.userId,
        mode: msg.mode === "audio" ? "audio" : "video",
        callerPublicKey: ws.publicKey
      });
      safeSend(ws, { type: "call_ringing", callId: msg.callId, to: msg.to });
      return;
    }

    if (msg.type === "call_accept" || msg.type === "call_reject" || msg.type === "call_cancel" || msg.type === "hangup") {
      if (!validId(msg.to) || typeof msg.callId !== "string" || !checkCallParticipant(ws, msg.callId, msg.to)) {
        return fail(ws, "CALL_NOT_FOUND", "Call does not exist or participant mismatch.");
      }
      const peer = online.get(msg.to);
      if (peer) safeSend(peer, { ...msg, from: ws.userId });
      if (msg.type !== "call_accept") activeCalls.delete(msg.callId);
      return;
    }

    if (msg.type === "sdp_offer" || msg.type === "sdp_answer" || msg.type === "ice_candidate") {
      if (!validId(msg.to) || typeof msg.callId !== "string" || !checkCallParticipant(ws, msg.callId, msg.to)) {
        return fail(ws, "CALL_NOT_FOUND", "Call does not exist or participant mismatch.");
      }
      const peer = online.get(msg.to);
      if (!peer) {
        activeCalls.delete(msg.callId);
        return fail(ws, "PEER_OFFLINE", "Peer disconnected during negotiation.");
      }
      // Forward only signaling payloads. Never forward media or DataChannel content.
      if (msg.type === "sdp_offer" || msg.type === "sdp_answer") {
        if (!isObject(msg.description) || !["offer", "answer"].includes(msg.description.type) || typeof msg.description.sdp !== "string") {
          return fail(ws, "BAD_SDP", "Invalid SDP description.");
        }
        if (msg.description.sdp.length > 48 * 1024) return fail(ws, "SDP_TOO_LARGE", "SDP is too large.");
      }
      if (msg.type === "ice_candidate" && msg.candidate !== null && !isObject(msg.candidate)) {
        return fail(ws, "BAD_ICE", "Invalid ICE candidate.");
      }
      safeSend(peer, { ...msg, from: ws.userId });
      return;
    }

    if (msg.type === "presence") {
      safeSend(ws, { type: "presence", userId: ws.userId, online: true });
      return;
    }

    fail(ws, "UNKNOWN_TYPE", "Unsupported signaling message type.");
  });

  ws.on("close", () => {
    clearTimeout(authTimer);
    removeSocket(ws);
  });
  ws.on("error", () => {
    clearTimeout(authTimer);
    removeSocket(ws);
  });
});

const heartbeat = setInterval(() => {
  for (const ws of wss.clients) {
    if (ws.isAlive === false) {
      ws.terminate();
      continue;
    }
    ws.isAlive = false;
    if (ws.readyState === WebSocket.OPEN) ws.ping();
  }
}, HEARTBEAT_MS);

server.listen(PORT, HOST, () => {
  console.log(`PrivateLink signaling server listening on ${HOST}:${PORT}`);
});

function shutdown() {
  clearInterval(heartbeat);
  for (const ws of wss.clients) ws.close(1001, "server shutting down");
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(1), 8_000).unref();
}
process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);
