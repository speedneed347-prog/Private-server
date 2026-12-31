require("dotenv").config();
const express = require("express");
const helmet = require("helmet");
const cors = require("cors");
const http = require("http");
const { WebSocketServer, WebSocket } = require("ws");
const crypto = require("crypto");
const { pool, initDb } = require("./db");
const { randomContactId, randomToken, signToken, verifyToken } = require("./security");

if (!process.env.SERVER_SESSION_SECRET || process.env.SERVER_SESSION_SECRET.length < 32) {
  throw new Error("SERVER_SESSION_SECRET must contain at least 32 characters.");
}

const app = express();
app.use(helmet());
app.use(express.json({ limit: "256kb" }));
const origins = (process.env.CORS_ORIGINS || "").split(",").map(x => x.trim()).filter(Boolean);
app.use(cors({ origin: origins.length ? origins : true }));
app.get("/", (_req, res) => res.json({ service: "PrivateLink Signaling Server", status: "ok" }));
app.get("/health", async (_req, res) => {
  try {
    await pool.query("SELECT 1");
    res.json({ ok: true, database: "connected", time: new Date().toISOString() });
  } catch {
    res.status(503).json({ ok: false, database: "unavailable" });
  }
});

const server = http.createServer(app);
const wss = new WebSocketServer({ server, path: "/ws", maxPayload: 1024 * 1024 });
const online = new Map(); // contactId -> Set<WebSocket>; presence is intentionally ephemeral.
const sockets = new Map(); // ws -> authenticated session

function send(ws, type, data = {}) {
  if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ type, ...data }));
}
function sendTo(contactId, type, data = {}) {
  const set = online.get(contactId);
  if (!set) return 0;
  let count = 0;
  for (const ws of set) { send(ws, type, data); count++; }
  return count;
}
function addOnline(contactId, ws) {
  if (!online.has(contactId)) online.set(contactId, new Set());
  online.get(contactId).add(ws);
}
function removeSocket(ws) {
  const session = sockets.get(ws);
  if (!session) return;
  sockets.delete(ws);
  const set = online.get(session.contactId);
  if (set) {
    set.delete(ws);
    if (!set.size) online.delete(session.contactId);
    sendTo(session.contactId, "presence", { contactId: session.contactId, online: !!online.get(session.contactId)?.size });
  }
}
function requireSession(ws) {
  const s = sockets.get(ws);
  if (!s) throw new Error("AUTH_REQUIRED");
  return s;
}
function validString(v, max = 4096) {
  return typeof v === "string" && v.length > 0 && v.length <= max;
}
async function getUser(contactId) {
  const r = await pool.query("SELECT contact_id, display_name, public_key, key_algorithm FROM users WHERE contact_id=$1 AND disabled=FALSE", [contactId]);
  return r.rows[0] || null;
}
async function relationshipExists(a, b) {
  const r = await pool.query(
    "SELECT 1 FROM contacts WHERE owner_id=$1 AND contact_id=$2 AND status='accepted' UNION SELECT 1 FROM contacts WHERE owner_id=$2 AND contact_id=$1 AND status='accepted' LIMIT 1",
    [a, b]
  );
  return r.rowCount > 0;
}

async function register(message) {
  const { displayName, publicKey, keyAlgorithm = "Ed25519", deviceId } = message;
  if (!validString(displayName, 80) || !validString(publicKey, 8192) || !validString(deviceId, 128)) {
    throw new Error("INVALID_REGISTER_FIELDS");
  }
  // The server assigns the ID; the client cannot choose or claim an existing ID.
  for (let i = 0; i < 10; i++) {
    const id = randomContactId();
    try {
      await pool.query("INSERT INTO users(contact_id,display_name,public_key,key_algorithm) VALUES($1,$2,$3,$4)", [id, displayName.trim(), publicKey, keyAlgorithm]);
      await pool.query("INSERT INTO devices(device_id,contact_id,device_public_key,last_seen_at) VALUES($1,$2,$3,NOW()) ON CONFLICT(device_id) DO UPDATE SET contact_id=EXCLUDED.contact_id,device_public_key=EXCLUDED.device_public_key,last_seen_at=NOW()", [deviceId, id, publicKey]);
      return { contactId: id };
    } catch (e) {
      if (e.code === "23505") continue;
      throw e;
    }
  }
  throw new Error("CONTACT_ID_GENERATION_FAILED");
}

async function handleMessage(ws, m) {
  if (!m || typeof m.type !== "string") throw new Error("INVALID_MESSAGE");

  if (m.type === "register") {
    const result = await register(m);
    const token = signToken({ contactId: result.contactId, deviceId: m.deviceId, exp: Date.now() + 30 * 24 * 60 * 60 * 1000 });
    sockets.set(ws, { ...result, deviceId: m.deviceId });
    addOnline(result.contactId, ws);
    send(ws, "registered", { ...result, token, serverTime: Date.now() });
    sendTo(result.contactId, "presence", { contactId: result.contactId, online: true });
    return;
  }

  if (m.type === "authenticate") {
    const session = verifyToken(m.token);
    if (!session) throw new Error("INVALID_OR_EXPIRED_TOKEN");
    const user = await getUser(session.contactId);
    if (!user || session.deviceId !== m.deviceId) throw new Error("IDENTITY_NOT_FOUND");
    // Production hardening: require a signed nonce challenge using the registered device key.
    sockets.set(ws, { contactId: session.contactId, deviceId: session.deviceId });
    addOnline(session.contactId, ws);
    await pool.query("UPDATE devices SET last_seen_at=NOW() WHERE device_id=$1 AND contact_id=$2", [session.deviceId, session.contactId]);
    send(ws, "authenticated", { contactId: session.contactId, publicKey: user.public_key, serverTime: Date.now() });
    await sendSync(ws, session.contactId);
    sendTo(session.contactId, "presence", { contactId: session.contactId, online: true });
    return;
  }

  const session = requireSession(ws);
  const me = session.contactId;

  if (m.type === "heartbeat") {
    await pool.query("UPDATE devices SET last_seen_at=NOW() WHERE device_id=$1", [session.deviceId]);
    send(ws, "heartbeat_ack", { serverTime: Date.now() });
    return;
  }

  if (m.type === "lookup_contact") {
    if (!validString(m.contactId, 32)) throw new Error("INVALID_CONTACT_ID");
    const user = await getUser(m.contactId);
    if (!user) return send(ws, "contact_lookup_result", { found: false, contactId: m.contactId });
    send(ws, "contact_lookup_result", { found: true, contactId: user.contact_id, displayName: user.display_name, publicKey: user.public_key, keyAlgorithm: user.key_algorithm });
    return;
  }

  if (m.type === "contact_request") {
    if (!validString(m.toContactId, 32) || m.toContactId === me) throw new Error("INVALID_TARGET");
    const target = await getUser(m.toContactId);
    if (!target) throw new Error("CONTACT_NOT_FOUND");
    await pool.query("INSERT INTO contacts(owner_id,contact_id,status) VALUES($1,$2,'pending') ON CONFLICT(owner_id,contact_id) DO UPDATE SET status='pending',updated_at=NOW()", [me, m.toContactId]);
    sendTo(m.toContactId, "incoming_contact_request", { fromContactId: me, displayName: (await getUser(me)).display_name, publicKey: (await getUser(me)).public_key });
    send(ws, "contact_request_sent", { toContactId: m.toContactId });
    return;
  }

  if (m.type === "contact_response") {
    if (!validString(m.fromContactId, 32) || !["accept", "reject", "block"].includes(m.action)) throw new Error("INVALID_CONTACT_RESPONSE");
    const status = m.action === "accept" ? "accepted" : m.action === "block" ? "blocked" : "pending";
    if (m.action === "reject") {
      await pool.query("DELETE FROM contacts WHERE owner_id=$1 AND contact_id=$2 AND status='pending'", [m.fromContactId, me]);
    } else {
      await pool.query("INSERT INTO contacts(owner_id,contact_id,status) VALUES($1,$2,$3) ON CONFLICT(owner_id,contact_id) DO UPDATE SET status=EXCLUDED.status,updated_at=NOW()", [me, m.fromContactId, status]);
      if (m.action === "accept") {
        await pool.query("INSERT INTO contacts(owner_id,contact_id,status) VALUES($1,$2,'accepted') ON CONFLICT(owner_id,contact_id) DO UPDATE SET status='accepted',updated_at=NOW()", [m.fromContactId, me]);
      }
    }
    sendTo(m.fromContactId, "contact_response_result", { fromContactId: me, action: m.action });
    send(ws, "contact_response_saved", { fromContactId: m.fromContactId, action: m.action });
    return;
  }

  if (m.type === "sync_request") {
    await sendSync(ws, me);
    return;
  }

  if (m.type === "communication_request") {
    if (!validString(m.toContactId, 32) || !["chat", "audio", "video", "media"].includes(m.kind)) throw new Error("INVALID_COMMUNICATION_REQUEST");
    if (!(await relationshipExists(me, m.toContactId))) throw new Error("CONTACT_NOT_ACCEPTED");
    const target = await getUser(m.toContactId);
    if (!target) throw new Error("CONTACT_NOT_FOUND");
    const requestId = crypto.randomUUID();
    const expiresAt = new Date(Date.now() + 2 * 60 * 1000);
    await pool.query("INSERT INTO communication_requests(request_id,from_id,to_id,kind,status,expires_at) VALUES($1,$2,$3,$4,'pending',$5)", [requestId, me, m.toContactId, m.kind, expiresAt]);
    sendTo(m.toContactId, "incoming_communication_request", { requestId, fromContactId: me, kind: m.kind, expiresAt: expiresAt.toISOString() });
    send(ws, "communication_request_sent", { requestId, toContactId: m.toContactId, kind: m.kind, delivered: !!online.get(m.toContactId)?.size });
    return;
  }

  if (m.type === "communication_response") {
    if (!validString(m.requestId, 64) || !["accept", "reject"].includes(m.action)) throw new Error("INVALID_COMMUNICATION_RESPONSE");
    const r = await pool.query("SELECT * FROM communication_requests WHERE request_id=$1 AND to_id=$2", [m.requestId, me]);
    const req = r.rows[0];
    if (!req || req.status !== "pending" || new Date(req.expires_at).getTime() < Date.now()) throw new Error("REQUEST_NOT_PENDING");
    const status = m.action === "accept" ? "accepted" : "rejected";
    await pool.query("UPDATE communication_requests SET status=$1,updated_at=NOW() WHERE request_id=$2", [status, m.requestId]);
    sendTo(req.from_id, "communication_response_result", { requestId: m.requestId, action: m.action, kind: req.kind, fromContactId: me });
    send(ws, "communication_response_saved", { requestId: m.requestId, action: m.action });
    return;
  }

  if (m.type === "signal") {
    if (!validString(m.toContactId, 32) || !["offer", "answer", "ice", "hangup"].includes(m.signalType)) throw new Error("INVALID_SIGNAL");
    if (!(await relationshipExists(me, m.toContactId))) throw new Error("CONTACT_NOT_ACCEPTED");
    // Signaling is allowed only for a communication request that has been accepted.
    if (!validString(m.requestId, 64)) throw new Error("REQUEST_ID_REQUIRED");
    const r = await pool.query(
      "SELECT 1 FROM communication_requests WHERE request_id=$1 AND status='accepted' AND ((from_id=$2 AND to_id=$3) OR (from_id=$3 AND to_id=$2)) ",
      [m.requestId, me, m.toContactId]
    );
    if (!r.rowCount) throw new Error("COMMUNICATION_NOT_ACCEPTED");
    sendTo(m.toContactId, "signal", { fromContactId: me, requestId: m.requestId, signalType: m.signalType, payload: m.payload });
    send(ws, "signal_sent", { requestId: m.requestId, signalType: m.signalType });
    return;
  }

  throw new Error("UNKNOWN_MESSAGE_TYPE");
}

async function sendSync(ws, contactId) {
  const user = await getUser(contactId);
  const contacts = await pool.query(
    "SELECT c.contact_id,c.status,u.display_name,u.public_key,u.key_algorithm FROM contacts c JOIN users u ON u.contact_id=c.contact_id WHERE c.owner_id=$1",
    [contactId]
  );
  const requests = await pool.query(
    "SELECT request_id,from_id,to_id,kind,status,created_at,expires_at FROM communication_requests WHERE (from_id=$1 OR to_id=$1) AND status='pending' AND expires_at>NOW() ORDER BY created_at DESC LIMIT 100",
    [contactId]
  );
  send(ws, "sync_snapshot", { user: { contactId: user.contact_id, displayName: user.display_name, publicKey: user.public_key }, contacts: contacts.rows, pendingRequests: requests.rows, serverTime: Date.now() });
}

wss.on("connection", (ws) => {
  ws.isAlive = true;
  ws.on("pong", () => { ws.isAlive = true; });
  ws.on("message", async raw => {
    try {
      const message = JSON.parse(raw.toString("utf8"));
      await handleMessage(ws, message);
    } catch (e) {
      send(ws, "error", { code: e.message || "SERVER_ERROR" });
    }
  });
  ws.on("close", () => removeSocket(ws));
  ws.on("error", () => removeSocket(ws));
});

const heartbeatInterval = Number(process.env.HEARTBEAT_INTERVAL_MS || 25000);
const heartbeatTimeout = Number(process.env.HEARTBEAT_TIMEOUT_MS || 70000);
const timer = setInterval(() => {
  for (const ws of wss.clients) {
    if (!ws.isAlive) { ws.terminate(); continue; }
    ws.isAlive = false;
    try { ws.ping(); } catch { ws.terminate(); }
  }
}, heartbeatInterval);
timer.unref();

const port = Number(process.env.PORT || 10000);
initDb().then(() => {
  server.listen(port, () => console.log(`PrivateLink signaling server listening on ${port}`));
}).catch(err => {
  console.error("Database initialization failed:", err);
  process.exit(1);
});

process.on("SIGTERM", () => {
  clearInterval(timer);
  wss.close();
  server.close(() => pool.end().finally(() => process.exit(0)));
});