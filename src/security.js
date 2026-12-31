const crypto = require("crypto");

function randomContactId() {
  // 12 digits; collision is still handled atomically by PostgreSQL uniqueness.
  return String(crypto.randomInt(100000000000, 999999999999));
}

function randomToken() {
  return crypto.randomBytes(32).toString("base64url");
}

function signToken(payload) {
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const mac = crypto.createHmac("sha256", process.env.SERVER_SESSION_SECRET).update(body).digest("base64url");
  return `${body}.${mac}`;
}

function verifyToken(token) {
  if (!token || typeof token !== "string") return null;
  const [body, mac] = token.split(".");
  if (!body || !mac) return null;
  const expected = crypto.createHmac("sha256", process.env.SERVER_SESSION_SECRET).update(body).digest();
  let supplied;
  try { supplied = Buffer.from(mac, "base64url"); } catch { return null; }
  if (supplied.length !== expected.length || !crypto.timingSafeEqual(supplied, expected)) return null;
  try {
    const payload = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
    if (!payload.exp || payload.exp < Date.now()) return null;
    return payload;
  } catch { return null; }
}

module.exports = { randomContactId, randomToken, signToken, verifyToken };