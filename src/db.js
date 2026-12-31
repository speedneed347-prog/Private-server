const { Pool } = require("pg");

if (!process.env.DATABASE_URL) {
  throw new Error("DATABASE_URL is required. Use persistent PostgreSQL; do not rely on server memory or ephemeral disk.");
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: String(process.env.PGSSL || "false").toLowerCase() === "true"
    ? { rejectUnauthorized: false }
    : undefined,
  max: 10,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
});

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      contact_id VARCHAR(32) PRIMARY KEY,
      display_name VARCHAR(80) NOT NULL,
      public_key TEXT NOT NULL,
      key_algorithm VARCHAR(40) NOT NULL DEFAULT 'Ed25519',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      disabled BOOLEAN NOT NULL DEFAULT FALSE
    );

    CREATE TABLE IF NOT EXISTS devices (
      device_id VARCHAR(128) PRIMARY KEY,
      contact_id VARCHAR(32) NOT NULL REFERENCES users(contact_id) ON DELETE CASCADE,
      device_public_key TEXT NOT NULL,
      last_seen_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS contacts (
      owner_id VARCHAR(32) NOT NULL REFERENCES users(contact_id) ON DELETE CASCADE,
      contact_id VARCHAR(32) NOT NULL REFERENCES users(contact_id) ON DELETE CASCADE,
      status VARCHAR(16) NOT NULL CHECK (status IN ('pending','accepted','blocked')),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      PRIMARY KEY (owner_id, contact_id),
      CHECK (owner_id <> contact_id)
    );

    CREATE TABLE IF NOT EXISTS communication_requests (
      request_id UUID PRIMARY KEY,
      from_id VARCHAR(32) NOT NULL REFERENCES users(contact_id) ON DELETE CASCADE,
      to_id VARCHAR(32) NOT NULL REFERENCES users(contact_id) ON DELETE CASCADE,
      kind VARCHAR(16) NOT NULL CHECK (kind IN ('chat','audio','video','media')),
      status VARCHAR(16) NOT NULL CHECK (status IN ('pending','accepted','rejected','cancelled','expired')),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      expires_at TIMESTAMPTZ NOT NULL,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE INDEX IF NOT EXISTS idx_contacts_contact ON contacts(contact_id);
    CREATE INDEX IF NOT EXISTS idx_requests_to_status ON communication_requests(to_id, status);
    CREATE INDEX IF NOT EXISTS idx_devices_contact ON devices(contact_id);
  `);
}

module.exports = { pool, initDb };