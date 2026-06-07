// Stage 7: a single pg.Pool for the app.
//
// Config comes from env. Both forms are supported:
//   * DATABASE_URL=postgres://user:pass@host:port/db
//   * or PGHOST/PGPORT/PGUSER/PGPASSWORD/PGDATABASE
//
// Exports:
//   pool             — shared pg.Pool
//   query(text, p)   — wrapper that logs errors
//   waitForReady(ms) — pings the DB until it answers (used at app start while
//                      docker-compose is still bringing Postgres up)
//   applySchema()    — runs db/schema.sql (idempotent); called at startup
//   getListener()    — a dedicated pg.Client for LISTEN/NOTIFY (cannot be taken
//                      from the pool)

const fs = require("fs");
const path = require("path");
const { Pool, Client } = require("pg");

require("dotenv").config();

function buildConfig() {
  if (process.env.DATABASE_URL) {
    return { connectionString: process.env.DATABASE_URL };
  }
  return {
    host:     process.env.PGHOST     || "127.0.0.1",
    port:     Number(process.env.PGPORT || 5432),
    user:     process.env.PGUSER     || "honeypot",
    password: process.env.PGPASSWORD || "honeypot",
    database: process.env.PGDATABASE || "honeypot",
  };
}

const baseConfig = buildConfig();

const pool = new Pool({
  ...baseConfig,
  max: Number(process.env.PG_POOL_MAX || 10),
  idleTimeoutMillis: 30_000,
  connectionTimeoutMillis: 5_000,
});

pool.on("error", (err) => {
  // idle client died — don't crash, just log to stderr
  console.error("[pg] idle client error:", err.message);
});

async function query(text, params) {
  return pool.query(text, params);
}

async function waitForReady(maxMs = 30_000) {
  const started = Date.now();
  let lastErr;
  while (Date.now() - started < maxMs) {
    try {
      await pool.query("SELECT 1");
      return true;
    } catch (e) {
      lastErr = e;
      await new Promise((r) => setTimeout(r, 1000));
    }
  }
  throw new Error(`[pg] not ready after ${maxMs}ms: ${lastErr && lastErr.message}`);
}

async function applySchema() {
  const sqlPath = path.join(__dirname, "schema.sql");
  const sql = fs.readFileSync(sqlPath, "utf8");
  await pool.query(sql);
}

function getListener() {
  // Dedicated Client: pool.query checks a connection out and puts it back,
  // but LISTEN must stay on the same specific connection.
  return new Client(baseConfig);
}

async function close() {
  try { await pool.end(); } catch {}
}

module.exports = { pool, query, waitForReady, applySchema, getListener, close };
