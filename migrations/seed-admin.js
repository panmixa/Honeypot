#!/usr/bin/env node
// Idempotently create an admin user. If one already exists, just resets
// the password (handy if you forgot it).
//
// Usage:
//   node migrations/seed-admin.js                       # admin / 2809 (defaults from .env)
//   node migrations/seed-admin.js alice supersecret     # explicit credentials

require("dotenv").config();
const { ensureReady } = require("../logger");
const { pool } = require("../db/pool");
const auth = require("../lib/auth");

async function main() {
  const username = process.argv[2] || process.env.ADMIN_USERNAME || "admin";
  const password = process.argv[3] || process.env.ADMIN_PASSWORD || "2809";

  console.log(`[seed-admin] waiting for db...`);
  await ensureReady();

  const r = await auth.ensureAdmin(username, password);
  if (r.created) {
    console.log(`[seed-admin] created admin "${username}"`);
  } else {
    await auth.setPassword(username, password);
    console.log(`[seed-admin] admin "${username}" already existed — password updated`);
  }
  await pool.end();
  process.exit(0);
}
main().catch((e) => { console.error("[seed-admin] FAIL:", e); process.exit(1); });
