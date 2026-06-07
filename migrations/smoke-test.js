#!/usr/bin/env node
// Smoke test for Stage 7:
//   1. waitForReady — DB responds
//   2. applySchema  — events table exists
//   3. subscribe to the hp_event channel
//   4. INSERT a test event via EventLogger.log
//   5. confirm a NOTIFY arrived and SELECT returns the row
//
// Run:
//   npm run db:smoke

require("dotenv").config();

const { ensureReady } = require("../logger");
const { EventLogger } = require("../logger");
const { pool, getListener } = require("../db/pool");

async function main() {
  console.log("[smoke] waiting for db...");
  await ensureReady();
  console.log("[smoke] schema applied");

  const listener = getListener();
  await listener.connect();
  await listener.query("LISTEN hp_event");
  console.log("[smoke] LISTEN hp_event");

  const gotNotify = new Promise((resolve) => {
    listener.on("notification", (msg) => {
      if (msg.channel === "hp_event") resolve(msg.payload);
    });
  });

  const logger = new EventLogger();
  const requestId = "smoke-" + Date.now() + "-" + Math.random().toString(36).slice(2, 8);
  logger.log({
    ts: new Date().toISOString(),
    schemaVersion: 1,
    eventType: "http_request",
    protocol: "http",
    srcIp: "8.8.8.8",          // public — should hit geo enrichment
    sessionId: "smoke-session",
    requestId,
    method: "GET",
    path: "/smoke",
    status: 200,
    riskScore: 0,
    tags: ["smoke"],
    headers: { "user-agent": "smoke-test" },
    query: {},
    body: {},
    meta: { reason: "Stage 7 smoke" },
  });
  await logger.drain(10_000);
  console.log("[smoke] insert flushed");

  const payload = await Promise.race([
    gotNotify,
    new Promise((_, rej) => setTimeout(() => rej(new Error("NOTIFY timeout")), 5000)),
  ]);
  console.log("[smoke] NOTIFY payload:", payload);

  const r = await pool.query(
    `SELECT id, ts, event_type, src_ip, geo_country_code, geo_lat, geo_lon
     FROM events WHERE request_id=$1`,
    [requestId]
  );
  console.log("[smoke] row:", r.rows[0]);

  if (!r.rows[0]) throw new Error("event not found in DB");

  await listener.end();
  await pool.end();
  console.log("[smoke] OK");
  process.exit(0);
}

main().catch((e) => {
  console.error("[smoke] FAIL:", e);
  process.exit(1);
});
