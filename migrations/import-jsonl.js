#!/usr/bin/env node
// Backfill old events from logs/events.jsonl into Postgres.
//
// Usage:
//   node migrations/import-jsonl.js [path/to/events.jsonl]
//
// Idempotent: the unique index on request_id prevents duplicates.
// Events without request_id will still be inserted (NULLs are not in the
// unique index), so a repeat run can double-insert those — that's fine for
// abandoned sessions.

const fs = require("fs");
const path = require("path");
const readline = require("readline");

require("dotenv").config();

const { EventLogger, ensureReady } = require("../logger");

async function main() {
  const file = process.argv[2] || process.env.LOG_PATH || path.join(__dirname, "..", "logs", "events.jsonl");
  if (!fs.existsSync(file)) {
    console.error(`[import] file not found: ${file}`);
    process.exit(1);
  }
  console.log(`[import] reading ${file}`);
  console.log("[import] waiting for Postgres...");
  await ensureReady();

  const logger = new EventLogger();

  let total = 0, parseErrors = 0;
  const rl = readline.createInterface({
    input: fs.createReadStream(file, { encoding: "utf8" }),
    crlfDelay: Infinity,
  });

  for await (const line of rl) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    let ev;
    try { ev = JSON.parse(trimmed); }
    catch { parseErrors++; continue; }
    logger.log(ev);
    total++;
    if (total % 1000 === 0) {
      console.log(`[import] queued=${total} pending=${logger.queue.length}`);
      // Light backpressure: let the logger catch up.
      while (logger.queue.length > 5000) {
        await new Promise((r) => setTimeout(r, 100));
      }
    }
  }

  console.log(`[import] all ${total} lines queued (parse errors=${parseErrors}), draining...`);
  await logger.drain(5 * 60 * 1000);
  console.log(`[import] done. Inserted (or skipped on conflict) ${total} events.`);
  process.exit(0);
}

main().catch((e) => {
  console.error("[import] fatal:", e);
  process.exit(1);
});
