#!/usr/bin/env node
// One-off migration: recomputes risk_score for all existing events using
// the new Risk = Likelihood × Impact formula (shared/eventSchema.js).
//
// Safe to run any time: deterministic, idempotent. Uses a single UPDATE
// with CASE event_type to avoid N round-trips.
//
// Run:
//   npm run db:recompute-risk

require("dotenv").config();
const { ensureReady } = require("../logger");
const { pool } = require("../db/pool");
const { RISK_RULES } = require("../shared/eventSchema");

async function main() {
  console.log("[recompute] waiting for db...");
  await ensureReady();

  // Build CASE WHEN <event_type> THEN <score> ... ELSE 2 END.
  const entries = Object.entries(RISK_RULES);
  if (entries.length === 0) { console.log("[recompute] nothing to do"); process.exit(0); }
  const cases = entries
    .map(([et, r]) => `WHEN '${et.replace(/'/g, "''")}' THEN ${Number(r.score)}`)
    .join("\n      ");

  const sql = `
    UPDATE events
       SET risk_score = CASE event_type
        ${cases}
        ELSE 2
       END
     WHERE TRUE`;

  console.log(`[recompute] applying new scores to all rows...`);
  const before = (await pool.query("SELECT COUNT(*)::int AS c, AVG(risk_score)::numeric(10,2) AS avg FROM events")).rows[0];
  const r = await pool.query(sql);
  const after  = (await pool.query("SELECT COUNT(*)::int AS c, AVG(risk_score)::numeric(10,2) AS avg FROM events")).rows[0];

  console.log(`[recompute] updated ${r.rowCount} rows`);
  console.log(`[recompute]   avg risk_score before: ${before.avg}`);
  console.log(`[recompute]   avg risk_score after : ${after.avg}`);

  // Print the new tier distribution.
  const dist = await pool.query(`
    SELECT
      CASE
        WHEN risk_score <= 19 THEN 'low'
        WHEN risk_score <= 39 THEN 'medium'
        WHEN risk_score <= 69 THEN 'high'
        ELSE 'critical'
      END AS tier,
      COUNT(*)::int AS n
    FROM events
    GROUP BY tier
    ORDER BY MIN(risk_score)
  `);
  console.log("[recompute] new tier distribution:");
  for (const row of dist.rows) console.log(`  ${row.tier.padEnd(9)} ${row.n}`);

  await pool.end();
  process.exit(0);
}
main().catch((e) => { console.error("[recompute] FAIL:", e); process.exit(1); });
