#!/usr/bin/env node
/**
 * Reports module (Stage 7) — backed by Postgres.
 *
 * Usage:
 *   node reports/generate-report.js --out ./reports/out [--top 10] [--minutes 240] [--ip 1.2.3.4]
 *
 * All aggregates come from SQL — no JSONL.
 * --ip — optional src_ip filter, handy for per-attacker reports.
 */
const fs = require("fs");
const path = require("path");
require("dotenv").config();

const { pool, waitForReady, applySchema } = require("../db/pool");

function parseArgs() {
  const args = process.argv.slice(2);
  const out = {};
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--out")     out.out = args[++i];
    else if (a === "--top") out.top = Number(args[++i]);
    else if (a === "--minutes") out.minutes = Number(args[++i]);
    else if (a === "--ip")  out.ip = args[++i];
  }
  return out;
}

function safeMkdirp(p) { fs.mkdirSync(p, { recursive: true }); }
function fmtDate(d) {
  const pad = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}_${pad(d.getHours())}${pad(d.getMinutes())}${pad(d.getSeconds())}`;
}
function escapeHtml(s) {
  return String(s ?? "").replaceAll("&","&amp;").replaceAll("<","&lt;").replaceAll(">","&gt;").replaceAll('"',"&quot;").replaceAll("'","&#39;");
}
function toCsv(rows, headers) {
  const esc = (v) => `"${String(v ?? "").replaceAll('"','""')}"`;
  const out = [];
  out.push(headers.map(esc).join(","));
  for (const r of rows) out.push(headers.map((h) => esc(r[h])).join(","));
  return out.join("\n") + "\n";
}

function svgBarChart(items, options = {}) {
  const width = options.width ?? 760, height = options.height ?? 260;
  const padL = 200, padR = 20, padT = 20, padB = 30;
  const maxVal = Math.max(1, ...items.map(([, v]) => v));
  const innerW = width - padL - padR, innerH = height - padT - padB;
  const barH = innerH / Math.max(1, items.length);
  const barPad = Math.min(6, barH * 0.25);
  const bars = items.map(([label, value], i) => {
    const y = padT + i * barH + barPad / 2, h = barH - barPad, w = (value / maxVal) * innerW;
    const truncated = String(label).length > 32 ? String(label).slice(0, 30) + "…" : label;
    return `<text x="${padL - 10}" y="${y + h * 0.7}" text-anchor="end" font-size="12">${escapeHtml(truncated)}</text>
            <rect x="${padL}" y="${y}" width="${w}" height="${h}" rx="4"></rect>
            <text x="${padL + w + 6}" y="${y + h * 0.7}" font-size="12">${value}</text>`;
  }).join("\n");
  return `<svg viewBox="0 0 ${width} ${height}" width="100%" height="${height}" role="img">
    <style> rect { fill:#4b7bec; opacity:.85; } text { fill:#111; font-family: ui-sans-serif, system-ui, Segoe UI, Roboto, Arial; } </style>
    ${bars}
  </svg>`;
}

function svgTimeline(buckets) {
  const width = 760, height = 220, pad = 30;
  const maxVal = Math.max(1, ...buckets.map(([, v]) => v));
  const innerW = width - pad * 2, innerH = height - pad * 2;
  const n = buckets.length || 1;
  const pts = buckets.map(([, v], i) => [pad + (i / (n - 1 || 1)) * innerW, pad + (1 - v / maxVal) * innerH]);
  const d = pts.map((p, i) => `${i === 0 ? "M" : "L"} ${p[0].toFixed(2)} ${p[1].toFixed(2)}`).join(" ");
  const firstLabel = buckets[0]?.[0] ?? "", lastLabel = buckets[buckets.length - 1]?.[0] ?? "";
  return `<svg viewBox="0 0 ${width} ${height}" width="100%" height="${height}" role="img">
    <style> path { fill:none; stroke:#20bf6b; stroke-width:2.5; } .axis { stroke:#555; stroke-width:1; } text { fill:#111; font: 12px ui-sans-serif, system-ui, Segoe UI, Roboto, Arial; } .dot { fill:#20bf6b; } </style>
    <line class="axis" x1="${pad}" y1="${height - pad}" x2="${width - pad}" y2="${height - pad}"></line>
    <line class="axis" x1="${pad}" y1="${pad}" x2="${pad}" y2="${height - pad}"></line>
    <path d="${d}"></path>
    ${pts.slice(0, Math.min(pts.length, 60)).map(([x,y]) => `<circle class="dot" cx="${x}" cy="${y}" r="2.5"></circle>`).join("")}
    <text x="${pad}" y="${height - 10}" text-anchor="start">${escapeHtml(firstLabel.replace("T"," "))}</text>
    <text x="${width - pad}" y="${height - 10}" text-anchor="end">${escapeHtml(lastLabel.replace("T"," "))}</text>
    <text x="${pad}" y="${pad - 8}" text-anchor="start">${maxVal}</text>
  </svg>`;
}

// --- WHERE builder with optional IP filter ----------------------------------
function ipFilter(ip) {
  if (!ip) return { sql: "", params: [] };
  return { sql: " WHERE src_ip = $1::inet ", params: [ip] };
}

async function fetchAll({ top, minutes, ip }) {
  const ipF = ipFilter(ip);
  const baseWhere = ipF.sql;
  const baseParams = ipF.params;

  // Summary
  const summary = (await pool.query(`
    SELECT
      COUNT(*)::bigint AS total,
      COUNT(DISTINCT session_id) FILTER (WHERE session_id IS NOT NULL)::bigint AS sessions,
      COUNT(DISTINCT src_ip)     FILTER (WHERE src_ip     IS NOT NULL)::bigint AS unique_ips,
      COUNT(*) FILTER (WHERE event_type IN ('scenario_detected','cross_protocol_scenario'))::bigint AS scenarios,
      MIN(ts) AS min_ts, MAX(ts) AS max_ts
    FROM events ${baseWhere}
  `, baseParams)).rows[0];

  const typeTop = (await pool.query(
    `SELECT event_type AS k, COUNT(*)::bigint AS v
       FROM events ${baseWhere}
      GROUP BY event_type ORDER BY v DESC LIMIT ${baseParams.length + 1}`,
    [...baseParams, top]
  )).rows.map((r) => [r.k, Number(r.v)]);

  const ipTop = (await pool.query(
    `SELECT host(src_ip) AS k, COUNT(*)::bigint AS v
       FROM events ${baseWhere ? baseWhere + " AND " : " WHERE "} src_ip IS NOT NULL
      GROUP BY src_ip ORDER BY v DESC LIMIT ${baseParams.length + 1}`,
    [...baseParams, top]
  )).rows.map((r) => [r.k, Number(r.v)]);

  const uaTop = (await pool.query(
    `SELECT COALESCE(headers->>'user-agent', headers->>'User-Agent') AS k, COUNT(*)::bigint AS v
       FROM events ${baseWhere ? baseWhere + " AND " : " WHERE "} (headers ? 'user-agent' OR headers ? 'User-Agent')
      GROUP BY k ORDER BY v DESC LIMIT ${baseParams.length + 1}`,
    [...baseParams, top]
  )).rows.filter((r) => r.k).map((r) => [r.k, Number(r.v)]);

  const countryTop = (await pool.query(
    `SELECT COALESCE(geo_country_code, '??') AS k, COUNT(*)::bigint AS v
       FROM events ${baseWhere}
      GROUP BY k ORDER BY v DESC LIMIT ${baseParams.length + 1}`,
    [...baseParams, top]
  )).rows.map((r) => [r.k, Number(r.v)]);

  // N-minute timeline
  const timelineSql = `
    WITH series AS (
      SELECT generate_series(
        date_trunc('minute', NOW()) - ($${baseParams.length + 1}::int - 1) * interval '1 minute',
        date_trunc('minute', NOW()),
        interval '1 minute'
      ) AS minute
    ),
    counts AS (
      SELECT date_trunc('minute', ts) AS minute, COUNT(*)::int AS c
        FROM events ${baseWhere ? baseWhere + " AND " : " WHERE "} ts >= NOW() - ($${baseParams.length + 1}::int) * interval '1 minute'
        GROUP BY 1
    )
    SELECT to_char(s.minute AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI') AS m, COALESCE(c.c, 0) AS c
      FROM series s LEFT JOIN counts c USING (minute) ORDER BY s.minute
  `;
  const timeline = (await pool.query(timelineSql, [...baseParams, minutes])).rows.map((r) => [r.m, Number(r.c)]);

  // Scenarios and session summaries — last 50
  const scenarioRows = (await pool.query(`
    SELECT ts, host(src_ip) AS src_ip, session_id, meta, risk_score, tags
      FROM events
     WHERE event_type IN ('scenario_detected','cross_protocol_scenario')
       ${baseWhere ? "AND " + baseWhere.replace(/^\s*WHERE\s+/, "") : ""}
     ORDER BY ts DESC LIMIT 50
  `, baseParams)).rows;

  const sessionRows = (await pool.query(`
    SELECT ts, host(src_ip) AS src_ip, session_id, meta, risk_score, tags
      FROM events
     WHERE event_type = 'session_summary'
       ${baseWhere ? "AND " + baseWhere.replace(/^\s*WHERE\s+/, "") : ""}
     ORDER BY ts DESC LIMIT 50
  `, baseParams)).rows;

  return { summary, typeTop, ipTop, uaTop, countryTop, timeline, scenarioRows, sessionRows };
}

async function main() {
  const args = parseArgs();
  const top = Number.isFinite(args.top) ? args.top : 10;
  const minutes = Number.isFinite(args.minutes) ? args.minutes : 240;
  const outDir = args.out || path.join(".", "reports", "out");
  safeMkdirp(outDir);

  await waitForReady();
  await applySchema();
  const data = await fetchAll({ top, minutes, ip: args.ip });

  // CSV
  fs.writeFileSync(path.join(outDir, "summary_event_types.csv"),
    toCsv(data.typeTop.map(([k,v]) => ({eventType:k,count:v})), ["eventType","count"]), "utf8");
  fs.writeFileSync(path.join(outDir, "summary_top_ips.csv"),
    toCsv(data.ipTop.map(([k,v]) => ({srcIp:k,count:v})), ["srcIp","count"]), "utf8");
  fs.writeFileSync(path.join(outDir, "summary_top_user_agents.csv"),
    toCsv(data.uaTop.map(([k,v]) => ({userAgent:k,count:v})), ["userAgent","count"]), "utf8");
  fs.writeFileSync(path.join(outDir, "summary_top_countries.csv"),
    toCsv(data.countryTop.map(([k,v]) => ({countryCode:k,count:v})), ["countryCode","count"]), "utf8");
  fs.writeFileSync(path.join(outDir, "scenarios.csv"),
    toCsv(data.scenarioRows.map((r) => ({
      ts: r.ts.toISOString(), srcIp: r.src_ip || "", sessionId: r.session_id || "",
      scenario: (r.meta && r.meta.scenario) || "",
      details: JSON.stringify((r.meta && r.meta.details) || {}),
      riskScore: r.risk_score ?? "", tags: (r.tags || []).join("|"),
    })), ["ts","sessionId","srcIp","scenario","details","riskScore","tags"]), "utf8");
  fs.writeFileSync(path.join(outDir, "sessions.csv"),
    toCsv(data.sessionRows.map((r) => ({
      ts: r.ts.toISOString(), srcIp: r.src_ip || "", sessionId: r.session_id || "",
      durationSec: (r.meta && r.meta.durationSec) ?? "",
      totalEvents: (r.meta && r.meta.totalEvents) ?? "",
      topEventTypes: JSON.stringify((r.meta && r.meta.topEventTypes) || []),
      riskScore: r.risk_score ?? "", tags: (r.tags || []).join("|"),
    })), ["ts","sessionId","srcIp","durationSec","totalEvents","topEventTypes","riskScore","tags"]), "utf8");

  const rangeStr = (data.summary.min_ts && data.summary.max_ts)
    ? `${new Date(data.summary.min_ts).toISOString()} — ${new Date(data.summary.max_ts).toISOString()}`
    : "n/a";
  const ipNote = args.ip ? `<div class="muted">IP filter: <code>${escapeHtml(args.ip)}</code></div>` : "";
  const htmlName = `report_${fmtDate(new Date())}.html`;
  const htmlPath = path.join(outDir, htmlName);

  const html = `<!doctype html>
<html lang="ru"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Honeypot Report</title>
<style>
  body { font-family: ui-sans-serif, system-ui, Segoe UI, Roboto, Arial; margin: 24px; color:#111; }
  .grid { display:grid; grid-template-columns:1fr; gap:16px; max-width:980px; }
  .card { border:1px solid #e5e7eb; border-radius:14px; padding:16px; box-shadow:0 1px 8px rgba(0,0,0,.04); }
  h1 { font-size:22px; margin:0 0 6px; } h2 { font-size:16px; margin:0 0 10px; }
  .muted { color:#6b7280; font-size:13px; } code { background:#f3f4f6; padding:2px 6px; border-radius:8px; }
  .pill { display:inline-block; padding:2px 8px; border-radius:999px; background:#f3f4f6; margin-right:6px; font-size:12px; }
  table { width:100%; border-collapse:collapse; margin-top:8px; } th,td { border-bottom:1px solid #f1f5f9; padding:8px 6px; text-align:left; vertical-align:top; font-size:13px; } th { color:#374151; font-weight:600; }
  .small { font-size:12px; } .links a { margin-right:10px; }
</style></head><body><div class="grid">
  <div class="card">
    <h1>Honeypot report</h1>
    <div class="muted">Source: <code>postgres:// events table</code></div>
    <div class="muted">Range: <code>${escapeHtml(rangeStr)}</code></div>
    ${ipNote}
    <div style="margin-top:10px">
      <span class="pill">Events: <b>${Number(data.summary.total)}</b></span>
      <span class="pill">Sessions: <b>${Number(data.summary.sessions)}</b></span>
      <span class="pill">Unique IPs: <b>${Number(data.summary.unique_ips)}</b></span>
      <span class="pill">Scenarios: <b>${Number(data.summary.scenarios)}</b></span>
    </div>
    <div class="links muted" style="margin-top:10px">
      CSV: <a href="summary_event_types.csv">event types</a><a href="summary_top_ips.csv">top ips</a>
      <a href="summary_top_user_agents.csv">user agents</a><a href="summary_top_countries.csv">countries</a>
      <a href="sessions.csv">sessions</a><a href="scenarios.csv">scenarios</a>
    </div>
  </div>
  <div class="card"><h2>Timeline (last ${data.timeline.length} minutes)</h2>${svgTimeline(data.timeline)}</div>
  <div class="card"><h2>Events by type (top ${data.typeTop.length})</h2>${svgBarChart(data.typeTop)}
    <table><thead><tr><th>eventType</th><th>count</th></tr></thead><tbody>
    ${data.typeTop.map(([k,v]) => `<tr><td><code>${escapeHtml(k)}</code></td><td>${v}</td></tr>`).join("")}
    </tbody></table></div>
  <div class="card"><h2>Top source IPs (top ${data.ipTop.length})</h2>${svgBarChart(data.ipTop)}
    <table><thead><tr><th>srcIp</th><th>count</th></tr></thead><tbody>
    ${data.ipTop.map(([k,v]) => `<tr><td><code>${escapeHtml(k)}</code></td><td>${v}</td></tr>`).join("")}
    </tbody></table></div>
  <div class="card"><h2>Top countries (top ${data.countryTop.length})</h2>${svgBarChart(data.countryTop)}
    <table><thead><tr><th>countryCode</th><th>count</th></tr></thead><tbody>
    ${data.countryTop.map(([k,v]) => `<tr><td><code>${escapeHtml(k)}</code></td><td>${v}</td></tr>`).join("")}
    </tbody></table></div>
  <div class="card"><h2>Top user agents (top ${data.uaTop.length})</h2>${svgBarChart(data.uaTop, {height: 320})}
    <table><thead><tr><th>user-agent</th><th>count</th></tr></thead><tbody>
    ${data.uaTop.map(([k,v]) => `<tr><td>${escapeHtml(k)}</td><td>${v}</td></tr>`).join("")}
    </tbody></table></div>
  <div class="card"><h2>Detected scenarios</h2>
    <table><thead><tr><th>ts</th><th>srcIp</th><th>sessionId</th><th>scenario</th><th>risk</th><th>tags</th></tr></thead><tbody>
    ${data.scenarioRows.map((r) => `<tr>
      <td>${escapeHtml(r.ts.toISOString())}</td>
      <td><code>${escapeHtml(r.src_ip || "")}</code></td>
      <td class="small"><code>${escapeHtml((r.session_id || "").slice(0,16))}</code></td>
      <td><b>${escapeHtml((r.meta && r.meta.scenario) || "")}</b><div class="muted small">${escapeHtml(JSON.stringify((r.meta && r.meta.details) || {}))}</div></td>
      <td>${escapeHtml(r.risk_score ?? "")}</td>
      <td class="small">${escapeHtml((r.tags || []).join(", "))}</td>
    </tr>`).join("") || `<tr><td colspan="6" class="muted">No scenario_detected events</td></tr>`}
    </tbody></table></div>
  <div class="card"><h2>Session summaries (session_summary)</h2>
    <table><thead><tr><th>ts</th><th>srcIp</th><th>sessionId</th><th>duration</th><th>events</th><th>top types</th><th>risk</th></tr></thead><tbody>
    ${data.sessionRows.map((r) => `<tr>
      <td>${escapeHtml(r.ts.toISOString())}</td>
      <td><code>${escapeHtml(r.src_ip || "")}</code></td>
      <td class="small"><code>${escapeHtml((r.session_id || "").slice(0,16))}</code></td>
      <td>${escapeHtml((r.meta && r.meta.durationSec) ? r.meta.durationSec + "s" : "")}</td>
      <td>${escapeHtml((r.meta && r.meta.totalEvents) ?? "")}</td>
      <td class="small">${escapeHtml(JSON.stringify((r.meta && r.meta.topEventTypes) || []))}</td>
      <td>${escapeHtml(r.risk_score ?? "")}</td>
    </tr>`).join("") || `<tr><td colspan="7" class="muted">No session_summary events</td></tr>`}
    </tbody></table></div>
</div></body></html>`;

  fs.writeFileSync(htmlPath, html, "utf8");
  console.log(`OK: HTML report -> ${htmlPath}`);
  console.log(`OK: CSV summaries -> ${outDir}`);
  await pool.end();
}

main().catch((e) => { console.error("Report failed:", e); process.exit(1); });
