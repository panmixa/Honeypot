/**
 * Stage 7: Live Dashboard on top of Postgres.
 *
 * Changes vs Stage 5:
 *   * History is loaded via SELECT ... ORDER BY ts DESC LIMIT N (no file tail).
 *   * Live updates use pg LISTEN on channel hp_event (the events_notify
 *     trigger fires on each INSERT). The NOTIFY payload carries only id +
 *     metadata; the full event is fetched with a targeted SELECT.
 *   * All aggregates (top IP / event_type / timeline) are SQL queries against
 *     the DB, no in-memory counters. This makes server-side IP filtering
 *     trivial in the next step.
 *   * URL contract of /api and /events is preserved so the frontend (and the
 *     later globe/filter layer) wires up without surprises.
 *
 * ENV:
 *   DASH_PORT=8090
 *   DASH_HISTORY_LIMIT=2000
 *   RECENT_EVENTS_MAX=500       (cap for the in-memory cache of fresh events)
 */
const express = require("express");
const path = require("path");

require("dotenv").config();

const { pool, getListener, waitForReady } = require("../db/pool");
const { ensureReady: ensureLoggerInit } = require("../logger");
const { RISK_RULES, RISK_TIERS, tierFor } = require("../shared/eventSchema");
const { isPrivate } = require("../lib/geo");
const auth = require("../lib/auth");

const ADMIN_USERNAME = process.env.ADMIN_USERNAME || "admin";
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "2809";

const DASH_PORT          = Number(process.env.DASH_PORT || 8090);
const HISTORY_LIMIT      = Number(process.env.DASH_HISTORY_LIMIT || 2000);
const RECENT_EVENTS_MAX  = Number(process.env.RECENT_EVENTS_MAX || 500);

const app = express();
app.disable("etag");

// ----- Body / cookie / cache -----
app.use(express.json({ limit: "8kb" }));
app.use(express.urlencoded({ extended: false, limit: "8kb" }));
app.use((req, _res, next) => {
  req.cookies = auth.parseCookies(req.headers.cookie || "");
  next();
});

app.use("/api", (_req, res, next) => {
  res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate, proxy-revalidate");
  res.setHeader("Pragma", "no-cache");
  res.setHeader("Expires", "0");
  next();
});

// ----- Public routes (no auth) -----
function setSessionCookie(res, token, expiresAt) {
  const maxAgeSec = Math.floor((new Date(expiresAt).getTime() - Date.now()) / 1000);
  const parts = [
    `${auth.COOKIE_NAME}=${encodeURIComponent(token)}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Lax",
    `Max-Age=${maxAgeSec}`,
  ];
  res.setHeader("Set-Cookie", parts.join("; "));
}

app.get("/login", (_req, res) => {
  res.sendFile(path.join(__dirname, "public", "login.html"));
});

app.post("/api/auth/login", async (req, res) => {
  try {
    const { username, password } = req.body || {};
    const ip = (req.headers["x-forwarded-for"] || req.socket.remoteAddress || "").toString().split(",")[0].trim();
    const sess = await auth.login(username, password, {
      ip: ip && !/^::1$/.test(ip) && !/^::ffff:/.test(ip) ? ip.replace(/^::ffff:/, "") : null,
      userAgent: req.headers["user-agent"] || null,
    });
    if (!sess) return res.status(401).json({ error: "invalid credentials" });
    setSessionCookie(res, sess.token, sess.expires);
    res.json({ ok: true, username: sess.username });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post("/api/auth/logout", async (req, res) => {
  const token = req.cookies[auth.COOKIE_NAME];
  try { await auth.logout(token); } catch {}
  res.setHeader("Set-Cookie", `${auth.COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`);
  res.json({ ok: true });
});

app.get("/api/auth/me", async (req, res) => {
  const token = req.cookies[auth.COOKIE_NAME];
  const sess = token ? await auth.validateSession(token) : null;
  if (!sess) return res.status(401).json({ error: "unauthorized" });
  res.json({ username: sess.username, expiresAt: sess.expires_at });
});

// ----- Auth gate for everything below -----
app.use(auth.requireAuth());

// Static files are served only to authenticated users (login.html above is served manually).
app.use(express.static(path.join(__dirname, "public"), { etag: false, maxAge: 0 }));

// ------------------------------------------------------------------
// In-memory cache of recent events — only for fast /api/events/recent
// responses. The source of truth stays in Postgres.
// ------------------------------------------------------------------
const recentEvents = [];

function pushRecent(ev) {
  recentEvents.unshift(ev);
  if (recentEvents.length > RECENT_EVENTS_MAX) recentEvents.length = RECENT_EVENTS_MAX;
}

// Convert a DB row into the shape the frontend expects (camelCase + tags from JSONB).
function dbRowToEvent(row) {
  const ev = {
    id:         row.id,
    ts:         row.ts instanceof Date ? row.ts.toISOString() : row.ts,
    schemaVersion: row.schema_version,
    protocol:   row.protocol,
    srcIp:      row.src_ip,
    srcPort:    row.src_port,
    sessionId:  row.session_id,
    requestId:  row.request_id,
    eventType:  row.event_type,
    tags:       row.tags || [],
    riskScore:  row.risk_score,
    method:     row.method,
    path:       row.path,
    status:     row.status,
    query:      row.query,
    body:       row.body,
    headers:    row.headers,
    meta:       row.meta,
    geo: (row.geo_country_code || row.geo_country) ? {
      country:      row.geo_country,
      countryCode:  row.geo_country_code,
      city:         row.geo_city,
      lat:          row.geo_lat,
      lon:          row.geo_lon,
    } : null,
  };
  return ev;
}

// ------------------------------------------------------------------
// SSE
// ------------------------------------------------------------------
const sseClients = new Set();

app.get("/events/stream", (req, res) => {
  res.setHeader("Content-Type", "text/event-stream; charset=utf-8");
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("Connection", "keep-alive");
  res.flushHeaders?.();

  // Layer 3: each SSE client may request a per-IP slice via ?srcIp=...
  const filterIp = String((req.query && req.query.srcIp) || "").trim() || null;
  const client = { res, filterIp };
  sseClients.add(client);
  res.write(`event: hello\ndata: ${JSON.stringify({ ok: true, srcIp: filterIp })}\n\n`);

  req.on("close", () => sseClients.delete(client));
});

function broadcast(ev) {
  const data = JSON.stringify(ev);
  for (const c of sseClients) {
    if (c.filterIp && ev.srcIp !== c.filterIp) continue;
    try { c.res.write(`event: event\ndata: ${data}\n\n`); } catch {}
  }
}


// ------------------------------------------------------------------
// IP filter helper (Stage 7 Layer 3)
// ------------------------------------------------------------------
function ipFilter(req) {
  const ip = String((req.query && req.query.srcIp) || "").trim();
  if (!ip) return { where: "", params: [], ip: null };
  return { where: " AND src_ip = $1::inet ", params: [ip], ip };
}
function whereOrAnd(hasWhere, extra) {
  return hasWhere ? " AND " + extra : " WHERE " + extra;
}

// ------------------------------------------------------------------
// API endpoints (URL-compatible with Stage 5/6)
// ------------------------------------------------------------------
async function safeQuery(text, params) {
  try { return await pool.query(text, params); }
  catch (e) {
    console.error("[dashboard] query failed:", e.message, "\n  SQL:", text);
    throw e;
  }
}

app.get("/api/stats/summary", async (req, res) => {
  try {
    const f = ipFilter(req);
    const where = f.ip ? " WHERE src_ip = $1::inet " : "";
    const r = await safeQuery(`
      SELECT
        COUNT(*)::bigint                                            AS events,
        COUNT(DISTINCT session_id) FILTER (WHERE session_id IS NOT NULL)::bigint AS sessions,
        COUNT(DISTINCT src_ip)     FILTER (WHERE src_ip     IS NOT NULL)::bigint AS unique_ips,
        COUNT(*) FILTER (WHERE event_type IN ('scenario_detected','cross_protocol_scenario'))::bigint AS scenarios,
        MAX(ts)                                                     AS last_event_ts
      FROM events ${where}
    `, f.params);
    const row = r.rows[0] || {};
    res.json({
      events:      Number(row.events || 0),
      sessions:    Number(row.sessions || 0),
      uniqueIps:   Number(row.unique_ips || 0),
      scenarios:   Number(row.scenarios || 0),
      lastEventTs: row.last_event_ts || null,
    });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get("/api/stats/top-event-types", async (req, res) => {
  const limit = Math.min(Number(req.query.limit || 10), 100);
  try {
    const f = ipFilter(req);
    const where = f.ip ? " WHERE src_ip = $1::inet " : "";
    const limitIdx = f.params.length + 1;
    const r = await safeQuery(
      `SELECT event_type AS key, COUNT(*)::bigint AS count
         FROM events ${where} GROUP BY event_type ORDER BY count DESC LIMIT $${limitIdx}`,
      [...f.params, limit]
    );
    res.json(r.rows.map((x) => ({ key: x.key, count: Number(x.count) })));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get("/api/stats/top-ips", async (req, res) => {
  const limit = Math.min(Number(req.query.limit || 10), 100);
  try {
    const r = await safeQuery(
      `SELECT host(src_ip) AS key, COUNT(*)::bigint AS count
         FROM events WHERE src_ip IS NOT NULL
         GROUP BY src_ip ORDER BY count DESC LIMIT $1`,
      [limit]
    );
    res.json(r.rows.map((x) => ({ key: x.key, count: Number(x.count) })));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get("/api/stats/top-user-agents", async (req, res) => {
  const limit = Math.min(Number(req.query.limit || 10), 100);
  try {
    const f = ipFilter(req);
    const ipPart = f.ip ? "AND src_ip = $1::inet " : "";
    const limitIdx = f.params.length + 1;
    const r = await safeQuery(
      `SELECT COALESCE(headers->>'user-agent', headers->>'User-Agent') AS key,
              COUNT(*)::bigint AS count
         FROM events
        WHERE (headers ? 'user-agent' OR headers ? 'User-Agent') ${ipPart}
        GROUP BY key ORDER BY count DESC LIMIT $${limitIdx}`,
      [...f.params, limit]
    );
    res.json(r.rows.filter((x) => x.key).map((x) => ({ key: x.key, count: Number(x.count) })));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get("/api/stats/event-types", async (req, res) => {
  try {
    const f = ipFilter(req);
    const where = f.ip ? " WHERE src_ip = $1::inet " : "";
    const r = await safeQuery(
      `SELECT DISTINCT event_type FROM events ${where} ORDER BY event_type`,
      f.params
    );
    res.json(r.rows.map((x) => x.event_type));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get("/api/events/recent", async (req, res) => {
  const limit = Math.min(Number(req.query.limit || 50), RECENT_EVENTS_MAX);
  try {
    const f = ipFilter(req);
    const where = f.ip ? " WHERE src_ip = $1::inet " : "";
    const limitIdx = f.params.length + 1;
    const r = await safeQuery(
      `SELECT * FROM events ${where} ORDER BY ts DESC, id DESC LIMIT $${limitIdx}`,
      [...f.params, limit]
    );
    res.json(r.rows.map(dbRowToEvent));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get("/api/sessions/recent", async (req, res) => {
  const limit = Math.min(Number(req.query.limit || 20), 200);
  try {
    const f = ipFilter(req);
    const ipPart = f.ip ? "AND src_ip = $1::inet " : "";
    const limitIdx = f.params.length + 1;
    const r = await safeQuery(
      `SELECT
         session_id           AS "sessionId",
         host(MIN(src_ip))    AS "srcIp",
         MIN(ts)              AS "firstTs",
         MAX(ts)              AS "lastTs",
         COUNT(*)::int        AS events,
         MAX(risk_score)::int AS "riskMax",
         array_agg(DISTINCT event_type) AS types
       FROM events
       WHERE session_id IS NOT NULL ${ipPart}
       GROUP BY session_id
       ORDER BY MAX(ts) DESC
       LIMIT $${limitIdx}`,
      [...f.params, limit]
    );
    res.json(r.rows);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get("/api/stats/timeline", async (req, res) => {
  const minutes = Math.max(1, Math.min(Number(req.query.minutes || 60), 24 * 60));
  try {
    const f = ipFilter(req);
    const ipPart = f.ip ? " AND src_ip = $" + (f.params.length + 2) + "::inet " : "";
    const params = [...(f.ip ? [] : []), minutes, ...f.params];
    // $1 = minutes; $2 = ip (when present)
    const r = await safeQuery(`
      WITH series AS (
        SELECT generate_series(
          date_trunc('minute', NOW()) - ($1::int - 1) * interval '1 minute',
          date_trunc('minute', NOW()),
          interval '1 minute'
        ) AS minute
      ),
      counts AS (
        SELECT date_trunc('minute', ts) AS minute, COUNT(*)::int AS count
          FROM events
         WHERE ts >= NOW() - ($1::int) * interval '1 minute' ${ipPart}
         GROUP BY 1
      )
      SELECT to_char(s.minute AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI') AS minute,
             COALESCE(c.count, 0) AS count
        FROM series s LEFT JOIN counts c USING (minute)
        ORDER BY s.minute
    `, params);
    res.json(r.rows.map((x) => ({ minute: x.minute, count: Number(x.count) })));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ------------------------------------------------------------------
// Geo + risk endpoints (Stage 7 Layer 2)
// ------------------------------------------------------------------

// HONEYPOT_LAB_LAT/HONEYPOT_LAB_LON — when set, private IPs (lab traffic)
// also appear on the globe at that point with isLab=true. Useful for demos
// where attack traffic comes from LAN (Kali → 192.168.x.x) and the globe
// would otherwise be empty.
const LAB_LAT = process.env.HONEYPOT_LAB_LAT ? Number(process.env.HONEYPOT_LAB_LAT) : null;
const LAB_LON = process.env.HONEYPOT_LAB_LON ? Number(process.env.HONEYPOT_LAB_LON) : null;
const LAB_LABEL = process.env.HONEYPOT_LAB_LABEL || "lab";

app.get("/api/geo/points", async (req, res) => {
  const limit = Math.min(Number(req.query.limit || 500), 5000);
  try {
    // Public IPs with real geolocation.
    const pub = await pool.query(`
      SELECT
        host(src_ip)                   AS ip,
        MAX(geo_country)               AS country,
        MAX(geo_country_code)          AS country_code,
        MAX(geo_city)                  AS city,
        MAX(geo_lat)                   AS lat,
        MAX(geo_lon)                   AS lon,
        COUNT(*)::int                  AS event_count,
        MAX(risk_score)::int           AS max_risk,
        MAX(ts)                        AS last_ts,
        MIN(ts)                        AS first_ts,
        (SELECT event_type
           FROM events e2
          WHERE e2.src_ip = events.src_ip
          GROUP BY event_type
          ORDER BY COUNT(*) DESC LIMIT 1) AS top_event_type
      FROM events
      WHERE src_ip IS NOT NULL
        AND geo_lat IS NOT NULL
        AND geo_lon IS NOT NULL
      GROUP BY src_ip
      ORDER BY MAX(risk_score) DESC, COUNT(*) DESC
      LIMIT $1
    `, [limit]);

    const points = pub.rows.map((r) => ({
      ip:           r.ip,
      country:      r.country,
      countryCode:  r.country_code,
      city:         r.city,
      lat:          Number(r.lat),
      lon:          Number(r.lon),
      eventCount:   r.event_count,
      maxRisk:      r.max_risk,
      tier:         tierFor(r.max_risk),
      lastTs:       r.last_ts,
      firstTs:      r.first_ts,
      topEventType: r.top_event_type,
      isLab:        false,
    }));

    // Private / LAN addresses.
    const priv = await pool.query(`
      SELECT
        host(src_ip)                   AS ip,
        COUNT(*)::int                  AS event_count,
        MAX(risk_score)::int           AS max_risk,
        MAX(ts)                        AS last_ts,
        MIN(ts)                        AS first_ts,
        (SELECT event_type
           FROM events e2
          WHERE e2.src_ip = events.src_ip
          GROUP BY event_type
          ORDER BY COUNT(*) DESC LIMIT 1) AS top_event_type
      FROM events
      WHERE src_ip IS NOT NULL
        AND (geo_lat IS NULL OR geo_lon IS NULL)
      GROUP BY src_ip
      ORDER BY MAX(risk_score) DESC, COUNT(*) DESC
      LIMIT $1
    `, [limit]);

    const local = priv.rows
      .filter((r) => isPrivate(r.ip) || r.ip)         // include everything without geo
      .map((r) => ({
        ip:           r.ip,
        country:      null,
        countryCode:  null,
        city:         null,
        lat:          LAB_LAT,
        lon:          LAB_LON,
        eventCount:   r.event_count,
        maxRisk:      r.max_risk,
        tier:         tierFor(r.max_risk),
        lastTs:       r.last_ts,
        firstTs:      r.first_ts,
        topEventType: r.top_event_type,
        isLab:        true,
      }));

    // Globe gets only public IPs + lab points (if LAB coords are set).
    const onGlobe = [
      ...points,
      ...(LAB_LAT != null && LAB_LON != null ? local : []),
    ];

    res.json({
      lab: (LAB_LAT != null && LAB_LON != null)
        ? { lat: LAB_LAT, lon: LAB_LON, label: LAB_LABEL }
        : null,
      points: onGlobe,
      // Separate list — all local IPs (even without LAB coordinates), so
      // the frontend can show them in the "local sources" card.
      localIps: priv.rows.map((r) => ({
        ip:         r.ip,
        eventCount: r.event_count,
        maxRisk:    r.max_risk,
        tier:       tierFor(r.max_risk),
        lastTs:     r.last_ts,
        topEventType: r.top_event_type,
      })),
    });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get("/api/risk/rules", (_req, res) => {
  // Risk = Likelihood × Impact. Return the formula, both axes and tiers.
  const rules = Object.entries(RISK_RULES)
    .map(([eventType, r]) => ({ eventType, ...r }))
    .sort((a, b) => b.score - a.score);
  res.json({
    formula: {
      definition: "Risk = Likelihood × Impact",
      impact: {
        scale: "1..10",
        meaning: "Potential damage IF this event represents a real attack. " +
                 "1 = no damage (404 hit), 10 = active payload exfil/upload."
      },
      likelihood: {
        scale: "1..10",
        meaning: "Prior probability that this event is a real attack (not bot noise). " +
                 "Calibrated per event type — e.g. suspicious_input has very specific " +
                 "markers (L=9), not_found is caught by any scanner (L=2)."
      },
      tiers: RISK_TIERS,
    },
    tiers: RISK_TIERS,
    rules,
  });
});

// ------------------------------------------------------------------
// LISTEN/NOTIFY collector
// ------------------------------------------------------------------
async function startListener() {
  const listener = getListener();
  let reconnectDelay = 1000;

  async function connectAndListen() {
    try {
      await listener.connect();
      await listener.query("LISTEN hp_event");
      reconnectDelay = 1000;
      console.log("[dashboard] LISTEN hp_event");
    } catch (e) {
      console.error("[dashboard] LISTEN connect failed:", e.message);
      setTimeout(connectAndListen, reconnectDelay);
      reconnectDelay = Math.min(reconnectDelay * 2, 30_000);
    }
  }

  listener.on("notification", async (msg) => {
    if (msg.channel !== "hp_event") return;
    let header;
    try { header = JSON.parse(msg.payload); }
    catch (e) { console.error("[dashboard] bad NOTIFY payload:", e.message); return; }
    try {
      const r = await pool.query("SELECT * FROM events WHERE id=$1", [header.id]);
      const row = r.rows[0];
      if (!row) return;
      const ev = dbRowToEvent(row);
      pushRecent(ev);
      broadcast(ev);
    } catch (e) {
      console.error("[dashboard] hydrate from NOTIFY failed:", e.message);
    }
  });

  listener.on("error", (e) => {
    console.error("[dashboard] listener error:", e.message);
    try { listener.end(); } catch {}
    setTimeout(connectAndListen, reconnectDelay);
  });
  listener.on("end", () => {
    console.error("[dashboard] listener disconnected, reconnecting...");
    setTimeout(connectAndListen, reconnectDelay);
  });

  await connectAndListen();
}

async function preloadRecent() {
  try {
    const r = await pool.query(
      `SELECT * FROM events ORDER BY ts DESC, id DESC LIMIT $1`,
      [Math.min(HISTORY_LIMIT, RECENT_EVENTS_MAX)]
    );
    // recentEvents stores newest-first
    for (const row of r.rows) pushRecent(dbRowToEvent(row));
    console.log(`[dashboard] preloaded ${recentEvents.length} recent events from DB`);
  } catch (e) {
    console.error("[dashboard] preload failed:", e.message);
  }
}

// ------------------------------------------------------------------
// Boot
// ------------------------------------------------------------------
app.listen(DASH_PORT, () => {
  console.log(`[dashboard] http://localhost:${DASH_PORT}`);
});

(async () => {
  try {
    await waitForReady(Number(process.env.PG_WAIT_MS || 30_000));
    // logger.ensureReady may also be running applySchema; wait for it if it's pending
    try { await ensureLoggerInit(); } catch {}
    try {
      const r = await auth.ensureAdmin(ADMIN_USERNAME, ADMIN_PASSWORD);
      if (r.created) console.log(`[auth] bootstrapped admin "${ADMIN_USERNAME}" (default password from ADMIN_PASSWORD env)`);
      else            console.log(`[auth] admin "${ADMIN_USERNAME}" already exists`);
    } catch (e) { console.error("[auth] bootstrap failed:", e.message); }
    // Periodic cleanup of expired sessions.
    setInterval(() => auth.cleanupExpired(), 60 * 60 * 1000).unref?.();
    await preloadRecent();
    await startListener();
  } catch (e) {
    console.error("[dashboard] boot failed:", e.message);
  }
})();
