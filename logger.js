
const { pool, applySchema, waitForReady } = require("./db/pool");
const { lookup: geoLookup } = require("./lib/geo");

const FLUSH_BATCH       = Number(process.env.LOG_FLUSH_BATCH || 100);
const FLUSH_INTERVAL_MS = Number(process.env.LOG_FLUSH_INTERVAL_MS || 200);
const BACKOFF_MS        = Number(process.env.LOG_BACKOFF_MS || 2_000);
const QUEUE_HARD_LIMIT  = Number(process.env.LOG_QUEUE_LIMIT || 10_000);

// ----- helpers --------------------------------------------------------------
function pickProtocol(ev) {
  if (ev.protocol) return ev.protocol;

  if (ev.method && ev.path) return "http";
  if (typeof ev.eventType === "string") {
    const t = ev.eventType.toLowerCase();
    if (t.startsWith("ftp_"))    return "ftp";
    if (t.startsWith("telnet_")) return "telnet";
    if (t.startsWith("ssh_"))    return "ssh";
    if (t === "scenario_detected" || t === "session_summary" || t === "cross_protocol_scenario") return "derived";
  }
  return null;
}

function pickIp(ev) {
  return ev.srcIp || ev.src_ip || ev.ip || null;
}

function asJsonb(value) {
  if (value == null) return null;
  return JSON.stringify(value);
}

function asJsonbArray(value) {
  if (value == null) return JSON.stringify([]);
  if (Array.isArray(value)) return JSON.stringify(value);
  return JSON.stringify([value]);
}

function buildRow(ev) {
  const ip = pickIp(ev);
  let geo = null;
  try { geo = geoLookup(ip); } catch { geo = null; }

  return {
    ts:               ev.ts || ev.timestamp || new Date().toISOString(),
    schema_version:   Number(ev.schemaVersion || ev.schema_version || 1),
    protocol:         pickProtocol(ev),
    src_ip:           ip,
    src_port:         ev.srcPort || ev.src_port || null,
    session_id:       ev.sessionId || ev.session_id || null,
    request_id:       ev.requestId || ev.request_id || null,
    event_type:       ev.eventType || ev.event_type || "unknown",
    tags:             asJsonbArray(ev.tags),
    risk_score:       Number(ev.riskScore ?? ev.risk_score ?? 0),
    method:           ev.method || null,
    path:             ev.path || (ev.url ? String(ev.url).split("?")[0] : null),
    status:           ev.status != null ? Number(ev.status) : null,
    query:            asJsonb(ev.query),
    body:             asJsonb(ev.body),
    headers:          asJsonb(ev.headers),
    meta:             asJsonb(ev.meta),
    geo_country:      geo ? (geo.country      || null) : null,
    geo_country_code: geo ? (geo.country_code || null) : null,
    geo_city:         geo ? (geo.city         || null) : null,
    geo_lat:          geo && geo.lat   != null ? geo.lat : null,
    geo_lon:          geo && geo.lon   != null ? geo.lon : null,
    raw:              JSON.stringify(ev),
  };
}

const COLUMNS = [
  "ts", "schema_version", "protocol", "src_ip", "src_port",
  "session_id", "request_id", "event_type", "tags", "risk_score",
  "method", "path", "status", "query", "body", "headers", "meta",
  "geo_country", "geo_country_code", "geo_city", "geo_lat", "geo_lon", "raw",
];

function buildInsertSql(batchSize) {
  const cols = COLUMNS.join(", ");
  const tuples = [];
  const params = [];
  let p = 1;
  for (let i = 0; i < batchSize; i++) {
    const placeholders = COLUMNS.map(() => `$${p++}`);

    placeholders[3] = `${placeholders[3]}::inet`;          // src_ip
    placeholders[8] = `${placeholders[8]}::jsonb`;         // tags
    placeholders[13] = `${placeholders[13]}::jsonb`;       // query
    placeholders[14] = `${placeholders[14]}::jsonb`;       // body
    placeholders[15] = `${placeholders[15]}::jsonb`;       // headers
    placeholders[16] = `${placeholders[16]}::jsonb`;       // meta
    placeholders[22] = `${placeholders[22]}::jsonb`;       // raw
    tuples.push(`(${placeholders.join(", ")})`);
  }
  return {
    text:
      `INSERT INTO events (${cols}) VALUES ${tuples.join(", ")} ` +
      `ON CONFLICT (request_id) WHERE request_id IS NOT NULL DO NOTHING`,
    columns: COLUMNS,
  };
}

// ----- EventLogger ---------------------------------------------------------
class EventLogger {
  constructor() {
    this.queue = [];
    this.flushing = false;
    this.timer = setInterval(() => this._tick().catch(() => {}), FLUSH_INTERVAL_MS);
    this.timer.unref?.();
    this.dropped = 0;
    this.warmedUp = false;
  }

  log(event) {
    if (!event || typeof event !== "object") return;
    if (this.queue.length >= QUEUE_HARD_LIMIT) {
      
      this.queue.splice(0, Math.floor(QUEUE_HARD_LIMIT / 10));
      this.dropped += Math.floor(QUEUE_HARD_LIMIT / 10);
      if (this.dropped % 1000 === 0) {
        console.error(`[logger] queue overflow, dropped=${this.dropped}`);
      }
    }
    this.queue.push(event);
  }

  async _tick() {
    if (this.flushing || this.queue.length === 0) return;
    this.flushing = true;
    try {
      const batch = this.queue.splice(0, FLUSH_BATCH);
      await this._flushBatch(batch);
    } catch (e) {
      console.error("[logger] flush failed:", e.message);
      // backoff
      await new Promise((r) => setTimeout(r, BACKOFF_MS));
    } finally {
      this.flushing = false;
    }
  }

  async _flushBatch(batch) {
    const rows = batch.map(buildRow);
    const { text } = buildInsertSql(rows.length);
    const params = [];
    for (const r of rows) {
      for (const col of COLUMNS) params.push(r[col]);
    }
    await pool.query(text, params);
  }

  async drain(maxMs = 5_000) {
    const started = Date.now();
    while (this.queue.length > 0 && Date.now() - started < maxMs) {
      await this._tick();
      if (this.queue.length > 0) await new Promise((r) => setTimeout(r, 50));
    }
  }
}

let initPromise = null;
function ensureReady() {
  if (initPromise) return initPromise;
  initPromise = (async () => {
    await waitForReady(Number(process.env.PG_WAIT_MS || 30_000));
    await applySchema();
  })();
  return initPromise;
}
ensureReady().catch((e) => {
  console.error("[logger] DB init failed:", e.message);

});

module.exports = { EventLogger, ensureReady };
