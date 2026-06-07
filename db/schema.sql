-- Stage 7 schema. Idempotent: can be re-run on every app start.
--
-- events — single store. Fixed columns for fast SELECTs (top IPs, timeline,
-- filter by event_type / IP). JSONB for fields whose shape depends on the
-- protocol (query, body, headers, meta, tags).
--
-- notify_new_event() trigger sends a notification on the hp_event channel
-- on every INSERT — the dashboard does LISTEN hp_event and pushes to SSE
-- without polling.

CREATE TABLE IF NOT EXISTS events (
  id              BIGSERIAL PRIMARY KEY,
  ts              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  schema_version  INT NOT NULL DEFAULT 1,

  -- Origin
  protocol        TEXT,                  -- 'http' | 'ftp' | 'telnet' | 'ssh' | 'derived'
  src_ip          INET,
  src_port        INT,

  -- Correlation
  session_id      TEXT,
  request_id      TEXT,                  -- unique per source; used for idempotent imports

  -- Event semantics
  event_type      TEXT NOT NULL,
  tags            JSONB NOT NULL DEFAULT '[]'::jsonb,
  risk_score      INT NOT NULL DEFAULT 0,

  -- HTTP fields (NULL for non-HTTP)
  method          TEXT,
  path            TEXT,
  status          INT,

  -- Arbitrary payloads
  query           JSONB,
  body            JSONB,
  headers         JSONB,
  meta            JSONB,

  -- Geolocation (filled in by Node via geoip-lite at INSERT time)
  geo_country      TEXT,
  geo_country_code TEXT,
  geo_city         TEXT,
  geo_lat          DOUBLE PRECISION,
  geo_lon          DOUBLE PRECISION,

  -- Full raw event, in case we later need a field we didn't split out
  raw             JSONB
);

-- Idempotent import from legacy events.jsonl: the same row won't double-insert.
CREATE UNIQUE INDEX IF NOT EXISTS events_request_id_uidx
  ON events (request_id) WHERE request_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS events_ts_idx          ON events (ts DESC);
CREATE INDEX IF NOT EXISTS events_src_ip_idx      ON events (src_ip);
CREATE INDEX IF NOT EXISTS events_event_type_idx  ON events (event_type);
CREATE INDEX IF NOT EXISTS events_session_id_idx  ON events (session_id);
CREATE INDEX IF NOT EXISTS events_protocol_idx    ON events (protocol);
CREATE INDEX IF NOT EXISTS events_geo_cc_idx      ON events (geo_country_code);

-- ----- LISTEN/NOTIFY -------------------------------------------------------
-- The payload is capped at 8000 bytes; row_to_json on a row with large
-- JSONB could easily exceed that. So we only send a small id+metadata
-- (id, ts, src_ip, event_type, risk_score, geo_country_code) — the
-- listener does its own SELECT by id when it needs the full event.
CREATE OR REPLACE FUNCTION notify_new_event() RETURNS trigger AS $$
DECLARE
  payload TEXT;
BEGIN
  payload := json_build_object(
    'id',         NEW.id,
    'ts',         NEW.ts,
    'src_ip',     host(NEW.src_ip),
    'event_type', NEW.event_type,
    'risk_score', NEW.risk_score,
    'session_id', NEW.session_id,
    'protocol',   NEW.protocol,
    'geo_cc',     NEW.geo_country_code
  )::text;
  PERFORM pg_notify('hp_event', payload);
  RETURN NULL;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS events_notify ON events;
CREATE TRIGGER events_notify
  AFTER INSERT ON events
  FOR EACH ROW EXECUTE FUNCTION notify_new_event();

-- ----- Admin auth (Stage 7 Layer 4) ----------------------------------------
-- Storage: username + scrypt hash + salt (single string "scrypt:N:r:p:salt:hash").
-- Sessions — opaque token in the hp_admin cookie; default TTL 7 days.
CREATE TABLE IF NOT EXISTS admins (
  id             BIGSERIAL PRIMARY KEY,
  username       TEXT UNIQUE NOT NULL,
  password_hash  TEXT NOT NULL,
  created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_login_at  TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS admin_sessions (
  token       TEXT PRIMARY KEY,
  admin_id    BIGINT NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at  TIMESTAMPTZ NOT NULL,
  ip          INET,
  user_agent  TEXT
);
CREATE INDEX IF NOT EXISTS admin_sessions_expires_idx ON admin_sessions (expires_at);
