const crypto = require("crypto");
const EventTypes = require("./eventTypes");

// Small helper to avoid logging huge bodies/queries
function limitObject(obj, maxKeys = 50, maxString = 2000) {
  if (!obj || typeof obj !== "object") return obj;
  const out = {};
  let count = 0;
  for (const [k, v] of Object.entries(obj)) {
    if (count >= maxKeys) break;
    if (typeof v === "string") out[k] = v.slice(0, maxString);
    else if (typeof v === "number" || typeof v === "boolean" || v === null) out[k] = v;
    else if (Array.isArray(v)) out[k] = v.slice(0, 50);
    else if (typeof v === "object") out[k] = "[object]";
    else out[k] = String(v).slice(0, maxString);
    count++;
  }
  return out;
}

function pickHeaders(req) {
  return {
    host: req.get("host") || "",
    "user-agent": req.get("user-agent") || "",
    referer: req.get("referer") || "",
    accept: req.get("accept") || "",
    "content-type": req.get("content-type") || "",
  };
}

function makeRequestId() {
  // 16 bytes -> 32 hex chars; good enough for correlation in logs
  return crypto.randomBytes(16).toString("hex");
}

function computeSessionId(req) {
  // Prefer cookie only if it matches expected format (hex).
  const cookieSid =
    req.cookies && typeof req.cookies.hp_sid === "string" ? req.cookies.hp_sid.trim() : "";

  // Accept only hex cookies (prevents random/base64-like ids from breaking correlation)
  if (cookieSid && /^[a-f0-9]{12,64}$/i.test(cookieSid)) {
    return cookieSid.slice(0, 64);
  }

  // Fallback: stable hash by (ip + user-agent)
  const ip =
    (req.headers["x-forwarded-for"] || "").split(",")[0].trim() ||
    req.socket?.remoteAddress ||
    "";
  const ua = req.get("user-agent") || "";
  const key = `${ip}|${ua}`;
  return crypto.createHash("sha256").update(key).digest("hex").slice(0, 24);
}

// Very conservative heuristics; we are NOT writing an attack tool.
// These patterns are only used to label incoming traffic for reporting.
//
// Important: detection runs before persistence, but we never feed raw bodies
// into JSON.stringify — they could be large. Instead, scan the size-bounded
// view produced by limitObject().
const SUSPICIOUS_PATTERNS = [
  "../",
  "%2e%2e%2f",
  "<script",
  "union select",
  " or 1=1",
  "sleep(",
  "information_schema",
  "xp_cmdshell",
];

function detectSuspiciousInput(req) {
  let hay;
  try {
    hay = JSON.stringify({
      q: limitObject(req.query),
      b: limitObject(req.body),
    });
  } catch {
    return false;
  }
  hay = hay.toLowerCase();
  return SUSPICIOUS_PATTERNS.some((p) => hay.includes(p));
}

function isCommonProbePath(pathname = "") {
  const p = String(pathname || "").toLowerCase();
  const common = [
    "/.env",
    "/wp-login.php",
    "/wp-admin",
    "/phpmyadmin",
    "/pma",
    "/admin.php",
    "/cgi-bin",
    "/actuator",
    "/server-status",
    "/.git",
    "/config",
  ];
  if (common.some((x) => p === x || p.startsWith(x + "/"))) return true;

  // common file probes
  if (p.endsWith(".php") || p.endsWith(".bak") || p.endsWith(".old") || p.endsWith(".zip")) return true;
  return false;
}

function detectEventType(req) {
  const path = req.path || "";
  const method = (req.method || "").toUpperCase();

  // Decoy endpoints first (the "honeypot" focus)
  if ((path === "/login" || path === "/login.php") && method === "POST") return EventTypes.LOGIN_ATTEMPT;
  if (path === "/search" && method === "POST") return EventTypes.SEARCH_QUERY;
  if (path === "/admin" || path === "/admin/") return EventTypes.ADMIN_PROBE;
  if (path === "/upload" && method === "POST") return EventTypes.UPLOAD_ATTEMPT;
  if (path === "/robots.txt") return EventTypes.ROBOTS_ACCESS;
  if (path.startsWith("/api/")) return EventTypes.API_PROBE;

  // Recon/probing for typical sensitive resources
  if (isCommonProbePath(path)) return EventTypes.COMMON_PROBE;

  // Heuristic label (safe)
  if (detectSuspiciousInput(req)) return EventTypes.SUSPICIOUS_INPUT;

  // 404 is assigned in the response middleware; here we default.
  return EventTypes.GENERIC_REQUEST;
}

function detectBaseTags(req, eventType) {
  const tags = [];
  tags.push("http");

  if (req.secure) tags.push("https");

  const ct = (req.get("content-type") || "").toLowerCase();
  if (ct.includes("json")) tags.push("json");
  if (ct.includes("x-www-form-urlencoded")) tags.push("form");
  if (ct.includes("multipart")) tags.push("multipart");

  if (eventType === EventTypes.ADMIN_PROBE) tags.push("decoy_admin");
  if (eventType === EventTypes.LOGIN_ATTEMPT) tags.push("decoy_login");
  if (eventType === EventTypes.UPLOAD_ATTEMPT) tags.push("decoy_upload");
  if (eventType === EventTypes.API_PROBE) tags.push("decoy_api");
  if (eventType === EventTypes.ROBOTS_ACCESS) tags.push("robots");
  if (eventType === EventTypes.COMMON_PROBE) tags.push("recon_common");
  if (eventType === EventTypes.SUSPICIOUS_INPUT) tags.push("suspicious");

  return tags;
}

// Stage 7 refined: Risk = Likelihood × Impact.
// Each axis is an independent 1..10 scale:
//   * IMPACT — potential damage IF this event is actually an attack
//     (from not_found = 1 up to ssh_file_download = 10).
//   * BASE_LIKELIHOOD — prior probability that this event is NOT scanner noise
//     but real attack activity (suspicious_input has very specific markers,
//     L=9; not_found is caught by any bot, L=2).
// risk_score = I × L fits 0..100 and aligns with the tier thresholds:
//    1..19   low      (noise / recon)
//    20..39  medium   (active probing)
//    40..69  high     (attack / attempt)
//    70..100 critical (successful intrusion)

const IMPACT = Object.freeze({
  [EventTypes.NOT_FOUND]:                  1,
  [EventTypes.FTP_DISCONNECT]:              1,
  [EventTypes.TELNET_DISCONNECT]:           1,
  [EventTypes.SSH_DISCONNECT]:              1,
  [EventTypes.ROBOTS_ACCESS]:               2,
  [EventTypes.FTP_CONNECT]:                 2,
  [EventTypes.TELNET_CONNECT]:              3,
  [EventTypes.SSH_CONNECT]:                 3,
  [EventTypes.API_PROBE]:                   3,
  [EventTypes.COMMON_PROBE]:                3,
  [EventTypes.ADMIN_PROBE]:                 4,
  [EventTypes.LOGIN_ATTEMPT]:               4,
  [EventTypes.FTP_LOGIN_ATTEMPT]:           4,
  [EventTypes.FTP_COMMAND]:                 4,
  [EventTypes.FTP_LIST]:                    4,
  [EventTypes.TELNET_LOGIN_ATTEMPT]:        5,
  [EventTypes.SSH_LOGIN_ATTEMPT]:           5,
  [EventTypes.UPLOAD_ATTEMPT]:              5,
  [EventTypes.SUSPICIOUS_INPUT]:            6,
  [EventTypes.SSH_COMMAND]:                 7,
  [EventTypes.TELNET_COMMAND]:              7,
  [EventTypes.FTP_RETR]:                    7,
  [EventTypes.FTP_LOGIN_SUCCESS]:           7,
  [EventTypes.TELNET_LOGIN_SUCCESS]:        8,
  [EventTypes.SSH_LOGIN_SUCCESS]:           9,
  [EventTypes.FTP_STOR]:                    9,
  [EventTypes.CROSS_PROTOCOL_SCENARIO]:     9,
  [EventTypes.SSH_FILE_DOWNLOAD]:          10,
});

const BASE_LIKELIHOOD = Object.freeze({
  [EventTypes.NOT_FOUND]:                  2,
  [EventTypes.ROBOTS_ACCESS]:               3,
  [EventTypes.API_PROBE]:                   4,
  [EventTypes.COMMON_PROBE]:                5,
  [EventTypes.LOGIN_ATTEMPT]:               6,
  [EventTypes.ADMIN_PROBE]:                 6,
  [EventTypes.UPLOAD_ATTEMPT]:              7,
  [EventTypes.SUSPICIOUS_INPUT]:            9,
  [EventTypes.FTP_DISCONNECT]:              3,
  [EventTypes.FTP_CONNECT]:                 4,
  [EventTypes.FTP_COMMAND]:                 6,
  [EventTypes.FTP_LIST]:                    6,
  [EventTypes.FTP_LOGIN_ATTEMPT]:           7,
  [EventTypes.FTP_RETR]:                    8,
  [EventTypes.FTP_LOGIN_SUCCESS]:           9,
  [EventTypes.FTP_STOR]:                    9,
  [EventTypes.TELNET_DISCONNECT]:           3,
  [EventTypes.TELNET_CONNECT]:              8,
  [EventTypes.TELNET_LOGIN_ATTEMPT]:        9,
  [EventTypes.TELNET_COMMAND]:              9,
  [EventTypes.TELNET_LOGIN_SUCCESS]:        9,
  [EventTypes.SSH_DISCONNECT]:              3,
  [EventTypes.SSH_CONNECT]:                 7,
  [EventTypes.SSH_LOGIN_ATTEMPT]:           9,
  [EventTypes.SSH_COMMAND]:                 9,
  [EventTypes.SSH_LOGIN_SUCCESS]:          10,
  [EventTypes.SSH_FILE_DOWNLOAD]:          10,
  [EventTypes.CROSS_PROTOCOL_SCENARIO]:    10,
});

// Per-event rationale shown in the risk panel as the "why" column.
const WHY = Object.freeze({
  [EventTypes.NOT_FOUND]:            "Hit a non-existent path — typical scanner noise.",
  [EventTypes.ROBOTS_ACCESS]:         "Read robots.txt — looking for hidden paths.",
  [EventTypes.API_PROBE]:             "Probing /api/v1/* — automated tool hunting for open APIs.",
  [EventTypes.COMMON_PROBE]:          "Walking a common decoy list (/.env, /wp-login.php, ...).",
  [EventTypes.LOGIN_ATTEMPT]:         "Submitted credentials to the decoy /login form.",
  [EventTypes.ADMIN_PROBE]:           "Targeted admin paths: /admin, /wp-admin, etc.",
  [EventTypes.UPLOAD_ATTEMPT]:        "POST /upload — may be carrying a webshell.",
  [EventTypes.SUSPICIOUS_INPUT]:      "SQLi / XSS / path-traversal markers in path/params/body.",
  [EventTypes.FTP_DISCONNECT]:        "Connection closed.",
  [EventTypes.FTP_CONNECT]:           "Established TCP to FTP — recon even without a login.",
  [EventTypes.FTP_COMMAND]:           "Sending FTP commands (PWD, CWD, TYPE, ...).",
  [EventTypes.FTP_LIST]:              "LIST/NLST — enumerating contents.",
  [EventTypes.FTP_LOGIN_ATTEMPT]:     "Trying to log in (any user/password).",
  [EventTypes.FTP_RETR]:              "RETR — downloading a file from the honeypot.",
  [EventTypes.FTP_LOGIN_SUCCESS]:     "Logged in — we accept any credentials.",
  [EventTypes.FTP_STOR]:              "STOR — uploading a file (potential malware payload).",
  [EventTypes.TELNET_DISCONNECT]:     "Connection closed.",
  [EventTypes.TELNET_CONNECT]:        "Connected to telnet — almost always an IoT botnet.",
  [EventTypes.TELNET_LOGIN_ATTEMPT]:  "Trying root/admin/123456 — classic Mirai pattern.",
  [EventTypes.TELNET_COMMAND]:        "Running commands in the fake shell after \"login\".",
  [EventTypes.TELNET_LOGIN_SUCCESS]:  "Got access — next step is usually wget/curl payload.",
  [EventTypes.SSH_DISCONNECT]:        "SSH session closed.",
  [EventTypes.SSH_CONNECT]:           "Connected to the SSH honeypot.",
  [EventTypes.SSH_LOGIN_ATTEMPT]:     "SSH credential brute-force.",
  [EventTypes.SSH_COMMAND]:           "Command in the Cowrie shell (uname, wget, history, ...).",
  [EventTypes.SSH_LOGIN_SUCCESS]:     "SSH login succeeded — the hottest signal.",
  [EventTypes.SSH_FILE_DOWNLOAD]:     "Cowrie saved a payload the attacker tried to download.",
  [EventTypes.CROSS_PROTOCOL_SCENARIO]:"Same IP touched multiple protocols, or chained recon → brute → post-auth.",
});

const GROUP_OF = Object.freeze({
  [EventTypes.NOT_FOUND]: "http", [EventTypes.ROBOTS_ACCESS]: "http",
  [EventTypes.API_PROBE]: "http", [EventTypes.COMMON_PROBE]: "http",
  [EventTypes.LOGIN_ATTEMPT]: "http", [EventTypes.ADMIN_PROBE]: "http",
  [EventTypes.UPLOAD_ATTEMPT]: "http", [EventTypes.SUSPICIOUS_INPUT]: "http",
  [EventTypes.FTP_DISCONNECT]: "ftp", [EventTypes.FTP_CONNECT]: "ftp",
  [EventTypes.FTP_COMMAND]: "ftp", [EventTypes.FTP_LIST]: "ftp",
  [EventTypes.FTP_LOGIN_ATTEMPT]: "ftp", [EventTypes.FTP_RETR]: "ftp",
  [EventTypes.FTP_LOGIN_SUCCESS]: "ftp", [EventTypes.FTP_STOR]: "ftp",
  [EventTypes.TELNET_DISCONNECT]: "telnet", [EventTypes.TELNET_CONNECT]: "telnet",
  [EventTypes.TELNET_LOGIN_ATTEMPT]: "telnet", [EventTypes.TELNET_COMMAND]: "telnet",
  [EventTypes.TELNET_LOGIN_SUCCESS]: "telnet",
  [EventTypes.SSH_DISCONNECT]: "ssh", [EventTypes.SSH_CONNECT]: "ssh",
  [EventTypes.SSH_LOGIN_ATTEMPT]: "ssh", [EventTypes.SSH_COMMAND]: "ssh",
  [EventTypes.SSH_LOGIN_SUCCESS]: "ssh", [EventTypes.SSH_FILE_DOWNLOAD]: "ssh",
  [EventTypes.CROSS_PROTOCOL_SCENARIO]: "derived",
});

const RISK_TIERS = Object.freeze([
  { name: "low",      label: "Noise / recon",     max: 19,  color: "#5fb3a1" },
  { name: "medium",   label: "Active probing",    max: 39,  color: "#e0b243" },
  { name: "high",     label: "Attack / attempt",  max: 69,  color: "#e08743" },
  { name: "critical", label: "Successful intrusion", max: 100, color: "#e0434b" },
]);

function tierFor(score) {
  for (const t of RISK_TIERS) if (score <= t.max) return t.name;
  return RISK_TIERS[RISK_TIERS.length - 1].name;
}

// Derived table: where we used to expose just a flat score, we now expose both axes.
const RISK_RULES = Object.freeze(
  Object.fromEntries(
    Object.keys(IMPACT).map((et) => {
      const I = IMPACT[et];
      const L = BASE_LIKELIHOOD[et] || 1;
      const score = I * L;
      return [et, {
        impact: I,
        likelihood: L,
        score,
        tier: tierFor(score),
        group: GROUP_OF[et] || "other",
        why: WHY[et] || "",
      }];
    })
  )
);

function computeRiskScore(eventType) {
  const r = RISK_RULES[eventType];
  return r ? r.score : 2;   // 1 (impact) × 2 (baseline scanner-noise likelihood)
}

function getRiskBreakdown(eventType) {
  const r = RISK_RULES[eventType];
  if (r) return { impact: r.impact, likelihood: r.likelihood, score: r.score, tier: r.tier };
  return { impact: 1, likelihood: 2, score: 2, tier: "low" };
}

// ----------------------------------------------------------------------------
// Stage 6: protocol-agnostic event builder.
// HTTP events still go through buildEvent(req, ...). Other protocols
// (FTP, Telnet, SSH-via-Cowrie) call buildProtocolEvent({ ... }) directly.
// The returned shape is intentionally identical to the HTTP event shape so
// the reporter, dashboard, and correlation layers work uniformly.
// ----------------------------------------------------------------------------
function computeProtocolSessionId({ protocol, srcIp, sessionKey }) {
  if (sessionKey && /^[a-zA-Z0-9_-]{6,128}$/.test(sessionKey)) {
    return `${protocol}:${sessionKey}`.slice(0, 128);
  }
  const key = `${protocol}|${srcIp || "unknown"}`;
  return crypto.createHash("sha256").update(key).digest("hex").slice(0, 24);
}

function buildProtocolEvent(input = {}) {
  const protocol = String(input.protocol || "unknown").toLowerCase();
  const eventType = input.eventType || `${protocol}_event`;
  const srcIp = String(input.srcIp || "");

  const baseTags = [protocol];
  if (eventType.endsWith("_login_attempt")) baseTags.push("auth", "login_attempt");
  if (eventType.endsWith("_login_success")) baseTags.push("auth", "login_success");
  if (eventType.endsWith("_command")) baseTags.push("post_auth", "command");
  if (eventType.endsWith("_file_download")) baseTags.push("post_auth", "download");
  if (eventType.endsWith("_stor")) baseTags.push("post_auth", "upload");
  if (eventType.endsWith("_retr")) baseTags.push("post_auth", "download");

  const overrideTags = Array.isArray(input.tags) ? input.tags : [];
  const tags = Array.from(new Set([...baseTags, ...overrideTags])).slice(0, 50);

  const sessionId = input.sessionId || computeProtocolSessionId({
    protocol,
    srcIp,
    sessionKey: input.sessionKey,
  });

  return {
    schemaVersion: 1,
    ts: input.ts || new Date().toISOString(),
    requestId: input.requestId || makeRequestId(),
    sessionId,
    srcIp,
    // For non-HTTP events we use the protocol verb as method and the
    // command (or empty) as path so existing reports/dashboards still render.
    method: String(input.method || protocol.toUpperCase()),
    path: String(input.path || ""),
    query: limitObject(input.query || {}),
    body: limitObject(input.body || {}),
    headers: {
      host: "",
      "user-agent": String(input.clientId || ""),
      referer: "",
      accept: "",
      "content-type": "",
    },
    eventType,
    riskScore: input.riskScore ?? computeRiskScore(eventType),
    tags,
    meta: {
      protocol,
      ...(input.meta && typeof input.meta === "object" ? input.meta : {}),
    },
  };
}

/**
 * Build a normalized Event object to store.
 * This is the single source of truth for the event format (Stage 1/2).
 */
function buildEvent(req, overrides = {}) {
  const srcIp =
    (req.headers["x-forwarded-for"] || "").split(",")[0].trim() ||
    req.socket?.remoteAddress ||
    "";

  const eventType = overrides.eventType || detectEventType(req);
  const baseTags = detectBaseTags(req, eventType);

  // Merge tags (base + overrides) and dedupe
  const mergedTags = [...baseTags, ...(Array.isArray(overrides.tags) ? overrides.tags : [])];
  const tags = Array.from(new Set(mergedTags)).slice(0, 50);

  const event = {
    schemaVersion: 1,
    ts: new Date().toISOString(),
    requestId: overrides.requestId || makeRequestId(),
    sessionId: overrides.sessionId || computeSessionId(req),
    srcIp,
    method: req.method,
    path: req.path,
    query: limitObject(req.query),
    body: limitObject(req.body),
    headers: pickHeaders(req),
    eventType,
    riskScore: overrides.riskScore ?? computeRiskScore(eventType),
    tags,
    meta: overrides.meta && typeof overrides.meta === "object" ? overrides.meta : {},
  };

  return event;
}

module.exports = {
  buildEvent,
  buildProtocolEvent,
  detectEventType,
  computeRiskScore,
  getRiskBreakdown,
  makeRequestId,
  computeSessionId,
  computeProtocolSessionId,
  limitObject,
  RISK_RULES,
  RISK_TIERS,
  IMPACT,
  BASE_LIKELIHOOD,
  tierFor,
};
