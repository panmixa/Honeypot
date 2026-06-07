const express = require("express");
const path = require("path");
const crypto = require("crypto");

require("dotenv").config();

const { buildEvent, makeRequestId } = require("./shared/eventSchema");
const EventTypes = require("./shared/eventTypes");
const { EventLogger } = require("./logger");
const { SessionTracker } = require("./correlation/sessionTracker");

// ---- helpers --------------------------------------------------------------
function parseCookies(cookieHeader = "") {
  const out = {};
  const parts = String(cookieHeader || "").split(";");
  for (const part of parts) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (!k) continue;
    out[k] = decodeURIComponent(v);
  }
  return out;
}

function makeSessionCookie() {
  return crypto
    .randomBytes(18)
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

// ---- factory --------------------------------------------------------------

/**
 * Build the Express app for the HTTP honeypot.
 * @param {object} deps
 * @param {EventLogger} deps.logger Shared event logger (JSONL).
 * @param {SessionTracker} [deps.sessionTracker] Per-session correlation.
 * @param {{ process: (e:any)=>any[] }} [deps.ipTracker] Cross-protocol corr by IP.
 */
function createHttpHoneypotApp({ logger, sessionTracker, ipTracker } = {}) {
  if (!logger) throw new Error("createHttpHoneypotApp: logger is required");

  const app = express();

  const BODY_LIMIT = process.env.BODY_LIMIT || "32kb";
  app.use(express.urlencoded({ extended: true, limit: BODY_LIMIT, parameterLimit: 100 }));
  app.use(express.json({ limit: BODY_LIMIT }));

  app.use((req, res, next) => {
    req.cookies = parseCookies(req.headers.cookie || "");
    if (!req.cookies.hp_sid) {
      const sid = makeSessionCookie();
      res.setHeader("Set-Cookie", `hp_sid=${encodeURIComponent(sid)}; Path=/; HttpOnly; SameSite=Lax`);
      req.cookies.hp_sid = sid;
    }
    next();
  });

  app.use((req, res, next) => {
    req.requestId = makeRequestId();
    next();
  });

  app.use((req, res, next) => {
    const event = buildEvent(req, { requestId: req.requestId });
    logger.log(event);

    if (sessionTracker) {
      const derived = sessionTracker.process(event);
      for (const ev of derived) logger.log(ev);
    }
    if (ipTracker) {
      const derived = ipTracker.process(event);
      for (const ev of derived) logger.log(ev);
    }
    next();
  });

  app.use(express.static(path.join(__dirname, "public")));

  app.get("/", (req, res) => {
    res.sendFile(path.join(__dirname, "public", "index.html"));
  });

  // ---- Decoy endpoints ----
  app.get("/login", (req, res) => {
    res.sendFile(path.join(__dirname, "public", "login.html"));
  });

  app.post("/login", (req, res) => {
    const { username, password } = req.body || {};
    res.status(401).send(`
      <html>
        <body>
          <h3>Invalid username or password</h3>
          <p>(Demo honeypot site.)</p>
          <a href="/login">Back to login</a>
        </body>
      </html>
    `);
  });

  app.get("/search", (req, res) => {
    res.sendFile(path.join(__dirname, "public", "search.html"));
  });

  app.post("/search", (req, res) => {
    const { q } = req.body || {};
    const safeQ = String(q ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
    res.send(`
      <html>
        <body>
          <h1>Search results</h1>
          <p>You searched for: <b>${safeQ}</b></p>
          <p>(This is a test honeypot — results are not real.)</p>
          <a href="/search">New search</a>
        </body>
      </html>
    `);
  });

  app.get("/admin", (req, res) => {
    res.status(403).send(`
      <html>
        <body>
          <h2>403 Forbidden</h2>
          <p>Access denied.</p>
          <p><a href="/login">Login</a></p>
        </body>
      </html>
    `);
  });

  app.get("/upload", (req, res) => {
    res.sendFile(path.join(__dirname, "public", "upload.html"));
  });

  app.post("/upload", (req, res) => {
    const contentLength = Number(req.headers["content-length"] || 0);
    const contentType = req.get("content-type") || "";
    const uploadEvent = buildEvent(req, {
      requestId: req.requestId,
      eventType: EventTypes.UPLOAD_ATTEMPT,
      tags: ["upload_post"],
      meta: { contentLength, contentType },
    });
    logger.log(uploadEvent);
    res.status(200).send(`
      <html>
        <body>
          <h3>File accepted</h3>
          <p>(The file is not actually stored — honeypot demo.)</p>
          <a href="/upload">Back</a>
        </body>
      </html>
    `);
  });

  function apiReply(res, payload, status = 401) {
    res.status(status).json(payload);
  }
  app.get("/api/v1/status", (req, res) => apiReply(res, { ok: false, message: "unauthorized" }, 401));
  app.get("/api/v1/users", (req, res) => apiReply(res, { ok: false, error: "unauthorized" }, 401));
  app.post("/api/v1/auth/login", (req, res) =>
    apiReply(res, { ok: false, error: "invalid_credentials" }, 401)
  );

  app.get("/robots.txt", (req, res) => {
    res.type("text/plain").send(
      [
        "User-agent: *",
        "Disallow: /admin",
        "Disallow: /internal",
        "Disallow: /backup",
        "",
        "# decoy",
        "Disallow: /internal/backup.zip",
        "",
      ].join("\n")
    );
  });

  app.get("/internal/backup.zip", (req, res) => {
    res.status(403).type("text/plain").send("Forbidden");
  });

  app.get("/.env", (req, res) => {
    res.status(403).type("text/plain").send("Forbidden");
  });

  app.get("/wp-login.php", (req, res) => {
    res.status(404).send("Not Found");
  });

  app.use((req, res) => {
    const notFoundEvent = buildEvent(req, {
      requestId: req.requestId,
      eventType: EventTypes.NOT_FOUND,
      tags: ["http_404"],
      meta: { status: 404 },
    });
    logger.log(notFoundEvent);
    res.status(404).send(`
      <html>
        <body>
          <h2>404 Not Found</h2>
          <p>Resource not found.</p>
        </body>
      </html>
    `);
  });

  return app;
}

// ---- Standalone entry (legacy) -------------------------------------------
// `node server.js` still boots an HTTP-only honeypot with its own logger
// and SessionTracker. The orchestrator (index.js) bypasses this block.

if (require.main === module) {
  const PORT = process.env.PORT || 8080;
  const logger = new EventLogger();
  const sessionTracker = new SessionTracker({
    sessionTtlMs: Number(process.env.SESSION_TTL_MS || 30 * 60 * 1000),
  });
  setInterval(() => {
    const summaries = sessionTracker.cleanup();
    for (const ev of summaries) logger.log(ev);
  }, Number(process.env.SESSION_CLEANUP_MS || 60 * 1000)).unref();

  const app = createHttpHoneypotApp({ logger, sessionTracker });
  app.listen(PORT, () => {
    console.log(`HTTP honeypot started on http://localhost:${PORT}`);
    console.log(`Event logs: ${process.env.LOG_PATH || "./logs/events.jsonl"}`);
  });
}

module.exports = { createHttpHoneypotApp };
