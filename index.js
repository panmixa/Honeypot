require("dotenv").config();

const { EventLogger } = require("./logger");
const { SessionTracker } = require("./correlation/sessionTracker");
const { IpTracker } = require("./correlation/ipTracker");

const { createHttpHoneypotApp } = require("./server");
const { startFtpHoneypot } = require("./protocols/ftp");
const { startTelnetHoneypot } = require("./protocols/telnet");
const { startCowrieAdapter } = require("./adapters/cowrieAdapter");

function envFlag(name, def = false) {
  const v = process.env[name];
  if (v == null) return def;
  return /^(1|true|yes|on)$/i.test(String(v));
}

async function main() {
  const logger = new EventLogger();

  const sessionTracker = new SessionTracker({
    sessionTtlMs: Number(process.env.SESSION_TTL_MS || 30 * 60 * 1000),
  });
  const ipTracker = new IpTracker({
    ttlMs: Number(process.env.IP_TRACKER_TTL_MS || 30 * 60 * 1000),
  });

  // Periodic cleanup — emit SESSION_SUMMARY for expired sessions, prune IPs.
  const cleanupMs = Number(process.env.SESSION_CLEANUP_MS || 60 * 1000);
  const cleanupTimer = setInterval(() => {
    const summaries = sessionTracker.cleanup();
    for (const ev of summaries) logger.log(ev);
    ipTracker.cleanup();
  }, cleanupMs);
  cleanupTimer.unref?.();

  const stoppers = [];
  const enabled = [];

  // -------- HTTP --------
  if (!envFlag("HP_DISABLE_HTTP")) {
    const httpPort = Number(process.env.HTTP_PORT || process.env.PORT || 8080);
    const app = createHttpHoneypotApp({ logger, sessionTracker, ipTracker });
    const httpServer = app.listen(httpPort, () => {
      console.log(`[http]    listening on http://0.0.0.0:${httpPort}`);
    });
    stoppers.push(() => new Promise((res) => httpServer.close(() => res())));
    enabled.push("http");
  }

  // -------- FTP --------
  if (!envFlag("HP_DISABLE_FTP")) {
    try {
      const ftpPort = Number(process.env.FTP_PORT || 2121);
      const ftpServer = await startFtpHoneypot({
        port: ftpPort,
        host: process.env.FTP_HOST || "0.0.0.0",
        logger,
        ipTracker,
      });
      stoppers.push(() => Promise.resolve(ftpServer.close && ftpServer.close()));
      enabled.push("ftp");
    } catch (e) {
      console.error("[ftp]     failed to start:", e.message);
    }
  }

  // -------- Telnet --------
  if (!envFlag("HP_DISABLE_TELNET")) {
    try {
      const telnetPort = Number(process.env.TELNET_PORT || 2323);
      const telnetServer = await startTelnetHoneypot({
        port: telnetPort,
        host: process.env.TELNET_HOST || "0.0.0.0",
        logger,
        ipTracker,
      });
      stoppers.push(
        () => new Promise((res) => telnetServer.close(() => res()))
      );
      enabled.push("telnet");
    } catch (e) {
      console.error("[telnet]  failed to start:", e.message);
    }
  }

  // -------- Cowrie adapter (SSH) --------
  if (!envFlag("HP_DISABLE_COWRIE") && process.env.COWRIE_LOG_FILE) {
    const adapter = startCowrieAdapter({
      logFile: process.env.COWRIE_LOG_FILE,
      logger,
      ipTracker,
      sessionTracker,
    });
    stoppers.push(() => Promise.resolve(adapter.stop && adapter.stop()));
    enabled.push("cowrie-adapter");
  } else if (!envFlag("HP_DISABLE_COWRIE")) {
    console.log("[cowrie]  disabled (set COWRIE_LOG_FILE to enable)");
  }

  // -------- Live dashboard (SSE) --------
  // Side-effecting require: the dashboard module starts its own Express server
  // on DASH_PORT (default 8090). Disable with HP_DISABLE_DASHBOARD=1.
  if (!envFlag("HP_DISABLE_DASHBOARD")) {
    try {
      require("./dashboard/server");
      enabled.push("dashboard");
    } catch (e) {
      console.error("[dashboard] failed to start:", e.message);
    }
  }

  console.log(`Honeypot ready. Active layers: ${enabled.join(", ") || "(none)"}`);

  // ---- Graceful shutdown ----
  let shuttingDown = false;
  async function shutdown(signal) {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`\n[honeypot] received ${signal}, shutting down...`);
    clearInterval(cleanupTimer);
    for (const stop of stoppers) {
      try {
        await stop();
      } catch {}
    }
    // Flush any pending session summaries on the way out.
    try {
      const summaries = sessionTracker.cleanup();
      for (const ev of summaries) logger.log(ev);
    } catch {}
    process.exit(0);
  }
  process.on("SIGINT", () => shutdown("SIGINT"));
  process.on("SIGTERM", () => shutdown("SIGTERM"));
}

main().catch((e) => {
  console.error("Fatal error in orchestrator:", e);
  process.exit(1);
});
