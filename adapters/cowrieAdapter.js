// Stage 6: Cowrie -> unified event-stream adapter.
//
// Cowrie writes one JSON object per line to its own log
// (typically /cowrie/var/log/cowrie/cowrie.json). We tail that file with a
// lightweight polling loop (Windows-friendly, no fs.watch surprises) and
// translate each Cowrie event into our event schema, so the dashboard,
// reporter, and correlation layer treat SSH sessions exactly like FTP/HTTP.
//
// Cowrie eventid -> our eventType
//
//   cowrie.session.connect        -> SSH_CONNECT
//   cowrie.login.success          -> SSH_LOGIN_SUCCESS
//   cowrie.login.failed           -> SSH_LOGIN_ATTEMPT (with success=false)
//   cowrie.command.input          -> SSH_COMMAND
//   cowrie.session.file_download  -> SSH_FILE_DOWNLOAD
//   cowrie.session.closed         -> SSH_DISCONNECT
//
// Anything else is dropped (we keep the schema tight). Cowrie's own session id
// is preserved as sessionKey so per-session correlation in our SessionTracker
// works the same way as for HTTP/FTP/Telnet.

const fs = require("fs");
const path = require("path");

const EventTypes = require("../shared/eventTypes");
const { buildProtocolEvent } = require("../shared/eventSchema");

const COWRIE_TO_EVENT_TYPE = {
  "cowrie.session.connect": EventTypes.SSH_CONNECT,
  "cowrie.login.success": EventTypes.SSH_LOGIN_SUCCESS,
  "cowrie.login.failed": EventTypes.SSH_LOGIN_ATTEMPT,
  "cowrie.command.input": EventTypes.SSH_COMMAND,
  "cowrie.session.file_download": EventTypes.SSH_FILE_DOWNLOAD,
  "cowrie.session.file_upload": EventTypes.SSH_FILE_DOWNLOAD,
  "cowrie.session.closed": EventTypes.SSH_DISCONNECT,
};

function mapCowrieEvent(raw) {
  if (!raw || typeof raw !== "object") return null;
  const cowrieId = String(raw.eventid || "");
  const mapped = COWRIE_TO_EVENT_TYPE[cowrieId];
  if (!mapped) return null;

  const srcIp = String(raw.src_ip || raw.srcIp || "").trim();
  const sessionKey = String(raw.session || "").slice(0, 64);

  // Build per-event meta. We deliberately keep it small.
  const meta = { protocol: "ssh", cowrieEventId: cowrieId };
  if (raw.username) meta.username = String(raw.username).slice(0, 128);
  if (raw.password) meta.password = String(raw.password).slice(0, 128);
  if (cowrieId === "cowrie.login.failed") meta.success = false;
  if (cowrieId === "cowrie.login.success") meta.success = true;
  if (raw.input) meta.command = String(raw.input).slice(0, 1024);
  if (raw.url) meta.url = String(raw.url).slice(0, 512);
  if (raw.outfile) meta.outfile = String(raw.outfile).slice(0, 256);
  if (raw.shasum) meta.sha256 = String(raw.shasum);
  if (raw.duration != null) meta.durationSec = Number(raw.duration) || 0;

  return buildProtocolEvent({
    protocol: "ssh",
    srcIp,
    sessionKey,
    ts: raw.timestamp || undefined,
    eventType: mapped,
    method: cowrieId.replace("cowrie.", "").toUpperCase(),
    path: raw.input ? String(raw.input).split(/\s+/)[0] : "",
    meta,
  });
}

/**
 * Tail a JSONL file with a polling loop that survives rotation.
 * @param {string} filePath
 * @param {(line: string) => void} onLine
 * @param {{ pollMs?: number }} opts
 */
function tailJsonl(filePath, onLine, opts = {}) {
  const pollMs = Number(opts.pollMs || process.env.COWRIE_POLL_MS || 500);
  let fd = null;
  let inode = -1;
  let position = 0;
  let buffer = "";
  let stopped = false;

  function open() {
    try {
      const st = fs.statSync(filePath);
      // Open and seek to end on first attach so we don't replay history.
      fd = fs.openSync(filePath, "r");
      inode = st.ino;
      position = st.size;
    } catch (e) {
      fd = null;
    }
  }

  function readChunk() {
    if (!fd) return;
    let st;
    try {
      st = fs.fstatSync(fd);
    } catch {
      try { fs.closeSync(fd); } catch {}
      fd = null;
      return;
    }
    // File truncated/rotated -> reopen at 0.
    if (st.size < position) position = 0;
    if (st.size === position) return;

    const len = Math.min(st.size - position, 1024 * 1024);
    const buf = Buffer.alloc(len);
    try {
      const read = fs.readSync(fd, buf, 0, len, position);
      position += read;
      buffer += buf.slice(0, read).toString("utf8");
    } catch {
      try { fs.closeSync(fd); } catch {}
      fd = null;
      return;
    }

    let nl;
    while ((nl = buffer.indexOf("\n")) !== -1) {
      const line = buffer.slice(0, nl);
      buffer = buffer.slice(nl + 1);
      if (line.trim()) {
        try {
          onLine(line);
        } catch (e) {
          // Don't crash the tailer on a single bad line.
        }
      }
    }
  }

  function tick() {
    if (stopped) return;
    if (!fd) {
      open();
    } else {
      try {
        const st = fs.statSync(filePath);
        if (st.ino !== inode) {
          // Rotated: reopen.
          try { fs.closeSync(fd); } catch {}
          fd = null;
          open();
        }
      } catch {
        try { fs.closeSync(fd); } catch {}
        fd = null;
      }
    }
    readChunk();
  }

  const timer = setInterval(tick, pollMs);
  timer.unref?.();

  return {
    stop() {
      stopped = true;
      clearInterval(timer);
      if (fd) {
        try { fs.closeSync(fd); } catch {}
      }
    },
  };
}

/**
 * Start the Cowrie adapter.
 * @param {{ logFile: string, logger: any, ipTracker?: any, sessionTracker?: any }} opts
 */
function startCowrieAdapter({ logFile, logger, ipTracker, sessionTracker }) {
  if (!logFile) {
    console.warn("[cowrie] COWRIE_LOG_FILE not set; adapter disabled");
    return { stop() {} };
  }

  const resolved = path.resolve(logFile);
  console.log(`[cowrie] tailing ${resolved}`);

  return tailJsonl(resolved, (line) => {
    let raw;
    try {
      raw = JSON.parse(line);
    } catch {
      return;
    }
    const event = mapCowrieEvent(raw);
    if (!event) return;
    logger.log(event);
    if (sessionTracker) {
      for (const d of sessionTracker.process(event)) logger.log(d);
    }
    if (ipTracker) {
      for (const d of ipTracker.process(event)) logger.log(d);
    }
  });
}

module.exports = { startCowrieAdapter, mapCowrieEvent };
