// Stage 6: FTP honeypot.
// Low-interaction: accepts any credentials, exposes a fake virtual filesystem,
// records every command (USER, PASS, LIST, RETR, STOR, ...) into the unified
// JSONL via buildProtocolEvent. Files attackers try to upload are quarantined
// to a separate folder (capped) for later forensic review.

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { Readable } = require("stream");
const { FtpSrv, FileSystem } = require("ftp-srv");

const EventTypes = require("../shared/eventTypes");
const { buildProtocolEvent } = require("../shared/eventSchema");

// ---- Fake virtual filesystem ---------------------------------------------
// We don't actually serve real files. A handful of plausible decoy entries
// satisfy `LIST` and `RETR` so naive scanners feel rewarded.
const FAKE_FILES = {
  "/": [
    { name: "backup", isDirectory: true, size: 0 },
    { name: "public", isDirectory: true, size: 0 },
    { name: "config.txt", isDirectory: false, size: 142 },
    { name: "readme.txt", isDirectory: false, size: 87 },
  ],
  "/backup": [
    { name: "db_dump.sql", isDirectory: false, size: 4421 },
    { name: "site_2024.zip", isDirectory: false, size: 88231 },
  ],
  "/public": [
    { name: "logo.png", isDirectory: false, size: 1842 },
    { name: "index.html", isDirectory: false, size: 1024 },
  ],
};

const FAKE_FILE_CONTENTS = {
  "/config.txt": "# fake config\nhost=127.0.0.1\nuser=svc\npassword=changeme\n",
  "/readme.txt": "Welcome. This server is monitored.\n",
};

function fakeStat(name, isDirectory, size) {
  const now = new Date();
  return {
    name,
    isDirectory: () => !!isDirectory,
    size: Number(size || 0),
    mtime: now,
    atime: now,
    ctime: now,
    birthtime: now,
    mode: isDirectory ? 0o755 : 0o644,
    uid: 1000,
    gid: 1000,
  };
}

function makeFakeFs(emit, sessionKey, srcIp) {
  // Minimal FileSystem subclass exposing the surface ftp-srv calls.
  return new (class extends FileSystem {
    constructor() {
      super(null, { root: "/", cwd: "/" });
    }

    currentDirectory() {
      return this.cwd;
    }

    chdir(p) {
      const target = path.posix.resolve(this.cwd, p || "/");
      const parent = path.posix.dirname(target);
      const base = path.posix.basename(target);
      if (target === "/" || (FAKE_FILES[parent] && FAKE_FILES[parent].some((e) => e.name === base && e.isDirectory))) {
        this.cwd = target;
        emit({
          eventType: EventTypes.FTP_COMMAND,
          method: "CWD",
          path: target,
          meta: { command: "CWD", args: target },
        });
        return Promise.resolve(target);
      }
      // Pretend directory exists anyway — log it but don't move.
      emit({
        eventType: EventTypes.FTP_COMMAND,
        method: "CWD",
        path: target,
        meta: { command: "CWD", args: target, result: "denied" },
      });
      return Promise.reject(Object.assign(new Error("Not a directory"), { code: 550 }));
    }

    list(p) {
      const target = path.posix.resolve(this.cwd, p || ".");
      const entries = FAKE_FILES[target] || [];
      emit({
        eventType: EventTypes.FTP_LIST,
        method: "LIST",
        path: target,
        meta: { command: "LIST", entries: entries.length },
      });
      return Promise.resolve(entries.map((e) => fakeStat(e.name, e.isDirectory, e.size)));
    }

    get(p) {
      const target = path.posix.resolve(this.cwd, p || "/");
      const parent = path.posix.dirname(target);
      const base = path.posix.basename(target);
      const dir = FAKE_FILES[parent] || FAKE_FILES["/"];
      const found = dir.find((e) => e.name === base);
      if (!found) {
        return Promise.reject(Object.assign(new Error("not found"), { code: 550 }));
      }
      return Promise.resolve(fakeStat(found.name, found.isDirectory, found.size));
    }

    read(p) {
      const target = path.posix.resolve(this.cwd, p || "/");
      const data = FAKE_FILE_CONTENTS[target] || `# decoy ${path.posix.basename(target)}\n`;
      emit({
        eventType: EventTypes.FTP_RETR,
        method: "RETR",
        path: target,
        meta: { command: "RETR", bytes: Buffer.byteLength(data) },
      });
      const stream = Readable.from([data]);
      stream.once = stream.once || function () {};
      return Promise.resolve(stream);
    }

    write(p, { append = false } = {}) {
      const target = path.posix.resolve(this.cwd, p || "/upload.bin");
      // ftp-srv expects a writable stream. We accept the bytes (capped) and
      // optionally quarantine the upload for later review.
      const quarantineDir = process.env.FTP_QUARANTINE_DIR
        ? path.resolve(process.env.FTP_QUARANTINE_DIR)
        : null;
      const maxBytes = Number(process.env.FTP_MAX_UPLOAD_BYTES || 256 * 1024); // 256 KB cap
      const captureBuf = [];
      let bytes = 0;
      let truncated = false;

      const { Writable } = require("stream");
      const ws = new Writable({
        write(chunk, _enc, cb) {
          if (truncated) return cb();
          if (bytes + chunk.length > maxBytes) {
            const slice = chunk.slice(0, Math.max(0, maxBytes - bytes));
            if (slice.length) captureBuf.push(slice);
            bytes += slice.length;
            truncated = true;
            return cb();
          }
          captureBuf.push(chunk);
          bytes += chunk.length;
          cb();
        },
      });
      ws.on("finish", () => {
        const buf = Buffer.concat(captureBuf, bytes);
        const sha256 = crypto.createHash("sha256").update(buf).digest("hex");
        let quarantinedTo = null;
        try {
          if (quarantineDir) {
            fs.mkdirSync(quarantineDir, { recursive: true });
            const safeName = `${Date.now()}_${sessionKey}_${path.basename(target).replace(/[^a-zA-Z0-9._-]/g, "_")}`;
            quarantinedTo = path.join(quarantineDir, safeName);
            fs.writeFileSync(quarantinedTo, buf);
          }
        } catch (e) {
          quarantinedTo = `error:${e.code || e.message}`;
        }
        emit({
          eventType: EventTypes.FTP_STOR,
          method: "STOR",
          path: target,
          meta: {
            command: "STOR",
            bytes,
            truncated,
            sha256,
            quarantinedTo,
          },
        });
      });
      return Promise.resolve(ws);
    }

    delete() {
      return Promise.resolve();
    }
    mkdir() {
      return Promise.resolve();
    }
    rename() {
      return Promise.resolve();
    }
    chmod() {
      return Promise.resolve();
    }
    getUniqueName() {
      return `upload-${Date.now()}.bin`;
    }
  })();
}

// ---- FTP server -----------------------------------------------------------

function startFtpHoneypot({ port = 2121, host = "0.0.0.0", logger, ipTracker }) {
  const url = `ftp://${host}:${port}`;
  const ftp = new FtpSrv({
    url,
    pasv_url: process.env.FTP_PASV_URL || "127.0.0.1",
    pasv_min: Number(process.env.FTP_PASV_MIN || 21000),
    pasv_max: Number(process.env.FTP_PASV_MAX || 21100),
    anonymous: false,
    greeting: ["220 ProFTPD 1.3.5 Server ready."],
    log: { fatal: () => {}, error: () => {}, warn: () => {}, info: () => {}, debug: () => {}, trace: () => {}, child: () => ({ fatal: () => {}, error: () => {}, warn: () => {}, info: () => {}, debug: () => {}, trace: () => {}, child() { return this; } }) },
  });

  function emitForConnection(srcIp, sessionKey, ev) {
    const event = buildProtocolEvent({
      protocol: "ftp",
      srcIp,
      sessionKey,
      ...ev,
    });
    logger.log(event);
    if (ipTracker) {
      const derived = ipTracker.process(event);
      for (const d of derived) logger.log(d);
    }
  }

  ftp.on("login", ({ connection, username, password }, resolve, reject) => {
    const srcIp = (connection.ip || "").replace(/^::ffff:/, "");
    const sessionKey = (connection.id || crypto.randomBytes(8).toString("hex")).slice(0, 32);

    emitForConnection(srcIp, sessionKey, {
      eventType: EventTypes.FTP_LOGIN_ATTEMPT,
      method: "USER/PASS",
      meta: {
        username: String(username || "").slice(0, 128),
        password: String(password || "").slice(0, 128),
      },
    });

    // Honeypot policy: accept everything (this is the lure).
    emitForConnection(srcIp, sessionKey, {
      eventType: EventTypes.FTP_LOGIN_SUCCESS,
      method: "USER/PASS",
      meta: {
        username: String(username || "").slice(0, 128),
      },
    });

    resolve({
      fs: makeFakeFs((ev) => emitForConnection(srcIp, sessionKey, ev), sessionKey, srcIp),
      cwd: "/",
    });
  });

  ftp.on("client-error", ({ connection, context, error }) => {
    // Don't crash on weird clients; just record briefly.
    const srcIp = (connection?.ip || "").replace(/^::ffff:/, "");
    emitForConnection(srcIp, "err", {
      eventType: EventTypes.FTP_COMMAND,
      method: "ERROR",
      meta: { command: context, error: String(error?.message || error).slice(0, 200) },
    });
  });

  ftp.on("disconnect", ({ connection }) => {
    const srcIp = (connection?.ip || "").replace(/^::ffff:/, "");
    const sessionKey = (connection?.id || "").slice(0, 32) || "unknown";
    emitForConnection(srcIp, sessionKey, {
      eventType: EventTypes.FTP_DISCONNECT,
      method: "QUIT",
    });
  });

  return ftp.listen().then(() => {
    console.log(`FTP honeypot listening on ftp://${host}:${port}`);
    return ftp;
  });
}

module.exports = { startFtpHoneypot };
