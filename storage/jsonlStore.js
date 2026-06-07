const fs = require("fs");
const path = require("path");

function ensureDir(filePath) {
  const dir = path.dirname(filePath);
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
}

function getSizeSafe(filePath) {
  try {
    return fs.statSync(filePath).size;
  } catch {
    return 0;
  }
}

function rotateIfNeeded(filePath, maxBytes) {
  if (!maxBytes || maxBytes <= 0) return;
  const size = getSizeSafe(filePath);
  if (size < maxBytes) return;

  const dir = path.dirname(filePath);
  const base = path.basename(filePath, path.extname(filePath));
  const ext = path.extname(filePath) || ".log";
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");
  const rotated = path.join(dir, `${base}.${stamp}${ext}`);

  // Best-effort rotation
  try {
    fs.renameSync(filePath, rotated);
  } catch (e) {
    // If rename fails (e.g., file doesn't exist yet), ignore.
  }
}

/**
 * JSONL store: one JSON object per line.
 * Simple, robust, and perfect for MVP. Reports module can parse it easily.
 */
class JsonlStore {
  constructor({ filePath, maxBytes = 5 * 1024 * 1024 } = {}) {
    this.filePath = filePath || path.join(process.cwd(), "logs", "events.jsonl");
    this.maxBytes = maxBytes;
    ensureDir(this.filePath);
  }

  async write(event) {
    rotateIfNeeded(this.filePath, this.maxBytes);
    const line = JSON.stringify(event) + "\n";
    await fs.promises.appendFile(this.filePath, line, "utf-8");
  }
}

module.exports = { JsonlStore };
