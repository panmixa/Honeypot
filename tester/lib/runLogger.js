const fs = require('fs');
const path = require('path');

function nowIso() { return new Date().toISOString(); }

class Logger {
  constructor({ logDir, verbose }) {
    this.logDir = logDir;
    this.verbose = verbose;
    fs.mkdirSync(logDir, { recursive: true });
    this.textLogPath = path.join(logDir, 'tester.log');
    this.runsPath = path.join(logDir, 'runs.jsonl');
    this.runId = null;
    this.startTs = null;
  }

  _appendText(line) {
    fs.appendFileSync(this.textLogPath, line + '\n', 'utf-8');
  }

  _appendJsonl(obj) {
    fs.appendFileSync(this.runsPath, JSON.stringify(obj) + '\n', 'utf-8');
  }

  info(msg, extra) {
    const line = `[${nowIso()}] ${msg}${extra ? ' ' + JSON.stringify(extra) : ''}`;
    this._appendText(line);
    if (this.verbose) console.log(line);
  }

  async startRun(meta) {
    this.runId = 'run_' + Date.now();
    this.startTs = Date.now();
    const rec = { ts: nowIso(), type: 'run_start', runId: this.runId, meta };
    this._appendJsonl(rec);
    this.info(`RUN START ${this.runId}`, meta);
  }

  async finishRun({ status, error }) {
    const durMs = this.startTs ? (Date.now() - this.startTs) : null;
    const rec = { ts: nowIso(), type: 'run_end', runId: this.runId, status, durMs, error: error || null };
    this._appendJsonl(rec);
    this.info(`RUN END ${this.runId} status=${status} durMs=${durMs}`, error ? { error } : null);
  }
}

module.exports = { Logger };
