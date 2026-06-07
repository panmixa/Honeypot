const crypto = require("crypto");
const EventTypes = require("../shared/eventTypes");

/**
 * Stage 3: Correlation / session tracking.
 * - Keeps lightweight in-memory state per sessionId
 * - Detects high-level "scenarios" (chains of actions)
 * - Emits derived events: scenario_detected, session_summary
 *
 * IMPORTANT: This module is for *defensive observation and reporting*.
 * It does NOT generate attacks, payloads, or exploit logic.
 */

function nowMs() {
  return Date.now();
}

function makeId() {
  return crypto.randomBytes(16).toString("hex");
}

function iso(tsMs) {
  return new Date(tsMs).toISOString();
}

function uniqSize(arr) {
  return new Set(arr).size;
}

class SessionTracker {
  /**
   * @param {object} opts
   * @param {number} [opts.sessionTtlMs]  How long to keep inactive sessions
   * @param {number} [opts.maxEventsPerSession] Cap stored recent events (memory safety)
   */
  constructor(opts = {}) {
    this.sessionTtlMs = Number(opts.sessionTtlMs || 30 * 60 * 1000); // 30 min
    this.maxEventsPerSession = Number(opts.maxEventsPerSession || 200);

    /** @type {Map<string, any>} */
    this.sessions = new Map();
  }

  _getOrCreate(event) {
    const sid = event.sessionId || "unknown";
    const t = nowMs();

    let s = this.sessions.get(sid);
    if (!s) {
      s = {
        sessionId: sid,
        srcIp: event.srcIp || "",
        userAgent: (event.headers && event.headers["user-agent"]) || "",
        firstSeenMs: t,
        lastSeenMs: t,

        // Counters
        counts: {
          total: 0,
          byType: {},
        },

        // Rolling info for correlation
        recent: [], // [{tsMs, eventType, path, requestId}]
        recentPaths: [],

        // Scenario emission guard (avoid duplicates)
        emitted: new Set(),
      };
      this.sessions.set(sid, s);
    }
    return s;
  }

  /**
   * Process a raw event from the honeypot and return derived events (if any).
   * @param {object} event Normalized event (from buildEvent)
   * @returns {object[]} derived events to persist
   */
  process(event) {
    const derived = [];
    if (!event || typeof event !== "object") return derived;

    const t = nowMs();
    const s = this._getOrCreate(event);

    s.lastSeenMs = t;
    s.counts.total += 1;
    const et = event.eventType || "unknown";
    s.counts.byType[et] = (s.counts.byType[et] || 0) + 1;

    const rec = {
      tsMs: t,
      eventType: et,
      path: String(event.path || ""),
      requestId: String(event.requestId || ""),
    };
    s.recent.push(rec);
    s.recentPaths.push(rec.path);

    // Bound memory
    if (s.recent.length > this.maxEventsPerSession) s.recent.splice(0, s.recent.length - this.maxEventsPerSession);
    if (s.recentPaths.length > this.maxEventsPerSession) s.recentPaths.splice(0, s.recentPaths.length - this.maxEventsPerSession);

    // Evaluate scenarios (order doesn't matter; each one is idempotent per session)
    derived.push(...this._detectReconCrawl(s));
    derived.push(...this._detectAdminLoginSequence(s));
    derived.push(...this._detectReconToUpload(s));
    derived.push(...this._detectApiBurst(s));

    // Fill correlation info
    for (const d of derived) {
      d.meta = d.meta || {};
      d.meta.correlation = {
        sessionFirstSeen: iso(s.firstSeenMs),
        sessionLastSeen: iso(s.lastSeenMs),
        sessionTotalEvents: s.counts.total,
      };
      // Link to the last observed requestId for traceability
      d.meta.triggerRequestId = event.requestId || "";
    }

    return derived;
  }

  /**
   * Clean expired sessions and emit a SESSION_SUMMARY for each removed session.
   * Call periodically (e.g., every minute).
   * @returns {object[]} derived session_summary events
   */
  cleanup() {
    const out = [];
    const t = nowMs();

    for (const [sid, s] of this.sessions.entries()) {
      const idle = t - s.lastSeenMs;
      if (idle < this.sessionTtlMs) continue;

      out.push(this._makeSessionSummary(s, { reason: "ttl_expired", idleMs: idle }));
      this.sessions.delete(sid);
    }

    return out;
  }

  // ---------- Scenario detectors ----------

  _detectReconCrawl(s) {
    const out = [];
    if (s.emitted.has("recon_crawl")) return out;

    // Look at a short window (last 60s)
    const windowMs = 60 * 1000;
    const t = nowMs();
    const recent = s.recent.filter((e) => t - e.tsMs <= windowMs);

    const notFound = recent.filter((e) => e.eventType === EventTypes.NOT_FOUND).length;
    const common = recent.filter((e) => e.eventType === EventTypes.COMMON_PROBE).length;
    const uniquePaths = uniqSize(recent.map((e) => e.path));

    // Conservative thresholds: enough to be meaningful but not too sensitive
    if (uniquePaths >= 25 || notFound + common >= 20) {
      s.emitted.add("recon_crawl");
      out.push(
        this._makeScenarioEvent(s, {
          scenario: "recon_crawl",
          riskScore: 50,
          tags: ["scenario", "recon"],
          evidence: { windowSec: 60, uniquePaths, notFound, common },
          steps: this._topPaths(recent, 8),
        })
      );
    }
    return out;
  }

  _detectAdminLoginSequence(s) {
    const out = [];
    if (s.emitted.has("admin_login_sequence")) return out;

    const adminIdx = this._lastIndexOf(s.recent, (e) => e.eventType === EventTypes.ADMIN_PROBE);
    if (adminIdx === -1) return out;

    // Any login attempt after admin within 5 minutes?
    const adminTs = s.recent[adminIdx].tsMs;
    const windowMs = 5 * 60 * 1000;
    const after = s.recent.filter((e) => e.tsMs >= adminTs && e.tsMs - adminTs <= windowMs);
    const logins = after.filter((e) => e.eventType === EventTypes.LOGIN_ATTEMPT).length;

    if (logins >= 1) {
      s.emitted.add("admin_login_sequence");
      out.push(
        this._makeScenarioEvent(s, {
          scenario: "admin_login_sequence",
          riskScore: 65,
          tags: ["scenario", "credential_access"],
          evidence: { windowMin: 5, logins },
          steps: this._summarizeSteps(after, 10),
        })
      );
    }

    return out;
  }

  _detectReconToUpload(s) {
    const out = [];
    if (s.emitted.has("recon_to_upload")) return out;

    const uploadIdx = this._lastIndexOf(s.recent, (e) => e.eventType === EventTypes.UPLOAD_ATTEMPT);
    if (uploadIdx === -1) return out;

    const uploadTs = s.recent[uploadIdx].tsMs;
    const windowMs = 10 * 60 * 1000;
    const before = s.recent.filter((e) => uploadTs - e.tsMs <= windowMs && e.tsMs <= uploadTs);

    const recon = before.filter(
      (e) => e.eventType === EventTypes.NOT_FOUND || e.eventType === EventTypes.COMMON_PROBE
    ).length;

    if (recon >= 10) {
      s.emitted.add("recon_to_upload");
      out.push(
        this._makeScenarioEvent(s, {
          scenario: "recon_to_upload",
          riskScore: 75,
          tags: ["scenario", "initial_access"],
          evidence: { windowMin: 10, reconEvents: recon },
          steps: this._summarizeSteps(before.slice(-15), 15),
        })
      );
    }

    return out;
  }

  _detectApiBurst(s) {
    const out = [];
    if (s.emitted.has("api_burst")) return out;

    const windowMs = 2 * 60 * 1000;
    const t = nowMs();
    const recent = s.recent.filter((e) => t - e.tsMs <= windowMs);
    const api = recent.filter((e) => e.eventType === EventTypes.API_PROBE).length;

    if (api >= 25) {
      s.emitted.add("api_burst");
      out.push(
        this._makeScenarioEvent(s, {
          scenario: "api_burst",
          riskScore: 55,
          tags: ["scenario", "api"],
          evidence: { windowMin: 2, apiRequests: api },
          steps: this._topPaths(recent, 8),
        })
      );
    }

    return out;
  }

  // ---------- Helpers ----------

  _lastIndexOf(arr, pred) {
    for (let i = arr.length - 1; i >= 0; i--) {
      if (pred(arr[i])) return i;
    }
    return -1;
  }

  _topPaths(recent, limit = 10) {
    const counts = new Map();
    for (const e of recent) counts.set(e.path, (counts.get(e.path) || 0) + 1);
    return Array.from(counts.entries())
      .sort((a, b) => b[1] - a[1])
      .slice(0, limit)
      .map(([path, count]) => ({ path, count }));
  }

  _summarizeSteps(recent, limit = 12) {
    return recent.slice(0, limit).map((e) => ({ t: iso(e.tsMs), type: e.eventType, path: e.path }));
  }

  _makeScenarioEvent(s, { scenario, riskScore, tags, evidence, steps }) {
    const ev = evidence || {};
    return {
      schemaVersion: 1,
      ts: new Date().toISOString(),
      requestId: makeId(),
      sessionId: s.sessionId,
      srcIp: s.srcIp,
      method: "DERIVED",
      path: "",
      query: {},
      body: {},
      headers: { host: "", "user-agent": s.userAgent, referer: "", accept: "", "content-type": "" },
      eventType: EventTypes.SCENARIO_DETECTED,
      riskScore: Number(riskScore || 50),
      tags: Array.from(new Set([`scenario:${scenario}`, ...(tags || [])])).slice(0, 50),
      meta: {
        scenario,
        evidence: ev,
        // Alias for the reports module (it reads meta.details)
        details: ev,
        steps: steps || [],
      },
    };
  }

  _makeSessionSummary(s, extraMeta = {}) {
    const durationMs = Math.max(0, s.lastSeenMs - s.firstSeenMs);
    const durationSec = Math.round(durationMs / 1000);
    const uniquePaths = uniqSize(s.recentPaths);

    // Build a sorted [{type, count}, ...] view used by the reports module.
    const topEventTypes = Object.entries(s.counts.byType || {})
      .sort((a, b) => b[1] - a[1])
      .slice(0, 10)
      .map(([type, count]) => ({ type, count }));

    return {
      schemaVersion: 1,
      ts: new Date().toISOString(),
      requestId: makeId(),
      sessionId: s.sessionId,
      srcIp: s.srcIp,
      method: "DERIVED",
      path: "",
      query: {},
      body: {},
      headers: { host: "", "user-agent": s.userAgent, referer: "", accept: "", "content-type": "" },
      eventType: EventTypes.SESSION_SUMMARY,
      riskScore: 5,
      tags: ["session", "summary"],
      meta: {
        firstSeen: iso(s.firstSeenMs),
        lastSeen: iso(s.lastSeenMs),
        durationMs,
        durationSec,
        totalEvents: s.counts.total,
        byType: s.counts.byType,
        topEventTypes,
        uniquePaths,
        ...extraMeta,
      },
    };
  }
}

module.exports = { SessionTracker };
