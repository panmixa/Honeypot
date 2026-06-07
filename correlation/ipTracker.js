const crypto = require("crypto");
const EventTypes = require("../shared/eventTypes");

/**
 * Stage 6: Cross-protocol correlation by source IP.
 *
 * SessionTracker groups by sessionId (cookie/IP+UA hash for HTTP, per-conn id
 * for FTP/Telnet, Cowrie session id for SSH). That's good for protocol-local
 * scenarios but it can't see the same attacker hopping HTTP -> SSH -> FTP.
 *
 * IpTracker groups by srcIp across protocols and emits a small set of
 * "cross_protocol_scenario" events when an attacker exhibits multi-protocol
 * behaviour within a sliding window.
 *
 * It is observation-only: it does not generate attacks or payloads.
 */

const DEFAULT_TTL_MS = 30 * 60 * 1000;
const DEFAULT_MAX_EVENTS = 300;

const HTTP_RECON_TYPES = new Set([
  EventTypes.NOT_FOUND,
  EventTypes.COMMON_PROBE,
  EventTypes.ROBOTS_ACCESS,
  EventTypes.ADMIN_PROBE,
  EventTypes.SUSPICIOUS_INPUT,
]);

const AUTH_ATTEMPT_TYPES = new Set([
  EventTypes.LOGIN_ATTEMPT,
  EventTypes.FTP_LOGIN_ATTEMPT,
  EventTypes.TELNET_LOGIN_ATTEMPT,
  EventTypes.SSH_LOGIN_ATTEMPT,
]);

const AUTH_SUCCESS_TYPES = new Set([
  EventTypes.FTP_LOGIN_SUCCESS,
  EventTypes.TELNET_LOGIN_SUCCESS,
  EventTypes.SSH_LOGIN_SUCCESS,
]);

const POST_AUTH_TYPES = new Set([
  EventTypes.SSH_COMMAND,
  EventTypes.SSH_FILE_DOWNLOAD,
  EventTypes.TELNET_COMMAND,
  EventTypes.FTP_COMMAND,
  EventTypes.FTP_LIST,
  EventTypes.FTP_RETR,
  EventTypes.FTP_STOR,
]);

function nowMs() {
  return Date.now();
}

function makeId() {
  return crypto.randomBytes(16).toString("hex");
}

function iso(ms) {
  return new Date(ms).toISOString();
}

function protocolOf(event) {
  if (event && event.meta && event.meta.protocol) return String(event.meta.protocol);
  // HTTP events don't carry meta.protocol — infer from tags.
  if (Array.isArray(event && event.tags) && event.tags.includes("http")) return "http";
  return "unknown";
}

class IpTracker {
  constructor(opts = {}) {
    this.ttlMs = Number(opts.ttlMs || DEFAULT_TTL_MS);
    this.maxEvents = Number(opts.maxEvents || DEFAULT_MAX_EVENTS);
    /** @type {Map<string, any>} */
    this.actors = new Map();
  }

  _getOrCreate(ip) {
    let a = this.actors.get(ip);
    if (!a) {
      a = {
        ip,
        firstSeenMs: nowMs(),
        lastSeenMs: nowMs(),
        protocols: new Set(),
        recent: [], // {tsMs, eventType, protocol, path, command}
        emitted: new Set(),
      };
      this.actors.set(ip, a);
    }
    return a;
  }

  /**
   * Process a normalized event and return derived cross-protocol events (if any).
   */
  process(event) {
    const out = [];
    if (!event || typeof event !== "object") return out;
    const ip = String(event.srcIp || "").trim();
    if (!ip) return out;

    const t = nowMs();
    const a = this._getOrCreate(ip);
    a.lastSeenMs = t;

    const proto = protocolOf(event);
    a.protocols.add(proto);

    a.recent.push({
      tsMs: t,
      eventType: String(event.eventType || ""),
      protocol: proto,
      path: String(event.path || ""),
      command: (event.meta && event.meta.command) ? String(event.meta.command) : "",
      requestId: String(event.requestId || ""),
    });
    if (a.recent.length > this.maxEvents) {
      a.recent.splice(0, a.recent.length - this.maxEvents);
    }

    // Run scenario detectors. Each emits at most once per actor.
    out.push(...this._detectReconThenBruteforce(a));
    out.push(...this._detectBruteforceThenPivot(a));
    out.push(...this._detectMultiProtocolFootprint(a));
    out.push(...this._detectPostAuthDownload(a));

    for (const ev of out) {
      ev.meta = ev.meta || {};
      ev.meta.crossProtocol = {
        ip,
        protocols: Array.from(a.protocols),
        firstSeen: iso(a.firstSeenMs),
        lastSeen: iso(a.lastSeenMs),
      };
    }
    return out;
  }

  cleanup() {
    const t = nowMs();
    for (const [ip, a] of this.actors.entries()) {
      if (t - a.lastSeenMs > this.ttlMs) this.actors.delete(ip);
    }
  }

  // ---- Detectors ---------------------------------------------------------

  _detectReconThenBruteforce(a) {
    const tag = "recon_then_bruteforce";
    if (a.emitted.has(tag)) return [];

    const recon = a.recent.filter((e) => e.protocol === "http" && HTTP_RECON_TYPES.has(e.eventType));
    if (recon.length < 5) return [];

    const auth = a.recent.filter(
      (e) => AUTH_ATTEMPT_TYPES.has(e.eventType) && e.protocol !== "http"
    );
    if (auth.length < 1) return [];

    // Recon must precede the first non-HTTP auth attempt.
    const firstAuthTs = Math.min(...auth.map((e) => e.tsMs));
    const reconBefore = recon.filter((e) => e.tsMs <= firstAuthTs).length;
    if (reconBefore < 5) return [];

    a.emitted.add(tag);
    return [
      this._makeEvent(a, {
        scenario: tag,
        riskScore: 75,
        tags: ["scenario", "cross_protocol", "recon", "credential_access"],
        evidence: {
          httpReconEvents: reconBefore,
          authAttempts: auth.length,
          authProtocols: Array.from(new Set(auth.map((e) => e.protocol))),
        },
        steps: this._timeline(a.recent, 12),
      }),
    ];
  }

  _detectBruteforceThenPivot(a) {
    const tag = "bruteforce_then_pivot";
    if (a.emitted.has(tag)) return [];

    const success = a.recent.find((e) => AUTH_SUCCESS_TYPES.has(e.eventType));
    if (!success) return [];

    const post = a.recent.filter(
      (e) => e.tsMs >= success.tsMs && POST_AUTH_TYPES.has(e.eventType)
    );
    if (post.length < 1) return [];

    a.emitted.add(tag);
    return [
      this._makeEvent(a, {
        scenario: tag,
        riskScore: 85,
        tags: ["scenario", "cross_protocol", "post_auth", "lateral_movement"],
        evidence: {
          successProtocol: success.protocol,
          postAuthEvents: post.length,
          postAuthProtocols: Array.from(new Set(post.map((e) => e.protocol))),
        },
        steps: this._timeline(a.recent, 15),
      }),
    ];
  }

  _detectMultiProtocolFootprint(a) {
    const tag = "multi_protocol_footprint";
    if (a.emitted.has(tag)) return [];

    // At least 3 distinct protocols seen from the same IP within the window.
    const protos = Array.from(a.protocols).filter((p) => p && p !== "unknown");
    if (protos.length < 3) return [];

    a.emitted.add(tag);
    return [
      this._makeEvent(a, {
        scenario: tag,
        riskScore: 70,
        tags: ["scenario", "cross_protocol", "footprint"],
        evidence: { protocols: protos, totalEvents: a.recent.length },
        steps: this._timeline(a.recent, 12),
      }),
    ];
  }

  _detectPostAuthDownload(a) {
    const tag = "post_auth_download";
    if (a.emitted.has(tag)) return [];

    const dl = a.recent.find(
      (e) => e.eventType === EventTypes.SSH_FILE_DOWNLOAD || e.eventType === EventTypes.FTP_RETR
    );
    if (!dl) return [];

    a.emitted.add(tag);
    return [
      this._makeEvent(a, {
        scenario: tag,
        riskScore: 90,
        tags: ["scenario", "cross_protocol", "post_auth", "exfil_or_payload"],
        evidence: { trigger: dl.eventType, protocol: dl.protocol, path: dl.path },
        steps: this._timeline(a.recent, 15),
      }),
    ];
  }

  // ---- Helpers -----------------------------------------------------------

  _timeline(recent, limit = 12) {
    return recent.slice(-limit).map((e) => ({
      t: iso(e.tsMs),
      protocol: e.protocol,
      type: e.eventType,
      path: e.path,
      command: e.command,
    }));
  }

  _makeEvent(a, { scenario, riskScore, tags, evidence, steps }) {
    return {
      schemaVersion: 1,
      ts: new Date().toISOString(),
      requestId: makeId(),
      sessionId: `ip:${a.ip}`,
      srcIp: a.ip,
      method: "DERIVED",
      path: "",
      query: {},
      body: {},
      headers: { host: "", "user-agent": "", referer: "", accept: "", "content-type": "" },
      eventType: EventTypes.CROSS_PROTOCOL_SCENARIO,
      riskScore: Number(riskScore || 70),
      tags: Array.from(new Set([`scenario:${scenario}`, ...(tags || [])])).slice(0, 50),
      meta: {
        scenario,
        evidence: evidence || {},
        details: evidence || {},
        steps: steps || [],
      },
    };
  }
}

module.exports = { IpTracker };
