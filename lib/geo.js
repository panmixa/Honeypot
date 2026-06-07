// Stage 7: offline IP geolocation via geoip-lite.
//
// Rules:
//   * Private / loopback / multicast IPs are skipped — they get the
//     separate "lab" marker on the globe (see dashboard).
//   * geoip-lite is city-level and is refreshed with the built-in
//     `geoip-lite-update` script. More than enough for a thesis demo.
//   * No network calls in the hot path — fully in-memory.

let geoip = null;
try {
  geoip = require("geoip-lite");
} catch (e) {
  // The package may not be installed yet during bootstrap. In that case
  // geo enrichment is a no-op — events still land in the DB, just without geo.
  console.warn("[geo] geoip-lite not installed yet, geo enrichment disabled:", e.message);
}

const PRIVATE_RANGES = [
  /^10\./,
  /^192\.168\./,
  /^172\.(1[6-9]|2\d|3[0-1])\./,
  /^127\./,
  /^169\.254\./,
  /^0\./,
  /^::1$/,
  /^fc/,  // fc00::/7 unique-local
  /^fe80:/,
];

function isPrivate(ip) {
  if (!ip) return true;
  const v = String(ip).replace(/^::ffff:/, "");
  return PRIVATE_RANGES.some((re) => re.test(v));
}

/**
 * @param {string} ip
 * @returns {null | {country:string, country_code:string, city:string, lat:number, lon:number}}
 */
function lookup(ip) {
  if (!geoip || !ip) return null;
  const clean = String(ip).replace(/^::ffff:/, "");
  if (isPrivate(clean)) return null;
  const r = geoip.lookup(clean);
  if (!r) return null;
  // geoip-lite only carries the ISO country code; the full country name
  // is resolved on the UI side from a dictionary.
  return {
    country_code: r.country || null,
    country:      r.country || null, // UI resolves the full name itself
    city:         r.city || null,
    lat:          Array.isArray(r.ll) ? r.ll[0] : null,
    lon:          Array.isArray(r.ll) ? r.ll[1] : null,
  };
}

module.exports = { lookup, isPrivate };
