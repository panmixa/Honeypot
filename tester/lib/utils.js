const { setTimeout: sleep_ } = require('timers/promises');
const crypto = require('crypto');

function mulberry32(seed) {
  let t = seed >>> 0;
  return function() {
    t += 0x6D2B79F5;
    let r = Math.imul(t ^ (t >>> 15), 1 | t);
    r ^= r + Math.imul(r ^ (r >>> 7), 61 | r);
    return ((r ^ (r >>> 14)) >>> 0) / 4294967296;
  };
}

function makeRng(seedStr) {
  if (!seedStr) return Math.random;
  const h = crypto.createHash('sha256').update(seedStr).digest();
  const seed = h.readUInt32LE(0);
  return mulberry32(seed);
}

async function rateLimit(ratePerSec) {
  if (!ratePerSec || ratePerSec <= 0) return;
  const ms = Math.floor(1000 / ratePerSec);
  if (ms > 0) await sleep_(ms);
}

function joinUrl(base, path) {
  if (!base.endsWith('/')) base += '/';
  if (path.startsWith('/')) path = path.slice(1);
  return base + path;
}

function pick(rng, arr) {
  return arr[Math.floor(rng() * arr.length)];
}

module.exports = { makeRng, rateLimit, joinUrl, pick };
