// Stage 7 Layer 4: admin auth (scrypt + opaque session cookie, no third-party libs).
//
// Hash format: scrypt:N:r:p:saltHex:hashHex (verified with timingSafeEqual).
// Sessions live in admin_sessions; the hp_admin cookie carries an opaque
// 32-byte token.

const crypto = require("crypto");
const { pool } = require("../db/pool");

const SCRYPT_N = 16384, SCRYPT_R = 8, SCRYPT_P = 1, HASH_LEN = 64;
const SESSION_TTL_MS = Number(process.env.ADMIN_SESSION_TTL_MS || 7 * 24 * 60 * 60 * 1000);

function hashPassword(plain) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(plain, salt, HASH_LEN, { N: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P });
  return `scrypt:${SCRYPT_N}:${SCRYPT_R}:${SCRYPT_P}:${salt.toString("hex")}:${hash.toString("hex")}`;
}

function verifyPassword(plain, stored) {
  try {
    const parts = String(stored || "").split(":");
    if (parts.length !== 6 || parts[0] !== "scrypt") return false;
    const [, N, r, p, saltHex, hashHex] = parts;
    const salt = Buffer.from(saltHex, "hex");
    const expected = Buffer.from(hashHex, "hex");
    const actual = crypto.scryptSync(plain, salt, expected.length, {
      N: Number(N), r: Number(r), p: Number(p),
    });
    return expected.length === actual.length && crypto.timingSafeEqual(expected, actual);
  } catch { return false; }
}

async function ensureAdmin(username, plainPassword) {
  const r = await pool.query("SELECT id FROM admins WHERE username=$1", [username]);
  if (r.rows.length > 0) return { created: false, id: r.rows[0].id };
  const hash = hashPassword(plainPassword);
  const ins = await pool.query(
    "INSERT INTO admins (username, password_hash) VALUES ($1, $2) RETURNING id",
    [username, hash]
  );
  return { created: true, id: ins.rows[0].id };
}

async function setPassword(username, plainPassword) {
  const hash = hashPassword(plainPassword);
  await pool.query(
    "UPDATE admins SET password_hash=$2 WHERE username=$1",
    [username, hash]
  );
}

async function login(username, plainPassword, { ip, userAgent } = {}) {
  if (!username || !plainPassword) return null;
  const r = await pool.query(
    "SELECT id, password_hash FROM admins WHERE username=$1",
    [username]
  );
  if (r.rows.length === 0) return null;
  const { id, password_hash } = r.rows[0];
  if (!verifyPassword(plainPassword, password_hash)) return null;

  const token = crypto.randomBytes(32).toString("base64url");
  const expires = new Date(Date.now() + SESSION_TTL_MS);
  await pool.query(
    `INSERT INTO admin_sessions (token, admin_id, expires_at, ip, user_agent)
     VALUES ($1, $2, $3, $4::inet, $5)`,
    [token, id, expires, ip || null, userAgent || null]
  );
  await pool.query("UPDATE admins SET last_login_at = NOW() WHERE id=$1", [id]);
  return { token, expires, username };
}

async function validateSession(token) {
  if (!token) return null;
  const r = await pool.query(`
    SELECT s.admin_id, s.expires_at, a.username
      FROM admin_sessions s JOIN admins a ON a.id = s.admin_id
     WHERE s.token = $1 AND s.expires_at > NOW()
  `, [token]);
  return r.rows[0] || null;
}

async function logout(token) {
  if (!token) return;
  await pool.query("DELETE FROM admin_sessions WHERE token = $1", [token]);
}

async function cleanupExpired() {
  try { await pool.query("DELETE FROM admin_sessions WHERE expires_at < NOW()"); }
  catch (e) { console.error("[auth] cleanup failed:", e.message); }
}

function parseCookies(header = "") {
  const out = {};
  for (const part of String(header).split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
  }
  return out;
}

// Express middleware. /api/* and /events/* respond with 401 JSON.
// HTML pages get redirected to /login.
function requireAuth() {
  return async (req, res, next) => {
    if (!req.cookies) req.cookies = parseCookies(req.headers.cookie || "");
    const token = req.cookies.hp_admin;
    const sess = token ? await validateSession(token) : null;
    if (!sess) {
      const wantsJson = req.path.startsWith("/api/") || req.path.startsWith("/events/");
      if (wantsJson) return res.status(401).json({ error: "unauthorized" });
      return res.redirect("/login");
    }
    req.admin = sess;
    next();
  };
}

module.exports = {
  hashPassword, verifyPassword, ensureAdmin, setPassword,
  login, logout, validateSession, cleanupExpired,
  parseCookies, requireAuth,
  COOKIE_NAME: "hp_admin",
  SESSION_TTL_MS,
};
