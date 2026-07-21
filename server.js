/* ShopTrack SaaS backend.
   Security measures implemented:
   - Passwords hashed with bcrypt (cost 12); constant-time comparisons; no user
     enumeration via login errors, reset requests, or response timing.
   - Sessions: 256-bit random tokens in httpOnly + SameSite=Strict cookies
     (Secure flag in production); only a SHA-256 hash of the token is stored
     server-side. 30-day expiry with sliding renewal; revoked on logout and on
     password reset.
   - Email verification and password reset via single-use, expiring, hashed
     tokens. Emails go through SMTP when configured, otherwise the link is
     printed to the server console (development).
   - Two-factor authentication: TOTP (RFC 6238) with ±1 step tolerance plus
     single-use hashed recovery codes. Login becomes a two-step flow when
     2FA is enabled.
   - CSRF: SameSite=Strict cookie + custom X-Requested-With header required
     + Origin/Host validation on every state-changing request.
   - Rate limiting on auth/email endpoints (per-IP), plus a general API limiter.
   - Tenant isolation: every data query is keyed by the authenticated user's
     id taken from the session — never from client input.
   - All SQL via prepared statements; input validation and size caps everywhere.
   - Security headers: strict CSP (no inline scripts), X-Content-Type-Options,
     X-Frame-Options, Referrer-Policy, Permissions-Policy, COOP/CORP;
     HSTS + HTTPS redirect in production.
   - Audit log of security-relevant events (auth, resets, 2FA changes) with IP.
   - Automated SQLite backups (on boot + daily), pruned to a configurable count.
   - No stack traces or internal errors sent to clients; x-powered-by off. */

"use strict";

const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const express = require("express");
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");

// Load .env if present (simple KEY=VALUE lines; real env vars take precedence)
(function loadEnv() {
  try {
    const txt = fs.readFileSync(path.join(__dirname, ".env"), "utf8");
    for (const line of txt.split(/\r?\n/)) {
      const m = line.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)\s*$/);
      if (m && !(m[1] in process.env)) process.env[m[1]] = m[2].replace(/^["']|["']$/g, "");
    }
  } catch (e) { /* no .env file — fine */ }
})();

const PORT = parseInt(process.env.PORT || "8123", 10);

/* Platform administrators: comma-separated emails set via environment.
   Admin status is derived from this list on every request — there is no
   database flag and no endpoint that can grant it. */
const ADMIN_EMAILS = (process.env.ADMIN_EMAILS || "")
  .split(",").map(s => s.trim().toLowerCase()).filter(Boolean);
/* Optional IP allowlist for the admin API (Security Center: IP restrictions).
   When set, only these IPs may call /api/admin/*, even with valid admin
   credentials + 2FA. Unset by default so a fresh deploy isn't locked out. */
const ADMIN_IP_ALLOWLIST = (process.env.ADMIN_IP_ALLOWLIST || "")
  .split(",").map(s => s.trim()).filter(Boolean);
const PASSWORD_MIN_LENGTH = Math.max(6, Math.min(50, parseInt(process.env.PASSWORD_MIN_LENGTH || "8", 10) || 8));
const PROD = process.env.NODE_ENV === "production";
const APP_URL = process.env.APP_URL || `http://localhost:${PORT}`;
const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000;   // 30 days
const SESSION_RENEW_MS = 15 * 24 * 60 * 60 * 1000; // renew when < 15 days left
const RESET_TTL_MS = 60 * 60 * 1000;               // reset links: 1 hour
const VERIFY_TTL_MS = 7 * 24 * 60 * 60 * 1000;     // verify links: 7 days
const TWOFA_PENDING_TTL_MS = 5 * 60 * 1000;        // 2FA login step: 5 minutes
const MAX_BLOB_BYTES = 2 * 1024 * 1024;            // 2 MB per shop
const BCRYPT_ROUNDS = 12;
const BACKUP_INTERVAL_MS = Math.max(1, parseFloat(process.env.BACKUP_INTERVAL_HOURS || "24")) * 60 * 60 * 1000;
const BACKUP_KEEP = Math.max(1, parseInt(process.env.BACKUP_KEEP || "14", 10));

/* ---------------- Database ---------------- */

const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, "data");
fs.mkdirSync(DATA_DIR, { recursive: true });
const db = new Database(path.join(DATA_DIR, "shoptrack.db"));
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    email          TEXT NOT NULL UNIQUE,
    password_hash  TEXT NOT NULL,
    shop_name      TEXT NOT NULL,
    email_verified INTEGER NOT NULL DEFAULT 0,
    totp_secret    TEXT,
    totp_enabled   INTEGER NOT NULL DEFAULT 0,
    suspended      INTEGER NOT NULL DEFAULT 0,
    plan           TEXT NOT NULL DEFAULT 'free',
    plan_status    TEXT NOT NULL DEFAULT 'active',
    trial_ends_at  INTEGER,
    created_at     INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
  CREATE TABLE IF NOT EXISTS shop_data (
    user_id    INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    blob       TEXT NOT NULL,
    updated_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS tokens (
    token_hash TEXT PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind       TEXT NOT NULL,
    expires_at INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_tokens_user ON tokens(user_id, kind);
  CREATE TABLE IF NOT EXISTS recovery_codes (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id   INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL,
    used      INTEGER NOT NULL DEFAULT 0
  );
  CREATE INDEX IF NOT EXISTS idx_recovery_user ON recovery_codes(user_id);
  CREATE TABLE IF NOT EXISTS audit_log (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    ts      INTEGER NOT NULL,
    user_id INTEGER,
    email   TEXT,
    event   TEXT NOT NULL,
    ip      TEXT
  );
  CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS feature_flags (
    key        TEXT PRIMARY KEY,
    enabled    INTEGER NOT NULL DEFAULT 0,
    value      TEXT,
    updated_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS tickets (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    subject      TEXT NOT NULL,
    message      TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'open',
    admin_reply  TEXT,
    created_at   INTEGER NOT NULL,
    resolved_at  INTEGER
  );
  CREATE INDEX IF NOT EXISTS idx_tickets_status ON tickets(status);
  CREATE INDEX IF NOT EXISTS idx_tickets_user ON tickets(user_id);
`);
// Migrations for databases created before these columns existed
for (const col of [
  "email_verified INTEGER NOT NULL DEFAULT 0", "totp_secret TEXT", "totp_enabled INTEGER NOT NULL DEFAULT 0",
  "suspended INTEGER NOT NULL DEFAULT 0", "plan TEXT NOT NULL DEFAULT 'free'",
  "plan_status TEXT NOT NULL DEFAULT 'active'", "trial_ends_at INTEGER"
]) {
  try { db.exec(`ALTER TABLE users ADD COLUMN ${col}`); } catch (e) { /* already present */ }
}

const stmts = {
  userByEmail: db.prepare("SELECT * FROM users WHERE email = ?"),
  userById: db.prepare("SELECT * FROM users WHERE id = ?"),
  insertUser: db.prepare("INSERT INTO users (email, password_hash, shop_name, created_at) VALUES (?, ?, ?, ?)"),
  setPassword: db.prepare("UPDATE users SET password_hash = ? WHERE id = ?"),
  setVerified: db.prepare("UPDATE users SET email_verified = 1 WHERE id = ?"),
  setTotpSecret: db.prepare("UPDATE users SET totp_secret = ?, totp_enabled = 0 WHERE id = ?"),
  enableTotp: db.prepare("UPDATE users SET totp_enabled = 1 WHERE id = ?"),
  disableTotp: db.prepare("UPDATE users SET totp_secret = NULL, totp_enabled = 0 WHERE id = ?"),
  insertSession: db.prepare("INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)"),
  sessionByHash: db.prepare("SELECT * FROM sessions WHERE token_hash = ?"),
  renewSession: db.prepare("UPDATE sessions SET expires_at = ? WHERE token_hash = ?"),
  deleteSession: db.prepare("DELETE FROM sessions WHERE token_hash = ?"),
  deleteUserSessions: db.prepare("DELETE FROM sessions WHERE user_id = ?"),
  deleteExpiredSessions: db.prepare("DELETE FROM sessions WHERE expires_at < ?"),
  insertToken: db.prepare("INSERT INTO tokens (token_hash, user_id, kind, expires_at) VALUES (?, ?, ?, ?)"),
  tokenByHash: db.prepare("SELECT * FROM tokens WHERE token_hash = ? AND kind = ?"),
  deleteToken: db.prepare("DELETE FROM tokens WHERE token_hash = ?"),
  deleteUserTokens: db.prepare("DELETE FROM tokens WHERE user_id = ? AND kind = ?"),
  deleteExpiredTokens: db.prepare("DELETE FROM tokens WHERE expires_at < ?"),
  insertRecovery: db.prepare("INSERT INTO recovery_codes (user_id, code_hash) VALUES (?, ?)"),
  recoveryByUser: db.prepare("SELECT * FROM recovery_codes WHERE user_id = ? AND used = 0"),
  useRecovery: db.prepare("UPDATE recovery_codes SET used = 1 WHERE id = ?"),
  deleteRecovery: db.prepare("DELETE FROM recovery_codes WHERE user_id = ?"),
  insertAudit: db.prepare("INSERT INTO audit_log (ts, user_id, email, event, ip) VALUES (?, ?, ?, ?, ?)"),
  setSuspended: db.prepare("UPDATE users SET suspended = ? WHERE id = ?"),
  deleteUser: db.prepare("DELETE FROM users WHERE id = ?"),
  updateShopName: db.prepare("UPDATE users SET shop_name = ? WHERE id = ?"),
  updatePlan: db.prepare("UPDATE users SET plan = ?, plan_status = ?, trial_ends_at = ? WHERE id = ?"),
  listShops: db.prepare(`SELECT u.id, u.email, u.shop_name, u.email_verified, u.totp_enabled, u.suspended,
      u.plan, u.plan_status, u.trial_ends_at, u.created_at,
      d.updated_at AS data_updated, length(d.blob) AS data_bytes,
      json_array_length(d.blob, '$.products') AS products,
      json_array_length(d.blob, '$.sales') AS sales
    FROM users u LEFT JOIN shop_data d ON d.user_id = u.id
    ORDER BY u.created_at DESC`),
  countActiveSessions: db.prepare("SELECT COUNT(DISTINCT user_id) AS n FROM sessions WHERE expires_at > ?"),
  auditRecent: db.prepare("SELECT ts, user_id, email, event, ip FROM audit_log ORDER BY id DESC LIMIT ?"),
  auditForUser: db.prepare(`SELECT ts, event, ip FROM audit_log
    WHERE user_id = ? AND event IN ('login_success','login_fail','login_2fa_fail','login_2fa_challenge','login_suspended')
    ORDER BY id DESC LIMIT ?`),
  signupsSince: db.prepare("SELECT created_at FROM users WHERE created_at >= ?"),
  getBlob: db.prepare("SELECT blob, updated_at FROM shop_data WHERE user_id = ?"),
  upsertBlob: db.prepare(`INSERT INTO shop_data (user_id, blob, updated_at) VALUES (?, ?, ?)
                          ON CONFLICT(user_id) DO UPDATE SET blob = excluded.blob, updated_at = excluded.updated_at`),
  getSetting: db.prepare("SELECT value FROM settings WHERE key = ?"),
  setSetting: db.prepare(`INSERT INTO settings (key, value) VALUES (?, ?)
                          ON CONFLICT(key) DO UPDATE SET value = excluded.value`),
  allFlags: db.prepare("SELECT key, enabled, value, updated_at FROM feature_flags"),
  getFlag: db.prepare("SELECT key, enabled, value FROM feature_flags WHERE key = ?"),
  setFlag: db.prepare(`INSERT INTO feature_flags (key, enabled, value, updated_at) VALUES (?, ?, ?, ?)
                        ON CONFLICT(key) DO UPDATE SET enabled = excluded.enabled, value = excluded.value, updated_at = excluded.updated_at`),
  insertTicket: db.prepare("INSERT INTO tickets (user_id, subject, message, status, created_at) VALUES (?, ?, ?, 'open', ?)"),
  ticketById: db.prepare("SELECT * FROM tickets WHERE id = ?"),
  listTickets: db.prepare(`SELECT t.id, t.subject, t.message, t.status, t.admin_reply, t.created_at, t.resolved_at,
      u.email, u.shop_name FROM tickets t JOIN users u ON u.id = t.user_id
    ORDER BY (t.status = 'open') DESC, t.created_at DESC LIMIT ?`),
  ticketsByUser: db.prepare("SELECT id, subject, message, status, admin_reply, created_at, resolved_at FROM tickets WHERE user_id = ? ORDER BY created_at DESC"),
  resolveTicket: db.prepare("UPDATE tickets SET status = 'resolved', admin_reply = ?, resolved_at = ? WHERE id = ?"),
  countOpenTickets: db.prepare("SELECT COUNT(*) AS n FROM tickets WHERE status = 'open'")
};

// Purge expired sessions/tokens hourly and at boot
function purgeExpired() {
  const now = Date.now();
  stmts.deleteExpiredSessions.run(now);
  stmts.deleteExpiredTokens.run(now);
}
purgeExpired();
setInterval(purgeExpired, 60 * 60 * 1000).unref();

/* ---------------- Automated backups ---------------- */

const BACKUP_DIR = path.join(DATA_DIR, "backups");

async function runBackup() {
  try {
    fs.mkdirSync(BACKUP_DIR, { recursive: true });
    const stamp = new Date().toISOString().replace(/[:]/g, "-").replace(/\..+/, "");
    const file = path.join(BACKUP_DIR, `shoptrack-${stamp}.db`);
    await db.backup(file);
    const files = fs.readdirSync(BACKUP_DIR).filter(f => f.startsWith("shoptrack-") && f.endsWith(".db")).sort();
    while (files.length > BACKUP_KEEP) fs.unlinkSync(path.join(BACKUP_DIR, files.shift()));
    console.log(new Date().toISOString(), "backup written:", path.basename(file));
    return path.basename(file);
  } catch (e) {
    console.error(new Date().toISOString(), "backup failed:", e.message);
    return null;
  }
}

function listBackups() {
  try {
    return fs.readdirSync(BACKUP_DIR)
      .filter(f => f.startsWith("shoptrack-") && f.endsWith(".db"))
      .sort().reverse()
      .map(f => ({ file: f, bytes: fs.statSync(path.join(BACKUP_DIR, f)).size }));
  } catch (e) { return []; }
}
runBackup();
setInterval(runBackup, BACKUP_INTERVAL_MS).unref();

/* ---------------- Email (SMTP if configured, console otherwise) ---------------- */

let mailer = null;
if (process.env.SMTP_HOST) {
  const nodemailer = require("nodemailer");
  mailer = nodemailer.createTransport({
    host: process.env.SMTP_HOST,
    port: parseInt(process.env.SMTP_PORT || "587", 10),
    secure: process.env.SMTP_SECURE === "true",
    auth: process.env.SMTP_USER ? { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS } : undefined
  });
}

async function sendMail(to, subject, text) {
  if (!mailer) {
    console.log(`[mail:dev] to=${to} subject="${subject}"\n${text}\n`);
    return;
  }
  await mailer.sendMail({
    from: process.env.MAIL_FROM || "ShopTrack <no-reply@shoptrack.local>",
    to, subject, text
  });
}

/* ---------------- Helpers ---------------- */

const sha256 = (s) => crypto.createHash("sha256").update(s).digest("hex");

// Dummy hash so login timing is identical whether or not the email exists
const DUMMY_HASH = bcrypt.hashSync(crypto.randomBytes(16).toString("hex"), BCRYPT_ROUNDS);

const EMAIL_RE = /^[^\s@]{1,64}@[^\s@]{1,190}\.[^\s@]{2,24}$/;

function audit(event, req, userId, email) {
  try {
    stmts.insertAudit.run(Date.now(), userId || null, email || null, event, req.ip || null);
  } catch (e) { console.error("audit failed:", e.message); }
}

function issueToken(userId, kind, ttlMs) {
  const token = crypto.randomBytes(32).toString("hex");
  stmts.deleteUserTokens.run(userId, kind); // one outstanding token per kind
  stmts.insertToken.run(sha256(token), userId, kind, Date.now() + ttlMs);
  return token;
}

function consumeToken(token, kind) {
  if (typeof token !== "string" || token.length !== 64) return null;
  const row = stmts.tokenByHash.get(sha256(token), kind);
  if (!row) return null;
  stmts.deleteToken.run(row.token_hash); // single use
  if (row.expires_at < Date.now()) return null;
  return row;
}

function parseCookies(req) {
  const out = {};
  const raw = req.headers.cookie;
  if (!raw) return out;
  for (const part of raw.split(";")) {
    const i = part.indexOf("=");
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}

function setSessionCookie(res, token, maxAgeMs) {
  const attrs = [
    `st_session=${token}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Strict",
    `Max-Age=${Math.floor(maxAgeMs / 1000)}`
  ];
  if (PROD) attrs.push("Secure");
  res.setHeader("Set-Cookie", attrs.join("; "));
}

function clearSessionCookie(res) {
  const attrs = ["st_session=", "Path=/", "HttpOnly", "SameSite=Strict", "Max-Age=0"];
  if (PROD) attrs.push("Secure");
  res.setHeader("Set-Cookie", attrs.join("; "));
}

function safeEqual(a, b) {
  const ba = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
}

/* ---------------- TOTP (RFC 6238, SHA-1, 6 digits, 30 s) ---------------- */

const B32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function base32Encode(buf) {
  let bits = 0, value = 0, out = "";
  for (const b of buf) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) { out += B32_ALPHABET[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += B32_ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

function base32Decode(str) {
  let bits = 0, value = 0;
  const out = [];
  for (const ch of str.toUpperCase().replace(/=+$/, "")) {
    const idx = B32_ALPHABET.indexOf(ch);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 0xff); bits -= 8; }
  }
  return Buffer.from(out);
}

function totpAt(secretBuf, timeMs) {
  const counter = Math.floor(timeMs / 30000);
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const h = crypto.createHmac("sha1", secretBuf).update(msg).digest();
  const off = h[h.length - 1] & 0x0f;
  const code = (((h[off] & 0x7f) << 24) | (h[off + 1] << 16) | (h[off + 2] << 8) | h[off + 3]) % 1000000;
  return String(code).padStart(6, "0");
}

function totpVerify(secretB32, code) {
  const clean = String(code || "").replace(/\s+/g, "");
  if (!/^\d{6}$/.test(clean)) return false;
  const secret = base32Decode(secretB32);
  for (const w of [-1, 0, 1]) {
    if (safeEqual(totpAt(secret, Date.now() + w * 30000), clean)) return true;
  }
  return false;
}

/* Simple fixed-window per-IP rate limiter (no external deps) */
function makeLimiter({ windowMs, max }) {
  const hits = new Map();
  setInterval(() => {
    const now = Date.now();
    for (const [k, v] of hits) if (v.reset < now) hits.delete(k);
  }, windowMs).unref();
  return (req, res, next) => {
    const key = req.ip;
    const now = Date.now();
    let e = hits.get(key);
    if (!e || e.reset < now) { e = { count: 0, reset: now + windowMs }; hits.set(key, e); }
    e.count += 1;
    if (e.count > max) {
      res.setHeader("Retry-After", Math.ceil((e.reset - now) / 1000));
      return res.status(429).json({ error: "Too many attempts. Please wait and try again." });
    }
    next();
  };
}
const authLimiter = makeLimiter({ windowMs: 15 * 60 * 1000, max: 20 });
const emailLimiter = makeLimiter({ windowMs: 60 * 60 * 1000, max: 10 });
const apiLimiter = makeLimiter({ windowMs: 60 * 1000, max: 300 });

/* ---------------- App ---------------- */

const app = express();
app.disable("x-powered-by");
if (PROD) app.set("trust proxy", 1);

/* Lightweight in-memory error-rate counter for the admin Analytics tab.
   Resets on restart — this is an operational signal, not an audit record
   (the audit_log table is the durable one). */
const errorStats = { total5xx: 0, sinceBoot: Date.now() };
app.use((req, res, next) => {
  // 503 is always an intentional maintenance-mode response here, never a
  // crash — counting it as an "error" would make a working feature look
  // like a bug to whoever reads this metric.
  res.on("finish", () => { if (res.statusCode >= 500 && res.statusCode !== 503) errorStats.total5xx += 1; });
  next();
});

// HTTPS redirect (production, behind a reverse proxy)
app.use((req, res, next) => {
  if (PROD && req.protocol !== "https") {
    return res.redirect(301, "https://" + req.headers.host + req.originalUrl);
  }
  next();
});

// Security headers — no inline scripts allowed (app.js is fully external)
app.use((req, res, next) => {
  res.setHeader("Content-Security-Policy",
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; " +
    "img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; " +
    "form-action 'self'; frame-ancestors 'none'");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()");
  res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
  res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
  if (PROD) res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  next();
});

app.use(express.json({ limit: MAX_BLOB_BYTES + 65536 }));

// CSRF defence for state-changing requests:
// SameSite=Strict cookie + required custom header + same-origin check.
app.use("/api", (req, res, next) => {
  if (["POST", "PUT", "PATCH", "DELETE"].includes(req.method)) {
    if (req.headers["x-requested-with"] !== "fetch") {
      return res.status(403).json({ error: "Forbidden" });
    }
    const origin = req.headers.origin;
    if (origin) {
      let host = null;
      try { host = new URL(origin).host; } catch (e) { /* malformed */ }
      if (host !== req.headers.host) {
        return res.status(403).json({ error: "Forbidden" });
      }
    }
  }
  next();
});

app.use("/api", apiLimiter);

/* ---------------- Auth core ---------------- */

function currentSession(req) {
  const token = parseCookies(req).st_session;
  if (!token || token.length !== 64) return null;
  const sess = stmts.sessionByHash.get(sha256(token));
  if (!sess || sess.expires_at < Date.now()) return null;
  return { sess, token };
}

function requireAuth(req, res, next) {
  const cur = currentSession(req);
  if (!cur) return res.status(401).json({ error: "Not signed in" });
  const user = stmts.userById.get(cur.sess.user_id);
  if (!user) return res.status(401).json({ error: "Not signed in" });
  if (user.suspended) {
    stmts.deleteUserSessions.run(user.id);
    clearSessionCookie(res);
    return res.status(403).json({ error: "This account has been suspended" });
  }
  // Sliding renewal
  if (cur.sess.expires_at - Date.now() < SESSION_RENEW_MS) {
    const newExpiry = Date.now() + SESSION_TTL_MS;
    stmts.renewSession.run(newExpiry, cur.sess.token_hash);
    setSessionCookie(res, cur.token, SESSION_TTL_MS);
  }
  req.user = user;
  next();
}

function startSession(res, userId) {
  const token = crypto.randomBytes(32).toString("hex");
  stmts.insertSession.run(sha256(token), userId, Date.now(), Date.now() + SESSION_TTL_MS);
  setSessionCookie(res, token, SESSION_TTL_MS);
}

function isAdminUser(u) { return ADMIN_EMAILS.includes(u.email); }

/* Feature flags & platform settings (System Configuration).
   Flags are a generic key/value store; today only "maintenance_mode" is
   consumed, but new ones plug in without a schema change. */
function flagEnabled(key) {
  const row = stmts.getFlag.get(key);
  return !!(row && row.enabled);
}
function maintenanceMessage() {
  const row = stmts.getFlag.get("maintenance_mode");
  return (row && row.value) || "ShopTrack is down for scheduled maintenance. Please try again shortly.";
}

const DEFAULT_SETTINGS = {
  platform_name: "ShopTrack",
  support_email: "",
  plan_prices: JSON.stringify({ free: 0, basic: 150, pro: 400, enterprise: 900 })
};
function getSetting(key) {
  const row = stmts.getSetting.get(key);
  return row ? row.value : (DEFAULT_SETTINGS[key] || "");
}
function planPrices() {
  try { return JSON.parse(getSetting("plan_prices")); } catch (e) { return JSON.parse(DEFAULT_SETTINGS.plan_prices); }
}

function publicUser(u) {
  return {
    id: u.id, email: u.email, shopName: u.shop_name,
    emailVerified: !!u.email_verified, twofaEnabled: !!u.totp_enabled,
    isAdmin: isAdminUser(u)
  };
}

function platformInfo(user) {
  return {
    name: getSetting("platform_name"),
    maintenanceMode: flagEnabled("maintenance_mode") && !isAdminUser(user),
    maintenanceMessage: maintenanceMessage()
  };
}

function sendVerificationEmail(user) {
  const token = issueToken(user.id, "verify", VERIFY_TTL_MS);
  const link = `${APP_URL}/api/verify-email?token=${token}`;
  return sendMail(user.email, "Verify your ShopTrack email",
    `Hello ${user.shop_name},\n\nConfirm your email address by opening this link:\n${link}\n\n` +
    `The link is valid for 7 days. If you didn't create a ShopTrack account, ignore this message.`);
}

/* ---------------- Auth endpoints ---------------- */

app.post("/api/register", authLimiter, (req, res) => {
  const body = req.body || {};
  const email = String(body.email || "").trim().toLowerCase();
  const password = String(body.password || "");
  const shopName = String(body.shopName || "").trim();
  if (!EMAIL_RE.test(email) || email.length > 254) {
    return res.status(400).json({ error: "Enter a valid email address" });
  }
  if (password.length < PASSWORD_MIN_LENGTH || password.length > 100) {
    return res.status(400).json({ error: `Password must be ${PASSWORD_MIN_LENGTH}–100 characters` });
  }
  if (shopName.length < 1 || shopName.length > 80) {
    return res.status(400).json({ error: "Enter your shop name (max 80 characters)" });
  }
  if (flagEnabled("maintenance_mode")) {
    return res.status(503).json({ error: maintenanceMessage() });
  }
  const hash = bcrypt.hashSync(password, BCRYPT_ROUNDS);
  let info;
  try {
    info = stmts.insertUser.run(email, hash, shopName, Date.now());
  } catch (e) {
    if (String(e.message).includes("UNIQUE")) {
      return res.status(409).json({ error: "An account with this email already exists" });
    }
    throw e;
  }
  const user = stmts.userById.get(info.lastInsertRowid);
  audit("register", req, user.id, email);
  sendVerificationEmail(user).catch(err => console.error("verify mail failed:", err.message));
  startSession(res, user.id);
  return res.status(201).json({ user: publicUser(user), platform: platformInfo(user) });
});

app.post("/api/login", authLimiter, (req, res) => {
  const body = req.body || {};
  const email = String(body.email || "").trim().toLowerCase();
  const password = String(body.password || "");
  if (email.length > 254 || password.length > 100) {
    return res.status(400).json({ error: "Invalid email or password" });
  }
  const user = stmts.userByEmail.get(email);
  const ok = bcrypt.compareSync(password, user ? user.password_hash : DUMMY_HASH);
  if (!user || !ok) {
    audit("login_fail", req, user ? user.id : null, email);
    return res.status(401).json({ error: "Invalid email or password" });
  }
  if (user.suspended) {
    audit("login_suspended", req, user.id, email);
    return res.status(403).json({ error: "This account has been suspended" });
  }
  if (flagEnabled("maintenance_mode") && !isAdminUser(user)) {
    return res.status(503).json({ error: maintenanceMessage() });
  }
  if (user.totp_enabled) {
    const pending = issueToken(user.id, "twofa", TWOFA_PENDING_TTL_MS);
    audit("login_2fa_challenge", req, user.id, email);
    return res.json({ twofa: true, pending });
  }
  audit("login_success", req, user.id, email);
  startSession(res, user.id);
  res.json({ user: publicUser(user), platform: platformInfo(user) });
});

app.post("/api/login/2fa", authLimiter, (req, res) => {
  const body = req.body || {};
  const pending = String(body.pending || "");
  const code = String(body.code || "").trim();
  const row = consumeToken(pending, "twofa");
  if (!row) return res.status(401).json({ error: "Sign-in expired — start again" });
  const user = stmts.userById.get(row.user_id);
  if (!user || !user.totp_enabled) return res.status(401).json({ error: "Sign-in expired — start again" });
  if (user.suspended) return res.status(403).json({ error: "This account has been suspended" });

  let valid = totpVerify(user.totp_secret, code);
  if (!valid && /^[a-z0-9-]{10,14}$/i.test(code)) {
    // Try recovery codes (single use)
    for (const rc of stmts.recoveryByUser.all(user.id)) {
      if (safeEqual(rc.code_hash, sha256(code.toLowerCase()))) {
        stmts.useRecovery.run(rc.id);
        valid = true;
        audit("login_recovery_code_used", req, user.id, user.email);
        break;
      }
    }
  }
  if (!valid) {
    // Re-issue pending token so a typo doesn't force a full restart
    const retry = issueToken(user.id, "twofa", TWOFA_PENDING_TTL_MS);
    audit("login_2fa_fail", req, user.id, user.email);
    return res.status(401).json({ error: "Wrong code — try again", pending: retry });
  }
  audit("login_success", req, user.id, user.email);
  startSession(res, user.id);
  res.json({ user: publicUser(user), platform: platformInfo(user) });
});

app.post("/api/logout", (req, res) => {
  const cur = currentSession(req);
  if (cur) {
    stmts.deleteSession.run(cur.sess.token_hash);
    audit("logout", req, cur.sess.user_id, null);
  }
  clearSessionCookie(res);
  res.json({ ok: true });
});

app.get("/api/me", requireAuth, (req, res) => {
  res.json({
    user: publicUser(req.user),
    platform: {
      name: getSetting("platform_name"),
      maintenanceMode: flagEnabled("maintenance_mode") && !isAdminUser(req.user),
      maintenanceMessage: maintenanceMessage()
    }
  });
});

/* ---------------- Email verification ---------------- */

app.get("/api/verify-email", (req, res) => {
  const row = consumeToken(String(req.query.token || ""), "verify");
  if (!row) return res.redirect("/?verify=invalid");
  stmts.setVerified.run(row.user_id);
  const u = stmts.userById.get(row.user_id);
  audit("email_verified", req, row.user_id, u ? u.email : null);
  res.redirect("/?verify=ok");
});

app.post("/api/resend-verification", requireAuth, emailLimiter, (req, res) => {
  if (req.user.email_verified) return res.json({ ok: true, already: true });
  sendVerificationEmail(req.user).catch(err => console.error("verify mail failed:", err.message));
  audit("verification_resent", req, req.user.id, req.user.email);
  res.json({ ok: true });
});

/* ---------------- Password reset ---------------- */

app.post("/api/request-reset", emailLimiter, (req, res) => {
  const email = String((req.body || {}).email || "").trim().toLowerCase();
  // Always the same response — no user enumeration
  const reply = () => res.json({ ok: true });
  if (!EMAIL_RE.test(email)) return reply();
  const user = stmts.userByEmail.get(email);
  if (!user) { audit("reset_request_unknown", req, null, email); return reply(); }
  const token = issueToken(user.id, "reset", RESET_TTL_MS);
  const link = `${APP_URL}/?reset=${token}`;
  audit("reset_requested", req, user.id, email);
  sendMail(email, "Reset your ShopTrack password",
    `Hello ${user.shop_name},\n\nReset your password by opening this link:\n${link}\n\n` +
    `The link is valid for 1 hour and can be used once. If you didn't ask for this, ignore this message.`)
    .catch(err => console.error("reset mail failed:", err.message));
  reply();
});

app.post("/api/reset-password", authLimiter, (req, res) => {
  const body = req.body || {};
  const password = String(body.password || "");
  if (password.length < 8 || password.length > 100) {
    return res.status(400).json({ error: "Password must be 8–100 characters" });
  }
  const row = consumeToken(String(body.token || ""), "reset");
  if (!row) return res.status(400).json({ error: "This reset link is invalid or has expired" });
  stmts.setPassword.run(bcrypt.hashSync(password, BCRYPT_ROUNDS), row.user_id);
  stmts.deleteUserSessions.run(row.user_id); // revoke every existing session
  const u = stmts.userById.get(row.user_id);
  audit("reset_completed", req, row.user_id, u ? u.email : null);
  res.json({ ok: true });
});

/* ---------------- Two-factor authentication ---------------- */

app.post("/api/2fa/setup", requireAuth, (req, res) => {
  if (req.user.totp_enabled) return res.status(400).json({ error: "2FA is already enabled" });
  const secret = base32Encode(crypto.randomBytes(20));
  stmts.setTotpSecret.run(secret, req.user.id);
  const label = encodeURIComponent(`ShopTrack:${req.user.email}`);
  const otpauth = `otpauth://totp/${label}?secret=${secret}&issuer=ShopTrack&algorithm=SHA1&digits=6&period=30`;
  res.json({ secret, otpauth });
});

app.post("/api/2fa/enable", requireAuth, authLimiter, (req, res) => {
  const code = String((req.body || {}).code || "");
  if (req.user.totp_enabled) return res.status(400).json({ error: "2FA is already enabled" });
  if (!req.user.totp_secret) return res.status(400).json({ error: "Start 2FA setup first" });
  if (!totpVerify(req.user.totp_secret, code)) {
    return res.status(400).json({ error: "Wrong code — check your authenticator app" });
  }
  stmts.enableTotp.run(req.user.id);
  stmts.deleteRecovery.run(req.user.id);
  const codes = [];
  for (let i = 0; i < 8; i++) {
    const c = crypto.randomBytes(6).toString("hex").match(/.{4}/g).join("-"); // xxxx-xxxx-xxxx
    codes.push(c);
    stmts.insertRecovery.run(req.user.id, sha256(c));
  }
  audit("2fa_enabled", req, req.user.id, req.user.email);
  res.json({ ok: true, recoveryCodes: codes });
});

app.post("/api/2fa/disable", requireAuth, authLimiter, (req, res) => {
  const password = String((req.body || {}).password || "");
  if (!bcrypt.compareSync(password, req.user.password_hash)) {
    return res.status(401).json({ error: "Wrong password" });
  }
  stmts.disableTotp.run(req.user.id);
  stmts.deleteRecovery.run(req.user.id);
  audit("2fa_disabled", req, req.user.id, req.user.email);
  res.json({ ok: true });
});

/* ---------------- Platform admin (superadmin console) ----------------
   Admin status comes only from the ADMIN_EMAILS environment variable and is
   re-checked on every request. Admin actions never expose a shop's business
   ledger — only account metadata — and every action is audit-logged. */

function requireAdmin(req, res, next) {
  if (ADMIN_IP_ALLOWLIST.length && !ADMIN_IP_ALLOWLIST.includes(req.ip)) {
    audit("admin_ip_blocked", req, null, null);
    return res.status(403).json({ error: "Forbidden" });
  }
  requireAuth(req, res, () => {
    if (!isAdminUser(req.user)) return res.status(403).json({ error: "Forbidden" });
    next();
  });
}

function adminTarget(req, res) {
  const id = parseInt(req.params.id, 10);
  if (!Number.isInteger(id)) { res.status(400).json({ error: "Bad id" }); return null; }
  const target = stmts.userById.get(id);
  if (!target) { res.status(404).json({ error: "No such shop" }); return null; }
  return target;
}

app.get("/api/admin/overview", requireAdmin, (req, res) => {
  const now = Date.now();
  const prices = planPrices();
  const shops = stmts.listShops.all().map(s => ({
    id: s.id, email: s.email, shopName: s.shop_name,
    emailVerified: !!s.email_verified, twofaEnabled: !!s.totp_enabled,
    suspended: !!s.suspended, isAdmin: ADMIN_EMAILS.includes(s.email),
    plan: s.plan, planStatus: s.plan_status, trialEndsAt: s.trial_ends_at,
    createdAt: s.created_at, dataUpdated: s.data_updated,
    dataBytes: s.data_bytes || 0, products: s.products || 0, sales: s.sales || 0
  }));
  const revenue = shops.reduce((t, s) =>
    t + (s.planStatus === "active" ? (prices[s.plan] || 0) : 0), 0);
  res.json({
    stats: {
      shops: shops.length,
      verified: shops.filter(s => s.emailVerified).length,
      suspended: shops.filter(s => s.suspended).length,
      newLast7d: shops.filter(s => s.createdAt > now - 7 * 86400000).length,
      activeLast7d: shops.filter(s => s.dataUpdated && s.dataUpdated > now - 7 * 86400000).length,
      signedInNow: stmts.countActiveSessions.get(now).n,
      storageBytes: shops.reduce((t, s) => t + s.dataBytes, 0),
      openTickets: stmts.countOpenTickets.get().n,
      mrr: revenue
    },
    shops,
    backups: listBackups()
  });
});

app.get("/api/admin/analytics", requireAdmin, (req, res) => {
  const days = 30;
  const since = Date.now() - days * 86400000;
  const prices = planPrices();
  const shops = stmts.listShops.all();

  const dayKey = (ts) => new Date(ts).toISOString().slice(0, 10);
  const growth = new Map();
  for (const row of stmts.signupsSince.all(since)) {
    const k = dayKey(row.created_at);
    growth.set(k, (growth.get(k) || 0) + 1);
  }
  const growthSeries = [];
  for (let i = days - 1; i >= 0; i--) {
    const ts = Date.now() - i * 86400000;
    const k = dayKey(ts);
    growthSeries.push({ day: k, count: growth.get(k) || 0 });
  }

  const byPlan = {};
  for (const s of shops) {
    if (!byPlan[s.plan]) byPlan[s.plan] = { plan: s.plan, shops: 0, revenue: 0 };
    byPlan[s.plan].shops += 1;
    if (s.plan_status === "active") byPlan[s.plan].revenue += (prices[s.plan] || 0);
  }

  res.json({
    growth: growthSeries,
    revenueByPlan: Object.values(byPlan),
    totalMrr: Object.values(byPlan).reduce((t, p) => t + p.revenue, 0),
    errors5xxSinceBoot: errorStats.total5xx,
    processUptimeSec: Math.floor(process.uptime())
  });
});

app.get("/api/admin/audit", requireAdmin, (req, res) => {
  const limit = Math.min(200, Math.max(1, parseInt(req.query.limit, 10) || 50));
  res.json({ events: stmts.auditRecent.all(limit) });
});

app.get("/api/admin/shops/export.csv", requireAdmin, (req, res) => {
  const rows = stmts.listShops.all();
  const esc = (v) => `"${String(v == null ? "" : v).replace(/"/g, '""')}"`;
  const header = ["id", "shop_name", "email", "plan", "plan_status", "suspended", "email_verified", "twofa_enabled", "products", "sales", "created_at"];
  const lines = [header.join(",")];
  for (const s of rows) {
    lines.push([
      s.id, esc(s.shop_name), esc(s.email), s.plan, s.plan_status,
      s.suspended, s.email_verified, s.totp_enabled, s.products || 0, s.sales || 0,
      new Date(s.created_at).toISOString()
    ].join(","));
  }
  audit("admin_export_shops", req, req.user.id, req.user.email);
  res.setHeader("Content-Type", "text/csv");
  res.setHeader("Content-Disposition", `attachment; filename="shoptrack-shops-${new Date().toISOString().slice(0, 10)}.csv"`);
  res.send(lines.join("\n"));
});

const PLAN_NAMES = ["free", "basic", "pro", "enterprise"];
const PLAN_STATUSES = ["active", "trial", "expired", "cancelled"];

app.post("/api/admin/shops", requireAdmin, authLimiter, (req, res) => {
  const body = req.body || {};
  const email = String(body.email || "").trim().toLowerCase();
  const shopName = String(body.shopName || "").trim();
  if (!EMAIL_RE.test(email) || email.length > 254) {
    return res.status(400).json({ error: "Enter a valid email address" });
  }
  if (shopName.length < 1 || shopName.length > 80) {
    return res.status(400).json({ error: "Enter a shop name (max 80 characters)" });
  }
  // The admin never chooses or sees the account's password: a random,
  // unguessable hash is stored and the owner sets their own via the normal
  // password-reset flow (same single-use, expiring, hashed-token mechanism).
  const randomHash = bcrypt.hashSync(crypto.randomBytes(24).toString("hex"), BCRYPT_ROUNDS);
  let info;
  try {
    info = stmts.insertUser.run(email, randomHash, shopName, Date.now());
  } catch (e) {
    if (String(e.message).includes("UNIQUE")) {
      return res.status(409).json({ error: "An account with this email already exists" });
    }
    throw e;
  }
  const user = stmts.userById.get(info.lastInsertRowid);
  const token = issueToken(user.id, "reset", RESET_TTL_MS);
  const link = `${APP_URL}/?reset=${token}`;
  sendMail(email, "Welcome to ShopTrack — set your password",
    `Hello ${shopName},\n\nAn administrator created a ShopTrack account for you.\n` +
    `Set your password to get started:\n${link}\n\nThe link is valid for 1 hour.`)
    .catch(err => console.error("welcome mail failed:", err.message));
  audit("admin_create_shop", req, req.user.id, email);
  res.status(201).json({ ok: true, shopId: user.id });
});

app.patch("/api/admin/shops/:id", requireAdmin, (req, res) => {
  const t = adminTarget(req, res); if (!t) return;
  const body = req.body || {};
  if (body.shopName !== undefined) {
    const name = String(body.shopName).trim();
    if (name.length < 1 || name.length > 80) return res.status(400).json({ error: "Shop name must be 1–80 characters" });
    stmts.updateShopName.run(name, t.id);
  }
  if (body.plan !== undefined || body.planStatus !== undefined) {
    const plan = PLAN_NAMES.includes(body.plan) ? body.plan : t.plan;
    const status = PLAN_STATUSES.includes(body.planStatus) ? body.planStatus : t.plan_status;
    const trialEndsAt = body.trialEndsAt ? Number(body.trialEndsAt) || null : null;
    stmts.updatePlan.run(plan, status, trialEndsAt, t.id);
  }
  audit("admin_edit_shop", req, req.user.id, t.email);
  res.json({ ok: true });
});

app.post("/api/admin/shops/:id/suspend", requireAdmin, (req, res) => {
  const t = adminTarget(req, res); if (!t) return;
  if (t.id === req.user.id) return res.status(400).json({ error: "You can't suspend your own admin account" });
  stmts.setSuspended.run(1, t.id);
  stmts.deleteUserSessions.run(t.id); // sign them out everywhere immediately
  audit("admin_suspend", req, req.user.id, t.email);
  res.json({ ok: true });
});

app.post("/api/admin/shops/:id/unsuspend", requireAdmin, (req, res) => {
  const t = adminTarget(req, res); if (!t) return;
  stmts.setSuspended.run(0, t.id);
  audit("admin_unsuspend", req, req.user.id, t.email);
  res.json({ ok: true });
});

app.post("/api/admin/shops/:id/verify", requireAdmin, (req, res) => {
  const t = adminTarget(req, res); if (!t) return;
  stmts.setVerified.run(t.id);
  audit("admin_verify_email", req, req.user.id, t.email);
  res.json({ ok: true });
});

app.post("/api/admin/shops/:id/reset-2fa", requireAdmin, (req, res) => {
  const t = adminTarget(req, res); if (!t) return;
  stmts.disableTotp.run(t.id);
  stmts.deleteRecovery.run(t.id);
  audit("admin_reset_2fa", req, req.user.id, t.email);
  res.json({ ok: true });
});

app.post("/api/admin/shops/:id/send-reset", requireAdmin, emailLimiter, (req, res) => {
  const t = adminTarget(req, res); if (!t) return;
  const token = issueToken(t.id, "reset", RESET_TTL_MS);
  const link = `${APP_URL}/?reset=${token}`;
  sendMail(t.email, "Reset your ShopTrack password",
    `Hello ${t.shop_name},\n\nA password reset was requested for your account:\n${link}\n\n` +
    `The link is valid for 1 hour and can be used once.`)
    .catch(err => console.error("reset mail failed:", err.message));
  audit("admin_send_reset", req, req.user.id, t.email);
  res.json({ ok: true });
});

app.get("/api/admin/shops/:id/logins", requireAdmin, (req, res) => {
  const t = adminTarget(req, res); if (!t) return;
  res.json({ events: stmts.auditForUser.all(t.id, 50) });
});

app.post("/api/admin/shops/:id/delete", requireAdmin, (req, res) => {
  const t = adminTarget(req, res); if (!t) return;
  if (t.id === req.user.id) return res.status(400).json({ error: "You can't delete your own admin account" });
  stmts.deleteUser.run(t.id); // sessions, data, tokens, recovery codes cascade
  audit("admin_delete_shop", req, req.user.id, t.email);
  res.json({ ok: true });
});

app.post("/api/admin/backup", requireAdmin, async (req, res) => {
  const file = await runBackup();
  audit("admin_backup", req, req.user.id, req.user.email);
  if (!file) return res.status(500).json({ error: "Backup failed — check server logs" });
  res.json({ ok: true, file });
});

app.get("/api/admin/system", requireAdmin, (req, res) => {
  // WAL mode keeps recent writes in -wal until a checkpoint, so the main
  // file alone understates real disk usage — sum all three.
  let dbBytes = 0;
  for (const suffix of ["", "-wal", "-shm"]) {
    try { dbBytes += fs.statSync(path.join(DATA_DIR, "shoptrack.db" + suffix)).size; } catch (e) { /* not present */ }
  }
  res.json({
    node: process.version,
    uptimeSec: Math.floor(process.uptime()),
    memoryMB: Math.round(process.memoryUsage().rss / 1048576),
    mode: PROD ? "production" : "development",
    dbBytes,
    smtpConfigured: !!mailer,
    backupIntervalHours: BACKUP_INTERVAL_MS / 3600000,
    backupKeep: BACKUP_KEEP,
    adminCount: ADMIN_EMAILS.length,
    passwordMinLength: PASSWORD_MIN_LENGTH,
    ipAllowlistActive: ADMIN_IP_ALLOWLIST.length > 0,
    ipAllowlistSize: ADMIN_IP_ALLOWLIST.length,
    errors5xxSinceBoot: errorStats.total5xx
  });
});

/* ---------------- System configuration: settings & feature flags ---------------- */

const SETTINGS_KEYS = ["platform_name", "support_email", "plan_prices"];

app.get("/api/admin/settings", requireAdmin, (req, res) => {
  const out = {};
  for (const k of SETTINGS_KEYS) out[k] = getSetting(k);
  res.json({ settings: out });
});

app.put("/api/admin/settings", requireAdmin, (req, res) => {
  const body = (req.body || {}).settings || {};
  for (const k of SETTINGS_KEYS) {
    if (body[k] === undefined) continue;
    let v = body[k];
    if (k === "plan_prices") {
      let parsed;
      try { parsed = JSON.parse(v); } catch (e) { return res.status(400).json({ error: "Plan prices must be valid JSON" }); }
      if (typeof parsed !== "object" || Array.isArray(parsed)) return res.status(400).json({ error: "Plan prices must be a JSON object" });
      v = JSON.stringify(parsed);
    } else {
      v = String(v).slice(0, 200);
    }
    stmts.setSetting.run(k, v);
  }
  audit("admin_settings_update", req, req.user.id, req.user.email);
  res.json({ ok: true });
});

app.get("/api/admin/flags", requireAdmin, (req, res) => {
  res.json({ flags: stmts.allFlags.all().map(f => ({ key: f.key, enabled: !!f.enabled, value: f.value, updatedAt: f.updated_at })) });
});

app.put("/api/admin/flags/:key", requireAdmin, (req, res) => {
  const key = String(req.params.key || "").trim();
  if (!/^[a-z][a-z0-9_]{1,49}$/.test(key)) return res.status(400).json({ error: "Invalid flag key" });
  const body = req.body || {};
  const enabled = body.enabled ? 1 : 0;
  const value = body.value != null ? String(body.value).slice(0, 500) : null;
  stmts.setFlag.run(key, enabled, value, Date.now());
  audit(`admin_flag_${key}_${enabled ? "on" : "off"}`, req, req.user.id, req.user.email);
  res.json({ ok: true });
});

/* ---------------- Support Center ---------------- */

app.get("/api/admin/tickets", requireAdmin, (req, res) => {
  const limit = Math.min(200, Math.max(1, parseInt(req.query.limit, 10) || 100));
  res.json({ tickets: stmts.listTickets.all(limit) });
});

app.post("/api/admin/tickets/:id/resolve", requireAdmin, (req, res) => {
  const id = parseInt(req.params.id, 10);
  const ticket = stmts.ticketById.get(id);
  if (!ticket) return res.status(404).json({ error: "No such ticket" });
  const reply = String((req.body || {}).reply || "").slice(0, 2000);
  stmts.resolveTicket.run(reply || null, Date.now(), id);
  audit("admin_resolve_ticket", req, req.user.id, req.user.email);
  res.json({ ok: true });
});

/* ---------------- Shop data (per-tenant) ---------------- */

const BLOB_KEYS = ["products", "retailers", "suppliers", "sales", "movements", "payments"];

function validBlob(data) {
  if (!data || typeof data !== "object" || Array.isArray(data)) return false;
  for (const k of BLOB_KEYS) if (!Array.isArray(data[k])) return false;
  return true;
}

app.get("/api/data", requireAuth, (req, res) => {
  const row = stmts.getBlob.get(req.user.id);
  if (!row) return res.json({ data: null, updatedAt: null });
  res.json({ data: JSON.parse(row.blob), updatedAt: row.updated_at });
});

app.put("/api/data", requireAuth, (req, res) => {
  if (flagEnabled("maintenance_mode") && !isAdminUser(req.user)) {
    return res.status(503).json({ error: maintenanceMessage() });
  }
  const data = (req.body || {}).data;
  if (!validBlob(data)) {
    return res.status(400).json({ error: "Invalid data format" });
  }
  const blob = JSON.stringify(data);
  if (Buffer.byteLength(blob, "utf8") > MAX_BLOB_BYTES) {
    return res.status(413).json({ error: "Data too large" });
  }
  const now = Date.now();
  stmts.upsertBlob.run(req.user.id, blob, now);
  res.json({ ok: true, updatedAt: now });
});

/* ---------------- Support tickets (shop-facing) ---------------- */

app.get("/api/support", requireAuth, (req, res) => {
  res.json({ tickets: stmts.ticketsByUser.all(req.user.id) });
});

app.post("/api/support", requireAuth, emailLimiter, (req, res) => {
  const subject = String((req.body || {}).subject || "").trim().slice(0, 140);
  const message = String((req.body || {}).message || "").trim().slice(0, 4000);
  if (!subject) return res.status(400).json({ error: "Enter a subject" });
  if (!message) return res.status(400).json({ error: "Enter a message" });
  stmts.insertTicket.run(req.user.id, subject, message, Date.now());
  audit("ticket_created", req, req.user.id, req.user.email);
  res.status(201).json({ ok: true });
});

/* ---------------- Static frontend ---------------- */

// Standalone platform-admin console (the page shell is public; every piece
// of data on it comes from the admin-gated API above)
app.get("/admin", (req, res) => {
  res.setHeader("Cache-Control", "no-cache");
  res.sendFile(path.join(__dirname, "public", "admin.html"));
});

app.use(express.static(path.join(__dirname, "public"), {
  index: "index.html",
  setHeaders: (res, filePath) => {
    if (filePath.endsWith("sw.js") || filePath.endsWith("index.html")) {
      res.setHeader("Cache-Control", "no-cache");
    }
  }
}));

app.use("/api", (req, res) => res.status(404).json({ error: "Not found" }));

// Central error handler — never leak internals to clients
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  if (err && err.type === "entity.too.large") {
    return res.status(413).json({ error: "Request too large" });
  }
  if (err && (err.type === "entity.parse.failed" || err instanceof SyntaxError)) {
    return res.status(400).json({ error: "Invalid request body" });
  }
  console.error(new Date().toISOString(), err && err.message);
  res.status(500).json({ error: "Something went wrong" });
});

const server = app.listen(PORT, () => {
  console.log(`ShopTrack listening on http://localhost:${PORT} (${PROD ? "production" : "development"})`);
  if (!mailer) console.log("SMTP not configured — emails will be printed to this console.");
});

function shutdown() {
  server.close(() => { db.close(); process.exit(0); });
  setTimeout(() => process.exit(0), 5000).unref();
}
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
