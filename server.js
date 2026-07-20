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
`);
// Migrations for databases created before these columns existed
for (const col of ["email_verified INTEGER NOT NULL DEFAULT 0", "totp_secret TEXT", "totp_enabled INTEGER NOT NULL DEFAULT 0", "suspended INTEGER NOT NULL DEFAULT 0"]) {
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
  listShops: db.prepare(`SELECT u.id, u.email, u.shop_name, u.email_verified, u.totp_enabled, u.suspended, u.created_at,
      d.updated_at AS data_updated, length(d.blob) AS data_bytes,
      json_array_length(d.blob, '$.products') AS products,
      json_array_length(d.blob, '$.sales') AS sales
    FROM users u LEFT JOIN shop_data d ON d.user_id = u.id
    ORDER BY u.created_at DESC`),
  countActiveSessions: db.prepare("SELECT COUNT(DISTINCT user_id) AS n FROM sessions WHERE expires_at > ?"),
  auditRecent: db.prepare("SELECT ts, user_id, email, event, ip FROM audit_log ORDER BY id DESC LIMIT ?"),
  getBlob: db.prepare("SELECT blob, updated_at FROM shop_data WHERE user_id = ?"),
  upsertBlob: db.prepare(`INSERT INTO shop_data (user_id, blob, updated_at) VALUES (?, ?, ?)
                          ON CONFLICT(user_id) DO UPDATE SET blob = excluded.blob, updated_at = excluded.updated_at`)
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

function publicUser(u) {
  return {
    id: u.id, email: u.email, shopName: u.shop_name,
    emailVerified: !!u.email_verified, twofaEnabled: !!u.totp_enabled,
    isAdmin: isAdminUser(u)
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
  if (password.length < 8 || password.length > 100) {
    return res.status(400).json({ error: "Password must be 8–100 characters" });
  }
  if (shopName.length < 1 || shopName.length > 80) {
    return res.status(400).json({ error: "Enter your shop name (max 80 characters)" });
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
  return res.status(201).json({ user: publicUser(user) });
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
  if (user.totp_enabled) {
    const pending = issueToken(user.id, "twofa", TWOFA_PENDING_TTL_MS);
    audit("login_2fa_challenge", req, user.id, email);
    return res.json({ twofa: true, pending });
  }
  audit("login_success", req, user.id, email);
  startSession(res, user.id);
  res.json({ user: publicUser(user) });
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
  res.json({ user: publicUser(user) });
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
  res.json({ user: publicUser(req.user) });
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
  const shops = stmts.listShops.all().map(s => ({
    id: s.id, email: s.email, shopName: s.shop_name,
    emailVerified: !!s.email_verified, twofaEnabled: !!s.totp_enabled,
    suspended: !!s.suspended, isAdmin: ADMIN_EMAILS.includes(s.email),
    createdAt: s.created_at, dataUpdated: s.data_updated,
    dataBytes: s.data_bytes || 0, products: s.products || 0, sales: s.sales || 0
  }));
  res.json({
    stats: {
      shops: shops.length,
      verified: shops.filter(s => s.emailVerified).length,
      suspended: shops.filter(s => s.suspended).length,
      newLast7d: shops.filter(s => s.createdAt > now - 7 * 86400000).length,
      activeLast7d: shops.filter(s => s.dataUpdated && s.dataUpdated > now - 7 * 86400000).length,
      signedInNow: stmts.countActiveSessions.get(now).n,
      storageBytes: shops.reduce((t, s) => t + s.dataBytes, 0)
    },
    shops,
    backups: listBackups()
  });
});

app.get("/api/admin/audit", requireAdmin, (req, res) => {
  const limit = Math.min(200, Math.max(1, parseInt(req.query.limit, 10) || 50));
  res.json({ events: stmts.auditRecent.all(limit) });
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

/* ---------------- Static frontend ---------------- */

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
