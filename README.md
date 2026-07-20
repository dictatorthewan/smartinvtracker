# ShopTrack — Wholesale Inventory & Sales SaaS

Mobile-first inventory and sales management for small wholesale/retail
businesses in Ghana (GHS, Mobile Money as a payment method). Multi-tenant:
each shop registers an account and its data is private to that account.

## Run locally

```
npm install
npm start
```

Open http://localhost:8123, create a shop account, and you're in. New accounts
start with an empty ledger and a short guided "get started" flow — every
number in the app comes from transactions the shop records itself.

On a phone the app is installable ("Add to Home Screen" / PWA) and the UI
keeps working offline; changes sync to the server when back online.

The UI is fully responsive from one codebase: phones get a bottom tab bar and
bottom-sheet modals; at ≥ 1000px (laptop/desktop) the tab bar becomes a left
sidebar, Sales/Inventory/Reports switch to two-column layouts, and modals
become centered dialogs. No separate desktop markup — the transformation is
pure CSS (`public/styles.css`, "Desktop layout" section).

## Architecture

| Piece | Tech | Notes |
|---|---|---|
| Backend | Node.js + Express | `server.js` — auth, sessions, per-tenant data API |
| Database | SQLite (better-sqlite3, WAL) | `data/shoptrack.db` — users, sessions, shop data |
| Frontend | Vanilla HTML/CSS/JS PWA | `public/` — served statically by the same server |

Shop data is stored per account as a validated transaction log (products,
retailers, suppliers, sales, stock movements, payments). All financial numbers
(stock levels, balances, revenue, profit) are derived from transactions —
never entered directly.

## Security measures

- **Passwords:** bcrypt (cost 12); length rules enforced server-side; login
  errors and timing are identical for wrong-password and unknown-email
  (no user enumeration via timing).
- **Password reset:** single-use, SHA-256-hashed tokens valid for 1 hour;
  completing a reset revokes every existing session for the account; reset
  requests always return the same response (no user enumeration).
- **Email verification:** single-use hashed tokens valid for 7 days, with
  resend from Settings. Email goes through SMTP when configured
  (`.env.example`); in development links are printed to the server console.
- **Two-factor authentication:** TOTP (RFC 6238, works with Google
  Authenticator / Authy / etc.) with ±1 step tolerance, enabled from Settings.
  Login becomes a two-step flow (password → 6-digit code). Eight single-use
  recovery codes are issued on enable (only hashes stored). Disabling requires
  the account password.
- **Sessions:** 256-bit random tokens in `httpOnly` + `SameSite=Strict`
  cookies (`Secure` in production). Only a SHA-256 hash of the token is stored
  in the DB, so a database leak cannot hijack live sessions. 30-day expiry with
  sliding renewal; server-side revocation on sign-out; expired sessions purged.
- **Tenant isolation:** every data read/write is keyed by the user id from the
  session — client input can never select another tenant's rows.
- **CSRF:** `SameSite=Strict` cookies, a required `X-Requested-With` custom
  header, and Origin/Host validation on all state-changing requests.
- **Rate limiting:** 20 auth attempts / 15 min / IP (blocks credential
  stuffing), 10 email sends / hour / IP (blocks mail bombing), 300 API
  requests / min / IP overall.
- **Injection:** all SQL via prepared statements; all user strings HTML-escaped
  before rendering; JSON bodies size-capped (2 MB) and shape-validated.
- **Strict CSP:** `script-src 'self'` — no inline scripts or handlers anywhere;
  the UI is wired entirely through event delegation on `data-action`
  attributes. Plus `X-Content-Type-Options`, `X-Frame-Options: DENY`,
  `Referrer-Policy`, `Permissions-Policy`, COOP/CORP; HSTS + HTTPS redirect
  when `NODE_ENV=production`.
- **Audit log:** security-relevant events (register, login success/failure,
  2FA challenges and failures, recovery-code use, resets, verification,
  2FA on/off, logout) recorded in the `audit_log` table with timestamp and IP.
- **Automated backups:** SQLite snapshots to `data/backups/` on boot and every
  `BACKUP_INTERVAL_HOURS` (default 24 h), keeping the newest `BACKUP_KEEP`
  (default 14).
- **Hygiene:** no secrets in code (see `.env.example`); DB and env files
  gitignored; no stack traces or internals in client-facing errors;
  `x-powered-by` disabled; service worker never caches API responses.

## Superadmin console

Accounts listed in the `ADMIN_EMAILS` environment variable (comma-separated)
get an extra **Admin** tab: platform stats (shops, activity, storage), the
full shop list with per-shop actions (suspend/unsuspend, mark email verified,
reset a locked-out user's 2FA, send a password-reset link, delete a shop and
all its data), manual backups, and the audit log.

Admin design notes:
- Admin status is derived from `ADMIN_EMAILS` on every request — there is no
  database flag and no endpoint that can grant it.
- Admins see shop **metadata** only (counts, sizes, activity) — never a shop's
  business ledger.
- Suspending signs the shop out everywhere immediately; deleting cascades all
  of the shop's data. Admins cannot suspend or delete their own account.
- Every admin action is written to the audit log with IP.

## Deploying to production

1. Set `NODE_ENV=production` (enables HTTPS redirect, HSTS, Secure cookies,
   `trust proxy`). See `.env.example`.
2. Run behind an HTTPS reverse proxy (Caddy/nginx) or a platform that
   terminates TLS (Railway, Render, Fly.io, a VPS).
3. Persist the `data/` directory (it holds the SQLite database) and back it up.
4. `npm start`.

## Project layout

```
server.js          backend: auth, sessions, security middleware, data API
public/            frontend PWA (index.html, app.js, styles.css, sw.js, …)
data/              SQLite database (created at runtime, gitignored)
.env.example       production configuration reference
```
