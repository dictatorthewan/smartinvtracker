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
| Database | libSQL (`@libsql/client`) | Local file in dev, [Turso](https://turso.tech) in production — same schema either way |
| Frontend | Vanilla HTML/CSS/JS PWA | `public/` — served statically by the same server |

### Database: local file in dev, Turso in production

No database server to install and no account needed for local development —
`npm start` uses a local SQLite-compatible file at `data/shoptrack.db`
automatically. For production, create a free database at
[turso.tech](https://turso.tech) (persists indefinitely, no credit card,
generous free tier) and set two environment variables:

```
TURSO_DATABASE_URL=libsql://your-db-name.turso.io
TURSO_AUTH_TOKEN=your-turso-auth-token
```

Same code, same SQL, same schema — only the connection target changes. This
is why the app can run on a **free** hosting tier with no persistent disk
(e.g. Render's free web service): the database lives on Turso, not on the
app server's ephemeral filesystem, and production needs no native module
build at all (the remote client is pure JS over HTTP; only local-file mode
uses a native binary, and that only matters for your own dev machine).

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
- **Database durability:** in production, Turso handles backups and
  point-in-time recovery on its own infrastructure — nothing to schedule.
  The admin console's Export tab additionally offers an on-demand JSON
  portability snapshot (business data + account metadata only — no password
  hashes, TOTP secrets, or tokens), streamed straight to the browser rather
  than stored on the app server's disk.
- **Hygiene:** no secrets in code (see `.env.example`); DB and env files
  gitignored; no stack traces or internals in client-facing errors;
  `x-powered-by` disabled; service worker never caches API responses.

## Superadmin console

A **standalone** console at **`/admin`** — separate HTML/CSS/JS from the shop
app, sharing only the design language and the auth/session system. Accounts
listed in the `ADMIN_EMAILS` environment variable (comma-separated) sign in
there directly; visiting `/` with an admin session redirects to `/admin`
automatically. Admin accounts are **management-only** — they have no shop
screens or business ledger of their own. To also run a shop, use a separate
(non-admin) email.

Tabs:
- **Overview** — platform stats (shop count, active-in-7-days, suspended,
  verified, storage, open tickets, MRR) and the newest shops + latest activity.
- **Shops** — create a shop (the owner sets their own password via an emailed
  link — the admin never sees or chooses it), edit name/plan/status/trial
  date, per-shop login history, suspend/unsuspend, mark verified, reset a
  locked-out user's 2FA, send a password-reset link, delete a shop and all
  its data, and a CSV export of every shop.
- **Analytics** — signups by day (30-day chart), estimated MRR and revenue by
  plan, and the in-memory server error count.
- **Security** — 2FA adoption across shops, admin IP-allowlist status,
  password policy, and current signed-in session count.
- **Configuration** — maintenance mode (with a custom message shown to
  users), platform name / support email, and plan prices used for the
  revenue estimate.
- **Support** — a lightweight ticket log: shop owners submit a message from
  their app's Settings screen; admins reply and resolve here.
- **Audit log**, **Export** (JSON data portability snapshot), **System**
  (server/runtime info, including whether storage is Turso or a local file).

Design notes:
- Admin status is derived from `ADMIN_EMAILS` on every request — there is no
  database flag and no endpoint that can grant it.
- Admins see shop **metadata** only (counts, sizes, activity) — never a shop's
  business ledger.
- Suspending signs the shop out everywhere immediately; deleting cascades all
  of the shop's data. Admins cannot suspend or delete their own account.
- **Maintenance mode** blocks new registrations and logins for everyone except
  admins; shop owners already signed in can still view their data but can't
  save changes (`PUT /api/data` returns `503` with the configured message).
- **Billing** is manual plan/status labels, not a real payment processor — no
  processor is wired up, so "revenue" is an estimate from admin-assigned
  plans, clearly labeled as such in the UI.
- **Role tiers** (e.g. support-only admins) were intentionally deferred —
  today `ADMIN_EMAILS` grants full power to every listed address. Revisit if
  you hire staff who need restricted access.
- **Device management** was intentionally left out — there's no native
  device layer to track meaningfully in a web app; login history (per-shop,
  from the audit log) is the closest useful equivalent.
- Optional `ADMIN_IP_ALLOWLIST` (comma-separated IPs) restricts who can call
  the admin API at all, even with valid admin credentials + 2FA.
- Every admin action is written to the audit log with IP.

## Deploying to production

1. Create a free database at [turso.tech](https://turso.tech) and note its
   URL and auth token.
2. Set `TURSO_DATABASE_URL`, `TURSO_AUTH_TOKEN`, `NODE_ENV=production`,
   `APP_URL` (your real domain), and `ADMIN_EMAILS`. See `.env.example` for
   the full list including optional SMTP settings.
3. Deploy behind HTTPS — any platform that terminates TLS works (Render,
   Railway, Fly.io, a VPS behind Caddy/nginx). Because storage is Turso, not
   a local file, **no persistent disk is required** — a free-tier web
   service is enough.
4. `npm start` (or let the platform run it — `package.json`'s `start`
   script is `node server.js`).

## Project layout

```
server.js          backend: auth, sessions, security middleware, data API
public/            frontend PWA (index.html, app.js, styles.css, sw.js, …)
                    + standalone admin console (admin.html, admin.js, admin.css)
data/              local-file database for development only (gitignored)
.env.example       production configuration reference
```
