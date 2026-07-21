/* ShopTrack — standalone platform-admin console.
   Talks only to the admin-gated API; every action is audit-logged server-side.
   No inline handlers (strict CSP) — all events are delegated. */

"use strict";

let me = null;
let pendingTwofa = null;
let currentTab = "overview";
let shopSearch = "";
let auditSearch = "";

/* ================= API ================= */

async function api(path, method = "GET", body) {
  let res;
  try {
    res = await fetch("/api" + path, {
      method,
      headers: body
        ? { "Content-Type": "application/json", "X-Requested-With": "fetch" }
        : { "X-Requested-With": "fetch" },
      credentials: "same-origin",
      body: body ? JSON.stringify(body) : undefined
    });
  } catch (e) {
    throw new Error("network");
  }
  if (res.status === 401 && path !== "/login" && path !== "/login/2fa") {
    showLogin();
    throw new Error("unauthed");
  }
  let j = {};
  try { j = await res.json(); } catch (e) { /* no body */ }
  if (!res.ok) {
    const err = new Error(j.error || "Something went wrong");
    err.payload = j;
    throw err;
  }
  return j;
}

/* ================= Helpers ================= */

function esc(str) {
  return String(str == null ? "" : str)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}
function fmtDate(ts) {
  return new Date(ts).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" });
}
function fmtDateTime(ts) {
  return new Date(ts).toLocaleDateString("en-GB", { day: "numeric", month: "short" }) +
    ", " + new Date(ts).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" });
}
function fmtBytes(n) {
  if (!n) return "0 KB";
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
  return (n / (1024 * 1024)).toFixed(2) + " MB";
}
function fmtUptime(sec) {
  const d = Math.floor(sec / 86400), h = Math.floor((sec % 86400) / 3600), m = Math.floor((sec % 3600) / 60);
  return (d ? d + "d " : "") + h + "h " + m + "m";
}

let toastTimer = null;
function toast(msg) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.classList.remove("hidden");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add("hidden"), 2600);
}

function openModal(title, bodyHTML) {
  const root = document.getElementById("modal-root");
  const sheet = document.getElementById("modal-sheet");
  sheet.innerHTML =
    `<div class="modal-title"><span>${esc(title)}</span>` +
    `<button class="modal-close" data-action="close-modal">✕</button></div>` + bodyHTML;
  root.classList.remove("hidden");
}
function closeModal() {
  document.getElementById("modal-root").classList.add("hidden");
}

/* ================= Auth ================= */

function authError(msg) {
  const el = document.getElementById("auth-error");
  el.textContent = msg || "";
  el.classList.toggle("hidden", !msg);
}

function showLogin(msg) {
  me = null;
  document.body.classList.add("unauthed");
  document.getElementById("auth-screen").classList.remove("hidden");
  document.getElementById("login-form").classList.remove("hidden");
  document.getElementById("twofa-form").classList.add("hidden");
  authError(msg);
}

function enterConsole(user) {
  me = user;
  document.body.classList.remove("unauthed");
  document.getElementById("auth-screen").classList.add("hidden");
  document.getElementById("header-admin").textContent = user.email;
  authError("");
  renderTab();
}

function afterLogin(user) {
  if (!user.isAdmin) {
    showLogin("That account is not a platform administrator.");
    return;
  }
  enterConsole(user);
}

async function doLogin(e) {
  e.preventDefault();
  authError("");
  try {
    const r = await api("/login", "POST", {
      email: document.getElementById("login-email").value,
      password: document.getElementById("login-password").value
    });
    if (r.twofa) {
      pendingTwofa = r.pending;
      document.getElementById("login-form").classList.add("hidden");
      document.getElementById("twofa-form").classList.remove("hidden");
      document.getElementById("twofa-code").value = "";
      document.getElementById("twofa-code").focus();
      return;
    }
    afterLogin(r.user);
  } catch (err) {
    authError(err.message === "network" ? "Cannot reach the server. Are you online?" : err.message);
  }
}

async function doTwofa(e) {
  e.preventDefault();
  authError("");
  try {
    const r = await api("/login/2fa", "POST", {
      pending: pendingTwofa,
      code: document.getElementById("twofa-code").value
    });
    pendingTwofa = null;
    afterLogin(r.user);
  } catch (err) {
    if (err.payload && err.payload.pending) pendingTwofa = err.payload.pending;
    authError(err.message === "network" ? "Cannot reach the server. Are you online?" : err.message);
  }
}

async function doLogout() {
  try { await api("/logout", "POST", {}); } catch (e) { /* sign out locally regardless */ }
  location.reload();
}

/* ================= Tabs ================= */

function setTab(name) {
  currentTab = name;
  document.querySelectorAll("#admin-tabs button").forEach(b =>
    b.classList.toggle("active", b.dataset.tab === name));
  renderTab();
}

function content() { return document.getElementById("tab-content"); }

function renderTab() {
  content().innerHTML = `<p class="empty-note">Loading…</p>`;
  const loaders = {
    overview: renderOverview,
    shops: renderShops,
    analytics: renderAnalytics,
    security: renderSecurity,
    config: renderConfig,
    support: renderSupport,
    audit: renderAudit,
    export: renderExport,
    system: renderSystem
  };
  loaders[currentTab]().catch(e => {
    content().innerHTML = `<p class="empty-note">${esc(e.message === "network" ? "Cannot reach the server" : e.message)}</p>`;
  });
}

/* ================= Overview ================= */

async function renderOverview() {
  const [ov, au] = await Promise.all([api("/admin/overview"), api("/admin/audit?limit=8")]);
  const s = ov.stats;
  const newest = ov.shops.slice(0, 5).map(u =>
    `<div class="list-item">
      <div class="li-main">
        <div class="li-title">${esc(u.shopName)} ${u.isAdmin ? `<span class="badge">ADMIN</span>` : ""}</div>
        <div class="li-sub">${esc(u.email)} · joined ${fmtDate(u.createdAt)}</div>
      </div>
      <div class="li-right"><span class="li-sub">${u.products} products · ${u.sales} sales</span></div>
    </div>`).join("");
  const events = au.events.map(ev =>
    `<div class="list-item">
      <div class="li-main">
        <div class="li-title">${esc(ev.event)}</div>
        <div class="li-sub">${fmtDateTime(ev.ts)} · ${esc(ev.email || "u" + (ev.user_id || "?"))}</div>
      </div>
    </div>`).join("");

  content().innerHTML = `
    <div class="stat-grid">
      <div class="stat"><div class="stat-label">Shops</div><div class="stat-value">${s.shops}</div>
        <div class="stat-sub">${s.newLast7d} new this week</div></div>
      <div class="stat good"><div class="stat-label">Active (7 days)</div><div class="stat-value">${s.activeLast7d}</div>
        <div class="stat-sub">${s.signedInNow} signed in now</div></div>
      <div class="stat ${s.suspended ? "bad" : ""}"><div class="stat-label">Suspended</div><div class="stat-value">${s.suspended}</div></div>
      <div class="stat"><div class="stat-label">Verified</div><div class="stat-value">${s.verified}/${s.shops}</div></div>
      <div class="stat"><div class="stat-label">Data stored</div><div class="stat-value">${fmtBytes(s.storageBytes)}</div></div>
    </div>
    <div class="card"><h3>Newest shops</h3>${newest || `<p class="empty-note">No shops yet</p>`}</div>
    <div class="card"><h3>Latest activity</h3>${events || `<p class="empty-note">Nothing logged yet</p>`}</div>`;
}

/* ================= Organizations / Shops ================= */

let shopsCache = [];
const PLAN_NAMES = ["free", "basic", "pro", "enterprise"];
const PLAN_STATUSES = ["active", "trial", "expired", "cancelled"];

function planBadge(u) {
  const cls = u.planStatus === "active" ? "" : u.planStatus === "trial" ? "amber" : "red";
  return `<span class="badge ${cls}">${esc(u.plan)} · ${esc(u.planStatus)}</span>`;
}

async function renderShops() {
  const ov = await api("/admin/overview");
  shopsCache = ov.shops;
  content().innerHTML = `
    <div class="btn-row">
      <button class="btn small admin-btn" data-action="open-create-shop">➕ Create shop</button>
      <a class="btn small secondary" href="/api/admin/shops/export.csv">⬇️ Export CSV</a>
    </div>
    <div class="admin-search"><input type="search" placeholder="Search shops by name or email…"
      value="${esc(shopSearch)}" data-input="shop-search"></div>
    <div class="card" id="shops-card"></div>`;
  updateShopsList();
}

function updateShopsList() {
  const q = shopSearch.trim().toLowerCase();
  const shops = shopsCache.filter(u =>
    !q || u.email.toLowerCase().includes(q) || u.shopName.toLowerCase().includes(q));

  const rows = shops.map(u => {
    const badges = [
      u.isAdmin ? `<span class="badge">ADMIN</span>` : "",
      u.suspended ? `<span class="badge red">SUSPENDED</span>` : "",
      u.emailVerified ? "" : `<span class="badge amber">unverified</span>`,
      u.twofaEnabled ? `<span class="badge gray">2FA</span>` : "",
      planBadge(u)
    ].join(" ");
    const activity = u.dataUpdated
      ? `last active ${fmtDate(u.dataUpdated)} · ${u.products} products · ${u.sales} sales · ${fmtBytes(u.dataBytes)}`
      : "no data yet";
    const act = (a, lbl, cls) =>
      `<button class="btn small ${cls || "secondary"}" data-action="shop" data-id="${u.id}" data-act="${a}">${lbl}</button>`;
    const actions = u.id === me.id ? `<span class="small muted">(you)</span>` : [
      `<button class="btn small secondary" data-action="open-edit-shop" data-id="${u.id}">Edit / Plan</button>`,
      `<button class="btn small secondary" data-action="view-logins" data-id="${u.id}">Login history</button>`,
      u.suspended ? act("unsuspend", "Unsuspend") : act("suspend", "Suspend"),
      u.emailVerified ? "" : act("verify", "Mark verified"),
      u.twofaEnabled ? act("reset-2fa", "Reset 2FA") : "",
      act("send-reset", "Send reset link"),
      act("delete", "Delete", "danger")
    ].join(" ");
    return `<div class="list-item">
      <div class="li-main">
        <div class="li-title">${esc(u.shopName)} ${badges}</div>
        <div class="li-sub">${esc(u.email)} · joined ${fmtDate(u.createdAt)} · ${esc(activity)}</div>
        <div class="btn-row" style="margin:8px 0 0">${actions}</div>
      </div>
    </div>`;
  }).join("");

  const card = document.getElementById("shops-card");
  if (card) card.innerHTML = `
    <h3>${shops.length} shop${shops.length === 1 ? "" : "s"}</h3>
    ${rows || `<p class="empty-note">No shops match</p>`}`;
}

async function shopAction(id, act) {
  const confirms = {
    suspend: "Suspend this shop? They will be signed out everywhere and unable to sign in.",
    delete: "Permanently DELETE this shop and ALL of its data? This cannot be undone."
  };
  if (confirms[act] && !window.confirm(confirms[act])) return;
  try {
    await api(`/admin/shops/${id}/${act}`, "POST", {});
    toast("Done");
  } catch (e) {
    toast(e.message === "network" ? "Cannot reach the server" : e.message);
  }
  renderTab();
}

function openCreateShop() {
  openModal("Create Shop", `
    <p class="small muted">The owner sets their own password via an emailed link — you never see or choose it.</p>
    <div class="field"><label>Shop name</label><input id="cs-name" maxlength="80" placeholder="e.g. Kofi Mart"></div>
    <div class="field"><label>Owner email</label><input id="cs-email" type="email" placeholder="owner@example.com"></div>
    <button class="btn block admin-btn" data-action="save-create-shop">Create & send welcome email</button>`);
}

async function saveCreateShop() {
  const shopName = document.getElementById("cs-name").value.trim();
  const email = document.getElementById("cs-email").value.trim();
  if (!shopName) { toast("Enter a shop name"); return; }
  if (!email) { toast("Enter an email address"); return; }
  try {
    await api("/admin/shops", "POST", { shopName, email });
    toast("Shop created — welcome email sent");
    closeModal();
    renderTab();
  } catch (e) {
    toast(e.message === "network" ? "Cannot reach the server" : e.message);
  }
}

function openEditShop(id) {
  const u = shopsCache.find(s => s.id == id);
  if (!u) return;
  openModal("Edit " + u.shopName, `
    <div class="field"><label>Shop name</label><input id="es-name" maxlength="80" value="${esc(u.shopName)}"></div>
    <div class="field-row">
      <div class="field"><label>Plan</label>
        <select id="es-plan">${PLAN_NAMES.map(p => `<option value="${p}" ${u.plan === p ? "selected" : ""}>${p}</option>`).join("")}</select></div>
      <div class="field"><label>Status</label>
        <select id="es-status">${PLAN_STATUSES.map(s => `<option value="${s}" ${u.planStatus === s ? "selected" : ""}>${s}</option>`).join("")}</select></div>
    </div>
    <div class="field"><label>Trial ends (optional)</label>
      <input id="es-trial" type="date" value="${u.trialEndsAt ? new Date(u.trialEndsAt).toISOString().slice(0, 10) : ""}"></div>
    <button class="btn block admin-btn" data-action="save-edit-shop" data-id="${u.id}">Save changes</button>`);
}

async function saveEditShop(id) {
  const shopName = document.getElementById("es-name").value.trim();
  const plan = document.getElementById("es-plan").value;
  const planStatus = document.getElementById("es-status").value;
  const trialVal = document.getElementById("es-trial").value;
  if (!shopName) { toast("Enter a shop name"); return; }
  try {
    await api(`/admin/shops/${id}`, "PATCH", {
      shopName, plan, planStatus,
      trialEndsAt: trialVal ? new Date(trialVal + "T00:00:00").getTime() : null
    });
    toast("Shop updated");
    closeModal();
    renderTab();
  } catch (e) {
    toast(e.message === "network" ? "Cannot reach the server" : e.message);
  }
}

async function viewLogins(id) {
  const u = shopsCache.find(s => s.id == id);
  const title = "Login history — " + (u ? u.shopName : "shop");
  openModal(title, `<p class="empty-note">Loading…</p>`);
  try {
    const r = await api(`/admin/shops/${id}/logins`);
    const rows = r.events.map(ev =>
      `<div class="list-item"><div class="li-main">
        <div class="li-title">${esc(ev.event)}</div>
        <div class="li-sub">${fmtDateTime(ev.ts)} · ${esc(ev.ip || "")}</div>
      </div></div>`).join("");
    openModal(title, rows || `<p class="empty-note">No login events yet</p>`);
  } catch (e) {
    toast(e.message === "network" ? "Cannot reach the server" : e.message);
    closeModal();
  }
}

/* ================= Analytics & Reporting ================= */

async function renderAnalytics() {
  const [an, ov] = await Promise.all([api("/admin/analytics"), api("/admin/overview")]);
  const maxDay = Math.max(1, ...an.growth.map(d => d.count));
  const growthBars = an.growth.map(d =>
    `<div class="bar-row">
      <span class="bar-label">${esc(d.day.slice(5))}</span>
      <span class="bar-track"><span class="bar-fill" style="width:${Math.round(d.count / maxDay * 100)}%"></span></span>
      <span class="bar-val">${d.count}</span>
    </div>`).join("");
  const planRows = an.revenueByPlan.map(p =>
    `<div class="list-item"><div class="li-main"><div class="li-title">${esc(p.plan)}</div>
      <div class="li-sub">${p.shops} shop${p.shops === 1 ? "" : "s"}</div></div>
      <div class="li-right"><span class="li-amount">GH₵${p.revenue.toLocaleString()}</span></div></div>`).join("");

  content().innerHTML = `
    <div class="stat-grid">
      <div class="stat good"><div class="stat-label">Estimated MRR</div><div class="stat-value">GH₵${an.totalMrr.toLocaleString()}</div></div>
      <div class="stat"><div class="stat-label">Signups (30 days)</div><div class="stat-value">${an.growth.reduce((t, d) => t + d.count, 0)}</div></div>
      <div class="stat ${an.errors5xxSinceBoot ? "bad" : ""}"><div class="stat-label">Server errors (since boot)</div><div class="stat-value">${an.errors5xxSinceBoot}</div></div>
      <div class="stat"><div class="stat-label">Open tickets</div><div class="stat-value">${ov.stats.openTickets}</div></div>
    </div>
    <div class="card"><h3>User growth (last 30 days)</h3>${growthBars}</div>
    <div class="card"><h3>Revenue by plan</h3>${planRows || `<p class="empty-note">No paid plans yet</p>`}</div>
    <p class="small muted">Revenue is calculated from the plan prices set in Configuration — no payment processor is
    connected, so this reflects manually-assigned plans, not verified payments.</p>`;
}

/* ================= Security Center ================= */

async function renderSecurity() {
  const [sys, ov] = await Promise.all([api("/admin/system"), api("/admin/overview")]);
  const twofaCount = ov.shops.filter(s => s.twofaEnabled).length;
  const kv = (k, v) => `<div class="kv-row"><span class="kv-key">${k}</span><span class="kv-val">${v}</span></div>`;
  content().innerHTML = `
    <div class="card">
      <h3>Two-factor authentication</h3>
      ${kv("Shops with 2FA on", `${twofaCount} / ${ov.shops.length}`)}
      ${kv("Your account", me.twofaEnabled ? `<span class="badge">Enabled</span>` : `<span class="badge amber">Off — enable it, this account controls everything</span>`)}
      <p class="small muted">Enable 2FA on your own account from the shop app's Account &amp; Security settings
      (sign in there once with this admin email) — it isn't managed from this console to avoid a
      chicken-and-egg lockout.</p>
    </div>
    <div class="card">
      <h3>IP restrictions</h3>
      ${sys.ipAllowlistActive
        ? kv("Admin API access", `<span class="badge">Restricted to ${sys.ipAllowlistSize} IP${sys.ipAllowlistSize === 1 ? "" : "s"}</span>`)
        : kv("Admin API access", `<span class="badge amber">Open to any IP</span>`)}
      <p class="small muted">Set <code>ADMIN_IP_ALLOWLIST</code> (comma-separated IPs) in the server's
      environment to restrict who can call the admin API, even with valid admin credentials + 2FA.</p>
    </div>
    <div class="card">
      <h3>Password policy</h3>
      ${kv("Minimum length", sys.passwordMinLength + " characters")}
      ${kv("Hashing", "bcrypt, cost factor 12")}
      <p class="small muted">Change the minimum via <code>PASSWORD_MIN_LENGTH</code> in the server environment.</p>
    </div>
    <div class="card">
      <h3>Sessions right now</h3>
      ${kv("Signed in (any account)", ov.stats.signedInNow)}
    </div>
    <p class="small muted">Full device fingerprinting/management isn't implemented — this is a
    web app with no native device layer to track meaningfully yet. Login history below is the
    closest equivalent (see a shop's "Login history" button on the Shops tab).</p>`;
}

/* ================= System Configuration ================= */

async function renderConfig() {
  const [settings, flags] = await Promise.all([api("/admin/settings"), api("/admin/flags")]);
  const s = settings.settings;
  let prices = {};
  try { prices = JSON.parse(s.plan_prices); } catch (e) { prices = {}; }

  const maintenance = flags.flags.find(f => f.key === "maintenance_mode");
  const maintOn = maintenance ? maintenance.enabled : false;
  const maintMsg = maintenance ? (maintenance.value || "") : "";

  content().innerHTML = `
    <div class="card">
      <h3>Maintenance mode</h3>
      <p class="small muted">When on: new signups and logins are blocked for everyone except admins;
      signed-in shop owners can still view their data but can't save changes.</p>
      <div class="list-item">
        <div class="li-main"><div class="li-title">Status</div></div>
        <div class="li-right">
          <button class="btn small ${maintOn ? "danger" : "admin-btn"}" data-action="toggle-maintenance" data-on="${maintOn ? 0 : 1}">
            ${maintOn ? "Turn OFF" : "Turn ON"}
          </button>
        </div>
      </div>
      <div class="field"><label>Message shown to users</label>
        <input id="maint-message" value="${esc(maintMsg)}" placeholder="We're down for scheduled maintenance…"></div>
      <button class="btn small secondary" data-action="save-maintenance-message">Save message</button>
    </div>
    <div class="card">
      <h3>Platform settings</h3>
      <div class="field"><label>Platform name</label><input id="cfg-name" maxlength="60" value="${esc(s.platform_name)}"></div>
      <div class="field"><label>Support email</label><input id="cfg-support-email" type="email" value="${esc(s.support_email)}"></div>
      <button class="btn small admin-btn" data-action="save-platform-settings">Save</button>
    </div>
    <div class="card">
      <h3>Plan prices (GHS / month) — used for revenue estimates</h3>
      <div class="field-row">
        ${PLAN_NAMES.map(p => `<div class="field"><label>${p}</label>
          <input id="price-${p}" type="number" min="0" step="1" value="${prices[p] || 0}"></div>`).join("")}
      </div>
      <button class="btn small admin-btn" data-action="save-plan-prices">Save prices</button>
    </div>`;
}

async function toggleMaintenance(el) {
  const enable = el.dataset.on === "1";
  const msg = (document.getElementById("maint-message") || {}).value || "";
  try {
    await api("/admin/flags/maintenance_mode", "PUT", { enabled: enable, value: msg });
    toast(enable ? "Maintenance mode is ON" : "Maintenance mode is OFF");
    renderTab();
  } catch (e) {
    toast(e.message === "network" ? "Cannot reach the server" : e.message);
  }
}

async function saveMaintenanceMessage() {
  const msg = document.getElementById("maint-message").value;
  const flags = await api("/admin/flags");
  const cur = flags.flags.find(f => f.key === "maintenance_mode");
  try {
    await api("/admin/flags/maintenance_mode", "PUT", { enabled: cur ? cur.enabled : false, value: msg });
    toast("Message saved");
  } catch (e) {
    toast(e.message === "network" ? "Cannot reach the server" : e.message);
  }
}

async function savePlatformSettings() {
  try {
    await api("/admin/settings", "PUT", { settings: {
      platform_name: document.getElementById("cfg-name").value.trim(),
      support_email: document.getElementById("cfg-support-email").value.trim()
    }});
    toast("Settings saved");
  } catch (e) {
    toast(e.message === "network" ? "Cannot reach the server" : e.message);
  }
}

async function savePlanPrices() {
  const prices = {};
  for (const p of PLAN_NAMES) prices[p] = Number(document.getElementById(`price-${p}`).value) || 0;
  try {
    await api("/admin/settings", "PUT", { settings: { plan_prices: JSON.stringify(prices) } });
    toast("Plan prices saved");
  } catch (e) {
    toast(e.message === "network" ? "Cannot reach the server" : e.message);
  }
}

/* ================= Support Center ================= */

async function renderSupport() {
  const r = await api("/admin/tickets?limit=150");
  const rows = r.tickets.map(t => `
    <div class="list-item">
      <div class="li-main">
        <div class="li-title">${esc(t.subject)} ${t.status === "open" ? `<span class="badge amber">Open</span>` : `<span class="badge">Resolved</span>`}</div>
        <div class="li-sub">${esc(t.shop_name)} (${esc(t.email)}) · ${fmtDateTime(t.created_at)}</div>
        <div class="small" style="margin:6px 0">${esc(t.message)}</div>
        ${t.admin_reply ? `<div class="small"><strong>Reply sent:</strong> ${esc(t.admin_reply)}</div>` : ""}
        ${t.status === "open" ? `
          <div class="field"><textarea id="reply-${t.id}" rows="2" placeholder="Reply (optional) and mark resolved…"></textarea></div>
          <button class="btn small admin-btn" data-action="resolve-ticket" data-id="${t.id}">Mark resolved</button>` : ""}
      </div>
    </div>`).join("");
  content().innerHTML = `<div class="card"><h3>${r.tickets.length} ticket${r.tickets.length === 1 ? "" : "s"}</h3>
    ${rows || `<p class="empty-note">No support tickets yet</p>`}</div>`;
}

async function resolveTicket(id) {
  const replyEl = document.getElementById(`reply-${id}`);
  const reply = replyEl ? replyEl.value.trim() : "";
  try {
    await api(`/admin/tickets/${id}/resolve`, "POST", { reply });
    toast("Ticket resolved");
    renderTab();
  } catch (e) {
    toast(e.message === "network" ? "Cannot reach the server" : e.message);
  }
}

/* ================= Audit log ================= */

let auditCache = [];

async function renderAudit() {
  const au = await api("/admin/audit?limit=200");
  auditCache = au.events;
  content().innerHTML = `
    <div class="admin-search"><input type="search" placeholder="Filter by event or email…"
      value="${esc(auditSearch)}" data-input="audit-search"></div>
    <div class="card" id="audit-card"></div>`;
  updateAuditList();
}

function updateAuditList() {
  const q = auditSearch.trim().toLowerCase();
  const events = auditCache.filter(ev =>
    !q || ev.event.toLowerCase().includes(q) || String(ev.email || "").toLowerCase().includes(q));
  const rows = events.map(ev =>
    `<div class="list-item">
      <div class="li-main">
        <div class="li-title">${esc(ev.event)}</div>
        <div class="li-sub">${fmtDateTime(ev.ts)} · ${esc(ev.email || "u" + (ev.user_id || "?"))} · ${esc(ev.ip || "")}</div>
      </div>
    </div>`).join("");
  const card = document.getElementById("audit-card");
  if (card) card.innerHTML = `
    <h3>${events.length} event${events.length === 1 ? "" : "s"} (latest 200)</h3>
    ${rows || `<p class="empty-note">Nothing logged</p>`}`;
}

/* ================= Data export ================= */

async function renderExport() {
  const sys = await api("/admin/system");
  const managed = sys.storageMode === "turso";
  content().innerHTML = `
    <div class="card">
      <h3>Data export</h3>
      <p class="small muted">${managed
        ? "The database runs on Turso, which handles durability and point-in-time recovery on its own infrastructure — there's no local backup file to manage here."
        : "The database is a local file on this server's disk — remember to back it up yourself if this isn't a hosted Turso database."}</p>
      <p class="small muted">This downloads a portability snapshot instead: every shop's business data and account
      metadata as JSON. Passwords, TOTP secrets, and session/reset tokens are never included.</p>
      <a class="btn small admin-btn" href="/api/admin/export">⬇️ Download data export (JSON)</a>
    </div>`;
}

/* ================= System ================= */

async function renderSystem() {
  const sys = await api("/admin/system");
  const kv = (k, v) => `<div class="kv-row"><span class="kv-key">${k}</span><span class="kv-val">${v}</span></div>`;
  content().innerHTML = `
    <div class="card">
      <h3>Server</h3>
      ${kv("Mode", esc(sys.mode))}
      ${kv("Uptime", fmtUptime(sys.uptimeSec))}
      ${kv("Node.js", esc(sys.node))}
      ${kv("Memory (RSS)", sys.memoryMB + " MB")}
    </div>
    <div class="card">
      <h3>Data & email</h3>
      ${kv("Database", sys.storageMode === "turso" ? `<span class="badge">Turso (remote)</span>` : `<span class="badge amber">local file</span>`)}
      ${sys.storageMode === "turso" ? "" : kv("Database size", fmtBytes(sys.dbBytes))}
      ${kv("Email (SMTP)", sys.smtpConfigured
        ? `<span class="badge">configured</span>`
        : `<span class="badge amber">not configured — links print to server console</span>`)}
      ${kv("Platform admins", sys.adminCount)}
      ${kv("Server errors (5xx, since boot)", sys.errors5xxSinceBoot)}
    </div>
    <div class="card">
      <h3>Security</h3>
      ${kv("Password minimum length", sys.passwordMinLength + " characters")}
      ${kv("Admin IP allowlist", sys.ipAllowlistActive ? `restricted (${sys.ipAllowlistSize} IPs)` : "open")}
    </div>`;
}

/* ================= Events (delegated — strict CSP) ================= */

const CLICK_ACTIONS = {
  "close-modal": () => closeModal(),
  "open-create-shop": () => openCreateShop(),
  "save-create-shop": () => saveCreateShop(),
  "open-edit-shop": el => openEditShop(el.dataset.id),
  "save-edit-shop": el => saveEditShop(el.dataset.id),
  "view-logins": el => viewLogins(el.dataset.id),
  "toggle-maintenance": el => toggleMaintenance(el),
  "save-maintenance-message": () => saveMaintenanceMessage(),
  "save-platform-settings": () => savePlatformSettings(),
  "save-plan-prices": () => savePlanPrices(),
  "resolve-ticket": el => resolveTicket(el.dataset.id)
};

document.addEventListener("click", (e) => {
  const tab = e.target.closest("[data-tab]");
  if (tab) { setTab(tab.dataset.tab); return; }
  const el = e.target.closest("[data-action]");
  if (!el) {
    if (e.target.classList && e.target.classList.contains("modal-backdrop")) closeModal();
    return;
  }
  const handler = CLICK_ACTIONS[el.dataset.action];
  if (handler) { e.preventDefault(); handler(el); return; }
  if (el.dataset.action === "shop") { e.preventDefault(); shopAction(el.dataset.id, el.dataset.act); }
});

document.addEventListener("input", (e) => {
  const which = e.target.dataset && e.target.dataset.input;
  if (which === "shop-search") { shopSearch = e.target.value; updateShopsList(); }
  else if (which === "audit-search") { auditSearch = e.target.value; updateAuditList(); }
});

document.getElementById("login-form").addEventListener("submit", doLogin);
document.getElementById("twofa-form").addEventListener("submit", doTwofa);
document.getElementById("logout-btn").addEventListener("click", doLogout);

/* ================= Boot ================= */

(async function boot() {
  try {
    const r = await api("/me");
    if (r.user.isAdmin) enterConsole(r.user);
    else showLogin("You're signed in as a shop account. Sign in with an admin account to use this console.");
  } catch (e) {
    showLogin(e.message === "network" ? "Cannot reach the server. Are you online?" : "");
  }
})();
