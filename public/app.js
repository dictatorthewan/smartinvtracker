/* ShopTrack — wholesale inventory & sales SaaS frontend (Ghana / GHS)
   All stock levels, balances, revenue and profit are DERIVED from the
   transaction log (movements, sales, payments) — never stored directly.
   No inline event handlers: everything is wired via event delegation on
   data-action / data-input / data-change attributes (strict CSP compliant). */

"use strict";

const STORE_KEY = "shoptrack.v1";
const PAYMENT_METHODS = ["Cash", "Mobile Money", "Card", "Credit"];

let db = null;
let currentUser = null;
let cacheKey = STORE_KEY;

/* ================= Server API ================= */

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
  if (res.status === 401 && !path.startsWith("/login") && path !== "/2fa/disable") {
    showAuthScreen();
    throw new Error("unauthed");
  }
  let j = {};
  try { j = await res.json(); } catch (e) { /* no body */ }
  if (!res.ok) {
    const err = new Error(j.error || "Something went wrong");
    err.payload = j;
    err.status = res.status;
    throw err;
  }
  return j;
}

/* ================= Persistence (local cache + server sync) ================= */

let pushTimer = null;
let pushFailed = false;

function saveDB() {
  localStorage.setItem(cacheKey, JSON.stringify(db));
  clearTimeout(pushTimer);
  pushTimer = setTimeout(pushData, 600);
}

async function pushData() {
  try {
    await api("/data", "PUT", { data: db });
    if (pushFailed) { pushFailed = false; toast("Back online — changes saved"); }
  } catch (e) {
    if (e.message === "unauthed") return;
    if (!pushFailed) {
      pushFailed = true;
      toast(e.status === 503 ? "⚠️ " + e.message + " — will save once it's back" : "⚠️ Could not reach server — retrying…");
    }
    clearTimeout(pushTimer);
    pushTimer = setTimeout(pushData, e.status === 503 ? 20000 : 5000);
  }
}

let idCounter = 0;
function uid(prefix) {
  idCounter += 1;
  return prefix + "_" + Date.now().toString(36) + "_" + idCounter + "_" + Math.random().toString(36).slice(2, 7);
}

/* ================= Fresh account data =================
   New accounts start with an empty ledger — every number on every screen
   is derived from the transactions the shop records itself. */

function emptyData() {
  return { products: [], retailers: [], suppliers: [], sales: [], movements: [], payments: [] };
}

/* ================= Derived calculations ================= */

function product(id)  { return db.products.find(p => p.id === id); }
// Products hidden by "delete with history" stay in db.products (so past
// sales and reports keep working) but are excluded from every active list.
function activeProducts() { return db.products.filter(p => !p.archived); }
function retailer(id) { return db.retailers.find(r => r.id === id); }
function supplier(id) { return db.suppliers.find(s => s.id === id); }

function stockOf(productId) {
  let qty = 0;
  for (const m of db.movements) {
    if (m.productId !== productId) continue;
    if (m.type === "received") qty += m.qty;
    else qty -= m.qty; // sold, credit, damaged, transferred all deduct
  }
  return qty;
}

function saleTotal(s)  { return s.lines.reduce((t, l) => t + l.qty * l.price, 0); }
function saleProfit(s) { return s.lines.reduce((t, l) => t + l.qty * (l.price - l.cost), 0); }

function retailerBalance(rid) {
  let bal = 0;
  for (const s of db.sales) {
    if (s.retailerId === rid && s.method === "Credit") bal += saleTotal(s);
  }
  for (const p of db.payments) {
    if (p.kind === "retailer" && p.partyId === rid) bal -= p.amount;
  }
  return bal;
}

function supplierBalance(sid) {
  let bal = 0;
  for (const m of db.movements) {
    if (m.type === "received" && m.supplierId === sid && m.onCredit) bal += m.qty * m.costPrice;
  }
  for (const p of db.payments) {
    if (p.kind === "supplier" && p.partyId === sid) bal -= p.amount;
  }
  return bal;
}

function totalOwedByRetailers() {
  return db.retailers.reduce((t, r) => t + Math.max(0, retailerBalance(r.id)), 0);
}
function totalOwedToSuppliers() {
  return db.suppliers.reduce((t, s) => t + Math.max(0, supplierBalance(s.id)), 0);
}

function dayStart(ts) { const t = new Date(ts); t.setHours(0, 0, 0, 0); return t.getTime(); }
function todayRange() {
  const start = dayStart(Date.now());
  return [start, start + 86400000];
}

function salesInRange(from, to) {
  return db.sales.filter(s => s.ts >= from && s.ts < to);
}

function lowStockList() {
  return activeProducts()
    .map(p => ({ p, qty: stockOf(p.id) }))
    .filter(x => x.qty <= x.p.lowStock)
    .sort((a, b) => a.qty - b.qty);
}

/* ================= Formatting ================= */

const ghsFmt = new Intl.NumberFormat("en-GH", { style: "currency", currency: "GHS", minimumFractionDigits: 2 });
function ghs(n) { return ghsFmt.format(n || 0); }

function fmtDate(ts) {
  return new Date(ts).toLocaleDateString("en-GB", { day: "numeric", month: "short" });
}
function fmtDateTime(ts) {
  return new Date(ts).toLocaleDateString("en-GB", { day: "numeric", month: "short" }) +
    ", " + new Date(ts).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" });
}
function esc(str) {
  return String(str == null ? "" : str)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

/* ================= Toast & modal ================= */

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

/* ================= Navigation ================= */

let currentView = "dashboard";

function showView(name) {
  currentView = name;
  document.querySelectorAll(".view").forEach(v => v.classList.add("hidden"));
  document.getElementById("view-" + name).classList.remove("hidden");
  document.querySelectorAll(".nav-btn").forEach(b =>
    b.classList.toggle("active", b.dataset.view === name));
  render();
  window.scrollTo(0, 0);
}

function render() {
  const renderers = {
    dashboard: renderDashboard,
    sales: renderSales,
    inventory: renderInventory,
    retailers: renderRetailers,
    suppliers: renderSuppliers,
    reports: renderReports
  };
  renderers[currentView]();
}

/* ================= Dashboard ================= */

function renderDashboard() {
  const [from, to] = todayRange();
  const today = salesInRange(from, to);
  const revenue = today.reduce((t, s) => t + saleTotal(s), 0);
  const profit  = today.reduce((t, s) => t + saleProfit(s), 0);

  let stockUnits = 0, stockValue = 0;
  for (const p of activeProducts()) {
    const q = stockOf(p.id);
    stockUnits += q;
    stockValue += q * p.costPrice;
  }

  const low = lowStockList();

  const lowHTML = low.length === 0
    ? `<p class="empty-note">All products above their low-stock levels 🎉</p>`
    : low.map(x =>
        `<div class="list-item">
          <div class="li-main">
            <div class="li-title">${esc(x.p.name)}</div>
            <div class="li-sub">Alert level: ${x.p.lowStock} units</div>
          </div>
          <div class="li-right">
            <span class="badge ${x.qty <= 0 ? "red" : "amber"}">${x.qty} left</span>
          </div>
        </div>`).join("");

  // Brand-new shop: guide the first steps instead of showing empty stats
  const bottomCard = activeProducts().length === 0
    ? `<div class="card">
        <h3>👋 Get started</h3>
        <p class="small">Welcome to ShopTrack! Set up your shop in three steps:</p>
        <div class="list-item"><div class="li-main">
          <div class="li-title">1 · Add your products</div>
          <div class="li-sub">Names, cost price and selling price</div></div></div>
        <div class="list-item"><div class="li-main">
          <div class="li-title">2 · Receive stock</div>
          <div class="li-sub">Record what you have on hand — add suppliers as you go</div></div></div>
        <div class="list-item"><div class="li-main">
          <div class="li-title">3 · Sell</div>
          <div class="li-sub">Use Quick Sale — profit, balances and reports build themselves</div></div></div>
        <div class="btn-row">
          <button class="btn" data-action="open-add-product">➕ Add your first product</button>
        </div>
      </div>`
    : `<div class="card">
        <h3>⚠️ Low Stock Alerts</h3>
        ${lowHTML}
      </div>`;

  document.getElementById("view-dashboard").innerHTML = `
    <div class="view-title">Dashboard</div>
    <div class="stat-grid">
      <div class="stat good">
        <div class="stat-label">Today's Sales</div>
        <div class="stat-value">${ghs(revenue)}</div>
        <div class="stat-sub">${today.length} sale${today.length === 1 ? "" : "s"}</div>
      </div>
      <div class="stat good">
        <div class="stat-label">Today's Profit</div>
        <div class="stat-value">${ghs(profit)}</div>
      </div>
      <div class="stat">
        <div class="stat-label">Stock Remaining</div>
        <div class="stat-value">${stockUnits} units</div>
        <div class="stat-sub">worth ${ghs(stockValue)} (at cost)</div>
      </div>
      <div class="stat bad">
        <div class="stat-label">Owed to Suppliers</div>
        <div class="stat-value">${ghs(totalOwedToSuppliers())}</div>
      </div>
      <div class="stat warn">
        <div class="stat-label">Owed by Retailers</div>
        <div class="stat-value">${ghs(totalOwedByRetailers())}</div>
      </div>
    </div>
    <div class="btn-row">
      <button class="btn" data-action="nav" data-arg="sales">🛒 New Sale</button>
      <button class="btn secondary" data-action="go-receive">📦 Receive Stock</button>
    </div>
    ${bottomCard}`;
}

/* ================= Sales ================= */

let cart = {};          // productId -> qty
let cartMethod = "Cash";
let cartRetailerId = "";
let saleSearch = "";

function cartCount() { return Object.values(cart).reduce((a, b) => a + b, 0); }
function cartTotal() {
  let t = 0;
  for (const [pid, qty] of Object.entries(cart)) t += product(pid).sellPrice * qty;
  return t;
}

function changeCartQty(pid, delta) {
  const cur = cart[pid] || 0;
  const next = cur + delta;
  const avail = stockOf(pid);
  if (next > avail) { toast("Only " + avail + " in stock"); return; }
  if (next <= 0) delete cart[pid];
  else cart[pid] = next;
  renderSales();
}

function setCartMethod(m) {
  cartMethod = m;
  if (m !== "Credit") cartRetailerId = "";
  renderSales();
}

function setCartRetailer(id) { cartRetailerId = id; renderSales(); }

function setSaleSearch(v) {
  saleSearch = v;
  renderSalesProductList();
}

function renderSalesProductList() {
  const q = saleSearch.trim().toLowerCase();
  const items = activeProducts()
    .filter(p => !q || p.name.toLowerCase().includes(q) || p.category.toLowerCase().includes(q))
    .map(p => {
      const avail = stockOf(p.id);
      const inCart = cart[p.id] || 0;
      return `<div class="sale-product">
        <div class="sp-info">
          <div class="sp-name">${esc(p.name)}</div>
          <div class="sp-meta">${ghs(p.sellPrice)} · ${avail} in stock</div>
        </div>
        <div class="stepper">
          <button data-action="cart" data-arg="${p.id}" data-arg2="-1" ${inCart === 0 ? "disabled" : ""}>−</button>
          <span class="qty">${inCart}</span>
          <button data-action="cart" data-arg="${p.id}" data-arg2="1" ${avail <= inCart ? "disabled" : ""}>+</button>
        </div>
      </div>`;
    }).join("");
  const el = document.getElementById("sale-product-list");
  if (el) el.innerHTML = items || `<p class="empty-note">No products match your search</p>`;
}

function renderSales() {
  const methodBtns = PAYMENT_METHODS.map(m =>
    `<button class="${cartMethod === m ? "active" : ""}" data-action="method" data-arg="${m}">${m === "Mobile Money" ? "MoMo" : m}</button>`).join("");

  const retailerPick = cartMethod === "Credit"
    ? `<div class="field">
        <label>Retailer taking goods on credit</label>
        <select data-change="cart-retailer">
          <option value="">— choose retailer —</option>
          ${db.retailers.map(r => `<option value="${r.id}" ${cartRetailerId === r.id ? "selected" : ""}>${esc(r.name)}</option>`).join("")}
        </select>
      </div>`
    : "";

  const n = cartCount();
  const recent = db.sales.slice().sort((a, b) => b.ts - a.ts).slice(0, 8).map(s => {
    const names = s.lines.map(l => `${l.qty}× ${esc(product(l.productId).name.split(" (")[0])}`).join(", ");
    const who = s.retailerId ? ` · ${esc(retailer(s.retailerId).name)}` : "";
    return `<div class="list-item">
      <div class="li-main">
        <div class="li-title">${names}</div>
        <div class="li-sub">${fmtDateTime(s.ts)} · ${s.method}${who}</div>
      </div>
      <div class="li-right">
        <div class="li-amount">${ghs(saleTotal(s))}</div>
        <div class="li-sub pos">+${ghs(saleProfit(s))} profit</div>
        <button class="del-btn" title="Delete this sale" data-action="delete-sale" data-arg="${s.id}">🗑️</button>
      </div>
    </div>`;
  }).join("");

  document.getElementById("view-sales").innerHTML = `
    <div class="view-title">Quick Sale</div>
    <div class="card">
      <h3>1 · Pick products</h3>
      <div class="search-box"><input type="search" placeholder="Search products…" value="${esc(saleSearch)}" data-input="sale-search"></div>
      <div id="sale-product-list"></div>
    </div>
    <div class="card">
      <h3>2 · Payment method</h3>
      <div class="seg">${methodBtns}</div>
      ${retailerPick}
    </div>
    <div class="card">
      <h3>Recent sales</h3>
      ${recent || `<p class="empty-note">No sales yet</p>`}
    </div>
    ${n > 0 ? `<div class="cart-bar"><div class="cart-bar-inner">
      <div class="cart-total-row"><span>${n} item${n === 1 ? "" : "s"}</span><span>${ghs(cartTotal())}</span></div>
      <button class="btn block" data-action="record-sale">✅ Record Sale — ${ghs(cartTotal())}</button>
    </div></div>` : ""}`;
  renderSalesProductList();
}

function recordSale() {
  const pids = Object.keys(cart);
  if (pids.length === 0) { toast("Add products first"); return; }
  if (cartMethod === "Credit" && !cartRetailerId) { toast("Choose the retailer taking credit"); return; }
  for (const pid of pids) {
    if (cart[pid] > stockOf(pid)) { toast("Not enough stock of " + product(pid).name); return; }
  }
  const s = {
    id: uid("sl"), ts: Date.now(), method: cartMethod,
    retailerId: cartMethod === "Credit" ? cartRetailerId : null,
    lines: pids.map(pid => {
      const p = product(pid);
      return { productId: pid, qty: cart[pid], price: p.sellPrice, cost: p.costPrice };
    })
  };
  db.sales.push(s);
  for (const ln of s.lines) {
    db.movements.push({
      id: uid("m"), ts: s.ts, type: cartMethod === "Credit" ? "credit" : "sold",
      productId: ln.productId, qty: ln.qty, retailerId: s.retailerId, saleId: s.id
    });
  }
  saveDB();
  const total = saleTotal(s), profit = saleProfit(s);
  cart = {}; cartMethod = "Cash"; cartRetailerId = "";
  renderSales();
  toast(`Sale recorded: ${ghs(total)} (profit ${ghs(profit)})`);
}

/* ================= Inventory ================= */

function renderInventory() {
  const rows = activeProducts().map(p => {
    const qty = stockOf(p.id);
    const lowBadge = qty <= p.lowStock ? `<span class="badge ${qty <= 0 ? "red" : "amber"}">LOW</span>` : "";
    return `<div class="list-item clickable" data-action="edit-product" data-arg="${p.id}">
      <div class="li-main">
        <div class="li-title">${esc(p.name)} ${lowBadge}</div>
        <div class="li-sub">${esc(p.category)} · Cost ${ghs(p.costPrice)} · Sells ${ghs(p.sellPrice)}</div>
      </div>
      <div class="li-right">
        <div class="li-amount">${qty} units</div>
        <div class="li-sub">${ghs(qty * p.costPrice)}</div>
      </div>
    </div>`;
  }).join("");

  const recentMoves = db.movements.slice().sort((a, b) => b.ts - a.ts).slice(0, 10).map(m => {
    const p = product(m.productId);
    const labels = { received: "📥 Received", sold: "💵 Sold", credit: "🤝 On credit", damaged: "💔 Damaged", transferred: "🔁 Transferred" };
    let who = "";
    if (m.supplierId) who = " · from " + esc(supplier(m.supplierId).name);
    if (m.retailerId) who = " · to " + esc(retailer(m.retailerId).name);
    return `<div class="list-item">
      <div class="li-main">
        <div class="li-title">${labels[m.type] || m.type} — ${esc(p ? p.name.split(" (")[0] : "?")}</div>
        <div class="li-sub">${fmtDateTime(m.ts)}${who}${m.onCredit ? " · on credit" : ""}</div>
      </div>
      <div class="li-right">
        <span class="li-amount ${m.type === "received" ? "pos" : "neg"}">${m.type === "received" ? "+" : "−"}${m.qty}</span>
        ${m.saleId ? "" : `<button class="del-btn" title="Delete this entry" data-action="delete-movement" data-arg="${m.id}">🗑️</button>`}
      </div>
    </div>`;
  }).join("");

  document.getElementById("view-inventory").innerHTML = `
    <div class="view-title">Inventory</div>
    <div class="btn-row">
      <button class="btn" data-action="open-receive">📥 Receive Stock</button>
      <button class="btn secondary" data-action="open-add-product">➕ Add Product</button>
      <button class="btn danger" data-action="open-damaged">💔 Damaged / Lost</button>
    </div>
    <div class="card">
      <h3>Current stock (tap a product to edit)</h3>
      ${rows || `<p class="empty-note">No products yet — add one above</p>`}
    </div>
    <div class="card">
      <h3>Recent stock movements</h3>
      ${recentMoves || `<p class="empty-note">No movements yet</p>`}
    </div>`;
}

function productOptions(selectedId) {
  return activeProducts().map(p =>
    `<option value="${p.id}" ${selectedId === p.id ? "selected" : ""}>${esc(p.name)} (${stockOf(p.id)} in stock)</option>`).join("");
}

function openProductForm(pid) {
  const p = pid ? product(pid) : null;
  openModal(p ? "Edit Product" : "Add Product", `
    <div class="field"><label>Product name</label>
      <input id="pf-name" value="${p ? esc(p.name) : ""}" placeholder="e.g. Coca-Cola 500ml (pack of 12)"></div>
    <div class="field"><label>Category</label>
      <input id="pf-cat" value="${p ? esc(p.category) : ""}" placeholder="e.g. Soft Drinks"></div>
    <div class="field-row">
      <div class="field"><label>Cost price (GHS)</label>
        <input id="pf-cost" type="number" inputmode="decimal" min="0" step="0.01" value="${p ? p.costPrice : ""}"></div>
      <div class="field"><label>Selling price (GHS)</label>
        <input id="pf-sell" type="number" inputmode="decimal" min="0" step="0.01" value="${p ? p.sellPrice : ""}"></div>
    </div>
    <div class="field"><label>Low-stock alert level (units)</label>
      <input id="pf-low" type="number" inputmode="numeric" min="0" step="1" value="${p ? p.lowStock : 10}"></div>
    ${p ? "" : `<div class="field"><label>Opening stock (units, optional)</label>
      <input id="pf-open" type="number" inputmode="numeric" min="0" step="1" value="0">
      <div class="hint">Recorded as a stock receipt so totals stay accurate</div></div>`}
    <button class="btn block" data-action="save-product" data-arg="${p ? p.id : ""}">${p ? "Save changes" : "Add product"}</button>
    ${p ? `<button class="btn danger block" style="margin-top:8px" data-action="delete-product" data-arg="${p.id}">🗑️ Delete product</button>` : ""}`);
}

function saveProduct(pid) {
  const name = document.getElementById("pf-name").value.trim();
  const cat  = document.getElementById("pf-cat").value.trim() || "General";
  const cost = parseFloat(document.getElementById("pf-cost").value);
  const sell = parseFloat(document.getElementById("pf-sell").value);
  const low  = parseInt(document.getElementById("pf-low").value, 10);
  if (!name) { toast("Enter a product name"); return; }
  if (!(cost >= 0) || !(sell >= 0)) { toast("Enter valid prices"); return; }
  if (pid) {
    const p = product(pid);
    Object.assign(p, { name, category: cat, costPrice: cost, sellPrice: sell, lowStock: isNaN(low) ? 10 : low });
    toast("Product updated");
  } else {
    const p = { id: uid("p"), name, category: cat, costPrice: cost, sellPrice: sell, lowStock: isNaN(low) ? 10 : low };
    db.products.push(p);
    const opening = parseInt((document.getElementById("pf-open") || {}).value, 10) || 0;
    if (opening > 0) {
      db.movements.push({ id: uid("m"), ts: Date.now(), type: "received", productId: p.id, qty: opening, costPrice: cost, supplierId: null, onCredit: false });
    }
    toast("Product added");
  }
  saveDB(); closeModal(); render();
}

function openReceiveStock() {
  if (activeProducts().length === 0) { toast("Add a product first"); return; }
  openModal("Receive Stock", `
    <div class="field"><label>Product</label>
      <select id="rs-product" data-change="prefill-cost">${productOptions()}</select></div>
    <div class="field-row">
      <div class="field"><label>Quantity received</label>
        <input id="rs-qty" type="number" inputmode="numeric" min="1" step="1" placeholder="0"></div>
      <div class="field"><label>Cost per unit (GHS)</label>
        <input id="rs-cost" type="number" inputmode="decimal" min="0" step="0.01"></div>
    </div>
    <div class="field"><label>Supplier</label>
      <select id="rs-supplier">
        <option value="">— no supplier / own purchase —</option>
        ${db.suppliers.map(s => `<option value="${s.id}">${esc(s.name)}</option>`).join("")}
      </select></div>
    <div class="field"><label>Payment</label>
      <select id="rs-credit">
        <option value="no">Paid now</option>
        <option value="yes">On credit — we owe the supplier</option>
      </select></div>
    <button class="btn block" data-action="save-receive">📥 Receive stock</button>`);
  prefillReceiveCost();
}

function prefillReceiveCost() {
  const sel = document.getElementById("rs-product");
  if (sel && sel.value) document.getElementById("rs-cost").value = product(sel.value).costPrice;
}

function saveReceiveStock() {
  const pid = document.getElementById("rs-product").value;
  const qty = parseInt(document.getElementById("rs-qty").value, 10);
  const cost = parseFloat(document.getElementById("rs-cost").value);
  const sid = document.getElementById("rs-supplier").value || null;
  const onCredit = document.getElementById("rs-credit").value === "yes";
  if (!pid) { toast("Choose a product"); return; }
  if (!(qty > 0)) { toast("Enter a quantity"); return; }
  if (!(cost >= 0)) { toast("Enter the cost per unit"); return; }
  if (onCredit && !sid) { toast("Choose the supplier you owe"); return; }
  db.movements.push({ id: uid("m"), ts: Date.now(), type: "received", productId: pid, qty, costPrice: cost, supplierId: sid, onCredit });
  product(pid).costPrice = cost; // keep current cost up to date for stock value & profit
  saveDB(); closeModal(); render();
  toast(`Received ${qty} × ${product(pid).name.split(" (")[0]}${onCredit ? " (on credit)" : ""}`);
}

function openDamagedStock() {
  if (activeProducts().length === 0) { toast("Add a product first"); return; }
  openModal("Damaged / Lost Stock", `
    <div class="field"><label>Product</label>
      <select id="dm-product">${productOptions()}</select></div>
    <div class="field"><label>Quantity damaged or lost</label>
      <input id="dm-qty" type="number" inputmode="numeric" min="1" step="1" placeholder="0"></div>
    <div class="field"><label>Note (optional)</label>
      <input id="dm-note" placeholder="e.g. bottles broken in transit"></div>
    <p class="small muted">This removes stock but does not count as a sale.</p>
    <button class="btn danger block" data-action="save-damaged">💔 Record damage / loss</button>`);
}

function saveDamagedStock() {
  const pid = document.getElementById("dm-product").value;
  const qty = parseInt(document.getElementById("dm-qty").value, 10);
  const note = document.getElementById("dm-note").value.trim();
  if (!pid) { toast("Choose a product"); return; }
  if (!(qty > 0)) { toast("Enter a quantity"); return; }
  if (qty > stockOf(pid)) { toast("Only " + stockOf(pid) + " in stock"); return; }
  db.movements.push({ id: uid("m"), ts: Date.now(), type: "damaged", productId: pid, qty, note });
  saveDB(); closeModal(); render();
  toast("Damage recorded — stock reduced by " + qty);
}

/* ---- Correcting mistakes: delete a wrongly entered movement or sale.
   Safe because every number (stock, balances, profit, reports) is derived
   from the transaction log — removing an entry recomputes everything. ---- */

function deleteProduct(pid) {
  const p = product(pid);
  if (!p) return;
  const usedInSales = db.sales.some(s => s.lines.some(l => l.productId === pid));
  if (!usedInSales) {
    if (!window.confirm(`Delete ${p.name}?\n\nIts stock records will also be removed. This cannot be undone.`)) return;
    db.products = db.products.filter(x => x.id !== pid);
    db.movements = db.movements.filter(m => m.productId !== pid);
    toast("Product deleted");
  } else {
    if (!window.confirm(`${p.name} appears in past sales, so deleting it fully would break your sales history and reports.\n\nIt will be archived instead: hidden from all your product lists, while past sales and reports keep working.`)) return;
    p.archived = true;
    toast("Product archived — past records kept");
  }
  saveDB(); closeModal(); render();
}

function deleteMovement(mid) {
  const m = db.movements.find(x => x.id === mid);
  if (!m) return;
  if (m.saleId) { toast("This entry belongs to a sale — delete the sale instead"); return; }
  const p = product(m.productId);
  const pname = p ? p.name.split(" (")[0] : "this product";
  let msg;
  if (m.type === "received") {
    msg = `Delete this stock receipt? ${m.qty} units of ${pname} will be removed from stock records` +
      (m.onCredit && m.supplierId ? `, and the balance owed to ${supplier(m.supplierId).name} will go down by ${ghs(m.qty * m.costPrice)}.` : ".");
    const after = stockOf(m.productId) - m.qty;
    if (after < 0) msg += `\n\nWarning: ${pname} stock would show ${after} (sales already used these units).`;
  } else {
    msg = `Delete this ${m.type} entry? ${m.qty} units of ${pname} will be added back to stock.`;
  }
  if (!window.confirm(msg)) return;
  db.movements = db.movements.filter(x => x.id !== mid);
  saveDB(); render();
  toast("Entry deleted — totals updated");
}

function deleteSale(sid) {
  const s = db.sales.find(x => x.id === sid);
  if (!s) return;
  let msg = `Delete this sale of ${ghs(saleTotal(s))}? The items will be returned to stock`;
  if (s.method === "Credit" && s.retailerId) {
    msg += `, and ${retailer(s.retailerId).name}'s balance will go down by ${ghs(saleTotal(s))}`;
  }
  msg += ".";
  if (!window.confirm(msg)) return;
  db.sales = db.sales.filter(x => x.id !== sid);
  db.movements = db.movements.filter(x => x.saleId !== sid);
  saveDB(); render();
  toast("Sale deleted — stock and totals updated");
}

/* ================= Retailers ================= */

function renderRetailers() {
  const rows = db.retailers.map(r => {
    const bal = retailerBalance(r.id);
    return `<div class="list-item clickable" data-action="retailer-detail" data-arg="${r.id}">
      <div class="li-main">
        <div class="li-title">${esc(r.name)}</div>
        <div class="li-sub">${esc(r.contact || "")}</div>
      </div>
      <div class="li-right">
        <div class="li-amount ${bal > 0 ? "neg" : "pos"}">${ghs(bal)}</div>
        <div class="li-sub">${bal > 0 ? "owes you" : "settled"}</div>
      </div>
    </div>`;
  }).join("");

  document.getElementById("view-retailers").innerHTML = `
    <div class="view-title">Retailers
      <button class="btn small" data-action="open-add-retailer">➕ Add</button>
    </div>
    <div class="stat" style="margin-bottom:12px">
      <div class="stat-label">Total owed by retailers</div>
      <div class="stat-value neg">${ghs(totalOwedByRetailers())}</div>
    </div>
    <div class="card">
      <h3>Tap a retailer for history & payments</h3>
      ${rows || `<p class="empty-note">No retailers yet</p>`}
    </div>`;
}

function openAddRetailer() {
  openModal("Add Retailer", `
    <div class="field"><label>Shop / retailer name</label><input id="rt-name" placeholder="e.g. Kofi Mart"></div>
    <div class="field"><label>Phone contact</label><input id="rt-contact" inputmode="tel" placeholder="e.g. 024 000 0000"></div>
    <button class="btn block" data-action="save-retailer">Add retailer</button>`);
}

function saveRetailer() {
  const name = document.getElementById("rt-name").value.trim();
  if (!name) { toast("Enter a name"); return; }
  db.retailers.push({ id: uid("r"), name, contact: document.getElementById("rt-contact").value.trim() });
  saveDB(); closeModal(); render(); toast("Retailer added");
}

function openRetailerDetail(rid) {
  const r = retailer(rid);
  const bal = retailerBalance(rid);
  const events = [];
  for (const s of db.sales) {
    if (s.retailerId === rid && s.method === "Credit") {
      const items = s.lines.map(l => `${l.qty}× ${product(l.productId).name.split(" (")[0]}`).join(", ");
      events.push({ ts: s.ts, html: `<div class="li-main"><div class="li-title">🤝 Took on credit</div><div class="li-sub">${fmtDateTime(s.ts)} · ${esc(items)}</div></div><div class="li-right"><span class="li-amount neg">+${ghs(saleTotal(s))}</span></div>` });
    }
  }
  for (const p of db.payments) {
    if (p.kind === "retailer" && p.partyId === rid) {
      events.push({ ts: p.ts, html: `<div class="li-main"><div class="li-title">💵 Payment received</div><div class="li-sub">${fmtDateTime(p.ts)} · ${p.method}</div></div><div class="li-right"><span class="li-amount pos">−${ghs(p.amount)}</span></div>` });
    }
  }
  events.sort((a, b) => b.ts - a.ts);
  const history = events.map(e => `<div class="list-item">${e.html}</div>`).join("")
    || `<p class="empty-note">No credit history yet</p>`;

  openModal(r.name, `
    <div class="stat ${bal > 0 ? "bad" : "good"}" style="margin-bottom:14px">
      <div class="stat-label">Outstanding balance</div>
      <div class="stat-value">${ghs(bal)}</div>
      <div class="stat-sub">${esc(r.contact || "")}</div>
    </div>
    <div class="field-row">
      <div class="field"><label>Payment amount (GHS)</label>
        <input id="rp-amount" type="number" inputmode="decimal" min="0" step="0.01" placeholder="0.00"></div>
      <div class="field"><label>Method</label>
        <select id="rp-method">${PAYMENT_METHODS.filter(m => m !== "Credit").map(m => `<option>${m}</option>`).join("")}</select></div>
    </div>
    <button class="btn block" data-action="save-retailer-payment" data-arg="${rid}">💵 Record payment received</button>
    <div class="section-gap"></div>
    <div class="card"><h3>Credit history</h3>${history}</div>`);
}

function saveRetailerPayment(rid) {
  const amt = parseFloat(document.getElementById("rp-amount").value);
  if (!(amt > 0)) { toast("Enter the amount received"); return; }
  db.payments.push({ id: uid("pay"), ts: Date.now(), kind: "retailer", partyId: rid, amount: amt, method: document.getElementById("rp-method").value });
  saveDB(); closeModal(); render();
  toast(`Payment of ${ghs(amt)} recorded from ${retailer(rid).name}`);
}

/* ================= Suppliers ================= */

function renderSuppliers() {
  const rows = db.suppliers.map(s => {
    const bal = supplierBalance(s.id);
    return `<div class="list-item clickable" data-action="supplier-detail" data-arg="${s.id}">
      <div class="li-main">
        <div class="li-title">${esc(s.name)}</div>
        <div class="li-sub">${esc(s.contact || "")}</div>
      </div>
      <div class="li-right">
        <div class="li-amount ${bal > 0 ? "neg" : "pos"}">${ghs(bal)}</div>
        <div class="li-sub">${bal > 0 ? "you owe" : "settled"}</div>
      </div>
    </div>`;
  }).join("");

  document.getElementById("view-suppliers").innerHTML = `
    <div class="view-title">Suppliers
      <button class="btn small" data-action="open-add-supplier">➕ Add</button>
    </div>
    <div class="stat" style="margin-bottom:12px">
      <div class="stat-label">Total owed to suppliers</div>
      <div class="stat-value neg">${ghs(totalOwedToSuppliers())}</div>
    </div>
    <div class="card">
      <h3>Tap a supplier for history & payments</h3>
      ${rows || `<p class="empty-note">No suppliers yet</p>`}
    </div>`;
}

function openAddSupplier() {
  openModal("Add Supplier", `
    <div class="field"><label>Supplier name</label><input id="sp-name" placeholder="e.g. Accra Beverage Depot"></div>
    <div class="field"><label>Phone contact</label><input id="sp-contact" inputmode="tel" placeholder="e.g. 030 000 0000"></div>
    <button class="btn block" data-action="save-supplier">Add supplier</button>`);
}

function saveSupplier() {
  const name = document.getElementById("sp-name").value.trim();
  if (!name) { toast("Enter a name"); return; }
  db.suppliers.push({ id: uid("s"), name, contact: document.getElementById("sp-contact").value.trim() });
  saveDB(); closeModal(); render(); toast("Supplier added");
}

function openSupplierDetail(sid) {
  const s = supplier(sid);
  const bal = supplierBalance(sid);
  const events = [];
  for (const m of db.movements) {
    if (m.type === "received" && m.supplierId === sid) {
      const p = product(m.productId);
      events.push({ ts: m.ts, html: `<div class="li-main"><div class="li-title">📥 ${m.qty}× ${esc(p ? p.name.split(" (")[0] : "?")}</div><div class="li-sub">${fmtDateTime(m.ts)} · ${ghs(m.costPrice)}/unit · ${m.onCredit ? "on credit" : "paid"}</div></div><div class="li-right"><span class="li-amount ${m.onCredit ? "neg" : ""}">${ghs(m.qty * m.costPrice)}</span></div>` });
    }
  }
  for (const p of db.payments) {
    if (p.kind === "supplier" && p.partyId === sid) {
      events.push({ ts: p.ts, html: `<div class="li-main"><div class="li-title">💸 Payment made</div><div class="li-sub">${fmtDateTime(p.ts)} · ${p.method}</div></div><div class="li-right"><span class="li-amount pos">−${ghs(p.amount)}</span></div>` });
    }
  }
  events.sort((a, b) => b.ts - a.ts);
  const history = events.map(e => `<div class="list-item">${e.html}</div>`).join("")
    || `<p class="empty-note">No purchases yet</p>`;

  openModal(s.name, `
    <div class="stat ${bal > 0 ? "bad" : "good"}" style="margin-bottom:14px">
      <div class="stat-label">Balance you owe</div>
      <div class="stat-value">${ghs(bal)}</div>
      <div class="stat-sub">${esc(s.contact || "")}</div>
    </div>
    <div class="field-row">
      <div class="field"><label>Payment amount (GHS)</label>
        <input id="sp-amount" type="number" inputmode="decimal" min="0" step="0.01" placeholder="0.00"></div>
      <div class="field"><label>Method</label>
        <select id="sp-method">${PAYMENT_METHODS.filter(m => m !== "Credit").map(m => `<option>${m}</option>`).join("")}</select></div>
    </div>
    <button class="btn block" data-action="save-supplier-payment" data-arg="${sid}">💸 Record payment to supplier</button>
    <div class="section-gap"></div>
    <div class="card"><h3>Purchase history</h3>${history}</div>`);
}

function saveSupplierPayment(sid) {
  const amt = parseFloat(document.getElementById("sp-amount").value);
  if (!(amt > 0)) { toast("Enter the amount paid"); return; }
  db.payments.push({ id: uid("pay"), ts: Date.now(), kind: "supplier", partyId: sid, amount: amt, method: document.getElementById("sp-method").value });
  saveDB(); closeModal(); render();
  toast(`Payment of ${ghs(amt)} recorded to ${supplier(sid).name}`);
}

/* ================= Reports ================= */

let reportPeriod = "today";  // today | week | month | custom
let customFrom = "";
let customTo = "";

function setReportPeriod(p) { reportPeriod = p; renderReports(); }
function setCustomFrom(v) { customFrom = v; renderReports(); }
function setCustomTo(v) { customTo = v; renderReports(); }

function reportRange() {
  const now = new Date();
  if (reportPeriod === "today") {
    const [f, t] = todayRange(); return [f, t, "Today"];
  }
  if (reportPeriod === "week") {
    const day = (now.getDay() + 6) % 7; // Monday = 0
    const start = dayStart(now.getTime()) - day * 86400000;
    return [start, start + 7 * 86400000, "This Week"];
  }
  if (reportPeriod === "month") {
    const start = new Date(now.getFullYear(), now.getMonth(), 1).getTime();
    const end = new Date(now.getFullYear(), now.getMonth() + 1, 1).getTime();
    return [start, end, "This Month"];
  }
  // custom
  const f = customFrom ? new Date(customFrom + "T00:00:00").getTime() : dayStart(now.getTime()) - 6 * 86400000;
  const t = customTo ? new Date(customTo + "T00:00:00").getTime() + 86400000 : dayStart(now.getTime()) + 86400000;
  return [f, t, "Custom Range"];
}

function renderReports() {
  const [from, to, label] = reportRange();
  const sales = salesInRange(from, to);
  const revenue = sales.reduce((t, s) => t + saleTotal(s), 0);
  const cogs = sales.reduce((t, s) => t + s.lines.reduce((c, l) => c + l.qty * l.cost, 0), 0);
  const gross = revenue - cogs;

  // damaged stock losses in range (valued at product cost at record time — current cost used)
  let losses = 0;
  for (const m of db.movements) {
    if (m.type === "damaged" && m.ts >= from && m.ts < to) {
      const p = product(m.productId);
      if (p) losses += m.qty * p.costPrice;
    }
  }
  const net = gross - losses;

  // daily breakdown bars
  const dayMap = new Map();
  for (const s of sales) {
    const k = dayStart(s.ts);
    dayMap.set(k, (dayMap.get(k) || 0) + saleTotal(s));
  }
  const days = [...dayMap.entries()].sort((a, b) => a[0] - b[0]);
  const maxDay = Math.max(1, ...days.map(d => d[1]));
  const barHTML = days.map(([k, v]) =>
    `<div class="bar-row">
      <span class="bar-label">${fmtDate(k)}</span>
      <span class="bar-track"><span class="bar-fill" style="width:${Math.round(v / maxDay * 100)}%"></span></span>
      <span class="bar-val">${ghs(v)}</span>
    </div>`).join("") || `<p class="empty-note">No sales in this period</p>`;

  // product performance
  const perf = new Map();
  for (const s of sales) {
    for (const l of s.lines) {
      const e = perf.get(l.productId) || { qty: 0, revenue: 0, profit: 0 };
      e.qty += l.qty; e.revenue += l.qty * l.price; e.profit += l.qty * (l.price - l.cost);
      perf.set(l.productId, e);
    }
  }
  const ranked = activeProducts()
    .map(p => ({ p, ...(perf.get(p.id) || { qty: 0, revenue: 0, profit: 0 }) }))
    .sort((a, b) => b.qty - a.qty);
  const best = ranked.filter(x => x.qty > 0).slice(0, 5);
  const slow = ranked.slice().sort((a, b) => a.qty - b.qty).slice(0, 5);

  const perfRow = x => `<tr>
      <td>${esc(x.p.name.split(" (")[0])}</td>
      <td class="num">${x.qty}</td>
      <td class="num">${ghs(x.revenue)}</td>
      <td class="num">${ghs(x.profit)}</td>
    </tr>`;

  const methodTotals = {};
  for (const s of sales) methodTotals[s.method] = (methodTotals[s.method] || 0) + saleTotal(s);

  document.getElementById("view-reports").innerHTML = `
    <div class="view-title">Reports</div>
    <div class="seg">
      ${[["today", "Daily"], ["week", "Weekly"], ["month", "Monthly"], ["custom", "Custom"]].map(([k, lbl]) =>
        `<button class="${reportPeriod === k ? "active" : ""}" data-action="report-period" data-arg="${k}">${lbl}</button>`).join("")}
    </div>
    ${reportPeriod === "custom" ? `<div class="field-row">
      <div class="field"><label>From</label><input type="date" value="${customFrom}" data-change="custom-from"></div>
      <div class="field"><label>To</label><input type="date" value="${customTo}" data-change="custom-to"></div>
    </div>` : ""}

    <div class="stat-grid">
      <div class="stat"><div class="stat-label">${label} — Sales</div><div class="stat-value">${ghs(revenue)}</div><div class="stat-sub">${sales.length} sale${sales.length === 1 ? "" : "s"}</div></div>
      <div class="stat good"><div class="stat-label">${label} — Gross Profit</div><div class="stat-value">${ghs(gross)}</div></div>
    </div>

    <div class="card">
      <h3>Sales by day</h3>
      ${barHTML}
    </div>

    <div class="card">
      <h3>Profit & loss (${label.toLowerCase()})</h3>
      <div class="table-wrap"><table class="report">
        <tr><td>Revenue</td><td class="num">${ghs(revenue)}</td></tr>
        <tr><td>Cost of goods sold</td><td class="num">−${ghs(cogs)}</td></tr>
        <tr><td>Gross profit</td><td class="num pos">${ghs(gross)}</td></tr>
        <tr><td>Damaged / lost stock</td><td class="num neg">−${ghs(losses)}</td></tr>
        <tr class="total"><td>Net profit</td><td class="num ${net >= 0 ? "pos" : "neg"}">${ghs(net)}</td></tr>
      </table></div>
    </div>

    <div class="card">
      <h3>Sales by payment method</h3>
      ${Object.keys(methodTotals).length === 0 ? `<p class="empty-note">No sales in this period</p>` :
        PAYMENT_METHODS.filter(m => methodTotals[m]).map(m =>
          `<div class="list-item"><div class="li-main"><div class="li-title">${m}</div></div>
           <div class="li-right"><span class="li-amount">${ghs(methodTotals[m])}</span></div></div>`).join("")}
    </div>

    <div class="card">
      <h3>🏆 Best-selling products</h3>
      ${best.length === 0 ? `<p class="empty-note">No sales in this period</p>` :
        `<div class="table-wrap"><table class="report">
          <tr><th>Product</th><th class="num">Units</th><th class="num">Revenue</th><th class="num">Profit</th></tr>
          ${best.map(perfRow).join("")}
        </table></div>`}
    </div>

    <div class="card">
      <h3>🐢 Slow-moving products</h3>
      <div class="table-wrap"><table class="report">
        <tr><th>Product</th><th class="num">Units</th><th class="num">Revenue</th><th class="num">Profit</th></tr>
        ${slow.map(perfRow).join("")}
      </table></div>
    </div>`;
}

/* ================= Account & security settings ================= */

function twofaSettingsHTML() {
  if (currentUser.twofaEnabled) {
    return `
      <p class="small"><span class="badge">2FA is ON</span> — signing in requires a code from your authenticator app.</p>
      <div class="field"><label>Confirm your password to turn 2FA off</label>
        <input id="tfa-password" type="password" autocomplete="current-password"></div>
      <button class="btn danger small" data-action="disable-2fa">Turn off 2FA</button>`;
  }
  return `
    <p class="small muted">Protect your account with 6-digit codes from an authenticator app
    (Google Authenticator, Authy, Microsoft Authenticator…).</p>
    <button class="btn small" data-action="start-2fa">Enable 2FA</button>`;
}

function openSettings() {
  const u = currentUser;
  openModal("Account & Security", `
    <div class="card">
      <h3>Account</h3>
      <div class="list-item">
        <div class="li-main">
          <div class="li-title">${esc(u.shopName)}</div>
          <div class="li-sub">${esc(u.email)}</div>
        </div>
        <div class="li-right">${u.emailVerified
          ? `<span class="badge">Email verified</span>`
          : `<span class="badge amber">Email not verified</span>`}</div>
      </div>
      ${u.emailVerified ? "" : `<button class="btn secondary small" data-action="resend-verification">Resend verification email</button>`}
    </div>
    <div class="card">
      <h3>Two-factor authentication</h3>
      <div id="twofa-settings">${twofaSettingsHTML()}</div>
    </div>
    <div class="card">
      <h3>Support</h3>
      <div id="support-panel"><p class="empty-note">Loading…</p></div>
    </div>`);
  loadSupportPanel();
}

async function resendVerification() {
  try {
    await api("/resend-verification", "POST", {});
    toast("Verification email sent — check your inbox");
  } catch (e) {
    toast(e.message === "network" ? "Cannot reach the server" : e.message);
  }
}

async function startTwofaSetup() {
  let r;
  try {
    r = await api("/2fa/setup", "POST", {});
  } catch (e) { toast(e.message); return; }
  document.getElementById("twofa-settings").innerHTML = `
    <p class="small">1 · Add ShopTrack to your authenticator app with this key
    (or tap the link on your phone):</p>
    <div class="secret-box">${esc(r.secret)}</div>
    <p class="small"><a href="${esc(r.otpauth)}">Open in authenticator app</a></p>
    <p class="small">2 · Enter the 6-digit code the app shows:</p>
    <div class="field"><input id="tfa-setup-code" inputmode="numeric" maxlength="6" placeholder="123456"></div>
    <button class="btn small" data-action="confirm-2fa">Confirm & turn on</button>`;
}

async function confirmTwofa() {
  const code = document.getElementById("tfa-setup-code").value;
  let r;
  try {
    r = await api("/2fa/enable", "POST", { code });
  } catch (e) { toast(e.message); return; }
  currentUser.twofaEnabled = true;
  document.getElementById("twofa-settings").innerHTML = `
    <p class="small"><span class="badge">2FA is ON</span></p>
    <p class="small"><strong>Save these recovery codes somewhere safe.</strong>
    Each works once if you lose your authenticator:</p>
    <div class="recovery-codes">${r.recoveryCodes.map(c => `<code>${esc(c)}</code>`).join("")}</div>`;
  toast("Two-factor authentication is on");
}

async function disableTwofa() {
  const password = document.getElementById("tfa-password").value;
  if (!password) { toast("Enter your password"); return; }
  try {
    await api("/2fa/disable", "POST", { password });
  } catch (e) { toast(e.message); return; }
  currentUser.twofaEnabled = false;
  document.getElementById("twofa-settings").innerHTML = twofaSettingsHTML();
  toast("Two-factor authentication is off");
}

/* ================= Support tickets ================= */

function ticketStatusBadge(t) {
  return t.status === "resolved" ? `<span class="badge">Resolved</span>` : `<span class="badge amber">Open</span>`;
}

async function loadSupportPanel() {
  const panel = document.getElementById("support-panel");
  let tickets = [];
  try {
    tickets = (await api("/support")).tickets;
  } catch (e) {
    if (panel) panel.innerHTML = `<p class="empty-note">${esc(e.message === "network" ? "Cannot reach the server" : e.message)}</p>`;
    return;
  }
  if (!panel) return;
  const list = tickets.map(t => `
    <div class="list-item">
      <div class="li-main">
        <div class="li-title">${esc(t.subject)} ${ticketStatusBadge(t)}</div>
        <div class="li-sub">${fmtDateTime(t.created_at)}</div>
        <div class="small" style="margin-top:4px">${esc(t.message)}</div>
        ${t.admin_reply ? `<div class="small" style="margin-top:6px"><strong>Reply:</strong> ${esc(t.admin_reply)}</div>` : ""}
      </div>
    </div>`).join("");
  panel.innerHTML = `
    <p class="small muted">Have a problem or question? Send us a message.</p>
    <div class="field"><label>Subject</label><input id="tk-subject" maxlength="140" placeholder="e.g. Can't record a sale"></div>
    <div class="field"><label>Message</label><textarea id="tk-message" rows="3" maxlength="4000" placeholder="Describe what happened…"></textarea></div>
    <button class="btn small" data-action="submit-ticket">Send to support</button>
    ${tickets.length ? `<div class="section-gap"></div><h4 class="small muted" style="margin:10px 0 4px">Your messages</h4>${list}` : ""}`;
}

async function submitTicket() {
  const subject = document.getElementById("tk-subject").value.trim();
  const message = document.getElementById("tk-message").value.trim();
  if (!subject) { toast("Enter a subject"); return; }
  if (!message) { toast("Enter a message"); return; }
  try {
    await api("/support", "POST", { subject, message });
  } catch (e) { toast(e.message); return; }
  toast("Sent — we'll get back to you");
  loadSupportPanel();
}

/* ================= Auth flow ================= */

const AUTH_FORMS = ["login", "register", "forgot", "reset", "twofa"];
let resetToken = null;
let pendingTwofa = null;

function authError(msg) {
  const el = document.getElementById("auth-error");
  el.textContent = msg || "";
  el.classList.toggle("hidden", !msg);
}

function showAuthForm(name) {
  authError("");
  for (const f of AUTH_FORMS) {
    document.getElementById(f + "-form").classList.toggle("hidden", f !== name);
  }
}

function showAuthScreen(msg, form) {
  currentUser = null;
  document.body.classList.add("unauthed");
  document.getElementById("auth-screen").classList.remove("hidden");
  showAuthForm(form || "login");
  authError(msg);
}

function showMaintenanceBanner(platform) {
  const el = document.getElementById("maintenance-banner");
  if (platform && platform.maintenanceMode) {
    el.textContent = "🛠️ " + platform.maintenanceMessage;
    el.classList.remove("hidden");
  } else {
    el.classList.add("hidden");
  }
}

function revealApp(user, platform) {
  document.body.classList.remove("unauthed");
  document.getElementById("auth-screen").classList.add("hidden");
  document.getElementById("header-shop").textContent = user.shopName;
  showMaintenanceBanner(platform);
  authError("");
}

async function onSignedIn(user, platform) {
  currentUser = user;

  // Platform admins have their own console at /admin — this app is for
  // shops only, so an admin account is sent there instead.
  if (user.isAdmin) {
    location.href = "/admin";
    return;
  }

  cacheKey = STORE_KEY + ".u" + user.id;
  let r;
  try {
    r = await api("/data");
  } catch (e) {
    if (e.message !== "unauthed") showAuthScreen("Could not reach the server. Check your connection and try again.");
    return;
  }
  if (r.data) {
    db = r.data;
    localStorage.setItem(cacheKey, JSON.stringify(db));
  } else {
    // First sign-in for this account on this device: use any offline cache,
    // otherwise start with an empty ledger.
    let existing = null;
    try { existing = JSON.parse(localStorage.getItem(cacheKey)); } catch (e) { /* ignore */ }
    db = existing || emptyData();
    saveDB();
  }
  revealApp(user, platform);
  showView("dashboard");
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
      showAuthForm("twofa");
      document.getElementById("twofa-code").value = "";
      document.getElementById("twofa-code").focus();
      return;
    }
    await onSignedIn(r.user, r.platform);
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
    await onSignedIn(r.user, r.platform);
  } catch (err) {
    if (err.payload && err.payload.pending) pendingTwofa = err.payload.pending;
    authError(err.message === "network" ? "Cannot reach the server. Are you online?" : err.message);
  }
}

async function doRegister(e) {
  e.preventDefault();
  authError("");
  try {
    const r = await api("/register", "POST", {
      shopName: document.getElementById("reg-shop").value,
      email: document.getElementById("reg-email").value,
      password: document.getElementById("reg-password").value
    });
    toast("Account created — we've sent you a verification email");
    await onSignedIn(r.user, r.platform);
  } catch (err) {
    authError(err.message === "network" ? "Cannot reach the server. Are you online?" : err.message);
  }
}

async function doForgot(e) {
  e.preventDefault();
  authError("");
  try {
    await api("/request-reset", "POST", {
      email: document.getElementById("forgot-email").value
    });
    showAuthForm("login");
    toast("If that email has an account, a reset link is on its way");
  } catch (err) {
    authError(err.message === "network" ? "Cannot reach the server. Are you online?" : err.message);
  }
}

async function doReset(e) {
  e.preventDefault();
  authError("");
  try {
    await api("/reset-password", "POST", {
      token: resetToken,
      password: document.getElementById("reset-password").value
    });
    resetToken = null;
    showAuthForm("login");
    toast("Password updated — sign in with your new password");
  } catch (err) {
    authError(err.message === "network" ? "Cannot reach the server. Are you online?" : err.message);
  }
}

async function doLogout() {
  try { await api("/logout", "POST", {}); } catch (e) { /* sign out locally regardless */ }
  localStorage.removeItem(cacheKey); // don't leave shop data on shared devices
  location.reload();
}

async function boot() {
  // Handle links arriving from emails first
  const params = new URLSearchParams(location.search);
  if (params.get("reset")) {
    resetToken = params.get("reset");
    history.replaceState(null, "", "/");
    showAuthScreen("", "reset");
    return;
  }
  const verify = params.get("verify");
  if (verify) history.replaceState(null, "", "/");

  try {
    const me = await api("/me");
    await onSignedIn(me.user, me.platform);
    if (verify === "ok") toast("✅ Email verified — thank you!");
    if (verify === "invalid") toast("That verification link is invalid or expired");
  } catch (e) {
    showAuthScreen(e.message === "network" ? "Cannot reach the server. Are you online?" : "");
    if (verify === "ok") toast("✅ Email verified — sign in to continue");
    if (verify === "invalid") toast("That verification link is invalid or expired");
  }
}

/* ================= Event delegation (strict CSP — no inline handlers) ================= */

const ACTIONS = {
  "nav": el => showView(el.dataset.arg),
  "go-receive": () => { showView("inventory"); openReceiveStock(); },
  "close-modal": () => closeModal(),
  "cart": el => changeCartQty(el.dataset.arg, parseInt(el.dataset.arg2, 10)),
  "method": el => setCartMethod(el.dataset.arg),
  "record-sale": () => recordSale(),
  "open-receive": () => openReceiveStock(),
  "open-add-product": () => openProductForm(null),
  "open-damaged": () => openDamagedStock(),
  "edit-product": el => openProductForm(el.dataset.arg),
  "save-product": el => saveProduct(el.dataset.arg || null),
  "save-receive": () => saveReceiveStock(),
  "save-damaged": () => saveDamagedStock(),
  "delete-movement": el => deleteMovement(el.dataset.arg),
  "delete-sale": el => deleteSale(el.dataset.arg),
  "delete-product": el => deleteProduct(el.dataset.arg),
  "open-add-retailer": () => openAddRetailer(),
  "retailer-detail": el => openRetailerDetail(el.dataset.arg),
  "save-retailer": () => saveRetailer(),
  "save-retailer-payment": el => saveRetailerPayment(el.dataset.arg),
  "open-add-supplier": () => openAddSupplier(),
  "supplier-detail": el => openSupplierDetail(el.dataset.arg),
  "save-supplier": () => saveSupplier(),
  "save-supplier-payment": el => saveSupplierPayment(el.dataset.arg),
  "report-period": el => setReportPeriod(el.dataset.arg),
  "resend-verification": () => resendVerification(),
  "start-2fa": () => startTwofaSetup(),
  "confirm-2fa": () => confirmTwofa(),
  "disable-2fa": () => disableTwofa(),
  "submit-ticket": () => submitTicket()
};

document.addEventListener("click", (e) => {
  const authLink = e.target.closest("[data-auth]");
  if (authLink) { e.preventDefault(); showAuthForm(authLink.dataset.auth); return; }
  const el = e.target.closest("[data-action]");
  if (el) {
    const fn = ACTIONS[el.dataset.action];
    if (fn) { e.preventDefault(); fn(el); }
    return;
  }
  if (e.target.classList && e.target.classList.contains("modal-backdrop")) closeModal();
});

document.addEventListener("input", (e) => {
  if (e.target.dataset && e.target.dataset.input === "sale-search") setSaleSearch(e.target.value);
});

document.addEventListener("change", (e) => {
  const c = e.target.dataset && e.target.dataset.change;
  if (c === "cart-retailer") setCartRetailer(e.target.value);
  else if (c === "prefill-cost") prefillReceiveCost();
  else if (c === "custom-from") setCustomFrom(e.target.value);
  else if (c === "custom-to") setCustomTo(e.target.value);
});

/* ================= Init ================= */

document.querySelectorAll(".nav-btn").forEach(btn =>
  btn.addEventListener("click", () => showView(btn.dataset.view)));

document.getElementById("login-form").addEventListener("submit", doLogin);
document.getElementById("register-form").addEventListener("submit", doRegister);
document.getElementById("forgot-form").addEventListener("submit", doForgot);
document.getElementById("reset-form").addEventListener("submit", doReset);
document.getElementById("twofa-form").addEventListener("submit", doTwofa);
document.getElementById("logout-btn").addEventListener("click", doLogout);
document.getElementById("settings-btn").addEventListener("click", openSettings);

boot();

// Installable app: register the service worker (needs http(s), not file://)
if ("serviceWorker" in navigator && location.protocol.startsWith("http")) {
  navigator.serviceWorker.register("sw.js").catch(() => {});
}
