/**
 * RIAZ MODS PANEL SHOP — Cloudflare Worker
 * ---------------------------------------------------------------
 *  • Supplier : NF RESELLER + HIDDENMODS
 *  • Payment  : NF Pay (create / verify / webhook)
 *  • Database : Firebase Realtime DB (service account দিয়ে)
 *
 * Admin যে plan-এ "NF Plan ID" দেবে (Plan name | Price | NF_PLAN_ID),
 * শুধু সেই plan-এ auto key delivery চালু হবে।
 *
 * Endpoints
 *   POST /api/deposit/create   { amount }                         (Firebase login দরকার)
 *   POST /api/order/create     { productId, plan, buyer, phone, method:"Balance"|"NFPay" }
 *   POST /api/admin/nf-products (শুধু admin: NF portal-এর product/plan list)
 *   POST /api/payment/check    { id }   id = DEP... / ORD...      (return page + polling)
 *   POST /api/nfpay/webhook    (NF Pay সার্ভার থেকে, signature যাচাই হয়)
 *   GET  /api/health
 *
 * Secrets / Vars (Cloudflare → Worker → Settings → Variables):
 *   FIREBASE_SA_JSON    Firebase service-account JSON (পুরোটা, Secret)
 *   NFPAY_CLIENT_ID     NF Pay Client ID                 (Secret)
 *   NFPAY_SECRET_KEY    NF Pay Secret Key                (Secret)
 *   NFPAY_BRAND_KEY     NF Pay Brand Key                 (Secret)
 *   NF_API_KEY          NF RESELLER API token (Secret)
 *   HIDDENMODS_API_KEY HiddenMods RSK API key (Secret)
 *   NF_API_BASE         (ঐচ্ছিক) default https://tcbrootreseller.shop/v1.php
 *   SITE_ORIGIN         (ঐচ্ছিক) default https://riazmods-panel-api.noreplyfacebookloginhelp8.workers.dev
 *   ALLOWED_ORIGINS     (ঐচ্ছিক) comma separated extra origins
 */

const FIREBASE_DB_URL = 'https://riazmods-panel-shop-default-rtdb.asia-southeast1.firebasedatabase.app';
const FIREBASE_API_KEY = 'AIzaSyA7McRjVb_ncYZu4MoQghHp3NnCqGCJuv8'; // public web key (firebaseConfig)
const ADMIN_EMAIL = 'mdriyaz12490@gmail.com';
const DEFAULT_SITE = 'https://riazmods.site.je'; // SITE_ORIGIN must be set to the actual website origin in Worker variables
const DEFAULT_NFPAY = 'https://nfpay.mdazizul22580.workers.dev';
const LEVELS = [
  { min: 0, off: 0 }, { min: 200, off: 3 }, { min: 500, off: 5 },
  { min: 2000, off: 8 }, { min: 5000, off: 10 }, { min: 10000, off: 12 },
];
const PENDING_EXPIRE_MS = 60 * 60 * 1000; // 1 ঘণ্টায় payment না এলে request বাতিল

class HttpError extends Error { constructor(status, msg) { super(msg); this.status = status; } }
class NFError extends Error { constructor(msg, lowCredit, ambiguous) { super(msg); this.lowCredit = !!lowCredit; this.ambiguous = !!ambiguous; } }

const enc = new TextEncoder();
const b64url = (buf) => {
  const b = new Uint8Array(buf); let s = '';
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
};
const nowStr = () => new Date().toLocaleString('en-US', { timeZone: 'Asia/Dhaka' });
const rid2 = () => Math.floor(10 + Math.random() * 90);
const ts = () => ({ '.sv': 'timestamp' });

/* ───────────────────────── CORS / response ───────────────────────── */
function allowedOrigin(req, env) {
  const o = req.headers.get('Origin') || '';
  const list = [env.SITE_ORIGIN || DEFAULT_SITE]
    .concat((env.ALLOWED_ORIGINS || '').split(',').map((x) => x.trim()).filter(Boolean));
  return o && list.includes(o) ? o : '';
}
function corsHeaders(origin) {
  const h = {
    'access-control-allow-methods': 'GET,POST,OPTIONS',
    'access-control-allow-headers': 'content-type,authorization',
    'access-control-max-age': '86400',
    vary: 'Origin',
  };
  if (origin) h['access-control-allow-origin'] = origin;
  return h;
}
const jres = (data, status, origin) =>
  new Response(JSON.stringify(data), {
    status: status || 200,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...corsHeaders(origin) },
  });

/* ───────────────────────── Firebase (service account) ───────────────────────── */
let _tok = { v: '', exp: 0 };
async function fbToken(env) {
  if (_tok.v && Date.now() < _tok.exp - 60000) return _tok.v;
  let sa;
  try { sa = JSON.parse(env.FIREBASE_SA_JSON || ''); } catch (e) { throw new Error('FIREBASE_SA_JSON ঠিক নেই'); }
  const pem = String(sa.private_key || '').replace(/\\n/g, '\n').replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
  const der = Uint8Array.from(atob(pem), (c) => c.charCodeAt(0));
  const key = await crypto.subtle.importKey('pkcs8', der, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
  const iat = Math.floor(Date.now() / 1000);
  const head = b64url(enc.encode(JSON.stringify({ alg: 'RS256', typ: 'JWT' })));
  const claim = b64url(enc.encode(JSON.stringify({
    iss: sa.client_email,
    scope: 'https://www.googleapis.com/auth/firebase.database https://www.googleapis.com/auth/userinfo.email',
    aud: 'https://oauth2.googleapis.com/token', iat, exp: iat + 3600,
  })));
  const sig = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, enc.encode(head + '.' + claim));
  const r = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: 'grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=' + head + '.' + claim + '.' + b64url(sig),
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.access_token) throw new Error('Firebase token পাওয়া যায়নি: ' + (j.error_description || r.status));
  _tok = { v: j.access_token, exp: Date.now() + (Number(j.expires_in) || 3600) * 1000 };
  return _tok.v;
}
async function db(env, path, o) {
  o = o || {};
  const headers = { authorization: 'Bearer ' + (await fbToken(env)) };
  if (o.etag) headers['X-Firebase-ETag'] = 'true';
  if (o.ifMatch) headers['if-match'] = o.ifMatch;
  if (o.body !== undefined) headers['content-type'] = 'application/json';
  const r = await fetch(FIREBASE_DB_URL + '/' + path + '.json', {
    method: o.method || 'GET', headers, body: o.body === undefined ? undefined : JSON.stringify(o.body),
  });
  let data = null; try { data = await r.json(); } catch (e) { /* empty */ }
  return { ok: r.ok, status: r.status, etag: r.headers.get('ETag'), data };
}
/** ETag দিয়ে atomic update. fn(cur) → নতুন মান, বা undefined (কিছু না করতে) */
async function txn(env, path, fn) {
  for (let i = 0; i < 8; i++) {
    const g = await db(env, path, { etag: true });
    if (!g.ok) throw new Error('DB read ' + g.status);
    const next = fn(g.data);
    if (next === undefined) return { committed: false, value: g.data };
    const p = await db(env, path, { method: 'PUT', body: next, ifMatch: g.etag });
    if (p.ok) return { committed: true, value: next, prev: g.data };
    if (p.status !== 412) throw new Error('DB write ' + p.status);
  }
  throw new Error('DB busy, আবার চেষ্টা করো');
}
async function logBal(env, uid, u, type, amount, before, after, note) {
  await db(env, 'balanceLogs', {
    method: 'POST',
    body: { uid, name: u.name || (u.email || '').split('@')[0] || 'User', email: u.email || '', type, amount, before, after, note: note || '', at: ts(), date: nowStr() },
  }).catch(() => {});
}

/* ───────────────────────── Auth (Firebase ID token) ───────────────────────── */
async function authUser(req, env) {
  const tok = (req.headers.get('authorization') || '').replace(/^Bearer\s+/i, '').trim();
  if (!tok) throw new HttpError(401, 'আগে Login করো');
  const r = await fetch('https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=' + FIREBASE_API_KEY, {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ idToken: tok }),
  });
  const j = await r.json().catch(() => ({}));
  const u = j && j.users && j.users[0];
  if (!r.ok || !u) throw new HttpError(401, 'Login session শেষ, আবার Login করো');
  const user = { uid: u.localId, email: u.email || '', name: u.displayName || (u.email || '').split('@')[0] };
  const ban = await db(env, 'bans/' + user.uid);
  if (ban.data) throw new HttpError(403, 'আপনার অ্যাকাউন্টে Order/Deposit সাময়িকভাবে বন্ধ আছে। Support-এ যোগাযোগ করুন।');
  return user;
}

/* ───────────────────────── NF Pay ───────────────────────── */
function nfpayHeaders(env) {
  return {
    'content-type': 'application/json',
    'X-Client-ID': env.NFPAY_CLIENT_ID || '',
    'X-Secret-Key': env.NFPAY_SECRET_KEY || '',
    'X-Brand-Key': env.NFPAY_BRAND_KEY || '',
  };
}
async function nfpayCall(env, path, body) {
  const base = (env.NFPAY_BASE || DEFAULT_NFPAY).replace(/\/+$/, '');
  if (!env.NFPAY_CLIENT_ID || !env.NFPAY_SECRET_KEY || !env.NFPAY_BRAND_KEY) throw new HttpError(500, 'NF Pay key সেট করা নেই');
  const r = await fetch(base + path, { method: 'POST', headers: nfpayHeaders(env), body: JSON.stringify(body) });
  const j = await r.json().catch(() => null);
  if (!r.ok || !j) throw new HttpError(502, 'NF Pay: ' + ((j && (j.error || j.message)) || r.status));
  return j;
}
async function nfpayCreate(env, workerOrigin, o) {
  const siteOrigin = String(env.SITE_ORIGIN || DEFAULT_SITE).replace(/\/+$/, '');
  if (!siteOrigin || !/^https:\/\//i.test(siteOrigin)) throw new HttpError(500, 'SITE_ORIGIN সেট করা নেই বা HTTPS URL নয়');
  const j = await nfpayCall(env, '/api/payment/create', {
    amount: o.amount, order_id: o.id, customer_name: o.name || 'Customer', customer_email: o.email || '',
    redirect_url: siteOrigin + '/?nfpay=1&id=' + encodeURIComponent(o.id),
    webhook_url: workerOrigin + '/api/nfpay/webhook',
  });
  if (!j.ok || !j.invoice_id || !j.payment_url) throw new HttpError(502, 'NF Pay payment তৈরি হয়নি: ' + (j.error || j.message || ''));
  return j;
}
const nfpayVerify = (env, invoice_id) => nfpayCall(env, '/api/payment/verify', { invoice_id });

async function hmacB64url(secret, raw) {
  const k = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return b64url(await crypto.subtle.sign('HMAC', k, enc.encode(raw)));
}
function safeEq(a, b) {
  a = String(a || ''); b = String(b || '');
  let d = a.length ^ b.length;
  for (let i = 0; i < Math.max(a.length, b.length); i++) d |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0);
  return d === 0;
}

/* ───────────────────────── NF RESELLER (একমাত্র supplier) ─────────────────────────
 * Docs: https://tcbrootreseller.shop/v1.php  (action=generate_key)
 * Header X-API-Token, JSON body {action, plan_id, quantity}.
 * Success: {success:true, keys:[...], charged}  Failure: {success:false, message}
 * গুরুত্বপূর্ণ: generate_key কখনো blind retry করা হয় না (retry = আবার কেনা + আবার charge)। */
async function nfBuyKey(env, planId, ref) {
  const base = String(env.NF_API_BASE || 'https://tcbrootreseller.shop/v1.php');
  if (!env.NF_API_KEY) throw new NFError('NF RESELLER API key সেট করা নেই', false, false);
  const ctrl = new AbortController(); const t = setTimeout(() => ctrl.abort(), 60000);
  let r;
  try {
    r = await fetch(base, {
      method: 'POST', signal: ctrl.signal,
      headers: { 'content-type': 'application/json', accept: 'application/json', 'X-API-Token': env.NF_API_KEY },
      body: JSON.stringify({ action: 'generate_key', plan_id: Number(planId) || String(planId), quantity: 1 }),
    });
  } catch (e) {
    // timeout/নেটওয়ার্ক: key কেনা হয়ে থাকতে পারে → ambiguous, auto-retry বন্ধ
    throw new NFError('NF RESELLER response আসেনি — NF portal-এর Order history চেক করে নিশ্চিত হও (' + ref + ')', false, true);
  } finally { clearTimeout(t); }
  const j = await r.json().catch(() => null);
  if (r.ok && j && j.success === true && Array.isArray(j.keys) && j.keys.length && typeof j.keys[0] === 'string' && j.keys[0].trim()) return j.keys[0].trim();
  const msg = String((j && j.message) || ('HTTP ' + r.status)).slice(0, 150);
  if (r.ok && j && j.success === true) throw new NFError('NF: key পাওয়া যায়নি, portal চেক করো (' + ref + ')', false, true);
  throw new NFError('NF: ' + msg, /insufficient|balance|fund/i.test(msg), false);
}
async function hiddenModsBuyKey(env, days, ref) {
  if (!env.HIDDENMODS_API_KEY) throw new NFError('HIDDENMODS_API_KEY সেট করা নেই', false, false);
  const d = Number(days);
  if (![1,3,7,15,30].includes(d)) throw new NFError('HiddenMods days অবশ্যই 1/3/7/15/30 হবে', false, false);
  const ctrl = new AbortController(); const t = setTimeout(() => ctrl.abort(), 60000);
  let r;
  try {
    r = await fetch('https://hiddenmods.xyz/api/gen', { method:'POST', signal:ctrl.signal,
      headers:{'content-type':'application/json',accept:'application/json'},
      body:JSON.stringify({api_key:env.HIDDENMODS_API_KEY,days:d,count:1}) });
  } catch(e) { throw new NFError('HiddenMods response আসেনি — API dashboard চেক করো ('+ref+')',false,true); }
  finally { clearTimeout(t); }
  const j = await r.json().catch(()=>null);
  if (r.ok && j && j.ok === true && Array.isArray(j.keys) && j.keys.length && String(j.keys[0]||'').trim()) return String(j.keys[0]).trim();
  const msg = String((j && (j.error || j.message)) || ('HTTP '+r.status)).slice(0,150);
  if (r.ok && j && j.ok === true) throw new NFError('HiddenMods key response খালি — portal চেক করো ('+ref+')',false,true);
  throw new NFError('HiddenMods: '+msg,/insufficient|balance|fund/i.test(msg),false);
}
async function buySupplierKey(env, plan, ref) {
  const supplier = String(plan.supplier || (plan.vid ? 'nf' : '')).toLowerCase();
  if (supplier === 'hiddenmods') return hiddenModsBuyKey(env, plan.days, ref);
  if (supplier === 'nf' && plan.vid) return nfBuyKey(env, plan.vid, ref);
  throw new NFError('এই Plan-এ Supplier/Plan ID সেট করা নেই',false,false);
}

async function nfProducts(req, env) {
  const user = await authUser(req, env);
  if ((user.email || '').toLowerCase() !== ADMIN_EMAIL) throw new HttpError(403, 'শুধু Admin');
  if (!env.NF_API_KEY) throw new HttpError(500, 'NF_API_KEY সেট করা নেই');
  const api = String(env.NF_API_BASE || 'https://tcbrootreseller.shop/v1.php').trim();
  const r = await fetch(api, {
    method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json', 'X-API-Token': env.NF_API_KEY },
    body: JSON.stringify({ action: 'products' }),
  });
  const raw = await r.text();
  let j = null; try { j = JSON.parse(raw); } catch (e) { /* JSON না */ }
  if (!r.ok || !j || j.success !== true || !Array.isArray(j.products)) throw new HttpError(502, 'NF: ' + r.status + ' | URL: ' + r.url + ' | server: ' + (r.headers.get('server') || '?') + ' | reply: ' + raw.replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 200));
  return { ok: true, products: j.products };
}

async function setLowCredit(env, low) {
  try {
    const cur = await db(env, 'appData/nfpb_lowcredit_v1');
    let was = false; try { was = !!JSON.parse(cur.data || '{}').low; } catch (e) { /* ignore */ }
    if (was !== low) await db(env, 'appData/nfpb_lowcredit_v1', { method: 'PUT', body: JSON.stringify({ low, at: Date.now() }) });
  } catch (e) { /* ignore */ }
}

/* ───────────────────────── Product / price (admin যা সেট করেছে) ───────────────────────── */
async function findPlan(env, uid, productId, planName) {
  const pr = await db(env, 'appData/nfpb_products_v2');
  let list = []; try { list = JSON.parse(pr.data || '[]'); } catch (e) { /* ignore */ }
  const p = (Array.isArray(list) ? list : []).find((x) => x.id === productId);
  if (!p) throw new HttpError(404, 'Product পাওয়া যায়নি');
  const pl = (p.plans || []).find((z) => z.name === planName);
  if (!pl) throw new HttpError(404, 'Plan পাওয়া যায়নি');
  if (p.status !== 'available') throw new HttpError(400, 'এই product এখন available নেই');
  if (pl.stock) throw new HttpError(400, 'এই প্যাকেজ এখন Stock Out');
  const supplier = String(pl.supplier || (pl.vid ? 'nf' : '')).toLowerCase();
  if (!(supplier === 'hiddenmods' && [1,3,7,15,30].includes(Number(pl.days))) && !(supplier === 'nf' && String(pl.vid||'').trim())) throw new HttpError(400, 'এই plan-এ Auto delivery চালু নেই');
  const od = await db(env, 'orders/' + uid);
  let spent = 0; Object.values(od.data || {}).forEach((o) => { if (o && o.status === 'COMPLETED') spent += Number(o.price) || 0; });
  let off = 0; LEVELS.forEach((l) => { if (spent >= l.min) off = l.off; });
  const L = p.reseller ? off : 0;
  const d = Number(p.discount) || 0, hasD = d > 0 && d < 100;
  const leg = (p.plans || []).every((z) => z.d === undefined);
  const base = Number(pl.price);
  let price = hasD && (leg || pl.d === true) ? Math.round(base * (100 - d) / 100) : base;
  if (L) price = Math.round(price * (100 - L) / 100);
  if (!Number.isFinite(price) || price <= 0) throw new HttpError(400, 'Plan-এর দাম ঠিক নেই');
  return { p, pl, supplier, price, level: L };
}

/* ───────────────────────── Handlers ───────────────────────── */
async function depositCreate(req, env, origin) {
  const user = await authUser(req, env);
  const b = await req.json().catch(() => ({}));
  const amount = Number(b.amount);
  if (!Number.isSafeInteger(amount) || amount < 10 || amount > 50000) throw new HttpError(400, 'Amount ৳10 থেকে ৳50000 এর মধ্যে দাও');
  const ex = await db(env, 'deposits/' + user.uid);
  const recent = Object.values(ex.data || {}).filter((d) => d && d.method === 'NFPay' && d.status === 'PENDING' && Date.now() - (Number(d.createdAt) || 0) < PENDING_EXPIRE_MS);
  if (recent.length >= 5) throw new HttpError(429, 'আগের Pending payment গুলো শেষ করো, তারপর নতুন করো');
  const id = 'DEP' + Date.now().toString().slice(-8) + rid2();
  const inv = await nfpayCreate(env, origin, { id, amount, name: user.name, email: user.email });
  const rec = {
    id, uid: user.uid, method: 'NFPay', amount, trx: inv.invoice_id, invoiceId: inv.invoice_id, status: 'PENDING', reason: '', auto: true,
    username: user.name, email: user.email, date: nowStr(), createdAt: ts(),
  };
  await db(env, 'deposits/' + user.uid + '/' + id, { method: 'PUT', body: rec });
  await db(env, 'nfpayInvoices/' + inv.invoice_id, { method: 'PUT', body: { uid: user.uid, id, kind: 'deposit' } });
  return { ok: true, id, payment_url: inv.payment_url };
}

async function orderCreate(req, env, origin) {
  const user = await authUser(req, env);
  const b = await req.json().catch(() => ({}));
  const buyer = String(b.buyer || '').trim().slice(0, 60), phone = String(b.phone || '').trim();
  const method = b.method === 'NFPay' ? 'NFPay' : 'Balance';
  if (!buyer || !/^01[0-9]{9}$/.test(phone)) throw new HttpError(400, 'নাম ও সঠিক ১১ ডিজিটের মোবাইল নম্বর দাও');
  const { p, pl, supplier, price, level } = await findPlan(env, user.uid, String(b.productId || ''), String(b.plan || ''));
  const id = 'ORD' + Date.now().toString().slice(-8) + rid2();
  const path = 'orders/' + user.uid + '/' + id;
  const rec = {
    id, uid: user.uid, productId: p.id, product: p.name, plan: pl.name, price, buyer, phone,
    trx: method === 'Balance' ? 'BALANCE-PAYMENT' : '', method, status: 'PENDING', date: nowStr(), key: '', reason: '',
    balancePaid: method === 'Balance', levelDiscount: level, auto: true, createdAt: ts(),
  };
  await db(env, 'users/' + user.uid + '/identity', { method: 'PUT', body: { name: buyer, phone } });

  if (method === 'NFPay') {
    const inv = await nfpayCreate(env, origin, { id, amount: price, name: buyer, email: user.email });
    rec.trx = inv.invoice_id; rec.invoiceId = inv.invoice_id;
    await db(env, path, { method: 'PUT', body: rec });
    await db(env, 'nfpayInvoices/' + inv.invoice_id, { method: 'PUT', body: { uid: user.uid, id, kind: 'order' } });
    return { ok: true, id, status: 'PENDING', payment_url: inv.payment_url };
  }

  // ---- Balance payment ----
  await db(env, path, { method: 'PUT', body: rec });
  const cut = await txn(env, 'balances/' + user.uid, (cur) => ((Number(cur) || 0) >= price ? (Number(cur) || 0) - price : undefined));
  if (!cut.committed) {
    await db(env, path, { method: 'DELETE' });
    throw new HttpError(400, 'Balance যথেষ্ট নেই। Add Fund করো।');
  }
  const before = Number(cut.prev) || 0;
  try {
    const key = await buySupplierKey(env, pl, id);
    await db(env, path, { method: 'PATCH', body: { status: 'COMPLETED', key, completedAt: nowStr(), completedAtMs: Date.now(), autoNote: null } });
    await logBal(env, user.uid, user, 'order', -price, before, before - price, 'Order ' + id + ' · ' + p.name);
    await setLowCredit(env, false);
    return { ok: true, id, status: 'COMPLETED' };
  } catch (e) {
    // key দেওয়া যায়নি → Balance ফেরত, order PENDING থাকবে (admin manual confirm করবে)
    await txn(env, 'balances/' + user.uid, (cur) => (Number(cur) || 0) + price);
    await db(env, path, { method: 'PATCH', body: { autoNote: 'Auto delivery হয়নি (' + String(e.message).slice(0, 120) + ') — Balance কাটা হয়নি, admin manual confirm করবে।' } });
    if (e instanceof NFError && e.lowCredit) await setLowCredit(env, true);
    return { ok: true, id, status: 'PENDING', note: 'Auto delivery এখন হচ্ছে না, admin দেখে key দেবে।' };
  }
}

/** NF Pay payment সত্যি হয়েছে কিনা যাচাই করে Balance যোগ / key delivery করে (idempotent) */
async function settle(env, invoiceId) {
  const map = (await db(env, 'nfpayInvoices/' + invoiceId)).data;
  if (!map) return { state: 'UNKNOWN' };
  const { uid, id, kind } = map;
  const path = (kind === 'deposit' ? 'deposits/' : 'orders/') + uid + '/' + id;
  const rec = (await db(env, path)).data;
  if (!rec) return { state: 'UNKNOWN' };
  const res = (state, extra) => Object.assign({ state, kind, id }, extra || {});
  if (rec.status === 'COMPLETED') return res('COMPLETED');

  const v = await nfpayVerify(env, invoiceId);
  const paid = v && v.ok === true && v.status === 'completed';
  if (!paid) {
    if (rec.status === 'PENDING' && Date.now() - (Number(rec.createdAt) || 0) > PENDING_EXPIRE_MS) {
      await db(env, path, { method: 'PATCH', body: { status: 'DECLINED', reason: 'Payment সম্পন্ন হয়নি', expired: true } });
      return res('DECLINED', { note: 'Payment সম্পন্ন হয়নি' });
    }
    return res(rec.status);
  }
  const want = Number(kind === 'deposit' ? rec.amount : rec.price);
  if (String(v.order_id) !== id || Number(v.amount) !== want) {
    await db(env, path, { method: 'PATCH', body: { autoNote: 'NF Pay amount/order মেলেনি (paid ' + v.amount + ', দরকার ' + want + ') — admin যাচাই করো।' } });
    return res(rec.status, { note: 'Amount মেলেনি, admin দেখবে' });
  }
  const canClaim = (st) => st === 'PENDING' || (st === 'DECLINED' && rec.expired === true);
  const u = { name: rec.username || rec.buyer, email: rec.email || '' };

  if (kind === 'deposit') {
    const c = await txn(env, path + '/status', (st) => (canClaim(st) ? 'COMPLETED' : undefined));
    if (!c.committed) return res(c.value);
    try {
      const add = await txn(env, 'balances/' + uid, (cur) => (Number(cur) || 0) + want);
      const after = Number(add.value) || 0;
      await logBal(env, uid, u, 'deposit', want, after - want, after, 'Deposit ' + id + ' · NFPay');
    } catch (e) {
      await db(env, path + '/status', { method: 'PUT', body: 'PENDING' });
      throw e;
    }
    await db(env, path, { method: 'PATCH', body: { trx: v.trx_id || invoiceId, gateway: v.gateway || '', completedAt: nowStr(), completedAtMs: Date.now(), reason: '', autoNote: null } });
    return res('COMPLETED');
  }

  // order: key delivery (একবারই, lock দিয়ে)
  if (!canClaim(rec.status) || (Number(rec.autoFail) || 0) >= 3) return res(rec.status);
  const lock = await txn(env, path + '/autoLock', (cur) => (cur ? undefined : Date.now()));
  if (!lock.committed) return res(rec.status);
  const trx = v.trx_id || invoiceId;
  try {
    const pr = await db(env, 'appData/nfpb_products_v2');
    let list = []; try { list = JSON.parse(pr.data || '[]'); } catch (e) { /* ignore */ }
    const p = list.find((x) => x.id === rec.productId);
    const pl = p && (p.plans || []).find((z) => z.name === rec.plan);
    if (!pl) throw new NFError('Plan আর পাওয়া যায়নি', false);
    const key = await buySupplierKey(env, pl, id);
    await db(env, path, { method: 'PATCH', body: { status: 'COMPLETED', key, trx, gateway: v.gateway || '', completedAt: nowStr(), completedAtMs: Date.now(), reason: '', expired: null, autoNote: null, autoLock: null } });
    await setLowCredit(env, false);
    return res('COMPLETED');
  } catch (e) {
    await db(env, path, { method: 'PATCH', body: {
      status: 'PENDING', reason: '', expired: null, trx, autoLock: null, autoFail: e instanceof NFError && e.ambiguous ? 3 : (Number(rec.autoFail) || 0) + 1,
      autoNote: 'Payment হয়েছে (' + trx + ') কিন্তু NF key দিতে পারেনি: ' + String(e.message).slice(0, 120) + ' — admin manual confirm করো।',
    } });
    if (e instanceof NFError && e.lowCredit) await setLowCredit(env, true);
    return res('PENDING', { note: 'Payment হয়েছে, key admin পাঠাবে' });
  }
}

/* "12/17/2026, 3:45:12 PM" (Asia/Dhaka, UTC+6) -> epoch ms. পুরনো order-এর জন্য fallback */
function parseDhaka(s) {
  const m = String(s || '').match(/^(\d{1,2})\/(\d{1,2})\/(\d{4}),?\s+(\d{1,2}):(\d{2}):?(\d{2})?\s*(AM|PM)?/i);
  if (!m) { const t = Date.parse(s); return isNaN(t) ? 0 : t; }
  let h = +m[4]; const ap = (m[7] || '').toUpperCase();
  if (ap === 'PM' && h < 12) h += 12; if (ap === 'AM' && h === 12) h = 0;
  return Date.UTC(+m[3], +m[1] - 1, +m[2], h, +m[5], +(m[6] || 0)) - 6 * 3600 * 1000;
}
const maskName = (s) => { s = String(s || '').trim(); if (!s) return 'User'; return s.slice(0, Math.min(3, Math.max(1, s.length - 1))) + '***'; };
let _ovCache = { at: 0, data: null };

/* Public — login লাগে না। পুরো orders ট্রি পড়ে তাই ৬০ সেকেন্ড cache */
async function publicOverview(req, env) {
  if (_ovCache.data && Date.now() - _ovCache.at < 60000) return _ovCache.data;
  const [ordersSnap, usersSnap] = await Promise.all([db(env,'orders'), db(env,'users')]);
  const all = ordersSnap.data || {}, users = usersSnap.data || {};
  const recent = [], spend = {}, count = {};
  Object.keys(all).forEach(uid => Object.values(all[uid] || {}).forEach(o => {
    if (!o || o.status !== 'COMPLETED') return;
    const price = Number(o.price) || 0;
    spend[uid] = (spend[uid] || 0) + price; count[uid] = (count[uid] || 0) + 1;
    const at = Number(o.completedAtMs) || parseDhaka(o.completedAt || o.date);
    recent.push({ product: o.product || 'Panel', plan: o.plan || '', price, at,
      buyer: maskName((users[o.uid || uid] && users[o.uid || uid].profile && users[o.uid || uid].profile.username) || o.buyer) });
  }));
  recent.sort((a, b) => b.at - a.at);
  const leaderboard = Object.keys(spend).map(uid => ({
    name: maskName(users[uid] && users[uid].profile && users[uid].profile.username),
    spent: spend[uid], orders: count[uid] || 0,
  })).sort((a, b) => b.spent - a.spent).slice(0, 5);
  const data = { ok: true, recent: recent.slice(0, 8), leaderboard, now: Date.now() };
  _ovCache = { at: Date.now(), data };
  return data;
}

async function paymentCheck(req, env) {
  const user = await authUser(req, env);
  const b = await req.json().catch(() => ({}));
  const id = String(b.id || '');
  const kind = /^DEP/.test(id) ? 'deposit' : /^ORD/.test(id) ? 'order' : '';
  if (!kind) throw new HttpError(400, 'ID ঠিক নেই');
  const rec = (await db(env, (kind === 'deposit' ? 'deposits/' : 'orders/') + user.uid + '/' + id)).data;
  if (!rec) throw new HttpError(404, 'পাওয়া যায়নি');
  if (!rec.invoiceId) return { ok: true, kind, id, status: rec.status };
  const r = await settle(env, rec.invoiceId);
  return { ok: true, kind, id, status: r.state === 'UNKNOWN' ? rec.status : r.state, note: r.note || '' };
}

async function webhook(req, env) {
  const raw = await req.text();
  const sig = req.headers.get('X-NF-Signature') || '';
  const want = await hmacB64url(env.NFPAY_SECRET_KEY || '', raw);
  if (!env.NFPAY_SECRET_KEY || !safeEq(sig, want)) return { status: 401, body: { ok: false, error: 'bad signature' } };
  let j; try { j = JSON.parse(raw); } catch (e) { return { status: 400, body: { ok: false, error: 'bad json' } }; }
  if (!j.invoice_id) return { status: 400, body: { ok: false, error: 'no invoice' } };
  // webhook-এর data-র উপর ভরসা না করে NF Pay verify API থেকে আবার যাচাই হয়
  const r = await settle(env, String(j.invoice_id));
  return { status: 200, body: { ok: true, state: r.state } };
}

/* ───────────────────────── Router ───────────────────────── */
export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const origin = allowedOrigin(req, env);
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: corsHeaders(origin) });
    try {
      if (url.pathname === '/api/health') return jres({ ok: true, suppliers: ['NF RESELLER','HIDDENMODS'], site_origin: env.SITE_ORIGIN || DEFAULT_SITE, set: { FIREBASE_SA_JSON: !!env.FIREBASE_SA_JSON, NFPAY_CLIENT_ID: !!env.NFPAY_CLIENT_ID, NFPAY_SECRET_KEY: !!env.NFPAY_SECRET_KEY, NFPAY_BRAND_KEY: !!env.NFPAY_BRAND_KEY, NF_API_KEY: !!env.NF_API_KEY, HIDDENMODS_API_KEY: !!env.HIDDENMODS_API_KEY } }, 200, origin);
      if (req.method !== 'POST') throw new HttpError(404, 'Not found');
      if (url.pathname === '/api/nfpay/webhook') {
        const w = await webhook(req, env);
        return jres(w.body, w.status, '');
      }
      // বাকি সব endpoint শুধু আমাদের site থেকে
      if (!origin) throw new HttpError(403, 'Origin allowed না');
      if (url.pathname === '/api/deposit/create') return jres(await depositCreate(req, env, url.origin), 200, origin);
      if (url.pathname === '/api/order/create') return jres(await orderCreate(req, env, url.origin), 200, origin);
      if (url.pathname === '/api/admin/nf-products') return jres(await nfProducts(req, env), 200, origin);
      if (url.pathname === '/api/payment/check') return jres(await paymentCheck(req, env), 200, origin);
      if (url.pathname === '/api/public/overview') return jres(await publicOverview(req, env), 200, origin);
      throw new HttpError(404, 'Not found');
    } catch (e) {
      const s = e instanceof HttpError ? e.status : 500;
      if (s === 500) console.log('ERR', e && e.stack || e);
      return jres({ ok: false, error: s === 500 ? 'Server error, আবার চেষ্টা করো' : e.message }, s, origin);
    }
  },
};
