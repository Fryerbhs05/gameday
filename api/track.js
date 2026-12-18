// api/track.js
// Analytics ingestion. (Written under the old Hobby 12-function cap; the
// project is on Pro now, so that cap no longer applies.) One endpoint, batched
// events, zero npm dependencies, matching the api/* house style.
//
//   POST /api/track
//   body: { anon_id, events: [{ name, props }] }   (or a single { name, props })
//
// Design rules (all deliberate):
//   • INERT without env vars — if Supabase isn't configured, respond 204 and
//     do nothing. Uploading this file cannot change live behavior until the
//     existing SUPABASE_* env vars are present (they already are in prod).
//   • NEVER an error the client sees — analytics must never break or slow the
//     app. Every failure path still returns 204. Failures go to Sentry via
//     observe.js so we know, but the user never does.
//   • sendBeacon-friendly — navigator.sendBeacon posts text/plain; we parse
//     the raw body regardless of Content-Type.
//   • Validated + capped — event names must match ^[a-z][a-z0-9_]{0,49}$,
//     max 20 events per call, props capped at 2 KB per event, anon_id at 64
//     chars. Junk is dropped silently, not rejected.
//   • Rate-limited per IP (120 calls/min) through the existing Postgres-backed
//     limiter; over-limit calls are dropped (204), never blocked with an error.
//   • Signed-in calls also touch users.last_seen_at — the cheap retention
//     signal ("active in last N days") without scanning events.
//   • ip_hash (added 2026-10-12): every row carries a keyed hash of the
//     caller's network so the owner's private-window test sessions can be
//     filtered out of anonymous counts (match against the owner's signed-in
//     rows from the same network). The raw IP is NEVER stored. IPv6 is cut to
//     its /64 prefix first, because phones rotate the lower 64 bits for
//     privacy and the /64 is what identifies one home/LAN. Key = IP_HASH_SALT,
//     falling back to SESSION_SECRET; with neither set the column stays null.
//   • geo_country / geo_region (added 2026-11-15): STATE-LEVEL ONLY. Read
//     from Vercel's x-vercel-ip-country (ISO alpha-2, e.g. "US") and
//     x-vercel-ip-country-region (ISO 3166-2 subdivision, e.g. "IL"). Strictly
//     validated; anything malformed or missing becomes null. NO other
//     x-vercel-ip-* header (city, latitude, longitude, postal code) is ever
//     read or stored. Derived from the IP at the edge, so it's approximate
//     (VPNs/carriers can land in the wrong state) — fine for aggregates only.
//   • Presence heartbeat (added 2026-12-17, db/migration-add-presence.sql):
//     the app POSTs { anon_id, hb:'on'|'off', demo, pwa } every 60s while the
//     tab is visible and once on hide/close. That upserts ONE presence row per
//     device (never an events row, so the events table doesn't grow 1/min).
//     GET /api/track?online=1&key=PRESENCE_READ_KEY returns the live count for
//     the home-screen widget. Same function — no new serverless function.

const crypto = require('crypto');
const A = require('./_lib/accounts');
const O = require('./_lib/observe');

// Network key for one caller: full IPv4, or the /64 prefix of an IPv6 address.
function networkKey(ip) {
  if (!ip || ip === 'unknown') return null;
  let s = String(ip).trim().toLowerCase();
  if (s.startsWith('::ffff:') && s.indexOf('.') > 0) s = s.slice(7);   // IPv4-mapped IPv6
  if (s.indexOf(':') === -1) return /^\d{1,3}(\.\d{1,3}){3}$/.test(s) ? s : null;
  s = s.split('%')[0];                                                // drop zone id
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':') : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const fill = halves.length === 2 ? Math.max(0, 8 - head.length - tail.length) : 0;
  const groups = head.concat(new Array(fill).fill('0'), tail);
  if (groups.length < 4) return null;
  return groups.slice(0, 4).map((g) => (parseInt(g || '0', 16) || 0).toString(16)).join(':') + '::/64';
}

// Keyed so a leaked events table can't be reversed by hashing all 4B IPv4s.
function ipHash(req) {
  try {
    const key = process.env.IP_HASH_SALT || process.env.SESSION_SECRET;
    const net = networkKey(A.clientIp(req));
    if (!key || !net) return null;
    return crypto.createHmac('sha256', key).update('cf-ip:' + net).digest('hex').slice(0, 16);
  } catch (e) { return null; }
}

// State-level geo from Vercel's edge headers. Only these two headers, ever.
const GEO_COUNTRY_RE = /^[A-Z]{2}$/;
const GEO_REGION_RE = /^[A-Z0-9]{1,3}$/;
function geoFromHeaders(req) {
  try {
    const h = (req && req.headers) || {};
    const one = (v) => (Array.isArray(v) ? v[0] : v);
    const c = String(one(h['x-vercel-ip-country']) || '').trim().toUpperCase();
    const r = String(one(h['x-vercel-ip-country-region']) || '').trim().toUpperCase();
    const country = GEO_COUNTRY_RE.test(c) ? c : null;
    const region = country && GEO_REGION_RE.test(r) ? r : null; // region is meaningless without a country
    return { country, region };
  } catch (e) { return { country: null, region: null }; }
}

/* ── Presence (live "online now" count) ─────────────────────────── */
const ONLINE_WINDOW_SEC = 150;          // 2.5 missed-beat grace on a 60s beat
const OWNER_NET_WINDOW_MS = 12 * 3600e3; // owner's network, for private-window tests
const PRUNE_AFTER_DAYS = 30;
const OWNER_EMAILS = String(process.env.OWNER_EMAILS || 'fryerm@net.elmhurst.edu')
  .split(',').map((e) => e.trim().toLowerCase()).filter(Boolean);

async function recordPresence(body, acct, ipH) {
  const deviceId = typeof body.anon_id === 'string' ? body.anon_id.slice(0, 64) : '';
  if (!deviceId) return;
  const now = new Date().toISOString();
  const off = body.hb === 'off';
  const row = {
    device_id: deviceId,
    user_id: acct ? acct.uid : null,
    ip_hash: ipH,
    is_owner: !!(acct && acct.email && OWNER_EMAILS.includes(String(acct.email).toLowerCase())),
    demo: !!body.demo,
    pwa: !!body.pwa,
    left_at: off ? now : null
  };
  if (!off) row.last_seen = now;   // an 'off' beat never makes a device look fresher
  await A.sbFetch('presence?on_conflict=device_id', {
    method: 'POST',
    headers: { Prefer: 'resolution=merge-duplicates,return=minimal' },
    body: JSON.stringify(row)
  });
  // Opportunistic prune (~1 in 200 beats) — keeps the table at "devices seen
  // this month" without a cron.
  if (Math.random() < 0.005) {
    const cutoff = new Date(Date.now() - PRUNE_AFTER_DAYS * 86400e3).toISOString();
    await A.sbFetch(`presence?last_seen=lt.${encodeURIComponent(cutoff)}`, {
      method: 'DELETE', headers: { Prefer: 'return=minimal' }
    }).catch(() => {});
  }
}

// Live count. Excludes the owner's own devices AND signed-out devices on the
// owner's network (his private-window test sessions). One person on two
// devices counts once (signed-in rows dedupe by user_id).
async function onlineCount() {
  const now = Date.now();
  const fresh = new Date(now - ONLINE_WINDOW_SEC * 1000).toISOString();
  const ownerSince = new Date(now - OWNER_NET_WINDOW_MS).toISOString();
  const [rows, owners] = await Promise.all([
    A.sbFetch(`presence?select=device_id,user_id,ip_hash,is_owner,demo&last_seen=gt.${encodeURIComponent(fresh)}&left_at=is.null&limit=5000`),
    A.sbFetch(`presence?select=ip_hash&is_owner=eq.true&last_seen=gt.${encodeURIComponent(ownerSince)}&ip_hash=not.is.null`)
  ]);
  const ownerNets = new Set((owners || []).map((r) => r.ip_hash));
  const people = new Set();
  let signedIn = 0, guests = 0, demo = 0, ownerOnline = false;
  for (const r of rows || []) {
    if (r.is_owner) { ownerOnline = true; continue; }
    if (!r.user_id && r.ip_hash && ownerNets.has(r.ip_hash)) continue;
    const k = r.user_id ? 'u:' + r.user_id : 'd:' + r.device_id;
    if (people.has(k)) continue;
    people.add(k);
    if (r.user_id) signedIn++; else guests++;
    if (r.demo) demo++;
  }
  return { online: people.size, signed_in: signedIn, guests, demo,
           owner_online: ownerOnline, window_sec: ONLINE_WINDOW_SEC,
           as_of: new Date(now).toISOString() };
}

function keyOk(req, acct) {
  if (acct && acct.email && OWNER_EMAILS.includes(String(acct.email).toLowerCase())) return true;
  const want = String(process.env.PRESENCE_READ_KEY || '').trim();
  if (!want) return false;   // fail closed until the env var is set
  const got = String((req.query && req.query.key) || req.headers['x-presence-key'] || '');
  const a = Buffer.from(got), b = Buffer.from(want);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

async function handleOnlineGet(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');   // widget may run on another origin; the key gates it
  if (!A.accountsConfigured()) { res.status(503).json({ error: 'not configured' }); return; }
  const acct = A.readAccount(req);
  if (!keyOk(req, acct)) { res.status(403).json({ error: 'forbidden' }); return; }
  if (!(await A.rateLimitOk(`online:${A.clientIp(req)}`, 60, 60))) { res.status(429).json({ error: 'slow down' }); return; }
  try {
    res.status(200).json(await onlineCount());
  } catch (e) {
    O.reportError(e, { where: 'api/track:online' });
    res.status(500).json({ error: 'unavailable' });
  }
}

const NAME_RE = /^[a-z][a-z0-9_]{0,49}$/;
const MAX_EVENTS = 20;
const MAX_PROPS_BYTES = 2048;

// Same tolerant body reader as api/account/me.js, but Content-Type-agnostic
// because sendBeacon sends text/plain.
async function readJsonBody(req) {
  if (req.body && typeof req.body === 'object') return req.body;
  if (typeof req.body === 'string') {
    try { return JSON.parse(req.body); } catch (e) { return {}; }
  }
  return await new Promise((resolve) => {
    let data = '';
    req.on('data', (c) => { data += c; if (data.length > 65536) req.destroy(); });
    req.on('end', () => { try { resolve(data ? JSON.parse(data) : {}); } catch (e) { resolve({}); } });
    req.on('error', () => resolve({}));
  });
}

module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method === 'OPTIONS') {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Headers', 'x-presence-key');
    res.status(204).end(); return;
  }
  if (req.method === 'GET' && req.query && req.query.online) { await handleOnlineGet(req, res); return; }
  if (req.method !== 'POST') { res.status(405).json({ error: 'POST only' }); return; }
  if (!A.accountsConfigured()) { res.status(204).end(); return; }

  try {
    // Over-limit → drop silently. An abusive client learns nothing; a burst of
    // legit traffic loses a few events, which is acceptable for analytics.
    const allowed = await A.rateLimitOk(`track:${A.clientIp(req)}`, 120, 60);
    if (!allowed) { res.status(204).end(); return; }

    const body = await readJsonBody(req);
    const anonId = typeof body.anon_id === 'string' ? body.anon_id.slice(0, 64) : null;
    let list = Array.isArray(body.events) ? body.events : (body && body.name ? [body] : []);
    list = list.slice(0, MAX_EVENTS);

    const acct = A.readAccount(req); // { uid, email } or null — never throws
    const ipH = ipHash(req);
    const geo = geoFromHeaders(req);

    if (body.hb === 'on' || body.hb === 'off') {
      try { await recordPresence(body, acct, ipH); }
      catch (e) { O.reportError(e, { where: 'api/track:presence' }); }
    }

    const rows = [];
    for (const ev of list) {
      if (!ev || typeof ev.name !== 'string' || !NAME_RE.test(ev.name)) continue;
      let props = null;
      if (ev.props && typeof ev.props === 'object' && !Array.isArray(ev.props)) {
        try {
          const s = JSON.stringify(ev.props);
          if (s.length <= MAX_PROPS_BYTES) props = JSON.parse(s);
        } catch (e) { /* unserializable props → drop props, keep event */ }
      }
      rows.push({ user_id: acct ? acct.uid : null, anon_id: anonId, name: ev.name, props, ip_hash: ipH,
                  geo_country: geo.country, geo_region: geo.region });
    }

    if (rows.length) {
      await A.sbFetch('events', {
        method: 'POST',
        headers: { Prefer: 'return=minimal' },
        body: JSON.stringify(rows)
      });
    }

    // Retention touch. Awaited (not fire-and-forget) because the serverless
    // runtime may freeze the instance the moment we respond.
    if (acct && rows.length) {
      try {
        await A.sbFetch(`users?id=eq.${encodeURIComponent(acct.uid)}`, {
          method: 'PATCH',
          headers: { Prefer: 'return=minimal' },
          body: JSON.stringify({ last_seen_at: new Date().toISOString() })
        });
      } catch (e) {
        O.reportError(e, { where: 'api/track:last_seen' });
      }
    }

    res.status(204).end();
  } catch (e) {
    try { O.reportError(e, { where: 'api/track' }); } catch (_) { /* noop */ }
    res.status(204).end(); // analytics failures are invisible by design
  }
};

module.exports._geoFromHeaders = geoFromHeaders; // exposed for tests only
