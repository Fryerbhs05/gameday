// api/widget/rooting.js
// Live rooting interests for the OWNER's home-screen widget (added 2026-12-17).
//
//   GET https://www.conflictedapp.com/api/widget/rooting
//
// Keyless on purpose: a Claude home-screen widget can't send cookies or hold a
// secret. So this endpoint only ever reads the owner's account (OWNER_EMAILS, first
// address) and returns as little as the widget needs. It has no user_id or league
// names. It returns only player names, positions, NFL teams and HOW MANY of the
// owner's leagues each player helps or hurts in.
//
// Source: the owner's live-week snapshot in push_rosters (posted by the app for TD
// alerts: one entry per rostered starter with `mine` / `opp` league lists), joined
// with ESPN's public NFL scoreboard. No platform (Sleeper / ESPN / Yahoo) reads, so
// it costs nothing against the Yahoo quota.
//
// Response:
// { as_of, season, week, roster_at, stale_roster,
//   live: [{ id, at, detail, url, poss, away:{abbr,score,root}, home:{...},
//            cheer:[P], boo:[P], torn:[P] }],      ← live games, biggest stake first
//   upcoming: [same, without poss],                 ← up to 10 games not started yet,
//                                                     soonest first, then biggest stake
//   next: { at, away, home } | null }               ← the first of upcoming (kept for
//                                                     older widget versions)
// P = { name, pos, team, n }   n = leagues it counts in (torn: n = helps, m = hurts)
// root = net leagues on that team (players helping minus hurting): >0 root for them.
//
// Cached in memory for 45 s per warm instance; 60 reads/min per IP.

const A = require('../_lib/accounts');
const O = require('../_lib/observe');

const SCOREBOARD = 'https://site.api.espn.com/apis/site/v2/sports/football/nfl/scoreboard';
const OWNER_EMAIL = String(process.env.OWNER_EMAILS || 'fryerm@net.elmhurst.edu').split(',')[0].trim().toLowerCase();
const CACHE_MS = 45e3;
const MAX_UPCOMING = 10;
const TEAM_ALIAS = { WSH: 'WAS', JAC: 'JAX', LA: 'LAR', OAK: 'LV', SD: 'LAC', STL: 'LAR' };
const norm = (t) => { const T = String(t || '').toUpperCase(); return TEAM_ALIAS[T] || T; };

let cache = null; // { at, body }

function shortName(name, pos) {
  const P = String(pos || '').toUpperCase();
  if (P === 'DEF' || P === 'DST' || P === 'D/ST') return String(name || '').replace(/\s*(D\/ST|DST|Defense)$/i, '') + ' D/ST';
  return String(name || '').slice(0, 40);
}

async function scoreboard() {
  const r = await fetch(`${SCOREBOARD}?_cb=${Date.now()}`, { headers: { Accept: 'application/json' } });
  if (!r.ok) throw new Error(`scoreboard ${r.status}`);
  return r.json();
}

async function ownerRoster() {
  const u = await A.findUser(OWNER_EMAIL);
  if (!u) return null;
  const rows = await A.sbFetch(`push_rosters?user_id=eq.${u.id}&select=season,week,players,updated_at`);
  return rows && rows[0] ? rows[0] : null;
}

function side(c) {
  return { abbr: norm(c.team && c.team.abbreviation), score: +(c.score || 0), id: String(c.team && c.team.id || '') };
}

async function build() {
  const [sb, roster] = await Promise.all([scoreboard(), ownerRoster()]);
  const season = String((sb.season && sb.season.year) || '');
  const week = +((sb.week && sb.week.number) || 0);
  const sameWeek = roster && String(roster.season) === season && +roster.week === week;

  // Team → players I care about, this week only.
  const byTeam = {};
  if (sameWeek) {
    for (const p of roster.players || []) {
      const mine = (p.mine || []).length, opp = (p.opp || []).length;
      if (!mine && !opp) continue;
      const t = norm(p.team);
      (byTeam[t] = byTeam[t] || []).push({ name: shortName(p.name, p.pos), pos: String(p.pos || '').toUpperCase(), team: t, mine, opp });
    }
  }

  const live = [], upcoming = [];
  for (const ev of sb.events || []) {
    const comp = ev.competitions && ev.competitions[0];
    if (!comp) continue;
    const st = (comp.status && comp.status.type) || {};
    if (st.state !== 'in' && st.state !== 'pre') continue;
    const cs = comp.competitors || [];
    const away = side(cs.find((c) => c.homeAway === 'away') || {});
    const home = side(cs.find((c) => c.homeAway === 'home') || {});
    const players = [...(byTeam[away.abbr] || []), ...(byTeam[home.abbr] || [])];
    const cheer = [], boo = [], torn = [];
    const net = { [away.abbr]: 0, [home.abbr]: 0 };
    for (const p of players) {
      net[p.team] += p.mine - p.opp;
      if (p.mine && p.opp) torn.push({ name: p.name, pos: p.pos, team: p.team, n: p.mine, m: p.opp });
      else if (p.mine) cheer.push({ name: p.name, pos: p.pos, team: p.team, n: p.mine });
      else boo.push({ name: p.name, pos: p.pos, team: p.team, n: p.opp });
    }
    const byN = (a, b) => b.n - a.n || a.name.localeCompare(b.name);
    cheer.sort(byN); boo.sort(byN); torn.sort(byN);
    const sit = comp.situation || {};
    const poss = sit.possession === away.id ? away.abbr : sit.possession === home.id ? home.abbr : null;
    const link = (ev.links || []).find((l) => (l.rel || []).includes('summary'));
    const at = Date.parse(ev.date);
    (st.state === 'in' ? live : upcoming).push({
      id: String(ev.id),
      at: Number.isFinite(at) ? new Date(at).toISOString() : null,
      detail: String(st.shortDetail || st.detail || '').slice(0, 24),
      url: (link && link.href) || `https://www.espn.com/nfl/game/_/gameId/${ev.id}`,
      poss,
      away: { abbr: away.abbr, score: away.score, root: net[away.abbr] },
      home: { abbr: home.abbr, score: home.score, root: net[home.abbr] },
      cheer, boo, torn,
      stake: players.reduce((s, p) => s + p.mine + p.opp, 0)
    });
  }
  live.sort((a, b) => b.stake - a.stake);
  // Upcoming: soonest kickoff first; games that start together go biggest stake first.
  upcoming.sort((a, b) => Date.parse(a.at || 0) - Date.parse(b.at || 0) || b.stake - a.stake);
  const soon = upcoming.slice(0, MAX_UPCOMING);
  live.forEach((g) => { delete g.stake; });
  soon.forEach((g) => { delete g.stake; delete g.poss; });
  const first = soon[0];

  return {
    as_of: new Date().toISOString(),
    season, week,
    roster_at: roster ? roster.updated_at : null,
    stale_roster: !sameWeek,
    live,
    upcoming: soon,
    next: first ? { at: first.at, away: first.away.abbr, home: first.home.abbr } : null
  };
}

module.exports = async (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Cache-Control', 'no-store');
  if (req.method === 'OPTIONS') { res.status(204).end(); return; }
  if (req.method !== 'GET') { res.status(405).json({ error: 'GET only' }); return; }
  if (!A.accountsConfigured()) { res.status(503).json({ error: 'not configured' }); return; }
  if (!(await A.rateLimitOk(`rooting:${A.clientIp(req)}`, 60, 60))) { res.status(429).json({ error: 'slow down' }); return; }
  try {
    if (!cache || Date.now() - cache.at > CACHE_MS) cache = { at: Date.now(), body: await build() };
    res.status(200).json(cache.body);
  } catch (e) {
    O.reportError(e, { where: 'api/widget/rooting' });
    res.status(500).json({ error: 'unavailable' });
  }
};
