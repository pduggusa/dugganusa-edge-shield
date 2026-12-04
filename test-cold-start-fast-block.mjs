/**
 * Cold isolates wait for the IOC list, and a canary hit blocks its source at once (2.39.0).
 *
 * Loads the WHOLE worker (a fresh module instance = a fresh isolate) and drives its fetch handler
 * with a mocked fetch() and a mocked Cache API shared between instances (= one data center).
 *
 * Cold start:
 *   - the first request in a cold isolate is checked against the list, not an empty set;
 *   - concurrent cold requests share ONE feed pull;
 *   - a hung feed fails open after the bounded wait, and later requests do not wait again;
 *   - a failed feed ends the wait at once;
 *   - a second isolate in the same data center reads the cached copy (no origin pull).
 * Canary fast block:
 *   - a canary hit blocks the next request from that address in the same isolate;
 *   - a fresh isolate in the same data center sees it (Cache API), another data center via KV when bound;
 *   - never: a protected address (PROTECTED_IPS, v4 and the v6 /64; the origin's 'protected' verdict),
 *     a verified crawler or Cloudflare-verified bot, an induced-looking hit, or when the origin did not answer;
 *   - observe mode lets it through tagged; CANARY_FAST_BLOCK="false" turns it off.
 *
 *   node test-cold-start-fast-block.mjs
 */
import { readFileSync } from 'node:fs';

const src = readFileSync(new URL('./src/worker.js', import.meta.url), 'utf8');
const realLog = console.log;
console.log = () => {};
let pass = 0, fail = 0;
const check = (name, got, want) => {
  const g = JSON.stringify(got), w = JSON.stringify(want);
  const ok = g === w;
  ok ? pass++ : fail++;
  realLog(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok ? '' : `  (got ${g}, want ${w})`}`);
};

// The shipped constants, read from source.
check('shipped cold wait is 1500 ms', Number(/const COLD_WAIT_MS = (\d+)/.exec(src)[1]), 1500);
check('shipped fast-block TTL is 24h', /const CANARY_BLOCK_TTL_S = 24 \* 3600;/.test(src), true);

const LISTED = '203.0.113.9';
const IPS_CSV = `ip,confidence\n${LISTED},95\n`;
let feed = { delay: 0, status: 200, hang: false };
let honeypotReply = { status: 200, body: { success: true, indexed: 'x' } };
const calls = { ips: 0, honeypot: 0, origin: 0 };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

globalThis.fetch = async (input, init) => {
  const req = input instanceof Request ? input : new Request(input, init);
  const u = new URL(req.url);
  if (u.pathname.endsWith('/stix-feed/ips.csv')) {
    calls.ips++;
    if (feed.hang) return new Promise(() => {});
    if (feed.delay) await sleep(feed.delay);
    return new Response(feed.status === 200 ? IPS_CSV : 'err', { status: feed.status });
  }
  if (u.pathname.endsWith('/stix-feed/domains.csv')) return new Response('domain,confidence\n');
  if (u.pathname.endsWith('/threat-intel/honeypot')) {
    calls.honeypot++;
    return new Response(JSON.stringify(honeypotReply.body), { status: honeypotReply.status, headers: { 'content-type': 'application/json' } });
  }
  if (u.pathname.startsWith('/api/v1/feed/')) return new Response('{}');
  calls.origin++;
  return new Response('origin ok', { status: 200, headers: { 'content-type': 'text/plain' } });
};

// One Map per "data center".
const mkCache = () => {
  const store = new Map();
  return { store, default: {
    match: async (k) => { const v = store.get(typeof k === 'string' ? k : k.url); return v ? v.clone() : undefined; },
    put: async (k, v) => { store.set(typeof k === 'string' ? k : k.url, v.clone()); },
  } };
};
let dc = mkCache();
globalThis.caches = dc;

let n = 0;
const freshIsolate = async () => (await import('data:text/javascript,' + encodeURIComponent(`${src}\n// isolate ${n++}`))).default;

const pending = [];
const ctx = { waitUntil: (p) => pending.push(p) };
const settle = async () => { while (pending.length) await Promise.allSettled(pending.splice(0)); };

const send = (worker, env, { ip = '192.0.2.10', path = '/api/v1/search/stats', ua = 'curl/8.5.0', headers = {}, cf = {} } = {}) => {
  const req = new Request(`https://analytics.dugganusa.com${path}`, { headers: { 'user-agent': ua, 'cf-connecting-ip': ip, ...headers } });
  Object.defineProperty(req, 'cf', { value: cf });
  return worker.fetch(req, env, ctx);
};
const env = { DUGGANUSA_API_KEY: 'test-key-not-real' };
const reset = () => { feed = { delay: 0, status: 200, hang: false }; honeypotReply = { status: 200, body: { success: true, indexed: 'x' } };
  calls.ips = 0; calls.honeypot = 0; calls.origin = 0; dc = mkCache(); globalThis.caches = dc; };

// ---------------------------------------------------------------- cold start
realLog('cold start');
reset();
{
  const w = await freshIsolate();
  feed.delay = 60;
  const r = await send(w, env, { ip: LISTED });
  check('first request in a cold isolate is checked against the list (403, was a pass-through)', [r.status, r.headers.get('x-blocked-reason')], [403, 'ioc-match']);
  await settle();
}
reset();
{
  const w = await freshIsolate();
  feed.delay = 60;
  const rs = await Promise.all(Array.from({ length: 12 }, (_, i) => send(w, env, { ip: i % 2 ? LISTED : `192.0.2.${20 + i}` })));
  await settle();
  check('12 concurrent cold requests make ONE ips.csv pull', calls.ips, 1);
  check('every listed one is blocked, every clean one passes', rs.map((r) => r.status), rs.map((_, i) => (i % 2 ? 403 : 200)));
}
reset();
{
  const w = await freshIsolate();
  feed.hang = true;
  let t0 = Date.now();
  const r1 = await send(w, env, { ip: LISTED });
  const waited = Date.now() - t0;
  check('hung feed: fails open (request passes)', r1.status, 200);
  check('hung feed: bounded wait (~1.5s, < 2.5s)', waited >= 1400 && waited < 2500, true);
  t0 = Date.now();
  const r2 = await send(w, env, { ip: '192.0.2.77' });
  check('after the deadline, requests do not wait again', [r2.status, Date.now() - t0 < 300], [200, true]);
  check('the hung pull was not duplicated', calls.ips, 1);
  pending.length = 0; // the hung promise never settles; drop it
}
reset();
{
  const w = await freshIsolate();
  feed.status = 500;
  const t0 = Date.now();
  const r = await send(w, env, { ip: LISTED });
  check('failed feed: ends the wait at once and fails open', [r.status, Date.now() - t0 < 300], [200, true]);
  await settle();
}
reset();
{
  const a = await freshIsolate();
  await send(a, env, { ip: '192.0.2.10' }); await settle();
  const pullsAfterA = calls.ips;
  const b = await freshIsolate();
  const r = await send(b, env, { ip: LISTED }); await settle();
  check('second isolate in the same data center: cached copy, no new origin pull, still blocks', [pullsAfterA, calls.ips, r.status], [1, 1, 403]);
}

// ---------------------------------------------------------------- canary fast block
realLog('canary fast block');
const ATT = '198.51.100.7';
reset();
{
  const w = await freshIsolate();
  const decoy = await send(w, env, { ip: ATT, path: '/.env' });
  check('canary hit still gets the decoy (200)', decoy.status, 200);
  await settle();
  check('the hit was reported to the origin', calls.honeypot, 1);
  const next = await send(w, env, { ip: ATT });
  check('next request from that address in the same isolate: 403 canary-trap', [next.status, next.headers.get('x-blocked-reason')], [403, 'canary-trap']);
  const other = await send(w, env, { ip: '198.51.100.8' });
  check('a different address is not affected', other.status, 200);
  const spelled = await send(w, env, { ip: `::ffff:${ATT}` });
  check('the IPv4-mapped spelling of the same address is blocked too', spelled.status, 403);
  const again = await send(w, env, { ip: ATT, path: '/.env' });
  check('a canary path still answers the decoy (deception outranks the block)', again.status, 200);
  await settle();

  const fresh = await freshIsolate();
  const r = await send(fresh, env, { ip: ATT });
  check('a fresh isolate in the same data center sees the block (Cache API)', [r.status, r.headers.get('x-blocked-reason')], [403, 'canary-trap']);
  const v = await send(fresh, env, { ip: ATT, ua: 'Mozilla/5.0 (compatible; Googlebot/2.1)', cf: { botManagement: { verifiedBot: true } } });
  check('a verified crawler on that same address is never blocked by it', v.status, 200);
  const b = await send(fresh, env, { ip: ATT, cf: { verifiedBotCategory: 'Monitoring & Analytics' } });
  check('a Cloudflare-verified bot (any category) on that address is never blocked by it', b.status, 200);
  const p = await send(fresh, { ...env, PROTECTED_IPS: `${ATT}` }, { ip: ATT });
  check('adding the address to PROTECTED_IPS lifts an existing block (read-side re-check)', p.status, 200);
  const off = await send(await freshIsolate(), { ...env, CANARY_FAST_BLOCK: 'false' }, { ip: ATT });
  check('CANARY_FAST_BLOCK="false" turns the read side off', off.status, 200);
  const obs = await send(await freshIsolate(), { ...env, SHIELD_MODE: 'observe' }, { ip: ATT });
  check('observe mode: passes, tagged canary-block', [obs.status, obs.headers.get('x-dugganusa-observed')], [200, 'canary-block']);
}

const noBlockAfterHit = async (name, opts, envX = env) => {
  const w = await freshIsolate();
  await send(w, envX, { path: '/.env', ...opts });
  await settle();
  const r = await send(w, envX, { ip: opts.ip, ...(opts.next || {}) });
  const fresh = await send(await freshIsolate(), envX, { ip: opts.ip });
  check(name, [r.status, fresh.status, [...dc.store.keys()].some((k) => k.includes('canary-block'))], [200, 200, false]);
};

reset(); honeypotReply = { status: 200, body: { success: true, skipped: 'protected', indexed: null } };
await noBlockAfterHit('origin says protected (its guard covers v4 and self-registered v6 /64s): no block anywhere', { ip: '2001:db8:aa:bb::1234' });
reset();
await noBlockAfterHit('PROTECTED_IPS bare IPv6 covers its /64 (rotated privacy address): no block', { ip: '2001:db8:1:2:aaaa:bbbb:cccc:dddd' },
  { ...env, PROTECTED_IPS: '2001:db8:1:2::1, 192.0.2.200' });
reset();
await noBlockAfterHit('PROTECTED_IPS IPv4: no block', { ip: '192.0.2.200' }, { ...env, PROTECTED_IPS: '2001:db8:1:2::1 192.0.2.200' });
reset();
await noBlockAfterHit('Cloudflare Workers shared egress (2a06:98c0::/29) is never blocked', { ip: '2a06:98c0:3600::103' });
reset();
await noBlockAfterHit('a Cloudflare-verified bot that hits a canary is not blocked', { ip: '198.51.100.20', cf: { verifiedBotCategory: 'Page Preview' } });
reset();
await noBlockAfterHit('a hit that looks induced (Sec-Fetch-Site: cross-site) is not blocked', { ip: '198.51.100.21', headers: { 'sec-fetch-site': 'cross-site' } });
reset(); honeypotReply = { status: 500, body: { error: 'ingest failed' } };
await noBlockAfterHit('origin error (no verdict): no fast block, the feed path is unchanged', { ip: '198.51.100.22' });
reset(); honeypotReply = { status: 503, body: { error: 'key check unavailable' } };
await noBlockAfterHit('503 before the protected-IP guard ran: no fast block', { ip: '198.51.100.23' });
reset();
await noBlockAfterHit('CANARY_FAST_BLOCK="false": the write side is off too', { ip: '198.51.100.24' }, { ...env, CANARY_FAST_BLOCK: 'false' });
reset();
await noBlockAfterHit('no API key: nothing reported, nothing blocked', { ip: '198.51.100.25' }, {});

reset(); honeypotReply = { status: 503, body: { success: false, shed: true } };
{
  const w = await freshIsolate();
  await send(w, env, { ip: '198.51.100.26', path: '/.env' }); await settle();
  check('503 shed (guard passed, ingest saturated): still blocks', (await send(w, env, { ip: '198.51.100.26' })).status, 403);
}

// Another data center: empty Cache API, shared KV binding.
reset();
{
  const kvStore = new Map(); const kvOps = { get: 0, put: 0 };
  const kv = { get: async (k) => { kvOps.get++; return kvStore.get(k) ?? null; },
    put: async (k, v, o) => { kvOps.put++; kvStore.set(k, { v, ttl: o && o.expirationTtl }); } };
  const kvEnv = { ...env, CANARY_BLOCKS: { get: async (k) => (await kv.get(k))?.v ?? null, put: kv.put } };
  const w = await freshIsolate();
  await send(w, kvEnv, { ip: '198.51.100.30', path: '/.env' }); await settle();
  check('KV bound: the block is written with a 24h expirationTtl', [...kvStore.values()].map((e) => e.ttl), [86400]);
  dc = mkCache(); globalThis.caches = dc; // a different data center
  const far = await freshIsolate();
  const r = await send(far, kvEnv, { ip: '198.51.100.30' }); await settle();
  check('another data center sees it through KV', [r.status, r.headers.get('x-blocked-reason')], [403, 'canary-trap']);
  check('and writes it through to its own Cache API', [...dc.store.keys()].some((k) => k.includes('canary-block')), true);
  const gets = kvOps.get;
  for (let i = 0; i < 5; i++) await send(far, kvEnv, { ip: '198.51.100.31' });
  check('a clean address costs one KV read per window, not one per request', kvOps.get - gets, 1);
}

realLog(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
