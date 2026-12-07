/**
 * 2.40.0 FEED_STORE: one origin pull per hour (cron) instead of one per data center.
 * Each case loads a FRESH copy of the worker (module state = one isolate) and drives the real
 * fetch / scheduled handlers with a mocked origin and a mocked KV namespace.
 */
import { readFileSync } from 'node:fs';

const src = readFileSync(new URL('./src/worker.js', import.meta.url), 'utf8');
const realLog = console.log;
let pass = 0, fail = 0, n = 0;
const check = (name, got, want) => {
  const g = JSON.stringify(got), w = JSON.stringify(want); const ok = g === w;
  ok ? pass++ : fail++;
  realLog(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok ? '' : `  (got ${g}, want ${w})`}`);
};

const LISTED = '203.0.113.66';
let pulls = [];
let origin = 'ok';
globalThis.fetch = async (input, init) => {
  const req = input instanceof Request ? input : new Request(input, init);
  if (req.url.includes('/stix-feed/')) {
    pulls.push(new URL(req.url).pathname);
    if (origin === '429') return new Response('# RATE LIMITED', { status: 429 });
    if (origin === 'html') return new Response('<html>oops</html>', { status: 200 });
    if (req.url.includes('ips.csv')) return new Response(`ip,confidence\n${LISTED},90\n`);
    return new Response('domain,confidence\nbad.example,90\n');
  }
  return new Response('origin ok', { status: 200 });
};
const dcCache = new Map();
globalThis.caches = { default: {
  match: async (k) => { const v = dcCache.get(typeof k === 'string' ? k : k.url); return v ? v.clone() : undefined; },
  put: async (k, v) => { dcCache.set(typeof k === 'string' ? k : k.url, v.clone()); },
} };
console.log = () => {};

const kvNs = () => {
  const m = new Map(); const puts = []; const reads = [];
  return { m, puts, reads,
    getWithMetadata: async (k) => { reads.push(k); return m.has(k) ? m.get(k) : { value: null, metadata: null }; },
    put: async (k, value, o = {}) => { puts.push(k); m.set(k, { value, metadata: o.metadata || null }); },
    get: async (k) => (m.has(k) ? m.get(k).value : null) };
};
const QS = 'days=7&min_confidence=80';
const seed = (kv, fetchedAt) => {
  kv.m.set(`feed:ips?${QS}`, { value: `ip,confidence\n${LISTED},90\n`, metadata: { fetchedAt } });
  kv.m.set(`feed:domains?${QS}`, { value: 'domain,confidence\nbad.example,90\n', metadata: { fetchedAt } });
};
const fresh = async () => (await import('data:text/javascript,' + encodeURIComponent(src + `\n// isolate ${n++}`))).default;
const request = async (worker, env, ip) => {
  pulls = []; dcCache.clear(); const waits = [];
  const res = await worker.fetch(new Request('https://analytics.dugganusa.com/api/v1/search/stats', {
    headers: { 'user-agent': 'Mozilla/5.0 Chrome/125.0', 'cf-connecting-ip': ip } }), env, { waitUntil: (p) => waits.push(p) });
  await Promise.all(waits);
  return res;
};
const base = { DUGGANUSA_API_KEY: 'k', HONEYPOTS_ENABLED: 'false' };

// 1. No binding: unchanged behaviour, the isolate pulls both files from the origin.
let w = await fresh();
let r = await request(w, base, LISTED);
check('no FEED_STORE: origin pulls both files', pulls.sort(), ['/api/v1/stix-feed/domains.csv', '/api/v1/stix-feed/ips.csv']);
check('no FEED_STORE: listed IP still blocked', r.status !== 200, true);

// 2. Fresh store: ZERO origin pulls, and the stored list blocks.
let kv = kvNs(); seed(kv, Date.now() - 20 * 60 * 1000);
w = await fresh();
r = await request(w, { ...base, FEED_STORE: kv }, LISTED);
check('fresh store: no origin pull', pulls, []);
check('fresh store: listed IP blocked from the stored list', r.status !== 200, true);
r = await request(await fresh(), { ...base, FEED_STORE: kv }, '198.51.100.7');
check('fresh store: unlisted IP passes', r.status, 200);
check('read path never writes the store', kv.puts, []);

// 3. Stale store (4h): falls back to the origin, still blocks, still does not write.
kv = kvNs(); seed(kv, Date.now() - 4 * 3600 * 1000);
r = await request(await fresh(), { ...base, FEED_STORE: kv }, LISTED);
check('stale store: falls back to origin', pulls.length, 2);
check('stale store: listed IP blocked', r.status !== 200, true);
check('stale store: fallback does not write', kv.puts, []);

// 4. Half a store (ips only): falls back rather than run without domains.
kv = kvNs(); seed(kv, Date.now()); kv.m.delete(`feed:domains?${QS}`);
await request(await fresh(), { ...base, FEED_STORE: kv }, LISTED);
check('partial store: falls back to origin', pulls.length, 2);

// 5. Cron fills the store once, with fetchedAt metadata.
kv = kvNs(); origin = 'ok'; pulls = [];
w = await fresh(); let waits = [];
await w.scheduled({ cron: '17 * * * *' }, { ...base, FEED_STORE: kv }, { waitUntil: (p) => waits.push(p) }); await Promise.all(waits);
check('cron: one pull per file', pulls.sort(), ['/api/v1/stix-feed/domains.csv', '/api/v1/stix-feed/ips.csv']);
check('cron: both keys written', kv.puts.sort(), [`feed:domains?${QS}`, `feed:ips?${QS}`]);
check('cron: fetchedAt recorded', Number.isFinite(kv.m.get(`feed:ips?${QS}`).metadata.fetchedAt), true);
pulls = []; r = await request(await fresh(), { ...base, FEED_STORE: kv }, LISTED);
check('after cron: data centers read the store, no pull', pulls, []);
check('after cron: listed IP blocked', r.status !== 200, true);

// 6. Cron never overwrites a good store with a refusal or a non-feed page.
for (const mode of ['429', 'html']) {
  kv = kvNs(); seed(kv, 1); origin = mode; waits = [];
  await (await fresh()).scheduled({ cron: 'x' }, { ...base, FEED_STORE: kv }, { waitUntil: (p) => waits.push(p) }); await Promise.all(waits);
  check(`cron on ${mode}: store untouched`, kv.puts, []);
}
origin = 'ok';

// 7. Cron without a binding or key: does nothing, does not throw.
waits = []; pulls = [];
await (await fresh()).scheduled({ cron: 'x' }, base, { waitUntil: (p) => waits.push(p) }); await Promise.all(waits);
check('cron without FEED_STORE: no pull', pulls, []);
waits = [];
await (await fresh()).scheduled({ cron: 'x' }, { HONEYPOTS_ENABLED: 'false', FEED_STORE: kvNs() }, { waitUntil: (p) => waits.push(p) }); await Promise.all(waits);
check('cron without key: no pull', pulls, []);

// 8. A KV that throws: falls back, never breaks the request.
const broken = { getWithMetadata: async () => { throw new Error('kv down'); }, put: async () => {} };
r = await request(await fresh(), { ...base, FEED_STORE: broken }, LISTED);
check('KV error: falls back to origin', pulls.length, 2);
check('KV error: listed IP blocked', r.status !== 200, true);

// 9. KV read budget: a second isolate in the SAME data center reads the local copy, not KV.
kv = kvNs(); seed(kv, Date.now() - 10 * 60 * 1000);
await request(await fresh(), { ...base, FEED_STORE: kv }, LISTED);       // clears the DC cache first
const readsAfterFirst = kv.reads.length;
pulls = []; let w2waits = [];
const r2 = await (await fresh()).fetch(new Request('https://analytics.dugganusa.com/api/v1/search/stats', {
  headers: { 'user-agent': 'Mozilla/5.0 Chrome/125.0', 'cf-connecting-ip': LISTED } }), { ...base, FEED_STORE: kv }, { waitUntil: (p) => w2waits.push(p) });
await Promise.all(w2waits);
check('first isolate in a data center reads KV once per file', readsAfterFirst, 2);
check('second isolate in the same data center: no KV read', kv.reads.length, readsAfterFirst);
check('second isolate: no origin pull, still blocks', [pulls.length, r2.status !== 200], [0, true]);

// 10. The local copy keeps the ORIGINAL pull time, so an old store stays stale while cached.
kv = kvNs(); const old = Date.now() - 4 * 3600 * 1000; seed(kv, old);
await request(await fresh(), { ...base, FEED_STORE: kv }, LISTED);
const local = dcCache.get(`https://edge-shield-feed-store.invalid/ips?${QS}`);
check('local copy carries the original fetchedAt', local && Number(local.headers.get('x-fetched-at')), old);
check('stale store: fell back to origin', pulls.length, 2);

realLog(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
