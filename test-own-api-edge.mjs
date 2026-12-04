/**
 * The Worker's OWN calls to the DugganUSA API carry the origin edge proof (2.39.0).
 *
 * The origin counted ~30% of its requests as "cf-connecting-ip present, no edge secret" and could not
 * turn enforcement on. The prime suspects were the Worker's own subrequests: the ips/domains feed pull,
 * the harvested-path list pull and observation, the honeypot and trap ingest, and feed-hit reports.
 * They now go through ownApiHeaders(), which uses the same rule as a forwarded request: the secret goes
 * only to a host in ORIGIN_EDGE_HOSTS, and nothing at all is sent when ORIGIN_EDGE_SECRET is unset.
 *
 * Also: the SENSOR-host pass-through strips a client-supplied x-dugganusa-edge and never adds the secret.
 *
 *   node test-own-api-edge.mjs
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

// 1. Static: EVERY fetch to the DugganUSA API in the shipped source builds its headers with ownApiHeaders.
//    A new call site added without it fails here.
{
  const sites = [...src.matchAll(/fetch\(\s*`\$\{DUGGANUSA_API\}[^`]*`/g)].map((m) => m.index);
  const feedSite = src.indexOf('await fetch(url, { headers })'); // cachedFeedFetch: headers built by its caller
  const bare = sites.filter((i) => !/headers:\s*ownApiHeaders\(env,/.test(src.slice(i, i + 400)));
  check('there are at least 5 direct API call sites', sites.length >= 5, true);
  check('every direct API call site uses ownApiHeaders', bare.map((i) => src.slice(i, i + 60)), []);
  check('the feed pull builds its headers with ownApiHeaders', feedSite > 0 && /const headers = ownApiHeaders\(env, \{ 'Authorization'/.test(src), true);
}

// 2. Behaviour: drive the whole worker and record every outbound request.
const SECRET = 'edge-test-secret-not-real-0123456789abcdef';
const sent = [];
globalThis.fetch = async (input, init) => {
  const req = input instanceof Request ? input : new Request(input, init);
  sent.push({ url: req.url, edge: req.headers.get('x-dugganusa-edge'), req });
  const p = new URL(req.url).pathname;
  if (p.endsWith('/stix-feed/ips.csv')) return new Response('ip,confidence\n203.0.113.9,95\n');
  if (p.endsWith('/stix-feed/domains.csv')) return new Response('domain,confidence\n');
  if (p.endsWith('/feed/observation/paths')) return new Response('nope', { status: 500 });
  if (p.startsWith('/api/v1/feed/') || p.endsWith('/threat-intel/honeypot')) return new Response('{"success":true}', { headers: { 'content-type': 'application/json' } });
  return new Response('not found', { status: 404, headers: { 'content-type': 'text/plain' } });
};
const mkCaches = () => { const store = new Map(); return { default: {
  match: async (k) => { const v = store.get(k.url || k); return v ? v.clone() : undefined; },
  put: async (k, v) => { store.set(k.url || k, v.clone()); },
} }; };

let n = 0;
const run = async (env) => {
  sent.length = 0;
  globalThis.caches = mkCaches();
  const worker = (await import('data:text/javascript,' + encodeURIComponent(`${src}\n// isolate ${n++}`))).default;
  const pending = [];
  const ctx = { waitUntil: (p) => pending.push(p) };
  const go = (ip, path) => {
    const req = new Request(`https://analytics.dugganusa.com${path}`, { headers: { 'user-agent': 'curl/8.5.0', 'cf-connecting-ip': ip } });
    Object.defineProperty(req, 'cf', { value: {} });
    return worker.fetch(req, env, ctx);
  };
  await go('203.0.113.9', '/api/v1/search/stats');   // feed pull + a listed IP -> /feed/hit
  await go('198.51.100.7', '/.env');                  // canary -> /threat-intel/honeypot
  await go('198.51.100.8', '/__api__/login');         // harvested path -> /feed/observation (and the list pull)
  while (pending.length) await Promise.allSettled(pending.splice(0));
  await new Promise((r) => setTimeout(r, 1700));      // the feed-hit coalescing window
  while (pending.length) await Promise.allSettled(pending.splice(0));
  const api = sent.filter((s) => new URL(s.url).hostname === 'analytics.dugganusa.com' && new URL(s.url).pathname.startsWith('/api/v1/'));
  const kinds = [...new Set(api.map((s) => new URL(s.url).pathname.replace('/api/v1/', '')))].sort();
  return { api, kinds };
};

const WANT = ['feed/hit', 'feed/observation', 'feed/observation/paths', 'stix-feed/domains.csv', 'stix-feed/ips.csv', 'threat-intel/honeypot'];
let r = await run({ DUGGANUSA_API_KEY: 'k', ORIGIN_EDGE_SECRET: SECRET });
check('all six outbound API calls were exercised', r.kinds, WANT);
check('secret set: every outbound API call carries it', r.api.filter((s) => s.edge !== SECRET).map((s) => s.url), []);

r = await run({ DUGGANUSA_API_KEY: 'k' });
check('secret unset: the same calls are made', r.kinds, WANT);
check('secret unset: none carries the header', r.api.filter((s) => s.edge !== null).map((s) => s.url), []);

r = await run({ DUGGANUSA_API_KEY: 'k', ORIGIN_EDGE_SECRET: SECRET, ORIGIN_EDGE_HOSTS: 'origin.example.net' });
check('API host not in ORIGIN_EDGE_HOSTS (customer shape): none carries it', [r.api.length > 0, r.api.filter((s) => s.edge !== null).length], [true, 0]);

// 3. SENSOR pass-through: a client copy is stripped, the secret is never added, the request is otherwise as sent.
{
  globalThis.caches = mkCaches();
  const worker = (await import('data:text/javascript,' + encodeURIComponent(`${src}\n// isolate ${n++}`))).default;
  const env = { DUGGANUSA_API_KEY: 'k', ORIGIN_EDGE_SECRET: SECRET, SENSOR_HOSTS: 'sensor.example.com',
    ORIGIN_EDGE_HOSTS: 'analytics.dugganusa.com,sensor.example.com' };
  const mk = (h) => { const q = new Request('https://sensor.example.com/.env', { headers: { 'user-agent': 'zgrab/0.x', 'cf-connecting-ip': '198.51.100.9', 'x-probe': '1', ...h } });
    Object.defineProperty(q, 'cf', { value: {} }); return q; };
  sent.length = 0;
  await worker.fetch(mk({ 'x-dugganusa-edge': 'forged-by-client' }), env, { waitUntil() {} });
  const fwd = sent.filter((s) => new URL(s.url).hostname === 'sensor.example.com');
  check('sensor pass-through: client-forged x-dugganusa-edge is stripped (and the secret not added)', fwd.map((s) => s.edge), [null]);
  check('sensor pass-through: other headers untouched', fwd.map((s) => [s.req.headers.get('x-probe'), s.req.headers.get('user-agent')]), [['1', 'zgrab/0.x']]);
  sent.length = 0;
  const plain = mk({});
  await worker.fetch(plain, env, { waitUntil() {} });
  const f2 = sent.filter((s) => new URL(s.url).hostname === 'sensor.example.com');
  check('sensor pass-through without the header forwards the original request object', [f2.length, f2[0] && f2[0].req === plain, f2[0] && f2[0].edge], [1, true, null]);
}

realLog(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
