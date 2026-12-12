/**
 * Test RETIRED HOSTS: redirects for a host whose origin has been switched off.
 *
 * Loads the WHOLE worker (same as test-config-observe.mjs) and drives its fetch handler with
 * a mocked fetch(), because the order matters more than any one function: a listed human path
 * must redirect before the shield runs, a canary/decoy path must still reach the shield, and an
 * origin that is gone (404, 5xx, or unreachable) must fall to the default target, never to an
 * error page. Example hosts only (example.com / example.net), no real config.
 *
 *   node test-retired-hosts.mjs
 */
import { readFileSync } from 'node:fs';

const src = readFileSync(new URL('./src/worker.js', import.meta.url), 'utf8');
const realLog = console.log;
let pass = 0, fail = 0;
const check = (name, got, want) => {
  const g = JSON.stringify(got), w = JSON.stringify(want);
  const ok = g === w;
  ok ? pass++ : fail++;
  realLog(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok ? '' : `  (got ${g}, want ${w})`}`);
};

let originMode = 'gone-404';
const originHits = [];
globalThis.fetch = async (input) => {
  const url = typeof input === 'string' ? input : input.url;
  if (url.includes('/stix-feed/ips.csv')) return new Response('ip,confidence\n203.0.113.66,90\n');
  if (url.includes('/stix-feed/domains.csv')) return new Response('domain,confidence\n');
  if (url.includes('/feed/') || url.includes('/api/v1/')) return new Response('{}');
  originHits.push(url);
  if (originMode === 'throw') throw new Error('origin unreachable');
  if (originMode === 'gone-404') return new Response('stopped', { status: 404 });
  if (originMode === 'gone-503') return new Response('down', { status: 503 });
  return new Response('origin ok', { status: 200, headers: { 'content-type': 'text/plain' } });
};
const logs = [];
console.log = (...a) => { logs.push(a.join(' ')); };

const worker = (await import('data:text/javascript,' + encodeURIComponent(src))).default;

const MAP = {
  'old.example.com': {
    status: 301,
    default: 'https://www.example.net/',
    preserveQuery: true,
    redirects: {
      '/': 'https://www.example.net/',
      '/about': 'https://www.example.net/about',
      '/papers/*': 'https://www.example.net/blog',
      '/papers/special/*': 'https://docs.example.net/special/',
      '/bad': 'javascript:alert(1)',
      '/relative': '/loop',
    },
    gone: ['/api/*'],
  },
};
const ENV = { RETIRED_HOSTS_JSON: JSON.stringify(MAP) };

const run = async (env, { host = 'old.example.com', path = '/', method = 'GET', ua = 'Mozilla/5.0 Chrome/125.0', ip = '192.0.2.10' } = {}) => {
  const waits = [];
  const ctx = { waitUntil: (p) => waits.push(p) };
  const req = new Request(`https://${host}${path}`, {
    method, headers: { 'user-agent': ua, 'cf-connecting-ip': ip, 'cf-ray': `ray${Math.random().toString(16).slice(2, 10)}` },
  });
  const res = await worker.fetch(req, env, ctx);
  await Promise.allSettled(waits);
  return { status: res.status, location: res.headers.get('location'), retired: res.headers.get('x-dugganusa-retired-host'), body: method === 'HEAD' ? '' : await res.text() };
};

// 1. Listed human paths redirect before the shield, with no origin call.
originHits.length = 0;
let r = await run(ENV, { path: '/about' });
check('exact path -> its new home', [r.status, r.location], [301, 'https://www.example.net/about']);
check('listed path never touches the origin', originHits.length, 0);
r = await run(ENV, { path: '/About/' });
check('case and trailing slash ignored', r.location, 'https://www.example.net/about');
r = await run(ENV, { path: '/papers/04-x.html' });
check('prefix match', r.location, 'https://www.example.net/blog');
r = await run(ENV, { path: '/papers' });
check('prefix base itself matches', r.location, 'https://www.example.net/blog');
r = await run(ENV, { path: '/papers/special/a.pdf' });
check('longest prefix wins', r.location, 'https://docs.example.net/special/');
r = await run(ENV, { path: '/about?utm_source=x' });
check('query string kept', r.location, 'https://www.example.net/about?utm_source=x');
r = await run(ENV, { path: '/about', method: 'HEAD' });
check('HEAD redirects too', r.status, 301);

// 2. robots.txt and gone paths.
r = await run(ENV, { path: '/robots.txt' });
check('robots.txt allow-all so crawlers follow redirects', [r.status, r.body], [200, 'User-agent: *\nAllow: /\n']);
r = await run(ENV, { path: '/api/v1/anything' });
check('gone prefix answers 410', r.status, 410);

// 3. Unsafe targets are ignored (no open redirect, no relative loop), then default applies.
originMode = 'gone-404';
r = await run(ENV, { path: '/bad' });
check('javascript: target ignored, falls to default', r.location, 'https://www.example.net/');
r = await run(ENV, { path: '/relative' });
check('relative target ignored, falls to default', r.location, 'https://www.example.net/');

// 4. Unlisted paths: origin gone -> default; origin unreachable -> default.
r = await run(ENV, { path: '/some/old/page' });
check('origin 404 -> default', [r.status, r.location], [301, 'https://www.example.net/']);
originMode = 'gone-503';
r = await run(ENV, { path: '/some/old/page' });
check('origin 5xx -> default', r.location, 'https://www.example.net/');
originMode = 'throw';
r = await run(ENV, { path: '/some/old/page' });
check('origin unreachable -> default', r.location, 'https://www.example.net/');

// 5. Canaries still answer from the shield, not as redirects.
originMode = 'gone-404';
r = await run(ENV, { path: '/.env' });
check('secret-file canary is NOT turned into a redirect', r.retired, null);
r = await run(ENV, { path: '/wp-login.php', ip: '203.0.113.66' });
check('feed-listed IP still blocked by the shield, not redirected', r.retired, null);

// 6. An origin that still answers is left alone (the 7-day hold before the redirects go live).
originMode = 'ok';
r = await run(ENV, { path: '/still-here' });
check('live origin 200 passes through', [r.status, r.retired], [200, null]);

// 7. Other hosts and bad config are untouched.
r = await run(ENV, { host: 'www.example.com', path: '/about' });
check('a host not in the map is unaffected', [r.status, r.retired], [200, null]);
logs.length = 0;
r = await run({ RETIRED_HOSTS_JSON: '{not json' }, { path: '/about' });
check('bad JSON disables the feature, no throw', [r.status, r.retired], [200, null]);
check('bad JSON is logged', logs.some((l) => l.includes('RETIRED_HOSTS_JSON is not valid JSON')), true);
r = await run({}, { path: '/about' });
check('absent var: unchanged behavior', [r.status, r.retired], [200, null]);

console.log = realLog;
realLog(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
