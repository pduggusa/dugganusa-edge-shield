/**
 * Private UA tells + forged Googlebot (2.46.0).
 *
 * Extracts the shipped code from src/worker.js so it cannot drift. The tells below are TEST
 * fixtures with made-up marks; the real list lives in the PRIVATE_UA_TELLS secret, not this repo.
 *
 *   node test-ua-tells.mjs
 */
import { readFileSync } from 'node:fs';

const src = readFileSync(new URL('./src/worker.js', import.meta.url), 'utf8');
const slice = (from, to) => {
  const a = src.indexOf(from), b = src.indexOf(to, a);
  if (a < 0 || b < 0) throw new Error(`could not locate ${from} in worker.js`);
  return src.slice(a, b);
};
const sase = slice('const SASE_PROXY_ORGS', '// ====');
const stubs = 'const crawlerVerdicts = new Map();\nconst CRAWLER_CACHE_TTL_MS = 6 * 60 * 60 * 1000;\n';
const code = sase + stubs + slice('const UA_TELLS_MAX', 'function scannerResponse');
const mod = await import('data:text/javascript,' + encodeURIComponent(code +
  '\nexport { uaTell, uaTellList, forgedGooglebot, crawlerVerdicts };'));
const { uaTell, uaTellList, forgedGooglebot, crawlerVerdicts } = mod;

let pass = 0, fail = 0;
const check = (name, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  ok ? pass++ : fail++;
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok ? '' : `  (got ${JSON.stringify(got)}, want ${JSON.stringify(want)})`}`);
};

const TELLS = JSON.stringify([
  { type: 'test_ff_missing_tok', all: ['zzos 10; zz64; rv:', 'zzfox/'] },
  { type: 'test_sf_missing_tok', all: ['zzkit/', 'zzver/17'], none: ['(zzhtml, like zz)'] },
  { type: 'none_only_dropped', none: ['anything'] },
  { type: 'drop; table <x>', all: ['zzbad'] },
  { type: 'short_dropped', all: ['ab'] },
]);
const env = { PRIVATE_UA_TELLS: TELLS };

// Absence and garbage are silent.
check('no secret: no tell', uaTell({}, 'zzos 10; zz64; rv:1 zzfox/1', 'AS1'), null);
check('malformed secret: no tell, no throw', uaTell({ PRIVATE_UA_TELLS: '{nope' }, 'zzos 10; zz64; rv:1 zzfox/1', 'x'), null);
check('non-array secret: no tell', uaTell({ PRIVATE_UA_TELLS: '{"type":"x","all":["zzfox/"]}' }, 'zzfox/1', 'x'), null);

// Parsing: none-only and too-short entries dropped, type sanitized.
check('list keeps valid entries only', uaTellList(env).map(e => e.type), ['test_ff_missing_tok', 'test_sf_missing_tok', 'droptablex']);

// all / none semantics, case-insensitive.
check('forged mark matches', uaTell(env, 'Mozilla/5.0 (ZZOS 10; ZZ64; rv:143.0) ZZFox/143.0', 'Some Hosting'), 'test_ff_missing_tok');
check('real-shaped string (extra token) does not match', uaTell(env, 'Mozilla/5.0 (zzos 10; zz64; x64; rv:143.0) zzfox/143.0', 'Some Hosting'), null);
check('missing one all-substring: no match', uaTell(env, 'zzos 10; zz64; rv:143.0', 'x'), null);
check('none-substring present: no match (real costume)', uaTell(env, 'zzkit/605 (zzhtml, like zz) zzver/17.0', 'x'), null);
check('none-substring absent: match (broken costume)', uaTell(env, 'zzkit/605 zzver/17.0', 'x'), 'test_sf_missing_tok');
check('empty UA: no match', uaTell(env, '', 'x'), null);

// SASE proxies carry employees, never matched.
check('SASE org never matched', uaTell(env, 'zzkit/605 zzver/17.0', 'Zscaler, Inc.'), null);

// Cache follows the secret value.
check('secret change is picked up', uaTell({ PRIVATE_UA_TELLS: '[{"type":"t2","all":["zznew"]}]' }, 'a zznew b', 'x'), 't2');

// Forged Googlebot: only a cached DEFINITIVE failure counts.
const req = (ua, ip) => ({ headers: new Map([['user-agent', ua], ['cf-connecting-ip', ip]].filter(([, v]) => v != null)) });
const GB = 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)';
check('googlebot UA, no verdict yet (resolver error or first request): not forged', forgedGooglebot(req(GB, '203.0.113.5')), false);
crawlerVerdicts.set('203.0.113.5|googlebot', { ok: false, at: Date.now() });
check('googlebot UA, definitive failed verification: forged', forgedGooglebot(req(GB, '203.0.113.5')), true);
crawlerVerdicts.set('66.249.66.1|googlebot', { ok: true, at: Date.now() });
check('googlebot UA, verified address: not forged', forgedGooglebot(req(GB, '66.249.66.1')), false);
crawlerVerdicts.set('198.51.100.9|googlebot', { ok: false, at: Date.now() - 7 * 60 * 60 * 1000 });
check('stale failed verdict (past TTL): not forged', forgedGooglebot(req(GB, '198.51.100.9')), false);
crawlerVerdicts.set('203.0.113.7|bingbot', { ok: false, at: Date.now() });
check('a failed bingbot verdict does not make a googlebot claim forged', forgedGooglebot(req(GB, '203.0.113.7')), false);
check('non-googlebot UA with a failed googlebot verdict: not forged', forgedGooglebot(req('Mozilla/5.0 Firefox/143.0', '203.0.113.5')), false);
check('no client IP: not forged', forgedGooglebot(req(GB, null)), false);

// LAYER 1 wiring: the tells sit behind the same gates as the scanner 418.
const layer1 = slice('const scannerWhy =', 'if (scannerWhy) {');
check('layer 1 gated on scanner418, verified crawler and canary', /cfg\.scanner418 && !verifiedCrawler && !canary/.test(layer1), true);
check('layer 1 consults uaTell and forgedGooglebot', /uaTell\(env, ua, asnOrg\)/.test(layer1) && /forgedGooglebot\(request\)/.test(layer1), true);

// End to end with a STUBBED resolver (security review 2026-12-14): a resolver failure must never be
// cached as a definitive verification failure, or a real Googlebot during a DNS blip would get a 418.
const crawlerCode = slice('const CRAWLER_UA_TO_DOMAINS', '// ================================================================\n// IN-MEMORY IOC CACHE');
const cv = await import('data:text/javascript,' + encodeURIComponent(crawlerCode + sase.replace('const SASE_PROXY_ORGS', 'const _SASE') +
  slice('const UA_TELLS_MAX', 'function scannerResponse').replace(/^/, '') +
  '\nexport { isVerifiedCrawler, forgedGooglebot, crawlerVerdicts };'));
const realFetch = globalThis.fetch;
const dns = (answers) => async (url) => {
  const u = new URL(url); const key = `${u.searchParams.get('type')} ${u.searchParams.get('name')}`;
  const a = answers[key];
  if (a === 'http500') return { ok: false, status: 500, json: async () => ({}) };
  if (a === 'servfail') return { ok: true, status: 200, json: async () => ({ Status: 2 }) };
  if (a === undefined) return { ok: true, status: 200, json: async () => ({ Status: 3 }) }; // NXDOMAIN
  return { ok: true, status: 200, json: async () => ({ Status: 0, Answer: a.map(d => ({ data: d })) }) };
};
const req2 = (ua, ip) => ({ headers: { get: (h) => (h === 'user-agent' ? ua : h === 'cf-connecting-ip' ? ip : null) } });
const NOCF = {};
try {
  // 1. resolver HTTP 500 on the PTR: not verified, NOT cached, so not forged.
  globalThis.fetch = dns({ 'PTR 1.0.0.192.in-addr.arpa': 'http500' });
  check('resolver 500: not verified', await cv.isVerifiedCrawler(req2(GB, '192.0.0.1'), NOCF), false);
  check('resolver 500: not forged (nothing cached)', cv.forgedGooglebot(req2(GB, '192.0.0.1')), false);
  // 2. SERVFAIL: same.
  globalThis.fetch = dns({ 'PTR 2.0.0.192.in-addr.arpa': 'servfail' });
  check('SERVFAIL: not verified', await cv.isVerifiedCrawler(req2(GB, '192.0.0.2'), NOCF), false);
  check('SERVFAIL: not forged', cv.forgedGooglebot(req2(GB, '192.0.0.2')), false);
  // 3. forward lookup fails after a good PTR: not forged.
  globalThis.fetch = dns({ 'PTR 3.0.0.192.in-addr.arpa': ['crawl-192-0-0-3.googlebot.com'], 'A crawl-192-0-0-3.googlebot.com': 'http500' });
  check('forward lookup 500: not forged', (await cv.isVerifiedCrawler(req2(GB, '192.0.0.3'), NOCF), cv.forgedGooglebot(req2(GB, '192.0.0.3'))), false);
  // 4. definitive: NXDOMAIN on the PTR (no PTR at all) -> forged.
  globalThis.fetch = dns({});
  check('no PTR (NXDOMAIN): forged', (await cv.isVerifiedCrawler(req2(GB, '192.0.0.4'), NOCF), cv.forgedGooglebot(req2(GB, '192.0.0.4'))), true);
  // 5. definitive: PTR outside Google -> forged.
  globalThis.fetch = dns({ 'PTR 5.0.0.192.in-addr.arpa': ['host.example-vps.net'] });
  check('PTR outside Google: forged', (await cv.isVerifiedCrawler(req2(GB, '192.0.0.5'), NOCF), cv.forgedGooglebot(req2(GB, '192.0.0.5'))), true);
  // 6. IPv6 real Googlebot whose AAAA is spelled differently from the client address: verified, not forged.
  const v6 = '2001:4860:4801:10::5';
  const ptr6 = '5.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.1.0.0.1.0.8.4.0.6.8.4.1.0.0.2.ip6.arpa';
  globalThis.fetch = dns({ [`PTR ${ptr6}`]: ['crawl-v6.googlebot.com'], 'AAAA crawl-v6.googlebot.com': ['2001:4860:4801:0010:0000:0000:0000:0005'] });
  check('IPv6 spelled differently: verified', await cv.isVerifiedCrawler(req2(GB, v6), NOCF), true);
  check('IPv6 spelled differently: not forged', cv.forgedGooglebot(req2(GB, v6)), false);
} finally { globalThis.fetch = realFetch; }

console.log(`\n${pass}/${pass + fail} passed`);
process.exit(fail ? 1 : 0);
