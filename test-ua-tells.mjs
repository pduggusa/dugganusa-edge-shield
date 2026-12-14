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

console.log(`\n${pass}/${pass + fail} passed`);
process.exit(fail ? 1 : 0);
