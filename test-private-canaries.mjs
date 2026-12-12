/**
 * Private canaries (2.41.0): the list lives in the PRIVATE_CANARIES secret, never in this public repo,
 * and a visitor EARNS the ban (exploit marker, form submit, or walking two distinct private canaries).
 *
 * Extracts the shipped code from src/worker.js, like the other canary tests, so it cannot drift.
 * The entries below are TEST fixtures with made-up paths; the real list is not in this repo.
 *
 *   node test-private-canaries.mjs
 */
import { readFileSync, existsSync } from 'node:fs';

const src = readFileSync(new URL('./src/worker.js', import.meta.url), 'utf8');
const slice = (from, to) => {
  const a = src.indexOf(from), b = src.indexOf(to, a);
  if (a < 0 || b < 0) throw new Error(`could not locate ${from} in worker.js`);
  return src.slice(a, b);
};
// canonicalIp / boundedSet live further down the file; minimal stand-ins keep this hermetic.
const stubs = 'const canonicalIp = (ip) => (/^[0-9.]+$/.test(String(ip)) ? String(ip) : null);\n' +
  'function boundedSet(m, max, k, v) { if (m.has(k)) m.delete(k); m.set(k, v); }\n';
const code = stubs + slice('const CANARY_PATHS', 'function honeypotResponse');
const mod = await import('data:text/javascript,' + encodeURIComponent(code +
  '\nexport { getPrivateCanary, privateCanaryList, privateCanaryEarned, applianceCanariesEnabled, owaResponse, adfsResponse, ms401Response };'));
const { getPrivateCanary, privateCanaryList, privateCanaryEarned, applianceCanariesEnabled, owaResponse, adfsResponse, ms401Response } = mod;

let pass = 0, fail = 0;
const check = (name, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  ok ? pass++ : fail++;
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok ? '' : `  (got ${JSON.stringify(got)}, want ${JSON.stringify(want)})`}`);
};
const kind = (c) => (c ? c.type : null);

const LIST = JSON.stringify([
  { p: '/zz-mail/login', type: 'test_owa_look', fake: 'owa', product: 'test-exchange', cve: 'CVE-2021-26855' },
  { p: '/zz-disc/', prefix: true, type: 'test_disc', fake: 'ms_401', exploit_if: ['@zz.test'] },
  { p: '/zz-x/run', type: 'test_exploit', fake: 'none', exploit: true },
  { p: '/zz-ad/', prefix: true, type: 'test_autod', fake: 'none', earn: 'exploit-only', exploit_if: ['.json?@'] },
  { p: '/', prefix: true, host: 'zz-decoy.dugganusa.com', type: 'test_decoy_host', fake: 'adfs' },
  { p: 'no-leading-slash', type: 'bad' },
  { p: '/zz-bad-type', type: 'drop; table <x>' },
]);
const env = { PRIVATE_CANARIES: LIST };
const OWN = 'www.dugganusa.com';
// The fetch handler's gate: private canaries only where appliance canaries are enabled.
const pick = (e, host, path, search = '') => (applianceCanariesEnabled(e, host) ? getPrivateCanary(e, path, search, host) : null);

// The list is private, so absence must be silent.
check('no secret: no private canary', pick({}, OWN, '/zz-mail/login'), null);
check('malformed secret: no canary, no throw', pick({ PRIVATE_CANARIES: '{not json' }, OWN, '/zz-mail/login'), null);
check('non-array secret: ignored', pick({ PRIVATE_CANARIES: '{"p":"/zz-mail/login"}' }, OWN, '/zz-mail/login'), null);
check('entries without a leading slash are dropped', privateCanaryList(env).some(e => e.p === 'no-leading-slash'), false);
check('type is sanitised', privateCanaryList(env).find(e => e.p === '/zz-bad-type').type, 'droptablex');

check('exact path traps on our zone', kind(pick(env, OWN, '/zz-mail/login')), 'test_owa_look');
check('exact path is case-insensitive', kind(pick(env, OWN, '/ZZ-Mail/Login')), 'test_owa_look');
check('exact path does not prefix-match', pick(env, OWN, '/zz-mail/login/more'), null);
check('prefix entry traps below it', kind(pick(env, OWN, '/zz-disc/autod.json')), 'test_disc');
check('prefix entry traps its bare dir', kind(pick(env, OWN, '/zz-disc')), 'test_disc');
check('encoded path is decoded', kind(pick(env, OWN, '/zz%2Dmail/login')), 'test_owa_look');
check('encoded path is marked', pick(env, OWN, '/zz%2Dmail/login').encoded_path, true);
check('CVE carried for the trap store', pick(env, OWN, '/zz-mail/login').cve, 'CVE-2021-26855');
check('marked private', pick(env, OWN, '/zz-mail/login').private, true);

check('exploit marker in the query flags exploit', pick(env, OWN, '/zz-disc/a.json', '?x=a@zz.test').exploit_path, true);
check('no marker: not exploit', pick(env, OWN, '/zz-disc/a.json', '?x=1').exploit_path, undefined);
check('exploit entry is exploit', pick(env, OWN, '/zz-x/run').exploit_path, true);

check('host-scoped entry traps only its host', kind(pick(env, 'zz-decoy.dugganusa.com', '/anything')), 'test_decoy_host');
check('host-scoped entry stays off other hosts', pick(env, OWN, '/anything'), null);

// A customer zone may run the real product: never there unless they opt in.
check('customer zone: off by default', pick(env, 'shop.example.com', '/zz-mail/login'), null);
check('customer zone: opt-in honoured', kind(pick({ ...env, APPLIANCE_CANARIES: 'true' }, 'shop.example.com', '/zz-mail/login')), 'test_owa_look');
check('APPLIANCE_CANARIES=false: off on our zone too', pick({ ...env, APPLIANCE_CANARIES: 'false' }, OWN, '/zz-mail/login'), null);

// EARN THE BAN.
const req = (method) => ({ method });
const look = pick(env, OWN, '/zz-mail/login');
const disc = pick(env, OWN, '/zz-disc/a.json');
const t0 = 1_000_000;
check('one GET is a look', privateCanaryEarned(req('GET'), '198.51.100.7', look, false, t0), null);
check('the same canary again is still a look', privateCanaryEarned(req('GET'), '198.51.100.7', look, false, t0 + 1000), null);
check('a second DISTINCT canary is walked', privateCanaryEarned(req('GET'), '198.51.100.7', disc, false, t0 + 2000), 'walked');
check('walk window expires', (privateCanaryEarned(req('GET'), '198.51.100.8', look, false, t0),
  privateCanaryEarned(req('GET'), '198.51.100.8', disc, false, t0 + 11 * 60 * 1000)), null);
check('POST submits', privateCanaryEarned(req('POST'), '198.51.100.9', look, false, t0), 'submit');
check('exploit marker earns', privateCanaryEarned(req('GET'), '198.51.100.10', pick(env, OWN, '/zz-x/run'), false, t0), 'exploit');
check('induced never earns, even a POST', privateCanaryEarned(req('POST'), '198.51.100.11', look, true, t0), null);
check('induced looks do not count toward walked', (privateCanaryEarned(req('GET'), '198.51.100.12', look, true, t0),
  privateCanaryEarned(req('GET'), '198.51.100.12', disc, false, t0 + 1000)), null);
check('a public canary never takes this path', privateCanaryEarned(req('POST'), '198.51.100.13', { type: 'config_probe' }, false, t0), null);

const autod = pick(env, OWN, '/zz-ad/autod.xml');
check('exploit-only: a POST (a phone asking for settings) never earns', privateCanaryEarned(req('POST'), '198.51.100.20', autod, false, t0), null);
check('exploit-only: never counts toward walked', (privateCanaryEarned(req('GET'), '198.51.100.21', autod, false, t0),
  privateCanaryEarned(req('GET'), '198.51.100.21', look, false, t0 + 1000)), null);
check('exploit-only: the exploit marker still earns', privateCanaryEarned(req('GET'), '198.51.100.22',
  pick(env, OWN, '/zz-ad/a.json', '?@evil.test/x'), false, t0), 'exploit');

// Decoys look like the product and never ask for more than a form.
const owa = owaResponse();
check('owa decoy is 200 html', [owa.status, owa.headers.get('content-type')], [200, 'text/html; charset=utf-8']);
check('owa decoy says IIS', owa.headers.get('server'), 'Microsoft-IIS/10.0');
check('adfs decoy is 200', adfsResponse().status, 200);
check('ms_401 is a Negotiate 401', [ms401Response().status, ms401Response().headers.get('www-authenticate')], [401, 'Negotiate']);

// The list must never leak through a feed record or the repo.
const idx = slice('async function indexHoneypotHit', 'honeypot_meta: {');
check('feed description hides a private path', /canary\.private \?/.test(idx) && /private canary/.test(idx), true);
check('references are empty for a private canary', /references: canary\.private \? \[\]/.test(src), true);
check('honeypot_meta.path is redacted for a private canary', /path: canary\.private \? `\[private:\$\{canary\.type\}\]`/.test(src), true);
check('no private list file in the repo', existsSync(new URL('./private-canaries.json', import.meta.url)), false);
check('.gitignore keeps a local list out', readFileSync(new URL('./.gitignore', import.meta.url), 'utf8').includes('private-canaries'), true);

// Security review of 2.41.0 (three findings), pinned on the shipped source.
const dispatch = slice('const resolvedCanary =', 'const canary = privateWatch');
check('#3 public canaries match first; private is the last resort',
  dispatch.indexOf('getCanary(path)') < dispatch.indexOf('getPrivateCanary(') && dispatch.indexOf('getApplianceCanary(path)') < dispatch.indexOf('getPrivateCanary('), true);
check("#1 a no-decoy private entry is watched, not answered (no made-up 404)",
  /privateWatch = resolvedCanary && resolvedCanary\.private && resolvedCanary\.fake === 'none'/.test(src) &&
  !/canary\.private && canary\.fake === 'none'\) return new Response/.test(src), true);
const handler = slice('function handlePrivateCanary', '\n}\n');
check('#2 an induced exploit-shaped hit is kept below the floor, not dropped', /\(!induced \|\| canary\.exploit_path\)/.test(handler), true);
check('#2 an induced request still never earns a ban', privateCanaryEarned(req('GET'), '198.51.100.30', pick(env, OWN, '/zz-x/run'), true, t0), null);

// Security review of 2.41.1 (two findings).
check('#2.1 an exploit-shaped request on a watched path never reaches the origin with its payload',
  /const stripPayload = !!\(privateWatch && privateWatch\.exploit_path\)/.test(src) &&
  /stripPayload\s*\?[\s\S]{0,200}u\.search = ''[\s\S]{0,200}method: 'GET'/.test(src), true);
check('#2.2 a secret-file probe keeps precedence over the private watch',
  /fake === 'none' &&\s*!\(applianceCanariesEnabled\(env, hostname\) && getSecretProbe\(path\)\)/.test(src), true);

// 2.42.0 look counter: a counter, never an identity.
const looker = slice('function reportPrivateLook', '\n}\n');
check('look report carries type, host, induced, exploit only',
  /body: JSON\.stringify\(\{ kind: 'canary-look', type: canary\.type, host, induced: !!induced, exploit: !!canary\.exploit_path \}\)/.test(looker), true);
check('look report never sends the address, UA or path',
  !/cf-connecting-ip|user-agent'\)|pathname|\bip\b/.test(looker.replace(/'User-Agent': SHIELD_UA/, '')), true);
check('every look is reported', /reportPrivateLook\(env, request, ctx, canary, induced\);/.test(src), true);

// 2.44.0: PRIVATE_CANARIES_EXTRA, a second list in the same shape, appended after the first.
{
  const extra = JSON.stringify([{ p: '/', prefix: true, host: 'zz-other.dugganusa.com', type: 'test_extra_host', fake: 'owa' }]);
  const both = { PRIVATE_CANARIES: LIST, PRIVATE_CANARIES_EXTRA: extra };
  check('extra list: its entry traps on its host', kind(pick(both, 'zz-other.dugganusa.com', '/anything')), 'test_extra_host');
  check('extra list: the first list still traps', kind(pick(both, OWN, '/zz-mail/login')), 'test_owa_look');
  check('extra list alone works', kind(pick({ PRIVATE_CANARIES_EXTRA: extra }, 'zz-other.dugganusa.com', '/x')), 'test_extra_host');
  check('extra list: a host entry does not leak to other hosts', pick(both, OWN, '/anything'), null);
  check('malformed extra drops only itself', kind(pick({ PRIVATE_CANARIES: LIST, PRIVATE_CANARIES_EXTRA: '{bad' }, OWN, '/zz-mail/login')), 'test_owa_look');
  check('malformed first list drops only itself', kind(pick({ PRIVATE_CANARIES: '{bad', PRIVATE_CANARIES_EXTRA: extra }, 'zz-other.dugganusa.com', '/x')), 'test_extra_host');
  const n1 = privateCanaryList({ PRIVATE_CANARIES: LIST }).length;
  const hit = pick(both, 'zz-other.dugganusa.com', '/x');
  check('extra entries get their own entry index (walk counting stays distinct)', hit.entry, n1);
  check('changing only the extra list refreshes the cache',
    kind(pick({ PRIVATE_CANARIES: LIST, PRIVATE_CANARIES_EXTRA: '[]' }, 'zz-other.dugganusa.com', '/x')), null);
  const big = JSON.stringify(Array.from({ length: 400 }, (_, i) => ({ p: `/zz-${i}`, type: 't' })));
  check('combined list is still capped', privateCanaryList({ PRIVATE_CANARIES: big, PRIVATE_CANARIES_EXTRA: extra }).length, 300);
}

console.log(`\n${pass} passed, ${fail} failed`);
if (fail) process.exit(1);
