/** A canary record must be earned: an induced request gets the decoy and never reaches the feed. Drives the whole shipped Worker. */
import { readFileSync } from 'node:fs';
const src = readFileSync(new URL('./src/worker.js', import.meta.url), 'utf8')
  .replace(/from '\.\/ext\.js'/g, `from '${new URL('./src/ext.js', import.meta.url).href}'`)
  .replace(/from "\.\/ext\.js"/g, `from "${new URL('./src/ext.js', import.meta.url).href}"`);
const { writeFileSync, rmSync } = await import('node:fs');
const tmp = new URL(`./src/.earned-${process.pid}.mjs`, import.meta.url); writeFileSync(tmp, src);
let worker; try { worker = (await import(tmp.href)).default; } finally { rmSync(tmp); }
const say = console.log; console.log = () => {};
let records = 0, origin = 0;
globalThis.caches = { default: { match: async () => undefined, put: async () => {} } };
globalThis.fetch = async (i, init) => { const u = new URL((i instanceof Request ? i : new Request(i, init)).url);
  if (u.pathname.endsWith('/threat-intel/honeypot')) { records++; return Response.json({ success: true, indexed: 'x' }); }
  if (u.pathname.endsWith('.csv')) return new Response('ip,confidence\n203.0.113.9,95\n');
  if (u.pathname.startsWith('/api/v1/feed/')) return new Response('{}');
  origin++; return new Response('origin'); };
let pass = 0, fail = 0, n = 10;
const hit = async (path, headers = {}, init = {}) => { records = 0; const wait = [];
  const req = new Request('https://www.dugganusa.com' + path, { ...init, headers: { 'cf-connecting-ip': `198.51.100.${n++}`, 'user-agent': 'python-requests/2.31', ...headers } });
  Object.defineProperty(req, 'cf', { value: { asn: 64500, country: 'US', colo: 'TST' } });
  const res = await worker.fetch(req, { DUGGANUSA_API_KEY: 'test', SHIELD_MODE: 'block' }, { waitUntil: (p) => wait.push(p), passThroughOnException() {} });
  for (let i = 0; i < wait.length; i++) await Promise.resolve(wait[i]).catch(() => {}); return { status: res.status, records }; };
const check = (name, got, want) => { const ok = got === want; ok ? pass++ : fail++; say(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok ? '' : ` (got ${got}, want ${want})`}`); };
const chrome = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36';
for (const p of ['/terraform.tfstate', '/wp-login.php', '/.env', '/vpn/index.html']) {
  check(`scanner on ${p} is recorded`, (await hit(p)).records, 1);
  for (const [what, h] of [['image in another site', { 'user-agent': chrome, 'sec-fetch-site': 'cross-site', accept: 'image/avif,image/*' }],
    ['link previewer', { 'user-agent': 'Slackbot-LinkExpanding 1.0' }], ['image in an email', { 'user-agent': chrome, accept: 'image/*' }]]) {
    const r = await hit(p, h); check(`${what} -> ${p} is not recorded`, r.records, 0); check(`${what} -> ${p} still gets the decoy`, r.status, 200); }
}
check('POST by a scanner is recorded', (await hit('/wp-login.php', { 'content-type': 'application/x-www-form-urlencoded' }, { method: 'POST', body: 'log=a&pwd=b' })).records, 1);
check('no trap reached the origin', origin, 0);
say(`\n${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
