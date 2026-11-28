// test-block-page.mjs — the 2.37.0 block page, extracted from the shipped worker like the other suites.
// A browser gets a static, escaped page with a mailto way out; every other client keeps the JSON keys.
import { readFileSync } from 'node:fs';
const src = readFileSync(new URL('./src/worker.js', import.meta.url), 'utf8');
const a = src.indexOf('// BLOCK PAGE (2.37.0)'), b = src.indexOf('// HONEYPOT CANARIES', a);
const s1 = src.indexOf('function sweepResponse('), s2 = src.indexOf('\n}\n', s1) + 3;
if (a < 0 || b < 0 || s1 < 0) throw new Error('block page or sweepResponse not found in worker.js');
const code = "const DUGGANUSA_API = 'https://analytics.dugganusa.com/api/v1';\n" + src.slice(a, b) + src.slice(s1, s2) +
  '\nexport { blockedResponse, sweepResponse, blockContact, wantsHtml, escHtml, blockPageHtml, blockMailto };';
const m = await import('data:text/javascript,' + encodeURIComponent(code));

let fail = 0;
const test = async (name, fn) => { try { await fn(); console.log('PASS', name); } catch (e) { fail++; console.log('FAIL', name, '-', e.message); } };
const ok = (c, msg) => { if (!c) throw new Error(msg); };
const req = (accept, method = 'GET') => new Request('https://example.com/some/path?q=<script>', { method, headers: accept == null ? {} : { accept } });
const BROWSER = 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8';

await test('browser Accept gets HTML 403 with locked-down headers', async () => {
  const r = m.blockedResponse('203.0.113.7', req(BROWSER), {}, '8e1f00aa11bb22cc-ORD');
  ok(r.status === 403, `status ${r.status}`);
  ok(r.headers.get('content-type').startsWith('text/html'), 'not html');
  ok(/default-src 'none'/.test(r.headers.get('content-security-policy') || ''), 'no CSP');
  ok(r.headers.get('cache-control') === 'no-store', 'cacheable');
  ok(r.headers.get('x-content-type-options') === 'nosniff', 'no nosniff');
  ok(r.headers.get('x-blocked-reason') === 'ioc-match', 'lost X-Blocked-Reason (verify.sh and the playbook read it)');
  const t = await r.text();
  ok(t.includes('203.0.113.7') && t.includes('8e1f00aa11bb22cc-ORD'), 'IP or Ray ID missing');
  ok(t.includes('href="mailto:butterbot@dugganusa.com?subject='), 'no mailto link');
  ok(!/<script/i.test(t), 'page carries a script');
  ok(!t.includes('/some/path') && !t.includes('q=') , 'page reflects the request path or query');
});

await test('curl, */* and no Accept keep the exact JSON keys', async () => {
  for (const acc of ['*/*', null, 'application/json']) {
    const r = m.blockedResponse('203.0.113.7', req(acc), {}, 'abc');
    ok(r.headers.get('content-type') === 'application/json', `accept=${acc} got ${r.headers.get('content-type')}`);
    const j = JSON.parse(await r.text());
    ok(JSON.stringify(Object.keys(j)) === JSON.stringify(['blocked', 'reason', 'ip', 'feed', 'report', 'protected_by']), 'JSON keys changed');
    ok(j.report.startsWith('mailto:'), 'report still points at the key-gated API');
    ok(!/threat-intel\/enrichment/.test(j.report), 'report is the 401 link');
  }
});

await test('POST with an HTML Accept still gets JSON (only GET/HEAD are pages)', async () => {
  const r = m.blockedResponse('203.0.113.7', req(BROWSER, 'POST'), {}, 'abc');
  ok(r.headers.get('content-type') === 'application/json', 'POST got html');
});

await test('HEAD gets the page headers and no body', async () => {
  const r = m.blockedResponse('203.0.113.7', req(BROWSER, 'HEAD'), {}, 'abc');
  ok(r.headers.get('content-type').startsWith('text/html'), 'HEAD not html');
  ok((await r.text()) === '', 'HEAD has a body');
});

await test('hostile IP and Ray ID values are escaped or dropped', async () => {
  const t = m.blockPageHtml('ioc', '"><img src=x onerror=alert(1)>', '"><script>x</script>', 'butterbot@dugganusa.com');
  ok(!t.includes('<img') && !t.includes('<script>x'), 'unescaped markup');
  ok(!t.includes('Ray ID</dt>'), 'invalid Ray ID was shown');
  const mail = m.blockMailto('a@b.co', 'ioc', '1.2.3.4&cc=evil@x.com', 'r');
  ok(!mail.includes('&cc='), 'IP injected a mailto header');
});

await test('BLOCK_PAGE_CONTACT: plain email accepted, anything else falls back', async () => {
  ok(m.blockContact({ BLOCK_PAGE_CONTACT: 'security@example.org' }) === 'security@example.org', 'valid contact rejected');
  for (const bad of ['', 'nope', 'a@b', 'x@y.com?cc=z@w.com', 'a@b.com\r\nBcc: c@d.com', '"><script>@x.com', 'javascript:alert(1)//@x.com']) {
    ok(m.blockContact({ BLOCK_PAGE_CONTACT: bad }) === 'butterbot@dugganusa.com', `accepted ${JSON.stringify(bad)}`);
  }
  ok(m.blockContact(undefined) === 'butterbot@dugganusa.com', 'no env');
});

await test('sweep block gets the same treatment, keeps its header and JSON', async () => {
  const h = m.sweepResponse('203.0.113.7', req(BROWSER), {}, 'abc');
  ok(h.status === 403 && h.headers.get('content-type').startsWith('text/html'), 'sweep not html');
  ok(h.headers.get('x-dugganusa-shield') === 'sweep', 'lost sweep header');
  ok((await h.text()).includes('Slow down'), 'wrong page');
  const j = m.sweepResponse('203.0.113.7', req('*/*'), {}, 'abc');
  ok(JSON.parse(await j.text()).error === 'sweep_detected', 'sweep JSON changed');
});

await test('call sites pass request, env and rayId', async () => {
  ok(/return blockedResponse\(ip, request, env, rayId\)/.test(src), 'IOC call site');
  ok(/return sweepResponse\(ip, request, env, rayId\)/.test(src), 'sweep call site');
});

if (fail) { console.log(`\n${fail} failed`); process.exit(1); }
console.log('\nall passed');
