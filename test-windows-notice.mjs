// The Windows note is a message, never a block: only Windows sees it, "Continue anyway" always closes it.
import fs from 'node:fs';
import vm from 'node:vm';
const src = fs.readFileSync(new URL('./src/worker.js', import.meta.url), 'utf8');
const m = src.match(/const WINDOWS_NOTICE_HTML =([\s\S]*?<\/script>');?\n/) || src.match(/const WINDOWS_NOTICE_HTML =([\s\S]*?<\/script>';)/);
const html = vm.runInNewContext(m[1].replace(/;\s*$/, ''));
const code = html.replace(/^<script[^>]*>/, '').replace(/<\/script>$/, '');
let pass = 0, fail = 0; const ok = (n, c) => { c ? pass++ : fail++; console.log((c ? 'PASS  ' : 'FAIL  ') + n); };
function visit(ua, { store = {}, webdriver = false, noStore = false } = {}) {
  const on = {}, btnOn = {}, shown = [];
  const btn = { focus() {}, addEventListener: (k, f) => { btnOn[k] = f; } };
  const div = { style: {}, setAttribute() {}, addEventListener: (k, f) => { on[k] = f; }, querySelector: () => btn, remove() { shown.length = 0; } };
  const win = {}; win.top = win;
  const ls = { getItem: (k) => { if (noStore) throw new Error('blocked'); return store[k] ?? null; }, setItem: (k, v) => { if (noStore) throw new Error('blocked'); store[k] = v; } };
  const document = { activeElement: null, documentElement: { style: { overflow: '' } }, createElement: () => div, body: { appendChild: (x) => shown.push(x) } };
  vm.runInNewContext(code, { navigator: { userAgent: ua, webdriver }, window: win, localStorage: ls, document, Date, String });
  return { shown, div, btnOn, on, store, document };
}
const WIN = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/150.0 Safari/537.36';
let v = visit(WIN);
ok('Windows sees it', v.shown.length === 1);
ok('it offers Continue anyway', /Continue anyway/.test(v.div.innerHTML));
ok('it recommends Mac, Linux and Opera', /Mac or Linux/.test(v.div.innerHTML) && /Opera/.test(v.div.innerHTML));
v.btnOn.click(); ok('Continue anyway closes it and page scrolls again', v.shown.length === 0 && v.document.documentElement.style.overflow === '');
ok('it stays closed on the next visit', visit(WIN, { store: v.store }).shown.length === 0);
v = visit(WIN); v.on.keydown({ key: 'Escape' }); ok('Escape closes it', v.shown.length === 0);
v = visit(WIN, { noStore: true }); v.btnOn.click(); ok('works with storage blocked', v.shown.length === 0);
for (const [n, ua] of [['Mac', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)'], ['Linux', 'Mozilla/5.0 (X11; Linux x86_64)'], ['iPhone', 'Mozilla/5.0 (iPhone; CPU iPhone OS 27_3 like Mac OS X)'], ['Googlebot', 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)']]) ok(n + ' does not see it', visit(ua).shown.length === 0);
ok('script has no early closing tag', !/<\/script/i.test(code));
console.log(`\n${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
