/**
 * Test the operator extension point (2.44.0): the public build's src/ext.js is a no-op, and the
 * Worker's calls into it are placed and guarded so that an absent or failing extension changes nothing.
 *
 *   node test-ext-hook.mjs
 */
import { readFileSync } from 'node:fs';
import * as ext from './src/ext.js';

const src = readFileSync(new URL('./src/worker.js', import.meta.url), 'utf8');
let pass = 0, fail = 0;
const check = (name, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  ok ? pass++ : fail++;
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok ? '' : `  (got ${JSON.stringify(got)}, want ${JSON.stringify(want)})`}`);
};
const hf = src.slice(src.indexOf('async function handleFetch'), src.indexOf('function archiveKey'));

// 1. The shipped extension does nothing.
check('wantsPath is false for any path', ['/', '/anything/', '/.git/config'].map((p) => ext.wantsPath(p, {})), [false, false, false]);
check('route answers null', await ext.route({}), null);
check('respond answers null', ext.respond({}), null);
check('tellExtra adds nothing', ext.tellExtra({}), null);
check('decoyResponse answers null', await ext.decoyResponse({}), null);
check('observe, onCanaryIndexed, decorateDecoy return nothing', [ext.observe({}), ext.onCanaryIndexed({}), ext.decorateDecoy({})], [undefined, undefined, undefined]);
check('the no-op imports nothing', /^\s*import\s/m.test(readFileSync(new URL('./src/ext.js', import.meta.url), 'utf8')), false);

// 2. Placement and guards in the Worker.
check('worker loads the extension point once, with an inline no-op fallback', /extLoaded = await import\('\.\/ext\.js'\); \} catch \{ extLoaded = EXT_NOOP; \}/.test(src) && /const ext = await loadExt\(\);/.test(hf), true);
check('no static import (the file still evaluates on its own)', /^import\s/m.test(src), false);
check('route is asked only when wantsPath says so, never for crawlers or verified bots',
  /if \(honeypotsEnabled && !verifiedCrawler && !cfVerifiedBot\(cf\) && ip && ext\.wantsPath\(path, env\)\) \{\s*extCanary = await ext\.route/.test(hf), true);
check('route failure means no claim', /\} catch \{ extCanary = null; \}/.test(hf), true);
check('a claimed path is answered before any tell or index', hf.indexOf('if (canary.ext) {') > -1 && hf.indexOf('if (canary.ext) {') < hf.indexOf('bodyTell('), true);
check('a claimed path with no answer is a plain 404, not a decoy', /return r \|\| new Response\('Not found', \{ status: 404 \}\);/.test(hf), true);
check('observe is guarded and skips crawlers and verified bots', /if \(ip && !verifiedCrawler && !cfVerifiedBot\(cf\)\) \{\s*try \{ ext\.observe/.test(hf), true);
check('onCanaryIndexed runs after the verdict and cannot stop the fast block', /try \{ ext\.onCanaryIndexed\([^)]*verdict[^)]*\); \} catch \{[^}]*\}\s*return fastBlock \? recordCanaryBlock/.test(hf), true);
check('decorateDecoy never touches a private canary', /if \(!canary\.private\) \{ try \{ ext\.decorateDecoy/.test(hf), true);
check('an extension-answered decoy with no answer is a plain 404', /if \(!decoy\) decoy = new Response\('Not found', \{ status: 404 \}\);/.test(hf), true);
check('only a private entry with fake ext asks the extension for a decoy', /if \(canary\.private && canary\.fake === 'ext'\) \{/.test(hf), true);
check('decoyResponse failure falls back, never throws', /\} catch \{ decoy = null; \}/.test(hf), true);
check('helpers object exists', /const EXT_HELPERS = \{/.test(src), true);

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
