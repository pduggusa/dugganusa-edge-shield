/**
 * 2.47.1: no user agent + a .php path -> scanner 418, our zones by default, customers opt in.
 * Extracts the shipped functions from src/worker.js so the test cannot drift from what runs.
 *   node test-no-ua-php.mjs
 */
import { readFileSync } from 'node:fs';
const src = readFileSync(new URL('./src/worker.js', import.meta.url), 'utf8');
const zl = src.match(/const APPLIANCE_OWN_ZONES = [^;]+;/);
if (!zl) throw new Error('APPLIANCE_OWN_ZONES not found');
const a = src.indexOf('function noUaPhpEnabled'), b = src.indexOf('function scannerResponse', a);
if (a < 0 || b < 0) throw new Error('noUaPhp not found in worker.js');
const mod = await import('data:text/javascript,' + encodeURIComponent(zl[0] + '\n' + src.slice(a, b) + '\nexport { noUaPhp, noUaPhpEnabled };'));
const { noUaPhp } = mod;
let fail = 0;
const check = (name, got, want) => { const ok = got === want; if (!ok) fail++; console.log(`${ok ? 'PASS' : 'FAIL'} ${name}: ${got}`); };
const CHROME = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0 Safari/537.36';
// Our zones, unset: the hunter from 2026-12-21 (no UA, webshell names) gets the teapot.
check('own zone, no UA, /king.php', noUaPhp({}, 'analytics.dugganusa.com', '', '/king.php'), true);
check('own zone, whitespace UA, .PHP', noUaPhp({}, 'dugganusa.com', '   ', '/wp-content/plugins/x/wp_filemanager.PHP'), true);
// Never: a real user agent, or a non-PHP path.
check('own zone, browser UA, .php', noUaPhp({}, 'dugganusa.com', CHROME, '/king.php'), false);
check('own zone, curl UA, .php', noUaPhp({}, 'dugganusa.com', 'curl/8.7.1', '/x.php'), false);
check('own zone, no UA, feed CSV', noUaPhp({}, 'analytics.dugganusa.com', '', '/api/v1/stix-feed/ips.csv'), false);
check('own zone, no UA, TAXII', noUaPhp({}, 'analytics.dugganusa.com', '', '/taxii2/collections/'), false);
check('own zone, no UA, .php in the middle', noUaPhp({}, 'dugganusa.com', '', '/a.php/info'), false);
// Customers: off unless they opt in; "false" turns it off everywhere.
check('customer zone, unset', noUaPhp({}, 'shop.example.com', '', '/wp-cron.php'), false);
check('customer zone, opted in', noUaPhp({ NO_UA_PHP_418: 'true' }, 'shop.example.com', '', '/wp-cron.php'), true);
check('own zone, turned off', noUaPhp({ NO_UA_PHP_418: 'false' }, 'dugganusa.com', '', '/king.php'), false);
// Lookalike host must not borrow our scope.
check('lookalike host', noUaPhp({}, 'notdugganusa.com', '', '/king.php'), false);
if (fail) { console.error(`${fail} failed`); process.exit(1); }
console.log('all passed');
