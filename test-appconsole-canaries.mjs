/**
 * Test the app-console canaries (Tomcat / JBoss / Zabbix / Nagios / Yii / dbadmin), added
 * 2026-10-28 after measuring our own Cloudflare firewall events: /manager/html was the most
 * probed path we own (508 req/24h) and appeared NOWHERE in this worker.
 *
 * Extracts the shipped code from src/worker.js rather than reimplementing it, same as
 * test-appliance-canaries.mjs, so the test cannot drift from what runs.
 *
 * The cases that matter most are the ones that must NOT trap. A canary on a path a real
 * visitor or our own API uses is not a sensor, it is an outage — see the worker's own note
 * that a canary on /_api/ would break the Wix blog and one on /api/v1/ would hijack analytics.
 *
 *   node test-appconsole-canaries.mjs
 */
import { readFileSync } from 'node:fs';

const src = readFileSync(new URL('./src/worker.js', import.meta.url), 'utf8');
const slice = (from, to) => {
  const a = src.indexOf(from), b = src.indexOf(to, a);
  if (a < 0 || b < 0) throw new Error(`could not locate ${from} in worker.js`);
  return src.slice(a, b);
};

const code = slice('const APPCONSOLE_CANARIES = [', 'function getApplianceCanary(path) {');
const decodeSrc = slice('function safeDecode(path) {', 'function getCanary(path) {');
const { getAppConsoleCanary, getVbulletinRoutestringCanary } =
  new Function(`${decodeSrc}; ${code}; return { getAppConsoleCanary, getVbulletinRoutestringCanary };`)();

const lower = (p) => p.toLowerCase();
const withSlash = (p) => (lower(p).endsWith('/') ? lower(p) : lower(p) + '/');
const hit = (p) => getAppConsoleCanary(lower(p), withSlash(p));

let pass = 0, fail = 0;
const ok = (name, cond) => { if (cond) { pass++; console.log('  ok  ' + name); } else { fail++; console.log('  FAIL ' + name); } };

console.log('\nmust TRAP — measured in our own edge data, 24h to 2026-10-28:');
for (const [p, type] of [
  ['/manager/html', 'tomcat_scan'],              // 508 requests
  ['/manager/status', 'tomcat_scan'],
  ['/manager/text/list', 'tomcat_scan'],
  ['/host-manager/html', 'tomcat_scan'],
  ['/debug/default/view', 'yii_debug_probe'],    // 153
  ['/frontend/web/debug/default/view', 'yii_debug_probe'],  // 83
  ['/zabbix/', 'zabbix_scan'],                   // 112
  ['/zabbix/index.php', 'zabbix_scan'],
  ['/nagios/', 'nagios_scan'],                   // 86
  ['/dbadmin', 'dbadmin_probe'],                 // 82
  ['/jmx-console/', 'jboss_scan'],               // 80
  // Apache OFBiz (2.30.0): CVE-2026-68524 pre-auth RCE and CVE-2026-109928, fixed 2026-11-04. Zero prior requests in 30d of CF logs.
  ['/webtools/control/main', 'ofbiz_scan'],
  ['/webtools/control/ProgramExport', 'ofbiz_scan'],
  ['/webtools/control/forgotPassword/../ProgramExport', 'ofbiz_scan'],   // the public PoC shape for the 2024 OFBiz RCE
  ['/accounting/control/main', 'ofbiz_scan'],
  ['/catalog/control/main', 'ofbiz_scan'],
  ['/ecommerce/control/main', 'ofbiz_scan'],
  ['/partymgr/control/main', 'ofbiz_scan'],
  ['/ordermgr/control/main', 'ofbiz_scan'],
  ['/myportal/control/main', 'ofbiz_scan'],
  // SAP NetWeaver (2.31.0): CVE-2025-42884 KEV 2026-11-20; CVE-2025-31324 Visual Composer; CVE-2020-6287 RECON. Zero prior in 30d.
  ['/irj/portal', 'sap_netweaver_scan'],
  ['/irj/servlet/prt/portal/prtroot/com.sap.portal.navigation.portallauncher.default', 'sap_netweaver_scan'],
  ['/irj', 'sap_netweaver_scan'],
  ['/nwa', 'sap_netweaver_scan'],
  ['/nwa/sysinfo', 'sap_netweaver_scan'],
  ['/developmentserver/metadatauploader', 'sap_netweaver_scan'],   // CVE-2025-31324
  ['/CTC/servlet/ConfigServlet', 'sap_netweaver_scan'],            // CVE-2020-6287 RECON
  ['/ctc/', 'sap_netweaver_scan'],
  ['/webdynpro/dispatcher/sap.com/caf~eu~gp~example~timeoff~wd/ACreate', 'sap_netweaver_scan'],
  ['/sap/bc/gui/sap/its/webgui', 'sap_netweaver_scan'],
  ['/sap/public/info', 'sap_netweaver_scan'],
  ['/sap/opu/odata/sap/', 'sap_netweaver_scan'],
  // vBulletin (2.38.0): CVE-2026-137330 vBulletin2Shell. 21 edge blocks on this exact path 2026-12-03, 0 canary hits.
  ['/ajax/render/contententry_editor', 'vbulletin_scan'],
  ['/Ajax/Render/Contententry_editor/', 'vbulletin_scan'],          // case-varied form seen at our edge 2026-12-03
  ['/ajax/render/widget_php', 'vbulletin_scan'],                    // CVE-2019-16759 (KEV)
  ['/ajax/render/widget_tabbedcontainer_tab_panel', 'vbulletin_scan'],  // CVE-2020-17496 (KEV)
  ['/ajax/render/pagenav', 'vbulletin_scan'],
  ['/ajax/render', 'vbulletin_scan'],                               // prefix entries match the bare directory too                       // CVE-2026-61511
  ['/ajax/api/ad/replaceAdTemplate', 'vbulletin_scan'],             // CVE-2025-48827 family
  // TeamCity (2.38.0): CVE-2026-136858 agent impersonation; CVE-2026-63077 agent polling; CVE-2023-42793 REST.
  ['/app/agents', 'teamcity_scan'],
  ['/app/agents/v1/register', 'teamcity_scan'],
  ['/app/agents/v1/commands/next', 'teamcity_scan'],
  ['/app/rest/server', 'teamcity_scan'],
  ['/app/rest/users/id:1/tokens/RPC2', 'teamcity_scan'],
]) {
  const r = hit(p);
  ok(`${p} -> ${type}`, r && r.type === type && r.fake === 'admin' && !!r.product);
}

console.log('\nmust TRAP case-insensitively (scanners vary case):');
ok('/Manager/HTML', (hit('/Manager/HTML') || {}).type === 'tomcat_scan');
ok('/ZABBIX/', (hit('/ZABBIX/') || {}).type === 'zabbix_scan');
ok('/WebTools/Control/Main', (hit('/WebTools/Control/Main') || {}).type === 'ofbiz_scan');
ok('/IRJ/Portal', (hit('/IRJ/Portal') || {}).type === 'sap_netweaver_scan');
ok('/DevelopmentServer/MetadataUploader', (hit('/DevelopmentServer/MetadataUploader') || {}).type === 'sap_netweaver_scan');

console.log('\nexploit_path marks the exploited routes, not every hit in the family:');
ok('contententry_editor is exploit_path', hit('/ajax/render/contententry_editor').exploit_path === true);
ok('/ajax/render/widget_php is exploit_path', hit('/ajax/render/widget_php').exploit_path === true);
ok('/ajax/render/something_else is NOT exploit_path', hit('/ajax/render/something_else').exploit_path === undefined);
ok('/app/agents/v1/register is exploit_path', hit('/app/agents/v1/register').exploit_path === true);
ok('/app/rest/users/id:1/tokens/RPC2 is exploit_path', hit('/app/rest/users/id:1/tokens/RPC2').exploit_path === true);
ok('/app/rest/server is NOT exploit_path (version fingerprint)', hit('/app/rest/server').exploit_path === undefined);
ok('older families carry no exploit_path', hit('/manager/html').exploit_path === undefined);

console.log('\nvBulletin routestring (query) form:');
for (const q of [
  '?routestring=ajax/render/contententry_editor',
  '?routestring=ajax%2Frender%2Fcontententry_editor',
  '?foo=1&RouteString=/ajax/render/widget_php',
  '?routestring=ajax/api/ad/replaceAdTemplate',
]) {
  const r = getVbulletinRoutestringCanary(q);
  ok(`${q} -> vbulletin_scan`, r && r.type === 'vbulletin_scan' && r.fake === 'admin' && r.routestring === true);
}
ok('routestring contententry_editor is exploit_path',
  getVbulletinRoutestringCanary('?routestring=ajax/render/contententry_editor').exploit_path === true);
for (const q of ['', '?', '?routestring=', '?routestring=forum/general', '?routestring=ajaxrender', '?route=ajax/render/x',
  '?q=routestring=ajax/render/x', '?utm_source=ajax/render/', '?routestring=%E0%A4%A']) {
  ok(`${JSON.stringify(q)} does not trap`, getVbulletinRoutestringCanary(q) === null);
}

console.log('\nmust NOT trap — our own surface and ordinary visitors:');
for (const p of [
  '/', '/blog', '/pricing', '/health', '/llms.txt', '/robots.txt',
  '/api/v1/search/stats', '/api/v1/stix-feed/ips.csv', '/api/v1/mcp',
  '/_api/members/v1/members/my',          // Wix frontend — a canary here breaks the blog
  '/post/one-bug-five-names-and-cisa-filed-it-under-none-of-them',
  '/assets/app.js', '/static/main.css', '/favicon.ico',
  '/management', '/managers', '/manager-report',   // near-misses, not Tomcat
  '/debugging', '/debug', '/debug/',               // bare /debug is NOT a Yii probe
  '/nagios-report', '/zabbixing',
  '/webtool', '/webtoolsx',                        // near-misses
  '/accounting', '/accounting/reports', '/catalog', '/catalog/items', '/ecommerce', '/shop/control-panel',  // ordinary sites use these
  '/control/main', '/admin/control',               // generic: not OFBiz-specific
  '/sap', '/sap/', '/sap-partners', '/sap/careers', '/sapphire',   // bare /sap is ordinary; only bc/public/opu trap
  '/portal', '/portal/irj', '/irjx', '/nwaf', '/nwa-report',       // near-misses
  '/ctcx', '/webdynprox', '/developmentservers',
  '/ajax', '/ajax/', '/ajax/search.php', '/ajaxrender/x', '/ajax/renderer/x',   // bare /ajax is generic
  '/ajax/apix', '/api/ajax/render/x',
  '/app', '/app/', '/app/composer.json', '/app/log_viewer/index', '/app/agentsx', '/app/restful', '/apps/agents/',  // bare /app/ is generic
  '/rest/api/2/serverInfo', '/agents', '/teamcity',
]) {
  ok(`${p} does not trap`, hit(p) === null);
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
