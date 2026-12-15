/** Deploy-file canaries (2.47.0). Runs the shipped code from src/worker.js, not a copy. */
import { readFileSync } from 'node:fs';
const src = readFileSync(new URL('./src/worker.js', import.meta.url), 'utf8');
const toml = readFileSync(new URL('./wrangler.toml', import.meta.url), 'utf8');
const a = src.indexOf('const CANARY_PATHS'), b = src.indexOf('function honeypotResponse', a);
const m = await import('data:text/javascript,' + encodeURIComponent(src.slice(a, b) +
  '\nexport { getCanary, getApplianceCanary, getSecretProbe, applianceCanariesEnabled, FAKE_RESPONSES };'));
let pass = 0, fail = 0;
const check = (name, got, want) => { const ok = got === want; ok ? pass++ : fail++;
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok ? '' : `  (got ${got}, want ${want})`}`); };
const pick = (host, p, env = {}) => m.getCanary(p) || (m.applianceCanariesEnabled(env, host) ? m.getApplianceCanary(p) : null);
const FILES = ['/docker-compose.yml', '/.gitlab-ci.yml', '/.circleci/config.yml', '/buildspec.yml', '/azure-pipelines.yml',
  '/terraform.tfstate', '/terraform.tfstate.backup'];
const patterns = [...toml.matchAll(/pattern = "docs\.dugganusa\.com(\/[^"]*)"/g)].map((x) => x[1]);
const routed = (p) => patterns.some((r) => (r.endsWith('*') ? p.startsWith(r.slice(0, -1)) : p === r));
for (const p of FILES) {
  check(`own zone traps ${p}`, pick('docs.dugganusa.com', p)?.type, 'deploy_file_probe');
  check(`customer zone does not trap ${p}`, pick('www.customer.example', p), null);
  check(`docs route covers ${p}`, routed(p), true);
}
check('encoded path is marked', pick('docs.dugganusa.com', '/docker%2dcompose.yml')?.encoded_path, true);
for (const p of ['/', '/docs/docker-compose.yml', '/docker-compose.yml.html', '/research/peer-intake-safety/', '/llms.txt', '/changelog/', '/terraform/']) {
  check(`real path passes ${p}`, pick('docs.dugganusa.com', p), null);
  check(`docs reader never enters the Worker ${p}`, routed(p), false);
}
check('no catch-all on docs', patterns.some((r) => r === '/*' || r === '*'), false);
for (const p of ['/credentials.json', '/.npmrc', '/.docker/config.json']) check(`credential file stays a plain 404 ${p}`, !!m.getSecretProbe(p) && !pick('docs.dugganusa.com', p), true);
check('decoy holds no credential shape', /AKIA|sk_live|ghp_|-----BEGIN|password"?\s*[:=]/i.test(String(m.FAKE_RESPONSES.agent_config())), false);
console.log(`\n${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
