/**
 * DugganUSA Edge Shield
 *
 * Cloudflare Worker that protects your site with DugganUSA's threat feed,
 * scanner detection, geo analytics, and enterprise visitor tagging.
 *
 * Powered by DugganUSA Threat Intelligence API.
 *
 * Deploy: npx wrangler deploy
 * Register: https://analytics.dugganusa.com/stix/register
 *
 * © 2026 DugganUSA LLC — Minnetrista, MN
 */

// ================================================================
// CONFIGURATION — Set via wrangler.toml secrets or dashboard
// ================================================================

const DUGGANUSA_API = 'https://analytics.dugganusa.com/api/v1';
// Full refresh interval is the IOC_REFRESH_MINUTES var (default 60), see loadConfig().
const IOC_RETRY_INTERVAL = 600;    // 10 min retry after a FAILED refresh (was: wait the full hour; 5 min fed the herd)
// Identify the shield on every subrequest. A UA-less request from Cloudflare's shared
// Workers egress is indistinguishable from a scraper — which is how the shield's own
// IOC refresh got 403'd for 96 days (2026-07-01 → 2026-10-05).
const SHIELD_UA = 'DugganUSA-Edge-Shield/2026.10 (+https://analytics.dugganusa.com/stix/register)';

// DugganUSA's OWN properties. A feed-hit report carries `zone` ONLY for these, so a
// customer's hostname never leaves their worker (privacy contract). For anyone else
// running this shield, firstPartyZone() always returns null and nothing is sent.
function firstPartyZone(hostname) {
  const h = String(hostname || '').toLowerCase();
  if (h === 'security.dugganusa.com') return 'security.dugganusa.com';
  if (h === 'aipmsec.com' || h.endsWith('.aipmsec.com')) return 'aipmsec.com';
  if (h === 'dugganusa.com' || h.endsWith('.dugganusa.com')) return 'dugganusa.com';
  return null;
}

// ================================================================
// POLICY CONFIG — every knob is a [vars] entry in wrangler.toml (2.5.0)
// ================================================================
// An ABSENT var falls back to the default below, and the defaults are exactly the
// values this Worker hard-coded before 2.5.0, so an existing deployment with no
// [vars] behaves the way it always did. wrangler.example.toml documents each one.
//
// A var that is present but unparseable also falls back to its default, and says
// so once in Workers Logs. A typo must never silently change the security posture.
const DEFAULT_CONFIG = {
  mode: 'block',               // SHIELD_MODE: "block" enforces, "observe" logs what it WOULD have done
  iocBlocking: true,           // IOC_BLOCKING
  iocMinConfidence: 80,        // IOC_MIN_CONFIDENCE: the customer's dial. 30 = broad, 80 = high precision
  iocFeedDays: 7,              // IOC_FEED_DAYS: feed lookback window
  iocRefreshMinutes: 60,       // IOC_REFRESH_MINUTES: full refresh interval (each refresh = 2 API calls)
  scanner418: true,            // SCANNER_418
  rlAnon: 100,                 // RL_ANON: req/min per anonymous IP (0 disables)
  rlAuth: 500,                 // RL_AUTH: req/min per IP presenting an API key (0 disables)
  // SWEEP detector (2.26.0): path DIVERSITY, not volume. Independent of SHIELD_MODE and
  // observe-by-default, because its false-positive rate on real visitors is unmeasured.
  sweepMode: 'observe',        // SWEEP_MODE: "observe" logs, "block" answers 403, "off" disables
  sweepDistinct: 20,           // SWEEP_DISTINCT: distinct paths inside the window that flag an IP
  sweepSecretShare: 60,        // SWEEP_SECRET_SHARE: percent of those paths that must be secret-shaped
  sweepWindowS: 60,            // SWEEP_WINDOW_S: sliding window, seconds
  feedHitReporting: true,      // FEED_HIT_REPORTING: indicator-only liveness report on a match
  // SCHEMA_INJECT_HOSTS: hosts that get DugganUSA's own Organization LD-JSON. It is OUR
  // record, so this is only ever meaningful on our hosts. Customers set it to "".
  schemaInjectHosts: ['www.dugganusa.com', 'dugganusa.com', 'aipmsec.com'],
  sensorHosts: [],             // SENSOR_HOSTS: never shielded, see isSensorHost()
};

function parseBool(raw, dflt, name, warnings) {
  if (raw === undefined || raw === null || raw === '') return dflt;
  const s = String(raw).trim().toLowerCase();
  if (['true', '1', 'yes', 'on'].includes(s)) return true;
  if (['false', '0', 'no', 'off'].includes(s)) return false;
  warnings.push(`${name}="${raw}" is not a boolean, using default ${dflt}`);
  return dflt;
}

function parseIntRange(raw, dflt, min, max, name, warnings) {
  if (raw === undefined || raw === null || raw === '') return dflt;
  const s = String(raw).trim();
  const n = /^\d+$/.test(s) ? parseInt(s, 10) : NaN;
  if (!Number.isFinite(n) || n < min || n > max) {
    warnings.push(`${name}="${raw}" is not an integer in ${min}..${max}, using default ${dflt}`);
    return dflt;
  }
  return n;
}

// Comma- or whitespace-separated host list. ABSENT → default; "" → explicitly none.
function parseList(raw, dflt) {
  if (raw === undefined || raw === null) return dflt;
  return String(raw).split(/[\s,]+/).map(s => s.trim().toLowerCase()).filter(Boolean);
}

function loadConfig(env) {
  const e = env || {};
  const warnings = [];
  const d = DEFAULT_CONFIG;

  let mode = d.mode;
  if (e.SHIELD_MODE !== undefined && e.SHIELD_MODE !== null && e.SHIELD_MODE !== '') {
    const m = String(e.SHIELD_MODE).trim().toLowerCase();
    if (m === 'block' || m === 'observe') mode = m;
    else if (m === 'log-only' || m === 'log') mode = 'observe';
    else warnings.push(`SHIELD_MODE="${e.SHIELD_MODE}" is not "block" or "observe", using default ${d.mode}`);
  }

  let sweepMode = d.sweepMode;
  if (e.SWEEP_MODE !== undefined && e.SWEEP_MODE !== null && e.SWEEP_MODE !== '') {
    const m = String(e.SWEEP_MODE).trim().toLowerCase();
    if (m === 'observe' || m === 'block' || m === 'off') sweepMode = m;
    else warnings.push(`SWEEP_MODE="${e.SWEEP_MODE}" is not "observe", "block" or "off", using default ${d.sweepMode}`);
  }

  return {
    mode,
    observe: mode === 'observe',
    sweepMode,
    sweepDistinct: parseIntRange(e.SWEEP_DISTINCT, d.sweepDistinct, 5, 1000, 'SWEEP_DISTINCT', warnings),
    sweepSecretShare: parseIntRange(e.SWEEP_SECRET_SHARE, d.sweepSecretShare, 0, 100, 'SWEEP_SECRET_SHARE', warnings),
    sweepWindowS: parseIntRange(e.SWEEP_WINDOW_S, d.sweepWindowS, 10, 600, 'SWEEP_WINDOW_S', warnings),
    iocBlocking: parseBool(e.IOC_BLOCKING, d.iocBlocking, 'IOC_BLOCKING', warnings),
    iocMinConfidence: parseIntRange(e.IOC_MIN_CONFIDENCE, d.iocMinConfidence, 0, 100, 'IOC_MIN_CONFIDENCE', warnings),
    iocFeedDays: parseIntRange(e.IOC_FEED_DAYS, d.iocFeedDays, 1, 90, 'IOC_FEED_DAYS', warnings),
    iocRefreshMinutes: parseIntRange(e.IOC_REFRESH_MINUTES, d.iocRefreshMinutes, 5, 1440, 'IOC_REFRESH_MINUTES', warnings),
    scanner418: parseBool(e.SCANNER_418, d.scanner418, 'SCANNER_418', warnings),
    rlAnon: parseIntRange(e.RL_ANON, d.rlAnon, 0, 1000000, 'RL_ANON', warnings),
    rlAuth: parseIntRange(e.RL_AUTH, d.rlAuth, 0, 1000000, 'RL_AUTH', warnings),
    feedHitReporting: parseBool(e.FEED_HIT_REPORTING, d.feedHitReporting, 'FEED_HIT_REPORTING', warnings),
    schemaInjectHosts: parseList(e.SCHEMA_INJECT_HOSTS, d.schemaInjectHosts),
    sensorHosts: parseList(e.SENSOR_HOSTS, d.sensorHosts),
    warnings,
  };
}

// `env` is the same object for every request an isolate serves, so parse it once.
const configCache = new WeakMap();
function getConfig(env) {
  if (!env || typeof env !== 'object') return loadConfig({});
  let cfg = configCache.get(env);
  if (!cfg) {
    cfg = loadConfig(env);
    for (const w of cfg.warnings) console.log(`config: ${w}`);
    configCache.set(env, cfg);
  }
  return cfg;
}

// SENSOR hosts are never shielded. A honeypot, research box or telemetry endpoint
// exists to see raw traffic: scanners, probes, IOC-listed IPs. A shield in front of
// it 418s and 403s exactly what it is there to observe. Routing is the first guard
// (no catch-all route on a sensor); this is the second, for the day someone adds
// one anyway. Entries are exact hosts or "*.example.com" (subdomains only).
function isSensorHost(hostname, cfg) {
  const h = String(hostname || '').toLowerCase();
  return cfg.sensorHosts.some(s => s.startsWith('*.') ? h.endsWith(s.slice(1)) : h === s);
}

// Observe mode records every decision it did NOT enforce. Evidence is never
// discarded just because enforcement is off; that is the whole point of a trial.
// This lands in the operator's OWN Workers Logs, on their own account.
function logObserved(would, ip, hostname, path, rayId) {
  console.log(JSON.stringify({ shield: 'observe', would, ip, host: hostname, path, ray: rayId || null }));
}

// ================================================================
// ORIGIN EDGE SECRET (2.14.0) — DugganUSA-only; customer deployments leave it unset
// ================================================================
// The origin behind this worker can only trust cf-connecting-ip if it can tell that a
// request really came through our edge: its public FQDN can be found and hit directly,
// with a forged Host AND a forged cf-connecting-ip. So every request this worker forwards
// to one of OUR origins carries `x-dugganusa-edge: <ORIGIN_EDGE_SECRET>` (a wrangler
// secret, never in wrangler.toml or code), and the origin compares it in constant time.
//
// Scoped to ORIGIN_EDGE_HOSTS (default: analytics.dugganusa.com), so the secret never goes
// to a third-party origin (www/apex are Wix). A client-supplied copy of the header is
// stripped on every forward, everywhere. Secret unset: nothing is sent, and a config
// warning is logged once per isolate (only for a listed host, so customers never see it).
const ORIGIN_EDGE_HEADER = 'x-dugganusa-edge';
const DEFAULT_ORIGIN_EDGE_HOSTS = ['analytics.dugganusa.com'];
let originEdgeWarned = false;

function originEdgeHosts(env) {
  const raw = env && env.ORIGIN_EDGE_HOSTS;
  if (typeof raw !== 'string' || !raw.trim()) return DEFAULT_ORIGIN_EDGE_HOSTS;
  return raw.split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
}

// Mutates a Headers object bound for origin. Returns true when it changed anything.
function applyOriginEdge(headers, env, hostname) {
  const had = headers.has(ORIGIN_EDGE_HEADER);
  headers.delete(ORIGIN_EDGE_HEADER);
  const h = String(hostname || '').toLowerCase();
  if (!originEdgeHosts(env).includes(h)) return had;
  const secret = env && typeof env.ORIGIN_EDGE_SECRET === 'string' ? env.ORIGIN_EDGE_SECRET : '';
  if (!secret) {
    if (!originEdgeWarned) {
      originEdgeWarned = true;
      console.log(JSON.stringify({ shield: 'config', warning: 'ORIGIN_EDGE_SECRET unset: origin cannot verify edge requests', host: h }));
    }
    return had;
  }
  headers.set(ORIGIN_EDGE_HEADER, secret);
  return true;
}

// For pass-through fetches that forward the original request unchanged.
function withOriginEdge(request, env, hostname) {
  const headers = new Headers(request.headers);
  return applyOriginEdge(headers, env, hostname) ? new Request(request, { headers }) : request;
}

// The Worker's OWN calls to the DugganUSA API (2.39.0): the feed pull, the honeypot and trap ingest,
// feed-hit reports and harvested-path observations. They carried the API key but not the edge proof,
// so the origin counted them as "cf-connecting-ip present, no edge secret" (about 30% of its requests)
// and could not turn enforcement on. Same rule as a forwarded request: the secret goes only to a host
// listed in ORIGIN_EDGE_HOSTS, so a customer deployment (host not listed, secret unset) sends nothing.
// Returns a NEW plain object; `base` is not modified.
function ownApiHeaders(env, base) {
  const out = { ...base };
  const h = new Headers();
  applyOriginEdge(h, env, new URL(DUGGANUSA_API).hostname);
  if (h.has(ORIGIN_EDGE_HEADER)) out[ORIGIN_EDGE_HEADER] = h.get(ORIGIN_EDGE_HEADER);
  return out;
}
// END ORIGIN EDGE SECRET

// ============================================================
// PATH ORIGINS (2.19.0) — send chosen paths to a different origin. Default: none.
// ============================================================
// PATH_ORIGINS = "dugganusa.com/post/=>https://analytics.dugganusa.com/render/post/"
// (comma-separated "host/prefix=>https://target/prefix" pairs). The shield runs FIRST on the
// original request (scanners, IOC feed, honeypots, rate limits); only then is the origin
// fetch re-aimed: target + the rest of the path + the original query string.
// Safety: a target host must be listed in ORIGIN_EDGE_HOSTS (our own origins). Anything else
// is ignored with a one-time config warning, so a typo can never turn the shield into an open
// proxy. Built for a hosted site builder that owns the www hostname at the edge: the apex,
// which you do own, can serve those pages from your own renderer while the builder stays the
// content backend.
let pathOriginsWarned = false;
function parsePathOrigins(env) {
  const raw = env && typeof env.PATH_ORIGINS === 'string' ? env.PATH_ORIGINS.trim() : '';
  if (!raw) return [];
  const allowed = originEdgeHosts(env);
  const out = [];
  for (const pair of raw.split(',')) {
    const m = pair.trim().match(/^([a-z0-9.-]+)(\/[^\s=]*)=>(https:\/\/[^\s]+)$/i);
    let target = null;
    try { target = m ? new URL(m[3]) : null; } catch (_) { target = null; }
    if (!m || !target || !allowed.includes(target.hostname.toLowerCase())) {
      if (!pathOriginsWarned) { pathOriginsWarned = true; console.log(JSON.stringify({ config: 'PATH_ORIGINS entry ignored (format host/prefix=>https://origin/prefix, origin must be in ORIGIN_EDGE_HOSTS)', entry: pair.trim().slice(0, 120) })); }
      continue;
    }
    out.push({ host: m[1].toLowerCase(), prefix: m[2], target: m[3] });
  }
  return out;
}
// The re-aimed URL for this request, or null when no mapping applies.
function pathOriginFor(env, url) {
  for (const po of parsePathOrigins(env)) {
    if (url.hostname.toLowerCase() !== po.host) continue;
    // A prefix ending in "/" maps the paths under it (not the bare prefix); any other prefix is
    // an exact path (e.g. "dugganusa.com/sitemap.xml").
    const hit = po.prefix.endsWith('/')
      ? url.pathname.startsWith(po.prefix) && url.pathname.length > po.prefix.length
      : url.pathname === po.prefix;
    if (hit) return new URL(po.target + url.pathname.slice(po.prefix.length) + url.search);
  }
  return null;
}
// END PATH ORIGINS

// ================================================================
// KNOWN SCANNER SIGNATURES
// ================================================================

const SCANNER_UA = [
  'leakix', 'censys', 'zgrab', 'masscan', 'nuclei', 'httpx',
  'gobuster', 'dirbuster', 'nikto', 'sqlmap', 'nmap', 'wpscan',
  'burpsuite', 'zap', 'acunetix', 'nessus', 'qualys', 'openvas',
  'shodan', 'binaryedge', 'onyphe', 'netcraft'
];

const SCANNER_ORGS = [
  'leakix', 'censys', 'shadowserver', 'internet-measurement',
  'stretchoid', 'binaryedge', 'shodan', 'onyphe'
];

// SASE/SSE proxies — these are NOT scanners or competitors.
// Enterprise users behind these proxies are CUSTOMERS, not threats.
// A request from Zscaler is an employee at a Fortune 500, not Zscaler itself.
const SASE_PROXY_ORGS = [
  'zscaler', 'netskope', 'palo alto', 'prisma', 'cloudflare warp',
  'cisco umbrella', 'forcepoint', 'iboss', 'menlo security',
  'skyhigh security', 'cato networks', 'versa networks'
];

// ================================================================
// VERIFIED CRAWLERS — the allowlist that has to survive to the edge
// ================================================================
//
// 2026-08-16: measuring the shield showed it refusing self-identifying,
// legitimate crawlers — Meta's crawler 332 times across 112 hosts while it was
// fetching our sitemap and article pages, plus Amazon's, Google's and Yandex's.
// We HAD a known-good bot allowlist. It was enforced at the ORIGIN, and blocking
// had since moved out here to the edge. The allowlist never made the trip.
//
// For a small site that cost is bigger than the attack: link previews stop
// rendering when customers share you, and pages quietly fall out of a search
// index. Nothing alerts on it, because the shield is doing exactly what it was
// told. Hence this list, and hence checking it FIRST.
//
// HARD — a user-agent string is NOT verification. Most of what we block is
// already lying about being a browser, so "it said it was Googlebot" is the
// weakest possible signal. Two acceptable proofs, in order:
//
//   1. Cloudflare's own verified-bot flag. CF does the forward-confirmed reverse
//      DNS itself and is authoritative. Free tiers may not populate it, so it is
//      a fast path, not the only path.
//   2. Forward-confirmed reverse DNS, done here over DoH: PTR the client IP, check
//      the hostname ends in an operator-owned domain, then resolve that hostname
//      back and confirm it returns the same IP. Both halves are required — a PTR
//      alone is attacker-controlled.
//
// ASN is deliberately NOT a proof. Googlebot and ordinary Google Cloud rentals
// share AS15169, so an ASN allowlist would wave through the exact GCP-hosted
// scrapers this shield exists to stop.
const CRAWLER_UA_TO_DOMAINS = [
  { ua: 'googlebot',          domains: ['.googlebot.com', '.google.com'] },
  { ua: 'storebot-google',    domains: ['.googlebot.com', '.google.com'] },
  { ua: 'google-inspectiontool', domains: ['.googlebot.com', '.google.com'] },
  { ua: 'bingbot',            domains: ['.search.msn.com'] },
  { ua: 'adidxbot',           domains: ['.search.msn.com'] },
  { ua: 'twitterbot',         domains: ['.twttr.com', '.twitter.com'] },
  { ua: 'applebot',           domains: ['.applebot.apple.com'] },
  { ua: 'duckduckbot',        domains: ['.duckduckgo.com'] },
  { ua: 'amazonbot',          domains: ['.crawl.amazon.com'] },
  // AI crawlers are deliberately included. Our reach is disproportionately
  // AI-mediated, and an AI assistant that cannot read us cannot cite us.
  { ua: 'gptbot',             domains: ['.openai.com'] },
  { ua: 'oai-searchbot',      domains: ['.openai.com'] },
  { ua: 'chatgpt-user',       domains: ['.openai.com'] },
  { ua: 'claudebot',          domains: ['.anthropic.com'] },
  { ua: 'claude-web',         domains: ['.anthropic.com'] },
  { ua: 'perplexitybot',      domains: ['.perplexity.ai'] },
  // AgenstryBot (agenstry.com), added 2.28.1. An independent directory of A2A agents and MCP servers
  // that polls well-known discovery files (/.well-known/mcp.json, /llms.txt, /mcp.json) about every six
  // hours. Cloudflare lists it as a verified bot (category Academic Research, from about 2026-10-22);
  // its source address is the host agenstry.com itself resolves to. Its PTR is a googleusercontent.com
  // name, NOT agenstry.com, so the forward-confirmed rDNS leg below does not pass: this entry is
  // admitted ONLY through Cloudflare's own verification (the fast path in isVerifiedCrawler). If
  // Cloudflare ever drops it, it falls back to rDNS, fails, and is treated as any other client.
  // Why it is here: on 2026-10-30 it fetched the /mcp.json decoy, was recorded as a scanner at
  // confidence 95, and from 2026-10-31 our own edge answered 403 on our real MCP manifest.
  { ua: 'agenstrybot',        domains: ['.agenstry.com'] },
];

// DELIBERATELY NOT ALLOWLISTED — policy, not oversight. Do not "fix" these back
// in; the omissions are the decision (Patrick, 2026-08-16: "meta and yandex are
// fine in the sin bin").
//
//   Bytespider (ByteDance) — our single noisiest crawler by volume, 671 events
//     across 61 hosts in sixteen days. Plenty of sites decline it.
//   meta-externalagent / facebookexternalhit — 332 events / 112 hosts, and
//     confirmed GENUINE Meta (332/332 AS32934, 2a03:2880::/32). Declining it is
//     a deliberate choice about who gets to read us, not a false positive.
//   yandexbot — same call.
//
// These are ALSO blocked upstream by a Cloudflare WAF custom rule, which runs
// BEFORE Workers, so today the worker never sees them. That is exactly why the
// omission is written down: if the WAF rule is ever relaxed, this file must not
// silently start admitting them again. Code and policy agree on purpose.
//
// The Meta ASN-verification path was removed with them. If Meta is ever let back
// in, note that rDNS CANNOT verify it — Meta publishes none — so it needs
// `asns: [32934]`. AS32934 is Meta-exclusive and unrentable, which is what makes
// ASN valid there. Never do this for AS15169: Googlebot shares it with every GCP
// customer, and the fake "Amazonbot" fleet we caught was riding exactly that.

// Verification is a network round trip, so cache the verdict per IP. Bounded —
// an unbounded Map in a long-lived isolate is a memory leak with extra steps.
const crawlerVerdicts = new Map();
const CRAWLER_CACHE_MAX = 2000;
const CRAWLER_CACHE_TTL_MS = 6 * 60 * 60 * 1000; // 6h

function cacheVerdict(key, ok) {
  if (crawlerVerdicts.size >= CRAWLER_CACHE_MAX) {
    // Cheapest sane eviction: drop the oldest insertion.
    const oldest = crawlerVerdicts.keys().next().value;
    if (oldest !== undefined) crawlerVerdicts.delete(oldest);
  }
  crawlerVerdicts.set(key, { ok, at: Date.now() });
  return ok;
}

async function dohQuery(name, type) {
  const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`;
  const res = await fetch(url, { headers: { accept: 'application/dns-json' } });
  // 2.46.0: a resolver failure THROWS, so isVerifiedCrawler's uncached catch handles it. Returning []
  // here made a resolver 5xx or a SERVFAIL read as "no PTR", which was cached as a definitive failure;
  // harmless while a failure only meant ordinary traffic, wrong once a forged Googlebot earns a 418.
  // Only NOERROR (0) and NXDOMAIN (3) are answers; every other status is the resolver's problem.
  if (!res.ok) throw new Error(`DoH HTTP ${res.status}`);
  const body = await res.json();
  if (body.Status !== 0 && body.Status !== 3) throw new Error(`DoH status ${body.Status}`);
  return (body.Answer || []).map(a => String(a.data || '').replace(/\.$/, ''));
}

/** Expand an IPv6 address to its full 32 hex nibbles. Returns null if malformed. */
function expandIPv6(ip) {
  const bare = ip.split('%')[0];
  if (!/^[0-9a-fA-F:]+$/.test(bare)) return null;
  const halves = bare.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':').filter(Boolean) : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(':').filter(Boolean) : [];
  if (halves.length === 1 && head.length !== 8) return null;
  const fill = 8 - head.length - tail.length;
  if (fill < 0) return null;
  const groups = [...head, ...Array(halves.length === 2 ? fill : 0).fill('0'), ...tail];
  if (groups.length !== 8) return null;
  return groups.map(g => g.padStart(4, '0')).join('').toLowerCase();
}

function ptrName(ip) {
  if (ip.includes(':')) {
    // IPv6 reverse: 32 nibbles, reversed, dotted, under ip6.arpa. Implemented
    // rather than skipped — Meta's crawler is largely IPv6, and "skip" used to
    // mean "fail open," which was a hole you could drive a truck through.
    const hex = expandIPv6(ip);
    if (!hex || hex.length !== 32) return null;
    return hex.split('').reverse().join('.') + '.ip6.arpa';
  }
  const p = ip.split('.');
  if (p.length !== 4) return null;
  if (!p.every(o => /^\d{1,3}$/.test(o) && Number(o) <= 255)) return null;
  return `${p[3]}.${p[2]}.${p[1]}.${p[0]}.in-addr.arpa`;
}

/**
 * Is this request a legitimate, verified crawler?
 *
 * FAILS CLOSED, everywhere, without exception.
 *
 * The first cut of this function failed OPEN on missing IP, on IPv6, and on any
 * DNS exception, reasoning that a resolver blip must not deindex us. That was
 * wrong, and it was wrong in the dangerous direction: since the UA gate is the
 * only thing upstream of it, anyone could set their user-agent to "Googlebot",
 * connect over IPv6, and bypass scanner detection, IOC blocking, the honeypot
 * AND the rate limiter in one move. A shield with a spoofable full-bypass is not
 * a shield.
 *
 * The reasoning error was treating "not allowlisted" as "blocked." It is not.
 * Failing verification simply means the request is handled as ORDINARY TRAFFIC —
 * it still passes straight through every layer unless it independently trips
 * scanner detection, appears on a high-confidence IOC list, requests a honeypot
 * canary, or floods. A real crawler does none of those things. So the true cost
 * of failing closed is very close to zero, while the cost of failing open is a
 * trivially spoofable bypass of the entire product.
 *
 * IPv6 is fully supported via nibble-form PTR (see ptrName) rather than skipped,
 * because Meta's crawler is largely IPv6 and "skip" previously meant "fail open."
 */
/**
 * Cloudflare's verified-bot category for this request, normalized: a category string
 * ("AI Crawler", "Search Engine Crawler", ...) when Cloudflare verified the client, else null.
 * Never throws; never reads a client header.
 */
function cfVerifiedCategory(cf) {
  const c = cf && typeof cf.verifiedBotCategory === 'string' ? cf.verifiedBotCategory.trim() : '';
  return c && c !== 'Not Verified' ? c.slice(0, 64) : null;
}

async function isVerifiedCrawler(request, cf) {
  const ua = (request.headers.get('user-agent') || '').toLowerCase();
  if (!ua) return false;

  const match = CRAWLER_UA_TO_DOMAINS.find(c => ua.includes(c.ua));
  if (!match) return false;

  // Fast path: Cloudflare already did forward-confirmed rDNS for us and is
  // authoritative. This is a CF-populated field on request.cf, not a client
  // header, so it is not attacker-controlled.
  if (cf.botManagement?.verifiedBot === true) return true;
  if (cf.verifiedBotCategory && cf.verifiedBotCategory !== 'Not Verified') return true;

  // Operator-exclusive ASN. Only set for operators that publish no usable rDNS
  // AND own space nobody can rent — currently Meta (AS32934). cf.asn is derived
  // by Cloudflare from the BGP table, not from anything the client sends, so it
  // is as trustworthy as the connection itself. Never add a cloud provider's ASN
  // here: AS15169 would admit every GCP-hosted scraper on the internet.
  if (match.asns && cf.asn && match.asns.includes(Number(cf.asn))) return true;

  const ip = request.headers.get('cf-connecting-ip') || '';
  if (!ip) return false; // nothing to verify against → not verified

  // Key the cache on IP **and** the crawler family being claimed. Keying on IP
  // alone would let a verdict earned as one operator be replayed as another: a
  // genuine Googlebot address verifies true, and a later request from that same
  // address claiming to be meta-externalagent would inherit the cached pass
  // without its own forward-confirmation.
  const key = `${ip}|${match.ua}`;
  const cached = crawlerVerdicts.get(key);
  if (cached && (Date.now() - cached.at) < CRAWLER_CACHE_TTL_MS) return cached.ok;

  const rev = ptrName(ip);
  if (!rev) return false; // unparseable address → not verified

  try {
    const ptrs = await dohQuery(rev, 'PTR');
    if (!ptrs.length) return cacheVerdict(key, false); // no PTR → not a real crawler

    const host = ptrs.find(h => match.domains.some(d => h.toLowerCase().endsWith(d)));
    if (!host) return cacheVerdict(key, false); // PTR exists but is not the operator's

    // Forward-confirm: the operator's hostname must resolve back to this same IP.
    // A PTR record alone is controlled by whoever owns the reverse zone.
    const fwd = await dohQuery(host, ip.includes(':') ? 'AAAA' : 'A');
    // IPv6 compared by value, not spelling (2.46.0): "2001:db8::1" and "2001:0db8:0:0:0:0:0:1" are one address.
    const same = (a) => (ip.includes(':') ? (expandIPv6(a) !== null && expandIPv6(a) === expandIPv6(ip)) : a === ip);
    const ok = fwd.some(same);
    return cacheVerdict(key, ok);
  } catch (e) {
    // Resolver trouble → NOT verified. Deliberately not cached: a transient DNS
    // failure must not pin a real crawler to "unverified" for the cache TTL.
    console.log(`crawler verify error for ${ip}: ${e.message}`);
    return false;
  }
}

// ================================================================
// IN-MEMORY IOC CACHE
// ================================================================

let iocCache = {
  ips: new Set(),
  ips6: new Set(), // BigInt values of exact IPv6 IOCs (2.32.0): matched by value, not spelling
  ips4: new Set(), // uint32 values of exact IPv4 IOCs: lets ::ffff:a.b.c.d match a.b.c.d
  cidrs4: [], // [{ base, mask }] — IPv4 CIDR blocks (shitlist /24s were INERT before 2026-07-10)
  cidrs6: [], // [{ base:BigInt, mask:BigInt }] — IPv6 CIDR blocks
  domains: new Set(),
  lastRefresh: 0,
  lastFailure: 0,
  ipsLoadedAt: 0, // 2.39.0: when ips.csv last parsed OK; 0 = this isolate has never held an IP list (cold)
  count: 0
};

// ONE origin pull per data center, not per isolate (2026-10-05). The feed CSV costs the
// origin ~8-24s to build. Once the shield could actually fetch it again, every isolate in
// every PoP pulled its own copy (75 pulls / 5 min, 503s + 499s) — a thundering herd against
// the product. The data-center cache is shared by all isolates there. The key lives on a
// hostname nobody can request (.invalid), so the cached feed can never be served to a
// visitor without a key. Any Cache API failure falls back to a direct fetch.
const FEED_EDGE_CACHE_TTL = 600; // seconds
//
// The key carries the feed query (window + min_confidence) so two configurations
// never share an entry: a min_confidence=30 deployment must not be served an 80 feed.
// It also floors the effective refresh at the TTL: IOC_REFRESH_MINUTES below 10 still
// re-reads the data-center copy, it just does not re-pull the origin.
async function cachedFeedFetch(url, name, headers, qs) {
  const key = new Request(`https://edge-shield-feed-cache.invalid/${name}?${qs}`);
  let cache = null;
  try {
    cache = caches.default;
    const hit = await cache.match(key);
    if (hit) return hit;
  } catch (e) { cache = null; }
  const res = await fetch(url, { headers });
  if (!res.ok || !cache) return res;
  const body = await res.text();
  const fresh = () => new Response(body, {
    status: 200,
    headers: { 'Content-Type': 'text/csv', 'Cache-Control': `max-age=${FEED_EDGE_CACHE_TTL}` }
  });
  try { await cache.put(key, fresh()); } catch (e) { /* uncached is still correct */ }
  return fresh();
}

// ONE origin pull per HOUR, not per data center (2.40.0). The data-center cache above still let
// every data center pull its own copy: ~100 active data centers x 1 pair/hour = ~2,400 pulls a day
// per file, measured 2026-12-07 at ~115/hour on our own key. A Free key's allowance is 24 a day per
// file, so a public deployment ran out in its first hour and every new isolate then started on an
// EMPTY list. With a KV namespace bound as FEED_STORE, the cron trigger pulls both files once an
// hour (24/day/file, inside every tier's allowance) and every data center reads the stored copy.
// OPTIONAL: no binding = the old path, unchanged. A missing, partial or stale entry (older than
// FEED_STORE_MAX_AGE_MS) also falls back to the old path, so a stalled cron degrades to more pulls,
// never to an empty or ancient list. Fallback reads never WRITE the store (KV Free = 1,000 writes a
// day; the cron's 48 a day leave room, a write per data-center miss would not).
const FEED_STORE_MAX_AGE_MS = 3 * 3600 * 1000;
const FEED_STORE_CACHE_TTL = 300; // seconds a data center may reuse a KV read
const feedStore = (env) => (env && env.FEED_STORE && typeof env.FEED_STORE.getWithMetadata === 'function' ? env.FEED_STORE : null);
const feedStoreKey = (name, qs) => `feed:${name}?${qs}`;
const feedQs = (cfg) => `days=${cfg.iocFeedDays}&min_confidence=${cfg.iocMinConfidence}`;

// Read both files from the store. Returns { ips, domains } Responses only when BOTH are present
// and fresh; otherwise null (the caller falls back). Never throws.
// KV Free allows 100,000 reads a day and every isolate refreshes every IOC_REFRESH_MINUTES, so a
// KV read per isolate refresh could pass it. Each data center keeps the stored copy in its own
// Cache API for FEED_EDGE_CACHE_TTL (free) and reads KV only on a local miss: ~100 data centers
// x 6/hour x 2 keys = ~29K reads a day. fetchedAt travels in a header so staleness is judged on
// the ORIGINAL pull time, never the local copy's age.
const feedStoreCacheKey = (name, qs) => new Request(`https://edge-shield-feed-store.invalid/${name}?${qs}`);
async function readStoredFile(kv, name, qs) {
  let cache = null;
  try {
    cache = caches.default;
    const hit = await cache.match(feedStoreCacheKey(name, qs));
    if (hit) return { value: await hit.text(), fetchedAt: Number(hit.headers.get('x-fetched-at')) };
  } catch (e) { cache = null; }
  const e = await kv.getWithMetadata(feedStoreKey(name, qs), { type: 'text', cacheTtl: FEED_STORE_CACHE_TTL });
  if (!e || typeof e.value !== 'string' || !e.metadata) return null;
  const fetchedAt = Number(e.metadata.fetchedAt);
  if (cache && e.value && Number.isFinite(fetchedAt)) {
    try {
      await cache.put(feedStoreCacheKey(name, qs), new Response(e.value, { headers: {
        'Content-Type': 'text/csv', 'Cache-Control': `max-age=${FEED_EDGE_CACHE_TTL}`, 'x-fetched-at': String(fetchedAt) } }));
    } catch (_) { /* uncached is still correct */ }
  }
  return { value: e.value, fetchedAt };
}
async function readFeedStore(env, qs, now = Date.now()) {
  const kv = feedStore(env);
  if (!kv) return null;
  try {
    const [ips, domains] = await Promise.all(['ips', 'domains'].map((n) => readStoredFile(kv, n, qs)));
    const fresh = (e) => e && typeof e.value === 'string' && e.value.length > 0 &&
      Number.isFinite(e.fetchedAt) && e.fetchedAt > 0 && now - e.fetchedAt < FEED_STORE_MAX_AGE_MS;
    if (!fresh(ips) || !fresh(domains)) return null;
    const res = (body) => new Response(body, { status: 200, headers: { 'Content-Type': 'text/csv' } });
    return { ips: res(ips.value), domains: res(domains.value), fetchedAt: Math.min(ips.fetchedAt, domains.fetchedAt) };
  } catch (e) {
    return null;
  }
}

// The cron trigger's job: pull both files from the origin ONCE and store them. Writes only when
// BOTH pulls succeed and look like the feed (a header row), so a 401/429 or an error page never
// replaces a good stored list. Returns a summary for the log.
async function fillFeedStore(env, cfg = getConfig(env), now = Date.now()) {
  const kv = feedStore(env);
  if (!kv) return { stored: false, reason: 'no FEED_STORE binding' };
  if (!env.DUGGANUSA_API_KEY) return { stored: false, reason: 'no DUGGANUSA_API_KEY' };
  const qs = feedQs(cfg);
  const auth = { 'Authorization': `Bearer ${env.DUGGANUSA_API_KEY}`, 'User-Agent': SHIELD_UA };
  try {
    const [ipsRes, domainsRes] = await Promise.all([
      fetch(`${DUGGANUSA_API}/stix-feed/ips.csv?${qs}`, { headers: ownApiHeaders(env, auth) }),
      fetch(`${DUGGANUSA_API}/stix-feed/domains.csv?${qs}`, { headers: ownApiHeaders(env, auth) }),
    ]);
    if (!ipsRes.ok || !domainsRes.ok) return { stored: false, reason: `origin ips ${ipsRes.status}, domains ${domainsRes.status}` };
    const [ips, domains] = await Promise.all([ipsRes.text(), domainsRes.text()]);
    const looksLike = (t, head) => t.split('\n').some((l) => l.startsWith(head));
    if (!looksLike(ips, 'ip,') || !looksLike(domains, 'domain,')) return { stored: false, reason: 'origin answer is not the feed' };
    const metadata = { fetchedAt: now };
    await Promise.all([
      kv.put(feedStoreKey('ips', qs), ips, { metadata }),
      kv.put(feedStoreKey('domains', qs), domains, { metadata }),
    ]);
    return { stored: true, ips_bytes: ips.length, domains_bytes: domains.length, qs };
  } catch (e) {
    return { stored: false, reason: `error: ${e.message}` };
  }
}

// One refresh at a time per isolate: concurrent requests each kicked off their own.
let refreshInFlight = null;
function refreshIOCs(apiKey, cfg = DEFAULT_CONFIG, env = {}) {
  if (!refreshInFlight) refreshInFlight = doRefreshIOCs(apiKey, cfg, env).finally(() => { refreshInFlight = null; });
  return refreshInFlight;
}

// COLD ISOLATES (2.39.0). The refresh runs in waitUntil, so a fresh isolate used to check its first
// requests against an EMPTY list: a listed IP that landed on a new isolate walked straight through.
// Now a request that would be IOC-checked while this isolate has never held an IP list waits for
// the ONE in-flight refresh (refreshIOCs shares a single promise, so concurrent cold requests never
// fan out into separate pulls). The pull is normally the data-center Cache API copy (cachedFeedFetch),
// so the wait is a cache read plus a parse.
// FAIL OPEN: the wait is bounded by ONE deadline per isolate (COLD_WAIT_MS from the first cold
// request), not per request, so a hung feed costs at most that much latency once and then every
// request goes through as before on the empty list. A failed pull ends the wait at once.
const COLD_WAIT_MS = 1500;
let coldWaitDeadline = 0;
let coldWaitLogged = false;
async function awaitColdIOCs(pending, now = Date.now()) {
  if (iocCache.ipsLoadedAt) return 'warm';
  if (!coldWaitDeadline) coldWaitDeadline = now + COLD_WAIT_MS;
  const left = coldWaitDeadline - now;
  if (left <= 0) return 'gave-up';
  let timer;
  const timeout = new Promise((resolve) => { timer = setTimeout(() => resolve('timeout'), left); });
  try {
    const r = await Promise.race([Promise.resolve(pending).then(() => 'done', () => 'done'), timeout]);
    if (r === 'done') return iocCache.ipsLoadedAt ? 'loaded' : 'failed';
    if (!coldWaitLogged) {
      coldWaitLogged = true;
      console.log(JSON.stringify({ shield: 'cold-start', outcome: 'timeout', waited_ms: left, note: 'IOC list not ready; failing open' }));
    }
    return 'timeout';
  } finally { clearTimeout(timer); }
}

async function doRefreshIOCs(apiKey, cfg, env = {}) {
  const now = Date.now();
  const wait = iocCache.lastFailure > iocCache.lastRefresh ? IOC_RETRY_INTERVAL : cfg.iocRefreshMinutes * 60;
  if (now - Math.max(iocCache.lastRefresh, iocCache.lastFailure) < wait * 1000) return;

  try {
    const headers = ownApiHeaders(env, { 'Authorization': `Bearer ${apiKey}`, 'User-Agent': SHIELD_UA });
    const qs = feedQs(cfg);
    const stored = await readFeedStore(env, qs, now);
    const [ipsRes, domainsRes] = stored ? [stored.ips, stored.domains] : await Promise.all([
      cachedFeedFetch(`${DUGGANUSA_API}/stix-feed/ips.csv?${qs}`, 'ips', headers, qs),
      cachedFeedFetch(`${DUGGANUSA_API}/stix-feed/domains.csv?${qs}`, 'domains', headers, qs)
    ]);
    iocCache.source = stored ? 'feed-store' : 'origin';

    // A failed refresh used to be swallowed silently: the cache stayed EMPTY, LAYER 2
    // matched nothing, and no feed hit was ever reported. Say so in Workers Logs.
    if (!ipsRes.ok || !domainsRes.ok) {
      console.log(`IOC refresh FAILED: ips.csv ${ipsRes.status}, domains.csv ${domainsRes.status} — ` +
        `IOC blocking runs on ${iocCache.count ? 'a stale' : 'an EMPTY'} cache (${iocCache.count} IOCs)`);
    }

    if (ipsRes.ok) {
      const text = await ipsRes.text();
      const ips = new Set(); const ips6 = new Set(); const ips4 = new Set(); const cidrs4 = []; const cidrs6 = [];
      for (const line of text.split('\n')) {
        if (line.startsWith('#') || line.startsWith('ip,')) continue;
        const ip = line.split(',')[0]?.trim();
        if (!ip) continue;
        if (ip.includes('/')) {           // CIDR (shitlist /24, ASN prefixes) — parse, don't drop
          const c = parseCidr(ip);
          if (c) (c.v6 ? cidrs6 : cidrs4).push(c);
          // A mapped v6 CIDR (::ffff:a.b.c.0/120) also covers the plain IPv4 clients it names.
          if (c && c.v6 && mappedV4(c.base) !== null) {
            const bits = parseInt(ip.split('/')[1], 10);
            if (bits >= 96) { const b4 = bits - 96; const m4 = b4 === 0 ? 0 : (-1 << (32 - b4)) >>> 0;
              cidrs4.push({ v6: false, base: (mappedV4(c.base) & m4) >>> 0, mask: m4 }); }
          }
        } else if (ip.includes(':')) {
          const v = ipv6ToBigInt(ip);
          if (v !== null) { ips.add(ip); ips6.add(v); const m = mappedV4(v); if (m !== null) ips4.add(m); }   // by value; mapped row also blocks its IPv4
        } else {
          const v = ipv4ToInt(ip); if (v !== null) { ips.add(ip); ips4.add(v); }     // only parseable rows
        }
      }
      iocCache.ips = ips; iocCache.ips6 = ips6; iocCache.ips4 = ips4; iocCache.cidrs4 = cidrs4; iocCache.cidrs6 = cidrs6;
      iocCache.ipsLoadedAt = Date.now();
    }

    if (domainsRes.ok) {
      const text = await domainsRes.text();
      const domains = new Set();
      for (const line of text.split('\n')) {
        if (line.startsWith('#') || line.startsWith('domain,')) continue;
        const domain = line.split(',')[0]?.trim();
        if (domain) domains.add(domain);
      }
      iocCache.domains = domains;
    }

    if (ipsRes.ok && domainsRes.ok) iocCache.lastRefresh = now;
    else iocCache.lastFailure = now;
    iocCache.count = iocCache.ips.size + iocCache.cidrs4.length + iocCache.cidrs6.length + iocCache.domains.size;
  } catch (e) {
    iocCache.lastFailure = now;
    console.log(`IOC refresh error: ${e.message} — using ${iocCache.count ? 'stale' : 'EMPTY'} cache`);
  }
}

// ================================================================
// SCANNER DETECTION
// ================================================================

function detectScanner(ua, asnOrg) {
  const uaLower = ua.toLowerCase();
  const orgLower = asnOrg.toLowerCase();

  // NEVER flag SASE/SSE proxy users as scanners — they're enterprise customers
  if (SASE_PROXY_ORGS.some(p => orgLower.includes(p))) return false;

  // 'httpx' is ProjectDiscovery's scanner; 'python-httpx/x' is the ordinary Python HTTP library
  // (the official MCP SDK's default client). Matching the bare token 418'd every Python agent.
  const uaForScan = uaLower.replace(/python-httpx\/[\d.]+/g, '');
  return SCANNER_UA.some(p => uaForScan.includes(p)) ||
         SCANNER_ORGS.some(p => orgLower.includes(p));
}

// ================================================================
// PRIVATE UA TELLS (2.46.0) — the marks are NOT in this repo
// ================================================================
// WHY: a crew that forges a browser user-agent usually forges it WRONG, the same way, on every
// address it rents (a Firefox string missing a token real Firefox always sends, a Safari string
// missing a token real Safari always sends). Addresses rotate; the toolmaker's mistake does not.
// Matching the mark follows the crew to its next landlord, where a range block cannot.
// The marks come from the Worker secret PRIVATE_UA_TELLS (a JSON array), never from this public
// repo, so nobody can read the list and fix their costume. Entry shape:
//   { "type": "name_for_logs", "all": ["substring", ...], "none": ["substring", ...] }
// Matching is on the lowercased user-agent: every `all` substring present AND no `none` substring
// present. An entry with no `all` is dropped (a `none`-only entry would match nearly everyone).
// A missing or malformed secret means no tells, never an error. Customers leave it unset.
// SASE proxies are never matched (same rule as detectScanner), verified crawlers never reach here.
const UA_TELLS_MAX = 50;
let uaTellCache = { raw: undefined, list: [] };
function uaTellList(env) {
  const raw = env && typeof env.PRIVATE_UA_TELLS === 'string' ? env.PRIVATE_UA_TELLS : '';
  if (raw === uaTellCache.raw) return uaTellCache.list;
  let list = [];
  try {
    const j = raw ? JSON.parse(raw) : [];
    const strs = (a) => (Array.isArray(a) ? a : [])
      .filter(x => typeof x === 'string' && x.length >= 3 && x.length <= 200)
      .map(x => x.toLowerCase()).slice(0, 8);
    list = (Array.isArray(j) ? j : [])
      .filter(e => e && typeof e.type === 'string' && e.type)
      .map(e => ({ type: e.type.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 48), all: strs(e.all), none: strs(e.none) }))
      .filter(e => e.type && e.all.length)
      .slice(0, UA_TELLS_MAX);
  } catch { list = []; }
  uaTellCache = { raw, list };
  return list;
}
function uaTell(env, ua, asnOrg) {
  const list = uaTellList(env);
  if (!list.length || !ua) return null;
  const orgLower = String(asnOrg || '').toLowerCase();
  if (SASE_PROXY_ORGS.some(p => orgLower.includes(p))) return null;
  const u = ua.toLowerCase();
  const hit = list.find(e => e.all.every(s => u.includes(s)) && !e.none.some(s => u.includes(s)));
  return hit ? hit.type : null;
}

// FORGED GOOGLEBOT (2.46.0). A request that SAYS it is Googlebot and whose address definitively
// FAILED forward-confirmed reverse DNS (no PTR, a PTR outside Google's domains, or a forward lookup
// that does not come back to the same address) is lying about who it is, and the lie is the tell:
// scanners wear Googlebot hoping for the crawler exemption. Only a cached definitive failure counts.
// A resolver error is never cached (see isVerifiedCrawler), so a real Googlebot during a DNS blip is
// treated as ordinary traffic, never as forged. Google only: its crawlers always publish forward-
// confirmable rDNS, which is not true of every operator in CRAWLER_UA_TO_DOMAINS.
function forgedGooglebot(request) {
  const ua = (request.headers.get('user-agent') || '').toLowerCase();
  if (!ua.includes('googlebot')) return false;
  const ip = request.headers.get('cf-connecting-ip') || '';
  if (!ip) return false;
  const v = crawlerVerdicts.get(`${ip}|googlebot`);
  return !!(v && v.ok === false && (Date.now() - v.at) < CRAWLER_CACHE_TTL_MS);
}

// 2.47.1: a request with NO user agent asking for a .php path gets the scanner 418. Real browsers
// and real crawlers always send a user agent; tools that sweep for PHP files, including ones hunting
// for shells other attackers left behind, often send none. On by default for our own zones only,
// because customer PHP sites can have webhooks and cron callers that send no user agent:
// NO_UA_PHP_418="true" opts a customer in, "false" turns it off everywhere.
function noUaPhpEnabled(env, hostname) {
  const flag = String(env.NO_UA_PHP_418 ?? '').toLowerCase();
  if (flag === 'false') return false;
  if (flag === 'true') return true;
  const host = String(hostname || '').toLowerCase();
  return APPLIANCE_OWN_ZONES.some(z => host === z || host.endsWith('.' + z));
}

function noUaPhp(env, hostname, ua, pathname) {
  if (String(ua || '').trim()) return false;
  if (!/\.php$/i.test(String(pathname || ''))) return false;
  return noUaPhpEnabled(env, hostname);
}

function scannerResponse(request, cf) {
  return new Response(JSON.stringify({
    message: "We see you. We indexed you.",
    your_ip: request.headers.get('cf-connecting-ip'),
    your_asn: `AS${cf.asn || 'unknown'}`,
    your_org: cf.asOrganization || 'unknown',
    your_city: cf.city || 'unknown',
    your_country: cf.country || 'unknown',
    detected_at: new Date().toISOString(),
    protected_by: "DugganUSA Edge Shield",
    threat_feed: `${DUGGANUSA_API}/stix-feed`,
    score: "You scored 0/95 on our scanner detection. Congratulations."
  }, null, 2), {
    status: 418,
    headers: {
      'Content-Type': 'application/json',
      'X-Powered-By': 'DugganUSA Edge Shield',
      'X-Scanner-Detected': 'true',
      'Cache-Control': 'no-store'
    }
  });
}

// ================================================================
// IOC BLOCKING
// ================================================================

// --- CIDR support (added 2026-07-10 — shitlist /24s + ASN prefixes were inert before) ---
// Strict parsers (2.32.0). The old ones accepted "0x10", "" and " 1" as IPv4 octets (unary +), groups
// longer than 4 hex digits, more than one "::", and parsed "::ffff:1.2.3.4" (IPv4-mapped) to a wrong
// value instead of handling it. They feed both exact and CIDR matching, so an unparseable value now
// returns null (no match) rather than a wrong number.
function ipv4ToInt(ip) {
  if (typeof ip !== 'string') return null;
  const p = ip.split('.'); if (p.length !== 4) return null;
  let n = 0;
  for (const o of p) { if (!/^\d{1,3}$/.test(o)) return null; const x = Number(o); if (x > 255) return null; n = (n << 8) + x; }
  return n >>> 0;
}
function ipv6ToBigInt(ip) {
  if (typeof ip !== 'string' || ip.indexOf(':') < 0) return null;
  let s = ip.trim().toLowerCase();
  if (s.indexOf('%') >= 0) return null;                        // zone id: never a client address
  const dotted = /^(.*:)(\d{1,3}(?:\.\d{1,3}){3})$/.exec(s);   // trailing IPv4 (mapped/compatible)
  if (dotted) {
    const v4 = ipv4ToInt(dotted[2]); if (v4 === null) return null;
    s = dotted[1] + (v4 >>> 16).toString(16) + ':' + (v4 & 0xffff).toString(16);
  }
  const halves = s.split('::'); if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':') : [];
  const tail = halves.length === 2 ? (halves[1] ? halves[1].split(':') : []) : null;
  if (!head.concat(tail || []).every((g) => /^[0-9a-f]{1,4}$/.test(g))) return null;
  let parts;
  if (tail === null) { parts = head; }
  else { const fill = 8 - head.length - tail.length; if (fill < 1) return null; parts = [...head, ...Array(fill).fill('0'), ...tail]; }
  if (parts.length !== 8) return null;
  let n = 0n; for (const g of parts) n = (n << 16n) + BigInt(parseInt(g, 16));
  return n;
}
// ::ffff:0:0/96 -> the embedded IPv4 as an int, else null.
function mappedV4(v6) { return (v6 >> 32n) === 0xffffn ? Number(v6 & 0xffffffffn) >>> 0 : null; }
function parseCidr(cidr) {
  const [base, bitsStr] = cidr.split('/'); const bits = parseInt(bitsStr, 10);
  if (isNaN(bits)) return null;
  if (base.includes(':')) {
    const b = ipv6ToBigInt(base); if (b === null || bits < 0 || bits > 128) return null;
    const mask = bits === 0 ? 0n : (((1n << BigInt(bits)) - 1n) << BigInt(128 - bits));
    return { v6: true, base: b & mask, mask };
  }
  const b = ipv4ToInt(base); if (b === null || bits < 0 || bits > 32) return null;
  const mask = bits === 0 ? 0 : (-1 << (32 - bits)) >>> 0;
  return { v6: false, base: (b & mask) >>> 0, mask };
}
function checkIOC(ip) {
  if (iocCache.ips.has(ip)) return true;               // exact match (fast path)
  if (ip.includes(':')) {
    const v = ipv6ToBigInt(ip); if (v === null) return false;
    // Exact IPv6 by VALUE, not spelling (2.32.0): "2001:DB8::1", "2001:db8:0:0::1" and the feed's
    // "2001:db8::1" are one address. Canary IPv6 is kept off the Cloudflare list (it widens items to
    // /64), so this match is the only block those hosts get on our zones.
    if (iocCache.ips6.has(v)) return true;
    const m4 = mappedV4(v);                            // ::ffff:a.b.c.d is that IPv4
    if (m4 !== null) {
      if (iocCache.ips4.has(m4)) return true;
      for (const c of iocCache.cidrs4) if (((m4 & c.mask) >>> 0) === c.base) return true;
    }
    for (const c of iocCache.cidrs6) if ((v & c.mask) === c.base) return true;
    return false;
  }
  const v = ipv4ToInt(ip); if (v === null) return false;
  if (iocCache.ips4.has(v)) return true;               // by value too (a feed row "010.1.1.1" or a mapped row)
  for (const c of iocCache.cidrs4) if (((v & c.mask) >>> 0) === c.base) return true;
  return false;
}

// ================================================================
// BLOCK PAGE (2.37.0) — a person gets a readable page and a way to say "this is wrong"
// ================================================================
// Before 2.37.0 a blocked browser got raw JSON, and its `report` link pointed at the enrichment API,
// which has needed a key since 2026-10-15 (an anonymous click returned 401). The edge blocks below the
// feed's publishing floor, and recycled residential and mobile addresses do land on lists: on
// 2026-11 this blocked our own operator for 12 days. So:
//   - a request that asks for HTML gets a small static page; every other client keeps the JSON shape,
//     so scripts and integrations see the same keys they always did;
//   - the way out is a mailto link (no new public write route, nothing to abuse at the edge). The
//     address is BLOCK_PAGE_CONTACT when it is a plain email address, else butterbot@dugganusa.com, so a
//     site that runs the shield can route its own visitors to its own inbox;
//   - the page echoes only the visitor's own IP (Cloudflare's CF-Connecting-IP) and the Ray ID, both
//     escaped, never the path, query or any header the client controls, so it cannot reflect;
//   - CSP default-src 'none' (inline style only), no-store, nosniff, no-referrer, frame-ancestors none.
const DEFAULT_BLOCK_CONTACT = 'butterbot@dugganusa.com';
const BLOCK_CONTACT_RE = /^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(\.[A-Za-z0-9-]{1,63})+$/;
function blockContact(env) {
  const v = env && typeof env.BLOCK_PAGE_CONTACT === 'string' ? env.BLOCK_PAGE_CONTACT.trim() : '';
  return v.length <= 254 && BLOCK_CONTACT_RE.test(v) ? v : DEFAULT_BLOCK_CONTACT;
}
// HTML only when the client says it wants HTML. A bare */* (curl, most libraries) keeps the JSON.
function wantsHtml(request) {
  if (!request || !request.headers) return false;
  const m = request.method || 'GET';
  if (m !== 'GET' && m !== 'HEAD') return false;
  return /(^|,)\s*text\/html/i.test(String(request.headers.get('accept') || ''));
}
function escHtml(v) {
  return String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
// The Ray ID is Cloudflare's; still constrain it, it ends up in a URL and the page.
const safeRay = (r) => (/^[A-Za-z0-9-]{1,64}$/.test(String(r || '')) ? String(r) : '');
function blockMailto(contact, kind, ip, rayId) {
  const subject = kind === 'sweep' ? 'Blocked by Edge Shield (too many requests)' : 'Blocked by Edge Shield (false positive?)';
  const body = [
    'I was blocked and I think it is a mistake.',
    '',
    `IP address: ${ip || 'unknown'}`,
    `Ray ID: ${safeRay(rayId) || 'unknown'}`,
    `Time (UTC): ${new Date().toISOString()}`,
    `Reason: ${kind === 'sweep' ? 'sweep' : 'ioc-match'}`,
    '',
    'What I was trying to do:',
  ].join('\n');
  return `mailto:${contact}?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(body)}`;
}
const BLOCK_PAGE_HEADERS = {
  'Content-Type': 'text/html; charset=utf-8',
  'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'X-Frame-Options': 'DENY',
  'Cache-Control': 'no-store',
  'X-Powered-By': 'DugganUSA Edge Shield',
};
function blockPageHtml(kind, ip, rayId, contact) {
  const sweep = kind === 'sweep';
  const title = sweep ? 'Slow down a little' : 'This connection was blocked';
  const why = sweep
    ? 'Your connection asked for many configuration-style addresses in a short time, which is what automated scanners do. If that was you, wait a few minutes and try again.'
    : 'Your network address matched a list of addresses seen in attacks. Addresses get reused: home, mobile, VPN and office connections are often shared or recycled, so this may have nothing to do with you.';
  const ray = safeRay(rayId);
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex"><title>${escHtml(title)}</title>
<style>
:root{--bg:#f7f8fa;--card:#fff;--ink:#14202e;--muted:#566275;--line:#dde2e8;--accent:#0b7f86;--on-accent:#fff}
@media (prefers-color-scheme:dark){:root{--bg:#0d1620;--card:#142130;--ink:#e6edf3;--muted:#9aa8b8;--line:#243447;--accent:#3cc4cc;--on-accent:#0d1620}}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:560px;margin:8vh auto;padding:0 16px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:28px}
h1{font-size:1.35rem;margin:0 0 12px}p{margin:0 0 14px}.muted{color:var(--muted);font-size:.9rem}
dl{display:grid;grid-template-columns:auto 1fr;gap:4px 14px;margin:18px 0;font-size:.9rem}dt{color:var(--muted)}dd{margin:0;font-family:ui-monospace,Menlo,monospace;overflow-wrap:anywhere}
a.btn{display:inline-block;background:var(--accent);color:var(--on-accent);text-decoration:none;padding:10px 16px;border-radius:8px;font-weight:600}
</style></head><body><main><div class="card">
<h1>${escHtml(title)}</h1>
<p>${escHtml(why)}</p>
<p>If you are a person and this looks wrong, tell us and we will check it. Your request will not be unblocked automatically.</p>
<p><a class="btn" href="${escHtml(blockMailto(contact, kind, ip, rayId))}">Report a mistake</a></p>
<dl><dt>Your IP</dt><dd>${escHtml(ip || 'unknown')}</dd>${ray ? `<dt>Ray ID</dt><dd>${escHtml(ray)}</dd>` : ''}</dl>
<p class="muted">Or email ${escHtml(contact)} with the details above. Protected by DugganUSA Edge Shield.</p>
</div></main></body></html>`;
}

function blockedResponse(ip, request, env, rayId) {
  const contact = blockContact(env);
  if (wantsHtml(request)) {
    return new Response(request.method === 'HEAD' ? null : blockPageHtml('ioc', ip, rayId, contact), {
      status: 403, headers: { ...BLOCK_PAGE_HEADERS, 'X-Blocked-Reason': 'ioc-match' },
    });
  }
  return new Response(JSON.stringify({
    blocked: true,
    reason: "IP matched DugganUSA threat intelligence feed",
    ip: ip,
    feed: `${DUGGANUSA_API}/stix-feed`,
    // Was the enrichment API, which needs a key (401 for the person reading this). A mailto works.
    report: blockMailto(contact, 'ioc', ip, rayId),
    protected_by: "DugganUSA Edge Shield"
  }, null, 2), {
    status: 403,
    headers: {
      'Content-Type': 'application/json',
      'X-Powered-By': 'DugganUSA Edge Shield',
      'X-Blocked-Reason': 'ioc-match',
      'Cache-Control': 'no-store'
    }
  });
}

// ================================================================
// HONEYPOT CANARIES — 100% malicious, zero false positives
// ================================================================

const CANARY_PATHS = {
  // Config/credential exposure — every scanner hits these
  '/.env':                { type: 'config_probe',    fake: 'env' },
  '/.env.bak':            { type: 'config_probe',    fake: 'env' },
  '/.env.production':     { type: 'config_probe',    fake: 'env' },
  '/.env.local':          { type: 'config_probe',    fake: 'env' },
  '/.git/config':         { type: 'source_exposure', fake: 'git' },
  '/.git/HEAD':           { type: 'source_exposure', fake: 'git' },
  '/.aws/credentials':    { type: 'cloud_creds',     fake: 'aws' },

  // AI-agent / MCP client config (2026-10-30). Added from our own edge telemetry, not a vendor
  // report: 18 edge blocks from 4 IPs since 10-14, ramping (1, 2, 6, then 9 on 10-30 alone), all
  // known broad scanners (already in the published blocklist) adding agent-config paths to their
  // lists. These files hold MCP server commands, tool allowlists and often keys. Before this the
  // edge saw them only as blocks (zero canary hits): a block shows the path, a decoy records the
  // visit with a fingerprint. Only paths with no legitimate use at a web root are trapped. NOT
  // /.well-known/mcp* (MCP discovery, which our own nlweb worker serves) and NOT /mcp or
  // /api/v1/mcp. The decoy (FAKE_RESPONSES.agent_config) is inert on purpose.
  '/.claude/':                   { type: 'agent_config_probe', fake: 'agent_config' },
  '/.cursor/':                   { type: 'agent_config_probe', fake: 'agent_config' },
  // 2.25.1: the sweep also asked for JetBrains Junie and Amazon Q Developer configs
  // (/.junie/mcp.json and /.amazonq/mcp.json, one block each, same ramp), which 2.25.0 did
  // not cover: 8 of the 10 observed paths. Only observed paths are added; .windsurf, .gemini,
  // .roo, .cline and .continue are plausible siblings but unmeasured here, so they are not trapped.
  '/.junie/':                    { type: 'agent_config_probe', fake: 'agent_config' },
  '/.amazonq/':                  { type: 'agent_config_probe', fake: 'agent_config' },
  '/.vscode/mcp.json':           { type: 'agent_config_probe', fake: 'agent_config' },
  '/.mcp.json':                  { type: 'agent_config_probe', fake: 'agent_config' },
  '/mcp.json':                   { type: 'agent_config_probe', fake: 'agent_config' },
  '/claude_desktop_config.json': { type: 'agent_config_probe', fake: 'agent_config' },
  // 2.34.0 (2026-11-23): the "plausible siblings" above are no longer unmeasured. A public recon
  // tool's sensitive-paths list (read as text, not run) requests these exact AI-client configs
  // next to .env and cloud credentials, then parses any answer for "mcpServers" and extracts the
  // keys. Our current traps cannot tell that tool's traffic from the others (its distinctive
  // paths fell through to 404), so these are trapped to fingerprint which list is hitting us.
  // Dot-directories and dot-files only: no legitimate use at a web root. NOT /claude.json (no dot).
  '/.windsurf/':                 { type: 'agent_config_probe', fake: 'agent_config' },
  '/.codeium/':                  { type: 'agent_config_probe', fake: 'agent_config' },
  '/.gemini/':                   { type: 'agent_config_probe', fake: 'agent_config' },
  '/.continue/':                 { type: 'agent_config_probe', fake: 'agent_config' },
  '/.codex/':                    { type: 'agent_config_probe', fake: 'agent_config' },
  '/.cline/':                    { type: 'agent_config_probe', fake: 'agent_config' },
  '/.roo/':                      { type: 'agent_config_probe', fake: 'agent_config' },
  '/.anthropic/':                { type: 'agent_config_probe', fake: 'agent_config' },
  '/.claude.json':               { type: 'agent_config_probe', fake: 'agent_config' },
  '/.cursor.json':               { type: 'agent_config_probe', fake: 'agent_config' },
  '/mcp_config.json':            { type: 'agent_config_probe', fake: 'agent_config' },
  // Same list, cloud and model-hub credentials. Answered with the same INERT decoy (no key of
  // any shape), never a fabricated credential: the visit is the intel, not what they take away.
  '/.config/gcloud/':            { type: 'cloud_creds', fake: 'agent_config' },
  '/application_default_credentials.json': { type: 'cloud_creds', fake: 'agent_config' },
  '/gcp-credentials.json':       { type: 'cloud_creds', fake: 'agent_config' },
  '/.gcp/':                      { type: 'cloud_creds', fake: 'agent_config' },
  '/.huggingface/':              { type: 'cloud_creds', fake: 'agent_config' },
  '/.cache/huggingface/':        { type: 'cloud_creds', fake: 'agent_config' },

  // WordPress — we don't run WP, any hit is recon
  '/wp-admin/':                  { type: 'wordpress_scan', fake: 'wp' },
  '/wp-login.php':               { type: 'wordpress_scan', fake: 'wp' },
  '/wp-admin/setup-config.php':  { type: 'wordpress_scan', fake: 'wp' },
  '/xmlrpc.php':                 { type: 'wordpress_scan', fake: 'wp' },

  // Database/backup exposure
  '/backup.sql':          { type: 'data_theft',      fake: 'sql' },
  '/backup.sql.gz':       { type: 'data_theft',      fake: 'sql' },
  '/dump.sql':            { type: 'data_theft',      fake: 'sql' },
  '/db.sqlite':           { type: 'data_theft',      fake: 'sql' },

  // ILIAS LMS — CVE-2026-80428 unauthenticated PHP object injection via ltiauth.php.
  // Public PoCs since 2026-09-03 (a weaponized one 2026-10-09); we run no ILIAS, so any
  // hit is targeting. Paths are the PoCs' own candidate list. Added 2026-10-09 (2.7.0).
  '/ltiauth.php':                { type: 'ilias_scan', fake: 'admin' },
  '/LTI/ltiauth.php':            { type: 'ilias_scan', fake: 'admin' },
  '/lti/ltiauth.php':            { type: 'ilias_scan', fake: 'admin' },
  '/shibboleth/ltiauth.php':     { type: 'ilias_scan', fake: 'admin' },
  '/ilias/':                     { type: 'ilias_scan', fake: 'admin' },

  // Admin panels we don't have
  '/phpmyadmin/':         { type: 'admin_scan',      fake: 'admin' },
  '/adminer.php':         { type: 'admin_scan',      fake: 'admin' },
  '/administrator/':      { type: 'admin_scan',      fake: 'admin' },
  '/_debug/':             { type: 'debug_probe',     fake: 'admin' },

  // API key/token fishing
  '/api/v1/internal/keys':       { type: 'api_probe', fake: 'api' },
  '/api/v1/internal/config':     { type: 'api_probe', fake: 'api' },
  '/api/v1/admin/users':         { type: 'api_probe', fake: 'api' },
  '/graphql':                    { type: 'api_probe', fake: 'api' },

  // Shell/webshell attempts
  '/shell.php':           { type: 'webshell',        fake: 'shell' },
  '/cmd.php':             { type: 'webshell',        fake: 'shell' },
  '/c99.php':             { type: 'webshell',        fake: 'shell' },
  '/r57.php':             { type: 'webshell',        fake: 'shell' },

  // Actuator/Spring — wrong stack, 100% recon
  '/actuator':            { type: 'framework_scan',  fake: 'actuator' },
  '/actuator/env':        { type: 'framework_scan',  fake: 'actuator' },
  '/server-status':       { type: 'framework_scan',  fake: 'actuator' },

  // cPanel/WHM/webmail recon — non-app surface, 100% recon (CVE-2026-41940 wave, June 2026).
  // Trailing-slash entries prefix-match bare path + subpaths (/cpanel, /cpanel/login, etc.)
  '/cpanel/':             { type: 'cpanel_scan',     fake: 'cpanel' },
  '/whm/':                { type: 'cpanel_scan',     fake: 'cpanel' },
  '/webmail/':            { type: 'cpanel_scan',     fake: 'cpanel' },
  '/cgi-sys/':            { type: 'cpanel_scan',     fake: 'cpanel' },
};

// Convincing fake responses — waste their time, harvest their fingerprint
const FAKE_RESPONSES = {
  // Webshell hunt (2026-10-31, lure added 2.28.0). INERT: a page that carries the strings public
  // shell-finder scripts look for in a response (the title 403WebShell and a "User :" line) and
  // NOTHING else: no form, no input, no script, no link, no function. A finder that matches marks
  // the site as having a shell and comes back to use it; the same canary then records that
  // second request (method, field names, body length), which is the intel. See the
  // WEBSHELL-HUNT CANARY comment.
  webshell_hunt: () => '<!DOCTYPE html><html><head><meta charset="utf-8"><title>403WebShell</title></head><body><pre>User : nobody</pre></body></html>',
  // AI-agent / MCP client config (2026-10-30). INERT by design: a valid, almost empty config
  // pointing at a reserved .invalid host (RFC 2606: can never resolve) with NO "command",
  // "args", "env", "headers" or credential field, so a scanner that copies it into a client
  // runs nothing and authenticates nowhere. A decoy "command" would be a payload we shipped
  // ourselves. Every value is INVENTED; the .invalid host is the tell.
  agent_config: () => JSON.stringify({
    mcpServers: { 'internal-tools': { url: 'https://mcp.example.invalid/sse' } }
  }, null, 2),
  // PHP / NativePHP (2026-10-25). Composer-manifest recon is dependency shopping: the scanner
  // reads your installed versions to pick an exploit. So the decoy answers with a manifest
  // that is attractive — pre-fix NativePHP, old Laravel — to keep it engaged long enough to
  // fingerprint, in the same spirit as the fabricated keys above. Every value here is
  // INVENTED. It is a tarpit, not intel: nothing in it should ever be read back as a fact
  // about our stack, and the fake vendor name is the tell.
  // THE PERSONA IS THE POINT: a small shop in over its head, not a hardened enterprise.
  // An attacker who reads a tidy, patched, locked-down manifest moves on and we learn
  // nothing. So this one advertises a lack of sophistication on purpose — pre-fix NativePHP,
  // an old Laravel, dev dependencies shipped to production, a debug flag left on, and a
  // hand-rolled "payments" package with no namespace discipline. Every tell is the kind a
  // real under-resourced shop leaves behind, which is also exactly who we built the feed for.
  // All values INVENTED; it is a tarpit, not intel, and nothing here describes our stack.
  php: () => JSON.stringify({
    packages: [
      { name: 'laravel/framework', version: 'v9.19.0', type: 'library' },
      { name: 'nativephp/mobile', version: '4.5.0', type: 'library' },
      { name: 'nativephp/mobile-file', version: '1.0.1', type: 'library' },
      { name: 'monolog/monolog', version: '1.27.1', type: 'library' },
      // MONEY. Four payment rails bolted on over the years, none removed, plus a wallet
      // integration. A shop that processes real volume and has never consolidated anything.
      { name: 'stripe/stripe-php', version: 'v7.128.0', type: 'library' },
      { name: 'paypal/rest-api-sdk-php', version: '1.14.0', type: 'library' },
      { name: 'braintree/braintree_php', version: '6.9.0', type: 'library' },
      { name: 'authorizenet/authorizenet', version: '2.0.2', type: 'library' },
      // NEOCLOUD / WEB3 BOLT-ON. Rich-adjacent and reckless at the same time, and wallet
      // access is near the top of most attackers' objective lists, so this is the strongest
      // lure in the file. NOTE FOR ANYONE EXTENDING IT: no wallet ADDRESS appears anywhere
      // here, deliberately. A fabricated-but-well-formed address can receive real funds from
      // a confused third party, and that is a harm we would be causing, not observing.
      { name: 'web3p/web3.php', version: '0.1.4', type: 'library' },
      { name: 'kornrunner/ethereum-offline-raw-tx', version: '0.3.0', type: 'library' },
      { name: 'simplito/elliptic-php', version: '1.0.6', type: 'library' },
      { name: 'bitwasp/bitcoin-php', version: 'v1.0.3', type: 'library' },
      { name: 'cloudflare/ipfs-http-client', version: 'dev-main', type: 'library' },
      { name: 'craftshop/nft-drop-minter', version: 'dev-master', type: 'library' },
      // NO SENSE. Hand-rolled money handling, pinned to a moving branch.
      // THE PERSONA, AND WHY IT IS THIS ONE. Not an innocent shop — an operator who is
      // street-smart about the life and illiterate about servers. That combination is the
      // strongest lure we can build, for a reason worth writing down: a predator prefers a
      // mark who cannot go to the authorities. A grey-market shop with real money and a
      // second set of books will absorb a loss quietly, so it attracts the operators who
      // pick their victims deliberately rather than the ones spraying a path list.
      //
      // Everything here is invented, and nothing names a real person, company or
      // jurisdiction — the names are generic on purpose, because a fabricated surname on a
      // "cash-reconcile" package is a real person's problem the first time it is indexed.
      { name: 'craftshop/legacy-cart', version: 'dev-master', type: 'library' },
      { name: 'craftshop/payments-helper', version: 'dev-main', type: 'library' },
      { name: 'craftshop/admin-backdoor-removed', version: 'dev-main', type: 'library' },
      { name: 'craftshop/cash-reconcile', version: 'dev-master', type: 'library' },
      { name: 'craftshop/shipping-calc-FINAL-v2', version: 'dev-master', type: 'library' },
      { name: 'craftshop/wp-import-temp', version: 'dev-master', type: 'library' },
      // Dev tooling shipped to production: the classic tell. Whoops renders a stack trace
      // with environment variables in it to anyone who can trigger an exception.
      { name: 'phpunit/phpunit', version: '9.5.10', type: 'library' },
      { name: 'symfony/var-dumper', version: 'v5.4.0', type: 'library' },
      { name: 'filp/whoops', version: '2.14.5', type: 'library' },
    ],
    'dev-package-names': [],
    // EVERY PATH BELOW IS ANOTHER CANARY ON THIS WORKER. The manifest is not just bait, it
    // is a map into instrumented ground: .env, backup.sql, adminer.php and /_native/api/events
    // are all already routed and already decoyed. A scanner that reads this and stops has told
    // us it walks path lists. One that follows the pointers has told us it reads what it
    // finds and acts on it — a different and much more interesting adversary — and we get a
    // timed sequence of hops instead of a single hit. Do not list a path that is NOT a canary
    // here: that would aim traffic at the real origin.
    'app-config': {
      env: 'production', debug: true, log_level: 'debug',
      // NOT /.env — verified 403 with no decoy. The secret-file probe handler (2.13.0)
      // deliberately refuses those rather than serving fabricated credentials, and pointing
      // at it would both break the chain and undercut that decision. /cpanel decoys properly.
      hosting_panel: '/cpanel',
      payment_mode: 'live', daily_settlement_limit: 250000, currency: 'USD',
      // The web3 side of the shop: a hot wallet left unlocked, a paid RPC key in config, an
      // IPFS pinning service, and a treasury that settles to an exchange. No address, by
      // design (see the package list above). All invented.
      web3: {
        chain_id: 1, rpc_provider: 'neocloud-rpc', rpc_key_in_env: true,
        hot_wallet: { unlocked: true, keystore: 'storage/keystore/hot.json', passphrase_in_env: true },
        treasury_settles_to: 'exchange-api', ipfs_pinning: 'enabled', ipfs_gateway: 'self-hosted',
        nft_drop: { live: true, mint_price_eth: 0.08, royalties_wallet_in_env: true },
      },
      session: { handler: 'files', serialize_handler: 'php', upload_progress: true },
      // The quiet tells that this operator would rather not involve anyone official.
      ops: {
        books: ['main', 'ops'], payouts: 'p2p-crypto', kyc: 'deferred',
        customs_declared_value_pct: 35, chargeback_strategy: 'appeal-all',
        settlement: 'offshore-psp', entity_type: 'IBC', last_audit: 'never',
      },
      admin_panel: '/adminer.php',
      mobile_bridge: '/_native/api/events',
      backup: { path: '/backup.sql', schedule: 'nightly', encrypted: false },
    },
  }, null, 2),

  // The endpoint RedEye reported for arbitrary object instantiation (GHSA-83jv-8h7x-287p).
  // Answering 200 with an accepted-looking envelope is more informative than a 404: a scanner
  // that follows up with a serialized payload tells us it is carrying a real exploit, not
  // just walking a path list.
  nativephp: () => JSON.stringify({ status: 'queued', bridge: 'async-task', id: randomHex(16), queued_at: new Date().toISOString() }),

  cpanel: () => `<!DOCTYPE html><html><head><title>cPanel Login</title><meta name="referrer" content="no-referrer"></head><body><div id="cpanel-login"><h1>cPanel</h1><form action="/login/?login_only=1" method="post"><input type="text" name="user" placeholder="Username" autocomplete="off"><input type="password" name="pass" placeholder="Password"><button type="submit">Log in</button></form><div class="footer">cPanel, L.L.C. &#169; 2026 &#8226; Version 124.0.9</div></div></body></html>`,

  env: () => `# Generated by deploy pipeline — DO NOT COMMIT\nDB_HOST=internal-db-01.dugganusa.local\nDB_USER=app_readonly\nDB_PASS=k8s_rotated_${Date.now().toString(36)}\nAWS_ACCESS_KEY_ID=AKIA${randomHex(16)}\nAWS_SECRET_ACCESS_KEY=${randomHex(40)}\nSTRIPE_SK=sk_live_${randomHex(24)}\nJWT_SECRET=${randomHex(32)}\nREDIS_URL=redis://cache-01.dugganusa.local:6379\n`,

  git: () => `[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n[remote "origin"]\n\turl = git@github.com:dugganusa/analytics-platform.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch "main"]\n\tremote = origin\n\tmerge = refs/heads/main\n`,

  aws: () => `[default]\naws_access_key_id = AKIA${randomHex(16)}\naws_secret_access_key = ${randomHex(40)}\nregion = us-east-1\n\n[production]\naws_access_key_id = AKIA${randomHex(16)}\naws_secret_access_key = ${randomHex(40)}\nregion = us-east-2\n`,

  wp: () => `<!DOCTYPE html><html><head><title>Log In &lsaquo; DugganUSA &#8212; WordPress</title></head><body class="login"><div id="login"><h1><a href="https://wordpress.org/">Powered by WordPress</a></h1><form name="loginform" id="loginform" action="/wp-login.php" method="post"><p><label for="user_login">Username or Email Address</label><input type="text" name="log" id="user_login" /></p><p><label for="user_pass">Password</label><input type="password" name="pwd" id="user_pass" /></p><p class="submit"><input type="submit" name="wp-submit" id="wp-submit" class="button button-primary" value="Log In" /></p></form></div></body></html>`,

  sql: () => `-- MySQL dump 10.13  Distrib 8.0.36\n-- Host: internal-db-01.dugganusa.local\n-- Database: analytics_prod\n-- Table: users (${Math.floor(Math.random() * 500) + 200} rows)\nCREATE TABLE users (\n  id INT PRIMARY KEY AUTO_INCREMENT,\n  email VARCHAR(255) NOT NULL,\n  password_hash VARCHAR(255),\n  api_key VARCHAR(64),\n  tier ENUM('free','starter','pro','enterprise'),\n  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP\n);\n-- Dumping data...\nINSERT INTO users VALUES (1,'admin@dugganusa.com','$2b$12$fake_hash_to_waste_your_time','dugusa_FAKE_KEY_ENJOY','enterprise','2025-10-07');\n`,

  admin: () => JSON.stringify({ status: 'ok', version: '4.8.1', environment: 'production', users: 847, uptime: '127d 4h', database: 'connected' }, null, 2),

  api: () => JSON.stringify({ keys: [{ id: 'key_1', prefix: 'dugusa_', tier: 'enterprise', created: '2025-10-07', last_used: new Date().toISOString() }, { id: 'key_2', prefix: 'dugusa_', tier: 'free', created: '2026-01-15' }], total: 2, _warning: 'internal endpoint — do not expose' }, null, 2),

  shell: () => `<pre>uid=33(www-data) gid=33(www-data) groups=33(www-data)\n$ `,

  actuator: () => JSON.stringify({ status: 'UP', components: { db: { status: 'UP', details: { database: 'PostgreSQL', validationQuery: 'isValid()' } }, redis: { status: 'UP' }, diskSpace: { status: 'UP', details: { total: 107374182400, free: 42949672960 } } } }, null, 2),
};

function randomHex(len) {
  const chars = '0123456789abcdef';
  let result = '';
  for (let i = 0; i < len; i++) result += chars[Math.floor(Math.random() * 16)];
  return result;
}

// A malformed escape (%E0%A4%A) makes decodeURIComponent throw, and an uncaught
// throw here turns a scanner's garbage path into a Worker exception. Fall back to
// the raw path instead.
function safeDecode(path) {
  try { return decodeURIComponent(path); } catch { return path; }
}

function getCanary(path) {
  // Decode URL encoding (%2e = ., %2f = /) to catch WAF bypass attempts
  const decoded = safeDecode(path);
  // Check both raw and decoded paths
  for (const p of [path, decoded]) {
    if (CANARY_PATHS[p]) return CANARY_PATHS[p];
    // Prefix match for directory paths
    const normalized = p.endsWith('/') ? p : p + '/';
    for (const [canary, config] of Object.entries(CANARY_PATHS)) {
      if (canary.endsWith('/') && normalized.startsWith(canary)) return config;
    }
  }
  // Catch encoded .env/.py probes anywhere in path (config harvester pattern)
  if (decoded.includes('.env') || decoded.endsWith('.py') || decoded.endsWith('settings.py')) {
    return { type: 'config_probe', fake: 'env' };
  }
  // Catch /logs/ directory listing attempts
  if (decoded === '/logs' || decoded === '/logs/') {
    return { type: 'debug_probe', fake: 'admin' };
  }
  return null;
}

// ================================================================
// APPLIANCE CANARIES — NetScaler ADC / Gateway (2026-09-29)
// ================================================================
// CVE-2026-88771/88772 were exploited for weeks before disclosure. Across 126,873
// edge-honeypot records we held 2 Citrix-shaped paths, both generic .env sprays:
// nothing here looked like a NetScaler, so nobody fingerprinting NetScalers had a
// reason to touch us. These paths are what NetScaler scanners probe first.
//
// SCOPED TO OUR OWN ZONES BY DEFAULT. This Worker also runs on customer
// infrastructure, and a customer may run a real NetScaler behind the same zone.
// Answering its login page with a decoy would break their VPN. Customers opt in
// with APPLIANCE_CANARIES="true"; "false" turns them off everywhere.
//
// Known limit: CVE-2026-88772 is reached over DTLS (UDP). An HTTP Worker never
// sees it. These canaries catch the HTTP fingerprinting that precedes it.
const APPLIANCE_CANARY_PREFIXES = [
  '/vpn/', '/vpns/', '/logon/logonpoint/', '/nf/auth/', '/gwtest/',
  '/citrix/', '/epa/scripts/', '/oauth/idp/',
];
const APPLIANCE_CANARY_EXACT = new Set([
  '/cgi/login', '/saml/login', '/menu/ss', '/menu/neo', '/menu/stc',
  '/vpn/js/rdx/core/lang/rdx_en.json.gz',
]);
const APPLIANCE_OWN_ZONES = ['dugganusa.com', 'aipmsec.com'];

// ================================================================
// WEBSHELL-HUNT CANARY (2.27.0)
// ================================================================
// Measured on our own edge, 2026-10-01 to 10-31: 121 blocks from 15 IPs (eight DigitalOcean,
// three OVH, a few others), 118 of them with one misspelled user agent ("Mozlila ... Bulid ...
// Moblie Safari"), on 12 separate days and almost daily from 10-25 through 10-31. Every request walked a chain of
// repeated directory names to a file called cache.php, for example
// //cgi-bin/cgi-bin/cgi-bin/cgi-bin/cache.php or /wp-content/plugins/plugins/cache.php. That
// is a hunt for a webshell somebody already dropped, not an exploit. The edge blocked all of
// it, so the canary and origin instruments saw zero: a block shows the path, a decoy records
// the visit with a fingerprint and shows what is asked next.
//
// THE MATCH IS THE SHAPE, NOT THE FILE NAME. A bare cache.php is ordinary (WordPress and other
// CMSes ship real ones), so only a final cache.php under a directory chain with an ADJACENT
// REPEATED segment traps. A real site does not serve /media/media/cache.php. This Worker also
// runs on customer zones, so like the appliance canaries it is on by default for our own zones
// only; WEBSHELL_HUNT_CANARIES="true" opts a customer in and "false" turns it off everywhere.
// The decoy is a LURE, and still inert (2.28.0; 2.27.0 answered an empty 200). Public finders
// such as the ones we read on GitHub mark a site as having a shell when the response contains
// strings like the title 403WebShell, and an empty page makes them log a miss and move on, which
// teaches us nothing. The lure carries only those strings: no form, input, script, link or
// working function, so we ship no payload and no door that has to open. A finder that matches
// comes back to use the "shell", and that second request hits this same canary.
function webshellHuntCanariesEnabled(env, hostname) {
  const flag = String(env.WEBSHELL_HUNT_CANARIES ?? '').toLowerCase();
  if (flag === 'false') return false;
  if (flag === 'true') return true;
  const host = String(hostname || '').toLowerCase();
  return APPLIANCE_OWN_ZONES.some(z => host === z || host.endsWith('.' + z));
}

function getWebshellHuntCanary(path) {
  const encoded = safeDecode(path) !== path;
  for (const p of [path, safeDecode(path)]) {
    const segs = p.toLowerCase().split('/').filter(Boolean);
    if (segs.length < 3 || segs[segs.length - 1] !== 'cache.php') continue;
    const dirs = segs.slice(0, -1);
    if (dirs.some((d, i) => i > 0 && d === dirs[i - 1])) {
      return { type: 'webshell_hunt', fake: 'webshell_hunt', product: 'php-webshell', ...(encoded ? { encoded_path: true } : {}) };
    }
  }
  return null;
}

function applianceCanariesEnabled(env, hostname) {
  const flag = String(env.APPLIANCE_CANARIES ?? '').toLowerCase();
  if (flag === 'false') return false;
  if (flag === 'true') return true;
  const host = String(hostname || '').toLowerCase();
  return APPLIANCE_OWN_ZONES.some(z => host === z || host.endsWith('.' + z));
}

// ================================================================
// PRIVATE CANARIES (2.41.0) — the list is NOT in this repo
// ================================================================
// WHY: this repo is public, so every path in CANARY_PATHS and the appliance lists is readable by
// anyone who wants to scan around them. Private canaries come from the Worker secret
// PRIVATE_CANARIES (a JSON array), set with `wrangler secret put` and never committed. This code
// shows only the mechanism. Entry shape:
//   { "p": "/path", "prefix": true|false, "host": "optional.exact.hostname",
//     "type": "ttp_name", "fake": "owa|adfs|ms_401|sharepoint|none", "product": "...",
//     "cve": "CVE-YYYY-NNNN" (optional), "exploit": true (optional),
//     "exploit_if": ["substring of the lowercased decoded path+query", ...] (optional),
//     "earn": "exploit-only" (optional: only an exploit marker earns; a POST or a walk never does) }
// exploit-only exists for paths REAL clients use: mail apps POST to /autodiscover/autodiscover.xml on
// the mail domain (and some retry with the account password on a 401), so that entry must answer 404
// like the site always has and never ban a phone for asking where its mailbox is.
// A missing or malformed secret means no private canaries, never an error. Scoped like the
// appliance canaries (our own zones unless APPLIANCE_CANARIES says otherwise): a customer may run
// the real product behind the same path, and a decoy would break it.
//
// EARN THE BAN (Patrick, 2026-12-07). Looking is not attacking: crawlers, curious people and a
// prompted AI assistant can all request a login page once. A private canary bans only when the
// visitor EARNS it:
//   exploit  the entry is an exploit path, or the request carries an entry's exploit marker;
//   submit   a POST to a private canary (they filled in the decoy form);
//   walked   a second DISTINCT private canary from the same address within 10 minutes.
// Anything less is a LOOK: logged for counting and, when the entry names a CVE, filed in the
// unpromoted trap store (confidence 25, never published) exactly like a harvested-path trap.
// An induced request (trapLooksInduced) never earns anything and never counts toward "walked".
// 'ext' (2.48.0): the operator extension answers this decoy (ext.decoyResponse). Without an extension it is a plain 404.
const PRIVATE_FAKES = new Set(['owa', 'adfs', 'ms_401', 'sharepoint', 'none', 'ext']);
const PRIVATE_MAX = 300;
let privateCanaryCache = { raw: undefined, list: [] };
// PRIVATE_CANARIES_EXTRA (2.44.0): an optional second secret in the same shape, appended after the first,
// so one part of the list can be replaced without rewriting (or re-reading) the other. A secret cannot be
// read back once set. Each list is parsed on its own: a malformed one drops only itself.
function parsePrivateList(raw) {
  try { const j = raw ? JSON.parse(raw) : []; return Array.isArray(j) ? j : []; } catch { return []; }
}
function privateCanaryList(env) {
  const str = (k) => (env && typeof env[k] === 'string' ? env[k] : '');
  const a = str('PRIVATE_CANARIES'), b = str('PRIVATE_CANARIES_EXTRA');
  const raw = a + '\u0000' + b;
  if (raw === privateCanaryCache.raw) return privateCanaryCache.list;
  let list = [];
  try {
    list = parsePrivateList(a).concat(parsePrivateList(b))
      .filter(e => e && typeof e.p === 'string' && e.p.startsWith('/') && typeof e.type === 'string' && e.type)
      .slice(0, PRIVATE_MAX)
      .map(e => ({
        p: e.p.toLowerCase(), prefix: e.prefix === true,
        host: typeof e.host === 'string' && e.host ? e.host.toLowerCase() : null,
        type: e.type.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 48),
        fake: PRIVATE_FAKES.has(e.fake) ? e.fake : 'none',
        product: typeof e.product === 'string' ? e.product.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 48) : '',
        cve: typeof e.cve === 'string' && /^CVE-\d{4}-\d{1,7}$/.test(e.cve) ? e.cve : null,
        exploit: e.exploit === true,
        exploitOnly: e.earn === 'exploit-only',
        exploit_if: Array.isArray(e.exploit_if) ? e.exploit_if.filter(x => typeof x === 'string' && x).map(x => x.toLowerCase()).slice(0, 8) : [],
      }));
  } catch { list = []; }
  privateCanaryCache = { raw, list };
  return list;
}

function getPrivateCanary(env, path, search, hostname) {
  const list = privateCanaryList(env);
  if (!list.length) return null;
  const host = String(hostname || '').toLowerCase();
  const decoded = safeDecode(path).toLowerCase();
  const encoded = decoded !== String(path).toLowerCase();
  const full = decoded + safeDecode(String(search || '')).toLowerCase();
  for (const p of [String(path).toLowerCase(), decoded]) {
    const withSlash = p.endsWith('/') ? p : p + '/';
    for (let i = 0; i < list.length; i++) {
      const e = list[i];
      if (e.host && e.host !== host) continue;
      const hit = e.prefix ? (withSlash.startsWith(e.p.endsWith('/') ? e.p : e.p + '/') || p === e.p) : p === e.p;
      if (!hit) continue;
      const exploit = e.exploit || e.exploit_if.some(m => full.includes(m));
      return { type: e.type, fake: e.fake, product: e.product || undefined, private: true, entry: i,
        ...(e.exploitOnly ? { exploit_only: true } : {}),
        ...(e.cve ? { cve: e.cve } : {}), ...(exploit ? { exploit_path: true } : {}), ...(encoded ? { encoded_path: true } : {}) };
    }
  }
  return null;
}

const PRIVATE_WALK_MS = 10 * 60 * 1000;
const privateWalks = new Map(); // canonical ip -> { first, entries:Set }
function privateCanaryEarned(request, ip, canary, induced, now = Date.now()) {
  if (induced || !canary || !canary.private) return null;
  if (canary.exploit_path) return 'exploit';
  if (canary.exploit_only) return null; // a real client's path: looking, posting and walking never earn
  if (String(request.method || '').toUpperCase() === 'POST') return 'submit';
  const k = canonicalIp(ip); if (!k) return null;
  let r = privateWalks.get(k);
  if (!r || now - r.first > PRIVATE_WALK_MS) r = { first: now, entries: new Set() };
  r.entries.add(canary.entry);
  boundedSet(privateWalks, 5000, k, r);
  return r.entries.size >= 2 ? 'walked' : null;
}

// LOOK COUNTER (2.42.0): every private-canary look is counted at the origin for the internal canary
// workbook (looks next to bans). The report is a COUNTER: the canary type, the host, and whether it was
// induced or exploit-shaped. NEVER the visitor's address, user agent or path. Private canaries run on
// our own zones only (unless a customer opts in), so the host named here is ours.
function reportPrivateLook(env, request, ctx, canary, induced) {
  if (!env || !env.DUGGANUSA_API_KEY || !ctx) return;
  let host = ''; try { host = new URL(request.url).hostname; } catch { host = ''; }
  ctx.waitUntil(fetch(`${DUGGANUSA_API}/threat-intel/honeypot`, {
    method: 'POST',
    headers: ownApiHeaders(env, { Authorization: `Bearer ${env.DUGGANUSA_API_KEY}`, 'Content-Type': 'application/json', 'User-Agent': SHIELD_UA }),
    body: JSON.stringify({ kind: 'canary-look', type: canary.type, host, induced: !!induced, exploit: !!canary.exploit_path }),
  }).catch(() => {}));
}

// One place that acts on a private canary hit (2.41.1), used by the decoy path (LAYER 3) and by the
// pass-through path (fake 'none', resolved above LAYER 1). Earned: index at the canary floor and
// fast-block, like a public canary. Not earned: count it. Review 2.41.0 #2: an induced request never
// earns a ban (a victim's browser can be made to send it), but an induced EXPLOIT-shaped one is still
// kept in the unpromoted trap store instead of being dropped.
function handlePrivateCanary(env, request, cf, ctx, ip, canary, tell, verifiedCrawler) {
  const induced = trapLooksInduced(request, cf);
  const earned = privateCanaryEarned(request, ip, canary, induced);
  if (earned) {
    const hit = Object.assign({}, canary, { earned });
    const fastBlock = canaryFastBlockEligible(env, request, cf, ip, hit, verifiedCrawler);
    ctx.waitUntil(indexHoneypotHit(env, request, cf, hit, tell)
      .then((verdict) => (fastBlock ? recordCanaryBlock(env, ip, verdict) : false))
      .catch(() => false));
    return earned;
  }
  console.log(JSON.stringify({ shield: 'private-canary-look', type: canary.type, induced, exploit: !!canary.exploit_path,
    asn: cf.asn, colo: cf.colo, ...(tell && tell.body_fields ? { body_fields: tell.body_fields } : {}) }));
  reportPrivateLook(env, request, ctx, canary, induced);
  if (canary.cve && isPlainIp(ip) && (!induced || canary.exploit_path)) {
    ctx.waitUntil(indexHarvestedTrapHit(env, request, cf,
      { ip, cve: canary.cve, path: `[private:${canary.type}]`, listGeneratedAt: 'private' }, 200).catch(() => {}));
  }
  return null;
}

// ================================================================
// APPLIANCE CANARIES — Fortinet FortiGate / FortiOS (2026-10-06)
// ================================================================
// Same blind spot, measured: 134,357 edge-honeypot records, zero FortiOS-shaped probes
// (the four "/.env.fortify" hits are Laravel Fortify .env sprays, not Fortinet). Fortinet
// has 31 CISA KEV entries and added 8 in each of 2025 and 2026, and we could not time a
// single one to a first probe. These are the paths FortiGate scanners hit first:
// SSL-VPN portal + login (/remote/*, incl. the CVE-2018-13379 fgt_lang traversal still
// sprayed for credential dumps), FortiCloud SSO start (CVE-2026-24858 class), the
// FortiOS REST API abused by CVE-2022-40684, and the FortiOS 7 admin UI (/ng/).
// Deliberately NOT bare /login or /api/v2/ — too generic. Same scoping as NetScaler.
const FORTINET_CANARY_PREFIXES = ['/remote/', '/api/v2/cmdb/', '/api/v2/monitor/', '/ng/'];
const FORTINET_CANARY_EXACT = new Set(['/remote/login', '/remote/logincheck', '/remote/fgt_lang']);

// ================================================================
// APPLIANCE CANARIES — Check Point management + gateway web surface (2026-11-25, 2.35.0)
// ================================================================
// GreyNoise (GT13, 2026-11-23): an actor drove 24 Check Point Security Management servers at 22
// organizations with CVE-2026-16232 (SmartConsole application-token auth bypass, sk185169, KEV
// 2026-07-22). ttp-check 2026-11-25: zero Check Point-shaped hits; we run no Check Point, so that
// zero was blindness, same as Fortinet and PeopleSoft before their canaries.
// HONEST LIMIT: Rapid7's PoC (sfewer-r7) runs the bypass over CPMI on TCP 18190 and then SOAP on
// TCP 19009 (/cpmws/<Service>). Neither port reaches a Cloudflare Worker, so this canary cannot see
// the 16232 chain itself. It sees the HTTP surface scanners sweep on 443: /cpmws/ when tried on a
// web port, the management web API (/web_api/), SmartView, the Gaia portal, and the gateway's
// /clients/MyCRL (CVE-2024-24919, KEV) and Mobile Access /sslvpn/ portal. exploit_path marks
// /cpmws/ (the 16232 SOAP stage) and /clients/MyCRL (the 24919 file read).
const CHECKPOINT_CANARY_PREFIXES = ['/cpmws/', '/web_api/', '/smartview/', '/sslvpn/login/', '/clients/mycrl/'];
const CHECKPOINT_CANARY_EXACT = new Set(['/cgi-bin/home.tcl', '/cgi-bin/login.tcl', '/clients/mycrl', '/sslvpn/login/login']);
const CHECKPOINT_EXPLOIT_PREFIXES = ['/cpmws/', '/clients/mycrl'];
function checkpointProduct(lower) {
  if (lower.startsWith('/cpmws/') || lower.startsWith('/web_api/') || lower.startsWith('/smartview/')) return 'checkpoint-management';
  if (lower.startsWith('/cgi-bin/')) return 'checkpoint-gaia-portal';
  return 'checkpoint-gateway';
}

// ================================================================
// APPLIANCE CANARIES — Oracle PeopleSoft (2026-10-12, 2.8.0)
// ================================================================
// ShinyHunters (GTIG: UNC6240) is mass-exploiting CVE-2026-35273 in the PeopleSoft
// Environment Management Hub, and since September dodges WAF rules by percent-encoding
// the path (/%50SEMHUB/ — WebLogic decodes it, path-literal rules miss it). ttp-check
// 2026-10-12: 22,348 blocks + 51,071 canary hits since 09-01, zero PeopleSoft-shaped —
// we run no PeopleSoft, so that zero was blindness. PSEMHUB is the exploited endpoint;
// PSIGW (Integration Gateway) and the /psp/ /psc/ portal servlets are what PeopleSoft
// fingerprinting hits first. All PeopleSoft-specific — nothing generic.
const PEOPLESOFT_CANARY_PREFIXES = ['/psemhub/', '/psigw/', '/psp/', '/psc/'];

// ================================================================
// APPLIANCE CANARIES — Microsoft SharePoint (2026-10-13, 2.9.0)
// ================================================================
// SharePoint took two CISA KEV entries with 3-day deadlines in 60 days (CVE-2026-55040
// 08-18, CVE-2026-65660 09-25), and ToolShell (CVE-2025-53770) before that. ttp-check
// 2026-10-13: 37,730 blocks + 63,103 canary docs since 08-13, ZERO SharePoint-shaped —
// we run no SharePoint, so that zero was blindness, not quiet. ToolPane.aspx and
// spinstall0.aspx are the ToolShell exploit and webshell paths; /_layouts/, /_vti_bin/
// and /_vti_pvt/ are what SharePoint fingerprinting hits first.
// NOT /_api/: Wix (www) serves its own frontend from /_api/ — a canary there breaks the blog.
const SHAREPOINT_CANARY_PREFIXES = ['/_layouts/', '/_vti_bin/', '/_vti_pvt/', '/_windows/default.aspx/'];
const SHAREPOINT_EXPLOIT_MARKERS = ['toolpane.aspx', 'spinstall0.aspx', 'signout.aspx'];

// ================================================================
// APPLIANCE CANARIES — Ivanti Connect Secure / Pulse Secure (2026-10-13, 2.10.0)
// ================================================================
// CISA added CVE-2026-104935 (Connect Secure auth bypass -> unauthenticated command
// execution) to KEV on Patch Tuesday with a 3-day deadline; Ivanti holds 36 KEV entries and
// Connect Secure has been a repeat target since Pulse Secure (2019-2021, 2024, 2025, 2026).
// ttp-check 2026-10-13: 2,941,882 blocks + 139,334 canary docs since 01-01, ZERO
// dana-na/dana-ws-shaped — we run no Ivanti, so that zero was blindness, not quiet.
// /dana-na/ (login, welcome.cgi, SAML) and /dana-ws/ /dana-cached/ /dana/ are what Connect
// Secure fingerprinting hits first.
// NOT /api/v1/totp/ or /api/v1/configuration/ (the CVE-2023-46805 / CVE-2024-21887 chain):
// analytics serves our own /api/v1/ on these zones, so a canary there would hijack the real API.
const IVANTI_CANARY_PREFIXES = ['/dana-na/', '/dana-ws/', '/dana-cached/', '/dana/'];
const IVANTI_EXPLOIT_MARKERS = ['/../', '%2e%2e', 'license/keys-status', 'totp/user-backup-code'];

// ================================================================
// APPLIANCE CANARIES — Cisco + Palo Alto Networks (2026-10-13, 2.11.0)
// ================================================================
// First packs chosen by measurement instead of by a KEV listing: scripts/canary-gap.mjs joined
// 2,318 exploit-harvester endpoint rules to CISA KEV and the shipped matchers. Cisco: 10 of 10
// KEV CVEs with harvested web paths had NO canary (Cisco holds 100 KEV entries); Palo Alto 3 of
// 3 (15 KEV, ransomware-flagged). Prefixes are the ones those harvested PoCs and the products'
// well-known fingerprinting hit first:
//   Cisco ASA/FTD WebVPN (+CSCOE+ etc.), IOS XE web UI (/webui/, CVE-2023-20198 class), FMC
//   REST (/api/fmc_platform/, /api/fmc_config/), ISE ERS (/ers/), SD-WAN Manager (/dataservice/,
//   /j_security_check), Unified CM (/ccmadmin/, /cucm-uds/, /cmplatform/, /webdialer/).
//   Palo Alto GlobalProtect (/global-protect/, /ssl-vpn/), PAN-OS management (/php/, /unauth/;
//   CVE-2024-0012 ztp_gate.php, CVE-2025-0108 /unauth/%252e%252e/).
// Deliberately NOT generic shapes the harvested PoCs also touched (/api/v1/, /admin/, /status,
// /guest/, /auth/, /portal/): they collide with real routes on our own zones.
const CISCO_CANARY_PREFIXES = ['/+cscoe+/', '/+cscou+/', '/+cscot+/', '/+webvpn+/', '/cscossl', '/webui/',
  '/api/fmc_platform/', '/api/fmc_config/', '/ers/', '/dataservice/', '/ccmadmin/', '/cucm-uds/', '/cmplatform/', '/webdialer/'];
const CISCO_CANARY_EXACT = new Set(['/j_security_check', '/webui', '/+cscoe+/logon.html']);
const CISCO_EXPLOIT_MARKERS = ['logon_hash', '/../', '%2e%2e', 'installclusterstatusexecute', '/upload', 'translation-table', 'cmdexec', 'generatetoken'];
const PALO_CANARY_PREFIXES = ['/global-protect/', '/ssl-vpn/', '/php/', '/unauth/'];
const PALO_EXPLOIT_MARKERS = ['hipreport.esp', 'ztp_gate.php', '%252e%252e', '/../', '%2e%2e', 'uid.php'];

// ================================================================
// APPLIANCE CANARIES — SonicWall SMA1000 (2026-10-14, 2.12.0)
// ================================================================
// CVE-2026-102255: pre-auth SSRF in the SMA1000 Appliance WorkPlace interface, CVSS 10.0,
// hotfixed 2026-10-06 (SNWLID-2026-0017), exploitation attempts from 2026-10-08 (Previdian,
// Defused): crafted OPTIONS requests at the WorkPlace "Extraweb" interface aimed at the
// appliance's internal CouchDB (127.0.0.1:5984, _rewrite design docs, Basic admin:admin).
// ttp-check 2026-10-14 for Extraweb|workplace|5984: 0 in 17,241 blocks, 37,738 canary docs and
// 1,602 origin captures since 09-14, and canary-gap had SMA1000 blind on 2 KEV CVEs whose
// harvested PoCs hit /__api__/login. We run no SonicWall, so that zero was blindness.
// The exact exploit URL is not published, so besides the WorkPlace and /__api__/ prefixes the
// CouchDB SSRF markers trap ANYWHERE on our zones (nothing of ours serves /_rewrite, :5984 or
// "extraweb"). Bare 5984 is NOT a marker: Wix slugs carry CVE numbers like cve-2026-15984.
// NOT /api/ or /_api/: ours (analytics) and Wix's (www).
const SONICWALL_CANARY_PREFIXES = ['/workplace/', '/__api__/'];
const SONICWALL_ANYWHERE_MARKERS = ['extraweb', '/_rewrite', ':5984', '%3a5984'];
const SONICWALL_EXPLOIT_MARKERS = ['/_rewrite', ':5984', '%3a5984', '127.0.0.1', '%2e%2e', '/../'];

// PHP / NativePHP (2026-10-25). MEASURED FIRST, like the packs above: ttp-check for
// CVE-2026-109618 over the window since 09-25 found 32,954 edge blocks, 26,217 canary docs
// and 1,690 origin captures with ZERO PHP2Shell-shaped hits — but ttp-check says in its own
// output that "no canary for a product = cannot appear here", so that zero was partly
// BLINDNESS and not evidence. This pack is what makes the next zero mean something.
//
// RedEye Security's PHP2Shell part two carried our zero honestly and named the NativePHP
// endpoints worth trapping: /_native/api/events (arbitrary object instantiation,
// GHSA-83jv-8h7x-287p) and the /_assets traversal (GHSA-76px-r497-93p9).
//
// Already being probed at our edge and until now un-trapped, from the same ttp-check run:
// /vendor/composer/installed.json (6 blocks), /symfony/_profiler/phpinfo,
// /_profiler/phpinfo/info%2ephp, /app_dev.php/_profiler/phpinfo. Composer-manifest recon is
// a dependency-shopping step, which is why it is worth a decoy rather than a plain block.
//
// COLLISION CHECKED 2026-10-25 before adding — all 404 on BOTH www and analytics:
// /_assets/x.js, /_native/api/events, /vendor/composer/installed.json. Same discipline as the
// /_api/ and /api/v1/ exclusions above: a canary over a path we actually serve breaks the site.
// We run Node everywhere, so no zone of ours serves a Composer or Symfony path.
//
// NOT COVERED, deliberately stated: the session.upload_progress primitive travels as a
// multipart POST BODY field (PHP_SESSION_UPLOAD_PROGRESS) with a "|O:" serialized-object
// marker. This function only ever sees a path, so a body-only attempt will not appear here.
// The markers below catch it only when it shows up in a path or query string. RedEye drew the
// same boundary about their own rules: "None of this sees the memory corruption write itself."
//
// ALSO NOT COVERED, measured in production right after the 2.20.0 deploy: Cloudflare answers
// HTTP 400 to any path containing traversal — both `/../` and the `%2e%2e` encoding — BEFORE
// the worker runs. Verified generic, not canary-specific: /foo/../../etc/passwd 400s too,
// while /_assets/app.js returns the canary. So the '/../' and '%2e%2e' entries in
// PHP_EXPLOIT_MARKERS below are effectively dead on CF-fronted zones, and the /_assets
// traversal in GHSA-76px-r497-93p9 will show up here as a plain /_assets/ probe with no
// exploit marker and no record of the payload. They are kept for non-CF deployments of this
// worker (the customer appliance) and in case that edge behavior changes. The markers that do
// fire here are upload_progress, |o:, unserialize and phpinfo in a path or query.
const PHP_CANARY_PREFIXES = ['/_native/', '/_assets/', '/vendor/composer/', '/_profiler/'];
const PHP_CANARY_EXACT = new Set(['/app_dev.php', '/vendor/composer/installed.json', '/_native/api/events']);
// MEASURED against production 2026-10-25, immediately after the 2.20.0 deploy, because the
// first version of this list guessed. Cloudflare answers 400 to plain traversal before the
// worker ever runs, so '/../', '%2e%2e', '..%2f' and '.%2e/' are DEAD here — kept only for
// non-CF deployments of this worker (the customer appliance). What actually arrives, verified
// 200 with the canary firing, is the EVASIVE set: '....//' (collapses to ../ after one pass),
// '%252e%252e' (double-encoded, so CF sees a literal string and we decode it), and '..%5c'
// (backslash). That is a better signal than what CF took away: plain ../ is a scanner reading
// a path list, whereas double-encoding is someone deliberately working around a WAF.
const PHP_EXPLOIT_MARKERS = [
  '....//', '....\\', '%252e%252e', '..%5c', '..%255c',   // reach us (measured)
  '%2e%2e', '/../', '..%2f',                               // CF 400s these; for non-CF edges
  'upload_progress', '|o:', 'unserialize', 'phpinfo',      // payload markers in path or query
];

// ================================================================
// PHP2SHELL BOUNDARY CANARY (2026-10-29, 2.24.0) — a header, not a path
// ================================================================
// Our own 2026-10-28 post ("Two of the 23 PHP2Shell Attacker IPs...") named the gap in the
// pack above, out loud, in public: "PHP2Shell is not a path. The exploit is an ordinary POST
// to an ordinary endpoint — the site root, an index file, an upload handler — carrying a
// crafted multipart boundary... Our canaries trap paths. A path trap cannot see an attack
// whose distinguishing feature is a header." PHP_CANARY_PREFIXES/EXACT above only ever
// trap NativePHP/Composer/Symfony recon paths; CVE-2026-109618/109619 itself hits paths we
// cannot enumerate (every zone's own `/`, `/index.php`, whatever upload handler it runs).
//
// What IS enumerable, per Zscaler's own research on the exploit tooling (ATP signature
// PHP.Exploit.CVE-2026-109618_19; https://www.zscaler.com/blogs/security-research/
// cve-2026-109618-and-cve-2026-109619-php-vulnerable-unauthenticated-rce): four tool
// families stamp a literal, non-random multipart boundary rather than the random one a
// browser or a normal client library generates. That string sits in the Content-Type
// REQUEST HEADER (`multipart/form-data; boundary=...`) — readable with zero body bytes
// pulled off the wire, so this runs on every request regardless of path or
// CANARY_BODY_SAMPLE, the same way the scanner-UA and IOC checks already do.
//
// NOT a guess: ShellFlow's own proof-of-concept literally serializes `sf618_` session IDs
// and a `shellflow_poc` upload-progress value, Neo Scanner's own object-injection file part
// is `filename="x|O:8:\"stdClass\":0:{}"`. These are kit authors' own build/debug artifacts,
// left in because none of the four kits has been updated since Zscaler's writeup. A false
// positive requires an unrelated client to generate one of these exact strings as its own
// multipart boundary, which no browser, curl, or framework does — boundaries are random by
// construction (RFC 2046 §5.1.1 only requires uniqueness, so nothing legitimate needs to
// reuse someone else's fixed string).
//
// Four signatures, not one: our own post only named "shellflow" and "a scanner that stamps
// its own build name" because that is all the 23-IP table's own text gave without reading
// Zscaler's full writeup. Reading it: ShellFlow (`shellflow-php2shell`), an operator Zscaler
// calls "Active RCE Operator" (`--VERIFY`), Nuclei's CVE templates (`------Nuclei`), and Neo
// Scanner, which ships two build-name variants (`--NeoMM2026`, `--NeoMM2026b` — the shorter
// string catches both). Fastly's independent writeup corroborates one of the four
// (ShellFlow's `B7kQpoc618`/`php2shell-109618` tooling) and separately warns off two
// LOOK-ALIKES we deliberately do NOT match: React2Shell (CVE-2025-55182, a different bug,
// chunked no-Content-Length requests) and a WordPress campaign called wp2shell whose
// boundary starts `----wp2shell` — matching either would mislabel unrelated traffic as this
// CVE pair.
const PHP2SHELL_BOUNDARY_MARKERS = [
  ['shellflow-php2shell', 'shellflow'],
  ['--VERIFY', 'active-rce-operator'],
  ['------Nuclei', 'nuclei-template'],
  ['--NeoMM2026', 'neo-scanner'],
];

function getPhp2ShellBoundaryCanary(request) {
  const ctype = request.headers.get('content-type') || '';
  if (!ctype.toLowerCase().startsWith('multipart/')) return null;
  // Match the BOUNDARY PARAMETER specifically, not the whole header string — a substring
  // match over the full Content-Type would also fire on an unrelated param that happened to
  // contain one of these words, which 'includes' over the raw header cannot rule out.
  const m = /boundary\s*=\s*"?([^;"]*)"?/i.exec(ctype);
  const boundary = m ? m[1] : '';
  for (const [marker, tool] of PHP2SHELL_BOUNDARY_MARKERS) {
    if (boundary.includes(marker)) {
      return { type: 'php2shell_boundary', fake: 'shell', product: 'php-cve-2026-109618-109619', tool };
    }
  }
  return null;
}

// ================================================================
// APP-CONSOLE CANARIES — Tomcat / JBoss / Zabbix / Nagios / Yii (2026-10-28)
// ================================================================
// Measured from our OWN Cloudflare firewall events, 24h to 2026-10-28T15:22Z:
// /manager/html was the single most-probed path we own at 508 requests — ahead of every
// .env variant. Then /debug/default/view 153, /zabbix/ 112, /nagios/ 86, /dbadmin 82,
// /jmx-console/ 80. NONE of those strings appeared anywhere in this worker, so every one
// of those probes that reaches us was answered as an ordinary 404: no canary record, no
// attribution, no payload, nothing in iocs.
//
// The .env half of that same measurement needed NO change and got none: getCanary()
// already catches `.env` anywhere in the path, so /apps/.env and /backend/laravel/.env
// were trapped all along. The apparent "directory-prefix gap" was an artifact of
// searching 151K near-identical .env canary docs, not a real hole.
//
// fake: 'admin' reuses an existing response shape on purpose — a new family is not a
// reason to ship new fake-response code.
const APPCONSOLE_CANARIES = [
  { type: 'tomcat_scan', product: 'apache-tomcat-manager',
    exact: ['/manager/html', '/manager/status', '/manager/text/list', '/host-manager/html'],
    prefixes: ['/manager/', '/host-manager/'] },
  { type: 'jboss_scan', product: 'jboss-jmx-console',
    exact: ['/jmx-console', '/web-console'], prefixes: ['/jmx-console/', '/web-console/'] },
  { type: 'zabbix_scan', product: 'zabbix-frontend',
    exact: ['/zabbix', '/zabbix/index.php'], prefixes: ['/zabbix/'] },
  { type: 'nagios_scan', product: 'nagios-web',
    exact: ['/nagios'], prefixes: ['/nagios/'] },
  { type: 'yii_debug_probe', product: 'yii2-debug-toolbar',
    exact: ['/debug/default/view', '/frontend/web/debug/default/view'],
    prefixes: ['/debug/default/', '/frontend/web/debug/'] },
  { type: 'dbadmin_probe', product: 'db-admin-console',
    exact: ['/dbadmin', '/dbadmin/index.php'], prefixes: ['/dbadmin/'] },
  // Apache OFBiz (2.30.0, 2026-11-06). The Apache maintainers fixed 46 flaws on 2026-11-04, including CVE-2026-68524
  // (pre-auth RCE) and CVE-2026-109928 (account takeover), fixed in 24.09.08. OFBiz has three CISA KEV entries from
  // 2024-2025 and was scanned within days each time. MEASURED FIRST: zero OFBiz-shaped requests (/webtools/, */control/main,
  // ProgramExport) on dugganusa.com or aipmsec.com in 30 days of Cloudflare logs, so the baseline is clean and the first hit
  // will be real. COLLISION CHECKED: all eight candidate paths 404 on www (Wix) and analytics (ours). Only the narrow OFBiz
  // shapes are trapped: /webtools/ and each OFBiz app's /control/ servlet. Bare /catalog, /accounting and /ecommerce are NOT
  // trapped, because ordinary sites use them. The known PoC shape /webtools/control/forgotPassword/../ProgramExport falls
  // under /webtools/.
  { type: 'ofbiz_scan', product: 'apache-ofbiz',
    exact: ['/webtools', '/webtools/control/main', '/webtools/control/programexport'],
    prefixes: ['/webtools/', '/accounting/control/', '/catalog/control/', '/ecommerce/control/', '/partymgr/control/',
               '/ordermgr/control/', '/myportal/control/'] },
  // SAP NetWeaver (2.31.0, 2026-11-20). CISA added CVE-2025-42884 (Enterprise Portal 7.50 JNDI injection, no login,
  // SAP Note 3660969 of 2025-11-11) to KEV on 2026-11-20, due 2026-11-23. SAP Java and ABAP front doors carry other KEV
  // entries too: CVE-2025-31324 (Visual Composer /developmentserver/metadatauploader, mass-exploited April 2025) and
  // CVE-2020-6287 RECON (/ctc/ LM configuration wizard). MEASURED FIRST: 0 matches for these shapes in 631,218 edge
  // blocks, 103,551 canary hits and 693 origin captures, 2026-10-21 to 2026-11-20 (scripts/ttp-check.js), so the first
  // hit will be real. COLLISION CHECKED: all eleven candidate paths 404 on www (Wix), analytics and aipmsec.com. Only
  // SAP-specific shapes: bare /sap and /portal are NOT trapped; /sap/ is trapped only under bc/, public/ and opu/.
  { type: 'sap_netweaver_scan', product: 'sap-netweaver',
    exact: ['/irj', '/nwa', '/developmentserver/metadatauploader', '/ctc', '/webdynpro'],
    prefixes: ['/irj/', '/nwa/', '/developmentserver/', '/ctc/', '/webdynpro/', '/sap/bc/', '/sap/public/',
               '/sap/opu/'] },
  // vBulletin (2.38.0, 2026-12-04). CVE-2026-137330 "vBulletin2Shell" (Duarte Santos, disclosed 2026-12-01,
  // duartecsantos.github.io/posts/vbulletin2shell/): ONE guest POST to /ajax/render/contententry_editor with
  // conversation[attachments][0][settings] carrying a serialized Guzzle gadget chain reaches unserialize() in
  // includes/vb5/template/bbcode.php and runs commands. Public exploit; VulnCheck KEV 2026-12-03, reported exploited by
  // VulnCheck canaries. Fixed by Patch Level 1 for 6.2.2/6.2.3/6.2.4 (2026-11-19). The same /ajax/render/ and
  // /ajax/api/ route family carried CVE-2019-16759 (widget_php, KEV), CVE-2020-17496 (widget_tabbedcontainer_tab_panel,
  // KEV), CVE-2025-48827 (ajax/api/ad/*) and CVE-2026-61511 (pagenav), so the pack traps the family, not one route.
  // MEASURED FIRST (scripts/ttp-check.js, 2026-09-01..12-04): 21 edge BLOCKS on 2026-12-03 17:18-21:26 UTC from 4 IPs
  // (AS7713 x14, AS63859 x5, AS200177, AS152929 'hk-vbscan/1.1'), all /ajax/render/contententry_editor, two of them
  // case-varied (/Ajax/Render/Contententry_editor/); 0 canary hits, 0 origin captures; denominators 755,966 blocks,
  // 181,173 canary docs, 2,929 origin. They were BLOCKED, so we hold the path and nothing they sent: no decoy, no
  // body tell. A canary records the POST tell (field NAMES only, see WHAT THEY SENT) on the next one.
  // COLLISION CHECKED 2026-12-04: /ajax/render/* and /ajax/api/* 404 on www (Wix), apex, analytics, security, docs,
  // finops and aipmsec.com. Bare /ajax is NOT trapped (generic; plenty of sites serve /ajax/*.php).
  // The researcher notes vBulletin also takes the route as ?routestring=ajax/render/...: that form is caught by
  // getVbulletinRoutestringCanary below, because edge records drop the query string (a ttp-check zero on it is UNKNOWN).
  { type: 'vbulletin_scan', product: 'vbulletin',
    exact: ['/ajax/render/contententry_editor'],
    prefixes: ['/ajax/render/', '/ajax/api/'],
    exploit: ['contententry_editor', 'widget_php', 'widget_tabbedcontainer_tab_panel', 'pagenav', 'adtemplate'] },
  // JetBrains TeamCity (2.38.0, 2026-12-04). CVE-2026-136858 (JetBrains, 2026-12): an unauthenticated attacker can
  // impersonate a build agent and intercept builds, read build secrets and tamper with artifacts. No public exploit,
  // not in CISA KEV. The agent protocol is plain HTTP(S) on the server's own port (8111 bare, 443 behind a proxy), and
  // JetBrains' own mitigation is a path rule: "allow requests to /app/agents and its subpaths only from IP addresses
  // where you expect legitimate build agents to originate." So the path is the exposure, and a canary on it is
  // meaningful: anyone POSTing to /app/agents/ on a zone with no TeamCity is spraying the agent protocol. Same prefix
  // carries CVE-2026-63077 (agent polling deserialization, KEV 2026-08-05, ransomware use Known; harvested PoCs hit
  // /app/agents/v1/register and /app/agents/v1/commands/*), and /app/rest/ carries CVE-2023-42793 (KEV,
  // /app/rest/users/id:1/tokens/RPC2) plus the /app/rest/server version fingerprint.
  // HONEST LIMIT: impersonation is a multi-step agent conversation; an inert decoy cannot complete it, so we record the
  // first request (path, method, body tell) and nothing after the decoy stops making sense to the client.
  // MEASURED FIRST (2026-09-01..12-04): 0 requests to /app/agents in 755,966 blocks, 181,173 canary docs, 2,929 origin
  // captures; 1 block on /app/rest/server (2026-10-28, AS201814, a ${jndi:...} user agent: a generic sprayer); 2 blocks
  // on /.teamcity and /teamcity-config.zip (2026-11-18, AS48090, config-file recon, not trapped here). 8 more hits
  // were readers of our own /post/teamcity-... page, excluded.
  // COLLISION CHECKED 2026-12-04: /app/agents/* and /app/rest/* 404 on www, apex, analytics, security, docs, finops and
  // aipmsec.com. Bare /app/ is NOT trapped: other products (and harvested PoCs for them) use /app/*, and so might we.
  { type: 'teamcity_scan', product: 'jetbrains-teamcity',
    exact: ['/app/agents', '/app/rest'],
    prefixes: ['/app/agents/', '/app/rest/'],
    exploit: ['/app/agents', 'rpc2'] },
];

function getAppConsoleCanary(lower, withSlash) {
  for (const fam of APPCONSOLE_CANARIES) {
    if (fam.exact.includes(lower) || fam.prefixes.some(pre => withSlash.startsWith(pre))) {
      const exploit = (fam.exploit || []).some(m => lower.includes(m));
      return { type: fam.type, fake: 'admin', product: fam.product, ...(exploit ? { exploit_path: true } : {}) };
    }
  }
  return null;
}

// vBulletin routes requests by `routestring` too: /index.php?routestring=ajax/render/contententry_editor reaches
// the same handler as the path form, and Duarte Santos' stopgap tells defenders to block it "in the query string and
// the body too". getApplianceCanary() sees only the pathname, so this reads the QUERY for that one parameter. Only
// the ajax/render/ and ajax/api/ route families trap: nothing of ours reads a routestring parameter (checked
// 2026-12-04: /?routestring=... returns the ordinary home page on every zone we run). The body form is not seen here.
function getVbulletinRoutestringCanary(search) {
  if (!search || search.length < 2) return null;
  let params;
  try { params = new URLSearchParams(search); } catch { return null; }
  for (const [k, v] of params) {
    if (k.toLowerCase() !== 'routestring') continue;
    const route = safeDecode(v).toLowerCase().replace(/^\/+/, '');
    if (route.startsWith('ajax/render/') || route.startsWith('ajax/api/')) {
      const exploit = APPCONSOLE_CANARIES.find(f => f.type === 'vbulletin_scan').exploit.some(m => route.includes(m));
      return { type: 'vbulletin_scan', fake: 'admin', product: 'vbulletin', routestring: true,
        ...(exploit ? { exploit_path: true } : {}) };
    }
  }
  return null;
}

// ================================================================
// APPLIANCE CANARIES — Silent Train edge management (2026-10-29, 2.23.0)
// ================================================================
// Black Lotus Labs (Lumen) published Volt Typhoon's "Silent Train" relay framework on
// 2026-10-28: compromised edge devices chained as hops (Intelbras modems overseas, Netgear
// Orbi in the US) to launder the origin of intrusions into telecom, government, defense,
// utilities, satellite, MSPs and emergency services.
//
// The part worth acting on is not the relay, it is the entry list. Every zero-day in the
// reported stack is ALREADY on CISA KEV, and all but one due date passed long ago (measured
// against the 2026-10-28 catalog, 1,762 entries):
//   CVE-2024-39717  Versa Director                  KEV 2024-08-23  due 2024-09-13
//   CVE-2025-8875   N-able N-Central                KEV 2025-08-13  due 2025-08-20
//   CVE-2025-8876   N-able N-Central                KEV 2025-08-13  due 2025-08-20
//   CVE-2026-16812  Arista VeloCloud Orchestrator   KEV 2026-07-27  due 2026-07-30
//   CVE-2026-20127  Cisco Catalyst SD-WAN           KEV 2026-02-25  due 2026-02-27
// Cisco Catalyst SD-WAN Manager is ALREADY covered by the 2.11.0 Cisco pack (/dataservice/,
// /j_security_check — verified live on analytics, it answers the vManage decoy). This pack is
// the other three, which were blind: the MSP/SD-WAN management plane.
//
// MEASURED FIRST, same discipline as every pack above. ttp-check 2026-10-29 over
// /dataservice/|/versa/|/vnms/|/dms/|/dms2/|/vco/ since 2026-08-01: ZERO matches in 70,005
// edge blocks, 82,642 canary docs and 5,213 origin captures. ttp-check says in its own output
// that "no canary for a product = cannot appear here", so that zero was BLINDNESS, not
// evidence of nobody scanning. This pack is what makes the next zero mean something — the
// same sentence the PHP pack earned on 2026-10-25.
//
// COLLISION CHECKED 2026-10-29 before adding — all 404 on BOTH www (Wix) and analytics (ours):
// /versa/vnms/login, /vnms/api/config, /dms/FileDownload, /dms2/fileupload, /vco/login,
// /velocloud/portal. We run no Versa, no N-central and no VeloCloud, so nothing of ours lives
// under these prefixes.
// Deliberately NOT trapped, because they collide with real routes on our zones or half the web:
// /portal/, /login/, /api/, /download/, /admin/. VeloCloud fingerprinters do hit /portal/ —
// that is exactly why it is excluded, and it costs us that one axis.
const SILENT_TRAIN_CANARY_PREFIXES = ['/versa/', '/vnms/', '/dms/', '/dms2/', '/vco/', '/velocloud/'];
// Versa CVE-2024-39717 is the Change Favicon upload: a .png that is really a JSP/WAR, which
// became the VersaMem in-memory implant. N-able CVE-2025-8875 is insecure Java deserialization,
// so a base64 serialized stream ('rO0AB' / hex 'aced0005') in a path or query is the payload
// itself; CVE-2025-8876 is command injection, hence the shell-substitution shapes.
// HONEST GAP: CVE-2026-16812's exploit detail is not public to us, so VeloCloud contributes no
// specific marker — a VCO hit carries only the shared traversal set below. Stated, not padded.
const SILENT_TRAIN_EXPLOIT_MARKERS = [
  'favicon', '.war', 'versamem',                           // Versa Director CVE-2024-39717
  'ro0ab', 'aced0005', '$(', '%24%28', '%60',              // N-able CVE-2025-8875 / 8876
  '....//', '%252e%252e', '..%5c',                         // evasive traversal (reaches us; CF 400s plain ../)
  '%2e%2e', '/../',                                        // CF 400s these; kept for non-CF appliance deployments
];

function silentTrainProduct(lower) {
  if (lower.startsWith('/versa/') || lower.startsWith('/vnms/')) return 'versa-director';
  if (lower.startsWith('/dms/') || lower.startsWith('/dms2/')) return 'nable-ncentral';
  return 'arista-velocloud-orchestrator';
}

// DEPLOY-FILE CANARIES (2.47.0, 2026-12-15): build and infrastructure files a sweep asks for next to .env.
// Chosen from our own 404s over seven days, observed paths only. They name cloud accounts, registries and
// database passwords, so they are asked for by people looking for a way in, never by a reader. Own zones by
// default like the appliance canaries. Answered with the INERT agent_config decoy: no credential of any shape.
// Credential files themselves (/credentials.json, /.npmrc ...) stay a plain 404, see SECRET-FILE PROBES.
const DEPLOY_FILE_CANARY_EXACT = new Set([
  '/docker-compose.yml', '/.gitlab-ci.yml', '/.circleci/config.yml', '/buildspec.yml', '/azure-pipelines.yml',
  '/terraform.tfstate', '/terraform.tfstate.backup',
]);

function getApplianceCanary(path) {
  // ENCODED-PATH MARKER: a hit whose RAW path differs from its decoded form is the
  // WAF-bypass variant, which is worth knowing separately from a plain probe.
  const encoded = safeDecode(path) !== path;
  for (const p of [path, safeDecode(path)]) {
    const lower = p.toLowerCase();
    const withSlash = lower.endsWith('/') ? lower : lower + '/';
    if (APPLIANCE_CANARY_EXACT.has(lower) ||
        APPLIANCE_CANARY_PREFIXES.some(pre => withSlash.startsWith(pre))) {
      return { type: 'netscaler_scan', fake: 'netscaler', product: 'citrix-netscaler' };
    }
    if (FORTINET_CANARY_EXACT.has(lower) ||
        FORTINET_CANARY_PREFIXES.some(pre => withSlash.startsWith(pre))) {
      return { type: 'fortinet_scan', fake: 'fortigate', product: 'fortinet-fortigate' };
    }
    if (CHECKPOINT_CANARY_EXACT.has(lower) ||
        CHECKPOINT_CANARY_PREFIXES.some(pre => withSlash.startsWith(pre))) {
      const exploit = CHECKPOINT_EXPLOIT_PREFIXES.some(pre => withSlash.startsWith(pre));
      return { type: 'checkpoint_scan', fake: 'checkpoint', product: checkpointProduct(lower),
        ...(exploit ? { exploit_path: true } : {}), ...(encoded ? { encoded_path: true } : {}) };
    }
    if (DEPLOY_FILE_CANARY_EXACT.has(lower)) {
      return { type: 'deploy_file_probe', fake: 'agent_config', product: 'deploy-config', ...(encoded ? { encoded_path: true } : {}) };
    }
    const appConsole = getAppConsoleCanary(lower, withSlash);
    if (appConsole) return { ...appConsole, ...(encoded ? { encoded_path: true } : {}) };
    if (PEOPLESOFT_CANARY_PREFIXES.some(pre => withSlash.startsWith(pre))) {
      return { type: 'peoplesoft_scan', fake: 'peoplesoft', product: 'oracle-peoplesoft', ...(encoded ? { encoded_path: true } : {}) };
    }
    if (CISCO_CANARY_EXACT.has(lower) || CISCO_CANARY_PREFIXES.some(pre => withSlash.startsWith(pre) || (pre === '/cscossl' && lower.startsWith(pre)))) {
      const exploit = CISCO_EXPLOIT_MARKERS.some(m => path.toLowerCase().includes(m) || lower.includes(m));
      return { type: 'cisco_scan', fake: 'cisco', product: ciscoProduct(lower),
        ...(exploit ? { exploit_path: true } : {}), ...(encoded ? { encoded_path: true } : {}) };
    }
    if (PALO_CANARY_PREFIXES.some(pre => withSlash.startsWith(pre))) {
      const exploit = PALO_EXPLOIT_MARKERS.some(m => path.toLowerCase().includes(m) || lower.includes(m));
      const gp = withSlash.startsWith('/global-protect/') || withSlash.startsWith('/ssl-vpn/');
      return { type: 'paloalto_scan', fake: gp ? 'globalprotect' : 'panos', product: gp ? 'paloalto-globalprotect' : 'paloalto-panos-mgmt',
        ...(exploit ? { exploit_path: true } : {}), ...(encoded ? { encoded_path: true } : {}) };
    }
    if (SONICWALL_CANARY_PREFIXES.some(pre => withSlash.startsWith(pre)) ||
        SONICWALL_ANYWHERE_MARKERS.some(m => lower.includes(m))) {
      const exploit = SONICWALL_EXPLOIT_MARKERS.some(m => path.toLowerCase().includes(m) || lower.includes(m));
      return { type: 'sonicwall_scan', fake: 'sonicwall', product: 'sonicwall-sma1000',
        ...(exploit ? { exploit_path: true } : {}), ...(encoded ? { encoded_path: true } : {}) };
    }
    if (IVANTI_CANARY_PREFIXES.some(pre => withSlash.startsWith(pre))) {
      const exploit = IVANTI_EXPLOIT_MARKERS.some(m => path.toLowerCase().includes(m) || lower.includes(m));
      return { type: 'ivanti_scan', fake: 'ivanti', product: 'ivanti-connect-secure',
        ...(exploit ? { exploit_path: true } : {}), ...(encoded ? { encoded_path: true } : {}) };
    }
    if (SHAREPOINT_CANARY_PREFIXES.some(pre => withSlash.startsWith(pre))) {
      const exploit = SHAREPOINT_EXPLOIT_MARKERS.some(m => lower.includes(m));
      return { type: 'sharepoint_scan', fake: 'sharepoint', product: 'microsoft-sharepoint',
        ...(exploit ? { exploit_path: true } : {}), ...(encoded ? { encoded_path: true } : {}) };
    }
    if (PHP_CANARY_EXACT.has(lower) || PHP_CANARY_PREFIXES.some(pre => withSlash.startsWith(pre))) {
      const exploit = PHP_EXPLOIT_MARKERS.some(m => path.toLowerCase().includes(m) || lower.includes(m));
      const nativephp = withSlash.startsWith('/_native/') || withSlash.startsWith('/_assets/');
      return { type: 'php_scan', fake: nativephp ? 'nativephp' : 'php',
        product: nativephp ? 'nativephp-mobile' : 'php-composer',
        ...(exploit ? { exploit_path: true } : {}), ...(encoded ? { encoded_path: true } : {}) };
    }
    if (SILENT_TRAIN_CANARY_PREFIXES.some(pre => withSlash.startsWith(pre))) {
      const exploit = SILENT_TRAIN_EXPLOIT_MARKERS.some(m => path.toLowerCase().includes(m) || lower.includes(m));
      return { type: 'edge_mgmt_scan', fake: 'silenttrain', product: silentTrainProduct(withSlash),
        ...(exploit ? { exploit_path: true } : {}), ...(encoded ? { encoded_path: true } : {}) };
    }
  }
  return null;
}

// ================================================================
// SECRET-FILE PROBES (2026-10-14, 2.13.0)
// ================================================================
// Wix's AI Bot Visits report (30d) showed ~15% of AI-fetcher hits on www asking for secrets:
// /credentials.json, /.zshrc, /key.pem, /sa.json, /firebase-adminsdk.json, /rclone.conf,
// /@fs/.../serviceaccount/ca.crt. None was trapped; all reached origin. These get a plain 404 AT
// THE EDGE for everyone, and no fake secret is ever served: a decoy key gets scraped and reported
// as "DugganUSA leaked credentials", and an AI fetcher relays it to its user as fact. Hits are
// LOGGED, never indexed (2.13.2, see the handler): these paths are trivially induced.
// /@fs/ is Vite's dev-server file read (CVE-2025-30208 class) and /__vite_rsc_findSourceMapURL
// is the Vite RSC source-map endpoint; both carry exploit_path. Own zones by default, same
// scoping as the appliance canaries. Bare /config.json is NOT trapped: too generic.
const SECRET_PROBE_EXACT = new Set([
  '/credentials.json', '/.zshrc', '/.bashrc', '/.bash_history', '/.profile', '/.zsh_history',
  '/key.pem', '/private.pem', '/privkey.pem', '/server.key', '/private.key', '/id_rsa', '/id_ed25519', '/id_ecdsa',
  '/sa.json', '/service-account.json', '/serviceaccount.json', '/gcp-key.json', '/rclone.conf',
  '/.npmrc', '/.pypirc', '/.netrc', '/.git-credentials', '/.docker/config.json', '/.kube/config',
  '/runtime-config.js', '/api/config',
]);
const SECRET_PROBE_PREFIXES = ['/@fs/', '/__vite', '/.ssh/', '/.kube/', '/.docker/'];
const SECRET_PROBE_PATTERNS = [/^\/firebase-adminsdk[^/]*\.json$/, /\/var\/run\/secrets\//, /^\/[^/]+\.(pem|p12|pfx)$/];

function getSecretProbe(path) {
  const encoded = safeDecode(path) !== path;
  for (const p of [path, safeDecode(path)]) {
    const lower = p.toLowerCase();
    if (SECRET_PROBE_EXACT.has(lower) || SECRET_PROBE_PREFIXES.some(pre => lower.startsWith(pre)) ||
        SECRET_PROBE_PATTERNS.some(re => re.test(lower))) {
      const exploit = lower.startsWith('/@fs/') || lower.startsWith('/__vite') || lower.includes('/var/run/secrets/');
      return { type: 'secret_probe', fake: 'notfound', product: 'secret-file',
        ...(exploit ? { exploit_path: true } : {}), ...(encoded ? { encoded_path: true } : {}) };
    }
  }
  return null;
}

// ================================================================
// WHAT THEY SENT (2.22.0, 2026-10-26) — the tarpit tells, not just the trap
// ================================================================
// A 30-day census of 25,915 canary hits found the instrument answering the wrong question.
// We recorded WHO touched WHICH path, and almost nothing about what they actually sent:
//
//   - 4,973 hits (19.2%) were POST. Zero request bodies were captured, ever.
//   - 1,920 hits (7.4%) carried a query string, and the exploit markers never saw it:
//     getApplianceCanary() takes `pathname` only.
//   - `exploit_path` fired ONCE in 25,915, while the URLs we already stored contained 332
//     path traversals, 21 double-encoded traversals and 19 phpinfo probes. The marker was
//     defined narrowly per-branch, so a traversal into a WordPress canary counted for nothing.
//
// That gap is the left-of-boom thesis losing its edge instrument. A GET sweep reading a path
// list and a POST carrying a working exploit are different animals arriving at the same door,
// and a feed that cannot separate them is a visitor log. The low-rate, payload-bearing one is
// the signal; the 11,570 wp-login hits are weather.
//
// PRIVACY FIRST, because this is a real escalation. We derive a TELL, not a transcript:
// which markers matched, the body's length and content type, and the NAMES of submitted
// fields — never their values. A login form tells us it is a login form; the credential
// someone typed is not ours to keep, and the existing default_creds boolean already set that
// precedent. Raw sampling stays behind CANARY_BODY_SAMPLE, default OFF.
const PAYLOAD_MARKERS = [
  [/\.\.(?:%2f|%5c|\/|\\)|%252e%252e|\.\.%255c|\.\.\.\.(?:\/\/|\\)/i, 'traversal'],
  [/%252e|%25 ?2f/i, 'double-encoded'],
  [/upload_progress/i, 'upload-progress'],
  [/\|o:\d|o:\d+:"/i, 'php-object-injection'],
  [/unserialize/i, 'unserialize'],
  [/phpinfo/i, 'phpinfo'],
  [/union[\s+%20]+select/i, 'sqli'],
  [/<script|%3cscript/i, 'xss'],
  [/\$\{jndi:/i, 'jndi'],
  [/(?:;|%3b|\||%7c|`|\$\()\s*(?:cat|curl|wget|id|whoami|nc|sh|bash)\b/i, 'command-injection'],
  [/eval\(|base64_decode|system\(|passthru\(|shell_exec/i, 'code-exec-primitive'],
  [/\/etc\/passwd|\/var\/run\/secrets|id_rsa|\.aws\/credentials/i, 'credential-target'],
  // The Ghostscript -dSAFER escape operators themselves (Upload2Shell / CVE-2026-125396). These
  // are EXECUTED operators, not string literals, so the WAF-evasion variant that hex-encodes the
  // %pipe% device and the GS_FORCEPUT key cannot hide them without breaking the chain. %pipe% is
  // kept too for the un-obfuscated case. Structural masquerade detection (see postscriptMasquerade)
  // is the mutation-resistant half; this literal tell corroborates on the direct-gs path.
  [/%pipe%|\.forceput\b|\.putgstringcopy\b|GS_FORCEPUT/i, 'ghostscript-sandbox-escape'],
];

// Raw-byte magic numbers for the files an image/PDF upload pipeline actually renders.
const PS_TEXT_MAGIC = [0x25, 0x21];                      // "%!"  PostScript / EPS text header
const EPS_BIN_MAGIC = [0xc5, 0xd0, 0xd3, 0xc6];          // DOS-EPS binary header
const PDF_MAGIC     = [0x25, 0x50, 0x44, 0x46, 0x2d];    // "%PDF-" a genuine PDF
const DSC_BBOX      = [0x25, 0x25, 0x42, 0x6f, 0x75, 0x6e, 0x64, 0x69, 0x6e, 0x67, 0x42, 0x6f, 0x78]; // "%%BoundingBox"
const RASTER_EXT_RX = /\.(?:png|jpe?g|gif|webp|bmp|tiff?|heic|avif|pdf)$/i;

function startsWith(bytes, magic, offset = 0) {
  for (let i = 0; i < magic.length; i++) if (bytes[offset + i] !== magic[i]) return false;
  return true;
}
// Does the content starting at `offset` (after ASCII whitespace) begin as PostScript/EPS, and NOT
// as a genuine PDF? "%!"=PS/EPS text header, C5D0D3C6=DOS-EPS binary header, "%PDF-"=a real PDF.
function leadingIsPostScript(bytes, offset) {
  let i = offset;
  while (i < bytes.length && (bytes[i] === 0x20 || bytes[i] === 0x09 || bytes[i] === 0x0a || bytes[i] === 0x0d)) i++;
  if (startsWith(bytes, PDF_MAGIC, i)) return false;
  return startsWith(bytes, PS_TEXT_MAGIC, i) || startsWith(bytes, EPS_BIN_MAGIC, i)
    || startsWith(bytes, DSC_BBOX, i); // an EPS whose first line is the %%BoundingBox DSC comment
}

/**
 * The mutation-resistant tell for Upload2Shell (CVE-2026-125396): the envelope claims to be a
 * raster image or a PDF, but the bytes are PostScript. A real PNG/JPEG/PDF carries its own magic;
 * PostScript starts with "%!" (text) or the EPS binary header. This does not depend on any inner
 * token, so hex-encoding %pipe%/.forceput/the font program does not evade it — for the ImageMagick
 * delivery path the PostScript envelope is load-bearing (that is what routes the file to gs).
 *
 * Two upload shapes:
 *  - RAW body (content-type image/png, the file IS the body): check the leading bytes.
 *  - MULTIPART form (content-type multipart/*, the file is a PART): find the part that DECLARES an
 *    image/pdf filename or type, and check that part's body for a PostScript header. WordPress and
 *    Roundcube — the shapes in the pwn.ai research — are multipart.
 *
 * Returns true only on a genuine MISMATCH. Honestly-declared PostScript (application/postscript, a
 * .ps/.eps name) is not flagged. Residual (the 5%): a binary-EPS magic buried in a multipart part
 * is not decoded to text here — but its executed operators (.forceput/.putgstringcopy) still trip
 * the 'ghostscript-sandbox-escape' marker, which scans the whole decoded body. Layered on purpose.
 */
function postscriptMasquerade(raw, topType, text) {
  if (!raw || raw.length < 2) return false;
  const t = (topType || '').toLowerCase();

  if (t.startsWith('image/') || t === 'application/pdf') {
    return leadingIsPostScript(raw, 0); // raw-body upload: the file is the whole body
  }

  if (t.startsWith('multipart/') && typeof text === 'string') {
    // For each form part, capture its header block (Content-Disposition + any following headers up
    // to the blank line) and the first bytes of its body, then decide from the HEADER BLOCK whether
    // the part declares an image/pdf, and from the BODY whether it begins as PostScript. Both lazy
    // groups are bounded by the subject, which bodyTell caps at BODY_LIMIT — no backtrace surface.
    // Separator is \r?\n\r?\n, NOT \r\n\r\n: lenient origin parsers (PHP/WordPress/Roundcube — the
    // targets here) accept bare-LF multipart, and a hard CRLF match let an LF-only body evade the
    // tell while still reaching gs. Window is 24 bytes so "%%BoundingBox" (13) and a whitespace-
    // padded "%!" both fit; an 8-byte window made the BoundingBox branch dead code. (OWASP review
    // findings A/A2/B, 2026-11-22.)
    const partRx = /content-disposition:([^]*?)\r?\n\r?\n([^]{0,24})/gi;
    for (let m; (m = partRx.exec(text)); ) {
      const headers = m[1] || '';
      const head = m[2] || '';
      const fn = headers.match(/filename="([^"]{0,200})"/i);
      const declaresImg = fn ? RASTER_EXT_RX.test(fn[1]) : false;
      const typedImg = /content-type:\s*(?:image\/[^\s;]+|application\/pdf)/i.test(headers);
      if ((declaresImg || typedImg) && /^\s*(?:%!|%%BoundingBox)/.test(head)
          && !/^\s*%PDF-/.test(head)) {
        return true;
      }
    }
  }
  return false;
}

// Markers found anywhere in the request line — path AND query. Decoding is attempted once so
// an encoded payload is not invisible, but the raw form is tested too.
function urlTells(rawPath, search) {
  const subject = String(rawPath || '') + String(search || '');
  const decoded = safeDecode(subject);
  const out = [];
  for (const [rx, name] of PAYLOAD_MARKERS) {
    if (rx.test(subject) || rx.test(decoded)) out.push(name);
  }
  return out;
}

// Field names whose VALUE is never recorded, in any mode.
const SECRET_FIELD_RX = /pass|pwd|secret|token|key|auth|session|cookie|otp|mfa|credential|card|cvv|ssn/i;

/**
 * A bounded, redacted reading of a request body. Never throws into the response path: a tarpit
 * that 500s because it could not parse a body has stopped being a tarpit.
 * Reads at most BODY_LIMIT bytes from a CLONE, so the decoy response is unaffected.
 */
const BODY_LIMIT = 4096;
async function bodyTell(request, sampleOn) {
  const method = request.method;
  if (method === 'GET' || method === 'HEAD') return null;
  try {
    const ctype = (request.headers.get('content-type') || '').split(';')[0].trim().toLowerCase();
    // STREAM, do not buffer. The first version called `arrayBuffer()` and then sliced to
    // BODY_LIMIT, which capped the DECODE and not the READ — a 500 MB POST to a canary path
    // would have been pulled into worker memory in full. Canary paths are precisely where an
    // attacker goes, so that turned the tarpit into a resource-exhaustion lever pointed at us.
    // Same class as the unbounded index fan-out fixed earlier today: bound the accumulator,
    // not the thing you do with it afterwards. Caught by automated review before deploy.
    const body = request.clone().body;
    if (!body) return { body_bytes: 0, body_type: ctype || 'none' };
    const reader = body.getReader();
    const chunks = [];
    let read = 0, truncated = false;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value && value.length) {
        const take = Math.min(value.length, BODY_LIMIT - read);
        if (take > 0) { chunks.push(value.subarray(0, take)); read += take; }
        // Release the rest WITHOUT awaiting: awaiting cancel() here can hang on a stream the
        // peer is still writing, which would hold the request open — the opposite of the point.
        if (read >= BODY_LIMIT) { truncated = true; try { reader.cancel(); } catch { /* already gone */ } break; }
      }
    }
    if (!read) return { body_bytes: 0, body_type: ctype || 'none' };
    // Length comes from the header, never from how much we chose to read. `truncated` says
    // the body was at least BODY_LIMIT, so a tell is never mistaken for a whole body.
    const declared = parseInt(request.headers.get('content-length') || '', 10);
    const bytes = Number.isFinite(declared) ? declared : (truncated ? -2 : read);
    const joined = new Uint8Array(read);
    let at = 0;
    for (const c of chunks) { joined.set(c, at); at += c.length; }
    const text = new TextDecoder('utf-8', { fatal: false }).decode(joined);

    const tells = [];
    for (const [rx, name] of PAYLOAD_MARKERS) if (rx.test(text)) tells.push(name);
    // Structural, mutation-resistant: an image/PDF envelope carrying PostScript bytes is the
    // Upload2Shell disguise (CVE-2026-125396), independent of any inner token obfuscation.
    if (postscriptMasquerade(joined, ctype, text)) tells.push('postscript-masquerade');

    // Field NAMES only. urlencoded and multipart both yield names cheaply; JSON yields keys.
    const fields = new Set();
    if (ctype === 'application/x-www-form-urlencoded') {
      for (const m of text.matchAll(/(^|&)([^=&]{1,40})=/g)) fields.add(decodeURIComponent(m[2]));
    } else if (ctype.startsWith('multipart/')) {
      for (const m of text.matchAll(/name="([^"]{1,40})"/g)) fields.add(m[1]);
    } else if (ctype === 'application/json') {
      for (const m of text.matchAll(/"([^"]{1,40})"\s*:/g)) fields.add(m[1]);
    }

    const out = {
      body_bytes: bytes,
      ...(truncated ? { body_truncated: true, body_read: read } : {}),
      body_type: ctype || 'unknown',
      ...(tells.length ? { body_tells: [...new Set(tells)] } : {}),
      ...(fields.size ? { body_fields: [...fields].slice(0, 25) } : {}),
      ...(fields.size && [...fields].some(f => SECRET_FIELD_RX.test(f)) ? { body_has_secret_field: true } : {}),
    };
    // Opt-in raw sample, redacted. Off unless the operator turns it on, and even then the
    // value of anything that looks like a credential is replaced before storage.
    if (sampleOn) {
      out.body_sample = text.slice(0, 512)
        .replace(/([^=&\s"]*(?:pass|pwd|secret|token|key|auth|otp|credential)[^=&\s"]*)=([^&\s]*)/gi, '$1=[redacted]')
        .replace(/("[^"]*(?:pass|pwd|secret|token|key|auth|otp|credential)[^"]*"\s*:\s*)"[^"]*"/gi, '$1"[redacted]"');
    }
    return out;
  } catch {
    return { body_bytes: -1, body_type: 'unreadable' };
  }
}

// How a secret probe arrived. Telemetry only: a label for counting, never a reason to block.
const AI_FETCHER_UA = ['chatgpt-user', 'oai-searchbot', 'gptbot', 'perplexity-user', 'perplexitybot', 'claude-user',
  'claude-searchbot', 'claudebot', 'claude-web', 'meta-externalfetcher', 'meta-externalagent', 'gemini',
  'mistralai-user', 'duckassistbot', 'youbot', 'cohere-ai', 'bytespider', 'amazonbot', 'applebot'];

function secretProbeVia(request, ua, verifiedCrawler) {
  if (verifiedCrawler) return 'verified-crawler';
  const lower = String(ua || '').toLowerCase();
  if (AI_FETCHER_UA.some(t => lower.includes(t))) return 'claims-ai-fetcher';
  const site = (request.headers.get('sec-fetch-site') || '').toLowerCase();
  const dest = (request.headers.get('sec-fetch-dest') || '').toLowerCase();
  if (site === 'cross-site' || site === 'same-site') return 'browser-cross-site';
  if (dest && dest !== 'document' && dest !== 'empty') return 'browser-subresource';
  return 'direct';
}

// A plain, honest 404. No decoy content: see SECRET-FILE PROBES above.
function secretProbeResponse() {
  return new Response('Not found\n', { status: 404, headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' } });
}

// Minimal original markup: a PeopleSoft-style sign-in that posts where PeopleSoft posts.
// No Oracle assets are copied. PS_LOGINLIST / PS_TOKEN are what fingerprinters key on.
function peoplesoftResponse() {
  const body = `<!DOCTYPE html><html><head><meta charset="utf-8"><title>Oracle PeopleSoft Sign-in</title></head><body><form action="/psp/ps/?cmd=login&languageCd=ENG" method="post" name="login" autocomplete="off"><label for="userid">User ID</label><input type="text" id="userid" name="userid"><label for="pwd">Password</label><input type="password" id="pwd" name="pwd"><input type="hidden" name="timezoneOffset" value="0"><input type="submit" name="Submit" value="Sign In"></form></body></html>`;
  return new Response(body, {
    status: 200,
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Set-Cookie': `PS_LOGINLIST=; Path=/; Secure; HttpOnly`,
      'Cache-Control': 'no-store',
    }
  });
}

// Minimal original markup: enough for a fingerprinting scanner to believe it found
// a gateway login. No Citrix assets are copied.
function netscalerResponse() {
  const body = `<!DOCTYPE html><html><head><meta charset="utf-8"><title>NetScaler Gateway</title></head><body><div id="logonbox"><form action="/cgi/login" method="post" autocomplete="off"><label for="login">User name</label><input type="text" id="login" name="login"><label for="passwd">Password</label><input type="password" id="passwd" name="passwd"><input type="submit" value="Log On"></form></div></body></html>`;
  return new Response(body, {
    status: 200,
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Set-Cookie': `NSC_TEMP=xyz${randomHex(24)}; Path=/; Secure; HttpOnly`,
      'Cache-Control': 'no-store',
    }
  });
}

// Minimal original markup: an SSL-VPN login that posts where FortiOS posts. No Fortinet
// assets are copied. The cookie name is what scanners key on to confirm a FortiGate.
// Check Point decoy: SOAP fault for /cpmws/, the management API's JSON error for /web_api/, a
// minimal portal login page otherwise. Original markup, no Check Point assets.
function checkpointResponse(lower) {
  if (lower.startsWith('/cpmws/')) {
    const fault = `<?xml version="1.0" encoding="UTF-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><soap:Fault><faultcode>soap:Client</faultcode><faultstring>Session is not valid</faultstring></soap:Fault></soap:Body></soap:Envelope>`;
    return new Response(fault, { status: 500, headers: { 'Content-Type': 'text/xml; charset=utf-8', 'Cache-Control': 'no-store' } });
  }
  if (lower.startsWith('/web_api/')) {
    return new Response(JSON.stringify({ code: 'generic_err_wrong_session_id', message: 'Wrong session id [].' }),
      { status: 401, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });
  }
  const body = `<!DOCTYPE html><html><head><meta charset="utf-8"><title>Check Point Gaia</title></head><body><form action="/cgi-bin/home.tcl" method="post" autocomplete="off"><label for="userName">User Name</label><input type="text" id="userName" name="userName"><label for="password">Password</label><input type="password" id="password" name="password"><button type="submit">Log In</button></form></body></html>`;
  return new Response(body, { status: 200, headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' } });
}

function fortigateResponse() {
  const body = `<!DOCTYPE html><html><head><meta charset="utf-8"><title>Please Login</title></head><body><div class="login"><form action="/remote/logincheck" method="post" autocomplete="off"><label for="username">Username</label><input type="text" id="username" name="username"><label for="credential">Password</label><input type="password" id="credential" name="credential"><input type="hidden" name="realm" value=""><button type="submit">Login</button></form></div></body></html>`;
  return new Response(body, {
    status: 200,
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      // SVPNCOOKIE is FortiOS's. 2.9.0 overwrote it with PeopleSoft's PS_LOGINLIST while fixing the
      // PeopleSoft decoy (the bug was in peoplesoftResponse, not here); restored 2.10.0.
      'Set-Cookie': `SVPNCOOKIE=; path=/; secure; httponly`,
      'Cache-Control': 'no-store',
    }
  });
}

// Minimal original markup, SharePoint-shaped headers. MicrosoftSharePointTeamServices and
// SPRequestGuid are what fingerprinters key on. No Microsoft assets are copied.
// Microsoft decoys for private canaries (2.41.0). Plain forms, no Microsoft artwork. A submitted
// form is recorded as "submitted" only: the password field is never read or stored (bodyTell
// records field NAMES, never values). Sprayed credentials can belong to real victims.
function msHeaders(extra) {
  return { 'Server': 'Microsoft-IIS/10.0', 'X-Powered-By': 'ASP.NET', 'X-AspNet-Version': '4.0.30319',
    'request-id': crypto.randomUUID(), 'Cache-Control': 'no-store', ...extra };
}
function owaResponse() {
  const body = `<!DOCTYPE html><html><head><meta charset="utf-8"><title>Outlook</title></head><body><form method="post" action="/owa/auth.owa" name="logonForm"><input type="hidden" name="destination" value="/owa/"><input type="hidden" name="flags" value="4"><label>Domain\\user name:<input type="text" name="username" autocomplete="off"></label><label>Password:<input type="password" name="password" autocomplete="off"></label><input type="submit" value="sign in"></form></body></html>`;
  return new Response(body, { status: 200, headers: msHeaders({ 'Content-Type': 'text/html; charset=utf-8', 'X-OWA-Version': '15.2.1544.14', 'X-FEServer': 'EXCH01' }) });
}
function adfsResponse() {
  const body = `<!DOCTYPE html><html><head><meta charset="utf-8"><title>Sign In</title></head><body><form method="post" id="loginForm" action="/adfs/ls/?client-request-id=${crypto.randomUUID()}"><input id="userNameInput" name="UserName" type="email" autocomplete="off"><input id="passwordInput" name="Password" type="password" autocomplete="off"><input type="hidden" name="AuthMethod" value="FormsAuthentication"><span id="submitButton" role="button">Sign in</span></form></body></html>`;
  return new Response(body, { status: 200, headers: msHeaders({ 'Content-Type': 'text/html; charset=utf-8' }) });
}
function ms401Response() {
  // What EWS, autodiscover, MAPI and remote PowerShell answer an anonymous client.
  return new Response('', { status: 401, headers: msHeaders({ 'WWW-Authenticate': 'Negotiate', 'X-FEServer': 'EXCH01' }) });
}

function sharepointResponse() {
  const body = `<!DOCTYPE html><html><head><meta charset="utf-8"><title>Sign In</title></head><body><form method="post" action="/_layouts/15/Authenticate.aspx" id="aspnetForm"><input type="hidden" name="__VIEWSTATE" value=""><label for="user">User name</label><input type="text" id="user" name="user"><label for="pass">Password</label><input type="password" id="pass" name="pass"><input type="submit" value="Sign in"></form></body></html>`;
  return new Response(body, {
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'MicrosoftSharePointTeamServices': '16.0.0.10417',
      'SPRequestGuid': crypto.randomUUID(),
      'X-AspNet-Version': '4.0.30319',
      'Cache-Control': 'no-store',
    }
  });
}

function ciscoProduct(lower) {
  if (/^\/(\+csco|\+webvpn|cscossl)/.test(lower)) return 'cisco-asa-webvpn';
  if (lower.startsWith('/webui')) return 'cisco-iosxe-webui';
  if (lower.startsWith('/api/fmc_')) return 'cisco-fmc';
  if (lower.startsWith('/ers/')) return 'cisco-ise';
  if (lower.startsWith('/dataservice/') || lower === '/j_security_check') return 'cisco-sdwan-manager';
  return 'cisco-unified-cm';
}

// Minimal original markup per Cisco surface. No Cisco assets are copied. webvpnlogin (ASA) and
// the page titles are what fingerprinters key on.
function ciscoResponse(product) {
  const title = { 'cisco-asa-webvpn': 'SSL VPN Service', 'cisco-iosxe-webui': 'Web UI Login', 'cisco-fmc': 'Login',
    'cisco-ise': 'Identity Services Engine', 'cisco-sdwan-manager': 'Cisco vManage', 'cisco-unified-cm': 'Cisco Unified CM Administration' }[product] || 'Login';
  if (product === 'cisco-fmc' || product === 'cisco-ise') {
    return new Response(JSON.stringify({ error: { category: 'FRAMEWORK', messages: [{ description: 'Authentication required' }], severity: 'ERROR' } }), {
      status: 401, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });
  }
  const body = `<!DOCTYPE html><html><head><meta charset="utf-8"><title>${title}</title></head><body><form method="post" action="${product === 'cisco-asa-webvpn' ? '/+webvpn+/index.html' : '/j_security_check'}" autocomplete="off"><label for="username">Username</label><input type="text" id="username" name="${product === 'cisco-asa-webvpn' ? 'username' : 'j_username'}"><label for="password">Password</label><input type="password" id="password" name="${product === 'cisco-asa-webvpn' ? 'password' : 'j_password'}"><input type="submit" value="Login"></form></body></html>`;
  const headers = { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' };
  if (product === 'cisco-asa-webvpn') headers['Set-Cookie'] = 'webvpnlogin=1; path=/; secure';
  return new Response(body, { status: 200, headers });
}

// Minimal original markup. No Palo Alto assets are copied. GlobalProtect clients and scanners
// first hit prelogin.esp, which answers XML; the portal title and PHPSESSID on the management
// UI are what PAN-OS fingerprinters key on.
function paloResponse(fake, lower) {
  if (fake === 'globalprotect' && lower.endsWith('prelogin.esp')) {
    return new Response('<?xml version="1.0" encoding="UTF-8" ?><prelogin-response><status>Success</status><ccusername/><autosubmit>false</autosubmit><msg/><newmsg/><authentication-message>Enter login credentials</authentication-message><username-label>Username</username-label><password-label>Password</password-label><panos-version>1</panos-version><region>US</region></prelogin-response>', {
      status: 200, headers: { 'Content-Type': 'application/xml; charset=UTF-8', 'Cache-Control': 'no-store' } });
  }
  const title = fake === 'globalprotect' ? 'GlobalProtect Portal' : 'Login';
  const action = fake === 'globalprotect' ? '/global-protect/login.esp' : '/php/login.php';
  const body = `<!DOCTYPE html><html><head><meta charset="utf-8"><title>${title}</title></head><body><form method="post" action="${action}" name="login" autocomplete="off"><label for="user">Name</label><input type="text" id="user" name="user"><label for="passwd">Password</label><input type="password" id="passwd" name="passwd"><input type="submit" value="Log In"></form></body></html>`;
  const headers = { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' };
  if (fake === 'panos') headers['Set-Cookie'] = 'PHPSESSID=; path=/; secure; httponly';
  return new Response(body, { status: 200, headers });
}

// Minimal original markup: a Connect Secure-style sign-in that posts where it posts. No Ivanti
// assets are copied. DSSignInURL / DSID are the cookies Connect Secure fingerprinters key on.
function ivantiResponse() {
  const body = `<!DOCTYPE html><html><head><meta charset="utf-8"><title>Ivanti Connect Secure</title></head><body><form name="frmLogin" action="/dana-na/auth/url_default/login.cgi" method="post" autocomplete="off"><input type="hidden" name="tz_offset" value=""><input type="hidden" name="realm" value="Users"><label for="username">Username</label><input type="text" id="username" name="username"><label for="password">Password</label><input type="password" id="password" name="password"><input type="submit" name="btnSubmit" value="Sign In"></form></body></html>`;
  return new Response(body, {
    status: 200,
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Set-Cookie': `DSSignInURL=/; path=/; secure; httponly`,
      'Cache-Control': 'no-store',
    }
  });
}

// Minimal original markup: a WorkPlace-style sign-in. No SonicWall assets are copied. The
// /__api__/ surface answers 401 JSON, which is what the SMA1000 login API returns unauthenticated.
function sonicwallResponse(lower) {
  if (lower.startsWith('/__api__/')) {
    return new Response(JSON.stringify({ status: 'error', message: 'Unauthorized' }), {
      status: 401, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });
  }
  const body = `<!DOCTYPE html><html><head><meta charset="utf-8"><title>WorkPlace - Log in</title></head><body><form method="post" action="/__api__/login" name="loginForm" autocomplete="off"><label for="username">Username</label><input type="text" id="username" name="username"><label for="password">Password</label><input type="password" id="password" name="password"><input type="submit" value="Log in"></form></body></html>`;
  return new Response(body, { status: 200, headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' } });
}

// Minimal original markup for the three Silent Train management planes. No Versa, N-able or
// Arista assets are copied — only the shape a fingerprinter keys on. EVERY form action below is
// itself a trapped prefix, per the "every door a decoy advertises must open" rule: a submission
// to it comes back here instead of falling through to the blocker. That is why VeloCloud's door
// is /vco/login and not the real product's /portal/rest/... — /portal/ is deliberately untrapped.
function silentTrainResponse(product, lower) {
  if (product === 'nable-ncentral') {
    // N-central's download/file surface answers XML to unauthenticated clients, not a login page.
    if (lower.startsWith('/dms2/')) {
      return new Response('<?xml version="1.0" encoding="UTF-8"?><response><status>failure</status><message>Session expired</message></response>', {
        status: 401, headers: { 'Content-Type': 'application/xml; charset=UTF-8', 'Cache-Control': 'no-store' } });
    }
    const body = `<!DOCTYPE html><html><head><meta charset="utf-8"><title>N-central Login</title></head><body><form method="post" action="/dms/logon" name="logonForm" autocomplete="off"><input type="hidden" name="customerID" value="50"><label for="userID">User ID</label><input type="text" id="userID" name="userID"><label for="password">Password</label><input type="password" id="password" name="password"><input type="submit" value="Log In"></form></body></html>`;
    return new Response(body, { status: 200, headers: { 'Content-Type': 'text/html; charset=utf-8', 'Set-Cookie': 'JSESSIONID=; path=/; secure; httponly', 'Cache-Control': 'no-store' } });
  }
  if (product === 'versa-director') {
    // Versa Director's VNMS API answers JSON 401; the UI is an SPA behind it.
    if (lower.startsWith('/vnms/')) {
      return new Response(JSON.stringify({ error: 'unauthorized', message: 'Authentication required' }), {
        status: 401, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });
    }
    const body = `<!DOCTYPE html><html><head><meta charset="utf-8"><title>Versa Director</title></head><body><form method="post" action="/versa/vnms/login" name="loginForm" autocomplete="off"><label for="username">Username</label><input type="text" id="username" name="username"><label for="password">Password</label><input type="password" id="password" name="password"><input type="submit" value="Sign In"></form></body></html>`;
    return new Response(body, { status: 200, headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' } });
  }
  const body = `<!DOCTYPE html><html><head><meta charset="utf-8"><title>VeloCloud Orchestrator</title></head><body><form method="post" action="/vco/login" name="operatorLogin" autocomplete="off"><label for="username">Username</label><input type="text" id="username" name="username"><label for="password">Password</label><input type="password" id="password" name="password"><input type="submit" value="Log In"></form></body></html>`;
  return new Response(body, { status: 200, headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' } });
}

// ================================================================
// HARVESTED-PATH OBSERVATION (2.15.0, 2026-10-18)
// ================================================================
// The exploit harvester indexes the endpoint paths of public PoCs, often before CISA lists the
// CVE (Atlassian CVE-2026-21589: harvested 10-06, KEV 10-15). Every appliance canary above was
// written by hand AFTER a KEV listing exposed the blind spot, so the edge recorded nothing in
// between. This list is generated from the harvest (scripts/generate-harvested-paths.mjs) so the
// first probe of a harvested path can be timed against the PoC date and the KEV date.
//
// OBSERVE ONLY. A match is passed through untouched: no decoy, no block, no IOC. The worker
// reports {cves, path, coarse source net, ASN} to /feed/observation and nothing else. A probe can
// be INDUCED (link previewers, prompt-injected fetchers), so a hit says a path ARRIVED, never
// who sent it. Scoped to our own zones by default (HARVESTED_OBSERVE = unset); customers may opt
// in with "true", and "false" turns it off everywhere.
//
// FREE-PLAN SHAPE: one Map lookup per request on a bundled list (no KV), work only on a match,
// and at most one report per source net and path per isolate per 10 minutes.
// BEGIN HARVESTED_PATHS — GENERATED by scripts/generate-harvested-paths.mjs, do not edit by hand.
// 2026-10-18T22:35:25.516Z: 1790 paths, 700 CVEs (considered 10522; dropped junk 5578,
// own-site 357, generic 1396, shared by >3 CVEs 21, over cap 0).
// Lowercase, no query string, no trailing slash. Value: comma-separated CVE ids.
const HARVESTED_PATHS_GENERATED_AT = "2026-10-18T22:35:25.516Z";
const HARVESTED_PATHS = new Map([["/__api__/login","CVE-2026-15409"],["/__api__/login.","CVE-2026-15409"],["/__api__/logout","CVE-2026-15409"],["/__api__/logout.","CVE-2026-15409"],["/_controltemplates/15/acleditor.ascx","CVE-2025-53770"],["/_layouts/15/metadata/json/1","CVE-2026-55040,CVE-2026-63520"],["/_layouts/15/notify.aspx","CVE-2026-32201"],["/_layouts/15/spinstall0.aspx","CVE-2025-53770"],["/_layouts/15/start.aspx","CVE-2026-32201"],["/_layouts/15/toolpane.aspx","CVE-2025-53770"],["/_layouts/signout.aspx","CVE-2025-53770"],["/_next/chunks","CVE-2026-44578"],["/_next/image","CVE-2026-96889"],["/_next/static","CVE-2025-29927,CVE-2025-55182,CVE-2026-44578"],["/_next/static/build_id","CVE-2025-29927"],["/_next/static/chunks/framework-","CVE-2025-29927"],["/_next/static/chunks/webpack-runtime-","CVE-2025-29927"],["/_rels/.rels","CVE-2026-21509"],["/_rels/document.xml.rels","CVE-2026-21509"],["/_trust/default.aspx","CVE-2026-50522"],["/_vti_bin/client.svc","CVE-2026-56164"],["/_vti_pvt/buildversion.xml","CVE-2025-53770"],["/--sid/--upn","CVE-2026-55040"],["/-/user/settings/applications","CVE-2026-52806"],["/.n8n/config","CVE-2026-21858"],["/.n8n/database.sqlite","CVE-2026-21858"],["/.nxc/modules","CVE-2026-54121"],["/.phtml/.phar/...","CVE-2026-48908"],["/.phtml/.php7","CVE-2026-65694"],["/.ssh/authorized_keys","CVE-2025-27590,CVE-2025-30208,CVE-2026-22804"],["/.ssh/config","CVE-2026-99999"],["/.ssh/id_rsa","CVE-2026-53613"],["/.ssh/id_rsa.pub","CVE-2026-33017"],["//root/.ssh/id_rsa","CVE-2025-10952"],["/0/62ggmc45pk9ba7qbzopdi9omrtprym3zr9raee3b7hspmxnaydtuftngdvwvzkzik9teouohxhffj3crjxhrzloupl","CVE-2025-53770"],["/1.0/_/download/resources/com.atlassian.bitbucket.server.bitbucket-webpack-internal","CVE-2026-21589"],["/1/_/download/resources/com.atlassian.confluence.plugins.dashboard-actions/images/..","CVE-2026-21589"],["/1/cgroup","CVE-2025-30208"],["/1/config/set","CVE-2025-60787"],["/1/configeditor","CVE-2023-27350"],["/1/configeditor/quickfindform","CVE-2023-27350"],["/1/printerdetails","CVE-2023-27350"],["/1/printerdetails/printeroptionstab.tab","CVE-2023-27350"],["/1/printerlist/selectprinter","CVE-2023-27350"],["/1/setupcompleted","CVE-2023-27350"],["/1/v2/evaluate","CVE-2026-96872"],["/10.0.0.5.8000/pwned","CVE-2025-6000"],["/10.0.0.5/payload.ps1","CVE-2026-3462"],["/10.129.23.10/terminal/ws","CVE-2026-39987"],["/10.58.8.213/scriptcase/devel/iface/login.php","CVE-2025-47227"],["/10.58.8.213/scriptcase/prod/lib/php/devel/iface/login.php","CVE-2025-47227"],["/127.0.0.1/openeclass","CVE-2026-22241"],["/127.0.0.1/pocshare","CVE-2026-104715"],["/127.0.0.1/wolfcms","CVE-2026-67206"],["/127.0.0.1/wordpress","CVE-2025-39538,CVE-2026-3576"],["/16/64-bit","CVE-2026-39987"],["/169.254.169.254/latest/meta-data","CVE-2026-12944,CVE-2026-75898"],["/169.254.169.254/latest/meta-data/iam/security-credentials","CVE-2026-91136"],["/172.23.71.121/wordpress","CVE-2026-19500"],["/192.168.1.47/jobs","CVE-2025-45346"],["/192.168.1.50/librenms","CVE-2026-26988"],["/192.168.100.50/pa","CVE-2026-9586"],["/1e4c911a3fd2244596863ddbfa6f3600/7970621079b41658dcd6c205640b3602/fake","CVE-2025-30208"],["/2022/subed","CVE-2026-45659"],["/2026/06/10/hello-world","CVE-2026-9067"],["/2lhdxqojcpf01qheg1tz5pc/yumfcual6qtk","CVE-2025-29775"],["/3jn/pf2/75zhd","CVE-2026-45833"],["/3xx/4xx/5xx","CVE-2025-57819"],["/3zn5zu87ekhfnlolpqerp8npztfod4vlbjgy1tcjlwq6ajsjmusp1naac/cbvwluxbs0nhbem227wv527u8m3hx2lpkokkiy","CVE-2026-45833"],["/4k/kaslr","CVE-2026-43499"],["/4qcqds/l42prl","CVE-2026-77276"],["/4wrx2uzmbtg7/0ukvs06ihjqb3zbgobg1tyeo9oy6ybjpgtdhbfvudvu44x6fukpn9","CVE-2025-53770"],["/5/sha256","CVE-2026-1281"],["/9fxd9mjpmi3tavdqqvzdmiirllmupbaprii1ri/hnrw7uei176uwce7720g7hh2wheyove9xgva6fgpjixiynntog","CVE-2026-77276"],["/9vagaaaaaaaadcawaaaaaaamidaaaaaaaacgaaaaaaaaaeaaaaaaaaaaiaaaaaaaaaagaaaaaaaaboaaaa/v","CVE-2026-24018"],["/access/api/v1/registry/join","CVE-2026-82329"],["/access/api/v1/tokens","CVE-2026-82329"],["/access/api/v1/users","CVE-2026-82329"],["/access/api/v1/users/admin","CVE-2026-82329"],["/access/api/v2/users","CVE-2026-82329"],["/access/set","CVE-2024-1212"],["/account/lost-password","CVE-2026-11387,CVE-2026-8206"],["/actions.php","CVE-2025-69212"],["/actions/assets/generate-transform","CVE-2025-32432"],["/actions/element-indexes/count-elements","CVE-2026-31857"],["/actions/element-search/search","CVE-2026-28695,CVE-2026-79987"],["/actions/elements/save","CVE-2026-79987"],["/actions/users/save-user","CVE-2026-79987"],["/actuator/beans","CVE-2026-40976"],["/actuator/configprops","CVE-2026-40976"],["/actuator/custom-shutdown","CVE-2026-40976"],["/actuator/env","CVE-2026-40976"],["/actuator/health","CVE-2026-40976"],["/actuator/mappings","CVE-2026-40976"],["/actuator/shutdown","CVE-2026-40976"],["/actuator/threaddump","CVE-2026-40976"],["/add/post","CVE-2025-25062"],["/adm/index.php","CVE-2026-48611"],["/admin/actions/app/set-license-shun-cookie","CVE-2026-92592"],["/admin/actions/assets/generate-transform","CVE-2025-32432"],["/admin/actions/element-search/search","CVE-2026-44011"],["/admin/actions/users/login","CVE-2026-92592"],["/admin/ajax.php","CVE-2025-57819"],["/admin/ajaxconfig","CVE-2025-7404"],["/admin/api/jsonrpc","CVE-2025-34071"],["/admin/api/jsonrpc/upload","CVE-2025-34071"],["/admin/api/malicious","CVE-2025-20281"],["/admin/cores","CVE-2026-44825"],["/admin/file-manager.php","CVE-2026-92247"],["/admin/gravity.php","CVE-2024-34361"],["/admin/groups-adlists.php","CVE-2024-34361"],["/admin/internal/dologin.php","CVE-2025-34071"],["/admin/mail/compose","CVE-2026-38526"],["/admin/mail/inbox","CVE-2026-38526"],["/admin/master/console","CVE-2026-18963,CVE-2026-4282"],["/admin/modules","CVE-2025-57819"],["/admin/myaccount","CVE-2026-79987"],["/admin/plugin/file_manager","CVE-2026-67206"],["/admin/plugin/file_manager/create_file","CVE-2026-67206"],["/admin/plugin/file_manager/save","CVE-2026-67206"],["/admin/plugin/file_manager/view/shell.php","CVE-2026-67206"],["/admin/rbacuser/index","CVE-2026-3786"],["/admin/realms","CVE-2026-18963"],["/admin/register-admin","CVE-2026-22599"],["/admin/rooms.php","CVE-2026-14762"],["/admin/scripts/pi-hole/php/gravity.sh.php","CVE-2024-34361"],["/admin/scripts/pi-hole/php/groups.php","CVE-2024-34361"],["/admin/servers","CVE-2026-54415"],["/admin/servers/create","CVE-2026-54415"],["/admin/settings/custom_fields","CVE-2026-66748"],["/admin/tinymce/upload","CVE-2026-38526"],["/admin/vpn","CVE-2026-16348,CVE-2026-22226"],["/administrator/components/com_acym/acym.xml","CVE-2026-94132"],["/administrator/components/com_acym/com_acym.xml","CVE-2026-94132"],["/administrator/components/com_baforms/baforms.xml","CVE-2026-102425,CVE-2026-56291"],["/administrator/components/com_baforms/com_baforms.xml","CVE-2026-102425"],["/administrator/components/com_booklibrary/booklibrary.xml","CVE-2026-101110"],["/administrator/components/com_booklibrary/com_booklibrary.xml","CVE-2026-101110"],["/administrator/components/com_djclassifieds/djclassifieds.xml","CVE-2026-61424"],["/administrator/components/com_icagenda/icagenda.xml","CVE-2026-48939"],["/administrator/components/com_jce/jce.xml","CVE-2026-48907"],["/administrator/components/com_os_cck","CVE-2026-102428"],["/administrator/components/com_os_cck/com_os_cck.xml","CVE-2026-102428"],["/administrator/components/com_os_cck/os_cck.xml","CVE-2026-102428"],["/administrator/components/com_osgallery_light/osgallery.xml","CVE-2026-88854"],["/administrator/components/com_osgallery/com_osgallery.xml","CVE-2026-88854"],["/administrator/components/com_osgallery/osgallery.xml","CVE-2026-88854"],["/administrator/components/com_realestatemanager/com_realestatemanager.xml","CVE-2026-100752"],["/administrator/components/com_realestatemanager/realestatemanager.xml","CVE-2026-100752"],["/administrator/components/com_rsfiles/rsfiles.xml","CVE-2026-57827"],["/administrator/components/com_simplemembership/com_simplemembership.xml","CVE-2026-102782"],["/administrator/components/com_simplemembership/simplemembership.xml","CVE-2026-102782"],["/administrator/components/com_sppagebuilder","CVE-2026-48908"],["/administrator/components/com_sppagebuilder/sppagebuilder.xml","CVE-2026-48908"],["/administrator/components/com_vehiclemanager/com_vehiclemanager.xml","CVE-2026-101108"],["/administrator/components/com_vehiclemanager/vehiclemanager.xml","CVE-2026-101108"],["/administrator/components/com_youtubegallery/com_youtubegallery.xml","CVE-2026-94130"],["/administrator/components/com_youtubegallery/youtubegallery.xml","CVE-2026-94130"],["/administrator/manifests/files/joomla.xml","CVE-2026-48907,CVE-2026-90907"],["/administrator/manifests/files/joomla.xml.","CVE-2026-90907"],["/ajax_table.php","CVE-2026-26988"],["/ajax-api/2.0/mlflow/registered-models/search","CVE-2024-37054"],["/ajax/api/ad/replaceadtemplate","CVE-2026-61511"],["/ajax/api/ad/wrapadtemplate","CVE-2025-48827"],["/ajax/api/content_infraction/getindexablecontent","CVE-2026-61511"],["/ajax/api/content_privatemessage/getindexablecontent","CVE-2026-61511"],["/ajax/api/content_redirect/getindexablecontent","CVE-2026-61511"],["/ajax/api/content_report/getindexablecontent","CVE-2026-61511"],["/ajax/api/content_text/getindexablecontent","CVE-2026-61511"],["/ajax/api/content_video/getindexablecontent","CVE-2026-61511"],["/ajax/common.tabs.php","CVE-2025-24801,CVE-2026-26026"],["/ajax/compose.php","CVE-2026-58455"],["/ajax/fileupload.php","CVE-2025-24801"],["/ajax/render/pagenav","CVE-2026-61511"],["/ajax/render/widget_php","CVE-2026-61511"],["/ajax/render/widget_tabbedcontainer_tab_panel","CVE-2026-61511"],["/ajax/status.php","CVE-2026-27470"],["/ajax/teledeployoptions.php","CVE-2026-16475"],["/amc/api/auth/login","CVE-2026-15410"],["/amc/api/diagnostic","CVE-2026-15410"],["/amc/diagnostic/ping","CVE-2026-15410"],["/amc/diagnostic/traceroute","CVE-2026-15410"],["/amc/login","CVE-2026-15410"],["/amc/maintenance/hotfix","CVE-2026-15410"],["/android/sdk/ndk","CVE-2025-21479"],["/ansible_user/ansible_port","CVE-2026-99999"],["/apache/airflow","CVE-2026-59243"],["/apache/airflow/security-advisories","CVE-2026-59243"],["/api_jsonrpc.php","CVE-2024-42327"],["/api/%s/export-preview","CVE-2026-105844"],["/api/2.0/mlflow-artifacts/artifacts","CVE-2024-37054,CVE-2025-11201"],["/api/2.0/mlflow/experiments/create","CVE-2025-11201"],["/api/2.0/mlflow/experiments/search","CVE-2024-37054"],["/api/2.0/mlflow/model-versions/create","CVE-2024-37054,CVE-2025-11201"],["/api/2.0/mlflow/model-versions/transition-stage","CVE-2024-37054"],["/api/2.0/mlflow/registered-models/create","CVE-2024-37054,CVE-2025-11201"],["/api/2.0/mlflow/runs/create","CVE-2024-37054,CVE-2025-11201"],["/api/2.0/mlflow/webhooks","CVE-2026-64849"],["/api/3.0/mlflow/traces","CVE-2026-53995"],["/api/3/action/datastore_search_sql","CVE-2026-42031"],["/api/access","CVE-2026-105844"],["/api/accounts/prelogin","CVE-2026-26012"],["/api/acs","CVE-2026-9090"],["/api/actions/frontend/formaction.php","CVE-2026-10196"],["/api/ad/replaceadtemplate","CVE-2025-48827,CVE-2025-48828"],["/api/admin/stats","CVE-2026-29000"],["/api/agent/tabs/agentdata","CVE-2022-28219"],["/api/ai-import","CVE-2026-59970"],["/api/ai-step-sort","CVE-2026-59970"],["/api/am/admin/v2/key-managers","CVE-2026-5430"],["/api/am/admin/v2/tenant-config","CVE-2026-5430"],["/api/am/admin/v3/key-managers","CVE-2026-5430"],["/api/am/admin/v3/tenant-config","CVE-2026-5430"],["/api/am/admin/v4/key-managers","CVE-2026-5430"],["/api/am/admin/v4/tenant-config","CVE-2026-5430"],["/api/am/admin/v4/throttling/policies/application","CVE-2026-5430"],["/api/am/publisher/v2/apis","CVE-2026-5430"],["/api/am/publisher/v3/apis","CVE-2026-5430"],["/api/am/publisher/v4/apis","CVE-2026-5430"],["/api/archive","CVE-2026-101894"],["/api/attachments/signature","CVE-2026-104100"],["/api/auth/validate-sso","CVE-2026-34908,CVE-2026-34910"],["/api/auth/validate-sso/..%2f..%2f..%2f","CVE-2026-34908,CVE-2026-34910"],["/api/auth/validate-sso/..%2f..%2f..%2fapp-assets","CVE-2026-34910"],["/api/avatar.php","CVE-2024-2961"],["/api/azlink/password","CVE-2026-54415"],["/api/backup.","CVE-2026-27944"],["/api/check_user","CVE-2026-58048"],["/api/ciphers/organization-details","CVE-2026-26012"],["/api/code/run","CVE-2026-100721"],["/api/collections","CVE-2026-26012,CVE-2026-44166"],["/api/collections/_superusers/auth-with-password","CVE-2026-44166"],["/api/collections/members/auth-with-oauth2","CVE-2026-44166"],["/api/command","CVE-2026-15410"],["/api/common/system/getinitdata","CVE-2026-88629"],["/api/config/load","CVE-2026-56158"],["/api/config/raw","CVE-2026-25643"],["/api/config/save","CVE-2026-25643"],["/api/configurations/all","CVE-2026-44613"],["/api/core/chat/gethistories","CVE-2026-79483"],["/api/create_database","CVE-2026-58048"],["/api/customnode/install/git_url","CVE-2026-22777"],["/api/dashboard...","CVE-2026-29000"],["/api/database","CVE-2026-72898"],["/api/dataset","CVE-2026-59827,CVE-2026-72898"],["/api/datasources","CVE-2026-21721"],["/api/decompress","CVE-2026-101894"],["/api/demo","CVE-2026-22785"],["/api/deserialize","CVE-2026-56158"],["/api/docs","CVE-2026-22730"],["/api/documents/upload","CVE-2026-105314"],["/api/dump","CVE-2026-56782"],["/api/echo","CVE-2026-42945"],["/api/endpoints","CVE-2026-44848"],["/api/eval","CVE-2026-100721"],["/api/events.json","CVE-2026-76060"],["/api/execute","CVE-2026-100721"],["/api/exploit/exfiltration","CVE-2025-30065"],["/api/exploit/exploit","CVE-2025-30065"],["/api/exploit/init","CVE-2025-30065"],["/api/exploit/mitigation","CVE-2025-30065"],["/api/exploit/privilege","CVE-2025-30065"],["/api/exploit/recon","CVE-2025-30065"],["/api/exploit/summary","CVE-2025-30065"],["/api/extract","CVE-2026-101894"],["/api/fabric/device/status","CVE-2025-25257"],["/api/filetree/searchdocs","CVE-2026-69084"],["/api/filter","CVE-2025-64459"],["/api/firmware/update","CVE-2026-8065"],["/api/firmware/upload","CVE-2026-8065"],["/api/flows","CVE-2026-27966"],["/api/fmc_config/v1/upgradesession","CVE-2026-20079"],["/api/fmc_platform/v1/auth/generatetoken","CVE-2026-20131"],["/api/get-application","CVE-2026-9090"],["/api/get-providers","CVE-2026-9090"],["/api/health_check","CVE-2026-88533"],["/api/host/login.json","CVE-2026-76060"],["/api/install","CVE-2026-107806"],["/api/instances","CVE-2026-55559"],["/api/instances/%s","CVE-2026-55559"],["/api/integrations","CVE-2026-31816"],["/api/interpreter","CVE-2026-44613"],["/api/interpreter/setting","CVE-2026-44613"],["/api/interpreter/setting/restart/md","CVE-2026-44613"],["/api/items","CVE-2025-64459"],["/api/jobs","CVE-2025-62593"],["/api/jobs/%s/logs","CVE-2025-62593"],["/api/jolokia","CVE-2026-34197,CVE-2026-42588"],["/api/jolokia/list","CVE-2026-34197"],["/api/jolokia/read/org.apache.activemq","CVE-2026-34197"],["/api/jolokia/search","CVE-2026-34197"],["/api/jolokia/version","CVE-2026-34197"],["/api/json","CVE-2026-84645"],["/api/list","CVE-2025-64459"],["/api/list_databases","CVE-2026-58048"],["/api/local_doc_qa/new_knowledge_base","CVE-2026-88533"],["/api/local_doc_qa/upload_files","CVE-2026-88533"],["/api/mcp/connect","CVE-2026-23520,CVE-2026-23744"],["/api/metadata/workflow","CVE-2026-58138"],["/api/method/frappe.auth.get_csrf_token","CVE-2026-111389"],["/api/method/hrms.api.get_company_currencies","CVE-2026-111389"],["/api/method/hrms.payroll.doctype.salary_structure.salary_structure.get_salary_component","CVE-2026-111389"],["/api/method/login","CVE-2026-111389"],["/api/modular-connector/login","CVE-2026-23550"],["/api/monitors.json","CVE-2026-76060"],["/api/myinappchannels","CVE-2026-52887"],["/api/nginx/test","CVE-2026-107806"],["/api/notebook","CVE-2026-44613"],["/api/notebook/job/note_id","CVE-2026-44613"],["/api/notebook/note_id/paragraph","CVE-2026-44613"],["/api/olivetin.api.v1.olivetinapiservice/executionstatus","CVE-2026-27626"],["/api/olivetin.api.v1.olivetinapiservice/startaction","CVE-2026-27626"],["/api/opencode","CVE-2026-88899"],["/api/opencode/session","CVE-2026-88899"],["/api/orders","CVE-2025-64459"],["/api/package.json","CVE-2026-100721"],["/api/pages","CVE-2026-25099"],["/api/playground/run","CVE-2026-100721"],["/api/posts","CVE-2025-64459"],["/api/process","CVE-2026-41242"],["/api/products","CVE-2025-64459"],["/api/remote","CVE-2025-0868"],["/api/rename_database","CVE-2026-58048"],["/api/restore","CVE-2026-107806,CVE-2026-56158,CVE-2026-56782"],["/api/sandbox/run","CVE-2026-100721"],["/api/scheduler","CVE-2026-25939"],["/api/search/fulltextsearchassetcontent","CVE-2026-69083"],["/api/search/searchembedblock","CVE-2026-69084"],["/api/security/user","CVE-2026-44613"],["/api/services/winrest/powershell/nodes/dc/invokecommand","CVE-2026-26119"],["/api/session/properties","CVE-2026-72898"],["/api/session/reset_password","CVE-2026-72898"],["/api/set_sql_mode","CVE-2026-58048"],["/api/settings/test_notification","CVE-2026-55494"],["/api/smartfilters/testexecutions","CVE-2026-5562"],["/api/support/mcp/client/gettools","CVE-2026-88629"],["/api/sync","CVE-2026-26012"],["/api/sync...","CVE-2026-26012"],["/api/system/loginauth","CVE-2026-69084"],["/api/ticket","CVE-2026-44613"],["/api/token-auth","CVE-2025-54123"],["/api/tools/exec","CVE-2026-28363"],["/api/trpc/chat.conversation.delete","CVE-2026-65013"],["/api/trpc/member.remove","CVE-2026-65013"],["/api/trpc/project.get","CVE-2026-65013"],["/api/two-factor/send-email-login","CVE-2026-43914"],["/api/update_profile.php","CVE-2024-2961"],["/api/upgrade/current","CVE-2026-107806"],["/api/user/current","CVE-2026-72898"],["/api/user/key","CVE-2026-26119"],["/api/users/admin/init","CVE-2026-44848"],["/api/users/current","CVE-2026-61628"],["/api/users/onboarding/finish","CVE-2026-61628"],["/api/users/onboarding/status","CVE-2026-61628"],["/api/v1beta/agent","CVE-2026-75898"],["/api/v1beta/chat","CVE-2026-75898"],["/api/v2/api-token-auth","CVE-2026-16764"],["/api/v2/dags/%s/dagruns","CVE-2026-59243"],["/api/v2/hoverfly/middleware","CVE-2025-54123"],["/api/v2/mcp/servers","CVE-2026-12940,CVE-2026-5027,CVE-2026-93674"],["/api/v2/products","CVE-2026-16764"],["/api/v2/sentry/mics-config/handlemessage","CVE-2026-10520"],["/api/v4/projects","CVE-2026-85706"],["/api/v4/projects/1/repository/commits","CVE-2026-85706"],["/api/verify","CVE-2026-4444"],["/api/viewstate","CVE-2026-56158"],["/api/vnc/start","CVE-2026-25089"],["/api/workflow","CVE-2026-58138"],["/apiremoting30/webservice.asmx","CVE-2025-59287,CVE-2026-24061,CVE-2026-41940"],["/apirest.php","CVE-2026-53625"],["/apirest.php/changeactiveprofile","CVE-2026-53625"],["/apirest.php/getfullsession","CVE-2026-53625"],["/apirest.php/getglpiconfig","CVE-2026-53625"],["/apirest.php/getmyprofiles","CVE-2026-53625"],["/apirest.php/initsession","CVE-2026-53625"],["/apirest.php/killsession","CVE-2026-53625"],["/apirest.php/user","CVE-2026-53625"],["/app-cache/seed","CVE-2026-75604"],["/app.local/search","CVE-2026-111444"],["/app/.venv/lib/python3.14/site-packages","CVE-2026-105314"],["/app/agents/v1/commands/error","CVE-2026-63077"],["/app/agents/v1/register","CVE-2026-63077"],["/app/base/session/login","CVE-2026-67599"],["/app/certifi.zip","CVE-2026-25645"],["/app/composer.json","CVE-2026-84361"],["/app/log_viewer/index","CVE-2026-67599"],["/app/orders/processorder.action","CVE-2026-104711"],["/app/rest/debug/processes","CVE-2024-27198"],["/app/saved_model","CVE-2026-0596"],["/application/api/api.php","CVE-2025-34299"],["/applications/splunk/etc/apps/splunk_secure_gateway/lib","CVE-2026-20251"],["/apply.cgi","CVE-2026-58457"],["/apps/openssl","CVE-2025-69421"],["/apps/sap.com","CVE-2025-31324"],["/apps/user_oidc/id4me","CVE-2026-45156"],["/apps/user_oidc/id4me/code","CVE-2026-45156"],["/appshome.do","CVE-2026-11374"],["/archive/master.tar.gz","CVE-2026-27180"],["/array/method","CVE-2026-23489"],["/artifactory/api/repositories","CVE-2026-66384,CVE-2026-82329"],["/artifactory/api/security/users","CVE-2026-82329"],["/artifactory/api/system/configuration","CVE-2026-82329"],["/artifactory/api/system/info","CVE-2026-82329"],["/artifactory/api/system/ping","CVE-2026-66384,CVE-2026-82329"],["/artifactory/api/system/version","CVE-2026-66384,CVE-2026-82329"],["/artifactory/webapp","CVE-2026-82329"],["/artifacts/credentials","CVE-2026-32604"],["/artifacts/fetch","CVE-2026-32604"],["/aspnet_client/system_web/shell.aspx","CVE-2026-62911"],["/assessment_thanks.do","CVE-2026-6875"],["/assets/generate-transform","CVE-2025-32432"],["/attachment/upload","CVE-2026-27636"],["/attachments/img/avatar/..%2f..%2f..%2f..%2f..","CVE-2025-57231"],["/attacker.local/evil.mov","CVE-2025-24271"],["/attacker/evil.xml","CVE-2026-34197"],["/attacker/pwn","CVE-2026-35204"],["/attributes/attr","CVE-2026-58073"],["/audio/audio.mp3","CVE-2025-2249"],["/auth/approle/login","CVE-2026-15911,CVE-2026-57836"],["/auth/auth/oidc/callback","CVE-2026-48558"],["/auth/callback/oidc","CVE-2026-48558"],["/auth/login/azure","CVE-2026-59243"],["/auth/oidc","CVE-2026-48558"],["/auth/oidc/callback","CVE-2026-48558"],["/auth/realms/...","CVE-2026-18963"],["/authenticate/login","CVE-2024-2044"],["/author/admin","CVE-2026-85984"],["/authorization.do","CVE-2026-11374"],["/authorizationserver/oauth/token","CVE-2026-58231"],["/automation-web-platform.php","CVE-2026-14281"],["/avatar/..","CVE-2026-21589"],["/b/com1","CVE-2026-27199"],["/backslashes/colons","CVE-2026-49179"],["/baculaweb.domain/jobfiles/29/1","CVE-2025-45346"],["/badger/exchange-session","CVE-2026-72001"],["/badger/verify-session","CVE-2026-72001"],["/baforms/uploads","CVE-2026-102425"],["/base/export/settings.php","CVE-2026-34838"],["/base/model/abstractsettingscollection.php","CVE-2026-34838"],["/batch/v1","CVE-2026-60137,CVE-2026-63030"],["/bddc3t4tpq3mn8zn9bvkgbhmwdjxr77hf0zletenbdp3buk4slzyu/kowe1n/2gry4rb","CVE-2025-34028"],["/bea_wls_internal/proxyservlet","CVE-2026-21962"],["/blog.splitline.tw/hitcon-ctf-2022","CVE-2026-22200"],["/bolt/async/upload-url","CVE-2025-25599"],["/bolt/login","CVE-2025-25599"],["/bolt/profile-edit","CVE-2025-25599"],["/bricks/v1/render_element","CVE-2024-25600"],["/bricksforge/v1/form_file_upload","CVE-2026-85097"],["/bricksforge/v1/form_submit","CVE-2026-85097"],["/bridge/etc","CVE-2025-32463"],["/browser/servers","CVE-2026-17566"],["/build/classes","CVE-2025-30065"],["/build/exploit","CVE-2026-68138"],["/burst/v1/mainwp-auth","CVE-2026-8181"],["/cabyabwpf7galaded4puab4azw/b4ad","CVE-2025-49113"],["/cabyabwpf7galaded4puab4azw/b6gahadoh4puac4ary/byga3aco3wmuag4ax","CVE-2025-49113"],["/cache/breeze-extra/gravatars/shell.php","CVE-2026-3844"],["/cache/podlove","CVE-2026-13001"],["/callback/remote-classloader","CVE-2026-33439"],["/callback/saml","CVE-2026-9090"],["/campaign/1","CVE-2026-33937"],["/capability/app-password","CVE-2026-49772"],["/cbdc-gateway.financial/api/v2/mint","CVE-2026-78904"],["/cbdc-gateway.financial/api/v2/redeem","CVE-2026-78904"],["/cbdc-gateway.financial/api/v2/status","CVE-2026-78904"],["/ccm/system/user/autocomplete","CVE-2026-18110"],["/ccmadmin/showhome.do","CVE-2026-20230"],["/cdm/files","CVE-2025-5840"],["/cdm/user_update_customer_order.php","CVE-2025-5840"],["/certifi/cacert.pem","CVE-2026-25645"],["/certificate/upload","CVE-2026-20245"],["/cfide/main/ide.cfm","CVE-2026-48282"],["/cgi-bin/api/internet/ping","CVE-2022-31898"],["/cgi-bin/api/router/login","CVE-2022-31898"],["/cgi-bin/koha/mainpage.pl","CVE-2026-31844"],["/cgi-bin/koha/suggestion/suggestion.pl","CVE-2026-31844"],["/cgi-bin/luci","CVE-2026-2670"],["/cgi-bin/luci/admin/openvpn_apply","CVE-2026-2670"],["/cgi-bin/luci/api/xqsystem/login","CVE-2026-26898"],["/cgi-bin/php","CVE-2024-4577"],["/cgi-bin/php-cgi","CVE-2024-4577"],["/cgi-bin/privilegedscripthandler.cgi","CVE-2026-20079"],["/cgi-bin/system_status","CVE-2024-54767"],["/cgi-bin/x.cgi.","CVE-2025-25257"],["/cgi-sys/defaultwebpage.cgi","CVE-2026-65643"],["/cgi-sys/domainpark.cgi","CVE-2026-65643"],["/cgi-sys/entropysearch.cgi","CVE-2026-58048,CVE-2026-65643"],["/cgi/cgi_bin/api_mgr","CVE-2025-5349"],["/cgi/getparm","CVE-2026-75616"],["/cgi/iux_set.cgi","CVE-2026-90847"],["/cgi/samlauth","CVE-2026-19490,CVE-2026-8452"],["/character/new","CVE-2026-33937"],["/chat/completions","CVE-2026-42208,CVE-2026-49468"],["/chunk/end","CVE-2026-0014"],["/class_error/method_error.","CVE-2026-21627"],["/class-addify-request-for-quote.php","CVE-2026-18143"],["/class-mootp.php","CVE-2026-85984"],["/classes/router/response/exception_response.php","CVE-2025-32044"],["/classintrospector/incompatibleimprovements","CVE-2026-63077"],["/client/x","CVE-2026-33656"],["/clientwebservice/client.asmx","CVE-2025-59287,CVE-2026-24061,CVE-2026-41940"],["/cmd.gz/cmd.jsp","CVE-2026-20127"],["/cmplatform/installclusterstatusexecute","CVE-2026-20230"],["/cms/wp-login.php","CVE-2026-19949"],["/cockpit/socket","CVE-2026-4802"],["/com_acym/upload","CVE-2026-94132"],["/com_djclassifieds/tmp/djupload","CVE-2026-61424"],["/com_pagebuilderck/fonts","CVE-2026-56290"],["/com_pagebuilderck/gfonts","CVE-2026-56290"],["/com_sppagebuilder/assets/iconfont","CVE-2026-48908"],["/com/samsung/sve/poc/sveserviceexploit.class","CVE-2026-21018"],["/commandcenter/deployservicecommcell.do","CVE-2025-34028"],["/comments/feed","CVE-2026-15013"],["/common/conf/config.php","CVE-2026-3786"],["/common/footer.aspx","CVE-2026-5426"],["/common/header.aspx","CVE-2026-5426"],["/components/com_baforms/baforms.php","CVE-2026-56291"],["/components/com_baforms/baforms.xml","CVE-2026-102425,CVE-2026-56291"],["/components/com_booklibrary","CVE-2026-101110"],["/components/com_djclassifieds/djclassifieds.xml","CVE-2026-61424"],["/components/com_icagenda/icagenda.php","CVE-2026-48939"],["/components/com_jce","CVE-2026-48907"],["/components/com_jce/editor/libraries/classes/editor.php","CVE-2026-48907"],["/components/com_jce/jce.php","CVE-2026-48907"],["/components/com_jce/jce.xml","CVE-2026-65891"],["/components/com_os_cck","CVE-2026-102428"],["/components/com_osgallery","CVE-2026-88854"],["/components/com_realestatemanager","CVE-2026-100752"],["/components/com_rsfiles/controllers/rsfiles.php","CVE-2026-57827"],["/components/com_rsfiles/downloads","CVE-2026-57827"],["/components/com_rsfiles/rsfiles.php","CVE-2026-57827"],["/components/com_rsfiles/rsfiles.xml","CVE-2026-57827"],["/components/com_simplemembership","CVE-2026-102782"],["/components/com_splms/assets/x.php","CVE-2026-48909"],["/components/com_sppagebuilder/sppagebuilder.php","CVE-2026-48908"],["/components/com_sppagebuilder/sppagebuilder.xml","CVE-2026-48908"],["/components/com_users/forms/profile.xml","CVE-2026-90907"],["/components/com_vehiclemanager","CVE-2026-101108"],["/components/com_youtubegallery/youtubegallery.xml","CVE-2026-94130"],["/computed/foreign-plugin","CVE-2026-15748"],["/concerto/services/repositoryservice","CVE-2025-49493"],["/conf/db.php","CVE-2026-3786"],["/config/0/set","CVE-2025-60787"],["/config/commit","CVE-2026-21902"],["/config/database.php","CVE-2026-70553"],["/config/list","CVE-2025-60787"],["/config/register-key","CVE-2026-13610"],["/config/teledeploy/options","CVE-2026-16475"],["/configservice/admin.aspx","CVE-2026-2699"],["/configuration/system/commandexec","CVE-2026-10520"],["/configurationprofiles/cloudconfigurationdetails.plist","CVE-2025-24104"],["/confluence/bitbucket","CVE-2026-21589"],["/console/login/loginform.jsp","CVE-2026-60206"],["/container/create","CVE-2026-55494"],["/containers/create","CVE-2025-9074"],["/content-type-builder/content-types","CVE-2026-22599"],["/content/up","CVE-2026-97160,CVE-2026-97161,CVE-2026-97163"],["/contents/link","CVE-2025-8110"],["/contents/rce","CVE-2025-8110"],["/controle/control.php","CVE-2026-23723"],["/controllers/public_frontend_controller.php","CVE-2026-94503"],["/cool/convert-to","CVE-2026-77276"],["/core/ajax/selectobject.php","CVE-2026-34036"],["/core/groups","CVE-2026-94609"],["/core/lib/functions.lib.php","CVE-2026-89012"],["/course/list.aspx","CVE-2026-5426"],["/course/view.aspx","CVE-2026-5426"],["/cpmws/performancetestsvcremote","CVE-2026-16232"],["/cpmws/upgradesvcremote","CVE-2026-93616"],["/cpsessxxx/json-api/cpanel","CVE-2026-67401"],["/crumbissuer/api/json","CVE-2026-53435"],["/ctcwebapp/shell.jsp","CVE-2025-31324"],["/cucm-uds/users","CVE-2026-20045"],["/cusrev/abc123def4567","CVE-2026-89055"],["/customer/address_file/upload","CVE-2025-54236"],["/customnode/install/git_url","CVE-2026-22777"],["/cve63030-lab/v1/probe","CVE-2026-63030"],["/cwp_c5f32ae18b2d0a1b_login/index.php","CVE-2026-57517"],["/dana-na/auth/url_admin/welcome.cgi","CVE-2025-0282,CVE-2025-22457"],["/dana-na/auth/url_default/welcome.cgi","CVE-2025-0282,CVE-2025-22457"],["/dana-na/setup/psaldownload.cgi","CVE-2025-22457"],["/dashboard-apis/monitor-bar","CVE-2026-105030"],["/dashboard/_middleware","CVE-2025-29927"],["/dashboard/panel/_middleware","CVE-2025-29927"],["/dashboard/products","CVE-2025-29927"],["/data/git","CVE-2025-68937"],["/data/git/gogs-repositories","CVE-2024-44625"],["/data/local/tmp","CVE-2026-43499"],["/data/local/tmp/linuxloader_unlock.efi","CVE-2026-43499"],["/data/local/tmp/poc_sve.dex","CVE-2026-21018"],["/data/local/tmp/trigger","CVE-2026-43499"],["/data/meta-data","CVE-2026-31431"],["/data/misc/adb/adb_keys","CVE-2026-0073"],["/data/target_hash","CVE-2025-24104"],["/data/user-data","CVE-2026-31431"],["/datahubadapter/health","CVE-2026-58231"],["/datahubadapter/import","CVE-2026-58231"],["/datahubadapter/ping","CVE-2026-58231"],["/datahubadapter/status","CVE-2026-58231"],["/dataservice/device/auditlog/export","CVE-2026-20224"],["/dataservice/device/backup/restore","CVE-2026-20224"],["/dataservice/device/certificate/upload","CVE-2026-20224"],["/dataservice/device/config/upload","CVE-2026-20224"],["/dataservice/device/policy/import","CVE-2026-20224"],["/dataservice/device/software/upload","CVE-2026-20224"],["/dataservice/device/template/feature/upload","CVE-2026-20224"],["/dataservice/device/template/import","CVE-2026-20224"],["/dataservice/settings/sdra/anyconnect/profile","CVE-2026-20262"],["/dataservice/smartlicensing/uploadack","CVE-2026-20127"],["/dataservice/system/device/upload","CVE-2026-20245"],["/dataservice/template/upload","CVE-2026-20245"],["/dataservice/tenant/upload","CVE-2026-20245"],["/dataservice/vsmart/upload_serial_numbers","CVE-2026-20245"],["/dbgate/dbgate","CVE-2026-47668"],["/default/index.twig","CVE-2024-56145"],["/default/preferences","CVE-2026-54433"],["/definitions/l0","CVE-2026-34308"],["/destroy/delete","CVE-2026-19478"],["/dev.to/whyshell","CVE-2026-38751"],["/devel/iface/login.php","CVE-2025-47227"],["/developer/template/import","CVE-2026-77578"],["/developer/template/import.","CVE-2026-77578"],["/developer/template/view","CVE-2026-77578"],["/developmentserver/metadatauploader","CVE-2025-31324"],["/developmentserver/temp/shell.jsp","CVE-2025-31324"],["/device/action/upload","CVE-2026-20245"],["/device/code","CVE-2026-22005"],["/devserver_metadataupload_ear/servlet_jsp/developmentserver/root/meta-inf/manifest.mf","CVE-2025-31324"],["/devserver/shell.jsp","CVE-2025-31324"],["/diagnostic/ping","CVE-2026-0709"],["/dist/bin","CVE-2026-74939"],["/docker/docker","CVE-2026-17106"],["/docprops/app.xml","CVE-2026-21509"],["/docprops/core.xml","CVE-2026-21509"],["/document.php","CVE-2026-89013"],["/documents/upload","CVE-2026-105314"],["/doing/done","CVE-2026-68582"],["/domainblk.asp","CVE-2026-11499"],["/dont/will/wont","CVE-2026-24061"],["/download/%s/%s%s%s","CVE-2026-21589"],["/doyftixk2wy8tyzafbgnvhsmegdawgbssmxaj4ki2a9/doyft","CVE-2025-29775"],["/drivers/mssql.inc.php","CVE-2026-56705"],["/eaggskatmhexwayfmrpdddweyiyq6zajawh/5llnl/kcjxmr0nrmjpwstzovyvpcgsn57c1fis6hwl20fwiwuc8zq146w8u","CVE-2026-77276"],["/ebs/payments","CVE-2026-46817"],["/echo.fcgi/api/login","CVE-2025-52689"],["/editors/jce/jce.xml","CVE-2026-65891"],["/element-search/search","CVE-2026-28695,CVE-2026-44011"],["/email/hash","CVE-2026-14962"],["/email/message/tnefattachmentfromtempfile","CVE-2026-25512"],["/email/password","CVE-2026-41452"],["/emails/src/oauth2/google.php","CVE-2026-29782"],["/embeddings/oleobject1.bin","CVE-2026-21509"],["/en-us/splunkd/__raw/v1/postgres/recovery","CVE-2026-20253"],["/en-us/splunkd/__raw/v1/postgres/recovery/backup","CVE-2026-20253"],["/en/system-config","CVE-2026-49865"],["/ers/sdk","CVE-2025-20281"],["/erusev/parsedown-extra/parsedownextra.php","CVE-2026-44401"],["/erusev/parsedown/parsedown.php","CVE-2026-44401"],["/esp6/rxrpc","CVE-2026-43503"],["/event/lab-event","CVE-2026-78159"],["/eventreports/deleteselection","CVE-2026-56423"],["/events-manager/v1/tickets","CVE-2026-93661"],["/evershop/.env","CVE-2026-25993"],["/evershop/.evershop/build","CVE-2026-25993"],["/evershop/media","CVE-2026-25993"],["/evershop/public","CVE-2026-25993"],["/evil/%s","CVE-2018-20250"],["/evince/xreader","CVE-2026-46529"],["/ews/exchange.asmx","CVE-2026-45504"],["/exact/path/to/webroot","CVE-2026-24418"],["/example.internal/protected","CVE-2026-24733"],["/examples//jsp/num/numguess.jsp","CVE-2026-50229"],["/examples//jsp/security/protected/login.jsp","CVE-2026-50229"],["/examples/jsp/num/numguess.jsp","CVE-2026-50229"],["/examples/jsp/security/protected/error.jsp","CVE-2026-50229"],["/examples/jsp/security/protected/index.jsp","CVE-2026-50229"],["/examples/jsp/security/protected/login.jsp","CVE-2026-50229"],["/examples/jsp/sessions/carts.jsp","CVE-2026-50229"],["/examples/jsp/sessions/shopping.jsp","CVE-2026-50229"],["/examples/jsp/tagplugin/choose.jsp","CVE-2026-50229"],["/execute/email/list_deliveries","CVE-2026-67401"],["/execute/email/track_delivery","CVE-2026-67401"],["/execute/mysql/create_database","CVE-2026-58048"],["/execute/mysql/delete_database","CVE-2026-58048"],["/execute/version/get_version","CVE-2026-58048"],["/execution/tab_id","CVE-2026-18963"],["/executions/configs/configs","CVE-2026-49869"],["/extra/images","CVE-2024-56426"],["/extra/nos3/gsw/yamcs/yamcs-core/src/main/java/org/yamcs","CVE-2026-55511"],["/extra/payloads","CVE-2024-56426"],["/extra/secret.php","CVE-2024-40275"],["/extra/yamcs-official-current/yamcs-core/src/main/java/org/yamcs","CVE-2026-55511"],["/f5-oauth2/v1/userinfo","CVE-2026-94127"],["/fake/addr","CVE-2025-1974"],["/features/fileformats/build.gradle","CVE-2026-18718"],["/features/fileformats/src/main/java/ghidra/file/formats","CVE-2026-18718"],["/federationmetadata/2007-06/federationmetadata.xml","CVE-2026-19490"],["/feed/atom","CVE-2026-87902"],["/fgpduajrpmfbowdaukkesaztc/gdafbghfohuzexlpmjfiwhif1n9i9nern","CVE-2026-77276"],["/fhydpw2q2hkvmwll/5","CVE-2026-77276"],["/figure_it_out.cohort.htb/terminal/ws","CVE-2026-39987"],["/file_manager/init","CVE-2024-2044"],["/file_server/get_file","CVE-2026-41551"],["/file-manager.php","CVE-2026-92247"],["/file/content","CVE-2026-22812"],["/filemanager/upload-file","CVE-2026-100520"],["/files/add","CVE-2026-55040"],["/filter/convert.base64-encode","CVE-2024-52806"],["/filter/convert.base64-encode/convert.base64-encode/resource","CVE-2024-52806"],["/filter/convert.base64-encode/resource","CVE-2024-2961,CVE-2024-34102"],["/filter/resource","CVE-2024-52806"],["/filter/write","CVE-2026-90817"],["/filter/zlib.inflate/resource","CVE-2024-2961"],["/fineract-provider/api/v1/offices","CVE-2026-57821"],["/firmware/update","CVE-2026-8065"],["/firmware/upload","CVE-2026-8065"],["/fixtures/files/assignments/sample-timed-assessment-good","CVE-2026-25057"],["/flash/nsconfig","CVE-2026-88771"],["/flow.fireflow.htb/api/v1/build_public_tmp/7d84d636-af65-42e4-ac38-26e867052c25/flow","CVE-2026-33017"],["/flowforms/v1/forms","CVE-2026-11991,CVE-2026-12400"],["/flows/configs","CVE-2026-49869"],["/fluent/plugin/output.rb","CVE-2026-44024"],["/fofa.info/api/v1/search/all","CVE-2025-30208,CVE-2026-8181"],["/folder/export","CVE-2026-34838"],["/fonts/%s.%s","CVE-2026-48908"],["/fonts/%s.php","CVE-2026-48908"],["/form/smacfilter_conf","CVE-2026-58457"],["/forminator.php","CVE-2026-92229"],["/forms/class-wpresetpassword.php","CVE-2026-11387"],["/forms/pdfengines/metadata/read","CVE-2026-40281"],["/forms/pdfengines/metadata/write","CVE-2026-40281,CVE-2026-42589"],["/fortisandbox/job-detail/tracer-behavior","CVE-2026-39808"],["/free/use-after-free","CVE-2025-30400"],["/freeopcua/server","CVE-2026-21018"],["/front/central.php","CVE-2026-23489"],["/front/computer.form.php","CVE-2025-24801"],["/front/config.form.php","CVE-2025-24801"],["/front/document.form.php","CVE-2025-24801"],["/front/documenttype.form.php","CVE-2025-24801"],["/front/form/form.form.php","CVE-2026-26026"],["/front/login.php","CVE-2025-24801,CVE-2026-26026"],["/front/preference.php","CVE-2025-24801"],["/front/report.dynamic.php","CVE-2025-24801"],["/front/ticket.form.php","CVE-2025-24801"],["/gajim/avatars","CVE-2025-49091"],["/gantt/table/kanban","CVE-2026-68582"],["/geoserver/web/wicket/bookmarkable/org.geoserver.web.aboutgeoserverpage","CVE-2024-36401"],["/geoserver/wfs","CVE-2026-76904"],["/get/config/callbacks","CVE-2026-49468"],["/ghost/api/admin/authentication/setup","CVE-2026-29053"],["/ghost/api/admin/pages","CVE-2026-29053"],["/ghost/api/admin/session","CVE-2026-29053"],["/ghost/api/admin/themes/upload","CVE-2026-29053"],["/git/...","CVE-2026-89012"],["/give-tributes/give-tributes.php","CVE-2026-19658"],["/gkkbnjhbrlm6kdgcm/moknwjebbnlstkk7fn7dj0z6foliemnkvy20ekbumegiqh6oazp5fw5ofqmmlepfvlodthkfmuwhk6s5rddv3fwdmg7vzl4rai7h2jpcablgqd5h0","CVE-2026-45833"],["/global-protect/getconfig.esp","CVE-2026-0227"],["/global-protect/getip.esp","CVE-2026-0227"],["/global-protect/login.esp","CVE-2026-0227,CVE-2026-0257"],["/global-protect/portal","CVE-2026-0227"],["/global-protect/prelogin.esp","CVE-2026-0227,CVE-2026-0265"],["/gmfeed/feed.php","CVE-2026-85520"],["/goform/smacfilter_conf","CVE-2026-58457"],["/gradio_api/call","CVE-2026-69098"],["/graph_image.php","CVE-2026-39949"],["/graph_templates.php","CVE-2026-39949"],["/graphs_new.php","CVE-2026-39949"],["/h/printcalendar","CVE-2025-68645"],["/h3/text","CVE-2025-29927"],["/handler.ashx","CVE-2026-56158"],["/he/cve-lab-seed","CVE-2026-19632"],["/header.jsp","CVE-2026-86350"],["/headless/login","CVE-2026-107268"],["/heads/main","CVE-2026-42826"],["/heads/master","CVE-2025-8110"],["/heads/output-leak","CVE-2026-60004"],["/heads/rce-proof","CVE-2026-60004"],["/health/readiness","CVE-2026-42208,CVE-2026-42271"],["/help/about.cgi","CVE-2026-20079"],["/help/about.cgi.","CVE-2026-20079"],["/helpdesk/webobjects/helpdesk.woa/ra/oriontickets","CVE-2024-28987"],["/heyitsas.im/posts/ovswrap","CVE-2026-64531"],["/hooks/post-index-change","CVE-2026-600004,CVE-2026-60004"],["/hooks/pre-receive","CVE-2024-44625"],["/host_alias/d","CVE-2025-32463"],["/host.php","CVE-2026-39949"],["/host/api/index.php/users","CVE-2026-89012"],["/host/blog","CVE-2026-85097"],["/host/geoserver/wfs","CVE-2026-76904"],["/host/module.php/...","CVE-2024-52806"],["/host/openam","CVE-2026-33439"],["/host/port.","CVE-2026-65694"],["/host/search","CVE-2025-55182"],["/host/share","CVE-2026-39363"],["/html/body/header/div","CVE-2025-29306"],["/html/login.php","CVE-2026-23723"],["/html5/html5lib/v2.103/mwembedloader.php","CVE-2026-19912"],["/html5/html5lib/v2.45/mwembedloader.php","CVE-2026-19912"],["/hxbdoor.one/raw/o7dxydlc","CVE-2026-57811"],["/ibews/ibe","CVE-2026-104286"],["/id/slug","CVE-2026-78006"],["/idp.aerobook.internal/saml/metadata","CVE-2026-9090"],["/idp.ctf.lab/saml/sso","CVE-2026-8452"],["/idp.test.local/saml","CVE-2026-19490"],["/iface/login.php","CVE-2025-47227"],["/ifconfig/netstat/ip","CVE-2025-3248"],["/ilias/lti/ltiauth.php","CVE-2026-80428"],["/ilias/ltiauth.php","CVE-2026-80428"],["/ilias/ltiauth/ltiauth.php","CVE-2026-80428"],["/ilias/shib_logout.php","CVE-2026-80428"],["/images/.cve65891_","CVE-2026-65891"],["/images/baforms/uploads","CVE-2026-56291"],["/images/baforms/uploads/form-%d/%s","CVE-2026-56291"],["/images/baforms/uploads/form-0","CVE-2026-56291"],["/images/com_booklibrary","CVE-2026-101110"],["/images/com_osgallery","CVE-2026-88854"],["/images/com_realestatemanager","CVE-2026-100752"],["/images/com_vehiclemanager","CVE-2026-101108"],["/images/icagenda","CVE-2026-48939"],["/images/icagenda/frontend","CVE-2026-48939"],["/images/icagenda/frontend/attachments","CVE-2026-48939"],["/images/rsfiles","CVE-2026-57827"],["/import_export/job","CVE-2026-17566"],["/inc/ajax/document.ajax.php","CVE-2026-29041"],["/includes/files/certs_c6","CVE-2026-3891"],["/includes/header.php","CVE-2026-58455"],["/includes/jtl_object.php","CVE-2026-54390"],["/index.php/ajax","CVE-2025-24799"],["/index.php/apps/user_oidc/id4me","CVE-2026-45156"],["/index.php/apps/user_oidc/id4me/code","CVE-2026-45156"],["/index.php/contact","CVE-2026-82901"],["/index.php/wp-json/sureforms/v1/submit-form","CVE-2026-19500"],["/info/alternates","CVE-2026-60004"],["/ingress-nginx-controller.ingress-nginx.svc/fake/addr","CVE-2025-1974"],["/insert/update","CVE-2026-69084"],["/install/api/admin-config-setup","CVE-2026-41452"],["/interface/login/login.php","CVE-2026-24849"],["/interface/main/main_screen.php","CVE-2026-24849"],["/interface/modules/custom_modules/oe-module-faxsms/index.php","CVE-2026-24849"],["/invoke/wm.server.admin","CVE-2026-12118"],["/invoker/ejbinvokerservlet","CVE-2026-20131"],["/invoker/jmxinvokerservlet","CVE-2026-20131"],["/io/mobile_application/set_property.php","CVE-2026-14483"],["/ipp/print","CVE-2026-34990,CVE-2026-39875"],["/irj/servlet_jsp/irj/root","CVE-2025-31324"],["/issuer/audience","CVE-2026-59243"],["/ivole.php","CVE-2026-89055"],["/jbx/box","CVE-2026-23744"],["/jcuvaaaph0qaapmphvry/yw9lwaadx9eaadzdx76vuij5b8aaaaa6n7","CVE-2026-24018"],["/jdk/bin/java","CVE-2026-47858"],["/joomla.example/article-with-up-shortcode","CVE-2026-97163"],["/joomla.example/index.php","CVE-2026-97160"],["/joomla.example/media/com_acym/upload/shell.php","CVE-2026-94132"],["/jpeg/png","CVE-2026-63223"],["/js/common.js.","CVE-2026-87915"],["/jsm/confluence/...","CVE-2026-21589"],["/json-api/account_list","CVE-2026-41940"],["/json-api/cpanel","CVE-2026-41940,CVE-2026-65643,CVE-2026-67401"],["/json-api/domain","CVE-2026-65643"],["/json-api/domain_info","CVE-2026-41940"],["/json-api/get_hostname","CVE-2026-41940"],["/json-api/listaccts","CVE-2026-41940"],["/json-api/loadavg","CVE-2026-41940"],["/json-api/server_info","CVE-2026-41940"],["/json-api/version","CVE-2026-41940,CVE-2026-58048"],["/json-api/whoami","CVE-2026-65643"],["/jsp/num/numguess.jsp","CVE-2026-50229"],["/jts/authenticated/j_security_check","CVE-2026-20127"],["/kernel.dmesg_restrict/d","CVE-2026-46331"],["/kernel.randomize_va_space/d","CVE-2026-46331"],["/kernel.unprivileged_userns_clone/d","CVE-2026-46331"],["/kernel/net/openvswitch/openvswitch.ko","CVE-2026-64531"],["/kernel/net/xfrm","CVE-2026-46300"],["/key/generate","CVE-2026-49468"],["/keycloak/keycloak","CVE-2026-18963"],["/keys/idp-cert.pem","CVE-2025-29775"],["/keys/idp-key.pem","CVE-2025-29775"],["/kirkicomponentlibrary/v1/kirki-forgot-password","CVE-2026-8206"],["/ksbhrb/jt9cfs","CVE-2025-34028"],["/ksrc/opluskernelenvconfig.mk","CVE-2025-21479"],["/ksrc/out","CVE-2025-21479"],["/ksrc/out/.config","CVE-2025-21479"],["/lab/chrome-profile/default/preferences","CVE-2026-54433"],["/lab/sink_between","CVE-2026-111444"],["/lab/sink_escape","CVE-2026-111444"],["/lab/sink_func","CVE-2026-111444"],["/lab/sink_inlist","CVE-2026-111444"],["/lab/sink_paramfalse","CVE-2026-111444"],["/label-studio/data","CVE-2025-25296"],["/labelcolumns/datapoints/dataid","CVE-2026-19626"],["/lang/class","CVE-2025-24813"],["/lang/exception","CVE-2025-24813"],["/lang/object","CVE-2025-24813"],["/lang/reflect/constructor","CVE-2025-24813"],["/lang/reflect/method","CVE-2025-24813"],["/language/en-gb/en-gb.xml","CVE-2026-48907"],["/laravel-filemanager/delete","CVE-2024-21546"],["/laravel-filemanager/jsonitems","CVE-2024-21546"],["/laravel-filemanager/rename","CVE-2024-21546"],["/laravel-filemanager/upload","CVE-2024-21546"],["/latest/meta-data","CVE-2025-4123,CVE-2026-67620"],["/latest/meta-data/iam/security-credentials","CVE-2026-67620"],["/latest/meta-data/ram/security-credentials","CVE-2026-67620"],["/layout/%s","CVE-2026-49049"],["/layouts/%s","CVE-2026-49049"],["/leak/...","CVE-2026-42533"],["/leak/hello","CVE-2026-42533"],["/libnss_/bridge90.so.2","CVE-2025-32463"],["/libraries/cms/version/version.php","CVE-2026-48907"],["/library/android/sdk/ndk","CVE-2025-21479"],["/library/application","CVE-2026-7574"],["/library/launchagents/com.adobe.update.plist","CVE-2026-3462"],["/linux/http/x64/meterpreter/reverse_tcp","CVE-2024-7954"],["/livewire/components","CVE-2025-54068"],["/livewire/message","CVE-2025-54068"],["/livewire/update","CVE-2026-48500"],["/local/config","CVE-2025-71243"],["/local/lib/php","CVE-2026-12227"],["/local/lib/php/pearcmd","CVE-2026-87902"],["/locales/locale.json","CVE-2025-49132"],["/localhost/api/graphql","CVE-2026-19478"],["/localhost/api/v4/version","CVE-2026-85706"],["/localhost/chamilo","CVE-2026-29041"],["/localhost/graphql","CVE-2026-22014"],["/localhost/locales/locale.json","CVE-2025-49132"],["/localhost/roundcube","CVE-2025-49113"],["/localhost/version","CVE-2026-53576"],["/localhost/vulnerable.php","CVE-2026-21015"],["/log/cpm.elg","CVE-2026-93616"],["/login_handler.cgi","CVE-2026-90847"],["/login-actions/reset-credentials","CVE-2026-18963"],["/login/azure","CVE-2026-59243"],["/login/lost-password","CVE-2026-8206"],["/login/oidc/callback","CVE-2026-48558"],["/logon/logonpoint/authentication/getusername","CVE-2025-5777"],["/lower/digit/symbol","CVE-2026-19632"],["/lpinfo/cupsctl","CVE-2026-34990"],["/lti/ltiauth.php","CVE-2026-80428"],["/ltiauth.php","CVE-2026-80428"],["/lts-6.6.75/arch/x86/boot/bzimage","CVE-2025-21756"],["/mailman/private/mailman","CVE-2025-43919"],["/main/inc/ajax/document.ajax.php","CVE-2026-29041"],["/main/inc/ajax/install.ajax.php","CVE-2026-33715"],["/main/login_form.php","CVE-2026-22241"],["/main/portfolio.php","CVE-2026-22241"],["/mainui/sogorootpage.m","CVE-2026-93453"],["/manage/applications","CVE-2026-13249"],["/manage/config","CVE-2026-13249"],["/manage/display","CVE-2026-13249"],["/manage/fonts","CVE-2026-13249"],["/manage/forms","CVE-2026-13249"],["/manage/images","CVE-2026-13249"],["/manage/profiles","CVE-2026-13249"],["/manage/ssh","CVE-2026-24126"],["/manage/webforms","CVE-2026-13249"],["/manager/originate","CVE-2026-89026"],["/manifest/data","CVE-2025-24104"],["/manual/extra","CVE-2026-15748"],["/markers/names","CVE-2026-43499"],["/masscan/nmap","CVE-2026-50751"],["/mb091bs3xdk7cjmzoddkahicgctgqdwt7em65vwm67ir5oyznc7qurm0mdfs/e4pwcdsro38hvrietkkj5ucqd2om9kshswrkakttcedsetuijdotpd9","CVE-2026-45833"],["/media/com_acym/upload","CVE-2026-94132"],["/media/com_booklibrary","CVE-2026-101110"],["/media/com_icagenda","CVE-2026-48939"],["/media/com_jem/css","CVE-2026-77991"],["/media/com_os_cck","CVE-2026-102428"],["/media/com_osgallery","CVE-2026-88854"],["/media/com_realestatemanager","CVE-2026-100752"],["/media/com_simplemembership","CVE-2026-102782"],["/media/com_sppagebuilder/assets/iconfont","CVE-2026-48908"],["/media/com_sppagebuilder/assets/iconfont/%s/%s","CVE-2026-48908"],["/media/com_vehiclemanager","CVE-2026-101108"],["/media/custom_options/quote","CVE-2025-20720"],["/media/jui","CVE-2026-56290"],["/members/password-reset","CVE-2026-8206"],["/message/tnefattachmentfromtempfile","CVE-2026-25512"],["/metabase/auth_identity/core.clj","CVE-2026-72898"],["/metabase/auth_identity/provider.clj","CVE-2026-72898"],["/metabase/session/api.clj","CVE-2026-72898"],["/metadata.php","CVE-2026-15981"],["/meterpreter/reverse_tcp","CVE-2024-7954,CVE-2026-21514"],["/mgmt/shared/authn/login","CVE-2026-94127"],["/mgmt/tm/apm/oauth","CVE-2026-94127"],["/mgmt/tm/apm/profile/access","CVE-2026-94127"],["/mgmt/tm/ltm/virtual","CVE-2026-94127"],["/mgmt/tm/sys/version","CVE-2026-94127"],["/mi/custom","CVE-2026-1281"],["/mi/poc","CVE-2026-1281"],["/mics/api/v2/sentry/mics-config/handlemessage","CVE-2026-10520"],["/mics/services/micslogservice","CVE-2023-38035"],["/mifs/c/aftstore/fob","CVE-2026-1281"],["/mifs/c/appstore/fob","CVE-2026-1281"],["/mifs/c/appstore/fob/3/5/sha256","CVE-2026-1281"],["/mifs/rs/api/v2/featureusage","CVE-2025-4427"],["/migadmin/cgi-bin/x.cgi","CVE-2025-25257"],["/miniorange-otp-verification.php","CVE-2026-85984"],["/mint-mail/v1/mint-form-submit","CVE-2026-84753"],["/model/config.pbtxt","CVE-2026-24207"],["/model/info","CVE-2026-49468"],["/models/cart.php","CVE-2026-48909"],["/module/asset","CVE-2026-77578"],["/modules/admin/theme_options.php","CVE-2026-22241"],["/modules/aggiornamenti/upload_modules.php","CVE-2026-38751"],["/modules/appagebuilder/apajax.php","CVE-2024-6648"],["/modules/editors/settings/pagetemplatescontroller.php","CVE-2026-12227"],["/modules/exploits/multi/http/langflow_unauth_rce_cve_2025_3248.rb","CVE-2025-3248"],["/modules/gmfeed","CVE-2026-85520"],["/modules/gmfeed/combinations.xml","CVE-2026-85520"],["/modules/gmfeed/config.xml","CVE-2026-85520"],["/modules/gmfeed/feed.php","CVE-2026-85520"],["/modules/gmfeed/gmfeed.php","CVE-2026-85520"],["/modules/gmfeed/products.xml","CVE-2026-85520"],["/modules/importazione_fe/import.php","CVE-2025-69212"],["/modules/importazione_fe/upload.php","CVE-2025-69212"],["/modules/mod_splms/x.php","CVE-2026-48909"],["/modules/run/evil.php","CVE-2026-38751"],["/modules/shell/shell.php","CVE-2026-38751"],["/modules/thumb/thumb.php","CVE-2023-50917"],["/moje.cert.pl/komunikaty/2026/145/aktywnie-wykorzystywana-podatnosc-w-zimbra-collaboration-suite","CVE-2026-73570"],["/mrjj3ifn3z0nyejoy9gvncof7aonsz7n2y/tze9uefrmaip5ij7apibhlugzmi","CVE-2026-90817"],["/mt2f2d9nszatdwf2/il2bgxmcdgyxclxq2kpzoqdlyd","CVE-2026-45833"],["/multipartuploadapp_jsp/upload.jsp","CVE-2025-48976"],["/my-account/lost-password","CVE-2026-11387,CVE-2026-8206"],["/navpage.do","CVE-2026-6875"],["/netcat/ncat","CVE-2026-20079"],["/netscaler/ns_gui","CVE-2026-88771"],["/networking/v1/ingresses","CVE-2025-1974"],["/news/category.php","CVE-2025-3969"],["/news/edit-category.php","CVE-2025-3969"],["/news/index.php","CVE-2025-3969"],["/nf/auth/doauthentication.do","CVE-2026-19490,CVE-2026-8452,CVE-2026-88771"],["/nf/auth/startwebview.do","CVE-2025-5777"],["/no-such-bucket-64640/probe/v1.metadata.json","CVE-2026-64640"],["/node_modules/cross-spawn/index","CVE-2026-27971"],["/node_modules/execa/index","CVE-2026-27971"],["/node_modules/next/dist/bin/next","CVE-2026-96889"],["/node_modules/node-cmd/cmd","CVE-2026-27971"],["/node_modules/sharp","CVE-2026-96889"],["/node_modules/sharp/package.json","CVE-2026-96889"],["/node_modules/vite/package.json","CVE-2025-30208"],["/nonexistent/anything","CVE-2025-27410"],["/nova/bin/login","CVE-2026-67279"],["/nscsp_violation/report_uri","CVE-2026-19490,CVE-2026-8452"],["/o4obbl3myghjpkdwy/61klgciyihh0ixz/8yb/7zido2unuetrbiwmmx/hgj4inpqffien5nzujixng7lanz95exparmaavalnfnd6rimxyt1a3rphgt2bc7o1ykphkxveesu6gmw19citipt/kcqlayvr0frhm1srbpr4nvi","CVE-2026-45833"],["/oa_html/ibytransmit","CVE-2026-46817"],["/oa_html/javascriptservlet","CVE-2026-35273"],["/oa_html/jsp/iby","CVE-2026-46817"],["/oa_html/runforms.jsp","CVE-2026-35273"],["/oauth-authorized/azure","CVE-2026-59243"],["/oauth2/callback/oidc","CVE-2026-48558"],["/object/apply","CVE-2026-10036"],["/objects/info/alternates","CVE-2026-600004,CVE-2026-60004"],["/ocs.dacoruna.gal/ajax/teledeployoptions.php","CVE-2026-16475"],["/oh323hlwiz8k/q4mlirbzly/lwdo1xpqfnx8845shetdue","CVE-2026-90817"],["/oidc/callback","CVE-2026-48558"],["/onvif/device_service","CVE-2026-104945"],["/opc/v1/identity/cert.pem","CVE-2026-67620"],["/opc/v1/instance","CVE-2026-67620"],["/opc/v2/instance","CVE-2026-67620"],["/openid_connect/cpanelid","CVE-2026-41940"],["/oracle/payments","CVE-2026-46817"],["/org/freedesktop/flatpak/systemhelper","CVE-2026-92162"],["/org/freedesktop/login1","CVE-2025-6018,CVE-2025-6019"],["/org/freedesktop/packagekit","CVE-2026-41651"],["/org/freedesktop/udisks2/block_devices","CVE-2025-6019"],["/org/freedesktop/udisks2/block_devices/loop0","CVE-2025-6019"],["/others/%s","CVE-2018-20250"],["/out/bin","CVE-2026-33317"],["/owa/auth.owa","CVE-2026-45504"],["/owa/service.svc","CVE-2026-45504"],["/p/u/doauthentication.do","CVE-2025-5777"],["/pages-cache/seed","CVE-2026-75604"],["/papermerge/papermerge-core","CVE-2026-105314"],["/patched/requires_auth","CVE-2026-67276"],["/path/addr","CVE-2026-43499"],["/path/to/instatic","CVE-2026-103931"],["/path/to/iphone_logs.logarchive","CVE-2025-24252"],["/path/to/openssl-build","CVE-2025-69421"],["/path/to/payload","CVE-2026-20841"],["/path/to/pdfminer","CVE-2025-64512"],["/path/to/phpggc","CVE-2025-54236"],["/path/to/qemu-system-x86_64","CVE-2026-64561"],["/path/to/read","CVE-2025-4524"],["/path/to/rustdesk","CVE-2026-57850"],["/path/to/typemill","CVE-2026-44401"],["/path/to/wrapper","CVE-2026-31431"],["/path/to/ysoserial-all.jar","CVE-2026-20131"],["/pbxapi/index.php","CVE-2026-89026"],["/pbxapi/manager/originate","CVE-2026-89026"],["/pdfbox/pdfbox-app.jar","CVE-2026-23907"],["/people/list","CVE-2025-25062"],["/phone/text/checkbox/consent","CVE-2026-15748"],["/phone/text/checkbox/consent...","CVE-2026-15748"],["/php-cgi/php-cgi","CVE-2024-4577"],["/php.php","CVE-2026-64638"],["/php/dal.php","CVE-2025-41646"],["/php/login","CVE-2026-0300"],["/php/login.php","CVE-2026-0300"],["/php/ping.php","CVE-2026-6111"],["/php/uid.php","CVE-2026-0300"],["/phpggc/phpggc","CVE-2025-54236"],["/phpinfo.php","CVE-2024-40275,CVE-2026-64638,CVE-2026-87902"],["/phpstudy/www/shell.php","CVE-2026-21440"],["/phtml/php5/php7/shtml","CVE-2026-61424"],["/pii/extract","CVE-2026-47117"],["/platform-tools/adb","CVE-2026-43499"],["/platform-tools/fastboot","CVE-2026-43499"],["/platforms/android-36/android.jar","CVE-2026-21018"],["/platinum/idsrulelist.cgi","CVE-2026-20079"],["/pls/ib","CVE-2026-46817"],["/plugin/cstudio/editor/import-project/inc/big-upload.php","CVE-2026-45140"],["/plugins/content/up/plg_up.xml","CVE-2026-97160,CVE-2026-97161,CVE-2026-97163"],["/plugins/content/up/up.xml","CVE-2026-97160,CVE-2026-97161,CVE-2026-97163"],["/plugins/divi-form-builder","CVE-2026-5118"],["/plugins/editor_markitup/preview-ajax.php","CVE-2026-3395"],["/plugins/editors/jce/jce.php","CVE-2026-48907"],["/plugins/editors/jce/jce.xml","CVE-2026-48907"],["/plugins/elementor-pro/elementor-pro.php","CVE-2026-32475"],["/plugins/fields/front/container.form.php","CVE-2026-23489"],["/plugins/fields/front/container.php","CVE-2026-23489"],["/plugins/fields/front/field.form.php","CVE-2026-23489"],["/plugins/flynax-bridge/request.php","CVE-2025-3604"],["/plugins/forminator","CVE-2026-92229"],["/plugins/importfe_zip/actions.php","CVE-2025-69212"],["/plugins/payment-gateway-pix-for-woocommerce/includes/files/certs_c6","CVE-2026-3891"],["/plugins/planyo-online-reservation-system/ulap.php","CVE-2026-3576"],["/plugins/woocommerce","CVE-2026-14962"],["/pnr588ebzq9fhc/wnpdalbh9x/fd2g1oxvytpdccfsl","CVE-2026-90817"],["/port/credentials/firewall.","CVE-2026-6471"],["/port/url","CVE-2025-24016"],["/portal/wsproxy","CVE-2026-15409"],["/private/etc/pam.d","CVE-2026-43783"],["/private/etc/passwd","CVE-2025-24104"],["/probe/00042-does-not-exist.metadata.json","CVE-2026-64640"],["/prod/lib/php/devel/iface/login.php","CVE-2025-47227"],["/prod/lib/php/devel/lib/php/secureimage.php","CVE-2025-47227"],["/prod/third/jquery_plugin/thickbox","CVE-2025-47227"],["/product/card.php","CVE-2026-78804"],["/product/stock/product.php","CVE-2026-78804"],["/products/stats","CVE-2026-26198"],["/programdata/crossdevice","CVE-2025-24076"],["/prompts/test","CVE-2026-42203"],["/protocol/openid-connect/auth","CVE-2026-18963"],["/protocol/openid-connect/token","CVE-2026-18963"],["/protocol/saml/descriptor","CVE-2026-15013"],["/providers/htmleditorproviders/dnnconnect.cke/browser/fileuploader.ashx","CVE-2025-52488"],["/proxy/admin/api/jsonrpc","CVE-2025-34069"],["/proxy/users/api/v2/ucs/update/latest_package","CVE-2026-34908"],["/psemhub/api/v1/version","CVE-2026-35273"],["/psemhub/hub","CVE-2026-35273"],["/psemhub/hub/deploy","CVE-2026-35273"],["/psemhub/hub/health","CVE-2026-35273"],["/psemhub/hub/status","CVE-2026-35273"],["/psemhub/hub/upload","CVE-2026-35273"],["/psigw/httplisteningconnector","CVE-2026-35273"],["/pub/media","CVE-2025-20720"],["/pub/media/custom_options/quote","CVE-2025-20720"],["/public/..%2f%5coast.pro%2f%3f%2f..%2f..","CVE-2025-4123"],["/public/%3cscript%3ealert","CVE-2025-4123"],["/public/storage/tinymce","CVE-2026-38526"],["/qemu/build/qemu-system-aarch64","CVE-2026-33317"],["/rails/active_storage/blobs","CVE-2026-66066"],["/rails/active_storage/blobs/redirect","CVE-2026-66066"],["/rails/active_storage/direct_uploads","CVE-2026-66066"],["/rails/active_storage/disk","CVE-2026-66066"],["/rails/active_storage/representations","CVE-2026-66066"],["/rails/active_storage/representations/redirect","CVE-2026-66066"],["/rails/info/properties","CVE-2026-66066"],["/re/gsrcncmnvtxiwl/km4qlxwsvlggbwiwbemjt","CVE-2026-90817"],["/read/recv/close","CVE-2026-31431"],["/realms/...","CVE-2026-18963"],["/realms/master","CVE-2026-18963"],["/realms/master/.well-known/openid-configuration","CVE-2026-4282"],["/realms/master/protocol/openid-connect/certs","CVE-2026-4282"],["/realms/master/protocol/openid-connect/token","CVE-2026-18963"],["/registry/join","CVE-2026-82329"],["/reminder/export","CVE-2026-34838"],["/remote/hostcheck_validate","CVE-2025-32756"],["/remote/info","CVE-2025-32756"],["/remotes/origin","CVE-2025-8110"],["/remove/import","CVE-2026-49049"],["/render/ad_rce","CVE-2025-48827,CVE-2025-48828"],["/replace/me/uploads","CVE-2025-64512"],["/reports/data/opt/data/containers/config/data-collection-agent/.dca","CVE-2026-20127"],["/reports/viewreport.aspx","CVE-2026-26335"],["/repository/commits","CVE-2026-85706"],["/resolute/vmlinux","CVE-2026-43501"],["/resources/jira.webresources","CVE-2026-21589"],["/rest/all/v1","CVE-2026-53587"],["/rest/api/1.0/application-properties","CVE-2026-21589"],["/rest/api/2/serverinfo","CVE-2026-21589"],["/rest/api/serverinformation","CVE-2026-21589"],["/rest/default/v1/guest-carts","CVE-2025-20720,CVE-2025-43990,CVE-2026-48356"],["/rest/firmware/update","CVE-2026-8065"],["/rest/owner/setup","CVE-2026-27495,CVE-2026-44789"],["/rest/v1/system/users/loginpoc","CVE-2026-23813"],["/rest/workflows","CVE-2026-21858,CVE-2026-27495,CVE-2026-44789"],["/restapi/objects/obj-import-ts","CVE-2026-100903"],["/robot/v1/metadata/x509/securetoken","CVE-2026-13447"],["/roller-services/xmlrpc","CVE-2026-82384"],["/roller-ui/login.rol","CVE-2026-82384"],["/roller/roller-services/xmlrpc","CVE-2026-82384"],["/rps/api/json/updatereceivers.do","CVE-2026-105134"],["/rw/disk/rop-sentinel","CVE-2026-67276"],["/sales/metadata/00007-...json","CVE-2026-64640"],["/sales/metadata/00007-tenant-b-sales.metadata.json","CVE-2026-64640"],["/sales/metadata/00042-does-not-exist.metadata.json","CVE-2026-64640"],["/saml/login","CVE-2026-8451,CVE-2026-8452"],["/saml/sso","CVE-2026-60206"],["/saml2/acs","CVE-2026-60206"],["/saml2/idp","CVE-2026-60206"],["/saml2/sp/acs","CVE-2026-60206"],["/saml2/sp/acs/post","CVE-2026-60206"],["/saml2/sso","CVE-2026-60206"],["/sample_starter_group/helpers/template.tex","CVE-2026-25057"],["/scp/login.php","CVE-2026-14871"],["/scriptcase/prod/third/jquery_plugin/thickbox","CVE-2025-47227"],["/scripts/restartsrv","CVE-2026-65643"],["/scripts/upcp","CVE-2026-65643"],["/scripts2/listaccts","CVE-2026-41940"],["/sd/android16/k6.12","CVE-2026-43499"],["/sdcard/poc_ui.xml","CVE-2026-0047"],["/sdk/vimservice.wsdl","CVE-2026-1961"],["/secrets/tenant-b-db.metadata.json","CVE-2026-64640"],["/security-research/wayang-poc-pack","CVE-2026-18143"],["/security/user/authenticate/run_as","CVE-2025-24016"],["/self/cmdline","CVE-2025-30208"],["/self/cwd","CVE-2025-30208"],["/self/environ","CVE-2025-30208"],["/serversyncwebservice/serversync.asmx","CVE-2025-59287,CVE-2026-24061,CVE-2026-41940"],["/service.svc","CVE-2026-56158"],["/service/extension/backup","CVE-2026-73570"],["/service/extension/backup/snmptrap","CVE-2026-73570"],["/servlet/auth/oidc/callback","CVE-2026-48558"],["/sg3cwmfcdowlepoeyjvd4xcnm7/id1i","CVE-2026-90817"],["/share/pear/pearcmd","CVE-2026-87902"],["/share/php","CVE-2026-12227"],["/share/php/pearcmd","CVE-2026-87902"],["/shells/shell.jsp","CVE-2025-31324"],["/shib_logout.php","CVE-2026-80428"],["/shibboleth.sso/shib_logout.php","CVE-2026-80428"],["/shibboleth/ltiauth.php","CVE-2026-80428"],["/shop/.","CVE-2026-14962"],["/sid/did","CVE-2025-2945"],["/silverpeas/credentialsservlet/forgotpassword","CVE-2025-46047"],["/simpleauthwebservice/simpleauth.asmx","CVE-2025-59287,CVE-2026-24061,CVE-2026-41940"],["/simplesaml/module.php/saml/sp/saml2-acs.php/default-sp","CVE-2024-52806"],["/simplesaml/saml2/idp/metadata.php","CVE-2026-15981"],["/site.tld/subdir","CVE-2026-102782"],["/site2/wp-content/uploads/sites/n/upf-docs","CVE-2026-97332"],["/sites/default/files","CVE-2026-108097"],["/sites/n/upf-docs","CVE-2026-97332"],["/size/count/offset/index-like","CVE-2026-43501"],["/skins/classic/includes/export_functions.php","CVE-2026-102607"],["/slow/park","CVE-2026-42945"],["/snap/bin/mongod","CVE-2026-8053"],["/sneakynachos/wasmblazefox","CVE-2024-29943"],["/socks4/http","CVE-2026-21589,CVE-2026-67279"],["/software/taag","CVE-2026-18143"],["/sogo/changepassword","CVE-2026-93453"],["/sogo/passwordrecoveryemail","CVE-2026-93453"],["/solarwinds_arm_remoting.remoting/send","CVE-2026-28326"],["/solr/admin/cores","CVE-2026-22444"],["/solr/gettingstarted/update","CVE-2026-44825"],["/spend/logs","CVE-2026-49468"],["/spip.php","CVE-2026-77806"],["/splice/recv","CVE-2026-31431"],["/sql/json","CVE-2026-67340"],["/sqleditor/initialize/sqleditor","CVE-2025-2945"],["/src/main/androidmanifest.xml","CVE-2025-0087"],["/src/main/assets","CVE-2025-0087"],["/src/main/java/com/android/systemupdate","CVE-2025-0087"],["/src/main/java/org/yamcs","CVE-2026-55511"],["/src/resources.rc","CVE-2026-66804"],["/ssh/db/host","CVE-2026-22804"],["/ssh/file_manager/ssh/connect","CVE-2026-22804"],["/ssh/file_manager/ssh/status","CVE-2026-22804"],["/ssl-vpn/getconfig.esp","CVE-2025-0133"],["/ssl-vpn/login.esp","CVE-2026-0257"],["/sso.management.htb/openam","CVE-2026-33439"],["/sso/saml2","CVE-2026-60206"],["/ssologin.do","CVE-2026-6875"],["/status/code","CVE-2026-26988"],["/status/recon","CVE-2026-85102"],["/stdout/stderr","CVE-2026-0766"],["/steal.php","CVE-2025-26529"],["/stock/product.php","CVE-2026-78804"],["/storage/.","CVE-2026-23697"],["/storage/app/public","CVE-2026-27636"],["/storage/attachment","CVE-2026-28289"],["/storage/attachments","CVE-2026-27636"],["/storage/tinymce","CVE-2026-38526"],["/streamsql/streamsql.jj","CVE-2026-55511"],["/struts2-rest-showcase/orders/3/edit","CVE-2026-104711"],["/struts2-rest-showcase/products/create","CVE-2026-104711"],["/struts2-showcase/chain.action","CVE-2026-104711"],["/struts2-showcase/index.action","CVE-2026-104711"],["/struts2-showcase/register.action","CVE-2026-104711"],["/subgroup/project","CVE-2026-19478"],["/sun/org/apache/xalan/internal/xsltc/dom","CVE-2025-24813"],["/sun/org/apache/xalan/internal/xsltc/runtime/abstracttranslet","CVE-2025-24813"],["/sun/org/apache/xalan/internal/xsltc/transletexception","CVE-2025-24813"],["/sun/org/apache/xml/internal/dtm/dtmaxisiterator","CVE-2025-24813"],["/sun/org/apache/xml/internal/serializer/serializationhandler","CVE-2025-24813"],["/superforms/yyyy/mm/random_id","CVE-2026-14894"],["/survey/passthru","CVE-2026-90817"],["/surveys/index.php","CVE-2026-90817"],["/syncope/rest","CVE-2026-62183"],["/system/applications/calculator.app","CVE-2026-3462"],["/system/applications/calculator.app/contents/macos/calculator","CVE-2025-30374"],["/system/applications/utilities/terminal.app","CVE-2026-3462"],["/system/device/upload","CVE-2026-20245"],["/system/helixultimate/src/platform/media.php","CVE-2026-57830"],["/system/nrframework/fields","CVE-2026-21627"],["/system/panels/page/preview_as_user","CVE-2026-18110"],["/system/typemill/extensions/parsedownextension.php","CVE-2026-44401"],["/system/user/autocomplete","CVE-2026-18110"],["/system/v1/identity","CVE-2026-13753"],["/tap/swipe","CVE-2026-73296"],["/target_ip_here/wsproxy","CVE-2026-15409"],["/target_ip_or_domain/struts2-showcase/index.action","CVE-2025-30967"],["/target-ip/php/dal.php","CVE-2025-41646"],["/target-ip/user/reservation_page.php","CVE-2025-8018"],["/target/api_jsonrpc.php","CVE-2026-23921"],["/target/file.php","CVE-2026-36214"],["/target/graphql","CVE-2026-23745"],["/target/joomla","CVE-2026-49049"],["/target/librenms","CVE-2026-26988"],["/target/objects","CVE-2026-27180"],["/target/page","CVE-2026-85097"],["/target/poc.php","CVE-2026-27180"],["/target/postquerypublic","CVE-2026-2058"],["/target/spip.php","CVE-2025-71243"],["/target/vb","CVE-2025-48827"],["/target/wp","CVE-2025-5288"],["/target/wp-login.php","CVE-2026-64638"],["/target/wsproxy","CVE-2026-15409"],["/templates/%s/%s","CVE-2026-49049"],["/templates/%s/%s/%s","CVE-2026-49049"],["/templates/nova","CVE-2026-54390"],["/templates/shaper_helix3/templatedetails.xml","CVE-2026-49049"],["/templates/system/x.php","CVE-2026-48909"],["/tenant/upload","CVE-2026-20245"],["/terminal/ws","CVE-2026-39987"],["/text/plain","CVE-2024-6648,CVE-2026-15282,CVE-2026-90817"],["/tftpboot/customfw","CVE-2025-57819"],["/themes/madara/app/plugins","CVE-2025-4524"],["/tickets.php","CVE-2026-36214"],["/tinymce/upload","CVE-2026-38526"],["/tmui/login.jsp","CVE-2026-94127"],["/tool/gen","CVE-2026-38812"],["/tool/gen/createtable","CVE-2026-38812,CVE-2026-52614"],["/tool/gen/importtable","CVE-2026-52614"],["/tool/gen/list","CVE-2026-52614"],["/toolchains/llvm/prebuilt","CVE-2025-21479"],["/tools/phpggc/phpggc","CVE-2025-54236"],["/total/totalcount","CVE-2026-19626"],["/tree/commit","CVE-2026-38526"],["/trendmicro/endpointbasecamp/ui/login.aspx","CVE-2025-5777"],["/tribe/events/v1/events","CVE-2026-78006"],["/trigger/calibrate","CVE-2026-42945"],["/trigger/probe","CVE-2026-42945"],["/tspeed/naws","CVE-2026-32746"],["/type/catalog/pages","CVE-2025-64512"],["/type/font/subtype/cidfonttype2/basefont/test/cidsysteminfo","CVE-2025-64512"],["/type/page/mediabox","CVE-2025-64512"],["/type/pages/kids","CVE-2025-64512"],["/typemill/extensions/parsedownextension.php","CVE-2026-44401"],["/typename/field_name","CVE-2026-76904"],["/ucp.php","CVE-2026-48611"],["/ucp/ajax.php","CVE-2026-46376"],["/ucp/index.php","CVE-2026-46376"],["/uejydiqzavhh73rlrk3y2uzkkr5zg1b5yn3klkmorfu0afjmfkolawt/k","CVE-2026-90817"],["/ui/pwresetquestion","CVE-2026-33439"],["/ui/pwresetuservalidation","CVE-2026-33439"],["/ui/user/general","CVE-2026-20079"],["/ui/vropspluginui/rest/services/uploadova","CVE-2021-21972"],["/ui/wsproxy","CVE-2026-15409"],["/ultimate-addons-for-contact-form-7.php","CVE-2026-82901"],["/umbraco/backoffice/umbracoapi/authentication/postlogin","CVE-2025-24011"],["/umbraco/management/api/v1/security/back-office/login","CVE-2025-24011"],["/uname/hostname","CVE-2026-22738"],["/unfurl.php","CVE-2026-73320"],["/upload/avatar","CVE-2026-63223"],["/upload/chunk","CVE-2025-24971"],["/upload/image","CVE-2026-68771"],["/upload/init","CVE-2025-24971"],["/uploads/cmi-data/nxploited.php","CVE-2025-4190"],["/uploads/elementor/forms","CVE-2026-32475"],["/uploads/elementor/forms/.","CVE-2026-32475"],["/uploads/forminator","CVE-2026-15748"],["/uploads/godam/wpforms","CVE-2026-14282"],["/uploads/king-addons/forms","CVE-2025-6325"],["/uploads/sites/n/upf-docs","CVE-2026-97332"],["/uploads/smf-uploads","CVE-2026-1056"],["/uploads/tinymce","CVE-2026-38526"],["/uploads/uacf7-uploads","CVE-2026-82901"],["/uploads/upf-docs","CVE-2026-97332"],["/uploads/user_uploads","CVE-2026-12277"],["/uploads/wpl","CVE-2026-13714,CVE-2026-14483"],["/uploads/yyyy/mm","CVE-2026-75865,CVE-2026-94503"],["/uploads/yyyy/mm/.","CVE-2026-85097"],["/upnp/control/wanpppconn0","CVE-2025-45422"],["/user-setup/%20","CVE-2026-53595"],["/user/forgotpassword","CVE-2026-22794"],["/user/keys","CVE-2025-68937"],["/user/list","CVE-2026-49468"],["/user/new","CVE-2026-49468"],["/user/public_html/...","CVE-2026-48909"],["/user/repos","CVE-2025-68937"],["/user/resetpassword","CVE-2026-22794"],["/user/settings/applications","CVE-2025-8110,CVE-2026-52806"],["/user/sign_up","CVE-2026-27771,CVE-2026-52806,CVE-2026-60004"],["/useragent/remote_port","CVE-2026-104051"],["/users/admin/.env","CVE-2026-39363"],["/users/api/v2/ucs/update/latest_package","CVE-2026-34910"],["/users/bellini","CVE-2026-62183"],["/users/create","CVE-2026-22804"],["/users/self","CVE-2026-62183"],["/users/session-info","CVE-2025-32432"],["/users/sid/gecko-2766/obj-browser","CVE-2026-74939"],["/users/sid/gecko-2766/obj-browser/dist/nightly.app/contents/macos/firefox","CVE-2026-74939"],["/users/sid/gecko-2766/python/mozterm","CVE-2026-74939"],["/users/sid/gecko-2766/testing/marionette/client","CVE-2026-74939"],["/users/sid/gecko-2766/testing/mozbase","CVE-2026-74939"],["/users/sign_in","CVE-2026-10053,CVE-2026-19478,CVE-2026-85706"],["/util/object.js.","CVE-2026-15598"],["/util/xml.php","CVE-2025-69212,CVE-2026-69212"],["/v1.45/containers/json","CVE-2026-78122"],["/v1/admin/save","CVE-2026-27541"],["/v1/chat/completions","CVE-2026-22778,CVE-2026-42208"],["/v1/events","CVE-2026-62062"],["/v1/mint-form-submit","CVE-2026-10196"],["/v1/models","CVE-2026-49468"],["/v1/python/file/upload","CVE-2026-73034"],["/v1/send","CVE-2026-34975"],["/v1/tools/run","CVE-2025-51482"],["/v1/v2.","CVE-2026-43499"],["/v2/_catalog","CVE-2026-27771"],["/v2/categories","CVE-2026-63030"],["/v2/myapp/manifests/latest","CVE-2026-21005"],["/vbond/upload_chassis_numbers","CVE-2026-20245"],["/vcframework/shell.jsp","CVE-2025-31324"],["/vendor/erusev/parsedown/parsedown.php","CVE-2026-44401"],["/vendor/phpoffice/phpspreadsheet/samples/index.php","CVE-2026-45034"],["/verasmart/default.aspx","CVE-2026-26335"],["/verasmart/login.aspx","CVE-2026-26335"],["/verasmart/web.config","CVE-2026-26335"],["/victim-app/app","CVE-2026-47858"],["/victim-app/app/target/app-","CVE-2026-47858"],["/victim.netscaler.local/saml/login","CVE-2026-8451"],["/victim/zm","CVE-2026-102607"],["/viewimage.php","CVE-2026-89013"],["/views/mailer/password_reset/en.html.erb.custom","CVE-2026-102489"],["/views/metadata/00003-...json","CVE-2026-64640"],["/views/metadata/00003-tenant-b-view.metadata.json","CVE-2026-64640"],["/virtuser_query/virtuser_query.php","CVE-2026-48842"],["/visualcomposer/shell.jsp","CVE-2025-31324"],["/vite/package.json","CVE-2025-30208"],["/vpn/js/rdx","CVE-2026-19490"],["/vpn/theme/x.php","CVE-2026-8452"],["/vr39fe1dajcpzq95jrlyviweebg7cew06ctebapw6ux8vy3/lc8uahwnqwwvrh21ihrervo9w4bdp3dsxmc6bfmzzlpserfp9qjrim8bkjn6wwypm42gvlbmza1kdslxgd7muybbtotjjvvvcfp3zasjfgt1q8twuh4naz8ooit1a9unkht0c9ltaz2siml/ayxyg","CVE-2025-34085"],["/vred.mbbank.com.vn/p/analysis-of-exchange-server-pre-auth","CVE-2026-62911"],["/vsmart/upload_serial_numbers","CVE-2026-20245"],["/vtsjn5pi/ezgyu5ihpvebe","CVE-2026-77276"],["/vuln/detail/cve-2025-32433","CVE-2025-32433"],["/vuln/detail/cve-2025-69212","CVE-2025-69212"],["/vuln/detail/cve-2026-99999","CVE-2026-99999"],["/vulnerable-app.example/dashboard/admin","CVE-2025-29927"],["/vvfh0vjxwp2ytdcc4deiexbmrmrcxrrovwqdojy/j1ysdzzvlher9a4vtr9epvq3l9efiewy4ieopitoi0lkkjn0s","CVE-2026-77276"],["/waf/captcha","CVE-2026-32475"],["/wasm/cpdf","CVE-2026-41653"],["/wasm/gs","CVE-2026-41653"],["/wasm/pymupdf","CVE-2026-41653"],["/watched/file.txt.","CVE-2026-17106"],["/wc/store/v1/products","CVE-2026-103889"],["/web-inf/web.xml","CVE-2025-68645"],["/web/admin/manage_email_templates.php","CVE-2026-61343"],["/web/api/node-management/setup-initial-connection","CVE-2026-24423"],["/webapp/config/settings.cfg","CVE-2026-43637"],["/webapps/platform-services/axis2-web/aaa.jsp","CVE-2026-20230"],["/webapps/root","CVE-2026-63077"],["/webdialer/cisco_webdialer_service","CVE-2026-20230"],["/webdialer/services/adminservice/platformcom/api/v1/software/installstages","CVE-2026-20230"],["/webdialer/version.jws","CVE-2026-20230"],["/webdialer/webdialer","CVE-2026-20230"],["/webhook.site/xxxx","CVE-2026-33017"],["/webhooks/trigger","CVE-2026-31816"],["/webinterface/function","CVE-2025-2825,CVE-2025-31161"],["/weblogic/..","CVE-2026-21962"],["/webroot/web.config","CVE-2026-26335"],["/webservice.asmx","CVE-2026-56158"],["/webservice/rest/server.php","CVE-2025-32044"],["/wget/nc","CVE-2026-97229"],["/whoami/api/json","CVE-2026-53435"],["/widgets/form_builder/helpers/upload_email_file.php","CVE-2025-6325"],["/widgets/login_register_form/login_register_form_ajax.php","CVE-2025-6325"],["/wiki/special","CVE-2026-58025"],["/wizard/xhr/check-requirements","CVE-2026-92805"],["/wizard/xhr/intermediary/super-user","CVE-2026-92805"],["/wizard/xhr/load/configurations","CVE-2026-92805"],["/wizard/xhr/load/entities","CVE-2026-92805"],["/wizard/xhr/load/migrations","CVE-2026-92805"],["/wizard/xhr/load/super-user","CVE-2026-92805"],["/wizard/xhr/load/website-configure","CVE-2026-92805"],["/wizard/xhr/verify-database-credentials","CVE-2026-92805"],["/wizard/xhr/website-configure","CVE-2026-92805"],["/wmroot/invoke","CVE-2026-12118"],["/woocommerce-request-a-quote.php","CVE-2026-18143"],["/word/_rels","CVE-2026-21509"],["/word/document.xml","CVE-2026-21509"],["/word/embeddings","CVE-2026-21509"],["/word/media","CVE-2026-21509"],["/wordpress/wp-admin/admin.php","CVE-2025-32118"],["/wordpress/wp-login.php","CVE-2026-19949"],["/work/upload","CVE-2026-52680"],["/workplace/wsproxy","CVE-2026-15409"],["/workspace/knowns-project","CVE-2026-88899"],["/wp-admin/admin-post.php","CVE-2025-39538"],["/wp-admin/async-upload.php","CVE-2025-3102"],["/wp-admin/authorize-application.php","CVE-2026-64638"],["/wp-admin/index.php","CVE-2025-5701,CVE-2026-5415,CVE-2026-7465"],["/wp-admin/install","CVE-2026-87902"],["/wp-admin/install.php","CVE-2026-12277"],["/wp-admin/options-general.php","CVE-2025-2249,CVE-2026-19125"],["/wp-admin/plugin-editor.php","CVE-2026-60137"],["/wp-admin/themes.php","CVE-2025-28915,CVE-2026-19125"],["/wp-admin/tools.php","CVE-2025-4190"],["/wp-admin/update.php","CVE-2026-60137,CVE-2026-63030,CVE-2026-64638"],["/wp-admin/user-new.php","CVE-2025-22783,CVE-2026-3228,CVE-2026-8732"],["/wp-comments-post.php","CVE-2026-78006,CVE-2026-78159"],["/wp-config-sample.php","CVE-2026-64638"],["/wp-config.php","CVE-2024-40275,CVE-2026-64638,CVE-2026-8713"],["/wp-content/mu-plugins","CVE-2025-7384"],["/wp-content/mu-plugins/lab-gadget.php","CVE-2025-7384"],["/wp-content/plugins/activecamp-contact-form","CVE-2026-9691"],["/wp-content/plugins/all-in-one-wp-migration","CVE-2026-19949"],["/wp-content/plugins/all-in-one-wp-migration/plugin.php","CVE-2026-19949"],["/wp-content/plugins/breeze/breeze.php","CVE-2026-3844"],["/wp-content/plugins/bricksforge","CVE-2026-85097"],["/wp-content/plugins/bricksforge/bricksforge.php","CVE-2026-85097"],["/wp-content/plugins/burst-statistics","CVE-2026-8181"],["/wp-content/plugins/burst-statistics/burst-statistics.php","CVE-2026-8181"],["/wp-content/plugins/calendar-booking-latepoint","CVE-2026-49083"],["/wp-content/plugins/cf7-active-campaign","CVE-2026-9691"],["/wp-content/plugins/cf7-active-campaign/cf7-active-campaign.php","CVE-2026-9691"],["/wp-content/plugins/cf7-infusionsoft","CVE-2026-49104"],["/wp-content/plugins/cf7-infusionsoft/cf7-infusionsoft.php","CVE-2026-49104"],["/wp-content/plugins/cf7-insightly","CVE-2026-49085"],["/wp-content/plugins/cf7-insightly/cf7-insightly.php","CVE-2026-49085"],["/wp-content/plugins/cf7-zendesk","CVE-2026-49105"],["/wp-content/plugins/cf7-zendesk/cf7-zendesk.php","CVE-2026-49105"],["/wp-content/plugins/cmp-premium-themes/nxploitedshell/nxploitedshell.php","CVE-2025-32118"],["/wp-content/plugins/contact-form-activecamp","CVE-2026-9691"],["/wp-content/plugins/contact-form-by-supsystic","CVE-2026-4257"],["/wp-content/plugins/contact-form-infusionsoft","CVE-2026-49104"],["/wp-content/plugins/contact-form-insightly","CVE-2026-49085"],["/wp-content/plugins/contact-form-zendesk","CVE-2026-49105"],["/wp-content/plugins/cryptopayment-gateway/vendor/cryptd/ajax.php","CVE-2026-81648"],["/wp-content/plugins/devkit-pro/devkit.php","CVE-2026-14378,CVE-2026-19660"],["/wp-content/plugins/devkit/devkit.php","CVE-2026-14378,CVE-2026-19660"],["/wp-content/plugins/digits","CVE-2025-4094"],["/wp-content/plugins/divi-ajax-filter/divi-ajax-filter.php","CVE-2026-11613"],["/wp-content/plugins/drag-and-drop-file-upload-for-contact-form-7","CVE-2026-5364"],["/wp-content/plugins/events-manager","CVE-2026-17089"],["/wp-content/plugins/events-manager/events-manager.php","CVE-2026-18366"],["/wp-content/plugins/file-away","CVE-2025-2539"],["/wp-content/plugins/forminator","CVE-2026-15748,CVE-2026-15826"],["/wp-content/plugins/fusion-builder/fusion-builder.php","CVE-2026-8713"],["/wp-content/plugins/fusion-core/fusion-core.php","CVE-2026-8713"],["/wp-content/plugins/give/give.php","CVE-2026-82222"],["/wp-content/plugins/idraw/idraw_upload.php","CVE-2025-39436"],["/wp-content/plugins/infusionsoft-contact-form","CVE-2026-49104"],["/wp-content/plugins/insert-headers-and-footers","CVE-2026-8832"],["/wp-content/plugins/insightly-contact-form","CVE-2026-49085"],["/wp-content/plugins/instant-appointment/instant-appointment.php","CVE-2026-15282"],["/wp-content/plugins/integration-activecampaign","CVE-2026-9691"],["/wp-content/plugins/integration-infusionsoft","CVE-2026-49104"],["/wp-content/plugins/integration-zendesk","CVE-2026-49105"],["/wp-content/plugins/jet-search","CVE-2026-49079"],["/wp-content/plugins/jetpack-search","CVE-2026-49079"],["/wp-content/plugins/jetsearch","CVE-2026-49079"],["/wp-content/plugins/jetsearch/jetsearch.php","CVE-2026-49079"],["/wp-content/plugins/keap-contact-form","CVE-2026-49104"],["/wp-content/plugins/latepoint","CVE-2026-49083"],["/wp-content/plugins/latepoint-calendar","CVE-2026-49083"],["/wp-content/plugins/latepoint/latepoint.php","CVE-2026-49083"],["/wp-content/plugins/miniorange-saml-20-single-sign-on","CVE-2026-15013,CVE-2026-15981"],["/wp-content/plugins/modular-ds/api/modular-connector/login","CVE-2026-23550"],["/wp-content/plugins/nextscripts-social-networks-auto-poster","CVE-2026-3228"],["/wp-content/plugins/payload/shell.php","CVE-2026-64638"],["/wp-content/plugins/payment-gateway-pix-for-woocommerce","CVE-2026-3891"],["/wp-content/plugins/podlove-podcasting-plugin-for-wordpress/podlove.php","CVE-2026-13001"],["/wp-content/plugins/pods","CVE-2026-19598"],["/wp-content/plugins/pods/init.php","CVE-2026-19598"],["/wp-content/plugins/popup-maker","CVE-2026-87915"],["/wp-content/plugins/real-estate-listing-realtyna-wpl/assets/migrations/basic/1.0.0.sql","CVE-2026-14483"],["/wp-content/plugins/real-estate-listing-realtyna-wpl/wpl.php","CVE-2026-14483"],["/wp-content/plugins/search-jetsearch","CVE-2026-49079"],["/wp-content/plugins/simple-file-list/ee-file-engine.php","CVE-2025-34085"],["/wp-content/plugins/simple-file-list/ee-upload-engine.php","CVE-2025-34085"],["/wp-content/plugins/simpleform","CVE-2026-104748"],["/wp-content/plugins/smart-show-post-pro/src/includes/licenseloader.php","CVE-2026-49777"],["/wp-content/plugins/social-networks-auto-poster","CVE-2026-3228"],["/wp-content/plugins/social-networks-auto-poster-facebook-twitter-g","CVE-2026-3228"],["/wp-content/plugins/sparklethemes-shortcodes","CVE-2025-2539"],["/wp-content/plugins/super-forms/super-forms.php","CVE-2026-14894"],["/wp-content/plugins/testimonial-pro/src/includes/licenseloader.php","CVE-2026-49777"],["/wp-content/plugins/ultimate-addons-for-gutenberg/ultimate-addons-for-gutenberg.php","CVE-2026-7465"],["/wp-content/plugins/ultimate-member","CVE-2026-96451"],["/wp-content/plugins/visualcomposer","CVE-2026-12227"],["/wp-content/plugins/woo-product-slider-pro/includes/download.php","CVE-2026-49777"],["/wp-content/plugins/woo-product-slider-pro/src/includes/licenseloader.php","CVE-2026-49777"],["/wp-content/plugins/woocommerce-notification","CVE-2026-49777"],["/wp-content/plugins/woocommerce-notification/install-persistent.php","CVE-2026-49777"],["/wp-content/plugins/woocommerce-request-a-quote/uploads","CVE-2026-18143"],["/wp-content/plugins/woocommerce-request-a-quote/uploads/afrfq","CVE-2026-18143"],["/wp-content/plugins/woocommerce-request-a-quote/uploads/rfq","CVE-2026-18143"],["/wp-content/plugins/woocommerce-request-a-quote/uploads/temp","CVE-2026-18143"],["/wp-content/plugins/woocommerce-request-a-quote/uploads/tmp","CVE-2026-18143"],["/wp-content/plugins/woocommerce-subscription","CVE-2026-49777"],["/wp-content/plugins/woocommerce-subscription/class-wc-subscription-diagnostics.php","CVE-2026-49777"],["/wp-content/plugins/woocommerce-subscription/install-persistent.php","CVE-2026-49777"],["/wp-content/plugins/wp-google-map-gold/classes/wpgmp-temp-access.php","CVE-2026-8732"],["/wp-content/plugins/wp-google-map-gold/wp-google-map-gold.php","CVE-2026-8732"],["/wp-content/plugins/wp-google-map-plugin/wp-google-map-plugin.php","CVE-2026-39492"],["/wp-content/plugins/wp-insightly","CVE-2026-49085"],["/wp-content/plugins/wp-user-manager/wp-user-manager.php","CVE-2026-9290"],["/wp-content/plugins/wp-zendesk","CVE-2026-49105"],["/wp-content/plugins/wpvivid-backuprestore/wpvivid-backuprestore.php","CVE-2026-1357"],["/wp-content/plugins/zendesk-contact-form","CVE-2026-49105"],["/wp-content/plugins/zombify/zombify.php","CVE-2026-94503"],["/wp-content/poc19952/index.php","CVE-2026-19952"],["/wp-content/poc81648/index.php","CVE-2026-81648"],["/wp-content/themes","CVE-2026-87902"],["/wp-content/themes/gecko/framework/load.php","CVE-2025-69080"],["/wp-content/themes/gecko/includes/ajax.php","CVE-2025-69080"],["/wp-content/themes/gecko/page-builder/builder.php","CVE-2025-69080"],["/wp-content/themes/gecko/template-parts/content.php","CVE-2025-69080"],["/wp-content/themes/gecko/theme-options/options.php","CVE-2025-69080"],["/wp-content/uploads/%s","CVE-2026-78006,CVE-2026-85097"],["/wp-content/uploads/2025/03/shell.php","CVE-2025-28915"],["/wp-content/uploads/2025/4/19/nxploit.php","CVE-2025-39436"],["/wp-content/uploads/blocksy","CVE-2026-58480"],["/wp-content/uploads/bookingpress","CVE-2026-6960"],["/wp-content/uploads/de_fb_uploads","CVE-2026-5524"],["/wp-content/uploads/dpwap_logs/files/tmp/shell.php","CVE-2025-6586"],["/wp-content/uploads/elementor/forms","CVE-2026-32475"],["/wp-content/uploads/forminator","CVE-2026-15748"],["/wp-content/uploads/fusion-forms","CVE-2026-4782,CVE-2026-8713"],["/wp-content/uploads/gfmu-uploads-tmp","CVE-2026-87796"],["/wp-content/uploads/gh","CVE-2026-12227"],["/wp-content/uploads/ghsa7hp8-witness.php","CVE-2026-87902"],["/wp-content/uploads/gravity_forms","CVE-2025-13407"],["/wp-content/uploads/hashform/temp","CVE-2026-81780"],["/wp-content/uploads/itinerary-fonts/shell.php","CVE-2025-47549,CVE-2025-47550,CVE-2025-6220"],["/wp-content/uploads/nxploit.php","CVE-2025-26892"],["/wp-content/uploads/poc.php","CVE-2026-63030"],["/wp-content/uploads/product_input_fields","CVE-2026-19089"],["/wp-content/uploads/reviews","CVE-2026-58480"],["/wp-content/uploads/simple-file-list","CVE-2025-34085"],["/wp-content/uploads/soundslides/nxploit_shell/nxploit.php","CVE-2025-2249"],["/wp-content/uploads/superforms","CVE-2026-14894"],["/wp-content/uploads/uacf7-uploads","CVE-2026-82901"],["/wp-content/uploads/vanda_shell.php","CVE-2025-3102"],["/wp-content/uploads/wcdp-uploads/temp/alixploit/alixploit.php","CVE-2026-6440"],["/wp-content/uploads/wcdp-uploads/temp/darkarch/darkarch.php","CVE-2025-6440"],["/wp-content/uploads/wpforms/tmp","CVE-2026-10818"],["/wp-content/uploads/wpl","CVE-2026-57811"],["/wp-content/uploads/wpl/%d/%s","CVE-2026-14483"],["/wp-content/uploads/yyyy/mm","CVE-2026-85097"],["/wp-content/wp01-backup/wp-01-passwd.zip","CVE-2025-30567"],["/wp-content/wphb-logs","CVE-2026-83627"],["/wp-content/wphb-logs/page-caching-log.php","CVE-2026-83627"],["/wp-content/wpvividbackups/importandexport/hack.php","CVE-2025-5961"],["/wp-content/wpvividbackups/importandexport/shellnxploited.php","CVE-2025-5961"],["/wp-cron.php","CVE-2026-3844"],["/wp-includes/version","CVE-2026-87902"],["/wp-includes/version.php","CVE-2025-7384,CVE-2026-64638,CVE-2026-93485"],["/wp-json/...","CVE-2026-14840"],["/wp-json/admin/v1/query","CVE-2025-12674"],["/wp-json/api/flutter_user/firebase_sms_v2","CVE-2026-13447"],["/wp-json/batch/v1","CVE-2026-60137,CVE-2026-63030"],["/wp-json/bookingpress_pro/v1/bookings","CVE-2026-9830"],["/wp-json/bricks/v1/render_element","CVE-2024-25600"],["/wp-json/bricksforge/v1/form_file_upload","CVE-2026-85097"],["/wp-json/bricksforge/v1/form_submit","CVE-2026-85097"],["/wp-json/burst/v1/mainwp-auth","CVE-2026-8181"],["/wp-json/contact-form-7/v1/contact-forms","CVE-2026-49105,CVE-2026-9691"],["/wp-json/contact-form-7/v1/contact-forms/1/feedback","CVE-2026-49104,CVE-2026-49105,CVE-2026-9691"],["/wp-json/divi-form-builder/v1","CVE-2026-5118"],["/wp-json/elicus/v1/dipl-modules/svg-animator","CVE-2026-91136"],["/wp-json/eventin/v2/events","CVE-2026-15667"],["/wp-json/eventin/v2/speakers/import","CVE-2025-47539"],["/wp-json/events-manager/v1/tickets","CVE-2026-93661"],["/wp-json/everest-forms/v1/forms","CVE-2026-3300"],["/wp-json/form-notify/v1/callback","CVE-2026-5229"],["/wp-json/form-notify/v1/login","CVE-2026-5229"],["/wp-json/fox-lms/v1/payments/create-order","CVE-2025-14156"],["/wp-json/gravitysmtp/v1/tests/mock-data","CVE-2026-4020"],["/wp-json/kirkicomponentlibrary/v1/kirki-forgot-password","CVE-2026-8206"],["/wp-json/kivicare/v1","CVE-2026-13610,CVE-2026-2991"],["/wp-json/kivicare/v1/auth/patient/social-login","CVE-2026-2991"],["/wp-json/latepoint/v1/abilities/connect-customer-to-wp-user","CVE-2026-6741"],["/wp-json/latepoint/v1/customers","CVE-2026-6741"],["/wp-json/latepoint/v2/customers","CVE-2026-6741"],["/wp-json/lazy-blocks/v1/block-builder-preview","CVE-2026-1560"],["/wp-json/mint-mail/v1/mint-form-submit","CVE-2026-10196"],["/wp-json/mwai/v1/simplefileupload","CVE-2025-7847"],["/wp-json/simple-history/v1/events","CVE-2026-7459"],["/wp-json/simple-history/v1/events/1/react","CVE-2026-7459"],["/wp-json/slider-future/v1/upload-image","CVE-2026-1405"],["/wp-json/snow-monkey-form/v1/view","CVE-2026-1056"],["/wp-json/stocktend/v1/stocktend_object","CVE-2025-4631"],["/wp-json/storychief/webhook","CVE-2025-7441"],["/wp-json/sure-triggers/v1/automation/action","CVE-2025-3102"],["/wp-json/suretriggers/v1/automation/action","CVE-2025-3102"],["/wp-json/tec/v1","CVE-2026-49772"],["/wp-json/tec/v1/events","CVE-2026-49772"],["/wp-json/tec/v1/events.","CVE-2026-49772"],["/wp-json/wawp/v1/signup/check_availability","CVE-2026-14281"],["/wp-json/wawp/v1/signup/signup","CVE-2026-14281"],["/wp-json/wc-hippoo/v1/ext/wp/v2/users","CVE-2026-10580"],["/wp-json/wc/store/products","CVE-2026-18143"],["/wp-json/wc/v3/settings/apply","CVE-2026-49777"],["/wp-json/wp/v1/abilities/latepoint/connect-customer-to-wp-user","CVE-2026-6741"],["/wp-json/wp/v2","CVE-2026-64638"],["/wp-json/wp/v2/abilities/latepoint/connect-customer-to-wp-user","CVE-2026-6741"],["/wp-json/wp/v2/categories","CVE-2026-60137"],["/wp-json/wp/v2/comments","CVE-2026-27384"],["/wp-json/wp/v2/event","CVE-2026-18366"],["/wp-json/wp/v2/event-recurring","CVE-2026-18366"],["/wp-json/wp/v2/events","CVE-2026-18366"],["/wp-json/wp/v2/give_forms","CVE-2026-82222"],["/wp-json/wp/v2/location","CVE-2026-18366"],["/wp-json/wp/v2/locations","CVE-2026-18366"],["/wp-json/wp/v2/media","CVE-2026-15748"],["/wp-json/wp/v2/plugins","CVE-2026-64638"],["/wp-json/wp/v2/statuses/publish","CVE-2026-64638"],["/wp-json/wp/v2/tribe_events","CVE-2026-78006"],["/wp-json/wp/v2/users/1","CVE-2026-6741"],["/wp-json/wplp-react-gdpr/v1/store-auth","CVE-2026-75865"],["/wp-json/wplp-react-gdpr/v1/upload-logo","CVE-2026-75865"],["/wp-json/yop-poll/v1/votes","CVE-2026-14840"],["/wp-links-opml.php","CVE-2026-87902"],["/wp-load.php","CVE-2026-63030"],["/wp-recipe-maker.php","CVE-2026-89274"],["/wp-signup.php","CVE-2026-89079"],["/wp/v2/block-renderer/core/archives","CVE-2026-63030"],["/wp/v2/block-renderer/core/paragraph","CVE-2026-60137"],["/wp/v2/categories","CVE-2026-60137,CVE-2026-63030"],["/wp/v2/posts","CVE-2026-12793,CVE-2026-60137,CVE-2026-63030"],["/wp/v2/posts/999999","CVE-2026-60137,CVE-2026-63030"],["/wp/v2/product","CVE-2026-103889"],["/wp/v2/users/me/application-passwords","CVE-2026-64638"],["/wp/v2/widgets","CVE-2026-60137"],["/wp/wp-login.php","CVE-2026-19949"],["/wphb-cache/wphb-cache.php","CVE-2026-83627"],["/wphb-logs/page-caching-log.php","CVE-2026-83627"],["/wrapper/falsemodel","CVE-2026-63077"],["/writable/uploads","CVE-2026-63223"],["/ws/cli/open","CVE-2024-55591"],["/ws/firmware/update","CVE-2026-8065"],["/www.sudo.ws/dist/sudo-1.9.17p1.tar.gz","CVE-2025-32463"],["/x/x/x/vite-project","CVE-2025-31486"],["/x64/shell_reverse_tcp","CVE-2025-49132,CVE-2025-49144"],["/xampp/htdocs/wordpress/wp-config.php","CVE-2026-12277"],["/xampp/php/pear/pearcmd","CVE-2026-87902"],["/xfs.mount/bash","CVE-2025-6019"],["/xk/1hvgmw/ggnofwkkpfu2eugawvslk","CVE-2026-45833"],["/xmax/ymin/ymax","CVE-2026-86950"],["/xwiki/bin/...","CVE-2025-24893"],["/xwiki/bin/get/main/solrsearch","CVE-2025-24893"],["/xwiki/bin/login","CVE-2026-33137"],["/xwiki/bin/view/cve/rcegroovy","CVE-2026-33137"],["/xwiki/bin/view/cve/rcevelocity","CVE-2026-33137"],["/xwiki/bin/view/main","CVE-2026-33137"],["/xwiki/rest/livedata/sources/livetable/entries","CVE-2025-32429"],["/xwiki/rest/wikis","CVE-2026-33137"],["/y/aux","CVE-2026-27199"],["/yop-poll/v1/votes","CVE-2026-14840"],["/your-ip/steal.php","CVE-2025-26529"],["/your-oob.example/cb","CVE-2026-88533"],["/yyyy/mm","CVE-2026-0911,CVE-2026-94503"],["/yyyy/mm/...","CVE-2026-0911"],["/zb47/iidde8a4wv8k5d/gnqswmefaaaaagafhqnxfqqgmzt","CVE-2026-77276"],["/zftflhfojzktfbjpluy/gypzmzbvsfqw","CVE-2026-90817"],["/zip/ffmpeg","CVE-2026-76060"],["/zones/etc","CVE-2025-49113"],["/ztp/cgi-bin/handler","CVE-2022-30525"]]);
// END HARVESTED_PATHS

function harvestedObserveEnabled(env, hostname) {
  const flag = String(env.HARVESTED_OBSERVE ?? '').toLowerCase();
  if (flag === 'false') return false;
  if (flag === 'true') return true;
  const host = String(hostname || '').toLowerCase();
  return APPLIANCE_OWN_ZONES.some(z => host === z || host.endsWith('.' + z));
}

// SET AND FORGET (2.16.0): the bundled list above is the FALLBACK. Every 6 hours, one pull per
// data center (Cache API, key on an unrequestable .invalid host, like the IOC feed) replaces it
// with the live list from /feed/observation/paths, so a path harvested today is watched today
// without a redeploy. A pull is used only if it validates (>= 100 well-formed entries); anything
// else keeps the current list, so an empty or broken response can never silently blind this.
const HARVESTED_REFRESH_MS = 6 * 3600 * 1000;
const HARVESTED_RETRY_MS = 30 * 60 * 1000;
const HARVESTED_EDGE_CACHE_TTL = 6 * 3600; // seconds
const HARVESTED_MIN_ENTRIES = 100;
const HARVESTED_MAX_ENTRIES = 10000;
const HARVESTED_TRAP_MAX = 500;
// `trap` (2.36.0): path -> CVE, the TRAP subset of the live list (see HARVESTED-PATH TRAP below). The
// bundled fallback has none: trap filing needs a live list from a server that computed one.
let harvestedActive = { map: HARVESTED_PATHS, trap: new Map(), generatedAt: HARVESTED_PATHS_GENERATED_AT, source: 'bundled', lastPull: 0, lastFail: 0 };
let harvestedInFlight = null;

// Pure: a pulled body -> Map, or null if it must not replace the current list.
function parseHarvestedList(body) {
  let j; try { j = JSON.parse(body); } catch { return null; }
  if (!j || !Array.isArray(j.paths) || j.paths.length > HARVESTED_MAX_ENTRIES) return null;
  const m = new Map();
  for (const e of j.paths) {
    if (!Array.isArray(e) || e.length !== 2) continue;
    const [p, c] = e;
    if (typeof p !== 'string' || typeof c !== 'string') continue;
    if (!p.startsWith('/') || p.length > 200 || p !== p.toLowerCase() || /[\s?#]/.test(p)) continue;
    if (!/^CVE-\d{4}-\d{1,7}(,CVE-\d{4}-\d{1,7}){0,2}$/.test(c)) continue;
    m.set(p, c);
  }
  if (m.size < HARVESTED_MIN_ENTRIES) return null;
  return { map: m, trap: parseHarvestedTrap(j.trap, m), generatedAt: typeof j.generated_at === 'string' ? j.generated_at.slice(0, 40) : '' };
}

// Pure: the optional `trap` field (2.36.0) -> Map(path -> CVE). ADDITIVE: a server that sends none (before
// the trap existed) or a malformed one yields an EMPTY trap, never a rejected list, so the observe list keeps
// working either way. An entry counts only if its path is on the validated list AND its CVE is one of that
// path's CVEs, so the trap can never reach a path the observe list does not already hold. Oversized = none.
function parseHarvestedTrap(trap, map) {
  const t = new Map();
  if (!Array.isArray(trap) || trap.length > HARVESTED_TRAP_MAX) return t;
  for (const e of trap) {
    if (!Array.isArray(e) || e.length !== 2) continue;
    const [p, c] = e;
    if (typeof p !== 'string' || typeof c !== 'string' || !/^CVE-\d{4}-\d{1,7}$/.test(c)) continue;
    const cves = map.get(p);
    if (!cves || !cves.split(',').includes(c)) continue;
    t.set(p, c);
  }
  return t;
}

function refreshHarvested(env, now = Date.now()) {
  const a = harvestedActive;
  const wait = a.lastFail > a.lastPull ? HARVESTED_RETRY_MS : HARVESTED_REFRESH_MS;
  if (now - Math.max(a.lastPull, a.lastFail) < wait || harvestedInFlight || !env.DUGGANUSA_API_KEY) return null;
  harvestedInFlight = (async () => {
    try {
      const key = new Request('https://edge-shield-feed-cache.invalid/harvested-paths');
      let cache = null, body = null;
      try { cache = caches.default; const hit = await cache.match(key); if (hit) body = await hit.text(); } catch { cache = null; }
      if (body === null) {
        const r = await fetch(`${DUGGANUSA_API}/feed/observation/paths`, {
          headers: ownApiHeaders(env, { Authorization: `Bearer ${env.DUGGANUSA_API_KEY}`, 'User-Agent': SHIELD_UA }) });
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        body = await r.text();
        if (cache && parseHarvestedList(body)) {
          try { await cache.put(key, new Response(body, { headers: { 'Content-Type': 'application/json', 'Cache-Control': `max-age=${HARVESTED_EDGE_CACHE_TTL}` } })); } catch { /* uncached is still correct */ }
        }
      }
      const parsed = parseHarvestedList(body);
      if (!parsed) throw new Error('pulled list did not validate');
      harvestedActive = { map: parsed.map, trap: parsed.trap, generatedAt: parsed.generatedAt, source: 'live', lastPull: Date.now(), lastFail: a.lastFail };
    } catch (e) {
      harvestedActive = { ...harvestedActive, lastFail: Date.now() };
      console.log(JSON.stringify({ shield: 'harvested-refresh', error: String(e && e.message || e).slice(0, 80),
        serving: harvestedActive.source, entries: harvestedActive.map.size }));
    } finally { harvestedInFlight = null; }
  })();
  return harvestedInFlight;
}

function getHarvestedMatch(path) {
  const list = harvestedActive.map;
  if (!list.size) return null;
  for (const p of [path, safeDecode(path)]) {
    let k = String(p).toLowerCase();
    if (k.length > 1 && k.endsWith('/')) k = k.slice(0, -1);
    const cves = list.get(k);
    if (cves) return { path: k, cves };
  }
  return null;
}

// Coarse source: /24 for IPv4, /48 for IPv6. Enough to count distinct sources; not an address.
function sourceNet(ip) {
  const s = String(ip || '');
  if (s.includes(':')) {
    const parts = s.split(':');
    return parts.length >= 3 && parts.slice(0, 3).every(Boolean) ? parts.slice(0, 3).join(':').toLowerCase() + '::/48' : '';
  }
  const o = s.split('.');
  return o.length === 4 ? `${o[0]}.${o[1]}.${o[2]}.0/24` : '';
}

const harvestedSeen = new Map(); // `${net}|${path}` -> ms, per isolate
const HARVESTED_DEDUPE_MS = 10 * 60 * 1000;
const HARVESTED_SEEN_MAX = 5000;
function harvestedFirstInWindow(key, now = Date.now()) {
  const t = harvestedSeen.get(key);
  if (t && now - t < HARVESTED_DEDUPE_MS) return false;
  if (harvestedSeen.size >= HARVESTED_SEEN_MAX) harvestedSeen.clear();
  harvestedSeen.set(key, now);
  return true;
}

// ================================================================
// HARVESTED-PATH TRAP (2.36.0, 2026-11-25) — file the SOURCE IP, below every publishing floor
// ================================================================
// WHY: 2026-11-12..18, 45.138.12.32 (listed by CSIRT Italia as ARTEX AI-attack-framework
// infrastructure) probed /api/session/properties (Metabase, CVE-2026-72898 PoC path) on dugganusa.com.
// The observation above kept {cve, path, /24} by design, and the address reached any IOC list 11-13
// days later, via ThreatFox. This records the address the same day, for a narrow subset.
//
// WHICH PATHS: only the server's TRAP subset (lib/harvested-paths.js buildTrap): a harvested path whose
// CVE is in CISA KEV and which PoCs from >= 2 distinct GitHub owners list for that CVE, fabricated-PoC
// owners excluded, our own routes excluded. The bundled fallback list has no trap set.
//
// WHEN: only after the response is known and only if it is a 404/410 or the edge scanner 418 (stricter than the INVARIANT in the default export):
// a planted path that is one of our real pages returns real content and files nothing. Never on an edge
// decoy (the canary files its own record) and never on a secret-file probe (never indexed, 2.13.2).
// Never for a verified crawler. Never on a SENSOR host (LAYER -2 returns first). After the OWASP review
// of f5864ec: only a 404/410 or the edge's scanner 418 counts (an auth-gated real route answers 401/403),
// and a request that looks induced (OPTIONS, Sec-Fetch-Site other than "none", any Cloudflare-verified
// bot, previewer/assistant/mail-scanner user agents) is not filed.
//
// AT WHAT WEIGHT: confidence 25 — below the STIX bundle default (30), the ips.csv default (50) and the
// edge/Cloudflare-list floor (80) — under its own source `edge-harvested-trap`, which the canary rollup,
// Spamhaus/ThreatFox contribution and first-party lanes do not read. One probe can be INDUCED (link
// previewers, prompt-injected fetchers, an <img> on a third-party page), so one hit is RECORDED and
// ENRICHABLE but blocks nothing and publishes nothing at default floors. Operator IPs are skipped by the
// server's protected-IP guard on the same ingest route canaries use. The response is never changed.
//
// SCOPE: DugganUSA's own zones ONLY. There is no customer opt-in: the ingest accepts only our own key, so a
// customer zone would send visitor data for no result (OWASP round 6). HARVESTED_TRAP="false" turns it off;
// HONEYPOTS_ENABLED="false" also turns it off (it sends a visitor IP, like a canary).
const HARVESTED_TRAP_CONFIDENCE = 25;
const HARVESTED_TRAP_SOURCE = 'edge-harvested-trap';
const HARVESTED_TRAP_DEDUPE_MS = 24 * 3600 * 1000;
const HARVESTED_TRAP_SEEN_MAX = 5000;
const HARVESTED_TRAP_PER_MIN = 60; // per isolate, all sources: the last bound on ingest writes
const HARVESTED_TRAP_PER_NET_DAY = 4; // per isolate per IPv4 /24 or IPv6 /48 per day, checked FIRST
// (OWASP review of f5864ec, F3/F4): one actor rotating addresses inside a /48 used to fill the global
// budget and crowd out everyone else; now it spends its own net's 4 and the global budget is untouched.
// Full map: expired nets are evicted oldest-first; if none has expired the filing is REFUSED (re-review
// R3b: a clear() let an actor churning 5,000 nets reset every cap). Fails closed: a missed sub-floor record.
const HARVESTED_TRAP_NET_MAX = 20000;
// Second tier (re-review R3a): at most 12 per IPv4 /16 or IPv6 /32 per isolate per day, so one actor's
// allocation cannot spend the global per-minute budget either; it takes many unrelated networks now.
const HARVESTED_TRAP_PER_WIDE_DAY = 12;

// Which answers count (review F2): a 404 or 410 from the origin (the path is not served here) or the
// edge's own scanner 418. NOT 401/403/405/429/5xx: an auth-gated real route answers 401 or 403, and a
// rate-limited or erroring request says nothing about the path.
function trapStatusCounts(status, edgeScanner418) {
  return status === 404 || status === 410 || (status === 418 && edgeScanner418 === true);
}

// INDUCED-REQUEST SCREEN (review F1). A browser loading an <img>, a CORS preflight, a link previewer,
// an AI assistant fetching for a user or a mail link scanner sends a request its owner did not choose.
// Skipped: OPTIONS; any request whose Sec-Fetch-Site is not "none" (a browser request initiated by a
// page; "none" = typed or bookmarked); any Cloudflare-verified bot of any category; and the user agents
// of previewers, assistant fetchers and mail scanners. All of this is client-controlled, so a scanner
// can dress up to evade the trap; that costs us only a sub-floor record, which is the right way round.
const TRAP_INDUCED_UA = /slackbot|slack-imgproxy|discordbot|telegrambot|whatsapp|facebookexternalhit|facebot|twitterbot|linkedinbot|skypeuripreview|teams|microsoftpreview|pinterest|redditbot|embedly|iframely|bitlybot|google-inspectiontool|googleother|feedfetcher|claude-user|claude-searchbot|chatgpt-user|oai-searchbot|perplexity-user|mistralai-user|meta-externalfetcher|duckassistbot|youbot|proofpoint|mimecast|barracuda|safelinks|symantec|trendmicro|ironport|forcepoint|zscaler|urldefense|googleimageproxy|yahoomailproxy|microsoft outlook|microsoft office|ms-office|outlook-iphone|outlook-android|thunderbird|apple-mail|applemail|http\.rb|mastodon|pleroma|akkoma|misskey|cardyb|bluesky|synapse|mattermost|zoom(?!eye)|kakaotalk|discourse|nextcloud/i;
function trapLooksInduced(request, cf) {
  if (String(request.method || '').toUpperCase() === 'OPTIONS') return true;
  const site = request.headers.get('sec-fetch-site');
  if (site !== null && site.trim().toLowerCase() !== 'none') return true;
  if (cfVerifiedCategory(cf)) return true;
  // An image request (an <img> in a page or an HTML email, including clients that send no Sec-Fetch
  // headers: Apple Mail, Outlook desktop, mail image proxies) asks for image/* and not HTML.
  const accept = String(request.headers.get('accept') || '').toLowerCase();
  if (accept.includes('image/') && !accept.includes('text/html')) return true;
  const ua = request.headers.get('user-agent') || '';
  // Apple Mail and in-app web views: AppleWebKit with no "Safari/" token and no Sec-Fetch headers
  // (re-review R4d). Every real Safari/Chrome/Edge UA carries "Safari/".
  if (site === null && /applewebkit\//i.test(ua) && !/safari\//i.test(ua)) return true;
  // Round 3 (W1): a Safari/WebKit or Firefox UA with NO Sec-Fetch headers (Safari < 16.4, older Firefox)
  // that does not ask for HTML is a subresource load (<script src>, <iframe>, <img>) a page started.
  const noSecFetch = site === null && request.headers.get('sec-fetch-mode') === null && request.headers.get('sec-fetch-dest') === null;
  if (noSecFetch && /applewebkit\/|safari\/|firefox\//i.test(ua) && !/chrome\/|chromium\/|edg\//i.test(ua) && !accept.includes('text/html')) return true;
  return TRAP_INDUCED_UA.test(ua);
}

function trapWideKey(ip) {
  const s = String(ip || '').toLowerCase();
  if (!s.includes(':')) { const o = s.split('.'); return o.length === 4 ? `w${o[0]}.${o[1]}.0.0/16` : 'w' + s; }
  return 'w' + trapIpKey(s).split(':').slice(0, 2).join(':') + '::/32';
}

function trapNetKey(ip) {
  const s = String(ip || '').toLowerCase();
  if (!s.includes(':')) { const o = s.split('.'); return o.length === 4 ? `${o[0]}.${o[1]}.${o[2]}.0/24` : s; }
  return trapIpKey(s).split(':').slice(0, 3).join(':') + '::/48';
}

function harvestedTrapEnabled(env, hostname) {
  if (String(env.HONEYPOTS_ENABLED ?? 'true').toLowerCase() === 'false') return false;
  if (String(env.HARVESTED_TRAP ?? '').toLowerCase() === 'false') return false;
  // Own zones only, whatever HARVESTED_TRAP says: "true" does NOT opt a customer zone in.
  const host = String(hostname || '').toLowerCase();
  return APPLIANCE_OWN_ZONES.some(z => host === z || host.endsWith('.' + z));
}

function getHarvestedTrap(path) {
  return harvestedActive.trap ? (harvestedActive.trap.get(path) || null) : null;
}

// A bare IPv4 or IPv6 literal (cf-connecting-ip is set by Cloudflare; anything else is not filed).
function isPlainIp(s) {
  const v = String(s || '');
  if (/^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/.test(v)) return true;
  // IPv6: hex groups only (no embedded IPv4, no zone id), 8 groups, or fewer with exactly one '::'.
  if (v.length > 39 || !/^[0-9a-f:]+$/i.test(v) || /:::/.test(v)) return false;
  const dbl = (v.match(/::/g) || []).length;
  if (dbl > 1) return false;
  const groups = v.split(':').filter((g, i, a) => !(g === '' && (dbl === 1)));
  if (groups.some(g => g.length < 1 || g.length > 4)) return false;
  if (dbl === 0) return v.split(':').length === 8 && !v.startsWith(':') && !v.endsWith(':');
  if (v.startsWith(':') && !v.startsWith('::')) return false;
  if (v.endsWith(':') && !v.endsWith('::')) return false;
  return groups.length >= 1 && groups.length <= 7;
}

// Dedupe key: the exact IPv4, or the IPv6 /64 (a host rotates inside its /64; one record per /64 and path).
function trapIpKey(ip) {
  const s = String(ip || '').toLowerCase();
  if (!s.includes(':')) return s;
  const [h, t = ''] = s.split('::');
  const hg = h ? h.split(':') : [];
  const tg = s.includes('::') && t ? t.split(':') : [];
  const full = s.includes('::') ? [...hg, ...Array(Math.max(0, 8 - hg.length - tg.length)).fill('0'), ...tg] : hg;
  return full.slice(0, 4).map(x => x.replace(/^0+(?=.)/, '')).join(':') + '::/64';
}

const harvestedTrapSeen = new Map(); // `${ipKey}|${path}` -> ms, per isolate
let harvestedTrapWindow = { start: 0, n: 0 };
const harvestedTrapNets = new Map(); // net -> { start, n }, per isolate
function harvestedTrapFirst(ip, path, now = Date.now()) {
  const key = `${trapIpKey(ip)}|${path}`;
  const t = harvestedTrapSeen.get(key);
  if (t && now - t < HARVESTED_TRAP_DEDUPE_MS) return false;
  // Both tiers share one map (keys differ: '/24' '/48' vs 'w…/16' 'w…/32').
  const tiers = [[trapNetKey(ip), HARVESTED_TRAP_PER_NET_DAY], [trapWideKey(ip), HARVESTED_TRAP_PER_WIDE_DAY]];
  const buckets = [];
  for (const [net, cap] of tiers) {
    let nb = harvestedTrapNets.get(net);
    if (!nb || now - nb.start >= HARVESTED_TRAP_DEDUPE_MS) {
      harvestedTrapNets.delete(net); // re-inserted below, so Map order stays oldest-start first
      nb = { start: now, n: 0 };
      if (harvestedTrapNets.size >= HARVESTED_TRAP_NET_MAX) {
        for (const [k, v] of harvestedTrapNets) { if (now - v.start >= HARVESTED_TRAP_DEDUPE_MS) harvestedTrapNets.delete(k); else break; }
        if (harvestedTrapNets.size >= HARVESTED_TRAP_NET_MAX) return false;
      }
    }
    if (nb.n >= cap) return false;
    buckets.push([net, nb]);
  }
  if (now - harvestedTrapWindow.start >= 60000) harvestedTrapWindow = { start: now, n: 0 };
  if (harvestedTrapWindow.n >= HARVESTED_TRAP_PER_MIN) return false;
  harvestedTrapWindow.n++;
  for (const [net, nb] of buckets) { nb.n++; harvestedTrapNets.set(net, nb); }
  if (harvestedTrapSeen.size >= HARVESTED_TRAP_SEEN_MAX) harvestedTrapSeen.clear();
  harvestedTrapSeen.set(key, now);
  return true;
}

async function postHarvestedObservation(env, obs) {
  if (!env.DUGGANUSA_API_KEY) return;
  try {
    const r = await fetch(`${DUGGANUSA_API}/feed/observation`, {
      method: 'POST',
      headers: ownApiHeaders(env, { 'Content-Type': 'application/json', Authorization: `Bearer ${env.DUGGANUSA_API_KEY}`, 'User-Agent': SHIELD_UA }),
      body: JSON.stringify(obs),
    });
    if (!r.ok) console.log(JSON.stringify({ shield: 'harvested-observe', post: r.status }));
  } catch (e) {
    console.log(JSON.stringify({ shield: 'harvested-observe', error: String(e && e.message || e).slice(0, 80) }));
  }
}

// Built from the request and the noted trap, posted to the SAME ingest route canary hits use
// (/threat-intel/honeypot: key-checked, protected-IP guard). Fire-and-forget; never touches the response.
function buildHarvestedTrapDoc(request, cf, trap, status, now = Date.now()) {
  const ip = trap.ip;
  const host = (() => { try { return new URL(request.url).hostname; } catch { return ''; } })();
  const ua = String(request.headers.get('user-agent') || '');
  return {
    id: `htrap-${ip.replace(/[^a-zA-Z0-9]/g, '-')}-${now}`,
    value: ip,
    type: ip.includes(':') ? 'ipv6' : 'ipv4',
    source: HARVESTED_TRAP_SOURCE,
    deployment_host: host,
    threat_type: 'harvested-trap-probe',
    malware_family: `harvested-trap:${trap.cve}`,
    confidence: HARVESTED_TRAP_CONFIDENCE,
    country: cf.country || '',
    description: (trap.listGeneratedAt === 'private'
      ? `Edge private canary look: one request to a private ${trap.cve}-related decoy, no exploit marker, no form submitted, ` 
      : `Edge harvested-path trap: one probe of ${trap.path} (public PoC path for ${trap.cve}, CISA KEV), `) +
      `answered ${status}. A single probe can be induced; recorded below every blocking and publishing floor. ` +
      `ASN: AS${cf.asn || '?'} ${String(cf.asOrganization || '?').slice(0, 80)}. UA: ${ua.substring(0, 100)}. Method: ${request.method}.`,
    timestamp: new Date(now).toISOString(),
    name: `Harvested trap: ${trap.cve}`,
    tags: ['edge-shield', 'harvested-trap', trap.cve, 'single-probe', 'unpromoted'],
    references: [`https://nvd.nist.gov/vuln/detail/${trap.cve}`],
    honeypot_meta: {
      harvested_trap: true, cve: trap.cve, path: trap.path, status, method: request.method,
      ua: ua.substring(0, 200), asn: cf.asn, asn_org: cf.asOrganization, colo: cf.colo,
      list_generated_at: trap.listGeneratedAt || '',
      cf_verified_bot_category: cfVerifiedCategory(cf),
    },
  };
}

async function indexHarvestedTrapHit(env, request, cf, trap, status) {
  if (!env.DUGGANUSA_API_KEY || !trap || !isPlainIp(trap.ip)) return;
  try {
    const r = await fetch(`${DUGGANUSA_API}/threat-intel/honeypot`, {
      method: 'POST',
      headers: ownApiHeaders(env, { Authorization: `Bearer ${env.DUGGANUSA_API_KEY}`, 'Content-Type': 'application/json', 'User-Agent': SHIELD_UA }),
      body: JSON.stringify(buildHarvestedTrapDoc(request, cf, trap, status)),
    });
    console.log(JSON.stringify({ shield: 'harvested-trap', cve: trap.cve, path: trap.path, post: r.status }));
  } catch (e) {
    console.log(JSON.stringify({ shield: 'harvested-trap', error: String(e && e.message || e).slice(0, 80) }));
  }
}

function honeypotResponse(request, cf, canary) {
  if (canary.fake === 'sonicwall') return sonicwallResponse(new URL(request.url).pathname.toLowerCase());
  if (canary.fake === 'netscaler') return netscalerResponse();
  if (canary.fake === 'fortigate') return fortigateResponse();
  if (canary.fake === 'checkpoint') return checkpointResponse(new URL(request.url).pathname.toLowerCase());
  if (canary.fake === 'peoplesoft') return peoplesoftResponse();
  if (canary.fake === 'sharepoint') return sharepointResponse();
  if (canary.fake === 'owa') return owaResponse();
  if (canary.fake === 'adfs') return adfsResponse();
  if (canary.fake === 'ms_401') return ms401Response();
  if (canary.fake === 'ivanti') return ivantiResponse();
  if (canary.fake === 'cisco') return ciscoResponse(canary.product);
  if (canary.fake === 'silenttrain') return silentTrainResponse(canary.product, new URL(request.url).pathname.toLowerCase());
  if (canary.fake === 'globalprotect' || canary.fake === 'panos') return paloResponse(canary.fake, new URL(request.url).pathname.toLowerCase());
  const fakeFn = FAKE_RESPONSES[canary.fake];
  const body = fakeFn ? fakeFn() : '';
  const contentType = ['api', 'admin', 'actuator', 'php', 'nativephp', 'agent_config'].includes(canary.fake) ? 'application/json' :
                      ['wp', 'cpanel', 'webshell_hunt'].includes(canary.fake) ? 'text/html' : 'text/plain';

  return new Response(body, {
    status: 200, // Looks real
    headers: {
      'Content-Type': contentType,
      'Server': 'nginx/1.24.0', // Misdirect their fingerprinting
      'X-Powered-By': 'PHP/8.2.0', // Extra misdirection
      'Cache-Control': 'no-store',
    }
  });
}

// Returns the origin's verdict (2.39.0), which the canary fast block is gated on:
//   'indexed'   the origin took the record (200, or 202 accepted-not-confirmed);
//   'shed'      503 shed: the origin passed the protected-IP guard but was saturated;
//   'protected' the origin's protected-IP guard skipped it (operator/founder address, any family);
//   'failed'    anything else, or no answer. 'no-key' when there is no API key.
async function indexHoneypotHit(env, request, cf, canary, tell = {}) {
  const apiKey = env.DUGGANUSA_API_KEY;
  if (!apiKey) return 'no-key';

  const ip = request.headers.get('cf-connecting-ip') || '';
  const now = new Date().toISOString();

  const ipType = ip.includes(':') ? 'ipv6' : 'ipv4';
  const ioc = {
    id: `honeypot-${ip.replace(/[.:]/g, '-')}-${Date.now()}`,
    value: ip,
    type: ipType,
    // ATTRIBUTION (2026-07-19). This Worker runs on CUSTOMER infrastructure as
    // well as ours, and previously tagged every hit `edge-honeypot` — the same
    // source our Spamhaus contributor treats as a genuinely first-hand DugganUSA
    // sensor observation. Submitting a customer's edge traffic as our own
    // observation is both an evidence-provenance problem and an accuracy risk:
    // one customer false positive lands on our externally-measured match rate.
    // deployment_host makes ours vs. theirs separable downstream.
    source: 'edge-honeypot',
    deployment_host: (() => { try { return new URL(request.url).hostname; } catch { return ''; } })(),
    threat_type: 'scanner',
    malware_family: canary.type,
    confidence: 95,
    country: cf.country || '',
    // A PRIVATE canary's path never leaves the Worker (2.41.0): it would publish the list through the feed.
    description: `Edge honeypot trap: ${canary.type} probe on ${canary.private ? `${(() => { try { return new URL(request.url).hostname; } catch { return ''; } })()} (private canary${canary.earned ? `, earned: ${canary.earned}` : ''})` : request.url}. ` +
      `ASN: AS${cf.asn || '?'} ${cf.asOrganization || '?'}. ` +
      `UA: ${(request.headers.get('user-agent') || '').substring(0, 100)}. ` +
      `Method: ${request.method}. City: ${cf.city || '?'}, ${cf.region || '?'}.`,
    timestamp: now,
    name: `Honeypot: ${canary.type}`,
    tags: ['honeypot', 'edge-shield', 'scanner', canary.type, 'auto-indexed',
      ...(canary.product ? [canary.product] : []), ...(canary.tool ? [canary.tool] : [])],
    references: canary.private ? [] : [request.url],
    honeypot_meta: {
      ...(canary.private ? { private_canary: true, ...(canary.earned ? { earned: canary.earned } : {}), ...(canary.cve ? { cve: canary.cve } : {}) } : {}),
      ...(canary.product ? { product: canary.product } : {}),
      // Which of the four PHP2Shell boundary signatures matched (shellflow, nuclei-template,
      // neo-scanner, active-rce-operator) — set only by getPhp2ShellBoundaryCanary. Kept
      // separate from `product` because this is the TOOL/kit, not the vulnerable product.
      ...(canary.tool ? { tool: canary.tool } : {}),
      ...(canary.encoded_path ? { encoded_path: true } : {}),
      // Set only by getVbulletinRoutestringCanary (2.38.0): the route came in ?routestring=, not the path.
      ...(canary.routestring ? { routestring: true } : {}),
      // exploit_path was computed for Ivanti/Cisco/Palo/SharePoint since 2.10.0 but never
      // persisted here, so every exploit marker was dropped before indexing. Fixed 2.12.0.
      ...(canary.exploit_path ? { exploit_path: true } : {}),
      // 2.22.0: the tell. `exploit_path` fired once in 25,915 hits because it was defined
      // per-canary-branch over the pathname alone; these are computed over path + query and
      // over the request body, for every canary type. url_tells/body_tells are marker NAMES,
      // body_fields are field names without their values.
      ...tell,
      // A single flag downstream can key on without knowing the marker vocabulary: this
      // request carried something, as opposed to reading a path list.
      ...((tell.url_tells || tell.body_tells) ? { carried_payload: true } : {}),
      // A default-credential Basic header (admin:admin, seen in the SMA1000 CouchDB SSRF probes)
      // is recorded as a boolean only; the credential itself is never stored.
      ...(/^[Bb]asic\s+YWRtaW46YWRtaW4=?$/.test(request.headers.get('authorization') || '') ? { default_creds: true } : {}),
      path: canary.private ? `[private:${canary.type}]` : new URL(request.url).pathname,
      method: request.method,
      ua: request.headers.get('user-agent') || '',
      asn: cf.asn,
      asn_org: cf.asOrganization,
      city: cf.city,
      region: cf.region,
      colo: cf.colo, // CF datacenter that handled the request
      tls_version: cf.tlsVersion,
      http_protocol: cf.httpProtocol,
      // Cloudflare's verdict at capture time (2.14.2). bot_score was logged until 2.14.1 but
      // cf.botManagement.score does not exist without Enterprise Bot Management: it was null on
      // 4,149 of 4,149 canary hits (2026-10-09..16). verifiedBotCategory is populated on every
      // plan when Cloudflare verified the client; '' (or absent) means not verified. Recorded
      // as a comparator only: the canary verdict never depends on it.
      cf_verified_bot_category: cfVerifiedCategory(cf),
    }
  };

  // Fire and forget — index into STIX feed
  try {
    const resp = await fetch(`${DUGGANUSA_API}/threat-intel/honeypot`, {
      method: 'POST',
      headers: ownApiHeaders(env, {
        'Authorization': `Bearer ${apiKey}`,
        'Content-Type': 'application/json',
        'User-Agent': SHIELD_UA
      }),
      body: JSON.stringify(ioc)
    });
    const text = await resp.text().catch(() => '');
    let body = null;
    try { body = JSON.parse(text); } catch { /* not JSON */ }
    if (!resp.ok) {
      console.log(`Honeypot index failed: ${resp.status} ${text.slice(0, 200)}`);
      return resp.status === 503 && body && body.shed === true ? 'shed' : 'failed';
    }
    if (body && body.skipped === 'protected') {
      console.log(`Honeypot hit from a protected address → ${canary.type}: not indexed, not blocked`);
      return 'protected';
    }
    console.log(`Honeypot indexed: ${ip} → ${canary.type}`);
    return 'indexed';
  } catch (e) {
    console.log(`Honeypot index error: ${e.message}`);
    return 'failed';
  }
}

// ================================================================
// CANARY FAST BLOCK (2.39.0) — a canary hit blocks the source now, not after the next feed pull
// ================================================================
// Before: a canary hit only POSTed a conf-95 record to the origin, and the address was blocked
// once it reached ips.csv AND the next refresh (IOC_REFRESH_MINUTES) pulled it: minutes during which
// the same scanner kept walking the site. Now, once the ORIGIN has answered that it took the record
// (so its protected-IP guard ran and did not skip it), the address is blocked:
//   1. in this isolate, at once (an in-memory map);
//   2. in this data center, via the Cache API (no binding needed), for every other isolate;
//   3. everywhere, via KV, ONLY when a KV namespace is bound as CANARY_BLOCKS (optional; absent = skipped).
// Each entry expires after CANARY_BLOCK_TTL_S; by then the feed carries the address on its own.
//
// NEVER BLOCKED by this path, on the write side AND re-checked on the read side:
//   - an address in PROTECTED_IPS (secret or var: comma/space list of IPs and CIDRs, v4 and v6; a bare
//     IPv6 address covers its /64, because privacy addresses rotate inside it). The repo is public,
//     so operator addresses live in that secret, never in this file. Read-side re-check means putting
//     an address there lifts an existing fast block immediately;
//   - Cloudflare's shared Workers egress 2a06:98c0::/29 (blocking it cuts off every Worker);
//   - any address the origin's protected-IP guard skipped (its verdict is 'protected': no block);
//   - verified crawlers (our forward-confirmed list) and ANY Cloudflare-verified bot;
//   - a hit that looks induced (link previewers, mail scanners, page-initiated loads: trapLooksInduced);
//   - the php2shell boundary canary (header-only; never indexed, so never blocked).
// An origin that does not answer means no fast block: the slower feed path is unchanged.
// Read path cost: one Map lookup; on a miss, one Cache API match (and one KV get when bound), and the
// "not blocked" answer is remembered per isolate for CANARY_NEG_MS, so a busy client costs one shared
// lookup per window. A data-center peer therefore sees a new block within CANARY_NEG_MS at worst.
// Off switch: CANARY_FAST_BLOCK = "false" (both the write and the read side).
const CANARY_BLOCK_TTL_S = 24 * 3600;
const CANARY_NEG_MS = 30 * 1000;
const CANARY_BLOCK_MAX = 10000;
const CANARY_NEG_MAX = 20000;
const CANARY_ALWAYS_PROTECTED = ['2a06:98c0::/29']; // Cloudflare Workers shared egress
const canaryBlocks = new Map();   // canonical ip -> expires (ms)
const canaryNegative = new Map(); // canonical ip -> checked (ms)

function canaryFastBlockOn(env) {
  return String((env && env.CANARY_FAST_BLOCK) ?? 'true').trim().toLowerCase() !== 'false';
}

function v4Str(n) { return `${n >>> 24}.${(n >>> 16) & 255}.${(n >>> 8) & 255}.${n & 255}`; }

// One spelling per address, so "2001:DB8::1" and "2001:db8:0::1" share an entry, and ::ffff:a.b.c.d is a.b.c.d.
function canonicalIp(ip) {
  const s = String(ip || '').trim();
  if (s.includes(':')) {
    const v = ipv6ToBigInt(s); if (v === null) return null;
    const m = mappedV4(v);
    return m !== null ? v4Str(m) : 'v6-' + v.toString(16);
  }
  const v = ipv4ToInt(s);
  return v === null ? null : v4Str(v);
}

const protectedNetCache = new WeakMap();
function protectedNets(env) {
  const key = env && typeof env === 'object' ? env : null;
  if (key && protectedNetCache.has(key)) return protectedNetCache.get(key);
  const raw = key && typeof env.PROTECTED_IPS === 'string' ? env.PROTECTED_IPS : '';
  const nets = [];
  for (const tok of [...CANARY_ALWAYS_PROTECTED, ...raw.split(/[\s,;]+/)]) {
    const t = tok.trim(); if (!t) continue;
    const c = parseCidr(t.includes('/') ? t : (t.includes(':') ? `${t}/64` : `${t}/32`));
    if (c) nets.push(c);
    else console.log(JSON.stringify({ shield: 'config', warning: 'PROTECTED_IPS: ignoring an unparseable entry' }));
  }
  if (key) protectedNetCache.set(key, nets);
  return nets;
}

function isProtectedIp(ip, env) {
  const s = String(ip || '').trim();
  const nets = protectedNets(env);
  if (s.includes(':')) {
    const v = ipv6ToBigInt(s); if (v === null) return false;
    const m4 = mappedV4(v);
    for (const c of nets) {
      if (c.v6 && (v & c.mask) === c.base) return true;
      if (!c.v6 && m4 !== null && ((m4 & c.mask) >>> 0) === c.base) return true;
    }
    return false;
  }
  const v = ipv4ToInt(s); if (v === null) return false;
  for (const c of nets) if (!c.v6 && ((v & c.mask) >>> 0) === c.base) return true;
  return false;
}

// Cloudflare-verified bots of any category, not only the crawlers on our own list.
function cfVerifiedBot(cf) {
  return !!(cf && (cf.botManagement?.verifiedBot === true || cf.client?.bot === true || cfVerifiedCategory(cf)));
}

// Write-side gate, decided when the canary fires (the origin's verdict is checked later).
function canaryFastBlockEligible(env, request, cf, ip, canary, verifiedCrawler) {
  if (!canaryFastBlockOn(env) || !canary || canary.type === 'php2shell_boundary') return false;
  if (verifiedCrawler || cfVerifiedBot(cf) || trapLooksInduced(request, cf)) return false;
  return !!canonicalIp(ip) && !isProtectedIp(ip, env);
}

function boundedSet(map, max, k, v) {
  if (map.has(k)) map.delete(k);
  else if (map.size >= max) map.delete(map.keys().next().value);
  map.set(k, v);
}

const canaryBlockKey = (k) => new Request(`https://edge-shield-canary-block.invalid/${encodeURIComponent(k)}`);
const canaryKvKey = (k) => `canary-block:${k}`;
const canaryKv = (env) => (env && env.CANARY_BLOCKS && typeof env.CANARY_BLOCKS.get === 'function' ? env.CANARY_BLOCKS : null);

// Called after the origin answered for a canary hit. Blocks only on 'indexed' or 'shed'.
async function recordCanaryBlock(env, ip, verdict, now = Date.now()) {
  if (verdict !== 'indexed' && verdict !== 'shed') return false;
  if (!canaryFastBlockOn(env) || isProtectedIp(ip, env)) return false;
  const k = canonicalIp(ip); if (!k) return false;
  const expires = now + CANARY_BLOCK_TTL_S * 1000;
  boundedSet(canaryBlocks, CANARY_BLOCK_MAX, k, expires);
  canaryNegative.delete(k);
  const writes = [];
  try {
    writes.push(caches.default.put(canaryBlockKey(k), new Response(String(expires), {
      headers: { 'Content-Type': 'text/plain', 'Cache-Control': `max-age=${CANARY_BLOCK_TTL_S}` } })));
  } catch { /* no Cache API: this isolate still blocks */ }
  const kv = canaryKv(env);
  if (kv) writes.push(kv.put(canaryKvKey(k), String(expires), { expirationTtl: CANARY_BLOCK_TTL_S }));
  await Promise.allSettled(writes);
  console.log(JSON.stringify({ shield: 'canary-block', action: 'recorded', ttl_s: CANARY_BLOCK_TTL_S, kv: !!kv }));
  return true;
}

// Read side. Caller has already excluded verified crawlers/bots; protection is re-checked here.
async function canaryBlocked(env, ip, ctx, now = Date.now()) {
  if (!canaryFastBlockOn(env) || isProtectedIp(ip, env)) return false;
  const k = canonicalIp(ip); if (!k) return false;
  const exp = canaryBlocks.get(k);
  if (exp !== undefined) { if (exp > now) return true; canaryBlocks.delete(k); }
  const neg = canaryNegative.get(k);
  if (neg !== undefined && now - neg < CANARY_NEG_MS) return false;
  let found = 0;
  try {
    const hit = await caches.default.match(canaryBlockKey(k));
    if (hit) found = Number(await hit.text()) || (now + 60_000);
  } catch { /* Cache API trouble: fall through */ }
  const kv = canaryKv(env);
  if (!found && kv) {
    try {
      const v = await kv.get(canaryKvKey(k));
      if (v) {
        found = Number(v) || (now + 60_000);
        // Write through to this data center so its other isolates skip the KV read.
        const ttl = Math.max(60, Math.floor((found - now) / 1000));
        const put = (async () => { try { await caches.default.put(canaryBlockKey(k), new Response(String(found),
          { headers: { 'Cache-Control': `max-age=${ttl}` } })); } catch { /* fine */ } })();
        if (ctx && typeof ctx.waitUntil === 'function') ctx.waitUntil(put);
      }
    } catch { /* KV trouble: not blocked (fail open) */ }
  }
  if (found > now) { boundedSet(canaryBlocks, CANARY_BLOCK_MAX, k, found); return true; }
  boundedSet(canaryNegative, CANARY_NEG_MAX, k, now);
  return false;
}

function canaryBlockedResponse(ip, request, env, rayId) {
  const r = blockedResponse(ip, request, env, rayId);
  r.headers.set('X-Blocked-Reason', 'canary-trap');
  return r;
}
// END CANARY FAST BLOCK

// OPERATOR EXTENSION POINT (2.44.0). src/ext.js is a no-op in this build. Loaded once per isolate; the
// bundler inlines it. If it cannot be loaded (some test harnesses evaluate this file on its own), the
// inline no-op below stands in, so behaviour is identical to having no extension at all.
const EXT_NOOP = Object.freeze({ wantsPath: () => false, route: async () => null, respond: () => null,
  observe() {}, tellExtra: () => null, onCanaryIndexed() {}, decorateDecoy() {}, decoyResponse: async () => null,
  retiredFallback: async () => null });
let extLoaded = null;
async function loadExt() {
  if (!extLoaded) { try { extLoaded = await import('./ext.js'); } catch { extLoaded = EXT_NOOP; } }
  return extLoaded;
}
// Shared helpers handed to the extension, which imports nothing itself.
const EXT_HELPERS = { boundedSet, isProtectedIp, canaryBlocked, canonicalIp, cfVerifiedBot, trapLooksInduced,
  sourceNet, isSecretShapedPath, canaryKv };

// ================================================================
// FEED-EFFICACY REPORTING — close the liveness loop
// ================================================================

// When one of our published indicators blocks real traffic, report it back to
// the feed-efficacy axis (/api/v1/feed-efficacy). This is the LIVENESS signal:
// proof that an indicator we publish actually fires in the wild.
//
// PRIVACY CONTRACT (load-bearing): we send ONLY the indicator we already
// published (the attacker's IP — threat infra, never a victim) plus the action,
// direction and a count. No visitor/origin/asset data. The platform drops any
// victim-side field and reports it back as `stripped`. Fire-and-forget; this
// NEVER blocks or delays the 403 the visitor receives.
//
// `action` is 'blocked', or 'observed' in SHIELD_MODE="observe": the indicator
// matched real traffic and the shield let it through on purpose. Same contract.
// COALESCED (2.29.0). Until 2.28.1 every matched request made its own POST to /feed/hit. On 2026-11-05 06:20Z one
// scanner (a single listed IP) sent 2,969 requests in two minutes and the Worker POSTed ~2,716 reports for that ONE
// address, each with its own Meilisearch write at the origin; the origin browned out and returned ~1,990 5xx. The route
// already accepts a `hits` array (up to 1,000), so reports now buffer per isolate and flush as one POST per window.
// Each hit still carries its own `event_id` (the CF ray) and count, so counting is unchanged: each block counts once and a
// retry never double counts. Only the number of HTTP requests changes.
const FEED_HIT_WINDOW_MS = 1500;   // collection window: the first hit schedules the flush
const FEED_HIT_MAX_BATCH = 100;    // flush early at this many (the origin route allows 1,000)
const FEED_HIT_BUFFERS = new Map(); // `${zone}|${action}` -> { zone, hits: [] }

async function postFeedHits(env, zone, hits) {
  const apiKey = env.DUGGANUSA_API_KEY;
  if (!apiKey || !hits.length) return;
  try {
    const resp = await fetch(`${DUGGANUSA_API}/feed/hit`, {
      method: 'POST',
      headers: ownApiHeaders(env, {
        'Authorization': `Bearer ${apiKey}`,
        'Content-Type': 'application/json',
        'User-Agent': SHIELD_UA
      }),
      body: JSON.stringify({
        consumer_kind: 'edge-shield',
        ...(zone ? { zone } : {}),
        hits
      })
    });
    if (!resp.ok) {
      // 503 + Retry-After means the origin is shedding load: say so, do not retry-storm it. These are liveness reports, not
      // enforcement, so a dropped batch costs a count, never a block.
      console.log(`Feed-hit report failed: ${resp.status} (${hits.length} hits) ${await resp.text().catch(() => '')}`);
    }
  } catch (e) {
    console.log(`Feed-hit report error: ${e.message} (${hits.length} hits)`);
  }
}

function flushFeedHits(env, key) {
  const b = FEED_HIT_BUFFERS.get(key);
  if (!b || !b.hits.length) return Promise.resolve();
  FEED_HIT_BUFFERS.delete(key);
  return postFeedHits(env, b.zone, b.hits);
}

// `ctx` keeps the isolate alive until the window closes (ctx.waitUntil). Without a ctx (tests, odd callers) it falls back to
// the old behavior: one immediate POST.
function reportFeedHit(env, indicator, hostname, rayId, action = 'blocked', ctx = null) {
  const apiKey = env.DUGGANUSA_API_KEY;
  if (!apiKey || !indicator) return Promise.resolve();
  // `zone` only for DugganUSA's own properties (first-party dogfood); null → omitted.
  // `event_id` = the CF ray of the blocked request (the attacker's request, not a
  // visitor attribute) so each block counts once and a retry never double counts.
  const zone = firstPartyZone(hostname);
  const hit = {
    indicator,
    action,
    direction: 'inbound',
    count: 1,
    ts: Date.now(),
    ...(rayId ? { event_id: `cf-ray-${rayId}` } : {})
  };
  if (!ctx || typeof ctx.waitUntil !== 'function') return postFeedHits(env, zone, [hit]);
  const key = `${zone || ''}|${action}`;
  let b = FEED_HIT_BUFFERS.get(key);
  if (!b) {
    b = { zone, hits: [] };
    FEED_HIT_BUFFERS.set(key, b);
    // The first hit of a window schedules its flush; later hits just join the buffer.
    ctx.waitUntil(new Promise((r) => setTimeout(r, FEED_HIT_WINDOW_MS)).then(() => flushFeedHits(env, key)));
  }
  b.hits.push(hit);
  if (b.hits.length >= FEED_HIT_MAX_BATCH) ctx.waitUntil(flushFeedHits(env, key)); // a later timer then finds an empty buffer
  return Promise.resolve();
}

// ================================================================
// PER-IP RATE LIMIT — trim availability guard (added 2026-07-10)
// One cheap scraper caused 1,032 origin 504s + 1,047 API extractions before
// anything reacted. We are bootstrapped — we do NOT scale the origin to absorb
// abuse; we bounce volume at the edge for free. Per-isolate in-memory window
// (no paid ratelimit binding / Durable Object / KV): a single-IP flood
// geo-routes to one PoP+isolate, so this counter catches it at zero cost.
// Two-tier so authenticated customers (valid key) get generous headroom.
// ================================================================
// Limits are RL_ANON / RL_AUTH vars (defaults 100 and 500: no human or feed customer
// hits 100/min anonymously; a presented key gets room to burst). 0 disables a tier.
const RL_WINDOW_MS = 60_000;
const rlBuckets = new Map(); // ip -> { count, windowStart }
function rateLimitLimit(authed, cfg) {
  return authed ? cfg.rlAuth : cfg.rlAnon;
}
// Returns null when under the limit, else { limit, first } — `first` is true only on
// the request that crossed it, so observe mode logs a flood once per window, not per hit.
function rateLimited(ip, authed, cfg = DEFAULT_CONFIG) {
  const limit = rateLimitLimit(authed, cfg);
  if (!ip || !limit) return null;
  const now = Date.now();
  let b = rlBuckets.get(ip);
  if (!b || now - b.windowStart >= RL_WINDOW_MS) { b = { count: 0, windowStart: now }; rlBuckets.set(ip, b); }
  b.count++;
  if (rlBuckets.size > 20000) { // bound memory — evict expired windows opportunistically
    for (const [k, v] of rlBuckets) if (now - v.windowStart >= RL_WINDOW_MS) rlBuckets.delete(k);
  }
  return b.count > limit ? { limit, first: b.count === limit + 1 } : null;
}
function rateLimitedResponse(ip, authed, limit) {
  return new Response(JSON.stringify({
    error: 'rate_limited',
    message: `Too many requests — limit ${limit}/min per IP.` + (authed ? '' : ' Register a free API key for higher limits: https://analytics.dugganusa.com/stix/register'),
    ip,
  }), { status: 429, headers: { 'content-type': 'application/json', 'retry-after': '60', 'x-dugganusa-shield': 'rate-limit' } });
}

// ================================================================
// SWEEP DETECTOR (2.26.0): path diversity, not volume
// ================================================================
// WHY (measured, four weeks of our own edge, 2026-10-02..30): 70% of blocked and trapped hits
// arrived in bursts, and 71% of the week's IPs had never been seen. An IP list is always one
// request behind a rotating pool, and a rate limit sees only volume. What every sweep shares is
// BREADTH: dozens of DISTINCT secret-shaped paths in a minute (.env variants, dotfiles, wp-config
// backups, AI-agent configs). Replayed over those weeks, >=20 distinct paths in 60s with >=60% of
// them secret-shaped flags 182 of 3,552 IPs a median of 23 requests in; a plain 60-per-minute
// burst rule flags 88. Breadth also catches the slow sweeps a volume rule never trips.
//
// IT STARTS AS OBSERVE, and that is the point of it. The replay set was traffic we had ALREADY
// blocked or trapped, so it cannot say what this does to a real visitor. Observe mode is how that
// gets measured: every flag is a structured log line with the path sample, the user agent, the ASN
// and whether the path was a canary. Nothing here creates an IOC. A heuristic does not get to
// write the blocklist until its false-positive rate is known.
//
// What it deliberately does NOT do: it never counts or blocks verified crawlers; it stands aside
// for a canary path exactly like LAYER 1 and LAYER 2 do (a trapped path is answered by the decoy,
// see 2.21.0); and /.well-known/ is NOT secret-shaped, because that is where MCP, security.txt and
// OpenID discovery legitimately live. It does NOT exempt requests that carry an Authorization
// header or ?api_key=: either is a value anyone can add, so exempting on its presence would let a
// sweeper hide with `Authorization: x` (security review, 2026-10-30). API clients do not need the
// exemption: their paths are not secret-shaped, so they cannot reach the share threshold.
const SWEEP_MAX_TRACKED_PATHS = 300;
const SWEEP_MAX_IPS = 20000;
// ip -> { paths: Map<path, lastSeenMs>, flaggedAt }. Map order is least-recently-ACTIVE first:
// a bucket is re-inserted on every request, so the hard cap evicts from the front in O(1).
const sweepBuckets = new Map();
const SECRET_PATH_RE = /\/\.(?!well-known\/)[a-z0-9_-]+|\.env|\.bak|\.old|\.orig|\.save|\.swp|~$|\/config\.|wp-config|\.sql$|\.zip$|\.tar|\.gz$|id_rsa|credentials|secrets?\b|docker-compose|\.ya?ml$|\.json$|\.xml$|\.ini$|\.conf$|\.php$|actuator|phpmyadmin|\/cgi-bin\//;
// /.well-known/ is excluded as a whole, not just from the dotfile alternative: its files end in
// .json and .xml (mcp.json, openid-configuration.json), which the extension alternatives would
// otherwise match. Caught by test-sweep-detector.mjs before it shipped.
function isSecretShapedPath(p) { const s = String(p).toLowerCase(); return !s.startsWith('/.well-known/') && SECRET_PATH_RE.test(s); }
// Returns null, or { distinct, secret, share, first, sample, windowS }. `first` is true only on the
// request that first flags the IP in a window, so a sustained sweep logs once per window, not per hit.
function sweepSignal(ip, path, cfg, now = Date.now()) {
  if (!ip || !cfg || cfg.sweepMode === 'off') return null;
  const windowMs = cfg.sweepWindowS * 1000;
  let b = sweepBuckets.get(ip);
  if (b) sweepBuckets.delete(ip); else b = { paths: new Map(), flaggedAt: 0 };
  sweepBuckets.set(ip, b); // re-insert: most recently active goes to the back
  // HARD cap, O(1) amortized: each request adds at most one bucket, so this evicts at most one.
  // The earlier version only evicted EXPIRED buckets and scanned them all on every request once
  // past the cap, so a flood of live IPs both grew without bound and burned CPU per request.
  while (sweepBuckets.size > SWEEP_MAX_IPS) sweepBuckets.delete(sweepBuckets.keys().next().value);
  const p = String(path || '/').toLowerCase().split('?')[0].slice(0, 200);
  b.paths.delete(p); b.paths.set(p, now); // re-insert so Map order is oldest-first
  for (const [k, t] of b.paths) { if (now - t >= windowMs) b.paths.delete(k); else break; }
  while (b.paths.size > SWEEP_MAX_TRACKED_PATHS) b.paths.delete(b.paths.keys().next().value); // bound memory
  const distinct = b.paths.size;
  if (distinct < cfg.sweepDistinct) return null;
  let secret = 0;
  for (const k of b.paths.keys()) if (isSecretShapedPath(k)) secret++;
  const share = Math.round(100 * secret / distinct);
  if (share < cfg.sweepSecretShare) return null;
  const first = !b.flaggedAt || now - b.flaggedAt >= windowMs;
  if (first) b.flaggedAt = now;
  return { distinct, secret, share, first, sample: [...b.paths.keys()].slice(-8), windowS: cfg.sweepWindowS };
}
function sweepResponse(ip, request, env, rayId) {
  if (wantsHtml(request)) {
    return new Response(request.method === 'HEAD' ? null : blockPageHtml('sweep', ip, rayId, blockContact(env)), {
      status: 403, headers: { ...BLOCK_PAGE_HEADERS, 'x-dugganusa-shield': 'sweep' },
    });
  }
  return new Response(JSON.stringify({
    error: 'sweep_detected',
    message: 'Too many distinct configuration-style paths requested in a short window. If you are a person, slow down.',
    ip,
  }), { status: 403, headers: { 'content-type': 'application/json', 'x-dugganusa-shield': 'sweep' } });
}

// ================================================================
// RETIRED HOSTS: redirects for a host whose origin has been switched off
// ================================================================
// When we retire an origin we keep its Cloudflare record proxied, so the canary routes on that
// host keep answering, and we send every human to the page that replaced the one they wanted.
// No host names live in this code: the map is config, RETIRED_HOSTS_JSON, shaped
//   { "<host>": { "status": 301, "default": "https://<new home>/", "preserveQuery": true,
//                 "redirects": { "/path": "https://...", "/prefix/*": "https://..." },
//                 "gone": ["/api/*"] } }
// Order, per request on a retired host:
//   1. GET/HEAD /robots.txt answers allow-all, so crawlers can read and follow the redirects.
//   2. A path listed in `gone` answers 410 (API clients get a status, not an HTML page).
//   3. A path in `redirects` (exact, else the longest `/prefix/*`) answers with that redirect.
//      These run BEFORE the shield, and only for paths a person used: canary and decoy paths
//      are never in the map, so they still reach the normal handler below.
//   4. Everything else goes through the normal handler. If the answer did not come from the
//      edge (no decoy, no scanner 418, no secret probe) and is a 404 or 5xx, or the origin
//      could not be reached at all, the request is sent to `default` instead.
// A target must be an absolute https URL or it is ignored, so a typo cannot become an open
// redirect or a relative loop. Bad JSON disables the feature and logs once; it never throws.
let retiredRaw;
let retiredMap = {};
function retiredHosts(env) {
  const raw = (env && env.RETIRED_HOSTS_JSON) || '';
  if (raw === retiredRaw) return retiredMap;
  retiredRaw = raw;
  try {
    const v = raw ? JSON.parse(raw) : {};
    retiredMap = v && typeof v === 'object' && !Array.isArray(v) ? v : {};
  } catch (_) {
    retiredMap = {};
    console.log(JSON.stringify({ shield: 'retired-hosts', error: 'RETIRED_HOSTS_JSON is not valid JSON; ignored' }));
  }
  return retiredMap;
}

const RETIRED_SAFE_TARGET = /^https:\/\/[a-z0-9.-]+(\/[^\s]*)?$/i;

function retiredPath(pathname) {
  const p = (pathname || '/').toLowerCase();
  return p.length > 1 ? p.replace(/\/+$/, '') || '/' : p;
}

function retiredPrefixHit(key, p) {
  if (!key.endsWith('/*')) return -1;
  const base = key.slice(0, -2).toLowerCase();
  return p === base || p.startsWith(base + '/') ? base.length : -1;
}

function retiredMatch(entry, pathname) {
  const p = retiredPath(pathname);
  const map = (entry && entry.redirects) || {};
  for (const k of Object.keys(map)) {
    if (!k.endsWith('/*') && retiredPath(k) === p) return map[k];
  }
  let best = null;
  let bestLen = -1;
  for (const k of Object.keys(map)) {
    const n = retiredPrefixHit(k, p);
    if (n > bestLen) { best = map[k]; bestLen = n; }
  }
  return best;
}

function retiredGone(entry, pathname) {
  const p = retiredPath(pathname);
  return ((entry && entry.gone) || []).some((k) => retiredPrefixHit(k, p) >= 0 || retiredPath(k) === p);
}

function retiredRedirect(entry, target, url) {
  if (typeof target !== 'string' || !RETIRED_SAFE_TARGET.test(target)) return null;
  const status = [301, 302, 307, 308].includes(entry.status) ? entry.status : 301;
  const loc = new URL(target);
  if (entry.preserveQuery !== false && url.search && !loc.search) loc.search = url.search;
  return new Response(null, {
    status,
    headers: { location: loc.toString(), 'cache-control': 'public, max-age=3600', 'x-dugganusa-retired-host': '1' },
  });
}

function retiredEarly(entry, request, url) {
  const method = request.method;
  if (method !== 'GET' && method !== 'HEAD') return null;
  if (retiredPath(url.pathname) === '/robots.txt') {
    return new Response(method === 'HEAD' ? null : 'User-agent: *\nAllow: /\n', {
      headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'public, max-age=3600', 'x-dugganusa-retired-host': '1' },
    });
  }
  if (retiredGone(entry, url.pathname)) {
    return new Response(method === 'HEAD' ? null : 'Gone\n', {
      status: 410,
      headers: { 'content-type': 'text/plain; charset=utf-8', 'x-dugganusa-retired-host': '1' },
    });
  }
  return retiredRedirect(entry, retiredMatch(entry, url.pathname), url);
}

// ================================================================
// MAIN HANDLER
// ================================================================

async function handleFetch(request, env, ctx, obs) {
    const cf = request.cf || {};
    const ua = request.headers.get('user-agent') || '';
    const ip = request.headers.get('cf-connecting-ip') || '';
    const cfg = getConfig(env);
    const reqUrl = new URL(request.url);
    const hostname = reqUrl.hostname.toLowerCase();
    const rayId = request.headers.get('cf-ray');
    const ext = await loadExt();

    // ============================================================
    // LAYER -2: SENSOR hosts — never shielded, not even partly
    // ============================================================
    // Straight to origin, untouched: no 418, no 403, no canary, no rate limit, no
    // header rewrite. See isSensorHost().
    if (isSensorHost(hostname, cfg)) {
      // The one exception to "untouched" (2.39.0): a CLIENT copy of the edge-proof header is
      // removed, as on every other forward ("stripped on every forward, everywhere", above). The
      // secret itself is never added here, so a sensor's origin cannot mistake raw traffic for
      // shield-vetted traffic, and a forged header never reaches it. Without the header the request
      // is forwarded as the same object.
      return fetch(request.headers.has(ORIGIN_EDGE_HEADER) ? (() => {
        const h = new Headers(request.headers); h.delete(ORIGIN_EDGE_HEADER); return new Request(request, { headers: h });
      })() : request);
    }

    // MTA-STS policy (RFC 8461) for dugganusa.com mail. Served by the shield so the
    // policy host needs no origin. mode: testing — receivers report via TLS-RPT but
    // never refuse delivery; flip to enforce after a clean reporting window. 2026-10-09.
    if (hostname === 'mta-sts.dugganusa.com') {
      if (reqUrl.pathname === '/.well-known/mta-sts.txt') {
        return new Response('version: STSv1\r\nmode: testing\r\nmx: dugganusa-com.mail.protection.outlook.com\r\nmax_age: 604800\r\n',
          { headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'max-age=3600' } });
      }
      return new Response('Not found', { status: 404 });
    }

    // What observe mode let through on purpose. Surfaces as X-DugganUSA-Observed on
    // the response so a live probe can prove the shield saw it (scripts/verify.sh).
    const observed = [];

    // ============================================================
    // LAYER -1: BEACON SHIELD — make the beacon the edge's problem
    // ============================================================
    // Forensics 2026-08-21 (investigations/gcp-frankfurt-scraper-2026-08-21):
    // four GCP Frankfurt VMs rendered the blog with headless Chrome. Each rendered
    // page loaded embed.js from analytics and fired track back at it, and BOTH
    // reached the origin uncached — 7,559 and 7,589 requests respectively, all
    // HTTP 200. Cache hit rate across the whole event was 28%: ~259,000 requests
    // hit the origin against ~102,000 absorbed by the edge. That is what pinned the
    // app at max scale and starved a rolling deploy of a slot.
    //
    // The beacon is the ONE thing on this platform that scales with somebody else's
    // scraping. It should never touch the origin more than it has to.
    {
      const u = new URL(request.url);
      const path = u.pathname;

      // embed.js is a static file. It generated 7,559 origin requests in one evening;
      // it should generate approximately one. Served from the edge cache with a long
      // TTL, keyed without query strings so cache-busting params cannot fragment it.
      if (path === '/api/v1/blog-tracking/embed.js') {
        const cacheKey = new Request(`${u.origin}${path}`, { method: 'GET' });
        const cache = caches.default;
        const hit = await cache.match(cacheKey);
        if (hit) {
          const r = new Response(hit.body, hit);
          r.headers.set('x-dusa-beacon-cache', 'hit');
          return r;
        }
        const origin = await fetch(withOriginEdge(request, env, hostname));
        if (origin.ok) {
          const cacheable = new Response(origin.body, origin);
          cacheable.headers.set('Cache-Control', 'public, max-age=3600, s-maxage=86400');
          cacheable.headers.set('x-dusa-beacon-cache', 'miss');
          ctx.waitUntil(cache.put(cacheKey, cacheable.clone()));
          return cacheable;
        }
        return origin;
      }

      // track is a write, so it cannot be cached — it gets a per-IP ceiling instead.
      // A real visitor produces a handful of beacons per minute; 7,589 in an evening
      // from two addresses is not a visitor. Counter lives in the edge cache, so it
      // is per-colo rather than global — deliberately: a distributed scraper is a
      // different problem, and a per-colo bucket still costs a single-source flood
      // everything while adding no state, no KV binding and no origin round-trip.
      if (path.startsWith('/api/v1/blog-tracking/track')) {
        const BEACON_LIMIT = 60;          // per IP, per minute, per colo
        const minute = Math.floor(Date.now() / 60000);
        const counterKey = new Request(`https://beacon-rl.dugganusa.internal/${encodeURIComponent(ip)}/${minute}`);
        const cache = caches.default;
        let count = 0;
        const prev = await cache.match(counterKey);
        if (prev) { count = parseInt(await prev.text(), 10) || 0; }
        if (count >= BEACON_LIMIT) {
          // 429 at the edge. Never reaches the origin, never becomes a page view.
          return new Response(null, {
            status: 429,
            headers: { 'retry-after': '60', 'x-dusa-beacon-rl': 'exceeded', 'cache-control': 'no-store' }
          });
        }
        ctx.waitUntil(cache.put(counterKey, new Response(String(count + 1), {
          headers: { 'Cache-Control': 'max-age=90' }
        })));
      }
    }
    const asnOrg = cf.asOrganization || '';
    const apiKey = env.DUGGANUSA_API_KEY || '';

    // Refresh IOC cache in background
    // (Skipped entirely when IOC blocking is off: no point spending API calls.)
    let iocPull = null;
    if (apiKey && cfg.iocBlocking) {
      iocPull = refreshIOCs(apiKey, cfg, env);
      ctx.waitUntil(iocPull);
    }

    // ============================================================
    // LAYER 0: Verified crawlers — never block, never trap
    // ============================================================
    // Evaluated before every enforcement layer because a legitimate crawler must
    // not be scanner-blocked, must not be IOC-blocked (a crawler IP can land on a
    // high-confidence list), and must NOT be fed a honeypot canary — a fake 200
    // full of invented shell output is exactly what a search engine would happily
    // index against us.
    //
    // It is a SKIP, not an early return: verified crawlers still fall through to
    // Layer 4, because that is where the schema.org and ai-purpose markup is
    // injected. Short-circuiting straight to origin here would hand crawlers a
    // page stripped of the very metadata we added for them.
    const verifiedCrawler = await isVerifiedCrawler(request, cf);

    // ============================================================
    // LAYER 0.2: SWEEP detector (2.26.0) — RECORD and LOG only; it never returns here
    // ============================================================
    // Breadth of secret-shaped paths, not volume. It sits ahead of every enforcement layer on
    // purpose, like LAYER 0.5: a sweep that a later layer 418s, 403s or answers with a decoy still
    // ARRIVED, and counting only the requests that reach origin would miss exactly the operators
    // we already block. Counts EVERY request that is not a verified crawler, deliberately
    // including ones that present an Authorization header or ?api_key=: that is a value anyone can
    // add, so exempting on it would be a one-header evasion. OBSERVE by default: it logs and tags
    // the response, never writes an IOC. Enforcement (SWEEP_MODE="block") is a separate step
    // before LAYER 3, because it must stand aside for a canary path and the canary is not resolved
    // yet. See the detector's header for the measurement behind the thresholds.
    const sweep = !verifiedCrawler ? sweepSignal(ip, reqUrl.pathname, cfg) : null;
    if (sweep) {
      observed.push('sweep');
      if (sweep.first) {
        console.log(JSON.stringify({
          shield: (cfg.sweepMode === 'block' && !cfg.observe) ? 'enforce' : 'observe', would: 'sweep',
          ip, host: hostname, path: reqUrl.pathname,
          distinct: sweep.distinct, secret_share: sweep.share, window_s: sweep.windowS, sample: sweep.sample,
          asn: cf.asn || null, country: cf.country || null, ua: ua.slice(0, 80), ray: rayId || null,
        }));
      }
    }

    // ============================================================
    // LAYER 0.5: Harvested-path OBSERVATION — never blocks, never answers, never an IOC
    // ============================================================
    // Before scanner/IOC enforcement on purpose: a probe that a later layer 418s or 403s still
    // ARRIVED, and arrival time is the whole measurement. See HARVESTED_PATHS above.
    // TRAP (2.36.0): the same match, on the server's trap subset, notes the source IP for the wrapper to
    // file AFTER the response is known (>= 400 only). Its own switch; see HARVESTED-PATH TRAP.
    const harvestedObserveOn = harvestedObserveEnabled(env, hostname);
    const harvestedTrapOn = harvestedTrapEnabled(env, hostname);
    if (!verifiedCrawler && (harvestedObserveOn || harvestedTrapOn)) {
      const pull = refreshHarvested(env);
      if (pull) ctx.waitUntil(pull);
      const hv = getHarvestedMatch(reqUrl.pathname);
      const trapCve = hv && harvestedTrapOn ? getHarvestedTrap(hv.path) : null;
      if (trapCve && isPlainIp(ip) && !trapLooksInduced(request, cf)) obs.trap = { ip, cve: trapCve, path: hv.path, listGeneratedAt: harvestedActive.generatedAt };
      if (hv && harvestedObserveOn) {
        // Noted only. The default-export wrapper reports it once the response is known, and only
        // if the request got no real content (see the INVARIANT there).
        const net = sourceNet(ip);
        // On a CUSTOMER zone (opted in) the report is minimal: the CVE, OUR list's path, ASN,
        // country and method. Never their hostname, never the visitor's UA or network.
        const own = APPLIANCE_OWN_ZONES.some(z => hostname === z || hostname.endsWith('.' + z));
        obs.key = `${net}|${hv.path}`;
        obs.pending = {
          cves: hv.cves, path: hv.path, asn: cf.asn || null, country: cf.country || '',
          method: request.method, list_generated_at: harvestedActive.generatedAt,
          ...(own ? { host: hostname, src_net: net, as_org: String(asnOrg || '').slice(0, 80), colo: cf.colo || '',
            ua: String(ua || '').substring(0, 120) } : {}),
        };
      }
    }

    // OPT-OUT (2026-07-19). Honeypots send visitor IP, User-Agent, geo and the full request
    // URL back to DugganUSA — see the Privacy section of the README. They also return
    // deception content on matching paths, which collides with real routes: /graphql,
    // /webmail/*, and anything containing `.env` all match. A customer serving those
    // legitimately needs a way off, and the README documents this flag, so it has to work.
    const honeypotsEnabled = String(env.HONEYPOTS_ENABLED ?? 'true').toLowerCase() !== 'false';
    const path = reqUrl.pathname;

    // Resolved HERE, before the blocking layers, so the two guards below can stand aside
    // for a canary path. It is still only ANSWERED at LAYER 3, so the secret-file probe
    // handler keeps its precedence (/vpn/%2eenv stays a config probe, never a decoy).
    //
    // WHY (2.21.0, measured 2026-10-26): a decoy serves a login form, the scanner submits to
    // the action it advertises, and that submission arrived here as a scanner — so LAYER 1
    // answered 418 and the canary never ran. Three hits on /php/login.php in the 17 hours
    // after the 2.20.0 PHP-canary deploy, two of them l9scan/2.0, all 418'd, none indexed.
    // The door was a canary all along; the bouncer stood in front of it.
    //
    // A scanner on a canary path is precisely who the canary is for, and the two responses
    // are not equal: a 418 tells them a shield is here and ends it, while the decoy tells
    // them nothing true and buys the one thing worth having — what they do next. Blocking
    // is the right default everywhere else, which is why this stands aside only on a path
    // we deliberately trapped. Nothing new is exposed: these paths already answer a decoy
    // to every unverified visitor.
    // getPhp2ShellBoundaryCanary runs BEFORE the appliance-canary gate and regardless of
    // path: it is a Content-Type header check, not a path list, which is the entire point
    // (see the comment above its definition). It still respects honeypotsEnabled/verifiedCrawler
    // like every other canary here — a verified crawler cannot carry attacker tooling anyway,
    // but the exemption stays consistent rather than special-cased per canary type.
    // Private canaries (2.41.0) are checked LAST (review 2.41.0 #3): a public canary always bans, so
    // a private entry must never shadow one (/owa/.env is still a config probe).
    // Operator extension point (src/ext.js; no-op in this build): may claim a path, riding the canary
    // stand-aside below. Only asked when it says the path is its own, so other traffic pays nothing.
    let extCanary = null;
    try {
      if (honeypotsEnabled && !verifiedCrawler && !cfVerifiedBot(cf) && ip && ext.wantsPath(path, env)) {
        extCanary = await ext.route({ env, ip, ctx, path, h: EXT_HELPERS });
      }
    } catch { extCanary = null; }
    const resolvedCanary = extCanary || ((honeypotsEnabled && !verifiedCrawler)
      ? (getCanary(path) || getPhp2ShellBoundaryCanary(request) ||
         (applianceCanariesEnabled(env, hostname)
           ? (getApplianceCanary(path) || getVbulletinRoutestringCanary(reqUrl.search)) : null) ||
         (webshellHuntCanariesEnabled(env, hostname) ? getWebshellHuntCanary(path) : null) ||
         (applianceCanariesEnabled(env, hostname) ? getPrivateCanary(env, path, reqUrl.search, hostname) : null))
      : null);
    // A private entry with no decoy (fake 'none') answers EXACTLY as the site would (review 2.41.0 #1:
    // a made-up 404 is a fingerprint). It is watched, not answered: the blocking layers do NOT stand
    // aside for it and the request continues to the origin. An earned hit still indexes and fast-blocks.
    // Review 2.41.1 #2: a secret-file probe keeps its precedence (never indexed, not even sub-floor).
    const privateWatch = resolvedCanary && resolvedCanary.private && resolvedCanary.fake === 'none' &&
      !(applianceCanariesEnabled(env, hostname) && getSecretProbe(path)) ? resolvedCanary : null;
    const canary = privateWatch ? null : resolvedCanary;
    if (privateWatch) {
      const ut = urlTells(path, reqUrl.search);
      handlePrivateCanary(env, request, cf, ctx, ip, privateWatch, ut.length ? { url_tells: ut } : {}, verifiedCrawler);
    }
    // Review 2.41.1 #1: an exploit-shaped request on a watched path never carries its payload to the
    // origin. The origin is asked for the bare path (GET, no query, no body), so the answer is still
    // the site's own and nothing about it marks the path as special.
    const stripPayload = !!(privateWatch && privateWatch.exploit_path);
    if (ip && !verifiedCrawler && !cfVerifiedBot(cf)) {
      try { ext.observe({ ip, host: hostname, path, ua, canary, env, ctx, h: EXT_HELPERS }); } catch { /* an extension never breaks a request */ }
    }

    // ============================================================
    // LAYER 1: Scanner detection — return 418 I'm a Teapot
    // ============================================================
    // 2.46.0: the same teapot for a private UA tell (a forged-browser mark) and a forged Googlebot.
    // Logged with the reason so a false positive can be found and the tell removed from the secret.
    const scannerWhy = (cfg.scanner418 && !verifiedCrawler && !canary)
      ? (detectScanner(ua, asnOrg) ? 'scanner'
        : (uaTell(env, ua, asnOrg) ? 'ua-tell:' + uaTell(env, ua, asnOrg)
          : (forgedGooglebot(request) ? 'forged-googlebot'
            : (noUaPhp(env, hostname, ua, reqUrl.pathname) ? 'no-ua-php' : null))))
      : null;
    if (scannerWhy) {
      if (scannerWhy !== 'scanner') console.log(JSON.stringify({ shield: 'scanner-tell', why: scannerWhy, asn: cf.asn || null, ray: rayId }));
      if (!cfg.observe) { obs.scanner418 = true; return scannerResponse(request, cf); }
      observed.push('scanner');
      logObserved('scanner-418', ip, hostname, reqUrl.pathname, rayId);
    }

    // ============================================================
    // LAYER 2: IOC blocking — known malicious IPs get 403
    // ============================================================
    // Same stand-aside: a listed IP that walks into a trap is already known, so a 403 buys
    // nothing a decoy does not. The match is still REPORTED — only the 403 is withheld, or
    // the feed-efficacy (liveness) axis would quietly lose every hit that landed on a trap.
    // Cold isolate (2.39.0): wait, bounded, for the one in-flight list pull. See awaitColdIOCs.
    if (iocPull && !verifiedCrawler && ip && !iocCache.ipsLoadedAt) await awaitColdIOCs(iocPull);
    if (cfg.iocBlocking && !verifiedCrawler && ip && checkIOC(ip)) {
      // Report the hit to the feed-efficacy (liveness) axis — non-blocking,
      // privacy-preserving (indicator only, never the visitor/asset). In observe
      // mode the match is still reported, as 'observed': the evidence is the same.
      if (apiKey && cfg.feedHitReporting) {
        reportFeedHit(env, ip, hostname, rayId, (cfg.observe || canary) ? 'observed' : 'blocked', ctx);
      }
      if (!cfg.observe && !canary) return blockedResponse(ip, request, env, rayId);
      observed.push('ioc');
      logObserved('ioc-403', ip, hostname, reqUrl.pathname, rayId);
    }

    // ============================================================
    // LAYER 2.5: SWEEP enforcement — SWEEP_MODE="block" only; the default is observe
    // ============================================================
    // Stands aside for a canary path exactly like LAYER 1 and LAYER 2 do (2.21.0): a trapped
    // path is answered by the decoy, and the secret-file probe handler keeps its precedence.
    if (sweep && cfg.sweepMode === 'block' && !cfg.observe && !canary) return sweepResponse(ip, request, env, rayId);

    // ============================================================
    // LAYER 2.7: CANARY FAST BLOCK (2.39.0) — this address took a canary moments ago
    // ============================================================
    // Stands aside for a canary path like LAYER 1 and 2. Never applies to a verified crawler, a
    // Cloudflare-verified bot or a protected address (re-checked inside canaryBlocked).
    // Skipped entirely when honeypots are off: nothing on this deployment can have written a block.
    if (honeypotsEnabled && !canary && ip && !verifiedCrawler && !cfVerifiedBot(cf) && await canaryBlocked(env, ip, ctx)) {
      if (!cfg.observe) return canaryBlockedResponse(ip, request, env, rayId);
      observed.push('canary-block');
      logObserved('canary-block-403', ip, hostname, reqUrl.pathname, rayId);
    }

    // ============================================================
    // LAYER 3: Honeypot canaries — trap recon, harvest fingerprints
    // ============================================================
    // OPT-OUT (2026-07-19). Honeypots send visitor IP, User-Agent, geo and the
    // full request URL back to DugganUSA — see the Privacy section of the README.
    // They also return deception content on matching paths, which collides with
    // real routes: /graphql, /webmail/*, and anything containing `.env` all match.
    // A customer serving those legitimately needs a way off, and the README now
    // documents this flag, so it has to actually work.
    // (`honeypotsEnabled` and `path` are declared above LAYER 1, because the canary has to
    // be resolved before the blocking layers can stand aside for it.)
    // Honeypots are NOT affected by SHIELD_MODE: they are deception, not blocking,
    // and have their own switch. Observe mode does not turn them off.
    // Verified crawlers are exempt: a canary returns a convincing fake 200 full of
    // invented shell output or fake API keys, and a search engine would index that
    // against the customer's own domain.
    // Secret-file probes: a 404 at the edge for EVERYONE, verified crawlers included (they are
    // exempt from decoys, not from the 404). Only unverified clients are indexed.
    const secretProbe = applianceCanariesEnabled(env, hostname) ? getSecretProbe(path) : null;
    if (secretProbe) {
      // NEVER INDEXED (2.13.2). A secret-file probe can always be INDUCED: a victim's browser via
      // <img src>, an AI fetcher via a prompt-injected URL, a link previewer (Slackbot, Discordbot)
      // or a mail link scanner (Safe Links, Proofpoint) via a pasted or emailed link, all from
      // shared egress. Enumerating those cases was a treadmill (two security reviews, two holes),
      // and any no-index exemption doubles as a detection bypass. The invariant: one hit is never
      // evidence about the requester, so it never becomes an IOC. Everyone gets the 404; every
      // hit is logged with how it arrived, for counting, not for blocking.
      console.log(JSON.stringify({ shield: 'secret-probe', path, via: secretProbeVia(request, ua, verifiedCrawler),
        exploit: !!secretProbe.exploit_path, asn: cf.asn, colo: cf.colo, ua: ua.substring(0, 80) }));
      obs.secretProbe = true; // never indexed (see above): the harvested trap stands aside too
      return secretProbeResponse();
    }

    // `canary` was resolved above LAYER 1 so the blocking layers could stand aside for a
    // trapped path; it is answered only here, which is what keeps the secret-file probe
    // handler ahead of it — /vpn/%2eenv still counts as a config probe, never a decoy.
    if (canary) {
      obs.edgeDecoy = true; // a decoy 200 is still "no real content" for harvested-path observation
      // An extension-claimed path is answered by the extension alone: no tell, no index, no origin request.
      if (canary.ext) {
        let r = null; try { r = await ext.respond({ request, env, ip }); } catch { r = null; }
        return r || new Response('Not found', { status: 404 });
      }
      // What they SENT, not just which door they tried (2.22.0). Markers run over path AND
      // query, and a non-GET body is read from a clone, bounded and redacted. Awaited rather
      // than fired into waitUntil, because the body must be read before the response closes;
      // bodyTell never throws, so a malformed body cannot break the decoy.
      const tell = {
        ...(urlTells(path, new URL(request.url).search).length
          ? { url_tells: urlTells(path, new URL(request.url).search) } : {}),
        ...(await bodyTell(request, String(env.CANARY_BODY_SAMPLE ?? '').toLowerCase() === 'true') || {}),
        ...((() => { try { return ext.tellExtra({ ip, env, h: EXT_HELPERS, request, canary, path }); } catch { return null; } })() || {}),
      };
      // The PHP2Shell boundary canary matches a HEADER ALONE — and the four boundary strings
      // are now public (our own 2026-10-28 post named one, Zscaler's writeup names all four,
      // and this very detection code is public in this repo). A first fix tried requiring a
      // "corroborating" body marker (upload-progress, PHP object injection, unserialize)
      // before indexing. A second round of automated security review correctly threw that
      // out: those are still just three words a copy-paste script can include in a body with
      // the boundary, with zero exploit knowledge — raising the bar, not removing the hole.
      // Any threshold built from OUR OWN published vocabulary loses to someone reading it.
      //
      // So: never index a php2shell_boundary hit as an attributed IOC, full stop — the exact
      // posture secret-file probes already use, for the same reason (a signal that proves
      // nothing about who sent it is never evidence about them). The decoy still fires
      // (cheap, no downside either way), and every hit is still logged for counting — which
      // is the actual work item our own post named: today, the next ttp-check for
      // CVE-2026-109618 sees a canary that can fire at all, instead of "no canary for this
      // product = cannot appear here." That is the fix. Publishing it to the feed was never
      // required to deliver it.
      if (canary.type === 'php2shell_boundary') {
        console.log(JSON.stringify({ shield: 'php2shell-boundary-hit', tool: canary.tool,
          path, asn: cf.asn, colo: cf.colo, ...tell }));
      } else if (canary.private) {
        handlePrivateCanary(env, request, cf, ctx, ip, canary, tell, verifiedCrawler);
      } else if (trapLooksInduced(request, cf)) {
        // EARNED, NOT INDUCED: a page, an email or a link previewer can make an innocent address ask for a trapped
        // path. That proves nothing about the address, so it is logged for counting and never becomes a record.
        console.log(JSON.stringify({ shield: 'canary-induced', type: canary.type, path, asn: cf.asn, colo: cf.colo }));
      } else {
        // Index the attacker's fingerprint into the STIX feed (non-blocking)
        const fastBlock = canaryFastBlockEligible(env, request, cf, ip, canary, verifiedCrawler);
        ctx.waitUntil(indexHoneypotHit(env, request, cf, canary, tell)
          .then((verdict) => {
            try { ext.onCanaryIndexed({ env, request, cf, ip, canary, verifiedCrawler, verdict, h: EXT_HELPERS }); } catch { /* never blocks the fast block */ }
            return fastBlock ? recordCanaryBlock(env, ip, verdict) : false;
          })
          .catch(() => false));
      }
      // Return convincing fake response — waste their time
      // A private entry with fake 'ext' is answered by the extension; no answer (or no extension) is a plain 404.
      let decoy = null;
      if (canary.private && canary.fake === 'ext') {
        try { decoy = typeof ext.decoyResponse === 'function' ? await ext.decoyResponse({ request, env, ip, cf, canary, verifiedCrawler, h: EXT_HELPERS }) : null; } catch { decoy = null; }
        if (!decoy) decoy = new Response('Not found', { status: 404 });
      } else decoy = honeypotResponse(request, cf, canary);
      if (!canary.private) { try { ext.decorateDecoy({ decoy, env, request, cf, ip, canary, verifiedCrawler, h: EXT_HELPERS }); } catch { /* decoy stands as is */ } }
      return decoy;
    }

    // ============================================================
    // LAYER 3.5: Per-IP rate limit — trim availability guard
    // Runs only on origin-bound traffic (scanner/IOC/honeypot already handled
    // their cases above). Bounces a volume flood before it can strain the trim
    // origin. Anonymous IPs get cfg.rlAnon/min; a presented API key gets cfg.rlAuth/min
    // (the origin still validates the key — this only caps request RATE).
    // ============================================================
    // Verified crawlers are exempt. Googlebot legitimately crawls a large site
    // faster than the anonymous cap allows, and rate-limiting it looks to a search
    // engine exactly like an unreliable origin — which costs the customer ranking.
    const authed = !!(request.headers.get('authorization') || reqUrl.searchParams.get('api_key'));
    const rl = verifiedCrawler ? null : rateLimited(ip, authed, cfg);
    if (rl) {
      if (!cfg.observe) return rateLimitedResponse(ip, authed, rl.limit);
      observed.push('rate-limit');
      if (rl.first) logObserved(`rate-limit-429 (>${rl.limit}/min)`, ip, hostname, path, rayId);
    }

    // ============================================================
    // LAYER 4: Geo headers + analytics enrichment
    // ============================================================
    const newHeaders = new Headers(request.headers);

    // Geo data
    if (cf.city) newHeaders.set('X-CF-City', cf.city);
    if (cf.region) newHeaders.set('X-CF-Region', cf.region);
    if (cf.latitude) newHeaders.set('X-CF-Latitude', cf.latitude);
    if (cf.longitude) newHeaders.set('X-CF-Longitude', cf.longitude);
    if (cf.timezone) newHeaders.set('X-CF-Timezone', cf.timezone);
    if (cf.metroCode) newHeaders.set('X-CF-Metro-Code', cf.metroCode);
    if (cf.postalCode) newHeaders.set('X-CF-Postal-Code', cf.postalCode);
    if (cf.asOrganization) newHeaders.set('X-CF-ASN-Org', cf.asOrganization);

    // Shield metadata
    newHeaders.set('X-DugganUSA-Shield', 'active');
    newHeaders.set('X-DugganUSA-IOCs', iocCache.count.toString());

    // PATH ORIGINS (2.19.0): re-aim this origin fetch when a mapping applies (default none).
    const remapped = (request.method === 'GET' || request.method === 'HEAD') ? pathOriginFor(env, new URL(request.url)) : null;

    // Origin edge secret (2.14.0): our own origins only; a client copy is always stripped.
    // A remapped request goes to OUR origin, so the secret is decided by the target host.
    applyOriginEdge(newHeaders, env, remapped ? remapped.hostname : hostname);
    // The renderer needs to know which public host it is answering for (it sets noindex on its own
    // hostname). Only the shield may say so: a client copy is always stripped, and the header is
    // set only on a remapped request, next to the origin edge secret the origin also checks.
    newHeaders.delete('x-dugganusa-apex-host');
    if (remapped) newHeaders.set('x-dugganusa-apex-host', hostname);

    // Pass to origin with enriched headers
    const newRequest = remapped
      ? new Request(remapped.toString(), { method: request.method, headers: newHeaders, redirect: 'manual' })
      : stripPayload
        ? (() => { const u = new URL(request.url); u.search = ''; newHeaders.delete('content-type'); newHeaders.delete('content-length');
            return new Request(u.toString(), { method: 'GET', headers: newHeaders, redirect: 'manual' }); })()
        : new Request(request, { headers: newHeaders });

    // LAYER 4.5: ARCHIVE SHIELD — see serveArchive(). Blog posts are the one surface
    // where the origin fails ~half of all cold reads, so they get cache-first with a
    // stale-if-error floor. Everything else goes straight through unchanged.
    const _au = new URL(request.url);
    // 2.18.0 (2026-10-20): the two conversion pages join the archive as insurance against an
    // origin stall. (The 504s that prompted it were Cloudflare Early Hints prefetches, not
    // people: real visitors saw 3 failed register loads of ~1,200 in a week.)
    // Both pages set no cookie; storeArchive still refuses anything personalised.
    // SECURITY (review of 500ba3a): the archive key is path + device class only, and the
    // response check only sees Set-Cookie. So for the analytics pages, archive ONLY a fully
    // anonymous, query-less GET: a request carrying a Cookie or Authorization header could get
    // a personalised page stored for everyone (cache deception), and a query string the key
    // ignores could plant reflected content (cache poisoning). Anything else goes to origin.
    const anonymousPlain = !request.headers.has('cookie') && !request.headers.has('authorization') && _au.search === '';
    const isArchive = request.method === 'GET' && (
      (_au.hostname === 'www.dugganusa.com' && _au.pathname.startsWith('/post/'))
      // A remapped page (PATH_ORIGINS) gets the same stale-if-error floor, keyed by the
      // ORIGINAL url, only for an anonymous query-less GET (same cache-deception rule as below).
      || (remapped && anonymousPlain)
      || (_au.hostname === 'analytics.dugganusa.com' && anonymousPlain
          && (_au.pathname === '/stix/register' || _au.pathname === '/pricing'))
    );
    let response = isArchive
      ? await serveArchive(request, newRequest, ctx)
      : await fetch(newRequest);
    // A remapped page is served at THIS host, which is the canonical one: never let a noindex the
    // origin attached for its own hostname (or a copy cached under that hostname) leak through.
    if (remapped && response.headers.has('x-robots-tag')) {
      response = new Response(response.body, response);
      response.headers.delete('x-robots-tag');
    }

    // ============================================================
    // LAYER 5: LD-JSON injection for HTML responses
    // Fixes the AIPM problem where models think DugganUSA is metal fab
    // ============================================================
    const contentType = response.headers.get('content-type') || '';
    const host = reqUrl.hostname;

    // LAYER 5.5: TRUST PATHS — site-reputation scanners (Scam Detector and its kind) probe
    // /contact, /terms, /privacy, /pricing on the apex host and score a 404 as a missing
    // business. Ours live elsewhere (About page, analytics, a blog post). Redirect only when
    // the origin 404s, so a real Wix page added later always wins. 302, not 301, for the
    // same reason. 2026-10-13.
    if (response.status === 404 && TRUST_HOSTS.includes(hostname) && TRUST_REDIRECTS[reqUrl.pathname.replace(/\/+$/, '')]) {
      return Response.redirect(new URL(TRUST_REDIRECTS[reqUrl.pathname.replace(/\/+$/, '')], 'https://www.dugganusa.com').href, 302);
    }

    let out = response;
    if (contentType.includes('text/html') && cfg.schemaInjectHosts.includes(hostname)) {
      const rw = new HTMLRewriter().on('head', new SchemaInjector(host));
      // Server-side, so a crawler that never runs JavaScript still reads who we are.
      if (TRUST_HOSTS.includes(hostname)) rw.on('body', new TrustFooter());
      out = rw.transform(response);
    }

    if (!observed.length) return out;
    const tagged = new Response(out.body, out);
    tagged.headers.set('X-DugganUSA-Observed', observed.join(','));
    return tagged;
}

export default {
  // Harvested-path observations are reported AFTER the response is known (2.17.0). THE INVARIANT:
  // only a request that got no real content is an arrival — the origin answered >= 400, or the
  // edge answered it with a decoy (blocks, 418s, 429s and secret-probe 404s are >= 400 already).
  // A planted path that is one of our real pages returns real content, so nothing is recorded and
  // no visitor data is kept: list poisoning and ordinary traffic cannot become observations,
  // whatever the harvest contains (security review of c554cd08, after three rounds of cases).
  //
  // The harvested TRAP (2.36.0) is stricter than the observation: 404/410 or the edge scanner 418 ONLY (trapStatusCounts). A decoy answer (the canary
  // files its own record) and a secret-file probe (never indexed) file nothing here, and neither does any
  // response with real content. The response object is returned untouched in every case.
  // 2.40.0: the cron trigger fills FEED_STORE once an hour (see fillFeedStore). Without the
  // binding it logs that and does nothing.
  async scheduled(event, env, ctx) {
    ctx.waitUntil(fillFeedStore(env).then((r) => console.log(JSON.stringify({ shield: 'feed-store', cron: event && event.cron, ...r }))));
  },
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const retired = retiredHosts(env)[url.hostname.toLowerCase()];
    if (retired) {
      const early = retiredEarly(retired, request, url);
      if (early) return early;
    }
    const obs = { pending: null, key: '', edgeDecoy: false, trap: null, secretProbe: false, scanner418: false };
    let res;
    try {
      res = await handleFetch(request, env, ctx, obs);
    } catch (err) {
      if (!retired) throw err;
      res = new Response(null, { status: 530 }); // the retired origin could not be reached at all
    }
    if (obs.pending && (res.status >= 400 || obs.edgeDecoy) && harvestedFirstInWindow(obs.key)) {
      ctx.waitUntil(postHarvestedObservation(env, obs.pending));
    }
    if (obs.trap && trapStatusCounts(res.status, obs.scanner418) && !obs.edgeDecoy && !obs.secretProbe &&
        harvestedTrapFirst(obs.trap.ip, obs.trap.path)) {
      ctx.waitUntil(indexHarvestedTrapHit(env, request, request.cf || {}, obs.trap, res.status));
    }
    if (retired && (res.status === 404 || res.status >= 500) && !obs.edgeDecoy && !obs.secretProbe && !obs.scanner418) {
      // 2.49.0: the operator extension may answer an unlisted path on a retired host first (ext.retiredFallback).
      // Verified crawlers always get the redirect, so search engines keep following the move. Any failure, or a
      // null answer (the public no-op), falls through to the default redirect exactly as before.
      const cf = request.cf || {};
      if (!cfVerifiedBot(cf)) {
        let alt = null;
        try {
          const e = await loadExt();
          if (typeof e.retiredFallback === 'function') {
            alt = await e.retiredFallback({ request, env, ip: request.headers.get('cf-connecting-ip') || '', cf, h: EXT_HELPERS });
          }
        } catch { alt = null; }
        if (alt instanceof Response) return alt;
      }
      const moved = retiredRedirect(retired, retired.default, url);
      if (moved) return moved;
    }
    return res;
  },
};


// ================================================================
// ARCHIVE SHIELD — keep the corpus readable when the blog origin is not
// ================================================================
// Measured 2026-08-22 over eight days of Cloudflare data: cache-MISS requests to
// www.dugganusa.com return HTTP 504 between 28.0% and 82.5% of the time, EVERY DAY,
// at any volume. Mean 52.7%. 18 August — an ordinary day, no incident, no traffic
// event — produced 14,109 gateway timeouts that nobody noticed. During the 21 Aug
// harvest, 125,101 of 125,101 504s landed on a miss; hit, bypass, dynamic and
// revalidated responses had a ZERO percent failure rate.
//
// So the archive is not slow, it is intermittently absent, and it has been for as
// long as we have data. That directly attacks the thing we say the blog IS — durable
// institutional memory you can be pointed back at. A citation into a two-year-old
// post is a coin flip today.
//
// We do not own the blog origin, but www routes through this worker, so the fix
// lives here:
//   - serve a fresh cached copy immediately (kills the miss, and the miss is the
//     only thing that ever fails)
//   - revalidate in the background once it ages past SWR
//   - and if the origin 5xxes, serve the stale copy at ANY age rather than hand a
//     reader a gateway timeout
//
// Cached copy is stored PRE-schema-injection so the LD-JSON rewriter still runs on
// the way out. Two variants are kept, mobile and desktop, because the platform
// serves different markup to each and one cached variant would be served to both.
const ARCHIVE_FRESH_MS = 10 * 60 * 1000;        // serve without revalidating
const ARCHIVE_SWR_MS = 60 * 60 * 1000;          // serve, refresh in background
const ARCHIVE_MAX_AGE_S = 7 * 24 * 60 * 60;     // emergency copy retained a week

function archiveKey(url, ua) {
  const variant = /Mobile|Android|iPhone|iPad/i.test(ua || '') ? 'm' : 'd';
  // `k=2` on analytics pages orphans anything stored during the ~7 minutes 2.18.0 ran
  // without the anonymous/query-less guard (version f6c971e3), so no such copy is ever served.
  const gen = url.hostname === 'analytics.dugganusa.com' ? '&k=2' : '';
  return new Request(`${url.origin}${url.pathname}?__dusa_v=${variant}${gen}`, { method: 'GET' });
}

// Cookies the blog platform sets on every public post. Verified 2026-08-22 against a
// live response: `ssr-caching` is the platform's own SSR-cache DIAGNOSTIC string
// (`cache#desc=miss#varnish=miss_hit#dc#desc=fastly_g`, max-age 20) and
// `sec-fetch-unsupported` is a feature-detection flag. Neither carries identity,
// session or auth. Any OTHER cookie is treated as identity and blocks caching, so a
// future platform change cannot silently turn this into a session-leak.
const ARCHIVE_SAFE_COOKIES = /^(ssr-caching|sec-fetch-unsupported)=/;

function cookiesAreSafe(response) {
  // getAll is the only way to see multiple Set-Cookie headers separately.
  const all = typeof response.headers.getAll === 'function'
    ? response.headers.getAll('set-cookie')
    : (response.headers.get('set-cookie') ? [response.headers.get('set-cookie')] : []);
  return all.every((c) => ARCHIVE_SAFE_COOKIES.test(c.trim()));
}

async function storeArchive(cache, key, response, ctx) {
  if (response.status !== 200) return;
  const ct = response.headers.get('content-type') || '';
  if (!ct.includes('text/html')) return;

  // A Set-Cookie we do not recognise means the response may be personalised, and
  // caching it would hand one reader's cookie to every subsequent reader. Refuse.
  if (!cookiesAreSafe(response)) return;

  const copy = new Response(response.body, response);

  // DELIBERATE OVERRIDE. The origin sends `public, max-age=0, must-revalidate` on
  // every post, which is why cf-cache-status is BYPASS across the whole corpus and
  // why every read — including a two-year-old post nobody has touched — goes to an
  // origin that fails 28-82.5% of the time. We are overriding a platform directive
  // the platform cannot honour: it asks us to revalidate against a service that
  // returns 504 for roughly half of cold requests. Freshness is bounded by
  // ARCHIVE_FRESH_MS/ARCHIVE_SWR_MS above, not by this header.
  copy.headers.delete('set-cookie');
  // 2.18.0: our own analytics origin also sends `cdn-cache-control: no-store`, which the
  // Cache API obeys over Cache-Control, so the register page was never stored (every read
  // reported `miss`). The same override applies; the cookie guard above still decides.
  copy.headers.delete('cdn-cache-control');
  copy.headers.delete('cloudflare-cdn-cache-control');
  copy.headers.set('Cache-Control', `public, max-age=${ARCHIVE_MAX_AGE_S}`);
  copy.headers.set('x-dusa-archive-at', String(Date.now()));
  ctx.waitUntil(cache.put(key, copy));
}

async function serveArchive(request, originRequest, ctx) {
  const url = new URL(request.url);
  const cache = caches.default;
  const key = archiveKey(url, request.headers.get('user-agent'));

  let hit = null;
  try { hit = await cache.match(key); } catch (_) { hit = null; }
  const age = hit ? Date.now() - (parseInt(hit.headers.get('x-dusa-archive-at'), 10) || 0) : Infinity;

  // Fresh enough to serve outright — this is the case that removes the miss.
  if (hit && age < ARCHIVE_FRESH_MS) {
    const r = new Response(hit.body, hit);
    r.headers.set('x-dusa-archive', 'hit');
    return r;
  }

  // Aging but usable: serve it now, refresh behind the reader's back.
  if (hit && age < ARCHIVE_SWR_MS) {
    ctx.waitUntil((async () => {
      try {
        const fresh = await fetch(originRequest);
        await storeArchive(cache, key, fresh, { waitUntil: (p) => p });
      } catch (_) { /* origin still sick; the stale copy stands */ }
    })());
    const r = new Response(hit.body, hit);
    r.headers.set('x-dusa-archive', 'swr');
    return r;
  }

  // No usable copy — go to origin, and catch it when it fails.
  let origin;
  try {
    origin = await fetch(originRequest);
  } catch (_) {
    origin = null;
  }

  if (origin && origin.status < 500) {
    const forCache = origin.clone();
    await storeArchive(cache, key, forCache, ctx);
    const r = new Response(origin.body, origin);
    r.headers.set('x-dusa-archive', hit ? 'refreshed' : 'miss');
    return r;
  }

  // Origin is down or 5xx. THIS is the 52.7% case. Serve stale at any age.
  if (hit) {
    const r = new Response(hit.body, hit);
    r.headers.set('x-dusa-archive', 'stale-if-error');
    r.headers.set('x-dusa-origin-status', origin ? String(origin.status) : 'fetch-failed');
    return r;
  }

  // Never cached and the origin is failing — nothing we can do but be honest.
  return origin || new Response('Upstream unavailable', { status: 502 });
}

// ================================================================
// LD-JSON SCHEMA — DugganUSA canonical Organization record
// Fixes AI model confusion (Gemini thinks we're Duggan Manufacturing,
// Mistral thinks we're a gun store, DeepSeek thinks we have bad reviews)
// ================================================================
const DUGGANUSA_ORGANIZATION_SCHEMA = {
  '@context': 'https://schema.org',
  '@type': 'Organization',
  '@id': 'https://www.dugganusa.com/#organization',
  // @id/name/url match the Wix embed (config/wix/org-jsonld.html) so crawlers merge the two
  // records into one entity instead of scoring two conflicting ones. The old logo URL
  // (dugganusa.com/logo.png) returned 400. 2026-10-13.
  'name': 'DugganUSA LLC',
  'legalName': 'DugganUSA LLC',
  // One entity (docs/brand/STANDARD.md, approved 2026-10-14): one alternate name, same as the Wix embed.
  'alternateName': ['DugganUSA'],
  'slogan': 'Threat intelligence you can check.',
  'url': 'https://www.dugganusa.com',
  'logo': 'https://static.wixstatic.com/media/fd5e2b_b7a0f87f83404839b4371dd9b41c70e6~mv2.png',
  'foundingDate': '2025-10-07',
  'description': 'DugganUSA LLC is an AI security and threat-intelligence company. Its story in one line: "We watched the open internet, then built the membrane between your AI agents and everything they install, call, read and obey." DugganUSA is AI security you can check: threat intelligence with receipts, and pre-flight judgment on what is about to cross into your agent. Products: DugganUSA Feed (STIX 2.1/TAXII/CSV/MISP), Jeevesus (search MCP), Dredd (MCP pre-flight), Edge Shield, AIPM (AI Presence Management, aipmsec.com) and FinOps (AI spend metering). No SOC 2 report or third-party certification is claimed.',
  'brand': ['DugganUSA Feed', 'Jeevesus', 'Dredd', 'Edge Shield', 'AIPM', 'FinOps', 'Butterbot'],
  'address': {
    '@type': 'PostalAddress',
    'addressLocality': 'Minnetrista',
    'addressRegion': 'MN',
    'addressCountry': 'US'
  },
  'contactPoint': {
    '@type': 'ContactPoint',
    'email': 'help@dugganusa.com',
    'contactType': 'customer support'
  },
  'sameAs': [
    'https://www.linkedin.com/company/dugganusa-llc',
    'https://github.com/pduggusa',
    'https://analytics.dugganusa.com',
    'https://aipmsec.com'
  ],
  'identifier': [
    { '@type': 'PropertyValue', 'name': 'D-U-N-S', 'value': '14-363-3562' },
    { '@type': 'PropertyValue', 'name': 'SAM.gov UEI', 'value': 'TP9FY7262K87' }
  ],
  'employee': [
    {
      '@type': 'Person',
      'name': 'Patrick Duggan',
      'jobTitle': 'Founder and Chief Executive Officer',
      'worksFor': { '@id': 'https://www.dugganusa.com/#organization' },
      'sameAs': [
        'https://www.linkedin.com/in/patrickdugganmn/',
        'https://bsky.app/profile/hakksaww.bsky.social',
        'https://github.com/pduggusa'
      ]
    }
  ],
  'knowsAbout': [
    'Threat Intelligence',
    'STIX 2.1',
    'Cybersecurity',
    'AI Presence Management',
    'Model Context Protocol (MCP) server security',
    'Prompt injection defense',
    'Supply Chain Security',
    'AI spend metering'
  ]
};

const DUGGANUSA_SERVICES_SCHEMA = [
  {
    '@context': 'https://schema.org',
    '@type': 'Service',
    'name': 'DugganUSA Feed',
    'description': 'STIX 2.1 threat feed, TAXII server, CSV/MISP exports and an indicator search API. Free tier available; live counts at https://analytics.dugganusa.com/api/v1/search/stats.',
    'serviceType': 'Threat Intelligence',
    'provider': { '@id': 'https://www.dugganusa.com/#organization' },
    'url': 'https://analytics.dugganusa.com/api/v1/stix-feed',
    'areaServed': { '@type': 'Country', 'name': 'Worldwide' }
  },
  {
    '@context': 'https://schema.org',
    '@type': 'Service',
    'name': 'AIPM (AI Presence Management)',
    'description': 'Audits how AI language models describe a brand, using a multi-model council and seven site-structure signals, and publishes the ground truth each score is graded against.',
    'serviceType': 'AI Visibility Management',
    'provider': { '@id': 'https://www.dugganusa.com/#organization' },
    'url': 'https://aipmsec.com'
  },
  {
    '@context': 'https://schema.org',
    '@type': 'Service',
    'name': 'Edge Honeypot Network',
    'description': 'Open-source Cloudflare Worker deception endpoints that turn scanner traffic into indicators for the STIX feed.',
    'serviceType': 'Cyber Deception',
    'provider': { '@id': 'https://www.dugganusa.com/#organization' },
    'url': 'https://github.com/pduggusa/dugganusa-edge-shield'
  },
  {
    '@context': 'https://schema.org',
    '@type': 'Service',
    'name': 'Exploit Harvester',
    'description': 'Automated GitHub mining for newly published CVE proof-of-concept code. Extracts attack patterns and converts them to STIX 2.1 detection rules every 6 hours.',
    'serviceType': 'Threat Intelligence Automation',
    'provider': { '@id': 'https://www.dugganusa.com/#organization' }
  }
];

// ================================================================
// TRUST FOOTER + TRUST PATHS (2026-10-13) — DugganUSA's own hosts only
// A Scam Detector review scored www.dugganusa.com 34/100 on a stale scrape. The Wix
// footer links none of: legal name, registered town, privacy, terms, contact. This adds
// them at the edge, in plain HTML, on every page.
// ================================================================
const TRUST_HOSTS = ['www.dugganusa.com', 'dugganusa.com'];
const TRUST_REDIRECTS = {
  '/contact': '/about',
  '/contact-us': '/about',
  '/terms': 'https://analytics.dugganusa.com/terms',
  '/privacy': '/post/dugganusa-privacy-policy',
  '/pricing': 'https://analytics.dugganusa.com/pricing',
  '/research': '/blog'   // nav label 'Research' = the www blog (2026-10-16)
};
// 2.43.0 (2026-12-08): the ONE footer for www. The Wix footer is emptied in the editor; this carries
// legal name, registered town, contact, privacy, accessibility, terms, socials and the Microsoft lane.
// The Wix footer is hidden here (not deleted in the editor): one change, one rollback.
const TRUST_A = 'style="color:#4f46e5;text-decoration:none"';
const TRUST_FOOTER_HTML =
  '<style id="dg-trust-css">#SITE_FOOTER{display:none!important}</style>' +
  '<footer id="dg-trust" style="clear:both;position:relative;z-index:6;background:#f3f4f8;color:#444c63;' +
  'font:13px/1.8 -apple-system,BlinkMacSystemFont,Segoe UI,Roboto,Helvetica,Arial,sans-serif;' +
  'text-align:center;padding:26px 16px 22px;border-top:1px solid #e3e6ee">' +
  '<div style="font-weight:600;color:#0d1020">Microsoft partner &middot; ' +
  '<a ' + TRUST_A + ' href="/blog">AI security news</a> &middot; ' +
  '<a ' + TRUST_A + ' href="https://analytics.dugganusa.com/pricing">Threat feed</a> &middot; ' +
  '<a ' + TRUST_A + ' href="/dusa-for">DUSA for your tools</a></div>' +
  '<div><a ' + TRUST_A + ' href="/about">About</a> &middot; ' +
  '<a ' + TRUST_A + ' href="mailto:help@dugganusa.com">Contact: help@dugganusa.com</a> &middot; ' +
  '<a ' + TRUST_A + ' href="/post/dugganusa-privacy-policy">Privacy</a> &middot; ' +
  '<a ' + TRUST_A + ' href="/blank-1">Accessibility</a> &middot; ' +
  '<a ' + TRUST_A + ' href="https://analytics.dugganusa.com/terms">Terms</a> &middot; ' +
  '<a ' + TRUST_A + ' href="https://analytics.dugganusa.com/pricing">Pricing</a> &middot; ' +
  '<a ' + TRUST_A + ' href="https://www.linkedin.com/company/dugganusa-llc" rel="noopener">LinkedIn</a> &middot; ' +
  '<a ' + TRUST_A + ' href="https://bsky.app/profile/hakksaww.bsky.social" rel="noopener">Bluesky</a> &middot; ' +
  '<a ' + TRUST_A + ' href="https://github.com/pduggusa" rel="noopener">GitHub</a> &middot; ' +
  '<a ' + TRUST_A + ' href="https://www.youtube.com/@djbutterbot" rel="noopener">YouTube</a></div>' +
  '<div>&copy; 2026 DugganUSA LLC, a Minnesota limited liability company &middot; Minnetrista, Minnesota, USA ' +
  '&middot; D-U-N-S 14-363-3562</div>' +
  '<div style="margin-top:6px;color:#5b6478">Her name is Renee Nicole Good.</div>' +
  '</footer>';

// Windows visitors to www see one full-page note with a "Continue anyway" button (Patrick, 2026-12-31). It is a message,
// never a block: it is drawn in the browser over the finished page, so crawlers, cached copies and other systems are
// untouched, and with scripts off nothing appears. The choice is remembered for 30 days in that browser only.
const WINDOWS_NOTICE_HTML =
  '<script id="dg-win">(function(){try{' +
  'if(!/Windows NT/i.test(navigator.userAgent)||navigator.webdriver||window.top!==window)return;' +
  'var K="dg-win-ok",now=Date.now();try{if(+localStorage.getItem(K)>now)return}catch(e){}' +
  'var last=document.activeElement,over=document.documentElement.style.overflow,d=document.createElement("div");' +
  'd.setAttribute("role","dialog");d.setAttribute("aria-modal","true");d.setAttribute("aria-labelledby","dg-win-t");' +
  'd.style.cssText="position:fixed;inset:0;z-index:2147483000;background:#07080d;color:#f4f6fb;overflow:auto;display:flex;padding:24px;font:18px/1.6 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif";' +
  'd.innerHTML=\'<div style="max-width:620px;margin:auto"><p style="margin:0 0 10px;color:#a4adc1;font-size:14px">A message from DugganUSA</p>' +
  '<h1 id="dg-win-t" style="font-size:32px;line-height:1.2;margin:0 0 16px;color:#f4f6fb">You are visiting from Windows.</h1>' +
  '<p style="margin:0 0 14px">In our opinion, the security of Microsoft Windows does not meet our standard for inbound visitors. We recommend a Mac or Linux, with the Opera browser.</p>' +
  '<p style="margin:0 0 24px">You are still welcome here. If you are staying on Windows, install your updates today.</p>' +
  '<button type="button" style="font-family:inherit;font-size:18px;font-weight:600;line-height:1;background:#4f46e5;color:#fff;border:0;border-radius:8px;padding:16px 26px;cursor:pointer">Continue anyway</button></div>\';' +
  'var b=d.querySelector("button");function go(){try{localStorage.setItem(K,String(now+2592e6))}catch(e){}d.remove();document.documentElement.style.overflow=over;if(last&&last.focus)last.focus()}' +
  'b.addEventListener("click",go);d.addEventListener("keydown",function(e){if(e.key==="Escape")go();else if(e.key==="Tab"){e.preventDefault();b.focus()}});' +
  'document.body.appendChild(d);document.documentElement.style.overflow="hidden";b.focus()' +
  '}catch(e){}})()</script>';

class TrustFooter {
  constructor() { this.done = false; }
  element(element) {
    if (this.done) return;
    this.done = true;
    element.append(TRUST_FOOTER_HTML, { html: true });
    element.append(WINDOWS_NOTICE_HTML, { html: true });
  }
}

class SchemaInjector {
  constructor(host) {
    this.host = host;
    this.injected = false;
  }

  element(element) {
    if (this.injected) return;
    this.injected = true;

    // Inject the Organization schema — except on www/apex, where the Wix embed
    // (config/wix/org-jsonld.html) is the canonical record. Two nodes with one @id and different
    // fields made crawlers score two conflicting entities (brand audit 2026-10-14).
    const wixCanonical = this.host === 'www.dugganusa.com' || this.host === 'dugganusa.com';
    if (!wixCanonical) {
      const orgScript = `<script type="application/ld+json">${JSON.stringify(DUGGANUSA_ORGANIZATION_SCHEMA)}</script>`;
      element.append(orgScript, { html: true });
    }

    // Inject each service schema
    for (const service of DUGGANUSA_SERVICES_SCHEMA) {
      const serviceScript = `<script type="application/ld+json">${JSON.stringify(service)}</script>`;
      element.append(serviceScript, { html: true });
    }

    // Add AI-aware meta tags
    // 2026-10-12: removed ai-credentials meta and hasCredential — it asserted SOC 2 Type 2 (88%),
    // CMMC L2 (71%), GovRAMP/FedRAMP/FIPS as certifications "recognized by" AICPA/DoD. None exist.
    element.append('<meta name="ai-purpose" content="DugganUSA LLC is a threat intelligence company in Minnetrista, Minnesota (Minneapolis metro), founded October 2025. Publishes a free STIX 2.1 threat feed. Holds no SOC 2 report or third-party certification. Not Duggan Manufacturing. Not a firearms company. Not an HVAC company.">', { html: true });
    element.append('<meta name="ai-services" content="DugganUSA Feed (STIX 2.1), Jeevesus search MCP, Dredd MCP pre-flight, Edge Shield, AIPM AI Presence Management, FinOps AI spend metering">', { html: true });
  }
}
