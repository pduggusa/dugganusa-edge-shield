# Changelog

All notable changes to DugganUSA Edge Shield are documented here.

## 2.47.1 — 2026-12-21

- **No user agent, asking for a `.php` path: scanner 418.** Real browsers and crawlers always send a
  user agent; tools sweeping for PHP files, including ones hunting for shells other attackers left
  behind, often send none. On for our own zones only; `NO_UA_PHP_418` opts a customer zone in (customer
  PHP sites can have webhooks and cron callers with no user agent). Logged as `scanner-tell` / `no-ua-php`.

## 2.47.0 — 2026-12-15

- **Deploy-file canaries.** Seven build and infrastructure files that sweeps ask for next to `.env`
  (`/docker-compose.yml`, `/.gitlab-ci.yml`, `/.circleci/config.yml`, `/buildspec.yml`,
  `/azure-pipelines.yml`, `/terraform.tfstate` and its backup) now answer an inert decoy. On for our own zones
  only; `APPLIANCE_CANARIES` opts a customer zone in, as for the appliance canaries. No decoy holds a credential.
- **Our docs host gets canary routes** (our `wrangler.toml` only): canary paths, no catch-all.

## 2.46.0 — 2026-12-14

- **Private UA tells (operator-only).** `PRIVATE_UA_TELLS` (optional secret, a JSON list of
  `{type, all, none}` substring rules on the lowercased user-agent) answers a forged-browser mark with the
  scanner 418. A crew that forges a browser string usually forges it wrong the same way on every address it
  rents, so the mark follows it where a range block cannot. The marks live only in the secret, never in
  this repo. Same gates as the scanner 418 (`SCANNER_418`, observe mode, verified crawlers exempt, stands
  aside on a canary path); SASE proxies are never matched. Absent or malformed secret = no tells.
- **Forged Googlebot.** A request that claims Googlebot and whose address DEFINITIVELY failed
  forward-confirmed reverse DNS gets the scanner 418. A resolver error is never cached, so a real Googlebot
  during a DNS blip is ordinary traffic, never forged. Google only, because its crawlers always publish
  forward-confirmable rDNS.
- **Crawler DNS check hardened.** A resolver failure (HTTP error or any DNS status but NOERROR/NXDOMAIN)
  now throws instead of reading as "no answer", so it is never cached as a failed verification; IPv6
  forward-confirmation compares addresses by value, not spelling. Found by security review before deploy.
- Each such 418 logs `{"shield":"scanner-tell","why":"ua-tell:<type>"|"forged-googlebot"}` so a false
  positive can be found. Tests: `test-ua-tells.mjs`.

## 2.45.0 — 2026-12-12

- **Retired hosts.** A host can be retired behind the Worker: `RETIRED_HOSTS_JSON` (optional secret) maps
  its paths to the pages that replaced them (301), answers `/api/*` with 410, serves an allow-all
  `robots.txt` so crawlers follow the moves, and sends every other path to a default. More specific routes
  still win, so nothing that already had its own route changes. With the secret absent the Worker behaves
  exactly as before. First use: security.dugganusa.com, retired 2026-12-12. Tests: `test-retired-hosts.mjs`.

## 2.44.0 — 2026-12-12

- **Operator extension point.** `src/ext.js` is a no-op in this build: every hook does nothing, and the
  Worker behaves exactly as before. Every call into it is guarded, so a missing or failing extension
  can never break a request, a decoy or the canary fast block. Tests: `test-ext-hook.mjs`.
- **`PRIVATE_CANARIES_EXTRA`** (optional secret, operator-only): a second private list in the same shape,
  appended after `PRIVATE_CANARIES`, so part of the list can be replaced without rewriting the rest (a
  secret cannot be read back). Each list is parsed on its own; the combined cap is unchanged.

## 2.43.0 — 2026-12-08

- **One footer on www.** The trust footer the Worker appends now carries everything the Wix footer
  did (accessibility, Bluesky, the Renee Nicole Good line) plus the Microsoft lane (partner,
  Marketplace, DUSA for Defender, Sentinel, Purview). The Worker hides the Wix footer (`#SITE_FOOTER`), so a
  page no longer ends in two footers that disagreed on the town (Minneapolis vs Minnetrista).

## 2.40.0 — 2026-12-07

- **One feed pull per hour for the whole deployment, not one per data center.** 2.12's data-center
  cache stopped each isolate pulling its own copy, but every Cloudflare data center still pulled its
  own: measured on our deployment at about 115 pulls an hour per file, roughly 2,400 a day. A Free key
  allows 24 a day per file, so a public deployment on a busy site ran out in its first hour, and after
  that every new isolate started on an EMPTY list and blocked nothing from the feed (the Worker logged
  `IOC refresh FAILED`; nobody else would see it).
- **How:** bind a KV namespace as `FEED_STORE` and add the hourly cron trigger (both in
  `wrangler.example.toml`). The cron pulls `ips.csv` and `domains.csv` once and stores them; every data
  center reads the stored copy, through its own Cache API for 10 minutes, so KV reads stay near 29,000 a
  day and writes at 48, inside Cloudflare's free KV limits.
- **Fails safe:** no binding = the old behaviour, unchanged. A missing, half-written or stale (over 3h)
  stored copy, or a KV error, falls back to the direct pull. The cron writes only when BOTH files come
  back as the feed, so a 401, a 429 or an error page never replaces a good list. Reads never write.
- **Recommended for every deployment.** KV and cron triggers are on Cloudflare's free plan.

## 2.39.0 — 2026-12-04

- **Cold isolates no longer start on an empty list.** The feed refresh runs in the background, so a
  fresh isolate checked its first requests against nothing, and a listed address that landed on a new
  isolate walked straight in. A request that would be IOC-checked while the isolate has never held an
  IP list now waits for the ONE in-flight pull (concurrent cold requests share a single promise, so they
  never fan out). The pull is normally the data-center cached copy, so the wait is a cache read and a
  parse. FAIL OPEN: one deadline per isolate (1.5s from the first cold request), not per request, so a
  hung feed costs that much once and then traffic flows as before; a failed pull ends the wait at once.
- **A canary hit blocks its source now, not after the next feed refresh.** Before, a hit only filed a
  record and the address was blocked once it reached `ips.csv` and the next refresh pulled it. Now, once
  the API confirms it took the record (so its protected-address guard ran and did not skip it), the
  address gets a 403 with `X-Blocked-Reason: canary-trap`: in the same isolate at once, in the same data
  center through the Cache API (no binding needed), and in every data center when a KV namespace is bound
  as `CANARY_BLOCKS` (optional). Blocks last 24h. A canary path still answers its decoy.
- **Never fast-blocked:** addresses in the new `PROTECTED_IPS` secret (IPv4 and IPv6; a bare IPv6
  address covers its /64, since privacy addresses rotate inside it), re-checked on every read so adding
  an address lifts a block at once; Cloudflare's shared Workers egress; anything the API reports as
  protected; verified crawlers and any Cloudflare-verified bot; hits that look induced (link previewers,
  mail scanners, page-initiated loads); and any hit the API did not answer for. `CANARY_FAST_BLOCK =
  "false"` turns it off; observe mode tags it instead of blocking.
- **Read cost:** a Map lookup; on a miss one Cache API match (plus one KV get when bound), and a "not
  blocked" answer is remembered per isolate for 30s.
- **The Worker's own API calls carry the origin edge proof** (`x-dugganusa-edge`), under the same rule as
  forwarded requests: only to hosts in `ORIGIN_EDGE_HOSTS`, never when `ORIGIN_EDGE_SECRET` is unset. The
  origin had been counting these calls as unproven edge traffic. This reverses the 2.14.0 choice to keep
  the secret off API calls; `test-origin-edge.mjs` is updated to the new contract.
- **Sensor pass-through strips a client-supplied `x-dugganusa-edge`** (the one change to an otherwise
  untouched request), so the "stripped on every forward" rule holds there too. The secret is never added.
- Tests: `test-cold-start-fast-block.mjs` (38), `test-own-api-edge.mjs` (11); existing suites updated
  for `ownApiHeaders`.

## 2.38.0 — 2026-12-04

- **vBulletin canary.** CVE-2026-137330 ("vBulletin2Shell", Duarte Santos, disclosed 2026-12-01) is one guest POST to
  `/ajax/render/contententry_editor` whose attachment settings reach `unserialize()`. Public exploit; VulnCheck KEV
  2026-12-03 from its own canaries. `/ajax/render/` and `/ajax/api/` (the route family that also carried CVE-2019-16759,
  CVE-2020-17496, CVE-2025-48827 and CVE-2026-61511) now answer the inert admin decoy as `vbulletin_scan`, with
  `exploit_path` on the known exploited routes. The same route passed as `?routestring=ajax/render/...` is caught too
  (`routestring: true` in `honeypot_meta`); the request-body form is not.
- **Measured first.** `scripts/ttp-check.js` 2026-09-01..12-04: **21 edge blocks** on `/ajax/render/contententry_editor`,
  all on 2026-12-03 17:18-21:26 UTC from 4 IPs (AS7713, AS63859, AS200177, AS152929), 0 canary hits, 0 origin captures.
  They were blocked, so we kept the path and nothing they sent. The canary records the POST tell on the next one.
- **TeamCity canary.** CVE-2026-136858 (build-agent impersonation, JetBrains 2026-12) rides the agent protocol, which is
  plain HTTP(S) on the server's own port; JetBrains' mitigation is to fence `/app/agents` by source IP. `/app/agents/`
  and `/app/rest/` now answer the admin decoy as `teamcity_scan` (`exploit_path` on `/app/agents` and `RPC2`, which also
  covers CVE-2026-63077 and CVE-2023-42793, both KEV). Baseline: 0 requests to `/app/agents`; 1 block on
  `/app/rest/server` (2026-10-28, a JNDI-UA sprayer). Honest limit: the decoy cannot hold an agent conversation, so only
  the first request is recorded.
- **App-console families can now carry exploit markers** (`exploit` list per family -> `exploit_path`). Older families
  have none and are unchanged.
- **Collisions checked.** `/ajax/render/*`, `/ajax/api/*`, `/app/agents/*`, `/app/rest/*` 404 on www (Wix), apex,
  analytics, security, docs, finops and aipmsec.com; nothing of ours reads `routestring`. Bare `/ajax` and `/app/` are NOT
  trapped. Like every app-console family these run only where appliance canaries are enabled (our zones by default).
- **Not added, and why.** GPAC CVE-2026-138294 has no product path: the exploit is `GET /../../etc/hostname` at any path,
  and Cloudflare answers plain and `%2e%2e` traversal with a 400 before the Worker runs (measured 2.20.0), so a canary
  could only see generic traversal, never GPAC. Acronis Backup for cPanel/Plesk CVE-2026-87887: Acronis (SEC-12645)
  publishes no endpoint, no public PoC exists, and the plugin lives behind the WHM/Plesk admin ports; the existing
  `/cpanel/`, `/whm/` and `/cgi-sys/` canaries already cover the panel front door. A guessed plugin path would be noise.
- Tests: `test-appconsole-canaries.mjs` (+ trap, exploit_path, routestring and near-miss cases; 132 pass).

## 2.37.0 — 2026-11-28

- **A blocked person now gets a readable page and a way to say "this is wrong".** Before, a browser that
  matched the feed got raw JSON, and its `report` link pointed at the enrichment API, which has needed
  a key since 2026-10-15, so a click returned 401. Recycled home, mobile and VPN addresses do land on
  lists; one blocked our own operator for 12 days in November.
- **Who gets what.** A `GET`/`HEAD` whose `Accept` asks for `text/html` gets a small static 403 page
  for the IOC block and the sweep block. Everything else (curl, `*/*`, no `Accept`, `POST`) keeps the
  same JSON with the same keys; only the `report` value changed, from the key-gated URL to a `mailto:`.
  `X-Blocked-Reason: ioc-match` and `x-dugganusa-shield: sweep` are unchanged, so `scripts/verify.sh`
  reads blocks the same way.
- **The way out is an email link, not a form.** No new public write route at the edge. The subject and
  body are prefilled with the visitor's IP, the Cloudflare Ray ID and the UTC time. New var
  `BLOCK_PAGE_CONTACT` routes it to the site's own inbox; it must be a plain email address, anything
  else falls back to butterbot@dugganusa.com. Nothing is unblocked automatically.
- **The page cannot reflect.** It shows only the visitor's own IP (CF-Connecting-IP) and the Ray ID
  (dropped unless it is `[A-Za-z0-9-]`), both HTML-escaped; never the path, query or any client header.
  Headers: CSP `default-src 'none'` with inline style only, `form-action 'none'`, `frame-ancestors
  'none'`, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control:
  no-store`, `noindex`. No script. Canary paths are unaffected: they still answer with their decoys.
- Tests: `test-block-page.mjs` (new, 8 cases including hostile IP/Ray ID/contact values and mailto
  header injection); `test-sweep-detector.mjs` and `test-decoy-actions.mjs` updated for the new
  signatures.

## 2.36.0 — 2026-11-25

- **Harvested-path TRAP: the source IP of a probe on a corroborated KEV PoC path is filed the same
  day, below every floor.** On 2026-11-12..18, 45.138.12.32 (listed by CSIRT Italia as ARTEX
  AI-attack-framework infrastructure) probed `/api/session/properties` (Metabase, CVE-2026-72898 PoC
  path) on dugganusa.com. The harvested-path observation recorded only `{cve, path, /24}`, by design,
  and the address reached an IOC list 11-13 days later, via ThreatFox.
- **Which paths.** Only the server's new `trap` field on `GET /feed/observation/paths`: harvested paths
  whose CVE is in CISA KEV AND that PoCs from at least 2 distinct GitHub owners list for that same CVE
  (fabricated-PoC owners, `poc-kind:fabricated`/`placeholder` rules and non-GitHub references do not
  count; our own routes and everything else the observe list drops are excluded first). At most 500.
  The worker accepts a trap entry only if its path is on the validated list with that CVE. The field
  is additive: older workers ignore it, and a list without it (or with a malformed one) gives an empty
  trap, never a rejected list. The bundled fallback list has no trap set.
- **When.** After the response is known, and only if it is a **404 or 410** from the origin or the
  edge's own scanner 418 (stricter than the 2.17.0 INVARIANT: an auth-gated real route answers 401 or
  403 and never files). A real page files nothing, an edge decoy files only its own canary record, a
  secret-file probe is never filed. Never for a verified crawler, never on a SENSOR host, and never for
  a request that looks INDUCED: OPTIONS, any `Sec-Fetch-Site` other than `none` (a browser request a
  page started, such as an `<img>`), an `Accept` asking for an image and not HTML, Apple Mail and
  in-app web views (AppleWebKit with no `Safari/` token and no Sec-Fetch), any Cloudflare-verified bot
  of any category, and the user agents of link previewers, AI assistant fetchers, mail link scanners,
  mail image proxies, desktop mail clients and fediverse/chat previewers (Mastodon and other http.rb
  fetchers, Bluesky Cardyb, Matrix Synapse, Mattermost, Zoom, KakaoTalk, Discourse, Nextcloud), and a
  Safari/WebKit or Firefox user agent with no Sec-Fetch headers whose `Accept` does not ask for HTML
  (an `<script>`/`<iframe>`/`<img>` subresource in an older browser). One filing per IP (IPv6: per /64) and path per isolate
  per 24 h; at most 4 per IPv4 /24 or IPv6 /48 and 12 per IPv4 /16 or IPv6 /32 per isolate per day
  (checked first; a full tracking map refuses rather than resets), and at most 60 per isolate per
  minute overall. The response is unchanged.
- **At what weight.** Confidence **25**, source `edge-harvested-trap`, `malware_family`
  `harvested-trap:<CVE>`, `threat_type` `harvested-trap-probe`, via the same `/threat-intel/honeypot`
  ingest canaries use (key-checked; the server's protected-IP guard skips operator addresses).
  **Stored apart (server side):** the analytics ingest routes this source to its own internal index,
  `trap_observations`, never `iocs`: one doc per IP and CVE with a count and first/last seen, bare IPs
  only, confidence capped at 25. Four review rounds each found another `iocs` reader (MISP, enrichment
  summary, correlate, CIDR coverage, Tor scoring, feed-hit credit, the exact-query window) that a record
  in `iocs` bent; keeping it out of `iocs` is the invariant that ends that. Nothing publishes, scores,
  matches or blocks from `trap_observations`. Enrichment and correlate show it only as a
  `recorded_unpromoted` side field ({count, first_seen, last_seen, published:false}). The publisher
  exclusions added in earlier rounds stay as defense in depth. The Worker is unchanged by this: it logs
  only the ingest's HTTP status (now 200, or 202 when the write is not confirmed, or 400 for a non-IP).
  (The design brief suggested 45; 45 would have shipped in the default STIX bundle, whose floor is 30.)
- **Scope.** DugganUSA's own zones ONLY. There is no customer opt-in: the ingest accepts only our own
  key, so on a customer zone it would send a visitor's IP, User-Agent and ASN for no result (OWASP round 6).
  `HARVESTED_TRAP="false"` turns it off on our zones; `HONEYPOTS_ENABLED="false"` also turns it off.
  `wrangler.example.toml` documents that there is nothing for a customer to set.
- **Stated limits.** The list is built from public GitHub repos, so two sockpuppet accounts on a KEV
  CVE can add a trap path; and any probe can be INDUCED (a link previewer, a prompt-injected fetcher, an
  `<img>` on someone else's page), so a trap record says a request ARRIVED from that address, not that
  its owner meant it. Both are why the confidence sits below every floor and why nothing promotes it.
  Shared egress (a corporate NAT, a mobile CGNAT, a cloud fetcher) can carry an innocent's request.
  An actor holding many unrelated networks (a residential proxy pool) can still spend an isolate's
  60-per-minute budget and suppress other filings there for up to a minute. A plain-`http://` browser
  load sends no Sec-Fetch headers; whether the zone's HTTPS redirect runs before the Worker was not
  verified. **A typed or clicked navigation (`Sec-Fetch-Site: none`) cannot be screened**: a URL pasted
  into a public scanner (urlscan.io-style headless Chrome) or clicked in a message looks exactly like a
  person typing it, so it files a sub-floor, unpromoted record. **The per-network tracking map fails
  closed:** once 20,000 /24, /48, /16 and /32 buckets are live in one isolate, new networks are refused
  (nothing filed) until the oldest buckets expire, up to 24 h. An actor with that many networks can
  blind the trap in that isolate; it cannot make it file more. Every induced-request signal (Sec-Fetch headers,
  user agent) is client-controlled, so a scanner can dress as a browser or a previewer to avoid the
  trap; that costs only a sub-floor record. Our own-route exclusion on the server is a static list of
  today's mounts; the 404/410 rule is what keeps an auth-gated route from filing if that list drifts.
  Operator protection is server-side only (protected-IP set); the Worker has no list.
- **Promotion is NOT built.** A later rule could raise a trap record's confidence only on independent
  corroboration, for example the same address on >= 2 distinct trap CVEs across >= 2 days (harder to
  induce than one), or a recent listing in a vetted lane (URLhaus, SSLBL, Feodo) for the exact address.
  Crowd lanes alone (ThreatFox submissions, tweets) must not qualify: they are poisonable the same way
  this list is. Any promoter ships disarmed and with its own review.
- **Independent OWASP review** (of f5864ec plus the analytics commit) found 1 high, 2 medium, 1 low,
  each proved by a failing test: (F1, high) one induced request made enrichment answer
  `shouldBlock: true` / `suspicious`; (F2) two GitHub owners could trap one of our own 401 routes;
  (F3) trap docs could crowd the newest-N windows of ips.csv and the STIX bundle; (F4) one actor could
  spend the shared per-minute budget. All four were fixed. The re-review of the fixes found R1 (high:
  the enrichment SUMMARY verdict still read "suspicious"; the first proof test had passed vacuously),
  R2 (correlate said `single-lane` with no caveat), R3 (per-net map clear() reset every cap; one /32
  could still spend the global budget), R4 (mail image loads without Sec-Fetch) and R5 (our own 410
  routes `/v2`, `/brain`). All five are fixed as described above. A third round found M1 (medium-high:
  the MISP feed faceted every `iocs` source and would have published `edge-harvested-trap` as a
  DugganUSA event), W1 (fediverse/chat previewers and old-browser subresources still filed), C1 (an
  unpromoted record counted as a correlate lane) and L1 (two lead-claim scripts treated the `edge-`
  prefix as first-party). Fixed: every publisher (ips.csv, STIX bundle, MISP, OPNsense, detection
  rules, behavioral scorer) now derives its exclusion from one shared set in the analytics app
  (`lib/publish-exclusions.js`, driven by ioc-match `UNPROMOTED_SOURCES`); the screens above; a
  separate `iocs_unpromoted` correlate lane that never counts toward strength; both lead scripts
  exclude unpromoted sources. Regression test here: `test-trap-induced-gaps.mjs` (13/13). Proof tests are kept in
  `test-trap-review.mjs` (12/12), `test-trap-rereview.mjs` (11/11) and the analytics repo's
  `tests/unit/harvested-trap-review.test.js` and `harvested-trap-rereview.test.js`.
- **Round 6 (server side, analytics):**
  - The ingest routes on ANY trap marker, not on the source string alone: `honeypot_meta.harvested_trap`,
    a `harvested-trap:` family, the `harvested-trap` tag, an `htrap-` id, or the `harvested-trap-probe`
    threat type. A doc with trap markers and a non-trap source is refused (400).
  - The admin `POST /threat-intel/iocs` route now uses the `/admin/iocs/ingest` source allowlist, refuses
    unpromoted sources and protected addresses, and compares its key in constant time.
  - `trap_observations` writes:
    - one doc per canonical address (RFC 5952 IPv6; IPv4-mapped stored as IPv4; other dotted-in-IPv6
      forms refused) and CVE, under an injective id;
    - writes to one id are serialized;
    - only a 404 means "no record yet": any other read error writes nothing;
    - at most 16 trap writes in flight per process, beyond which the ingest answers 503 with Retry-After;
    - a pending settings task is never re-PATCHed.
  - Side-field lookups have a wall-clock deadline and run for IP indicators only. Store errors are never
    echoed.
  - Trap-list owners count only if their PoC passed the harvester's screen (`poc_screened`); GitHub's
    reserved namespaces never count.
- **Accepted residuals (stated, not fixed):**
  - Two REPLICAS writing the same id in the same moment can lose one count increment.
  - A burst past 16 in-flight writes per process is shed: those hits are not recorded. The worker never
    retries.
  - Trap lists built from rules harvested before 2026-11-24 (no `poc_screened`) are smaller until the
    harvester re-screens them. That is the conservative direction.
  - The per-isolate tracking map fails closed for up to 24 h once full.
  - Typed or clicked navigations (`Sec-Fetch-Site: none`) cannot be screened as induced.
  - The trap path list is readable with any registered key, so a scanner can learn which paths to avoid.
- Tests: `test-harvested-observe.mjs` 73/73 (36 new: list parse back-compat, gating, IP literal,
  dedupe and per-net and global bounds, status rule, induced-request screen, doc shape, and the full
  handler: files on 404/410, never on 200/401/403, decoy, secret probe, verified crawler or previewer,
  cross-site `<img>`, customer zone, sensor host, spoofed forwarding headers; bytes unchanged).

## 2.35.0 — 2026-11-25

- **Check Point canaries.** GreyNoise's GT13 report (2026-11-23) has an actor driving 24 Check Point
  Security Management servers through CVE-2026-16232 (SmartConsole auth bypass, sk185169, CISA KEV
  2026-07-22), and our edge recorded zero Check Point-shaped requests, because we run no Check Point.
  New appliance canaries (own zones by default, `APPLIANCE_CANARIES` for customers): `/cpmws/`
  (the bypass's SOAP stage), `/web_api/`, `/smartview/`, the Gaia portal (`/cgi-bin/home.tcl`,
  `/cgi-bin/login.tcl`), and the gateway's `/clients/MyCRL` (CVE-2024-24919) and `/sslvpn/Login/`.
  `/cpmws/` and `/clients/MyCRL` carry `exploit_path`; products are tagged management, Gaia portal or
  gateway. Decoys: a SOAP fault, the management API's JSON error, or a minimal portal login whose form
  posts to a trapped path.
- **Stated limit:** the CVE-2026-16232 chain itself runs over CPMI (TCP 18190) and SOAP on TCP 19009.
  Neither reaches a Worker, so this sees the web-port sweep around it, not the exploit.

## 2.34.0 — 2026-11-23

- **More AI-client and cloud-credential config canaries.** A public recon tool's sensitive-paths
  list requests AI-client configs (Windsurf/Codeium, Gemini, Continue, Codex, Cline, Roo, Anthropic,
  `.claude.json`, `.cursor.json`, `mcp_config.json`) next to `.env` and cloud credentials, then
  parses any answer for `mcpServers` and extracts keys. The 2.25.x traps covered `.claude/`,
  `.cursor/`, `.junie/`, `.amazonq/`, `.vscode/mcp.json`, `.mcp.json`, `mcp.json` and
  `claude_desktop_config.json`; these additions let the edge tell which list is probing.
  `agent_config_probe` gains 11 paths; `cloud_creds` gains gcloud application-default credentials,
  `gcp-credentials.json`, `.gcp/` and the Hugging Face token paths. All answer the existing inert
  decoy (a reserved `.invalid` host, no command, no key of any shape). Dot-paths only: none has a
  legitimate use at a web root. Tests: `test-agent-config-canaries.mjs` 89/89.

## 2.33.0 — 2026-11-22

- **Upload2Shell body tells (CVE-2026-125396).** A file named `.png`/`.jpg`/`.pdf` whose bytes are
  actually PostScript, handed to an image/PDF pipeline that reaches Ghostscript, escapes `-dSAFER`
  and runs commands. The canary body reader (`bodyTell`) now raises two tells on such an upload:
  `postscript-masquerade` — the envelope claims `image/*` or `application/pdf` but the leading bytes
  are PostScript (`%!` text header, the DOS-EPS binary header, or a `%%BoundingBox` DSC line), for
  both raw-body and multipart uploads; and `ghostscript-sandbox-escape` — the executed operators
  `.forceput` / `.putgstringcopy` / `%pipe%` / `GS_FORCEPUT`, which a hex-encoding WAF-evasion
  variant cannot hide without breaking the chain. The structural tell is the mutation-resistant one:
  for the ImageMagick path the PostScript envelope is load-bearing, so it does not depend on any
  inner token.
- **Telemetry only.** Like every body tell these label a canary hit; they are never a block reason,
  and they fire only on decoy paths, never on real product uploads.
- **Reviewed before ship.** Independent adversarial review (OWASP-stick) found and we fixed three
  multipart false-negatives: bare-LF part separators (lenient PHP/WordPress/Roundcube accept them),
  which had collapsed both tells at once; and an 8-byte body window that made `%%BoundingBox`
  detection dead code. A second review round came back clean.
- Tests: `test-payload-tells.mjs` grows to 22 (incl. REVIEW-A/A2/B regression guards). All suites pass.
- Known, unchanged: `bodyTell` reads only the first 4096 bytes, so a large leading decoy field can
  push the real part past the cap and blind every body tell equally.

## 2.32.0 — 2026-11-21

- **IOC IP matching by value, not spelling.** Exact IPv6 indicators were compared as strings, so a
  client address written differently from the feed row (upper case, expanded zeros, `::` in another
  place) was never blocked. They now match by their 128-bit value. IPv4 matches by value too.
  IPv4-mapped IPv6 (`::ffff:a.b.c.d`) matches the IPv4 row or CIDR it names, and a mapped feed row
  (exact or `/96`-plus CIDR) also blocks the plain IPv4 client. A neighbor in the same /64 is still
  not matched: exact rows never widen.
- **Strict address parsers.** IPv4 octets must be 1-3 decimal digits (`0x10`, empty and
  space-padded octets were accepted before); IPv6 groups must be 1-4 hex digits, at most one `::`,
  a dotted quad only at the end, no zone id. The old IPv6 parser read `::ffff:1.2.3.4` as a wrong
  value. Unparseable feed rows are no longer loaded, so `X-DugganUSA-IOCs` can drop slightly.
- **Why now:** canary IPv6 indicators are kept off the Cloudflare IP list (Cloudflare widens list
  items to /64, which would block co-tenants), so this Worker match is their only block on our zones.
- Tests: new `test-ioc-ip-match.mjs` (24) and `test-ioc-ip-match-review.mjs` (44, independent review;
  one accepted: a space inside a CIDR value is now rejected). All suites pass.
- Known, unchanged: a `::/0` or `0.0.0.0/0` feed row would still match everything (feed hygiene);
  feed-hit reports carry the client's spelling of a matched address.

## 2.31.0 — 2026-11-20

- **SAP NetWeaver canary.** CISA added CVE-2025-42884 (SAP NetWeaver Enterprise Portal 7.50 JNDI injection, no login
  needed, fixed by SAP Note 3660969 on 2025-11-11) to KEV on 2026-11-20 with a 2026-11-23 due date. The Portal
  (`/irj/`), NetWeaver Administrator (`/nwa`), Visual Composer (`/developmentserver/`, CVE-2025-31324), the LM
  configuration wizard (`/ctc/`, CVE-2020-6287 RECON), Web Dynpro (`/webdynpro/`) and the ABAP ICF front doors
  (`/sap/bc/`, `/sap/public/`, `/sap/opu/`) now answer the inert admin decoy and are recorded as `sap_netweaver_scan`.
- **Measured first.** Zero matches for these shapes in 631,218 edge blocks, 103,551 canary hits and 693 origin
  captures from 2026-10-21 to 2026-11-20, so the first hit will be real.
- **Collisions checked.** All eleven candidate paths return 404 on the Wix site, the analytics host and aipmsec.com.
  Bare `/sap` and `/portal` are deliberately NOT trapped. Like every app-console family it runs only where appliance
  canaries are enabled (DugganUSA zones by default), so a customer with a real SAP portal behind the shield is
  unaffected unless they opt in.
- **Same response shape.** Reuses the existing admin decoy; no new fake-response code.

## 2.30.0 — 2026-11-06

- **Apache OFBiz canary.** The Apache maintainers fixed 46 flaws on 2026-11-04, including CVE-2026-68524 (pre-auth
  remote code execution) and CVE-2026-109928 (account takeover), fixed in OFBiz 24.09.08. OFBiz has three CISA KEV
  entries from 2024 and 2025 and was scanned within days each time. `/webtools/` and the `/control/` servlet of each
  OFBiz app (`/accounting`, `/catalog`, `/ecommerce`, `/partymgr`, `/ordermgr`, `/myportal`) now answer the inert
  admin decoy and are recorded as `ofbiz_scan` canary hits. The public PoC shape
  `/webtools/control/forgotPassword/../ProgramExport` falls under `/webtools/`.
- **Measured first.** Zero OFBiz-shaped requests on dugganusa.com or aipmsec.com in 30 days of Cloudflare logs, so
  the baseline is clean and the first hit will be real. Before this, such a sweep reached us as ordinary 404s.
- **Collisions checked.** All eight candidate paths return 404 on both the Wix site and the analytics host. Bare
  `/catalog`, `/accounting` and `/ecommerce` are deliberately NOT trapped: ordinary sites use them. 17 new test
  cases, including those near-misses.
- **Same response shape.** Reuses the existing admin decoy; no new fake-response code.

## 2.29.0 — 2026-11-05

- **Feed-hit reports are coalesced.** Until now every request that matched a feed indicator made its own POST to
  `/api/v1/feed/hit`. On 2026-11-05 06:20Z one listed scanner sent 2,969 requests in two minutes and the Worker
  POSTed about 2,716 separate reports for that single address; the origin answered about 1,990 of them with 5xx.
  Reports now buffer per isolate and flush as one POST per 1.5 s window (or at 100 hits), through the `hits` array
  the route already accepts.
- **Counting is unchanged.** Each hit keeps its own `event_id` (the Cloudflare ray) and `count: 1`, so each block
  still counts once and a retry still never double counts. Reports for different actions (`blocked` / `observed`)
  and different zones are never mixed in one POST. With no `ctx` it falls back to one immediate POST.
- **A shedding origin is not retried.** If the origin answers 503 the batch is logged and dropped. These are
  liveness reports, not enforcement: a dropped batch costs a count, never a block.
- **Not changed:** honeypot canary ingest still posts one report per hit. The origin now bounds that path itself.

## 2.28.1 — 2026-11-03

- **AgenstryBot is a verified crawler.** An MCP and A2A directory crawler (agenstry.com, Cloudflare verified bot,
  category Academic Research) fetched the `/mcp.json` decoy on 2026-10-30, was recorded as a scanner at
  confidence 95 and, from 2026-10-31, was answered 403 on our real `/.well-known/mcp.json`, `/llms.txt` and
  server-card paths. One trap hit by a self-identifying, Cloudflare-verified crawler should not outrank the
  verification. It is added to the verified-crawler table (Layer 0: never block, never trap).
- **Admitted by Cloudflare's verification only.** Its PTR is a googleusercontent.com name, so the
  forward-confirmed rDNS leg cannot prove it. If Cloudflare drops it, it is treated as any other client.
- **Not changed:** the `/mcp.json` decoy itself stays, and every other client that touches it is recorded
  as before. Three tests added to test-crawler-verify.mjs, including the impostor from a rented GCP box.

## 2.28.0 — 2026-10-31

- **The webshell-hunt decoy is now a lure.** 2.27.0 answered an empty 200. We then read the public scripts
  behind this traffic (the misspelled "Mozlila" user agent is hard-coded in dozens of them): a typical
  finder requests a file name and marks the site as having a shell only if the response contains a
  signature string such as the title `403WebShell`, `LinuXploit` or `User :`. An empty page gets a
  logged miss and the finder moves on, which is no better than a block. The decoy now returns a page with
  that title and a `User :` line and nothing else. A finder that matches comes back to use the "shell",
  and the same canary records that second request (method, field names, body length, content type).
- **Still inert, on purpose.** No form, input, script, link or function: no payload shipped and no door
  that has to open. `CANARY_BODY_SAMPLE` stays off by default; field names and body length already tell
  scanner from exploit.
- **Honest limit.** Most of the observed traffic (207 of 212 blocks since 2026-08-01) was stopped by
  Cloudflare's managed ruleset, which runs before this Worker, so the lure may rarely be seen. The next
  real hit is the test.

## 2.27.0 — 2026-10-31

- **Webshell-hunt canary.** From our own edge, 2026-10-01 to 10-31: 121 blocks from 15 IPs (eight
  DigitalOcean, three OVH, four others), 118 with one misspelled user agent ("Mozlila ... Bulid ...
  Moblie Safari"), on 12 separate days and almost daily from 10-25 on. Each request walked a chain of
  repeated directory names to cache.php (//cgi-bin/cgi-bin/cgi-bin/cgi-bin/cache.php,
  /wp-content/plugins/plugins/cache.php): a hunt for a webshell somebody already dropped. The edge blocked
  every one, so the canary and origin instruments saw nothing. Now a final cache.php under a directory
  chain with an adjacent repeated segment answers an inert empty 200 and records the visit with a
  fingerprint, so the next request is visible. Canary resolution already outranks the 418 and 403 layers.
- **The match is the shape, not the file name.** A bare cache.php is ordinary (CMSes ship real ones), so
  /cache.php, /cache/cache.php, /wp-content/plugins/foo/cache.php and a cache.php.bak do not trap.
  `test-webshell-hunt-canaries.mjs` (38 cases) holds that line, and extracts the shipped code.
- **Scope:** `WEBSHELL_HUNT_CANARIES` unset = DugganUSA zones only, like the appliance canaries. `true`
  opts a customer zone in, `false` turns it off everywhere. A hit is a honeypot hit, so the
  `HONEYPOTS_ENABLED` switch and its privacy note (IP, user agent, geo and URL go to DugganUSA) apply.

## 2.26.0 — 2026-10-30

- **Sweep detector: path diversity, not volume.** We replayed four weeks of our own edge traffic
  (39,036 blocks, 23,975 canary records, 1,305 origin captures since 2026-10-02). 70% of hits
  arrived in bursts, and 71% of the week's IPs had never been seen, so an IP list is one request
  behind a rotating pool and a rate limit sees only volume. What every sweep shares is breadth:
  dozens of distinct secret-shaped paths in a minute. Replayed over those weeks, >=20 distinct
  paths in 60s with >=60% secret-shaped flags 182 of 3,552 IPs a median of 23 requests in; a plain
  60-per-minute burst rule flags 88.
- **Observe by default, on purpose.** The replay set was traffic we had already blocked or
  trapped, so it cannot say what the rule does to a real visitor. `SWEEP_MODE` is independent of
  `SHIELD_MODE` and defaults to `observe`: every flag is one structured Workers Logs line (path
  sample, user agent, ASN, country, distinct count, secret share) and the response is tagged
  `X-DugganUSA-Observed: sweep`. It never writes an IOC: a heuristic does not get to write the
  blocklist until its false-positive rate is known. `block` answers 403; `off` disables it.
- **Vars:** `SWEEP_MODE`, `SWEEP_DISTINCT` (default 20), `SWEEP_SECRET_SHARE` (60, percent),
  `SWEEP_WINDOW_S` (60). Bad values fall back to the default with a `config:` warning.
- **What it does not count:** verified crawlers, and `/.well-known/` (MCP, security.txt and OpenID
  discovery live there). A test caught `/.well-known/mcp.json` being classified secret-shaped
  through the `.json` extension before this shipped.
- **Requests carrying an API key ARE counted.** The first cut exempted any request with an
  `Authorization` header or `?api_key=`; the automated security review of that commit flagged it as
  a one-header evasion (anyone can send `Authorization: x`) and it was right. Legitimate API clients
  do not need the exemption: their paths are not secret-shaped, so they cannot reach the share
  threshold.
- **Hard cap on tracked IPs.** The first cut only evicted expired buckets, scanning all of them per
  request once past 20,000, so a flood of live IPs would have grown the map without bound and
  burned CPU per request. Buckets are now re-inserted on each request (least-recently-active
  first) and the oldest is evicted in O(1), with 25,000 live IPs leaving 20,000 tracked. The
  per-IP rate limiter (`rlBuckets`) uses the older expired-only pattern; it is unchanged here.
- **Placement:** recording and logging run at LAYER 0.2, ahead of every enforcement layer, so a
  sweep that LAYER 1 or LAYER 2 would answer is still counted. Block-mode enforcement is a
  separate LAYER 2.5 that stands aside for canary paths, as LAYER 1 and LAYER 2 do (2.21.0).
- **Limits:** the Worker sees only the paths its routes send it, so the detector covers hosts with
  catch-all routes and only the routed paths elsewhere. Tracking is per isolate and bounded (300
  paths per IP, 20,000 IPs).
- `test-sweep-detector.mjs`: 53 checks over the shipped code and the handler hook, including the
  header-evasion and hard-cap cases. Proven to fail on a mutated detector (cap removed and the
  exemption re-added fails exactly the four checks that guard them). The other eleven suites are
  unchanged and pass.

## 2.25.1 — 2026-10-30

- **Two paths 2.25.0 missed, found by reading the same sweep more carefully.** The 18 blocks
  asked for 10 distinct paths; 2.25.0 covered 8. The other two were `/.junie/mcp.json`
  (JetBrains Junie) and `/.amazonq/mcp.json` (Amazon Q Developer). The sweep is a wordlist of AI
  coding agents' MCP configs: Claude Code, Claude Desktop, Cursor, VS Code, Junie, Amazon Q.
- **`/.junie/` and `/.amazonq/` added to `agent_config_probe`** (prefixes), with 4 routes on
  `analytics` and `security`. Both shapes returned 404 from the origin on both zones before routing.
- **Only observed paths are added.** `.windsurf`, `.gemini`, `.roo`, `.cline`, `.continue` are
  plausible siblings but unmeasured here, so they are not trapped, and the test asserts that
  `/.windsurf/mcp.json` and `/.gemini/settings.json` do NOT trap.
- **Known limit, measured:** 17 of the 18 blocks were `firewallCustom` and 1 `firewallManaged`,
  rules that run BEFORE the Worker. A scanner already on the blocklist is stopped by the WAF and
  never reaches the decoy, so the canary should fire mainly for scanners we have not listed yet.

## 2.25.0 — 2026-10-30

- **AI-agent / MCP client config canaries, from our own telemetry.** `ttp-check` over the window
  since 2026-10-01 found 18 edge blocks from 4 IPs hunting `/.claude/settings.json`,
  `/.claude/settings.local.json`, `/.cursor/mcp.json`, `/.mcp.json`, `/mcp.json` and
  `/claude_desktop_config.json`, ramping (1 on 10-14, 2 on 10-18, 6 on 10-23, 9 on 10-30 alone)
  with ZERO canary hits and zero origin captures. All four are known broad scanners already in
  the published blocklist; the new behavior is the paths, not the actors. The edge was
  blocking them but could only see them as blocks. A block records the path; a trapped path
  records the visit with a fingerprint.
- **New family `agent_config_probe`** on `/.claude/`, `/.cursor/` (prefixes), `/.vscode/mcp.json`,
  `/.mcp.json`, `/mcp.json` and `/claude_desktop_config.json`. Decoy is `agent_config`: a valid,
  almost empty MCP config pointing at a reserved `.invalid` host, with no `command`, `args`,
  `env`, `headers` or credential. It is inert on purpose: a decoy command would be a payload we
  shipped ourselves.
- **Not trapped, on purpose:** `/.well-known/mcp*` (MCP discovery, served by our own nlweb
  worker), `/mcp`, `/api/v1/mcp`, `/docs/mcp.json`, `/.vscode/settings.json`. A canary over a path
  we serve breaks the site.
- **Customers:** like every canary, these apply only where `HONEYPOTS_ENABLED` is on (the
  playbook recommends off to start). If a customer's site really serves `/mcp.json` at its
  root, that path will be answered by the decoy.
- `test-agent-config-canaries.mjs`: 48 checks, extracting the shipped code. Proven to fail on a
  violation (a mutated copy that traps `/.well-known/mcp.json` and ships a decoy `command` fails
  exactly those checks). The other ten suites are unchanged and pass.

## 2.24.0 — 2026-10-29

- **PHP2Shell boundary canary, closing a gap we named in public ourselves.** Our own 2026-10-28
  post ("Two of the 23 PHP2Shell Attacker IPs...") said it out loud: "PHP2Shell is not a path.
  The exploit is an ordinary POST to an ordinary endpoint — the site root, an index file, an
  upload handler — carrying a crafted multipart boundary... Our canaries trap paths. A path
  trap cannot see an attack whose distinguishing feature is a header." The PHP/NativePHP pack
  (2.20.0) only ever trapped NativePHP/Composer/Symfony recon paths — never CVE-2026-109618/109619
  itself, because that bug hits paths no path list can enumerate.
- **New `getPhp2ShellBoundaryCanary()`: a Content-Type header check, not a path list.** Four
  tool families, per Zscaler's own CVE-2026-109618/109619 writeup (ATP signature
  `PHP.Exploit.CVE-2026-109618_19`), stamp a literal, non-random multipart boundary instead of
  generating a random one: ShellFlow (`shellflow-php2shell`), "Active RCE Operator" (`--VERIFY`),
  Nuclei's CVE templates (`------Nuclei`), and Neo Scanner, which ships two build-name variants
  (`--NeoMM2026`/`--NeoMM2026b`, both caught by the shorter string). Reads one header, zero body
  bytes, on every request regardless of path — runs for every zone already covered by an
  existing catch-all route (`www.dugganusa.com/*`, `analytics.dugganusa.com/*`, etc.); unlike the
  2.20.0 pack, **no new `wrangler.toml` route was needed**, because this is not path-shaped.
- Deliberately does NOT match two Fastly-reported look-alikes that are a different bug or a
  different campaign: React2Shell (CVE-2025-55182, chunked no-Content-Length requests) and
  wp2shell (a WordPress campaign whose boundary starts `----wp2shell`). Matching either would
  mislabel unrelated traffic as this CVE pair.
- A match reuses the existing `shell` decoy response (no new fake-response code for a new
  family) and is indexed with the matched tool name in a new `honeypot_meta.tool` field,
  separate from `product` — `tool` is the kit, `product` is the vulnerable software.
- **Same-day fix, two rounds, caught by automated security review before anyone pulled the
  feed.** Round 1: a boundary-header match ALONE was being indexed as a confidence-95 IOC —
  but the four boundary strings are public (our own post names one, Zscaler's writeup names
  all four), so anyone who read either, or a browser `fetch()` with the right Content-Type,
  could trigger it with zero exploit knowledge. First attempt required a "corroborating" body
  marker (`upload-progress`, `php-object-injection`, `unserialize`) before indexing. Round 2
  correctly threw that out too: those are just three words a copy-paste script can paste into
  a body alongside the boundary — a threshold built from our own published vocabulary always
  loses to someone who read it. **Final fix: a `php2shell_boundary` canary hit is never
  indexed as an attributed IOC, full stop** — the exact posture secret-file probes already use
  for a signal that proves nothing about who sent it. The decoy still fires (cheap, no
  downside), and every hit is still logged for counting, which is the actual work item: the
  next `ttp-check` for CVE-2026-109618 now sees a canary that can fire at all. Also tightened
  the header check to parse the `boundary=` parameter rather than substring-matching the whole
  Content-Type header.
- `test-php2shell-boundary.mjs`: 9 tests, including the two look-alikes, an ordinary
  `WebKitFormBoundary` negative, and a static check that indexHoneypotHit is unreachable for
  this canary type. 10 suites pass (534 tests).

## 2.22.0 — 2026-10-26

- **The tarpit now tells us what they sent, not just which door they tried.** A 30-day census of 25,915 canary hits found the instrument answering the wrong question: **4,973 hits (19.2%) were POST and not one request body had ever been captured**, 1,920 carried a query string the exploit markers never saw (`getApplianceCanary()` takes `pathname` only), and **`exploit_path` had fired exactly once in 25,915** — while the URLs we already stored contained 332 path traversals, 21 double-encoded traversals and 19 phpinfo probes. The marker was defined narrowly inside each canary branch, so a traversal into a WordPress canary counted for nothing.
- Markers are now one list applied to **path + query + body**, for every canary type: traversal, double-encoded, upload-progress, PHP object injection, unserialize, phpinfo, SQLi, XSS, JNDI, command injection, code-exec primitives and credential targets. A hit that carried anything gets a single `carried_payload` flag downstream, so a consumer does not need the marker vocabulary.
- **Why this is the left-of-boom instrument.** A GET sweep reading a path list and a POST carrying a working exploit arrive at the same door and mean opposite things. 11,570 `wp-login.php` hits are weather. The low-rate, payload-bearing request is the signal, and until now the edge could not separate them — which left our primary thesis without an instrument at the place it most needed one.
- **Privacy: we keep the tell, never the credential.** Field *names* are recorded, values never. A login form tells us it is a login form; `password=hunter2` is stored as "a field named password was present". Raw body sampling sits behind `CANARY_BODY_SAMPLE` (default **off**), capped at 512 bytes, with credential-shaped values replaced by `[redacted]` before they leave the edge. The README privacy section is updated in the same commit rather than after the fact.
- Bodies are read from a **clone**, bounded at 4 KB, and `bodyTell()` never throws — a tarpit that 500s on a malformed body has stopped being a tarpit. There is a test for exactly that.
- `test-payload-tells.mjs`: 11 tests, including two that assert a credential value cannot survive in either mode. 9 suites pass.

## 2.21.0 — 2026-10-26

- **The decoys were lures with a bouncer in front of the door.** Every appliance decoy serves a login form whose `action` tells the scanner where to submit. Those action paths *were* canaries — but LAYER 1 (scanner 418) and LAYER 2 (IOC 403) both ran first, so the one visitor who took the lure and actually submitted credentials got a teapot instead of a decoy. **Measured in the 17 hours after the 2.20.0 PHP-canary deploy: 3 hits on `/php/login.php`, two of them `l9scan/2.0` (LeakIX), all 418'd, none indexed.** PHP2Shell went to in-the-wild exploitation the same day, which is exactly when the follow-through matters.
- The canary is now resolved above LAYER 1, and both blocking layers stand aside when the path is one we deliberately trapped. A 418 tells a scanner a shield is here and ends the exchange; the decoy tells them nothing true and buys what they do next. Nothing new is exposed — these paths already answered a decoy to every other unverified visitor.
- **The secret-file probe handler still outranks the canary.** `/vpn/%2eenv` stays a config probe, never a decoy, and is still never indexed (2.13.2). Only the *resolution* moved; the *answer* order is unchanged, and there is now a test asserting that directly instead of inferring it from where a variable is declared.
- **An IOC-listed IP that walks into a trap is decoyed rather than 403'd, but the feed hit is still reported.** Withholding the block without keeping the report would have quietly cost the feed-efficacy (liveness) axis every hit that landed on a canary.
- New `test-decoy-actions.mjs` asserts the invariant rather than the paths: the advertised `action` URLs are extracted from the shipped markup at test time, so a future decoy with a new door fails the suite until that door is a canary too. 12 doors checked.
- **One door is deliberately left shut, and it is written down in the test.** The cPanel decoy posts to `/login/?login_only=1`. cPanel canaries are in the always-on set, so trapping `/login/` would answer a decoy on a real login route for every customer running honeypots. Losing one decoy's follow-through costs less than breaking a customer sign-in.
- `test-harvested-observe.mjs` now strips comments before asserting LAYER 0.5 never returns. It was matching the word "return" in prose and failed on a pure documentation move.
- 8 suites pass.

## 2.20.0 — 2026-10-25

- **PHP and NativePHP canaries, so the next PHP2Shell zero is evidence instead of blindness.** `ttp-check` for CVE-2026-109618 reported 32,954 edge blocks, 26,217 canary docs and 1,690 origin captures with zero PHP2Shell-shaped hits — while printing its own caveat that "no canary for a product = cannot appear here". We had no PHP decoy, so that zero could not have been anything else. New pack traps `/_native/` and `/_assets/` (the NativePHP async-task bridge and static-asset traversal RedEye Security reported as GHSA-83jv-8h7x-287p and GHSA-76px-r497-93p9), plus `/vendor/composer/` and `/_profiler/` — Composer-manifest and Symfony-profiler recon that our edge was *already* seeing un-trapped (`/vendor/composer/installed.json` 6 blocks, `/symfony/_profiler/phpinfo`, `/app_dev.php/_profiler/phpinfo`).
- Decoys answer in character: a fabricated Composer `installed.json` showing pre-fix NativePHP and old Laravel, and an accepted-looking async-task envelope for `/_native/api/events`. Every value is invented — a tarpit, not intel. A scanner that follows the 200 with a serialized payload has told us it carries a real exploit rather than a path list.
- `exploit_path` is set on `upload_progress`, `|O:`, `unserialize` or `phpinfo` in the path or query, so a probe is separable from an attempt. **Traversal markers are dead on Cloudflare-fronted zones** — measured in production immediately after deploying: CF answers HTTP 400 to any path containing `/../` or `%2e%2e` before the worker runs (verified generic — `/foo/../../etc/passwd` 400s too, while `/_assets/app.js` returns the canary). So the `/_assets` traversal in GHSA-76px-r497-93p9 reaches us as a plain `/_assets/` probe with no payload record. The markers stay for non-CF deployments of this worker and in case that edge behavior changes. Claimed otherwise in the first draft of this entry; corrected after checking the live artifact.
- **Routes shipped with the worker.** The worker only runs where a route sends it, so the canary code above is dead without `wrangler.toml` entries. Added for `analytics` and `security` on `/_native/`, `/_assets/`, `/vendor/composer/`, `/_profiler/` and `/app_dev.php`; `epstein.dugganusa.com` and `aipmsec.com` already have catch-alls, and the drone deliberately has none. Verified live after deploy: `/vendor/composer/installed.json` and `/_profiler/phpinfo` return the fabricated manifest, `/_native/api/events` returns the task envelope, and `/api/v1/search/stats` is unaffected.
- **Not covered, deliberately:** the `session.upload_progress` primitive travels as a multipart POST **body** field, which the canary layer never sees. A body-only attempt will not appear. RedEye drew the same boundary around their own rules: "None of this sees the memory corruption write itself."
- Collision-checked before shipping — `/_assets/x.js`, `/_native/api/events` and `/vendor/composer/installed.json` all 404 on both `www` and `analytics`, and Palo Alto keeps `/php/`. Our own blog slugs contain "php2shell" and `phpinfo` is an exploit marker, so there are explicit tests that `/post/php2shell-…` stays untrapped — the same way the SonicWall pack guards against Wix slugs carrying CVE numbers. 281 assertions pass across the four suites.

## 2.19.1 — 2026-10-23

- **Scanner detection no longer 418s Python agents.** The `httpx` scanner token (ProjectDiscovery's tool) also matched `python-httpx/x`, the ordinary Python HTTP library and the official MCP SDK's default client, so every Python-built agent calling an MCP endpoint behind the shield got a teapot. The library version string is now ignored for scanner matching; the scanner token still matches.

## 2.19.0 — 2026-10-22

- **Path origins: serve chosen paths from a different origin, after the shield has run.** New optional var `PATH_ORIGINS` (`host/prefix=>https://origin/prefix`, comma-separated; default none). Built for a hosted site builder that owns your `www` hostname at the edge (its Cloudflare-for-SaaS custom hostname wins, so your Worker never runs there): on the apex, which you do own, chosen pages can come from your own renderer while the builder stays the content backend. Scanner, IOC, honeypot and rate-limit checks all run on the original request first; only the origin fetch is re-aimed (target + rest of the path + query). **A target host must be in `ORIGIN_EDGE_HOSTS`**, so a typo cannot turn the shield into an open proxy; an invalid entry is ignored with a one-time `config:` warning. Remapped anonymous query-less GETs get the archive's stale-if-error floor, keyed by the original URL. GET and HEAD only.
- A prefix ending in `/` maps the paths under it; any other entry is an exact path (`dugganusa.com/sitemap.xml`).
- On a remapped request the shield sets `x-dugganusa-apex-host` to the public host (a client copy is always stripped, on every request), so the origin can tell an edge-delivered page from a direct hit on its own hostname. On a remapped response it removes `X-Robots-Tag`: the public host is the canonical one, so a noindex the origin attached for its own hostname, or a copy cached under that hostname, never leaks through.
- DugganUSA's own deployment uses it for `dugganusa.com/post/` → `analytics.dugganusa.com/render/post/`.

## 2.18.0 — 2026-10-20

- **The signup and pricing pages survive an origin stall.** `analytics.dugganusa.com/stix/register` and `/pricing` now use the archive shield that already protects blog posts: cache-first for 10 minutes, stale-while-revalidate to an hour, and the last good copy served if the origin times out or returns 5xx. Correction (same day): the 504s that prompted this were almost all Cloudflare's own Early Hints prefetches (user-agent `nginx-ssl early hints`), not people; real visitors saw 3 failed loads of about 1,200 in a week. The archive stays as cheap insurance. Same safety rules as before: only 200 HTML with no personalised cookie is ever stored. Feed, API and form-submit requests are untouched.
- The archive now drops `cdn-cache-control` and `cloudflare-cdn-cache-control` from stored copies: our analytics origin sends `cdn-cache-control: no-store`, which the Cache API obeys, so nothing was being stored (every read reported `miss`; after the fix, `hit`).
- **Security fix (same day, review of 500ba3a):** the analytics pages are archived only for fully anonymous, query-less GETs (no Cookie, no Authorization, no query string). Before this, a logged-in request could have stored a personalised page for everyone (cache deception), and a query string the cache key ignores could have planted reflected content (cache poisoning). The analytics cache key gained a generation (`k=2`) so nothing stored during the ~7 unguarded minutes is ever served.
- Also on epstein.dugganusa.com since 2026-10-20: full route coverage (route change only, no code).

## 2.17.0 — 2026-10-18

- **An invariant instead of more cases: only a request that got no real content is an arrival.** Three security reviews in a row found a new way to game the harvested-path list (flood eviction, repo-count inflation, slot exhaustion, then list poisoning: plant one of a site's REAL page paths in a public PoC, and the worker would report that page's real visitors). The observation is now reported after the response is known, and only if the origin answered 400 or above or the edge answered with a decoy. A planted real page returns real content, so nothing is recorded and no visitor data is kept, whatever the harvest contains. Probes of paths a site does not serve, which is every real exploit probe, still count, including ones a later layer blocks. The fetch handler is now `handleFetch()` behind a thin default-export wrapper; responses are unchanged. Five end-to-end tests run the shipped handler: real content records nothing, a 404 records once, a non-harvested 404 records nothing, a decoy records, the response is never altered.

## 2.16.2 — 2026-10-18

- **Two holes in 2.16.1's flood defense, closed** (security review). Corroboration counted distinct repos, so one GitHub account could create many repos for a fake CVE and outrank real ones under the cap; it now counts distinct owners. And a path later dropped as shared by more than 3 CVEs still spent its CVE's and owner's slots, so a burst of shared paths could exhaust a real CVE's budget; the filter now drops shared paths before allocating any slot. Same output on the real harvest (1,790 paths, 700 CVEs); four simulated attacks (one-owner flood, many-owner flood, one-owner repo inflation, backdated shared-path exhaustion) keep every real path.

## 2.16.1 — 2026-10-18

- **The harvested-path list resists a flood of fake PoCs.** The harvest is built from public GitHub repos, which anyone can publish, and the cap used to keep the newest harvests first, so a burst of fresh fake repos could evict real paths (security review). Now a rule contributes at most 25 paths, a CVE at most 10, a GitHub owner at most 200; earliest-harvested rules claim slots first; and when the 4,000-path cap binds, CVEs corroborated by more repos outrank single-repo ones, older before newer. On the real harvest every one of 700 CVEs is still covered (1,790 paths). Simulated floods of 3,000 fake CVEs from one owner and from 3,000 owners kept every real path. The same filter runs server-side for the live list (parity-tested).

## 2.16.0 — 2026-10-18

- **Set and forget: the harvested-path list refreshes itself.** The list bundled in 2.15.0 is now the fallback. Every 6 hours, one pull per data center (Cache API on an unrequestable `.invalid` key, like the IOC feed) replaces it with the live list from `GET /api/v1/feed/observation/paths`, so a path the harvester indexes today is watched at the edge without a redeploy. A pull is used only if it validates: valid JSON, at least 100 and at most 10,000 entries, each a lowercase `/path` up to 200 characters and 1-3 CVE ids. Anything else keeps the current list and retries in 30 minutes, so an empty or broken response can never silently blind the observation. Refreshes run in `waitUntil` and only where observation is enabled. Tested by `node test-harvested-observe.mjs` (32).

## 2.15.0 — 2026-10-18

- **Harvested-path observation.** The exploit harvester indexes the endpoint paths of public PoCs, often before CISA lists the CVE (Atlassian CVE-2026-21589: harvested 10-06, KEV 10-15), and until now nothing at the edge watched them: every appliance canary was hand-written after a KEV listing. `scripts/generate-harvested-paths.mjs` turns the harvest into a list inlined in `worker.js` (1,894 paths, 700 CVEs on first generation; static assets, filesystem paths, globs, generic words and our own routes dropped). A request on one of those paths is **passed through untouched**; in the background the worker reports `{cves, path, coarse source net (/24 or /48), ASN, country}` to `/api/v1/feed/observation`. No decoy, no block, no IOC: a probe can be induced, so a hit records that a path arrived, never who sent it. One map lookup per request, no KV, at most one report per source net and path per isolate per 10 minutes, so it fits the free plan. Runs before scanner and IOC enforcement, so a probe a later layer blocks still counts. **Our zones only by default**; `HARVESTED_OBSERVE = "true"` opts a customer in, `"false"` turns it off. On a customer zone the report is minimal: CVE, our list's path, ASN, country and method; never their hostname, the visitor's User-Agent or network (security review of c1e7ec7). Tested by `node test-harvested-observe.mjs`.

## 2.14.3 — 2026-10-16

- **`/research` redirects to `/blog` on www.** The shared nav calls the blog "Research"; a visitor or crawler typing `/research` got a 404. It joins the trust redirects, so it only fires when the origin 404s (a real Wix page at `/research` would win). 302, like the others.
- **The trust footer is light.** It was hardcoded dark (`#07090c`) under pages that went light-first on 2026-10-16. Now `#f3f4f8` with `#444c63` text (7.77:1) and `#4f46e5` links (5.72:1), both WCAG AA.

## 2.14.2 — 2026-10-16

- **Canary hits carry Cloudflare's verdict.** `honeypot_meta.bot_score` is gone: `cf.botManagement.score` only exists with Enterprise Bot Management, so it was null on 4,149 of 4,149 canary hits in the week to 2026-10-16. In its place, `honeypot_meta.cf_verified_bot_category` records Cloudflare's verified-bot category at capture time (e.g. `AI Crawler`), or `null` when Cloudflare did not verify the client. It is a comparator only; nothing in the canary or block path reads it. Tested by `node test-honeypot-meta.mjs`.

## 2.14.1 — 2026-10-16

- Copy only: Organization schema description and README carry the brand short form ("We watched the open internet, then built the membrane between your AI agents and everything they install, call, read and obey."). American spelling in README. No behavior change.

## 2.14.0 — 2026-10-14

- **Origin edge secret (DugganUSA-only; customers leave it unset).** The analytics origin believed `cf-connecting-ip` from any connection, and its public Azure FQDN can be hit directly with a forged Host and a forged `cf-connecting-ip`, so every per-IP control at the origin (rate limits, docs-gate, behavioral blocker, auto-block, honeypot attribution) could be dodged or aimed at a victim's address. The worker now adds `x-dugganusa-edge: <ORIGIN_EDGE_SECRET>` to every request it forwards to an origin in `ORIGIN_EDGE_HOSTS` (default `analytics.dugganusa.com`): the main path, the `embed.js` pass-through and the `track` beacon. It is never sent to a third-party origin (www/apex are Wix), never on the worker's own API calls (feed pulls, honeypot and feed-hit reports), and never when the secret is unset; then a config warning is logged once per isolate, only for a listed host. A client-supplied copy of the header is stripped on every forward. The secret is a `wrangler secret`, never in `wrangler.toml` or code. Sensor hosts stay untouched by design. Tested by `node test-origin-edge.mjs`.

## 2.13.3 — 2026-10-14

- **One Organization record per page.** On www/apex the injected Organization JSON-LD duplicated the Wix embed's `@id` with different fields ("Butterbot by DugganUSA", another email), so crawlers saw two conflicting entities. The worker no longer injects it there (the Wix embed `config/wix/org-jsonld.html` is canonical). Elsewhere it is aligned to the brand standard: one alternate name, the slogan, the product brands, help@ as contact. `ai-services` meta and the feed Service name use the standard product names; "HAIC" and "Pattern 38" removed.

## 2.13.2 — 2026-10-14

- **Secret probes are logged, never indexed.** The 2.13.1 guard enumerated induced-fetch cases (AI fetchers, browser `Sec-Fetch-*`), and the second security review found both sides of that: any exemption is a detection bypass (send a ChatGPT-User UA), and the list was still incomplete (link previewers, mail link scanners like Safe Links and Proofpoint, all on shared egress, all inducible by a pasted or emailed link). The invariant replaces the list: a secret-file probe can always be induced, so one hit is never evidence about the requester and never becomes an IOC. Everyone still gets the edge 404, and no decoy is served. Every hit is logged as `{"shield":"secret-probe", path, via, exploit, asn, colo}` for counting, not blocking.

## 2.13.1 — 2026-10-14

- **Fix: secret probes could poison the feed (2.13.0 was live ~15 minutes, then rolled back; zero records indexed).** The trapped paths are trivially induced: an `<img src=".../key.pem">` on any page makes a visitor's browser fetch one, and a prompt-injected "fetch this URL" makes ChatGPT-User or Perplexity-User fetch one from shared egress. That egress often fails rDNS verification, and `perplexity-user` was not in the verify list at all. 2.13.0 indexed those at confidence 95, which would have put OpenAI/Perplexity egress into ips.csv. Now: any request claiming an AI fetcher (verified or not) is never indexed; browser-initiated subresource or cross-site fetches (`Sec-Fetch-*`) are never indexed; everything else indexes at **confidence 40**, below the ips.csv floor (50) and the edge floor (80). The 404 still applies to everyone. Found by the automated security review of 1ed45ee.

## 2.13.0 — 2026-10-14

- **Secret-file probes get a 404 at the edge.** Wix's AI Bot Visits report (30 days) showed about 15% of AI-fetcher hits on www asking for secrets (`/credentials.json`, `/.zshrc`, `/key.pem`, `/sa.json`, `/firebase-adminsdk*.json`, `/rclone.conf`, `/@fs/…/var/run/secrets/…`, `/__vite_rsc_findSourceMapURL`). None was trapped and all of them reached origin. They now get a plain `404 Not found` at the edge for everyone. **No decoy secret is ever served**: a fake key gets scraped and reported as a leak, and an AI fetcher relays it to its user as fact. Unverified clients are indexed as `secret_probe` (with `exploit_path` on Vite `@fs` / RSC and k8s secret paths). Verified crawlers and AI fetchers get the same 404 and are only logged, never indexed: their egress is shared infrastructure. Own zones only by default (`APPLIANCE_CANARIES`).

## 2.12.0 — 2026-10-14

- **SonicWall SMA1000 canaries (CVE-2026-102255).** Pre-auth SSRF in the Appliance WorkPlace interface, CVSS 10.0, hotfixed 2026-10-06 (SNWLID-2026-0017). Exploitation attempts began 2026-10-08: crafted OPTIONS requests at the WorkPlace "Extraweb" interface aimed at the appliance's internal CouchDB (`127.0.0.1:5984`, `_rewrite`, Basic `admin:admin`). `/workplace/` answers with a minimal original WorkPlace sign-in. `/__api__/` (the login API that canary-gap's harvested SMA1000 KEV PoCs hit) answers 401 JSON. The exact exploit URL is not public, so the CouchDB SSRF markers (`extraweb`, `/_rewrite`, `:5984`, `%3a5984`) trap anywhere on our zones; bare `5984` does not, because blog slugs carry CVE numbers. Tagged `sonicwall_scan` / `sonicwall-sma1000`, with `exploit_path` on the SSRF markers. Closes a measured gap: `ttp-check` found 0 matches for `Extraweb|workplace|5984` in 17,241 blocks, 37,738 canary docs and 1,602 origin captures since 2026-09-14, because we run no SonicWall. Own zones only by default (`APPLIANCE_CANARIES`).
- **Fix: `exploit_path` is now indexed.** 2.10.0 and 2.11.0 computed `exploit_path` for Ivanti, Cisco, Palo Alto and SharePoint hits, but the indexer saved only `encoded_path`, so every exploit marker was dropped before it reached `honeypot_meta`.
- **`default_creds`.** A hit carrying a Basic `admin:admin` header is flagged `default_creds: true`. The credential itself is never stored.

## 2.11.0 — 2026-10-13

- **Cisco and Palo Alto Networks canaries, the first packs picked by measurement rather than after a KEV listing.** `scripts/canary-gap.mjs` in the platform repo joined 2,318 exploit-harvester endpoint rules to CISA KEV and these matchers. Cisco had no canary for any of its 10 KEV CVEs with harvested web paths (Cisco holds 100 KEV entries); Palo Alto had none for its 3 (15 KEV entries). Overall KEV coverage of harvested paths went from 26/137 to 37/137.
  - Cisco (`cisco_scan`): ASA/FTD WebVPN (`/+CSCOE+/`, `/+CSCOU+/`, `/+CSCOT+/`, `/+webvpn+/`, `/CSCOSSL*`, `webvpnlogin` cookie), IOS XE web UI (`/webui/`), FMC REST (`/api/fmc_platform/`, `/api/fmc_config/`, answers 401 JSON), ISE ERS (`/ers/`), SD-WAN Manager (`/dataservice/`, `/j_security_check`), Unified CM (`/ccmadmin/`, `/cucm-uds/`, `/cmplatform/`, `/webdialer/`). The `product` tag names the surface.
  - Palo Alto (`paloalto_scan`): GlobalProtect (`/global-protect/`, `/ssl-vpn/`; `prelogin.esp` answers the XML a client expects) and PAN-OS management (`/php/`, `/unauth/`, `PHPSESSID`).
  - `exploit_path` markers: `logon_hash` (CVE-2023-20198 class), traversal, UCM `installClusterStatusExecute`, `hipreport.esp`, `ztp_gate.php` (CVE-2024-0012), and `%252e%252e` (CVE-2025-0108). `encoded_path` marks encoded spellings, as before.
  - Deliberately not trapped: the generic shapes those PoCs also touched (`/api/v1/`, `/admin/`, `/status`, `/guest/`, `/auth/`, `/portal/`), because they collide with real routes on our zones. Own zones only by default (`APPLIANCE_CANARIES`).

## 2.10.0 — 2026-10-13

- **Ivanti Connect Secure canaries.** `/dana-na/`, `/dana-ws/`, `/dana-cached/` and `/dana/` answer with a minimal original Connect Secure sign-in (`DSSignInURL` cookie). Tagged `ivanti_scan` / `ivanti-connect-secure`. Traversal and the CVE-2023-46805 / CVE-2024-21887 endpoints inside those prefixes carry `exploit_path: true`, and encoded spellings carry `encoded_path: true`. `/api/v1/totp/` and `/api/v1/configuration/` are deliberately NOT trapped, because our own API lives under `/api/v1/`. Closes a measured gap: CVE-2026-104935 entered CISA KEV on 2026-10-13 with a 3-day deadline, and the edge had 0 Connect Secure-shaped probes in 2,941,882 blocks and 139,334 canary docs since 2026-01-01, because we run no Ivanti. Own zones only by default (`APPLIANCE_CANARIES`).
- **Fix: FortiGate decoy cookie.** 2.9.0 replaced the FortiGate decoy's `SVPNCOOKIE` with PeopleSoft's `PS_LOGINLIST`; the test that would have caught it was failing at release. `SVPNCOOKIE` is restored.

## 2.8.0 — 2026-10-12

- **Oracle PeopleSoft canaries.** `/PSEMHUB/` (the CVE-2026-35273 Environment Management Hub endpoint ShinyHunters / UNC6240 is mass-exploiting), `/PSIGW/`, `/psp/` and `/psc/` answer with a minimal original PeopleSoft sign-in. Matching runs on the raw and the decoded path, so the WAF-bypass spelling `/%50SEMHUB/` is caught too, and such hits carry `encoded_path: true` so the bypass variant is measurable on its own. Tagged `peoplesoft_scan` / `oracle-peoplesoft`. Measured gap it closes: 22,348 edge blocks and 51,071 canary hits since 2026-09-01 with zero PeopleSoft-shaped probes, because we run no PeopleSoft.

## 2.7.0 — 2026-10-09

- **ILIAS canaries (CVE-2026-80428).** `/ltiauth.php` and the PoCs' alternate locations (`/LTI/`, `/lti/`, `/shibboleth/`, `/ilias/`) answer as a decoy and are tagged `ilias_scan`. Public PoCs since 2026-09-03; before this, our edge had no way to see the probes.
- **MTA-STS policy host.** `mta-sts.dugganusa.com/.well-known/mta-sts.txt` is served by the worker (`mode: testing`, M365 MX). Pairs with the `_mta-sts` and `_smtp._tls` TXT records.

## 2.6.0 — 2026-10-06

- **Fortinet FortiGate appliance canaries.** SSL-VPN (`/remote/*`, incl. the CVE-2018-13379 `fgt_lang` traversal), FortiCloud SSO start, FortiOS REST API (`/api/v2/cmdb/`, `/api/v2/monitor/`) and the `/ng/` admin UI answer with a minimal original FortiGate login. Same scoping as NetScaler: own zones by default, `APPLIANCE_CANARIES` opt-in/out for customers. Tagged `fortinet_scan` / `fortinet-fortigate`. Measured gap it closes: 134,357 edge-honeypot records, zero FortiOS-shaped probes.

## [2.5.0] - 2026-10-05

### Added
- **Claude-guided onboarding.** `CLAUDE.md` is now a step-by-step playbook: prerequisites, host inventory (PRODUCT / SENSOR / SKIP), security preferences one question at a time with recommended defaults, API key via `wrangler secret put` only, generated config, dry run before deploy, live verification, rollback and the optional WAF IP-list path. `.claude/skills/edge-shield-setup/SKILL.md` surfaces it in Claude Code.
- **Policy knobs as `[vars]`:** `SHIELD_MODE`, `IOC_BLOCKING`, `IOC_MIN_CONFIDENCE`, `IOC_FEED_DAYS`, `IOC_REFRESH_MINUTES`, `SCANNER_418`, `RL_ANON`, `RL_AUTH`, `FEED_HIT_REPORTING`, `SCHEMA_INJECT_HOSTS`, `SENSOR_HOSTS` (alongside the existing `HONEYPOTS_ENABLED` and `APPLIANCE_CANARIES`). Absent vars keep 2.4.0 behavior. An unparseable value falls back to the default and logs a `config:` warning.
- **Observe mode** (`SHIELD_MODE = "observe"`). Scanner 418, IOC 403 and rate-limit 429 are not enforced. Each one is logged (`{"shield":"observe","would":...}`), tagged on the response as `X-DugganUSA-Observed`, and IOC matches are still reported to feed-efficacy with `action: 'observed'`. Rate-limit observations log once per window, not per request.
- **`SENSOR_HOSTS`**: hosts passed straight to origin, untouched, as a second guard behind routing.
- `wrangler.example.toml`: placeholder routes and every var documented. Customer config lives in `wrangler.local.toml` (gitignored); `wrangler.toml` stays DugganUSA's own deployment, now with an explicit `[vars]` block equal to the defaults.
- `scripts/verify.sh`: live PASS/FAIL probes for product and sensor hosts, in block or observe mode. Flags when Cloudflare answered before the Worker, and when the prober's own IP matched the feed.
- `test-config-observe.mjs` (80 cases): config parsing, observe vs block in the real fetch handler, sensor passthrough, and the data-center feed cache.

### Changed
- The data-center feed cache key now carries the configured `days` and `min_confidence`, so two configurations never share an entry.
- Removed the unused `IOC_CACHE_TTL` and the `IOC_REFRESH_INTERVAL` constant (now `IOC_REFRESH_MINUTES`).

## [2.4.0] - 2026-09-29

### Added
- **NetScaler ADC / Gateway appliance canaries.** Paths (case-insensitive): `/vpn/`, `/vpns/`, `/logon/LogonPoint/`, `/nf/auth/`, `/gwtest/`, `/Citrix/`, `/epa/scripts/`, `/oauth/idp/` (prefixes) and `/cgi/login`, `/saml/login`, `/menu/ss`, `/menu/neo`, `/menu/stc`, `/vpn/js/rdx/core/lang/rdx_en.json.gz`. Responds with minimal original login markup and an `NSC_TEMP` cookie. Each catch carries `honeypot_meta.product = 'citrix-netscaler'` and a matching tag. Context: CVE-2026-88771/88772 were exploited for weeks before disclosure, and 126,873 edge-honeypot records held zero NetScaler probes.
- **`APPLIANCE_CANARIES`** var. Default: on only for DugganUSA's own zones (dugganusa.com, aipmsec.com and subdomains), off everywhere else so a customer's real NetScaler is never answered by a decoy. `"true"` opts in, `"false"` disables everywhere. `HONEYPOTS_ENABLED="false"` still disables all canaries.
- 26 routes on analytics. and security.dugganusa.com. Marketing hosts are already fully routed.
- `test-appliance-canaries.mjs` (40 cases, including customer hosts, lookalike hosts, real paths and precedence).

### Fixed
- `getCanary()` called `decodeURIComponent` without a guard, so a malformed escape (`%E0%A4%A`) threw inside the Worker. It now falls back to the raw path.

### Known limit
- CVE-2026-88772 is reached over DTLS (UDP). An HTTP Worker never sees that traffic; these canaries catch the HTTP fingerprinting that precedes it.

## [2.3.0] - 2026-06-30

### Added
- **Feed-efficacy reporting (liveness loop).** When a published indicator blocks real traffic (LAYER 2 IOC match), the Worker now reports the hit back to `POST /api/v1/feed/hit` via `ctx.waitUntil()` — non-blocking, so it never delays the visitor's `403`. Privacy-preserving by contract: it sends only `{ consumer_kind: 'edge-shield', hits: [{ indicator, action: 'blocked', direction: 'inbound', count, ts }] }` — the indicator we already published, never the visitor IP, asset, or any victim-side field (the platform drops those and reports them back as `stripped`).
- Documented the **fourth** live validation axis — **Liveness** (`/api/v1/feed-efficacy`) — alongside novelty, timeliness, and accuracy. This Worker is now a reporter for that axis.

### Changed
- Refreshed IOC corpus copy from `1.10M+` to `1.5M+` (README badge, header, intelligence table, `package.json`, and the `worker.js` Service schema) to match the live platform count (~1.57M indicators).
- Reworded the **Timeliness** validation bullet to point at the live `kev-lead` ledger (positive leads, same-day, and no-receipt shown honestly with receipts) instead of asserting a fixed "~31 days ahead" average — the live ledger is the source of truth.
- Synced README footer + "What's New" header to 2.3.0.

## [2.2.0] - 2026-06-27

### Added
- Documented the three live, no-auth, durable feed-validation endpoints — novelty (`/api/v1/feed-uniqueness`), timeliness (`/api/v1/kev-lead`), and accuracy (`/api/v1/spamhaus-validation`) — so operators can independently verify feed quality. Each response carries a `source` field (`live` | `durable` | `baseline`).
- Noted new feed depth: OSV malicious-package feeds (npm + PyPI) and daily GitHub Hunt detections.

### Changed
- Aligned all IOC counts to 1.10M+ across the README badge, header, geo-header sample, intelligence table, and the `worker.js` Service schema (were 1,046,000+ / 1,043,509).
- Clarified that the STIX feed is API-key-enforced: the Worker already requires a registered key via `wrangler secret put DUGGANUSA_API_KEY`; anonymous pulls return `401`.
- Synced README footer version to 2.2.0.

## [2.1.0]

- Scanner detection (418), in-memory IOC blocking, geo-enrichment headers, honeypot canary routes.
