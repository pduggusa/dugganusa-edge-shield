// Operator extension point (2.44.0).
//
// This public build ships the no-op below: every hook does nothing, so the Worker behaves exactly as
// it would without this file. An operator's own build may place its own module here with the same
// exports. The Worker passes shared helpers in (h) rather than this file importing anything.
export function wantsPath() { return false; }              // (path, env) -> boolean, sync, cheap
export async function route() { return null; }             // ({ env, ip, ctx, path, h }) -> canary-like object or null
export function respond() { return null; }                 // ({ request, env, ip }) -> Response or null
export function observe() {}                               // ({ ip, host, path, ua, canary, env, ctx, h })
export function tellExtra() { return null; }               // ({ ip, env, h, request, canary, path }) -> extra honeypot_meta fields or null
export function onCanaryIndexed() {}                       // ({ env, request, cf, ip, canary, verifiedCrawler, verdict, h })
export function decorateDecoy() {}                         // ({ decoy, env, request, cf, ip, canary, verifiedCrawler, h })
export async function retiredFallback() { return null; }   // ({ request, env, ip, cf, h }) -> Response or null: an unlisted path on a retired host (2.49.0)
export async function decoyResponse() { return null; }     // ({ request, env, ip, cf, canary, verifiedCrawler, h }) -> Response or null (private fake 'ext')
