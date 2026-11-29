# Cloudflare error pages

Static versions of the Edge Shield block page for Cloudflare's own blocks (WAF, IP access rules, rate limiting), which never reach the Worker.

- `cf-waf.html`: WAF block (the request matched a rule)
- `cf-block.html`: IP/Country block (the address is listed)
- `cf-ratelimit.html`: rate limiting block

Cloudflare fills `::CLIENT_IP::` and `::RAY_ID::` per request, including inside the mailto link. Error Pages need a Pro plan or higher.

To use: in the Cloudflare dashboard go to Error Pages, choose "Custom page" for each type, paste the raw URL of the file, and fetch. Cloudflare stores its own copy, so after any edit you must click "Fetch custom page again". Change the contact address in the mailto link before you use these on your own zone.

They are generated from `blockPageHtml()` in `src/worker.js` with the sample IP and Ray ID replaced by those tokens and the timestamp line removed (a stored page cannot know the time).
