# Lab 06.2 — Web cache deception with a toy CDN

**Difficulty:** ★★★☆☆ · **Time:** 60–90 min · **Ports:** 19062 (origin), 19063 (caching proxy)

## Goal
A site sits behind a caching reverse proxy, a stand-in for a CDN. The proxy caches any GET whose path ends in a static extension (`.css`, `.js`, ...) and uses the path as the cache key. The origin routes anything that starts with `/account` to the private account page. You will:

1. Get the victim's private page, which contains an API key, stored in the shared cache under a URL you choose. Then read it with no cookies.
2. Patch **both** tiers: strict routing plus `Cache-Control: no-store, private` at the origin, and a proxy that obeys `Cache-Control`, refuses responses that set cookies, checks that Content-Type matches the extension, and honours `Vary`.
3. Prove that static assets are still cached after the fix.

```
 victim (cookie)                     CDN / proxy :19063                      origin :19062
     |  GET /account/x.css  ------->  ends in .css → "static"  ------------>  startswith("/account")
     |                                 key = "/account/x.css"                → private HTML, no Cache-Control
     |  <-------- 200 (MISS) ------   STORE  <-------------------------------
 attacker (no cookie)
     |  GET /account/x.css  ------->  key hit!
     |  <-------- 200 (HIT) victim's API key
```

## Setup
```bash
cd modules/06-web-fundamentals/labs/web-cache-deception
python3 vulnerable/app.py 19062 & python3 vulnerable/proxy.py 19063 19062 &
curl -si -X POST localhost:19063/login -d 'user=victim&password=hunter2'
curl -si localhost:19063/account/abc.css -H 'Cookie: session=...'   # X-Cache: MISS
curl -si localhost:19063/account/abc.css                            # X-Cache: HIT ... API key
```

## Steps
1. Find the two independent mistakes: one in `vulnerable/app.py` and one in `vulnerable/proxy.py`. Either one alone is safe. The bug only exists where they disagree.
2. Write the exploit. Try three path-confusion styles: `/account/x.css`, `/account;x.css` (matrix parameters, common in Java), and an encoded-slash variant.
3. Patch the origin and the proxy. Keep the interfaces the same.
4. Run `bash test.sh`.

<details><summary>Hint 1</summary>
Cache deception, like request smuggling, is a <em>parser differential</em>. Two components disagree about what a URL means. The proxy says "a stylesheet". The origin says "the account page".
</details>

<details><summary>Hint 2</summary>
RFC 9111 lets a cache store a response with no explicit freshness information using heuristics. A CDN "cache everything" rule goes further and overrides even explicit headers. The origin's best defense is to be explicit: <code>Cache-Control: no-store</code> on anything personalised.
</details>

## Solution
**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

<details><summary>Show the solution</summary>

Origin (`patched/app.py`):
```python
if route == "/account":            # exact match
    ...
    return self.send(200, body)    # send() adds Cache-Control: no-store, private
```
Proxy (`patched/proxy.py`, `storable()`):
```python
if status != 200 or "set-cookie" in h: return 0
cc = parse_cc(h.get("cache-control"))
if {"private","no-store","no-cache"} & cc.keys() or "public" not in cc: return 0
if ext in EXT_TYPES and not h.get("content-type","").startswith(EXT_TYPES[ext]): return 0
```
</details>

## Why the patch works
- With strict routing, `/account/x.css` is a 404. There is no private content to cache.
- Even if routing is loose somewhere else (a new framework or a rewrite rule), `no-store, private` tells any compliant shared cache not to store the page. The proxy's content-type check is a third, independent layer, similar to Cloudflare's "Cache Deception Armor".
- **Not covered:** *cache poisoning*, which is the reverse problem: the attacker makes the cache store a *malicious* response for everyone, through unkeyed inputs such as `X-Forwarded-Host`. The fix there is to key on every input that changes the response, or to strip those inputs at the edge. See the chapter, §10.

## Detection idea
- CDN logs: `cache_status=HIT` on paths that the origin would route to authenticated handlers (`/account/*`, `/settings/*`) with a static extension.
- Origin logs: authenticated 200 responses with `Content-Type: text/html` for URLs ending in `.css`/`.js`/`.png`.
- A synthetic monitor that requests `/<private-route>/probe.css` with a test account and alerts if the response is cacheable.

## Stretch goals
1. Implement **cache poisoning**: make the vulnerable app reflect `X-Forwarded-Host` into a `<script src>` and poison `/static/app.js` for all users. Then fix it by adding the header to the cache key or dropping it.
2. Add a `Vary: Cookie` header and observe the effect on hit rate. Why do CDNs often ignore `Vary: Cookie`?
3. Reproduce the "static directory" delimiter variant: `/static/..%2faccount` (the proxy normalises the path, the origin does not).
