# Lab 06.1 — CORS: reflected Origin with credentials

**Difficulty:** ★★☆☆☆ · **Time:** 45–60 min · **Port:** 19061

## Goal
An account API returns the logged-in user's API key from `GET /api/account`. Its CORS layer reflects whatever `Origin` it receives into `Access-Control-Allow-Origin` and sets `Access-Control-Allow-Credentials: true`. You will:

1. Show that a page on **any** origin, including the opaque `null` origin, can read alice's API key from her browser.
2. Patch the server with an exact-match allowlist and `Vary: Origin`.
3. Prove with `test.sh` that the attack fails, the real front-end (`https://app.bank.example`) still works, and a non-simple request from an attacker origin is stopped at preflight.

No real browser is needed. `exploit/browser_sim.py` models the three decisions a browser makes for a cross-origin `fetch(..., {credentials: "include"})`: whether the cookie is attached (SameSite), whether a preflight is needed and passes, and whether JavaScript may read the response (the Fetch spec "CORS check").

## Setup
```bash
cd modules/06-web-fundamentals/labs/cors-reflected-origin
python3 vulnerable/server.py 19061 &
curl -si -X POST localhost:19061/login -d '{"username":"alice","password":"alice-pw"}'
# copy the session cookie, then:
curl -si localhost:19061/api/account -H 'Origin: https://evil.example' -H 'Cookie: session=...'
```
Look at the response headers. What does the browser conclude from them?

## Steps
1. Read `vulnerable/server.py`, `add_cors_headers()`. Write down what the browser does when it sees `ACAO: <my origin>` + `ACAC: true`.
2. Read `exploit/browser_sim.py`, `cors_check()`. Compare it to [Fetch §4.10 CORS check](https://fetch.spec.whatwg.org/#cors-check). Why must `*` never be combined with credentials?
3. Write your own `exploit.py` that logs alice in first-party and then, as an attacker origin, reads `/api/account`. Try `null` as the origin. Which real-world pages send `Origin: null`?
4. Patch the server. Keep the interface identical.
5. Run `bash test.sh`.

<details><summary>Hint 1</summary>
CORS is enforced by the <em>browser</em>, on the <em>response</em>. The server always receives and processes the request. All the server controls is which headers come back.
</details>

<details><summary>Hint 2</summary>
`Origin: null` is sent by sandboxed iframes (`&lt;iframe sandbox="allow-scripts" srcdoc=...&gt;`), `data:` URLs, some redirects and local files. An allowlist that contains `"null"` is an allowlist that contains every attacker.
</details>

<details><summary>Hint 3</summary>
Naive fixes such as `origin.endswith("bank.example")` or `origin.startswith("https://app.bank.example")` are beaten by `https://evilbank.example` and `https://app.bank.example.evil.example`. The exploit tries both.
</details>

## Solution
**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

<details><summary>Show the solution</summary>

Exploit core (see `exploit/exploit.py`):
```python
b = Browser()
b.first_party(base + "/login", "POST", {"username": "alice", "password": "alice-pw"})
r = b.cross_origin_fetch("null", base + "/api/account")   # credentials: "include"
assert r["readable"] and b"api_key" in r["body"]
```
Patch (see `patched/server.py`):
```python
ALLOWED_ORIGINS = frozenset({"https://app.bank.example"})

def add_cors_headers(self):
    self.send_header("Vary", "Origin")
    origin = self.headers.get("Origin")
    if origin is not None and origin in ALLOWED_ORIGINS:
        self.send_header("Access-Control-Allow-Origin", origin)
        self.send_header("Access-Control-Allow-Credentials", "true")
```
Preflight returns 403 for unknown origins and only grants `GET, POST` and `Content-Type`.
</details>

## Why the patch works
- The browser's CORS check is a byte-for-byte comparison between the page's serialized origin and the single ACAO value. With an exact-match set, an attacker origin never gets an ACAO header, so the check fails and the read is blocked.
- `Vary: Origin` stops a shared cache from storing a response with `ACAO: https://app.bank.example` and serving it in answer to a request from another origin, or the reverse.
- **What it does not cover:** CORS does not stop the request from being *sent*. Simple requests (form-encoded POSTs) still reach the server with cookies, and that is CSRF (Module 08). It also does not help if an allowlisted origin has XSS, because then the attacker *is* that origin. Keep cookies `SameSite=Lax` where possible.

## Detection idea
- In access logs, alert on authenticated requests to sensitive JSON endpoints where `Origin` is present and not in the allowlist, especially `Origin: null`.
- In CI, add a check that sends `Origin: https://evil.example` to every route and fails if any response echoes it in ACAO.
- DAST tools (Burp, ZAP) flag "CORS arbitrary origin trusted". Run them in staging.

## Stretch goals
1. Add a regex allowlist (`^https://([a-z]+\.)?bank\.example$`) and find the bug if you forget to escape the dot or anchor the pattern.
2. Add a CDN in front (reuse the proxy from the cache-deception lab) and show cache poisoning of CORS headers when `Vary: Origin` is missing.
3. Model Private Network Access (`Access-Control-Request-Private-Network`) in `browser_sim.py`.
