# Lab 08.2 — CSRF: forging a bank transfer

**Difficulty:** ★★☆☆☆ · **Time:** 45–60 min · **Port:** 19082 · **Deps:** stdlib

## Goal
The bank's `POST /transfer` trusts the session cookie alone. Simulate an attacker page that auto-submits a form so the *victim's* browser sends the transfer. Then add three independent layers and watch each one stop a different attacker:

| Attacker | Stopped by |
|---|---|
| Cross-site page (`https://evil.example`) | `SameSite=Lax`: the cookie isn't attached to a cross-site POST |
| Same-site sibling (`https://blog.bank.example`, e.g. a subdomain takeover) | `Origin` / `Sec-Fetch-Site` check: SameSite can't help, because it *is* same-site |
| Same-site sibling in a legacy browser (no `Origin`, no `Sec-Fetch-*`) | Synchronizer CSRF token |

`exploit/csrf_browser.py` models what matters: SameSite cookie attachment (including Chrome's 2-minute Lax+POST exception), `__Host-` prefix rules, and the `Origin` and `Sec-Fetch-*` headers a browser adds to a form submission. The bank listens on `127.0.0.1`, but the model treats it as `https://app.bank.example` so that "site" is meaningful.

## Setup
```bash
cd modules/08-client-side/labs/csrf-bank-transfer
python3 vulnerable/server.py 19082 &
python3 exploit/exploit.py 19082
```

## Steps
1. Read `vulnerable/server.py`. What does the server use to decide the request is from the victim? What can a third-party site make the browser send?
2. Write the attacker HTML (in a comment) and drive it through `Browser.submit_form()` from both an attacker origin and a sibling subdomain.
3. Patch. Make sure each defense works on its own: comment out one at a time and rerun the exploit to see which attacker gets through.
4. Run `bash test.sh` (it includes a functional check that the real form with a valid token still works).

<details><summary>Hint 1</summary>
The attacker can't read the response (SOP), but CSRF doesn't need to. The side effect, money moving, happens on the server.
</details>

<details><summary>Hint 2</summary>
"Same-site" means the same registrable domain. <code>blog.bank.example</code> → <code>app.bank.example</code> is same-site, so even <code>SameSite=Strict</code> cookies are sent. That's why the Origin check compares against the exact <em>origin</em>, not the site.
</details>

## Solution
**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

<details><summary>Show the solution</summary>

Attacker page:
```html
<form id=f method=POST action="https://app.bank.example/transfer">
  <input name=to value=mallory><input name=amount value=300>
</form><script>f.submit()</script>
```
Patch (`patched/server.py`):
```python
Set-Cookie: __Host-session=<id>; Path=/; Secure; HttpOnly; SameSite=Lax

def origin_ok(self):
    origin = self.headers.get("Origin")
    if origin is not None and origin != APP_ORIGIN: return False
    site = self.headers.get("Sec-Fetch-Site")
    if site is not None and site != "same-origin": return False
    return True

csrf_token = hmac.new(CSRF_KEY, session_id.encode(), sha256).hexdigest()   # embedded in the form
hmac.compare_digest(form["csrf_token"], csrf_token(sid))                   # checked on POST
```
</details>

## Why the patch works
- A CSRF attack works because the browser adds **ambient credentials** (cookies) to requests that another site initiated. Each layer removes a different assumption:
  - `SameSite=Lax` stops the browser from attaching the cookie to cross-site POSTs at all.
  - `Origin`/`Sec-Fetch-Site` are *forbidden headers*: page JavaScript can't set or forge them. They tell the server exactly who initiated the request.
  - The token is a secret the attacker's page can't read (SOP blocks reading the bank's form). The HMAC binds it to the session, so a token from the attacker's own account doesn't work for the victim.
- `__Host-` stops a sibling subdomain from *planting* a session cookie (login CSRF / fixation) in the first place.

**Not covered:** XSS on the bank's own origin. Script running in `https://app.bank.example` can read the token and sends the right `Origin`. CSRF defenses assume no XSS. GET requests with side effects are also not covered: `SameSite=Lax` *does* send cookies on top-level GET navigations, so never change state on GET.

## Detection idea
- Log and count 403 "CSRF check failed" by reason. A spike in `Origin` mismatches from one external origin is an active campaign. Mismatches from your own subdomains suggest a compromised subdomain.
- Monitor for state-changing requests with `Sec-Fetch-Site: cross-site` reaching your app at all.

## Stretch goals
1. Add a JSON API variant (`Content-Type: application/json`) and show that a cross-site form can't send it without a preflight. Then show why "just require JSON" is fragile (`text/plain` body parsed as JSON by a lenient framework).
2. Implement the **double-submit cookie** pattern and break it with cookie tossing from a sibling subdomain. Then fix it by signing the cookie or using `__Host-`.
3. Add a state-changing `GET /logout` and show that SameSite=Lax doesn't protect it.
