# Lab 09.3 — OAuth: `redirect_uri` prefix matching → code theft

**Difficulty:** ★★★☆☆ · **Time:** 60 min · **Port:** 19093 · **Deps:** stdlib

## Goal
A minimal OAuth 2.0 authorization server (AS) validates `redirect_uri` by **prefix** against the registered `https://client.example.com`, and treats PKCE as optional. The victim is already signed in to the AS. Send them a crafted authorization link so the AS delivers their authorization code to `https://client.example.com.attacker.test/steal`, then redeem it and read their profile. Fix it with exact-match redirect URIs, mandatory PKCE (S256), and single-use, bound codes.

```
 attacker                  victim's browser                 AS :19093                    attacker.test
    │ phishing link ──────────► GET /authorize?client_id=webapp
    │                            &redirect_uri=https://client.example.com.attacker.test/steal
    │                            Cookie: as_session=… ───────►  prefix check passes ✔
    │                                                           user already consented
    │                          ◄──── 302 Location: https://client.example.com.attacker.test/steal?code=XYZ
    │                            GET /steal?code=XYZ ──────────────────────────────────────►  logs code
    │ POST /token code=XYZ, redirect_uri=(same evil uri), client_id=webapp (no secret, no PKCE)
    │ ◄──── access_token ──── AS
    │ GET /userinfo ──► victim's profile
```

## Setup
```bash
cd modules/09-authn-authz/labs/oauth-redirect-uri
python3 vulnerable/server.py 19093 &
curl -si "localhost:19093/authorize?response_type=code&client_id=webapp&redirect_uri=https://client.example.com.attacker.test/x&state=1" \
     -H 'Cookie: as_session=victim-session-cookie' | grep -i location
```

## Steps
1. Read `redirect_uri_ok()`. List every URI shape that passes a prefix check but leaves the client's control: subdomain-of-suffix (`.attacker.test`), userinfo (`@attacker.test`), path traversal to an open redirect on the client.
2. Steal and redeem a code. Why does `/token` accept it? (Public client, no client secret, PKCE only "if the client opted in".)
3. Patch the AS: exact match on full registered URIs, PKCE S256 required, single-use codes with a short lifetime. On redirect_uri failure, show an error page and **do not redirect**.
4. Run `bash test.sh`. The functional check runs a full legit PKCE flow and verifies a code can't be replayed.

<details><summary>Hint 1</summary>
RFC 9700 (OAuth 2.0 Security Best Current Practice) §2.1 and §4.1: "Authorization servers MUST utilize exact string matching" for redirect URIs (with a narrow exception for loopback ports in native apps).
</details>

<details><summary>Hint 2</summary>
PKCE binds the code to a secret (<code>code_verifier</code>) that only the client instance which started the flow knows. A stolen code is useless without it. That is why OAuth 2.1 makes PKCE mandatory for all clients using the code flow.
</details>

## Solution
**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

<details><summary>Show the solution</summary>

```python
CLIENTS = {"webapp": {"redirect_uris": ["https://client.example.com/callback"], "public": True}}
if q.get("redirect_uri") not in client["redirect_uris"]:
    return 400                                              # no redirect on error
if client["public"] and q.get("code_challenge_method") != "S256": return 400
...
rec = CODES.pop(code, None)                                 # single use
if not hmac.compare_digest(s256(code_verifier), rec["challenge"]): return 400
```
</details>

## Why the patch works
- Exact string comparison against full URIs leaves no parsing ambiguity: there is no "prefix", "subdomain" or "path normalization" step for an attacker to exploit.
- Even if a code leaks another way (Referer, logs, browser history, a malicious app on mobile), PKCE makes it unredeemable without the verifier that never left the legitimate client.
- Single-use codes turn replays into a detection signal. The spec also recommends revoking tokens already issued from a code that gets replayed.

**Not covered:** `state` CSRF protection on the *client* side (the client must bind `state`, or PKCE, to the user's session to stop login CSRF and code injection); IdP mix-up attacks (use the `iss` authorization response parameter, RFC 9207); open redirects *on the registered callback page itself*; token leakage from the client after redemption.

## Detection idea
- AS logs: `/authorize` requests rejected for redirect_uri mismatch, grouped by client. Sudden volume means an active phishing campaign.
- Code redemption failures with valid codes but wrong `redirect_uri` or verifier, and any replayed code: alert and revoke the grant.

## Stretch goals
1. Implement the client side: generate `state` + PKCE, store them in a `__Host-` cookie, and validate on callback. Then try a login-CSRF attack with your own code.
2. Add an implicit-flow (`response_type=token`) endpoint and show why tokens in the URL fragment survive redirects, i.e. why OAuth 2.1 removed the implicit flow.
3. Add a second AS and reproduce an IdP mix-up. Fix it with the `iss` parameter.
