# Module 09 cheat sheet: Authentication & Authorization

> Plain-English notes for [Module 09](../modules/09-authn-authz/README.md). Read this when you don't have time to reread the module, or when you've forgotten everything. Every important fact, number and lab answer is here, explained simply.
>
> **Spoiler note:** the lab answers (part 4) are written out: the bug, the attack idea, the fix and what the test checks. The hands-on commands live in each lab's own `SOLUTION.md` and `exploit/` folder, linked from part 4.

**Contents**

1. [What this module is about](#1-what-this-module-is-about)
2. [Key terms](#2-key-terms)
3. [Topic by topic](#3-topic-by-topic)
   - [Mental model: identity, credential, session, decision (README §1)](#31-mental-model-identity-credential-session-decision-readme-1)
   - [Sessions vs tokens (§2)](#32-sessions-vs-tokens-readme-2)
   - [JWT internals and attacks (§3)](#33-jwt-internals-and-attacks-readme-3)
   - [OAuth 2.0 / 2.1, PKCE and OpenID Connect (§4)](#34-oauth-20--21-pkce-and-openid-connect-readme-4)
   - [SAML, briefly (§5)](#35-saml-briefly-readme-5)
   - [MFA, WebAuthn and passkeys (§6)](#36-mfa-webauthn-and-passkeys-readme-6)
   - [Authorization models (§7)](#37-authorization-models-readme-7)
   - [Broken object-, function- and property-level authorization (§8)](#38-broken-object--function--and-property-level-authorization-readme-8)
   - [Password storage and authentication endpoints (§9)](#39-password-storage-and-authentication-endpoints-readme-9)
   - [Worked design review: "add Sign in with Google" (§10)](#310-worked-design-review-add-sign-in-with-google-readme-10)
   - [Further reading, standards and ethics](#311-further-reading-standards-and-ethics)
4. [Labs, with full answers](#4-labs-with-full-answers)
5. [Commands to remember](#5-commands-to-remember)
6. [Defense in depth](#6-defense-in-depth)
7. [Common mistakes](#7-common-mistakes)
8. [Interview questions, with short answers](#8-interview-questions-with-short-answers)
9. [If you remember nothing else](#9-if-you-remember-nothing-else)

---

## 1. What this module is about

Two questions sit behind almost every login and every API call:

- **Authentication (AuthN):** *who is this?*
- **Authorization (AuthZ):** *may they do this, to this thing?*

Most catastrophic application breaches are a failure of one of the two. And the failures are rarely in the cryptography itself. They're in the **glue code** around it:

- a JWT verifier that lets the token **choose its own algorithm**
- an OAuth server that checks redirect URIs with a **prefix match**
- an API handler that checks you're **logged in** but not that the invoice is **yours**
- a model binder that lets you set **`is_admin`** from the request body

The module takes the protocols apart message by message (sessions, JWTs, OAuth 2.0/2.1 with PKCE, OIDC, SAML, WebAuthn), then covers authorization models (RBAC, ABAC, ReBAC/Zanzibar) and the bugs that dominate real API breaches: **IDOR/BOLA, BFLA and mass assignment**.

> **The one big idea:** never let the client decide anything security-relevant. The **server** picks the JWT algorithm and key. The **server** holds the exact list of redirect URIs. The **server** decides which object you may touch and which fields you may write. Every request is checked on the server, for the specific object and action. Anything the client sends (token header, redirect URI, object ID, JSON field) is a *claim* to verify, not a fact.

**Before this module:** Module 05 (MACs, signatures, password hashing), Module 06 (cookies, SameSite, CORS), Module 08 (CSRF, XSS). Python 3.10+. The JWT lab creates a venv with the `cryptography` package; the other three labs use only the standard library.

**After this module you should be able to:**
- Explain server-side sessions vs self-contained tokens: revocation, size, and XSS/CSRF trade-offs.
- Exploit JWT `alg=none`, HS256/RS256 key confusion, `kid` injection, weak HMAC secrets and missing claim checks, and **patch** a verifier correctly.
- Draw the OAuth 2.0 authorization-code + PKCE flow and the OIDC additions from memory; explain redirect_uri manipulation, state CSRF, code interception, token leakage and mix-up.
- Explain SAML's trust model and XML signature wrapping at a concept level.
- Explain why WebAuthn/passkeys resist phishing at the protocol level, and how other MFA factors fail.
- Design authorization with RBAC, ABAC and ReBAC (Zanzibar-style), and pick between them.
- Exploit IDOR/BOLA, BFLA and mass assignment, and **patch** them with centralized, testable authorization.

---

## 2. Key terms

| Term | Plain meaning |
|---|---|
| **Authentication (AuthN)** | Proving *who* you are (password, passkey, code). |
| **Authorization (AuthZ)** | Deciding whether *this* subject may do *this action* on *this object*. |
| **Credential** | The thing you prove identity with: password, passkey, one-time code, a signed assertion from another site. |
| **Subject / principal** | The "who" in a decision: a user, a service, a bot. |
| **Session** | The server remembering "this browser is alice" after login, usually via a cookie. |
| **Session ID** | A long random string in a cookie that points to the session's row on the server. Like a coat-check ticket. |
| **Opaque token** | A random string that means nothing by itself; the server must look it up. |
| **Self-contained token** | A token that *carries* its own data (user, role, expiry) and a signature. A JWT is one. |
| **Bearer token** | Whoever holds it can use it, like cash. No proof of who you are beyond having it. |
| **Sender-constrained token** | A token bound to a key or certificate, so a thief who copies it can't use it (DPoP, mTLS). |
| **CSPRNG** | A cryptographically secure random number generator: output nobody can predict (`secrets` in Python). |
| **JWT** (JSON Web Token) | `header.payload.signature`, each part base64url-encoded. Signed, **not encrypted**. |
| **JWS / JWE** | JWS = signed JWT (readable by anyone). JWE = encrypted JWT. |
| **Claims** | The fields in a JWT payload: `sub`, `iss`, `aud`, `exp`, and so on. |
| **`alg`** | The JWT header field naming the signature algorithm (`RS256`, `HS256`, `none`...). |
| **`kid`** | "Key ID": the header field saying which key signed the token. Attacker-controlled. |
| **HMAC** | A keyed hash. The **same** secret makes and checks the tag (symmetric). HS256 = HMAC-SHA256. |
| **Digital signature** | Signed with a **private** key, checked with a **public** key (asymmetric). RS256 = RSA + SHA-256. |
| **PEM** | The text format for keys and certificates: `-----BEGIN PUBLIC KEY-----` ... |
| **JWKS** | JSON Web Key Set: a published list of an issuer's public keys. |
| **OAuth 2.0** | A protocol for **delegated authorization**: letting an app act on your behalf without your password. |
| **OIDC** (OpenID Connect) | A layer on top of OAuth that adds **authentication**: "who logged in", via an `id_token`. |
| **AS** (authorization server) | The server that logs the user in and hands out codes and tokens (Google, Okta, Entra ID). |
| **Client** | The app that wants access. **Public client** = can't keep a secret (SPA, mobile app). **Confidential client** = a server that can. |
| **Resource server** | The API that accepts access tokens. |
| **Authorization code** | A short-lived, one-time ticket the AS sends to the client's redirect URI; the client swaps it for tokens. |
| **redirect_uri** | Where the AS sends the browser (and the code) after login. |
| **PKCE** | "Proof Key for Code Exchange" (say "pixie"). The client proves at the token step that it's the same client that started the flow. |
| **`state`** | A random value the client sends and checks on return, to stop CSRF on the callback. |
| **`nonce`** | A random value bound into the `id_token`, to stop ID-token replay. |
| **Access / refresh / ID token** | Access token = key to call the API. Refresh token = gets new access tokens. ID token = a JWT telling the *client* who logged in. |
| **SAML** | An older XML-based single sign-on standard, common in enterprises. |
| **IdP / SP** | Identity Provider (who logs you in) / Service Provider (the app you're logging into). |
| **MFA** | Multi-factor authentication: something you know + have + are. |
| **TOTP** | Time-based one-time password: the 6-digit codes from an authenticator app. |
| **WebAuthn / passkey** | Login with a key pair stored on your device; the browser binds it to the real website. Passkey = a WebAuthn credential synced across your devices. |
| **RP / RP ID** | Relying Party: the website using WebAuthn. RP ID = its domain, e.g. `bank.example`. |
| **RBAC / ABAC / ReBAC** | Role-based / Attribute-based / Relationship-based access control. |
| **Zanzibar** | Google's global relationship-based authorization system (2019 paper). |
| **IDOR / BOLA** | Insecure Direct Object Reference / Broken Object Level Authorization: same bug. You can read objects that aren't yours by changing an ID. |
| **BFLA** | Broken Function Level Authorization: a normal user can call an admin *function*. |
| **Mass assignment / BOPLA** | Writing fields you shouldn't (`is_admin`) because the server binds the whole request body. BOPLA = Broken Object Property Level Authorization. |
| **DTO** | Data Transfer Object: a schema listing exactly which fields an operation accepts or returns. |
| **Confused deputy** | A trusted program tricked into using its power for someone weaker. |
| **Login CSRF** | Tricking a victim's browser into logging into the *attacker's* account. |
| **Credential stuffing** | Trying username/password pairs leaked from other sites. |
| **Constant-time compare** | Comparing secrets in a way that takes the same time whether they match early or late (`hmac.compare_digest`). |
| **RFC** | "Request for Comments": the official internet standards documents. |

---

## 3. Topic by topic

### 3.1 Mental model: identity, credential, session, decision (README §1)

Every login and request goes through four stages. Each stage breaks in its own way.

| Stage | What it is | How it breaks |
|---|---|---|
| **Credential** | Password, passkey, OTP, a federated assertion (a signed "this is alice" from Google/SAML) | Phishing, credential stuffing, weak MFA, SIM swap |
| **Identity** (subject) | The proven "who": `alice@corp` | Account recovery, account linking, federation bugs |
| **Session / token** | The thing that remembers the identity on later requests (bearer or bound) | Theft, fixation, forgery (JWT), no revocation |
| **Policy decision** | Inputs: subject, action, resource, context → **allow / deny** | Missing checks (IDOR), wrong layer (UI-only), confused roles, mass assignment |

The first three stages are **authentication**. The last is **authorization**.

**Three principles to carry through the whole module:**

1. **Every request is authorized on the server, for the specific object and action.** The UI hiding a button is not authorization. An attacker doesn't use your UI; they send raw HTTP.
2. **Tokens are claims. Verification decides whether to believe them.** Every field you use from a token must be covered by a signature that you verified, with an algorithm *you* chose and a key *you* trust, and you must check audience, issuer and expiry.
3. **Bearer credentials are only as safe as every place they travel.** Prefer short lifetimes, binding (DPoP, mTLS, `__Host-` cookies), and the ability to revoke.

> Analogy: a token is like a wristband at a festival. Principle 2 says: check the wristband is real (signature), from *this* festival (issuer/audience) and *today's* colour (expiry). Principle 1 says: the wristband gets you in the gate, but each stage still checks whether your ticket covers *that* stage.

---

### 3.2 Sessions vs tokens (README §2)

#### How it works (§2.1)

There are two ways to remember who someone is after login.

**1. Server-side session (opaque ID).** The cookie holds only a random ID, **≥128 bits from a CSPRNG**. The server keeps a table from ID to session data:

```
Set-Cookie: __Host-sid=Gk3...Q; Path=/; Secure; HttpOnly; SameSite=Lax
server: sessions["Gk3...Q"] = {user: 42, mfa: true, created: t0, last_seen: t1, ...}
```

Like a coat-check ticket: the ticket is just a number; the coat stays behind the counter.

What each cookie attribute does:
- **`__Host-` prefix:** the browser only accepts the cookie if it's `Secure`, has `Path=/` and has **no** `Domain`. So a sibling subdomain can't plant or overwrite it (blocks cookie injection).
- **`Secure`:** sent only over HTTPS.
- **`HttpOnly`:** JavaScript can't read it, so an XSS bug can't steal it (though XSS can still *act* in the session).
- **`SameSite=Lax`:** not sent on most cross-site requests, which blocks most CSRF.

**2. Self-contained token (JWT/PASETO).** The token *carries* the data, signed by the issuer. Any service with the key can verify it without a database lookup. Like a signed letter of introduction: anyone who knows the signature can check it on the spot.

| Property | Opaque server session | Self-contained signed token |
|---|---|---|
| **Revocation** | Delete the row: immediate | Hard: wait for `exp`, or keep a denylist (which is a session store again) |
| **Verification cost** | Database/cache lookup | Signature check (CPU), no network |
| **Size** | ~32 bytes | 500 bytes to several KB |
| **Data exposure** | Nothing in the client | Payload is base64, **not encrypted** (JWS) |
| **Cross-service use** | Needs a shared store or introspection | Easy; that's the point (and the risk) |
| **Typical failure** | Fixation, predictable IDs, no rotation | Verification bugs, long lifetimes, no revocation, stored in `localStorage` |

**The production default:**
- **Browser-facing web app:** opaque session in a `__Host-` HttpOnly cookie.
- **Service-to-service or API access:** short-lived JWTs, **5–15 minutes**, paired with refresh tokens you *can* revoke.
- **SPA using OAuth:** the **BFF** (backend-for-frontend) pattern. A small server keeps the OAuth tokens and gives the browser only a session cookie. Tokens never touch JavaScript.

#### Session fixation (§2.2)

**How it breaks:** the attacker gets the victim to log in using a session ID **the attacker already knows**. Ways to plant it: a URL parameter (`;jsessionid=...`), cookie injection from a sibling subdomain, or a shared kiosk. If the server keeps the **same ID** after login, the attacker's copy is now logged in as the victim.

> Analogy: someone hands you a coat-check ticket they photocopied first. You check in your coat with it. Now they can collect your coat.

**The fix: rotate the session ID on every privilege change.** On successful login: copy what you need, clear the old session, generate a **new random ID**, **invalidate the old one server-side**, then store the user and `auth_time`.

Rotate on: **login, logout, privilege elevation** (sudo mode, MFA completion), and **password change**. Also: never accept session IDs from URLs, and use `__Host-` cookies to block injection.

**Detection:** the same session ID used before and after authentication from different IPs or user agents; session IDs arriving in query strings.

#### Session management checklist (§2.3)

| Control | Example value | Why |
|---|---|---|
| **Idle timeout** | e.g. 30 minutes | A forgotten logged-in laptop expires |
| **Absolute timeout** | e.g. 12 hours | Even an active stolen session dies eventually |
| **Server-side logout** | Delete the row | Logout that only deletes the cookie leaves a working session |
| **"Log out everywhere" on password change** | Kill all of the user's sessions | The attacker who caused the reset is kicked out |
| **Re-authentication for sensitive actions** | Require a recent `auth_time` (the OIDC `max_age` idea) | A stolen session can't change the password or email without the password |
| **Loose device binding** | Device signals for anomaly detection | Not hard IP binding: mobile networks change IPs constantly |

---

### 3.3 JWT internals and attacks (README §3)

#### How it works (§3.1)

A JWT (in JWS compact form) is **three base64url segments joined by dots**:

```
eyJhbGciOiJSUzI1NiIsImtpZCI6ImsxIn0 . eyJzdWIiOiJhbGljZSIs... . kXy9...
└──────────── header ─────────────┘   └──── payload ───────┘   └ signature ┘
```

- **base64url** is base64 with `-` and `_` instead of `+` and `/`, and no `=` padding. It's an **encoding**, not encryption. Anyone can decode it.
- The **signature** is computed over the exact ASCII text `base64url(header) + "." + base64url(payload)`, as encoded. Not over re-serialized JSON.

> **Decoding the sample:** the header segment `eyJhbGciOiJSUzI1NiIsImtpZCI6ImsxIn0` decodes to `{"alg":"RS256","kid":"k1"}`. (The lab's real tokens also include `typ`, written as `{"alg": "RS256", "typ": "JWT", "kid": "k1"}`.)

The example payload: `{"sub":"alice","role":"user","iss":"https://auth..","aud":"bank-api","iat":1797000000,"nbf":1797000000,"exp":1797000900}`. Note `exp − iat = 900` seconds = **15 minutes**.

**The `alg` options:**

| `alg` | What it is | Key type |
|---|---|---|
| **HS256** | HMAC-SHA256 | One **shared secret** that both signs and verifies (symmetric) |
| **RS256** | RSA signature (RSASSA-PKCS1-v1_5) + SHA-256 | Private key signs, public key verifies |
| **PS256** | RSA-PSS (a more modern RSA padding) + SHA-256 | Private / public |
| **ES256** | ECDSA on curve P-256 | Private / public |
| **EdDSA** | Ed25519 signatures | Private / public |
| **none** | "Unsecured JWS", **no signature at all** (RFC 7515 §A.5) | None. Never accept it at an API. |

**Registered claims (RFC 7519):**

| Claim | Meaning | What you check |
|---|---|---|
| `iss` | Issuer: who made the token | Equals your expected issuer |
| `sub` | Subject: who it's about | Use it only after everything else passes |
| `aud` | Audience: which service it's for | Contains *your* service name |
| `exp` | Expiry time (Unix seconds) | Now is before it (small leeway) |
| `nbf` | Not before | Now is after it |
| `iat` | Issued at | Sanity check |
| `jti` | Unique token ID | Replay detection, denylists, joining to issuance logs |

**JWS is signed, not encrypted.** Never put secrets in a JWT payload. JWE is the encrypted form.

**The correct verification order (learn this):**

1. Split into **exactly 3 parts**; base64url-decode the header; it must parse as a JSON **object**.
2. Look up the key by `kid` in a **fixed registry** (or a pinned JWKS URL), and get the **expected algorithm** with it. Reject if `header.alg != expected`. **The server picks the algorithm.**
3. Verify the signature over the **original encoded** `header.payload`, using that **typed** key.
4. Decode the payload; validate `exp` (small leeway), `nbf`, `iss == expected`, `aud` contains me, plus app claims (`typ`, `scope`, tenant).
5. **Only now** trust `sub`, `role`, `scope`.

> Analogy: a bouncer checking an ID. He doesn't let the ID card tell him which security features to look for ("I'm the kind of ID that has no hologram"). He knows what a real one looks like and checks for exactly that.

#### How it breaks (§3.2)

**(a) `alg: none`.** The library honours the "unsecured" algorithm. The token is `header.payload.` with an **empty** signature, and the server accepts whatever the payload says. Many libraries were vulnerable (disclosed in **2015 by Tim McLean**). Variants like `None`, `NONE`, `nOnE` beat case-sensitive denylists.

**(b) HS256/RS256 key confusion (CVE-2015-9235** in node `jsonwebtoken`, and others). The root cause is an API shaped like `verify(token, key)` that **dispatches on the token's `alg`**:
- The server's "key" variable holds its RSA **public** key (as PEM text), meant for RS256.
- The attacker sets `alg: HS256`. Now the server feeds that same public key into **HMAC as the shared secret**.
- The public key is public. So the attacker can compute the very same HMAC and the server accepts it.

> Analogy: a lock that accepts either a key *or* a password, and if you choose "password", the password is the serial number printed on the outside of the lock.

**(c) `kid` injection.** `kid` comes from the attacker. If the server uses it to *build* a key lookup instead of as a dictionary key:
- **path traversal:** a `kid` pointing at `/dev/null` reads an empty file, so the HMAC key is empty and anyone can sign;
- **SQL injection:** a `kid` that makes the key query return an attacker-chosen string;
- **command injection** if `kid` reaches a shell.

**(d) `jku` / `x5u` / embedded `jwk`.** These headers point to a key-set URL or embed a key directly. A verifier that fetches or uses them lets the attacker **supply their own key** and sign with it. **CVE-2018-0114** in `node-jose` accepted an embedded `jwk`. Fix: ignore these headers; pin the JWKS URL in config.

**(e) Weak HMAC secrets.** HS256 with `secret`, `changeme` or the app name. One captured token is an **offline oracle**: the attacker guesses secrets on their own machine until the HMAC matches (hashcat has a mode for this, **16500**). No rate limit can help because the server is never contacted. **HS256 secrets must be ≥256 bits of randomness, never human-chosen.**

**(f) Missing claim validation.**
- No `exp` check → stolen tokens work forever.
- No `aud` check → a token minted for service A is accepted by service B (cross-service relay, a confused deputy).
- No `iss` check → tokens from **another tenant's IdP** are accepted (a classic multi-tenant bug).
- `nbf` ignored.

**(g) Other classics.**
- **ECDSA "psychic signatures", CVE-2022-21449:** Java 15–18 accepted signatures with **r = s = 0** for ES256. A blank piece of paper passed as a valid signature for anything. Fix: patch the JDK.
- **JSON parser differentials with duplicate keys:** `{"role":"user","role":"admin"}`. One parser takes the first, another the last. If the verifier and the app use different parsers, they disagree on your role.
- **`typ` confusion:** an **ID token accepted as an access token**. Fix: check `typ` (`at+jwt` per RFC 9068 for access tokens) and `aud`.

#### The exploit at a concept level (§3.3, Lab 09.1)

- **`alg=none`:** take a real token's claims, change `role` to `admin`, write a header saying `"alg":"none"`, leave the signature empty.
- **Key confusion:** download the server's public key from `/.well-known/jwks.pem` (public by design), write a header saying `"alg":"HS256"`, and compute the HMAC over `header.payload` using the **exact PEM bytes** as the secret.

Both reach `/admin` on the vulnerable server. Hands-on: [the lab's SOLUTION.md](../modules/09-authn-authz/labs/jwt-alg-confusion/SOLUTION.md).

#### The patched verifier (§3.4)

The key ideas, from `patched/server.py`:

```python
KEYS = {"k1": ("RS256", PUBLIC_KEY)}          # kid -> (expected alg, typed key OBJECT)
expected_alg, key = KEYS[header["kid"]]        # unknown kid -> reject
if header.get("alg") != expected_alg: raise TokenError
key.verify(sig, f"{h_b64}.{p_b64}".encode(), padding.PKCS1v15(), hashes.SHA256())
# then: exp/nbf (leeway <= 60 s; the lab uses 30 s), iss == ISSUER, AUDIENCE in aud
```

Why each part matters:
- **The algorithm comes from server config**, never from the token. The token's `alg` is only *compared*, never used to pick code.
- **Typed keys:** `PUBLIC_KEY` is an `RSAPublicKey` object, not bytes. You can't feed it into HMAC, so confusion is impossible *by construction*.
- **`kid` is only a dictionary key** into a fixed map, never a path or a query.

**With a library (what you'd really do):**
```python
jwt.decode(tok, key, algorithms=["RS256"], audience="bank-api", issuer=ISSUER,
           options={"require": ["exp", "iat", "iss", "aud", "sub"]})
```
In **PyJWT 2.x the `algorithms=` argument is mandatory**, precisely because of attacks (a) and (b).

**Why it's enough:** the attacker can no longer influence the algorithm or the key, and the claims that scope the token are enforced.

**What it doesn't cover:**
- **Token theft.** A bearer token works for whoever holds it. Mitigate with a short `exp`, **sender-constraining** via **DPoP (RFC 9449)** or **mTLS-bound tokens (RFC 8705)**, and **refresh-token rotation with reuse detection**.
- **Revocation before `exp`** (needs a `jti` denylist or very short lifetimes).

#### How to detect it in production (§3.5)

- Log rejected tokens' **headers** (never the full token, which is a credential). Alert on unexpected `alg`, unknown `kid`, and any `jku`/`x5u`/`jwk`.
- Alert on **privileged tokens with no matching issuance log** (join on `jti`).
- Alert on the **same `jti` used from very different networks**.

---

### 3.4 OAuth 2.0 / 2.1, PKCE and OpenID Connect (README §4)

#### Roles and the core idea (§4.1)

OAuth is **delegated authorization**: a **resource owner** (the user) lets a **client** (an app) access a **resource server** (an API) with limited **scope**, using tokens from an **authorization server (AS)**, *without giving the client their password*.

> Analogy: a hotel key card. You (owner) ask the front desk (AS) to give the cleaner (client) a card that opens only your room (scope) for today (expiry). The cleaner never learns your passport details.

**OpenID Connect (OIDC)** adds **authentication** on top:
- an **`id_token`**: a JWT *about the user*, with **audience = the client** (it's for the app, not for calling APIs);
- the **`/userinfo`** endpoint.

#### Authorization code flow with PKCE (§4.2): the one to know cold

```
Browser            Client app                       Auth server (AS)         API
  | click Login       |                                 |                      |
  |------------------>| 1. make state, nonce,           |                      |
  |                   |    code_verifier (random)       |                      |
  |                   |    code_challenge = B64URL(SHA256(verifier))           |
  |<-- 302 /authorize?client_id, redirect_uri, scope, state, nonce,            |
  |        code_challenge, code_challenge_method=S256    |                      |
  |---------------------------------------------------->| 2. log user in       |
  |                                                     | 3. consent           |
  |                                                     | 4. EXACT redirect_uri|
  |<-- 302 https://app/cb?code=X&state=S&iss=... -------|                      |
  |------------------>| 5. check state, check iss       |                      |
  |                   | 6. POST /token code, redirect_uri, code_verifier ----->|
  |                   |                                 | 7. code unused? bound|
  |                   |                                 |    to client+URI?    |
  |                   |                                 |    SHA256(v) == C?   |
  |                   |<-- access, refresh, id tokens --|                      |
  |                   | 8. validate id_token: sig, iss, aud == client_id, exp, nonce
  |                   | 9. GET /api  Bearer access_token ---------------------->|
  |                   |                                 |   10. check aud, scope
```

Step by step in plain words:
1. The client invents three random values: **`state`** (anti-CSRF), **`nonce`** (anti-replay for the ID token) and **`code_verifier`**. It stores all three **in the user's session**.
2. **PKCE numbers:** the `code_verifier` is a random string **43 to 128 characters** long (RFC 7636). The client sends only its hash: `code_challenge = BASE64URL(SHA256(code_verifier))`, with **`code_challenge_method=S256`**. A SHA-256 hash in base64url is always **43 characters**. (The other method, `plain`, sends the verifier itself and gives far less protection; don't accept it.)
3. The AS logs the user in, gets consent, and checks the redirect URI **exactly**.
4. The AS redirects to the client's callback with a **short-lived, single-use code** plus `state` and `iss`.
5. The client checks `state` matches the session, and `iss` is the AS it started with (**RFC 9207**).
6. The client swaps the code for tokens over the **back channel** (server-to-server POST, not the URL), sending the original `code_verifier`.
7. The AS checks `SHA256(verifier) == challenge`. Only the client instance that started the flow knows the verifier.
8. The client validates the `id_token` (signature, `iss`, `aud == client_id`, `exp`, `nonce`).
9. The client calls the API with the access token; the API checks `aud` and `scope`.

> Analogy for PKCE: at the coat check you get a ticket (the code), but you also wrote a secret word on a card and gave them only a fingerprint of it (the challenge). To collect, you must say the word. Someone who steals the ticket from your pocket still can't collect.

**What each piece defends against:**

| Element | Defends against |
|---|---|
| `state` bound to the user's session | CSRF on the callback (login CSRF: attacker's code injected into the victim's session) |
| PKCE (`code_challenge` / `code_verifier`) | Code interception (malicious app on the same custom URI scheme, codes leaked in logs/Referer) and code injection |
| Exact `redirect_uri` matching | Codes/tokens delivered to attacker-controlled endpoints |
| Code: single use, **~1 minute** lifetime, bound to client + redirect_uri | Replay; codes used by another client |
| `nonce` in the `id_token` | ID-token replay/injection |
| `iss` response parameter (RFC 9207) | IdP mix-up attacks with multiple ASes |
| Back-channel token exchange (not the URL) | Tokens leaking via history, Referer, logs |
| Client authentication (confidential clients) | Stolen codes redeemed by others (PKCE covers public clients) |

#### OAuth 2.1 changes (§4.3)

OAuth 2.1 (still an IETF draft) consolidates the **Security Best Current Practice, RFC 9700 (2025)**:

| Change | Why |
|---|---|
| **PKCE required** for all clients using the code flow | Stolen codes become useless |
| **Implicit grant removed** (`response_type=token`) | Tokens in URL fragments leak via history, Referer and open redirects, and can't be sender-constrained |
| **Password grant removed** (Resource Owner Password Credentials) | The client sees the password, which defeats the point and blocks MFA and federation |
| **Exact redirect URI matching** | Only exception: port can vary for native-app loopback URIs (`http://127.0.0.1:<any port>/cb`) |
| **Public-client refresh tokens** must be sender-constrained or rotated with reuse detection | A stolen refresh token is a long-lived key |
| **No bearer tokens in query strings** | URLs get logged everywhere |

#### Attacks (§4.4)

**(a) redirect_uri manipulation (Lab 09.3).** Loose validation (prefix, subdomain wildcard, path prefix, regex) plus a phishing link makes the AS deliver the victim's code to the attacker. If the registered value is `https://client.example.com`, these all *start with it* but leave the client's control:

| Shape | Example | What a real URL parser sees |
|---|---|---|
| **Prefix / DNS suffix** | `https://client.example.com.attacker.test/steal` | Host is a subdomain of `attacker.test` |
| **Userinfo** | `https://client.example.com@attacker.test/` | Everything before `@` is a *username*; host is `attacker.test` |
| **Path + open redirect** | `https://client.example.com/cb/../open-redirect?to=…` | Host is legit, but the path escapes `/cb` and bounces the code onward |
| **Subdomain wildcard** | `https://attacker.client.example.com/` | Fine only until any subdomain is taken over |

Fix: **exact string match on full URIs (RFC 9700 §4.1.3)**. PKCE makes a stolen code unredeemable anyway.

**(b) Missing or unchecked `state` (callback CSRF / login CSRF).**
1. The attacker starts a login with **their own** account and stops just before the callback, holding a valid code.
2. They lure the victim's browser to `https://app/cb?code=ATTACKER_CODE`.
3. With no `state` check, the app redeems it. The victim is now **logged into the attacker's account** (and may type private data into it).
4. Worse, in "connect your Google account" features, the attacker's external account gets **linked to the victim's app account**: a full, persistent account takeover.

Fix: an unguessable `state`, **bound to the user's session**, checked on callback, single-use. PKCE also prevents it when the verifier is bound to the session.

**(c) Authorization code interception.** On mobile, several apps can register the same custom URI scheme (`myapp://callback`). A malicious app receives the code. **PKCE (RFC 7636) was designed for exactly this.** Also use claimed HTTPS links (iOS Universal Links / Android App Links), which only the real domain owner's app can claim.

**(d) Token leakage.** Implicit-flow tokens in URL fragments survive redirects. Codes or tokens in query strings leak via the **`Referer`** header to third-party resources on the callback page, server logs, browser history and proxies. Fix: code flow + PKCE; `Referrer-Policy: no-referrer` on callback pages; redirect immediately after consuming the code; never put tokens in URLs.

**(e) Mix-up attacks.** A client that supports several ASes is tricked into sending a code from honest **AS-B** to attacker **AS-A**'s token endpoint (Fett, Küsters, Schmitz, CCS 2016). Fix: per-AS redirect URIs, or the **`iss` response parameter (RFC 9207)**, checked against the AS the flow was started with.

**(f) Scope and audience problems.**
- A token for API A replayed to API B (no `aud` check).
- Clients requesting broad scopes.
- **Consent phishing ("illicit consent grant")**: a malicious app asks for `Mail.Read`, the user clicks Accept, and **no password is stolen at all**.
- Fix: audience-restricted tokens (**resource indicators, RFC 8707**), admin consent policies, app verification.

**(g) Pre-account takeover / email trust.**
- The app links accounts by an **unverified `email` claim** from an IdP that doesn't verify email.
- Or the attacker **pre-registers** the victim's email with a password before the victim ever signs in via SSO, then shares the account.
- Fix: link accounts by **`iss` + `sub`** (the stable, unique pair). Trust `email` only when `email_verified` is true, and only from IdPs you trust for that domain.

#### Vulnerable vs patched AS validation (§4.5)

| | Vulnerable | Patched |
|---|---|---|
| Redirect check | `uri.startswith(registered)` (prefix) | `redirect_uri in client["redirect_uris"]` (exact full-URI match) |
| On a bad redirect URI | (error) | **400 error page; never redirect** (redirecting to an unvalidated URI = an open redirect) |
| PKCE | Only if the client sent a challenge | Public clients **must** send `S256` |
| Code use | Looked up, never deleted | `CODES.pop(...)`: **single-use**, burned even on a failed attempt |
| Verifier compare | `==` | `hmac.compare_digest` (constant time) |

**How to detect it in production:**
- AS logs: `redirect_uri` mismatches (often a live phishing campaign).
- **Code replay** → revoke the whole grant.
- Token endpoint calls with mismatched `redirect_uri`.
- Unusual new OAuth app consents in your IdP (consent phishing).

---

### 3.5 SAML, briefly (README §5)

**How SAML 2.0 Web SSO works:** the IdP signs an XML `<Response>`/`<Assertion>` that says who the user is (subject) and their attributes. The browser POSTs it to the Service Provider's **ACS URL** (Assertion Consumer Service: the SP's login endpoint). The SP verifies the XML signature.

**XML Signature Wrapping (XSW).** The signature points at the signed element **by ID** (`<ds:Reference URI="#abc">`). The trouble is that two different parts of the SP look for "the assertion" in two different ways:
- **Signature verification** finds the element with ID `abc`, and it checks out.
- **Business logic** reads "the first Assertion in the document" with a different XPath.

The attacker keeps the real signed assertion (so verification passes) and inserts a **forged, unsigned** assertion where the business logic looks. The app logs them in as whoever the forged one says (e.g. `admin@corp`).

> Analogy: a notary stamps page 5 of a contract. The clerk checks page 5 has a valid stamp, but the manager only ever reads page 1, which the attacker slipped in unstamped.

**Other SAML classics:**
- **Comment injection in NameID** (`admin@corp<!---->.evil.com`): canonicalization drops the comment for the signature, but some libraries read only the first text node, `admin@corp` (Duo Labs, 2018; several libraries).
- Accepting **unsigned** assertions.
- Not checking `Audience`, `Recipient`, `NotOnOrAfter` or `InResponseTo` → replay.
- **XXE** in the SAML XML parser (Module 07).
- **"Golden SAML":** a stolen IdP signing key forges anything; used in the **SolarWinds** campaign.

**Defenses:** a maintained library, kept patched; verify, then **only use the exact signed element the verifier returns**; require signed assertions; validate audience, recipient, time and `InResponseTo`; disable DTDs; protect and monitor IdP signing keys (HSM).

---

### 3.6 MFA, WebAuthn and passkeys (README §6)

#### Why most MFA is phishable (§6.1)

| Factor | Main attack | Notes |
|---|---|---|
| **SMS OTP** | SIM swap, SS7 interception, phishing relay | NIST SP 800-63B classes it as "restricted" |
| **TOTP** (authenticator app) | Real-time phishing relay: an **Evilginx-style reverse proxy** captures password + code + session cookie | Better than SMS; still phishable |
| **Push approval** | **MFA fatigue / push bombing** (Uber, 2022) | Mitigate with **number matching** + showing context (location, app) |
| **Email magic links** | Mailbox compromise, link forwarding | |
| **WebAuthn / passkeys** | **Not phishable by design** | Account **recovery** becomes the weak point |

Why TOTP is phishable: a 6-digit code is a **secret you type**. You can type it into a fake site just as easily as the real one, and a proxy forwards it to the real site within its 30-second window.

#### How WebAuthn works and why it resists phishing (§6.2)

**Registration:**
- The authenticator creates a **new key pair per (RP ID, user)**, e.g. for `bank.example`.
- The **private key never leaves** the authenticator (TPM, Secure Enclave, a security key, or a synced passkey provider).
- The RP stores `{credential_id, public_key, sign_count}`.

**Authentication:**
1. RP → browser: a random **challenge**, `rpId = "bank.example"`, and allowed credentials.
2. The **browser** builds `clientDataJSON = {type: "webauthn.get", challenge, origin: "https://bank.example"}`. The origin is filled in **by the browser**, not by the page.
3. The authenticator finds the key for that `rpId`; the browser enforces that `rpId` matches the **calling origin**; the user verifies (fingerprint/face/PIN); the authenticator signs `authenticatorData || SHA256(clientDataJSON)`.
4. RP verifies: signature with the stored public key; challenge matches; `origin == https://bank.example`; `rpIdHash == SHA256("bank.example")`; the UV/UP flags (user verified / user present); the sign counter (for non-synced keys, to spot cloned authenticators).

**Why it resists phishing: origin binding.**
- On `https://bank-example.evil`, the browser **refuses** to use bank.example's credential at all.
- Even a relaying proxy can't produce a signature over the right `origin`, because the browser writes the origin it really sees into the signed data.
- There's **no shared secret to type** into a fake page.

> Analogy: TOTP is a password that changes every 30 seconds; you can still read it out to a con artist. WebAuthn is a key that physically only fits the real bank's door. At a fake door it simply won't turn.

**Passkeys** are WebAuthn credentials **synced across devices** by a platform provider (Apple, Google, a password manager). That trades device binding for usability, and moves the risk to the **sync account** and to **account recovery**, which should then be as strong as the passkey.

**Remaining risks:**
- Account recovery and **helpdesk social engineering** (the **MGM 2023** pattern).
- **Session cookie theft after login** (infostealer malware). Mitigate with device-bound session credentials and short sessions.
- **Downgrade** to weaker factors that are still enabled next to the passkey.
- Malicious browser extensions on the endpoint.

---

### 3.7 Authorization models (README §7)

#### RBAC: Role-Based Access Control (§7.1)

Permissions attach to **roles**; users get roles: `admin`, `editor`, `viewer`.
- **Good for:** coarse, organization-wide capabilities ("can access the billing admin").
- **Breaks down for:** per-object decisions ("can edit *this* document"). You end up with **role explosion**: `editor-project-42`, `editor-project-43`...

#### ABAC: Attribute-Based Access Control (§7.2)

Decisions look at **attributes** of the subject, resource, action and environment:
```
allow if subject.department == resource.department
      and action in {"read"} and environment.time in business_hours
      and subject.clearance >= resource.classification
```
- Written in policy languages: **OPA/Rego, AWS Cedar, XACML**.
- **Powerful and centralizable.**
- **Risks:** complex policies are hard to review; attribute **freshness and source of truth** matter. Ask: *who can set `subject.department`?* If the user can edit it, the policy is worthless.

#### ReBAC: Relationship-Based Access Control and Zanzibar (§7.3)

Permissions come from **relationships in a graph**. This is how sharing works in Google Drive, GitHub and Slack. Google's **Zanzibar paper (USENIX ATC 2019)** stores **relation tuples** of the form `object#relation@subject`:

```
document:readme#owner@user:alice                 alice owns readme
document:readme#parent@folder:eng                readme is in folder eng
folder:eng#viewer@group:engineering#member       members of engineering can view eng
group:engineering#member@user:bob                bob is in engineering
```

A **schema** says how relations combine:
```
definition document {
  relation owner: user
  relation parent: folder
  relation viewer: user | group#member
  permission view = viewer + owner + parent->view   // "+" = union; "parent->view" = inherit from the folder
  permission edit = owner
}
```

**Walking a check:** `check(document:readme#view@user:bob)`:
bob a viewer of readme? no → owner? no → readme's parent is `folder:eng` → can bob view eng? eng's viewers are `group:engineering#member` → bob is a member → **allowed**.

**The "new enemy" problem and zookies.** In a distributed system, ACL changes and content changes can be applied out of order. Example: you **remove Mallory** from a folder, *then* add a secret document. If the check for the new document runs against a **stale snapshot from before the removal**, Mallory sees it. Zanzibar's fix: **"zookies"** (consistency/snapshot tokens). A write returns a zookie; the content stores it; later checks must be evaluated at a snapshot **at least as fresh** as that zookie.

Open-source implementations: **SpiceDB** (its tokens are called ZedTokens), **OpenFGA**, **Ory Keto**, **Permify**.

#### Which model when? (§7.4)

| Need | Model |
|---|---|
| Coarse org capabilities (admin console, feature flags) | **RBAC** |
| Contextual rules (region, time, device posture, data classification) | **ABAC** (OPA, Cedar) |
| User-to-user sharing, hierarchies, multi-tenant collaboration | **ReBAC** (Zanzibar-style) |
| Real systems | **Combine them.** Cedar and SpiceDB both mix roles, attributes and relationships. |

> **Interview tip:** for "design authorization for a Google-Docs-like product", talk about: ReBAC tuples and inheritance; the **check API at every object access**; consistency (new-enemy problem); **list/filter queries** ("which docs can bob see?" is harder than a single check); caching; auditing; and testing (policy unit tests).

---

### 3.8 Broken object-, function- and property-level authorization (README §8)

The three levels, side by side:

| Level | The question | Bug name | Example |
|---|---|---|---|
| **Object** | May alice read *invoice 1003*? | **IDOR / BOLA** | `GET /invoices/1003` returns bob's invoice |
| **Function** | May alice call *this function* at all? | **BFLA** | A normal user calls `DELETE /api/users/42` |
| **Property** | May alice *set* or *see* this field? | **Mass assignment / BOPLA** | `PATCH /me {"is_admin": true}` |

#### IDOR / BOLA (§8.1, Lab 09.2)

**How it breaks:** the handler loads an object by a **client-supplied ID** and returns it after checking only **authentication**.

**The fix: authorization is part of the data access.**
```python
row = DB.execute("SELECT ... FROM invoices WHERE id = ? AND owner = ?", (invoice_id, caller)).fetchone()
if not row: return 404                  # same response for "missing" and "not yours"
```
- `caller` comes from the **server-side** session/token lookup, never from the request.
- **Same 404** for "doesn't exist" and "not yours". A 403 for "exists but not yours" is an **existence oracle**: it tells the attacker which IDs are real.

**Where the ID can hide:** paths, query strings, bodies, headers (`X-Account-Id`), GraphQL arguments (Module 11), file names, and **indirect references** (an export-job ID that reveals someone else's export).

**UUIDs are not a fix.** They aren't secrets; they leak (emails, `Referer`, logs, other API responses, browser history). They only slow down guessing.

> Analogy: a hotel where your key card opens *any* room as long as you know the room number. Making room numbers random helps a little, but the real fix is for the lock to check that the card belongs to *that* room.

**At scale, don't rely on every developer remembering `AND owner = ?`. Centralize:**
- a central check: `authorize(ctx.subject, "invoice:read", inv)` called on every load (raises → 404);
- **scoped repositories**: `repo.for_user(ctx.user).invoices.get(id)`;
- **database row-level security** (PostgreSQL RLS with `SET app.user_id`) as a backstop.

#### BFLA: Broken Function Level Authorization (§8.2)

The **function** is privileged but reachable by normal users: `/api/admin/users/delete`, `PUT /api/users/42/role`, or the same URL where `DELETE` should be admin-only but only `GET` was checked.

Common causes: "hidden" admin routes protected only by the UI, and **method-level gaps**, e.g. the `@require_role("admin")` decorator is on the `GET` handler but forgotten on the `DELETE` handler for the same path.

**Fix:**
- **Deny-by-default routing:** every route must declare a policy, and **CI fails** if one doesn't.
- Policy **per (route, method)**.
- Automated tests that **call every route as every role**.

#### Mass assignment / BOPLA (§8.3, Lab 09.4)

**OWASP API3:2023 "Broken Object Property Level Authorization"** combines two problems:
- **Excessive data exposure:** *returning* fields the caller shouldn't see (`password_hash`, `ssn`, internal flags).
- **Mass assignment:** *writing* fields the caller shouldn't set (`is_admin`, `credits`, `email_verified`, `org_id`).

The bug is binding the request body straight onto the model (`user.update(request.json)`). The fix is a **per-operation input schema (DTO)** that lists the writable fields and **rejects unknown ones**: e.g. profile update accepts only `{"email": str, "display_name": str}`.

**Framework controls:**

| Framework | Safe pattern |
|---|---|
| Rails | Strong parameters: `params.require(:user).permit(:email)` |
| Django | Forms with explicit `fields` (never `"__all__"`) |
| pydantic | Models with `extra="forbid"` |
| Spring | `@InitBinder` allowlists or separate request DTOs |
| Output | Response DTOs / serializers that list fields explicitly |

**Detection for all three (IDOR, BFLA, BOPLA):**
- Log **`(subject, action, object, owner/tenant, decision)`** for every authorization decision.
- Alert on **enumeration patterns**: many distinct IDs per subject, high 403/404 ratios.
- Alert on **any successful cross-tenant access**.
- Alert on **privileged-field changes outside admin workflows**.

---

### 3.9 Password storage and authentication endpoints (README §9)

#### Storing passwords

**Hash, don't encrypt.** Encryption can be reversed by whoever holds the key; a password hash can only be checked. Use a **slow, salted** password-hashing function:

| Algorithm | README guidance | Typical parameters (OWASP Password Storage Cheat Sheet) |
|---|---|---|
| **argon2id** (first choice) | Memory-hard | **m = 19 MiB, t = 2 iterations, p = 1** (minimum) |
| **scrypt** | Fine | N = 2^17, r = 8, p = 1 |
| **bcrypt** | **Cost ≥ 10–12** | Cost 10+; note it only uses the first **72 bytes** of the password |
| PBKDF2 (for FIPS) | Not in the README | PBKDF2-HMAC-SHA256 with 600,000 iterations |

(The right-hand column comes from OWASP's Password Storage Cheat Sheet, not the module, and is there for reference.)

Why each piece matters:
- **Slow:** a fast hash like SHA-256 lets an attacker with a stolen database try **billions of guesses per second** on GPUs. A password hash makes each guess cost real time.
- **Memory-hard** (argon2id, scrypt): each guess also needs lots of RAM, which GPUs and custom chips can't cheaply provide in parallel.
- **Per-user salt:** a random value stored with each hash, so identical passwords get different hashes and precomputed "rainbow tables" are useless.
- **Pepper (optional):** an extra secret mixed in, kept **outside the database** (HSM or secret manager). A stolen database alone isn't enough to start guessing.
- **Never** fast hashes (SHA-256, MD5), **never** encryption.

> Analogy: the salt makes every lock different, so one master key can't open them all. The slow hash makes picking each lock take hours instead of microseconds.

#### Protecting the login and reset endpoints

| Threat | Defense |
|---|---|
| **Credential stuffing** (leaked passwords from other sites) | Breached-password checks (the HIBP **k-anonymity** API: you send only the first 5 characters of the password's SHA-1 hash, so the service never learns the password); rate limits **per account and per IP/ASN**; risk-based MFA; bot detection |
| **Brute force** | Rate limits and **progressive delays**. Hard account lockout is a **DoS lever** (an attacker can lock out anyone), so prefer delays |
| **User enumeration** | **Identical responses and timing** for "no such user" and "wrong password". When the user doesn't exist, **hash a dummy password** anyway so it takes the same time. Same for reset: *"If an account exists, we sent an email."* |
| **Password reset tokens** | **Single-use, short-lived (≤ 1 hour), ≥ 128-bit random, stored hashed.** Invalidate sessions on reset |
| **Host-header poisoning** | Build reset links from a **configured base URL, never from the `Host` header**. Otherwise an attacker requests a reset for the victim with `Host: attacker.example`, and the email the victim receives links to the attacker's server, leaking the token |
| **Timing attacks on secrets** | **Constant-time comparisons** (`hmac.compare_digest`) |

---

### 3.10 Worked design review: "add Sign in with Google" (README §10)

**The proposal:** "The SPA gets an ID token from Google via the implicit flow, stores it in `localStorage`, and sends it as `Authorization: Bearer` to our API, which checks the signature and logs the user in by email."

Nearly every phrase is a problem:

| Phrase | Why it's a problem | Recommendation |
|---|---|---|
| **"implicit flow"** | Tokens in URL fragments leak (history, Referer, open redirects); removed in OAuth 2.1 | Code flow + PKCE, ideally via a **BFF** that keeps tokens server-side |
| **"ID token ... as Bearer to our API"** | ID tokens are for the *client* (`aud` = client_id), not for calling APIs. Without an `aud` check the API can't tell "logged into our app" from "logged into **any** app using Google" | The API accepts its own session or access tokens with `aud` = the API |
| **"localStorage"** | Any XSS steals long-lived tokens | HttpOnly `__Host-` session cookie (BFF) + CSRF defenses |
| **"logs the user in by email"** | Linking by `email` from an IdP that may not have verified it allows takeover; Google-hosted (Workspace) domains differ from consumer accounts | Link on **`(iss, sub)`**; require `email_verified`; for enterprise SSO check `hd` (hosted domain) and tenant claims |
| **"checks the signature"** | Which algorithm? Which keys? `iss`, `aud`, `exp`, `nonce`? | Pinned JWKS URL with caching and rotation; `algorithms=["RS256"]`; validate `iss` (`https://accounts.google.com`), `aud`, `exp`, `nonce` |
| **(multi-tenant SaaS)** | Customer A's admin must not see customer B's data | Tenant ID in the session from a **server-side mapping**, enforced in every query (Module 26 paved road) |

Lesson: a design review is mostly asking "**which exact check, done where, with which input you control?**" for every phrase that sounds like security.

---

### 3.11 Further reading, standards and ethics

**Key standards to recognize:**

| Number | What it is |
|---|---|
| RFC 6749 | OAuth 2.0 |
| RFC 7636 | PKCE (verifier 43–128 chars, S256) |
| **RFC 9700** | OAuth 2.0 Security Best Current Practice (2025): exact redirect matching, PKCE, no implicit |
| draft-ietf-oauth-v2-1 | OAuth 2.1 |
| RFC 9207 | The `iss` authorization response parameter (stops mix-up) |
| RFC 9449 | DPoP (sender-constrained tokens with a client key) |
| RFC 8705 | mTLS-bound tokens |
| RFC 8707 | Resource indicators (audience-restricted tokens) |
| RFC 9068 | JWT access-token profile (`typ: at+jwt`) |
| RFC 7515 / 7516 / 7517 / 7518 / 7519 | JWS / JWE / JWK / JWA / JWT |
| RFC 8725 | JWT Best Current Practices |
| OpenID Connect Core 1.0 | OIDC |
| W3C Web Authentication L2/L3; NIST SP 800-63B | WebAuthn; digital identity guidelines |

**CVEs to remember:**

| CVE | What |
|---|---|
| **CVE-2015-9235** | HS256/RS256 key confusion in node `jsonwebtoken` |
| **CVE-2018-0114** | `node-jose` trusted an embedded `jwk` in the token header |
| **CVE-2022-21449** | "Psychic signatures": Java 15–18 accepted ECDSA r = s = 0 |

**Papers:** Fett, Küsters, Schmitz, CCS 2016 (OAuth formal analysis, mix-up); Somorovsky et al., USENIX Security 2012 ("On Breaking SAML", signature wrapping); Pang et al., USENIX ATC 2019 (Zanzibar); Tim McLean 2015 (JWT library vulnerabilities).

**OWASP:** API Security Top 10 (2023): API1 = BOLA, API3 = BOPLA, API5 = BFLA. Cheat sheets: Session Management, Authentication, Authorization, JWT, OAuth2, Password Storage.

> **ASVS chapter numbers:** in **ASVS 5.0** these topics are **V6 Authentication, V7 Session Management and V8 Authorization**, plus separate chapters for self-contained tokens (V9) and OAuth/OIDC (V10). In the older **ASVS v4** they were V2 Authentication, V3 Session Management and V4 Access Control.

**Ethics and law.** Auth testing touches real accounts and real personal data. Only test the labs, your own systems, or in-scope targets. Use test accounts you control. **Never access, download or change other real users' data** beyond the minimum needed to prove a bug (view one record and stop). Don't run credential-stuffing or MFA-fatigue tests against real users. Phishing simulations need explicit organizational authorization. Unauthorized access is a crime under the **CFAA**, the **Computer Misuse Act** and similar laws, **even when the "access control" was just a missing check**.

---

## 4. Labs, with full answers

Run all four: `make test-labs M=09` from the repo root. Each lab follows the same pattern: attack the vulnerable server, fix it, and `bash test.sh` checks that the exploit **succeeds against `vulnerable/` and fails against `patched/`**, and that the patched server **still works for a normal user**.

**How every Module 09 `test.sh` works** (the four scripts are identical except for the port):
1. If the lab has a `requirements.txt` (only the JWT lab), create `.venv/` once and use its Python.
2. Start `vulnerable/server.py` on the lab's port (19091–19094), wait for the port to open, run `exploit/exploit.py`, then stop the server.
3. The run against vulnerable must **exit 0 and print `EXPLOIT SUCCEEDED`**.
4. Start `patched/server.py`, run the exploit again: it must **exit 1 and print `EXPLOIT FAILED`**.
5. Run `exploit/exploit.py --legit` against patched: the **functional check** must exit 0.
6. A crash or traceback without a verdict line counts as a failure (return code 3), so a broken patch can't "pass" by crashing.
7. Prints `PASS: exploit succeeds on vulnerable, fails on patched`, or `FAIL: vulnerable=.. patched=.. functional=..`.

All four labs **PASS** on this Mac.

### Lab 09.1: JWT `alg=none` and HS256/RS256 key confusion

[LAB.md](../modules/09-authn-authz/labs/jwt-alg-confusion/LAB.md) · [SOLUTION.md](../modules/09-authn-authz/labs/jwt-alg-confusion/SOLUTION.md) · [exploit/](../modules/09-authn-authz/labs/jwt-alg-confusion/exploit/) · ★★★☆☆ · 60–90 min · port 19091 · needs `cryptography` (venv)

**Goal:** the API issues RS256 JWTs and publishes its public key (normal). Its verifier lets the **token's header** choose the algorithm. Forge an admin token two ways, then write a verifier where the server pins the algorithm per key, uses typed keys, and validates `exp`/`nbf`/`iss`/`aud`.

**The setup:**
- `POST /login` (`alice` / `alice-pw`) → an RS256 token: header `{"alg": "RS256", "typ": "JWT", "kid": "k1"}`, payload `sub=alice, role=user, iss=https://auth.bank.example, aud=bank-api, exp = iat + 900` (15 min).
- `GET /.well-known/jwks.pem` → the server's RSA **public** key (2048-bit, a **new key pair every start**).
- `GET /admin` → needs `role == "admin"`. A real alice token gets **403** `admins only`.

**The bug** (`vulnerable/server.py`, `verify(token, key)`, lines 55–78, called at line 111 with `key = PUBLIC_PEM` bytes):
- **Line 64:** `alg = header.get("alg")`: the attacker chooses the algorithm.
- **Lines 67–68:** `if alg.lower() == "none": return payload`: unsigned tokens accepted (and `.lower()` means `None`/`NONE` work too).
- **Lines 69–73:** `if alg == "HS256": hmac.new(key, ...)`: `key` is the public PEM, so the public key becomes the HMAC secret.
- **Line 77:** the RS256 branch returns the payload with **no `exp`/`aud`/`iss` checks**.

**The attack idea, step by step (concept only):**
1. Log in as alice and decode the token: the payload is readable, `role: user`.
2. **`alg=none`:** rebuild the token with `role: admin`, a header claiming `none`, and an empty signature segment. The verifier skips all crypto → `/admin` returns the flag.
3. **Key confusion:** download the public PEM. Sign a `role: admin` payload under an `HS256` header, using the **exact PEM bytes** as the HMAC key. The server computes the same HMAC with the same bytes → match → flag.
4. "Exact bytes" matters: dropping the PEM's trailing newline (451 vs 450 bytes) changes the HMAC and the server rejects it. Real attackers try several serializations.

For the commands and a forging walkthrough, see the lab's [SOLUTION.md](../modules/09-authn-authz/labs/jwt-alg-confusion/SOLUTION.md) and [exploit/exploit.py](../modules/09-authn-authz/labs/jwt-alg-confusion/exploit/exploit.py).

**Why constant-time compare doesn't save it:** the vulnerable code uses `hmac.compare_digest`. That stops *guessing* a tag byte by byte, but here the attacker doesn't guess; they **compute** the right tag because they know the key. The bug is *which key and algorithm*, not *how tags are compared*.

**The fix** (`patched/server.py`, `verify()` lines 58–90):

| | Vulnerable | Patched |
|---|---|---|
| Who picks `alg` | The token | The server: `KEYS = {"k1": ("RS256", PUBLIC_KEY)}` (line 32) |
| `kid` | Ignored | Dictionary key into the fixed map; unknown → `unknown kid` (line 70) |
| `alg` check | Dispatch on it | Must equal the registered alg, else `alg '...' not allowed` (line 74), **before any crypto** |
| HMAC branch | Exists, keyed with the PEM | **Doesn't exist**. The key is an `RSAPublicKey` object, which can't be fed to HMAC |
| Signature | Checked only in RS256 branch | `key.verify(...)` over the original `h_b64.p_b64` (line 77) |
| Claims | None | `exp` **required** (+30 s leeway, line 81), `nbf` (83), `iss == https://auth.bank.example` (85), `bank-api in aud` (87–89) |
| Parsing | Loose | Exactly 3 segments, only base64url characters, JSON objects only → clean 401 |

Patched tokens also carry `nbf`. Results against patched: `none`, `None`, `NONE` and `HS256` all get **401** `alg '...' not allowed`; a real token with an edited payload gets **401** `bad signature`; the honest token still gets **403** `admins only`.

**Why it works:** the algorithm comes from configuration, not attacker input; typed keys make confusion impossible by construction; claim checks stop replay of expired or wrong-audience/issuer tokens.

**What it doesn't cover:** `kid` injection (if `kid` ever built a file path or SQL); `jku`/`x5u` headers (never fetch keys from token-supplied URLs; pin the JWKS URL); weak HMAC secrets if you ever move to HS256; token theft and revocation (bearer tokens). In real code, use a library with `algorithms=["RS256"]`.

**Detection:** log the header of every rejected token; alert on `alg` other than your configured one (`none`, or `HS256` at an RS256 service), unknown `kid`s, and `jku`/`x5u` headers; alert on admin tokens whose `jti`/`iat` don't match an issuance event.

**What test.sh checks:** creates the venv; vulnerable must accept a forged token (both `alg=none` and key confusion reach `/admin` → exit 0); patched must reject all four forged tokens with 401 (exit 1); the `--legit` check logs in as alice on patched and requires `/admin` to answer **403 with "alice"** (a real token still verifies). Result here: **PASS**.

**Common mistakes:** running the server with system `python3` (no `cryptography`: use `.venv/bin/python`); a PEM that isn't byte-identical (lost trailing newline, CRLF); restarting the server and reusing the old public key; forgetting the trailing `.` of a `none` token; a self-written patched verifier that re-serializes JSON instead of verifying the original segments.

**Stretch goals:** a `kid` → `keys/<kid>.pem` lookup, exploit it, then fix with a fixed dict; an HS256 issuer with a weak secret cracked offline; JWKS fetching with caching and rotation that ignores `jku`.

### Lab 09.2: IDOR / BOLA invoices

[LAB.md](../modules/09-authn-authz/labs/idor-invoices/LAB.md) · [SOLUTION.md](../modules/09-authn-authz/labs/idor-invoices/SOLUTION.md) · [exploit/](../modules/09-authn-authz/labs/idor-invoices/exploit/) · ★☆☆☆☆ · 30 min · port 19092 · stdlib only

**Goal:** `GET /invoices/<id>` checks you're logged in but not that the invoice is yours. As alice, read bob's invoices and IBAN. Fix with an ownership check **in the query**, and the same 404 for "doesn't exist" and "not yours". This is **OWASP API #1 (BOLA)**, the most common serious API bug in bug bounties.

**The data:**

| id | owner | customer | amount |
|---|---|---|---|
| 1001 | alice | Alice Ltd | 120.0 |
| 1002 | alice | Alice Ltd | 75.5 |
| 1003 | bob | Bob GmbH | **9800.0** (IBAN FR14…) |
| 1004 | bob | Bob GmbH | 410.0 |

**The bug** (`vulnerable/server.py` **lines 69–70**):
```python
row = DB.execute("SELECT id, customer, amount, iban FROM invoices WHERE id = ?",   # BUG: no owner check
                 (int(m.group(1)),)).fetchone()
```
The only input is the id from the URL. Meanwhile the **list** endpoint (line 65) *is* scoped `WHERE owner = ?`, so the UI looks correct. "The UI only shows your own ids" is not an authorization check.

**The attack idea, step by step:**
1. Log in as alice (a perfectly normal account; BOLA never needs stolen credentials).
2. List your own invoices: 1001, 1002. The ids are small and sequential.
3. Request the neighbours. On vulnerable, every id that exists returns **200**, whoever owns it: 1003 and 1004 are bob's. Non-existent ids (999, 1000, 1005) return 404.
4. The exploit walks ids 996–1011, skipping its own, and keeps anything that returns 200.

Hands-on: [SOLUTION.md](../modules/09-authn-authz/labs/idor-invoices/SOLUTION.md), [exploit/exploit.py](../modules/09-authn-authz/labs/idor-invoices/exploit/exploit.py).

**The fix** (`patched/server.py` **lines 66–67**), the whole change:
```python
row = DB.execute("SELECT id, customer, amount, iban FROM invoices WHERE id = ? AND owner = ?",
                 (int(m.group(1)), user)).fetchone()
```
Why it works:
1. **The ownership predicate lives in the data access.** `user` comes from the server-side token lookup. Bob's row is never loaded into memory, so no forgotten `if` can leak it, and anyone who copies the query copies the check.
2. **One response for "missing" and "not yours":** the existing `if not row: return 404` handles both. After the patch, 1003 (exists, bob's) and 1005 (doesn't exist) give **byte-identical** 404s. Nothing to enumerate.
3. **Parameterized** (`?`), so it's safe from SQL injection too.

**Why not 403?** 403 confirms the object exists: an attacker can map live ids, estimate your customer count, and target those ids with other bugs.

**Why not UUIDs?** They slow guessing but aren't secrets; ids leak via emails, `Referer`, logs, history and other API responses.

**What it doesn't cover:** other verbs and endpoints on the same object (`PUT`, `DELETE`, `/pdf`, exports: use one shared `get_invoice_for(user, id)`); **nested resources** (`/customers/1/invoices/1003` must check the *leaf*); batch endpoints (`?ids=1,2,3`) and GraphQL; shared access like accountants (needs a policy function or ReBAC, not `owner = ?`).

**Detection:** one principal requesting many distinct invoice ids quickly, with a mix of 200s and 404s; after the fix, log `(subject, object, owner, decision)` and alert on **any** successful read where `owner != subject` (should be zero); generated per-route tests "user A can't read B's X".

**What test.sh checks:** vulnerable must leak other users' invoices (**1003 and 1004 readable** → exit 0); patched must return only alice's own (exit 1); `--legit` requires alice can still read **all her own** invoices (1001, 1002) on patched. Result here: **PASS**.

**Common mistakes:** a stray vulnerable server still on 19092, so test.sh's patched run hits the old process (`patched=0 (want 1)`); an empty `$TOK`; a patch with swapped parameters (`(user, invoice_id)`) breaking `--legit`.

**Stretch goals:** add `PATCH`/`DELETE` sharing one authorization function; an "accountant" relationship (`accountant_of(company)`) instead of a role; the same rule with SQLite views or PostgreSQL RLS.

### Lab 09.3: OAuth `redirect_uri` prefix matching → code theft

[LAB.md](../modules/09-authn-authz/labs/oauth-redirect-uri/LAB.md) · [SOLUTION.md](../modules/09-authn-authz/labs/oauth-redirect-uri/SOLUTION.md) · [exploit/](../modules/09-authn-authz/labs/oauth-redirect-uri/exploit/) · ★★★☆☆ · 60 min · port 19093 · stdlib only

**Goal:** a minimal OAuth 2.0 AS validates `redirect_uri` by **prefix** against the registered `https://client.example.com` and treats PKCE as optional. The victim is already signed in to the AS (simulated by the cookie `as_session=victim-session-cookie`) with consent remembered. Steer their browser so the AS sends *their* code to the attacker, redeem it, read their profile. Fix with exact-match URIs, mandatory PKCE S256, and single-use bound codes.

**The bugs** (`vulnerable/server.py`), three that chain together:
1. **Line 29** registers only the bare origin `https://client.example.com`, and **lines 35–36** check it with a **prefix** match: `any(uri.startswith(r) for r in client["redirect_uris"])`.
2. **Line 89:** `if rec["challenge"]:` → **PKCE only if the client opted in**. The client is public (no secret), so anyone holding a code can redeem it.
3. **Line 85:** codes are looked up with `CODES.get(...)` and **never deleted** → replayable. Codes also live 600 s (line 69); access tokens 3600 s (line 96).

**The attack idea, step by step:**
1. The attacker sends the victim a link to the **real** AS's `/authorize`, with `redirect_uri=https://client.example.com.attacker.test/steal`. It starts with the registered string, so the prefix check passes. (A totally foreign URI like `https://evil.test/x` *is* rejected, which is why the check looks fine in casual testing. And without the victim's cookie there's no code at all: the attack needs the *victim's* browser.)
2. The victim is signed in and has consented before, so the AS **immediately** 302s their browser to the attacker's host with a fresh code. The victim sees nothing.
3. The attacker redeems the code at `/token` with the same evil URI. Every check passes: the code exists; `client_id=webapp` is public; the redirect URI matches the one used at `/authorize` (the binding proves **consistency, not legitimacy**); no PKCE was started; no client secret.
4. `/userinfo` with the access token returns the victim's profile: `{"sub": "victim", "email": "victim@corp.example", "name": "Vic Tim"}`.
5. On vulnerable, the same code **works again** (replay).

The exploit tries three URI shapes in order and stops at the first that works (the first one):

| URI tried | Host a parser sees | Needs |
|---|---|---|
| `https://client.example.com.attacker.test/steal` | `client.example.com.attacker.test` | Owning `attacker.test` |
| `https://client.example.com@attacker.test/steal` | `attacker.test` (userinfo trick) | Owning `attacker.test` |
| `https://client.example.com/callback/../../redirect?to=https://attacker.test` | `client.example.com` | An open redirect on the client (beats path-prefix checks) |

Hands-on: [SOLUTION.md](../modules/09-authn-authz/labs/oauth-redirect-uri/SOLUTION.md), [exploit/exploit.py](../modules/09-authn-authz/labs/oauth-redirect-uri/exploit/exploit.py).

**The fix** (`patched/server.py`):

| Change | Line | Why it closes the hole |
|---|---|---|
| Register the **full** URI `https://client.example.com/callback` | 25 | Stops path tricks; even the bare origin is now rejected |
| `redirect_uri not in client["redirect_uris"]` → 400, checked **first** | 56 | Exact string equality: no parsing, no prefix, no normalization, no parser differential |
| **No redirect on error** (400 page, no `Location`) | 56–57 | Redirecting errors to an unvalidated URI would make the AS an open redirect (RFC 6749 §4.1.2.1) |
| Public client must send `code_challenge_method=S256` and a challenge **≥ 43 chars** | 60 | A stolen code is useless without the verifier; `plain` refused |
| Codes: 32 random bytes (256 bits, was 128), lifetime **60 s** (was 600 s) | 66–68 | Smaller window, no guessing |
| `CODES.pop(...)`: **single-use, burned even on a failed attempt** | 83 | A leaked code can be tried exactly once; a replay becomes a detectable event |
| Verifier checked with `hmac.compare_digest` | 87 | Always checked; constant time |
| Access token lifetime 600 s (was 3600 s) | 91 | Shorter window for a stolen token |

Results on patched: all three tricked URIs → **400** `unregistered redirect_uri`; the correct URI without PKCE → **400** `PKCE S256 required`; a leaked code redeemed without the verifier → `invalid_grant` (and the code is now dead); a proper PKCE redemption works; replaying it → **400**.

**What it doesn't cover:** **client-side `state`** / login CSRF (the client must bind `state` or the verifier to the user's session; the AS can't do that for it); an open redirect **on the registered callback page itself**; **mix-up** between several ASes (RFC 9207 `iss`); **revoking tokens already issued** when a code is replayed (the spec recommends it; this AS only rejects); token leakage after redemption, consent phishing, scope abuse.

**Detection:** `/authorize` rejections for redirect_uri mismatch grouped by client (spike = phishing campaign); redemptions with a valid code but wrong `redirect_uri` or verifier; any replayed code → alert and revoke the grant.

**What test.sh checks:** vulnerable must hand the code to the attacker's host and let it be redeemed for the victim's profile (exit 0); patched must return **400 with no Location for all three tricked URIs** (exit 1); `--legit` runs a full PKCE flow on the exact URI (authorize 302, userinfo 200) and requires a **code replay to return 400**. Result here: **PASS**.

**Common mistakes:** forgetting the victim cookie (`login_required`); letting curl follow the redirect (`-L`) instead of reading `Location`; a different `redirect_uri` at `/token` than at `/authorize`; a challenge with padding or under 43 chars; a self-written patch that registers the bare origin or uses `startswith`/regex.

**Stretch goals:** implement the client side (`state` + PKCE in a `__Host-` cookie, then try login CSRF against it); add an implicit-flow endpoint to see why fragments survive redirects; add a second AS and reproduce, then fix, a mix-up with `iss`.

### Lab 09.4: Mass assignment (`is_admin` from the request body)

[LAB.md](../modules/09-authn-authz/labs/mass-assignment/LAB.md) · [SOLUTION.md](../modules/09-authn-authz/labs/mass-assignment/SOLUTION.md) · [exploit/](../modules/09-authn-authz/labs/mass-assignment/exploit/) · ★☆☆☆☆ · 30 min · port 19094 · stdlib only

**Goal:** signup and profile update copy the request JSON straight into the user record. Send fields the UI never shows (`is_admin`, `credits`, `email_verified`) and become admin. Fix with per-operation input schemas. Famous real case: **GitHub, 2012**: Egor Homakov used Rails mass assignment to add his SSH key to the Rails organization and committed to `rails/rails`.

**The bugs** (`vulnerable/server.py`):
- **Lines 56–57 (signup):** defaults are written first, then `user.update(data)` lets the client **overwrite every field**.
- **Lines 72–74 (PATCH /me):** loops over every key and skips only `username`: a **denylist of one**.
- **Lines 49–50 (`public()`):** `/me` returns the whole record minus `password`, revealing the internal field names. That's the *excessive data exposure* half of BOPLA, and it's the attacker's reconnaissance.

**The attack idea, step by step:**
1. Sign up normally and read `/me`: `{"is_admin": false, "credits": 0, "email_verified": false, ...}`. Now you know the field names.
2. **Path 1:** sign up again with an extra `is_admin: true` → the record stores it → `/admin` returns the flag.
3. **Path 2:** as a normal user, `PATCH /me` with `is_admin`, `credits: 1000000`, `email_verified: true` → all stored → flag. Real testers always try both, because apps often protect one and forget the other.
4. A detail: `/admin` checks `is_admin is not True` (line 84), so the *string* `"yes"` is stored but doesn't grant admin. A looser `if u.get("is_admin"):` would have accepted it. The server has **no type validation**.

Hands-on: [SOLUTION.md](../modules/09-authn-authz/labs/mass-assignment/SOLUTION.md), [exploit/exploit.py](../modules/09-authn-authz/labs/mass-assignment/exploit/exploit.py).

**The fix** (`patched/server.py`):
- **Lines 24–25:** one schema per operation: `SIGNUP_FIELDS = {"username": str, "password": str, "email": str}`, `PROFILE_FIELDS = {"email": str, "display_name": str}`.
- **Lines 28–40, `validate()`:** body must be an object; **unknown fields → 400** listing them; each value must be the right type and ≤ 200 long; required fields must be present.
- **Lines 73–79 (signup):** the record is built field by field; `is_admin`, `credits`, `email_verified` are **literals set by the server, never read from the request**.
- **Line 76:** empty or whitespace-only usernames → 400 (`""` is a valid `str`, so a type check alone lets it through).
- **Lines 93–96 (PATCH):** validate against `PROFILE_FIELDS`, then update; only allowlisted keys can be present.

Results on patched: signup with `is_admin` → **400** `unknown fields: ['is_admin']`; PATCH with server-owned fields → **400** `unknown fields: ['credits', 'email_verified', 'is_admin']`; `/admin` → 403; a normal `display_name` edit → 200; `display_name: 42` → 400; missing email → 400; `"   "` username → 400.

**Why each part matters:**
1. **Allowlist per operation**: "what can a user set" depends on the action (you set `username` once, never again).
2. **Writable fields are decided in code, separately from storage.** A column added next year is **unwritable until someone deliberately adds it** to a schema (fails closed). The old denylist failed open.
3. **Reject vs silently drop:** rejecting makes probing loud (you can alert on it) and surfaces client typos (`dispaly_name`). Dropping is friendlier to old clients and hides field names. Either is safe as long as unknown fields never reach the record. This lab rejects.

**What it doesn't cover:** **value-level authorization** (a writable `role` that only admins may set, an `org_id` that must be one of *your* orgs); **nested objects** (`{"profile": {"is_admin": true}}` needs a schema at every level); **side effects** (changing `email` should reset `email_verified`); **response filtering** (`/me` still serializes the storage record; an output DTO would stop the recon); username format rules (character set, length, Unicode normalization). **Prototype pollution** (Module 08) is the JavaScript cousin of this bug.

**Detection:** log every rejected unknown field with user id and route (any self-service request carrying `is_admin`/`role`/`credits` is a probe); alert when `is_admin` flips to true outside the admin workflow (join with the audit log).

**What test.sh checks:** vulnerable must let `is_admin` be **set via signup and via PATCH /me** and reach `/admin` (exit 0); patched must **reject the unknown fields with 400** so `/admin` stays 403 (exit 1); `--legit` requires a normal signup (201) and a `display_name` edit (200, `is_admin` still false) to work, and empty/whitespace usernames to get `[400, 400]`. Result here: **PASS**.

**Common mistakes:** sending the string `"true"` instead of JSON `true`; shell quoting breaking the JSON (`body must be an object`); reusing the signup schema for PATCH (breaks `display_name` edits); reusing a username in the same server run.

**Stretch goals:** an admin-only `PATCH /users/<name>` that *may* set `is_admin`, using per-role schemas; a response DTO for `/me`; reproduce with pydantic `extra="allow"` and fix with `extra="forbid"`.

### Project 09 (portfolio): `authzkit` + `authcheck`

[project.md](../modules/09-authn-authz/project.md). Two complementary tools:

**Part A, `authzkit`:** a small authorization library with a ReBAC core that makes "check on every object access" the default.
1. A Zanzibar-style tuple store (in-memory + SQLite) with a schema language: direct relations, unions, intersections/exclusions, tuple-to-userset (`parent->view`).
2. `check(subject, permission, object)` and `lookup_resources(subject, permission, type)`, with cycle detection and depth limits.
3. Consistency tokens: writes return a revision; checks accept "at least as fresh as" (to demonstrate the new-enemy problem in a test).
4. Framework integration: a deny-by-default decorator/middleware (every route declares a policy) and a scoped repository helper that runs `check` on load.
5. A YAML policy test harness ("alice can view doc1", "bob cannot edit doc1") run in CI.

**Part B, `authcheck`:** a black-box conformance checker for **your own / lab** targets.
1. JWT module: tests whether a protected API accepts `alg=none` (with case variants), HS/RS confusion, `kid` path traversal, expired tokens, wrong `aud`/`iss`, duplicate-claim JSON.
2. OAuth module: from the AS metadata (`/.well-known/openid-configuration`) and a test client, probes redirect_uri variants (prefix, userinfo, subdomain, path traversal, case and encoding), PKCE enforcement (omitted, `plain`), code replay, `state` and `iss` handling.
3. Output: findings mapped to **RFC 9700 / RFC 8725** sections.
4. Ground truth: this module's vulnerable and patched lab servers.

**Milestones:** (1) tuple store + schema + `check` with tests; (2) `lookup_resources` + revisions + a new-enemy test; (3) framework integration, port Lab 09.2 to it with tests proving IDOR is gone; (4) JWT module validated against Lab 09.1; (5) OAuth module validated against Lab 09.3 + write-up.

**Great version:** a README with a threat model, evaluation semantics and benchmarks (checks/sec, graph depth); every check has a CVE/RFC reference and a fixture; policy tests read like product requirements and a failing one points to the exact relation path.

Interview pitch: *"I implemented a Zanzibar-style ReBAC engine and made object-level checks the default in the framework, then built a conformance tool that tests JWT verifiers and OAuth servers against RFC 9700 and RFC 8725."* Expect deep dives on `parent->view` evaluation, the new-enemy problem, why `lookup` is harder than `check`, alg confusion, PKCE and exact redirect matching. Have numbers ready.

---

## 5. Commands to remember

All the Module 09 labs run on the Mac directly (they bind to `127.0.0.1` only), in the `lab` VM, or in the lab container (`make lab-shell`).

| Command | What it does | Where to run it |
|---|---|---|
| `make test-labs M=09` | Run all four Module 09 lab tests | Repo root (Mac, `lab` VM or container) |
| `bash test.sh` | Run one lab's vulnerable/patched/functional check | Inside a lab folder |
| `make lab-shell` | Open a shell in the lab container | Repo root (needs Docker) |
| `python3 -m venv .venv && .venv/bin/pip install -r requirements.txt` | Create the JWT lab's venv (`test.sh` does this for you) | `labs/jwt-alg-confusion` |
| `.venv/bin/python vulnerable/server.py 19091 &` | Start the JWT lab server with the venv Python | `labs/jwt-alg-confusion` |
| `python3 patched/server.py 1909X &` | Start another lab's server (stdlib only) | That lab's folder |
| `echo "$TOKEN" \| cut -d. -f1,2` | Take a JWT's header and payload segments (to inspect, never to trust) | anywhere |
| `python3 -c 'import base64,sys;s=sys.argv[1];print(base64.urlsafe_b64decode(s+"="*(-len(s)%4)))' SEG` | Decode one base64url JWT segment correctly (plain `base64 -d` mishandles `-`/`_` and padding) | anywhere |
| `curl -si URL \| grep -i location` | See where an endpoint redirects **without following it** (never `-L` when testing redirects) | anywhere |
| `python3 -c "from urllib.parse import urlsplit;print(urlsplit('URL').hostname)"` | Ask a real URL parser which host a redirect URI points at | anywhere |
| `python3 -c 'import secrets;print(secrets.token_urlsafe(48))'` | A PKCE `code_verifier` (64 chars, inside 43–128) or any ≥256-bit random secret | anywhere |
| `python3 -c "import base64,hashlib,sys;print(base64.urlsafe_b64encode(hashlib.sha256(sys.argv[1].encode()).digest()).rstrip(b'=').decode())" "$V"` | The S256 `code_challenge` for verifier `$V` (43 chars) | anywhere |
| `curl -s -w ' %{http_code}\n' URL` | Print the body and HTTP status (403 vs 404 matters for IDOR) | anywhere |
| `lsof -i :19092` / `ps aux \| grep server.py` | Find a stray lab server still holding a port | Mac / `lab` VM |
| `kill $PID` | Stop a background lab server | wherever you started it |

---

## 6. Defense in depth

| Control | Layer | Stops | Does NOT stop |
|---|---|---|---|
| **Opaque session IDs in `__Host-`, HttpOnly, SameSite cookies** | Session | Token theft via JS, fixation via cookie injection, most CSRF | XSS acting inside the session |
| **Session rotation on privilege change** | Session | Fixation | Theft after login |
| **Pinned JWT algorithm + typed keys + claim validation** | Token verification | `alg=none`, key confusion, cross-service replay, expired tokens | Stolen valid tokens (needs DPoP/mTLS, short TTL) |
| **Short TTL + refresh rotation with reuse detection** | Token lifecycle | Long-term use of stolen tokens | Use during the TTL window |
| **Exact redirect URIs + PKCE + single-use codes** | OAuth AS | Code theft and injection | Client-side state CSRF if the client doesn't check `state` |
| **`state` / `nonce` / `iss` checks** | OAuth client | Login CSRF, ID-token replay, mix-up | AS-side bugs |
| **WebAuthn / passkeys** | Authentication | Phishing, credential stuffing, OTP relay | Recovery-flow social engineering, post-login session theft |
| **Slow salted hashing (argon2id/scrypt/bcrypt)** | Password storage | Cheap mass cracking of a stolen database | Weak passwords tried online; phishing |
| **Rate limits + breached-password checks** | Login endpoint | Stuffing, brute force | Phishing |
| **Central authorization (policy engine / ReBAC / repo scoping / RLS)** | Authorization | IDOR/BOLA, inconsistent checks | Wrong policies (needs tests) |
| **Deny-by-default routing + per-route policy declarations** | Framework | BFLA (unprotected functions) | Mis-declared policies |
| **Input DTOs with `extra=forbid`; output DTOs** | API layer | Mass assignment, data overexposure | Authorization of field *values* |
| **Authorization decision logging** | Observability | Undetected enumeration and cross-tenant access | Prevention (it's detection only) |

---

## 7. Common mistakes

1. **Letting the token choose its algorithm**, or calling `jwt.decode(token, key)` without `algorithms=`. That's `alg=none` and key confusion.
2. **Not validating `aud`/`iss`**, especially in multi-tenant or multi-service setups. Tokens from another service or another tenant's IdP get accepted.
3. **Long-lived JWTs with no revocation story.** A "logout" that only deletes the client's copy leaves a working token.
4. **Storing tokens in `localStorage`** in any app with XSS risk. Any script on the page can read it.
5. **Prefix or regex redirect-URI matching**, and allowing wildcards in client registration. Parsers and regexes get dots, `@` and anchors wrong.
6. **Skipping `state` or PKCE.** "We're a confidential client so we don't need PKCE" is wrong: you still want it against code injection.
7. **Using ID tokens as API access tokens, and linking accounts by email.** ID tokens are for the client; email may be unverified. Link on `(iss, sub)`.
8. **Authorization in the UI only** (hidden buttons, client-side route guards). Attackers send raw HTTP.
9. **Checking authentication but not object ownership** (IDOR), or checking the parent object but not the child.
10. **"UUIDs make IDOR impossible."** They leak and aren't secrets.
11. **Binding request bodies directly to models** (mass assignment), and returning full models in responses (recon for the attacker).
12. **Weak or missing session rotation**, and reset links built from the `Host` header.
13. **Treating push MFA or SMS as phishing-resistant**, and leaving weak fallback factors enabled next to passkeys.
14. **Denylists instead of allowlists**: "reject `none`" (misses `None` and HS256), "skip `username`" (misses `is_admin`). Allowlists fail closed.
15. **Redirecting OAuth errors to the requested redirect URI** before validating it. That turns the AS into an open redirect.

---

## 8. Interview questions, with short answers

**1. Sessions or JWTs for a new web app? Defend your answer.**
For a browser app: opaque server-side sessions in a `__Host-`, `Secure`, `HttpOnly`, `SameSite=Lax` cookie. They're tiny, carry no data client-side, revoke instantly (delete the row), and frameworks support them well. JWTs shine for stateless verification across services: short-lived (5–15 min) access tokens between services or for third-party APIs, with revocable refresh tokens. The anti-pattern is long-lived JWTs in localStorage as browser sessions: XSS-stealable, not revocable, big. For an SPA calling OAuth-protected APIs, a BFF keeps tokens server-side and gives the browser a session cookie.

**2. Explain HS256/RS256 key confusion and the correct fix.**
The verifier dispatches on the token's `alg` and passes one "key" variable to whichever algorithm is named. The key is the RSA public key. The attacker sets `alg: HS256` and HMACs with the public key bytes as the secret; since the key is public, the MAC verifies. Fix: the server decides the algorithm per key (`kid` → (alg, key)) or via `algorithms=["RS256"]`; keys are typed objects so an RSA key can't be an HMAC secret; reject mismatched `alg`. Also reject `none` and ignore `jku`/`x5u`/`jwk`. (CVE-2015-9235.)

**3. What claims must a resource server validate on a JWT access token, and why?**
The signature (pinned algorithm, trusted key) for integrity. `exp`/`nbf` to bound replay of stolen tokens. `iss` so only your AS's tokens count (critical with multiple tenants/IdPs). `aud` so a token for another service can't be replayed to you (and a compromised low-value service can't reuse user tokens against high-value ones). Then `scope`/roles, tenant, `typ` (`at+jwt`, RFC 9068, so ID tokens aren't accepted), optionally `jti` for replay detection and `cnf` if using DPoP/mTLS.

**4. Walk through the OAuth authorization code flow with PKCE. What does PKCE protect against?**
The client makes a random `code_verifier` (43–128 chars) and sends `code_challenge = BASE64URL(SHA256(verifier))`, `method=S256`, plus `state`, an exact `redirect_uri` and scopes. The AS authenticates, gets consent, and redirects with a short-lived single-use code. The client checks `state`, then POSTs the code and the verifier to the token endpoint over the back channel. The AS checks SHA256(verifier) equals the stored challenge. PKCE defeats code **interception and injection**: a stolen code (malicious app on the same scheme, logs, Referer) is useless without the verifier. OAuth 2.1 requires it for all clients.

**5. Why must redirect URIs be matched exactly? Give attacks against looser matching.**
The redirect URI is where the AS delivers credentials. Prefix matching allows `https://client.example.com.attacker.test` and `https://client.example.com@attacker.test`. Path-prefix matching allows chaining with an open redirect on the client (`/cb/../redirect?to=evil`). Wildcard subdomains turn any subdomain takeover into token theft. Regexes get dots and anchors wrong. Exact string comparison has no parsing ambiguity. On mismatch, show an error and don't redirect.

**6. What does `state` protect against, and what happens without it?**
It binds the authorization response to the user's browser session, preventing CSRF on the callback. Without it, the attacker gets a code for their own account and makes the victim's browser load `/callback?code=ATTACKER_CODE`: login CSRF, or in "connect your account" flows, the attacker's identity linked to the victim's account (persistent takeover). `state` must be unguessable, stored server-side or in a protected cookie, compared on callback and single-use. PKCE bound to the session also helps.

**7. What is an IdP mix-up attack?**
A client supporting several ASes is confused about which one a response came from. An attacker-controlled AS makes the client send a code issued by the honest AS to the attacker's token endpoint, or accept tokens from the wrong issuer. Defense: the `iss` response parameter (RFC 9207) or distinct redirect URIs per AS, checked against the AS the flow started with.

**8. Explain XML Signature Wrapping in SAML.**
The signature covers an element referenced by ID, but the SP's business logic finds the assertion its own way ("the first Assertion"). The attacker keeps the legitimately signed assertion where the verifier finds it by ID and inserts a forged unsigned one where the app looks. Verification passes; the app trusts the forgery. Fix: a library that returns the exact verified element and consume only that; require signed assertions; strict schema validation; keep the library patched.

**9. Why are passkeys/WebAuthn phishing-resistant while TOTP is not?**
TOTP codes are bearer secrets you can type anywhere; a reverse proxy relays password and code in real time and steals the session cookie. WebAuthn credentials are scoped to the RP ID, the browser enforces that the calling origin matches, and the origin is inside the signed `clientDataJSON`, so a phishing domain can't get a signature for the real site. No shared secret exists to steal. Residual risks: recovery, weak fallbacks, post-login session theft, endpoint compromise.

**10. IDOR vs BFLA vs BOPLA: define each with an example.**
IDOR/BOLA: object-level check missing; `GET /invoices/1003` returns another customer's invoice. BFLA: function-level check missing; a normal user calls `DELETE /api/users/42`. BOPLA: property level; mass assignment (`PATCH /me {"is_admin": true}`) or excessive data exposure (response includes `password_hash`). Fixes: per-object policy at data access; deny-by-default per-route-and-method policies; input and output DTOs with field-level authorization.

**11. How would you prevent IDOR systematically across 300 endpoints?**
Make the secure path the default: data access through tenant/user-scoped repositories or a central `authorize(subject, action, resource)` enforced by a decorator; DB row-level security as a backstop; deny-by-default routing with each route declaring its policy, checked in CI; generated tests "user A can't access B's object" per resource type and route; decision logging with alerts on cross-tenant access; Semgrep rules flagging raw `get(id)` outside the scoped repository.

**12. RBAC, ABAC, ReBAC: when would you choose each?**
RBAC for coarse capabilities mapping to job functions; simple to audit, explodes for per-object rules. ABAC when decisions depend on attributes and context (department, classification, region, device, time), via OPA or Cedar; powerful, but attribute integrity and policy complexity need care. ReBAC when permissions come from relationships and sharing (owner, group member, parent folder), as in Drive or GitHub; Zanzibar-style systems handle inheritance and consistency. Real systems combine them.

**13. What is the "new enemy" problem in Zanzibar and how is it solved?**
ACL and content changes get applied out of order: you remove Mallory from a folder, then add a secret document, and the check for the new document uses a stale snapshot from before the removal, so Mallory sees it. Zanzibar's "zookies" are consistency tokens returned on writes and stored with the content version; checks run at a snapshot at least as fresh as the zookie (using Spanner's external consistency). SpiceDB calls them ZedTokens.

**14. A password reset email contains `https://{Host header}/reset?token=…`. What's the attack?**
Host-header poisoning. The attacker requests a reset for the victim with `Host: attacker.example` (or `X-Forwarded-Host`). The victim gets a link to the attacker's host; when they click (or a mail scanner pre-fetches it), the token goes to the attacker, who uses it on the real site. Fix: build URLs from a configured canonical base URL; validate `Host` against an allowlist at the edge; single-use, short-lived (≤ 1 h), hashed tokens.

**15. How do you make a stolen access token less useful?**
Short lifetimes; audience restriction (one API only); least-privilege scopes; sender-constraining with DPoP (RFC 9449, a fresh signed proof per request with a client-held key) or mTLS-bound tokens (RFC 8705); refresh-token rotation with reuse detection (revoke the whole family on reuse); continuous access evaluation / revocation signals (CAEP/Shared Signals) for high-value APIs; and keep tokens out of URLs, logs and localStorage.

**16. What's wrong with checking authorization only in an API gateway?**
Gateways see routes and tokens, not data. They can do authentication, coarse scopes and rate limits, but not "does invoice 1003 belong to this caller?". Internal callers that bypass the gateway aren't covered. And gateway path matching can differ from the service's routing (`/admin` vs `/admin/` vs `/ADMIN` vs `%2fadmin`), a parser differential. Use the gateway for coarse checks and do object-level checks in the service, near the data.

**17. How should passwords be stored? Why not SHA-256?**
argon2id (memory-hard; OWASP's minimum is about m = 19 MiB, t = 2, p = 1), or scrypt, or bcrypt with cost ≥ 10–12, each with a per-user salt and optionally a pepper kept outside the database. SHA-256 is designed to be fast, so a stolen database can be guessed at billions per second on GPUs. Never encrypt passwords: encryption is reversible by whoever holds the key.

**18. Why is a 403 for "exists but not yours" worse than a 404?**
It's an existence oracle: the attacker learns which object IDs are real, can estimate how many customers you have, and can aim other bugs at those IDs. Return the same 404 (same body, same timing) for missing and not-yours. Putting the ownership check in the query does this naturally.

---

## 9. If you remember nothing else

1. **The server decides, the client only claims.** Algorithm, key, redirect URI, object access and writable fields are all chosen by server-side config and code, never by request input.
2. **Verify a JWT in the right order:** 3 parts → key and **expected alg** from a fixed registry → signature over the original segments with a **typed** key → `exp`/`nbf`/`iss`/`aud` → only then trust `sub`/`role`. Never call `decode` without `algorithms=`.
3. **`alg=none` and key confusion** both come from letting the token pick the algorithm. A public key fed to HMAC becomes a public signing secret (CVE-2015-9235).
4. **For browser apps, opaque `__Host-` HttpOnly session cookies** are the safe default; rotate the ID on login and every privilege change. JWTs are for short-lived (5–15 min) service and API access.
5. **OAuth = code flow + PKCE (S256, 43–128-char verifier) + exact redirect-URI match + `state` + single-use ~1-minute codes.** Never redirect on an invalid redirect URI. Implicit and password grants are gone in OAuth 2.1 (RFC 9700).
6. **Authentication is not authorization.** Being logged in says nothing about whether *this* invoice is yours. Put ownership in the query and return the same 404 for "missing" and "not yours". UUIDs are not a fix.
7. **Allowlist the fields each operation may write** (input DTOs, `extra="forbid"`), and list the fields you return. Denylists fail open.
8. **Make the secure path the default at scale:** scoped repositories, a central `authorize()`, deny-by-default routes, RLS as a backstop, and tests that call every route as every role.
9. **Only WebAuthn/passkeys resist phishing**, thanks to browser-enforced origin binding. SMS, TOTP and push can all be relayed or fatigued. After passkeys, **account recovery** is the weak point.
10. **Hash passwords slowly** (argon2id, scrypt, bcrypt ≥ 10–12, salted), and log every authorization decision `(subject, action, object, owner, decision)` so enumeration and cross-tenant access get noticed.
