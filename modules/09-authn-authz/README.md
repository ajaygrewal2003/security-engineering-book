# Module 09 — Authentication & Authorization

> Authentication answers "who is this?" and authorization answers "may they do this?". Most catastrophic application breaches are failures of one of the two, and the failures are rarely in cryptography. They are in *glue*: a JWT verifier that lets the token pick its own algorithm, an OAuth server that prefix-matches redirect URIs, an API handler that checks you're logged in but not that the invoice is yours, a model binder that lets you set `is_admin`. This module takes the protocols apart message by message (sessions, JWTs, OAuth 2.0/2.1 with PKCE, OIDC, SAML, WebAuthn) and then covers the authorization models (RBAC, ABAC, ReBAC/Zanzibar) and the bugs that dominate real-world API breaches: IDOR/BOLA, BFLA and mass assignment.

## Learning objectives
- **Explain** server-side sessions versus self-contained tokens, and their revocation, size, and XSS/CSRF tradeoffs.
- **Exploit** JWT `alg=none`, HS256/RS256 key confusion, `kid` injection, weak HMAC secrets and missing claim validation, and **patch** a verifier correctly.
- **Draw** the OAuth 2.0 authorization-code + PKCE flow and the OIDC additions from memory, and **exploit** redirect_uri manipulation, state CSRF, code interception, token leakage and mix-up.
- **Explain** SAML's trust model and XML signature wrapping at a conceptual level.
- **Explain** why WebAuthn/passkeys are phishing-resistant at the protocol level, and how other MFA factors fail.
- **Design** authorization with RBAC, ABAC and ReBAC (Zanzibar-style), and pick between them.
- **Exploit** IDOR/BOLA, BFLA and mass assignment, and **patch** them with centralized, testable authorization.

## Prerequisites
- Module 05 (MACs, signatures, password hashing), Module 06 (cookies, SameSite, CORS), Module 08 (CSRF, XSS).
- Python 3.10+. The JWT lab creates a venv with `cryptography`.

---

## 1. Mental model: identity, credential, session, decision

```
           AUTHENTICATION                                    AUTHORIZATION
 ┌──────────────┐  proves  ┌──────────────┐  yields   ┌───────────────┐   input to   ┌──────────────────┐
 │ credential   │ ───────► │ identity     │ ────────► │ session /     │ ───────────► │ policy decision   │
 │ password,    │          │ (subject)    │           │ token         │              │ subject, action,  │
 │ passkey, OTP,│          │ alice@corp   │           │ (bearer or    │              │ resource, context │
 │ federated    │          └──────────────┘           │ bound)        │              │ → allow / deny    │
 │ assertion    │                                     └───────────────┘              └──────────────────┘
 └──────────────┘
   breaks: phishing,        breaks: account          breaks: theft,             breaks: missing checks (IDOR),
   stuffing, weak MFA,      recovery, linking,       fixation, forgery          wrong layer (UI-only), confused
   SIM swap                 federation bugs          (JWT), no revocation       roles, mass assignment
```

Three principles to carry through the module:
1. **Every request is authorized on the server, for the specific object and action.** The UI hiding a button is not authorization.
2. **Tokens are claims. Verification decides whether to believe them.** Every field you use from a token must be covered by a signature you verified with an algorithm *you* chose and a key *you* trust, and checked for audience, issuer and expiry.
3. **Bearer credentials are only as safe as every place they travel.** Prefer short lifetimes, binding (DPoP, mTLS, cookies with `__Host-`), and revocability.

---

## 2. Sessions vs tokens

### 2.1 How it works
**Server-side session:** the cookie holds a random, opaque ID (≥128 bits from a CSPRNG). The server maps ID → session state.
```
Set-Cookie: __Host-sid=Gk3...Q; Path=/; Secure; HttpOnly; SameSite=Lax
server: sessions["Gk3...Q"] = {user: 42, mfa: true, created: t0, last_seen: t1, ip_hint: ...}
```
**Self-contained token (JWT/PASETO):** the token *carries* the state, signed by the issuer. Any service with the key can verify it without a lookup.

| Property | Opaque server session | Self-contained signed token |
|---|---|---|
| Revocation | Delete the row: immediate | Hard: wait for `exp`, or maintain a denylist (which is a session store again) |
| Verification cost | DB/cache lookup | Signature check (CPU), no network |
| Size | ~32 bytes | 500 bytes – several KB |
| Data exposure | None in the client | Payload is base64, **not encrypted** (JWS) |
| Cross-service use | Needs a shared store or introspection | Easy; that's the point (and the risk) |
| Typical failure | Fixation, predictable IDs, no rotation | Verification bugs, long lifetimes, no revocation, stored in `localStorage` |

> **In production:** For a browser-facing web app, an opaque session in a `__Host-` HttpOnly cookie is the safe default. Use short-lived JWTs (5–15 minutes) for *service-to-service* or API access where stateless verification matters, and pair them with refresh tokens you *can* revoke. The "BFF" (backend-for-frontend) pattern keeps OAuth tokens server-side and gives the browser only a session cookie.

### 2.2 Session fixation
**How it breaks:** the attacker gets the victim to authenticate with a session ID the attacker already knows (via a URL parameter `;jsessionid=`, cookie injection from a sibling subdomain, or a shared kiosk). If the server keeps the same ID after login, the attacker's copy is now authenticated.
```python
# Vulnerable: reuse the pre-login session
@app.post("/login")
def login():
    if check(user, pw):
        session["user"] = user          # same session id as before login
# Patched: rotate on every privilege change
@app.post("/login")
def login():
    if check(user, pw):
        old = session.copy(); session.clear()
        session.regenerate_id()         # new random id; invalidate the old one server-side
        session.update(user=user, auth_time=time.time())
```
Rotate IDs on login, logout, privilege elevation (sudo mode, MFA completion), and password change. Don't accept session IDs from URLs. Use `__Host-` cookies to block cookie injection.

**Detection:** the same session ID used before and after authentication from different IPs or user agents; session IDs arriving in query strings.

### 2.3 Session management checklist
Idle timeout (e.g. 30 min) **and** absolute timeout (e.g. 12 h); server-side logout invalidation; "log out everywhere" on password change; re-authentication for sensitive actions (`auth_time` recent, the OIDC `max_age` idea); bind sessions loosely to device signals for anomaly detection (not hard IP binding: mobile networks change IPs).

---

## 3. JWT internals and attacks

### 3.1 How it works
A JWS-serialized JWT is three base64url segments:
```
eyJhbGciOiJSUzI1NiIsImtpZCI6ImsxIn0 . eyJzdWIiOiJhbGljZSIsInJvbGUiOiJ1c2VyIiwiZXhwIjoxNzk...} . kXy9...
└──────────── header ─────────────┘   └─────────────────── payload (claims) ─────────────────┘   └ signature ┘
{"alg":"RS256","kid":"k1","typ":"JWT"}  {"sub":"alice","role":"user","iss":"https://auth..","aud":"bank-api",
                                         "iat":1797000000,"nbf":1797000000,"exp":1797000900}

signature = Sign_alg( key, ASCII( base64url(header) + "." + base64url(payload) ) )
```
- `alg` options: `HS256` (HMAC-SHA256, symmetric shared secret), `RS256` (RSASSA-PKCS1-v1_5 + SHA-256), `PS256` (RSA-PSS), `ES256` (ECDSA P-256), `EdDSA`, and `none` (unsecured JWS, RFC 7515 §A.5).
- Registered claims (RFC 7519): `iss`, `sub`, `aud`, `exp`, `nbf`, `iat`, `jti`.
- **JWS is signed, not encrypted.** Anyone can read the payload. JWE is the encrypted form.

**Correct verification algorithm:**
```
1. Split into exactly 3 parts; base64url-decode header; parse JSON object.
2. Look up the key by kid in a FIXED registry (or a pinned JWKS URL), and with it the
   EXPECTED algorithm. Reject if header.alg != expected.   ← the server picks the algorithm
3. Verify the signature over the *original encoded* header.payload with that typed key.
4. Decode payload; validate exp (with small leeway), nbf, iss == expected, aud contains me,
   and any app-specific claims (typ, scope, tenant).
5. Only now trust sub/role/scope.
```

### 3.2 How it breaks

**(a) `alg: none`**: the library honours the unsecured algorithm. The token is `header.payload.` with an empty signature. Many libraries were vulnerable (2015 disclosure by Tim McLean). Variants: `None`, `NONE`, `nOnE` against case-sensitive denylists.

**(b) HS256/RS256 key confusion** (CVE-2015-9235 in `jsonwebtoken`, and others): the verifier API is `verify(token, key)` and dispatches on `header.alg`. The server's "key" is the RSA public key (PEM string). The attacker sets `alg: HS256` and computes `HMAC(public_key_pem_bytes, header.payload)`. The public key is public, so the attacker can compute a "valid" MAC.
```python
# Vulnerable (Lab 09.1)
alg = header["alg"]
if alg == "HS256":
    expected = hmac.new(key, signing_input, hashlib.sha256).digest()   # key = PUBLIC_PEM bytes
```
**(c) `kid` injection**: `kid` is attacker-controlled. If used to *construct* a key lookup:
- path traversal: `"kid": "../../../../dev/null"` → empty file → HMAC with an empty key;
- SQL injection: `"kid": "x' UNION SELECT 'attacker-secret'--"`;
- command injection where `kid` reaches a shell.

**(d) `jku` / `x5u` / embedded `jwk`**: the header points at a key set URL or embeds a key. A verifier that fetches or uses it lets the attacker supply their own key (CVE-2018-0114 in `node-jose` accepted embedded `jwk`).

**(e) Weak HMAC secrets**: HS256 with `secret`, `changeme`, or the app name. One token gives an offline oracle: `hashcat -m 16500 token.txt wordlist.txt`, or a few lines of Python:
```python
h, p, s = token.split(".")
for guess in open("wordlist.txt"):
    if hmac.compare_digest(b64url(hmac.new(guess.strip().encode(), f"{h}.{p}".encode(), sha256).digest()), s):
        print("secret =", guess); break
```
HS256 secrets must be ≥256 bits of randomness, never human-chosen.

**(f) Missing claim validation**: no `exp` check (stolen tokens work forever); no `aud` check (a token minted for service A is accepted by service B, the cross-service relay / confused deputy); no `iss` check (tokens from another tenant's IdP accepted, a classic multi-tenant bug); `nbf` ignored.

**(g) Other classics**: ECDSA "psychic signatures" (CVE-2022-21449: Java 15–18 accepted r = s = 0 signatures for ES256); JSON parser differentials with duplicate keys (`{"role":"user","role":"admin"}`); trusting `typ` confusion (an ID token accepted as an access token).

### 3.3 Exploit (Lab 09.1)
```python
# alg=none
tok = b64url(b'{"alg":"none","typ":"JWT","kid":"k1"}') + "." + b64url(b'{"sub":"alice","role":"admin",...}') + "."
# key confusion
pem = GET("/.well-known/jwks.pem")
si  = b64url(b'{"alg":"HS256","typ":"JWT","kid":"k1"}') + "." + payload
tok = si + "." + b64url(hmac.new(pem.encode(), si.encode(), hashlib.sha256).digest())
```

### 3.4 Patched verifier
```python
KEYS = {"k1": ("RS256", PUBLIC_KEY)}                    # kid → (expected alg, typed key object)
expected_alg, key = KEYS[header["kid"]]                  # unknown kid → reject
if header.get("alg") != expected_alg: raise TokenError
key.verify(sig, f"{h_b64}.{p_b64}".encode(), padding.PKCS1v15(), hashes.SHA256())
check exp/nbf (leeway ≤ 60 s), iss == ISSUER, AUDIENCE in aud
```
With PyJWT the safe call is `jwt.decode(tok, key, algorithms=["RS256"], audience="bank-api", issuer=ISSUER, options={"require": ["exp", "iat", "iss", "aud", "sub"]})`. The `algorithms=` argument is mandatory in PyJWT 2.x precisely because of (a) and (b).

**Why it's sufficient:** the attacker can no longer influence the algorithm or the key, and the claims that scope the token are enforced. **What it doesn't cover:** token theft (bearer tokens work for whoever holds them; use short `exp`, sender-constraining via DPoP (RFC 9449) or mTLS (RFC 8705), and refresh-token rotation with reuse detection); revocation before `exp`.

### 3.5 How to detect it in production
Log rejected tokens' headers (never the full token) and alert on unexpected `alg`, unknown `kid`, presence of `jku`/`x5u`/`jwk`; alert on privileged tokens with no matching issuance log (`jti` join); monitor for the same `jti` used from very different networks.

---

## 4. OAuth 2.0 / 2.1, PKCE and OpenID Connect

### 4.1 Roles and the core idea
OAuth is **delegated authorization**: a *resource owner* (user) lets a *client* (app) access a *resource server* (API) with limited scope, via tokens issued by an *authorization server* (AS), without giving the client their password. OpenID Connect (OIDC) adds **authentication** on top: an `id_token` (a JWT about the user, audience = the client) and the `/userinfo` endpoint.

### 4.2 Authorization code flow with PKCE (the one to know cold)
```
 User/Browser                Client (app)                         Authorization Server            Resource Server
     │   click "Login"            │                                       │                               │
     │ ─────────────────────────► │ 1. state = random; nonce = random     │                               │
     │                            │    code_verifier = random(43..128)    │                               │
     │                            │    code_challenge = B64URL(SHA256(v)) │                               │
     │                            │    store state, nonce, verifier in    │                               │
     │                            │    the user's session                 │                               │
     │ ◄── 302 /authorize?response_type=code&client_id=app                │                               │
     │        &redirect_uri=https://app/cb&scope=openid%20profile        │                               │
     │        &state=S&nonce=N&code_challenge=C&code_challenge_method=S256│                               │
     │ ──────────────────────────────────────────────────────────────────► 2. authenticate user          │
     │                                                                     3. consent                     │
     │                                                                     4. EXACT redirect_uri check    │
     │ ◄── 302 https://app/cb?code=X&state=S&iss=https://as ────────────── │                               │
     │ ─────────────────────────► │ 5. check state == session.state      │                               │
     │                            │    check iss == expected AS (RFC 9207)│                               │
     │                            │ 6. POST /token  grant_type=authorization_code, code=X,                │
     │                            │    redirect_uri=https://app/cb, code_verifier=v (+ client auth)       │
     │                            │ ──────────────────────────────────────► 7. verify code unused,        │
     │                            │                                         bound client+redirect_uri,    │
     │                            │                                         SHA256(v) == C                │
     │                            │ ◄── {access_token, refresh_token, id_token, expires_in} ─────────────│
     │                            │ 8. validate id_token: sig, iss, aud==client_id, exp, nonce==N         │
     │                            │ 9. GET /api  Authorization: Bearer access_token ─────────────────────►│
     │                            │                                                    10. validate token │
     │                            │                                                        (aud, scope)   │
```
What each piece defends against:

| Element | Defends against |
|---|---|
| `state` bound to the user's session | CSRF on the callback (login CSRF: attacker's code injected into the victim's session) |
| PKCE (`code_challenge` / `code_verifier`) | Authorization code interception (malicious app on the same custom URI scheme, leaked codes in logs/Referer) and code injection |
| Exact `redirect_uri` matching | Code/token delivery to attacker-controlled endpoints |
| Code: single use, ~1 min lifetime, bound to client + redirect_uri | Replay; codes used by another client |
| `nonce` in the `id_token` | ID-token replay/injection |
| `iss` response parameter (RFC 9207) | IdP mix-up attacks with multiple ASes |
| Back-channel token exchange (not URL) | Tokens leaking via history, Referer, logs |
| Client authentication (confidential clients) | Stolen codes redeemed by others (PKCE covers public clients) |

### 4.3 OAuth 2.1 changes (consolidating the Security BCP, RFC 9700)
- PKCE **required** for all clients using the code flow.
- **Implicit grant removed** (`response_type=token`): tokens in URL fragments leak via history, Referer and open redirects, and can't be sender-constrained.
- **Resource Owner Password Credentials grant removed**: the client sees the password, which defeats the point and blocks MFA and federation.
- **Exact redirect URI matching** (except port variability for native-app loopback URIs).
- Refresh tokens for public clients must be sender-constrained or rotated with reuse detection.
- Bearer tokens must not be sent in query strings.

### 4.4 Attacks

**(a) redirect_uri manipulation (Lab 09.3).** Lax validation (prefix, subdomain wildcard, path prefix, regex) plus a phishing link makes the AS deliver the victim's code or token to the attacker.
```
registered: https://client.example.com
attack:     https://client.example.com.attacker.test/steal        (prefix)
            https://client.example.com@attacker.test/              (userinfo)
            https://client.example.com/cb/../open-redirect?to=…   (path + client-side open redirect)
            https://attacker.client.example.com/                   (subdomain wildcard + takeover)
```
Fix: exact string match on full URIs (RFC 9700 §4.1.3); PKCE makes a stolen code unredeemable.

**(b) Missing/unchecked `state` (callback CSRF / login CSRF).** The attacker starts a flow with *their* account, stops before the callback, and makes the victim's browser hit `https://app/cb?code=ATTACKER_CODE`. The victim is now logged into the attacker's account (or the attacker's social account is linked to the victim's app account, which is a full account takeover in "connect your Google account" features). Fix: unguessable `state` bound to the user's session and checked on callback. PKCE also prevents it when the verifier is bound to the session.

Attack sequences, side by side:
```
(a) redirect_uri theft                                   (b) callback CSRF without state
 Attacker        Victim browser        AS                 Attacker              Victim browser          Client app
   │ link ──────► │                     │                   │ start flow with     │                        │
   │              │ /authorize?...      │                   │ OWN account at AS   │                        │
   │              │ redirect_uri=EVIL ─►│ prefix ok         │ ── gets code=AC ──  │                        │
   │              │◄── 302 EVIL?code=X ─│                   │ (stops before cb)   │                        │
   │◄── code=X ───│                     │                   │ lure ──────────────►│ GET /cb?code=AC ──────►│
   │ POST /token code=X (no PKCE) ─────►│                   │                     │                        │ no state check:
   │◄────────────── access_token ───────│                   │                     │                        │ redeem AC → session
   │ GET /userinfo as victim            │                   │                     │◄── logged in as ATTACKER│ (or links attacker's
                                                                                                             IdP account to victim)
```

**(c) Authorization code interception.** On mobile, several apps can register the same custom URI scheme (`myapp://callback`). A malicious app receives the code. PKCE was designed for exactly this (RFC 7636). Also use claimed HTTPS links (Universal/App Links).

**(d) Token leakage.** Implicit-flow tokens in fragments survive redirects. Codes or tokens in query strings leak via `Referer` to third-party resources on the callback page, server logs, browser history and proxies. Fix: code flow + PKCE, `Referrer-Policy: no-referrer` on callback pages, redirect immediately after consuming the code, never put tokens in URLs.

**(e) Mix-up attacks.** A client that supports several ASes can be tricked into sending a code from honest AS-B to attacker AS-A's token endpoint (Fett, Küsters, Schmitz, CCS 2016). Fix: per-AS redirect URIs or the `iss` response parameter (RFC 9207), validated against the AS the flow was started with.

**(f) Scope and audience problems.** A token for API A replayed to API B (no `aud` check); clients requesting broad scopes; consent phishing ("illicit consent grant": a malicious app asks users for `Mail.Read` and the user clicks Accept, with no password stolen at all). Fix: audience-restricted tokens (resource indicators, RFC 8707), admin consent policies, app verification.

**(g) Pre-account takeover / email trust.** The app links accounts by unverified `email` claims from an IdP that doesn't verify email, or lets the attacker pre-register the victim's email with a password before the victim signs in via SSO. Fix: link by `iss` + `sub`, trust `email` only with `email_verified` from IdPs you trust for that domain.

### 4.5 Vulnerable / patched AS validation
```python
# Vulnerable
def redirect_uri_ok(client, uri):
    return any(uri.startswith(r) for r in client["redirect_uris"])
# Patched
if q.get("redirect_uri") not in client["redirect_uris"]:     # full-URI exact match
    return error_page(400)                                    # never redirect on error
if client["public"] and q.get("code_challenge_method") != "S256":
    return error_page(400)
rec = CODES.pop(code, None)                                   # single-use
if not hmac.compare_digest(s256(verifier), rec["challenge"]): return 400
```
**How to detect it in production:** AS logs for redirect_uri mismatches (phishing campaigns), code replay (revoke the grant), token endpoint calls with mismatched `redirect_uri`, unusual new OAuth app consents in your IdP (consent phishing).

---

## 5. SAML, briefly

SAML 2.0 Web SSO: the IdP signs an XML `<Response>`/`<Assertion>` containing the subject and attributes. The browser POSTs it to the Service Provider's ACS URL, and the SP verifies the XML signature.

**XML Signature Wrapping (XSW).** The signature references an element by ID (`<ds:Reference URI="#abc">`). The SP's *signature verification* finds the signed element by ID, but its *business logic* reads "the first Assertion" via a different XPath. The attacker keeps the original signed assertion (so verification passes) and inserts a forged, unsigned assertion where the business logic looks:
```xml
<samlp:Response>
  <saml:Assertion ID="evil"> <Subject>admin@corp</Subject> </saml:Assertion>        ← app reads this
  <saml:Assertion ID="abc">  <Subject>attacker@corp</Subject> <ds:Signature>…#abc…</ds:Signature> </saml:Assertion>
</samlp:Response>                                                                     ← verifier checks this
```
Other SAML classics: comment injection in NameID (`admin@corp<!---->.evil.com`, where canonicalization drops the comment but some libraries read only the first text node; Duo Labs 2018, several libraries), accepting unsigned assertions, not checking `Audience`/`Recipient`/`NotOnOrAfter`/`InResponseTo` (replay), XXE in the SAML parser (Module 07), and "Golden SAML" (stolen IdP signing key forges anything; used in the SolarWinds campaign).

**Defenses:** use a maintained library and keep it patched; verify and then *only use the exact signed element the verifier returns*; require signed assertions; validate audience, recipient, time and `InResponseTo`; disable DTDs; protect and monitor IdP signing keys (HSM).

---

## 6. MFA, WebAuthn and passkeys

### 6.1 Why most MFA is phishable
| Factor | Attack | Notes |
|---|---|---|
| SMS OTP | SIM swap, SS7 interception, phishing relay | NIST SP 800-63B classes it as "restricted" |
| TOTP (authenticator apps) | Real-time phishing relay (Evilginx-style reverse proxy captures password + code + session cookie) | Better than SMS; still phishable |
| Push approval | **MFA fatigue / push bombing** (Uber, 2022) | Mitigate with number matching + context |
| Email magic links | Mailbox compromise, link forwarding | |
| WebAuthn / passkeys | **Not phishable by design** (below) | Recovery flows become the weak point |

### 6.2 How WebAuthn works and why it resists phishing
```
Registration:  authenticator creates a NEW key pair per (relying party ID = "bank.example", user)
               private key never leaves the authenticator (TPM/Secure Enclave/security key/
               synced passkey provider); RP stores {credential_id, public_key, sign_count}

Authentication:
 RP ──► browser: challenge (random), rpId = "bank.example", allowCredentials
 browser builds clientDataJSON = {type:"webauthn.get", challenge, origin:"https://bank.example"}
 authenticator: finds key for rpId; checks rpId matches the CALLING ORIGIN (enforced by the browser);
                user verification (biometric/PIN); signs  authenticatorData || SHA256(clientDataJSON)
 RP verifies: signature with stored public key; challenge matches; origin == https://bank.example;
              rpIdHash == SHA256("bank.example"); UV/UP flags; sign counter (for non-synced keys)
```
Phishing resistance comes from **origin binding**: on `https://bank-example.evil`, the browser refuses to use bank.example's credential, and even a relaying proxy can't produce a signature over the right `origin`. There's no shared secret to type into a fake page. Passkeys are WebAuthn credentials synced across devices by a platform provider. That trades device binding for usability, and moves risk to the sync account and to **account recovery**, which should then be as strong as the passkey.

**Remaining risks:** account recovery and helpdesk social engineering (the MGM 2023 pattern), session cookie theft *after* login (infostealers; mitigate with device-bound session credentials and short sessions), downgrade to weaker factors that are still enabled, and malicious browser extensions on the endpoint.

---

## 7. Authorization models

### 7.1 RBAC: Role-Based Access Control
Permissions attach to roles; users get roles. `admin`, `editor`, `viewer`.
- Good for coarse, organization-wide capabilities ("can access the billing admin").
- Breaks down for *per-object* decisions ("can edit *this* document"), leading to role explosion (`editor-project-42`).

### 7.2 ABAC: Attribute-Based Access Control
Decisions evaluate attributes of subject, resource, action and environment:
```
allow if subject.department == resource.department
      and action in {"read"} and environment.time in business_hours
      and subject.clearance >= resource.classification
```
Expressed in policy languages: OPA/Rego, AWS Cedar, XACML. Powerful and centralizable. Risks: complex policies are hard to review, and attribute freshness and source of truth matter (who can set `subject.department`?).

### 7.3 ReBAC: Relationship-Based Access Control and Zanzibar
Permissions derive from **relationships** in a graph, which is how sharing works in Google Drive, GitHub and Slack. Google's Zanzibar paper (USENIX ATC 2019) describes a global authorization system storing **relation tuples**:
```
document:readme#owner@user:alice
document:readme#parent@folder:eng
folder:eng#viewer@group:engineering#member
group:engineering#member@user:bob
```
with a namespace config ("schema") that defines how relations compose:
```
definition document {
  relation owner: user
  relation parent: folder
  relation viewer: user | group#member
  permission view = viewer + owner + parent->view      // union, and "tuple-to-userset" traversal
  permission edit = owner
}
```
`check(document:readme#view@user:bob)` walks: is bob a viewer? no → owner? no → parent folder:eng → view → viewer → group:engineering#member → bob ✔.

Zanzibar's other key idea is **consistency via "zookies"** (snapshot tokens). They prevent the "new enemy" problem: if you remove Mallory from a folder and then add a secret document, the ACL check for that document must not use a snapshot from before the removal. Open-source implementations: SpiceDB, OpenFGA, Ory Keto, Permify.

### 7.4 Which model when?
```
coarse org capabilities (admin console, feature flags) ─► RBAC
contextual rules (region, time, device posture, data classification) ─► ABAC (OPA/Cedar)
user-to-user sharing, hierarchies, multi-tenant collaboration ─► ReBAC (Zanzibar-style)
real systems: combine; e.g. Cedar and SpiceDB both mix roles, attributes and relationships
```

> **Interview tip:** When asked to "design authorization for a Google-Docs-like product", talk about ReBAC tuples and inheritance, the check API at every object access, consistency (new-enemy problem), list/filter queries ("which docs can bob see?", which is harder than check), caching, auditing, and how you'd test it (policy unit tests). That covers what interviewers listen for.

---

## 8. Broken object-, function- and property-level authorization

### 8.1 IDOR / BOLA (Lab 09.2)
**How it breaks:** the handler loads an object by a client-supplied ID and returns it after only checking authentication.
```python
# Vulnerable
row = DB.execute("SELECT ... FROM invoices WHERE id = ?", (invoice_id,)).fetchone()
# Patched: authorization is part of the data access
row = DB.execute("SELECT ... FROM invoices WHERE id = ? AND owner = ?", (invoice_id, caller)).fetchone()
if not row: return 404                  # same response for missing and not-yours
```
Variants: IDs in paths, query strings, bodies, headers (`X-Account-Id`), GraphQL arguments (Module 11), file names, and *indirect* references (an export job ID that reveals someone else's export). UUIDs are not a fix (they leak and are not secrets); they only slow down enumeration.

**At scale:** don't rely on every developer remembering the `AND owner = ?`. Centralize:
```python
def get_invoice(ctx, invoice_id):
    inv = repo.invoices.get(invoice_id)
    authorize(ctx.subject, "invoice:read", inv)        # policy engine / ReBAC check; raises → 404
    return inv
```
Or scope repositories by tenant/user (`repo.for_user(ctx.user).invoices.get(id)`), or enforce row-level security in the database (PostgreSQL RLS with `SET app.user_id`).

### 8.2 BFLA: Broken Function Level Authorization
The *function* is privileged but reachable by normal users: `/api/admin/users/delete`, `PUT /api/users/42/role`, or the same endpoint where `DELETE` is admin-only but only `GET` was checked. Often caused by "hidden" admin routes protected only by the UI, or by method-level gaps.
```python
# Vulnerable: decorator only on the GET handler
@app.get("/api/users/<id>")
@require_role("admin")
def get_user(id): ...
@app.delete("/api/users/<id>")      # forgotten
def delete_user(id): ...
```
Fix: deny-by-default routing (every route must declare a policy; CI fails otherwise), policy per (route, method), and automated tests that call every route as every role.

### 8.3 Mass assignment / BOPLA (Lab 09.4)
OWASP API3:2023 "Broken Object Property Level Authorization" combines excessive data exposure (returning fields the caller shouldn't see) and mass assignment (writing fields the caller shouldn't set).
```python
# Vulnerable
user.update(request.json)                    # is_admin, credits, email_verified, org_id ...
# Patched: per-operation input schema (DTO), unknown fields rejected
data, err = validate(request.json, {"email": str, "display_name": str})
```
Framework controls: Rails strong parameters (`params.require(:user).permit(:email)`), Django forms with explicit `fields`, pydantic models with `extra="forbid"`, Spring `@InitBinder` allowlists or separate request DTOs, and output DTOs/serializers that list fields explicitly.

**Detection for all three:** log `(subject, action, object, owner/tenant, decision)` for every authorization decision. Alert on enumeration patterns (many distinct IDs per subject, high 403/404 ratios), on any successful cross-tenant access, and on privileged-field changes outside admin workflows.

---

## 9. Password storage and authentication endpoints (quick reference)

- Hash with **argon2id** (memory-hard), scrypt or bcrypt (cost ≥ 10–12), with per-user salts. Never fast hashes (SHA-256), never encryption. Optionally add a pepper held in an HSM or secret manager.
- **Credential stuffing** defenses: breached-password checks (k-anonymity HIBP API), rate limits per account *and* per IP/ASN, risk-based MFA, bot detection. Account lockout is a DoS lever, so prefer progressive delays.
- **Enumeration**: identical responses and timing for "no such user" and "wrong password" (hash a dummy password when the user doesn't exist); same for password reset ("if an account exists, we sent an email").
- **Password reset**: single-use, short-lived (≤ 1 h), ≥ 128-bit random tokens stored hashed; build reset links from a configured base URL, **never from the `Host` header** (host-header poisoning sends the victim's token to the attacker); invalidate sessions on reset.
- **Constant-time comparisons** for secrets (`hmac.compare_digest`).

---

## 10. Worked design review: "add Sign in with Google to our SaaS"

A team proposes: "SPA gets an ID token from Google via the implicit flow, stores it in localStorage, and sends it as `Authorization: Bearer` to our API, which checks the signature and logs the user in by email."

| Concern | Why it's a problem | Recommendation |
|---|---|---|
| Implicit flow | Tokens in URL fragments leak (history, Referer, open redirects); removed in OAuth 2.1 | Code flow + PKCE, ideally via a BFF that keeps tokens server-side |
| ID token used as API access token | ID tokens are for the *client* (aud = client_id), not for calling APIs; the API can't distinguish "user logged into our client" from "user logged into any client" unless it checks `aud` | API accepts its own session or access tokens with `aud` = the API |
| localStorage | Any XSS steals long-lived tokens | HttpOnly `__Host-` session cookie (BFF) + CSRF defenses |
| "Logs the user in by email" | Account linking by `email` from an IdP that may not have verified it allows takeover; Google-hosted domains differ from consumer accounts | Link on `(iss, sub)`; require `email_verified`; for enterprise SSO check `hd` and tenant claims |
| "Checks the signature" | Which algorithm? Which keys? `iss`, `aud`, `exp`, `nonce`? | Pinned JWKS URL with caching and rotation; `algorithms=["RS256"]`; validate `iss` (`https://accounts.google.com`), `aud`, `exp`, `nonce` |
| Multi-tenant | Customer A's admin must not see customer B's data | Tenant ID in session from server-side mapping, enforced in every query (Module 26 paved road) |

---

## Defense-in-depth summary

| Control | Layer | Stops | Does NOT stop |
|---|---|---|---|
| Opaque session IDs in `__Host-`, HttpOnly, SameSite cookies | Session | Token theft via JS, fixation via cookie injection, most CSRF | XSS acting in-session |
| Session rotation on privilege change | Session | Fixation | Theft after login |
| Pinned JWT algorithm + typed keys + claim validation | Token verification | `alg=none`, key confusion, cross-service replay, expired tokens | Stolen valid tokens (needs DPoP/mTLS, short TTL) |
| Short TTL + refresh rotation with reuse detection | Token lifecycle | Long-term use of stolen tokens | Use during the TTL window |
| Exact redirect URIs + PKCE + single-use codes | OAuth AS | Code theft and injection | Client-side state CSRF if client doesn't check state |
| `state` / nonce / `iss` checks | OAuth client | Login CSRF, ID token replay, mix-up | AS-side bugs |
| WebAuthn/passkeys | Authentication | Phishing, credential stuffing, OTP relay | Recovery-flow social engineering, post-login session theft |
| Rate limits + breached-password checks | Login endpoint | Stuffing, brute force | Phishing |
| Central authorization (policy engine / ReBAC / repo scoping / RLS) | Authorization | IDOR/BOLA, inconsistent checks | Wrong policies (needs tests) |
| Deny-by-default routing + per-route policy declarations | Framework | BFLA (unprotected functions) | Mis-declared policies |
| Input DTOs with `extra=forbid`; output DTOs | API layer | Mass assignment, data overexposure | Authorization of field *values* |
| Authorization decision logging | Observability | Undetected enumeration and cross-tenant access | Prevention (it's detection) |

## Common mistakes engineers make
1. **Letting the token choose its algorithm**, or calling `jwt.decode(token, key)` without `algorithms=`.
2. **Not validating `aud`/`iss`**, especially in multi-tenant or multi-service setups.
3. **Long-lived JWTs with no revocation story** ("logout" that only deletes the client copy).
4. **Storing tokens in `localStorage`** in apps with any XSS risk.
5. **Prefix/regex redirect URI matching** in OAuth servers, and allowing wildcards in client registration.
6. **Skipping `state` or PKCE** ("we're a confidential client so we don't need PKCE": you still want it against code injection).
7. **Using ID tokens as API access tokens**, and linking accounts by email.
8. **Authorization in the UI only** (hidden buttons, client-side route guards).
9. **Checking authentication but not object ownership** (IDOR), or checking the parent object but not the child.
10. **"UUIDs make IDOR impossible."**
11. **Binding request bodies directly to models** (mass assignment), and returning full models in responses.
12. **Weak or missing session rotation**, and reset links built from the `Host` header.
13. **Treating push MFA or SMS as phishing-resistant**, and leaving weak fallback factors enabled next to passkeys.

## Labs

| Lab | What you do | Difficulty | Time |
|---|---|---|---|
| [09.1 JWT alg=none & key confusion](labs/jwt-alg-confusion/LAB.md) | Forge admin tokens with `none` and with HMAC-over-the-public-key; write a pinned-algorithm verifier with claim checks | ★★★☆☆ | 60–90 min |
| [09.2 IDOR invoices](labs/idor-invoices/LAB.md) | Enumerate other customers' invoices; patch with ownership in the query | ★☆☆☆☆ | 30 min |
| [09.3 OAuth redirect_uri](labs/oauth-redirect-uri/LAB.md) | Steal a victim's authorization code via a prefix-matched redirect URI and redeem it; patch with exact match + PKCE + single-use codes | ★★★☆☆ | 60 min |
| [09.4 Mass assignment](labs/mass-assignment/LAB.md) | Set `is_admin` through signup and profile update; patch with per-operation input schemas | ★☆☆☆☆ | 30 min |

Run all of them: `make test-labs M=09`.

## Interview questions

<details><summary>1. Sessions or JWTs for a new web app? Defend your answer.</summary>

For a browser-facing app: opaque server-side sessions in a `__Host-`, `Secure`, `HttpOnly`, `SameSite=Lax` cookie. They are tiny, carry no data client-side, are revocable instantly (delete the row), and are well supported by frameworks. JWTs shine for stateless verification across services, so I'd use short-lived (5–15 min) access tokens between services or for third-party API access, with revocable refresh tokens. The common anti-pattern is long-lived JWTs in localStorage as browser sessions: XSS-stealable, not revocable, and big. If the app is an SPA talking to OAuth-protected APIs, a backend-for-frontend keeps tokens server-side and gives the browser a session cookie.
</details>

<details><summary>2. Explain the HS256/RS256 key confusion attack and the correct fix.</summary>

The verifier dispatches on the token's `alg` header and passes one "key" variable to whichever algorithm is named. The server's key is the RSA public key. The attacker sets `alg: HS256` and signs with HMAC using the public key bytes as the secret. Since the public key is public, the forged MAC verifies. Fix: the server decides the algorithm, per key (`kid` → (alg, key)) or via an explicit `algorithms=["RS256"]` list; keys are typed objects so an RSA key can't be used as an HMAC secret; reject any token whose `alg` doesn't match. Also reject `none` and ignore token-supplied key locations (`jku`, `x5u`, `jwk`).
</details>

<details><summary>3. What claims must a resource server validate on a JWT access token, and why each?</summary>

Signature (with a pinned algorithm and trusted key) for integrity and authenticity. `exp` (and `nbf`) to bound the replay window of stolen tokens. `iss` so only your AS's tokens are accepted (critical in multi-tenant or multi-IdP setups). `aud` so a token minted for another service can't be replayed to you, which also stops a compromised low-value service from reusing user tokens against high-value ones. Then app-level claims: `scope`/`roles`, tenant, `typ` (`at+jwt` per RFC 9068, so ID tokens aren't accepted as access tokens), and optionally `jti` for replay detection, plus the `cnf` binding if using DPoP/mTLS.
</details>

<details><summary>4. Walk me through the OAuth authorization code flow with PKCE, and what PKCE protects against.</summary>

The client generates a random `code_verifier` and sends `code_challenge = BASE64URL(SHA256(verifier))` with `method=S256` in the authorization request, along with `state`, an exact `redirect_uri` and scopes. The AS authenticates the user, gets consent, and redirects to the redirect_uri with a short-lived single-use code. The client checks `state` and then POSTs the code plus the original `code_verifier` to the token endpoint over the back channel. The AS checks SHA256(verifier) equals the stored challenge before issuing tokens. PKCE protects against authorization code interception and injection: a code stolen from a redirect (malicious app on the same URI scheme, logs, Referer) is useless without the verifier, which never left the legitimate client instance. OAuth 2.1 requires it for all clients.
</details>

<details><summary>5. Why must redirect URIs be matched exactly? Give attacks against looser matching.</summary>

The redirect URI is where the AS delivers credentials (codes, or tokens in implicit flows). Any looseness lets an attacker-controlled location receive them. Prefix matching allows `https://client.example.com.attacker.test` and `https://client.example.com@attacker.test`. Path-prefix matching allows chaining with an open redirect on the client (`/cb/../redirect?to=evil`), which forwards the code, or the token in a fragment, which survives redirects. Wildcard subdomains turn any subdomain takeover into token theft. Regexes get the dots and anchors wrong. Exact string comparison has no parsing ambiguity. On mismatch, the AS must show an error and not redirect.
</details>

<details><summary>6. What does the `state` parameter protect against, and what happens without it?</summary>

It binds the authorization response to the user's browser session, preventing CSRF on the redirect endpoint. Without it, an attacker obtains a code for *their own* account and makes the victim's browser load `https://app/callback?code=ATTACKER_CODE`. The victim gets logged into the attacker's account (login CSRF), or, in "connect your account" flows, the attacker's external identity gets linked to the victim's account, giving the attacker persistent access. `state` must be unguessable, stored server-side or in a protected cookie, compared on callback, and single-use. PKCE with the verifier bound to the session also mitigates code injection.
</details>

<details><summary>7. What is an IdP mix-up attack?</summary>

A client that supports multiple authorization servers can be confused about which AS a response came from. An attacker-controlled AS (or a compromised one) causes the client to send a code issued by the honest AS to the attacker's token endpoint, or to accept tokens from the wrong issuer. The defense is to make responses self-identifying and check them: the `iss` authorization response parameter (RFC 9207), or distinct redirect URIs per AS, verified against the AS the client started the flow with.
</details>

<details><summary>8. Explain XML Signature Wrapping in SAML.</summary>

The XML signature covers an element referenced by ID, but the SP's application logic locates the assertion independently, e.g. "the first Assertion in the document". The attacker takes a legitimately signed response, moves or keeps the signed assertion where the verifier will find it by ID, and inserts a forged unsigned assertion (with a different subject) where the application looks. Verification passes, and the app trusts the forged one. Fix: use a library that returns the exact verified element and only consume that; require the assertion itself to be signed; use strict schema validation; keep the SAML library patched.
</details>

<details><summary>9. Why are passkeys/WebAuthn phishing-resistant while TOTP is not?</summary>

TOTP codes are bearer secrets a user can type anywhere. A reverse-proxy phishing kit relays the password and code to the real site in real time and captures the session cookie. WebAuthn credentials are scoped to the relying party ID, and the *browser* enforces that the calling origin matches. It also includes the origin in the signed `clientDataJSON`, so a phishing domain can't request a signature for the real site and a relay can't produce one with the right origin. There's no shared secret to exfiltrate. Residual risks: account recovery, weaker fallback factors still enabled, post-authentication session theft, and endpoint compromise.
</details>

<details><summary>10. IDOR vs BFLA vs BOPLA: define each with an example.</summary>

IDOR/BOLA: object-level authorization missing. `GET /invoices/1003` returns another customer's invoice because only authentication was checked. BFLA: function-level authorization missing. A normal user can call `DELETE /api/users/42` or `/admin/export` because the privileged function lacks a role or permission check. BOPLA: property-level problems. Mass assignment (`PATCH /me {"is_admin": true}`) or excessive data exposure (the response includes `password_hash`, `ssn`). Fixes respectively: per-object policy checks at data access; deny-by-default per-route and per-method policies; input and output DTOs with field-level authorization.
</details>

<details><summary>11. How would you prevent IDOR systematically across 300 endpoints?</summary>

Make the secure path the default and the insecure path hard. Data access goes through tenant- or user-scoped repositories (`repo.for(ctx)`) or a central `authorize(subject, action, resource)` call enforced by a decorator. Optionally use DB row-level security as a backstop. Deny-by-default routing where each route must declare its policy, checked in CI. Generated authorization tests: for every resource type and route, user A must not access B's object. Runtime logging of decisions with alerting on cross-tenant access. And Semgrep rules flagging raw `get(id)` calls outside the scoped repository.
</details>

<details><summary>12. RBAC, ABAC, ReBAC: when would you choose each?</summary>

RBAC for coarse capabilities that map to job functions (support agent, billing admin). It is simple to audit, but explodes when you need per-object rules. ABAC when decisions depend on attributes and context (department, data classification, region, device posture, time), using a policy engine like OPA or Cedar. Powerful, but attribute integrity and policy complexity need care. ReBAC when permissions come from relationships and sharing (owner, member of group, parent folder), as in Google Drive or GitHub. Zanzibar-style systems (SpiceDB, OpenFGA) handle inheritance, large graphs and consistent checks. Real systems combine them: ReBAC for object access, roles as relations, and ABAC-style conditions for context.
</details>

<details><summary>13. What is the "new enemy" problem in Zanzibar and how is it solved?</summary>

ACL changes and content changes can be ordered incorrectly by a distributed authorization system. Example: you remove Mallory from a folder, then add a confidential document. If the check for the new document is evaluated against a stale snapshot taken before the removal, Mallory can see it. The same applies to "add content, then share", in reverse. Zanzibar solves it with "zookies": opaque consistency tokens returned on writes and stored with the content version. Checks are evaluated at a snapshot at least as fresh as the zookie, using Spanner's external consistency. Open-source systems expose the same concept, e.g. SpiceDB's ZedTokens.
</details>

<details><summary>14. A password reset email contains `https://{Host header}/reset?token=…`. What's the attack?</summary>

Host header poisoning. The attacker requests a reset for the victim's account with `Host: attacker.example` (or `X-Forwarded-Host`). The app builds the link with the attacker's host and emails it to the victim. When the victim clicks, or a mail scanner pre-fetches the link, the token is sent to the attacker's server, who uses it on the real site. Fix: build absolute URLs from a configured canonical base URL; validate `Host` against an allowlist at the edge; make tokens single-use and short-lived, and store them hashed.
</details>

<details><summary>15. How do you make a stolen access token less useful?</summary>

Short lifetimes, so the window is small. Audience restriction, so it only works at one API. Least-privilege scopes. Sender-constraining: DPoP (RFC 9449) binds the token to a client-held key and requires a fresh signed proof per request; mTLS-bound tokens (RFC 8705) bind it to a client certificate. Refresh token rotation with reuse detection, which revokes the family on reuse. Continuous access evaluation or revocation signals (e.g. CAEP/Shared Signals) for high-value APIs. And keep tokens out of places they leak: URLs, logs, localStorage.
</details>

<details><summary>16. What's wrong with checking authorization only in an API gateway?</summary>

Gateways see routes and tokens, not data. They can enforce authentication, coarse scopes and rate limits, but not "does invoice 1003 belong to this caller?", which needs the object's owner and the business rules. Internal callers that bypass the gateway (service-to-service, batch jobs) aren't covered. Gateway path matching can also differ from the service's routing (`/admin` vs `/admin/` vs `/ADMIN` vs `%2fadmin`), a parser differential. Use the gateway for coarse checks and do object-level authorization in the service, close to the data.
</details>

## Further reading
- RFC 6749 (OAuth 2.0), RFC 7636 (PKCE), RFC 9700 (OAuth 2.0 Security Best Current Practice, 2025), draft-ietf-oauth-v2-1, RFC 9207 (`iss` parameter), RFC 9449 (DPoP), RFC 8705 (mTLS-bound tokens), RFC 8707 (resource indicators), RFC 9068 (JWT access token profile).
- RFC 7515/7516/7517/7518/7519 (JWS, JWE, JWK, JWA, JWT); RFC 8725 (JWT Best Current Practices).
- OpenID Connect Core 1.0; OAuth 2.0 for Browser-Based Apps (IETF draft, BFF pattern).
- W3C Web Authentication Level 2/3; FIDO Alliance passkey documentation; NIST SP 800-63B (digital identity guidelines).
- Fett, Küsters, Schmitz, "A Comprehensive Formal Security Analysis of OAuth 2.0", ACM CCS 2016 (mix-up attacks).
- Somorovsky et al., "On Breaking SAML: Be Whoever You Want to Be", USENIX Security 2012 (signature wrapping).
- Pang et al., "Zanzibar: Google's Consistent, Global Authorization System", USENIX ATC 2019.
- Tim McLean, "Critical vulnerabilities in JSON Web Token libraries" (2015).
- OWASP API Security Top 10 (2023); OWASP ASVS v4/v5 chapters V2–V4; OWASP Cheat Sheets: Session Management, Authentication, Authorization, JWT, OAuth2.
- AWS Cedar, Open Policy Agent, SpiceDB and OpenFGA documentation.

## Ethics & legal note
Authentication and authorization testing touches real accounts and real personal data. Only test the labs, your own systems, or in-scope targets. Use test accounts you control, and **never access, download or modify other real users' data** beyond the minimum needed to prove a bug (e.g. view one record and stop). Don't run credential-stuffing or MFA-fatigue tests against real users. Phishing simulations require explicit organizational authorization. Unauthorized access to accounts is a crime under the CFAA, the Computer Misuse Act and similar laws, even when the "access control" was just a missing check.
