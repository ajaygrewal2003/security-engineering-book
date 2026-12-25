# Module 15 — Identity at Scale

> In a modern company the network perimeter is gone. Employees work from home on SaaS apps, services talk to services across clouds, and CI pipelines deploy to production from GitHub's runners. What's left is **identity**: every request is allowed or denied based on *who* (or *what*) is asking, *how strongly* that was proven, and *from which device*. The headline breaches of the last few years are identity breaches: MFA fatigue at Uber (2022), help-desk social engineering at MGM (2023), a stolen signing key forging tokens at Microsoft (Storm-0558, 2023), infostealer-harvested passwords without MFA at Snowflake customers (2024), and a stolen SSO session cookie at CircleCI (2023). This module teaches the systems that replace "inside the firewall = trusted": SSO and federation, workload identity (SPIFFE, OIDC federation), short-lived credentials and dynamic secrets, just-in-time privilege, device trust and mTLS. You'll also exploit the misconfigurations that undo them.

## Learning objectives

- **Explain** zero trust as NIST SP 800-207 and Google's BeyondCorp define it (policy decision and enforcement points, per-request authorization, device + user + context), and say what it is *not*.
- **Compare** SAML 2.0 and OpenID Connect at the message level, and **explain** the classic attacks on each (XML signature wrapping, Golden SAML, `alg` confusion, audience/issuer confusion, token replay).
- **Design** joiner-mover-leaver lifecycle with SCIM provisioning and **identify** where deprovisioning fails.
- **Distinguish** workforce and workload identity, and **implement** workload identity with SPIFFE/SPIRE concepts, Kubernetes projected tokens, and cloud federation.
- **Exploit and patch** an OIDC trust misconfiguration (GitHub Actions → AWS) with wildcard `sub` and missing `aud` checks.
- **Replace** long-lived static secrets with short-lived, audience-bound tokens and dynamic secrets (Vault leases, revocation, rotation), and **measure** secret sprawl.
- **Design** break-glass, PAM and just-in-time access with strong audit.
- **Build** service-to-service mTLS with identity-based authorization, and **explain** what it does and doesn't prove.

## Prerequisites

- Module 05 (signatures, HMAC, certificates and X.509 chains), Module 09 (sessions, JWT, OAuth 2.0 flows), Module 13 (IAM, STS, trust policies), Module 14 (ServiceAccount tokens).
- Python 3.10+, `openssl` CLI, `git`. All labs are stdlib-only.

---

## 1. Mental model: from "where you are" to "who you are, proven, right now"

```
 castle-and-moat (2005)                                   zero trust (today)
 ───────────────────────                                  ───────────────────
 internet ─► VPN/firewall ─► flat "trusted" network        every request ─► Policy Enforcement Point (proxy, sidecar, API GW,
           (once inside, reach everything)                                   cloud IAM, SaaS)
                                                                            │ asks
                                                          Policy Decision Point: subject identity (user or workload)
                                                            + authentication strength (phishing-resistant MFA? cert?)
                                                            + device posture (managed, patched, disk-encrypted)
                                                            + context (resource sensitivity, time, location, risk)
                                                            + policy (least privilege, JIT grants)
                                                                            │ allow/deny, per request, continuously
                                                          resource (app, API, DB, cloud account)
```

The bridge from SWE thinking: you already do this inside one app. Middleware authenticates the session and authorization checks the user's role on every request. Zero trust applies the same pattern to **every hop in the company**: laptop → SaaS, service → service, CI → cloud. It replaces "is the packet from 10.0.0.0/8?" with "who signed this credential, for what audience, and how long ago?"

Three kinds of identity you'll handle:

| | Workforce identity | Customer identity (CIAM) | Workload identity |
|---|---|---|---|
| Who | employees, contractors | your users | services, pods, CI jobs, functions, agents |
| Proven by | IdP login + MFA + device | passwords/passkeys/social login | platform attestation (cloud instance identity, K8s SA token, CI OIDC token), certificates |
| Lifecycle | HR system → IdP → SCIM to apps | self-service | created and destroyed by deploys, every minute |
| Typical credentials | SSO session, SAML/OIDC assertions, device certs | sessions, OAuth tokens | X.509 SVIDs, JWTs, cloud STS creds |
| Classic failure | phishing, MFA fatigue, orphaned accounts | credential stuffing, ATO | long-lived keys in code, CI, env vars |

> **Interview tip:** "Zero trust" is not a product. If asked to define it, say: *no implicit trust from network location; every access decision is made per request, based on strongly authenticated identity of user and device or workload plus context, enforced as close to the resource as possible, with least privilege and continuous verification and logging.*

---

## 2. Zero trust and BeyondCorp

### How it works

Google started BeyondCorp after Operation Aurora (2009). Its design, published from 2014 onward:
- **Device inventory and identity.** Every managed device has a certificate (in a TPM). Device state (patch level, encryption, owner) is tracked.
- **User identity** from the central IdP, with strong MFA (security keys).
- **Access proxy.** All internal apps are published through an identity-aware proxy reachable from the internet. There is no "internal network" privilege.
- **Access control engine.** Per-request decisions combine user, group, device trust tier and resource sensitivity.

NIST SP 800-207 generalizes this into components: **Policy Engine** and **Policy Administrator** (together the PDP), and **Policy Enforcement Points** in the data path. Continuous diagnostics (device health, threat intel) feed the engine.

### How it breaks

- **"ZTNA" as VPN replacement only.** The proxy authenticates users, but behind it the apps and network are flat, so one compromised app server reaches everything. Zero trust has to cover service-to-service traffic too (§10).
- **Weak authentication at the PDP.** SMS/OTP/push MFA is phishable or fatigable. Uber 2022: the attacker bought a contractor's password and spammed push approvals until one was accepted, then messaged the victim pretending to be IT.
- **The help desk is a policy bypass.** MGM 2023 (Scattered Spider): a phone call to the help desk got MFA reset for a privileged user. Recovery flows are authentication flows.
- **Session theft after strong login.** Infostealer malware exfiltrates browser cookies and SSO session tokens (CircleCI 2023), bypassing MFA entirely. Mitigate with device-bound sessions (token binding to device keys, short session lifetimes, re-auth for sensitive actions) and by protecting the endpoint itself.

### Patched: what good looks like

```
 user ──passkey (FIDO2, origin-bound)──► IdP ──► session bound to managed device cert
     ──► access proxy: policy "payroll-admin requires: group payroll-admins AND device tier=high
                         AND auth <12h AND phishing-resistant MFA" ──► app (which ALSO authorizes)
 help desk MFA reset ──► requires manager approval + video verification + 24h cooldown on privileged accounts
```

> **In production:** The highest-leverage zero-trust step for most companies is **phishing-resistant MFA (FIDO2/passkeys) for everyone, starting with admins**, plus **killing standing admin access** (§8) and **removing long-lived secrets** (§6). Do those before buying a "ZTNA" product.

---

## 3. Identity providers and SSO: SAML 2.0 vs OIDC

### How it works

```
 SAML 2.0 (SP-initiated, HTTP-POST binding)                    OpenID Connect (authorization code + PKCE)
 browser ─► app (SP): no session                                browser ─► app (RP): no session
 SP ──302──► IdP /sso?SAMLRequest=deflate+b64(AuthnRequest)     RP ──302──► IdP /authorize?response_type=code&client_id&
 user authenticates at IdP (password + MFA)                          redirect_uri&scope=openid&state&nonce&code_challenge
 IdP ──HTML form auto-POST──► SP /acs                            user authenticates
   SAMLResponse = b64(<Response><Assertion ID=...>               IdP ──302──► redirect_uri?code=...&state=...
     <Issuer>, <Subject><NameID>alice@acme</NameID>              RP ──back channel POST /token (code, code_verifier,
     <Conditions NotBefore NotOnOrAfter>                              client auth)──► IdP
       <AudienceRestriction>https://app/saml</...>               IdP ──► { id_token: JWT{iss, sub, aud=client_id, exp,
     <AttributeStatement> groups ...                                         iat, nonce, email, ...}, access_token, ... }
     <ds:Signature> over the Assertion (XML-DSig) )              RP verifies id_token signature (JWKS), iss, aud, exp, nonce
 SP verifies signature, Audience, Recipient, time window,
 InResponseTo, then creates a session
```

| | SAML 2.0 | OIDC |
|---|---|---|
| Format | XML + XML-DSig | JSON + JWS (JWT) |
| Typical use | enterprise SaaS SSO | modern web/mobile apps, APIs, workload federation |
| Transport | browser POST/redirect | redirects + back-channel token endpoint |
| Key validation pitfalls | signature wrapping, canonicalization, comment injection, unsigned assertions accepted | `alg: none`/HS-RS confusion, not checking `aud`/`iss`, accepting `id_token` from implicit flow without `nonce` |

### How it breaks

**XML Signature Wrapping (XSW).** The SP verifies the signature on the element with `ID="a1"`, but reads the user from the **first** `<Assertion>` in the document. The attacker takes a valid signed response for their own account and inserts a forged, unsigned assertion where the SP's XPath finds it first:
```xml
<Response>
  <Assertion ID="evil"><Subject><NameID>admin@acme.com</NameID></Subject></Assertion>   <!-- read by SP -->
  <Assertion ID="a1"> ...attacker's own, validly signed... <ds:Signature><Reference URI="#a1"/>...</Assertion>
</Response>
```
**Fix:** use a maintained SAML library. After verifying, use **only** the element the signature references (the library should return "the verified assertion", not "the document"). Reject responses with more than one assertion, and require signed assertions.

Other SAML bugs:
- **Comment injection** in NameID: `admin@acme.com<!---->.evil.com` canonicalizes differently from how some text extractors read it (Duo Labs, 2018).
- **Golden SAML.** If the IdP's **token-signing private key** is stolen (from AD FS, as in the SolarWinds/Nobelium campaign of 2020), the attacker mints assertions for any user, with any MFA claims, for every federated SP. Protect IdP signing keys in HSMs and monitor for assertions with no corresponding IdP login event.

**OIDC/JWT bugs (Module 09 covers JWT in depth):**
- Not validating `aud`. A token issued to app A is accepted by app B, so any app in the ecosystem (including a malicious third-party one users logged into) can replay its tokens to you.
- Not validating `iss` in multi-tenant IdPs (e.g. accepting any Entra ID tenant's tokens because the signing keys are shared across tenants).
- **Storm-0558 (2023):** a Microsoft consumer (MSA) signing key (stolen by a route Microsoft has not confirmed; its early crash-dump theory was later withdrawn) was used to forge tokens accepted by **enterprise** Outlook Web Access, because a validation library didn't properly enforce which key and issuer were valid for which audience. The lesson: key scope and issuer validation are security boundaries.

### Patched: OIDC id_token validation

```python
def validate_id_token(raw: str, expected_nonce: str) -> dict:
    header = jwt.get_unverified_header(raw)
    key = jwks.get_signing_key(header["kid"])                 # from IdP's /.well-known/openid-configuration → jwks_uri
    claims = jwt.decode(raw, key, algorithms=["RS256"],         # allowlist; never from the token
                        audience=CLIENT_ID,                     # aud must contain us
                        issuer="https://login.acme-idp.com/",   # exact issuer (tenant-specific!)
                        options={"require": ["exp", "iat", "iss", "aud", "sub", "nonce"]},
                        leeway=60)
    if not hmac.compare_digest(claims["nonce"], expected_nonce): raise AuthError("nonce")
    if claims.get("azp") and claims["azp"] != CLIENT_ID:        raise AuthError("azp")
    return claims
```

---

## 4. Provisioning: SCIM and the joiner-mover-leaver lifecycle

### How it works

```
 HR system (source of truth) ──► IdP (Okta, Entra ID, Google) ──SCIM 2.0 (RFC 7643/7644)──► SaaS apps
   hire / role change / termination        groups → app roles                POST   /Users        (joiner)
                                                                              PATCH  /Users/{id}   (mover: groups, attrs)
                                                                              PATCH  active=false  (leaver)
                                                                              DELETE /Users/{id}
```

SSO alone controls **login**. SCIM controls the **accounts** that exist in each app. Without SCIM, a terminated employee can't SSO in, but their app-local account, API tokens and personal access tokens keep working.

### How it breaks

- **Leavers:** apps without SCIM (or with "SSO optional" local passwords) keep active accounts. API keys and PATs that a user created don't die with their SSO session.
- **Movers:** permissions accumulate ("privilege creep") because group removals aren't propagated or apps cache roles.
- **SCIM endpoint security:** the IdP authenticates to each app's SCIM API with a **long-lived bearer token**. If it leaks, the attacker can create admin users in the app. Treat it as a privileged secret, scope it, and rotate it.
- **Mapping bugs:** matching users by email lets an attacker who can change their email (or register a lookalike domain in a multi-tenant IdP) take over an account. Match on immutable IDs (`sub`/`externalId`).

### Patched practices

- Enforce SSO-only (disable local passwords) for every app that supports it. Keep an inventory of apps that don't.
- SCIM deprovisioning tests: a synthetic "leaver" account deactivated weekly, with alerts if any app still shows it active.
- On termination, also revoke sessions and refresh tokens, PATs, SSH keys and cloud keys. Use access reviews for apps without SCIM.

---

## 5. Workload identity: SPIFFE/SPIRE, Kubernetes, and cloud federation

### How it works: the problem of "secret zero"

A service needs credentials to call a database. Where does the **first** credential come from? Putting it in an env var, config file or Kubernetes Secret just moves the problem. Workload identity answers: **the platform attests what the workload is, and issues it a short-lived credential**. There's nothing to steal at rest.

```
 SPIFFE/SPIRE
 ┌──────────── SPIRE Server (trust domain acme.internal, CA, registration entries) ────────────┐
 │  entry: spiffe://acme.internal/ns/payments/sa/billing  ← selectors k8s:ns:payments, k8s:sa:billing │
 └───────────────▲─────────────────────────────────────────────────────────────────────────────┘
                 │ 1. NODE attestation: agent proves which node it is (AWS instance identity document,
                 │    GCP IIT, K8s PSAT token, TPM) → gets node SVID
 ┌───────────────┴──────────── SPIRE Agent (per node) ──────────────────────────────────────────┐
 │ 2. WORKLOAD attestation: process calls the Workload API over a Unix socket; agent inspects     │
 │    the caller via the kernel (PID → cgroup → container → pod → ns/SA labels)                   │
 │ 3. issues X.509-SVID (cert with URI SAN spiffe://acme.internal/ns/payments/sa/billing, ~1h)    │
 │    and/or JWT-SVID (aud-bound), plus trust bundle; rotates automatically                       │
 └───────────────────────────────────────────────────────────────────────────────────────────────┘
```

SPIFFE ID format: `spiffe://<trust-domain>/<path>`. The X.509-SVID carries **exactly one** URI SAN. Trust domains can be **federated** by exchanging bundles, which gives cross-cluster and cross-company mTLS without a shared CA.

Equivalent platform-native mechanisms:

| Platform | Workload credential | How it's verified / used |
|---|---|---|
| Kubernetes | projected ServiceAccount token (JWT: `iss` = cluster's OIDC issuer, `aud`, `exp`, pod binding) | TokenReview, or as an **OIDC token** to external systems |
| AWS EKS | IRSA: SA token → `sts:AssumeRoleWithWebIdentity` against the cluster's OIDC provider; or **EKS Pod Identity** (agent-mediated) | Role trust policy conditions on `sub = system:serviceaccount:ns:sa`, `aud = sts.amazonaws.com` |
| GKE | Workload Identity Federation for GKE (KSA ↔ IAM principal) | metadata server on the node returns tokens per KSA |
| Azure | Azure Workload Identity (federated identity credential on a managed identity / app) | `issuer`, `subject`, `audiences` must match exactly |
| GitHub Actions / GitLab CI / CircleCI | OIDC token per job (`sub` encodes repo/ref/environment) | cloud trust policy / WIF attribute conditions (§6.2, Lab 15b) |
| VMs | cloud instance identity (AWS IID signed doc, GCP identity token, Azure IMDS token) | SPIRE node attestors, Vault `aws`/`gcp`/`azure` auth |

### How it breaks

- **Trust conditions too broad** (Lab 15b): `sub` wildcards, missing `aud`, trusting a whole issuer. For IRSA, a trust policy with `StringLike sub: system:serviceaccount:*:*` lets **any pod in the cluster** assume the role.
- **Workload attestation by weak selectors:** registering an entry by `unix:uid:1000` on a shared host gives every process with that UID the identity.
- **Node compromise = every identity on that node.** The agent will mint SVIDs for any workload scheduled there. Keep sensitive workloads on dedicated nodes.
- **Token audience reuse:** a JWT-SVID or K8s token minted for service A and accepted by B (no `aud` check). Same bug as §3.

### Patched: IRSA trust policy

```json
{ "Effect": "Allow",
  "Principal": { "Federated": "arn:aws:iam::111122223333:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE" },
  "Action": "sts:AssumeRoleWithWebIdentity",
  "Condition": { "StringEquals": {
    "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE:sub": "system:serviceaccount:payments:billing",
    "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE:aud": "sts.amazonaws.com" } } }
```

---

## 6. Short-lived credentials

### 6.1 Why lifetime is a security property

```
 risk(credential) ≈ P(leak) × blast_radius × usable_lifetime
 static API key:           leaks often (git, logs, laptops) × every service × forever
 STS session / SVID / JWT: leaks sometimes                  × one audience  × minutes–1h
```
Short lifetimes turn "rotate after a leak" (a manual, error-prone incident task) into "it expires on its own". They also force you to **automate issuance**, which in turn means you know every consumer of every credential.

### Lab 15a: static key → signed, expiring, audience-bound tokens

Vulnerable: one shared key everywhere, committed to git and "removed" in the next commit, and logged at DEBUG:
```python
API_KEY = os.environ["API_KEY"]
if not hmac.compare_digest(tok, API_KEY): return 401     # same key for billing-api AND reports-api, never expires
```
```
DEBUG GET http://reports/data headers={'Authorization': 'Bearer sk_live_...'}
```

Exploit:
```bash
git log -p --all | grep -E 'sk_live_[A-Za-z0-9]{20,}'              # history still has it
curl -H "Authorization: Bearer sk_live_..." http://billing/data     # 200, works at every service
# hours later: replay the logged credential → still 200
```

Patched: a token service issues HMAC-signed JWTs. Each API verifies them with a **fixed algorithm**, checks the signature in constant time, and checks `iss`, **`aud == my service name`**, and **`exp`**:
```python
def verify(token, keys, audience, now=None):
    h, p, s = token.split(".")
    header, claims = json.loads(b64u_dec(h)), json.loads(b64u_dec(p))
    if header.get("alg") != "HS256": raise InvalidToken("unexpected alg")           # never trust the token's alg
    key = keys.get(header.get("kid"))                                               # rotation via kid
    if not hmac.compare_digest(b64u_dec(s), hmac.new(key, f"{h}.{p}".encode(), sha256).digest()): raise ...
    if claims.get("iss") != ISSUER:            raise InvalidToken("bad issuer")
    if claims.get("aud") != audience:          raise InvalidToken("wrong audience")
    if now > claims["exp"] + SKEW:             raise InvalidToken("expired")
```
Result: the git-history key is rejected (revoked), the logged token is expired by the time it's replayed, and it was only ever valid at `reports-api`.

**Why it's sufficient, and what's left:** every stolen artifact is now useless outside a small window and a single audience. Remaining gaps, in priority order: (1) the token service's **client secret** is still static, so replace it with workload identity (§5); (2) **HMAC** lets every verifier mint tokens, so move to Ed25519/ES256 + JWKS; (3) **bearer replay within the TTL** needs sender-constrained tokens: mTLS-bound (RFC 8705) or DPoP (RFC 9449).

### 6.2 OIDC federation for CI (Lab 15b)

CI is the most privileged workload in most companies (it deploys to production), and historically it held **static cloud keys** in CI secrets, which leaked via malicious PRs, compromised Actions, and logs. OIDC federation replaces them:

```yaml
# .github/workflows/deploy.yml
permissions: { id-token: write, contents: read }
jobs:
  deploy:
    environment: production              # gated by required reviewers in GitHub
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@<full-commit-sha>
        with: { role-to-assume: arn:aws:iam::111122223333:role/prod-deploy, aws-region: us-east-1 }
      - run: ./deploy.sh
```

Vulnerable trust policy:
```json
"Condition": { "StringLike": { "token.actions.githubusercontent.com:sub": "repo:acme/*" } }
```
Exploit: every one of these is a **genuine** GitHub token that matches:
```
repo:acme/intern-sandbox:ref:refs/heads/main      ← any org member can create a repo
repo:acme/api:pull_request                        ← workflows triggered by pull requests
repo:acme/api:ref:refs/heads/feature/yolo         ← any branch, no review
(aud = https://github.com/acme)                   ← token minted for another relying party
```
Patched:
```json
"Condition": { "StringEquals": {
  "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
  "token.actions.githubusercontent.com:sub": "repo:acme/api:environment:production" } }
```
Pinning to an **environment** (with required reviewers and a deployment-branch rule in GitHub) is stronger than pinning a branch: a merged PR still needs a human approval to deploy. Pinning `job_workflow_ref` (via a customized `sub` claim template) restricts it to one reusable deploy workflow. Lab 15b's `patched/trust_policy.json` pins the branch (`repo:acme/api:ref:refs/heads/main`) instead. Pick one: a job that declares `environment:` gets the environment form of `sub`, so it no longer matches a branch pin.

> **Pitfall:** A compromised third-party Action **inside** the legit workflow runs with the legit OIDC token. Pin Actions to full commit SHAs, limit `id-token: write` to the one job that needs it, and keep the role's permissions tight. The March 2025 `tj-actions/changed-files` compromise dumped CI secrets from thousands of repos' logs.

### 6.3 Sender-constrained tokens: closing the replay-within-TTL gap

A bearer token is like cash: whoever holds it can spend it. **Sender-constrained** tokens are like a cheque made out to one person: useless without the holder's private key.

```
 DPoP (RFC 9449)                                                      mTLS-bound (RFC 8705)
 client keypair K (non-exportable if possible)                        client cert C used in mTLS to the token endpoint
 POST /token  DPoP: JWS_K{htm:POST, htu:https://as/token, iat, jti}   token: { ..., cnf: { "x5t#S256": SHA256(C) } }
 token: { ..., cnf: { jkt: JWK SHA-256 thumbprint of K } }            API: mTLS handshake → hash peer cert → == cnf.x5t#S256 ?
 API call: Authorization: DPoP <token>
           DPoP: JWS_K{htm:GET, htu:https://api/data, iat, jti, ath: SHA256(token)}
 API: verify proof sig with the JWK in its header; thumbprint == cnf.jkt; htm/htu match; iat fresh; jti unseen
```

Vulnerable (bearer only):
```python
claims = verify(token, KEYS, audience="billing-api")      # anyone holding the string is "the client"
```
Patched (DPoP check, sketch):
```python
claims = verify(token, KEYS, audience="billing-api")
proof = request.headers["DPoP"]
jwk = jws_header(proof)["jwk"]
p = jws_verify(proof, jwk, algorithms=["ES256", "EdDSA"])
if thumbprint(jwk) != claims["cnf"]["jkt"]:                raise Unauthorized("token not bound to this key")
if p["htm"] != request.method or p["htu"] != canonical_url(request): raise Unauthorized("proof for another request")
if abs(time.time() - p["iat"]) > 60 or replay_cache.seen(p["jti"]): raise Unauthorized("stale or replayed proof")
if p["ath"] != b64u(sha256(token.encode()).digest()):      raise Unauthorized("proof for another token")
```
**Why it works:** a token copied from a log is useless without the private key, and a proof copied from the wire is bound to one method, URL, token and moment. **Limits:** malware on the client host can use the key (unless it's in a TPM or Secure Enclave and gated per use), and the `jti` cache needs shared state across API replicas.

---

## 7. Secrets management

### 7.1 Secret sprawl

Secrets end up everywhere: source code and git history, `.env` files on laptops, CI variables, Docker layers (Module 14), Kubernetes Secrets, Terraform state (Module 13), wikis, tickets, Slack, logs, crash reports and browser-extension storage. GitGuardian's annual reports count **millions** of new secrets leaked on public GitHub every year, and a large share are still valid days later.

Measure before you fix:
```bash
gitleaks detect --source . --log-opts="--all" -v          # full history of one repo
trufflehog github --org=acme --only-verified              # verifies live credentials against the provider APIs
trufflehog filesystem ~/ --only-verified                  # your own laptop: be surprised
```
Then track **secret inventory** (every secret, owner, consumer, rotation date, lifetime) as a metric. The goal is fewer static secrets each quarter.

### 7.2 Vault dynamic secrets, leases and rotation

**How it works.** Instead of storing a DB password, Vault holds a privileged "root" connection to the database and **creates a new user on demand** for each consumer, with a lease:

```
 app ──auth (k8s SA token / AWS IAM / OIDC: workload identity, no secret zero)──► Vault
 app ──GET database/creds/orders-ro──► Vault ──CREATE ROLE "v-k8s-orders-ro-x7Gq" WITH LOGIN PASSWORD '...'
                                               VALID UNTIL now()+1h; GRANT SELECT ON orders TO ...──► Postgres
     ◄── {username, password, lease_id, lease_duration: 3600, renewable: true}
 app renews the lease while running (up to max_ttl); on shutdown or compromise:
 vault lease revoke database/creds/orders-ro/<id>   → Vault DROPs the user
 vault lease revoke -prefix database/creds/orders-ro → kill every credential of that role at once
```

```bash
vault secrets enable database
vault write database/config/orders plugin_name=postgresql-database-plugin \
  connection_url="postgresql://{{username}}:{{password}}@db:5432/orders" \
  allowed_roles="orders-ro" username="vault-admin" password="..."   # then: vault write -f database/rotate-root/orders
vault write database/roles/orders-ro db_name=orders default_ttl=1h max_ttl=24h \
  creation_statements="CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}'; \
                       GRANT SELECT ON ALL TABLES IN SCHEMA public TO \"{{name}}\";"
vault write auth/kubernetes/role/orders bound_service_account_names=orders \
  bound_service_account_namespaces=payments policies=orders-ro ttl=15m
```

**Why it's better than a static password:** every consumer has a **unique** credential (attribution: the DB audit log shows `v-k8s-orders-ro-x7Gq`, which maps to a lease, which maps to a pod). It expires. It can be revoked individually or en masse. And nobody, including the developers, ever sees a long-lived production password.

**How it breaks:**
- **Secret zero, again:** authenticating to Vault with a static AppRole `secret_id` in an env var. Use platform auth (Kubernetes, cloud IAM, OIDC), or response-wrapped, single-use `secret_id`s delivered by a trusted orchestrator.
- **Over-broad Vault policies:** `path "secret/*" { capabilities = ["read"] }` for every app turns Vault into one big shared secret.
- **Root token in use:** generate root tokens only for break-glass, then revoke them. Audit devices must be enabled. Vault blocks requests if no audit device can write, by design.
- **TTL theater:** `default_ttl=768h` is a static secret with extra steps.

### 7.3 Rotation that actually works

| Secret type | Rotation strategy |
|---|---|
| Cloud credentials | Don't rotate, **eliminate**: roles + STS + federation |
| DB passwords | Vault dynamic creds, or managed rotation (AWS Secrets Manager rotation Lambda, two-user alternating scheme) |
| Signing keys (JWT, webhooks) | Key IDs (`kid`), overlapping validity: publish new key → start signing with it → retire old after max token TTL |
| Third-party API keys | Two keys active at once (primary/secondary), automated swap, verify, revoke old |
| TLS certs | ACME/cert-manager or a mesh CA with short lifetimes (days or hours), never manual |

---

## 8. Privileged access: PAM, JIT and break-glass

### How it works

**Standing privilege** (always-on admin) is the main thing attackers hunt for after initial access. **Just-in-time (JIT)** access grants elevation only when requested, approved and justified, for a bounded time, and logs everything:

```
 engineer ──request "prod-db-admin for 1h, ticket INC-4411"──► access broker (Teleport / AWS IAM Identity Center + TEAM /
                                                               Entra PIM / Okta / StrongDM / homegrown)
   policy: on-call? peer approval required? ticket valid? device trusted? MFA step-up (FIDO2)?
 broker ──► grants group membership / permission set / short-lived cert (SSH cert valid 1h, K8s cert, DB creds)
 session recorded (SSH/kubectl/SQL) ──► SIEM; auto-expiry; access review of who elevated, when, why
```

**Break-glass** is the emergency path for when SSO or the broker is down. It needs **sealed** credentials (e.g. an IAM user or a cloud root account with a hardware MFA key in a safe, or a split password with two-person control), an alert **on every use**, and a mandatory post-use rotation and review.

### How it breaks

- **Uber 2022:** after the MFA-fatigue entry, the attacker found a PowerShell script on a network share with **hard-coded admin credentials for the PAM system (Thycotic)**, which held the keys to everything else. The PAM system became the jackpot.
- Break-glass accounts that are used routinely ("SSO is annoying"), never rotated, or not alerted on.
- JIT with self-approval, or approval by anyone in a large group, is rubber-stamping.
- Shared admin accounts make attribution impossible.

### Patched practices

- No standing human admin in production. Elevation via JIT with peer approval for sensitive scopes and short durations, sessions recorded.
- Break-glass: hardware MFA, credentials in a sealed store, **alert to the security channel on login**, quarterly tested, rotated after use.
- The PAM/JIT system is itself tier 0: phishing-resistant MFA, dedicated admin devices, its own monitoring.

Example: a break-glass CloudTrail alert (EventBridge rule pattern):
```json
{ "source": ["aws.signin"], "detail-type": ["AWS Console Sign In via CloudTrail"],
  "detail": { "userIdentity": { "arn": [ { "suffix": ":user/breakglass-1" }, { "suffix": ":root" } ] } } }
```

---

## 9. Device trust and phishing-resistant authentication

### How it works

- **Phishing-resistant MFA (FIDO2/WebAuthn, passkeys):** the authenticator signs a challenge together with the **origin** (`https://login.acme.com`). A phishing site at `login-acme.com` gets a signature for the wrong origin, which the IdP rejects. No code to type, nothing to relay. This is the property OTP, SMS and push lack.
- **Device trust:** managed devices hold a certificate or key in hardware (TPM, Secure Enclave). The IdP or access proxy requires it (mTLS, or platform SSO extensions), and checks posture (OS version, disk encryption, EDR running) through MDM/EDR signals.
- **Session binding:** tie the session cookie to the device key (e.g. Device Bound Session Credentials in Chrome), so a stolen cookie fails on another machine.

### How it breaks

- MFA fatigue / push bombing (Uber), SIM swap for SMS, real-time phishing proxies (Evilginx) relaying OTP and stealing the session cookie.
- Infostealers on unmanaged or BYOD devices stealing session tokens (CircleCI 2023, and the Snowflake customer intrusions of 2024, which used credentials from infostealer logs against accounts **without MFA**).
- "Device trust" based on spoofable signals (user agent, IP) instead of hardware-backed keys.

### Patched

- Enforce FIDO2/passkeys. Use number matching + context if push must stay during migration. Disable SMS for admins.
- Require a managed device for sensitive apps. Short sessions with re-auth for sensitive actions. Session binding where supported.
- Monitor impossible travel and token reuse from new devices or ASNs.

---

## 10. mTLS for service-to-service authentication

### How it works

In one-way TLS only the server proves its identity. In **mutual TLS** the server also sends a `CertificateRequest`, and the client must send its certificate **and** a `CertificateVerify` signature over the handshake transcript, which proves it holds the private key:

```
 client (billing)                                               server (ledger)
 ── ClientHello ──────────────────────────────────────────────►
 ◄─ ServerHello, {EncryptedExtensions, CertificateRequest,
                  Certificate(ledger SVID), CertificateVerify, Finished}
    client: verify ledger chain → trust bundle; check SAN = spiffe://acme.internal/ns/payments/sa/ledger
 ── {Certificate(billing SVID), CertificateVerify, Finished} ─►
                                                server: verify chain → ONLY the mesh CA;
                                                        extract URI SAN → spiffe://.../sa/billing;
                                                        AUTHORIZE: is billing allowed to GET /ledger?
 ── HTTP GET /ledger (no identity headers needed) ────────────►
```

### Vulnerable (Lab 15c)

```python
ctx.verify_mode = ssl.CERT_NONE                   # client certs never requested
who = self.headers.get("X-Client-Id", "")         # identity asserted by the caller
if who in {"billing"}: return ledger
```
Exploit: `curl --cacert ca.crt -H 'X-Client-Id: billing' https://127.0.0.1:20155/ledger` returns the ledger. So does a cert from the attacker's own CA (even one with the same CA *name*), or a stolen cert for a different workload.

### Patched

```python
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.load_verify_locations(cafile="ca.crt")        # ONLY the mesh CA, never the system store
ctx.verify_mode = ssl.CERT_REQUIRED
peer = spiffe_id(self.connection.getpeercert())   # URI SAN from the VERIFIED chain
if peer not in {"spiffe://acme.internal/ns/payments/sa/billing"}: return 403
```

### Why the patch works

No certificate means the handshake fails. A certificate from another CA fails chain validation (trust is the **key**, not the name). A valid certificate for the wrong workload fails **authorization**. Headers are never trusted for identity.

What mTLS **doesn't** prove: that the workload isn't compromised (a hacked billing pod is still billing), or anything about the *end user* behind the request (propagate a user token too, e.g. a JWT for the user and mTLS for the service). It's also only as good as issuance: if anyone can get a cert from the mesh CA for any SPIFFE ID, mTLS is theater. Protect the CA and the attestation.

### In production

Service meshes (Istio, Linkerd, Consul, Cilium) automate this: sidecar or ambient proxies get SVIDs from the mesh CA, rotate them (Istio's default is 24h), enforce `PeerAuthentication: STRICT`, and apply `AuthorizationPolicy` on `source.principal`. Watch out for **permissive mode** left on after migration, and for traffic that bypasses the mesh (hostNetwork pods, direct pod-IP access from outside the mesh).

---

## 11. Delegation across service chains: token exchange

### How it works

A user calls `frontend`, which calls `orders`, which calls `payments`. What identity should `payments` see? Three options:

```
 (a) service identity only        payments sees: spiffe://.../orders              → can't do per-user authz
 (b) forward the user's token     payments sees: user JWT with aud=frontend       → aud mismatch, or you disable aud checks (bad);
                                                                                     any hop can replay it anywhere
 (c) token exchange (RFC 8693)    orders ──POST /token grant_type=urn:ietf:params:oauth:grant-type:token-exchange
                                         subject_token=<user JWT aud=orders>
                                         actor_token=<orders' SVID/JWT>
                                         audience=payments  scope=payments:charge
                                  ◄── JWT { sub: alice, aud: payments, scope: payments:charge, exp: +5m,
                                            act: { sub: spiffe://acme.internal/ns/shop/sa/orders } }
                                  payments sees: WHO (alice) + WHO IS ACTING (orders) + exactly-scoped audience
```

Option (c) keeps `aud` checks strict at every hop, narrows scope as you go deeper, records the delegation chain in `act`, and keeps lifetimes short. The same pattern is the foundation for **AI agents acting on behalf of users** (Module 22): the agent should never hold the user's full token, only a down-scoped, audience-bound, short-lived one with the agent recorded as `act`.

### How it breaks

- Forwarding the user's original token "because it works". Every downstream service can now replay it against every other service that accepts that audience.
- A token-exchange policy that lets any service exchange for any audience is a confused deputy: `orders` asks for `aud=admin-api`. The STS must authorize the **actor** for the requested audience and scope.
- Unbounded delegation depth (`act` nested 6 levels) without policy.

### Patched token-exchange policy (pseudo-config)

```yaml
exchange_policies:
  - actor: spiffe://acme.internal/ns/shop/sa/orders
    subject_token_audience: orders          # it can only exchange tokens that were issued TO it
    may_request:
      - audience: payments
        scopes: [payments:charge]           # never broader than the subject's own scopes
        max_ttl: 300
    max_delegation_depth: 2
```

---

## 12. Kubernetes workload identity end to end: projected token → Vault

This ties §5, §7 and Module 14 together, and it's the pattern you'll implement most often.

```yaml
# Pod: projected, audience-bound, short-lived SA token (not the default API token)
spec:
  serviceAccountName: orders
  automountServiceAccountToken: false
  volumes:
  - name: vault-token
    projected:
      sources:
      - serviceAccountToken: { audience: vault, expirationSeconds: 600, path: token }
  containers:
  - name: app
    volumeMounts: [ { name: vault-token, mountPath: /var/run/secrets/vault, readOnly: true } ]
```
```
 app ── POST /v1/auth/kubernetes/login {role: orders, jwt: <projected token, aud=vault>} ──► Vault
 Vault ── TokenReview (or local JWKS validation of the cluster's OIDC issuer) ──► kube-apiserver
        checks: signature, aud=vault, exp, pod still exists (bound token), sa=orders, ns=payments
 Vault ◄── authenticated: system:serviceaccount:payments:orders
 Vault ──► Vault token (ttl 15m, policies [orders-ro]) ──► app reads database/creds/orders-ro (dynamic, 1h lease)
```
Properties: no secret is stored anywhere, every credential is short-lived and attributable to a pod, deleting the pod invalidates its token, and the Vault role binds to an **exact** namespace and SA (no wildcards; the same lesson as Lab 15b).

Common failure: configuring the Vault Kubernetes auth role with `bound_service_account_names=*` and `bound_service_account_namespaces=*`, so any pod in the cluster gets `orders-ro`.

---

## 13. Identity threat detection and response (ITDR)

Identity attacks leave signals in the IdP, cloud and SaaS audit logs. High-value detections:

| Signal | Source | Why it matters |
|---|---|---|
| Many MFA push denials, then an approval | IdP system log | MFA fatigue (Uber 2022) |
| New MFA factor enrolled right after a password or help-desk reset | IdP | Account takeover persistence (Scattered Spider playbook) |
| Session/token used from a new device, ASN or country minutes after issuance elsewhere | IdP, SaaS | Session cookie theft (infostealers, Evilginx) |
| OAuth app granted broad scopes (`Mail.Read`, `offline_access`) by a user | Entra/Google Workspace | Illicit consent grant, which persists across password resets |
| New federation trust / IdP signing certificate added | Entra ID / Okta admin log | Golden SAML-style persistence (adding a malicious IdP) |
| `AssumeRoleWithWebIdentity` with an unexpected `sub` | CloudTrail | OIDC trust abuse (Lab 15b) |
| Break-glass or root sign-in | CloudTrail / IdP | Must always page someone |
| Vault: `sys/` policy changes, root token generation, audit device disabled | Vault audit log | Secrets-platform tampering |
| Service token used outside its workload's network or node | API logs + mesh telemetry | Stolen workload credential |

Example (Okta system log, pseudo-SQL):
```sql
SELECT actor.alternateId, count_if(outcome.result = 'FAILURE') AS denies,
       max_by(client.ipAddress, published) AS last_ip
FROM okta_system_log
WHERE eventType = 'user.authentication.auth_via_mfa'
  AND published > now() - interval '15' minute
GROUP BY 1
HAVING count_if(outcome.result = 'FAILURE') >= 5
   AND count_if(outcome.result = 'SUCCESS') >= 1;
```

Response playbook for a compromised identity: revoke sessions and refresh tokens at the IdP, reset factors (with out-of-band verification), revoke OAuth grants and PATs and API keys, rotate any secrets the identity could read, and review what it accessed using the logs above. Module 17 covers the full IR process.

---

## 14. Case studies: root cause → control

| Incident | What happened (identity angle) | Control that would have broken the chain |
|---|---|---|
| **Uber (2022)** | Purchased contractor password → MFA push bombing + social engineering → VPN → hard-coded PAM admin creds in a script on a share | FIDO2 MFA; secret scanning of file shares; PAM credentials never in scripts; JIT for PAM admin |
| **MGM Resorts (2023)** | Help desk reset MFA for a privileged user after a phone call → Okta and Entra admin → ransomware | Strong identity verification for help-desk resets of privileged accounts; separate admin accounts with phishing-resistant MFA; alert on factor resets |
| **Storm-0558 / Microsoft (2023)** | Consumer signing key forged enterprise tokens due to key-scope validation gaps | HSM-held, scoped keys; strict issuer/key/audience validation; customer-accessible logs |
| **CircleCI (2023)** | Malware on an engineer's laptop stole a 2FA-backed SSO session cookie → production access → customer secrets | Device-bound sessions; short sessions + re-auth for production; JIT production access; customer-side short-lived/OIDC creds instead of stored secrets |
| **Snowflake customers (2024)** | Credentials from infostealer logs (some years old) used against accounts **without MFA**; no network allowlists | MFA required on all accounts; credential rotation; network policies; detection of logins from new IPs |
| **Okta support system (2023)** | HAR files uploaded to support contained live session tokens, which were stolen and replayed | Sanitize HAR files; bind sessions to device/IP; short admin session lifetimes |
| **Codecov (2021)** | Modified Bash uploader exfiltrated CI environment variables (static secrets) from thousands of pipelines | OIDC federation instead of static CI secrets; artifact integrity checks (Module 12) |

> **Interview tip:** When asked about a breach, describe it as a **chain** and name the cheapest control that breaks each link. Interviewers want to see that you think in layers, not that you've memorized headlines.

---

## 15. Reference architecture: identity for a 500-person SaaS company

```
                        ┌──────────── HR system (Workday/BambooHR) ── source of truth ───────────┐
                        ▼                                                                          │
   ┌──────────── Workforce IdP (Okta / Entra ID / Google) ────────────┐                          │
   │ passkeys/FIDO2 for all; device trust via MDM certs; conditional   │── SCIM ──► SaaS apps (SSO-only)
   │ access policies; ITDR detections; admin accounts separate         │── OIDC ──► access proxy ──► internal apps
   └───────┬──────────────────────────────┬────────────────────────────┘── SAML/OIDC ──► cloud SSO (IAM Identity Center)
           │ groups                       │                                                │ permission sets, JIT (TEAM/PIM)
           ▼                              ▼                                                ▼
   JIT/PAM broker (Teleport)      GitHub (SSO + SCIM)                            AWS Organizations (SCPs/RCPs)
   short-lived SSH/K8s/DB certs   Actions OIDC ──exact sub/aud──► deploy roles   per-account roles, no IAM users
   session recording                                                             break-glass: 2 sealed users, alert
           │
   ┌───────▼──────────────────────────── Workloads ──────────────────────────────────────────────┐
   │ EKS: Pod Identity / IRSA (exact ns:sa) · SPIRE or mesh CA → mTLS SVIDs (STRICT, authz by ID)  │
   │ Vault: k8s auth (exact bindings) → dynamic DB creds (1h), transit for app-level crypto         │
   │ token exchange (RFC 8693) for user-context calls; DPoP/mTLS-bound tokens for high-risk APIs    │
   └───────────────────────────────────────────────────────────────────────────────────────────────┘
   Logs: IdP, CloudTrail, K8s audit, Vault audit, mesh telemetry ──► SIEM (Module 16) with ITDR rules (§13)
   KPIs: % phishing-resistant MFA · # static secrets & median age · # standing admins · mean JIT duration
```

---

## Defense-in-depth summary

| Control | Layer | Stops | Does NOT stop |
|---|---|---|---|
| Phishing-resistant MFA (FIDO2/passkeys) | Workforce authn | Credential phishing, OTP relay, MFA fatigue, SIM swap | Session-token theft after login; help-desk resets |
| Device trust (hardware-backed device identity, posture) | Workforce authn | Logins from unmanaged/attacker devices; some session replay with binding | Malware on a trusted device acting as the user |
| Access proxy / per-request policy (BeyondCorp) | Network/app | Network-location trust; lateral access to internal apps | App-level authz bugs; compromised app servers talking to each other |
| SCIM + SSO-only + session revocation on leave | Lifecycle | Orphaned accounts, ex-employee access | Tokens/keys outside the IdP's reach unless explicitly revoked |
| Workload identity (SPIFFE, IRSA/Pod Identity, WIF) | Workload authn | Static secrets in code/env/CI; secret-zero bootstrapping | Over-broad trust conditions; node compromise |
| Exact-match OIDC trust (`sub`, `aud`) | Federation | Other repos/branches/PRs/relying parties assuming roles | Compromise of the trusted repo/branch/workflow or its Actions |
| Short-lived, audience-bound tokens | Credential | Replay after expiry; cross-service replay; leaked-key blast radius | Replay within TTL (needs DPoP/mTLS binding); compromised issuer |
| Vault dynamic secrets + leases | Secrets | Shared static DB passwords; slow revocation; no attribution | A compromised workload using its own live credential |
| Secret scanning (pre-commit, CI, push protection, history) | Detection/prevention | Secrets reaching git; finds historic leaks | Secrets in places scanners don't see; it doesn't revoke for you |
| JIT/PAM with approvals and session recording | Privileged access | Standing admin abuse; unattributed admin actions | A compromised approver; abuse within an approved window |
| Break-glass with sealed creds + alert on use | Resilience | Lockout during IdP outage without a permanent backdoor | Insider with access to the seal |
| mTLS + identity-based authz | Service-to-service | Spoofed callers, header-asserted identity, rogue CAs, network-position trust | Compromised authorized workloads; end-user authz |

## Common mistakes engineers make

1. **Treating SSO as done** while apps keep local passwords, PATs and API keys that outlive the employee.
2. **Push/SMS MFA for admins**, and help-desk resets with no extra verification.
3. **Wildcard trust conditions** in OIDC federation (`repo:org/*`, `system:serviceaccount:*:*`), or **no `sub`** at all; not checking `aud`.
4. **"We rotated the key by deleting it from the repo"**. Git history, forks and scrapers keep it. Revoke first.
5. **Long-lived "short-lived" tokens**: 30-day JWTs, 768h Vault TTLs.
6. **Not validating `aud`/`iss`** on JWTs, and reading `alg` from the token header.
7. **HMAC-signed tokens shared across many services**: any service can mint tokens for all.
8. **Secret zero in an env var** to fetch the other secrets from Vault.
9. **mTLS that trusts the system CA store** or any cert from the mesh CA, with no per-identity authorization; permissive mode forever.
10. **Identity from headers** (`X-User`, `X-Client-Id`) set by callers, not by a trusted proxy that strips client-supplied copies.
11. **Break-glass accounts used day-to-day**, without alerts or rotation.
12. **CI with `id-token: write` on every job** and unpinned third-party Actions.

## Labs

| Lab | What you do | Difficulty | Time |
|---|---|---|---|
| [15a — Static key → short-lived tokens](labs/short-lived-tokens/LAB.md) | Find a key in git history, replay a logged credential after expiry and at the wrong service; patch with an HMAC-signed, expiring, audience-bound token service | ★★☆☆☆ | 2 h |
| [15b — OIDC trust misconfiguration](labs/oidc-trust-misconfig/LAB.md) | Assume a prod role from another repo, a PR workflow, a feature branch and a foreign audience via `repo:acme/*`; patch with exact `sub` + `aud` | ★★☆☆☆ | 1.5 h |
| [15c — mTLS service-to-service](labs/mtls-service-auth/LAB.md) | Impersonate a service against a TLS-only server (header, rogue CA, wrong identity); patch with `CERT_REQUIRED` + SPIFFE ID authorization | ★★★☆☆ | 2 h |

Run all three: `bash scripts/test-labs.sh 15`

## Interview questions

<details><summary>1. Define zero trust. What does a zero-trust access decision consider?</summary>

No implicit trust from network location. Each request is authenticated and authorized at a policy enforcement point, using a policy decision based on the subject's identity (user or workload) and authentication strength, device identity and posture, the resource's sensitivity, and context (time, location, risk signals), with least privilege, continuous re-evaluation and full logging. NIST SP 800-207 describes this as policy engine/administrator plus enforcement points. BeyondCorp is Google's implementation: device certificates, central IdP, internet-facing access proxy, per-request access control.
</details>

<details><summary>2. Compare SAML and OIDC. What's a classic vulnerability in each?</summary>

SAML 2.0: XML assertions signed with XML-DSig, delivered through the browser (POST binding) to the SP's ACS URL. Mostly enterprise SSO. Classic bug: XML Signature Wrapping, where the SP verifies the signed assertion but reads identity from a different, injected unsigned assertion. Also Golden SAML if the IdP's signing key is stolen. OIDC: JSON/JWT id_tokens obtained via OAuth 2.0 flows (code + PKCE), verified with JWKS. Classic bugs: not validating `aud` (token for another client accepted), trusting `alg` from the header (`none`, or HS/RS confusion), not checking `iss` in multi-tenant IdPs, and missing `nonce`/`state`.
</details>

<details><summary>3. What is SCIM and why isn't SSO enough for offboarding?</summary>

SCIM 2.0 (RFC 7643/7644) is a REST standard for the IdP to create, update and deactivate user accounts in apps. SSO only controls new logins through the IdP. It doesn't remove app-local accounts, local passwords, API keys, personal access tokens, OAuth refresh tokens or existing sessions. Without SCIM deprovisioning plus explicit token revocation, leavers keep access. Also, the SCIM bearer token itself is a privileged credential (it can create admins) and must be protected.
</details>

<details><summary>4. Explain workload identity and the "secret zero" problem.</summary>

A workload needs an initial credential to fetch other secrets. Storing it anywhere (env, file, K8s Secret) just moves the problem. Workload identity solves it by having the **platform attest** the workload and issue a short-lived credential: cloud instance identity documents, Kubernetes projected SA tokens, CI OIDC tokens, or SPIRE's node + workload attestation issuing SVIDs. Downstream systems (cloud STS, Vault, other services) verify the platform's signature and the identity claims, so no long-lived secret exists to steal.
</details>

<details><summary>5. What are SPIFFE and SPIRE?</summary>

SPIFFE is a standard for workload identity: a SPIFFE ID URI (`spiffe://trust-domain/path`), SVIDs (an X.509 cert with exactly one URI SAN, or a JWT), the Workload API (a local Unix-socket API to fetch SVIDs and trust bundles), and federation of trust bundles between domains. SPIRE is the reference implementation. The server holds registration entries and a CA. Agents on each node attest the node (AWS IID, K8s PSAT, TPM), then attest workloads calling the Workload API via kernel-observed selectors (K8s namespace/SA, Unix UID, Docker labels), and issue and rotate short-lived SVIDs used for mTLS or JWT auth.
</details>

<details><summary>6. How does GitHub Actions → AWS OIDC federation work, and what misconfigurations matter?</summary>

The job requests a JWT from GitHub's OIDC provider with an audience (`sts.amazonaws.com`). The token includes `sub` (e.g. `repo:org/repo:ref:refs/heads/main` or `:environment:prod` or `:pull_request`), `repository`, `ref`, `job_workflow_ref` and so on. The job calls `AssumeRoleWithWebIdentity`. STS verifies the signature against the registered provider, checks issuer, expiry and that `aud` is a registered client ID, then evaluates the role's trust policy conditions. Misconfigurations: no `sub` condition (any GitHub repo in the world), wildcards like `repo:org/*` (any repo in the org, any branch, PR workflows), `repo:org*` (other orgs), and no `aud` pin. Fix with `StringEquals` on the exact repo + environment (with required reviewers) or branch, plus `aud`. Also pin third-party Actions by SHA and give the role least privilege.
</details>

<details><summary>7. Why are short-lived credentials better, and what problems remain?</summary>

They shrink the usable window of any leak from "forever" to minutes or hours, make revocation mostly unnecessary, force automated issuance (so you know every consumer), and usually carry scope (audience, permissions). Remaining problems: bearer replay within the lifetime (fix with sender-constraining: DPoP, mTLS-bound tokens), compromise of the issuer or its signing keys (HSMs, key rotation, monitoring for tokens without issuance logs), clock skew, availability dependence on the issuer, and long-lived credentials used to *obtain* the short-lived ones (secret zero).
</details>

<details><summary>8. Describe how Vault dynamic database secrets work and what you gain.</summary>

Vault holds a privileged connection to the database. When an authenticated workload reads `database/creds/<role>`, Vault runs the role's creation SQL to create a unique user with a random password and an expiry, and returns it with a lease (TTL, renewable up to max_ttl). On lease expiry or revocation Vault drops the user. Revocation by prefix kills all credentials of a role at once. You gain per-consumer credentials (attribution in DB audit logs), automatic expiry, fast mass revocation, no human ever seeing production passwords, and root credential rotation by Vault.
</details>

<details><summary>9. A static API key was committed to a public repo 10 minutes ago and force-pushed away. What do you do?</summary>

Assume it's compromised: bots scrape public pushes within seconds, and force-push doesn't remove it from forks, caches or event feeds. Revoke or rotate the key **now** at the provider. Check the provider's logs for any use since the push, from unknown IPs. Find and update every legitimate consumer (which is why an inventory matters). Then clean history if needed (`git filter-repo`, and ask GitHub support to purge cached views), add pre-commit and CI secret scanning plus push protection, and ideally replace the key with a short-lived or federated credential.
</details>

<details><summary>10. How do you design break-glass access?</summary>

A small number of emergency accounts that don't depend on the systems that might be down (SSO, the PAM broker). They're protected by hardware MFA and split or sealed credentials (two-person rule), excluded from conditional access only as much as strictly necessary, and **alert on every use** to security and on-call. Usage requires a ticket and is followed by credential rotation and review. Test them quarterly so they work when needed. Never use them for routine work.
</details>

<details><summary>11. What's JIT access and how do you keep it from becoming a rubber stamp?</summary>

Just-in-time access replaces standing privileges with time-bound elevation granted on request, with justification and approval, automatically expiring, and with sessions logged and recorded. Keep it meaningful by tiering by sensitivity (low risk: self-approve with justification and auto-expiry; high risk: peer approval by someone outside the requester's chain, plus MFA step-up), using short durations, alerting on unusual patterns (repeated elevations, off-hours), reviewing grants periodically, and treating the broker as tier-0 infrastructure.
</details>

<details><summary>12. Why is FIDO2/WebAuthn phishing-resistant while TOTP isn't?</summary>

With TOTP the user types a code that any site can collect and relay to the real site in real time (e.g. Evilginx). Nothing binds the code to the site. With WebAuthn, the browser passes the **origin** to the authenticator, the credential is scoped to the relying party ID, and the signed assertion includes the origin and a server challenge. A phishing domain can't trigger the right credential, and even if it relayed the challenge, the signature would show the wrong origin and fail verification. There's no shared secret to steal either, because the private key never leaves the authenticator.
</details>

<details><summary>13. What does mTLS prove and not prove? How should a service authorize mTLS clients?</summary>

It proves the client holds the private key for a certificate that chains to a CA you trust. With SPIFFE that means "this is workload X", provided issuance is sound. It doesn't prove the workload is uncompromised, doesn't identify the end user, and doesn't authorize anything by itself. Authorize by extracting the verified identity (URI SAN SPIFFE ID) and checking it against an explicit per-endpoint allowlist. Never accept "any cert from our CA", never accept identity from headers unless a trusted proxy sets them and strips client-supplied ones, trust only the mesh CA (not public CAs), and use short-lived, auto-rotated certs.
</details>

<details><summary>14. Walk through the Storm-0558 incident and its lesson for token validation.</summary>

In 2023 a China-based actor used a Microsoft consumer-account (MSA) signing key to forge authentication tokens that were accepted by enterprise Exchange Online/OWA, and read the email of government agencies. Microsoft first said the key was likely exposed through a crash dump that reached a debugging environment, but in March 2024 said it had found no such crash dump, so how the key was stolen is unconfirmed. The other half was a validation flaw: libraries didn't correctly enforce that consumer keys couldn't sign enterprise tokens. The lessons: signing keys must be scoped, and validators must enforce issuer-to-key-to-audience binding, not just "is this signature from one of the provider's keys". Keys belong in HSMs, out of crash dumps and debug environments. Customers need logs to detect forged tokens (the intrusion was first spotted by a customer using premium audit logs).
</details>

<details><summary>15. What's secret sprawl and how would you reduce it over a year?</summary>

Secret sprawl is the uncontrolled spread of credentials across code, history, CI, images, configs, wikis, chat and laptops. Plan: (1) measure: scan all repos' full history, CI variables, images and wikis, and verify which findings are live; (2) stop the bleeding: pre-commit hooks, CI scanning, push protection, and image secret scanning; (3) revoke and rotate live findings; (4) eliminate classes: federation for CI and cloud, workload identity for services, Vault dynamic secrets for databases, and short-lived certs; (5) centralize the rest in a secret manager with owners and rotation dates; (6) report the number of static secrets and their median age as a KPI.
</details>

<details><summary>16. How should an identity proxy pass user identity to backend services safely?</summary>

The proxy authenticates the user and forwards a **signed** assertion (e.g. a short-lived JWT with `aud` = that backend, like Google IAP's `x-goog-iap-jwt-assertion`). It doesn't just pass a plain `X-User` header. The backend verifies the signature, `aud`, `iss` and `exp`. Plain headers are only acceptable if the backend is reachable **only** through the proxy (enforced by mTLS or network policy) and the proxy strips any client-supplied copies of those headers. Otherwise anyone who can reach the backend directly can claim to be anyone.
</details>

## Further reading

- NIST SP 800-207, *Zero Trust Architecture* (2020); NIST SP 800-63B *Digital Identity Guidelines: Authentication*
- Ward & Beyer, *BeyondCorp: A New Approach to Enterprise Security* (;login:, 2014) and follow-up BeyondCorp papers (research.google)
- OASIS SAML 2.0 Core & Bindings; Somorovsky et al., *On Breaking SAML: Be Whoever You Want to Be* (USENIX Security 2012); CyberArk, *Golden SAML* (2017)
- OpenID Connect Core 1.0; RFC 7519 (JWT), RFC 8725 (JWT BCP), RFC 8705 (OAuth mTLS), RFC 9449 (DPoP), RFC 7643/7644 (SCIM 2.0)
- SPIFFE specs (spiffe.io) and the book *Solving the Bottom Turtle* (SPIFFE/SPIRE)
- GitHub Docs, *About security hardening with OpenID Connect*; AWS IAM docs, *Create a role for OIDC federation* / IRSA / EKS Pod Identity; Google *Workload Identity Federation*
- HashiCorp Vault docs: *Database secrets engine*, *Leases*, *Kubernetes auth*, *Response wrapping*
- Microsoft MSRC, *Results of major technical investigations for Storm-0558 key acquisition* (2023) and the CSRB report (2024); Uber's September 2022 security update; CircleCI's January 2023 incident report; Mandiant on UNC5537 / Snowflake customer intrusions (2024)
- FIDO Alliance, WebAuthn Level 2/3 (W3C); CISA, *Implementing Phishing-Resistant MFA*

## Ethics & legal note

Identity attacks are attacks on **people and their accounts**. Only test IdPs, CI pipelines, Vault clusters and services you own or are explicitly authorized to assess, under written rules of engagement. Social-engineering tests (help desk, MFA fatigue) need explicit sign-off from leadership and HR. If you find a leaked credential in a public repo, **don't use it** to "verify" it against the provider, except with the provider's sanctioned verification flows. Report it to the owner (many providers and GitHub's secret scanning partner program will revoke automatically). The labs here generate fake keys at runtime, bind only to `127.0.0.1`, and simulate cloud STS offline.
