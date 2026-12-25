# Module 15 cheat sheet: Identity at scale

> Plain-English notes for [Module 15](../modules/15-identity-at-scale/README.md). Read this when you don't have time to reread the module, or when you've forgotten everything. Every important idea, number, setting and lab answer is here, explained simply.
>
> **Spoiler note:** the lab answers (part 4) are written out in full. Attack steps are described in words only. For the hands-on commands, use each lab's `SOLUTION.md` and `exploit/` folder (linked in part 4).

**Contents**

1. [What this module is about](#1-what-this-module-is-about)
2. [Key terms](#2-key-terms)
3. [Topic by topic](#3-topic-by-topic)
   - [Mental model (README §1)](#31-mental-model-readme-1)
   - [Zero trust and BeyondCorp (§2)](#32-zero-trust-and-beyondcorp-readme-2)
   - [SSO with SAML 2.0 and OIDC (§3)](#33-sso-with-saml-20-and-oidc-readme-3)
   - [Provisioning with SCIM (§4)](#34-provisioning-with-scim-readme-4)
   - [Workload identity (§5)](#35-workload-identity-readme-5)
   - [Short-lived credentials (§6)](#36-short-lived-credentials-readme-6)
   - [Secrets management (§7)](#37-secrets-management-readme-7)
   - [Privileged access: PAM, JIT and break-glass (§8)](#38-privileged-access-pam-jit-and-break-glass-readme-8)
   - [Device trust and phishing-resistant MFA (§9)](#39-device-trust-and-phishing-resistant-mfa-readme-9)
   - [mTLS between services (§10)](#310-mtls-between-services-readme-10)
   - [Token exchange for service chains (§11)](#311-token-exchange-for-service-chains-readme-11)
   - [Kubernetes to Vault, end to end (§12)](#312-kubernetes-to-vault-end-to-end-readme-12)
   - [Identity threat detection and response (§13)](#313-identity-threat-detection-and-response-readme-13)
   - [Case studies (§14)](#314-case-studies-readme-14)
   - [Reference architecture (§15)](#315-reference-architecture-readme-15)
   - [Further reading and ethics](#316-further-reading-and-ethics)
4. [Labs, with full answers](#4-labs-with-full-answers)
5. [Commands to remember](#5-commands-to-remember)
6. [Defense in depth](#6-defense-in-depth)
7. [Common mistakes](#7-common-mistakes)
8. [Interview questions, with short answers](#8-interview-questions-with-short-answers)
9. [If you remember nothing else](#9-if-you-remember-nothing-else)

---

## 1. What this module is about

In an old-style company, being "inside the network" meant being trusted. That world is gone. People work from home on SaaS apps, services call each other across clouds, and CI pipelines deploy to production from GitHub's computers. There is no inside any more.

What's left is **identity**. Every request is allowed or denied based on three things:
- **who** (or what) is asking,
- **how strongly** that was proven,
- **from which device**.

The big breaches of recent years were identity breaches, not network breaches:

| Year | Incident | Identity failure |
|---|---|---|
| 2022 | Uber | MFA fatigue: the attacker spammed push approvals until one was accepted |
| 2023 | MGM Resorts | A phone call to the help desk got MFA reset for a privileged user |
| 2023 | Microsoft (Storm-0558) | A stolen signing key was used to forge login tokens |
| 2023 | CircleCI | Malware stole an engineer's SSO session cookie |
| 2024 | Snowflake customers | Passwords from infostealer malware worked on accounts with no MFA |

This module teaches the systems that replace "inside the firewall = trusted": SSO and federation, workload identity (SPIFFE, OIDC federation), short-lived credentials and dynamic secrets, just-in-time privilege, device trust and mTLS. It also has you exploit the misconfigurations that undo them.

> **The one big idea:** stop asking "is this request from our network?" and start asking "**who signed this credential, for which audience, and how long ago?**" Make every credential short-lived, scoped to one audience, and issued by the platform (not stored as a secret), and check identity on every request, at every hop.

**Before this module:** Module 05 (signatures, HMAC, certificates and X.509 chains), Module 09 (sessions, JWT, OAuth 2.0 flows), Module 13 (cloud IAM, STS, trust policies), Module 14 (Kubernetes ServiceAccount tokens). Tools: Python 3.10+, the `openssl` command, `git`. All labs use only the Python standard library.

**After this module you should be able to:**
- Explain zero trust as NIST SP 800-207 and Google's BeyondCorp define it, and say what it is *not*.
- Compare SAML 2.0 and OpenID Connect at the message level, and explain the classic attacks on each (XML signature wrapping, Golden SAML, `alg` confusion, audience/issuer confusion, token replay).
- Design the joiner-mover-leaver lifecycle with SCIM, and spot where offboarding fails.
- Tell workforce identity from workload identity, and implement workload identity with SPIFFE/SPIRE ideas, Kubernetes projected tokens and cloud federation.
- Exploit and fix an OIDC trust misconfiguration (GitHub Actions → AWS) with a wildcard `sub` and no `aud` check.
- Replace long-lived static secrets with short-lived, audience-bound tokens and dynamic secrets (Vault leases, revocation, rotation), and measure secret sprawl.
- Design break-glass, PAM and just-in-time access with strong audit.
- Build service-to-service mTLS with identity-based authorization, and say what it does and doesn't prove.

---

## 2. Key terms

| Term | Plain meaning |
|---|---|
| **Identity** | Who or what is making a request: a person, a service, a CI job, an AI agent |
| **Authentication (authN)** | Proving who you are |
| **Authorization (authZ)** | Deciding whether that identity may do this action on this thing |
| **Zero trust** | No trust based on network location. Every request is authenticated and authorized on its own |
| **BeyondCorp** | Google's zero-trust design: device certificates, a central login system, an internet-facing access proxy, per-request decisions |
| **PDP / PEP** | Policy Decision Point (the brain that decides allow/deny) / Policy Enforcement Point (the gate that applies the decision, e.g. a proxy) |
| **IdP** (Identity Provider) | The central login service (Okta, Entra ID, Google). It proves who you are to other apps |
| **SP / RP** | Service Provider (SAML word) / Relying Party (OIDC word): the app that trusts the IdP's answer |
| **SSO** (Single Sign-On) | Log in once at the IdP, then get into many apps without logging in again |
| **Federation** | Trusting identities that another system vouches for (SAML, OIDC, workload federation) |
| **SAML 2.0** | An older XML-based SSO standard, common in enterprise SaaS |
| **Assertion** | SAML's signed statement: "this is alice, she logged in at this time, for this app" |
| **ACS** (Assertion Consumer Service) | The app's URL that receives the SAML response |
| **XML-DSig** | The XML digital-signature standard SAML uses |
| **OIDC** (OpenID Connect) | A JSON-based identity layer on top of OAuth 2.0. Gives the app an `id_token` |
| **OAuth 2.0** | A standard for getting access tokens to call APIs on someone's behalf |
| **Authorization code + PKCE** | The safe OAuth/OIDC flow: the browser gets a one-time code, the app swaps it for tokens over a back channel. PKCE (Proof Key for Code Exchange) ties the code to the app that asked for it |
| **JWT** (JSON Web Token) | `header.claims.signature`, each part base64url-encoded. Readable by anyone; the signature stops tampering |
| **Claim** | One field inside a token. The main ones are listed below |
| **`iss`** (issuer) | Who made the token |
| **`sub`** (subject) | Who the token is about (a user ID, or for CI something like `repo:acme/api:ref:refs/heads/main`) |
| **`aud`** (audience) | Who the token is *for*. The receiver must check it names itself |
| **`exp` / `iat` / `nbf`** | Expiry time / issued-at time / not-before time (seconds since 1970) |
| **`jti`** | A unique ID for this token, for logging or blocking reuse |
| **`nonce`** | A random value the app sends at login and checks in the `id_token`, so an old token can't be replayed |
| **`azp`** | "Authorized party": the client the token was issued to |
| **`kid`** | Key ID in the token header. Tells the verifier which key to use, which makes key rotation possible |
| **JWKS** | JSON Web Key Set: the public keys an issuer publishes so others can verify its tokens |
| **`alg` confusion** | A bug where the verifier lets the token choose its own algorithm (`none`, or HS256 instead of RS256) |
| **HSM** | Hardware Security Module: a tamper-resistant box that holds keys so they can't be copied |
| **SCIM 2.0** | A REST standard (RFC 7643/7644) the IdP uses to create, update and disable accounts inside apps |
| **Joiner-mover-leaver (JML)** | The account lifecycle: someone is hired, changes role, leaves |
| **PAT** | Personal Access Token: a long-lived token a user creates for scripts (e.g. on GitHub) |
| **Workload identity** | A cryptographic identity for software, issued by the platform instead of a stored secret |
| **Secret zero** | The first credential a workload needs to fetch all its other secrets. Storing it anywhere just moves the problem |
| **Attestation** | The platform proving facts about a machine or process ("this is pod X in namespace Y") |
| **SPIFFE** | A standard for workload identity. IDs look like `spiffe://trust-domain/path` |
| **Trust domain** | The top-level name in a SPIFFE ID (e.g. `acme.internal`), backed by one set of CA keys |
| **SVID** | SPIFFE Verifiable Identity Document: an X.509 certificate or a JWT that carries a SPIFFE ID |
| **SPIRE** | The reference SPIFFE implementation: a server (CA + registration entries) and an agent on each node |
| **Workload API** | SPIRE's local Unix-socket API that hands SVIDs to processes |
| **Trust bundle** | The set of CA certificates for a trust domain. Swapping bundles = federation between domains |
| **Projected ServiceAccount token** | A short-lived, audience-bound JWT Kubernetes mounts into a pod |
| **TokenReview** | The Kubernetes API call that checks whether a ServiceAccount token is valid |
| **IRSA / EKS Pod Identity** | Two AWS ways for a Kubernetes pod to get AWS credentials without stored keys |
| **WIF** (Workload Identity Federation) | Google Cloud's version of trusting outside tokens (and GKE's pod-to-IAM link) |
| **STS** | AWS Security Token Service: hands out temporary credentials |
| **`AssumeRoleWithWebIdentity`** | The STS call that swaps an outside OIDC token for temporary AWS credentials |
| **Trust policy** | The part of an AWS role that says *who* may assume it, with conditions on token claims |
| **`StringEquals` / `StringLike`** | IAM condition operators: exact match / wildcard match (`*` matches anything, including `/` and `:`) |
| **Bearer token** | A token where whoever holds it can use it. Like cash |
| **Sender-constrained token** | A token that only works together with a private key the thief doesn't have. Like a cheque made out to one person |
| **DPoP** | Demonstrating Proof of Possession (RFC 9449): the client signs a small proof per request with its own key |
| **mTLS-bound token** | A token tied to a client certificate (RFC 8705) |
| **`cnf`** | "Confirmation" claim: says which key or certificate a sender-constrained token is bound to |
| **TTL** | Time to live: how long a credential stays valid |
| **Clock skew** | A small allowance for clocks on different machines disagreeing (5 seconds in Lab 15a) |
| **HMAC vs asymmetric signing** | HMAC uses one shared key to sign *and* verify, so every verifier can also mint tokens. Asymmetric (Ed25519, ES256, RS256) lets verifiers hold only a public key |
| **Secret sprawl** | Credentials copied into code, git history, CI, images, wikis, chat, laptops… |
| **Vault** | HashiCorp's secrets manager |
| **Dynamic secret** | A credential created on demand for one consumer, with an expiry (e.g. a fresh database user) |
| **Lease** | Vault's record of a dynamic secret: its ID, how long it lasts, whether it can be renewed |
| **Rotation** | Replacing a credential with a new one and retiring the old one |
| **PAM** | Privileged Access Management: tools that guard admin access |
| **Standing privilege** | Admin rights that are always on |
| **JIT** (just-in-time) access | Admin rights granted only on request, approved, for a short time, and logged |
| **Break-glass** | A sealed emergency login for when SSO or the access broker is down |
| **Tier 0** | The systems that control everything else (IdP, PAM, CA). Protect them most |
| **FIDO2 / WebAuthn / passkey** | Public-key login standards. The browser binds each signature to the site's real address, so phishing sites can't use it |
| **Phishing-resistant MFA** | MFA that can't be relayed by a fake site (FIDO2/passkeys). SMS, one-time codes and push are not |
| **MFA fatigue / push bombing** | Spamming someone with approval prompts until they tap "yes" |
| **Infostealer** | Malware that steals saved passwords and browser cookies |
| **Device posture** | Facts about a device: managed or not, patched, disk encrypted, security agent running |
| **MDM / EDR** | Mobile Device Management (controls company devices) / Endpoint Detection and Response (security agent) |
| **Session binding** | Tying a session cookie to a key on the device so a stolen cookie fails elsewhere |
| **mTLS** (mutual TLS) | Both sides of a TLS connection prove who they are with certificates |
| **URI SAN** | A certificate field that holds a URI. SPIFFE puts the workload's ID there |
| **EKU** | Extended Key Usage: what a certificate may be used for (`serverAuth`, `clientAuth`) |
| **Service mesh** | Infrastructure (Istio, Linkerd, Consul, Cilium) that adds mTLS and policy between services automatically |
| **Token exchange** (RFC 8693) | Trading one token for another, narrower one (new audience, fewer scopes, shorter life) |
| **`act` claim** | Records who is acting on the user's behalf in an exchanged token |
| **Confused deputy** | A powerful program tricked into using its power for someone weaker |
| **ITDR** | Identity Threat Detection and Response: spotting and handling attacks on accounts and tokens |
| **CloudTrail** | AWS's log of API calls |
| **Canary token** | A fake credential planted as bait. Any use of it is an alert |

---

## 3. Topic by topic

### 3.1 Mental model (README §1)

**One-line idea.** Move from "trusted because of *where* you are" to "trusted because of *who* you are, proven, right now".

**Everyday analogy.** The old model is a castle with a moat: once you're over the drawbridge, you can walk into any room. Zero trust is a modern office where every door has a badge reader, and the reader also checks that your badge is current and you're wearing it.

**Old model (castle-and-moat, around 2005):**
1. Internet → VPN or firewall.
2. Once inside, a flat "trusted" network where you can reach everything.

**New model (zero trust):** every request goes to a **Policy Enforcement Point** (a proxy, a sidecar, an API gateway, cloud IAM, or the SaaS app itself). The PEP asks a **Policy Decision Point**, which looks at:
1. **Subject identity:** which user or workload.
2. **Authentication strength:** phishing-resistant MFA? a certificate?
3. **Device posture:** managed, patched, disk encrypted.
4. **Context:** how sensitive the resource is, time, location, risk signals.
5. **Policy:** least privilege, just-in-time grants.

The answer is allow or deny, **per request, continuously**, and only then does the request reach the resource (app, API, database, cloud account).

**The bridge from normal software work.** You already do this inside one app: middleware checks the session, then authorization checks the user's role, on every request. Zero trust applies the same pattern to **every hop in the company**: laptop → SaaS, service → service, CI → cloud. It replaces "is this packet from 10.0.0.0/8?" with "who signed this credential, for what audience, and how long ago?"

**The three kinds of identity:**

| | Workforce identity | Customer identity (CIAM) | Workload identity |
|---|---|---|---|
| Who | Employees, contractors | Your users | Services, pods, CI jobs, functions, agents |
| Proven by | IdP login + MFA + device | Passwords, passkeys, social login | The platform vouches for it: cloud instance identity, Kubernetes SA token, CI OIDC token, certificates |
| Lifecycle | HR system → IdP → SCIM to apps | Self-service sign-up | Created and destroyed by deploys, every minute |
| Typical credentials | SSO session, SAML/OIDC assertions, device certificates | Sessions, OAuth tokens | X.509 SVIDs, JWTs, cloud STS credentials |
| Classic failure | Phishing, MFA fatigue, orphaned accounts | Credential stuffing, account takeover (ATO) | Long-lived keys in code, CI, env vars |

> **Interview tip:** "Zero trust" is not a product. Define it as: *no implicit trust from network location; every access decision is made per request, based on strongly authenticated identity of user and device (or workload) plus context, enforced as close to the resource as possible, with least privilege, continuous verification and logging.*

---

### 3.2 Zero trust and BeyondCorp (README §2)

**One-line idea.** Put every internal app behind an identity-aware gate that checks user, device and context on every request, so the internal network gives no extra privilege.

**Analogy.** Instead of one guard at the building entrance, there's a receptionist at every department who checks your badge, your company laptop and whether you're on the access list today.

#### How it works

Google started **BeyondCorp** after **Operation Aurora (2009)**, a Chinese hacking campaign against Google and others. It published the design from **2014** onward. Four parts:
1. **Device inventory and identity.** Every managed device has a certificate kept in a TPM (a security chip). Patch level, encryption and owner are tracked.
2. **User identity** from the central IdP, with strong MFA (security keys).
3. **Access proxy.** All internal apps are published through an identity-aware proxy that is reachable from the internet. Being "on the internal network" gives no privilege.
4. **Access control engine.** Each request is decided by combining user, group, device trust tier and how sensitive the resource is.

**NIST SP 800-207** (2020) turns this into generic parts:
- **Policy Engine** + **Policy Administrator** = the **PDP** (decides).
- **Policy Enforcement Points** sit in the data path (enforce).
- **Continuous diagnostics** (device health, threat intelligence) feed the engine.

#### How it breaks

1. **"ZTNA" used only as a VPN replacement.** (ZTNA = Zero Trust Network Access, a product category.) The proxy checks users, but behind it the apps and network are flat. One hacked app server can reach everything. Zero trust must cover service-to-service traffic too (see [§3.10](#310-mtls-between-services-readme-10)).
2. **Weak authentication at the PDP.** SMS codes, one-time codes and push approvals can be phished or "fatigued". **Uber 2022:** the attacker bought a contractor's password, spammed push approvals until one was accepted, then messaged the victim pretending to be IT.
3. **The help desk is a policy bypass.** **MGM 2023 (Scattered Spider):** a phone call to the help desk got MFA reset for a privileged user. Account recovery *is* authentication.
4. **Session theft after a strong login.** Infostealer malware copies browser cookies and SSO session tokens (**CircleCI 2023**). That skips MFA entirely. Mitigate with device-bound sessions, short session lifetimes, re-login for sensitive actions, and by protecting the laptop itself.

#### What good looks like (patched)

1. The user logs in with a **passkey** (FIDO2, bound to the real site). The session is tied to the managed device's certificate.
2. The access proxy applies a policy such as: *payroll-admin requires group `payroll-admins` AND device tier = high AND login less than 12 hours ago AND phishing-resistant MFA*.
3. The app **also** does its own authorization (the proxy is not the only check).
4. A help-desk MFA reset for a privileged account needs **manager approval + video verification + a 24-hour cooldown**.

**What it doesn't cover:** bugs in the app's own authorization; malware on a trusted device acting as the user; compromised servers talking to each other behind the proxy.

**Detect it:** MFA denials followed by an approval; new MFA factor after a reset; a session used from a new device or country (see [§3.13](#313-identity-threat-detection-and-response-readme-13)).

> **In production:** the highest-value zero-trust steps for most companies are (1) **phishing-resistant MFA (FIDO2/passkeys) for everyone, admins first**, (2) **killing standing admin access** ([§3.8](#38-privileged-access-pam-jit-and-break-glass-readme-8)), and (3) **removing long-lived secrets** ([§3.6](#36-short-lived-credentials-readme-6)). Do those before buying a "ZTNA" product.

---

### 3.3 SSO with SAML 2.0 and OIDC (README §3)

**One-line idea.** The IdP logs the user in and hands the app a signed statement of who they are. The app's whole security depends on checking that statement correctly.

**Analogy.** A passport. The border officer (the app) doesn't know you, but trusts the government (the IdP) that issued the passport. The officer must check it's genuine, not expired, in your name, and actually issued for travel to *this* country.

#### How it works

**SAML 2.0 login (app starts it, HTTP-POST binding):**
1. The browser visits the app (the SP) with no session.
2. The SP redirects (HTTP 302) the browser to the IdP's `/sso` with a `SAMLRequest` (a compressed, base64-encoded `AuthnRequest`).
3. The user logs in at the IdP (password + MFA).
4. The IdP returns an HTML form that auto-posts to the SP's `/acs` URL. It carries a `SAMLResponse` containing an `<Assertion>` with:
   - `<Issuer>`: the IdP;
   - `<Subject><NameID>`: the user, e.g. `alice@acme`;
   - `<Conditions NotBefore NotOnOrAfter>`: the time window;
   - `<AudienceRestriction>`: which app it's for, e.g. `https://app/saml`;
   - `<AttributeStatement>`: groups and other attributes;
   - `<ds:Signature>`: an XML-DSig signature over the assertion.
5. The SP checks the **signature, Audience, Recipient, time window and `InResponseTo`** (that it answers the SP's own request), then creates a session.

**OIDC login (authorization code + PKCE):**
1. The browser visits the app (the RP) with no session.
2. The RP redirects to the IdP's `/authorize` with `response_type=code`, `client_id`, `redirect_uri`, `scope=openid`, `state`, `nonce`, `code_challenge`.
3. The user logs in.
4. The IdP redirects back to `redirect_uri?code=...&state=...`.
5. The RP calls the IdP's `/token` endpoint directly (back channel), sending the `code`, the `code_verifier` (PKCE) and its own client authentication.
6. The IdP returns an `id_token` (a JWT with `iss`, `sub`, `aud` = the client ID, `exp`, `iat`, `nonce`, `email`, …), an `access_token`, and so on.
7. The RP verifies the `id_token`: signature (using the IdP's JWKS), `iss`, `aud`, `exp`, `nonce`.

| | SAML 2.0 | OIDC |
|---|---|---|
| Format | XML + XML-DSig | JSON + JWS (JWT) |
| Typical use | Enterprise SaaS SSO | Modern web and mobile apps, APIs, workload federation |
| Transport | Browser POST/redirect | Redirects + a back-channel token endpoint |
| Classic validation pitfalls | Signature wrapping, canonicalization, comment injection, accepting unsigned assertions | `alg: none` or HS/RS confusion; not checking `aud`/`iss`; accepting an `id_token` from the implicit flow without `nonce` |

#### How it breaks

**XML Signature Wrapping (XSW), in words:**
1. The SP's code checks the signature on the element the signature points to (say, the assertion with `ID="a1"`).
2. But a *different* piece of code reads the user's name from **the first `<Assertion>` it finds** in the document.
3. The attacker logs in as themselves and gets a genuine, signed response.
4. They insert an extra, **unsigned** assertion claiming to be `admin@acme.com`, placed so the SP's lookup finds it first.
5. Signature check: passes (the real signed assertion is still there). Identity read: admin. The attacker is now admin.

**Fix:** use a maintained SAML library. After verifying, use **only** the element the signature actually covers (the library should hand you "the verified assertion", not "the document"). Reject responses with more than one assertion. Require signed assertions.

**Other SAML bugs:**
- **Comment injection** in NameID (Duo Labs, 2018): a value like `admin@acme.com<!---->.evil.com` is handled one way by signature canonicalization and another way by some text extractors, so the app may read just `admin@acme.com`.
- **Golden SAML:** if the IdP's **token-signing private key** is stolen (from AD FS, as in the SolarWinds/Nobelium campaign, 2020), the attacker can mint assertions for any user, with any MFA claims, for every app that trusts the IdP. Defend: keep IdP signing keys in HSMs, and alert on assertions that have no matching IdP login event.

**OIDC/JWT bugs** (Module 09 covers JWT in depth):
- **Not checking `aud`.** A token issued to app A is accepted by app B. Any app in the ecosystem (including a malicious third-party app users logged into) can replay its tokens to you.
- **Not checking `iss` in multi-tenant IdPs.** For example, accepting *any* Entra ID tenant's tokens, because the signing keys are shared across tenants.
- **Storm-0558 (2023):** a Microsoft consumer-account (MSA) signing key was used to forge tokens that **enterprise** Outlook Web Access accepted, because a validation library didn't enforce which key and issuer were valid for which audience. Lesson: **key scope and issuer checks are security boundaries.** Microsoft first blamed a crash dump, but in March 2024 said it had not found a crash dump containing the key, so how the key was stolen is still not confirmed. The validation-gap lesson stands.

#### The fix: validating an OIDC `id_token` (patched)

The README's `validate_id_token()` does these checks, in order:
1. Read the `kid` from the header (without trusting anything else in it) and fetch that key from the IdP's JWKS. Find the JWKS through `/.well-known/openid-configuration` → `jwks_uri`.
2. Verify the signature with an **allowlist of algorithms** (`["RS256"]`), never the token's own `alg`.
3. `aud` must contain **our** client ID.
4. `iss` must be the **exact** issuer (tenant-specific!), e.g. `https://login.acme-idp.com/`.
5. Require `exp`, `iat`, `iss`, `aud`, `sub`, `nonce` to be present. Allow **60 seconds** of clock skew (leeway).
6. Compare `nonce` to the one we sent, in constant time (`hmac.compare_digest`).
7. If `azp` is present, it must equal our client ID.

**What it doesn't cover:** a stolen IdP signing key (Golden SAML / Storm-0558 style: the forged token passes every check); a stolen session cookie after login.

**Detect it:** assertions or tokens with no matching IdP login event; new federation trusts or IdP signing certificates added ([§3.13](#313-identity-threat-detection-and-response-readme-13)).

---

### 3.4 Provisioning with SCIM (README §4)

**One-line idea.** SSO controls *logging in*; SCIM controls *which accounts exist*. You need both, or leavers keep access.

**Analogy.** SSO is the front-door badge. SCIM is HR telling every department to clear out a leaver's desk and cancel their keys. Cancel the badge but not the keys, and they can still open the filing cabinets.

#### How it works

1. **HR system** (the source of truth): hire, role change, termination.
2. → **IdP** (Okta, Entra ID, Google): turns groups into app roles.
3. → **SCIM 2.0** (RFC 7643/7644) calls to each SaaS app:

| Event | SCIM call |
|---|---|
| Joiner | `POST /Users` |
| Mover (groups, attributes) | `PATCH /Users/{id}` |
| Leaver | `PATCH active=false`, then `DELETE /Users/{id}` |

Without SCIM, a fired employee can't SSO in, but their **app-local account, API tokens and personal access tokens keep working**.

#### How it breaks

1. **Leavers:** apps without SCIM (or with "SSO optional" and local passwords) keep active accounts. API keys and PATs a user created don't die with their SSO session.
2. **Movers:** permissions pile up ("privilege creep") because group removals aren't sent, or apps cache roles.
3. **SCIM endpoint security:** the IdP authenticates to each app's SCIM API with a **long-lived bearer token**. If it leaks, an attacker can create admin users in that app. Treat it as a privileged secret: scope it and rotate it.
4. **Mapping bugs:** matching users by email lets an attacker who can change their email (or register a lookalike domain in a multi-tenant IdP) take over another account. Match on **immutable IDs** (`sub` / `externalId`).

#### The fix (patched practices)

- Enforce **SSO-only** (turn off local passwords) in every app that supports it. Keep a list of apps that don't.
- **Test deprovisioning:** a synthetic "leaver" account is deactivated weekly, with alerts if any app still shows it active.
- On termination, also revoke **sessions and refresh tokens, PATs, SSH keys and cloud keys**. Run access reviews for apps without SCIM.

**What it doesn't cover:** tokens and keys outside the IdP's reach, unless you revoke them explicitly.

**Detect it:** the weekly synthetic-leaver check; access reviews; activity by accounts whose owner has left.

---

### 3.5 Workload identity (README §5)

**One-line idea.** Don't give software a stored secret. Let the platform prove what the software is and hand it a short-lived credential.

**Analogy.** Instead of giving a new contractor a master key to keep in their pocket, the front desk checks their ID each morning and gives them a day pass that stops working at 6 pm.

#### How it works: the "secret zero" problem

A service needs a credential to call a database. Where does the **first** credential come from? Putting it in an env var, a config file or a Kubernetes Secret just moves the problem. Workload identity's answer: **the platform attests what the workload is, and issues it a short-lived credential.** Nothing worth stealing sits on disk.

**SPIFFE/SPIRE, step by step** (example trust domain `acme.internal`):
1. The **SPIRE Server** holds the CA and **registration entries**. Example entry: `spiffe://acme.internal/ns/payments/sa/billing` is given to anything matching the selectors `k8s:ns:payments` and `k8s:sa:billing`.
2. **Node attestation:** the **SPIRE Agent** on each node proves which machine it is (an AWS instance identity document, a GCP identity token, a Kubernetes PSAT token, or a TPM) and gets a node SVID.
3. **Workload attestation:** a process calls the **Workload API** over a Unix socket. The agent asks the kernel who the caller is: process ID → cgroup → container → pod → namespace and ServiceAccount labels.
4. The agent issues an **X.509-SVID** (a certificate with URI SAN `spiffe://acme.internal/ns/payments/sa/billing`, lifetime **about 1 hour**) and/or a **JWT-SVID** (bound to an audience), plus the trust bundle. It **rotates them automatically**.

Facts to remember:
- SPIFFE ID format: `spiffe://<trust-domain>/<path>`.
- An X.509-SVID carries **exactly one** URI SAN.
- Trust domains can be **federated** by exchanging trust bundles. That gives mTLS across clusters and companies without a shared CA.

**Platform-native equivalents:**

| Platform | Workload credential | How it's checked or used |
|---|---|---|
| Kubernetes | Projected ServiceAccount token (JWT: `iss` = the cluster's OIDC issuer, `aud`, `exp`, bound to the pod) | TokenReview, or used as an **OIDC token** with outside systems |
| AWS EKS | **IRSA:** the SA token is sent to `sts:AssumeRoleWithWebIdentity` via the cluster's OIDC provider. Or **EKS Pod Identity** (an agent does the swap) | Role trust policy conditions on `sub = system:serviceaccount:ns:sa` and `aud = sts.amazonaws.com` |
| GKE | Workload Identity Federation for GKE (Kubernetes SA ↔ IAM principal) | The node's metadata server returns tokens per Kubernetes SA |
| Azure | Azure Workload Identity (a federated identity credential on a managed identity or app) | `issuer`, `subject` and `audiences` must match **exactly** |
| GitHub Actions / GitLab CI / CircleCI | An OIDC token per job (`sub` encodes repo, ref, environment) | Cloud trust policy or WIF attribute conditions ([§3.6](#36-short-lived-credentials-readme-6), Lab 15b) |
| VMs | Cloud instance identity (AWS signed instance identity document, GCP identity token, Azure IMDS token) | SPIRE node attestors; Vault `aws`/`gcp`/`azure` auth |

#### How it breaks

1. **Trust conditions too broad** (Lab 15b): `sub` wildcards, no `aud` check, trusting a whole issuer. For IRSA, a trust policy with `StringLike sub: system:serviceaccount:*:*` lets **any pod in the cluster** assume the role.
2. **Weak workload selectors:** registering an entry by `unix:uid:1000` on a shared host gives **every process with that user ID** the identity.
3. **Node compromise = every identity on that node.** The agent will mint SVIDs for any workload scheduled there. Keep sensitive workloads on dedicated nodes.
4. **Token audience reuse:** a JWT-SVID or Kubernetes token minted for service A is accepted by B because B doesn't check `aud`. Same bug as in [§3.3](#33-sso-with-saml-20-and-oidc-readme-3).

#### The fix: an exact IRSA trust policy (patched)

The role trusts only the cluster's OIDC provider (`arn:aws:iam::111122223333:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/EXAMPLE…`), only for `sts:AssumeRoleWithWebIdentity`, with a **`StringEquals`** condition on:
- `<provider>:sub` = `system:serviceaccount:payments:billing` (one namespace, one ServiceAccount);
- `<provider>:aud` = `sts.amazonaws.com`.

**Why it works:** exact match means only that one ServiceAccount's tokens, minted for STS, can get in.

**What it doesn't cover:** a compromised pod running *as* that ServiceAccount; node compromise.

**Detect it:** CloudTrail `AssumeRoleWithWebIdentity` with an unexpected `sub`; inventory trust policies for `StringLike` and `*`.

---

### 3.6 Short-lived credentials (README §6)

#### 6.1 Why lifetime is a security property

**One-line idea.** A stolen credential is only as dangerous as how long it keeps working and how many places accept it.

The README's rule of thumb:

> **risk(credential) ≈ chance it leaks × blast radius × usable lifetime**

| Credential | Chance of leak | Blast radius | Lifetime |
|---|---|---|---|
| Static API key | Often (git, logs, laptops) | Every service | Forever |
| STS session / SVID / JWT | Sometimes | One audience | Minutes to 1 hour |

Short lifetimes turn "rotate after a leak" (a manual, error-prone incident task) into "it expires on its own". They also force you to **automate issuance**, which means you know every consumer of every credential.

#### Lab 15a in the README: static key → signed, expiring, audience-bound tokens

**The broken setup:** one shared key everywhere. It was committed to git and "removed" in the next commit, and it's also written to a DEBUG log. The API just compares the incoming bearer string with `API_KEY` (in constant time, but that doesn't help). The same key works for billing-api **and** reports-api, and it never expires.

**The attack, in words:** search the git history for the key (it's still there); use it at any service (200 OK everywhere); hours later, replay the credential copied from the log (still 200).

**The fix:** a token service issues HMAC-signed JWTs. Each API:
1. rejects any `alg` other than `HS256` (never trusts the token's `alg`);
2. picks the key by `kid` (this is how rotation works);
3. checks the HMAC signature in constant time;
4. checks `iss` is the token service;
5. checks **`aud` == my own service name**;
6. checks **`exp`** (plus a small skew).

**Result:** the git-history key is rejected (it's revoked: no longer accepted at all), the logged token has expired by the time it's replayed, and it was only ever valid at `reports-api`.

**What's still left, in priority order:**
1. The token service's **client secret** is still static. Replace it with workload identity ([§3.5](#35-workload-identity-readme-5)).
2. **HMAC** means every verifier can mint tokens. Move to Ed25519/ES256 + JWKS.
3. **Bearer replay within the TTL** needs sender-constrained tokens: mTLS-bound (RFC 8705) or DPoP (RFC 9449).

Full lab answer: [Lab 15a](#lab-15a-static-key-to-short-lived-tokens).

#### 6.2 OIDC federation for CI (Lab 15b)

**One-line idea.** Let CI prove "I am this repo, this branch, this environment" with a GitHub-signed token, and have the cloud role accept only that exact identity.

**Why it matters.** CI is the most privileged workload in most companies: it deploys to production. It used to hold **static cloud keys** in CI secrets, which leaked through malicious pull requests, compromised Actions and logs. OIDC federation replaces them.

**The good workflow (from `.github/workflows/deploy.yml`):**
- `permissions: { id-token: write, contents: read }` (the job may ask GitHub for an OIDC token).
- The job declares `environment: production`, which GitHub gates with **required reviewers**.
- It uses `aws-actions/configure-aws-credentials` **pinned to a full commit SHA**, with `role-to-assume: arn:aws:iam::111122223333:role/prod-deploy` and region `us-east-1`, then runs `./deploy.sh`.

**The broken trust policy:** `StringLike` on `token.actions.githubusercontent.com:sub` = `repo:acme/*`.

**How it breaks.** Each of these is a **genuine** GitHub token that matches `repo:acme/*`:

| Token `sub` (or `aud`) | Who can produce it |
|---|---|
| `repo:acme/intern-sandbox:ref:refs/heads/main` | Any org member who can create a repo |
| `repo:acme/api:pull_request` | Workflows triggered by pull requests |
| `repo:acme/api:ref:refs/heads/feature/yolo` | Any branch, with no review |
| `aud = https://github.com/acme` | A token minted for a different relying party |

**The fix:** `StringEquals` on both:
- `token.actions.githubusercontent.com:aud` = `sts.amazonaws.com`
- `token.actions.githubusercontent.com:sub` = `repo:acme/api:environment:production`

Pinning an **environment** (with required reviewers and a deployment-branch rule in GitHub) is stronger than pinning a branch, because a merged PR still needs a human approval before it can deploy. Pinning **`job_workflow_ref`** (through a customized `sub` claim template) restricts it to one reusable deploy workflow.

> Note: the README's fix pins the environment, while the lab's `patched/trust_policy.json` pins `repo:acme/api:ref:refs/heads/main`. Both are valid, but they are **mutually exclusive**: a job that declares `environment: production` gets `sub = ...:environment:production` and no longer matches a branch pin. Pick the one that matches how your workflow is written.

> **Pitfall:** a compromised third-party Action **inside** the legit workflow runs with the legit OIDC token. Pin Actions to full commit SHAs, give `id-token: write` only to the one job that needs it, and keep the role's permissions tight. The **March 2025 `tj-actions/changed-files`** compromise dumped CI secrets into the logs of thousands of repos.

Full lab answer: [Lab 15b](#lab-15b-oidc-trust-misconfiguration).

#### 6.3 Sender-constrained tokens: closing the replay-within-TTL gap

**One-line idea.** Bind the token to a private key the client holds, so a copied token is useless on its own.

**Analogy.** A bearer token is cash: whoever holds it can spend it. A sender-constrained token is a cheque made out to one person: useless without their signature.

**DPoP (RFC 9449), step by step:**
1. The client makes a key pair K (ideally non-exportable, e.g. in a TPM or Secure Enclave).
2. When asking for a token at `POST /token`, it sends a `DPoP` header: a small JWT signed with K containing `htm` (HTTP method, `POST`), `htu` (the target URL), `iat` (time) and `jti` (unique ID). The public key travels in the proof's header.
3. The issued token carries `cnf: { jkt: <thumbprint of K> }`.
4. On each API call the client sends `Authorization: DPoP <token>` plus a **fresh** `DPoP` proof with `htm: GET`, `htu: https://api/data`, `iat`, `jti`, and **`ath`** = the hash of the access token.
5. The API:
   - verifies the proof's signature with the public key in its header;
   - checks that key's thumbprint == `cnf.jkt` in the token;
   - checks `htm`/`htu` match this request;
   - checks `iat` is fresh (the sketch uses **60 seconds**);
   - checks `jti` hasn't been seen before (replay cache);
   - checks `ath` matches this token.

> *Precision note:* the JWK thumbprint (RFC 7638) *is* the SHA-256 hash of the key; `jkt` is that thumbprint base64url-encoded, not a hash of a hash. And `htu` is the full URL (without query or fragment), not just the path `/token`.

**mTLS-bound tokens (RFC 8705):**
1. The client uses certificate C in an mTLS connection to the token endpoint.
2. The token carries `cnf: { "x5t#S256": SHA-256 of C }`.
3. The API does an mTLS handshake, hashes the client's certificate and compares it with `cnf.x5t#S256`.

**Broken vs fixed.** Broken: the API only calls `verify(token, ..., audience="billing-api")`, so anyone holding the string is "the client". Fixed: it also checks the DPoP proof as above.

**Why it works:** a token copied from a log is useless without the private key, and a proof copied off the wire is tied to one method, one URL, one token and one moment.

**Limits (what it doesn't cover):**
- Malware on the client host can use the key (unless the key is in a TPM or Secure Enclave and each use needs approval).
- The `jti` replay cache needs **shared state across all API replicas**.

---

### 3.7 Secrets management (README §7)

#### 7.1 Secret sprawl

**One-line idea.** Secrets get copied everywhere. Measure where they are before trying to fix it.

**Where secrets end up:** source code and git history, `.env` files on laptops, CI variables, Docker image layers (Module 14), Kubernetes Secrets, Terraform state (Module 13), wikis, tickets, Slack, logs, crash reports, browser-extension storage. GitGuardian's yearly reports count **millions** of new secrets leaked on public GitHub every year, and many are still valid days later.

**Measure first** (scan only things you own):

| Command | What it does |
|---|---|
| `gitleaks detect --source . --log-opts="--all" -v` | Scans the **full history** of one repo |
| `trufflehog github --org=acme --only-verified` | Scans an org and keeps only findings it confirmed are live with the provider |
| `trufflehog filesystem ~/ --only-verified` | Scans your own laptop ("be surprised") |

Then track a **secret inventory** as a metric: every secret, its owner, its consumers, rotation date and lifetime. The goal is **fewer static secrets each quarter**.

#### 7.2 Vault dynamic secrets, leases and rotation

**One-line idea.** Instead of storing one shared database password, Vault creates a fresh database user for each consumer, with an expiry, and deletes it later.

**Analogy.** A hotel issuing a new key card per guest that stops working at checkout, instead of everyone sharing one master key.

**How it works, step by step:**
1. The app logs in to Vault using **workload identity** (Kubernetes SA token, AWS IAM, or OIDC), so there's no secret zero.
2. The app asks for `database/creds/orders-ro`.
3. Vault, which holds a privileged "root" connection to Postgres, runs SQL to **create a new role** (e.g. `v-k8s-orders-ro-x7Gq`) with a random password, `VALID UNTIL` now + 1 hour, and `GRANT SELECT` on the orders tables.
4. Vault returns `{username, password, lease_id, lease_duration: 3600, renewable: true}`.
5. While running, the app **renews** the lease (up to `max_ttl`).
6. On shutdown or compromise: `vault lease revoke database/creds/orders-ro/<id>` makes Vault drop that user. `vault lease revoke -prefix database/creds/orders-ro` kills **every** credential of that role at once.

**The setup, in plain words** (full commands in README §7.2):

| Command | Effect |
|---|---|
| `vault secrets enable database` | Turns on the database secrets engine |
| `vault write database/config/orders plugin_name=postgresql-database-plugin connection_url=... allowed_roles="orders-ro" username="vault-admin" password=...` | Tells Vault how to reach Postgres as an admin |
| `vault write -f database/rotate-root/orders` | Vault changes that admin password so **no human knows it** any more |
| `vault write database/roles/orders-ro db_name=orders default_ttl=1h max_ttl=24h creation_statements=...` | Defines the role: each credential lasts 1 h by default, at most 24 h, created with the given SQL (`{{name}}`, `{{password}}`, `{{expiration}}` are filled in by Vault) |
| `vault write auth/kubernetes/role/orders bound_service_account_names=orders bound_service_account_namespaces=payments policies=orders-ro ttl=15m` | Only the `orders` ServiceAccount in namespace `payments` can log in; it gets the `orders-ro` policy and a 15-minute Vault token |

**Why it's better than a static password:**
- Every consumer has a **unique** credential, so you get attribution: the DB audit log shows `v-k8s-orders-ro-x7Gq` → a lease → a pod.
- It **expires**.
- It can be revoked **one at a time or all at once**.
- **Nobody**, including developers, ever sees a long-lived production password.

**How it breaks:**
1. **Secret zero again:** logging in to Vault with a static AppRole `secret_id` stored in an env var. Use platform auth (Kubernetes, cloud IAM, OIDC) or **response-wrapped, single-use** `secret_id`s delivered by a trusted orchestrator.
2. **Over-broad policies:** `path "secret/*" { capabilities = ["read"] }` for every app turns Vault into one big shared secret.
3. **Root token in use:** generate root tokens only for break-glass, then revoke them. Audit devices must be enabled. By design, if audit devices are enabled and none can write, Vault refuses requests.
4. **TTL theater:** `default_ttl=768h` (32 days) is a static secret with extra steps.

**What it doesn't cover:** a compromised workload using its own live credential.

**Detect it:** Vault audit log for `sys/` policy changes, root token generation, audit device disabled.

#### 7.3 Rotation that actually works

| Secret type | Rotation strategy |
|---|---|
| Cloud credentials | Don't rotate, **eliminate**: roles + STS + federation |
| DB passwords | Vault dynamic credentials, or managed rotation (AWS Secrets Manager rotation Lambda, a two-user alternating scheme) |
| Signing keys (JWT, webhooks) | Key IDs (`kid`) with overlapping validity: publish the new key → start signing with it → retire the old one after the max token TTL |
| Third-party API keys | Two keys active at once (primary/secondary): automated swap, verify, revoke the old one |
| TLS certificates | ACME/cert-manager or a mesh CA with short lifetimes (days or hours). Never manual |

---

### 3.8 Privileged access: PAM, JIT and break-glass (README §8)

**One-line idea.** Nobody should be an admin all the time. Grant admin briefly, on request, with approval and recording, and keep one sealed emergency door that screams when opened.

**Analogy.** A bank vault: staff don't carry the vault key. They sign it out for an hour with a manager's approval, a camera records them, and there's a sealed emergency key in a glass box with an alarm.

#### How it works

**Standing privilege** (always-on admin) is the main thing attackers hunt for after getting in. **Just-in-time (JIT)** access, step by step:
1. The engineer asks: "prod-db-admin for 1 hour, ticket INC-4411".
2. The **access broker** (Teleport, AWS IAM Identity Center + TEAM, Entra PIM, Okta, StrongDM, or homegrown) checks the policy: are they on call? Is peer approval needed? Is the ticket valid? Is the device trusted? **MFA step-up** with FIDO2?
3. The broker grants a group membership, a permission set, or a **short-lived certificate** (e.g. an SSH certificate valid 1 hour, a Kubernetes certificate, DB credentials).
4. The session is **recorded** (SSH, kubectl, SQL) and sent to the SIEM.
5. Access **expires automatically**. Access reviews look at who elevated, when and why.

**Break-glass** is the emergency path for when SSO or the broker is down. It needs:
- **sealed** credentials (e.g. an IAM user or cloud root account with a hardware MFA key kept in a safe, or a password split between two people);
- an **alert on every use**;
- mandatory rotation and review after use.

#### How it breaks

1. **Uber 2022:** after getting in through MFA fatigue, the attacker found a PowerShell script on a network share with **hard-coded admin credentials for the PAM system (Thycotic)**, which held the keys to everything else. The PAM system became the jackpot.
2. Break-glass accounts used routinely ("SSO is annoying"), never rotated, or not alerted on.
3. JIT with **self-approval**, or approval by anyone in a large group, is rubber-stamping.
4. **Shared admin accounts** make it impossible to tell who did what.

#### The fix (patched practices)

- **No standing human admin in production.** Elevation through JIT, with peer approval for sensitive scopes, short durations, and recorded sessions.
- **Break-glass:** hardware MFA, credentials in a sealed store, **alert to the security channel on login**, tested **quarterly**, rotated after use.
- **The PAM/JIT system is itself tier 0:** phishing-resistant MFA, dedicated admin devices, its own monitoring.

**Detecting break-glass use on AWS:** the README gives an EventBridge rule that matches `source: aws.signin`, `detail-type: AWS Console Sign In via CloudTrail`, where the user ARN ends in `:user/breakglass-1` or `:root`. Any match should page someone.

**What it doesn't cover:** a compromised approver; abuse within an approved window; an insider who can reach the seal.

---

### 3.9 Device trust and phishing-resistant MFA (README §9)

**One-line idea.** Use login methods that are tied to the real website and to a real company device, so phished codes and stolen cookies don't work.

**Analogy.** A one-time code is like telling someone a password over the phone: anyone pretending to be the bank can collect it. A passkey is like a key that physically only fits the real bank's door.

#### How it works

- **Phishing-resistant MFA (FIDO2/WebAuthn, passkeys):** the browser passes the site's **origin** (e.g. `https://login.acme.com`) into what the authenticator signs, together with the server's challenge. A phishing site at `login-acme.com` gets a signature for the wrong origin, and the IdP rejects it. There's no code to type and nothing to relay. OTP, SMS and push lack this property.
- **Device trust:** managed devices hold a certificate or key in hardware (TPM, Secure Enclave). The IdP or access proxy requires it (via mTLS or platform SSO extensions) and checks posture (OS version, disk encryption, EDR running) using MDM/EDR signals.
- **Session binding:** tie the session cookie to the device key (e.g. **Device Bound Session Credentials** in Chrome), so a stolen cookie fails on another machine.

#### How it breaks

1. **MFA fatigue / push bombing** (Uber), **SIM swap** for SMS codes, and **real-time phishing proxies** (Evilginx) that relay the one-time code and steal the session cookie.
2. **Infostealers** on unmanaged or personal (BYOD) devices stealing session tokens: **CircleCI 2023**, and the **Snowflake customer intrusions of 2024**, which used credentials from infostealer logs against accounts **without MFA**.
3. "Device trust" based on **spoofable signals** (user agent, IP address) instead of hardware-backed keys.

#### The fix (patched)

- Enforce FIDO2/passkeys. If push must stay during migration, use **number matching + context**. **Disable SMS for admins.**
- Require a managed device for sensitive apps. Short sessions, with re-login for sensitive actions. Session binding where supported.
- Monitor **impossible travel** and token reuse from new devices or ASNs (an ASN is a network operator's ID).

**What it doesn't cover:** FIDO2 doesn't stop session-token theft *after* login, or a help-desk reset. Device trust doesn't stop malware on a trusted device acting as the user.

---

### 3.10 mTLS between services (README §10)

**One-line idea.** Make the calling service prove its identity with a certificate and private key during the TLS handshake, then authorize on that proven identity, never on a header.

**Analogy.** One-way TLS is a shop showing you its business licence. Mutual TLS is the shop *also* checking your ID card, and then checking whether your name is on the list of people allowed in the back room.

#### How it works

In one-way TLS, only the server proves who it is. In **mutual TLS**, the server also sends a `CertificateRequest`, and the client must reply with its certificate **and** a `CertificateVerify` (a signature over the handshake so far), which proves it holds the private key.

Step by step (client `billing`, server `ledger`):
1. Client → `ClientHello`.
2. Server → `ServerHello`, then (encrypted) `EncryptedExtensions`, **`CertificateRequest`**, `Certificate` (ledger's SVID), `CertificateVerify`, `Finished`.
3. The client checks ledger's chain against the trust bundle and that the SAN is `spiffe://acme.internal/ns/payments/sa/ledger`.
4. Client → (encrypted) `Certificate` (billing's SVID), `CertificateVerify`, `Finished`.
5. The server checks the chain against **only the mesh CA**, pulls out the URI SAN (`spiffe://.../sa/billing`), and **authorizes**: is billing allowed to `GET /ledger`?
6. Client → `GET /ledger`. No identity headers needed.

#### The bug (Lab 15c)

- `ctx.verify_mode = ssl.CERT_NONE`: client certificates are never requested.
- The identity comes from `X-Client-Id`, a header the caller writes itself.
- If that header is `billing`, the ledger is returned.

**How it breaks, in words:** anyone who can reach the port sends the header `X-Client-Id: billing` and gets the ledger. The same works with a certificate from the attacker's own CA (even one with the same CA *name*), or with a genuine certificate for a different workload, because the server never looks at certificates at all.

#### The fix (patched)

1. `ctx.minimum_version = ssl.TLSVersion.TLSv1_3`.
2. `ctx.load_verify_locations(cafile="ca.crt")`: trust **only the mesh CA**, never the system store.
3. `ctx.verify_mode = ssl.CERT_REQUIRED`.
4. Take the identity from the URI SAN of the **verified** certificate (`getpeercert()`).
5. If it's not in `{"spiffe://acme.internal/ns/payments/sa/billing"}`, return 403.

#### Why the fix works

| Attacker tries | Fails at | Why |
|---|---|---|
| No certificate | Handshake | `CERT_REQUIRED`: no cert, no connection |
| Certificate from another CA | Chain validation | Trust is the CA's **key**, not its name |
| Valid certificate for the wrong workload | Authorization | The verified ID isn't on the allowlist |
| Header claiming to be billing | Ignored | Headers are never trusted for identity |

**What mTLS does NOT prove:**
- That the workload isn't compromised: a hacked billing pod is still billing.
- Anything about the **end user** behind the request. Send a user token too (a JWT for the user, mTLS for the service).
- It's only as good as **issuance**. If anyone can get a mesh certificate for any SPIFFE ID, mTLS is theater. Protect the CA and the attestation.

#### In production

Service meshes (**Istio, Linkerd, Consul, Cilium**) automate this. Sidecar or "ambient" proxies get SVIDs from the mesh CA and rotate them (**Istio's default lifetime is 24 hours**). You enforce `PeerAuthentication: STRICT` (mTLS required) and write `AuthorizationPolicy` rules on `source.principal`.

Watch out for:
- **Permissive mode** (plaintext still accepted) left on after migration.
- Traffic that **bypasses the mesh**: `hostNetwork` pods, or direct pod-IP access from outside the mesh.

**Detect it:** log the verified peer SPIFFE ID per request and alert on new caller → callee pairs; count handshake failures by reason (a spike of `unknown ca` means someone is probing with home-made certificates).

Full lab answer: [Lab 15c](#lab-15c-mtls-service-to-service).

---

### 3.11 Token exchange for service chains (README §11)

**One-line idea.** When a request passes through several services, swap the user's token at each hop for a new, narrower one aimed at exactly the next service, and record who is acting.

**Analogy.** A power of attorney that names one task ("pay this bill"), one bank, expires in five minutes, and states who is acting for you, rather than handing over your whole wallet.

#### How it works

A user calls `frontend`, which calls `orders`, which calls `payments`. What should `payments` see? Three options:

| Option | What `payments` sees | Problem |
|---|---|---|
| (a) Service identity only | `spiffe://.../orders` | Can't do per-user authorization |
| (b) Forward the user's token | A user JWT with `aud=frontend` | Audience mismatch, so people turn off `aud` checks (bad). Any hop can replay it anywhere |
| (c) **Token exchange (RFC 8693)** | Who (alice) + who is acting (orders) + exactly the right audience | None of the above |

Option (c), step by step:
1. `orders` calls the token service (STS) with `grant_type=urn:ietf:params:oauth:grant-type:token-exchange`, a `subject_token` (the user's JWT, `aud=orders`), an `actor_token` (orders' own SVID or JWT), `audience=payments` and `scope=payments:charge`.
2. The STS returns a JWT: `sub: alice`, `aud: payments`, `scope: payments:charge`, `exp: +5 minutes`, and `act: { sub: spiffe://acme.internal/ns/shop/sa/orders }`.

This keeps `aud` checks strict at every hop, narrows scope as you go deeper, records the chain in `act`, and keeps lifetimes short. It's also the base pattern for **AI agents acting for users** (Module 22): the agent should never hold the user's full token, only a down-scoped, audience-bound, short-lived one with the agent recorded in `act`.

#### How it breaks

1. **Forwarding the user's original token** "because it works": every downstream service can replay it against every other service that accepts that audience.
2. **An exchange policy that lets any service ask for any audience** is a confused deputy: `orders` asks for `aud=admin-api`. The STS must authorize the **actor** for the requested audience and scope.
3. **Unbounded delegation depth** (`act` nested 6 levels deep) with no policy.

#### The fix: a token-exchange policy (pseudo-config)

For actor `spiffe://acme.internal/ns/shop/sa/orders`:
- `subject_token_audience: orders`: it may only exchange tokens that were issued **to it**;
- `may_request`: audience `payments`, scopes `[payments:charge]` (never broader than the user's own scopes), `max_ttl: 300` (5 minutes);
- `max_delegation_depth: 2`.

**What it doesn't cover:** a compromised `orders` can still use alice's token for `payments:charge` during those 5 minutes.

---

### 3.12 Kubernetes to Vault, end to end (README §12)

**One-line idea.** A pod gets a short-lived Kubernetes token aimed at Vault, swaps it for a short-lived Vault token, and uses that to get a 1-hour database user. No secret is stored anywhere.

This ties together [§3.5](#35-workload-identity-readme-5), [§3.7](#37-secrets-management-readme-7) and Module 14. It's the pattern you'll build most often.

**The pod spec, in words:**
- `serviceAccountName: orders`.
- `automountServiceAccountToken: false` (don't mount the default Kubernetes API token).
- A **projected** volume with a `serviceAccountToken` source: `audience: vault`, `expirationSeconds: 600` (10 minutes), `path: token`.
- Mounted read-only at `/var/run/secrets/vault`.

**The flow:**
1. The app sends `POST /v1/auth/kubernetes/login` to Vault with `role: orders` and the projected token (`aud=vault`).
2. Vault checks the token with the Kubernetes API (**TokenReview**), or validates it locally against the cluster's OIDC issuer JWKS. It checks: signature, `aud=vault`, `exp`, **the pod still exists** (bound token), SA = `orders`, namespace = `payments`.
3. Vault now knows the caller is `system:serviceaccount:payments:orders`.
4. Vault issues a Vault token (**TTL 15 minutes**, policies `[orders-ro]`).
5. The app reads `database/creds/orders-ro`: a dynamic DB credential with a **1-hour lease**.

**Properties:** no secret stored anywhere; every credential is short-lived and traceable to a pod; deleting the pod invalidates its token; the Vault role binds to an **exact** namespace and ServiceAccount (no wildcards, the same lesson as Lab 15b).

**Common failure:** a Vault Kubernetes auth role with `bound_service_account_names=*` and `bound_service_account_namespaces=*`, so **any pod in the cluster** gets `orders-ro`.

---

### 3.13 Identity threat detection and response (README §13)

**One-line idea.** Identity attacks leave clear tracks in IdP, cloud, SaaS and Vault logs. Alert on the patterns below.

| Signal | Where to look | Why it matters |
|---|---|---|
| Many MFA push denials, then an approval | IdP system log | MFA fatigue (Uber 2022) |
| New MFA factor enrolled right after a password or help-desk reset | IdP | Account-takeover persistence (Scattered Spider playbook) |
| Session/token used from a new device, ASN or country minutes after being issued elsewhere | IdP, SaaS | Session cookie theft (infostealers, Evilginx) |
| A user grants an OAuth app broad scopes (`Mail.Read`, `offline_access`) | Entra / Google Workspace | Illicit consent grant, which survives password resets |
| New federation trust or IdP signing certificate added | Entra ID / Okta admin log | Golden SAML-style persistence (a malicious IdP added) |
| `AssumeRoleWithWebIdentity` with an unexpected `sub` | CloudTrail | OIDC trust abuse (Lab 15b) |
| Break-glass or root sign-in | CloudTrail / IdP | Must **always** page someone |
| Vault `sys/` policy changes, root token generation, audit device disabled | Vault audit log | Tampering with the secrets platform |
| Service token used outside its workload's network or node | API logs + mesh telemetry | Stolen workload credential |

**Example detection (Okta system log, pseudo-SQL), in words:** over the last **15 minutes**, for events of type `user.authentication.auth_via_mfa`, group by user and flag anyone with **at least 5 failures and at least 1 success**. Also report their latest IP address.

**Response playbook for a compromised identity:**
1. Revoke sessions and refresh tokens at the IdP.
2. Reset MFA factors (verify the person out of band first).
3. Revoke OAuth grants, PATs and API keys.
4. Rotate any secrets the identity could read.
5. Review what it accessed, using the logs above.

Module 17 covers the full incident-response process.

---

### 3.14 Case studies (README §14)

Read each as a **chain**, and name the cheapest control that breaks each link.

| Incident | What happened (identity angle) | Control that would have broken the chain |
|---|---|---|
| **Uber (2022)** | Bought contractor password → MFA push bombing + social engineering → VPN → hard-coded PAM admin credentials in a script on a share | FIDO2 MFA; secret scanning of file shares; PAM credentials never in scripts; JIT for PAM admin |
| **MGM Resorts (2023)** | Help desk reset MFA for a privileged user after a phone call → Okta and Entra admin → ransomware | Strong identity checks for help-desk resets of privileged accounts; separate admin accounts with phishing-resistant MFA; alert on factor resets |
| **Storm-0558 / Microsoft (2023)** | A consumer signing key forged enterprise tokens because of key-scope validation gaps | HSM-held, scoped keys; strict issuer/key/audience validation; logs customers can access |
| **CircleCI (2023)** | Malware on an engineer's laptop stole a 2FA-backed SSO session cookie → production access → customer secrets | Device-bound sessions; short sessions + re-login for production; JIT production access; customers using short-lived/OIDC credentials instead of stored secrets |
| **Snowflake customers (2024)** | Credentials from infostealer logs (some years old) used against accounts **without MFA**; no network allowlists | MFA on all accounts; credential rotation; network policies; alerts on logins from new IPs |
| **Okta support system (2023)** | HAR files (browser network recordings) uploaded to support contained live session tokens, which were stolen and replayed | Clean HAR files before upload; bind sessions to device/IP; short admin session lifetimes |
| **Codecov (2021)** | A modified Bash uploader script stole CI environment variables (static secrets) from thousands of pipelines | OIDC federation instead of static CI secrets; artifact integrity checks (Module 12) |

> **Interview tip:** interviewers want to see layered thinking, not memorized headlines. Describe the chain, then the cheapest control per link.

---

### 3.15 Reference architecture (README §15)

**One-line idea.** How all the pieces fit together for a **500-person SaaS company**.

1. **HR system** (Workday/BambooHR) is the source of truth.
2. **Workforce IdP** (Okta / Entra ID / Google): passkeys/FIDO2 for everyone; device trust through MDM certificates; conditional-access policies; ITDR detections; separate admin accounts. From the IdP:
   - **SCIM** → SaaS apps (SSO-only);
   - **OIDC** → access proxy → internal apps;
   - **SAML/OIDC** → cloud SSO (AWS IAM Identity Center) with permission sets and JIT (TEAM/PIM).
3. **JIT/PAM broker** (Teleport): short-lived SSH, Kubernetes and DB certificates; session recording.
4. **GitHub** (SSO + SCIM): Actions OIDC with **exact `sub`/`aud`** → deploy roles.
5. **AWS Organizations** (SCPs/RCPs, i.e. org-wide guardrail policies): per-account roles, **no IAM users**; break-glass = **2 sealed users with alerts**.
6. **Workloads:**
   - EKS: Pod Identity / IRSA with exact `namespace:serviceaccount`;
   - SPIRE or a mesh CA → mTLS SVIDs (STRICT mode, authorization by ID);
   - Vault: Kubernetes auth with exact bindings → dynamic DB credentials (1 h), and the transit engine for app-level crypto;
   - token exchange (RFC 8693) for calls made on behalf of users; DPoP or mTLS-bound tokens for high-risk APIs.
7. **Logs:** IdP, CloudTrail, Kubernetes audit, Vault audit, mesh telemetry → SIEM (Module 16) with ITDR rules.
8. **KPIs to report:** % of users on phishing-resistant MFA · number of static secrets and their median age · number of standing admins · mean JIT duration.

---

### 3.16 Further reading and ethics

**Further reading (from the README):**
- NIST SP 800-207, *Zero Trust Architecture* (2020); NIST SP 800-63B, *Digital Identity Guidelines: Authentication*.
- Ward & Beyer, *BeyondCorp: A New Approach to Enterprise Security* (;login:, 2014) and the follow-up BeyondCorp papers.
- OASIS SAML 2.0 Core & Bindings; Somorovsky et al., *On Breaking SAML: Be Whoever You Want to Be* (USENIX Security 2012); CyberArk, *Golden SAML* (2017).
- OpenID Connect Core 1.0; RFC 7519 (JWT), RFC 8725 (JWT best practices), RFC 8705 (OAuth mTLS), RFC 9449 (DPoP), RFC 7643/7644 (SCIM 2.0).
- SPIFFE specs (spiffe.io) and the book *Solving the Bottom Turtle*.
- GitHub Docs, *About security hardening with OpenID Connect*; AWS IAM docs on OIDC federation, IRSA and EKS Pod Identity; Google *Workload Identity Federation*.
- HashiCorp Vault docs: *Database secrets engine*, *Leases*, *Kubernetes auth*, *Response wrapping*.
- Microsoft MSRC on Storm-0558 (2023) and the CSRB report (2024); Uber's September 2022 update; CircleCI's January 2023 report; Mandiant on UNC5537 / Snowflake (2024).
- FIDO Alliance, WebAuthn Level 2/3 (W3C); CISA, *Implementing Phishing-Resistant MFA*.

**Ethics and legal:**
- Identity attacks are attacks on **people and their accounts**. Only test IdPs, CI pipelines, Vault clusters and services you own or are explicitly authorized to assess, under written rules of engagement.
- Social-engineering tests (help desk, MFA fatigue) need explicit sign-off from leadership and HR.
- If you find a leaked credential in a public repo, **don't use it** to "check" it, except through the provider's official verification flow. Report it to the owner (many providers, and GitHub's secret-scanning partner program, revoke automatically).
- The labs make fake keys at runtime, listen only on `127.0.0.1`, and simulate cloud STS offline.

---

## 4. Labs, with full answers

Each lab follows the same pattern: the exploit must **succeed against `vulnerable/`** and **fail against `patched/`**, and the real (legit) client must still work. Run each one with `bash test.sh` from its own folder. All three are stdlib-only Python; 15c also needs the `openssl` command.

**Results on this Mac while writing this sheet** (Python 3.15.3, Homebrew OpenSSL 4.1.1):

| Lab | Result | Note |
|---|---|---|
| 15a short-lived-tokens | **PASS** | About 12 s (two deliberate waits) |
| 15b oidc-trust-misconfig | **PASS** | Instant |
| 15c mtls-service-auth | PASS | After the certificate-script fix explained in [Lab 15c](#lab-15c-mtls-service-to-service) |

To run all three at once: `bash scripts/test-labs.sh 15` (or `make test-labs M=15`) from the repo root. It works on a Mac too (it uses GNU `timeout` if present, otherwise a perl fallback).

### Lab 15a: Static key to short-lived tokens

[LAB.md](../modules/15-identity-at-scale/labs/short-lived-tokens/LAB.md) · [SOLUTION.md](../modules/15-identity-at-scale/labs/short-lived-tokens/SOLUTION.md) · [exploit/](../modules/15-identity-at-scale/labs/short-lived-tokens/exploit/) · ★★☆☆☆ · 2 h · folder `modules/15-identity-at-scale/labs/short-lived-tokens`

**Goal.** One static API key is shared by every internal service. Steal it three ways, then replace it with short-lived, audience-bound tokens so all three thefts become worthless.

**The pieces:**

| File | Role |
|---|---|
| `vulnerable/seed_repo.sh` | Makes a git repo: commit 1 puts `API_KEY = "sk_live_..."` in `config/settings.py`; commit 2 "moves it to an env var". `HEAD` is clean, history is not |
| `vulnerable/api_server.py` | billing-api / reports-api. Accepts one static key (line 25: `hmac.compare_digest(tok, API_KEY)`) |
| `vulnerable/client.py` | The reports UI. Line 11 writes the full `Authorization` header to a DEBUG log |
| `patched/tokens.py` | Tiny JWT-style HS256 library: `issue()` and `verify()` |
| `patched/token_service.py` | `POST /token` with `client_id`, `client_secret`, `audience` → a signed token. Default `TOKEN_TTL` 300 s; the lab uses 1 s |
| `patched/api_server.py` | Accepts only tokens with `aud` = its own name. Keys come from `VERIFY_KEYS="k1:<hex>,k2:<hex>"` |
| `patched/client.py` | Gets a token for `aud=reports-api`, calls reports, and **still logs the header** on purpose |
| `exploit/replay.py` | The attacker's script |

Ports: 20150 (token service), 20151 (billing-api), 20152 (reports-api).

**The bug.** The key never expires, says nothing about who is calling or which service it's for, and leaks twice (git history and the DEBUG log). One leak = **every service, forever**.

**The attack, in words** (`exploit/replay.py`):
1. **Scan git history.** Read every added and removed line in `git log -p --all`. Match three patterns (an `sk_live_` prefix, a generic `api_key = "..."` assignment, and `Bearer ...` headers). Keep only matches with **Shannon entropy above 3.5 bits per character**. Try each hit at billing.
2. **Replay from the log.** Pull the bearer credential out of the DEBUG log, **wait** (3 s for the vulnerable run, 7 s for the patched run) so any short-lived token would have expired, and replay it at reports.
3. **Cross-audience replay.** Send the same credential to **billing**.

Any 200 response with data counts as a win.

**Why the entropy threshold?** Real keys are random, so they score high. Placeholders don't. From SOLUTION.md: a real key scored 4.25; `your-api-key-goes-here` scored 3.46 (rejected); `xxxx…` scored 0; `changeme_changeme_changeme` scored 2.93. The trade-off: a short, weak real secret is missed. Real scanners combine provider-specific patterns, entropy and a live validity check.

**Real output, vulnerable** (from `test.sh` on this Mac; key shortened):
```
== vulnerable: one static key everywhere
[1] scanning git history
    found sk_live_x0tg... -> billing-api 200 {'service': 'billing-api', 'data': 'card-on-file for 18,204 customers'}
[2] credential from leaked log
    waiting 3.0s so any short-lived token expires...
    replay after expiry -> reports-api 200 {'service': 'reports-api', 'data': 'Q3 revenue: $12.4M'}
[3] same credential, wrong audience
    -> billing-api 200 {'service': 'billing-api', 'data': 'card-on-file for 18,204 customers'}
EXPLOIT SUCCEEDED (git-history key, expired replay, cross-audience replay)
```
Blast radius: a key committed for the *reports* client opens *billing* (card data), after any wait, and the API can't even say who called.

**The fix.** A token service issues tokens like this (decoded, from SOLUTION.md):
- header: `{"alg":"HS256","typ":"JWT","kid":"k1"}`
- claims: `iss` = `https://tokens.acme.internal`, `sub` = `reports-ui`, `aud` = `reports-api`, `iat`, `nbf`, `exp` = `iat + 1`, a random `jti`, `scope` = `read`.

The token service also has a **per-client audience allowlist**: reports-ui may only ask for `reports-api`. Asking for `billing-api` returns `audience not allowed for this client`; a wrong secret returns `invalid_client`.

**Every check in `verify()` and the attack it stops** (`patched/tokens.py`):

| Check | Line | Stops |
|---|---|---|
| Split into 3 parts + JSON decode, else `malformed` | 55–61 | The old static key, or garbage, presented as a token |
| `alg != "HS256"` → reject | 62–63 | `alg: none` forgery; algorithm confusion |
| `kid` must be a known key | 64–66 | Tokens signed with retired keys; attacker-chosen key IDs |
| Constant-time HMAC compare | 67–68 | Edited claims (e.g. changing `aud` or `exp`); timing attacks on the signature |
| `iss == ISSUER` | 69–70 | Tokens from another issuer that shares a key |
| `aud == this service` | 71–72 | Cross-service replay (reports token at billing) |
| `now > exp + SKEW` → expired | 73–74 | Replay of old tokens from logs, backups, caches |
| `now + SKEW < nbf` → not yet valid | 75–76 | Pre-dated tokens minted for later |

`SKEW` = **5 seconds**. So a token with TTL 1 s is accepted until about 6 s after issue. That's why the exploit waits 7 s.

**Real output, patched** (from `test.sh` on this Mac):
```
== patched: short-lived signed audience-bound tokens; static key revoked
client: 200 {"service": "reports-api", "caller": "reports-ui", "data": "Q3 revenue: $12.4M"}
[1] scanning git history
    found sk_live_x0tg... -> billing-api 401 {'error': 'invalid token: malformed'}
[2] credential from leaked log
    waiting 7.0s so any short-lived token expires...
    replay after expiry -> reports-api 401 {'error': 'invalid token: expired'}
[3] same credential, wrong audience
    -> billing-api 401 {'error': "invalid token: audience 'reports-api' is not 'billing-api'"}
EXPLOIT FAILED
```
Each move fails for a different reason. In move 3 the token is also expired, but `aud` is checked before `exp`, so you see the audience error. Note that the logged token **does** still work if replayed immediately (within TTL + SKEW) at reports-api. That is the gap short TTLs don't close.

**"Break it on purpose" experiments** (LAB.md step 4; results from SOLUTION.md):

| Change | Result | Lesson |
|---|---|---|
| Remove the `aud` check, run with `--wait 0` | Cross-audience replay **succeeds** (billing returns card data to `caller: reports-ui`) | `aud` is what stops cross-service replay |
| Remove the `aud` check, run with `--wait 7` | Still fails (`expired`) | The controls are layered; a missing `aud` check only shows inside the TTL window |
| `TOKEN_TTL=3600` (real patched code) | The "expired replay" **succeeds**; billing is still protected by `aud` | A one-hour token from a log is still good after 7 s |
| Let the token choose `alg` and accept `none` | A forged token with any `sub`, `aud=billing-api` and a 1-year `exp`, with an **empty signature**, gets **200** | The verifier, never the token, must decide the algorithm. The real patched code answers `invalid token: unexpected alg` |

**Key rotation without downtime, by configuration only** (LAB.md step 5):
1. Restart the **verifiers** (APIs) with both keys: `VERIFY_KEYS="k1:$K1,k2:$K2"`.
2. Restart the **issuer** (token service) with `SIGNING_KEY=$K2 SIGNING_KID=k2`.
3. Wait at least **max TTL + SKEW** (every k1 token has now expired).
4. Restart the verifiers with only `VERIFY_KEYS="k2:$K2"`.

| Phase | Issuer signs with | APIs accept | Old k1 token | New tokens |
|---|---|---|---|---|
| 0 | k1 | k1 | OK | k1, OK |
| 1 | k1 | k1, k2 | OK | k1, OK |
| 2 | k2 | k1, k2 | OK (still in flight) | k2, OK |
| 3 | k2 | k2 | `unknown kid` | k2, OK |

**Wrong order breaks things:** switch the issuer to k2 *before* the APIs know k2, and every new token fails with `unknown kid`. The API refuses to start if `VERIFY_KEYS` is malformed (needs `kid:hex,kid:hex`, keys at least 32 bytes, no duplicate kids).

**What it does NOT cover:**
- Replay **within** TTL + SKEW → DPoP (RFC 9449), mTLS-bound tokens (RFC 8705), or a `jti` replay cache for one-time tokens.
- The reports UI's **client secret** for the token service is still long-lived → workload identity.
- **HMAC means every verifier can mint** tokens for every other API → Ed25519/ES256 + JWKS.
- The log leak itself → redact `Authorization` in logs; purge history with `git filter-repo` for hygiene (but only revocation made the git leak harmless).
- `scope` is issued (`read`) but **no API checks it**.

**Detection:** secret scanning in pre-commit (gitleaks), CI and GitHub push protection, plus one full-history scan of every repo; count `401 invalid token: expired` and `audience ... is not` per source (a burst from one IP = replay); plant a **canary** `sk_live_...` in an old commit of a private repo (any use = someone is mining your history); log `sub`, `jti` and `aud` for every call.

**What `test.sh` checks** (about 12 s, ports 20150–20152, temp dir, kills its servers on exit):
1. Vulnerable: the exploit must **succeed**.
2. Patched: the legit client must work, and the exploit must **fail**.
3. Rotation k1 → k2 by config only: the in-flight k1 token must get 200 in phase 2 and `401 ... unknown kid` in phase 3, and the legit client must work in every phase.

Real end of output on this Mac:
```
== patched: signing-key rotation k1 -> k2 by config only (VERIFY_KEYS / SIGNING_KEY)
    phase 2, in-flight k1 token: 200 {"service": "reports-api", "caller": "reports-ui", "data": "Q3 revenue: $12.4M"}
    phase 3, k1 retired, k1 token: 401 {"error": "invalid token: unknown kid"}
    k2 tokens verified in phases 2 and 3: legit client never failed
PASS
```

**Common mistakes:** env vars not exported (`KeyError: 'SIGNING_KEY'`); old servers still on the ports (`Address already in use`); leaving `TOKEN_TTL` large or `--wait` under TTL + 5 s; expecting the missing-`aud` experiment to fail at `--wait 7`; different `CLIENT_SECRET_REPORTS_UI` in token service and client; wrong `VERIFY_KEYS` format (`k1=<hex>` instead of `k1:<hex>`).

### Lab 15b: OIDC trust misconfiguration

[LAB.md](../modules/15-identity-at-scale/labs/oidc-trust-misconfig/LAB.md) · [SOLUTION.md](../modules/15-identity-at-scale/labs/oidc-trust-misconfig/SOLUTION.md) · [exploit/](../modules/15-identity-at-scale/labs/oidc-trust-misconfig/exploit/) · ★★☆☆☆ · 1.5 h · folder `modules/15-identity-at-scale/labs/oidc-trust-misconfig`

**Goal.** The `prod-deploy` AWS role should be assumable **only** by the deploy workflow on `main` of `acme/api`. Show that four realistic workflows get production credentials with **genuine** GitHub tokens, then pin the trust policy.

**The real flow being simulated:**
1. A job with `permissions: id-token: write` asks GitHub's OIDC provider for a JWT with a chosen `aud` (e.g. `sts.amazonaws.com`).
2. GitHub signs it (RS256) with claims **it computes itself**: `sub`, `repository`, `ref`, `environment`, `event_name`, `job_workflow_ref`, …
3. The job calls STS `AssumeRoleWithWebIdentity` with the role ARN and the JWT.
4. STS checks, in order: the signature against the **registered** provider for that `iss`; `exp`; that `aud` is in the provider's **client-ID list** (account-wide, shared by every role); then the **role's trust policy** conditions.
5. On success: temporary credentials valid **1 hour**.

The simulator (`sim/oidc_sim.py`) uses HS256 with a per-issuer key instead of RS256 + JWKS. The trust-policy logic, which is what the lab is about, behaves the same.

**`sub` formats GitHub uses:**

| Trigger | `sub` |
|---|---|
| Job with `environment: NAME` | `repo:ORG/REPO:environment:NAME` |
| `pull_request` event | `repo:ORG/REPO:pull_request` |
| push / workflow_dispatch / … | `repo:ORG/REPO:ref:refs/heads/BRANCH` |
| Tag push | `repo:ORG/REPO:ref:refs/tags/TAG` |

Important: when a job declares an environment, **the branch is no longer in `sub`**, even if it ran on `main`.

**The bug** (`vulnerable/trust_policy.json`, line 10): `StringLike` on `sub` = `repo:acme/*`. `*` in `StringLike` matches **any characters, including `/` and `:`**, so it swallows the repo, the branch, PRs, tags, everything. The policy also never pins `aud`, and the sim's provider is registered with **two** audiences (`sts.amazonaws.com` and GitHub's default `https://github.com/acme`, used by other tooling).

**The attack, in words** (`exploit/assume_from_elsewhere.py`). Six genuine-or-forged tokens are tried:

| # | Attempt | Who could do this in a real org | Vulnerable result |
|---|---|---|---|
| 1 | `acme/intern-sandbox` on main | Any org member allowed to create repos | **prod credentials** |
| 2 | `pull_request` run in `acme/api` | Anyone who can open a PR (outsiders too, with `pull_request_target` or fork settings) | **prod credentials** |
| 3 | `feature/yolo` branch of `acme/api` | Any developer with write access, no review | **prod credentials** |
| 4 | `acme/api` main, but `aud=https://github.com/acme` | Any step that asks for a token for another tool, or a token stolen from that tool's logs | **prod credentials** |
| 5 | `aud=https://vault.acme.internal` | Control case | STS rejects: audience not registered |
| 6 | Token from attacker's own issuer `https://evil.example` | Control case | STS rejects: no provider for that issuer |

Attempts 5 and 6 are what STS gives you for free. Attempts 1–4 are what the **trust policy** must stop. Nothing is forged in 1–4: GitHub really issues those tokens.

**Real output, vulnerable** (from `test.sh` on this Mac):
```
[+] any other repo in the org (intern's sandbox)
      -> got ASIADCAD85278EE22759 as arn:aws:sts::111122223333:assumed-role/prod-deploy/repo:acme/intern-sandbox:ref:ref
[+] pull_request workflow in acme/api (PR from a fork)
      -> got ASIA73F6BC5D48F2B9D8 as arn:aws:sts::111122223333:assumed-role/prod-deploy/repo:acme/api:pull_request
[+] unreviewed feature branch in acme/api
      -> got ASIA74576CAF68B00644 as arn:aws:sts::111122223333:assumed-role/prod-deploy/repo:acme/api:ref:refs/heads/fea
[+] acme/api main, but a token minted for ANOTHER relying party (default aud https://github.com/acme)
      -> got ASIA66E62075BB56274F as arn:aws:sts::111122223333:assumed-role/prod-deploy/repo:acme/api:ref:refs/heads/mai
[-] token for an audience the provider never registered (Vault)
      -> InvalidIdentityToken: Incorrect token audience
[-] forged token from attacker's own IdP
      -> InvalidIdentityToken: no OIDC provider for issuer https://evil.example
EXPLOIT SUCCEEDED (4/6 untrusted workflows got prod credentials)
```
(The session name is the first 32 characters of `sub`, which is why it's cut off.)

**The fix** (`patched/trust_policy.json`): `StringLike` → **`StringEquals`**, with both keys in one block (so both must match):
- `token.actions.githubusercontent.com:aud` = `sts.amazonaws.com`
- `token.actions.githubusercontent.com:sub` = `repo:acme/api:ref:refs/heads/main`

| Change | Stops | Why |
|---|---|---|
| `StringLike` → `StringEquals` | Wildcard over-matching | The string must be exactly this |
| Exact `sub` | Attempts 1–3 | GitHub computes `sub` from where the job runs; a workflow can't choose it |
| `aud` pinned | Attempt 4 | The provider's audience list is account-wide; the role pins its own contract |

**Real output, patched** (this Mac):
```
[-] any other repo in the org (intern's sandbox)
      -> AccessDenied: Not authorized to perform sts:AssumeRoleWithWebIdentity
[-] pull_request workflow in acme/api (PR from a fork)
      -> AccessDenied: Not authorized to perform sts:AssumeRoleWithWebIdentity
[-] unreviewed feature branch in acme/api
      -> AccessDenied: Not authorized to perform sts:AssumeRoleWithWebIdentity
[-] acme/api main, but a token minted for ANOTHER relying party (default aud https://github.com/acme)
      -> AccessDenied: Not authorized to perform sts:AssumeRoleWithWebIdentity
[-] token for an audience the provider never registered (Vault)
      -> InvalidIdentityToken: Incorrect token audience
[-] forged token from attacker's own IdP
      -> InvalidIdentityToken: no OIDC provider for issuer https://evil.example
EXPLOIT FAILED
[+] legit deploy workflow assumed role as arn:aws:sts::111122223333:assumed-role/prod-deploy/repo:acme/api:ref:refs/heads/mai
PASS
```

**Seven candidate policies compared** (from SOLUTION.md step 4; Y = gets prod credentials):

| Token | 1 no `sub` | 2 `Like repo:acme*` | 3 `Like repo:acme/*` | 4 `Like repo:acme/api:*` | 5 Eq main, no `aud` | 6 Eq main + `aud` (patched) | 7 Eq env:production + `aud` |
|---|---|---|---|---|---|---|---|
| `acme-evil/x` main (another org) | Y | Y | . | . | . | . | . |
| `acme/intern-sandbox` | Y | Y | Y | . | . | . | . |
| `acme/api` PR | Y | Y | Y | Y | . | . | . |
| `acme/api` feature/yolo | Y | Y | Y | Y | . | . | . |
| `acme/api` tag v1.2.0 | Y | Y | Y | Y | . | . | . |
| `acme/api` main, `aud`=github | Y | Y | Y | Y | Y | . | . |
| `acme/api` main (legit) | Y | Y | Y | Y | Y | Y | . |
| `acme/api` env:production | Y | Y | Y | Y | . | . | Y |

How to read it:
1. **No `sub`:** any repo on GitHub, even a stranger's. (AWS now rejects *new* GitHub OIDC trust policies with no `sub` condition, but old ones still exist.)
2. **`repo:acme*`:** missing slash, so `acme-evil` (a *different org* anyone can register) matches.
3. **`repo:acme/*`** (the lab's bug): every repo, branch, PR and tag in the org.
4. **`repo:acme/api:*`:** right repo, but every branch, PR and tag.
5. **Exact `sub`, no `aud`:** only main, but a token for another relying party still gets in.
6. **Patched:** only the real deploy.
7. **Environment pin:** only jobs in the `production` environment. The push-on-main token is **not** accepted, because environment jobs get a different `sub`. Policies 6 and 7 exclude each other.

**Branch pin vs environment pin:**

| | `ref:refs/heads/main` | `environment:production` |
|---|---|---|
| Who gets credentials | Anyone who can make a workflow run on main (push, merge, or edit `.github/workflows/` on main) | Only jobs GitHub lets into the `production` environment |
| Extra GitHub gates | Branch protection (if set up) | **Required reviewers** (a human approves each deploy), wait timers, **deployment-branch rules**, environment-scoped secrets |
| Failure mode | A merged-but-malicious step on main deploys immediately | Without a deployment-branch rule a feature branch could request the environment (reviewers still must approve) |

The **environment pin is stronger**, *if* the environment has required reviewers and a deployment-branch rule (main only). Stronger still: customize the org's `sub` template to include `job_workflow_ref`, so only one central, reviewed, reusable workflow can deploy.

**A trap: negated operators and missing claims.** In IAM, when a condition key is **missing** from the token:

| Operator | Key missing → |
|---|---|
| `StringEquals`, `StringLike` | **false** (nothing to match) |
| `StringNotEquals`, `StringNotLike` | **true** (a missing value is "not equal" to anything) |
| Any `...IfExists` variant | **true** ("check it if present, else ignore") |

So a deny-list condition like "`deployment_tier` is not `sandbox`" lets in **every token that simply lacks that claim**. Build trust conditions from **positive** matches on claims GitHub always sets (`sub`, `aud`). If you must negate, pair it with a positive match or a `"Null": {"<key>": "false"}` condition (the sim doesn't model `Null`). `sim/test_oidc_sim.py` checks each row of this table (7 unit tests).

**What it does NOT cover:**
- Anyone who can **get code to run on main** of `acme/api` can still deploy → branch protection, required reviews, CODEOWNERS on `.github/workflows/`, environment approvals.
- A **compromised third-party Action** inside the legit workflow runs *as* that workflow (e.g. `tj-actions/changed-files`, 2025) → pin Actions by commit SHA.
- Credential theft during the run → short session duration, minimal role permissions (Lab 13c), runner egress controls.
- The role's **permission policy** still matters: the trust policy decides *who*; the permission policy decides *what*.

**Detection:** CloudTrail `AssumeRoleWithWebIdentity` events for `prod-deploy` where the subject (`useridentity.username`) isn't `repo:acme/api:ref:refs/heads/main`. Also inventory every role that trusts `token.actions.githubusercontent.com` and flag `StringLike`, `*`, or a missing `sub` (Lab 13c's Terraform scanner has this rule).

**What `test.sh` checks:** (1) the 7 sim unit tests pass; (2) the exploit wins against `vulnerable/`; (3) it loses against `patched/`; (4) `--legit` (a genuine `acme/api` main token with `aud=sts.amazonaws.com`) still works against `patched/`.

**Common mistakes:** a typo in `sub` (e.g. `repo:acme/api:main`) blocks even the legit deploy; switching to the environment pin makes `--legit` fail (expected: the lab's legit token has no environment); keeping `repo:acme/api:*`; pinning `sub` but forgetting `aud`; trailing commas or comments in the JSON (IAM policies are strict JSON).

**Doing it for real (your own sandbox only):** create the provider with `aws iam create-open-id-connect-provider --url https://token.actions.githubusercontent.com --client-id-list sts.amazonaws.com` (no thumbprint needed any more); create a role with the vulnerable policy and **no permissions**; from a second repo you own, run a workflow that assumes the role and calls `aws sts get-caller-identity`. It succeeds with the vulnerable policy and fails with the patched one. Delete the role and provider afterwards.

### Lab 15c: mTLS service-to-service

[LAB.md](../modules/15-identity-at-scale/labs/mtls-service-auth/LAB.md) · [SOLUTION.md](../modules/15-identity-at-scale/labs/mtls-service-auth/SOLUTION.md) · [exploit/](../modules/15-identity-at-scale/labs/mtls-service-auth/exploit/) · ★★★☆☆ · 2 h · folder `modules/15-identity-at-scale/labs/mtls-service-auth`

**Goal.** The `ledger` service uses TLS (encrypted, and the client can check the server), but it decides who the caller is from a header the caller sets. Impersonate `billing` three ways, then fix it with mutual TLS and authorization on the verified SPIFFE ID.

**The lab PKI** (`bash pki/gen_certs.sh /tmp/pki`). All keys are EC P-256. CAs last 2 days, leaf certificates 1 day (a stand-in for SPIRE's ~1 h SVIDs).

| File | Identity (URI SAN) | Issued by | Role |
|---|---|---|---|
| `ca.crt` | `O=acme mesh CA, CN=acme mesh CA` | itself | The real mesh CA (trust domain `acme.internal`) |
| `ledger.crt` | `spiffe://acme.internal/ns/payments/sa/ledger` + `DNS:localhost`, `IP:127.0.0.1` | mesh CA | The server (EKU `serverAuth`) |
| `billing.crt` | `spiffe://acme.internal/ns/payments/sa/billing` | mesh CA | The **authorized** client (EKU `clientAuth`) |
| `frontend.crt` | `spiffe://acme.internal/ns/web/sa/frontend` | mesh CA | A genuine client that is **not** authorized |
| `rogue-ca.crt` | **same name** as the real CA | itself | The attacker's own CA |
| `rogue-billing.crt` | claims billing's SPIFFE ID | rogue CA | A fake billing cert |

Leaf certificates have `CA:FALSE` (can't sign other certs) and key usage `digitalSignature`. `openssl verify -CAfile ca.crt` says `billing.crt: OK` and `frontend.crt: OK`, but `rogue-billing.crt` fails with `error 20 ... unable to get local issuer certificate`. The two CAs have the same subject but different keys and different SHA-256 fingerprints. **Names are labels; keys are trust.**

**The bug** (`vulnerable/server.py`):
- line 42: `ctx.verify_mode = ssl.CERT_NONE`, so the server never asks for a client certificate;
- line 21: `who = self.headers.get("X-Client-Id", "")`, so identity comes from the caller;
- line 22: if `who` is in `{"billing"}`, return the balances.

**The attack, in words** (`exploit/impersonate.py`, port 20155). The exploit always verifies the *server* properly (it isn't attacking server auth). It tries three ways to be billing:
1. **No client certificate**, just the header `X-Client-Id: billing`.
2. The **rogue-CA certificate** that claims billing's SPIFFE ID, plus the header.
3. The **genuine frontend certificate** (as if stolen from the internet-facing frontend), plus the header.

A 200 response with balances is a win. `--legit` connects as the real billing with its real cert and no header.

**Real output, vulnerable** (from SOLUTION.md; on this Mac the unmodified lab couldn't get this far, see below):
```
[+] no client cert + X-Client-Id: billing: 200 {"caller": "billing", "balances": {"acct-001": 1520033, "acct-002": 98}}
[+] rogue-CA cert claiming billing SPIFFE ID: 200 {"caller": "billing", "balances": {"acct-001": 1520033, "acct-002": 98}}
[+] stolen frontend cert + X-Client-Id: billing: 200 {"caller": "billing", "balances": {"acct-001": 1520033, "acct-002": 98}}
EXPLOIT SUCCEEDED
```
All three work for the same reason: the server never even asks for a certificate, so the client certs in attempts 2 and 3 are never sent. Only the header matters. A funny side effect: the **real** billing, with its real cert but no header, gets `403 {"error": "forbidden"}`. The vulnerable server's idea of identity has nothing to do with cryptography.

**The fix** (`patched/server.py`):
1. `ALLOWED = {"spiffe://acme.internal/ns/payments/sa/billing"}` (line 20).
2. `spiffe_id()` returns the cert's `spiffe://` URI SAN only if there is **exactly one** (lines 23–25).
3. `peer = spiffe_id(self.connection.getpeercert() or {})`; allow only if `peer in ALLOWED`, else `403 forbidden for <peer>` (lines 30–33). A missing identity becomes `None`, which is never in the allowlist: **fail closed**.
4. `minimum_version = TLSv1_3` (line 50).
5. `load_verify_locations(cafile=ca.crt)`: trust **only** the mesh CA, never `load_default_certs()` (line 52).
6. `verify_mode = ssl.CERT_REQUIRED` (line 53).

**Real output, patched** (this Mac; matches SOLUTION.md):
```
[-] no client cert + X-Client-Id: billing: TLS/connection refused (SSLError: [SSL: TLSV13_ALERT_CERTIFICATE_REQUIRED] tlsv13 alert certificate requ)
[-] rogue-CA cert claiming billing SPIFFE ID: TLS/connection refused (SSLError: [SSL: TLSV1_ALERT_UNKNOWN_CA] tlsv1 alert unknown ca (_ssl.c:3043))
[-] stolen frontend cert + X-Client-Id: billing: 403 {"error": "forbidden for spiffe://acme.internal/ns/web/sa/frontend"}
EXPLOIT FAILED
[+] legit billing cert: 200 {"caller": "spiffe://acme.internal/ns/payments/sa/billing", "balances": {"acct-001": 1520033, "acct-002": 98}}
PASS
```

**Each attempt now fails at a different layer:**

| Layer | What it checks | Stops | Error seen |
|---|---|---|---|
| TLS handshake | A client cert was sent at all | 1. no cert + header | `certificate required` (TLS 1.3 alert); no HTTP request is ever processed |
| Chain validation | The cert chains to the mesh CA's **key** | 2. rogue CA, same name | `unknown ca` |
| Authorization | Verified SPIFFE ID is on the allowlist | 3. genuine frontend cert | `403 forbidden for spiffe://.../web/sa/frontend`; the header is simply ignored |

Also from SOLUTION.md: a client capped at TLS 1.2 gets `tlsv1 alert protocol version` even with the right cert. Watching the handshake with `openssl s_client -msg` shows the server's **`CertificateRequest`** (what the vulnerable server never sends), then the client's `Certificate` and `CertificateVerify` (the proof it holds the key). In TLS 1.3 everything after `ServerHello` is encrypted, so an observer can't even see which client cert was used.

**"Break it on purpose"** (LAB.md step 4): change to `CERT_OPTIONAL` and authorize anything whose certificate text contains `spiffe://acme.internal/`. Result (from SOLUTION.md):

| Attempt | Result | Why |
|---|---|---|
| 1. no cert | 403 `forbidden for None` | `CERT_OPTIONAL` lets it through the handshake. It's stopped only by luck: `getpeercert()` returns `None`, and the string `"None"` doesn't contain the trust domain. An authz check that defaults to "allow" would let it in |
| 2. rogue CA | Fails (connection reset) | Optional mode still **validates** a cert if one is sent |
| 3. frontend cert | **200, succeeds** | A genuine mesh cert contains the trust domain. "Any cert from our CA" is authentication, not authorization |

**What it does NOT cover:**
- A stolen billing **private key**: the attacker *is* billing until the cert expires → short-lived SVIDs, keys in memory or a TPM, never baked into the image.
- **Revocation**: no CRL/OCSP; meshes rely on short lifetimes instead.
- A compromised billing workload is fully authorized → per-method/path authorization, and end-user tokens on top.
- **TLS ending at a proxy** (e.g. an Envoy sidecar): the app then trusts a forwarded header (`x-forwarded-client-cert`, XFCC). That's the `X-Client-Id` bug again unless only the proxy can reach the app and the proxy strips client-sent XFCC.
- No per-path authorization yet: billing could call any future endpoint.

*Small note on the code:* `spiffe_id()` counts every URI SAN, not just `spiffe://` ones, and accepts the cert only if there is exactly one and it is a SPIFFE ID. That matches the SPIFFE spec: an X.509-SVID has exactly one URI SAN of any kind.

**Detection:** log the **verified** peer SPIFFE ID per request and alert on new caller → callee pairs that aren't in the declared service graph; count handshake failures by reason (`unknown ca`, `certificate required`, `expired`); use mesh telemetry (Istio `source_principal` / `destination_principal`) as ground truth.

**What `test.sh` checks:** needs `openssl`; makes a fresh PKI in a temp dir; starts each server on port 20155; the exploit must **succeed** against vulnerable, **fail** against patched, and `--legit` must work against patched. A `trap` cleans up even on failure.

**Result on this Mac: PASS.** Good to know: an earlier copy of `pki/gen_certs.sh` failed on newer setups with `[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: Missing Authority Key Identifier`. Why:
1. Python 3.13 and later verify certificates more strictly by default (`VERIFY_X509_STRICT`). One rule: a certificate must have an **Authority Key Identifier** (AKI) extension, which says which CA key signed it.
2. OpenSSL 3.0 added the key-identifier extensions on its own when signing with `openssl x509 -req -extfile ...`. OpenSSL 4.x does not.
3. The script now adds `subjectKeyIdentifier=hash` to the CA and `subjectKeyIdentifier=hash` + `authorityKeyIdentifier=keyid:always` to every leaf, so it works everywhere. (Module 02's TLS lab got the same fix.)

If you see `Missing Authority Key Identifier` in your own projects, this is the cause.

**Common mistakes:** a server from an earlier step still on 20155 (`Address already in use`); connecting to a name not in ledger's SAN (use `127.0.0.1`); different PKI folders passed to server and client; authorizing on "has a cert" or "contains our trust domain"; `CERT_OPTIONAL`; loading the system CA store or the rogue CA too; `-not_after` needs OpenSSL 3.4+ (stretch goal 1).

**In production** you don't run `openssl` by hand. SPIRE issues and rotates SVIDs, or Istio/Linkerd/Consul inject sidecars (or ambient ztunnel). In Istio: a `PeerAuthentication` with `mtls.mode: STRICT`, plus an `AuthorizationPolicy` on the ledger that allows only principal `cluster.local/ns/payments/sa/billing` to `GET /ledger`.

### Project 15: credbroker

[project.md](../modules/15-identity-at-scale/project.md). Build **credbroker**, a service that issues short-lived, audience-bound, sender-constrained tokens to workloads that prove who they are through the **platform**, with no static client secret anywhere.

**Must have:**
1. **Workload authentication without secrets**, from at least two sources:
   - Kubernetes projected SA tokens (validate against the cluster's OIDC discovery/JWKS: `iss`, `aud=credbroker`, `exp`, and the `kubernetes.io` claims for namespace and SA);
   - GitHub Actions OIDC tokens (`iss=https://token.actions.githubusercontent.com`, exact `sub`/`repository`/`environment`; **reject wildcards in config**).
2. **Policy file:** identity → allowed audiences, scopes, max TTL. Deny by default. Config validation rejects `*` in identity selectors.
3. **Issuance:** asymmetric signing (Ed25519 or ES256) with `kid`, a JWKS endpoint, claims `iss/sub/aud/exp/iat/nbf/jti`, and `act` when exchanging a user token (RFC 8693).
4. **DPoP** (RFC 9449): tokens carry `cnf.jkt`; a verifier library checks proofs (`htm/htu/iat/jti/ath`).
5. **Verifier library** (Python package): fixed algorithms, JWKS caching with rotation, `aud`, clock skew, DPoP, structured denial reasons.
6. **Zero-downtime key rotation:** publish the next key, switch, retire after max TTL + skew. Covered by an automated test.
7. **Audit log:** every issuance (who, which attestation, which audience, `jti`) as JSON lines.
8. **Attack test suite:** port Lab 15a/15b exploits as regression tests (expired replay, wrong audience, wildcard `sub`, `alg` confusion, forged issuer, DPoP proof replay) that must all fail.

**Should have:** Vault integration (broker dynamic DB credentials, lease ID in the audit log); Prometheus metrics (issuance rate, denials by reason, TTL distribution); a `credscan` companion (gitleaks + CI variable listing) to track the static-secret KPI.

**Stretch:** SPIFFE X.509-SVID authentication via mTLS (reuse Lab 15c); a kind + GitHub Actions demo with no secrets configured anywhere.

**Flow:** workload sends its platform token (K8s projected token, GitHub OIDC JWT, or SVID over mTLS) + a DPoP proof → credbroker (1) verifies it against the platform's cached JWKS, (2) maps it to an identity and evaluates policy, (3) signs a token with `aud`, `scope`, `cnf`, `act`, (4) writes the audit log → returns a token valid **at most 15 minutes** → the workload calls the API with `Authorization: DPoP <token>` + a proof → the API's verifier library allows or denies with a reason. APIs fetch credbroker's `/.well-known/jwks.json`.

**Milestones:** week 1 verifier library + token format + attack tests (write the exploits first, then make them fail); week 2 Kubernetes and GitHub attestation, policy engine, wildcard-rejecting config; week 3 DPoP, rotation, audit log, metrics; week 4 demo on kind + your own GitHub repo, plus a Module 01 threat model of credbroker itself (what if its signing key leaks, and how would you notice?).

**A great version has:** an attack suite that reads like a checklist of real identity bugs, each linked to its incident or RFC; signing keys in a KMS/HSM (with a local-dev fallback); a documented blast radius and HA design; a migration guide (one service from static key to credbroker in under a day) and a KPI dashboard; honest limits ("DPoP doesn't protect against malware on the workload host").

**Interview pitch:** *"I built a token broker that lets services and CI authenticate with platform identity instead of stored secrets. Tokens live 15 minutes, are audience-bound and DPoP-bound, and the regression suite replays the classic attacks (expired replay, wrong audience, wildcard OIDC `sub`, alg confusion) against every build."* Be ready to discuss: why `aud`/`iss` checks matter (Storm-0558), asymmetric vs HMAC, how DPoP stops replay, zero-downtime rotation, the broker as an availability dependency (caching, TTL vs outage tolerance), clock skew, the cost of a `jti` cache, and why you didn't build your own PKI (use SPIRE or the mesh CA).

---

## 5. Commands to remember

| Command | What it does | Where to run it |
|---|---|---|
| `bash test.sh` (in a lab folder) | Runs that lab's full check | Mac or `lab` VM (15c: `lab` VM, or see the fix above) |
| `bash scripts/test-labs.sh 15` / `make test-labs M=15` | Runs all three Module 15 labs | Mac or `lab` VM, repo root |
| `git log -p --all` | Every added and removed line in all history (how leaked keys are found) | Anywhere, on your own repos |
| `gitleaks detect --source . --log-opts="--all" -v` | Secret scan of one repo's full history | Mac or `lab` VM |
| `trufflehog github --org=<org> --only-verified` | Org-wide scan, live credentials only | Mac or `lab` VM, your own org |
| `trufflehog filesystem ~/ --only-verified` | Scan your own laptop | Your own machine |
| `git filter-repo` | Rewrite history to purge a secret (hygiene only; **revoke first**) | Anywhere |
| `openssl x509 -in cert.crt -noout -text` | Read every certificate field (URI SAN, EKU, issuer, key identifiers) | Anywhere |
| `openssl x509 -in ca.crt -noout -subject -fingerprint -sha256` | Show a CA's name and fingerprint (same name ≠ same CA) | Anywhere |
| `openssl verify -CAfile ca.crt leaf.crt` | Check a chain against one CA | Anywhere |
| `openssl s_client -connect 127.0.0.1:20155 -CAfile ca.crt -cert billing.crt -key billing.key -msg` | Watch an mTLS handshake message by message | Mac or `lab` VM, lab running |
| `vault secrets enable database` | Turn on dynamic DB secrets | Vault sandbox |
| `vault write -f database/rotate-root/<name>` | Vault rotates its DB admin password so no human knows it | Vault sandbox |
| `vault read database/creds/<role>` | Get a fresh, leased DB user | Vault sandbox |
| `vault lease revoke [-prefix] <path>` | Kill one credential, or all of a role | Vault sandbox |
| `aws sts assume-role --duration-seconds 900` | Short-lived (15 min) role credentials instead of user keys | AWS sandbox |
| `aws iam generate-credential-report` | Find old IAM user access keys | AWS sandbox |
| `aws iam create-open-id-connect-provider --url https://token.actions.githubusercontent.com --client-id-list sts.amazonaws.com` | Register GitHub's OIDC provider | AWS sandbox |
| `aws sts get-caller-identity` | Show who you are right now | Anywhere with AWS credentials |
| `spire-server entry create -spiffeID <id> -parentID <node> -selector k8s:ns:payments -selector k8s:sa:billing` | Register a workload identity in SPIRE | SPIRE sandbox |
| `spire-agent api fetch x509` | Fetch the current X.509-SVID | SPIRE node |
| `istioctl install --set profile=minimal -y` | Install Istio in a throwaway cluster | kind cluster |

---

## 6. Defense in depth

| Control | Layer | Stops | Does NOT stop |
|---|---|---|---|
| Phishing-resistant MFA (FIDO2/passkeys) | Workforce authN | Credential phishing, OTP relay, MFA fatigue, SIM swap | Session-token theft after login; help-desk resets |
| Device trust (hardware-backed device identity, posture) | Workforce authN | Logins from unmanaged or attacker devices; some session replay, with binding | Malware on a trusted device acting as the user |
| Access proxy / per-request policy (BeyondCorp) | Network/app | Trust based on network location; lateral access to internal apps | App-level authZ bugs; hacked app servers talking to each other |
| SCIM + SSO-only + session revocation on leave | Lifecycle | Orphaned accounts, ex-employee access | Tokens/keys outside the IdP's reach unless explicitly revoked |
| Workload identity (SPIFFE, IRSA/Pod Identity, WIF) | Workload authN | Static secrets in code/env/CI; secret-zero bootstrapping | Over-broad trust conditions; node compromise |
| Exact-match OIDC trust (`sub`, `aud`) | Federation | Other repos/branches/PRs/relying parties assuming roles | Compromise of the trusted repo/branch/workflow or its Actions |
| Short-lived, audience-bound tokens | Credential | Replay after expiry; cross-service replay; blast radius of a leaked key | Replay within the TTL (needs DPoP/mTLS binding); a compromised issuer |
| Vault dynamic secrets + leases | Secrets | Shared static DB passwords; slow revocation; no attribution | A compromised workload using its own live credential |
| Secret scanning (pre-commit, CI, push protection, history) | Detection/prevention | Secrets reaching git; finds old leaks | Secrets where scanners don't look; it doesn't revoke for you |
| JIT/PAM with approvals and session recording | Privileged access | Standing admin abuse; unattributed admin actions | A compromised approver; abuse inside an approved window |
| Break-glass with sealed creds + alert on use | Resilience | Lockout during an IdP outage, without a permanent backdoor | An insider with access to the seal |
| mTLS + identity-based authZ | Service-to-service | Spoofed callers, header-asserted identity, rogue CAs, network-position trust | Compromised authorized workloads; end-user authZ |

---

## 7. Common mistakes

1. **Treating SSO as done** while apps keep local passwords, PATs and API keys that outlive the employee. SSO only controls new logins.
2. **Push or SMS MFA for admins**, and help-desk resets with no extra verification. Both are how Uber and MGM were breached.
3. **Wildcard trust conditions** in OIDC federation (`repo:org/*`, `system:serviceaccount:*:*`), **no `sub`** at all, or not checking `aud`. Genuine tokens from places you never meant to trust get in.
4. **"We rotated the key by deleting it from the repo."** Git history, forks and scraper bots keep it. **Revoke first**, then clean history.
5. **Long-lived "short-lived" tokens:** 30-day JWTs, 768 h Vault TTLs. That's a static secret with extra steps.
6. **Not validating `aud`/`iss`** on JWTs, and reading `alg` from the token header. Leads to cross-app replay, cross-tenant tokens, and `alg: none` forgeries.
7. **HMAC-signed tokens shared across many services.** Any service holding the key can mint tokens for all the others.
8. **Secret zero in an env var** to fetch the other secrets from Vault. You've just moved the static secret.
9. **mTLS that trusts the system CA store**, or any cert from the mesh CA, with no per-identity authorization; **permissive mode forever**.
10. **Identity from headers** (`X-User`, `X-Client-Id`) set by callers, rather than by a trusted proxy that strips client-supplied copies.
11. **Break-glass accounts used day-to-day**, with no alerts or rotation. They become the easiest way in.
12. **CI with `id-token: write` on every job** and unpinned third-party Actions. Any compromised step gets deploy credentials.

---

## 8. Interview questions, with short answers

**1. Define zero trust. What does a zero-trust access decision consider?**
No implicit trust from network location. Each request is authenticated and authorized at a policy enforcement point, using a decision based on the subject's identity (user or workload) and how strongly it was proven, device identity and posture, the resource's sensitivity, and context (time, location, risk). Least privilege, continuous re-evaluation, full logging. NIST SP 800-207 calls the parts Policy Engine/Administrator (PDP) and enforcement points (PEP). BeyondCorp is Google's implementation: device certificates, a central IdP, an internet-facing access proxy, per-request access control.

**2. Compare SAML and OIDC. What's a classic bug in each?**
SAML 2.0: XML assertions signed with XML-DSig, delivered through the browser (POST binding) to the SP's ACS URL; mostly enterprise SSO. Classic bug: XML Signature Wrapping (the SP verifies the signed assertion but reads the identity from an injected unsigned one); also Golden SAML if the IdP key is stolen. OIDC: JSON/JWT `id_token`s from OAuth 2.0 flows (code + PKCE), verified with JWKS. Classic bugs: not checking `aud`, trusting the header's `alg` (`none`, or HS/RS confusion), not checking `iss` in multi-tenant IdPs, missing `nonce`/`state`.

**3. What is SCIM, and why isn't SSO enough for offboarding?**
SCIM 2.0 (RFC 7643/7644) is a REST standard for the IdP to create, update and deactivate accounts in apps. SSO only controls new logins through the IdP. It doesn't remove app-local accounts or passwords, API keys, PATs, OAuth refresh tokens or existing sessions. You need SCIM deprovisioning plus explicit token revocation. And the SCIM bearer token itself can create admins, so protect it.

**4. Explain workload identity and the "secret zero" problem.**
A workload needs a first credential to fetch its other secrets; storing it anywhere just moves the problem. Workload identity has the **platform attest** the workload and issue a short-lived credential: cloud instance identity documents, Kubernetes projected SA tokens, CI OIDC tokens, or SPIRE node + workload attestation issuing SVIDs. Downstream systems (STS, Vault, other services) verify the platform's signature and the claims, so there's no long-lived secret to steal.

**5. What are SPIFFE and SPIRE?**
SPIFFE is the standard: SPIFFE ID URIs (`spiffe://trust-domain/path`), SVIDs (an X.509 cert with exactly one URI SAN, or a JWT), the Workload API (a local Unix socket to fetch SVIDs and bundles), and bundle federation between trust domains. SPIRE is the reference implementation: a server with registration entries and a CA, and an agent per node that attests the node (AWS IID, K8s PSAT, TPM), then attests workloads through kernel-observed selectors (namespace/SA, Unix UID, Docker labels), and issues and rotates short-lived SVIDs.

**6. How does GitHub Actions → AWS OIDC federation work, and which misconfigurations matter?**
The job asks GitHub for a JWT with `aud=sts.amazonaws.com`. It carries `sub` (e.g. `repo:org/repo:ref:refs/heads/main`, `:environment:prod` or `:pull_request`), `repository`, `ref`, `job_workflow_ref`, etc. The job calls `AssumeRoleWithWebIdentity`; STS verifies the signature against the registered provider, checks issuer, expiry and that `aud` is a registered client ID, then evaluates the trust policy. Misconfigurations: no `sub` condition (any repo in the world), `repo:org/*` (any repo, branch or PR in the org), `repo:org*` (other orgs), no `aud` pin. Fix with `StringEquals` on the exact repo + environment (with required reviewers) or branch, plus `aud`; pin Actions by SHA; least-privilege role.

**7. Why are short-lived credentials better, and what problems remain?**
They shrink a leak's usable window from forever to minutes or hours, make revocation mostly unnecessary, force automated issuance (so you know every consumer), and usually carry scope. Remaining: bearer replay within the lifetime (fix with DPoP or mTLS-bound tokens), compromise of the issuer or its keys (HSMs, rotation, alert on tokens with no issuance log), clock skew, dependence on the issuer being up, and the long-lived credential used to *get* the short-lived ones (secret zero).

**8. How do Vault dynamic database secrets work, and what do you gain?**
Vault holds a privileged DB connection. When an authenticated workload reads `database/creds/<role>`, Vault runs the role's creation SQL to make a unique user with a random password and an expiry, and returns it with a lease (TTL, renewable up to `max_ttl`). At expiry or revocation Vault drops the user; revoking by prefix kills a whole role at once. Gains: per-consumer credentials (attribution in DB logs), automatic expiry, fast mass revocation, no human seeing production passwords, and Vault rotating its own root credential.

**9. A static API key was committed to a public repo 10 minutes ago and force-pushed away. What do you do?**
Assume it's compromised: bots scrape public pushes within seconds, and force-push doesn't remove it from forks, caches or event feeds. **Revoke or rotate it now** at the provider. Check the provider's logs for use since the push, especially from unknown IPs. Update every legitimate consumer (this is why an inventory matters). Then clean history (`git filter-repo`, and ask GitHub support to purge cached views), add pre-commit and CI scanning plus push protection, and ideally replace the key with a short-lived or federated credential.

**10. How do you design break-glass access?**
A few emergency accounts that don't depend on the systems that might be down (SSO, the PAM broker). Hardware MFA, sealed or split credentials (two-person rule), excluded from conditional access only as much as strictly needed, and an **alert on every use** to security and on-call. Use requires a ticket and is followed by rotation and review. Test quarterly. Never use them for routine work.

**11. What's JIT access, and how do you stop it becoming a rubber stamp?**
Time-bound elevation granted on request with justification and approval, expiring automatically, with sessions logged and recorded. Keep it meaningful: tier by sensitivity (low risk: self-approve with justification and auto-expiry; high risk: approval by a peer outside the requester's chain plus MFA step-up), short durations, alerts on unusual patterns (repeated or off-hours elevations), periodic reviews, and treat the broker as tier 0.

**12. Why is FIDO2/WebAuthn phishing-resistant while TOTP isn't?**
With TOTP the user types a code that any site can collect and relay in real time (Evilginx); nothing ties it to the site. With WebAuthn the browser passes the **origin** to the authenticator, the credential is scoped to the relying-party ID, and the signed assertion includes the origin and a server challenge. A phishing domain can't trigger the right credential, and a relayed challenge produces a signature for the wrong origin, which fails. There's also no shared secret to steal: the private key never leaves the authenticator.

**13. What does mTLS prove and not prove? How should a service authorize mTLS clients?**
It proves the client holds the private key for a cert that chains to a CA you trust; with SPIFFE, "this is workload X", if issuance is sound. It doesn't prove the workload is uncompromised, doesn't identify the end user, and doesn't authorize anything by itself. Authorize by extracting the verified SPIFFE ID (URI SAN) and checking it against an explicit per-endpoint allowlist. Never accept "any cert from our CA" or identity from headers (unless a trusted proxy sets them and strips client copies). Trust only the mesh CA, and use short-lived, auto-rotated certs.

**14. Walk through Storm-0558 and its lesson for token validation.**
In 2023 a China-based actor used a Microsoft consumer-account (MSA) signing key to forge tokens accepted by enterprise Exchange Online/OWA, and read government email. The key's theft was first attributed to a crash dump that reached a debugging environment (in 2024 Microsoft said it had not found such a crash dump, so the exact path is unconfirmed). The validation flaw: libraries didn't enforce that consumer keys couldn't sign enterprise tokens. Lessons: scope signing keys; validators must enforce issuer ↔ key ↔ audience binding, not just "signed by one of the provider's keys"; keep keys in HSMs, out of crash dumps and debug environments; give customers logs to spot forged tokens (a customer using premium audit logs found the intrusion first).

**15. What's secret sprawl, and how would you reduce it over a year?**
The uncontrolled spread of credentials across code, history, CI, images, configs, wikis, chat and laptops. Plan: (1) measure: scan all repos' full history, CI variables, images and wikis, and check which findings are live; (2) stop the bleeding: pre-commit hooks, CI scanning, push protection, image scanning; (3) revoke and rotate live findings; (4) eliminate whole classes: federation for CI and cloud, workload identity for services, Vault dynamic secrets for databases, short-lived certs; (5) centralize the rest in a secret manager with owners and rotation dates; (6) report the number of static secrets and their median age as a KPI.

**16. How should an identity proxy pass the user's identity to backend services safely?**
Forward a **signed** assertion (a short-lived JWT with `aud` = that backend, like Google IAP's `x-goog-iap-jwt-assertion`), not a plain `X-User` header. The backend verifies signature, `aud`, `iss` and `exp`. Plain headers are acceptable only if the backend is reachable **only** through the proxy (enforced by mTLS or network policy) and the proxy strips client-supplied copies. Otherwise anyone who can reach the backend directly can claim to be anyone.

---

## 9. If you remember nothing else

1. **Identity is the new perimeter.** Never trust a request because of the network it came from. Check who, how strongly, from which device, on every request.
2. **Every token check needs the full set:** signature with an algorithm *you* chose, exact `iss`, `aud` = me, `exp` (small skew), and `nonce` for logins. Skipping `aud` or `iss` is how tokens get replayed across apps and tenants.
3. **Short-lived + audience-bound beats rotation.** A token that dies in minutes and works at one service turns most leaks into non-events. Bearer replay inside the TTL needs DPoP or mTLS binding.
4. **Deleting a key from git doesn't un-leak it.** Revoke first. Scan full history.
5. **Wildcards in trust policies are open doors.** Use `StringEquals` on the exact `sub` and `aud`. `repo:acme/*` lets in every repo, branch and PR; `repo:acme*` lets in other orgs; negated operators let in tokens that lack the claim.
6. **Kill secret zero with workload identity.** Let the platform (Kubernetes, cloud, CI, SPIRE) vouch for the workload and issue short-lived credentials; use Vault dynamic secrets for databases.
7. **mTLS authenticates; you still have to authorize.** Require client certs, trust only the mesh CA (keys, not names), and allowlist exact SPIFFE IDs. Never take identity from a header.
8. **Phishing-resistant MFA and no standing admin** are the biggest wins. Push, SMS and help-desk resets are where real breaches start; JIT with real approval, and break-glass that alerts on every use.
9. **Offboarding needs SCIM plus token revocation.** SSO alone leaves local accounts, PATs and API keys alive.
10. **Think in chains.** For any breach, name the cheapest control that breaks each link, and the signal that would have caught it.
