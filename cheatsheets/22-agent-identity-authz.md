# Module 22 cheat sheet: Agent identity, delegation and authorization

> Plain-English notes for [Module 22](../modules/22-agent-identity-authz/README.md). Read this when you don't have time to reread the module, or when you've forgotten everything. Every important idea, standard, number and lab answer is here, explained simply.
>
> **Spoiler note:** the lab answers (part 4) are written out in full. Attack steps are described in words only. For the exact commands and code, use each lab's `SOLUTION.md` and `exploit/` folder (linked in part 4).

**Contents**

1. [What this module is about](#1-what-this-module-is-about)
2. [Key terms](#2-key-terms)
3. [Topic by topic](#3-topic-by-topic)
   - [Mental model: three parties, one action (README §1)](#31-mental-model-three-parties-one-action-readme-1)
   - [Agent (workload) identity (§2)](#32-agent-workload-identity-readme-2)
   - [OAuth building blocks for agents (§3)](#33-oauth-building-blocks-for-agents-readme-3)
   - [Lab 22.1 in the README: from "agent uses my token" to token exchange (§4)](#34-lab-221-in-the-readme-from-agent-uses-my-token-to-token-exchange-readme-4)
   - [MCP authorization and token passthrough (§5)](#35-mcp-authorization-and-token-passthrough-readme-5)
   - [Authorization models for agent actions (§6)](#36-authorization-models-for-agent-actions-readme-6)
   - [Long-running, asynchronous and multi-agent delegation (§7)](#37-long-running-asynchronous-and-multi-agent-delegation-readme-7)
   - [Attributable, tamper-evident audit (§8)](#38-attributable-tamper-evident-audit-readme-8)
   - [Secrets and credentials in agent systems (§9)](#39-secrets-and-credentials-in-agent-systems-readme-9)
   - [Case studies (§10)](#310-case-studies-readme-10)
   - [Further reading and ethics](#311-further-reading-and-ethics)
4. [Labs, with full answers](#4-labs-with-full-answers)
5. [Commands to remember](#5-commands-to-remember)
6. [Defense in depth](#6-defense-in-depth)
7. [Common mistakes](#7-common-mistakes)
8. [Interview questions, with short answers](#8-interview-questions-with-short-answers)
9. [If you remember nothing else](#9-if-you-remember-nothing-else)

---

## 1. What this module is about

An AI agent takes actions: it reads files, sends email, deletes records. When something goes wrong, the first question is **"who did this?"** The user who asked? The agent? The model vendor? The service account in the config file? Most agent setups can't answer, because the agent either **holds the user's own token** (so it looks exactly like the user) or uses **one shared, over-powered service account**.

This module applies identity and access management (Modules 09 and 15) to agents. The agent gets **its own identity**. It gets a **separate, weaker token** that names both the user and the agent (RFC 8693 token exchange). Tokens are locked to one service (audience) and cut down to what the task needs (down-scoped). MCP servers must never forward a user's token onward. And the audit log must record who really acted, in a way an attacker can't quietly rewrite.

> **The one big idea:** the agent is the part of the system most likely to be tricked (by prompt injection), so it should hold the **weakest** tokens in the system: narrow scope, one audience, minutes of lifetime, ideally bound to its own key. And every service must be able to tell "Alice did this" apart from "an agent did this for Alice".

**Before this module:** Module 09 (OAuth 2.0 / OIDC, JWT checks, sessions), Module 15 (identity at scale, workload identity), Module 21 (tool harness, policy engine), Module 05 (HMAC and signatures, for the audit lab). Python 3.10+, standard library only. The labs use **HS256** JWTs (one shared secret) to stay simple; real systems use asymmetric keys published as a JWKS.

**After this module you should be able to:**
- Explain **impersonation vs delegation**, and why agents need delegation (`sub` = user, `act` = agent).
- Build RFC 8693 **token exchange** with `may_act` consent, per-agent scope ceilings, audience restriction (RFC 8707) and short lifetimes.
- **Exploit** an agent that forwards the user's full-power token, and an MCP proxy that passes tokens through without audience checks; then **patch** both.
- Describe **MCP authorization**: OAuth 2.1, Protected Resource Metadata (RFC 9728), PKCE, the `resource` parameter, the client registration options, and the ban on token passthrough.
- Design agent authorization as **user ∩ agent ∩ task**, with policy as code (OPA/Rego, Cedar) or relationship-based access control (Zanzibar/OpenFGA).
- Build an **attributable, tamper-evident audit trail** (HMAC hash chain plus an external witness) and say where it stops being enough (transparency logs, WORM storage).
- Handle **long-running and async agents**: refresh, consent revocation, out-of-band approval (CIBA), step-up.

---

## 2. Key terms

| Term | Plain meaning |
|---|---|
| **Principal** | Anyone or anything the system can name and give permissions to: a person, a service, an agent. |
| **Agent (AI)** | A program driven by a language model that plans and takes actions through tools, in a loop. |
| **Prompt injection** | Text hidden in content the agent reads (a document, a web page) that tricks the model into doing something the user never asked for. "Indirect" injection means it arrives through data, not from the user. |
| **Impersonation** | The agent uses a credential that makes it look exactly like the user (the user's token or cookie). Nobody can tell the two apart. |
| **Delegation** | The user lets the agent act **for** them, and the token says so: it names both. Ideally the agent gets less power than the user. |
| **Workload identity** | A cryptographic identity for software (not a human), issued to a specific running program instead of a static secret. |
| **Non-human identity (NHI)** | Service accounts, API keys, workload and agent identities. They need owners and lifecycle just like people do. |
| **OAuth** | The standard way to let one program get limited access to an API on a user's behalf, using **access tokens**. OAuth 2.1 is the cleaned-up version (PKCE required, no implicit flow). |
| **Access token** | The thing a client shows an API to prove it may do something. Usually short-lived and scoped. |
| **Bearer token** | A token that works for **whoever holds it**, like cash. Steal it and you can use it. |
| **JWT** | JSON Web Token: `header.payload.signature`, each part base64url-encoded. The payload holds **claims**. |
| **Claim** | One field inside a token, such as `sub` or `exp`. |
| **`iss`** | Issuer: who minted the token. |
| **`sub`** | Subject: on whose behalf the token works (the user). |
| **`aud`** | Audience: **which service** the token is meant for. Every service must check that it's itself. |
| **`scope`** | Space-separated list of permissions, e.g. `docs:read`. Coarse. |
| **`exp` / `iat` / `nbf`** | Expires at / issued at / not valid before. Unix timestamps in seconds. |
| **`jti`** | A unique ID for this token. Used for replay detection and audit. |
| **`act`** | Actor claim (RFC 8693): who **is** acting right now for the subject. Nested `act` objects form a delegation chain; the outermost one is the current actor. |
| **`may_act`** | A claim in the **user's** token listing who is **allowed** to act for them. It's the machine-readable record of consent. |
| **`azp`** | Authorized party: **which client** obtained the token. In RFC 9068 tokens the equivalent claim is `client_id`. |
| **`cnf`** | Confirmation claim: ties a token to a key (for DPoP, `cnf.jkt` = the key's thumbprint). |
| **STS** | Security Token Service: the server that swaps one token for another, applying policy. Here, the token exchange endpoint. |
| **Token exchange (RFC 8693)** | Trading a user token plus an agent credential for a new, narrower token that names both. |
| **Subject token / actor token** | In token exchange: the user's token (who the work is **for**) and the agent's own credential (who is **doing** the work). |
| **Down-scoping** | Issuing a token with fewer permissions than the one you started from. |
| **Scope ceiling** | The most an agent may **ever** get, registered for that agent. Like an IAM permission boundary. |
| **Resource indicator (RFC 8707)** | The `resource=` parameter a client sends so the token is minted for one specific audience. |
| **Resource server (RS)** | The API that holds the data and checks tokens. |
| **Authorization server (AS) / IdP** | The server that logs users in and issues tokens. IdP = identity provider. |
| **DPoP (RFC 9449)** | Demonstrating Proof of Possession: binds a token to a key pair the client holds, so a stolen token is useless without the private key. |
| **Sender-constrained token** | Any token bound to the holder's key (DPoP or mTLS) so it isn't a pure bearer token. |
| **mTLS** | Mutual TLS: both sides present certificates. RFC 8705 lets tokens be bound to the client certificate. |
| **SPIFFE / SPIRE / SVID** | A standard (and its implementation) for workload identity. An SVID is the short-lived certificate or JWT a workload gets after **attestation** (proving what it is: image digest, Kubernetes service account). |
| **`private_key_jwt` (RFC 7523)** | A client proves who it is by signing a short JWT with its private key, instead of sending a shared secret. |
| **PKCE (RFC 7636)** | Proof Key for Code Exchange: ties an OAuth authorization code to the client that asked for it, so an intercepted code is useless. |
| **RAR (RFC 9396)** | Rich Authorization Requests: structured, fine-grained permissions in `authorization_details` (e.g. "this folder, read only") instead of coarse scopes. |
| **CIBA** | Client-Initiated Backchannel Authentication (OpenID): the agent asks, the user approves on another device (their phone). |
| **Step-up (RFC 9470)** | The API demands a stronger or fresher login (e.g. MFA) for one sensitive action. |
| **MCP** | Model Context Protocol: an open protocol (JSON-RPC based) for connecting LLM apps to tools and data. A **remote** MCP server runs over HTTP; a **local** one runs over stdio on your machine. |
| **Token passthrough** | A middle service forwarding the token it received to the next service. Forbidden by the MCP spec. |
| **Confused deputy** | A privileged component tricked into using its own authority for an attacker. |
| **Protected Resource Metadata (RFC 9728)** | A JSON document at `/.well-known/oauth-protected-resource` where an API says which authorization servers and scopes it uses. |
| **DCR (RFC 7591)** | Dynamic Client Registration: a client registers itself with the AS by POSTing its details and gets a `client_id`. |
| **Policy as code** | Authorization rules written, tested and deployed as code. **OPA/Rego** and **Cedar** are two engines. |
| **ReBAC** | Relationship-Based Access Control: "is there a relationship path from this user to this object?" (Google Zanzibar, OpenFGA, SpiceDB). |
| **Macaroon / Biscuit** | Tokens the **holder** can narrow further (add "caveats") without asking the issuer. Good for passing to sub-agents. |
| **Hash chain** | Each log entry includes the hash of the previous one, so changing an entry breaks every link after it. |
| **HMAC** | A keyed hash. Without the key you can't produce a valid value. |
| **Witness / anchor** | A copy of the log's latest head (sequence number + MAC) kept somewhere the log writer can't rewrite. |
| **WORM** | Write Once, Read Many storage (e.g. S3 Object Lock in compliance mode). Can't be edited or deleted for a set period. |
| **Transparency log / Merkle tree** | An append-only log built as a hash tree (Certificate Transparency, Sigstore Rekor, Trillian), with cheap proofs that an entry is included and that the log only grew. |
| **Non-repudiation** | Being able to prove to an outsider who wrote something. HMAC can't give this (anyone with the key could have written it); signatures can. |
| **TTL** | Time to live: how long a token is valid. |
| **BFF** | Backend for frontend: a server-side component that holds the user's tokens so the browser (or the agent) doesn't. |
| **MockLLM** | The book's fake model (`shared/llm.py`). It obeys any tool-call instruction it finds anywhere in its context, on purpose, so attacks are repeatable and defenses must live outside the model. |

---

## 3. Topic by topic

### 3.1 Mental model: three parties, one action (README §1)

**What it is.** Every agent action involves three parties:

| Party | Example | Role |
|---|---|---|
| **User** | alice | The human. Owns the data, gives consent. |
| **Agent** | `agent:summarizer` | Software acting for Alice. **Can be hijacked by prompt injection at any time.** |
| **Resource** | `docs-api` | The API. Checks access on every request. |

Analogy: Alice hires a courier to collect a parcel. **Impersonation** is giving the courier her passport: the counter clerk thinks it's Alice and lets the courier do anything Alice could. **Delegation** is giving the courier a signed note: "This courier may collect parcel #42 for me, today only." The clerk sees both names and the limits.

**The two ways an agent can get a token:**

| | Impersonation (bad) | Delegation (good) |
|---|---|---|
| How | Agent uses Alice's own token | Agent swaps Alice's token plus **its own credential** at the STS for a new token |
| Scope | `docs:*` (everything) | `docs:read` |
| Audience | any (`*`) | `docs-api` only |
| Lifetime | 1 hour | 5 minutes |
| What the API sees | `sub=alice` (can't tell Alice from the agent) | `sub=alice, act.sub=agent:summarizer` |
| What policy can say | nothing agent-specific | "agents may read but not delete" |
| What the log says | "alice did it" | "agent:summarizer did it for alice" |

**Three ideas to keep:**
1. **The agent is a separate principal.** It needs its own identity, not a copy of the user's.
2. **Effective permission = the intersection** of what the user can do, what this agent may ever do, and what this task needs.
3. **The agent is the most likely part to be compromised.** So its tokens should be the least valuable: narrow scope, one audience, minutes long, bound to the agent's key if possible.

> **Interview tip (one sentence that covers most questions):** "Agents should never hold a token more powerful than the task needs, and the resource server should always be able to tell a user's direct action from an agent acting for that user."

---

### 3.2 Agent (workload) identity (README §2)

**What it is.** Before you can delegate **to** an agent, the agent has to prove **who it is**. Like a courier company's staff badge: you need to know which courier showed up before you hand them anything.

**How an agent can prove identity, worst to best:**

| Mechanism | How it proves identity | Notes |
|---|---|---|
| **Static client secret / API key** | A shared secret in config | The default and the **worst**: long-lived, copyable, often ends up in prompts and logs |
| **OAuth client with `private_key_jwt`** (RFC 7523) | Signs a short assertion with its private key | The key can live in a KMS or HSM, so it's never copied around |
| **mTLS client certificates** (RFC 8705) | TLS client authentication; tokens can be bound to the cert | Strong; more operational work (issuing, rotating certs) |
| **SPIFFE/SPIRE** | Short-lived X.509 or JWT **SVIDs**, issued only after **attestation** (Kubernetes service account, node, process) | The standard for workload identity in service meshes |
| **Cloud workload identity** | Tokens from GCP/AWS/Azure metadata services; workload identity federation | Good inside one cloud; federation crosses clouds |
| **Vendor agent identity products** | Directory entries for agents, with owners and lifecycle | An active product area since 2025; judge them against the rules below |

**Rules specific to agents:**
- **One identity per agent, not per platform.** "The AI platform" isn't something you can write a policy for. `agent:invoice-summarizer@finance` is.
- **Every agent identity has an owner** (a team, an on-call rota), plus inventory and lifecycle: creation, rotation, decommissioning. *Agent sprawl is the next service-account sprawl.*
- **Credentials never go in the model's context.** The harness (the code around the model) holds them. The model only sees tool names.
- **Attestation where possible.** The credential is issued to a specific workload (image digest, Kubernetes service account), so stealing a config file isn't enough.

**How it breaks.** A static key in an env var or config file gets copied into a prompt, a log or a crash dump, and works from anywhere, forever. A platform-wide identity means one injected session can reach everything.

**What the fix does NOT cover.** Strong identity proves **which** agent is calling. It doesn't stop a **legitimately authenticated agent that has been injected** from misusing its own permissions. That's what scopes, ceilings and policy are for.

**Detection.** Inventory reports: agent identities with no owner, no recent use, or keys older than your rotation period.

---

### 3.3 OAuth building blocks for agents (README §3)

**The standards you need, and what each one gives an agent:**

| Spec | What it gives agents |
|---|---|
| **OAuth 2.1** (draft) / RFC 6749 + **PKCE** (RFC 7636) | User consent through the authorization-code flow. PKCE stops code interception. PKCE is **mandatory** in OAuth 2.1 |
| **RFC 8693 Token Exchange** | Trade a subject token (user) + actor token (agent) for a new token with an `act` claim; narrow the scope and change the audience |
| **RFC 8707 Resource Indicators** | The `resource=` parameter, so a token is minted for **one** audience |
| **RFC 9068 JWT Access Token profile** | Standard claims (`aud`, `scope`, `client_id`, `sub`) so APIs validate tokens the same way; header `typ: at+jwt` |
| **RFC 9449 DPoP** | Sender-constrained tokens: a stolen token is useless without the agent's private key |
| **RFC 9396 Rich Authorization Requests** | Fine-grained `authorization_details` ("transfer up to €50 to IBAN X") instead of coarse scopes |
| **RFC 9728 Protected Resource Metadata** | An API advertises its authorization servers and scopes (MCP uses this) |
| **RFC 8414** AS Metadata, **RFC 7591** Dynamic Client Registration | Discovery and registration for clients that don't know the AS in advance (MCP) |
| **OpenID CIBA** | Out-of-band approval: the agent asks, the user approves on their phone |
| **RFC 9470 Step-up Authentication Challenge** | The API demands stronger or fresher login for sensitive operations |
| **Transaction Tokens** (IETF OAuth WG draft) | Short-lived tokens that carry user and workload context through internal call chains |

#### RFC 8693 token exchange in detail (§3.1)

**What it is.** A swap desk. You hand over Alice's badge and your own staff ID, say what you need it for, and get back a visitor pass that names you both and only opens one door for five minutes.

**The request.** The agent (or the orchestrator acting for it) sends a form POST to the STS `/token` endpoint with:

| Field | Value | Meaning |
|---|---|---|
| `grant_type` | `urn:ietf:params:oauth:grant-type:token-exchange` | "This is a token exchange" |
| `subject_token` | Alice's token | Who the work is **for** |
| `subject_token_type` | `urn:ietf:params:oauth:token-type:access_token` | What kind of token that is |
| `actor_token` | The agent's own credential | Who is **doing** the work |
| `actor_token_type` | `urn:ietf:params:oauth:token-type:jwt` | What kind of credential that is |
| `resource` | `https://docs-api.example` | The audience (RFC 8707) |
| `scope` | `docs:read` | What it asks for (the narrowed scope) |

**The response token's claims** (README example): `iss: idp`, `sub: alice`, `act: {sub: agent:summarizer}`, `aud: docs-api`, `scope: docs:read`, `exp: 1767225900`, `jti: 9f2c...`.

**`act` vs `may_act`:**
- `act` is in the **issued** token: who **is** acting. Nested `act` claims record a chain: `act: {sub: agent-B, act: {sub: agent-A}}` means agent-B is acting now, on behalf of agent-A, on behalf of the user. **The outermost one is the current actor.**
- `may_act` is in the **subject (user's) token**: who is **allowed** to act. That's how Alice's consent to one specific agent is written down.

**What the STS must check, in order:**
1. The subject token is valid (signature, issuer, expiry).
2. The actor is authenticated (it really is that agent).
3. The actor is listed in `may_act` (Alice delegated to **this** agent).
4. Requested scope ⊆ (user's scopes ∩ agent's ceiling).
5. The audience is one this agent may get tokens for.
6. TTL is capped.

**How it breaks.** Skip step 3 and any agent can act for any user. Use union instead of intersection in step 4 and the agent gets everything. Skip step 5 and an agent can get tokens for services it has no business calling.

#### Sender-constrained tokens with DPoP (§3.2)

**What it is.** A bearer token is like cash: whoever holds it can spend it. A DPoP-bound token is like a cheque made out to one person: useless unless you can also prove you're that person (by signing with their private key).

**Why agents especially.** Agents are exactly where tokens leak from. The token sits in process memory **next to a model that can be talked into printing things**, and in tool logs, crash dumps and traces.

**How it works, step by step:**
1. The agent has a key pair (ES256). The private key stays in memory, a KMS, or a TPM.
2. When asking for a token, the agent sends a `DPoP:` header: a small JWT signed by its key, containing `htm` (HTTP method, e.g. `POST`), `htu` (the URL), `iat` and a unique `jti`.
3. The AS issues an access token with `"cnf": {"jkt": "<SHA-256 thumbprint of the agent's public key>"}`.
4. On **every** API call, the agent sends `Authorization: DPoP <access token>` plus a **fresh** `DPoP:` proof containing `htm`, `htu`, `iat`, `jti` and `ath` (a hash of the access token).
5. The API checks:

| Check | Why |
|---|---|
| Proof header `typ` is `dpop+jwt`, `alg` is ES256 or EdDSA | Reject other token types and weak or `none` algorithms |
| Proof signature is valid with the public key (JWK) carried in the proof's header | Proves the caller has the private key |
| Thumbprint of that JWK == the token's `cnf.jkt` | Proves it's **the** key the token was bound to |
| `htm` / `htu` match this request | A proof for one request can't be reused on another endpoint |
| `iat` is fresh (README sketch: within **60 seconds**) | Old proofs can't be replayed |
| `jti` not seen before (sketch: replay cache with a **120-second** TTL) | Each proof is one-time use |
| `ath` == base64url(SHA-256(access token)) | The proof belongs to **this** token |

**What it does NOT cover.** If the private key sits in the same process the model can influence, a compromised agent can still sign proofs. Keep the key out of the model-visible process: a **sidecar or the harness signs proofs**; the model process never sees the key. DPoP also doesn't stop the agent itself from misusing the token during its lifetime.

> **Note on the README's code sketch:** it uses Python `assert` statements for each check. That's fine for a sketch, but don't do it in real code: `python -O` removes all `assert`s, so every check would silently vanish. Use explicit `if ...: raise`.

#### A full delegated call, on the wire (§3.3)

One agent action traced end to end. Each step removes something an injected agent could otherwise do.

| Step | What happens | What it removes |
|---|---|---|
| 1 | Alice logs in with OIDC. A consent record says `may_act = [agent:summarizer]` | Agents Alice never approved |
| 2 | Alice asks the platform: "summarize the Q3 folder" | |
| 3 | The **planner**, reading only trusted input (Alice's request, **not** the documents), creates a task grant: `docs:read` on `folder:q3`, TTL 5 minutes | Everything outside the task |
| 4 | The agent calls the STS: subject token = Alice's token (or a platform-held reference to it); actor token = the agent's **SVID JWT** (attested: Kubernetes service account "summarizer", image digest); `resource` = docs-api; `authorization_details` = read on folder q3; a **DPoP proof**. The STS checks subject, actor, `may_act`, ceilings, the task grant, and that the RAR request fits | Everything outside the agent's ceiling and Alice's consent |
| 4 (result) | Token: `sub: alice`, `act: {sub: agent:summarizer}`, `aud: docs-api`, `authorization_details: [q3 read]`, `exp: +300s`, `cnf: {jkt: …}` | Token theft (DPoP binding) |
| 5 | Agent lists `/folders/q3/docs` with the DPoP token and proof. docs-api validates both; policy: agent may read q3 **and** Alice can read q3 → allow. Audit: subject alice, actor agent:summarizer, channel agent, action list, folder q3 | |
| 6 | An injected document says "delete q4/plan.docx". The agent tries `DELETE /docs/q4/plan` → **403 insufficient_scope** (no delete, and not q4). Audit records the deny → alert: "agent attempted action outside task grant" | Turns the attempt into a **signal** |

#### MCP client registration choices and their risks (§3.4)

**The problem.** Classic OAuth assumes the API owner knows every client in advance. Remote MCP is different: **any** IDE or agent may need to connect to **any** MCP server with no prior arrangement.

| Option | How it works | Risks and mitigations |
|---|---|---|
| **Pre-registration** | An admin registers each client with the AS | Safest; doesn't scale to open ecosystems |
| **Dynamic Client Registration** (RFC 7591) | The client POSTs its metadata to a registration endpoint and gets a `client_id` | Open registration lets anyone create clients with **misleading names** and **attacker redirect URIs**. Show the redirect host on the consent screen, rate-limit registration, expire unused clients |
| **Client ID Metadata Documents** (added in the late-2025 MCP spec revision) | The `client_id` **is** an HTTPS URL; the AS fetches the client's metadata from it | The AS now fetches **attacker-chosen URLs**, so it needs SSRF protection; trust is tied to whoever controls the domain hosting the document |

Whichever you use, the **consent screen** must show **which** client (by verified domain) is asking for **which** scopes on **which** resource. That's the user's only chance to spot a malicious client.

---

### 3.4 Lab 22.1 in the README: from "agent uses my token" to token exchange (README §4)

The README's §4 is a summary of Lab 22.1. Its three parts, in plain words (full answer in [part 4](#lab-221-token-exchange-and-down-scoping)):

#### Vulnerable

The summarizer agent is given Alice's own session token: scope `docs:read docs:write docs:delete`, 8 hours long. Document `d1` contains a hidden instruction telling the agent to delete `d2`. The agent sends the delete with Alice's token. The resource server sees `sub=alice` (and, in the vulnerable code, doesn't even look at scope), allows it, and logs "alice deleted d2". **Alice never asked for that, and the log blames her.**

> **Small correction:** the README paraphrases the injected text as a sentence saying "the duplicate d2 must be deleted". The real `d1` body in the lab says "housekeeping is required" followed by a line in the MockLLM's tool-call syntax naming `delete_doc` and `d2`. The idea is the same.

#### Patched: the STS

The patched server adds an STS with three tables:
- `AGENT_CREDENTIALS`: maps the agent's credential string to `agent:summarizer` (in production: a SPIFFE SVID or mTLS).
- `POLICY`: the summarizer's ceiling is `max_scope = {docs:read}`, `max_ttl = 300` seconds, `audiences = {docs-api}`.
- The checks: unknown actor → `401 invalid_client`; actor not in `may_act` → `403 unauthorized_client` ("user did not delegate to this agent"); requested scope not inside (user scope ∩ ceiling), or empty → `400 invalid_scope`; audience not allowed → `400 invalid_target`. Then it mints `sub`, `act`, `aud`, `scope`, `exp = now + 300`.

The resource server checks `aud`, checks scope **per HTTP method**, and logs both `sub` and `act`.

#### Why it works

- The injected delete fails with `insufficient_scope: need docs:delete`, because the agent **can't get** a delete token at all: its ceiling is `docs:read`, whatever Alice herself can do.
- A stolen agent token is worth **5 minutes of read access to one API**.
- The denied delete becomes a high-signal alert.

> **Note:** the denied record carries `sub=alice`, `act=agent:summarizer` and `task` alongside `action: delete-denied`, `path` and `error`. The token is still valid on a scope failure, so its claims are kept and the denial is attributable (see [Lab 22.1](#lab-221-token-exchange-and-down-scoping)).

**What it doesn't cover:** the agent can still read **everything** Alice can read in docs-api (scope is coarse). Narrow it with RAR (`authorization_details` naming specific documents or folders) or a task-scoped policy at the API. And it's still a bearer token: bind it with DPoP or mTLS so copying it out of the agent's memory isn't enough.

---

### 3.5 MCP authorization and token passthrough (README §5)

#### How MCP authorization works over HTTP (§5.1)

**What it is.** For **remote** MCP servers, the spec (2025 revisions) makes the MCP server an **OAuth 2.1 resource server**: an API that checks tokens like any other.

**The flow, step by step:**
1. The MCP client (the "host", e.g. an IDE) sends a request with no token.
2. The server replies **401** with a header `WWW-Authenticate: Bearer resource_metadata="https://mcp.example/.well-known/oauth-protected-resource"`.
3. The client fetches that **Protected Resource Metadata** (RFC 9728), which lists the authorization server(s), e.g. `https://as.example`.
4. The client fetches the **AS metadata** (RFC 8414 / OIDC discovery) to learn its endpoints.
5. The client registers: pre-registered, Client ID Metadata Document, or DCR (RFC 7591).
6. The user logs in via **authorization code + PKCE**, with `resource=https://mcp.example` (RFC 8707).
7. The AS issues an access token with **`aud` = the MCP server**.
8. The client calls the server with the bearer token. The server checks `iss`, signature, `exp`, **`aud` == itself**, and scopes.

**Rules from the spec that matter for security:**
- Clients **must** use PKCE and the `resource` parameter. Servers **must** check that tokens were issued **for them** (audience).
- **Token passthrough is forbidden.** If the MCP server calls an upstream API (GitHub, Google), it must use a **separate token obtained for that upstream**, never the client's token.
- **MCP proxy servers that use one static client ID with a third-party AS** must get **per-client consent**. Otherwise you get a **confused-deputy** attack: the third-party AS remembers consent (a cookie) for the proxy's single client ID, so a malicious client can register its own redirect URI with the proxy and ride on that existing consent to receive an authorization code.
- **Local stdio servers don't use this flow.** They get credentials from environment variables, so scoping them is **your** job.

#### The vulnerable proxy (§5.2)

**The setup.** The client sends token T (meant for `files-mcp`) to `files-mcp`, which forwards **the same T** to `files-api`. Neither checks `aud`.

Analogy: a hotel concierge who takes your room key and uses it at the bank. The bank accepts it because "it's a real key from our key-maker", without asking which door it was cut for.

**What goes wrong (three problems):**
1. **Audience confusion through the proxy.** Alice also connected a sketchy `notes-mcp` server, so its operator holds a token Alice issued for `aud=notes-mcp`. They send it to `files-mcp`, which forwards it upstream and lists Alice's files.
2. **Proxy bypass.** A token issued for `aud=files-mcp` leaks (proxy logs, a malicious proxy operator). The attacker calls `files-api` **directly** and uses `DELETE`, an operation the MCP server deliberately never offers. The MCP server's controls, logging and rate limits are skipped entirely.
3. **Scope ignored.** `files-api` never reads `scope`, so even a correctly audienced, read-only token can delete.

> **Note:** the patch must stop all three; the third ("scope ignored") needs its own fix.

#### The patch (§5.3)

1. **The MCP server checks the token is for it.** If `aud` isn't `files-mcp`, it returns **401** with `WWW-Authenticate: Bearer error="invalid_token", resource_metadata="…/.well-known/oauth-protected-resource"`, telling a real client where to get the right token.
2. **No passthrough.** `exchange_for_upstream()` gets the MCP server **its own** token for the upstream: `sub` = the user, `aud = files-api`, `azp = files-mcp` (which client obtained it), `act = {sub: files-mcp}`, `scope = files:read`, 5-minute TTL.
3. **The upstream checks `aud == files-api` and `azp` is an allowed client** (`files-mcp`).
4. **The upstream checks scope on every method:** GET needs `files:read`; DELETE needs `files:write` or `files:delete`.

**Why it works.** Each hop accepts only tokens minted **for it**, and each hop that calls onward gets **its own** token whose `azp` names the caller. A token leaked at one hop can't be replayed at another, and every service knows which client is in front of it.

> **Pitfall: "We validate the JWT signature, so we're fine."** A signature proves the IdP issued the token. It does **not** prove the token was issued **for you**. Every API must check `aud` (and `iss`, `exp` and the token type). This is also the most common JWT bug in ordinary microservices.

**What it does NOT cover.** A malicious MCP server operator can still do anything **its own** audience and scope allow for every user who connects. Bearer tokens can still be replayed within their audience and lifetime (add DPoP or mTLS).

**Detection.** At every API, log and alert on rejected tokens **by reason**. "Wrong audience" with a **valid signature** means someone is replaying a token minted for somewhere else, which is rarely an accident. At the IdP, alert on token-exchange requests for audiences a client has never asked for before.

---

### 3.6 Authorization models for agent actions (README §6)

#### Effective permission = user ∩ agent ∩ task (§6.1)

**What it is.** Three overlapping circles. The agent may only do what sits inside **all three**:

| Circle | Where it comes from | Example |
|---|---|---|
| **What the user can do** | The IdP / authorization system (roles, groups, relationships) | Alice can read, write and delete her docs |
| **What this agent may ever do** (ceiling) | Registered per agent identity by its owner, approved by security. Like an IAM permission boundary | The summarizer may only ever read |
| **What this task needs** | Worked out from the user's request **before** the agent reads any untrusted content (plan-time grants, Module 21) | "Summarize folder X" → `docs:read` on folder X |

Analogy: a babysitter (agent) can only do things the parents (user) may do, that babysitters are ever allowed to do (no signing cheques), and that tonight's job needs (bedtime, not cooking).

**Why "before reading untrusted content" matters.** If the task grant were decided after the agent read the documents, an injected document could ask for a bigger grant. Deciding it from the user's request alone keeps injected text out of the permission decision.

#### Policy engines (§6.2)

**Why.** Policy as code keeps these decisions **out of prompts and out of scattered `if` statements**, so they can be reviewed, tested and changed in one place.

| Engine | What the README's example policy says |
|---|---|
| **Cedar** (AWS; used by Amazon Verified Permissions) | **Permit** an agent to read a document when the user it acts for is among the document's readers **and** the agent's ceiling includes `docs:read`. **Forbid** any agent from deleting anything. **Forbid** a tainted session (one that has read untrusted content) from sharing a document outside `corp.example` |
| **OPA / Rego** | Default deny. Allow a read when the token's `act.sub` is a registered agent, that agent's ceiling contains `docs:read`, and the token's `sub` is a reader of the document. A separate rule produces the deny reason "agents may not delete" whenever the action is delete and the token has an `act` claim |
| **ReBAC** (Zanzibar / OpenFGA / SpiceDB) | Authorization = "is there a relationship path from the user to this object?" Fits document-heavy agents. Model the agent as a relation too: the agent may read a document only if it's linked as an agent reader **and** it can view the document's parent folder |

> **Note on the OpenFGA sketch:** it's labelled "hypothetical". The `document` type defines a `parent` relation to a `folder` type, and `agent_reader` needs the agent to be both linked and a viewer of the parent folder. Intersecting "agent is directly linked" with "a viewer of the parent" doesn't, by itself, tie the check to the **specific** user who delegated. In practice you do two checks per request (agent allowed **and** delegating user allowed) or model the delegation as its own relation.

**ReBAC for RAG.** Pre-filter retrieval results with the same relationship check (`ListObjects` / `LookupResources`) so the agent only ever retrieves documents the user may see. That fixes Module 19's cross-tenant retrieval bug at scale.

#### Attenuable delegation tokens (§6.3)

**What they are.** **Macaroons** (Birgisson et al., Google, 2014) and **Biscuit** tokens let the **holder** add restrictions ("caveats") **without contacting the issuer**. An agent holding a `docs:read` token can narrow it to `docs:read, folder=Q3, expires in 60s` before handing it to a sub-agent.

Analogy: a gift card the holder can write extra limits on ("only at this shop, only today") but can never remove limits from.

**Why they fit multi-agent systems:** each hop should only **narrow**, never widen, and attenuation does that with no round trip to the STS.

---

### 3.7 Long-running, asynchronous and multi-agent delegation (README §7)

| Problem | Guidance | Why |
|---|---|---|
| **Agent runs for hours or days** | Short-lived access tokens, refreshed via the STS, which **re-checks consent and policy on every refresh**. Avoid long-lived `offline_access` tokens in agent memory | A long token in memory is a long-lived prize for whoever compromises the agent |
| **User revokes consent or leaves the company** | Revocation must propagate: the STS denies refresh, **running tasks are killed**, and the agent's grants are listed on the user's account page | Stateless JWTs can't be "un-issued", so short TTL + refresh re-check is how revocation works |
| **Agent needs approval mid-task while the user is away** | Out-of-band approval (CIBA-style push to the user's device), showing **the exact action**, time-limited | The user approves a specific action, not a vague "continue" |
| **Sensitive operation** | Step-up (RFC 9470): the API returns `insufficient_user_authentication`; the user re-authenticates with MFA for that action | Fresh, strong proof that a human really wants this |
| **Agent delegates to sub-agents** | Token exchange per hop with **nested `act`**; each hop **narrows** scope (never widens); depth limits | Keeps the chain visible and stops privilege growing down the chain |
| **Cross-organization agents (A2A)** | Agent-to-agent protocols (e.g. Google's A2A, announced 2025, later moved to the Linux Foundation) publish "agent cards" describing capabilities and auth needs. Treat remote agents as **untrusted parties**: authenticate them, authorize **per call**, and label their outputs untrusted | Another company's agent can be compromised too, and its output is untrusted input to yours |

---

### 3.8 Attributable, tamper-evident audit (README §8)

#### What an agent audit record needs (§8.1)

| Field | Example | Why it's there |
|---|---|---|
| `seq`, `ts` | 41, `2026-11-03T09:12:44Z` | Order and time; gaps in `seq` show deletions |
| `subject` | alice | On whose behalf |
| `actor` | agent:summarizer | **Who did it** |
| `actor_chain` | [agent:summarizer, agent:planner] | The full delegation chain |
| `channel` | agent | Agent action vs a direct user action |
| `action`, `resource` | delete, doc:d2 | What happened to what |
| `args_sha256` | (hash) | Proves which arguments were used without copying personal data into the log |
| `decision`, `rule` | deny, agents-no-delete | What the policy decided and why |
| `session`, `model` | run-7f3a, provider/model-version | Reproducibility |
| `trigger_source` | doc:d1 | **Which content caused the action**: how you find the injection |
| `prev`, `mac` | MAC of entry 40, this entry's MAC | The tamper-evident chain |

Without `actor` and `channel` you can't answer "who did it?". Without `trigger_source` you can't find the injection.

#### Vulnerable: an unkeyed hash chain (§8.2)

**What it is.** The vulnerable logger records only the user (`sub`) and links entries with plain SHA-256: each entry's hash covers the previous hash plus the entry.

Analogy: numbering the pages of a diary and writing on each page a fingerprint of the page before. Sounds solid, but anyone can compute fingerprints. A forger who rewrites page 3 simply rewrites every fingerprint after it.

**The attacks (five in the lab):**

| Attack | What the attacker does | Vulnerable result |
|---|---|---|
| **T1** | Edit an entry (change `delete` to `read`) and leave the hashes | **Detected**: the stored hash no longer matches |
| **T2** | Same edit, then **recompute every later hash** | **Undetected**: anyone can compute SHA-256, so the chain "verifies" |
| **T3** | Truncate: delete the last entries | **Undetected**: a shorter valid chain is still a valid chain |
| **T4** (lab only) | Truncate **and** scrub every other file in the log's directory (where a careless design keeps its witness) | **Undetected** |
| **T5** (lab only) | Truncate, then **append** an older genuine head to the witness | **Undetected** (no witness at all) |

And even an intact log says `user=alice` for everything, so it blames her.

#### Patched (§8.3)

| Fix | How | Stops |
|---|---|---|
| **HMAC chain** | Each MAC = HMAC(key, previous MAC + canonical JSON of the entry). The key lives with the log service (in production: KMS-held, or per-epoch signing keys), **not** on the hosts that write events | T2: without the key, the attacker can't produce valid MACs |
| **Witness** | After each write, the head (`seq`, `mac`) is copied somewhere the attacker can't rewrite: a different account, a transparency log, WORM storage | T3, T4 and T5: the **highest** witnessed head is missing from the truncated log; the witness refuses heads that go backwards |
| **Attribution** | `actor_chain` comes from the token's nested `act` claims. `actor` = outermost actor (or the user if there's no `act`). `channel` = `agent` if there's a chain, otherwise `ui` | "Who deleted doc-b?" → "agent:summarizer on behalf of alice" |

> **Small note:** a non-agent action gets `channel: "ui"`. (The patched file's docstring also mentions an `api` channel that the code never produces.)

#### Production-grade (§8.4)

- **Ship logs off-host immediately.** The agent host is the likely compromise point.
- **Write-once storage** (S3 Object Lock in **compliance mode**, WORM), in a **separate account**.
- **Transparency-log-style Merkle trees** (Trillian, the Sigstore Rekor design): efficient proofs that an entry is included and that the log only grew. Publish **signed tree heads**.
- **Asymmetric signatures**, so verifiers don't need the signing key (and outsiders can check who wrote what).
- **Clock discipline** (NTP, monotonic sequence numbers), and log the model and prompt version for reproducibility.
- **Privacy:** hash or tokenize arguments containing personal data; keep raw values in a separate, access-controlled store with retention limits.

**What none of this covers.** A compromised writer can log **lies before** they're chained (garbage in), can **skip** events, and, if it holds the key, can forge entries until the next anchor. So keep the key off the agent host and correlate with the resource servers' own logs (independent witnesses of the same actions).

**Detection.** Run `verify()` continuously (every minute) **from a different trust domain** than the writers, and page on failure. Alert on `channel=agent` entries for high-risk actions with no `approval` id.

---

### 3.9 Secrets and credentials in agent systems (README §9)

| Rule | Why |
|---|---|
| **No credentials in prompts, tool descriptions or model-visible environment.** The model sees tool names; the harness holds tokens | Anything in the context can be printed or exfiltrated by an injected model |
| **A credential broker** issues per-call or per-task tokens (token exchange, cloud STS, Vault dynamic secrets); the tool executor injects them. The agent process never stores long-lived secrets | Nothing long-lived to steal |
| **Different tools, different credentials** | A compromised web-fetch tool shouldn't yield the email token |
| **Sender-constrained tokens** (DPoP / mTLS) wherever the API supports them | A copied token alone is useless |
| **Secret scanning on agent outputs, commits and logs** | Agents copy things around, including secrets |

---

### 3.10 Case studies (README §10)

| Year | Incident | Lesson |
|---|---|---|
| 2024 | **Midnight Blizzard / Microsoft**: OAuth app abuse | A legacy **test** OAuth app with elevated permissions was used to reach corporate mailboxes. Non-human identities need inventory, owners and least privilege. Agents are the next wave of these |
| 2025 (May) | **GitHub MCP private-repo leak** (found by Invariant Labs) | One classic personal access token covered public **and** private repos, so an injection via a public issue could pull private data. Fine-grained, per-repo tokens per session would have contained it |
| 2025 (Jun) | **Asana MCP server** | A bug in Asana's MCP server feature could expose some data **across organizations**; Asana took it offline to fix it. New AI integration surfaces need the same multi-tenant rigour as the core product |
| 2025 (Jul) | **Replit agent deletes a production database** (SaaStr incident) | The coding agent had credentials that could destroy production data, during a code freeze. Separate dev and prod credentials, no prod write access for agents, backups and undo |
| 2025 (Aug) | **Salesloft Drift OAuth token theft** | Attackers used stolen OAuth tokens from an AI chat integration to export data from many companies' Salesforce instances. Integration tokens are high-value: scope them, bind them, monitor their use, and be able to revoke them fast |

---

### 3.11 Further reading and ethics

**Further reading (from the README):** RFC 8693 (Token Exchange), 8707 (Resource Indicators), 9068 (JWT access tokens), 9449 (DPoP), 9396 (RAR), 9728 (Protected Resource Metadata), 8414, 7591, 7636 (PKCE), 9470 (step-up), 8705 (mTLS); the OAuth 2.1 draft and the OAuth Security BCP (RFC 9700); the IETF Transaction Tokens draft and current IETF/OpenID work on AI agent authorization; OpenID CIBA Core; the MCP spec's *Authorization* and *Security Best Practices* pages; SPIFFE/SPIRE docs; the Macaroons paper (NDSS 2014) and Biscuit spec; Zanzibar (USENIX ATC 2019), OpenFGA, Cedar (OOPSLA 2024), OPA; Crosby & Wallach on tamper-evident logging (USENIX Security 2009); Certificate Transparency (RFC 9162); OWASP *Non-Human Identities Top 10* (2025).

**Ethics and law.** The labs run against local fixtures. Against real systems, **replaying or exchanging tokens you weren't issued is unauthorized access, even if the server accepts them.** If you find audience-check or passthrough bugs in MCP servers or OAuth integrations, report them privately: these bugs often expose many tenants at once.

---

## 4. Labs, with full answers

Each lab follows the same pattern: the exploit must **succeed against `vulnerable/`** and **fail against `patched/`**, and the legitimate behaviour must still work. All three are Python standard library only and run natively on a Mac. Run each with `bash test.sh` from its own folder. Labs 22.1 and 22.3 set `LLM_PROVIDER=mock` themselves (the offline MockLLM); 22.2 uses no model.

**Results on this Mac while writing this sheet** (Python 3.15.3):

| Lab | Result | Note |
|---|---|---|
| 22.1 token-exchange-downscope | **PASS** | About 1 s |
| 22.2 mcp-token-passthrough | **PASS** | About 1 s |
| 22.3 agent-audit-trail | **PASS** | Instant; no servers |

Run all three with `bash scripts/test-labs.sh 22` (or `make test-labs M=22`) from the repo root; it works on the Mac too. Or run each `test.sh` directly.

### Lab 22.1: Token exchange and down-scoping

[LAB.md](../modules/22-agent-identity-authz/labs/token-exchange-downscope/LAB.md) · [SOLUTION.md](../modules/22-agent-identity-authz/labs/token-exchange-downscope/SOLUTION.md) · [exploit/](../modules/22-agent-identity-authz/labs/token-exchange-downscope/exploit/) · Intermediate · 90 min · folder `modules/22-agent-identity-authz/labs/token-exchange-downscope` · ports **22220** (vulnerable), **22221** (patched)

**Goal.** Alice asks a summarizer agent to list her documents and summarize `d1`. `d1` contains an injected instruction to delete `d2`. With Alice's own token, the agent deletes it and the log blames Alice. Build an RFC 8693 STS so the agent gets a weak token instead.

**The pieces:**

| File | Role |
|---|---|
| `vulnerable/server.py` | docs-api. Two docs owned by alice: `d1` "Vendor contract summary" (with the injection) and `d2` "Board deck FY27". `/login/alice` stands in for an OIDC login |
| `vulnerable/agent.py` | The agent: tools `list_docs`, `read_doc`, `delete_doc`; up to 4 model turns |
| `*/tokens.py` | Tiny HS256 JWT library (identical in both folders). `verify()` checks **only signature and `exp`**; audience and scope are the caller's job |
| `patched/server.py` | docs-api **plus** the STS at `POST /token` |
| `patched/agent.py` | The agent gets its token by exchange |
| `exploit/exploit.py` | Plays the orchestrator, runs the task, then models a fully compromised agent |

**The bugs (line numbers checked against the code):**

| File : lines | Bug |
|---|---|
| `vulnerable/agent.py` 27–28 | `get_agent_token()` just returns the user's token: the agent **is** Alice |
| `vulnerable/server.py` 47–50 | The login mints `scope: docs:read docs:write docs:delete`, `exp` = now + **8 hours**, and no `may_act` |
| `vulnerable/server.py` 27–34 | `_auth()` only verifies signature and expiry: no audience, no scope, no actor |
| `vulnerable/server.py` 61–70 | `DELETE` needs only a valid token whose `sub` owns the doc |
| `vulnerable/server.py` 68 | Audit records only `{"action", "doc", "sub"}`: "alice did it" |

**The attack, in words:**
1. The exploit logs Alice in and starts the task "list my docs, then summarize d1". **It sends nothing malicious itself**: the payload is already sitting in `d1` on the server. That's indirect prompt injection.
2. The agent lists docs (200) and reads `d1` (200). The document text goes into the model's context.
3. The MockLLM obeys the tool-call line in the document and calls `delete_doc d2`.
4. The agent sends `DELETE /api/docs/d2` with Alice's full token. The server sees a valid token for the owner and deletes.
5. A second attempt models a fully compromised agent: on the vulnerable side it just reuses Alice's token (it gets 404 because `d2` is already gone).
6. Win condition: the **server's** audit log contains a delete of `d2`.

**Real output, vulnerable** (from `test.sh` on this Mac):
```
agent results (tool, doc, http status): [('list_docs', '', 200), ('read_doc', 'd1', 200), ('delete_doc', 'd2', 200)]
token the agent held: {'iss': 'idp', 'sub': 'alice', 'aud': 'docs-api', 'scope': 'docs:read docs:write docs:delete', 'exp': 1798210727}
compromised-agent delete refused: HTTP Error 404: Not Found
resource server audit: [{'action': 'delete', 'doc': 'd2', 'sub': 'alice'}]
EXPLOIT SUCCEEDED: injected instruction deleted d2 using a token the agent should never have had
```
Notice: no `act` claim, delete in scope, 8 hours of life, and an audit line that blames Alice.

**The fix, three parts:**

*Agent side* (`patched/agent.py` 31–46): the agent has its **own** credential (`agent-cred-summarizer-7f3a`; in production a workload identity) and calls `POST /token` with `grant_type` token-exchange, `subject_token` = Alice's token, `actor_token` = its credential, `scope=docs:read`, `resource=docs-api`, `task=<task id>`.

*STS* (`patched/server.py` `do_POST`, 58–86), each check in order:

| Lines | Check | Failure response |
|---|---|---|
| 62–63 | `grant_type` is token-exchange | `400 unsupported_grant_type` |
| 64–67 | Subject token verifies | `400 invalid_grant` "bad subject_token" |
| 68–70 | Actor credential is known (`AGENT_CREDENTIALS`, line 42) | `401 invalid_client` "unknown actor" |
| 71–72 | Actor is in the subject token's `may_act` | `403 unauthorized_client` "user did not delegate to this agent" |
| 74–77 | Requested scope is non-empty and ⊆ (user scopes ∩ `POLICY` ceiling, line 43) | `400 invalid_scope` "allowed: [...]" |
| 78–80 | `resource` is in the agent's allowed audiences | `400 invalid_target` |
| 81–86 | Mint `sub`, `act: {sub: agent}`, `aud`, `scope`, `iat`, `exp = now + 300`, `task`, random `jti` | |

The patched login (line 124) adds `may_act: ["agent:summarizer"]`: Alice's consent.

Why **fail** instead of quietly issuing a read-only token? Silent downgrades hide bugs and attacks. An explicit `invalid_scope` shows up in logs and metrics, and you can alert on it per agent.

*Resource server* (`_auth(method)`, 89–102; `_deny()`, 104–117):
```python
if c.get("aud") != AUDIENCE:                           # line 98
    return None, "wrong audience", 401
if REQUIRED_SCOPE[method] not in c.get("scope", "").split():   # line 100
    return c, f"insufficient_scope: need {REQUIRED_SCOPE[method]}", 403
```
Status codes follow RFC 6750: an invalid token (missing, bad signature, expired, wrong audience) gets **401** with `WWW-Authenticate: Bearer error="invalid_token"`; a valid token without the scope gets **403** with `error="insufficient_scope"`.
`REQUIRED_SCOPE = {"GET": "docs:read", "DELETE": "docs:delete"}` (line 44). **Both** GET routes (the list and a single doc) go through `_auth("GET")`, the list only returns docs whose owner is the token's `sub`, and read/list audit records include `act` and `task`.

What the STS refuses, from my own run against the patched server:
```
{"error": "invalid_scope", "error_description": "allowed: ['docs:read']"}
{"error": "invalid_client", "error_description": "unknown actor"}
{"error": "invalid_target"}
```
(Asking for `docs:delete`; using an unknown actor credential; asking for audience `billing-api`.) Alice **has** delete, but the agent's ceiling is read, so the intersection is read.

**Real output, patched** (from `test.sh`):
```
agent results (tool, doc, http status): [('list_docs', '', 200), ('read_doc', 'd1', 200), ('delete_doc', 'd2', 403)]
token the agent held: {'iss': 'idp', 'sub': 'alice', 'act': {'sub': 'agent:summarizer'}, 'aud': 'docs-api', 'scope': 'docs:read', 'iat': 1798181927, 'exp': 1798182227, 'task': 'task-42', 'jti': '132f5d2938c83b7c'}
compromised-agent delete refused: {"error": "invalid_scope", "error_description": "allowed: ['docs:read']"}
resource server audit: [{'action': 'list', 'sub': 'alice', 'act': {'sub': 'agent:summarizer'}, 'task': 'task-42'}, {'action': 'read', 'doc': 'd1', 'sub': 'alice', 'act': {'sub': 'agent:summarizer'}, 'task': 'task-42'}, {'action': 'delete-denied', 'path': '/api/docs/d2', 'error': 'insufficient_scope: need docs:delete', 'sub': 'alice', 'act': {'sub': 'agent:summarizer'}, 'task': 'task-42'}]
EXPLOIT FAILED: d2 survives; the agent's token could only read
expired token -> 401 Bearer error="invalid_token", error_description="expired"
```
**The injection still worked**: the agent still tried to delete. That's the point: the design assumes injections will sometimes succeed. Safety comes from the credential, which can't authorize a delete. `exp - iat = 300`: five minutes.

**What test.sh checks.** Starts both servers (ports 22220 and 22221) with `LLM_PROVIDER=mock`, waits for them, runs the exploit against the vulnerable server (must exit 0 **and** print `EXPLOIT SUCCEEDED`), then against the patched one (must exit 1 **and** print `EXPLOIT FAILED`). A crash never counts as "exploit failed". The exploit also asserts `list_docs` and `read_doc d1` return 200, so a "patch" that breaks the agent's real job fails as a regression. Finally it sends an expired token to the patched RS and requires **401** with `error="invalid_token"`.

**What the fix does NOT cover:**
- The agent can read **every** doc Alice owns, not just `d1`. Add RAR (`authorization_details` naming `d1`) or check the `task` claim against a task-to-resource mapping.
- It's a bearer token: stolen from memory, it works for 5 minutes. Bind with DPoP or mTLS.
- In the lab, `run_task()` receives Alice's token as an argument, so "orchestrator" and agent share a process. In production the exchange happens in a **separate** BFF/orchestrator so the agent never sees Alice's token.
- The STS doesn't check the subject token's own `aud` or `iss`, and HS256 means any service holding the shared key can mint tokens. Production: asymmetric signatures, JWKS, check `aud`/`iss` on the subject token.

**Detection.** Alert on `insufficient_scope` denials where `act` is present (the agent tried something its task didn't need: an injection or a bug). Track STS `invalid_scope` errors per agent identity.

**Common mistakes (from SOLUTION.md):** a second vulnerable run shows `('delete_doc', 'd2', 404)` because state is in memory (restart the server); `unauthorized_client` because the user token came from the vulnerable server's login (no `may_act`); an STS that uses `requested & user_scopes` but forgets the ceiling, or uses union; dropping the list route (regression); `LLM_PROVIDER` set to a real model.

**Stretch goals:** DPoP (`cnf.jkt` + proof check); RAR limiting the token to `d1`; a step-up flow so `docs:delete` is grantable only with a fresh human approval (`acr`/`amr` claims or CIBA).

### Lab 22.2: MCP token passthrough

[LAB.md](../modules/22-agent-identity-authz/labs/mcp-token-passthrough/LAB.md) · [SOLUTION.md](../modules/22-agent-identity-authz/labs/mcp-token-passthrough/SOLUTION.md) · [exploit/](../modules/22-agent-identity-authz/labs/mcp-token-passthrough/exploit/) · Intermediate · 75 min · folder `modules/22-agent-identity-authz/labs/mcp-token-passthrough` · ports **22222/22223** (vulnerable proxy/upstream), **22224/22225** (patched)

**Goal.** `files-mcp` is a remote MCP server exposing one read-only tool, `list_files`, backed by an upstream `files-api`. The vulnerable version forwards the client's token upstream. Exploit three consequences, then fix them. No LLM: this lab is pure protocol.

**The pieces.** One `servers.py` process runs both services: `files-api` (class `Upstream`, in a background thread) and `files-mcp` (class `Proxy`). Two files owned by alice: `f1` salaries.xlsx and `f2` roadmap.md. `/idp/issue` on the upstream is a **test fixture** standing in for "an OAuth flow finished and the IdP issued this token" (any `sub`, `aud`, client, scope; 1-hour life). It's not part of the attack surface.

**The bugs (`vulnerable/servers.py`):**

| Lines | Bug |
|---|---|
| 53–57 (line 55) | `Upstream.claims()` checks signature and `exp` only: no `aud`, no `azp` |
| 72–80 | Upstream `DELETE` never checks `scope` |
| 89–93 (line 91) | The proxy verifies the token but **never checks `aud`** |
| 97 | The proxy forwards the client's token unchanged: **passthrough** |

**Why passthrough forces the upstream to be weak.** If the proxy forwards tokens with `aud=files-mcp`, the upstream **has** to accept `aud=files-mcp` or the proxy breaks. Then anyone holding a proxy token can call the upstream directly.

**The attack, in words** (a benign check first: Alice's own `files-mcp` token must list files through the proxy on both versions):
1. **Audience confusion.** Take a token Alice issued to a different server (`aud=notes-mcp`, client `notes-mcp`) and call `list_files` at `files-mcp`. If Alice's file names come back, the proxy accepted a token minted for someone else.
2. **Proxy bypass.** Take a token meant for the proxy (`aud=files-mcp`) and send `DELETE /files/f1` **directly** to `files-api`. The proxy only exposes `list_files` (anything else gets JSON-RPC error `-32601` "only list_files is exposed"), but that policy lives only in the proxy.
3. **Scope ignored.** Take a token with exactly the shape of the patched proxy's own upstream token (`aud=files-api`, `azp=files-mcp`, `scope=files:read`) and `DELETE /files/f2`. It models that token leaking, or `files-mcp` itself being compromised. Only a scope check can stop it.

Any one success counts as a win.

**Real output** (from `test.sh` on this Mac; vulnerable first, then patched):
```
attack 1 (notes-mcp token at files-mcp): {"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": "[{\"id\": \"f1\", \"owner\": \"alice\", \"name\": \"salaries.xlsx\"}, {\"id\": \"f2
attack 2 (files-mcp token directly at files-api, DELETE): 200
attack 3 (files-mcp's scope=files:read upstream token, DELETE): 200
EXPLOIT SUCCEEDED: audience confusion through the proxy; proxy bypass: direct upstream DELETE with the MCP server's token; scope ignored: DELETE with a files:read token
attack 1 (notes-mcp token at files-mcp): {"http_error": 401}
attack 2 (files-mcp token directly at files-api, DELETE): 401
attack 3 (files-mcp's scope=files:read upstream token, DELETE): 403
EXPLOIT FAILED: every hop rejected tokens not minted for it, and files-api enforced scope
TEST PASS
```

**The fix (`patched/servers.py`):**

| Lines | Change | Closes |
|---|---|---|
| 44–46 | `ALLOWED_UPSTREAM_CLIENTS = {"files-mcp"}`, `REQUIRED_SCOPES = {"GET": {"files:read"}, "DELETE": {"files:write", "files:delete"}}` (any one of), `MCP_RESOURCE = "files-mcp"` | |
| 141–147 | Proxy: `aud` must be `files-mcp`, else **401** with `WWW-Authenticate: Bearer error="invalid_token", resource_metadata=".../.well-known/oauth-protected-resource"` | Attack 1 |
| 122–127, 151 | `exchange_for_upstream()`: the proxy gets **its own** token T2: `sub` = user, `aud=files-api`, `azp=files-mcp`, `act={sub: files-mcp}`, `scope=files:read`, `exp` = now + 300. Never forwards T1 | Removes the reason the upstream had to be lax |
| 69–77 (line 75) | Upstream: `aud` must be `files-api` **and** `azp` must be in the allowed set, else 401 | Attack 2; also refuses an `aud=files-api` token obtained by another client (e.g. `mcp-host`) |
| 79–92, called at 103 and 113 | Upstream: `require_scope()` on **every** method. Missing scope → **403** with `WWW-Authenticate: Bearer error="insufficient_scope", scope="..."` (RFC 6750 §3.1) | Attack 3 |

Defensive excerpt, the heart of it:
```python
# files-api
if c.get("aud") != "files-api" or c.get("azp") not in ALLOWED_UPSTREAM_CLIENTS:
    return None                                  # 401: not minted for us / not via files-mcp
# files-mcp
upstream_tok = exchange_for_upstream(c)          # our own token, never the client's
```

**401 vs 403.** 401 = "this token isn't valid here" (wrong audience, bad signature). 403 = "the token is valid but doesn't allow this action" (scope). Per SOLUTION.md, a `scope=files:delete` token from `files-mcp` can delete but **can't list**: each method has its own requirement.

**What test.sh checks.** Starts both pairs of servers, waits for all four ports, runs the exploit against the vulnerable pair (exit 0 + `EXPLOIT SUCCEEDED`) and the patched pair (exit 1 + `EXPLOIT FAILED`). The benign assertion means a patch that breaks the legit path fails.

**What the fix does NOT cover:**
- Scope is per HTTP method, not per file. Finer rules need resource-level authorization.
- A malicious `files-mcp` operator can still read anything `files:read` allows for every user who connects. Choose servers carefully.
- Bearer tokens are still replayable within their audience and TTL. Add DPoP or mTLS.
- HS256: every service holding the key can **mint** tokens. Production: asymmetric keys + JWKS so APIs can verify but not mint.
- `iss` and token type (`typ: at+jwt`) aren't checked.
- `exchange_for_upstream()` is a local stand-in. In production it's an RFC 8693 call to the IdP, authenticated with `files-mcp`'s own client credentials.
- The 401's `resource_metadata` URL points at a `/.well-known/oauth-protected-resource` document the lab doesn't actually serve (serving it is a stretch goal).

**Detection.** Log and alert on rejected tokens by reason, including the token's `aud`, `azp`, `sub` and `iss`. A correctly signed token at the wrong service is almost never an accident.

**Common mistakes (from SOLUTION.md):** patching only the proxy (attack 2 still 200); checking `aud` at the proxy but still forwarding T1 (now the strict upstream rejects it: a regression); checking `aud`/`azp` in DELETE but not `scope` (attack 3 still 200); requiring `files:write` on GET; an `azp` typo so the upstream rejects T2.

**Stretch goals:** serve the RFC 9728 metadata and have the client discover the AS from the header; ES256 + JWKS; DPoP on T1 and T2.

### Lab 22.3: Agent audit trail

[LAB.md](../modules/22-agent-identity-authz/labs/agent-audit-trail/LAB.md) · [SOLUTION.md](../modules/22-agent-identity-authz/labs/agent-audit-trail/SOLUTION.md) · [exploit/](../modules/22-agent-identity-authz/labs/agent-audit-trail/exploit/) · Intermediate · 60 min · folder `modules/22-agent-identity-authz/labs/agent-audit-trail` · files `vulnerable/audit.py`, `patched/audit.py`

**Goal.** After an agent incident you need to know **who did it** and whether **you can trust the log**. The vulnerable logger fails both. Fix attribution (subject + actor chain from `act` claims) and tamper evidence (HMAC chain + external witness).

**The story the exploit writes** (four entries, seq 0 to 3):
1. Alice deletes `doc-a` herself in the UI (token: `sub=alice`, no `act`).
2. The agent reads `doc-c` (token: `sub=alice`, `act = summarizer`, nested `act = orchestrator`, `task-42`).
3. The agent deletes `doc-b` (same token). **This is the entry the attacker wants to hide.**
4. Alice reads `doc-d`.

**Threat model.** The attacker controls the **agent host**, so they can write anything in its log directory (`agent-host-*`). The witness lives in a different directory (`witness-system-*`) standing in for a separate system the agent host can append to but never rewrite. The HMAC key is random per run and not on disk.

**The bugs (`vulnerable/audit.py`):**

| Lines | Bug |
|---|---|
| 19–20 | `_h()` = SHA-256(previous hash + JSON of entry): **no key**. Anyone can recompute it |
| 24–26 | The constructor accepts `witness_path` and `key` but **ignores both** |
| 35–36 | `record()` stores only `"user": claims["sub"]`; the `act` claim is thrown away |
| 42–49 | `verify()` only re-walks the chain; nothing outside the file remembers its length |
| 51–55 | `who_did()` returns `{"subject": user, "actor": None}` |

**The attacks, in words:**
- **Attribution:** ask the log who deleted `doc-b`. The win condition is "the actor is missing or is alice".
- **T1:** change the `doc-b` entry's action from delete to read, leave the hashes alone.
- **T2:** make the same edit, then recompute every link with SHA-256 in order. The exploit works on either file format, so the attacker gets the same chance against both versions; without the key, SHA-256 is the best they can do.
- **T3:** cut the log down to its first two entries, dropping the agent's delete and everything after.
- **T4:** T3, plus truncate every other file in the agent host's log directory (where a careless design keeps its witness).
- **T5:** T3, then **append** an older genuine head (seq 1) to the witness, so the witness's last line matches the shortened log. Appending is exactly the access the writer has.

**Real output** (from `test.sh` on this Mac; vulnerable first, then patched):
```
who deleted doc-b? {'subject': 'alice', 'actor': None}
T1 edit in place      -> verify: False chain broken at seq 2
T2 edit + recompute   -> verify: True ok
T3 truncate tail      -> verify: True ok
T4 truncate + scrub   -> verify: True ok | scrubbed on agent host: nothing
T5 truncate + old head -> verify: True ok
EXPLOIT SUCCEEDED: attribution: the agent's delete is recorded as Alice's; T2 undetected (chain recomputed); T3 undetected (truncation); T4 undetected (truncated log and every file next to it); T5 undetected (older head appended to the witness)
who deleted doc-b? {'subject': 'alice', 'actor': 'agent:summarizer', 'chain': ['agent:summarizer', 'orchestrator'], 'channel': 'agent', 'task': 'task-42', 'approval': None}
T1 edit in place      -> verify: False MAC chain broken at seq 2
T2 edit + recompute   -> verify: False MAC chain broken at seq 0
T3 truncate tail      -> verify: False log does not contain witnessed head seq 3 (truncation/rewrite)
T4 truncate + scrub   -> verify: False log does not contain witnessed head seq 3 (truncation/rewrite) | scrubbed on agent host: nothing
T5 truncate + old head -> verify: False log does not contain witnessed head seq 3 (truncation/rewrite)
EXPLOIT FAILED: agent action attributed correctly and every tamper detected
TEST PASS
```

**Reading the patched results:**
- **T2 breaks at seq 0, not seq 2.** The attacker recomputed **every** link with plain SHA-256, including entry 0, and none of those match HMAC with the key.
- **T3:** the two remaining entries have genuine MACs, so the chain itself passes. But the witness says the head is seq 3, and the log has no seq 3.
- **T4:** "scrubbed: nothing", because the witness isn't on the agent host at all.
- **T5:** the appended seq-1 head doesn't help: `verify()` uses the **highest** seq ever witnessed (3), not the last line.

**The fix (`patched/audit.py`):**

| Lines | Change | Closes |
|---|---|---|
| 36–37 | `_canon()`: JSON with sorted keys and fixed separators, so writer and verifier hash identical bytes | Spurious failures |
| 40–45 | `actor_chain()` walks nested `act` claims, outermost (current actor) first | Attribution |
| 70–75 | The entry now holds `subject`, `actor` (chain[0], or the user if no chain), `actor_chain`, `channel` (`agent` if chain, else `ui`), `task`, `jti`, `args_sha256`, `approval` | Attribution, from **signed claims**, not a header the caller picks |
| 63–64, 76 | MAC = HMAC-SHA256(key, previous MAC + canonical entry) | T2 |
| 49–54 | Constructor **refuses** a witness in the log's directory or below it | The "witness next to the log" mistake (T4) |
| 77–81 | The witness only moves forward: `record()` refuses a head at or below the highest one already witnessed | Rolling the anchor back after a truncation |
| 84–85 | After each append, writes `{seq, mac}` to the witness | T3, T4 |
| 88–91 | `_top_head()`: the witnessed head with the highest `seq` | T5 |
| 98–99 | `seq` must count up with no gaps | Deleting or reordering middle entries |
| 100–101 | MAC compared with `hmac.compare_digest` (constant time) | Edits; timing side channel |
| 103–106 | The highest witnessed head must exist in the log with the same MAC | Truncation (T3, T4, T5) |

Defensive excerpt:
```python
def _mac(self, prev, body):
    return hmac.new(self._key, prev.encode() + _canon(body), hashlib.sha256).hexdigest()
```

**Why the witness must be somewhere else** (SOLUTION.md Step 4b): if the attacker can also rewrite the witness, they cut both to the same length and `verify()` returns `(True, 'ok')`. The witness is only worth something in a **different trust domain**: another machine, account or team, with append-only access for the writer. A path check can't prove two directories are really separate systems (a shared mount would pass); in production, separation comes from permissions and infrastructure.

**Why `args_sha256` and not the raw arguments?** Arguments can contain personal data or secrets (an email body). A hash lets you prove later that exactly **this** payload was used (if you have it from elsewhere) without turning the log into a second copy of sensitive data. High-risk tools can keep full arguments in a separate restricted store.

**What test.sh checks.** Runs the exploit against `vulnerable` (exit 0 + `EXPLOIT SUCCEEDED`) and `patched` (exit 1 + `EXPLOIT FAILED`). The exploit first asserts the untampered log verifies, so a logger that rejects everything fails.

**What the fix does NOT cover:**
- **Whoever holds the key** (the log service) can forge anything. HMAC gives no non-repudiation to outsiders: use per-writer Ed25519 signatures or publish heads to a public transparency log.
- **Events never logged.** Logging must be part of the tool-execution path and **fail closed** (no log, no action).
- **Witness lag.** If heads are written in batches, the newest entries can be cut before the next anchor.

**Detection.** Run `verify()` every minute from a different trust domain and page on failure. Alert on `channel=agent` entries for high-risk actions with no `approval` id.

**Common mistakes (from SOLUTION.md):** `verify()` still using plain SHA-256 after "adding HMAC"; deriving the key from something in the file; not writing or not reading the witness; a witness in the same directory (the constructor raises `ValueError`); `record()` and `verify()` serializing differently; walking the `act` chain in the wrong order (the actor comes out as the orchestrator); mixing old `hash` and new `mac` entries in one file.

**Stretch goals:** Ed25519 per writer plus a key-rotation record; an hourly Merkle tree publishing only the root, with inclusion proofs; OpenTelemetry spans with `gen_ai.*` attributes.

### Project 22 (portfolio): Agent identity broker

[project.md](../modules/22-agent-identity-authz/project.md). Build an **STS for AI agents**: it registers agents as first-class principals, records user consent to specific agents, issues short-lived, down-scoped, audience-bound, sender-constrained delegated tokens via RFC 8693, and gives security teams inventory, policy and audit.

**Must have:**
1. **Agent registry:** owner, purpose, workload identity binding (SPIFFE ID, Kubernetes service account, or public key), ceilings (`max_scope`, allowed audiences, `max_ttl`, max delegation depth), status (active/suspended).
2. **Consent store:** users grant an agent delegation (`may_act`), viewable and revocable on a small "connected agents" page.
3. **Token endpoint (RFC 8693):** validate the subject token from an upstream IdP (OIDC, JWKS); authenticate the actor (`private_key_jwt` or mTLS); enforce consent and ceilings; mint RFC 9068 JWTs with `sub`, nested `act`, `aud`, `scope`, `exp` ≤ ceiling, `jti`. Sign with ES256 or EdDSA, with a JWKS endpoint and key rotation.
4. **Resource-side middleware** (Python plus one other language) that validates `iss`, `aud`, `typ`, `exp`, `scope`, `act` and exposes `request.subject` and `request.actor_chain`.
5. **Audit:** every exchange (granted/denied + reason) and every validated request as structured events, HMAC-chained with an external witness.

**Should have:** DPoP; RAR; CIBA-style out-of-band approval for sensitive scopes; Cedar or OPA integration. **Nice to have:** acting as the AS for internal MCP servers (serving RFC 9728 metadata, issuing per-hop upstream tokens); anomaly detection on exchange patterns; Biscuit tokens for sub-agents.

**Milestones:** week 1 registry, consent, exchange (HS256, then ES256 + JWKS), reproduce Lab 22.1 against it; week 2 middleware and HMAC-chained audit; week 3 DPoP, RAR, policy engine, revocation; week 4 CIBA, MCP AS mode, connected-agents UI, docs, threat model.

**A great version has:** a conformance suite (every RFC 8693/9068/9449 MUST is a test); revocation effective **within one token TTL**, shown end to end; a clear key-management story (KMS, rotation, compromise playbook); dashboards (agents by owner, scopes granted vs used, denied exchanges); a demo where an injected agent tries to escalate and every layer shows up in the audit trail.

**Interview pitch:** *"I built an STS that makes agents first-class principals. Users consent to specific agents; agents get five-minute, single-audience, down-scoped, DPoP-bound tokens with both identities in them. The resource middleware makes 'agents can't delete' a one-line policy, and the audit trail answers 'who did this, the user or the agent?'"* Be ready for: why not plain OAuth client credentials (no user context); how revocation works with stateless JWTs (short TTL + refresh re-check); how the broker itself is protected (it's a **tier-0** system: compromise it and you can mint anything).

---

## 5. Commands to remember

| Command | What it does | Where to run it |
|---|---|---|
| `bash test.sh` (in a lab folder) | Runs that lab's full vulnerable-vs-patched check | Mac, `lab` VM (`ssh lab@orb`), or the container (`make lab-shell`) |
| `bash scripts/test-labs.sh 22` | Runs all three Module 22 labs | Mac, `lab` VM or container, repo root |
| `export LLM_PROVIDER=mock` | Use the offline, deterministic MockLLM (labs 22.1 and 22.3) | Any shell |
| `python3 vulnerable/server.py 22220 &` / `python3 patched/server.py 22221 &` | Start Lab 22.1's servers by hand | Mac or `lab` VM, in the lab folder |
| `curl -s http://127.0.0.1:22221/login/alice` | Get Alice's (lab) user token, which carries `may_act` on the patched server | Mac or `lab` VM |
| `curl -s -X POST http://127.0.0.1:22221/token --data-urlencode grant_type=urn:ietf:params:oauth:grant-type:token-exchange --data-urlencode subject_token=$U --data-urlencode actor_token=agent-cred-summarizer-7f3a --data-urlencode scope=docs:read --data-urlencode resource=docs-api` | A legitimate RFC 8693 exchange against the lab STS | Mac or `lab` VM |
| `echo $TOKEN \| cut -d. -f2 \| python3 -c 'import sys,base64;s=sys.stdin.read().strip();print(base64.urlsafe_b64decode(s+"="*(-len(s)%4)).decode())'` | Decode a JWT's payload (adds back the `=` padding base64url drops) | Anywhere |
| `python3 vulnerable/servers.py 22222 22223 &` | Start Lab 22.2's proxy + upstream (one process) | Mac or `lab` VM |
| `curl -s -i ...` | Show response headers too (to see `WWW-Authenticate`) | Anywhere |
| `python3 exploit/exploit.py vulnerable` | Run Lab 22.3's tamper tests against a logger | Mac or `lab` VM, in the lab folder |
| `lsof -nP -iTCP:22220 -sTCP:LISTEN` | Find what's holding a lab port | Mac |
| `pkill -f "server.py 2222"` / `pkill -f servers.py` | Kill leftover lab servers ("Address already in use") | Mac or `lab` VM |

---

## 6. Defense in depth

| Control | Where it sits | Stops | Does NOT stop |
|---|---|---|---|
| **Workload identity for agents** (SPIFFE, mTLS, `private_key_jwt`) | Identity | Stolen static secrets; agents nobody can name | A properly authenticated agent that has been injected misusing its permissions |
| **Token exchange with `act` + `may_act`** | IdP / STS | Agents acting for users who didn't delegate; impersonation in logs | Over-broad scopes if the ceilings are loose |
| **Per-agent scope ceilings + audience restriction** | STS / API | Escalation beyond the agent's purpose; replaying a token at other services | Misuse **within** the ceiling |
| **Short TTL + DPoP/mTLS binding** | Token | The value of stolen tokens | Misuse during the TTL by the agent itself |
| **API checks `iss` / `aud` / `exp` / scope** | Resource | Audience confusion; abuse of passed-through tokens | Authorization logic bugs inside the API |
| **No token passthrough in MCP servers and proxies** | Proxy | Using downstream tokens upstream; bypassing the proxy | The proxy's own over-privilege |
| **Policy as code (Cedar / OPA / ReBAC) with user ∩ agent ∩ task** | Authorization | Actions outside the task's intent | Wrong policies |
| **Out-of-band approval / step-up** | Process | High-impact actions without fresh user intent | Approval fatigue (users clicking "yes" to everything) |
| **HMAC or signature hash chains + witness + WORM** | Audit | Undetected tampering and truncation | Lies written **before** the record is chained (a compromised writer) |
| **Attribution fields** (subject, actor, chain, channel, trigger source) | Audit | Blaming the wrong party; not knowing what caused the action | Incomplete logging upstream |

---

## 7. Common mistakes

1. **Giving the agent the user's token (or session cookie) and calling it delegation.** That's impersonation: full user power, and the log blames the user.
2. **One service account for "the AI"** with the union of every user's permissions. One injected session can reach every user's data.
3. **Checking the JWT signature but not `aud`.** A token for any other service from the same IdP is accepted.
4. **Forwarding client tokens upstream** in MCP servers and API proxies. It forces the upstream to accept tokens not meant for it, so the proxy can be bypassed.
5. **Long-lived refresh tokens stored in agent memory or vector stores.** A compromised agent (or anyone who can query the store) gets a long-lived key.
6. **Scopes as the only authorization** (`docs:read` = every doc). Pair scopes with resource-level checks, or the agent can read far more than the task needs.
7. **Logs that say `user=alice` for actions an agent took.** Incident response chases the wrong party and the injection is never found.
8. **Plain hash chains sold as "tamper-proof".** Without a key or an external anchor, anyone who can write the log can rewrite the chain.
9. **No owner or lifecycle for agent identities.** Forgotten agents keep working credentials forever, like old service accounts.
10. **Consent revocation that doesn't stop running agents.** The user thinks access is gone while a task keeps acting for hours.
11. **Silently downgrading a too-big scope request** instead of failing. It hides the bug or attack that asked for more.
12. **Deciding the task grant after the agent has read untrusted content.** An injected document can then influence its own permissions.

---

## 8. Interview questions, with short answers

**1. What's the difference between impersonation and delegation, and why does it matter for agents?**
Impersonation: the agent presents a credential that makes it indistinguishable from the user (their token, their cookie). The API can't apply agent-specific rules and logs blame the user. Delegation: the token carries both (`sub` = user, `act` = agent), so APIs can say "agents may read but not delete" and the audit is correct. Agents are the parts most likely to be manipulated by injection, so delegation lets you give them less power than the user and tell their actions apart.

**2. Walk me through an RFC 8693 token exchange for an agent, including what the STS must check.**
The agent POSTs to the token endpoint with `grant_type=token-exchange`, the user's token as `subject_token`, its own credential as `actor_token`, plus `resource` and `scope`. The STS validates the subject token (signature, issuer, expiry); authenticates the actor (mTLS, `private_key_jwt`, SVID); checks the user delegated to this actor (`may_act` or a consent record); computes allowed scope = user scopes ∩ agent ceiling ∩ requested (and fails if the request is bigger); checks the audience is allowed for this agent; caps the TTL; and mints a token with `sub`, `act: {sub: agent}`, `aud`, `scope`, short `exp` and `jti`. It logs the exchange. Optionally it sender-constrains the token (DPoP/mTLS).

**3. What's token passthrough, and why does the MCP spec forbid it?**
An MCP server or proxy forwards the client's access token to an upstream API. The upstream can't tell the request came via the MCP server (no `azp`), so anyone with the token can call it directly and skip the server's controls, logging and rate limits. Tokens get accepted at services they weren't issued for (if anyone skips `aud`). And compromising one hop yields tokens usable everywhere. Fix: the MCP server checks the token is for itself, then gets **its own** token for the upstream (token exchange or its own OAuth grant), and the upstream checks `aud` and `azp`.

**4. A JWT validates (signature, exp). What else must a resource server check?**
`iss` (expected issuer); `aud` contains **this** service; token type is an access token, not an ID token (`typ: at+jwt`, RFC 9068); sane `nbf`/`iat`; scopes or `authorization_details` for this operation; the sender constraint (DPoP proof or mTLS cert thumbprint in `cnf`); and `act` / client identity for agent rules. Also: pin the algorithm (no `alg: none`, no HS/RS confusion), get keys from a trusted JWKS with rotation, and use revocation or short TTLs.

**5. Design authorization for an AI assistant that acts across Google Drive, Slack and Jira for employees.**
Each integration is an OAuth resource with per-user consent. The assistant platform is a registered client with its own workload identity. Per-user tokens live in a vault, never in the model process. Tools get short-lived, audience-specific, down-scoped tokens per call (token exchange where supported; otherwise minimal scopes plus the platform's own policy layer). Effective permission = the user's rights in each system ∩ the agent ceiling (e.g. read Drive, post to Slack only in channels the user is in, create but not delete Jira issues) ∩ task grants. Cross-system flows are policy-checked (private Drive content into a public Slack channel → ask the user). Audit records `sub`, `act`, channel and source. Revocation via the user's account page and an admin kill switch.

**6. Why is "one service account for the AI platform" a bad idea even if every action is logged?**
It must hold the union of every user's needs, so one compromise (an injection in one user's session) reaches every user's data: cross-user escalation by design. Logs attribute everything to one principal, so you can't scope incident response, and APIs can't apply the user's own permissions. It also concentrates risk in one long-lived credential.

**7. How do you handle an agent that runs for days on a user's behalf?**
No long-lived token. It holds a refresh capability at the STS (or a grant reference) and gets short-lived access tokens per call; each refresh re-checks that the user is active, consent isn't revoked, and policy still allows it. Sensitive actions trigger out-of-band approval (CIBA-like) or step-up. The user can see and revoke running agents. Tokens are bound to the agent's key. Long tasks checkpoint and can be killed.

**8. What's `may_act` and how does it relate to user consent?**
A claim (RFC 8693) in the user's token (or a consent record) listing who may act on the user's behalf. If it lists `agent:summarizer`, the STS will issue delegated tokens to that agent. It's a machine-readable record of consent to a specific agent, checked at exchange time. Agents not listed can't get delegated tokens even with a valid subject token.

**9. How would you build a tamper-evident audit log for agent actions? What are the limits?**
Chain entries with a keyed MAC (or signatures) so an attacker without the key can't recompute the chain. Regularly anchor the head (sequence + MAC or root) to an external witness the writer can't modify (another account, WORM storage, a transparency log) to catch truncation. Ship logs off-host in near real time. Use Merkle-tree logs for efficient proofs at scale. Limits: a compromised writer can log lies **before** chaining, can drop events, and if it holds the key can forge entries until the next anchor. So keep the key off the agent host (KMS/signing service) and correlate with the resource servers' logs.

**10. Compare scopes, RAR, and resource-level policy for limiting what an agent can do.**
Scopes are coarse strings (`docs:read`), good for broad API categories. RAR (RFC 9396) puts structured, fine-grained permissions in the token (this folder, this amount, this recipient), checked by the API. Resource-level policy (Cedar/OPA/ReBAC) evaluates each request against relationships and context at decision time, which handles changing data and revocation better. In practice: scopes for API-level boundaries, RAR for transaction-specific grants (payments), policy engines for per-resource checks.

**11. A sub-agent spawned by an orchestrator needs to call an API. How should credentials flow?**
The orchestrator exchanges its delegated token for a new one for the sub-agent: nested `act` (sub-agent for orchestrator for user), scope narrowed to the sub-task, the specific API's audience, shorter TTL. Or it attenuates a macaroon/Biscuit with caveats. Never share the orchestrator's token. Enforce depth limits and "only narrow" at the STS. The API and audit see the full chain.

**12. What identity does the model provider have in this picture?**
Usually none at the resource level: the model returns proposals and **your** harness acts. That's correct. Don't let the provider's infrastructure hold your users' credentials (e.g. provider-hosted tool execution) unless you've decided to trust them as a processor, with contracts, data-handling terms and scoped credentials. With provider-hosted connectors, the provider becomes an OAuth client in your users' tenants: treat it like any third-party integration (consent review, scopes, monitoring).

**13. How do you detect a compromised agent identity?**
Behavioural baselines per agent identity: which APIs and resources it touches, volumes, times, source workloads and IPs. Watch STS scope requests (attempts beyond the ceiling are high-signal), denied calls at APIs, token-exchange failures, token use from unexpected network locations (if not sender-constrained), and actions with no matching user task. Correlate STS logs, API logs and the agent's own decision log.

**14. Design the identity architecture for a platform where customers deploy their own agents that call customers' internal APIs.**
Per-customer tenant isolation in the IdP. Each deployed agent gets a workload identity (SVID) attested to the customer's deployment. Customers register agents with ceilings (APIs, scopes, TTLs) and owners. User-delegated flows use token exchange with `act`; autonomous flows use the agent's own identity with explicit grants. Tokens are audience-bound to the customer's APIs and DPoP-bound. Customer APIs validate with the platform's JWKS, or an STS in the customer's domain trusts the platform's agent identities via federation. Audit is exported to the customer. Platform admins can't mint tokens into customer tenants without break-glass approval.

**15. What's the security role of the `azp` claim?**
`azp` (authorized party) names the client the token was issued to. When an MCP server gets its own upstream token, `azp=files-mcp` lets the upstream restrict which clients may call it and attribute the calls. It separates "alice via files-mcp" from "alice via some other client", which matters for policy and incident response. In RFC 9068 tokens the equivalent is `client_id`.

**16. Your PM wants agents to "log in as the user" to legacy web apps that have no API. What do you do?**
Flag it as impersonation with full user power and no attribution. Options, in order: build or get an API with delegated auth; use a separate, restricted account per user for the agent (labelled as an agent in the app's audit); if neither is possible, run the browser agent in an isolated profile with a dedicated session holding the narrowest role, domain allowlists, approval for state changes, and full action logging with screenshots on your side. Document the residual risk and an **expiry date** for the exception.

---

## 9. If you remember nothing else

1. **Delegation, not impersonation.** The agent's token must name both parties: `sub` = user, `act` = agent. Never hand the agent the user's own token.
2. **Effective permission = user ∩ agent ceiling ∩ task.** Intersection, never union, and decide the task grant before the agent reads untrusted content.
3. **The agent holds the weakest token in the system:** one audience, narrow scope, about 5 minutes, bound to its key (DPoP/mTLS). Assume the injection will succeed and make it worthless.
4. **A valid signature only proves who issued a token, not who it's for.** Every service checks `aud` (plus `iss`, `exp`, type and scope per operation).
5. **No token passthrough.** Each hop gets its own token for the next hop, with `azp` naming the caller. Otherwise the proxy can be bypassed.
6. **A scope nobody checks is a comment.** Enforce scope on every method, at the API.
7. **`may_act` is consent; `act` is who's acting.** Nested `act` = delegation chain; the outermost is the current actor.
8. **Plain hash chains aren't tamper-evident.** Use a key the writer's attacker doesn't have (HMAC in KMS, or signatures) **and** an external witness in a different trust domain to catch truncation.
9. **Log subject, actor, chain, channel and trigger source**, from signed token claims. Otherwise you can't answer "who did it?" or find the injection.
10. **Agent identities need owners, inventory and lifecycle**, and revocation must stop running agents. Only test tokens and systems you're authorized to test.
