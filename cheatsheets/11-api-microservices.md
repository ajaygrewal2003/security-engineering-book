# Module 11 cheat sheet: API and microservice security

> Plain-English notes for [Module 11](../modules/11-api-microservices/README.md). Read this when you don't have time to reread the module, or when you've forgotten everything. Every important fact, number, setting and lab answer is here, explained simply.
>
> **Spoiler note:** the lab answers (part 4) are written out in full. Attack code is not copied here. For the hands-on steps, follow each lab's `SOLUTION.md` and look in its `exploit/` folder.

**Contents**

1. [What this module is about](#1-what-this-module-is-about)
2. [Key terms](#2-key-terms)
3. [Topic by topic](#3-topic-by-topic)
   - [Mental model: every hop is a trust decision (README §1)](#31-mental-model-every-hop-is-a-trust-decision-readme-1)
   - [The OWASP API Security Top 10, 2023 (§2)](#32-the-owasp-api-security-top-10-2023-readme-2)
   - [REST authorization: object, property and function level (§3)](#33-rest-authorization-object-property-and-function-level-readme-3)
   - [GraphQL hardening (§4)](#34-graphql-hardening-readme-4)
   - [gRPC and protobuf (§5)](#35-grpc-and-protobuf-readme-5)
   - [Rate limiting (§6)](#36-rate-limiting-readme-6)
   - [API gateways (§7)](#37-api-gateways-readme-7)
   - [Service-to-service authentication (§8)](#38-service-to-service-authentication-readme-8)
   - [Service mesh (§9)](#39-service-mesh-readme-9)
   - [Webhooks (§10)](#310-webhooks-readme-10)
   - [Further reading, ethics and the law (README end sections)](#311-further-reading-ethics-and-the-law-readme-end-sections)
4. [Labs, with full answers](#4-labs-with-full-answers)
   - [Lab 11.1: GraphQL cost limits](#lab-111-graphql-cost-limits)
   - [Lab 11.2: Webhook signatures](#lab-112-webhook-signatures)
   - [Lab 11.3: Rate limiter](#lab-113-rate-limiter)
   - [Project 11: apiguard](#project-11-portfolio-apiguard)
5. [Commands to remember](#5-commands-to-remember)
6. [Defense in depth](#6-defense-in-depth)
7. [Common mistakes](#7-common-mistakes)
8. [Interview questions, with short answers](#8-interview-questions-with-short-answers)
9. [If you remember nothing else](#9-if-you-remember-nothing-else)

---

## 1. What this module is about

Most of what attackers can reach today is an **API** (an Application Programming Interface: a URL that programs call and that answers with data, usually JSON). The website, the mobile app, partners, internal services and AI agents all call the same endpoints. An attacker can call them too, and in ways the app's screens never would:

- with **someone else's ID** in the URL
- with **extra fields** in the body (like `"role": "admin"`)
- with **a thousand copies** of the same question in one request
- by **sending a captured message again** (a replay)

Behind the front door, a **microservice** architecture (an app split into many small services that call each other over the network) turns one security decision into a **chain** of them. Each hop is a place where the caller's identity can get lost, faked or trusted too much.

The module covers:
- how APIs fail (the OWASP API Security Top 10)
- putting authorization (the "are you allowed?" check) at the right layer
- hardening GraphQL and gRPC
- building rate limiters that actually hold
- what gateways and service meshes do, and don't, give you
- how services prove who they are to each other
- receiving webhooks safely

> **The one big idea:** at every hop, ask three questions. **Who is calling?** (both the user and the calling service, proven with cryptography, not with an IP address or a header). **May they do this to *this* object, field and function?** (only the service that owns the data can answer the object question). **How much may they do?** (every API needs a budget, enforced *before* the expensive work starts).

**Before this module:** Module 05 (HMAC, signatures, TLS), [Module 09](../modules/09-authn-authz/README.md) (JWT, OAuth, IDOR), [Module 10](10-server-side.md) (SSRF and race conditions; webhooks send outbound requests too). Python 3.10+. All labs use only the Python standard library.

**After this module you should be able to:**
- Explain each OWASP API Top 10 (2023) category and the defense for it.
- Design object-, property- and function-level authorization for a REST API, and explain why a gateway can't do the object-level check for you.
- Attack GraphQL with depth, aliases and batching, and fix it with static cost analysis, depth and alias limits, persisted queries and field-level authorization.
- Spot gRPC and protobuf risks: reflection, proto3 default values, message size limits, transcoding and metadata trust.
- Build and compare fixed-window, sliding-log, sliding-counter, token-bucket and leaky-bucket rate limiters, and design a race-free distributed limiter on Redis.
- Design service-to-service authentication with mTLS and SPIFFE, pass the end user's identity safely with JWTs and token exchange, and recognize confused-deputy bugs.
- Explain what a service mesh enforces and what it can't.
- Attack and fix webhook receivers (forgery, replay, stale replay) and design key rotation.
- Detect API abuse: ID enumeration, cost spikes, limit probing, webhook replay.

---

## 2. Key terms

| Term | Plain meaning |
|---|---|
| **API / endpoint** | A URL (plus method like GET or POST) that a program calls to read or change data. |
| **REST** | The common style of HTTP API: one URL per thing, e.g. `GET /orders/4711`. |
| **Microservice** | One small service in an app that is split into many, talking over the network (orders-svc, payments-svc, ...). |
| **Object ID** | The identifier of one record in a URL or body, e.g. order `4711`. |
| **Tenant** | One customer organization in a shared (multi-tenant) system. Tenant A must never see tenant B's data. |
| **Subject / principal** | Who is making the request: the user (with tenant and roles) and the calling service. |
| **Authentication (authn)** | Proving *who* you are. |
| **Authorization (authz)** | Deciding what you are *allowed* to do. Most API bugs are here. |
| **BOLA** | Broken Object Level Authorization (OWASP API1). The API acts on an object by ID without checking the caller may touch *that* object. Same idea as **IDOR** (Insecure Direct Object Reference) from Module 09. |
| **BOPLA** | Broken Object Property Level Authorization (API3). Wrong *fields*: leaking `passwordHash`, or letting a user write `role`. |
| **BFLA** | Broken Function Level Authorization (API5). A normal user can call an admin *function*. |
| **Mass assignment** | Copying every field of the request body into the database object, so a user can set fields they shouldn't. |
| **DTO** | Data Transfer Object: an explicit list of the fields an API returns or accepts, instead of the whole database object. |
| **ORM** | Object-Relational Mapper: the library that turns database rows into code objects. |
| **Row-level security (RLS)** | A database feature that filters rows automatically, e.g. only rows of the caller's tenant. |
| **Policy engine** | A library or service that answers "may subject X do action Y to resource Z?" Examples: OPA, Cedar, OpenFGA. |
| **GraphQL** | An API style with one URL (`POST /graphql`) where the *client* writes a query saying exactly which fields it wants. |
| **Schema** | The list of types and fields a GraphQL (or gRPC) API offers. |
| **Resolver** | The function that fetches one field. It runs once per field per object, so work multiplies fast. |
| **Introspection** | A built-in GraphQL query (`__schema`) that returns the whole schema. A free map for attackers. |
| **Alias** | A GraphQL feature to ask for the same field several times under different names in one query. |
| **Batching** | Sending a JSON array of many GraphQL operations in one HTTP request. |
| **Persisted queries (trusted documents)** | Production only runs queries you shipped, looked up by their SHA-256 hash. |
| **gRPC** | An RPC (remote procedure call) system over HTTP/2. You call methods like `/orders.v1.Orders/GetOrder`. |
| **protobuf / `.proto`** | Protocol Buffers: gRPC's compact binary message format, defined in `.proto` files. **proto3** is its current version. |
| **Metadata** | gRPC's request headers. Set by the client, so not trustworthy on their own. |
| **Interceptor** | gRPC middleware: code that runs before every method, used for authentication and authorization. |
| **Server reflection** | gRPC's version of introspection: lists every service and method. |
| **Deadline** | A time limit a gRPC call must finish within. |
| **Rate limiter** | Code that decides "may key K make another request now?" |
| **Key (rate limiting)** | What you count by: API key, user, IP or IP range, tenant, route, or a mix. |
| **429 Too Many Requests** | The HTTP status for "rate limited". Comes with a `Retry-After` header (seconds to wait). |
| **API gateway** | A reverse proxy in front of your services that adds policy: TLS, authentication, coarse route rules, rate limits, logging. Examples: Kong, Envoy, AWS API Gateway, Apigee, NGINX. |
| **Service mesh** | A proxy next to every service that handles service-to-service traffic: automatic mTLS, identity, policy, telemetry. Examples: Istio, Linkerd, Consul, Cilium. |
| **Sidecar** | A helper container in the same pod as the app; the mesh proxy is usually one. |
| **Pod / service account (Kubernetes)** | A pod is a running unit of one or more containers. A service account is the identity a pod runs as. |
| **mTLS** | Mutual TLS: both sides show a certificate, so the server also knows which program is calling. |
| **Workload identity** | A cryptographic identity for *software* (a service), not for a person. |
| **SPIFFE / SPIFFE ID** | A standard for workload identity. An ID looks like `spiffe://prod.example/ns/shop/sa/orders`. |
| **SVID** | SPIFFE Verifiable Identity Document: a certificate (X.509-SVID) or JWT (JWT-SVID) carrying a SPIFFE ID. |
| **SPIRE** | The reference software that issues SVIDs. |
| **Attestation** | Proving facts about a machine or process (which node, which pod) before it gets an identity. |
| **JWT** | JSON Web Token: a signed bundle of claims. Key claims: `iss` (issuer), `sub` (subject, the user), `aud` (audience, the intended receiver), `exp` (expiry), `scope` (permissions), `act` (actor, the service acting for the user). |
| **Token exchange (RFC 8693)** | Trading one token for a new, narrower one meant for a specific next service. |
| **STS** | Security Token Service: the service that does token exchange. |
| **Confused deputy** | A service that uses its *own* power for a requester who doesn't have that power. |
| **Webhook** | An HTTP POST that a provider (Stripe, GitHub, Slack) sends to *your* URL when an event happens. |
| **HMAC** | A keyed hash. `HMAC-SHA256(secret, message)` proves someone holding the secret produced those exact bytes. |
| **Constant-time comparison** | Comparing two strings in a way that takes the same time whether they differ early or late (`hmac.compare_digest`), so timing leaks nothing. |
| **Replay** | Sending a captured, genuine message again. |
| **Idempotent** | Doing it twice has the same effect as once. |
| **Tolerance window** | How old (or far in the future) a webhook timestamp may be. Usually 300 s (5 minutes). |
| **Fail open / fail closed** | When a safety component breaks: let everything through (open) or block everything (closed). |
| **Lua script (Redis)** | A small program Redis runs atomically: nothing else runs in the middle. |

---

## 3. Topic by topic

### 3.1 Mental model: every hop is a trust decision (README §1)

**One-line idea:** a request crosses several places that each must decide whether to trust it, and the attacker uses the same HTTP client as everyone else.

**Analogy:** a package going through an airport. Check-in sees your passport, security scans the bag, the gate checks the boarding pass. If the gate just believes a sticker on the bag saying "already checked", anyone can print that sticker.

**The path a request takes (in words):**
1. A caller (browser, mobile app, partner, AI agent, script, **or attacker**) sends a request.
2. It crosses the first **trust boundary** (the line between "outside" and "ours") into the **edge**: CDN and WAF (web application firewall), which handle TLS and bot rules.
3. The **API gateway** authenticates (checks the JWT), does coarse authorization, rate limits, and checks schema and size.
4. It crosses a second trust boundary into the services: `orders-svc` calls `payments-svc` and `users-svc` over **mTLS**, and **each service does its own object-level authorization**.
5. Separately, a provider (Stripe, GitHub) sends a **signed** `POST /webhooks` into `billing-svc`.

**The three questions** (use them everywhere):

| Question | What it means | Who can answer it |
|---|---|---|
| **Who is calling?** | Two different identities: the **end user** (from a token) and the **workload** (the calling service, from mTLS/SPIFFE). Inside the mesh you need both. | Gateway for the user; mTLS for the service |
| **May they do this to *this* object, field, function?** | Function = which route. Object = which record. Field = which properties. | Only the service that owns the data knows who owns object 4711 |
| **How much may they do?** | Requests, query cost, money, messages. | Edge, gateway and service, each at its own level |

> **Interview tip:** asked to "secure a microservice architecture"? Structure the answer by the three questions, then by layer: **edge, gateway, mesh, service, data**. It shows you know which control sits where.

---

### 3.2 The OWASP API Security Top 10, 2023 (README §2)

**One-line idea:** OWASP (the Open Worldwide Application Security Project) lists the ten most common ways APIs fail.

| # | Category | What it looks like | Defense |
|---|---|---|---|
| **API1** | **Broken Object Level Authorization (BOLA)** | `GET /invoices/4712` returns another tenant's invoice | Check every object access in the owning service using the caller's identity; scope queries (`WHERE tenant_id = :caller_tenant`); unguessable IDs only as a *second* layer |
| **API2** | **Broken Authentication** | Tokens that never expire, `alg:none` JWTs accepted, no lockout on `/login`, API keys in URLs | Standard protocols (OAuth 2.0 / OIDC), verified signatures with a **pinned** (fixed) algorithm, short-lived tokens, rate-limited login endpoints |
| **API3** | **Broken Object Property Level Authorization** | Response leaks `passwordHash` or `isAdmin`; `PATCH /me {"role":"admin"}` works (mass assignment) | Explicit response schemas (DTOs) and per-role lists of writable fields |
| **API4** | **Unrestricted Resource Consumption** | `?limit=1000000`, GraphQL depth bombs, 50 MB uploads, an SMS endpoint with no cap | Size, page, depth and cost limits; timeouts; per-client budgets; spending caps on paid services |
| **API5** | **Broken Function Level Authorization** | A normal user calls `DELETE /admin/users/7` or `POST /users/7/role` | Deny-by-default route policy; admin functions on a separate service or host; central, tested role checks |
| **API6** | **Unrestricted Access to Sensitive Business Flows** | Bots buy all the concert tickets, mass-create referral accounts, scrape prices | Find the flows worth abusing; device fingerprinting, behaviour limits, CAPTCHA or step-up auth, per-entity quotas |
| **API7** | **Server-Side Request Forgery (SSRF)** | Webhook URL, "import from URL", or an OIDC `jwks_uri` fetch pointing at internal addresses | Module 10: resolve, check, pin the address; no redirects; egress proxy |
| **API8** | **Security Misconfiguration** | Verbose errors, permissive CORS, introspection on, no TLS inside, default passwords | Hardened config as code, secure defaults, config scanning in CI |
| **API9** | **Improper Inventory Management** | `/v1/` still running with the old bug; a forgotten `staging-api` holding production data | API inventory from gateway logs and specs; deprecation with a deadline; no production data outside production |
| **API10** | **Unsafe Consumption of APIs** | Trusting a partner API's answer (redirects, injection inside the returned data, huge payloads) | Treat third-party responses as untrusted input: validate, bound size, time out, use TLS |

**Two things interviewers like:**
1. **Three of the ten (API1, API3, API5) are authorization at different levels of detail** (object, property, function). Authorization is the biggest API problem, and **no scanner finds it reliably**, because a scanner doesn't know who *should* own what.
2. **API4 and API6 are both about "how much"**: API4 about resources (CPU, memory, money), API6 about business value (tickets, accounts). A perfectly authorized API can still be abused at scale.

---

### 3.3 REST authorization: object, property and function level (README §3)

**One-line idea:** every request must pass three separate checks: may you call this *function*, on this *object*, touching these *fields*?

**Analogy:** a hotel. *Function:* are you a guest at all (may you use the lifts)? *Object:* does your key open room 412, or only your own room? *Property:* you may use the minibar, but not change the room price on the bill.

#### How it works (§3.1)

Every request has three parts:
- a **subject**: user, tenant, roles, plus the calling service
- an **action**: the route and method
- a **resource**: one object and its fields

Take `PATCH /api/v1/orders/4711` with body `{"status":"refunded", "amount": 0}`:

| Level | The question | Who can answer it |
|---|---|---|
| **Function** (the `PATCH` on orders) | May this role call PATCH on orders at all? | Gateway or service |
| **Object** (`4711`) | May this subject touch order 4711? Needs the owner from the database. | **Only the service** (data layer) |
| **Property** (`status`, `amount`) | May this subject read/write `status`? `amount`? | **The service** (serializer / DTO), using a per-role field allowlist |

#### How it breaks (§3.2)

- **BOLA (object):** the handler loads the order by ID and never compares its owner to the caller.
  - Sequential IDs (4700, 4701, ...) make enumeration trivial.
  - **UUIDs (long random IDs) don't fix it.** IDs leak in URLs, logs, emails and other API responses.
- **BOPLA (property):** the handler returns the whole database object (e.g. `user.__dict__`), or copies the whole request body into it (mass assignment, the Module 09 lab).
- **BFLA (function):** admin routes are hidden in the UI but not enforced on the server. Or they are enforced by a naming rule at the gateway (`/admin/*`) that a differently named admin route like `/api/v1/users/7/promote` doesn't match.

#### The vulnerable handler and the attack (§3.3, §3.4)

The vulnerable code has three bugs in a few lines:
1. It loads order `oid` from the database with **no ownership check** (API1).
2. It loops over **every key in the request body** and sets it on the order, including `amount` and `owner_id` (API3, write).
3. It returns `order.to_dict()`, **every internal field**, such as `cost_price` and `fraud_score` (API3, read).
4. The `/refund` route only requires being logged in, so **any user can refund** (API5).

**The attack, in words:** log in as yourself, then loop over a range of order IDs (the README uses 4700 to 4800), sending a PATCH that sets each order to "refunded" with amount 0. Every other customer's order in that range is changed.

#### The fix (§3.5)

What the patched handler does, step by step:
1. Get the **subject** (user id, tenant, role) from the verified session.
2. Load the order with a query that includes **both** `id == oid` **and** `tenant_id == caller's tenant`. The tenant filter is inside the query itself.
3. If no order came back, or the policy says `can(subject, "order:update", order)` is false, return **404** (not 403, so you don't confirm the order exists).
4. Compare the body's fields with a **writable allowlist for the role**:
   - customer may write: `shipping_address`, `note`
   - support may write: `status`, `note`
   - anything else → **400** "fields not writable: [...]"
5. Save, then return **only the readable fields for the role**:
   - customer may read: `id`, `status`, `items`, `total`, `shipping_address`
   - support also sees `customer_id`
6. The refund route uses `@require_permission("order:refund")`: function level, **deny by default**.

#### Why it works, and what it doesn't cover (§3.6)

**Why it works:**
- The object check uses data **only the service has** (tenant and owner from the database).
- The tenant filter is **in the query**, so a forgotten `if` can't leak across tenants.
- Field lists are **explicit allowlists**. A new database column is neither readable nor writable until someone decides it should be.

**Not covered:**
- **Relationship bugs:** an order the user owns that points at an address they don't own.
- **List and search endpoints:** `GET /orders?customer_id=...` needs the same scoping.
- **Exports, reports and background jobs** that don't go through the handler.

The answer: put the scoping in a **repository layer** (one shared data-access module every path uses) or in **database row-level security**.

> **In production:** centralize the *decision* in a policy library or engine (OPA, Cedar, OpenFGA), but keep the *enforcement point* in the service, next to the data. A policy engine can't load order 4711 for you; the service loads it and passes the attributes.

#### Detection

- One principal touching **many distinct object IDs per minute**.
- A high ratio of **404/403** on object routes.
- **Sequential** ID access patterns.
- A response whose `tenant_id` differs from the caller's tenant. Log both and alert on a mismatch: that is a BOLA that **already happened**.

---

### 3.4 GraphQL hardening (README §4)

**One-line idea:** in GraphQL the client chooses how much work the server does, so you must calculate the cost of a query and reject it *before* running it.

**Analogy:** a restaurant where customers write their own order. "One of everything, for each person at every table, and for each of their friends" is one short sentence that empties the kitchen. A good waiter adds up the order before passing it to the chef.

#### How it works (§4.1)

1. One endpoint (`POST /graphql`), one schema. The **client** picks the shape of the answer.
2. The server **parses** the query, then **validates** it against the schema. **Validation is where your limits go:** depth, cost, aliases, introspection, persisted-query allowlist.
3. Then it **executes**: it calls a resolver for **every field of every object**. Example: `users` → 20 users × `posts` → 100 posts × `comments` → ...
4. **Field-level authorization** lives in the resolvers.

Everything a REST API spreads over many URLs sits behind **one URL**. So WAF rules, per-route rate limits and per-route authorization at the gateway **don't map onto GraphQL**.

#### How it breaks (§4.2)

| Weakness | What happens |
|---|---|
| **Introspection** | `__schema` gives attackers the full schema, including admin mutations not in the UI. Even with it off, **field suggestions** ("Did you mean `internalNotes`?") leak names, and tools like **Clairvoyance** rebuild schemas from them. |
| **Depth through cycles** | Real schemas loop: `User.posts → Post.author → User`. Each level multiplies by the list size, so **cost is exponential in depth**. |
| **Aliases** | Ask for the same field many times side by side. They also turn one HTTP request into many *operations*: 1,000 `login(otp: ...)` aliases (trying codes 0000 to 0999) beat a per-request rate limit. |
| **Batching** | A JSON array of operations (Apollo and others support it) multiplies everything again. Per-operation limits don't see it. |
| **Field-level authorization gaps** | The check is written on the main path (`Query.user(id)`), but the same `User` is reachable via `Post.author`, `Comment.author` or `node(id:)` without the check. Authorization belongs on the **type/field resolver**, not the entry point. |
| **Fragments and directives** | Their own DoS: fragment cycles, thousands of `@include` directives, or huge token counts that only the parser sees. |

#### The vulnerable code and the three attacks (§4.3, §4.4, Lab 11.1)

The vulnerable server goes **straight from parse to execute** with field authorization off, and for a JSON array it runs **every** operation with no cap.

The three attacks, described in words (numbers are from the lab):

| Attack | Shape | Size | Resolver calls | Which defense it beats |
|---|---|---|---|---|
| **Deep nesting** | Follow the cycle users → posts → comments → author → posts → comments → author → name (depth 8) | 99 bytes | **28,621** | none in place |
| **40 aliases** | The same depth-5 subtree (users → posts → comments → author → name, cost 1,121) repeated under 40 aliases | ~2 KB, depth 5 | **44,840** (40 × 1,121) | a depth limit |
| **Batch of 30** | 30 separate operations in a JSON array, no aliases, each costing 1,121 | ~2 KB | **33,630** (30 × 1,121) | depth limit + per-operation cost limit |

#### The fix (§4.5)

**Static cost analysis:** walk the parsed query once, before any resolver runs, and compute an upper bound on resolver calls.
1. Start with `multiplier = 1` at the top.
2. Each field **costs `multiplier`** (it runs once per parent object).
3. Going into a **list** field, multiply by its `first` argument, or by the schema's `assumed_size` if `first` is missing.
4. Count depth and aliases on the way. Reject introspection fields (names starting `__`) if introspection is off.

**Worked example:** `{ users { posts { title } } }`. `users` costs 1 and gives its children multiplier 20. `posts` costs 20, children get 20 × 5 = 100. `title` costs 100. Total **121**, exactly what the executor would do.

**The limits per request** (the lab's values):

| Limit | Value | Closes |
|---|---|---|
| Batch size | **≤ 3** operations | Repetition across operations |
| Query size | **≤ 4 KB** per operation | Parser work |
| Depth | **≤ 6** | Cycles |
| `first` | integer **1..50** | Huge pages |
| Aliases | **≤ 5**, summed over the whole batch | Repetition inside a query, alias brute force |
| Cost | **≤ 2,000**, summed over the whole batch | Anything that multiplies through wide lists |

**Field-level authorization** goes where the field is resolved, so every path to `User.email` is covered: return the email only if the viewer *is* that user, or has the `user:read_email` permission; otherwise return null.

> **Two checks inside `analyze()`:** it range-checks `first` (an integer in 1..50, otherwise a GraphQL error), and an unknown field gets a clean GraphQL error instead of a raw `KeyError`. See the lab's [patched/server.py](../modules/11-api-microservices/labs/graphql-cost-limits/patched/server.py), lines 46–62.

#### Why it works, and what it doesn't cover (§4.6)

**Why:** a query's cost depends only on the **document plus the schema**. So it can be computed in time **linear in the query's size**, before any database call. Each limit closes one multiplier:
- depth closes **cycles**
- the alias cap closes **repetition within a query**
- the batch rules close **repetition across operations**
- the cost budget catches **whatever multiplies through wide lists**

**Not covered:**
- **Resolvers that ignore `first`:** the bound is then a lie.
- **Single expensive fields** (search, reports): give them weights.
- **Floods of cheap queries:** pair with a per-client **cost budget per minute**. GitHub gives each user **5,000 points per hour** and caps a single query at **500,000 nodes**.

#### Persisted queries and introspection in production (§4.7)

- **Persisted queries (trusted documents):** at build time, extract every query your clients use and store them by **SHA-256 hash**. Production accepts **only** `{"id": "<hash>", "variables": {...}}`. Depth bombs and alias tricks disappear, because the attacker can only run queries you shipped. **The strongest GraphQL control for first-party clients.**
- **Pitfall:** Apollo's **Automatic** Persisted Queries (APQ) are a *caching* trick, **not** an allowlist. Any client can register any query by sending the hash plus the text. No security.
- Turn **introspection off** in production (Apollo Server 4 does this by default when `NODE_ENV=production`) and **disable field suggestions**. This is hygiene, not a control: the schema leaks through your JavaScript bundles and mobile apps anyway, so authorization must not depend on attackers not knowing field names.
- **Public** GraphQL APIs (GitHub, Shopify) can't use persisted queries, so they rely on cost analysis, cost budgets and mandatory pagination arguments.

#### Detection

- Log **cost, depth, aliases and batch size** per operation, with the client identity.
- Alert on **introspection attempts** and on clients who keep **hitting validation limits** (they are probing).
- Compare **executed resolver counts with the static estimate**. A gap means a resolver ignores pagination.

---

### 3.5 gRPC and protobuf (README §5)

**One-line idea:** gRPC being binary doesn't make it safe. It has the same authorization problems as REST, plus a few of its own.

**Analogy:** a letter written in shorthand is still a letter. Anyone with the shorthand key (the `.proto` file) can write one.

#### How it works (§5.1)

- gRPC is RPC over **HTTP/2**. The URL path is `/<package>.<Service>/<Method>`, e.g. `/orders.v1.Orders/GetOrder`.
- The body is **length-prefixed protobuf**. Request **metadata** travels as HTTP/2 headers.
- Services are defined in `.proto` files, and client and server code is generated from them.
- **Authentication** is usually **mTLS** (called *channel credentials*) plus a bearer token in the `authorization` metadata (*call credentials*).
- **Authorization** is done in **interceptors** (middleware).

#### How it breaks (§5.2)

| Problem | Explanation | Fix |
|---|---|---|
| **"It's binary, so it's safe"** | Anyone with the `.proto` (from a mobile app, a public repo, or **server reflection**) can call any method with **`grpcurl`** (a curl for gRPC). | Disable **server reflection** (`grpc.reflection.v1alpha.ServerReflection`, also `v1`) in production; authorize every method. |
| **proto3 default values** | In proto3, a field set to its default (`0`, `""`, `false`) looks exactly like "not set", unless declared `optional`. Code like "if `tenant_id` is set, check it" **skips the check** when the attacker sends `0`. And `UpdateUser{role: 0}` may mean "set role to ADMIN" if ADMIN is enum value 0. | Make the zero value of every enum **`UNSPECIFIED`** and reject it. Use `optional` or wrapper types where presence matters. |
| **Unknown fields** | Kept and re-sent by default. A proxy that "validates" a message and forwards the **original bytes** may pass fields it didn't understand to a newer backend. | Forward the re-built, validated message, or reject unknown fields. |
| **Size and time limits** | Many implementations cap received messages at **4 MB** by default, but people raise it to "unlimited" for uploads. Streams have no natural end: a client stream with no message-count limit is unrestricted resource consumption. | Keep size caps; limit stream message counts; **propagate deadlines and reject calls without one**. |
| **Transcoding exposure** | **gRPC-Gateway** and **Envoy's JSON transcoder** publish chosen gRPC methods as REST. Internal-only methods sometimes get mapped, or the REST path skips gateway rules written for gRPC paths. | Review what is mapped; apply policy to both paths. |
| **Metadata trust** | An interceptor that trusts `x-user-id` metadata is as weak as an HTTP handler trusting an `X-User-Id` header: anyone who can reach the port sets it. | Identity only from verified sources (mTLS peer, signed token). |

#### The vulnerable and patched interceptor (§5.3)

**Vulnerable:** the interceptor reads `x-user-id` from metadata and sets it as the current user. There is no method policy, and reflection is enabled.

**Patched, step by step:**
1. A **policy map** lists the scopes each method needs, e.g. `GetOrder` needs `orders:read`, `RefundOrder` needs `orders:refund`. **Any method not in the map is denied.**
2. Read the bearer token from the `authorization` metadata and **verify the JWT**: signature, `aud` = `orders`, `iss` = the internal issuer, `exp`.
3. If the method is unknown, the token is invalid, or the token's scopes don't include all the required ones → **PERMISSION_DENIED**.
4. Otherwise store the verified claims as the current principal and continue.
5. Server settings: `grpc.max_receive_message_length` = **1 MB** (`1 << 20`), and a secure port with **`require_client_auth=True`** (mTLS).

**Object-level checks** (is *this* order id the caller's?) still happen in the handler, just like REST. In Python, `context.auth_context()` in the handler gives the peer's verified certificate, so the handler can also check **which service** is calling.

> **Pitfall:** validation rules (`protoc-gen-validate` / `protovalidate`) check *shape* (lengths, ranges, formats). That is not authorization. "tenant_id must be > 0" doesn't say "tenant_id must be the caller's tenant".

---

### 3.6 Rate limiting (README §6)

**One-line idea:** a rate limiter decides whether key K may make one more request right now, and the algorithm decides what "N per T" really means.

**Analogy:** a nightclub that lets in 10 people per hour. If the bouncer resets his counter on the hour, 10 can come in at 7:59 and 10 more at 8:00. A better bouncer counts how many came in *during the last 60 minutes*.

#### How it works (§6.1)

- The **key** decides *what* you limit: API key, user, IP or IP prefix, tenant, route, or a combination.
- The **algorithm** decides *what "N per T" means* exactly.

#### The algorithms (§6.2)

The examples use the lab's limit: **10 requests per 60 seconds**.

| Algorithm | How it works | State per key | Guarantee | Boundary burst? | Notes |
|---|---|---|---|---|---|
| **Fixed window** | One counter per calendar window (e.g. per clock minute) | 1 counter | ≤ N per *calendar* window | **Yes, up to 2N in an instant** | Simplest. `INCR` + `EXPIRE` in Redis |
| **Sliding window log** | Keep the timestamp of every accepted request; allow if fewer than N in the last 60 s | up to N timestamps | ≤ N in **any** 60 s, exactly | No | Memory grows with N. Sorted set in Redis |
| **Sliding window counter** | `previous_count × (1 − f) + current_count`, where f = how far into the current window you are (0 to 1) | 2 counters | ≈ N in any window | No (small error) | Cloudflare's approach. **A good default** |
| **Token bucket** | A bucket holds up to C tokens and refills at r tokens per second. Each request takes one. | tokens + last time | Bursts ≤ C; at most C + r·T in any interval T | No | Explicit burst control. AWS API Gateway, Stripe |
| **Leaky bucket** | Requests join a queue that drains at a fixed rate r, capacity C | queue | Output exactly ≤ r | No | **Delays** instead of rejecting (smooths traffic, adds latency). NGINX `limit_req` is leaky-bucket-like |
| **GCRA** | Generic Cell Rate Algorithm: a token bucket stored as one timestamp | 1 timestamp | Same as token bucket | No | `redis-cell` |

**Worked numbers for 10 per 60 s:**
- **Token bucket:** C = 10, r = 10/60 ≈ 0.167 tokens/s, so **one new token every 6 s**. Over 60 s it can admit up to 20 (a full bucket, then a full refill), but **never a burst above 10**.
- **Sliding counter at a window boundary:** previous window = 10, current = 0, f = 0. Estimate = 10 × 1 + 0 = 10, so request 11 is refused. 6 s in (f = 0.1): 10 × 0.9 = 9, so there is room for 1.

#### How it breaks: the fixed window (§6.3, §6.4, Lab 11.3)

The vulnerable code works out the window number as `floor(now / 60)`, looks up the count for (key, window), refuses if it is ≥ 10, otherwise adds 1.

**The attack, in words:**
1. Find the window boundary. Read the `RateLimit-Reset` header (it tells you how many seconds until the window resets), or just assume windows start on the minute.
2. Send N requests **0.5 s before** the boundary.
3. Send N more **at** the boundary. The new window has a brand-new counter.

**Result in the lab:** with a limit of 10 per minute, **19 requests get through in half a second** (one slot was used by the probe). For a login or OTP (one-time password) endpoint, 2× per window **doubles brute-force speed**. With many keys or IPs, much worse.

#### The fix (§6.5)

- **Token bucket:** for each request, add `(now − last) × rate` tokens (capped at C), set `last = now`, and allow if at least 1 token is left (then subtract 1). Use a lock so two requests can't race. `now = max(now, last)` stops a backwards clock step from creating free tokens. No background timer: refill is calculated **lazily** from elapsed time.
- **Sliding window counter:** compute `prev × (1 − f) + curr + 1`; refuse if it is more than the limit; otherwise add 1 to the current counter.
- **The clock is a constructor argument.** That makes the lab deterministic, and it is good engineering: a limiter that calls `time.time()` directly can't be tested at the boundary, so nobody tests the boundary, which is how this bug survives.

#### Distributed rate limiting with Redis (§6.6)

**The problem:** with N replicas (copies of the service) each counting in its own memory, the real limit is **N × the configured one**, and it changes as you autoscale. You need **shared state**, and the classic Redis versions have race conditions:

| Broken pattern | What goes wrong |
|---|---|
| **GET, then SET, as two round trips** | Two replicas both read 9, both decide "under 10", both write 10. **11 requests allowed.** |
| **INCR, then EXPIRE, as two commands** | The replica crashes between them. The key **never expires**, so that user is **locked out forever**. |

**Fixes, from simplest:**
1. **Atomic fixed window:** `MULTI; INCR rl:k:<idx>; EXPIRE rl:k:<idx> 60; EXEC` (a transaction), or a Lua script. Atomic, but still a fixed window (still the 2× burst).
2. **Sliding log** in one Lua script on a sorted set: remove entries older than the window (`ZREMRANGEBYSCORE`), count (`ZCARD`), add the new one if under N (`ZADD` with a unique member), set expiry (`PEXPIRE`).
3. **Token bucket in Lua** (the README has the full script). Steps:
   1. Get the time from **the Redis server itself** (`redis.call('TIME')`), so replicas with skewed clocks agree.
   2. Read `tokens` and `ts` for the key (`HMGET`). Default: full bucket, now.
   3. Refill: `tokens = min(cap, tokens + max(0, now − ts) × rate)`.
   4. If tokens ≥ 1, take one.
   5. Write back (`HSET`), set expiry to the time to refill fully (`PEXPIRE cap/rate`), return 1 (allowed) or 0.

**Why Lua works:** a Lua script runs **atomically** on the Redis server. No other command runs in the middle, so read-modify-write is safe.
- Calling `TIME` inside a script is fine in **Redis 5+**, because scripts replicate their *effects* (the writes), not the script itself.
- **Redis Cluster** needs every key a script touches in the **same hash slot**. Use hash tags like `{user123}`.

> **In production:** decide the **failure mode** on purpose. If Redis is down: **fail open** (API stays up, but attackers get unlimited requests during the outage) or **fail closed** (a limiter outage becomes an API outage)? Common answer: **fail open with a coarse local in-memory limiter as a fallback, and alert.** (For login brute force you might prefer fail closed.)

#### Where and what to limit (§6.7)

- **Layered:**
  - coarse **per-IP** limits at the edge (cheap, stops floods)
  - **per-identity** limits at the gateway
  - **per-business-action** limits in the service: e.g. **5 password resets per account per hour**, **3 SMS per phone number per day**, cost budgets for GraphQL
- **Keys:**
  - **Never only by IP.** NAT (address sharing) and mobile carriers put thousands of users behind one IP, and attackers rotate IPs.
  - For **IPv6**, limit by **/64 prefix**, because one host can use a whole /64 (2^64 addresses).
  - **Don't key on a header the client controls**, like `X-Forwarded-For` from an untrusted hop.
- **Responses:** `429 Too Many Requests` with `Retry-After` (RFC 6585 and RFC 9110), plus `RateLimit-*` headers so well-behaved clients back off. **But the headers also tell attackers where the window boundary is**, which is exactly what the lab exploits.

> **Note (addition, not in the README):** a home or office often gets a whole /56 or /48 of IPv6, which holds 256 or 65,536 different /64s. So an attacker can still rotate within their allocation. Consider an extra, looser limit on the /56 or /48 as well.

---

### 3.7 API gateways (README §7)

**One-line idea:** a gateway is good at *authentication* and coarse route rules, but it cannot know who owns an object, so it can never fix BOLA.

**Analogy:** a building's front desk. It checks your ID badge and which floors you may visit. It has no idea which desk drawer on floor 4 is yours.

#### What a gateway is good for (§7.1)

A gateway (Kong, Envoy, AWS API Gateway, Apigee, NGINX) is a reverse proxy with policy:
- TLS termination
- **Authentication:** verify the JWT signature, `iss`, `aud`, `exp`; validate API keys
- Coarse **function-level** authorization (scopes per route)
- Rate limits and quotas
- Request size limits
- Schema validation against OpenAPI (the REST API spec format)
- CORS, routing
- **Central logging**, which is also how you build your **API inventory** (API9)

#### What it can't do, and how it breaks (§7.2)

| Failure | What happens | Fix |
|---|---|---|
| **Object-level authorization** | The gateway doesn't know order 4711 belongs to tenant B. | BOLA must be fixed **in the service**. |
| **Header trust** | The gateway verifies the JWT and adds `X-User-Id: 42`. The service trusts that header. Anything else that can reach the service (another pod, a debugging port-forward, an SSRF) sets `X-User-Id` itself. Also, if the gateway **doesn't strip** the client's own copy of that header, the client's `X-User-Id: 1` passes straight through (and the service may read the first one). | The gateway **strips inbound copies of every header it sets**. Better: mint a signed internal token (below). |
| **Bypass** | A service reachable directly (a public load balancer created by default, a Kubernetes `NodePort`, a forgotten DNS name) skips every gateway control. | **Network policy and mTLS**, so the service accepts only the gateway's identity. |
| **Path normalization differences** | The gateway allows `/public/*` and blocks `/admin/*`. The backend reads `/public/..%2fadmin/users`, `/ADMIN/users` or `/admin;x=y/users` differently and serves the admin route. | **Normalize once** (decode, resolve dot segments, reject ambiguous encodings), and make the backend enforce its **own** function-level policy too. |

**The patched design, in words:**
1. The client talks to the gateway.
2. The gateway **strips all `X-User-*` headers**, verifies the JWT, and **mints a short-lived internal token** (e.g. `aud=orders`, `sub=42`).
3. It calls the service over **mTLS**.
4. The service accepts the connection **only if the peer is the gateway's SPIFFE ID**, verifies the internal token, and does **object authorization itself**.

> **Pitfall:** "the gateway does auth" usually means the gateway does *authentication*. Ask: "what happens when an authenticated user changes an ID in the URL?" If the answer involves the gateway, there is a BOLA.

---

### 3.8 Service-to-service authentication (README §8)

**One-line idea:** every service must know, with cryptographic proof, *which service* is calling it and *on behalf of which user*.

**Analogy:** in an office, being inside the building doesn't let you open the safe. The safe asks "who are you?" (your badge) and "who sent you?" (a signed note from the customer).

#### Why network location is not identity (§8.1)

The old model, "anything inside the VPC (virtual private cloud network) is trusted", fails the moment:
- one workload is compromised, or
- an SSRF (Module 10) lets an attacker send requests from inside.

Every service must answer two questions, both from something **cryptographically verified** (not an IP address, not a header):
1. **Which workload is calling me?** (workload identity)
2. **On behalf of which user?** (end-user identity)

#### mTLS (§8.2)

In normal TLS only the server shows a certificate. In **mutual TLS**:
1. Client sends `ClientHello`.
2. Server replies `ServerHello`, its `Certificate`, a **`CertificateRequest`** (asking for the client's certificate), ..., `Finished`.
3. Client sends its own `Certificate`, e.g. with URI SAN (subject alternative name) `spiffe://prod.example/ns/shop/sa/orders`.
4. Client sends `CertificateVerify`: a **signature over the handshake transcript** with its private key. This proves it holds the key, not just a copy of the certificate.
5. Client sends `Finished`.
6. Server checks: does the chain lead to a **trusted CA**? Is it **not expired**?
7. Then the step people skip: **AUTHORIZE.** Is `spiffe://.../sa/orders` allowed to call `/payments.v1.Payments/Capture`?

**The key point:** "requires a valid client certificate from our CA" is only **authentication**. If every workload has a certificate from the same CA, that **authorizes everyone to call everything**. The server must check the peer's identity (SPIFFE ID or SAN) against a **policy**.

Operationally, mTLS needs **short-lived certificates and automatic rotation**, which is why it usually comes from a mesh or SPIRE rather than being done by hand.

#### SPIFFE in one page (§8.3)

**SPIFFE** (Secure Production Identity Framework For Everyone) standardizes workload identity:

| Piece | What it is |
|---|---|
| **SPIFFE ID** | A URI: `spiffe://<trust-domain>/<path>`, e.g. `spiffe://prod.example/ns/shop/sa/orders`. The **trust domain** is your organization's identity namespace. |
| **SVID** | The document that carries the ID. **X.509-SVID**: the ID is in the certificate's URI SAN, used for mTLS. **JWT-SVID**: the ID is in `sub`, used when TLS ends at a proxy and you need something that survives the hop. |
| **Workload API** | A local **Unix socket** where a workload fetches its SVIDs and the trust bundle (the CA certificates). **No secret is needed to start**: the agent identifies the caller from kernel facts (PID → cgroup → container → Kubernetes pod and service account). |
| **SPIRE** | The reference implementation: a **server** (the CA, holding registration entries) and an **agent** on each node. |
| **Node attestation** | Proves which machine the agent runs on, e.g. an AWS instance identity document or a Kubernetes projected service-account token. |
| **Workload attestation** | Maps a process to registration entries using **selectors** like `k8s:ns:shop`, `k8s:sa:orders`. |

**The flow, in words:** a pod running as service account `orders` asks its local SPIRE agent over the Unix socket. The agent (which the SPIRE server already trusts through node attestation) works out "PID 4242 is pod shop/orders, its selectors match the entry for `spiffe://prod.example/ns/shop/sa/orders`" and hands back an **X.509-SVID valid for 1 hour**.

Istio, Linkerd and Consul also issue SPIFFE-format identities, so a **SPIFFE ID is the common language** for policies across them. Module 15 goes deeper.

#### Passing the end user's identity with JWTs (§8.4)

mTLS says *orders-svc* is calling. It doesn't say *for whom*. Options, **worst to best**:

| # | Option | Problem |
|---|---|---|
| 1 | **Header from the gateway** (`X-User-Id`) | OK only if the service accepts connections from the gateway alone (enforced by mTLS) and the gateway strips client copies. One misrouted request and it is forgeable. |
| 2 | **Forward the user's external access token** to every service | Every service that receives it can **replay** it to every other service. Its `aud` is the public API, so services can't tell "meant for me" from "meant for someone else". |
| 3 | **Token exchange at the boundary** (OAuth 2.0 Token Exchange, **RFC 8693**, or a gateway-minted internal token) | **Best.** |

**How option 3 works:**
1. The gateway verifies the external token.
2. It issues a **short-lived internal token** with:
   - `aud` = the target service (e.g. `payments`)
   - `sub` = the user (e.g. `user:42`)
   - `scope` narrowed to what this call needs (e.g. `payments:capture`)
   - `act` (actor) = the calling service's SPIFFE ID
   - plus `iss` (e.g. `https://sts.internal`) and `exp`
3. Each hop that calls further **exchanges again** for a token bound to the next service.

**What the receiving service checks:**
1. The signature, with a **pinned algorithm**.
2. `iss` is the expected issuer.
3. **`aud` is itself.**
4. `exp` hasn't passed.
5. **`act.sub` matches the mTLS peer.**
6. Then it authorizes on **both**: "may user 42 capture this payment, **and** may orders-svc ask for that?"

#### The confused deputy (§8.5)

A **deputy** is a service that holds power and uses it for someone else. It is **confused** when it uses its *own* power for a requester who *lacks* that power. (Term from Norm Hardy, 1988.)

**The example, step by step:**
1. A user in **tenant A** sends `POST /exports` asking for document `B-991`.
2. `export-svc` holds a storage credential that can read **all** tenants (it serves everyone).
3. It fetches `B-991` with **its own** credential.
4. `storage-svc` thinks "export-svc may read anything" and returns it.
5. Tenant B's document goes to tenant A.

**Two fixes (apply both):**
1. **The deputy checks the requester first:** `policy.can(user, "doc:read", doc_id)`, else 404.
2. **Better: don't use the deputy's power at all.** Exchange the user's token for one with `audience="storage"`, `scope="doc:read"`. Storage then checks: `aud` is me, `sub` (the user) owns the document, `act` is export-svc.

**Why fix 2 is stronger:** the decision moves to where the data is, and the "read all tenants" credential is **removed from export-svc entirely**. A compromised export-svc can then only read what its current users can read.

**The same pattern elsewhere:** AWS uses `aws:SourceArn` / `aws:SourceAccount` conditions to stop cross-account confused deputies; OAuth clients; and **LLM agents** that call tools with the agent's own credentials on behalf of a user (Module 21).

---

### 3.9 Service mesh (README §9)

**One-line idea:** a mesh gives every service automatic mTLS, identity and per-caller policy without code changes, but it still can't do object-level or real end-user authorization.

**Analogy:** every office gets a receptionist who checks the badge of anyone walking in and only lets in the departments on the list. The receptionist still can't tell which files on your desk a visitor may read.

#### How it works (§9.1)

A mesh (Istio, Linkerd, Consul, Cilium) puts a **proxy next to every workload**, either as a sidecar or as a per-node ("ambient") proxy.
- The app talks plain HTTP to its local proxy.
- Proxy-to-proxy traffic is **mTLS with SPIFFE identities**, with certificates **rotated about every 24 hours**.
- A **control plane** (CA, config, policy) gives the proxies their identities, certificates and rules.

You get, **without changing application code**:
- automatic mTLS with rotation
- workload identity
- L7 (application-layer) authorization policies by **source identity, method and path**
- telemetry for every call

#### Istio example: strict mTLS plus an allowlist (§9.2)

```yaml
apiVersion: security.istio.io/v1
kind: PeerAuthentication
metadata: { name: default, namespace: shop }
spec:
  mtls: { mode: STRICT }      # PERMISSIVE (the migration default) also accepts plaintext
---
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata: { name: payments-allow, namespace: shop }
spec:
  selector: { matchLabels: { app: payments } }
  action: ALLOW               # once any ALLOW policy selects a workload, unmatched requests are denied
  rules:
  - from: [{ source: { principals: ["cluster.local/ns/shop/sa/orders"] } }]
    to:   [{ operation: { methods: ["POST"], paths: ["/payments.v1.Payments/Capture"] } }]
```

In words:
1. **PeerAuthentication, `STRICT`:** every workload in namespace `shop` accepts **only mTLS**. `PERMISSIVE` (the default during migration) also accepts plaintext.
2. **AuthorizationPolicy** on the `payments` app: **only** the `orders` service account may send `POST /payments.v1.Payments/Capture`. Because an ALLOW policy now selects payments, **everything else is denied**.

#### What a mesh does not do (§9.3)

- **Object-level authorization.** It sees `POST /Capture` from orders, not "order 4711 belongs to tenant B".
- **End-user authorization**, unless you add JWT validation (`RequestAuthentication`) and claim-based policies, and even then only coarse checks.
- **Protect traffic that skips the proxy:** `hostNetwork` pods, workloads outside the mesh, or an app that can reach the network directly if the traffic-redirect rules aren't enforced.
- **Protect you from `PERMISSIVE` mode left on** after migration: it accepts plaintext from anyone who can reach the pod.
- **Fix bad policy.** `principals: ["*"]` or a namespace-wide ALLOW is the mesh version of "any valid client cert is authorized".

> **Interview tip:** "We have Istio" is not an answer to "how do services authorize each other?" Ask: is mode **STRICT everywhere**? Are there **ALLOW policies per workload**, or a blanket allow? Where do **object-level checks** happen?

---

### 3.10 Webhooks (README §10)

**One-line idea:** a webhook receiver is a public URL anyone can POST to, so the signature check is the only lock, and it must also check *freshness* and *uniqueness*.

**Analogy:** a signed cheque. The signature proves the account holder wrote it. It doesn't stop someone cashing the same cheque twice, or cashing one from last year. The bank needs a date check and a list of cheques already paid.

#### How it works (§10.1)

A provider (Stripe, GitHub, Slack, your own platform) POSTs events to a URL the consumer registered. The receiver is **a public, unauthenticated endpoint by design**, so the only thing between it and the internet is the signature scheme.

**Stripe-style header:**
`Webhook-Signature: t=1797795292,v1=<hex HMAC-SHA256(secret, "1797795292." + raw_body)>`
- `t` = when it was signed (Unix seconds).
- `v1` = the HMAC of the timestamp, a dot, and the **raw body bytes**.

**What the receiver must do, in order:**
1. Is the header **present**? Parse `t` and **all** `v1` values (with length limits).
2. Is **|now − t| ≤ 300 s**?
3. Compute the HMAC over `t + "." + RAW body`, compare with **`compare_digest`**, against **each active secret**.
4. **Claim the event id** (replay cache or unique key).
5. Process it (**idempotently**) and return 2xx quickly.

**Real schemes differ:**

| Provider | What is signed | Freshness |
|---|---|---|
| **Stripe** | `t=`, `v1=` as above | **300 s** default tolerance |
| **Slack** | `v0:` + timestamp + `:` + body | **5 minutes** |
| **Standard Webhooks** spec | headers `webhook-id`, `webhook-timestamp`, `webhook-signature`; the **id is inside the signed content** | timestamp |
| **GitHub** | `X-Hub-Signature-256` signs **only the body**, **no timestamp** | none, so receivers must **deduplicate on the `X-GitHub-Delivery` id** |

#### How it breaks (§10.2)

| Bug | What goes wrong |
|---|---|
| **Optional verification** ("if there is a header, verify it") | No header means no check. (Lab 11.2, forge.) |
| **Verifying parsed JSON instead of raw bytes** | Re-serializing (parse then dump) changes whitespace and key order, so genuine signatures fail. Someone "temporarily" turns verification off, and it stays off. |
| **No timestamp, or a signed timestamp never compared with the clock** | Captured deliveries are valid forever. (Lab 11.2, stale.) |
| **No replay cache or idempotency** | The same signed event is processed again and again. (Lab 11.2, replay.) Providers also retry legitimately, so idempotency is needed for correctness anyway. |
| **Non-constant-time comparison (`==`)** | Leaks how many leading characters matched. Hard to exploit over a network, trivial to avoid. |
| **One global secret, never rotated** | And pasted into logs, tickets and CI variables. |
| **Trusting the event as fact** | `payment.succeeded` is a **hint to go and check**, not proof of payment. |

#### The vulnerable receiver and the attacks (§10.3, §10.4, Lab 11.2)

The vulnerable receiver only verifies **if** the header exists; signs `t` but never checks it against the clock; compares with `!=` (not constant time); and credits the account with **no replay check**.

**The three attacks, in words:**
1. **Forge:** POST your own `payment.succeeded` event for 1,000,000, with **no signature header at all**.
2. **Replay:** capture one genuine delivery (from a logging proxy, verbose app logs, or a request-bin used during integration testing) and POST the identical bytes and header again. Credited every time.
3. **Stale:** replay a delivery captured **an hour ago**. Its timestamp is authentic but old, and nothing compares it with the clock.

#### The fix (§10.5)

Settings: `SECRETS = [CURRENT_SECRET, PREVIOUS_SECRET]` (rotation), `TOLERANCE = 300` seconds.

`verify()` step by step:
1. Header missing, or **longer than 1,024 characters** → "missing signature".
2. Split on commas. Keep `t` only if it is **all digits and ≤ 12 digits**. Collect **every** `v1` that is **exactly 64 characters** (a hex SHA-256).
3. No `t` or no `v1` → "malformed signature header".
4. **|now − t| > 300** → "timestamp outside tolerance".
5. Build the signed string from the **raw bytes as received**: `"<t>."` + body.
6. For **each secret**, compute the expected HMAC and compare with **`hmac.compare_digest`** against **each** `v1`. Any match → OK.
7. Otherwise → "bad signature".

After `verify()` and parsing the JSON: **claim the event id** (in Redis: `SET evt:<id> 1 NX EX 600`, meaning "set only if not already there, expire in 600 s"). If the id was already claimed, return **200 "duplicate ignored"**, so the provider stops retrying.

#### Why it works (§10.6)

- The **MAC binds the timestamp and the exact bytes to the secret**, so an attacker can neither forge nor alter a delivery.
- The **tolerance** limits a captured delivery's useful life to **5 minutes**.
- The **replay cache**, whose TTL (time to live) is longer than that window, covers those 5 minutes. It only has to remember **10 minutes** of event ids, because the clock rejects everything older.
- Accepting **several secrets and several `v1` values** allows rotation with no downtime:
  1. Add the new secret to the receiver.
  2. Have the provider sign with **both**.
  3. Remove the old one.

**Not covered:**
- An **in-memory cache is per replica** and lost on restart. Use Redis `SET NX EX`, or better, a **`UNIQUE(event_id)` insert in the same database transaction** as the side effect.
- **A leaked secret defeats everything.** So for high-value events, **confirm by fetching the object from the provider's API**. Prefer **asymmetric signatures** (Ed25519, where the receiver holds only a public key) when the provider offers them.
- **Clock skew** beyond the tolerance breaks genuine deliveries. Run NTP (network time sync).

#### The sending side (§10.7)

If *your* platform sends webhooks, your customers choose the URL, so **every delivery is a potential SSRF** (Module 10 §2.10):
- resolve, check and pin addresses; **don't follow redirects**
- send from an **isolated egress pool**
- cap response sizes and timeouts

And sign properly:
- sign every delivery as above, with an **event id and timestamp inside the signed content**
- **one secret per endpoint**
- support **two active secrets** for rotation
- **retry with backoff**, which means receivers need idempotency

#### Detection (from the lab)

- Count rejections **by reason** (missing signature, bad signature, timestamp outside tolerance, duplicate). A spike in missing/bad = someone probing. Duplicates from a non-provider IP = a replay attempt.
- Alert on deliveries from outside the provider's published IP ranges (a signal, not a control).
- **Reconcile** webhook-driven credits against the provider's API daily.

---

### 3.11 Further reading, ethics and the law (README end sections)

**Further reading** (from the README):
- OWASP API Security Top 10, 2023; OWASP Cheat Sheets: GraphQL, REST Security, Microservices Security, Authorization.
- GraphQL spec (spec.graphql.org); GraphQL Foundation security best practices; GitHub GraphQL "Rate limits and node limits".
- IBM "GraphQL Cost Directives" (`@cost`, `@listSize`); Escape's `graphql-armor`; Apollo "Safelisting with persisted queries".
- gRPC docs (Authentication, Interceptors, Deadlines); Protocol Buffers "Field presence" (proto3 `optional`).
- RFC 6585 (429), RFC 9110 (Retry-After), draft-ietf-httpapi-ratelimit-headers.
- Cloudflare's sliding-window-counter blog post; Stripe "Scaling your API with rate limiters"; Redis rate-limiting patterns and `EVAL` semantics.
- SPIFFE/SPIRE docs (spiffe.io); *Solving the Bottom Turtle* (the SPIFFE book).
- RFC 8693 (Token Exchange), RFC 8705 (OAuth mTLS, certificate-bound tokens), RFC 9068 (JWT access tokens), RFC 8725 (JWT best practices).
- Istio security docs (PeerAuthentication, AuthorizationPolicy, best practices).
- Norm Hardy, "The Confused Deputy", 1988.
- Stripe, Slack and GitHub webhook verification docs; the Standard Webhooks spec (standardwebhooks.com).

**Ethics and legal note:**
- **BOLA testing against production reads real people's data.** Use two test accounts you control and stop at the first proof.
- **Resource-exhaustion tests** (GraphQL cost, rate-limit bursts) can take down shared systems for everyone. Most bug bounty programs **forbid DoS testing**. Show the cost of *one* query; don't run it in a loop.
- **Never replay real payment webhooks or use a leaked webhook secret**, even "just to prove it".
- Only test the labs, systems you own, or explicitly authorized scope. Unauthorized access and disruption are crimes (CFAA in the US, Computer Misuse Act in the UK, and similar laws).

---

## 4. Labs, with full answers

All three labs are standard-library Python servers on `127.0.0.1`. Each `test.sh` starts the vulnerable server, runs the exploit (it must succeed), starts the patched server, runs the exploit again (it must fail), and runs a functional check (the patched server must still work for normal use). A run only counts if the exploit printed a verdict; a crash counts as neither.

**How to run them:** from each lab's folder, `bash test.sh`. Works on a Mac, the `lab` VM, or the lab container (`make lab-shell`). The repo-wide `make test-labs M=11` (or `bash scripts/test-labs.sh 11`) runs all three, also on a Mac.

**Results while writing this sheet** (macOS, Python 3.15, run directly): all three **PASS**.

### Lab 11.1: GraphQL cost limits

[LAB.md](../modules/11-api-microservices/labs/graphql-cost-limits/LAB.md) · [SOLUTION.md](../modules/11-api-microservices/labs/graphql-cost-limits/SOLUTION.md) · [exploit/](../modules/11-api-microservices/labs/graphql-cost-limits/exploit/) · ★★★☆☆ · 60–90 min · port 19201

**Goal:** with small requests (100 bytes to 2 KB), force **more than 25,000 resolver calls** in one HTTP request, three different ways. Then patch the server so all three are rejected **before any resolver runs**, while normal queries still work.

**The setup:**
- `support/minigql.py` is a tiny GraphQL-like engine over a **cyclic** schema: `User → posts → Post → comments → Comment → author → User → ...`
- Data: **20 users, 5 posts per user, 5 comments per post** (100 posts, 500 comments).
- Every response includes `extensions.resolverCalls`, the number of field resolutions done. The lab measures **work, not time**, so results are the same on any machine. (In a real test you'd watch latency, CPU and database load.)

**Reading the schema** (introspection is on in the vulnerable server): types Query (`user`, `users`, `__schema`), User (`id`, `name`, `email`, `posts`), Post (`id`, `title`, `author`, `comments`), Comment (`id`, `body`, `author`). **Cycles:** User → Post → User (via `Post.author`) and User → Post → Comment → User (via `Comment.author`). Also, every user's `email` is readable by anyone.

**How the work grows:** lists multiply (`users` ×20, `posts` ×5, `comments` ×5); single objects (`author`) don't. For a normal query: `users` 1, `name` 20, `posts` 20, `title` 100 ... A query of users → posts → comments → author → name costs **1,121**. Measured cost by depth for the cycle query:

| Depth | Resolver calls |
|---|---|
| 2 | 21 |
| 3 | 121 |
| 4 | 621 |
| 5 | 1,121 |
| 6 | 3,621 |
| 7 | 16,121 |
| 8 | **28,621** |

Two more levels would be about 600,000.

**The bug** ([vulnerable/server.py](../modules/11-api-microservices/labs/graphql-cost-limits/vulnerable/server.py)):
- Lines 26–31, `run_one()`: parse (line 29) then **execute straight away** (line 30), with `field_authz=False` (line 27). Nothing estimates the work first.
- Lines 61–62: a JSON array runs **every** operation, no cap.
- Introspection on; `User.email` returned to anyone.

**The attack, in words** (steps in [SOLUTION.md](../modules/11-api-microservices/labs/graphql-cost-limits/SOLUTION.md) §3, code in [exploit/](../modules/11-api-microservices/labs/graphql-cost-limits/exploit/)):
1. **Depth:** walk the User → Post → Comment → User cycle twice (depth 8). 99 bytes, 28,621 calls, a **448 KB** response (about 4,500× amplification on the response alone).
2. **Width (beats a depth limit of 6):** the depth-5 subtree (cost 1,121) under 40 aliases. Depth stays 5; work is 40 × 1,121 = 44,840.
3. **Batching (beats depth ≤ 6 plus cost ≤ 2,000 per operation):** 30 copies of the 1,121 subtree in one JSON array. Each is under both limits; total 33,630.

**Real output** (`bash test.sh`, run while writing this sheet):
```
== exploit vs vulnerable ==
[ deep nesting] request    99 bytes -> HTTP 200, resolverCalls= 28621
[   40 aliases] request  2166 bytes -> HTTP 200, resolverCalls= 44840
[  batch of 30] request  2010 bytes -> HTTP 200, resolverCalls= 33630
max resolver calls from one request: 44840 (threshold 25000)
EXPLOIT SUCCEEDED: a single small request forced unbounded server work
== exploit vs patched ==
[ deep nesting] request    99 bytes -> HTTP 400, resolverCalls=     0, error: query depth 8 exceeds 6
[   40 aliases] request  2166 bytes -> HTTP 400, resolverCalls=     0, error: 40 aliases exceeds 5
[  batch of 30] request  2010 bytes -> HTTP 400, resolverCalls=     0, error: batch size must be 1..3
max resolver calls from one request: 0 (threshold 25000)
EXPLOIT FAILED: every expensive query was rejected before execution
== functional check vs patched ==
legit query: HTTP 200, 5 users, resolverCalls=186, emails={0: None, 1: None, 2: None, 3: 'user3@example.test', 4: None}
small batch: HTTP 200 -> [{'data': {'user': {'name': 'user1'}}, 'extensions': {'resolverCalls': 2}}, {'data': {'user': {'name': 'user2'}}, 'extensions': {'resolverCalls': 2}}]
introspection: HTTP 400 -> introspection is disabled
LEGIT OK
PASS: exploit succeeds on vulnerable, fails on patched
```
`resolverCalls = 0` on every rejection: the decision came from the document alone.

**The fix** ([patched/server.py](../modules/11-api-microservices/labs/graphql-cost-limits/patched/server.py)): parse → **validate everything** → execute.
- Lines 26–32: the limits. `MAX_QUERY_BYTES = 4096`, `MAX_DEPTH = 6`, `MAX_ALIASES = 5`, `MAX_PAGE = 50`, `MAX_COST = 2000`, `MAX_BATCH = 3`, introspection only if `GQL_INTROSPECTION=1` (dev only).
- Lines 35–67, `analyze()`: the cost walk from §3.4. It also rejects unknown fields and any `first` that isn't an integer in 1..50 (booleans rejected too). It stops early once past the depth limit so the walk itself stays cheap.
- Lines 70–83, `validate()`: per operation, query is a string ≤ 4 KB, parses (deep nesting that crashes the parser becomes "query nesting too deep"), depth ≤ 6, aliases ≤ 5.
- Lines 86–112, `handle()`: batch size must be 1..3; **validate every operation before executing any**; **sum** aliases and cost over the batch (≤ 5 and ≤ 2,000); only then execute, with `field_authz=True`.
- Line 131: request body over **64 KB** → 413.

| Limit | Value | Stops |
|---|---|---|
| Request body | 64 KB | Huge payloads before JSON parsing |
| Query size | 4 KB | Parser work and recursion |
| Depth | 6 | Cycles compounding (attack 1) |
| Aliases, summed over batch | 5 | Repetition side by side (attack 2), alias brute force |
| `first` | 1..50 | Asking for a million items; non-integer `first` |
| Cost, summed over batch | 2,000 | Everything that multiplies |
| Batch size | 3 | The request-level multiplier (attack 3) |
| Validate all before executing any | n/a | Half-run batches; wasted work on rejected requests |
| Introspection off | n/a | Free schema reconnaissance |
| `field_authz=True` | n/a | `email` leaking to non-owners |

**The cost budget catches the variants that dodge the cheap checks** (real outputs from SOLUTION.md §3 step 7):
- depth 6, no aliases, but expensive → `query cost 3621 exceeds 2000`
- a batch of 3 operations costing 1,121 each → `query cost 3363 exceeds 2000` (the **sum** is checked)
- a page size of 1,000 → `'first' must be an integer in 1..50`
- 6 aliases → `6 aliases exceeds 5`

A single 1,121-cost query is allowed, and the estimate matches the real work exactly (`resolverCalls: 1121`). With viewer `X-User-Id: 1`, user 0's email comes back `null` and user 1's own email is shown.

**Why validate all before executing any?** Otherwise an attacker puts the expensive operations first and a deliberately invalid one last: the work gets done *and* the request is rejected.

**What test.sh checks:** starts the vulnerable server on 19201, the exploit must exit 0 and print `EXPLOIT SUCCEEDED`; the patched server must make it exit 1 with `EXPLOIT FAILED`; then `--legit` against the patched server must print `LEGIT OK`. The legit check: a realistic query (5 users × 3 posts × 3 comments with authors, viewer = user 3) returns 200 with cost 186, only user 3's email visible; a batch of 2 small queries works; introspection returns 400. **Result here: PASS.**

**Not covered:** resolvers that ignore `first` (enforce page caps in resolvers too); single expensive resolvers (need weights); fragments, fragment cycles, directives and variables (this mini-engine has none; real servers need parser limits, and graphql-js rejects fragment cycles); floods of cheap requests (per-client cost budget per minute plus Lab 11.3); introspection-off is obscurity, not access control.

**Detection:** log cost, depth, aliases and batch size per operation with the client; alert on p99 cost jumps and repeated validation rejections; alert on `__schema`/`__type` in production; compare executed vs estimated resolver counts.

**Common mistakes:** shell quoting breaks the JSON (`bad JSON`); a string `first` like `"5"` (400 on both servers); asking for a field on the wrong type; an object field with no `{ ... }` subfields; checking cost **per operation** instead of summed over the batch (a batch of three 1,121 queries then gets through); `Address already in use` (an old server still on 19201).

**Practice question:** what does `{ users(first: 2) { posts { comments(first: 1) { body } } } }` cost? `users` 1 → children ×2; `posts` 2 → children ×10; `comments` 10 → children ×10; `body` 10. **Total 23.**

---

### Lab 11.2: Webhook signatures

[LAB.md](../modules/11-api-microservices/labs/webhook-signature/LAB.md) · [SOLUTION.md](../modules/11-api-microservices/labs/webhook-signature/SOLUTION.md) · [exploit/](../modules/11-api-microservices/labs/webhook-signature/exploit/) · ★★☆☆☆ · 45–60 min · port 19202

**Goal:** a payments provider (`support/provider.py`, modelled on Stripe) sends `payment.succeeded` events; the receiver credits the customer's balance. Credit money with no payment in three ways (forge, replay, stale). Then patch the receiver so all three fail while genuine deliveries, **including ones signed during key rotation**, still work.

**How the provider signs** (`support/provider.py`):
- The body is compact JSON: `{"id":"evt_...","type":"payment.succeeded","created":<t>,"data":{"account":"acct_1","amount":50}}`.
- Header: `Webhook-Signature: t=<t>,v1=<hex HMAC-SHA256(secret, "<t>." + raw_body)>`. During rotation it can send one `v1=` per active secret.
- Two lab secrets: `CURRENT_SECRET` and `PREVIOUS_SECRET`. (In production: one per endpoint, 32+ random bytes, in a secret manager.)

**What an HMAC proves, and doesn't:**

| Property | What provides it | Vulnerable receiver |
|---|---|---|
| **Authenticity** (from the provider, unchanged) | HMAC, checked every time | only if the header is present |
| **Freshness** (sent recently) | `t` inside the MAC **and** compared with the clock | `t` never compared |
| **Uniqueness** (processed once) | replay cache / idempotency on the event id | none |

**The four bugs** ([vulnerable/server.py](../modules/11-api-microservices/labs/webhook-signature/vulnerable/server.py), `do_POST`, lines 59–78):
1. **Line 64:** `if sig_header:` — verification only runs **if** the header is present. No header, no check.
2. **Line 66:** `t` is put into the signed string but **never compared with the clock**.
3. **Line 74:** no replay or idempotency check before crediting.
4. **Line 68:** the MAC is compared with `!=`, not constant time (minor next to 1–3).

Also: `parse_sig_header()` (lines 31–36) builds a dict, so with two `v1=` entries **only the last one survives**. That breaks rotation.

So the receiver has three paths: no header → credit (bug 1); header with a bad MAC → 401; header with a good MAC → credit, for any `t`, any number of times (bugs 2 and 3).

**The attacks, in words** (steps in [SOLUTION.md](../modules/11-api-microservices/labs/webhook-signature/SOLUTION.md) §3, code in [exploit/](../modules/11-api-microservices/labs/webhook-signature/exploit/)):
1. **Forge:** POST a self-written `payment.succeeded` event for 1,000,000 with **no** header → processed. Then with a garbage signature → 401. Why the difference? With a header present, the code computes the real HMAC and the garbage doesn't match; with no header it computes nothing. "Verify only if present" usually comes from someone making verification optional for local testing.
2. **Replay:** produce one genuine delivery (the exploit imports `provider.py` **only to play the honest provider** and create traffic an attacker could have captured; the attack never uses the secret). Send it once (the real payment), then send the identical bytes and header three more times. All processed.
3. **Stale:** a genuine delivery signed with `t = now − 3600`, sent to a **freshly started** receiver. Accepted. Being "inside the MAC" only stops a field being *changed*; a check still has to *use* it. The fresh receiver matters: a replay cache would be empty after a restart, so **only the timestamp check** can stop this one.

In the hand walkthrough (SOLUTION.md step 4): 7 (an unsigned forge) + 3 × 50 = **balance 157** from one real payment of 50.

**Real output** (`bash test.sh`, run while writing this sheet; event ids and timestamps change every run):
```
== forge vs vulnerable ==
   unsigned forged event        -> HTTP 200 {'status': 'processed', 'id': 'evt_attacker_0001'}
   forged event, garbage sig    -> HTTP 401 {'error': 'bad signature'}
   EXPLOIT SUCCEEDED: forged event: acct_1 credited 1000000 with no matching payment
== forge vs patched ==
   unsigned forged event        -> HTTP 401 {'error': 'missing signature'}
   forged event, garbage sig    -> HTTP 401 {'error': 'bad signature'}
   EXPLOIT FAILED: forged event was rejected or ignored
-- forge: ok
== replay vs vulnerable ==
   provider's genuine delivery   -> HTTP 200 {'status': 'processed', 'id': 'evt_10ced112db4c4a43'}; balance=50
   replay #1 of captured bytes -> HTTP 200 {'status': 'processed', 'id': 'evt_10ced112db4c4a43'}
   replay #2 of captured bytes -> HTTP 200 {'status': 'processed', 'id': 'evt_10ced112db4c4a43'}
   replay #3 of captured bytes -> HTTP 200 {'status': 'processed', 'id': 'evt_10ced112db4c4a43'}
   EXPLOIT SUCCEEDED: replayed signed delivery: acct_1 credited 150 with no matching payment
== replay vs patched ==
   provider's genuine delivery   -> HTTP 200 {'status': 'processed', 'id': 'evt_4e6dee2726364dc1'}; balance=50
   replay #1 of captured bytes -> HTTP 200 {'status': 'duplicate ignored', 'id': 'evt_4e6dee2726364dc1'}
   replay #2 of captured bytes -> HTTP 200 {'status': 'duplicate ignored', 'id': 'evt_4e6dee2726364dc1'}
   replay #3 of captured bytes -> HTTP 200 {'status': 'duplicate ignored', 'id': 'evt_4e6dee2726364dc1'}
   EXPLOIT FAILED: replayed signed delivery was rejected or ignored
-- replay: ok
== stale vs vulnerable ==
   captured delivery, signed at t=1798177626: t=1798177626,v1=bf9a44f14e208a16b764161c...
   replay of hour-old capture     -> HTTP 200 {'status': 'processed', 'id': 'evt_ffca97d6d4854b3f'}
   EXPLOIT SUCCEEDED: hour-old signed delivery: acct_1 credited 50 with no matching payment
== stale vs patched ==
   captured delivery, signed at t=1798177626: t=1798177626,v1=e6058d4e1e4e14d11e270125...
   replay of hour-old capture     -> HTTP 401 {'error': 'timestamp outside tolerance'}
   EXPLOIT FAILED: hour-old signed delivery was rejected or ignored
-- stale: ok
== functional check vs patched ==
   current secret               -> HTTP 200 {'status': 'processed', 'id': 'evt_32dfd78f58144b0b'} balance=10 ok
   previous secret (rotation)   -> HTTP 200 {'status': 'processed', 'id': 'evt_5ffb34c280e442c6'} balance=30 ok
   both secrets in one header   -> HTTP 200 {'status': 'processed', 'id': 'evt_85daeefa356e4372'} balance=35 ok
   tampered body                -> HTTP 401 {'error': 'bad signature'} balance=35 ok
   LEGIT OK
PASS: forge, replay and stale replay succeed on vulnerable, fail on patched
```

**The fix** ([patched/server.py](../modules/11-api-microservices/labs/webhook-signature/patched/server.py)):
- Lines 30–33: `SECRETS = [CURRENT_SECRET, PREVIOUS_SECRET]`, `TOLERANCE = 300`, `REPLAY_TTL = 2 × TOLERANCE = 600` (must be ≥ the window plus clock skew), `MAX_BODY = 64 KB`.
- Lines 39–56, `ReplayCache`: an in-memory stand-in for Redis `SET evt:<id> 1 NX EX <ttl>`, with a lock and lazy expiry.
- Lines 62–84, `verify()`: exactly the 7 steps in §3.10.
- Lines 107–131, `do_POST`: body > 64 KB → 413; `verify()` fails → **401** with the reason; only then parse JSON; missing or non-string event id → 400; **claim the id**, and on a duplicate return **200 "duplicate ignored"** without crediting.

Why each change closes a hole:
1. **Signature required** (fail closed) → kills **forge**.
2. **|now − t| ≤ 300**, and `t` can't be moved without breaking the MAC → kills **stale**, even after a restart.
3. **HMAC over raw bytes**, `compare_digest`, every secret, every `v1` → rotation works, timing leak gone.
4. **Replay cache on the event id**, which is inside the signed body so it can't be changed → kills **replay**.
5. **Both 2 and 4 are needed:** the cache alone would have to remember every id forever and is empty after a restart or on another replica; the timestamp alone allows unlimited replays for 5 minutes. Together, the cache only needs 600 s.
6. **Bounds** (body 64 KB, header 1 KB, `t` ≤ 12 digits, `v1` exactly 64 chars): cheap checks before any crypto.

**Why 200 and not 409 for duplicates?** Providers retry anything that isn't 2xx, and they legitimately send duplicates (at-least-once delivery). An error would cause endless retries.

**Hand tests against the patched receiver** (real outputs, SOLUTION.md step 6): unsigned → `missing signature` 401; a genuine delivery sent three times → processed once, then `duplicate ignored` twice, balance 50; changing `t` but keeping `v1` → `timestamp outside tolerance`; a short `v1` → `malformed signature header`; changing the amount from 50 to 5000 → `bad signature`; a genuine hour-old delivery → `timestamp outside tolerance`.

**What test.sh checks:** for **each** attack (forge, replay, stale) it starts a **fresh** receiver (a fresh one is what makes the stale test meaningful: empty replay cache), and the exploit must succeed on vulnerable (exit 0) and fail on patched (exit 1). Then the functional check on patched: current secret accepted; **previous secret accepted** (rotation); **two `v1=` in one header** accepted (the first signed with a brand-new secret the receiver doesn't know yet); **tampered body** rejected. **Result here: PASS.**

**Not covered:** per-process cache (replicas, restarts) → shared Redis or `UNIQUE(event_id)` in the same transaction as the credit; claim-then-process loses the event if the process crashes in between (the transaction approach fixes this too); clock skew → NTP and alerts on tolerance rejections; a leaked secret → secret manager, one per endpoint, rotate on suspicion, never log signature headers next to bodies; **treat the event as a notification** and fetch the payment from the provider's API before crediting money.

**Common mistakes:** an old saved delivery is now older than 5 minutes (regenerate it); `curl -d` alters bytes (use `--data-binary @file`); reusing a server so the balance isn't 0 (the exploit exits 2, "precondition failed"); checking only the current secret (fails rotation); parsing the header into a dict so the second `v1` overwrites the first; returning 4xx for duplicates.

---

### Lab 11.3: Rate limiter

[LAB.md](../modules/11-api-microservices/labs/rate-limiter/LAB.md) · [SOLUTION.md](../modules/11-api-microservices/labs/rate-limiter/SOLUTION.md) · [exploit/](../modules/11-api-microservices/labs/rate-limiter/exploit/) · ★★☆☆☆ · 45–75 min · port 19203

**Goal:** `GET /api/data` is limited to **10 requests per 60 s per API key** (`X-API-Key` header). Show that a fixed window lets **19–20 requests through in half a second** at a window boundary. Then implement a token bucket, a sliding-window log and a sliding-window counter that hold the limit.

**The setup** ([support/app.py](../modules/11-api-microservices/labs/rate-limiter/support/app.py)):
- `LIMIT, WINDOW = 10, 60` (line 16).
- Responses carry `RateLimit-Limit`, `RateLimit-Remaining`, `RateLimit-Reset` (seconds until reset; IETF draft headers), and `Retry-After` on a 429 (lines 60–64).
- **No test sleeps.** With `--fake-clock`, the server adds `POST /_test/clock` so time can be moved. The fake clock **starts at t = 1,000,000.0**. This hook must **never ship** to production (it's a backdoor).
- The two `server.py` files are identical; only `limiter.py` differs. The patched server takes `--algo token-bucket | sliding-log | sliding-counter` (default `sliding-log`); the vulnerable one ignores `--algo`.

**The bug** ([vulnerable/limiter.py](../modules/11-api-microservices/labs/rate-limiter/vulnerable/limiter.py), lines 31–41):
- Line 34: window number = `floor(now / 60)`.
- Lines 36–40: refuse if the count for (key, window) is ≥ 10, otherwise add 1.
- It guarantees "≤ 10 per **calendar** window", e.g. per [1,000,020, 1,000,080). The docs promise "≤ 10 per minute", which everyone reads as **any** 60 s. Not the same.
- Second, smaller bug (line 28): old counters are **never deleted**, so memory grows forever.

**Finding the boundary:** a probe at t = 1,000,000 shows `RateLimit-Remaining: 9` and `RateLimit-Reset: 20`. So the boundary is 1,000,020. You can also predict it: windows are multiples of 60, and 1,000,000 / 60 = 16,666.67, so the current window is [999,960, 1,000,020).

**The attack, in words** (steps in [SOLUTION.md](../modules/11-api-microservices/labs/rate-limiter/SOLUTION.md) §3, code in [exploit/](../modules/11-api-microservices/labs/rate-limiter/exploit/)):
1. Probe once to learn the limit and `RateLimit-Reset`.
2. Locate the boundary two ways: trust `RateLimit-Reset`, or guess windows align to the wall-clock minute.
3. Set the clock to boundary − 0.5 s and send a burst (up to 15 requests).
4. Set the clock to the boundary and send another burst.
5. Success = more than the advertised limit within 0.5 s.

By hand (SOLUTION.md step 3): at …19.5, **9** accepted (the probe used the 10th slot), then at …20.0 a fresh **10**. **19 requests in 0.5 s.** Inside: counter for window 16666 = 10, counter for window 16667 = 10, brand new. The next 429 then says `Retry-After: 60`, after you already got twice your quota.

**The fix** ([patched/limiter.py](../modules/11-api-microservices/labs/rate-limiter/patched/limiter.py)):

| Class | Lines | How it works |
|---|---|---|
| **TokenBucket** | 23–44 | Capacity 10, rate 10/60 per s. Lazy refill; `now = max(now, last)` so a backwards clock step can't create tokens; allow if tokens ≥ 1 − 1e-9. When refused, `Retry-After` = time until one whole token = (1 − tokens) / rate. |
| **SlidingWindowLog** | 47–64 | A deque of accepted timestamps per key. Drop entries ≤ now − 60; refuse if 10 remain; `Retry-After` = when the oldest one ages out. |
| **SlidingWindowCounter** | 67–104 | Estimate = prev × (1 − f) + curr; refuse if estimate + 1 > limit. Deletes old windows (fixes the memory leak). Careful `Retry-After` maths (below). |

All three use a **lock** around read-modify-write and take the **clock as a constructor argument**.

**Two subtle details:**
- **The `1e-9` tolerance in the token bucket:** 6 s of refill at 10/60 per second is `0.9999999999999999` in floating point. Without the tolerance, a client that waits exactly the advertised 6 s would be refused.
- **Sliding-counter `Retry-After`:** in the functional check, the 11th request comes at t = 1,010,000 (20 s into a window) with prev = 0, curr = 10. At the boundary 40 s later, this window's 10 becomes `prev` with weight ≈ 1, so the estimate is still 10. It only drops to 9 when f = 1 − 9/10 = 0.1, i.e. **6 s into the next window**. So `Retry-After` = 40 + 6 = **46**. (An older version of the lab said 40, so obedient clients got refused again; the functional check now tests the hint.)

**What each algorithm thinks at t = 1,000,020.0** after 10 accepted at …19.5:
- **Token bucket:** 0 + 0.5 s × 10/60 = 0.083 tokens < 1 → 429, `Retry-After: 6`.
- **Sliding log:** 10 timestamps in (999,960, 1,000,020] → 429, `Retry-After: 60`.
- **Sliding counter:** 10 × (1 − 0) + 0 = 10, and 10 + 1 > 10 → 429, `Retry-After: 6` (at 6 s in, 10 × 0.9 = 9, room for 1).

**Real output** (`bash test.sh`, run while writing this sheet):
```
== exploit vs vulnerable (fixed-window) ==
   [ RateLimit-Reset=20s] boundary t=1000020.0: 9 accepted at boundary-0.5s, 10 at boundary -> 19 in 0.5 s (limit 10)
   [minute-aligned guess] boundary t=1010040.0: 9 accepted at boundary-0.5s, 10 at boundary -> 19 in 0.5 s (limit 10)
   EXPLOIT SUCCEEDED: boundary burst got 19 requests through in 0.5 s, 1.9x the per-window limit
== exploit vs patched (token-bucket) ==
   [  RateLimit-Reset=0s] boundary t=1000060.0: 10 accepted at boundary-0.5s, 0 at boundary -> 10 in 0.5 s (limit 10)
   [minute-aligned guess] boundary t=1010040.0: 10 accepted at boundary-0.5s, 0 at boundary -> 10 in 0.5 s (limit 10)
   EXPLOIT FAILED: the limit held across the window boundary
== functional check vs patched (token-bucket) ==
   10 requests: [200, 200, 200, 200, 200, 200, 200, 200, 200, 200]; 11th: 429 Retry-After=6; at +5s: 429; at +6s: 200; after 61 s: 200
   LEGIT OK
== exploit vs patched (sliding-log) ==
   [  RateLimit-Reset=0s] boundary t=1000060.0: 9 accepted at boundary-0.5s, 1 at boundary -> 10 in 0.5 s (limit 10)
   [minute-aligned guess] boundary t=1010040.0: 9 accepted at boundary-0.5s, 0 at boundary -> 9 in 0.5 s (limit 10)
   EXPLOIT FAILED: the limit held across the window boundary
== functional check vs patched (sliding-log) ==
   10 requests: [200, 200, 200, 200, 200, 200, 200, 200, 200, 200]; 11th: 429 Retry-After=60; at +59s: 429; at +60s: 200; after 61 s: 200
   LEGIT OK
== exploit vs patched (sliding-counter) ==
   [  RateLimit-Reset=0s] boundary t=1000060.0: 9 accepted at boundary-0.5s, 0 at boundary -> 9 in 0.5 s (limit 10)
   [minute-aligned guess] boundary t=1010040.0: 9 accepted at boundary-0.5s, 0 at boundary -> 9 in 0.5 s (limit 10)
   EXPLOIT FAILED: the limit held across the window boundary
== functional check vs patched (sliding-counter) ==
   10 requests: [200, 200, 200, 200, 200, 200, 200, 200, 200, 200]; 11th: 429 Retry-After=46; at +45s: 429; at +46s: 200; after 61 s: 200
   LEGIT OK
PASS: boundary burst beats fixed window, fails against all patched limiters
```

**Reading the patched results:**
- The patched servers report `RateLimit-Reset=0` after the probe (meaning "a request would be admitted now"), so the exploit falls back to an assumed 60 s window and attacks t = 1,000,060.
- **Sliding log, 9 + 1:** not a leak. The probe at exactly 1,000,000 leaves the window (1,000,000, 1,000,060] at t = 1,000,060, so one slot opens. Any 60 s span still has at most 10.
- **Token bucket, 10 at …59.5:** 59.5 s of refill topped the bucket back to 10. Total over that 60 s is 11, within the contract C + r·T. What it never allows is a burst above C.

**What test.sh checks:** the exploit must succeed against the vulnerable fixed window, and fail against **each** patched algorithm. Each patched algorithm must also pass `--legit`: 10 accepted; the 11th gets 429 with `Retry-After`; a request **1 s before** `Retry-After` is still refused; one **exactly at** `Retry-After` succeeds; service is back after 61 s. (An accurate hint matters: too short and clients retry into another 429; too long wastes their quota.) **Result here: PASS.**

**Not covered:** in-process state, so N replicas = N× limit (shared Redis with a Lua script, §3.6); per-API-key limits don't stop an attacker with many keys or unauthenticated endpoints (key on IP and prefix, account, device; add CAPTCHA, proof of work, step-up); **requests aren't work** (one GraphQL request can cost 10,000× another: Lab 11.1, cost-weighted budgets); `/_test/clock` must not exist in production builds; `Retry-After` assumes no other traffic on that key.

**Detection:** export accepted/limited counts per key and route; alert on keys sitting exactly at the limit for long periods (scripts), on **bursts of 429s followed by bursts of 200s at window boundaries** (this attack), and on many keys or IPs hitting one sensitive route at low per-key rates (distributed brute force).

**Common mistakes:** 404 on `/_test/clock` (forgot `--fake-clock`); 401 "missing API key"; getting 9 + 1 instead of 9 + 10 because the second burst isn't in the next window; reusing a key so everything is 429 (restart or use `k2`); forgetting `--algo` (defaults to sliding-log); a token bucket that refills on a timer or resets at window boundaries (lets 20 through).

**Practice question:** sliding log on 4 replicas behind round-robin load balancing: effective limit? **About 40 per minute.** Fix with shared, atomic state (Redis sorted set or token bucket in Lua, using the Redis server's clock).

---

### Project 11 (portfolio): apiguard

[project.md](../modules/11-api-microservices/project.md). Build a small, real **API gateway** plus a **service library** that make the safe path the default for REST, GraphQL and inbound webhooks, and a **red-team suite** that proves it.

**Gateway (`apiguard-gw`, Python asyncio or Go):**
1. Reverse proxy for HTTP/1.1 (HTTP/2 stretch), routing from YAML.
2. Authentication: external JWTs (pinned algorithms, `iss`, `aud`, `exp`, `nbf`, JWKS caching with rotation); API keys **hashed at rest**.
3. **Strip** all inbound `X-Internal-*` / identity headers; **normalize paths once** (decode, dot segments, reject ambiguous encodings); then route.
4. Mint a **short-lived internal token** per request (`aud` = target service, `sub` = user, `act` = gateway, **≤ 5 min**), signed with Ed25519.
5. Per-route required scopes, **deny by default** for unknown routes.
6. Token bucket and sliding-window counter, keyed on any mix of API key, user, IP **/24 or /64**, route; Redis via atomic Lua; configurable fail-open/fail-closed.
7. GraphQL: depth, alias, batch and static cost limits; persisted-query-only mode with a hash allowlist; introspection blocked in production; per-client cost budget per minute.
8. Webhooks: Stripe-style, Slack-style and Standard Webhooks signatures; tolerance; Redis replay cache; several active secrets per endpoint.
9. Structured JSON decision logs (who, route, object id, decision, reason, cost) and Prometheus metrics.

**Service library (`apiguard-sdk`):** verify internal tokens (`aud == me`, `iss`, `exp`, `act` matches the mTLS peer); an `authorize(subject, action, resource)` helper (in-code rules, OPA or Cedar); a tenant-scoped repository helper so unscoped queries stand out in code review; a token-exchange client against a tiny STS you build.

**Attack suite (`apiguard-redteam`):** BOLA (two users, two tenants), mass assignment, admin routes, `X-User-Id` spoofing, path-normalization bypasses (`..%2f`, `;`, case, double encoding), direct-to-service bypass; GraphQL depth, aliases, batching, wide lists, introspection, field suggestions, alias OTP brute force; rate-limit boundary burst, multi-replica multiplication, `X-Forwarded-For` key rotation; webhooks unsigned, tampered, replayed, stale, wrong secret, re-serialized body. Each runs against a naive baseline and against apiguard, producing a **pass/fail matrix**.

**Milestones:** (1) proxy, routing, path normalization with a differential test corpus; (2) JWT/JWKS, header stripping, internal tokens, SDK verification; (3) route policy and BOLA/BFLA demo services with `authorize()`; (4) rate limiting, in-memory (reuse Lab 11.3) then Redis Lua with a two-replica test; (5) GraphQL module (reuse Lab 11.1, then port to `graphql-core`), persisted queries; (6) webhook module (reuse Lab 11.2), three formats, Redis cache; (7) STS and confused-deputy demo; (8) red-team suite, results matrix, write-up with threat model.

**A great version:** CI-generated results matrix; every limit is config with secure defaults, and the gateway **refuses to start with an unsafe config** (e.g. persisted queries off in production without an explicit override); latency numbers (p50/p99) for authn, the limiter round trip and GraphQL cost analysis; a clear "what the gateway cannot do" section showing a BOLA only the SDK catches; stretch: SPIRE X.509-SVIDs and an Istio `STRICT` manifest with an `AuthorizationPolicy` per workload.

**Interview pitch:** *"The gateway handles authentication, header hygiene, deny-by-default routing, distributed rate limiting, GraphQL cost limits and webhook verification; services get a one-line object-level `authorize()` and verify audience-bound internal tokens, so a request that skips the gateway still fails."* Expect follow-ups on fail-open vs fail-closed, Redis atomicity, exchanging vs forwarding tokens, persisted queries vs mobile app versions, and migrating existing services.

---

## 5. Commands to remember

All lab servers bind to `127.0.0.1`. The labs need only Python 3 and `curl`, so they run directly on a **Mac**, in the **`lab` VM**, or in the **lab container** (`make lab-shell` from the repo root).

| Command | What it does | Where |
|---|---|---|
| `cd modules/11-api-microservices/labs/<lab> && bash test.sh` | Run one lab's full check | Mac, `lab` VM or container |
| `make test-labs M=11` (or `bash scripts/test-labs.sh 11`) | Run all three Module 11 lab tests | Repo root (Mac, `lab` VM or container) |
| `python3 vulnerable/server.py 19201 &` then `kill $!` | Start (and later stop) a lab server in the background | any, from the lab folder |
| `curl -s localhost:19201/graphql -d '{"query":"{ users(first: 2) { name posts(first: 1) { title } } }"}'` | A normal GraphQL query; read `extensions.resolverCalls` (7 here) | any, Lab 11.1 |
| `curl -s localhost:19202/balance` | Lab 11.2 balance for `acct_1` (restart the server to reset to 0) | any, Lab 11.2 |
| `python3 patched/server.py 19203 --algo token-bucket --fake-clock &` | Start a patched limiter with a chosen algorithm and fake clock | any, Lab 11.3 |
| `curl -si localhost:19203/api/data -H 'X-API-Key: k1' \| grep -i ratelimit` | See the `RateLimit-*` headers | any, Lab 11.3 |
| `curl -s localhost:19203/_test/clock -d '{"t": 1000020.0}'` | Move the fake clock (only exists with `--fake-clock`) | any, Lab 11.3 |
| `curl ... --data-binary @body.json` | Send a file's bytes **exactly** (needed for signed webhook bodies; `-d` can alter bytes) | any |
| `ps aux \| grep server.py` | Find a leftover server ("Address already in use") | any |
| `SET evt:<id> 1 NX EX 600` | Redis: claim a webhook id once, auto-expire after 600 s | Redis |
| `MULTI; INCR rl:k:<idx>; EXPIRE rl:k:<idx> 60; EXEC` | Redis: atomic fixed-window counter | Redis |
| `grpcurl -plaintext host:port list` | List gRPC services (on **your own** server: if this works in production, reflection is on) | any, with grpcurl installed |

---

## 6. Defense in depth

| Control | Layer | Stops | Does NOT stop |
|---|---|---|---|
| **Object-level authz in the owning service**, tenant-scoped queries / RLS | Service / data | BOLA (API1), cross-tenant reads | Function-level gaps; background jobs that bypass the repository layer |
| **Response DTOs + writable-field allowlists** | Service | Data over-exposure and mass assignment (API3) | Access to the wrong record (object level) |
| **Deny-by-default route/method policy** | Gateway + service | BFLA (API5), forgotten admin routes | Object- and property-level bugs |
| **Gateway JWT validation, header stripping, internal token minting** | Gateway | Unauthenticated calls, spoofed identity headers | Anything reaching services around the gateway |
| **GraphQL depth / alias / batch limits + static cost analysis** | API server | Query amplification DoS (API4), alias brute force | Floods of cheap queries; resolvers ignoring pagination |
| **Persisted queries (trusted documents)** | API server | Arbitrary attacker queries against first-party APIs | Abuse of the queries you did ship (BOLA via their variables) |
| **Introspection / reflection / field suggestions off** | API server | Cheap schema discovery | Discovery from client bundles; not a substitute for authz |
| **gRPC interceptors with method policy, size limits, deadlines** | Service | Unauthorized method calls, oversized messages, hung streams | Object-level authz inside the method |
| **Sliding-window or token-bucket limits, multi-key, shared atomically in Redis** | Edge / gateway / service | Brute force, scraping, boundary bursts, per-replica multiplication | Distributed attacks under per-key limits (API6 needs behaviour controls) |
| **Cost and spend budgets** on SMS, LLM calls, exports | Service | Financial DoS | Slow abuse within budget |
| **mTLS with SPIFFE IDs + per-workload authz policy** | Mesh / service | Spoofed callers, lateral movement from a compromised pod, sniffing | A compromised *allowed* caller; end-user authz |
| **Audience-bound, short-lived internal tokens via token exchange** | Identity | Token replay between services; confused deputy (with object authz) | Bugs inside a service that holds a valid token |
| **Webhook HMAC over `t.raw_body`, `compare_digest`, tolerance, replay cache, rotation** | Service | Forged, tampered, replayed and stale deliveries | Leaked secrets (confirm via provider API); per-replica caches |
| **API inventory, deprecation deadlines, spec-vs-traffic diffing** | Platform / SDLC | Shadow and zombie APIs (API9) | Bugs in the APIs you do know about |
| **Logging identity, object ids, cost and decisions; anomaly alerts** | Detection | *Detects* enumeration, probing and replay in progress | Doesn't prevent anything |

---

## 7. Common mistakes

1. **Thinking the gateway handles authorization.** It authenticates and does coarse route checks. Object-level authorization must live in the service, because only the service knows who owns the object.
2. **Trusting `X-User-Id` (or gRPC metadata) "set by the gateway"** while services can be reached another way, or without stripping client copies. Anyone who reaches the service can then be anyone.
3. **Relying on UUIDs to prevent BOLA.** Unguessable is not the same as authorized: IDs leak in URLs, logs, emails and other responses.
4. **Returning ORM objects directly and accepting whole request bodies into models.** Every new column becomes readable and writable by default (API3).
5. **Shipping GraphQL with only a depth limit**, or thinking Automatic Persisted Queries are an allowlist. Aliases and batching beat depth limits; APQ lets anyone register any query.
6. **Checking GraphQL authorization at the entry point** (`Query.user`) instead of on the type, so `Post.author.email` leaks through another path.
7. **Treating proto3 zero values as "not set"** in authorization logic, and enums whose zero value is a privileged role. Sending `0` then skips checks or grants ADMIN.
8. **Fixed-window limiters, per-replica in-memory counters, and `INCR` then `EXPIRE` as separate commands.** 2× bursts, N× limits, and permanent lockouts.
9. **Rate limiting only by IP, or by client-supplied `X-Forwarded-For`.** Shared IPs hurt real users; attackers rotate IPs or simply set the header.
10. **"We have mTLS" meaning "any certificate from our CA is accepted"**, or Istio left in `PERMISSIVE`. That is authentication without authorization, or plaintext still allowed.
11. **Forwarding the user's external access token to every internal service.** Any service can replay it anywhere; `aud` can't tell recipients apart.
12. **Giving a shared service god-mode credentials** and only checking at the front door. Classic confused deputy.
13. **Webhook verification that is optional, uses `==`, skips the timestamp check, has no idempotency, or verifies re-serialized JSON.** Each one alone lets money be credited without payment, or breaks verification so someone turns it off.
14. **Leaving `/v1` running after `/v2` fixed the bug, and staging APIs with production data.** Attackers find the old door (API9).

---

## 8. Interview questions, with short answers

**1. What is BOLA, why is it the top API risk, and how do you prevent it systematically?**
The API takes an object ID from the client and acts on it without checking the caller may access it (`GET /invoices/4712` returns another customer's invoice). It's #1 because every endpoint with an ID is a candidate, it needs no special tools, scanners can't find it (they don't know who should own what), and gateways can't stop it (they don't know who owns the object). Prevent it: scope every query by tenant/owner in a shared data-access layer or database RLS so the safe path is the default; call a central `can(subject, action, resource)` from every handler; return 404 not 403; write authorization tests with two users per tenant and two tenants; monitor principals touching many distinct IDs. Random IDs are only a second layer.

**2. Explain object-, property- and function-level authorization with one example each.**
Function: "may this role call `POST /orders/{id}/refund` at all?" (route policy, deny by default). Object: "may user 42 act on order 4711?" (needs owner and tenant from the database, so it's in the service). Property: "may this user read `cost_price` or write `amount`?" (per-role field allowlists, DTOs and input schemas). A request must pass all three. A typical bug passes two and fails one: a customer may PATCH (function) their own order (object) but sets `"amount": 0` (property).

**3. A GraphQL API has a depth limit of 7. How can you still DoS it, and what would you add?**
Depth isn't cost. Within depth 7: wide lists (`first: 10000`); an expensive subtree repeated under hundreds of aliases; a batch of many operations; repeated expensive single fields (search); parser costs from huge numbers of tokens, directives or fragments. Add: static cost analysis that multiplies list sizes (mandatory, capped `first`) and rejects over-budget queries before execution; an alias cap; batch caps with budgets **summed** over the batch; query size and token limits; per-field weights; a per-client cost budget per time window; and persisted queries for first-party clients. Lab 11.1 shows each limit alone is bypassable.

**4. Should you disable GraphQL introspection in production? Is that enough?**
Yes, as hygiene: it removes the cheapest schema map. Not enough: field suggestions leak names unless also disabled, Clairvoyance rebuilds schemas from error messages, and queries sit in your JS bundles and mobile apps. Security must come from authorization on every field and cost limits. With all-first-party clients, persisted queries are the real control.

**5. What security pitfalls are specific to gRPC and protobuf?**
Server reflection = introspection, turn it off; binary is not a boundary (`grpcurl` and leaked `.proto` files make every method callable). proto3 scalars have no presence by default, so 0 looks "unset": checks skipped when `tenant_id` is 0, or an enum whose 0 is `ADMIN`. Use `UNSPECIFIED = 0` and `optional`. Set message size and stream length limits and enforce deadlines. JSON transcoding can expose internal methods over REST and dodge gRPC-path rules. Metadata is client-controlled: identity comes from mTLS peer certs and verified tokens in interceptors, with a deny-by-default method policy, and object checks in handlers.

**6. Compare fixed window, sliding log, sliding window counter, token bucket and leaky bucket.**
Fixed window: one counter per calendar window, cheap, 2N at a boundary. Sliding log: a timestamp per accepted request, exact, O(N) memory per key. Sliding counter: current and previous counters weighted by elapsed fraction, O(1), near-exact, no boundary burst, a good default. Token bucket: capacity C, refill r/s, bursts up to C and long-run r, O(1); how most platforms express "rate plus burst". Leaky bucket: a queue drained at a fixed rate; delays instead of rejecting; protects fragile backends but adds latency. GCRA = token bucket in one timestamp. For login/OTP: sliding window or token bucket with a small capacity, keyed on several dimensions.

**7. How would you implement a distributed rate limiter on Redis? What can go wrong?**
Shared state in Redis, each decision one atomic operation: a Lua script (sorted-set sliding log, or token bucket with `HMGET`/`HSET`/`PEXPIRE`), using the Redis server's `TIME`. Pitfalls: GET then SET across round trips (both replicas allow); INCR and EXPIRE separately (a crash leaves a key with no TTL, permanent lockout); multi-key scripts across cluster slots (use hash tags); added latency on every request (pipeline, or a local pre-filter); hot keys for huge tenants; and the Redis-down failure mode (usually fail open with a local fallback and an alert; maybe fail closed for login).

**8. What does an API gateway do for security, and what must stay in the services?**
Gateway: TLS, authentication (JWT `iss`/`aud`/`exp`, API keys), coarse function-level authz by route and scope, rate limits and quotas, size limits, schema validation, CORS, header normalization (strip inbound identity headers), central logging and inventory. Services: object- and property-level authz, business-flow limits, and their own verification of the caller (mTLS peer plus internal token), because the gateway can be bypassed (other network paths, SSRF, misrouting) and path-normalization differences can make gateway rules miss. The service should still be safe, if noisier, with the gateway removed.

**9. Walk me through mTLS. What does it prove, and what does it not?**
Both sides present certificates; the client sends `Certificate` and a `CertificateVerify` signature over the handshake transcript, proving it holds the private key for a cert chained to a trusted CA. It proves the peer's workload identity (e.g. SPIFFE ID in the URI SAN) and gives an encrypted, integrity-protected channel. It doesn't prove the peer *should* call this method (you need a policy on the identity, or "any cert from our CA" = everyone may call everything), says nothing about the end user (needs a propagated token), doesn't help if the allowed caller is compromised, and depends on short-lived certs, rotation and a protected CA.

**10. What is SPIFFE and why would you use it?**
A standard for workload identity. Each workload gets a SPIFFE ID (`spiffe://trust-domain/path`) as an SVID: an X.509 cert with the ID in the URI SAN for mTLS, or a JWT-SVID when TLS is terminated in between. Workloads fetch SVIDs from a local Workload API with no bootstrap secret; the agent attests the workload from kernel and orchestrator facts, and the node is attested to the server (cloud instance identity, Kubernetes tokens). Certs are short-lived and auto-rotated. Use it to replace long-lived API keys and IP-based trust, get one identity format across Kubernetes, VMs and clouds, and write policies by workload identity. SPIRE is the reference implementation; Istio and Linkerd identities are SPIFFE-compatible.

**11. Explain the confused deputy with a microservice example and how to fix it.**
An export service holds a storage credential that reads every tenant (it serves all tenants). A tenant-A user asks it to export `B-991`; it fetches with its own credential; storage allows it. Fixes: (1) the deputy checks the requester's authority first; (2) better, it exchanges the user's token for one audience-bound to storage, carrying the user as `sub` and the service as `act` (RFC 8693), so storage authorizes the user on the object. That also removes the "read everything" credential, limiting the blast radius. Cloud version: `aws:SourceArn` conditions. Newest version: LLM agents calling tools with their own credentials.

**12. How should end-user identity be propagated across internal services?**
Not by forwarding the external token everywhere (replayable, `aud` doesn't distinguish recipients), and not by a plain header unless services only accept the gateway's mTLS identity. Best: the gateway validates the external token and exchanges it for a short-lived internal JWT with `aud` = target service, narrowed scopes, `sub` = user, `act` = calling service; each hop exchanges again. Receivers verify signature (pinned algorithm), `iss`, `aud == self`, `exp`, and that `act` matches the mTLS peer, then authorize on both user and caller. Lifetimes in minutes; log the full chain.

**13. Design webhook signature verification. Why both a timestamp and a replay cache?**
Provider sends `t` and `v1 = HMAC-SHA256(secret, t + "." + raw_body)`, maybe several `v1` during rotation. Receiver: require and bound the header; reject if `|now − t|` > 5 min; HMAC over the **raw** bytes; `hmac.compare_digest` against each active secret; atomically record the event id (Redis `SET NX EX`, or a unique DB key in the same transaction as the side effect); process idempotently. The timestamp alone allows unlimited replays inside the window; a cache alone must remember forever and is lost on restart or missing on other replicas. Together the cache only covers the window. Add per-endpoint secrets, two-secret rotation, and for money, confirm via the provider's API.

**14. Your login limiter is a fixed window of 100 per minute. What's wrong, and what do you change?**
100 at 0:59.9 and 100 at 1:00.0 = 200 guesses in a fraction of a second, and `RateLimit-Reset` reveals the boundary (Lab 11.3). Per-IP limits don't stop distributed credential stuffing; per-replica counters multiply by replica count. Change to a sliding window or token bucket with a small burst, shared atomically in Redis; key on account **and** IP/prefix **and** global failure rate; add progressive delays or per-account lockout (careful: lockout can itself be a DoS), breached-password checks, MFA and bot detection; alert on distributed low-rate failures across many accounts.

**15. What does a service mesh give you for security, and what doesn't it?**
Gives: automatic mTLS with workload identities and rotation, L7 authz by source identity, method and path (Istio `AuthorizationPolicy`), uniform telemetry, without code changes. Doesn't: object-level or meaningful end-user authz; protect traffic that bypasses proxies (`hostNetwork`, non-mesh workloads); stay secure in `PERMISSIVE` mode; or fix bad policy (a namespace-wide ALLOW recreates the flat network). Its control plane is also a high-value target.

**16. You're reviewing a new public API before launch. What do you check?**
Inventory first: every route, version and environment from the spec and gateway config, nothing undocumented. Per endpoint: authentication; function-level policy (deny by default); object checks for every ID parameter, including list, search and export; DTOs and writable-field allowlists; input validation and size limits; pagination caps; rate limits and cost budgets on sensitive flows (login, OTP, SMS, signup, search); errors that don't leak internals; CORS; no path around the gateway. GraphQL: depth, cost, alias, batch limits, introspection off, field-level authz. Outbound features (webhooks, URL imports): SSRF controls. Inbound webhooks: signature, tolerance, idempotency. Finally: logging (identity, object ids, decisions) and a multi-user, multi-tenant authorization test suite in CI.

---

## 9. If you remember nothing else

1. **Three questions at every hop:** who is calling (user *and* service), may they do this to *this* object/field/function, and how much may they do.
2. **Authorization is the biggest API problem.** API1, API3 and API5 are all authorization, and no scanner or gateway finds or fixes them for you.
3. **Object-level checks live in the service that owns the data.** Put tenant scoping in the query or a shared repository layer (or RLS), return 404, and never rely on UUIDs.
4. **Allowlist fields both ways:** explicit readable and writable fields per role. Never return or accept the whole database object.
5. **GraphQL: compute cost before running.** Depth, aliases and batching each multiply work; cap all of them, sum budgets over the batch, and use persisted queries for your own clients. Introspection-off is hygiene, not security.
6. **gRPC isn't safe because it's binary.** Turn off reflection, beware proto3 zero values, set size limits and deadlines, and take identity only from mTLS and verified tokens.
7. **Fixed windows allow 2× bursts.** Use a sliding window or token bucket, inject the clock so you can test the boundary, and share state atomically (Redis Lua with the server's clock). Decide fail-open vs fail-closed on purpose.
8. **mTLS is authentication, not authorization.** Check the peer's SPIFFE ID against a policy; keep Istio in STRICT with per-workload ALLOW policies.
9. **Propagate the user with exchanged, audience-bound, short-lived tokens**, not forwarded external tokens or trusted headers. This also cures the confused deputy.
10. **Webhooks need authenticity, freshness and uniqueness:** HMAC over raw bytes with `compare_digest`, a 300 s tolerance, a replay cache that outlives it, two-secret rotation, and confirmation via the provider's API for money. And only ever test systems you own or are authorized to test.
