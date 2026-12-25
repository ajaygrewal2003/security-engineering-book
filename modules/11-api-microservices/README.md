# Module 11 — API & Microservice Security

> Most of your attack surface is now an API. The browser app, the mobile app, partners, internal services and AI agents all talk to the same JSON, GraphQL or gRPC endpoints, and those endpoints are easy to call in ways the UI never would: other people's IDs, extra fields, a thousand aliases, a replayed webhook. Inside the perimeter, a microservice architecture turns one authorization decision into a chain of them, and every hop is a place where identity gets lost, forged or over-trusted. This module covers how APIs fail (the OWASP API Security Top 10), how to put authorization at the right layer, how to harden GraphQL and gRPC specifically, how to build rate limiters that actually hold, what gateways and service meshes do and don't buy you, how services should prove who they are to each other, and how to receive webhooks safely.

## Learning objectives
- **Explain** each OWASP API Security Top 10 (2023) category and the defensive pattern that addresses it.
- **Design** object-, property- and function-level authorization for a REST API, and **explain** why a gateway can't do object-level checks for you.
- **Exploit** GraphQL depth, alias and batching amplification, and **patch** it with static cost analysis, depth and alias limits, persisted queries and field-level authorization.
- **Identify** gRPC/protobuf-specific risks: reflection, proto3 default values, message size limits, transcoding exposure and metadata trust.
- **Implement** and **compare** fixed-window, sliding-log, sliding-window-counter, token-bucket and leaky-bucket rate limiters, and **design** a distributed limiter on Redis without race conditions.
- **Design** service-to-service authentication with mTLS and SPIFFE identities, propagate end-user identity safely with JWTs and token exchange, and **recognize** confused-deputy bugs.
- **Explain** what a service mesh enforces (mTLS, L7 authorization policy) and what it can't.
- **Exploit** and **patch** webhook receivers: signature bypass, replay and stale replay; **design** key rotation.
- **Detect** API abuse: BOLA enumeration, cost spikes, limit probing and webhook replay.

## Prerequisites
- Module 05 (HMAC, signatures, TLS), Module 09 (JWT, OAuth, IDOR), Module 10 (SSRF, races; webhooks send outbound requests too).
- Python 3.10+. All labs use the standard library.

---

## 1. Mental model: every hop is a trust decision

```
                          trust boundary                         trust boundary
                               │                                       │
 browser / mobile / partner ───┼──► edge (CDN, WAF) ──► API gateway ───┼──► orders-svc ──mTLS──► payments-svc
 AI agent / script             │     TLS, bot rules      authn (JWT)   │       │  object authz     │  object authz
                               │                         coarse authz  │       │                   │
 attacker: same HTTP client ───┘                         rate limits   │       └──mTLS──► users-svc
           as everyone else                              schema/size   │                     ▲
                                                                       │   webhook from      │
 provider (Stripe, GitHub) ── signed POST /webhooks ──────────────────►┼── billing-svc ──────┘
```

Three questions run through the whole module:
1. **Who is calling?** End-user identity (a token) and workload identity (mTLS/SPIFFE) are different things, and both are needed inside the mesh.
2. **May they do this to *this* object, *this* field, *this* function?** Only the service that owns the data can answer the object-level question, because only it knows who owns object 4711.
3. **How much may they do?** Requests, cost, money, messages: every API needs a budget, enforced before the expensive work.

> **Interview tip:** When asked to "secure a microservice architecture", structure the answer by these three questions, then by layer (edge, gateway, mesh, service, data). It shows you know which control sits where.

---

## 2. The OWASP API Security Top 10 (2023)

| # | Category | What it looks like | Defensive pattern |
|---|---|---|---|
| API1 | Broken Object Level Authorization (BOLA) | `GET /invoices/4712` returns another tenant's invoice | Authorize every object access in the owning service with the caller's identity; scope queries (`WHERE tenant_id = :caller_tenant`); unguessable IDs as a second layer only |
| API2 | Broken Authentication | Tokens without expiry, `alg:none`, no lockout on `/login`, API keys in URLs | Standard protocols (OAuth 2.0/OIDC), verified signatures with pinned algorithms, short-lived tokens, rate-limited auth endpoints |
| API3 | Broken Object Property Level Authorization | Response leaks `passwordHash`/`isAdmin`; `PATCH /me {"role":"admin"}` (mass assignment) | Explicit response schemas (DTOs) and writable-field allowlists per role |
| API4 | Unrestricted Resource Consumption | `?limit=1000000`, GraphQL depth bombs, 50 MB uploads, SMS-sending endpoints with no cap | Size, page, depth and cost limits; timeouts; per-client budgets; spending caps on paid integrations |
| API5 | Broken Function Level Authorization | A normal user calls `DELETE /admin/users/7` or `POST /users/7/role` | Deny-by-default route policy; admin functions in a separate service/host; role checks centrally and tested |
| API6 | Unrestricted Access to Sensitive Business Flows | Bots buy all the concert tickets, mass-create referral accounts, scrape prices | Identify flows worth abusing; device fingerprinting, behavioural limits, CAPTCHA/step-up, per-entity quotas |
| API7 | Server-Side Request Forgery | Webhook URL, "import from URL", OIDC `jwks_uri` fetch internal addresses | Module 10: resolve-check-pin, no redirects, egress proxy |
| API8 | Security Misconfiguration | Verbose errors, permissive CORS, introspection on, missing TLS internally, default creds | Hardened config as code, secure defaults, config scanning in CI |
| API9 | Improper Inventory Management | `/v1/` still deployed with the old bug; forgotten `staging-api` with prod data | API inventory from gateway logs and specs; deprecation with a deadline; no prod data outside prod |
| API10 | Unsafe Consumption of APIs | Trusting a partner API's response (redirects, injection in returned data, huge payloads) | Treat third-party responses as untrusted input: validate, bound, timeout, TLS |

Two observations that interviewers like:
- Three of the ten (API1, API3, API5) are **authorization at different granularities**. Authorization is the single biggest API problem, and no scanner finds it reliably because the scanner doesn't know who should own what.
- API4 and API6 are both about **"how much"**: one about resources, one about business value. A perfectly authorized API can still be abused at scale.

---

## 3. REST authorization: object, property and function level

### 3.1 How it works
Every request carries a **subject** (user, tenant, roles, plus the calling service), an **action** (the route and method), and a **resource** (an object and its fields). Authorization happens at three granularities:

```
 PATCH /api/v1/orders/4711   {"status":"refunded", "amount": 0}
 └─┬─┘ └──────┬───────────┘   └────────────┬─────────────────┘
 function     object                     properties
 "may this    "may this subject touch    "may this subject read/write
 role call    order 4711?" (needs the    `status`? `amount`?"
 PATCH on     owner from the DB: only    (per-role field allowlist)
 orders?"     the service can answer)
 gateway or   SERVICE (data layer)       SERVICE (serializer / DTO)
 service
```

### 3.2 How it breaks
- **BOLA (object):** the handler loads by ID and never compares the owner to the caller. Sequential IDs make enumeration trivial, but UUIDs don't fix it: IDs leak in URLs, logs, emails and other API responses.
- **BOPLA (property):** the handler serializes the whole ORM object (`return jsonify(user.__dict__)`) or applies the whole request body (`user.update(**request.json)`), which is mass assignment (Module 09 lab).
- **BFLA (function):** admin routes are hidden in the UI but not enforced, or enforced by a naming convention (`/admin/*` at the gateway) that `/api/v1/users/7/promote` doesn't match.

### 3.3 Vulnerable code
```python
@app.patch("/api/v1/orders/<int:oid>")
@login_required
def update_order(oid):
    order = db.get(Order, oid)                    # API1: no ownership check
    for k, v in request.json.items():             # API3: any field, including amount/owner_id
        setattr(order, k, v)
    db.commit()
    return jsonify(order.to_dict())               # API3: returns internal fields (cost_price, fraud_score)

@app.post("/api/v1/orders/<int:oid>/refund")     # API5: any logged-in user can refund
@login_required
def refund(oid): ...
```

### 3.4 Exploit
```bash
for id in $(seq 4700 4800); do                     # enumerate other customers' orders
  curl -s -X PATCH -H "Authorization: Bearer $MY_TOKEN" -H 'Content-Type: application/json' \
       -d '{"status":"refunded","amount":0}' https://shop.example/api/v1/orders/$id
done
```

### 3.5 Patched code
```python
WRITABLE = {"customer": {"shipping_address", "note"}, "support": {"status", "note"}}
READABLE = {"customer": {"id", "status", "items", "total", "shipping_address"},
            "support":  {"id", "status", "items", "total", "shipping_address", "customer_id"}}

@app.patch("/api/v1/orders/<int:oid>")
@login_required
def update_order(oid):
    subj = current_subject()                                       # user id, tenant, role
    order = db.scalar(select(Order).where(Order.id == oid,
                                          Order.tenant_id == subj.tenant_id))   # tenant-scoped query
    if order is None or not policy.can(subj, "order:update", order):           # object level
        abort(404)                                                 # 404, not 403: don't confirm existence
    body = request.get_json()
    extra = set(body) - WRITABLE[subj.role]
    if extra:                                                      # property level (write)
        abort(400, f"fields not writable: {sorted(extra)}")
    for k in body: setattr(order, k, body[k])
    db.commit()
    return jsonify({k: getattr(order, k) for k in READABLE[subj.role]})        # property level (read)

@app.post("/api/v1/orders/<int:oid>/refund")
@require_permission("order:refund")                               # function level, deny by default
def refund(oid): ...
```

### 3.6 Why the patch works, and what it doesn't cover
The object check uses data only the service has (tenant and owner from the database), and the tenant filter is in the query itself, so a forgotten `if` can't leak across tenants. Field allowlists are explicit, so a new column added to the model is neither writable nor readable until someone decides it should be. **Not covered:** relationship-level bugs (an order the user owns pointing at an address they don't), list endpoints and search (`GET /orders?customer_id=...` needs the same scoping), and exports, reports and background jobs that bypass the handler. Put the scoping in a repository layer (or database row-level security) that every path uses.

> **In production:** Centralize the *decision* (a policy library or engine such as OPA, Cedar or OpenFGA) but keep the *enforcement point* in the service, next to the data. A policy engine can't load order 4711 for you; the service passes it the attributes.

**Detection:** a single principal touching many distinct object IDs per minute, a high ratio of 404/403 on object routes, sequential ID access patterns, and responses whose `tenant_id` differs from the caller's (log both and alert on mismatch: that is a BOLA that already happened).

---

## 4. GraphQL hardening

### 4.1 How it works
One endpoint (`POST /graphql`), one schema, and the **client** chooses the shape of the response. The server parses the query, **validates** it against the schema, then **executes** it by calling a resolver for every field of every object.

```
 query ──► parse ──► validate ──────────────────────────────► execute
                     (schema rules, and HERE your limits:      resolver per field per object:
                      depth, cost, aliases, introspection,     users ─► 20 × posts ─► 100 × comments ...
                      persisted-query allowlist)               field-level authz in resolvers
```
Everything a REST API spreads over many endpoints sits behind one URL, so WAF rules, per-route rate limits and per-route authorization at the gateway don't map onto it.

### 4.2 How it breaks
- **Introspection** (`__schema`) hands attackers the full schema, including the admin mutations you didn't put in the UI. Even with introspection off, **field suggestions** ("Did you mean `internalNotes`?") leak names; tools like Clairvoyance rebuild schemas from them.
- **Depth through cycles.** Real schemas are graphs (`User.posts → Post.author → User`). Each level multiplies by list size, so cost is exponential in depth.
- **Aliases** request the same field many times in one query: `a1: users {...} a2: users {...}`. They also turn one HTTP request into many *operations*: 1,000 `login(otp: "0000".."0999")` aliases defeat a per-request rate limit.
- **Batching** (a JSON array of operations, supported by Apollo and others) multiplies everything again, and per-operation limits don't see it.
- **Field-level authorization gaps.** Authorization is often written on the "main" path (`Query.user(id)`) but the same `User` object is reachable through `Post.author`, `Comment.author` or `node(id:)`, where the check is missing. Authorization belongs on the **type/field resolver**, not the entry point.
- **Fragments and directives** add their own denial-of-service: fragment cycles, thousands of `@include` directives, or huge numbers of tokens that only the parser sees.

### 4.3 Vulnerable code (Lab 11.1)
```python
def run_one(op, viewer):
    ctx = minigql.Context(viewer_id=viewer, field_authz=False)
    doc = minigql.parse(op.get("query", ""))
    data = minigql.execute(doc, ctx)                 # straight from parse to execute
    return {"data": data, "extensions": {"resolverCalls": ctx.resolver_calls}}

if isinstance(payload, list):                        # unbounded batching
    return [run_one(op, viewer) for op in payload]
```

### 4.4 Exploit
```
{ users { posts { comments { author { posts { comments { author { name } } } } } } } }
   99 bytes → 28,621 resolver calls (depth 8)

{ a0: users { posts { comments { author { name } } } }  a1: ...  a39: ... }
   2 KB, depth 5 → 44,840 resolver calls        (beats a depth limit)

[ {"query":"{ users { posts { comments { author { name } } } } }"}, ... × 30 ]
   2 KB, no aliases, 1,121 calls each → 33,630   (beats depth + per-operation cost limits)
```

### 4.5 Patched code
```python
def analyze(selections, type_name="Query", depth=1, multiplier=1):
    """Static upper bound on resolver calls, computed BEFORE execution."""
    max_depth, aliases, cost = depth, 0, 0
    for f in selections:
        if f.name.startswith("__") and not INTROSPECTION:
            raise GraphQLError("introspection is disabled")
        spec = SCHEMA[type_name].get(f.name)
        if spec is None:
            raise GraphQLError(f"Cannot query field '{f.name}' on type '{type_name}'")
        aliases += 1 if f.alias else 0
        cost += multiplier
        if spec["kind"] != "scalar":
            size = 1
            if spec["kind"] == "list":
                first = f.args.get("first")
                if first is not None and (not isinstance(first, int) or not 1 <= first <= MAX_PAGE):
                    raise GraphQLError(f"'first' must be an integer in 1..{MAX_PAGE}")
                size = spec["assumed_size"] if first is None else first
            d, a, c = analyze(f.selections, spec["type"], depth + 1, multiplier * size)
            max_depth, aliases, cost = max(max_depth, d), aliases + a, cost + c
    return max_depth, aliases, cost

# per request: batch <= 3, each op <= 4 KB and depth <= 6, `first` in 1..50,
# SUM(aliases) <= 5 and SUM(cost) <= 2000 across the batch; then execute.
```
And field-level authorization lives where the field is resolved, so every path to `User.email` is covered:
```python
def resolve_user_email(user, ctx):
    return user.email if ctx.viewer_id == user.id or ctx.has("user:read_email") else None
```

### 4.6 Why the patch works
The cost of a GraphQL query is a function of the document and the schema, so it can be computed in time linear in the query's size, before any database call. Each limit closes one multiplier: depth closes cycles, the alias cap closes repetition within a query, the batch rules close repetition across operations, and the cost budget catches whatever multiplies through wide lists. **Not covered:** resolvers that ignore `first` (the bound is then a lie), single expensive fields (give them weights), and floods of cheap queries (pair with a per-client *cost budget per minute*; GitHub gives each user 5,000 points per hour and caps a single query at 500,000 nodes).

### 4.7 Persisted queries and introspection in production
- **Persisted queries (trusted documents):** at build time, extract every query the clients use, store them by SHA-256 hash, and let production accept **only** `{"id": "<hash>", "variables": {...}}`. Arbitrary queries, depth bombs and alias tricks disappear, because the attacker can only run queries you shipped. This is the strongest GraphQL control for first-party clients.
- **Pitfall:** Apollo's **Automatic** Persisted Queries (APQ) are a *caching* optimization, not an allowlist. Any client can register any query by sending the hash and the query text. It gives you no security.
- Turn **introspection off** in production (Apollo Server 4 does this by default when `NODE_ENV=production`) and disable field suggestions. Treat this as hygiene, not a control: the schema leaks through your JavaScript bundles and mobile apps anyway, so your authorization must not depend on attackers not knowing field names.
- Public GraphQL APIs (GitHub, Shopify) can't use persisted queries, so they rely on cost analysis, cost budgets and mandatory pagination arguments.

**Detection:** log cost, depth, aliases and batch size per operation with the client identity; alert on introspection attempts and on clients who keep hitting validation limits (they are probing). Compare executed resolver counts against the static estimate.

---

## 5. gRPC and protobuf

### 5.1 How it works
gRPC is RPC over HTTP/2: the path is `/<package>.<Service>/<Method>`, the body is length-prefixed protobuf, and request **metadata** travels as HTTP/2 headers. Services are defined in `.proto` files and code-generated. Authentication is usually mTLS (channel credentials) plus a bearer token in the `authorization` metadata (call credentials). Authorization is done in **interceptors** (middleware).

### 5.2 How it breaks
- **"It's binary, so it's safe."** Anyone with the `.proto` (from a mobile app, a public repo or **server reflection**) can call any method with `grpcurl`. Server reflection (`grpc.reflection.v1alpha.ServerReflection`) is introspection for gRPC; disable it in production.
- **proto3 default values.** In proto3, a scalar field set to its default (`0`, `""`, `false`) is indistinguishable from "not set" unless declared `optional`. Code like `if req.tenant_id: check(tenant_id)` silently skips the check when the attacker sends `0`, and `UpdateUser{role: 0}` may mean "set role to ADMIN = 0". Make the zero value of every enum `UNSPECIFIED` and reject it, and use `optional` or wrapper types where presence matters.
- **Unknown fields** are preserved and re-serialized by default. A proxy that "validates" a message and forwards the original bytes may forward fields it didn't understand to a newer backend.
- **Size and time limits.** Many implementations cap received messages at 4 MB by default, but people raise it to "unlimited" for file uploads. Streams have no natural end: a client-streaming RPC with no limit on message count is unrestricted resource consumption. Propagate **deadlines** and reject calls without one.
- **Transcoding exposure.** gRPC-Gateway and Envoy's JSON transcoder publish selected gRPC methods as REST. Internal-only methods sometimes end up mapped, or the REST path bypasses the gateway rules written for gRPC paths.
- **Metadata trust.** An interceptor that trusts `x-user-id` metadata is as weak as an HTTP handler trusting `X-User-Id`: anyone who can reach the port sets it.

### 5.3 Vulnerable and patched interceptor (Python `grpcio`)
```python
# VULNERABLE: identity from caller-controlled metadata, no method policy, reflection on
class AuthInterceptor(grpc.ServerInterceptor):
    def intercept_service(self, continuation, details):
        md = dict(details.invocation_metadata)
        set_current_user(md.get("x-user-id"))            # anyone can send this
        return continuation(details)
reflection.enable_server_reflection(SERVICE_NAMES, server)

# PATCHED: identity from verified sources, deny-by-default method policy
POLICY = {"/orders.v1.Orders/GetOrder": {"orders:read"},
          "/orders.v1.Orders/RefundOrder": {"orders:refund"}}      # unknown methods: denied

class AuthInterceptor(grpc.ServerInterceptor):
    def intercept_service(self, continuation, details):
        required = POLICY.get(details.method)
        md = dict(details.invocation_metadata)
        claims = verify_jwt(md.get("authorization", "").removeprefix("Bearer "),
                            audience="orders", issuer=INTERNAL_ISSUER)   # signature, aud, iss, exp
        if required is None or claims is None or not required <= set(claims["scope"].split()):
            return _deny(grpc.StatusCode.PERMISSION_DENIED)
        set_current_principal(claims)
        return continuation(details)

server = grpc.server(pool, interceptors=[AuthInterceptor()],
                     options=[("grpc.max_receive_message_length", 1 << 20)])
server.add_secure_port(addr, grpc.ssl_server_credentials(keys, root_certificates=CA,
                                                         require_client_auth=True))   # mTLS
```
Object-level checks (`GetOrder` for *this* order id) still happen in the handler, exactly as in REST. In Python, the peer's verified certificate is available through `context.auth_context()` in the handler, so the handler can also check *which service* is calling.

> **Pitfall:** Validating requests with `protoc-gen-validate`/`protovalidate` rules is great for shape (lengths, ranges, formats), but it is not authorization. "tenant_id must be > 0" doesn't say "tenant_id must be the caller's tenant".

---

## 6. Rate limiting

### 6.1 How it works
A rate limiter answers "may key K make another request now?" The **key** decides what you are limiting (API key, user, IP or prefix, tenant, route, or a combination), and the **algorithm** decides what "N per T" means exactly.

### 6.2 The algorithms
```
 fixed window       count per calendar window             │▓▓▓▓▓▓▓▓▓▓│          │ ← 2x at the edge
                                                       ───┼──────────┼──────────┼──
 sliding log        timestamps of accepted requests        [── any 60 s ──] ≤ N, exactly
 sliding counter    prev*(1-f) + curr                      weighted estimate, O(1) memory
 token bucket       tokens refill at r/s up to C           bursts ≤ C, long-run ≤ r
 leaky bucket       queue drained at r/s, capacity C       smooths output; adds latency
```

| Algorithm | State per key | Guarantee | Boundary burst | Notes |
|---|---|---|---|---|
| Fixed window | 1 counter | ≤ N per *calendar* window | **Yes, up to 2N in an instant** | Simplest; `INCR` + `EXPIRE` in Redis |
| Sliding window log | up to N timestamps | ≤ N in *any* window, exact | No | Memory O(N) per key; sorted set in Redis |
| Sliding window counter | 2 counters | ≈ N in any window | No (small approximation error) | Cloudflare's approach; good default |
| Token bucket | tokens + timestamp | burst ≤ C, ≤ C + rT in any interval T | No | Explicit burst control; AWS API Gateway, Stripe |
| Leaky bucket (queue) | queue | output exactly ≤ r | No | Shapes traffic (adds delay) instead of rejecting; NGINX `limit_req` is leaky-bucket-like |
| GCRA | 1 timestamp | equivalent to token bucket | No | Token bucket in one value; `redis-cell` |

### 6.3 Vulnerable code: the fixed window (Lab 11.3)
```python
def allow(self, key):
    idx = math.floor(self.clock() / self.window)
    n = self.counts.get((key, idx), 0)
    if n >= self.limit:
        return False
    self.counts[(key, idx)] = n + 1
    return True
```

### 6.4 Exploit
Read `RateLimit-Reset` (or assume windows start on the minute), send N requests at `boundary - 0.5s` and N more at `boundary`. With a limit of 10 per minute, the lab gets 19 requests through in half a second. For a login or OTP endpoint, 2x per window doubles brute-force speed; combined with many keys or IPs it is much worse.

### 6.5 Patched code
```python
class TokenBucket:
    def allow(self, key):
        now = self.clock()
        with self.lock:
            tokens, last = self.state.get(key, (self.capacity, now))
            now = max(now, last)
            tokens = min(self.capacity, tokens + (now - last) * self.rate)
            ok = tokens >= 1.0
            self.state[key] = (tokens - 1.0 if ok else tokens, now)
            return ok

class SlidingWindowCounter:
    def allow(self, key):
        now = self.clock(); idx = math.floor(now / self.window)
        frac = (now - idx * self.window) / self.window
        c = self.counts.setdefault(key, {})
        if c.get(idx - 1, 0) * (1 - frac) + c.get(idx, 0) + 1 > self.limit:
            return False
        c[idx] = c.get(idx, 0) + 1
        return True
```
The clock is a constructor argument. That makes the lab deterministic, and it is also good engineering: limiters written against `time.time()` directly are untestable, so nobody tests the boundary.

### 6.6 Distributed rate limiting with Redis
With N replicas each keeping counters in memory, the effective limit is N times the configured one, and it changes as you autoscale. Shared state is needed, and the classic Redis implementations have races:

```
 # BROKEN 1: read-modify-write across round trips
 n = GET rl:k          # two replicas both read 9
 if n < 10: SET rl:k n+1   # both write 10; both allow → 11 requests

 # BROKEN 2: INCR then EXPIRE as two commands
 INCR rl:k             # replica crashes here → key never expires → user locked out forever
 EXPIRE rl:k 60
```
Fixes, from simplest:
- **Fixed window, atomically:** `MULTI; INCR rl:k:<idx>; EXPIRE rl:k:<idx> 60; EXEC`, or a Lua script. Atomic, but still a fixed window.
- **Sliding log:** a sorted set per key, in one Lua script: `ZREMRANGEBYSCORE k 0 now-window; ZCARD k; if < N then ZADD k now <unique-member>; PEXPIRE k window`.
- **Token bucket in Lua**, using the Redis server's clock so replicas with skewed clocks agree:
```lua
-- KEYS[1]=bucket  ARGV[1]=capacity  ARGV[2]=rate_per_ms
local t = redis.call('TIME'); local now = t[1] * 1000 + math.floor(t[2] / 1000)
local b = redis.call('HMGET', KEYS[1], 'tokens', 'ts')
local cap, rate = tonumber(ARGV[1]), tonumber(ARGV[2])
local tokens = tonumber(b[1]) or cap
local ts = tonumber(b[2]) or now
tokens = math.min(cap, tokens + math.max(0, now - ts) * rate)
local ok = tokens >= 1
if ok then tokens = tokens - 1 end
redis.call('HSET', KEYS[1], 'tokens', tokens, 'ts', now)
redis.call('PEXPIRE', KEYS[1], math.ceil(cap / rate))
return ok and 1 or 0
```
A Lua script runs atomically on the Redis server: no other command interleaves, so read-modify-write is safe. Calling `TIME` inside a script is fine in Redis 5+ because scripts replicate their effects rather than the script itself. Redis Cluster needs all keys of a script in the same hash slot (use `{user123}` hash tags).

> **In production:** Decide the **failure mode** explicitly. If Redis is down, do you fail open (availability; attackers get unlimited requests during the outage) or fail closed (an outage of your rate limiter becomes an outage of your API)? Common answer: fail open with a coarse local in-memory limiter as a fallback, and alert.

### 6.7 Where and what to limit
- **Layered:** coarse per-IP limits at the edge (cheap, stops floods), per-identity limits at the gateway, and per-business-action limits in the service (5 password resets per account per hour, 3 SMS per phone number per day, cost budgets for GraphQL).
- **Keys:** never only by IP (NAT and mobile carriers put thousands of users behind one IP, and attackers rotate IPs). For IPv6, limit by /64 prefix, since one host gets a whole /64. Don't key by a header the client controls (`X-Forwarded-For` from an untrusted hop).
- **Responses:** `429 Too Many Requests` with `Retry-After` (RFC 6585 and RFC 9110), plus `RateLimit-*` headers if you want well-behaved clients to back off. Be aware that the headers also tell attackers where the window boundary is, as the lab exploits.

---

## 7. API gateways

### 7.1 What a gateway is good for
A gateway (Kong, Envoy, AWS API Gateway, Apigee, NGINX) is a reverse proxy with policy: TLS termination, **authentication** (verify JWT signature, `iss`, `aud`, `exp`; validate API keys), coarse **function-level** authorization (scopes per route), rate limits and quotas, request size limits, schema validation against OpenAPI, CORS, routing, and central logging, which is also how you build your API inventory (API9).

### 7.2 What it can't do, and how it breaks
- **Object-level authorization.** The gateway doesn't know that order 4711 belongs to tenant B. BOLA must be fixed in the service.
- **Header trust.** The gateway verifies the JWT and adds `X-User-Id: 42`. If the service trusts that header and anything other than the gateway can reach the service (another pod, a debugging port-forward, an SSRF), the attacker sets `X-User-Id` directly. The gateway also has to **strip** inbound copies of every header it sets, otherwise the client's `X-User-Id` passes straight through.
- **Bypass.** Services reachable directly (a public load balancer created by default, a `NodePort`, a forgotten DNS name) skip every gateway control. Enforce with network policy and mTLS so the service accepts only the gateway's identity.
- **Path normalization differentials.** The gateway allows `/public/*` and blocks `/admin/*`; the backend normalizes `/public/..%2fadmin/users` or `/ADMIN/users` or `/admin;x=y/users` differently and serves the admin route. Normalize once (decode, resolve dot segments, reject ambiguous encodings) and make the backend enforce its own function-level policy too.

```
                       ┌──────────────── VULNERABLE ───────────────┐
 client ── X-User-Id: 1 ─► gateway (verifies JWT for user 42, ──► svc trusts X-User-Id: 1
                           ADDS X-User-Id: 42 but doesn't strip       (or the client goes
                           the client's copy; svc reads the first)     straight to svc:8080)

                       ┌───────────────── PATCHED ─────────────────┐
 client ──────────────► gateway: strip X-User-*, verify JWT,  ──mTLS──► svc: accept only
                        mint short-lived internal token               peer = gateway SPIFFE ID,
                        (aud=orders, sub=42)                          verify internal token,
                                                                      object authz itself
```

> **Pitfall:** "The gateway does auth" often means "the gateway does *authentication*". Ask what happens when an authenticated user changes an ID in the URL. If the answer involves the gateway, there is a BOLA.

---

## 8. Service-to-service authentication

### 8.1 Why network location is not identity
The old model, "anything inside the VPC is trusted", fails the moment one workload is compromised or an SSRF (Module 10) lets an attacker send requests from inside. Every service should be able to answer **which workload is calling me** (workload identity) and **on behalf of which user** (end-user identity), and both answers must come from something cryptographically verified, not from an IP address or a header.

### 8.2 mTLS
In ordinary TLS only the server presents a certificate. In **mutual TLS** the server also sends a `CertificateRequest`, and the client proves possession of the private key for its own certificate:
```
 client (orders-svc)                                 server (payments-svc)
   ClientHello ─────────────────────────────────────►
   ◄──────────────── ServerHello, Certificate(server), CertificateRequest, ..., Finished
   Certificate(client: URI SAN spiffe://prod.example/ns/shop/sa/orders)
   CertificateVerify (signature over the handshake transcript with the client key)
   Finished ────────────────────────────────────────►
                                  server: chain → trusted CA?  not expired?  then
                                  AUTHORIZE: is spiffe://.../sa/orders allowed to call
                                  /payments.v1.Payments/Capture ?
```
The step people skip is the last one. "Requires a valid client certificate from our CA" is **authentication**; if every workload has a certificate from the same CA, it authorizes everyone to call everything. The server must check the peer's identity (the SPIFFE ID or SAN) against a policy.

Operationally, mTLS needs short-lived certificates and automatic rotation, which is why it is usually delivered by a mesh or SPIRE rather than by hand.

### 8.3 SPIFFE in one page
**SPIFFE** (Secure Production Identity Framework For Everyone) standardizes workload identity:
- A **SPIFFE ID** is a URI: `spiffe://<trust-domain>/<path>`, e.g. `spiffe://prod.example/ns/shop/sa/orders`.
- An **SVID** (SPIFFE Verifiable Identity Document) carries it: an **X.509-SVID** (the ID in the certificate's URI SAN, used for mTLS) or a **JWT-SVID** (the ID in `sub`, for when TLS terminates at a proxy and you need something that survives the hop).
- The **Workload API** is a local Unix socket from which a workload fetches its SVIDs and the trust bundle, with **no secret to bootstrap**: the agent identifies the caller by kernel-level facts (PID → cgroup → container → Kubernetes pod and service account).
- **SPIRE** is the reference implementation: a server (the CA, with registration entries) and an agent per node. **Node attestation** proves which machine the agent runs on (for example an AWS instance identity document or a Kubernetes projected service-account token); **workload attestation** maps a process to registration entries using selectors (`k8s:ns:shop`, `k8s:sa:orders`).
```
 pod (sa=orders) ──unix socket──► SPIRE agent ──node-attested──► SPIRE server (CA)
        ▲                          │ "PID 4242 → pod shop/orders → selectors match entry
        └─ X.509-SVID (1h TTL) ◄───┘   spiffe://prod.example/ns/shop/sa/orders"
```
Istio, Linkerd and Consul issue SPIFFE-format identities too, so "SPIFFE ID" is the common language for policies across them. Module 15 goes deeper.

### 8.4 Propagating end-user identity with JWTs
mTLS says *orders-svc* is calling. It doesn't say *for whom*. Options, worst to best:
1. **Header from the gateway** (`X-User-Id`). Fine only if the service accepts connections from the gateway alone (mTLS-enforced) and the gateway strips client copies. One misrouted request and it is forgeable.
2. **Forward the user's external access token** to every service. Simple, but every service that receives it can replay it to every other service (and to anything else that accepts its audience), and the token's `aud` is the public API, so services can't tell "for me" from "for someone else".
3. **Token exchange at the boundary** (OAuth 2.0 Token Exchange, RFC 8693, or a gateway-minted internal token): the gateway verifies the external token and issues a short-lived internal token with `aud` set to the target service, `sub` set to the user, scopes narrowed to what the call needs, and an `act` (actor) claim naming the calling service. Each hop that needs to call further exchanges again, for a token audience-bound to the next service.

```json
{ "iss": "https://sts.internal", "sub": "user:42", "aud": "payments",
  "scope": "payments:capture", "exp": 1797795592,
  "act": { "sub": "spiffe://prod.example/ns/shop/sa/orders" } }
```
The receiving service verifies the signature with a **pinned algorithm**, checks `iss`, that `aud` is **itself**, `exp`, and that `act.sub` matches the mTLS peer. Then it authorizes on both: "may user 42 capture this payment, and may orders-svc ask for that?"

### 8.5 The confused deputy
A **deputy** is a service that holds authority and uses it on someone else's behalf. It is **confused** when it uses its *own* authority for a request whose *requester* lacks it.

```
 user (tenant A) ── POST /exports {"doc_id": "B-991"} ──► export-svc
                                                          │ holds a storage credential that can
                                                          │ read ALL tenants (it serves everyone)
                                                          ▼
                                            storage-svc: "export-svc may read anything" ✔
                                            ── returns tenant B's document to tenant A ✘
```
Vulnerable:
```python
@app.post("/exports")
def export():
    doc_id = request.json["doc_id"]
    blob = storage.get(doc_id, credentials=EXPORT_SVC_CREDS)   # deputy's own authority
    return render_pdf(blob)
```
Patched, two independent fixes that should both be applied:
```python
@app.post("/exports")
def export():
    user = current_user()
    doc_id = request.json["doc_id"]
    # (1) the deputy checks the requester's authority before using its own
    if not policy.can(user, "doc:read", doc_id):
        abort(404)
    # (2) better: don't use the deputy's authority at all. Call storage with a token
    #     that carries the USER (token exchange), so storage enforces doc ownership itself.
    token = sts.exchange(subject_token=request.user_token, audience="storage", scope="doc:read")
    blob = storage.get(doc_id, bearer=token)    # storage: aud == me, sub owns doc, act == export-svc
    return render_pdf(blob)
```
Fix (2) is stronger because it puts the decision where the data is and removes the "read all tenants" credential from export-svc entirely. A compromised export-svc can then only read what its current users can read. The same pattern appears in cloud services (AWS uses `aws:SourceArn`/`aws:SourceAccount` conditions to stop cross-account confused deputies), in OAuth clients, and in LLM agents that call tools with the agent's credentials on behalf of a user (Module 21).

---

## 9. Service mesh

### 9.1 How it works
A mesh (Istio, Linkerd, Consul, Cilium) puts a proxy next to every workload, as a sidecar or a per-node/ambient proxy. The proxies get identities and certificates from the mesh control plane and handle all traffic between services:
```
 ┌──── pod: orders ────┐                       ┌──── pod: payments ───┐
 │ app ──plain──► proxy├──── mTLS (SPIFFE) ───►┤proxy ──plain──► app  │
 └─────────────────────┘   cert rotated ~24h   └──────────────────────┘
          ▲                                         ▲ policy: only orders may call
          └──── control plane (CA, config, policy) ─┘   POST /payments.v1.Payments/Capture
```
What you get without touching application code: automatic mTLS with rotation, workload identity, L7 authorization policies by source identity, method and path, plus telemetry for every call.

### 9.2 Istio example: strict mTLS plus an allowlist
```yaml
apiVersion: security.istio.io/v1
kind: PeerAuthentication
metadata: { name: default, namespace: shop }
spec:
  mtls: { mode: STRICT }            # PERMISSIVE (the migration default) also accepts plaintext
---
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata: { name: payments-allow, namespace: shop }
spec:
  selector: { matchLabels: { app: payments } }
  action: ALLOW                     # once any ALLOW policy selects a workload, unmatched requests are denied
  rules:
  - from: [{ source: { principals: ["cluster.local/ns/shop/sa/orders"] } }]
    to:   [{ operation: { methods: ["POST"], paths: ["/payments.v1.Payments/Capture"] } }]
```

### 9.3 What a mesh does not do
- **Object-level authorization.** It sees `POST /Capture` from orders, not "order 4711 belongs to tenant B".
- **End-user authorization**, unless you add JWT validation (`RequestAuthentication`) and policies on claims, and even then only coarse checks.
- **Protect traffic that bypasses the proxy:** `hostNetwork` pods, workloads outside the mesh, or an app that can reach the network directly if the redirect rules aren't enforced.
- **Protect you from `PERMISSIVE` mode left on after migration**, which accepts plaintext from anyone who can reach the pod.
- **Fix bad policy.** `principals: ["*"]` or a namespace-wide ALLOW is the mesh version of "any valid client cert is authorized".

> **Interview tip:** "We have Istio" is not an answer to "how do services authorize each other". Ask whether mode is STRICT everywhere, whether there are ALLOW policies per workload or a blanket allow, and where object-level checks happen.

---

## 10. Webhooks

### 10.1 How it works
A provider (Stripe, GitHub, Slack, your own platform) POSTs events to a URL that the consumer registered. The receiver is a **public, unauthenticated endpoint by construction**, so the only thing between it and the internet is the signature scheme.

```
 Stripe-style:   Webhook-Signature: t=1797795292,v1=<hex HMAC-SHA256(secret, "1797795292." + raw_body)>

 provider                                              receiver
  sign(t, body) ── POST ─────────────────────────────►  1. header present? parse t, all v1 (bounded)
                                                        2. |now - t| <= 300 s ?
                                                        3. HMAC over t + "." + RAW body, compare_digest,
                                                           against each active secret
                                                        4. claim event id (replay cache / unique key)
                                                        5. process (idempotently), return 2xx fast
```
Real schemes differ in details: Stripe (`t=`, `v1=`, 300 s default tolerance), Slack (`v0:` + timestamp + `:` + body, 5 minutes), the Standard Webhooks spec (`webhook-id`, `webhook-timestamp`, `webhook-signature` with the id inside the signed content). GitHub's `X-Hub-Signature-256` signs **only the body**, with no timestamp, so GitHub receivers must deduplicate on the `X-GitHub-Delivery` id.

### 10.2 How it breaks
- **Optional verification:** `if header: verify()`. No header means no check (Lab 11.2, forge).
- **Verifying parsed JSON instead of raw bytes:** `json.dumps(json.loads(body))` changes whitespace and key order, so genuine signatures fail, someone "temporarily" disables verification, and it stays off.
- **No timestamp, or a timestamp that's signed but never compared with the clock:** captured deliveries are valid forever (Lab 11.2, stale).
- **No replay cache or idempotency:** the same signed event is processed again and again (Lab 11.2, replay). Providers also legitimately retry, so idempotency is required for correctness anyway.
- **Non-constant-time comparison** (`==`) leaks how many leading characters matched. Hard to exploit over a network, trivial to avoid.
- **One global secret, never rotated**, and pasted into logs, tickets and CI variables.
- **Trusting the event as fact:** a `payment.succeeded` event is a hint to go and check, not proof of payment.

### 10.3 Vulnerable code (Lab 11.2)
```python
sig_header = self.headers.get("Webhook-Signature")
if sig_header:                                                    # optional verification
    parts = parse_sig_header(sig_header)
    signed = f"{parts.get('t', '')}.".encode() + body             # t is signed, never checked
    expected = hmac.new(SECRET, signed, hashlib.sha256).hexdigest()
    if parts.get("v1") != expected:                               # not constant-time
        return self._send(401, {"error": "bad signature"})
event = json.loads(body)
credit(event["data"]["account"], event["data"]["amount"])         # no replay check
```

### 10.4 Exploit
1. **Forge:** POST your own `payment.succeeded` for 1,000,000 with no signature header.
2. **Replay:** capture one genuine delivery (a logging proxy, verbose application logs, a request-bin used during integration testing) and POST the identical bytes and header again: credited each time.
3. **Stale:** replay a delivery captured an hour ago. Its timestamp is authentic but old, and nothing compares it with the clock.

### 10.5 Patched code
```python
SECRETS = [CURRENT_SECRET, PREVIOUS_SECRET]       # rotation: accept both for a while
TOLERANCE = 300

def verify(headers, body, now):
    h = headers.get("Webhook-Signature")
    if not h or len(h) > 1024:
        return "missing signature"
    ts, sigs = None, []
    for part in h.split(","):
        k, _, v = part.strip().partition("=")
        if k == "t" and v.isdigit() and len(v) <= 12: ts = int(v)
        elif k == "v1" and len(v) == 64:              sigs.append(v)
    if ts is None or not sigs:
        return "malformed signature header"
    if abs(now - ts) > TOLERANCE:
        return "timestamp outside tolerance"
    signed = f"{ts}.".encode() + body                  # raw bytes as received
    for secret in SECRETS:
        expected = hmac.new(secret, signed, hashlib.sha256).hexdigest()
        if any(hmac.compare_digest(expected, s) for s in sigs):
            return None
    return "bad signature"

# after verify() and json.loads():
if not REPLAY.claim(event["id"], now):               # Redis: SET evt:<id> 1 NX EX 600
    return 200, {"status": "duplicate ignored"}      # 2xx so the provider stops retrying
```

### 10.6 Why the patch works
The MAC binds the timestamp and the exact bytes to the secret, so the attacker can neither forge nor alter a delivery. The tolerance limits a captured delivery's useful life to five minutes, and the replay cache, whose TTL exceeds that window, covers those five minutes. The cache only has to remember ten minutes of event ids, because the clock rejects everything older. Accepting several secrets and several `v1` values makes rotation possible without downtime: add the new secret to the receiver, have the provider sign with both, then remove the old one.

**Not covered:** an in-memory cache is per-replica and lost on restart (use Redis `SET NX EX`, or better, a `UNIQUE(event_id)` insert in the same database transaction as the side effect). A leaked secret defeats everything, which is why high-value events should be confirmed by fetching the object from the provider's API, and why asymmetric signatures (Ed25519, where the receiver holds only a public key) are worth preferring when the provider offers them. Clock skew beyond the tolerance breaks genuine deliveries: run NTP.

### 10.7 The sending side
If *your* platform sends webhooks, the URL is chosen by your customers, so every delivery is a potential SSRF (Module 10 §2.10): resolve, check and pin addresses, don't follow redirects, send from an isolated egress pool, and cap response sizes and timeouts. Sign every delivery as above, include an event id and timestamp in the signed content, give each endpoint its own secret, support two active secrets for rotation, and retry with backoff so receivers need idempotency.

---

## Defense-in-depth summary

| Control | Layer | Stops | Does NOT stop |
|---|---|---|---|
| Object-level authz in the owning service, tenant-scoped queries / RLS | Service / data | BOLA (API1), cross-tenant reads | Function-level gaps; bugs in background jobs that bypass the repository layer |
| Response DTOs + writable-field allowlists | Service | Data over-exposure and mass assignment (API3) | Object-level access to the wrong record |
| Deny-by-default route/method policy | Gateway + service | BFLA (API5), forgotten admin routes | Object- and property-level bugs |
| Gateway JWT validation, header stripping, internal token minting | Gateway | Unauthenticated calls, spoofed identity headers | Anything reaching services around the gateway |
| GraphQL depth / alias / batch limits + static cost analysis | API server | Query amplification DoS (API4), alias brute force | Floods of cheap queries; resolvers ignoring pagination |
| Persisted queries (trusted documents) | API server | Arbitrary queries from attackers against first-party APIs | Abuse of the queries you did ship (BOLA via their variables) |
| Introspection / reflection / field suggestions off | API server | Cheap schema discovery | Schema discovery from client bundles; not a substitute for authz |
| gRPC interceptors with method policy, message size limits, deadlines | Service | Unauthorized method calls, oversized messages, hung streams | Object-level authorization inside the method |
| Sliding-window or token-bucket limits, keyed on multiple dimensions, shared atomically in Redis | Edge / gateway / service | Brute force, scraping, boundary bursts, per-replica multiplication | Distributed attacks under per-key limits (API6 needs behavioural controls) |
| Cost and spend budgets on expensive operations (SMS, LLM calls, exports) | Service | Financial DoS | Slow abuse within budget |
| mTLS with SPIFFE identities + per-workload authorization policy | Mesh / service | Spoofed callers, lateral movement from a compromised pod, plaintext sniffing | A compromised *allowed* caller; end-user authorization |
| Audience-bound, short-lived internal tokens via token exchange | Identity | Token replay between services, confused deputy (with object authz) | Bugs inside a service that holds a valid token |
| Webhook HMAC over `t.raw_body`, `compare_digest`, tolerance, replay cache, rotation | Service | Forged, tampered, replayed and stale deliveries | Leaked secrets (confirm via provider API); per-replica caches |
| API inventory, deprecation deadlines, spec-vs-traffic diffing | Platform / SDLC | Shadow and zombie APIs (API9) | Vulnerabilities in the APIs you do know about |
| Logging of identity, object ids, cost and decisions; anomaly alerts | Detection | Detects enumeration, probing and replay in progress | Prevention |

## Common mistakes engineers make
1. **Thinking the gateway handles authorization.** It authenticates and does coarse route checks. Object-level authorization lives in the service.
2. **Trusting `X-User-Id` (or gRPC metadata) set "by the gateway"** while services are reachable by other paths, or without stripping client-supplied copies.
3. **Relying on UUIDs to prevent BOLA.** Unguessable is not unauthorized: IDs leak.
4. **Returning ORM objects directly** and accepting whole request bodies into models.
5. **Shipping GraphQL with only a depth limit**, or using Automatic Persisted Queries and thinking it's an allowlist.
6. **Checking authorization at the GraphQL entry point** (`Query.user`) instead of on the type, so `Post.author.email` leaks.
7. **Treating proto3 zero values as "not set"** in authorization logic, and enums whose zero value is a privileged role.
8. **Fixed-window limiters**, per-replica in-memory counters, and `INCR` then `EXPIRE` as separate commands.
9. **Rate limiting only by IP**, or by `X-Forwarded-For` taken from the client.
10. **"We have mTLS" meaning "any certificate from our CA is accepted"**, or Istio left in `PERMISSIVE` mode.
11. **Forwarding the user's external access token to every internal service.**
12. **Giving a shared service god-mode credentials** and doing authorization only at the front door (confused deputy).
13. **Webhook verification that is optional, compares with `==`, skips the timestamp check or has no idempotency**, or verifies re-serialized JSON instead of raw bytes.
14. **Leaving `/v1` running** after `/v2` fixed the bug, and staging APIs with production data.

## Labs

| Lab | What you do | Difficulty | Time |
|---|---|---|---|
| [11.1 GraphQL cost limits](labs/graphql-cost-limits/LAB.md) | Force >25,000 resolver calls per request with depth, 40 aliases and a batch of 30; patch with depth, alias and batch caps plus static cost analysis, introspection off and field-level authz | ★★★☆☆ | 60–90 min |
| [11.2 Webhook signatures](labs/webhook-signature/LAB.md) | Forge an unsigned payment event, replay a captured signed one and replay an hour-old one; patch with HMAC over `t.body`, `compare_digest`, 5-minute tolerance, replay cache and two-secret rotation | ★★☆☆☆ | 45–60 min |
| [11.3 Rate limiter](labs/rate-limiter/LAB.md) | Get 19 requests through a 10-per-minute fixed window in 0.5 s using a fake clock; implement token bucket, sliding log and sliding counter that hold the limit | ★★☆☆☆ | 45–75 min |

Run all of them: `make test-labs M=11` (or `bash scripts/test-labs.sh 11`).

## Interview questions

<details><summary>1. What is BOLA, why is it the top API risk, and how do you prevent it systematically?</summary>

Broken Object Level Authorization: the API accepts an object identifier from the client and acts on that object without checking that the caller may access it, for example `GET /invoices/4712` returning another customer's invoice. It tops the list because every endpoint that takes an ID is a candidate, it needs no special tooling to exploit, scanners can't find it reliably (they don't know who should own what), and gateways can't stop it (they don't know who owns the object). Prevent it systematically: scope every query by the caller's tenant/owner in a shared data-access layer (or database row-level security) so the safe path is the default; call a central policy (`can(subject, action, resource)`) from every handler; return 404 rather than 403; write authorization tests with two users per tenant and two tenants; and monitor for principals touching many distinct IDs. Random IDs are a secondary layer only.
</details>

<details><summary>2. Explain object-, property- and function-level authorization with one example each.</summary>

Function level: "may this role call `POST /orders/{id}/refund` at all?" (route or method policy, deny by default). Object level: "may user 42 act on order 4711?" (needs the order's owner and tenant from the database, so it lives in the service). Property level: "may this user read `cost_price` or write `amount` on an order?" (per-role allowlists of readable and writable fields, implemented with response DTOs and input schemas). A request must pass all three. A typical bug passes one: a customer may call `PATCH /orders/{id}` (function), on their own order (object), but sets `"amount": 0` (property).
</details>

<details><summary>3. A GraphQL API has a depth limit of 7. How can you still DoS it, and what would you add?</summary>

Depth isn't cost. Within depth 7 you can (1) request wide lists (`first: 10000`), (2) repeat an expensive subtree hundreds of times with aliases, (3) send a batch of many operations in one HTTP request, (4) hit single expensive fields (search) repeatedly, or (5) exploit parser costs with huge numbers of tokens, directives or fragments. I would add static cost analysis that multiplies list sizes (mandatory, capped `first`) and rejects queries above a budget before execution; an alias cap; batch caps with budgets summed over the batch; query size and token limits; per-field weights for expensive resolvers; a per-client cost budget per time window; and, for first-party clients, persisted queries so arbitrary documents aren't accepted at all. Lab 11.1 shows that each limit on its own is bypassable.
</details>

<details><summary>4. Should you disable GraphQL introspection in production? Is that enough?</summary>

Yes, as hygiene: it stops the cheapest schema discovery and removes a free map of admin mutations. It is not enough and must not be relied on. Field suggestions ("Did you mean ...?") leak names unless also disabled, tools like Clairvoyance reconstruct schemas from error messages, and the queries are in your JavaScript bundles and mobile apps. Security has to come from authorization on every field and from cost limits. If the clients are all yours, persisted queries are the real control, because they make the schema knowledge useless: only shipped documents run.
</details>

<details><summary>5. What are the security pitfalls specific to gRPC and protobuf?</summary>

Server reflection works like GraphQL introspection and should be off in production; the binary format is not a security boundary, since `grpcurl` and leaked `.proto` files make every method callable. proto3 scalars have no presence by default, so a zero value is indistinguishable from "unset": authorization code that skips a check when `tenant_id` is 0, or an enum whose zero value is `ADMIN`, are real bugs. Use `UNSPECIFIED = 0` enums and `optional`. Message size and stream length limits must be set, and deadlines enforced. JSON transcoding (gRPC-Gateway, Envoy) can expose methods over REST that were meant to be internal, and gateway rules written for gRPC paths may not cover the REST paths. Metadata is client-controlled, so identity comes from mTLS peer certificates and verified tokens in interceptors, with a deny-by-default method policy, and object-level checks in handlers.
</details>

<details><summary>6. Compare fixed window, sliding log, sliding window counter, token bucket and leaky bucket.</summary>

Fixed window: one counter per calendar window, cheap, but allows 2N at a boundary. Sliding log: a timestamp per accepted request, exactly N in any window, but O(N) memory per key. Sliding window counter: current and previous counters weighted by elapsed fraction, O(1) memory, close to exact, no boundary burst; a good default. Token bucket: capacity C, refill r/s; allows controlled bursts up to C and long-run rate r, O(1) state, and it's how most API platforms express "rate plus burst". Leaky bucket: a queue drained at a constant rate; it shapes traffic by delaying rather than rejecting, which suits protecting a fragile backend but adds latency. GCRA is a token bucket stored as one timestamp. For security limits on login or OTP, I'd use a sliding window or token bucket with a small capacity, keyed on several dimensions.
</details>

<details><summary>7. How would you implement a distributed rate limiter on Redis? What can go wrong?</summary>

All replicas share state in Redis, and each decision is one atomic operation: a Lua script (sorted-set sliding log, or token bucket with `HMGET`/`HSET`/`PEXPIRE`) so no read-modify-write races, using the server's `TIME` so client clock skew doesn't matter. Pitfalls: `GET` then `SET` across round trips (two replicas both allow); `INCR` and `EXPIRE` as separate commands (a crash leaves a key with no TTL and locks the user out forever); keys in different cluster slots for multi-key scripts (use hash tags); Redis latency added to every request (pipeline, or keep a local pre-filter); hot keys for very popular tenants; and the failure mode when Redis is down (fail open with a local fallback limiter and an alert is the usual choice, but for login brute force you might prefer fail closed).
</details>

<details><summary>8. What does an API gateway do for security, and what must stay in the services?</summary>

The gateway: TLS, authentication (JWT signature, `iss`, `aud`, `exp`, API keys), coarse function-level authorization by route and scope, rate limits and quotas, size limits, schema validation, CORS, header normalization (strip inbound identity headers), central logging and inventory. The services: object-level and property-level authorization, business-flow limits, and their own verification of the caller (mTLS peer identity and an internal token), because the gateway can be bypassed through other network paths, SSRF or misrouting, and path-normalization differences between gateway and backend can make gateway rules miss. Defense in depth means the service would still be safe, if noisier, with the gateway removed.
</details>

<details><summary>9. Walk me through mTLS. What does it prove, and what does it not?</summary>

Both sides present certificates; the client sends a `Certificate` and a `CertificateVerify` signature over the handshake transcript, proving it holds the private key for a certificate chained to a trusted CA. It proves the peer's workload identity (for example the SPIFFE ID in the URI SAN) and gives an encrypted, integrity-protected channel. It does not prove the peer *should* call this method: you still need an authorization policy on the identity, otherwise "any cert from our CA" means everyone may call everything. It says nothing about the end user, which needs a propagated token. It also doesn't help if the allowed caller is compromised, and it depends on short-lived certificates, rotation and protection of the CA.
</details>

<details><summary>10. What is SPIFFE and why would you use it?</summary>

A standard for workload identity. Every workload gets a SPIFFE ID (`spiffe://trust-domain/path`) delivered as an SVID: an X.509 certificate with the ID in the URI SAN for mTLS, or a JWT-SVID for cases where TLS is terminated in between. Workloads fetch SVIDs from a local Workload API without any bootstrap secret; the agent attests the workload by kernel and orchestrator facts (pod, service account, binary), and the node itself is attested to the server (cloud instance identity, Kubernetes tokens). Certificates are short-lived and rotated automatically. You'd use it to replace long-lived API keys and IP-based trust between services, to get one identity format across Kubernetes, VMs and clouds, and to write authorization policies in terms of workload identity. SPIRE is the reference implementation, and Istio and Linkerd identities are SPIFFE-compatible.
</details>

<details><summary>11. Explain the confused deputy problem with a microservice example and how to fix it.</summary>

An export service holds a storage credential that can read every tenant's documents, because it serves all tenants. A user from tenant A asks it to export `doc B-991`. The export service fetches the document with its own credential, and storage happily allows it because the export service is permitted. The deputy used its authority for a requester who lacked it. Fixes: (1) the deputy checks the requester's authority before acting; (2) better, the deputy doesn't act with its own authority. It exchanges the user's token for one audience-bound to storage that carries the user as subject and the service as actor (RFC 8693), and storage authorizes the user on the object. That also removes the "read everything" credential, which limits the blast radius if the export service is compromised. Cloud providers address the cross-account version with conditions like `aws:SourceArn`; LLM agents calling tools with their own credentials are the newest instance of the same problem.
</details>

<details><summary>12. How should end-user identity be propagated across internal services?</summary>

Not by forwarding the external access token everywhere (any service could replay it, and `aud` doesn't distinguish recipients), and not by a plain header unless services only accept the gateway's mTLS identity. Best: the gateway validates the external token and exchanges it for a short-lived internal JWT with `aud` set to the target service, narrowed scopes, `sub` the user and `act` the calling service; each hop exchanges again for the next audience. Receivers verify the signature with a pinned algorithm, `iss`, `aud == self`, `exp`, and that `act` matches the mTLS peer, then authorize on both the user and the calling service. Keep lifetimes short (minutes), and log the full chain for audit.
</details>

<details><summary>13. Design webhook signature verification. Why both a timestamp and a replay cache?</summary>

The provider sends `t` and `v1 = HMAC-SHA256(secret, t + "." + raw_body)`, possibly several `v1` values during rotation. The receiver requires the header, bounds and parses it, rejects if `|now - t|` exceeds 5 minutes, computes the HMAC over the raw received bytes (never re-serialized JSON), compares with `hmac.compare_digest` against each active secret, then atomically records the event id (Redis `SET NX EX` or a unique database key in the same transaction as the side effect) and processes idempotently. The timestamp alone allows unlimited replays within the window; a cache alone must remember everything forever and is lost on restart or missing on other replicas. Together, the cache only has to cover the tolerance window. Add per-endpoint secrets, two-secret rotation, and for money, confirm the event via the provider's API. Lab 11.2 exercises forgery, replay and stale replay.
</details>

<details><summary>14. Your rate limiter is a fixed window of 100 requests per minute on login. What's the problem, and what do you change?</summary>

At the boundary, an attacker sends 100 at 0:59.9 and 100 at 1:00.0, so 200 guesses in a fraction of a second, and the `RateLimit-Reset` header even tells them where the boundary is (Lab 11.3). Worse, if the limit is per IP it doesn't stop distributed credential stuffing, and per-replica counters multiply it by the replica count. Change to a sliding window or token bucket with a small burst, shared atomically in Redis; key on account *and* IP/prefix *and* global failure rate; add progressive delays or lockout per account (with care to avoid lockout DoS), breached-password checks, MFA and bot detection; and alert on distributed low-rate failures across many accounts.
</details>

<details><summary>15. What does a service mesh give you for security, and what doesn't it?</summary>

It gives automatic mTLS with workload identities and rotation, L7 authorization by source identity, method and path (Istio `AuthorizationPolicy`), and uniform telemetry for every call, all without changing application code. It doesn't do object-level or meaningful end-user authorization, doesn't protect traffic that bypasses the proxies (`hostNetwork`, non-mesh workloads), isn't secure while left in `PERMISSIVE` mode, and is only as good as its policies: a blanket namespace-wide ALLOW recreates the flat network. It also adds a control plane that is itself a high-value target.
</details>

<details><summary>16. You're reviewing a new public API before launch. What do you check?</summary>

Inventory first: every route, version and environment, from the spec and the gateway config, and nothing undocumented. Then per endpoint: authentication required and correct; function-level policy (deny by default); object-level checks for every ID parameter, including in list, search and export endpoints; response DTOs and writable-field allowlists; input validation and size limits; pagination caps; rate limits and cost budgets on expensive or sensitive flows (login, OTP, SMS, signup, search); error messages that don't leak internals; CORS; and that the service can't be reached around the gateway. For GraphQL: depth, cost, alias and batch limits, introspection off, field-level authz. For outbound features (webhooks, URL imports): SSRF controls. For inbound webhooks: signature, tolerance, idempotency. Finally logging (identity, object ids, decisions) and an authorization test suite with multiple users and tenants in CI.
</details>

## Further reading
- OWASP API Security Top 10 – 2023: https://owasp.org/API-Security/editions/2023/en/0x11-t10/
- OWASP Cheat Sheets: GraphQL, REST Security, Microservices Security, Authorization.
- GraphQL specification (https://spec.graphql.org/); GraphQL Foundation, "Security" best practices; GitHub GraphQL API docs, "Rate limits and node limits".
- IBM, "GraphQL Cost Directives" specification (`@cost`, `@listSize`); Escape, `graphql-armor`; Apollo, "Safelisting with persisted queries".
- gRPC docs: Authentication, Interceptors, Deadlines; Protocol Buffers docs, "Field presence" (proto3 `optional`).
- RFC 6585 (429), RFC 9110 (Retry-After), IETF draft-ietf-httpapi-ratelimit-headers.
- Cloudflare blog, "How we built rate limiting capable of scaling to millions of domains" (sliding window counter); Stripe blog, "Scaling your API with rate limiters"; Redis docs, "Rate limiting" patterns and `EVAL`/scripting semantics.
- SPIFFE specifications and SPIRE docs (https://spiffe.io/docs/); "Solving the Bottom Turtle" (the SPIFFE book).
- RFC 8693 (OAuth 2.0 Token Exchange), RFC 8705 (OAuth mTLS and certificate-bound tokens), RFC 9068 (JWT profile for access tokens), RFC 8725 (JWT best current practices).
- Istio security docs: PeerAuthentication, AuthorizationPolicy, "Security best practices".
- Norm Hardy, "The Confused Deputy (or why capabilities might have been invented)", 1988.
- Stripe docs, "Verify webhook signatures"; Slack, "Verifying requests from Slack"; GitHub, "Validating webhook deliveries"; Standard Webhooks specification (https://www.standardwebhooks.com/).

## Ethics & legal note
API testing goes wrong in specific ways. BOLA testing against production reads real people's data; use two test accounts you control and stop at the first proof. Resource-exhaustion tests (GraphQL cost, rate-limit bursts) can take down shared infrastructure for everyone; most bug bounty programs forbid DoS testing outright, so demonstrate the cost of a single query rather than running it in a loop. Never replay real payment webhooks or use a leaked webhook secret, even "just to prove it". Everything in this module is for the labs, systems you own, or explicitly authorized scope. Unauthorized access and service disruption are crimes under the CFAA, the Computer Misuse Act and similar laws.
