# Project 11 — `apiguard`: a policy-enforcing API gateway with a red-team test suite

## Problem statement
Teams ship APIs faster than security can review them, and each one re-implements authentication, rate limiting and webhook verification slightly wrong. Build a small but real API gateway plus a sidecar library that make the safe path the default for three protocols (REST, GraphQL and inbound webhooks), and an automated attack suite that proves it. The gateway handles what a gateway can; the library gives services one-line helpers for what only they can do (object-level authorization, internal token verification). The deliverable is something you can demo end to end: attacks that work against a naive stack and fail against yours.

## Requirements
**Gateway (`apiguard-gw`, Python asyncio or Go)**
1. Reverse proxy for HTTP/1.1 (HTTP/2 a stretch goal) with routing from a declarative YAML config.
2. Authentication: verify external JWTs (pinned algorithms, `iss`, `aud`, `exp`, `nbf`, JWKS caching with rotation), API keys hashed at rest.
3. Strip all inbound `X-Internal-*` / identity headers, normalize paths once (decode, dot segments, reject ambiguous encodings), then route.
4. Mint a short-lived internal token per request (`aud` = target service, `sub` = user, `act` = gateway, ≤ 5 min) signed with an internal key (Ed25519).
5. Function-level authorization: per-route required scopes, **deny by default** for unknown routes.
6. Rate limiting: token bucket and sliding-window counter, keyed on any combination of API key, user, IP /24 or /64 prefix and route, with state in Redis via atomic Lua scripts and a configurable fail-open/fail-closed mode.
7. GraphQL module: parse, then enforce depth, alias, batch and static cost limits; persisted-query-only mode with a hash allowlist; introspection blocked in production; per-client cost budget per minute.
8. Webhook ingress module: verify Stripe-style, Slack-style and Standard Webhooks signatures, timestamp tolerance, replay cache in Redis, multiple active secrets per endpoint.
9. Structured JSON decision logs (who, route, object id if present, decision, reason, cost) and Prometheus metrics.

**Service library (`apiguard-sdk`)**
1. Verify internal tokens (`aud == me`, `iss`, `exp`, `act` matches the mTLS peer when available).
2. An `authorize(subject, action, resource)` helper backed by a pluggable policy (in-code rules, OPA or Cedar).
3. A tenant-scoped repository helper that makes unscoped queries a code-review-visible exception.
4. A token-exchange client for calling the next service (RFC 8693 shape against a tiny STS you also build).

**Attack suite (`apiguard-redteam`)**
- BOLA (two users, two tenants), mass assignment, admin route access, header spoofing (`X-User-Id`), path-normalization bypasses (`..%2f`, `;`, case, double encoding), direct-to-service bypass.
- GraphQL: depth, aliases, batching, wide lists, introspection, field suggestions, alias-based OTP brute force.
- Rate limits: boundary burst with a fake clock, multi-replica multiplication, key rotation through `X-Forwarded-For`.
- Webhooks: unsigned, tampered, replayed, stale, wrong secret, re-serialized body.
- Each case runs against a naive baseline (plain proxy, no limits) and against `apiguard`, producing a pass/fail matrix.

## Architecture sketch
```
                         ┌──────────────────────── apiguard-gw ────────────────────────┐
 client ─TLS─► normalize ─► authn (JWT/JWKS, API key) ─► route policy ─► rate limit ─┐  │
               strip hdrs                                  (deny-default)  (Redis Lua) │  │
                         │   ┌─ GraphQL: parse → depth/alias/batch/cost → PQ allowlist ┤  │
                         │   └─ Webhooks: sig → tolerance → replay cache ─────────────┤  │
                         │                              mint internal token (aud=svc) ◄┘  │
                         └───────────────────────────────────┬──────────────────────────┘
                                         mTLS (stretch: SPIFFE IDs from SPIRE)│
                    ┌────────────── orders-svc ──────────────┐                ▼
                    │ apiguard-sdk: verify token, authorize(), tenant repo    │──exchange──► STS
                    └─────────────────────────────────────────┘       payments-svc (aud=payments)
 logs/metrics ──► Prometheus / Loki ──► alerts: BOLA enumeration, cost spikes, replay attempts
```

## Milestones
1. Proxy, routing config, path normalization with a test corpus of differentials.
2. JWT/JWKS authentication, header stripping, internal token minting; SDK verification.
3. Route policy and the BOLA/BFLA demo services (orders, payments) with the SDK's `authorize()`.
4. Rate limiting: in-memory implementations first (reuse Lab 11.3), then Redis Lua with a two-replica test.
5. GraphQL module (reuse Lab 11.1's analyzer, then port to a real parser such as `graphql-core`), persisted queries.
6. Webhook module (reuse Lab 11.2), three signature formats, Redis replay cache.
7. Token exchange STS and confused-deputy demo (export service with and without exchange).
8. Red-team suite and generated results matrix; write-up with threat model and the defense-in-depth table.

## What a great version looks like
- A results matrix in the README, generated by CI: rows are attacks, columns are "naive" and "apiguard", cells link to the logs.
- Every limit and policy is config, with secure defaults, and the gateway refuses to start with an unsafe config (for example persisted-query mode off in `env: production` without an explicit override).
- Load-test numbers: added latency per request (p50/p99) for authn, the rate limiter round trip and GraphQL cost analysis.
- A clear "what the gateway cannot do" section that points to the SDK for object-level authorization, with an example of the BOLA that only the SDK catches.
- Stretch: SPIRE-issued X.509-SVIDs for gateway-to-service mTLS and policies keyed on SPIFFE IDs; a Kubernetes manifest with Istio `STRICT` mode and an `AuthorizationPolicy` per workload.

## How to talk about it in an interview
- "I built a gateway and SDK that split API security by layer: the gateway handles authentication, header hygiene, deny-by-default routing, distributed rate limiting, GraphQL cost limits and webhook verification; services get a one-line object-level `authorize()` and verify audience-bound internal tokens, so a request that skips the gateway still fails."
- "The red-team suite runs 40 attacks against a naive stack and against mine. The interesting ones are path-normalization differentials and the GraphQL batch that beats per-operation cost limits."
- Expect follow-ups on fail-open versus fail-closed for the rate limiter, Redis atomicity, why you exchange tokens rather than forwarding them, how persisted queries interact with mobile app versions, and how you'd migrate existing services to the SDK.
