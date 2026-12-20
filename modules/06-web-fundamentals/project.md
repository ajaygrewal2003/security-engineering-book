# Project 06 — `headercheck`: a browser-policy auditor for web apps

## Problem statement
Most web security misconfigurations are visible in HTTP response headers: reflected CORS, weak cookies, missing or bypassable CSP, cacheable private responses, missing HSTS. Teams ship them because nobody checks every route, including redirects and error pages, on every deploy. Build a tool that crawls or replays a list of routes against an app, **simulates browser enforcement**, and reports exploitable issues rather than "header missing" noise.

## Requirements
**Must have**
1. Input: a base URL plus a route list (or an OpenAPI file), optional auth (cookie or bearer token) for authenticated probes.
2. CORS prober: for each route sends `Origin` variants (hostile, `null`, prefix/suffix tricks, http downgrade of the allowed origin, preflight with `Authorization`). Uses a Fetch-spec-accurate CORS check (reuse and extend `labs/cors-reflected-origin/exploit/browser_sim.py`) to decide whether a *browser* would allow a cross-origin read with credentials.
3. Cookie analyzer: parses every `Set-Cookie`, flags missing `Secure`/`HttpOnly`/`SameSite`, `Domain=` on session-like cookies, and recommends `__Host-`.
4. CSP evaluator: parses the policy, flags `'unsafe-inline'` without nonce/hash, `'unsafe-eval'`, missing `object-src`/`base-uri`, wildcard or known-bypassable hosts (ship a small list of JSONP/Angular-hosting CDNs), static nonces (by fetching twice and comparing).
5. Cache analyzer: flags authenticated responses without `no-store`/`private`. Runs a **cache-deception probe** (`/<route>/probe-<rand>.css` with auth, then without) when given a `--cdn` flag and permission.
6. Output: SARIF (so findings show up in GitHub code scanning) and a human-readable Markdown report with severity, evidence (raw request/response excerpt) and fix.
7. Exit non-zero on findings at or above a configurable severity, for CI.

**Nice to have**
- A Fetch-Metadata checker: sends forged cross-site `Sec-Fetch-*` headers and reports whether the server enforces a resource isolation policy.
- HTTP/1.1 framing self-check against *your own* staging proxy (CL+TE rejected? duplicate CL rejected?), clearly marked unsafe for production.
- Diff mode: compare headers between two deploys and report regressions.

## Architecture sketch
```
 routes.txt / openapi.yaml
          │
          ▼
 ┌─────────────────┐   ┌──────────────────────────┐
 │ request planner │──►│ http engine (raw sockets │
 │ (variants per   │   │ + http.client; records   │
 │  check)         │   │ exact bytes)             │
 └─────────────────┘   └────────────┬─────────────┘
                                    ▼
          ┌─────────────────────────────────────────────┐
          │ analyzers: cors | cookies | csp | cache |    │
          │ fetch-metadata | framing (opt-in)            │
          │  each: (request, response) -> [Finding]      │
          └──────────────────────┬──────────────────────┘
                                 ▼
                 reporters: SARIF | Markdown | JSON
```

## Milestones
1. **M1 (day 1–2):** HTTP engine plus CORS analyzer with the browser-simulation core; unit tests from the Fetch spec examples.
2. **M2:** cookie and CSP analyzers; test against a fixture server with deliberately bad headers (reuse this module's labs).
3. **M3:** cache-deception probe plus the toy CDN from Lab 06.2 as an integration-test target.
4. **M4:** SARIF output and a GitHub Action wrapper; run it on a sample app's CI.
5. **M5:** write-up: a README with screenshots, a threat model of the tool itself (it handles credentials), and limitations.

## What a great version looks like
- Zero false positives on a hardened reference app, and it finds every planted bug in a "vulnerable" fixture app. Ship both fixtures with the repo.
- Each finding explains *the browser decision* ("Chrome would allow `https://evil.example` to read this response because ACAO is reflected and ACAC is true"), not just "header X is bad".
- Clear safety design: cache and framing probes are opt-in, rate-limited, and use unique cache-busting paths so they never affect real users.
- Tests pinned to spec sections, so behaviour changes are deliberate.

## How to talk about it in an interview
- "I built a tool that encodes the *browser's* enforcement logic, so it reports exploitable CORS and cache issues instead of generic header-missing noise. I verified it against vulnerable and patched fixtures."
- Be ready to explain the CORS check algorithm, why `null` is dangerous, the cache key versus unkeyed inputs, and why the probes are designed not to harm other users.
- Discuss tradeoffs: crawling versus route lists, authenticated scanning and credential handling, false-positive control, and why SARIF.
