# Project 09 — `authzkit`: a tested authorization layer plus an auth-protocol conformance checker

## Problem statement
Teams keep shipping the same auth bugs: missing object-level checks, JWT verifiers with algorithm confusion, OAuth servers with loose redirect matching. Build two complementary things: (1) a small authorization library with a ReBAC core that makes "check on every object access" the default path, and (2) a conformance checker that black-box tests a JWT-protected API and an OAuth/OIDC authorization server for the attacks in this module.

## Requirements
**Part A — `authzkit` library (Python or TypeScript)**
1. A Zanzibar-style tuple store (in-memory + SQLite) with a schema language supporting direct relations, unions, intersections/exclusions, and tuple-to-userset (`parent->view`).
2. `check(subject, permission, object)` and `lookup_resources(subject, permission, type)`, with cycle detection and depth limits.
3. Consistency tokens: writes return a revision; checks accept "at least as fresh as" (to demonstrate the new-enemy problem in a test).
4. Framework integration: a decorator or middleware that requires every route to declare a policy (deny-by-default), plus a scoped repository helper that applies `check` on load.
5. A policy test harness: YAML scenarios ("alice can view doc1", "bob cannot edit doc1") run in CI.

**Part B — `authcheck` conformance checker**
1. JWT module: given a protected URL and a valid token, attempt `alg=none` (with case variants), HS/RS confusion using a supplied or discovered public key, `kid` path traversal, expired token replay, wrong `aud`/`iss` (re-signed if you control a test key), and duplicate-claim JSON. Report which ones are accepted.
2. OAuth module: given an AS's metadata (`/.well-known/openid-configuration`) and a test client, probe redirect_uri variants (prefix, userinfo, subdomain, path traversal, case and encoding variants), PKCE enforcement (omitted, `plain`), code replay, and `state` and `iss` handling.
3. Output: a findings report mapped to RFC 9700 / RFC 8725 sections.
4. Ground truth: the vulnerable and patched servers in this module's labs.

## Architecture sketch
```
             ┌────────────── authzkit ──────────────┐
 app code ──►│ @policy("invoice:read") decorator     │
             │ scoped repos ─► check() ─► graph eval  │◄── schema.zed / tuples (SQLite)
             └───────────────────────────────────────┘
                     ▲ policy tests (YAML) in CI

 authcheck ─► jwt probes ─► target API
           └► oauth probes ─► AS (/authorize, /token) ─► report (RFC-mapped)
```

## Milestones
1. Tuple store + schema + `check` with unit tests (including inheritance and exclusion).
2. `lookup_resources` and consistency revisions, plus a new-enemy test.
3. Framework integration; port Lab 09.2 to use it, with tests proving IDOR is gone.
4. `authcheck` JWT module, validated against Lab 09.1.
5. `authcheck` OAuth module, validated against Lab 09.3; write-up.

## What a great version looks like
- A clear README with a threat model, an explanation of evaluation semantics, and benchmarks (checks/sec, graph depth).
- Every attack in the checker has a reference (CVE/RFC section) and a reproducible fixture.
- Policy tests read like product requirements, and a failing one points to the exact relation path.

## How to talk about it in an interview
- "I implemented a Zanzibar-style ReBAC engine and made object-level checks the default in the framework, then built a conformance tool that tests JWT verifiers and OAuth servers against RFC 9700 and RFC 8725."
- Expect deep dives on: evaluation of `parent->view`, the new-enemy problem, why `lookup` is harder than `check`, alg confusion, PKCE, and exact redirect matching. Have numbers (latency, test counts) ready.
