# Module 26 Project: "Security Platform in a Box"

## Problem statement

You've just joined **NimbusCo** (fictional: 300 engineers, 120 microservices in Python and Go, a multi-tenant
SaaS, plus a new AI assistant with tools) as its second security engineer. There's no paved road, a
6-week design-review queue, 14,000 open scanner findings, and an AI feature launching next quarter.
Leadership asks for a 6-month plan and evidence it will work.

Build a portfolio repo that demonstrates the **systems** a staff-level security engineer would put in place:
a paved-road library with guardrails, a vulnerability prioritization pipeline, a design-review intake and
tiering tool, and a launch gate for AI features. Each one is runnable, tested and documented.

## Requirements

### Functional
1. **Paved road (`saferoad`), extended from Lab 26.A:**
   - Query builder with `select/insert/update/delete`. `update`/`delete` require `where()`. Supports joins on
     declared foreign keys, and `order_by` only accepts `Column` objects (no identifier injection).
   - Context-aware templating: HTML body, attribute, URL (scheme allowlist), and JS string contexts.
   - Authz: RBAC + relationship-based rules (owner/shared-with/tenant-admin). Policies as data (JSON) with a
     test harness that runs a policy against a table of expected decisions.
   - A `safehttp` client that blocks private, link-local and metadata IPs **after DNS resolution**, disables
     redirects by default and enforces timeouts.
2. **Guardrails:** Semgrep rules (or AST checks) for raw SQL, unescaped templates, undecorated routes,
   `requests`/`urllib` used instead of `safehttp`, and `pickle`/`yaml.load`. A CI workflow that runs them,
   plus a report of **paved-road coverage** across a sample "monorepo" of at least 5 toy services.
3. **Vuln prioritization pipeline:** ingest sample SCA/container findings (JSON from Trivy or Grype), enrich
   with EPSS (a downloaded CSV snapshot; no live calls in tests) and CISA KEV (a JSON snapshot), join with an
   asset inventory (owner, internet-exposed, tier), dedupe across images, compute priority (§6.3) and due
   dates, and emit per-team reports plus SLA-adherence metrics.
4. **Design-review intake:** a CLI or small web form that takes the risk questionnaire (§4.1), computes the
   tier, generates a security-section template for the design doc, and creates a review record with an SLA.
5. **AI launch gate:** a script that reads an eval-results JSON (attack-success counts per suite) and a gate
   config (hard invariants vs. rate thresholds with Wilson/Clopper-Pearson confidence bounds), and returns
   pass/fail with an explanation. Wire it into CI for a toy RAG app that uses `shared/llm.py`.
6. **Risk register:** risk-acceptance records as YAML with expiry. CI fails when an acceptance has expired.

### Non-functional
- Stdlib-first Python (or Go). Everything runs offline. `make test` is green.
- Every component has a README with a "threats this does NOT address" section.

## Architecture sketch

```
 ┌───────────────────────────── nimbus-security-platform/ ─────────────────────────────┐
 │                                                                                      │
 │  saferoad/          paved-road library (+ tests, docs, codemod examples)             │
 │  guardrails/        semgrep rules, ast checks, CI workflow, coverage reporter ───┐    │
 │  sample-monorepo/   5 toy services (2 on road, 2 partial, 1 off) ◄───────────────┘    │
 │  vulnpipe/          ingest -> normalize -> enrich(EPSS,KEV) -> join(assets)          │
 │                     -> prioritize -> reports/metrics                                │
 │  review-intake/     questionnaire -> tier -> template -> record                     │
 │  ai-launch-gate/    eval results + gate.yaml -> verdict (CI step)                    │
 │  risk-register/     RA-*.yaml + expiry check                                         │
 │  docs/              6-month plan, metrics dashboard mock, board slide                │
 └──────────────────────────────────────────────────────────────────────────────────────┘
```

## Milestones

| Week | Milestone | Done when |
|---|---|---|
| 1 | Extend `saferoad` (update/delete, joins, order_by, contexts) | Unit tests include an injection test per API |
| 2 | ReBAC policies as data + policy test harness; `safehttp` | DNS-rebinding test (resolver returns public then private) passes |
| 3 | Guardrails + coverage reporter over sample monorepo | CI fails on an off-road PR; coverage report renders |
| 4 | Vuln pipeline with EPSS/KEV snapshots and asset join | Report shows 14k → a few hundred P0–P2 with rationale per item |
| 5 | Review intake + AI launch gate + risk register | Gate blocks a toy RAG build whose canary leaks; expired RA fails CI |
| 6 | Docs: 6-month plan, metrics, a 1-page board summary | A non-security reader can follow the plan |

## What a great version looks like

- The paved road has **benchmarks** (it's no slower than the raw driver) and a **codemod** that migrates a
  service automatically. Those details show you understand adoption.
- The vuln pipeline explains *why* each item has its priority (KEV? exposure? reachability?) and shows
  before/after queue sizes.
- The AI launch gate separates invariants (zero tolerance) from statistical gates and explains the
  statistics correctly.
- The 6-month plan sequences work by leverage, with explicit trade-offs ("we will NOT do X this half").
- There's an honest "limitations and next steps" section.

## How to talk about it in an interview

- **30-second pitch:** "I built the systems a small security team needs to cover 300 engineers: a paved road
  that removes three bug classes, guardrails that measure adoption, a vuln pipeline that cut a 14k backlog
  to a few hundred prioritized items using KEV/EPSS/reachability, and a launch gate for AI features."
- **Depth questions to prepare:** why the query builder takes identifiers only from a schema; the DNS-rebinding
  defense in `safehttp`; why KEV overrides CVSS; why rate gates need confidence bounds and when a property
  must be an invariant instead; how you'd roll this out without a mandate.
- **Trade-offs to volunteer:** paved roads constrain flexibility (show the escape hatch and how you monitor it);
  EPSS is a model and can be wrong (KEV and exposure checks backstop it); policy-as-data needs its own review process.
