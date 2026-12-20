# Project 01 — Threat-Model-as-Code Platform

## Problem statement

Most threat models are written once in a wiki, never updated, and drift from the real system within a quarter. Build a tool that keeps a system's threat model **next to its code, generated in part from real infrastructure, and enforced in CI**, so that a pull request that introduces a risky architectural change (a new unauthenticated boundary flow, a new LLM tool with side effects, a new public bucket) is caught at review time.

## Requirements

### Must have
1. **DFD schema** (JSON or YAML) with zones, elements, flows, controls and data classification, plus a JSON Schema file and validation with helpful errors. Extend the lab's schema.
2. **Threat engine** with pluggable rules:
   - STRIDE-per-element and STRIDE-per-interaction (from the lab)
   - LINDDUN privacy rules keyed on data labels (`pii`, `phi`, `payment`)
   - An AI/LLM rule pack: untrusted content into a model with tools, unscoped retrieval, model output into interpreters, missing token budgets
3. **Scoring:** likelihood × impact with documented scales; optional CVSS v4 vectors per threat.
4. **Decisions file** (`threats.decisions.yaml`): per-threat `mitigate|avoid|transfer|accept`, owner, ticket, `verify_by`, `expires` for acceptances. The CI gate fails on open HIGH threats without a decision, and on expired acceptances.
5. **Outputs:** Markdown report, SARIF (so findings show in GitHub code scanning), and a Graphviz/Mermaid diagram with trust boundaries as clusters and open threats in red.
6. **CI integration:** a GitHub Action or pre-commit hook that comments the *delta* (new and closed threats) on PRs.

### Should have
7. **Importers** that generate or validate parts of the DFD from reality:
   - Terraform plan JSON (security groups, public buckets, IAM)
   - Kubernetes NetworkPolicy / Istio `PeerAuthentication` + `AuthorizationPolicy` (is that flow really mTLS?)
   - OpenAPI `securitySchemes` (which endpoints are unauthenticated?)
8. **Drift report:** declared DFD vs imported reality. "The DFD says f08 is mTLS; the mesh policy for `summarizer` is PERMISSIVE."
9. **Attack-path search** printing all paths to crown-jewel assets as an attack tree with AND/OR nodes and per-leaf cost.

### Nice to have
10. A small web UI to edit the DFD visually and see threats update live.
11. An LLM-assisted "suggest threats I missed" mode, using `shared/llm.py`, that **only proposes** threats for human triage and never auto-closes anything. Threat-model that feature too.

## Architecture sketch

```
            ┌───────────────── repo ──────────────────┐
            │ architecture/dfd.yaml                   │
            │ architecture/threats.decisions.yaml     │
            │ infra/*.tf   k8s/*.yaml   api/openapi   │
            └───────┬───────────────┬─────────────────┘
                    │               │
              ┌─────▼─────┐   ┌─────▼─────────┐
              │  loader + │   │  importers    │ terraform / k8s / openapi
              │  schema   │   │  (reality)    │
              └─────┬─────┘   └─────┬─────────┘
                    │   merge + drift report
              ┌─────▼─────────────────────────┐
              │ rule engine (plugins)         │ stride / linddun / llm / custom
              └─────┬─────────────────────────┘
                    │ threats[]
        ┌───────────┼───────────────┬─────────────────┐
   ┌────▼───┐  ┌────▼─────┐   ┌─────▼──────┐   ┌──────▼──────┐
   │markdown│  │  SARIF   │   │ diagram    │   │ attack-path │
   └────────┘  └──────────┘   └────────────┘   └─────────────┘
                    │
              CI gate + PR comment (delta vs main)
```

## Milestones

| # | Milestone | Done when |
|---|---|---|
| 1 | Schema + loader + STRIDE engine (port the lab) | Lab DFDs produce the same results; schema errors are readable |
| 2 | Decisions file + CI gate + Markdown/SARIF | A PR adding `authn: none` across zones fails with a clear message |
| 3 | Diagram output | Mermaid renders in GitHub; boundaries are clusters |
| 4 | LINDDUN + LLM rule packs | ShareBox worked model reproduced automatically |
| 5 | One importer (start with OpenAPI or K8s) + drift report | Drift shown for a deliberately mismatched example |
| 6 | Attack-path tree output | All paths with costs; highest-leverage fix suggested (the leaf that cuts the most paths) |
| 7 | Dogfood on a real open-source project | Published model + write-up |

## What a great version looks like

- Rules are data-driven and unit-tested, and each rule has a docstring explaining the mechanism and the fix (like the chapter).
- False positives are cheap to silence with justification, and expensive to silence without it.
- The drift detector has found at least one real discrepancy in a real project.
- The README has a 2-minute demo GIF: edit YAML → CI fails → add mitigation → CI passes.
- You threat-modeled your own tool (it reads untrusted YAML and Terraform: think about YAML bombs and path traversal in includes).

## How to talk about it in an interview

- **The problem:** "Threat models rot. I made them executable, so architecture changes are reviewed like code changes."
- **A design decision:** why boundary-crossing flows get stricter rules than intra-zone flows; why the tool never auto-accepts risk.
- **A hard part:** reconciling declared vs actual architecture. Explain one importer and one drift you found.
- **AI angle:** the LLM rule pack encodes "assume injection, limit blast radius". The optional LLM assistant only suggests, because a model reading attacker-influenced architecture docs is itself an injection target.
- **Metrics:** threats found per review, time-to-decision, the number of PRs blocked that turned out to be real issues versus noise.
