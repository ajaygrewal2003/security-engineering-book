# Project 25: AI Runtime Security Platform (gateway + evals + detections)

## Problem statement

Companies have dozens of AI features built by different teams on different providers. Security
can't answer: what data goes to which model, which guardrails are in place, whether last week's
prompt change re-opened an injection hole, or whether an agent is being exploited right now.
Build an **AI runtime security platform**: a policy-enforcing LLM gateway, a red-team evaluation
service wired into CI, and a detection pipeline over gateway and agent telemetry. Think of it as
"WAF + DAST + SIEM content, for AI".

## Requirements

### Must have
1. **Gateway** (extend Lab 25.1) with an OpenAI-compatible API and one other provider format:
   virtual keys per app, model allowlists, PII/secret redaction with reversible vaulting,
   canaries, URL filtering, tool-call policy (structural), quotas and budgets, fail-closed
   behaviour, and an event stream. Policy as config per app (YAML), hot-reloadable.
2. **Bypass suite** shipped with the gateway (Lab 25.1's 22 cases, grown to 60+), run in CI
   against every gateway build.
3. **Eval service** (extend Lab 25.2): attack/benign corpora with deterministic oracles, runners for
   (a) app configs via the gateway and (b) agent harnesses via an adapter interface; reports per
   category with confidence intervals; CI integration (GitHub Action) with thresholds.
4. **Telemetry:** OTel GenAI spans from the gateway; a harness SDK that emits tool-call events with
   labels and decisions.
5. **Detections** (extend Lab 25.3): baseline fitting per app/agent, sequence rules R1–R5+, alert
   output to a SIEM (JSON/Sigma-like rule export), and FPR/recall measurement on labelled
   trajectories.

### Should have
6. **Kill switches:** per-app/per-agent disable, tool disable and token revocation hooks (STS
   integration from Project 22), with an audit trail.
7. **Dashboards:** data-flow map (apps → models → providers, with data classes), guard block
   rates, eval trends per app, open alerts.
8. **Adaptive attacker mode** in the eval service: an attacker LLM that mutates failed attacks
   using the oracle feedback (bounded budget), to estimate robustness beyond static suites.

### Nice to have
9. Streaming support with boundary buffering and retraction.
10. Shadow-AI discovery: egress logs/DNS analysis to find AI API usage that bypasses the gateway.
11. Compliance export: evidence packs mapped to NIST AI RMF functions and EU AI Act Article 15.

## Architecture sketch
```
 apps / agents ──► GATEWAY (policy, redaction, canary, URL/tool guards, quotas) ──► providers
       │                 │ events (OTel)
       │ harness SDK ───►│
       ▼                 ▼
   CI: eval service ◄── corpora + oracles       event pipeline ─► detections ─► SIEM / alerts
       │ (ASR, utility per category)                 │                         │
       ▼                                             ▼                         ▼
   PR checks / release gates                 dashboards                  kill switches / STS revoke
```

## Milestones
1. **Weeks 1–2:** gateway with policies, bypass suite to 60 cases, OTel export.
2. **Week 3:** eval service + GitHub Action; adapters for two sample apps (a RAG bot, an email agent).
3. **Week 4:** detection pipeline with baselines and rules; labelled trajectory set; metrics.
4. **Week 5:** kill switches, dashboards, adaptive attacker mode, docs and a threat model of the
   platform itself (it sees all prompts: protect it like a tier-0 system).

## What a great version looks like
- p99 gateway overhead under 20 ms for deterministic guards; classifier guards async/parallel.
- Every guard has unit tests, bypass-suite coverage, and a documented fail mode.
- Eval reports that product teams actually read: one page per app with category ASR, utility, and
  the top failing cases with reproduction steps.
- Detections with measured precision/recall on realistic data, and runbooks linked from each alert.
- A clear privacy story for stored prompts (redaction, sampling, TTL, access logs).

## How to talk about it in an interview
"I built the runtime layer for AI security: a gateway that enforces data and output policy
uniformly, an eval service that turns red teaming into a regression test with ASR and utility, and
detections over agent trajectories. The design principle was deterministic enforcement and
measurement: every guard is structural and fails closed, every claim is backed by an oracle, and
every incident becomes a test case." Be ready to discuss gateway vs harness responsibilities,
latency budgets, how you avoid the gateway becoming a sensitive-data honeypot, and how adaptive
attacks change your confidence in eval numbers.
