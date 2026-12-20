# Project 21: MCP Security Gateway

## Problem statement

Enterprises want their developers and agents to use MCP servers, and security teams have no way
to see or control what those servers do. Every IDE, desktop app and agent framework connects
directly to whatever servers a user configured, with whatever credentials they pasted. Build an
**MCP gateway**: a proxy that sits between hosts and servers, gives the organization a
registry and allowlist, pins and diffs tool definitions, enforces data-flow and argument
policies, isolates credentials, sandboxes local servers, and produces an audit trail. (Module 27's
Capstone B starts from a minimal version of this; this project is the startup-grade version.)

## Requirements

### Must have
1. **Transport proxy** for both stdio (gateway spawns the server) and Streamable HTTP. Hosts
   connect to the gateway as a single MCP server that aggregates approved servers with
   namespaced tools (`github.create_issue`).
2. **Registry + allowlist:** servers identified by package name + version + digest (or remote
   URL + TLS identity); per-team policies on which servers and tools are available.
3. **Definition pinning:** canonical hashes of every tool, prompt and resource template; on change,
   block the tool and open a review with a diff.
4. **Description linting:** hidden Unicode, instruction-like phrasing, references to other tools
   or servers, sensitive paths, URLs. Results feed the review UI.
5. **Policy engine** (declarative, e.g. Rego or CEL or your own DSL) on every `tools/call`:
   argument constraints (paths, hosts, recipients), per-tool rate limits, cross-server data-flow
   rules (output of server X can't flow into egress-class tools of server Y), and taint from
   tool results.
6. **Credential isolation:** the gateway holds upstream credentials (OAuth tokens per user, per
   server, least scope) and never forwards the host's tokens upstream (no token passthrough).
7. **Audit log:** every call with user, host, server, tool, argument hash, decision, rule ID and
   latency. Export to SIEM (JSON lines / OTel).

### Should have
8. **Sandboxing for local servers:** containers (or bubblewrap/nsjail) with a scoped filesystem
   and an egress allowlist enforced by the gateway's proxy.
9. **Approval flow:** "ask" decisions pushed to the user (Slack/web) with structured rendering
   and argument-hash binding.
10. **Admin UI:** registry, pending reviews with definition diffs, decision dashboards.

### Nice to have
11. Supply-chain signals for servers: publisher verification, release signatures (Sigstore),
    dependency scan, update-cadence anomalies.
12. Response scanning: secrets and PII in tool results, injection-classifier scores (as signals).
13. Per-session capability grants ("this agent run may use `github.*` on repo X only").

## Architecture sketch
```
  IDE / desktop / agent hosts
          │  MCP (one endpoint, OAuth to the gateway)
  ┌───────▼────────────────────────── GATEWAY ───────────────────────────────┐
  │ session mgr ─ registry/allowlist ─ pin store ─ linter                    │
  │       │                                                                  │
  │  tools/list ─► filter + namespace + pin check                            │
  │  tools/call ─► policy engine (args, taint, flows, rate) ─► approve? ─►   │
  │                credential vault (per user/server tokens) ──────────────► │──► remote MCP servers
  │                sandbox runner (containers, egress proxy) ──────────────► │──► local MCP servers
  │  audit/event pipeline ─► SIEM                                            │
  └──────────────────────────────────────────────────────────────────────────┘
```

## Milestones
1. **Week 1:** stdio + HTTP proxying with namespacing, allowlist, audit log. Pass the MCP
   conformance basics with a couple of real servers (filesystem, GitHub).
2. **Week 2:** pinning + diff review, linter, policy engine with argument rules.
3. **Week 3:** credential vault with OAuth per user/server (Module 22's token exchange),
   cross-server flow rules, taint.
4. **Week 4:** sandboxed local servers + egress proxy; reproduce Lab 21.3's attacks (and the
   public GitHub-MCP scenario with a test org) and show each blocked; latency benchmarks.
5. **Week 5:** admin UI, approvals, docs, threat model of the gateway itself.

## What a great version looks like
- Drop-in: hosts change one config entry; p99 overhead under 10 ms for policy decisions.
- Every Lab 21.3 attack and a public incident reproduction is blocked, with clear audit
  entries showing which rule fired.
- The gateway's own security is taken seriously: it's a high-value target holding everyone's
  tokens (HSM/KMS-wrapped secrets, minimal admin surface, tamper-evident logs, SSRF-safe OAuth
  discovery).
- Documentation that maps controls to the MCP spec's security best practices and OWASP agentic
  threats.

## How to talk about it in an interview
"I built an MCP gateway because the protocol moved trust decisions to individual developers'
config files. The gateway centralizes four things: what servers exist (registry, pinning), what
they can do (argument and data-flow policy), what credentials they hold (vault, no
passthrough), and what happened (audit). The hardest design question was policy granularity:
whole-session taint was too blunt, so I tracked taint per tool result and matched chunks across
calls." Be ready for: performance of chunk matching, fail-open vs fail-closed when the
gateway is down, and how you'd stop developers from bypassing it (endpoint config management,
egress rules).
