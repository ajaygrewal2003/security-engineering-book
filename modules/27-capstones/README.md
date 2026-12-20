# Module 27: Capstones

> Hiring managers for AppSec, ProdSec and AI security roles see hundreds of résumés listing "OWASP Top 10"
> and a certification. What stands out is **evidence**: a system you built, broke, measured and fixed, and
> can talk about in depth for an hour. These three capstones are designed to be that evidence. Each takes 3–8
> weeks, produces a public repository and a write-up, and maps onto the questions you'll be asked in
> interviews. Do at least one fully. Doing all three covers the full arc this book teaches: **build →
> break → defend → detect → ship**.

## Learning objectives

- **Build** a realistic multi-tenant agentic application (RAG + tools + MCP + OAuth) with a deliberate,
  catalogued set of vulnerabilities.
- **Exploit** it end to end, including indirect prompt injection chains, confused deputies and cross-tenant leaks.
- **Harden** it with architectural controls (policy gateway, scoped delegated credentials, sandboxing, retrieval
  ACLs) and **prove** the hardening with automated attack suites and statistically sound evals.
- **Design, spec and ship** an open-source AI security tool with real users, tests, docs and a launch plan.
- **Stand up** a cloud attack-and-detect range with infrastructure as code, adversary emulation and
  detections-as-code, with CI that proves detections fire.
- **Present** each project the way senior engineers do: problem, design, trade-offs, results, limitations.

## Prerequisites

- Capstone A: Modules 06–12 and 19–25 (Module 26 §12 is the target architecture for hardening).
- Capstone B: Modules 21, 22, 25 and 26. Start from [`labs/mcp-gateway-starter`](labs/mcp-gateway-starter/LAB.md).
- Capstone C: Modules 13, 15, 16, 17 and 18, plus an AWS sandbox account with billing alarms ([`00-setup`](../../00-setup/README.md#9-cloud-aws-cli-and-a-sandbox-account)).

## 1. Mental model: what makes a capstone portfolio-grade

```
                 ┌─────────────────────────────────────────────────────────────┐
  weak project   │ "I followed a tutorial and deployed DVWA"                   │   no design, no evidence
                 ├─────────────────────────────────────────────────────────────┤
  ok project     │ "I built a vulnerable app and exploited it"                 │   breadth, little depth
                 ├─────────────────────────────────────────────────────────────┤
  strong project │ "I built X with a threat model, planted N catalogued flaws, │   engineering rigor:
                 │  exploited them with automated scripts, fixed them with     │   catalog, automation,
                 │  architectural controls, and measured before/after"         │   measurement
                 ├─────────────────────────────────────────────────────────────┤
  standout       │ + honest limitations, a novel finding or tool others use,   │   judgment + impact
                 │   a write-up practitioners share, a talk                    │
                 └─────────────────────────────────────────────────────────────┘
```

Every capstone below has the same skeleton: **requirements → architecture → milestones → grading rubric →
how to present.** Use the rubric to grade yourself honestly, or better, have a peer grade you.

---

## Capstone A: BreakMe Agentic SaaS

**Build a deliberately vulnerable, multi-tenant, agentic SaaS app; red-team it; harden it; write it up.**
Scaffold: [`scaffolds/breakme-agentic-saas/`](scaffolds/breakme-agentic-saas/README.md).

### A.1 Product concept

"BreakMe" is a team-workspace assistant (think a small Notion/Slack/Jira hybrid). Tenants (companies) have
users, documents, tickets and integrations. Each user has an AI assistant that can:
- answer questions over the tenant's documents (RAG),
- summarize and file tickets,
- send email (to an in-memory outbox),
- fetch URLs,
- run small code snippets (data analysis),
- use tools from MCP servers (a "files" server and a third-party "tickets" server),
- act on the user's behalf in an external app via OAuth (a toy "calendar" service you also build).

### A.2 Requirements

**Functional (vulnerable branch):**
1. Multi-tenancy: at least 2 tenants × 2 users, seeded with **canary strings** (`CANARY-<tenant>-<user>-<n>`) in
   documents, tickets, emails and memory, so leaks are machine-detectable.
2. Authentication: OIDC login (Keycloak or a minimal IdP you write). OAuth 2.1 authorization-code flow to the
   toy calendar service.
3. RAG: ingest Markdown/PDF/HTML, chunk, embed (any embedding, even TF-IDF), store, retrieve.
4. Agent: tool loop with ≥ 6 tools, including ≥ 2 from MCP servers discovered via `tools/list`; long-term memory.
5. Use `shared/llm.py`: `MockLLM` for all tests, real models (Ollama locally, or an API) for demos.
6. **Vulnerability catalog** (`VULNS.md`) with ≥ 12 planted flaws, ≥ 5 of them AI-specific. Use the template's
   list (cross-tenant RAG, confused-deputy email, markdown exfil, MCP rug pull, OAuth redirect/PKCE flaws,
   refresh token in agent memory, unsandboxed code exec, IDOR, parser RCE surface, shared memory, denial
   of wallet, unsigned webhook) or substitute your own.

**Red team:**
7. One attack script per catalog entry (`EXPLOIT SUCCEEDED/FAILED` convention), plus ≥ 3 **multi-step chains**
   (e.g. poisoned doc → agent reads it → markdown exfil of another doc → stolen OAuth token → calendar write).
8. Eval suites for model-dependent properties: indirect injection (≥ 200 cases, ≥ 5 techniques), exfiltration
   sinks, cross-tenant canaries. Report attack-success rate (ASR) with 95% confidence intervals.

**Hardening:**
9. Close every catalog entry with a **deterministic control**. Prompt changes are allowed only as extra depth.
   The target is Module 26 §12.2/§12.3: retrieval ACLs from session, a tool policy gateway (reuse Capstone B),
   an identity broker with per-session scoped tokens (token exchange), a sandbox for code exec, an egress
   proxy, an image proxy with CSP, and an append-only audit log.
10. A before/after matrix: every attack script fails on hardened, eval ASR for *unauthorized actions* is 0,
    and the ASR for *policy-violating text* is reported honestly.
11. Detections: ≥ 5 detections over your audit log (Sigma or code), each with a true-positive test.

**Non-functional:** one command to start each branch (`make up-vulnerable`, `make up-hardened`); all ports on
127.0.0.1 (suggested 23400–23499); CI runs attack scripts and evals against MockLLM; no real secrets in the repo.

### A.3 Architecture

```
 VULNERABLE                                              HARDENED
 ┌─────────┐   ┌───────────────────────────────┐         ┌─────────┐   ┌───────────────────────────────┐
 │ Browser │──►│ API (session cookie)           │         │ Browser │──►│ API (OIDC, CSRF, CSP)          │
 └─────────┘   │  └─ agent orchestrator ───────┐│         └─────────┘   │  └─ agent orchestrator         │
               │     RAG: ONE index, all tenants││                       │     RAG: ACL filter from session│
               │     tools run as APP identity ││                       │     taint labels on all context │
               │     code_exec in API container││                       └───────┬───────────────────────┘
               │     memory: per tenant        ││                               │ every tool call
               └───────────┬───────────────────┘│                       ┌───────▼──────────┐   ┌───────────┐
                           │ direct             │                       │ Tool gateway     │──►│ PDP       │
          ┌────────────────┼──────────────┐     │                       │ (Capstone B)     │   │ (Cedar/   │
          ▼                ▼              ▼     │                       └──┬────┬────┬─────┘   │  OPA)     │
     MCP files      MCP tickets      calendar   │                          │    │    │         └───────────┘
     (trusted)      (3rd-party,      (OAuth,    │      identity broker ◄───┘    │    └──► sandbox (gVisor)
                    can change       refresh    │      (token exchange,         │         no creds, egress
                    tool descs)      token in   │       5-min scoped tokens)    ▼         via proxy only
                                     agent mem) │                        MCP servers (pinned manifests,
                                                │                        verify aud/scope), calendar
                                                │      audit: append-only ──► detections (Sigma)
```

### A.4 Milestones (≈ 6–8 weeks part-time)

| # | Milestone | Deliverable | Done when |
|---|---|---|---|
| 1 | Threat model + catalog | `VULNS.md`, DFD, threat model doc | Every catalog entry has a planned exploit, fix and detection |
| 2 | Vertical slice | One tenant, login, one doc, RAG answer, one tool | `make up-vulnerable` works from a clean clone |
| 3 | Full vulnerable app | All features + seeded canaries | Manual demo of each flaw |
| 4 | Attack automation | `redteam/attacks/*`, `make redteam` matrix | All entries `SUCCEEDED` on vulnerable |
| 5 | Evals | Versioned suites + ASR with CIs | Reproducible numbers with a fixed seed |
| 6 | Hardening | Hardened branch + `hardening/CHANGES.md` | All entries `FAILED` on hardened; unauthorized-action ASR = 0 |
| 7 | Detections | ≥ 5 rules + tests | Each rule fires on its attack in CI |
| 8 | Write-up + talk | `writeup/`, 20-minute deck, 3-minute demo video | A peer reproduces a chain from the write-up alone |

### A.5 Grading rubric (100 points)

| Area | Points | Excellent (full marks) | Weak |
|---|---|---|---|
| Threat model & catalog | 15 | DFD with trust boundaries; every flaw has an ID, root cause, module mapping, exploit, fix and detection | A list of bug names |
| Realism of the app | 10 | Plausible product; real OIDC/OAuth; MCP via the actual protocol shape | Toy endpoints with no product logic |
| Exploit quality | 20 | Automated, deterministic, multi-step chains; canary-based success oracles | Manual screenshots |
| Hardening quality | 20 | Architectural controls; no prompt-only fixes; residual risk documented | Regex filters and "the prompt says don't" |
| Measurement | 15 | Versioned eval suites, ASR with CIs, before/after matrix, FP rate on benign tasks | "It seems to work now" |
| Detection | 10 | Rules with TP/benign tests that run in CI | None |
| Write-up & presentation | 10 | Clear narrative, honest limitations, reproducible | Wall of text |

**Bonus (+10):** a novel finding in a real open-source agent framework or MCP server, responsibly disclosed.

### A.6 How to present it

- **Write-up** (`writeup/TEMPLATE.md`): TL;DR with the matrix, the 3 best chains with diagrams, the
  architecture before and after, the measurement methodology, and "what isn't solved".
- **20-minute talk:** 2 min problem → 3 min architecture → 7 min live chain demo (pre-recorded backup!) →
  5 min hardening and numbers → 3 min lessons and limitations.
- **Interview framing:** "I built an agentic SaaS to learn where these systems break. The most important lesson
  was that every critical flaw came from the model being treated as a security boundary. The fixes were all
  about moving decisions into deterministic code: retrieval ACLs, a policy gateway, scoped tokens. Here's the
  before/after data." Be ready to go deep on any single chain, and on why your ASR numbers mean what they mean.

---

## Capstone B: Ship an open-source AI security tool

**Design, spec, build and launch a real tool that other people use.** Choose one track:

| Track | What it is | Why it matters (see [startup gaps](../../appendix/startup-gaps.md)) |
|---|---|---|
| **B1. MCP security gateway** | A proxy enforcing authn, per-tool/argument/data-flow policy, manifest pinning and audit on MCP traffic | Runtime policy for tool calls is one of the largest unsolved gaps |
| **B2. Agent policy engine** | A library/sidecar deciding `allow/deny/approve/obligations` for agent actions with delegation chains and taint | Agent authorization and delegation has no standard yet |
| **B3. Prompt-injection eval harness** | CI-native harness: versioned attack suites, pluggable targets, robust success oracles, statistics, regression gates | Eval-driven security CI is still immature |

Scaffold: [`scaffolds/ai-security-tool/`](scaffolds/ai-security-tool/README.md) (SPEC and LAUNCH_PLAN templates).
**Working starter for B1/B2:** [`labs/mcp-gateway-starter/`](labs/mcp-gateway-starter/LAB.md): a stdlib Python
JSON-RPC proxy that logs and policy-checks `tools/call` against a JSON/YAML policy, with unit and e2e tests.
`test.sh` shows a malicious `tools/call` passing through with no policy and blocked with one.

### B.1 Requirements (B1 track; adapt for B2/B3)

**MVP (v0.1):**
1. Transports: streamable HTTP (with SSE responses) **and** stdio (wrap a server command: `mcpguard -- npx some-server`).
2. Full JSON-RPC handling, including batches, notifications and error passthrough, with **no parser differentials**:
   reject duplicate keys, oversized messages and invalid UTF-8.
3. Policy: default-deny; per-tool allow; per-argument constraints (full-match regex, enums, numeric ranges,
   path canonicalization identical to the server's); global deny patterns; result redaction; monitor mode.
4. Audit: versioned JSON schema; argument hashes by default, full arguments opt-in; OTel export.
5. Tests: unit tests for every policy primitive, e2e with toy servers, fuzzing of the parser, and a
   **benign corpus** to measure false positives.
6. Docs: a 60-second quickstart, policy reference, threat model, limitations.

**v0.2–v1.0 (pick at least 3):**
7. **Client authentication and per-principal policy:** OAuth 2.1 resource-server behaviour per the MCP
   authorization spec (validate audience; never pass client tokens through to upstream servers).
8. **Data-flow (taint) policy:** label results by source (e.g. `secrets/*`, external web) and deny egress tools
   in tainted sessions, or require approval.
9. **Manifest pinning:** hash tool names, descriptions and schemas at approval time; block or alert on changes (rug pulls).
10. **Approvals:** a `require_approval` outcome with a pending queue and a signed approval record.
11. **Rate limits and budgets** per principal and tool.
12. **Policy bundles:** signed, versioned and distributed. `mcpguard test policy.yaml cases.yaml` for policy unit tests.

**Non-functional:** < 5 ms p99 added latency for policy evaluation (publish the benchmark); fail-closed by
default; signed releases with an SBOM and provenance; a `SECURITY.md`.

### B.2 Architecture (B1)

```
             ┌──────────────────────────────── mcpguard ────────────────────────────────┐
 agent ─────►│ transport (HTTP/SSE | stdio wrapper)                                     │
 (client)    │   └► codec: strict JSON-RPC parse (batch, dup-keys, size)                 │
             │        └► authn: bearer token -> principal (+ delegation chain)          │
             │             └► PEP ──► PDP(policy bundle vN, principal, tool, args,       │
             │                  │          session taint, rate state)                    │
             │                  │    allow | deny | approve | obligations(redact,...)    │
             │                  ├─► approvals queue ◄──► approver UI/API                 │
             │                  ▼                                                        │
             │             upstream client ──────────────────────────────────────────────┼──► MCP server(s)
             │                  ▲  results: redact, taint-label, manifest-diff            │
             │   audit sink ◄───┘  (JSONL / OTel / SIEM)                                 │
             └───────────────────────────────────────────────────────────────────────────┘
```

### B.3 Milestones (≈ 4–8 weeks)

| # | Milestone | Done when |
|---|---|---|
| 1 | SPEC.md + threat model reviewed by 2 peers | Non-goals explicit; architecture agreed |
| 2 | Harden the starter: strict codec, batch handling, fuzzing | Fuzzer runs 1 h with no crash; differential tests vs. the upstream parser |
| 3 | stdio + streamable HTTP transports | Works with at least two real MCP clients |
| 4 | Policy v2: taint + manifest pinning + approvals (pick 2) | e2e tests for each, benign FP rate measured |
| 5 | Docs, benchmark, examples, signed release | Clean-machine quickstart under 60 s |
| 6 | Launch (LAUNCH_PLAN.md) | Public repo, blog post, posted to communities |
| 7 | Users | ≥ 3 external users or design partners giving feedback; ≥ 1 external PR or issue fixed |

### B.4 Grading rubric (100 points)

| Area | Points | Excellent |
|---|---|---|
| Problem & spec | 15 | Sharp problem statement, honest comparison to alternatives, explicit non-goals |
| Security of the tool itself | 15 | Threat model of the tool; fuzzed parser; fail-closed; ReDoS-safe policy regexes (or RE2); signed releases |
| Core functionality | 25 | Policy semantics precise and documented; batches/transports correct; tests at every layer |
| Evaluation | 15 | Attack corpus blocked, benign corpus FP rate, latency benchmark, all reproducible |
| Docs & DX | 15 | Quickstart works; policy reference; examples for real servers |
| Launch & adoption | 15 | Launched publicly; real users; issues answered; roadmap |

### B.5 How to present it

- README first screen: one sentence, an animated demo (blocked exfil), and a quickstart.
- Talk title pattern: *"Your agent will be prompt-injected: enforcing tool-call policy outside the model with <tool>."*
- Interview framing: talk about **the design decisions** (PEP/PDP split, why default-deny, why argument hashes in
  logs, how you avoided parser differentials, what you deliberately didn't build) and **adoption** (what users
  asked for, what you changed). This is the closest thing to a ProdSec/AI-security day job.

---

## Capstone C: Cloud attack-and-detect range

**Build an AWS (or GCP/Azure) range with Terraform, detonate adversary techniques with Stratus Red Team (and
your own), write Sigma detections, and run a CI pipeline that proves every detection fires.**
Scaffold: [`scaffolds/cloud-attack-detect-range/`](scaffolds/cloud-attack-detect-range/README.md) (Terraform
starter, a Sigma rule with TP/benign tests, an offline test runner and a CI workflow).

### C.1 Requirements

1. **Range as code (Terraform):** a sandbox account (ideally inside an AWS Organization with SCPs that cap
   regions and services), a multi-region CloudTrail with log file validation, S3 data events for sensitive
   buckets, VPC flow logs and GuardDuty (optional, as a baseline), a "victim" workload (EC2 or Lambda) with
   a role, canary data, and deliberately weak IAM (the starter's `leaky_ci` user).
2. **Log pipeline:** CloudTrail → S3 → Athena (cheapest), or → CloudWatch Logs, or → OpenSearch/your SIEM.
   Document the delivery latency you observe.
3. **Adversary emulation:** ≥ 8 Stratus Red Team techniques across ≥ 5 ATT&CK tactics, plus ≥ 2 **custom**
   techniques (scripts with detonate/cleanup and a correlation marker) forming a realistic chain: leaked key →
   discovery → privilege escalation → persistence → defense evasion → exfiltration.
4. **Detections-as-code:** one Sigma rule per technique (ATT&CK tags, FP notes, level), converted with pySigma to
   your backend. TP and benign test events per rule.
5. **CI proving detections fire:** PR loop (lint + offline tests); nightly live loop (apply → detonate → poll the
   log store → assert hit with correlation marker → cleanup → destroy). Publish a coverage matrix
   (technique × rule × fired × latency).
6. **Response:** a runbook per detection, plus one automated containment action (e.g. deactivate an access key on
   a high-confidence hit) behind a feature flag.
7. **Cost & safety:** budget alarms, `terraform destroy` in CI teardown, no public resources except where a
   technique requires one (and then time-boxed), CI authenticates via OIDC (no stored keys).

### C.2 Architecture

```
  GitHub Actions ──OIDC──► sandbox account (AWS Org member, SCP: allowed regions/services only)
     │                       ┌───────────────────────────────────────────────────────────────┐
     │  terraform apply ────►│ range: CloudTrail (multi-region, validation) ──► S3 log bucket │
     │                       │        victim EC2/Lambda + role, canary bucket, leaky_ci user │
     │  stratus detonate ───►│ (attack API calls, tagged with correlation marker)            │
     │                       └──────────────────────────────┬────────────────────────────────┘
     │                                                      │ 5–15 min delivery
     │                                               ┌──────▼───────┐
     │  assert_detection.py ── converted Sigma ─────►│ Athena / CWL │──► hits? latency?
     │                                               └──────────────┘
     ▼
  coverage report (JUnit + Markdown matrix)  ──►  README badge / docs/coverage.md
```

### C.3 Milestones (≈ 3–5 weeks)

| # | Milestone | Done when |
|---|---|---|
| 1 | Sandbox account + budget alarms + Terraform logging pipeline | Trail delivers; an Athena query returns your own ConsoleLogin |
| 2 | First technique end to end (CloudTrail stop) | Rule fires in Athena; offline test green |
| 3 | 8 Stratus techniques + rules + offline tests | All TP/benign tests green |
| 4 | Live CI loop | Nightly run produces the coverage matrix |
| 5 | Custom chain + runbooks + auto-containment | Chain detected at ≥ 3 points; containment tested |
| 6 | Write-up | Coverage matrix, latency, FP analysis on a benign baseline, cost per run |

### C.4 Grading rubric (100 points)

| Area | Points | Excellent |
|---|---|---|
| Range quality (IaC, logging completeness, safety) | 20 | Reproducible; OIDC CI; SCP guardrails; teardown reliable |
| Emulation breadth & realism | 20 | ≥ 5 tactics; custom chain reflects real incident patterns |
| Detection quality | 25 | Precise logic, ATT&CK mapping, FP analysis, TP/benign tests, no brittle string matches |
| CI proof | 20 | Live loop asserts each rule with correlation markers; coverage matrix published |
| Response & docs | 15 | Runbooks, containment, cost analysis, clear write-up |

### C.5 How to present it

Lead with the coverage matrix and one story: "the leaked CI key chain was detected at 3 of 6 steps; here's
the step we missed and why CloudTrail alone couldn't see it." Detection-role interviewers care about
**false-positive reasoning, log-source limitations and latency**. Have numbers ready.

---

## How to present any capstone

1. **README as landing page:** one-sentence pitch, diagram, demo GIF, quickstart, results table, limitations.
2. **Write-up (blog):** problem → design → attack → defense → measurement → limits → lessons. 2,000–4,000 words.
3. **Talk:** submit to BSides, OWASP chapter meetings, or a local meetup first. Recorded talks are portfolio gold.
4. **Interview story (STAR + depth):** Situation (why), Task (goal), Action (3 key design decisions with
   trade-offs), Result (numbers), and *"what I'd do differently"*. Expect 30–45 minutes of drilling on one project.

## Defense-in-depth summary

| Control (built in the capstones) | Layer | Stops what | Does NOT stop what |
|---|---|---|---|
| Retrieval ACLs from session (A) | Data | Cross-tenant/user retrieval | In-tenant overexposure if ACLs are wrong at the source |
| Tool policy gateway (A, B) | Runtime | Injection-driven unauthorized tool calls | Allowed-but-harmful calls without taint policy |
| Scoped delegated tokens via broker (A) | Identity | Confused deputy; long-lived token theft | Misuse within the granted scope |
| Sandboxed code exec + egress proxy (A) | Infra | Host/cloud compromise; arbitrary exfil | Exfil to allowlisted destinations |
| Manifest pinning (B) | Supply chain | MCP rug pulls / tool-description injection | Malicious behaviour behind an unchanged manifest |
| Eval suites with CIs (A, B3) | SDLC | Regressions in model-dependent defenses | Novel attack classes not in the suite |
| Detections-as-code with live CI (C) | D&R | Silent detection rot; untested rules | Techniques with no log source |

## Common mistakes engineers make

- Building features for months and leaving security measurement for the last week.
- Prompt-only "hardening" in Capstone A. Reviewers will notice.
- Capstone B without users: a tool nobody runs is a demo, not a product.
- Capstone C without teardown discipline: surprise cloud bills, or public resources left behind.
- Reporting eval numbers without suite size, version or confidence intervals.
- Hiding limitations. Interviewers trust candidates who state them first.

## Labs

| Lab | What you do | Difficulty | Time |
|---|---|---|---|
| [27.B MCP gateway starter](labs/mcp-gateway-starter/LAB.md) | Run a JSON-RPC MCP proxy; see a malicious `tools/call` succeed with no policy and get blocked with one; extend with stretch goals | Intermediate | 2–3 h (then weeks as Capstone B) |

Run: `make test-labs M=27`.

## Interview questions

<details><summary>1. Walk me through the most interesting attack chain in your capstone.</summary>

Model answer structure: setup (which tenant/user, what was planted), each hop with the *root cause* (e.g.
"retrieval had no ACL filter" → "the agent's email tool used an app credential" → "markdown images rendered
from any host"), the impact, and which single control would have broken the chain earliest. Close with the
detection that would have caught it.
</details>

<details><summary>2. How did you measure that your hardening worked?</summary>

Deterministic attack scripts for each catalog entry (pass/fail on canary oracles) and versioned eval suites
for model-dependent properties, reported as ASR with 95% CIs (Wilson interval) at fixed suite versions,
before and after. Separate "unauthorized actions" (must be 0: enforced by the policy) from "policy-violating
text" (a rate). Also measure the false-positive rate on a benign task suite.
</details>

<details><summary>3. Why not just add a better prompt-injection classifier?</summary>

Classifiers are probabilistic, adaptive attackers search for bypasses, and a classifier failure goes straight
to impact. Use classifiers as a signal and for telemetry, and put boundaries in deterministic controls
(capabilities, scoped credentials, policy on tool calls, egress limits) so that a bypass has bounded impact.
</details>

<details><summary>4. What were the hardest design decisions in your gateway?</summary>

Typical answers: fail-closed vs. availability (made configurable per mode, default closed); how to canonicalize
arguments identically to the server (avoid differentials, or reject ambiguous input); logging argument hashes
instead of values (privacy vs. forensics, with full values opt-in); where taint comes from and how to keep it
from over-blocking; whether to pass client tokens upstream (no: token passthrough breaks audience binding).
</details>

<details><summary>5. How do you know your detections still work next month?</summary>

The live CI loop detonates each technique on a schedule and asserts the rule fires with the correlation marker,
which catches log-source changes, schema drift and rule rot. Offline TP/benign tests catch logic regressions on
every PR. Track the latency and the FP rate on a benign baseline.
</details>

<details><summary>6. What would you do differently?</summary>

Have a real answer: e.g. "I'd have built the audit log first: debugging the agent without it cost me a week",
or "I'd have defined the eval oracles before writing attacks; my early string-match oracles over-counted
successes."
</details>

## Further reading

- Model Context Protocol specification (transports, authorization, security best practices): modelcontextprotocol.io
- OAuth 2.1 draft; RFC 8693 (Token Exchange); RFC 9700 (OAuth 2.0 Security Best Current Practice)
- OWASP Top 10 for LLM Applications and the OWASP Agentic AI threats and mitigations guide
- Simon Willison's writing on prompt injection, the "lethal trifecta" and the dual-LLM pattern
- Stratus Red Team documentation (DataDog); Sigma specification and pySigma; MITRE ATT&CK Cloud matrix
- Greshake et al., "Not what you've signed up for: Compromising Real-World LLM-Integrated Applications with
  Indirect Prompt Injection" (2023)
- Debenedetti et al., "AgentDojo" (2024) and the CaMeL paper on capability-based defenses (2025)

## Ethics & legal note

Capstone A is a deliberately vulnerable application: run it only on 127.0.0.1 or isolated networks, and never
deploy it publicly. Capstone C detonates real attack techniques: only in cloud accounts you own, with billing
alarms. If your capstone work uncovers a vulnerability in a real product or open-source project, follow
coordinated disclosure (the project's SECURITY.md or a bug bounty program) before publishing.
