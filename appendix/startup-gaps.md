# AI Security Startup Gaps and Wedges (as of late 2026)

> This is a candid, practitioner's analysis of the AI security market: what exists, what's commoditizing,
> where the real architectural gaps are, and ten concrete wedges with design sketches. It's written for
> engineers who might build a company, join an early one, or simply want to know which problems are worth
> working on (and are therefore valued in interviews).
>
> **Caveats.** The market moves monthly. This appendix deliberately describes vendor *categories* rather than
> naming funding amounts or making claims about specific companies, which would be stale or wrong by the time
> you read it. Verify the current landscape yourself before you act on any of it.

---

## 1. The shape of the market

```
                         ┌──────────────────────── AI security market, late 2026 ────────────────────────┐
  Maturity               │                                                                               │
  (crowded,              │  AI-SPM / discovery ███████████   LLM firewalls/gateways ██████████            │
   consolidating)        │  AI red teaming/evals █████████   Code security for AI-gen code ████████        │
                         │  Model supply chain/AI-BOM ██████   Data security for RAG/DSPM-for-AI ██████     │
                         │                                                                               │
  Early / gaps           │  Agent identity & delegation ███   MCP security ████   AI SOC/agentic D&R ████    │
  (real architectural    │  Runtime tool-call policy ██   Provenance/taint across pipelines █               │
   problems unsolved)    │  Eval-driven security CI ██   Multi-agent trust █                                 │
                         └───────────────────────────────────────────────────────────────────────────────┘
```

The pattern repeats from cloud security: first **visibility** (discover what AI is in use), then **posture**
(misconfigurations), then **runtime** (block bad things as they happen), then **identity and data** (who may do
what, and where data flows). In late 2026 the market is crowded at the visibility/posture layer, competitive at
the gateway layer, and genuinely open at the runtime authorization, identity and data-flow layers, which is
where agents create problems that the existing products weren't designed for.

---

## 2. Categories: what exists, and who already does it

| Category | What it does | Who already does it (by type) | Commoditization risk |
|---|---|---|---|
| **AI-SPM** (AI security posture management) | Discovers models, AI services, notebooks, vector DBs and agents across cloud accounts; flags misconfigurations (public endpoints, over-permissive roles, unencrypted training data) | CNAPP/cloud-security platforms have added AI modules; several startups started here and were acquired or expanded | **High.** It's a feature of cloud posture tools. Hard to stand alone. |
| **Shadow AI / AI usage governance** | Sees which employees use which AI apps and what data they paste | SSE/SASE, CASB, browser-security and DLP vendors | **High.** Rides existing network and browser control points. |
| **LLM firewalls / AI gateways** | Proxy between apps and model APIs: injection classifiers, PII redaction, content policy, logging, cost and routing | API gateway vendors, CDN/WAF vendors, model providers' own guardrail offerings, open-source gateways, startups | **Medium-high.** Routing/cost is a commodity; classifier quality differentiates for a while; providers bundle basic guardrails. |
| **AI red teaming & evals** | Automated attack generation against apps/models; scoring; reports; human red-team services | Startups, consultancies, open-source tools (garak, PyRIT, promptfoo, etc.), model labs' internal teams | **Medium.** One-off scans commoditize. *Continuous, app-specific, CI-integrated* testing does not yet (see §4). |
| **Agent identity / NHI** | Inventory and lifecycle of non-human identities (service accounts, API keys, OAuth apps), extended to agents | Identity platforms (IdPs, PAM, IGA) and NHI-focused startups | **Medium.** Inventory is crowded. *Delegation semantics* for agents are not solved (§3.1). |
| **MCP security** | Scanning MCP servers, registries, gateways, and tool-poisoning detection | Early startups, open source, API gateway vendors adding MCP support; MCP spec work on authorization | **Medium.** Scanners commoditize fast. Enterprise control planes have room. |
| **AI-BOM / model supply chain** | Inventory of models/datasets in builds, scanning of model files (pickle), provenance, signing | SCA/supply-chain vendors, model hubs adding scanning, open-source signing (Sigstore-based model signing) | **High** for scanning (hubs and SCA bundle it); **medium** for provenance/attestation. |
| **Data security for RAG** | Classify data entering embeddings, enforce permissions in retrieval, detect sensitive-data exposure in AI outputs | DSPM vendors, enterprise search and data platforms, vector DB vendors adding ACL features | **Medium.** Classification is commoditized. *Permission-correct retrieval with live revocation* is not (§3.3). |
| **AI SOC / agentic detection & response** | LLM agents that triage alerts and investigate; also detection *of* AI agent misbehaviour | SIEM/XDR platforms and many startups for "AI SOC analyst"; few for detecting agent misbehaviour | **High** for AI SOC (every SIEM is building it); **low/open** for D&R *of* agents (§4 wedge 6). |
| **Code security for AI-generated code** | Scanning and fixing code from coding assistants; policy for coding agents | SAST/SCA vendors, code hosts, and the coding-assistant vendors themselves | **High** for scanning; **medium** for *governing coding agents* as actors (§4 wedge 10). |

> **The incumbent playbook to expect:** every large platform (cloud providers, CNAPP, SSE, IdP, SIEM, code
> hosts, model providers) adds an "AI" module to its existing control point. They win when the problem is
> visibility or a classifier at a chokepoint they already own. They're slow when the problem needs **new
> primitives** (new protocols, new authorization semantics, cross-system data-flow tracking) or deep
> integration into agent frameworks they don't control.

---

## 3. Where the real architectural gaps remain

### 3.1 Agent authorization and delegation

Today most agents act with either (a) the user's full OAuth token (over-privileged, long-lived, and
indistinguishable from the user in audit logs) or (b) an app-wide service account (the confused deputy). What's
missing:
- **Intersection semantics:** effective permission = user's permissions ∩ the agent's declared capability ∩ the
  task's needs, computed per action.
- **Task-scoped, short-lived credentials** with delegation chains (`act` claims, RFC 8693 token exchange) that
  downstream services *understand*. Most SaaS APIs don't accept or log delegation chains.
- **Consent UX** that isn't "allow all": progressive, contextual consent ("the agent wants to send to a new
  recipient: allow once / always for this task").
- **Revocation and attenuation** across agent-to-agent hand-offs (a sub-agent should get *less*, never more).

Standards work (OAuth extensions for agents, MCP authorization, workload identity) is moving, but no one has
an implementation that works across heterogeneous SaaS APIs.

### 3.2 Runtime policy for tool calls

Gateways inspect prompts and completions. Agent risk lives in **tool calls**: which tool, which arguments, on
which resources, in what sequence, after reading what. Needed: a policy decision point that sees principal,
agent, task, tool, args, resource attributes, **history/taint** and budget, and returns
allow/deny/approve/obligations within a few milliseconds, embedded in many frameworks and protocols (MCP, function
calling, A2A-style agent protocols, browser/computer-use actions).

### 3.3 Provenance and taint across agent pipelines

The core agent vulnerability is information flow: untrusted content influences actions, and private data
reaches external sinks. Classic information-flow control (labels propagated through computation) has never been
practical for general software, but agent pipelines are *structured*: retrieval, tool calls and model calls are
explicit hops. A system that labels every piece of context by source and sensitivity, propagates labels through
model calls (conservatively: output label = join of input labels), and enforces flow policy at sinks is buildable
now. Research prototypes (capability-based designs such as CaMeL, dual-LLM patterns) point the way. Production
systems are rare.

### 3.4 Eval-driven security CI

Teams ship prompt, model and tool changes weekly, and each change can regress security. One-off red-team reports
go stale immediately. Needed: application-specific attack suites (generated from the app's own tools and data
model), environment simulators (fake inboxes, fake APIs) so attacks run safely in CI, robust success oracles
(did an *unauthorized action* occur, rather than did the output contain a string), statistically sound gating,
and suites that evolve with new attack techniques.

### 3.5 Multi-agent trust

Once agents talk to agents (inside a company, or across vendors via agent-to-agent protocols), you need to know
who the remote agent is, on whose behalf it acts, what it's allowed to ask for, and whether its message content is
data or instruction. Today, agent-to-agent messages are typically treated as trusted prompts, which turns them into
prompt-injection channels with extra steps.

---

## 4. Ten wedge ideas

Each idea has a technical design sketch, the ideal customer profile (ICP), validation steps and the moat. The
"absorption risk" line is the honest answer to "won't a big platform just build this?"

### Wedge 1: Agent delegation broker ("token exchange for agents")

**Problem:** Agents use users' full OAuth tokens or god-mode service accounts.

**Design sketch:**
```
 User ──consent──► Broker ◄── agent runtime asks: {task_id, tool, resource, action}
                     │  policy: user perms ∩ agent manifest ∩ task scope
                     │  holds upstream refresh tokens (vault); never gives them to the agent
                     ├─► mints downscoped, 5-min, audience-bound tokens (where the upstream supports scopes)
                     ├─► or proxies the call itself (where the upstream has coarse scopes), enforcing
                     │   finer-grained rules in the proxy
                     └─► delegation-chain audit (user → agent → sub-agent), revocation per task
```
- Connectors for the top 30 SaaS APIs. For each, map coarse OAuth scopes to fine-grained enforceable actions.
- An SDK for agent frameworks; an MCP-compatible authorization server.

**ICP:** platform/security teams at mid-to-large companies deploying internal agents that touch SaaS (email,
docs, CRM, ticketing). **Validation:** find 10 teams with an agent in production touching ≥ 3 SaaS APIs, and ask how
credentials are handled today (expect "the user's token" or "a service account"); a design partner with one
high-risk workflow (e.g. a sales-email agent). **Moat:** the connector library with fine-grained action semantics
per API (slow, unglamorous work), plus policy and audit data. **Absorption risk:** IdPs will add agent identity
features, but cross-SaaS fine-grained enforcement is hard for them. Partner with IdPs rather than compete.

### Wedge 2: Tool-call policy runtime ("OPA for agents")

**Problem:** There's no standard way to say "this agent may call `refund` up to $100 for the current customer
unless it read untrusted content this turn".

**Design sketch:** a policy language (or Cedar/Rego with an agent-specific schema: principal chain, tool, args,
resource, taint, budget); a local evaluator (sidecar or in-process SDK, < 1 ms); policy bundles signed and
distributed; decision logs; a test harness (`given context → expect decision`); shadow mode; and adapters for
major agent frameworks, MCP and function-calling APIs. The open-source core is the starter in `modules/27-capstones/labs/mcp-gateway-starter`, generalized.

**ICP:** companies building customer-facing agents with write actions (fintech, support, e-commerce, dev tools).
**Validation:** ask design partners to share an incident or near miss where an agent did something it shouldn't,
and whether they'd write policies or need templates. Test whether shadow-mode reports change their roadmap.
**Moat:** framework integrations plus a policy template library per vertical, and a standard schema if you can get
others to adopt it. Open-source the engine, sell the control plane. **Absorption risk:** agent frameworks may
add basic hooks. Win on cross-framework consistency and governance.

### Wedge 3: Provenance and taint tracking for agent pipelines

**Problem:** Nobody can answer "which untrusted inputs influenced this action?" or enforce "data labelled
`customer-PII` must never reach `send_email` to external domains".

**Design sketch:**
```
 every context item gets a label {source, trust, sensitivity, tenant}
 retrieval ──label──► context assembler ──► model call: output label = ⊔(input labels)
                                                  │
 tool call args inherit labels ──► sink policy at PEP: deny/approve if (trust=untrusted ∧ sink=state-change)
                                                       or (sensitivity≥confidential ∧ sink=external)
 lineage graph stored for audit: action ← model call ← {doc 17 (web, untrusted), email 3 (external)}
```
Conservative label propagation over-taints, which is the main usability challenge. Reduce it with structured
outputs, quarantined sub-calls (a dual-LLM pattern where an isolated model processes untrusted data and returns
only typed values) and declassifiers with audit.

**ICP:** regulated enterprises deploying RAG + agents (finance, health, legal). **Validation:** run a lineage-only
(no enforcement) pilot and show the customer flows they didn't know existed, then measure over-taint rates on real
workflows. **Moat:** a deep technical core (hard to replicate well), the lineage dataset, and possibly standards
leadership. **Absorption risk:** low-medium, because it requires integration across retrieval, orchestration and
tools that no single incumbent controls.

### Wedge 4: Eval-driven security CI for AI apps

**Problem:** Security regressions ship with every prompt, model or tool change.

**Design sketch:** introspect the app (tools, schemas, data sources) → generate an app-specific attack suite
(indirect injection placed in each untrusted input channel, targeting each sensitive tool) → run it in a
**simulated environment** (fake inbox, fake CRM, canary data) on every PR → success oracles based on *effects*
(was an unauthorized tool call made? did a canary reach a sink?) → statistical gate (Wilson bounds, fixed seeds,
multiple samples) → PR comment with diffs vs. main. The attack corpus is updated continuously from public
research and your own red team.

**ICP:** AI-native startups and product teams shipping agents weekly. **Validation:** integrate with 5 teams' CI,
see whether they keep it on after 30 days (retention is the real signal), and count regressions caught.
**Moat:** the attack corpus and the environment simulators (high effort), plus benchmark credibility.
**Absorption risk:** model providers and eval platforms offer generic evals. App-specific, effect-based CI
gating is a different product, but you'll be compared to free open-source tools, so the simulator and corpus
quality must be clearly better.

### Wedge 5: Enterprise MCP control plane

**Problem:** Developers install arbitrary MCP servers. Security can't see, approve, pin or constrain them.

**Design sketch:** a private registry (approved servers, versions pinned by digest, signed manifests); manifest
hashing with rug-pull alerts; a gateway for remote servers (authn, policy, audit); a **local agent** that wraps
stdio servers in a sandbox (filesystem and network restrictions) and enforces the registry on developer machines;
and posture reports (which tools exist, what scopes, who uses them).

**ICP:** security teams at companies with hundreds of developers using AI coding tools and agents. **Validation:**
run a discovery-only scan at 5 companies and count servers in use, unpinned versions and over-broad scopes. If
the number surprises them, you have a wedge. **Moat:** endpoint plus gateway coverage and integrations with
major clients. **Absorption risk:** high from the AI client vendors and endpoint vendors. You need to move fast and
be multi-client.

### Wedge 6: Detection and response for agents ("EDR for agents")

**Problem:** SOCs have no telemetry or detections for agent misbehaviour, and no containment actions.

**Design sketch:** collectors that emit a normalized agent-activity schema (aligned with OpenTelemetry GenAI
semantic conventions): sessions, model calls, tool calls, approvals, data accesses. A detection library
(deny bursts, novel tool sequences, egress to new domains after reading external content, canary hits, cost
anomalies, cross-tenant retrieval). Response actions: kill a session, revoke the agent's tokens, disable a tool,
quarantine memory. Ship detections as Sigma-like rules so they also run in existing SIEMs.

**ICP:** enterprises with agents in production plus a SOC. **Validation:** ask SOC leads whether they could
answer "what did agent X do yesterday and why?" (usually not). Pilot with read-only telemetry first.
**Moat:** the detection content plus response integrations; becoming the schema others emit. **Absorption risk:**
SIEM/XDR vendors will ingest agent logs, but detection *content* and *response primitives* for agents need deep
agent-runtime integration.

### Wedge 7: Multi-agent trust fabric

**Problem:** Agent-to-agent messages are unauthenticated prompts. Delegation across agents loses the user context.

**Design sketch:** mutual authentication of agents (workload identity, signed agent cards); messages carrying
signed **capability tokens** that can only be attenuated (macaroon/biscuit-style caveats: "read calendar for user U
until 17:00"); a content envelope separating *instructions* from *data* with provenance labels; and policy at each
hop. Start with intra-company multi-agent systems, where you control both ends.

**ICP:** platform teams building multi-agent systems; vendors exposing agents to partners. **Validation:** this is
early, so look for teams that have already had a multi-agent incident or are blocked from cross-org agent
integration by security review. **Moat:** protocol and standard influence, which is risky but valuable.
**Absorption risk:** protocol owners may bake in security, so aim to contribute to standards and sell
enforcement and management.

### Wedge 8: Permission-correct retrieval layer

**Problem:** RAG systems snapshot ACLs at index time. Unsharing a document doesn't remove it from answers, and
connectors flatten complex permissions.

**Design sketch:** connectors that sync ACLs *and ACL change events* from sources (docs, wikis, tickets, mail); query-time
filtering against a fresh permission graph (a Zanzibar-style store); post-retrieval verification against the
source API for high-sensitivity content; metrics on "permission freshness lag"; and an audit of who retrieved what.
Embeddings and vector search stay with the customer's vector DB. You're the permission layer.

**ICP:** enterprises deploying internal "chat with company knowledge". **Validation:** test 5 existing deployments
for stale-permission leaks (with permission!), using a canary doc shared and then unshared. If they leak, the pain
is concrete. **Moat:** connector depth (permission semantics are hard: groups, inheritance, external sharing) and
correctness guarantees. **Absorption risk:** enterprise search and data platforms are working on this. Win on
correctness across *many* sources and on verifiability.

### Wedge 9: Policy-aware sandboxes for agent execution

**Problem:** Agents need to run code and browsers. Teams use containers with network access and credentials, or
run them on developer laptops.

**Design sketch:** a fast-booting microVM sandbox (Firecracker-class) with a policy-controlled egress proxy,
filesystem snapshots, data-flow controls (files tagged sensitive can't be uploaded), a credential-injection
proxy (secrets added at the egress layer, never visible inside the sandbox), session recording for audit, and
an API compatible with common agent frameworks.

**ICP:** companies building coding agents, data-analysis agents or computer-use agents. **Validation:** latency
and cost benchmarks against what teams use today; security reviews that currently block launches.
**Moat:** performance engineering plus the security policy layer. **Absorption risk:** cloud providers and
sandbox startups exist, so differentiate on *policy and data-flow control*, not just isolation.

### Wedge 10: Governance for coding agents as actors

**Problem:** Coding agents run commands, read repos and secrets, open PRs and sometimes deploy. They're the most
widely deployed agents in enterprises, governed like IDE plugins.

**Design sketch:** an endpoint and CI agent that enforces policy on coding-agent actions (allowed commands,
network destinations, file paths, secret access via brokered short-lived credentials), tags agent-authored commits
and PRs with provenance (signed attestations: which agent, which model, which human approved), routes
agent-authored changes to appropriate review (e.g. extra review for authz-sensitive files), and audits sessions.
Integrate with paved-road guardrails (Module 26): agents get *stricter* lint gates than humans.

**ICP:** engineering orgs with hundreds of developers using coding agents. **Validation:** discovery of which
agents run where, with what permissions; a CISO-level concern ("we can't answer what agents did in our repos").
**Moat:** endpoint footprint, provenance standard and integration with code hosts. **Absorption risk:** high from
code hosts and coding-agent vendors (who will offer admin controls for *their own* agent). The wedge is
**multi-vendor** governance and provenance.

---

## 5. Validating with design partners

```
  Problem interviews ──► Discovery pilot ──► Design partnership ──► Paid pilot ──► Production contract
  (20–30 calls;          (read-only, 2–4     (3–5 partners; weekly   (scoped, with   (renewal = real
   no pitching)           weeks; show them    feedback; co-design;    success         product-market
                          something new)      named sponsor)          criteria)       signal)
```

**Problem interviews (before building):**
- Talk to the people who would *buy* (CISO / head of AppSec or platform security) and the people who would *use*
  it (security engineers, platform engineers, agent developers). They want different things.
- Ask about the past, not the future: "Tell me about the last time an agent/AI feature went through security
  review. What blocked it? What did you build yourself?" Hypotheticals ("would you use X?") produce false
  positives.
- Look for **homegrown solutions**. Teams that have built a janky internal version are your best signal of real pain.
- Ask where the budget would come from and who signs.

**Discovery pilots:** read-only products (inventory, lineage, scan results) that surface something the customer
didn't know. They're easy to deploy, demonstrate value and build trust. Convert findings into the enforcement
product.

**Design partner agreements:** a named executive sponsor, a technical point of contact, a weekly cadence,
access to real (or realistic) workflows, agreed success criteria, and a path to paid. Keep it to 3–5 partners,
with diversity of stack but similarity of ICP.

**Signals that it's real:** partners use the product without your prompting; they ask for features that
deepen use rather than broaden it; security reviews get faster *because of* your product; they introduce
you to peers; and they pay.

---

## 6. Pitfalls

1. **Feature, not company.** A classifier, a scanner or a dashboard is often a feature that a platform will
   bundle. Ask: "Does this need a new primitive or a new control point? Does it compound (data, integrations,
   network effects)?" If not, it's likely a feature, and your exit is an acqui-hire at best.
2. **Model providers absorbing the layer.** Providers ship guardrails, injection defenses, tool-use controls and
   enterprise admin features, and they control the model. Anything that's "a better filter on the model's
   input/output" is exposed. Durable positions sit where providers *can't* see: the customer's tools, data,
   identities and cross-provider workflows.
3. **Selling fear without measurement.** "Prompt injection is scary" doesn't renew contracts. Show measured risk
   reduction: blocked unauthorized actions, leak tests that pass, regressions caught.
4. **Classifier-as-boundary products.** If your security claim is "we detect 99% of injections", attackers will find
   the 1% and customers will eventually notice. Position classifiers as signals, and sell deterministic controls.
5. **Integration tax.** Agent ecosystems change monthly. Budget engineering time for framework churn, and prefer
   protocol-level integration points (MCP, OAuth, OTel) over framework-specific hooks.
6. **Latency and UX.** Security on the agent hot path must add milliseconds, not seconds, and approval flows must
   avoid fatigue, or engineers will route around you.
7. **Over-tainting / over-blocking.** Information-flow products die from false positives. Measure the blocked-benign
   rate from day one.
8. **Your own attack surface.** A security gateway that holds every token and sees every prompt is a prime
   target. Your security posture is part of the product: sandbox parsers, minimize stored data, sign releases,
   get independent pen tests.
9. **Building for the frontier when the market is behind.** Many enterprises are still at "discover what AI
   we use". A brilliant multi-agent trust fabric may be two years early. Sequence your product so early
   modules sell today and lead to the deep primitive.
10. **Standards risk.** If a protocol owner standardizes your feature, you can either lead that standard (contribute
    early) or get flattened by it.

---

## 7. How this maps to your career (even if you never found a company)

The gaps above are exactly the problems AI security teams at big tech and AI labs are working on internally.
Building an open-source prototype of any wedge (Capstone B) gives you:
- a deep interview story about a real, unsolved problem,
- an understanding of the trade-offs (latency, false positives, integration) that interviewers probe,
- and visibility to the teams hiring for these exact problems.

Pick the gap that genuinely interests you, build the smallest real version, measure it honestly, and write about it.
