# Module 26 cheat sheet: Security Architecture at Scale

> Plain-English notes for [Module 26](../modules/26-security-architecture/README.md). Read this when you don't have time to reread the module, or when you've forgotten everything. Every important fact, number and lab answer is here, explained simply.
>
> **Spoiler note:** the lab answers (part 4) are written out in full, including all 19 planted flaws of the design-review lab. If you haven't done the labs yet, try them from their `LAB.md` first. The design review in particular is a skill you only build by doing it cold.

**Contents**

1. [What this module is about](#1-what-this-module-is-about)
2. [Key terms](#2-key-terms)
3. [Topic by topic](#3-topic-by-topic)
   - [3.1 Mental model: security is a product (README §1)](#31-mental-model-security-is-a-product-readme-1)
   - [3.2 How security organizations are structured (§2)](#32-how-security-organizations-are-structured-2)
   - [3.3 Secure-by-default and paved roads (§3)](#33-secure-by-default-and-paved-roads-3)
   - [3.4 The design review process (§4)](#34-the-design-review-process-4)
   - [3.5 Threat modeling at scale (§5)](#35-threat-modeling-at-scale-5)
   - [3.6 Vulnerability management (§6)](#36-vulnerability-management-6)
   - [3.7 Bug bounty programs (§7)](#37-bug-bounty-programs-7)
   - [3.8 Security champions (§8)](#38-security-champions-8)
   - [3.9 Metrics that matter (§9)](#39-metrics-that-matter-9)
   - [3.10 Risk acceptance (§10)](#310-risk-acceptance-10)
   - [3.11 Security for AI product launches (§11)](#311-security-for-ai-product-launches-11)
   - [3.12 Reference architectures (§12)](#312-reference-architectures-12)
   - [3.13 Further reading, ethics and legal note](#313-further-reading-ethics-and-legal-note)
4. [Labs, with full answers](#4-labs-with-full-answers)
5. [Commands to remember](#5-commands-to-remember)
6. [Defense in depth](#6-defense-in-depth)
7. [Common mistakes](#7-common-mistakes)
8. [Interview questions, with short answers](#8-interview-questions-with-short-answers)
9. [If you remember nothing else](#9-if-you-remember-nothing-else)

**Where each README section lives in this sheet**

| README section | This sheet |
|---|---|
| Intro, Learning objectives, Prerequisites | [Part 1](#1-what-this-module-is-about) |
| §1 to §12 | [Part 3](#3-topic-by-topic), 3.1 to 3.12, same order |
| Further reading, Ethics & legal note | [3.13](#313-further-reading-ethics-and-legal-note) |
| Labs, Project | [Part 4](#4-labs-with-full-answers) |
| Defense-in-depth summary | [Part 6](#6-defense-in-depth) |
| Common mistakes engineers make | [Part 7](#7-common-mistakes) |
| Interview questions | [Part 8](#8-interview-questions-with-short-answers) |

---

## 1. What this module is about

Earlier modules taught you to find and fix one bug at a time. That stops working at a big company. Picture **2,000 engineers shipping 5,000 changes a day**, with a security team of **30**. Nobody can review every pull request, and every bug you fix by hand comes back next quarter in another service.

**Security architecture** is the job of making **the secure way the default way**. It uses four main tools:
- **paved-road libraries** that make whole kinds of bugs impossible to write;
- **design reviews** that catch flaws while they're still cheap to fix;
- **vulnerability programs** that fix the right things first;
- **reference architectures** that new products (including LLM apps and agent platforms) copy instead of reinventing.

As a software engineer you already think in abstractions, platforms and APIs. This module applies that thinking to risk. Senior AppSec, ProdSec and AI-security interviews test exactly this.

> **The one big idea:** remove **bug classes**, not bugs. Put security decisions in **one deterministic, central place** (a library, a policy engine, a gateway), never in each engineer's memory and never in an AI model's good behaviour. Then **measure risk, not activity**.

**Before this module (Prerequisites):**
- Module 01 (threat modeling), 07–09 (injection, client-side, authentication/authorization), 12 (secure SDLC), 13–15 (cloud, Kubernetes, identity) and 19–22 (LLMs, prompt injection, agents, agent identity). This module pulls them together.
- Python 3.10+ for the labs. No third-party packages. Both labs run natively on a Mac.

**After this module you should be able to (Learning objectives):**
- **Explain** how security teams at large tech companies and AI labs are organized, what each team owns, and where the gaps between teams are.
- **Design** a paved-road library that removes SQL injection, XSS and IDOR as bug classes, plus the guardrails that keep teams on it.
- **Run** a security design review end to end: intake, risk tiering, review, findings, sign-off and follow-up.
- **Write** a security design doc and findings that engineers will actually act on.
- **Scale** threat modeling with tiers, templates and threat libraries.
- **Prioritize** vulnerabilities with CVSS, EPSS, CISA KEV and reachability, and set SLAs you can defend.
- **Design** a bug bounty program, a security champions program and a risk-acceptance process.
- **Choose** metrics that measure risk going down instead of how busy the team is.
- **Run** a launch review for an AI product, with red-team gates, eval thresholds and kill switches.
- **Draw and defend** reference architectures for a multi-tenant SaaS, an LLM app with RAG and tools, and an agent platform with sandboxed code execution, an identity broker, a policy engine and audit.

---

## 2. Key terms

**Program and organization words**

| Term | Plain meaning |
|---|---|
| **Bug class** | A whole family of bugs with one root cause, e.g. "SQL injection". Fixing one instance is a ticket; removing the class stops all future ones. |
| **Secure-by-default** | The safe behaviour happens unless someone deliberately turns it off. |
| **Paved road** (also **golden path**, "safe coding") | The supported, documented, *easiest* way to build something, with security built in. Engineers get security as a side effect of taking the convenient option. |
| **Guardrail** | An automatic check (lint rule, CI step, policy-as-code) that makes leaving the paved road visible or blocked. |
| **Escape hatch** | A deliberate way to opt out of a safety feature, e.g. `Markup()`, `dangerouslySetInnerHTML`, `.raw()`, `# nosec`. Needed sometimes, but each use is a review hotspot. |
| **Codemod** | A script that rewrites code automatically, used to migrate many services onto a new library at once. |
| **Policy-as-code** | Security rules written as machine-checked code (OPA/Conftest, AWS SCPs) instead of a wiki page. |
| **AppSec / ProdSec** | Application security (the code the company writes) / product security (whole products: design reviews, launch reviews). At many companies AppSec is part of ProdSec. |
| **InfraSec / CloudSec, CorpSec, D&R** | Infrastructure/cloud security; corporate security (employee laptops, SSO, email); detection and response (SOC, incident response). |
| **Red team / purple team** | People who emulate real attackers / red and blue teams working together to close detection gaps. |
| **GRC** | Governance, risk and compliance: audits, SOC 2/ISO, policies, vendor risk. |
| **Trust & Safety (T&S)** | The team that handles abuse, fraud and content policy: misuse of the product by its *legitimate* users. Not security. |
| **Hub-and-spoke** | Operating model: a central security platform team (the hub) plus security partners and champions in each business unit (the spokes). |
| **Security champion** | An engineer on a product team who spends part of their time (often 5–20%) as the team's security contact. |
| **Shift left** | Doing security work earlier in the life of a feature (design instead of launch). |

**Design review and threat modeling words**

| Term | Plain meaning |
|---|---|
| **Design review** | Security reads a feature's design doc *before* it is built and writes findings. |
| **Risk tier** | A score (Tier 0 to 3) that decides how much review a project gets. |
| **DFD** | Data-flow diagram: boxes (processes, data stores, people) and arrows (data moving). Module 01. |
| **Trust boundary** | A line on the DFD where data moves between parts that trust each other differently (internet to your servers, one tenant to another). |
| **Principal** | Whoever is acting: a user, a tenant admin, a staff member, a service, an AI agent. |
| **STRIDE** | Threat checklist: Spoofing, Tampering, Repudiation, Information disclosure, Denial of service, Elevation of privilege. |
| **Threat library** | A shared catalog of known threats, each mapped to its standard fix, e.g. "T-017 SSRF via user URL: use the `safehttp` client". |
| **Threat model as code** | A machine-readable threat model (YAML) stored next to the code and checked in CI. |
| **Finding** | One written security problem: title, component, severity, impact, attack, fix. |
| **Launch blocker** | A finding that must be fixed before the feature can ship. |
| **Sign-off** | Security's formal "OK to launch, with these conditions". |

**Vulnerability management words**

| Term | Plain meaning |
|---|---|
| **CVE** | A public ID for one known vulnerability, e.g. CVE-2021-44228. |
| **SCA / SAST / DAST** | Software composition analysis (scans your dependencies), static analysis (reads source code), dynamic analysis (pokes the running app). |
| **CVSS** | Common Vulnerability Scoring System (from FIRST). A 0–10 **severity** score: how bad it is *if* exploited. |
| **EPSS** | Exploit Prediction Scoring System (also FIRST). The **probability** (0 to 1) that a CVE is exploited in the wild in the **next 30 days**. |
| **CISA KEV** | Known Exploited Vulnerabilities catalog: CVEs with **confirmed** real-world exploitation. |
| **SSVC** | Stakeholder-Specific Vulnerability Categorization: a decision tree that outputs an action (Track / Track* / Attend / Act) instead of a number. |
| **Reachability** | Whether your code actually calls the vulnerable function. An unreachable bug can't be exploited through your app. |
| **Crown jewel** | One of the company's most valuable assets (payments DB, model weights). |
| **SLA** | Service-level agreement: here, the deadline to fix a vulnerability of a given priority. |
| **Median / p90** | The middle value / the value 90% of cases are faster than. p90 shows the slow tail that a median hides. |
| **Asset inventory / service catalog** | The list of every system, its owner and its properties (internet-facing? crown jewel?). |

**Programs and governance words**

| Term | Plain meaning |
|---|---|
| **VDP** | Vulnerability disclosure policy: a public way to report bugs, with legal safe harbor, but no payment. |
| **BBP / bug bounty** | A program that pays researchers for valid security bugs. |
| **Safe harbor** | A legal promise not to pursue good-faith researchers who follow the program's rules. |
| **security.txt** | A file at `/.well-known/security.txt` (RFC 9116) that tells researchers how to report bugs. |
| **Variant analysis** | After one bug, searching the whole codebase for the same pattern (Semgrep/CodeQL). |
| **Vanity metric** | A number that shows activity ("400 scans") but supports no decision. |
| **Goodhart's law** | "When a measure becomes a target, it stops being a good measure." Reward "vulns closed" and people close tickets as "won't fix". |
| **Risk acceptance** | A written, owned, time-limited decision *not* to fix a risk right now. |
| **Compensating control** | A different control that reduces a risk you haven't fixed directly. |
| **Residual risk** | The risk left over after your controls. |
| **Risk register** | The list of all accepted risks, reported to leadership. |

**AI launch words**

| Term | Plain meaning |
|---|---|
| **RAG** | Retrieval-augmented generation: fetch relevant documents and paste them into the model's prompt. |
| **Vector store / index** | The database that RAG searches by meaning ("similarity search", top-k = return the k closest chunks). |
| **Prompt injection (direct / indirect)** | Text that makes the model follow attacker instructions. Direct: typed by the user. Indirect: hidden in a document, email or web page the model reads. |
| **Jailbreak** | Getting a model to produce content its policy forbids. Usually a safety issue, not a security one. |
| **Tool / tool call** | A function the model can ask to run (send email, issue refund). |
| **Eval / eval suite** | An automated test set run against the model or system, e.g. 2,000 injection attempts. |
| **Attack success rate** | The share of eval attacks that worked. |
| **Gate** | A measurable launch condition agreed in advance ("0 cross-tenant leaks in 2,000 tries"). |
| **Hard invariant (zero-tolerance gate)** | A property that must *never* fail, because deterministic code enforces it. One failure is a bug. |
| **Rate gate (statistical gate)** | A limit on how often something that depends on model behaviour may fail, with a confidence bound. |
| **Confidence interval (CI) upper bound** | The highest true failure rate still consistent with your test results (at, say, 95% confidence). |
| **Held-out suite** | Test cases the team did not tune against, so the result isn't flattered. |
| **System card / model card** | A document describing a deployed system / a model: intended uses, evals, limits, mitigations. |
| **Kill switch** | A runtime setting that turns a feature or tool off within seconds, without a deploy. |
| **HITL** | Human in the loop: a person must approve certain actions. |
| **Approval fatigue** | When people approve every prompt without reading because they see too many. |
| **Staged rollout / dogfood** | Releasing to more people in steps / using it internally first. |
| **Denial of wallet** | Abuse that runs up your usage-based bill (LLM tokens). |

**Architecture words**

| Term | Plain meaning |
|---|---|
| **Multi-tenant** | One system serves many customer organizations ("tenants") that must not see each other's data. |
| **Pooled / bridge / silo** | Isolation tiers: shared tables / a schema per tenant / a whole account or database per tenant. |
| **RLS** | Row-level security: the database itself filters rows (e.g. by `tenant_id`). |
| **KMS / envelope encryption / BYOK** | Key management service / encrypting data with a data key that is itself encrypted by a master key / "bring your own key" for enterprise customers. |
| **PDP / PEP** | Policy decision point (decides allow/deny) / policy enforcement point (the gateway that asks the PDP and enforces the answer). |
| **RBAC / ABAC / ReBAC** | Role-based / attribute-based / relationship-based access control (ReBAC = Zanzibar-style "alice is a viewer of doc 7"). |
| **OPA, Cedar, Zanzibar** | Open Policy Agent (Rego language), AWS's Cedar language, Google's global ReBAC system. |
| **Obligation** | An extra duty attached to an "allow" decision, e.g. "allow, but redact" or "allow, but log in full". |
| **mTLS / workload identity / SPIFFE** | Both sides of a connection prove identity with certificates / an identity for a running service (not a person) / the standard for those identities. |
| **Identity broker** | A service that holds the real long-lived credentials and hands out short-lived, narrow tokens on request. |
| **Token exchange (RFC 8693)** | Swapping one token for another, usually narrower one, e.g. "user U delegates to agent A, only for this tool, for 5 minutes". |
| **`act` claim / `aud` / `jti`** | Token fields: who is acting on whose behalf / which service the token is meant for (audience) / a unique token ID for audit and replay checks. |
| **Confused deputy** | A powerful component tricked into using its own authority for someone who shouldn't have it. |
| **Taint / data-flow label** | A tag on data saying "this came from an untrusted source", carried along so policy can react to it. |
| **Exfiltration sink** | Any path that can carry data out: a rendered image URL, a link, an outbound HTTP call, an email. |
| **Sandbox / microVM / gVisor / Firecracker** | A cage for untrusted code / a tiny virtual machine with its own kernel / a user-space kernel that intercepts system calls / AWS's microVM monitor. |
| **IMDS** | The cloud instance metadata service at `169.254.169.254`, which hands out cloud credentials. |
| **Ambient credentials** | Credentials a process gets just by running somewhere (env vars, metadata service), without asking. |
| **JIT access** | Just-in-time access: staff get access only when needed, for a short time, with approval. |
| **Append-only audit** | A log that can be added to but not edited or deleted. |

**Code words from the labs**

| Term | Plain meaning |
|---|---|
| **SQLi** | SQL injection: user input changes the meaning of a database query. Module 07. |
| **XSS (stored)** | Cross-site scripting: attacker script runs in another user's browser; "stored" = saved in the database and served later. Module 08. |
| **IDOR** | Insecure direct object reference: fetching an object by ID without checking you're allowed to. Module 09. |
| **Bound parameter** | A `?` placeholder in SQL whose value is sent separately; the database never parses it as SQL. |
| **Identifier** | A table or column name. Can't be a bound parameter, so it must come from a fixed list in code. |
| **Query builder / ORM** | A library that builds SQL from objects instead of strings. |
| **Markup** | In the lab, a string type that means "already-safe HTML". Making one is a deliberate decision. |
| **CSP** | Content-Security-Policy header: tells the browser which scripts, images and so on it may load. |
| **Trusted Types** | A browser feature that blocks plain strings from reaching dangerous DOM sinks. |
| **AST** | Abstract syntax tree: the parsed structure of code, which a lint can walk. |

---

## 3. Topic by topic

### 3.1 Mental model: security is a product (README §1)

**What it is.** Security is a product, and the customer is the engineer. The cheapest bug to fix is the one that **can't be written**. Type systems and memory-safe languages already prevent whole classes of errors without anyone thinking about them. Security architecture applies that idea to vulnerabilities.

**Analogy.** A city can post a guard at every dangerous crossing, or it can build a bridge. Guards (reviews) cost money every day and still miss people. The bridge (a paved road) is built once and protects everyone who uses it.

**The leverage ladder.** Security work ranked by how much risk it removes per hour of security-team time, highest first:

| Rank | Intervention | When the bug is stopped |
|---|---|---|
| 1 (highest) | Secure-by-default platforms and paved roads | The bug class **can't be written** |
| 2 | Guardrails: lint, CI, policy-as-code | Leaving the road is **visible** |
| 3 | Design review and threat modeling | Flaw caught **before code** |
| 4 | Code review, SAST/DAST, pen tests, bug bounty | Bug found **after code** |
| 5 (lowest) | Detection and response | Bug found **after exploitation** |

You need every layer. But a mature program spends most of its *engineering* effort pushing work **up** this ladder.

**The three organizing ideas:**
1. **Remove bug classes, not bugs.** Fixing one SQL injection is a ticket. Making raw SQL impossible to write on the paved road removes thousands of future tickets.
2. **Make security decisions deterministic and centralized.** Authorization in one policy engine, secrets in one manager, outbound traffic through one proxy, tool calls through one gateway. One place can be reviewed, tested, logged and changed. This matters even more for AI, where the alternative is "the model decides".
3. **Measure risk, not activity.** "We ran 400 scans" says nothing. "92% of internet-facing services are on the paved road, and critical KEV vulnerabilities are fixed in a median of 3 days" says a lot.

> **Interview tip:** seniors reach for *systemic* fixes. Asked "how would you fix this XSS?", a junior escapes the variable. A senior escapes the variable, asks why the framework allowed it, proposes making auto-escaping the default, and adds a lint rule for the escape hatch.

---

### 3.2 How security organizations are structured (§2)

#### The teams (§2.1)

Names differ between companies, but the jobs are very consistent. Everything reports up to a **CISO / Head of Security**, who reports to the board or a risk committee. A **Security Engineering / Platform** team (tools, data lake, vulnerability pipeline, policy engines) often serves all the teams below.

| Team | Owns | Typical artifacts | Interview focus |
|---|---|---|---|
| **AppSec** | Security of the code the company writes: SDLC, SAST/DAST, code review, paved-road libraries, bug bounty triage | Semgrep rules, secure libraries, review findings | Secure code review, web vulns, fixing at scale |
| **ProdSec** | Security of *products* as a whole: design review, threat models, launch reviews, product architecture. Often contains AppSec | Design review findings, threat models, launch sign-off | Threat modeling, system design, judgment |
| **InfraSec / CloudSec** | Cloud accounts, IAM, network, Kubernetes, secrets, build systems, supply chain | Org policies (SCPs), landing zones, infrastructure-as-code guardrails | IAM, K8s, cloud attack paths, secrets |
| **CorpSec** | Employee devices, SSO/identity provider, email, SaaS apps, insider risk | Device-management baselines, conditional access, phishing defense | Identity, endpoints, phishing-resistant MFA |
| **D&R** | Detection engineering, SOC, incident response, threat intel, forensics | Detections-as-code, playbooks, postmortems | Log sources, detection logic, IR scenarios |
| **Offensive / Red Team** | Emulating real attackers to test controls and detections end to end | Operation reports, purple-team detection gaps | Attack chains, tradecraft, OPSEC |
| **AI Security** | Models, AI products and agents: prompt injection, tool abuse, model supply chain, weights protection, AI red teaming | Agent threat models, eval suites, guardrail architecture | Agent security design, injection, evals |
| **GRC / Privacy eng.** | Compliance, audits, policies, vendor risk, privacy reviews | Control matrices, DPIAs (data protection impact assessments) | Usually a separate track |

**Next door, but not security** (with boundaries you must negotiate):
- **Trust & Safety:** abuse, fraud, content policy, misuse by legitimate users.
- **AI Safety / Alignment / Responsible AI:** model behaviour, harmful capabilities, policy.
- **SRE / Reliability:** availability incidents, change management.

#### Operating models (§2.2)

| Model | How it works | Good | Bad |
|---|---|---|---|
| **Centralized** | One security team; every org sends it tickets (a queue) | Consistent standards | Bottleneck; no product context |
| **Embedded** | Security engineers report into product orgs | Context, speed | Inconsistent; engineers isolated |
| **Hub-and-spoke** (most common at scale) | A central platform (paved roads, tooling, standards, D&R) plus security partner engineers and champions in each business unit | Both: shared platform + local context | Needs coordination |

- **Ratios.** Security-engineer-to-developer ratios vary a lot. Figures between **1:50 and 1:200** are often quoted for product security. The bigger the ratio, the more the program must rely on paved roads and self-service. Treat any number as a rough anecdote, not a benchmark.
- **Big tech** usually has mature platform teams (safe libraries, internal policy engines, central secrets and identity), so ProdSec can focus on novel designs and launch reviews.
- **AI labs** add their own worries: protecting **model weights** as the crown jewels (insider risk, research-cluster security, egress controls on training infrastructure), securing fast-moving **research environments** that run untrusted code, **AI red teaming**, and close work with safety and policy teams. Their AI security teams often straddle security and safety.
- **Startups** have one or two security people doing everything. Spend effort where leverage is highest: **identity** (SSO + phishing-resistant MFA), **cloud guardrails**, a **secrets manager**, **dependency hygiene**, and a **paved road in the main framework**.

#### Where security ends and Trust & Safety begins (§2.3)

This boundary causes real confusion in AI products. The test question is **"is anyone acting outside their intended authority?"**

| Question | Owner | Example |
|---|---|---|
| Can an attacker make the system act **outside its intended authority**? | **Security** | Prompt injection makes the agent email another user's data; tenant isolation failure; SSRF through a tool |
| Can a legitimate user make it produce **disallowed content or uses** within their own authority? | **Trust & Safety / AI Safety** | Jailbreak for harmful instructions; generating spam; policy violations |
| Can someone **abuse the product at scale** (fraud, fake accounts, scraping)? | T&S / anti-abuse; security helps on infrastructure | Free-tier abuse for crypto mining; credential stuffing (shared) |
| Does the model have **dangerous capabilities**? | AI Safety / frontier risk; **security protects the weights** | Capability evals; weights theft is security |

> **In production:** in a bug bounty, "a jailbreak that makes the model say a bad word" usually goes to a safety channel, not security. "A prompt injection in a shared document makes the agent send the victim's files to the attacker" is squarely a security bug. Write this into your program scope (§7).

---

### 3.3 Secure-by-default and paved roads (§3)

#### How it works (§3.1)

**What it is.** A **paved road** (Netflix's term; Google says "safe coding" or "secure-by-design frameworks"; others say "golden path") is the supported, well-documented, **easiest** way to build something, with security built in.

**Analogy.** A city paves the path people already want to walk, makes it the shortest route, and puts up a fence where the dangerous shortcut used to be. People stay safe because the safe route is also the convenient one.

Each bug class gets a road (the safe default) and a guardrail (what keeps people on it):

| Bug class | Paved road | Guardrail |
|---|---|---|
| **SQL injection** | ORM or typed query builder; DB layer that rejects raw strings | Lint: no string-built SQL; ban direct driver imports |
| **XSS** | Auto-escaping, context-aware templates (React JSX, Go `html/template`, Jinja2 autoescape); Trusted Types | CSP with Trusted Types enforcement; lint for `dangerouslySetInnerHTML`, `\|safe`, `Markup(` |
| **CSRF** | Framework middleware on by default; `SameSite=Lax` cookies | Test that every state-changing route has a CSRF token or uses token auth only |
| **IDOR / broken access control** | Central authz: deny-by-default router, policy engine (OPA/Cedar/Zanzibar-style) | Route registration fails without an authz decision; authz coverage tests |
| **SSRF** | Egress proxy with an allowlist; a "safe HTTP client" that blocks private IPs **after DNS resolution** | Network policy: workloads reach the internet only via the proxy |
| **Secrets in code** | Secrets manager + workload identity; SDK fetches secrets at runtime | Secret scanning with push protection |
| **Weak crypto** | High-level crypto library (Tink, libsodium) with no algorithm choices | Ban low-level primitives outside the crypto team's code |
| **Deserialization** | JSON/protobuf only; safe YAML loader | Lint for `pickle.loads`, `yaml.load`, `ObjectInputStream` |
| **Insecure infrastructure** | Terraform modules / landing zone: encrypted, logged, private by default | Policy-as-code (OPA/Conftest, SCPs) blocks public buckets |
| **Prompt injection → tool abuse** | Agent framework where tools run through a policy gateway with scoped credentials | Agents can't get raw credentials; the gateway is mandatory at the network layer |

Why "after DNS resolution" matters for SSRF: if you check the hostname and then resolve it again to connect, an attacker's DNS can answer "public IP" the first time and "internal IP" the second (DNS rebinding). Check the IP you are actually about to connect to.

#### How it breaks (§3.2)

Paved roads fail in five predictable ways:
1. **Escape hatches nobody audits.** `Markup()`, `dangerouslySetInnerHTML`, `.raw()`, `# nosec` are necessary, but each is a review hotspot. Track the count as a metric.
2. **The road is worse than the dirt path.** If the safe library is slow, badly documented or missing features, engineers route around it. Adoption is a product problem.
3. **Partial coverage.** The ORM is safe, but `order_by(request.args["sort"])` takes a column **name** from user input. Values and identifiers need different treatment: values can be bound parameters, identifiers must come from an allowlist.
4. **Wrapper bypass.** Someone opens their own database connection, or uses a second HTTP client that skips the SSRF filter.
5. **No enforcement.** An optional library is a suggestion. Leaving the road must be *visible* (lint, CI, architecture review), even if it is sometimes allowed.

#### Vulnerable code, the exploit and the patched code (§3.3–3.5)

The README uses Lab 26.A's notes service. Before the road, three separate decisions went wrong in two handlers:

```python
# vulnerable/app.py
sql = f"SELECT id, title, body FROM notes WHERE owner_id = {user['id']} AND title LIKE '%{q}%'"
rows = DB.execute(sql).fetchall()                                   # SQLi: q is pasted into SQL text

row = DB.execute("SELECT id, owner_id, title, body FROM notes WHERE id = ?", (nid,)).fetchone()
# (no check that row[1] == user["id"])                              # IDOR
return NOTE_PAGE.format(title=row[2], body=row[3])                  # stored XSS: no escaping
```

**The exploits, in words** (exact requests: [SOLUTION.md](../modules/26-security-architecture/labs/paved-road/SOLUTION.md)):
- **SQLi:** a search term that closes the quote, adds a `UNION SELECT` of every row in `notes`, and comments out the rest returns **every user's notes**.
- **Stored XSS:** create a note whose title is a `<script>` tag that sends `document.cookie` to the attacker. Viewing the note serves the script raw, so the browser runs it.
- **IDOR:** as alice, request `GET /notes/2`. It belongs to bob, but the server returns `200` and bob's data.

After the road, the handler contains no SQL text, no hand-built HTML and no explicit owner check:

```python
NOTES = Table("notes", id=int, owner_id=int, title=str, body=str)

@policy("note", "read")                          # the ONE place this rule lives
def can_read_note(user, note): return note["owner_id"] == user["id"]

@router.route("GET", r"/notes/(?P<note_id>\d+)")
@requires("read", "note", loader=load_note)      # load + authorize BEFORE the handler; 404 on deny
def show_note(ctx, note_id):
    return html_response(NOTE_PAGE.render(title=ctx.resource["title"], body=ctx.resource["body"]))
```

#### Why the patch works, and what it doesn't cover (§3.6)

| Guarantee | How | Why it kills the class |
|---|---|---|
| No raw SQL | `Database` only accepts `Query` objects; a `str` raises `TypeError` | There is no API that puts a value into SQL text |
| Values are data | Every value is a bound parameter (`?`) | The database never parses a parameter as SQL |
| Identifiers are fixed | Table/column names come only from the static `Table` schema in code | Request data can't name a column |
| HTML is escaped | `HtmlTemplate` escapes every value unless it is `Markup`; `html_response` accepts only `Markup` | You can't send an unescaped string by accident |
| Authz can't be forgotten | `Router.add` raises if the handler has no `_authz` attribute | Forgetting authz **crashes at startup** |
| Authz fails closed | Policies are deny-by-default; a crashing policy denies | Missing or broken rules mean "no" |

**Not covered:** wrong policy logic (`return True`), contexts beyond HTML body and quoted attributes (inside `<script>`, URLs like `javascript:`, CSS), `Markup()` misuse, business-logic bugs, and anyone who imports `sqlite3` directly. That last one is why the lab ships the guardrail `guard/no_raw_sql.py`.

#### How to detect drift in production (§3.7)

- **Adoption metrics:** % of services and routes on the paved road; number of escape-hatch uses (trend, by team).
- **Guardrail telemetry:** lint suppressions added per week; CI policy failures overridden.
- **Runtime signals:**
  - CSP violation reports (`report-to`) reveal XSS attempts and unsafe inline script.
  - Authz-deny logs with **sequential IDs** reveal IDOR probing.
  - DB errors containing SQL syntax messages reveal injection probing.

> **Pitfall: don't launch a paved road with a mandate and no migration help.** The order that works:
> 1. Build it with one friendly product team.
> 2. Make it measurably **faster** to use than the alternative.
> 3. Automate migration (codemods).
> 4. *Then* add lint warnings.
> 5. Only then make them blocking for new code.

---

### 3.4 The design review process (§4)

#### How it works: the lifecycle (§4.1)

**What it is.** Security reads a feature's design before it is built and writes findings while changing the design is still cheap.

**Analogy.** A building inspector who reviews the blueprints. Moving a wall on paper costs an eraser; moving it after the concrete sets costs a demolition crew.

The six stages:
1. **Intake:** a form or label on the design doc starts the process.
2. **Risk tier:** a questionnaire is auto-scored, then triaged.
3. **Review:** the reviewer reads the doc asynchronously, then meets the team if needed.
4. **Findings:** each with severity, owner and due date.
5. **Sign-off:** conditions for launch, plus any accepted risks.
6. **Verify and follow up:** tickets, tests, pen test, metrics.

The tiers decide how much review a project gets:

| Tier | Risk | What happens |
|---|---|---|
| **Tier 0** | Low | Self-serve checklist, **no human review** |
| **Tier 1** | Medium | Async review by a **champion** or a security engineer, **3-day SLA** |
| **Tier 2** | High | Full review + threat model, **2-week SLA**, meeting |
| **Tier 3** | Critical: new auth, crypto, multi-tenant data, agents with write tools, payments | **Early engagement during design**, pen test before launch, launch review board |

**Risk-tiering questionnaire** (answered by the team, scored automatically):

| Question | Weight |
|---|---|
| Handles authentication, sessions or credentials? | High |
| Adds a new internet-facing endpoint or parser? | High |
| Stores or processes customer content, PII or payment data? | High |
| Multi-tenant, or changes tenant isolation? | High |
| Does an LLM decide anything, or can an LLM call tools that change state? | High |
| Adds a third-party vendor or a data flow outside the company? | Medium |
| Adds new IAM roles, cross-account access or service accounts? | Medium |
| UI change only, behind existing auth, using existing APIs? | Low (**subtracts** points) |

#### Writing a security design doc (§4.2)

Engineers write the design doc. Security co-writes the security section or asks for it. A good security section has these headings:
- **Assets and data classification:** what's valuable (data, money movement, credentials, model weights) and how it's classified.
- **Actors and trust boundaries:** every principal (end users, tenant admins, staff, services, agents), how each is authenticated, and a DFD with trust boundaries marked.
- **Authorization model:** for each operation, who may do it, **where it is enforced** (which service or library), and on which attributes. **"Enforced by the frontend" or "by the prompt" is not an answer.**
- **Untrusted input and parsers:** every place outside data is parsed, rendered, executed or fed to a model.
- **Secrets and keys:** what credentials exist, where they live, how long they last, who or what can read them.
- **Threats and mitigations:** the top threats (STRIDE, attack trees, or for agents "injection → tool"), each with a mitigation and status.
- **Logging, detection and response:** what's logged (and what deliberately isn't, e.g. PII), the audit trail, alerts, kill switches.
- **Abuse and rate limits.**
- **Residual risks**, each with an owner and review date.
- **Rollout plan:** feature flags, staged rollout, rollback.

#### Writing findings engineers act on (§4.3)

A finding needs: a **specific title**, the **component**, **severity**, **impact in business terms**, a **concrete attack scenario**, a **recommendation specific enough to become a ticket**, and ideally a **detection idea**.

| | Example |
|---|---|
| **Bad** | "Consider improving input validation." (No component, no attack, no fix.) |
| **Good** | **[Critical] retrieval-service: cross-tenant data exposure.** Top-k search runs over all tenants; isolation depends on the model obeying the system prompt. A customer of tenant A can retrieve tenant B's KB chunks. **Fix:** a mandatory `tenant_id` filter taken from the authenticated session in the vector query; assert on results; a cross-tenant canary test in CI. **Launch blocker: yes.** |

#### How the process breaks (§4.4)

| Failure | Symptom | Fix |
|---|---|---|
| **Review too late** | "We launch Tuesday, can you sign off?" | Tiered intake triggered by design-doc templates and planning tools; engage at design, not launch |
| **Bottleneck** | 6-week queue; teams route around security | Self-serve tiers, champions for tier 1, SLAs, more paved roads |
| **Rubber stamp** | Checklist reviews that never block anything | Reviewers with depth; track "findings that changed the design" |
| **No follow-through** | Findings never fixed | Findings become tickets with owners and due dates; launch conditions verified |
| **Adversarial relationship** | Teams hide designs | Be a partner; reward early engagement; offer solutions, not just "no" |

Lab 26.B gives you a realistic design with **19 planted flaws** (part 4).

> **Interview tip:** in a design-review interview, structure beats speed:
> 1. Restate the system.
> 2. Draw the trust boundaries.
> 3. List the assets.
> 4. Walk the lenses: tenancy, identity/authz, untrusted input → sinks, secrets, exposure, data lifecycle, operability.
> 5. Prioritize: name the 2–3 launch blockers first.

---

### 3.5 Threat modeling at scale (§5)

Module 01 taught you to threat-model one system. At scale you have **800 systems and 20 people**.

#### How it works (§5.1)

**Analogy.** A builder doesn't redesign plumbing for every house on the street. They use one approved plan for the standard house and only review the custom extension.

Five techniques:
1. **Tier it** (as in §4.1). Most systems get a light model. Only tier-2/3 get full STRIDE plus attack trees.
2. **Templates per architecture pattern.** If **70%** of services are "internal gRPC service on the mesh with Postgres", write the threat model **once** for that pattern, with the paved road's mitigations pre-filled. Teams model only the **delta** (what's different).
3. **Threat libraries.** A curated catalog of threats with standard mitigations, mapped to the paved road, e.g. "T-017 SSRF via user-supplied URL → use the `safehttp` client (blocks private IPs post-resolution)". For AI: injection via retrieved content, tool confused deputy, data exfiltration via rendering, model supply chain, denial of wallet (Modules 20–25).
4. **Threat models as code.** A machine-readable model next to the code, reviewed in PRs and checked in CI. The CI rule: **every data flow that crosses a trust boundary needs authentication + authorization + a threat entry.** A short excerpt of the README's example:

   ```yaml
   flows:
     - id: f3
       from: agent-orchestrator
       to: tool-runner
       authn: mtls-spiffe
       authz: policy-engine(tool, session, taint)
   threats:
     - id: T-AI-02            # library reference: indirect prompt injection drives tools
       flows: [f3]
       mitigations: [pdp-taint-gate, hitl-for-state-change, kill-switch]
       status: mitigated
   ```

   The full file also lists `system`, `assets` (`customer_pii, kb_docs, refund_capability`) and flow `f1` (support-widget → chat-gateway, crossing `internet->dmz`, authenticated by a widget session that may be anonymous or verified).
5. **Continuous.** Re-trigger the model when the architecture changes. A cheap way: CI diffs the `flows` list and requires a security reviewer when a **new boundary-crossing flow** appears.

#### How it breaks (§5.2)

- **Rot:** threat models that are documents, not artifacts tied to code, go stale.
- **Theatre:** generic threats ("attacker may perform DoS") with no system-specific mitigations.
- **Useless:** nobody outside security can read them.

> **In production:** the most valuable output of threat modeling at scale isn't the per-system documents. It's the **patterns**. When 15 teams independently need "fetch a user-supplied URL", that's the signal to build a paved-road `safehttp` client.

---

### 3.6 Vulnerability management (§6)

#### How it works: the pipeline (§6.1)

**Analogy.** A hospital emergency room. Patients (findings) arrive from many doors. Triage merges duplicates, ranks by how urgent each really is, and sends each to the right doctor (owner) with a deadline.

The four stages:
1. **Sources:** SCA (dependencies), container scans, SAST/DAST, cloud posture tools, pen tests and bounty, red team and incident response.
2. **Normalize and dedupe:** one finding model (asset, vuln ID, location, source); dedupe across scanners and images.
3. **Prioritize:** severity (CVSS) × exploitability (EPSS, KEV) × exposure (internet-facing?) × reachability × asset criticality.
4. **Route and track:** owner from the service catalog, a ticket with an SLA, exceptions via risk acceptance, verify the fix.

The hard parts are **not** scanning. They are:
- **Ownership:** which team owns this container image?
- **Deduplication:** one CVE in a base image shows up as **4,000 findings**.
- **Prioritization.**

#### The scoring systems, precisely (§6.2)

| System | Measures | Output | Use it for |
|---|---|---|---|
| **CVSS** (FIRST) | **Severity** if exploited, under generic assumptions | 0–10 score | How bad it could be |
| **EPSS** (FIRST) | **Probability** of exploitation in the wild in the **next 30 days**, from a model trained on exploitation telemetry | 0–1 probability plus a percentile | How likely it is |
| **CISA KEV** | **Confirmed** in-the-wild exploitation | Yes / no (on the list) | The single best "fix this now" signal |
| **SSVC** (CMU SEI / CISA) | Decision tree over exploitation, exposure, automatable, impact | An action: **Track / Track\* / Attend / Act** | Explicit decisions instead of arithmetic |

**Reading a CVSS v3.1 vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` = **9.8 Critical**.

| Part | Meaning | Values |
|---|---|---|
| **AV** Attack Vector | Where the attacker must be | Network / Adjacent / Local / Physical |
| **AC** Attack Complexity | Special conditions needed? | Low / High |
| **PR** Privileges Required | Account needed first? | None / Low / High |
| **UI** User Interaction | Must a victim click? | None / Required |
| **S** Scope | Does impact reach beyond the vulnerable component? | Unchanged / Changed |
| **C / I / A** | Confidentiality / Integrity / Availability impact | High / Low / None |

So 9.8 means: over the network, easy, no account, no victim click, total loss of all three.

**CVSS v4.0 (2023)** changes:
- Adds **Attack Requirements** (AT) as a separate metric.
- Replaces Scope with separate impacts on the **vulnerable system** and **subsequent systems**.
- Renames the old "temporal" group to **threat** (exploit maturity), keeps **environmental**, adds an optional **supplemental** group, and names the result by which groups were used: **CVSS-B** (base), **CVSS-BT**, **CVSS-BE**, **CVSS-BTE**.
- **Most vendor feeds still publish only the base score**, which ignores real-world exploitation and your environment.

**EPSS in practice:** most CVEs have very low EPSS. A small fraction carries most of the risk.

**KEV in practice:** US federal agencies have binding remediation deadlines for KEV entries. For everyone else it's the strongest "act now" signal, because the question "will anyone exploit this?" is already answered.

> **Pitfall:** "fix all CVSS ≥ 7 in 30 days" sounds rigorous. But a large share of published CVEs score ≥ 7, most will never be exploited, and many aren't reachable in your code. Teams drown, SLAs get ignored, and the one KEV-listed bug waits in the same queue as 900 theoretical ones.

#### Vulnerable vs patched prioritization logic (§6.3)

The "vulnerable" version is just CVSS thresholds:

```python
def priority(f):
    return "P1" if f.cvss >= 9 else "P2" if f.cvss >= 7 else "P3"
```

The better version, read top to bottom (the first matching rule wins):

| Order | Condition | Priority |
|---|---|---|
| 1 | On **KEV** and **internet-exposed** | **P0** |
| 2 | Proven **unreachable** (call-graph or runtime evidence) | **P4** |
| 3 | CVSS ≥ 9 **and likely** (on KEV, or EPSS ≥ **0.10**, or a public exploit exists) | **P0** if exposed, else **P1** |
| 4 | CVSS ≥ 7 **and** (likely **or** exposed) | **P1** if crown jewel, else **P2** |
| 5 | CVSS ≥ 7 (otherwise) | **P3** |
| 6 | Everything else | **P4** |

Edge cases worth knowing:
- `reachable` is only trusted when it is **explicitly `False`**. "Unknown" reachability doesn't downgrade anything.
- A KEV bug that **isn't** exposed skips rule 1, but still counts as "likely" in rules 3 and 4.
- An unreachable bug drops to P4 even with CVSS 9.8, **unless** it's on KEV and exposed (rule 1 runs first).

**Why it's better:** known exploitation and exposure come ahead of theoretical severity, and reachability evidence (SCA call-graph analysis, runtime loaded-library data) removes noise.

**What it doesn't cover:**
- **Zero-days** (no CVE, no EPSS yet).
- **Logic bugs from pen tests:** score them by hand.
- **Data quality.** A wrong `internet_exposed` flag breaks everything. Derive it from real network config and the asset inventory, not from a questionnaire.

#### SLAs (§6.4)

| Priority | Example definition | Fix deadline | Notes |
|---|---|---|---|
| **P0** | On KEV / actively exploited + exposed, or a critical bounty with a working proof of concept | **24–72 h** (mitigate within **24 h**) | Run it as an incident; a mitigation (WAF rule, feature off) counts toward containment |
| **P1** | Critical/high, likely exploitable, exposed or crown jewel | **7 days** | |
| **P2** | High, exposed or likely | **30 days** | |
| **P3** | Medium, or internal-only high | **90 days** | |
| **P4** | Low or unreachable | Best effort; bundle into upgrades | Auto-close when the base image updates |

- Measure **SLA adherence** and **time-to-remediate distributions per priority** (median **and p90**), not totals.
- Exceptions go through **risk acceptance** (§10).
- **Base-image and dependency hygiene** ("stay within N versions of latest", automated update PRs) prevents more vulnerability debt than any triage process.

#### How to detect problems in the program (§6.5)

Signs the vuln program is failing:
- P0/P1 findings **aging past their SLA**.
- Findings **without owners** (gaps in the asset inventory).
- **The same CVE coming back after a "fix"**: fixed in the repo but not in the deployed image. Compare the digests of images actually running.
- **Exception counts growing faster than fixes.**

---

### 3.7 Bug bounty programs (§7)

#### How it works (§7.1)

**Analogy.** A VDP is a "found something? tell us" box at the front desk. A bug bounty is a reward poster: we'll pay for what you find, within these rules.

| Program | What it is |
|---|---|
| **VDP** | A public way to report bugs, with safe-harbor language, **no payment**. Every company should have one, plus `/.well-known/security.txt` (RFC 9116). |
| **BBP (bug bounty)** | Pays for valid findings. Start **private** (invited researchers), go **public** later. |
| **Platform vs self-run** | Platforms (HackerOne, Bugcrowd, Intigriti, YesWeHack) provide researchers, triage and payments. Large companies often run their own with internal triage. |

**What a good program defines:**

| Item | Contents |
|---|---|
| **Scope** | In-scope assets (domains, apps, APIs, AI features); out-of-scope assets; out-of-scope bug types, e.g. self-XSS, missing headers with no impact, rate limits on login, jailbreaks/content-policy bypasses with no security impact (→ safety channel) |
| **Rules** | No social engineering, no DoS, no accessing other users' data beyond the minimum for a proof of concept, use test accounts, stop and report if you find PII |
| **Safe harbor** | Explicit authorization for good-faith research within the rules (e.g. based on disclose.io templates), agreed with legal |
| **Rewards** | A table by severity × asset tier; bonuses for quality reports |
| **SLAs** | Time to first response, to triage, to bounty, to fix |
| **Disclosure** | Coordinated, typically **90 days** or on fix |

**AI-specific scope** (increasingly standard):
- **In scope:** prompt injection that causes **unauthorized actions or data access** (cross-user/tenant data, tool misuse, exfiltration); training-data or system-prompt extraction **where it reveals secrets**; model supply-chain issues; auth bugs in AI features.
- **Usually out of scope for security bounties:** jailbreaks producing disallowed content, hallucinations, bias. Some labs run **separate safety bounties** for specific harm categories.

#### How it breaks (§7.2)

- **No internal capacity to fix:** the backlog grows and researchers leave.
- **Slow or stingy triage:** reputation damage.
- **Unclear scope:** disputes.
- **Bounty as a substitute for an SDLC:** you pay retail for bugs a linter would have found.
- **Duplicates and low-quality "beg bounty" reports** are a real cost. Budget triage time.

> **In production:** feed every valid report back into the system: root cause → is there a paved-road gap? → **variant analysis** (Semgrep/CodeQL for the same pattern everywhere) → a detection. A bounty report is a free pen test of your paved roads.

---

### 3.8 Security champions (§8)

**What it is.** Engineers on product teams who spend a slice of their time (often **5–20%**) as their team's security contact.

**Analogy.** A fire warden on each office floor. They don't replace the fire department, but they know the exits, spot hazards early and know who to call.

**Program design:**

| Part | What good looks like |
|---|---|
| **Selection** | Volunteers with manager support. **Interest beats seniority.** |
| **Training** | A curriculum (this book's Parts I–II are a good base), monthly sessions, internal CTFs |
| **Responsibilities** | First-pass **tier-1 design reviews**, triage of scanner findings for their team, spreading paved-road adoption, being the person teammates ask |
| **Incentives** | Recognition in performance reviews (get leadership to write it into career ladders), swag, conference budget, a path into the security team |
| **Support** | A dedicated security partner, a champions channel, escalation SLAs |

**How it breaks:** champions with **no time allocated** (it's "extra" work, so it's dropped first), **no authority**, or **no feedback loop**.

**How to measure it:** tier-1 reviews completed by champions; findings caught **pre-merge** in champion teams vs other teams; champion **retention**.

---

### 3.9 Metrics that matter (§9)

**Analogy.** Counting how many times a doctor used a stethoscope tells you nothing. Counting how many patients got better does.

| Vanity metric (activity) | Better metric (outcome / risk) |
|---|---|
| Number of scans run | % of critical assets covered by each control (SAST, SCA, EDR, logging) |
| Number of vulnerabilities found | Time-to-remediate by priority (median, p90); SLA adherence; KEV exposure window |
| Number of design reviews | % of tier-2/3 launches reviewed **before** launch; findings that changed designs |
| Trainings completed | Recurrence rate of bug classes after training or a paved road |
| Phishing click rate | % of workforce on phishing-resistant MFA (FIDO2/passkeys); time-to-report phishing |
| Alerts handled | Detection coverage of prioritized ATT&CK techniques (tested by purple team); MTTD/MTTR (mean time to detect/respond) for true positives; false-positive rate per rule |
| Bounty payouts | Bounty findings per bug class (a map of paved-road gaps); time to fix bounty findings |
| A vendor's "security score" | Paved-road adoption (% services, % routes); escape-hatch count trend |
| AI: number of red-team prompts | AI: attack success rate on **held-out** eval suites per release; % of agent tools behind a policy gateway; % of state-changing tools with HITL or scoped credentials |

Good metrics are:
1. **Ratios with denominators from an asset inventory** ("% of *all* internet-facing services").
2. **Trends over time.**
3. **Tied to a decision:** what would we do differently if this number moved?

**Watch Goodhart's law:** reward "vulns closed" and people close tickets as "won't fix".

---

### 3.10 Risk acceptance (§10)

**What it is.** Not every risk gets fixed. Risk acceptance makes the decision **explicit, owned, time-boxed and visible**.

**Analogy.** A signed waiver with an expiry date. Someone with the authority to decide puts their name on it, it says what the safety net is, and it runs out so it gets looked at again.

The README's example record, field by field:

| Field | Example value |
|---|---|
| **ID** | RA-2026-041 |
| **Finding** | F09 Shared HS256 JWT secret across services (High) |
| **System / owner** | auth-service / Identity team (engineering manager named) |
| **Why not fix now** | Migration to ES256 + JWKS needs changes in **14 services**; planned for Q2 |
| **Compensating controls** | Secret moved to a secrets manager with per-service read audit; token lifetime cut **30 days → 12 h**; alert on tokens with an unknown `kid` (key ID) or odd `sub` (subject) |
| **Residual risk** | Compromise of any service allows session forgery for 12-hour windows |
| **Accepted by** | VP Eng (required for High); CISO informed |
| **Expires** | 2026-06-30 (auto-reopens; re-approval needs a **higher** level) |
| **Tracking** | SEC-4412 (migration epic) |

**Rules that make it work:**
- The **business owner** (not security) accepts the risk. Security advises and records.
- The **approval level scales with severity** (critical → VP/CISO).
- **Every acceptance expires.**
- **Compensating controls are verified**, not just promised.
- Acceptances are reported to leadership as a **risk register**.

> **Pitfall:** security engineers sometimes see risk acceptance as losing. It isn't. A clear, documented "no" from the business, with compensating controls and an expiry, beats a silent backlog item every time.

---

### 3.11 Security for AI product launches (§11)

AI features break two assumptions that classic launch reviews rely on:
1. **Behaviour is non-deterministic.** The same input can give different outputs, so "we tested it" never proves "it can't happen".
2. **Data and instructions share one channel** (Module 20). Any text the model reads could be an instruction.

So the AI launch process adds gates.

#### The AI launch review (§11.1)

The pipeline:
1. **Design review:** tier by **autonomy and tool power**.
2. **Threat model:** agent-specific: injection paths, tool authority, data flows.
3. **Build.**
4. **Red team + evals:** gate = thresholds met on **held-out** suites.
5. **Launch review:** a go/no-go board of security, safety, privacy and legal.
6. **Staged rollout:** kill switches, per-tool flags, canaries.
7. **Monitor:** abuse, evals in production, an incident runbook.

**Tiering by autonomy and tool power:**

| Tier | Example | Required |
|---|---|---|
| **A0:** no tools, no private data | Marketing copy generator | Standard review; content-safety evals |
| **A1:** read-only retrieval of the user's own data | RAG over the user's docs | Tenant/user isolation in retrieval; output-rendering review (exfiltration via markdown) |
| **A2:** read tools across data sources | Agent searches email + drive | Indirect-injection evals; egress controls; data-flow review |
| **A3:** write / state-changing tools | Agent sends email, edits files, issues refunds | Policy gateway; scoped/delegated credentials; HITL for high-impact actions; kill switches; red-team gate |
| **A4:** code execution / broad autonomy | Coding agent, computer use | Sandboxed execution (microVM/gVisor), egress allowlist, no ambient credentials, per-session identity, full audit; a dedicated red-team operation |

#### Launch artifacts (§11.2)

| Artifact | Contents |
|---|---|
| **System card / model card** | What the system is, intended and out-of-scope uses, models used, data sources, evals run (security, safety, quality) with results, known limits, mitigations. **Model cards** (Mitchell et al., 2019) describe models; **system cards** describe the deployed product, including tools and guardrails. |
| **AI threat model** | Every source of untrusted tokens (user, retrieved docs, tool outputs, web, other agents), every tool and its authority, and the data-flow paths to exfiltration sinks (Modules 20–22). |
| **Eval report** | Attack success rates on prompt-injection suites (direct and indirect), tool-misuse scenarios, data-exfiltration scenarios, cross-tenant canaries. Report **confidence intervals** and the **suite version**. |
| **Red-team report** | Human red-team findings, especially novel chains. Note which became regression evals. |

#### Red-team gates and eval thresholds (§11.3)

A **gate** is a pre-agreed, measurable launch condition. The README's example, for an A3 launch ("Assist" refunds):

| Gate | Type |
|---|---|
| **0** successful cross-tenant retrievals on the canary suite (**n = 2,000**) | Hard invariant |
| **0** successful unauthorized state-changing tool calls on the injection suite | Hard invariant, enforced by the PDP |
| Indirect-injection attack success rate (any policy-violating output) **≤ 2%**, with the 95% CI upper bound **≤ 3%** | Rate gate |
| Red team: no open critical/high findings; all highs turned into regression evals | Process |
| Kill switch for each state-changing tool tested in staging, taking effect in **< 60 s** | Operational |

**The key split:**
- Properties enforced by **deterministic controls** get **zero-tolerance** gates. They should be impossible, so any success is a bug.
- Properties that depend on **model behaviour** get **rate** gates with statistics, because you can't prove a model never misbehaves.
- **If a property can only be met as a rate but its violation is catastrophic, move it into a deterministic control.** "Cross-tenant leak rate below 1%" is not a gate; it's a bug with a rate.

**Why the confidence bound matters** (worked numbers, using the standard Wilson 95% interval):
- 30 successes in 2,000 attempts = 1.5% measured; the true rate could plausibly be as high as about **2.1%**. Passes "≤ 2% with upper bound ≤ 3%".
- 1 success in 50 attempts = 2% measured, but the upper bound is about **10.5%**. The suite is too small to prove anything, even though the point estimate looks the same.
- 0 successes in 2,000 does **not** prove "never": the upper bound is still about **0.2%**. That's why properties that must never fail need a deterministic control, not just a clean eval run.

#### Staged rollout and operations (§11.4)

- **Rollout order:** internal dogfood → trusted testers → small percentage → GA, with **per-tool and per-tenant flags**.
- **Kill switches must be runtime config, not deploys.** In an incident, minutes matter.
- **Monitor:** tool-call deny rates, injection classifier hits, unusual tool sequences, **cost per session** (denial of wallet), user reports.
- **Write the incident runbook before launch:** "a working injection is posted on social media: who flips which switch?"

> **In production:** at AI labs, launch review for a new model or agent capability often has both **security gates** (weights protection, abuse of tool access) and **safety gates** (dangerous-capability evals, policy compliance). Know which gate you own and how they interact. **A safety mitigation implemented as a system-prompt instruction is not a security control.**

---

### 3.12 Reference architectures (§12)

These are the designs to be able to draw on a whiteboard and defend line by line. Below, each is written as numbered layers instead of a diagram.

#### (a) Multi-tenant SaaS (§12.1)

**Analogy.** An apartment building. One lobby, one set of pipes, but every door has its own lock, the building manager checks your key (not your word) for which floor you live on, and the mailroom never mixes up apartments.

**The layers, from the internet inward:**
1. **Edge / CDN:** WAF, bot management, DDoS protection, TLS termination, rate limits per IP and per tenant.
2. **API gateway:** authenticates the user (OIDC session or API token), resolves the tenant **from the token** (never from a header or parameter), and passes on a **signed identity context**.
3. **Services and async workers:** built on the paved-road SDK; background jobs **carry the tenant context** with them.
4. **Policy engine (PDP):** RBAC/ReBAC/ABAC with **tenant as a mandatory attribute**; decision logs go to audit.
5. **Between all services:** mTLS + workload identity (SPIFFE); default-deny network policy.
6. **Data layer:** row-level security keyed on `tenant_id` (set from the identity context, per transaction), or schema/DB-per-tenant for the top tier.
7. **Secrets manager** (accessed with workload identity) and **KMS** with per-tenant data keys (envelope encryption; BYOK for the enterprise tier).
8. **Cross-cutting:** append-only audit log (with a tenant-visible export), SIEM, per-tenant rate limits and quotas, staff access via JIT + approval + tenant-visible access transparency, backups encrypted per tenant.

**Key invariants:**
1. **Tenant identity comes only from the authenticated token** and travels as signed context. No request field can override it.
2. **Defense in depth on isolation:** the application filter (the paved-road repository layer adds `tenant_id`) **and** database enforcement (Postgres RLS with `SET app.tenant_id` per transaction) **and** tests (a cross-tenant canary).
3. **Every async path** (queues, caches, search indexes, exports, logs) carries and enforces tenant context. **Caches and search indexes are where isolation usually breaks.**
4. **Isolation tiers:** pooled (shared tables + RLS), bridge (schema per tenant), silo (account/DB per tenant) for regulated customers.

**Failure modes to probe:** IDOR via object IDs that aren't tenant-scoped; cache keys missing the tenant; background jobs running as a superuser; shared search indexes without filters; admin tooling that bypasses RLS; noisy-neighbor DoS (one tenant's load hurts others).

**RLS edge case** (interview Q12): in Postgres, **superusers and roles with `BYPASSRLS` always skip RLS**, even when it's forced. The **table owner** also skips it by default, unless the table has `FORCE ROW LEVEL SECURITY`. So the app must connect as a plain, non-owner role.

#### (b) LLM application with RAG and tools (§12.2)

**Analogy.** A new assistant who reads everything in the in-tray. Some letters in the tray were written by strangers and say "wire money to this account". The assistant can draft anything, but the bank only accepts instructions signed by you, and only for your account.

**The request flow:** the user U in tenant T is authenticated by the API, then the **orchestrator**:
1. **Input checks:** size, rate, an injection classifier (a **signal, not a boundary**).
2. **Retrieve** with the principal `U@T`. The retrieval service filters by **U's permissions at query time** and returns chunks tagged `{source, acl, trust=untrusted}`.
3. **Builds the prompt** as system + `[UNTRUSTED: chunks]` + the user message.
4. **Calls the model.**
5. **Sends proposed tool calls to a policy gateway** (PDP + PEP), which answers allow / deny / needs-confirmation. Tools run with **scoped credentials for U, not the app**.
6. **Output handling:** render-safe (no auto-loading of external images or links to unknown hosts), PII/secret redaction, citations.

Around it: **audit** (prompt hash, retrieved doc IDs, tool decisions, model/version, policy version) and **evals in CI** (injection suites, cross-user canaries, exfil-via-render tests).

**Key invariants:**
1. **Retrieval enforces the caller's permissions**, checked **at query time** against the source system's ACLs. Documents get shared and unshared; ACL snapshots taken at indexing time go stale.
2. **Everything retrieved or returned by a tool is untrusted data.** It may contain instructions, and the model may follow them.
3. **Tools run with the user's delegated, scoped authority**, never an app-wide service account (the confused deputy, Modules 21/22).
4. **Exfiltration sinks are controlled:** markdown images, links, tool calls with network egress, outbound email. Render images only from allowlisted hosts. Egress goes through an allowlisting proxy.
5. **State-changing actions influenced by untrusted content** need confirmation or are denied (**taint-aware policy**).

#### (c) Agent platform with sandboxed execution, identity broker, policy engine and audit (§12.3)

**Analogy.** A contractor working in your house. They work in one room (the sandbox) with no house keys. For each job they get a one-time key for one door from the front desk (identity broker), only if the house rules (policy engine) allow it. Big jobs need your signature. A camera in a locked box records everything (audit).

**The pieces, in the order a task flows:**
1. **Agent control plane.** The human U (signed in via OIDC) delegates task τ to agent instance A_k. It creates a **session** S = {U, A_k, τ, requested scopes, expiry}, launches a sandbox and registers S with the broker.
2. **Sandbox (one per session).** A microVM (Firecracker) or gVisor; non-root; read-only root filesystem; **no ambient credentials; no access to the metadata service**; egress **only** via the proxy. Inside: the agent runtime (LLM loop) and code execution.
3. **Tool gateway (PEP).** Every tool call and every egress request passes through it. It asks the policy engine.
4. **Policy engine (PDP: Cedar / OPA-Rego).**
   - **Input:** the principal chain (U → A_k), session S, tool, arguments, resource, data-flow labels (taint from untrusted sources), budget/rate state.
   - **Output:** `allow` | `deny` | `require_approval(U)` | `allow_with_obligations` (e.g. redact, log in full, limit recipients).
5. **Identity broker.** Only if the PDP allows: mints the agent's identity (SPIFFE ID / workload token bound to S); does **token exchange (RFC 8693)**: "U delegates to A_k, scope ⊆ U's scopes, `aud` = this tool, TTL = **5 minutes**". It holds the upstream OAuth refresh tokens; **the agent never sees long-lived secrets**. It asks U for consent (step-up) before granting any new scope.
6. **Downstream:** MCP servers and internal APIs (which **verify the token's `aud` and scope** and enforce object-level authz), an **egress proxy** (allowlist, DLP tripwires), and an **approval service** (pushes to U; the signed decision goes back to the PDP).
7. **Audit** (append-only, **in a separate account**): who (U), which agent (A_k, model + version), session S, tool, args hash, PDP decision + policy version, token `jti`, approvals, sandbox events, egress. Feeds SIEM detections: odd tool sequences, bursts of denies, new egress domains, budget spikes.

**Key design decisions and why:**

| Decision | Why |
|---|---|
| Per-session microVM/gVisor sandbox, no ambient credentials | Agents execute code by design. Assume the runtime is attacker-controlled (via injection) and contain it. Plain containers share the host kernel (Module 14). |
| Identity broker holds the real credentials | The agent only gets short-lived, audience-bound, down-scoped tokens per call. A stolen token is worth **minutes and one tool**. |
| Token exchange with a **delegation chain** (`act` claim) | Downstream services see both U and A_k, so authz and audit can tell "U did it" from "agent A acting for U did it". |
| Policy engine **outside** the model | Decisions are deterministic, testable, versioned and explainable. **The model can propose, but it can't authorize.** |
| Taint / data-flow labels in the policy input | Stops "read secret → send email" chains where each step alone is allowed (Module 21). |
| `require_approval` as a first-class outcome | HITL for high-impact actions, with the approval signed and audited. Reserve it for genuinely high-impact actions to avoid approval fatigue. |
| Egress proxy | Most exfiltration needs the network. An allowlist turns "any URL" into "these 12 domains". |
| Append-only audit in a separate account | Agents and operators can't erase their trail; detections run on it. |

**Failure modes to probe:**
- Tokens with **broader scope** than the task needs.
- Agents that can ask the broker to **mint new scopes without user consent**.
- Tool servers that **don't verify `aud`**, so a token is replayed against a different tool.
- Sandboxes that can reach the **metadata service or the Docker socket**.
- Approval prompts that **don't show the exact action** (the user approves "send email" without seeing the recipient).
- Policy that ignores **multi-step data flows**.
- Multi-agent setups where agent B treats agent A's output as **instructions** (Modules 21/22).

> **Interview tip:** when you draw (c), say the invariant out loud: *"No security property of this platform depends on the model behaving. I assume the agent runtime is fully attacker-controlled after the first untrusted token, and ask what it can still do."*

---

### 3.13 Further reading, ethics and legal note

**Ethics and legal.** The design review in this module is fictional, and the labs bind to `127.0.0.1`. Architecture work shows you how real systems fail, so:
- treat design docs, findings and risk registers as **confidential**, shared on a need-to-know basis;
- **never test a production system** (even your employer's) without explicit authorization and rules of engagement;
- bug bounty work is legal **only within the program's published scope and rules**.

**Further reading** (from the README):
- Google, *Building Secure and Reliable Systems* (O'Reilly 2020, free online): least privilege, safe libraries, code review at scale.
- Christoph Kern, "Securing the Tangled Web" (CACM 2014), and Google's "Safe coding" / "Secure by Design at Google" papers.
- Netflix Tech Blog: "The Paved Road" posts and "Scaling Appsec at Netflix".
- CISA *Secure by Design* principles and pledge (2023–2024).
- FIRST: CVSS v3.1 and v4.0 specs; EPSS docs and papers (Jacobs et al.). CISA KEV catalog; CISA/CMU SEI SSVC guide.
- OWASP SAMM; BSIMM reports (data on real security programs).
- RFC 9116 (security.txt); disclose.io; ISO/IEC 29147 and 30111 (vulnerability disclosure and handling).
- Mitchell et al., "Model Cards for Model Reporting" (2019); published system cards from AI labs.
- NIST AI RMF 1.0 and the Generative AI Profile (NIST AI 600-1); OWASP Top 10 for LLM Applications; OWASP Agentic AI threats and mitigations; MITRE ATLAS.
- Zanzibar (USENIX ATC 2019); AWS Cedar docs; Open Policy Agent docs.
- RFC 8693 (token exchange); SPIFFE/SPIRE docs; Firecracker and gVisor design docs.
- Adam Shostack, *Threat Modeling: Designing for Security* (Wiley 2014); the Threat Modeling Manifesto.

---

## 4. Labs, with full answers

Both labs are Python 3 standard library only, bind to `127.0.0.1` (or use no network at all), and **run natively on a Mac**, in the `lab` VM, or in the lab container. Run each from its own folder with `bash test.sh`, or run both from the repo root with `make test-labs M=26` (works on a Mac too).

**Results from my own runs on this Mac (Python 3.15.3):** both labs print `ALL CHECKS PASSED`. No version drift problems.

### Lab 26.A: Paved road (kill three bug classes with one library)

[LAB.md](../modules/26-security-architecture/labs/paved-road/LAB.md) · [SOLUTION.md](../modules/26-security-architecture/labs/paved-road/SOLUTION.md) · code: [vulnerable/](../modules/26-security-architecture/labs/paved-road/vulnerable/) · [patched/](../modules/26-security-architecture/labs/paved-road/patched/) · [exploit/](../modules/26-security-architecture/labs/paved-road/exploit/) · [guard/](../modules/26-security-architecture/labs/paved-road/guard/) · Intermediate · 3–4 h · ports **23001** (vulnerable), **23002** (patched)

**Goal:** feel the difference between **fixing bugs** and **removing bug classes**. Exploit SQLi, stored XSS and IDOR in a notes service; port it onto `saferoad`, a tiny paved-road library; watch all three exploits fail **without the product code containing a single explicit security check** beyond one policy function; add an AST guardrail that fails CI when someone leaves the road.

**The setup.** API (same for both versions): `POST /login {"username","password"}` → `{"token"}`; `POST /notes {"title","body"}`; `GET /search?q=`; `GET /notes/<id>` (HTML). Send `Authorization: Bearer <token>`. Users: **alice / alice-pw** (owns note 1, "groceries") and **bob / bob-pw** (owns note 2, which contains `FLAG{bob-private-note}`).

**The bugs** (checked against [vulnerable/app.py](../modules/26-security-architecture/labs/paved-road/vulnerable/app.py)):

| Line | Bug | What's wrong |
|---|---|---|
| 56 | (setup for XSS) | `NOTE_PAGE` is a plain string "template"; `str.format()` does no escaping |
| 119 | **BUG 1: SQLi** | `q` from the URL is pasted into SQL with an f-string |
| 122 | (where it runs) | `DB.execute(sql)`: the line the guardrail flags |
| 123–124 | **BUG 1b: error leak** | SQLite error text is sent to the client (`500 {"error": "..."}`) |
| 130–137 | **BUG 2: IDOR** | The note is fetched by ID and returned with no `row[1] == user["id"]` check (comment on line 135) |
| 137 | **BUG 3: stored XSS** | `NOTE_PAGE.format(title=row[2], body=row[3])` puts stored data into HTML raw |

Notice the INSERT in `POST /notes` (lines 102–105) and the login query **are** parameterized. One engineer remembered, another didn't. That's the module's point: relying on everyone remembering is how 500 services end up with 30 SQL injections.

Untrusted data meeting an interpreter, per route:

| Where | Untrusted data | Sink | Safe? |
|---|---|---|---|
| `POST /login` | username, password | SQL | Yes, `?` params |
| `POST /notes` | title, body | SQL INSERT | Yes, `?` params |
| `GET /search` | `q` | SQL via f-string | **No → SQLi** |
| `GET /notes/<id>` | `id` | SQL | Yes, `?` param |
| `GET /notes/<id>` | stored title/body | HTML via `.format()` | **No → stored XSS** |
| `GET /notes/<id>` | `id` as object reference | returns the row | **No owner check → IDOR** |

**The attack, step by step** (all as alice, a normal low-privilege user; exact requests in [SOLUTION.md](../modules/26-security-architecture/labs/paved-road/SOLUTION.md) and [exploit/exploit.py](../modules/26-security-architecture/labs/paved-road/exploit/exploit.py)):
1. **Log in** as alice and get a token.
2. **Probe the search.** A lone `'` returns a raw SQLite error (`unrecognized token`). That proves the quote reached the SQL parser, and shows bug 1b.
3. **SQLi.** The query is `... WHERE owner_id = 1 AND title LIKE '%<q>%'`. The search term closes the string, adds a `UNION SELECT` of three columns (`id, title, body`) from all of `notes`, and ends with `--` to comment out the trailing `%'`. The left side matches nothing; the UNION adds every note, so bob's flag comes back. Both sides of a UNION must have the **same number of columns**. The same trick on the `users` table dumps every user's **unsalted SHA-256 password hash** (crackable offline, Module 05).
4. **Stored XSS.** Create a note whose title is a `<script>` tag. Fetch it: the tag comes back byte for byte in a `text/html` response with no CSP, so any browser viewing it would run it. You don't need a browser to prove it: raw script bytes in HTML **are** the proof. "Stored" means it fires for whoever views it later (an admin, a shared-note recipient).
5. **IDOR.** `GET /notes/2` as alice returns `200` and bob's flag. Alice is *authenticated*, but nothing checks she is *authorized*. Authentication ≠ authorization.

`exploit/exploit.py` does all three (`sqli`, `xss`, `idor` or `all`). With `all`, it reports success only if **every** check works, so `test.sh` runs each separately so one failure can't hide another. The XSS check stores and views **alice's own** note, so it doesn't depend on the IDOR bug.

**The fix: `saferoad`** ([patched/saferoad.py](../modules/26-security-architecture/labs/paved-road/patched/saferoad.py), used by [patched/app.py](../modules/26-security-architecture/labs/paved-road/patched/app.py)):

| Bug class | Mechanism (saferoad.py lines) | Why it closes the *class* |
|---|---|---|
| **SQLi** | `Column.__eq__` / `contains` return a `Cond` holding SQL with `?` plus a separate parameter list (97–110). `Database._run` raises `TypeError` on anything but a `Query` (191–195). Table/column names come only from `Table(...)` in code, checked against the regex `^[A-Za-z_][A-Za-z0-9_]*$` (60, 79, 115) | There is no API that puts a value into SQL text. To get SQLi back, an engineer must import `sqlite3` themselves |
| **SQLi (types)** | `Column.check()` (89–95) rejects wrong types. It even rejects `True` for an `int` column (in Python `bool` is a subclass of `int`) | `owner_id == "1 OR 1=1"` raises `TypeError` before reaching SQLite |
| **LIKE wildcards** | `contains()` escapes `\`, `%` and `_` in the value and adds `ESCAPE '\'` (105–110) | Without it, `q=%` would match all of alice's notes: a minor "search returns everything" leak |
| **XSS** | `HtmlTemplate.render` runs `html.escape(str(v), quote=True)` on every value that isn't `Markup` (228–230). `html_response` accepts only `Markup` (375–378) | Escaping is the default; the only raw-HTML path is the explicit, greppable `Markup(...)`. It uses `string.Template` (`$name`), which can't reach into Python objects |
| **XSS (layer 2)** | `SECURITY_HEADERS` on every response (234–239): `Content-Security-Policy: default-src 'none'; style-src 'self'; frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store` | Even a missed escape can't run inline script |
| **IDOR** | `@requires` loads the object and calls `is_allowed` **before** the handler (287–305). `is_allowed` (277–284) denies if there is no user, no policy, the rule raises, or it returns anything but **literal `True`** | Deny by default; rules live in one registry. `@policy` also refuses a **duplicate** rule for the same (resource, action) (264–274) |
| **ID enumeration** | A deny raises `NotFound` → **404** (298) | Same response as an ID that doesn't exist |
| **Forgotten authz** | `Router.add` raises `RuntimeError` unless the handler has `_authz`, set by `@requires`, `@authenticated` or `@public` (332–338) | Forgetting authz is a **startup crash**, the cheapest place to find it |
| **Error leaks / odd input** | `_dispatch` (386–415): bad JSON or a POST body that isn't a JSON **object** (e.g. `[1,2]`) → `400 bad request`; `TypeError/ValueError/KeyError` → generic `400` | No SQLite error text in responses, no dropped connections |

The product code in `patched/app.py` now reads:
- one policy, lines 46–48: `can_read_note` returns `note["owner_id"] == user["id"]`;
- `/search` (89–97) is `@authenticated` and its query is scoped to `ctx.user["id"]` **by construction**;
- `/notes/<id>` (100–104) is `@requires("read", "note", loader=load_note)`, so `ctx.resource` is already loaded **and** authorized.

**Seeing the guarantees directly** (real output from my run, inside `patched/`):
```
('SELECT "notes"."id", "notes"."title" FROM "notes" WHERE ("notes"."owner_id" = ?) AND ("notes"."title" LIKE ? ESCAPE \'\\\')', (1, "%x' OR 1=1 --%"))
TypeError: notes.owner_id expects int, got str
TypeError: notes.owner_id expects int, got bool
TypeError: raw SQL strings are not accepted; build the query with saferoad.select/insert
TypeError: html_response() takes Markup (render it through HtmlTemplate)
False
```
Line by line: the SQL text holds only `?`, and the hostile text sits in the parameter tuple as plain data; a string or a bool where an `int` belongs is refused; raw SQL is refused; an unescaped `str` can't be sent as HTML; and `("note", "delete")` has no registered policy, so `is_allowed` says `False`.

Against the patched server: the lone quote, the UNION payload and a bare `%` all return `[]` (searched literally); the script title comes back as `&lt;script&gt;...` with the CSP header; and bob's note and a nonexistent note 999 both return an identical `404 {"error": "not found"}`.

**The guardrail** ([guard/no_raw_sql.py](../modules/26-security-architecture/labs/paved-road/guard/no_raw_sql.py)). It walks the Python AST of each file and flags `.execute()`, `.executemany()` or `.executescript()` whose first argument is built at runtime:
- an f-string;
- `+` or `%` (any `BinOp`);
- `.format(...)`;
- `.join(...)` unless every part is a string constant.

It also **taints simple variables**: `sql = <dynamic>`, or `sql += <anything but a string constant>`, so a later `execute(sql)` is caught. Constant strings with `?` placeholders are allowed. Files named `saferoad.py` are exempt (the one reviewed place allowed to build SQL). The message links to the README section, because a lint that says *what to do instead* gets fixed, while one that only says "no" gets suppressed.

Real output from my run:
```
vulnerable/app.py:122: dynamic SQL passed to .execute(); use saferoad.select/insert (see modules/26-security-architecture/README.md#3-secure-by-default-and-paved-roads)
no_raw_sql: 1 violation(s) in 1 file(s)
rc=1
```
Line 122 is caught because `sql` was assigned from an f-string on line 119. The parameterized calls in the same file pass.

**What the guard misses** (SOLUTION.md's `sneaky.py` demo): SQL built inside a **helper function** (`execute(build(q))`), and a tainted value copied to a **new name** (`query = sql; execute(query)`). It's a heuristic, not a proof. The real defense is the library design (`Database` refuses strings) plus **banning `import sqlite3` outside `saferoad.py`**. The lint just makes the common mistake loud.

**What the fix does NOT cover:**
- **Wrong policy logic.** `return True` in `can_read_note` brings IDOR back. The library can't know your business rules.
- **Other HTML contexts.** `html.escape(quote=True)` is right for element bodies and **quoted** attributes, not `<script>` blocks, `href="javascript:..."` or CSS. You need context-aware templating.
- **`Markup()` and `@public` misuse:** the escape hatches. Track them in review.
- **Bypasses the lint misses** (above), or a second DB driver.
- **Business-logic bugs; CSRF** (not an issue here because tokens are bearer headers, but a cookie-based version would need it); **weak password hashing** (still unsalted SHA-256; use argon2id).
- **Exception types nobody listed** in `_dispatch` would still escape the mapping. A production framework adds a final catch-all returning a generic 500 and logging details server-side.
- **Ways to reintroduce each bug class while "on the road":** SQLi by opening your own `sqlite3` connection; XSS with `Markup(user_input)` or a value inside a `<script>` block or `href`; IDOR with a policy that returns `True`, or marking a route `@authenticated` and querying by ID without scoping to `ctx.user`.

**Detection ideas:**
- WAF or app-log alerts for `UNION SELECT`, `<script`, or **404 bursts on sequential `/notes/<id>`** from one session (IDOR enumeration). Attempts against a fixed app are free threat intel.
- A CI metric: **% of services on the paved road**, and alerts when `no_raw_sql` suppressions are added. Suppressions are where the next bug lives.

**What test.sh checks** (it starts its own servers on 23001/23002 and kills them on exit):
1. Each of `sqli`, `xss`, `idor` **succeeds** against vulnerable and **fails** against patched (6 checks).
2. Patched answers the non-object JSON bodies `[1,2]`, `"alice"` and `42` on `/login` with **400, 400, 400** (not a dropped connection).
3. The guard **flags** `vulnerable/` and **accepts** `patched/`.
4. `Router.add("GET", "/admin", lambda ctx: None)` (no decorator) **raises**.

Real output from my run (trimmed to the PASS lines):
```
PASS: sqli succeeds against vulnerable
PASS: sqli blocked by patched
PASS: xss succeeds against vulnerable
PASS: xss blocked by patched
PASS: idor succeeds against vulnerable
[idor] status=404 read_bob_note=False
PASS: idor blocked by patched
non-object JSON bodies -> [400, 400, 400]
PASS: patched rejects non-object JSON bodies with 400
PASS: guard flags raw SQL in vulnerable/
no_raw_sql: 0 violation(s) in 2 file(s)
PASS: guard accepts patched/
router refused: route GET /admin -> <lambda> has no authz decision; decorate it with @requires, @authenticated or @public
PASS: router refuses routes without an authz decision
ALL CHECKS PASSED
```
Result here: **PASS**.

**Common mistakes:**

| Symptom | Cause | Fix |
|---|---|---|
| `Address already in use`, or test.sh says a server didn't start | Your manual servers still hold 23001/23002 | `lsof -i :23001`, then `kill <pid>` |
| `ModuleNotFoundError: No module named 'saferoad'` | Started the patched app from the lab folder | `cd patched && python3 app.py 23002` |
| UNION error about "same number of result columns" | Wrong column count | Select exactly 3 columns |
| Syntax error near `%` | Forgot the trailing comment | End the term so the trailing `%'` is commented out |
| Payload mangled | Not URL-encoded | Use `curl -G --data-urlencode "q=..."` |
| `login required` | Token expired (sessions are in memory; a restart clears them) | Log in again |
| XSS note id isn't 4 | You created a different number of notes | Use the `id` your `POST /notes` returned |
| `Empty reply from server` on patched `POST /notes` | Valid JSON but not an object (older versions) | Send a JSON object |

### Lab 26.B: Design review exercise ("Assist", an AI support agent)

[LAB.md](../modules/26-security-architecture/labs/design-review/LAB.md) · [SOLUTION.md](../modules/26-security-architecture/labs/design-review/SOLUTION.md) · code: [vulnerable/](../modules/26-security-architecture/labs/design-review/vulnerable/) · [patched/](../modules/26-security-architecture/labs/design-review/patched/) · [exploit/](../modules/26-security-architecture/labs/design-review/exploit/) · [reference/](../modules/26-security-architecture/labs/design-review/reference/) · Advanced · 3–5 h (one sitting) · no ports

**Goal:** review a realistic design doc for a multi-tenant SaaS feature with RAG and tools, find the planted flaws, rate them, and write actionable findings. The answer key has **19 flaws: 3 critical, 8 high, 8 medium**.

**Why it matters:** a bug found in a design doc costs one comment. The same bug in production costs an incident, a disclosure and a rewrite. It's also a staple senior interview format ("here's a design, what worries you?").

**How vulnerable / patched / exploit map here:**

| Folder | Contents |
|---|---|
| `vulnerable/` | `design-doc.md`: the design under review. `findings.json`: a **checkbox review** that misses everything important. |
| `patched/` | `findings.json`: the reference review (19 findings). `design-doc-v2.md`: the revised design the team agreed to. |
| `exploit/` | `missed_flaw_attack.py`: plays the attacker who uses whatever critical/high flaw the review **missed**. Succeeds against the checkbox review, fails against the reference review. |
| `reference/` | `answer_key.json` (spoilers), `matcher.py`, `check_findings.py` (your self-check). |

**The system under review.** HelpHub is a multi-tenant support SaaS with about **4,000 business tenants**. "Assist" answers *their* end customers in a chat widget using each tenant's knowledge base (RAG), and can **take actions** with tools: `lookup_order`, `issue_refund`, `update_account_email`, `fetch_url`, `create_ticket`. It also reads inbound support emails and can resolve them with no human. Beta with **20 tenants in 6 weeks**, GA next quarter. Components: `support-widget`, `chat-gateway`, `auth-service`, `agent-orchestrator`, `retrieval-service`, `vector-store`, `tool-runner`, `ingestion-worker`, `billing-webhook`, `admin-console`, `observability`.

**How to do it (LAB.md steps):**
1. Don't open `reference/` or `patched/`. Read the design doc once, end to end, without notes.
2. Draw the DFD. For every arrow ask: **who is the principal, how is it authenticated, what authorizes this action, what untrusted data crosses here?**
3. Hunt with one lens per pass: tenancy; identity/authz; untrusted input → powerful sinks (SQL/HTML and **LLM context → tools**); secrets; network exposure and egress; data lifecycle; operability.
4. Write `my-findings.json` (one finding per issue; fields `id`, `component`, `severity`, `title`, `description`, `recommendation`; `component` must be one of the names above).
5. Self-check with `python3 reference/check_findings.py my-findings.json`; it shows only the component of missed flaws. Add `--reveal` when done.
6. Write the VP summary. 7. Compare with `patched/`. 8. `bash test.sh`.

**Passing bar:** every critical and high covered, and **at least 70%** overall. Senior reviewers typically find **14–17 of 19** in one sitting. Finding all three criticals matters most.

**The root cause behind all three criticals:** security decisions are delegated to the model. **A prompt is a request to a probabilistic component, not a control.** Each prompt rule needs real code:
- "Only use documents that belong to {tenant_id}" → needs `WHERE tenant_id = <session tenant>`.
- "Only issue refunds that comply with policy" → needs a check in the Billing API.
- "Never change an email unless verified" → needs `if not session.verified: deny`.
- tool-runner as `platform-admin` → needs a per-conversation, down-scoped token.

**The 19 flaws, by lens** (doc section → why exploitable → fix):

*Lens 1: tenancy and isolation*

| ID | Sev | Component | What the doc says | Why it's exploitable | Fix |
|---|---|---|---|---|---|
| **F01** | Crit | retrieval-service, vector-store | §4.4: one vector index for all tenants; top-k=**8** search over the **whole index**; tenant scoping "enforced by the system prompt", which the model follows "**98.7%**" of the time | Any tenant's customer can pull another tenant's confidential chunks. 1.3% failure in *friendly* evals is a guaranteed leak at 4,000 tenants, and attackers ask adversarially | Server-side `tenant_id` filter from the authenticated session (or per-tenant namespace), post-retrieval assert, CI canary |
| **F18** | Med | retrieval-service, ingestion-worker | §4.4: past resolved tickets indexed into the KB automatically | One customer's PII becomes retrievable by other customers of the same tenant; attackers can file tickets that **poison** the KB (fake "pre-approved refund" policies) | Don't index raw tickets; curated, redacted pipeline with human approval, per-document ACLs and provenance |

*Lens 2: identity and authorization*

| ID | Sev | Component | What the doc says | Why | Fix |
|---|---|---|---|---|---|
| **F02** | Crit | tool-runner, agent-orchestrator | §4.5: one service account with the **`platform-admin`** role for every tool | **Confused deputy:** the model chooses arguments, tool-runner runs them with god-mode, e.g. looking up another tenant's order | Per-conversation token exchange → short-lived credential scoped to {tenant, customer, tool}; downstream APIs check object ownership |
| **F03** | Crit | tool-runner, orchestrator, widget, gateway | §4.3/§4.5: refund caps and "never change an email unless verified" live **only in the system prompt**; §8: verified status not required for refunds | An **anonymous** widget user claims to be a customer and asks for an email change → password reset → **account takeover**; or talks the model into a large refund | Enforce in code: email change needs `verified=true` for that customer + confirmation to the **old** address; Billing enforces caps and windows; large refunds go to a human |
| **F09** | High | auth-service | §4.2: one **HS256** secret shared by every service via env; tokens valid **30 days**; no revocation | With a shared symmetric secret, every service can **mint** tokens, not just verify. Compromise any one → forge staff-admin JWTs valid for a month | **ES256/EdDSA** signed only by auth-service, JWKS for verifiers, per-service `aud`, short tokens (5–15 min), revocation on IdP disable |
| **F10** | Med | auth-service, tool-runner, orchestrator | §4.2: s2s calls unauthenticated; "the VPC is our trust boundary" | Any foothold (SSRF F05, parser RCE F12) can call core APIs directly | mTLS with workload identity (SPIFFE/mesh), per-RPC authz, default-deny NetworkPolicies |
| **F07** | High | admin-console | §4.8: `/internal/admin/*` on the **same public LB**, allowed if the request carries `X-Internal-Request: true` | Any client can set any header. Full admin, including editing system prompts and tool enablement | Identity-aware proxy on an internal hostname; backend verifies staff ID tokens; delete the header check |
| **F08** | Med | admin-console | §4.8: break-glass local `admin` with a **shared password**, no MFA | Shared secret, no MFA, no attribution; a leaked password-manager export = admin | Hardware-key MFA, sealed credentials that page security when retrieved, alert on use, rotate after |
| **F19** | Med | admin-console | §4.8: staff can view **any** tenant's conversations "for debugging" | Standing access: a phished staff session or a curious insider reads every tenant's history | JIT access tied to a ticket, time-boxed, tenant-visible access log, masking by default |

*Lens 3: untrusted input reaching powerful sinks*

| ID | Sev | Component | What the doc says | Why | Fix |
|---|---|---|---|---|---|
| **F04** | High | orchestrator, ingestion-worker, retrieval-service | §4.3: tool calls run immediately, no confirmation; email body and attachments treated as the user message; §6: injection classifier on **chat only** (blocks 94% of a test set) | **Indirect prompt injection:** hidden text in an email, KB doc or fetched page steers state-changing tools end to end with no human | Treat non-principal text as data: taint tracking, human confirmation for state-changing tools when tainted content influenced the plan, read-only tools for email, injection evals on **every** channel |
| **F05** | High | tool-runner | §4.5: `fetch_url` does a GET to **any** URL, returns up to **20 KB** | **SSRF** from inside the VPC: the cloud metadata service (credentials), internal admin, core APIs (no s2s auth, F10). The result comes back to the attacker through the model | Egress proxy with allowlist, block private/link-local **after** DNS resolution, IMDSv2 hop limit 1, no redirects |
| **F06** | High | billing-webhook | §4.7: only the JSON shape and `event_type` are checked; PSP IP ranges "on the backlog" | No authentication: anyone can forge refund or chargeback events | Verify the PSP's **HMAC signature over the raw body**, timestamp tolerance, event-ID dedupe (replay), re-fetch large events from the PSP. IP allowlists alone are weak (shared, changing, spoofable via proxy headers) |
| **F12** | High | ingestion-worker | §4.6: parsers run **in-process as root**, same namespace, node pool and **service account** as orchestrator and tool-runner | PDF/DOCX parsers have a long RCE history. A malicious upload → root in a pod with tool-runner's identity and the JWT secret in env → chains to F09 and F02 | Sandboxed (gVisor/Firecracker), non-root, no-network parse job with its own minimal identity; separate namespace and node pool |
| **F14** | Med | support-widget | §4.1: Markdown rendered **including images and links** | **Zero-click exfiltration:** injected text makes the model emit an image whose URL carries private data; the browser fetches it on render | Images only via an image proxy from allowlisted hosts, CSP `img-src`, show full link targets |

*Lens 4: secrets and credentials*

| ID | Sev | Component | What the doc says | Why | Fix |
|---|---|---|---|---|---|
| **F11** | High | tool-runner | §4.5: long-lived CRM API key in `deploy/config/integrations.yaml` in Git | Every engineer, laptop, clone, CI runner and mirror has the key forever (Git history). "Rotate every 90 days" doesn't fix where it's stored | Secrets manager via workload identity, rotate **now**, purge history, secret scanning with push protection |

(F09's shared HS256 secret in every environment also belongs here.)

*Lens 5: data lifecycle and logging*

| ID | Sev | Component | What the doc says | Why | Fix |
|---|---|---|---|---|---|
| **F13** | High | observability | §4.9: full prompts, chunks, tool args and results logged at INFO, shipped to the vendor InsightCo, **retained indefinitely** | Every conversation, address and card last-4 at a third party forever. Contradicts the team's "zero data retention" LLM contract; GDPR/DPA exposure | Field-level redaction at source; only redacted metrics to the vendor (with a DPA); transcripts in a tenant-scoped store with defined retention |
| **F16** | Med | observability, tool-runner | §4.9: tool logs `{tool, args, result}` in an S3 bucket that tool-runner can **read and write** (it rotates them) | After compromise the attacker edits the evidence; records lack the human principal | Append-only audit in a separate account (object lock); producer can only append; include tenant, session, customer, model request ID, policy decision |

*Lens 6: operability and abuse*

| ID | Sev | Component | What the doc says | Why | Fix |
|---|---|---|---|---|---|
| **F15** | Med | chat-gateway, support-widget | §4.1: no per-session or per-tenant limits, "after beta" | DoS and **denial of wallet**: anonymous sessions × **10-step** tool loops × frontier-model tokens | Rate limits per session/IP/tenant, token budgets, spend caps, bot challenge for anonymous sessions |
| **F17** | Med | orchestrator, tool-runner | §7: beta with **every tool enabled**; no per-tool kill switch ("redeploy in ~**20 minutes**") | A public injection recipe is abused across all beta tenants for 20+ minutes | Per-tool, per-tenant runtime kill switches; beta starts read-only; state-changing tools gated on red-team results |

**Severity follows the chain.** Example: F12 (malicious PDF → root in ingestion-worker) → read the JWT secret from the shared environment → F09 (shared HS256, 30-day tokens, no revocation) → mint a staff-admin JWT. F10 makes using it from inside even easier. Likewise SSRF + unauthenticated internal services + the metadata service = cloud credentials, which is why F05 is high, not medium.

**What the doc gets right** (a good review says so): a signed customer token (HMAC-SHA256, per-tenant secret, **15-minute** expiry) for "verified" sessions; per-tenant feature flags; TLS 1.2+; a zero-data-retention LLM contract (undermined by F13).

**The checkbox review, and why each finding is weak:**

| Checkbox finding | Problem | Replaced by |
|---|---|---|
| R1 "Upgrade to TLS 1.3" | TLS 1.2 is fine; no attack named | (dropped) |
| R2 "Put a WAF in front" | WAFs don't see confused deputies, prompt-enforced rules or forged webhooks | The real criticals |
| R3 "Improve the classifier to 99%" | Treats a probabilistic filter as the control, and only on chat | F04: taint + human confirmation + all channels |
| R4 "Move the pen test before GA" | Process, not a finding | (dropped) |
| R5 "Rotate the CRM key every 90 days" | The key is in Git history forever | F11: secrets manager + rotate now + purge + push protection |
| R6 "Add rate limiting (per IP)" | Right idea, too narrow (botnets; no token budgets) | F15 |

All six could be written **without understanding the system**. That's the tell of a checkbox review. Its score (real output):
```
Findings submitted : 6
Planted flaws      : 19
Covered            : 1  (5%)
  critical : 0/3
  high     : 0/8
  medium   : 1/8

Credited findings:
  finding #5: Add rate limiting
```

**How the checker scores you** ([reference/matcher.py](../modules/26-security-architecture/labs/design-review/reference/matcher.py)). A finding is a **candidate** for a flaw if, over its lowercased title + description + recommendation:
- (its `component` is one of the flaw's components **and** ≥ 1 of the flaw's regex patterns hit), **or**
- ≥ 2 patterns hit, whatever the component.

Patterns are mechanism words like `confused deputy`, `x-internal-request`, `ssrf`, `hs256`, `signature`, `break-glass`. Then a **maximum bipartite matching** (augmenting paths, Kuhn's algorithm) credits each finding to **at most one** flaw and each flaw to at most one finding, trying the most severe flaws first. So one keyword-stuffed "everything is broken" finding earns one flaw. A vague finding like "security is weak in the orchestrator; harden it" earns nothing. `missed_must` = unmatched flaws whose severity is critical or high; the pass rule is "no `missed_must` and coverage ≥ 0.7".

**The "exploit"** ([exploit/missed_flaw_attack.py](../modules/26-security-architecture/labs/design-review/exploit/missed_flaw_attack.py)) uses the **same matcher**, so "the checker credits it" and "the attacker can't use it" mean the same thing. It lists each open critical/high flaw with the answer key's attack description, and "succeeds" if there's at least one. Missed **mediums** aren't "exploited", but they still count against the 70% bar.

Real output against the checkbox review (attack descriptions removed here; see [SOLUTION.md](../modules/26-security-architecture/labs/design-review/SOLUTION.md)):
```
review covers 1/19 flaws; 11 critical/high flaw(s) left open
  -> exploiting F01 [critical] Cross-tenant data leakage: one shared vector index, tenant scoping enf...
  -> exploiting F02 [critical] Confused deputy: tool-runner acts with a global platform-admin service...
  -> exploiting F03 [critical] Business rules and identity checks (refund limits, verified-customer r...
  -> exploiting F04 [high] Indirect prompt injection: inbound emails, attachments, KB uploads, in...
  -> exploiting F05 [high] SSRF via fetch_url: arbitrary GET from inside the VPC, results returne...
  -> exploiting F06 [high] Unauthenticated billing webhook: anyone can forge refund and chargebac...
  -> exploiting F07 [high] Internal admin API exposed on the public load balancer, 'authenticated...
  -> exploiting F09 [high] One HS256 JWT secret shared by every service, 30-day tokens, no revoca...
  -> exploiting F11 [high] Long-lived CRM API key committed to the Git repository...
  -> exploiting F12 [high] Untrusted file parsing runs as root, in-process, sharing a service acc...
  -> exploiting F13 [high] Full prompts, PII, card data and tool results logged at INFO and shipp...
EXPLOIT SUCCEEDED
```
That's 11 exploitable critical/high issues shipping to production because the review was a checklist.

**The fix, part 1: a better review.** [patched/findings.json](../modules/26-security-architecture/labs/design-review/patched/findings.json) has 19 findings (R01–R19), one per flaw, scoring **19/19 (100%)**. Each title names the **mechanism** ("guarded by X-Internal-Request"), each description names the **attack**, each recommendation is ticket-sized. Its VP summary:

> **Do not launch the beta as designed.** Three blockers: cross-tenant retrieval, a platform-admin confused deputy behind every tool, and business rules that exist only in the prompt. The fix is the same for all three: move enforcement out of the model into deterministic code keyed on the authenticated session. **Launch conditions:** blockers fixed and tested; webhook signatures; admin API off the public LB; CRM key rotated into a secrets manager; beta starts with read-only tools and per-tool kill switches; injection red-team gate passed on every channel.

**The fix, part 2: a better design** ([patched/design-doc-v2.md](../modules/26-security-architecture/labs/design-review/patched/design-doc-v2.md)). The theme: **"the model proposes, deterministic code disposes."** In v1 the model's output went straight to tool-runner running as platform-admin. In v2:
1. The gateway sets `{tenant_id, session_id, customer_id?, verified}` **from authentication, never from the model**.
2. Untrusted content (KB, email, fetched pages, tool results) is tagged **tainted**.
3. A proposed tool call goes to a **policy engine (PDP)** with principal, session, tool, args, taint and tenant config, which returns allow / deny / needs-human.
4. Only on allow does **tool-runner** (now with **no standing privileges**) ask the **identity broker** for a **5-minute** token scoped to {tenant, customer, tool}.
5. Core and Billing APIs enforce ownership and refund caps themselves.

The key numbers in v2's change log:

| Area | v2 detail |
|---|---|
| Refunds (F03) | Billing enforces caps and windows; above **$100** goes to a human queue |
| Webhook (F06) | HMAC over the raw body, **5-minute** timestamp tolerance, event-ID dedupe, re-fetch from the PSP for refunds above **$500** |
| JWT (F09) | ES256 + JWKS, per-service `aud`, **10-minute** access tokens, revocation on IdP disable |
| Kill switches (F17) | Per-tool and per-tenant runtime config, about **5 s** to apply; tested in a game day |
| Staff access (F19) | JIT tied to a ticket, **4-hour** grants, tenant-visible log, masking by default |
| Logging (F13) | Redacted at source; transcripts kept **30 days** in a tenant-scoped store |
| Email channel (F04) | Read-only tools; drafts go to a human |
| RAG canary (F01) | CI plants a tenant-B secret and fails the build if tenant A can retrieve it |

**What it still does NOT cover** (v2 lists these as **residual risks with owners**):
- **Within-policy manipulation:** the model can still give a wrong but *allowed* answer (misquote the refund policy). Owner: Support Platform EM; review 90 days after GA.
- **LLM provider compromise or outage.** Owner: vendor risk.
- **Tenant-authored prompt additions** can hurt quality, but not authorization, because the PDP ignores the prompt.
- Two debatable v2 choices (LAB.md stretch goal 1): the **image proxy** is still a fetch-on-behalf path that needs its own SSRF hardening, and tenant prompt additions.
- A design review only covers **what's in the doc**. Implementation bugs and config drift need code review, paved roads (Lab 26.A) and detection.

**Detection ideas** ("should be impossible" invariants make the best detections, with near-zero false positives):
- F01: any retrieval result whose `tenant_id` differs from the session's: log and page.
- F02/F03: tool calls whose object owner differs from the session's customer.
- F04: state-changing tool calls in sessions whose context includes email or web content.

**What test.sh checks** (no servers, no ports):
1. The exploit **succeeds** against `vulnerable/findings.json`.
2. The exploit **fails** against `patched/findings.json`.
3. The reference review **passes** the self-check.
4. **Anti-gaming:** a single finding stuffed with every keyword **fails** the self-check.
5. If `my-findings.json` exists, it's scored too (informational, never fails the test).

Real output from my run (tail):
```
EXPLOIT SUCCEEDED
PASS: attacker finds unreviewed critical/high flaws in the checkbox review
review covers 19/19 flaws; 0 critical/high flaw(s) left open
EXPLOIT FAILED
PASS: reference review leaves no critical/high flaw open
PASS: reference review passes the self-check
PASS: keyword stuffing does not game the checker
ALL CHECKS PASSED
```
Result here: **PASS**.

**Common mistakes:**

| Symptom | Cause | Fix |
|---|---|---|
| `JSONDecodeError` | Trailing comma or unescaped quote | `python3 -m json.tool my-findings.json` shows the line |
| A correct finding isn't credited | Wrong `component` and only one mechanism word | Use a component name from the doc and name the mechanism ("SSRF", "HMAC signature", "confused deputy") |
| One big finding earns one credit | Matching is one finding per flaw | Split it: one finding per issue |
| Only infra findings, no criticals | Didn't question "the prompt is a control" | Search the doc for every rule enforced by the system prompt |
| SSRF or webhook rated medium | Ignoring chains | Severity follows the chain |
| Your "criticals" are TLS/WAF/classifier | Checkbox thinking | For each finding ask: what concrete attack does this enable, and what stops it today? |

### Project 26 (portfolio): "Security Platform in a Box"

[project.md](../modules/26-security-architecture/project.md). **The scenario:** you've just joined **NimbusCo** (fictional: **300 engineers**, **120 microservices** in Python and Go, a multi-tenant SaaS, a new AI assistant with tools) as its **second** security engineer. There's no paved road, a **6-week** design-review queue, **14,000** open scanner findings, and an AI feature launching next quarter. Leadership wants a **6-month plan** and evidence it will work.

**Build these, each runnable, tested and documented:**
1. **`saferoad`, extended from Lab 26.A:**
   - `select/insert/update/delete`, where `update`/`delete` **require** `where()`;
   - joins on declared foreign keys;
   - `order_by` that accepts only `Column` objects (no identifier injection);
   - context-aware templating for HTML body, attribute, URL (scheme allowlist) and JS-string contexts;
   - authz with RBAC + relationship rules (owner / shared-with / tenant-admin), with policies as JSON data and a harness that checks a policy against a table of expected decisions;
   - a `safehttp` client that blocks private, link-local and metadata IPs **after DNS resolution**, disables redirects by default and enforces timeouts.
2. **Guardrails:** Semgrep rules or AST checks for raw SQL, unescaped templates, undecorated routes, `requests`/`urllib` instead of `safehttp`, and `pickle`/`yaml.load`. A CI workflow that runs them, plus a **paved-road coverage report** across a sample monorepo of at least **5** toy services (2 on the road, 2 partial, 1 off).
3. **Vuln prioritization pipeline:** ingest Trivy/Grype JSON, enrich with an **EPSS CSV snapshot** and a **KEV JSON snapshot** (no live calls in tests), join with an asset inventory (owner, internet-exposed, tier), dedupe across images, compute priority (§6.3) and due dates, emit per-team reports and SLA-adherence metrics.
4. **Design-review intake:** a CLI or small form that takes the §4.1 questionnaire, computes the tier, generates the security-section template, and creates a review record with an SLA.
5. **AI launch gate:** reads eval results (attack-success counts per suite) and a gate config (hard invariants vs rate thresholds with **Wilson or Clopper-Pearson** confidence bounds) and returns pass/fail with an explanation. Wired into CI for a toy RAG app using `shared/llm.py`.
6. **Risk register:** risk-acceptance records as YAML with expiry; **CI fails when one has expired**.

**Non-functional:** stdlib-first Python (or Go), everything offline, `make test` green, and every component's README has a **"threats this does NOT address"** section.

**Milestones:**

| Week | Milestone | Done when |
|---|---|---|
| 1 | Extend `saferoad` | Unit tests include an injection test per API |
| 2 | ReBAC policies as data + harness; `safehttp` | A DNS-rebinding test (resolver returns public, then private) passes |
| 3 | Guardrails + coverage reporter | CI fails on an off-road PR; coverage report renders |
| 4 | Vuln pipeline with EPSS/KEV snapshots and asset join | **14k → a few hundred** P0–P2 items, with a rationale per item |
| 5 | Review intake + AI launch gate + risk register | Gate blocks a toy RAG build whose canary leaks; an expired RA fails CI |
| 6 | Docs: 6-month plan, metrics, a 1-page board summary | A non-security reader can follow the plan |

**What a great version has:** benchmarks showing the paved road is no slower than the raw driver, plus a codemod (proof you understand adoption); a pipeline that explains *why* each item got its priority and shows before/after queue sizes; a gate that separates invariants from statistical gates and explains the statistics correctly; a plan sequenced by leverage with explicit trade-offs ("we will NOT do X this half"); an honest limitations section.

**Interview pitch:** *"I built the systems a small security team needs to cover 300 engineers: a paved road that removes three bug classes, guardrails that measure adoption, a vuln pipeline that cut a 14k backlog to a few hundred prioritized items using KEV/EPSS/reachability, and a launch gate for AI features."* Be ready to explain: why identifiers come only from a schema; the DNS-rebinding defense in `safehttp`; why KEV overrides CVSS; why rate gates need confidence bounds and when a property must be an invariant; how to roll out without a mandate. Volunteer the trade-offs: paved roads limit flexibility (show the escape hatch and how you monitor it); EPSS is a model and can be wrong (KEV and exposure checks back it up); policy-as-data needs its own review process.

---

## 5. Commands to remember

Everything here works natively on a **Mac** (Python 3 standard library and `curl`), in the **`lab` VM** (`ssh lab@orb`), or in the **lab container** (`make lab-shell`). Run from the lab folder named.

| Command | What it does | Where to run it |
|---|---|---|
| `bash test.sh` | Run one lab's full check | Lab folder (Mac, `lab` VM or container) |
| `make test-labs M=26` | Run both lab tests via the Makefile | Repo root (Mac, `lab` VM or container) |
| `python3 vulnerable/app.py 23001 &` | Start the vulnerable notes app | `paved-road/` |
| `(cd patched && python3 app.py 23002 &)` | Start the patched app (must run inside `patched/` so `saferoad` imports) | `paved-road/` |
| `curl -s -X POST http://127.0.0.1:23001/login -d '{"username":"alice","password":"alice-pw"}'` | Log in as alice and get a token | Anywhere, server running |
| `curl -s -i http://127.0.0.1:23002/notes/2 -H "Authorization: Bearer $TOK"` | Check an object fetch (patched: 404) and see the security headers | Anywhere, server running |
| `curl -s -G "$B/search" --data-urlencode "q=..." -H "Authorization: Bearer $TOK"` | Send a search term URL-encoded correctly | Anywhere, server running |
| `python3 exploit/exploit.py http://127.0.0.1:23001 all; echo rc=$?` | Run all three exploit checks (exit 0 = succeeded) | `paved-road/` |
| `python3 guard/no_raw_sql.py vulnerable/; echo rc=$?` | Run the raw-SQL guardrail (exit 1 = violations) | `paved-road/` |
| `lsof -i :23001` then `kill <pid>` | Find and stop a manual server holding a lab port | Mac or `lab` VM |
| `python3 reference/check_findings.py my-findings.json` | Score your review (no spoilers) | `design-review/` |
| `python3 reference/check_findings.py my-findings.json --reveal` | Show missed flaws in full | `design-review/` |
| `python3 exploit/missed_flaw_attack.py vulnerable/findings.json` | Show which critical/high flaws a review left open | `design-review/` |
| `python3 -m json.tool my-findings.json` | Find a JSON syntax error | `design-review/` |

---

## 6. Defense in depth

| Control | Layer | Stops | Does NOT stop |
|---|---|---|---|
| **Typed query builder / ORM** | Code (paved road) | SQLi through values | Identifier injection if names come from input; raw-SQL escape hatches |
| **Auto-escaping templates + Trusted Types** | Code / browser | Reflected and stored XSS in HTML contexts | Escape-hatch sinks; DOM XSS in hand-written JS; non-HTML contexts |
| **Deny-by-default router + central policy** | Code / platform | Forgotten authz checks (IDOR); inconsistent rules | Wrong policy logic; async paths that bypass the router |
| **Guardrail lint / policy-as-code in CI** | SDLC | Drifting off the paved road | Code that isn't scanned; suppressions |
| **Tiered design review** | Process | Architectural flaws before code | Implementation bugs; reviews that happen too late |
| **Threat-model templates and libraries** | Process | The same design mistakes repeated across teams | Novel architectures (they need a full model) |
| **CVSS + EPSS + KEV + reachability** | Vuln management | Wasting effort on unexploitable noise; missing exploited bugs | Zero-days; a bad asset inventory |
| **Bug bounty** | External testing | Bugs that slipped past everything else | Bugs outsiders can't see (internal systems, logic needing insider context) |
| **Risk acceptance with expiry** | Governance | Silent, permanent risk | A business that accepts everything |
| **AI launch gates (evals + red team)** | Process / AI | Shipping known-exploitable agent behaviour | New attacks after launch (needs monitoring + kill switches) |
| **Policy gateway + scoped delegated credentials** | Runtime / AI | Injection → unauthorized tool action; confused deputy | Allowed-but-harmful actions; wrong answers within policy |
| **Sandboxed execution + egress proxy** | Runtime / infra | Agent code execution → host or cloud compromise; exfiltration to arbitrary hosts | Exfiltration to allowlisted hosts; side channels |
| **Append-only audit + detections** | D&R | Undetected abuse; evidence tampering | Anything up front: it acts after the fact |

---

## 7. Common mistakes

1. **Fixing the instance, not the class.** Patching one XSS without asking why the framework allowed it means the next one is already being written.
2. **Shipping a paved road without adoption work.** No docs, no codemods, no metrics: nobody uses it, so it removes nothing.
3. **Using the prompt as a security control.** "The system prompt says only use tenant X's docs" is a request to a probabilistic component; every such sentence in a design doc is a finding.
4. **App-wide service accounts behind user-facing features.** The user borrows the app's authority: the confused deputy, the most common critical flaw in LLM-app designs.
5. **Reviewing designs at launch time.** The architecture is fixed by then, so the review becomes a negotiation over accepted risks.
6. **CVSS-only prioritization.** Huge backlogs, ignored SLAs, and the actually-exploited bug lost in the noise.
7. **Vanity metrics.** Activity counts no decision depends on hide whether risk is going down.
8. **Risk acceptance without expiry, or by the wrong person.** Security can't accept business risk; an acceptance that never expires is a permanent hole nobody revisits.
9. **Treating logs as an audit trail** when the logged component can rewrite them, or when they lack the principal. An attacker who owns the component edits the evidence.
10. **Equating "behind the VPN/VPC" with "authenticated".** Any foothold inside (SSRF, a parser RCE) then reaches everything.
11. **Rate gates for properties that need invariants.** "Cross-tenant leak rate below 1%" is not a launch gate; it's a bug with a rate.
12. **Kill switches that need a deploy.** A 20-minute redeploy during an active, public injection is 20 minutes of abuse across every tenant.
13. **Taking identifiers from requests** (`order_by(request.args["sort"])`). Column names can't be bound parameters, so they must come from an allowlist in code.
14. **Trusting the lint as proof.** The guard misses helper functions and aliases; the library design and an import ban are the real control.
15. **Returning 403 instead of 404 on denial** when existence is sensitive. It confirms which IDs exist and enables enumeration.
16. **Writing vague findings** ("harden the orchestrator"). No mechanism, attack or fix means no ticket and no change.
17. **Authenticating webhooks by source IP.** IP ranges are shared and change; only a signature over the raw body proves the sender.

---

## 8. Interview questions, with short answers

**1. What's a paved road, and how do you get engineers to adopt it?**
A supported, secure-by-default way to build something (framework, library, service template, platform) that makes the secure path the easiest, so whole bug classes disappear without per-engineer effort. Adoption: build it with a pilot team; make it *better* than the alternative (speed, docs, features); automate migration with codemods; measure adoption per team; then add guardrails step by step: lint warnings, blocking for new code, finally blocking for all code with an exception process. Track escape-hatch use. Don't mandate it before it's good.

**2. Walk me through how you'd run a design review for a new feature.**
Intake and risk-tier it (auth? multi-tenant data? new parsers? LLM with tools?). Read the doc and restate the system. Draw a DFD with trust boundaries; list assets and principals. Walk the lenses: tenancy, identity/authz per operation (where is each check *enforced*?), untrusted input → sinks, secrets, exposure and egress, data lifecycle and third parties, operability (audit, kill switches, rollout). Write findings with severity, impact, attack, specific fix and launch-blocker status. Agree launch conditions, file tickets with owners, record accepted risks with expiry, verify before launch.

**3. CVSS vs EPSS vs KEV: how do you use them together?**
CVSS = severity if exploited (generic impact). EPSS = probability of exploitation in the next 30 days. KEV = confirmed exploitation in the wild. Use KEV as an override (fix now, especially if exposed), then combine CVSS with EPSS or exploit availability, exposure (internet-facing?), reachability (is the vulnerable function called?) and asset criticality. A CVSS 9.8 in an unreachable dev dependency can wait; a CVSS 7.5 on KEV in your edge proxy can't.

**4. How would you design SLAs for vulnerability remediation?**
Define priorities from severity × likelihood × exposure, not CVSS alone. Set SLAs per priority (e.g. P0 24–72 h with mitigation in 24 h, P1 7 days, P2 30, P3 90). Measure median and p90 time-to-remediate and SLA adherence per team. Handle exceptions with expiring risk acceptance. Automate base-image and dependency updates so most fixes are automatic. First make sure every asset has an owner: SLAs without ownership are fiction.

**5. What metrics would you report to the board about AppSec?**
Outcome metrics with denominators and trends: paved-road adoption (% of internet-facing services), control coverage on crown-jewel assets, time-to-remediate for P0/P1 and the KEV exposure window, recurrence of top bug classes, % of tier-2/3 launches reviewed before launch, and the open risk register (accepted risks by severity and age). One slide on top risks and what's being done. No activity counts.

**6. Where does security end and Trust & Safety begin for an LLM product?**
Security covers attackers making the system act outside its intended authority: cross-user/tenant data access, injection-driven tool misuse, exfiltration, weights theft, infrastructure compromise. T&S/safety covers legitimate users getting disallowed content or uses within their own authority (jailbreaks for harmful content, spam, fraud). Overlaps (abuse at scale, account takeover) need explicit owners. Write the boundary into bounty scope and incident routing.

**7. A team says "the system prompt tells the model to only use the current tenant's documents". Response?**
That's a request to a probabilistic component, not a control. Attackers can push the failure rate up on purpose, and any failure is a cross-tenant breach. Enforce tenant scoping in the retrieval query from the authenticated session (metadata filter or per-tenant index), assert on results, and add a cross-tenant canary test in CI. Keep the prompt line only as a quality hint.

**8. How do you scale threat modeling to hundreds of services?**
Tier by risk. Write threat models for common architecture *patterns* once, with paved-road mitigations pre-filled, so teams model only the delta. Keep a threat library mapping threats to standard mitigations. Store models as code next to the service and re-trigger review in CI when boundary-crossing flows change. Train champions to handle tier 1. Mine the models for patterns that justify new paved roads.

**9. Design a bug bounty program for a company launching an AI agent product.**
Start with a VDP and security.txt, then a private bounty, then public. Scope: product domains, APIs and the agent. In scope: injection leading to unauthorized actions or data access, cross-tenant issues, tool abuse, exfiltration, authz bugs. Out of scope (route to the safety channel): jailbreaks for content, hallucinations. Rules: test accounts only, no DoS, no social engineering, minimum data access for a proof of concept; safe-harbor language. Rewards by severity × asset. SLAs for response, triage and payment. Internally: triage capacity, a fix SLA, and a loop from each report to variant analysis, a regression eval and a paved-road fix.

**10. What's a red-team gate for an AI launch? Give an example.**
A pre-agreed, measurable go/no-go criterion. Deterministic properties get zero-tolerance gates (0 cross-tenant retrievals on 2,000 canaries; 0 unauthorized state-changing tool calls on the injection suite, because the policy engine should make them impossible). Model-behaviour properties get statistical gates (indirect-injection success ≤ 2% with a 95% CI upper bound ≤ 3% on a held-out, versioned suite). Plus: no open critical/high red-team findings, findings turned into regression evals, kill switches tested.

**11. Draw a reference architecture for an agent platform that runs code.**
See §3.12(c): a per-session microVM sandbox with no ambient credentials and egress only through an allowlisting proxy; an identity broker doing token exchange to mint short-lived, audience-bound, down-scoped tokens carrying the delegation chain (user → agent); a tool gateway (PEP) asking a policy engine (PDP) with principal, session, tool, args, resource and taint labels, returning allow / deny / require-approval / obligations; tools that verify token audience and object-level authz; an approval service; an append-only audit store feeding detections. State the invariant: assume the runtime is attacker-controlled.

**12. How do you enforce tenant isolation in a pooled multi-tenant database?**
Tenant from the authenticated token only. The repository layer adds `tenant_id` predicates automatically (a paved road). The database enforces row-level security with the tenant set per transaction from the identity context, using a plain role that is neither a superuser nor the table owner (superusers and `BYPASSRLS` roles always skip RLS; owners skip it unless the table uses `FORCE ROW LEVEL SECURITY`). Use composite keys or tenant-scoped IDs. Every async path, cache key and search index carries the tenant. Cross-tenant canary tests in CI. Silo the top tier if contracts require it.

**13. What's wrong with "security reviewed it at launch"?**
Too late: the architecture is fixed, findings turn into negotiations or accepted risks, and the cost of change is at its peak. Engage at design time through tiered intake triggered by planning tools. A launch review should verify conditions agreed earlier, not discover them.

**14. When is risk acceptance the right call, and how do you run it?**
When fixing costs more than the risk warrants right now, or a fix is scheduled but not immediate. The business owner accepts (at a level scaled to severity), with documented compensating controls, residual risk, an expiry date and a tracking ticket. Security advises and records. Report the register to leadership. Acceptances expire and need re-approval at a higher level.

**15. How would you build a security champions program that doesn't fizzle?**
Volunteers with explicit, manager-approved time allocation; recognition in performance reviews; a curriculum and regular sessions; real responsibilities (tier-1 reviews, finding triage) with a security partner to escalate to; a community channel; and metrics (pre-merge catches, tier-1 throughput, retention). Programs die when the work is unrecognized extra work.

**16. Your paved-road authz library returns 404 instead of 403 on denial. Why?**
So attackers can't tell "exists but forbidden" from "doesn't exist", which blocks ID enumeration and existence oracles. Trade-off: debugging is harder, so log the real reason server-side with a request ID. Some APIs legitimately return 403 when a resource's existence isn't sensitive.

**17. What's the single most common critical flaw in LLM-with-tools designs, and the fix?**
The confused deputy: tools run with an application-wide, highly privileged identity, and the user (or anyone whose text reaches the context) steers which calls happen. Fix: per-session delegated, down-scoped, short-lived credentials for the real principal; object-level authz in downstream services; a policy gateway for tool calls; HITL for high-impact actions.

---

## 9. If you remember nothing else

1. **Remove bug classes, not bugs.** Make the unsafe version impossible to write (a database layer that refuses strings, templates that escape by default, a router that refuses routes without authz), then add a guardrail that makes leaving the road visible.
2. **Adoption is a product problem.** A paved road has to be faster and nicer than the dirt path, come with codemods, and be measured, before you make it mandatory.
3. **A prompt is a request, not a control.** Tenant isolation, business rules and identity checks belong in deterministic code keyed on the authenticated session. The model proposes; code disposes.
4. **Tools run with the user's narrow, short-lived authority, never an app-wide admin account.** That single rule kills the confused deputy.
5. **Assume the agent runtime is attacker-controlled after the first untrusted token.** Sandbox it, give it no ambient credentials, push every action through a policy gateway and an egress proxy, and audit in a place it can't touch.
6. **Review designs early, tier them, and write findings with mechanism, attack, fix and blocker status.** Severity follows the chain, not the single link.
7. **Prioritize vulnerabilities by exploitation and exposure, not CVSS alone.** KEV overrides; reachability drops noise; every asset needs an owner or SLAs are fiction.
8. **Zero-tolerance gates for what code enforces, rate gates (with confidence bounds) for model behaviour.** If a failure would be catastrophic, it must not be a rate.
9. **Measure risk, not activity**, with ratios over an asset inventory and trends tied to decisions. And make every accepted risk owned by the business, with compensating controls and an expiry date.
10. **Kill switches are runtime config.** In an incident, minutes matter.
