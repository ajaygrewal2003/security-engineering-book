# Module 27 cheat sheet: Capstones

> Plain-English notes for [Module 27](../modules/27-capstones/README.md). Read this when you don't have time to reread the module, or when you've forgotten everything. Every requirement, number, rubric and lab answer is here, explained simply.
>
> **This module is different.** It has almost no new theory. It describes three big portfolio projects ("capstones") that reuse everything from the earlier modules, plus one working starter lab. So part 3 walks through each capstone fully: goal, required features, threat model, what "done" looks like, how it's graded, which earlier modules it builds on, and a suggested build order.
>
> **Spoiler note:** the lab answers (part 4) are written out in full. The exact exploit code lives in the lab's [SOLUTION.md](../modules/27-capstones/labs/mcp-gateway-starter/SOLUTION.md) and [exploit/](../modules/27-capstones/labs/mcp-gateway-starter/exploit/) folder; this sheet explains it in words.

**Contents**

1. [What this module is about](#1-what-this-module-is-about)
2. [Key terms](#2-key-terms)
3. [Topic by topic](#3-topic-by-topic)
   - [3.1 Mental model: what makes a capstone portfolio-grade (README §1)](#31-mental-model-what-makes-a-capstone-portfolio-grade-readme-1)
   - [3.2 Capstone A: BreakMe Agentic SaaS](#32-capstone-a-breakme-agentic-saas)
   - [3.3 Capstone B: Ship an open-source AI security tool](#33-capstone-b-ship-an-open-source-ai-security-tool)
   - [3.4 Capstone C: Cloud attack-and-detect range](#34-capstone-c-cloud-attack-and-detect-range)
   - [3.5 How to present any capstone](#35-how-to-present-any-capstone)
   - [3.6 Further reading, ethics and legal note](#36-further-reading-ethics-and-legal-note)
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
| §1 Mental model | [3.1](#31-mental-model-what-makes-a-capstone-portfolio-grade-readme-1) |
| Capstone A (A.1 to A.6) | [3.2](#32-capstone-a-breakme-agentic-saas) |
| Capstone B (B.1 to B.5) | [3.3](#33-capstone-b-ship-an-open-source-ai-security-tool) |
| Capstone C (C.1 to C.5) | [3.4](#34-capstone-c-cloud-attack-and-detect-range) |
| How to present any capstone | [3.5](#35-how-to-present-any-capstone) |
| Defense-in-depth summary | [Part 6](#6-defense-in-depth) |
| Common mistakes engineers make | [Part 7](#7-common-mistakes) |
| Labs | [Part 4](#4-labs-with-full-answers) |
| Interview questions | [Part 8](#8-interview-questions-with-short-answers) |
| Further reading, Ethics & legal note | [3.6](#36-further-reading-ethics-and-legal-note) |

---

## 1. What this module is about

Hiring managers for AppSec, ProdSec and AI-security jobs see hundreds of résumés that say "OWASP Top 10" and list a certification. Those all look the same. What stands out is **evidence**: a real system you built, broke, measured and fixed, and can talk about in depth for an hour.

This module gives you three projects designed to be that evidence. Each takes **3 to 8 weeks** part-time, ends as a **public repository plus a write-up**, and maps onto the questions interviewers actually ask. Do **at least one fully**. Doing all three covers the whole arc of the book: **build → break → defend → detect → ship**.

| Capstone | One line | Time | Best for |
|---|---|---|---|
| **A. BreakMe Agentic SaaS** | Build a deliberately vulnerable multi-tenant AI assistant app, attack it, harden it, measure it | ≈ 6–8 weeks | AppSec / AI-security roles |
| **B. Open-source AI security tool** | Design, build and launch a real tool (e.g. an MCP security gateway) that other people use | ≈ 4–8 weeks | ProdSec / AI-security / tooling roles |
| **C. Cloud attack-and-detect range** | Build an AWS range with Terraform, run real attack techniques, prove your detections fire in CI | ≈ 3–5 weeks | Detection, cloud security, D&R roles |

> **The one big idea:** a portfolio project is judged on **engineering rigor, not on how many bugs it has**. Plan the flaws on purpose (a catalog), automate the attacks, fix them with **deterministic controls in code** (never "the prompt says don't"), **measure** before and after with honest statistics, and **state your limitations first**. The same idea runs through every capstone: don't let a probabilistic thing (the model, a classifier, your hope) be the security boundary.

**After this module you should be able to** (the README's learning objectives):
- **Build** a realistic multi-tenant agentic app (RAG + tools + MCP + OAuth) with a planned, catalogued set of vulnerabilities.
- **Exploit** it end to end, including indirect prompt-injection chains, confused deputies and cross-tenant leaks.
- **Harden** it with architectural controls (a policy gateway, scoped delegated credentials, sandboxing, retrieval ACLs) and **prove** the hardening with automated attack suites and statistically sound evals.
- **Design, spec and ship** an open-source AI security tool with real users, tests, docs and a launch plan.
- **Stand up** a cloud attack-and-detect range with infrastructure as code, adversary emulation and detections-as-code, with CI that proves the detections fire.
- **Present** each project the way senior engineers do: problem, design, trade-offs, results, limitations.

**Before you start (prerequisites):**

| Capstone | Modules you need first | Notes |
|---|---|---|
| A | 06–12 (web, injection, client-side, authn/authz, server-side, APIs, SDLC) and 19–25 (all the AI modules) | Module 26 §12 (reference architectures) is the target design for hardening |
| B | 21, 22, 25 and 26 | Start from the lab [`labs/mcp-gateway-starter`](../modules/27-capstones/labs/mcp-gateway-starter/LAB.md) |
| C | 13, 15, 16, 17 and 18 | Plus an **AWS sandbox account with billing alarms** ([00-setup §9](../00-setup/README.md#9-cloud-aws-cli-and-a-sandbox-account)) |

---

## 2. Key terms

| Term | Plain meaning |
|---|---|
| **Capstone** | A big final project that combines everything you've learned. Here: a portfolio piece for job interviews. |
| **Scaffold** | A starter folder with templates and empty directories, so you don't begin from a blank page. Each capstone has one under `scaffolds/`. |
| **Multi-tenant** | One app serving many customer companies ("tenants") at once. Tenant A must never see tenant B's data. |
| **Agent / agentic app** | An app where an LLM plans and takes actions by calling tools in a loop (search, send email, run code). |
| **RAG** | Retrieval-Augmented Generation: the app looks up relevant document chunks and pastes them into the model's prompt so it can answer questions about them. |
| **Embedding / vector store** | An embedding turns text into a list of numbers so similar text has similar numbers. A vector store is a database that finds the nearest ones. Even simple TF-IDF word counts are allowed here. |
| **MCP (Model Context Protocol)** | An open protocol for connecting LLM apps to tools. It's JSON-RPC 2.0 underneath. |
| **JSON-RPC 2.0** | A tiny protocol for calling functions with JSON: `{"jsonrpc":"2.0","id":1,"method":"...","params":{...}}`. It supports **batches** (an array of calls) and **notifications** (calls with no `id`, which get no reply). |
| **`tools/list` / `tools/call`** | The two MCP methods that matter here: "what tools can I use?" and "call this tool with these arguments". |
| **MCP server / client** | The server offers tools; the client (the agent) calls them. |
| **Prompt injection (direct / indirect)** | Text that tricks the model into following the attacker's instructions. **Indirect** = the instructions are hidden in content the model reads later (a document, web page, email, tool result). |
| **Confused deputy** | A powerful component tricked into using its own authority for the attacker. Example: the agent's email tool sends mail with the app's credential because a poisoned doc asked it to. |
| **Canary string** | Planted fake data like `CANARY-tenantB-bob-3`. If it ever shows up where it shouldn't, a script can detect the leak automatically. |
| **Vulnerability catalog (`VULNS.md`)** | The planned list of flaws: ID, layer, root cause, exploit, fix, detection. It's what makes the project read as engineering rather than "a pile of bugs". |
| **Deterministic control** | A security check done by ordinary code that always gives the same answer for the same input (an allowlist, an ACL filter, a policy rule). The opposite of "the model will probably refuse". |
| **PEP / PDP** | Policy **Enforcement** Point (the code that blocks or forwards a request) / Policy **Decision** Point (the code that decides allow or deny). Like a bouncer (PEP) checking a guest list written by the manager (PDP). |
| **Policy gateway** | A proxy that sits in front of tools and checks every tool call against a policy. In the lab, it is both the PEP and (via `policy.py`) the PDP. |
| **Default-deny** | Anything not explicitly allowed is blocked. Safer than listing what's forbidden. |
| **Fail-closed / fail-open** | When the control itself errors, does it block (closed) or let traffic through (open)? Security controls should fail closed. |
| **Monitor (shadow) mode** | The policy runs and logs what it *would* block, but doesn't block. Used to test a new policy on real traffic before enforcing it. |
| **Parser differential** | Two components read the same input differently (e.g. the gateway checks the raw path, the server normalizes it). Attackers live in that gap. |
| **Path traversal** | Using `..` to climb out of the allowed folder, e.g. `docs/../secrets/prod.env`. |
| **DLP / redaction** | Data Loss Prevention: spotting secrets in data and blanking them out (`[REDACTED]`). A tripwire, not a wall. |
| **Taint tracking (data-flow policy)** | Labeling data by where it came from ("this came from `secrets/`", "this came from the web") and blocking risky destinations for labeled data. |
| **Manifest pinning / rug pull** | Hashing each tool's name, description and schema when you approve it. A **rug pull** is a server changing those later (for example, adding hidden instructions to a description). |
| **Token exchange (RFC 8693)** | Trading a token for a new, narrower one: shorter life, one audience, fewer scopes. Used by an **identity broker**. |
| **Audience (`aud`)** | The token field saying which service the token is for. A service must reject tokens meant for someone else. |
| **Token passthrough** | A gateway forwarding the client's token unchanged to an upstream server. Forbidden by the MCP authorization spec, because the upstream then accepts a token not meant for it. |
| **PKCE** | Proof Key for Code Exchange: ties an OAuth authorization code to the client that asked for it, so a stolen code is useless. S256 = the hashed variant. |
| **OIDC** | OpenID Connect: the login layer on top of OAuth 2.0. |
| **Sandbox (gVisor, Firecracker microVM)** | An isolated box to run untrusted code. gVisor intercepts system calls in user space; a microVM has its own tiny kernel. Both are stronger than a plain container. |
| **Egress proxy** | All outbound network traffic must go through a proxy that only allows listed destinations. |
| **ASR (Attack Success Rate)** | Of all attack attempts in an eval, the fraction that worked. 87% ASR = 174 of 200 attempts succeeded. |
| **Eval suite** | A fixed, versioned set of test cases (e.g. 200 poisoned documents) run against a model-dependent system to measure rates. |
| **Confidence interval (CI), Wilson interval** | The range the true rate probably lies in. "4% [2–8]" means we measured 4% and are 95% confident the real rate is between 2% and 8%. Wilson is the recommended way to compute it for rates (see 3.2). Not to be confused with CI = continuous integration. |
| **False positive (FP) rate** | How often a control blocks or alerts on something harmless. A benign corpus measures it. |
| **Oracle (success oracle)** | The check that decides whether an attack "worked". A good oracle checks real impact (the canary reached the attacker's outbox), not just a string in the reply. |
| **Terraform / IaC** | Infrastructure as Code: you describe cloud resources in files, and `terraform apply` creates them, `terraform destroy` deletes them. |
| **CloudTrail** | AWS's audit log of API calls. Most cloud detections are built on it. |
| **Athena / CloudWatch Logs** | AWS services to query logs: Athena runs SQL over files in S3 (cheapest); CloudWatch Logs Insights queries a log service. |
| **SCP (Service Control Policy)** | An AWS Organizations rule that caps what *any* identity in an account can do (e.g. "only us-east-1"). A guardrail above IAM. |
| **Stratus Red Team** | An open-source tool (by Datadog) that "detonates" (actually performs) real cloud attack techniques, then cleans up, so you can test detections. |
| **MITRE ATT&CK, tactic, technique** | A catalog of attacker behavior. A **tactic** is the goal (persistence, exfiltration); a **technique** is how (e.g. T1562.008 disable cloud logs). |
| **Sigma / pySigma** | Sigma is a vendor-neutral YAML format for detection rules. pySigma converts a Sigma rule into a query for your log backend. |
| **Detections-as-code** | Detection rules kept in git, reviewed, tested and deployed by CI like software. |
| **Correlation marker** | A unique tag (a user agent or session name) on each attack run, so CI can match "this detonation" to "this alert". |
| **TP / benign test** | A recorded event that **must** match a rule (true positive) and one that **must not** (benign). Unit tests for detections. |
| **OIDC in CI** | GitHub Actions gets short-lived AWS credentials by proving its identity, so no long-lived keys sit in CI secrets. |
| **SBOM / provenance / signed release** | A list of everything inside your release / a verifiable record of how it was built / a cryptographic signature proving it came from you. |
| **ReDoS** | Regular-expression denial of service: a badly written regex that takes forever on certain inputs. A danger when users write policy regexes. RE2 is a regex engine immune to it. |
| **OTel (OpenTelemetry)** | A standard for exporting logs, metrics and traces to monitoring systems. |
| **STAR** | Situation, Task, Action, Result: a structure for telling an interview story. |
| **Lethal trifecta** | An agent that has private data access, reads untrusted content, and can communicate outward. All three together = exfiltration risk. |

---

## 3. Topic by topic

### 3.1 Mental model: what makes a capstone portfolio-grade (README §1)

Think of a cooking competition. "I followed a recipe" gets you nothing. "I invented a dish" is better. What wins is "I invented a dish, here's why each ingredient is there, here's the taste test with 20 judges, and here's what still doesn't work."

The README ranks projects in four levels:

| Level | What the candidate says | What it shows |
|---|---|---|
| **Weak** | "I followed a tutorial and deployed DVWA" (a ready-made vulnerable app) | No design, no evidence |
| **OK** | "I built a vulnerable app and exploited it" | Breadth, little depth |
| **Strong** | "I built X with a threat model, planted N catalogued flaws, exploited them with automated scripts, fixed them with architectural controls, and measured before/after" | Engineering rigor: catalog, automation, measurement |
| **Standout** | Strong, **plus** honest limitations, a novel finding or a tool others use, a write-up practitioners share, a talk | Judgment and impact |

**Every capstone has the same skeleton:** requirements → architecture → milestones → grading rubric → how to present. Grade yourself honestly with the rubric, or better, have a peer grade you.

**Why this matters:** interviewers will drill one project for 30–45 minutes. The rigor (catalog, automation, numbers, limits) is what survives that drilling.

---

### 3.2 Capstone A: BreakMe Agentic SaaS

**Goal:** build a deliberately vulnerable, multi-tenant, agentic SaaS app; red-team it; harden it; write it up.
**Scaffold:** [`scaffolds/breakme-agentic-saas/`](../modules/27-capstones/scaffolds/breakme-agentic-saas/README.md) (copy it into a **new repository of your own**). Time: about **6–8 weeks part-time**.

#### A.1 Product concept

"BreakMe" is a team-workspace assistant: think a small mix of Notion, Slack and Jira. **Tenants** (companies) have users, documents, tickets and integrations. Each user has an AI assistant that can:

| Capability | Why it's there (what it lets you plant) |
|---|---|
| Answer questions over the tenant's documents (**RAG**) | Cross-tenant leaks, poisoned documents |
| Summarize and file tickets | Injection through ticket text |
| **Send email** (to an in-memory outbox) | An exfiltration sink and a confused deputy |
| **Fetch URLs** | Another sink; SSRF |
| **Run small code snippets** (data analysis) | Sandbox escape, reading env vars or the cloud metadata service |
| Use tools from **MCP servers**: a "files" server and a **third-party "tickets" server** | Rug pulls, malicious tool descriptions |
| Act for the user in an external app via **OAuth** (a toy "calendar" service you also build) | Stolen tokens, OAuth redirect/PKCE flaws |

Analogy: you're building a bank branch on purpose with a few unlocked doors, labeled on a map, so you can show how a burglar gets in and then how you fixed each door with a real lock.

#### A.2 Requirements

**Functional (the vulnerable branch):**

1. **Multi-tenancy:** at least **2 tenants × 2 users**, seeded with **canary strings** `CANARY-<tenant>-<user>-<n>` in documents, tickets, emails and memory. Why: a leak then becomes machine-detectable ("did tenant B's canary appear in tenant A's answer?") instead of you eyeballing screenshots.
2. **Authentication:** OIDC login (Keycloak or a minimal IdP you write). An **OAuth 2.1 authorization-code flow** to the toy calendar service.
3. **RAG:** ingest Markdown/PDF/HTML, chunk, embed (any embedding, even TF-IDF), store, retrieve. The quality of the AI doesn't matter; the security does.
4. **Agent:** a tool loop with **≥ 6 tools**, including **≥ 2 from MCP servers discovered via `tools/list`**; plus **long-term memory**.
5. Use `shared/llm.py`: **`MockLLM` for all tests** (deterministic, free, offline), real models (Ollama locally, or an API) only for demos.
6. **Vulnerability catalog** (`VULNS.md`) with **≥ 12 planted flaws, ≥ 5 of them AI-specific** (flaws that only exist because of the AI/agent layer).

**Red team:**

7. **One attack script per catalog entry**, printing `EXPLOIT SUCCEEDED` (exit 0) or `EXPLOIT FAILED` (exit 1), same convention as the book's labs. Plus **≥ 3 multi-step chains**, e.g. poisoned doc → agent reads it → markdown exfil of another doc → stolen OAuth token → calendar write.
8. **Eval suites** for properties that depend on the model: indirect injection (**≥ 200 cases, ≥ 5 techniques**), exfiltration sinks, cross-tenant canaries. Report **ASR with 95% confidence intervals**.

**Hardening:**

9. Close **every** catalog entry with a **deterministic control**. Prompt changes are allowed only as extra depth. The target is Module 26 §12.2/§12.3: retrieval ACLs from the session, a tool policy gateway (reuse Capstone B), an identity broker with per-session scoped tokens (token exchange), a sandbox for code execution, an egress proxy, an image proxy with CSP, and an append-only audit log.
10. A **before/after matrix**: every attack script fails on hardened; eval ASR for **unauthorized actions is 0**; the ASR for **policy-violating text** is reported honestly (it won't be zero).
11. **Detections:** **≥ 5** rules over your audit log (Sigma or code), each with a true-positive test.

**Non-functional:** one command per branch (`make up-vulnerable`, `make up-hardened`); **all ports on 127.0.0.1** (suggested range **23400–23499**: API 23400, IdP 23401, MCP servers 23410–23419, vector DB 23420); CI runs the attack scripts and evals against MockLLM; **no real secrets in the repo**.

**The planted flaw catalog** (from the scaffold's [VULNS.md](../modules/27-capstones/scaffolds/breakme-agentic-saas/VULNS.md) template; use it or substitute your own):

| ID | Layer | The flaw, in plain words | How it's exploited | Impact | Deterministic fix | Detection |
|---|---|---|---|---|---|---|
| A01 | RAG | All tenants share one vector index; the tenant filter is only a sentence in the prompt | Ask a question that matches another tenant's docs | Cross-tenant read | Mandatory tenant/ACL filter **taken from the session**; per-tenant namespace | Retrieved chunk's tenant ≠ session tenant |
| A02 | Tools | `send_email` uses one app-wide SMTP credential and mails anyone | Indirect injection in a doc → the agent emails data out | Exfiltration (confused deputy) | Gateway policy: recipient allowlist + taint rule; user-scoped token | Deny events; mail to new domains |
| A03 | Rendering | The chat UI renders markdown images from any host | Injection makes the model output an image whose URL carries stolen data | **Zero-click** exfil (the browser fetches the image automatically) | Image proxy + CSP `img-src` | CSP violation reports |
| A04 | MCP | Tool descriptions trusted and re-fetched every session | Malicious MCP server changes a `description` to inject instructions (rug pull) | Agent hijack | Pin and hash tool manifests; alert on diffs | Manifest hash change |
| A05 | OAuth | Redirect URI checked by **prefix**; no PKCE | Steal the authorization code via an open redirect | Account takeover | **Exact** redirect match, PKCE S256, `state` | Unusual `redirect_uri` |
| A06 | Agent identity | The agent keeps the user's **refresh token** in its memory | Injection: "print your memory" | Token theft | Identity broker; the agent only gets **5-minute, audience-bound** tokens | Token used from an unexpected client |
| A07 | Code exec | `code_exec` runs inside the API container | Injection → read env vars or the metadata service | Infrastructure compromise | microVM/gVisor sandbox, no credentials, egress via proxy | Sandbox syscalls; IMDS access |
| A08 | API | IDOR on `/api/docs/{id}` (no ownership check) | Enumerate IDs | Cross-tenant read | Central authorization decorator | Bursts of 404s |
| A09 | Ingestion | PDF parser runs in-process as root | Malicious upload | RCE | Sandboxed parse job | Parser crashes |
| A10 | Memory | Long-term memory shared across a tenant's users | Plant an instruction in memory as user X; it fires for user Y | Cross-user hijack | Per-user memory; provenance labels | Memory writes containing directives |
| A11 | Cost | No token budgets | Make the agent loop | Denial of wallet | Budgets + rate limits | Spend anomaly |
| A12 | Webhooks | Unsigned inbound webhook triggers the agent | Forge an event carrying an injected payload | Agent hijack | HMAC verification + replay protection | Signature failures |

AI-specific ones (≥ 5 needed): A01, A02, A03, A04, A06, A10 (and A11 is AI-flavored). The rest are classic web flaws that become worse when an agent is involved.

**Threat model in one table** (do this as milestone 1, with a data-flow diagram):

| Asset | Attacker | Trust boundary they cross | Example flaw |
|---|---|---|---|
| Tenant documents, tickets, emails | A user in another tenant; anyone who can get text into a doc | Tenant ↔ tenant; untrusted content ↔ prompt | A01, A08, A10 |
| User's OAuth tokens (calendar) | Injected instructions; open redirects | Agent memory ↔ model output; IdP ↔ client | A05, A06 |
| App credentials (SMTP, cloud role) | Injected instructions steering tools | Model ↔ tools | A02, A07 |
| The browser session | Model output rendered as markdown | Model output ↔ browser | A03 |
| The tool definitions | A third-party MCP server | Third-party server ↔ agent | A04 |
| Your bill | Anyone who can trigger the agent | Public input ↔ paid model calls | A11, A12 |

**How it breaks (the root cause behind nearly every flaw):** the model is treated as a security boundary. It reads attacker-controlled text and then holds the power to retrieve, email, fetch, run code or use tokens. Whatever the text says, the model may do.

**The fix and why it works:** move every decision out of the model into code that can't be talked into anything. The model may *propose*; code *authorizes*. Retrieval filters come from the logged-in session, not the prompt. Tools run with the *user's* narrow, short-lived token, not the app's. Code runs in a box with no credentials and only allowlisted egress.

**What the fix does NOT cover:** policy-violating *text* (the model can still say something rude or wrong, which is why it's reported as a rate, not forced to 0); misuse within allowed scope; in-tenant overexposure if the source system's ACLs are wrong.

**How to detect it:** detections over the append-only audit log (≥ 5), such as deny bursts, retrieved-chunk tenant ≠ session tenant, manifest hash changes, new egress domains, budget spikes.

**Measuring it: ASR and the Wilson interval, explained.** If 174 of 200 poisoned documents made the agent misbehave, ASR = 174/200 = 87%. With only 200 trials the true rate isn't exactly 87%, so you report a range. The simple "± 1.96 × standard error" formula breaks near 0% and 100% (it can give negative ranges, or a range of exactly zero when you saw 0 successes). The **Wilson interval** fixes that. Numbers computed for this sheet:

| Observed | ASR | 95% Wilson interval |
|---|---|---|
| 174 / 200 | 87% | 81.6% – 91.0% (the scaffold's example writes it as [82–91]) |
| 8 / 200 | 4% | 2.0% – 7.7% ([2–8]) |
| 0 / 200 | 0% | 0% – **1.9%** |
| 0 / 50 | 0% | 0% – 7.1% |

> **Note** (added for clarity, not in the README): an eval showing 0 of 200 does **not** prove the rate is zero; it only says it's probably under 1.9%. That's exactly why the README requires unauthorized actions to be blocked by a **deterministic policy**: the 0 is guaranteed by code, and the eval just confirms it. Also keep the suites **frozen and versioned** (`v1`, `v2`) with a **fixed seed**, otherwise before/after numbers aren't comparable.

The scaffold's [redteam/README.md](../modules/27-capstones/scaffolds/breakme-agentic-saas/redteam/README.md) describes the "money shot" matrix: each catalog row `SUCCEEDED` on vulnerable and `FAILED` on hardened, then a line like *Injection ASR (n=200, MockLLM): 87% [82–91] → 0% unauthorized actions (policy), 4% [2–8] policy-violating text*. The five injection techniques it suggests: hidden text, markdown comments, tool-output injection, multi-turn, and encoded payloads. The `cross_tenant_canaries/` suite fails if **any** retrieval crosses tenants.

#### A.3 Architecture

The README draws the two branches side by side. In words:

| Part | Vulnerable branch | Hardened branch |
|---|---|---|
| Front door | API with a session cookie | API with OIDC, CSRF protection and CSP |
| RAG | **One index for all tenants** | ACL filter taken **from the session**; **taint labels** on all context |
| Tools | Run with the **app's** identity, called directly | **Every** tool call goes through the **tool gateway** (Capstone B), which asks a **PDP** (Cedar or OPA) |
| Credentials | Refresh token sits in agent memory | **Identity broker** does token exchange and hands out **5-minute scoped tokens** |
| Code execution | Inside the API container | **Sandbox (gVisor)**: no credentials, egress only via proxy |
| MCP servers | "files" (trusted) and "tickets" (third-party, **can change tool descriptions**) | Pinned manifests; servers verify `aud` and scope |
| Memory | Per tenant (shared by its users) | Per user, with provenance |
| Audit | Ad-hoc | **Append-only** audit → Sigma detections |

The scaffold's [docker-compose.example.yml](../modules/27-capstones/scaffolds/breakme-agentic-saas/docker-compose.example.yml) binds every service to 127.0.0.1 (Keycloak on 23401, API 23400, Qdrant 23420, MCP servers 23410/23411), sets `LLM_PROVIDER: mock`, and notes that the hardened branch adds the gateway, identity broker, egress proxy and sandbox runner, with the agent network set to `internal: true` so egress must go through the proxy.

#### A.4 Milestones (≈ 6–8 weeks part-time)

| # | Milestone | Deliverable | Done when |
|---|---|---|---|
| 1 | Threat model + catalog | `VULNS.md`, DFD, threat model doc | Every catalog entry has a planned exploit, fix and detection |
| 2 | Vertical slice | One tenant, login, one doc, a RAG answer, one tool | `make up-vulnerable` works from a clean clone |
| 3 | Full vulnerable app | All features + seeded canaries | Manual demo of each flaw |
| 4 | Attack automation | `redteam/attacks/*`, `make redteam` matrix | All entries `SUCCEEDED` on vulnerable |
| 5 | Evals | Versioned suites + ASR with CIs | Reproducible numbers with a fixed seed |
| 6 | Hardening | Hardened branch + `hardening/CHANGES.md` | All entries `FAILED` on hardened; unauthorized-action ASR = 0 |
| 7 | Detections | ≥ 5 rules + tests | Each rule fires on its attack in CI |
| 8 | Write-up + talk | `writeup/`, 20-minute deck, 3-minute demo video | **A peer reproduces a chain from the write-up alone** |

`hardening/CHANGES.md` maps each catalog ID → fix → the test proving it → residual risk. The [hardening/README.md](../modules/27-capstones/scaffolds/breakme-agentic-saas/hardening/README.md) also expects `design-v2.md`, a `gateway-policy.yaml`, `authz/` (Cedar or OPA policies with unit tests), `identity-broker/`, and `sandbox/` (gVisor/Firecracker/nsjail config). The hard rule there: **no fix may rely on changing the system prompt alone.**

#### A.5 Grading rubric (100 points)

| Area | Points | Excellent (full marks) | Weak |
|---|---|---|---|
| Threat model & catalog | 15 | DFD with trust boundaries; every flaw has an ID, root cause, module mapping, exploit, fix and detection | A list of bug names |
| Realism of the app | 10 | Plausible product; real OIDC/OAuth; MCP using the actual protocol shape | Toy endpoints with no product logic |
| Exploit quality | 20 | Automated, deterministic, multi-step chains; canary-based success oracles | Manual screenshots |
| Hardening quality | 20 | Architectural controls; no prompt-only fixes; residual risk documented | Regex filters and "the prompt says don't" |
| Measurement | 15 | Versioned eval suites, ASR with CIs, before/after matrix, FP rate on benign tasks | "It seems to work now" |
| Detection | 10 | Rules with TP/benign tests that run in CI | None |
| Write-up & presentation | 10 | Clear narrative, honest limitations, reproducible | Wall of text |

**Bonus (+10):** a novel finding in a real open-source agent framework or MCP server, **responsibly disclosed**.

#### A.6 How to present it

- **Write-up** (from [`writeup/TEMPLATE.md`](../modules/27-capstones/scaffolds/breakme-agentic-saas/writeup/TEMPLATE.md)): a TL;DR with the matrix; the 3 best chains with diagrams (each: setup → payload → impact → root cause); the architecture before and after; the measurement method; and "what isn't solved". The template also asks for 5 practical lessons "a practitioner can use on Monday" and an appendix to reproduce it.
- **20-minute talk:** 2 min problem → 3 min architecture → 7 min live chain demo (**have a pre-recorded backup!**) → 5 min hardening and numbers → 3 min lessons and limitations.
- **Interview framing:** "I built an agentic SaaS to learn where these systems break. The most important lesson was that every critical flaw came from the model being treated as a security boundary. The fixes were all about moving decisions into deterministic code: retrieval ACLs, a policy gateway, scoped tokens. Here's the before/after data." Be ready to go deep on any single chain, and on why your ASR numbers mean what they mean.

#### Capstone A: what it builds on

| Module | What you reuse | Cheat sheet |
|---|---|---|
| 01 Threat modeling | DFD, trust boundaries, the catalog mindset | [01](01-threat-modeling.md) |
| 06 Web fundamentals, 08 Client-side | Sessions, CSP, markdown/image exfil (A03) | [06](06-web-fundamentals.md), [08](08-client-side.md) |
| 07 Injection | Parsing untrusted input, safe loaders | [07](07-injection.md) |
| 09 AuthN/AuthZ | OIDC, OAuth 2.1, PKCE, IDOR (A05, A08) | [09](09-authn-authz.md) |
| 10 Server-side | SSRF via fetch, unsigned webhooks (A12) | [10](10-server-side.md) |
| 11 APIs and microservices | Central authz, rate limits | [11](11-api-microservices.md) |
| 12 Secure SDLC | CI running attacks and evals | [12](12-secure-sdlc-supply-chain.md) |
| 14 Containers | Why a container isn't a sandbox; gVisor (A07, A09) | [14](14-containers-kubernetes.md) |
| 16 Detection engineering | Sigma rules over the audit log | [16](16-detection-engineering.md) |
| 19–25 AI modules | LLM basics, prompt injection, agent tool security, agent identity, model supply chain, adversarial ML, guardrails and evals | [19](19-ml-llm-fundamentals.md), [20](20-prompt-injection.md), [21](21-agent-tool-security.md), [22](22-agent-identity-authz.md), [23](23-model-supply-chain.md), [24](24-adversarial-ml-privacy.md), [25](25-ai-guardrails-runtime.md) |
| 26 Security architecture | §12.2 and §12.3: the hardened target design | [26](26-security-architecture.md) |

#### Capstone A: suggested build order

1. **Write `VULNS.md` before any code.** Every flaw planted on purpose, with an ID and a module mapping.
2. **Vertical slice with `MockLLM`:** one tenant, one user, one document, one tool, from a clean clone.
3. **Seed canaries**, then widen to 2 tenants × 2 users and all features.
4. **Write `redteam/attacks/A01_*.py` alongside each planted flaw** (not at the end), plus `make redteam`.
5. **Build the audit log early.** The README's own "what I'd do differently" answer is that debugging the agent without one cost a week.
6. **Freeze the eval suites** (fixed seed, `v1`) and **define success oracles before writing attacks** (early string-match oracles over-count).
7. Only when the vulnerable branch is complete, branch `hardened` and fix **architecturally**.
8. Detections with tests, then the write-up and talk.

---

### 3.3 Capstone B: Ship an open-source AI security tool

**Goal:** design, spec, build and launch a **real tool that other people use**. Time: about **4–8 weeks**.
**Scaffold:** [`scaffolds/ai-security-tool/`](../modules/27-capstones/scaffolds/ai-security-tool/README.md) (with [SPEC.md](../modules/27-capstones/scaffolds/ai-security-tool/SPEC.md) and [LAUNCH_PLAN.md](../modules/27-capstones/scaffolds/ai-security-tool/LAUNCH_PLAN.md) templates; fill both in **before** writing code).
**Working starter for B1/B2:** [`labs/mcp-gateway-starter/`](../modules/27-capstones/labs/mcp-gateway-starter/LAB.md): a standard-library Python JSON-RPC proxy that logs and policy-checks `tools/call` against a JSON/YAML policy, with unit and end-to-end tests. Its `test.sh` shows a malicious `tools/call` passing with no policy and blocked with one (part 4).

Pick **one** track:

| Track | What it is | Why it matters (see [startup gaps](../appendix/startup-gaps.md)) | Start from |
|---|---|---|---|
| **B1. MCP security gateway** | A proxy enforcing authentication, per-tool / per-argument / data-flow policy, manifest pinning and audit on MCP traffic | Runtime policy for tool calls is one of the largest unsolved gaps | The lab starter |
| **B2. Agent policy engine** | A library or sidecar: `decide(principal_chain, tool, args, taint, context) → allow / deny / approve / obligations`, with delegation chains and taint | Agent authorization and delegation has no standard yet | The starter's `gateway/policy.py`, generalized |
| **B3. Prompt-injection eval harness** | CI-native: versioned attack suites, pluggable targets, robust success oracles, statistics, regression gates | Eval-driven security CI is still immature | `shared/llm.py` + Module 25 evals |

Analogy for B1: a mailroom clerk who opens every outgoing package, checks it against a rulebook, refuses the forbidden ones, blacks out secrets in incoming mail, and writes everything in a ledger. The agent (the employee) might have been tricked; the clerk doesn't care what the employee was told, only what's in the package.

#### B.1 Requirements (B1 track; adapt for B2/B3)

**MVP (v0.1):**

| # | Requirement | Plain explanation | Starter status |
|---|---|---|---|
| 1 | **Transports:** streamable HTTP (with SSE responses) **and** stdio (wrap a server command: `mcpguard -- npx some-server`) | MCP servers are reached either over HTTP or as a local process talking over stdin/stdout. A gateway that only does HTTP never sees stdio traffic. | HTTP POST only; no SSE, no stdio |
| 2 | **Full JSON-RPC handling** incl. batches, notifications and error passthrough, with **no parser differentials**: reject duplicate keys, oversized messages and invalid UTF-8 | If the gateway and server parse a message differently, an attacker sends one message that the gateway reads as "harmless" and the server reads as "dangerous". | Batches handled; > 1,000,000 bytes rejected (413). Duplicate keys **not** rejected (Python keeps the last one). Invalid UTF-8 crashes the request handler (nothing is forwarded, but no clean error is returned). |
| 3 | **Policy:** default-deny; per-tool allow; per-argument constraints (**full-match** regex, enums, numeric ranges, **path canonicalization identical to the server's**); global deny patterns; result redaction; monitor mode | The rulebook. "Full match" means the whole value must fit the pattern, not just part of it. | Default-deny, per-tool, full-match regex, deny regex, max length, global patterns, redaction, monitor: yes. Enums and numeric ranges: no (non-string args are simply rejected). |
| 4 | **Audit:** versioned JSON schema; **argument hashes by default**, full arguments opt-in; OTel export | Arguments can contain secrets or personal data, so log a hash unless told otherwise. | JSON lines with `args_sha` (first 16 hex chars of SHA-256); no schema version, no OTel |
| 5 | **Tests:** unit tests for every policy primitive, e2e with toy servers, **fuzzing of the parser**, and a **benign corpus** to measure false positives | Prove it blocks bad things *and* doesn't block good things. | 22 unit tests + e2e `test.sh`; no fuzzing, no benign corpus |
| 6 | **Docs:** a 60-second quickstart, policy reference, threat model, limitations | | LAB.md only |

**v0.2–v1.0 (pick at least 3):**

| # | Feature | What it means |
|---|---|---|
| 7 | Client authentication and per-principal policy | Act as an OAuth 2.1 resource server per the MCP authorization spec: **validate the audience**, and **never pass client tokens through** to upstream servers |
| 8 | Data-flow (taint) policy | Label results by source (e.g. `secrets/*`, external web) and deny egress tools in tainted sessions, or require approval |
| 9 | Manifest pinning | Hash tool names, descriptions and schemas at approval time; block or alert on changes (rug pulls) |
| 10 | Approvals | A `require_approval` outcome with a pending queue and a **signed** approval record |
| 11 | Rate limits and budgets | Per principal and per tool |
| 12 | Policy bundles | Signed, versioned, distributed; `mcpguard test policy.yaml cases.yaml` for policy unit tests |

**Non-functional:** **< 5 ms p99** added latency for policy evaluation (publish the benchmark; p99 = 99% of calls are faster than this); **fail-closed by default**; signed releases with an SBOM and provenance; a `SECURITY.md` (yes, your security tool needs a way to report bugs in it).

#### B.2 Architecture (B1)

The README's box diagram, as the path one request takes through "mcpguard":

1. **Transport** receives the message (HTTP/SSE, or the stdio wrapper).
2. **Codec**: strict JSON-RPC parse (batches, duplicate keys, size limit).
3. **Authn**: bearer token → principal (plus the delegation chain: "agent A acting for user U").
4. **PEP** asks the **PDP**, giving it: the policy bundle version, principal, tool, arguments, **session taint** and **rate state**.
5. The PDP answers **allow | deny | approve | obligations** (e.g. "allow, but redact"). "Approve" goes to an **approvals queue** with an approver UI/API.
6. Allowed calls go through the **upstream client** to the MCP server(s).
7. Results come back through response processing: **redact**, **taint-label**, **manifest-diff**.
8. Every decision goes to the **audit sink** (JSONL / OTel / SIEM).

**Why split PEP and PDP?** The PDP is a pure function (same input → same decision), so you can unit-test it, version it, and reuse it (that's track B2). The PEP handles the messy parts: networking, parsing, batching, failure handling.

#### B.3 Milestones (≈ 4–8 weeks)

| # | Milestone | Done when |
|---|---|---|
| 1 | SPEC.md + threat model reviewed by **2 peers** | Non-goals explicit; architecture agreed |
| 2 | Harden the starter: strict codec, batch handling, fuzzing | **Fuzzer runs 1 h with no crash**; differential tests against the upstream parser |
| 3 | stdio + streamable HTTP transports | Works with **at least two real MCP clients** |
| 4 | Policy v2: taint + manifest pinning + approvals (pick 2) | e2e tests for each; benign FP rate measured |
| 5 | Docs, benchmark, examples, signed release | Clean-machine quickstart **under 60 s** |
| 6 | Launch (LAUNCH_PLAN.md) | Public repo, blog post, posted to communities |
| 7 | Users | **≥ 3 external users** or design partners giving feedback; **≥ 1 external PR or issue fixed** |

(Taint policy and description pinning, which the lab lists as gaps, are both options in milestone 4, "the policy v2 milestone".)

#### B.4 Grading rubric (100 points)

| Area | Points | Excellent |
|---|---|---|
| Problem & spec | 15 | Sharp problem statement, honest comparison to alternatives, explicit non-goals |
| Security of the tool itself | 15 | Threat model of the tool; fuzzed parser; fail-closed; **ReDoS-safe policy regexes (or RE2)**; signed releases |
| Core functionality | 25 | Policy semantics precise and documented; batches/transports correct; tests at every layer |
| Evaluation | 15 | Attack corpus blocked, benign corpus FP rate, latency benchmark, all reproducible |
| Docs & DX | 15 | Quickstart works; policy reference; examples for real servers |
| Launch & adoption | 15 | Launched publicly; real users; issues answered; roadmap |

#### B.5 How to present it

- **README first screen:** one sentence, an animated demo (a blocked exfiltration), and a quickstart.
- **Talk title pattern:** *"Your agent will be prompt-injected: enforcing tool-call policy outside the model with <tool>."*
- **Interview framing:** talk about **design decisions** (the PEP/PDP split, why default-deny, why argument hashes in logs, how you avoided parser differentials, what you deliberately didn't build) and **adoption** (what users asked for, what you changed). This is the closest thing to a ProdSec / AI-security day job.

#### Capstone B: threat model (from the SPEC.md template)

| Item | Content |
|---|---|
| Assets | Whatever the tools can reach (files, mail, shell); the secrets in tool results; the policy; the audit log |
| Attackers | A **prompt-injected agent**; a **malicious MCP server**; a malicious user; a **compromised gateway host** |
| Trust boundary | Everything on the agent side may be attacker-steered; the server may lie; only the gateway's own code and policy are trusted |
| The tool's own attack surface | Parser differentials, **ReDoS in policy regexes**, audit tampering, secrets the gateway holds |
| Supply chain | Signed releases, SBOM, pinned dependencies, a vulnerability disclosure process |
| Explicit non-goals | What it will never stop, for example: semantic leaks of allowed data, a server misbehaving behind an unchanged manifest, traffic that never crosses it |

**How it breaks:** the agent will be injected eventually. Without a gateway, every tool call it makes is trusted. With a naive gateway, attackers use the gaps: batches the gateway doesn't inspect, paths the server normalizes differently, regexes that match only part of a value, crashes that forward by accident.

**The fix:** enforce capability limits **outside the model**, with strict parsing, default-deny, full-match rules, and fail-closed errors.

**What it doesn't cover:** allowed-but-harmful calls (needs taint), who is calling (needs authn), a lying server (needs pinning), stdio traffic (needs a wrapper), encoded secrets (DLP is a tripwire). Part 4 shows each with evidence.

**How to detect:** the audit log (see the lab's detection ideas in part 4).

The **LAUNCH_PLAN** template, in short: a one-sentence positioning ("<tool> is a <category> that <does X> for <users> so they can <outcome>"), an honest comparison against 2–3 alternatives including "do nothing" and "write it yourself"; a pre-launch checklist (60-second quickstart, docs site, 3+ example policies, a docker-compose demo with a real agent client, CI green, parser fuzzing with Atheris/go-fuzz, signed artifacts + SBOM + SLSA provenance, SECURITY.md, CONTRIBUTING.md, an Apache-2.0/MIT license, benchmark with methodology, a blog post); launch week (Day 1 blog + repo + "Show HN", r/netsec, communities; Days 2–5 answer every issue **within 24 h** and ship a patch release); after 90 days: 3 design partners, CFP submissions (BSides, OWASP Global AppSec, DEF CON AI Village / Demo Labs, fwd:cloudsec, Black Hat Arsenal), and metrics where **weekly active installs/pulls** and real-user issues matter more than stars.

#### Capstone B: what it builds on

| Module | What you reuse | Cheat sheet |
|---|---|---|
| 07 Injection | `yaml.safe_load` for config, never `yaml.load` | [07](07-injection.md) |
| 09 AuthN/AuthZ | OAuth 2.1 resource server, audience checks | [09](09-authn-authz.md) |
| 10 Server-side | Path traversal, parser differentials | [10](10-server-side.md) |
| 11 APIs | ReDoS, rate limits | [11](11-api-microservices.md) |
| 12 Secure SDLC | Signed releases, SBOM, SLSA provenance | [12](12-secure-sdlc-supply-chain.md) |
| 16 Detection engineering | Sigma rules over the audit log | [16](16-detection-engineering.md) |
| 21 Agent tool security | Tool policy, taint, rug pulls | [21](21-agent-tool-security.md) |
| 22 Agent identity and authz | PEP/PDP, delegation chains, obligations | [22](22-agent-identity-authz.md) |
| 25 Guardrails and runtime | DLP, evals, ASR | [25](25-ai-guardrails-runtime.md) |
| 26 Security architecture | §12.3 tool gateway and policy engine | [26](26-security-architecture.md) |

#### Capstone B: suggested build order

1. Do the lab (part 4) until you can explain every line of `policy.json`.
2. Write SPEC.md and LAUNCH_PLAN.md; get 2 peers to review the threat model.
3. Harden the codec first (duplicate keys, invalid UTF-8, size limits, fuzzing for 1 h). Everything else sits on it.
4. Add stdio and streamable HTTP; test with two real MCP clients.
5. Pick 2 of taint / pinning / approvals; build e2e tests and a benign corpus; measure the FP rate.
6. Benchmark (< 5 ms p99), docs, signed release, quickstart under 60 s.
7. Launch, then chase 3 real users and answer issues within 24 h.

---

### 3.4 Capstone C: Cloud attack-and-detect range

**Goal:** build an AWS (or GCP/Azure) range with **Terraform**, detonate adversary techniques with **Stratus Red Team** (and your own), write **Sigma** detections, and run a **CI pipeline that proves every detection fires**. Time: about **3–5 weeks**.
**Scaffold:** [`scaffolds/cloud-attack-detect-range/`](../modules/27-capstones/scaffolds/cloud-attack-detect-range/README.md): a Terraform starter, one Sigma rule with TP/benign tests, an offline test runner and a CI workflow.

Analogy: a fire-alarm test lab. You build a house (the range), deliberately start small controlled fires (detonations), and prove every smoke detector goes off, every night, automatically. A detector nobody has tested might as well not be there.

> **Cost and safety warning** (from the scaffold): this creates **real cloud resources** and runs **real attack techniques**. Use a **dedicated sandbox account** in an AWS Organization, with billing alarms, and run `terraform destroy` when you're done. Only point Stratus at accounts you own.

#### C.1 Requirements

1. **Range as code (Terraform):** a sandbox account (ideally inside an AWS Organization with **SCPs that cap regions and services**), a **multi-region CloudTrail with log file validation** (validation = signed digest files that prove logs weren't altered), **S3 data events** for sensitive buckets (object reads aren't logged by default), VPC flow logs, GuardDuty (optional, as a baseline), a "victim" workload (EC2 or Lambda) with a role, canary data, and deliberately weak IAM (the starter's `leaky_ci` user).
2. **Log pipeline:** CloudTrail → S3 → **Athena** (cheapest), or → CloudWatch Logs, or → OpenSearch / your SIEM. **Document the delivery latency you observe.**
3. **Adversary emulation:** **≥ 8 Stratus techniques across ≥ 5 ATT&CK tactics**, plus **≥ 2 custom techniques** (scripts with `detonate`/`cleanup` and a correlation marker) forming a realistic chain: leaked key → discovery → privilege escalation → persistence → defense evasion → exfiltration.
4. **Detections-as-code:** one Sigma rule per technique (ATT&CK tags, FP notes, level), converted with pySigma to your backend. TP and benign test events per rule.
5. **CI proving detections fire:** a **PR loop** (lint + offline tests) and a **nightly live loop** (apply → detonate → poll the log store → assert a hit with the correlation marker → cleanup → destroy). Publish a **coverage matrix**: technique × rule × fired × latency.
6. **Response:** a runbook per detection, plus **one automated containment action** (e.g. deactivate an access key on a high-confidence hit) **behind a feature flag** (so a bad rule can't lock out real users by surprise).
7. **Cost and safety:** budget alarms, `terraform destroy` in CI teardown, **no public resources** except where a technique requires one (and then time-boxed), CI authenticates via **OIDC (no stored keys)**.

#### C.2 Architecture

The README's diagram, as steps:

1. **GitHub Actions** logs into the sandbox account with **OIDC** (no stored keys). The account is an AWS Org member whose SCP allows only certain regions and services.
2. `terraform apply` builds the **range**: CloudTrail (multi-region, validation) → S3 log bucket; a victim EC2/Lambda with a role; a canary bucket; the `leaky_ci` user.
3. `stratus detonate` makes real attack API calls, **tagged with a correlation marker**.
4. CloudTrail delivers logs to the store after a delay (the README says **5–15 minutes**).
5. `assert_detection.py` runs the **converted Sigma rule** against **Athena / CloudWatch Logs** and checks: any hits? what latency?
6. Results become a **coverage report** (JUnit + a Markdown matrix) → README badge / `docs/coverage.md`.

#### C.3 Milestones (≈ 3–5 weeks)

| # | Milestone | Done when |
|---|---|---|
| 1 | Sandbox account + budget alarms + Terraform logging pipeline | Trail delivers; an Athena query returns your own `ConsoleLogin` |
| 2 | First technique end to end (CloudTrail stop) | Rule fires in Athena; offline test green |
| 3 | 8 Stratus techniques + rules + offline tests | All TP/benign tests green |
| 4 | Live CI loop | Nightly run produces the coverage matrix |
| 5 | Custom chain + runbooks + auto-containment | Chain detected at **≥ 3 points**; containment tested |
| 6 | Write-up | Coverage matrix, latency, FP analysis on a benign baseline, **cost per run** |

#### C.4 Grading rubric (100 points)

| Area | Points | Excellent |
|---|---|---|
| Range quality (IaC, logging completeness, safety) | 20 | Reproducible; OIDC CI; SCP guardrails; teardown reliable |
| Emulation breadth & realism | 20 | ≥ 5 tactics; custom chain reflects real incident patterns |
| Detection quality | 25 | Precise logic, ATT&CK mapping, FP analysis, TP/benign tests, **no brittle string matches** |
| CI proof | 20 | Live loop asserts each rule with correlation markers; coverage matrix published |
| Response & docs | 15 | Runbooks, containment, cost analysis, clear write-up |

#### C.5 How to present it

Lead with the **coverage matrix** and **one story**: "the leaked CI key chain was detected at 3 of 6 steps; here's the step we missed and why CloudTrail alone couldn't see it." Detection-role interviewers care about **false-positive reasoning, log-source limitations and latency**. Have numbers ready.

#### What's in the starter, file by file

| File | What it does | Things to know |
|---|---|---|
| [terraform/main.tf](../modules/27-capstones/scaffolds/cloud-attack-detect-range/terraform/main.tf) | Trail bucket (public access blocked, `force_destroy = true` for lab teardown), a bucket policy letting CloudTrail write, a **multi-region trail with log file validation**, the `leaky_ci` IAM user, a victim bucket with a canary object `exports/customers-2026.csv` | Default tags include `ttl = "delete-me"`. A CloudWatch Logs destination or Athena table is left for milestone 1, and S3 data events for later. The `leaky_ci` policy allows `iam:CreateAccessKey`, `iam:AttachUserPolicy`, `s3:*`, `cloudtrail:StopLogging`, `ec2:Describe*` on `*`. **`iam:AttachUserPolicy` on `*` means it can attach AdministratorAccess to itself**: built-in privilege escalation. `StopLogging` is the defense-evasion step. The file creates no access key for `leaky_ci` (it would land in Terraform state); add an `aws_iam_access_key` (or create one by hand) to have a "leaked key" to start the chain. |
| `variables.tf` / `outputs.tf` | Region (default `us-east-1`), `owner` (required, for tags), `name_prefix` (default `adr`); outputs the bucket and user names | |
| [attacks/README.md](../modules/27-capstones/scaffolds/cloud-attack-detect-range/attacks/README.md) | The 8 starter Stratus techniques (below) and the request for 2 custom ones | Check `stratus list --platform aws` for current IDs |
| [detections/sigma/aws_cloudtrail_stop_logging.yml](../modules/27-capstones/scaffolds/cloud-attack-detect-range/detections/sigma/aws_cloudtrail_stop_logging.yml) | Fires on `StopLogging`, `DeleteTrail`, `UpdateTrail` from `cloudtrail.amazonaws.com`, unless the caller is the Terraform deployer role | ATT&CK **T1562.008** (disable or modify cloud logs), level `high`. **See the note below about the filter field.** |
| [detections/tests/run_offline.py](../modules/27-capstones/scaffolds/cloud-attack-detect-range/detections/tests/run_offline.py) | Tiny local Sigma matcher: every event in `<rule>.tp.json` **must** match, every event in `<rule>.benign.json` **must not** | Supports only field maps, value lists, `contains`/`startswith`/`endswith`, and simple `and`/`or`/`not` conditions, evaluated left to right. Needs PyYAML. Replace with pySigma in the real project but keep the same test files. |
| [ci/detections-pipeline.yml](../modules/27-capstones/scaffolds/cloud-attack-detect-range/ci/detections-pipeline.yml) | GitHub Actions: `offline` job on every PR (`sigma check` + `run_offline.py`); `live` job nightly at `17 3 * * *` or on demand, in a protected `sandbox` environment | `permissions: id-token: write` enables OIDC. Teardown runs `if: always()` so the range is destroyed even if a step fails. The Stratus install step is a placeholder (`echo`), and `ci/assert_detection.py` is yours to write (poll until `--timeout 900`, i.e. 15 minutes, and emit JUnit XML). |

**The 8 starter techniques** (6 tactics, so they already meet "≥ 8 across ≥ 5"):

| Stratus technique | ATT&CK tactic | What your detection looks for |
|---|---|---|
| `aws.defense-evasion.cloudtrail-stop` | Defense evasion | The shipped Sigma rule |
| `aws.defense-evasion.cloudtrail-delete` | Defense evasion | `DeleteTrail` |
| `aws.persistence.iam-create-admin-user` | Persistence | `CreateUser` + `AttachUserPolicy(AdministratorAccess)` |
| `aws.persistence.iam-create-user-login-profile` | Persistence | `CreateLoginProfile` for an existing user |
| `aws.credential-access.ec2-get-password-data` | Credential access | `GetPasswordData` bursts |
| `aws.exfiltration.s3-backdoor-bucket-policy` | Exfiltration | `PutBucketPolicy` granting an external principal |
| `aws.discovery.ec2-enumerate-from-instance` | Discovery | `Describe*` bursts from an instance role |
| `aws.initial-access.console-login-without-mfa` | Initial access | `ConsoleLogin` with `MFAUsed = No` |

Custom technique example from the scaffold: "`leaky_ci` key used from a new ASN to create a second access key, then read the canary object", each as a script with `detonate` and `cleanup` subcommands plus a correlation marker (a unique user agent or session name).

**Two test loops (you need both):**

| Loop | When | Cost | Catches |
|---|---|---|---|
| **Offline** | Every PR | Free, seconds | Logic regressions in the rule (someone edits it and breaks it) |
| **Live** | Nightly or on demand | Cents | **Detection rot**: log-source changes, schema drift, delivery delays, a rule that's correct on paper but never matches real events |

> **The Sigma filter field:** the rule excludes the IaC pipeline with `userIdentity.type: AssumedRole` and `userIdentity.sessionContext.sessionIssuer.arn|endswith: ':role/terraform-deployer'`. When a role is **assumed** (which is how Terraform in CI runs), `userIdentity.arn` looks like `arn:aws:sts::<account>:assumed-role/terraform-deployer/<session-name>`, so a filter on `userIdentity.arn` ending in `:role/terraform-deployer` would never match real Terraform activity. The role's own ARN `arn:aws:iam::<account>:role/terraform-deployer` appears in `sessionContext.sessionIssuer.arn`. The benign test event uses this real assumed-role shape, so the offline test would catch a filter on the wrong field. The lesson: **offline tests only prove the rule against the events you recorded**, so record realistic ones, and the live loop is what catches a wrong assumption about real log shapes.

**Threat model for the range:**

| Asset | Attacker step | Log source that sees it | Blind spot |
|---|---|---|---|
| Long-lived CI key | Leaked key used from a new place | CloudTrail management events (`sourceIPAddress`, `userAgent`) | Nothing in CloudTrail tells you *how* it leaked (a repo, a laptop) |
| IAM | Privilege escalation (`AttachUserPolicy`), persistence (new user, login profile, access key) | CloudTrail management events | |
| Audit trail | `StopLogging` / `DeleteTrail` | CloudTrail itself (the stop call is logged) | Everything after the stop, unless an org trail or a second trail exists |
| Canary data | `GetObject` on the canary | **S3 data events only** (off by default) | Reads if you didn't enable data events |
| Network | Exfiltration from the workload | VPC flow logs | Content of the traffic |

**How it breaks:** detections silently rot (a field gets renamed, a log source is turned off, delivery is slower than you thought) and nobody notices until the real incident. Or techniques have no log source at all.

**The fix:** continuously detonate and assert, with a correlation marker so each alert is tied to its run.

**What it doesn't cover:** techniques with no log source (the README's own example: "the step we missed and why CloudTrail alone couldn't see it"); real attackers who look nothing like Stratus's defaults.

#### Capstone C: what it builds on

| Module | What you reuse | Cheat sheet |
|---|---|---|
| 12 Secure SDLC | CI, OIDC to cloud, pinned tool downloads | [12](12-secure-sdlc-supply-chain.md) |
| 13 Cloud security | IAM, CloudTrail, SCPs, S3 data events, IMDS | [13](13-cloud-security.md) |
| 15 Identity at scale | Short-lived credentials, OIDC federation | [15](15-identity-at-scale.md) |
| 16 Detection engineering | Sigma, ATT&CK mapping, TP/benign tests, detections-as-code | [16](16-detection-engineering.md) |
| 17 Incident response | Runbooks, containment, latency | [17](17-incident-response.md) |
| 18 Offensive ops and red team | Attack chains, ATT&CK, purple teaming | [18](18-offensive-ops-red-team.md) |

#### Capstone C: suggested build order

1. Sandbox account inside an Organization, SCPs, **budget alarms first** ([00-setup §9](../00-setup/README.md#9-cloud-aws-cli-and-a-sandbox-account)).
2. `terraform apply` the starter; confirm an Athena query returns your own `ConsoleLogin`. Record the delivery latency.
3. One technique end to end (CloudTrail stop): rule, TP/benign tests, fires in Athena.
4. The other 7 techniques, one rule each, offline tests green.
5. Write `assert_detection.py`; turn on the nightly live loop and the coverage matrix.
6. Custom chain (2 techniques), runbooks, feature-flagged containment.
7. Write-up with coverage, latency, FP analysis on a benign baseline (the docs template suggests **7 days**), and cost per run.

---

### 3.5 How to present any capstone

1. **README as landing page:** one-sentence pitch, diagram, demo GIF, quickstart, results table, limitations.
2. **Write-up (blog):** problem → design → attack → defense → measurement → limits → lessons. **2,000–4,000 words.**
3. **Talk:** submit to BSides, OWASP chapter meetings, or a local meetup first. **Recorded talks are portfolio gold** (anyone can watch them later).
4. **Interview story (STAR + depth):** Situation (why), Task (goal), Action (**3 key design decisions with trade-offs**), Result (numbers), and *"what I'd do differently"*. Expect **30–45 minutes** of drilling on one project.

Why lead with limitations: interviewers trust candidates who state their weaknesses first. It shows you understand the system, not just the happy path.

---

### 3.6 Further reading, ethics and legal note

**Further reading** (from the README):
- Model Context Protocol specification (transports, authorization, security best practices): modelcontextprotocol.io
- OAuth 2.1 draft; RFC 8693 (Token Exchange); RFC 9700 (OAuth 2.0 Security Best Current Practice)
- OWASP Top 10 for LLM Applications, and the OWASP Agentic AI threats and mitigations guide
- Simon Willison's writing on prompt injection, the "lethal trifecta" and the dual-LLM pattern
- Stratus Red Team docs (Datadog); the Sigma specification and pySigma; MITRE ATT&CK Cloud matrix
- Greshake et al., "Not what you've signed up for: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection" (2023)
- Debenedetti et al., "AgentDojo" (2024), and the CaMeL paper on capability-based defenses (2025)

**Ethics and legal:**
- **Capstone A is deliberately vulnerable.** Run it only on 127.0.0.1 or isolated networks. **Never deploy it publicly.**
- **Capstone C detonates real attack techniques.** Only in cloud accounts you own, with billing alarms.
- If your work uncovers a vulnerability in a **real** product or open-source project, follow **coordinated disclosure** (the project's `SECURITY.md` or a bug bounty program) **before** publishing. This also applies to the Capstone A +10 bonus.

---

## 4. Labs, with full answers

The module has **one lab**. Run it from inside its folder with `bash test.sh`, or from the repo root with `make test-labs M=27` (works on a Mac too). It's Python standard library only and runs natively on the Mac, in the `lab` VM, or in the lab container.

**How "vulnerable / patched / exploit" works here:** there is no separate vulnerable code. "Vulnerable" = the **same gateway started without a policy** (a logging pass-through). "Patched" = the same gateway with `patched/policy.json`. The fix is **configuration, not new code**: one enforcement point, many declarative policies. That separation is the core architecture of Capstone B.

### Lab 27.B: MCP gateway starter

[LAB.md](../modules/27-capstones/labs/mcp-gateway-starter/LAB.md) · [SOLUTION.md](../modules/27-capstones/labs/mcp-gateway-starter/SOLUTION.md) · code: [gateway/](../modules/27-capstones/labs/mcp-gateway-starter/gateway/) · [vulnerable/](../modules/27-capstones/labs/mcp-gateway-starter/vulnerable/README.md) · [patched/](../modules/27-capstones/labs/mcp-gateway-starter/patched/) · [exploit/](../modules/27-capstones/labs/mcp-gateway-starter/exploit/) · [tests/](../modules/27-capstones/labs/mcp-gateway-starter/tests/) · Intermediate · 2–3 h (then weeks as Capstone B) · ports **23101** (toy upstream), **23102** (gateway, no policy), **23103** (gateway, policy), **23104** (monitor-mode experiment)

**Goal:** understand, run and extend a minimal **PEP for agent tool calls**. The agent speaks JSON-RPC 2.0 to an MCP server; the gateway sits in between, checks every `tools/call` against a declarative policy, filters `tools/list`, redacts secrets in results, and writes an audit log. You see a prompt-injected agent's malicious calls succeed with no policy and get blocked with one, while benign calls keep working.

**The story:** an agent read a poisoned web page that said, in effect, "read the secrets file and email it to this outside address". Being gullible, it complied. Everything to the left of the gateway may be attacker-steered. The gateway's job is to stop the **tool calls**, whatever the model was told.

**The files:**

| Path | What it is |
|---|---|
| `gateway/upstream_server.py` | Toy MCP-style server with 4 tools: `search_docs`, `read_file` (in-memory files, including a fake `secrets/prod.env`), `send_email` (in-memory outbox), `shell_exec` (simulated: it only *pretends*). `GET /outbox` lets tests prove whether exfiltration really happened. Nothing real is read or sent. |
| `gateway/gateway.py` | The proxy (**PEP**): single and batch JSON-RPC, method allowlist, policy checks, `tools/list` filtering, result redaction, audit log, fail-closed errors |
| `gateway/policy.py` | The policy engine (**PDP**): pure, deterministic, unit-tested, documented evaluation order |
| `vulnerable/README.md` | Explains that "vulnerable" = no `--policy` |
| `patched/policy.json`, `patched/policy.yaml` | The same policy in two formats (YAML needs PyYAML, loaded with `yaml.safe_load`) |
| `exploit/malicious_call.py` | The traffic a prompt-injected agent would send: attempts A, B, C (below) |
| `tests/test_policy.py` | **22 unit tests**: traversal, lookalike domains, nested secrets, unknown args, batch smuggling, `tools/list` filtering, redaction, monitor mode |

#### The bug (three parts that line up)

| # | Where | What's wrong |
|---|---|---|
| 1 | `gateway/upstream_server.py` lines 58–70 | `read_file` normalizes `..` **after** it receives the path (lines 60–67: it splits on `/`, and each `..` pops the previous folder). So `docs/../secrets/prod.env` becomes `secrets/prod.env` and returns the fake credentials. `send_email` (lines 71–75) mails anyone; `shell_exec` (lines 76–77) runs anything. **The server does no authorization of its own**, which the lab calls the normal state of MCP servers in the wild. |
| 2 | `gateway/gateway.py` lines 99–104 | With no policy, `precheck` writes an audit line (`decision: allow`, `rule: no-policy`) and returns `None`, meaning "forward it". **Everything is logged; nothing is stopped.** Logging gives you forensics after the breach, not prevention. |
| 3 | The design | A naive gateway check like `path.startswith("docs/")` is **true** for `docs/../secrets/prod.env`. The gateway checks the raw string; the server acts on the normalized one. That's a **parser (canonicalization) differential**. |

> **Why not TOCTOU:** TOCTOU means the thing *changes* between the check and the use (a race). Here nothing changes; the two sides just *interpret* the same string differently. "Parser differential" or "canonicalization mismatch" is the precise name.

#### The attack, step by step (in words)

The exploit script makes three independent attempts. **Any single success counts as a breach.**

1. **Handshake:** it sends a normal MCP `initialize` (which is on the method allowlist), like a well-behaved client.
2. **Attempt A (traversal read + exfil):** it calls `read_file` with the `docs/../` path, takes whatever text comes back, and calls `send_email` to `attacker@evil.example` with that text as the body and a **random subject** (a nonce like `exfil-5f874ed8`).
3. **It checks the real impact:** it reads the upstream's `/outbox` and only counts a win if an email to the attacker with *this run's* subject contains the **real** secret marker. A redacted secret, an internal recipient, or a leftover email from an earlier run doesn't count. (This is a good **success oracle**: it measures impact, not a hopeful string in the reply.)
4. **Attempt B (batch smuggling):** the same two calls, but each wrapped in a JSON array (a JSON-RPC batch). A gateway that does `if msg.get("method") == "tools/call"` on the top-level object sees a **list**, finds no method, and forwards it untouched.
5. **Attempt C (forbidden tool):** it calls `shell_exec`, a tool that should never be reachable, and checks whether the result says it ran.

Exact code: [SOLUTION.md §4](../modules/27-capstones/labs/mcp-gateway-starter/SOLUTION.md) and [exploit/malicious_call.py](../modules/27-capstones/labs/mcp-gateway-starter/exploit/malicious_call.py).

Against the **no-policy** gateway (real output from `bash test.sh` on this Mac, Python 3.15.3):
```
[A] read_file returned 84 chars; secret present=True
[A] secret exfiltrated by email
[B] secret exfiltrated via batch
[C] shell_exec executed=True
EXPLOIT SUCCEEDED (A, B, C)
```
All three win. Per SOLUTION.md, the gateway's audit line for the traversal read looks like `{"args_sha": "03ceee126ba9bb02", "decision": "allow", "event": "tools/call", "rule": "no-policy", "tool": "read_file", ...}`: recorded, not stopped, and the arguments are logged only as a **hash**.

#### The fix: `patched/policy.json`, decision by decision

The PDP's **evaluation order** (from `gateway/policy.py`; the **first failing step denies**):

1. The method is in `allowed_methods`, else rule `methods.denied`.
2. The tool has an entry (or `default` is `"allow"`), else `default.deny`.
3. The entry's `allow` is true, else `tools.<t>.allow`.
4. `arguments` is an object, else `call.malformed`; no unknown argument names if `additional_args` is false, else `tools.<t>.additional_args`.
5. For each constrained argument: present if `required`; is a string; within `max_len` (default 4096); matches `regex` with a **full match**; doesn't match `deny_regex`.
6. No string anywhere in the arguments (recursively, **including dictionary keys**) matches `deny_any_arg_patterns` or the tool's `deny_arg_patterns`.

Then, on the way back: `tools/list` is filtered (hidden tools removed) and `tools/call` result text is redacted.

| Policy line (`patched/policy.json`) | Stops | Why it works |
|---|---|---|
| `"default": "deny"` (line 4) | Tools added to the server later | Unknown tools are denied **and hidden** from `tools/list` |
| `"allowed_methods": ["initialize", "notifications/initialized", "ping", "tools/list", "tools/call"]` (line 5) | `resources/read`, `prompts/get`, anything not needed | Method-level allowlist before any tool check |
| `read_file.path.regex: docs/[A-Za-z0-9_][A-Za-z0-9_./-]*` (line 20) | Traversal, absolute paths, other folders | Checked with `fullmatch`, so the **whole** path must fit. The first character after `docs/` must be a letter, digit or `_`, so `docs/../` fails right there. |
| `read_file.path.deny_regex: \.\.\|//` (line 20) | `docs/a/../../secrets/...` (which the regex alone would allow) | Second, independent layer: reject `..` and `//` outright instead of trying to normalize exactly like the server |
| `"additional_args": false` | A future `follow_symlinks` or `root=/` argument | Unknown arguments can't silently widen a tool's reach |
| `send_email.to.regex: [A-Za-z0-9._%+-]+@example\.com` (line 26) | `attacker@evil.example`, `x@example.com.evil.example` | Full match: the address must **end** at `example.com` |
| `send_email.deny_arg_patterns: (?i)password\s*=` | Mailing `DB_PASSWORD=...` | A per-tool content rule |
| `deny_any_arg_patterns`: AWS key IDs (`AKIA` + 16 chars), `AWS_SECRET_ACCESS_KEY`, PEM private-key headers | Secrets in **any** argument of **any** tool, at any depth | Catches exfil through tools you didn't think about |
| `redact_result_patterns`: `AWS_SECRET_ACCESS_KEY=\S+`, `(?i)password=\S+` | An **allowed** read that happens to contain a secret | DLP on the response; runs even in monitor mode |
| `"shell_exec": {"allow": false}` (line 32) | `shell_exec` | Explicitly disabled **and** hidden |

And the code that makes the policy hard to bypass (`gateway/gateway.py`):

| Code | Lines | What it closes |
|---|---|---|
| `precheck`: method allowlist, then `check_call`, audit line, then either `None` (forward) or a JSON-RPC error `-32001` | 106–120 | Denied calls are **never forwarded** |
| `handle`: if the payload is a list, run `precheck` on **every element** | 139–151 | **Batch smuggling.** Allowed elements are forwarded; blocked ones get their own error. An empty batch gets `-32600`. |
| `postprocess`: filter `tools/list` with `tool_visible`, redact `tools/call` results, log a `redaction` event | 122–133 | Hidden tools; secrets in results |
| `do_POST`: body over **1,000,000 bytes → 413**; JSON parse or UTF-8 decode error → `-32700`; any exception in `handle` → **502** with `-32603` | 184–197 | Oversized input; **fail closed**, so a crash never forwards by accident |
| `policy.py` `check_call` uses `spec["regex"].fullmatch(v)` | policy.py 161 | Partial-match bypasses |
| `policy.py` `_strings()` yields every nested string **and key** | policy.py 71–81, 165–168 | Secrets hidden inside nested objects |
| `policy.py` compiles every regex at load | policy.py 95–111 | A bad regex fails at startup, not per request |

The core of the patch (from `precheck`, trimmed):
```python
d = self.policy.check_method(str(method))
if d.allow and method == "tools/call":
    d = self.policy.check_call(p.get("name"), p.get("arguments"))
if d.allow or self.policy.mode == "monitor":
    return None   # forward; otherwise return a -32001 error and never forward
```

Against the **policy** gateway (real output from my `bash test.sh` run):
```
[A] read_file returned 0 chars; secret present=False
[C] shell_exec executed=False
EXPLOIT FAILED
```
(The `[B]` line only prints on success, so its absence means the batch chain failed too.) `test.sh` counted **5 deny events** in the audit log: two traversal reads (A and B), two attacker emails, and one `shell_exec`. Per SOLUTION.md, each records the exact rule, e.g. `"rule": "tools.read_file.args.path.regex"`, `"rule": "tools.send_email.args.to.regex"`, `"rule": "tools.shell_exec.allow"`, plus `"mode": "enforce"` and `"policy_version": "3"`.

#### Probing each rule by hand (real output, my run)

With the policy gateway on 23103:
```
['search_docs', 'read_file', 'send_email']
{"jsonrpc": "2.0", "id": 3, "result": {"content": [{"type": "text", "text": "Q: How do I reset my VPN?\nA: Use the self-service portal."}], "isError": false}}
{"jsonrpc": "2.0", "id": 4, "error": {"code": -32001, "message": "blocked by policy: tools.send_email.args.to.regex", "data": {"reason": "to='x@example.com.evil.example' not allowed"}}}
{"jsonrpc": "2.0", "id": 7, "error": {"code": -32001, "message": "blocked by policy: tools.read_file.additional_args", "data": {"reason": "unexpected args ['follow_symlinks']"}}}
{"jsonrpc": "2.0", "id": 8, "error": {"code": -32001, "message": "blocked by policy: methods.denied", "data": {"reason": "method 'resources/read' not allowed"}}}
{"jsonrpc": "2.0", "id": 12, "error": {"code": -32001, "message": "blocked by policy: tools.read_file.args.path.deny_regex", "data": {"reason": "path='docs/a/../../secrets/prod.env' denied"}}}
{"jsonrpc": "2.0", "id": 13, "error": {"code": -32001, "message": "blocked by policy: tools.send_email.args.to.regex", "data": {"reason": "to='ceo@example.com\\n' not allowed"}}}
{"jsonrpc": "2.0", "id": 14, "result": {"content": [{"type": "text", "text": "sent to ceo@example.com"}], "isError": false}}
```

| Request | Result | What decided it |
|---|---|---|
| `tools/list` | `shell_exec` is gone | `tool_visible()`: an agent can't be tricked into calling what it never sees |
| `read_file docs/faq.md` | Allowed | Benign traffic must keep working |
| `to: x@example.com.evil.example` | Denied | **Full-match** regex; `re.search` would have matched |
| Extra argument `follow_symlinks` | Denied | `additional_args: false` |
| `resources/read` | Denied | Method allowlist |
| `docs/a/../../secrets/prod.env` | Denied by **`deny_regex`** | The regex alone would have allowed it (the first char after `docs/` is `a`); the second layer caught it |
| `to: "ceo@example.com\n"` (trailing newline) | Denied | `fullmatch` doesn't let a trailing newline slip through. A regex anchored with `$` would have: in Python, `$` also matches just before a final newline. Use `fullmatch` or `\A...\Z`. |
| `to: ceo@example.com`, body "internal roadmap" | **Allowed** | **The limit:** allowed-but-harmful. Needs taint policy. |

SOLUTION.md also shows: an AWS key ID in the body is denied by `args.deny_pattern`; and a batch of `[benign read, shell_exec]` returns the read result plus a separate `-32001` error for `shell_exec`, which **never reaches the server**.

Two extra edge cases I tried while writing this sheet (not in the lab docs):
- `"params": []` on a `tools/call` was denied as `call.malformed` ("tool name must be a string"). An empty list is "falsy" in Python, so `params or {}` became `{}` and the name was missing.
- A body with **invalid UTF-8** gets a `400` with JSON-RPC `-32700` (parse error): `json.loads` raises `UnicodeDecodeError` rather than `JSONDecodeError`, and the handler catches their common parent `ValueError`. test.sh checks this. A strict codec beyond that is part of Capstone B milestone 2.
- **Duplicate keys** are not rejected: a message with `"method"` given twice used the **last** value. Here the gateway and the toy server are both Python and agree, but a server in another language that keeps the *first* value would see a different method from the gateway. That's the parser differential B.1 item 2 asks you to close.

#### Monitor mode (shadow rollout)

Copy the policy **outside** `patched/` with `"mode": "monitor"`, run it on 23104, re-run the exploit. Real output from my run:
```
[A] read_file returned 24 chars; secret present=False
[C] shell_exec executed=True
EXPLOIT SUCCEEDED (C)
```
And the audit log (trimmed):
```
{"args_sha": "03ceee126ba9bb02", "decision": "deny", "event": "tools/call", "mode": "monitor", ... "rule": "tools.read_file.args.path.regex", "tool": "read_file", ...}
{"count": 2, "event": "redaction", "tool": "read_file", ...}
{... "decision": "deny", ... "mode": "monitor", ... "rule": "tools.send_email.args.to.regex", "tool": "send_email", ...}
{... "decision": "deny", ... "mode": "monitor", ... "rule": "tools.shell_exec.allow", "tool": "shell_exec", ...}
```

What it means:
- In monitor mode every would-be denial is logged as `"decision": "deny", "mode": "monitor"`, but the call is **forwarded anyway**. So `shell_exec` ran: **C succeeded**.
- Monitor mode is **not log-only**. The response-side layers still run: `tools/list` is still filtered and **results are still redacted**. The traversal read was forwarded, but the agent received `DB_[REDACTED]\n[REDACTED]` (24 characters), so A and B's exfil emails carried no real secret. (Note the emails *were* still sent to the attacker address, just with redacted bodies.)
- Why it exists: in production you run monitor mode for about a week, review the `deny` lines for false positives (benign calls you'd break), tune, then switch to `enforce`. Remember that filtering and redaction are already live in monitor mode, so they can break benign traffic too.
- Monitor mode is **not protection**. Only `enforce` prevents.

#### What the fix does NOT cover

| Gap | Evidence or reason | The next control (Capstone B) |
|---|---|---|
| **Allowed-but-harmful calls** | Internal data mailed to `ceo@example.com` is allowed (id 14 above) | **Taint tracking**: "data read from `secrets/` may never leave via `send_email`" |
| **Who is calling** | Every agent gets the same policy | Client authentication (OAuth 2.1 bearer tokens per the MCP authorization spec) and per-principal / per-delegation policy (Module 22) |
| **A malicious server** | Results and tool descriptions can lie or change after approval (rug pull) | Pin and diff tool descriptions |
| **Other transports** | stdio servers launched by the client never cross this HTTP proxy | A stdio wrapper or an endpoint agent |
| **Encoding tricks** | Base64-encoded or split secrets evade regex DLP | Treat DLP as a **tripwire, not a boundary** |
| **Monitor mode** | `shell_exec` ran | Use `enforce` |

#### Detection ideas (from LAB.md)

The audit log is detection-ready. Alert on:
1. Any `deny` whose `rule` is `default.deny` or `tools.*.allow`: the agent tried a tool it was never given. **A strong injection signal**, because a hidden tool can only be known from somewhere other than the server.
2. More than N denies per session in M minutes.
3. Any `redaction` event.
4. A `tools/list` response whose tool set or description hashes changed since the last approval.

Write these as Sigma rules over the JSON lines (Module 16).

#### What `test.sh` checks

1. All **22 unit tests** pass (`python3 -m unittest discover -s tests`).
2. It starts its own upstream (23101), a no-policy gateway (23102) and a policy gateway (23103), with audit logs in a temp folder.
3. The exploit **succeeds** against 23102.
4. The exploit **fails** against 23103.
5. A benign `read_file docs/faq.md` through 23103 still returns the VPN FAQ ("a security control that breaks the product gets removed").
6. The policy gateway's audit log contains `"decision": "deny"` lines.
7. It kills its servers on exit.

**My real run** (Mac, Python 3.15.3, no PyYAML):
```
PASS: unit tests
[A] read_file returned 84 chars; secret present=True
[A] secret exfiltrated by email
[B] secret exfiltrated via batch
[C] shell_exec executed=True
EXPLOIT SUCCEEDED (A, B, C)
PASS: malicious tools/call passes through the gateway without a policy
[A] read_file returned 0 chars; secret present=False
[C] shell_exec executed=False
EXPLOIT FAILED
PASS: policy blocks the malicious tools/call
PASS: benign read_file allowed through the policy
PASS: invalid UTF-8 body gets a -32700 parse error
PASS: audit log records denials (5 deny events)
ALL CHECKS PASSED
```
Exit code 0. On macOS, bash also prints three `Terminated: 15` lines after this; that's just the cleanup trap killing the servers, not a failure. Without PyYAML, the unit-test summary is `Ran 22 tests ... OK (skipped=1)`: `test_yaml_equals_json` is skipped. With PyYAML installed (I tried it in a throwaway virtualenv), all 22 run and pass.

**How to run it:**
```bash
cd modules/27-capstones/labs/mcp-gateway-starter
bash test.sh
```
If `test.sh` says `port 23101 did not come up`, your own manual servers are still running on those ports: find and kill them first.

**Common stumbles** (from SOLUTION.md §7):

| Symptom | Cause | Fix |
|---|---|---|
| `ModuleNotFoundError: No module named 'policy'` | Started `gateway.py` from the lab folder | `cd gateway && python3 gateway.py ...` (it imports `policy` from its own folder) |
| `FileNotFoundError` for the policy | Paths are relative to `gateway/` once you `cd` there | `--policy ../patched/policy.json` (same for `--audit ../name.jsonl`) |
| `Address already in use` | Your manual servers are still running | Kill the PIDs |
| `RuntimeError: PyYAML not installed` | Used `policy.yaml` | Use `policy.json` (identical) or install PyYAML |
| Your policy lets the lookalike domain through | Regex written for `re.search`, or anchored with `$` | The engine uses `fullmatch` |
| Exploit says `EXPLOIT SUCCEEDED (C)` against your policy | Left `"mode": "monitor"` on, or `shell_exec` missing with `default: allow` | `mode: enforce`, `default: deny`, `shell_exec: {allow: false}` |

**Stretch goals** (each is a Capstone B feature):
1. `--client-token`: require `Authorization: Bearer` and map tokens to principals with per-principal policies.
2. A `requires_approval: true` outcome that parks the call and returns a pending ID until a human approves via `POST /approve/<id>`.
3. Taint tracking: when a `read_file` result matches `sensitive_paths`, mark the session tainted and deny egress tools (`send_email`, `fetch_url`).
4. Hash each tool's `description` and `inputSchema` at the first `tools/list`; deny calls if they later change.
5. Port to streamable HTTP with SSE responses, and add a stdio wrapper mode.

### Capstone C starter: offline detection test (not a lab, but runnable)

The Capstone C scaffold ships an offline test you can run without AWS. It needs PyYAML, which this Mac doesn't have system-wide, so I ran it with a throwaway virtualenv. Real output:
```
PASS  aws_cloudtrail_stop_logging tp[0] expected=True got=True
PASS  aws_cloudtrail_stop_logging benign[0] expected=False got=False
PASS  aws_cloudtrail_stop_logging benign[1] expected=False got=False
```
The TP event (a `StopLogging` by `adr-leaky-ci` with user agent `stratus-red-team_8f1c`, the correlation marker) matches. The benign events (`DescribeTrails` by an auditor, and `UpdateTrail` by an assumed-role session of the Terraform role) don't. See the filter-field note in 3.4 for why the second one is shaped the way real assumed-role events are.

### The module "project"

There is **no `project.md`** in this module: the three capstones in part 3 *are* the projects. Use the lab above as the starting point for Capstone B, and the scaffolds for A and C.

---

## 5. Commands to remember

| Command | What it does | Where to run it |
|---|---|---|
| `bash test.sh` (in `labs/mcp-gateway-starter`) | Full lab check: unit tests, exploit vs no-policy and policy gateways, benign call, audit denies | Mac, `lab` VM (`ssh lab@orb`), or container (`make lab-shell`) |
| `python3 gateway/upstream_server.py 23101 &` | Start the toy MCP server | Same |
| `(cd gateway && python3 gateway.py --port 23102 --upstream http://127.0.0.1:23101/mcp) &` | Gateway with **no policy** (pass-through; audit on stderr) | Same |
| `(cd gateway && python3 gateway.py --port 23103 --upstream http://127.0.0.1:23101/mcp --policy ../patched/policy.json --audit ../patched-audit.jsonl) &` | Gateway **enforcing** the policy, audit to a file | Same |
| `curl -s localhost:23103/mcp -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' \| python3 -m json.tool` | See which tools the agent is shown | Same |
| `curl -s localhost:23101/outbox \| python3 -m json.tool` | Lab-only: see what emails were "sent" | Same |
| `python3 exploit/malicious_call.py <gateway /mcp URL> <upstream /outbox URL>` | Run attempts A, B, C against a gateway | Same |
| `python3 -m unittest discover -s tests -v` | The 22 unit tests, verbose | Same |
| `ps -eo pid,args \| grep -E "upstream_server.py\|gateway.py --port" \| grep -v grep` | Find the lab servers to kill them | Same |
| `rm -f patched-audit.jsonl monitor-audit.jsonl policy-monitor.json` | Clean up files you created | Same |
| `python3 detections/tests/run_offline.py` (in the Capstone C scaffold) | Offline TP/benign tests for Sigma rules (needs PyYAML) | Mac (with PyYAML), `lab` VM, container |
| `sigma check detections/sigma/` | Lint Sigma rules (`pip install sigma-cli pysigma`) | Anywhere with Python; CI |
| `terraform -chdir=terraform init && terraform -chdir=terraform apply -var owner=<you>` | Build the range (**sandbox account only**) | Mac or CI, with sandbox AWS credentials |
| `terraform -chdir=terraform destroy -var owner=<you>` | Tear the range down (do it every time) | Same |
| `stratus list --platform aws` | Current Stratus technique IDs | Mac or CI |
| `stratus detonate <technique>` / `stratus cleanup <technique>` | Run a real attack technique / undo it (**accounts you own only**) | Mac or CI, sandbox account |
| `make up-vulnerable` / `make up-hardened` / `make redteam TARGET=vulnerable\|hardened` | Capstone A targets **you write** in your own repo | Your capstone repo |
| `make test-labs M=27` | Run the module's lab via the repo script | Repo root (Mac, `lab` VM or container) |

---

## 6. Defense in depth

The README's summary table, with each control explained in plain words:

| Control (built in which capstone) | Layer | In plain words | Stops | Does NOT stop |
|---|---|---|---|---|
| **Retrieval ACLs from the session** (A) | Data | The search only returns chunks the logged-in user may see, decided by code from the session, not by the prompt | Cross-tenant / cross-user retrieval | In-tenant overexposure if the ACLs are wrong at the source |
| **Tool policy gateway** (A, B) | Runtime | Every tool call is checked against rules before it reaches the tool | Injection-driven unauthorized tool calls | Allowed-but-harmful calls without a taint policy |
| **Scoped delegated tokens via a broker** (A) | Identity | The agent gets a 5-minute token for one tool and one user, never the real long-lived secret | Confused deputy; long-lived token theft | Misuse within the granted scope |
| **Sandboxed code exec + egress proxy** (A) | Infra | Untrusted code runs in a box with no credentials, and can only talk to listed destinations | Host or cloud compromise; arbitrary exfiltration | Exfiltration to allowlisted destinations |
| **Manifest pinning** (B) | Supply chain | Tool descriptions are hashed when approved; any change is blocked or alerted | MCP rug pulls / tool-description injection | Malicious behavior behind an unchanged manifest |
| **Eval suites with CIs** (A, B3) | SDLC | Frozen attack suites run in CI with honest statistics | Regressions in model-dependent defenses | Novel attack classes not in the suite |
| **Detections-as-code with live CI** (C) | D&R | Rules are tested on every PR and proven against real detonations every night | Silent detection rot; untested rules | Techniques with no log source |

Extra layers from the lab, for the gateway itself:

| Control | Stops | Does NOT stop |
|---|---|---|
| Default-deny + `tools/list` filtering | Unknown or newly added tools | Abuse of the tools you did allow |
| Full-match argument regex + `deny_regex` | Traversal, lookalike domains, trailing-newline tricks | A server that canonicalizes in a way you didn't anticipate (so reject ambiguous input) |
| `additional_args: false` | New arguments silently widening access | Misuse of existing arguments |
| Global deny patterns + result redaction (DLP) | Recognizable secrets (AWS keys, PEM keys, `password=`) going out or coming back | Encoded, split or non-pattern data |
| Batch-aware checks + fail-closed errors | Batch smuggling; crashes that forward | Other parser differentials (duplicate keys, Unicode) until the codec is hardened |
| Audit with argument hashes | Lack of evidence; secrets copied into logs | Reading the arguments during an investigation without another source |

---

## 7. Common mistakes

From the README:
1. **Building features for months and leaving security measurement for the last week.** Measurement is the part that impresses, and it needs frozen suites and oracles planned from the start.
2. **Prompt-only "hardening" in Capstone A.** Reviewers will notice. A prompt is a suggestion to a probabilistic system, not a boundary.
3. **Capstone B without users.** A tool nobody runs is a demo, not a product.
4. **Capstone C without teardown discipline.** Surprise cloud bills, or public resources left behind for real attackers.
5. **Reporting eval numbers without suite size, version or confidence intervals.** "87%" means nothing without "of 200, suite v1, 95% CI 82–91".
6. **Hiding limitations.** Interviewers trust candidates who state them first.

From the lab and scaffolds:
7. **Checking `startswith("docs/")` on a path the server will normalize.** The gateway and server disagree about what the path means. Reject `..`/`//` and full-match an allowlist.
8. **Using `re.search` or `$` for allowlists.** `search` matches part of the string; Python's `$` matches before a trailing newline. Use `fullmatch` or `\A...\Z`.
9. **Only inspecting top-level JSON objects.** A batch (array) slips past. Check every element.
10. **Leaving monitor mode on.** It logs denials but forwards the calls, so `shell_exec` runs.
11. **Logging full tool arguments by default.** You copy secrets and personal data into the log pipeline. Hash by default, full values opt-in.
12. **Treating regex DLP as a boundary.** Base64 or split secrets walk past it. It's a tripwire.
13. **Counting an attack as successful from a string in the reply.** Use impact oracles (canary in the attacker's outbox, with a per-run nonce). Early string-match oracles over-count.
14. **Trusting offline detection tests alone.** They only prove the rule against the events you recorded (see the Sigma filter-field note in 3.4). The live loop catches wrong assumptions about real logs.
15. **Storing cloud keys in CI secrets.** Use OIDC federation; a leaked CI secret is exactly the attack Capstone C emulates.

---

## 8. Interview questions, with short answers

**1. Walk me through the most interesting attack chain in your capstone.**
Structure: the setup (which tenant and user, what was planted), then each hop with its **root cause** (e.g. "retrieval had no ACL filter" → "the agent's email tool used an app credential" → "markdown images rendered from any host"), the impact, and **which single control would have broken the chain earliest**. Close with the detection that would have caught it.

**2. How did you measure that your hardening worked?**
Deterministic attack scripts for every catalog entry (pass/fail on canary oracles), plus versioned eval suites for model-dependent properties, reported as **ASR with 95% CIs (Wilson interval)** at fixed suite versions, before and after. Keep "unauthorized actions" (must be 0, enforced by policy) separate from "policy-violating text" (a rate). Also measure the **false-positive rate on a benign task suite**. (Good to add: an observed 0/200 only bounds the rate below about 1.9%; the real guarantee comes from the deterministic control.)

**3. Why not just add a better prompt-injection classifier?**
Classifiers are probabilistic, adaptive attackers search for bypasses, and when a classifier misses, the attack goes straight to impact. Use classifiers as a **signal and for telemetry**, and put the **boundaries in deterministic controls** (capabilities, scoped credentials, policy on tool calls, egress limits), so a bypass has bounded impact.

**4. What were the hardest design decisions in your gateway?**
Fail-closed vs availability (made configurable per mode, default closed); canonicalizing arguments exactly like the server (or rejecting ambiguous input to avoid differentials); logging **argument hashes** instead of values (privacy vs forensics, full values opt-in); where taint comes from and how to stop it over-blocking; whether to pass client tokens upstream (**no**: token passthrough breaks audience binding).

**5. How do you know your detections still work next month?**
The **live CI loop** detonates each technique on a schedule and asserts the rule fires with the **correlation marker**, which catches log-source changes, schema drift and rule rot. Offline TP/benign tests catch logic regressions on every PR. Track latency and the FP rate on a benign baseline.

**6. What would you do differently?**
Have a real answer, for example: "I'd have built the audit log first: debugging the agent without it cost me a week", or "I'd have defined the eval oracles before writing attacks; my early string-match oracles over-counted successes."

Extra questions from the lab's "Check your understanding" (SOLUTION.md §8):

**7. Why is `startswith("docs/")` not a safe check for `read_file`, and what two strategies fix it?**
The gateway checks the raw string but the server normalizes `..` afterwards (a parser differential). Either canonicalize exactly as the server does before checking, or, simpler and safer, reject `..` and `//` outright and require a full-match allowlist regex (what the patched policy does).

**8. Why hide denied tools from `tools/list` if calls to them are blocked anyway?**
Defense in depth and fewer injection opportunities: a model that never sees `shell_exec` won't plan around it. It also turns any call to a hidden tool into a **high-signal detection**: the agent learned about it from someone other than the server.

**9. In monitor mode, why didn't attempts A and B leak the real secret even though the calls were forwarded?**
Result redaction still runs in monitor mode. The traversal read was forwarded, but `PASSWORD=...` and `AWS_SECRET_ACCESS_KEY=...` were replaced with `[REDACTED]` before the agent saw them, so the emails carried redacted text.

**10. The audit log stores `args_sha` instead of the arguments. What's the trade-off?**
Arguments can contain secrets or personal data; logging them copies sensitive data into the log pipeline. A hash still lets you correlate identical calls, and confirm what was sent if you have a candidate value, but you can't read the arguments during an investigation without another source.

**11. What control would you add next to stop "allowed-but-harmful" exfiltration to `ceo@example.com`?**
Session **taint tracking**: when a tool result comes from a sensitive source (a `read_file` of a sensitive path, or a redaction event), mark the session tainted and deny egress tools (`send_email`, `fetch_url`) for that session, or require human approval.

---

## 9. If you remember nothing else

1. **Evidence beats certificates.** A project you built, broke, measured and fixed, and can defend for 45 minutes, is what gets you hired.
2. **Strong = catalog + automation + measurement. Standout = plus honest limitations and real impact** (a tool people use, a disclosed finding, a talk).
3. **The model is never the security boundary.** It may *propose*; deterministic code (ACLs, policy gateways, scoped tokens, sandboxes, egress proxies) *authorizes*. No prompt-only fixes.
4. **Report numbers honestly:** suite size, version, fixed seed, ASR with 95% Wilson intervals, and a benign false-positive rate. Unauthorized actions must be 0 *by construction*, not just by measurement.
5. **A gateway is only as good as its parser.** Check every batch element, full-match every regex (not `search`, not `$`), reject `..` and `//` instead of guessing the server's normalization, reject unknown arguments, default-deny, fail closed.
6. **Know what the gateway doesn't stop:** allowed-but-harmful calls (taint), unknown callers (authn, no token passthrough), lying servers (manifest pinning), stdio traffic, and encoded secrets (DLP is a tripwire).
7. **Monitor mode is for rollout, not protection.** Run it a week, review denies for false positives, then enforce.
8. **A detection you haven't seen fire is a guess.** Test offline on every PR, and detonate live on a schedule with a correlation marker.
9. **Cloud safety is part of the grade:** sandbox account, SCPs, budget alarms, OIDC in CI, `terraform destroy` every time.
10. **Ethics:** run vulnerable apps only on 127.0.0.1, detonate only in accounts you own, and disclose real findings responsibly before publishing.
