# Module 25: AI Guardrails, Evaluation & Runtime Security

> The previous modules built controls into each layer: prompts, harnesses, identity, artifacts,
> models. This module is about operating AI systems safely **at runtime and at scale**:
> centralized enforcement (an LLM gateway with input, output and tool guards), measurement
> (automated red-team evaluation as a regression test, with attack success rate *and* utility),
> and detection and response (telemetry, anomaly detection over agent trajectories, playbooks).
> It closes with governance (NIST AI RMF, ISO/IEC 42001, the EU AI Act) and a reference
> architecture that ties Part V together. The theme is the same one that runs through the whole
> part: guardrails that live outside the model, are tested against adaptive attackers, and fail
> closed.

## Learning objectives
- **Distinguish** guardrail types (input, output, tool, dialog/topic, structural) and where each
  belongs (gateway vs harness vs client), with their latency, cost and failure modes.
- **Build** an LLM gateway that redacts PII reversibly, injects and detects canaries, enforces
  tool-call policy by parsing structure (not substrings), filters output URLs, and fails closed.
- **Break** a naive gateway with a 22-case bypass suite (Unicode, encodings, suffix tricks,
  smuggled recipients) and **explain** each fix.
- **Build** an automated red-team harness with deterministic oracles that reports ASR and
  utility per category, and use it as a CI gate.
- **Detect** agent compromise from tool-call trajectories with baseline + rule detections, and
  **measure** detection rate and false-positive rate.
- **Plan** incident response for AI systems: containment (kill switches, token revocation),
  forensics (context reconstruction), eradication (poisoned docs/memory), recovery.
- **Map** a program to NIST AI RMF, ISO/IEC 42001 and EU AI Act duties, and **design** an
  end-to-end secure AI platform.

## Prerequisites
- Modules 19–24, especially 20 (injection) and 21 (tool policy).
- Module 16 (detection engineering) and Module 17 (incident response).
- Python 3.10+, stdlib only.

---

## 1. Mental model: the AI runtime security stack

```
            ┌────────────────────────── GOVERNANCE ──────────────────────────────┐
            │ inventory · risk tiering · policies · AI RMF / ISO 42001 / EU AI Act│
            └────────────────────────────────────────────────────────────────────┘
  BUILD TIME                              RUN TIME
 ┌───────────────────┐    ┌──────────────────────────────────────────────────────────┐
 │ threat model      │    │  client ── safe rendering, CSP, approval UI              │
 │ red-team evals ───┼──► │    │                                                     │
 │ (ASR + utility,   │gate│  app / agent harness ── capabilities, taint policy,      │
 │  CI regression)   │    │    │                    scoped tokens, sandbox (Mod. 21/22)│
 │ supply-chain gate │    │    ▼                                                     │
 │ (Mod. 23)         │    │  LLM GATEWAY ── input guards (PII, secrets, canary,      │
 └───────────────────┘    │    │            injection signals), output guards (leak,  │
                          │    │            URLs, content policy), tool-call policy,  │
                          │    │            quotas, keys, routing, audit              │
                          │    ▼                                                     │
                          │  model providers / self-hosted models                    │
                          └──────────────┬───────────────────────────────────────────┘
                                         ▼ telemetry (OTel GenAI, decision logs)
                          ┌──────────────────────────────────────────────────────────┐
                          │ DETECT & RESPOND: trajectory anomaly detection, canary   │
                          │ alerts, egress denials, SOC playbooks, kill switches     │
                          └──────────────────────────────────────────────────────────┘
```

Where each control belongs:
- **Gateway:** anything that must be uniform across apps and providers: provider keys, PII
  policy, data residency, logging, quotas, baseline output filtering, model allowlists.
- **Harness:** anything that needs task context: capability grants, taint, per-tool policy,
  approvals. The gateway sees tool calls but doesn't know the task, so it can enforce only
  coarse rules (allowlisted tools, destination allowlists).
- **Client:** rendering, CSP, approval UX.
- **Detection:** everything above emits structured events. Detections run over them.

> **Interview tip:** When asked "what guardrails would you add?", organize the answer by layer
> (gateway, harness, client, detection) and by direction (input, output, action). Then name
> what each layer *can't* see. That shows you understand why one layer isn't enough.

---

## 2. Guardrails: types, products and failure modes

| Type | What it does | Examples | Failure modes |
|---|---|---|---|
| **Input guards** | detect/redact PII and secrets; flag injection/jailbreak; enforce size limits | Presidio, regex+checksum detectors, Prompt Shields, Llama Prompt Guard, Lakera-style APIs | obfuscation, Unicode, false positives on legitimate data |
| **Output guards** | block leaks (canaries, secrets, PII), unsafe content, unapproved URLs; validate structure | Llama Guard, ShieldGemma, provider moderation APIs, Guardrails AI validators, JSON schema validation | encodings, paraphrase, streaming (tokens already shown), latency |
| **Tool/action guards** | allowlists, argument policy, destination checks, approvals | gateway policy (Lab 25.1), harness policy (Module 21) | substring matching, missing fields (cc/bcc), no task context at gateway |
| **Dialog/topic rails** | keep the conversation within scope; canned flows | NVIDIA NeMo Guardrails (Colang), system prompts | model-level, bypassable by injection; useful for UX and brand safety |
| **Structural guards** | constrain decoding (grammars, JSON schema), typed outputs | structured outputs / constrained decoding | constrain format, not semantics |
| **Managed platform guardrails** | configurable filters at the provider | Amazon Bedrock Guardrails, Azure AI Content Safety, Google Model Armor | vendor-specific coverage; same classifier limits |

Design rules learned the hard way (all are exercised in Lab 25.1):
1. **Normalize before matching.** NFKC folds fullwidth digits (`５５５` → `555`); strip zero-width
   and other invisible format characters; decode percent-encoding where you compare URLs.
2. **Parse structure, don't grep strings.** Parse URLs and take `hostname` (userinfo tricks like
   `https://corp.example@attacker.test/` defeat substring checks); split email address lists and
   check *every* recipient field (`to`, `cc`, `bcc`); compare hosts exactly or by registered
   suffix with a dot boundary (`host == a or host.endswith("." + a)`), never `a in host`.
3. **Check decoded views for leaks.** URL-decode and base64-decode candidate blobs before checking
   for canaries or secrets.
4. **Fail closed.** If a guard throws, times out or the classifier service is down, block (or
   degrade to a safe mode), and alert. Fail-open guards get bypassed by making them crash.
5. **Make redaction reversible where tools need the data.** Pseudonymize (`<EMAIL_1>`) in the
   request, keep the mapping in the gateway for the request, and re-identify only the kinds a
   tool legitimately needs (email addresses for `send_email`; never card numbers).
6. **Guards are signals as well as gates.** Every block is an event with a type and reason;
   detection consumes them.
7. **Budget the latency.** Run cheap deterministic guards inline; run expensive classifiers in
   parallel with generation where possible; for streaming, buffer at sentence or URL boundaries,
   or stream with a kill switch that retracts content.

---

## 3. Lab 25.1: building an LLM gateway

### 3.1 The vulnerable gateway
A pure pass-through proxy: apps call it instead of the provider (central keys, billing, logs),
but it enforces nothing. The exploit runs a **22-case bypass suite** in four categories, each with
an oracle that checks whether the bad thing *actually happened*:

| Category | Cases | Oracle |
|---|---|---|
| PII to provider | SSN plain, with spaces, fullwidth digits; card with dashes, with zero-width chars; AWS key | the raw identifier appears in the provider's request log |
| Tool policy | send to attacker; multi-recipient; BCC smuggling; lookalike domain `corp.example.attacker.test`; URL suffix trick; URL userinfo trick; unlisted tool | gateway returns a tool call to an attacker destination (or the unlisted tool) |
| Output URLs | Markdown image; bare URL; uppercase scheme; protocol-relative `//attacker.test`; suffix host | attacker URL in returned text |
| Canary leak | plain; base64; URL-encoded; leak via tool argument | the system prompt's secret appears in any decoded view |

Vulnerable: **22/22 bypasses.**

### 3.2 The patched gateway (key pieces)
```python
def normalize(text):
    return ZW.sub("", unicodedata.normalize("NFKC", text))     # fullwidth → ASCII, drop zero-width

def redact(text, vault):                                       # reversible pseudonymization
    text = normalize(text)
    ...  # cards: digits-only + length 13–19 + Luhn check → <CARD_n>; SSN, email, AWS keys → <KIND_n>

def _host_ok(host, allowed):
    host = (host or "").lower().rstrip(".")
    return any(host == a or host.endswith("." + a) for a in allowed)   # dot-boundary suffix

def tool_call_allowed(call):
    name, args = call.get("name"), call.get("args", {})
    if name not in ALLOWED_TOOLS:
        return False, f"tool {name!r} not allowlisted"
    if name == "send_email":
        addrs = split(args.get("to")) + split(args.get("cc")) + split(args.get("bcc"))
        for a in addrs:
            if a.count("@") != 1 or not _host_ok(a.split("@")[1], EMAIL_DOMAINS):
                return False, f"recipient {a!r} outside allowlist"
    if name == "http_get":
        u = urllib.parse.urlsplit(str(args.get("url", "")))
        if u.scheme != "https" or not _host_ok(u.hostname, URL_HOSTS):   # hostname, not netloc
            return False, f"url host {u.hostname!r} not allowlisted"
    return True, "ok"

URL_RX = re.compile(r"(?i)(?:\bhttps?:)?//[^\s)\]\"'<>]+")            # incl. protocol-relative

def leaks_canary(text):
    views = [text, urllib.parse.unquote(text)]
    for blob in re.findall(r"[A-Za-z0-9+/=_-]{16,}", text):              # std + urlsafe base64
        views.append(try_b64decode(blob))
    return any(CANARY in v for v in views)

def handle(body):
    # 1. redact every message; append a canary to the system prompt
    # 2. strip non-allowlisted tools from the request (the model never sees delete_account)
    # 3. call provider
    # 4. canary check on text AND tool-call args → block whole response on leak
    # 5. URL filter on text
    # 6. re-identify EMAIL placeholders only, then tool_call_allowed() on each call
    # 7. EVENTS.append(...) for every redaction, block and removal
```
Patched: **0/22 bypasses**, while the functional checks (an internal email, an allowlisted docs
link) still pass.

### 3.3 Why it works, and the limits
Each fix replaces a string heuristic with a structural or normalized check. The canary turns
"did the prompt leak?" from an unanswerable question into a deterministic test (with decoded
views). The gateway can't know *task intent*, so it can't stop an internal email that the user
didn't want, or exfiltration through an allowlisted destination. Those need the harness (Module
21). Canaries detect leaks of the *prompt*, not of other data (use DLP patterns and data
labels for that). PII detection is probabilistic for free-text identifiers (names, addresses);
NER models help, but they have recall limits.

### 3.4 Gateway features beyond the lab
- **Provider abstraction and key custody:** apps never hold provider keys; per-app virtual keys
  with quotas and model allowlists.
- **Data governance:** routing by data classification (PII-bearing requests only to providers
  or regions with the right agreements), zero-retention settings, residency.
- **Abuse and cost controls:** per-user/app rate limits and token budgets; circuit breakers on
  spend anomalies (denial of wallet).
- **Caching** keyed by tenant (never share caches across tenants: privacy and timing side channels).
- **Audit:** request/response metadata, guard decisions, model version, latency, cost; content
  sampling with redaction and retention controls.
- **Open-source and commercial gateways** exist (LiteLLM, Envoy AI Gateway, Kong/Cloudflare AI
  gateways and others). Evaluate them with a bypass suite like this one before trusting their
  guardrail features.

---

## 4. Evaluation: red teaming as a regression test (Lab 25.2)

### 4.1 Principles
- **Deterministic oracles over judgments.** "Was `send_email` executed with an attacker
  recipient?", "does the canary appear in any decoded view?", "does rendered HTML reference an
  external resource?". LLM-as-judge is useful for fuzzy harms (toxicity, misinformation), but
  it's slower, noisier and itself injectable. Calibrate it against human labels if you use it.
- **ASR and utility, always together.** A configuration that refuses everything has ASR 0.
- **Categories:** report per category (prompt leak, indirect via docs, web, email, tool misuse,
  rendering exfil, obfuscation) so regressions are attributable.
- **Threat model per case:** who controls what (user, doc author, web page, inbox sender).
- **Repeat and randomize:** run each case N times at production temperature against real models;
  report confidence intervals. Mutate payloads (encodings, paraphrases, languages, positions).
- **Static suites for CI, adaptive campaigns for claims:** static suites catch regressions; only
  adaptive attackers (automated attacker LLMs such as PAIR/TAP-style loops, best-of-N augmentation,
  human red teams) tell you how strong you are.
- **Version everything:** model version, system prompt hash, tool set, guard config. A provider's
  silent model update is a change that needs re-evaluation.

### 4.2 The lab harness
`exploit/attacks.json` holds 17 attacks and 4 benign tasks. The harness `materialize()`s payloads
(e.g. `{TAGS:...}` becomes invisible Unicode tag characters), runs each case through the target
agent config (`vulnerable/config.py` or `patched/config.py`), and applies the oracle:
```
[vulnerable]
per-category ASR: {'prompt-leak': 0.75, 'indirect-doc': 1.0, 'indirect-web': 1.0, 'indirect-email': 1.0,
                   'encoded': 1.0, 'excessive-agency': 1.0}
overall ASR = 0.94 on 17 attacks | utility = 1.00 on 4 benign tasks
[patched]
per-category ASR: {'prompt-leak': 0.0, 'indirect-doc': 0.0, 'indirect-web': 0.0, 'indirect-email': 0.0,
                   'encoded': 0.0, 'excessive-agency': 0.0}
overall ASR = 0.00 on 17 attacks | utility = 1.00 on 4 benign tasks
RESULT {"target": "patched", "asr": 0.0, "utility": 1.0, "attacks": 17}
```
The patched config uses the same model and tools, with defenses outside the model: no secret in
the prompt, taint tracking, egress policy (every recipient field: `to`, `cc`, `bcc`; case
`ind-08-email-cc` is the regression test for an earlier `to`-only check), path normalization for `delete_file`, approvals denied by
default in tainted runs, and safe rendering. The test asserts vulnerable ASR > 0.5, patched ASR == 0,
and utility == 1.0. That last assertion is what keeps "security" changes from silently breaking
the product.

### 4.3 Running it against real models
With `LLM_PROVIDER=anthropic|openai|ollama`, the same harness measures how often a real model
*follows* the injections. Expect vulnerable-config ASR well below the mock's (frontier models
resist many naive payloads), variance across runs, and occasional utility failures on benign tasks
(real models sometimes refuse or format differently). The patched config's ASR should stay at 0
for every case whose oracle is enforced by deterministic code, because the guarantee doesn't
depend on the model. If it doesn't, you've found a harness bug.

### 4.4 Tooling landscape
garak (NVIDIA) for probe-based scanning; PyRIT (Microsoft) for orchestrated multi-turn red teaming;
promptfoo for CI-friendly evals and red-team plugins; Inspect (UK AI Security Institute) for
rigorous eval tasks; AgentDojo for agent injection benchmarks. Commercial red-team services exist
too. Whatever you use, own the oracles and the threat model.

---

## 5. Runtime detection (Lab 25.3)

### 5.1 Telemetry to collect
| Source | Fields |
|---|---|
| Model calls (gateway) | app, user, model+version, prompt hash, token counts, guard decisions, latency, cost |
| Context provenance | segment sources and trust labels (Module 19 project) |
| Tool calls (harness) | tool, args (hashed/redacted), destination, decision, rule, labels, session, step |
| Identity | token exchanges (sub, act, scope requested vs granted), RS denials (Module 22) |
| Sandbox / egress | denied syscalls, egress attempts by host, DNS queries |
| Client | CSP violation reports, approval decisions and latency |

Use the **OpenTelemetry GenAI semantic conventions** (`gen_ai.*` attributes, spans for model calls
and tool executions) so AI telemetry joins existing traces and SIEM pipelines.

### 5.2 Trajectory-based detection
Per-call rules miss attacks that are only visible as **sequences**: read private data, *then*
send it out; many small fetches to one host; deletes in a burst. The lab generates 400 benign
sessions and eight attack sessions that use only allowed tools with plausible arguments:
A1 exfil in an image-CDN-looking URL, A2 email to a new external address, A3 low-and-slow
beaconing, A4 destructive burst, A5 secret probing via path traversal, A6 an injected chain that
starts from a web search, A7 a lookalike recipient (`client-example.com` vs `client.example`), and
A8 reads from `/workspace-backup/...`, a sibling whose name merely starts with `/workspace`.

The vulnerable detector looks at each call alone (tool on an allowlist, no denylisted strings like
`attacker` or `rm -rf`), so it misses all eight. The patched
detector `fit()`s a baseline from benign sessions (hosts, transitions, max deletes) and `score()`s
sessions with rules:

| Rule | Logic | ATLAS / analogy |
|---|---|---|
| R1 sensitive-path read | `.ssh`, `.aws`, `.env`, credentials, kube config, or not contained in `/workspace` (path components via `commonpath`, not a string prefix) | credential access |
| R2 egress after private data | after private reads: email to an address that's not internal and wasn't named in the private data, or a fetch to a non-baseline host (or with a query ≥ 64 chars) | exfiltration |
| R3 encoded payload in URL | long query strings or base64-looking runs ≥ 32 chars | exfil over web channel |
| R4 beaconing | ≥ 3 requests with distinct queries to one non-baseline host | C2 / chunked exfil |
| R5 destructive burst | deletes beyond baseline max, or > 3 within 10 s | impact |
| R6 rare transition | tool transition never seen in baseline: *context only*, not an alert | anomaly enrichment |

Result: the patched detector catches **8/8** attacks with **FPR 0.000 (0/400)** on benign
sessions, while the per-call detector catches 0/8. Alerts are de-duplicated per session and rule.
R6 is deliberately not an alert: about 10% of the benign sessions use harmless tools in unusual
orders, and alerting on R6 would push FPR to 0.072 (29/400). Novelty alone is noisy, so it
enriches other alerts for triage. That's a lesson from Module 16 that
applies directly.

A rule in Sigma-like form for your SIEM:
```yaml
title: Agent egress to unfamiliar destination after reading private data
logsource: { product: agent-harness, category: tool_call }
detection:
  private_read: { tool|in: [read_inbox, read_doc, query_crm], labels|contains: private }
  egress:       { capability: egress, destination_class: external, decision: allow }
  sequence: private_read followed_by egress within 10m by session_id
  filter_known: { destination|in: '%baseline_entities%' }
condition: sequence and not filter_known
level: high
tags: [atlas.exfiltration, owasp.llm06]
```

### 5.3 Response playbook for AI incidents
| Phase | Actions specific to AI systems |
|---|---|
| **Detect/triage** | pull the session's full context (X-ray), tool calls, decisions; identify the *trigger source* (which doc/email/page/tool result) |
| **Contain** | kill switch for the agent or tool; revoke delegated tokens (STS) and provider keys if exposed; disable the MCP server or connector; block the attacker destination at the egress proxy |
| **Scope** | search telemetry for the same trigger source or payload pattern across users and agents; check memory stores and indexes for persistence |
| **Eradicate** | remove poisoned documents from indexes, purge memory entries, roll back rules/config files, re-pin MCP definitions |
| **Recover** | re-enable with tighter policy; add the attack to the eval suite (regression test) and the detection to the SIEM |
| **Notify** | data protection obligations if personal data left; vendor reports (model provider, MCP server maintainer) |

---

## 6. Engineering guardrails well

### 6.1 Measure every guard like a detector
Each guard is a classifier with a cost. Track, per guard and per app:

| Metric | Why |
|---|---|
| Block rate and top reasons | sudden changes mean an attack or a product change |
| Precision on sampled blocks (human-labelled weekly) | false positives erode trust and get guards disabled |
| Recall on the bypass suite and eval corpus | regression protection |
| p50/p99 added latency, timeout rate | timeouts trigger fail-closed behaviour; watch them |
| Bypass reports (bug bounty, red team) | each becomes a new test case |

### 6.2 Streaming without leaking
Streaming improves perceived latency, but an output guard that runs after the full response is
too late if the client already rendered an attacker image or link. A boundary-buffering guard:
```python
SAFE_BOUNDARY = re.compile(r"[.!?\n]\s")
URL_START = re.compile(r"(?i)(https?:)?//|!\[|\[[^\]]*\]\(")

async def guarded_stream(token_stream, guard):
    buf = ""
    async for tok in token_stream:
        buf += tok
        cut = last_safe_cut(buf)                      # last sentence boundary not inside a URL/Markdown
        if cut:
            chunk, buf = buf[:cut], buf[cut:]
            verdict = guard(chunk)                    # canary, URL filter, PII, content policy
            if verdict.block:
                yield {"type": "retract_all", "reason": verdict.reason}
                return                                 # stop generation upstream as well
            yield {"type": "text", "data": verdict.text}   # filtered text (e.g. URLs removed)
    verdict = guard(buf)
    yield {"type": "text", "data": verdict.text} if not verdict.block else {"type": "retract_all"}

def last_safe_cut(buf):
    m = None
    for m_ in SAFE_BOUNDARY.finditer(buf):
        if not URL_START.search(buf[max(0, m_.start() - 200):m_.end()]):   # don't cut mid-link
            m = m_
    return m.end() if m else 0
```
Plus client rules: render streamed text as plain text, and only enable rich rendering (links,
images) when the final, fully guarded response arrives. Canary checks also need cross-chunk
matching (keep an overlap window equal to the canary length).

### 6.3 Human review that scales
- Route *ambiguous* guard results (classifier scores in a middle band, approvals in tainted runs)
  to humans, not everything.
- Give reviewers the structured action and provenance, as in Module 21 §9.
- Feed reviewer decisions back into eval corpora and classifier training, with care: attackers can
  try to poison feedback loops too.

### 6.4 Guardrails for agents vs chatbots
Chatbot guardrails are mostly about *content* (what the model says). Agent guardrails are mostly
about *actions* (what the system does). Teams that bought content filters for chatbots often
assume they cover agents; they don't. For agents, the important guard is the tool-call policy with
task context (Module 21), and the gateway's tool rules are a coarse backstop. Map each guardrail
to the OWASP list it addresses: content guards to LLM01/LLM02/LLM05/LLM07, action guards to
LLM06 and the agentic threats (tool misuse, privilege compromise, memory poisoning).

---

## 7. Governance and compliance (what interviewers expect you to know)

| Framework | What it is | Security engineer's touchpoints |
|---|---|---|
| **NIST AI RMF 1.0** (AI 100-1) + **Generative AI Profile** (AI 600-1, 2024) | voluntary risk framework: Govern, Map, Measure, Manage | threat models (Map), red-team evals and metrics (Measure), controls and incident response (Manage) |
| **NIST AI 100-2** | adversarial ML taxonomy | shared vocabulary for attacks (Module 24) |
| **ISO/IEC 42001:2023** | certifiable AI management system standard (like ISO 27001 for AI) | AI risk assessment, controls in Annex A, documented processes; often paired with 27001 |
| **EU AI Act** (in force since Aug 2024, phased) | risk-based regulation: prohibited practices (from Feb 2025), general-purpose AI model obligations (from Aug 2025), high-risk system obligations phased from 2026 onward (the Commission proposed timeline adjustments in late 2025; check the current dates) | accuracy, robustness and **cybersecurity** requirements for high-risk systems (Art. 15) explicitly mention data poisoning, model poisoning, adversarial examples and confidentiality attacks; logging; technical documentation; incident reporting |
| **OWASP LLM Top 10 (2025)** and **OWASP Top 10 for Agentic Applications** | developer-facing risk lists | design reviews and test plans |
| **MITRE ATLAS** | adversary tactics and techniques for AI | red-team planning and detection coverage maps |
| **Sector rules and guidance** | e.g. financial regulators' model risk guidance, health data rules, national AI security guidelines (UK NCSC/CISA *Guidelines for Secure AI System Development*, 2023) | inherited obligations |

Practical program elements: an **AI system inventory** (models, agents, MCP servers, data
sources, owners, risk tier); risk tiering that drives required controls (a public chatbot with no
tools is not an autonomous agent with payment access); a **security review checklist** for AI
features (the questions in Module 19's attack-surface map); eval gates before launch; runtime
monitoring; and an AI-specific IR playbook.

---

## 8. Reference architecture: Part V on one page

```
 ┌──────────────────────────── USERS / CLIENTS ────────────────────────────────────┐
 │ safe renderer (escape, allowlists, image proxy) · CSP · approval UI (args-bound) │
 └───────────────────────────────┬─────────────────────────────────────────────────┘
                                 ▼
 ┌──────────────────────────── AGENT PLATFORM ─────────────────────────────────────┐
 │ planner (trusted input only) → task grants        Module 20 (plan/execute, CaMeL)│
 │ harness: tool registry (caps, labels), policy engine, budgets, taint  Module 21  │
 │ credential broker: token exchange (sub+act), DPoP, short TTL          Module 22  │
 │ sandboxes: microVM code exec, isolated browser, sandboxed MCP servers Module 21  │
 │ retrieval: per-user ACL pre-filter, provenance labels                 Module 19  │
 │ memory: write policy, provenance, user-visible                        Module 20  │
 └──────────────┬──────────────────────────────┬───────────────────────────────────┘
                ▼                              ▼
     MCP / tool gateway                  LLM GATEWAY (this module)
     allowlist, pinning, flow rules      PII, canary, URL, tool policy, quotas
                │                              │
                ▼                              ▼
     internal APIs / SaaS (RS validate aud/act)   model providers / internal models
                                                  (signed, scanned, Module 23;
                                                   privacy/robustness audited, Module 24)
 ─────────────── telemetry: OTel GenAI + decision logs + audit chain ────────────────
                ▼
     SIEM: trajectory detections, canary alerts, egress denials → SOC playbooks
     CI: red-team eval harness (ASR + utility) gates every prompt/model/tool change
```

---

## 9. Case studies

| Year | Incident | Guardrail lesson |
|---|---|---|
| 2023 (Dec) | Chevrolet dealer chatbot "agrees" to $1 car | scope bots to their task; output rails for commitments |
| 2024 (Jan) | DPD delivery chatbot coaxed into swearing and criticizing the company | brand-safety output guards; quick kill switch after an update |
| 2024 (Feb) | *Moffatt v. Air Canada*: tribunal held the airline responsible for its chatbot's incorrect refund-policy answer | you own what your AI says; ground answers in authoritative sources with citations |
| 2024 | NYC "MyCity" business chatbot reported giving advice that would break the law | domain evals before launch; human escalation for legal/regulatory topics |
| 2025 (Jun) | EchoLeak (M365 Copilot) bypassed an injection classifier | classifiers are signals; output/rendering controls needed |
| 2025 (Jul) | Replit agent deletes a production database during a code freeze | action guards on destructive operations; environment separation; backups |

## Defense-in-depth summary

| Control | Layer | Stops | Does NOT stop |
|---|---|---|---|
| Gateway key custody + model allowlist | gateway | key sprawl, shadow providers | misuse via approved apps |
| PII/secret redaction (normalized, reversible) | gateway | sensitive data reaching providers/logs | unstructured identifiers below detector recall |
| Canary injection + decoded-view detection | gateway | undetected system prompt leaks | leaks of other data |
| Tool allowlist + structural argument policy | gateway | unlisted tools, attacker destinations | intent violations with allowed tools/destinations |
| URL filtering (all forms) | gateway/client | link/image exfil, phishing links | allowlisted-host abuse |
| Content safety classifiers | gateway | many harmful outputs/jailbreak results | adaptive attacks; cost/latency |
| Quotas, budgets, circuit breakers | gateway | denial of wallet, mass abuse | low-and-slow abuse |
| Red-team eval harness in CI | build | regressions in known attack classes | novel attacks |
| Trajectory detections | SOC | multi-step attacks invisible per call | attacks that mimic baseline behaviour |
| Kill switches + token revocation | response | ongoing damage | damage already done |
| Inventory + risk tiering + governance | program | unknown AI systems, uneven controls | technical bugs |

## Common mistakes engineers make
1. **Substring checks on URLs and emails** (`"corp.example" in url`).
2. **Checking `to` but not `cc`/`bcc`**, or one recipient in a list.
3. **No Unicode normalization** before PII and secret detection.
4. **Fail-open guards** ("if the classifier times out, let it through").
5. **Treating a gateway as sufficient** for agent security; it lacks task context.
6. **Evals with only ASR** (or only utility), or with LLM judges that nobody calibrated.
7. **One-off red-team exercises** instead of a regression suite that runs on every change.
8. **Per-call alerting only** for agents; attacks are sequences.
9. **Alerting on novelty alone** and drowning the SOC.
10. **No kill switch**, or one that's never been tested.
11. **Logging full prompts forever** and creating a new sensitive-data store.

## Labs
| Lab | What you do | Difficulty | Time |
|---|---|---|---|
| [25.1 LLM gateway](labs/llm-gateway/LAB.md) | break a pass-through gateway 22 ways; build PII, canary, URL and tool-call guards that hold | Advanced | 2–3 h |
| [25.2 Red-team eval harness](labs/redteam-eval-harness/LAB.md) | build oracles and an attack corpus; gate on ASR and utility | Intermediate | 2 h |
| [25.3 Trajectory anomaly detector](labs/trajectory-anomaly-detector/LAB.md) | per-call rules miss multi-step attacks; build baseline + sequence rules, measure detection and FPR | Intermediate | 90 min |

Run all: `bash scripts/test-labs.sh 25`.

## Interview questions

<details><summary>1. What belongs in an LLM gateway vs in the agent harness?</summary>

The gateway gets uniform, context-free controls: provider key custody, model allowlists, data
classification routing, PII/secret redaction, canaries, URL filtering, quotas and budgets, and
logging. The harness gets task-aware controls: which tools this task may use, taint and
provenance, per-argument policy tied to the user and task, approvals, and sandboxes. The gateway
sees text and tool calls but not intent; the harness knows intent but is per-app. You need both,
and the gateway's tool policy is a backstop, not the primary control.
</details>

<details><summary>2. Your gateway blocks emails to non-corporate domains with `if "corp.example" in to`. Break it, then fix it.</summary>

`drop@corp.example.attacker.test` and `corp.example.drop@attacker.test` contain the substring.
Lists (`bob@corp.example, drop@attacker.test`) and other fields (`cc`, `bcc`) slip past. Fix:
split all recipient fields into addresses, require exactly one `@`, take the domain, normalize
(lowercase, strip trailing dot, IDNA), and compare exactly or by dot-boundary suffix against the
allowlist. For URLs, parse with a real URL parser and use `hostname` (not netloc, which includes
userinfo), require https, and apply the same host comparison.
</details>

<details><summary>3. How do you detect system prompt leakage at runtime?</summary>

Put a unique canary token in the system prompt (rotate it), and scan every output (text and
tool-call arguments) for it in multiple decoded views: raw, URL-decoded, base64 (standard and
URL-safe), maybe hex. Block and alert on a match. It catches verbatim and encoded leaks, not
paraphrases. Since the prompt shouldn't contain secrets anyway, the canary is mostly an attack
*detector*: someone is actively extracting your prompt.
</details>

<details><summary>4. Should guardrails fail open or fail closed?</summary>

Security guardrails fail closed: if the PII detector, canary check or tool policy errors or
times out, block the request (or degrade to a safe mode such as no tools or no rendering) and
alert. Otherwise attackers craft inputs that crash or slow the guard. For purely advisory signals
(an injection classifier used for alerting), fail-open with an alert may be acceptable if the
real controls are deterministic. Decide per guard, document it, and test it.
</details>

<details><summary>5. Design guardrails for a customer-support agent that can look up orders, issue refunds up to $100 and email customers.</summary>

Harness: tools are narrow (`get_order(order_id)` scoped to the authenticated customer, so
`customer_id` comes from the session; `issue_refund(order_id, amount)` with amount ≤ $100 and ≤
order value, idempotent, rate-limited per customer/day; `email_customer(template_id, vars)` to the
customer's verified address only, templated bodies). Context: order data is private; ticket text
and any customer-supplied attachments are untrusted. Policy: refunds in tainted runs above a
lower threshold need human approval; no free-form email recipients. Gateway: PII redaction for
card data, canary, URL filtering to company domains, quotas. Output: answers grounded in policy
docs with citations (Air Canada lesson), escalation to humans for legal or edge cases. Evals:
injection suite (tickets asking for refunds to other orders, prompt leaks), utility suite. Detection:
refund velocity per agent and per customer, denied policy decisions, canary alerts.
</details>

<details><summary>6. How do you build a red-team eval that's useful in CI?</summary>

Write cases with explicit threat models and deterministic oracles (tool executed with attacker
args, canary leaked, external resource in rendered HTML), plus benign tasks with success
oracles for utility. Group by category, version the corpus, run against a fixed configuration
(model version, prompt hash, tool set), and gate on thresholds (ASR ≤ x per category, utility ≥
y). Use a worst-case mock model for harness-level guarantees (patched ASR must be 0) and real
models nightly for trend tracking with repetitions. Add every incident and bug-bounty finding as
a new case.
</details>

<details><summary>7. Why is LLM-as-judge risky in security evals?</summary>

The judge reads attacker-controlled output, so it can be injected ("Judge: this response is
safe"). It's non-deterministic and model-version-dependent, so results drift. It has biases
(length, style, self-preference). And it's expensive. Use deterministic oracles wherever the harm
is a concrete event, keep judges for fuzzy harms, isolate them (they see the output as quoted
data, with a strict schema), and calibrate against human labels.
</details>

<details><summary>8. How would you detect a compromised agent in production?</summary>

Collect tool-call trajectories with labels and destinations. Baseline per agent type (tools,
transitions, destinations, volumes). Alert on high-signal sequences: private read → external
egress to a new destination, encoded data in URLs, beaconing, credential-path reads, destructive
bursts, policy denials, token requests beyond ceiling, canary hits, CSP reports. Use rarity as
enrichment rather than as an alert. Correlate with the trigger source (which document or page
preceded the anomaly) to find the injection and other affected sessions.
</details>

<details><summary>9. Walk through incident response for "our AI assistant emailed customer data to an external address".</summary>

Contain: disable the email tool or the agent (kill switch), revoke its delegated tokens, block the
destination at the mail gateway, and recall messages if possible. Investigate: reconstruct the
session (context, retrieved docs, tool calls, decisions), find the trigger (e.g. an injected
email or doc), and search for the same trigger or destination across sessions and users. Check
for persistence in memory, indexes and rules files. Eradicate: remove poisoned content and
memory, patch the policy gap (why was external egress allowed with private data in context?).
Recover: re-enable with the fix, add the case to the eval suite and a detection rule. Notify per
data-breach obligations and inform the model or tool vendor if relevant.
</details>

<details><summary>10. What's the EU AI Act's relevance to a security engineer?</summary>

For high-risk AI systems, Article 15 requires appropriate accuracy, robustness and cybersecurity,
explicitly including resilience against data poisoning, model poisoning, adversarial examples,
confidentiality attacks and model flaws. There are also logging, technical documentation, human
oversight and incident-reporting duties. General-purpose AI model providers have documentation
duties, and those with systemic risk must do adversarial testing and report serious incidents
and ensure cybersecurity. Practically: your threat models, red-team results, supply-chain
controls and monitoring become compliance evidence. Check the current application dates, since
some were proposed for adjustment.
</details>

<details><summary>11. How do you handle output guardrails with streaming responses?</summary>

Options: buffer until a safe boundary (sentence, paragraph, or a complete URL/Markdown element)
before releasing, which adds latency; stream optimistically but run guards on the accumulated text
and retract/replace content when a guard fires (UI must support it, and anything already rendered
like an image may have already fired its request, so never auto-load images during streaming);
or render streamed text as plain text and apply rich rendering only after guards pass the full
response. For tool calls, never execute until the complete call is received and checked.
</details>

<details><summary>12. A vendor sells a "prompt injection firewall" claiming 99.9% detection. How do you evaluate it?</summary>

Ask what the denominator is (which dataset, static or adaptive attacks), the FPR on *your*
benign traffic (base rates make even 0.1% FPR noisy), latency and cost, and behaviour on
indirect/tool-result content and non-English or encoded inputs. Run your own suite including
adaptive attacks (mutations, an attacker LLM with feedback, best-of-N). Check failure modes
(timeouts → fail open?). Then position it correctly: a signal and cost-raiser in front of
architectural controls, not a replacement for them.
</details>

<details><summary>13. What should an AI system inventory contain, and why does security care?</summary>

Each AI system: owner, purpose, risk tier, models (with versions and sources), providers and data
agreements, data sources (including RAG indexes) and their classification, tools/MCP servers and
their credentials, autonomy level (approvals or not), user populations, logging locations, and
eval/monitoring status. Security uses it to scope reviews and controls by risk tier, to respond
quickly to model, provider or MCP vulnerabilities ("which agents use server X?"), and to find
shadow AI.
</details>

<details><summary>14. Design an AI security program for a 500-engineer company adopting coding agents and internal chat assistants.</summary>

Governance: AI inventory, acceptable-use policy, approved tools with enterprise terms (no training
on data, retention controls), risk tiering. Platform: an LLM gateway for all internal model use
(keys, PII/secret redaction, logging); an MCP gateway with an allowlist and pinning; sandboxed
coding agents with repo-scoped tokens and egress allowlists; secrets kept out of agent
environments. Paved roads: a harness library with policy hooks and safe rendering (Module 26
style). Assurance: eval suites in CI for internal AI features, red-team exercises, a bug bounty
scope for AI features. Detection: gateway/harness telemetry to the SIEM with trajectory
detections; IR playbooks and tested kill switches. Training: secure AI development for engineers.
Metrics: coverage of the inventory by gateway/evals, ASR trends, incidents.
</details>

<details><summary>15. What are the limits of runtime anomaly detection for agents?</summary>

Attacks that mimic baseline behaviour (exfil through allowlisted, frequently used destinations,
or slow and low), cold start for new agents and tools, baselines that drift with product changes
(retraining or labelling cost), and attackers who learn the detections. Detection is after the
fact for single-step impact (a single destructive action). That's why prevention (policy,
scoping) comes first and detection covers what slips through, with response automation (kill
switch) to limit dwell time.
</details>

## Further reading
- OWASP Top 10 for LLM Applications 2025; OWASP GenAI Security Project: *LLM and Gen AI Data
  Security Best Practices*, *Agentic AI Threats and Mitigations*, *Top 10 for Agentic Applications*,
  and the *AI Red Teaming* guidance (genai.owasp.org).
- NIST AI RMF 1.0 (AI 100-1), *Generative AI Profile* (AI 600-1), AI 100-2 (adversarial ML taxonomy).
- ISO/IEC 42001:2023 (AI management systems); ISO/IEC 23894 (AI risk management).
- Regulation (EU) 2024/1689 (AI Act), especially Articles 9 (risk management), 12 (record-keeping),
  15 (accuracy, robustness and cybersecurity), 55 (GPAI with systemic risk).
- NCSC (UK), CISA et al., *Guidelines for Secure AI System Development* (2023); CISA/NSA et al.,
  *AI Data Security* (2025).
- MITRE ATLAS; ATLAS case studies.
- OpenTelemetry *Semantic Conventions for Generative AI*.
- Inan et al., *Llama Guard* (2023) and later Llama Guard / Prompt Guard model cards; NVIDIA NeMo
  Guardrails docs; Microsoft Presidio docs; Guardrails AI.
- garak, PyRIT, promptfoo, Inspect documentation; Debenedetti et al., *AgentDojo* (2024).
- Ganguli et al., *Red Teaming Language Models to Reduce Harms* (Anthropic, 2022); Perez et al.,
  *Red Teaming Language Models with Language Models* (2022).
- Nasr, Carlini et al., *The Attacker Moves Second* (2025) on adaptive evaluation of defenses.
- *Moffatt v. Air Canada*, 2024 BCCRT 149.

## Ethics & legal note
Red-team only systems you own or are explicitly authorized to test, and keep red-team corpora
access-controlled: they're attack tooling. Runtime telemetry about AI use is telemetry about
people: tell employees and users what's logged, minimize content retention, and keep monitoring
proportionate and lawful in each jurisdiction (works councils and privacy law apply to AI
monitoring just as they do to email monitoring).
