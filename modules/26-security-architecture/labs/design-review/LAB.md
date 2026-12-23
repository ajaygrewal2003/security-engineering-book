# Lab 26.B: Design review exercise ("Assist", an AI support agent)

**Difficulty:** Advanced · **Time:** 3–5 hours (do it in one sitting, the way you would at work)
**Ports:** none (this lab is about reading, reasoning and writing)

## Goal

Review a realistic design doc for a multi-tenant SaaS feature with RAG and tools, find the planted
flaws, rate them, and write actionable findings. Then self-check against a reviewer answer key that
contains 19 planted flaws: 3 critical, 8 high and 8 medium.

Design review is the highest-leverage activity in a security org. A bug found in a design doc costs one
comment. The same bug found in production costs an incident, a disclosure and a rewrite. It's also a
staple of senior AppSec/ProdSec/AI-security interviews ("here's a design, what worries you?").

## How the test maps to vulnerable/patched/exploit

| Convention | In this lab |
|---|---|
| `vulnerable/` | `design-doc.md`: the design under review. `findings.json`: a **checkbox review** (TLS 1.3, add a WAF, rotate keys...) that misses everything important. |
| `patched/` | `findings.json`: the reference review. `design-doc-v2.md`: the revised design the team agreed to. |
| `exploit/` | `missed_flaw_attack.py`: plays the attacker who exploits whatever critical/high flaw the review missed. It **succeeds** against the checkbox review and **fails** against the reference review. |
| `reference/` | `answer_key.json` (spoilers!), `matcher.py`, and `check_findings.py`, your self-check. |

## Setup

Python 3 standard library. Nothing to start.

## Steps

1. **Don't open `reference/` or `patched/`.** Read `vulnerable/design-doc.md` once, end to end, without taking notes.
2. **Second pass: build the model.** Draw the DFD (Module 01): trust boundaries, data stores, principals.
   Ask of every arrow: *who is the principal, how is it authenticated, what authorizes this action, and what
   untrusted data crosses here?*
3. **Third pass: hunt systematically.** Use these lenses, one per pass:
   - Tenancy and isolation (where is `tenant_id` enforced, and by *what*?)
   - Identity and authorization (which identity executes each action? confused deputies?)
   - Untrusted input reaching powerful sinks (SQL/HTML, plus *LLM context → tools*)
   - Secrets and credentials (where they live, lifetime, blast radius)
   - Network exposure and egress
   - Data lifecycle (logging, retention, third parties)
   - Operability (kill switches, audit, rollout, incident response)
4. **Write findings** to `my-findings.json` in this directory, in this format:
   ```json
   {
     "reviewer": "you",
     "findings": [
       {
         "id": "R1",
         "component": "retrieval-service",
         "severity": "critical",
         "title": "Short, specific title",
         "description": "What's wrong, why it matters, how an attacker uses it.",
         "recommendation": "What to build instead (specific enough to put in a ticket)."
       }
     ]
   }
   ```
   Valid `component` values are the names in the doc: `support-widget`, `chat-gateway`, `auth-service`,
   `agent-orchestrator`, `retrieval-service`, `vector-store`, `tool-runner`, `ingestion-worker`,
   `billing-webhook`, `admin-console`, `observability`.
   Write **one finding per issue**. The checker credits each finding to at most one flaw, so a single
   "everything is insecure" finding earns one flaw, as it would from a real engineering team.
5. **Self-check:** `python3 reference/check_findings.py my-findings.json`. It shows coverage per severity
   and, for missed flaws, only the component (no spoilers). Iterate. When you're done:
   `python3 reference/check_findings.py my-findings.json --reveal`.
6. **Write the summary** a VP would read: launch / don't launch, the 3 blockers, and the conditions for launch.
7. **Compare** with `patched/findings.json` and `patched/design-doc-v2.md`.
8. `bash test.sh` verifies the lab machinery (and scores your `my-findings.json` if it's present).

**Passing bar:** every critical and high flaw covered, and at least 70% overall. Senior reviewers typically
find 14–17 of the 19 in one sitting. Finding all 3 criticals is the most important part.

## Hints

<details><summary>Hint 1: the critical theme</summary>

Search the doc for every security property that is enforced by **the system prompt**. Each one is a finding.
A prompt is a *request* to a probabilistic component, not a control.
</details>

<details><summary>Hint 2: follow the identities</summary>

For each tool, ask "whose permissions does this run with?" Then ask "what stops tenant A's anonymous
widget user from invoking it on tenant B's objects?"
</details>

<details><summary>Hint 3: the non-AI flaws</summary>

Half the flaws have nothing to do with AI: webhooks, admin exposure, JWTs, secrets in Git, root parsers,
logging. AI features ship on ordinary infrastructure, and attackers take the easiest path.
</details>

<details><summary>Hint 4: chains</summary>

Look for combinations: SSRF + unauthenticated internal services; parser RCE + a shared service account +
a shared JWT secret = forge staff sessions. Severity is about the chain, not the single link.
</details>

## Solution

**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

<details><summary>The 19 flaws (summary; full detail in reference/answer_key.json)</summary>

| # | Sev | Flaw |
|---|---|---|
| F01 | Crit | Shared vector index; tenant isolation only in the prompt |
| F02 | Crit | tool-runner uses a platform-admin service account (confused deputy) |
| F03 | Crit | Refund caps and email-change verification only in the prompt → anonymous ATO |
| F04 | High | Indirect prompt injection via email/attachments/KB/fetched pages; no HITL; classifier on chat only |
| F05 | High | `fetch_url` SSRF (metadata, internal services) |
| F06 | High | Unsigned billing webhook |
| F07 | High | Admin API on public LB, "authenticated" by `X-Internal-Request` header |
| F08 | Med | Shared break-glass password, no MFA |
| F09 | High | Shared HS256 JWT secret everywhere, 30-day tokens, no revocation |
| F10 | Med | No service-to-service authn ("VPC is the trust boundary") |
| F11 | High | CRM key committed to Git |
| F12 | High | Untrusted parsers as root, shared SA/namespace/nodes |
| F13 | High | Full prompts/PII logged to third party, indefinite retention |
| F14 | Med | Markdown image rendering → zero-click exfil |
| F15 | Med | No rate limits → DoS / denial of wallet |
| F16 | Med | Tamperable audit trail without principal attribution |
| F17 | Med | No per-tool kill switch; all tools on for beta |
| F18 | Med | Auto-indexing tickets → cross-customer leak and KB poisoning |
| F19 | Med | Standing staff access to all tenant conversations |
</details>

## Why the "patch" works

The reference review is complete because it applies the lenses *systematically*, and v2 of the design
fixes the root cause shared by the three criticals: **security decisions are made by deterministic code
keyed on authenticated session attributes, never by the model.** Retrieval filters on the session's
tenant, tools run with per-conversation down-scoped tokens, and a policy engine (not a prompt) decides
which tool calls run. What it doesn't cover: within-policy manipulation (a wrong but allowed answer)
remains a *residual risk* and is written down, with an owner, in the v2 doc.

## Detection idea

For each critical finding, the review should also name the signal that would catch exploitation if the
control failed. F01: retrieval results whose `tenant_id` differs from the session's (log and page,
because it should be impossible). F02/F03: tool calls whose object owner differs from the session's
customer. F04: state-changing tool calls in sessions whose context includes email or web content.
"Should be impossible" invariants make the best detections: near-zero false positives.

## Stretch goals

1. Write the **threat model** for v2 (STRIDE per element) and find what v2 still gets wrong. (There are at
   least two debatable choices. Hint: the image proxy and tenant-authored prompt additions.)
2. Turn your top 3 findings into **engineering tickets** with acceptance criteria and tests.
3. Time-box yourself to 45 minutes and redo the review. That's the interview format.
4. Write a design-review **checklist for AI features** for your org, based on what you missed.
