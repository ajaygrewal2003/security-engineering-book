# Lab 01.1: STRIDE from a JSON data-flow diagram

**Difficulty:** Easy-Medium · **Time:** 2-3 hours · **Language:** Python 3 (stdlib only)

## Goal

Turn threat modeling from a whiteboard ritual into something you can run in CI.

You get a DFD of **ShareBox**, a file-sharing SaaS with a "Summarize with AI" button, written as JSON. You will:

1. Run a generator that applies **STRIDE-per-element** to every element, then applies **boundary-crossing rules** to every flow that moves between trust zones.
2. Read the output like a reviewer: which threats are real, which are noise, which are missing.
3. Run the **attack-path search** (the "exploit"). It plays attacker over the open threats, starting from the internet, and tries to reach a confidential or restricted data store.
4. Fix the *design* (not code) in `patched/dfd.json` until the CI gate passes and the attack path is gone.

```
labs/dfd-stride/
├── vulnerable/dfd.json        ShareBox v1 as first designed
├── patched/dfd.json           ShareBox v2 after review
├── exploit/stride_gen.py      the STRIDE generator (+ --fail-on CI gate)
├── exploit/attack_path.py     attacker BFS over open threats (attack-tree branches)
├── worked-threat-model.md     the full human-written model for ShareBox
└── test.sh
```

## Setup

Nothing to install. Python 3.9+.

```bash
cd modules/01-threat-modeling/labs/dfd-stride
python3 exploit/stride_gen.py vulnerable/dfd.json | less
```

## Steps

1. **Draw it.** Before you read the tool's output, sketch `vulnerable/dfd.json` on paper: boxes for zones, circles for processes, parallel lines for stores, rectangles for external entities, and dashed lines for trust boundaries. Count the boundary-crossing flows. (Answer: all 13 flows cross a zone. That is normal for a tiered architecture, and it is exactly why boundaries deserve their own pass.)
2. **Predict.** Write down the three worst problems you can see *before* you run the tool. Compare later.
3. **Generate.**
   ```bash
   python3 exploit/stride_gen.py vulnerable/dfd.json
   python3 exploit/stride_gen.py vulnerable/dfd.json --format markdown > /tmp/tm.md
   python3 exploit/stride_gen.py vulnerable/dfd.json --fail-on high; echo "gate rc=$?"
   ```
4. **Triage.** For each open HIGH threat, decide: accept, mitigate, transfer, or avoid. Write one sentence of justification for each. A threat model without decisions is just a list.
5. **Attack.**
   ```bash
   python3 exploit/attack_path.py vulnerable/dfd.json
   ```
   Read the path. Then write it as an attack tree in ASCII (see the chapter, section 7).
6. **Fix the design.** Copy `vulnerable/dfd.json` to a scratch file and change *only design properties* (authn on flows, controls on elements, the LLM's tool list) until:
   ```bash
   python3 exploit/stride_gen.py scratch.json --fail-on high   # rc 0
   python3 exploit/attack_path.py scratch.json                 # EXPLOIT FAILED
   ```
   Compare with `patched/dfd.json`.
7. **Run the test:** `bash test.sh`.

## Hints

<details><summary>Hint 1: where is the unauthenticated boundary crossing?</summary>

Look for `"authn": "none"` on flows whose endpoints live in different zones. One faces the internet by design (share links), and one is an "internal" queue between the edge tier and the app tier. "It's internal" is not an authentication mechanism.
</details>

<details><summary>Hint 2: why does the attacker not need any credentials?</summary>

The attacker is a normal paying tenant. Their uploaded document is *data* that flows to the summarizer. The summarizer is an LLM holding `send_email` and `http_fetch`. Data becomes instructions. Follow the `untrusted_content` flags.
</details>

<details><summary>Hint 3: does adding a "prompt injection filter" control fix it?</summary>

No, and the tool deliberately has no such control. Filters are probabilistic. The structural fixes are: take away the dangerous tools (or require human approval for side effects), and scope the read tool's credentials to the requesting tenant. See Modules 20-22.
</details>

## Solution

**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

<details><summary>Show the design changes</summary>

| Flow / element | v1 (bad) | v2 (fixed) | Threat closed |
|---|---|---|---|
| `f03` share link | `GET /s/<sequential id>`, `authn: none` | 128-bit random, expiring token (`signed_url`) | S + E on f03 (enumeration / IDOR) |
| `share_svc` | no authn/authz/audit | validates token, authorizes file, logs | S/E/R on element |
| `f08` web_api → summarizer | Redis, no auth, plaintext | Redis+TLS with per-service ACL (`mtls`) | S/T/I on f08 |
| `summarizer.tools` | `read_file, send_email, http_fetch` | `read_file` scoped by a per-job downscoped token | E (prompt-injection confused deputy) |
| `summarizer.controls` | audit, rate limit | + authn, authz, input_validation, least_privilege, tenant_isolated_retrieval | T/I/E on element, I cross-tenant |
| `f12` summarizer → DB | plaintext Postgres | TLS | I/T on f12 |
| `audit_store` | normal bucket | append-only (object lock) | R on log store |

Note what did **not** change: the summarizer still reads attacker-controlled documents. Prompt injection is still *possible*. What is gone is its **blast radius**: the model can now only read the requesting tenant's file and write a summary. That is the right goal for an LLM feature: assume injection, cap the damage.
</details>

## Why the patch works

Every attack path in a DFD has to cross trust boundaries. The generator puts the strongest rules exactly there: authenticate the sender, encrypt, validate at the receiver, authorize the action, log it. The attack-path search shows that once no boundary has an open S/E threat, and no LLM with dangerous tools ingests untrusted content, an internet attacker has no edge to walk. The remaining risk is *inside* zones (a compromised web_api still reaches the bucket with its own IAM role). That is why the fixed design also narrows each service's IAM (least privilege), and why Module 13 covers IAM in depth.

**What the patch does not cover:** the tool only knows what the JSON says. If the DFD claims `authn: mtls` but production runs plaintext, the model is wrong. Close that gap by generating the DFD (or validating it) from real config: service-mesh policy, Terraform, OpenAPI specs.

## Detection idea

- **Design-time:** run `stride_gen.py --fail-on high` in CI on every change to `architecture/*.json`. A PR that adds a flow with `authn: none` across zones fails the build and pings security.
- **Run-time:** for each boundary flow, write the detection that proves the control holds. Examples: alert on any connection to the queue that is not from the web_api's workload identity; alert on share-link 404 rates per IP (enumeration); alert when the summarizer's egress goes anywhere but the LLM vendor.

## Stretch goals

1. Add **LINDDUN** privacy categories (linking, identifying, non-repudiation, detecting, data disclosure, unawareness, non-compliance) as a second pass, keyed on `data` labels like `"pii"`.
2. Emit a **Graphviz** `.dot` of the DFD with trust boundaries as clusters and open-threat flows in red.
3. Replace likelihood×impact with **CVSS v4 base vectors** per threat, and compare the rankings.
4. Parse an **OpenAPI** spec and a Kubernetes NetworkPolicy to *generate* the DFD, then diff it against the hand-written one. Drift between the two is itself a finding.
5. Make `attack_path.py` print **all** paths (not just the shortest) and render them as an attack tree with AND/OR nodes.
