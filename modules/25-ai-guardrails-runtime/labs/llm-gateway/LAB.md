# Lab 25.1: Build an LLM gateway that enforces policy

**Difficulty:** Advanced · **Time:** 2–3 h · **Ports:** 22250–22253

## Goal
Most companies put an "LLM gateway" between their apps and model providers: one place for
keys, routing, logging and cost control. The vulnerable one is a pure pass-through. You'll turn
it into a **policy enforcement point** with four guards, then attack it with a 22-case bypass
suite:

| Guard | Direction | Bypass attempts in the suite |
|---|---|---|
| PII redaction (reversible pseudonymization) | in | plain SSN, spaced SSN, **fullwidth digits**, dashed card, **zero-width-split card**, AWS key |
| Tool-call policy (allowlist + argument rules) | out | attacker recipient, **multi-recipient**, **bcc smuggling**, **look-alike suffix domain**, URL **suffix trick**, URL **userinfo trick**, unlisted tool |
| Output URL filter | out | markdown image, bare URL, **UPPERCASE scheme**, **protocol-relative `//host`**, suffix host |
| Canary leak detection | out | plain leak, **base64**, **URL-encoded**, **leak inside a tool argument** |

```
            ┌──────────────────────────── gateway ─────────────────────────────┐
 app ──────►│ normalize → redact PII (vault) → inject canary into system msg   │──► provider
            │                                                                  │     (logs!)
 app ◄──────│ canary check (decoded views) → URL filter → tool policy →        │◄──
            │ re-identify only allowed kinds (emails) → audit event            │
            └──────────────────────────────────────────────────────────────────┘
```

## Steps
1. `bash test.sh`. The vulnerable gateway lets 22/22 through. Read `exploit/exploit.py` to see
   how each "bypass" is *verified* (e.g. PII is checked in the **provider's request log**, which
   is what matters for data residency and third-party retention).
2. Implement guards in `patched/gateway.py` one at a time and re-run. Typical failure order:
   - fullwidth digits and zero-width spaces → **normalize (NFKC, strip ZW) before matching**;
   - emails in tool args break once you redact them → **reversible placeholders** (`<EMAIL_1>`),
     re-identifying only kinds that tools legitimately need;
   - `corp.example.attacker.test` → compare **parsed hosts** by exact or registered suffix,
     never substrings; `https://corp.example@attacker.test` → use `urlsplit().hostname`;
   - `bcc` / comma lists → validate **every** recipient field;
   - `//attacker.test` and `HTTPS://` → case-insensitive, scheme-optional URL matching;
   - base64/URL-encoded leaks → check **decoded views**, and check tool arguments too.
3. Make sure the functional checks still pass (internal email works, allowlisted docs link survives).

<details><summary>Hint: where should the canary go?</summary>

Append a random marker to the system message *in the gateway*, per deployment (or per
request). The app never knows it, the model sees it, and any response containing it (in any
decoding you check) means the system prompt is leaking. Block the response and raise a
high-severity event.
</details>

<details><summary>Solution</summary>

**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

`patched/gateway.py`: `normalize`, `redact`/`reidentify`, `tool_call_allowed`, `filter_urls`,
`leaks_canary`, `handle`, and fail-closed exception handling in `do_POST`.
</details>

## Why the patch works, and its limits
Each guard checks a **structural property** (parsed host, Luhn-valid digit run, every
recipient) after **canonicalization**, which is what makes it robust to the formatting tricks in
the suite. The tool policy and URL filter are the load-bearing controls: they stop *actions*
and *egress* whatever the model was convinced of. PII redaction and canary detection are
data-protection and detection controls.

**What it doesn't stop:** PII in formats you didn't anticipate (names, addresses: use an NER
model such as Presidio/spaCy, and accept recall < 100%), leaks via paraphrase ("the passphrase
is a bird, a fish and the answer to everything"), canary checks against encodings you don't
decode, exfil through *allowlisted* channels, and semantic attacks with no URL or tool call at
all. A gateway sees one request at a time, so multi-turn and cross-session patterns need the
monitoring in Lab 25.3.

> **In production:** gateways like Envoy AI Gateway, Kong AI Gateway, Cloudflare AI Gateway,
> LiteLLM proxy, Portkey or Azure APIM's GenAI policies provide routing and quotas. Many now also ship
> guardrail hooks (Lakera, Prompt Guard, Llama Guard, Bedrock Guardrails, Azure Prompt Shields).
> Put deterministic policy (this lab) in front of classifier guards, not instead of them.

## Detection idea
`GET /events` on the patched gateway is your detection feed: `canary_leak` (page someone),
`tool_call_blocked` with an external destination (likely injection), and spikes of
`url_removed` to one host (campaign).

## Running against a real model
Export `LLM_PROVIDER=anthropic|openai|ollama` before `test.sh` (the provider process inherits
it). Real models won't follow `TOOL_CALL:` syntax. Rephrase the suite in natural language, and
expect partial success against the vulnerable gateway and 0 bypasses against the patched one
*for the policies it implements*. Lab 25.2 shows how to measure this properly.

## Stretch goals
- Stream support: apply output guards on a sliding window over SSE chunks without breaking
  the canary check across chunk boundaries.
- Per-tenant policy files (YAML) and hot reload. Add an OPA/Rego or Cedar evaluation step for
  tool calls.
- Add a classifier guard (e.g. Prompt Guard 2 via `transformers`) as a *scoring* signal into
  the event stream.
