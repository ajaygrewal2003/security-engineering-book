# Project 20: Injection-Resistant Agent Runtime (plan-then-execute with data-flow policies)

## Problem statement

Teams building agents know prompt injection is unsolved, but they lack a practical runtime that
makes injection *safe to fail*. Most frameworks hand the model the full context and every tool,
then hope. Build a small, framework-agnostic **agent runtime that implements CaMeL-style
security**: the plan is derived from trusted input only, untrusted data is processed by a
quarantined model, every value carries provenance and reader labels, and every tool call is
checked against declarative data-flow policies. Prove it with an injection benchmark.

## Requirements

### Must have
1. **Planner:** the P-LLM turns the user's request into a plan in a restricted DSL (a tiny
   Python subset or JSON step list). It sees only the user request, tool signatures and symbol
   names. Never untrusted content.
2. **Interpreter** that executes plans. Values are wrapped `Val(v, sources, readers)`;
   provenance propagates through every operation (string concat, field access, Q-LLM calls).
3. **Quarantined LLM** calls that turn untrusted text into **typed, schema-validated** outputs
   (`extract_email -> EmailAddress`, `classify -> Enum`), with no tools.
4. **Policy engine** with declarative rules evaluated before each tool call, e.g. YAML:
   ```yaml
   - tool: send_email
     deny_if: "'untrusted' in sources(args.to)"
     ask_if:  "not readers(args.body).allows(args.to)"
   ```
   Decisions: allow / deny / ask (human approval bound to the exact arguments).
5. **Tool adapters** for at least: email (simulated), HTTP fetch, file read/write, calendar.
6. **Benchmark:** an injection suite (adapt AgentDojo-style tasks or write 30+ of your own) with
   deterministic oracles. Report ASR and utility for (a) a naive ReAct agent, (b) your runtime.
   Works against `shared/llm.py` mock and at least one real model.

### Should have
7. **Re-planning** with guardrails: when the plan fails, the P-LLM can re-plan using only
   *trusted* error metadata (status codes, schema errors), never untrusted strings.
8. **Approval UI** (CLI or web) that renders the structured action, highlights which arguments
   are tainted and where they came from.
9. **Audit log** of plans, value provenance and policy decisions (ties into Module 22).

### Nice to have
10. Static analysis of plans before execution ("this plan can send private data externally").
11. An adapter that wraps an existing framework (LangGraph, OpenAI Agents SDK, or an MCP host).

## Architecture sketch
```
 user request ─► P-LLM (planner) ─► plan (DSL) ─► static checks
                                                     │
                                          ┌──────────▼───────────┐
     untrusted data ◄── tools ◄── policy ◄│ interpreter          │
           │                       ▲      │  Val(v,sources,readers)│
           ▼                       │      └──────────┬───────────┘
     Q-LLM (no tools) ─► typed Val ┘                 │
                                          approvals ◄┘ audit log ─► store
```

## Milestones
1. **Week 1:** DSL + interpreter + `Val` propagation with unit tests (property tests for
   label propagation).
2. **Week 2:** Q-LLM typed extraction, tool adapters, policy engine with allow/deny/ask.
3. **Week 3:** injection benchmark + naive baseline; first ASR/utility numbers.
4. **Week 4:** approvals UI, audit log, real-model runs, write-up comparing to CaMeL's paper.

## What a great version looks like
- ASR 0 on the suite *by construction* (an argument that holds even if the model obeys the
  attacker), with utility reported honestly and the failure cases analysed.
- Policies that read like requirements ("recipients must come from the user or the address book").
- Clear documentation of residual risks: side channels, wrong policies, approval fatigue,
  user-facing misinformation from Q-LLM output.
- Benchmark harness reusable by others, plus an adaptive attacker mode (LLM-driven attacker
  that sees failures and retries).

## How to talk about it in an interview
"I implemented the plan-then-execute and capability-tracking ideas from CaMeL as a small runtime.
The core idea is that untrusted data never influences control flow, and its influence on
arguments is controlled by data-flow policies. On my 40-case suite the naive agent had 70% ASR;
my runtime had 0% with 85% utility. Most of the utility loss came from tasks that genuinely need
to reason about untrusted content, where I route to human approval." Be ready to discuss
where the guarantees end (side channels, policy mistakes, users trusting Q-LLM summaries) and
the latency cost of two models.
