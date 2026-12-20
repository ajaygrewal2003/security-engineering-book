# Project 19: Context Provenance Tracer ("X-ray for LLM apps")

## Problem statement

Every incident in an LLM application starts with the same question: *what exactly did the
model see, and where did each piece come from?* Most teams can't answer it. Prompts are
assembled across a dozen functions, retrieval results go unlogged, tool outputs get truncated,
and MCP tool descriptions never show up in logs at all. Build an **open-source tracing layer**
that captures every model call's fully assembled context, labels every segment with its
provenance and trust level, and flags authorization and injection risks *before* the call is made.
Think "OpenTelemetry + a linter, for context windows".

## Requirements

### Must have
1. **SDK wrappers** for at least `shared/llm.py`, plus one real client (OpenAI or Anthropic SDK)
   that intercept `complete()` / `messages.create()` and record:
   - every message, with role, length, token count (approximate is fine) and a **segment list**
     `{source, trust, principal, resource_id, acl, sha256}`
   - tool definitions offered (name, description hash, server of origin)
   - model, parameters, latency, output, tool calls requested
2. **Provenance API:** `ctx.add(text, source="rag", trust="untrusted", resource_id=..., acl=[...])`
   so apps label content at the point it enters the context.
3. **Pre-call checks (pluggable rules):**
   - *Retrieval authz:* any segment whose `acl` excludes the session principal → block or alert
     (catches Lab 19.1's bug class at runtime).
   - *Lethal trifecta:* untrusted segment present AND private data present AND an egress-capable
     tool offered → warn or require policy.
   - *Secret in prompt:* high-entropy strings / known key formats in system prompts.
   - *Tool-definition drift:* description hash changed since last approval.
4. **Storage** in SQLite or Postgres with retention limits and field-level redaction. Traces
   are sensitive data.
5. **Viewer:** a CLI or minimal web UI that renders a call as a colour-coded stream (trusted
   green, untrusted red), with a diff between two calls.

### Should have
6. **OpenTelemetry export** using the GenAI semantic conventions (`gen_ai.*` attributes) so
   traces land in existing observability stacks; provenance as span events.
7. **Replay:** re-run a recorded context against another model or prompt version, for
   regression and red-team triage.
8. **Eval case export:** one click turns a suspicious production trace into a test case for
   Module 25's harness.

### Nice to have
9. Agent-run graphs (multi-step and multi-agent) showing how taint propagates across steps.
10. Sampling plus a privacy mode that stores hashes and lengths only, for regulated tenants.

## Architecture sketch

```
 app code ──► ctx builder (provenance API) ──► tracer wrapper ──► LLM provider
                                                  │    ▲
                                    pre-call rules│    │ output, tool calls
                                                  ▼    │
                                         ┌──────────────────┐
                                         │ event pipeline   │──► OTel exporter
                                         │ redact → store   │──► SQLite/Postgres
                                         └────────┬─────────┘
                                                  ▼
                                    viewer / diff / replay / eval export
```

Key design decisions to defend: where labelling happens (at ingestion, not inferred later), the
fail-open vs fail-closed choice for pre-call rules (configurable per rule), and how traces avoid
becoming the new crown-jewel data store (encryption, TTLs, access logging).

## Milestones
1. **Week 1:** wrapper for `shared/llm.py`, segment model, SQLite store, CLI viewer. Reproduce
   Lab 19.1 and show the cross-tenant segment highlighted.
2. **Week 2:** rules engine with the four must-have rules and unit tests; block mode vs alert mode.
3. **Week 3:** real SDK wrapper, OTel export, redaction.
4. **Week 4:** replay, eval export, docs, a demo video, and a threat model of the tracer itself.

## What a great version looks like
- Zero-config for the common path: wrapping the client gives useful traces even before anyone
  labels anything (default labels by role and tool name).
- Overhead under 5 ms p99 per call outside storage. Async export.
- A "provenance coverage" metric: the share of context bytes with explicit labels.
- Documentation that maps each rule to OWASP LLM Top 10 / ATLAS IDs.
- The tracer's own attack surface (trace injection into the viewer, XSS in the web UI, PII
  retention) is threat-modelled and tested.

## How to talk about it in an interview
"I built a tracing layer that answers *what did the model see and who put it there*. The
insight was that LLM security bugs are mostly authorization and data-flow bugs, which are
invisible unless you record context with provenance. It caught the cross-tenant RAG bug from my
lab at runtime, and it turns production incidents into regression tests. The trade-off I
spent the most time on was privacy: traces contain everything, so I built redaction, TTLs and a
hash-only mode." Be ready to discuss OTel GenAI conventions, the overhead budget, and why
labelling must happen at ingestion.
