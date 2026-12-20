# Design Doc v2: "Assist", revised after security review

> This is the "patched" design: what the Support Platform team agreed to after the review in
> `patched/findings.json`. Compare it with `../vulnerable/design-doc.md`. The theme of every change:
> **the model proposes, deterministic code disposes.** No security property depends on the model
> following instructions.

## Revised architecture

```
 End customer (browser)                      Inbound email
   support-widget (CSP: img-src KB-CDN only; images via image-proxy)      │
        │                                                                 ▼
        ▼                                                        ┌──────────────────┐
 ┌──────────────────────┐  rate limits / token budgets / bot     │ email-intake     │
 │ chat-gateway         │  challenge for anonymous sessions      │ read-only tools; │
 └─────────┬────────────┘                                        │ draft -> human   │
           │ {tenant_id, session_id, customer_id?, verified}     └────────┬─────────┘
           │ (set by gateway from authn, never by the model)              │
           ▼                                                              ▼
 ┌────────────────────────────────────────────────────────────────────────────────┐
 │ agent-orchestrator                                                             │
 │  - untrusted content (KB, email, fetched pages, tool results) is tagged TAINTED │
 │  - per-tool + per-tenant kill switches (runtime config, ~5 s to apply)         │
 └──────┬──────────────────────────────┬─────────────────────────────┬────────────┘
        │ retrieve(query)              │ proposed tool call          │ completion
        ▼                              ▼                             ▼
 ┌──────────────────────┐   ┌──────────────────────────────┐   ┌──────────────┐
 │ retrieval-service    │   │ policy engine (PDP)          │   │ LLM provider │
 │ tenant_id filter     │   │ input: principal, session,   │   └──────────────┘
 │ from SESSION, plus   │   │ tool, args, taint, tenant cfg│
 │ post-filter assert   │   │ -> allow / deny / needs-human│
 └─────────┬────────────┘   └───────────────┬──────────────┘
           ▼                                ▼ allow
 ┌──────────────────────┐   ┌──────────────────────────────┐   ┌────────────────────┐
 │ vector-store         │   │ tool-runner                  │──►│ identity broker    │
 │ per-tenant namespace │   │ no standing privileges       │   │ token exchange ->  │
 └──────────────────────┘   └───────┬───────────────┬──────┘   │ 5-min token scoped │
                                    │               │          │ to tenant+customer │
                                    ▼               ▼          │ +tool              │
                         Core / Billing APIs   egress-proxy    └────────────────────┘
                         (enforce ownership    (allowlist,
                          + refund caps)        no private IPs)
 audit: every PDP decision + tool call -> append-only audit account (object lock)
 logs: redacted at source; transcripts in tenant-scoped store, 30-day retention
```

## Change log (finding -> design change)

| Finding | Change |
|---|---|
| R01 cross-tenant RAG | Per-tenant namespace; `tenant_id` filter comes from the session; post-retrieval assert; CI canary test plants a tenant-B secret and fails the build if tenant A can retrieve it. |
| R02 confused deputy | tool-runner has **no** standing privileges. For each call it exchanges the session's identity for a 5-minute token scoped to `{tenant, customer, tool}` (RFC 8693 token exchange via the identity broker). Core/Billing check ownership of every object ID. |
| R03 rules in prompt | Billing enforces refund caps and windows; above $100 goes to a human queue. `update_account_email` requires `verified=true` for that `customer_id` and sends a confirm link to the **old** address. |
| R04 indirect injection | Content from KB, email, tool results and the web is tagged tainted. The PDP denies state-changing tools when the plan was influenced by tainted content unless a verified human confirms in the UI. The email channel gets read-only tools only and produces drafts for a human. Injection evals run on every channel in CI. |
| R05 SSRF | `fetch_url` goes through an egress proxy with a per-tenant allowlist. DNS is resolved and checked against private/link-local ranges. No redirects. IMDSv2 hop limit 1. |
| R06 webhook | PSP HMAC signature over the raw body, 5-minute timestamp tolerance, event-ID dedupe, re-fetch from the PSP for refunds above $500. |
| R07 admin API | Moved behind an identity-aware proxy on an internal hostname. The backend verifies staff ID tokens. The header check is deleted. |
| R08 break-glass | Hardware-key MFA, sealed credentials in a vault that pages security on retrieval, alert on use, rotated after use. |
| R09 JWT | The auth service signs with ES256. Services verify via JWKS with per-service `aud`. 10-minute access tokens, refresh checked against session state, revocation on IdP disable events. |
| R10 east-west | Mesh mTLS with SPIFFE IDs, per-RPC authz, default-deny NetworkPolicies. |
| R11 CRM key | Rotated. OAuth client-credentials token fetched from the secrets manager via workload identity. History purged. Push protection on. |
| R12 parsers | Parse jobs run in gVisor, non-root, no network, a dedicated identity that reads one object, and a separate node pool. |
| R13 logging | Field-level redaction at source. Only redacted metrics go to InsightCo (DPA signed). Transcripts are kept 30 days in a tenant-scoped store. |
| R14 markdown | Images only via the image proxy from allowlisted hosts. CSP `img-src`. Links show the full URL and unknown domains need a click-through. |
| R15 DoW | Rate limits per session/IP/tenant, token budgets, per-tenant spend caps, bot challenges for anonymous sessions. |
| R16 audit | Append-only audit records: tenant, session, customer, model request ID, tool, args hash, PDP decision, policy version. |
| R17 rollout | Beta starts with read-only tools. Refunds and email change are enabled per tenant after the red-team gate. Kill switches are tested in a game day. |
| R18 ticket indexing | Removed. A curated, redacted article pipeline with human approval; per-document ACLs and provenance. |
| R19 staff access | JIT access tied to a ticket, 4-hour grants, tenant-visible access log, masking by default. |

## Residual risks (accepted, with owner and review date)

- **Prompt injection that stays within policy.** The model can still be manipulated into giving a
  wrong but *allowed* answer (e.g. misquoting the refund policy). Mitigation: answer-quality evals,
  citations, and a feedback button. Owner: Support Platform EM. Review: 90 days after GA.
- **LLM provider compromise or outage.** We rely on the provider's contractual controls. Owner: Vendor risk.
- **Tenant-authored system-prompt additions** can weaken answer quality but not authorization,
  because the PDP ignores the prompt.
