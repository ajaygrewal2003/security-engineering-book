# Project 22: Agent Identity Broker (STS for AI agents)

## Problem statement

Companies deploying agents end up with one of two bad options: agents that impersonate users
with full-power tokens, or a shared service account with god-mode permissions. Neither supports
least privilege or attribution. Build an **agent identity broker**: a security token service
that registers agents as first-class principals, records user consent to specific agents,
issues short-lived, down-scoped, audience-bound, sender-constrained delegated tokens via RFC 8693,
and gives security teams an inventory, policy and audit trail for every agent action.

## Requirements

### Must have
1. **Agent registry:** agents with owner, purpose, workload identity binding (SPIFFE ID, k8s
   service account, or public key), ceilings (`max_scope`, allowed audiences, `max_ttl`,
   max delegation depth), status (active/suspended).
2. **Consent store:** users grant an agent delegation (`may_act`), viewable and revocable in a
   small "connected agents" page.
3. **Token endpoint (RFC 8693):** validate subject token from an upstream IdP (OIDC, JWKS), authenticate
   actor (private_key_jwt or mTLS), enforce consent and ceilings, mint JWT access tokens
   (RFC 9068) with `sub`, nested `act`, `aud`, `scope`, `exp` ≤ ceiling, `jti`. ES256 or EdDSA
   signing with a JWKS endpoint and key rotation.
4. **Resource-side library:** a middleware (Python and one other language) that validates tokens
   (iss, aud, typ, exp, scope, act) and exposes `request.subject`, `request.actor_chain`.
5. **Audit:** every exchange (granted/denied + reason) and every validated request (from the
   middleware) emitted as structured events, HMAC-chained with an external witness.

### Should have
6. **DPoP** support (RFC 9449): bind tokens to the agent's key; middleware verifies proofs.
7. **RAR** (`authorization_details`) for fine-grained grants (specific folders, amounts).
8. **Out-of-band approval:** a CIBA-style flow for sensitive scopes (push to the user; the
   exchange waits or polls).
9. **Policy engine integration** (Cedar or OPA) for ceilings and contextual rules.

### Nice to have
10. MCP integration: act as the authorization server for internal MCP servers, serving
    RFC 9728 metadata, and issue per-hop upstream tokens to prevent token passthrough.
11. Anomaly detection on exchange patterns (scope requests beyond ceiling, unusual audiences).
12. Attenuable tokens (Biscuit) for sub-agent delegation without a round trip.

## Architecture sketch
```
 user ──OIDC──► corporate IdP ──► user token (may_act via consent store)
                                          │
 agent (SVID / key) ──► token exchange ──►│ AGENT IDENTITY BROKER
                                          │  registry · consent · policy (Cedar/OPA)
                                          │  signer (KMS) · JWKS · audit (HMAC chain + witness)
                                          ▼
                          delegated token {sub, act, aud, scope, exp, cnf}
                                          │
                         resource APIs / MCP servers (validation middleware) ──► audit events
```

## Milestones
1. **Week 1:** registry, consent store, token exchange with HS256 → upgrade to ES256 + JWKS; reproduce
   Lab 22.1 against it.
2. **Week 2:** middleware (Python + Go/TS), audit pipeline with HMAC chain and witness.
3. **Week 3:** DPoP, RAR, policy engine integration, revocation propagation.
4. **Week 4:** CIBA-style approvals, MCP AS mode, connected-agents UI, docs, threat model.

## What a great version looks like
- A conformance test suite: every RFC 8693/9068/9449 MUST is a test.
- Revocation that takes effect within one token TTL, demonstrated end to end.
- Clear key management story (KMS, rotation, compromise playbook).
- Dashboards: agents by owner, scopes granted vs used (to shrink ceilings), denied exchanges.
- A demo where an injected agent tries to escalate and every layer shows up in the audit trail.

## How to talk about it in an interview
"I built an STS that makes agents first-class principals. Users consent to specific agents; agents
get five-minute, single-audience, down-scoped, DPoP-bound tokens with both identities in them.
The resource middleware makes 'agents can't delete' a one-line policy, and the audit trail
answers 'who did this, the user or the agent?'." Be ready for: why not just use OAuth client
credentials (no user context), how revocation works with stateless JWTs (short TTL + refresh
re-check), and how the broker itself is protected (it's a tier-0 system).
