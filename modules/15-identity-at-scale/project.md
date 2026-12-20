# Project 15 — `credbroker`: a workload-identity token broker that kills static secrets

## Problem statement

Your company's services authenticate to each other and to third-party APIs with static API keys stored in environment variables and CI secrets. Leaks happen every quarter, and rotation takes weeks because nobody knows every consumer. Build **credbroker**: a small service that issues short-lived, audience-bound, sender-constrained tokens to workloads that prove their identity through the **platform** (Kubernetes projected SA tokens, GitHub Actions OIDC, or SPIFFE SVIDs), with no static client secret anywhere. Include a migration path and metrics that show static secrets going to zero.

## Requirements

**Must have**
1. **Workload authentication without secrets.** Accept at least two attestation inputs:
   - Kubernetes projected SA tokens (validate against the cluster's OIDC discovery/JWKS: `iss`, `aud=credbroker`, `exp`, and the `kubernetes.io` claims for namespace and SA).
   - GitHub Actions OIDC tokens (`iss=https://token.actions.githubusercontent.com`, exact `sub`/`repository`/`environment` matching. Reuse Lab 15b's lessons and **reject wildcards in config**).
2. **Policy:** a declarative file mapping `identity → allowed audiences, scopes, max TTL`. Deny by default. Config validation rejects `*` in identity selectors.
3. **Issuance:** asymmetric signing (Ed25519 or ES256) with `kid`, a JWKS endpoint, `iss/sub/aud/exp/iat/nbf/jti`, and `act` when exchanging a user token (RFC 8693 token exchange).
4. **Sender-constraint:** DPoP (RFC 9449) support. Tokens carry `cnf.jkt`, and a verifier library checks proofs (htm/htu/iat/jti/ath).
5. **Verifier library** (Python package) for resource servers: fixed algorithms, JWKS caching with rotation, `aud`, clock skew, DPoP, and structured denial reasons.
6. **Key rotation** with zero downtime: publish the next key, switch, and retire after max TTL + skew. Covered by an automated test.
7. **Audit log:** every issuance (who, which attestation, which audience, jti) as JSON lines.
8. **Attack test suite:** port Lab 15a/15b exploits as regression tests (expired replay, wrong audience, wildcard `sub`, `alg` confusion, forged issuer, DPoP proof replay) that must all fail.

**Should have**
- Vault integration: credbroker can broker Vault dynamic DB credentials to authenticated workloads, keeping the lease ID in its audit log.
- Prometheus metrics: issuance rate, denials by reason, token TTL distribution.
- A `credscan` companion that measures static-secret inventory (gitleaks + CI variable listing) to track the migration KPI.

**Stretch**
- SPIFFE X.509-SVID authentication via mTLS to the broker (reuse Lab 15c).
- A kind + GitHub Actions demo: a pod and a workflow each get tokens for a demo API with no secrets configured anywhere.

## Architecture sketch

```
  workload ──(K8s projected token | GH OIDC JWT | SVID via mTLS) + DPoP proof──► credbroker
                                                                                   │ 1. verify attestation against
                                                                                   │    platform JWKS (cached, rotated)
                                                                                   │ 2. map to identity, evaluate policy
                                                                                   │ 3. sign token {aud, scope, cnf, act}
  workload ◄────────────────────── short-lived token (≤ 15 min) ──────────────────┘ 4. audit log
  workload ──Authorization: DPoP <token> + DPoP proof──► resource API (verifier lib) ──► allow / deny(reason)
  credbroker /.well-known/jwks.json ◄── resource APIs (cache, kid rotation)
```

## Milestones

1. **Week 1:** Verifier library + token format + attack test suite (red first: write the exploits, then make them fail).
2. **Week 2:** Kubernetes and GitHub OIDC attestation, policy engine, config validation that rejects wildcards.
3. **Week 3:** DPoP, key rotation, audit log, metrics.
4. **Week 4:** Demo on kind + a real GitHub repo you own. Write up a threat model (Module 01) of credbroker itself: what happens if its signing key leaks, and how you would detect it.

## What a great version looks like

- An attack test suite that reads like a checklist of real-world identity bugs, each with a link to the incident or RFC that motivated it.
- Its own threat model: signing keys in a KMS/HSM (with a local-dev fallback), a documented blast radius for broker compromise, and HA design.
- A migration guide: how a team moves one service from a static key to credbroker in under a day, and the KPI dashboard showing static secrets decreasing.
- Clear limits stated honestly ("DPoP doesn't protect against malware on the workload host").

## How to talk about it in an interview

- "I built a token broker that lets services and CI authenticate with **platform identity** instead of stored secrets. Tokens live 15 minutes, are audience-bound and DPoP-bound, and the regression suite replays the classic attacks (expired replay, wrong audience, wildcard OIDC `sub`, alg confusion) against every build."
- Be ready to whiteboard the flow, explain why `aud` and `iss` checks matter (Storm-0558), why you chose asymmetric over HMAC, how DPoP proofs prevent replay, and how you rotate keys without downtime.
- Discuss trade-offs: availability dependency on the broker (caching, TTL vs outage tolerance), clock skew, the cost of a `jti` replay cache, and why you didn't build your own PKI (use SPIRE or the mesh CA).
