# Project 14 — `kubeguard`: a cluster attack-path and admission-policy toolkit

## Problem statement

Platform teams run dozens of namespaces with RBAC written by many hands. They usually can't answer: "If this internet-facing pod is compromised, can the attacker reach a node or cluster-admin?" and "Would our admission policy have stopped them?" Build a toolkit that (1) extracts live cluster state, (2) computes privilege-escalation paths from exposed workloads, (3) checks each path against the cluster's *actual* admission configuration (PSA labels, Kyverno/Gatekeeper policies, VAPs), and (4) ships a fail-closed admission webhook for the rules the built-ins don't cover.

## Requirements

**Must have**
1. **Collector:** `kubeguard collect` dumps Namespaces, SAs, Roles, ClusterRoles (with aggregation resolved), bindings, workloads, Secrets **metadata only** (never values), Services/Ingresses (to mark exposure), NetworkPolicies, and webhook configurations. It must run with a read-only ClusterRole that you also ship.
2. **Exposure model:** mark entry points automatically. Workloads behind an Ingress or a `LoadBalancer`/`NodePort` Service are internet-facing, and you can add manual labels.
3. **Path engine:** extend Lab 14a's analyzer with all edges in the README §6 table (including `nodes/proxy`, `impersonate`, `serviceaccounts/token`, `pods/exec`, `escalate`, CSR approval and webhook configs), `Group` subjects, `system:authenticated`, and aggregated ClusterRoles.
4. **Admission-aware edges:** "create pods → NODE" only if the namespace's PSA level *and* any installed policy engine would admit a privileged/hostPath pod. Evaluate Kyverno/Gatekeeper/VAP by **dry-run** creating the canonical malicious pods from Lab 14b (`kubectl create --dry-run=server`).
5. **Reports:** a Markdown report with the paths, the exact `kubectl` commands for each hop, and a minimal fix per path (the RBAC rule or label to change). Also JSON for CI.
6. **Webhook:** a production-quality version of Lab 14b's patched webhook. It uses TLS (cert-manager), runs 2+ replicas, ships a Helm chart, includes `pods/ephemeralcontainers`, and has unit tests against a corpus of good and bad pods.

**Should have**
- A NetworkPolicy reachability check: can an entry-point pod reach the API server, the metadata IP, or other namespaces?
- A kind-based integration test that deploys `vulnerable/` and `patched/` manifests and asserts the path counts.

**Stretch**
- Feed runtime events (Falco/Tetragon) to mark which edges were *actually exercised*.
- An EKS/GKE extension: include IRSA/Pod Identity/Workload Identity annotations and chain into the Module 13 IAM graph (pod → cloud role → S3).

## Architecture sketch

```
 kubectl / client-go ──► collector ──► snapshot.json (no secret values)
                                           │
              ┌────────────────────────────┼─────────────────────────────┐
              ▼                            ▼                             ▼
     exposure model                RBAC edge generators            admission oracle
     (Ingress/LB/labels)           (per verb/resource family)      (PSA labels + server dry-run
              │                            │                         of canonical bad pods)
              └──────────────► graph (BFS / k-shortest paths) ◄────────────┘
                                           │
                       report (MD/JSON/SARIF) + suggested patches (YAML diffs)

 separate deployable: kubeguard-webhook (Python or Go) + Helm chart + policy test corpus
```

## Milestones

1. **Week 1:** Collector + RBAC resolution (aggregation, groups). Golden tests on Lab 14a's YAML. Run on a kind cluster.
2. **Week 2:** Full edge set and the exposure model. Seed a kind cluster with 5 intentionally vulnerable scenarios ("Bad Pods" from Bishop Fox is a good source) and reach 100% detection.
3. **Week 3:** The admission oracle via server-side dry-run, so the report says "PSA would block this, but Kyverno policy X exempts namespace Y".
4. **Week 4:** Webhook hardening (TLS, HA, metrics, fail-closed tests), Helm chart, CI pipeline, and a write-up.

## What a great version looks like

- Finds real paths in a realistic cluster (try a default install of a popular Helm chart, many ship over-broad ClusterRoles) and proposes minimal fixes that keep the workload working.
- **Never reads secret values.** Least privilege for a security tool is part of the grade.
- The webhook has a published policy test corpus, and every rule has a "bad pod" and a "good pod" test.
- A clear comparison with KubiScan, rbac-police, kubeaudit and PSA: what kubeguard adds (admission-aware paths) and what it doesn't do.

## How to talk about it in an interview

- "I built an attack-path tool for Kubernetes that combines RBAC with the cluster's real admission behavior. It answers 'can this exposed pod become node root?' rather than listing risky permissions."
- Be ready to explain why `create pods` is equivalent to "any SA in the namespace", how `bind`/`escalate` work, and why you chose server-side dry-run as an oracle instead of reimplementing Kyverno and Gatekeeper semantics.
- Discuss trade-offs: the false positives you accepted (e.g. assuming any SA can be targeted), how you kept the collector least-privilege, and how you'd run it continuously (CronJob + diff alerts).
