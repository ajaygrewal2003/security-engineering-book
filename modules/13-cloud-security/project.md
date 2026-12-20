# Project 13 — `iamgraph`: an AWS privilege-escalation path finder with guardrail verification

## Problem statement

Real AWS accounts have hundreds of users, roles and policies written by dozens of teams. Nobody can answer "who can become admin?" or "if this CI role leaks, what can the attacker reach?" by reading JSON. Build a tool that ingests an account's IAM configuration, models **who can become whom**, finds privilege-escalation paths to sensitive targets, and **proves** whether proposed guardrails (SCPs, RCPs, boundaries) close them. It should run offline from an exported snapshot so it works in CI and during incidents.

## Requirements

**Must have**
1. **Ingest** `aws iam get-account-authorization-details` output (users, groups, roles, managed policy versions, inline policies, boundaries, trust policies), plus optional SCP/RCP JSON and resource policies (S3 bucket policies, KMS key policies, Lambda resource policies).
2. **Evaluate** requests with the full evaluation logic. Extend Lab 13a's engine with groups, the `NotPrincipal` and `Null` operators, and `aws:PrincipalTag` / `aws:ResourceTag` from the snapshot.
3. **Graph** with nodes = principals and edges = escalation primitives, at least: `CreatePolicyVersion`, `SetDefaultPolicyVersion`, `Attach{User,Group,Role}Policy`, `Put{User,Group,Role}Policy`, `AddUserToGroup`, `CreateAccessKey`, `CreateLoginProfile`/`UpdateLoginProfile`, `UpdateAssumeRolePolicy`, `sts:AssumeRole` (trust ∩ identity), `PassRole`+{Lambda, EC2, ECS, CloudFormation, Glue}, `lambda:UpdateFunctionCode` on existing functions, `ssm:SendCommand` to instances with profiles.
4. **Query:** `iamgraph paths --from <principal> --to admin|<action>:<resource>` prints shortest paths with the exact API calls for each hop.
5. **What-if:** `iamgraph verify --guardrails scp.json boundary.json` shows which paths each guardrail closes, and fails if any path to admin remains from a principal tagged `tier=untrusted`.
6. **CI mode:** diff two snapshots (or a snapshot + a Terraform plan) and fail the PR if it **creates a new escalation path**.

**Should have**
- Reports as Markdown, SARIF and Graphviz DOT/Mermaid.
- A test suite with fixtures for every primitive (vulnerable vs patched pairs, like the lab).
- `--live` mode using boto3 with a read-only `SecurityAudit` role.

**Stretch**
- Cross-account edges (trust policies naming other accounts in the org).
- GCP support (`setIamPolicy`, `actAs`, `serviceAccountKeys.create`) behind the same graph model.

## Architecture sketch

```
 snapshot.json ─┐                                     ┌─► paths / blast-radius queries ─► CLI, SARIF, DOT
 scp/rcp.json ──┼─► loader ─► normalized model ─► evaluator (Lab 13a, extended)
 tf plan.json ──┘                   │                     │
                                    └─► edge generators ──┴─► graph (networkx or own BFS) ─► what-if engine
                                         (one module per primitive,                       (apply guardrails,
                                          each with unit fixtures)                         re-run, diff)
```

## Milestones

1. **Week 1:** Loader + evaluator parity. Port `selftest.py`, add 30 more semantic cases (groups, `NotPrincipal`, tags), and check the results against AWS's IAM Policy Simulator in a sandbox account (`aws iam simulate-principal-policy`).
2. **Week 2:** Edge generators for the "rewrite policy" and "become another principal" families, plus shortest-path output with CLI commands per hop.
3. **Week 3:** PassRole + compute edges, Lambda `UpdateFunctionCode`, SSM. Run against **CloudGoat** scenarios (`iam_privesc_by_rollback`, `lambda_privesc`, `iam_privesc_by_attachment`) and confirm the tool finds each intended path.
4. **Week 4:** What-if guardrails, the snapshot-diff CI mode, SARIF output, and a GitHub Action that comments on PRs.

## What a great version looks like

- Zero false negatives on CloudGoat and on a published privesc catalogue, with a documented list of what it doesn't model yet.
- Explains *why* each edge exists, pointing to the exact statement (policy ARN, version, Sid) that grants it and the conditions that made it apply.
- Has a guardrail recommender: "adding this one SCP statement closes 14 of 15 paths".
- Fast enough for CI (an account with 2,000 roles in under 30 seconds).
- A write-up comparing it with PMapper and Cloudsplaining: what it does better or worse, and why.

## How to talk about it in an interview

- **The hook:** "I built an IAM privilege-escalation path finder. It evaluates policies with the real AWS evaluation order and found N paths to admin in CloudGoat, including ones that need two hops through PassRole."
- **The depth:** be ready to walk through the evaluation logic, explain why same-account resource-policy grants to a user ARN ignore boundaries, and explain how you modeled `iam:PassedToService`.
- **Trade-offs:** offline snapshot vs live API (consistency, permissions needed), static analysis vs the IAM Policy Simulator (coverage vs fidelity), and why you chose BFS over full path enumeration.
- **Impact framing:** "This turns a quarterly manual IAM review into a CI gate. A PR that adds `iam:PassRole` on `*` now fails with the exact path it opens."
