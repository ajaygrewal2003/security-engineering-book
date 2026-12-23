# Lab 15b — GitHub Actions OIDC → cloud role: the wildcard `sub` trap

**Difficulty:** ★★☆☆☆ · **Time:** 1.5 hours · **Needs:** Python 3 (stdlib)

## Goal

The `prod-deploy` role should be assumable **only** by the deploy workflow on `main` of `acme/api`. Its trust policy says:

```json
"Condition": { "StringLike": { "token.actions.githubusercontent.com:sub": "repo:acme/*" } }
```

Show that four kinds of workflow the attacker can realistically run get **production AWS credentials** using **genuine** GitHub-issued tokens: another repo in the org, a pull-request workflow, an unreviewed feature branch, and a token minted for a different relying party. Then pin the trust policy so only the intended workflow gets in.

```
 GitHub Actions runner                    GitHub OIDC provider               AWS STS
 ─────────────────────                    ────────────────────               ───────
 job (permissions: id-token: write)
   │ GET $ACTIONS_ID_TOKEN_REQUEST_URL&audience=sts.amazonaws.com
   │────────────────────────────────────►│ sign JWT {iss, aud, sub, repository,
   │◄──────────── JWT (RS256) ───────────│           ref, environment, job_workflow_ref, ...}
   │ AssumeRoleWithWebIdentity(RoleArn, JWT) ─────────────────────────────►│ 1. verify sig via JWKS of registered provider
   │                                                                       │ 2. iss, exp, aud ∈ provider client IDs
   │                                                                       │ 3. evaluate ROLE TRUST POLICY conditions
   │◄────────────────────────── temporary credentials (1h) ────────────────│
```

## Setup

```bash
cd modules/15-identity-at-scale/labs/oidc-trust-misconfig
python3 exploit/assume_from_elsewhere.py vulnerable/trust_policy.json
python3 exploit/assume_from_elsewhere.py patched/trust_policy.json
bash test.sh
```

`sim/oidc_sim.py` holds the simulated IdP and STS. HS256 with a per-issuer key stands in for RS256 + JWKS. Everything this lab is about (claims and trust-policy evaluation) behaves the same.

## Steps

1. Read `github_claims()` and note the `sub` formats: `repo:ORG/REPO:ref:refs/heads/BRANCH`, `repo:ORG/REPO:pull_request`, `repo:ORG/REPO:environment:NAME`, and tags (`ref:refs/tags/v1`).
2. For each attempt in `exploit/assume_from_elsewhere.py`, explain who could run that workflow in a real org.
3. Write the patched trust policy yourself. Then decide between pinning by **branch** and pinning by **environment** (`repo:acme/api:environment:production`, with required reviewers configured on the GitHub environment). Which is stronger, and why?
4. Run `test.sh`. It first runs the STS simulation's unit checks (`sim/test_oidc_sim.py`), then the exploit. The `--legit` check makes sure the real deploy still works.

## Hints

<details><summary>Hint: wildcards that look safe but aren't</summary>

- `repo:acme/*` matches every repo in the org, including ones any member can create, and every branch and every PR workflow.
- `repo:acme/api:*` matches every branch and every `pull_request` run of that repo.
- `repo:acme*` also matches `repo:acme-evil/...`, a **different org** anyone can register.
- No `sub` condition at all lets **any GitHub repository in the world** in. This was a real, widespread misconfiguration. AWS now rejects new GitHub OIDC trust policies that lack a `sub` condition, but old ones still exist.
</details>

<details><summary>Hint: why check aud in the trust policy if STS already checks it?</summary>

STS checks that `aud` is one of the OIDC provider's registered client IDs, which is an **account-wide** list shared by every role that trusts the provider. If anyone registered a second audience (in the lab, GitHub's default `https://github.com/acme`, used by other tooling), tokens minted for that other relying party are accepted. Pinning `aud` per role makes this role's contract explicit.
</details>

## Solution

**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

<details><summary>patched/trust_policy.json</summary>

```json
"Condition": {
  "StringEquals": {
    "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
    "token.actions.githubusercontent.com:sub": "repo:acme/api:ref:refs/heads/main"
  }
}
```
Even better: `"sub": "repo:acme/api:environment:production"` with a GitHub environment protected by required reviewers and a deployment-branch rule. GitHub also lets an org customise the `sub` template to include `job_workflow_ref`, which pins the exact reusable workflow file and ref. Use that when one central deploy workflow should be the only thing able to deploy.
</details>

<details><summary>Hint: why not write the policy as a deny-list with <code>StringNotEquals</code>?</summary>

In IAM, a negated operator (`StringNotEquals`, `StringNotLike`) on a key that is **missing** from the token evaluates to **true**. A condition like "`environment` is not `dev`" therefore admits every token with no `environment` claim. Positive matches (`StringEquals`) on a missing key are false, and `...IfExists` variants are true either way. `sim/oidc_sim.py` follows these rules; `sim/test_oidc_sim.py` checks them.
</details>

## Why the patch works

`StringEquals` on the exact `sub` means only a token GitHub issued **for that repo and that ref** matches. GitHub computes `sub` server-side, and a workflow can't choose it. The `aud` condition makes tokens minted for other relying parties useless here.

What it does **not** cover: anyone who can **push to `main`** of `acme/api`, or change the workflow file on `main`, can still deploy. That's the intended trust boundary, so protect it with branch protection, required reviews, CODEOWNERS on `.github/workflows/`, and environment approvals. The role's **permissions** also still matter: scope them like the patched Terraform in Lab 13c. Finally, a compromised third-party Action running inside the legit workflow (see the 2025 `tj-actions/changed-files` compromise) runs *as* the legit workflow, so pin Actions by commit SHA.

## Detection idea

CloudTrail `AssumeRoleWithWebIdentity` events include the token's subject (`userIdentity.userName` / `requestParameters.roleSessionName`, and `additionalEventData` with the identity provider):

```sql
SELECT eventtime, useridentity.username AS sub, requestparameters.rolearn
FROM cloudtrail_logs
WHERE eventname = 'AssumeRoleWithWebIdentity'
  AND requestparameters.rolearn LIKE '%/prod-deploy'
  AND useridentity.username <> 'repo:acme/api:ref:refs/heads/main';
```
Also inventory every role whose trust policy names `token.actions.githubusercontent.com` and flag `StringLike`, `*` or a missing `sub` (the Terraform scanner from Lab 13c has this rule).

## Running it for real (your own sandbox account and repo)

1. In a sandbox AWS account: `aws iam create-open-id-connect-provider --url https://token.actions.githubusercontent.com --client-id-list sts.amazonaws.com` (AWS now validates GitHub's certificates itself, so no thumbprint is needed).
2. Create a role with the **vulnerable** trust policy pointing at your own GitHub user or org, with **no** permissions attached except `sts:GetCallerIdentity`, which is implicit.
3. In a second repo you own, run:
   ```yaml
   permissions: { id-token: write, contents: read }
   steps:
     - uses: aws-actions/configure-aws-credentials@<pinned-sha>
       with: { role-to-assume: arn:aws:iam::<acct>:role/prod-deploy, aws-region: us-east-1 }
     - run: aws sts get-caller-identity
   ```
   It succeeds with the vulnerable policy and fails with the patched one.
4. Tools: `stratus` has no GitHub OIDC technique, but **Pacu** can enumerate roles and trust policies (`run iam__enum_roles`), and open-source scanners exist that check trust policies for exactly this. Delete the role and provider when you're done.

## Stretch goals

1. Model GCP Workload Identity Federation: an `attribute_condition` such as `assertion.repository == 'acme/api' && assertion.ref == 'refs/heads/main'`. Implement it as an alternative evaluator.
2. Add `job_workflow_ref` to `sub` (customised claim template) and a trust policy that pins it.
3. Simulate token theft from a compromised step inside the legit workflow. Which controls still help? (Short role session duration, narrow permissions, egress restrictions on runners.)
