# Lab 13a — IAM policy evaluator & privilege escalation

**Difficulty:** ★★★☆☆ · **Time:** 2–3 hours · **Needs:** Python 3 (stdlib only)

## Goal

1. Read a working implementation of the AWS IAM policy evaluation logic (`engine/iam_eval.py`) and see how explicit deny, SCPs, RCPs, resource policies, identity policies, permission boundaries and session policies combine.
2. As `dev-alice`, a developer with "self-service IAM", **escalate to admin** in the simulated account (`vulnerable/account.json`) and read `s3://prod-secrets/flag.txt`.
3. Show that the patched account (`patched/account.json`) blocks every path. It keeps the same business requirements and adds least privilege, a **permissions boundary with explicit denies**, and an **SCP guardrail**.

```
 lab layout
 ├── engine/iam_eval.py     evaluator + in-memory account simulator (the "AWS" you attack)
 ├── engine/selftest.py     26 semantics checks: NotAction, IfExists, ForAllValues, cross-account...
 ├── vulnerable/account.json
 ├── patched/account.json
 ├── exploit/escalate.py    tries 5 escalation paths, one fresh account copy per path
 └── test.sh
```

## Setup

```bash
cd modules/13-cloud-security/labs/iam-privesc-evaluator
python3 engine/selftest.py          # see the evaluation rules pass
bash test.sh                        # the full check
```

## Steps

1. **Read the engine.** Open `engine/iam_eval.py` and find `evaluate()`. Write down the order of the checks. Then answer:
   - Can an SCP *grant* a permission? (Run the `SCP alone grants nothing` case in `selftest.py`.)
   - Why does `Allow` + `NotAction: iam:*` grant `ec2:TerminateInstances`?
   - In the same account, when is a resource-policy Allow enough without any identity policy?
2. **Enumerate as alice.** Read `vulnerable/account.json` the way an attacker would after running `aws iam get-account-authorization-details` (or `pacu> run iam__enum_permissions`). List every action alice has that touches IAM or that lets her hand a role to something.
3. **Find the escalation paths** *before* you look at `exploit/escalate.py`. There are four.
4. **Write the exploit** using the simulator API (`Account.iam_create_policy_version`, `iam_attach_user_policy`, `lambda_create_function`, `lambda_invoke`, `s3_get_object`). The exploit must print `EXPLOIT SUCCEEDED` when it reads the flag.
5. **Patch it.** Keep the business requirements: devs deploy their own Lambdas with a dev execution role, and they may self-attach `ReadOnlyAccess`. Make every path fail. Compare your answer with `patched/account.json`.
6. Run `bash test.sh` until it prints `PASS`.

## Hints

<details><summary>Hint 1: which IAM actions are "escalation primitives"?</summary>

Any action that **writes a policy that applies to you**, or **lets a more privileged principal run your code**. Rhino Security Labs' list is the canonical one: `iam:CreatePolicyVersion`, `iam:SetDefaultPolicyVersion`, `iam:AttachUserPolicy`/`AttachRolePolicy`/`AttachGroupPolicy`, `iam:PutUserPolicy`/`PutRolePolicy`, `iam:AddUserToGroup`, `iam:UpdateAssumeRolePolicy`, `iam:CreateAccessKey` (on another user), `iam:CreateLoginProfile`/`UpdateLoginProfile`, `iam:PassRole` combined with `lambda:CreateFunction`, `ec2:RunInstances`, `glue:CreateDevEndpoint`, `cloudformation:CreateStack` and more.
</details>

<details><summary>Hint 2: <code>${aws:username}</code></summary>

`SelfServiceAttach` lets alice attach *any* policy, but only to *herself*. "Only to herself" doesn't restrict much when the policy she can attach is `AdministratorAccess`. The resource is the user. The policy being attached shows up in the `iam:PolicyARN` condition key.
</details>

<details><summary>Hint 3: why ReadOnlyAccess is still dangerous</summary>

`ReadOnlyAccess` includes `s3:GetObject` on `*`. "Read-only" is not "harmless": it covers secrets in S3, SSM parameters, Lambda environment variables and more.
</details>

## Solution

**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

<details><summary>The four paths in the vulnerable account</summary>

| # | Path | Why it works |
|---|---|---|
| 1 | `iam:CreatePolicyVersion --set-as-default` on `DevPolicy` (attached to alice) with `{"Action":"*","Resource":"*"}` | The `IterateOnOwnPolicy` statement allows `CreatePolicyVersion` on `policy/Dev*`. Setting the new version as default needs **no** `iam:SetDefaultPolicyVersion`. |
| 2 | `iam:AttachUserPolicy` AdministratorAccess → self | `SelfServiceAttach` scopes the *user* but not the *policy* (`iam:PolicyARN`). |
| 3 | `iam:AttachUserPolicy` ReadOnlyAccess → self | ReadOnly includes `s3:GetObject *`. |
| 4 | `lambda:CreateFunction` with `Role=ops-admin-role` + `lambda:InvokeFunction` | `iam:PassRole` on `*`, no `iam:PassedToService`. The function runs with the admin role's credentials. |

```bash
# the real-world CLI equivalents
aws iam create-policy-version --policy-arn arn:aws:iam::111122223333:policy/DevPolicy \
   --policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}' \
   --set-as-default
aws iam attach-user-policy --user-name dev-alice --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
aws lambda create-function --function-name x --runtime python3.12 --handler h.handler \
   --zip-file fileb://payload.zip --role arn:aws:iam::111122223333:role/ops-admin-role
aws lambda invoke --function-name x out.json
```
</details>

<details><summary>The patch (see patched/account.json)</summary>

- `DevPolicy`: `CreatePolicyVersion` removed. `lambda:*` is scoped to `function:dev-*`. `iam:PassRole` is scoped to `role/dev-lambda-*` **and** `iam:PassedToService = lambda.amazonaws.com`. Self-attach is constrained with `ArnEquals iam:PolicyARN = ReadOnlyAccess`.
- **Permissions boundary** `DevBoundary` on alice: the maximum she can ever have (S3 `dev-*`, Lambda `dev-*`, PassRole `dev-lambda-*`) plus an **explicit Deny** on policy-rewriting actions, including deleting her own boundary. Self-attaching ReadOnlyAccess still works. Reading `prod-secrets` doesn't, because the boundary doesn't allow it.
- **SCP** at the OU level denies `CreatePolicyVersion`, `SetDefaultPolicyVersion` and boundary deletion for everyone except `role/platform-admin`. That holds even if someone later attaches `AdministratorAccess` to alice by mistake.
</details>

## Why the patch works

The evaluator's step 1 (explicit deny anywhere wins) and steps 6–7 (the boundary must *also* allow) mean that whatever alice adds to her **identity** policies, her effective permissions = identity ∩ boundary ∩ SCP. To grow her own permissions she would need to change the boundary or the SCP. The boundary denies that explicitly, and an SCP can't be changed from inside a member account at all.

What it does **not** cover: a different principal with broad IAM rights (e.g. a CI role) can still be abused. Boundaries only help if you **require** them with a condition on `iam:CreateUser`/`iam:CreateRole` (`iam:PermissionsBoundary`) so that every new principal gets one. Without that, "create a new role without a boundary and pass it" is the next escalation.

## Detection idea

CloudTrail management events, written as a query:

```sql
-- Athena over CloudTrail: policy-rewrite and role-passing by non-admin principals
SELECT eventtime, useridentity.arn, eventname, requestparameters
FROM cloudtrail_logs
WHERE eventsource = 'iam.amazonaws.com'
  AND eventname IN ('CreatePolicyVersion','SetDefaultPolicyVersion','AttachUserPolicy',
                    'AttachRolePolicy','PutUserPolicy','PutRolePolicy','DeleteUserPermissionsBoundary',
                    'UpdateAssumeRolePolicy','CreateAccessKey','CreateLoginProfile')
  AND useridentity.arn NOT LIKE '%:role/platform-admin%'
  AND (eventname <> 'CreatePolicyVersion' OR requestparameters LIKE '%"setAsDefault":true%'
       OR requestparameters LIKE '%\\"Action\\":\\"*\\"%');
```

Also alert on `lambda:CreateFunction`/`UpdateFunctionConfiguration` where `requestParameters.role` is a privileged role, and use IAM Access Analyzer's *unused access* and *policy validation* findings in CI.

## Running it against a real AWS sandbox

**Use a dedicated, empty sandbox account that you own.** Never use a work or production account.

- **CloudGoat** (Rhino Security Labs) builds vulnerable scenarios with Terraform:
  ```bash
  git clone https://github.com/RhinoSecurityLabs/cloudgoat && cd cloudgoat && pip install -r requirements.txt
  ./cloudgoat.py config profile          # your sandbox admin profile
  ./cloudgoat.py create iam_privesc_by_rollback     # SetDefaultPolicyVersion
  ./cloudgoat.py create lambda_privesc              # PassRole + Lambda
  ./cloudgoat.py destroy all                         # ALWAYS clean up
  ```
- **Pacu** (the AWS exploitation framework): `pacu` → `import_keys <profile>` → `run iam__enum_permissions` → `run iam__privesc_scan`. That's the automated version of `escalate.py`.
- **Stratus Red Team** (Datadog) detonates single ATT&CK techniques so you can test your detections:
  `stratus detonate aws.privilege-escalation.iam-update-user-login-profile` (and `aws.persistence.iam-create-admin-user`), then confirm that your CloudTrail query fires. Finish with `stratus cleanup --all`.
- **PMapper** (NCC Group) builds a graph of who-can-become-whom in a real account: `pmapper graph create && pmapper query 'preset privesc *'`.

## Stretch goals

1. Add `iam:PassRole` + `ec2:RunInstances` with an instance profile as a sixth path.
2. Implement the rule "a role session's resource-policy grant naming the *session* ARN bypasses the boundary" in an exploit. When is that realistic?
3. Write a graph search (like PMapper) over `account.json`. Nodes are principals, edges are "can become/can act as". Print every path to `AdministratorAccess`.
4. Add a `Condition: {"StringEquals": {"iam:PermissionsBoundary": ...}}` requirement on `iam:CreateRole`, and an exploit that tries to create a boundary-free role.
