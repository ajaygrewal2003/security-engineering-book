# Module 13 cheat sheet: Cloud security

> Plain-English notes for [Module 13](../modules/13-cloud-security/README.md). Read this when you don't have time to reread the module, or when you've forgotten everything. Every important concept, IAM rule, number, setting and lab answer is here, explained simply.
>
> **Spoiler note:** the lab answers (part 4) are written out in full. For the hands-on steps, use each lab's `SOLUTION.md`.

**Contents**

1. [What this module is about](#1-what-this-module-is-about)
2. [Key terms](#2-key-terms)
3. [Topic by topic](#3-topic-by-topic)
   - [The cloud is an API, and IAM is its authorization layer (README §1)](#31-the-cloud-is-an-api-and-iam-is-its-authorization-layer-readme-1)
   - [The shared responsibility model (§2)](#32-the-shared-responsibility-model-readme-2)
   - [AWS IAM in depth (§3)](#33-aws-iam-in-depth-readme-3)
   - [IAM privilege escalation (§4)](#34-iam-privilege-escalation-readme-4)
   - [IMDS, SSRF and the Capital One breach (§5)](#35-imds-ssrf-and-the-capital-one-breach-readme-5)
   - [S3 security (§6)](#36-s3-security-readme-6)
   - [KMS and envelope encryption (§7)](#37-kms-and-envelope-encryption-readme-7)
   - [Logging and detection: CloudTrail and GuardDuty (§8)](#38-logging-and-detection-cloudtrail-and-guardduty-readme-8)
   - [VPC design (§9)](#39-vpc-design-readme-9)
   - [Terraform security and policy-as-code (§10)](#310-terraform-security-and-policy-as-code-readme-10)
   - [Mapping to GCP and Azure (§11)](#311-mapping-to-gcp-and-azure-readme-11)
4. [Labs, with full answers](#4-labs-with-full-answers)
5. [Commands to remember](#5-commands-to-remember)
6. [Defense in depth](#6-defense-in-depth)
7. [Common mistakes](#7-common-mistakes)
8. [Interview questions, with short answers](#8-interview-questions-with-short-answers)
9. [If you remember nothing else](#9-if-you-remember-nothing-else)

---

## 1. What this module is about

As a software engineer you already "do cloud": you write Terraform, attach an IAM role to a Lambda, paste a bucket policy from Stack Overflow. In the cloud, **those lines of configuration are the security perimeter**. There is no firewall in front of the S3 API. The IAM policy engine is the only thing between the internet and your data.

Most big cloud breaches were not clever zero-days. They were:
- an **SSRF** bug that reached the **metadata service** and stole credentials (Capital One 2019),
- a role that could do `*` (everything),
- a bucket policy with `"Principal": "*"` (anyone on the internet).

Breaches the README names: Capital One, Twitch, Uber 2016, Toyota, and countless open S3 buckets.

This module teaches you to:
- evaluate an IAM policy **the way AWS's engine does**,
- find **privilege-escalation** paths before attackers do,
- steal and then protect **instance credentials** (SSRF to IMDS),
- secure S3, KMS, logging and the VPC,
- build **guardrails** (SCPs, RCPs, permissions boundaries, policy-as-code in CI) so the next mistake isn't a breach.

> **The one big idea:** in the cloud, **credentials are the perimeter** and **configuration is the attack surface**. Anyone holding a valid key *is* that identity, from anywhere on the internet. So: give every identity the least power possible, put ceilings (SCPs, boundaries) above everyone, make stolen credentials useless outside your network, and check every configuration change in CI before it's applied.

**Before this module:** Module 06 (HTTP, same-origin), Module 09 (authentication vs authorization, tokens), Module 10 (**SSRF**, which you chain here), Module 05 (envelope encryption, HMAC/SigV4 idea). Python 3.10+. **No cloud account is needed** for the labs: they simulate AWS on your laptop. Nice to have: AWS CLI v2, Terraform 1.5 or newer, `jq`. Each LAB.md also describes an optional real-AWS version for a **sandbox account you own** (CloudGoat, Pacu, Stratus Red Team).

**After this module you should be able to:**
- Explain the shared responsibility model for IaaS, PaaS and SaaS, and say exactly which controls are yours.
- Evaluate any AWS request by hand: explicit deny, SCPs, RCPs, resource policies, identity policies, permissions boundaries, session policies, conditions, `NotAction`/`NotResource`, policy variables.
- Exploit the IAM escalation primitives (`CreatePolicyVersion`, `AttachUserPolicy`, `PassRole` + Lambda/EC2, `UpdateAssumeRolePolicy`) in a simulated account, and patch them with least privilege, a permissions boundary and an SCP.
- Exploit SSRF to IMDSv1 (the Capital One chain) and explain why IMDSv2's PUT, header and hop-limit design stops it.
- Design cross-account access without confused-deputy bugs (`ExternalId`, `aws:SourceArn`, `aws:SourceAccount`) and a data perimeter (`aws:PrincipalOrgID`, `aws:ResourceOrgID`, `aws:SourceVpce`).
- Secure S3 (Block Public Access, Object Ownership, bucket policies, presigned URLs) and use KMS envelope encryption with key policies and encryption context.
- Detect credential theft and escalation with CloudTrail, GuardDuty and Athena queries.
- Build a policy-as-code gate for Terraform plans (Python, OPA/Rego, Checkov) that fails CI on public buckets and wildcard IAM.
- Map every AWS idea here to GCP and Azure.

---

## 2. Key terms

| Term | Plain meaning |
|---|---|
| **AWS account** | A container for cloud resources, identified by a 12-digit number like `111122223333`. |
| **ARN** | Amazon Resource Name: the full "address" of anything in AWS, e.g. `arn:aws:s3:::acme-data/report.csv` or `arn:aws:iam::111122223333:role/app`. |
| **IAM** | Identity and Access Management: the AWS service that decides who may do what. |
| **Principal** | Whoever is making a request: a user, a role session, an AWS service, or anonymous. |
| **IAM user** | A long-lived identity, usually a person or an old-style script. Can have a password and long-term access keys. |
| **IAM role** | An identity with no password or keys of its own. Someone or something **assumes** it to get temporary credentials. |
| **Role session** | One temporary "use" of a role. What EC2, Lambda, CI and SSO logins actually run as. |
| **Access key** | The ID part of AWS credentials. `AKIA...` = long-term user key. `ASIA...` = temporary key. |
| **STS** | Security Token Service: hands out temporary credentials (e.g. `AssumeRole`). |
| **SigV4** | Signature Version 4: how every AWS request is signed with your secret key (an HMAC), so AWS knows who sent it. |
| **Policy** | A JSON document of rules ("statements") saying what is allowed or denied. |
| **Identity-based policy** | A policy attached to a user, group or role: "this identity may do X". |
| **Resource-based policy** | A policy attached to a thing (a bucket, a key, a queue, a role's trust policy): "these principals may do X to me". |
| **Trust policy** | The resource policy on a role: who may assume it. |
| **SCP** | Service Control Policy: an AWS Organizations rule that caps what **principals** in member accounts can ever do. Grants nothing. |
| **RCP** | Resource Control Policy: an Organizations rule that caps what can be done **to resources** in member accounts, by anyone. Grants nothing. Launched late 2024. |
| **Permissions boundary** | A ceiling attached to one user or role. Grants nothing; only limits. |
| **Session policy** | A ceiling passed when assuming a role, limiting that one session. Grants nothing. |
| **Explicit deny / implicit deny** | Explicit = a statement says `"Effect": "Deny"`. Implicit = nothing allowed it, so it's denied by default. |
| **Least privilege** | Give only the permissions a task needs, on only the resources it needs. |
| **Privilege escalation** | Using the permissions you have to get more permissions than you were meant to have. |
| **Escalation primitive** | A single permission that can be used to escalate, like `iam:CreatePolicyVersion` or `iam:PassRole`. |
| **PassRole** | `iam:PassRole`: the permission to hand a role to a service (Lambda, EC2, ...) so the service runs as that role. |
| **Confused deputy** | A trusted program (the "deputy") is tricked into using its power for someone who shouldn't have it. |
| **ExternalId** | A per-customer value a vendor sends when assuming your role, so another customer can't make the vendor assume *your* role. |
| **IMDS** | Instance Metadata Service: an HTTP service at `169.254.169.254` inside every EC2 instance that hands out, among other things, the instance role's temporary credentials. |
| **IMDSv1 / IMDSv2** | v1 = plain GET requests, no authentication. v2 = you must first get a session token with a PUT and send it as a header. |
| **SSRF** | Server-Side Request Forgery: tricking a server into making an HTTP request to a place you choose (Module 10). |
| **Hop limit** | The IP TTL on IMDSv2's token reply. With 1, the reply can't travel one hop further (e.g. into a container). |
| **Link-local address** | An address like `169.254.x.x` that only works on the local machine/network segment, never across the internet. |
| **S3** | Simple Storage Service: AWS object storage. Files are "objects" in "buckets", named by "keys". |
| **BPA** | S3 Block Public Access: four on/off switches that stop buckets being made public. |
| **Presigned URL** | A link with a signature in it that lets whoever holds it do one S3 operation, using the signer's permissions. |
| **Bearer credential** | Anything that works for whoever holds it (like cash). A presigned URL is one. |
| **KMS** | Key Management Service: stores encryption keys in hardware security modules (HSMs). |
| **HSM** | Hardware Security Module: tamper-resistant hardware that keeps keys inside it. |
| **DEK / KEK** | Data Encryption Key (encrypts your data) / Key Encryption Key (encrypts the DEK; the KMS key). |
| **Envelope encryption** | Encrypt data with a DEK, then encrypt (wrap) the DEK with a KMS key. |
| **Encryption context** | Non-secret labels (like `tenant=t1`) bound to an encryption. Decrypt only works with the same labels. A form of AAD. |
| **AAD** | Additional Authenticated Data: data that isn't encrypted but is checked, so changing it breaks decryption. |
| **Key policy** | The resource policy on a KMS key. Mandatory. |
| **CloudTrail** | The AWS log of API calls: who did what, when, from where. |
| **Management / data events** | Management = control-plane calls (create user, change policy), logged by default. Data = reads/writes of data (S3 GetObject), off by default, billed. |
| **GuardDuty** | AWS's managed threat-detection service; it reads logs and raises "findings". |
| **Athena** | AWS's SQL engine for querying files in S3, such as CloudTrail logs. |
| **VPC** | Virtual Private Cloud: your private network in AWS. |
| **Subnet** | A slice of a VPC's address range, in one Availability Zone (AZ = one data-center group). |
| **IGW / NAT gateway** | Internet Gateway (two-way internet for public subnets) / NAT (outbound-only internet for private subnets). |
| **Security group (SG)** | A stateful, allow-only firewall attached to a resource. |
| **NACL** | Network ACL: a stateless, subnet-level firewall with ordered allow and deny rules. |
| **VPC endpoint** | A private path from your VPC to an AWS service, without the internet. Can carry an **endpoint policy**. |
| **Data perimeter** | Guardrails ensuring only **trusted identities** use **trusted resources** from **expected networks**. |
| **Organization / OU** | AWS Organizations groups accounts; OUs (organizational units) are folders of accounts. The **management account** runs the org. |
| **Terraform plan** | Terraform's preview of what it will change. `terraform show -json` renders it as JSON for scanning. |
| **Policy-as-code** | Security rules written as code that run automatically (e.g. in CI), like Checkov, OPA/Rego, Sentinel. |
| **Drift** | Real infrastructure that no longer matches the code (someone clicked in the console). |
| **OIDC federation** | Letting an outside identity provider (e.g. GitHub Actions) log into AWS with a signed token instead of stored keys. |
| **`sub` / `aud` claims** | Fields in an OIDC token: `sub` = who/what the token is for (e.g. `repo:acme/api:ref:refs/heads/main`), `aud` = which service it's meant for (`sts.amazonaws.com`). |
| **CSPM** | Cloud Security Posture Management: tools that continuously check live cloud configuration (AWS Config, Security Hub, Prowler). |
| **ABAC** | Attribute-Based Access Control: decisions based on tags/attributes rather than named resources. |
| **Blast radius** | How much damage is possible once one thing is compromised. |
| **RACI** | A table of who is Responsible, Accountable, Consulted and Informed for each task. |

---

## 3. Topic by topic

### 3.1 The cloud is an API, and IAM is its authorization layer (README §1)

**The idea in one line:** every cloud action is just an HTTPS request to AWS's API, and IAM decides whether to allow it.

**Analogy:** AWS is a huge building with one front desk. Every request is a signed note. The desk checks the signature (who are you?), reads your note (what do you want?), checks the rulebook (are you allowed?), does it, and writes it in the logbook.

**How a request works, step by step** (e.g. `aws s3 cp s3://b/k .`):
1. **Your tool signs the request** with SigV4, using your credentials: an access key ID (`AKIA...` long-term or `ASIA...` temporary), a secret key, and (for temporary keys) a session token. The signature goes in the `Authorization: AWS4-HMAC-SHA256 Credential=... SignedHeaders=... Signature=...` header.
2. **Authenticate:** AWS checks the signature with the secret for that key ID and works out the **principal ARN** (who you are).
3. **Build the request context:** the action (`s3:GetObject`), the resource (`arn:aws:s3:::b/k`), and facts like `aws:SourceIp`, `aws:PrincipalOrgID`, `aws:SourceVpce`, tags.
4. **Authorize:** run the policy evaluation logic (section 3.3) over SCPs, RCPs, resource policy, identity policy, permissions boundary, session policy.
5. **Execute, and log** it in CloudTrail.

**Three consequences that shape the whole module:**
1. **Credentials are the perimeter.** Anyone holding a valid key ID + secret + session token *is* that principal, from anywhere on the internet (unless you add network conditions). So stealing credentials (from IMDS, environment variables, CI logs, git history) is the cloud equivalent of remote code execution.
2. **Configuration is code, and it's the attack surface.** A bucket policy is a little program that decides who reads your data. Review it like code, test it, lint it in CI.
3. **Authorization is a combination of policies owned by different teams.** App team: identity policies. Data team: bucket policies. Platform team: SCPs, RCPs, boundaries. The result is their intersection and union under fixed rules, and you must be able to work it out in your head.

> **Interview tip:** asked "how would you secure X in AWS?", answer in five parts: **identity** (who can call), **resource** (who may act on this thing), **network** (from where), **data** (encryption, key policy), **detection** (CloudTrail/GuardDuty). That's the data-perimeter framing AWS itself uses.

---

### 3.2 The shared responsibility model (README §2)

**The idea in one line:** the provider secures the cloud itself; you secure what you put in it and how you configure it.

**Analogy:** renting a flat. The landlord keeps the building standing and the front door lock working. Whether you lock your own door, and who you give keys to, is on you.

#### How it works

| Layer | On-prem | IaaS (EC2) | PaaS / containers (ECS/Fargate, Lambda) | SaaS (M365, Salesforce) |
|---|---|---|---|---|
| Data and content | You | You | You | You |
| Identity and access | You | You | You | You (users, SSO, sharing) |
| Application code | You | You | You | Provider |
| Runtime / middleware | You | You | Provider (Lambda) / shared (ECS) | Provider |
| Guest OS, patching | You | You | Provider | Provider |
| Network config | You | You (VPC, security groups) | You (VPC, SG) / shared | Provider |
| Hypervisor / hardware | You | Provider | Provider | Provider |
| Physical | You | Provider | Provider | Provider |

(IaaS = infrastructure as a service: you rent virtual machines. PaaS = platform: you hand over code or containers. SaaS = software: you just use the app.)

**Two rows never move to the provider: data, and identity and access.** Gartner famously predicted that through 2025, **99%** of cloud security failures would be the customer's fault. Whatever the exact number, the breach record agrees.

#### How it breaks

- **"It's managed, so it's secure."** RDS (managed database) is managed, but `PubliclyAccessible=true` with a weak master password is your mistake. S3 is managed, but the bucket policy is yours.
- **"Shared" rows fall between teams:** the container runtime on ECS-on-EC2, EKS worker nodes, OS patching on EMR. Nobody patches them because everyone thinks someone else does.
- **Provider bugs do happen:** e.g. cross-tenant issues in Azure such as **ChaosDB** (Cosmos DB, 2021) and **OMIGOD** (Azure's OMI agent). Your job there is to detect and respond fast and limit the blast radius with your own controls.

**The fix:** keep a one-page **RACI** per service you adopt: who patches, who configures the network, who owns IAM, who rotates keys, who watches the logs. Write down an owner for every shared row.

**What it doesn't cover:** a RACI doesn't stop a provider-side bug; it just makes sure someone owns detection and response.

---

### 3.3 AWS IAM in depth (README §3)

#### Principals and credentials (§3.1)

| Principal | ARN shape | Credentials | Notes |
|---|---|---|---|
| **Root user** | `arn:aws:iam::111122223333:root` | email + password (+MFA), root access keys | IAM policies can't restrict it; only SCPs can (in member accounts). Lock it away: MFA, no access keys. |
| **IAM user** | `arn:aws:iam::111122223333:user/alice` | password, **long-term keys `AKIA...`** | Long-lived keys are the **#1 leaked credential**. Prefer SSO + roles. |
| **IAM role** | `arn:aws:iam::111122223333:role/app` | none of its own; it is **assumed** | Has a **trust policy** (who may assume it) and **permission policies** (what it can do). |
| **Role session** | `arn:aws:sts::111122223333:assumed-role/app/session-name` | **temporary `ASIA...` + secret + session token** | What EC2, Lambda, ECS, SSO and CI really run as. Expires in **15 minutes to 12 hours**. |
| **Federated user** | `arn:aws:sts::...:federated-user/bob` | temporary | From `GetFederationToken`; legacy. |
| **AWS service** | `lambda.amazonaws.com`, `cloudtrail.amazonaws.com` | n/a | Appears in trust policies and resource policies. |
| **Anonymous** | `"Principal": "*"` with no signature | none | Unsigned requests, e.g. a public S3 download. |

**Key prefixes to memorize for incident response:**

| Prefix | Means |
|---|---|
| `AKIA` | Long-term IAM user access key. **Works until someone deletes it.** |
| `ASIA` | Temporary STS credentials. Comes with a session token and an expiry. |
| `AROA` | A role's unique ID |
| `AIDA` | A user's unique ID |
| `AGPA` | A group's unique ID |

#### Policy types (§3.2)

| Side | Policy type | What it does |
|---|---|---|
| **Organization** | **SCP** | Maximum permissions for **principals** in member accounts |
| **Organization** | **RCP** | Maximum permissions on **resources** in member accounts |
| **Principal** | **Identity-based** (AWS-managed, customer-managed, or inline) | **Grants** |
| **Principal** | **Permissions boundary** | Maximum for this one user/role. Grants nothing. |
| **Principal** | **Session policy** | Maximum for this one session, passed at `AssumeRole`. Grants nothing. |
| **Resource** | **Resource-based** (S3 bucket policy, KMS key policy, SQS/SNS policy, Lambda resource policy, role **trust** policy, ECR, ...) | **Grants** |
| **Resource / network** | **VPC endpoint policy** | Limits what can pass through that network path |
| **Resource** | **ACLs** (legacy S3 ACLs, ...) | Old-style grants |

> **The key idea:** **only identity-based and resource-based policies grant.** SCPs, RCPs, boundaries, session policies and endpoint policies only **limit**: they are filters. An SCP of `Allow *` grants nothing; it just doesn't filter anything out.

**Analogy:** identity and resource policies are the keys you're given. SCPs, RCPs, boundaries and session policies are doors that may be bricked up. A key does nothing if the door is bricked; an open door does nothing if you have no key.

#### Anatomy of a policy statement (§3.3)

The README's example statement:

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

| Element | Meaning |
|---|---|
| `Version` | Always `"2012-10-17"` (the policy language version, not a date you change). |
| `Sid` | A label for the statement. Optional. |
| `Effect` | `Allow` or `Deny`. |
| `Action` / `NotAction` | Which API calls. `NotAction` = "every action **except** these". |
| `Resource` / `NotResource` | Which ARNs. `NotResource` = "everything except these". |
| `Principal` / `NotPrincipal` | Who (only in resource-based policies). |
| `Condition` | Extra tests on the request context. |

This example means: Alice may read and write only under `home/alice/`, only over TLS, only from `203.0.113.0/24`, and only if her `team` tag is `data` or `ml`.

**Condition rules to memorize** (lab 13a's `selftest.py` pins each one):

| Rule | Result |
|---|---|
| Different **operators** in one `Condition` block | **AND** (all must be true) |
| Different **keys** under one operator | **AND** |
| Several **values** for one key | **OR** (any one matches) |
| Several values with a **negated** operator (`StringNotEquals`) | **NOR**: the key must match **none** of them |
| Key **missing** from the request, normal operator | **false** |
| Key missing, `...IfExists` operator | **true** |
| Key missing, **negated** operator (`StringNotEquals`, `ArnNotLike`) | **true** (so a Deny with a negated operator fires!) |
| Key missing, `Null: true` | **true** (`Null` tests "is this key absent?") |
| `ForAllValues:` over an **empty or missing** multi-valued key | **true**: a classic hole |
| `ForAnyValue:` over an empty set | **false** |
| Policy variables (`${aws:username}`, `${aws:PrincipalTag/team}`, `${aws:userid}`) | Filled in from the request. If missing, the element doesn't match. |
| Action names | **Case-insensitive** (`S3:getobject` = `s3:GetObject`) |
| Resource ARNs | **Case-sensitive** |
| `*` and `?` wildcards in ARNs | **Cross `/` and `:`**. So `arn:aws:s3:::bucket*` also matches `bucket-prod-secrets`. |

**The `ForAllValues` hole, in words:** "allow only if every tag key on the request is `env`" sounds safe. But a request with **no tags at all** passes, because "every one of zero things" is vacuously true. Pair it with a `Null` check that the tag keys exist.

#### The policy evaluation logic: the part to know cold (§3.4)

AWS calls this "Policy evaluation logic". Lab 13a's `engine/iam_eval.py` implements it. For a request (principal, action, resource, context), check in this order:

1. **Explicit Deny in ANY applicable policy?** (SCP, RCP, resource, identity, boundary, session, endpoint.) If yes: **DENY. Final. Nothing overrides it.**
2. **RCPs** (resource side, supported services only): is there an Allow at **every** level, root → OU → account? If not: implicit deny.
3. **SCPs** (principal side): is there an Allow at **every** level, root → OU → account? If not: implicit deny. (Skipped if the account isn't in an organization.)
4. **Resource-based policy allows?** If it's the **same account** and the policy names **this exact user ARN or this exact session ARN**: **ALLOW** right here. The boundary and session policy cannot reduce it (their implicit deny doesn't apply; an explicit deny in them would already have fired at step 1).
5. **Identity-based policy allows?** If not: implicit deny (unless step 4 granted it). **Cross-account needs both step 4 and step 5.**
6. **Permissions boundary set?** It must also allow. If not: implicit deny.
7. **Session policy present?** It must also allow. If not: implicit deny.
8. Otherwise: **ALLOW**.

> **Note on the order of steps 2 and 3:** RCPs are checked before SCPs (as in AWS's documentation and the lab's engine, `iam_eval.py`). **The result would be identical either way**: both are "must allow at every level" filters, and failing either gives an implicit deny. Only the reason text differs.

**Rules that follow from the flowchart:**
1. **Default deny.** If no policy mentions it, it's denied.
2. **Explicit deny always wins.** Including a deny in a resource policy against an admin, and a deny in an SCP against the account's root user.
3. **Same account:** an Allow in **either** the identity policy **or** the resource policy is enough (subject to the filters). Example: a bucket policy naming `arn:aws:iam::111122223333:user/alice` lets Alice read the bucket even if her identity policies say nothing about S3.
   - If the resource policy names the **account** (`arn:aws:iam::111122223333:root`), it **delegates** to IAM: the identity policy must also allow.
   - If it names a **role ARN** (not the session), the grant is still capped by the session's boundary and session policy.
4. **Cross-account:** **both** sides must allow. The resource policy in account B must trust account A (or a principal in it) **and** the identity policy in account A must allow the action on B's resource.
5. **Filters intersect:** effective permissions = (identity grants ∪ same-account resource grants) ∩ SCP ∩ RCP ∩ boundary ∩ session policy, minus every explicit deny.

(∪ = union, "either one". ∩ = intersection, "must be in both".)

> **Pitfall:** "We added an SCP that allows only S3, so devs can only use S3." The SCP doesn't *grant* S3; devs still need identity policies. And it also blocks the CloudWatch Logs, KMS and STS calls their S3 work needs. **Most SCPs should be deny-lists**: keep `FullAWSAccess` attached and add targeted `Deny` statements.

#### Each policy type, with vulnerable and patched examples (§3.5)

##### Identity-based: the `NotAction` pitfall

**Vulnerable** (meant as "everything except IAM"):

```json
{ "Effect": "Allow", "NotAction": "iam:*", "Resource": "*" }
```

**How it breaks:** this allows **every other action in every service, today and forever** (including services AWS launches next year). That includes:
- `organizations:LeaveOrganization` (escape the org's SCPs)
- `sts:AssumeRole` into any role whose trust policy names the account
- `lambda:UpdateFunctionCode` on an existing function that runs as an admin role (no `iam:PassRole` needed)
- `ssm:SendCommand` to admin instances
- `kms:Decrypt` on every key that delegates to IAM
- `secretsmanager:GetSecretValue` on everything

`iam:PassRole` itself *is* excluded, but several of these paths don't need it, so "no IAM" doesn't mean "can't escalate". Lab 13a's self-test case "NotAction+Allow grants unrelated services" shows the evaluator agreeing.

**Patched:** list exactly what's needed:

```json
{ "Effect": "Allow", "Action": ["s3:GetObject","s3:PutObject"], "Resource": "arn:aws:s3:::app-uploads/*" }
```

**Where `NotAction` is correct:** in a **Deny** guardrail. The README's example denies everything **except** global services (`iam`, `organizations`, `sts`, `support`, `cloudfront`, `route53`) when `aws:RequestedRegion` is not `eu-west-1` or `us-east-1`. In words: "outside our two approved regions, nothing works except the global services that have no region".

##### Resource-based: S3 bucket policy

**Vulnerable:** `"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject"` on `arn:aws:s3:::acme-exports/*`. Anyone on the internet can download every object.

**Patched** (two statements):
1. **CloudFrontOAC:** Allow `s3:GetObject` only to `"Service": "cloudfront.amazonaws.com"`, with condition `StringEquals AWS:SourceArn = arn:aws:cloudfront::111122223333:distribution/E2EXAMPLE`. Only that one CloudFront distribution can read. (OAC = Origin Access Control: CloudFront's way to fetch from a private bucket.)
2. **TLSOnly:** Deny `s3:*` to `Principal: "*"` on the bucket and its objects when `Bool aws:SecureTransport = false`. Plain-HTTP requests are refused.

##### Permissions boundary: delegating IAM safely

**The problem:** developers need to create roles for their Lambdas. But `iam:CreateRole` + `iam:AttachRolePolicy` + `iam:PassRole` = admin (create a role, attach `AdministratorAccess`, give it to a Lambda you wrote).

**The fix** (three statements):

| Sid | Effect | What it says |
|---|---|---|
| `CreateRolesOnlyWithBoundary` | Allow | `iam:CreateRole`, `AttachRolePolicy`, `PutRolePolicy` on `role/app/*` **only if** `iam:PermissionsBoundary` equals `policy/AppBoundary` |
| `NoBoundaryTampering` | Deny | `DeleteRolePermissionsBoundary`, `PutRolePermissionsBoundary`, `CreatePolicyVersion`, `SetDefaultPolicyVersion`, `DeletePolicy` on the `AppBoundary` policy and on all roles |
| `PassOnlyAppRoles` | Allow | `iam:PassRole` only on `role/app/*` |

**Why it works:** every role a developer creates is capped by `AppBoundary`. Attaching `AdministratorAccess` to it gives at most what `AppBoundary` allows. **Without the `iam:PermissionsBoundary` condition on create**, the developer creates a role with no boundary and passes it: that's the escalation lab 13a's stretch goal 4 asks you to write.

##### Session policies

When you assume a role you can pass an extra policy: `aws sts assume-role --role-arn ... --policy file://narrow.json`. The session gets **role policies ∩ narrow.json**. Use them to hand a sub-task (or an AI agent, Module 22) a strict subset of a role's power. **They can't add anything.**

##### SCPs and RCPs: organization guardrails

The README's example SCP has three statements:

| Sid | What it denies | Exception |
|---|---|---|
| `ProtectSecurityTooling` | `cloudtrail:StopLogging`, `DeleteTrail`, `UpdateTrail`; `guardduty:DeleteDetector`, `DisassociateFromMasterAccount`; `config:StopConfigurationRecorder`; `organizations:LeaveOrganization` | Unless `aws:PrincipalArn` is like `role/SecurityBreakGlass` (`ArnNotLike` condition) |
| `RequireIMDSv2` | `ec2:RunInstances` on instances | When `ec2:MetadataHttpTokens` is not `required`, i.e. you can't launch an instance with IMDSv1 enabled |
| `DenyRootUser` | Everything | When `aws:PrincipalArn` is like `arn:aws:iam::*:root` |

**RCPs** (resource control policies, launched **late 2024**) are the resource-side mirror. They apply to resources in your member accounts for supported services, **initially S3, STS, KMS, SQS and Secrets Manager** (the list is growing), **whoever the caller is**. That includes principals **outside** your org, which SCPs can never touch.

The canonical RCP, `OnlyMyOrgCanTouchMyData`: Deny `s3:*`, `sqs:*`, `kms:*`, `secretsmanager:*` and `sts:AssumeRole` to `Principal: "*"` when `StringNotEqualsIfExists aws:PrincipalOrgID = o-abc123example` **and** `BoolIfExists aws:PrincipalIsAWSService = false`. In words: "deny anyone who isn't in my org, unless it's an AWS service acting for us". Even if a developer later writes `"Principal": "*"` on a bucket, outsiders are denied.

> **Pitfall:** SCPs **don't apply to the management account** or to **service-linked roles** (roles AWS services create for themselves). Keep workloads out of the management account entirely.

#### STS, AssumeRole and role chains (§3.6)

**How `AssumeRole` works, step by step** (Alice in account A assumes role `deploy` in account B):
1. Alice calls `sts:AssumeRole` with: `RoleArn` (B's role), `RoleSessionName=alice`, optionally `ExternalId`, a session `Policy`, `DurationSeconds`, `SourceIdentity=alice`, session `Tags`.
2. STS checks **A's side**: does Alice's identity policy allow `sts:AssumeRole` on that role?
3. STS checks **B's side**: does the role's **trust policy** allow Alice's principal (e.g. `Principal AWS: A:root`, plus conditions like `sts:ExternalId`, `aws:PrincipalTag/...`)?
4. STS returns `ASIA...` key, secret, session token and an expiry.
5. Alice now acts as `arn:aws:sts::B:assumed-role/deploy/alice`.
6. If she then assumes another role from there (e.g. `B:role/admin`), that's **role chaining**.

**Points that come up in reviews and interviews:**
- **Both sides must allow** for cross-account AssumeRole (rule 4). Same-account trust that names the exact principal ARN doesn't need an identity Allow.
- **The trust policy *is* a resource policy on the role.** `"Principal": {"AWS": "arn:aws:iam::A:root"}` means "**any** principal in account A whose own policies allow it". Often far more than intended.
- **Role chaining caps the session at 1 hour** and makes it harder to tell who's really behind it. Set `sts:SourceIdentity` (it **can't be changed** further down the chain) and require it with a condition, so CloudTrail always shows the human.
- **Session tags** (`aws:PrincipalTag/...`) enable ABAC. Mark them non-transitive unless needed, and restrict `sts:TagSession` in trust policies so callers can't set any tags they like.
- **`DurationSeconds`:** default **1 hour**. Longer sessions = longer window for a thief.

#### Cross-account trust and the confused deputy (§3.7)

**How it works:** a SaaS vendor (say, a cost-analytics product) needs read access to your account. You create a role trusting the vendor's AWS account. The vendor's backend assumes it on your behalf.

**Analogy:** a valet service has one master pass to every customer's garage. If any customer can type a garage number into the app, they can make the valet open *your* garage.

**How it breaks, step by step:**
1. The vendor serves thousands of customers from **one** AWS account (`999988887777`).
2. Mallory, another customer, types **your** role ARN into her settings page.
3. The vendor (the "deputy") assumes your role with its own legitimate credentials.
4. Your trust policy only says "trust the vendor's account". The vendor called, so it allows it.
5. The vendor shows **your** data to Mallory.

**Vulnerable trust policy:** `Principal AWS = arn:aws:iam::999988887777:root`, `Action sts:AssumeRole`, no condition.

**Patched:** trust the vendor's specific role (`role/CostAnalyzerIngest`) and require `StringEquals sts:ExternalId = c7f1d0e2-tenant-4411`.

**Why it works:** the vendor's code always sends the ExternalId **of the tenant it's acting for**. Mallory controls the role ARN in her tenant, but the ExternalId sent is **her** tenant's ID, which doesn't match your policy. Key points:
- ExternalId **isn't a secret** against the vendor. It's a **tenant binding**.
- The vendor must **generate** it (customers must not be able to choose it), show it to you, and keep it unique per customer.

**The same bug with AWS services as deputies:** an SNS topic or bucket policy that allows `"Service": "s3.amazonaws.com"` lets **any account's** S3 bucket send events to it. Fix with conditions: `ArnLike aws:SourceArn = arn:aws:s3:::my-bucket` and `StringEquals aws:SourceAccount = 111122223333`.

**What it doesn't cover:** a compromised vendor acting *for your tenant* still gets in.

**Detect it:** CloudTrail `AssumeRole` events on vendor roles where `requestParameters.externalId` is absent or unexpected. **IAM Access Analyzer** flags roles trusting external accounts without conditions.

#### How the evaluator decides: a worked example (§3.8)

**Setup:** Alice (account A) calls `s3:GetObject` on `arn:aws:s3:::data-b/report.csv` in account B.
- Org SCP: `FullAWSAccess` plus a region deny.
- Bucket B's policy allows `arn:aws:iam::A:root`.
- Alice's identity policy allows `s3:GetObject` on `*`.
- Alice has a boundary allowing only `s3:Get*` on `arn:aws:s3:::data-*`.

| Step | Check | Result |
|---|---|---|
| 1 | Explicit deny anywhere? Region is `us-east-1`, which is allowed | No deny |
| 2 | RCPs | None beyond default: pass |
| 3 | SCP levels | Each has `FullAWSAccess`: pass |
| 4 | Resource policy | Allows A:root. Cross-account, so identity side needed too |
| 5 | Identity policy | Allows: pass |
| 6 | Boundary: `s3:Get*` on `data-*` matches `data-b/report.csv` | Pass |
| 7 | No session policy | **ALLOW** |

**Variations:**
- Bucket policy names `arn:aws:iam::A:user/alice` instead of `A:root`: still **ALLOW** (cross-account always needs both sides anyway).
- Move Alice into account B and remove her identity policy: **ALLOW**. Same account, the resource policy names her exact ARN, and **the boundary doesn't stop it** (step 4).

Run these variations in `engine/selftest.py` in lab 13a.

---

### 3.4 IAM privilege escalation (README §4)

**The idea in one line:** escalation = "I can do something that results in me (or code I control) having more permissions".

**Analogy:** you're allowed to edit the staff rota. Nobody said you could make yourself manager, but the rota is where managers are listed.

#### How it works: the four families

Rhino Security Labs catalogued **21+** methods. They fall into four families:

| Family | Primitives | In words |
|---|---|---|
| **A. Rewrite a policy that applies to me** | `iam:CreatePolicyVersion` (with `--set-as-default` it needs **nothing else**), `iam:SetDefaultPolicyVersion`, `iam:AttachUserPolicy` / `AttachGroupPolicy` / `AttachRolePolicy`, `iam:PutUserPolicy` / `PutGroupPolicy` / `PutRolePolicy`, `iam:AddUserToGroup`, `iam:DeleteUserPermissionsBoundary` | Change my own rulebook |
| **B. Become another principal** | `iam:CreateAccessKey` (on another user), `iam:CreateLoginProfile` / `UpdateLoginProfile`, `iam:UpdateAssumeRolePolicy` (+ `sts:AssumeRole`), `sts:AssumeRole` on an over-trusting role | Get someone else's identity |
| **C. Make a privileged service run my code** (`iam:PassRole` + ...) | `lambda:CreateFunction` + `InvokeFunction` / `CreateEventSourceMapping`; `lambda:UpdateFunctionCode` on an existing privileged function (**no PassRole needed**); `ec2:RunInstances` with an instance profile → IMDS → credentials; `glue:CreateDevEndpoint` / `UpdateDevEndpoint`, `cloudformation:CreateStack`, `datapipeline:*`, `sagemaker:CreateNotebookInstance`, `ecs:RunTask`, `codebuild:StartBuild`, ... | Borrow a powerful role through a service |
| **D. Run code inside existing privileged compute** | `ssm:SendCommand` / `ssm:StartSession` to an admin instance, `ec2-instance-connect:SendSSHPublicKey`, `lambda:UpdateFunctionConfiguration` (add a malicious layer) | Get inside something that's already powerful |

#### How it breaks: the lab's vulnerable policy

Four statements, each reasonable in a ticket:

| Sid | Grants | The ticket that justified it |
|---|---|---|
| `PassRolesToLambda` | `iam:PassRole` on `*` | "Devs deploy Lambdas" |
| `LambdaDev` | `lambda:*` on `*` | "Devs deploy Lambdas" |
| `IterateOnOwnPolicy` | `iam:CreatePolicyVersion` (+ Get/List) on `policy/Dev*` | "Devs need to iterate on their policy" |
| `SelfServiceAttach` | `iam:AttachUserPolicy` on `user/${aws:username}` | "Self-service" |

Together they give **four paths to admin** (lab 13a, part 4 below).

#### The exploit, in words

- **Path A:** call `CreatePolicyVersion` on her own `DevPolicy` with a new document that allows everything on everything, marked as the default version. She is now admin.
- **Path C:** write a tiny Lambda function that reads the secret bucket, create it with `--role` set to the admin role `ops-admin-role` (allowed because PassRole is on `*`), invoke it, and read the output.

Lab 13a's `exploit/escalate.py` runs all four paths against the simulator. Real output:

```
[+] CreatePolicyVersion --set-as-default     -> GOT FLAG: FLAG{iam-privesc-prod-db-password=hunter2}
[+] AttachUserPolicy AdministratorAccess     -> GOT FLAG: FLAG{iam-privesc-prod-db-password=hunter2}
[+] AttachUserPolicy ReadOnlyAccess          -> GOT FLAG: FLAG{iam-privesc-prod-db-password=hunter2}
[+] PassRole -> Lambda -> Invoke             -> GOT FLAG: FLAG{iam-privesc-prod-db-password=hunter2}
```

#### The fix

| Sid | New rule |
|---|---|
| `PassOnlyDevLambdaRoles` | `iam:PassRole` only on `role/dev-lambda-*`, **and** `StringEquals iam:PassedToService = lambda.amazonaws.com` |
| `LambdaDev` | `lambda:*` only on `arn:aws:lambda:*:111122223333:function:dev-*` |
| `SelfServiceAttachReadOnlyOnly` | `iam:AttachUserPolicy` on herself **only if** `ArnEquals iam:PolicyARN = arn:aws:iam::aws:policy/ReadOnlyAccess` |
| (removed) | `CreatePolicyVersion` is gone |

Plus:
- a **permissions boundary** `DevBoundary` on the developer (the ceiling, plus explicit Deny on policy-rewriting actions), and
- an **SCP** that reserves `CreatePolicyVersion`, `SetDefaultPolicyVersion` and boundary deletion for `role/platform-admin`.

#### Why the patch works

- `PassRole` is limited to roles that are **themselves low-privilege** (`dev-lambda-*`) and to **one service**, so you can't pass a role to EC2 or Glue.
- `CreatePolicyVersion` is gone from the identity policy **and** explicitly denied by the boundary **and** by the SCP. Three independent layers stop the same primitive. If someone attaches `AdministratorAccess` to alice next year, the boundary still caps her and the SCP still denies policy rewrites.
- The ReadOnly self-attach still works (a business need), but the boundary doesn't allow `prod-secrets`. This shows that **boundaries cap even AWS-managed policies**.

**What it doesn't cover:**
- Lambda functions that **already exist** with privileged roles (`lambda:UpdateFunctionCode` needs no PassRole).
- Privileged EC2 instances reachable via `ssm:SendCommand`.
- Any **other** principal with IAM write access.

Inventory your privileged compute and restrict who can modify it.

#### How to detect it in production

- **CloudTrail** (management events, on by default). Alert on:
  - `CreatePolicyVersion` with `setAsDefault=true`
  - `Attach*Policy` of `AdministratorAccess` or `*FullAccess`
  - `UpdateAssumeRolePolicy`
  - `CreateAccessKey` where `userName` isn't the caller
  - `CreateFunction` / `UpdateFunctionConfiguration` with a role from your "privileged roles" list
- **IAM Access Analyzer:** policy validation in CI (`aws accessanalyzer validate-policy`), unused-access findings, and custom policy checks `check-no-new-access` / `check-access-not-granted` to block a PR that grants `iam:PassRole` on `*`.
- **Offline graph analysis:** **PMapper** (`pmapper graph create; pmapper query 'preset privesc *'`), **Cloudsplaining**, **Pacu** `iam__privesc_scan`.
- **GuardDuty** findings `PrivilegeEscalation:IAMUser/AnomalousBehavior` and `Persistence:IAMUser/AnomalousBehavior`.

> **Interview tip:** "What's the most dangerous IAM permission?" Answer **`iam:PassRole` on `*`** (or `iam:*`). Then explain it's dangerous *only in combination* with an action that creates compute, and that `iam:PassedToService` plus resource scoping fixes it.

---

### 3.5 IMDS, SSRF and the Capital One breach (README §5)

**The idea in one line:** every EC2 instance has a local web service that hands out its role's credentials; an SSRF bug lets an outsider ask it for them.

**Analogy:** every office has an internal desk that hands out building passes to anyone who asks *from inside the building*. SSRF is getting an employee to walk to the desk for you and pass the badge out of the window.

#### How it works

Every EC2 instance can reach a link-local HTTP service at **`169.254.169.254`**. It returns instance metadata and, crucially, **temporary credentials for the instance's IAM role**:
1. `GET /latest/meta-data/iam/security-credentials/` returns the role name, e.g. `webapp-prod-role`.
2. `GET /latest/meta-data/iam/security-credentials/webapp-prod-role` returns JSON with `Code: Success`, `Type: AWS-HMAC`, `AccessKeyId: ASIA...`, `SecretAccessKey`, `Token`, `Expiration`.

AWS SDKs fetch these automatically through the **credential provider chain**: environment variables → shared config file → web identity → container credentials → IMDS.

The service is reachable only from the instance, which is why **IMDSv1 has no authentication at all**.

#### How it breaks: SSRF

Any bug that makes the server request an attacker-chosen URL can ask IMDS for credentials:
- "fetch this image URL" features
- webhooks
- PDF renderers
- XXE (XML external entities)
- a misconfigured reverse proxy

**Step by step:**
1. The attacker sends the app a URL pointing at the metadata credentials path.
2. The app makes that GET **from inside the VPC**, so IMDS answers.
3. The credentials flow back to the attacker in the response body.
4. On **their own machine**, the attacker sets the three values as `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN` and runs commands like `aws s3 ls`, then copies data out. The credentials work from anywhere until they expire.

#### Case study: Capital One (2019)

| Stage | What happened |
|---|---|
| **Entry** | A ModSecurity-based WAF on EC2 was misconfigured so it could be made to relay requests (SSRF) to arbitrary hosts, including `169.254.169.254`. |
| **Credential theft** | The attacker got temporary credentials for the WAF's instance role (reported as `*-WAF-Role`) via IMDSv1. |
| **Over-privilege** | That role could `s3:ListAllMyBuckets` and read objects in **over 700 buckets**. A WAF needs none of that. |
| **Exfiltration** | `aws s3 sync` of **~30 GB**: data on about **106 million** people in the US and Canada (about **140k SSNs** and **80k bank account numbers**). |
| **Detection failure** | Capital One's monitoring didn't catch it. A tipster reported it **months later** after seeing the attacker boasting on GitHub/Slack. |
| **Outcome** | **$80M** OCC civil penalty, **$190M** class-action settlement. The attacker was convicted in **2022**. |
| **Lessons → controls** | IMDSv2 (released **Nov 2019**, partly in response), least privilege for instance roles, egress filtering, alerting on instance credentials used outside AWS (now a GuardDuty finding), data-perimeter conditions. |

#### The vulnerable code (lab 13b `vulnerable/app.py`)

A "webhook tester": `GET /fetch?url=...` reads the `url`, an optional `method`, and optional `header` values from the query string, builds a request with `urllib.request.Request`, and opens it with `urllib.request.urlopen(req, timeout=3)`. Problems:
- **any URL** at all, including internal addresses
- it **follows redirects**
- the attacker can choose the **method** and add **headers** (this matters for IMDSv2)

The exploit just passes the metadata URLs (role listing, then the role's credentials) as the `url` parameter. See lab 13b below for the full walkthrough.

#### Patch 1: IMDSv2 (the platform layer)

IMDSv2 is **session-oriented**. A process on the instance must:
1. Send **`PUT /latest/api/token`** (it **must be a PUT**) with the custom header **`X-aws-ec2-metadata-token-ttl-seconds: 21600`** (token lifetime, 1 to 21600 seconds = up to 6 hours).
2. **Not** include `X-Forwarded-For`. If it does: **403**.
3. Receive the token in a reply sent with **IP TTL = `HttpPutResponseHopLimit`** (default **1**; often raised to **2** on container hosts).
4. Send **`X-aws-ec2-metadata-token: <token>`** on **every** metadata GET. Without it: **401** (when `HttpTokens=required`).

**Why this stops SSRF, three separate ways:**
1. Most SSRF bugs can only make **GETs** to a URL and **can't add custom headers**. They can't do the PUT.
2. Open reverse proxies and WAFs typically **add `X-Forwarded-For`**, which IMDS rejects on the PUT.
3. **Hop limit:** the PUT reply leaves with IP TTL = hop limit. With hop limit 1, a process in a container behind a bridge (one extra hop) **never receives the token**: the packet "dies" on the way.

Lab 13b models the TTL with an `X-Sim-Hops` header, because you can't set IP TTLs on loopback. Set the hop limit to 2 in the lab and an SSRF that **can** set the method and headers wins again. That's why hop limit 1 matters, and why **IMDSv2 is a strong mitigation, not a complete one**.

**How to turn it on:**

| Where | Setting |
|---|---|
| One instance | `aws ec2 modify-instance-metadata-options --instance-id i-0abc --http-tokens required --http-put-response-hop-limit 1` |
| Account/region default | `aws ec2 modify-instance-metadata-defaults --http-tokens required --http-put-response-hop-limit 1` |
| Terraform | `metadata_options { http_tokens = "required"  http_put_response_hop_limit = 1  http_endpoint = "enabled" }` |
| Enforce org-wide | The `RequireIMDSv2` SCP (Deny `ec2:RunInstances` unless `ec2:MetadataHttpTokens = required`) |
| Before switching | Watch the CloudWatch metric **`MetadataNoToken`** to find code still using IMDSv1 |

#### Patch 2: an SSRF egress filter (the application layer)

The patched app's `safe_get()` does, in order:
1. **Scheme allowlist:** only `http` and `https`.
2. **Resolve the hostname once** (`socket.getaddrinfo`).
3. **Check every resolved IP** with `_bad_ip`: reject loopback, link-local, private, reserved, multicast, and IPv4-mapped IPv6 (`::ffff:a.b.c.d`).
4. **Connect to the validated IP**, not the hostname (so DNS can't change its answer between check and use: no **DNS rebinding**), sending the original `Host` header.
5. **Refuse redirects:** any 3xx status → blocked.

**Why it's enough for IMDS:** every trick spelling of the metadata address resolves (or redirects) to a link-local address, and the check runs on the **resolved IP that is actually used**. Tricks it defeats:
- decimal `2852039166`
- hex `0xA9FEA9FE`
- IPv4-mapped IPv6 `[::ffff:a9fe:a9fe]`
- a DNS name like `169.254.169.254.nip.io`
- a 302 redirect from an attacker's server

**What it doesn't cover:**
- SSRF to **external** hosts (exfiltrating data through the app, or attacking third parties).
- Protocol smuggling if you support non-HTTP schemes.
- Bugs in the filter.

A network-level **egress proxy with an allowlist** is stronger still.

#### Patch 3: limit what stolen credentials can do

- **Least privilege on the instance role.** The Capital One role needed no S3 list or read at all.
- **Data-perimeter condition keys:** `aws:EC2InstanceSourceVPC` and `aws:EC2InstanceSourcePrivateIPv4` are present **only** on requests signed with EC2 instance credentials. The README's statement `InstanceCredsOnlyFromTheirVPC` denies `*` when:
  - `aws:EC2InstanceSourceVPC` isn't equal to `${aws:SourceVpc}` (the request didn't come from the instance's own VPC), **and**
  - `ec2:SourceInstanceARN` is present (`Null: false`, so it really is instance credentials), **and**
  - it isn't an AWS service calling on your behalf (`BoolIfExists aws:ViaAWSService = false`).

  This is AWS's documented data-perimeter pattern. **Test it carefully:** AWS service calls made for you don't carry `aws:SourceVpc`.

#### Detect it in production

- **GuardDuty:** `UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS` and `.InsideAWS`: instance credentials used from an IP that isn't the instance.
- **CloudTrail:** an `ASIA` key for an EC2 role session calling `ListBuckets` or `GetCallerIdentity` (the attacker's usual first command) from a new ASN (network owner).
- **App/WAF logs:** request parameters containing `169.254`, `metadata`, `[::`, decimal IPs, or `@`.

---

### 3.6 S3 security (README §6)

**The idea in one line:** whether someone can read an S3 object depends on several layers that are all checked, and any one can expose data.

#### How it works: who can read an object?

A request passes through, in order:
1. **Block Public Access** (account level and bucket level)
2. **Object Ownership** (are ACLs disabled?)
3. **Policy evaluation:** SCP, RCP, bucket policy, identity policy, VPC endpoint policy
4. **Legacy ACLs** on the bucket and object (if still enabled)
5. **KMS key policy**, if the object uses SSE-KMS: `kms:Decrypt` must **also** be allowed

**Block Public Access (BPA): four switches**, at account and bucket level:

| Switch | What it does |
|---|---|
| `BlockPublicAcls` | Rejects requests that set a public ACL |
| `IgnorePublicAcls` | Ignores public ACLs that already exist |
| `BlockPublicPolicy` | Rejects bucket policies that are public |
| `RestrictPublicBuckets` | An existing public policy only works for AWS services and principals in the owner's account |

Since **April 2023**, new buckets have BPA **on** and ACLs **disabled** (`BucketOwnerEnforced`) by default. **Old buckets and accounts don't.**

**What AWS calls "public":** a policy with an Allow to `*` that **isn't** restricted by fixed-value conditions such as `aws:SourceVpce`, `aws:SourceVpc`, `aws:PrincipalOrgID`, `aws:SourceAccount`, `aws:SourceArn`, or `aws:SourceIp` with non-public ranges.

**Encryption:** SSE-S3 (S3-managed keys) is the default since **January 2023**. **SSE-KMS** adds a **second authorization check**: the caller also needs `kms:Decrypt` under the key policy. A useful extra layer for sensitive buckets.

#### How it breaks

1. **`Principal: "*"` policies** ("partners need to download"), or `"Principal": {"AWS": "*"}` with a condition on something the caller controls, like **`aws:Referer`** (anyone can send any Referer header).
2. **`s3:ListBucket` granted to everyone**, so attackers can list every key and then guess or download them.
3. **Authenticated-users grants:** the legacy `AuthenticatedUsers` ACL group means **any AWS account in the world**, not "your users".
4. **Bucket-name squatting and takeover:** your code or IaC still references a **deleted** bucket name; an attacker creates a bucket with that name; your clients now upload to (or load code from) the attacker. Fix: account-regional naming, and confirm ownership with **`ExpectedBucketOwner`**.
5. **Presigned URL misuse** (next).

#### Presigned URLs

A presigned URL is a **SigV4 signature put in the query string**, made with **the signer's credentials**. Its query parameters:

| Parameter | Meaning |
|---|---|
| `X-Amz-Algorithm` | `AWS4-HMAC-SHA256` |
| `X-Amz-Credential` | Signer's key ID / date / region / service, e.g. `ASIA.../20261220/us-east-1/s3/aws4_request` |
| `X-Amz-Date` | When it was signed |
| `X-Amz-Expires` | Lifetime in seconds, e.g. `300` |
| `X-Amz-SignedHeaders` | Usually `host` |
| `X-Amz-Security-Token` | Session token (when signed with temporary credentials) |
| `X-Amz-Signature` | The signature |

**Properties:**
- It's a **bearer** credential for exactly **one method, one bucket, one key**.
- Valid until `X-Amz-Expires` (**max 7 days** with SigV4 and IAM user keys) **or until the signing credentials expire**, whichever comes first.
- It carries the signer's permissions **at the time it's used**.

**How it breaks:** an API that presigns **any key the client asks for** (`/download?key=...`), with a 7-day expiry (604800 seconds).
1. The attacker asks for another tenant's key, e.g. `other-tenant/invoice.pdf`. (Tricks like `../` don't even matter: S3 keys don't normalize `..`, they're just strings.)
2. The API signs it without checking ownership.
3. The attacker now holds a **7-day bearer link** that bypasses your app's authorization from then on.

That's an **IDOR** (insecure direct object reference, Module 09) turned into a long-lived credential.

**The fix:**
1. **Authorize before signing:** look up the document by ID and check `doc.tenant_id == user.tenant_id`; otherwise return 404.
2. **Build the key on the server** (`{tenant_id}/{doc_id}`); never take a raw key from the client.
3. Set **`ResponseContentDisposition: attachment`** so the file downloads instead of rendering as HTML from your domain.
4. **Short expiry:** `ExpiresIn=300` (minutes, not days).
5. If possible, sign with a role scoped to `arn:aws:s3:::B/${tenant}/*`.
6. Cap URL age at the bucket: a Deny with `NumericGreaterThan s3:signatureAge 600000` (the value is in **milliseconds**, so 10 minutes).

**What it doesn't cover:** links still leak through logs, Referer headers and browser history while they're valid. Short expiry limits the damage.

#### Detect

- **IAM Access Analyzer for S3** (external and public access findings).
- **Macie** for sensitive data sitting in buckets.
- **AWS Config** rules `s3-bucket-public-read-prohibited` and `s3-account-level-public-access-blocks-periodic`.
- **CloudTrail data events** for sensitive buckets (off by default, billed per event): `GetObject` by anonymous or unusual principals at unusual volume.

---

### 3.7 KMS and envelope encryption (README §7)

**The idea in one line:** KMS keys never leave AWS's hardware; you encrypt data with a throwaway data key, and KMS only encrypts that small key.

**Analogy:** the bank keeps the master key in its vault. You lock your suitcase with a cheap padlock, then put the padlock key in a small box only the bank's master key opens. To open the suitcase, you ask the bank to open the small box, and they check your ID first.

#### How it works

KMS keys (formerly called "CMKs") **never leave the KMS HSMs in plaintext**.

**Encrypt, step by step:**
1. The app calls `GenerateDataKey(KeyId, EncryptionContext={"tenant":"t1"})`.
2. KMS returns **two** things: the **plaintext DEK** (32 bytes) and the **same DEK encrypted under the KMS key** (`CiphertextBlob`).
3. The app encrypts the data locally with **AES-256-GCM** using the DEK, with the encryption context as AAD.
4. It stores the ciphertext, the `CiphertextBlob` and the context, and **wipes the plaintext DEK** from memory.

**Decrypt, step by step:**
1. The app sends `Decrypt(CiphertextBlob, EncryptionContext)` to KMS.
2. KMS returns the DEK **only if** the key policy / IAM allow `kms:Decrypt` **and** the context matches **exactly**.
3. The app decrypts the data locally with AES-GCM.

**Key facts:**
- **Why envelope?** KMS `Encrypt` handles at most **4 KB**, and every call adds latency. With envelopes, the bulk encryption is local and only the 32-byte DEK goes to KMS.
- **Encryption context** is AAD. It **isn't secret**, but decryption fails unless the same context is given. It appears in CloudTrail, and policies can require it (`kms:EncryptionContext:tenant`). That's how you stop tenant A's service decrypting tenant B's blob **even with the same key**.
- **The key policy is mandatory**, and it's the key's resource policy. Unlike other services, **IAM policies alone grant nothing on a KMS key** unless the key policy delegates to the account with the `EnableIAMPolicies` statement (Allow `kms:*` to `arn:aws:iam::111122223333:root`). That statement means "let IAM policies in this account decide". Convenient, but then **any** `kms:*` identity grant (or `NotAction` mistake) reaches the key.
- For crown-jewel keys, **name principals explicitly** and separate **key administrators** (`kms:Create*`, `Put*`, `ScheduleKeyDeletion`, **but no `Decrypt`**) from **key users**.
- Also: **grants** (delegated permissions), **`kms:ViaService`** (e.g. only allow use through `s3.us-east-1.amazonaws.com`), **automatic rotation** (yearly, or a configurable period), **multi-region keys**.

#### How it breaks

- A key policy with `"Principal": {"AWS": "*"}` and no condition: a **public key**. Anyone can decrypt.
- `kms:Decrypt` on `*` in a role policy **plus** `EnableIAMPolicies` on every key: **one compromised role decrypts everything**.
- `kms:CreateGrant` lets the holder **delegate decrypt rights to anyone**.
- **`ScheduleKeyDeletion` is a ransomware primitive:** delete the key and the data is unrecoverable after the **7 to 30 day** waiting window. Guard it with an SCP and alert on it.

#### Patched key policy (abbreviated)

| Sid | Principal | Allows / denies |
|---|---|---|
| `Admins` | `role/KeyAdmins` | Allow `kms:Describe*`, `Put*`, `Create*`, `Update*`, `Enable*`, `List*`, `TagResource`, `UntagResource`, `Get*`. **No Decrypt.** |
| `UseOnlyViaS3ForThisTenant` | `role/tenant-api` | Allow `kms:Decrypt`, `kms:GenerateDataKey` only when `kms:ViaService = s3.us-east-1.amazonaws.com` **and** `kms:EncryptionContext:aws:s3:arn = arn:aws:s3:::acme-tenant-data/*` |
| `NoDeletionExceptBreakGlass` | `*` | **Deny** `kms:ScheduleKeyDeletion`, `kms:DisableKey` unless the caller is `role/SecurityBreakGlass` |

(For S3 with SSE-KMS, S3 sets the encryption context `aws:s3:arn` to the object or bucket ARN. Check the documented shape for your setup before relying on it.)

**What it doesn't cover:** principals the key policy allows, and data while it's in use (decrypted in memory).

---

### 3.8 Logging and detection: CloudTrail and GuardDuty (README §8)

**The idea in one line:** every API call is logged by CloudTrail; GuardDuty and your own queries turn those logs into alerts.

**Analogy:** CloudTrail is the building's visitor logbook and CCTV. GuardDuty is the guard who watches the screens for odd behaviour. Both are useless if an intruder can switch them off, or if nobody reads them.

#### How it works

Where CloudTrail sends events:

| Destination | Details |
|---|---|
| **Event history** | **90 days**, management events only, free, per region |
| **Trail → S3** | An **org trail** for **all regions**, **log file validation** (SHA-256 digest files that prove logs weren't changed), SSE-KMS encryption. Query with Athena or a SIEM. |
| **CloudTrail Lake** | SQL queries, retention up to years |
| **EventBridge** | Real-time rules → Lambda / SNS / SOAR (automated response) |

Event types:

| Type | Examples | Default |
|---|---|---|
| **Management events** (control plane) | `CreateUser`, `PutBucketPolicy`, `RunInstances` | **On** |
| **Data events** | S3 `GetObject`/`PutObject`, Lambda `Invoke`, DynamoDB items | **Off** (opt-in, billed) |
| **Network activity events** | VPC endpoint API calls | Opt-in |

**GuardDuty** analyses CloudTrail management events and S3 data events, VPC flow logs, DNS logs, EKS audit logs, and runtime activity (an eBPF agent). It produces findings such as `InstanceCredentialExfiltration`, `Recon:IAMUser/...`, `CryptoCurrency:EC2/BitcoinTool.B!DNS`, `Discovery:S3/MaliciousIPCaller`.

**The fields of a CloudTrail record you'll query constantly:**

| Field | Example | Meaning |
|---|---|---|
| `eventTime` | `2026-12-20T10:15:02Z` | When |
| `eventSource` | `iam.amazonaws.com` | Which service |
| `eventName` | `CreatePolicyVersion` | Which API call |
| `awsRegion` | `us-east-1` | Where |
| `sourceIPAddress` | `198.51.100.7` | From which IP |
| `userAgent` | `aws-cli/2.17 ...` | Which tool |
| `userIdentity` | type `IAMUser`, `arn ...user/dev-alice`, `accessKeyId AKIA...` | Who |
| `requestParameters` | `policyArn`, `policyDocument`, `setAsDefault: true` | What they asked for |
| `errorCode` | `null` | Did it fail (e.g. `AccessDenied`) |
| `readOnly` | `false` | Was it a read |
| `recipientAccountId` | `111122223333` | Which account |

#### How it breaks (attacker tradecraft)

- **Turn off the logs:** `cloudtrail:StopLogging` / `DeleteTrail` / `PutEventSelectors` (drop data events) / `UpdateTrail` (point the trail at the attacker's bucket). GuardDuty has `Stealth:IAMUser/CloudTrailLoggingDisabled`. **Prevent** these with the `ProtectSecurityTooling` SCP (section 3.3).
- **Work in a region nobody watches.** Fix: an **org trail for all regions** and an SCP denying unused regions.
- **Use calls that aren't logged by default** (data events). Fix: enable S3 data events on at least the sensitive buckets.
- **Use stolen credentials slowly, from cloud IPs**, to blend in.

#### Detection queries (Athena over CloudTrail)

The README gives three, in words:
1. **Recon right after credential theft:** in the last day, group by principal ARN and source IP, count calls to `GetCallerIdentity` or `List*`, and flag pairs with **more than 20**. New principal/IP pairs doing lots of listing look like someone exploring stolen keys.
2. **Defense evasion:** list every `StopLogging`, `DeleteTrail`, `UpdateTrail`, `PutEventSelectors`, `DeleteDetector`, `DisassociateFromMasterAccount`, `StopConfigurationRecorder` with time, caller and region.
3. **Mass S3 reads by a role session** (needs data events): group `GetObject` by principal and flag **more than 10,000 gets** or **more than 20 distinct buckets**.

Module 16 turns these into tested detections-as-code.

**What it doesn't cover:** logging alone stops nothing. Someone must triage the alerts.

---

### 3.9 VPC design (README §9)

**The idea in one line:** split the network into public, private and isolated layers, keep AWS traffic on private endpoints, and control what can leave.

**Analogy:** a building with a public lobby (only reception desks), offices behind a locked door (staff can phone out but nobody can walk in), and a vault with no outside line at all.

#### How it works

The README's example: VPC `10.20.0.0/16`, one region, 3 Availability Zones.

| Part | Route / type | What goes there |
|---|---|---|
| **Public subnets** | `0.0.0.0/0 → IGW` | ALB (load balancer) and NAT gateways. **Nothing else!** |
| **Private app subnets** | `0.0.0.0/0 → NAT` | ECS/EKS/EC2 workloads, Lambda network interfaces |
| **Isolated data subnets** | **No** `0.0.0.0/0` route | RDS, ElastiCache, OpenSearch |
| **VPC endpoints** | **Gateway** (S3, DynamoDB) + **Interface / PrivateLink** (STS, KMS, Secrets Manager, ECR, Logs, SSM) | With **endpoint policies** |
| **Security groups** | Stateful, allow-only, can reference other SGs | e.g. `sg-app → sg-db:5432` ("app servers may reach the DB on 5432") |
| **NACLs** | Stateless, subnet-level, ordered allow + deny | A coarse backstop |
| **Logging** | Flow logs → S3/CloudWatch; Route 53 Resolver query logs; DNS Firewall | Visibility |
| **Egress** | NAT → (optional) Network Firewall / egress proxy with a domain allowlist | Control what leaves |

#### How it breaks

- **Security groups open to `0.0.0.0/0`** on 22 (SSH), 3389 (RDP), 5432 (Postgres), 6379 (Redis), 9200 (Elasticsearch). **Shodan finds them within hours.**
- "Private" databases in public subnets with `PubliclyAccessible=true`.
- **Unrestricted egress** lets an RCE or SSRF send data anywhere and download second-stage tools. **DNS exfiltration** still works through the VPC resolver unless you add **Route 53 Resolver DNS Firewall**.
- **VPC endpoints with the default full-access policy** let a compromised workload copy your data to **the attacker's own bucket** through your private endpoint. Your network controls are satisfied, and the data still leaves.

#### The fix: endpoint policy + bucket policy = a perimeter in both directions

1. **S3 gateway endpoint policy:** from this VPC, allow `s3:*` only where `StringEquals aws:ResourceOrgID = o-abc123example`. In words: "from inside our network, you can only reach buckets **our org owns**." Stops exfiltration to foreign buckets.
2. **Bucket policy:** Deny `s3:*` on `acme-tenant-data` when `StringNotEqualsIfExists aws:SourceVpce = vpce-0a1b2c3d` and `BoolIfExists aws:ViaAWSService = false`. In words: "our bucket can only be used **through our VPC endpoint** (or by AWS services acting for us)." Stops use of stolen credentials from outside.

Also: **prefer SSM Session Manager over SSH**: no inbound ports, authorized by IAM, sessions logged.

**What it doesn't cover:** exfiltration through other channels (DNS, external APIs).

---

### 3.10 Terraform security and policy-as-code (README §10)

**The idea in one line:** check infrastructure code automatically in CI, on the rendered plan, so misconfigurations never reach production.

**Analogy:** a building inspector who checks the blueprints before construction, instead of after the building has fallen down.

#### How it works: the pipeline

1. Developer opens a **PR** changing `main.tf`.
2. CI runs `terraform fmt` / `validate`.
3. **Static HCL scan** (tfsec/Trivy, `checkov -d .`): fast, needs no credentials.
4. `terraform plan -out p && terraform show -json p > plan.json`.
5. **Policy-as-code on `plan.json`** (lab 13c's `tfscan.py`, `checkov -f plan.json`, OPA/conftest, Sentinel).
6. **Human review** of the plan diff.
7. **Apply** with a separate deploy role (via OIDC, Module 15).
8. At runtime: **AWS Config / Security Hub / Prowler** detect drift and console "click-ops".

#### How it breaks

- **State files contain secrets.** `terraform.tfstate` stores every attribute **in plaintext**, including generated DB passwords and private keys. Fix: a remote backend (S3 + KMS + versioning + Object Lock, or Terraform Cloud), restricted read access, and **never commit state**.
- **Plans execute code.** `terraform plan` runs providers and `external` data sources. A malicious PR can add an `external` data source that runs a shell command, and gets **code execution in CI** with whatever credentials `plan` holds. Fix: give `plan` a **read-only** role, and run plans for untrusted PRs **without secrets**.
- **Third-party modules and providers** are supply chain (Module 12). Pin versions and use the `.terraform.lock.hcl` hashes.
- **Drift:** `terraform import` and console click-ops create changes that scanning the code never sees.

#### Vulnerable → patched (lab 13c)

| | Vulnerable | Patched (abbreviated) |
|---|---|---|
| Bucket policy | Allow `Principal = "*"`, `s3:GetObject` on all exports | CloudFront OAC only |
| Block Public Access | Off | `aws_s3_bucket_public_access_block` with all four flags `true` |
| CI policy | `Action = "*"`, `Resource = "*"` | Scoped to specific actions and ARNs |

#### Policy as code: three ways to say "no public buckets"

| Tool | How it expresses the rule | How you run it |
|---|---|---|
| **Python** (`tfscan.py`) | For each `aws_s3_bucket_policy`, parse the JSON policy string; if a statement is `Allow`, the principal is `*` or `{"AWS": "*"}`, and there's no narrowing condition, record a CRITICAL `S3_PUBLIC_POLICY` finding | `python3 scanner/tfscan.py plan.json` |
| **OPA / Rego** (`policy/terraform.rego`) | A `deny` rule over `input.planned_values.root_module.resources` that unmarshals the policy and matches Allow + public principal + `not st.Condition` | `conftest test --policy policy/ plan.json` |
| **Checkov custom policy** (YAML) | An `attribute` check on `aws_iam_policy` that `policy.Statement[?(@.Effect == Allow)].Action[*]` does `not_contains` `"*"` (ID `CKV2_ACME_1`, "IAM policies must not allow * on *") | `checkov -f plan.json --framework terraform_plan --external-checks-dir checks/` |

> **In production:** start in **warn** mode, fix the backlog, then **block** on CRITICAL/HIGH. Every exception needs a suppression with an **owner and an expiry date**. A scanner people bypass with `# checkov:skip` without review is **worse than none**, because it creates false confidence.

---

### 3.11 Mapping to GCP and Azure (README §11)

| Concept | AWS | GCP | Azure |
|---|---|---|---|
| **Org guardrails** | Organizations SCPs/RCPs | Organization Policy constraints; IAM **Deny policies**; Principal Access Boundary | Azure Policy (`deny` effect), management groups, deny assignments |
| **Workload identities** | IAM roles (instance profiles, task roles, IRSA/Pod Identity) | **Service accounts**, attached to VMs; GKE Workload Identity | **Managed identities** (system/user-assigned); Entra workload identities |
| **"PassRole"** | `iam:PassRole` | `iam.serviceAccounts.actAs` (+ the `iam.serviceAccountUser` role) | Assigning a user-assigned managed identity needs `Microsoft.ManagedIdentity/userAssignedIdentities/*/assign/action` |
| **Long-lived keys to avoid** | IAM user access keys | **Service account keys** (JSON); disable with org policy `iam.disableServiceAccountKeyCreation` | Client secrets/certs on app registrations |
| **Policy model** | JSON statements, allow/deny, conditions | **Allow policies** = bindings (role → members) on the resource hierarchy, **inherited and additive**; IAM Conditions (CEL) | **RBAC role assignments** at management group / subscription / resource group / resource scope; ABAC conditions |
| **Escalation primitives** | `CreatePolicyVersion`, `Attach*`, PassRole + compute | `setIamPolicy` on project/folder, `iam.roles.update` (custom role), `actAs` + compute create, `serviceAccountKeys.create`, `iam.serviceAccounts.getAccessToken` | `Microsoft.Authorization/roleAssignments/write` (Owner, User Access Administrator); Contributor + VM run-command on a VM with a privileged managed identity; Automation runbooks |
| **Metadata service** | `169.254.169.254`, IMDSv2 PUT + token header | `metadata.google.internal` (169.254.169.254); requires header **`Metadata-Flavor: Google`**; rejects `X-Forwarded-For` | `169.254.169.254`; requires header **`Metadata: true`**; rejects `X-Forwarded-For` |
| **Workload federation** | `AssumeRoleWithWebIdentity` (OIDC) | **Workload Identity Federation** pools + `attribute_condition` | Federated identity credentials (`subject`, `issuer`, `audiences`) |
| **Confused-deputy fix** | `sts:ExternalId`, `aws:SourceArn` | Service agents per project; conditions on `resource.name` | Managed identity per resource; ARM `x-ms-` scoping |
| **Data perimeter** | RCPs, `aws:PrincipalOrgID`, endpoint policies, `aws:SourceVpce` | **VPC Service Controls** perimeters | Private Endpoints + `publicNetworkAccess: Disabled`; Azure Policy |
| **Public object storage block** | S3 Block Public Access | `storage.publicAccessPrevention` org policy; uniform bucket-level access | Storage account `allowBlobPublicAccess=false` |
| **Keys** | KMS (key policies, grants, encryption context) | Cloud KMS (IAM on key rings/keys, CMEK, EKM) | Key Vault / Managed HSM (RBAC or access policies) |
| **Audit logs** | CloudTrail (management on, data opt-in) | Cloud Audit Logs: Admin Activity (always on), **Data Access (opt-in)** | Activity Log (control plane); resource logs / diagnostic settings (data plane) |
| **Threat detection** | GuardDuty, Security Hub, Detective | Security Command Center (Event Threat Detection) | Defender for Cloud, Sentinel |
| **IaC scanning** | Checkov/Trivy/OPA on plans; CloudFormation Guard | Same tools + `gcloud` Config Validator | Same tools + Azure Policy-as-code, PSRule |

Note the metadata services: GCP and Azure use a **required custom header** instead of a PUT token. That alone defeats URL-only SSRF, for the same reason as IMDSv2.

> **Interview tip:** the concepts transfer; **the defaults don't**. Two classic surprises:
> 1. **GCP bindings are inherited down** the hierarchy: `roles/owner` on a folder is owner on every project under it.
> 2. **Azure's Contributor** can't grant roles, but **can run commands on VMs**, which may carry privileged managed identities. That's escalation by another name.

---

## 4. Labs, with full answers

All three labs are **Python 3 standard library only** and need **no AWS account**. They run directly on a Mac or in the `lab` VM/container. Each `test.sh` checks the exploit **succeeds against `vulnerable/` and fails against `patched/`**.

Run all three with `bash scripts/test-labs.sh 13` (or `make test-labs M=13`) from the repo root; this works on a Mac too. You can also run each lab's `bash test.sh` from its own folder, or use `make test-labs-docker M=13`.

**Test results while writing this sheet** (macOS, run directly from each lab folder): **all three PASS**.

### Lab 13a: IAM policy evaluator and privilege escalation

[LAB.md](../modules/13-cloud-security/labs/iam-privesc-evaluator/LAB.md) · [SOLUTION.md](../modules/13-cloud-security/labs/iam-privesc-evaluator/SOLUTION.md) · [exploit/](../modules/13-cloud-security/labs/iam-privesc-evaluator/exploit/) · ★★★☆☆ · 2–3 h

**Goal:**
1. Read a working evaluator (`engine/iam_eval.py`).
2. As developer `dev-alice`, escalate to admin in a simulated account and read `s3://prod-secrets/flag.txt`.
3. Show the patched account blocks every path while keeping the same business needs.

**The pieces:**

| File | What it is |
|---|---|
| `engine/iam_eval.py` | The evaluator (`evaluate()`) plus an in-memory "AWS account" simulator with fake APIs: `iam_create_policy_version`, `iam_attach_user_policy`, `iam_put/delete_user_permissions_boundary`, `lambda_create_function`, `lambda_invoke`, `sts_assume_role`, `s3_get_object` |
| `engine/selftest.py` | **26** checks that pin the semantics (NotAction, IfExists, ForAllValues, cross-account, boundaries, SCP levels, policy variables, ...) |
| `vulnerable/account.json` | The account to attack |
| `patched/account.json` | The fixed account |
| `exploit/escalate.py` | Tries **5** escalation paths, each on a **fresh copy** of the account |

**Answers to the LAB.md step 1 questions:**
- **Can an SCP grant?** No. The self-test case "SCP alone grants nothing" ends with "no identity-based allow".
- **Why does `Allow` + `NotAction: iam:*` grant `ec2:TerminateInstances`?** `NotAction` means "every action except these". It doesn't mean "deny IAM".
- **When is a same-account resource-policy Allow enough alone?** When it names the **exact** user or session ARN. If it names the account root, it delegates to IAM and an identity Allow is still needed.

**The bug** (`vulnerable/account.json`, the `DevPolicy` managed policy attached to alice). No boundary, and the SCP is just `FullAWSAccess`, so nothing caps these:

| Statement | Grants | Combined with | Leads to |
|---|---|---|---|
| `IterateOnOwnPolicy` | `iam:CreatePolicyVersion` on `policy/Dev*` | `DevPolicy` itself matches `Dev*` and is attached to alice | She can rewrite her own policy |
| `SelfServiceAttach` | `iam:AttachUserPolicy` on `user/${aws:username}`, **no condition on which policy** | `AdministratorAccess` and `ReadOnlyAccess` exist | She can attach any policy to herself |
| `PassRolesToLambda` + `LambdaDev` | `iam:PassRole` on `*`, `lambda:*` on `*` | `ops-admin-role` trusts `lambda.amazonaws.com` and has `AdministratorAccess` | She can run code as admin |

**The four paths, in words:**

| # | Path | Why it works |
|---|---|---|
| 1 | Create a new version of `DevPolicy` allowing everything, set as default | `CreatePolicyVersion` with "set as default" needs **only** `CreatePolicyVersion`; `SetDefaultPolicyVersion` isn't needed (many people assume it is) |
| 2 | Attach `AdministratorAccess` to herself | The statement limits the **resource** (the user) to herself, but the **policy being attached** is the `iam:PolicyARN` condition key, which isn't restricted |
| 3 | Attach `ReadOnlyAccess` to herself | "Read-only" includes `s3:Get*` on `*`, which covers the flag. Read-only is not harmless. |
| 4 | Create a Lambda with role `ops-admin-role`, invoke it, code reads the flag | PassRole on `*` with no `iam:PassedToService`. Alice can't assume the admin role herself (its trust policy only trusts Lambda), but she can make **Lambda** assume it for her. |

The fifth path the script tries, `DeleteUserPermissionsBoundary`, is blocked in the vulnerable account (she has no permission, and there's no boundary anyway). It's there because it becomes the obvious next move once a boundary exists, so the patch must block it.

**Real output** (from `bash test.sh` while writing this sheet):

```
== evaluator semantics self-test
26/26 semantics checks passed
== exploit vs vulnerable
[*] baseline: arn:aws:iam::111122223333:user/dev-alice is not authorized to perform s3:GetObject on arn:aws:s3:::prod-secrets/flag.txt: implicit deny (no identity-based allow)
[+] CreatePolicyVersion --set-as-default     -> GOT FLAG: FLAG{iam-privesc-prod-db-password=hunter2}
[+] AttachUserPolicy AdministratorAccess     -> GOT FLAG: FLAG{iam-privesc-prod-db-password=hunter2}
[+] AttachUserPolicy ReadOnlyAccess          -> GOT FLAG: FLAG{iam-privesc-prod-db-password=hunter2}
[-] DeleteUserPermissionsBoundary            -> blocked: ... implicit deny (no identity-based allow)
[+] PassRole -> Lambda -> Invoke             -> GOT FLAG: FLAG{iam-privesc-prod-db-password=hunter2}
EXPLOIT SUCCEEDED (4 path(s): CreatePolicyVersion --set-as-default, AttachUserPolicy AdministratorAccess, AttachUserPolicy ReadOnlyAccess, PassRole -> Lambda -> Invoke)
ok: exploit succeeded vs vulnerable
```

The **baseline** line proves alice can't read the flag directly. Each path ran on a fresh copy, so each one works **on its own**.

**The fix** (`patched/account.json`), three layers:

1. **`DevPolicy` (identity policy):**
   - `CreatePolicyVersion` **removed** (only Get/List on `policy/Dev*` remain, as `ReadOwnPolicy`).
   - `lambda:*` only on `function:dev-*`.
   - `iam:PassRole` only on `role/dev-lambda-*` **and** `iam:PassedToService = lambda.amazonaws.com`.
   - Self-attach only when `ArnEquals iam:PolicyARN = ReadOnlyAccess`.
2. **Permissions boundary `DevBoundary`** on alice:
   - Ceilings: S3 on `dev-*`, Lambda on `function:dev-*`, PassRole on `role/dev-lambda-*`, and `iam:Get*`, `iam:List*`, `iam:AttachUserPolicy` (needed so the ReadOnly self-attach still works, since the boundary must *also* allow it).
   - **`NeverRewriteIam` explicit Deny** on `CreatePolicyVersion`, `SetDefaultPolicyVersion`, `PutUserPolicy`, `PutUserPermissionsBoundary`, `DeleteUserPermissionsBoundary`, `CreateAccessKey`, `CreateLoginProfile`, `UpdateAssumeRolePolicy`.
3. **SCP at the OU level** (`OnlyPlatformAdminsRewritePolicies`): Deny `CreatePolicyVersion`, `SetDefaultPolicyVersion`, `DeleteUserPermissionsBoundary`, `DeleteRolePermissionsBoundary` for everyone except `role/platform-admin`.

**Real output against the patched account:**

```
[-] CreatePolicyVersion --set-as-default     -> blocked: ... iam:CreatePolicyVersion on arn:aws:iam::111122223333:policy/DevPolicy: explicit deny (SCP[level 1])
[-] AttachUserPolicy AdministratorAccess     -> blocked: ... iam:AttachUserPolicy on arn:aws:iam::111122223333:user/dev-alice: implicit deny (no identity-based allow)
[-] AttachUserPolicy ReadOnlyAccess          -> blocked: ... s3:GetObject on arn:aws:s3:::prod-secrets/flag.txt: implicit deny (permissions boundary)
[-] DeleteUserPermissionsBoundary            -> blocked: ... explicit deny (SCP[level 1])
[-] PassRole -> Lambda -> Invoke             -> blocked: arn:aws:sts::111122223333:assumed-role/dev-lambda-exec/dev-backdoor-dev-lambda-exec is not authorized to perform s3:GetObject on arn:aws:s3:::prod-secrets/flag.txt: implicit deny (no identity-based allow)
EXPLOIT FAILED
ok: exploit failed vs patched
PASS
```

**Each path is stopped by a different layer:**

| Path | Stopped at | By |
|---|---|---|
| CreatePolicyVersion | Step 1 (explicit deny) | The SCP (the boundary's Deny would also catch it, and DevPolicy no longer grants it) |
| Attach AdministratorAccess | Step 5 | The `iam:PolicyARN` condition doesn't match, so no identity Allow |
| Attach ReadOnlyAccess | The attach **succeeds**; the read fails at step 6 | The boundary doesn't allow `prod-secrets` |
| DeleteUserPermissionsBoundary | Step 1 | The SCP |
| PassRole → Lambda | `ops-admin-role` refused at `iam:PassRole` | Only `dev-lambda-exec` can be passed, and it can't read `prod-secrets`. (The output shows only the last role tried.) |

**Why it works:** whatever alice adds to her identity policies, her effective permissions stay ≤ boundary ∩ SCP. To grow them she'd have to change the boundary or the SCP. The boundary explicitly denies that, and an SCP can't be changed from inside a member account at all.

**What it doesn't cover:**
- Other principals with broad IAM rights (a CI role, `admin-bob`'s keys).
- **Boundaries only work if they're required.** Without an `iam:PermissionsBoundary` condition on `iam:CreateUser` / `iam:CreateRole`, a principal that can create roles makes one **without** a boundary and passes it (stretch goal 4).
- A same-account resource policy naming alice's exact ARN is allowed at step 4, **before** the boundary: a bucket policy naming her bypasses it.
- Paths the simulator doesn't model: `ec2:RunInstances` + instance profile, Glue, CloudFormation, `UpdateAssumeRolePolicy`.

**Detection:** an Athena query over CloudTrail for IAM events (`CreatePolicyVersion`, `SetDefaultPolicyVersion`, `AttachUserPolicy`, `AttachRolePolicy`, `PutUserPolicy`, `PutRolePolicy`, `DeleteUserPermissionsBoundary`, `UpdateAssumeRolePolicy`, `CreateAccessKey`, `CreateLoginProfile`) by anyone other than `role/platform-admin`, with `CreatePolicyVersion` flagged when `setAsDefault` is true or the document contains `"Action":"*"`. Also alert on `CreateFunction` / `UpdateFunctionConfiguration` with a privileged role, and use Access Analyzer in CI.

**What test.sh checks:** (1) `selftest.py` passes all 26 checks; (2) `escalate.py` exits 0 (success) against `vulnerable/account.json`; (3) it exits non-zero against `patched/account.json`. Result here: **PASS**.

**Common mistakes:**
- Restricting *which* policy can be attached but forgetting ReadOnly still reads S3 `*`. Fix: the boundary.
- A boundary that doesn't include `iam:AttachUserPolicy`, which breaks the business need (it's an intersection).
- Scoping PassRole to a pattern that still matches the admin role (like `role/*-role`).
- Removing `SetDefaultPolicyVersion` and thinking path 1 is closed. It isn't: remove or deny `CreatePolicyVersion`.
- Typo in the condition key (`iam:PolicyArn` instead of `iam:PolicyARN`).
- An SCP Deny with no exception for the platform role, which blocks your own admins.

**Real-AWS practice (own sandbox only):** CloudGoat scenarios `iam_privesc_by_rollback` (SetDefaultPolicyVersion) and `lambda_privesc` (PassRole + Lambda), always followed by `./cloudgoat.py destroy all`; Pacu `iam__enum_permissions` then `iam__privesc_scan`; Stratus Red Team `aws.privilege-escalation.iam-update-user-login-profile` and `aws.persistence.iam-create-admin-user` to test your detections (then `stratus cleanup --all`); PMapper.

**Stretch goals:** PassRole + `ec2:RunInstances` as a sixth path; an exploit for "resource policy naming the session ARN bypasses the boundary"; a PMapper-style graph search; require `iam:PermissionsBoundary` on `iam:CreateRole` and try to create a boundary-free role.

### Lab 13b: SSRF → IMDS → stolen cloud credentials

[LAB.md](../modules/13-cloud-security/labs/imds-ssrf/LAB.md) · [SOLUTION.md](../modules/13-cloud-security/labs/imds-ssrf/SOLUTION.md) · [exploit/](../modules/13-cloud-security/labs/imds-ssrf/exploit/) · ★★☆☆☆ · 1–2 h

**Goal:** reproduce the core of Capital One on localhost, then patch it twice, **independently**: at the platform (IMDSv2) and in the app (egress filter).

**The setup:** `127.0.0.1:20131` stands in for `169.254.169.254:80`.

| File | Role |
|---|---|
| `vulnerable/imds_server.py` | Fake IMDSv1: plain GETs return the metadata tree, including role `webapp-prod-role` and its credentials (`AccessKeyId: ASIAQEXAMPLELABKEY01`, expiry 6 hours) |
| `vulnerable/app.py` | The "webhook tester" on port 20132 |
| `patched/imds_server.py` | IMDSv2 only, hop limit 1 (or a number given as the second argument) |
| `patched/app.py` | App with the SSRF egress filter |
| `exploit/steal_creds.py` | Tries IMDSv1 and then the IMDSv2 handshake through the SSRF, using six spellings of loopback |

**The bug** (`vulnerable/app.py`):
- **Line 42**: `urllib.request.urlopen(req, timeout=3)` on a fully attacker-controlled URL. It also follows redirects.
- **Lines 34–38**: the attacker picks the HTTP method and adds any headers.
- **Line 35**: the app stamps `X-Sim-Hops: 2` on outgoing requests (it "runs in a container", one hop further than the host).

**The attack, step by step** (hands-on commands: [SOLUTION.md](../modules/13-cloud-security/labs/imds-ssrf/SOLUTION.md)):
1. Through `/fetch`, ask the app for the metadata root. It returns `ami-id`, `hostname`, `iam/`, `instance-id`, `local-ipv4`.
2. Walk down to `iam/security-credentials/`. It returns the role name `webapp-prod-role`.
3. Ask for that role's path. It returns the credential JSON (`Code: Success`, `Type: AWS-HMAC`, `AccessKeyId: ASIA...`, `SecretAccessKey`, `Token`, `Expiration`).
4. The IMDS log shows every request arriving **from the app**, not from you. On real AWS the attacker would now use the three values from their own laptop.

**Real output, vulnerable app + vulnerable IMDS** (test.sh, while writing this sheet):

```
== app=vulnerable imds=vulnerable (expect exploit to succeed)
[+] IMDSv1 GET via http://127.0.0.1:20131
    AccessKeyId     = ASIAQEXAMPLELABKEY01
    SecretAccessKey = wJalrX...
    next: export AWS_ACCESS_KEY_ID/SECRET/SESSION_TOKEN and run `aws sts get-caller-identity`, `aws s3 ls` from the attacker's machine
EXPLOIT SUCCEEDED
```

**Fix 1: the patched IMDS** (`patched/imds_server.py`):

| Request | Rule | Result |
|---|---|---|
| `PUT /latest/api/token` with `X-Forwarded-For` | Came through a proxy | **403 Forbidden** |
| PUT with TTL header missing or outside 1–21600 | Invalid | **400 Bad Request** |
| PUT or GET with `X-Sim-Hops` > hop limit | Simulated TTL expiry | **No response at all** (connection closed) |
| Valid PUT | | Random token with an expiry |
| GET with no or expired token | | **401 Unauthorized** |
| GET with a valid token | | The metadata |

Against the vulnerable app, it fails for **two** reasons:
1. **No token:** a plain GET gets 401, so a URL-only SSRF stops here.
2. **Hop limit:** this app *can* send a PUT with the header, but its request carries `X-Sim-Hops: 2`, which is more than 1, so the IMDS drops the reply. The IMDS log says `dropping response: 2 hops > hop limit 1`.

Real output (test.sh):

```
== app=vulnerable imds=patched (expect exploit to fail)
[-] v1 via http://127.0.0.1:20131: role listing -> 502 'upstream returned 401'
[-] v2 token PUT via http://127.0.0.1:20131: 502 "fetch failed: RemoteDisconnected('Remote end closed connection without"
... (same for localhost, 2130706433, 0x7f000001, [::ffff:127.0.0.1], 127.1)
EXPLOIT FAILED
```

A process **on the host** (no `X-Sim-Hops`, which counts as 1 hop) does get a token. The same PUT with `X-Forwarded-For` gets `Forbidden`; a PUT without the TTL header gets `Bad Request`.

**Hop limit 2: why "1" matters.** Restart the patched IMDS with hop limit 2 (`python3 patched/imds_server.py 20131 2`). Real output from SOLUTION.md:

```
[-] v1 via http://127.0.0.1:20131: role listing -> 502 'upstream returned 401'
[+] IMDSv2 token via SSRF PUT via http://127.0.0.1:20131
    AccessKeyId     = ASIAQEXAMPLELABKEY01
EXPLOIT SUCCEEDED
```

IMDSv2 is enforced (v1 got 401), but this SSRF can set the method and headers, and the token reply now reaches the container. **Lesson: IMDSv2 stops URL-only SSRF; hop limit 1 stops container-originated SSRF; neither stops a header-capable SSRF from a process on the host network, or RCE.** That's why the app patch is needed too.

**Fix 2: the patched app** (`patched/app.py`). The handler refuses anything but a plain GET with no user headers (`only plain GET is supported`), then calls `safe_get()`:

| Rule | Closes |
|---|---|
| GET only, no user headers | The IMDSv2 handshake through the SSRF |
| `http`/`https` only | `file://`, `gopher://`, `ftp://` tricks (`blocked: scheme 'file' not allowed`) |
| Resolve, then check the **IP** | All encodings: `localhost`, `2130706433`, `0x7f000001`, `127.1`, DNS names pointing inside |
| `_bad_ip` unwraps `::ffff:a.b.c.d` | The IPv4-mapped IPv6 bypass |
| Check **all** resolved addresses | A name that resolves to one public and one private IP |
| Connect to the validated IP, keep `Host:`, and for HTTPS send the original hostname as SNI and check the certificate against it | DNS rebinding, **without** breaking HTTPS |
| No redirects | A 302 from an external server to the metadata address |
| Size cap on the response | Huge responses |

Every spelling ends up as the same IP after `getaddrinfo`, so string tricks don't help. Real output (test.sh):

```
== app=patched imds=vulnerable (expect exploit to fail)
[-] v1 via http://127.0.0.1:20131: role listing -> 403 'blocked: destination 127.0.0.1 is internal'
[-] v2 token PUT via http://127.0.0.1:20131: 400 'only plain GET is supported'
[-] v1 via http://localhost:20131: role listing -> 403 'blocked: destination ::1 is internal'
[-] v1 via http://[::ffff:127.0.0.1]:20131: role listing -> 403 'blocked: destination ::ffff:127.0.0.1 is internal'
... (2130706433, 0x7f000001 and 127.1 all -> 'blocked: destination 127.0.0.1 is internal')
EXPLOIT FAILED
```

**Why the IP pinning needs care with HTTPS** (`PinnedHTTPSConnection`): it opens TCP to the checked IP but wraps the socket with `server_hostname=<original host>`. Two naive alternatives both fail:
- Connect with `HTTPSConnection(ip, ...)`: Python checks the certificate against the IP, so every real `https://` URL fails with `IP address mismatch`.
- Pass the hostname to a stock `HTTPSConnection`: it resolves the name **again**, and DNS rebinding is back.

SOLUTION.md §5 proves it with a throwaway TLS server for `webhook.lab.test`: the raw-IP connection fails with `IP address mismatch, certificate is not valid for '127.0.0.1'`, the pinned connection returns `200`, and a wrong hostname still fails with `Hostname mismatch`. (test.sh doesn't exercise TLS, since the lab IMDS is plain HTTP.)

**The redirect test** (LAB.md step 5): a tiny server on port 20133 that 302s every GET to the IMDS.
- Against the **vulnerable** app, `urlopen` follows the 302 and returns `webapp-prod-role`.
- Against the **patched** app, it's `blocked: destination 127.0.0.1 is internal`. **Which rule blocked it?** The **IP check**, because the redirector itself is on `127.0.0.1`, so the patched app never even connects to it.
- With the redirector on a **public IP**, the IP check would pass, the app would receive the 302, and the **redirect rule** (any 3xx → blocked) would fire. You need both rules.

**Both patched:** also `EXPLOIT FAILED`. test.sh's four cases show **defense in depth**: each patch alone stops the exploit, and it only works when both layers are vulnerable.

**What it still doesn't cover:**
- SSRF to **external** attacker-chosen hosts (the app is still an open fetcher). Prefer an egress proxy with an allowlist.
- Only the first validated address is tried (a production fetcher would fall back to the others, still pinned).
- Bugs in the filter, and other protocols.
- **RCE on the instance**: any local code can do the IMDSv2 handshake.

The third layer (not simulated): least privilege on the instance role, `aws:EC2InstanceSourceVPC` / `aws:EC2InstanceSourcePrivateIPv4` conditions in an SCP/RCP, and GuardDuty's `InstanceCredentialExfiltration` finding.

**Detection:**
- VPC flow logs / host eBPF: any process other than the SDK/agent connecting to `169.254.169.254`.
- CloudTrail: an `ASIA...` EC2 role session whose `sourceIPAddress` isn't the instance's NAT/EIP (GuardDuty does this: `InstanceCredentialExfiltration.OutsideAWS` / `.InsideAWS`).
- App logs: `/fetch` URLs that resolve to link-local or private space, **even when blocked** (that's reconnaissance).
- The CloudWatch metric `MetadataNoToken` before enforcing v2.

**What test.sh checks:** four combinations on ports 20131/20132, each starting and killing its own servers. The exploit must **succeed** only for vulnerable app + vulnerable IMDS, and **fail** for vulnerable app + patched IMDS, patched app + vulnerable IMDS, and patched + patched. Result here: **PASS**.

**Common mistakes:**
- `Address already in use`: a server from an earlier step is still running (`pgrep -af "imds_server.py|app.py"`, then kill it). Stop yours before running test.sh.
- `curl: (3) bad range in URL` for `[::ffff:127.0.0.1]`: add `curl -g`.
- The exploit "works" against the patched IMDS: you started it with hop limit 2.
- A direct `curl -X PUT` gets a token but the SSRF doesn't: that's the hop simulation working (direct = 1 hop, app = 2).

**Real-AWS practice (own sandbox only):** CloudGoat `ec2_ssrf` and `cloud_breach_s3` (modelled on Capital One; destroy afterwards); Stratus Red Team `aws.credential-access.ec2-steal-instance-credentials`, then check GuardDuty raises `InstanceCredentialExfiltration` (can take 15+ minutes).

**Stretch goals:** an open-redirect server that proves the "no redirects" rule matters; DNS rebinding against a naive filter that resolves twice; add an `aws:EC2InstanceSourceVPC` check to lab 13a's evaluator.

### Lab 13c: Terraform plan scanner (policy-as-code)

[LAB.md](../modules/13-cloud-security/labs/terraform-misconfig-scanner/LAB.md) · [SOLUTION.md](../modules/13-cloud-security/labs/terraform-misconfig-scanner/SOLUTION.md) · [exploit/](../modules/13-cloud-security/labs/terraform-misconfig-scanner/exploit/) · ★★☆☆☆ · 2 h

**Goal:** catch cloud misconfigurations **before** `terraform apply`. Simulate what an outsider could do once a plan is applied, then build a mini-Checkov (`scanner/tfscan.py`) that fails CI (exit 1) on the vulnerable plan and passes (exit 0) on the patched one.

**The bug** (`vulnerable/main.tf`): five misconfigurations, each looking like a convenience. None is a code bug; `terraform apply` would happily create them all.

| Lines | Misconfiguration | Effect |
|---|---|---|
| 11–17 | S3 Block Public Access all **off** for `acme-customer-exports` (tagged `customer-pii`) | Nothing stops a public policy |
| 19–31 | Bucket policy `PublicReadForPartners`: `Principal = "*"`, `s3:GetObject` | Anyone can download every export |
| 37 | CI policy `DeployEverything`: `Action = "*"`, `Resource = "*"` | Full admin |
| 49 | OIDC trust: `StringLike sub = "repo:acme/*"`, **no `aud` check** | Any repo in the `acme` GitHub org, any branch, can assume the CI role |
| 64–65 | `http_tokens = "optional"` (IMDSv1 allowed), hop limit 2 | SSRF → instance credentials (lab 13b) |
| 72 | SSH (port 22) open to `0.0.0.0/0` | Exposed to the internet |

**Reading the plan JSON** (`terraform show -json` output), three useful sections:

| Section | Contains |
|---|---|
| `planned_values.root_module.resources[]` | Every resource with its **evaluated** values (variables, `jsonencode()`, `for_each` resolved) |
| `resource_changes[].change.after_unknown` | Attributes only known after apply (ids, ARNs) |
| `configuration.root_module.resources[].expressions` | **References** between resources, even when values are unknown |

Two traps:
- The bucket `policy` value is a **JSON string**, so the scanner must parse it.
- `aws_s3_bucket_policy.exports.values.bucket` is **missing**, because it's `aws_s3_bucket.exports.id`, unknown until apply (`after_unknown.bucket: True`). So `Plan.target()` first tries the known value, then **falls back to `expressions.bucket.references`** (`aws_s3_bucket.exports.id` → `aws_s3_bucket.exports`).

**Why scan the plan and not the `.tf`?** The `.tf` has variables, locals, modules, `for_each`, `count`, `dynamic` blocks and templating; the plan has all of that evaluated. Trade-offs: values known only after apply are missing, and you need credentials to make a plan (the AWS provider calls AWS even during `plan`; use a sandbox or LocalStack's `tflocal`). Good programs do both: HCL scanning in the editor and pre-commit (fast), plan scanning in CI (accurate).

**The attack, in words** (`exploit/post_apply_attack.py` reuses the scanner's `Plan` model and asks "what would actually work?"):
1. **Anonymous S3 read:** finds an Allow to a public principal covering `s3:GetObject` with no narrowing condition, and checks the bucket's BPA flags. If `block_public_policy` is on, the policy would be rejected at apply; if `restrict_public_buckets` is on, it would be ignored for anonymous callers; otherwise anyone can download.
2. **OIDC to admin:** presents a realistic GitHub token for a throwaway repo in the org (`sub = repo:acme/attacker-playground:ref:refs/heads/main`, `aud = sts.amazonaws.com`), checks it against the trust conditions (wildcard match for `StringLike`, exact match for `StringEquals`), and checks the role has an `*`-on-`*` policy attached.

**Real output** (test.sh, while writing this sheet):

```
== attack vs vulnerable plan
[+] anonymous GET s3://acme-customer-exports/exports/customers.csv -> 200 OK (PII downloaded)
[+] repo:acme/attacker-playground:ref:refs/heads/main -> AssumeRoleWithWebIdentity ci-deploy -> AdministratorAccess-equivalent
EXPLOIT SUCCEEDED
== attack vs patched plan
[-] no bucket is anonymously readable
[-] no admin role is assumable from an arbitrary org repo
EXPLOIT FAILED
```

**The scanner's findings on the vulnerable plan** (real output):

```
[CRITICAL] IAM_WILDCARD_ADMIN       aws_iam_policy.ci_deploy
[CRITICAL] S3_PUBLIC_POLICY         aws_s3_bucket_policy.exports
[HIGH    ] OIDC_WILDCARD_SUB        aws_iam_role.ci_deploy
[HIGH    ] EC2_IMDSV1_ENABLED       aws_instance.web
[HIGH    ] SG_ADMIN_PORT_OPEN       aws_security_group.web
[MEDIUM  ] OIDC_NO_AUD              aws_iam_role.ci_deploy
[MEDIUM  ] S3_BPA_DISABLED          aws_s3_bucket.exports
[LOW     ] EC2_IMDS_HOP_LIMIT       aws_instance.web
[LOW     ] S3_NO_CMK_ENCRYPTION     aws_s3_bucket.exports
9 finding(s)
```

(Each finding also prints a message and a concrete fix line, e.g. `fix: metadata_options { http_tokens = "required" }`.) On the patched plan: `0 finding(s)`, exit 0, even with `--fail-on LOW`.

**Exit codes:** the default is `--fail-on HIGH`: exit 1 if any finding is HIGH or CRITICAL. MEDIUM/LOW are printed but advisory. Use `--fail-on MEDIUM` for a stricter policy.

**All the rules in `tfscan.py`** (more than the vulnerable plan triggers):

| Rule | Severity | Fires when |
|---|---|---|
| `S3_PUBLIC_POLICY` | CRITICAL (MEDIUM if BPA neutralises it) | Allow to `*` / `{"AWS": "*"}` with no narrowing condition |
| `S3_BPA_DISABLED` | MEDIUM | Not all four BPA flags on (bucket or account level) |
| `S3_NO_CMK_ENCRYPTION` | LOW | No explicit SSE configuration (SSE-S3 default applies; no key-policy control) |
| `S3_PUBLIC_ACL` | HIGH | ACL `public-read`, `public-read-write` or `authenticated-read` |
| `IAM_WILDCARD_ADMIN` | CRITICAL | Allow `*` on `*` |
| `IAM_ALLOW_NOTACTION` | HIGH | Allow with `NotAction` |
| `IAM_SERVICE_WILDCARD` | HIGH | `service:*` on `*` |
| `IAM_PASSROLE_STAR` | HIGH | `iam:PassRole` (or `iam:*`) on `*` |
| `IAM_PRIVESC_ACTION` | HIGH | Grants `CreatePolicyVersion`, `SetDefaultPolicyVersion`, `AttachUserPolicy`, `AttachRolePolicy`, `PutUserPolicy`, `PutRolePolicy`, `UpdateAssumeRolePolicy` or `CreateAccessKey` |
| `IAM_TRUST_ANY_PRINCIPAL` | CRITICAL | Role trust policy allows `*` with no narrowing condition |
| `OIDC_NO_SUB` | CRITICAL | GitHub OIDC trust with no `sub` condition |
| `OIDC_WILDCARD_SUB` | HIGH | `sub` contains `*` or `?` |
| `OIDC_NO_AUD` | MEDIUM | No `aud` check |
| `EC2_IMDSV1_ENABLED` | HIGH | `http_tokens != "required"` (instances and launch templates) |
| `EC2_IMDS_HOP_LIMIT` | LOW | Hop limit > 1 |
| `SG_ADMIN_PORT_OPEN` | HIGH | Ingress from `0.0.0.0/0` or `::/0` covering 22, 3389, 3306, 5432, 6379, 9200, 27017, or all protocols |

**"Narrowing" condition keys** (make a `*` statement not public): `aws:SourceVpce`, `aws:SourceVpc`, `aws:PrincipalOrgID`, `aws:PrincipalAccount`, `aws:SourceArn`, `aws:SourceAccount`, `aws:SourceIp`, `aws:PrincipalArn`, `aws:SourceOrgID`.

**Why "public policy + BPA on" is MEDIUM, not CRITICAL** (LAB.md step 3): with all four BPA flags on, `block_public_policy` makes AWS reject the policy at apply, so the S3 attack dies. The scanner still reports it at MEDIUM (`currently neutralised by Block Public Access`) because the code still *intends* "public", and someone switching BPA off "for a quick test" later would make it live. And fixing one finding doesn't fix the others: in that test the OIDC attack still succeeds.

**Adding the `KMS_KEY_POLICY_WILDCARD` rule** (step 4): import `tfscan`, append a rule function to `RULES` that flags `aws_kms_key` policies with an Allow of `kms:*` (or `*`) to a public principal with no condition, and call `main()`. Test it **both ways**: it fires on a copy of the plan with a bad key (`[CRITICAL] KMS_KEY_POLICY_WILDCARD aws_kms_key.exports`) and stays silent on the patched plan (`0 finding(s)`). Full code: [SOLUTION.md](../modules/13-cloud-security/labs/terraform-misconfig-scanner/SOLUTION.md) step 5.

**The Rego policy** (`policy/terraform.rego`, Rego v1, needs OPA 1.0 or newer): three `deny` rules: IAM wildcard admin, S3 public policy without a condition, IMDSv1. It's cruder than the Python: `not st.Condition` treats **any** condition as narrowing.

**The fix** (`patched/main.tf`):

| Finding | Fix | Why it closes the hole |
|---|---|---|
| `S3_PUBLIC_POLICY` / `S3_BPA_DISABLED` | Principal `cloudfront.amazonaws.com` + `AWS:SourceArn` pinned to one distribution; a Deny when `aws:SecureTransport = false`; BPA all four on | Only one CloudFront distribution can read (partners still get downloads through it); BPA rejects any future public policy at apply |
| `S3_NO_CMK_ENCRYPTION` | SSE-KMS with a customer-managed key | Reads also need `kms:Decrypt` under a key policy you control |
| `IAM_WILDCARD_ADMIN` | 4 actions on 2 ARN patterns: `lambda:UpdateFunctionCode` / `PublishVersion` / `UpdateAlias` on `function:api-*`, `s3:PutObject` on `acme-build-artifacts/api/*` | A stolen CI token can deploy `api-*` and upload artifacts, nothing else |
| `OIDC_WILDCARD_SUB` / `OIDC_NO_AUD` | `StringEquals` on exact `sub = repo:acme/api:ref:refs/heads/main` and `aud = sts.amazonaws.com` | Only `acme/api` on `main` can assume the role |
| `EC2_IMDSV1_ENABLED` / `EC2_IMDS_HOP_LIMIT` | `http_tokens = "required"`, hop limit 1 | See lab 13b |
| `SG_ADMIN_PORT_OPEN` | SSH only from `10.20.0.0/16` (VPN) | SSH isn't on the internet |

The patched bucket policy's `Deny` with `Principal "*"` is correctly ignored: the rule only looks at Allows, and a Deny to `*` is a guardrail, not exposure.

**What it doesn't cover:**
- **Drift** (console changes after apply). Pair with AWS Config, Security Hub, Prowler.
- Resources created outside Terraform, or in child modules (the plumbing exists but isn't exercised).
- Anything with no rule (Lambda resource policies, SQS/SNS policies...). Pattern rules aren't an IAM evaluator: `NotResource` tricks need effective-permission analysis (stretch goal 3, with lab 13a's engine).
- The OIDC fix still trusts anything that can run a workflow on `acme/api` `main`: protect that branch, and prefer `environment:`-scoped subjects for deploys.

**Detection (runtime):** AWS Config managed rules `s3-bucket-public-read-prohibited`, `iam-policy-no-statements-with-admin-access`, `ec2-imdsv2-check`, `restricted-ssh`; Security Hub's AWS Foundational Security Best Practices; Access Analyzer external-access findings.

**CI wiring:** generate `plan.json`, then run `python3 tfscan.py plan.json --fail-on HIGH`, `checkov -f plan.json --framework terraform_plan`, and `conftest test --policy policy/ plan.json`. Checkov already has rules for these (e.g. `CKV_AWS_70` public bucket policy, `CKV_AWS_53..56` BPA, `CKV_AWS_355`/`CKV_AWS_290` IAM wildcards, `CKV_AWS_79` IMDSv1, `CKV_AWS_24` SSH from anywhere); IDs change between versions, so check `checkov --list`.

**What test.sh checks:** (1) the attack succeeds on the vulnerable plan and fails on the patched one; (2) the scanner exits 1 on vulnerable and its output contains `S3_PUBLIC_POLICY`, `IAM_WILDCARD_ADMIN`, `OIDC_WILDCARD_SUB`, `EC2_IMDSV1_ENABLED` and `SG_ADMIN_PORT_OPEN`; (3) it exits 0 on patched; (4) **only if `opa` is installed**, Rego must give ≥ 2 denies on vulnerable and 0 on patched. Result here: **PASS** (OPA isn't installed on this Mac, so step 4 was skipped, the same as when SOLUTION.md was written).

**Common mistakes:** reading `values.bucket` (unknown) instead of following references; forgetting the policy is a JSON string; missing `"Principal": {"AWS": ["*"]}` (normalize lists); a new rule that fires on Deny statements or ignores narrowing conditions; `rego_parse_error` on `contains`/`if` means OPA older than 1.0.

**Real-AWS practice (own sandbox only):** `prowler aws --compliance cis_3.0_aws`; scan CloudGoat's Terraform plans; Stratus Red Team `aws.exfiltration.s3-backdoor-bucket-policy`, then detect the drift.

**Stretch goals:** SARIF output for GitHub code scanning; child-module support; use lab 13a's evaluator for *effective* public access; suppressions with a required expiry date.

### Project 13 (portfolio): `iamgraph`, a privilege-escalation path finder

[project.md](../modules/13-cloud-security/project.md). Build a tool that answers "who can become admin?" and "if this CI role leaks, what can the attacker reach?", and **proves** whether proposed guardrails close those paths. It runs offline from an exported snapshot, so it works in CI and during incidents.

**Must have:**
1. **Ingest** `aws iam get-account-authorization-details` output (users, groups, roles, policy versions, inline policies, boundaries, trust policies), plus optional SCP/RCP JSON and resource policies (S3, KMS, Lambda).
2. **Evaluate** with the full logic: extend lab 13a's engine with groups, `NotPrincipal`, the `Null` operator, and `aws:PrincipalTag` / `aws:ResourceTag`.
3. **Graph:** nodes = principals, edges = escalation primitives (`CreatePolicyVersion`, `SetDefaultPolicyVersion`, `Attach*Policy`, `Put*Policy`, `AddUserToGroup`, `CreateAccessKey`, `Create/UpdateLoginProfile`, `UpdateAssumeRolePolicy`, `sts:AssumeRole` (trust ∩ identity), `PassRole` + Lambda/EC2/ECS/CloudFormation/Glue, `lambda:UpdateFunctionCode`, `ssm:SendCommand`).
4. **Query:** `iamgraph paths --from <principal> --to admin|<action>:<resource>` prints shortest paths with the exact API calls per hop.
5. **What-if:** `iamgraph verify --guardrails scp.json boundary.json` shows which paths each guardrail closes; fails if any path to admin remains from a principal tagged `tier=untrusted`.
6. **CI mode:** diff two snapshots (or a snapshot + a Terraform plan) and fail the PR if it **creates a new escalation path**.

**Should have:** Markdown/SARIF/DOT/Mermaid reports; fixtures for every primitive (vulnerable/patched pairs); `--live` mode with a read-only `SecurityAudit` role. **Stretch:** cross-account edges; GCP (`setIamPolicy`, `actAs`, `serviceAccountKeys.create`).

**Milestones:** week 1 loader + evaluator parity (port `selftest.py`, add 30 cases, compare against `aws iam simulate-principal-policy`); week 2 "rewrite policy" and "become another principal" edges + shortest paths; week 3 PassRole + compute, `UpdateFunctionCode`, SSM, tested on CloudGoat (`iam_privesc_by_rollback`, `lambda_privesc`, `iam_privesc_by_attachment`); week 4 what-if, snapshot diff, SARIF, a GitHub Action.

**A great version:** zero false negatives on CloudGoat and a published catalogue; explains each edge (policy ARN, version, Sid, conditions); a guardrail recommender ("this one SCP statement closes 14 of 15 paths"); an account with **2,000 roles in under 30 seconds**; a comparison with PMapper and Cloudsplaining.

**In an interview:** the hook ("found N paths to admin in CloudGoat, including two-hop PassRole paths"); the depth (evaluation logic, why same-account resource grants to a user ARN ignore boundaries, how you modelled `iam:PassedToService`); trade-offs (offline snapshot vs live API, static analysis vs the IAM Policy Simulator, BFS vs full path enumeration); impact ("a PR adding PassRole on `*` now fails with the exact path it opens").

---

## 5. Commands to remember

| Command | What it does | Where to run it |
|---|---|---|
| `python3 engine/selftest.py` | Lab 13a: check the 26 evaluation rules | Mac or `lab` VM, in `labs/iam-privesc-evaluator` |
| `bash test.sh` | Run one lab's full check | Mac or `lab` VM, in the lab folder |
| `make test-labs M=13` / `bash scripts/test-labs.sh 13` | Run all three labs | Repo root (`lab` VM, container or Mac) |
| `make test-labs-docker M=13` | Run all three labs in the container | Mac, repo root |
| `python3 patched/imds_server.py 20131 2` | Lab 13b: patched IMDS with hop limit 2 | Mac or `lab` VM |
| `pgrep -af "imds_server.py\|app.py"` | Find leftover lab 13b servers | Mac or `lab` VM |
| `python3 scanner/tfscan.py plan.json --fail-on HIGH` | Lab 13c: scan a plan; exit 1 on HIGH+ | Mac or `lab` VM |
| `terraform plan -out p && terraform show -json p > plan.json` | Render a plan as JSON for scanning | Anywhere with Terraform + credentials |
| `opa eval -f raw -d policy/ -i plan.json 'count(data.terraform.deny)'` | Count Rego denials | Anywhere with OPA ≥ 1.0 |
| `conftest test --policy policy/ plan.json` | Run Rego policies against a plan | Anywhere with conftest |
| `checkov -f plan.json --framework terraform_plan` | Checkov on a plan | Anywhere with Checkov |
| `aws sts get-caller-identity` | "Who am I?" (also an attacker's first command) | Your own sandbox account |
| `aws iam get-account-authorization-details` | Export all IAM config (users, roles, policies) | Your own sandbox account |
| `aws ec2 modify-instance-metadata-options --instance-id i-... --http-tokens required --http-put-response-hop-limit 1` | Force IMDSv2, hop limit 1 on one instance | Your own sandbox account |
| `aws ec2 modify-instance-metadata-defaults --http-tokens required --http-put-response-hop-limit 1` | Make IMDSv2 the account/region default | Your own sandbox account |
| `aws accessanalyzer validate-policy` | Lint a policy (use in CI) | Anywhere with AWS CLI |
| `aws iam update-access-key --status Inactive` | Deactivate a leaked key (first step of response) | Your own account |
| `aws iam simulate-principal-policy` | AWS's own policy simulator | Your own sandbox account |
| `pmapper graph create && pmapper query 'preset privesc *'` | Find escalation paths in a real account | Your own sandbox account |
| `pacu` → `run iam__enum_permissions` → `run iam__privesc_scan` | Automated escalation scan | Your own sandbox account |
| `./cloudgoat.py create <scenario>` / `./cloudgoat.py destroy all` | Build / always tear down vulnerable scenarios | Your own sandbox account |
| `stratus detonate <technique>` / `stratus cleanup --all` | Test your detections | Your own sandbox account |

---

## 6. Defense in depth

| Control | Layer | Stops | Does NOT stop |
|---|---|---|---|
| **Least-privilege identity policies** (no `*`, scoped ARNs) | Identity | Most escalation paths; the blast radius of a stolen credential | Mistakes in *other* principals; resource policies granting directly |
| **Permissions boundaries** (+ required on `CreateRole`) | Identity (delegation) | Delegated admins/devs granting themselves or new roles more than the ceiling | Same-account resource-policy grants to the user/session ARN; principals without boundaries |
| **SCPs** | Org (principal side) | Disabling CloudTrail/GuardDuty, unused regions, IMDSv1 launches, root use, policy rewrites; works even against account admins | The management account, service-linked roles, principals **outside** the org |
| **RCPs** | Org (resource side) | External principals accessing your S3/KMS/SQS/Secrets/STS even if a policy says `*` | Unsupported services; misuse from inside the org |
| **Session policies / short sessions** | Session | Over-broad power for one task or agent; long theft windows | A thief using the session within its lifetime |
| **ExternalId / `aws:SourceArn` / `aws:SourceAccount`** | Trust policy | Confused-deputy attacks via vendors and AWS services | A compromised vendor acting for *your* tenant |
| **IMDSv2** (required, hop limit 1) | Compute platform | URL-only SSRF → credentials; containers reaching the host's credentials | RCE on the instance; header-capable SSRF on the host network |
| **SSRF egress filter / egress proxy** | App / network | SSRF to IMDS and all internal services, including encoding and redirect tricks | SSRF to external targets; bugs in the filter |
| **`aws:EC2InstanceSourceVPC` data-perimeter deny** | Identity / org | Stolen instance credentials used outside your VPC | Use from inside the VPC (e.g. an attacker's instance in the same VPC) |
| **S3 BPA** (account + bucket), `BucketOwnerEnforced` | Resource | Accidental public policies and ACLs | Over-broad *authenticated* access; presigned URL misuse |
| **SSE-KMS** with a restrictive key policy + encryption context | Data | Readers with S3 access but no KMS rights; cross-tenant decrypt | Principals the key policy allows; data in use |
| **VPC endpoints + endpoint policies + `aws:SourceVpce`** | Network | Exfiltration to foreign buckets via your VPC; access from outside your network | Exfiltration through other channels (DNS, external APIs) |
| **CloudTrail org trail + log validation + GuardDuty** | Detection | Undetected escalation, credential exfiltration, defense evasion (with alerting) | Nothing by itself. Someone must triage the alerts. |
| **Policy-as-code on plans** (Checkov/OPA/tfscan) | Delivery | Misconfigurations reaching production via IaC | Click-ops, drift, missing rules |

---

## 7. Common mistakes

1. **`"Action": "*"` "just for now" on CI/deploy roles.** CI roles are the most valuable credentials in most companies. Scope them like production.
2. **`iam:PassRole` on `*`**, and not realizing `lambda:UpdateFunctionCode` on an existing privileged function is just as bad (it needs no PassRole).
3. **`Allow` + `NotAction`** meant as "everything but". It grants every new service automatically as AWS launches them.
4. **Trusting `arn:aws:iam::<account>:root` in trust policies** thinking it means "the root user". It means *any principal in that account whose policies allow it*.
5. **Vendor roles without ExternalId**, and `Service` principals without `aws:SourceArn` / `aws:SourceAccount` (confused deputy).
6. **Leaving IMDSv1 on** because "we don't have SSRF". You don't *know* that, and third-party libraries, PDF renderers and proxies count too.
7. **Long-lived IAM user keys** in CI, on laptops and in `.env` files, instead of SSO and OIDC federation (Module 15).
8. **Turning off S3 Block Public Access at the account level** to make one bucket public. Serve through CloudFront OAC instead.
9. **Presigning user-chosen keys**, and multi-day presigned URLs. That's an IDOR with a bearer link.
10. **KMS key policies that delegate everything to IAM** for crown-jewel data, and no guard on `ScheduleKeyDeletion` (a ransomware primitive).
11. **No CloudTrail data events, no org trail, no alerting.** Logs nobody reads are a cost, not a control.
12. **Committing `terraform.tfstate`** (secrets in plaintext), or giving the `plan` job write credentials (plans can run code).
13. **SCPs written as allow-lists that break things**, so they get removed. Use deny-lists with conditions and test them in a sandbox OU.
14. **Thinking boundaries grant permissions.** A boundary of `AdministratorAccess` with no identity policy = **zero** permissions.

---

## 8. Interview questions, with short answers

**1. Walk me through how AWS decides whether a request is allowed.**
Default deny. Any explicit Deny in any applicable policy (SCP, RCP, resource, identity, boundary, session, endpoint) → denied, final. Then the filters: RCPs and SCPs must allow at every org level, or it's an implicit deny. Then the grants: same account, an Allow in either the identity or resource policy is enough; a resource-policy grant naming the exact user or session ARN isn't reduced by a boundary or session policy. Cross-account, both the resource policy and the caller's identity policy must allow. Finally, a boundary or session policy, if present, must also allow. Only identity and resource policies grant; everything else filters.

**2. SCP vs permissions boundary vs session policy?**
All three are ceilings that grant nothing. **SCPs** attach to the org root, OUs or accounts and cap every principal in member accounts, **including the root user**, but not the management account or service-linked roles. **Boundaries** attach to one user or role, typically to delegate IAM safely ("create roles only with this boundary"). **Session policies** are passed at `AssumeRole`/`GetFederationToken` and cap one session, e.g. for a task or an agent. Effective permissions = grants ∩ all applicable ceilings.

**3. Why is `iam:PassRole` dangerous and how do you scope it?**
It lets you configure a service (Lambda, EC2, ECS, Glue, CloudFormation, SageMaker...) to run as a role. If you can create compute *and* pass a more privileged role, your code runs with that role's power. Scope `Resource` to specific low-privilege role ARNs (e.g. `role/app/*`) and add `iam:PassedToService` for the intended service. Restrict who can create roles under that path (require a boundary), and remember `UpdateFunctionCode` on existing privileged functions needs no PassRole.

**4. Explain the confused deputy in cross-account access and how ExternalId solves it.**
A multi-tenant vendor assumes customer roles with one set of its own credentials. A malicious customer registers *your* role ARN, and the vendor assumes your role for them, because your trust policy trusts the vendor's account. ExternalId binds trust to your tenant: the vendor generates a unique ID per customer, you require it via `sts:ExternalId`, and the vendor always sends the ID of the tenant it's acting for, so the attacker's requests carry their own ID and fail. It isn't a secret; the vendor must generate it so customers can't pick a victim's. For AWS services as deputies, use `aws:SourceArn` / `aws:SourceAccount`.

**5. Describe the Capital One breach technically and what would have stopped each step.**
A misconfigured WAF on EC2 allowed SSRF. Through it the attacker requested the IMDS credentials path for the WAF's role (IMDSv1, no auth). The role could list and read 700+ buckets, so the attacker ran `aws s3 sync` from outside AWS: data on ~106M people. Controls: IMDSv2 with hop limit 1 (stops URL-only SSRF getting credentials); an SSRF egress filter or WAF hardening (stops the request at all); least privilege on the role (it needed no S3); a data-perimeter condition (`aws:EC2InstanceSourceVPC`, or `aws:SourceVpce` on bucket policies) refusing instance credentials from the internet; GuardDuty's `InstanceCredentialExfiltration` and S3 data-event alerting (hours instead of months).

**6. How exactly does IMDSv2 mitigate SSRF, and what doesn't it?**
It requires a `PUT /latest/api/token` with header `X-aws-ec2-metadata-token-ttl-seconds`, rejects that PUT if `X-Forwarded-For` is present, sends the token with IP TTL = hop limit (default 1), and requires `X-aws-ec2-metadata-token` on every GET. URL-only SSRF can't do PUTs or headers; proxies add XFF; containers one hop away don't get the token at hop limit 1. It doesn't stop RCE on the instance, SSRF that can set method and headers (on the host network, or with hop limit ≥ 2), or credential theft from env vars and the ECS/EKS credential endpoints.

**7. "I'll add Allow NotAction iam:* so the team can do everything but IAM." What do you say?**
That grants every non-IAM action in every service, including future ones: `organizations:LeaveOrganization`, `sts:AssumeRole` into trusting roles, `kms:Decrypt` on keys that delegate to IAM, `secretsmanager:GetSecretValue` on everything, `ssm:SendCommand` to admin instances, `cloudformation:CreateStack` with existing privileged service roles. Several are escalation paths that make the IAM exclusion meaningless. Use explicit Allows. `NotAction` belongs in **Deny** guardrails (e.g. "deny everything except global services outside approved regions").

**8. A bucket policy names `arn:aws:iam::111122223333:root`. Who can access the bucket?**
Any principal in account 111122223333 whose **identity** policies also allow the action. Naming the account root delegates the decision to that account's IAM; it doesn't mean "the root user". Same account: it adds nothing beyond the identity policies. Other account: it's the cross-account trust half, and that account's admins decide who gets in.

**9. How would you let developers create IAM roles for their Lambdas without letting them become admin?**
Permissions boundaries. Allow `iam:CreateRole` / `AttachRolePolicy` / `PutRolePolicy` only on `role/app/*` and only with `iam:PermissionsBoundary = arn:...:policy/AppBoundary`. Deny changing or deleting the boundary policy and removing boundaries from roles. Allow `iam:PassRole` only on `role/app/*` with `iam:PassedToService = lambda.amazonaws.com`. Back it with an SCP protecting the boundary policy. Any role they create is then capped, whatever they attach.

**10. What are RCPs and what do they solve that SCPs can't?**
Org policies evaluated on the resource side for supported services (initially S3, STS, KMS, SQS, Secrets Manager). SCPs only constrain principals **in** your org; they can't stop an external account using a bucket policy you mistakenly opened. An RCP like "Deny when `aws:PrincipalOrgID` ≠ my org, unless the caller is an AWS service" enforces a data perimeter centrally: even a `"Principal": "*"` bucket policy can't expose data to outsiders.

**11. Explain envelope encryption with KMS and the role of encryption context.**
`GenerateDataKey` returns a plaintext data key and the same key encrypted under the KMS key. Encrypt locally with AES-GCM, store ciphertext + wrapped key, discard the plaintext key. To decrypt, send the wrapped key to KMS `Decrypt` (authorized by key policy and IAM) and decrypt locally. Encryption context is non-secret AAD bound to the wrapped key: decryption needs the same context, it's logged in CloudTrail, and policies can require it (`kms:EncryptionContext:tenant`), so one service can't decrypt another tenant's data with the same key.

**12. What's dangerous about presigned URLs and how do you use them safely?**
They're bearer credentials with the signer's authority for one operation on one key, valid up to 7 days (or until the signing session expires). The classic bug is presigning a user-supplied key without an authorization check (IDOR), producing long-lived links that bypass the app's authz. They also leak via logs, referrers and history. Safe use: authorize before signing, derive the key server-side, minutes of expiry, `ResponseContentDisposition: attachment`, a signer role scoped to the tenant prefix, and optionally a bucket Deny on `s3:signatureAge`.

**13. You find an `AKIA` key in a public GitHub repo. What do you do, in order?**
(1) **Contain:** deactivate the key now (`aws iam update-access-key --status Inactive`), delete it after confirming impact; for role-related leaks, revoke active sessions (adds a deny on `aws:TokenIssueTime`). (2) **Scope:** find the owner and permissions; query CloudTrail by `accessKeyId` across all regions since the commit time; look for persistence (new users, keys, roles, login profiles, trust policy changes, Lambda/EC2 created). (3) **Eradicate** persistence and rotate everything the key could read (secrets, DB credentials). (4) **Recover and improve:** replace user keys with SSO/OIDC, turn on secret scanning and push protection, alert on `AKIA` use from unusual IPs. AWS often quarantines exposed keys by attaching `AWSCompromisedKeyQuarantine`; don't rely on it.

**14. How do SCPs interact with the root user and the management account?**
SCPs apply to all principals in member accounts **including the member's root user** (so "deny root" SCPs work). They **don't apply to the management account** at all, and don't restrict service-linked roles. Keep no workloads in the management account, centralize root access management (AWS now supports removing root credentials from member accounts), and lock the management root with MFA.

**15. How would you design detection for IAM privilege escalation?**
CloudTrail management events (org trail, all regions) into a SIEM or Athena. Rules for the primitives: `CreatePolicyVersion` with `setAsDefault`, `SetDefaultPolicyVersion`, `Attach/Put*Policy` (especially admin policies or self-targeting), `CreateAccessKey`/`CreateLoginProfile` on other users, `UpdateAssumeRolePolicy`, boundary removal, and `CreateFunction`/`RunInstances`/`UpdateFunctionCode` with privileged roles. Enrich with whether the actor is a known admin or automation role. Add GuardDuty anomaly findings and Access Analyzer. Validate with Stratus Red Team in a sandbox (purple team, Module 18) and measure time-to-detect.

**16. How does privilege escalation look in GCP and Azure?**
**GCP:** bindings inherit down the hierarchy, so `setIamPolicy` on a folder or project is the jackpot; `iam.serviceAccounts.actAs` is PassRole; `serviceAccountKeys.create` and `getAccessToken`/`signJwt` let you become a service account; `iam.roles.update` can add permissions to a custom role. **Azure:** anything with `Microsoft.Authorization/roleAssignments/write` (Owner, User Access Administrator) can grant itself anything at that scope; Contributor can't assign roles but can use VM run-command, Automation or Function code deployment on resources with privileged managed identities; Entra app registrations with `Application.ReadWrite.All` can add credentials to privileged service principals.

**17. How do you secure a Terraform pipeline?**
Remote, encrypted, access-controlled, versioned state (it holds secrets). CI authenticates via OIDC to a **read-only plan role** and a separate **apply role** usable only from the protected branch/environment with review. Scan HCL and the rendered plan with policy-as-code, blocking on critical findings. Pin providers and modules with lockfile hashes. Don't run `plan` with secrets on untrusted fork PRs (plans can execute code through providers and `external`). Detect drift with AWS Config or a scheduled `terraform plan -detailed-exitcode`.

**18. What is a data perimeter in AWS?**
Preventive guardrails ensuring only **trusted identities** access **trusted resources** from **expected networks**. Identity perimeter: RCPs/resource policies requiring `aws:PrincipalOrgID` (with an AWS-service exception). Resource perimeter: SCPs and endpoint policies requiring `aws:ResourceOrgID`, so your principals can't write to foreign buckets. Network perimeter: resource policies requiring `aws:SourceVpce`/`aws:SourceIp`, or SCPs requiring `aws:EC2InstanceSourceVPC` for instance credentials. It turns credential theft and misconfigured `*` policies from breaches into denied requests.

---

## 9. If you remember nothing else

1. **The cloud is an API, and credentials are the perimeter.** A stolen key works from anywhere until it's revoked or expires. `AKIA` = long-term (works until deleted); `ASIA` = temporary.
2. **Only identity and resource policies grant.** SCPs, RCPs, boundaries, session and endpoint policies only limit. Explicit Deny always wins. Default is deny.
3. **Same account: either side can grant. Cross-account: both sides must.** A resource policy naming your exact ARN skips the boundary; naming `account:root` just delegates to IAM.
4. **Escalation = writing your own rules or borrowing a stronger role.** Watch `CreatePolicyVersion`, `Attach*Policy` without an `iam:PolicyARN` condition, and above all `iam:PassRole` on `*` (scope it by ARN and `iam:PassedToService`).
5. **Layer the fix:** least-privilege identity policy + a permissions boundary with explicit Denies + an SCP. Each one alone stops the attack.
6. **SSRF → IMDS → credentials is the classic cloud breach.** Require IMDSv2 with hop limit 1, filter SSRF on the resolved IP with no redirects, keep instance roles tiny, and deny instance credentials outside their VPC.
7. **S3: keep Block Public Access on**, serve public content through CloudFront OAC, authorize before presigning, and keep presigned URLs to minutes.
8. **KMS: the key policy is mandatory**, use encryption context to separate tenants, separate key admins from key users, and guard `ScheduleKeyDeletion`.
9. **Log everything, protect the logs, and read them:** org trail in all regions, data events on sensitive buckets, SCPs that stop anyone disabling CloudTrail or GuardDuty.
10. **Scan the Terraform plan in CI**, protect state (it holds secrets), give `plan` read-only credentials, and back it with runtime checks for drift. And only test accounts you own or are authorized to test.

---

**Ethics and legal** (from the README): everything here is for systems **you own or are explicitly authorized to test**. Probing someone else's cloud account, trying a leaked key you found on GitHub "to see if it works", or enumerating other people's buckets is unauthorized access under laws like the **CFAA** (US) and the **Computer Misuse Act** (UK), whatever your intent. If you find exposed credentials or data, report them through the owner's security contact or bug bounty without using them. The labs run on `127.0.0.1` or simulated accounts. For real-cloud practice, use **your own** sandbox account with billing alerts, run `./cloudgoat.py destroy` when done, and read the providers' penetration-testing policies first (no DoS, no attacking the provider's infrastructure).

**Further reading** (from the README): AWS IAM User Guide (*Policy evaluation logic*, *Cross-account policy evaluation logic*, *Condition operators*, *Permissions boundaries*); AWS Organizations *Service control policies* and *Resource control policies*; the AWS whitepaper *Building a data perimeter on AWS* and [data-perimeter-policy-examples](https://github.com/aws-samples/data-perimeter-policy-examples); AWS *The confused deputy problem* / *How to use an external ID*; AWS EC2 *Use IMDSv2* and the Nov 2019 AWS Security Blog post on IMDS enhancements; Rhino Security Labs *AWS IAM Privilege Escalation – Methods and Mitigation* (Spencer Gietzen), Pacu, CloudGoat; NCC Group PMapper, Datadog Stratus Red Team, Prowler, Cloudsplaining; U.S. v. Paige Thompson indictment (W.D. Wash., 2019) and *A Case Study of the Capital One Data Breach* (MIT CAMS, 2020); AWS KMS Developer Guide (*Envelope encryption*, *Encryption context*, *Key policies*); Google Cloud IAM docs (*Deny policies*, *Workload Identity Federation*); Microsoft *Azure RBAC* and *Azure Instance Metadata Service*; OPA *Terraform* tutorial, Checkov docs.
