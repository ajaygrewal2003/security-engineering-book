# Solution — Lab 13c Terraform plan scanner (policy-as-code)

> **Spoiler warning.** This walks through every rule, the attack simulation and a worked answer to the "add a KMS rule" step. Try the hints in [LAB.md](LAB.md) first.
>
> **Time to follow along:** 45–60 minutes. **Where to run it:** any shell with Python 3 (Linux or macOS). Terraform, OPA, conftest and Checkov are optional and were **not** installed when these outputs were captured. All commands run from the lab directory:
> `cd modules/13-cloud-security/labs/terraform-misconfig-scanner`

---

## 1. The bug in one paragraph

`vulnerable/main.tf` ships five misconfigurations that each look like a convenience. Lines 11–17 turn S3 Block Public Access **off** for the `acme-customer-exports` bucket (tagged `customer-pii`), and lines 19–31 attach a bucket policy with `Principal = "*"` for `s3:GetObject` — anyone on the internet can download every export. Line 37 gives the CI role `Action = "*"`, `Resource = "*"` (full admin), and line 49 lets any GitHub repository in the `acme` org, on any branch, assume that role via OIDC (`StringLike sub = "repo:acme/*"`, no `aud` check). Line 64 allows IMDSv1 (SSRF → instance credentials, see Lab 13b) and line 72 opens SSH to `0.0.0.0/0`. None of these is a code bug; they are configuration that `terraform apply` would happily create. The lab builds a scanner that catches them in the **plan**, before apply.

## 2. Background you need

- **Plan JSON.** `terraform show -json tfplan` produces three useful sections:
  - `planned_values.root_module.resources[]` — every resource with its **evaluated** attribute values (variables, `jsonencode()`, `for_each` already resolved);
  - `resource_changes[].change.after_unknown` — attributes only known after apply (ids, ARNs);
  - `configuration.root_module.resources[].expressions` — the *references* between resources, even when values are unknown.
- **Why the plan, not the `.tf`?** HCL has variables, modules, loops and templating; the plan has them all evaluated. Trade-off: you need credentials to make a plan, and some values are unknown. Use both: HCL scanning in the editor/pre-commit, plan scanning in CI.
- **What makes a bucket public (AWS's definition).** An Allow with `Principal: "*"` (or `{"AWS": "*"}`) is public unless a condition pins it to fixed values (`aws:SourceVpce`, `aws:PrincipalOrgID`, `aws:SourceArn`, `aws:SourceAccount`, ...). **Block Public Access:** `block_public_policy` makes `PutBucketPolicy` fail for public policies; `restrict_public_buckets` makes an existing public policy apply only to AWS services and the owner account.
- **GitHub OIDC.** A workflow gets a JWT whose `sub` claim is like `repo:acme/api:ref:refs/heads/main`. The IAM role's trust policy decides which `sub` values may assume it. `repo:acme/*` matches *every* repo in the org, including a throwaway one anybody in the org can create.

Module README: [§6 S3 security](../../README.md#6-s3-security), [§3.5 Resource-based: S3 bucket policy](../../README.md#resource-based-s3-bucket-policy), [§3.7 Cross-account trust and the confused deputy](../../README.md#37-cross-account-trust-and-the-confused-deputy). OIDC for CI: Module 12 §8.5 and Module 15.

## 3. Step-by-step walkthrough

### Step 1 — Look inside the plan

```bash
python3 - <<'EOF'
import json
p=json.load(open("vulnerable/plan.json"))
print(list(p.keys()))
for r in p["planned_values"]["root_module"]["resources"]:
    if r["address"]=="aws_s3_bucket_policy.exports": print(json.dumps(r,indent=1))
for r in p["resource_changes"]:
    if r["address"]=="aws_s3_bucket_policy.exports": print("after_unknown:", r["change"]["after_unknown"])
for r in p["configuration"]["root_module"]["resources"]:
    if r["address"]=="aws_s3_bucket_policy.exports": print("expressions.bucket:", r["expressions"]["bucket"])
EOF
```

```
['format_version', 'terraform_version', 'planned_values', 'resource_changes', 'configuration']
{
 "address": "aws_s3_bucket_policy.exports",
 "mode": "managed",
 "type": "aws_s3_bucket_policy",
 "name": "exports",
 "provider_name": "registry.terraform.io/hashicorp/aws",
 "schema_version": 0,
 "values": {
  "policy": "{\"Version\": \"2012-10-17\", \"Statement\": [{\"Sid\": \"PublicReadForPartners\", \"Effect\": \"Allow\", \"Principal\": \"*\", \"Action\": \"s3:GetObject\", \"Resource\": \"arn:aws:s3:::acme-customer-exports/*\"}]}"
 },
 "sensitive_values": {}
}
after_unknown: {'id': True, 'arn': True, 'bucket': True}
expressions.bucket: {'references': ['aws_s3_bucket.exports.id', 'aws_s3_bucket.exports']}
```

**What it means.**
- The `policy` is a rendered JSON **string** (the `jsonencode()` has been evaluated). The scanner must `json.loads` it.
- `values.bucket` is **missing**: in `main.tf` it is `aws_s3_bucket.exports.id`, and the id is unknown until apply (`after_unknown.bucket: True`).
- `configuration...expressions.bucket.references` still says which resource it points at.

So the scanner can't match "policy → bucket" by value, only by reference. That's what `Plan.target()` does:

```bash
python3 -c "
import sys,json; sys.path.insert(0,'scanner'); from tfscan import Plan
p=Plan(json.load(open('vulnerable/plan.json'))); print(p.target('aws_s3_bucket_policy.exports','bucket','aws_s3_bucket')); print(p.target('aws_iam_role_policy_attachment.ci_deploy','policy_arn','aws_iam_policy'))"
```

```
aws_s3_bucket.exports
aws_iam_policy.ci_deploy
```

```
 Plan.target(addr, attr, want_type)
   1. known value?  planned_values[addr].values[attr]  → match a want_type resource's bucket/id/name/arn
   2. else          configuration refs[addr][attr]     → "aws_s3_bucket.exports.id" → base "aws_s3_bucket.exports"
```

### Step 2 — Simulate what an outsider gets after `apply`

```bash
python3 exploit/post_apply_attack.py vulnerable/plan.json; echo "rc=$?"
```

```
[+] anonymous GET s3://acme-customer-exports/exports/customers.csv -> 200 OK (PII downloaded)
[+] repo:acme/attacker-playground:ref:refs/heads/main -> AssumeRoleWithWebIdentity ci-deploy -> AdministratorAccess-equivalent
EXPLOIT SUCCEEDED
rc=0
```

Two independent wins:

1. **Anonymous S3 read.** A public `s3:GetObject` statement, no narrowing condition, and both BPA flags off → `curl https://acme-customer-exports.s3.amazonaws.com/...` works for anyone.
2. **OIDC to admin.** The attacker creates (or controls a workflow in) `acme/attacker-playground`. Its OIDC token has `sub = repo:acme/attacker-playground:ref:refs/heads/main`, which `fnmatch`-matches `repo:acme/*`. The role has the `Action:*` policy attached → full admin in the AWS account.

```
 GitHub Actions (any acme/* repo)                         AWS STS
   id-token: sub=repo:acme/attacker-playground:...  ──►  AssumeRoleWithWebIdentity(ci-deploy)
                                                          trust: StringLike sub "repo:acme/*"  ✔
                                                          aud: not checked                     ✔
                                                    ◄──   temporary creds, policy Action:* Resource:*
```

```bash
python3 exploit/post_apply_attack.py patched/plan.json; echo "rc=$?"
```

```
[-] no bucket is anonymously readable
[-] no admin role is assumable from an arbitrary org repo
EXPLOIT FAILED
rc=1
```

### Step 3 — Scan both plans

```bash
python3 scanner/tfscan.py vulnerable/plan.json ; echo "exit=$?"
```

```
[CRITICAL] IAM_WILDCARD_ADMIN       aws_iam_policy.ci_deploy
           statement 'DeployEverything' allows Action '*' on Resource '*' (full admin)
           fix: scope Action to the specific API calls and Resource to specific ARNs
[CRITICAL] S3_PUBLIC_POLICY         aws_s3_bucket_policy.exports
           bucket policy statement 'PublicReadForPartners' allows Principal '*' ['s3:GetObject'] on aws_s3_bucket.exports with no narrowing condition
           fix: remove Principal '*', serve through CloudFront OAC, or add aws:SourceVpce/aws:PrincipalOrgID conditions
[HIGH    ] OIDC_WILDCARD_SUB        aws_iam_role.ci_deploy
           GitHub OIDC sub uses wildcard 'repo:acme/*' (StringLike)
           fix: pin exact repo and ref/environment with StringEquals
[HIGH    ] EC2_IMDSV1_ENABLED       aws_instance.web
           IMDSv1 allowed (http_tokens != required): SSRF -> instance credentials
           fix: metadata_options { http_tokens = "required" }
[HIGH    ] SG_ADMIN_PORT_OPEN       aws_security_group.web
           ingress 22-22 from ['0.0.0.0/0'] exposes admin/database port(s) [22]
           fix: restrict to VPN/bastion CIDRs or use SSM Session Manager
[MEDIUM  ] OIDC_NO_AUD              aws_iam_role.ci_deploy
           GitHub OIDC trust does not check aud
           fix: aud = sts.amazonaws.com
[MEDIUM  ] S3_BPA_DISABLED          aws_s3_bucket.exports
           S3 Block Public Access is not fully enabled (bucket or account level)
           fix: add aws_s3_bucket_public_access_block with all four flags = true (and aws_s3_account_public_access_block)
[LOW     ] EC2_IMDS_HOP_LIMIT       aws_instance.web
           IMDS hop limit > 1 lets containers on the host reach IMDS
           fix: hop limit 1 unless containers truly need instance credentials
[LOW     ] S3_NO_CMK_ENCRYPTION     aws_s3_bucket.exports
           no explicit SSE configuration (SSE-S3 default applies; no CMK, no key-policy control)
           fix: add aws_s3_bucket_server_side_encryption_configuration with aws:kms
9 finding(s)
exit=1
```

```bash
python3 scanner/tfscan.py patched/plan.json ; echo "exit=$?"
python3 scanner/tfscan.py patched/plan.json --fail-on LOW ; echo "exit=$?"
```

```
0 finding(s)
exit=0
0 finding(s)
exit=0
```

**What it means.** Nine findings, sorted by severity, each with a concrete fix. The exit code is what CI uses: default `--fail-on HIGH`, so the vulnerable plan fails the build (exit 1) because of the CRITICAL/HIGH findings, while MEDIUM/LOW findings would only be printed. The patched plan is clean even at `--fail-on LOW`.

### Step 4 — Why "public + BPA on" is MEDIUM, not CRITICAL

Make a copy of the vulnerable plan with all four BPA flags set to `true` (in a temp dir, the lab files stay untouched):

```bash
T=$(mktemp -d)
python3 - "$T/plan-bpa.json" <<'EOF'
import json, sys
p = json.load(open("vulnerable/plan.json"))
for r in p["planned_values"]["root_module"]["resources"]:
    if r["type"] == "aws_s3_bucket_public_access_block":
        for k in ("block_public_acls","block_public_policy","ignore_public_acls","restrict_public_buckets"):
            r["values"][k] = True
json.dump(p, open(sys.argv[1], "w"))
EOF
python3 scanner/tfscan.py "$T/plan-bpa.json" | grep -A1 S3_
python3 exploit/post_apply_attack.py "$T/plan-bpa.json"
```

```
[MEDIUM  ] S3_PUBLIC_POLICY         aws_s3_bucket_policy.exports
           bucket policy statement 'PublicReadForPartners' allows Principal '*' ['s3:GetObject'] on aws_s3_bucket.exports with no narrowing condition (currently neutralised by Block Public Access)
--
[LOW     ] S3_NO_CMK_ENCRYPTION     aws_s3_bucket.exports
           no explicit SSE configuration (SSE-S3 default applies; no CMK, no key-policy control)
[-] acme-customer-exports: public policy would be REJECTED at apply (block_public_policy)
[-] no bucket is anonymously readable
[+] repo:acme/attacker-playground:ref:refs/heads/main -> AssumeRoleWithWebIdentity ci-deploy -> AdministratorAccess-equivalent
EXPLOIT SUCCEEDED
```

The S3 attack is now dead (`block_public_policy` rejects the policy at apply), so the finding drops to MEDIUM — but it is still reported, because the *intent* in the code is "make this public". Someone turning BPA off for a "quick test" next quarter would make it live. The OIDC attack still succeeds: fixing one finding doesn't fix the others.

And the other half of the LAB.md question: a `Principal: "*"` statement **with** `aws:SourceVpce` or `aws:PrincipalOrgID` isn't public, because only requests through that VPC endpoint / from principals in your organisation match. `_has_narrowing_condition()` skips such statements.

### Step 5 — Add a rule: `KMS_KEY_POLICY_WILDCARD`

You can extend the scanner without editing it: import it, append a rule to `RULES`, and call `main()`. Write this in your temp dir:

```bash
cat > "$T/kms_rule.py" <<'EOF'
import json, sys
sys.path.insert(0, "scanner")
import tfscan
from tfscan import Finding, _as_list, _load_policy, _principal_is_public

def rule_kms_wildcard(plan):
    out = []
    for k in plan.of_type("aws_kms_key"):
        for st in _as_list(_load_policy(k["values"].get("policy")).get("Statement")):
            acts = [a.lower() for a in _as_list(st.get("Action"))]
            if (st.get("Effect") == "Allow" and _principal_is_public(st.get("Principal"))
                    and ("kms:*" in acts or "*" in acts) and not st.get("Condition")):
                out.append(Finding("KMS_KEY_POLICY_WILDCARD", "CRITICAL", k["address"],
                                   f"key policy statement {st.get('Sid', '?')!r} allows kms:* to Principal '*' with no condition",
                                   "name the key admins/users explicitly; use kms:ViaService / kms:CallerAccount conditions"))
    return out

tfscan.RULES.append(rule_kms_wildcard)
sys.argv = ["tfscan.py"] + sys.argv[1:]
tfscan.main()
EOF
```

Make a test plan that adds a bad key:

```bash
python3 - "$T/plan-kms.json" <<'EOF'
import json, sys
p = json.load(open("vulnerable/plan.json"))
pol = {"Version": "2012-10-17", "Statement": [
    {"Sid": "Everyone", "Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "kms:*", "Resource": "*"}]}
p["planned_values"]["root_module"]["resources"].append({
    "address": "aws_kms_key.exports", "mode": "managed", "type": "aws_kms_key", "name": "exports",
    "values": {"description": "exports key", "policy": json.dumps(pol)}})
json.dump(p, open(sys.argv[1], "w"), indent=1)
EOF
python3 "$T/kms_rule.py" "$T/plan-kms.json" | grep -A2 KMS
python3 "$T/kms_rule.py" patched/plan.json; echo "exit=$?"
```

```
[CRITICAL] KMS_KEY_POLICY_WILDCARD  aws_kms_key.exports
           key policy statement 'Everyone' allows kms:* to Principal '*' with no condition
           fix: name the key admins/users explicitly; use kms:ViaService / kms:CallerAccount conditions
0 finding(s)
exit=0
```

Always test a new rule both ways: it fires on a bad case, and stays quiet on the good plan.

### Step 6 — Rego (optional, needs `opa`)

`policy/terraform.rego` implements three rules (IAM wildcard admin, public S3 policy without condition, IMDSv1) in Rego v1. With OPA ≥ 1.0 installed:

```bash
opa eval -f raw -d policy/ -i vulnerable/plan.json 'count(data.terraform.deny)'
opa eval -f raw -d policy/ -i patched/plan.json    'count(data.terraform.deny)'
```

`test.sh` runs exactly these and requires `vulnerable >= 2` and `patched == 0` when `opa` is on your PATH. (These outputs were not captured because OPA was not installed.) Note how the Rego S3 rule is cruder than the Python one: `not st.Condition` treats *any* condition as narrowing, while Python checks for specific keys.

## 4. The exploit, explained line by line

`exploit/post_apply_attack.py` reuses the scanner's `Plan` model and asks "what would actually work?":

```python
for b in plan.of_type("aws_s3_bucket_public_access_block"):
    bpa[plan.target(b["address"], "bucket", "aws_s3_bucket")] = b["values"]
```
Map each BPA block to its bucket (by reference — the bucket id is unknown).

```python
if (st.get("Effect") == "Allow" and _principal_is_public(st.get("Principal"))
        and any(fnmatch.fnmatch("s3:getobject", a) for a in acts)
        and not _has_narrowing_condition(st)):
    if flags.get("block_public_policy"):      print("... REJECTED at apply")
    elif flags.get("restrict_public_buckets"): print("... ignored for anonymous callers")
    else:                                      print("[+] anonymous GET ... 200 OK")
```
`fnmatch` so that `s3:Get*` or `*` also count. The two BPA flags model AWS behaviour: one blocks the policy being set, the other neutralises it.

```python
def org_repo_assumes_admin(plan, attacker_sub="repo:acme/attacker-playground:ref:refs/heads/main"):
    ... admin_policies = policies with Allow "*" on "*"
    ... attached[role] = policies attached via aws_iam_role_policy_attachment (by reference)
    for op, kv in cond.items():
        claim = {"...:sub": attacker_sub, "...:aud": "sts.amazonaws.com"}.get(k)
        if op.startswith("StringLike"):   ok &= any(fnmatch.fnmatchcase(claim or "", x) for x in vals)
        elif op.startswith("StringEquals"): ok &= (claim in vals)
```
A tiny condition evaluator: the attacker presents a realistic token (a repo in the org, `aud = sts.amazonaws.com`) and the code checks it against each condition operator. Win = the trust matches **and** the role has an admin policy attached.

## 5. The fix, explained

```diff
 resource "aws_s3_bucket_public_access_block" "exports" {
-  block_public_acls       = false     (all four)
+  block_public_acls       = true      (all four)
 }
+resource "aws_s3_bucket_server_side_encryption_configuration" "exports" { ... sse_algorithm = "aws:kms" ... }
 resource "aws_s3_bucket_policy" "exports" {
-      Principal = "*"
+      Principal = { Service = "cloudfront.amazonaws.com" }
+      Condition = { StringEquals = { "AWS:SourceArn" = "arn:aws:cloudfront::111122223333:distribution/E2EXAMPLE" } }
+      ... plus a Deny for aws:SecureTransport = false
 }
 resource "aws_iam_policy" "ci_deploy" {
-    Statement = [{ Sid = "DeployEverything", Effect = "Allow", Action = "*", Resource = "*" }]
+    Statement = [ lambda:UpdateFunctionCode/PublishVersion/UpdateAlias on function:api-*,
+                  s3:PutObject on acme-build-artifacts/api/* ]
 }
 resource "aws_iam_role" "ci_deploy" {
-      Condition = { StringLike = { "token.actions.githubusercontent.com:sub" = "repo:acme/*" } }
+      Condition = { StringEquals = {
+        "token.actions.githubusercontent.com:sub" = "repo:acme/api:ref:refs/heads/main"
+        "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com" } }
 }
 metadata_options {
-    http_tokens                 = "optional"
-    http_put_response_hop_limit = 2
+    http_tokens                 = "required"
+    http_put_response_hop_limit = 1
 }
-  ingress { from_port = 22, ..., cidr_blocks = ["0.0.0.0/0"], description = "ssh" }
+  ingress { from_port = 22, ..., cidr_blocks = ["10.20.0.0/16"], description = "ssh from VPN" }
```

| Finding | Fix | Why it closes the hole |
|---|---|---|
| S3_PUBLIC_POLICY / S3_BPA_DISABLED | CloudFront OAC principal + `AWS:SourceArn`; BPA all on | Only one specific distribution can read; BPA rejects any future public policy at apply time. Partners still get downloads (through CloudFront). |
| S3_NO_CMK_ENCRYPTION | SSE-KMS with a CMK | Reads also need `kms:Decrypt` under a key policy you control. |
| IAM_WILDCARD_ADMIN | 4 actions on 2 ARN patterns | A stolen CI token can deploy `api-*` and upload artifacts, nothing else. |
| OIDC_WILDCARD_SUB / OIDC_NO_AUD | `StringEquals` exact `sub` and `aud` | Only `acme/api` on `main` can assume the role. |
| EC2_IMDSV1_ENABLED / HOP_LIMIT | `required`, hop 1 | See Lab 13b. |
| SG_ADMIN_PORT_OPEN | VPN CIDR only | SSH isn't exposed to the internet. |

The patched bucket policy also contains a `Deny` with `Principal "*"`. The scanner ignores it correctly: the rule only looks at `Allow` statements, and a Deny with `*` is a guardrail, not exposure.

**What it does NOT cover:**

- **Drift:** someone changes things in the console after apply. Pair with runtime checks (AWS Config rules, Security Hub, Prowler).
- Resources created outside Terraform, or in modules the scanner can't see (`child_modules` plumbing exists but isn't exercised).
- Anything it has no rule for (KMS until you added one, Lambda resource policies, SQS/SNS policies, ...). Pattern rules are not an IAM evaluator: `Action: "s3:*"` + `NotResource` tricks need effective-permission analysis (stretch goal 3, using Lab 13a's engine).
- The OIDC fix still trusts *anything* that can run a workflow on `acme/api` `main` — protect that branch and prefer `environment:`-scoped subs for deploys.

## 6. Verify

```bash
bash test.sh; echo "rc=$?"
```

```
== attack vs vulnerable plan
[+] anonymous GET s3://acme-customer-exports/exports/customers.csv -> 200 OK (PII downloaded)
[+] repo:acme/attacker-playground:ref:refs/heads/main -> AssumeRoleWithWebIdentity ci-deploy -> AdministratorAccess-equivalent
EXPLOIT SUCCEEDED
== attack vs patched plan
[-] no bucket is anonymously readable
[-] no admin role is assumable from an arbitrary org repo
EXPLOIT FAILED
== scanner vs vulnerable plan
[CRITICAL] IAM_WILDCARD_ADMIN       aws_iam_policy.ci_deploy
...
9 finding(s)
== scanner vs patched plan
0 finding(s)
PASS
rc=0
```

`test.sh` also greps the scanner output for the five required rule IDs (`S3_PUBLIC_POLICY IAM_WILDCARD_ADMIN OIDC_WILDCARD_SUB EC2_IMDSV1_ENABLED SG_ADMIN_PORT_OPEN`). With `opa` installed you'll additionally see `== opa (optional)` and the deny counts.

## 7. If you're stuck / common mistakes

| Symptom | Cause | Fix |
|---|---|---|
| `S3_PUBLIC_POLICY` reports bucket `?` | You looked up `values.bucket`, which is unknown in the plan | Fall back to `configuration...expressions.bucket.references` (`Plan.target`) |
| `TypeError: string indices must be integers` | `policy` is a JSON **string** in the plan | `json.loads` it (`_load_policy`) |
| Your rule misses `"Principal": {"AWS": ["*"]}` | Principal can be a string, a dict, or a dict of lists | Normalise with `_as_list` like `_principal_is_public` |
| Your new rule fires on the patched plan | It treats Deny statements, or narrowing conditions, as exposure | Check `Effect == "Allow"` and the condition keys |
| CI passes even though the scanner printed MEDIUM findings | Exit 1 only for findings at or above `--fail-on` (default `HIGH`) | Intended: MEDIUM/LOW are advisory. Use `--fail-on MEDIUM` if your policy is stricter |
| `opa eval` errors with `rego_parse_error` on `contains`/`if` | OPA older than 1.0 | Upgrade OPA, or add `import future.keywords` for 0.x |
| `terraform plan` fails without credentials | The AWS provider calls AWS during plan | Use a sandbox account or LocalStack (`tflocal`); you don't need it for the lab |

## 8. Check your understanding

<details><summary>1. Why can't the scanner read the bucket name from <code>aws_s3_bucket_policy.exports.values.bucket</code>, and how does it find the bucket?</summary>

The value is `aws_s3_bucket.exports.id`, which is unknown until apply, so it's absent from `planned_values` (and listed in `after_unknown`). The scanner follows `configuration.root_module.resources[].expressions.bucket.references` to `aws_s3_bucket.exports`.
</details>

<details><summary>2. A bucket policy allows <code>Principal: "*"</code> with <code>Condition: {"StringEquals": {"aws:PrincipalOrgID": "o-abc123"}}</code>. Public?</summary>

No. Only principals in organisation `o-abc123` match. AWS's own "is public" analysis treats `aws:PrincipalOrgID` as a fixed-value restriction, and the scanner's `NARROWING_KEYS` does too.
</details>

<details><summary>3. With all BPA flags on, the S3 attack fails. Why does the scanner still report <code>S3_PUBLIC_POLICY</code>?</summary>

Because the code still expresses "public", and BPA is a separate control that can be (and often is) turned off later "temporarily". Reporting it at MEDIUM keeps the risk visible without failing the build.
</details>

<details><summary>4. What exactly is wrong with <code>StringLike sub = "repo:acme/*"</code>, and what should it be?</summary>

It matches every repo in the org, every branch, every PR and every environment, so anyone who can run a workflow in any `acme` repo can assume the role. Use `StringEquals` on the exact `repo:acme/api:ref:refs/heads/main` (or `repo:acme/api:environment:prod`) and also check `aud = sts.amazonaws.com`.
</details>

<details><summary>5. Name two things a plan scanner can't catch, and what you'd pair it with.</summary>

Drift after apply (console changes) and resources created outside Terraform; also logic with no rule. Pair it with continuous runtime checks (AWS Config, Security Hub, Prowler, Access Analyzer) and preventive SCPs/RCPs.
</details>
