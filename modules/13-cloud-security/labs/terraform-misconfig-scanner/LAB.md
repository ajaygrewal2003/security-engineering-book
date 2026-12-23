# Lab 13c — Terraform plan scanner (policy-as-code)

**Difficulty:** ★★☆☆☆ · **Time:** 2 hours · **Needs:** Python 3 (stdlib). Optional: `opa`, `conftest`, `checkov`, `terraform`

## Goal

Catch cloud misconfigurations **before** `terraform apply`. You will:
1. Read `vulnerable/main.tf` and its rendered plan `vulnerable/plan.json` (the `terraform show -json` format).
2. Run `exploit/post_apply_attack.py`. It simulates what an outsider could do once the plan is applied: download PII from a **public S3 bucket**, and assume an **admin CI role** from any repo in the GitHub org (via a wildcard OIDC `sub` combined with a wildcard IAM policy).
3. Build and extend `scanner/tfscan.py`, a mini-Checkov that flags the public bucket, the `Action:* Resource:*` policy, the wildcard OIDC trust, IMDSv1 and SSH open to the world. It must fail CI (exit 1) on the vulnerable plan and pass on `patched/plan.json`.

## Setup

```bash
cd modules/13-cloud-security/labs/terraform-misconfig-scanner
python3 scanner/tfscan.py vulnerable/plan.json ; echo "exit=$?"
python3 scanner/tfscan.py patched/plan.json    ; echo "exit=$?"
bash test.sh
```

To regenerate the plan with real Terraform (optional), you need credentials, because the AWS provider calls AWS even during `plan`. Use a sandbox account, or LocalStack with `tflocal`:

```bash
cd vulnerable && terraform init && terraform plan -out tfplan && terraform show -json tfplan > plan.json
```

## Steps

1. Open `vulnerable/plan.json`. Find `planned_values.root_module.resources[]`, `resource_changes[].change.after_unknown`, and `configuration.root_module.resources[].expressions`. Notice that `aws_s3_bucket_policy.exports.values.bucket` is **missing**, because the bucket id is unknown until apply. How does the scanner work out which bucket the policy belongs to? (`Plan.target()` falls back to `expressions.bucket.references`.)
2. Run the attack simulation against both plans.
3. Read each rule in `tfscan.py`. For `S3_PUBLIC_POLICY`, explain why a `Principal: "*"` statement **with** `aws:SourceVpce` or `aws:PrincipalOrgID` isn't public, and why the scanner still flags it as MEDIUM when Block Public Access neutralises it.
4. Add a rule: `KMS_KEY_POLICY_WILDCARD`. It flags `aws_kms_key.policy` statements that allow `kms:*` to `Principal: {"AWS": "*"}` without a condition. Add a resource to a copy of the vulnerable plan to test it.
5. Port one rule to **Rego** (see `policy/terraform.rego`) and run it with `opa eval` or `conftest test`.
6. Wire the scanner into CI (see the solution) so a PR with a CRITICAL finding can't merge.

## Hints

<details><summary>Hint: why scan the plan instead of the .tf?</summary>

The `.tf` contains `var.x`, `local.y`, `module` calls, `for_each`, `count`, `dynamic` blocks and `jsonencode()`/`templatefile()`. The plan has all of those **evaluated**. The trade-off is that values only known after apply (ids, ARNs) show up as unknown, and you need credentials to produce a plan. Good programs do both: static HCL scanning in the editor and pre-commit (fast feedback), and plan scanning in CI (accuracy).
</details>

<details><summary>Hint: what makes a bucket "public" in AWS's own definition?</summary>

A bucket policy is "public" unless every Allow statement restricts the principal to fixed values: specific principals, or conditions on `aws:SourceArn`, `aws:SourceVpc`, `aws:SourceVpce`, `aws:SourceAccount`, `aws:SourceOwner`, `aws:PrincipalOrgID`, `aws:SourceIp` (non-public CIDRs), `aws:userid`, etc. **Block Public Access** `block_public_policy` makes `PutBucketPolicy` fail for public policies. `restrict_public_buckets` makes existing public policies apply only to AWS service principals and principals in the bucket owner's account.
</details>

## Solution

**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

<details><summary>CI wiring (GitHub Actions)</summary>

```yaml
- run: terraform plan -out tfplan && terraform show -json tfplan > plan.json
- run: python3 tfscan.py plan.json --fail-on HIGH        # this lab
- run: checkov -f plan.json --framework terraform_plan     # the real tool
- run: conftest test --policy policy/ plan.json            # OPA
```

Checkov already has rules for every finding here, e.g. `CKV_AWS_70` (S3 bucket policy allows `*`), `CKV_AWS_53..56` (Block Public Access), `CKV_AWS_355`/`CKV_AWS_290` (IAM wildcard), `CKV_AWS_79` (IMDSv1), `CKV_AWS_24` (SSH from 0.0.0.0/0). Rule IDs change between versions, so check `checkov --list`.
</details>

## Why the patch works

`patched/main.tf` meets the same business needs safely:
- Partners get exports through **CloudFront with Origin Access Control**. The bucket policy allows only `cloudfront.amazonaws.com` with `AWS:SourceArn` pinned to one distribution. BPA is fully on, so a future "temporary" public policy is rejected at apply time, and the bucket uses a CMK.
- The CI policy lists 4 actions on 2 ARN patterns. The OIDC trust pins `sub` to exactly `repo:acme/api:ref:refs/heads/main` and checks `aud`.
- IMDSv2 is required with hop limit 1, and SSH is reachable only from the VPN CIDR.

What the scanner does **not** cover: drift (someone clicks in the console after apply), resources created outside Terraform, and logic it has no rule for. Pair plan scanning with runtime CSPM (AWS Config rules, Security Hub, Prowler) and with preventive SCPs and RCPs (e.g. an RCP that denies S3 access to principals outside your org).

## Detection idea

The same rules, run continuously against live state: AWS Config managed rules `s3-bucket-public-read-prohibited`, `iam-policy-no-statements-with-admin-access`, `ec2-imdsv2-check`, `restricted-ssh`; Security Hub's AWS Foundational Security Best Practices standard; IAM Access Analyzer external-access findings for buckets shared outside the zone of trust.

## Running it against a real AWS sandbox

- `prowler aws --compliance cis_3.0_aws` or `prowler aws -c s3_bucket_public_access` against your sandbox.
- **CloudGoat** scenarios provide vulnerable Terraform. Run your scanner on their plans: `cd cloudgoat/scenarios/<name>/terraform && terraform plan -out p && terraform show -json p > plan.json`.
- **Stratus Red Team:** `stratus detonate aws.exfiltration.s3-backdoor-bucket-policy` makes a bucket policy grant access to an external account. Detect the drift with AWS Config or by re-running your scanner logic on `aws s3api get-bucket-policy` output.

## Stretch goals

1. Emit **SARIF** so findings show up as GitHub code-scanning annotations.
2. Support `child_modules` and `module_calls`. The plumbing exists in `Plan`, so build a test plan with a module.
3. Use lab 13a's IAM evaluator to compute *effective* public access instead of pattern matching, then compare the false-positive rates.
4. Add a **suppression** mechanism (`# tfscan:ignore RULE reason=... expires=2027-01-01`) and require an expiry date.
