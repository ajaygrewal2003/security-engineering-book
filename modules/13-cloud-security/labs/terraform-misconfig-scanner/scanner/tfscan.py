#!/usr/bin/env python3
"""
tfscan.py - a small policy-as-code scanner for `terraform show -json` plan output.

Why scan the *plan* and not the .tf files?
  * Variables, locals, modules, for_each and count are already expanded.
  * jsonencode()/templatefile() policies are rendered to real JSON strings.
  * It is exactly what will be applied - the same input OPA/conftest and
    Checkov's `-f plan.json` mode use.
The catch: values computed at apply time (bucket ids, ARNs) are *unknown* in the
plan. We recover relationships (which policy belongs to which bucket) from the
`configuration` section's expression `references`, like real scanners do.

Usage: tfscan.py plan.json [--json] [--fail-on HIGH|MEDIUM|LOW]
Exit 1 if any finding at or above --fail-on (default HIGH), else 0.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import sys
from dataclasses import asdict, dataclass

SEV = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
ADMIN_PORTS = {22, 3389, 3306, 5432, 6379, 9200, 27017}
# Condition keys that genuinely narrow a Principal:"*" statement
NARROWING_KEYS = {"aws:sourcevpce", "aws:sourcevpc", "aws:principalorgid", "aws:principalaccount",
                  "aws:sourcearn", "aws:sourceaccount", "aws:sourceip", "aws:principalarn",
                  "aws:sourceorgid"}


@dataclass
class Finding:
    rule: str
    severity: str
    address: str
    message: str
    fix: str


# ------------------------------------------------------------------ plan model


class Plan:
    def __init__(self, data: dict):
        self.data = data
        self.resources: dict[str, dict] = {}
        self._walk(data.get("planned_values", {}).get("root_module", {}))
        self.refs: dict[str, dict[str, list[str]]] = {}
        self._walk_cfg(data.get("configuration", {}).get("root_module", {}), "")

    def _walk(self, mod):
        for r in mod.get("resources", []):
            self.resources[r["address"]] = r
        for child in mod.get("child_modules", []):
            self._walk(child)

    def _walk_cfg(self, mod, prefix):
        for r in mod.get("resources", []):
            addr = prefix + r["address"]
            self.refs[addr] = {k: [prefix + x for x in v.get("references", [])]
                               for k, v in (r.get("expressions") or {}).items() if isinstance(v, dict)}
        for name, call in (mod.get("module_calls") or {}).items():
            self._walk_cfg(call.get("module", {}), f"{prefix}module.{name}.")

    def of_type(self, t):
        return [r for r in self.resources.values() if r["type"] == t]

    def target(self, addr, attr, want_type):
        """Which resource of want_type does addr.attr point at? Known value first, then references."""
        r = self.resources.get(addr, {})
        val = (r.get("values") or {}).get(attr)
        if val:
            for cand in self.of_type(want_type):
                v = cand.get("values") or {}
                if val in (v.get("bucket"), v.get("id"), v.get("name"), v.get("arn")):
                    return cand["address"]
        for ref in self.refs.get(addr, {}).get(attr, []):
            base = ".".join(ref.split(".")[:2]) if not ref.startswith("module.") else ref.rsplit(".", 1)[0]
            if base in self.resources and self.resources[base]["type"] == want_type:
                return base
            if ref in self.resources and self.resources[ref]["type"] == want_type:
                return ref
        return None


def _as_list(v):
    return [] if v is None else v if isinstance(v, list) else [v]


def _load_policy(s):
    if not s:
        return {}
    try:
        return json.loads(s) if isinstance(s, str) else s
    except ValueError:
        return {}


def _principal_is_public(p) -> bool:
    if p == "*":
        return True
    if isinstance(p, dict):
        return "*" in _as_list(p.get("AWS"))
    return False


def _has_narrowing_condition(stmt) -> bool:
    for op, kv in (stmt.get("Condition") or {}).items():
        for k in kv:
            if k.lower() in NARROWING_KEYS:
                return True
    return False


# ------------------------------------------------------------------ rules


def rule_s3_public(plan: Plan):
    out = []
    bpa_for = {}
    for b in plan.of_type("aws_s3_bucket_public_access_block"):
        tgt = plan.target(b["address"], "bucket", "aws_s3_bucket")
        if tgt:
            bpa_for[tgt] = b["values"]
    account_bpa = plan.of_type("aws_s3_account_public_access_block")
    acct_v = account_bpa[0]["values"] if account_bpa else {}

    def effective(bucket, key):
        return bool(acct_v.get(key)) or bool(bpa_for.get(bucket, {}).get(key))

    for bucket in plan.of_type("aws_s3_bucket"):
        a = bucket["address"]
        if not all(effective(a, k) for k in ("block_public_acls", "block_public_policy",
                                             "ignore_public_acls", "restrict_public_buckets")):
            out.append(Finding("S3_BPA_DISABLED", "MEDIUM", a,
                               "S3 Block Public Access is not fully enabled (bucket or account level)",
                               "add aws_s3_bucket_public_access_block with all four flags = true "
                               "(and aws_s3_account_public_access_block)"))
        if not any(plan.target(e["address"], "bucket", "aws_s3_bucket") == a
                   for e in plan.of_type("aws_s3_bucket_server_side_encryption_configuration")):
            out.append(Finding("S3_NO_CMK_ENCRYPTION", "LOW", a,
                               "no explicit SSE configuration (SSE-S3 default applies; no CMK, no key-policy control)",
                               "add aws_s3_bucket_server_side_encryption_configuration with aws:kms"))

    for pol in plan.of_type("aws_s3_bucket_policy"):
        bucket = plan.target(pol["address"], "bucket", "aws_s3_bucket") or "?"
        doc = _load_policy(pol["values"].get("policy"))
        for st in _as_list(doc.get("Statement")):
            if st.get("Effect") != "Allow" or not _principal_is_public(st.get("Principal")):
                continue
            if _has_narrowing_condition(st):
                continue
            blocked = effective(bucket, "restrict_public_buckets") or effective(bucket, "block_public_policy")
            sev = "MEDIUM" if blocked else "CRITICAL"
            note = " (currently neutralised by Block Public Access)" if blocked else ""
            out.append(Finding("S3_PUBLIC_POLICY", sev, pol["address"],
                               f"bucket policy statement {st.get('Sid', '?')!r} allows Principal '*' "
                               f"{_as_list(st.get('Action'))} on {bucket} with no narrowing condition{note}",
                               "remove Principal '*', serve through CloudFront OAC, or add aws:SourceVpce/"
                               "aws:PrincipalOrgID conditions"))
    for acl in plan.of_type("aws_s3_bucket_acl"):
        if acl["values"].get("acl") in ("public-read", "public-read-write", "authenticated-read"):
            out.append(Finding("S3_PUBLIC_ACL", "HIGH", acl["address"],
                               f"canned ACL {acl['values']['acl']!r}", "use BucketOwnerEnforced object ownership; no ACLs"))
    return out


def _iam_docs(plan: Plan):
    for t in ("aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy"):
        for r in plan.of_type(t):
            yield r["address"], _load_policy(r["values"].get("policy"))


def rule_iam_wildcards(plan: Plan):
    out = []
    for addr, doc in _iam_docs(plan):
        for st in _as_list(doc.get("Statement")):
            if st.get("Effect") != "Allow":
                continue
            acts = [a.lower() for a in _as_list(st.get("Action"))]
            res = _as_list(st.get("Resource"))
            sid = st.get("Sid", "?")
            if "NotAction" in st:
                out.append(Finding("IAM_ALLOW_NOTACTION", "HIGH", addr,
                                   f"statement {sid!r} uses Allow+NotAction (grants every other action, incl. future ones)",
                                   "list the actions you need; use Deny+NotAction only inside guardrails"))
            if "*" in acts and "*" in res:
                out.append(Finding("IAM_WILDCARD_ADMIN", "CRITICAL", addr,
                                   f"statement {sid!r} allows Action '*' on Resource '*' (full admin)",
                                   "scope Action to the specific API calls and Resource to specific ARNs"))
                continue
            svc_star = [a for a in acts if a.endswith(":*")]
            if svc_star and "*" in res:
                out.append(Finding("IAM_SERVICE_WILDCARD", "HIGH", addr,
                                   f"statement {sid!r} allows {svc_star} on Resource '*'",
                                   "enumerate actions; scope resources"))
            if any(a in ("iam:passrole", "iam:*") for a in acts) and "*" in res:
                out.append(Finding("IAM_PASSROLE_STAR", "HIGH", addr,
                                   f"statement {sid!r} allows iam:PassRole on any role (privilege escalation)",
                                   "restrict Resource to specific role ARNs and add iam:PassedToService"))
            esc = {"iam:createpolicyversion", "iam:attachuserpolicy", "iam:attachrolepolicy",
                   "iam:putuserpolicy", "iam:putrolepolicy", "iam:updateassumerolepolicy",
                   "iam:createaccesskey", "iam:setdefaultpolicyversion"}
            hit = sorted(esc.intersection(acts))
            if hit:
                out.append(Finding("IAM_PRIVESC_ACTION", "HIGH", addr,
                                   f"statement {sid!r} grants escalation-capable actions {hit}",
                                   "remove, or constrain with conditions + a permissions boundary"))
    return out


def rule_trust(plan: Plan):
    out = []
    for r in plan.of_type("aws_iam_role"):
        doc = _load_policy(r["values"].get("assume_role_policy"))
        for st in _as_list(doc.get("Statement")):
            if st.get("Effect") != "Allow":
                continue
            p = st.get("Principal") or {}
            cond = st.get("Condition") or {}
            flat = {k.lower(): (op, v) for op, kv in cond.items() for k, v in kv.items()}
            if _principal_is_public(p) and not _has_narrowing_condition(st):
                out.append(Finding("IAM_TRUST_ANY_PRINCIPAL", "CRITICAL", r["address"],
                                   "trust policy lets ANY AWS principal assume the role",
                                   "name specific principals; for third parties require sts:ExternalId"))
            fed = " ".join(_as_list(p.get("Federated") if isinstance(p, dict) else None))
            if "token.actions.githubusercontent.com" in fed:
                sub = flat.get("token.actions.githubusercontent.com:sub")
                aud = flat.get("token.actions.githubusercontent.com:aud")
                if not sub:
                    out.append(Finding("OIDC_NO_SUB", "CRITICAL", r["address"],
                                       "GitHub OIDC trust without a sub condition: ANY GitHub repo can assume it",
                                       "StringEquals sub = repo:<org>/<repo>:ref:refs/heads/<branch>"))
                elif any(c in str(v) for v in _as_list(sub[1]) for c in "*?"):
                    out.append(Finding("OIDC_WILDCARD_SUB", "HIGH", r["address"],
                                       f"GitHub OIDC sub uses wildcard {sub[1]!r} ({sub[0]})",
                                       "pin exact repo and ref/environment with StringEquals"))
                if not aud:
                    out.append(Finding("OIDC_NO_AUD", "MEDIUM", r["address"],
                                       "GitHub OIDC trust does not check aud", "aud = sts.amazonaws.com"))
    return out


def rule_ec2(plan: Plan):
    out = []
    for r in plan.of_type("aws_instance") + plan.of_type("aws_launch_template"):
        mo = (_as_list(r["values"].get("metadata_options")) or [{}])[0]
        if mo.get("http_tokens") != "required":
            out.append(Finding("EC2_IMDSV1_ENABLED", "HIGH", r["address"],
                               "IMDSv1 allowed (http_tokens != required): SSRF -> instance credentials",
                               "metadata_options { http_tokens = \"required\" }"))
        if int(mo.get("http_put_response_hop_limit") or 1) > 1:
            out.append(Finding("EC2_IMDS_HOP_LIMIT", "LOW", r["address"],
                               "IMDS hop limit > 1 lets containers on the host reach IMDS",
                               "hop limit 1 unless containers truly need instance credentials"))
    for sg in plan.of_type("aws_security_group"):
        for ing in _as_list(sg["values"].get("ingress")):
            cidrs = _as_list(ing.get("cidr_blocks")) + _as_list(ing.get("ipv6_cidr_blocks"))
            world = [c for c in cidrs if ipaddress.ip_network(c).prefixlen == 0]
            if not world:
                continue
            lo, hi = int(ing.get("from_port", 0)), int(ing.get("to_port", 0))
            hit = [p for p in ADMIN_PORTS if lo <= p <= hi] or ([0] if ing.get("protocol") == "-1" else [])
            if hit:
                out.append(Finding("SG_ADMIN_PORT_OPEN", "HIGH", sg["address"],
                                   f"ingress {lo}-{hi} from {world} exposes admin/database port(s) {hit}",
                                   "restrict to VPN/bastion CIDRs or use SSM Session Manager"))
    return out


RULES = [rule_s3_public, rule_iam_wildcards, rule_trust, rule_ec2]


def scan(plan_json: dict) -> list[Finding]:
    plan = Plan(plan_json)
    out = []
    for rule in RULES:
        out += rule(plan)
    return sorted(out, key=lambda f: (-SEV[f.severity], f.address))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("plan")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--fail-on", default="HIGH", choices=list(SEV))
    a = ap.parse_args()
    with open(a.plan) as f:
        findings = scan(json.load(f))
    if a.json:
        print(json.dumps([asdict(x) for x in findings], indent=2))
    else:
        for x in findings:
            print(f"[{x.severity:8s}] {x.rule:24s} {x.address}\n           {x.message}\n           fix: {x.fix}")
        print(f"{len(findings)} finding(s)")
    sys.exit(1 if any(SEV[x.severity] >= SEV[a.fail_on] for x in findings) else 0)


if __name__ == "__main__":
    main()
