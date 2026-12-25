"""
iam_eval.py - a teaching implementation of the AWS IAM policy evaluation logic,
plus a tiny in-memory "AWS account" simulator so you can run privilege
escalation attacks (CreatePolicyVersion, AttachUserPolicy, PassRole+Lambda)
without a cloud account.

It implements, in order (see the module README, section 3):

  1. Explicit Deny in ANY applicable policy (SCP, RCP, resource, identity,
     permissions boundary, session policy)                     -> DENY
  2. Organizations RCPs: every level must Allow (resource side)
  3. Organizations SCPs: every level (root -> OU -> account) must Allow
  4. Resource-based policy Allow (same account rules, see _resource_decision)
  5. Identity-based policy must Allow
  6. Permissions boundary (if set) must Allow
  7. Session policy (if the principal is a session with one) must Allow
  8. otherwise                                                   -> ALLOW

Supported policy grammar: Effect, Action/NotAction, Resource/NotResource,
Principal/NotPrincipal, Condition with the common operators, the IfExists
suffix, ForAnyValue:/ForAllValues: set prefixes, and ${aws:...} policy
variables. Python 3 stdlib only.

This is NOT a full reimplementation of AWS (no service-specific quirks,
no ABAC tag propagation, no service-linked-role SCP exemption, etc.).
It is faithful enough to reason about real escalation paths.
"""
from __future__ import annotations

import copy
import ipaddress
import json
import re
from dataclasses import dataclass, field

# ----------------------------------------------------------------- matching


def _wild_to_regex(pattern: str, case_insensitive: bool) -> re.Pattern:
    # IAM wildcards: '*' = any run of chars (including ':' and '/'), '?' = one char
    out = []
    for ch in pattern:
        if ch == "*":
            out.append(".*")
        elif ch == "?":
            out.append(".")
        else:
            out.append(re.escape(ch))
    return re.compile("^" + "".join(out) + "$", re.I if case_insensitive else 0)


def action_matches(pattern: str, action: str) -> bool:
    # Action names are case-insensitive in IAM.
    return bool(_wild_to_regex(pattern, True).match(action))


def arn_matches(pattern: str, arn: str) -> bool:
    # Resource ARNs are case-sensitive.
    return bool(_wild_to_regex(pattern, False).match(arn))


def _as_list(v):
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


_VAR = re.compile(r"\$\{([^}]+)\}")


def substitute_vars(value: str, ctx: dict) -> str:
    """Replace ${aws:username} etc. If a variable is missing from the request
    context the real engine treats the element as non-matching; we emulate that
    by substituting a value that cannot match any real ARN."""
    def rep(m):
        key = m.group(1)
        if key in ("*", "?", "$"):          # ${*} escapes
            return key
        v = ctx.get(key)
        return str(v) if v is not None else "\x00MISSING\x00"
    return _VAR.sub(rep, value)


# ----------------------------------------------------------------- conditions

_NEGATED = {"StringNotEquals", "StringNotEqualsIgnoreCase", "StringNotLike",
            "ArnNotEquals", "ArnNotLike", "NotIpAddress", "NumericNotEquals",
            "DateNotEquals"}


def _cmp_one(op: str, ctx_val, pol_val, ctx: dict) -> bool:
    if isinstance(pol_val, str):
        pol_val = substitute_vars(pol_val, ctx)
    cv = ctx_val
    if op in ("StringEquals", "StringNotEquals"):
        return str(cv) == str(pol_val)
    if op in ("StringEqualsIgnoreCase", "StringNotEqualsIgnoreCase"):
        return str(cv).lower() == str(pol_val).lower()
    if op in ("StringLike", "StringNotLike"):
        return bool(_wild_to_regex(str(pol_val), False).match(str(cv)))
    if op in ("ArnEquals", "ArnLike", "ArnNotEquals", "ArnNotLike"):
        return arn_matches(str(pol_val), str(cv))
    if op.startswith("Numeric"):
        a, b = float(cv), float(pol_val)
        return {"NumericEquals": a == b, "NumericNotEquals": a == b,
                "NumericLessThan": a < b, "NumericLessThanEquals": a <= b,
                "NumericGreaterThan": a > b,
                "NumericGreaterThanEquals": a >= b}[op]
    if op.startswith("Date"):
        a, b = str(cv), str(pol_val)            # ISO-8601 strings compare lexically
        return {"DateEquals": a == b, "DateNotEquals": a == b,
                "DateLessThan": a < b, "DateLessThanEquals": a <= b,
                "DateGreaterThan": a > b, "DateGreaterThanEquals": a >= b}[op]
    if op == "Bool":
        return str(cv).lower() == str(pol_val).lower()
    if op in ("IpAddress", "NotIpAddress"):
        return ipaddress.ip_address(str(cv)) in ipaddress.ip_network(str(pol_val), strict=False)
    raise ValueError(f"unsupported condition operator {op}")


def eval_condition_block(cond: dict, ctx: dict) -> bool:
    """All operators AND together; all keys within an operator AND together;
    the values listed for one key OR together (NOR for negated operators)."""
    for raw_op, kv in (cond or {}).items():
        op = raw_op
        set_mode = None
        if op.startswith("ForAnyValue:"):
            set_mode, op = "any", op.split(":", 1)[1]
        elif op.startswith("ForAllValues:"):
            set_mode, op = "all", op.split(":", 1)[1]
        if_exists = op.endswith("IfExists")
        if if_exists:
            op = op[: -len("IfExists")]
        for key, pol_vals in kv.items():
            pol_vals = _as_list(pol_vals)
            present = key in ctx and ctx[key] is not None
            if op == "Null":
                want_absent = str(pol_vals[0]).lower() == "true"
                if want_absent != (not present):
                    return False
                continue
            if not present:
                if if_exists:
                    continue                     # IfExists: missing key -> true
                if set_mode == "all":
                    continue                     # ForAllValues over empty set -> true (pitfall!)
                if op in _NEGATED:
                    continue                     # negated operator, missing key -> true
                return False
            ctx_vals = _as_list(ctx[key])
            negated = op in _NEGATED

            def single(cv):
                hit = any(_cmp_one(op, cv, pv, ctx) for pv in pol_vals)
                return (not hit) if negated else hit

            if set_mode == "all":
                ok = all(single(cv) for cv in ctx_vals)
            else:  # "any" or single-valued key (treat lists as any)
                ok = any(single(cv) for cv in ctx_vals)
            if not ok:
                return False
    return True


# ----------------------------------------------------------------- statements


def _principal_matches(pdef, principal_ids: list[str]) -> bool:
    if pdef == "*":
        return True
    if isinstance(pdef, dict):
        vals = []
        for k, v in pdef.items():
            vals += _as_list(v)
        return any(v == "*" or any(arn_matches(v, pid) for pid in principal_ids) for v in vals)
    return False


def statement_applies(stmt: dict, action: str, resource: str, ctx: dict,
                      principal_ids: list[str] | None = None) -> bool:
    # Action / NotAction
    if "Action" in stmt:
        if not any(action_matches(a, action) for a in _as_list(stmt["Action"])):
            return False
    elif "NotAction" in stmt:
        # NotAction + Allow = "allow EVERYTHING except these" (classic pitfall)
        if any(action_matches(a, action) for a in _as_list(stmt["NotAction"])):
            return False
    else:
        return False
    # Resource / NotResource (resource policies may omit Resource)
    if "Resource" in stmt:
        if not any(arn_matches(substitute_vars(r, ctx), resource) for r in _as_list(stmt["Resource"])):
            return False
    elif "NotResource" in stmt:
        if any(arn_matches(substitute_vars(r, ctx), resource) for r in _as_list(stmt["NotResource"])):
            return False
    # Principal / NotPrincipal (only meaningful in resource-based / trust policies)
    if principal_ids is not None:
        if "Principal" in stmt:
            if not _principal_matches(stmt["Principal"], principal_ids):
                return False
        elif "NotPrincipal" in stmt:
            if _principal_matches(stmt["NotPrincipal"], principal_ids):
                return False
    if "Condition" in stmt and not eval_condition_block(stmt["Condition"], ctx):
        return False
    return True


def policy_effects(doc: dict | None, action, resource, ctx, principal_ids=None):
    """Return (has_allow, has_deny, matching_sids) for one policy document."""
    allow = deny = False
    sids = []
    if not doc:
        return allow, deny, sids
    for st in _as_list(doc.get("Statement")):
        if statement_applies(st, action, resource, ctx, principal_ids):
            if st.get("Effect") == "Deny":
                deny = True
            elif st.get("Effect") == "Allow":
                allow = True
            sids.append(f"{st.get('Effect')}:{st.get('Sid', '?')}")
    return allow, deny, sids


# ----------------------------------------------------------------- request


@dataclass
class Request:
    principal_arn: str                 # user ARN, or assumed-role session ARN
    action: str
    resource: str
    context: dict = field(default_factory=dict)
    identity_policies: list = field(default_factory=list)
    permissions_boundary: dict | None = None
    session_policy: dict | None = None
    role_arn: str | None = None         # for role sessions: arn:aws:iam::acct:role/name
    principal_account: str = ""
    resource_account: str = ""
    resource_policy: dict | None = None
    scp_levels: list = field(default_factory=list)   # [[policies at root],[OU],[account]]
    rcp_levels: list = field(default_factory=list)


@dataclass
class Decision:
    allowed: bool
    reason: str
    trace: list

    def __bool__(self):
        return self.allowed


RCP_SERVICES = ("s3", "sts", "kms", "sqs", "secretsmanager")


def evaluate(req: Request) -> Decision:
    ctx = dict(req.context)
    trace: list[str] = []
    a, r = req.action, req.resource
    principal_ids = [req.principal_arn] + ([req.role_arn] if req.role_arn else []) + \
                    [f"arn:aws:iam::{req.principal_account}:root", req.principal_account]

    # ---- 1. explicit deny anywhere
    layers = []
    for i, lvl in enumerate(req.scp_levels):
        for p in lvl:
            layers.append((f"SCP[level {i}]", p, None))
    if r.split(":")[2:3] and r.split(":")[2] in RCP_SERVICES:
        for i, lvl in enumerate(req.rcp_levels):
            for p in lvl:
                layers.append((f"RCP[level {i}]", p, principal_ids))
    if req.resource_policy:
        layers.append(("resource policy", req.resource_policy, principal_ids))
    for i, p in enumerate(req.identity_policies):
        layers.append((f"identity policy #{i}", p, None))
    if req.permissions_boundary:
        layers.append(("permissions boundary", req.permissions_boundary, None))
    if req.session_policy:
        layers.append(("session policy", req.session_policy, None))
    for name, doc, pids in layers:
        _, deny, sids = policy_effects(doc, a, r, ctx, pids)
        if deny:
            trace.append(f"explicit Deny in {name} {sids}")
            return Decision(False, f"explicit deny ({name})", trace)
    trace.append("no explicit deny")

    # ---- 2. RCPs (only for supported services; applies to the resource side)
    if r.split(":")[2:3] and r.split(":")[2] in RCP_SERVICES:
        for i, lvl in enumerate(req.rcp_levels):
            if not any(policy_effects(p, a, r, ctx, principal_ids)[0] for p in lvl):
                trace.append(f"RCP level {i} has no Allow")
                return Decision(False, f"implicit deny (RCP level {i})", trace)

    # ---- 3. SCPs: every level must allow (if the account is in an org)
    for i, lvl in enumerate(req.scp_levels):
        if not any(policy_effects(p, a, r, ctx)[0] for p in lvl):
            trace.append(f"SCP level {i} has no Allow")
            return Decision(False, f"implicit deny (SCP level {i})", trace)
    if req.scp_levels:
        trace.append("SCPs allow at every level")

    same_account = (req.principal_account == req.resource_account) or not req.resource_account

    # ---- 4. resource-based policy
    res_kind = None
    if req.resource_policy:
        for st in _as_list(req.resource_policy.get("Statement")):
            if st.get("Effect") != "Allow":
                continue
            if not statement_applies(st, a, r, ctx, principal_ids):
                continue
            pdef = st.get("Principal", "*")
            vals = []
            if isinstance(pdef, dict):
                for v in pdef.values():
                    vals += _as_list(v)
            else:
                vals = [pdef]
            if "*" in vals or req.principal_arn in vals:
                res_kind = res_kind or "direct"      # user ARN or session ARN or anonymous
            elif req.role_arn and req.role_arn in vals:
                res_kind = "role" if res_kind != "direct" else res_kind
            else:
                res_kind = res_kind or "account"      # account root: delegates to IAM
        if res_kind:
            trace.append(f"resource policy Allow (principal named as: {res_kind})")

    if same_account and res_kind == "direct":
        trace.append("same-account resource policy names this exact principal -> Allow "
                     "(boundary/session policy implicit deny does not limit it)")
        return Decision(True, "allowed by resource-based policy", trace)

    # ---- 5. identity-based policies
    id_allow = any(policy_effects(p, a, r, ctx)[0] for p in req.identity_policies)
    if same_account and res_kind == "role":
        id_allow = True   # granted to the role ARN; still capped by boundary/session policy below
        trace.append("resource policy names the role ARN -> continue to boundary/session checks")
    if not id_allow:
        trace.append("no identity-based Allow")
        return Decision(False, "implicit deny (no identity-based allow)", trace)
    if not same_account and not res_kind:
        trace.append("cross-account request but resource policy does not allow")
        return Decision(False, "implicit deny (cross-account needs resource policy allow)", trace)
    trace.append("identity-based Allow")

    # ---- 6. permissions boundary
    if req.permissions_boundary is not None:
        if not policy_effects(req.permissions_boundary, a, r, ctx)[0]:
            trace.append("permissions boundary does not allow")
            return Decision(False, "implicit deny (permissions boundary)", trace)
        trace.append("permissions boundary allows")

    # ---- 7. session policy
    if req.session_policy is not None:
        if not policy_effects(req.session_policy, a, r, ctx)[0]:
            trace.append("session policy does not allow")
            return Decision(False, "implicit deny (session policy)", trace)
        trace.append("session policy allows")

    return Decision(True, "allowed", trace)


# ----------------------------------------------------------------- account simulator


class AccessDenied(Exception):
    pass


class Account:
    """An in-memory AWS account. Loads the JSON format in vulnerable/ and patched/."""

    def __init__(self, data: dict):
        self.d = copy.deepcopy(data)
        self.id = self.d["account_id"]
        self.functions: dict[str, dict] = {}
        self.audit: list[dict] = []        # our "CloudTrail"

    @classmethod
    def load(cls, path):
        with open(path) as f:
            return cls(json.load(f))

    # ---- helpers
    def user_arn(self, u):
        return f"arn:aws:iam::{self.id}:user/{u}"

    def role_arn(self, r):
        return f"arn:aws:iam::{self.id}:role/{r}"

    def _managed_doc(self, arn):
        mp = self.d["managed_policies"][arn]
        return mp["versions"][mp["default_version"]]

    def _entity_policies(self, entity):
        docs = [self._managed_doc(a) for a in entity.get("attached_policies", [])]
        docs += list(entity.get("inline_policies", {}).values())
        return docs

    def principal_user(self, name):
        u = self.d["users"][name]
        return {"kind": "user", "name": name, "arn": self.user_arn(name), "entity": u}

    def principal_role_session(self, role, session, session_policy=None):
        r = self.d["roles"][role]
        return {"kind": "role", "name": role, "session": session,
                "arn": f"arn:aws:sts::{self.id}:assumed-role/{role}/{session}",
                "role_arn": self.role_arn(role), "entity": r,
                "session_policy": session_policy}

    def authorize(self, p, action, resource, extra_ctx=None, resource_policy=None):
        ent = p["entity"]
        boundary = None
        if ent.get("permissions_boundary"):
            boundary = self._managed_doc(ent["permissions_boundary"])
        ctx = {"aws:PrincipalArn": p.get("role_arn", p["arn"]),
               "aws:PrincipalAccount": self.id,
               "aws:PrincipalType": "User" if p["kind"] == "user" else "AssumedRole",
               "aws:SecureTransport": "true",
               "aws:MultiFactorAuthPresent": "false"}
        if p["kind"] == "user":
            ctx["aws:username"] = p["name"]
        ctx.update(extra_ctx or {})
        org = self.d.get("organization", {})
        req = Request(principal_arn=p["arn"], action=action, resource=resource, context=ctx,
                      identity_policies=self._entity_policies(ent),
                      permissions_boundary=boundary,
                      session_policy=p.get("session_policy"),
                      role_arn=p.get("role_arn"),
                      principal_account=self.id, resource_account=self.id,
                      resource_policy=resource_policy,
                      scp_levels=org.get("scp_levels", []),
                      rcp_levels=org.get("rcp_levels", []))
        dec = evaluate(req)
        self.audit.append({"principal": p["arn"], "action": action, "resource": resource,
                           "allowed": dec.allowed, "reason": dec.reason})
        if not dec:
            raise AccessDenied(f"{p['arn']} is not authorized to perform {action} on {resource}: {dec.reason}")
        return dec

    # ---- simulated APIs (side effects mirror real AWS)
    def iam_create_policy_version(self, p, policy_arn, document, set_as_default=False):
        # Real AWS: --set-as-default needs ONLY iam:CreatePolicyVersion. That is the bug.
        self.authorize(p, "iam:CreatePolicyVersion", policy_arn)
        mp = self.d["managed_policies"][policy_arn]
        vid = f"v{len(mp['versions']) + 1}"
        mp["versions"][vid] = document
        if set_as_default:
            mp["default_version"] = vid
        return vid

    def iam_attach_user_policy(self, p, user, policy_arn):
        self.authorize(p, "iam:AttachUserPolicy", self.user_arn(user),
                       {"iam:PolicyARN": policy_arn})
        self.d["users"][user].setdefault("attached_policies", []).append(policy_arn)

    def iam_put_user_permissions_boundary(self, p, user, policy_arn):
        self.authorize(p, "iam:PutUserPermissionsBoundary", self.user_arn(user),
                       {"iam:PermissionsBoundary": policy_arn})
        self.d["users"][user]["permissions_boundary"] = policy_arn

    def iam_delete_user_permissions_boundary(self, p, user):
        self.authorize(p, "iam:DeleteUserPermissionsBoundary", self.user_arn(user))
        self.d["users"][user]["permissions_boundary"] = None

    def lambda_create_function(self, p, name, role, code):
        fn_arn = f"arn:aws:lambda:us-east-1:{self.id}:function:{name}"
        self.authorize(p, "lambda:CreateFunction", fn_arn)
        # The PassRole check: may this principal hand `role` to the Lambda service?
        self.authorize(p, "iam:PassRole", self.role_arn(role),
                       {"iam:PassedToService": "lambda.amazonaws.com"})
        trust = self.d["roles"][role]["trust_policy"]
        ok = any(st.get("Effect") == "Allow" and
                 "lambda.amazonaws.com" in _as_list((st.get("Principal") or {}).get("Service")) and
                 any(action_matches(x, "sts:AssumeRole") for x in _as_list(st.get("Action")))
                 for st in trust["Statement"])
        if not ok:
            raise AccessDenied(f"role {role} cannot be assumed by lambda.amazonaws.com")
        self.functions[name] = {"arn": fn_arn, "role": role, "code": code}
        return fn_arn

    def lambda_invoke(self, p, name, event=None):
        fn = self.functions[name]
        self.authorize(p, "lambda:InvokeFunction", fn["arn"])
        exec_principal = self.principal_role_session(fn["role"], name)
        return fn["code"](self, exec_principal, event)

    def sts_assume_role(self, p, role, session, external_id=None, session_policy=None):
        r = self.d["roles"][role]
        ctx = {"sts:ExternalId": external_id} if external_id else {}
        # caller needs sts:AssumeRole on the role ARN AND the role's trust policy must allow
        self.authorize(p, "sts:AssumeRole", self.role_arn(role), ctx,
                       resource_policy=r["trust_policy"])
        return self.principal_role_session(role, session, session_policy)

    def s3_get_object(self, p, bucket, key):
        arn = f"arn:aws:s3:::{bucket}/{key}"
        b = self.d["s3"][bucket]
        self.authorize(p, "s3:GetObject", arn, resource_policy=b.get("bucket_policy"))
        return b["objects"][key]

