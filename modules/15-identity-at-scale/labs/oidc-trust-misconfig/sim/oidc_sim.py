"""
oidc_sim.py - a simulation of GitHub Actions OIDC -> AWS STS AssumeRoleWithWebIdentity.

Real flow:
  1. A workflow with `permissions: id-token: write` asks GitHub's OIDC provider
     (https://token.actions.githubusercontent.com) for a JWT with a chosen audience.
  2. The JWT (RS256, signed by GitHub, keys published at /.well-known/jwks) carries claims
     such as sub = "repo:acme/api:ref:refs/heads/main", repository, ref, environment,
     job_workflow_ref, event_name, repository_owner, aud, iss, exp ...
  3. The workflow calls sts:AssumeRoleWithWebIdentity(RoleArn, WebIdentityToken).
  4. STS verifies the signature against the registered OIDC provider's keys, checks iss/exp,
     checks the token's aud is one of the provider's client IDs, then evaluates the role's
     TRUST POLICY with condition keys  token.actions.githubusercontent.com:sub / :aud / ...

Simulation choices (stdlib only):
  * HS256 with a per-issuer secret stands in for RS256 + JWKS. "IdP keys" are in IDP_KEYS.
    The security question this lab is about - the trust policy conditions - is unchanged.
"""
import base64
import fnmatch
import hashlib
import hmac
import json
import secrets
import time

GITHUB_ISS = "https://token.actions.githubusercontent.com"
IDP_KEYS = {GITHUB_ISS: secrets.token_bytes(32)}           # trusted provider registry (STS side)
# `aws iam create-open-id-connect-provider --client-id-list ...`: the audiences STS accepts for this
# provider at ALL. Here it was registered with two, because another team's tooling uses GitHub's
# default audience (https://github.com/<owner>). That is common - and it is why each ROLE's trust
# policy must pin aud itself.
PROVIDER_CLIENT_IDS = {GITHUB_ISS: {"sts.amazonaws.com", "https://github.com/acme"}}


def _b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _unb64(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def mint(claims: dict, iss=GITHUB_ISS, key=None, ttl=300) -> str:
    """What GitHub's OIDC provider would hand to a workflow running in `claims['repository']`."""
    now = int(time.time())
    body = {"iss": iss, "iat": now, "nbf": now, "exp": now + ttl, "jti": secrets.token_hex(8), **claims}
    h = _b64(json.dumps({"alg": "HS256", "typ": "JWT", "kid": "gh1"}).encode())
    p = _b64(json.dumps(body).encode())
    k = key if key is not None else IDP_KEYS[iss]
    return f"{h}.{p}.{_b64(hmac.new(k, f'{h}.{p}'.encode(), hashlib.sha256).digest())}"


def github_claims(repo, ref=None, event="push", aud="sts.amazonaws.com", environment=None):
    """Build claims the way GitHub does. sub format depends on the trigger:
         environment job : repo:ORG/REPO:environment:NAME
         pull_request    : repo:ORG/REPO:pull_request
         otherwise       : repo:ORG/REPO:ref:REF"""
    if environment:
        sub = f"repo:{repo}:environment:{environment}"
    elif event == "pull_request":
        sub = f"repo:{repo}:pull_request"
    else:
        sub = f"repo:{repo}:ref:{ref}"
    return {"sub": sub, "aud": aud, "repository": repo, "repository_owner": repo.split("/")[0],
            "ref": ref or "", "event_name": event, "environment": environment or "",
            "job_workflow_ref": f"{repo}/.github/workflows/deploy.yml@{ref or 'refs/pull/1/merge'}"}


class STSError(Exception):
    pass


SUPPORTED_OPS = {"StringEquals", "StringLike", "StringNotEquals", "StringNotLike"}
NEGATED_OPS = {"StringNotEquals", "StringNotLike"}


def _cond_ok(op, ctx_val, want_vals):
    """One condition key, IAM semantics. ctx_val is None when the key is absent from the request.

    Absent key (IAM policy evaluation logic):
      * ...IfExists                     -> true  ("if the key is there, check it; else ignore")
      * StringNotEquals / StringNotLike -> true  (a missing value is "not equal to" anything)
      * StringEquals / StringLike       -> false (nothing to match)
    So a trust policy built only from negated operators also lets in tokens that lack the claim;
    pair them with a positive match (or, in real IAM, a "Null": {"<key>": "false"} check, not simulated).
    """
    base = op.removesuffix("IfExists")
    if base not in SUPPORTED_OPS:
        raise STSError(f"unsupported operator {op}")
    if ctx_val is None:
        return op.endswith("IfExists") or base in NEGATED_OPS
    if base == "StringEquals":
        return ctx_val in want_vals
    if base == "StringLike":
        return any(fnmatch.fnmatchcase(ctx_val, w) for w in want_vals)
    if base == "StringNotEquals":
        return ctx_val not in want_vals
    if base == "StringNotLike":
        return not any(fnmatch.fnmatchcase(ctx_val, w) for w in want_vals)


def assume_role_with_web_identity(token: str, role_arn: str, trust_policy: dict, oidc_provider_arn: str):
    # --- 1. token verification (STS does this before looking at the trust policy)
    try:
        h, p, s = token.split(".")
        claims = json.loads(_unb64(p))
    except Exception:
        raise STSError("InvalidIdentityToken: malformed")
    iss = claims.get("iss")
    key = IDP_KEYS.get(iss)
    if key is None:
        raise STSError(f"InvalidIdentityToken: no OIDC provider for issuer {iss}")
    if not hmac.compare_digest(_unb64(s), hmac.new(key, f"{h}.{p}".encode(), hashlib.sha256).digest()):
        raise STSError("InvalidIdentityToken: signature")
    if time.time() > claims.get("exp", 0):
        raise STSError("ExpiredTokenException")
    if claims.get("aud") not in PROVIDER_CLIENT_IDS.get(iss, set()):
        # real STS: aud must match one of the provider's registered client IDs
        raise STSError("InvalidIdentityToken: Incorrect token audience")
    # --- 2. trust policy evaluation
    host = iss.replace("https://", "")
    ctx = {f"{host}:{k}": v for k, v in claims.items() if isinstance(v, str)}
    for st in trust_policy["Statement"]:
        if st.get("Effect") != "Allow":
            continue
        if st.get("Principal", {}).get("Federated") != oidc_provider_arn:
            continue
        if "sts:AssumeRoleWithWebIdentity" not in ([st["Action"]] if isinstance(st["Action"], str) else st["Action"]):
            continue
        ok = True
        for op, kv in (st.get("Condition") or {}).items():
            for k, v in kv.items():
                ok &= _cond_ok(op, ctx.get(k), v if isinstance(v, list) else [v])
        if ok:
            return {"AssumedRoleUser": f"{role_arn.replace(':role/', ':assumed-role/').replace('iam', 'sts')}/{claims['sub'][:32]}",
                    "AccessKeyId": "ASIA" + secrets.token_hex(8).upper(), "Expiration": int(time.time()) + 3600}
    raise STSError("AccessDenied: Not authorized to perform sts:AssumeRoleWithWebIdentity")
