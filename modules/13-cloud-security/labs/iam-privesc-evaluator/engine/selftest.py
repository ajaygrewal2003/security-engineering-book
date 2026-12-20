#!/usr/bin/env python3
"""Unit checks that pin down the evaluation semantics the README teaches.
Each case is (description, Request kwargs, expected_allowed)."""
import sys
from iam_eval import Request, evaluate

A = "111122223333"
B = "444455556666"
USER = f"arn:aws:iam::{A}:user/alice"
ROLE = f"arn:aws:iam::{A}:role/app"
SESSION = f"arn:aws:sts::{A}:assumed-role/app/s1"
BKT = "arn:aws:s3:::data/report.csv"


def pol(*stmts):
    return {"Version": "2012-10-17", "Statement": list(stmts)}


ALLOW_ALL = pol({"Effect": "Allow", "Action": "*", "Resource": "*"})
ALLOW_S3GET = pol({"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"})


def R(**kw):
    base = dict(principal_arn=USER, action="s3:GetObject", resource=BKT,
                principal_account=A, resource_account=A)
    base.update(kw)
    return Request(**base)


CASES = [
    ("default is implicit deny", R(), False),
    ("identity allow", R(identity_policies=[ALLOW_S3GET]), True),
    ("explicit deny beats allow", R(identity_policies=[ALLOW_ALL, pol(
        {"Effect": "Deny", "Action": "s3:*", "Resource": "*"})]), False),
    ("action match is case-insensitive", R(action="S3:getobject", identity_policies=[ALLOW_S3GET]), True),
    ("NotAction+Allow grants unrelated services (pitfall)",
     R(action="ec2:TerminateInstances", resource="*",
       identity_policies=[pol({"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"})]), True),
    ("NotAction+Allow still excludes listed", R(action="iam:CreateUser", resource="*",
       identity_policies=[pol({"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"})]), False),
    ("boundary caps identity allow", R(identity_policies=[ALLOW_ALL],
       permissions_boundary=pol({"Effect": "Allow", "Action": "ec2:*", "Resource": "*"})), False),
    ("boundary alone grants nothing", R(permissions_boundary=ALLOW_ALL), False),
    ("SCP must allow at every level", R(identity_policies=[ALLOW_ALL],
       scp_levels=[[ALLOW_ALL], [pol({"Effect": "Allow", "Action": "ec2:*", "Resource": "*"})]]), False),
    ("SCP allow everywhere", R(identity_policies=[ALLOW_ALL], scp_levels=[[ALLOW_ALL], [ALLOW_ALL]]), True),
    ("SCP alone grants nothing", R(scp_levels=[[ALLOW_ALL]]), False),
    ("session policy caps role session", R(principal_arn=SESSION, role_arn=ROLE,
       identity_policies=[ALLOW_ALL], session_policy=pol({"Effect": "Allow", "Action": "sqs:*", "Resource": "*"})), False),
    ("same-account resource policy naming user is enough", R(resource_policy=pol(
        {"Effect": "Allow", "Principal": {"AWS": USER}, "Action": "s3:GetObject", "Resource": BKT})), True),
    ("same-account resource policy naming account root delegates to IAM", R(resource_policy=pol(
        {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{A}:root"}, "Action": "s3:GetObject", "Resource": BKT})), False),
    ("resource policy naming role ARN is capped by boundary", R(principal_arn=SESSION, role_arn=ROLE,
       permissions_boundary=pol({"Effect": "Allow", "Action": "ec2:*", "Resource": "*"}),
       resource_policy=pol({"Effect": "Allow", "Principal": {"AWS": ROLE}, "Action": "s3:GetObject", "Resource": BKT})), False),
    ("cross-account needs identity allow too", R(principal_account=B, principal_arn=f"arn:aws:iam::{B}:user/eve",
       resource_policy=pol({"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{B}:root"}, "Action": "s3:GetObject", "Resource": BKT})), False),
    ("cross-account with both sides", R(principal_account=B, principal_arn=f"arn:aws:iam::{B}:user/eve",
       identity_policies=[ALLOW_S3GET],
       resource_policy=pol({"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{B}:root"}, "Action": "s3:GetObject", "Resource": BKT})), True),
    ("cross-account identity allow without resource policy", R(principal_account=B,
       principal_arn=f"arn:aws:iam::{B}:user/eve", identity_policies=[ALLOW_S3GET]), False),
    ("condition StringEquals mismatch", R(identity_policies=[pol({"Effect": "Allow", "Action": "s3:GetObject",
       "Resource": "*", "Condition": {"StringEquals": {"aws:PrincipalTag/team": "data"}}})],
       context={"aws:PrincipalTag/team": "web"}), False),
    ("negated operator with missing key is TRUE (deny fires)", R(identity_policies=[ALLOW_ALL, pol(
        {"Effect": "Deny", "Action": "*", "Resource": "*",
         "Condition": {"StringNotEquals": {"aws:SourceVpc": "vpc-123"}}})]), False),
    ("IfExists with missing key is TRUE", R(identity_policies=[pol({"Effect": "Allow", "Action": "s3:GetObject",
       "Resource": "*", "Condition": {"StringEqualsIfExists": {"aws:SourceVpc": "vpc-123"}}})]), True),
    ("ForAllValues with empty/missing key is TRUE (pitfall)", R(identity_policies=[pol({"Effect": "Allow",
       "Action": "s3:GetObject", "Resource": "*",
       "Condition": {"ForAllValues:StringEquals": {"aws:TagKeys": ["env"]}}})]), True),
    ("policy variable ${aws:username}", R(action="iam:CreateAccessKey", resource=USER,
       context={"aws:username": "alice"}, identity_policies=[pol({"Effect": "Allow", "Action": "iam:CreateAccessKey",
       "Resource": f"arn:aws:iam::{A}:user/${{aws:username}}"})]), True),
    ("policy variable does not match other user", R(action="iam:CreateAccessKey", resource=f"arn:aws:iam::{A}:user/bob",
       context={"aws:username": "alice"}, identity_policies=[pol({"Effect": "Allow", "Action": "iam:CreateAccessKey",
       "Resource": f"arn:aws:iam::{A}:user/${{aws:username}}"})]), False),
    ("IpAddress condition", R(context={"aws:SourceIp": "10.1.2.3"}, identity_policies=[pol({"Effect": "Allow",
       "Action": "s3:GetObject", "Resource": "*", "Condition": {"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}}})]), True),
    ("RCP deny for external principals", R(principal_account=B, principal_arn=f"arn:aws:iam::{B}:user/eve",
       identity_policies=[ALLOW_S3GET],
       resource_policy=pol({"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": BKT}),
       context={"aws:PrincipalOrgID": "o-other"},
       rcp_levels=[[ALLOW_ALL, pol({"Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": "*",
                    "Condition": {"StringNotEqualsIfExists": {"aws:PrincipalOrgID": "o-mine"}}})]]), False),
]


def main():
    bad = 0
    for desc, req, want in CASES:
        got = evaluate(req)
        ok = got.allowed == want
        bad += not ok
        print(f"{'ok ' if ok else 'BAD'} {desc:62s} -> {got.reason}")
    print(f"{len(CASES) - bad}/{len(CASES)} semantics checks passed")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
