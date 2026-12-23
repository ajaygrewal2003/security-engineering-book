#!/usr/bin/env python3
"""Unit checks for the STS simulation's condition operators (IAM semantics for missing keys).

Run from the lab directory:  python3 -B sim/test_oidc_sim.py
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from oidc_sim import STSError, _cond_ok, assume_role_with_web_identity, github_claims, mint  # noqa: E402

PROVIDER = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"
ROLE = "arn:aws:iam::111122223333:role/prod-deploy"
GH = "token.actions.githubusercontent.com"


class MissingKey(unittest.TestCase):
    """Key absent from the request context (ctx_val is None)."""

    def test_positive_operators_do_not_match(self):
        self.assertFalse(_cond_ok("StringEquals", None, ["x"]))
        self.assertFalse(_cond_ok("StringLike", None, ["*"]))

    def test_negated_operators_match(self):
        # IAM: a missing key is "not equal to" / "not like" every value -> true
        self.assertTrue(_cond_ok("StringNotEquals", None, ["x"]))
        self.assertTrue(_cond_ok("StringNotLike", None, ["*"]))

    def test_ifexists_always_matches(self):
        for op in ("StringEqualsIfExists", "StringLikeIfExists",
                   "StringNotEqualsIfExists", "StringNotLikeIfExists"):
            self.assertTrue(_cond_ok(op, None, ["x"]), op)


class PresentKey(unittest.TestCase):
    def test_values(self):
        self.assertTrue(_cond_ok("StringEquals", "a", ["a", "b"]))
        self.assertFalse(_cond_ok("StringEquals", "c", ["a", "b"]))
        self.assertTrue(_cond_ok("StringLike", "repo:acme/api:ref:x", ["repo:acme/*"]))
        self.assertFalse(_cond_ok("StringNotEquals", "a", ["a"]))
        self.assertTrue(_cond_ok("StringNotEquals", "c", ["a"]))
        self.assertFalse(_cond_ok("StringNotLike", "repo:acme/x", ["repo:acme/*"]))
        # IfExists on a PRESENT key is the plain operator
        self.assertFalse(_cond_ok("StringEqualsIfExists", "c", ["a"]))
        self.assertFalse(_cond_ok("StringNotEqualsIfExists", "a", ["a"]))

    def test_unsupported_operator_is_an_error(self):
        with self.assertRaises(STSError):
            _cond_ok("NumericEquals", "1", ["1"])
        with self.assertRaises(STSError):
            _cond_ok("NumericEquals", None, ["1"])   # even when the key is missing


class EndToEnd(unittest.TestCase):
    """A trust policy that only uses a negated operator lets in a token WITHOUT the claim."""

    POLICY = {"Statement": [{
        "Effect": "Allow", "Principal": {"Federated": PROVIDER},
        "Action": "sts:AssumeRoleWithWebIdentity",
        "Condition": {"StringNotEquals": {f"{GH}:deployment_tier": "sandbox"}}}]}

    def test_missing_claim_passes_negated_condition(self):
        tok = mint(github_claims("acme/intern-sandbox", "refs/heads/main"))   # no deployment_tier claim
        creds = assume_role_with_web_identity(tok, ROLE, self.POLICY, PROVIDER)
        self.assertTrue(creds["AccessKeyId"].startswith("ASIA"))

    def test_present_claim_is_evaluated(self):
        tok = mint(dict(github_claims("acme/intern-sandbox", "refs/heads/main"), deployment_tier="sandbox"))
        with self.assertRaises(STSError):
            assume_role_with_web_identity(tok, ROLE, self.POLICY, PROVIDER)


if __name__ == "__main__":
    unittest.main(verbosity=2)
