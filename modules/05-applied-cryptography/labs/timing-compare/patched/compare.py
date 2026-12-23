#!/usr/bin/env python3
"""
PATCHED: constant-time comparison.

We compare with hmac.compare_digest, which examines every byte and accumulates the
differences with no early exit, so the work (and thus the timing) does not depend on how
many leading bytes are correct. It is written in C to resist compiler/CPU shortcuts; the
equivalents elsewhere are crypto_verify, subtle.ConstantTimeCompare, MessageDigest.isEqual.
We also report a constant `compared` count so the lab's timing proxy carries no information.

Note on length: compare_digest may return early when the lengths differ, which can leak
the length. That is acceptable here because the secret has a fixed, non-secret length (20
bytes). For variable-length inputs, HMAC both sides under a random key and compare the
fixed-length digests instead.
"""
import hmac
import os

_SECRET = os.urandom(20)


def check(candidate: bytes):
    # Constant-time comparison of the raw values. The secret's length is fixed and not
    # secret, so a length mismatch leaking early is harmless. Always report full length.
    ok = hmac.compare_digest(candidate, _SECRET)
    return ok, len(_SECRET)        # `compared` is constant -> no timing signal


def secret_len() -> int:
    return len(_SECRET)
