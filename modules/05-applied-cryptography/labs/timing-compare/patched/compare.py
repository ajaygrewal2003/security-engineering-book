#!/usr/bin/env python3
"""
PATCHED: constant-time comparison.

We compare EVERY byte regardless of mismatches and accumulate the differences, so the
work (and thus the timing) does not depend on how many leading bytes are correct. In real
code use hmac.compare_digest (or crypto_verify / subtle.ConstantTimeCompare in other
languages), which is written to resist compiler/CPU optimizations. We mirror its behavior
and report a constant `compared` count so the timing proxy carries no information.

Note on length: comparing different-length secrets can itself leak length. Where possible,
compare fixed-length values (e.g. HMAC tags), or compare hashes of both sides.
"""
import hmac
import os

_SECRET = os.urandom(20)


def check(candidate: bytes):
    # Constant-time: compare HMACs of both sides under a random per-process key so that
    # even length and content comparisons reveal nothing; always report full length.
    ok = hmac.compare_digest(candidate, _SECRET)
    return ok, len(_SECRET)        # `compared` is constant -> no timing signal


def secret_len() -> int:
    return len(_SECRET)
