#!/usr/bin/env python3
"""
PATCHED: use HMAC-SHA256 instead of a secret-prefix MAC.

HMAC(K, m) = H( (K XOR opad) || H( (K XOR ipad) || m ) ).  The outer hash over the inner
digest breaks the Merkle-Damgard length-extension property: knowing H(secret||msg) tells
you nothing about the outer computation, so an appended suffix cannot be continued into a
valid tag. Verification uses a constant-time comparison (see the timing-compare lab).

Same interface.
"""
import hashlib
import hmac
import os

_SECRET = os.urandom(16)


def sign(msg: bytes) -> bytes:
    return hmac.new(_SECRET, msg, hashlib.sha256).digest()


def verify(msg: bytes, tag: bytes) -> bool:
    expected = hmac.new(_SECRET, msg, hashlib.sha256).digest()
    return hmac.compare_digest(expected, tag)      # constant-time


def is_admin(msg: bytes) -> bool:
    return b"&admin=true" in msg


def secret_len() -> int:
    return len(_SECRET)
