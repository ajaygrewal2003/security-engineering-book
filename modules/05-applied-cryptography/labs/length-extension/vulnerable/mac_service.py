#!/usr/bin/env python3
"""
VULNERABLE message-authentication using a "secret-prefix MAC": tag = SHA256(secret || msg).

This looks like a MAC but it isn't a secure one. SHA-256 is a Merkle-Damgard hash: its
final output IS its full internal state. Given tag = H(secret||msg), an attacker who
knows len(secret) (or guesses it) can set a SHA-256 engine to that state and keep hashing,
appending the glue padding H used for secret||msg plus any suffix of their choice, to
compute a VALID tag for   secret || msg || glue_padding || suffix
without ever knowing the secret. That's a forgery.

API (models a signed command: "msg" is the data, "tag" authenticates it):
    sign(msg)        -> tag           (server; attacker sees one legit (msg, tag) pair)
    verify(msg, tag) -> bool          (server; the target)
    is_admin(msg)    -> bool          (grants admin if an authenticated msg contains &admin=true)
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "common"))
import sha256  # noqa: E402

# secret length is unknown to the attacker; they will brute-force it (short here).
_SECRET = os.urandom(16)


def sign(msg: bytes) -> bytes:
    return sha256.sha256(_SECRET + msg)          # BUG: secret-prefix construction


def verify(msg: bytes, tag: bytes) -> bool:
    return sha256.sha256(_SECRET + msg) == tag


def is_admin(msg: bytes) -> bool:
    return b"&admin=true" in msg


def secret_len() -> int:
    """Only used by test.sh to bound the attacker's brute force; not a real oracle."""
    return len(_SECRET)
