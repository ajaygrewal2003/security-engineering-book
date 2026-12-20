#!/usr/bin/env python3
"""
PATCHED: generate tokens with a CSPRNG.

`secrets.token_hex(16)` draws 128 bits from the operating system's cryptographically
secure random source (getrandom(2)/urandom). There is no seed to guess and no internal
state an attacker can reconstruct from outputs. The token is unpredictable even to an
attacker who knows the exact issue time and has seen other tokens.

Same interface. (`issued_at` is kept only so the two services are drop-in compatible; it
is NOT used to derive the token.)
"""
import secrets
import time


def issue_token(when=None):
    issued_at = int(when if when is not None else time.time())
    return secrets.token_hex(16), issued_at       # 128 bits from the OS CSPRNG


def check_token(user_token: str, real_token: str) -> bool:
    import hmac
    return hmac.compare_digest(user_token, real_token)
