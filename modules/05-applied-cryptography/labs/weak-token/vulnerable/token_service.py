#!/usr/bin/env python3
"""
VULNERABLE password-reset token generator seeded with the current time.

A reset token is produced from Python's `random` module (a Mersenne Twister PRNG) seeded
with the current time in seconds. MT is NOT cryptographically secure: it's deterministic,
and its output is fully predictable if you know (or guess) the seed. Seeding with the time
means the seed space is tiny, so an attacker who knows roughly WHEN a token was issued can
regenerate it and take over the account.

API:
    issue_token(when=None) -> (token_hex, issued_at)   issued_at is the unix second used as seed
    check_token(user_token, real_token) -> bool
"""
import random
import time


def issue_token(when=None):
    issued_at = int(when if when is not None else time.time())
    rng = random.Random(issued_at)           # BUG: predictable seed, non-CSPRNG
    token = rng.getrandbits(128)
    return f"{token:032x}", issued_at


def check_token(user_token: str, real_token: str) -> bool:
    return user_token == real_token
