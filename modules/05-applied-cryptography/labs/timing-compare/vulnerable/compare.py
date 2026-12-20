#!/usr/bin/env python3
"""
VULNERABLE token comparison: byte-by-byte with early exit.

The naive `==` (and hand-rolled loops that `return False` on the first mismatch) take
LONGER the more leading bytes are correct, because they stop at the first wrong byte.
An attacker who can measure that difference recovers the secret one byte at a time:
try all 256 values for byte 0, keep the one that compares slowest (gets furthest), move
to byte 1, and so on. This turns an exponential guess (256^n) into linear (256*n).

To make the lab deterministic (no flaky wall-clock timing), we EXPOSE the number of bytes
compared before the function returned, via a counter. That count is a perfect proxy for
the timing signal a real attacker measures statistically over many samples. The real-world
version measures nanoseconds and averages; the vulnerability and the fix are identical.

API:
    check(candidate) -> (bool, compared)    compared = bytes examined (the timing proxy)
"""
import os

_SECRET = os.urandom(20)       # e.g. an API token / HMAC tag the client must present


def check(candidate: bytes):
    compared = 0
    if len(candidate) != len(_SECRET):
        return False, compared
    for a, b in zip(candidate, _SECRET):
        compared += 1
        if a != b:                 # BUG: early exit leaks how many bytes matched
            return False, compared
    return True, compared


def secret_len() -> int:
    return len(_SECRET)
