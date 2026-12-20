#!/usr/bin/env python3
"""
PATCHED: authenticated encryption removes the oracle entirely.

The message is protected with AES-256-GCM (encrypt-then-MAC AEAD). The verification
function first checks the authentication tag; a tampered ciphertext fails the tag and is
rejected BEFORE any padding is ever examined (GCM has no padding at all). So the attacker
gets one answer only - "invalid" - no matter how they tweak the bytes, and learns nothing.

Same interface:
    get_message()     -> bytes     nonce||ciphertext||tag
    padding_ok(blob)  -> bool      True only for the untampered, authentic message
"""
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os

_KEY = AESGCM.generate_key(bit_length=256)
_AEAD = AESGCM(_KEY)
_SECRET = b"the launch code is 0000-1234-ACED; tell no one"


def get_message() -> bytes:
    nonce = os.urandom(12)
    return nonce + _AEAD.encrypt(nonce, _SECRET, None)


def padding_ok(blob: bytes) -> bool:
    nonce, ct = blob[:12], blob[12:]
    try:
        _AEAD.decrypt(nonce, ct, None)     # integrity checked first; no padding to probe
        return True
    except Exception:
        return False                        # single, uninformative failure
