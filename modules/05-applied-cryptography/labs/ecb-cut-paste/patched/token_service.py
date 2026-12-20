#!/usr/bin/env python3
"""
PATCHED profile-token service.

Fix: a token must be confidential AND authenticated AND bound to its purpose. ECB gives
none of those. We switch to an authenticated token: AES-GCM with a random 96-bit nonce,
and we authenticate the fields (the server is the only party that may set `role`).

Concretely:
  * AES-256-GCM (AEAD): confidentiality + integrity. Any bit flip, block splice or
    reorder fails the authentication tag on decrypt (InvalidTag) -> rejected.
  * random nonce per token, stored alongside the ciphertext (nonce || ct || tag).
  * role is server-controlled and inside the authenticated plaintext; cut-and-paste
    across tokens can't produce a valid tag.

Same interface as the vulnerable version. (A real design would also add an expiry and a
key id; see the chapter and Module 09 for signed JWT-style tokens.)
"""
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_KEY = AESGCM.generate_key(bit_length=256)
_AEAD = AESGCM(_KEY)


def make_token(username) -> bytes:
    if isinstance(username, str):
        username = username.encode()
    username = username.replace(b"&", b"").replace(b"=", b"")
    profile = b"name=" + username + b"&id=1000&role=user"
    nonce = os.urandom(12)
    ct = _AEAD.encrypt(nonce, profile, None)        # ct includes the 16-byte tag
    return nonce + ct


def authorize(token: bytes) -> dict:
    nonce, ct = token[:12], token[12:]
    pt = _AEAD.decrypt(nonce, ct, None)             # raises InvalidTag if tampered
    fields = {}
    for part in pt.split(b"&"):
        if b"=" in part:
            k, v = part.split(b"=", 1)
            fields[k.decode(errors="replace")] = v.decode(errors="replace")
    return fields
