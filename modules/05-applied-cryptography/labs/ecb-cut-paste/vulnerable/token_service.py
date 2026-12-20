#!/usr/bin/env python3
"""
VULNERABLE profile-token service using AES in ECB mode.

The server builds a profile string from the attacker-supplied username and a fixed role,
with role LAST, then AES-ECB encrypts it as the client's token:

    name=<username>&id=1000&role=user

ECB encrypts each 16-byte block independently, so:
  * identical plaintext blocks produce identical ciphertext blocks (the ECB "penguin"),
  * ciphertext blocks can be cut from one token and pasted into another and still decrypt.

The attacker controls `username`, hence where block boundaries fall, so they can (1) get
the server to encrypt a block whose plaintext is exactly `admin` + PKCS7 padding, and
(2) line up a second token so the final `role=user` block can be replaced with that block.

API:
    make_token(username) -> bytes     (server; the only oracle the attacker needs)
    authorize(token)     -> dict      (server; decrypts and parses, role decides access)
"""
import os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

BS = 16
_KEY = os.urandom(16)


def _ecb():
    return Cipher(algorithms.AES(_KEY), modes.ECB())


def _pkcs7(b):
    pad = BS - (len(b) % BS)
    return b + bytes([pad]) * pad


def _unpad(b):
    n = b[-1]
    if n < 1 or n > BS or b[-n:] != bytes([n]) * n:
        raise ValueError("bad padding")
    return b[:-n]


def make_token(username) -> bytes:
    if isinstance(username, str):
        username = username.encode()
    username = username.replace(b"&", b"").replace(b"=", b"")   # strip separators (ECB doesn't care)
    profile = b"name=" + username + b"&id=1000&role=user"
    enc = _ecb().encryptor()
    return enc.update(_pkcs7(profile)) + enc.finalize()


def authorize(token: bytes) -> dict:
    dec = _ecb().decryptor()
    pt = _unpad(dec.update(token) + dec.finalize())
    fields = {}
    for part in pt.split(b"&"):
        if b"=" in part:
            k, v = part.split(b"=", 1)
            fields[k.decode(errors="replace")] = v.decode(errors="replace")
    return fields


if __name__ == "__main__":
    import sys
    t = make_token(sys.argv[1] if len(sys.argv) > 1 else "alice")
    print("token:", t.hex())
    print("profile:", authorize(t))
