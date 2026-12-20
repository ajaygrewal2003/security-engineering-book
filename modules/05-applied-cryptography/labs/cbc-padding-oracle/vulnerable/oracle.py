#!/usr/bin/env python3
"""
VULNERABLE CBC padding oracle.

The server encrypts a secret message with AES-CBC and hands the client IV||ciphertext.
On every request the client sends IV||ciphertext back; the server decrypts, checks PKCS7
padding, and reveals (by a distinct error / timing / behavior) whether the padding was
valid. That single bit of feedback is enough to decrypt the whole message without the key.

Why CBC leaks: decryption is  P_i = D_k(C_i) XOR C_{i-1}.  The attacker controls C_{i-1}
(the previous ciphertext block, or the IV for the first block). By tweaking C_{i-1} byte
by byte and watching whether the padding becomes valid, they recover D_k(C_i) one byte at
a time, then XOR with the real C_{i-1} to get the plaintext P_i.

This is the structural flaw of unauthenticated CBC (and MAC-then-encrypt). The fix is an
AEAD (encrypt-then-MAC), which refuses to even look at padding on a tampered ciphertext.

API:
    get_message()    -> bytes      IV||ciphertext of the server's secret
    padding_ok(blob) -> bool       the oracle: True iff PKCS7 padding is valid after decrypt
"""
import os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

BS = 16
_KEY = os.urandom(16)
_SECRET = b"the launch code is 0000-1234-ACED; tell no one"


def _valid_pkcs7(b: bytes) -> bool:
    if not b:
        return False
    n = b[-1]
    return 1 <= n <= BS and b[-n:] == bytes([n]) * n


def _pad(b):
    n = BS - (len(b) % BS)
    return b + bytes([n]) * n


def get_message() -> bytes:
    iv = os.urandom(BS)
    enc = Cipher(algorithms.AES(_KEY), modes.CBC(iv)).encryptor()
    ct = enc.update(_pad(_SECRET)) + enc.finalize()
    return iv + ct


def padding_ok(blob: bytes) -> bool:
    iv, ct = blob[:BS], blob[BS:]
    if len(ct) == 0 or len(ct) % BS != 0:
        return False
    dec = Cipher(algorithms.AES(_KEY), modes.CBC(iv)).decryptor()
    pt = dec.update(ct) + dec.finalize()
    return _valid_pkcs7(pt)        # BUG: leaks padding validity to the client
