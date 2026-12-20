"""
Lab 23.3 (VULNERABLE): "integrity checking" with a checksum file shipped in the
same bundle as the model. Whoever can modify the model can modify the checksum.
A hash proves the bytes match the *hash file*, not that the bytes came from the publisher.
"""
from __future__ import annotations

import hashlib
import os


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def publish(bundle: str, name: str, version: int, signer=None) -> None:
    lines = []
    for fn in sorted(os.listdir(bundle)):
        if fn in ("checksums.sha256",):
            continue
        lines.append(f"{sha256_file(os.path.join(bundle, fn))}  {fn}")
    open(os.path.join(bundle, "checksums.sha256"), "w").write("\n".join(lines) + "\n")


def verify_bundle(bundle: str, expected_name: str, trusted_keys=None, state=None) -> bool:
    for line in open(os.path.join(bundle, "checksums.sha256")):
        digest, fn = line.split()
        if sha256_file(os.path.join(bundle, fn)) != digest:
            raise ValueError(f"checksum mismatch: {fn}")
    return True
