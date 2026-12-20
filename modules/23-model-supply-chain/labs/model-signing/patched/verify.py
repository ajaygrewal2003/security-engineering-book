"""
Lab 23.3 (PATCHED): signed model manifests (the OpenSSF model-signing idea).

publish():   manifest = {name, version, files: {relpath: sha256}} as canonical JSON
             signature = Ed25519_sign(publisher_private_key, manifest_bytes)
verify():    1. signature verifies under a PINNED publisher key (from config / a
                trust store, NEVER from the bundle itself);
             2. manifest name == the name we asked for (no swapping models);
             3. every file on disk is in the manifest and every manifest file
                matches its digest (no extra files: think `modeling_*.py` with
                trust_remote_code);
             4. version >= the highest version we've seen (anti-rollback).
In production use OpenSSF `model_signing` (Sigstore keyless: the signature is
bound to an OIDC identity like a CI workflow and logged in the Rekor
transparency log) instead of long-lived keys.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
    BACKEND = "ed25519"
except ImportError:                       # stdlib fallback so the lab still runs offline
    BACKEND = "hmac-sha256 (fallback: symmetric, NOT a real signature)"

META = {"manifest.json", "manifest.sig", "publisher.pub", "checksums.sha256"}


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class Signer:
    """Publisher key pair. In the fallback, 'public' == secret (be honest about it)."""
    def __init__(self):
        if BACKEND == "ed25519":
            self._sk = Ed25519PrivateKey.generate()
            from cryptography.hazmat.primitives import serialization as s
            self.public = self._sk.public_key().public_bytes(s.Encoding.Raw, s.PublicFormat.Raw)
        else:
            self._sk = os.urandom(32)
            self.public = self._sk

    def sign(self, data: bytes) -> bytes:
        if BACKEND == "ed25519":
            return self._sk.sign(data)
        return hmac.new(self._sk, data, hashlib.sha256).digest()


def _verify_sig(public: bytes, data: bytes, sig: bytes) -> bool:
    if BACKEND == "ed25519":
        try:
            Ed25519PublicKey.from_public_bytes(public).verify(sig, data)
            return True
        except (InvalidSignature, ValueError):
            return False
    return hmac.compare_digest(hmac.new(public, data, hashlib.sha256).digest(), sig)


def _files(bundle: str) -> list[str]:
    out = []
    for root, _, fns in os.walk(bundle):
        for fn in fns:
            rel = os.path.relpath(os.path.join(root, fn), bundle)
            if rel not in META:
                out.append(rel)
    return sorted(out)


def publish(bundle: str, name: str, version: int, signer: Signer) -> None:
    manifest = {"name": name, "version": version,
                "files": {rel: sha256_file(os.path.join(bundle, rel)) for rel in _files(bundle)}}
    data = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
    open(os.path.join(bundle, "manifest.json"), "wb").write(data)
    open(os.path.join(bundle, "manifest.sig"), "w").write(base64.b64encode(signer.sign(data)).decode())
    open(os.path.join(bundle, "publisher.pub"), "w").write(base64.b64encode(signer.public).decode())  # informational only


def verify_bundle(bundle: str, expected_name: str, trusted_keys: list[bytes], state: dict) -> bool:
    data = open(os.path.join(bundle, "manifest.json"), "rb").read()
    sig = base64.b64decode(open(os.path.join(bundle, "manifest.sig")).read())
    if not any(_verify_sig(k, data, sig) for k in trusted_keys):        # pinned keys only
        raise ValueError("signature not valid under any trusted publisher key")
    m = json.loads(data)
    if m.get("name") != expected_name:
        raise ValueError(f"manifest is for {m.get('name')!r}, expected {expected_name!r}")
    on_disk = _files(bundle)
    if set(on_disk) != set(m["files"]):
        raise ValueError(f"file set mismatch: unexpected={sorted(set(on_disk) - set(m['files']))} "
                         f"missing={sorted(set(m['files']) - set(on_disk))}")
    for rel, digest in m["files"].items():
        if not hmac.compare_digest(sha256_file(os.path.join(bundle, rel)), digest):
            raise ValueError(f"digest mismatch: {rel}")
    seen = state.get(expected_name, 0)
    if m["version"] < seen:
        raise ValueError(f"rollback: version {m['version']} < previously seen {seen}")
    state[expected_name] = m["version"]
    return True
