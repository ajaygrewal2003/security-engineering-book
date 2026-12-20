"""Minimal JWT (HS256) for the lab. Production: asymmetric keys (ES256/EdDSA) published
via JWKS so resource servers can verify but never mint. HMAC keeps this stdlib-only."""
import base64
import hashlib
import hmac
import json
import time

KEY = b"lab-only-idp-signing-key-do-not-reuse"


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def mint(claims: dict, key: bytes = KEY) -> str:
    h = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    p = _b64(json.dumps(claims, separators=(",", ":")).encode())
    sig = _b64(hmac.new(key, f"{h}.{p}".encode(), hashlib.sha256).digest())
    return f"{h}.{p}.{sig}"


def verify(token: str, key: bytes = KEY) -> dict:
    """Checks signature + exp. Audience/scope checks are the CALLER's job (see patched)."""
    h, p, s = token.split(".")
    want = _b64(hmac.new(key, f"{h}.{p}".encode(), hashlib.sha256).digest())
    if not hmac.compare_digest(want, s):
        raise ValueError("bad signature")
    claims = json.loads(_unb64(p))
    if claims.get("exp", 0) < time.time():
        raise ValueError("expired")
    return claims
