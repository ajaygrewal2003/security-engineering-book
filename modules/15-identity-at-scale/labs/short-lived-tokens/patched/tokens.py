"""
Minimal signed-token library (JWT-compatible HS256 format) used by the token service and
the APIs. Every security property is enforced in verify():

  * alg is FIXED by the verifier (never read from the token -> no alg=none / alg confusion)
  * signature compared in constant time
  * exp (expiry) and nbf/iat checked with a small clock-skew allowance
  * aud must equal THIS service's name (a token for reports-api is useless at billing-api)
  * iss must be our token service
  * kid selects among current + previous keys, so keys rotate without downtime
    (api_server.py loads them from VERIFY_KEYS="kid:hex,...")

HMAC means every verifier holds the signing key and could mint tokens. In production prefer
asymmetric signatures (Ed25519/ES256/RS256) with a JWKS endpoint so APIs can only verify.
"""
import base64
import hashlib
import hmac
import json
import secrets
import time

ISSUER = "https://tokens.acme.internal"
SKEW = 5  # seconds


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64u_dec(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def sign(claims: dict, key: bytes, kid: str) -> str:
    header = {"alg": "HS256", "typ": "JWT", "kid": kid}
    h = b64u(json.dumps(header, separators=(",", ":")).encode())
    p = b64u(json.dumps(claims, separators=(",", ":")).encode())
    sig = hmac.new(key, f"{h}.{p}".encode(), hashlib.sha256).digest()
    return f"{h}.{p}.{b64u(sig)}"


def issue(sub: str, aud: str, ttl: int, key: bytes, kid: str, scope: str = "") -> str:
    now = int(time.time())
    return sign({"iss": ISSUER, "sub": sub, "aud": aud, "iat": now, "nbf": now,
                 "exp": now + ttl, "jti": secrets.token_hex(8), "scope": scope}, key, kid)


class InvalidToken(Exception):
    pass


def verify(token: str, keys: dict, audience: str, now: float | None = None) -> dict:
    now = time.time() if now is None else now
    try:
        h, p, s = token.split(".")
        header = json.loads(b64u_dec(h))
        claims = json.loads(b64u_dec(p))
        sig = b64u_dec(s)
    except Exception:
        raise InvalidToken("malformed")
    if header.get("alg") != "HS256":
        raise InvalidToken("unexpected alg")
    key = keys.get(header.get("kid"))
    if key is None:
        raise InvalidToken("unknown kid")
    if not hmac.compare_digest(sig, hmac.new(key, f"{h}.{p}".encode(), hashlib.sha256).digest()):
        raise InvalidToken("bad signature")
    if claims.get("iss") != ISSUER:
        raise InvalidToken("bad issuer")
    if claims.get("aud") != audience:
        raise InvalidToken(f"audience {claims.get('aud')!r} is not {audience!r}")
    if now > claims.get("exp", 0) + SKEW:
        raise InvalidToken("expired")
    if now + SKEW < claims.get("nbf", 0):
        raise InvalidToken("not yet valid")
    return claims
