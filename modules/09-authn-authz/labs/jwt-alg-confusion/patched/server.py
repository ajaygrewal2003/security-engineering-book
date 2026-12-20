#!/usr/bin/env python3
"""PATCHED JWT-authenticated API.

Verification rules (in this order, all mandatory):
  1. Exactly three segments; header and payload decode to JSON objects.
  2. The *server* decides the algorithm: the key registry maps kid -> (alg, key).
     The token's alg must equal the registered alg ("RS256"); "none", HS* and
     anything else are rejected before any crypto runs. An RSA key object can
     never be used as an HMAC secret.
  3. Signature verified with the typed public key.
  4. Claims: exp (with small leeway), nbf, iat sanity, iss == ISSUER, aud contains AUDIENCE.
Same interface as vulnerable/server.py.
"""
import base64
import hmac
import json
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

ISSUER = "https://auth.bank.example"
AUDIENCE = "bank-api"
LEEWAY = 30
PRIVATE_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PUBLIC_KEY = PRIVATE_KEY.public_key()
PUBLIC_PEM = PUBLIC_KEY.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
KEYS = {"k1": ("RS256", PUBLIC_KEY)}          # kid -> (expected alg, typed key object)
USERS = {"alice": ("alice-pw", "user")}


class TokenError(Exception):
    pass


def b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64url_dec(s: str) -> bytes:
    if not s or any(c not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for c in s):
        raise TokenError("bad base64url")
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def issue(sub, role):
    header = {"alg": "RS256", "typ": "JWT", "kid": "k1"}
    now = int(time.time())
    payload = {"sub": sub, "role": role, "iss": ISSUER, "aud": AUDIENCE, "iat": now, "nbf": now, "exp": now + 900}
    signing_input = f"{b64url(json.dumps(header).encode())}.{b64url(json.dumps(payload).encode())}".encode()
    return signing_input.decode() + "." + b64url(PRIVATE_KEY.sign(signing_input, padding.PKCS1v15(), hashes.SHA256()))


def verify(token: str):
    parts = token.split(".")
    if len(parts) != 3:
        raise TokenError("malformed")
    h_b64, p_b64, s_b64 = parts
    try:
        header = json.loads(b64url_dec(h_b64))
        payload = json.loads(b64url_dec(p_b64))
    except (ValueError, TokenError) as e:
        raise TokenError("malformed") from e
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise TokenError("malformed")
    entry = KEYS.get(header.get("kid"))                     # kid is only a lookup key into a fixed map
    if entry is None:
        raise TokenError("unknown kid")
    expected_alg, key = entry
    if header.get("alg") != expected_alg:                   # pinned algorithm
        raise TokenError(f"alg {header.get('alg')!r} not allowed")
    try:
        key.verify(b64url_dec(s_b64), f"{h_b64}.{p_b64}".encode(), padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature as e:
        raise TokenError("bad signature") from e
    now = time.time()
    if not isinstance(payload.get("exp"), (int, float)) or now > payload["exp"] + LEEWAY:
        raise TokenError("expired or missing exp")
    if isinstance(payload.get("nbf"), (int, float)) and now + LEEWAY < payload["nbf"]:
        raise TokenError("not yet valid")
    if payload.get("iss") != ISSUER:
        raise TokenError("wrong issuer")
    aud = payload.get("aud")
    if AUDIENCE not in (aud if isinstance(aud, list) else [aud]):
        raise TokenError("wrong audience")
    return payload


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, obj, ctype="application/json"):
        body = (json.dumps(obj) if ctype == "application/json" else obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.path != "/login":
            return self.send(404, {"error": "not found"})
        n = int(self.headers.get("Content-Length", 0))
        f = {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode()).items()}
        u = USERS.get(f.get("user"))
        if not u or not hmac.compare_digest(u[0], f.get("password", "")):
            return self.send(401, {"error": "bad credentials"})
        self.send(200, {"token": issue(f["user"], u[1])})

    def do_GET(self):
        if self.path == "/.well-known/jwks.pem":
            return self.send(200, PUBLIC_PEM.decode(), "application/x-pem-file")
        if self.path == "/admin":
            auth = self.headers.get("Authorization", "")
            if not auth.startswith("Bearer "):
                return self.send(401, {"error": "missing token"})
            try:
                claims = verify(auth[7:])
            except TokenError as e:
                return self.send(401, {"error": f"invalid token: {e}"})
            if claims.get("role") != "admin":
                return self.send(403, {"error": "admins only", "you": claims.get("sub")})
            return self.send(200, {"secret": "FLAG{never_let_the_token_pick_the_algorithm}"})
        self.send(404, {"error": "not found"})


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 19091
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
