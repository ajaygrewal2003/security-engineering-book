#!/usr/bin/env python3
"""VULNERABLE JWT-authenticated API (hand-rolled JWT; RSA via `cryptography`).

  POST /login                 form user,password -> {"token": <RS256 JWT>}
  GET  /.well-known/jwks.pem  the server's RSA *public* key (public by design)
  GET  /admin                 Authorization: Bearer <jwt>; needs role == "admin"

The verifier trusts the token's own header to choose the algorithm:
  * alg "none"  -> no signature check at all
  * alg "HS256" -> HMAC using "the key", and the key it has is the RSA public
                   key PEM, which every attacker can download. (Algorithm /
                   key confusion: CVE-2015-9235 in node-jsonwebtoken, and many
                   other libraries.)
  * no exp / aud / iss validation

Usage: python3 server.py <port>
"""
import base64
import hashlib
import hmac
import json
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

PRIVATE_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PUBLIC_PEM = PRIVATE_KEY.public_key().public_bytes(
    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
USERS = {"alice": ("alice-pw", "user")}


def b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64url_dec(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def issue(sub, role):
    header = {"alg": "RS256", "typ": "JWT", "kid": "k1"}
    now = int(time.time())
    payload = {"sub": sub, "role": role, "iss": "https://auth.bank.example", "aud": "bank-api",
               "iat": now, "exp": now + 900}
    signing_input = f"{b64url(json.dumps(header).encode())}.{b64url(json.dumps(payload).encode())}".encode()
    sig = PRIVATE_KEY.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    return signing_input.decode() + "." + b64url(sig)


def verify(token: str, key: bytes):
    """Generic 'verify(token, key)', the API shape that caused the real CVEs."""
    h_b64, p_b64, s_b64 = token.split(".")
    header = json.loads(b64url_dec(h_b64))
    payload = json.loads(b64url_dec(p_b64))
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise ValueError("header and payload must be JSON objects")
    signing_input = f"{h_b64}.{p_b64}".encode()
    sig = b64url_dec(s_b64)
    alg = header.get("alg")                                   # BUG: attacker chooses the algorithm
    if not isinstance(alg, str):
        raise ValueError("missing alg")                       # robustness only: still a clean 401
    if alg.lower() == "none":
        return payload                                        # BUG: unsigned tokens accepted
    if alg == "HS256":
        expected = hmac.new(key, signing_input, hashlib.sha256).digest()   # BUG: key = public PEM
        if hmac.compare_digest(expected, sig):
            return payload
        raise ValueError("bad signature")
    if alg == "RS256":
        pub = serialization.load_pem_public_key(key)
        pub.verify(sig, signing_input, padding.PKCS1v15(), hashes.SHA256())
        return payload                                        # BUG: exp/aud/iss never checked
    raise ValueError("unsupported alg")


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
                claims = verify(auth[7:], PUBLIC_PEM)
            except (ValueError, InvalidSignature, KeyError, json.JSONDecodeError) as e:
                return self.send(401, {"error": f"invalid token: {type(e).__name__}"})
            if claims.get("role") != "admin":
                return self.send(403, {"error": "admins only", "you": claims.get("sub")})
            return self.send(200, {"secret": "FLAG{never_let_the_token_pick_the_algorithm}"})
        self.send(404, {"error": "not found"})


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 19091
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
