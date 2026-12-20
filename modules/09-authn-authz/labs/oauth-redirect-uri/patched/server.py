#!/usr/bin/env python3
"""PATCHED OAuth 2.0 authorization server.

Fixes (OAuth 2.0 Security BCP, RFC 9700; OAuth 2.1 draft):
  * redirect_uri must EXACTLY match one of the full registered URIs
    (simple string comparison, RFC 9700 §2.1). On mismatch the AS shows an
    error and must NOT redirect anywhere.
  * PKCE with S256 is mandatory for this (public) client.
  * Codes are single-use (deleted on first redemption), short-lived, and bound
    to client_id + redirect_uri + code_challenge.

Same interface as vulnerable/server.py.
"""
import base64
import hashlib
import hmac
import json
import secrets
import sys
import time
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlsplit

CLIENTS = {"webapp": {"redirect_uris": ["https://client.example.com/callback"], "public": True}}
AS_SESSIONS = {"victim-session-cookie": "victim"}
PROFILES = {"victim": {"sub": "victim", "email": "victim@corp.example", "name": "Vic Tim"}}
CODES, TOKENS = {}, {}


def s256(verifier):
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, obj, headers=()):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        if u.path == "/authorize":
            client = CLIENTS.get(q.get("client_id"))
            # Validate client and redirect_uri BEFORE anything else; never redirect to an unvalidated URI.
            if not client or q.get("redirect_uri") not in client["redirect_uris"]:
                return self.send(400, {"error": "invalid_request", "error_description": "unregistered redirect_uri"})
            if q.get("response_type") != "code":
                return self.send(400, {"error": "unsupported_response_type"})
            if client["public"] and (q.get("code_challenge_method") != "S256" or len(q.get("code_challenge", "")) < 43):
                return self.send(400, {"error": "invalid_request", "error_description": "PKCE S256 required"})
            c = SimpleCookie(self.headers.get("Cookie", ""))
            user = AS_SESSIONS.get(c["as_session"].value) if "as_session" in c else None
            if not user:
                return self.send(401, {"error": "login_required"})
            code = secrets.token_urlsafe(32)
            CODES[code] = {"user": user, "client_id": q["client_id"], "redirect_uri": q["redirect_uri"],
                           "challenge": q["code_challenge"], "exp": time.time() + 60}
            loc = q["redirect_uri"] + "?" + urlencode({"code": code, "state": q.get("state", "")})
            return self.send(302, {}, [("Location", loc)])
        if u.path == "/userinfo":
            auth = self.headers.get("Authorization", "")
            user = TOKENS.get(auth[7:]) if auth.startswith("Bearer ") else None
            if not user:
                return self.send(401, {"error": "invalid_token"})
            return self.send(200, PROFILES[user])
        self.send(404, {"error": "not found"})

    def do_POST(self):
        if self.path != "/token":
            return self.send(404, {"error": "not found"})
        f = {k: v[0] for k, v in parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()).items()}
        rec = CODES.pop(f.get("code", ""), None)                 # single use, even on failure
        if not rec or rec["exp"] < time.time() or rec["client_id"] != f.get("client_id") \
                or rec["redirect_uri"] != f.get("redirect_uri"):
            return self.send(400, {"error": "invalid_grant"})
        if not hmac.compare_digest(s256(f.get("code_verifier", "")), rec["challenge"]):
            return self.send(400, {"error": "invalid_grant"})
        tok = secrets.token_urlsafe(32)
        TOKENS[tok] = rec["user"]
        self.send(200, {"access_token": tok, "token_type": "Bearer", "expires_in": 600})


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 19093
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
