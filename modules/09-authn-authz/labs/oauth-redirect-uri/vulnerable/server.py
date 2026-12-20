#!/usr/bin/env python3
"""VULNERABLE OAuth 2.0 authorization server (authorization code grant).

  GET  /authorize?response_type=code&client_id=&redirect_uri=&state=[&code_challenge=&code_challenge_method=S256]
         The user is already signed in to the AS (cookie "as_session").
         -> 302 to redirect_uri?code=...&state=...
  POST /token     form: grant_type=authorization_code, code, redirect_uri, client_id[, code_verifier]
         -> {"access_token": ...}
  GET  /userinfo  Authorization: Bearer <access_token> -> the user's profile

Bugs:
  * redirect_uri is validated with a string *prefix* match against the
    registered value. "https://client.example.com" is a prefix of
    "https://client.example.com.attacker.test/steal".
  * PKCE is optional for this public client, so a stolen code is redeemable.

Usage: python3 server.py <port>
"""
import base64
import hashlib
import json
import secrets
import sys
import time
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlsplit

CLIENTS = {"webapp": {"redirect_uris": ["https://client.example.com"], "public": True}}
AS_SESSIONS = {"victim-session-cookie": "victim"}       # the victim is signed in to the AS
PROFILES = {"victim": {"sub": "victim", "email": "victim@corp.example", "name": "Vic Tim"}}
CODES, TOKENS = {}, {}


def redirect_uri_ok(client, uri):
    return any(uri.startswith(r) for r in client["redirect_uris"])   # BUG: prefix match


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
            if not client or q.get("response_type") != "code":
                return self.send(400, {"error": "invalid_request"})
            if not redirect_uri_ok(client, q.get("redirect_uri", "")):
                return self.send(400, {"error": "invalid redirect_uri"})
            c = SimpleCookie(self.headers.get("Cookie", ""))
            user = AS_SESSIONS.get(c["as_session"].value) if "as_session" in c else None
            if not user:
                return self.send(401, {"error": "login_required"})
            code = secrets.token_urlsafe(16)
            CODES[code] = {"user": user, "client_id": q["client_id"], "redirect_uri": q["redirect_uri"],
                           "challenge": q.get("code_challenge"), "exp": time.time() + 600}
            loc = q["redirect_uri"] + ("&" if "?" in q["redirect_uri"] else "?") + urlencode(
                {"code": code, "state": q.get("state", "")})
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
        rec = CODES.get(f.get("code"))
        if not rec or rec["exp"] < time.time() or rec["client_id"] != f.get("client_id") \
                or rec["redirect_uri"] != f.get("redirect_uri"):
            return self.send(400, {"error": "invalid_grant"})
        if rec["challenge"]:                                     # BUG: PKCE only if the client opted in
            v = f.get("code_verifier", "")
            calc = base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()
            if calc != rec["challenge"]:
                return self.send(400, {"error": "invalid_grant"})
        tok = secrets.token_urlsafe(24)
        TOKENS[tok] = rec["user"]
        self.send(200, {"access_token": tok, "token_type": "Bearer", "expires_in": 3600})


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 19093
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
