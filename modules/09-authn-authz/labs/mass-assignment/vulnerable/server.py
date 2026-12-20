#!/usr/bin/env python3
"""VULNERABLE user API: mass assignment.

Request JSON is copied wholesale into the user record on signup and on profile
update, so clients can set fields the UI never shows: is_admin, credits,
email_verified. (CWE-915; OWASP API3:2023 Broken Object Property Level Authorization.)

  POST  /signup   JSON {username, password, email}
  PATCH /me       JSON {email?, display_name?}     (Authorization: Bearer <token>)
  GET   /me
  GET   /admin    requires is_admin

Usage: python3 server.py <port>
"""
import json
import secrets
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

USERS = {}
TOKENS = {}



class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def body(self):
        try:
            return json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        except ValueError:
            return None

    def me(self):
        auth = self.headers.get("Authorization", "")
        name = TOKENS.get(auth[7:]) if auth.startswith("Bearer ") else None
        return USERS.get(name)

    @staticmethod
    def public(u):
        return {k: v for k, v in u.items() if k != "password"}

    def do_POST(self):
        if self.path != "/signup":
            return self.send(404, {"error": "not found"})
        data = self.body() or {}
        user = {"is_admin": False, "credits": 0, "email_verified": False}
        user.update(data)                                   # BUG: client controls every field
        if not user.get("username") or user["username"] in USERS:
            return self.send(400, {"error": "bad username"})
        USERS[user["username"]] = user
        tok = secrets.token_urlsafe(16)
        TOKENS[tok] = user["username"]
        self.send(201, {"token": tok, "user": self.public(user)})

    def do_PATCH(self):
        if self.path != "/me":
            return self.send(404, {"error": "not found"})
        u = self.me()
        if not u:
            return self.send(401, {"error": "login required"})
        data = self.body() or {}
        for k, v in data.items():                           # BUG: same thing, on update
            if k != "username":
                u[k] = v
        self.send(200, self.public(u))

    def do_GET(self):
        u = self.me()
        if not u:
            return self.send(401, {"error": "login required"})
        if self.path == "/me":
            return self.send(200, self.public(u))
        if self.path == "/admin":
            if u.get("is_admin") is not True:
                return self.send(403, {"error": "admins only"})
            return self.send(200, {"secret": "FLAG{bind_only_what_you_mean}"})
        self.send(404, {"error": "not found"})


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 19094
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
