#!/usr/bin/env python3
"""PATCHED user API.

Fix: explicit input schemas (DTOs) per operation. Each operation accepts only an
allowlist of writable fields, validates their types, and rejects unknown
fields with 400 (rejecting, rather than silently dropping, makes probing visible
and catches client bugs). Server-owned fields (is_admin, credits,
email_verified, id) are never read from the request.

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
SIGNUP_FIELDS = {"username": str, "password": str, "email": str}
PROFILE_FIELDS = {"email": str, "display_name": str}


def validate(body, schema, required=()):
    if not isinstance(body, dict):
        return None, "body must be an object"
    unknown = set(body) - set(schema)
    if unknown:
        return None, f"unknown fields: {sorted(unknown)}"
    for k, v in body.items():
        if not isinstance(v, schema[k]) or len(v) > 200:
            return None, f"invalid {k}"
    missing = [k for k in required if k not in body]
    if missing:
        return None, f"missing: {missing}"
    return body, None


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
        data, err = validate(self.body(), SIGNUP_FIELDS, required=("username", "password", "email"))
        if err:
            return self.send(400, {"error": err})
        if not data["username"].strip():                       # "" and "   " are not usernames
            return self.send(400, {"error": "username must not be empty"})
        user = {"username": data["username"], "password": data["password"], "email": data["email"],
                "is_admin": False, "credits": 0, "email_verified": False}   # server-owned fields set here only
        if user["username"] in USERS:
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
        data, err = validate(self.body(), PROFILE_FIELDS)
        if err:
            return self.send(400, {"error": err})
        u.update(data)                                      # only allowlisted keys can be present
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
