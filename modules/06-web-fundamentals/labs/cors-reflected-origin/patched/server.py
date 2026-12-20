#!/usr/bin/env python3
"""PATCHED account API for the CORS lab.

Fixes:
  1. Exact-match allowlist of origins (scheme + host + port, byte-for-byte).
     No regex, no suffix/prefix matching, never the literal "null".
  2. `Vary: Origin` on every response whose CORS headers depend on Origin,
     so shared caches never serve alice-allowed headers to someone else.
  3. Preflight only grants the specific methods/headers the API needs.

Same interface as vulnerable/server.py.
"""
import json
import secrets
import sys
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ALLOWED_ORIGINS = frozenset({"https://app.bank.example"})
ALLOWED_METHODS = "GET, POST"
ALLOWED_HEADERS = "Content-Type"

USERS = {
    "alice": {
        "password": "alice-pw",
        "email": "alice@bank.example",
        "api_key": "sk_live_alice_7f3c9a1e",
    }
}
SESSIONS = {}


class Handler(BaseHTTPRequestHandler):
    server_version = "AccountAPI/1.1"

    def log_message(self, fmt, *args):
        pass

    def add_cors_headers(self):
        # Always vary on Origin: the response differs depending on it.
        self.send_header("Vary", "Origin")
        origin = self.headers.get("Origin")
        if origin is not None and origin in ALLOWED_ORIGINS:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        # Otherwise: send *no* ACAO header. The browser then blocks the read.

    def do_OPTIONS(self):
        origin = self.headers.get("Origin")
        if origin not in ALLOWED_ORIGINS:
            self.send_response(403)
            self.send_header("Vary", "Origin")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(204)
        self.add_cors_headers()
        self.send_header("Access-Control-Allow-Methods", ALLOWED_METHODS)
        self.send_header("Access-Control-Allow-Headers", ALLOWED_HEADERS)
        self.send_header("Access-Control-Max-Age", "600")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def current_user(self):
        cookie = SimpleCookie(self.headers.get("Cookie", ""))
        tok = cookie.get("session")
        return SESSIONS.get(tok.value) if tok else None

    def send_json(self, code, obj, extra_headers=()):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in extra_headers:
            self.send_header(k, v)
        self.add_cors_headers()
        self.end_headers()
        self.wfile.write(body)

    def read_json(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        try:
            return json.loads(self.rfile.read(n) or b"{}")
        except ValueError:
            return {}

    def do_POST(self):
        if self.path == "/login":
            data = self.read_json()
            u = USERS.get(data.get("username", ""))
            if not u or not secrets.compare_digest(u["password"], data.get("password", "")):
                return self.send_json(401, {"error": "bad credentials"})
            tok = secrets.token_urlsafe(24)
            SESSIONS[tok] = data["username"]
            # Kept SameSite=None on purpose so the lab proves the *CORS* fix is
            # what stops the attack. In real life prefer Lax unless you need
            # cross-site credentialed requests.
            cookie = f"session={tok}; Path=/; HttpOnly; Secure; SameSite=None"
            return self.send_json(200, {"ok": True}, [("Set-Cookie", cookie)])
        self.send_json(404, {"error": "not found"})

    def do_GET(self):
        if self.path == "/api/account":
            user = self.current_user()
            if not user:
                return self.send_json(401, {"error": "login required"})
            u = USERS[user]
            return self.send_json(200, {"user": user, "email": u["email"], "api_key": u["api_key"]})
        self.send_json(404, {"error": "not found"})


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 19061
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
