#!/usr/bin/env python3
"""VULNERABLE account API for the CORS lab.

The bug: the CORS layer reflects whatever Origin the browser sends back in
Access-Control-Allow-Origin *and* sets Access-Control-Allow-Credentials: true.
That tells the browser "any website may read this user's private data".

Usage: python3 server.py <port>      (binds 127.0.0.1 only)
"""
import json
import secrets
import sys
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

USERS = {
    "alice": {
        "password": "alice-pw",
        "email": "alice@bank.example",
        "api_key": "sk_live_alice_7f3c9a1e",
    }
}
SESSIONS = {}  # session token -> username


class Handler(BaseHTTPRequestHandler):
    server_version = "AccountAPI/1.0"

    def log_message(self, fmt, *args):  # keep test output quiet
        pass

    # ----- CORS (the vulnerable part) ------------------------------------
    def add_cors_headers(self):
        origin = self.headers.get("Origin")
        if origin:
            # BUG: "dynamic CORS" that trusts every caller. Often written as a
            # quick fix for "CORS error in the console" during development.
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")

    def do_OPTIONS(self):
        # Preflight: echo back whatever was asked for. Also a bug.
        self.send_response(204)
        self.add_cors_headers()
        req_headers = self.headers.get("Access-Control-Request-Headers")
        if req_headers:
            self.send_header("Access-Control-Allow-Headers", req_headers)
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE")
        self.send_header("Access-Control-Max-Age", "600")
        self.end_headers()

    # ----- helpers -------------------------------------------------------
    def current_user(self):
        cookie = SimpleCookie(self.headers.get("Cookie", ""))
        tok = cookie.get("session")
        return SESSIONS.get(tok.value) if tok else None

    def send_json(self, code, obj, extra_headers=()):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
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

    # ----- routes --------------------------------------------------------
    def do_POST(self):
        if self.path == "/login":
            data = self.read_json()
            u = USERS.get(data.get("username", ""))
            if not u or not secrets.compare_digest(u["password"], data.get("password", "")):
                return self.send_json(401, {"error": "bad credentials"})
            tok = secrets.token_urlsafe(24)
            SESSIONS[tok] = data["username"]
            # SameSite=None is required for cross-site credentialed fetches
            # (e.g. an embedded widget); it is common on APIs.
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
