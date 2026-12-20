#!/usr/bin/env python3
"""VULNERABLE bank: classic CSRF.

  POST /login     form: user, password      -> session cookie
  GET  /balance                              -> JSON balance of the logged-in user
  GET  /transfer                             -> HTML transfer form
  POST /transfer  form: to, amount           -> moves money

Bugs:
  * The only proof of intent is the cookie, which the browser attaches
    automatically, including to requests initiated by other sites.
  * Cookie is SameSite=None (set that way "so the embedded widget works").
  * No CSRF token, no Origin / Sec-Fetch-Site check.

Usage: python3 server.py <port>
"""
import json
import secrets
import sys
import threading
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

USERS = {"victim": "victim-pw", "mallory": "mallory-pw"}
BALANCES = {"victim": 1000, "mallory": 0}
SESSIONS = {}
LOCK = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def user(self):
        c = SimpleCookie(self.headers.get("Cookie", ""))
        return SESSIONS.get(c["session"].value) if "session" in c else None

    def form(self):
        n = int(self.headers.get("Content-Length", 0))
        return {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode()).items()}

    def send(self, code, body, ctype="text/html; charset=utf-8", headers=()):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        u = self.user()
        if self.path == "/balance":
            if not u:
                return self.send(401, "{}", "application/json")
            return self.send(200, json.dumps({"user": u, "balance": BALANCES[u]}), "application/json")
        if self.path == "/transfer":
            if not u:
                return self.send(401, "login first")
            return self.send(200, '<form method="post" action="/transfer">'
                                  '<input name="to"><input name="amount"><button>Send</button></form>')
        self.send(404, "not found")

    def do_POST(self):
        if self.path == "/login":
            f = self.form()
            if USERS.get(f.get("user")) == f.get("password"):
                tok = secrets.token_hex(16)
                SESSIONS[tok] = f["user"]
                return self.send(200, "ok", headers=[("Set-Cookie", f"session={tok}; Path=/; HttpOnly; Secure; SameSite=None")])
            return self.send(401, "bad login")
        if self.path == "/transfer":
            u = self.user()
            if not u:
                return self.send(401, "login first")
            f = self.form()                     # BUG: no token, no origin check
            to, amount = f.get("to"), int(f.get("amount", "0"))
            with LOCK:
                if to not in BALANCES or amount <= 0 or BALANCES[u] < amount:
                    return self.send(400, "invalid transfer")
                BALANCES[u] -= amount
                BALANCES[to] += amount
            return self.send(200, f"sent {amount} to {to}")
        self.send(404, "not found")


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 19082
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
