#!/usr/bin/env python3
"""PATCHED bank: three independent CSRF defenses.

  1. Cookie: __Host-session; Secure; HttpOnly; SameSite=Lax
       -> browsers don't attach it to cross-site POSTs or subresource requests.
  2. Origin / Fetch Metadata check on every state-changing request:
       Origin, if present, must equal APP_ORIGIN exactly;
       Sec-Fetch-Site, if present, must be "same-origin".
       -> stops same-*site* attackers (sibling subdomains), which SameSite cannot.
  3. Synchronizer token: hidden form field = HMAC(server_key, session_id),
       compared in constant time.
       -> works even for old browsers that send neither Origin nor Sec-Fetch-*.

Same interface as vulnerable/server.py.
"""
import hashlib
import hmac
import json
import os
import secrets
import sys
import threading
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

APP_ORIGIN = os.environ.get("APP_ORIGIN", "https://app.bank.example")
CSRF_KEY = os.urandom(32)
COOKIE = "__Host-session"
USERS = {"victim": "victim-pw", "mallory": "mallory-pw"}
BALANCES = {"victim": 1000, "mallory": 0}
SESSIONS = {}
LOCK = threading.Lock()


def csrf_token(session_id):
    return hmac.new(CSRF_KEY, session_id.encode(), hashlib.sha256).hexdigest()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def session(self):
        c = SimpleCookie(self.headers.get("Cookie", ""))
        if COOKIE in c and c[COOKIE].value in SESSIONS:
            return c[COOKIE].value, SESSIONS[c[COOKIE].value]
        return None, None

    def form(self):
        n = int(self.headers.get("Content-Length", 0))
        return {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode()).items()}

    def send(self, code, body, ctype="text/html; charset=utf-8", headers=()):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "no-store")
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    def origin_ok(self):
        origin = self.headers.get("Origin")
        if origin is not None and origin != APP_ORIGIN:
            return False, f"Origin {origin!r} not allowed"
        site = self.headers.get("Sec-Fetch-Site")
        if site is not None and site != "same-origin":
            return False, f"Sec-Fetch-Site={site}"
        return True, "ok"

    def do_GET(self):
        sid, u = self.session()
        if self.path == "/balance":
            if not u:
                return self.send(401, "{}", "application/json")
            return self.send(200, json.dumps({"user": u, "balance": BALANCES[u]}), "application/json")
        if self.path == "/transfer":
            if not u:
                return self.send(401, "login first")
            return self.send(200, '<form method="post" action="/transfer">'
                                  f'<input type="hidden" name="csrf_token" value="{csrf_token(sid)}">'
                                  '<input name="to"><input name="amount"><button>Send</button></form>')
        self.send(404, "not found")

    def do_POST(self):
        if self.path == "/login":
            ok, why = self.origin_ok()          # login CSRF is a thing too
            if not ok:
                return self.send(403, why)
            f = self.form()
            if hmac.compare_digest(USERS.get(f.get("user"), "\x00"), f.get("password", "")):
                tok = secrets.token_hex(16)
                SESSIONS[tok] = f["user"]
                return self.send(200, "ok", headers=[("Set-Cookie", f"{COOKIE}={tok}; Path=/; Secure; HttpOnly; SameSite=Lax")])
            return self.send(401, "bad login")
        if self.path == "/transfer":
            sid, u = self.session()
            if not u:
                return self.send(401, "login first")
            ok, why = self.origin_ok()
            if not ok:
                return self.send(403, f"CSRF check failed: {why}")
            f = self.form()
            if not hmac.compare_digest(f.get("csrf_token", ""), csrf_token(sid)):
                return self.send(403, "CSRF check failed: bad token")
            try:
                to, amount = f.get("to"), int(f.get("amount", "0"))
            except ValueError:
                return self.send(400, "invalid transfer")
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
