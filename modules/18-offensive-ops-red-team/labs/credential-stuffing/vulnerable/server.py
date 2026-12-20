#!/usr/bin/env python3
"""VULNERABLE login endpoint (localhost only, stdlib only).

A plain username/password login with NO rate limiting, NO lockout, and NO check
of the stored password against a known-breached corpus. That is all an attacker
needs to replay a stolen "combo list" (credential stuffing) as fast as the
network allows until one reused password lands.

Routes:
  POST /login     form username=&password=  -> 200 {"ok":true} | 401 {"error":...}
  POST /register  form username=&password=  -> 201 | 409 (always allowed here)

No command execution. Users and the breach list are synthetic.

usage: server.py [PORT]        (default 21020, binds 127.0.0.1 only)
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

SALT = b"demo-salt-not-secret"


def _h(pw: str) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), SALT, 50_000)


# Synthetic user store: email -> pbkdf2 hash. victim reused a breached password;
# alice has a strong unique one.
USERS = {
    "victim@example.com": _h("hunter2-breached"),
    "alice@example.com": _h("T6!vq9_xZr2wPmK"),
}


class Handler(BaseHTTPRequestHandler):
    server_version = "auth/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _json(self, status, obj):
        body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _form(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(n).decode() if n else ""
        return {k: v[0] for k, v in parse_qs(body).items()}

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        form = self._form()
        user, pw = form.get("username", ""), form.get("password", "")
        if path == "/register":
            if user in USERS:
                self._json(409, {"error": "exists"})
            else:
                USERS[user] = _h(pw)  # no breach check: a breached pw is accepted
                self._json(201, {"ok": True})
            return
        if path == "/login":
            stored = USERS.get(user)
            if stored is not None and hmac.compare_digest(_h(pw), stored):
                # no throttle, no breach check: a correct guess always wins
                self._json(200, {"ok": True, "session": "sess-" + hashlib.sha256(user.encode()).hexdigest()[:16]})
            else:
                self._json(401, {"error": "invalid credentials"})
            return
        self._json(404, {"error": "not found"})


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 21020
    httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"[vulnerable] listening on http://127.0.0.1:{port}", file=sys.stderr)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
