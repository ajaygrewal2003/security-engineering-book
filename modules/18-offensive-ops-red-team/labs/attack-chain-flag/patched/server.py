#!/usr/bin/env python3
"""PATCHED app (same interface, localhost only, stdlib only).

Three independent fixes, each closing one link of the chain:

  1. Static serving is an ALLOWLIST of known public paths. /config.bak is not on
     it, so it 404s even though the file exists on disk. (No directory/backup is
     ever reachable just because it sits in the web root.)
  2. The admin token is gone from the shipped config entirely. There is no static
     bearer token to steal.
  3. The admin API requires a real authenticated SESSION (log in with a password,
     get a signed, expiring session cookie). A bearer token, stolen or not, is not
     accepted.

A legitimate admin still works: POST /login -> session cookie -> GET /admin/flag.
No command execution anywhere.

usage: server.py [PORT]        (default 21010, binds 127.0.0.1 only)
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sys
import time
from datetime import datetime, timezone
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

FLAG = "FLAG{backup_file_leaked_the_admin_token}"

# Shipped config -- note: NO admin token in it anymore.
CONFIG = {
    "service": "widgets-api",
    "env": "production",
    "db": {"host": "127.0.0.1", "port": 5432, "name": "widgets"},
    "feature_flags": {"new_ui": True},
}

# Admin credentials (synthetic). Password is PBKDF2-hashed, as it should be.
_ADMIN_USER = "admin"
_ADMIN_SALT = b"static-demo-salt"
_ADMIN_HASH = hashlib.pbkdf2_hmac("sha256", b"correct-horse-battery-staple", _ADMIN_SALT, 120_000)

# Server-side session signing key, random per boot.
_SESSION_KEY = secrets.token_bytes(32)
_SESSIONS: dict[str, float] = {}  # sid -> expiry epoch
_SESSION_TTL = 900  # 15 min

INDEX_HTML = (
    "<!doctype html><title>Widgets</title>"
    "<h1>Widgets API</h1><p>Public marketing page. Nothing to see here.</p>"
)
LOGIN_HTML = "<!doctype html><title>Login</title><form method=post><input name=username><input name=password type=password></form>"

# Only these paths are static. Anything else that isn't a real route -> 404.
STATIC_ALLOW = {
    "/": ("text/html", INDEX_HTML),
    "/index.html": ("text/html", INDEX_HTML),
    "/login": ("text/html", LOGIN_HTML),
}


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _mint_session() -> str:
    sid = secrets.token_urlsafe(24)
    sig = hmac.new(_SESSION_KEY, sid.encode(), hashlib.sha256).hexdigest()[:32]
    _SESSIONS[sid] = time.time() + _SESSION_TTL
    return f"{sid}.{sig}"


def _valid_session(cookie_val: str) -> bool:
    if not cookie_val or "." not in cookie_val:
        return False
    sid, sig = cookie_val.rsplit(".", 1)
    want = hmac.new(_SESSION_KEY, sid.encode(), hashlib.sha256).hexdigest()[:32]
    if not hmac.compare_digest(sig, want):
        return False
    exp = _SESSIONS.get(sid)
    return exp is not None and time.time() < exp


class Handler(BaseHTTPRequestHandler):
    server_version = "widgets/2.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _client_ip(self) -> str:
        xff = self.headers.get("X-Forwarded-For")
        return xff.split(",")[0].strip() if xff else self.client_address[0]

    def _access(self, status, session=None):
        path = os.environ.get("ACCESS_LOG")
        if not path:
            return
        rec = {"ts": now(), "src_ip": self._client_ip(), "method": self.command,
               "path": self.path, "status": status, "session": session,
               "user_agent": self.headers.get("User-Agent", "")}
        with open(path, "a") as fh:
            fh.write(json.dumps(rec) + "\n")

    def _send(self, status, body: bytes, ctype="application/json", session=None, extra=None):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or []):
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        self._access(status, session)

    def _json(self, status, obj, session=None, extra=None):
        self._send(status, json.dumps(obj).encode(), "application/json", session, extra)

    def _session_user(self):
        c = SimpleCookie(self.headers.get("Cookie", ""))
        if "sid" in c and _valid_session(c["sid"].value):
            return _ADMIN_USER
        return None

    def do_GET(self):
        raw = self.path.split("?", 1)[0]
        if raw in STATIC_ALLOW:
            ctype, text = STATIC_ALLOW[raw]
            self._send(200, text.encode(), ctype)
            return
        if raw == "/admin/flag":
            user = self._session_user()
            if user:
                self._json(200, {"flag": FLAG}, session=user)
            else:
                self._json(401, {"error": "login required"})
            return
        self._json(404, {"error": "not found"})

    def do_HEAD(self):
        self.do_GET()

    def do_POST(self):
        raw = self.path.split("?", 1)[0]
        if raw != "/login":
            self._json(404, {"error": "not found"})
            return
        n = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(n).decode() if n else ""
        form = {k: v[0] for k, v in parse_qs(body).items()}
        user, pw = form.get("username", ""), form.get("password", "")
        cand = hashlib.pbkdf2_hmac("sha256", pw.encode(), _ADMIN_SALT, 120_000)
        if user == _ADMIN_USER and hmac.compare_digest(cand, _ADMIN_HASH):
            cookie = _mint_session()
            self._json(200, {"ok": True}, session=user,
                       extra=[("Set-Cookie", f"sid={cookie}; HttpOnly; SameSite=Strict; Path=/")])
        else:
            self._json(401, {"error": "bad credentials"})


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 21010
    httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"[patched] listening on http://127.0.0.1:{port}", file=sys.stderr)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
