#!/usr/bin/env python3
"""PATCHED login endpoint (same interface, localhost only, stdlib only).

Three defenses against credential stuffing, layered:

  1. Per-IP throttle with exponential backoff. After THRESHOLD failures from one
     IP, each further attempt is rejected with 429 + Retry-After, and the lockout
     doubles each time. A single source cannot spray a combo list.
  2. Per-account throttle (same mechanism keyed by username) to blunt targeted
     brute force spread across IPs.
  3. Breached-password check at registration AND login. Registration refuses a
     password on the corpus. Login: if the password is correct but known-breached,
     authentication is refused with 403 "password reset required" (NIST 800-63B
     compromised-credential screening) -- so even a correct stuffed guess yields
     no session.

A legitimate user with a strong, non-breached password still logs in fine. No
command execution. Users and the breach corpus are synthetic.

usage: server.py [PORT]        (default 21020, binds 127.0.0.1 only)
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock
from urllib.parse import parse_qs

SALT = b"demo-salt-not-secret"
THRESHOLD = 5            # free attempts before backoff engages
BASE_BACKOFF = 2.0       # seconds, doubles each failure past the threshold
MAX_BACKOFF = 3600.0
WINDOW = 900.0           # failures older than this fall out of the count


def _h(pw: str) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), SALT, 50_000)


def _load_breached() -> set[str]:
    path = os.path.join(os.path.dirname(__file__), "..", "data", "breached_passwords.txt")
    out = set()
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if line and not line.startswith("#"):
                out.add(line.lower())
    return out


BREACHED = _load_breached()
USERS = {
    "victim@example.com": _h("hunter2-breached"),   # reused a breached password
    "alice@example.com": _h("T6!vq9_xZr2wPmK"),     # strong, unique
}

_lock = Lock()
# key -> {"fails": [timestamps], "locked_until": epoch}
_state_ip: dict[str, dict] = {}
_state_acct: dict[str, dict] = {}


def _check_locked(table, key) -> float:
    """Return seconds remaining if locked, else 0."""
    st = table.get(key)
    if not st:
        return 0.0
    rem = st.get("locked_until", 0) - time.time()
    return rem if rem > 0 else 0.0


def _record_fail(table, key):
    now = time.time()
    st = table.setdefault(key, {"fails": [], "locked_until": 0.0})
    st["fails"] = [t for t in st["fails"] if now - t < WINDOW] + [now]
    over = len(st["fails"]) - THRESHOLD
    if over >= 0:
        backoff = min(MAX_BACKOFF, BASE_BACKOFF * (2 ** over))
        st["locked_until"] = now + backoff


def _record_success(table, key):
    table.pop(key, None)


class Handler(BaseHTTPRequestHandler):
    server_version = "auth/2.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _client_ip(self) -> str:
        xff = self.headers.get("X-Forwarded-For")
        return xff.split(",")[0].strip() if xff else self.client_address[0]

    def _json(self, status, obj, extra=None):
        body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or []):
            self.send_header(k, v)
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
        ip = self._client_ip()

        if path == "/register":
            if pw.lower() in BREACHED:
                self._json(422, {"error": "password appears in a breach corpus; choose another"})
            elif user in USERS:
                self._json(409, {"error": "exists"})
            else:
                USERS[user] = _h(pw)
                self._json(201, {"ok": True})
            return

        if path == "/login":
            with _lock:
                rem = max(_check_locked(_state_ip, ip), _check_locked(_state_acct, user))
                if rem > 0:
                    self._json(429, {"error": "too many attempts", "retry_after": round(rem, 1)},
                               extra=[("Retry-After", str(int(rem) + 1))])
                    return
            stored = USERS.get(user)
            ok = stored is not None and hmac.compare_digest(_h(pw), stored)
            if ok and pw.lower() in BREACHED:
                # correct, but the credential is known-compromised: no session.
                with _lock:
                    _record_fail(_state_ip, ip)       # still counts as abuse pressure
                    _record_fail(_state_acct, user)
                self._json(403, {"error": "password reset required (compromised credential)"})
                return
            if ok:
                with _lock:
                    _record_success(_state_ip, ip)
                    _record_success(_state_acct, user)
                self._json(200, {"ok": True, "session": "sess-" + hashlib.sha256(user.encode()).hexdigest()[:16]})
                return
            with _lock:
                _record_fail(_state_ip, ip)
                _record_fail(_state_acct, user)
            self._json(401, {"error": "invalid credentials"})
            return
        self._json(404, {"error": "not found"})


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 21020
    httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"[patched] listening on http://127.0.0.1:{port}", file=sys.stderr)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
