#!/usr/bin/env python3
"""PATCHED preferences service.

Fixes:
  1. Data format: JSON, which can only produce dict/list/str/int/float/bool/None.
     Parsing JSON cannot call functions.
  2. Integrity: the cookie is `base64(json).base64(HMAC-SHA256(key, json))`.
     The server rejects anything it did not issue, *before* parsing it.
  3. Schema: only known keys with allowlisted values are used.

Same interface as vulnerable/server.py.
"""
import base64
import hashlib
import hmac
import json
import os
import sys
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

KEY = os.environ.get("PREFS_KEY", "").encode() or os.urandom(32)   # from a secret manager in prod
DEFAULTS = {"theme": "light", "lang": "en"}
ALLOWED = {"theme": {"light", "dark"}, "lang": {"en", "de", "fr"}}


def b64e(b):
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def b64d(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def sign(obj):
    raw = json.dumps(obj, separators=(",", ":"), sort_keys=True).encode()
    return b64e(raw) + "." + b64e(hmac.new(KEY, raw, hashlib.sha256).digest())


def verify(token):
    try:
        data_b64, sig_b64 = token.split(".", 1)
        raw = b64d(data_b64)
        if not hmac.compare_digest(b64d(sig_b64), hmac.new(KEY, raw, hashlib.sha256).digest()):
            return None
        obj = json.loads(raw)
    except (ValueError, TypeError):
        return None
    if not isinstance(obj, dict):
        return None
    return {k: v for k, v in obj.items() if k in ALLOWED and v in ALLOWED[k]}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, text, cookie=None):
        body = text.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/login":
            return self.send(200, "logged in", f"prefs={sign(DEFAULTS)}; Path=/; HttpOnly; Secure; SameSite=Lax")
        if self.path == "/prefs":
            c = SimpleCookie(self.headers.get("Cookie", ""))
            prefs = verify(c["prefs"].value) if "prefs" in c else None
            if prefs is None:
                return self.send(400, "bad prefs")
            return self.send(200, f"theme={prefs.get('theme', 'light')}")
        self.send(404, "not found")


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 19074
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
