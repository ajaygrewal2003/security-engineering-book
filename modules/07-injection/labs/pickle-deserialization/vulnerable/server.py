#!/usr/bin/env python3
"""VULNERABLE preferences service.

The UI preferences are stored client-side in a cookie as base64(pickle(dict)).
GET /prefs reads the cookie and calls pickle.loads() on it.

pickle is not a data format: it is a small stack-machine program. The REDUCE
opcode calls any callable reachable by import path with attacker-chosen
arguments. Unpickling attacker bytes == running attacker code.

Routes
  GET /login  -> sets prefs cookie with defaults
  GET /prefs  -> "theme=<theme>"

Usage: python3 server.py <port>
"""
import base64
import pickle
import sys
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DEFAULTS = {"theme": "light", "lang": "en"}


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
            blob = base64.urlsafe_b64encode(pickle.dumps(DEFAULTS)).decode()
            return self.send(200, "logged in", f"prefs={blob}; Path=/; HttpOnly")
        if self.path == "/prefs":
            c = SimpleCookie(self.headers.get("Cookie", ""))
            if "prefs" not in c:
                return self.send(400, "no prefs")
            try:
                prefs = pickle.loads(base64.urlsafe_b64decode(c["prefs"].value))   # BUG: RCE
                return self.send(200, f"theme={prefs.get('theme')}")
            except Exception as e:  # noqa: BLE001
                return self.send(400, f"bad prefs: {type(e).__name__}")
        self.send(404, "not found")


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 19074
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
