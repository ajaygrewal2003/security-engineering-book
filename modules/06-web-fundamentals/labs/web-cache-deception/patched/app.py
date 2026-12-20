#!/usr/bin/env python3
"""PATCHED origin application for the web cache deception lab.

Fix 1: exact routing. /account/foo.css is a 404, not the account page.
Fix 2: every authenticated / personalised response says
       `Cache-Control: no-store, private`, and static files say
       `Cache-Control: public, max-age=3600`. The origin, not the CDN, decides.

Usage: python3 app.py <port>
"""
import secrets
import sys
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

USERS = {"victim": {"password": "hunter2", "api_key": "AKIA-VICTIM-SECRET-0042"}}
SESSIONS = {}
CSS = b"body { font-family: sans-serif; }\n"
PRIVATE = ("Cache-Control", "no-store, private")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def user(self):
        c = SimpleCookie(self.headers.get("Cookie", ""))
        return SESSIONS.get(c["session"].value) if "session" in c else None

    def send(self, code, body, ctype="text/html; charset=utf-8", headers=(PRIVATE,)):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.path == "/login":
            n = int(self.headers.get("Content-Length", 0))
            form = dict(p.split("=", 1) for p in self.rfile.read(n).decode().split("&") if "=" in p)
            u = USERS.get(form.get("user"))
            if u and secrets.compare_digest(u["password"], form.get("password", "")):
                tok = secrets.token_hex(16)
                SESSIONS[tok] = form["user"]
                return self.send(200, b"ok", headers=[PRIVATE, ("Set-Cookie", f"session={tok}; Path=/; HttpOnly; SameSite=Lax")])
            return self.send(401, b"bad login")
        self.send(404, b"not found")

    def do_GET(self):
        route = self.path.split("?", 1)[0]
        if route == "/static/style.css":
            return self.send(200, CSS, "text/css", headers=[("Cache-Control", "public, max-age=3600")])
        if route == "/account":                     # exact match only
            u = self.user()
            if not u:
                return self.send(302, b"", headers=[PRIVATE, ("Location", "/login")])
            body = (f"<html><body><h1>Account: {u}</h1>"
                    f"<p>API key: {USERS[u]['api_key']}</p></body></html>").encode()
            return self.send(200, body)             # PRIVATE header by default
        self.send(404, b"not found")


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 19062
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
