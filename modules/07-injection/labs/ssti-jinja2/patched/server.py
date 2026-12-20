#!/usr/bin/env python3
"""PATCHED greeting service: GET /greet?name=<name>

Fix: the template source is a constant. User input is passed as *data* in the
render context, never concatenated into the template. Autoescaping is on, so
the value is also HTML-encoded (stops XSS, a separate bug).

Defense in depth: the environment is a SandboxedEnvironment. If a future
feature lets users author templates, attribute access to dunder methods such
as __class__, __globals__ and __subclasses__ raises SecurityError. A sandbox is
a mitigation with a history of escapes, not a substitute for the main fix.

Same interface as vulnerable/server.py.
"""
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from jinja2.sandbox import SandboxedEnvironment

env = SandboxedEnvironment(autoescape=True)
GREETING = env.from_string("<h1>Hello {{ name }}!</h1>")   # compiled once, constant source


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != "/greet":
            self.send_error(404)
            return
        name = parse_qs(u.query).get("name", ["world"])[0][:100]
        body = GREETING.render(name=name).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 19073
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
