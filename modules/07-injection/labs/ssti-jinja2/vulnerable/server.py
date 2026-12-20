#!/usr/bin/env python3
"""VULNERABLE greeting service: GET /greet?name=<name>

The developer wanted a personalised template and concatenated user input into
the template *source*. Jinja2 then compiles the attacker's text as template
code: {{ ... }} expressions run in Python.

Usage: python3 server.py <port>    (needs jinja2; test.sh creates a venv)
"""
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from jinja2 import Environment

env = Environment()  # no autoescape, no sandbox


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != "/greet":
            self.send_error(404)
            return
        name = parse_qs(u.query).get("name", ["world"])[0]
        # BUG: user input becomes part of the template source code.
        template = env.from_string("<h1>Hello " + name + "!</h1>")
        try:
            body = template.render().encode()
            code = 200
        except Exception as e:  # noqa: BLE001
            body, code = f"template error: {e}".encode(), 500
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 19073
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
