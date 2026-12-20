#!/usr/bin/env python3
"""VULNERABLE network diagnostics endpoint: GET /ping?host=<host>

The host string is pasted into a shell command line. /bin/sh then parses it,
so shell metacharacters ( ; | & $( ) ` newline ) in `host` become code.

Usage: python3 server.py <port>
"""
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, text):
        body = text.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != "/ping":
            return self.send(404, "not found")
        host = parse_qs(u.query).get("host", [""])[0]
        # BUG: shell=True + string interpolation = OS command injection.
        cmd = f"ping -c 1 -W 1 {host}"
        p = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=10)
        self.send(200, f"$ {cmd}\n{p.stdout}{p.stderr}")


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 19072
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
