#!/usr/bin/env python3
"""PATCHED network diagnostics endpoint: GET /ping?host=<host>

Fixes, in order of importance:
  1. No shell. subprocess gets an argv *list*; execve() receives `host` as one
     argument. No shell exists to interpret ; | $( ) etc.
  2. Strict input validation: an IP address (via `ipaddress`) or an RFC 1123
     hostname. This also blocks *argument* injection (values starting with
     '-', which ping would treat as options such as -f or -s).
  3. `--` end-of-options marker as a second guard against argument injection.
  4. Fixed, small option set; a timeout.

Same interface as vulnerable/server.py.
"""
import ipaddress
import re
import shutil
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$")


def valid_target(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return bool(HOSTNAME_RE.fullmatch(host))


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
        if not valid_target(host):
            return self.send(400, "invalid host")
        ping = shutil.which("ping")
        if not ping:
            return self.send(503, "ping is not installed on this server")
        argv = [ping, "-c", "1", "-W", "1", "--", host]
        try:
            p = subprocess.run(argv, shell=False, capture_output=True, text=True, timeout=10)
        except subprocess.TimeoutExpired:
            return self.send(504, "timeout")
        self.send(200, p.stdout + p.stderr)


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 19072
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
