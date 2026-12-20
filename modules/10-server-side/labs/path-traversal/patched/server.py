#!/usr/bin/env python3
"""PATCHED file download endpoint.

  GET /download?file=<name>   serves data/public/<name>

Fix: canonicalize, then check containment.
  full = os.path.realpath(os.path.join(BASE, name))   # resolves "..", ".", and symlinks
  require os.path.commonpath([BASE, full]) == BASE    # still inside the base directory
plus: reject absolute paths, NUL bytes and empty names; serve only regular files.
Even better in real apps: map an opaque id -> file (no user-supplied paths at all).

Usage: python3 server.py <port>
"""
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

BASE = os.path.realpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "public"))


def resolve(name):
    if not name or "\x00" in name or os.path.isabs(name) or name.startswith(("\\", "/")):
        return None
    full = os.path.realpath(os.path.join(BASE, name))
    if os.path.commonpath([BASE, full]) != BASE or not os.path.isfile(full):
        return None
    return full


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, data, ctype="text/plain; charset=utf-8"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != "/download":
            return self.send(404, b"not found")
        name = parse_qs(u.query).get("file", [""])[0]
        path = resolve(name)
        if path is None:
            return self.send(404, b"not found")
        try:
            with open(path, "rb") as f:
                return self.send(200, f.read(1 << 20))
        except OSError:
            return self.send(404, b"not found")


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 19104
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
