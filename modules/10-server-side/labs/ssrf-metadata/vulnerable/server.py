#!/usr/bin/env python3
"""VULNERABLE "fetch a URL for me" service (link previews, webhooks, image import...).

  GET /fetch?url=<url>  -> the body of <url>

Defense attempted: a blocklist of *strings* for the hostname. Problems:
  * many spellings of the same IP: 127.1, 2130706433, 0x7f000001, 0177.0.0.1, [::ffff:127.0.0.1]
  * hostnames that RESOLVE to internal IPs are not checked at all (DNS)
  * urllib follows redirects, and the redirect target is never checked

Usage: python3 server.py <port>
"""
import os
import sys
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "support"))
import labdns  # noqa: E402,F401  (simulated DNS environment)

BLOCKLIST = {"localhost", "127.0.0.1", "0.0.0.0", "169.254.169.254", "metadata.google.internal", "::1"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, text):
        b = text.encode(errors="replace")
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != "/fetch":
            return self.send(404, "not found")
        url = parse_qs(u.query).get("url", [""])[0]
        host = (urlsplit(url).hostname or "").lower()
        if host in BLOCKLIST:                                   # BUG: string blocklist
            return self.send(403, f"blocked host {host}")
        try:
            with urllib.request.urlopen(url, timeout=5) as r:   # BUG: follows redirects
                return self.send(200, r.read(65536).decode(errors="replace"))
        except (urllib.error.URLError, ValueError, OSError) as e:
            return self.send(502, f"fetch failed: {e}")


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 19101
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
