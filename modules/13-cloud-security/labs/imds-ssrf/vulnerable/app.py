#!/usr/bin/env python3
"""
"Webhook tester" web app running on an EC2 instance (in a container).

  GET /fetch?url=<url>[&method=GET|PUT|POST][&header=Name:Value ...]

It fetches the URL server-side and returns the body - a textbook SSRF. Letting
the user choose the method and headers is common in webhook testers, API
consoles and "import from URL" features, and it matters for IMDSv2 (see LAB.md).

Network simulation: the app runs in a container behind a bridge, so every packet
it sends is one extra hop away from the host. We model that with SIM_HOPS
(default 2) which the "network" stamps on outbound requests as X-Sim-Hops.

Usage: app.py <port>
"""
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SIM_HOPS = os.environ.get("SIM_HOPS", "2")


class H(BaseHTTPRequestHandler):
    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        if u.path != "/fetch":
            return self._out(200, b"webhook tester: /fetch?url=...\n")
        q = urllib.parse.parse_qs(u.query)
        url = q.get("url", [""])[0]
        method = q.get("method", ["GET"])[0].upper()
        headers = {"X-Sim-Hops": SIM_HOPS}
        for h in q.get("header", []):
            k, _, v = h.partition(":")
            headers[k.strip()] = v.strip()
        try:
            data = b"" if method in ("PUT", "POST") else None
            req = urllib.request.Request(url, data=data, method=method, headers=headers)
            with urllib.request.urlopen(req, timeout=3) as r:          # VULN: any URL, follows redirects
                return self._out(200, r.read())
        except urllib.error.HTTPError as e:
            return self._out(502, f"upstream returned {e.code}\n".encode())
        except Exception as e:  # noqa: BLE001
            return self._out(502, f"fetch failed: {e!r}\n".encode())

    def _out(self, code, body):
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *a):
        sys.stderr.write("[app] " + (fmt % a) + "\n")


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 20132
    ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
