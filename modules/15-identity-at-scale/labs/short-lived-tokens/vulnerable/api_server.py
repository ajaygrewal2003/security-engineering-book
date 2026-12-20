#!/usr/bin/env python3
"""
VULNERABLE internal API. Every internal service shares ONE static API key:
  Authorization: Bearer <API_KEY>
The key never expires, is not tied to a caller or audience, and was committed to git once.

Usage: API_KEY=... api_server.py <port> <service-name>
  GET /data -> {"service": ..., "data": ...}
"""
import hmac
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

API_KEY = os.environ["API_KEY"]
SERVICE = sys.argv[2] if len(sys.argv) > 2 else "billing-api"
DATA = {"billing-api": "card-on-file for 18,204 customers", "reports-api": "Q3 revenue: $12.4M"}


class H(BaseHTTPRequestHandler):
    def do_GET(self):
        auth = self.headers.get("Authorization", "")
        tok = auth[7:] if auth.startswith("Bearer ") else ""
        if self.path != "/data" or not hmac.compare_digest(tok, API_KEY):
            return self._out(401, {"error": "unauthorized"})
        self._out(200, {"service": SERVICE, "data": DATA.get(SERVICE)})

    def _out(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
