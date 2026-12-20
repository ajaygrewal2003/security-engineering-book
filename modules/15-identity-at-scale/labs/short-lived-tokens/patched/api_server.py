#!/usr/bin/env python3
"""
PATCHED internal API: accepts ONLY short-lived signed tokens whose aud == this service.
The old static key is revoked (simply no longer accepted). Same /data interface.

Env: SIGNING_KEY (hex), SIGNING_KID
Usage: api_server.py <port> <service-name>
"""
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from tokens import InvalidToken, verify  # noqa: E402

KEYS = {os.environ.get("SIGNING_KID", "k1"): bytes.fromhex(os.environ["SIGNING_KEY"])}
SERVICE = sys.argv[2] if len(sys.argv) > 2 else "billing-api"
DATA = {"billing-api": "card-on-file for 18,204 customers", "reports-api": "Q3 revenue: $12.4M"}


class H(BaseHTTPRequestHandler):
    def do_GET(self):
        auth = self.headers.get("Authorization", "")
        if self.path != "/data" or not auth.startswith("Bearer "):
            return self._out(401, {"error": "unauthorized"})
        try:
            claims = verify(auth[7:], KEYS, audience=SERVICE)
        except InvalidToken as e:
            return self._out(401, {"error": f"invalid token: {e}"})
        self._out(200, {"service": SERVICE, "caller": claims["sub"], "data": DATA.get(SERVICE)})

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
