#!/usr/bin/env python3
"""
PATCHED internal API: accepts ONLY short-lived signed tokens whose aud == this service.
The old static key is revoked (simply no longer accepted). Same /data interface.

Verification keys (the token's `kid` header picks one):
  VERIFY_KEYS="k1:<hex>,k2:<hex>"   every key this API currently accepts. Key rotation is a
                                    config change: add the new key, switch the token service
                                    to it, and drop the old one after max TTL + clock skew.
  If VERIFY_KEYS is unset, falls back to the single key SIGNING_KID / SIGNING_KEY.

Usage: api_server.py <port> <service-name>
"""
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from tokens import InvalidToken, verify  # noqa: E402


def load_keys(env=os.environ) -> dict:
    """Parse VERIFY_KEYS ("kid:hex,kid:hex"), else SIGNING_KID/SIGNING_KEY. Refuse to start on bad config."""
    spec = env.get("VERIFY_KEYS", "").strip()
    if not spec:
        return {env.get("SIGNING_KID", "k1"): bytes.fromhex(env["SIGNING_KEY"])}
    keys = {}
    for item in spec.split(","):
        kid, sep, hexkey = item.strip().partition(":")
        if not sep or not kid or kid in keys:
            raise SystemExit(f"VERIFY_KEYS: bad or duplicate entry for kid {kid!r} (want kid:hex,kid:hex)")
        try:
            key = bytes.fromhex(hexkey)
        except ValueError:
            raise SystemExit(f"VERIFY_KEYS: key for kid {kid!r} is not hex")
        if len(key) < 32:
            raise SystemExit(f"VERIFY_KEYS: key for kid {kid!r} is shorter than 32 bytes")
        keys[kid] = key
    return keys


KEYS = load_keys()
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
