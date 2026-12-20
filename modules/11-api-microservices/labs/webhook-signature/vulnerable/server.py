#!/usr/bin/env python3
"""Lab 11.2 (VULNERABLE): a webhook receiver for "payment.succeeded" events.

POST /webhook                 provider delivers an event; we credit the account
GET  /balance?account=acct_1  current balance

Bugs, all on purpose (each is common in real code):
  1. Verification only runs IF the signature header is present. No header -> trusted.
  2. The timestamp is part of the MAC but never compared with the clock, so a
     captured delivery stays valid forever.
  3. No replay cache / idempotency: the same event id is processed every time it arrives.
  4. Plain `!=` comparison of the MAC (timing side channel; minor next to 1-3).
Usage: python3 server.py <port>
"""
import hashlib
import hmac
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "support"))
from provider import CURRENT_SECRET as SECRET  # noqa: E402  (the receiver's copy of the shared secret)

BALANCES = {}
LOCK = threading.Lock()


def parse_sig_header(h):
    out = {}
    for part in h.split(","):
        k, _, v = part.strip().partition("=")
        out[k] = v
    return out


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlparse(self.path)
        if u.path != "/balance":
            return self._send(404, {"error": "not found"})
        acct = parse_qs(u.query).get("account", ["acct_1"])[0]
        with LOCK:
            return self._send(200, {"account": acct, "balance": BALANCES.get(acct, 0)})

    def do_POST(self):
        if self.path != "/webhook":
            return self._send(404, {"error": "not found"})
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        sig_header = self.headers.get("Webhook-Signature")
        if sig_header:                                            # BUG 1: optional verification
            parts = parse_sig_header(sig_header)
            signed = f"{parts.get('t', '')}.".encode() + body           # BUG 2: t never checked for freshness
            expected = hmac.new(SECRET, signed, hashlib.sha256).hexdigest()
            if parts.get("v1") != expected:                              # BUG 4: not constant-time
                return self._send(401, {"error": "bad signature"})
        try:
            event = json.loads(body)
        except ValueError:
            return self._send(400, {"error": "bad JSON"})
        if event.get("type") == "payment.succeeded":              # BUG 3: no replay/idempotency check
            d = event.get("data", {})
            with LOCK:
                BALANCES[d.get("account")] = BALANCES.get(d.get("account"), 0) + int(d.get("amount", 0))
        return self._send(200, {"status": "processed", "id": event.get("id")})


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 19202
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
