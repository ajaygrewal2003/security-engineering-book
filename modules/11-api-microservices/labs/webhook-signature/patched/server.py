#!/usr/bin/env python3
"""Lab 11.2 (PATCHED): a webhook receiver that verifies every delivery.

Order of checks (cheapest and most fundamental first):
  1. Signature header REQUIRED; parse t and every v1 entry, with sane bounds.
  2. |now - t| <= TOLERANCE (300 s). Bounds how long a captured delivery is useful.
  3. HMAC-SHA256 over the RAW bytes f"{t}." + body, compared with hmac.compare_digest
     against every active secret (current + previous during rotation).
  4. Only then parse JSON, and atomically claim the event id in a replay cache whose
     entries outlive the tolerance window. A duplicate gets 200 (so the provider stops
     retrying) but is NOT processed again.

Usage: python3 server.py <port>
"""
import hashlib
import hmac
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "support"))
from provider import CURRENT_SECRET, PREVIOUS_SECRET  # noqa: E402

# Active secrets, newest first. Rotation: add the new secret here, have the provider
# sign with both, then remove the old one once no deliveries use it.
SECRETS = [CURRENT_SECRET, PREVIOUS_SECRET]
TOLERANCE = 300                 # seconds
REPLAY_TTL = 2 * TOLERANCE      # must be >= the tolerance window (plus clock skew)
MAX_BODY = 64 * 1024

BALANCES = {}
LOCK = threading.Lock()


class ReplayCache:
    """In-memory stand-in for Redis `SET evt:<id> 1 NX EX <ttl>`.

    Production needs a SHARED store: an in-process dict is empty after a restart and
    differs on every replica, so a replay sent to another instance would succeed.
    """

    def __init__(self, ttl):
        self.ttl, self.seen, self.lock = ttl, {}, threading.Lock()

    def claim(self, key, now):
        with self.lock:
            for k in [k for k, exp in self.seen.items() if exp <= now]:   # lazy expiry
                del self.seen[k]
            if key in self.seen:
                return False
            self.seen[key] = now + self.ttl
            return True


REPLAY = ReplayCache(REPLAY_TTL)


def verify(headers, body, now):
    """Return None if the delivery is authentic and fresh, else an error string."""
    h = headers.get("Webhook-Signature")
    if not h or len(h) > 1024:
        return "missing signature"
    ts, sigs = None, []
    for part in h.split(","):
        k, _, v = part.strip().partition("=")
        if k == "t" and v.isdigit() and len(v) <= 12:
            ts = int(v)
        elif k == "v1" and len(v) == 64:
            sigs.append(v)
    if ts is None or not sigs:
        return "malformed signature header"
    if abs(now - ts) > TOLERANCE:
        return "timestamp outside tolerance"
    signed = f"{ts}.".encode() + body                    # the RAW bytes, never re-serialized JSON
    for secret in SECRETS:
        expected = hmac.new(secret, signed, hashlib.sha256).hexdigest()
        for s in sigs:
            if hmac.compare_digest(expected, s):
                return None
    return "bad signature"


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
        n = int(self.headers.get("Content-Length") or 0)
        if n > MAX_BODY:
            return self._send(413, {"error": "too large"})
        body = self.rfile.read(n)
        now = int(time.time())
        err = verify(self.headers, body, now)
        if err:
            return self._send(401, {"error": err})
        try:
            event = json.loads(body)
        except ValueError:
            return self._send(400, {"error": "bad JSON"})
        eid = event.get("id")
        if not isinstance(eid, str) or not eid:
            return self._send(400, {"error": "missing event id"})
        if not REPLAY.claim(eid, now):
            return self._send(200, {"status": "duplicate ignored", "id": eid})
        if event.get("type") == "payment.succeeded":
            d = event.get("data", {})
            with LOCK:
                BALANCES[d.get("account")] = BALANCES.get(d.get("account"), 0) + int(d.get("amount", 0))
        return self._send(200, {"status": "processed", "id": eid})


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 19202
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
