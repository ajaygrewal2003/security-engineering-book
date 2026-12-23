"""
Lab 24.3 (PATCHED): make extraction expensive and visible.

 1. Label-only output (no probability). This defeats equation-solving: the
    attacker can no longer recover the logit w.x+b from a single query.
 2. Per-key query budget (rate limit): QUOTA queries per key per WINDOW (one
    day), in fixed windows aligned to the clock: the count resets when a new day
    starts. The clock is injectable (CLOCK, or audit(..., now=...)) so tests can
    move time forward without waiting a day.
 3. Query auditing per key. A query is SUSPICIOUS if it is
      * out-of-distribution: ||x|| far beyond what real customers send, or
      * a near-duplicate: within NEAR of an earlier query (the signature of
        boundary search / line search),
    and a key with >= MAX_SUSPICIOUS suspicious queries is blocked and flagged.
    History used for the near-duplicate check is kept for one window, so memory
    per key is bounded by QUOTA entries. Blocking is NOT reset by a new day: a
    suspended key stays suspended until a human reviews it.
 4. Input validation (finite numbers, right dimension).
These raise the cost; they don't make extraction impossible (see LAB.md).
"""
import json
import math
import random
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

D = 20
_r = random.Random(2024)
W = [_r.gauss(0, 1) for _ in range(D)]
B = 0.3
QUOTA, NEAR, OOD_NORM, MAX_SUSPICIOUS = 60, 0.75, 2.0 * math.sqrt(D), 5
WINDOW = 24 * 3600  # quota window in seconds (one day)
CLOCK = time.time   # injectable: tests replace this (or pass now=) to simulate days passing
STATE = {}          # key -> {"window": int, "n": int, "sus": int, "hist": [(t, x)...], "blocked": bool}
LOCK = threading.Lock()
ALERTS = []


def proba(x):
    z = B + sum(w * v for w, v in zip(W, x))
    return 1 / (1 + math.exp(-max(-30, min(30, z))))


def audit(key, x, now=None):
    now = CLOCK() if now is None else now
    window = int(now // WINDOW)
    s = STATE.setdefault(key, {"window": window, "n": 0, "sus": 0, "hist": [], "blocked": False})
    if s["blocked"]:
        return "blocked"                     # suspension outlives the window
    if window != s["window"]:                # a new day: fresh budget
        s["window"], s["n"] = window, 0
    s["hist"] = [(t, h) for t, h in s["hist"] if now - t < WINDOW]   # bounded memory
    if s["n"] >= QUOTA:
        return "quota"
    s["n"] += 1
    norm = math.sqrt(sum(v * v for v in x))
    near = any(math.dist(x, h) < NEAR for _, h in s["hist"])
    if norm > OOD_NORM or near:
        s["sus"] += 1
    s["hist"].append((now, x))
    if s["sus"] >= MAX_SUSPICIOUS:
        s["blocked"] = True
        ALERTS.append(f"key {key} blocked: extraction pattern ({s['sus']} suspicious of {s['n']})")
        return "blocked"
    return "ok"


class H(BaseHTTPRequestHandler):
    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/alerts":
            return self._send(200, ALERTS)
        self._send(404, {})

    def do_POST(self):
        try:
            req = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
            x = [float(v) for v in req["x"]]
            assert len(x) == D and all(math.isfinite(v) for v in x)
            key = str(req["key"])
        except Exception:
            return self._send(400, {"error": "bad request"})
        with LOCK:
            verdict = audit(key, x)
        if verdict == "quota":
            return self._send(429, {"error": "daily quota exceeded"})
        if verdict == "blocked":
            return self._send(403, {"error": "key suspended pending review"})
        self._send(200, {"label": int(proba(x) >= 0.5)})                # label only

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1]) if len(sys.argv) > 1 else 22241), H).serve_forever()
