"""Lab 11.3 support: the HTTP API that both vulnerable/ and patched/ servers wrap.

GET  /api/data          needs X-API-Key; rate limited per key: LIMIT requests / WINDOW s.
                        200 or 429, with RateLimit-Limit / -Remaining / -Reset headers
                        (IETF draft-ietf-httpapi-ratelimit-headers) and Retry-After on 429.
POST /_test/clock       {"t": <seconds>} sets the fake clock. EXISTS ONLY with --fake-clock.
                        A test hook like this must never ship to production: it is
                        compiled out, not "hidden".
"""
import json
import math
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LIMIT, WINDOW = 10, 60


class FakeClock:
    def __init__(self, t=1_000_000.0):
        self.t, self.lock = t, threading.Lock()

    def __call__(self):
        with self.lock:
            return self.t

    def set(self, t):
        with self.lock:
            self.t = float(t)


def serve(make_limiter, argv):
    port = int(argv[1]) if len(argv) > 1 and argv[1].isdigit() else 19203
    algo = argv[argv.index("--algo") + 1] if "--algo" in argv else None
    fake = "--fake-clock" in argv
    clock = FakeClock() if fake else time.time
    limiter = make_limiter(algo, LIMIT, WINDOW, clock)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, obj, headers=()):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            for k, v in headers:
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path != "/api/data":
                return self._send(404, {"error": "not found"})
            key = self.headers.get("X-API-Key")
            if not key:
                return self._send(401, {"error": "missing API key"})
            ok, remaining, reset = limiter.allow(key)
            hdrs = [("RateLimit-Limit", str(LIMIT)), ("RateLimit-Remaining", str(remaining)),
                    ("RateLimit-Reset", str(max(0, math.ceil(reset))))]
            if not ok:
                return self._send(429, {"error": "rate limited", "algorithm": limiter.name},
                                  hdrs + [("Retry-After", str(max(1, math.ceil(reset))))])
            return self._send(200, {"data": "ok", "algorithm": limiter.name}, hdrs)

        def do_POST(self):
            if fake and self.path == "/_test/clock":
                n = int(self.headers.get("Content-Length") or 0)
                clock.set(json.loads(self.rfile.read(n))["t"])
                return self._send(200, {"t": clock()})
            return self._send(404, {"error": "not found"})

    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
