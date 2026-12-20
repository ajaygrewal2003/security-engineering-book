"""
Lab 24.3 (VULNERABLE): a prediction API for a proprietary linear model
(think credit scoring or fraud). Returns the full-precision probability,
with no limits on queries per key and no auditing.
POST /predict {"key": "...", "x": [20 floats]} -> {"label": 0|1, "proba": float}
"""
import json
import math
import random
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

D = 20
_r = random.Random(2024)
W = [_r.gauss(0, 1) for _ in range(D)]          # the secret: months of data + training
B = 0.3


def proba(x):
    z = B + sum(w * v for w, v in zip(W, x))
    return 1 / (1 + math.exp(-max(-30, min(30, z))))


class H(BaseHTTPRequestHandler):
    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        x = [float(v) for v in req["x"]][:D]
        p = proba(x)
        body = json.dumps({"label": int(p >= 0.5), "proba": p}).encode()   # VULN: full precision
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1]) if len(sys.argv) > 1 else 22240), H).serve_forever()
