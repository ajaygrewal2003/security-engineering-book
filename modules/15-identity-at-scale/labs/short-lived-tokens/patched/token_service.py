#!/usr/bin/env python3
"""
Local token service (a stand-in for an STS / Vault / SPIRE / your IdP's client-credentials grant).

  POST /token  {"client_id": ..., "client_secret": ..., "audience": ...}
     -> {"access_token": <signed, expiring, audience-bound>, "expires_in": TTL}

Clients and the audiences each may request are registered below. A client secret
is still a secret - in production the client authenticates with workload identity
(SPIFFE SVID, cloud instance identity, K8s projected SA token) instead.

Env: SIGNING_KEY (hex), SIGNING_KID, CLIENT_SECRET_REPORTS_UI, TOKEN_TTL (default 300)
     The service signs with exactly ONE key; to rotate, restart it with the new SIGNING_KEY/KID
     once every API has that key in its VERIFY_KEYS.
Usage: token_service.py <port>
"""
import hmac
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from tokens import issue  # noqa: E402

KEY = bytes.fromhex(os.environ["SIGNING_KEY"])
KID = os.environ.get("SIGNING_KID", "k1")
TTL = int(os.environ.get("TOKEN_TTL", "300"))
CLIENTS = {"reports-ui": {"secret": os.environ["CLIENT_SECRET_REPORTS_UI"], "audiences": {"reports-api"}}}


class H(BaseHTTPRequestHandler):
    def do_POST(self):
        try:
            req = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
            c = CLIENTS.get(req.get("client_id"))
            if not c or not hmac.compare_digest(c["secret"], str(req.get("client_secret", ""))):
                return self._out(401, {"error": "invalid_client"})
            if req.get("audience") not in c["audiences"]:
                return self._out(403, {"error": "audience not allowed for this client"})
            tok = issue(req["client_id"], req["audience"], TTL, KEY, KID, scope="read")
            self._out(200, {"access_token": tok, "token_type": "Bearer", "expires_in": TTL})
        except Exception:  # noqa: BLE001
            self._out(400, {"error": "bad_request"})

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
