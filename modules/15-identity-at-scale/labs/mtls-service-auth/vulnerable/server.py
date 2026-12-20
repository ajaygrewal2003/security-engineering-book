#!/usr/bin/env python3
"""
VULNERABLE "ledger" service. It speaks TLS (so traffic is encrypted and the CLIENT can
authenticate the SERVER) but it never asks the client for a certificate. Caller identity
comes from a header the caller sets itself:  X-Client-Id: billing

  GET /ledger -> balances, only for X-Client-Id in ALLOWED

Usage: server.py <port> <pki-dir>
"""
import json
import ssl
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ALLOWED = {"billing"}


class H(BaseHTTPRequestHandler):
    def do_GET(self):
        who = self.headers.get("X-Client-Id", "")           # VULN: identity asserted by the caller
        if self.path == "/ledger" and who in ALLOWED:
            return self._out(200, {"caller": who, "balances": {"acct-001": 1520033, "acct-002": 98}})
        self._out(403, {"error": "forbidden"})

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
    port, pki = int(sys.argv[1]), sys.argv[2]
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(f"{pki}/ledger.crt", f"{pki}/ledger.key")
    ctx.verify_mode = ssl.CERT_NONE                          # VULN: client certs never requested
    srv = ThreadingHTTPServer(("127.0.0.1", port), H)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.serve_forever()
