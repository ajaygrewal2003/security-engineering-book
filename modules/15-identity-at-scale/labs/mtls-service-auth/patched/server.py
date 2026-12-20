#!/usr/bin/env python3
"""
PATCHED "ledger" service: mutual TLS + authorization on the VERIFIED peer identity.

  * ctx.verify_mode = CERT_REQUIRED and trust ONLY the mesh CA (not the system store):
      no client cert, or a cert from any other CA (even one with the same CA *name*), fails
      the handshake.
  * TLS 1.3 only.
  * Identity = the SPIFFE ID in the client cert's URI SAN, read from getpeercert() AFTER
    verification. Headers are ignored for authN.
  * Authorization = exact match against an allowlist of SPIFFE IDs (not "any cert from our CA").

Usage: server.py <port> <pki-dir>
"""
import json
import ssl
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ALLOWED = {"spiffe://acme.internal/ns/payments/sa/billing"}


def spiffe_id(cert: dict) -> str | None:
    uris = [v for k, v in cert.get("subjectAltName", ()) if k == "URI" and v.startswith("spiffe://")]
    return uris[0] if len(uris) == 1 else None             # SPIFFE: exactly one URI SAN


class H(BaseHTTPRequestHandler):
    def do_GET(self):
        peer = spiffe_id(self.connection.getpeercert() or {})
        if self.path == "/ledger" and peer in ALLOWED:
            return self._out(200, {"caller": peer, "balances": {"acct-001": 1520033, "acct-002": 98}})
        self._out(403, {"error": f"forbidden for {peer}"})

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
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(f"{pki}/ledger.crt", f"{pki}/ledger.key")
    ctx.load_verify_locations(cafile=f"{pki}/ca.crt")        # trust ONLY the mesh CA
    ctx.verify_mode = ssl.CERT_REQUIRED                      # no cert, no connection
    srv = ThreadingHTTPServer(("127.0.0.1", port), H)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.serve_forever()
