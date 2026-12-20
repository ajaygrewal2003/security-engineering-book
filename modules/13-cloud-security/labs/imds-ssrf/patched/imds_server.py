#!/usr/bin/env python3
"""
Fake EC2 Instance Metadata Service, IMDSv2-only mode
(HttpTokens=required, HttpPutResponseHopLimit=1).

Rules mirrored from the real service:
  * Every metadata GET must carry X-aws-ec2-metadata-token: <token>   (else 401)
  * A token is obtained with   PUT /latest/api/token
                               X-aws-ec2-metadata-token-ttl-seconds: 1..21600
  * A PUT that carries X-Forwarded-For is refused (403): IMDS assumes a request
    that went through a proxy is not from the instance itself.
  * Hop limit: the real IMDS sends the PUT *response* with IP TTL = hop limit,
    so a caller that is one extra network hop away (e.g. a container on a bridge
    network, or anything behind a forwarding proxy) never receives it.
    We cannot set TTLs on loopback, so the lab models the hop count with an
    X-Sim-Hops header that the "network" (the app's container runtime) adds.
    Requests that are more hops away than the limit get no response at all,
    exactly like a dropped packet.
  * Tokens are bound to the TTL and are not usable after expiry.

Usage: imds_server.py <port> [hop_limit]
"""
import json
import secrets
import sys
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROLE = "webapp-prod-role"
CREDS = {
    "Code": "Success",
    "LastUpdated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "Type": "AWS-HMAC",
    "AccessKeyId": "ASIAQEXAMPLELABKEY01",
    "SecretAccessKey": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYLABSECRET",
    "Token": "IQoJb3JpZ2luX2VjEXAMPLE//session-token-for-the-lab",
    "Expiration": (datetime.now(timezone.utc) + timedelta(hours=6)).strftime("%Y-%m-%dT%H:%M:%SZ"),
}
TREE = {
    "/latest/meta-data/": "ami-id\nhostname\niam/\ninstance-id\nlocal-ipv4\n",
    "/latest/meta-data/instance-id": "i-0abc123def4567890",
    "/latest/meta-data/iam/": "info\nsecurity-credentials/\n",
    "/latest/meta-data/iam/security-credentials/": ROLE,
    f"/latest/meta-data/iam/security-credentials/{ROLE}": json.dumps(CREDS, indent=2),
}
HOP_LIMIT = 1
TOKENS: dict[str, float] = {}   # token -> expiry epoch


class H(BaseHTTPRequestHandler):
    def _send(self, code, body=b""):
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _too_far(self):
        hops = int(self.headers.get("X-Sim-Hops", "1") or "1")
        if hops > HOP_LIMIT:
            # Simulated TTL expiry: the response never arrives.
            self.log_message("dropping response: %d hops > hop limit %d", hops, HOP_LIMIT)
            self.close_connection = True
            return True
        return False

    def do_PUT(self):
        if self.path != "/latest/api/token":
            return self._send(404)
        if "X-Forwarded-For" in self.headers:
            return self._send(403, b"Forbidden")
        ttl = self.headers.get("X-aws-ec2-metadata-token-ttl-seconds")
        if not ttl or not ttl.isdigit() or not (1 <= int(ttl) <= 21600):
            return self._send(400, b"Bad Request")
        if self._too_far():
            return
        tok = secrets.token_urlsafe(32)
        TOKENS[tok] = time.time() + int(ttl)
        self._send(200, tok.encode())

    def do_GET(self):
        tok = self.headers.get("X-aws-ec2-metadata-token")
        if not tok or TOKENS.get(tok, 0) < time.time():
            return self._send(401, b"Unauthorized")
        if self._too_far():
            return
        body = TREE.get(self.path)
        if body is None:
            return self._send(404)
        self._send(200, body.encode())

    def log_message(self, fmt, *a):
        sys.stderr.write("[imds-v2] " + (fmt % a) + "\n")


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 20131
    if len(sys.argv) > 2:
        HOP_LIMIT = int(sys.argv[2])
    ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
