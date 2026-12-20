#!/usr/bin/env python3
"""
Fake EC2 Instance Metadata Service, IMDSv1 mode (HttpTokens=optional).

Real IMDS lives at http://169.254.169.254 (link-local, reachable only from the
instance). For the lab it listens on 127.0.0.1:<port>; pretend that address is
169.254.169.254.

IMDSv1 = plain GETs, no session, no headers required. Anything on the box that
can make an HTTP GET to this address - including a server-side request forgery
bug in a web app - receives the instance role's temporary credentials.

Usage: imds_server.py <port>
"""
import json
import sys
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
    "/latest/meta-data/hostname": "ip-10-0-1-23.ec2.internal",
    "/latest/meta-data/local-ipv4": "10.0.1.23",
    "/latest/meta-data/iam/": "info\nsecurity-credentials/\n",
    "/latest/meta-data/iam/security-credentials/": ROLE,
    f"/latest/meta-data/iam/security-credentials/{ROLE}": json.dumps(CREDS, indent=2),
}


class H(BaseHTTPRequestHandler):
    def do_GET(self):
        body = TREE.get(self.path)
        if body is None:
            self.send_response(404); self.end_headers(); return
        b = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def log_message(self, fmt, *a):
        sys.stderr.write("[imds-v1] " + (fmt % a) + "\n")


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 20131
    ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
