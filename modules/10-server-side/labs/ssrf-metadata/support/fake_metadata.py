#!/usr/bin/env python3
"""Fake cloud instance-metadata service (IMDS) on 127.0.0.1.

Plays the role of http://169.254.169.254 on AWS. By default it behaves like
IMDSv1: a plain GET returns temporary IAM credentials. With --imdsv2 it
requires a session token obtained via PUT (with a hop-limit-style header
check), which is how IMDSv2 blunts most SSRF.

Usage: python3 fake_metadata.py <port> [--imdsv2]
"""
import json
import secrets
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROLE = "app-role"
CREDS = {"Code": "Success", "AccessKeyId": "ASIAFAKEKEYFORLAB0001",
         "SecretAccessKey": "lab/SECRET/do-not-use-0123456789abcdef", "Token": "FwoGZXIvYXdzE...lab",
         "Expiration": "2099-01-01T00:00:00Z"}
IMDSV2 = "--imdsv2" in sys.argv
TOKENS = set()


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, text):
        b = text.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_PUT(self):
        if self.path == "/latest/api/token" and self.headers.get("X-aws-ec2-metadata-token-ttl-seconds"):
            t = secrets.token_hex(16)
            TOKENS.add(t)
            return self.send(200, t)
        self.send(400, "bad request")

    def do_GET(self):
        if IMDSV2 and self.headers.get("X-aws-ec2-metadata-token") not in TOKENS:
            return self.send(401, "Unauthorized")
        if self.path == "/latest/meta-data/iam/security-credentials/":
            return self.send(200, ROLE)
        if self.path == f"/latest/meta-data/iam/security-credentials/{ROLE}":
            return self.send(200, json.dumps(CREDS, indent=2))
        self.send(404, "not found")


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
