#!/usr/bin/env python3
"""
VULNERABLE TLS client. It "uses TLS", so the traffic is encrypted... to whoever answers.

    ctx.check_hostname = False      # does not compare the cert's names with bank.test
    ctx.verify_mode = ssl.CERT_NONE # does not check the cert chains to a trusted CA

This is the code you get when someone hits CERTIFICATE_VERIFY_FAILED in dev and pastes
the first Stack Overflow answer (or `verify=False` in requests, `curl -k`,
`InsecureSkipVerify: true` in Go, `rejectUnauthorized: false` in Node).

Encryption without authentication protects you from passive sniffing only. An active
man-in-the-middle simply terminates TLS with ANY certificate and reads everything.

Usage: python3 client.py --connect 127.0.0.1:18401 --host bank.test --cafile ca.pem
"""
import argparse
import socket
import ssl
import sys

TOKEN = "s3cr3t-session-token-4242"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--connect", required=True, help="ip:port actually dialed (DNS result)")
    ap.add_argument("--host", default="bank.test", help="the name we intend to talk to")
    ap.add_argument("--cafile", help="trust anchor (ignored by this client!)")
    a = ap.parse_args()
    ip, port = a.connect.rsplit(":", 1)

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False                 # BUG 1
    ctx.verify_mode = ssl.CERT_NONE            # BUG 2

    try:
        with socket.create_connection((ip, int(port)), timeout=5) as raw:
            with ctx.wrap_socket(raw, server_hostname=a.host) as s:
                s.sendall(f"POST /login HTTP/1.0\r\nHost: {a.host}\r\n"
                          f"Authorization: Bearer {TOKEN}\r\n\r\n".encode())
                print("client got:", s.recv(4096).decode(errors="replace").split("\r\n")[0])
    except (ssl.SSLError, ssl.CertificateError, OSError) as e:
        print(f"client refused connection: {e}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
