#!/usr/bin/env python3
"""
PATCHED TLS client. Same interface as the vulnerable one.

    ctx = ssl.create_default_context(cafile=...)   # CERT_REQUIRED + check_hostname=True
    ctx.minimum_version = TLSv1_2
    wrap_socket(..., server_hostname="bank.test")  # SNI + the name the cert must match

During the handshake the client now checks, in order:
  1. the server's certificate chain is signed up to a trust anchor in --cafile
     (a self-signed attacker cert fails here: "self-signed certificate"),
  2. validity dates, key usage / EKU (serverAuth), basic constraints of the CA,
  3. the leaf's subjectAltName contains bank.test (a valid cert for attacker.test
     fails here: "Hostname mismatch"),
  4. the server proves possession of the leaf's private key (CertificateVerify signature
     over the handshake transcript), so a copied public cert is useless.

Only after all four does the client send the token.

Usage: python3 client.py --connect 127.0.0.1:18401 --host bank.test --cafile ca.pem
"""
import argparse
import socket
import ssl
import sys

TOKEN = "s3cr3t-session-token-4242"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--connect", required=True)
    ap.add_argument("--host", default="bank.test")
    ap.add_argument("--cafile", required=True)
    a = ap.parse_args()
    ip, port = a.connect.rsplit(":", 1)

    ctx = ssl.create_default_context(cafile=a.cafile)   # verify chain AND hostname
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname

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
