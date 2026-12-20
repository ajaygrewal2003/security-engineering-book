#!/usr/bin/env python3
"""
bank_server.py - the legitimate TLS server for "bank.test" (certificate issued by the
lab CA). Speaks a tiny HTTP/1.0 subset: POST /login with an Authorization header.

Usage: python3 bank_server.py --port 18401 --cert server.pem --key server.key
"""
import argparse
import socket
import ssl
import threading


def handle(conn):
    try:
        req = conn.recv(4096).decode(errors="replace")
        ok = "Authorization: Bearer " in req
        body = "welcome back" if ok else "missing credentials"
        conn.sendall(f"HTTP/1.0 {'200 OK' if ok else '401 Unauthorized'}\r\n"
                     f"Content-Length: {len(body)}\r\n\r\n{body}".encode())
    except (OSError, ssl.SSLError):
        pass
    finally:
        conn.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--cert", required=True)
    ap.add_argument("--key", required=True)
    a = ap.parse_args()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(a.cert, a.key)
    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("127.0.0.1", a.port))
    ls.listen()
    print(f"bank.test TLS server on 127.0.0.1:{a.port}", flush=True)
    while True:
        raw, _ = ls.accept()
        try:
            conn = ctx.wrap_socket(raw, server_side=True)
        except (ssl.SSLError, OSError):
            raw.close()
            continue
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
