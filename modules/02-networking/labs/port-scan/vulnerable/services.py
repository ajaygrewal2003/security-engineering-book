#!/usr/bin/env python3
"""
A small "host" running three TCP services on 127.0.0.1, as shipped by a team that
forgot to turn off a debug console:

  base+0  HTTP-ish web server       (intended, public)
  base+2  SSH-ish banner            (intended, admins)
  base+7  DEBUG CONSOLE, no auth    (NOT intended: left on from development)

The debug console answers `env` with the process environment, which includes a
production database password. Anyone who can reach the port can read it.

Usage: python3 services.py --base 18200
"""
import argparse
import os
import socketserver
import threading

# The app's runtime configuration (in real life: os.environ of the service process).
# Kept in a dict here so the lab never prints the real environment of your machine.
APP_ENV = {
    "APP_ENV": "production",
    "DB_HOST": "db.internal:5432",
    "DB_PASSWORD": "hunter2-prod-7f3a",
    "STRIPE_KEY": "sk_live_51Hx_lab_fake",
    "LOG_LEVEL": "info",
}


class Web(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(2)
        try:
            self.request.recv(1024)
        except OSError:
            pass
        body = b"<h1>ShareBox</h1>"
        self.request.sendall(b"HTTP/1.0 200 OK\r\nServer: nginx/1.24.0\r\nContent-Length: "
                             + str(len(body)).encode() + b"\r\n\r\n" + body)


class SSH(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n")


class Debug(socketserver.StreamRequestHandler):
    def handle(self):
        self.wfile.write(b"DEBUG CONSOLE v0.3 (dev build, no auth) - commands: env, quit\n> ")
        for line in self.rfile:
            cmd = line.strip().decode(errors="replace")
            if cmd == "env":
                for k in sorted(APP_ENV):
                    if k.isupper():
                        self.wfile.write(f"{k}={APP_ENV[k]}\n".encode())
            elif cmd == "quit":
                return
            self.wfile.write(b"> ")


class TCP(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def serve(port, handler):
    srv = TCP(("127.0.0.1", port), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", type=int, default=18200)
    a = ap.parse_args()
    serve(a.base, Web)
    serve(a.base + 2, SSH)
    serve(a.base + 7, Debug)          # <-- the forgotten debug listener
    print(f"services up on 127.0.0.1:{a.base},{a.base + 2},{a.base + 7}", flush=True)
    threading.Event().wait()


if __name__ == "__main__":
    main()
