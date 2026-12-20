#!/usr/bin/env python3
"""
Patched "webhook tester". Same /fetch interface, but:

  1. GET only, no user-supplied headers (the SSRF can no longer speak IMDSv2's
     PUT+header dialect even if it reached the endpoint).
  2. Scheme allowlist: http/https only.
  3. Resolve the host ONCE, reject if ANY resolved address is loopback,
     link-local (169.254.0.0/16, fe80::/10), private, reserved, multicast or
     unspecified - including IPv4-mapped IPv6 like ::ffff:169.254.169.254 and
     integer/hex encodings like 2130706433 (getaddrinfo normalises those).
  4. Connect to the *validated IP* (with the original Host header) so a DNS
     rebinding attack cannot swap the address between check and use.
  5. Never follow redirects (a 30x to 169.254.169.254 is the classic bypass).
  6. Cap the response size.

In production you would ALSO run egress through a proxy with an allowlist and
block 169.254.169.254 at the network layer (iptables / NetworkPolicy).

Usage: app.py <port>
"""
import http.client
import ipaddress
import os
import socket
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SIM_HOPS = os.environ.get("SIM_HOPS", "2")
MAX_BYTES = 64 * 1024


class Blocked(Exception):
    pass


def _bad_ip(ip: ipaddress._BaseAddress) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return (ip.is_loopback or ip.is_link_local or ip.is_private or ip.is_reserved
            or ip.is_multicast or ip.is_unspecified)


def safe_get(url: str) -> bytes:
    u = urllib.parse.urlsplit(url)
    if u.scheme not in ("http", "https"):
        raise Blocked(f"scheme {u.scheme!r} not allowed")
    if not u.hostname:
        raise Blocked("no host")
    port = u.port or (443 if u.scheme == "https" else 80)
    try:
        infos = socket.getaddrinfo(u.hostname, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror as e:
        raise Blocked(f"cannot resolve: {e}")
    addrs = {ipaddress.ip_address(i[4][0].split("%")[0]) for i in infos}
    for a in addrs:
        if _bad_ip(a):
            raise Blocked(f"destination {a} is internal")
    ip = str(sorted(addrs, key=str)[0])
    conn_cls = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
    conn = conn_cls(ip, port, timeout=3)
    path = (u.path or "/") + (f"?{u.query}" if u.query else "")
    conn.request("GET", path, headers={"Host": u.netloc, "X-Sim-Hops": SIM_HOPS})
    r = conn.getresponse()
    if 300 <= r.status < 400:
        raise Blocked("redirects are not followed")
    return r.read(MAX_BYTES)


class H(BaseHTTPRequestHandler):
    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        if u.path != "/fetch":
            return self._out(200, b"webhook tester: /fetch?url=...\n")
        q = urllib.parse.parse_qs(u.query)
        if q.get("method", ["GET"])[0].upper() != "GET" or q.get("header"):
            return self._out(400, b"only plain GET is supported\n")
        try:
            return self._out(200, safe_get(q.get("url", [""])[0]))
        except Blocked as e:
            return self._out(403, f"blocked: {e}\n".encode())
        except Exception as e:  # noqa: BLE001
            return self._out(502, f"fetch failed: {type(e).__name__}\n".encode())

    def _out(self, code, body):
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *a):
        sys.stderr.write("[app-patched] " + (fmt % a) + "\n")


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 20132
    ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
