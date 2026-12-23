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
     rebinding attack cannot swap the address between check and use. For
     https the TCP socket goes to the pinned IP but TLS SNI and certificate
     hostname verification still use the original hostname.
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
import ssl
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


class PinnedHTTPConnection(http.client.HTTPConnection):
    """Plain HTTP: open the TCP connection to the already-validated IP."""

    def __init__(self, host: str, pinned_ip: str, port: int, timeout: float):
        super().__init__(host, port, timeout=timeout)
        self._pinned_ip = pinned_ip

    def connect(self):
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS: TCP to the validated IP, but SNI + certificate check use the HOSTNAME.

    Passing the raw IP to HTTPSConnection would make the TLS layer verify the
    certificate against "93.184.216.34" instead of "example.com" and fail for
    every real site. Instead we keep self.host = hostname (so check_hostname
    and SNI use it) and only override where the socket is connected.
    """

    def __init__(self, host: str, pinned_ip: str, port: int, timeout: float,
                 context: ssl.SSLContext | None = None):
        ctx = context or ssl.create_default_context()   # CERT_REQUIRED + check_hostname
        super().__init__(host, port, timeout=timeout, context=ctx)
        self._pinned_ip = pinned_ip
        self._ctx = ctx

    def connect(self):
        raw = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        self.sock = self._ctx.wrap_socket(raw, server_hostname=self.host)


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
    if u.scheme == "https":
        conn = PinnedHTTPSConnection(u.hostname, ip, port, timeout=3)
    else:
        conn = PinnedHTTPConnection(u.hostname, ip, port, timeout=3)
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
