#!/usr/bin/env python3
"""PATCHED URL fetcher.

Layers, each independently sufficient against this lab's payloads:
  1. Parse once with urlsplit; require http/https, no userinfo, default ports only.
  2. Allowlist of destination hostnames (exact match).
  3. Resolve the hostname ONCE, reject if ANY resolved address is not a public
     unicast address (loopback, private, link-local incl. 169.254.169.254,
     CGNAT, multicast, reserved, unspecified, IPv4-mapped IPv6 of those).
  4. Connect to the vetted IP itself ("pinning"), sending the original Host
     header, so a second DNS lookup can't return a different answer (defeats
     DNS rebinding / TOCTOU).
  5. Never follow redirects: a 3xx is returned to the caller as an error.
  6. Size and time limits.

In production, put an egress proxy (e.g. Smokescreen) in front of all
user-driven fetches and run IMDSv2 with hop limit 1 as further layers.

Same interface as vulnerable/server.py.
"""
import http.client
import ipaddress
import os
import socket
import ssl
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "support"))
import labdns  # noqa: E402,F401  (same simulated DNS environment as the vulnerable app)

ALLOWED_HOSTS = {"partner.lab", "images.example.com"}
ALLOWED_PORTS = {"http": 80, "https": 443}
MAX_BYTES = 1 << 20
CGNAT = ipaddress.ip_network("100.64.0.0/10")


class Blocked(Exception):
    pass


def is_public(ip: ipaddress._BaseAddress) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved
                or ip.is_unspecified or (ip.version == 4 and ip in CGNAT))


def vet(url: str):
    u = urlsplit(url)
    if u.scheme not in ALLOWED_PORTS:
        raise Blocked(f"scheme {u.scheme!r} not allowed")
    if u.username is not None or u.password is not None:
        raise Blocked("userinfo not allowed")
    host = (u.hostname or "").rstrip(".").lower()
    if host not in ALLOWED_HOSTS:
        raise Blocked(f"host {host!r} not on allowlist")
    port = u.port or ALLOWED_PORTS[u.scheme]
    if port != ALLOWED_PORTS[u.scheme]:
        raise Blocked(f"port {port} not allowed")
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        raise Blocked(f"dns failure: {e}") from e
    addrs = {ipaddress.ip_address(info[4][0]) for info in infos}
    bad = [str(a) for a in addrs if not is_public(a)]
    if bad:
        raise Blocked(f"{host} resolves to non-public address(es) {bad}")
    return u, host, port, str(sorted(addrs, key=str)[0])


class PinnedHTTPConnection(http.client.HTTPConnection):
    """Connects to a pre-vetted IP but keeps `host` for the Host header."""

    def __init__(self, ip, host, port, **kw):
        super().__init__(host, port, **kw)
        self._pinned_ip = ip

    def connect(self):
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Same for TLS: connect to the vetted IP, verify the certificate for `host` (SNI + hostname check)."""

    def __init__(self, ip, host, port, **kw):
        super().__init__(host, port, context=ssl.create_default_context(), **kw)
        self._pinned_ip = ip

    def connect(self):
        sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def fetch(url: str) -> str:
    u, host, port, ip = vet(url)
    cls = PinnedHTTPSConnection if u.scheme == "https" else PinnedHTTPConnection
    conn = cls(ip, host, port, timeout=5)
    conn.request("GET", (u.path or "/") + (f"?{u.query}" if u.query else ""))
    r = conn.getresponse()
    if 300 <= r.status < 400:
        raise Blocked(f"redirect to {r.getheader('Location')!r} not followed")
    body = r.read(MAX_BYTES)
    conn.close()
    return body.decode(errors="replace")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, text):
        b = text.encode(errors="replace")
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != "/fetch":
            return self.send(404, "not found")
        url = parse_qs(u.query).get("url", [""])[0]
        try:
            return self.send(200, fetch(url))
        except Blocked as e:
            return self.send(403, f"blocked: {e}")
        except (OSError, http.client.HTTPException, ValueError) as e:
            return self.send(502, f"fetch failed: {type(e).__name__}")


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 19101
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
