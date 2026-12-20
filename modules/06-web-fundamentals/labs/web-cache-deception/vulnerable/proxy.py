#!/usr/bin/env python3
"""VULNERABLE toy caching reverse proxy (think: a CDN with an aggressive rule).

Caching rule: "cache every GET whose URL path ends in a static file extension,
for everyone, regardless of what the origin says". The cache key is the path
only: no Cookie, no Vary.

This is how many real CDN configurations work ("Cache Everything" page rules,
extension-based caching). It is fine for real static files. It is a disaster
when the origin answers a URL that *looks* static with private, dynamic content.

Usage: python3 proxy.py <listen_port> <origin_port>
"""
import http.client
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

STATIC_EXT = (".css", ".js", ".png", ".jpg", ".gif", ".ico", ".svg", ".woff2")
CACHE = {}
LOCK = threading.Lock()
HOP = {"connection", "keep-alive", "transfer-encoding", "content-length"}


class Proxy(BaseHTTPRequestHandler):
    origin_port = None

    def log_message(self, *a):
        pass

    def forward(self, method, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.origin_port, timeout=5)
        headers = {k: v for k, v in self.headers.items() if k.lower() not in HOP | {"host"}}
        conn.request(method, self.path, body=body, headers=headers)
        r = conn.getresponse()
        data = r.read()
        hdrs = [(k, v) for k, v in r.getheaders() if k.lower() not in HOP]
        conn.close()
        return r.status, hdrs, data

    def reply(self, status, hdrs, data, cache_state):
        self.send_response(status)
        for k, v in hdrs:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Cache", cache_state)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        cacheable = path.lower().endswith(STATIC_EXT)     # BUG: decision by URL shape only
        key = self.path                                    # BUG: key ignores identity
        if cacheable:
            with LOCK:
                hit = CACHE.get(key)
            if hit:
                return self.reply(*hit, "HIT")
        status, hdrs, data = self.forward("GET")
        if cacheable and status == 200:                    # BUG: ignores Cache-Control / Set-Cookie
            with LOCK:
                CACHE[key] = (status, hdrs, data)
        self.reply(status, hdrs, data, "MISS")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        self.reply(*self.forward("POST", self.rfile.read(n)), "BYPASS")


if __name__ == "__main__":
    Proxy.origin_port = int(sys.argv[2])
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Proxy).serve_forever()
