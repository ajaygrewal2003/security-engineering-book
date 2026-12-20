#!/usr/bin/env python3
"""PATCHED toy caching reverse proxy.

The cache now obeys the origin (RFC 9111) instead of guessing from the URL:
  * store only if the response is 200 and has `Cache-Control: public` with
    `max-age`/`s-maxage` > 0, and none of `private`, `no-store`, `no-cache`;
  * never store a response that sets a cookie;
  * "cache deception armor": the response Content-Type must match the URL's
    extension (a .css URL answered with text/html is refused);
  * honour `Vary` by folding the named request headers into the cache key.

Usage: python3 proxy.py <listen_port> <origin_port>
"""
import http.client
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

EXT_TYPES = {".css": "text/css", ".js": "application/javascript", ".png": "image/png",
             ".jpg": "image/jpeg", ".gif": "image/gif", ".svg": "image/svg+xml"}
CACHE = {}
LOCK = threading.Lock()
HOP = {"connection", "keep-alive", "transfer-encoding", "content-length"}


def parse_cc(value):
    out = {}
    for part in (value or "").split(","):
        k, _, v = part.strip().partition("=")
        if k:
            out[k.lower()] = v.strip('"')
    return out


def storable(path, status, hdrs):
    h = {k.lower(): v for k, v in hdrs}
    if status != 200 or "set-cookie" in h:
        return 0
    cc = parse_cc(h.get("cache-control"))
    if {"private", "no-store", "no-cache"} & cc.keys() or "public" not in cc:
        return 0
    ttl = int(cc.get("s-maxage") or cc.get("max-age") or 0)
    ext = "." + path.rsplit(".", 1)[-1].lower() if "." in path.rsplit("/", 1)[-1] else ""
    if ext in EXT_TYPES and not h.get("content-type", "").startswith(EXT_TYPES[ext]):
        return 0  # deception armor: URL says .css but body is HTML
    return ttl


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

    def reply(self, status, hdrs, data, state):
        self.send_response(status)
        for k, v in hdrs:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Cache", state)
        self.end_headers()
        self.wfile.write(data)

    def key(self, vary=""):
        parts = [self.path]
        for name in [v.strip().lower() for v in vary.split(",") if v.strip()]:
            parts.append(f"{name}={self.headers.get(name, '')}")
        return "|".join(parts)

    def do_GET(self):
        with LOCK:
            entry = CACHE.get(self.path)
        if entry:
            vary, store = entry
            with LOCK:
                hit = store.get(self.key(vary))
            if hit and hit[0] > time.time():
                return self.reply(*hit[1], "HIT")
        status, hdrs, data = self.forward("GET")
        ttl = storable(self.path.split("?", 1)[0], status, hdrs)
        if ttl > 0:
            vary = dict((k.lower(), v) for k, v in hdrs).get("vary", "")
            with LOCK:
                CACHE.setdefault(self.path, (vary, {}))[1][self.key(vary)] = (time.time() + ttl, (status, hdrs, data))
        self.reply(status, hdrs, data, "MISS" if ttl else "UNCACHEABLE")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        self.reply(*self.forward("POST", self.rfile.read(n)), "BYPASS")


if __name__ == "__main__":
    Proxy.origin_port = int(sys.argv[2])
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Proxy).serve_forever()
