#!/usr/bin/env python3
"""PATCHED comment board.

Fix (primary): contextual output encoding at render time. Both contexts here
are "HTML text" and "double-quoted HTML attribute value"; html.escape(s,
quote=True) encodes & < > " ' which is correct for both. (It is NOT correct
for unquoted attributes, URLs in href/src, inline JS or CSS; see the chapter.)

Fix (defense in depth): a strict, per-response nonce CSP, so if some future
template forgets to encode, injected <script> and inline event handlers still
don't run. Plus nosniff.

Store raw, encode on output: the database keeps what the user typed; each
output context applies its own encoding.

Same interface as vulnerable/server.py.
"""
import base64
import html
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

COMMENTS = [{"author": "admin", "text": "Welcome to the board!"}]
LOCK = threading.Lock()
e = lambda s: html.escape(s, quote=True)  # noqa: E731


def render(nonce):
    items = "\n".join(
        f'<li><span class="author" title="{e(c["author"])}">{e(c["author"])}</span>'
        f'<p class="text">{e(c["text"])}</p></li>'
        for c in COMMENTS
    )
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><title>Board</title>
<script nonce="{nonce}">/* first-party app script */</script></head>
<body><h1>Comments</h1><ul>
{items}
</ul>
<form method="post" action="/comment"><input name="author"><textarea name="text"></textarea><button>Post</button></form>
</body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path != "/":
            self.send_error(404)
            return
        nonce = base64.b64encode(os.urandom(18)).decode()
        body = render(nonce).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Security-Policy",
                         f"script-src 'nonce-{nonce}' 'strict-dynamic'; object-src 'none'; base-uri 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.path != "/comment":
            self.send_error(404)
            return
        n = int(self.headers.get("Content-Length", 0))
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode(), keep_blank_values=True).items()}
        with LOCK:
            COMMENTS.append({"author": form.get("author", "anon")[:200], "text": form.get("text", "")[:2000]})
        self.send_response(303)
        self.send_header("Location", "/")
        self.send_header("Content-Length", "0")
        self.end_headers()


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 19081
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
