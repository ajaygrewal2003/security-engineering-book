#!/usr/bin/env python3
"""VULNERABLE comment board: stored XSS.

  GET  /          -> page listing all comments
  POST /comment   -> form fields: author, text

Comments are stored as-is and later pasted into HTML with an f-string, in two
different output contexts:
  * HTML element content:     <p class="text">{text}</p>
  * quoted HTML attribute:    <span class="author" title="{author}">{author}</span>
No encoding in either, and no CSP.

Usage: python3 server.py <port>
"""
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

COMMENTS = [{"author": "admin", "text": "Welcome to the board!"}]
LOCK = threading.Lock()


def render():
    items = "\n".join(
        f'<li><span class="author" title="{c["author"]}">{c["author"]}</span>'   # BUG: attribute + element ctx
        f'<p class="text">{c["text"]}</p></li>'                                    # BUG: element ctx
        for c in COMMENTS
    )
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><title>Board</title></head>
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
        body = render().encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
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
