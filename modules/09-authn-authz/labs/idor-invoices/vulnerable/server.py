#!/usr/bin/env python3
"""VULNERABLE invoices API: IDOR / BOLA.

  POST /login              JSON {user, password} -> {"token": ...}
  GET  /invoices           list the caller's invoices
  GET  /invoices/<id>      one invoice

/invoices/<id> authenticates the caller but never checks that the invoice
belongs to them. Invoice ids are sequential, so enumerating is trivial,
though random ids would NOT fix this (they leak in URLs, logs, emails, referrers).

Usage: python3 server.py <port>
"""
import json
import re
import secrets
import sqlite3
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.executescript("""
CREATE TABLE invoices (id INTEGER PRIMARY KEY, owner TEXT, customer TEXT, amount REAL, iban TEXT);
INSERT INTO invoices VALUES (1001, 'alice', 'Alice Ltd', 120.0, 'DE89 3704 0044 0532 0130 00');
INSERT INTO invoices VALUES (1002, 'alice', 'Alice Ltd',  75.5, 'DE89 3704 0044 0532 0130 00');
INSERT INTO invoices VALUES (1003, 'bob',   'Bob GmbH', 9800.0, 'FR14 2004 1010 0505 0001 3M02 606');
INSERT INTO invoices VALUES (1004, 'bob',   'Bob GmbH',  410.0, 'FR14 2004 1010 0505 0001 3M02 606');
""")
USERS = {"alice": "alice-pw", "bob": "bob-pw"}
TOKENS = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def caller(self):
        auth = self.headers.get("Authorization", "")
        return TOKENS.get(auth[7:]) if auth.startswith("Bearer ") else None

    def do_POST(self):
        if self.path != "/login":
            return self.send(404, {"error": "not found"})
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        if USERS.get(body.get("user")) != body.get("password"):
            return self.send(401, {"error": "bad credentials"})
        tok = secrets.token_urlsafe(16)
        TOKENS[tok] = body["user"]
        self.send(200, {"token": tok})

    def do_GET(self):
        user = self.caller()
        if not user:
            return self.send(401, {"error": "login required"})
        cols = ("id", "customer", "amount", "iban")
        if self.path == "/invoices":
            rows = DB.execute("SELECT id, customer, amount, iban FROM invoices WHERE owner = ?", (user,)).fetchall()
            return self.send(200, [dict(zip(cols, r)) for r in rows])
        m = re.fullmatch(r"/invoices/(\d+)", self.path)
        if m:
            row = DB.execute("SELECT id, customer, amount, iban FROM invoices WHERE id = ?",   # BUG: no owner check
                             (int(m.group(1)),)).fetchone()
            if not row:
                return self.send(404, {"error": "not found"})
            return self.send(200, dict(zip(cols, row)))
        self.send(404, {"error": "not found"})


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 19092
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
