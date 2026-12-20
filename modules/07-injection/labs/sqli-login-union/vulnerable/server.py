#!/usr/bin/env python3
"""VULNERABLE shop app: SQL built with string formatting.

Routes
  POST /login    form: username, password      -> "Welcome <user> (role)" or 401
  GET  /search?q=<text>                         -> product list (name | price)

Usage: python3 server.py <port>
"""
import hashlib
import os
import sqlite3
import sys
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

DB = os.path.join(tempfile.mkdtemp(prefix="sqli-lab-"), "shop.db")


def h(pw):
    return hashlib.sha256(pw.encode()).hexdigest()


def init_db():
    con = sqlite3.connect(DB)
    con.executescript(
        """
        CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password_hash TEXT,
                            role TEXT, secret_note TEXT);
        CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price REAL);
        """
    )
    con.executemany("INSERT INTO users VALUES (?,?,?,?,?)", [
        (1, "admin", h("Sup3r-Secret-Admin-Pw!"), "admin", "FLAG{union_select_all_the_things}"),
        (2, "alice", h("alice-pw"), "user", "alice likes cats"),
    ])
    con.executemany("INSERT INTO products (name, price) VALUES (?,?)",
                    [("Red mug", 9.5), ("Blue mug", 9.5), ("Teapot", 24.0)])
    con.commit()
    con.close()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, text):
        body = text.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.path != "/login":
            return self.send(404, "not found")
        n = int(self.headers.get("Content-Length", 0))
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode()).items()}
        username = form.get("username", "")
        password = form.get("password", "")
        # BUG: attacker-controlled data concatenated into SQL code.
        query = (f"SELECT id, username, role FROM users "
                 f"WHERE username = '{username}' AND password_hash = '{h(password)}'")
        con = sqlite3.connect(DB)
        try:
            row = con.execute(query).fetchone()
        except sqlite3.Error as e:
            return self.send(500, f"SQL error: {e}")   # BUG: verbose errors help the attacker
        finally:
            con.close()
        if row:
            return self.send(200, f"Welcome {row[1]} ({row[2]})")
        self.send(401, "Invalid credentials")

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != "/search":
            return self.send(404, "not found")
        q = parse_qs(u.query).get("q", [""])[0]
        query = f"SELECT name, price FROM products WHERE name LIKE '%{q}%'"   # BUG
        con = sqlite3.connect(DB)
        try:
            rows = con.execute(query).fetchall()
        except sqlite3.Error as e:
            return self.send(500, f"SQL error: {e}")
        finally:
            con.close()
        self.send(200, "\n".join(f"{r[0]} | {r[1]}" for r in rows))


if __name__ == "__main__":
    init_db()
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 19071
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
