#!/usr/bin/env python3
"""PATCHED shop app.

Fixes:
  * Every query is a constant SQL string with `?` placeholders. The data is
    sent to SQLite separately via sqlite3_bind_*, so it can never become code.
  * Login fetches the user by name and compares the password hash in Python
    with a constant-time comparison, so the query has no password logic at all.
  * LIKE wildcards in user input are escaped (a correctness/DoS fix, not an
    injection fix).
  * Generic error messages; details go to the server log only.

Same interface as vulnerable/server.py.
"""
import hashlib
import hmac
import os
import sqlite3
import sys
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

DB = os.path.join(tempfile.mkdtemp(prefix="sqli-lab-"), "shop.db")


def h(pw):
    # Lab simplification. Real systems: argon2id/scrypt/bcrypt with per-user salt (Module 05).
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


def like_escape(s):
    return s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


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
        con = sqlite3.connect(DB)
        try:
            row = con.execute(
                "SELECT id, username, role, password_hash FROM users WHERE username = ?",
                (username,),
            ).fetchone()
        except sqlite3.Error:
            return self.send(500, "internal error")
        finally:
            con.close()
        if row and hmac.compare_digest(row[3], h(password)):
            return self.send(200, f"Welcome {row[1]} ({row[2]})")
        self.send(401, "Invalid credentials")

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != "/search":
            return self.send(404, "not found")
        q = parse_qs(u.query).get("q", [""])[0]
        con = sqlite3.connect(DB)
        try:
            rows = con.execute(
                "SELECT name, price FROM products WHERE name LIKE ? ESCAPE '\\'",
                (f"%{like_escape(q)}%",),
            ).fetchall()
        except sqlite3.Error:
            return self.send(500, "internal error")
        finally:
            con.close()
        self.send(200, "\n".join(f"{r[0]} | {r[1]}" for r in rows))


if __name__ == "__main__":
    init_db()
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 19071
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
