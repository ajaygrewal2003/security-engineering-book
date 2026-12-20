#!/usr/bin/env python3
"""
Notes service -- VULNERABLE version ("every team rolls its own").

This is what a typical service looks like before a security team ships a paved
road. Nothing here is exotic. Each bug is a decision every engineer has to get
right by hand, every time:

  * SQL is built with f-strings.            -> SQL injection   (GET /search)
  * HTML is built with str.format().        -> stored XSS      (GET /notes/<id>)
  * Each handler decides authz by itself,   -> IDOR            (GET /notes/<id>)
    and this one forgot.

Note that the INSERT in POST /notes *is* parameterized: one engineer remembered
and another didn't. Relying on everybody remembering is how a fleet of 500
services ends up with 30 SQL injections. Module 26 is about removing the
"remembering" from the equation.

Usage: python3 app.py <port>        (binds 127.0.0.1 only)
"""
import hashlib
import json
import re
import secrets
import sqlite3
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

DB = sqlite3.connect(":memory:", check_same_thread=False)
LOCK = threading.Lock()
SESSIONS: dict[str, dict] = {}


def pw_hash(pw: str) -> str:
    # Lab shortcut. Real systems use a slow KDF (argon2id/scrypt/bcrypt) -- Module 05.
    return hashlib.sha256(pw.encode()).hexdigest()


def init_db() -> None:
    DB.executescript(
        """
        CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, pw TEXT);
        CREATE TABLE notes (id INTEGER PRIMARY KEY, owner_id INTEGER, title TEXT, body TEXT);
        """
    )
    DB.execute("INSERT INTO users VALUES (1, 'alice', ?)", (pw_hash("alice-pw"),))
    DB.execute("INSERT INTO users VALUES (2, 'bob', ?)", (pw_hash("bob-pw"),))
    DB.execute("INSERT INTO notes VALUES (1, 1, 'groceries', 'milk, eggs')")
    DB.execute("INSERT INTO notes VALUES (2, 2, 'bob private', 'FLAG{bob-private-note}')")
    DB.commit()


# Hand-rolled HTML "template". str.format() does no escaping at all.
NOTE_PAGE = "<!doctype html><html><body><h1>{title}</h1><div class='body'>{body}</div></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # keep test output quiet
        pass

    # --- helpers -----------------------------------------------------------
    def send(self, code: int, body, ctype: str = "application/json") -> None:
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def current_user(self):
        token = self.headers.get("Authorization", "").removeprefix("Bearer ").strip()
        return SESSIONS.get(token)

    def read_json(self) -> dict:
        n = int(self.headers.get("Content-Length", 0) or 0)
        return json.loads(self.rfile.read(n) or b"{}")

    # --- routes ------------------------------------------------------------
    def do_POST(self):
        path = urlparse(self.path).path
        if path == "/login":
            d = self.read_json()
            with LOCK:
                row = DB.execute(
                    "SELECT id, username FROM users WHERE username = ? AND pw = ?",
                    (d.get("username", ""), pw_hash(d.get("password", ""))),
                ).fetchone()
            if not row:
                return self.send(401, json.dumps({"error": "bad credentials"}))
            token = secrets.token_hex(16)
            SESSIONS[token] = {"id": row[0], "username": row[1]}
            return self.send(200, json.dumps({"token": token}))

        if path == "/notes":
            user = self.current_user()
            if not user:
                return self.send(401, json.dumps({"error": "login required"}))
            d = self.read_json()
            with LOCK:
                cur = DB.execute(
                    "INSERT INTO notes (owner_id, title, body) VALUES (?, ?, ?)",
                    (user["id"], str(d.get("title", "")), str(d.get("body", ""))),
                )
                DB.commit()
            return self.send(201, json.dumps({"id": cur.lastrowid}))
        return self.send(404, json.dumps({"error": "not found"}))

    def do_GET(self):
        u = urlparse(self.path)
        user = self.current_user()
        if not user:
            return self.send(401, json.dumps({"error": "login required"}))

        if u.path == "/search":
            q = parse_qs(u.query).get("q", [""])[0]
            # BUG 1: attacker-controlled q is spliced into SQL text.
            sql = f"SELECT id, title, body FROM notes WHERE owner_id = {user['id']} AND title LIKE '%{q}%'"
            try:
                with LOCK:
                    rows = DB.execute(sql).fetchall()
            except sqlite3.Error as e:  # BUG 1b: DB errors leak to the client
                return self.send(500, json.dumps({"error": str(e)}))
            return self.send(200, json.dumps([{"id": r[0], "title": r[1], "body": r[2]} for r in rows]))

        m = re.fullmatch(r"/notes/(\d+)", u.path)
        if m:
            with LOCK:
                row = DB.execute(
                    "SELECT id, owner_id, title, body FROM notes WHERE id = ?", (int(m[1]),)
                ).fetchone()
            if not row:
                return self.send(404, json.dumps({"error": "not found"}))
            # BUG 2: no check that row[1] == user["id"]  (IDOR)
            # BUG 3: title/body are inserted into HTML unescaped (stored XSS)
            return self.send(200, NOTE_PAGE.format(title=row[2], body=row[3]), "text/html; charset=utf-8")

        return self.send(404, json.dumps({"error": "not found"}))


def main() -> None:
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 23001
    init_db()
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"vulnerable notes app on http://127.0.0.1:{port}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
