#!/usr/bin/env python3
"""VULNERABLE wallet: race condition (double spend).

  POST /withdraw   form: amount     -> withdraw from alice's wallet
  GET  /state                       -> {"balance": .., "withdrawn": .., "count": ..}

Classic check-then-act (TOCTOU):
    balance = SELECT balance        <- many requests read 100 at the same time
    fraud_check()                   <- ~50 ms of latency (an external call)
    if balance >= amount: UPDATE balance = balance_read - amount ; record payout
Each concurrent request sees the old balance, so all of them pay out.

Usage: python3 server.py <port>
"""
import json
import os
import sqlite3
import sys
import tempfile
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

DB = os.path.join(tempfile.mkdtemp(prefix="race-lab-"), "wallet.db")


def conn():
    c = sqlite3.connect(DB, timeout=10, isolation_level=None)   # autocommit; explicit BEGIN when needed
    c.execute("PRAGMA journal_mode=WAL")
    return c


def init():
    c = conn()
    c.executescript("""
      CREATE TABLE wallets (id TEXT PRIMARY KEY, balance INTEGER NOT NULL CHECK (balance >= 0));
      CREATE TABLE payouts (id INTEGER PRIMARY KEY AUTOINCREMENT, wallet TEXT, amount INTEGER, idem_key TEXT UNIQUE);
      INSERT INTO wallets VALUES ('alice', 100);
    """)
    c.close()


def fraud_check():
    time.sleep(0.05)   # stands in for a call to a risk-scoring service


def withdraw(amount, idem_key=None):
    c = conn()
    try:
        (balance,) = c.execute("SELECT balance FROM wallets WHERE id = 'alice'").fetchone()   # check
        fraud_check()
        if balance < amount:
            return 409, {"error": "insufficient funds"}
        c.execute("UPDATE wallets SET balance = ? WHERE id = 'alice'", (balance - amount,))    # act (stale!)
        c.execute("INSERT INTO payouts (wallet, amount) VALUES ('alice', ?)", (amount,))
        return 200, {"ok": True, "paid": amount}
    finally:
        c.close()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        if self.path != "/state":
            return self.send(404, {})
        c = conn()
        bal = c.execute("SELECT balance FROM wallets WHERE id='alice'").fetchone()[0]
        total, n = c.execute("SELECT COALESCE(SUM(amount),0), COUNT(*) FROM payouts").fetchone()
        c.close()
        self.send(200, {"balance": bal, "withdrawn": total, "count": n})

    def do_POST(self):
        if self.path != "/withdraw":
            return self.send(404, {})
        f = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
        try:
            amount = int(f.get("amount", ["0"])[0])
        except ValueError:
            return self.send(400, {"error": "bad amount"})
        if amount <= 0:
            return self.send(400, {"error": "bad amount"})
        self.send(*withdraw(amount, self.headers.get("Idempotency-Key")))


class Server(ThreadingHTTPServer):
    request_queue_size = 128


if __name__ == "__main__":
    import atexit, shutil, signal
    atexit.register(shutil.rmtree, os.path.dirname(DB), True)   # delete the temp DB dir on exit
    signal.signal(signal.SIGTERM, lambda *a: sys.exit(0))        # so `kill PID` runs the cleanup too
    init()
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 19105
    try:
        Server(("127.0.0.1", port), Handler).serve_forever()
    except KeyboardInterrupt:
        pass
