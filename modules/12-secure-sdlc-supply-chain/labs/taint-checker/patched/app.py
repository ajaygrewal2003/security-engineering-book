"""Shop admin helpers, patched. Same functions, same behaviour for legitimate input.

Run the analyzer:   python3 ../exploit/taint_check.py app.py    (expect 0 findings)
"""
import os  # noqa: F401  (kept so the diff against vulnerable/ is minimal)
import re
import sqlite3
import subprocess

from webstub import request

db = sqlite3.connect(":memory:")
db.executescript(
    """
    CREATE TABLE products(id INTEGER PRIMARY KEY, name TEXT, price REAL);
    CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT, password_hash TEXT);
    CREATE TABLE orders(id INTEGER PRIMARY KEY, total REAL, created TEXT);
    INSERT INTO products(name, price) VALUES ('Teapot', 20.0), ('Kettle', 35.0);
    INSERT INTO users(username, password_hash) VALUES ('admin', 'pbkdf2$admin-hash');
    INSERT INTO orders(total, created) VALUES (55.0, '2026-01-02');
    """
)

# Identifiers cannot be bound as parameters, so map user tokens to SQL we wrote ourselves.
SORT_COLUMNS = {"id": "id", "total": "total", "-total": "total DESC", "created": "created"}
ARCHIVE_NAME = re.compile(r"^[A-Za-z0-9_-]{1,32}$")


def count_products():
    return db.execute("SELECT count(*) FROM products").fetchone()[0]


def search_products():
    term = request.args.get("q", "")
    sql = "SELECT name, price FROM products WHERE name LIKE ?"  # FIX 1: placeholder
    return db.execute(sql, ("%" + term + "%",)).fetchall()


def user_by_id():
    uid = int(request.args["id"])  # FIX 2: type conversion is a sanitizer for SQL
    return db.execute("SELECT id, username FROM users WHERE id = ?", (uid,)).fetchone()


def order_report():
    col = request.args.get("sort", "id")
    order_sql = SORT_COLUMNS.get(col, "id")  # FIX 3: allowlist lookup, the value is ours
    query = "SELECT id, total FROM orders ORDER BY %s" % order_sql
    cur = db.cursor()
    cur.execute(query)
    return cur.fetchall()


def ping_host():
    host = request.args.get("host")
    target = host.strip()
    # FIX 4: argv list, no shell, and "--" so a leading "-" can't become an option.
    subprocess.run(["ping", "-c", "1", "--", target], shell=False, check=False)


def archive_data():
    name = input("archive name: ")
    if not ARCHIVE_NAME.match(name):
        raise ValueError("invalid archive name")
    # FIX 5: argv list. Even a hostile name is one argument to tar, never shell syntax.
    subprocess.run(["tar", "czf", f"/tmp/{name}.tgz", "data/"], check=False)
