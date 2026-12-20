"""Shop admin helpers. INTENTIONALLY VULNERABLE: five injection bugs for the taint checker to find.

Run the analyzer:   python3 ../exploit/taint_check.py app.py
"""
import os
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


def count_products():
    # Safe: constant SQL, no user input. A good analyzer must NOT flag this.
    return db.execute("SELECT count(*) FROM products").fetchone()[0]


def search_products():
    term = request.args.get("q", "")
    sql = "SELECT name, price FROM products WHERE name LIKE '%" + term + "%'"  # BUG 1: concatenation
    return db.execute(sql).fetchall()


def user_by_id():
    uid = request.args["id"]
    return db.execute(f"SELECT id, username FROM users WHERE id = {uid}").fetchone()  # BUG 2: f-string


def order_report():
    col = request.args.get("sort", "id")
    query = "SELECT id, total FROM orders ORDER BY %s" % col  # BUG 3: %-formatting
    cur = db.cursor()
    cur.execute(query)
    return cur.fetchall()


def ping_host():
    host = request.args.get("host")
    target = host.strip()
    os.system("ping -c 1 " + target)  # BUG 4: shell command built from input


def archive_data():
    name = input("archive name: ")
    cmd = "tar czf /tmp/{}.tgz data/".format(name)
    subprocess.run(cmd, shell=True)  # BUG 5: shell=True with a formatted string
