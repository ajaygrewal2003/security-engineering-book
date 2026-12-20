# Test fixture for python-sqli-taint.yaml. `semgrep --test rules/` checks that every line after a
# "ruleid:" comment is flagged and every line after an "ok:" comment is not.
from flask import request

SORT = {"id": "id", "-total": "total DESC"}


def concat(db):
    term = request.args.get("q", "")
    # ruleid: python-sqli-taint
    db.execute("SELECT * FROM p WHERE name LIKE '%" + term + "%'")


def fstring(db):
    uid = request.args["id"]
    # ruleid: python-sqli-taint
    db.execute(f"SELECT * FROM u WHERE id = {uid}")


def parameterized(db):
    term = request.args.get("q", "")
    # ok: python-sqli-taint
    db.execute("SELECT * FROM p WHERE name LIKE ?", ("%" + term + "%",))


def cast(db):
    uid = int(request.args["id"])
    # ok: python-sqli-taint
    db.execute(f"SELECT * FROM u WHERE id = {uid}")


def allowlisted(db):
    col = SORT.get(request.args.get("sort"), "id")
    # ok: python-sqli-taint
    db.execute("SELECT * FROM o ORDER BY " + col)
