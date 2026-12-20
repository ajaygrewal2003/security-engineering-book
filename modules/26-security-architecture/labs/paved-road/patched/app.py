#!/usr/bin/env python3
"""
Notes service -- PATCHED version, rebuilt on the `saferoad` paved road.

Same HTTP interface as vulnerable/app.py. Notice what the product engineer
no longer has to remember:
  * there is no SQL text in this file at all       -> no SQLi
  * the page goes through HtmlTemplate             -> no XSS (escaping by default)
  * GET /notes/<id> can't be registered without     -> no IDOR (deny by default)
    an authz decision; the rule lives in one place

Usage: python3 app.py <port>        (binds 127.0.0.1 only)
"""
import hashlib
import secrets
import sys
from http.server import ThreadingHTTPServer

from saferoad import (
    Database, HtmlTemplate, Router, Table, authenticated, html_response, insert,
    json_response, make_handler, policy, public, requires, select,
)

USERS = Table("users", id=int, username=str, pw=str)
NOTES = Table("notes", id=int, owner_id=int, title=str, body=str)

db = Database()
router = Router()
SESSIONS: dict[str, dict] = {}


def pw_hash(pw: str) -> str:
    return hashlib.sha256(pw.encode()).hexdigest()  # lab shortcut; use argon2id in real life


def init_db() -> None:
    db.create(USERS)
    db.create(NOTES)
    db.execute(insert(USERS, id=1, username="alice", pw=pw_hash("alice-pw")))
    db.execute(insert(USERS, id=2, username="bob", pw=pw_hash("bob-pw")))
    db.execute(insert(NOTES, id=1, owner_id=1, title="groceries", body="milk, eggs"))
    db.execute(insert(NOTES, id=2, owner_id=2, title="bob private", body="FLAG{bob-private-note}"))


# ---- authorization rules: the ONE place that says who may do what ----------
@policy("note", "read")
def can_read_note(user, note) -> bool:
    return note["owner_id"] == user["id"]


# ---- loaders: turn path params into domain objects -------------------------
def load_note(ctx, note_id: str):
    row = db.fetchone(
        select(NOTES, NOTES.c.id, NOTES.c.owner_id, NOTES.c.title, NOTES.c.body).where(NOTES.c.id == int(note_id))
    )
    return None if row is None else dict(zip(("id", "owner_id", "title", "body"), row))


NOTE_PAGE = HtmlTemplate(
    "<!doctype html><html><body><h1>$title</h1><div class='body'>$body</div></body></html>"
)


# ---- routes -----------------------------------------------------------------
@router.route("POST", "/login")
@public
def login(ctx):
    row = db.fetchone(
        select(USERS, USERS.c.id, USERS.c.username).where(
            (USERS.c.username == str(ctx.body.get("username", ""))) & (USERS.c.pw == pw_hash(str(ctx.body.get("password", ""))))
        )
    )
    if not row:
        return json_response({"error": "bad credentials"}, 401)
    token = secrets.token_hex(16)
    SESSIONS[token] = {"id": row[0], "username": row[1]}
    return json_response({"token": token})


@router.route("POST", "/notes")
@authenticated
def create_note(ctx):
    new_id = db.execute(
        insert(NOTES, owner_id=ctx.user["id"], title=str(ctx.body.get("title", "")), body=str(ctx.body.get("body", "")))
    )
    return json_response({"id": new_id}, 201)


@router.route("GET", "/search")
@authenticated
def search(ctx):
    rows = db.fetchall(
        select(NOTES, NOTES.c.id, NOTES.c.title, NOTES.c.body).where(
            (NOTES.c.owner_id == ctx.user["id"]) & NOTES.c.title.contains(ctx.arg("q"))
        )
    )
    return json_response([{"id": r[0], "title": r[1], "body": r[2]} for r in rows])


@router.route("GET", r"/notes/(?P<note_id>\d+)")
@requires("read", "note", loader=load_note)
def show_note(ctx, note_id):
    note = ctx.resource  # already loaded AND authorized
    return html_response(NOTE_PAGE.render(title=note["title"], body=note["body"]))


def main() -> None:
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 23002
    init_db()
    handler = make_handler(router, lambda tok: SESSIONS.get(tok))
    srv = ThreadingHTTPServer(("127.0.0.1", port), handler)
    print(f"patched notes app on http://127.0.0.1:{port}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
