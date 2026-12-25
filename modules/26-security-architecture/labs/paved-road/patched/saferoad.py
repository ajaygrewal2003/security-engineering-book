"""
saferoad -- a tiny "paved road" library.

A paved road is a library or platform component that makes the secure way the
*easiest* way, so product engineers get security without having to think about
it. This file is ~420 lines, but it has the same shape as the real ones
(Google's safe SQL/HTML types, Meta's XHP and Hack's typed queries, Rails' and
Django's ORMs and auto-escaping templates, centralized authz services).

It provides three things:

1. A typed query builder (Table/Column/select/insert/Database).
   - Identifiers (table and column names) come only from a static schema that
     is declared in code. They are never taken from request data.
   - Values ALWAYS travel as bound parameters. There is no API that splices a
     value into SQL text.
   - Values are type-checked against the column type, so `owner_id == "1 OR 1=1"`
     raises TypeError instead of reaching the database.
   - Database.fetchall()/execute() refuse raw `str` SQL outright.

2. An auto-escaping HTML template (HtmlTemplate + Markup).
   - Every substituted value is HTML-escaped unless it is explicitly wrapped in
     Markup, the "I promise this is safe" type. Code review and lint can then
     focus on the few places that construct Markup.
   - It uses string.Template ($name), which has no attribute/index access, so a
     template can't be used to reach into Python objects.

3. Centralized, deny-by-default authorization (policy/requires/public/Router).
   - Authorization rules live in ONE registry: (resource_type, action) -> fn.
   - A missing rule means deny.
   - Router.add() refuses to register any handler that has not made an explicit
     authz decision (@requires, @authenticated or @public). Forgetting authz
     becomes a startup crash, not a silent IDOR.
   - Unauthorized access to an existing object returns 404, the same as a
     missing object, so attackers can't enumerate IDs.

What it does NOT cover (be honest in design reviews): business-logic flaws, bad
policy functions (a policy that returns True is still a bug), XSS in JavaScript
contexts or URL attributes (escape per context; see Module 08), second-order
issues in other consumers of the data, and code that bypasses the library
(that is what guard/no_raw_sql.py is for).
"""
from __future__ import annotations

import html
import json
import re
import sqlite3
import string
import threading
from functools import wraps
from http.server import BaseHTTPRequestHandler
from types import SimpleNamespace
from typing import Any, Callable
from urllib.parse import parse_qs, urlparse

# --------------------------------------------------------------------------
# 1. Typed query builder
# --------------------------------------------------------------------------
_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SQLTYPE = {int: "INTEGER", str: "TEXT"}


class Cond:
    """A SQL boolean expression that carries its own bound parameters."""

    def __init__(self, sql: str, params: list[Any]):
        self.sql, self.params = sql, params

    def __and__(self, other: "Cond") -> "Cond":
        return Cond(f"({self.sql}) AND ({other.sql})", self.params + other.params)

    def __or__(self, other: "Cond") -> "Cond":
        return Cond(f"({self.sql}) OR ({other.sql})", self.params + other.params)


class Column:
    def __init__(self, table: "Table", name: str, pytype: type):
        if not _IDENT.match(name):
            raise ValueError(f"bad column name {name!r}")
        if pytype not in _SQLTYPE:
            raise ValueError(f"unsupported column type {pytype}")
        self.table, self.name, self.pytype = table, name, pytype

    @property
    def qname(self) -> str:
        return f'"{self.table.name}"."{self.name}"'

    def check(self, value: Any) -> Any:
        ok = isinstance(value, self.pytype) and not (self.pytype is int and isinstance(value, bool))
        if not ok:
            raise TypeError(
                f"{self.table.name}.{self.name} expects {self.pytype.__name__}, got {type(value).__name__}"
            )
        return value

    def __eq__(self, value: Any) -> Cond:  # type: ignore[override]
        return Cond(f"{self.qname} = ?", [self.check(value)])

    def __ne__(self, value: Any) -> Cond:  # type: ignore[override]
        return Cond(f"{self.qname} <> ?", [self.check(value)])

    __hash__ = object.__hash__

    def contains(self, needle: str) -> Cond:
        """Substring match. LIKE wildcards in the *value* are escaped too, so
        user input can't turn 'a' into '%' and match everything."""
        self.check(needle)
        esc = needle.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        return Cond(f"{self.qname} LIKE ? ESCAPE '\\'", [f"%{esc}%"])


class Table:
    def __init__(self, name: str, **columns: type):
        if not _IDENT.match(name):
            raise ValueError(f"bad table name {name!r}")
        self.name = name
        self.columns = {c: Column(self, c, t) for c, t in columns.items()}
        self.c = SimpleNamespace(**self.columns)

    def ddl(self) -> str:
        cols = []
        for c in self.columns.values():
            pk = " PRIMARY KEY" if c.name == "id" else ""
            cols.append(f'"{c.name}" {_SQLTYPE[c.pytype]}{pk}')
        return f'CREATE TABLE "{self.name}" ({", ".join(cols)})'


class Query:
    """Base class: anything Database accepts. Always (sql, params)."""

    def build(self) -> tuple[str, tuple]:
        raise NotImplementedError


class Select(Query):
    def __init__(self, table: Table, cols: tuple[Column, ...]):
        for c in cols:
            if not isinstance(c, Column) or c.table is not table:
                raise TypeError("select() takes Column objects from the same table")
        self.table, self.cols, self._where = table, cols or tuple(table.columns.values()), None

    def where(self, cond: Cond) -> "Select":
        if not isinstance(cond, Cond):
            raise TypeError("where() takes a Cond built from columns, not a string")
        self._where = cond if self._where is None else (self._where & cond)
        return self

    def build(self) -> tuple[str, tuple]:
        sql = f'SELECT {", ".join(c.qname for c in self.cols)} FROM "{self.table.name}"'
        params: list[Any] = []
        if self._where is not None:
            sql += f" WHERE {self._where.sql}"
            params = self._where.params
        return sql, tuple(params)


class Insert(Query):
    def __init__(self, table: Table, values: dict[str, Any]):
        for k, v in values.items():
            if k not in table.columns:
                raise KeyError(f"{table.name} has no column {k!r}")
            table.columns[k].check(v)
        self.table, self.values = table, values

    def build(self) -> tuple[str, tuple]:
        names = ", ".join(f'"{k}"' for k in self.values)
        marks = ", ".join("?" for _ in self.values)
        return f'INSERT INTO "{self.table.name}" ({names}) VALUES ({marks})', tuple(self.values.values())


def select(table: Table, *cols: Column) -> Select:
    return Select(table, cols)


def insert(table: Table, **values: Any) -> Insert:
    return Insert(table, values)


class Database:
    """The only door to the database. It accepts Query objects, never strings."""

    def __init__(self, path: str = ":memory:"):
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._lock = threading.Lock()

    def create(self, table: Table) -> None:
        with self._lock:
            self._conn.execute(table.ddl())

    def _run(self, q: Query) -> sqlite3.Cursor:
        if not isinstance(q, Query):
            raise TypeError("raw SQL strings are not accepted; build the query with saferoad.select/insert")
        sql, params = q.build()
        return self._conn.execute(sql, params)

    def fetchall(self, q: Query) -> list[tuple]:
        with self._lock:
            return self._run(q).fetchall()

    def fetchone(self, q: Query):
        with self._lock:
            return self._run(q).fetchone()

    def execute(self, q: Query) -> int:
        with self._lock:
            cur = self._run(q)
            self._conn.commit()
            return cur.lastrowid


# --------------------------------------------------------------------------
# 2. Auto-escaping templates
# --------------------------------------------------------------------------
class Markup(str):
    """A string that is already safe HTML. Constructing one is a security
    decision; grep/lint for `Markup(` in code review."""


class HtmlTemplate:
    """HTML-body/attribute-value context escaping for $placeholders.
    Every value is escaped (quote=True, so it's also safe inside quoted
    attributes) unless it's a Markup instance."""

    def __init__(self, src: str):
        self._t = string.Template(src)

    def render(self, **values: Any) -> Markup:
        safe = {k: v if isinstance(v, Markup) else html.escape(str(v), quote=True) for k, v in values.items()}
        return Markup(self._t.substitute(safe))


# Default headers every HTML response gets: the second layer behind escaping.
SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}

# --------------------------------------------------------------------------
# 3. Centralized, deny-by-default authorization
# --------------------------------------------------------------------------
class HttpError(Exception):
    status = 500
    message = "error"


class Unauthenticated(HttpError):
    status, message = 401, "login required"


class NotFound(HttpError):
    status, message = 404, "not found"


class BadRequest(HttpError):
    status, message = 400, "bad request"


_POLICIES: dict[tuple[str, str], Callable[[dict, Any], bool]] = {}


def policy(resource_type: str, action: str):
    """Register the single rule for (resource_type, action)."""

    def deco(fn):
        key = (resource_type, action)
        if key in _POLICIES:
            raise RuntimeError(f"duplicate policy for {key}")
        _POLICIES[key] = fn
        return fn

    return deco


def is_allowed(user: dict | None, resource_type: str, action: str, obj: Any) -> bool:
    rule = _POLICIES.get((resource_type, action))
    if user is None or rule is None:  # deny by default
        return False
    try:
        return rule(user, obj) is True  # only literal True allows
    except Exception:
        return False  # a crashing policy fails closed


def requires(action: str, resource_type: str, loader: Callable[..., Any]):
    """Load the object and authorize BEFORE the handler runs. The handler
    receives the already-authorized object as `ctx.resource`."""

    def deco(fn):
        @wraps(fn)
        def wrapper(ctx, **params):
            if ctx.user is None:
                raise Unauthenticated()
            obj = loader(ctx, **params)
            if obj is None or not is_allowed(ctx.user, resource_type, action, obj):
                raise NotFound()  # 404, not 403: don't confirm the ID exists
            ctx.resource = obj
            return fn(ctx, **params)

        wrapper._authz = ("requires", resource_type, action)
        return wrapper

    return deco


def authenticated(fn):
    """For collection endpoints whose queries are scoped to ctx.user by
    construction (e.g. 'my notes'). Still an explicit, reviewable decision."""

    @wraps(fn)
    def wrapper(ctx, **params):
        if ctx.user is None:
            raise Unauthenticated()
        return fn(ctx, **params)

    wrapper._authz = ("authenticated",)
    return wrapper


def public(fn):
    """Explicit opt-out. Should be rare and easy to audit (grep '@public')."""
    fn._authz = ("public",)
    return fn


class Router:
    def __init__(self):
        self.routes: list[tuple[str, re.Pattern, Callable]] = []

    def add(self, method: str, pattern: str, fn: Callable) -> None:
        if not hasattr(fn, "_authz"):
            raise RuntimeError(
                f"route {method} {pattern} -> {fn.__name__} has no authz decision; "
                "decorate it with @requires, @authenticated or @public"
            )
        self.routes.append((method, re.compile(pattern + r"\Z"), fn))

    def route(self, method: str, pattern: str):
        def deco(fn):
            self.add(method, pattern, fn)
            return fn

        return deco

    def match(self, method: str, path: str):
        for m, rx, fn in self.routes:
            mo = rx.match(path)
            if m == method and mo:
                return fn, mo.groupdict()
        return None, {}


# --------------------------------------------------------------------------
# HTTP adapter: one place that maps requests -> handlers and errors -> codes.
# --------------------------------------------------------------------------
class Request:
    def __init__(self, user, query: dict, body: dict):
        self.user, self.query, self.body, self.resource = user, query, body, None

    def arg(self, name: str, default: str = "") -> str:
        return self.query.get(name, [default])[0]


class Response:
    def __init__(self, status: int, body: Any, ctype: str = "application/json"):
        self.status, self.body, self.ctype = status, body, ctype


def json_response(obj: Any, status: int = 200) -> Response:
    return Response(status, json.dumps(obj))


def html_response(markup: Markup, status: int = 200) -> Response:
    if not isinstance(markup, Markup):
        raise TypeError("html_response() takes Markup (render it through HtmlTemplate)")
    return Response(status, str(markup), "text/html; charset=utf-8")


def make_handler(router: Router, authenticate: Callable[[str], dict | None]):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _dispatch(self, method: str):
            u = urlparse(self.path)
            fn, params = router.match(method, u.path)
            try:
                if fn is None:
                    raise NotFound()
                body = {}
                if method == "POST":
                    n = int(self.headers.get("Content-Length", 0) or 0)
                    try:
                        body = json.loads(self.rfile.read(n) or b"{}")
                    except json.JSONDecodeError:
                        raise BadRequest()
                    if not isinstance(body, dict):      # handlers expect an object: [1,2] -> 400
                        raise BadRequest()
                token = self.headers.get("Authorization", "").removeprefix("Bearer ").strip()
                ctx = Request(authenticate(token), parse_qs(u.query), body)
                resp = fn(ctx, **params)
            except HttpError as e:
                resp = json_response({"error": e.message}, e.status)
            except (TypeError, ValueError, KeyError):
                resp = json_response({"error": "bad request"}, 400)  # never echo internals
            data = resp.body.encode()
            self.send_response(resp.status)
            self.send_header("Content-Type", resp.ctype)
            self.send_header("Content-Length", str(len(data)))
            for k, v in SECURITY_HEADERS.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            self._dispatch("GET")

        def do_POST(self):
            self._dispatch("POST")

    return Handler
