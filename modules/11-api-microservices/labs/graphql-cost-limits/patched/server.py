#!/usr/bin/env python3
"""Lab 11.1 (PATCHED): the same GraphQL endpoint with static validation
that runs BEFORE any resolver executes.

Limits (all checked on the parsed document, zero resolver calls on reject):
  * MAX_QUERY_BYTES  - bounds parser work and recursion
  * MAX_DEPTH        - deepest nesting of selection sets
  * MAX_ALIASES      - aliased fields per request
  * MAX_PAGE         - `first` must be 1..MAX_PAGE on list fields
  * MAX_COST         - static upper bound on resolver calls, summed over the batch
  * MAX_BATCH        - operations per HTTP request
  * introspection off unless GQL_INTROSPECTION=1 (dev only)
  * field-level authz: User.email only for the viewer's own user

Usage: python3 server.py <port>
"""
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "support"))
import minigql  # noqa: E402
from minigql import SCHEMA, GraphQLError  # noqa: E402

MAX_QUERY_BYTES = 4096
MAX_DEPTH = 6
MAX_ALIASES = 5
MAX_PAGE = 50
MAX_COST = 2000
MAX_BATCH = 3
INTROSPECTION = os.environ.get("GQL_INTROSPECTION") == "1"


def analyze(selections, type_name="Query", depth=1, multiplier=1):
    """Walk the document once. Return (max_depth, aliases, cost).

    cost is an upper bound on resolver calls: each field costs 1 per parent
    object, and a list multiplies its children by `first` (or the schema's
    assumed_size when `first` is absent).
    """
    max_depth, aliases, cost = depth, 0, 0
    for f in selections:
        if f.name.startswith("__") and not INTROSPECTION:
            raise GraphQLError("introspection is disabled")
        spec = SCHEMA[type_name].get(f.name)
        if spec is None:
            raise GraphQLError(f"Cannot query field '{f.name}' on type '{type_name}'")
        if f.alias:
            aliases += 1
        cost += multiplier
        if spec["kind"] == "scalar" or f.selections is None:
            continue
        size = 1
        if spec["kind"] == "list":
            first = f.args.get("first")
            if first is None:
                size = spec["assumed_size"]
            elif not isinstance(first, int) or isinstance(first, bool) or not 1 <= first <= MAX_PAGE:
                raise GraphQLError(f"'first' must be an integer in 1..{MAX_PAGE}")
            else:
                size = first
        d, a, c = analyze(f.selections, spec["type"], depth + 1, multiplier * size)
        max_depth, aliases, cost = max(max_depth, d), aliases + a, cost + c
        if depth > MAX_DEPTH:          # early exit keeps the walk itself cheap
            break
    return max_depth, aliases, cost


def validate(op):
    q = op.get("query", "") if isinstance(op, dict) else ""
    if not isinstance(q, str) or len(q.encode()) > MAX_QUERY_BYTES:
        raise GraphQLError(f"query must be a string of at most {MAX_QUERY_BYTES} bytes")
    try:
        doc = minigql.parse(q)
    except RecursionError:
        raise GraphQLError("query nesting too deep")
    depth, aliases, cost = analyze(doc)
    if depth > MAX_DEPTH:
        raise GraphQLError(f"query depth {depth} exceeds {MAX_DEPTH}")
    if aliases > MAX_ALIASES:
        raise GraphQLError(f"{aliases} aliases exceeds {MAX_ALIASES}")
    return doc, aliases, cost


def handle(payload, viewer):
    batch = payload if isinstance(payload, list) else [payload]
    if not 1 <= len(batch) <= MAX_BATCH:
        return 400, {"errors": [{"message": f"batch size must be 1..{MAX_BATCH}"}],
                     "extensions": {"resolverCalls": 0}}
    docs, total_cost, total_aliases = [], 0, 0
    try:
        for op in batch:                       # validate EVERYTHING before running ANYTHING
            doc, aliases, cost = validate(op)
            docs.append(doc); total_cost += cost; total_aliases += aliases
        if total_aliases > MAX_ALIASES:
            raise GraphQLError(f"{total_aliases} aliases in batch exceeds {MAX_ALIASES}")
        if total_cost > MAX_COST:
            raise GraphQLError(f"query cost {total_cost} exceeds {MAX_COST}")
    except GraphQLError as e:
        return 400, {"errors": [{"message": str(e)}], "extensions": {"resolverCalls": 0}}

    results = []
    for doc in docs:
        ctx = minigql.Context(viewer_id=viewer, field_authz=True)
        try:
            results.append({"data": minigql.execute(doc, ctx),
                            "extensions": {"resolverCalls": ctx.resolver_calls}})
        except GraphQLError as e:
            results.append({"errors": [{"message": str(e)}],
                            "extensions": {"resolverCalls": ctx.resolver_calls}})
    return 200, (results if isinstance(payload, list) else results[0])


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.path != "/graphql":
            return self._send(404, {"error": "not found"})
        n = int(self.headers.get("Content-Length") or 0)
        if n > 64 * 1024:
            return self._send(413, {"errors": [{"message": "request too large"}]})
        try:
            payload = json.loads(self.rfile.read(n) or b"{}")
        except ValueError:
            return self._send(400, {"errors": [{"message": "bad JSON"}]})
        viewer = self.headers.get("X-User-Id")
        viewer = int(viewer) if viewer and viewer.isdigit() else None
        code, obj = handle(payload, viewer)
        return self._send(code, obj)


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 19201
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
