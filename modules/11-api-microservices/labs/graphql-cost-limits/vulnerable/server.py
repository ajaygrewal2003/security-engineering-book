#!/usr/bin/env python3
"""Lab 11.1 (VULNERABLE): a GraphQL endpoint with no query limits.

POST /graphql   body: {"query": "..."}  or a batch: [{"query": ...}, ...]
                header X-User-Id: <int>  (the authenticated viewer, set by the gateway)

Problems, all on purpose:
  * no depth limit: cyclic relations (Post.author -> User.posts -> ...) nest forever
  * no cost analysis: the server only learns a query is expensive by running it
  * no alias cap: one field can be requested hundreds of times under different names
  * unbounded batching: an array of operations multiplies everything again
  * introspection on, and User.email returned to anyone (no field-level authz)

The response carries extensions.resolverCalls so you can see the work done.
Usage: python3 server.py <port>
"""
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "support"))
import minigql  # noqa: E402


def run_one(op, viewer):
    ctx = minigql.Context(viewer_id=viewer, field_authz=False)
    try:
        doc = minigql.parse(op.get("query", ""))
        data = minigql.execute(doc, ctx)          # straight to execution
        return {"data": data, "extensions": {"resolverCalls": ctx.resolver_calls}}
    except minigql.BadArgument:
        raise                                     # a client error: do_POST answers 400
    except (minigql.GraphQLError, RecursionError) as e:
        return {"errors": [{"message": str(e)}], "extensions": {"resolverCalls": ctx.resolver_calls}}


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
        try:
            payload = json.loads(self.rfile.read(n) or b"{}")
        except ValueError:
            return self._send(400, {"errors": [{"message": "bad JSON"}]})
        viewer = self.headers.get("X-User-Id")
        viewer = int(viewer) if viewer and viewer.isdigit() else None
        try:
            if isinstance(payload, list):                   # batching, unbounded
                return self._send(200, [run_one(op, viewer) for op in payload])
            return self._send(200, run_one(payload, viewer))
        except minigql.BadArgument as e:                    # e.g. first: "x" -> 400, not a crash
            return self._send(400, {"errors": [{"message": str(e)}]})


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 19201
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
