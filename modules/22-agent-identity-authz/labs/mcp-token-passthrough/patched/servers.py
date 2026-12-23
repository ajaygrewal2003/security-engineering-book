"""
Lab 22.2 (PATCHED): audience validation at every hop, and separate upstream tokens.

  client --Bearer T1 (aud=files-mcp)--> files-mcp --Bearer T2 (aud=files-api, azp=files-mcp,
                                                              act=files-mcp, sub=alice)--> files-api
  * files-mcp accepts only tokens whose aud is its own resource identifier
    (RFC 8707 resource indicators + RFC 9068 JWT access tokens).
  * files-mcp exchanges T1 for T2 (RFC 8693) using its OWN client identity. It
    never forwards T1.
  * files-api accepts only aud=files-api tokens obtained by an allowed client
    (azp=files-mcp), so a token issued to the MCP server can't be replayed at the API.
  * files-api enforces scope on EVERY method: GET needs files:read, DELETE needs
    files:write or files:delete. The downscoped T2 (files:read) can list but not delete.

--- original vulnerable description follows for comparison ---
VULNERABLE version proxied an upstream API with TOKEN PASSTHROUGH.

  client (Alice's MCP host) --Bearer T--> files-mcp (proxy) --Bearer T--> files-api (upstream)

Problems:
  * files-mcp never checks that T was issued FOR files-mcp (audience). Any token
    from the same IdP works, including one Alice gave to some other MCP server.
  * files-mcp forwards T as-is. files-api therefore has to accept tokens whose
    audience is the MCP server, so anyone holding such a token can skip the
    proxy (and its read-only policy) and call files-api directly.
The MCP authorization spec forbids exactly this: servers MUST validate that tokens
were issued for them and MUST NOT pass client tokens through to upstream APIs.

Run: python3 servers.py <proxy_port> <upstream_port>
"""
import json
import os
import re
import sys
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import tokens  # noqa: E402

ALLOWED_UPSTREAM_CLIENTS = {"files-mcp"}
REQUIRED_SCOPES = {"GET": {"files:read"}, "DELETE": {"files:write", "files:delete"}}  # any one of
MCP_RESOURCE = "files-mcp"
FILES = {"f1": {"owner": "alice", "name": "salaries.xlsx"}, "f2": {"owner": "alice", "name": "roadmap.md"}}
UPSTREAM = None


class Base(BaseHTTPRequestHandler):
    def send_json(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def bearer(self):
        a = self.headers.get("Authorization", "")
        return a[7:] if a.startswith("Bearer ") else ""

    def log_message(self, *a):
        pass


# ------------------------------------------------------------------ upstream: files-api (+ lab IdP)
class Upstream(Base):
    def claims(self):
        try:
            c = tokens.verify(self.bearer())
        except Exception:
            return None
        if c.get("aud") != "files-api" or c.get("azp") not in ALLOWED_UPSTREAM_CLIENTS:
            return None                                  # PATCH: audience + authorized party
        return c

    def require_scope(self, c) -> bool:
        """PATCH: the token must carry at least one scope that allows this HTTP method."""
        granted = set(str(c.get("scope", "")).split())
        if granted & REQUIRED_SCOPES.get(self.command, set()):
            return True
        need = " ".join(sorted(REQUIRED_SCOPES.get(self.command, set()))) or "none"
        b = json.dumps({"error": "insufficient_scope", "required_any_of": need}).encode()
        self.send_response(403)
        self.send_header("WWW-Authenticate", f'Bearer error="insufficient_scope", scope="{need}"')
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)
        return False

    def do_GET(self):
        if self.path.startswith("/idp/issue?"):      # lab stand-in for a completed OAuth flow
            q = dict(urllib.parse.parse_qsl(self.path.split("?", 1)[1]))
            t = tokens.mint({"iss": "idp", "sub": q["sub"], "aud": q["aud"], "azp": q.get("client", "mcp-host"),
                             "scope": q.get("scope", "files:read"), "exp": int(time.time()) + 3600})
            return self.send_json(200, {"access_token": t})
        c = self.claims()
        if not c:
            return self.send_json(401, {"error": "invalid_token"})
        if not self.require_scope(c):                    # PATCH: scope checked on GET too
            return
        if self.path == "/files":
            return self.send_json(200, [dict(id=k, **v) for k, v in FILES.items() if v["owner"] == c["sub"]])
        self.send_json(404, {})

    def do_DELETE(self):
        c = self.claims()
        if not c:
            return self.send_json(401, {"error": "invalid_token"})
        if not self.require_scope(c):                    # PATCH: files:read can't delete
            return
        m = re.fullmatch(r"/files/(\w+)", self.path)
        if m and m.group(1) in FILES and FILES[m.group(1)]["owner"] == c["sub"]:
            del FILES[m.group(1)]
            return self.send_json(200, {"deleted": m.group(1)})
        self.send_json(404, {})


def exchange_for_upstream(client_claims: dict) -> str:
    """Stand-in for an RFC 8693 call to the IdP, authenticated with files-mcp's own
    client credentials. Scope is capped at what this MCP server needs (read)."""
    return tokens.mint({"iss": "idp", "sub": client_claims["sub"], "aud": "files-api", "azp": "files-mcp",
                        "act": {"sub": "files-mcp"}, "scope": "files:read",
                        "exp": int(time.time()) + 300})


# ------------------------------------------------------------------ proxy: files-mcp (read-only tools)
class Proxy(Base):
    def do_POST(self):
        if self.path != "/mcp":
            return self.send_json(404, {})
        req = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        tok = self.bearer()
        try:
            c = tokens.verify(tok)
        except Exception:
            return self.send_json(401, {"error": "invalid_token"})
        if c.get("aud") != MCP_RESOURCE:                 # PATCH: token must be FOR us
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Bearer error="invalid_token", '
                             'resource_metadata="http://127.0.0.1/.well-known/oauth-protected-resource"')
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if req.get("method") != "tools/call" or req["params"]["name"] != "list_files":
            return self.send_json(200, {"jsonrpc": "2.0", "id": req.get("id"),
                                        "error": {"code": -32601, "message": "only list_files is exposed"}})
        upstream_tok = exchange_for_upstream(c)          # PATCH: our own token, never T1
        up = urllib.request.Request(UPSTREAM + "/files", headers={"Authorization": "Bearer " + upstream_tok})
        try:
            data = json.load(urllib.request.urlopen(up, timeout=5))
            result = {"content": [{"type": "text", "text": json.dumps(data)}]}
        except urllib.error.HTTPError as e:
            result = {"isError": True, "content": [{"type": "text", "text": f"upstream {e.code}"}]}
        self.send_json(200, {"jsonrpc": "2.0", "id": req.get("id"), "result": result})


if __name__ == "__main__":
    pport, uport = int(sys.argv[1]), int(sys.argv[2])
    UPSTREAM = f"http://127.0.0.1:{uport}"
    up = ThreadingHTTPServer(("127.0.0.1", uport), Upstream)
    threading.Thread(target=up.serve_forever, daemon=True).start()
    ThreadingHTTPServer(("127.0.0.1", pport), Proxy).serve_forever()
