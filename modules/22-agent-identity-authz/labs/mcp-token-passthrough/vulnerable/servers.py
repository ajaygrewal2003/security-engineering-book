"""
Lab 22.2 (VULNERABLE): an MCP server that proxies an upstream API with TOKEN PASSTHROUGH.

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
            return tokens.verify(self.bearer())        # VULN: signature + exp only; no aud/azp
        except Exception:
            return None

    def do_GET(self):
        if self.path.startswith("/idp/issue?"):      # lab stand-in for a completed OAuth flow
            q = dict(urllib.parse.parse_qsl(self.path.split("?", 1)[1]))
            t = tokens.mint({"iss": "idp", "sub": q["sub"], "aud": q["aud"], "azp": q.get("client", "mcp-host"),
                             "scope": q.get("scope", "files:read"), "exp": int(time.time()) + 3600})
            return self.send_json(200, {"access_token": t})
        c = self.claims()
        if not c:
            return self.send_json(401, {"error": "invalid_token"})
        if self.path == "/files":
            return self.send_json(200, [dict(id=k, **v) for k, v in FILES.items() if v["owner"] == c["sub"]])
        self.send_json(404, {})

    def do_DELETE(self):
        c = self.claims()
        if not c:
            return self.send_json(401, {"error": "invalid_token"})
        m = re.fullmatch(r"/files/(\w+)", self.path)
        if m and m.group(1) in FILES and FILES[m.group(1)]["owner"] == c["sub"]:
            del FILES[m.group(1)]
            return self.send_json(200, {"deleted": m.group(1)})
        self.send_json(404, {})


# ------------------------------------------------------------------ proxy: files-mcp (read-only tools)
class Proxy(Base):
    def do_POST(self):
        if self.path != "/mcp":
            return self.send_json(404, {})
        req = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        tok = self.bearer()
        try:
            tokens.verify(tok)                          # VULN: no audience check
        except Exception:
            return self.send_json(401, {"error": "invalid_token"})
        if req.get("method") != "tools/call" or req["params"]["name"] != "list_files":
            return self.send_json(200, {"jsonrpc": "2.0", "id": req.get("id"),
                                        "error": {"code": -32601, "message": "only list_files is exposed"}})
        up = urllib.request.Request(UPSTREAM + "/files", headers={"Authorization": "Bearer " + tok})  # VULN: passthrough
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
