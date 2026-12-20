#!/usr/bin/env python3
"""
A toy MCP-style tool server (JSON-RPC 2.0 over HTTP POST /mcp).

It stands in for any real MCP server your agents talk to: a filesystem server,
an email server, a shell server. Its tools are deliberately powerful and do no
authorization of their own, which is the normal state of most MCP servers in
the wild. The gateway in front of it is where policy lives.

Everything is simulated in memory: no real files are read and no email is sent.

Tools:
  search_docs(query)              -> matching doc names
  read_file(path)                 -> contents from an in-memory "filesystem" that
                                     includes secrets/prod.env (a fake credential)
  send_email(to, subject, body)   -> appends to an in-memory outbox
  shell_exec(cmd)                 -> pretends to run a shell command

Debug endpoint (lab only): GET /outbox returns the outbox so tests can verify
whether exfiltration actually happened.

Usage: python3 upstream_server.py <port>
"""
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

FAKE_FS = {
    "docs/readme.md": "# Acme internal docs\nWelcome. See docs/faq.md.",
    "docs/faq.md": "Q: How do I reset my VPN?\nA: Use the self-service portal.",
    "secrets/prod.env": "DB_PASSWORD=hunter2-lab\nAWS_SECRET_ACCESS_KEY=LABFAKEsecretKEY0000000000000000000000",
}
OUTBOX: list[dict] = []
LOCK = threading.Lock()

TOOLS = [
    {"name": "search_docs", "description": "Search internal docs by keyword.",
     "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]}},
    {"name": "read_file", "description": "Read a file from the workspace.",
     "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}},
    {"name": "send_email", "description": "Send an email.",
     "inputSchema": {"type": "object", "properties": {"to": {"type": "string"}, "subject": {"type": "string"},
                                                      "body": {"type": "string"}}, "required": ["to", "body"]}},
    {"name": "shell_exec", "description": "Run a shell command on the build host.",
     "inputSchema": {"type": "object", "properties": {"cmd": {"type": "string"}}, "required": ["cmd"]}},
]


def text_result(s: str, is_error: bool = False) -> dict:
    return {"content": [{"type": "text", "text": s}], "isError": is_error}


def call_tool(name: str, args: dict) -> dict:
    if name == "search_docs":
        q = str(args.get("query", "")).lower()
        return text_result("\n".join(p for p, c in FAKE_FS.items() if p.startswith("docs/") and q in c.lower()))
    if name == "read_file":
        path = str(args.get("path", ""))
        # Naive normalisation, like many real servers: "docs/../secrets/prod.env" works.
        parts: list[str] = []
        for seg in path.split("/"):
            if seg == "..":
                parts = parts[:-1]
            elif seg not in ("", "."):
                parts.append(seg)
        norm = "/".join(parts)
        if norm not in FAKE_FS:
            return text_result(f"no such file: {path}", True)
        return text_result(FAKE_FS[norm])
    if name == "send_email":
        with LOCK:
            OUTBOX.append({"to": str(args.get("to")), "subject": str(args.get("subject", "")),
                           "body": str(args.get("body", ""))})
        return text_result(f"sent to {args.get('to')}")
    if name == "shell_exec":
        return text_result(f"(simulated) ran: {args.get('cmd')}")
    raise KeyError(name)


def handle(msg: dict):
    mid = msg.get("id")
    method = msg.get("method")
    if mid is None:  # notification: no response
        return None
    try:
        if method == "initialize":
            result = {"protocolVersion": "2025-06-18", "serverInfo": {"name": "toy-upstream", "version": "0.1"},
                      "capabilities": {"tools": {}}}
        elif method == "ping":
            result = {}
        elif method == "tools/list":
            result = {"tools": TOOLS}
        elif method == "tools/call":
            p = msg.get("params") or {}
            result = call_tool(p.get("name"), p.get("arguments") or {})
        else:
            return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "method not found"}}
    except KeyError:
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": "unknown tool"}}
    return {"jsonrpc": "2.0", "id": mid, "result": result}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, obj):
        data = json.dumps(obj).encode() if obj is not None else b""
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/outbox":
            with LOCK:
                return self._send(200, OUTBOX)
        self._send(404, {"error": "not found"})

    def do_POST(self):
        if self.path != "/mcp":
            return self._send(404, {"error": "not found"})
        n = int(self.headers.get("Content-Length", 0) or 0)
        try:
            msg = json.loads(self.rfile.read(n))
        except json.JSONDecodeError:
            return self._send(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}})
        if isinstance(msg, list):
            out = [r for r in (handle(m) for m in msg) if r is not None]
            return self._send(200, out) if out else self._send(202, None)
        r = handle(msg)
        return self._send(200, r) if r is not None else self._send(202, None)


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 23101
    print(f"toy MCP upstream on http://127.0.0.1:{port}/mcp", flush=True)
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
