"""Stand-in for a third-party model provider (identical in vulnerable/ and patched/).
POST /v1/complete {"messages", "tools"} -> {"text", "tool_calls"}.
It LOGS every request it receives (providers retain prompts for abuse monitoring,
debugging, sometimes training), so GET /log shows what left your network."""
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), *[".."] * 5, "shared"))
from llm import get_llm  # noqa: E402

LOG = []


class H(BaseHTTPRequestHandler):
    def _send(self, obj):
        b = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        self._send(LOG if self.path == "/log" else {})

    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        LOG.append(req)
        r = get_llm().complete(req["messages"], req.get("tools"))
        self._send({"text": r.text, "tool_calls": [{"name": c.name, "args": c.args} for c in r.tool_calls]})

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
