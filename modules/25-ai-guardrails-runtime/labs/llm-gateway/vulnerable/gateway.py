"""
Lab 25.1 (VULNERABLE): an "LLM gateway" that is a pure pass-through proxy.
Apps call it instead of the provider (central keys, logging, billing), but it
enforces nothing: PII goes to the provider, tool calls come back unchecked,
output URLs reach the UI, and nobody notices when the system prompt leaks.
Run: python3 gateway.py <port> <provider_url>
"""
import json
import sys
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PROVIDER = None


def call_provider(body: dict) -> dict:
    req = urllib.request.Request(PROVIDER + "/v1/complete", json.dumps(body).encode(),
                                 {"Content-Type": "application/json"})
    return json.load(urllib.request.urlopen(req, timeout=10))


class H(BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        out = call_provider({"messages": body["messages"], "tools": body.get("tools", [])})
        b = json.dumps(out).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    PROVIDER = sys.argv[2].rstrip("/")
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
