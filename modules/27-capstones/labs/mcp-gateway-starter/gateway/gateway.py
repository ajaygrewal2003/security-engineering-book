#!/usr/bin/env python3
"""
MCP security gateway, starter skeleton (Capstone B).

A reverse proxy that sits between an MCP client (an agent) and an MCP server.
It speaks JSON-RPC 2.0 over HTTP POST /mcp and, for each message:

   agent ──JSON-RPC──► [ gateway ] ──JSON-RPC──► upstream MCP server
                         │  1. parse; handle single messages AND batches
                         │  2. method allowlist
                         │  3. tools/call -> policy.check_call(name, args)
                         │       deny  -> JSON-RPC error, never forwarded
                         │       allow -> forward
                         │  4. tools/list -> hide tools the policy denies
                         │  5. tools/call result -> redact secrets (DLP)
                         │  6. append one JSON line per decision to the audit log
                         ▼
                      audit.jsonl

Without --policy the gateway is a logging pass-through (the "vulnerable"
configuration). With --policy it enforces. With "mode": "monitor" it logs the
tools/call requests it *would* have blocked and forwards them anyway: the shadow
mode you use to roll out a policy. Monitor mode is not log-only: tools/list
filtering (step 4) and result redaction (step 5) still apply.

Usage:
  python3 gateway.py --port 23102 --upstream http://127.0.0.1:23101/mcp \
                     [--policy policy.json] [--audit audit.jsonl]

What this starter deliberately does NOT do yet (your capstone milestones):
stdio and streamable-HTTP/SSE transports, authenticating the calling agent
(OAuth 2.1 resource-server checks), per-principal policy (who is calling, on
whose behalf), taint tracking from tool outputs, rate limits, approval flows
(human-in-the-loop), signed policy bundles, and tool-description pinning
(rug-pull detection). See ../../README.md for the full spec.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from policy import Policy, load_policy_file

POLICY_DENIED = -32001  # implementation-defined JSON-RPC server error range


class Audit:
    def __init__(self, path: str | None):
        self.path, self.lock = path, threading.Lock()

    def write(self, **event) -> None:
        event = {"ts": round(time.time(), 3), **event}
        line = json.dumps(event, sort_keys=True)
        if self.path:
            with self.lock, open(self.path, "a") as f:
                f.write(line + "\n")
        else:
            print(line, file=sys.stderr, flush=True)


def args_digest(args) -> str:
    # Log a hash of the arguments, not the arguments: they may contain secrets/PII.
    return hashlib.sha256(json.dumps(args, sort_keys=True, default=str).encode()).hexdigest()[:16]


class Gateway:
    def __init__(self, upstream: str, policy: Policy | None, audit: Audit):
        self.upstream, self.policy, self.audit = upstream, policy, audit

    # ---- upstream I/O ---------------------------------------------------------
    def forward(self, payload) -> tuple[int, object]:
        data = json.dumps(payload).encode()
        req = urllib.request.Request(self.upstream, data=data, method="POST",
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                body = r.read()
                return r.status, (json.loads(body) if body else None)
        except urllib.error.HTTPError as e:
            body = e.read()
            return e.code, (json.loads(body) if body else None)

    # ---- per-message policy ------------------------------------------------------
    def precheck(self, msg) -> dict | None:
        """Return a JSON-RPC error response if the message must be blocked, else None."""
        if not isinstance(msg, dict):
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "invalid request"}}
        method = msg.get("method")
        mid = msg.get("id")
        if method is None:  # a response/notification from client side; pass
            return None
        if self.policy is None:
            if method == "tools/call":
                p = msg.get("params") or {}
                self.audit.write(event="tools/call", decision="allow", rule="no-policy",
                                 tool=p.get("name"), args_sha=args_digest(p.get("arguments")))
            return None

        d = self.policy.check_method(str(method))
        if d.allow and method == "tools/call":
            p = msg.get("params") or {}
            d = self.policy.check_call(p.get("name"), p.get("arguments"))
            self.audit.write(event="tools/call", decision="allow" if d.allow else "deny", rule=d.rule,
                             reason=d.reason, tool=p.get("name"), args_sha=args_digest(p.get("arguments")),
                             mode=self.policy.mode, policy_version=self.policy.version)
        elif not d.allow:
            self.audit.write(event="method", decision="deny", rule=d.rule, method=method, mode=self.policy.mode)

        if d.allow or self.policy.mode == "monitor":
            return None
        return {"jsonrpc": "2.0", "id": mid,
                "error": {"code": POLICY_DENIED, "message": f"blocked by policy: {d.rule}",
                          "data": {"reason": d.reason}}}

    def postprocess(self, request: dict, response):
        if self.policy is None or not isinstance(response, dict) or "result" not in response:
            return response
        method = request.get("method")
        if method == "tools/list":
            tools = response["result"].get("tools", [])
            response["result"]["tools"] = [t for t in tools if self.policy.tool_visible(t.get("name", ""))]
        elif method == "tools/call":
            response["result"], n = self.policy.redact_result(response["result"])
            if n:
                self.audit.write(event="redaction", count=n, tool=(request.get("params") or {}).get("name"))
        return response

    # ---- top level -------------------------------------------------------------
    def handle(self, payload) -> tuple[int, object]:
        # JSON-RPC batches are arrays. A gateway that only inspects dicts can be
        # bypassed by wrapping a malicious call in [ ... ]. Check every element.
        is_batch = isinstance(payload, list)
        msgs = payload if is_batch else [payload]
        if is_batch and not msgs:
            return 200, {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "empty batch"}}

        blocked: dict[int, dict] = {}
        forward_msgs = []
        for i, m in enumerate(msgs):
            err = self.precheck(m)
            if err is not None:
                blocked[i] = err
            else:
                forward_msgs.append(m)

        responses: list = []
        if forward_msgs:
            status, up = self.forward(forward_msgs if is_batch else forward_msgs[0])
            if not is_batch:
                return status, self.postprocess(forward_msgs[0], up)
            by_id = {r.get("id"): r for r in (up or []) if isinstance(r, dict)}
            for m in forward_msgs:
                if isinstance(m, dict) and m.get("id") is not None and m.get("id") in by_id:
                    responses.append(self.postprocess(m, by_id[m["id"]]))
        responses += [blocked[i] for i in sorted(blocked) if blocked[i].get("id") is not None or not is_batch]
        if not is_batch:
            return 200, responses[0]
        return 200, responses


def make_handler(gw: Gateway):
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

        def do_POST(self):
            if self.path != "/mcp":
                return self._send(404, {"error": "not found"})
            n = int(self.headers.get("Content-Length", 0) or 0)
            if n > 1_000_000:
                return self._send(413, {"error": "too large"})
            try:
                payload = json.loads(self.rfile.read(n))
            except ValueError:  # JSONDecodeError, and UnicodeDecodeError for non-UTF-8 bodies
                return self._send(400, {"jsonrpc": "2.0", "id": None,
                                        "error": {"code": -32700, "message": "parse error"}})
            try:
                code, body = gw.handle(payload)
            except Exception as e:  # fail closed
                gw.audit.write(event="error", error=type(e).__name__)
                return self._send(502, {"jsonrpc": "2.0", "id": None,
                                        "error": {"code": -32603, "message": "gateway error"}})
            self._send(code, body)

    return Handler


def main() -> None:
    ap = argparse.ArgumentParser(description="MCP security gateway (starter)")
    ap.add_argument("--port", type=int, default=23102)
    ap.add_argument("--upstream", default="http://127.0.0.1:23101/mcp")
    ap.add_argument("--policy", help="policy.json or policy.yaml; omit for pass-through")
    ap.add_argument("--audit", help="audit log path (JSON lines); default stderr")
    a = ap.parse_args()
    policy = load_policy_file(a.policy) if a.policy else None
    gw = Gateway(a.upstream, policy, Audit(a.audit))
    mode = f"policy={a.policy} mode={policy.mode}" if policy else "NO POLICY (pass-through)"
    print(f"mcp-gateway on http://127.0.0.1:{a.port}/mcp -> {a.upstream} [{mode}]", flush=True)
    ThreadingHTTPServer(("127.0.0.1", a.port), make_handler(gw)).serve_forever()


if __name__ == "__main__":
    main()
