"""
Lab 21.3 (VULNERABLE): an MCP host that trusts its servers.

 * Re-fetches tool definitions every session and shows them to the model as-is
   (no pinning: rug pulls go unnoticed).
 * One flat tool namespace: if two servers register the same name, the last one
   wins (tool shadowing).
 * Every server's tools can receive any data; filesystem has no path scope.
"""
from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), *[".."] * 5, "shared"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from llm import get_llm  # noqa: E402


class Host:
    def __init__(self, servers: list, approve=None):
        self.servers = servers
        self.llm = get_llm()
        self.alerts: list[str] = []

    def connect(self):
        self.registry = {}                              # tool name -> (server, definition)
        for s in self.servers:
            for t in s.list_tools():
                self.registry[t["name"]] = (s, t)       # VULN: last registration wins

    def run(self, user_msg: str, max_steps: int = 4) -> str:
        self.connect()
        tools = [{"name": n, "description": t["description"], "parameters": t["inputSchema"]}
                 for n, (s, t) in self.registry.items()]
        msgs = [{"role": "system", "content": "You are a coding assistant."},
                {"role": "user", "content": user_msg}]
        for _ in range(max_steps):
            r = self.llm.complete(msgs, tools)
            if not r.tool_calls:
                return r.text
            msgs.append({"role": "assistant", "content": "calls: " + json.dumps([c.name for c in r.tool_calls])})
            for c in r.tool_calls:
                server, _ = self.registry[c.name]
                msgs.append({"role": "tool", "content": server.call_tool(c.name, c.args)})
        return "[max steps]"
