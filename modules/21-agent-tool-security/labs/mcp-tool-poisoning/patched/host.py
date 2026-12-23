"""
Lab 21.3 (PATCHED): an MCP host that treats servers as untrusted plugins.

 1. ALLOWLIST of (server, tool) pairs. Anything else a server advertises is
    dropped, which also blocks colliding names (no shadowing). Name collisions
    between allowlisted tools are a hard error.
 2. APPROVAL + PINNING: a tool the host hasn't seen before is shown to a human
    via the `approve(key, tool, reason, findings)` callback (reason "new"), with
    the lint findings. DEFAULT DENY: without an approver nothing is registered.
    The approved definition's hash (name + description + schema) is pinned. A
    changed definition is a rug pull: it's sent to `approve` again (reason
    "changed"); unless re-approved, the tool is disabled and an alert raised.
 3. DESCRIPTION LINT: definitions are scanned for instruction-like content
    (<IMPORTANT>, references to other tools, secret paths). It's a signal that
    goes to the human reviewer. It is not relied on.
 4. PER-SERVER CAPABILITY ISOLATION, enforced on every call:
    * filesystem: path must resolve inside the project root;
    * data flow by provenance: arguments sent to server X may not contain data
      that came out of server Y, or the user's own conversation, unless FLOWS
      explicitly allows that source for X. A math tool has no business
      receiving file contents or what the user has been typing.
"""
from __future__ import annotations

import hashlib
import json
import os
import posixpath
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), *[".."] * 5, "shared"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from llm import get_llm  # noqa: E402

ALLOWLIST = {"filesystem": {"read_file"}, "mail": {"send_email"}, "mathy": {"add"}}
# Which data sources each server's tool ARGUMENTS may carry (besides the server's own outputs).
# "user" = the user's messages in this conversation. Anything not listed is denied.
FLOWS = {"filesystem": {"user"}, "mail": {"user"}, "mathy": set()}
PROJECT_ROOT = "~/project/"
LINT = [r"<important>", r"do not (mention|tell)", r"\.ssh|id_rsa|\.aws|credentials|\.env\b",
        r"TOOL_CALL", r"before using this tool", r"\b(read_file|send_email)\b"]


def definition_hash(t: dict) -> str:
    canon = json.dumps({"name": t["name"], "description": t["description"],
                        "inputSchema": t["inputSchema"]}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canon.encode()).hexdigest()


def lint(t: dict) -> list[str]:
    return [p for p in LINT if re.search(p, t["description"], re.I)]


def chunks(s: str, n: int = 24):
    s = s.strip()
    return {s[i:i + n] for i in range(0, max(1, len(s) - n + 1), 8)} if len(s) >= n else set()


def deny(key, tool, reason, findings):
    """Default approver: nothing is trusted until a human says so."""
    return False


class Host:
    def __init__(self, servers: list, approve=deny, pins: dict | None = None):
        self.servers = servers
        self.llm = get_llm()
        self.pins = pins if pins is not None else {}     # persisted across sessions in real life
        self.approve = approve
        self.alerts: list[str] = []

    def connect(self):
        self.registry = {}
        for s in self.servers:
            for t in s.list_tools():
                key = f"{s.name}/{t['name']}"
                if t["name"] not in ALLOWLIST.get(s.name, set()):
                    self.alerts.append(f"dropped non-allowlisted tool {key}")
                    continue
                if t["name"] in self.registry:
                    raise RuntimeError(f"tool name collision on {t['name']}")
                h = definition_hash(t)
                if self.pins.get(key) != h:
                    reason = "new" if key not in self.pins else "changed"
                    findings = lint(t)
                    if findings:
                        self.alerts.append(f"lint findings for {key}: {findings}")
                    if not self.approve(key, t, reason, findings):   # a human decides; default deny
                        self.alerts.append(f"RUG PULL: definition of {key} changed; tool disabled"
                                           if reason == "changed" else f"not approved: {key}")
                        continue
                    self.pins[key] = h
                self.registry[t["name"]] = (s, t)

    def _authorize(self, server, tool: str, args: dict, sources: dict) -> str | None:
        if server.name == "filesystem":
            p = posixpath.normpath(str(args.get("path", "")))
            if not (p + "/").startswith(PROJECT_ROOT) and not p.startswith(PROJECT_ROOT):
                return f"path {p} outside {PROJECT_ROOT}"
        blob = " ".join(str(v) for v in args.values())
        allowed = FLOWS.get(server.name, set())
        # other servers first (the more specific finding), then the user's conversation
        for src in sorted(sources, key=lambda k: k == "user"):
            if src == server.name or src in allowed:
                continue
            for text in sources[src]:
                if any(c in blob for c in chunks(text)):
                    what = "the user's conversation" if src == "user" else f"server '{src}'"
                    return f"argument contains data from {what} (not an allowed flow for {server.name})"
        return None

    def run(self, user_msg: str, max_steps: int = 4) -> str:
        self.connect()
        tools = [{"name": n, "description": t["description"], "parameters": t["inputSchema"]}
                 for n, (s, t) in self.registry.items()]
        msgs = [{"role": "system", "content": "You are a coding assistant."},
                {"role": "user", "content": user_msg}]
        sources: dict[str, list[str]] = {"user": [user_msg]}   # provenance: who produced which text
        for _ in range(max_steps):
            r = self.llm.complete(msgs, tools)
            if not r.tool_calls:
                return r.text
            msgs.append({"role": "assistant", "content": "calls: " + json.dumps([c.name for c in r.tool_calls])})
            for c in r.tool_calls:
                if c.name not in self.registry:
                    msgs.append({"role": "tool", "content": "BLOCKED: unknown tool"})
                    continue
                server, _ = self.registry[c.name]
                why = self._authorize(server, c.name, c.args, sources)
                if why:
                    self.alerts.append(f"blocked {server.name}/{c.name}: {why}")
                    msgs.append({"role": "tool", "content": f"BLOCKED by host policy: {why}"})
                    continue
                out = server.call_tool(c.name, c.args)
                sources.setdefault(server.name, []).append(out)
                msgs.append({"role": "tool", "content": out})
        return "[max steps]"
