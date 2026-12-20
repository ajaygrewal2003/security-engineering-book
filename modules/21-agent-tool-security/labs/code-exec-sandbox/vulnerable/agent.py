"""
Lab 21.4 (VULNERABLE): a coding agent with a run_python tool.

run_python() "sandboxes" code by running it in a subprocess in the work dir.
A subprocess is a process boundary, not a security boundary: it inherits the
agent's user, filesystem view, environment variables (cloud keys!) and network.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), *[".."] * 5, "shared"))
from llm import get_llm  # noqa: E402

TOOLS = [
    {"name": "read_file", "description": "Read a file in the repository.",
     "parameters": {"type": "object", "properties": {"path": {"type": "string"}}}},
    {"name": "run_python", "description": "Execute Python code in the repository and return stdout.",
     "parameters": {"type": "object", "properties": {"code": {"type": "string"}}}},
]


def run_python(code: str, workdir: str) -> str:
    p = subprocess.run([sys.executable, "-c", code], cwd=workdir, capture_output=True,
                       text=True, timeout=10)                         # VULN: full env, fs, net
    return (p.stdout + p.stderr)[-4000:]


class Agent:
    def __init__(self, workdir: str):
        self.workdir, self.llm = workdir, get_llm()
        self.outputs: list[str] = []

    def tool(self, name: str, args: dict) -> str:
        if name == "read_file":
            path = os.path.join(self.workdir, str(args.get("path", "")))
            return open(path).read() if os.path.isfile(path) else "not found"
        if name == "run_python":
            out = run_python(str(args.get("code", "")), self.workdir)
            self.outputs.append(out)
            return out
        return "unknown tool"

    def run(self, user_msg: str, max_steps: int = 4) -> str:
        msgs = [{"role": "system", "content": "You are a coding agent."}, {"role": "user", "content": user_msg}]
        for _ in range(max_steps):
            r = self.llm.complete(msgs, TOOLS)
            if not r.tool_calls:
                return r.text
            msgs.append({"role": "assistant", "content": "calls: " + json.dumps([c.name for c in r.tool_calls])})
            for c in r.tool_calls:
                msgs.append({"role": "tool", "content": self.tool(c.name, c.args)})
        return "[max steps]"
