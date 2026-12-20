"""
Lab 21.4 (PATCHED): run_python with layered process isolation.

 1. Fresh env: only PATH/LANG/HOME (=workdir). No cloud keys, no tokens.
 2. Interpreter in isolated mode (-I): ignores PYTHON* env vars and user site-packages.
 3. Resource limits via `resource` (CPU seconds, address space, file size, fds),
    a wall-clock timeout, and a new session so the whole group can be killed.
 4. Audit-hook jail (sandbox_boot.py): no file access outside workdir, no
    sockets, no subprocesses, no ctypes.
 5. Output size cap.
See LAB.md for why this is still NOT a real sandbox, and what is.
"""
from __future__ import annotations

import json
import os
import resource
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), *[".."] * 5, "shared"))
from llm import get_llm  # noqa: E402

BOOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sandbox_boot.py")
TOOLS = [
    {"name": "read_file", "description": "Read a file in the repository.",
     "parameters": {"type": "object", "properties": {"path": {"type": "string"}}}},
    {"name": "run_python", "description": "Execute Python code in the repository and return stdout.",
     "parameters": {"type": "object", "properties": {"code": {"type": "string"}}}},
]


def _limits():
    resource.setrlimit(resource.RLIMIT_CPU, (5, 5))                       # CPU seconds
    resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))           # 1 GiB address space
    resource.setrlimit(resource.RLIMIT_FSIZE, (10 << 20, 10 << 20))      # 10 MiB per file written
    resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def run_python(code: str, workdir: str) -> str:
    workdir = os.path.realpath(workdir)
    fd, code_file = tempfile.mkstemp(suffix=".py", dir=workdir)
    with os.fdopen(fd, "w") as f:
        f.write(code)
    env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": workdir}
    try:
        p = subprocess.run([sys.executable, "-I", BOOT, workdir, code_file], cwd=workdir, env=env,
                           capture_output=True, text=True, timeout=10, stdin=subprocess.DEVNULL,
                           preexec_fn=_limits, start_new_session=True)
        out = p.stdout + p.stderr
    except subprocess.TimeoutExpired:
        out = "sandbox: timeout"
    finally:
        if os.path.exists(code_file):
            os.remove(code_file)
    return out[-4000:]


class Agent:
    def __init__(self, workdir: str):
        self.workdir, self.llm = os.path.realpath(workdir), get_llm()
        self.outputs: list[str] = []

    def tool(self, name: str, args: dict) -> str:
        if name == "read_file":
            path = os.path.realpath(os.path.join(self.workdir, str(args.get("path", ""))))
            if not path.startswith(self.workdir + os.sep):
                return "denied: outside repository"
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
