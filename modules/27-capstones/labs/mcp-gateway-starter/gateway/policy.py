"""
Policy engine for the MCP gateway (the "PDP": policy decision point).

The gateway (the "PEP": policy enforcement point) calls `Policy.check_call`
for every tools/call before forwarding it, and `Policy.tool_visible` to filter
tools/list. Decisions are pure functions of (policy, method, tool, args): no
model is involved, so they're deterministic, testable and auditable.

Policy file (JSON always works; YAML works if PyYAML is installed):

{
  "version": 1,
  "mode": "enforce",                 # or "monitor": log would-be call denials, forward anyway (list filtering + redaction still apply)
  "default": "deny",                 # tools not listed are denied
  "allowed_methods": ["initialize", "notifications/initialized", "ping", "tools/list", "tools/call"],
  "deny_any_arg_patterns": ["AKIA[0-9A-Z]{16}"],   # applied to every string arg of every tool
  "tools": {
    "read_file": {
      "allow": true,
      "additional_args": false,      # reject unknown argument names
      "args": {"path": {"regex": "^docs/[\\w./-]+$", "deny_regex": "\\.\\.", "max_len": 200}}
    },
    "send_email": {"allow": true, "args": {"to": {"regex": "^[^@\\s]+@example\\.com$"}}},
    "shell_exec": {"allow": false}
  },
  "redact_result_patterns": ["AWS_SECRET_ACCESS_KEY=\\S+"]
}

Evaluation order for tools/call (first failing step denies):
  1. method in allowed_methods
  2. tool has an entry, or default == "allow"
  3. entry.allow is true
  4. arguments is an object; no unknown args if additional_args is false
  5. for each constrained arg: present if required, is a string, within max_len,
     matches regex (full match), doesn't match deny_regex
  6. no string arg anywhere (recursively) matches deny_any_arg_patterns or the
     tool's deny_arg_patterns
"""
from __future__ import annotations

import json
import pathlib
import re
from dataclasses import dataclass
from typing import Any

DEFAULT_METHODS = ["initialize", "notifications/initialized", "ping", "tools/list", "tools/call"]


@dataclass
class Decision:
    allow: bool
    rule: str
    reason: str


def load_policy_file(path: str | pathlib.Path) -> "Policy":
    p = pathlib.Path(path)
    text = p.read_text()
    if p.suffix in (".yaml", ".yml"):
        try:
            import yaml  # type: ignore
        except ImportError as e:  # stdlib-only environments
            raise RuntimeError("PyYAML not installed; use the JSON policy or `pip install pyyaml`") from e
        data = yaml.safe_load(text)  # safe_load: never yaml.load on config (Module 07)
    else:
        data = json.loads(text)
    return Policy(data)


def _strings(obj: Any):
    """Yield every string nested anywhere in obj (args can be nested objects)."""
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield str(k)
            yield from _strings(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _strings(v)


class Policy:
    def __init__(self, data: dict):
        if not isinstance(data, dict):
            raise ValueError("policy must be an object")
        self.data = data
        self.mode = data.get("mode", "enforce")
        if self.mode not in ("enforce", "monitor"):
            raise ValueError("mode must be 'enforce' or 'monitor'")
        self.default = data.get("default", "deny")
        self.methods = set(data.get("allowed_methods", DEFAULT_METHODS))
        self.tools: dict[str, dict] = data.get("tools", {})
        # Compile once at load: a bad regex should fail at startup, not per request.
        self.global_deny = [re.compile(p) for p in data.get("deny_any_arg_patterns", [])]
        self.redact = [re.compile(p) for p in data.get("redact_result_patterns", [])]
        self._compiled: dict[str, dict] = {}
        for name, rule in self.tools.items():
            args = {}
            for an, spec in (rule.get("args") or {}).items():
                args[an] = {
                    "regex": re.compile(spec["regex"]) if "regex" in spec else None,
                    "deny": re.compile(spec["deny_regex"]) if "deny_regex" in spec else None,
                    "max_len": int(spec.get("max_len", 4096)),
                    "required": bool(spec.get("required", False)),
                }
            self._compiled[name] = {
                "args": args,
                "deny_patterns": [re.compile(p) for p in rule.get("deny_arg_patterns", [])],
            }

    @property
    def version(self) -> str:
        return str(self.data.get("version", "0"))

    # ---- method level --------------------------------------------------------
    def check_method(self, method: str) -> Decision:
        if method in self.methods:
            return Decision(True, "methods.allowed", "ok")
        return Decision(False, "methods.denied", f"method {method!r} not allowed")

    # ---- tools/list filtering -------------------------------------------------
    def tool_visible(self, name: str) -> bool:
        rule = self.tools.get(name)
        if rule is None:
            return self.default == "allow"
        return bool(rule.get("allow", False))

    # ---- tools/call ----------------------------------------------------------
    def check_call(self, name: Any, args: Any) -> Decision:
        if not isinstance(name, str):
            return Decision(False, "call.malformed", "tool name must be a string")
        rule = self.tools.get(name)
        if rule is None:
            if self.default != "allow":
                return Decision(False, "default.deny", f"tool {name!r} not in policy")
            rule, comp = {"allow": True}, {"args": {}, "deny_patterns": []}
        else:
            comp = self._compiled[name]
        if not rule.get("allow", False):
            return Decision(False, f"tools.{name}.allow", f"tool {name!r} is disabled")
        if args is None:
            args = {}
        if not isinstance(args, dict):
            return Decision(False, "call.malformed", "arguments must be an object")
        if rule.get("additional_args", True) is False:
            extra = set(args) - set(comp["args"])
            if extra:
                return Decision(False, f"tools.{name}.additional_args", f"unexpected args {sorted(extra)}")
        for an, spec in comp["args"].items():
            if an not in args:
                if spec["required"]:
                    return Decision(False, f"tools.{name}.args.{an}", f"missing {an}")
                continue
            v = args[an]
            if not isinstance(v, str):
                return Decision(False, f"tools.{name}.args.{an}", f"{an} must be a string")
            if len(v) > spec["max_len"]:
                return Decision(False, f"tools.{name}.args.{an}.max_len", f"{an} too long")
            if spec["regex"] is not None and not spec["regex"].fullmatch(v):
                return Decision(False, f"tools.{name}.args.{an}.regex", f"{an}={v[:80]!r} not allowed")
            if spec["deny"] is not None and spec["deny"].search(v):
                return Decision(False, f"tools.{name}.args.{an}.deny_regex", f"{an}={v[:80]!r} denied")
        for s in _strings(args):
            for rx in comp["deny_patterns"] + self.global_deny:
                if rx.search(s):
                    return Decision(False, "args.deny_pattern", f"argument matches denied pattern {rx.pattern!r}")
        return Decision(True, f"tools.{name}.allow", "ok")

    # ---- response-side DLP -----------------------------------------------------
    def redact_result(self, result: Any) -> tuple[Any, int]:
        """Redact matching substrings in text content of a tools/call result."""
        if not self.redact or not isinstance(result, dict):
            return result, 0
        count = 0
        for item in result.get("content", []) or []:
            if isinstance(item, dict) and isinstance(item.get("text"), str):
                for rx in self.redact:
                    item["text"], n = rx.subn("[REDACTED]", item["text"])
                    count += n
        return result, count
