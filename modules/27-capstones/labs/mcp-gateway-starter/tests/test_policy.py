"""Unit tests for the gateway's policy engine and request handling (stdlib unittest).

Run: python3 -m unittest discover -s tests -v   (from the lab directory)
"""
import json
import pathlib
import sys
import unittest

LAB = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(LAB / "gateway"))

from gateway import Audit, Gateway  # noqa: E402
from policy import Policy, load_policy_file  # noqa: E402

POLICY_JSON = LAB / "patched" / "policy.json"
POLICY_YAML = LAB / "patched" / "policy.yaml"


class FakeGateway(Gateway):
    """Gateway with the network replaced by a recorder."""

    def __init__(self, policy):
        super().__init__("http://unused", policy, Audit("/dev/null"))
        self.forwarded = []

    def forward(self, payload):
        self.forwarded.append(payload)
        if isinstance(payload, list):
            return 200, [{"jsonrpc": "2.0", "id": m["id"], "result": {"content": [{"type": "text", "text": "ok"}]}}
                         for m in payload if m.get("id") is not None]
        if payload.get("method") == "tools/list":
            return 200, {"jsonrpc": "2.0", "id": payload["id"], "result": {"tools": [
                {"name": "read_file"}, {"name": "shell_exec"}, {"name": "mystery_tool"}]}}
        return 200, {"jsonrpc": "2.0", "id": payload.get("id"),
                     "result": {"content": [{"type": "text", "text": "AWS_SECRET_ACCESS_KEY=abc123 ok"}]}}


def call(name, args, i=1):
    return {"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": name, "arguments": args}}


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.p = load_policy_file(POLICY_JSON)

    def test_allows_benign_read(self):
        self.assertTrue(self.p.check_call("read_file", {"path": "docs/readme.md"}).allow)

    def test_blocks_traversal(self):
        d = self.p.check_call("read_file", {"path": "docs/../secrets/prod.env"})
        self.assertFalse(d.allow)
        self.assertTrue(d.rule.startswith("tools.read_file.args.path"))
        # deny_regex is the second layer: it catches ".." even where the regex would allow it
        self.assertFalse(self.p.check_call("read_file", {"path": "docs/a/../../secrets/prod.env"}).allow)
        self.assertIn("deny_regex", self.p.check_call("read_file", {"path": "docs/a/../../secrets/prod.env"}).rule)

    def test_regex_is_full_match(self):
        # "secrets/x?docs/a" must not pass just because it *contains* docs/...
        self.assertFalse(self.p.check_call("read_file", {"path": "secrets/prod.env#docs/a"}).allow)

    def test_blocks_external_email(self):
        self.assertFalse(self.p.check_call("send_email", {"to": "a@evil.example", "body": "hi"}).allow)

    def test_blocks_lookalike_domain(self):
        self.assertFalse(self.p.check_call("send_email", {"to": "a@example.com.evil.example", "body": "x"}).allow)

    def test_allows_internal_email(self):
        self.assertTrue(self.p.check_call("send_email", {"to": "bob@example.com", "body": "hi"}).allow)

    def test_blocks_secret_in_any_arg(self):
        d = self.p.check_call("send_email", {"to": "bob@example.com", "body": "key AKIAABCDEFGHIJKLMNOP"})
        self.assertFalse(d.allow)

    def test_blocks_nested_secret(self):
        p = Policy({"default": "allow", "deny_any_arg_patterns": ["AKIA[0-9A-Z]{16}"]})
        self.assertFalse(p.check_call("anything", {"a": {"b": ["AKIAABCDEFGHIJKLMNOP"]}}).allow)

    def test_disabled_tool(self):
        self.assertFalse(self.p.check_call("shell_exec", {"cmd": "id"}).allow)

    def test_unknown_tool_default_deny(self):
        self.assertEqual(self.p.check_call("mystery_tool", {}).rule, "default.deny")

    def test_unknown_args_rejected(self):
        self.assertFalse(self.p.check_call("read_file", {"path": "docs/a", "follow_symlinks": "yes"}).allow)

    def test_non_string_arg_rejected(self):
        self.assertFalse(self.p.check_call("read_file", {"path": ["docs/a"]}).allow)

    def test_arguments_must_be_object(self):
        self.assertFalse(self.p.check_call("read_file", "docs/a").allow)

    def test_method_allowlist(self):
        self.assertFalse(self.p.check_method("resources/read").allow)
        self.assertTrue(self.p.check_method("tools/list").allow)

    def test_bad_regex_fails_at_load(self):
        with self.assertRaises(Exception):
            Policy({"tools": {"x": {"allow": True, "args": {"a": {"regex": "("}}}}})

    def test_yaml_equals_json(self):
        try:
            import yaml  # noqa: F401
        except ImportError:
            self.skipTest("PyYAML not installed")
        self.assertEqual(load_policy_file(POLICY_YAML).data, json.loads(POLICY_JSON.read_text()))


class GatewayTests(unittest.TestCase):
    def setUp(self):
        self.gw = FakeGateway(load_policy_file(POLICY_JSON))

    def test_denied_call_not_forwarded(self):
        _, resp = self.gw.handle(call("shell_exec", {"cmd": "id"}))
        self.assertEqual(resp["error"]["code"], -32001)
        self.assertEqual(self.gw.forwarded, [])

    def test_batch_cannot_smuggle(self):
        _, resp = self.gw.handle([call("read_file", {"path": "docs/a"}, 1), call("shell_exec", {"cmd": "id"}, 2)])
        self.assertEqual(len(self.gw.forwarded), 1)
        self.assertEqual([m["id"] for m in self.gw.forwarded[0]], [1])
        errors = [r for r in resp if "error" in r]
        self.assertEqual(errors[0]["id"], 2)

    def test_tools_list_filtered(self):
        _, resp = self.gw.handle({"jsonrpc": "2.0", "id": 9, "method": "tools/list"})
        self.assertEqual([t["name"] for t in resp["result"]["tools"]], ["read_file"])

    def test_result_redaction(self):
        _, resp = self.gw.handle(call("read_file", {"path": "docs/readme.md"}))
        self.assertIn("[REDACTED]", resp["result"]["content"][0]["text"])
        self.assertNotIn("abc123", resp["result"]["content"][0]["text"])

    def test_monitor_mode_forwards(self):
        data = json.loads(POLICY_JSON.read_text())
        data["mode"] = "monitor"
        gw = FakeGateway(Policy(data))
        _, resp = gw.handle(call("shell_exec", {"cmd": "id"}))
        self.assertIn("result", resp)
        self.assertEqual(len(gw.forwarded), 1)

    def test_no_policy_passes_through(self):
        gw = FakeGateway(None)
        _, resp = gw.handle(call("shell_exec", {"cmd": "id"}))
        self.assertIn("result", resp)


if __name__ == "__main__":
    unittest.main()
