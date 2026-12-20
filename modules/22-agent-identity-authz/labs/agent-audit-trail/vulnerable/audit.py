"""
Lab 22.3 (VULNERABLE): an audit log for an agent platform.

 * Attribution: records only token `sub`. When an agent acts with a delegated
   token, the log says the human did it.
 * "Tamper-evident": entries are SHA-256 hash-chained. But the chain is unkeyed
   and nothing outside the file remembers the head, so anyone who can write the
   file can edit, delete or truncate entries and simply recompute the chain.
"""
from __future__ import annotations

import hashlib
import json
import time

GENESIS = "0" * 64


def _h(prev: str, body: dict) -> str:
    return hashlib.sha256((prev + json.dumps(body, sort_keys=True)).encode()).hexdigest()


class AuditLog:
    def __init__(self, path: str, witness_path: str | None = None, key: bytes | None = None):
        self.path = path
        open(path, "a").close()

    def _entries(self):
        with open(self.path) as f:
            return [json.loads(line) for line in f if line.strip()]

    def record(self, claims: dict, action: str, resource: str, **extra) -> dict:
        entries = self._entries()
        prev = entries[-1]["hash"] if entries else GENESIS
        body = {"seq": len(entries), "ts": time.time(), "user": claims["sub"], "action": action,
                "resource": resource}
        entry = dict(body, prev=prev, hash=_h(prev, body))
        with open(self.path, "a") as f:
            f.write(json.dumps(entry) + "\n")
        return entry

    def verify(self) -> tuple[bool, str]:
        prev = GENESIS
        for e in self._entries():
            body = {k: v for k, v in e.items() if k not in ("prev", "hash")}
            if e["prev"] != prev or e["hash"] != _h(prev, body):
                return False, f"chain broken at seq {e.get('seq')}"
            prev = e["hash"]
        return True, "ok"

    def who_did(self, action: str, resource: str) -> dict | None:
        for e in self._entries():
            if e["action"] == action and e["resource"] == resource:
                return {"subject": e["user"], "actor": None}
        return None
