"""
Lab 22.3 (PATCHED): attributable, tamper-evident audit log for agent actions.

Attribution (who did this: the user or the agent?):
  subject   = token sub          (on whose behalf: alice)
  actor     = act.sub chain      (who acted: agent:summarizer, via orchestrator...)
  channel   = ui | agent | api   (derived from the token, not from the caller's say-so)
  task, approval, token jti, args_sha256
Tamper evidence:
  * HMAC-SHA256 chain: mac_n = HMAC(K, mac_{n-1} || canonical(entry_n)). K lives
    with the log service (in prod: a KMS/HSM key), not on the hosts that write
    events, so an attacker who can edit the file can't recompute valid MACs.
  * Anchoring: after each append the (seq, mac) head is written to an external
    WITNESS (in prod: a WORM bucket with object lock, a transparency log such as
    Sigstore Rekor / Trillian, or another team's system). Truncating the tail is
    detected because the witnessed head is missing.
  * The witness must live OUTSIDE the log's trust domain. If an attacker who can
    write the log can also write the witness, they truncate both and verify()
    passes. The lab stands in for "a separate system" with a separate directory,
    and the constructor refuses a witness in the same directory as the log.
Non-repudiation caveat: HMAC proves integrity to whoever holds K. It doesn't prove
to third parties who wrote an entry. For that, sign entries (Ed25519) and/or
publish heads to a public transparency log.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import time

GENESIS = "0" * 64


def _canon(d: dict) -> bytes:
    return json.dumps(d, sort_keys=True, separators=(",", ":")).encode()


def actor_chain(claims: dict) -> list[str]:
    chain, a = [], claims.get("act")
    while isinstance(a, dict):
        chain.append(a.get("sub"))
        a = a.get("act")
    return chain                           # outermost (current) actor first, per RFC 8693


class AuditLog:
    def __init__(self, path: str, witness_path: str, key: bytes):
        log_dir = os.path.dirname(os.path.realpath(path))
        wit_dir = os.path.dirname(os.path.realpath(witness_path))
        if log_dir == wit_dir or wit_dir.startswith(log_dir + os.sep):
            # Same place = same trust domain: whoever can rewrite the log can rewrite the anchor.
            raise ValueError("witness must live outside the log's directory (stand-in for a separate system)")
        self.path, self.witness_path, self._key = path, witness_path, key
        open(path, "a").close()
        open(witness_path, "a").close()

    def _entries(self):
        with open(self.path) as f:
            return [json.loads(line) for line in f if line.strip()]

    def _mac(self, prev: str, body: dict) -> str:
        return hmac.new(self._key, prev.encode() + _canon(body), hashlib.sha256).hexdigest()

    def record(self, claims: dict, action: str, resource: str, args: dict | None = None,
               approval: str | None = None) -> dict:
        entries = self._entries()
        prev = entries[-1]["mac"] if entries else GENESIS
        chain = actor_chain(claims)
        body = {"seq": len(entries), "ts": time.time(), "subject": claims["sub"],
                "actor": chain[0] if chain else claims["sub"], "actor_chain": chain,
                "channel": "agent" if chain else "ui", "task": claims.get("task"),
                "jti": claims.get("jti"), "action": action, "resource": resource,
                "args_sha256": hashlib.sha256(_canon(args or {})).hexdigest(), "approval": approval}
        entry = dict(body, prev=prev, mac=self._mac(prev, body))
        top = self._top_head()
        if top is not None and entry["seq"] <= top["seq"]:
            # The witness only moves forward: a head at or below one it already holds means the
            # log was truncated or rolled back. (In prod the witness service enforces this.)
            raise ValueError(f"witness rejects head seq {entry['seq']}: already witnessed seq {top['seq']}")
        with open(self.path, "a") as f:
            f.write(json.dumps(entry) + "\n")
        with open(self.witness_path, "a") as f:                 # external anchor (separate system)
            f.write(json.dumps({"seq": entry["seq"], "mac": entry["mac"]}) + "\n")
        return entry

    def _top_head(self) -> dict | None:
        with open(self.witness_path) as f:
            heads = [json.loads(line) for line in f if line.strip()]
        return max(heads, key=lambda h: h["seq"]) if heads else None

    def verify(self) -> tuple[bool, str]:
        prev, seq = GENESIS, 0
        entries = self._entries()
        for e in entries:
            body = {k: v for k, v in e.items() if k not in ("prev", "mac")}
            if e.get("seq") != seq:
                return False, f"sequence gap at {seq}"
            if e["prev"] != prev or not hmac.compare_digest(e["mac"], self._mac(prev, body)):
                return False, f"MAC chain broken at seq {seq}"
            prev, seq = e["mac"], seq + 1
        top = self._top_head()                 # highest seq ever witnessed, not the last line:
        if top is not None:                    # an appended older head can't roll the anchor back
            if top["seq"] >= len(entries) or entries[top["seq"]]["mac"] != top["mac"]:
                return False, f"log does not contain witnessed head seq {top['seq']} (truncation/rewrite)"
        return True, "ok"

    def who_did(self, action: str, resource: str) -> dict | None:
        for e in self._entries():
            if e["action"] == action and e["resource"] == resource:
                return {"subject": e["subject"], "actor": e["actor"], "chain": e["actor_chain"],
                        "channel": e["channel"], "task": e["task"], "approval": e["approval"]}
        return None
