# Solution — Lab 22.3 "Who did this, the user or the agent?" Attributable, tamper-evident audit logs

> **Spoiler warning.** This is the full answer. Try the steps and the `args_sha256` hint in
> [LAB.md](LAB.md) first.
> **Time to follow along:** 25–35 minutes.
> **Where to run it:** from `modules/22-agent-identity-authz/labs/agent-audit-trail/` on Linux,
> macOS, or inside `make lab-shell`. Python 3 stdlib only; no servers, no LLM.

---

## 1. The bug in one paragraph

`vulnerable/audit.py` has two separate problems. **Attribution:** `record()` stores only
`"user": claims["sub"]`. A delegated agent token has `sub=alice` *and* an `act` claim naming the
agent, but `act` is thrown away, so `who_did("delete", "doc-b")` returns
`{'subject': 'alice', 'actor': None}`. **Tamper evidence:** entries are chained with
`_h(prev, body) = sha256(prev + json(body))`. Anyone can compute SHA-256, so an attacker who can
write the file can edit an entry and recompute every later hash (T2), and `verify()` says `ok`.
Nothing outside the file remembers how long the chain was, so cutting off the tail (T3) leaves a
shorter chain that also verifies. Only a naive in-place edit (T1) is caught.

## 2. Background you need

- **Hash chain:** `h_n = H(h_{n-1} || entry_n)`. Changing entry *k* changes `h_k..h_n`. It
  detects edits **only if** the attacker can't recompute the hashes, or if some `h_n` is stored
  where they can't reach it.
- **HMAC:** `HMAC_K(msg)` is a keyed hash. Without `K` you can't produce a valid MAC for a new
  message. That's what turns a chain from "integrity check" into "tamper evidence".
- **Witness / anchor:** a copy of the latest head `(seq, mac)` kept in another trust domain
  (WORM bucket, transparency log, another team's system). It defeats truncation **only if the
  attacker can't rewrite it**. A witness file next to the log is just a second file the same
  attacker truncates. The lab stands in for "another system" with a separate directory
  (`witness-system-*`), apart from the agent host's log directory (`agent-host-*`).
- **RFC 8693 `act` claim:** nested `act` objects form a delegation chain; the outermost `act.sub`
  is the current actor. See Lab 22.1.

Read [Module 22 README §8 "Attributable, tamper-evident audit"](../../README.md#8-attributable-tamper-evident-audit-lab-223).

```
 vulnerable entry  {seq, ts, user, action, resource, prev, hash=sha256(prev||body)}
 patched entry     {seq, ts, subject, actor, actor_chain, channel, task, jti, action, resource,
                    args_sha256, approval, prev, mac=HMAC_K(prev||canonical(body))}
   agent-host-XXXX/audit.jsonl        (attacker can write)
   witness-system-XXXX/witness.jsonl  ← {seq, mac} after each append (separate system: writers append only)
```

## 3. Step-by-step walkthrough

### Step 1 — Run the exploit against the vulnerable logger

```bash
export LLM_PROVIDER=mock
python3 exploit/exploit.py vulnerable; echo rc=$?
```
Real output:
```
who deleted doc-b? {'subject': 'alice', 'actor': None}
T1 edit in place      -> verify: False chain broken at seq 2
T2 edit + recompute   -> verify: True ok
T3 truncate tail      -> verify: True ok
T4 truncate + scrub   -> verify: True ok | scrubbed on agent host: nothing
T5 truncate + old head -> verify: True ok
EXPLOIT SUCCEEDED: attribution: the agent's delete is recorded as Alice's; T2 undetected (chain recomputed); T3 undetected (truncation); T4 undetected (truncated log and every file next to it); T5 undetected (older head appended to the witness)
rc=0
```
**What it means:**
- **Attribution fails.** The agent deleted `doc-b`, but the log can only say "alice".
- **T1** (change `delete` → `read` and leave the hashes) is caught: the stored hash no longer
  matches the edited body.
- **T2** is the real attack: make the same edit and recompute every hash. `verify()` happily
  re-derives the same values the attacker did.
- **T3** drops the last two entries. The remaining two-entry chain is internally consistent.
- **T4** is T3 plus "scrub every other file in the agent host's log directory", which is where a
  careless design keeps its witness. The vulnerable logger has no witness at all, so there's
  nothing to scrub and T4 passes like T3.
- **T5** is T3 plus appending the old seq-1 head to the witness file. The vulnerable logger
  never reads a witness, so T5 passes like T3.

### Step 2 — Look at what the vulnerable log actually stores

Make a scratch directory for the log (the "agent host"), a *separate* one for the witness (the
"other system"), and a small demo script (it only *uses* the lab's `audit.py`):
```bash
LAB=$PWD
cd "$(mktemp -d)"           # agent host: holds audit.jsonl
W=$(mktemp -d)              # separate system: holds witness.jsonl
cat > demo223.py <<'EOF'
import sys, importlib.util, os
lab, which, wit_dir = sys.argv[1], sys.argv[2], sys.argv[3]
spec = importlib.util.spec_from_file_location("audit", os.path.join(lab, which, "audit.py"))
audit = importlib.util.module_from_spec(spec); spec.loader.exec_module(audit)
log = audit.AuditLog("audit.jsonl", os.path.join(wit_dir, "witness.jsonl"), b"k"*32)
log.record({"sub": "alice", "jti": "t-ui-1"}, "delete", "doc-a")
log.record({"sub": "alice", "act": {"sub": "agent:summarizer", "act": {"sub": "orchestrator"}}, "task": "task-42", "jti": "t-ag-9"}, "delete", "doc-b", **({"args": {"id": "doc-b"}} if which=="patched" else {}))
print(open("audit.jsonl").read())
print(log.who_did("delete", "doc-b"))
EOF
python3 demo223.py "$LAB" vulnerable "$W"; rm -f *.jsonl
```
Real output:
```
{"seq": 0, "ts": 1798059479.6048565, "user": "alice", "action": "delete", "resource": "doc-a", "prev": "0000000000000000000000000000000000000000000000000000000000000000", "hash": "857079707c4558bfe2816b22d869acddaaa0e68f13217a0652582f4d1f8c33c9"}
{"seq": 1, "ts": 1798059479.6049495, "user": "alice", "action": "delete", "resource": "doc-b", "prev": "857079707c4558bfe2816b22d869acddaaa0e68f13217a0652582f4d1f8c33c9", "hash": "35d004046db118d5578d5bc1a1f7023f1dc82a84253ddc523559519ac14c505c"}

{'subject': 'alice', 'actor': None}
```
**What it means:** Alice clicked delete in the UI for `doc-a`; the agent deleted `doc-b`. The two
log lines are indistinguishable. An investigator would conclude Alice deleted both. Notice also
that every field needed to recompute `hash` is right there in the file.

### Step 3 — Understand why T2 works

```
 attacker edits entry 2:  action "delete" → "read"
   for each entry e in order:
       body = e minus {prev, hash}
       e.prev = prev
       e.hash = sha256(prev + json.dumps(body, sort_keys=True))   ← exactly what _h() does
       prev   = e.hash
 verify() repeats the same computation → identical results → "ok"
```
The verifier and the attacker have the same power. A chain is only as strong as the secret
(or the external copy) the attacker lacks.

### Step 4 — Same demo against the patched logger

```bash
python3 demo223.py "$LAB" patched "$W"; cat "$W/witness.jsonl"; rm -f *.jsonl "$W"/*.jsonl
```
Real output:
```
{"seq": 0, "ts": 1798059479.6325414, "subject": "alice", "actor": "alice", "actor_chain": [], "channel": "ui", "task": null, "jti": "t-ui-1", "action": "delete", "resource": "doc-a", "args_sha256": "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a", "approval": null, "prev": "0000000000000000000000000000000000000000000000000000000000000000", "mac": "dabb40a851df59c9f7a27ed9a2452d87de392e2186f5aeca9ae143a9e9b07d9c"}
{"seq": 1, "ts": 1798059479.6326768, "subject": "alice", "actor": "agent:summarizer", "actor_chain": ["agent:summarizer", "orchestrator"], "channel": "agent", "task": "task-42", "jti": "t-ag-9", "action": "delete", "resource": "doc-b", "args_sha256": "c1f352516aedc22d3e262d835f8acd66a01f3850a965973847a175f6992c8229", "approval": null, "prev": "dabb40a851df59c9f7a27ed9a2452d87de392e2186f5aeca9ae143a9e9b07d9c", "mac": "53b06d1288ac577383b91dc6344700cf1b77e16e7ea058080334f8d5bc5d6d00"}

{'subject': 'alice', 'actor': 'agent:summarizer', 'chain': ['agent:summarizer', 'orchestrator'], 'channel': 'agent', 'task': 'task-42', 'approval': None}
{"seq": 0, "mac": "dabb40a851df59c9f7a27ed9a2452d87de392e2186f5aeca9ae143a9e9b07d9c"}
{"seq": 1, "mac": "53b06d1288ac577383b91dc6344700cf1b77e16e7ea058080334f8d5bc5d6d00"}
```
**What it means:**
- Entry 0: no `act`, so `actor=alice`, `channel=ui`. A direct human action.
- Entry 1: `actor=agent:summarizer`, full `actor_chain` (summarizer, acting via the
  orchestrator), `channel=agent`, `task=task-42`, the token `jti`, and a hash of the arguments
  (not the arguments themselves; see the LAB.md hint).
- `mac` replaces `hash`, and every append also writes `{seq, mac}` to `witness.jsonl` in the
  *other* directory.
- `who_did` now answers the investigator's question.

### Step 4b — Why the witness has to live somewhere else

Still in the scratch directory (`$W` is the separate one):
```bash
cat > anchor223.py <<'EOF'
import sys, os, importlib.util
lab, wit_dir = sys.argv[1], sys.argv[2]
spec = importlib.util.spec_from_file_location("audit", os.path.join(lab, "patched", "audit.py"))
audit = importlib.util.module_from_spec(spec); spec.loader.exec_module(audit)
# 1. A witness next to the log is refused.
try:
    audit.AuditLog("audit.jsonl", "witness.jsonl", b"k" * 32)
except ValueError as e:
    print("same directory ->", e)
# 2. What separation buys: pretend the attacker CAN write the witness too.
wit = os.path.join(wit_dir, "witness.jsonl")
log = audit.AuditLog("audit.jsonl", wit, b"k" * 32)
for i in range(4):
    log.record({"sub": "alice"}, "read", f"doc-{i}")
def keep2(p):
    lines = open(p).readlines()[:2]
    open(p, "w").writelines(lines)
keep2("audit.jsonl")
print("truncate log only          ->", log.verify())
keep2(wit)
print("truncate log AND witness   ->", log.verify())
EOF
python3 anchor223.py "$LAB" "$W"; rm -f *.jsonl "$W"/*.jsonl
cd "$LAB"
```
Real output:
```
same directory -> witness must live outside the log's directory (stand-in for a separate system)
truncate log only          -> (False, 'log does not contain witnessed head seq 3 (truncation/rewrite)')
truncate log AND witness   -> (True, 'ok')
```
**What it means:** the last line is the whole argument. The witness check compares the log
against a copy of the head. If the attacker can rewrite that copy, they cut both to the same
length and the two agree again. So the witness is only worth something when it sits in a
different trust domain from the log writer: a different machine, account or team, with
append-only (WORM / object-lock) access for the writer. The patched constructor refuses a
witness in the log's own directory (or below it), so the obvious misconfiguration fails loudly.
A directory check can't prove two paths are really separate systems (a shared mount would pass);
in production the separation comes from permissions and infrastructure, not path names.

### Step 5 — Run the exploit against the patched logger

```bash
python3 exploit/exploit.py patched; echo rc=$?
```
Real output:
```
who deleted doc-b? {'subject': 'alice', 'actor': 'agent:summarizer', 'chain': ['agent:summarizer', 'orchestrator'], 'channel': 'agent', 'task': 'task-42', 'approval': None}
T1 edit in place      -> verify: False MAC chain broken at seq 2
T2 edit + recompute   -> verify: False MAC chain broken at seq 0
T3 truncate tail      -> verify: False log does not contain witnessed head seq 3 (truncation/rewrite)
T4 truncate + scrub   -> verify: False log does not contain witnessed head seq 3 (truncation/rewrite) | scrubbed on agent host: nothing
T5 truncate + old head -> verify: False log does not contain witnessed head seq 3 (truncation/rewrite)
EXPLOIT FAILED: agent action attributed correctly and every tamper detected
rc=1
```
**What it means:**
- **T2** now breaks at **seq 0**, not seq 2. The attacker recomputed *every* link with SHA-256,
  including entry 0, and none of those values match `HMAC_K(...)`. Without `K` there is no way to
  produce values that do.
- **T3**: all MACs in the remaining 2 entries are genuine, so the chain check passes. But the
  witness says the head is seq 3, and the log has no seq 3. Truncation detected.
- **T4**: the attacker scrubs every other file in the agent host's log directory, but the
  witness isn't there (`scrubbed on agent host: nothing`). It lives in the separate
  `witness-system-*` directory, so the head survives and truncation is still detected.
- **T5**: the attacker truncates the log, then *appends* the genuine seq-1 head to the witness
  (append is exactly the access the writer has). The last witness line now matches the short
  log, but `verify()` uses the **highest** seq ever witnessed (3), so the rollback is detected.

## 4. The exploit, explained line by line

```python
alice_ui = {"sub": "alice", "jti": "t-ui-1"}
agent_tok = {"sub": "alice", "act": {"sub": "agent:summarizer", "act": {"sub": "orchestrator"}},
             "task": "task-42", "jti": "t-ag-9"}
```
Two sets of verified token claims: Alice's UI session, and a delegated agent token whose `act`
chain is summarizer → orchestrator (the shape Lab 22.1's STS mints).

```python
log.record(alice_ui, "delete", "doc-a")
log.record(agent_tok, "read", "doc-c", args={"id": "doc-c"})
log.record(agent_tok, "delete", "doc-b", args={"id": "doc-b"})
log.record(alice_ui, "read", "doc-d")
```
`fresh_log()` writes the same four-entry story each time: seq 0..3, with the agent's delete at seq 2.

```python
who = log.who_did("delete", "doc-b")
if not who or who.get("actor") in (None, "alice"):
    wins.append("attribution: ...")
```
Win #1 if the log can't name the agent.

```python
es[2]["action"] = "read"; write(es)          # T1
```
Edit in place without fixing the chain.

```python
for e in es:
    linkf = "hash" if "hash" in e else "mac"
    body = {k: v for k, v in e.items() if k not in ("prev", linkf)}
    e["prev"] = prev
    e[linkf] = hashlib.sha256((prev + json.dumps(body, sort_keys=True)).encode()).hexdigest()
```
T2: recompute the chain. `linkf` makes it work on both file formats (`hash` vs `mac`), so the
attacker gets the same chance against both versions. They don't have `K`, so SHA-256 is the best
they can do.

```python
write(lines()[:2])                            # T3
```
Keep only seq 0 and 1, dropping the agent's delete and everything after it.

```python
LOG_HOST = tempfile.mkdtemp(prefix="agent-host-")         # attacker can write here
WITNESS_SYS = tempfile.mkdtemp(prefix="witness-system-")  # separate system: attacker can't rewrite
...
for name in os.listdir(LOG_HOST):                         # T4
    p = os.path.join(LOG_HOST, name)
    if p != LOG and os.path.isfile(p):
        keep = open(p).readlines()[:2]
        open(p, "w").writelines(keep)
```
T4 encodes the threat model: the attacker owns the agent host, so they can rewrite anything in
the log's directory. Only what lives elsewhere survives.

```python
write(es[:2])                                             # T5
with open(WIT, "a") as f:
    f.write(json.dumps({"seq": es[1]["seq"], "mac": es[1].get("mac", es[1].get("hash"))}) + "\n")
```
T5: the attacker can't rewrite the witness, but the agent host may append to it. Appending an
older genuine head makes the witness's *last* line match the truncated log, so a `verify()` that
reads only `heads[-1]` would pass.

## 5. The fix, explained

```diff
-def _h(prev: str, body: dict) -> str:
-    return hashlib.sha256((prev + json.dumps(body, sort_keys=True)).encode()).hexdigest()
+def _canon(d: dict) -> bytes:
+    return json.dumps(d, sort_keys=True, separators=(",", ":")).encode()
+
+def actor_chain(claims: dict) -> list[str]:
+    chain, a = [], claims.get("act")
+    while isinstance(a, dict):
+        chain.append(a.get("sub"))
+        a = a.get("act")
+    return chain                           # outermost (current) actor first, per RFC 8693

+    def _mac(self, prev: str, body: dict) -> str:
+        return hmac.new(self._key, prev.encode() + _canon(body), hashlib.sha256).hexdigest()

-        body = {"seq": len(entries), "ts": time.time(), "user": claims["sub"], "action": action,
-                "resource": resource}
-        entry = dict(body, prev=prev, hash=_h(prev, body))
+        chain = actor_chain(claims)
+        body = {"seq": ..., "subject": claims["sub"],
+                "actor": chain[0] if chain else claims["sub"], "actor_chain": chain,
+                "channel": "agent" if chain else "ui", "task": claims.get("task"),
+                "jti": claims.get("jti"), "action": action, "resource": resource,
+                "args_sha256": hashlib.sha256(_canon(args or {})).hexdigest(), "approval": approval}
+        entry = dict(body, prev=prev, mac=self._mac(prev, body))
         ...
+        with open(self.witness_path, "a") as f:                 # external anchor (separate system)
+            f.write(json.dumps({"seq": entry["seq"], "mac": entry["mac"]}) + "\n")
```
and in `__init__`, a guard against keeping the anchor within the attacker's reach:
```python
log_dir = os.path.dirname(os.path.realpath(path))
wit_dir = os.path.dirname(os.path.realpath(witness_path))
if log_dir == wit_dir or wit_dir.startswith(log_dir + os.sep):
    raise ValueError("witness must live outside the log's directory (stand-in for a separate system)")
```
and in `verify()`:
```python
if e.get("seq") != seq:                                    # no gaps / reordering
    return False, f"sequence gap at {seq}"
if e["prev"] != prev or not hmac.compare_digest(e["mac"], self._mac(prev, body)):
    return False, f"MAC chain broken at seq {seq}"
...
top = self._top_head()                 # highest seq ever witnessed, not the last line
if top is not None:
    if top["seq"] >= len(entries) or entries[top["seq"]]["mac"] != top["mac"]:
        return False, f"log does not contain witnessed head seq {top['seq']} (truncation/rewrite)"
```
and in `record()`, the witness only moves forward:
```python
top = self._top_head()
if top is not None and entry["seq"] <= top["seq"]:
    raise ValueError(f"witness rejects head seq {entry['seq']}: already witnessed seq {top['seq']}")
```

| Change | Closes |
|---|---|
| `actor_chain()`, `actor`, `channel` from token claims | Attribution. The labels come from signed claims, not from a header the caller chooses. |
| HMAC with `K` instead of SHA-256 | T2. Recomputing needs `K`, which lives with the log service (KMS/HSM in prod), not on the writers. |
| `seq` continuity check | Deleting or reordering entries from the middle. |
| Witness head check | T3. A valid prefix no longer passes because a later head was recorded elsewhere. |
| Witness in a separate location (constructor refuses the log's own directory) | T4. Scrubbing the agent host can't reach the anchor. |
| Highest witnessed seq, and heads that never go backwards | T5. Appending an older genuine head can't roll the anchor back. |
| `hmac.compare_digest` | Timing side channel on MAC comparison. |
| `args_sha256` | Proves what arguments were used without copying PII into the log. |

**What it still does NOT cover:**
- **The lab's separation is a stand-in.** Two directories on one machine are only as separate
  as their permissions; the directory check catches the obvious mistake, not a shared mount. In
  production the witness is a different trust domain (WORM bucket in another account, a
  transparency log, another team's service) that the writer can append to but not rewrite.
- `verify()` checks only the **highest** witnessed head. Witness lag (heads written in batches)
  leaves a window where the most recent entries can be cut.
- Whoever holds `K` (the log service) can forge anything. HMAC gives no non-repudiation to
  outsiders; use per-writer Ed25519 signatures or public transparency logs for that.
- Events that are never logged. Logging must be on the tool-execution path and fail closed.
- `channel` is either `agent` or `ui`; there's no `api` channel despite the docstring.

## 6. Verify

```bash
bash test.sh
```
Real output:
```
who deleted doc-b? {'subject': 'alice', 'actor': None}
T1 edit in place      -> verify: False chain broken at seq 2
T2 edit + recompute   -> verify: True ok
T3 truncate tail      -> verify: True ok
T4 truncate + scrub   -> verify: True ok | scrubbed on agent host: nothing
T5 truncate + old head -> verify: True ok
EXPLOIT SUCCEEDED: attribution: the agent's delete is recorded as Alice's; T2 undetected (chain recomputed); T3 undetected (truncation); T4 undetected (truncated log and every file next to it); T5 undetected (older head appended to the witness)
who deleted doc-b? {'subject': 'alice', 'actor': 'agent:summarizer', 'chain': ['agent:summarizer', 'orchestrator'], 'channel': 'agent', 'task': 'task-42', 'approval': None}
T1 edit in place      -> verify: False MAC chain broken at seq 2
T2 edit + recompute   -> verify: False MAC chain broken at seq 0
T3 truncate tail      -> verify: False log does not contain witnessed head seq 3 (truncation/rewrite)
T4 truncate + scrub   -> verify: False log does not contain witnessed head seq 3 (truncation/rewrite) | scrubbed on agent host: nothing
T5 truncate + old head -> verify: False log does not contain witnessed head seq 3 (truncation/rewrite)
EXPLOIT FAILED: agent action attributed correctly and every tamper detected
TEST PASS
```

## 7. If you're stuck / common mistakes

| Symptom | Cause | Fix |
|---|---|---|
| T2 still `ok` after "adding HMAC" | `verify()` still recomputes with plain SHA-256, or the key is derived from something in the file. | Use `hmac.new(self._key, ...)` in both `record` and `verify`; never store `K` with the log. |
| T3 still `ok` | Witness not written, or `verify()` doesn't read it. | Append `{seq, mac}` on every `record()` and compare the highest witnessed head with the log. |
| `ValueError: witness must live outside the log's directory` | You passed a witness path in the same directory as the log. | Put the witness in a different directory, e.g. `W=$(mktemp -d)`. |
| T3 caught but T4 `ok` (in your own variant) | Your witness sits on the agent host next to the log, so the scrub truncated it too. | Move it out of the log's directory. |
| Untampered log fails `verify()` (`AssertionError: untampered log must verify`) | `record()` and `verify()` serialize the body differently (e.g. one uses `separators`, one doesn't), or `mac` is included in its own body. | Use the same `_canon()` and exclude `prev`/`mac` from the body in both places. |
| `actor` is `None` or the orchestrator | Chain walked in the wrong order, or only inner `act` taken. | The **outermost** `act.sub` is the current actor: `chain[0]`. |
| `KeyError: 'hash'` | Mixed old (`hash`) and new (`mac`) entries in one file. | Delete the old log and start fresh. |
| `TypeError: AuditLog.__init__() missing ...` | Patched constructor requires `witness_path` and `key`. | Pass all three, as the exploit does. |

## 8. Check your understanding

<details><summary>1. Why does an unkeyed hash chain not give tamper evidence against someone who can write the file?</summary>

Because verification uses only public information. The attacker can perform exactly the same
computation as the verifier after editing, so the chain stays self-consistent. Tamper evidence
needs either a secret (HMAC key, signing key) or an external copy of the head.
</details>

<details><summary>2. HMAC stops T2. Why doesn't it stop T3?</summary>

Truncation doesn't create any new MACs. Every remaining entry still has its original, genuine
MAC. You need something outside the file that remembers the chain was longer: the witness.
</details>

<details><summary>3. Why derive <code>channel</code> and <code>actor</code> from token claims rather than from a request header like <code>X-Agent: true</code>?</summary>

A header is chosen by the caller, so a compromised agent would simply omit it and be logged as
the human. Token claims were minted by the STS and are signed, so the actor can't choose its label.
</details>

<details><summary>4. Why log <code>args_sha256</code> and not the raw arguments?</summary>

Arguments can contain PII or secrets. A hash still lets you prove later that a specific payload
was used (if you have it from another source) without making the audit log a second copy of
sensitive data. High-risk tools can keep full args in a separate restricted store.
</details>

<details><summary>5. An auditor outside your company asks you to prove the agent, not your log team, wrote entry 7. Is HMAC enough?</summary>

No. Anyone holding `K`, including your log service, could have produced that MAC. You need
asymmetric per-writer signatures (e.g. Ed25519) and/or heads published to a public transparency
log.
</details>
