# Lab 22.3: "Who did this, the user or the agent?" Attributable, tamper-evident audit logs

**Difficulty:** Intermediate · **Time:** 60 min · **Files:** `vulnerable/audit.py`, `patched/audit.py`

## Goal
After an agent incident, the first two questions are *who did it* and *can we trust the
log*. The vulnerable audit log fails both:

1. **Attribution.** It records only the token's `sub`. An agent acting with a delegated token
   (Lab 22.1) is logged as the human. Alice gets blamed for a delete she never made.
2. **Tamper evidence.** It *is* hash-chained, but the chain is unkeyed and nothing external
   remembers the head. An attacker who can write the file can edit an entry and **recompute
   the chain** (T2), or **truncate** the tail (T3; T4 also scrubs every file next to the log; T5 also appends an older head to the witness),
   and `verify()` still says `ok`.

You'll fix both: record `subject` + `actor` chain (from RFC 8693 `act` claims) + task/approval
context, and switch to an **HMAC-keyed chain with an external witness** for the head.

```
 entry_n = {seq, ts, subject, actor, actor_chain, channel, task, jti, action, resource,
            args_sha256, approval, prev = mac_{n-1}}
 mac_n   = HMAC_K(mac_{n-1} || canonical_json(entry_n))        K in KMS/HSM, not on writers
 witness ← (n, mac_n)   (WORM bucket / transparency log / other team's system:
                         a DIFFERENT trust domain from the log writer; in the lab, another directory)

 verify: recompute every MAC; check seq has no gaps; check the highest witnessed head is present
```

## Steps
1. `python3 exploit/exploit.py vulnerable`. Note which attacks pass.
2. Fix attribution: parse the `act` claim chain (nested `act` = delegation chain, outermost =
   current actor), and derive `channel` from the token, not from a request header.
3. Fix T2: key the chain. Why does that defeat recomputation? (The attacker doesn't have K.)
4. Fix T3: an attacker can still cut the tail off a keyed chain, and every remaining MAC
   verifies. Anchor the head somewhere the attacker can't write. The exploit models the
   attacker as owning the agent host, so T4 also scrubs every other file in the log's directory:
   a witness file sitting next to the log gets truncated along with it and proves nothing. The
   exploit keeps the witness in a separate directory (`witness-system-*`, standing in for a
   separate system), and `patched/audit.py` refuses a witness path in the log's own directory.
   T5 appends an older genuine head to the witness, so compare against the **highest** seq ever
   witnessed, not the last line, and refuse to witness a head that goes backwards.
5. `bash test.sh`.

<details><summary>Hint: why log args_sha256 and not the args?</summary>

Args may contain PII or secrets (an email body). A hash lets you prove later that the
agent sent exactly *this* body (if you have it from another source) without the log becoming a
second copy of sensitive data. For high-risk tools, you may also want the full args in a
restricted store.
</details>

<details><summary>Solution</summary>

**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

`patched/audit.py`: `actor_chain()`, the richer `body`, `_mac()`, the separate-location check
in `__init__`, witness writes in `record()`, and the sequence/MAC/witness checks in `verify()`.
</details>

## Why the patch works
- Attribution comes from **signed token claims** that the STS minted (Lab 22.1), so neither the
  agent nor the user can choose how they're labelled.
- Editing any entry changes its MAC input, and the attacker can't compute valid MACs without K.
- Truncation leaves a valid prefix, but the witness holds a later head that the log no longer
  contains. This only works because the witness is out of the attacker's reach: if it sat next
  to the log, the attacker would truncate both to the same length and `verify()` would pass
  (SOLUTION.md Step 4b shows this). In the lab "out of reach" is a separate directory; in
  production it's a separate system where writers can append but not rewrite.

**Doesn't cover:** an attacker who controls the *log service* (it has K), events that are
never logged (make logging part of the tool-execution path, fail closed), and
non-repudiation toward third parties (HMAC is symmetric). Use per-writer Ed25519 signatures,
or publish heads to a public transparency log (Sigstore Rekor, Trillian, or the Certificate
Transparency model) if you need to prove to an outsider who wrote what.

## Detection idea
Run `verify()` continuously (every minute) from a different trust domain than the writers,
and page on failure. Also alert on `channel=agent` entries for high-risk actions without an
`approval` id.

## Running against a real model
No LLM is needed. Hook this logger into Lab 22.1's resource server (`AUDIT.append` →
`log.record(claims, ...)`) and run that lab with a real model to get realistic traces.

## Stretch goals
- Add Ed25519 signatures per writer (`cryptography`) and a key-rotation record type.
- Build a Merkle tree over each hour's entries and publish only the root (as CT does), with
  inclusion proofs for individual entries.
- Emit OpenTelemetry spans with `gen_ai.*` semantic-convention attributes alongside the audit entry.
