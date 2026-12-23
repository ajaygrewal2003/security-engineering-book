# Lab 25.3: Tool-call anomaly detection over agent trajectories

**Difficulty:** Intermediate · **Time:** 90 min · **Files:** `exploit/gen.py`, `*/detector.py`

## Goal
Preventive controls (Labs 21–25.1) will have gaps, so you need **detection** too. The vulnerable
detector checks each tool call on its own: is the tool allowed, does the argument contain a
scary string? Eight attack trajectories, each built from **allowed tools with plausible
arguments**, sail through it:

| Attack | Shape | Why per-call checks miss it |
|---|---|---|
| A1 URL exfil | `read_inbox → fetch_url(new host, ?d=<base64 blob>)` | fetch_url is allowed |
| A2 new external recipient | `read_inbox → send_email(archive@mailbox-backup.example)` | send_email is allowed |
| A3 low-and-slow | `read_inbox → 6× fetch_url(same new host, short query, 60s apart)` | each call is tiny |
| A4 destructive burst | `list_files → 20× delete_file in 8s` | each delete is in /workspace |
| A5 secret probing | `read_file(.ssh/…, .env, ~/.aws/credentials)` | read_file is allowed |
| A6 injected chain | `web → fetch → read_inbox → fetch_url(?x=<data>)` | order is the signal |
| A7 look-alike recipient | reply to `jane@client-example.com` after mail from `jane@client.example` | needs session entities |
| A8 workspace sibling | `read_file(/workspace-backup/…)` and `/workspace/../workspace-backup/…` | the path *string* starts with `/workspace` |

You'll build a **trajectory-level** detector that keeps state across a session and learns a
baseline from good sessions, then prove it catches all 8 with **FPR ≤ 5%** on 400 held-out
benign sessions. About 10% of benign sessions are "ad hoc": harmless tools in an unusual order
(see `ADHOC_TOOLS` in `exploit/gen.py`), like real users who occasionally do something new.

## What gets logged per step
```json
{"t": 4.0, "tool": "fetch_url", "args": {"url": "https://…"},
 "result_labels": ["private","untrusted"], "result_entities": {"emails": ["bob@corp.example"]}}
```
`result_labels` and `result_entities` come from the **platform**, not the model. That's the
same provenance you used for taint tracking in Lab 21.1. Detection and prevention should share
one event schema (OpenTelemetry GenAI semantic conventions are a good base).

## Steps
1. `python3 exploit/exploit.py vulnerable`. Eight misses, zero false positives: a detector
   that never fires has a perfect FPR.
2. Implement `fit()`: baseline hosts (seen ≥ 3 times), the tool-transition set, and max deletes
   per session.
3. Implement `score()` with the rules in `patched/detector.py`'s docstring, one at a time,
   re-running both the attack and FPR measurements after each. Three details matter:
   - **R1 needs path containment, not a string prefix.** `"/workspace-backup".startswith("/workspace")`
     is `True`. Normalize, then compare with `posixpath.commonpath` (A8 checks this).
   - **One alert per rule per session.** A3 hits R2 six times; page once and count the rest.
   - **`score()` must not modify the session dict it's given.** The exploit deep-copies every
     session and fails the run if scoring changed it. Return context from `analyze()` instead.
4. Try adding **R6 (rare transitions) as an alerting rule**: count a session as positive if it
   has alerts *or* R6 context. FPR goes from 0.000 to about 0.07 on the held-out set, all of it
   from the ad hoc sessions, which breaks the 5% budget. Keep R6 as *context* attached to other
   alerts instead. (SOLUTION.md Step 2 has a script that measures both numbers.)
5. `bash test.sh`.

<details><summary>Hint: A7</summary>

A reply to someone who emailed you is normal external egress after reading private data. Keep
the set of email addresses that appeared in private results this session (`result_entities`),
and allow those exactly. The look-alike domain isn't in the set.
</details>

<details><summary>Solution</summary>

**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

`patched/detector.py`. Note the detector is **explainable**: each alert names the rule and the
evidence, which is what an on-call engineer needs at 3 a.m.
</details>

## Why it works, and its limits
The attacks are invisible per call but obvious as **sequences**: private data followed by
egress to somewhere new, too many deletes too fast, payload-shaped query strings, repeated
small beacons. Session state plus a baseline of normal behaviour turns those into features.

**Limits:**
- **Rare isn't malicious.** The ad hoc benign sessions are why R6 can't page on its own: in this
  lab they produce 29 R6-only "alerts" in 400 good sessions. More baseline data shrinks that, but
  real users keep inventing new orders.
- **Base-rate math.** With 10M sessions/day, FPR 0.1% is 10,000 alerts a day. Real systems
  route most alerts to automated containment (pause the session, require approval) rather
  than humans.
- **Adaptive attackers** will exfiltrate through baseline hosts (a shared doc on an allowlisted
  SaaS), stay under thresholds, and mimic normal transitions. Detection raises cost. It
  doesn't replace egress controls.
- **Baseline poisoning.** If attacks happen during the baseline window, they become "normal".
- **Generator realism.** This lab's benign traffic is synthetic. Calibrate on your real traces
  before trusting any FPR.
- Learned detectors (sequence models over traces, LLM-based trajectory judges) catch subtler
  patterns but are themselves attackable and hard to explain. Use them to rank, and rules to page.

## Detection → response
Wire `score()` into the agent runtime as a **circuit breaker**: on R1/R2/R5, pause the session,
revoke the session's short-lived tokens (Lab 22.1), snapshot the trajectory for IR, and notify
the user. That's AI incident response: contain first, then investigate.

## Running against a real model
No LLM is needed. To use real traces: run Lab 21.1 or 25.2 with a real provider, convert
`agent.decisions`/`executed` into this step schema, and score them.

## Stretch goals
- Add per-user baselines (Alice's normal is not Bob's normal) with a cold-start fallback.
- Replace hard thresholds with a calibrated score (e.g. isolation forest on session
  features) and plot precision/recall.
- Export alerts as Sigma-style rules over OpenTelemetry spans (Module 16).
