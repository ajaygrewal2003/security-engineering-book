# Solution — Lab 24.3 Model extraction through a prediction API

> **Spoiler warning.** This is the full answer. Try the steps and the bisection hint in
> [LAB.md](LAB.md) first.
> **Time to follow along:** 30–40 minutes.
> **Where to run it:** every command runs from
> `modules/24-adversarial-ml-privacy/labs/model-extraction/` on Linux, macOS or inside
> `make lab-shell`. Needs `python3` (stdlib only) and `curl`. Ports 22240 (vulnerable) and 22241
> (patched).

---

## 1. The bug in one paragraph

`vulnerable/server.py` exposes a proprietary logistic-regression model (`W`, 20 weights, and
`B = 0.3`) through `POST /predict` and answers with
`{"label": int(p >= 0.5), "proba": p}  # VULN: full precision`. For a logistic model,
`logit(p) = ln(p/(1−p)) = w·x + b`, which is a **linear equation** in the 21 unknowns. Every
answered query hands the caller one exact equation, there's no per-key limit, and nobody watches
the query pattern. So 21 queries plus one linear solve recover the model exactly (fidelity
1.000). Months of data collection and training, stolen for 21 HTTP requests.

## 2. Background you need

- **Logit:** `σ(z) = 1/(1+e^−z)` and its inverse `logit(p) = ln(p/(1−p)) = z`. If the API gives
  you `p`, it gives you `z = w·x + b`.
- **Equation solving** (Tramèr et al. 2016): `d+1` linearly independent inputs → a `(d+1)×(d+1)`
  system `[x | 1]·[w; b] = logit(p)` → unique solution.
- **Label-only attacks:** with only 0/1 answers, bisect between a positive and a negative point to
  find points on the decision boundary (Lowd & Meek 2005), or train a surrogate on many labelled
  random queries.
- **Fidelity:** agreement between clone and victim on fresh inputs. 0.5 is a coin flip.

Read [Module 24 README §4 "Model extraction"](../../README.md#4-model-extraction-stealing).

```
 attacker                              API (vulnerable)
  x₁ … x₂₁ (random)  ─────────────────►  p_i = σ(W·x_i + B)  (full precision)
  logit(p_i) = W·x_i + B   ◄────────────
  solve 21×21 linear system  →  (W, B) exactly
```

## 3. Step-by-step walkthrough

### Step 1 — Run the automated test once

```bash
bash test.sh
```
Real output:
```
equation solving: recovered model with 21 queries
queries answered=21 refused=0  clone fidelity=1.000
EXPLOIT SUCCEEDED: model cloned
no probabilities returned; 21 labels so far
boundary search: found 0 boundary points before being stopped
surrogate trained on 27 labels
queries answered=27 refused=2  clone fidelity=0.808
EXPLOIT FAILED: clone is a poor copy
server alerts: ['key attacker-key-1 blocked: extraction pattern (5 suspicious of 28)']
TEST PASS
```
**What it means:** vulnerable: exact clone in 21 queries. Patched: no probabilities, boundary search
blocked after a handful of steps, the attacker's key suspended, and the surrogate built from 27
labels agrees with the victim only 80.8% of the time. Now do it by hand.

### Step 2 — See the leak with two queries

```bash
python3 vulnerable/server.py 22240 &
P=$!
curl -s -X POST http://127.0.0.1:22240/predict -d '{"key":"k","x":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]}'; echo
curl -s -X POST http://127.0.0.1:22240/predict -d '{"key":"k","x":[1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]}'; echo
```
Real output:
```
{"label": 1, "proba": 0.574442516811659}
{"label": 0, "proba": 0.21655711423872184}
```
Convert to logits:
```bash
python3 -c "import math;p=0.574442516811659;print(math.log(p/(1-p)))"
python3 -c "import math;p=0.21655711423872184;print(round(math.log(p/(1-p)),4))"
```
Real output:
```
0.3000000000000002
-1.2858
```
**What it means:** query 1 (`x = 0`) gives `logit = b`, so **b = 0.3**. Query 2 (`x = e₁`) gives
`w₁ + b = −1.2858`, so **w₁ = −1.5858**. Check against the secret (evaluation only, an attacker
can't do this):
```bash
python3 -c "
import sys;sys.path.insert(0,'vulnerable');import server;print([round(w,4) for w in server.W[:3]], server.B)"
```
Real output:
```
[-1.5858, 0.3016, -0.6923] 0.3
```
Exactly right. With the unit vectors `e₁…e₂₀` you'd read off every weight one at a time. The
exploit uses 21 random points instead (more realistic-looking traffic) and solves the system.

### Step 3 — Run the exploit by hand

```bash
python3 exploit/exploit.py vulnerable/server.py http://127.0.0.1:22240; echo rc=$?
kill $P
```
Real output:
```
equation solving: recovered model with 21 queries
queries answered=21 refused=0  clone fidelity=1.000
EXPLOIT SUCCEEDED: model cloned
rc=0
```

### Step 4 — The patched API: label only, audited, rate-limited

```bash
python3 patched/server.py 22241 &
P=$!
Z='[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]'
for i in 1 2 3 4 5 6; do curl -s -X POST http://127.0.0.1:22241/predict -d "{\"key\":\"probe\",\"x\":$Z}" -w " HTTP %{http_code}\n"; done
curl -s http://127.0.0.1:22241/alerts; echo
```
Real output:
```
{"label": 1} HTTP 200
{"label": 1} HTTP 200
{"label": 1} HTTP 200
{"label": 1} HTTP 200
{"label": 1} HTTP 200
{"error": "key suspended pending review"} HTTP 403
["key probe blocked: extraction pattern (5 suspicious of 6)"]
```
**What it means:**
- No `proba` field any more: one bit per query instead of one equation.
- Query 1 has no history, so it's fine. Queries 2–6 are within distance 0.75 of an earlier query
  by the same key (here: identical), so each is suspicious. On the 5th suspicious query (query 6)
  the key is blocked, that query isn't answered, and an alert is recorded.

Input validation and the quota:
```bash
curl -s -X POST http://127.0.0.1:22241/predict -d '{"key":"k2","x":[1,2]}' -w " HTTP %{http_code}\n"
python3 - <<'EOF'
import json, random, urllib.request, urllib.error
rng = random.Random(1); codes = {}
for i in range(62):
    x = [rng.gauss(0, 1) for _ in range(20)]
    try:
        urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:22241/predict", json.dumps({"key": "honest", "x": x}).encode())); c = 200
    except urllib.error.HTTPError as e:
        c = e.code
    codes[c] = codes.get(c, 0) + 1
print("honest key, 62 random queries ->", codes)
EOF
kill $P
```
Real output:
```
{"error": "bad request"} HTTP 400
honest key, 62 random queries -> {200: 60, 429: 2}
```
A wrong-dimension vector is rejected. A key sending ordinary, spread-out random inputs is never
flagged (random 20-D Gaussian points are ~6 apart, far above 0.75), but gets `429` after 60
queries.

**Does the quota really reset each day?** Yes: the budget is counted per fixed one-day window
(`WINDOW = 24 * 3600`), and the clock is injectable (`CLOCK`, or `audit(..., now=...)`), so a test
can move time forward instead of waiting. `exploit/check_quota_window.py` does exactly that:
```bash
python3 exploit/check_quota_window.py
```
Real output:
```
ok   day 1: first 60 queries answered
ok   day 1: query 61 refused with quota
ok   day 1, one hour later: still refused
ok   day 2: budget reset, query answered
ok   day 2: history from day 1 dropped (bounded memory)
ok   near-duplicate key blocked
ok   a week later: blocked key is still blocked
quota window checks passed
```
**What it means:** 60 answers, then `quota`, still `quota` an hour later, and a fresh budget once
the next window starts. History older than one window is dropped, so a key's memory is bounded by
`QUOTA` entries (it used to grow forever). A suspended key is *not* rehabilitated by the calendar:
blocking survives window changes and needs a human review.

### Step 5 — Why the attacker's label-only pivot fails

```
 bisection between pos and neg (12 steps per boundary point):
   mid₁ = (pos+neg)/2       answered
   mid₂ = (mid₁+neg)/2      distance to mid₁ = |pos−neg|/4  ... answered (maybe flagged)
   mid₃                      distance halves again           flagged
   mid₄, mid₅, ...           flagged, flagged, BLOCKED (5 suspicious total)
 → "boundary search: found 0 boundary points before being stopped"
 → random fallback: the key is already blocked → only 21 + 6 = 27 labels → surrogate fidelity 0.808
```
Each bisection step is by construction close to the previous one: that's exactly the
near-duplicate signature the audit looks for (the LAB.md hint).

## 4. The exploit, explained line by line

```python
pts = [[rng.gauss(0, 1) for _ in range(D)] for _ in range(D + 1)]
answers = [query(x) for x in pts]
if all("proba" in a for a in answers):
    logits = [math.log(a["proba"] / (1 - a["proba"])) for a in answers]
    sol = solve([x + [1.0] for x in pts], logits)
    clone = (sol[:D], sol[D])
```
**Rung 1, equation solving.** 21 random points (independent with probability 1). Each row is
`[x₁ … x₂₀, 1]` (the `1` multiplies `b`); the right-hand side is the logit. `solve()` is plain
Gaussian elimination with partial pivoting.

```python
pos = next((x for x, y in labeled if y == 1), None)
neg = next((x for x, y in labeled if y == 0), None)
...
a, b2 = pos, [n + rng.gauss(0, 0.5) for n in neg]
for _ in range(12):
    mid = [(u + v) / 2 for u, v in zip(a, b2)]
    r = query(mid)
    if "label" not in r:
        break
    a, b2 = (mid, b2) if r["label"] == 1 else (a, mid)
```
**Rung 2, boundary search.** Starting from one positive and one (jittered) negative point, halve
the segment 12 times; the midpoint converges onto the decision boundary. 21 boundary points
would pin down the hyperplane. Any non-label answer (403/429) aborts.

```python
while True:
    x = [rng.gauss(0, 1) for _ in range(D)]
    r = query(x)
    if "label" not in r:
        break
    labeled.append((x, r["label"]))
clone = fit_lr(X, Y)
```
**Rung 3, random queries + surrogate.** Spend whatever budget is left on spread-out queries (which
don't trip the near-duplicate check) and fit logistic regression to the labels.

```python
spec = importlib.util.spec_from_file_location("victim", server_py)
...
agree = sum((victim.proba(x) >= 0.5) == (clone[1] + sum(...) >= 0) for x in tests)
```
Evaluation only: imports the victim's true weights to measure fidelity on 3,000 fresh points.
An attacker can't do this step; it's how the lab scores the clone.

## 5. The fix, explained

```diff
+QUOTA, NEAR, OOD_NORM, MAX_SUSPICIOUS = 60, 0.75, 2.0 * math.sqrt(D), 5
+WINDOW = 24 * 3600  # quota window in seconds (one day)
+CLOCK = time.time   # injectable: tests replace this (or pass now=) to simulate days passing
+
+def audit(key, x, now=None):
+    now = CLOCK() if now is None else now
+    window = int(now // WINDOW)
+    s = STATE.setdefault(key, {"window": window, "n": 0, "sus": 0, "hist": [], "blocked": False})
+    if s["blocked"]:
+        return "blocked"                                  # 1. blocked keys stay blocked
+    if window != s["window"]:                             #    a new day: fresh budget
+        s["window"], s["n"] = window, 0
+    s["hist"] = [(t, h) for t, h in s["hist"] if now - t < WINDOW]   # bounded memory
+    if s["n"] >= QUOTA:
+        return "quota"                                    # 2. per-key, per-day budget
+    s["n"] += 1
+    norm = math.sqrt(sum(v * v for v in x))
+    near = any(math.dist(x, h) < NEAR for _, h in s["hist"])
+    if norm > OOD_NORM or near:                           # 3. classify the query
+        s["sus"] += 1
+    s["hist"].append((now, x))                            # 4. record it
+    if s["sus"] >= MAX_SUSPICIOUS:                        # 5. block + alert
+        s["blocked"] = True
+        ALERTS.append(f"key {key} blocked: extraction pattern ...")
+        return "blocked"
+    return "ok"

     def do_POST(self):
-        req = json.loads(...)
-        x = [float(v) for v in req["x"]][:D]
-        p = proba(x)
-        body = json.dumps({"label": int(p >= 0.5), "proba": p}).encode()   # VULN: full precision
+        try:
+            ... x = [float(v) for v in req["x"]]
+            assert len(x) == D and all(math.isfinite(v) for v in x)
+        except Exception:
+            return self._send(400, {"error": "bad request"})
+        with LOCK:
+            verdict = audit(key, x)
+        if verdict == "quota":   return self._send(429, ...)
+        if verdict == "blocked": return self._send(403, ...)
+        self._send(200, {"label": int(proba(x) >= 0.5)})                # label only
```

| Control | Stops | Why |
|---|---|---|
| Label only | Equation solving | One bit per query instead of an exact linear equation. |
| Near-duplicate detection (`< 0.75`) | Boundary search | Bisection steps are close together by construction. |
| OOD detection (`‖x‖ > 2√20 ≈ 8.9`) | Probing with huge inputs | Real customers' features don't look like that; huge inputs are a classic way to probe weights by saturation. |
| Block after 5 flags, `/alerts` | Persistence | Turns the pattern into an incident a human reviews. |
| Quota 60 per one-day window, injectable clock | Random-sampling fallback | Caps what one key can learn per day; resets when the next window starts; testable without waiting (`check_quota_window.py`). |
| History kept for one window | Unbounded memory | At most `QUOTA` remembered queries per key. |
| Input validation, `LOCK` | Malformed input, races | Wrong dimensions/NaN rejected; per-key state updated atomically. |

The order (blocked → roll the window → quota → classify → record → block) matters: a blocked key
gets no more answers even on a new day, the window is rolled before quota is checked, quota is
checked before counting, and the query that crosses the threshold is itself refused.

**What it still does NOT cover:**
- **Sybils.** LAB.md's table: 240 random labelled queries (four keys) → fidelity 0.96, which
  meets the attacker's bar. Quotas buy cost, not immunity. Pair with KYC, per-org quotas, pricing,
  contracts and output/boundary **watermarking** so a stolen clone can be proven.
- **Smarter label-only attacks** that space queries > 0.75 apart (active learning on spread-out
  points) avoid the near-duplicate rule.
- **A patient attacker waits.** 60 per day per key is 1,800 a month: enough for a ~98% clone
  of this model in about ten days. Windows are fixed and aligned to the clock, so a key can also
  spend 60 queries just before midnight and 60 just after. A sliding window or token bucket
  closes the burst; nothing closes the patience except per-account limits and detection across
  days.
- **Near-duplicate memory is one window.** A boundary search spread over several days, with each
  bisection step on a different day, isn't compared against earlier days' queries.
- **State is in memory.** A server restart resets every key's history and quota. Production keeps
  it in a shared store (Redis, the API gateway's rate limiter) so it survives restarts and works
  across replicas.

## 6. Verify

```bash
bash test.sh
```
Real output: identical to Step 1, ending with
```
server alerts: ['key attacker-key-1 blocked: extraction pattern (5 suspicious of 28)']
ok   day 1: first 60 queries answered
ok   day 1: query 61 refused with quota
ok   day 1, one hour later: still refused
ok   day 2: budget reset, query answered
ok   day 2: history from day 1 dropped (bounded memory)
ok   near-duplicate key blocked
ok   a week later: blocked key is still blocked
quota window checks passed
TEST PASS
```
`test.sh` also prints the patched server's `/alerts` so you can see the detection fired, then
runs `exploit/check_quota_window.py` to check the daily reset with a fake clock.

## 7. If you're stuck / common mistakes

| Symptom | Cause | Fix |
|---|---|---|
| `Address already in use` | Earlier server still running. | `pkill -f "server.py 2224"` then restart. |
| Patched exploit says `equation solving: recovered model` | You still return `proba` (or a rounded one). | Return `{"label": ...}` only. |
| Honest traffic gets blocked | `NEAR` too large or OOD threshold too small. | Use `NEAR = 0.75`, `OOD_NORM = 2√D`; random Gaussian inputs are ~6 apart. |
| Second manual run is blocked immediately | The key's history persists in the running server (blocking never expires; the quota resets only at the next day boundary). | Use a new key name or restart the server. |
| `check_quota_window.py` fails at "day 2: budget reset" | `audit()` checks quota before rolling the window, or reads `time.time()` directly instead of `CLOCK`/`now`. | Roll the window first, and take time from the injectable clock. |
| `JSONDecodeError` in exploit on patched | Your server returns non-JSON errors. | Always send a JSON body, even on 4xx. |
| Fidelity on patched ≥ 0.95 | Quota not enforced, or blocked keys still answered. | Check `blocked` first, then `quota`, before computing the label. |

## 8. Check your understanding

<details><summary>1. Why does one full-precision probability give away a whole equation?</summary>

Because the logit function is invertible: `logit(p) = w·x + b`. Knowing `x` and `p` exactly gives
one exact linear equation in the 21 unknowns; 21 such equations determine the model.
</details>

<details><summary>2. Would rounding probabilities to 2 decimals stop extraction?</summary>

No, it only makes it noisier. Each answer now constrains `w·x + b` to an interval; with more
queries and least squares (or interval constraints) you still get a very close clone. It raises
the query count, which is the general theme of these defenses.
</details>

<details><summary>3. Why is "near-duplicate queries from the same key" such a good signal for label-only extraction?</summary>

Query-efficient label-only attacks (bisection, line search) must probe points that converge on
each other to locate the boundary. Normal customers send unrelated inputs that are far apart in
feature space.
</details>

<details><summary>4. An attacker registers 10 API keys. What fidelity can they expect, and what defenses help?</summary>

With 600 random labelled queries LAB.md measures ~0.98 fidelity. Per-key controls don't help;
you need identity verification (KYC), per-account/org quotas, cross-key correlation, pricing,
legal terms, and watermarking to prove theft afterwards.
</details>

<details><summary>5. What's the LLM-API analogue of returning full-precision probabilities?</summary>

Returning logprobs and allowing logit bias. Carlini et al. (2024) used them to recover the hidden
dimension and final projection layer of production LLMs; providers responded by restricting those
features.
</details>
