# Solution — Lab 11.3 Rate limiters: the fixed-window boundary burst

> **Spoiler warning.** This is the full answer. Try both hints in [LAB.md](LAB.md) first.
> **Time to follow along:** 30–45 minutes.
> **Where to run it:** any terminal with Python 3 and `curl` (Linux, macOS, or `make lab-shell`). All commands run from
> `cd modules/11-api-microservices/labs/rate-limiter`. Standard library only. The servers run with `--fake-clock`, so time moves only when you `POST /_test/clock`; nothing in this lab sleeps.

---

## 1. The bug in one paragraph

`vulnerable/limiter.py` implements "10 requests per 60 seconds" as a **fixed window**:

```python
idx = math.floor(now / self.window)          # which calendar minute are we in?
n = self.counts.get((key, idx), 0)
if n >= self.limit:
    return False, 0, reset
self.counts[(key, idx)] = n + 1
```

That guarantees "at most 10 per *calendar window*", e.g. per `[1000020, 1000080)`. The API promises "at most 10 per minute", which every client reads as "in *any* 60-second span". Those aren't the same: a client can spend the full budget at the very end of one window and the full budget again at the very start of the next, getting ~2× the limit through in half a second. The server even announces where the boundary is in the `RateLimit-Reset` header. (A second, smaller bug: old `(key, idx)` counters are never deleted, so memory grows forever.)

## 2. Background you need

```
 limit 10 / 60 s
 fixed window k                        │ fixed window k+1
 ──────────────────────────────────────┼─────────────────────────────────────
                               10 req ┃┃ 10 req          → 20 requests in 0.5 s
                              t=59.5  ┃┃ t=60.0
```

Four algorithms, four different guarantees (module README [section 6, Rate limiting](../../README.md#6-rate-limiting)):

| Algorithm | Remembers per key | Guarantees |
|---|---|---|
| Fixed window | one counter per calendar window | ≤ N per calendar window (≈2N across a boundary) |
| Sliding window **log** | timestamp of each accepted request | ≤ N in **any** window of length W, exactly |
| Sliding window **counter** | this window's and last window's counts | ≈ N in any window (weighted estimate) |
| **Token bucket** | `(tokens, last_refill)` | bursts ≤ capacity C; ≤ C + r·T in any interval T |

The response headers follow the IETF RateLimit draft: `RateLimit-Limit`, `RateLimit-Remaining`, `RateLimit-Reset` (seconds until reset), plus `Retry-After` on a 429.

## 3. Step-by-step walkthrough

### Step 1 — Start the vulnerable server with a fake clock

```bash
# dir: modules/11-api-microservices/labs/rate-limiter
python3 vulnerable/server.py 19203 --fake-clock &
PID=$!
```

The fake clock starts at `t = 1,000,000.0` seconds. `/_test/clock` exists **only** with `--fake-clock`; a hook like this must never ship to production.

### Step 2 — Probe once and read the headers (LAB step 2, part 1)

```bash
curl -si localhost:19203/api/data -H 'X-API-Key: k1' | grep -i ratelimit
```

```
RateLimit-Limit: 10
RateLimit-Remaining: 9
RateLimit-Reset: 20
```

**What it means:** the limit is 10, this request used one, and the window resets in 20 s. So the boundary is at `1,000,000 + 20 = 1,000,020`. You can also predict it: windows are aligned to multiples of 60 because `idx = floor(t / 60)`:

```bash
python3 -c 'print(1000000/60, (1000000//60+1)*60)'
```

```
16666.666666666668 1000020
```

1,000,000 is 16,666.67 minutes into the epoch, so the current window is `[999,960, 1,000,020)` and the next one starts at 1,000,020.

### Step 3 — Burst just before the boundary, then at the boundary (LAB Setup)

```bash
curl -s localhost:19203/_test/clock -d '{"t": 1000019.5}'; echo
for i in $(seq 12); do curl -s -o /dev/null -w '%{http_code} ' localhost:19203/api/data -H 'X-API-Key: k1'; done; echo
curl -s localhost:19203/_test/clock -d '{"t": 1000020.0}'; echo
for i in $(seq 12); do curl -s -o /dev/null -w '%{http_code} ' localhost:19203/api/data -H 'X-API-Key: k1'; done; echo
```

```
{"t": 1000019.5}
200 200 200 200 200 200 200 200 200 429 429 429 
{"t": 1000020.0}
200 200 200 200 200 200 200 200 200 200 429 429 
```

**What it means:** 9 accepted at t = 1,000,019.5 (the probe from step 2 used the 10th slot of that window), then a fresh 10 at t = 1,000,020.0. **19 requests in 0.5 s** against a "10 per minute" limit. Under the hood:

```
 counts[("k1", 16666)]  = 10      window [999960, 1000020)    probe + 9 at t=...19.5
 counts[("k1", 16667)]  = 10      window [1000020, 1000080)   10 at t=...20.0   (brand-new counter!)
```

The limiter never looks at the previous window. And the next 429 tells you to wait a full minute, after you already got twice your quota:

```bash
curl -si localhost:19203/api/data -H 'X-API-Key: k1' | grep -iE 'ratelimit|retry|^HTTP'
```

```
HTTP/1.0 429 Too Many Requests
RateLimit-Limit: 10
RateLimit-Remaining: 0
RateLimit-Reset: 60
Retry-After: 60
```

**What the code guarantees vs. what the docs promise (LAB step 1):** the code guarantees ≤ 10 per calendar window; the docs promise ≤ 10 per minute. For a login or OTP endpoint, 2× per window doubles brute-force speed.

### Step 4 — Run the exploit and stop the server (LAB step 2)

```bash
python3 exploit/exploit.py 19203; echo "exit code: $?"
kill $PID
```

```
[ RateLimit-Reset=20s] boundary t=1000020.0: 9 accepted at boundary-0.5s, 10 at boundary -> 19 in 0.5 s (limit 10)
[minute-aligned guess] boundary t=1010040.0: 9 accepted at boundary-0.5s, 10 at boundary -> 19 in 0.5 s (limit 10)
EXPLOIT SUCCEEDED: boundary burst got 19 requests through in 0.5 s, 1.9x the per-window limit
exit code: 0
```

Two strategies, both work: trust the server's `RateLimit-Reset`, or guess that windows align to the wall-clock minute (most fixed-window code does).

### Step 5 — The three patched algorithms (LAB step 3)

The patched server takes `--algo`. Run the same manual burst against each one:

```bash
for a in token-bucket sliding-log sliding-counter; do
  python3 patched/server.py 19203 --algo $a --fake-clock & PID=$!; sleep 0.7
  echo "== $a"
  curl -s localhost:19203/_test/clock -d '{"t": 1000019.5}' >/dev/null
  for i in $(seq 12); do curl -s -o /dev/null -w '%{http_code} ' localhost:19203/api/data -H 'X-API-Key: k1'; done; echo
  curl -s localhost:19203/_test/clock -d '{"t": 1000020.0}' >/dev/null
  for i in $(seq 12); do curl -s -o /dev/null -w '%{http_code} ' localhost:19203/api/data -H 'X-API-Key: k1'; done; echo
  curl -si localhost:19203/api/data -H 'X-API-Key: k1' | grep -iE 'ratelimit|retry|^HTTP'
  kill $PID; wait $PID 2>/dev/null
done
```

```
== token-bucket
200 200 200 200 200 200 200 200 200 200 429 429 
429 429 429 429 429 429 429 429 429 429 429 429 
HTTP/1.0 429 Too Many Requests
RateLimit-Limit: 10
RateLimit-Remaining: 0
RateLimit-Reset: 6
Retry-After: 6
== sliding-log
200 200 200 200 200 200 200 200 200 200 429 429 
429 429 429 429 429 429 429 429 429 429 429 429 
HTTP/1.0 429 Too Many Requests
RateLimit-Limit: 10
RateLimit-Remaining: 0
RateLimit-Reset: 60
Retry-After: 60
== sliding-counter
200 200 200 200 200 200 200 200 200 200 429 429 
429 429 429 429 429 429 429 429 429 429 429 429 
HTTP/1.0 429 Too Many Requests
RateLimit-Limit: 10
RateLimit-Remaining: 0
RateLimit-Reset: 6
Retry-After: 6
```

(Here there's no probe first, so all 10 slots are available at t = …19.5.) **Every algorithm admits 10 and then refuses everything across the boundary.** What each one is thinking at t = 1,000,020.0:

```
 token bucket:    tokens = 0 + (0.5 s × 10/60 per s) = 0.083 < 1           → 429, next token in ~5.9 s → Retry-After 6
 sliding log:     accepted in (1,000,020 - 60, 1,000,020] = 10 timestamps   → 429, oldest expires in 59.5 s → Retry-After 60
 sliding counter: prev=10 × (1 - 0/60) + curr=0 = 10; 10 + 1 > 10           → 429; at 6 s in, 10×0.9 = 9 → room for 1
```

The `Retry-After` values differ because each algorithm frees capacity differently: the token bucket and sliding counter release a little capacity continuously, the log releases a slot only when a specific old timestamp ages out.

### Step 6 — Exploit and functional check against each algorithm (LAB step 4)

```bash
for a in token-bucket sliding-log sliding-counter; do
  python3 patched/server.py 19203 --algo $a --fake-clock & PID=$!; sleep 0.7
  echo "== $a"
  python3 exploit/exploit.py 19203; echo "exit code: $?"
  python3 exploit/exploit.py 19203 --legit; echo "exit code: $?"
  kill $PID; wait $PID 2>/dev/null
done
```

```
== token-bucket
[  RateLimit-Reset=0s] boundary t=1000060.0: 10 accepted at boundary-0.5s, 0 at boundary -> 10 in 0.5 s (limit 10)
[minute-aligned guess] boundary t=1010040.0: 10 accepted at boundary-0.5s, 0 at boundary -> 10 in 0.5 s (limit 10)
EXPLOIT FAILED: the limit held across the window boundary
exit code: 1
10 requests: [200, 200, 200, 200, 200, 200, 200, 200, 200, 200]; 11th: 429 Retry-After=6; at +5s: 429; at +6s: 200; after 61 s: 200
LEGIT OK
exit code: 0
== sliding-log
[  RateLimit-Reset=0s] boundary t=1000060.0: 9 accepted at boundary-0.5s, 1 at boundary -> 10 in 0.5 s (limit 10)
[minute-aligned guess] boundary t=1010040.0: 9 accepted at boundary-0.5s, 0 at boundary -> 9 in 0.5 s (limit 10)
EXPLOIT FAILED: the limit held across the window boundary
exit code: 1
10 requests: [200, 200, 200, 200, 200, 200, 200, 200, 200, 200]; 11th: 429 Retry-After=60; at +59s: 429; at +60s: 200; after 61 s: 200
LEGIT OK
exit code: 0
== sliding-counter
[  RateLimit-Reset=0s] boundary t=1000060.0: 9 accepted at boundary-0.5s, 0 at boundary -> 9 in 0.5 s (limit 10)
[minute-aligned guess] boundary t=1010040.0: 9 accepted at boundary-0.5s, 0 at boundary -> 9 in 0.5 s (limit 10)
EXPLOIT FAILED: the limit held across the window boundary
exit code: 1
10 requests: [200, 200, 200, 200, 200, 200, 200, 200, 200, 200]; 11th: 429 Retry-After=46; at +45s: 429; at +46s: 200; after 61 s: 200
LEGIT OK
exit code: 0
```

Reading these:
- The patched servers report `RateLimit-Reset=0` after the probe ("a request would be admitted now"), so the exploit falls back to its assumed 60 s window and attacks t = 1,000,060.
- **Sliding log**, first line: 9 at …59.5, then **1** at …60.0. That's correct, not a leak: the probe at exactly t = 1,000,000 falls out of the window `(1,000,000, 1,000,060]` at t = 1,000,060, so one slot opens. Any 60 s span still contains at most 10.
- **Token bucket**: 10 at …59.5 because 59.5 s of refill topped the bucket back up to its capacity of 10 (it was 9 after the probe). Total over that 60 s is 11, which is within the token bucket's contract `C + r·T` (Hint 2); what it never allows is a burst above C.

## 4. The exploit, explained line by line

From `exploit/exploit.py`:

```python
def set_clock(port, t):
    req = urllib.request.Request(f"http://127.0.0.1:{port}/_test/clock", data=json.dumps({"t": t}).encode())
```
Move the server's fake clock. In a real attack you'd just wait for the wall-clock boundary; the fake clock makes the lab deterministic and instant.

```python
code, h = hit(port, key)
limit = int(h["RateLimit-Limit"])
reset = float(h.get("RateLimit-Reset") or 0)
```
One probe request to learn the limit and, from a fixed-window server, exactly how far away the boundary is.

```python
if aligned:   # guess: windows aligned to the wall-clock minute, like most fixed-window code
    boundary, why = (t0 // ASSUMED_WINDOW + 1) * ASSUMED_WINDOW, "minute-aligned guess"
else:         # trust the server's own RateLimit-Reset header
    boundary, why = t0 + (reset if reset > 0 else ASSUMED_WINDOW), f"RateLimit-Reset={reset:.0f}s"
```
Two ways to locate the boundary. Each attempt uses a fresh API key and a fresh stretch of fake time (`T0 + i * 10_000`) so they don't interfere.

```python
set_clock(port, boundary - 0.5)
b1 = burst(port, key)
set_clock(port, boundary)
b2 = burst(port, key)
```
The attack itself: up to 15 requests half a second before the boundary, up to 15 at the boundary; `burst()` counts the 200s.

```python
if best > limit:
    print(f"EXPLOIT SUCCEEDED: ...")
```
Success = more than the advertised limit inside 0.5 s.

The `--legit` mode checks the contract every correct limiter must meet: 10 accepted, the 11th refused with `Retry-After`, and service back after 61 s. It also checks that `Retry-After` is *accurate*: a request 1 s before it is still refused, and a request exactly at it is admitted. A hint that's too short makes well-behaved clients retry into another 429; one that's too long wastes their quota.

```python
ra = int(h11.get("Retry-After") or 0)
set_clock(port, t + ra - 1)
code_early, _ = hit(port, key)        # must be 429
set_clock(port, t + ra)
code_ra, _ = hit(port, key)           # must be 200
```

## 5. The fix, explained

The server code is identical in both versions; only `limiter.py` changes. The three patched classes:

**Token bucket**

```python
tokens, last = self.state.get(key, (self.capacity, now))
now = max(now, last)                    # a clock that steps backwards must not mint tokens
tokens = min(self.capacity, tokens + (now - last) * self.rate)    # lazy refill, rate = 10/60 per s
if tokens >= 1.0 - 1e-9:                # epsilon: 6 s * (10/60) is 0.999... in floats
    tokens = max(0.0, tokens - 1.0)
    self.state[key] = (tokens, now)
    return True, int(tokens), 0.0
self.state[key] = (tokens, now)
return False, 0, (1.0 - tokens) / self.rate                       # time until one whole token
```

No windows means no boundaries. The `1e-9` tolerance matters for `Retry-After`: after an empty bucket, 6 s of refill at 10/60 tokens per second is `0.9999999999999999` in floating point, so without it the client that waits exactly the advertised 6 s would be refused. Refill is computed lazily from elapsed time; no background timer. `max(now, last)` protects against a clock that jumps backwards (NTP adjustments) giving free tokens.

**Sliding window log**

```python
log = self.logs.setdefault(key, deque())
while log and log[0] <= now - self.window:   # evict entries older than the window
    log.popleft()
if len(log) >= self.limit:
    return False, 0, log[0] + self.window - now      # when the oldest one ages out
log.append(now)
```

Exactly enforces "≤ 10 in any `(now - 60, now]`". Costs up to `limit` timestamps per key.

**Sliding window counter**

```python
prev, curr = c.get(idx - 1, 0), c.get(idx, 0)
estimate = prev * (1.0 - frac) + curr          # frac = how far into the current window
if estimate + 1 > self.limit + 1e-9:
    return False, 0, self._retry_after(prev, curr, idx, now)
c[idx] = curr + 1
```

Assumes the previous window's requests were spread evenly, and counts the part of it that still overlaps the last 60 s. At the boundary `frac = 0`, so the previous window counts in full and the burst is refused. Two counters per key; old windows are deleted (`for k in [k for k in c if k < idx - 1]: del c[k]`), which also fixes the vulnerable version's memory leak.

`Retry-After` for the sliding counter needs care, because the estimate keeps changing shape as time passes:

```python
W, L = self.window, self.limit
if prev and curr + 1 <= L:                   # 1) reachable before this window ends
    f = 1.0 - (L - 1 - curr) / prev          #    prev*(1-f) + curr + 1 == L
    return max(0.0, (idx + f) * W - now)
f = max(0.0, 1.0 - (L - 1) / curr) if curr else 0.0   # 2) next window: curr*(1-f) + 1 == L
return (idx + 1 + f) * W - now
```

Later in this window the estimate falls as `prev`'s weight decays, but it can never drop below `curr`. If `curr` alone leaves no room, you have to wait for the next window, where this window's count becomes `prev`, still at almost full weight. In the `--legit` run the 11th request arrives at t = 1,010,000 (20 s into a window) with `prev = 0, curr = 10`: at the boundary 40 s later the estimate is still `10 × (1 - 0) = 10`, and it only falls to 9 at `f = 1 - 9/10 = 0.1`, i.e. 6 s into the next window. So `Retry-After` is 46, and the functional check confirms 429 at +45 s and 200 at +46 s. (Earlier versions of this lab returned "time until this window ends", 40 s here, so a client that obeyed it was refused again. The limit itself held; only the hint was wrong, which is exactly why the functional check now tests the hint.)

All three take `lock` around read-modify-write (so concurrent requests can't race past the limit within one process) and take the **clock as a constructor argument**, which is what makes them testable at the boundary at all.

**What it still does NOT cover:**
- **State lives in process memory.** With N replicas behind a load balancer, each allows the full limit: effectively N×. Use shared state (Redis with an atomic Lua script, using the Redis server's clock), README §6.6.
- **Keying.** Limiting per API key does nothing against an attacker with many keys, or on unauthenticated endpoints (login, signup, reset). Key on several dimensions (IP and prefix, account, device) and add other controls.
- **Requests aren't work.** One GraphQL request can cost 10,000× another (Lab 11.1); use cost-weighted budgets.
- **The `/_test/clock` hook** must not exist in production builds.
- **`Retry-After` assumes no other traffic.** It's the earliest time a request would be admitted *if nothing else arrives on that key in between*. Concurrent clients sharing a key can still race for the freed slot. You can check the sliding-counter computation directly (run from `patched/`):
  ```bash
  cd patched && python3 -c '
  import limiter
  t=[1010000.0]; L=limiter.SlidingWindowCounter(10,60,lambda:t[0])
  for i in range(10): L.allow("k")
  ok,rem,reset=L.allow("k"); print("11th:",ok,"reset=",reset)
  for dt in (reset - 0.1, reset): t[0]=1010000.0+dt; print("at +%.1f s:"%dt, L.allow("k")[0])'; cd ..
  ```
  ```
  11th: False reset= 45.999999999883585
  at +45.9 s: False
  at +46.0 s: True
  ```
  (`45.99999…` rather than `46.0` is floating-point noise from `1010000 / 60`; the server rounds it up to `Retry-After: 46`.)

## 6. Verify

```bash
# dir: modules/11-api-microservices/labs/rate-limiter
bash test.sh
```

Real output:

```
== exploit vs vulnerable (fixed-window) ==
   [ RateLimit-Reset=20s] boundary t=1000020.0: 9 accepted at boundary-0.5s, 10 at boundary -> 19 in 0.5 s (limit 10)
   [minute-aligned guess] boundary t=1010040.0: 9 accepted at boundary-0.5s, 10 at boundary -> 19 in 0.5 s (limit 10)
   EXPLOIT SUCCEEDED: boundary burst got 19 requests through in 0.5 s, 1.9x the per-window limit
== exploit vs patched (token-bucket) ==
   [  RateLimit-Reset=0s] boundary t=1000060.0: 10 accepted at boundary-0.5s, 0 at boundary -> 10 in 0.5 s (limit 10)
   [minute-aligned guess] boundary t=1010040.0: 10 accepted at boundary-0.5s, 0 at boundary -> 10 in 0.5 s (limit 10)
   EXPLOIT FAILED: the limit held across the window boundary
== functional check vs patched (token-bucket) ==
   10 requests: [200, 200, 200, 200, 200, 200, 200, 200, 200, 200]; 11th: 429 Retry-After=6; at +5s: 429; at +6s: 200; after 61 s: 200
   LEGIT OK
== exploit vs patched (sliding-log) ==
   [  RateLimit-Reset=0s] boundary t=1000060.0: 9 accepted at boundary-0.5s, 1 at boundary -> 10 in 0.5 s (limit 10)
   [minute-aligned guess] boundary t=1010040.0: 9 accepted at boundary-0.5s, 0 at boundary -> 9 in 0.5 s (limit 10)
   EXPLOIT FAILED: the limit held across the window boundary
== functional check vs patched (sliding-log) ==
   10 requests: [200, 200, 200, 200, 200, 200, 200, 200, 200, 200]; 11th: 429 Retry-After=60; at +59s: 429; at +60s: 200; after 61 s: 200
   LEGIT OK
== exploit vs patched (sliding-counter) ==
   [  RateLimit-Reset=0s] boundary t=1000060.0: 9 accepted at boundary-0.5s, 0 at boundary -> 9 in 0.5 s (limit 10)
   [minute-aligned guess] boundary t=1010040.0: 9 accepted at boundary-0.5s, 0 at boundary -> 9 in 0.5 s (limit 10)
   EXPLOIT FAILED: the limit held across the window boundary
== functional check vs patched (sliding-counter) ==
   10 requests: [200, 200, 200, 200, 200, 200, 200, 200, 200, 200]; 11th: 429 Retry-After=46; at +45s: 429; at +46s: 200; after 61 s: 200
   LEGIT OK
PASS: boundary burst beats fixed window, fails against all patched limiters
```

## 7. If you're stuck / common mistakes

| Symptom | Cause | Fix |
|---|---|---|
| `POST /_test/clock` returns 404 | Server started without `--fake-clock`. | Restart with `--fake-clock`. |
| `{"error": "missing API key"}` (401) | No `X-API-Key` header. | Add `-H 'X-API-Key: k1'`. |
| You only get 9 + 1 instead of 9 + 10 on the vulnerable server | Your second burst isn't in the next window (clock set to e.g. 1,000,019.9 instead of ≥ 1,000,020). | Read `RateLimit-Reset` after a probe; set the clock to `probe_time + reset`. |
| Every request is 429 from the start | You reused the same key and clock values from an earlier run; counts persist while the server runs. | Restart the server or use a new key (`k2`). |
| `patched/server.py` with no `--algo` | It defaults to `sliding-log`. | Pass `--algo token-bucket` etc. to test each. |
| Your token bucket lets 20 through at the boundary | You refill on a timer at window boundaries, or reset `tokens = capacity` per window. | Refill lazily from elapsed time: `tokens + (now - last) * rate`, capped at capacity. |
| `Address already in use` | Earlier server still on 19203. | `kill $PID` or find it with `ps aux \| grep server.py`. |

## 8. Check your understanding

1. State precisely what the fixed-window limiter guarantees, and the worst case in any 60 s span.
<details><summary>Answer</summary>
At most 10 accepted requests per calendar window `[60k, 60(k+1))`. Any 60 s span overlaps two calendar windows, so the worst case is 20 in an arbitrarily short time around the boundary (19 in the lab, because the probe used one slot).
</details>

2. Why does the token bucket refuse the second burst even though it allows "20 per 60 s" in the long run?
<details><summary>Answer</summary>
Its contract is "burst ≤ capacity, long-run rate ≤ r". After the first burst the bucket is empty, and 0.5 s of refill at 10/60 per second is 0.083 tokens, less than one. It can admit C + r·T over an interval T (so up to 20 over 60 s if the bucket starts full), but never more than C at once.
</details>

3. The sliding log accepted 9 + 1 in the exploit's first attempt. Why isn't that a violation?
<details><summary>Answer</summary>
The probe at t = 1,000,000 leaves the window `(now - 60, now]` exactly at t = 1,000,060. At that instant the log contains the 9 requests from t = 1,000,059.5, so one more fits. Any 60 s span still holds at most 10 accepted requests.
</details>

4. Why does every limiter take `clock` as a constructor argument?
<details><summary>Answer</summary>
Time is an input. With an injected clock, tests can jump to `boundary - 0.5` and `boundary` instantly and deterministically. Code that calls `time.time()` directly can't be tested at the boundary without sleeping, so the boundary usually goes untested, which is how this bug survives.
</details>

5. You deploy the sliding log on 4 replicas behind a round-robin load balancer. What's the effective limit, and how do you fix it?
<details><summary>Answer</summary>
About 40 per minute: each replica keeps its own in-memory log and allows 10. Move the state to a shared store and make check-and-update atomic, e.g. a Redis sorted set or token bucket in a Lua script, using the Redis server's clock rather than each app server's.
</details>
