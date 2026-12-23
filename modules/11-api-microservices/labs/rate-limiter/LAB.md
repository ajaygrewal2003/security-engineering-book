# Lab 11.3 — Rate limiters: the fixed-window boundary burst

**Difficulty:** ★★☆☆☆ · **Time:** 45–75 min · **Port:** 19203 · **Deps:** stdlib

## Goal
`GET /api/data` is limited to **10 requests per 60 seconds per API key**. The vulnerable limiter is a fixed window: it counts requests per calendar minute. Show that a client can get **19–20 requests through in half a second** by straddling a window boundary. Then implement a **token bucket**, a **sliding-window log** and a **sliding-window counter** that hold the limit, and prove it with the same exploit.

```
 limit 10 / 60 s
 fixed window k                        │ fixed window k+1
 ──────────────────────────────────────┼─────────────────────────────────────
                               10 req ┃┃ 10 req          → 20 requests in 0.5 s
                              t=59.5  ┃┃ t=60.0
 sliding log:  "how many accepted in (now-60, now]?"   → 10 at t=59.5, 0 more at t=60
 token bucket: 10 tokens, refill 1 per 6 s             → empty at 59.5, +0.08 token by 60
```

No test in this lab sleeps. The servers accept `--fake-clock`, which adds a `POST /_test/clock` endpoint so the exploit can move time. Every limiter takes `clock` as a constructor argument, which is how you should write limiters anyway: time is an input.

## Setup
```bash
cd modules/11-api-microservices/labs/rate-limiter
python3 vulnerable/server.py 19203 --fake-clock &
curl -si localhost:19203/api/data -H 'X-API-Key: k1' | grep -i ratelimit
curl -s localhost:19203/_test/clock -d '{"t": 1000019.5}'
for i in $(seq 12); do curl -s -o /dev/null -w '%{http_code} ' localhost:19203/api/data -H 'X-API-Key: k1'; done; echo
curl -s localhost:19203/_test/clock -d '{"t": 1000020.0}'
for i in $(seq 12); do curl -s -o /dev/null -w '%{http_code} ' localhost:19203/api/data -H 'X-API-Key: k1'; done; echo
```

## Steps
1. Read `vulnerable/limiter.py`. What property does the code actually guarantee? What property does the API documentation promise?
2. Write the exploit: probe once, use `RateLimit-Reset` to find the boundary, set the clock to just before it, burst, set it to the boundary, burst. Also try guessing that windows align to the wall-clock minute (most fixed-window code does). Succeed if more than `RateLimit-Limit` requests get through within 0.5 s.
3. Implement in `patched/limiter.py`:
   - `TokenBucket(limit, window, clock)`: capacity `limit`, refill `limit/window` per second, lazy refill on each call.
   - `SlidingWindowLog`: a deque of accepted timestamps per key.
   - `SlidingWindowCounter`: `prev * (1 - elapsed/window) + curr`.
4. Run `bash test.sh`. The exploit must fail against all three, and each must pass a functional check: 10 accepted, the 11th gets 429 with `Retry-After`, a request 1 s before `Retry-After` is still refused while one made exactly at `Retry-After` succeeds, and service resumes after the window. (For the sliding counter, work out when the estimate really drops: with an empty previous window, the end of the current window is too early.)

<details><summary>Hint 1: token bucket in four lines</summary>
Store <code>(tokens, last)</code> per key. On each request: <code>tokens = min(cap, tokens + (now - last) * rate)</code>, <code>last = now</code>; if <code>tokens &gt;= 1</code>, subtract 1 and allow. No background timer is needed.
</details>

<details><summary>Hint 2: what each algorithm guarantees</summary>
Sliding log: at most <code>limit</code> in any window of length <code>window</code>, exactly. Token bucket: at most <code>capacity + rate*T</code> in any interval of length T, so over 60 s it can admit up to 20 (a full bucket, then a full refill), but never a burst above <code>capacity</code>. Sliding counter: approximately <code>limit</code>, with error depending on how uneven the previous window's traffic was.
</details>

## Solution
**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

<details><summary>Show the solution</summary>

```python
class TokenBucket:
    def allow(self, key):
        now = self.clock()
        with self.lock:
            tokens, last = self.state.get(key, (self.capacity, now))
            now = max(now, last)                           # never mint tokens from a clock step back
            tokens = min(self.capacity, tokens + (now - last) * self.rate)
            if tokens >= 1.0 - 1e-9:                       # float tolerance (see SOLUTION)
                self.state[key] = (max(0.0, tokens - 1.0), now); return True, ...
            self.state[key] = (tokens, now); return False, 0, (1.0 - tokens) / self.rate

class SlidingWindowLog:
    def allow(self, key):
        now = self.clock()
        with self.lock:
            log = self.logs.setdefault(key, deque())
            while log and log[0] <= now - self.window:
                log.popleft()
            if len(log) >= self.limit:
                return False, 0, log[0] + self.window - now
            log.append(now); return True, ...
```
The full code, including the sliding-window counter, is in `patched/limiter.py`.
</details>

## Why the patch works
The fixed window enforces "at most N per calendar window", which is weaker than the "at most N per any 60 s" that everyone assumes. The sliding log enforces the strong property exactly. The sliding counter approximates it in O(1) memory: at the boundary the previous window still counts with weight ≈1, so the burst is refused. The token bucket enforces a different but explicit contract (burst ≤ capacity, long-run rate ≤ r), and that contract also holds across any boundary, because it has no boundaries.

**Not covered:**
- All three keep state in process memory. Behind a load balancer with N replicas, each replica allows the full limit, so the effective limit is N×. Stretch goal 2 and README §6.6 cover shared state (Redis with an atomic Lua script).
- Rate limiting by API key does nothing against an attacker with many keys, or before authentication (login, password reset, signup). Those need limits keyed on several dimensions (IP and /24 or /64 prefix, account, device) and other controls (CAPTCHA, proof of work, step-up).
- Limiting *requests* is not limiting *work*: one GraphQL request can cost 10,000 times another. See Lab 11.1 and cost-based budgets.
- The `/_test/clock` hook is a backdoor if it ships. Keep it behind a flag that doesn't exist in production builds, and test that.

## Detection idea
- Export accepted/limited counts per key and per route. Alert on keys that sit at exactly the limit for long periods (scripted clients), and on bursts of 429s followed by bursts of 200s at window boundaries: that pattern is the boundary attack.
- Alert on many distinct API keys or IPs hitting the same sensitive route at a low per-key rate (distributed brute force under the limit).

## Stretch goals
1. Implement a **leaky bucket** (a queue drained at a fixed rate) and compare its latency behaviour with the token bucket's under a burst.
2. Make the limiter **distributed**: implement the token bucket as a Redis Lua script (`EVALSHA` with `HMGET`/`HSET`/`PEXPIRE`), and use the Redis server's `TIME` rather than the client's clock. Run two server processes against one Redis and show the limit holds across them.
3. Add **GCRA** (generic cell rate algorithm, used by `redis-cell` and Stripe), which stores a single timestamp per key.
4. Add cost-weighted requests: `allow(key, cost=n)`.
