"""Lab 11.3 (PATCHED): limiters that hold the limit across window boundaries.

  TokenBucket          capacity C, refill r tokens/s. Allows bursts up to C, then a
                       steady r/s. Over ANY interval T it admits at most C + r*T.
                       O(1) state per key: (tokens, last_refill).
  SlidingWindowLog     stores a timestamp per accepted request; admits if fewer than
                       `limit` timestamps fall in (now - window, now]. Exact, but
                       O(limit) memory per key.
  SlidingWindowCounter two fixed-window counters, weighted:
                       estimate = prev * (1 - elapsed/window) + curr. O(1) memory,
                       approximate (assumes prev window's requests were uniform),
                       and no 2x boundary burst.

All take an injectable `clock` (zero-arg callable returning seconds).
All return (allowed, remaining, reset_seconds); reset = seconds until a request
would next be admitted (0 if one would be admitted now).
"""
import math
import threading
from collections import deque


class TokenBucket:
    name = "token-bucket"

    def __init__(self, limit, window, clock, capacity=None):
        self.capacity = float(capacity if capacity is not None else limit)
        self.rate = limit / window                  # tokens per second
        self.clock = clock
        self.state = {}                             # key -> [tokens, last]
        self.lock = threading.Lock()

    def allow(self, key):
        now = self.clock()
        with self.lock:
            tokens, last = self.state.get(key, (self.capacity, now))
            now = max(now, last)                    # a clock that steps backwards must not mint tokens
            tokens = min(self.capacity, tokens + (now - last) * self.rate)
            if tokens >= 1.0 - 1e-9:                # epsilon: 6 s * (10/60) is 0.999... in floats
                tokens = max(0.0, tokens - 1.0)
                self.state[key] = (tokens, now)
                return True, int(tokens), 0.0
            self.state[key] = (tokens, now)
            return False, 0, (1.0 - tokens) / self.rate


class SlidingWindowLog:
    name = "sliding-log"

    def __init__(self, limit, window, clock):
        self.limit, self.window, self.clock = limit, window, clock
        self.logs = {}                              # key -> deque of accepted timestamps
        self.lock = threading.Lock()

    def allow(self, key):
        now = self.clock()
        with self.lock:
            log = self.logs.setdefault(key, deque())
            while log and log[0] <= now - self.window:   # evict entries older than the window
                log.popleft()
            if len(log) >= self.limit:
                return False, 0, log[0] + self.window - now
            log.append(now)
            return True, self.limit - len(log), 0.0


class SlidingWindowCounter:
    name = "sliding-counter"

    def __init__(self, limit, window, clock):
        self.limit, self.window, self.clock = limit, window, clock
        self.counts = {}                            # key -> {window_index: count}, keeps 2 windows
        self.lock = threading.Lock()

    def allow(self, key):
        now = self.clock()
        idx = math.floor(now / self.window)
        frac = (now - idx * self.window) / self.window        # how far into the current window
        with self.lock:
            c = self.counts.setdefault(key, {})
            for k in [k for k in c if k < idx - 1]:
                del c[k]
            prev, curr = c.get(idx - 1, 0), c.get(idx, 0)
            estimate = prev * (1.0 - frac) + curr
            if estimate + 1 > self.limit + 1e-9:            # epsilon: float noise must not refuse
                return False, 0, self._retry_after(prev, curr, idx, now)
            c[idx] = curr + 1
            return True, int(self.limit - estimate - 1), 0.0

    def _retry_after(self, prev, curr, idx, now):
        """Seconds until estimate + 1 <= limit, assuming no other requests arrive meanwhile.

        Later in THIS window the estimate is prev*(1-f) + curr: it falls as prev's weight
        decays, but never below curr. In the NEXT window this window's count becomes
        `prev`, so the estimate is curr*(1-f): with curr == limit it is still `limit` at
        the boundary and only drops below limit-1 a fraction (limit-1)/curr... into it.
        (Two windows ahead both counts have aged out, so f <= 1 below always suffices.)
        """
        W, L = self.window, self.limit
        if prev and curr + 1 <= L:                   # 1) reachable before this window ends
            f = 1.0 - (L - 1 - curr) / prev          #    prev*(1-f) + curr + 1 == L
            return max(0.0, (idx + f) * W - now)
        f = max(0.0, 1.0 - (L - 1) / curr) if curr else 0.0   # 2) next window: curr*(1-f) + 1 == L
        return (idx + 1 + f) * W - now


ALGORITHMS = {cls.name: cls for cls in (TokenBucket, SlidingWindowLog, SlidingWindowCounter)}


def make(algo, limit, window, clock):
    return ALGORITHMS[algo or "sliding-log"](limit, window, clock)
