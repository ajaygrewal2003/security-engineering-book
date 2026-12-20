"""Lab 11.3 (VULNERABLE): a naive fixed-window rate limiter.

    window index = floor(now / window)
    count[key, index] += 1 ; allow if count <= limit

The flaw: the limit holds per calendar window, not per ANY window of that length.
A client can spend the whole budget just before a boundary and the whole budget
again just after it: 2 x limit requests inside a fraction of a second.

     limit 10 / 60 s
     window k                         │ window k+1
     ─────────────────────────────────┼──────────────────────────
                               10 req ┃ 10 req
                               t=59.5 ┃ t=60.0      -> 20 requests in 0.5 s

Every limiter takes `clock`, a zero-argument callable returning seconds, so tests
can inject a fake clock instead of sleeping.
"""
import math
import threading


class FixedWindowLimiter:
    name = "fixed-window"

    def __init__(self, limit, window, clock):
        self.limit, self.window, self.clock = limit, window, clock
        self.counts = {}            # (key, window_index) -> count; never cleaned up (a 2nd bug: memory)
        self.lock = threading.Lock()

    def allow(self, key):
        """Return (allowed, remaining, reset_seconds)."""
        now = self.clock()
        idx = math.floor(now / self.window)
        with self.lock:
            n = self.counts.get((key, idx), 0)
            reset = (idx + 1) * self.window - now
            if n >= self.limit:
                return False, 0, reset
            self.counts[(key, idx)] = n + 1
            return True, self.limit - n - 1, reset


def make(algo, limit, window, clock):
    return FixedWindowLimiter(limit, window, clock)      # only one algorithm here; `algo` is ignored
