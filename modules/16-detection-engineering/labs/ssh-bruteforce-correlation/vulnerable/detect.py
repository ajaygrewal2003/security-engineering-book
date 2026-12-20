#!/usr/bin/env python3
"""NAIVE brute-force-then-success detector (the 'vulnerable' detection).

Logic most people write first:
  * regex for 'Failed password for <user> from <ip>'
  * bucket failures by calendar minute (like `GROUP BY date_trunc('minute', ts)`)
  * alert if any bucket for an IP has >= 5 failures and that IP later logs in.

usage: detect.py AUTH_LOG [--year 2026]
"""
import argparse, json, re, sys
from collections import defaultdict
from datetime import datetime

LINE = re.compile(r"^(\w{3}\s+\d+ \d\d:\d\d:\d\d) (\S+) sshd\[\d+\]: (.*)$")
FAIL = re.compile(r"Failed password for (\w+) from (\S+)")
OK = re.compile(r"Accepted password for (\w+) from (\S+)")
THRESHOLD = 5


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("log")
    ap.add_argument("--year", type=int, default=2026)
    a = ap.parse_args()
    buckets = defaultdict(int)       # (ip, minute) -> failures
    noisy_ips = set()
    alerts = []
    for raw in open(a.log):
        m = LINE.match(raw.rstrip("\n"))
        if not m:
            continue                 # unparseable lines are silently skipped
        ts = datetime.strptime(f"{a.year} {m.group(1)}", "%Y %b %d %H:%M:%S")
        msg = m.group(3)
        f = FAIL.search(msg)
        if f:
            key = (f.group(2), ts.strftime("%Y-%m-%d %H:%M"))
            buckets[key] += 1
            if buckets[key] >= THRESHOLD:
                noisy_ips.add(f.group(2))
            continue
        s = OK.search(msg)
        if s and s.group(2) in noisy_ips:
            alerts.append({"rule": "ssh_bruteforce_then_success", "src_ip": s.group(2),
                           "user": s.group(1), "time": ts.isoformat()})
    for al in alerts:
        print(json.dumps(al))


if __name__ == "__main__":
    sys.exit(main())
