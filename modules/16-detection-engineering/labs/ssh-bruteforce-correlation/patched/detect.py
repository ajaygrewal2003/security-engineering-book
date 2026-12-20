#!/usr/bin/env python3
"""Robust brute-force-then-success correlation over sshd auth logs.

Fires when, for one source IP:
    >= THRESHOLD failed authentication attempts fall inside a SLIDING window of WINDOW
    seconds (any failure flavour: password, keyboard-interactive/pam, invalid user), and
    a successful authentication from that same IP follows within WINDOW seconds of the
    most recent failure.

Handles both BSD syslog timestamps ("Nov  3 09:00:01") and RFC 3339 / rsyslog
high-precision timestamps, IPv4 and IPv6, and usernames with any non-space characters.
Lines it cannot parse are COUNTED and reported on stderr instead of silently dropped,
because a parser that quietly drops data is an invisible blind spot.

usage: detect.py AUTH_LOG [--year 2026] [--threshold 8] [--window 600]
"""
import argparse, json, re, sys
from collections import defaultdict, deque
from datetime import datetime, timezone

BSD = re.compile(r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2} \d\d:\d\d:\d\d) (?P<host>\S+) (?P<prog>[\w./-]+)(?:\[\d+\])?: (?P<msg>.*)$")
ISO = re.compile(r"^(?P<ts>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)) (?P<host>\S+) (?P<prog>[\w./-]+)(?:\[\d+\])?: (?P<msg>.*)$")
# One regex per *attempt*. "Invalid user X from IP" is NOT counted separately because
# sshd also logs "Failed password for invalid user X" for the same attempt.
FAIL = re.compile(r"^Failed (?P<method>\S+) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port \d+")
OK = re.compile(r"^Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port \d+")
SUCCESS_METHODS = {"password", "keyboard-interactive/pam"}  # guessable factors only


def parse_ts(line, year):
    m = ISO.match(line)
    if m:
        dt = datetime.fromisoformat(m.group("ts").replace("Z", "+00:00"))
        return dt, m
    m = BSD.match(line)
    if m:
        dt = datetime.strptime(f"{year} {m.group('ts')}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
        return dt, m
    return None, None


def detect(lines, year=2026, threshold=8, window=600):
    fails = defaultdict(deque)          # ip -> deque[(epoch, user)]
    armed = {}                          # ip -> (last_fail_epoch, count, users)
    alerts, unparsed = [], 0
    for raw in lines:
        raw = raw.rstrip("\n")
        if not raw:
            continue
        dt, m = parse_ts(raw, year)
        if not m:
            unparsed += 1
            continue
        if not m.group("prog").startswith("sshd"):
            continue
        t, msg = dt.timestamp(), m.group("msg")
        f = FAIL.match(msg)
        if f:
            q = fails[f.group("ip")]
            q.append((t, f.group("user")))
            while q and t - q[0][0] > window:
                q.popleft()
            if len(q) >= threshold:
                armed[f.group("ip")] = (t, len(q), sorted({u for _, u in q}))
            continue
        s = OK.match(msg)
        if s and s.group("method") in SUCCESS_METHODS and s.group("ip") in armed:
            last, count, users = armed[s.group("ip")]
            if t - last <= window:
                alerts.append({"rule": "ssh_bruteforce_then_success", "src_ip": s.group("ip"),
                               "user": s.group("user"), "host": m.group("host"),
                               "failures_in_window": count, "users_tried": users,
                               "time": dt.isoformat(), "attack": ["T1110.001", "T1078"]})
                del armed[s.group("ip")]
    return alerts, unparsed


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("log")
    ap.add_argument("--year", type=int, default=2026)
    ap.add_argument("--threshold", type=int, default=8)
    ap.add_argument("--window", type=int, default=600)
    a = ap.parse_args()
    with open(a.log) as fh:
        lines = fh.readlines()
    # syslog files are not guaranteed to be in order across hosts: sort by parsed time
    keyed = []
    for l in lines:
        dt, _ = parse_ts(l.rstrip("\n"), a.year)
        keyed.append((dt.timestamp() if dt else float("inf"), l))
    keyed.sort(key=lambda x: x[0])
    alerts, unparsed = detect([l for _, l in keyed], a.year, a.threshold, a.window)
    if unparsed:
        print(f"warn: {unparsed} unparseable lines (check your parser!)", file=sys.stderr)
    for al in alerts:
        print(json.dumps(al))


if __name__ == "__main__":
    sys.exit(main())
