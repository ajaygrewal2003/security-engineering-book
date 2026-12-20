#!/usr/bin/env python3
"""NAIVE persistence hunter: "persistence on Linux = cron, right?"

Checks /etc/crontab and the per-user crontabs in /var/spool/cron for suspicious commands.
That is all.

usage: hunter.py --root /path/to/mounted/fs   (default /)     -> JSON findings on stdout
"""
import argparse, glob, json, os, re

SUSPICIOUS = re.compile(r"(curl|wget)\s.*\|\s*(ba)?sh|/dev/tcp/|base64\s+-d|/tmp/|/dev/shm/")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default="/")
    a = ap.parse_args()
    findings = []
    paths = [os.path.join(a.root, "etc/crontab")] + glob.glob(os.path.join(a.root, "var/spool/cron/crontabs/*"))
    for p in paths:
        if not os.path.isfile(p):
            continue
        for n, line in enumerate(open(p, errors="replace"), 1):
            if SUSPICIOUS.search(line):
                findings.append({"path": os.path.relpath(p, a.root), "line": n, "category": "cron",
                                 "reason": "suspicious command in crontab", "evidence": line.strip()})
    print(json.dumps(findings, indent=2))


if __name__ == "__main__":
    main()
