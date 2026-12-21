#!/usr/bin/env python3
"""NAIVE macOS persistence auditor: "Mac persistence = my LaunchAgents folder, right?"

Lists ~/Library/LaunchAgents for each user and flags an agent only if its program runs from
/tmp. Anything labelled com.apple.* is skipped as "Apple, trusted". That is all.

It never looks at /Library/LaunchAgents, /Library/LaunchDaemons, login items (BTM), cron,
periodic or shell startup files, and it trusts whatever label an attacker chooses.

usage: auditor.py --root ROOT [--btm FILE]   -> JSON findings on stdout (--btm is ignored)
"""
import argparse, glob, json, os, plistlib


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default="/")
    ap.add_argument("--btm", help="ignored by the naive auditor")
    a = ap.parse_args()
    findings = []
    for path in sorted(glob.glob(os.path.join(a.root, "Users/*/Library/LaunchAgents/*.plist"))):
        try:
            with open(path, "rb") as fh:
                job = plistlib.load(fh)
        except Exception:
            continue
        label = job.get("Label", "")
        if label.startswith("com.apple."):
            continue  # "it's Apple's" -- the masquerading attacker's favourite assumption
        prog = job.get("Program") or (job.get("ProgramArguments") or [""])[0]
        if prog.startswith(("/tmp/", "/private/tmp/")):
            findings.append({"path": os.path.relpath(path, a.root), "category": "launch_agent",
                             "reason": "agent runs from /tmp", "evidence": prog})
    print(json.dumps(findings, indent=2))


if __name__ == "__main__":
    main()
