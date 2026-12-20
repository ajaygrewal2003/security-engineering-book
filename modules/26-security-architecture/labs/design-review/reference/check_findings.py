#!/usr/bin/env python3
"""
Self-check for the design-review exercise.

Usage:
    python3 reference/check_findings.py my-findings.json          # summary only (no spoilers)
    python3 reference/check_findings.py my-findings.json --reveal # show the missed flaws in full

Exit 0 if every critical and high flaw is covered and total coverage is >= 70%.
"""
import sys

from matcher import load_findings, load_key, report


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    reveal = "--reveal" in sys.argv
    key = load_key()
    findings = load_findings(sys.argv[1])
    r = report(key, findings)

    print(f"Findings submitted : {len(findings)}")
    print(f"Planted flaws      : {len(key['flaws'])}")
    print(f"Covered            : {len(r['covered'])}  ({r['coverage']:.0%})")
    by_sev: dict[str, list[int]] = {}
    for f in key["flaws"]:
        s = by_sev.setdefault(f["severity"], [0, 0])
        s[1] += 1
        if f["id"] in r["matched"]:
            s[0] += 1
    for sev in ("critical", "high", "medium", "low"):
        if sev in by_sev:
            got, tot = by_sev[sev]
            print(f"  {sev:<9}: {got}/{tot}")

    print("\nCredited findings:")
    for fid, idx in sorted(r["matched"].items()):
        title = findings[idx].get("title", "(untitled)")
        if reveal:
            print(f"  {fid} <- finding #{idx}: {title}")
        else:
            print(f"  finding #{idx}: {title}")

    if r["missed"]:
        print("\nMissed flaws:")
        for f in r["missed"]:
            if reveal:
                print(f"  [{f['severity'].upper()}] {f['id']} {f['title']}")
                print(f"      component(s): {', '.join(f['components'])}")
                print(f"      attack: {f['attack']}")
                print(f"      fix   : {f['fix']}")
            else:
                print(f"  [{f['severity'].upper()}] in component(s): {', '.join(f['components'])}")
        if not reveal:
            print("  (re-run with --reveal to see them in full)")

    print("\nRESULT:", "PASS (senior-level review)" if r["passed"] else "NOT YET (keep reviewing)")
    return 0 if r["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
