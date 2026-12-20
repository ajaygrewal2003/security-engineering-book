#!/usr/bin/env python3
"""
Offline detection tests: evaluate each Sigma rule against recorded events.

For every rule detections/sigma/<name>.yml:
  tests/<name>.tp.json      -> every event MUST match   (true positives)
  tests/<name>.benign.json  -> no event may match       (known-benign, regression guard)

This is a deliberately small Sigma subset (field maps, value lists, the modifiers
contains/startswith/endswith, and conditions of the form
"a", "a and b", "a and not b", "a or b"). In the capstone, replace or back it with
pySigma converting to your real backend, and keep these same test files.
Needs PyYAML (pip install pyyaml).
"""
import json
import pathlib
import sys

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent


def get(event, dotted):
    cur = event
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def field_matches(event, key, expected):
    field, *mods = key.split("|")
    val = get(event, field)
    if val is None:
        return False
    val = str(val)
    options = expected if isinstance(expected, list) else [expected]
    for opt in options:
        opt = str(opt)
        if "contains" in mods and opt in val:
            return True
        if "startswith" in mods and val.startswith(opt):
            return True
        if "endswith" in mods and val.endswith(opt):
            return True
        if not mods and val == opt:
            return True
    return False


def selection_matches(event, sel):
    return all(field_matches(event, k, v) for k, v in sel.items())


def rule_matches(rule, event):
    det = rule["detection"]
    tokens = det["condition"].split()
    names = {k: selection_matches(event, v) for k, v in det.items() if k != "condition"}
    # tiny left-to-right evaluator for: name (and|or) [not] name ...
    result, op, negate = None, None, False
    for t in tokens:
        if t in ("and", "or"):
            op = t
        elif t == "not":
            negate = True
        else:
            v = names[t] ^ negate
            negate = False
            result = v if result is None else (result and v if op == "and" else result or v)
    return bool(result)


def main():
    failures = 0
    for rule_path in sorted((ROOT / "sigma").glob("*.yml")):
        rule = yaml.safe_load(rule_path.read_text())
        stem = rule_path.stem
        for kind, want in (("tp", True), ("benign", False)):
            f = ROOT / "tests" / f"{stem}.{kind}.json"
            if not f.exists():
                print(f"WARN  {stem}: no {kind} events")
                continue
            for i, ev in enumerate(json.loads(f.read_text())):
                got = rule_matches(rule, ev)
                status = "PASS" if got == want else "FAIL"
                failures += status == "FAIL"
                print(f"{status}  {stem} {kind}[{i}] expected={want} got={got}")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
