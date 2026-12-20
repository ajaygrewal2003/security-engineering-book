#!/usr/bin/env python3
"""WEAK detection CI: 'if it parses, ship it'.

Mirrors a very common real setup: the detection repo's pipeline runs a linter/validator
(e.g. `sigma check`) and then pushes rules to the SIEM. Nobody runs the rule against
known-bad or known-good events, so a tuning change that silently kills recall merges green.

usage: ci.py --live DIR --proposed DIR --tests DIR --deploy-to DIR
"""
import argparse, os, shutil, sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "minisigma"))
import engine  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--live", required=True)
    ap.add_argument("--proposed", required=True)
    ap.add_argument("--tests", required=True)   # accepted, ignored
    ap.add_argument("--deploy-to", required=True)
    a = ap.parse_args()
    try:
        rules = engine.load_rules(a.proposed)
    except Exception as e:  # syntax error -> keep live
        print(f"CI FAILED: {e}")
        src = a.live
    else:
        print(f"CI PASSED: {len(rules)} rule(s) parsed OK -> deploying proposed rules")
        src = a.proposed
    shutil.rmtree(a.deploy_to, ignore_errors=True)
    shutil.copytree(src, a.deploy_to)
    return 0


if __name__ == "__main__":
    sys.exit(main())
