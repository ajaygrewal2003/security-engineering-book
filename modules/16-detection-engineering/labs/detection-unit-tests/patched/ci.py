#!/usr/bin/env python3
"""Detection-as-code CI gate with UNIT TESTS for detections.

For every proposed rule:
  1. it must parse (schema + modifiers + condition grammar)            -> syntax gate
  2. metadata: id, title, level, description, >=1 ATT&CK/ATLAS tag    -> hygiene gate
  3. it must have a fixture file with >=1 true positive and >=1 false positive
  4. every true positive must alert   (recall on known-bad  == 100 %)
  5. no false positive may alert      (precision on known-good == 100 %)
Only if ALL rules pass is the proposed set promoted; otherwise the last known good (live)
set stays deployed and the CI log explains exactly which fixture broke.

usage: ci.py --live DIR --proposed DIR --tests DIR --deploy-to DIR
"""
import argparse, json, os, shutil, sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "minisigma"))
import engine  # noqa: E402

TAG_PREFIXES = ("attack.", "atlas.")


def test_rule(rule, tests_dir):
    errors = []
    for k in ("description", "level"):
        if not rule.doc.get(k):
            errors.append(f"missing metadata '{k}'")
    if not any(t.startswith(TAG_PREFIXES) for t in rule.doc.get("tags", [])):
        errors.append("no ATT&CK/ATLAS tag")
    stem = os.path.splitext(os.path.basename(rule.source))[0]
    fx = os.path.join(tests_dir, stem + ".tests.json")
    if not os.path.exists(fx):
        return errors + [f"no fixture file {fx}"], (0, 0, 0, 0)
    spec = json.load(open(fx))
    tps, fps = spec.get("true_positives", []), spec.get("false_positives", [])
    if not tps or not fps:
        errors.append("need >=1 true_positive AND >=1 false_positive fixture")
    tp_hit = fp_hit = 0
    for case in tps:
        if engine.run([rule], [case["event"]]):
            tp_hit += 1
        else:
            errors.append(f"MISSED true positive: {case['name']}")
    for case in fps:
        if engine.run([rule], [case["event"]]):
            fp_hit += 1
            errors.append(f"FIRED on false positive: {case['name']}")
    return errors, (tp_hit, len(tps), fp_hit, len(fps))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--live", required=True)
    ap.add_argument("--proposed", required=True)
    ap.add_argument("--tests", required=True)
    ap.add_argument("--deploy-to", required=True)
    a = ap.parse_args()
    ok = True
    try:
        rules = engine.load_rules(a.proposed)
    except Exception as e:
        print(f"[syntax] {e}")
        rules, ok = [], False
    for r in rules:
        errs, (tp, ntp, fp, nfp) = test_rule(r, a.tests)
        recall = tp / ntp if ntp else 0.0
        print(f"[{r.title}] recall on fixtures {tp}/{ntp} = {recall:.0%}; FP fired {fp}/{nfp}")
        for e in errs:
            print(f"    - {e}")
        ok &= not errs
    src = a.proposed if ok else a.live
    print("CI PASSED -> deploying proposed rules" if ok
          else "CI FAILED -> proposed rules REJECTED, live rules remain deployed")
    shutil.rmtree(a.deploy_to, ignore_errors=True)
    shutil.copytree(src, a.deploy_to)
    return 0 if ok else 2


if __name__ == "__main__":
    sys.exit(main())
