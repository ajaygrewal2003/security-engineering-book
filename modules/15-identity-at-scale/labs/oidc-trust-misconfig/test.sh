#!/usr/bin/env bash
# Pass = the STS simulation's unit checks pass, untrusted workflows can assume the role under the vulnerable trust policy, none can under
#        the patched one, and the legitimate main-branch deploy still works under the patched one.
set -u
cd "$(dirname "$0")"
fail=0
echo "== STS simulation unit checks (condition operators, IAM missing-key semantics)"
out=$(python3 -B sim/test_oidc_sim.py 2>&1); rc=$?
tail -3 <<<"$out"
[ $rc -eq 0 ] || { echo "$out"; echo "FAIL: sim unit checks"; fail=1; }
echo "== vulnerable trust policy"
python3 exploit/assume_from_elsewhere.py vulnerable/trust_policy.json || { echo "FAIL: should succeed"; fail=1; }
echo "== patched trust policy"
python3 exploit/assume_from_elsewhere.py patched/trust_policy.json && { echo "FAIL: should fail"; fail=1; }
python3 exploit/assume_from_elsewhere.py patched/trust_policy.json --legit || { echo "FAIL: legit deploy broken"; fail=1; }
[ $fail -eq 0 ] && echo "PASS" || echo "FAIL"
exit $fail
