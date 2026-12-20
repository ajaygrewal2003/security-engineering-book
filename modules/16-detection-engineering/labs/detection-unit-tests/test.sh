#!/usr/bin/env bash
# Scenario: tuning PR #412 changes 'contains' to 'endswith'. CI decides what gets deployed,
# then a prompt-injected agent reads secrets.
#   vulnerable/ci.py (syntax-only)  -> PR deployed  -> attack must EVADE
#   patched/ci.py   (unit tests)    -> PR rejected, live rule stays -> attack must be DETECTED
# Plus: the correct tuning (good_pr/) must PASS the patched CI (the gate is not just "say no").
set -u
cd "$(dirname "$0")"
PY=${PYTHON:-python3}
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
ok=1
echo "== vulnerable CI =="
$PY vulnerable/ci.py --live rules_live --proposed pr --tests tests --deploy-to "$T/vuln"
$PY exploit/evade.py "$T/vuln" && echo "[ok] attack evades the rule the weak CI shipped" || { echo "[FAIL]"; ok=0; }
echo "== patched CI =="
$PY patched/ci.py --live rules_live --proposed pr --tests tests --deploy-to "$T/patched" && { echo "[FAIL] patched CI accepted a recall regression"; ok=0; }
$PY exploit/evade.py "$T/patched" && { echo "[FAIL] attack evades"; ok=0; } || echo "[ok] attack detected by the rule that stayed live"
echo "== patched CI accepts the correct tuning =="
if $PY patched/ci.py --live rules_live --proposed good_pr --tests tests --deploy-to "$T/good"; then
  $PY exploit/evade.py "$T/good" && { echo "[FAIL] good tuning misses attack"; ok=0; } || echo "[ok] good tuning deployed and still detects"
else echo "[FAIL] good tuning rejected"; ok=0; fi
[ $ok -eq 1 ] && { echo PASS; exit 0; } || { echo "TEST FAILED"; exit 1; }
