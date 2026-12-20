#!/usr/bin/env bash
# Pass = escalation path found from the internet-facing pod in vulnerable/, none in patched/.
set -u
cd "$(dirname "$0")"
PY=python3
if ! $PY -c 'import yaml' 2>/dev/null; then
  if [ ! -x .venv/bin/python ]; then
    python3 -m venv .venv && .venv/bin/pip install -q -r requirements.txt || { echo "cannot install PyYAML"; exit 1; }
  fi
  PY=.venv/bin/python
fi
fail=0
echo "== exploit vs vulnerable"
$PY exploit/escalate.py vulnerable || { echo "FAIL: should find a path"; fail=1; }
out=$($PY analyzer/k8s_privesc.py vulnerable)
grep -q "NODE" <<<"$out" && grep -q "CLUSTER-ADMIN" <<<"$out" || { echo "FAIL: expected both NODE and CLUSTER-ADMIN paths"; fail=1; }
echo "== exploit vs patched"
$PY exploit/escalate.py patched && { echo "FAIL: patched should have no path"; fail=1; }
[ $fail -eq 0 ] && echo "PASS" || echo "FAIL"
exit $fail
