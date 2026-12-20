#!/usr/bin/env bash
# Lab 05.5: a time-seeded token is predicted by scanning a time window; a secrets-based
# token is not. Pure stdlib, deterministic.
set -u
cd "$(dirname "$0")"
PY=${PYTHON:-python3}
echo "== vulnerable =="; $PY exploit/attack.py vulnerable; v=$?
echo "== patched =="
out=$($PY exploit/attack.py patched 2>&1); p=$?
echo "$out" | sed 's/^/  /'
echo "$out" | grep -q "EXPLOIT FAILED" && pfail=0 || pfail=1
if [ $v -eq 0 ] && [ $pfail -eq 0 ]; then echo "PASS"; exit 0; fi
echo "FAIL (vulnerable rc=$v, patched rc=$p)"; exit 1
