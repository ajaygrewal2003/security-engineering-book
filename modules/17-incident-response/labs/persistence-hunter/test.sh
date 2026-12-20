#!/usr/bin/env bash
# Detection lab: planted persistence must SURVIVE the naive hunter (exploit succeeds) and be
# fully found by the patched hunter with zero false positives on the golden-image files.
set -u
cd "$(dirname "$0")"
PY=${PYTHON:-python3}
ok=1
$PY exploit/plant.py >/dev/null || { echo "plant failed"; exit 1; }
echo "== vulnerable hunter =="
$PY exploit/evade.py vulnerable && echo "[ok] naive hunter leaves persistence behind" || { echo "[FAIL]"; ok=0; }
echo "== patched hunter =="
$PY exploit/evade.py patched --strict; rc=$?
[ $rc -eq 1 ] && echo "[ok] patched hunter finds everything, no false positives" || { echo "[FAIL] rc=$rc"; ok=0; }
[ $ok -eq 1 ] && { echo PASS; exit 0; } || { echo "TEST FAILED"; exit 1; }
