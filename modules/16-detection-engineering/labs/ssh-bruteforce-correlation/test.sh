#!/usr/bin/env bash
# Detection lab: evasion must SUCCEED vs vulnerable/, FAIL vs patched/, and patched/
# must raise zero alerts on the benign auth.log.
set -u
cd "$(dirname "$0")"
PY=${PYTHON:-python3}
# The .log fixtures are gitignored (*.log), so generate them; the generator is deterministic.
$PY data/make_logs.py >/dev/null || { echo "[FAIL] could not generate logs"; exit 1; }
ok=1
echo "== vulnerable =="
$PY exploit/evade.py vulnerable && echo "[ok] attack evades naive detector" || { echo "[FAIL] naive detector caught it"; ok=0; }
echo "== patched =="
$PY exploit/evade.py patched && { echo "[FAIL] attack evades patched detector"; ok=0; } || echo "[ok] patched detector catches both intrusions"
echo "== benign corpus =="
n=$($PY patched/detect.py data/benign_auth.log | wc -l)
[ "$n" -eq 0 ] && echo "[ok] 0 false positives" || { echo "[FAIL] $n false positives"; $PY patched/detect.py data/benign_auth.log; ok=0; }
[ $ok -eq 1 ] && { echo PASS; exit 0; } || { echo "TEST FAILED"; exit 1; }
