#!/usr/bin/env bash
# Detection lab: exploit (evasion) must SUCCEED vs vulnerable/ and FAIL vs patched/,
# and the patched rule must stay silent on the benign corpus (precision check).
set -u
cd "$(dirname "$0")"
PY=${PYTHON:-python3}
ok=1
echo "== vulnerable (naive rule) =="
if $PY exploit/evade.py vulnerable; then echo "[ok] attack evades the naive rule"; else echo "[FAIL] naive rule unexpectedly caught everything"; ok=0; fi
echo "== patched (robust rule) =="
if $PY exploit/evade.py patched; then echo "[FAIL] attack still evades patched rule"; ok=0; else echo "[ok] patched rule catches every sequence"; fi
echo "== false-positive check on benign corpus =="
n=$($PY patched/engine.py --rules patched/rules --logs data/benign_cloudtrail.jsonl | wc -l)
if [ "$n" -eq 0 ]; then echo "[ok] 0 alerts on benign corpus"; else echo "[FAIL] $n false positives"; $PY patched/engine.py --rules patched/rules --logs data/benign_cloudtrail.jsonl; ok=0; fi
[ $ok -eq 1 ] && { echo "PASS"; exit 0; } || { echo "TEST FAILED"; exit 1; }
