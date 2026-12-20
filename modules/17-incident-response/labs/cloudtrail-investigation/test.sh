#!/usr/bin/env bash
# IR lab: the naive investigation must leave the breach under-scoped (exploit succeeds);
# the patched investigation must reconstruct every key, IP, exfiltrated object and denied
# attempt, with no legitimate activity misattributed.
set -u
cd "$(dirname "$0")"
PY=${PYTHON:-python3}
ok=1
echo "== vulnerable investigation =="
$PY exploit/check_findings.py vulnerable && echo "[ok] naive investigation misses the scope" || { echo "[FAIL]"; ok=0; }
echo "== patched investigation =="
$PY exploit/check_findings.py patched && { echo "[FAIL] patched investigation incomplete"; ok=0; } || echo "[ok] full reconstruction"
[ $ok -eq 1 ] && { echo PASS; exit 0; } || { echo "TEST FAILED"; exit 1; }
