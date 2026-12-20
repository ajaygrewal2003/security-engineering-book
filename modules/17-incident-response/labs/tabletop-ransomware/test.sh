#!/usr/bin/env bash
# Tabletop lab: the inject schedule must expose gaps in the weak runbook (exploit succeeds)
# and be fully answered by the patched runbook (exploit fails).
set -u
cd "$(dirname "$0")"
PY=${PYTHON:-python3}
ok=1
$PY exploit/run_tabletop.py vulnerable/runbook.md && echo "[ok] weak runbook stalls" || { echo "[FAIL]"; ok=0; }
$PY exploit/run_tabletop.py patched/runbook.md && { echo "[FAIL] patched runbook has gaps"; ok=0; } || echo "[ok] patched runbook covers all injects"
[ $ok -eq 1 ] && { echo PASS; exit 0; } || { echo "TEST FAILED"; exit 1; }
