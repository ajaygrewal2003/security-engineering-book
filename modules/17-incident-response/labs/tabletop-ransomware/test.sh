#!/usr/bin/env bash
# Tabletop lab: the inject schedule must expose gaps in the weak runbook (exploit succeeds)
# and be fully answered by the patched runbook (exploit fails). Filler runbooks must be rejected.
set -u
cd "$(dirname "$0")"
PY=${PYTHON:-python3}
ok=1
$PY exploit/run_tabletop.py vulnerable/runbook.md && echo "[ok] weak runbook stalls" || { echo "[FAIL]"; ok=0; }
# Substance check: filler must not pass the grader (lorem ipsum; one word repeated 40 times)
for f in exploit/filler/lorem_runbook.md exploit/filler/repeated_word_runbook.md; do
  $PY exploit/run_tabletop.py "$f" >/dev/null && echo "[ok] grader rejects filler: $f" || { echo "[FAIL] grader accepted filler: $f"; ok=0; }
done
$PY exploit/run_tabletop.py patched/runbook.md && { echo "[FAIL] patched runbook has gaps"; ok=0; } || echo "[ok] patched runbook covers all injects"
[ $ok -eq 1 ] && { echo PASS; exit 0; } || { echo "TEST FAILED"; exit 1; }
