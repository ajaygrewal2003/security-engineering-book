#!/usr/bin/env bash
# Detection lab: planted macOS persistence must SURVIVE the naive auditor (exploit succeeds) and be
# fully found by the patched auditor with zero false positives on the benign Apple and third-party items.
# Runs on Linux: the "Mac" is a fake directory tree built by exploit/plant.py.
set -u
cd "$(dirname "$0")"
PY=${PYTHON:-python3}
ok=1
$PY exploit/plant.py >/dev/null || { echo "plant failed"; exit 1; }

echo "== vulnerable auditor =="
$PY exploit/evade.py vulnerable && echo "[ok] naive auditor leaves persistence behind" || { echo "[FAIL]"; ok=0; }

echo "== patched auditor =="
$PY exploit/evade.py patched --strict; rc=$?
[ $rc -eq 1 ] && echo "[ok] patched auditor finds everything, no false positives" || { echo "[FAIL] rc=$rc"; ok=0; }

echo "== patched auditor is read-only =="
snap() { find vulnerable -type f -print0 | sort -z | xargs -0 sha256sum; find vulnerable | sort; }
before=$(snap)
$PY patched/auditor.py --root vulnerable/fakemac --btm vulnerable/evidence/sfltool_dumpbtm.txt --include-system >/dev/null \
  || { echo "[FAIL] auditor crashed with --include-system"; ok=0; }
[ "$before" = "$(snap)" ] && echo "[ok] evidence tree unchanged" || { echo "[FAIL] auditor modified the evidence"; ok=0; }

echo "== patched auditor tolerates a non-Mac root (as on CI) =="
$PY patched/auditor.py --root / >/dev/null 2>&1 && echo "[ok] --root / runs" || { echo "[FAIL] --root / crashed"; ok=0; }

[ $ok -eq 1 ] && { echo PASS; exit 0; } || { echo "TEST FAILED"; exit 1; }
