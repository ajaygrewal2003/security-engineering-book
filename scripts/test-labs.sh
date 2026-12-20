#!/usr/bin/env bash
# Runs every lab's test.sh. Each one must show the exploit succeeds against vulnerable/
# and fails against patched/. Usage: scripts/test-labs.sh [module-glob]   e.g. scripts/test-labs.sh 07
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
pat="${1:-}"
pass=0; fail=0; failed=()
for t in "$ROOT"/modules/${pat}*/labs/*/test.sh; do
  [ -f "$t" ] || continue
  name="${t#$ROOT/modules/}"; name="${name%/test.sh}"
  if (cd "$(dirname "$t")" && timeout 300 bash test.sh >/tmp/lab-$$.log 2>&1); then
    echo "PASS  $name"; pass=$((pass+1))
  else
    echo "FAIL  $name"; fail=$((fail+1)); failed+=("$name"); sed 's/^/      /' /tmp/lab-$$.log | tail -15
  fi
done
rm -f /tmp/lab-$$.log
echo; echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
