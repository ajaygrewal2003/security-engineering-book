#!/usr/bin/env bash
# Runs every lab's test.sh. Each one must show the exploit succeeds against vulnerable/
# and fails against patched/. Usage: scripts/test-labs.sh [module-glob]   e.g. scripts/test-labs.sh 07
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
pat="${1:-}"
pass=0; fail=0; failed=()
# GNU timeout is missing on stock macOS: fall back to gtimeout (brew coreutils), then perl's alarm.
if command -v timeout >/dev/null 2>&1; then TO=(timeout 300)
elif command -v gtimeout >/dev/null 2>&1; then TO=(gtimeout 300)
else TO=(perl -e 'alarm shift; exec @ARGV' 300); fi
for t in "$ROOT"/modules/${pat}*/labs/*/test.sh; do
  [ -f "$t" ] || continue
  name="${t#$ROOT/modules/}"; name="${name%/test.sh}"
  if (cd "$(dirname "$t")" && "${TO[@]}" bash test.sh >/tmp/lab-$$.log 2>&1); then
    echo "PASS  $name"; pass=$((pass+1))
  else
    echo "FAIL  $name"; fail=$((fail+1)); failed+=("$name"); sed 's/^/      /' /tmp/lab-$$.log | tail -15
  fi
done
rm -f /tmp/lab-$$.log
echo; echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
