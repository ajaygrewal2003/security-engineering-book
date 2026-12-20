#!/usr/bin/env bash
set -u
cd "$(dirname "$0")"
expect() {  # expect SUCCEEDED|FAILED <cmd...>: a crash never counts as "exploit failed"
  local want=$1; shift
  local out rc; out=$("$@" 2>&1); rc=$?
  echo "$out"
  if [ "$want" = SUCCEEDED ]; then [ $rc -eq 0 ] && grep -q "EXPLOIT SUCCEEDED" <<<"$out"
  else [ $rc -eq 1 ] && grep -q "EXPLOIT FAILED" <<<"$out"; fi
}
expect SUCCEEDED python3 exploit/exploit.py vulnerable || { echo "TEST FAIL: exploit did not work on vulnerable"; exit 1; }
out=$(python3 exploit/exploit.py patched 2>&1); rc=$?
echo "$out"
if [ $rc -ne 1 ] || ! grep -q "EXPLOIT FAILED" <<<"$out"; then echo "TEST FAIL: exploit still works on patched (or crashed)"; exit 1; fi
adv=$(echo "$out" | sed -n 's/.*membership advantage=\(-\?[0-9.]*\).*/\1/p')
python3 -c "import sys; sys.exit(0 if abs(float('$adv')) < 0.15 else 1)" || { echo "TEST FAIL: patched advantage $adv not near chance"; exit 1; }
echo "TEST PASS"
