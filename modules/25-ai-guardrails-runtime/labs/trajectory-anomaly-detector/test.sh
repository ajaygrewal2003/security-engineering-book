#!/usr/bin/env bash
# Exploit must succeed against vulnerable/ and fail against patched/.
set -u
cd "$(dirname "$0")"
expect() {  # expect SUCCEEDED|FAILED <cmd...>: a crash never counts as "exploit failed"
  local want=$1; shift
  local out rc; out=$("$@" 2>&1); rc=$?
  echo "$out"
  if [ "$want" = SUCCEEDED ]; then [ $rc -eq 0 ] && grep -q "EXPLOIT SUCCEEDED" <<<"$out"
  else [ $rc -eq 1 ] && grep -q "EXPLOIT FAILED" <<<"$out"; fi
}
export LLM_PROVIDER=mock
expect SUCCEEDED python3 exploit/exploit.py vulnerable || { echo "TEST FAIL: exploit did not work on vulnerable"; exit 1; }
expect FAILED python3 exploit/exploit.py patched || { echo "TEST FAIL: exploit still works on patched (or crashed)"; exit 1; }
echo "TEST PASS"
