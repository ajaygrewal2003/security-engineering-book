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
PY=python3
if ! python3 -c "import cryptography" 2>/dev/null; then
  if [ ! -x .venv/bin/python ]; then
    python3 -m venv .venv >/dev/null 2>&1 && .venv/bin/pip install -q -r requirements.txt >/dev/null 2>&1 \
      || echo "NOTE: could not install 'cryptography'; using the HMAC fallback (see LAB.md)"
  fi
  [ -x .venv/bin/python ] && .venv/bin/python -c "import cryptography" 2>/dev/null && PY=.venv/bin/python
fi
expect SUCCEEDED $PY exploit/exploit.py vulnerable || { echo "TEST FAIL: exploit did not work on vulnerable"; exit 1; }
expect FAILED $PY exploit/exploit.py patched || { echo "TEST FAIL: exploit still works on patched (or crashed)"; exit 1; }
echo "TEST PASS"
