#!/usr/bin/env bash
# Lab check: the exploit MUST succeed against vulnerable/ and MUST fail against patched/.
# If LEGIT=1, the patched server must also pass a functional check (exploit.py --legit).
set -u
cd "$(dirname "$0")"
PORT=19094
LEGIT=1
PY=python3

if [ -f requirements.txt ]; then
  # Third-party deps live in a lab-local venv (created once).
  if [ ! -x .venv/bin/python ]; then
    python3 -m venv .venv >/dev/null && .venv/bin/pip install -q -r requirements.txt >/dev/null 2>&1 \
      || { echo "venv/pip install failed; falling back to system python3"; rm -rf .venv; }
  fi
  [ -x .venv/bin/python ] && PY=.venv/bin/python
fi

wait_port() {
  for _ in $(seq 1 80); do
    python3 -c "import socket,sys; s=socket.socket(); s.settimeout(0.2); sys.exit(s.connect_ex(('127.0.0.1',$1)))" && return 0
    sleep 0.1
  done
  return 1
}

run_against() {  # $1 = vulnerable|patched ; rest -> exploit args
  local impl=$1; shift
  $PY "$impl/server.py" "$PORT" >"/tmp/lab-$$-$impl.log" 2>&1 &
  local pid=$!
  if ! wait_port "$PORT"; then echo "server did not start"; cat "/tmp/lab-$$-$impl.log"; kill $pid 2>/dev/null; return 2; fi
  local out; out=$($PY exploit/exploit.py "$PORT" "$@" 2>&1)
  local rc=$?
  echo "$out"
  kill $pid 2>/dev/null; wait $pid 2>/dev/null
  rm -f "/tmp/lab-$$-$impl.log"
  # An exploit run only counts if it reached a verdict (not a crash/traceback).
  if [ $# -eq 0 ]; then
    if [ $rc -eq 0 ] && ! grep -q "EXPLOIT SUCCEEDED" <<<"$out"; then return 3; fi
    if [ $rc -eq 1 ] && ! grep -q "EXPLOIT FAILED" <<<"$out"; then return 3; fi
  fi
  return $rc
}

echo "== exploit vs vulnerable =="; run_against vulnerable; v=$?
echo "== exploit vs patched ==";    run_against patched;    p=$?
l=0
if [ "$LEGIT" = 1 ]; then echo "== functional check vs patched =="; run_against patched --legit; l=$?; fi

if [ $v -eq 0 ] && [ $p -eq 1 ] && [ $l -eq 0 ]; then
  echo "PASS: exploit succeeds on vulnerable, fails on patched"
  exit 0
fi
echo "FAIL: vulnerable=$v (want 0) patched=$p (want 1) functional=$l (want 0)"
exit 1
